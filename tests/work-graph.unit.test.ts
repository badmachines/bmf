/**
 * @fileoverview Hermetic unit tests for provider-agnostic Work Graph domain helpers, pure
 * `computeFrontierView` & recursive `computeRollupView`, `GithubWorkGraphAdapter`, and stateless CLI.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { z } from 'zod';

import { GithubWorkGraphAdapter, type GithubGraphqlTransport, type GraphqlVariables } from '../src/adapters/github-work-graph.js';
import { REVIEW_COMMENT_MARKER } from '../src/adapters/gh-common.js';
import { runFactoryCli } from '../src/cli/factory-cli.js';
import { PermanentFactoryError } from '../src/domain/errors.js';
import {
  extractHoldGates, formatQualifiedWorkItemRef, matchesOwnedPathPattern, normalizeHoldLabel,
  ownedPathPatternsOverlap, parseOwnedPaths, parseQualifiedDependencies, parseQualifiedWorkItemRef,
  renderWorkItemBody, upsertQualifiedDependenciesInBody, WorkItemPostCreateError,
  type WorkGraphPort, type WorkGraphSnapshot, type WorkItem,
} from '../src/domain/work-graph.js';
import {
  computeFrontierView, computeRollupView, computeSnapshotTransitions,
} from '../src/projections/work-graph-views.js';
import { formatTasksReport } from '../src/cli/work-graph-cli.js';

interface MockGqlPrRef {
  readonly number: number; readonly title: string; readonly state: 'OPEN' | 'CLOSED' | 'MERGED';
  readonly isDraft?: boolean; readonly headRefName?: string; readonly url?: string;
  readonly repository?: { readonly nameWithOwner: string } | null;
}
interface MockGqlIssueRef {
  readonly number: number; readonly state: 'OPEN' | 'CLOSED'; readonly title?: string;
  readonly repository?: { readonly nameWithOwner: string } | null;
}
interface MockGqlIssue {
  readonly id: string; readonly number: number; readonly title: string; readonly body: string; readonly state: 'OPEN' | 'CLOSED';
  readonly repository?: { readonly nameWithOwner: string } | null;
  readonly parent: { readonly number: number; readonly repository?: { readonly nameWithOwner: string } | null } | null;
  readonly subIssuesSummary: { readonly total: number; readonly completed: number; readonly percentCompleted: number };
  readonly labels: { readonly nodes: readonly { readonly name: string }[] };
  readonly assignees?: { readonly nodes: readonly { readonly login: string }[] };
  readonly blockedBy: { readonly nodes: readonly MockGqlIssueRef[] };
  readonly blocking: { readonly nodes: readonly MockGqlIssueRef[] };
  readonly subIssues?: { readonly pageInfo: { readonly hasNextPage: boolean; readonly endCursor?: string | null }; readonly nodes: readonly MockGqlIssue[] };
}
interface MockGqlEnrich {
  readonly __typename: 'Issue'; readonly id: string;
  readonly projectItems?: { readonly nodes: readonly { readonly fieldValueByName: { readonly __typename?: string; readonly name?: string } | null }[] };
  readonly closedByPullRequestsReferences?: { readonly nodes: readonly MockGqlPrRef[] };
  readonly timelineItems?: { readonly nodes: readonly { readonly __typename: string; readonly source: (MockGqlPrRef & { readonly __typename: 'PullRequest' }) | { readonly __typename: string } | null }[] };
  readonly comments?: { readonly nodes: readonly { readonly body: string }[] };
}

const mkItem = (o: Partial<WorkItem> & { readonly id: string; readonly title: string }): WorkItem => ({
  state: 'open', body: '', labels: [], parentId: null, childIds: [], blockedBy: [], blocking: [], ...o,
});
const gqlIssue = (number: number, title: string, extra: Partial<MockGqlIssue> = {}): MockGqlIssue => ({
  id: `I_${number}`, number, title, body: '', state: 'OPEN', parent: null,
  subIssuesSummary: { total: 0, completed: 0, percentCompleted: 0 },
  labels: { nodes: [] }, blockedBy: { nodes: [] }, blocking: { nodes: [] }, ...extra,
});
const statusField = (name: string): NonNullable<MockGqlEnrich['projectItems']> =>
  ({ nodes: [{ fieldValueByName: { __typename: 'ProjectV2ItemFieldSingleSelectValue', name } }] });
const strVar = (vars: GraphqlVariables, key: string): string => {
  const val = vars[key];
  return typeof val === 'string' ? val : '';
};

describe('Work Graph domain helpers & pure computed views', () => {
  it('parses hold gates case-insensitively, round-trips Markdown templates, and matches owned paths safely', () => {
    const gates = extractHoldGates(['bug', 'hold:founder-go', 'HOLD: founder-cutover', 'Hold: release-order']);
    assert.deepEqual(gates.map((g) => g.reason), ['founder-go', 'founder-cutover', 'release-order']);
    assert.throws(() => normalizeHoldLabel('   '), PermanentFactoryError);
    const body = renderWorkItemBody({
      body: 'Summary.', ownedPaths: ['src/adapters/**', './src/cli.ts'],
      doneCondition: 'Green', verification: 'bun run test:unit',
    });
    assert.deepEqual(parseOwnedPaths(`${body}\n\`\`\`md\n## Owned Paths\n- \`ignored/x.ts\`\n\`\`\``), ['src/adapters/**', 'src/cli.ts']);
    assert.deepEqual(parseOwnedPaths('## Owned Paths\n- src/foo/** — notes'), ['src/foo/**']);
    assert.equal(matchesOwnedPathPattern('src/adapters/sub/a.ts', 'src/adapters/**'), true);
    assert.equal(matchesOwnedPathPattern('src/cli.ts', 'src/adapters/**'), false);
    assert.equal(matchesOwnedPathPattern('src/a/b/c.ts', 'src/**/*.ts'), true);
    assert.equal(matchesOwnedPathPattern('src/adapters/x.ts', 'src/adapters'), true);
    assert.equal(matchesOwnedPathPattern('src/adapters-extra/x.ts', 'src/adapters'), false);
    assert.equal(ownedPathPatternsOverlap('src/adapters/**', 'src/adapters/github.ts'), true);
    assert.equal(ownedPathPatternsOverlap('src/a/**', 'src/b/**'), false);
    assert.equal(ownedPathPatternsOverlap('src/*.ts', 'src/*.rs'), false);
    assert.equal(ownedPathPatternsOverlap('src/**/foo.ts', 'src/sub/**'), true);
  });

  it('computes frontier, disjointness, recursive L0->L3 rollups, critical path, bottlenecks, and cycle safety', () => {
    const snapshot: WorkGraphSnapshot = {
      provider: 'in-memory', scope: { project: 'acme/app', rootId: '1' },
      items: [
        mkItem({ id: '1', title: 'L0', childIds: ['2', '9'] }),
        mkItem({ id: '2', title: 'L1', parentId: '1', childIds: ['3', '10'] }),
        mkItem({ id: '3', title: 'L2', parentId: '2', childIds: ['4', '5', '6', '7', '8'] }),
        mkItem({ id: '4', title: 'Ready Impact', parentId: '3', body: '## Owned Paths\n- `src/clean/**`', blockedBy: [{ id: '11', state: 'closed' }], blocking: [{ id: '6', state: 'open' }, { id: '7', state: 'open' }] }),
        mkItem({ id: '5', title: 'Ready Conflict', parentId: '3', body: '## Owned Paths\n- `src/hot/**`' }),
        mkItem({ id: '6', title: 'Blocked Mid', parentId: '3', blockedBy: [{ id: '4', state: 'open' }], blocking: [{ id: '7', state: 'open' }] }),
        mkItem({ id: '7', title: 'Blocked Tail', parentId: '3', blockedBy: [{ id: '6', state: 'open' }] }),
        mkItem({ id: '8', title: 'Held Cutover', parentId: '3', labels: ['hold: founder-cutover'] }),
        mkItem({ id: '9', title: 'Closable', parentId: '1', childIds: ['11'] }),
        mkItem({ id: '10', title: 'Active', parentId: '2' }),
        mkItem({ id: '11', title: 'Done', parentId: '9', state: 'closed' }),
      ],
      activeChanges: [{ id: '50', title: 'WIP', isDraft: false, status: 'RUNNING', linkedItemIds: ['10'], touchedPaths: ['src/hot/engine.ts'] }],
    };
    const frontier = computeFrontierView(snapshot);
    assert.deepEqual(
      frontier.ready.map((r) => [r.id, r.disjointStatus, r.conflictingChanges, r.isLoose]),
      [['4', 'disjoint', [], false], ['5', 'conflict', ['50'], true]],
    );
    assert.deepEqual(computeFrontierView(snapshot, { disjointOnly: true }).ready.map((r) => r.id), ['4']);
    assert.deepEqual(frontier.unlinked.map((u) => u.id), ['5']);
    assert.deepEqual(
      [frontier.holds.map((h) => h.id), frontier.active.map((a) => a.id), frontier.activeItems.map((a) => a.id), frontier.blocked.map((b) => b.id)],
      [['8'], ['50'], ['10'], ['6', '7']],
    );
    assert.deepEqual([frontier.epics.find((e) => e.id === '9')?.readyToClose, frontier.epics.find((e) => e.id === '1')?.readyToClose], [true, false]);

    const rollup = computeRollupView(snapshot);
    const l0 = rollup.epics.find((e) => e.id === '1');
    assert.deepEqual([l0?.totalLeaves, l0?.doneLeaves, l0?.activeLeaves, l0?.readyLeaves, l0?.blockedLeaves, l0?.heldLeaves, l0?.percentComplete, l0?.readyToClose], [7, 1, 1, 2, 2, 1, 14, false]);
    assert.deepEqual([rollup.epics.find((e) => e.id === '3')?.depth, rollup.epics.find((e) => e.id === '9')?.readyToClose], [2, true]);
    assert.deepEqual(rollup.criticalPath.map((n) => n.id), ['4', '6', '7']);
    assert.deepEqual(rollup.topBottlenecks.map((b) => [b.id, b.transitiveUnblocks]), [['4', 2], ['6', 1]]);

    const cyclic = computeRollupView({
      provider: 'in-memory', scope: { project: 'acme/cyclic' }, activeChanges: [],
      items: [
        mkItem({ id: '1', title: 'A', parentId: '2', childIds: ['2', '3'] }),
        mkItem({ id: '2', title: 'B', parentId: '1', childIds: ['1'] }),
        mkItem({ id: '3', title: 'R', parentId: '1', blocking: [{ id: '4', state: 'open' }] }),
        mkItem({ id: '4', title: 'C1', blockedBy: [{ id: '3', state: 'open' }, { id: '5', state: 'open' }], blocking: [{ id: '5', state: 'open' }] }),
        mkItem({ id: '5', title: 'C2', blockedBy: [{ id: '4', state: 'open' }], blocking: [{ id: '4', state: 'open' }] }),
      ],
    });
    assert.deepEqual([cyclic.epics.find((e) => e.id === '1')?.readyLeaves, cyclic.criticalPath.map((n) => n.id)], [1, ['3', '4', '5']]);
  });
});

describe('GithubWorkGraphAdapter & stateless CLI', () => {
  it('maps 2-pass GraphQL repo & epic snapshots including PR status, same-repo refs, and review marker', async () => {
    const calls: string[] = [];
    const transport: GithubGraphqlTransport = {
      async query<T>(graphql: string, variables: GraphqlVariables, schema: z.ZodType<T>, label: string): Promise<T> {
        calls.push(label);
        if (graphql.includes('$epicNumber')) {
          assert.equal(variables['epicNumber'], 100);
          assert.ok(!graphql.includes('timelineItems') && !graphql.includes('projectItems'), 'Pass 1 must stay lean');
          return schema.parse({ repository: {
            issue: gqlIssue(100, 'Root Epic', {
              subIssuesSummary: { total: 1, completed: 0, percentCompleted: 0 },
              subIssues: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [gqlIssue(101, 'Child', { body: '## Owned Paths\n- `src/a.ts`', parent: { number: 100 } })] },
            }),
            pullRequests: { pageInfo: { hasNextPage: false }, nodes: [
              { number: 200, title: 'Fix #101', body: 'Refs acme/app#101 and Refs other/repo#999', isDraft: false, reviewDecision: null, closingIssuesReferences: { nodes: [] }, statusCheckRollup: { state: 'SUCCESS', contexts: { nodes: [{ __typename: 'CheckRun', name: 'ci', status: 'COMPLETED', conclusion: 'SUCCESS' }] } }, files: { nodes: [{ path: 'src/a.ts' }] }, comments: { nodes: [{ body: `${REVIEW_COMMENT_MARKER}\n## Badmachines Code Review Pass — **ACTION REQUIRED**\n\n- **Summary:** Missing guard\n\n### Findings (2)` }] } },
              { number: 201, title: 'Broken CI', body: 'Closes #101', isDraft: false, reviewDecision: null, closingIssuesReferences: { nodes: [{ number: 101, repository: { nameWithOwner: 'acme/app' } }] }, statusCheckRollup: { state: 'FAILURE', contexts: { nodes: [{ __typename: 'CheckRun', name: 'ci', status: 'COMPLETED', conclusion: 'FAILURE' }] } }, files: { nodes: [{ path: 'src/b.ts' }] }, comments: { nodes: [] } },
            ] },
          } });
        }
        if (graphql.includes('closedByPullRequestsReferences')) {
          return schema.parse({ nodes: [] });
        }
        return schema.parse({ repository: {
          issues: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [gqlIssue(10, 'Done Epic', { subIssuesSummary: { total: 2, completed: 2, percentCompleted: 100 } })] },
          pullRequests: { pageInfo: { hasNextPage: false }, nodes: [] },
        } });
      },
    };
    const adapter = new GithubWorkGraphAdapter(transport);
    const epicSnap = await adapter.fetchSnapshot({ project: 'acme/app', rootId: '100' });
    assert.equal(calls.length, 2);
    assert.deepEqual(epicSnap.activeChanges.map((p) => [p.id, p.status, p.linkedItemIds]), [['200', 'ACTION_REQUIRED', ['101']], ['201', 'FAILING', ['101']]]);
    assert.match(epicSnap.activeChanges[0]?.reviewSummary ?? '', /ACTION REQUIRED — 2 finding\(s\) — Missing guard/);
    const repoSnap = await adapter.fetchSnapshot({ project: 'acme/app' });
    assert.deepEqual([computeFrontierView(repoSnap).epics[0]?.readyToClose, computeRollupView(repoSnap).epics[0]?.readyToClose], [true, true]);
  });

  it('executes large-epic 2-pass fetch with paginated subIssues and bounded Pass-2 nodes(ids) chunks', async () => {
    const enrichChunkSizes: number[] = [];
    const subIssueBatches: number[] = [];
    const page1Nodes = Array.from({ length: 50 }, (_, idx) => gqlIssue(1000 + idx, `Task ${idx}`, {
      parent: { number: 2057 },
      state: idx < 45 ? 'OPEN' : 'CLOSED',
      ...(idx === 0 ? { subIssuesSummary: { total: 2, completed: 1, percentCompleted: 50 } } : {}),
    }));
    const page2Nodes = Array.from({ length: 40 }, (_, idx) => gqlIssue(1050 + idx, `Task ${50 + idx}`, {
      parent: { number: 2057 },
      state: idx < 30 ? 'OPEN' : 'CLOSED',
    }));
    const transport: GithubGraphqlTransport = {
      async query<T>(graphql: string, variables: GraphqlVariables, schema: z.ZodType<T>): Promise<T> {
        if (graphql.includes('$epicNumber')) {
          assert.ok(!graphql.includes('projectItems') && !graphql.includes('timelineItems') && !graphql.includes('closedByPullRequestsReferences'));
          return schema.parse({ repository: {
            issue: gqlIssue(2057, 'Mega Epic', {
              subIssuesSummary: { total: 90, completed: 15, percentCompleted: 17 },
              subIssues: { pageInfo: { hasNextPage: true, endCursor: 'SUB_P1' }, nodes: page1Nodes },
            }),
            pullRequests: { pageInfo: { hasNextPage: false }, nodes: [] },
          } });
        }
        if (graphql.includes('node(id: $id)')) {
          assert.equal(variables['after'], 'SUB_P1');
          return schema.parse({ node: { __typename: 'Issue', id: 'I_2057', subIssues: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: page2Nodes } } });
        }
        if (graphql.includes('nodes(ids: $ids)') && graphql.includes('subIssues(first: 100)')) {
          const ids = Array.isArray(variables['ids']) ? variables['ids'] : [];
          subIssueBatches.push(ids.length);
          return schema.parse({ nodes: [{ __typename: 'Issue', id: 'I_1000', subIssues: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [
            gqlIssue(2001, 'Sub Leaf Open', { parent: { number: 1000 } }),
            gqlIssue(2002, 'Sub Leaf Done', { parent: { number: 1000 }, state: 'CLOSED' }),
          ] } }] });
        }
        if (graphql.includes('closedByPullRequestsReferences')) {
          const ids = Array.isArray(variables['ids']) ? variables['ids'] : [];
          enrichChunkSizes.push(ids.length);
          return schema.parse({ nodes: ids.map((id) => ({
            __typename: 'Issue', id: String(id),
            projectItems: id === 'I_2001' ? statusField('In Progress') : { nodes: [] },
            closedByPullRequestsReferences: { nodes: [] }, timelineItems: { nodes: [] },
          })) });
        }
        throw new Error(`Unexpected GraphQL query: ${graphql.slice(0, 80)}`);
      },
    };
    const snap = await new GithubWorkGraphAdapter(transport).fetchSnapshot({ project: 'acme/app', rootId: '2057' });
    assert.equal(snap.items.length, 93);
    assert.equal(snap.truncated, false);
    assert.deepEqual(subIssueBatches, [1]);
    // 1 root + 45 page1 open + 30 page2 open + 1 grandchild open = 77 open issues -> 3 bounded chunks (35, 35, 7)
    assert.deepEqual(enrichChunkSizes, [35, 35, 7]);
    assert.equal(enrichChunkSizes.every((n) => n <= 35), true);
    assert.deepEqual(computeFrontierView(snap).activeItems.map((a) => a.id), ['2001']);
  });

  it('executes createWorkItem (--blocks, cross-repo refs, unknown ProjectV2 fields) and non-destructive post-create errors', async () => {
    const ops: string[] = [];
    const blockedByMutations: { readonly issueId: string; readonly blockingIssueId: string }[] = [];
    const transport: GithubGraphqlTransport = {
      async query<T>(graphql: string, variables: GraphqlVariables, schema: z.ZodType<T>, label: string): Promise<T> {
        ops.push(label);
        if (graphql.includes('createIssue(')) {
          if (variables['title'] === 'Add DAG') {
            assert.ok(typeof variables['body'] === 'string' && /## Owned Paths\n- `src\/x\/\*\*`/.test(variables['body']));
          }
          return schema.parse({ createIssue: { issue: { id: 'I_new', number: 55, url: 'https://github.com/acme/app/issues/55' } } });
        }
        if (graphql.includes('addBlockedBy(')) {
          blockedByMutations.push({ issueId: strVar(variables, 'issueId'), blockingIssueId: strVar(variables, 'blockingIssueId') });
          return schema.parse({ ack: { clientMutationId: null } });
        }
        if (graphql.includes('addSubIssue(') || graphql.includes('addLabelsToLabelable(') || graphql.includes('updateProjectV2ItemFieldValue(')) {
          return schema.parse({ ack: { clientMutationId: null } });
        }
        if (graphql.includes('label(name:')) { return schema.parse({ repository: { label: null } }); }
        if (graphql.includes('createLabel(')) { return schema.parse({ createLabel: { label: { id: 'L_hold' } } }); }
        if (graphql.includes('ProjectV2Meta')) {
          return schema.parse({ repository: { owner: { projectV2: { id: 'PVT_4', fields: { nodes: [
            {},
            { __typename: 'ProjectV2UnknownBuiltInField' },
            { __typename: 'ProjectV2SingleSelectField', id: 'F_pri', name: 'Priority', options: [{ id: 'OPT_hi', name: 'High' }] },
            { __typename: 'ProjectV2Field', id: 'F_theme', name: 'Theme', dataType: 'TEXT' },
          ] } } } } });
        }
        if (graphql.includes('addProjectV2ItemById(')) { return schema.parse({ addProjectV2ItemById: { item: { id: 'PVTI_1' } } }); }
        if (graphql.includes('issue(number:')) {
          const num = typeof variables['number'] === 'number' ? variables['number'] : 0;
          const repoSlug = `${strVar(variables, 'owner')}/${strVar(variables, 'name')}`;
          return schema.parse({ repository: { id: `R_${repoSlug}`, issue: { id: `I_${repoSlug}#${num}` } } });
        }
        return schema.parse({ repository: { id: 'R_1' } });
      },
    };
    const adapter = new GithubWorkGraphAdapter(transport);
    await assert.rejects(() => adapter.createWorkItem({ project: 'acme/app', title: 'Bad', fields: { Theme: 'X' } }), PermanentFactoryError);
    const created = await adapter.createWorkItem({
      project: 'acme/app', title: 'Add DAG', parentId: '10',
      blockedByIds: ['11', 'acme/evals#12'], blocksIds: ['6329', 'acme/evals#5248'],
      ownedPaths: ['src/x/**'], doneCondition: 'Green', verification: 'bun run test:unit',
      hold: 'founder-go', boardNumber: 4, fields: { Theme: 'REVIEW', Priority: 'High' },
    });
    assert.deepEqual(
      [created.id, created.blockedByIds, created.blocksIds, created.labelsApplied, created.fieldsUpdated],
      ['55', ['11', 'acme/evals#12'], ['6329', 'acme/evals#5248'], ['hold:founder-go'], ['Theme=REVIEW', 'Priority=High']],
    );
    assert.deepEqual(blockedByMutations, [
      { issueId: 'I_new', blockingIssueId: 'I_acme/app#11' },
      { issueId: 'I_new', blockingIssueId: 'I_acme/evals#12' },
      { issueId: 'I_acme/app#6329', blockingIssueId: 'I_new' },
      { issueId: 'I_acme/evals#5248', blockingIssueId: 'I_new' },
    ]);
    for (const [a, b] of [['createIssue', 'addSubIssue #10'], ['addSubIssue #10', 'addBlockedBy #11'], ['addBlockedBy acme/evals#12', 'addBlocks #6329'], ['addBlocks acme/evals#5248', 'addLabelsToLabelable'], ['addLabelsToLabelable', 'addProjectV2ItemById #4'], ['addProjectV2ItemById #4', 'updateProjectV2ItemFieldValue (Theme)']] as const) {
      assert.ok(ops.indexOf(a) < ops.indexOf(b), `expected ${a} before ${b}`);
    }
    assert.deepEqual(
      await adapter.linkWorkItem({ project: 'acme/app', id: '55', parentId: '10', blockedByIds: ['13'], blocksIds: ['acme/evals#99'], hold: 'hold: release-order' }),
      { id: '55', parentLinked: '10', blockedByLinked: ['13'], blocksLinked: ['acme/evals#99'], labelsApplied: ['hold: release-order'] },
    );

    // Non-destructive post-create reporting when a Project field lookup fails after createIssue succeeded
    await assert.rejects(
      () => adapter.createWorkItem({ project: 'acme/app', title: 'Partial', boardNumber: 4, fields: { NonExistent: 'Val' } }),
      (err: Error) => {
        assert.ok(err instanceof WorkItemPostCreateError);
        assert.equal(err.createdId, '55');
        assert.equal(err.createdUrl, 'https://github.com/acme/app/issues/55');
        assert.match(err.message, /#55.*https:\/\/github\.com\/acme\/app\/issues\/55.*NonExistent/);
        return true;
      },
    );
    let errJson = '';
    const cliCode = await runFactoryCli(
      ['tasks', 'new', '--repo', 'acme/app', '--title', 'Partial', '--project', '4', '--field', 'NonExistent=Val', '--json'],
      { writeStdout: () => undefined, writeStderr: (t) => { errJson += t; }, resolveWorkGraphPort: () => adapter },
    );
    assert.equal(cliCode, 1);
    assert.match(errJson, /"createdId": "55"[\s\S]*"createdUrl": "https:\/\/github\.com\/acme\/app\/issues\/55"/);
  });

  it('dispatches bmf queue (--rollup --disjoint --json), bmf issue create (--blocks), and bmf dag link (--blocks) via WorkGraphPort', async () => {
    const fakePort: WorkGraphPort = {
      provider: 'fake',
      async fetchSnapshot(scope) {
        return { provider: 'fake', scope, items: [mkItem({ id: '1', title: 'Epic', childIds: ['2'] }), mkItem({ id: '2', title: 'Leaf', parentId: '1', body: '## Owned Paths\n- `src/a.ts`' })], activeChanges: [] };
      },
      async createWorkItem(input) {
        return { id: '99', url: 'https://example.test/99', ...(input.parentId === undefined ? {} : { parentId: input.parentId }), blockedByIds: input.blockedByIds ?? [], blocksIds: input.blocksIds ?? [], labelsApplied: input.hold === undefined ? [] : [`hold:${input.hold}`], fieldsUpdated: Object.entries(input.fields ?? {}).map(([k, v]) => `${k}=${v}`) };
      },
      async linkWorkItem(input) {
        return { id: input.id, ...(input.parentId === undefined ? {} : { parentLinked: input.parentId }), blockedByLinked: input.blockedByIds ?? [], blocksLinked: input.blocksIds ?? [], labelsApplied: input.hold === undefined ? [] : [`hold:${input.hold}`] };
      },
    };
    const run = async (argv: readonly string[]): Promise<{ code: number; out: string; err: string }> => {
      let out = '';
      let err = '';
      const code = await runFactoryCli(argv, { writeStdout: (t) => { out += t; }, writeStderr: (t) => { err += t; }, resolveWorkGraphPort: () => fakePort });
      return { code, out, err };
    };
    const qText = await run(['tasks', '--provider', 'fake', '--repo', 'acme/app', '--rollup', '--disjoint']);
    assert.equal(qText.code, 0, qText.err);
    assert.match(qText.out, /Tasks · acme\/app[\s\S]*#1\s+0\/1 \(0%\)[\s\S]*Ready \(1\)[\s\S]*\[disjoint\] \[loose\][\s\S]*Unlinked \(1\)[\s\S]*Critical path/);
    assert.match((await run(['tasks', 'list', '--provider', 'fake', '--repo', 'acme/app', '--epic', '1', '--rollup', '--json'])).out, /"criticalPath"/);
    assert.match((await run(['tasks', 'new', '--provider', 'fake', '--repo', 'acme/app', '--title', 'New', '--parent', '1', '--blocked-by', '2,3', '--blocks', '4,acme/evals#5', '--paths', 'src/a/**', '--hold', 'founder-go', '--project', '4', '--field', 'Theme=REVIEW', '--field', 'Priority=High', '--json'])).out, /"blocksIds": \[\s*"4",\s*"acme\/evals#5"\s*\]/);
    assert.equal((await run(['tasks', 'new', '--provider', 'fake', '--repo', 'acme/app', '--title', 'Bad', '--field', 'Theme=REVIEW'])).code, 1);
    assert.match((await run(['tasks', 'link', '2', '--provider', 'fake', '--repo', 'acme/app', '--blocks', '6329,acme/evals#5248', '--json'])).out, /"blocksLinked": \[\s*"6329",\s*"acme\/evals#5248"\s*\]/);
  });

  it('enforces fail-closed paths-unset, peer ready conflicts, UNLINKED loose bucket, and held child-epic rollup accounting', () => {
    const snapshot: WorkGraphSnapshot = {
      provider: 'in-memory', scope: { project: 'acme/app', rootId: '6249' }, activeChanges: [],
      items: [
        mkItem({ id: '6249', title: 'Parent Epic', childIds: ['6250', '6251', '6252', '6253', '6254', '6264'] }),
        mkItem({ id: '6250', title: 'High Priority Owned', parentId: '6249', body: '## Owned Paths\n- `src/core/**`', blocking: [{ id: '6254', state: 'open' }] }),
        mkItem({ id: '6251', title: 'Overlaps Higher Ready', parentId: '6249', body: '## Owned Paths\n- `src/core/engine.ts`', blocking: [{ id: '6254', state: 'open' }] }),
        mkItem({ id: '6252', title: 'Missing Owned Paths', parentId: '6249', body: 'No paths declared' }),
        mkItem({ id: '6253', title: 'Terminal Milestone', parentId: '6249', labels: ['milestone'], body: '## Owned Paths\n- `docs/release.md`' }),
        mkItem({ id: '6254', title: 'Downstream Task', parentId: '6249', blockedBy: [{ id: '6250', state: 'open' }, { id: '6251', state: 'open' }] }),
        mkItem({ id: '6264', title: 'Held Child Epic', parentId: '6249', labels: ['hold:founder-go'], childIds: ['6265'] }),
        mkItem({ id: '6265', title: 'Completed Subtask', parentId: '6264', state: 'closed' }),
      ],
    };
    const frontier = computeFrontierView(snapshot);
    assert.deepEqual(frontier.ready.map((r) => [r.id, r.disjointStatus, r.conflictingItems, r.isLoose]), [['6250', 'disjoint', [], false], ['6251', 'conflict', ['6250'], false], ['6252', 'paths-unset', [], true], ['6253', 'disjoint', [], false]]);
    const disjointOnly = computeFrontierView(snapshot, { disjointOnly: true });
    assert.deepEqual([disjointOnly.ready.map((r) => r.id), disjointOnly.unlinked.map((u) => u.id), frontier.holds.map((h) => h.id)], [['6250', '6253'], ['6252'], ['6264']]);
    const rollup = computeRollupView(snapshot);
    const parentRollup = rollup.epics.find((e) => e.id === '6249');
    const childRollup = rollup.epics.find((e) => e.id === '6264');
    assert.deepEqual([parentRollup?.heldLeaves, parentRollup?.totalLeaves, childRollup?.heldLeaves, childRollup?.readyToClose], [1, 6, 1, false]);
    const report = formatTasksReport(frontier, rollup);
    for (const pat of [
      /#6249 1\/6 \(17%\) \[ready=4 active=0 blocked=1 held=1\]/,
      /#6250 \[code:ready\] blocks=1 \[disjoint\] High Priority Owned \| next: Claim and start implementation/,
      /#6251 \[code:ready\] blocks=1 \[conflicts: #6250\]/,
      /#6252 \[code:ready\] blocks=0 \[paths-unset\] \[loose\]/,
      /#6253 \[code:ready\] blocks=0 \[disjoint\] Terminal Milestone/,
      /UNLINKED \(1\)\n  #6252 \[code:ready\] blocks=0 \[paths-unset\] \[loose\]/,
    ]) {
      assert.match(report, pat);
    }
  });

  it('detects active signals, MERGED-NOT-VERIFIED open issues via lifecycle states, cross-epic critical paths, and repo-wide pagination', async () => {
    const enrichById: Readonly<Record<string, MockGqlEnrich>> = {
      I_6249: { __typename: 'Issue', id: 'I_6249', timelineItems: { nodes: [{ __typename: 'CrossReferencedEvent', source: { __typename: 'PullRequest', number: 699, title: 'Refs Epic', state: 'MERGED', repository: { nameWithOwner: 'acme/app' } } }] } },
      I_6350: { __typename: 'Issue', id: 'I_6350', projectItems: statusField('In Progress'), closedByPullRequestsReferences: { nodes: [{ number: 702, title: 'Closing PR', state: 'OPEN', repository: { nameWithOwner: 'acme/app' } }] } },
      I_6351: { __typename: 'Issue', id: 'I_6351', timelineItems: { nodes: [
        { __typename: 'CrossReferencedEvent', source: { __typename: 'PullRequest', number: 700, title: 'Merged Earlier', state: 'MERGED', repository: { nameWithOwner: 'acme/app' } } },
        { __typename: 'CrossReferencedEvent', source: { __typename: 'PullRequest', number: 701, title: 'Open WIP', state: 'OPEN', isDraft: true, repository: { nameWithOwner: 'acme/app' } } },
      ] } },
      I_6352: { __typename: 'Issue', id: 'I_6352', closedByPullRequestsReferences: { nodes: [{ number: 166, title: 'Merged Deploy Needed', state: 'MERGED', repository: { nameWithOwner: 'acme/app' } }] } },
      I_6353: { __typename: 'Issue', id: 'I_6353', projectItems: statusField('Todo') },
      I_6354: { __typename: 'Issue', id: 'I_6354', timelineItems: { nodes: [{ __typename: 'CrossReferencedEvent', source: { __typename: 'PullRequest', number: 167, title: 'Merged Still Open', state: 'MERGED', repository: { nameWithOwner: 'acme/app' } } }] } },
    };
    const transport: GithubGraphqlTransport = {
      async query<T>(graphql: string, variables: GraphqlVariables, schema: z.ZodType<T>): Promise<T> {
        if (graphql.includes('$epicNumber')) {
          return schema.parse({ repository: {
            issue: gqlIssue(6249, 'Scoped Epic', {
              subIssuesSummary: { total: 5, completed: 0, percentCompleted: 0 },
              subIssues: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [
                gqlIssue(6350, 'Project In Progress', { parent: { number: 6249 }, blocking: { nodes: [{ number: 6329, state: 'OPEN', title: 'External Gate' }] } }),
                gqlIssue(6351, 'Cross-Ref Open PR', { parent: { number: 6249 } }),
                gqlIssue(6352, 'Assigned Merged Unverified', { parent: { number: 6249 }, assignees: { nodes: [{ login: 'octocat' }] } }),
                gqlIssue(6353, 'Active Labelled', { parent: { number: 6249 }, labels: { nodes: [{ name: 'in-progress' }] } }),
                gqlIssue(6354, 'Ready Merged Unverified', { parent: { number: 6249 }, body: '## Owned Paths\n- `src/deploy/**`' }),
              ] },
            }),
            pullRequests: { pageInfo: { hasNextPage: false }, nodes: [] },
          } });
        }
        if (graphql.includes('closedByPullRequestsReferences')) {
          const ids = Array.isArray(variables['ids']) ? variables['ids'] : [];
          return schema.parse({ nodes: ids.map((id) => enrichById[String(id)] ?? { __typename: 'Issue', id: String(id) }) });
        }
        if (graphql.includes('ext_6329:')) {
          return schema.parse({ repository: { ext_6329: {
            number: 6329, title: 'External Gate', state: 'OPEN',
            blockedBy: { nodes: [{ number: 6350, state: 'OPEN', title: 'Project In Progress' }] },
            blocking: { nodes: [{ number: 5248, title: 'Release Milestone', state: 'OPEN', blockedBy: { nodes: [{ number: 6329, state: 'OPEN' }] }, blocking: { nodes: [] } }] },
          } } });
        }
        if (graphql.includes('$after')) {
          assert.equal(variables['after'], 'CUR_1');
          return schema.parse({ repository: { issues: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [
            gqlIssue(20, 'Epic B', { subIssuesSummary: { total: 1, completed: 0, percentCompleted: 0 } }),
            gqlIssue(21, 'Leaf B', { parent: { number: 20 }, body: '## Owned Paths\n- `src/b/**`' }),
          ] } } });
        }
        return schema.parse({ repository: {
          issues: { pageInfo: { hasNextPage: true, endCursor: 'CUR_1' }, nodes: [
            gqlIssue(10, 'Epic A', { subIssuesSummary: { total: 1, completed: 0, percentCompleted: 0 } }),
            gqlIssue(11, 'Leaf A', { parent: { number: 10 }, body: '## Owned Paths\n- `src/a/**`', blocking: { nodes: [{ number: 21, state: 'OPEN' }] } }),
          ] },
          pullRequests: { pageInfo: { hasNextPage: false }, nodes: [] },
        } });
      },
    };
    const adapter = new GithubWorkGraphAdapter(transport);
    const epicSnap = await adapter.fetchSnapshot({ project: 'acme/app', rootId: '6249' });
    const frontier = computeFrontierView(epicSnap);
    const rollup = computeRollupView(epicSnap);
    assert.deepEqual(frontier.ready, []);
    assert.deepEqual(frontier.activeItems.map((a) => [a.id, a.lifecycle.state, a.signals, a.mergedPrs ?? []]), [
      ['6350', 'reviewing', [{ source: 'open-pr', detail: '#702' }, { source: 'project-status', detail: 'In Progress' }], []],
      ['6351', 'active', [{ source: 'open-pr', detail: '#701' }], []],
      ['6353', 'active', [{ source: 'label', detail: 'in-progress' }], []],
    ]);
    assert.deepEqual(frontier.needsVerification.map((v) => [v.id, v.lifecycle.archetype, v.lifecycle.state, v.mergedPrs]), [
      ['6352', 'code', 'merged', ['166']],
      ['6354', 'code', 'merged', ['167']],
    ]);
    assert.deepEqual(frontier.blocked.map((b) => [b.id, b.external, b.openBlockedByIds]), [['6329', true, ['6350']], ['5248', true, ['6329']]]);
    assert.deepEqual(rollup.criticalPath.map((n) => [n.id, n.external ?? false]), [['6350', false], ['6329', true], ['5248', true]]);
    const report = formatTasksReport(frontier, rollup);
    for (const pat of [
      /READY \(0\)\n  \(none\)/,
      /NEEDS VERIFICATION \(2\)\n  #6352 \[code:merged\] \[merged-prs:#166\] Assigned Merged Unverified \| next: Verify merged PR\(s\) #166 and record verification receipt\n  #6354 \[code:merged\] \[merged-prs:#167\] Ready Merged Unverified \| next: Verify merged PR\(s\) #167 and record verification receipt/,
      /#6350 \(Project In Progress\) -> #6329 \[external\] \(External Gate\) -> #5248 \[external\] \(Release Milestone\)/,
    ]) {
      assert.match(report, pat);
    }
    let cliOut = '';
    const code = await runFactoryCli(['tasks', '--repo', 'acme/app', '--rollup', '--disjoint'], { writeStdout: (t) => { cliOut += t; }, writeStderr: () => undefined, resolveWorkGraphPort: () => adapter });
    assert.equal(code, 0);
    assert.match(cliOut, /#10\s+0\/1 \(0%\)\s+r=1 a=0 b=0 h=0\s+Epic A[\s\S]*#20\s+0\/1 \(0%\)\s+r=0 a=0 b=1 h=0\s+Epic B/);
  });

  it('federates multi-repo --repo a/b,c/d queue without ID collisions and links cross-repo edges & PRs', async () => {
    const transport: GithubGraphqlTransport = {
      async query<T>(graphql: string, variables: GraphqlVariables, schema: z.ZodType<T>): Promise<T> {
        if (graphql.includes('closedByPullRequestsReferences')) {
          return schema.parse({ nodes: [] });
        }
        const slug = `${strVar(variables, 'owner')}/${strVar(variables, 'name')}`;
        if (slug === 'acme/app') {
          return schema.parse({ repository: {
            issues: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [
              gqlIssue(10, 'App Task #10', {
                repository: { nameWithOwner: 'acme/app' },
                body: '## Owned Paths\n- `src/app/**`',
                blocking: { nodes: [{ number: 10, state: 'OPEN', title: 'Evals Task #10', repository: { nameWithOwner: 'acme/evals' } }] },
              }),
            ] },
            pullRequests: { pageInfo: { hasNextPage: false }, nodes: [] },
          } });
        }
        return schema.parse({ repository: {
          issues: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [
            gqlIssue(10, 'Evals Task #10', {
              id: 'I_evals_10', repository: { nameWithOwner: 'acme/evals' },
              blockedBy: { nodes: [{ number: 10, state: 'OPEN', title: 'App Task #10', repository: { nameWithOwner: 'acme/app' } }] },
            }),
          ] },
          pullRequests: { pageInfo: { hasNextPage: false }, nodes: [
            { number: 42, title: 'Cross-repo PR', body: 'Refs acme/app#10', isDraft: false, reviewDecision: null, closingIssuesReferences: { nodes: [] }, statusCheckRollup: { state: 'SUCCESS', contexts: { nodes: [] } }, files: { nodes: [{ path: 'evals/run.ts' }] }, comments: { nodes: [] } },
          ] },
        } });
      },
    };
    const adapter = new GithubWorkGraphAdapter(transport);
    let out = '';
    const code = await runFactoryCli(
      ['tasks', '--repo', 'acme/app,acme/evals', '--rollup'],
      { writeStdout: (t) => { out += t; }, writeStderr: () => undefined, resolveWorkGraphPort: () => adapter },
    );
    assert.equal(code, 0);
    for (const pat of [
      /Tasks · acme\/app, acme\/evals/,
      /0 ready · 1 active · 1 blocked/,
      /Active \(1\)[\s\S]*acme\/app#10\s+ACTIVE\s+App Task #10\s+· PR acme\/evals#42 \[GREEN\]/,
      /Blocked \(1\)[\s\S]*acme\/evals#10\s+BLOCKED\s+by acme\/app#10\s+Evals Task #10/,
      /Critical path[\s\S]*acme\/app#10 \(App Task #10\) → acme\/evals#10 \(Evals Task #10\)/,
    ]) {
      assert.match(out, pat);
    }
  });

  it('parses/serializes state-qualified DAG edges and unblocks @merged, @verified, and @done dependents progressively', () => {
    assert.deepEqual(parseQualifiedWorkItemRef('#6368@merged'), { id: '6368', targetState: 'merged' });
    assert.deepEqual(parseQualifiedWorkItemRef('acme/app#6368@verified'), { id: 'acme/app#6368', targetState: 'verified' });
    assert.deepEqual(parseQualifiedWorkItemRef('6368'), { id: '6368', targetState: 'done' });
    assert.throws(() => parseQualifiedWorkItemRef('#6368@invalid'), PermanentFactoryError);
    assert.equal(formatQualifiedWorkItemRef('6368', 'merged'), '#6368@merged');
    assert.equal(formatQualifiedWorkItemRef('acme/app#6368', 'verified'), 'acme/app#6368@verified');
    assert.equal(formatQualifiedWorkItemRef('6368', 'done'), '#6368');

    const body = renderWorkItemBody({
      archetype: 'eval_gated',
      body: 'Core engine change.',
      ownedPaths: ['src/engine/**'],
      blockedBy: ['#6300@merged', '6301'],
      blocks: ['#6329@merged', 'acme/release#5248@verified'],
    });
    assert.match(body, /^archetype: eval_gated\n\nCore engine change\./);
    assert.match(body, /## Dependencies\n- blockedBy: #6300@merged\n- blocks: #6329@merged, acme\/release#5248@verified/);
    assert.deepEqual(parseQualifiedDependencies(`${body}\n\`\`\`md\nblockedBy: #9999@merged\n\`\`\``), {
      blockedBy: [{ id: '6300', targetState: 'merged' }],
      blocks: [
        { id: '6329', targetState: 'merged' },
        { id: 'acme/release#5248', targetState: 'verified' },
      ],
    });
    const upserted = upsertQualifiedDependenciesInBody('Initial body', {
      blockedBy: ['#6368@merged'],
      blocks: ['acme/evals#5248@verified'],
    });
    assert.equal(
      upserted,
      'Initial body\n\n## Dependencies\n- blockedBy: #6368@merged\n- blocks: acme/evals#5248@verified',
    );

    const buildStageSnapshot = (upstream: WorkItem, changes: WorkGraphSnapshot['activeChanges'] = []): WorkGraphSnapshot => ({
      provider: 'in-memory',
      scope: { project: 'acme/app', rootId: '6249' },
      activeChanges: changes,
      items: [
        mkItem({ id: '6249', title: 'Release Epic', childIds: ['6368', '6329', '5248', '5249'] }),
        upstream,
        mkItem({
          id: '6329', title: 'Follow-up Code Slice', parentId: '6249',
          body: '## Owned Paths\n- `src/model/**`\n\n## Dependencies\n- blockedBy: #6368@merged',
          blockedBy: [{ id: '6368', state: upstream.state }],
        }),
        mkItem({
          id: '5248', title: 'Eval Release Gate', parentId: '6249',
          body: '## Owned Paths\n- `docs/release.md`',
          blockedBy: [{ id: '6368', state: upstream.state, targetState: 'verified' }],
        }),
        mkItem({
          id: '5249', title: 'Post-Close Cleanup', parentId: '6249',
          body: '## Owned Paths\n- `scripts/cleanup.ts`',
          blockedBy: [{ id: '6368', state: upstream.state }],
        }),
      ],
    });

    // Stage 1: #6368 is reviewing (PR open, not merged) -> all 3 downstream blocked
    const stage1 = buildStageSnapshot(
      mkItem({ id: '6368', title: 'Eval-Gated Core', parentId: '6249', body: 'archetype: eval_gated' }),
      [{ id: '700', title: 'Core PR', isDraft: false, status: 'GREEN', linkedItemIds: ['6368'], touchedPaths: ['src/core.ts'] }],
    );
    const f1 = computeFrontierView(stage1);
    assert.deepEqual(f1.activeItems.map((a) => [a.id, a.lifecycle.archetype, a.lifecycle.state]), [['6368', 'eval_gated', 'reviewing']]);
    assert.deepEqual(
      f1.blocked.map((b) => [b.id, b.openBlockers.map((r) => formatQualifiedWorkItemRef(r.id, r.targetState))]),
      [['5248', ['#6368@verified']], ['5249', ['#6368']], ['6329', ['#6368@merged']]],
    );
    const report1 = formatTasksReport(f1);
    assert.match(report1, /#6329 \[code:blocked\] by=#6368@merged/);
    assert.match(report1, /#5248 \[code:blocked\] by=#6368@verified/);
    assert.match(report1, /#5249 \[code:blocked\] by=#6368 /);

    // Stage 2: PR #700 merges, #6368 stays OPEN -> awaiting_preflight; #6329 (@merged) unblocks immediately while #5248 (@verified) and #5249 (@done) stay blocked!
    const stage2 = buildStageSnapshot(
      mkItem({ id: '6368', title: 'Eval-Gated Core', parentId: '6249', body: 'archetype: eval_gated', mergedPrs: ['700'] }),
    );
    const f2 = computeFrontierView(stage2);
    assert.deepEqual(f2.ready.map((r) => r.id), ['6329']);
    assert.deepEqual(f2.needsVerification.map((v) => [v.id, v.lifecycle.archetype, v.lifecycle.state]), [['6368', 'eval_gated', 'awaiting_preflight']]);
    assert.deepEqual(f2.blocked.map((b) => [b.id, b.openBlockers[0]?.targetState]), [['5248', 'verified'], ['5249', 'done']]);
    const trans1to2 = computeSnapshotTransitions(stage1, stage2);
    assert.deepEqual(
      trans1to2.map((e) => [e.itemId, e.type, e.newlySatisfiedTargets]),
      [
        ['6329', 'lifecycle.work_unblocked', []],
        ['6368', 'lifecycle.preflight_required', ['merged']],
      ],
    );

    // Stage 3: Premature GitHub close on PR merge without receipts does NOT satisfy @verified/@done!
    const stage3Premature = buildStageSnapshot(
      mkItem({ id: '6368', title: 'Eval-Gated Core', parentId: '6249', state: 'closed', body: 'archetype: eval_gated', mergedPrs: ['700'] }),
    );
    const f3 = computeFrontierView(stage3Premature);
    assert.deepEqual(f3.needsVerification.map((v) => [v.id, v.lifecycle.state]), [['6368', 'awaiting_preflight']]);
    assert.deepEqual(f3.blocked.map((b) => b.id), ['5248', '5249']);
    assert.equal(f3.epics[0]?.readyToClose, false);

    // Stage 4: Preflight + eval receipts arrive while #6368 is still OPEN -> eval_gated:verified; #5248 (@verified) unblocks, #5249 (@done) stays blocked!
    const stage4Verified = buildStageSnapshot(
      mkItem({
        id: '6368', title: 'Eval-Gated Core', parentId: '6249', mergedPrs: ['700'],
        body: 'archetype: eval_gated\nreceipt: preflight=passed ref=gate-0+4\nreceipt: eval=passed ref=screen10-win',
      }),
    );
    const f4 = computeFrontierView(stage4Verified);
    assert.deepEqual(f4.ready.map((r) => r.id).toSorted(), ['5248', '6329']);
    assert.deepEqual(f4.blocked.map((b) => b.id), ['5249']);
    assert.deepEqual(f4.needsVerification.map((v) => [v.id, v.lifecycle.state, v.lifecycle.nextAction.kind]), [['6368', 'verified', 'close_issue']]);
    const trans2to4 = computeSnapshotTransitions(stage2, stage4Verified);
    assert.deepEqual(
      trans2to4.map((e) => [e.itemId, e.type, e.newlySatisfiedTargets]),
      [
        ['5248', 'lifecycle.work_unblocked', []],
        ['6368', 'lifecycle.verified', ['verified']],
      ],
    );

    // Stage 5: #6368 closed WITH receipts -> eval_gated:done; #5249 (@done) unblocks!
    const stage5Done = buildStageSnapshot(
      mkItem({
        id: '6368', title: 'Eval-Gated Core', parentId: '6249', state: 'closed', mergedPrs: ['700'],
        body: 'archetype: eval_gated\nreceipt: preflight=passed ref=gate-0+4\nreceipt: eval=passed ref=screen10-win',
      }),
    );
    const f5 = computeFrontierView(stage5Done);
    assert.deepEqual(f5.ready.map((r) => r.id).toSorted(), ['5248', '5249', '6329']);
    assert.deepEqual(f5.blocked, []);
    assert.deepEqual(f5.needsVerification, []);
    const trans4to5 = computeSnapshotTransitions(stage4Verified, stage5Done);
    assert.deepEqual(
      trans4to5.map((e) => [e.itemId, e.type, e.newlySatisfiedTargets]),
      [
        ['5249', 'lifecycle.work_unblocked', []],
        ['6368', 'lifecycle.completed', ['done']],
      ],
    );
  });

  it('supports --archetype, qualified @merged/@verified edges in GithubWorkGraphAdapter + CLI, and comment receipt hydration', async () => {
    const createdBodies: string[] = [];
    const updatedBodies: string[] = [];
    const transport: GithubGraphqlTransport = {
      async query<T>(graphql: string, variables: GraphqlVariables, schema: z.ZodType<T>): Promise<T> {
        if (graphql.includes('createIssue(')) {
          createdBodies.push(strVar(variables, 'body'));
          return schema.parse({ createIssue: { issue: { id: 'I_70', number: 70, url: 'https://github.com/acme/app/issues/70' } } });
        }
        if (graphql.includes('updateIssue(')) {
          updatedBodies.push(strVar(variables, 'body'));
          return schema.parse({ ack: { clientMutationId: null } });
        }
        if (graphql.includes('addBlockedBy(') || graphql.includes('addLabelsToLabelable(')) {
          return schema.parse({ ack: { clientMutationId: null } });
        }
        if (graphql.includes('label(name:')) { return schema.parse({ repository: { label: null } }); }
        if (graphql.includes('createLabel(')) { return schema.parse({ createLabel: { label: { id: `L_${strVar(variables, 'name')}` } } }); }
        if (graphql.includes('issue(number:')) {
          const num = typeof variables['number'] === 'number' ? variables['number'] : 0;
          return schema.parse({ repository: { id: 'R_1', issue: { id: `I_${num}`, body: 'Existing description' } } });
        }
        if (graphql.includes('closedByPullRequestsReferences')) {
          return schema.parse({ nodes: [{
            __typename: 'Issue', id: 'I_70',
            closedByPullRequestsReferences: { nodes: [{ number: 700, title: 'Impl', state: 'MERGED', repository: { nameWithOwner: 'acme/app' } }] },
            comments: { nodes: [
              { body: 'receipt: preflight=passed ref=gate-0+4' },
              { body: '<!-- factory-receipt: kind=eval status=passed ref=screen10 -->' },
            ] },
          }] });
        }
        if (graphql.includes('issues(first: 100')) {
          return schema.parse({ repository: {
            issues: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [
              gqlIssue(70, 'Eval Feature', {
                labels: { nodes: [{ name: 'archetype:eval_gated' }] },
                blocking: { nodes: [{ number: 71, state: 'OPEN', title: 'Release Gate' }] },
                body: 'archetype: eval_gated\n\n## Dependencies\n- blocks: #71@verified',
              }),
              gqlIssue(71, 'Release Gate', {
                body: '## Owned Paths\n- `docs/release.md`',
                blockedBy: { nodes: [{ number: 70, state: 'OPEN', title: 'Eval Feature' }] },
              }),
            ] },
            pullRequests: { pageInfo: { hasNextPage: false }, nodes: [] },
          } });
        }
        return schema.parse({ repository: { id: 'R_1' } });
      },
    };
    const adapter = new GithubWorkGraphAdapter(transport);
    let out = '';
    let err = '';
    const createCode = await runFactoryCli(
      [
        'tasks', 'new', '--repo', 'acme/app', '--title', 'Eval Feature',
        '--archetype', 'eval_gated', '--blocked-by', '6368@merged', '--blocks', 'acme/evals#5248@verified', '--json',
      ],
      { writeStdout: (t) => { out += t; }, writeStderr: (t) => { err += t; }, resolveWorkGraphPort: () => adapter },
    );
    assert.equal(createCode, 0, err);
    assert.match(out, /"blockedByIds": \[\s*"6368@merged"\s*\]/);
    assert.match(out, /"blocksIds": \[\s*"acme\/evals#5248@verified"\s*\]/);
    assert.match(out, /"labelsApplied": \[\s*"archetype:eval_gated"\s*\]/);
    assert.match(createdBodies[0] ?? '', /^archetype: eval_gated[\s\S]*## Dependencies\n- blockedBy: #6368@merged\n- blocks: acme\/evals#5248@verified/);

    let linkOut = '';
    const linkCode = await runFactoryCli(
      ['tasks', 'link', '71', '--repo', 'acme/app', '--blocked-by', '70@verified', '--json'],
      { writeStdout: (t) => { linkOut += t; }, writeStderr: () => undefined, resolveWorkGraphPort: () => adapter },
    );
    assert.equal(linkCode, 0);
    assert.match(linkOut, /"blockedByLinked": \[\s*"70@verified"\s*\]/);
    assert.equal(updatedBodies[0], 'Existing description\n\n## Dependencies\n- blockedBy: #70@verified');

    // Hydrated comment receipts promote #70 to eval_gated:verified -> unblocks #71 (@verified) in tasks --json & text!
    let qJson = '';
    const qCode = await runFactoryCli(
      ['tasks', '--repo', 'acme/app', '--json'],
      { writeStdout: (t) => { qJson += t; }, writeStderr: () => undefined, resolveWorkGraphPort: () => adapter },
    );
    assert.equal(qCode, 0);
    assert.match(qJson, /"archetype": "eval_gated"[\s\S]*"state": "verified"/);
    assert.match(qJson, /"id": "71"[\s\S]*"state": "ready"/);

    // Fail-closed CLI validation for invalid --archetype, invalid @qualifier, and @qualifier on --parent
    const badArch = await runFactoryCli(
      ['tasks', 'new', '--repo', 'acme/app', '--title', 'Bad', '--archetype', 'bogus'],
      { writeStdout: () => undefined, writeStderr: () => undefined, resolveWorkGraphPort: () => adapter },
    );
    assert.equal(badArch, 1);
    const badQual = await runFactoryCli(
      ['tasks', 'link', '71', '--repo', 'acme/app', '--blocked-by', '70@bogus'],
      { writeStdout: () => undefined, writeStderr: () => undefined, resolveWorkGraphPort: () => adapter },
    );
    assert.equal(badQual, 1);
    const badParent = await runFactoryCli(
      ['tasks', 'link', '71', '--repo', 'acme/app', '--parent', '70@merged'],
      { writeStdout: () => undefined, writeStderr: () => undefined, resolveWorkGraphPort: () => adapter },
    );
    assert.equal(badParent, 1);
  });

  it('retries enrichOpenIssues without projectItems when gh token lacks read:project scope (#107)', async () => {
    const enrichQueries: string[] = [];
    const issueNodes = Array.from({ length: 40 }, (_, idx) =>
      gqlIssue(500 + idx, `Issue ${500 + idx}`, {
        body: '## Owned Paths\n- `src/mod/**`',
      }),
    );

    const transport: GithubGraphqlTransport = {
      async query<T>(graphql: string, variables: GraphqlVariables, schema: z.ZodType<T>): Promise<T> {
        if (graphql.includes('issues(first: 100')) {
          return schema.parse({
            repository: {
              issues: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: issueNodes },
              pullRequests: { pageInfo: { hasNextPage: false }, nodes: [] },
            },
          });
        }
        if (graphql.includes('closedByPullRequestsReferences')) {
          enrichQueries.push(graphql);
          if (graphql.includes('projectItems(')) {
            throw new PermanentFactoryError(
              "GitHub GraphQL enrich open issues chunk 1 failed: Your token has not been granted the required scopes to execute this query. The 'projectItems' field requires one of the following scopes: ['read:project'], but your token has only been granted the: ['repo'] scopes.",
            );
          }
          const ids = Array.isArray(variables['ids']) ? variables['ids'] : [];
          return schema.parse({
            nodes: ids.map((id) => ({
              __typename: 'Issue',
              id: String(id),
              closedByPullRequestsReferences: {
                nodes:
                  id === 'I_500'
                    ? [{ number: 900, title: 'Fix #500', state: 'MERGED', repository: { nameWithOwner: 'acme/app' } }]
                    : [],
              },
              timelineItems: { nodes: [] },
              comments: {
                nodes:
                  id === 'I_500'
                    ? [{ body: '<!-- factory-receipt: kind=preflight status=passed ref=gate-1 -->' }]
                    : [],
              },
            })),
          });
        }
        throw new Error(`Unexpected GraphQL query: ${graphql.slice(0, 80)}`);
      },
    };

    const adapter = new GithubWorkGraphAdapter(transport);
    const snap = await adapter.fetchSnapshot({ project: 'acme/app' });
    assert.equal(snap.items.length, 40);
    // 40 open issues -> 2 chunks (35, 5):
    // chunk 1 tries with projectItems -> fails on read:project -> retries without projectItems;
    // chunk 2 immediately queries without projectItems (3 total enrich queries, only 1 with projectItems).
    assert.equal(enrichQueries.length, 3);
    assert.equal(enrichQueries.filter((q) => q.includes('projectItems(')).length, 1);
    const firstItem = snap.items.find((i) => i.id === '500');
    assert.deepEqual(firstItem?.mergedPrs, ['900']);
    assert.equal(firstItem?.receipts?.length, 1);
    assert.equal(firstItem?.projectStatuses, undefined);

    // Unrelated GraphQL errors MUST still throw fail-closed.
    const failingTransport: GithubGraphqlTransport = {
      async query<T>(graphql: string, _variables: GraphqlVariables, schema: z.ZodType<T>): Promise<T> {
        if (graphql.includes('issues(first: 100')) {
          return schema.parse({
            repository: {
              issues: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [gqlIssue(1, 'One')] },
              pullRequests: { pageInfo: { hasNextPage: false }, nodes: [] },
            },
          });
        }
        throw new PermanentFactoryError('GitHub GraphQL enrich failed: Internal server error');
      },
    };
    await assert.rejects(
      () => new GithubWorkGraphAdapter(failingTransport).fetchSnapshot({ project: 'acme/app' }),
      /Internal server error/,
    );
  });

  it('mounts tasks exclusively on bmf (with bmf usage/errors) and removes queue/issue/dag from both binaries', async () => {
    for (const [argv, expectedPattern] of [
      [['tasks', '--help'], /bmf tasks/],
      [['tasks', 'list', '--help'], /bmf tasks list/],
      [['tasks', 'new', '--help'], /bmf tasks new/],
      [['tasks', 'link', '--help'], /bmf tasks link/],
    ] as const) {
      let stdout = '';
      let stderr = '';
      const code = await runFactoryCli(argv, {
        writeStdout: (text) => { stdout += text; },
        writeStderr: (text) => { stderr += text; },
      });
      assert.equal(code, 0, `expected ${argv.join(' ')} to succeed: ${stderr}`);
      assert.match(stdout, expectedPattern);
      assert.equal(stdout.includes('badmachines-factory'), false);
    }

    let missingRepoErr = '';
    assert.equal(
      await runFactoryCli(['tasks'], {
        cwd: '/nonexistent-bmf-tasks-dir',
        writeStdout: () => undefined,
        writeStderr: (text) => { missingRepoErr += text; },
      }),
      1,
    );
    assert.match(missingRepoErr, /Next: bmf tasks --repo owner\/repo/);

    let unsupportedProviderErr = '';
    assert.equal(
      await runFactoryCli(['tasks', '--provider', 'unsupported', '--repo', 'acme/app'], {
        writeStdout: () => undefined,
        writeStderr: (text) => { unsupportedProviderErr += text; },
      }),
      1,
    );
    assert.match(unsupportedProviderErr, /Unsupported task provider 'unsupported'/);
  });
});
