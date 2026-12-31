/**
 * @fileoverview Hermetic offline unit tests for `parseFactoryReviewComment`, `formatWorkerFixBrief`,
 * `computeReapPlan`, `GithubChangeOpsAdapter`, local discovery/apply stubs, and stateless CLI.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import type { z } from 'zod';

import { createLocalReapEnvironment, GithubChangeOpsAdapter, type LocalProcessRunner } from '../src/adapters/github-change-ops.js';
import type { GithubGraphqlTransport, GraphqlVariables } from '../src/adapters/github-work-graph.js';
import { runFactoryCli } from '../src/cli/factory-cli.js';
import {
  computeReapPlan, FACTORY_REVIEW_COMMENT_MARKER, formatWorkerFixBrief, parseChangeReference, parseFactoryReviewComment,
  type ChangeReviewHostPort, type LocalWorktreeEntry, type RemoteChangeState,
} from '../src/domain/change-ops.js';
import { PermanentFactoryError } from '../src/domain/errors.js';

const ACTION_COMMENT = [
  FACTORY_REVIEW_COMMENT_MARKER, '## Badmachines Code Review Pass — **ACTION REQUIRED**', '',
  '- **Commit:** `aaaa11112222` -> auto-fix `bbbb33334444`', '- **Summary:** Two blocking issues remain.', '',
  '### Findings (3)', '',
  '- **#1 [LOW]** `src/docs.ts:5` (style, claude) — Minor wording nit.',
  '- **#2 [BLOCKER]** `src/auth.ts:42` (security, codex+claude) — Missing bearer validation',
  '  on admin endpoint. _Remedy:_ Enforce token check', '  before routing.',
  '- **#3 [HIGH]** _(held as a note by the escalation cap)_ `src/db.ts:19` (correctness, codex) — Unchecked null deref. _Remedy:_ Guard query result.', '',
  '### Remaining Findings (1)', '', '- **[BLOCKER]** `src/auth.ts:42` (security) — Missing bearer validation',
].join('\n');
const PASS_COMMENT = `${FACTORY_REVIEW_COMMENT_MARKER}\n## Badmachines Code Review Pass — **PASS**\n\n- **Commit:** \`cccc55556666\`\n- **Summary:** Clean diff.`;

describe('Change review comment parser & worker fix-brief formatter', () => {
  it('parses PASS, ACTION REQUIRED, multi-line findings with _Remedy:_, rejects non-marker, and detects stale SHA', () => {
    assert.equal(parseFactoryReviewComment('Regular comment without marker'), null);
    assert.deepEqual(parseFactoryReviewComment(PASS_COMMENT), { verdict: 'PASS', reviewedCommit: 'cccc55556666', summary: 'Clean diff.', findings: [], actionableCount: 0 });
    const parsed = parseFactoryReviewComment(ACTION_COMMENT);
    assert.ok(parsed !== null);
    assert.deepEqual([parsed.verdict, parsed.reviewedCommit, parsed.actionableCount, parsed.findings.length], ['ACTION_REQUIRED', 'bbbb33334444', 2, 3]);
    assert.deepEqual(parsed.findings, [
      { id: 1, severity: 'LOW', location: 'src/docs.ts:5', category: 'style', body: 'Minor wording nit.', remedy: null },
      { id: 2, severity: 'BLOCKER', location: 'src/auth.ts:42', category: 'security', body: 'Missing bearer validation on admin endpoint.', remedy: 'Enforce token check before routing.' },
      { id: 3, severity: 'HIGH', location: 'src/db.ts:19', category: 'correctness', body: 'Unchecked null deref.', remedy: 'Guard query result.' },
    ]);
    const stale = formatWorkerFixBrief(38, parsed, 'dddd999988887777666655554444333322221111');
    assert.match(stale, /WARNING: STALE REVIEW — reviewed bbbb33334444, current HEAD is dddd99998888/);
    assert.ok(stale.indexOf('#2 [BLOCKER]') < stale.indexOf('#3 [HIGH]') && stale.indexOf('#3 [HIGH]') < stale.indexOf('#1 [LOW]'));
    assert.doesNotMatch(formatWorkerFixBrief(38, parsed, 'bbbb333344440000111122223333444455556666'), /STALE REVIEW/);
    assert.deepEqual(parseChangeReference('https://github.com/acme/app/pull/42/files'), { repo: 'acme/app', changeNumber: 42 });
    assert.throws(() => parseChangeReference('https://github.com/acme/app/pull/42', 'other/repo'), PermanentFactoryError);
  });
});

describe('computeReapPlan, GithubChangeOpsAdapter, local stubs & stateless CLI', () => {
  it('classifies MERGED, dirty MERGED, CLOSED, OPEN, and NO_PR worktrees', () => {
    const worktrees: readonly LocalWorktreeEntry[] = [
      { path: '/wt/task-merged', branch: 'task/merged', taskName: 'merged', dirty: false },
      { path: '/wt/task-dirty', branch: 'task/dirty', taskName: 'dirty', dirty: true },
      { path: '/wt/task-closed', branch: 'task/closed', taskName: 'closed', dirty: false },
      { path: '/wt/task-open', branch: 'task/open', taskName: 'open', dirty: false },
      { path: '/wt/task-nopr', branch: 'task/nopr', taskName: 'nopr', dirty: false },
    ];
    const plan = computeReapPlan(worktrees, new Map<string, RemoteChangeState>([['task/merged', 'MERGED'], ['task/dirty', 'MERGED'], ['task/closed', 'CLOSED'], ['task/open', 'OPEN']]));
    assert.deepEqual([plan.reapWorktrees.map((d) => d.worktree.taskName), plan.skippedDirtyWorktrees.map((d) => d.worktree.taskName), plan.warnClosedWorktrees.map((d) => d.worktree.taskName)], [['merged'], ['dirty'], ['closed']]);
    assert.deepEqual(plan.keptWorktrees.map((d) => [d.worktree.taskName, d.remoteState]), [['nopr', 'NO_PR'], ['open', 'OPEN']]);
  });

  it('fetches PR review + batch branch states via GraphQL and executes bmf review findings', async () => {
    const transport: GithubGraphqlTransport = {
      async query<T>(graphql: string, variables: GraphqlVariables, schema: z.ZodType<T>): Promise<T> {
        assert.equal(variables['owner'], 'acme');
        if (graphql.includes('pullRequest(number:')) {
          return schema.parse({ repository: { pullRequest: {
            number: 38, title: 'Orch power', url: 'https://github.com/acme/app/pull/38', state: 'OPEN', headRefOid: 'dddd999988887777666655554444333322221111',
            statusCheckRollup: { state: 'SUCCESS', contexts: { nodes: [{ __typename: 'CheckRun', name: 'ci', status: 'COMPLETED', conclusion: 'SUCCESS' }] } },
            comments: { nodes: [{ body: 'ignored' }, { body: ACTION_COMMENT }] },
          } } });
        }
        assert.deepEqual([variables['b0'], variables['b3']], ['task/done', 'task/dirty']);
        return schema.parse({ repository: { b0: { nodes: [{ state: 'MERGED' }] }, b1: { nodes: [{ state: 'CLOSED' }] }, b2: { nodes: [{ state: 'OPEN' }] }, b3: { nodes: [{ state: 'MERGED' }] } } });
      },
    };
    const hostPort: ChangeReviewHostPort = new GithubChangeOpsAdapter(transport);
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'factory-reap-'));
    try {
      const canonical = path.join(tmp, 'src', 'acme', 'app');
      const wtRoot = path.join(tmp, 'wt', 'acme', 'app');
      const [mergedDir, closedDir, openDir, dirtyDir] = [
        path.join(wtRoot, 'task-done'), path.join(wtRoot, 'task-closed'), path.join(wtRoot, 'task-open'), path.join(wtRoot, 'task-dirty'),
      ];
      for (const dir of [canonical, mergedDir, closedDir, openDir, dirtyDir]) { fs.mkdirSync(dir, { recursive: true }); }
      const calls: string[] = [];
      const runner: LocalProcessRunner = async (opts) => {
        calls.push(`${opts.bin} ${opts.argv.join(' ')}`);
        if (opts.bin === 'git' && opts.argv.includes('worktree')) { return { exitCode: 0, exitSignal: null, stderr: '', durationMs: 1, stdout: `worktree ${canonical}\nbranch refs/heads/main\n\nworktree ${mergedDir}\nbranch refs/heads/task/done\n\nworktree ${closedDir}\nbranch refs/heads/task/closed\n\nworktree ${openDir}\nbranch refs/heads/task/open\n\nworktree ${dirtyDir}\nbranch refs/heads/task/dirty\n` }; }
        if (opts.bin === 'git' && opts.argv.includes('status')) { return { exitCode: 0, exitSignal: null, stdout: opts.cwd === fs.realpathSync(dirtyDir) ? ' M a.ts\n' : '', stderr: '', durationMs: 1 }; }
        return { exitCode: 0, exitSignal: null, stdout: '', stderr: '', durationMs: 1 };
      };
      const invoke = async (argv: readonly string[]): Promise<{ readonly code: number; readonly out: string; readonly err: string }> => {
        let out = '';
        let err = '';
        const code = await runFactoryCli(argv, { writeStdout: (t) => { out += t; }, writeStderr: (t) => { err += t; }, resolveChangeReviewHostPort: () => hostPort });
        return { code, out, err };
      };
      const briefRes = await invoke(['review', 'findings', 'https://github.com/acme/app/pull/38', '--brief']);
      assert.equal(briefRes.code, 0, briefRes.err);
      assert.match(briefRes.out, /STALE REVIEW[\s\S]*#2 \[BLOCKER\][\s\S]*Remedy: Enforce token check before routing\./);
      assert.match((await invoke(['review', 'findings', '38', '--repo', 'acme/app', '--json'])).out, /"actionableCount": 2/);
      const cardRes = await invoke(['review', 'findings', '38', '--repo', 'acme/app']);
      assert.equal(cardRes.code, 0, cardRes.err);
      assert.match(cardRes.out, /Review findings · acme\/app#38/);
      assert.match(cardRes.out, /BLOCKER/);
      assert.equal((await invoke(['queue', '--repo', 'acme/app', '--reap'])).code, 1);
      assert.deepEqual(await createLocalReapEnvironment({ runner, sourceRoot: path.join(tmp, 'missing-src'), taskRoot: path.join(tmp, 'wt') }).listWorktrees('acme/app'), []);
      const states = await hostPort.fetchChangeStatesByBranch('acme/app', ['task/done', 'task/closed', 'task/open', 'task/dirty']);
      assert.equal(states.get('task/done'), 'MERGED');
      assert.equal(states.get('task/dirty'), 'MERGED');
    } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  });
});
