/**
 * @fileoverview GitHub Native Issue DAG implementation of `WorkGraphPort` using bounded 2-pass
 * GraphQL queries (Pass 1: lean core issue/parent/subIssues/DAG tree with pagination; Pass 2:
 * chunked `nodes(ids)` enrichment for ProjectV2 Status and open/merged PR references), multi-repo
 * federation, cross-repo `OWNER/REPO#N` targets, and atomic DAG & ProjectV2 mutations.
 */

import { z } from 'zod';

import { PermanentFactoryError, TransientFactoryError } from '../domain/errors.js';
import {
  DEFAULT_DEPENDENCY_TARGET_STATE, formatArchetypeLabel, parseIssueArchetype,
  parseIssueArchetypeStrict, parseLifecycleReceipts, type DependencyTargetState, type IssueArchetype,
} from '../domain/lifecycle.js';
import { normalizeRepoPath } from '../domain/path-policy.js';
import {
  compareWorkItemIds, deriveActiveSignals, formatCanonicalQualifiedId, formatWorkItemId,
  normalizeHoldLabel, parseQualifiedDependencies, parseQualifiedWorkItemRef, renderWorkItemBody,
  upsertQualifiedDependenciesInBody, WorkItemPostCreateError, type ActiveChange,
  type ActiveChangeStatus, type CreatedWorkItemResult, type CreateWorkItemInput,
  type LinkedWorkItemResult, type LinkWorkItemInput, type WorkGraphPort,
  type WorkGraphScope, type WorkGraphSnapshot, type WorkItem, type WorkItemEdgesInput,
  type WorkItemId, type WorkItemRef,
} from '../domain/work-graph.js';
import {
  classifyCliError, GITHUB_EXTRA_ENV_KEYS, isTransientGhOutput, parseJsonWithSchema, REVIEW_COMMENT_MARKER,
} from './gh-common.js';
import { splitValidatedGithubRepoSlug } from '../lib/repo-slug.js';
import { buildScrubbedEnv, runProcess } from './process.js';

const DEFAULT_TIMEOUT_MS = 60_000;
const MAX_REPO_ISSUE_PAGES = 10;
const MAX_SUBISSUE_PAGES = 10;
const SUBISSUE_BATCH_SIZE = 5;
const ENRICH_CHUNK_SIZE = 35;
const MAX_EPIC_DEPTH = 5;
const MAX_EPIC_ISSUES = 1_000;
const MAX_EXTERNAL_TARGETS = 25;
const FAILING_CONCLUSIONS: ReadonlySet<string> = new Set([
  'FAILURE', 'TIMED_OUT', 'CANCELLED', 'STARTUP_FAILURE', 'STALE',
]);

export type GraphqlVariableValue =
  | string | number | boolean | null | readonly string[]
  | Readonly<Record<string, string | number | boolean | null>>;
export type GraphqlVariables = Readonly<Record<string, GraphqlVariableValue>>;

/** Injectable GraphQL transport enabling 100% offline unit testing of `GithubWorkGraphAdapter`. */
export interface GithubGraphqlTransport {
  query<T>(
    graphql: string, variables: GraphqlVariables, schema: z.ZodType<T>, label: string, signal?: AbortSignal,
  ): Promise<T>;
}

/** Creates a hardened `gh api graphql --input -` transport reusing Factory's scrubbed env & error classification. */
export function createGhGraphqlTransport(options: {
  readonly ghBin?: string; readonly sourceEnv?: Readonly<Record<string, string | undefined>>; readonly timeoutMs?: number;
} = {}): GithubGraphqlTransport {
  const ghBin = options.ghBin ?? 'gh';
  const sourceEnv = options.sourceEnv ?? process.env;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  return {
    async query<T>(
      graphql: string, variables: GraphqlVariables, schema: z.ZodType<T>, label: string, signal?: AbortSignal,
    ): Promise<T> {
      const env = buildScrubbedEnv(sourceEnv, GITHUB_EXTRA_ENV_KEYS, { GIT_TERMINAL_PROMPT: '0' });
      const res = await runProcess({
        bin: ghBin, argv: ['api', 'graphql', '--input', '-'], env,
        stdinText: JSON.stringify({ query: graphql, variables }), timeoutMs,
        ...(signal === undefined ? {} : { signal }),
      });
      if (res.exitCode !== 0) { throw classifyCliError(`gh api graphql (${label})`, res); }
      const envelope = z.object({
        data: schema.nullable().optional(),
        errors: z.array(z.object({ message: z.string() })).optional(),
      });
      const parsed = parseJsonWithSchema(res.stdout, envelope, label);
      if (parsed.errors !== undefined && parsed.errors.length > 0) {
        const msg = parsed.errors.map((e) => e.message).join('; ');
        throw isTransientGhOutput(msg)
          ? new TransientFactoryError(`GitHub GraphQL ${label} failed: ${msg}`)
          : new PermanentFactoryError(`GitHub GraphQL ${label} failed: ${msg}`);
      }
      if (parsed.data === null || parsed.data === undefined) {
        throw new PermanentFactoryError(`GitHub GraphQL ${label} returned empty data`);
      }
      return parsed.data;
    },
  };
}

const LINKED_PR_FIELDS = 'number title url isDraft headRefName state repository { nameWithOwner }';
const ISSUE_CORE_FRAG = `fragment IssueCore on Issue {
  id number title body state url repository { nameWithOwner }
  parent { number repository { nameWithOwner } }
  subIssuesSummary { total completed percentCompleted }
  labels(first: 20) { nodes { name } }
  assignees(first: 5) { nodes { login } }
  blockedBy(first: 20) { nodes { number state title repository { nameWithOwner } } }
  blocking(first: 20) { nodes { number state title repository { nameWithOwner } } }
}`;
const PR_FRAG = `fragment PrDagCore on PullRequest {
  number title body url isDraft headRefName reviewDecision
  closingIssuesReferences(first: 20) { nodes { number repository { nameWithOwner } } }
  statusCheckRollup { state contexts(first: 50) { nodes { __typename ... on CheckRun { name status conclusion } ... on StatusContext { context state } } } }
  files(first: 100) { nodes { path } } comments(last: 15) { nodes { body } }
}`;
const GQL = {
  repoDag: `${ISSUE_CORE_FRAG} ${PR_FRAG} query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) {
    issues(first: 100, states: [OPEN], orderBy: { field: CREATED_AT, direction: ASC }) { pageInfo { hasNextPage endCursor } nodes { ...IssueCore } }
    pullRequests(first: 100, states: [OPEN], orderBy: { field: UPDATED_AT, direction: DESC }) { pageInfo { hasNextPage } nodes { ...PrDagCore } }
  } }`,
  repoIssuesPage: `${ISSUE_CORE_FRAG} query($owner: String!, $name: String!, $after: String!) { repository(owner: $owner, name: $name) {
    issues(first: 100, after: $after, states: [OPEN], orderBy: { field: CREATED_AT, direction: ASC }) { pageInfo { hasNextPage endCursor } nodes { ...IssueCore } }
  } }`,
  repoOpenPrs: `${PR_FRAG} query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) {
    pullRequests(first: 50, states: [OPEN], orderBy: { field: UPDATED_AT, direction: DESC }) { pageInfo { hasNextPage } nodes { ...PrDagCore } }
  } }`,
  epicRoot: `${ISSUE_CORE_FRAG} ${PR_FRAG} query($owner: String!, $name: String!, $epicNumber: Int!) { repository(owner: $owner, name: $name) {
    issue(number: $epicNumber) { ...IssueCore subIssues(first: 100) { pageInfo { hasNextPage endCursor } nodes { ...IssueCore } } }
    pullRequests(first: 50, states: [OPEN], orderBy: { field: UPDATED_AT, direction: DESC }) { pageInfo { hasNextPage } nodes { ...PrDagCore } }
  } }`,
  nodeSubIssuesPage: `${ISSUE_CORE_FRAG} query($id: ID!, $after: String!) { node(id: $id) { __typename ... on Issue {
    id subIssues(first: 100, after: $after) { pageInfo { hasNextPage endCursor } nodes { ...IssueCore } }
  } } }`,
  nodesSubIssues: `${ISSUE_CORE_FRAG} query($ids: [ID!]!) { nodes(ids: $ids) { __typename ... on Issue {
    id subIssues(first: 100) { pageInfo { hasNextPage endCursor } nodes { ...IssueCore } }
  } } }`,
  enrichNodes: `query($ids: [ID!]!) { nodes(ids: $ids) { __typename ... on Issue {
    id
    projectItems(first: 5) { nodes { fieldValueByName(name: "Status") { __typename ... on ProjectV2ItemFieldSingleSelectValue { name } } } }
    closedByPullRequestsReferences(first: 10, includeClosedPrs: true) { nodes { ${LINKED_PR_FIELDS} } }
    timelineItems(last: 10, itemTypes: [CROSS_REFERENCED_EVENT]) { nodes { __typename ... on CrossReferencedEvent { source { __typename ... on PullRequest { ${LINKED_PR_FIELDS} } } } } }
    comments(last: 10) { nodes { body } }
  } } }`,
  enrichNodesWithoutProjectItems: `query($ids: [ID!]!) { nodes(ids: $ids) { __typename ... on Issue {
    id
    closedByPullRequestsReferences(first: 10, includeClosedPrs: true) { nodes { ${LINKED_PR_FIELDS} } }
    timelineItems(last: 10, itemTypes: [CROSS_REFERENCED_EVENT]) { nodes { __typename ... on CrossReferencedEvent { source { __typename ... on PullRequest { ${LINKED_PR_FIELDS} } } } } }
    comments(last: 10) { nodes { body } }
  } } }`,
  project: `fragment ProjectV2Meta on ProjectV2 { id fields(first: 50) { nodes { __typename
    ... on ProjectV2Field { id name dataType }
    ... on ProjectV2SingleSelectField { id name options { id name } }
    ... on ProjectV2IterationField { id name configuration { iterations { id title } } }
  } } } query($owner: String!, $name: String!, $projectNumber: Int!) { repository(owner: $owner, name: $name) {
    owner { ... on Organization { projectV2(number: $projectNumber) { ...ProjectV2Meta } } ... on User { projectV2(number: $projectNumber) { ...ProjectV2Meta } } }
  } }`,
  repoId: 'query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { id } }',
  issueId: 'query($owner: String!, $name: String!, $number: Int!) { repository(owner: $owner, name: $name) { id issue(number: $number) { id body } } }',
  createIssue: 'mutation($repositoryId: ID!, $title: String!, $body: String!) { createIssue(input: { repositoryId: $repositoryId, title: $title, body: $body }) { issue { id number url } } }',
  updateIssueBody: 'mutation($issueId: ID!, $body: String!) { updateIssue(input: { id: $issueId, body: $body }) { clientMutationId } }',
  addSubIssue: 'mutation($parentId: ID!, $childId: ID!) { addSubIssue(input: { issueId: $parentId, subIssueId: $childId }) { clientMutationId } }',
  addBlockedBy: 'mutation($issueId: ID!, $blockingIssueId: ID!) { addBlockedBy(input: { issueId: $issueId, blockingIssueId: $blockingIssueId }) { clientMutationId } }',
  labelLookup: 'query($owner: String!, $name: String!, $labelName: String!) { repository(owner: $owner, name: $name) { label(name: $labelName) { id } } }',
  createLabel: 'mutation($repositoryId: ID!, $name: String!, $color: String!) { createLabel(input: { repositoryId: $repositoryId, name: $name, color: $color }) { label { id } } }',
  addLabels: 'mutation($labelableId: ID!, $labelIds: [ID!]!) { addLabelsToLabelable(input: { labelableId: $labelableId, labelIds: $labelIds }) { clientMutationId } }',
  addProjItem: 'mutation($projectId: ID!, $contentId: ID!) { addProjectV2ItemById(input: { projectId: $projectId, contentId: $contentId }) { item { id } } }',
  updateField: 'mutation($projectId: ID!, $itemId: ID!, $fieldId: ID!, $value: ProjectV2FieldValue!) { updateProjectV2ItemFieldValue(input: { projectId: $projectId, itemId: $itemId, fieldId: $fieldId, value: $value }) { clientMutationId } }',
} as const;

const idS = z.string().min(1);
const posIntS = z.number().int().positive();
const repoRefS = z.object({ nameWithOwner: z.string() }).nullable().optional();
const pageS = z.object({ hasNextPage: z.boolean(), endCursor: z.string().nullable().optional() });
const nodesOf = <T extends z.ZodType>(s: T): z.ZodObject<{ nodes: z.ZodArray<z.ZodNullable<T>> }> =>
  z.object({ nodes: z.array(s.nullable()) });
const issueRefS = z.object({ number: posIntS, state: z.enum(['OPEN', 'CLOSED']), title: z.string().optional(), repository: repoRefS });
const linkedPrRefS = z.object({
  number: posIntS, title: z.string(), url: idS.optional(), isDraft: z.boolean().default(false),
  headRefName: z.string().optional(), state: z.enum(['OPEN', 'CLOSED', 'MERGED']), repository: repoRefS,
});
const projectItemS = z.object({ fieldValueByName: z.object({ __typename: z.string().optional(), name: z.string().optional() }).nullable().optional() });
const timelineItemS = z.object({
  __typename: z.string().optional(),
  source: z.union([linkedPrRefS.extend({ __typename: z.literal('PullRequest') }), z.object({ __typename: z.string() })]).nullable().optional(),
});
const issueCoreS = z.object({
  id: idS, number: posIntS, title: z.string(), body: z.string().nullable().optional(),
  state: z.enum(['OPEN', 'CLOSED']), url: idS.optional(), repository: repoRefS,
  parent: z.object({ number: posIntS, repository: repoRefS }).nullable().optional(),
  subIssuesSummary: z.object({ total: z.number().int().min(0), completed: z.number().int().min(0), percentCompleted: z.number().int().min(0) }).nullable().optional(),
  labels: nodesOf(z.object({ name: z.string() })), assignees: nodesOf(z.object({ login: z.string() })).optional(),
  blockedBy: nodesOf(issueRefS), blocking: nodesOf(issueRefS),
});
type RawIssueCore = z.infer<typeof issueCoreS>;
type RawLinkedPr = z.infer<typeof linkedPrRefS>;

const subIssuesConnS = z.object({ pageInfo: pageS, nodes: z.array(issueCoreS.nullable()) });
const epicRootIssueS = issueCoreS.extend({ subIssues: subIssuesConnS.nullable().optional() });
const issueSubIssuesNodeS = z.union([
  z.object({ __typename: z.literal('Issue'), id: idS, subIssues: subIssuesConnS }),
  z.object({ __typename: z.string() }),
]);
const nodeSubIssuesS = z.object({ node: issueSubIssuesNodeS.nullable() });
const nodesSubIssuesS = z.object({ nodes: z.array(issueSubIssuesNodeS.nullable()) });
const issueEnrichS = z.object({
  __typename: z.literal('Issue'), id: idS,
  projectItems: nodesOf(projectItemS).nullable().optional(),
  closedByPullRequestsReferences: nodesOf(linkedPrRefS).nullable().optional(),
  timelineItems: nodesOf(timelineItemS).optional(),
  comments: nodesOf(z.object({ body: z.string() })).optional(),
});
type RawIssueEnrichment = z.infer<typeof issueEnrichS>;
const enrichNodesS = z.object({ nodes: z.array(z.union([issueEnrichS, z.object({ __typename: z.string() })]).nullable()) });

const rollupCtxS = z.discriminatedUnion('__typename', [
  z.object({ __typename: z.literal('CheckRun'), name: z.string(), status: z.string(), conclusion: z.string().nullable().optional() }),
  z.object({ __typename: z.literal('StatusContext'), context: z.string(), state: z.string() }),
]);
const prNodeS = z.object({
  number: posIntS, title: z.string(), body: z.string().nullable().optional(), url: idS.optional(),
  isDraft: z.boolean().default(false), headRefName: z.string().optional(), reviewDecision: z.string().nullable().optional(),
  closingIssuesReferences: nodesOf(z.object({ number: posIntS, repository: repoRefS })),
  statusCheckRollup: z.object({ state: z.string().nullable().optional(), contexts: nodesOf(rollupCtxS) }).nullable().optional(),
  files: nodesOf(z.object({ path: z.string() })), comments: nodesOf(z.object({ body: z.string() })),
});
const prConnS = z.object({ pageInfo: pageS, nodes: z.array(prNodeS.nullable()) });
const issuePageS = z.object({ pageInfo: pageS, nodes: z.array(issueCoreS.nullable()) });
const repoDagS = z.object({ repository: z.object({ issues: issuePageS, pullRequests: prConnS }).nullable() });
const repoIssuesPageS = z.object({ repository: z.object({ issues: issuePageS }).nullable() });
const repoOpenPrsS = z.object({ repository: z.object({ pullRequests: prConnS }).nullable() });
const epicRootS = z.object({ repository: z.object({ issue: epicRootIssueS.nullable(), pullRequests: prConnS }).nullable() });
const externalTargetS = z.object({
  number: posIntS, title: z.string(), body: z.string().nullable().optional(),
  state: z.enum(['OPEN', 'CLOSED']), url: idS.optional(), repository: repoRefS,
  blockedBy: nodesOf(issueRefS),
  blocking: nodesOf(issueRefS.extend({
    url: idS.optional(), blockedBy: nodesOf(issueRefS).optional(), blocking: nodesOf(issueRefS.extend({ url: idS.optional() })).optional(),
  })),
});
const externalTargetsRespS = z.object({ repository: z.record(z.string(), externalTargetS.nullable()).nullable() });
const repoIdS = z.object({ repository: z.object({ id: idS }).nullable() });
const issueNodeIdS = z.object({
  repository: z.object({ id: idS, issue: z.object({ id: idS, body: z.string().nullable().optional() }).nullable() }).nullable(),
});
const createIssueS = z.object({ createIssue: z.object({ issue: z.object({ id: idS, number: posIntS, url: idS }) }) });
const labelLookupS = z.object({ repository: z.object({ label: z.object({ id: idS }).nullable() }).nullable() });
const createLabelS = z.object({ createLabel: z.object({ label: z.object({ id: idS }) }) });
const knownProjFieldS = z.union([
  z.object({ __typename: z.literal('ProjectV2SingleSelectField'), id: idS, name: z.string(), options: z.array(z.object({ id: idS, name: z.string() })) }),
  z.object({ __typename: z.literal('ProjectV2IterationField'), id: idS, name: z.string(), configuration: z.object({ iterations: z.array(z.object({ id: idS, title: z.string() })) }) }),
  z.object({ __typename: z.literal('ProjectV2Field'), id: idS, name: z.string(), dataType: z.string() }),
]);
type KnownProjField = z.infer<typeof knownProjFieldS>;
const unsupportedProjFieldS = z.object({ __typename: z.string().optional() }).strict();
const projFieldEntryS = z.union([knownProjFieldS, unsupportedProjFieldS]);
const projNodeS = z.object({ id: idS, fields: nodesOf(projFieldEntryS) });
const projLookupS = z.object({
  repository: z.object({ owner: z.object({ projectV2: projNodeS.nullable().optional() }).nullable().optional() }).nullable(),
});
const addProjItemS = z.object({ addProjectV2ItemById: z.object({ item: z.object({ id: idS }) }) });
const ackS = z.record(z.string(), z.object({ clientMutationId: z.string().nullable().optional() }).nullable());

interface ValidatedRepo {
  readonly owner: string; readonly name: string; readonly repoKey: string; readonly slug: string;
}
interface IdFormatContext {
  readonly primaryRepoKey: string; readonly multiRepo: boolean; readonly queriedRepoKeys: ReadonlySet<string>;
}
interface ParsedIssueTarget {
  readonly owner: string; readonly name: string; readonly repoKey: string; readonly number: number;
  readonly displayId: WorkItemId; readonly targetState: DependencyTargetState; readonly qualifiedDisplayId: WorkItemId;
}
interface ParsedEdges {
  readonly parentTarget?: ParsedIssueTarget;
  readonly blockedByTargets: readonly ParsedIssueTarget[];
  readonly blocksTargets: readonly ParsedIssueTarget[];
  readonly labels: readonly string[];
}
interface CollectedIssueEntry {
  readonly raw: RawIssueCore; readonly repoKey: string; readonly canonicalId: WorkItemId; readonly childIds: WorkItemId[];
}

const nonNull = <T>(items: readonly (T | null)[]): readonly T[] => items.filter((x): x is T => x !== null);
const isKnownProjField = (entry: z.infer<typeof projFieldEntryS>): entry is KnownProjField => 'id' in entry && 'name' in entry;

function formatRepoItemId(itemRepoKey: string, num: number, ctx: IdFormatContext): WorkItemId {
  return !ctx.multiRepo && itemRepoKey === ctx.primaryRepoKey ? String(num) : `${itemRepoKey}#${num}`;
}

function parseIssueNumber(raw: string, label: string): number {
  const trimmed = raw.trim().replace(/^#/, '');
  const num = /^\d+$/.test(trimmed) ? Number(trimmed) : Number.NaN;
  if (!Number.isSafeInteger(num) || num <= 0) {
    throw new PermanentFactoryError(`Invalid GitHub ${label} '${raw}': expected positive integer`);
  }
  return num;
}

function parseIssueTarget(
  raw: string, defaultOwner: string, defaultName: string, label: string, allowTargetState: boolean = false,
): ParsedIssueTarget {
  const defaultRepoKey = `${defaultOwner}/${defaultName}`.toLowerCase();
  let targetText = raw.trim();
  let targetState: DependencyTargetState = DEFAULT_DEPENDENCY_TARGET_STATE;
  if (allowTargetState) {
    const parsedRef = parseQualifiedWorkItemRef(targetText);
    targetText = parsedRef.id;
    targetState = parsedRef.targetState;
  } else if (targetText.includes('@')) {
    throw new PermanentFactoryError(`State qualifier '@...' is not supported on ${label} '${raw}'`);
  }
  const hashIdx = targetText.indexOf('#');
  if (hashIdx > 0) {
    const { owner, name, repoKey } = splitValidatedGithubRepoSlug(targetText.slice(0, hashIdx));
    const num = parseIssueNumber(targetText.slice(hashIdx + 1), label);
    const displayId = repoKey === defaultRepoKey ? String(num) : `${repoKey}#${num}`;
    return {
      owner, name, repoKey, number: num, displayId, targetState,
      qualifiedDisplayId: formatCanonicalQualifiedId(displayId, targetState),
    };
  }
  const num = parseIssueNumber(targetText, label);
  const displayId = String(num);
  return {
    owner: defaultOwner, name: defaultName, repoKey: defaultRepoKey, number: num, displayId, targetState,
    qualifiedDisplayId: formatCanonicalQualifiedId(displayId, targetState),
  };
}

function resolveScopeRepos(scope: WorkGraphScope): readonly ValidatedRepo[] {
  const rawList = scope.projects !== undefined && scope.projects.length > 0
    ? scope.projects
    : scope.project.split(',').map((s) => s.trim()).filter((s) => s.length > 0);
  if (rawList.length === 0) { throw new PermanentFactoryError('At least one GitHub repository slug is required'); }
  const seen = new Set<string>();
  const repos: ValidatedRepo[] = [];
  for (const raw of rawList) {
    const { owner, name, repoKey } = splitValidatedGithubRepoSlug(raw);
    if (seen.has(repoKey)) { continue; }
    seen.add(repoKey);
    repos.push({ owner, name, repoKey, slug: `${owner}/${name}` });
  }
  return repos;
}

function mapRef(
  ref: z.infer<typeof issueRefS>,
  fallbackRepoKey: string,
  ctx: IdFormatContext,
  bodyTargetMap?: ReadonlyMap<WorkItemId, DependencyTargetState>,
): WorkItemRef {
  const refRepoKey = ref.repository?.nameWithOwner.toLowerCase() ?? fallbackRepoKey;
  const id = formatRepoItemId(refRepoKey, ref.number, ctx);
  const targetState = bodyTargetMap?.get(id);
  return {
    id,
    state: ref.state === 'CLOSED' ? 'closed' : 'open',
    ...(ref.title === undefined ? {} : { title: ref.title }),
    ...(targetState === undefined || targetState === DEFAULT_DEPENDENCY_TARGET_STATE ? {} : { targetState }),
  };
}

function buildBodyTargetMap(
  refs: readonly { readonly id: WorkItemId; readonly targetState: DependencyTargetState }[],
  itemRepoKey: string,
  ctx: IdFormatContext,
): ReadonlyMap<WorkItemId, DependencyTargetState> {
  const map = new Map<WorkItemId, DependencyTargetState>();
  for (const qRef of refs) {
    if (qRef.targetState === DEFAULT_DEPENDENCY_TARGET_STATE) { continue; }
    const hashIdx = qRef.id.lastIndexOf('#');
    const canonical = hashIdx > 0
      ? formatRepoItemId(qRef.id.slice(0, hashIdx).toLowerCase(), Number(qRef.id.slice(hashIdx + 1)), ctx)
      : formatRepoItemId(itemRepoKey, Number(qRef.id), ctx);
    if (!canonical.includes('NaN')) {
      map.set(canonical, qRef.targetState);
    }
  }
  return map;
}

function extractLinkedPrs(
  enrichment: RawIssueEnrichment | undefined, itemRepoKey: string, ctx: IdFormatContext,
): { readonly openPrs: readonly { readonly id: WorkItemId; readonly pr: RawLinkedPr }[]; readonly mergedPrIds: readonly WorkItemId[] } {
  if (enrichment === undefined) { return { openPrs: [], mergedPrIds: [] }; }
  const openMap = new Map<WorkItemId, RawLinkedPr>();
  const mergedSet = new Set<WorkItemId>();
  const accept = (pr: RawLinkedPr): void => {
    const prRepoKey = pr.repository?.nameWithOwner.toLowerCase() ?? itemRepoKey;
    if (!ctx.queriedRepoKeys.has(prRepoKey)) { return; }
    const prId = formatRepoItemId(prRepoKey, pr.number, ctx);
    if (pr.state === 'OPEN') { openMap.set(prId, pr); }
    else if (pr.state === 'MERGED') { mergedSet.add(prId); }
  };
  for (const pr of nonNull(enrichment.closedByPullRequestsReferences?.nodes ?? [])) { accept(pr); }
  for (const ev of nonNull(enrichment.timelineItems?.nodes ?? [])) {
    if (ev.source !== null && ev.source !== undefined && 'number' in ev.source && ev.source.__typename === 'PullRequest') { accept(ev.source); }
  }
  return {
    openPrs: [...openMap.entries()].map(([id, pr]) => ({ id, pr })),
    mergedPrIds: [...mergedSet].toSorted(compareWorkItemIds),
  };
}

function mapIssue(
  entry: CollectedIssueEntry, enrichment: RawIssueEnrichment | undefined, ctx: IdFormatContext,
): WorkItem {
  const { raw, repoKey, canonicalId, childIds } = entry;
  const body = raw.body ?? '';
  const assignees = nonNull(raw.assignees?.nodes ?? []).map((a) => a.login);
  const projectStatuses = nonNull(enrichment?.projectItems?.nodes ?? [])
    .map((pi) => pi.fieldValueByName?.name?.trim()).filter((s): s is string => s !== undefined && s.length > 0);
  const commentReceipts = nonNull(enrichment?.comments?.nodes ?? []).flatMap((c) => parseLifecycleReceipts(c.body));
  const bodyDeps = parseQualifiedDependencies(body);
  const blockedByTargets = buildBodyTargetMap(bodyDeps.blockedBy, repoKey, ctx);
  const blockingTargets = buildBodyTargetMap(bodyDeps.blocks, repoKey, ctx);
  const parentRepoKey = raw.parent?.repository?.nameWithOwner.toLowerCase() ?? repoKey;
  return {
    id: canonicalId, title: raw.title, state: raw.state === 'CLOSED' ? 'closed' : 'open',
    ...(raw.url === undefined ? {} : { url: raw.url }), body,
    labels: nonNull(raw.labels.nodes).map((n) => n.name),
    parentId: raw.parent !== null && raw.parent !== undefined ? formatRepoItemId(parentRepoKey, raw.parent.number, ctx) : null,
    childIds: [...new Set(childIds)].toSorted(compareWorkItemIds),
    blockedBy: nonNull(raw.blockedBy.nodes).map((r) => mapRef(r, repoKey, ctx, blockedByTargets)),
    blocking: nonNull(raw.blocking.nodes).map((r) => mapRef(r, repoKey, ctx, blockingTargets)),
    ...(raw.subIssuesSummary !== null && raw.subIssuesSummary !== undefined ? { childSummary: raw.subIssuesSummary } : {}),
    ...(assignees.length === 0 ? {} : { assignees }), ...(projectStatuses.length === 0 ? {} : { projectStatuses }),
    ...(commentReceipts.length === 0 ? {} : { receipts: commentReceipts }),
  };
}

function requiresPostMergeReceipts(raw: RawIssueCore): boolean {
  const archetype = parseIssueArchetype(raw.body ?? '', nonNull(raw.labels.nodes).map((n) => n.name));
  return archetype === 'eval_gated' || archetype === 'deploy_gated';
}

function reconcileActiveItemsAndChanges(
  entries: readonly CollectedIssueEntry[],
  enrichByNodeId: ReadonlyMap<string, RawIssueEnrichment>,
  initialChanges: readonly ActiveChange[],
  ctx: IdFormatContext,
): { readonly items: readonly WorkItem[]; readonly activeChanges: readonly ActiveChange[] } {
  const prMap = new Map(initialChanges.map((c) => [c.id, { change: c, linkedIds: new Set(c.linkedItemIds) }]));
  const mergedByItemId = new Map<WorkItemId, readonly WorkItemId[]>();
  const mappedItems = entries.map((entry) => {
    const enrichment = enrichByNodeId.get(entry.raw.id);
    const item = mapIssue(entry, enrichment, ctx);
    if (item.state === 'open' || requiresPostMergeReceipts(entry.raw)) {
      const { openPrs, mergedPrIds } = extractLinkedPrs(enrichment, entry.repoKey, ctx);
      if (mergedPrIds.length > 0) { mergedByItemId.set(item.id, mergedPrIds); }
      if (item.state === 'open') {
        for (const { id: prId, pr } of openPrs) {
          const existing = prMap.get(prId);
          if (existing !== undefined) { existing.linkedIds.add(item.id); continue; }
          prMap.set(prId, {
            change: {
              id: prId, title: pr.title, ...(pr.url === undefined ? {} : { url: pr.url }), isDraft: pr.isDraft,
              ...(pr.headRefName === undefined ? {} : { headRef: pr.headRefName }), status: 'RUNNING', linkedItemIds: [item.id], touchedPaths: [],
            },
            linkedIds: new Set([item.id]),
          });
        }
      }
    }
    return item;
  });
  const activeChanges: ActiveChange[] = [...prMap.values()].map(({ change, linkedIds }) => ({
    ...change, linkedItemIds: [...linkedIds].toSorted(compareWorkItemIds),
  }));
  const linkedPrsByItem = new Map<WorkItemId, WorkItemId[]>();
  for (const change of activeChanges) {
    for (const itemId of change.linkedItemIds) {
      const list = linkedPrsByItem.get(itemId) ?? [];
      list.push(change.id);
      linkedPrsByItem.set(itemId, list);
    }
  }
  const items = mappedItems.map((item) => {
    const signals = deriveActiveSignals(item, linkedPrsByItem.get(item.id) ?? []);
    const mergedPrs = mergedByItemId.get(item.id);
    return {
      ...item,
      ...(mergedPrs === undefined ? {} : { mergedPrs }),
      ...(signals.length === 0 ? {} : { active: true, activeSignals: signals }),
    };
  });
  return { items, activeChanges };
}

function extractReviewInfo(comments: readonly ({ readonly body: string } | null)[]): {
  readonly summary?: string; readonly actionRequired: boolean;
} {
  for (const c of nonNull(comments).toReversed()) {
    if (!c.body.includes(REVIEW_COMMENT_MARKER)) { continue; }
    const badge = /—\s*\*\*(PASS|NEUTRAL|ACTION REQUIRED)\*\*/i.exec(c.body)?.[1]?.toUpperCase();
    const sum = /^-\s+\*\*Summary:\*\*\s+(.+)$/m.exec(c.body)?.[1]?.trim();
    const cnt = /^###\s+(?:Remaining\s+)?Findings\s*\((\d+)\)/m.exec(c.body)?.[1];
    const parts = [
      ...(badge === undefined ? [] : [badge]),
      ...(cnt === undefined ? [] : [`${cnt} finding(s)`]),
      ...(sum === undefined ? [] : [sum]),
    ];
    const fallback = c.body.replace(REVIEW_COMMENT_MARKER, '').split(/\r?\n/).map((l) => l.trim()).find((l) => l.length > 0);
    const summary = (parts.length > 0 ? parts.join(' — ') : fallback ?? '').slice(0, 200);
    return { ...(summary.length === 0 ? {} : { summary }), actionRequired: badge === 'ACTION REQUIRED' };
  }
  return { actionRequired: false };
}

function derivePrStatus(pr: z.infer<typeof prNodeS>, reviewActionRequired: boolean): ActiveChangeStatus {
  let actionReq = false;
  let running = false;
  for (const ctx of nonNull(pr.statusCheckRollup?.contexts.nodes ?? [])) {
    if (ctx.__typename === 'StatusContext') {
      const s = ctx.state.toUpperCase();
      if (s === 'FAILURE' || s === 'ERROR') { return 'FAILING'; }
      if (s === 'PENDING' || s === 'EXPECTED') { running = true; }
    } else {
      const c = (ctx.conclusion ?? '').toUpperCase();
      if (FAILING_CONCLUSIONS.has(c)) { return 'FAILING'; }
      if (c === 'ACTION_REQUIRED') { actionReq = true; }
      if (ctx.status.toUpperCase() !== 'COMPLETED') { running = true; }
    }
  }
  const rState = (pr.statusCheckRollup?.state ?? '').toUpperCase();
  if (rState === 'FAILURE' || rState === 'ERROR') { return 'FAILING'; }
  if (pr.reviewDecision === 'CHANGES_REQUESTED' || actionReq || reviewActionRequired) { return 'ACTION_REQUIRED'; }
  return running || rState === 'PENDING' || rState === 'EXPECTED' ? 'RUNNING' : 'GREEN';
}

function mapPullRequest(pr: z.infer<typeof prNodeS>, prRepoKey: string, ctx: IdFormatContext): ActiveChange {
  const linked = new Set<WorkItemId>();
  for (const n of nonNull(pr.closingIssuesReferences.nodes)) {
    const refRepoKey = n.repository?.nameWithOwner.toLowerCase() ?? prRepoKey;
    if (ctx.queriedRepoKeys.has(refRepoKey)) { linked.add(formatRepoItemId(refRepoKey, n.number, ctx)); }
  }
  for (const m of `${pr.title}\n${pr.body ?? ''}`.matchAll(
    /\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?|refs?)\s+(?:([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+))?#(\d+)\b/gi,
  )) {
    const refRepoKey = m[1]?.toLowerCase() ?? prRepoKey;
    const num = m[2] === undefined ? Number.NaN : Number(m[2]);
    if (Number.isSafeInteger(num) && num > 0 && ctx.queriedRepoKeys.has(refRepoKey)) {
      linked.add(formatRepoItemId(refRepoKey, num, ctx));
    }
  }
  const touched = new Set<string>(nonNull(pr.files.nodes).map((f) => normalizeRepoPath(f.path)).filter((p) => p.length > 0));
  const review = extractReviewInfo(pr.comments.nodes);
  return {
    id: formatRepoItemId(prRepoKey, pr.number, ctx), title: pr.title, ...(pr.url === undefined ? {} : { url: pr.url }), isDraft: pr.isDraft,
    ...(pr.headRefName === undefined ? {} : { headRef: pr.headRefName }), status: derivePrStatus(pr, review.actionRequired),
    linkedItemIds: [...linked].toSorted(compareWorkItemIds), touchedPaths: [...touched].toSorted(),
    ...(review.summary === undefined ? {} : { reviewSummary: review.summary }),
  };
}

function buildProjectFieldPayload(
  field: KnownProjField, raw: string, num: number,
): Readonly<Record<string, string | number | boolean | null>> {
  if (field.__typename === 'ProjectV2SingleSelectField') {
    const opt = field.options.find((o) => o.name.toLowerCase() === raw.toLowerCase());
    if (opt === undefined) { throw new PermanentFactoryError(`Project #${num} option '${raw}' not found on '${field.name}'`); }
    return { singleSelectOptionId: opt.id };
  }
  if (field.__typename === 'ProjectV2IterationField') {
    const it = field.configuration.iterations.find((i) => i.title.toLowerCase() === raw.toLowerCase());
    if (it === undefined) { throw new PermanentFactoryError(`Project #${num} iteration '${raw}' not found on '${field.name}'`); }
    return { iterationId: it.id };
  }
  if (field.dataType === 'NUMBER') {
    const val = Number(raw);
    if (!Number.isFinite(val)) { throw new PermanentFactoryError(`Field '${field.name}' expects a number, got '${raw}'`); }
    return { number: val };
  }
  if (field.dataType === 'DATE') {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(raw)) { throw new PermanentFactoryError(`Field '${field.name}' expects YYYY-MM-DD date, got '${raw}'`); }
    return { date: raw };
  }
  return { text: raw };
}

function parseEdgesInput(
  owner: string, name: string, edges: WorkItemEdgesInput, archetype?: IssueArchetype,
): ParsedEdges {
  const parentTarget = edges.parentId === undefined
    ? undefined
    : parseIssueTarget(edges.parentId, owner, name, 'parent issue number', false);
  const blockedByTargets = (edges.blockedByIds ?? []).map((raw) => parseIssueTarget(raw, owner, name, 'blockedBy issue number', true));
  const blocksTargets = (edges.blocksIds ?? []).map((raw) => parseIssueTarget(raw, owner, name, 'blocks issue number', true));
  const labels = [...new Set([
    ...(archetype === undefined ? [] : [formatArchetypeLabel(parseIssueArchetypeStrict(archetype))]),
    ...(edges.hold === undefined ? [] : [normalizeHoldLabel(edges.hold)]),
    ...(edges.labels ?? []).map((l) => l.trim()).filter((l) => l.length > 0),
  ])];
  return { ...(parentTarget === undefined ? {} : { parentTarget }), blockedByTargets, blocksTargets, labels };
}

function parseCanonicalRef(refId: WorkItemId, primary: ValidatedRepo): { readonly owner: string; readonly name: string; readonly repoKey: string; readonly number: number } | undefined {
  const hashIdx = refId.indexOf('#');
  if (hashIdx > 0) {
    try {
      const { owner, name, repoKey } = splitValidatedGithubRepoSlug(refId.slice(0, hashIdx));
      const num = Number(refId.slice(hashIdx + 1));
      return Number.isSafeInteger(num) && num > 0 ? { owner, name, repoKey, number: num } : undefined;
    } catch { return undefined; }
  }
  const num = Number(refId);
  return Number.isSafeInteger(num) && num > 0 ? { owner: primary.owner, name: primary.name, repoKey: primary.repoKey, number: num } : undefined;
}

const MISSING_READ_PROJECT_SCOPE_RE =
  /read:project|\bprojectItems\b.*(?:scope|permission|not accessible|forbidden)/i;

function isMissingReadProjectScopeError(err: unknown): boolean {
  return err instanceof Error && MISSING_READ_PROJECT_SCOPE_RE.test(err.message);
}

/** GitHub native Issue DAG implementation of `WorkGraphPort`. */
export class GithubWorkGraphAdapter implements WorkGraphPort {
  readonly provider = 'github';
  private readonly transport: GithubGraphqlTransport;

  constructor(transport: GithubGraphqlTransport = createGhGraphqlTransport()) {
    this.transport = transport;
  }

  async fetchSnapshot(scope: WorkGraphScope, signal?: AbortSignal): Promise<WorkGraphSnapshot> {
    const repos = resolveScopeRepos(scope);
    const primary = repos[0];
    if (primary === undefined) { throw new PermanentFactoryError('At least one GitHub repository slug is required'); }
    const multiRepo = repos.length > 1;
    const queriedRepoKeys = new Set(repos.map((r) => r.repoKey));

    if (scope.rootId === undefined) {
      const ctx: IdFormatContext = { primaryRepoKey: primary.repoKey, multiRepo, queriedRepoKeys };
      const collected = new Map<WorkItemId, CollectedIssueEntry>();
      const initialChanges: ActiveChange[] = [];
      let truncated = false;
      for (const repo of repos) {
        const data = await this.transport.query(GQL.repoDag, { owner: repo.owner, name: repo.name }, repoDagS, `repo DAG (${repo.slug})`, signal);
        if (data.repository === null) { throw new PermanentFactoryError(`Repository '${repo.slug}' not found`); }
        const addNodes = (nodes: readonly (RawIssueCore | null)[]): void => {
          for (const n of nonNull(nodes)) {
            const rKey = n.repository?.nameWithOwner.toLowerCase() ?? repo.repoKey;
            const id = formatRepoItemId(rKey, n.number, ctx);
            if (!collected.has(id)) { collected.set(id, { raw: n, repoKey: rKey, canonicalId: id, childIds: [] }); }
          }
        };
        addNodes(data.repository.issues.nodes);
        let { hasNextPage: hasNext, endCursor: cursor } = data.repository.issues.pageInfo;
        for (let page = 1; page < MAX_REPO_ISSUE_PAGES && hasNext && typeof cursor === 'string' && cursor.length > 0; page += 1) {
          const nextData = await this.transport.query(GQL.repoIssuesPage, { owner: repo.owner, name: repo.name, after: cursor }, repoIssuesPageS, `repo DAG page ${page + 1} (${repo.slug})`, signal);
          if (nextData.repository === null) { break; }
          addNodes(nextData.repository.issues.nodes);
          ({ hasNextPage: hasNext, endCursor: cursor } = nextData.repository.issues.pageInfo);
        }
        if (hasNext || data.repository.pullRequests.pageInfo.hasNextPage) { truncated = true; }
        for (const pr of nonNull(data.repository.pullRequests.nodes)) { initialChanges.push(mapPullRequest(pr, repo.repoKey, ctx)); }
      }
      const entries = [...collected.values()];
      const enrichByNodeId = await this.enrichOpenIssues(entries, signal);
      const { items, activeChanges } = reconcileActiveItemsAndChanges(entries, enrichByNodeId, initialChanges, ctx);
      return {
        provider: this.provider,
        scope: { project: scope.project, ...(multiRepo ? { projects: repos.map((r) => r.slug) } : {}) },
        items, activeChanges, truncated,
      };
    }

    const epicTarget = parseIssueTarget(scope.rootId, primary.owner, primary.name, 'epic number');
    queriedRepoKeys.add(epicTarget.repoKey);
    const ctx: IdFormatContext = { primaryRepoKey: primary.repoKey, multiRepo, queriedRepoKeys };
    const canonicalRootId = formatRepoItemId(epicTarget.repoKey, epicTarget.number, ctx);

    const data = await this.transport.query(
      GQL.epicRoot, { owner: epicTarget.owner, name: epicTarget.name, epicNumber: epicTarget.number },
      epicRootS, `epic DAG (${epicTarget.owner}/${epicTarget.name}#${epicTarget.number})`, signal,
    );
    if (data.repository === null || data.repository.issue === null) {
      throw new PermanentFactoryError(`Epic ${epicTarget.owner}/${epicTarget.name}#${epicTarget.number} not found`);
    }

    const collectedByNodeId = new Map<string, CollectedIssueEntry>();
    const expandedNodeIds = new Set<string>();
    let truncated = data.repository.pullRequests.pageInfo.hasNextPage;

    const registerIssue = (raw: RawIssueCore, fallbackRepoKey: string): CollectedIssueEntry | undefined => {
      const existing = collectedByNodeId.get(raw.id);
      if (existing !== undefined) { return existing; }
      if (collectedByNodeId.size >= MAX_EPIC_ISSUES) { truncated = true; return undefined; }
      const rKey = raw.repository?.nameWithOwner.toLowerCase() ?? fallbackRepoKey;
      const entry: CollectedIssueEntry = { raw, repoKey: rKey, canonicalId: formatRepoItemId(rKey, raw.number, ctx), childIds: [] };
      collectedByNodeId.set(raw.id, entry);
      return entry;
    };

    const appendChildren = (
      parent: CollectedIssueEntry, nodes: readonly (RawIssueCore | null)[], nextWave: CollectedIssueEntry[],
    ): void => {
      for (const childRaw of nonNull(nodes)) {
        const child = registerIssue(childRaw, parent.repoKey);
        if (child === undefined) { continue; }
        parent.childIds.push(child.canonicalId);
        if ((childRaw.subIssuesSummary?.total ?? 0) > 0 && !expandedNodeIds.has(childRaw.id)) { nextWave.push(child); }
      }
    };

    const paginateParentSubIssues = async (
      parent: CollectedIssueEntry, initialHasNext: boolean, initialCursor: string | null | undefined, nextWave: CollectedIssueEntry[],
    ): Promise<void> => {
      let hasNext = initialHasNext;
      let cursor = initialCursor;
      for (let page = 1; page < MAX_SUBISSUE_PAGES && hasNext && typeof cursor === 'string' && cursor.length > 0; page += 1) {
        const pg = await this.transport.query(
          GQL.nodeSubIssuesPage, { id: parent.raw.id, after: cursor },
          nodeSubIssuesS, `epic subIssues page ${page + 1} (${formatWorkItemId(parent.canonicalId)})`, signal,
        );
        if (pg.node === null || pg.node.__typename !== 'Issue' || !('subIssues' in pg.node)) { break; }
        appendChildren(parent, pg.node.subIssues.nodes, nextWave);
        ({ hasNextPage: hasNext, endCursor: cursor } = pg.node.subIssues.pageInfo);
      }
      if (hasNext) { truncated = true; }
    };

    const rootEntry = registerIssue(data.repository.issue, epicTarget.repoKey);
    let currentWave: CollectedIssueEntry[] = [];
    if (rootEntry !== undefined) {
      expandedNodeIds.add(rootEntry.raw.id);
      const rootSubs = data.repository.issue.subIssues;
      if (rootSubs !== null && rootSubs !== undefined) {
        appendChildren(rootEntry, rootSubs.nodes, currentWave);
        await paginateParentSubIssues(rootEntry, rootSubs.pageInfo.hasNextPage, rootSubs.pageInfo.endCursor, currentWave);
      }
    }

    for (let depth = 1; depth < MAX_EPIC_DEPTH && currentWave.length > 0; depth += 1) {
      const pending = [...new Map(currentWave.map((e) => [e.raw.id, e])).values()]
        .filter((e) => !expandedNodeIds.has(e.raw.id))
        .toSorted((a, b) => (a.raw.state === 'OPEN' ? 0 : 1) - (b.raw.state === 'OPEN' ? 0 : 1));
      const nextWave: CollectedIssueEntry[] = [];
      for (let i = 0; i < pending.length; i += SUBISSUE_BATCH_SIZE) {
        if (collectedByNodeId.size >= MAX_EPIC_ISSUES) { truncated = true; break; }
        const batch = pending.slice(i, i + SUBISSUE_BATCH_SIZE);
        for (const p of batch) { expandedNodeIds.add(p.raw.id); }
        const resp = await this.transport.query(
          GQL.nodesSubIssues, { ids: batch.map((p) => p.raw.id) },
          nodesSubIssuesS, `epic subIssues depth ${depth} batch ${Math.floor(i / SUBISSUE_BATCH_SIZE) + 1}`, signal,
        );
        for (const node of nonNull(resp.nodes)) {
          if (node.__typename !== 'Issue' || !('subIssues' in node)) { continue; }
          const parent = collectedByNodeId.get(node.id);
          if (parent === undefined) { continue; }
          appendChildren(parent, node.subIssues.nodes, nextWave);
          await paginateParentSubIssues(parent, node.subIssues.pageInfo.hasNextPage, node.subIssues.pageInfo.endCursor, nextWave);
        }
      }
      currentWave = nextWave;
    }
    if (currentWave.some((e) => !expandedNodeIds.has(e.raw.id))) { truncated = true; }

    const initialChanges: ActiveChange[] = nonNull(data.repository.pullRequests.nodes)
      .map((pr) => mapPullRequest(pr, epicTarget.repoKey, ctx));
    for (const repo of repos) {
      if (repo.repoKey === epicTarget.repoKey) { continue; }
      const prData = await this.transport.query(GQL.repoOpenPrs, { owner: repo.owner, name: repo.name }, repoOpenPrsS, `open PRs (${repo.slug})`, signal);
      if (prData.repository === null) { throw new PermanentFactoryError(`Repository '${repo.slug}' not found`); }
      if (prData.repository.pullRequests.pageInfo.hasNextPage) { truncated = true; }
      for (const pr of nonNull(prData.repository.pullRequests.nodes)) { initialChanges.push(mapPullRequest(pr, repo.repoKey, ctx)); }
    }

    const entries = [...collectedByNodeId.values()];
    const enrichByNodeId = await this.enrichOpenIssues(entries, signal);
    const { items: internalItems, activeChanges } = reconcileActiveItemsAndChanges(entries, enrichByNodeId, initialChanges, ctx);
    const ext = await this.fetchExternalBlockingTargets(primary, internalItems, ctx, signal);
    return {
      provider: this.provider,
      scope: { project: scope.project, ...(multiRepo ? { projects: repos.map((r) => r.slug) } : {}), rootId: canonicalRootId },
      items: [...internalItems, ...ext.externalItems], activeChanges, truncated: truncated || ext.truncated,
    };
  }

  private async enrichOpenIssues(
    entries: readonly CollectedIssueEntry[], signal?: AbortSignal,
  ): Promise<ReadonlyMap<string, RawIssueEnrichment>> {
    const targetIds = entries
      .filter((e) => e.raw.state === 'OPEN' || requiresPostMergeReceipts(e.raw))
      .map((e) => e.raw.id);
    const result = new Map<string, RawIssueEnrichment>();
    let omitProjectItems = false;
    for (let i = 0; i < targetIds.length; i += ENRICH_CHUNK_SIZE) {
      const chunk = targetIds.slice(i, i + ENRICH_CHUNK_SIZE);
      const chunkNumber = Math.floor(i / ENRICH_CHUNK_SIZE) + 1;
      let data: z.infer<typeof enrichNodesS>;
      if (omitProjectItems) {
        data = await this.transport.query(
          GQL.enrichNodesWithoutProjectItems,
          { ids: chunk },
          enrichNodesS,
          `enrich open issues chunk ${chunkNumber} (no projectItems)`,
          signal,
        );
      } else {
        try {
          data = await this.transport.query(
            GQL.enrichNodes,
            { ids: chunk },
            enrichNodesS,
            `enrich open issues chunk ${chunkNumber}`,
            signal,
          );
        } catch (err) {
          if (!isMissingReadProjectScopeError(err)) {
            throw err;
          }
          omitProjectItems = true;
          if (
            process.env['BMF_DEBUG'] === '1' ||
            (process.env['DEBUG'] !== undefined && process.env['DEBUG'].trim().length > 0)
          ) {
            process.stderr.write(
              '[work-graph] Warning: GitHub token lacks read:project scope; retrying issue enrichment without ProjectV2 status fields.\n',
            );
          }
          data = await this.transport.query(
            GQL.enrichNodesWithoutProjectItems,
            { ids: chunk },
            enrichNodesS,
            `enrich open issues chunk ${chunkNumber} (no projectItems)`,
            signal,
          );
        }
      }
      for (const node of nonNull(data.nodes)) {
        if (node.__typename === 'Issue' && 'id' in node) { result.set(node.id, node); }
      }
    }
    return result;
  }

  private async fetchExternalBlockingTargets(
    primary: ValidatedRepo, internalItems: readonly WorkItem[], ctx: IdFormatContext, signal?: AbortSignal,
  ): Promise<{ readonly externalItems: readonly WorkItem[]; readonly truncated: boolean }> {
    const internalIds = new Set(internalItems.map((i) => i.id));
    const directTargets = new Map<WorkItemId, { readonly owner: string; readonly name: string; readonly repoKey: string; readonly number: number }>();
    for (const item of internalItems) {
      if (item.state !== 'open') { continue; }
      for (const ref of item.blocking) {
        if (ref.state !== 'open' || internalIds.has(ref.id) || directTargets.has(ref.id)) { continue; }
        const parsed = parseCanonicalRef(ref.id, primary);
        if (parsed !== undefined) { directTargets.set(ref.id, parsed); }
      }
    }
    if (directTargets.size === 0) { return { externalItems: [], truncated: false }; }
    const sortedTargets = [...directTargets.entries()]
      .toSorted(([a], [b]) => compareWorkItemIds(a, b))
      .map(([, target]) => target);
    const byRepo = new Map<string, { readonly owner: string; readonly name: string; readonly repoKey: string; readonly numbers: number[] }>();
    for (const target of sortedTargets.slice(0, MAX_EXTERNAL_TARGETS)) {
      const group = byRepo.get(target.repoKey) ?? { owner: target.owner, name: target.name, repoKey: target.repoKey, numbers: [] };
      group.numbers.push(target.number);
      byRepo.set(target.repoKey, group);
    }
    const byId = new Map<WorkItemId, WorkItem>();
    for (const group of byRepo.values()) {
      const fields = group.numbers.map((n) => `ext_${n}: issue(number: ${n}) { number title body state url repository { nameWithOwner } blockedBy(first: 10) { nodes { number state title repository { nameWithOwner } } } blocking(first: 10) { nodes { number state title url repository { nameWithOwner } blockedBy(first: 10) { nodes { number state title repository { nameWithOwner } } } blocking(first: 10) { nodes { number state title url repository { nameWithOwner } } } } } }`).join(' ');
      const resp = await this.transport.query(
        `query($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { ${fields} } }`,
        { owner: group.owner, name: group.name }, externalTargetsRespS, `external blocking targets (${group.owner}/${group.name})`, signal,
      );
      for (const raw of Object.values(resp.repository ?? {})) {
        if (raw === null || raw.state !== 'OPEN') { continue; }
        const rKey = raw.repository?.nameWithOwner.toLowerCase() ?? group.repoKey;
        const id = formatRepoItemId(rKey, raw.number, ctx);
        if (internalIds.has(id) || byId.has(id)) { continue; }
        const rawBody = raw.body ?? '';
        const bodyDeps = parseQualifiedDependencies(rawBody);
        const blockedByTargets = buildBodyTargetMap(bodyDeps.blockedBy, rKey, ctx);
        const blockingTargets = buildBodyTargetMap(bodyDeps.blocks, rKey, ctx);
        const blockingNodes = nonNull(raw.blocking.nodes);
        byId.set(id, {
          id, title: raw.title, state: 'open', ...(raw.url === undefined ? {} : { url: raw.url }), body: rawBody, labels: [],
          parentId: null, childIds: [], external: true,
          blockedBy: nonNull(raw.blockedBy.nodes).map((r) => mapRef(r, rKey, ctx, blockedByTargets)),
          blocking: blockingNodes.map((r) => mapRef(r, rKey, ctx, blockingTargets)),
        });
        for (const hop2 of blockingNodes) {
          const hop2RepoKey = hop2.repository?.nameWithOwner.toLowerCase() ?? rKey;
          const hop2Id = formatRepoItemId(hop2RepoKey, hop2.number, ctx);
          if (hop2.state !== 'OPEN' || internalIds.has(hop2Id) || byId.has(hop2Id)) { continue; }
          const hop2BlockedBy = nonNull(hop2.blockedBy?.nodes ?? []).map((r) => mapRef(r, hop2RepoKey, ctx));
          if (!hop2BlockedBy.some((r) => r.id === id)) { hop2BlockedBy.push({ id, state: 'open', title: raw.title }); }
          byId.set(hop2Id, {
            id: hop2Id, title: hop2.title ?? formatWorkItemId(hop2Id), state: 'open', ...(hop2.url === undefined ? {} : { url: hop2.url }),
            body: '', labels: [], parentId: null, childIds: [], external: true,
            blockedBy: hop2BlockedBy, blocking: nonNull(hop2.blocking?.nodes ?? []).map((r) => mapRef(r, hop2RepoKey, ctx)),
          });
        }
      }
    }
    return { externalItems: [...byId.values()], truncated: sortedTargets.length > MAX_EXTERNAL_TARGETS };
  }

  private async resolveIssueNode(
    owner: string, name: string, num: number, signal?: AbortSignal,
  ): Promise<{ readonly repositoryId: string; readonly issueId: string; readonly body: string }> {
    const data = await this.transport.query(GQL.issueId, { owner, name, number: num }, issueNodeIdS, `resolve issue ${owner}/${name}#${num}`, signal);
    if (data.repository === null || data.repository.issue === null) {
      throw new PermanentFactoryError(`Issue ${owner}/${name}#${num} not found`);
    }
    return { repositoryId: data.repository.id, issueId: data.repository.issue.id, body: data.repository.issue.body ?? '' };
  }

  private async attachParsedEdges(
    owner: string, name: string, repositoryId: string, issueNodeId: string, parsed: ParsedEdges, signal?: AbortSignal,
  ): Promise<{ readonly parentLinked?: WorkItemId; readonly blockedByLinked: readonly WorkItemId[]; readonly blocksLinked: readonly WorkItemId[]; readonly labelsApplied: readonly string[] }> {
    let parentLinked: WorkItemId | undefined;
    if (parsed.parentTarget !== undefined) {
      const parent = await this.resolveIssueNode(parsed.parentTarget.owner, parsed.parentTarget.name, parsed.parentTarget.number, signal);
      await this.transport.query(GQL.addSubIssue, { parentId: parent.issueId, childId: issueNodeId }, ackS, `addSubIssue ${formatWorkItemId(parsed.parentTarget.displayId)}`, signal);
      parentLinked = parsed.parentTarget.displayId;
    }
    const blockedByLinked: WorkItemId[] = [];
    for (const target of parsed.blockedByTargets) {
      const blocker = await this.resolveIssueNode(target.owner, target.name, target.number, signal);
      await this.transport.query(GQL.addBlockedBy, { issueId: issueNodeId, blockingIssueId: blocker.issueId }, ackS, `addBlockedBy ${formatWorkItemId(target.displayId)}`, signal);
      blockedByLinked.push(target.qualifiedDisplayId);
    }
    const blocksLinked: WorkItemId[] = [];
    for (const target of parsed.blocksTargets) {
      const downstream = await this.resolveIssueNode(target.owner, target.name, target.number, signal);
      await this.transport.query(GQL.addBlockedBy, { issueId: downstream.issueId, blockingIssueId: issueNodeId }, ackS, `addBlocks ${formatWorkItemId(target.displayId)}`, signal);
      blocksLinked.push(target.qualifiedDisplayId);
    }
    if (parsed.labels.length > 0) {
      const labelIds: string[] = [];
      for (const labelName of parsed.labels) {
        const looked = await this.transport.query(GQL.labelLookup, { owner, name, labelName }, labelLookupS, `lookup label '${labelName}'`, signal);
        const existingId = looked.repository?.label?.id;
        const lowLabel = labelName.toLowerCase();
        const color = lowLabel.startsWith('hold:') ? 'd93f0b'
          : lowLabel.startsWith('archetype:') ? '1d76db' : '0e8a16';
        labelIds.push(
          existingId ?? (await this.transport.query(
            GQL.createLabel,
            { repositoryId, name: labelName, color },
            createLabelS, `create label '${labelName}'`, signal,
          )).createLabel.label.id,
        );
      }
      await this.transport.query(GQL.addLabels, { labelableId: issueNodeId, labelIds }, ackS, 'addLabelsToLabelable', signal);
    }
    return { ...(parentLinked === undefined ? {} : { parentLinked }), blockedByLinked, blocksLinked, labelsApplied: parsed.labels };
  }

  async createWorkItem(input: CreateWorkItemInput, signal?: AbortSignal): Promise<CreatedWorkItemResult> {
    const { owner, name } = splitValidatedGithubRepoSlug(input.project);
    const title = input.title.trim();
    if (title.length === 0) { throw new PermanentFactoryError('Issue title must be non-empty'); }
    if (input.boardNumber === undefined && Object.keys(input.fields ?? {}).length > 0) {
      throw new PermanentFactoryError('Cannot set project fields without boardNumber (--project)');
    }
    const archetype = input.archetype === undefined ? undefined : parseIssueArchetypeStrict(input.archetype);
    const parsedEdges = parseEdgesInput(owner, name, input, archetype);
    const repoData = await this.transport.query(GQL.repoId, { owner, name }, repoIdS, `resolve repo ${input.project}`, signal);
    if (repoData.repository === null) { throw new PermanentFactoryError(`Repository '${input.project}' not found`); }
    const body = renderWorkItemBody({
      ...(archetype === undefined ? {} : { archetype }),
      ...(input.body === undefined ? {} : { body: input.body }),
      ...(input.ownedPaths === undefined ? {} : { ownedPaths: input.ownedPaths }),
      ...(input.doneCondition === undefined ? {} : { doneCondition: input.doneCondition }),
      ...(input.verification === undefined ? {} : { verification: input.verification }),
      blockedBy: parsedEdges.blockedByTargets.map((t) => t.qualifiedDisplayId),
      blocks: parsedEdges.blocksTargets.map((t) => t.qualifiedDisplayId),
    });
    const issue = (await this.transport.query(
      GQL.createIssue, { repositoryId: repoData.repository.id, title, body }, createIssueS, 'createIssue', signal,
    )).createIssue.issue;
    try {
      const linked = await this.attachParsedEdges(owner, name, repoData.repository.id, issue.id, parsedEdges, signal);
      let boardItemId: string | undefined;
      const fieldsUpdated: string[] = [];
      if (input.boardNumber !== undefined) {
        const projData = await this.transport.query(GQL.project, { owner, name, projectNumber: input.boardNumber }, projLookupS, `lookup project #${input.boardNumber}`, signal);
        const project = projData.repository?.owner?.projectV2;
        if (project === null || project === undefined) {
          throw new PermanentFactoryError(`GitHub Project #${input.boardNumber} not found for '${input.project}'`);
        }
        boardItemId = (await this.transport.query(
          GQL.addProjItem, { projectId: project.id, contentId: issue.id }, addProjItemS, `addProjectV2ItemById #${input.boardNumber}`, signal,
        )).addProjectV2ItemById.item.id;
        const pFields = nonNull(project.fields.nodes).filter(isKnownProjField);
        for (const [fName, rawVal] of Object.entries(input.fields ?? {})) {
          const field = pFields.find((f) => f.name.toLowerCase() === fName.toLowerCase());
          if (field === undefined) { throw new PermanentFactoryError(`Project #${input.boardNumber} field '${fName}' not found`); }
          await this.transport.query(
            GQL.updateField,
            { projectId: project.id, itemId: boardItemId, fieldId: field.id, value: buildProjectFieldPayload(field, rawVal, input.boardNumber) },
            ackS, `updateProjectV2ItemFieldValue (${field.name})`, signal,
          );
          fieldsUpdated.push(`${field.name}=${rawVal}`);
        }
      }
      return {
        id: String(issue.number), url: issue.url, ...(linked.parentLinked === undefined ? {} : { parentId: linked.parentLinked }),
        blockedByIds: linked.blockedByLinked, blocksIds: linked.blocksLinked, labelsApplied: linked.labelsApplied,
        ...(boardItemId === undefined ? {} : { boardItemId }), fieldsUpdated,
      };
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new WorkItemPostCreateError(String(issue.number), issue.url, detail, {
        retryable: err instanceof TransientFactoryError, cause: err,
      });
    }
  }

  async linkWorkItem(input: LinkWorkItemInput, signal?: AbortSignal): Promise<LinkedWorkItemResult> {
    const { owner, name } = splitValidatedGithubRepoSlug(input.project);
    const issueNum = parseIssueNumber(input.id, 'issue number');
    const parsedEdges = parseEdgesInput(owner, name, input);
    const target = await this.resolveIssueNode(owner, name, issueNum, signal);
    const linked = await this.attachParsedEdges(owner, name, target.repositoryId, target.issueId, parsedEdges, signal);
    const hasQualifiedEdges =
      parsedEdges.blockedByTargets.some((t) => t.targetState !== DEFAULT_DEPENDENCY_TARGET_STATE) ||
      parsedEdges.blocksTargets.some((t) => t.targetState !== DEFAULT_DEPENDENCY_TARGET_STATE);
    if (hasQualifiedEdges) {
      const updatedBody = upsertQualifiedDependenciesInBody(target.body, {
        blockedBy: parsedEdges.blockedByTargets.map((t) => t.qualifiedDisplayId),
        blocks: parsedEdges.blocksTargets.map((t) => t.qualifiedDisplayId),
      });
      if (updatedBody !== target.body) {
        await this.transport.query(
          GQL.updateIssueBody, { issueId: target.issueId, body: updatedBody }, ackS, `updateIssueBody #${issueNum}`, signal,
        );
      }
    }
    return {
      id: String(issueNum), ...(linked.parentLinked === undefined ? {} : { parentLinked: linked.parentLinked }),
      blockedByLinked: linked.blockedByLinked, blocksLinked: linked.blocksLinked, labelsApplied: linked.labelsApplied,
    };
  }
}
