/**
 * @fileoverview GitHub `gh` GraphQL adapter for `ChangeReviewHostPort` and thin local
 * worktree discovery & cleanup implementation of `ReapEnvironmentPort`.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';

import {
  FACTORY_REVIEW_COMMENT_MARKER, parseFactoryReviewComment,
  type ChangeCheckSummary, type ChangeReviewHostPort, type ChangeReviewSnapshot,
  type LocalWorktreeEntry, type ReapEnvironmentPort, type RemoteChangeState,
} from '../domain/change-ops.js';
import { PermanentFactoryError } from '../domain/errors.js';
import { splitValidatedGithubRepoSlug } from '../lib/repo-slug.js';
import { createGhGraphqlTransport, type GithubGraphqlTransport, type GraphqlVariableValue } from './github-work-graph.js';
import { buildScrubbedEnv, formatProcessFailure, runProcess, SAFE_GIT_ARGS, type RunProcessOptions, type RunProcessResult } from './process.js';

export type LocalProcessRunner = (options: RunProcessOptions) => Promise<RunProcessResult>;
export interface LocalReapEnvironmentOptions {
  readonly runner?: LocalProcessRunner; readonly sourceRoot?: string; readonly taskRoot?: string;
  readonly sourceEnv?: Readonly<Record<string, string | undefined>>;
}

const BRANCH_BATCH = 25;
const LOCAL_MS = 30_000;
const APPLY_MS = 120_000;
const SAFE_WS_TASK_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const WS_ENV: readonly string[] = ['WS_SOURCE_ROOT', 'WS_TASK_ROOT', 'WS_CATALOG_DIR', 'WS_MISE_BIN', 'WS_FLOW_PATH'];
const FAIL_CONC: ReadonlySet<string> = new Set(['FAILURE', 'TIMED_OUT', 'CANCELLED', 'STARTUP_FAILURE', 'STALE', 'ACTION_REQUIRED']);
const PR_REVIEW_GQL = `query($owner: String!, $name: String!, $number: Int!) { repository(owner: $owner, name: $name) { pullRequest(number: $number) { number title url state headRefOid statusCheckRollup { state contexts(first: 100) { nodes { __typename ... on CheckRun { name status conclusion } ... on StatusContext { context state } } } } comments(last: 50) { nodes { body } } } } }`;
const prStateS = z.enum(['OPEN', 'MERGED', 'CLOSED']);
const ctxS = z.discriminatedUnion('__typename', [
  z.object({ __typename: z.literal('CheckRun'), name: z.string(), status: z.string(), conclusion: z.string().nullable().optional() }),
  z.object({ __typename: z.literal('StatusContext'), context: z.string(), state: z.string() }),
]);
const rollupS = z.object({ state: z.string().nullable().optional(), contexts: z.object({ nodes: z.array(ctxS.nullable()) }) });
const prReviewS = z.object({ repository: z.object({ pullRequest: z.object({ number: z.number().int().positive(), title: z.string().optional(), url: z.string().optional(), state: prStateS, headRefOid: z.string().nullable().optional(), statusCheckRollup: rollupS.nullable().optional(), comments: z.object({ nodes: z.array(z.object({ body: z.string() }).nullable()) }) }).nullable() }).nullable() });
const branchBatchS = z.object({ repository: z.record(z.string(), z.object({ nodes: z.array(z.object({ state: prStateS }).nullable()) })).nullable() });

function summarizeChecks(rollup: z.infer<typeof rollupS> | null | undefined): ChangeCheckSummary {
  const contexts = (rollup?.contexts.nodes ?? []).filter((n) => n !== null);
  let failing = 0;
  let pending = 0;
  for (const ctx of contexts) {
    if (ctx.__typename === 'StatusContext') {
      const s = ctx.state.toUpperCase();
      if (s === 'FAILURE' || s === 'ERROR') { failing += 1; } else if (s === 'PENDING' || s === 'EXPECTED') { pending += 1; }
    } else if (FAIL_CONC.has((ctx.conclusion ?? '').toUpperCase())) { failing += 1; }
    else if (ctx.status.toUpperCase() !== 'COMPLETED') { pending += 1; }
  }
  const rs = (rollup?.state ?? '').toUpperCase();
  return { overall: failing > 0 || rs === 'FAILURE' || rs === 'ERROR' ? 'FAIL' : pending > 0 || rs === 'PENDING' || rs === 'EXPECTED' ? 'PENDING' : contexts.length > 0 || rs === 'SUCCESS' ? 'PASS' : 'UNKNOWN', total: contexts.length, failing, pending };
}

/** GitHub `gh` GraphQL implementation of `ChangeReviewHostPort`. */
export class GithubChangeOpsAdapter implements ChangeReviewHostPort {
  readonly provider = 'github';
  private readonly transport: GithubGraphqlTransport;

  constructor(transport: GithubGraphqlTransport = createGhGraphqlTransport()) { this.transport = transport; }

  async fetchChangeReview(repo: string, changeNumber: number, signal?: AbortSignal): Promise<ChangeReviewSnapshot> {
    const { owner, name } = splitValidatedGithubRepoSlug(repo);
    const data = await this.transport.query(PR_REVIEW_GQL, { owner, name, number: changeNumber }, prReviewS, `PR review (${repo}#${changeNumber})`, signal);
    const pr = data.repository?.pullRequest;
    if (pr === null || pr === undefined) { throw new PermanentFactoryError(`Pull request ${repo}#${changeNumber} not found`); }
    const latest = pr.comments.nodes.filter((n) => n !== null).toReversed().find((c) => c.body.includes(FACTORY_REVIEW_COMMENT_MARKER));
    return {
      provider: this.provider, repo: `${owner}/${name}`, changeNumber: pr.number,
      ...(pr.url === undefined ? {} : { url: pr.url }), ...(pr.title === undefined ? {} : { title: pr.title }),
      state: pr.state, headSha: pr.headRefOid ?? null, checks: summarizeChecks(pr.statusCheckRollup),
      review: latest === undefined ? null : parseFactoryReviewComment(latest.body),
    };
  }

  async fetchChangeStatesByBranch(repo: string, branches: readonly string[], signal?: AbortSignal): Promise<ReadonlyMap<string, RemoteChangeState>> {
    const { owner, name } = splitValidatedGithubRepoSlug(repo);
    const unique = [...new Set(branches.map((b) => b.trim()).filter((b) => b.length > 0))];
    const states = new Map<string, RemoteChangeState>();
    for (let offset = 0; offset < unique.length; offset += BRANCH_BATCH) {
      const batch = unique.slice(offset, offset + BRANCH_BATCH);
      const vars: Record<string, GraphqlVariableValue> = { owner, name };
      batch.forEach((b, i) => { vars[`b${i}`] = b; });
      const decls = batch.map((_, i) => `$b${i}: String!`).join(', ');
      const sels = batch.map((_, i) => `b${i}: pullRequests(headRefName: $b${i}, first: 10, states: [OPEN, MERGED, CLOSED], orderBy: { field: UPDATED_AT, direction: DESC }) { nodes { state } }`).join(' ');
      const data = await this.transport.query(`query($owner: String!, $name: String!, ${decls}) { repository(owner: $owner, name: $name) { ${sels} } }`, vars, branchBatchS, `branch PR states (${repo})`, signal);
      if (data.repository === null) { throw new PermanentFactoryError(`Repository '${repo}' not found`); }
      batch.forEach((b, i) => {
        const found = new Set((data.repository?.[`b${i}`]?.nodes ?? []).filter((n) => n !== null).map((n) => n.state));
        states.set(b, found.has('OPEN') ? 'OPEN' : found.has('MERGED') ? 'MERGED' : found.has('CLOSED') ? 'CLOSED' : 'NO_PR');
      });
    }
    return states;
  }
}

function validateWsTaskName(rawTaskName: string): string {
  if (rawTaskName.length === 0 || rawTaskName !== rawTaskName.trim()) {
    throw new PermanentFactoryError(
      `Invalid workspace taskName '${rawTaskName}': must be non-empty without leading or trailing whitespace`,
    );
  }
  if (!SAFE_WS_TASK_NAME_RE.test(rawTaskName)) {
    throw new PermanentFactoryError(
      `Invalid workspace taskName '${rawTaskName}': must start with an alphanumeric character and use only [A-Za-z0-9._/-]`,
    );
  }
  if (
    rawTaskName.includes('..') ||
    rawTaskName.includes('//') ||
    rawTaskName.endsWith('/') ||
    rawTaskName.endsWith('.') ||
    rawTaskName.split('/').some((seg): boolean => seg === '' || seg === '.' || seg === '..')
  ) {
    throw new PermanentFactoryError(
      `Invalid workspace taskName '${rawTaskName}': path traversal and empty/dot segments are forbidden`,
    );
  }
  return rawTaskName;
}

function safeRealPath(target: string): string {
  const resolved = path.resolve(target);
  try { return fs.realpathSync(resolved); } catch { return resolved; }
}
/** Parses `git worktree list --porcelain` output into path and branch pairs. */
export function parseGitWorktreePorcelain(raw: string): readonly { readonly path: string; readonly branch: string | null }[] {
  return raw.replaceAll('\r\n', '\n').split(/\n\n+/).flatMap((stanza) => {
    const lines = stanza.split('\n');
    const wt = lines.find((l) => l.startsWith('worktree '))?.slice(9).trim();
    return wt === undefined || wt.length === 0 ? [] : [{ path: wt, branch: lines.find((l) => l.startsWith('branch refs/heads/'))?.slice(18).trim() ?? null }];
  });
}
/** Creates the local `git`/`ws` implementation of `ReapEnvironmentPort`. */
export function createLocalReapEnvironment(options: LocalReapEnvironmentOptions = {}): ReapEnvironmentPort {
  const runner = options.runner ?? runProcess;
  const sourceEnv = options.sourceEnv ?? process.env;
  const homeDir = sourceEnv['HOME'] ?? os.homedir();
  const [sourceRoot, taskRoot] = [options.sourceRoot ?? sourceEnv['WS_SOURCE_ROOT'] ?? path.join(homeDir, 'src', 'github.com'), options.taskRoot ?? sourceEnv['WS_TASK_ROOT'] ?? path.join(homeDir, 'worktrees', 'github.com')];
  const exec = (bin: string, argv: readonly string[], cwd: string, env: Record<string, string>, timeoutMs: number, signal?: AbortSignal): Promise<RunProcessResult> =>
    runner({ bin, argv, cwd, env, timeoutMs, ...(signal === undefined ? {} : { signal }) });
  const execOrThrow = async (label: string, bin: string, argv: readonly string[], cwd: string, env: Record<string, string>, timeoutMs: number, signal?: AbortSignal): Promise<RunProcessResult> => {
    const res = await exec(bin, argv, cwd, env, timeoutMs, signal);
    if (res.exitCode !== 0) { throw new PermanentFactoryError(formatProcessFailure(label, res)); }
    return res;
  };
  return {
    async listWorktrees(repo: string, signal?: AbortSignal): Promise<readonly LocalWorktreeEntry[]> {
      const { owner, name } = splitValidatedGithubRepoSlug(repo);
      const [canonicalDir, managedDir] = [path.join(sourceRoot, owner, name), path.join(taskRoot, owner, name)];
      if (!fs.existsSync(canonicalDir) || !fs.existsSync(managedDir)) { return []; }
      const managedPrefix = `${safeRealPath(managedDir)}${path.sep}`;
      const gitEnv = buildScrubbedEnv(sourceEnv);
      const listRes = await execOrThrow(`git worktree list (${repo})`, 'git', [...SAFE_GIT_ARGS, 'worktree', 'list', '--porcelain'], canonicalDir, gitEnv, LOCAL_MS, signal);
      const results: LocalWorktreeEntry[] = [];
      for (const entry of parseGitWorktreePorcelain(listRes.stdout)) {
        if (entry.branch === null) { continue; }
        const resolved = safeRealPath(entry.path);
        if (!resolved.startsWith(managedPrefix)) { continue; }
        const st = await exec('git', [...SAFE_GIT_ARGS, 'status', '--porcelain'], resolved, gitEnv, LOCAL_MS, signal);
        results.push({ path: resolved, branch: entry.branch, dirty: st.exitCode !== 0 || st.stdout.trim().length > 0, taskName: entry.branch.startsWith('task/') ? entry.branch.slice(5) : entry.branch });
      }
      return results;
    },
    finishWorktree: async (repo: string, taskName: string, signal?: AbortSignal): Promise<void> => {
      const { owner, name } = splitValidatedGithubRepoSlug(repo);
      const canonicalRepo = `${owner}/${name}`;
      const validatedTaskName = validateWsTaskName(taskName);
      await execOrThrow(
        `ws finish ${canonicalRepo} ${validatedTaskName}`,
        'ws',
        ['finish', canonicalRepo, validatedTaskName],
        homeDir,
        buildScrubbedEnv(sourceEnv, WS_ENV),
        APPLY_MS,
        signal,
      );
    },
  };
}
