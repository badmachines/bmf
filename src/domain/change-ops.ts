/**
 * @fileoverview Provider-agnostic PR/MR review parsing, worker fix-brief formatting,
 * host/local reap hexagonal ports, and deterministic worktree reap planning.
 */

import { PermanentFactoryError } from './errors.js';

/** HTML marker identifying Factory's upserted PR review summary comment. */
export const FACTORY_REVIEW_COMMENT_MARKER = '<!-- badmachines-factory-review -->';

export type ChangeReviewVerdict = 'PASS' | 'ACTION_REQUIRED' | 'UNKNOWN';
export type ReviewFindingSeverity = 'BLOCKER' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NIT' | 'UNKNOWN';
export type RemoteChangeState = 'OPEN' | 'MERGED' | 'CLOSED' | 'NO_PR';
export type ChangeCheckOverall = 'PASS' | 'FAIL' | 'PENDING' | 'UNKNOWN';
export type WorktreeReapDisposition = 'reap' | 'skip_dirty' | 'warn_closed' | 'keep';

export interface ReviewFinding {
  readonly id: number; readonly severity: ReviewFindingSeverity; readonly location: string;
  readonly category: string; readonly body: string; readonly remedy: string | null;
}
export interface ParsedReviewPass {
  readonly verdict: ChangeReviewVerdict; readonly reviewedCommit: string | null; readonly summary: string;
  readonly findings: readonly ReviewFinding[]; readonly actionableCount: number;
}
export interface ChangeCheckSummary {
  readonly overall: ChangeCheckOverall; readonly total: number; readonly failing: number; readonly pending: number;
}
export interface ChangeReviewSnapshot {
  readonly provider: string; readonly repo: string; readonly changeNumber: number;
  readonly url?: string; readonly title?: string; readonly state: RemoteChangeState;
  readonly headSha: string | null; readonly checks: ChangeCheckSummary; readonly review: ParsedReviewPass | null;
}
export interface LocalWorktreeEntry {
  readonly path: string; readonly branch: string; readonly taskName: string; readonly dirty: boolean;
}
export interface WorktreeReapDecision {
  readonly worktree: LocalWorktreeEntry; readonly remoteState: RemoteChangeState; readonly disposition: WorktreeReapDisposition; readonly reason: string;
}
export interface ReapPlan {
  readonly reapWorktrees: readonly WorktreeReapDecision[]; readonly warnClosedWorktrees: readonly WorktreeReapDecision[];
  readonly skippedDirtyWorktrees: readonly WorktreeReapDecision[]; readonly keptWorktrees: readonly WorktreeReapDecision[];
}
/** Provider-agnostic host port for fetching PR/MR review passes and branch change states. */
export interface ChangeReviewHostPort {
  readonly provider: string;
  fetchChangeReview(repo: string, changeNumber: number, signal?: AbortSignal): Promise<ChangeReviewSnapshot>;
  fetchChangeStatesByBranch(repo: string, branches: readonly string[], signal?: AbortSignal): Promise<ReadonlyMap<string, RemoteChangeState>>;
}
/** Local workspace discovery/cleanup port for stateless `factory reap`. */
export interface ReapEnvironmentPort {
  listWorktrees(repo: string, signal?: AbortSignal): Promise<readonly LocalWorktreeEntry[]>;
  finishWorktree(repo: string, taskName: string, signal?: AbortSignal): Promise<void>;
}

const SEVERITY_RANK: Readonly<Record<ReviewFindingSeverity, number>> = { BLOCKER: 0, HIGH: 1, MEDIUM: 2, LOW: 3, NIT: 4, UNKNOWN: 5 };
const SEVERITY_MAP: Readonly<Record<string, ReviewFindingSeverity>> = { BLOCKER: 'BLOCKER', HIGH: 'HIGH', MEDIUM: 'MEDIUM', LOW: 'LOW', NIT: 'NIT' };
const ACTIONABLE: ReadonlySet<ReviewFindingSeverity> = new Set(['BLOCKER', 'HIGH']);
const REMEDY_MARKERS: readonly string[] = ['_remedy:_', '**remedy:**', '_remedy_:'];
const BULLET_RE = /^-\s+\*\*(?:#(\d+)\s+)?\[([A-Za-z_]+)\]\*\*/;
const extractLastSha = (line: string): string | null =>
  ([...line.matchAll(/`([0-9a-f]{7,40})`/gi)].at(-1)?.[1] ?? [...line.matchAll(/\b([0-9a-f]{7,40})\b/gi)].at(-1)?.[1])?.toLowerCase() ?? null;
function takeDelimited(rest: string, open: string, close: string): { readonly value: string; readonly rest: string } {
  if (!rest.startsWith(open)) { return { value: '', rest }; }
  const end = rest.indexOf(close, open.length);
  return end > 0 ? { value: rest.slice(open.length, end).trim(), rest: rest.slice(end + close.length).trim() } : { value: '', rest };
}
function parseFindingBullet(bullet: string, fallbackId: number): ReviewFinding | null {
  const head = BULLET_RE.exec(bullet);
  if (head === null || head[2] === undefined) { return null; }
  const id = head[1] !== undefined ? Number(head[1]) : fallbackId;
  const severity: ReviewFindingSeverity = SEVERITY_MAP[head[2].trim().toUpperCase()] ?? 'UNKNOWN';
  const loc = takeDelimited(takeDelimited(bullet.slice(head[0].length).trim(), '_(', ')_').rest, '`', '`');
  const catRaw = takeDelimited(loc.rest, '(', ')');
  const category = (catRaw.value.split(',')[0] ?? '').trim();
  const rest = catRaw.rest.replace(/^(?:—|–|-\s)/, '').trim();
  const lower = rest.toLowerCase();
  const hit = REMEDY_MARKERS.map((m) => ({ idx: lower.indexOf(m), len: m.length })).find((x) => x.idx >= 0);
  if (hit === undefined) { return { id, severity, location: loc.value, category, body: rest, remedy: null }; }
  const rem = rest.slice(hit.idx + hit.len).trim();
  return { id, severity, location: loc.value, category, body: rest.slice(0, hit.idx).trim(), remedy: rem.length > 0 ? rem : null };
}
/** Parses a Factory PR review comment marked with `FACTORY_REVIEW_COMMENT_MARKER` in linear time. */
export function parseFactoryReviewComment(commentBody: string): ParsedReviewPass | null {
  if (!commentBody.includes(FACTORY_REVIEW_COMMENT_MARKER)) { return null; }
  let verdict: ChangeReviewVerdict = 'UNKNOWN';
  let reviewedCommit: string | null = null;
  let summary = '';
  const primary: string[] = [];
  const remaining: string[] = [];
  let inRemaining = false;
  let active: string[] | null = null;
  const flush = (): void => {
    if (active === null) { return; }
    const joined = active.join(' ').trim();
    if (joined.length > 0) { (inRemaining ? remaining : primary).push(joined); }
    active = null;
  };
  for (const rawLine of commentBody.replaceAll('\r\n', '\n').replaceAll('\r', '\n').split('\n')) {
    const t = rawLine.trim();
    if (t.length === 0 || t.startsWith('<!--')) { flush(); }
    else if (t.startsWith('## ') && verdict === 'UNKNOWN') {
      flush();
      const tail = t.slice(Math.max(t.lastIndexOf('—'), t.lastIndexOf(' - ')) + 1).replaceAll('*', '').trim().toUpperCase();
      verdict = tail === 'ACTION REQUIRED' || tail === 'ACTION_REQUIRED' ? 'ACTION_REQUIRED' : tail === 'PASS' ? 'PASS' : 'UNKNOWN';
    } else if (t.startsWith('### ')) { flush(); inRemaining = /^###\s+remaining\s+findings\b/i.test(t); }
    else if (t.startsWith('- **Commit:**')) { flush(); reviewedCommit = extractLastSha(t.slice(13)); }
    else if (t.startsWith('- **Summary:**')) { flush(); summary = t.slice(14).trim(); }
    else if (BULLET_RE.test(t)) { flush(); active = [t]; }
    else if (t.startsWith('- **') || t.startsWith('#')) { flush(); }
    else if (active !== null) { active.push(t); }
  }
  flush();
  const findings = (primary.length > 0 ? primary : remaining).map((b, i) => parseFindingBullet(b, i + 1)).filter((f): f is ReviewFinding => f !== null);
  return { verdict, reviewedCommit, summary, findings, actionableCount: findings.filter((f) => ACTIONABLE.has(f.severity)).length };
}
/** Returns true when both commits are known and do not match (accepting >=7-char SHA prefixes). */
export function isReviewStale(reviewedCommit: string | null, headSha: string | null): boolean {
  if (reviewedCommit === null || headSha === null) { return false; }
  const [rev, head] = [reviewedCommit.trim().toLowerCase(), headSha.trim().toLowerCase()];
  if (rev.length === 0 || head.length === 0) { return false; }
  const [shorter, longer] = rev.length <= head.length ? [rev, head] : [head, rev];
  return rev !== head && !(shorter.length >= 7 && longer.startsWith(shorter));
}
const formatItem = (f: ReviewFinding): string =>
  `- [ ] #${f.id} [${f.severity}]${f.location.length > 0 ? ` \`${f.location}\`` : ''}${f.category.length > 0 ? ` (${f.category})` : ''}: ${f.body}${f.remedy === null ? '' : `\n  Remedy: ${f.remedy}`}`;
/** Formats a parsed Factory review pass into a worker-ready fix checklist with staleness warning and priority grouping. */
export function formatWorkerFixBrief(changeNumber: number, review: ParsedReviewPass, headSha: string | null): string {
  const sorted = review.findings.toSorted((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.id - b.id);
  const actionable = sorted.filter((f) => ACTIONABLE.has(f.severity));
  const other = sorted.filter((f) => !ACTIONABLE.has(f.severity));
  const commitLine = isReviewStale(review.reviewedCommit, headSha) && review.reviewedCommit !== null && headSha !== null
    ? [`WARNING: STALE REVIEW — reviewed ${review.reviewedCommit.slice(0, 12)}, current HEAD is ${headSha.slice(0, 12)}`]
    : review.reviewedCommit !== null || headSha !== null
      ? [`Commit: ${review.reviewedCommit?.slice(0, 12) ?? 'unknown'}${headSha === null ? '' : ` (HEAD ${headSha.slice(0, 12)})`}`] : [];
  return `${[
    `PR #${changeNumber} Fix Brief — ${review.verdict} (${review.actionableCount} actionable / ${review.findings.length} total)`,
    ...commitLine, ...(review.summary.length > 0 ? [`Summary: ${review.summary}`] : []),
    ...(sorted.length === 0 ? ['', 'No findings to fix.'] : [
      ...(actionable.length > 0 ? ['', `### Actionable (${actionable.length})`, ...actionable.map(formatItem)] : []),
      ...(other.length > 0 ? ['', `### Other Findings (${other.length})`, ...other.map(formatItem)] : []),
    ]),
  ].join('\n')}\n`;
}
/** Parses a PR/MR number (`42`, `#42`) or full change URL (`https://.../owner/repo/pull/42`). */
export function parseChangeReference(rawRef: string, explicitRepo?: string): { readonly repo: string; readonly changeNumber: number } {
  const trimmed = rawRef.trim();
  const numToken = trimmed.replace(/^#/, '');
  if (/^\d+$/.test(numToken)) {
    const changeNumber = Number(numToken);
    if (!Number.isSafeInteger(changeNumber) || changeNumber <= 0) { throw new PermanentFactoryError(`Invalid change number '${rawRef}'`); }
    const repo = explicitRepo?.trim() ?? '';
    if (repo.length === 0) { throw new PermanentFactoryError("Flag '--repo' is required when PR reference is a number"); }
    return { repo, changeNumber };
  }
  let parsedUrl: URL;
  try { parsedUrl = new URL(trimmed); } catch (err) { throw new PermanentFactoryError(`Invalid PR reference '${rawRef}': expected positive integer or PR URL`, { cause: err }); }
  const m = /^\/([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)(?:\/-)?\/(?:pull|merge_requests|pull-requests)\/(\d+)(?:\/.*)?$/.exec(parsedUrl.pathname);
  const changeNumber = m?.[2] === undefined ? Number.NaN : Number(m[2]);
  if (m === null || m[1] === undefined || !Number.isSafeInteger(changeNumber) || changeNumber <= 0) { throw new PermanentFactoryError(`Unsupported PR/MR URL '${rawRef}'`); }
  const explicit = explicitRepo?.trim();
  if (explicit !== undefined && explicit.length > 0 && explicit.toLowerCase() !== m[1].toLowerCase()) { throw new PermanentFactoryError(`PR URL repo '${m[1]}' does not match '--repo ${explicit}'`); }
  return { repo: explicit !== undefined && explicit.length > 0 ? explicit : m[1], changeNumber };
}
/** Classifies managed worktrees into deterministic reap/warn/keep buckets. */
export function computeReapPlan(worktrees: readonly LocalWorktreeEntry[], remoteStates: ReadonlyMap<string, RemoteChangeState>): ReapPlan {
  const buckets: Readonly<Record<WorktreeReapDisposition, WorktreeReapDecision[]>> = { reap: [], skip_dirty: [], warn_closed: [], keep: [] };
  for (const worktree of worktrees.toSorted((a, b) => a.taskName.localeCompare(b.taskName) || a.path.localeCompare(b.path))) {
    const remoteState: RemoteChangeState = remoteStates.get(worktree.branch) ?? 'NO_PR';
    const d: WorktreeReapDecision = remoteState === 'MERGED'
      ? worktree.dirty ? { worktree, remoteState, disposition: 'skip_dirty', reason: 'PR merged but worktree has uncommitted changes' } : { worktree, remoteState, disposition: 'reap', reason: 'PR merged and worktree is clean' }
      : remoteState === 'CLOSED' ? { worktree, remoteState, disposition: 'warn_closed', reason: 'PR closed without merge; inspect before deleting' }
      : { worktree, remoteState, disposition: 'keep', reason: remoteState === 'OPEN' ? 'PR is open' : 'No PR found for branch' };
    buckets[d.disposition].push(d);
  }
  return { reapWorktrees: buckets.reap, warnClosedWorktrees: buckets.warn_closed, skippedDirtyWorktrees: buckets.skip_dirty, keptWorktrees: buckets.keep };
}
