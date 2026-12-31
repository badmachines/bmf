/**
 * @fileoverview Provider-agnostic Work Graph domain contracts, `WorkGraphPort` hexagonal port,
 * hold-gate parsing, Markdown template rendering, and ReDoS-safe owned-path matching.
 */

import { FactoryError, PermanentFactoryError } from './errors.js';
import {
  DEFAULT_DEPENDENCY_TARGET_STATE,
  DEFAULT_LIFECYCLE_HOLD_PREFIX,
  DEPENDENCY_TARGET_STATES,
  formatArchetypeHeader,
  type DependencyTargetState,
  type IssueArchetype,
  type LifecycleReceipt,
} from './lifecycle.js';
import { normalizeRepoPath } from './path-policy.js';

export const DEFAULT_HOLD_PREFIX = DEFAULT_LIFECYCLE_HOLD_PREFIX;
export type WorkItemId = string;
export type WorkItemState = 'open' | 'closed';
export type ActiveChangeStatus = 'GREEN' | 'RUNNING' | 'ACTION_REQUIRED' | 'FAILING';
export type ActiveSignalSource = 'open-pr' | 'project-status' | 'label' | 'assignee';

export interface WorkItemActiveSignal { readonly source: ActiveSignalSource; readonly detail: string; }
export interface ActiveSignalInput {
  readonly state: WorkItemState; readonly labels: readonly string[]; readonly assignees?: readonly string[];
  readonly projectStatuses?: readonly string[]; readonly activeSignals?: readonly WorkItemActiveSignal[];
}
export interface WorkItemRef {
  readonly id: WorkItemId; readonly state: WorkItemState; readonly title?: string;
  readonly targetState?: DependencyTargetState;
}
export interface QualifiedWorkItemRef {
  readonly id: WorkItemId; readonly targetState: DependencyTargetState;
}
export interface ParsedQualifiedDependencies {
  readonly blockedBy: readonly QualifiedWorkItemRef[]; readonly blocks: readonly QualifiedWorkItemRef[];
}
export interface WorkItemSummaryCounts {
  readonly total: number; readonly completed: number; readonly percentCompleted: number;
}
export interface HoldGate { readonly label: string; readonly reason: string; }
export interface WorkGraphScope {
  readonly project: string; readonly projects?: readonly string[]; readonly rootId?: WorkItemId;
}

export interface WorkItem {
  readonly id: WorkItemId; readonly title: string; readonly state: WorkItemState; readonly url?: string;
  readonly body: string; readonly labels: readonly string[]; readonly parentId: WorkItemId | null;
  readonly childIds: readonly WorkItemId[]; readonly blockedBy: readonly WorkItemRef[];
  readonly blocking: readonly WorkItemRef[]; readonly childSummary?: WorkItemSummaryCounts;
  readonly ownedPaths?: readonly string[]; readonly assignees?: readonly string[];
  readonly projectStatuses?: readonly string[]; readonly mergedPrs?: readonly WorkItemId[];
  readonly active?: boolean; readonly activeSignals?: readonly WorkItemActiveSignal[]; readonly external?: boolean;
  readonly archetype?: IssueArchetype; readonly receipts?: readonly LifecycleReceipt[];
}
export interface ActiveChange {
  readonly id: string; readonly title: string; readonly url?: string; readonly isDraft: boolean;
  readonly headRef?: string; readonly status: ActiveChangeStatus; readonly linkedItemIds: readonly WorkItemId[];
  readonly touchedPaths: readonly string[]; readonly reviewSummary?: string;
}
export interface WorkGraphSnapshot {
  readonly provider: string; readonly scope: WorkGraphScope; readonly items: readonly WorkItem[];
  readonly activeChanges: readonly ActiveChange[]; readonly truncated?: boolean;
}
export interface WorkItemEdgesInput {
  readonly project: string; readonly parentId?: WorkItemId; readonly blockedByIds?: readonly WorkItemId[];
  readonly blocksIds?: readonly WorkItemId[]; readonly hold?: string; readonly labels?: readonly string[];
}
export interface CreateWorkItemInput extends WorkItemEdgesInput {
  readonly title: string; readonly body?: string; readonly archetype?: IssueArchetype;
  readonly ownedPaths?: readonly string[]; readonly doneCondition?: string; readonly verification?: string;
  readonly boardNumber?: number; readonly fields?: Readonly<Record<string, string>>;
}
export interface CreatedWorkItemResult {
  readonly id: WorkItemId; readonly url?: string; readonly parentId?: WorkItemId;
  readonly blockedByIds: readonly WorkItemId[]; readonly blocksIds: readonly WorkItemId[];
  readonly labelsApplied: readonly string[]; readonly boardItemId?: string; readonly fieldsUpdated: readonly string[];
}
export interface LinkWorkItemInput extends WorkItemEdgesInput { readonly id: WorkItemId; }
export interface LinkedWorkItemResult {
  readonly id: WorkItemId; readonly parentLinked?: WorkItemId;
  readonly blockedByLinked: readonly WorkItemId[]; readonly blocksLinked: readonly WorkItemId[];
  readonly labelsApplied: readonly string[];
}

/** Raised when a work item was created remotely, but a post-create wiring step failed. */
export class WorkItemPostCreateError extends FactoryError {
  readonly createdId: WorkItemId;
  readonly createdUrl?: string;

  constructor(
    createdId: WorkItemId,
    createdUrl: string | undefined,
    detail: string,
    options?: ConstructorParameters<typeof FactoryError>[1],
  ) {
    const loc = createdUrl === undefined ? '' : ` (${createdUrl})`;
    super(`Created issue ${formatWorkItemId(createdId)}${loc}, but post-create step failed: ${detail}`, options);
    this.createdId = createdId;
    if (createdUrl !== undefined) { this.createdUrl = createdUrl; }
  }
}
/** Hexagonal port implemented by provider adapters (GitHub, Linear, Jira, GitLab, in-memory). */
export interface WorkGraphPort {
  readonly provider: string;
  fetchSnapshot(scope: WorkGraphScope, signal?: AbortSignal): Promise<WorkGraphSnapshot>;
  createWorkItem(input: CreateWorkItemInput, signal?: AbortSignal): Promise<CreatedWorkItemResult>;
  linkWorkItem(input: LinkWorkItemInput, signal?: AbortSignal): Promise<LinkedWorkItemResult>;
}

/** Formats a work item or change ID as `#N` when unqualified, or preserves qualified `owner/repo#N`. */
export function formatWorkItemId(id: WorkItemId): string {
  return id.includes('#') ? id : `#${id}`;
}

const TARGET_STATE_BY_TOKEN: ReadonlyMap<string, DependencyTargetState> = new Map([
  ['merged', 'merged'],
  ['verified', 'verified'],
  ['done', 'done'],
]);

const TARGET_STATE_RANK: Readonly<Record<DependencyTargetState, number>> = {
  merged: 0,
  verified: 1,
  done: 2,
};

/** Returns the stricter of two target-state preconditions (`done > verified > merged`). */
export function stricterTargetState(
  left: DependencyTargetState,
  right: DependencyTargetState,
): DependencyTargetState {
  return TARGET_STATE_RANK[left] >= TARGET_STATE_RANK[right] ? left : right;
}

/** Strictly parses a dependency target-state qualifier (`merged | verified | done`). */
export function parseDependencyTargetState(raw: string): DependencyTargetState {
  const parsed = TARGET_STATE_BY_TOKEN.get(raw.trim().toLowerCase());
  if (parsed === undefined) {
    throw new PermanentFactoryError(
      `Invalid dependency target state '${raw}': expected one of ${DEPENDENCY_TARGET_STATES.join(', ')}`,
    );
  }
  return parsed;
}

/**
 * Parses an optional state-qualified work-item reference such as `#6368@merged`,
 * `owner/repo#6368@verified`, `6368@done`, or unqualified `6368` (defaulting to `'done'`).
 */
export function parseQualifiedWorkItemRef(raw: string): QualifiedWorkItemRef {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new PermanentFactoryError('Work item reference must be non-empty');
  }
  const atIdx = trimmed.indexOf('@');
  let rawId = trimmed;
  let targetState: DependencyTargetState = DEFAULT_DEPENDENCY_TARGET_STATE;
  if (atIdx >= 0) {
    if (trimmed.indexOf('@', atIdx + 1) >= 0) {
      throw new PermanentFactoryError(`Invalid work item reference '${raw}': multiple '@' qualifiers`);
    }
    rawId = trimmed.slice(0, atIdx).trim();
    const rawTarget = trimmed.slice(atIdx + 1).trim();
    targetState = parseDependencyTargetState(rawTarget);
  }
  const normalizedId = rawId.startsWith('#') ? rawId.slice(1).trim() : rawId;
  if (normalizedId.length === 0) {
    throw new PermanentFactoryError(`Invalid work item reference '${raw}': missing work item ID`);
  }
  return { id: normalizedId, targetState };
}

/** Formats a work item ID with optional `@merged` / `@verified` suffix (`@done` omitted as default). */
export function formatQualifiedWorkItemRef(
  id: WorkItemId,
  targetState?: DependencyTargetState,
): string {
  const base = formatWorkItemId(id);
  return targetState === undefined || targetState === DEFAULT_DEPENDENCY_TARGET_STATE
    ? base
    : `${base}@${targetState}`;
}

/** Formats a canonical work item ID (without leading `#` on single-repo numeric IDs) with non-default `@targetState`. */
export function formatCanonicalQualifiedId(
  id: WorkItemId,
  targetState?: DependencyTargetState,
): WorkItemId {
  return targetState === undefined || targetState === DEFAULT_DEPENDENCY_TARGET_STATE
    ? id
    : `${id}@${targetState}`;
}

/** Deterministically orders IDs by optional repo prefix, then numerically when both suffixes are decimal integers. */
export function compareWorkItemIds(left: WorkItemId, right: WorkItemId): number {
  const split = (id: WorkItemId): readonly [string, string] => {
    const idx = id.lastIndexOf('#');
    return idx >= 0 ? [id.slice(0, idx), id.slice(idx + 1)] : ['', id];
  };
  const [lPrefix, lSuffix] = split(left);
  const [rPrefix, rSuffix] = split(right);
  const prefixDiff = lPrefix.localeCompare(rPrefix);
  if (prefixDiff !== 0) { return prefixDiff; }
  if (/^\d+$/.test(lSuffix) && /^\d+$/.test(rSuffix)) {
    const diff = Number(lSuffix) - Number(rSuffix);
    if (diff !== 0) { return diff; }
  }
  return lSuffix.localeCompare(rSuffix);
}

/** Extracts hold gates matching `holdPrefix` case-insensitively (`hold:founder-go`, `hold: release-order`). */
export function extractHoldGates(labels: readonly string[], holdPrefix: string = DEFAULT_HOLD_PREFIX): readonly HoldGate[] {
  const lower = holdPrefix.trim().toLowerCase();
  if (lower.length === 0) { return []; }
  return labels.flatMap((raw) => {
    const trimmed = raw.trim();
    if (!trimmed.toLowerCase().startsWith(lower)) { return []; }
    const reason = trimmed.slice(lower.length).trim();
    return [{ label: trimmed, reason: reason.length > 0 ? reason : trimmed }];
  });
}

/** Normalizes a `--hold` value to carry `holdPrefix` without duplicating an existing prefix. */
export function normalizeHoldLabel(rawHold: string, holdPrefix: string = DEFAULT_HOLD_PREFIX): string {
  const trimmed = rawHold.trim();
  const prefix = holdPrefix.trim();
  const hasPrefix = trimmed.toLowerCase().startsWith(prefix.toLowerCase());
  const reason = hasPrefix ? trimmed.slice(prefix.length).trim() : trimmed;
  if (reason.length === 0) { throw new PermanentFactoryError('Hold reason must be non-empty'); }
  return hasPrefix ? trimmed : `${prefix}${trimmed}`;
}

const DEPENDENCY_REF_RE = /^(?:([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)#(\d+)|#?(\d+))(?:@([A-Za-z_-]+))?$/;

function tryParseBodyDependencyToken(token: string): QualifiedWorkItemRef | undefined {
  const cleaned = token.trim().replace(/^`([^`]+)`$/, '$1').replace(/[,;]+$/, '').trim();
  const match = DEPENDENCY_REF_RE.exec(cleaned);
  if (match === null) {
    return undefined;
  }
  const repoSlug = match[1];
  const qualifiedNum = match[2];
  const bareNum = match[3];
  const rawTarget = match[4];
  const id = repoSlug !== undefined && qualifiedNum !== undefined
    ? `${repoSlug.toLowerCase()}#${qualifiedNum}`
    : bareNum ?? '';
  if (id.length === 0) {
    return undefined;
  }
  if (rawTarget === undefined) {
    return { id, targetState: DEFAULT_DEPENDENCY_TARGET_STATE };
  }
  const targetState = TARGET_STATE_BY_TOKEN.get(rawTarget.toLowerCase());
  return targetState === undefined ? undefined : { id, targetState };
}

function addParsedDependency(
  map: Map<string, QualifiedWorkItemRef>,
  ref: QualifiedWorkItemRef,
): void {
  const key = ref.id.toLowerCase();
  const existing = map.get(key);
  if (existing === undefined) {
    map.set(key, ref);
    return;
  }
  map.set(key, { id: existing.id, targetState: stricterTargetState(existing.targetState, ref.targetState) });
}

function extractDependencyRefsFromList(rawList: string): readonly QualifiedWorkItemRef[] {
  const out: QualifiedWorkItemRef[] = [];
  for (const part of rawList.split(/[\s,]+/).filter((p) => p.length > 0)) {
    const parsed = tryParseBodyDependencyToken(part);
    if (parsed !== undefined) {
      out.push(parsed);
    }
  }
  return out;
}

/**
 * Parses state-qualified `blockedBy` and `blocks` dependency references from an issue Markdown body,
 * ignoring fenced code blocks. Recognizes both inline metadata lines (`blockedBy: #6368@merged`)
 * and `## Blocked By` / `## Blocks` bullet lists.
 */
export function parseQualifiedDependencies(markdown: string): ParsedQualifiedDependencies {
  let inFence = false;
  let section: 'none' | 'blockedBy' | 'blocks' = 'none';
  const blockedByMap = new Map<string, QualifiedWorkItemRef>();
  const blocksMap = new Map<string, QualifiedWorkItemRef>();

  for (const rawLine of markdown.replaceAll('\r\n', '\n').replaceAll('\r', '\n').split('\n')) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith('```') || trimmed.startsWith('~~~')) {
      inFence = !inFence;
      continue;
    }
    if (inFence || trimmed.length === 0) {
      continue;
    }
    if (/^#{1,6}\s+/.test(trimmed)) {
      if (/^#{1,6}\s+blocked[\s_-]*by\s*$/i.test(trimmed)) {
        section = 'blockedBy';
      } else if (/^#{1,6}\s+blocks\s*$/i.test(trimmed)) {
        section = 'blocks';
      } else {
        section = 'none';
      }
      continue;
    }
    const unwrapped = trimmed.replace(/^(?:[-*+]|\d+\.)\s+/, '').trim();
    const inlineBlockedBy = /^blocked[\s_-]*by\s*:\s*(.+)$/i.exec(unwrapped);
    if (inlineBlockedBy?.[1] !== undefined) {
      for (const ref of extractDependencyRefsFromList(inlineBlockedBy[1])) {
        addParsedDependency(blockedByMap, ref);
      }
      continue;
    }
    const inlineBlocks = /^blocks\s*:\s*(.+)$/i.exec(unwrapped);
    if (inlineBlocks?.[1] !== undefined) {
      for (const ref of extractDependencyRefsFromList(inlineBlocks[1])) {
        addParsedDependency(blocksMap, ref);
      }
      continue;
    }
    if (section !== 'none') {
      const bullet = /^(?:[-*+]|\d+\.)\s+(.+)$/.exec(trimmed)?.[1]?.trim();
      if (bullet === undefined) {
        continue;
      }
      const firstToken = /^`([^`]+)`/.exec(bullet)?.[1] ?? (bullet.split(/\s+(?:—|–|- |\()/)[0] ?? '').trim();
      const parsed = tryParseBodyDependencyToken(firstToken);
      if (parsed !== undefined) {
        addParsedDependency(section === 'blockedBy' ? blockedByMap : blocksMap, parsed);
      }
    }
  }

  return {
    blockedBy: [...blockedByMap.values()].toSorted((a, b) => compareWorkItemIds(a.id, b.id)),
    blocks: [...blocksMap.values()].toSorted((a, b) => compareWorkItemIds(a.id, b.id)),
  };
}

function renderQualifiedDependenciesSection(
  blockedBy: readonly QualifiedWorkItemRef[],
  blocks: readonly QualifiedWorkItemRef[],
): string {
  const qualBlockedBy = blockedBy.filter((r) => r.targetState !== DEFAULT_DEPENDENCY_TARGET_STATE);
  const qualBlocks = blocks.filter((r) => r.targetState !== DEFAULT_DEPENDENCY_TARGET_STATE);
  if (qualBlockedBy.length === 0 && qualBlocks.length === 0) {
    return '';
  }
  const lines = [
    '## Dependencies',
    ...(qualBlockedBy.length === 0
      ? []
      : [`- blockedBy: ${qualBlockedBy.map((r) => formatQualifiedWorkItemRef(r.id, r.targetState)).join(', ')}`]),
    ...(qualBlocks.length === 0
      ? []
      : [`- blocks: ${qualBlocks.map((r) => formatQualifiedWorkItemRef(r.id, r.targetState)).join(', ')}`]),
  ];
  return lines.join('\n');
}

/** Merges new state-qualified dependency preconditions into a Markdown issue body's `## Dependencies` section. */
export function upsertQualifiedDependenciesInBody(
  markdown: string,
  edges: { readonly blockedBy?: readonly string[]; readonly blocks?: readonly string[] },
): string {
  const existing = parseQualifiedDependencies(markdown);
  const blockedByMap = new Map<string, QualifiedWorkItemRef>(
    existing.blockedBy
      .filter((r) => r.targetState !== DEFAULT_DEPENDENCY_TARGET_STATE)
      .map((r) => [r.id.toLowerCase(), r]),
  );
  const blocksMap = new Map<string, QualifiedWorkItemRef>(
    existing.blocks
      .filter((r) => r.targetState !== DEFAULT_DEPENDENCY_TARGET_STATE)
      .map((r) => [r.id.toLowerCase(), r]),
  );
  for (const raw of edges.blockedBy ?? []) {
    const parsed = parseQualifiedWorkItemRef(raw);
    if (parsed.targetState !== DEFAULT_DEPENDENCY_TARGET_STATE) {
      blockedByMap.set(parsed.id.toLowerCase(), parsed);
    }
  }
  for (const raw of edges.blocks ?? []) {
    const parsed = parseQualifiedWorkItemRef(raw);
    if (parsed.targetState !== DEFAULT_DEPENDENCY_TARGET_STATE) {
      blocksMap.set(parsed.id.toLowerCase(), parsed);
    }
  }

  const nextSection = renderQualifiedDependenciesSection(
    [...blockedByMap.values()].toSorted((a, b) => compareWorkItemIds(a.id, b.id)),
    [...blocksMap.values()].toSorted((a, b) => compareWorkItemIds(a.id, b.id)),
  );
  if (nextSection.length === 0) {
    return markdown;
  }

  const lines = markdown.replaceAll('\r\n', '\n').replaceAll('\r', '\n').split('\n');
  const kept: string[] = [];
  let inFence = false;
  let skippingDepsSection = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith('```') || trimmed.startsWith('~~~')) {
      inFence = !inFence;
      if (!skippingDepsSection) {
        kept.push(line);
      }
      continue;
    }
    if (!inFence && /^#{1,6}\s+/.test(trimmed)) {
      if (/^#{1,6}\s+dependencies\s*$/i.test(trimmed)) {
        skippingDepsSection = true;
        continue;
      }
      skippingDepsSection = false;
    }
    if (!skippingDepsSection) {
      kept.push(line);
    }
  }

  const base = kept.join('\n').trim();
  return base.length === 0 ? nextSection : `${base}\n\n${nextSection}`;
}

/** Renders native Markdown sections (`archetype`, `## Owned Paths`, `## Done Condition`, `## Verification`, `## Dependencies`). */
export function renderWorkItemBody(input: {
  readonly archetype?: IssueArchetype; readonly body?: string; readonly ownedPaths?: readonly string[];
  readonly doneCondition?: string; readonly verification?: string;
  readonly blockedBy?: readonly string[]; readonly blocks?: readonly string[];
}): string {
  const archetypeHeader = input.archetype === undefined ? '' : formatArchetypeHeader(input.archetype);
  const paths = (input.ownedPaths ?? []).map(normalizeRepoPath).filter((p) => p.length > 0);
  const done = input.doneCondition?.trim() ?? '';
  const verify = input.verification?.trim() ?? '';
  const depsSection = renderQualifiedDependenciesSection(
    (input.blockedBy ?? []).map(parseQualifiedWorkItemRef),
    (input.blocks ?? []).map(parseQualifiedWorkItemRef),
  );
  return [
    archetypeHeader,
    input.body?.trim() ?? '',
    paths.length > 0 ? `## Owned Paths\n${paths.map((p) => `- \`${p}\``).join('\n')}` : '',
    done.length > 0 ? `## Done Condition\n${done}` : '',
    verify.length > 0 ? `## Verification\n${verify}` : '',
    depsSection,
  ].filter((s) => s.length > 0).join('\n\n');
}

/** Parses `## Owned Paths` Markdown bullets from a work item body, ignoring fenced code blocks. */
export function parseOwnedPaths(markdown: string): readonly string[] {
  let inFence = false;
  let inSection = false;
  const seen = new Set<string>();
  for (const rawLine of markdown.replaceAll('\r\n', '\n').split('\n')) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith('```') || trimmed.startsWith('~~~')) { inFence = !inFence; continue; }
    if (inFence) { continue; }
    if (/^#{1,6}\s+/.test(trimmed)) { inSection = /^#{1,6}\s+owned\s+paths\s*$/i.test(trimmed); continue; }
    if (!inSection) { continue; }
    const bullet = /^(?:[-*+]|\d+\.)\s+(.+)$/.exec(trimmed)?.[1]?.trim();
    if (bullet === undefined) { continue; }
    const raw = /^`([^`]+)`/.exec(bullet)?.[1] ?? (bullet.split(/\s+(?:—|–|- |\()/)[0] ?? '').trim();
    const candidate = normalizeRepoPath(raw);
    if (candidate.length > 0) { seen.add(candidate); }
  }
  return [...seen];
}

function dpGlobMatch<T>(seq: ArrayLike<T>, pat: ArrayLike<T>, star: T, eq: (a: T, b: T) => boolean): boolean {
  let prev = Array.from({ length: pat.length + 1 }, () => false);
  prev[0] = true;
  for (let j = 1; j <= pat.length; j += 1) {
    if (pat[j - 1] === star) { prev[j] = prev[j - 1] ?? false; }
  }
  for (let i = 1; i <= seq.length; i += 1) {
    const curr = Array.from({ length: pat.length + 1 }, () => false);
    const sItem = seq[i - 1];
    for (let j = 1; j <= pat.length; j += 1) {
      const pItem = pat[j - 1];
      if (pItem === star) {
        curr[j] = (curr[j - 1] ?? false) || (prev[j] ?? false);
      } else if (sItem !== undefined && pItem !== undefined && eq(sItem, pItem)) {
        curr[j] = prev[j - 1] ?? false;
      }
    }
    prev = curr;
  }
  return prev[pat.length] ?? false;
}

/** Derives deduplicated active signals from open linked PRs, Project Status, active labels, and assignees. */
export function deriveActiveSignals(
  item: ActiveSignalInput,
  linkedOpenPrIds: readonly string[] = [],
): readonly WorkItemActiveSignal[] {
  if (item.state !== 'open') { return []; }
  const out: WorkItemActiveSignal[] = [];
  const seen = new Set<string>();
  const add = (source: ActiveSignalSource, raw: string): void => {
    const detail = raw.trim();
    const key = `${source}:${detail.toLowerCase()}`;
    if (detail.length === 0 || seen.has(key)) { return; }
    seen.add(key);
    out.push({ source, detail });
  };
  for (const prId of linkedOpenPrIds.toSorted(compareWorkItemIds)) { add('open-pr', formatWorkItemId(prId)); }
  for (const s of item.projectStatuses ?? []) { if (s.trim().toLowerCase() === 'in progress') { add('project-status', s); } }
  for (const l of item.labels) {
    const low = l.trim().toLowerCase();
    if (low === 'in-progress' || low === 'active') { add('label', l); }
  }
  for (const u of item.assignees ?? []) {
    const t = u.trim();
    if (t.length > 0) { add('assignee', t.startsWith('@') ? t : `@${t}`); }
  }
  for (const sig of item.activeSignals ?? []) { add(sig.source, sig.detail); }
  return out;
}

function dpWildcardOverlap<T>(
  left: ArrayLike<T>, right: ArrayLike<T>, star: T, eq: (a: T, b: T) => boolean,
): boolean {
  let prev = Array.from({ length: right.length + 1 }, () => false);
  prev[0] = true;
  for (let j = 1; j <= right.length; j += 1) { if (right[j - 1] === star) { prev[j] = prev[j - 1] ?? false; } }
  for (let i = 1; i <= left.length; i += 1) {
    const curr = Array.from({ length: right.length + 1 }, () => false);
    const lItem = left[i - 1];
    if (lItem === star) { curr[0] = prev[0] ?? false; }
    for (let j = 1; j <= right.length; j += 1) {
      const rItem = right[j - 1];
      if (lItem === star || rItem === star) {
        curr[j] = (prev[j] ?? false) || (curr[j - 1] ?? false);
      } else if (lItem !== undefined && rItem !== undefined && eq(lItem, rItem)) {
        curr[j] = prev[j - 1] ?? false;
      }
    }
    prev = curr;
  }
  return prev[right.length] ?? false;
}

function toOverlapSegments(rawPattern: string): readonly string[] {
  const norm = normalizeRepoPath(rawPattern);
  if (norm.length === 0) { return []; }
  const noWild = !norm.includes('*') && !norm.includes('?');
  const segs = (noWild ? norm.replace(/\/+$/, '') : norm).split('/').filter((s) => s.length > 0);
  return segs.length === 0 ? [] : noWild ? [...segs, '**'] : segs;
}

/** Returns true when two owned-path patterns can match any common workspace-relative file path. */
export function ownedPathPatternsOverlap(leftPattern: string, rightPattern: string): boolean {
  const leftSegs = toOverlapSegments(leftPattern);
  const rightSegs = toOverlapSegments(rightPattern);
  return leftSegs.length > 0 && rightSegs.length > 0 && dpWildcardOverlap(
    leftSegs, rightSegs, '**',
    (ls, rs) => dpWildcardOverlap(ls, rs, '*', (lc, rc) => lc === '?' || rc === '?' || lc === rc),
  );
}

/** Matches a workspace-relative file path against a glob or directory prefix pattern (ReDoS-safe). */
export function matchesOwnedPathPattern(filePath: string, rawPattern: string): boolean {
  const file = normalizeRepoPath(filePath);
  const pattern = normalizeRepoPath(rawPattern);
  if (file.length === 0 || pattern.length === 0) { return false; }
  if (!pattern.includes('*') && !pattern.includes('?')) {
    const trimmed = pattern.replace(/\/+$/, '');
    return trimmed.length > 0 && (file === trimmed || file.startsWith(`${trimmed}/`));
  }
  return dpGlobMatch(
    file.split('/').filter((s) => s.length > 0),
    pattern.split('/').filter((s) => s.length > 0),
    '**',
    (fs, ps) => dpGlobMatch(fs, ps, '*', (fc, pc) => pc === '?' || pc === fc),
  );
}
