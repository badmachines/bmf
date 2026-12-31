/**
 * @fileoverview Pure, adapter-agnostic, archetype-typed per-issue lifecycle state machines,
 * structured receipt parsing, mechanical evidence derivation (`computeIssueLifecycle`),
 * target-state precondition evaluation, and deterministic transition event emission
 * (`computeLifecycleTransition`).
 */

import { PermanentFactoryError } from './errors.js';

export const DEFAULT_LIFECYCLE_HOLD_PREFIX = 'hold:';
export const ARCHETYPE_LABEL_PREFIX = 'archetype:';

export const ISSUE_ARCHETYPES = ['code', 'eval_gated', 'deploy_gated', 'decision'] as const;
export type IssueArchetype = (typeof ISSUE_ARCHETYPES)[number];
export const DEFAULT_ISSUE_ARCHETYPE: IssueArchetype = 'code';

export const DEPENDENCY_TARGET_STATES = ['merged', 'verified', 'done'] as const;
export type DependencyTargetState = (typeof DEPENDENCY_TARGET_STATES)[number];
export const DEFAULT_DEPENDENCY_TARGET_STATE: DependencyTargetState = 'done';

export const CODE_LIFECYCLE_STATES = [
  'blocked',
  'ready',
  'active',
  'reviewing',
  'changes_requested',
  'merged',
  'verified',
  'done',
] as const;
export type CodeLifecycleState = (typeof CODE_LIFECYCLE_STATES)[number];

export const EVAL_GATED_LIFECYCLE_STATES = [
  'blocked',
  'ready',
  'active',
  'reviewing',
  'changes_requested',
  'merged',
  'awaiting_preflight',
  'awaiting_eval',
  'verified',
  'done',
] as const;
export type EvalGatedLifecycleState = (typeof EVAL_GATED_LIFECYCLE_STATES)[number];

export const DEPLOY_GATED_LIFECYCLE_STATES = [
  'blocked',
  'ready',
  'active',
  'reviewing',
  'changes_requested',
  'merged',
  'awaiting_rollout',
  'verified',
  'done',
] as const;
export type DeployGatedLifecycleState = (typeof DEPLOY_GATED_LIFECYCLE_STATES)[number];

export const DECISION_LIFECYCLE_STATES = [
  'open',
  'investigating',
  'awaiting_ruling',
  'decomposed',
  'verified',
  'done',
] as const;
export type DecisionLifecycleState = (typeof DECISION_LIFECYCLE_STATES)[number];

export type IssueLifecycleState =
  | CodeLifecycleState
  | EvalGatedLifecycleState
  | DeployGatedLifecycleState
  | DecisionLifecycleState;

export const LIFECYCLE_RECEIPT_KINDS = [
  'preflight',
  'eval',
  'rollout',
  'verification',
  'ruling',
] as const;
export type LifecycleReceiptKind = (typeof LIFECYCLE_RECEIPT_KINDS)[number];

export const LIFECYCLE_RECEIPT_STATUSES = ['passed', 'failed'] as const;
export type LifecycleReceiptStatus = (typeof LIFECYCLE_RECEIPT_STATUSES)[number];

export interface LifecycleReceipt {
  readonly kind: LifecycleReceiptKind;
  readonly status: LifecycleReceiptStatus;
  readonly ref?: string;
  readonly commitSha?: string;
  readonly summary?: string;
}

export type LifecycleChangeStatus = 'GREEN' | 'RUNNING' | 'ACTION_REQUIRED' | 'FAILING';

export interface LifecycleChangeEvidence {
  readonly id: string;
  readonly isDraft: boolean;
  readonly status: LifecycleChangeStatus;
  readonly reviewSummary?: string;
}

export interface LifecycleHoldEvidence {
  readonly label: string;
  readonly reason: string;
}

export interface LifecycleActiveSignalEvidence {
  readonly source: 'open-pr' | 'project-status' | 'label' | 'assignee';
  readonly detail: string;
}

export interface LifecycleBlockerEvidence {
  readonly id: string;
  readonly satisfied: boolean;
  readonly targetState?: DependencyTargetState;
  readonly upstreamState?: IssueLifecycleState;
}

export interface LifecycleEvidence {
  readonly itemId: string;
  readonly itemState: 'open' | 'closed';
  readonly body?: string;
  readonly labels?: readonly string[];
  readonly archetype?: IssueArchetype;
  readonly holdPrefix?: string;
  readonly holdGates?: readonly LifecycleHoldEvidence[];
  readonly blockers?: readonly LifecycleBlockerEvidence[];
  readonly openChanges?: readonly LifecycleChangeEvidence[];
  readonly activeSignals?: readonly LifecycleActiveSignalEvidence[];
  readonly active?: boolean;
  readonly mergedPrIds?: readonly string[];
  readonly childIds?: readonly string[];
  readonly childTotal?: number;
  readonly receipts?: readonly LifecycleReceipt[];
  readonly comments?: readonly string[];
}

export const LIFECYCLE_NEXT_ACTION_KINDS = [
  'none',
  'wait_for_blockers',
  'await_human_hold',
  'start_work',
  'open_pr',
  'develop_pr',
  'await_review_and_ci',
  'merge_pr',
  'fix_pr',
  'verify_post_merge',
  'run_preflight',
  'run_eval',
  'run_rollout',
  'verify_rollout',
  'close_issue',
  'start_investigation',
  'publish_ruling',
  'await_ruling',
  'decompose_or_close',
  'track_children',
] as const;
export type LifecycleNextActionKind = (typeof LIFECYCLE_NEXT_ACTION_KINDS)[number];

export interface LifecycleNextAction {
  readonly kind: LifecycleNextActionKind;
  readonly summary: string;
}

export interface IssueLifecycleSnapshot {
  readonly archetype: IssueArchetype;
  readonly state: IssueLifecycleState;
  readonly nextAction: LifecycleNextAction;
  readonly blockingReason: string | null;
}

export interface IssueLifecycleBase {
  readonly itemId: string;
  readonly nextAction: LifecycleNextAction;
  readonly blockingReason: string | null;
  readonly held: boolean;
  readonly holdGates: readonly LifecycleHoldEvidence[];
  readonly unsatisfiedBlockerIds: readonly string[];
  readonly mergedPrIds: readonly string[];
  readonly openPrIds: readonly string[];
  readonly receipts: readonly LifecycleReceipt[];
  satisfies(targetState: DependencyTargetState): boolean;
}

export type CodeIssueLifecycle = IssueLifecycleBase & {
  readonly archetype: 'code';
  readonly state: CodeLifecycleState;
};

export type EvalGatedIssueLifecycle = IssueLifecycleBase & {
  readonly archetype: 'eval_gated';
  readonly state: EvalGatedLifecycleState;
};

export type DeployGatedIssueLifecycle = IssueLifecycleBase & {
  readonly archetype: 'deploy_gated';
  readonly state: DeployGatedLifecycleState;
};

export type DecisionIssueLifecycle = IssueLifecycleBase & {
  readonly archetype: 'decision';
  readonly state: DecisionLifecycleState;
};

export type IssueLifecycle =
  | CodeIssueLifecycle
  | EvalGatedIssueLifecycle
  | DeployGatedIssueLifecycle
  | DecisionIssueLifecycle;

export const LIFECYCLE_TRIGGER_ACTIONS = [
  'dispatch_ready_work',
  'track_active_work',
  'request_review_and_ci',
  'emit_fix_brief',
  'verify_post_merge',
  'run_preflight',
  'run_eval',
  'run_rollout',
  'unblock_downstream_verified',
  'request_ruling',
  'track_children',
  'pause_blocked',
  'unblock_downstream_done',
] as const;
export type LifecycleTriggerAction = (typeof LIFECYCLE_TRIGGER_ACTIONS)[number];

interface LifecycleTransitionEventBase {
  readonly itemId: string;
  readonly archetype: IssueArchetype;
  readonly previousState: IssueLifecycleState | null;
  readonly currentState: IssueLifecycleState;
  readonly triggerAction: LifecycleTriggerAction;
  readonly summary: string;
  readonly newlySatisfiedTargets: readonly DependencyTargetState[];
}

export type LifecycleTransitionEvent =
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.work_unblocked';
      readonly triggerAction: 'dispatch_ready_work';
    })
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.work_started';
      readonly triggerAction: 'track_active_work';
      readonly openPrIds: readonly string[];
    })
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.review_requested';
      readonly triggerAction: 'request_review_and_ci';
      readonly openPrIds: readonly string[];
    })
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.changes_requested';
      readonly triggerAction: 'emit_fix_brief';
      readonly openPrIds: readonly string[];
      readonly reason: string;
    })
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.pr_merged';
      readonly triggerAction: 'verify_post_merge';
      readonly mergedPrIds: readonly string[];
    })
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.preflight_required';
      readonly triggerAction: 'run_preflight';
      readonly mergedPrIds: readonly string[];
    })
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.eval_required';
      readonly triggerAction: 'run_eval';
      readonly mergedPrIds: readonly string[];
      readonly preflightRef?: string;
    })
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.rollout_required';
      readonly triggerAction: 'run_rollout';
      readonly mergedPrIds: readonly string[];
    })
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.verified';
      readonly triggerAction: 'unblock_downstream_verified';
      readonly mergedPrIds: readonly string[];
      readonly verificationRef?: string;
      readonly evalRef?: string;
      readonly rolloutRef?: string;
    })
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.ruling_required';
      readonly triggerAction: 'request_ruling';
      readonly reason: string;
    })
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.decision_decomposed';
      readonly triggerAction: 'track_children';
    })
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.work_blocked';
      readonly triggerAction: 'pause_blocked';
      readonly held: boolean;
      readonly reason: string;
      readonly blockerIds: readonly string[];
    })
  | (LifecycleTransitionEventBase & {
      readonly type: 'lifecycle.completed';
      readonly triggerAction: 'unblock_downstream_done';
      readonly mergedPrIds: readonly string[];
    });

const ARCHETYPE_BY_TOKEN: ReadonlyMap<string, IssueArchetype> = new Map([
  ['code', 'code'],
  ['eval_gated', 'eval_gated'],
  ['eval-gated', 'eval_gated'],
  ['deploy_gated', 'deploy_gated'],
  ['deploy-gated', 'deploy_gated'],
  ['decision', 'decision'],
]);

const RECEIPT_KIND_BY_TOKEN: ReadonlyMap<string, LifecycleReceiptKind> = new Map([
  ['preflight', 'preflight'],
  ['eval', 'eval'],
  ['rollout', 'rollout'],
  ['verification', 'verification'],
  ['ruling', 'ruling'],
]);

const RECEIPT_STATUS_BY_TOKEN: ReadonlyMap<string, LifecycleReceiptStatus> = new Map([
  ['passed', 'passed'],
  ['pass', 'passed'],
  ['failed', 'failed'],
  ['fail', 'failed'],
]);

const MERGED_SATISFYING_PR_STATES: ReadonlySet<IssueLifecycleState> = new Set([
  'merged',
  'awaiting_preflight',
  'awaiting_eval',
  'awaiting_rollout',
  'verified',
  'done',
]);

const MERGED_SATISFYING_DECISION_STATES: ReadonlySet<IssueLifecycleState> = new Set([
  'decomposed',
  'verified',
  'done',
]);

function formatRefId(id: string): string {
  return id.includes('#') ? id : `#${id}`;
}

function formatBlockerToken(blocker: LifecycleBlockerEvidence): string {
  const id = formatRefId(blocker.id);
  const target = blocker.targetState ?? DEFAULT_DEPENDENCY_TARGET_STATE;
  return target === DEFAULT_DEPENDENCY_TARGET_STATE ? id : `${id}@${target}`;
}

function extractHoldGatesLocal(
  labels: readonly string[],
  holdPrefix: string = DEFAULT_LIFECYCLE_HOLD_PREFIX,
): readonly LifecycleHoldEvidence[] {
  const lower = holdPrefix.trim().toLowerCase();
  if (lower.length === 0) {
    return [];
  }
  return labels.flatMap((raw) => {
    const trimmed = raw.trim();
    if (!trimmed.toLowerCase().startsWith(lower)) {
      return [];
    }
    const reason = trimmed.slice(lower.length).trim();
    return [{ label: trimmed, reason: reason.length > 0 ? reason : trimmed }];
  });
}

function normalizeArchetypeCandidate(raw: string): IssueArchetype | undefined {
  return ARCHETYPE_BY_TOKEN.get(raw.trim().toLowerCase());
}

/** Strictly parses an archetype string (`code | eval_gated | deploy_gated | decision`), failing closed. */
export function parseIssueArchetypeStrict(raw: string): IssueArchetype {
  const parsed = normalizeArchetypeCandidate(raw);
  if (parsed === undefined) {
    throw new PermanentFactoryError(
      `Invalid issue archetype '${raw}': expected one of ${ISSUE_ARCHETYPES.join(', ')}`,
    );
  }
  return parsed;
}

/** Formats the canonical label for an issue archetype (`archetype:<archetype>`). */
export function formatArchetypeLabel(archetype: IssueArchetype): string {
  return `${ARCHETYPE_LABEL_PREFIX}${archetype}`;
}

/** Formats the canonical Markdown metadata header for an issue archetype (`archetype: <archetype>`). */
export function formatArchetypeHeader(archetype: IssueArchetype): string {
  return `archetype: ${archetype}`;
}

/**
 * Parses an issue archetype from `archetype:*` labels or an `archetype: <value>` body header
 * (outside fenced code blocks), defaulting to `'code'`. Precedence: labels > body > `'code'`.
 */
export function parseIssueArchetype(
  body: string = '',
  labels: readonly string[] = [],
): IssueArchetype {
  for (const rawLabel of labels) {
    const trimmed = rawLabel.trim();
    if (!trimmed.toLowerCase().startsWith(ARCHETYPE_LABEL_PREFIX)) {
      continue;
    }
    const candidate = normalizeArchetypeCandidate(trimmed.slice(ARCHETYPE_LABEL_PREFIX.length));
    if (candidate !== undefined) {
      return candidate;
    }
  }

  let inFence = false;
  for (const rawLine of body.replaceAll('\r\n', '\n').replaceAll('\r', '\n').split('\n')) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith('```') || trimmed.startsWith('~~~')) {
      inFence = !inFence;
      continue;
    }
    if (inFence || trimmed.length === 0) {
      continue;
    }
    const unwrapped = trimmed.startsWith('<!--') && trimmed.endsWith('-->')
      ? trimmed.slice(4, -3).trim()
      : trimmed.replace(/^[-*+]\s+/, '').trim();
    const match = /^archetype\s*:\s*([A-Za-z_-]+)\s*$/i.exec(unwrapped);
    if (match?.[1] !== undefined) {
      const candidate = normalizeArchetypeCandidate(match[1]);
      if (candidate !== undefined) {
        return candidate;
      }
    }
  }

  return DEFAULT_ISSUE_ARCHETYPE;
}

function parseReceiptAttributes(rawRest: string): {
  readonly ref?: string;
  readonly commitSha?: string;
  readonly summary?: string;
} {
  let rest = rawRest.trim();
  if (rest.length === 0) {
    return {};
  }
  let summary: string | undefined;
  const summaryMatch = /(?:^|\s)summary=(.+)$/i.exec(rest);
  if (summaryMatch?.index !== undefined && summaryMatch[1] !== undefined) {
    const s = summaryMatch[1].trim();
    if (s.length > 0) {
      summary = s;
    }
    rest = rest.slice(0, summaryMatch.index).trim();
  }
  let ref: string | undefined;
  let commitSha: string | undefined;
  for (const token of rest.split(/\s+/).filter((t) => t.length > 0)) {
    const eqIdx = token.indexOf('=');
    if (eqIdx <= 0) {
      continue;
    }
    const key = token.slice(0, eqIdx).trim().toLowerCase();
    const val = token.slice(eqIdx + 1).trim();
    if (val.length === 0) {
      continue;
    }
    if (key === 'ref') {
      ref = val;
    } else if (key === 'commit' || key === 'sha') {
      commitSha = val.toLowerCase();
    }
  }
  return {
    ...(ref === undefined ? {} : { ref }),
    ...(commitSha === undefined ? {} : { commitSha }),
    ...(summary === undefined ? {} : { summary }),
  };
}

function parseReceiptLine(trimmedLine: string): LifecycleReceipt | undefined {
  if (trimmedLine.startsWith('<!--') && trimmedLine.endsWith('-->')) {
    const inner = trimmedLine.slice(4, -3).trim();
    const marker = /^factory-receipt\s*:\s*(.+)$/i.exec(inner)?.[1]?.trim();
    if (marker === undefined) {
      return undefined;
    }
    const attrs = parseReceiptAttributes(marker);
    const summaryMatch = /(?:^|\s)summary=(.+)$/i.exec(marker);
    const prefix = summaryMatch?.index !== undefined ? marker.slice(0, summaryMatch.index) : marker;
    let kind: LifecycleReceiptKind | undefined;
    let status: LifecycleReceiptStatus | undefined;
    for (const token of prefix.split(/\s+/).filter((t) => t.length > 0)) {
      const eqIdx = token.indexOf('=');
      if (eqIdx <= 0) {
        continue;
      }
      const key = token.slice(0, eqIdx).trim().toLowerCase();
      const val = token.slice(eqIdx + 1).trim().toLowerCase();
      if (key === 'kind') {
        kind = RECEIPT_KIND_BY_TOKEN.get(val);
      } else if (key === 'status') {
        status = RECEIPT_STATUS_BY_TOKEN.get(val);
      }
    }
    return kind === undefined || status === undefined ? undefined : { kind, status, ...attrs };
  }

  const normalized = trimmedLine.replace(/^[-*+]\s+/, '').trim();
  const match = /^receipt\s*:\s*([A-Za-z_]+)\s*=\s*([A-Za-z_]+)(?:\s+(.*))?$/i.exec(normalized);
  if (match?.[1] === undefined || match[2] === undefined) {
    return undefined;
  }
  const kind = RECEIPT_KIND_BY_TOKEN.get(match[1].toLowerCase());
  const status = RECEIPT_STATUS_BY_TOKEN.get(match[2].toLowerCase());
  if (kind === undefined || status === undefined) {
    return undefined;
  }
  const attrs = parseReceiptAttributes(match[3] ?? '');
  return { kind, status, ...attrs };
}

/**
 * Parses structured lifecycle receipts from Markdown bodies/comments, ignoring fenced code blocks.
 * Supports `receipt: <kind>=<passed|failed> [ref=...] [commit=...] [summary=...]` and
 * `<!-- factory-receipt: kind=<kind> status=<passed|failed> [ref=...] [commit=...] [summary=...] -->`.
 */
export function parseLifecycleReceipts(markdown: string): readonly LifecycleReceipt[] {
  const receipts: LifecycleReceipt[] = [];
  let inFence = false;
  for (const rawLine of markdown.replaceAll('\r\n', '\n').replaceAll('\r', '\n').split('\n')) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith('```') || trimmed.startsWith('~~~')) {
      inFence = !inFence;
      continue;
    }
    if (inFence || trimmed.length === 0) {
      continue;
    }
    const parsed = parseReceiptLine(trimmed);
    if (parsed !== undefined) {
      receipts.push(parsed);
    }
  }
  return receipts;
}

/** Formats a structured receipt into its canonical single-line Markdown representation. */
export function formatLifecycleReceipt(receipt: LifecycleReceipt): string {
  const parts = [
    `receipt: ${receipt.kind}=${receipt.status}`,
    ...(receipt.ref === undefined ? [] : [`ref=${receipt.ref}`]),
    ...(receipt.commitSha === undefined ? [] : [`commit=${receipt.commitSha}`]),
    ...(receipt.summary === undefined ? [] : [`summary=${receipt.summary}`]),
  ];
  return parts.join(' ');
}

/**
 * Evaluates whether a given `(archetype, state)` satisfies a DAG edge target-state precondition.
 * - `@merged`: `{merged, awaiting_preflight, awaiting_eval, awaiting_rollout, verified, done}`
 *   (and `{decomposed, verified, done}` for `decision`).
 * - `@verified`: strictly `{verified, done}` across all archetypes.
 * - `@done`: strictly `{done}` across all archetypes.
 */
export function satisfiesTargetState(
  archetype: IssueArchetype,
  state: IssueLifecycleState,
  targetState: DependencyTargetState,
): boolean {
  switch (targetState) {
    case 'done': {
      return state === 'done';
    }
    case 'verified': {
      return state === 'verified' || state === 'done';
    }
    case 'merged': {
      return archetype === 'decision'
        ? MERGED_SATISFYING_DECISION_STATES.has(state)
        : MERGED_SATISFYING_PR_STATES.has(state);
    }
    default: {
      const exhaustive: never = targetState;
      throw new PermanentFactoryError(`Unsupported dependency target state: ${String(exhaustive)}`);
    }
  }
}

function latestReceiptsByKind(
  receipts: readonly LifecycleReceipt[],
): ReadonlyMap<LifecycleReceiptKind, LifecycleReceipt> {
  const map = new Map<LifecycleReceiptKind, LifecycleReceipt>();
  for (const receipt of receipts) {
    map.set(receipt.kind, receipt);
  }
  return map;
}

function receiptDetail(receipt: LifecycleReceipt): string {
  const parts = [
    ...(receipt.ref === undefined ? [] : [receipt.ref]),
    ...(receipt.summary === undefined ? [] : [receipt.summary]),
  ];
  return parts.length === 0 ? '' : ` (${parts.join(' — ')})`;
}

interface DerivedOpenPrState {
  readonly state: 'active' | 'reviewing' | 'changes_requested';
  readonly nextAction: LifecycleNextAction;
  readonly blockingReason: string | null;
}

function deriveOpenPrState(openChanges: readonly LifecycleChangeEvidence[]): DerivedOpenPrState {
  const failing = openChanges.filter((c) => c.status === 'FAILING' || c.status === 'ACTION_REQUIRED');
  if (failing.length > 0) {
    const details = failing.map((c) => {
      const tag = c.status === 'FAILING' ? 'CI failing' : 'changes requested';
      return `PR ${formatRefId(c.id)} ${tag}${c.reviewSummary === undefined ? '' : ` (${c.reviewSummary})`}`;
    });
    const prList = failing.map((c) => formatRefId(c.id)).join(', ');
    return {
      state: 'changes_requested',
      nextAction: { kind: 'fix_pr', summary: `Address CI/review findings on PR ${prList}` },
      blockingReason: details.join('; '),
    };
  }

  const readyPrs = openChanges.filter((c) => !c.isDraft);
  if (readyPrs.length > 0) {
    const prList = readyPrs.map((c) => formatRefId(c.id)).join(', ');
    const allGreen = readyPrs.every((c) => c.status === 'GREEN');
    return {
      state: 'reviewing',
      nextAction: allGreen
        ? { kind: 'merge_pr', summary: `Merge green PR ${prList}` }
        : { kind: 'await_review_and_ci', summary: `Await CI and review on PR ${prList}` },
      blockingReason: null,
    };
  }

  const draftList = openChanges.map((c) => formatRefId(c.id)).join(', ');
  return {
    state: 'active',
    nextAction: { kind: 'develop_pr', summary: `Finish draft PR ${draftList} and mark ready for review` },
    blockingReason: null,
  };
}

function formatHoldSummary(holdGates: readonly LifecycleHoldEvidence[]): string {
  return holdGates.map((g) => g.label).join(', ');
}

function formatBlockerSummary(blockers: readonly LifecycleBlockerEvidence[]): string {
  return blockers.map(formatBlockerToken).join(', ');
}

type PreMergePrLifecycleState = 'blocked' | 'ready' | 'active' | 'reviewing' | 'changes_requested';

interface DerivedPreMergeState {
  readonly state: PreMergePrLifecycleState;
  readonly nextAction: LifecycleNextAction;
  readonly blockingReason: string | null;
  readonly held: boolean;
}

function derivePreMergePrState(
  held: boolean,
  holdGates: readonly LifecycleHoldEvidence[],
  openChanges: readonly LifecycleChangeEvidence[],
  hasActiveSignal: boolean,
  unsatisfiedBlockers: readonly LifecycleBlockerEvidence[],
): DerivedPreMergeState {
  if (held) {
    const holdLabels = formatHoldSummary(holdGates);
    return {
      state: 'blocked',
      nextAction: { kind: 'await_human_hold', summary: `Resolve hold gate(s): ${holdLabels}` },
      blockingReason: `Held by gate(s): ${holdLabels}`,
      held: true,
    };
  }
  if (openChanges.length > 0) {
    const derived = deriveOpenPrState(openChanges);
    return { ...derived, held: false };
  }
  if (hasActiveSignal) {
    return {
      state: 'active',
      nextAction: { kind: 'open_pr', summary: 'Continue implementation and open PR' },
      blockingReason: null,
      held: false,
    };
  }
  if (unsatisfiedBlockers.length > 0) {
    const list = formatBlockerSummary(unsatisfiedBlockers);
    return {
      state: 'blocked',
      nextAction: { kind: 'wait_for_blockers', summary: `Wait for upstream blocker(s): ${list}` },
      blockingReason: `Blocked by ${list}`,
      held: false,
    };
  }
  return {
    state: 'ready',
    nextAction: { kind: 'start_work', summary: 'Claim and start implementation' },
    blockingReason: null,
    held: false,
  };
}

/** Strips methods from an `IssueLifecycle` for clean JSON/view serialization. */
export function toLifecycleSnapshot(lifecycle: IssueLifecycle): IssueLifecycleSnapshot {
  return {
    archetype: lifecycle.archetype,
    state: lifecycle.state,
    nextAction: lifecycle.nextAction,
    blockingReason: lifecycle.blockingReason,
  };
}

/**
 * Pure mechanical evidence derivation computing `{ archetype, state, nextAction, blockingReason, satisfies }`
 * strictly from structured provider facts (blockers, hold gates, open/merged PRs, CI/review status,
 * child issues, and structured verification/preflight/eval/rollout/ruling receipts).
 */
export function computeIssueLifecycle(evidence: LifecycleEvidence): IssueLifecycle {
  const labels = evidence.labels ?? [];
  const body = evidence.body ?? '';
  const archetype = evidence.archetype ?? parseIssueArchetype(body, labels);
  const holdGates = evidence.holdGates ?? extractHoldGatesLocal(labels, evidence.holdPrefix);
  const held = holdGates.length > 0;
  const openChanges = evidence.openChanges ?? [];
  const activeSignals = evidence.activeSignals ?? [];
  const openPrIds = [...new Set([
    ...openChanges.map((c) => c.id),
    ...activeSignals.filter((s) => s.source === 'open-pr').map((s) => s.detail.replace(/^#/, '')),
  ])];
  const mergedPrIds = [...new Set(evidence.mergedPrIds ?? [])];
  const unsatisfiedBlockers = (evidence.blockers ?? []).filter((b) => !b.satisfied);
  const unsatisfiedBlockerIds = [...new Set(unsatisfiedBlockers.map((b) => b.id))];
  const parsedReceipts = [
    ...parseLifecycleReceipts(body),
    ...(evidence.comments ?? []).flatMap((c) => parseLifecycleReceipts(c)),
    ...(evidence.receipts ?? []),
  ];
  const latestByKind = latestReceiptsByKind(parsedReceipts);
  const hasActiveSignal = evidence.active === true || activeSignals.length > 0;
  const childCount = evidence.childTotal ?? evidence.childIds?.length ?? 0;

  const makeBase = (
    state: IssueLifecycleState,
    nextAction: LifecycleNextAction,
    blockingReason: string | null,
    isHeldFlag: boolean,
  ): IssueLifecycleBase => ({
    itemId: evidence.itemId,
    nextAction,
    blockingReason,
    held: isHeldFlag,
    holdGates,
    unsatisfiedBlockerIds,
    mergedPrIds,
    openPrIds,
    receipts: parsedReceipts,
    satisfies: (targetState: DependencyTargetState): boolean =>
      satisfiesTargetState(archetype, state, targetState),
  });

  switch (archetype) {
    case 'decision': {
      const rulingReceipt = latestByKind.get('ruling');
      const verifyReceipt = latestByKind.get('verification');
      if (evidence.itemState === 'closed') {
        const state: DecisionLifecycleState = 'done';
        return {
          ...makeBase(state, { kind: 'none', summary: 'Decision completed' }, null, false),
          archetype,
          state,
        };
      }
      if (held) {
        const state: DecisionLifecycleState = 'awaiting_ruling';
        const holdLabels = formatHoldSummary(holdGates);
        return {
          ...makeBase(
            state,
            { kind: 'await_ruling', summary: `Obtain ruling to clear hold gate(s): ${holdLabels}` },
            `Awaiting ruling on hold gate(s): ${holdLabels}`,
            true,
          ),
          archetype,
          state,
        };
      }
      if (verifyReceipt?.status === 'passed') {
        const state: DecisionLifecycleState = 'verified';
        return {
          ...makeBase(
            state,
            { kind: 'close_issue', summary: `Decision verified${receiptDetail(verifyReceipt)}; close issue` },
            null,
            false,
          ),
          archetype,
          state,
        };
      }
      if (childCount > 0) {
        const state: DecisionLifecycleState = 'decomposed';
        const failReason = verifyReceipt?.status === 'failed'
          ? `Decision verification failed${receiptDetail(verifyReceipt)}`
          : null;
        return {
          ...makeBase(
            state,
            { kind: 'track_children', summary: `Track ${childCount} linked child issue(s), record verification receipt, or close decision` },
            failReason,
            false,
          ),
          archetype,
          state,
        };
      }
      if (openChanges.length > 0 || hasActiveSignal || rulingReceipt !== undefined) {
        const state: DecisionLifecycleState = 'investigating';
        const blockerText = unsatisfiedBlockers.length > 0
          ? `Blocked by ${formatBlockerSummary(unsatisfiedBlockers)}`
          : null;
        if (rulingReceipt?.status === 'passed') {
          return {
            ...makeBase(
              state,
              { kind: 'decompose_or_close', summary: 'Ruling passed; decompose into child issues or close' },
              blockerText,
              false,
            ),
            archetype,
            state,
          };
        }
        const failReason = rulingReceipt?.status === 'failed'
          ? `Ruling rejected${receiptDetail(rulingReceipt)}`
          : null;
        return {
          ...makeBase(
            state,
            { kind: 'publish_ruling', summary: 'Complete investigation and propose ruling or ADR' },
            failReason ?? blockerText,
            false,
          ),
          archetype,
          state,
        };
      }
      const state: DecisionLifecycleState = 'open';
      if (unsatisfiedBlockers.length > 0) {
        const list = formatBlockerSummary(unsatisfiedBlockers);
        return {
          ...makeBase(
            state,
            { kind: 'wait_for_blockers', summary: `Wait for upstream blocker(s): ${list}` },
            `Blocked by ${list}`,
            false,
          ),
          archetype,
          state,
        };
      }
      return {
        ...makeBase(
          state,
          { kind: 'start_investigation', summary: 'Begin investigation / draft ADR' },
          null,
          false,
        ),
        archetype,
        state,
      };
    }

    case 'code': {
      const verifyReceipt = latestByKind.get('verification');
      if (evidence.itemState === 'closed') {
        const state: CodeLifecycleState = 'done';
        return {
          ...makeBase(state, { kind: 'none', summary: 'Done' }, null, false),
          archetype,
          state,
        };
      }
      if (mergedPrIds.length > 0 && openPrIds.length === 0) {
        const prList = mergedPrIds.map(formatRefId).join(', ');
        if (held) {
          const state: CodeLifecycleState = 'merged';
          const holdLabels = formatHoldSummary(holdGates);
          return {
            ...makeBase(
              state,
              { kind: 'await_human_hold', summary: `Resolve hold gate(s): ${holdLabels}` },
              `Held by gate(s): ${holdLabels}`,
              true,
            ),
            archetype,
            state,
          };
        }
        if (verifyReceipt?.status === 'passed') {
          const state: CodeLifecycleState = 'verified';
          return {
            ...makeBase(
              state,
              { kind: 'close_issue', summary: `Post-merge verified${receiptDetail(verifyReceipt)}; close issue` },
              null,
              false,
            ),
            archetype,
            state,
          };
        }
        const state: CodeLifecycleState = 'merged';
        const reason = verifyReceipt?.status === 'failed'
          ? `Post-merge verification failed${receiptDetail(verifyReceipt)}`
          : null;
        return {
          ...makeBase(
            state,
            { kind: 'verify_post_merge', summary: `Verify merged PR(s) ${prList} and record verification receipt` },
            reason,
            false,
          ),
          archetype,
          state,
        };
      }
      const preMerge = derivePreMergePrState(held, holdGates, openChanges, hasActiveSignal, unsatisfiedBlockers);
      return {
        ...makeBase(preMerge.state, preMerge.nextAction, preMerge.blockingReason, preMerge.held),
        archetype,
        state: preMerge.state,
      };
    }

    case 'eval_gated': {
      const preflightReceipt = latestByKind.get('preflight');
      const evalReceipt = latestByKind.get('eval');
      const preflightPassed = preflightReceipt?.status === 'passed';
      const evalPassed = evalReceipt?.status === 'passed';

      if (preflightPassed && evalPassed) {
        if (evidence.itemState === 'closed') {
          const state: EvalGatedLifecycleState = 'done';
          return {
            ...makeBase(state, { kind: 'none', summary: 'Done (preflight & eval verified)' }, null, false),
            archetype,
            state,
          };
        }
        if (held) {
          const state: EvalGatedLifecycleState = 'awaiting_eval';
          const holdLabels = formatHoldSummary(holdGates);
          return {
            ...makeBase(
              state,
              { kind: 'await_human_hold', summary: `Resolve hold gate(s): ${holdLabels}` },
              `Held by gate(s): ${holdLabels}`,
              true,
            ),
            archetype,
            state,
          };
        }
        const state: EvalGatedLifecycleState = 'verified';
        return {
          ...makeBase(
            state,
            { kind: 'close_issue', summary: `Preflight and eval verified${receiptDetail(evalReceipt)}; close issue` },
            null,
            false,
          ),
          archetype,
          state,
        };
      }

      if ((mergedPrIds.length > 0 || evidence.itemState === 'closed') && openPrIds.length === 0) {
        const prematurePrefix = evidence.itemState === 'closed'
          ? 'Issue closed prematurely without required receipts; '
          : '';
        if (held && evidence.itemState === 'open') {
          const state: EvalGatedLifecycleState = preflightPassed ? 'awaiting_eval' : 'merged';
          const holdLabels = formatHoldSummary(holdGates);
          return {
            ...makeBase(
              state,
              { kind: 'await_human_hold', summary: `Resolve hold gate(s): ${holdLabels}` },
              `Held by gate(s): ${holdLabels}`,
              true,
            ),
            archetype,
            state,
          };
        }
        if (unsatisfiedBlockers.length > 0 && !preflightPassed && evidence.itemState === 'open') {
          const state: EvalGatedLifecycleState = 'merged';
          const list = formatBlockerSummary(unsatisfiedBlockers);
          return {
            ...makeBase(
              state,
              { kind: 'wait_for_blockers', summary: `Wait for upstream blocker(s) before preflight: ${list}` },
              `Blocked by ${list}`,
              false,
            ),
            archetype,
            state,
          };
        }
        if (!preflightPassed) {
          const state: EvalGatedLifecycleState = 'awaiting_preflight';
          const reason = preflightReceipt?.status === 'failed'
            ? `${prematurePrefix}Preflight ($0 Gate 0+4) failed${receiptDetail(preflightReceipt)}`
            : evidence.itemState === 'closed'
              ? 'Issue closed on merge without required preflight ($0 Gate 0+4) receipt'
              : null;
          return {
            ...makeBase(
              state,
              { kind: 'run_preflight', summary: 'Run $0 Gate 0+4 preflight and record receipt' },
              reason,
              false,
            ),
            archetype,
            state,
          };
        }
        const state: EvalGatedLifecycleState = 'awaiting_eval';
        const reason = evalReceipt?.status === 'failed'
          ? `${prematurePrefix}Eval failed${receiptDetail(evalReceipt)}`
          : evidence.itemState === 'closed'
            ? 'Issue closed without required screen10 / 29-PR lift eval receipt'
            : null;
        return {
          ...makeBase(
            state,
            { kind: 'run_eval', summary: 'Run screen10 / 29-PR lift eval and record receipt' },
            reason,
            false,
          ),
          archetype,
          state,
        };
      }

      const preMerge = derivePreMergePrState(held, holdGates, openChanges, hasActiveSignal, unsatisfiedBlockers);
      return {
        ...makeBase(preMerge.state, preMerge.nextAction, preMerge.blockingReason, preMerge.held),
        archetype,
        state: preMerge.state,
      };
    }

    case 'deploy_gated': {
      const rolloutReceipt = latestByKind.get('rollout');
      const verifyReceipt = latestByKind.get('verification');
      const rolloutPassed = rolloutReceipt?.status === 'passed';
      const verifyPassed = verifyReceipt?.status === 'passed';

      if (rolloutPassed && verifyPassed) {
        if (evidence.itemState === 'closed') {
          const state: DeployGatedLifecycleState = 'done';
          return {
            ...makeBase(state, { kind: 'none', summary: 'Done (rollout & verification passed)' }, null, false),
            archetype,
            state,
          };
        }
        if (held) {
          const state: DeployGatedLifecycleState = 'awaiting_rollout';
          const holdLabels = formatHoldSummary(holdGates);
          return {
            ...makeBase(
              state,
              { kind: 'await_human_hold', summary: `Resolve hold gate(s): ${holdLabels}` },
              `Held by gate(s): ${holdLabels}`,
              true,
            ),
            archetype,
            state,
          };
        }
        const state: DeployGatedLifecycleState = 'verified';
        return {
          ...makeBase(
            state,
            { kind: 'close_issue', summary: `Rollout and verification passed${receiptDetail(verifyReceipt)}; close issue` },
            null,
            false,
          ),
          archetype,
          state,
        };
      }

      if ((mergedPrIds.length > 0 || evidence.itemState === 'closed') && openPrIds.length === 0) {
        const prematurePrefix = evidence.itemState === 'closed'
          ? 'Issue closed prematurely without required receipts; '
          : '';
        if (held && evidence.itemState === 'open') {
          const state: DeployGatedLifecycleState = 'merged';
          const holdLabels = formatHoldSummary(holdGates);
          return {
            ...makeBase(
              state,
              { kind: 'await_human_hold', summary: `Resolve hold gate(s): ${holdLabels}` },
              `Held by gate(s): ${holdLabels}`,
              true,
            ),
            archetype,
            state,
          };
        }
        if (unsatisfiedBlockers.length > 0 && !rolloutPassed && evidence.itemState === 'open') {
          const state: DeployGatedLifecycleState = 'merged';
          const list = formatBlockerSummary(unsatisfiedBlockers);
          return {
            ...makeBase(
              state,
              { kind: 'wait_for_blockers', summary: `Wait for upstream blocker(s) before rollout: ${list}` },
              `Blocked by ${list}`,
              false,
            ),
            archetype,
            state,
          };
        }
        const state: DeployGatedLifecycleState = 'awaiting_rollout';
        if (!rolloutPassed) {
          const reason = rolloutReceipt?.status === 'failed'
            ? `${prematurePrefix}Rollout failed${receiptDetail(rolloutReceipt)}`
            : evidence.itemState === 'closed'
              ? 'Issue closed on merge without required rollout receipt'
              : null;
          return {
            ...makeBase(
              state,
              { kind: 'run_rollout', summary: 'Run rollout (Ansible/GitOps/local install) and record receipt' },
              reason,
              false,
            ),
            archetype,
            state,
          };
        }
        const reason = verifyReceipt?.status === 'failed'
          ? `${prematurePrefix}Post-rollout verification failed${receiptDetail(verifyReceipt)}`
          : evidence.itemState === 'closed'
            ? 'Issue closed without required post-rollout verification receipt'
            : null;
        return {
          ...makeBase(
            state,
            { kind: 'verify_rollout', summary: `Rollout succeeded${receiptDetail(rolloutReceipt)}; record verification receipt` },
            reason,
            false,
          ),
          archetype,
          state,
        };
      }

      const preMerge = derivePreMergePrState(held, holdGates, openChanges, hasActiveSignal, unsatisfiedBlockers);
      return {
        ...makeBase(preMerge.state, preMerge.nextAction, preMerge.blockingReason, preMerge.held),
        archetype,
        state: preMerge.state,
      };
    }

    default: {
      const exhaustive: never = archetype;
      throw new PermanentFactoryError(`Unsupported issue archetype: ${String(exhaustive)}`);
    }
  }
}

function computeNewlySatisfiedTargets(
  previous: IssueLifecycle | null,
  current: IssueLifecycle,
): readonly DependencyTargetState[] {
  return DEPENDENCY_TARGET_STATES.filter(
    (target) => current.satisfies(target) && (previous === null || !previous.satisfies(target)),
  );
}

/**
 * Emits a deterministic, typed `LifecycleTransitionEvent` whenever an issue's derived lifecycle
 * changes (or on first observation when `previous === null`), returning `null` when unchanged.
 */
export function computeLifecycleTransition(
  previous: IssueLifecycle | null,
  current: IssueLifecycle,
): LifecycleTransitionEvent | null {
  if (
    previous !== null &&
    previous.archetype === current.archetype &&
    previous.state === current.state
  ) {
    return null;
  }

  const base = {
    itemId: current.itemId,
    archetype: current.archetype,
    previousState: previous === null ? null : previous.state,
    currentState: current.state,
    summary: current.nextAction.summary,
    newlySatisfiedTargets: computeNewlySatisfiedTargets(previous, current),
  };

  const currentState: IssueLifecycleState = current.state;
  switch (currentState) {
    case 'ready': {
      return { ...base, type: 'lifecycle.work_unblocked', triggerAction: 'dispatch_ready_work' };
    }
    case 'open': {
      if (current.unsatisfiedBlockerIds.length > 0) {
        return {
          ...base,
          type: 'lifecycle.work_blocked',
          triggerAction: 'pause_blocked',
          held: current.held,
          reason: current.blockingReason ?? 'Blocked by upstream dependency',
          blockerIds: current.unsatisfiedBlockerIds,
        };
      }
      return { ...base, type: 'lifecycle.work_unblocked', triggerAction: 'dispatch_ready_work' };
    }
    case 'active':
    case 'investigating': {
      return {
        ...base,
        type: 'lifecycle.work_started',
        triggerAction: 'track_active_work',
        openPrIds: current.openPrIds,
      };
    }
    case 'reviewing': {
      return {
        ...base,
        type: 'lifecycle.review_requested',
        triggerAction: 'request_review_and_ci',
        openPrIds: current.openPrIds,
      };
    }
    case 'changes_requested': {
      return {
        ...base,
        type: 'lifecycle.changes_requested',
        triggerAction: 'emit_fix_brief',
        openPrIds: current.openPrIds,
        reason: current.blockingReason ?? 'CI or review changes requested',
      };
    }
    case 'merged': {
      return {
        ...base,
        type: 'lifecycle.pr_merged',
        triggerAction: 'verify_post_merge',
        mergedPrIds: current.mergedPrIds,
      };
    }
    case 'awaiting_preflight': {
      return {
        ...base,
        type: 'lifecycle.preflight_required',
        triggerAction: 'run_preflight',
        mergedPrIds: current.mergedPrIds,
      };
    }
    case 'awaiting_eval': {
      const preflightRef = latestReceiptsByKind(current.receipts).get('preflight')?.ref;
      return {
        ...base,
        type: 'lifecycle.eval_required',
        triggerAction: 'run_eval',
        mergedPrIds: current.mergedPrIds,
        ...(preflightRef === undefined ? {} : { preflightRef }),
      };
    }
    case 'awaiting_rollout': {
      return {
        ...base,
        type: 'lifecycle.rollout_required',
        triggerAction: 'run_rollout',
        mergedPrIds: current.mergedPrIds,
      };
    }
    case 'verified': {
      const latest = latestReceiptsByKind(current.receipts);
      const verificationRef = latest.get('verification')?.ref;
      const evalRef = latest.get('eval')?.ref;
      const rolloutRef = latest.get('rollout')?.ref;
      return {
        ...base,
        type: 'lifecycle.verified',
        triggerAction: 'unblock_downstream_verified',
        mergedPrIds: current.mergedPrIds,
        ...(verificationRef === undefined ? {} : { verificationRef }),
        ...(evalRef === undefined ? {} : { evalRef }),
        ...(rolloutRef === undefined ? {} : { rolloutRef }),
      };
    }
    case 'awaiting_ruling': {
      return {
        ...base,
        type: 'lifecycle.ruling_required',
        triggerAction: 'request_ruling',
        reason: current.blockingReason ?? 'Awaiting human ruling',
      };
    }
    case 'decomposed': {
      return {
        ...base,
        type: 'lifecycle.decision_decomposed',
        triggerAction: 'track_children',
      };
    }
    case 'blocked': {
      return {
        ...base,
        type: 'lifecycle.work_blocked',
        triggerAction: 'pause_blocked',
        held: current.held,
        reason: current.blockingReason ?? 'Blocked',
        blockerIds: current.unsatisfiedBlockerIds,
      };
    }
    case 'done': {
      return {
        ...base,
        type: 'lifecycle.completed',
        triggerAction: 'unblock_downstream_done',
        mergedPrIds: current.mergedPrIds,
      };
    }
    default: {
      const exhaustive: never = currentState;
      throw new PermanentFactoryError(`Unsupported lifecycle state: ${String(exhaustive)}`);
    }
  }
}
