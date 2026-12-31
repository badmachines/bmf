/**
 * @fileoverview SuperPlane-inspired declarative pipeline configuration schemas and pure
 * deterministic evaluators for `.badmachines/factory.toml`:
 * - `[[intakes]]`: read-only event-to-work-order intake rules with deduplication
 * - `[[stages]]`: declarative stage pipeline with readiness gates, owner resolution,
 *   revision-bound PR activity locks, and allowlisted reviewer routing
 * - `[merge_confidence]`: structured PR confidence checks and publication rules
 */

import { z } from 'zod';

import { PermanentFactoryError } from './errors.js';

export const INTAKE_SOURCES = [
  'github_issues',
  'sentry_exceptions',
  'dependabot_alerts',
  'ci_failure',
  'webhook',
] as const;
export type IntakeSource = (typeof INTAKE_SOURCES)[number];

export const INTAKE_DEDUPE_KEYS = [
  'workflow_id',
  'issue_number',
  'alert_fingerprint',
  'commit_sha',
  'event_id',
] as const;
export type IntakeDedupeKey = (typeof INTAKE_DEDUPE_KEYS)[number];

export const STAGE_READINESS_GATES = [
  'none',
  'require_actionable',
  'require_human_approval',
] as const;
export type StageReadinessGate = (typeof STAGE_READINESS_GATES)[number];

export const OWNER_RESOLUTION_STEPS = [
  'issue_assignee',
  'codeowners',
  'blame_substantive',
  'subsystem',
  'workload',
] as const;
export type OwnerResolutionStep = (typeof OWNER_RESOLUTION_STEPS)[number];

export const PR_ACTIVITY_LOCK_SCOPES = ['head_sha'] as const;
export type PrActivityLockScope = (typeof PR_ACTIVITY_LOCK_SCOPES)[number];

export const PR_ACTIVITY_LOCK_ACCESS = ['exclusive', 'shared'] as const;
export type PrActivityLockAccess = (typeof PR_ACTIVITY_LOCK_ACCESS)[number];

export const REVIEW_REQUEST_THRESHOLDS = ['critical', 'high', 'medium', 'low'] as const;
export type ReviewRequestThreshold = (typeof REVIEW_REQUEST_THRESHOLDS)[number];

export const MERGE_CONFIDENCE_CHECKS = [
  'risk',
  'performance',
  'security',
  'correctness',
  'reversibility',
] as const;
export type MergeConfidenceCheck = (typeof MERGE_CONFIDENCE_CHECKS)[number];

const MIN_PIPELINE_DURATION_MS = 60_000;
const MAX_PIPELINE_DURATION_MS = 86_400_000;

const PIPELINE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const GITHUB_LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const PIPELINE_DURATION_RE = /^([1-9][0-9]*)(s|m|h)$/;
const GIT_SHA_40_RE = /^[0-9a-f]{40}$/i;

function hasControlOrWhitespace(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function hasUniqueItems(items: readonly string[], caseInsensitive = false): boolean {
  const seen = new Set<string>();
  for (const item of items) {
    const key = caseInsensitive ? item.toLowerCase() : item;
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
  }
  return true;
}

/**
 * Parses a bounded pipeline duration string (`^([1-9][0-9]*)(s|m|h)$`) into milliseconds.
 * Enforces `[60_000, 86_400_000]` (`1m` to `24h`) fail-closed.
 */
export function parsePipelineDurationMs(raw: string): number {
  const match = PIPELINE_DURATION_RE.exec(raw);
  if (match?.[1] === undefined || match[2] === undefined) {
    throw new PermanentFactoryError(
      `Invalid pipeline duration '${raw}'; expected positive integer followed by s, m, or h`,
    );
  }
  const amount = Number(match[1]);
  const unit = match[2];
  let multiplierMs: number;
  switch (unit) {
    case 's':
      multiplierMs = 1_000;
      break;
    case 'm':
      multiplierMs = 60_000;
      break;
    case 'h':
      multiplierMs = 3_600_000;
      break;
    default:
      throw new PermanentFactoryError(`Invalid duration unit '${unit}' in '${raw}'`);
  }
  const durationMs = amount * multiplierMs;
  if (
    !Number.isSafeInteger(durationMs) ||
    durationMs < MIN_PIPELINE_DURATION_MS ||
    durationMs > MAX_PIPELINE_DURATION_MS
  ) {
    throw new PermanentFactoryError(
      `Pipeline duration '${raw}' must be between 1m (60000ms) and 24h (86400000ms)`,
    );
  }
  return durationMs;
}

/** Read-only intake rule parsed from `[[intakes]]` in `.badmachines/factory.toml`. */
export interface RepoIntakeConfig {
  readonly id: string;
  readonly source: IntakeSource;
  readonly enabled?: boolean;
  readonly branch?: string;
  readonly labels?: readonly string[];
  readonly dedupe_by: IntakeDedupeKey;
  readonly rerun_transient_once?: boolean;
  readonly mode: 'read-only';
  readonly target_stage: string;
  readonly max_simultaneous_runs?: number;
}

/** Revision-bound PR activity lock policy parsed from `[stages.pr_activity_lock]`. */
export interface RepoPrActivityLockConfig {
  readonly scope: PrActivityLockScope;
  readonly access: PrActivityLockAccess;
  readonly max_attempts: number;
}

/** Allowlisted reviewer-request policy parsed from `[stages.review_request]`. */
export interface RepoReviewRequestConfig {
  readonly pool: readonly string[];
  readonly exclude_author: boolean;
  readonly fallback?: string;
  readonly threshold: ReviewRequestThreshold;
}

/** Declarative pipeline stage parsed from `[[stages]]` in `.badmachines/factory.toml`. */
export interface RepoStageConfig {
  readonly id: string;
  readonly name?: string;
  readonly auto_advance: boolean;
  readonly readiness_gate?: StageReadinessGate;
  readonly owner_resolution?: readonly OwnerResolutionStep[];
  readonly max_duration?: string;
  readonly pr_activity_lock?: RepoPrActivityLockConfig;
  readonly review_request?: RepoReviewRequestConfig;
}

/** Merge-confidence assessment policy parsed from `[merge_confidence]` in `.badmachines/factory.toml`. */
export interface RepoMergeConfidenceConfig {
  readonly enabled_checks: readonly MergeConfidenceCheck[];
  readonly publish_comment: boolean;
  readonly publish_check: boolean;
  readonly review_threshold?: ReviewRequestThreshold;
}

const pipelineIdSchema = z.string().regex(PIPELINE_ID_RE, {
  message: 'Identifier must match ^[a-z0-9][a-z0-9_-]{0,63}$',
});

const safeBranchRefSchema = z
  .string()
  .min(1)
  .max(128)
  .refine((value): boolean => !hasControlOrWhitespace(value), {
    message: 'Branch ref must not contain whitespace or control characters',
  });

const githubLoginSchema = z.string().regex(GITHUB_LOGIN_RE, {
  message: 'Invalid GitHub login format',
});

const pipelineDurationStringSchema = z.string().superRefine((raw, ctx): void => {
  try {
    parsePipelineDurationMs(raw);
  } catch (err) {
    ctx.addIssue({
      code: 'custom',
      message: err instanceof Error ? err.message : String(err),
    });
  }
});

/** Strict Zod schema for a single `[[intakes]]` entry (always read-only). */
export const repoIntakeConfigSchema: z.ZodType<RepoIntakeConfig> = z
  .strictObject({
    id: pipelineIdSchema,
    source: z.enum(INTAKE_SOURCES),
    enabled: z.boolean().optional(),
    branch: safeBranchRefSchema.optional(),
    labels: z.array(z.string().trim().min(1).max(64)).min(1).max(32).optional(),
    dedupe_by: z.enum(INTAKE_DEDUPE_KEYS),
    rerun_transient_once: z.boolean().optional(),
    mode: z.literal('read-only'),
    target_stage: pipelineIdSchema,
    max_simultaneous_runs: z.number().int().min(1).max(10).optional(),
  })
  .transform((parsed): RepoIntakeConfig => ({
    id: parsed.id,
    source: parsed.source,
    ...(parsed.enabled === undefined ? {} : { enabled: parsed.enabled }),
    ...(parsed.branch === undefined ? {} : { branch: parsed.branch }),
    ...(parsed.labels === undefined ? {} : { labels: parsed.labels }),
    dedupe_by: parsed.dedupe_by,
    ...(parsed.rerun_transient_once === undefined
      ? {}
      : { rerun_transient_once: parsed.rerun_transient_once }),
    mode: parsed.mode,
    target_stage: parsed.target_stage,
    ...(parsed.max_simultaneous_runs === undefined
      ? {}
      : { max_simultaneous_runs: parsed.max_simultaneous_runs }),
  }));

/** Strict Zod schema for `pr_activity_lock`. */
export const repoPrActivityLockSchema: z.ZodType<RepoPrActivityLockConfig> = z.strictObject({
  scope: z.enum(PR_ACTIVITY_LOCK_SCOPES),
  access: z.enum(PR_ACTIVITY_LOCK_ACCESS),
  max_attempts: z.number().int().min(1).max(20),
});

/** Strict Zod schema for `review_request`, requiring unique logins and fallback membership in `pool`. */
export const repoReviewRequestSchema: z.ZodType<RepoReviewRequestConfig> = z
  .strictObject({
    pool: z
      .array(githubLoginSchema)
      .min(1)
      .max(100)
      .refine((logins): boolean => hasUniqueItems(logins, true), {
        message: 'review_request.pool must not contain duplicate logins',
      }),
    exclude_author: z.boolean(),
    fallback: githubLoginSchema.optional(),
    threshold: z.enum(REVIEW_REQUEST_THRESHOLDS),
  })
  .superRefine((parsed, ctx): void => {
    if (parsed.fallback !== undefined) {
      const fallbackLower = parsed.fallback.toLowerCase();
      const inPool = parsed.pool.some((login): boolean => login.toLowerCase() === fallbackLower);
      if (!inPool) {
        ctx.addIssue({
          code: 'custom',
          path: ['fallback'],
          message: `review_request.fallback '${parsed.fallback}' must be included in review_request.pool`,
        });
      }
    }
  })
  .transform((parsed): RepoReviewRequestConfig => ({
    pool: parsed.pool,
    exclude_author: parsed.exclude_author,
    ...(parsed.fallback === undefined ? {} : { fallback: parsed.fallback }),
    threshold: parsed.threshold,
  }));

/** Strict Zod schema for a single `[[stages]]` entry. */
export const repoStageConfigSchema: z.ZodType<RepoStageConfig> = z
  .strictObject({
    id: pipelineIdSchema,
    name: z.string().trim().min(1).max(128).optional(),
    auto_advance: z.boolean(),
    readiness_gate: z.enum(STAGE_READINESS_GATES).optional(),
    owner_resolution: z
      .array(z.enum(OWNER_RESOLUTION_STEPS))
      .min(1)
      .max(OWNER_RESOLUTION_STEPS.length)
      .refine((steps): boolean => hasUniqueItems(steps), {
        message: 'owner_resolution must not contain duplicate steps',
      })
      .optional(),
    max_duration: pipelineDurationStringSchema.optional(),
    pr_activity_lock: repoPrActivityLockSchema.optional(),
    review_request: repoReviewRequestSchema.optional(),
  })
  .transform((parsed): RepoStageConfig => ({
    id: parsed.id,
    ...(parsed.name === undefined ? {} : { name: parsed.name }),
    auto_advance: parsed.auto_advance,
    ...(parsed.readiness_gate === undefined ? {} : { readiness_gate: parsed.readiness_gate }),
    ...(parsed.owner_resolution === undefined ? {} : { owner_resolution: parsed.owner_resolution }),
    ...(parsed.max_duration === undefined ? {} : { max_duration: parsed.max_duration }),
    ...(parsed.pr_activity_lock === undefined ? {} : { pr_activity_lock: parsed.pr_activity_lock }),
    ...(parsed.review_request === undefined ? {} : { review_request: parsed.review_request }),
  }));

/** Strict Zod schema for `[merge_confidence]`. */
export const repoMergeConfidenceConfigSchema: z.ZodType<RepoMergeConfidenceConfig> = z
  .strictObject({
    enabled_checks: z
      .array(z.enum(MERGE_CONFIDENCE_CHECKS))
      .min(1)
      .max(MERGE_CONFIDENCE_CHECKS.length)
      .refine((checks): boolean => hasUniqueItems(checks), {
        message: 'merge_confidence.enabled_checks must not contain duplicate checks',
      }),
    publish_comment: z.boolean(),
    publish_check: z.boolean(),
    review_threshold: z.enum(REVIEW_REQUEST_THRESHOLDS).optional(),
  })
  .transform((parsed): RepoMergeConfidenceConfig => ({
    enabled_checks: parsed.enabled_checks,
    publish_comment: parsed.publish_comment,
    publish_check: parsed.publish_check,
    ...(parsed.review_threshold === undefined ? {} : { review_threshold: parsed.review_threshold }),
  }));

/**
 * Validates cross-references across `[[intakes]]` and `[[stages]]`:
 * - unique `intake.id`
 * - unique `stage.id`
 * - when `stages` is defined and non-empty, every `intake.target_stage` must match a declared `stage.id`
 */
export function validatePipelineCrossReferences(
  params: {
    readonly intakes?: readonly RepoIntakeConfig[];
    readonly stages?: readonly RepoStageConfig[];
  },
  ctx: z.RefinementCtx,
): void {
  const seenIntakes = new Set<string>();
  if (params.intakes !== undefined) {
    for (let idx = 0; idx < params.intakes.length; idx += 1) {
      const intake = params.intakes[idx];
      if (intake === undefined) {
        continue;
      }
      if (seenIntakes.has(intake.id)) {
        ctx.addIssue({
          code: 'custom',
          path: ['intakes', idx, 'id'],
          message: `Duplicate intake id '${intake.id}' in [[intakes]]`,
        });
      }
      seenIntakes.add(intake.id);
    }
  }

  const stageIds = new Set<string>();
  if (params.stages !== undefined) {
    for (let idx = 0; idx < params.stages.length; idx += 1) {
      const stage = params.stages[idx];
      if (stage === undefined) {
        continue;
      }
      if (stageIds.has(stage.id)) {
        ctx.addIssue({
          code: 'custom',
          path: ['stages', idx, 'id'],
          message: `Duplicate stage id '${stage.id}' in [[stages]]`,
        });
      }
      stageIds.add(stage.id);
    }
  }

  if (params.intakes !== undefined && stageIds.size > 0) {
    for (let idx = 0; idx < params.intakes.length; idx += 1) {
      const intake = params.intakes[idx];
      if (intake === undefined) {
        continue;
      }
      if (!stageIds.has(intake.target_stage)) {
        ctx.addIssue({
          code: 'custom',
          path: ['intakes', idx, 'target_stage'],
          message: `Intake '${intake.id}' target_stage '${intake.target_stage}' does not match any declared [[stages]] id`,
        });
      }
    }
  }
}

export type StageTransitionDecision =
  | { readonly action: 'advance'; readonly nextStageId: string }
  | { readonly action: 'complete' }
  | {
      readonly action: 'hold';
      readonly reason: 'readiness_required' | 'human_approval_required' | 'auto_advance_disabled';
    };

/** Evaluates whether a work item in `currentStageId` advances, completes, or holds. */
export function evaluateStageTransition(params: {
  readonly stages: readonly RepoStageConfig[];
  readonly currentStageId: string;
  readonly readinessPassed: boolean;
  readonly humanApproved: boolean;
}): StageTransitionDecision {
  const idx = params.stages.findIndex((stage): boolean => stage.id === params.currentStageId);
  if (idx === -1) {
    throw new PermanentFactoryError(
      `Unknown pipeline stage '${params.currentStageId}'`,
    );
  }
  const stage = params.stages[idx];
  if (stage === undefined) {
    throw new PermanentFactoryError(
      `Unknown pipeline stage '${params.currentStageId}'`,
    );
  }
  const gate = stage.readiness_gate ?? 'none';
  if (gate === 'require_actionable' && !params.readinessPassed) {
    return { action: 'hold', reason: 'readiness_required' };
  }
  if (gate === 'require_human_approval' && !params.humanApproved) {
    return { action: 'hold', reason: 'human_approval_required' };
  }
  if (!stage.auto_advance) {
    return { action: 'hold', reason: 'auto_advance_disabled' };
  }
  const nextStage = params.stages[idx + 1];
  if (nextStage === undefined) {
    return { action: 'complete' };
  }
  return { action: 'advance', nextStageId: nextStage.id };
}

export interface ActivePrActivityLock {
  readonly headSha: string;
  readonly holderId: string;
  readonly access: PrActivityLockAccess;
}

export type PrActivityLockDecision =
  | { readonly granted: true }
  | {
      readonly granted: false;
      readonly reason: 'attempt_limit_reached' | 'stale_revision' | 'exclusive_lock_held';
    };

/** Evaluates whether a PR automation run may acquire the revision-bound activity lock. */
export function evaluatePrActivityLock(params: {
  readonly policy: RepoPrActivityLockConfig;
  readonly requestedHeadSha: string;
  readonly attemptCount: number;
  readonly activeLock?: ActivePrActivityLock;
}): PrActivityLockDecision {
  const requestedSha = params.requestedHeadSha.trim().toLowerCase();
  if (!GIT_SHA_40_RE.test(requestedSha)) {
    throw new PermanentFactoryError(
      `Invalid requestedHeadSha '${params.requestedHeadSha}'; expected 40-char hex SHA`,
    );
  }
  if (!Number.isSafeInteger(params.attemptCount) || params.attemptCount < 0) {
    throw new PermanentFactoryError(
      `Invalid attemptCount '${params.attemptCount}'; expected non-negative integer`,
    );
  }
  if (params.attemptCount >= params.policy.max_attempts) {
    return { granted: false, reason: 'attempt_limit_reached' };
  }
  if (params.activeLock === undefined) {
    return { granted: true };
  }
  const lockedSha = params.activeLock.headSha.trim().toLowerCase();
  if (!GIT_SHA_40_RE.test(lockedSha)) {
    throw new PermanentFactoryError(
      `Invalid activeLock.headSha '${params.activeLock.headSha}'; expected 40-char hex SHA`,
    );
  }
  if (lockedSha !== requestedSha) {
    return { granted: false, reason: 'stale_revision' };
  }
  if (params.policy.access === 'exclusive' || params.activeLock.access === 'exclusive') {
    return { granted: false, reason: 'exclusive_lock_held' };
  }
  return { granted: true };
}

export interface ReviewerSelectionResult {
  readonly reviewer: string | null;
  readonly usedFallback: boolean;
}

/**
 * Selects the first eligible non-author reviewer from `policy.pool` (case-insensitive matching),
 * falling back to `policy.fallback` when eligible, or returning `reviewer: null` otherwise.
 */
export function selectEligibleReviewer(params: {
  readonly policy: RepoReviewRequestConfig;
  readonly prAuthor: string;
  readonly candidates: readonly string[];
}): ReviewerSelectionResult {
  const authorLower = params.prAuthor.trim().toLowerCase();
  const canonicalPool = new Map<string, string>();
  for (const member of params.policy.pool) {
    canonicalPool.set(member.toLowerCase(), member);
  }

  for (const rawCandidate of params.candidates) {
    const candidateLower = rawCandidate.trim().toLowerCase();
    const canonical = canonicalPool.get(candidateLower);
    if (canonical === undefined) {
      continue;
    }
    if (params.policy.exclude_author && candidateLower === authorLower) {
      continue;
    }
    return { reviewer: canonical, usedFallback: false };
  }

  if (params.policy.fallback !== undefined) {
    const fallbackLower = params.policy.fallback.toLowerCase();
    const canonicalFallback = canonicalPool.get(fallbackLower);
    if (
      canonicalFallback !== undefined &&
      (!params.policy.exclude_author || fallbackLower !== authorLower)
    ) {
      return { reviewer: canonicalFallback, usedFallback: true };
    }
  }

  return { reviewer: null, usedFallback: false };
}
