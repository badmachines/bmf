/**
 * @fileoverview Pure domain & HTTP client module for unified WorkOS OAuth 2.1
 * `bmf review status`, `bmf review submit`, and `bmf review run`.
 *
 * Keeps all terminal chrome strictly out of this module (presentation lives in
 * `src/cli/bmf-ui.ts` and CLI parsing in `src/cli/factory-cli.ts`).
 *
 * Highlights:
 * - Shadow `git write-tree` (`--shadow`) snapshots untracked + modified files via
 *   `git add -A` against a private temp `GIT_INDEX_FILE` in `os.tmpdir()` without
 *   ever mutating the real working tree or `.git/index`.
 * - Deterministic rebase-invariant `prDeltaDigest` + `touchedPaths` computed from
 *   `git diff --raw --no-abbrev --no-renames -z <mergeBase> <treeSha>`.
 * - WorkOS OAuth 2.1 (`ensureValidFactoryAuth` + `fetchTenantRegisteredScope`)
 *   for exact `X-Factory-Tenant-Id` resolution, plus `FACTORY_REVIEW_TOKEN` /
 *   `--token` support for isolated `reviewd` runners.
 */

import crypto from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { parse as parseToml } from 'smol-toml';
import { z } from 'zod';

import {
  BASE_SUBPROCESS_ENV_KEYS,
  buildScrubbedEnv,
  formatProcessFailure,
  isBlockedGitEnvKey,
  runProcess,
  SAFE_GIT_ARGS,
  type RunProcessOptions,
  type RunProcessResult,
} from '../adapters/process.js';
import { PermanentFactoryError, TransientFactoryError } from '../domain/errors.js';
import {
  recordReviewVerdictMetric,
  withCliChildSpan,
  withCliTraceparent,
} from '../observability/cli-telemetry.js';
import {
  assertAgentPayloadWithinCap,
  evaluateFactoryHandoffGate,
  factoryHandoffEnvelopeSchema,
  MAX_AGENT_PAYLOAD_BYTES,
  DEFAULT_AGENT_MODEL,
  parseBoundedAgentJson,
  type MappedFactoryFinding,
} from '../contracts/agent-handoff.js';
import { isSensitiveReadBlockedPath, normalizeRepoPath } from '../domain/path-policy.js';
import {
  computePrDeltaDigest,
  countPrepushBlockingFindings,
  formatDeltaReviewPriorFindingsSection,
  formatPrepushFixBrief,
  hasControlBytes,
  isFailoverEligibleAdapterError,
  MAX_DELTA_REVIEW_DIFF_CHARS,
  MAX_INNER_REVIEW_ROUNDS,
  PREPUSH_VERDICT_OUTCOMES,
  prepushAttestationSourceSchema,
  prepushReviewAttestationSchema,
  prepushReviewFindingSchema,
  prepushVerdictOutcomeSchema,
  REVIEW_RECEIPT_SCHEMA_VERSION,
  reviewCheckRunEvidenceSchema,
  reviewGateModeSchema,
  reviewReceiptReviewerSchema,
  reviewReceiptV1Schema,
  runReviewerAdapterPool,
  selectPriorActionRequiredAttestation,
  touchesHighRiskBarrierPath,
  type PrDeltaDigestEntry,
  type PrepushAttestationSource,
  type PrepushReviewAttestation,
  type PrepushVerdictOutcome,
  type ReviewAdapterKind,
  type ReviewCheckRunEvidence,
  type ReviewerAdapter,
  type ReviewerAdapterAttempt,
  type ReviewGateMode,
  type ReviewReceiptReviewer,
  type ReviewReceiptV1,
  type ReviewRequest,
} from '../domain/prepush-review.js';
import { gitShaSchema, repoSlugSchema } from '../domain/schemas.js';
import {
  REVIEW_CONFIDENCES,
  REVIEW_SEVERITIES,
  type ReviewFinding,
} from '../domain/types.js';
import {
  MAX_PREPUSH_UNIFIED_DIFF_CHARS,
  prepushReviewAcceptedResponseSchema,
  prepushReviewJobStatusResponseSchema,
  prepushReviewResponseSchema,
  type PrepushReviewResponse,
} from '../contracts/prepush-review-wire.js';
import { parseGithubRepoSlugFromRemoteUrl } from '../lib/memory-sync-discovery.js';
import {
  assertConfinedOutputDirOutsideCheckout,
  DEFAULT_REVIEW_BIN,
} from '../lib/cli-review-runner.js';
import {
  ensureValidFactoryAuth,
  loadFactoryAuthState,
  normalizeFactoryServerUrl,
  resolveFactoryServerUrl,
  type FactoryAuthOptions,
} from './factory-auth.js';
import { fetchTenantRegisteredScope } from './factory-ingest.js';

export const DEFAULT_REVIEW_BASE_REF = 'origin/main';
export const MAX_REVIEW_RECEIPT_BYTES = 4 * 1024 * 1024;
export const LOCAL_RECEIPT_CACHE_TTL_MS = 30 * 60 * 1_000;
export const PRIOR_ACTION_REQUIRED_TTL_MS = 14 * 24 * 60 * 60 * 1_000;
export const REVIEW_RUN_MODES = ['server', 'local'] as const;
export type ReviewRunMode = (typeof REVIEW_RUN_MODES)[number];

/** Scope mode selected for a review execution (`full` PR diff vs `delta` Round 2+ fix diff). */
export type ReviewScopeMode = 'full' | 'delta';

/** Source from which a prior `action_required` receipt was resolved for delta review. */
export type PriorReceiptSource = 'explicit' | 'local' | 'server';

/** Explicit reason explaining why a review ran with full diff scope instead of delta Round 2+. */
export type DeltaReviewFallbackReason =
  | 'forced_full'
  | 'shadow_mode'
  | 'explicit_round_1'
  | 'no_prior_receipt'
  | 'base_sha_changed'
  | 'same_tree_sha'
  | 'previous_tree_unreachable'
  | 'server_full_diff'
  | 'adapter_lacks_delta';

const MAX_AGY_ARG_DIFF_CHARS = 64_000;
const MAX_AGY_ARG_PROMPT_BYTES = 96_000;
const PRIOR_LOCK_STALE_MS = 10_000;
const PRIOR_LOCK_TIMEOUT_MS = 5_000;

export const LOCAL_CLI_REVIEW_ADAPTERS = ['nbx-agent', 'codex', 'claude', 'agy-lens'] as const;
export type LocalCliReviewAdapterKind = (typeof LOCAL_CLI_REVIEW_ADAPTERS)[number];

/** Default local adapter failover order when `--adapter` is omitted. */
export const DEFAULT_LOCAL_REVIEW_ADAPTERS: readonly LocalCliReviewAdapterKind[] = [
  'nbx-agent',
  'codex',
  'agy-lens',
] as const;

const ZERO_GIT_SHA = '0000000000000000000000000000000000000000';
const LOWER_SHA256_64_RE = /^[0-9a-f]{64}$/;
const GIT_INSPECT_TIMEOUT_MS = 30_000;
const GIT_PUSH_TIMEOUT_MS = 120_000;
const REVIEW_HTTP_TIMEOUT_MS = 30_000;
const SERVER_REVIEW_TIMEOUT_MS = 900_000;
const LOCAL_REVIEW_TIMEOUT_MS = 900_000;
const MAX_CODEX_CONFIG_BYTES = 256 * 1024;

const LOCAL_REVIEW_ALLOW_ENV_KEYS: readonly string[] = [
  'NBX_LLM_BASE_URL',
  'NBX_LLM_API_KEY',
  'OPENAI_BASE_URL',
  'OPENAI_API_KEY',
  'BIFROST_BASE_URL',
  'BIFROST_API_KEY',
  'ANTHROPIC_API_KEY',
  'CODEX_HOME',
];

const GIT_PUSH_ALLOW_ENV_KEYS: readonly string[] = [
  'GIT_SSH',
  'GIT_SSH_COMMAND',
  'GIT_ASKPASS',
  'SSH_ASKPASS',
  'SSH_AGENT_PID',
  'GNUPGHOME',
  'GPG_TTY',
  'GH_TOKEN',
  'GITHUB_TOKEN',
  'GIT_CONFIG_GLOBAL',
  'GIT_CONFIG_SYSTEM',
  'GIT_ALLOW_PROTOCOL',
];

/** Injectable subprocess runner for deterministic unit tests. */
export type ReviewProcessRunner = (options: RunProcessOptions) => Promise<RunProcessResult>;

/** Options for `captureLocalReviewTreeContext`. */
export interface CaptureLocalReviewTreeContextOptions {
  readonly cwd: string;
  readonly baseRef?: string;
  readonly repo?: string;
  readonly shadow?: boolean;
  readonly runner?: ReviewProcessRunner;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly tempDirBase?: string;
}

/** Deterministic Git coordinates, shadow/committed tree SHA, and rebase-invariant delta digest. */
export interface LocalReviewTreeContext {
  readonly checkoutDir: string;
  readonly repo: string;
  readonly baseRef: string;
  readonly baseSha: string;
  readonly headSha: string;
  readonly treeSha: string;
  readonly shadow: boolean;
  readonly dirtyWorktree: boolean;
  readonly prDeltaDigest: string;
  readonly touchedPaths: readonly string[];
  readonly touchedBarrierPaths: readonly string[];
}

/** Options for `runBmfReviewStatus`. */
export interface BmfReviewStatusOptions extends FactoryAuthOptions {
  readonly cwd?: string;
  readonly baseRef?: string;
  readonly repo?: string;
  readonly shadow?: boolean;
  readonly local?: boolean;
  readonly adapter?: LocalCliReviewAdapterKind;
  readonly model?: string;
  readonly tenant?: string;
  readonly token?: string;
  readonly policyDigest?: string;
  readonly runner?: ReviewProcessRunner;
  readonly tempDirBase?: string;
  readonly timeoutMs?: number;
}

/** Attestation match type returned by `GET /api/v1/review/prepush/status`. */
export type ReviewAttestationMatchKind = 'tree' | 'delta_carryover';

/** Structured status report returned by `runBmfReviewStatus`. */
export interface BmfReviewStatusReport {
  readonly ok: true;
  readonly local?: boolean;
  readonly serverUrl: string;
  readonly tenantId?: string;
  readonly repo: string;
  readonly baseRef: string;
  readonly baseSha: string;
  readonly headSha: string;
  readonly treeSha: string;
  readonly shadow: boolean;
  readonly dirtyWorktree: boolean;
  readonly prDeltaDigest: string;
  readonly touchedPaths: readonly string[];
  readonly touchedBarrierPaths: readonly string[];
  readonly attested: boolean;
  readonly matchKind?: ReviewAttestationMatchKind;
  readonly reviewGateMode: ReviewGateMode;
  readonly verdict?: PrepushVerdictOutcome;
  readonly blockingCount?: number;
  readonly attestationSource?: PrepushAttestationSource;
  readonly cacheKey?: string;
  readonly issuedAt?: string;
  readonly expiresAt?: string;
  readonly reviewer?: ReviewReceiptReviewer | string;
}

/** Options for `runBmfReviewSubmit`. */
export interface BmfReviewSubmitOptions extends FactoryAuthOptions {
  readonly cwd?: string;
  readonly baseRef?: string;
  readonly repo?: string;
  readonly receiptPath?: string;
  readonly receipt?: ReviewReceiptV1;
  readonly readStdin?: () => Promise<string>;
  readonly shadow?: boolean;
  readonly allowDirty?: boolean;
  readonly isShadowRun?: boolean;
  readonly prNumber?: number;
  readonly previousTreeSha?: string;
  readonly unifiedDiff?: string;
  readonly policyDigest?: string;
  readonly ttlMs?: number;
  readonly tenant?: string;
  readonly token?: string;
  readonly runner?: ReviewProcessRunner;
  readonly tempDirBase?: string;
  readonly timeoutMs?: number;
  readonly localContext?: LocalReviewTreeContext;
}

/** Structured attestation report returned by `runBmfReviewSubmit`. */
export interface BmfReviewSubmitReport {
  readonly ok: true;
  readonly serverUrl: string;
  readonly tenantId?: string;
  readonly repo: string;
  readonly baseSha: string;
  readonly headSha: string;
  readonly treeSha: string;
  readonly prDeltaDigest: string;
  readonly touchedPaths: readonly string[];
  readonly touchedBarrierPaths: readonly string[];
  readonly cacheKey: string;
  readonly verdict: PrepushVerdictOutcome;
  readonly blockingCount: number;
  readonly attestationSource: PrepushAttestationSource;
  readonly isShadow: boolean;
  readonly reviewGateMode: ReviewGateMode;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly reviewer: ReviewReceiptReviewer;
  readonly attestation: PrepushReviewAttestation;
}

/** Notification payload emitted when `runBmfReviewRun` reuses a warm local receipt cache entry. */
export interface LocalReceiptCacheHitInfo {
  readonly treeSha: string;
  readonly cachePath: string;
  readonly message: string;
}

/** Validated on-disk cache wrapper for passing local `ReviewReceipt/v1` artifacts. */
export interface CachedLocalReviewReceiptEntry {
  readonly version: 1;
  readonly cachedAt: string;
  readonly expiresAt: string;
  readonly prDeltaDigest: string;
  readonly isShadow: boolean;
  readonly reviewScopeMode?: ReviewScopeMode;
  readonly round?: number;
  readonly previousTreeSha?: string;
  readonly receipt: ReviewReceiptV1;
}

/** Validated on-disk record of a prior `action_required` receipt for delta Round 2+ reviews. */
export interface PriorActionRequiredReceiptEntry {
  readonly version: 1;
  readonly generationId?: string;
  readonly recordedAt: string;
  readonly expiresAt: string;
  readonly repo: string;
  readonly baseSha: string;
  readonly headSha: string;
  readonly treeSha: string;
  readonly round: number;
  readonly branch?: string;
  readonly prNumber?: number;
  readonly touchedPaths: readonly string[];
  readonly receipt: ReviewReceiptV1;
}

/** Options for `runBmfReviewRun`. */
export interface BmfReviewRunOptions extends FactoryAuthOptions {
  readonly cwd?: string;
  readonly baseRef?: string;
  readonly repo?: string;
  readonly mode?: ReviewRunMode;
  readonly round?: number;
  readonly prNumber?: number;
  readonly previousTreeSha?: string;
  readonly carriedFindings?: readonly ReviewFinding[];
  readonly full?: boolean;
  readonly shadow?: boolean;
  readonly allowDirty?: boolean;
  readonly isShadowRun?: boolean;
  readonly submit?: boolean;
  readonly fresh?: boolean;
  readonly force?: boolean;
  readonly adapterNames?: readonly LocalCliReviewAdapterKind[];
  readonly adapters?: readonly ReviewerAdapter[];
  readonly quorum?: 1 | 2;
  readonly model?: string;
  readonly authorSessionId?: string;
  readonly tenant?: string;
  readonly token?: string;
  readonly runner?: ReviewProcessRunner;
  readonly tempDirBase?: string;
  readonly timeoutMs?: number;
  readonly onLocalReceiptCacheHit?: (info: LocalReceiptCacheHitInfo) => void;
}

/** Options for one-command `bmf push` (`runBmfPush`). */
export interface BmfPushOptions extends FactoryAuthOptions {
  readonly cwd?: string;
  readonly remote?: string;
  readonly branch?: string;
  readonly forceWithLease?: boolean;
  readonly baseRef?: string;
  readonly repo?: string;
  readonly fresh?: boolean;
  readonly tenant?: string;
  readonly token?: string;
  readonly runner?: ReviewProcessRunner;
  readonly adapters?: readonly ReviewerAdapter[];
  readonly tempDirBase?: string;
  readonly timeoutMs?: number;
  readonly onStatusChecked?: (status: BmfReviewStatusReport) => void;
  readonly onReviewStart?: () => void;
  readonly onLocalReceiptCacheHit?: (info: LocalReceiptCacheHitInfo) => void;
  readonly onPushStart?: (argv: readonly string[]) => void;
}

/** Structured report returned by `runBmfPush`. */
export interface BmfPushReport {
  readonly ok: boolean;
  readonly pushed: boolean;
  readonly alreadyAttested: boolean;
  readonly repo: string;
  readonly baseRef: string;
  readonly baseSha: string;
  readonly headSha: string;
  readonly treeSha: string;
  readonly reviewGateMode: ReviewGateMode;
  readonly pushArgv?: readonly string[];
  readonly pushStdout?: string;
  readonly pushStderr?: string;
  readonly status: BmfReviewStatusReport;
  readonly review?: BmfReviewRunReport;
}

/** Structured review execution report returned by `runBmfReviewRun`. */
export interface BmfReviewRunReport {
  readonly ok: true;
  readonly mode: ReviewRunMode;
  readonly serverUrl?: string;
  readonly tenantId?: string;
  readonly repo: string;
  readonly baseRef: string;
  readonly baseSha: string;
  readonly headSha: string;
  readonly treeSha: string;
  readonly shadow: boolean;
  readonly dirtyWorktree: boolean;
  readonly prDeltaDigest: string;
  readonly touchedPaths: readonly string[];
  readonly touchedBarrierPaths: readonly string[];
  readonly round: number;
  readonly reviewScopeMode: ReviewScopeMode;
  readonly previousTreeSha?: string;
  readonly previousHeadSha?: string;
  readonly priorFindingsCount?: number;
  readonly priorReceiptSource?: PriorReceiptSource;
  readonly deltaFallbackReason?: DeltaReviewFallbackReason;
  readonly deltaFallbackDetail?: string;
  readonly verdict: PrepushVerdictOutcome;
  readonly blockingCount: number;
  readonly heldCount: number;
  readonly receipt: ReviewReceiptV1;
  readonly fixBrief: string;
  readonly cached: boolean;
  readonly cacheKey?: string;
  readonly attestation?: PrepushReviewAttestation;
  readonly attempts: readonly ReviewerAdapterAttempt[];
  readonly submission?: BmfReviewSubmitReport;
}

/** Options for constructing a local CLI `ReviewerAdapter`. */
export interface CreateLocalReviewerAdapterOptions {
  readonly kind: LocalCliReviewAdapterKind;
  readonly checkoutDir: string;
  readonly headSha: string;
  readonly authorSessionId: string;
  readonly bin?: string;
  readonly model?: string;
  readonly runner?: ReviewProcessRunner;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly tempDirBase?: string;
  readonly timeoutMs?: number;
}

interface ResolvedReviewAuthContext {
  readonly serverUrl: string;
  readonly accessToken: string;
  readonly tenantId?: string;
}

const serverErrorBodySchema = z.object({
  error: z.string().min(1),
  issues: z.array(z.string()).optional(),
});

const reviewStatusResponseSchema = z.object({
  ok: z.literal(true),
  attested: z.boolean(),
  matchKind: z.enum(['tree', 'delta_carryover']).optional(),
  reviewGateMode: reviewGateModeSchema,
  verdict: prepushVerdictOutcomeSchema.optional(),
  blockingCount: z.number().int().min(0).optional(),
  attestationSource: prepushAttestationSourceSchema.optional(),
  cacheKey: z.string().regex(LOWER_SHA256_64_RE).optional(),
  issuedAt: z.iso.datetime({ offset: true }).optional(),
  expiresAt: z.iso.datetime({ offset: true }).optional(),
  reviewer: z.union([reviewReceiptReviewerSchema, z.string().min(1).max(256)]).optional(),
  touchedBarrierPaths: z.array(z.string()).optional(),
});

const reviewSubmitResponseSchema = z.object({
  status: z.literal('ok'),
  cacheKey: z.string().regex(LOWER_SHA256_64_RE),
  verdict: prepushVerdictOutcomeSchema,
  blockingCount: z.number().int().min(0),
  attestationSource: prepushAttestationSourceSchema,
  isShadow: z.boolean(),
  reviewGateMode: reviewGateModeSchema,
  issuedAt: z.iso.datetime({ offset: true }),
  expiresAt: z.iso.datetime({ offset: true }),
  attestation: prepushReviewAttestationSchema,
});

type RequiredReviewFindingKey = {
  [K in keyof ReviewFinding]-?: Record<never, never> extends Pick<ReviewFinding, K> ? never : K;
}[keyof ReviewFinding];

interface LocalCliReviewFindingSchemaProperty {
  readonly type: 'string' | 'integer';
  readonly enum?: readonly string[];
  readonly minimum?: number;
}

const LOCAL_CLI_REVIEW_FINDING_REQUIRED_KEYS = [
  'severity',
  'category',
  'file',
  'line',
  'problem',
  'consequence',
  'remedy',
  'confidence',
] as const satisfies readonly RequiredReviewFindingKey[];

const LOCAL_CLI_REVIEW_FINDING_JSON_PROPERTIES: Readonly<
  Record<RequiredReviewFindingKey, LocalCliReviewFindingSchemaProperty>
> = {
  severity: { type: 'string', enum: [...REVIEW_SEVERITIES] },
  category: { type: 'string' },
  file: { type: 'string' },
  line: { type: 'integer', minimum: 1 },
  problem: { type: 'string' },
  consequence: { type: 'string' },
  remedy: { type: 'string' },
  confidence: { type: 'string', enum: [...REVIEW_CONFIDENCES] },
};

const LOCAL_CLI_REVIEW_FINDING_PROMPT_GUIDANCE: Readonly<
  Record<RequiredReviewFindingKey, string>
> = {
  severity: `one of ${REVIEW_SEVERITIES.map((value): string => JSON.stringify(value)).join(' | ')}`,
  category: 'non-empty string (1..128 chars, e.g. "correctness", "security", "performance")',
  file: 'non-empty repo-relative file path (1..1024 chars)',
  line: '1-based positive integer (>= 1)',
  problem: 'non-empty description of the concrete defect (1..4000 chars)',
  consequence: 'non-empty impact if unfixed (1..4000 chars)',
  remedy: 'non-empty concrete fix (1..4000 chars)',
  confidence: `one of ${REVIEW_CONFIDENCES.map((value): string => JSON.stringify(value)).join(' | ')}`,
};

/**
 * Strict JSON Schema passed to `codex exec --output-schema <file>` and `agy --json-schema <file>`.
 * Every object sets `additionalProperties: false`, lists every property in `required`, and derives
 * finding fields and enum values directly from `ReviewFinding` / `prepushReviewFindingSchema`
 * (omitting `minLength`/`maxLength` for OpenAI strict structured-output compatibility).
 */
export const LOCAL_CLI_REVIEW_OUTPUT_JSON_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['verdict', 'findings', 'summary'],
  properties: {
    verdict: {
      type: 'string',
      enum: [...PREPUSH_VERDICT_OUTCOMES],
    },
    findings: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: [...LOCAL_CLI_REVIEW_FINDING_REQUIRED_KEYS],
        properties: LOCAL_CLI_REVIEW_FINDING_JSON_PROPERTIES,
      },
    },
    summary: {
      type: 'string',
    },
  },
} as const;

const localCliReviewJsonSchema = z.object({
  verdict: prepushVerdictOutcomeSchema.optional(),
  findings: z.array(prepushReviewFindingSchema),
  summary: z.string().optional(),
  checksRun: z.array(reviewCheckRunEvidenceSchema).optional(),
  model: z.string().min(1).max(128).optional(),
  lens: z.string().min(1).max(128).optional(),
  sessionId: z.string().min(1).max(256).optional(),
});

const agyPrintJsonEnvelopeSchema = z.object({
  status: z.string().min(1),
  conversation_id: z.string().optional(),
  response: z.string().optional(),
  structured_output: z.unknown().optional(),
  error: z.string().optional(),
});

const errorWithCauseSchema = z.object({
  code: z.string().optional(),
  cause: z.unknown().optional(),
});

const codexConfigModelSchema = z.object({
  model: z.string().optional(),
});

const cachedLocalReviewReceiptSchema = z
  .strictObject({
    version: z.literal(1),
    cachedAt: z.iso.datetime({ offset: true }),
    expiresAt: z.iso.datetime({ offset: true }),
    prDeltaDigest: z.string().regex(LOWER_SHA256_64_RE),
    isShadow: z.boolean(),
    reviewScopeMode: z.enum(['full', 'delta']).optional(),
    round: z.number().int().min(1).max(MAX_INNER_REVIEW_ROUNDS).optional(),
    previousTreeSha: gitShaSchema.optional(),
    receipt: reviewReceiptV1Schema,
  })
  .transform((data): CachedLocalReviewReceiptEntry => ({
    version: data.version,
    cachedAt: data.cachedAt,
    expiresAt: data.expiresAt,
    prDeltaDigest: data.prDeltaDigest,
    isShadow: data.isShadow,
    ...(data.reviewScopeMode === undefined ? {} : { reviewScopeMode: data.reviewScopeMode }),
    ...(data.round === undefined ? {} : { round: data.round }),
    ...(data.previousTreeSha === undefined ? {} : { previousTreeSha: data.previousTreeSha }),
    receipt: data.receipt,
  }));

const priorActionRequiredReceiptSchema = z
  .strictObject({
    version: z.literal(1),
    generationId: z.string().min(1).max(128).optional(),
    recordedAt: z.iso.datetime({ offset: true }),
    expiresAt: z.iso.datetime({ offset: true }),
    repo: repoSlugSchema.transform((v): string => v.toLowerCase()),
    baseSha: gitShaSchema,
    headSha: gitShaSchema,
    treeSha: gitShaSchema,
    round: z.number().int().min(1).max(MAX_INNER_REVIEW_ROUNDS),
    branch: z.string().min(1).max(256).optional(),
    prNumber: z.number().int().min(1).optional(),
    touchedPaths: z.array(z.string().min(1).max(1_024)).max(4_096),
    receipt: reviewReceiptV1Schema,
  })
  .transform((data): PriorActionRequiredReceiptEntry => ({
    version: data.version,
    ...(data.generationId === undefined ? {} : { generationId: data.generationId }),
    recordedAt: data.recordedAt,
    expiresAt: data.expiresAt,
    repo: data.repo,
    baseSha: data.baseSha,
    headSha: data.headSha,
    treeSha: data.treeSha,
    round: data.round,
    ...(data.branch === undefined ? {} : { branch: data.branch }),
    ...(data.prNumber === undefined ? {} : { prNumber: data.prNumber }),
    touchedPaths: data.touchedPaths,
    receipt: data.receipt,
  }));

const serverReviewsPriorResponseSchema = z.discriminatedUnion('found', [
  z.object({
    ok: z.literal(true),
    found: z.literal(false),
  }),
  z.object({
    ok: z.literal(true),
    found: z.literal(true),
    prior: z.object({
      treeSha: gitShaSchema,
      headSha: gitShaSchema,
      baseSha: gitShaSchema,
      prNumber: z.number().int().min(1),
      findings: z.array(prepushReviewFindingSchema),
      summary: z.string().optional(),
      stagedAt: z.iso.datetime({ offset: true }).optional(),
      expiresAt: z.iso.datetime({ offset: true }).optional(),
    }),
  }),
]);

const serverReviewsListResponseSchema = z.object({
  ok: z.literal(true),
  attestations: z.array(
    z.object({
      cacheKey: z.string().min(1),
      repo: z.string().min(1),
      baseSha: gitShaSchema,
      treeSha: gitShaSchema,
      verdict: prepushVerdictOutcomeSchema,
      blockingCount: z.number().int().min(0),
      findings: z.array(prepushReviewFindingSchema),
      touchedPaths: z.array(z.string()).default([]),
      issuedAt: z.iso.datetime({ offset: true }),
      expiresAt: z.iso.datetime({ offset: true }),
      isShadow: z.boolean(),
    }),
  ),
  admissionDecisions: z
    .array(
      z.object({
        cacheKey: z.string().nullable().optional(),
        prNumber: z.number().int().min(1).nullable().optional(),
        headSha: z.string().nullable().optional(),
      }),
    )
    .default([]),
});

function formatZodValidationIssues(error: z.ZodError, maxIssues = 6): string {
  const formatted = error.issues
    .slice(0, maxIssues)
    .map((issue): string => {
      const fieldPath = issue.path.length > 0 ? issue.path.join('.') : '<root>';
      return `${fieldPath}: ${issue.message}`;
    })
    .join('; ');
  const extraCount = error.issues.length - maxIssues;
  if (extraCount > 0) {
    return `${formatted} (+${extraCount} more)`;
  }
  return formatted || 'unknown schema validation error';
}

function validateSafeGitArg(raw: string, label: string): string {
  if (hasControlBytes(raw)) {
    throw new PermanentFactoryError(`'${label}' must not contain control bytes`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.startsWith('-')) {
    throw new PermanentFactoryError(`'${label}' must be non-empty and not start with '-'`);
  }
  return trimmed;
}

function validateRepoSlug(raw: string, label: string): string {
  if (hasControlBytes(raw)) {
    throw new PermanentFactoryError(`'${label}' must not contain control bytes`);
  }
  const parsed = repoSlugSchema.safeParse(raw.trim().toLowerCase());
  if (!parsed.success) {
    throw new PermanentFactoryError(`'${label}' must be owner/repo, got '${raw}'`);
  }
  return parsed.data;
}

function validateGitSha(raw: string, label: string): string {
  if (hasControlBytes(raw)) {
    throw new PermanentFactoryError(`'${label}' must not contain control bytes`);
  }
  const parsed = gitShaSchema.safeParse(raw.trim().toLowerCase());
  if (!parsed.success) {
    throw new PermanentFactoryError(
      `Expected 40-char hex git SHA for ${label}, got '${raw.trim().slice(0, 80)}'`,
    );
  }
  return parsed.data;
}

function parseGitShaStdout(rawStdout: string, label: string): string {
  return validateGitSha(rawStdout.replace(/\r?\n$/, ''), label);
}

function validateSha256Hex(raw: string, label: string): string {
  if (hasControlBytes(raw)) {
    throw new PermanentFactoryError(`'${label}' must not contain control bytes`);
  }
  const normalized = raw.trim().toLowerCase();
  if (!LOWER_SHA256_64_RE.test(normalized)) {
    throw new PermanentFactoryError(`'${label}' must be a 64-char hex SHA-256 digest`);
  }
  return normalized;
}

function validateNonEmptyToken(raw: string, label: string): string {
  if (hasControlBytes(raw)) {
    throw new PermanentFactoryError(`'${label}' must not contain control bytes`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new PermanentFactoryError(`'${label}' must be non-empty`);
  }
  return trimmed;
}

/** Parses comma-separated local CLI review adapter names (`nbx-agent,codex,...`) fail-closed. */
export function parseLocalReviewAdapterList(
  raw: string,
): readonly LocalCliReviewAdapterKind[] {
  const parts = raw
    .split(',')
    .map((entry): string => entry.trim().toLowerCase())
    .filter((entry): boolean => entry.length > 0);
  if (parts.length === 0) {
    throw new PermanentFactoryError("Flag '--adapter' requires at least one adapter name");
  }
  const validSet: ReadonlySet<string> = new Set(LOCAL_CLI_REVIEW_ADAPTERS);
  const resolved: LocalCliReviewAdapterKind[] = [];
  const seen = new Set<string>();
  for (const part of parts) {
    if (!validSet.has(part)) {
      throw new PermanentFactoryError(
        `Unsupported reviewer adapter '${part}'. Allowed: ${LOCAL_CLI_REVIEW_ADAPTERS.join(', ')}`,
      );
    }
    if (seen.has(part)) {
      continue;
    }
    seen.add(part);
    switch (part) {
      case 'nbx-agent':
      case 'codex':
      case 'claude':
      case 'agy-lens':
        resolved.push(part);
        break;
      default:
        throw new PermanentFactoryError(`Unsupported reviewer adapter '${part}'`);
    }
  }
  return resolved;
}

/**
 * Parses NUL-delimited `git diff --raw --no-abbrev --no-renames -z` output into deterministic
 * `PrDeltaDigestEntry` records (`blobSha: null` for deleted files).
 */
export function parseGitDiffRawZeroOutput(stdout: string): readonly PrDeltaDigestEntry[] {
  if (stdout.length === 0) {
    return [];
  }
  const tokens = stdout.split('\0');
  const entries: PrDeltaDigestEntry[] = [];
  let idx = 0;
  while (idx + 1 < tokens.length) {
    const rawMeta = tokens[idx];
    const rawPath = tokens[idx + 1];
    idx += 2;
    if (rawMeta === undefined || rawMeta.length === 0) {
      continue;
    }
    if (rawPath === undefined || rawPath.length === 0) {
      throw new PermanentFactoryError(
        `Malformed git diff --raw -z output: missing file path for metadata '${rawMeta.slice(0, 80)}'`,
      );
    }
    const cleanedMeta = rawMeta.replace(/^\r?\n/, '');
    if (!cleanedMeta.startsWith(':')) {
      throw new PermanentFactoryError(
        `Malformed git diff --raw -z metadata header '${cleanedMeta.slice(0, 80)}'`,
      );
    }
    const fields = cleanedMeta.slice(1).trim().split(/\s+/);
    const dstShaRaw = fields[3];
    const statusRaw = fields[4];
    if (fields.length < 5 || dstShaRaw === undefined || statusRaw === undefined) {
      throw new PermanentFactoryError(
        `Malformed git diff --raw -z fields in '${cleanedMeta.slice(0, 80)}'`,
      );
    }
    const normalizedPath = normalizeRepoPath(rawPath);
    if (normalizedPath.length === 0) {
      throw new PermanentFactoryError(`Malformed git diff --raw -z path '${rawPath}'`);
    }
    const dstSha = validateGitSha(dstShaRaw, `git diff dstSha for '${normalizedPath}'`);
    const isDeleted = statusRaw.startsWith('D') || dstSha === ZERO_GIT_SHA;
    entries.push({
      path: normalizedPath,
      blobSha: isDeleted ? null : dstSha,
    });
  }
  return entries;
}

async function fileExists(filePath: string): Promise<boolean> {
  try {
    const stat = await fs.stat(filePath);
    return stat.isFile();
  } catch {
    return false;
  }
}

async function computeShadowTreeSha(params: {
  readonly checkoutDir: string;
  readonly runner: ReviewProcessRunner;
  readonly gitEnv: Readonly<Record<string, string>>;
  readonly tempDirBase: string;
}): Promise<string> {
  const realIndexRes = await params.runner({
    bin: 'git',
    argv: [...SAFE_GIT_ARGS, 'rev-parse', '--git-path', 'index'],
    cwd: params.checkoutDir,
    env: params.gitEnv,
    timeoutMs: GIT_INSPECT_TIMEOUT_MS,
  });
  if (realIndexRes.exitCode !== 0) {
    throw new PermanentFactoryError(formatProcessFailure('git rev-parse --git-path index', realIndexRes));
  }
  const realIndexRelOrAbs = realIndexRes.stdout.trim();
  const realIndexPath = path.resolve(params.checkoutDir, realIndexRelOrAbs);

  const tempDir = await fs.mkdtemp(path.join(params.tempDirBase, 'bmf-shadow-index-'));
  const tempIndexPath = path.join(tempDir, 'index');
  // Explicitly inject GIT_INDEX_FILE only on the isolated temp index; buildScrubbedEnv strips
  // ambient GIT_INDEX_FILE, so constructing the shadow env here keeps the real index untouched.
  const shadowEnv: Record<string, string> = {
    ...params.gitEnv,
    GIT_INDEX_FILE: tempIndexPath,
  };

  try {
    if (await fileExists(realIndexPath)) {
      await fs.copyFile(realIndexPath, tempIndexPath);
    } else {
      const readTreeRes = await params.runner({
        bin: 'git',
        argv: [...SAFE_GIT_ARGS, 'read-tree', 'HEAD'],
        cwd: params.checkoutDir,
        env: shadowEnv,
        timeoutMs: GIT_INSPECT_TIMEOUT_MS,
      });
      if (readTreeRes.exitCode !== 0) {
        throw new PermanentFactoryError(
          formatProcessFailure('git read-tree HEAD (shadow index)', readTreeRes),
        );
      }
    }

    const addRes = await params.runner({
      bin: 'git',
      argv: [...SAFE_GIT_ARGS, 'add', '-A'],
      cwd: params.checkoutDir,
      env: shadowEnv,
      timeoutMs: GIT_INSPECT_TIMEOUT_MS,
    });
    if (addRes.exitCode !== 0) {
      throw new PermanentFactoryError(formatProcessFailure('git add -A (shadow index)', addRes));
    }

    const writeTreeRes = await params.runner({
      bin: 'git',
      argv: [...SAFE_GIT_ARGS, 'write-tree'],
      cwd: params.checkoutDir,
      env: shadowEnv,
      timeoutMs: GIT_INSPECT_TIMEOUT_MS,
    });
    if (writeTreeRes.exitCode !== 0) {
      throw new PermanentFactoryError(
        formatProcessFailure('git write-tree (shadow index)', writeTreeRes),
      );
    }

    return parseGitShaStdout(writeTreeRes.stdout, 'shadow git write-tree');
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true }).catch((): void => {
      // Best-effort cleanup of temporary shadow index directory.
    });
  }
}

/**
 * Resolves the default base git ref when `--base` is omitted by inspecting
 * `git symbolic-ref --short refs/remotes/origin/HEAD`, falling back to `origin/main`.
 */
export async function resolveDefaultReviewBaseRef(options: {
  readonly cwd: string;
  readonly runner?: ReviewProcessRunner;
  readonly env?: Readonly<Record<string, string | undefined>>;
}): Promise<string> {
  const runner = options.runner ?? runProcess;
  const gitEnv = buildScrubbedEnv(options.env ?? process.env);
  const res = await runner({
    bin: 'git',
    argv: [...SAFE_GIT_ARGS, 'symbolic-ref', '--short', 'refs/remotes/origin/HEAD'],
    cwd: options.cwd,
    env: gitEnv,
    timeoutMs: GIT_INSPECT_TIMEOUT_MS,
  });
  if (res.exitCode === 0) {
    const candidate = res.stdout.trim();
    if (candidate.length > 0 && !candidate.startsWith('-') && !hasControlBytes(candidate)) {
      return candidate;
    }
  }
  return DEFAULT_REVIEW_BASE_REF;
}

/**
 * Resolves the local `ReviewReceipt/v1` cache directory
 * (`${XDG_CACHE_HOME:-~/.cache}/bmf/receipts`).
 */
export function resolveLocalReceiptCacheDir(
  env: Readonly<Record<string, string | undefined>> = process.env,
  homeDir?: string,
): string {
  const xdgCache = env['XDG_CACHE_HOME']?.trim();
  if (xdgCache !== undefined && xdgCache.length > 0 && !hasControlBytes(xdgCache)) {
    return path.join(path.resolve(xdgCache), 'bmf', 'receipts');
  }
  const envHome = env['HOME']?.trim();
  const resolvedHome =
    homeDir !== undefined && homeDir.length > 0
      ? homeDir
      : envHome !== undefined && envHome.length > 0 && !hasControlBytes(envHome)
        ? envHome
        : os.homedir();
  return path.join(path.resolve(resolvedHome), '.cache', 'bmf', 'receipts');
}

/**
 * Computes the deterministic local receipt cache path:
 * `${XDG_CACHE_HOME:-~/.cache}/bmf/receipts/<sha256(repo)>-<treeSha>.json`.
 */
export function resolveLocalReceiptCachePath(params: {
  readonly repo: string;
  readonly treeSha: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
}): string {
  const normalizedRepo = validateRepoSlug(params.repo, 'repo');
  const normalizedTreeSha = validateGitSha(params.treeSha, 'treeSha');
  const repoHash = crypto.createHash('sha256').update(normalizedRepo, 'utf8').digest('hex');
  return path.join(
    resolveLocalReceiptCacheDir(params.env, params.homeDir),
    `${repoHash}-${normalizedTreeSha}.json`,
  );
}

/** Formats the clear UX note shown when a cached passing local review receipt is reused. */
export function formatLocalReceiptCacheReuseNote(treeSha: string): string {
  return `Reusing cached local review receipt (tree ${treeSha.slice(0, 12)}) — pass --fresh to re-run`;
}

/**
 * Atomically persists a passing, non-shadow local `ReviewReceipt/v1` (`tmp` + `rename`,
 * mode `0600`) under `${XDG_CACHE_HOME:-~/.cache}/bmf/receipts/<sha256(repo)>-<treeSha>.json`.
 */
export async function writeLocalReceiptCache(params: {
  readonly receipt: ReviewReceiptV1;
  readonly prDeltaDigest: string;
  readonly isShadow?: boolean;
  readonly reviewScopeMode?: ReviewScopeMode;
  readonly round?: number;
  readonly previousTreeSha?: string;
  readonly ttlMs?: number;
  readonly nowMs?: number;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
}): Promise<string> {
  const parsedReceipt = reviewReceiptV1Schema.safeParse(params.receipt);
  if (!parsedReceipt.success) {
    throw new PermanentFactoryError(
      `Cannot cache invalid ReviewReceipt/v1: ${formatZodValidationIssues(parsedReceipt.error)}`,
    );
  }
  const receipt = parsedReceipt.data;
  if (receipt.verdict !== 'pass' || receipt.blockingCount !== 0) {
    throw new PermanentFactoryError('Only passing local ReviewReceipt/v1 receipts may be cached');
  }
  if (params.isShadow === true) {
    throw new PermanentFactoryError('Shadow ReviewReceipt/v1 receipts must not be cached');
  }
  const prDeltaDigest = validateSha256Hex(params.prDeltaDigest, 'prDeltaDigest');
  const nowMs = params.nowMs ?? Date.now();
  const ttlMs = params.ttlMs ?? LOCAL_RECEIPT_CACHE_TTL_MS;
  const cachePath = resolveLocalReceiptCachePath({
    repo: receipt.repo,
    treeSha: receipt.treeSha,
    ...(params.env === undefined ? {} : { env: params.env }),
    ...(params.homeDir === undefined ? {} : { homeDir: params.homeDir }),
  });
  const cacheDir = path.dirname(cachePath);
  await fs.mkdir(cacheDir, { recursive: true, mode: 0o700 });
  const cacheDirStat = await fs.lstat(cacheDir);
  if (cacheDirStat.isSymbolicLink() || !cacheDirStat.isDirectory()) {
    throw new PermanentFactoryError(
      `Refusing non-directory or symlink receipt cache directory '${cacheDir}'`,
    );
  }
  await fs.chmod(cacheDir, 0o700);

  const entry: CachedLocalReviewReceiptEntry = {
    version: 1,
    cachedAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(nowMs + ttlMs).toISOString(),
    prDeltaDigest,
    isShadow: false,
    ...(params.reviewScopeMode === undefined ? {} : { reviewScopeMode: params.reviewScopeMode }),
    ...(params.round === undefined ? {} : { round: params.round }),
    ...(params.previousTreeSha === undefined
      ? {}
      : { previousTreeSha: validateGitSha(params.previousTreeSha, 'previousTreeSha') }),
    receipt,
  };
  const serialized = `${JSON.stringify(entry, null, 2)}\n`;
  const tempPath = path.join(
    cacheDir,
    `.receipt.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`,
  );
  try {
    await fs.writeFile(tempPath, serialized, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    await fs.chmod(tempPath, 0o600);
    await fs.rename(tempPath, cachePath);
  } catch (err) {
    await fs.unlink(tempPath).catch((): void => {
      // Best-effort cleanup of temp cache file on write/rename error.
    });
    throw err;
  }
  return cachePath;
}

/**
 * Reads and validates a cached passing non-shadow `ReviewReceipt/v1` for `(repo, treeSha)`.
 * Returns `null` on miss, symlink/non-regular file, schema mismatch, expiry, or mismatched
 * `repo`/`treeSha`/(`baseSha` or `prDeltaDigest`).
 */
export async function readLocalReceiptCache(params: {
  readonly repo: string;
  readonly baseSha: string;
  readonly treeSha: string;
  readonly prDeltaDigest: string;
  readonly nowMs?: number;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
}): Promise<{ readonly cachePath: string; readonly entry: CachedLocalReviewReceiptEntry } | null> {
  const normalizedRepo = validateRepoSlug(params.repo, 'repo');
  const normalizedBaseSha = validateGitSha(params.baseSha, 'baseSha');
  const normalizedTreeSha = validateGitSha(params.treeSha, 'treeSha');
  const normalizedPrDeltaDigest = validateSha256Hex(params.prDeltaDigest, 'prDeltaDigest');
  const nowMs = params.nowMs ?? Date.now();
  const cachePath = resolveLocalReceiptCachePath({
    repo: normalizedRepo,
    treeSha: normalizedTreeSha,
    ...(params.env === undefined ? {} : { env: params.env }),
    ...(params.homeDir === undefined ? {} : { homeDir: params.homeDir }),
  });

  const openFlags =
    typeof fsConstants.O_NOFOLLOW === 'number'
      ? fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW
      : fsConstants.O_RDONLY;

  let rawText: string;
  let fh: Awaited<ReturnType<typeof fs.open>> | undefined;
  try {
    fh = await fs.open(cachePath, openFlags);
    const stat = await fh.stat();
    if (!stat.isFile() || stat.size > MAX_REVIEW_RECEIPT_BYTES) {
      return null;
    }
    rawText = await fh.readFile('utf8');
  } catch {
    return null;
  } finally {
    if (fh !== undefined) {
      await fh.close().catch((): void => {
        // Best-effort close of cached receipt file descriptor.
      });
    }
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText);
  } catch {
    return null;
  }
  const parsed = cachedLocalReviewReceiptSchema.safeParse(parsedJson);
  if (!parsed.success) {
    return null;
  }

  const entry = parsed.data;
  if (entry.isShadow) {
    return null;
  }
  if (entry.receipt.repo !== normalizedRepo || entry.receipt.treeSha !== normalizedTreeSha) {
    return null;
  }
  const baseOrDeltaMatches =
    entry.receipt.baseSha === normalizedBaseSha || entry.prDeltaDigest === normalizedPrDeltaDigest;
  if (!baseOrDeltaMatches) {
    return null;
  }
  if (entry.receipt.verdict !== 'pass' || entry.receipt.blockingCount !== 0) {
    return null;
  }
  const cachedAtMs = Date.parse(entry.cachedAt);
  const expiresAtMs = Date.parse(entry.expiresAt);
  if (
    !Number.isFinite(cachedAtMs) ||
    !Number.isFinite(expiresAtMs) ||
    expiresAtMs <= cachedAtMs ||
    nowMs >= expiresAtMs
  ) {
    return null;
  }

  return { cachePath, entry };
}

/**
 * Resolves the local prior `action_required` receipt path scoped to `(repo, prNumber)` or
 * `(repo, branch)`. Kept strictly distinct from passing receipt cache entries.
 */
export function resolvePriorActionRequiredCachePath(params: {
  readonly repo: string;
  readonly branch?: string;
  readonly prNumber?: number;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
}): string {
  const normalizedRepo = validateRepoSlug(params.repo, 'repo');
  const repoHash = crypto.createHash('sha256').update(normalizedRepo, 'utf8').digest('hex');
  const dir = resolveLocalReceiptCacheDir(params.env, params.homeDir);
  if (params.prNumber !== undefined && Number.isSafeInteger(params.prNumber) && params.prNumber >= 1) {
    return path.join(dir, `prior-${repoHash}-pr-${String(params.prNumber)}.json`);
  }
  const branchName = params.branch?.trim();
  if (branchName !== undefined && branchName.length > 0 && !hasControlBytes(branchName)) {
    const branchHash = crypto.createHash('sha256').update(branchName, 'utf8').digest('hex').slice(0, 24);
    return path.join(dir, `prior-${repoHash}-branch-${branchHash}.json`);
  }
  throw new PermanentFactoryError(
    'Cannot resolve prior action_required receipt path without branch or prNumber',
  );
}

async function writePriorReceiptFileAtomic(
  cachePath: string,
  serialized: string,
): Promise<void> {
  const cacheDir = path.dirname(cachePath);
  await fs.mkdir(cacheDir, { recursive: true, mode: 0o700 });
  const cacheDirStat = await fs.lstat(cacheDir);
  if (cacheDirStat.isSymbolicLink() || !cacheDirStat.isDirectory()) {
    throw new PermanentFactoryError(
      `Refusing non-directory or symlink receipt cache directory '${cacheDir}'`,
    );
  }
  await fs.chmod(cacheDir, 0o700);
  const tempPath = path.join(
    cacheDir,
    `.prior.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`,
  );
  try {
    await fs.writeFile(tempPath, serialized, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    await fs.chmod(tempPath, 0o600);
    await fs.rename(tempPath, cachePath);
  } catch (err) {
    await fs.unlink(tempPath).catch((): void => {
      // Best-effort cleanup of temp prior-receipt file on write/rename error.
    });
    throw err;
  }
}

async function withPriorReceiptLock<T>(
  targetPath: string,
  fn: () => Promise<T>,
): Promise<T> {
  const lockDir = path.dirname(targetPath);
  await fs.mkdir(lockDir, { recursive: true, mode: 0o700 });
  const lockPath = `${targetPath}.lock`;
  const deadlineMs = Date.now() + PRIOR_LOCK_TIMEOUT_MS;
  let handle: Awaited<ReturnType<typeof fs.open>> | undefined;
  while (handle === undefined) {
    try {
      handle = await fs.open(lockPath, 'wx', 0o600);
    } catch (err: unknown) {
      const code =
        typeof err === 'object' && err !== null && 'code' in err ? String(err.code) : '';
      if (code !== 'EEXIST') {
        throw err;
      }
      try {
        const stat = await fs.stat(lockPath);
        if (Date.now() - stat.mtimeMs > PRIOR_LOCK_STALE_MS) {
          await fs.unlink(lockPath).catch((): void => undefined);
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() >= deadlineMs) {
        throw new TransientFactoryError(`Timed out acquiring prior receipt lock '${lockPath}'`);
      }
      await new Promise<void>((resolve): void => {
        setTimeout(resolve, 25);
      });
    }
  }
  try {
    return await fn();
  } finally {
    await handle.close().catch((): void => undefined);
    await fs.unlink(lockPath).catch((): void => undefined);
  }
}

/**
 * Atomically records a non-shadow `action_required` receipt under a per-scope lock so the next
 * `bmf review` on this branch/PR automatically runs a focused delta Round 2+ review.
 */
export async function writePriorActionRequiredReceipt(params: {
  readonly receipt: ReviewReceiptV1;
  readonly round: number;
  readonly branch?: string;
  readonly prNumber?: number;
  readonly touchedPaths: readonly string[];
  readonly ttlMs?: number;
  readonly nowMs?: number;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
}): Promise<string[]> {
  if (params.receipt.verdict !== 'action_required' || params.receipt.blockingCount <= 0) {
    throw new PermanentFactoryError('Only action_required receipts may be saved as prior blockers');
  }
  const parsedReceipt = reviewReceiptV1Schema.safeParse(params.receipt);
  if (!parsedReceipt.success) {
    throw new PermanentFactoryError(
      `Cannot persist invalid prior ReviewReceipt/v1: ${formatZodValidationIssues(parsedReceipt.error)}`,
    );
  }
  const receipt = parsedReceipt.data;
  const passingCachePath = resolveLocalReceiptCachePath({
    repo: receipt.repo,
    treeSha: receipt.treeSha,
    ...(params.env === undefined ? {} : { env: params.env }),
    ...(params.homeDir === undefined ? {} : { homeDir: params.homeDir }),
  });
  await fs.unlink(passingCachePath).catch((): void => {
    // Missing passing cache entry is expected when no prior pass existed for this tree.
  });
  const targetPaths: string[] = [];
  if (params.branch !== undefined && params.branch.trim().length > 0) {
    targetPaths.push(
      resolvePriorActionRequiredCachePath({
        repo: receipt.repo,
        branch: params.branch,
        ...(params.env === undefined ? {} : { env: params.env }),
        ...(params.homeDir === undefined ? {} : { homeDir: params.homeDir }),
      }),
    );
  }
  if (params.prNumber !== undefined && Number.isSafeInteger(params.prNumber) && params.prNumber >= 1) {
    targetPaths.push(
      resolvePriorActionRequiredCachePath({
        repo: receipt.repo,
        prNumber: params.prNumber,
        ...(params.env === undefined ? {} : { env: params.env }),
        ...(params.homeDir === undefined ? {} : { homeDir: params.homeDir }),
      }),
    );
  }
  if (targetPaths.length === 0) {
    return [];
  }
  const nowMs = params.nowMs ?? Date.now();
  const ttlMs = params.ttlMs ?? PRIOR_ACTION_REQUIRED_TTL_MS;
  const entry: PriorActionRequiredReceiptEntry = {
    version: 1,
    generationId: crypto.randomUUID(),
    recordedAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(nowMs + ttlMs).toISOString(),
    repo: receipt.repo,
    baseSha: receipt.baseSha,
    headSha: receipt.headSha,
    treeSha: receipt.treeSha,
    round: Math.max(1, Math.min(MAX_INNER_REVIEW_ROUNDS, Math.trunc(params.round))),
    ...(params.branch === undefined || params.branch.trim().length === 0
      ? {}
      : { branch: params.branch.trim() }),
    ...(params.prNumber === undefined ? {} : { prNumber: params.prNumber }),
    touchedPaths: [...params.touchedPaths],
    receipt,
  };
  const serialized = `${JSON.stringify(entry, null, 2)}\n`;
  for (const targetPath of targetPaths) {
    await withPriorReceiptLock(targetPath, async (): Promise<void> => {
      await writePriorReceiptFileAtomic(targetPath, serialized);
    });
  }
  return targetPaths;
}

async function readSinglePriorReceiptFile(
  cachePath: string,
  expectedRepo: string,
  nowMs: number,
): Promise<PriorActionRequiredReceiptEntry | null> {
  const openFlags =
    typeof fsConstants.O_NOFOLLOW === 'number'
      ? fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW
      : fsConstants.O_RDONLY;
  let rawText: string;
  let fh: Awaited<ReturnType<typeof fs.open>> | undefined;
  try {
    fh = await fs.open(cachePath, openFlags);
    const stat = await fh.stat();
    if (!stat.isFile() || stat.size > MAX_REVIEW_RECEIPT_BYTES) {
      return null;
    }
    rawText = await fh.readFile('utf8');
  } catch {
    return null;
  } finally {
    if (fh !== undefined) {
      await fh.close().catch((): void => {
        // Best-effort close of prior receipt file descriptor.
      });
    }
  }
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText);
  } catch {
    return null;
  }
  const parsed = priorActionRequiredReceiptSchema.safeParse(parsedJson);
  if (!parsed.success) {
    return null;
  }
  const entry = parsed.data;
  if (entry.repo !== expectedRepo || entry.receipt.verdict !== 'action_required') {
    return null;
  }
  const recordedMs = Date.parse(entry.recordedAt);
  const expiresMs = Date.parse(entry.expiresAt);
  if (
    !Number.isFinite(recordedMs) ||
    !Number.isFinite(expiresMs) ||
    expiresMs <= recordedMs ||
    nowMs >= expiresMs
  ) {
    return null;
  }
  return entry;
}

/**
 * Reads the most recent valid local `action_required` receipt for `(repo, prNumber)` or
 * `(repo, branch)`. Returns `null` when absent, expired, or invalid.
 */
export async function readPriorActionRequiredReceipt(params: {
  readonly repo: string;
  readonly branch?: string;
  readonly prNumber?: number;
  readonly baseSha?: string;
  readonly nowMs?: number;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
}): Promise<PriorActionRequiredReceiptEntry | null> {
  const normalizedRepo = validateRepoSlug(params.repo, 'repo');
  const nowMs = params.nowMs ?? Date.now();
  const normalizedBaseSha =
    params.baseSha === undefined ? undefined : validateGitSha(params.baseSha, 'baseSha');

  const eligible: PriorActionRequiredReceiptEntry[] = [];
  if (params.prNumber !== undefined && Number.isSafeInteger(params.prNumber) && params.prNumber >= 1) {
    const prPath = resolvePriorActionRequiredCachePath({
      repo: normalizedRepo,
      prNumber: params.prNumber,
      ...(params.env === undefined ? {} : { env: params.env }),
      ...(params.homeDir === undefined ? {} : { homeDir: params.homeDir }),
    });
    const prEntry = await readSinglePriorReceiptFile(prPath, normalizedRepo, nowMs);
    if (prEntry !== null) {
      eligible.push(prEntry);
    }
  }

  if (params.branch !== undefined && params.branch.trim().length > 0) {
    const branchPath = resolvePriorActionRequiredCachePath({
      repo: normalizedRepo,
      branch: params.branch,
      ...(params.env === undefined ? {} : { env: params.env }),
      ...(params.homeDir === undefined ? {} : { homeDir: params.homeDir }),
    });
    const branchEntry = await readSinglePriorReceiptFile(branchPath, normalizedRepo, nowMs);
    if (branchEntry !== null) {
      const otherPr =
        params.prNumber !== undefined &&
        branchEntry.prNumber !== undefined &&
        branchEntry.prNumber !== params.prNumber;
      const baseMismatch =
        params.prNumber === undefined &&
        branchEntry.prNumber !== undefined &&
        normalizedBaseSha !== undefined &&
        branchEntry.baseSha !== normalizedBaseSha;
      if (!otherPr && !baseMismatch) {
        eligible.push(branchEntry);
      }
    }
  }

  if (eligible.length === 0) {
    return null;
  }
  return eligible.reduce((best, candidate): PriorActionRequiredReceiptEntry =>
    Date.parse(candidate.recordedAt) > Date.parse(best.recordedAt) ? candidate : best,
  );
}

/**
 * Conditionally clears local prior `action_required` receipt records for `(repo, prNumber)` /
 * `(repo, branch)` under the same per-scope lock as publication. When `expectedTreeShas` or
 * `expectedGenerationIds` is supplied, deletes only matching generations (or expired entries)
 * so an older concurrent passing review cannot erase a newer tree's blocking receipt.
 */
export async function clearPriorActionRequiredReceipt(params: {
  readonly repo: string;
  readonly branch?: string;
  readonly prNumber?: number;
  readonly expectedTreeShas?: readonly string[];
  readonly expectedGenerationIds?: readonly string[];
  readonly nowMs?: number;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
}): Promise<void> {
  const normalizedRepo = validateRepoSlug(params.repo, 'repo');
  const nowMs = params.nowMs ?? Date.now();
  const expectedTreeSet =
    params.expectedTreeShas === undefined
      ? undefined
      : new Set(params.expectedTreeShas.map((sha): string => sha.trim().toLowerCase()));
  const expectedGenSet =
    params.expectedGenerationIds === undefined
      ? undefined
      : new Set(params.expectedGenerationIds);
  const targets: string[] = [];
  if (params.prNumber !== undefined && Number.isSafeInteger(params.prNumber) && params.prNumber >= 1) {
    targets.push(
      resolvePriorActionRequiredCachePath({
        repo: normalizedRepo,
        prNumber: params.prNumber,
        ...(params.env === undefined ? {} : { env: params.env }),
        ...(params.homeDir === undefined ? {} : { homeDir: params.homeDir }),
      }),
    );
  }
  if (params.branch !== undefined && params.branch.trim().length > 0) {
    targets.push(
      resolvePriorActionRequiredCachePath({
        repo: normalizedRepo,
        branch: params.branch,
        ...(params.env === undefined ? {} : { env: params.env }),
        ...(params.homeDir === undefined ? {} : { homeDir: params.homeDir }),
      }),
    );
  }
  for (const target of targets) {
    await withPriorReceiptLock(target, async (): Promise<void> => {
      if (expectedTreeSet !== undefined || expectedGenSet !== undefined) {
        const existing = await readSinglePriorReceiptFile(target, normalizedRepo, nowMs);
        if (existing !== null) {
          if (existing.generationId !== undefined && expectedGenSet !== undefined) {
            if (!expectedGenSet.has(existing.generationId)) {
              return;
            }
          } else if (
            expectedTreeSet !== undefined &&
            !expectedTreeSet.has(existing.treeSha.toLowerCase())
          ) {
            return;
          }
        }
      }
      await fs.unlink(target).catch((): void => {
        // Missing prior receipt file is expected when clearing after a Round 1 pass.
      });
    });
  }
}

async function detectCurrentBranchName(params: {
  readonly checkoutDir: string;
  readonly runner: ReviewProcessRunner;
  readonly env: Readonly<Record<string, string | undefined>>;
}): Promise<string | undefined> {
  const res = await params.runner({
    bin: 'git',
    argv: [...SAFE_GIT_ARGS, 'symbolic-ref', '--quiet', '--short', 'HEAD'],
    cwd: params.checkoutDir,
    env: buildScrubbedEnv(params.env),
    timeoutMs: GIT_INSPECT_TIMEOUT_MS,
  });
  if (res.exitCode !== 0) {
    return undefined;
  }
  const branch = res.stdout.trim();
  if (branch.length === 0 || hasControlBytes(branch)) {
    return undefined;
  }
  return branch;
}

async function isGitTreeReachable(params: {
  readonly checkoutDir: string;
  readonly treeSha: string;
  readonly runner: ReviewProcessRunner;
  readonly env: Readonly<Record<string, string | undefined>>;
}): Promise<boolean> {
  const res = await params.runner({
    bin: 'git',
    argv: [...SAFE_GIT_ARGS, 'cat-file', '-e', `${params.treeSha}^{tree}`],
    cwd: params.checkoutDir,
    env: buildScrubbedEnv(params.env),
    timeoutMs: GIT_INSPECT_TIMEOUT_MS,
  });
  return res.exitCode === 0;
}

async function captureDeltaReviewDiff(params: {
  readonly checkoutDir: string;
  readonly previousTreeSha: string;
  readonly headTreeSha: string;
  readonly runner: ReviewProcessRunner;
  readonly env: Readonly<Record<string, string | undefined>>;
}): Promise<{ readonly incrementalDiff: string; readonly deltaTouchedPaths: readonly string[] }> {
  const gitEnv = buildScrubbedEnv(params.env);
  const rawRes = await params.runner({
    bin: 'git',
    argv: [
      ...SAFE_GIT_ARGS,
      'diff',
      '--raw',
      '--no-abbrev',
      '--no-renames',
      '-z',
      params.previousTreeSha,
      params.headTreeSha,
    ],
    cwd: params.checkoutDir,
    env: gitEnv,
    timeoutMs: GIT_INSPECT_TIMEOUT_MS,
  });
  if (rawRes.exitCode !== 0) {
    throw new PermanentFactoryError(
      formatProcessFailure(
        `git diff --raw ${params.previousTreeSha.slice(0, 12)} ${params.headTreeSha.slice(0, 12)}`,
        rawRes,
      ),
    );
  }
  const deltaTouchedPaths = parseGitDiffRawZeroOutput(rawRes.stdout)
    .map((entry): string => entry.path)
    .toSorted((left, right): number => (left < right ? -1 : left > right ? 1 : 0));

  const allowedPaths = deltaTouchedPaths.filter(
    (entry): boolean => !isSensitiveReadBlockedPath(entry),
  );
  const excludedCount = deltaTouchedPaths.length - allowedPaths.length;
  if (deltaTouchedPaths.length > 0 && allowedPaths.length === 0) {
    return {
      incrementalDiff: `(${String(excludedCount)} changed path(s) excluded by sensitive-path read policy)\n`,
      deltaTouchedPaths,
    };
  }

  const diffArgv = [
    ...SAFE_GIT_ARGS,
    'diff',
    '--no-ext-diff',
    params.previousTreeSha,
    params.headTreeSha,
    ...(allowedPaths.length > 0 && excludedCount > 0 ? ['--', ...allowedPaths] : []),
  ];
  const diffRes = await params.runner({
    bin: 'git',
    argv: diffArgv,
    cwd: params.checkoutDir,
    env: gitEnv,
    timeoutMs: GIT_INSPECT_TIMEOUT_MS,
  });
  if (diffRes.exitCode !== 0) {
    throw new PermanentFactoryError(
      formatProcessFailure(
        `git diff ${params.previousTreeSha.slice(0, 12)} ${params.headTreeSha.slice(0, 12)}`,
        diffRes,
      ),
    );
  }
  const policyNote =
    excludedCount > 0
      ? `[${String(excludedCount)} sensitive path(s) omitted from inline diff by read policy]\n`
      : '';
  const rawDiff = `${policyNote}${diffRes.stdout}`;
  const incrementalDiff =
    rawDiff.length > MAX_DELTA_REVIEW_DIFF_CHARS
      ? `${rawDiff.slice(0, MAX_DELTA_REVIEW_DIFF_CHARS - 128)}\n... [incremental diff truncated at ${String(MAX_DELTA_REVIEW_DIFF_CHARS)} chars; original length ${String(rawDiff.length)} chars]\n`
      : rawDiff;
  return { incrementalDiff, deltaTouchedPaths };
}

interface ServerPriorLookupResult {
  readonly found?: {
    readonly treeSha: string;
    readonly headSha?: string;
    readonly baseSha?: string;
    readonly findings: readonly ReviewFinding[];
  };
  readonly errorNote?: string;
}

async function fetchPriorActionRequiredFromServer(params: {
  readonly localCtx: LocalReviewTreeContext;
  readonly prNumber?: number;
  readonly authOptions: FactoryAuthOptions;
  readonly tenant?: string;
  readonly token?: string;
  readonly nowMs: number;
  readonly timeoutMs?: number;
}): Promise<ServerPriorLookupResult> {
  if (params.prNumber === undefined) {
    return {};
  }
  const fetchFn: FetchLike = params.authOptions.fetchFn ?? fetch;
  try {
    const auth = await resolveReviewAuthContext({
      repo: params.localCtx.repo,
      authOptions: params.authOptions,
      ...(params.tenant === undefined ? {} : { tenant: params.tenant }),
      ...(params.token === undefined ? {} : { token: params.token }),
    });
    if (auth.tenantId === undefined) {
      return { errorNote: 'server /v1/reviews/prior lookup skipped (tenantId unavailable)' };
    }
    const headers: Record<string, string> = withCliTraceparent({
      Authorization: `Bearer ${auth.accessToken}`,
      accept: 'application/json',
      'X-Factory-Tenant-Id': auth.tenantId,
    });

    const priorUrl = new URL(`${auth.serverUrl}/v1/reviews/prior`);
    priorUrl.searchParams.set('tenantId', auth.tenantId);
    priorUrl.searchParams.set('repo', params.localCtx.repo);
    priorUrl.searchParams.set('prNumber', String(params.prNumber));
    priorUrl.searchParams.set('baseSha', params.localCtx.baseSha);
    priorUrl.searchParams.set('currentTreeSha', params.localCtx.treeSha);
    const priorRes = await fetchFn(priorUrl.toString(), {
      method: 'GET',
      headers,
      redirect: 'error',
      signal: buildRequestSignal(
        params.timeoutMs ?? REVIEW_HTTP_TIMEOUT_MS,
        params.authOptions.signal,
      ),
    });
    if (priorRes.ok) {
      const parsedPrior = serverReviewsPriorResponseSchema.safeParse(await priorRes.json());
      if (parsedPrior.success) {
        if (!parsedPrior.data.found) {
          return {};
        }
        return {
          found: {
            treeSha: parsedPrior.data.prior.treeSha,
            headSha: parsedPrior.data.prior.headSha,
            baseSha: parsedPrior.data.prior.baseSha,
            findings: parsedPrior.data.prior.findings,
          },
        };
      }
      return { errorNote: 'server /v1/reviews/prior returned unexpected schema' };
    }
    if (priorRes.status !== 404) {
      return { errorNote: `server /v1/reviews/prior returned HTTP ${String(priorRes.status)}` };
    }

    const url = new URL(`${auth.serverUrl}/v1/reviews`);
    url.searchParams.set('tenantId', auth.tenantId);
    url.searchParams.set('repo', params.localCtx.repo);
    url.searchParams.set('limit', '50');
    const response = await fetchFn(url.toString(), {
      method: 'GET',
      headers,
      redirect: 'error',
      signal: buildRequestSignal(
        params.timeoutMs ?? REVIEW_HTTP_TIMEOUT_MS,
        params.authOptions.signal,
      ),
    });
    if (!response.ok) {
      return { errorNote: `server /v1/reviews lookup returned HTTP ${String(response.status)}` };
    }
    const rawJson: unknown = await response.json();
    const parsed = serverReviewsListResponseSchema.safeParse(rawJson);
    if (!parsed.success) {
      return { errorNote: 'server /v1/reviews lookup returned unexpected schema' };
    }
    const linkedPrNumbersByCacheKey = new Map<string, number>();
    const headShaByCacheKey = new Map<string, string>();
    for (const decision of parsed.data.admissionDecisions) {
      if (decision.cacheKey !== null && decision.cacheKey !== undefined) {
        if (decision.prNumber !== null && decision.prNumber !== undefined) {
          linkedPrNumbersByCacheKey.set(decision.cacheKey, decision.prNumber);
        }
        if (
          decision.headSha !== null &&
          decision.headSha !== undefined &&
          gitShaSchema.safeParse(decision.headSha).success
        ) {
          headShaByCacheKey.set(decision.cacheKey, decision.headSha);
        }
      }
    }
    const selected = selectPriorActionRequiredAttestation({
      candidates: parsed.data.attestations,
      repo: params.localCtx.repo,
      baseSha: params.localCtx.baseSha,
      currentTreeSha: params.localCtx.treeSha,
      currentTouchedPaths: params.localCtx.touchedPaths,
      prNumber: params.prNumber,
      linkedPrNumbersByCacheKey,
      nowMs: params.nowMs,
    });
    if (selected === undefined) {
      return {};
    }
    const priorHeadSha = headShaByCacheKey.get(selected.candidate.cacheKey);
    return {
      found: {
        treeSha: selected.candidate.treeSha,
        baseSha: selected.candidate.baseSha,
        ...(priorHeadSha === undefined ? {} : { headSha: priorHeadSha }),
        findings: selected.blockingFindings,
      },
    };
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    return { errorNote: `server /v1/reviews/prior lookup failed (${detail.slice(0, 120)})` };
  }
}

interface ResolvedDeltaReviewContext {
  readonly scopeMode: ReviewScopeMode;
  readonly effectiveRound: number;
  readonly previousTreeSha?: string;
  readonly previousHeadSha?: string;
  readonly supersededTreeSha?: string;
  readonly supersededGenerationId?: string;
  readonly carriedFindings: readonly ReviewFinding[];
  readonly incrementalDiff?: string;
  readonly touchedPaths: readonly string[];
  readonly priorReceiptSource?: PriorReceiptSource;
  readonly fallbackReason?: DeltaReviewFallbackReason;
  readonly fallbackDetail?: string;
}

async function resolveDeltaReviewContext(params: {
  readonly mode: ReviewRunMode;
  readonly options: BmfReviewRunOptions;
  readonly localCtx: LocalReviewTreeContext;
  readonly explicitPreviousTreeSha?: string;
  readonly branch?: string;
  readonly prNumber?: number;
  readonly runner: ReviewProcessRunner;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly nowMs: number;
}): Promise<ResolvedDeltaReviewContext> {
  const { mode, options, localCtx, explicitPreviousTreeSha, branch, prNumber, runner, env, nowMs } =
    params;
  if (options.full === true) {
    const superseded = await readPriorActionRequiredReceipt({
      repo: localCtx.repo,
      ...(branch === undefined ? {} : { branch }),
      ...(prNumber === undefined ? {} : { prNumber }),
      baseSha: localCtx.baseSha,
      nowMs,
      env,
      ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
    });
    return {
      scopeMode: 'full',
      effectiveRound: 1,
      ...(superseded === null
        ? {}
        : {
            supersededTreeSha: superseded.treeSha,
            ...(superseded.generationId === undefined
              ? {}
              : { supersededGenerationId: superseded.generationId }),
          }),
      carriedFindings: [],
      touchedPaths: localCtx.touchedPaths,
      fallbackReason: 'forced_full',
      fallbackDetail: 'Full review requested via --full.',
    };
  }
  if (localCtx.shadow || options.isShadowRun === true) {
    return {
      scopeMode: 'full',
      effectiveRound: 1,
      carriedFindings: [],
      touchedPaths: localCtx.touchedPaths,
      fallbackReason: 'shadow_mode',
      fallbackDetail: 'Shadow checkpoint reviews run full diff scope.',
    };
  }
  if (options.round === 1) {
    const superseded = await readPriorActionRequiredReceipt({
      repo: localCtx.repo,
      ...(branch === undefined ? {} : { branch }),
      ...(prNumber === undefined ? {} : { prNumber }),
      baseSha: localCtx.baseSha,
      nowMs,
      env,
      ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
    });
    return {
      scopeMode: 'full',
      effectiveRound: 1,
      ...(superseded === null
        ? {}
        : {
            supersededTreeSha: superseded.treeSha,
            ...(superseded.generationId === undefined
              ? {}
              : { supersededGenerationId: superseded.generationId }),
          }),
      carriedFindings: options.carriedFindings ?? [],
      touchedPaths: localCtx.touchedPaths,
      fallbackReason: 'explicit_round_1',
      fallbackDetail: 'Full review requested via --round 1.',
    };
  }

  let previousTreeSha: string | undefined = explicitPreviousTreeSha;
  let previousHeadSha: string | undefined;
  let priorBaseSha: string | undefined;
  let supersededGenerationId: string | undefined;
  let carriedFindings: readonly ReviewFinding[] = options.carriedFindings ?? [];
  let priorReceiptSource: PriorReceiptSource | undefined =
    explicitPreviousTreeSha === undefined ? undefined : 'explicit';
  let priorRound = 1;
  let serverErrorNote: string | undefined;

  const needPriorLookup = previousTreeSha === undefined || carriedFindings.length === 0;
  if (needPriorLookup) {
    const localPrior = await readPriorActionRequiredReceipt({
      repo: localCtx.repo,
      ...(branch === undefined ? {} : { branch }),
      ...(prNumber === undefined ? {} : { prNumber }),
      baseSha: localCtx.baseSha,
      nowMs,
      env,
      ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
    });
    if (localPrior !== null) {
      const localMatchesExplicit =
        previousTreeSha === undefined || localPrior.treeSha === previousTreeSha;
      if (localMatchesExplicit) {
        if (previousTreeSha === undefined) {
          previousTreeSha = localPrior.treeSha;
          priorReceiptSource = 'local';
        }
        previousHeadSha = localPrior.headSha;
        priorBaseSha = localPrior.baseSha;
        supersededGenerationId = localPrior.generationId;
        priorRound = localPrior.round;
        if (carriedFindings.length === 0) {
          carriedFindings = localPrior.receipt.findings.filter(
            (finding): boolean => finding.severity === 'blocker' || finding.severity === 'high',
          );
        }
      }
    }

    const stillNeedsLookup = previousTreeSha === undefined || carriedFindings.length === 0;
    if (
      stillNeedsLookup &&
      prNumber !== undefined &&
      (await hasReviewAuthCredentials({
        ...(options.token === undefined ? {} : { token: options.token }),
        env,
        ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
      }))
    ) {
      const serverLookup = await fetchPriorActionRequiredFromServer({
        localCtx,
        prNumber,
        authOptions: options,
        ...(options.tenant === undefined ? {} : { tenant: options.tenant }),
        ...(options.token === undefined ? {} : { token: options.token }),
        nowMs,
        ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }),
      });
      serverErrorNote = serverLookup.errorNote;
      if (serverLookup.found !== undefined) {
        const serverMatchesExplicit =
          previousTreeSha === undefined || serverLookup.found.treeSha === previousTreeSha;
        if (serverMatchesExplicit) {
          if (previousTreeSha === undefined) {
            previousTreeSha = serverLookup.found.treeSha;
            priorReceiptSource = 'server';
          }
          if (previousHeadSha === undefined && serverLookup.found.headSha !== undefined) {
            previousHeadSha = serverLookup.found.headSha;
          }
          if (priorBaseSha === undefined && serverLookup.found.baseSha !== undefined) {
            priorBaseSha = serverLookup.found.baseSha;
          }
          if (carriedFindings.length === 0) {
            carriedFindings = serverLookup.found.findings;
          }
        }
      }
    }
  }

  if (previousTreeSha === undefined) {
    const scopeChecked =
      prNumber !== undefined
        ? `PR #${String(prNumber)}`
        : branch !== undefined
          ? `branch '${branch}'`
          : 'detached HEAD';
    const noteSuffix = serverErrorNote === undefined ? '' : ` (${serverErrorNote})`;
    return {
      scopeMode: 'full',
      effectiveRound: 1,
      carriedFindings: [],
      touchedPaths: localCtx.touchedPaths,
      fallbackReason: 'no_prior_receipt',
      fallbackDetail: `No prior action_required receipt found for ${scopeChecked}; running full review${noteSuffix}.`,
    };
  }

  if (mode === 'local' && priorReceiptSource === 'explicit' && carriedFindings.length === 0) {
    return {
      scopeMode: 'full',
      effectiveRound: 1,
      carriedFindings: [],
      touchedPaths: localCtx.touchedPaths,
      fallbackReason: 'no_prior_receipt',
      fallbackDetail: `No matching prior action_required receipt or carried findings found for explicit tree ${previousTreeSha.slice(0, 12)}; running full review.`,
    };
  }

  if (priorBaseSha !== undefined && priorBaseSha !== localCtx.baseSha) {
    return {
      scopeMode: 'full',
      effectiveRound: 1,
      ...(supersededGenerationId === undefined ? {} : { supersededGenerationId }),
      supersededTreeSha: previousTreeSha,
      carriedFindings: [],
      touchedPaths: localCtx.touchedPaths,
      fallbackReason: 'base_sha_changed',
      fallbackDetail: `Prior action_required receipt reviewed base ${priorBaseSha.slice(0, 12)}, current base is ${localCtx.baseSha.slice(0, 12)}; running full review.`,
    };
  }

  if (previousTreeSha === localCtx.treeSha) {
    return {
      scopeMode: 'full',
      effectiveRound: 1,
      ...(supersededGenerationId === undefined ? {} : { supersededGenerationId }),
      supersededTreeSha: previousTreeSha,
      carriedFindings: [],
      touchedPaths: localCtx.touchedPaths,
      fallbackReason: 'same_tree_sha',
      fallbackDetail: `Prior action_required receipt matches current tree ${localCtx.treeSha.slice(0, 12)}; running full review.`,
    };
  }

  const nextAutoRound = priorRound + 1;
  if (options.round === undefined && nextAutoRound > MAX_INNER_REVIEW_ROUNDS) {
    throw new PermanentFactoryError(
      `Automatic inner review limit reached (Round ${String(priorRound)} already returned action_required; max ${String(MAX_INNER_REVIEW_ROUNDS)}). Escalate to human review or pass --full to run a fresh full PR review.`,
    );
  }
  const effectiveRound =
    options.round !== undefined && options.round >= 2 ? options.round : Math.max(2, nextAutoRound);

  if (mode === 'server') {
    return {
      scopeMode: 'full',
      effectiveRound,
      previousTreeSha,
      supersededTreeSha: previousTreeSha,
      ...(supersededGenerationId === undefined ? {} : { supersededGenerationId }),
      ...(previousHeadSha === undefined ? {} : { previousHeadSha }),
      carriedFindings: [],
      touchedPaths: localCtx.touchedPaths,
      ...(priorReceiptSource === undefined ? {} : { priorReceiptSource }),
      fallbackReason: 'server_full_diff',
      fallbackDetail:
        'Server review reconstructs base..tree diff; forwarding previousTreeSha for Round-2 memory pairing.',
    };
  }

  const reachable = await isGitTreeReachable({
    checkoutDir: localCtx.checkoutDir,
    treeSha: previousTreeSha,
    runner,
    env,
  });
  if (!reachable) {
    return {
      scopeMode: 'full',
      effectiveRound: 1,
      supersededTreeSha: previousTreeSha,
      ...(supersededGenerationId === undefined ? {} : { supersededGenerationId }),
      carriedFindings: [],
      touchedPaths: localCtx.touchedPaths,
      fallbackReason: 'previous_tree_unreachable',
      fallbackDetail: `Prior tree ${previousTreeSha.slice(0, 12)} is not reachable in local git objects; running full review.`,
    };
  }

  const { incrementalDiff, deltaTouchedPaths } = await captureDeltaReviewDiff({
    checkoutDir: localCtx.checkoutDir,
    previousTreeSha,
    headTreeSha: localCtx.treeSha,
    runner,
    env,
  });
  const touchedPaths = mergeSortedUniqueStrings(localCtx.touchedPaths, deltaTouchedPaths);

  return {
    scopeMode: 'delta',
    effectiveRound,
    previousTreeSha,
    supersededTreeSha: previousTreeSha,
    ...(supersededGenerationId === undefined ? {} : { supersededGenerationId }),
    ...(previousHeadSha === undefined ? {} : { previousHeadSha }),
    carriedFindings,
    incrementalDiff,
    touchedPaths,
    ...(priorReceiptSource === undefined ? {} : { priorReceiptSource }),
  };
}

/**
 * Checks whether any local reviewer adapter binary (`nbx-agent` -> `codex` -> `agy-lens`)
 * is executable on `PATH`, preserving priority order.
 */
export async function detectAvailableLocalReviewAdapters(
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<readonly LocalCliReviewAdapterKind[]> {
  const pathValue = env['PATH'] ?? '';
  const dirs = pathValue
    .split(path.delimiter)
    .map((entry): string => entry.trim())
    .filter((entry): boolean => entry.length > 0);
  if (dirs.length === 0) {
    return [];
  }

  const available: LocalCliReviewAdapterKind[] = [];
  for (const kind of DEFAULT_LOCAL_REVIEW_ADAPTERS) {
    const binName = defaultBinaryForAdapter(kind);
    for (const dir of dirs) {
      const candidate = path.join(dir, binName);
      try {
        const stat = await fs.stat(candidate);
        if (!stat.isFile()) {
          continue;
        }
        await fs.access(candidate, fsConstants.X_OK);
        available.push(kind);
        break;
      } catch {
        // Binary not present or not executable in this PATH directory; check next directory.
      }
    }
  }
  return available;
}

/**
 * Returns `true` when explicit token (`--token`, `FACTORY_REVIEW_TOKEN`, `BMF_TOKEN`) or
 * persisted `bmf login` credentials exist in `auth.json`.
 */
export async function hasReviewAuthCredentials(options: {
  readonly token?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
} = {}): Promise<boolean> {
  const env = options.env ?? process.env;
  if (
    (options.token !== undefined && options.token.trim().length > 0) ||
    (env['FACTORY_REVIEW_TOKEN'] !== undefined && env['FACTORY_REVIEW_TOKEN'].trim().length > 0) ||
    (env['BMF_TOKEN'] !== undefined && env['BMF_TOKEN'].trim().length > 0)
  ) {
    return true;
  }
  const stored = await loadFactoryAuthState({
    env,
    ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
  });
  return stored !== null;
}

/**
 * Captures local git review coordinates (`repo`, `baseSha` via `git merge-base`, `headSha`,
 * `treeSha`, `dirtyWorktree`, deterministic rebase-invariant `prDeltaDigest`, `touchedPaths`,
 * and `touchedBarrierPaths`).
 *
 * When `shadow === true`, builds a shadow tree via `git add -A` + `git write-tree` against a
 * private temp `GIT_INDEX_FILE` in `os.tmpdir()` (respecting `.gitignore`, never dropping new
 * untracked files, never mutating the real working tree or `.git/index`, and always unlinking
 * the temp index in `finally`).
 */
export async function captureLocalReviewTreeContext(
  options: CaptureLocalReviewTreeContextOptions,
): Promise<LocalReviewTreeContext> {
  const runner = options.runner ?? runProcess;
  const sourceEnv = options.env ?? process.env;
  const gitEnv = buildScrubbedEnv(sourceEnv);
  const shadow = options.shadow === true;
  const tempDirBase = options.tempDirBase ?? os.tmpdir();

  const runGit = async (
    args: readonly string[],
    label: string,
    cwd: string = options.cwd,
  ): Promise<string> => {
    const res = await runner({
      bin: 'git',
      argv: [...SAFE_GIT_ARGS, ...args],
      cwd,
      env: gitEnv,
      timeoutMs: GIT_INSPECT_TIMEOUT_MS,
    });
    if (res.exitCode !== 0) {
      throw new PermanentFactoryError(formatProcessFailure(label, res));
    }
    return res.stdout;
  };

  const checkoutDir = (
    await runGit(['rev-parse', '--show-toplevel'], 'git rev-parse --show-toplevel')
  ).trim();
  if (checkoutDir.length === 0) {
    throw new PermanentFactoryError('Could not determine git worktree root');
  }

  const baseRef =
    options.baseRef !== undefined
      ? validateSafeGitArg(options.baseRef, '--base')
      : await resolveDefaultReviewBaseRef({
          cwd: checkoutDir,
          runner,
          env: sourceEnv,
        });

  let repo: string;
  if (options.repo !== undefined) {
    repo = validateRepoSlug(options.repo, '--repo');
  } else {
    const remoteRes = await runner({
      bin: 'git',
      argv: [...SAFE_GIT_ARGS, 'config', '--get', 'remote.origin.url'],
      cwd: checkoutDir,
      env: gitEnv,
      timeoutMs: GIT_INSPECT_TIMEOUT_MS,
    });
    const parsedRepo =
      remoteRes.exitCode === 0 ? parseGithubRepoSlugFromRemoteUrl(remoteRes.stdout) : null;
    if (parsedRepo === null) {
      throw new PermanentFactoryError(
        "Could not infer GitHub repository slug from 'git config --get remote.origin.url'; pass '--repo owner/repo'",
      );
    }
    repo = parsedRepo;
  }

  const headSha = parseGitShaStdout(
    await runGit(['rev-parse', '--verify', 'HEAD^{commit}'], 'git rev-parse HEAD', checkoutDir),
    'HEAD',
  );
  const baseSha = parseGitShaStdout(
    await runGit(
      ['merge-base', baseRef, 'HEAD'],
      `git merge-base ${baseRef} HEAD`,
      checkoutDir,
    ),
    `merge-base(${baseRef}, HEAD)`,
  );

  const statusStdout = await runGit(['status', '--porcelain'], 'git status --porcelain', checkoutDir);
  const dirtyWorktree = statusStdout.trim().length > 0;

  const treeSha = shadow
    ? await computeShadowTreeSha({ checkoutDir, runner, gitEnv, tempDirBase })
    : parseGitShaStdout(
        await runGit(['rev-parse', '--verify', 'HEAD^{tree}'], 'git rev-parse HEAD^{tree}', checkoutDir),
        'HEAD^{tree}',
      );

  const diffRawStdout = await runGit(
    ['diff', '--raw', '--no-abbrev', '--no-renames', '-z', baseSha, treeSha],
    `git diff --raw --no-renames ${baseSha.slice(0, 12)} ${treeSha.slice(0, 12)}`,
    checkoutDir,
  );
  const deltaEntries = parseGitDiffRawZeroOutput(diffRawStdout);
  const prDeltaDigest = computePrDeltaDigest(deltaEntries);
  const touchedPaths = deltaEntries
    .map((entry): string => entry.path)
    .toSorted((left, right): number => (left < right ? -1 : left > right ? 1 : 0));
  const touchedBarrierPaths = touchesHighRiskBarrierPath(touchedPaths);

  return {
    checkoutDir,
    repo,
    baseRef,
    baseSha,
    headSha,
    treeSha,
    shadow,
    dirtyWorktree,
    prDeltaDigest,
    touchedPaths,
    touchedBarrierPaths,
  };
}

function resolveReviewServerUrl(
  explicitUrl: string | undefined,
  env: Readonly<Record<string, string | undefined>>,
): string {
  const candidate =
    explicitUrl?.trim() ||
    env['FACTORY_URL']?.trim() ||
    env['FACTORY_SERVER_URL']?.trim() ||
    env['FACTORY_API_URL']?.trim();
  if (candidate !== undefined && candidate.length > 0) {
    return normalizeFactoryServerUrl(candidate);
  }
  return resolveFactoryServerUrl(explicitUrl, env);
}

async function resolveReviewAuthContext(params: {
  readonly repo: string;
  readonly authOptions: FactoryAuthOptions;
  readonly tenant?: string;
  readonly token?: string;
}): Promise<ResolvedReviewAuthContext> {
  const env = params.authOptions.env ?? process.env;
  const fetchFn: FetchLike = params.authOptions.fetchFn ?? fetch;

  const explicitTokenRaw =
    params.token?.trim() ||
    env['FACTORY_REVIEW_TOKEN']?.trim() ||
    env['BMF_TOKEN']?.trim();
  if (explicitTokenRaw !== undefined && explicitTokenRaw.length > 0) {
    const accessToken = validateNonEmptyToken(explicitTokenRaw, 'review token');
    const serverUrl = resolveReviewServerUrl(params.authOptions.serverUrl, env);
    const explicitTenant = params.tenant?.trim() || env['FACTORY_TENANT_ID']?.trim();
    return {
      serverUrl,
      accessToken,
      ...(explicitTenant !== undefined && explicitTenant.length > 0
        ? { tenantId: explicitTenant }
        : {}),
    };
  }

  const validAuth = await ensureValidFactoryAuth(params.authOptions);
  const scope = await fetchTenantRegisteredScope({
    serverUrl: validAuth.auth.serverUrl,
    accessToken: validAuth.auth.accessToken,
    fetchFn,
    ...(params.tenant === undefined ? {} : { tenantId: params.tenant }),
    ...(params.authOptions.signal === undefined ? {} : { signal: params.authOptions.signal }),
  });

  const owningTenantId = scope.repoTenantBySlug.get(params.repo);
  if (owningTenantId === undefined) {
    if (scope.disabledRepos.has(params.repo)) {
      throw new PermanentFactoryError(
        `Repository '${params.repo}' is registered but disabled in Factory tenant settings`,
      );
    }
    throw new PermanentFactoryError(
      `Repository '${params.repo}' is not registered in your authorized Factory tenant(s). Register it in Factory settings or pass '--tenant <id>'.`,
    );
  }

  return {
    serverUrl: validAuth.auth.serverUrl,
    accessToken: validAuth.auth.accessToken,
    tenantId: owningTenantId,
  };
}

function buildRequestSignal(
  timeoutMs: number,
  callerSignal?: AbortSignal,
): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  return callerSignal === undefined ? timeoutSignal : AbortSignal.any([callerSignal, timeoutSignal]);
}

function formatServerHttpError(
  endpointLabel: string,
  status: number,
  statusText: string,
  rawBody: string,
): PermanentFactoryError {
  let detail = rawBody.trim().slice(0, 400);
  try {
    const parsed = serverErrorBodySchema.safeParse(JSON.parse(rawBody));
    if (parsed.success) {
      const issues =
        parsed.data.issues !== undefined && parsed.data.issues.length > 0
          ? ` (${parsed.data.issues.join('; ')})`
          : '';
      detail = `${parsed.data.error}${issues}`;
    }
  } catch {
    // Non-JSON error body; keep bounded raw text.
  }
  return new PermanentFactoryError(
    `${endpointLabel} returned HTTP ${status}: ${detail || statusText}`,
  );
}

function mergeSortedUniqueStrings(
  left: readonly string[],
  right: readonly string[],
): readonly string[] {
  const seen = new Set<string>();
  const merged: string[] = [];
  for (const item of [...left, ...right]) {
    const normalized = normalizeRepoPath(item);
    if (normalized.length > 0 && !seen.has(normalized)) {
      seen.add(normalized);
      merged.push(normalized);
    }
  }
  return merged.toSorted((a, b): number => (a < b ? -1 : a > b ? 1 : 0));
}

/**
 * Checks whether the local worktree (committed `HEAD^{tree}` or `--shadow` `git write-tree`)
 * has a valid passing server-signed pre-push review attestation via
 * `GET /api/v1/review/prepush/status`.
 */
export async function runBmfReviewStatus(
  options: BmfReviewStatusOptions = {},
): Promise<BmfReviewStatusReport> {
  const cwd = options.cwd ?? process.cwd();
  const env = options.env ?? process.env;
  const fetchFn: FetchLike = options.fetchFn ?? fetch;

  const localCtx = await captureLocalReviewTreeContext({
    cwd,
    ...(options.baseRef === undefined ? {} : { baseRef: options.baseRef }),
    ...(options.repo === undefined ? {} : { repo: options.repo }),
    ...(options.shadow === undefined ? {} : { shadow: options.shadow }),
    ...(options.runner === undefined ? {} : { runner: options.runner }),
    env,
    ...(options.tempDirBase === undefined ? {} : { tempDirBase: options.tempDirBase }),
  });

  // Fast offline path: check local receipt cache without auth lookup or any HTTP/fetch calls.
  if (options.local === true) {
    const cached = await readLocalReceiptCache({
      repo: localCtx.repo,
      baseSha: localCtx.baseSha,
      treeSha: localCtx.treeSha,
      prDeltaDigest: localCtx.prDeltaDigest,
      nowMs: options.nowMs?.() ?? Date.now(),
      env,
      ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
    });
    const requestedModel = options.model?.trim();
    const adapterMatches =
      options.adapter === undefined ||
      cached?.entry.receipt.reviewer.adapter === options.adapter;
    const modelMatches =
      requestedModel === undefined ||
      requestedModel.length === 0 ||
      cached?.entry.receipt.reviewer.model === requestedModel;
    const localPass =
      cached !== null &&
      adapterMatches &&
      modelMatches &&
      cached.entry.receipt.verdict === 'pass' &&
      cached.entry.receipt.blockingCount === 0;

    return {
      ok: true,
      local: true,
      serverUrl: 'local',
      repo: localCtx.repo,
      baseRef: localCtx.baseRef,
      baseSha: localCtx.baseSha,
      headSha: localCtx.headSha,
      treeSha: localCtx.treeSha,
      shadow: localCtx.shadow,
      dirtyWorktree: localCtx.dirtyWorktree,
      prDeltaDigest: localCtx.prDeltaDigest,
      touchedPaths: localCtx.touchedPaths,
      touchedBarrierPaths: localCtx.touchedBarrierPaths,
      attested: localPass,
      reviewGateMode: 'native_or_byo',
      ...(localPass
        ? {
            matchKind: 'tree' as const,
            verdict: 'pass' as const,
            blockingCount: 0,
            issuedAt: cached.entry.cachedAt,
            expiresAt: cached.entry.expiresAt,
            reviewer: cached.entry.receipt.reviewer,
          }
        : {}),
    };
  }

  const auth = await resolveReviewAuthContext({
    repo: localCtx.repo,
    authOptions: options,
    ...(options.tenant === undefined ? {} : { tenant: options.tenant }),
    ...(options.token === undefined ? {} : { token: options.token }),
  });

  const statusUrl = new URL(`${auth.serverUrl}/api/v1/review/prepush/status`);
  statusUrl.searchParams.set('repo', localCtx.repo);
  statusUrl.searchParams.set('baseSha', localCtx.baseSha);
  statusUrl.searchParams.set('treeSha', localCtx.treeSha);
  statusUrl.searchParams.set('prDeltaDigest', localCtx.prDeltaDigest);
  if (options.policyDigest !== undefined) {
    statusUrl.searchParams.set(
      'policyDigest',
      validateSha256Hex(options.policyDigest, 'policyDigest'),
    );
  }

  const headers: Record<string, string> = {
    Authorization: `Bearer ${auth.accessToken}`,
    accept: 'application/json',
    ...(auth.tenantId === undefined ? {} : { 'X-Factory-Tenant-Id': auth.tenantId }),
  };

  const response = await fetchFn(statusUrl.toString(), {
    method: 'GET',
    headers: withCliTraceparent(headers),
    redirect: 'error',
    signal: buildRequestSignal(options.timeoutMs ?? REVIEW_HTTP_TIMEOUT_MS, options.signal),
  });
  const rawBody = await response.text();
  if (!response.ok) {
    throw formatServerHttpError(
      'GET /api/v1/review/prepush/status',
      response.status,
      response.statusText,
      rawBody,
    );
  }

  let jsonBody: unknown;
  try {
    jsonBody = JSON.parse(rawBody);
  } catch (err) {
    throw new PermanentFactoryError(
      'GET /api/v1/review/prepush/status returned invalid JSON',
      { cause: err },
    );
  }
  const parsed = reviewStatusResponseSchema.safeParse(jsonBody);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .slice(0, 4)
      .map((issue): string => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new PermanentFactoryError(
      `Invalid schema from GET /api/v1/review/prepush/status: ${detail}`,
    );
  }

  const data = parsed.data;
  const touchedBarrierPaths = mergeSortedUniqueStrings(
    localCtx.touchedBarrierPaths,
    data.touchedBarrierPaths ?? [],
  );

  return {
    ok: true,
    serverUrl: auth.serverUrl,
    ...(auth.tenantId === undefined ? {} : { tenantId: auth.tenantId }),
    repo: localCtx.repo,
    baseRef: localCtx.baseRef,
    baseSha: localCtx.baseSha,
    headSha: localCtx.headSha,
    treeSha: localCtx.treeSha,
    shadow: localCtx.shadow,
    dirtyWorktree: localCtx.dirtyWorktree,
    prDeltaDigest: localCtx.prDeltaDigest,
    touchedPaths: localCtx.touchedPaths,
    touchedBarrierPaths,
    attested: data.attested,
    ...(data.matchKind === undefined ? {} : { matchKind: data.matchKind }),
    reviewGateMode: data.reviewGateMode,
    ...(data.verdict === undefined ? {} : { verdict: data.verdict }),
    ...(data.blockingCount === undefined ? {} : { blockingCount: data.blockingCount }),
    ...(data.attestationSource === undefined
      ? {}
      : { attestationSource: data.attestationSource }),
    ...(data.cacheKey === undefined ? {} : { cacheKey: data.cacheKey }),
    ...(data.issuedAt === undefined ? {} : { issuedAt: data.issuedAt }),
    ...(data.expiresAt === undefined ? {} : { expiresAt: data.expiresAt }),
    ...(data.reviewer === undefined ? {} : { reviewer: data.reviewer }),
  };
}

async function readProcessStdinBounded(maxBytes: number): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      throw new PermanentFactoryError(
        `Review receipt stdin payload exceeds ${maxBytes} bytes limit`,
      );
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

async function loadAndValidateReceipt(options: {
  readonly receipt?: ReviewReceiptV1;
  readonly receiptPath?: string;
  readonly cwd: string;
  readonly readStdin?: () => Promise<string>;
}): Promise<ReviewReceiptV1> {
  let rawJson: unknown;
  if (options.receipt !== undefined) {
    rawJson = options.receipt;
  } else {
    if (options.receiptPath === undefined) {
      throw new PermanentFactoryError("Missing '--receipt <file|->'");
    }
    if (hasControlBytes(options.receiptPath)) {
      throw new PermanentFactoryError("Flag '--receipt' must not contain control bytes");
    }
    const trimmedPath = options.receiptPath.trim();
    if (trimmedPath.length === 0) {
      throw new PermanentFactoryError("Flag '--receipt' must be a file path or '-'");
    }
    let rawText: string;
    if (trimmedPath === '-') {
      rawText = await (
        options.readStdin ??
        ((): Promise<string> => readProcessStdinBounded(MAX_REVIEW_RECEIPT_BYTES))
      )();
      if (Buffer.byteLength(rawText, 'utf8') > MAX_REVIEW_RECEIPT_BYTES) {
        throw new PermanentFactoryError(
          `Review receipt stdin payload exceeds ${MAX_REVIEW_RECEIPT_BYTES} bytes limit`,
        );
      }
    } else {
      const resolvedPath = path.resolve(options.cwd, trimmedPath);
      let stat: Awaited<ReturnType<typeof fs.stat>>;
      try {
        stat = await fs.stat(resolvedPath);
      } catch (err) {
        throw new PermanentFactoryError(
          `Could not read review receipt file '${resolvedPath}'`,
          { cause: err },
        );
      }
      if (!stat.isFile()) {
        throw new PermanentFactoryError(
          `Review receipt path '${resolvedPath}' must be a regular file`,
        );
      }
      if (stat.size > MAX_REVIEW_RECEIPT_BYTES) {
        throw new PermanentFactoryError(
          `Review receipt file '${resolvedPath}' (${stat.size} bytes) exceeds ${MAX_REVIEW_RECEIPT_BYTES} bytes limit`,
        );
      }
      rawText = await fs.readFile(resolvedPath, 'utf8');
    }

    try {
      rawJson = JSON.parse(rawText);
    } catch (err) {
      throw new PermanentFactoryError('Review receipt is not valid JSON', { cause: err });
    }
  }

  const parsed = reviewReceiptV1Schema.safeParse(rawJson);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .slice(0, 6)
      .map((issue): string => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new PermanentFactoryError(`Invalid ReviewReceipt/v1: ${detail}`);
  }
  return parsed.data;
}

/**
 * Validates a `ReviewReceipt/v1` (enforcing non-self-approval, `blockingCount` parity,
 * Tier 1/2 evidence rules, local `repo`/`baseSha`/`treeSha` parity, and clean-worktree guard
 * unless `--shadow` or `--allow-dirty`) and submits it to `POST /api/v1/review/prepush/submit`.
 */
export async function runBmfReviewSubmit(
  options: BmfReviewSubmitOptions,
): Promise<BmfReviewSubmitReport> {
  return withCliChildSpan('bmf.review.submit', undefined, async (): Promise<BmfReviewSubmitReport> => {
    const cwd = options.cwd ?? process.cwd();
  const env = options.env ?? process.env;
  const fetchFn: FetchLike = options.fetchFn ?? fetch;

  const receipt = await loadAndValidateReceipt({
    cwd,
    ...(options.receipt === undefined ? {} : { receipt: options.receipt }),
    ...(options.receiptPath === undefined ? {} : { receiptPath: options.receiptPath }),
    ...(options.readStdin === undefined ? {} : { readStdin: options.readStdin }),
  });

  const localCtx =
    options.localContext ??
    (await captureLocalReviewTreeContext({
      cwd,
      ...(options.baseRef === undefined ? {} : { baseRef: options.baseRef }),
      ...(options.repo === undefined ? {} : { repo: options.repo }),
      ...(options.shadow === undefined ? {} : { shadow: options.shadow }),
      ...(options.runner === undefined ? {} : { runner: options.runner }),
      env,
      ...(options.tempDirBase === undefined ? {} : { tempDirBase: options.tempDirBase }),
    }));

  if (localCtx.dirtyWorktree && !localCtx.shadow && options.allowDirty !== true) {
    throw new PermanentFactoryError(
      "Working tree has uncommitted changes; commit them, pass '--shadow' to snapshot a shadow tree, or pass '--allow-dirty' to submit against HEAD^{tree}",
    );
  }
  if (receipt.repo !== localCtx.repo) {
    throw new PermanentFactoryError(
      `Receipt repo '${receipt.repo}' does not match local repository '${localCtx.repo}'`,
    );
  }
  if (receipt.baseSha !== localCtx.baseSha) {
    throw new PermanentFactoryError(
      `Receipt baseSha '${receipt.baseSha}' does not match local baseSha '${localCtx.baseSha}'`,
    );
  }
  if (receipt.treeSha !== localCtx.treeSha) {
    throw new PermanentFactoryError(
      `Receipt treeSha '${receipt.treeSha}' does not match local treeSha '${localCtx.treeSha}'`,
    );
  }

  const normalizedPolicyDigest =
    options.policyDigest === undefined
      ? undefined
      : validateSha256Hex(options.policyDigest, 'policyDigest');

  const auth = await resolveReviewAuthContext({
    repo: localCtx.repo,
    authOptions: options,
    ...(options.tenant === undefined ? {} : { tenant: options.tenant }),
    ...(options.token === undefined ? {} : { token: options.token }),
  });

  const isShadow = options.isShadowRun === true;
  const headers: Record<string, string> = {
    Authorization: `Bearer ${auth.accessToken}`,
    'Content-Type': 'application/json',
    accept: 'application/json',
    ...(auth.tenantId === undefined ? {} : { 'X-Factory-Tenant-Id': auth.tenantId }),
  };

  const response = await fetchFn(`${auth.serverUrl}/api/v1/review/prepush/submit`, {
    method: 'POST',
    headers: withCliTraceparent(headers),
    redirect: 'error',
    signal: buildRequestSignal(options.timeoutMs ?? REVIEW_HTTP_TIMEOUT_MS, options.signal),
    body: JSON.stringify({
      receipt,
      prDeltaDigest: localCtx.prDeltaDigest,
      touchedPaths: localCtx.touchedPaths,
      isShadow,
      ...(options.prNumber === undefined ? {} : { prNumber: options.prNumber }),
      ...(options.previousTreeSha === undefined ? {} : { previousTreeSha: options.previousTreeSha }),
      ...(options.unifiedDiff === undefined ? {} : { unifiedDiff: options.unifiedDiff }),
      ...(normalizedPolicyDigest === undefined ? {} : { policyDigest: normalizedPolicyDigest }),
      ...(options.ttlMs === undefined ? {} : { ttlMs: options.ttlMs }),
    }),
  });
  const rawBody = await response.text();
  if (!response.ok) {
    throw formatServerHttpError(
      'POST /api/v1/review/prepush/submit',
      response.status,
      response.statusText,
      rawBody,
    );
  }

  let jsonBody: unknown;
  try {
    jsonBody = JSON.parse(rawBody);
  } catch (err) {
    throw new PermanentFactoryError(
      'POST /api/v1/review/prepush/submit returned invalid JSON',
      { cause: err },
    );
  }
  const parsed = reviewSubmitResponseSchema.safeParse(jsonBody);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .slice(0, 4)
      .map((issue): string => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new PermanentFactoryError(
      `Invalid schema from POST /api/v1/review/prepush/submit: ${detail}`,
    );
  }

  const data = parsed.data;
  recordReviewVerdictMetric(data.verdict, 'submit');
  return {
    ok: true,
    serverUrl: auth.serverUrl,
    ...(auth.tenantId === undefined ? {} : { tenantId: auth.tenantId }),
    repo: localCtx.repo,
    baseSha: localCtx.baseSha,
    headSha: localCtx.headSha,
    treeSha: localCtx.treeSha,
    prDeltaDigest: localCtx.prDeltaDigest,
    touchedPaths: localCtx.touchedPaths,
    touchedBarrierPaths: localCtx.touchedBarrierPaths,
    cacheKey: data.cacheKey,
    verdict: data.verdict,
    blockingCount: data.blockingCount,
    attestationSource: data.attestationSource,
    isShadow: data.isShadow,
    reviewGateMode: data.reviewGateMode,
    issuedAt: data.issuedAt,
    expiresAt: data.expiresAt,
    reviewer: receipt.reviewer,
    attestation: data.attestation,
  };
  });
}

function mapMappedFactoryFindingToReviewFinding(finding: MappedFactoryFinding): ReviewFinding {
  const severity: ReviewFinding['severity'] =
    finding.severity === 'high' ? 'high' : finding.severity === 'medium' ? 'medium' : 'low';
  return {
    severity,
    category: finding.source,
    file: normalizeRepoPath(finding.filePath ?? '.'),
    line: finding.line ?? 1,
    problem: finding.obligation,
    consequence: finding.affectedBehavior,
    remedy: finding.smallestNextCheck,
    confidence: finding.severity === 'high' ? 'high' : 'medium',
  };
}

async function readRegularBoundedFileIfExists(filePath: string): Promise<string | null> {
  let stat: Awaited<ReturnType<typeof fs.lstat>>;
  try {
    stat = await fs.lstat(filePath);
  } catch {
    return null;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new PermanentFactoryError(`Refusing non-regular or symlink file '${filePath}'`);
  }
  assertAgentPayloadWithinCap(stat.size, path.basename(filePath), MAX_AGENT_PAYLOAD_BYTES);
  return await fs.readFile(filePath, 'utf8');
}

function buildDistinctReviewerSessionId(
  adapterKind: ReviewAdapterKind,
  authorSessionId: string,
  candidate?: string,
): string {
  if (candidate !== undefined && candidate.trim().length > 0 && candidate.trim() !== authorSessionId) {
    return candidate.trim();
  }
  return `rev_${adapterKind}_${crypto.randomUUID()}`;
}

function buildNormalizedReceiptFromFindings(params: {
  readonly request: ReviewRequest;
  readonly headSha: string;
  readonly authorSessionId: string;
  readonly adapter: ReviewAdapterKind;
  readonly model: string;
  readonly lens: string;
  readonly reviewerSessionId?: string;
  readonly findings: readonly ReviewFinding[];
  readonly summary: string;
  readonly checksRun?: readonly ReviewCheckRunEvidence[];
}): ReviewReceiptV1 {
  const blocking = countPrepushBlockingFindings(params.findings, {
    priorBlockingFindings: params.request.carriedFindings,
    round: params.request.round,
  });
  const downgradedHeld: readonly ReviewFinding[] = blocking.heldFindings.map(
    (finding): ReviewFinding => ({ ...finding, severity: 'low' }),
  );
  const normalizedFindings: readonly ReviewFinding[] = [
    ...blocking.blockingFindings,
    ...downgradedHeld,
    ...blocking.nonBlockingFindings,
  ];
  const verdict: PrepushVerdictOutcome =
    blocking.blockingCount === 0 ? 'pass' : 'action_required';

  const parsedReceipt = reviewReceiptV1Schema.safeParse({
    schema: REVIEW_RECEIPT_SCHEMA_VERSION,
    repo: params.request.repo,
    baseSha: params.request.baseSha,
    headSha: params.headSha,
    treeSha: params.request.treeSha,
    verdict,
    blockingCount: blocking.blockingCount,
    findings: normalizedFindings,
    summary: params.summary,
    checksRun: params.checksRun ?? [],
    reviewer: {
      adapter: params.adapter,
      model: params.model,
      lens: params.lens,
      sessionId: buildDistinctReviewerSessionId(
        params.adapter,
        params.authorSessionId,
        params.reviewerSessionId,
      ),
    },
    authorSessionId: params.authorSessionId,
  });
  if (!parsedReceipt.success) {
    throw new PermanentFactoryError(
      `Adapter 'local:${params.adapter}' produced invalid ReviewReceipt/v1: ${formatZodValidationIssues(parsedReceipt.error)}`,
    );
  }
  return parsedReceipt.data;
}

function extractFirstJsonObject(text: string): unknown {
  const trimmed = text.trim();
  if (trimmed.startsWith('{')) {
    return JSON.parse(trimmed);
  }
  const fenceMatch = /```(?:json)?\s*([\s\S]*?)```/i.exec(trimmed);
  if (fenceMatch?.[1] !== undefined) {
    return JSON.parse(fenceMatch[1].trim());
  }
  const firstBrace = trimmed.indexOf('{');
  const lastBrace = trimmed.lastIndexOf('}');
  if (firstBrace >= 0 && lastBrace > firstBrace) {
    return JSON.parse(trimmed.slice(firstBrace, lastBrace + 1));
  }
  throw new PermanentFactoryError('Reviewer CLI output did not contain a JSON object');
}

function isBinaryNotFoundError(err: unknown, depth = 0): boolean {
  if (depth > 4 || err === null || err === undefined) {
    return false;
  }
  const parsed = errorWithCauseSchema.safeParse(err);
  if (parsed.success) {
    if (parsed.data.code === 'ENOENT') {
      return true;
    }
    if (parsed.data.cause !== undefined && isBinaryNotFoundError(parsed.data.cause, depth + 1)) {
      return true;
    }
  }
  if (err instanceof Error && /\bENOENT\b/.test(err.message)) {
    return true;
  }
  return false;
}

function classifyAdapterProcessError(
  adapterId: string,
  bin: string,
  err: unknown,
): PermanentFactoryError | TransientFactoryError {
  // Check ENOENT before the PermanentFactoryError short-circuit because `runProcess` wraps
  // child spawn ENOENT errors in `PermanentFactoryError(..., { cause: errnoErr })`.
  if (isBinaryNotFoundError(err)) {
    return new TransientFactoryError(`binary '${bin}' not found on PATH (ENOENT)`, { cause: err });
  }
  if (err instanceof TransientFactoryError || err instanceof PermanentFactoryError) {
    return err;
  }
  if (isFailoverEligibleAdapterError(err)) {
    return new TransientFactoryError(
      `Reviewer adapter '${adapterId}' transient failure: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }
  return new PermanentFactoryError(
    `Reviewer adapter '${adapterId}' failed: ${err instanceof Error ? err.message : String(err)}`,
    { cause: err },
  );
}

function classifyAdapterNonZeroExit(
  adapterId: string,
  bin: string,
  label: string,
  res: RunProcessResult,
): PermanentFactoryError | TransientFactoryError {
  const combined = `${res.stderr}\n${res.stdout}`;
  if (res.exitCode === 127 || /\bcommand not found\b|\bENOENT\b/i.test(combined)) {
    return new TransientFactoryError(
      `binary '${bin}' not found on PATH (exit ${res.exitCode ?? -1})`,
    );
  }
  if (isFailoverEligibleAdapterError(combined)) {
    return new TransientFactoryError(
      `Reviewer adapter '${adapterId}' unavailable/rate-limited: ${formatProcessFailure(label, res)}`,
    );
  }
  return new PermanentFactoryError(formatProcessFailure(label, res));
}

function defaultBinaryForAdapter(kind: LocalCliReviewAdapterKind): string {
  switch (kind) {
    case 'nbx-agent':
      return DEFAULT_REVIEW_BIN;
    case 'codex':
      return 'codex';
    case 'claude':
      return 'claude';
    case 'agy-lens':
      return 'agy';
    default: {
      const exhaustive: never = kind;
      throw new PermanentFactoryError(`Unhandled local reviewer adapter: ${String(exhaustive)}`);
    }
  }
}

function resolveCodexConfigPath(env: Readonly<Record<string, string | undefined>>): string {
  const codexHome = env['CODEX_HOME']?.trim();
  if (codexHome !== undefined && codexHome.length > 0 && !hasControlBytes(codexHome)) {
    return path.join(codexHome, 'config.toml');
  }
  const envHome = env['HOME']?.trim();
  const homeDir =
    envHome !== undefined && envHome.length > 0 && !hasControlBytes(envHome)
      ? envHome
      : os.homedir();
  return path.join(homeDir, '.codex', 'config.toml');
}

/**
 * Reads the user's configured default `model` from `$CODEX_HOME/config.toml` or
 * `~/.codex/config.toml` read-only for honest receipt provenance. Never throws if absent,
 * unreadable, or malformed.
 */
export async function readCodexDefaultModelFromConfig(
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<string | undefined> {
  const configPath = resolveCodexConfigPath(env);
  try {
    const stat = await fs.stat(configPath);
    if (!stat.isFile() || stat.size > MAX_CODEX_CONFIG_BYTES) {
      return undefined;
    }
    const raw = await fs.readFile(configPath, 'utf8');
    const parsedToml = parseToml(raw);
    const parsed = codexConfigModelSchema.safeParse(parsedToml);
    if (!parsed.success || parsed.data.model === undefined) {
      return undefined;
    }
    const trimmed = parsed.data.model.trim();
    if (trimmed.length === 0 || trimmed.length > 128 || hasControlBytes(trimmed)) {
      return undefined;
    }
    return trimmed;
  } catch {
    return undefined;
  }
}

async function resolveReceiptFallbackModel(
  kind: LocalCliReviewAdapterKind,
  explicitModel: string | undefined,
  env: Readonly<Record<string, string | undefined>>,
): Promise<string> {
  if (explicitModel !== undefined) {
    return explicitModel;
  }
  switch (kind) {
    case 'nbx-agent':
      return DEFAULT_AGENT_MODEL;
    case 'codex':
      return (await readCodexDefaultModelFromConfig(env)) ?? 'default';
    case 'claude':
    case 'agy-lens':
      return 'default';
    default: {
      const exhaustive: never = kind;
      throw new PermanentFactoryError(`Unhandled local reviewer adapter: ${String(exhaustive)}`);
    }
  }
}

/**
 * Builds the deterministic read-only review prompt for generic local CLI adapters (`codex`,
 * `claude`, `agy-lens`), spelling out the exact required keys and enum values of
 * `prepushReviewFindingSchema` / `LOCAL_CLI_REVIEW_OUTPUT_JSON_SCHEMA`.
 */
export function buildGenericCliPrompt(request: ReviewRequest): string {
  const verdictChoices = PREPUSH_VERDICT_OUTCOMES.map((value): string => JSON.stringify(value)).join(
    ' | ',
  );
  const findingFieldLines = LOCAL_CLI_REVIEW_FINDING_REQUIRED_KEYS.map(
    (fieldKey): string => `  - ${fieldKey}: ${LOCAL_CLI_REVIEW_FINDING_PROMPT_GUIDANCE[fieldKey]}`,
  );
  const outputContractLines: readonly string[] = [
    'Return ONLY a single JSON object with keys: "verdict", "findings", "summary" (no markdown fences, no extra keys).',
    `- verdict: one of ${verdictChoices} ("action_required" if any finding has severity "blocker" or "high", otherwise "pass").`,
    '- summary: concise string summarizing the review.',
    `- findings: array of finding objects (empty [] when clean). Every finding object MUST include ONLY these ${LOCAL_CLI_REVIEW_FINDING_REQUIRED_KEYS.length} required fields:`,
    ...findingFieldLines,
  ];

  const isDelta =
    request.round >= 2 &&
    request.fullReview !== true &&
    request.previousTreeSha !== undefined;
  if (!isDelta) {
    const fullNote =
      request.fullReview === true
        ? 'Full PR review (requested via --full).'
        : 'Round 1 full diff review.';
    return [
      `Conduct a read-only code review for ${request.repo} (${request.baseSha}..${request.treeSha}).`,
      fullNote,
      ...outputContractLines,
    ].join('\n');
  }

  const prevTree = request.previousTreeSha ?? 'unknown';
  const touched = request.touchedPaths ?? [];
  const maxDisplayedPaths = 100;
  const touchedLines =
    touched.length === 0
      ? ['- (none reported)']
      : [
          ...touched.slice(0, maxDisplayedPaths).map((entry): string => `- ${entry}`),
          ...(touched.length > maxDisplayedPaths
            ? [`- (+${String(touched.length - maxDisplayedPaths)} more paths)`]
            : []),
        ];
  const incrementalDiff = request.incrementalDiff ?? '';
  const diffSection =
    incrementalDiff.trim().length > 0
      ? ['```diff', incrementalDiff.trimEnd(), '```']
      : ['(no diff between previousTreeSha and treeSha)'];

  return [
    `Conduct a read-only code review for ${request.repo} (${request.baseSha}..${request.treeSha}).`,
    `Round ${request.round} delta-only review (previousTreeSha=${prevTree}; carriedFindings=${request.carriedFindings.length}). Verify ONLY whether each prior blocking finding is resolved and inspect ONLY the incremental diff (${prevTree}..${request.treeSha}) for regressions. Do NOT re-litigate unchanged lines from earlier rounds, cold-review unchanged files, or invent new non-blocker style/refactor findings.`,
    '',
    `### Prior findings to verify resolved (${request.carriedFindings.length})`,
    formatDeltaReviewPriorFindingsSection(request.carriedFindings),
    '',
    `### Touched paths for scope (${touched.length})`,
    ...touchedLines,
    '',
    `### Incremental diff (${prevTree}..${request.treeSha})`,
    ...diffSection,
    '',
    ...outputContractLines,
  ].join('\n');
}

async function withTempReviewOutputSchemaFile<T>(
  tempDirBase: string,
  fn: (schemaFilePath: string) => Promise<T>,
): Promise<T> {
  const tempDir = await fs.mkdtemp(path.join(tempDirBase, 'bmf-review-schema-'));
  const schemaFilePath = path.join(tempDir, 'review-output-schema.json');
  try {
    const serialized = `${JSON.stringify(LOCAL_CLI_REVIEW_OUTPUT_JSON_SCHEMA, null, 2)}\n`;
    await fs.writeFile(schemaFilePath, serialized, { encoding: 'utf8', mode: 0o600 });
    await fs.chmod(schemaFilePath, 0o600);
    return await fn(schemaFilePath);
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true }).catch((): void => {
      // Best-effort cleanup of temporary review output schema directory.
    });
  }
}

function isDeclaredReviewReceiptV1(payload: unknown): boolean {
  return (
    typeof payload === 'object' &&
    payload !== null &&
    'schema' in payload &&
    payload.schema === REVIEW_RECEIPT_SCHEMA_VERSION
  );
}

function unwrapAgyPrintEnvelope(
  adapterId: string,
  rawPayload: unknown,
): { readonly payload: unknown; readonly sessionId?: string } {
  const parsedEnvelope = agyPrintJsonEnvelopeSchema.safeParse(rawPayload);
  if (!parsedEnvelope.success) {
    return { payload: rawPayload };
  }
  const envelope = parsedEnvelope.data;
  const hasEnvelopeFields =
    envelope.structured_output !== undefined ||
    envelope.response !== undefined ||
    envelope.error !== undefined ||
    envelope.conversation_id !== undefined;
  if (!hasEnvelopeFields) {
    return { payload: rawPayload };
  }

  if (envelope.status.toUpperCase() !== 'SUCCESS') {
    const detail = envelope.error?.trim() || envelope.response?.trim() || 'no error detail';
    if (isFailoverEligibleAdapterError(detail)) {
      throw new TransientFactoryError(
        `Reviewer adapter '${adapterId}' unavailable/rate-limited (status=${envelope.status}): ${detail}`,
      );
    }
    throw new PermanentFactoryError(
      `Adapter '${adapterId}' failed with status '${envelope.status}': ${detail}`,
    );
  }

  const trimmedConversationId = envelope.conversation_id?.trim();
  const sessionId =
    trimmedConversationId !== undefined && trimmedConversationId.length > 0
      ? trimmedConversationId
      : undefined;

  if (envelope.structured_output !== undefined && envelope.structured_output !== null) {
    return {
      payload: envelope.structured_output,
      ...(sessionId === undefined ? {} : { sessionId }),
    };
  }
  if (envelope.response !== undefined && envelope.response.trim().length > 0) {
    try {
      return {
        payload: extractFirstJsonObject(envelope.response),
        ...(sessionId === undefined ? {} : { sessionId }),
      };
    } catch (err) {
      throw new PermanentFactoryError(
        `Adapter '${adapterId}' returned non-JSON review output inside agy response envelope`,
        { cause: err },
      );
    }
  }
  throw new PermanentFactoryError(
    `Adapter '${adapterId}' returned SUCCESS envelope without structured_output or response`,
  );
}

async function parseLocalAdapterReviewOutput(params: {
  readonly adapterId: string;
  readonly kind: LocalCliReviewAdapterKind;
  readonly stdout: string;
  readonly request: ReviewRequest;
  readonly headSha: string;
  readonly authorSessionId: string;
  readonly explicitModel: string | undefined;
  readonly sourceEnv: Readonly<Record<string, string | undefined>>;
}): Promise<ReviewReceiptV1> {
  let rawPayload: unknown;
  try {
    rawPayload = extractFirstJsonObject(params.stdout);
  } catch (err) {
    throw new PermanentFactoryError(
      `Adapter '${params.adapterId}' returned non-JSON review output`,
      { cause: err },
    );
  }

  const unwrapped =
    params.kind === 'agy-lens'
      ? unwrapAgyPrintEnvelope(params.adapterId, rawPayload)
      : { payload: rawPayload };
  const payload = unwrapped.payload;

  const directReceipt = reviewReceiptV1Schema.safeParse(payload);
  if (directReceipt.success) {
    return directReceipt.data;
  }
  if (isDeclaredReviewReceiptV1(payload)) {
    throw new PermanentFactoryError(
      `Adapter '${params.adapterId}' returned invalid ReviewReceipt/v1: ${formatZodValidationIssues(directReceipt.error)}`,
    );
  }

  const generic = localCliReviewJsonSchema.safeParse(payload);
  if (!generic.success) {
    throw new PermanentFactoryError(
      `Adapter '${params.adapterId}' returned invalid review JSON: ${formatZodValidationIssues(generic.error)}`,
    );
  }

  const summary =
    generic.data.summary?.trim() ||
    (generic.data.findings.length === 0
      ? `Local ${params.kind} review passed with 0 blocking findings.`
      : `Local ${params.kind} review reported ${generic.data.findings.length} finding(s).`);
  const receiptModel =
    generic.data.model ??
    (await resolveReceiptFallbackModel(params.kind, params.explicitModel, params.sourceEnv));
  const reviewerSessionId = generic.data.sessionId ?? unwrapped.sessionId;
  return buildNormalizedReceiptFromFindings({
    request: params.request,
    headSha: params.headSha,
    authorSessionId: params.authorSessionId,
    adapter: params.kind,
    model: receiptModel,
    lens: generic.data.lens ?? `local-${params.kind}`,
    ...(reviewerSessionId === undefined ? {} : { reviewerSessionId }),
    findings: generic.data.findings,
    summary,
    ...(generic.data.checksRun === undefined ? {} : { checksRun: generic.data.checksRun }),
  });
}

function buildCliInvocationForAdapter(
  kind: Exclude<LocalCliReviewAdapterKind, 'nbx-agent'>,
  request: ReviewRequest,
  explicitModel: string | undefined,
  schemaFilePath?: string,
): { readonly argv: readonly string[]; readonly stdinText?: string } {
  const modelArgs: readonly string[] =
    explicitModel === undefined ? [] : ['--model', explicitModel];
  switch (kind) {
    case 'codex': {
      if (schemaFilePath === undefined) {
        throw new PermanentFactoryError(
          "Internal error: 'codex' adapter requires a temporary --output-schema file path",
        );
      }
      const prompt = buildGenericCliPrompt(request);
      return {
        argv: [
          'exec',
          '--sandbox',
          'read-only',
          '--output-schema',
          schemaFilePath,
          ...modelArgs,
          '-',
        ],
        stdinText: prompt,
      };
    }
    case 'claude': {
      const prompt = buildGenericCliPrompt(request);
      return {
        argv: ['-p', '--output-format', 'json', ...modelArgs],
        stdinText: prompt,
      };
    }
    case 'agy-lens': {
      if (schemaFilePath === undefined) {
        throw new PermanentFactoryError(
          "Internal error: 'agy-lens' adapter requires a temporary --json-schema file path",
        );
      }
      const boundedRequest: ReviewRequest =
        request.incrementalDiff !== undefined &&
        Buffer.byteLength(request.incrementalDiff, 'utf8') > MAX_AGY_ARG_DIFF_CHARS
          ? {
              ...request,
              incrementalDiff: `${Buffer.from(request.incrementalDiff, 'utf8')
                .subarray(0, MAX_AGY_ARG_DIFF_CHARS - 128)
                .toString('utf8')}\n... [diff truncated at ${String(MAX_AGY_ARG_DIFF_CHARS)} bytes for agy argv limit]\n`,
            }
          : request;
      const prompt = buildGenericCliPrompt(boundedRequest);
      const promptBytes = Buffer.byteLength(prompt, 'utf8');
      if (promptBytes > MAX_AGY_ARG_PROMPT_BYTES) {
        throw new TransientFactoryError(
          `agy-lens prompt (${String(promptBytes)} UTF-8 bytes) exceeds argv limit (${String(MAX_AGY_ARG_PROMPT_BYTES)} bytes); use codex or claude for stdin transport`,
        );
      }
      return {
        argv: [
          '--output-format',
          'json',
          '--json-schema',
          schemaFilePath,
          '--sandbox',
          '--disable-slash-commands',
          ...modelArgs,
          '--print',
          prompt,
        ],
      };
    }
    default: {
      const exhaustive: never = kind;
      throw new PermanentFactoryError(`Unhandled local reviewer adapter: ${String(exhaustive)}`);
    }
  }
}

/** Creates a pluggable local CLI `ReviewerAdapter` (`nbx-agent`, `codex`, `claude`, or `agy-lens`). */
export function createLocalReviewerAdapter(
  options: CreateLocalReviewerAdapterOptions,
): ReviewerAdapter {
  const bin = options.bin ?? defaultBinaryForAdapter(options.kind);
  const explicitModel =
    options.model === undefined ? undefined : validateSafeGitArg(options.model, '--model');
  const runner = options.runner ?? runProcess;
  const sourceEnv = options.env ?? process.env;
  const tempDirBase = options.tempDirBase ?? os.tmpdir();
  const timeoutMs = options.timeoutMs ?? LOCAL_REVIEW_TIMEOUT_MS;
  const adapterId = `local:${options.kind}`;

  if (options.kind === 'nbx-agent') {
    return {
      id: adapterId,
      kind: 'nbx-agent',
      supportsDeltaReview: false,
      review: async (
        request: ReviewRequest,
        signal?: AbortSignal,
      ): Promise<ReviewReceiptV1> => {
        const createdOutDir = await fs.mkdtemp(path.join(tempDirBase, 'bmf-local-review-'));
        try {
          const { realOutDir, realCheckoutDir } = await assertConfinedOutputDirOutsideCheckout(
            createdOutDir,
            options.checkoutDir,
          );
          const argv: string[] = [
            'review',
            '--base',
            request.baseSha,
            '--head',
            options.headSha,
            '--checkout',
            realCheckoutDir,
            '--output-dir',
            realOutDir,
            '--repo',
            request.repo,
            ...(explicitModel === undefined ? [] : ['--model', explicitModel]),
          ];
          let res: RunProcessResult;
          try {
            res = await runner({
              bin,
              argv,
              cwd: realCheckoutDir,
              env: buildScrubbedEnv(sourceEnv, LOCAL_REVIEW_ALLOW_ENV_KEYS),
              timeoutMs,
              ...(signal === undefined ? {} : { signal }),
            });
          } catch (err) {
            throw classifyAdapterProcessError(adapterId, bin, err);
          }

          const rawHandoff = await readRegularBoundedFileIfExists(
            path.join(realOutDir, 'handoff.json'),
          );
          if (rawHandoff !== null) {
            const envelope = parseBoundedAgentJson(
              rawHandoff,
              factoryHandoffEnvelopeSchema,
              'handoff.json',
            );
            const gate = evaluateFactoryHandoffGate({
              envelope,
              expectedHeadSha: options.headSha,
              expectedRepo: request.repo,
            });
            if (!gate.uncertainty.complete || gate.uncertainty.analysisUnavailable) {
              const notes = gate.uncertainty.notes.join('; ');
              throw new TransientFactoryError(
                `Local nbx-agent review analysis was incomplete${notes.length > 0 ? `: ${notes}` : ''}`,
              );
            }
            const findings = gate.findings.map(mapMappedFactoryFindingToReviewFinding);
            const blocking = countPrepushBlockingFindings(findings, {
              priorBlockingFindings: request.carriedFindings,
              round: request.round,
            });
            const summary =
              blocking.blockingCount === 0
                ? `Local nbx-agent review passed (${findings.length} non-blocking finding(s)).`
                : `Local nbx-agent review found ${blocking.blockingCount} blocking finding(s).`;
            const receiptModel = await resolveReceiptFallbackModel(
              'nbx-agent',
              explicitModel,
              sourceEnv,
            );
            return buildNormalizedReceiptFromFindings({
              request,
              headSha: options.headSha,
              authorSessionId: options.authorSessionId,
              adapter: 'nbx-agent',
              model: receiptModel,
              lens: 'local-nbx-agent',
              findings,
              summary,
            });
          }

          if (res.exitCode !== 0) {
            throw classifyAdapterNonZeroExit(adapterId, bin, `${bin} review`, res);
          }

          return await parseLocalAdapterReviewOutput({
            adapterId,
            kind: 'nbx-agent',
            stdout: res.stdout,
            request,
            headSha: options.headSha,
            authorSessionId: options.authorSessionId,
            explicitModel,
            sourceEnv,
          });
        } finally {
          await fs.rm(createdOutDir, { recursive: true, force: true }).catch((): void => {
            // Best-effort cleanup of local review temp dir.
          });
        }
      },
    };
  }

  const nonNbxKind = options.kind;
  return {
    id: adapterId,
    kind: nonNbxKind,
    supportsDeltaReview: nonNbxKind !== 'agy-lens',
    review: async (
      request: ReviewRequest,
      signal?: AbortSignal,
    ): Promise<ReviewReceiptV1> => {
      const executeWithOptionalSchema = async (
        schemaFilePath?: string,
      ): Promise<RunProcessResult> => {
        const invocation = buildCliInvocationForAdapter(
          nonNbxKind,
          request,
          explicitModel,
          schemaFilePath,
        );
        try {
          return await runner({
            bin,
            argv: invocation.argv,
            cwd: options.checkoutDir,
            env: buildScrubbedEnv(sourceEnv, LOCAL_REVIEW_ALLOW_ENV_KEYS),
            timeoutMs,
            ...(invocation.stdinText === undefined ? {} : { stdinText: invocation.stdinText }),
            ...(signal === undefined ? {} : { signal }),
          });
        } catch (err) {
          throw classifyAdapterProcessError(adapterId, bin, err);
        }
      };

      const res =
        nonNbxKind === 'codex' || nonNbxKind === 'agy-lens'
          ? await withTempReviewOutputSchemaFile(tempDirBase, executeWithOptionalSchema)
          : await executeWithOptionalSchema();

      if (res.exitCode !== 0) {
        throw classifyAdapterNonZeroExit(adapterId, bin, `${bin} (${nonNbxKind})`, res);
      }

      return await parseLocalAdapterReviewOutput({
        adapterId,
        kind: nonNbxKind,
        stdout: res.stdout,
        request,
        headSha: options.headSha,
        authorSessionId: options.authorSessionId,
        explicitModel,
        sourceEnv,
      });
    },
  };
}

function buildReceiptFromServerResponse(params: {
  readonly serverResponse: PrepushReviewResponse;
  readonly localCtx: LocalReviewTreeContext;
  readonly authorSessionId: string;
  readonly model?: string;
}): ReviewReceiptV1 {
  const existingReceipt = params.serverResponse.attestation.receipt;
  if (existingReceipt !== undefined) {
    return existingReceipt;
  }

  const findings = params.serverResponse.findings;
  // Server emits findings ordered as [...blockingFindings, ...heldFindings, ...nonBlockingFindings].
  // Preserve the first `blockingCount` blocking-severity findings and downgrade only the trailing
  // `heldCount` held high-severity findings to `low` so the receipt remains self-consistent.
  let blockingRemaining = params.serverResponse.blockingCount;
  let heldRemaining = params.serverResponse.heldCount;
  const receiptFindings: ReviewFinding[] = findings.map((finding): ReviewFinding => {
    if (finding.severity === 'blocker' || finding.severity === 'high') {
      if (blockingRemaining > 0) {
        blockingRemaining -= 1;
        return finding;
      }
      if (heldRemaining > 0 && finding.severity === 'high') {
        heldRemaining -= 1;
        return { ...finding, severity: 'low' };
      }
    }
    return finding;
  });

  const computedBlocking = countPrepushBlockingFindings(receiptFindings).blockingCount;
  const verdict: PrepushVerdictOutcome = computedBlocking === 0 ? 'pass' : 'action_required';

  return reviewReceiptV1Schema.parse({
    schema: REVIEW_RECEIPT_SCHEMA_VERSION,
    repo: params.localCtx.repo,
    baseSha: params.localCtx.baseSha,
    headSha: params.localCtx.headSha,
    treeSha: params.localCtx.treeSha,
    verdict,
    blockingCount: computedBlocking,
    findings: receiptFindings,
    summary: params.serverResponse.summary,
    checksRun: [],
    reviewer: {
      adapter: 'nbx-agent',
      model: params.model ?? DEFAULT_AGENT_MODEL,
      lens: 'server-prepush',
      sessionId: buildDistinctReviewerSessionId(
        'nbx-agent',
        params.authorSessionId,
        `server_${params.serverResponse.cacheKey.slice(0, 16)}`,
      ),
    },
    authorSessionId: params.authorSessionId,
  });
}

/**
 * Executes a pre-push review in either `--mode server` (`POST /api/v1/review/prepush` with
 * WorkOS OAuth 2.1 + `captureLocalReviewTreeContext` + unified diff) or `--mode local`
 * (pluggable `ReviewerAdapter` pool via `runReviewerAdapterPool` with `<1s` quota/billing
 * failover and Round 2+ delta cap), returning a structured `ReviewReceipt/v1` and optionally
 * submitting it to Factory when `submit === true`.
 */
const localReviewTomlDefaultsSchema = z.object({
  mode: z.enum(REVIEW_RUN_MODES).optional(),
  adapter: z.union([z.string(), z.array(z.string())]).optional(),
  model: z.string().trim().min(1).optional(),
  base: z.string().trim().min(1).optional(),
  submit: z.boolean().optional(),
});

/** Local CLI review defaults parsed from `.badmachines/factory.toml` `[review]`. */
export interface LocalReviewTomlDefaults {
  readonly mode?: ReviewRunMode;
  readonly adapterNames?: readonly LocalCliReviewAdapterKind[];
  readonly model?: string;
  readonly baseRef?: string;
  readonly submit?: boolean;
}

/**
 * Reads optional CLI defaults (`mode`, `adapter`, `model`, `base`, `submit`) from
 * `<cwd>/.badmachines/factory.toml` `[review]`. Ignores server-only policy keys
 * (including `mode = "enforce" | "observe" | "off"`), and returns `{}` when absent.
 * Fails closed on malformed TOML or invalid CLI field values.
 */
export async function loadLocalReviewTomlDefaults(
  cwd: string,
): Promise<LocalReviewTomlDefaults> {
  const configPath = path.join(cwd, '.badmachines', 'factory.toml');
  let raw: string;
  try {
    raw = await fs.readFile(configPath, 'utf8');
  } catch (err: unknown) {
    if (
      typeof err === 'object' &&
      err !== null &&
      'code' in err &&
      err.code === 'ENOENT'
    ) {
      return {};
    }
    throw new PermanentFactoryError(
      `Failed to read ${configPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  let parsedToml: unknown;
  try {
    parsedToml = parseToml(raw);
  } catch (err: unknown) {
    throw new PermanentFactoryError(
      `Invalid TOML in ${configPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (typeof parsedToml !== 'object' || parsedToml === null || !('review' in parsedToml)) {
    return {};
  }
  const reviewSection = parsedToml.review;
  if (typeof reviewSection !== 'object' || reviewSection === null) {
    return {};
  }

  const candidate: Record<string, unknown> = {};
  if ('mode' in reviewSection) {
    const rawMode = reviewSection.mode;
    if (
      rawMode !== 'auto' &&
      rawMode !== 'enforce' &&
      rawMode !== 'observe' &&
      rawMode !== 'off'
    ) {
      candidate['mode'] = rawMode;
    }
  }
  if ('adapter' in reviewSection) {
    candidate['adapter'] = reviewSection.adapter;
  }
  if ('model' in reviewSection) {
    candidate['model'] = reviewSection.model;
  }
  if ('base' in reviewSection) {
    candidate['base'] = reviewSection.base;
  }
  if ('submit' in reviewSection) {
    candidate['submit'] = reviewSection.submit;
  }

  const parsed = localReviewTomlDefaultsSchema.safeParse(candidate);
  if (!parsed.success) {
    const details = parsed.error.issues
      .map((i): string => `${i.path.join('.') || 'review'}: ${i.message}`)
      .join('; ');
    throw new PermanentFactoryError(`Invalid [review] CLI defaults in ${configPath}: ${details}`);
  }

  const adapterNames =
    parsed.data.adapter === undefined
      ? undefined
      : parseLocalReviewAdapterList(
          Array.isArray(parsed.data.adapter)
            ? parsed.data.adapter.join(',')
            : parsed.data.adapter,
        );

  return {
    ...(parsed.data.mode === undefined ? {} : { mode: parsed.data.mode }),
    ...(adapterNames === undefined ? {} : { adapterNames }),
    ...(parsed.data.model === undefined ? {} : { model: parsed.data.model }),
    ...(parsed.data.base === undefined ? {} : { baseRef: parsed.data.base }),
    ...(parsed.data.submit === undefined ? {} : { submit: parsed.data.submit }),
  };
}

async function detectCurrentPrNumber(params: {
  readonly cwd: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly runner: ReviewProcessRunner;
}): Promise<number | undefined> {
  if (params.env['PATH'] === undefined || params.env['PATH'].trim().length === 0) {
    return undefined;
  }
  // Avoid invoking `gh` without HOME (or explicit XDG state/data dirs): newer gh builds
  // fall back to creating relative `.local/` inside `cwd`, dirtying the git worktree.
  const hasHome = params.env['HOME'] !== undefined && params.env['HOME'].trim().length > 0;
  const hasXdgState =
    params.env['XDG_STATE_HOME'] !== undefined && params.env['XDG_STATE_HOME'].trim().length > 0;
  const hasXdgData =
    params.env['XDG_DATA_HOME'] !== undefined && params.env['XDG_DATA_HOME'].trim().length > 0;
  if (!hasHome && !(hasXdgState && hasXdgData)) {
    return undefined;
  }
  try {
    const ghEnv: Record<string, string> = buildScrubbedEnv(params.env);
    for (const key of ['GH_TOKEN', 'GITHUB_TOKEN', 'GH_CONFIG_DIR', 'GH_HOST', 'XDG_CONFIG_HOME'] as const) {
      const value = params.env[key];
      if (value !== undefined) {
        ghEnv[key] = value;
      }
    }
    const res = await params.runner({
      bin: 'gh',
      argv: ['pr', 'view', '--json', 'number', '-q', '.number'],
      cwd: params.cwd,
      env: ghEnv,
      timeoutMs: 5_000,
    });
    if (res.exitCode !== 0) {
      return undefined;
    }
    const raw = res.stdout.trim();
    if (!/^[1-9][0-9]*$/.test(raw)) {
      return undefined;
    }
    const num = Number(raw);
    return Number.isSafeInteger(num) && num >= 1 ? num : undefined;
  } catch {
    return undefined;
  }
}

export async function runBmfReviewRun(
  options: BmfReviewRunOptions = {},
): Promise<BmfReviewRunReport> {
  return withCliChildSpan('bmf.review.run', undefined, async (): Promise<BmfReviewRunReport> => {
    const cwd = options.cwd ?? process.cwd();
  const env = options.env ?? process.env;
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const runner = options.runner ?? runProcess;
  const requestedRound = options.round;
  const tomlDefaults = await loadLocalReviewTomlDefaults(cwd);
  const effectiveModeOpt = options.mode ?? tomlDefaults.mode;
  const effectiveAdapterNames = options.adapterNames ?? tomlDefaults.adapterNames;
  const effectiveModel = options.model ?? tomlDefaults.model;
  const effectiveBaseRef = options.baseRef ?? tomlDefaults.baseRef;
  const effectiveSubmit = options.submit ?? tomlDefaults.submit;

  let mode: ReviewRunMode;
  if (effectiveModeOpt !== undefined) {
    mode = effectiveModeOpt;
  } else if (
    (options.adapters !== undefined && options.adapters.length > 0) ||
    (effectiveAdapterNames !== undefined && effectiveAdapterNames.length > 0)
  ) {
    mode = 'local';
  } else {
    mode = 'server';
  }

  if (
    requestedRound !== undefined &&
    (!Number.isSafeInteger(requestedRound) ||
      requestedRound < 1 ||
      requestedRound > MAX_INNER_REVIEW_ROUNDS)
  ) {
    throw new PermanentFactoryError(
      `Review round must be an integer between 1 and ${MAX_INNER_REVIEW_ROUNDS}, got '${String(requestedRound)}'`,
    );
  }
  const explicitPreviousTreeSha =
    options.previousTreeSha === undefined
      ? undefined
      : validateGitSha(options.previousTreeSha, '--previous-tree-sha');

  const localCtx = await captureLocalReviewTreeContext({
    cwd,
    ...(effectiveBaseRef === undefined ? {} : { baseRef: effectiveBaseRef }),
    ...(options.repo === undefined ? {} : { repo: options.repo }),
    ...(options.shadow === undefined ? {} : { shadow: options.shadow }),
    runner,
    env,
    ...(options.tempDirBase === undefined ? {} : { tempDirBase: options.tempDirBase }),
  });

  const authorSessionId =
    options.authorSessionId?.trim() ||
    env['FACTORY_SESSION_ID']?.trim() ||
    `author_${localCtx.headSha.slice(0, 12)}`;

  const nowMs = options.nowMs?.() ?? Date.now();
  const isShadow = options.isShadowRun === true;
  const branch = await detectCurrentBranchName({
    checkoutDir: localCtx.checkoutDir,
    runner,
    env,
  });
  const prNumber = isShadow
    ? undefined
    : options.prNumber !== undefined
      ? options.prNumber
      : options.runner === undefined
        ? await detectCurrentPrNumber({ cwd: localCtx.checkoutDir, env, runner })
        : undefined;

  const deltaCtx = await resolveDeltaReviewContext({
    mode,
    options,
    localCtx,
    ...(explicitPreviousTreeSha === undefined ? {} : { explicitPreviousTreeSha }),
    ...(branch === undefined ? {} : { branch }),
    ...(prNumber === undefined ? {} : { prNumber }),
    runner,
    env,
    nowMs,
  });
  const round = deltaCtx.effectiveRound;
  const previousTreeSha = deltaCtx.previousTreeSha;
  const scopeMeta = {
    reviewScopeMode: deltaCtx.scopeMode,
    ...(deltaCtx.previousTreeSha === undefined
      ? {}
      : { previousTreeSha: deltaCtx.previousTreeSha }),
    ...(deltaCtx.previousHeadSha === undefined
      ? {}
      : { previousHeadSha: deltaCtx.previousHeadSha }),
    ...(deltaCtx.scopeMode === 'delta'
      ? { priorFindingsCount: deltaCtx.carriedFindings.length }
      : {}),
    ...(deltaCtx.priorReceiptSource === undefined
      ? {}
      : { priorReceiptSource: deltaCtx.priorReceiptSource }),
    ...(deltaCtx.fallbackReason === undefined
      ? {}
      : { deltaFallbackReason: deltaCtx.fallbackReason }),
    ...(deltaCtx.fallbackDetail === undefined
      ? {}
      : { deltaFallbackDetail: deltaCtx.fallbackDetail }),
  };

  if (mode === 'server') {
    const gitEnv = buildScrubbedEnv(env);
    const diffRes = await runner({
      bin: 'git',
      argv: [...SAFE_GIT_ARGS, 'diff', '--no-ext-diff', localCtx.baseSha, localCtx.treeSha],
      cwd: localCtx.checkoutDir,
      env: gitEnv,
      timeoutMs: GIT_INSPECT_TIMEOUT_MS,
    });
    if (diffRes.exitCode !== 0) {
      throw new PermanentFactoryError(
        formatProcessFailure(
          `git diff ${localCtx.baseSha.slice(0, 12)} ${localCtx.treeSha.slice(0, 12)}`,
          diffRes,
        ),
      );
    }
    const unifiedDiff = diffRes.stdout;
    if (unifiedDiff.length > MAX_PREPUSH_UNIFIED_DIFF_CHARS) {
      throw new PermanentFactoryError(
        `Unified diff (${unifiedDiff.length} chars) exceeds server cap of ${MAX_PREPUSH_UNIFIED_DIFF_CHARS} chars`,
      );
    }

    const auth = await resolveReviewAuthContext({
      repo: localCtx.repo,
      authOptions: options,
      ...(options.tenant === undefined ? {} : { tenant: options.tenant }),
      ...(options.token === undefined ? {} : { token: options.token }),
    });

    const headers: Record<string, string> = {
      Authorization: `Bearer ${auth.accessToken}`,
      'Content-Type': 'application/json',
      accept: 'application/json',
      ...(auth.tenantId === undefined ? {} : { 'X-Factory-Tenant-Id': auth.tenantId }),
    };

    const timeoutMs = options.timeoutMs ?? SERVER_REVIEW_TIMEOUT_MS;
    const deadlineMs = Date.now() + timeoutMs;
    const response = await fetchFn(`${auth.serverUrl}/api/v1/review/prepush`, {
      method: 'POST',
      headers: withCliTraceparent(headers),
      redirect: 'error',
      signal: buildRequestSignal(timeoutMs, options.signal),
      body: JSON.stringify({
        repo: localCtx.repo,
        baseSha: localCtx.baseSha,
        headSha: localCtx.headSha,
        treeSha: localCtx.treeSha,
        unifiedDiff,
        round,
        async: true,
        prDeltaDigest: localCtx.prDeltaDigest,
        touchedPaths: localCtx.touchedPaths,
        ...(prNumber === undefined ? {} : { prNumber }),
        ...(!isShadow && previousTreeSha !== undefined ? { previousTreeSha } : {}),
        ...(!isShadow && deltaCtx.previousHeadSha !== undefined
          ? { previousHeadSha: deltaCtx.previousHeadSha }
          : {}),
        ...(options.force === true || options.fresh === true || options.full === true
          ? { force: true }
          : {}),
      }),
    });
    const rawBody = await response.text();
    if (!response.ok) {
      throw formatServerHttpError(
        'POST /api/v1/review/prepush',
        response.status,
        response.statusText,
        rawBody,
      );
    }

    let jsonBody: unknown;
    try {
      jsonBody = JSON.parse(rawBody);
    } catch (err) {
      throw new PermanentFactoryError('POST /api/v1/review/prepush returned invalid JSON', {
        cause: err,
      });
    }

    let serverData: PrepushReviewResponse;
    if (response.status === 202) {
      const acceptedParsed = prepushReviewAcceptedResponseSchema.safeParse(jsonBody);
      if (!acceptedParsed.success) {
        const detail = acceptedParsed.error.issues
          .slice(0, 4)
          .map((issue): string => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
          .join('; ');
        throw new PermanentFactoryError(
          `Invalid async 202 schema from POST /api/v1/review/prepush: ${detail}`,
        );
      }
      const { jobId } = acceptedParsed.data;
      const hasExplicitToken =
        (options.token?.trim().length ?? 0) > 0 ||
        (env['FACTORY_REVIEW_TOKEN']?.trim().length ?? 0) > 0 ||
        (env['BMF_TOKEN']?.trim().length ?? 0) > 0;
      let pollAuth = auth;
      let pollDelayMs = Math.min(acceptedParsed.data.pollAfterMs, 10_000);
      let completedResult: PrepushReviewResponse | undefined;
      let refreshedAfter401 = false;
      while (completedResult === undefined) {
        const remainingMs = deadlineMs - Date.now();
        if (remainingMs <= 0) {
          throw new PermanentFactoryError(
            `Timed out waiting for async pre-push review job ${jobId} after ${timeoutMs}ms`,
          );
        }
        if (options.signal?.aborted === true) {
          throw new PermanentFactoryError(
            `Async pre-push review job ${jobId} aborted by caller`,
          );
        }
        if (!refreshedAfter401) {
          await new Promise<void>((resolve, reject) => {
            const waitMs = Math.min(pollDelayMs, Math.max(1, remainingMs));
            const onAbort = (): void => {
              clearTimeout(timer);
              reject(
                new PermanentFactoryError(`Async pre-push review job ${jobId} aborted by caller`),
              );
            };
            const timer = setTimeout((): void => {
              options.signal?.removeEventListener('abort', onAbort);
              resolve();
            }, waitMs);
            if (options.signal !== undefined) {
              options.signal.addEventListener('abort', onAbort, { once: true });
            }
          });
        }
        const pollRemainingMs = Math.max(1_000, deadlineMs - Date.now());
        const pollUrl = `${pollAuth.serverUrl}/api/v1/review/prepush/jobs/${encodeURIComponent(jobId)}`;
        const pollResponse = await fetchFn(pollUrl, {
          method: 'GET',
          headers: withCliTraceparent({
            Authorization: `Bearer ${pollAuth.accessToken}`,
            accept: 'application/json',
            ...(pollAuth.tenantId === undefined ? {} : { 'X-Factory-Tenant-Id': pollAuth.tenantId }),
          }),
          redirect: 'error',
          signal: buildRequestSignal(pollRemainingMs, options.signal),
        });
        if (pollResponse.status === 401 && !hasExplicitToken && !refreshedAfter401) {
          await pollResponse.body?.cancel().catch((): void => undefined);
          refreshedAfter401 = true;
          const refreshed = await ensureValidFactoryAuth({ ...options, forceRefresh: true });
          pollAuth = {
            ...pollAuth,
            serverUrl: refreshed.auth.serverUrl,
            accessToken: refreshed.auth.accessToken,
          };
          continue;
        }
        refreshedAfter401 = false;
        const pollRawBody = await pollResponse.text();
        if (!pollResponse.ok) {
          throw formatServerHttpError(
            `GET /api/v1/review/prepush/jobs/${jobId}`,
            pollResponse.status,
            pollResponse.statusText,
            pollRawBody,
          );
        }
        let pollJson: unknown;
        try {
          pollJson = JSON.parse(pollRawBody);
        } catch (err) {
          throw new PermanentFactoryError(
            `GET /api/v1/review/prepush/jobs/${jobId} returned invalid JSON`,
            { cause: err },
          );
        }
        const pollParsed = prepushReviewJobStatusResponseSchema.safeParse(pollJson);
        if (!pollParsed.success) {
          const detail = pollParsed.error.issues
            .slice(0, 4)
            .map((issue): string => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
            .join('; ');
          throw new PermanentFactoryError(
            `Invalid schema from GET /api/v1/review/prepush/jobs/${jobId}: ${detail}`,
          );
        }
        if (pollParsed.data.status === 'completed') {
          completedResult = pollParsed.data.result;
        } else if (pollParsed.data.status === 'failed') {
          throw formatServerHttpError(
            'POST /api/v1/review/prepush',
            pollParsed.data.errorStatus,
            'Async review failed',
            JSON.stringify(pollParsed.data.error),
          );
        } else {
          pollDelayMs = Math.min(pollParsed.data.pollAfterMs, 10_000);
        }
      }
      serverData = completedResult;
    } else {
      const parsed = prepushReviewResponseSchema.safeParse(jsonBody);
      if (!parsed.success) {
        const detail = parsed.error.issues
          .slice(0, 4)
          .map((issue): string => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
          .join('; ');
        throw new PermanentFactoryError(
          `Invalid schema from POST /api/v1/review/prepush: ${detail}`,
        );
      }
      serverData = parsed.data;
    }
    const receipt = buildReceiptFromServerResponse({
      serverResponse: serverData,
      localCtx,
      authorSessionId,
      ...(options.model === undefined ? {} : { model: options.model }),
    });

    if (!localCtx.shadow && !isShadow) {
      if (serverData.verdict === 'action_required' && serverData.blockingCount > 0) {
        await writePriorActionRequiredReceipt({
          receipt,
          round,
          ...(branch === undefined ? {} : { branch }),
          ...(prNumber === undefined ? {} : { prNumber }),
          touchedPaths: localCtx.touchedPaths,
          nowMs,
          env,
          ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
        });
      } else if (serverData.verdict === 'pass' && serverData.blockingCount === 0) {
        await clearPriorActionRequiredReceipt({
          repo: localCtx.repo,
          ...(branch === undefined ? {} : { branch }),
          ...(prNumber === undefined ? {} : { prNumber }),
          expectedTreeShas: [
            localCtx.treeSha,
            ...(deltaCtx.supersededTreeSha === undefined ? [] : [deltaCtx.supersededTreeSha]),
          ],
          ...(deltaCtx.supersededGenerationId === undefined
            ? {}
            : { expectedGenerationIds: [deltaCtx.supersededGenerationId] }),
          nowMs,
          env,
          ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
        });
      }
    }

    recordReviewVerdictMetric(serverData.verdict, 'server');
    return {
      ok: true,
      mode: 'server',
      serverUrl: auth.serverUrl,
      ...(auth.tenantId === undefined ? {} : { tenantId: auth.tenantId }),
      repo: localCtx.repo,
      baseRef: localCtx.baseRef,
      baseSha: localCtx.baseSha,
      headSha: localCtx.headSha,
      treeSha: localCtx.treeSha,
      shadow: localCtx.shadow,
      dirtyWorktree: localCtx.dirtyWorktree,
      prDeltaDigest: localCtx.prDeltaDigest,
      touchedPaths: localCtx.touchedPaths,
      touchedBarrierPaths: localCtx.touchedBarrierPaths,
      round,
      ...scopeMeta,
      verdict: serverData.verdict,
      blockingCount: serverData.blockingCount,
      heldCount: serverData.heldCount,
      receipt,
      fixBrief: serverData.fixBrief,
      cached: serverData.cached,
      cacheKey: serverData.cacheKey,
      attestation: serverData.attestation,
      attempts: [],
    };
  }

  const canUseLocalCache =
    options.fresh !== true &&
    options.full !== true &&
    deltaCtx.fallbackReason !== 'same_tree_sha' &&
    !localCtx.shadow &&
    !isShadow &&
    round === 1 &&
    (options.quorum ?? 1) === 1;

  if (canUseLocalCache) {
    const cachedHit = await readLocalReceiptCache({
      repo: localCtx.repo,
      baseSha: localCtx.baseSha,
      treeSha: localCtx.treeSha,
      prDeltaDigest: localCtx.prDeltaDigest,
      nowMs,
      env,
      ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
    });
    const allowedCachedHit =
      cachedHit !== null &&
      (cachedHit.entry.receipt.baseSha === localCtx.baseSha ||
        localCtx.touchedBarrierPaths.length === 0) &&
      (effectiveAdapterNames === undefined ||
        effectiveAdapterNames.some(
          (kind): boolean => kind === cachedHit.entry.receipt.reviewer.adapter,
        )) &&
      (effectiveModel === undefined || cachedHit.entry.receipt.reviewer.model === effectiveModel)
        ? cachedHit
        : null;
    const cachedScope = allowedCachedHit?.entry.reviewScopeMode;
    const scopeCompatible =
      options.round === 1 ? cachedScope === 'full' : true;
    const finalAllowedCachedHit = scopeCompatible ? allowedCachedHit : null;
    if (finalAllowedCachedHit !== null) {
      const cacheMessage = formatLocalReceiptCacheReuseNote(localCtx.treeSha);
      options.onLocalReceiptCacheHit?.({
        treeSha: localCtx.treeSha,
        cachePath: finalAllowedCachedHit.cachePath,
        message: cacheMessage,
      });

      const cachedReceipt = finalAllowedCachedHit.entry.receipt;
      const shouldSubmitCached =
        effectiveSubmit === false
          ? false
          : effectiveSubmit === true
            ? true
            : await hasReviewAuthCredentials({
                ...(options.token === undefined ? {} : { token: options.token }),
                env,
                ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
              });

      let cachedSubmission: BmfReviewSubmitReport | undefined;
      if (shouldSubmitCached) {
        const submitLocalContext: LocalReviewTreeContext =
          cachedReceipt.baseSha === localCtx.baseSha
            ? localCtx
            : { ...localCtx, baseSha: cachedReceipt.baseSha };
        cachedSubmission = await runBmfReviewSubmit({
          ...options,
          cwd,
          receipt: cachedReceipt,
          localContext: submitLocalContext,
          ...(prNumber === undefined ? {} : { prNumber }),
          ...(finalAllowedCachedHit.entry.previousTreeSha === undefined
            ? {}
            : { previousTreeSha: finalAllowedCachedHit.entry.previousTreeSha }),
          ...(options.allowDirty === undefined ? {} : { allowDirty: options.allowDirty }),
          ...(options.isShadowRun === undefined ? {} : { isShadowRun: options.isShadowRun }),
        });
      }

      const cachedFixBrief = formatPrepushFixBrief({
        repo: localCtx.repo,
        baseSha: cachedReceipt.baseSha,
        headSha: localCtx.headSha,
        treeSha: localCtx.treeSha,
        verdict: cachedReceipt.verdict,
        blockingCount: cachedReceipt.blockingCount,
        findings: cachedReceipt.findings,
        summary: cachedReceipt.summary,
        heldCount: 0,
        cached: true,
        ...(cachedSubmission === undefined ? {} : { cacheKey: cachedSubmission.cacheKey }),
      });

      return {
        ok: true,
        mode: 'local',
        ...(cachedSubmission === undefined ? {} : { serverUrl: cachedSubmission.serverUrl }),
        ...(cachedSubmission?.tenantId === undefined
          ? {}
          : { tenantId: cachedSubmission.tenantId }),
        repo: localCtx.repo,
        baseRef: localCtx.baseRef,
        baseSha: localCtx.baseSha,
        headSha: localCtx.headSha,
        treeSha: localCtx.treeSha,
        shadow: localCtx.shadow,
        dirtyWorktree: localCtx.dirtyWorktree,
        prDeltaDigest: localCtx.prDeltaDigest,
        touchedPaths: localCtx.touchedPaths,
        touchedBarrierPaths: localCtx.touchedBarrierPaths,
        round:
          finalAllowedCachedHit.entry.round ??
          (finalAllowedCachedHit.entry.reviewScopeMode === 'delta' ? 2 : round),
        ...scopeMeta,
        reviewScopeMode: finalAllowedCachedHit.entry.reviewScopeMode ?? scopeMeta.reviewScopeMode,
        ...(finalAllowedCachedHit.entry.previousTreeSha === undefined
          ? {}
          : { previousTreeSha: finalAllowedCachedHit.entry.previousTreeSha }),
        verdict: cachedReceipt.verdict,
        blockingCount: cachedReceipt.blockingCount,
        heldCount: 0,
        receipt: cachedReceipt,
        fixBrief: cachedFixBrief,
        cached: true,
        ...(cachedSubmission === undefined ? {} : { cacheKey: cachedSubmission.cacheKey }),
        ...(cachedSubmission === undefined ? {} : { attestation: cachedSubmission.attestation }),
        attempts: [],
        ...(cachedSubmission === undefined ? {} : { submission: cachedSubmission }),
      };
    }
  }

  const detectedLocalAdapters =
    effectiveAdapterNames === undefined ? await detectAvailableLocalReviewAdapters(env) : undefined;
  const adapterNames =
    effectiveAdapterNames ??
    (detectedLocalAdapters !== undefined && detectedLocalAdapters.length > 0
      ? detectedLocalAdapters
      : DEFAULT_LOCAL_REVIEW_ADAPTERS);
  const allAdapters: readonly ReviewerAdapter[] =
    options.adapters ??
    adapterNames.map(
      (kind): ReviewerAdapter =>
        createLocalReviewerAdapter({
          kind,
          checkoutDir: localCtx.checkoutDir,
          headSha: localCtx.headSha,
          authorSessionId,
          ...(effectiveModel === undefined ? {} : { model: effectiveModel }),
          runner,
          env,
          ...(options.tempDirBase === undefined ? {} : { tempDirBase: options.tempDirBase }),
          ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }),
        }),
    );

  const requiredQuorum = options.quorum ?? 1;
  const deltaCapableAdapters = allAdapters.filter(
    (adapter): boolean => adapter.supportsDeltaReview !== false,
  );
  const effectiveDeltaDowngraded =
    deltaCtx.scopeMode === 'delta' && deltaCapableAdapters.length < requiredQuorum;
  const adapters: readonly ReviewerAdapter[] =
    deltaCtx.scopeMode === 'delta' && !effectiveDeltaDowngraded
      ? deltaCapableAdapters
      : allAdapters;
  const effectiveScopeMode: ReviewScopeMode = effectiveDeltaDowngraded
    ? 'full'
    : deltaCtx.scopeMode;
  const effectiveRunRound = effectiveDeltaDowngraded ? 1 : round;
  const effectiveScopeMeta = effectiveDeltaDowngraded
    ? {
        reviewScopeMode: 'full' as const,
        ...(previousTreeSha === undefined ? {} : { previousTreeSha }),
        ...(deltaCtx.previousHeadSha === undefined
          ? {}
          : { previousHeadSha: deltaCtx.previousHeadSha }),
        ...(deltaCtx.priorReceiptSource === undefined
          ? {}
          : { priorReceiptSource: deltaCtx.priorReceiptSource }),
        deltaFallbackReason: 'adapter_lacks_delta' as const,
        deltaFallbackDetail: `Available delta-capable adapter(s) (${String(deltaCapableAdapters.length)}) cannot satisfy quorum ${String(requiredQuorum)}; running full review.`,
      }
    : scopeMeta;

  const reviewRequest: ReviewRequest = {
    repo: localCtx.repo,
    baseSha: localCtx.baseSha,
    treeSha: localCtx.treeSha,
    round: effectiveRunRound,
    carriedFindings: effectiveScopeMode === 'delta' ? deltaCtx.carriedFindings : [],
    ...(effectiveScopeMode === 'delta' && previousTreeSha !== undefined
      ? { previousTreeSha }
      : {}),
    ...(effectiveScopeMode === 'delta' && deltaCtx.incrementalDiff !== undefined
      ? { incrementalDiff: deltaCtx.incrementalDiff }
      : {}),
    ...(effectiveScopeMode === 'delta' ? { touchedPaths: deltaCtx.touchedPaths } : {}),
    ...(options.full === true ? { fullReview: true } : {}),
  };

  const poolResult = await runReviewerAdapterPool(
    {
      adapters,
      ...(options.quorum === undefined ? {} : { quorum: options.quorum }),
    },
    reviewRequest,
    ...(options.signal === undefined ? [] : [{ signal: options.signal }]),
  );

  // Persist passing, non-shadow receipts atomically before submission so submit retries never
  // re-burn LLM review time. Record action_required receipts separately for delta Round 2+.
  if (!localCtx.shadow && !isShadow) {
    if (poolResult.verdict === 'pass' && poolResult.blockingCount === 0) {
      await writeLocalReceiptCache({
        receipt: poolResult.receipt,
        prDeltaDigest: localCtx.prDeltaDigest,
        isShadow: false,
        reviewScopeMode: effectiveScopeMode,
        round: effectiveRunRound,
        ...(previousTreeSha === undefined ? {} : { previousTreeSha }),
        nowMs: options.nowMs?.() ?? Date.now(),
        env,
        ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
      });
      await clearPriorActionRequiredReceipt({
        repo: localCtx.repo,
        ...(branch === undefined ? {} : { branch }),
        ...(prNumber === undefined ? {} : { prNumber }),
        expectedTreeShas: [
          localCtx.treeSha,
          ...(deltaCtx.supersededTreeSha === undefined ? [] : [deltaCtx.supersededTreeSha]),
        ],
        ...(deltaCtx.supersededGenerationId === undefined
          ? {}
          : { expectedGenerationIds: [deltaCtx.supersededGenerationId] }),
        nowMs,
        env,
        ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
      });
    } else if (poolResult.verdict === 'action_required' && poolResult.blockingCount > 0) {
      await writePriorActionRequiredReceipt({
        receipt: poolResult.receipt,
        round: effectiveRunRound,
        ...(branch === undefined ? {} : { branch }),
        ...(prNumber === undefined ? {} : { prNumber }),
        touchedPaths: localCtx.touchedPaths,
        nowMs: options.nowMs?.() ?? Date.now(),
        env,
        ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
      });
    }
  }

  const fixBrief = formatPrepushFixBrief({
    repo: localCtx.repo,
    baseSha: localCtx.baseSha,
    headSha: localCtx.headSha,
    treeSha: localCtx.treeSha,
    verdict: poolResult.verdict,
    blockingCount: poolResult.blockingCount,
    findings: poolResult.findings,
    summary: poolResult.receipt.summary,
    heldCount: poolResult.heldCount,
    cached: false,
  });

  const shouldSubmit =
    effectiveSubmit === false
      ? false
      : effectiveSubmit === true
        ? true
        : poolResult.verdict === 'pass' &&
          poolResult.blockingCount === 0 &&
          (await hasReviewAuthCredentials({
            ...(options.token === undefined ? {} : { token: options.token }),
            env,
            ...(options.homeDir === undefined ? {} : { homeDir: options.homeDir }),
          }));

  let submission: BmfReviewSubmitReport | undefined;
  if (shouldSubmit) {
    let submitUnifiedDiff: string | undefined;
    if (prNumber !== undefined && poolResult.verdict === 'action_required') {
      const diffRes = await runner({
        bin: 'git',
        argv: [...SAFE_GIT_ARGS, 'diff', '--no-ext-diff', localCtx.baseSha, localCtx.treeSha],
        cwd: localCtx.checkoutDir,
        env: buildScrubbedEnv(env),
        timeoutMs: GIT_INSPECT_TIMEOUT_MS,
      });
      if (diffRes.exitCode === 0 && diffRes.stdout.length <= MAX_PREPUSH_UNIFIED_DIFF_CHARS) {
        submitUnifiedDiff = diffRes.stdout;
      }
    }
    submission = await runBmfReviewSubmit({
      ...options,
      cwd,
      receipt: poolResult.receipt,
      localContext: localCtx,
      ...(prNumber === undefined ? {} : { prNumber }),
      ...(previousTreeSha === undefined ? {} : { previousTreeSha }),
      ...(submitUnifiedDiff === undefined ? {} : { unifiedDiff: submitUnifiedDiff }),
      ...(options.allowDirty === undefined ? {} : { allowDirty: options.allowDirty }),
      ...(options.isShadowRun === undefined ? {} : { isShadowRun: options.isShadowRun }),
    });
  }

  recordReviewVerdictMetric(poolResult.verdict, 'local');
  return {
    ok: true,
    mode: 'local',
    ...(submission === undefined ? {} : { serverUrl: submission.serverUrl }),
    ...(submission?.tenantId === undefined ? {} : { tenantId: submission.tenantId }),
    repo: localCtx.repo,
    baseRef: localCtx.baseRef,
    baseSha: localCtx.baseSha,
    headSha: localCtx.headSha,
    treeSha: localCtx.treeSha,
    shadow: localCtx.shadow,
    dirtyWorktree: localCtx.dirtyWorktree,
    prDeltaDigest: localCtx.prDeltaDigest,
    touchedPaths: localCtx.touchedPaths,
    touchedBarrierPaths: localCtx.touchedBarrierPaths,
    round: effectiveRunRound,
    ...effectiveScopeMeta,
    verdict: poolResult.verdict,
    blockingCount: poolResult.blockingCount,
    heldCount: poolResult.heldCount,
    receipt: poolResult.receipt,
    fixBrief,
    cached: false,
    ...(submission === undefined ? {} : { cacheKey: submission.cacheKey }),
    ...(submission === undefined ? {} : { attestation: submission.attestation }),
    attempts: poolResult.attempts,
    ...(submission === undefined ? {} : { submission }),
  };
  });
}

function buildGitPushEnv(
  sourceEnv: Readonly<Record<string, string | undefined>>,
): Record<string, string> {
  const allowSet = new Set<string>([...BASE_SUBPROCESS_ENV_KEYS, ...GIT_PUSH_ALLOW_ENV_KEYS]);
  const pushEnv: Record<string, string> = {};
  for (const [key, value] of Object.entries(sourceEnv)) {
    if (value === undefined || isBlockedGitEnvKey(key) || !allowSet.has(key)) {
      continue;
    }
    pushEnv[key] = value;
  }
  return pushEnv;
}

/**
 * One-command attested push (`bmf push`):
 * 1. Checks `GET /api/v1/review/prepush/status` for current `HEAD`.
 * 2. If already attested (`attested && verdict === 'pass'`) and `--fresh` is not set, runs
 *    `git push` immediately.
 * 3. Otherwise runs the zero-flag `bmf review` flow (reusing the local receipt cache if warm,
 *    or running a local/server review and submitting the passing receipt) and only pushes if
 *    review passes and submits cleanly.
 */
export async function runBmfPush(options: BmfPushOptions = {}): Promise<BmfPushReport> {
  const cwd = options.cwd ?? process.cwd();
  const env = options.env ?? process.env;
  const runner = options.runner ?? runProcess;

  const remote =
    options.remote === undefined ? undefined : validateSafeGitArg(options.remote, '--remote');
  const branch =
    options.branch === undefined ? undefined : validateSafeGitArg(options.branch, '--branch');

  const pushArgv: string[] = ['push'];
  if (options.forceWithLease === true) {
    pushArgv.push('--force-with-lease');
  }
  if (remote !== undefined && branch !== undefined) {
    pushArgv.push(remote, branch);
  } else if (remote !== undefined) {
    pushArgv.push(remote);
  } else if (branch !== undefined) {
    pushArgv.push('origin', branch);
  }

  const status = await runBmfReviewStatus({
    ...options,
    cwd,
    shadow: false,
    runner,
  });
  options.onStatusChecked?.(status);

  const runGitPush = async (): Promise<RunProcessResult> => {
    options.onPushStart?.(pushArgv);
    const pushRes = await runner({
      bin: 'git',
      argv: pushArgv,
      cwd,
      env: buildGitPushEnv(env),
      timeoutMs: options.timeoutMs ?? GIT_PUSH_TIMEOUT_MS,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
    if (pushRes.exitCode !== 0) {
      throw new PermanentFactoryError(formatProcessFailure(`git ${pushArgv.join(' ')}`, pushRes));
    }
    return pushRes;
  };

  if (options.fresh !== true && status.attested && status.verdict === 'pass') {
    const pushRes = await runGitPush();
    return {
      ok: true,
      pushed: true,
      alreadyAttested: true,
      repo: status.repo,
      baseRef: status.baseRef,
      baseSha: status.baseSha,
      headSha: status.headSha,
      treeSha: status.treeSha,
      reviewGateMode: status.reviewGateMode,
      pushArgv,
      pushStdout: pushRes.stdout,
      pushStderr: pushRes.stderr,
      status,
    };
  }

  options.onReviewStart?.();
  const review = await runBmfReviewRun({
    ...options,
    cwd,
    baseRef: status.baseRef,
    repo: status.repo,
    shadow: false,
    fresh: options.fresh === true,
    submit: false,
    runner,
    ...(status.reviewGateMode === 'native_only' ? { mode: 'server' as const } : {}),
    ...(options.onLocalReceiptCacheHit === undefined
      ? {}
      : { onLocalReceiptCacheHit: options.onLocalReceiptCacheHit }),
  });

  if (review.verdict !== 'pass' || review.blockingCount > 0) {
    return {
      ok: false,
      pushed: false,
      alreadyAttested: false,
      repo: status.repo,
      baseRef: status.baseRef,
      baseSha: status.baseSha,
      headSha: status.headSha,
      treeSha: status.treeSha,
      reviewGateMode: status.reviewGateMode,
      status,
      review,
    };
  }

  let attestedReview = review;
  if (review.mode === 'local') {
    const submitLocalContext: LocalReviewTreeContext = {
      checkoutDir: cwd,
      repo: review.repo,
      baseRef: review.baseRef,
      baseSha: review.receipt.baseSha,
      headSha: review.headSha,
      treeSha: review.treeSha,
      shadow: false,
      dirtyWorktree: review.dirtyWorktree,
      prDeltaDigest: review.prDeltaDigest,
      touchedPaths: review.touchedPaths,
      touchedBarrierPaths: review.touchedBarrierPaths,
    };
    const submission = await runBmfReviewSubmit({
      ...options,
      cwd,
      receipt: review.receipt,
      localContext: submitLocalContext,
      ...(review.previousTreeSha === undefined
        ? {}
        : { previousTreeSha: review.previousTreeSha }),
    });
    if (submission.verdict !== 'pass' || submission.blockingCount > 0) {
      throw new PermanentFactoryError(
        `Pre-push review attestation submission returned '${submission.verdict}' (${submission.blockingCount} blocking); aborting push.`,
      );
    }
    attestedReview = {
      ...review,
      serverUrl: submission.serverUrl,
      ...(submission.tenantId === undefined ? {} : { tenantId: submission.tenantId }),
      cacheKey: submission.cacheKey,
      attestation: submission.attestation,
      submission,
    };
  }

  const pushRes = await runGitPush();
  return {
    ok: true,
    pushed: true,
    alreadyAttested: false,
    repo: status.repo,
    baseRef: status.baseRef,
    baseSha: status.baseSha,
    headSha: status.headSha,
    treeSha: status.treeSha,
    reviewGateMode: status.reviewGateMode,
    pushArgv,
    pushStdout: pushRes.stdout,
    pushStderr: pushRes.stderr,
    status,
    review: attestedReview,
  };
}
