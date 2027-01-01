/**
 * @fileoverview Pure domain pre-push review content-addressed verdict cache, `jose` `HS256`
 * server-signed JWT attestations, bounded LRU/TTL store, tenant-isolated cache keys, PR webhook
 * fast-path verification, and agent-ready fix-brief formatting. Zero adapter or I/O imports.
 */

import crypto from 'node:crypto';
import { SignJWT, errors as joseErrors, jwtVerify } from 'jose';
import { z } from 'zod';

import { PermanentFactoryError, TransientFactoryError } from './errors.js';
import { DEFAULT_AGENT_MODEL } from '../contracts/agent-handoff.js';
import { normalizeRepoPath } from './path-policy.js';
import { isReviewEscalationCapped, REVIEW_ESCALATION_CAP_ROUNDS } from './policy.js';
import { reviewConfidenceSchema, reviewSeveritySchema } from './schemas.js';
import { REVIEW_EVIDENCE_TIERS, type ReviewEvidenceTier, type ReviewFinding, type ReviewSeverity } from './types.js';

export { REVIEW_EVIDENCE_TIERS, type ReviewEvidenceTier };

/** Strict Zod schema for typed finding evidence tiers (`0 | 1 | 2`). */
export const reviewEvidenceTierSchema: z.ZodType<ReviewEvidenceTier> = z.union([
  z.literal(0),
  z.literal(1),
  z.literal(2),
]);

export const PREPUSH_ATTESTATION_SCHEMA_VERSION = 'badmachines.prepush_review_attestation.v1' as const;
export const DEFAULT_PREPUSH_CACHE_TTL_MS = 60 * 60 * 1_000;
export const MIN_PREPUSH_CACHE_TTL_MS = 1_000;
export const MAX_PREPUSH_CACHE_TTL_MS = 24 * 60 * 60 * 1_000;
export const DEFAULT_PREPUSH_CACHE_MAX_ENTRIES = 1_024;
export const MIN_PREPUSH_SIGNING_SECRET_LENGTH = 16;

const PREPUSH_CACHE_KEY_DOMAIN = 'badmachines.prepush_review.cache_key.v2';
const PREPUSH_FINGERPRINT_DOMAIN = 'badmachines.prepush_review.fingerprint.v1';
const PREPUSH_SECRET_DERIVATION_DOMAIN = 'badmachines.prepush_review.signing_key.v1';
const PREPUSH_PR_DELTA_DIGEST_DOMAIN = 'badmachines.prepush_review.pr_delta_digest.v1';
const PREPUSH_JWT_HKDF_SALT = Buffer.from('badmachines-prepush-jwt-salt-v1', 'utf8');
const PREPUSH_JWT_HKDF_INFO = Buffer.from('badmachines-prepush-jwt-hs256-v1', 'utf8');
const PREPUSH_JWT_KEY_ID = 'prepush-v1';
const PREPUSH_JWT_TYP = 'prepush+jwt';

const GIT_SHA_40_RE = /^[0-9a-fA-F]{40}$/;
const LOWER_SHA256_64_RE = /^[0-9a-f]{64}$/;
const REPO_SLUG_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const REVIEWER_FINGERPRINT_RE = /^[A-Za-z0-9._:@/-]{1,128}$/;
const COMPACT_JWS_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

const SEVERITY_RANK: Readonly<Record<ReviewSeverity, number>> = {
  blocker: 0,
  high: 1,
  medium: 2,
  low: 3,
  nit: 4,
};

const BLOCKING_SEVERITIES: ReadonlySet<ReviewSeverity> = new Set(['blocker', 'high']);

/** Pre-push review verdict outcome (`pass` iff 0 blocking findings; `action_required` otherwise). */
export const PREPUSH_VERDICT_OUTCOMES = ['pass', 'action_required'] as const;
export type PrepushVerdictOutcome = (typeof PREPUSH_VERDICT_OUTCOMES)[number];
export const prepushVerdictOutcomeSchema = z.enum(PREPUSH_VERDICT_OUTCOMES);

/** Per-repository review gate policy determining which attestation sources satisfy the PR gate. */
export const REVIEW_GATE_MODES = ['native_only', 'byo_submission', 'native_or_byo'] as const;
export type ReviewGateMode = (typeof REVIEW_GATE_MODES)[number];
export const reviewGateModeSchema = z.enum(REVIEW_GATE_MODES);

/** Provenance of a signed pre-push review attestation (`native` server-run vs `byo_submission`). */
export const PREPUSH_ATTESTATION_SOURCES = ['native', 'byo_submission'] as const;
export type PrepushAttestationSource = (typeof PREPUSH_ATTESTATION_SOURCES)[number];
export const prepushAttestationSourceSchema = z.enum(PREPUSH_ATTESTATION_SOURCES);

/** Schema version identifier for normalized `ReviewReceiptV1` payloads. */
export const REVIEW_RECEIPT_SCHEMA_VERSION = 'review-receipt/v1' as const;

/** Supported reviewer adapter implementations that can emit a `ReviewReceiptV1`. */
export const REVIEW_ADAPTER_KINDS = ['nbx-agent', 'agy-lens', 'codex', 'claude', 'human'] as const;
export type ReviewAdapterKind = (typeof REVIEW_ADAPTER_KINDS)[number];
export const reviewAdapterKindSchema = z.enum(REVIEW_ADAPTER_KINDS);

/** Maximum number of inner shift-left review rounds before escalating cleanly. */
export const MAX_INNER_REVIEW_ROUNDS = 3;

/**
 * Canonical high-risk barrier path patterns shared by disjoint-base carryover invalidation
 * and automatic trust escalation. Any PR or base-drift path touching these patterns blocks
 * cross-base carryover and requires fresh verification.
 */
export const DEFAULT_HIGH_RISK_BARRIER_PATTERNS: readonly string[] = [
  'migrations/',
  'secrets/',
  '*.sops.*',
  'config/deploy*',
  '.kamal/',
  'deny.toml',
  'recovery/',
  '.github/workflows/',
  'src/server/auth*',
  'src/domain/rbac*',
  'package.json',
  'Cargo.toml',
  'bun.lock',
  'Cargo.lock',
];

/** Single changed-file entry used to compute a rebase-invariant `prDeltaDigest`. */
export interface PrDeltaDigestEntry {
  readonly path: string;
  readonly blobSha: string | null;
}

/** Input parameters for `canCarryOverAttestationAcrossBase`. */
export interface CarryOverAttestationAcrossBaseParams {
  readonly attestedTouchedPaths: readonly string[];
  readonly baseDriftChangedPaths: readonly string[];
  readonly barrierPatterns?: readonly string[];
}

/** Result returned by `canCarryOverAttestationAcrossBase`. */
export interface CarryOverAttestationAcrossBaseResult {
  readonly allowed: boolean;
  readonly reason?: string;
}

/** Query parameters for finding the latest valid attestation by rebase-invariant `prDeltaDigest`. */
export interface FindLatestPrepushByDeltaDigestParams {
  readonly tenantId: string;
  readonly repo: string;
  readonly prDeltaDigest: string;
  readonly policyDigest?: string;
  readonly allowedSources?: readonly PrepushAttestationSource[];
  readonly includeShadow?: boolean;
  readonly nowMs?: number;
}

/** Query parameters for listing tenant-scoped pre-push review attestations. */
export interface ListPrepushAttestationsByTenantParams {
  readonly tenantId: string;
  readonly repo?: string;
  readonly verdict?: PrepushVerdictOutcome;
  readonly attestationSource?: PrepushAttestationSource;
  readonly allowedRepos?: readonly string[];
  readonly includeShadow?: boolean;
  readonly includeExpired?: boolean;
  readonly includeRevoked?: boolean;
  readonly limit?: number;
  readonly nowMs?: number;
}

/** Parameters for computing rolling 24-hour pre-push review attestation summary counts. */
export interface SummarizePrepushAttestations24hParams {
  readonly tenantId: string;
  readonly allowedRepos?: readonly string[];
  readonly nowMs?: number;
}

/** Rolling 24-hour pre-push review attestation counts for a tenant (optionally repo-scoped). */
export interface PrepushReviewSummary24h {
  readonly passed24h: number;
  readonly blocked24h: number;
  readonly byoCount24h: number;
  readonly nativeCount24h: number;
}

/**
 * Returns `true` when `repo` matches `allowedRepos` (`owner/repo` or `owner/*`).
 * `undefined` means unrestricted across the tenant; an empty array fails closed (`false`).
 */
export function matchesPrepushAllowedRepos(
  repo: string,
  allowedRepos: readonly string[] | undefined,
): boolean {
  if (allowedRepos === undefined) {
    return true;
  }
  const normalizedRepo = repo.trim().toLowerCase();
  if (normalizedRepo.length === 0 || allowedRepos.length === 0) {
    return false;
  }
  for (const rawPattern of allowedRepos) {
    const pattern = rawPattern.trim().toLowerCase();
    if (pattern.length === 0) {
      continue;
    }
    if (pattern.endsWith('/*')) {
      const ownerPrefix = pattern.slice(0, -1);
      if (ownerPrefix.length > 1 && normalizedRepo.startsWith(ownerPrefix)) {
        return true;
      }
      continue;
    }
    if (normalizedRepo === pattern) {
      return true;
    }
  }
  return false;
}

/**
 * Returns true when an attestation from `source` satisfies a repository configured with `gateMode`.
 * - `native_only`: allows ONLY `'native'`.
 * - `byo_submission`: allows `'byo_submission'` and `'native'`.
 * - `native_or_byo`: allows both `'native'` and `'byo_submission'`.
 */
export function isAttestationAllowedForGateMode(
  source: PrepushAttestationSource,
  gateMode: ReviewGateMode,
): boolean {
  switch (gateMode) {
    case 'native_only':
      return source === 'native';
    case 'byo_submission':
      return source === 'byo_submission' || source === 'native';
    case 'native_or_byo':
      return source === 'native' || source === 'byo_submission';
    default: {
      const exhaustive: never = gateMode;
      throw new PermanentFactoryError(`Unhandled review gate mode: ${String(exhaustive)}`);
    }
  }
}

/** Explicit task scope contract passed alongside a `ReviewRequest` for bounded scope checking. */
export interface TaskContract {
  readonly ownedPaths: readonly string[];
  readonly invariants: readonly string[];
  readonly nonGoals: readonly string[];
  readonly mustRedControls: readonly string[];
}

/** Maximum characters embedded in a delta review prompt's incremental diff section. */
export const MAX_DELTA_REVIEW_DIFF_CHARS = 256_000;

/** Normalized review request passed to a pluggable `ReviewerAdapter`. */
export interface ReviewRequest {
  readonly repo: string;
  readonly baseSha: string;
  readonly treeSha: string;
  readonly round: number;
  readonly previousTreeSha?: string;
  readonly carriedFindings: readonly ReviewFinding[];
  readonly incrementalDiff?: string;
  readonly touchedPaths?: readonly string[];
  readonly fullReview?: boolean;
  readonly intent?: string;
  readonly deterministicNbxContext?: string;
  readonly taskContract?: TaskContract;
}

/** Verification command evidence attached to a `ReviewReceiptV1`. */
export interface ReviewCheckRunEvidence {
  readonly command: string;
  readonly exitCode: number;
  readonly durationMs?: number;
}

/** Identity and provenance metadata for the independent reviewer that emitted a receipt. */
export interface ReviewReceiptReviewer {
  readonly adapter: ReviewAdapterKind;
  readonly model: string;
  readonly lens: string;
  readonly sessionId: string;
}

/** Standardized, self-consistent `review-receipt/v1` artifact emitted by native or BYO reviewers. */
export interface ReviewReceiptV1 {
  readonly schema: typeof REVIEW_RECEIPT_SCHEMA_VERSION;
  readonly repo: string;
  readonly baseSha: string;
  readonly headSha: string;
  readonly treeSha: string;
  readonly verdict: PrepushVerdictOutcome;
  readonly blockingCount: number;
  readonly findings: readonly ReviewFinding[];
  readonly summary: string;
  readonly checksRun: readonly ReviewCheckRunEvidence[];
  readonly reviewer: ReviewReceiptReviewer;
  readonly authorSessionId: string;
}

/** Pluggable reviewer adapter invoked by `runReviewerAdapterPool`. */
export interface ReviewerAdapter {
  readonly id: string;
  readonly kind: ReviewAdapterKind;
  review(request: ReviewRequest, signal?: AbortSignal): Promise<ReviewReceiptV1>;
}

/** Configuration for `runReviewerAdapterPool` ordered failover and quorum aggregation. */
export interface ReviewerAdapterPoolConfig {
  readonly adapters: readonly ReviewerAdapter[];
  readonly quorum?: 1 | 2;
}

/** Telemetry record for one adapter attempt inside `runReviewerAdapterPool`. */
export interface ReviewerAdapterAttempt {
  readonly adapterId: string;
  readonly kind: ReviewAdapterKind;
  readonly ok: boolean;
  readonly durationMs: number;
  readonly failoverTriggered?: boolean;
  readonly errorMessage?: string;
}

/** Aggregated output returned by `runReviewerAdapterPool`. */
export interface ReviewerAdapterPoolResult {
  readonly receipt: ReviewReceiptV1;
  readonly receipts: readonly ReviewReceiptV1[];
  readonly verdict: PrepushVerdictOutcome;
  readonly blockingCount: number;
  readonly heldCount: number;
  readonly findings: readonly ReviewFinding[];
  readonly attempts: readonly ReviewerAdapterAttempt[];
  readonly quorumSatisfied: boolean;
  readonly quorumRequired: 1 | 2;
}

/** Query parameters for finding the latest valid attestation matching `(tenantId, repo, baseSha, treeSha)`. */
export interface FindLatestPrepushAttestationParams {
  readonly tenantId: string;
  readonly repo: string;
  readonly baseSha: string;
  readonly treeSha: string;
  readonly allowedSources?: readonly PrepushAttestationSource[];
  readonly includeShadow?: boolean;
  readonly nowMs?: number;
}

/** Immutable tenant-isolated content-addressed cache key tuple for pre-push review verdicts. */
export interface PrepushReviewCacheKey {
  readonly tenantId: string;
  readonly repo: string;
  readonly baseSha: string;
  readonly treeSha: string;
  readonly reviewerFingerprint: string;
}

/** Unsigned canonical pre-push verdict payload covered by the server `HS256` JWT attestation. */
export interface PrepushReviewVerdictPayload {
  readonly schemaVersion: typeof PREPUSH_ATTESTATION_SCHEMA_VERSION;
  readonly tenantId: string;
  readonly repo: string;
  readonly baseSha: string;
  readonly treeSha: string;
  readonly reviewerFingerprint: string;
  readonly attestationSource: PrepushAttestationSource;
  readonly isShadow: boolean;
  readonly verdict: PrepushVerdictOutcome;
  readonly blockingCount: number;
  readonly findings: readonly ReviewFinding[];
  readonly summary: string;
  readonly authorSessionId?: string;
  readonly reviewerSessionId?: string;
  readonly receipt?: ReviewReceiptV1;
  readonly prDeltaDigest?: string;
  readonly touchedPaths?: readonly string[];
  readonly policyDigest?: string;
  readonly revokedAt?: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
}

/** Server-signed, tenant-isolated content-addressed pre-push review attestation stored in cache. */
export interface PrepushReviewAttestation extends PrepushReviewVerdictPayload {
  readonly cacheKey: string;
  readonly signature: string;
}

/** Alias for a server-signed pre-push review verdict attestation. */
export type PrepushReviewVerdict = PrepushReviewAttestation;

/** Async-clean storage contract for server-signed pre-push review attestations (in-memory or PostgreSQL). */
export interface PrepushReviewCacheStore {
  get(
    tenantId: string,
    cacheKey: string,
    nowMs?: number,
  ): Promise<PrepushReviewAttestation | undefined>;
  findLatestByTree(
    params: FindLatestPrepushAttestationParams,
  ): Promise<PrepushReviewAttestation | undefined>;
  findLatestByDeltaDigest(
    params: FindLatestPrepushByDeltaDigestParams,
  ): Promise<PrepushReviewAttestation | undefined>;
  listByTenant(
    params: ListPrepushAttestationsByTenantParams,
  ): Promise<readonly PrepushReviewAttestation[]>;
  summarize24h(
    params: SummarizePrepushAttestations24hParams,
  ): Promise<PrepushReviewSummary24h>;
  set(attestation: PrepushReviewAttestation, nowMs?: number): Promise<void>;
  delete(tenantId: string, cacheKey: string): Promise<boolean>;
  revoke(tenantId: string, cacheKey: string, nowMs?: number): Promise<boolean>;
}

/** Options configuring the bounded in-memory `PrepushReviewCache`. */
export interface PrepushReviewCacheOptions {
  readonly maxEntries?: number;
  readonly defaultTtlMs?: number;
  readonly now?: () => number;
}

/** Inputs for computing a deterministic reviewer configuration fingerprint. */
export interface ComputePrepushReviewerFingerprintParams {
  readonly reviewer: string;
  readonly model: string;
  readonly policyVersion?: string;
  readonly rulesDigest?: string;
  readonly escalationCapRounds?: number;
}

/** Parameters for signing a server-generated pre-push review verdict. */
export interface SignPrepushReviewVerdictParams {
  readonly tenantId: string;
  readonly repo: string;
  readonly baseSha: string;
  readonly treeSha: string;
  readonly reviewerFingerprint: string;
  readonly attestationSource?: PrepushAttestationSource;
  readonly isShadow?: boolean;
  readonly verdict: PrepushVerdictOutcome;
  readonly blockingCount: number;
  readonly findings: readonly ReviewFinding[];
  readonly summary?: string;
  readonly authorSessionId?: string;
  readonly reviewerSessionId?: string;
  readonly receipt?: ReviewReceiptV1;
  readonly prDeltaDigest?: string;
  readonly touchedPaths?: readonly string[];
  readonly policyDigest?: string;
  readonly issuedAt?: string;
  readonly expiresAt?: string;
  readonly ttlMs?: number;
  readonly nowMs?: number;
  readonly secret: string;
}

/** Result returned by `verifyPrepushReviewAttestation`. */
export type VerifyPrepushAttestationResult =
  | { readonly valid: true; readonly attestation: PrepushReviewAttestation }
  | {
      readonly valid: false;
      readonly reason:
        | 'invalid_secret'
        | 'invalid_attestation'
        | 'invalid_signature'
        | 'not_yet_valid'
        | 'expired'
        | 'revoked';
    };

/** Result returned by `lookupVerifiedPrepushVerdict` for HTTP cache hits and PR webhook fast-paths. */
export type PrepushVerdictLookupResult =
  | {
      readonly hit: true;
      readonly cacheKey: string;
      readonly attestation: PrepushReviewAttestation;
      readonly fastPathConclusion: 'success' | 'action_required';
    }
  | {
      readonly hit: false;
      readonly cacheKey: string | null;
      readonly reason:
        | 'invalid_query'
        | 'invalid_secret'
        | 'miss'
        | 'expired'
        | 'not_yet_valid'
        | 'revoked'
        | 'key_mismatch'
        | 'invalid_signature'
        | 'invalid_attestation';
    };

/** Finding partitioning result respecting `REVIEW_ESCALATION_CAP_ROUNDS`. */
export interface PrepushBlockingSummary {
  readonly blockingFindings: readonly ReviewFinding[];
  readonly heldFindings: readonly ReviewFinding[];
  readonly nonBlockingFindings: readonly ReviewFinding[];
  readonly blockingCount: number;
  readonly escalationCapped: boolean;
}

/** Check-run payload built strictly from a verified passing pre-push attestation. */
export interface PrepushFastPathCheckRunPayload {
  readonly tenantId: string;
  readonly repo: string;
  readonly sessionId: string;
  readonly headSha: string;
  readonly name: string;
  readonly status: 'completed';
  readonly conclusion: 'success';
  readonly externalId: string;
  readonly title: string;
  readonly summary: string;
}

/** Returns true when `value` contains any ASCII control character (`< 0x20` or `0x7f`). */
export function hasControlBytes(value: string): boolean {
  for (let idx = 0; idx < value.length; idx += 1) {
    const code = value.charCodeAt(idx);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function hasDisallowedFindingControlBytes(value: string): boolean {
  for (let idx = 0; idx < value.length; idx += 1) {
    const code = value.charCodeAt(idx);
    if ((code < 0x20 && code !== 0x09 && code !== 0x0a) || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function writeLengthPrefixedParts(
  hasher: crypto.Hash,
  parts: readonly string[],
): void {
  for (const part of parts) {
    const bytes = Buffer.from(part, 'utf8');
    const lenBuf = Buffer.alloc(8);
    lenBuf.writeBigUInt64BE(BigInt(bytes.byteLength), 0);
    hasher.update(lenBuf);
    hasher.update(bytes);
  }
}

function isValidSigningSecret(secret: string): boolean {
  return secret.length >= MIN_PREPUSH_SIGNING_SECRET_LENGTH && !hasControlBytes(secret);
}

function derivePrepushJwtKey(secret: string): Uint8Array {
  return new Uint8Array(
    crypto.hkdfSync(
      'sha256',
      Buffer.from(secret, 'utf8'),
      PREPUSH_JWT_HKDF_SALT,
      PREPUSH_JWT_HKDF_INFO,
      32,
    ),
  );
}

/** Strict Zod schema for a single pre-push `ReviewFinding` (including optional typed evidence tiers `0 | 1 | 2`). */
export const prepushReviewFindingSchema: z.ZodType<ReviewFinding> = z
  .strictObject({
    severity: reviewSeveritySchema,
    category: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'category must not contain control bytes')
      .transform((v): string => v.trim())
      .refine((v): boolean => v.length >= 1 && v.length <= 128, 'category must be 1..128 chars'),
    file: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'file must not contain control bytes')
      .transform((v): string => normalizeRepoPath(v))
      .refine((v): boolean => v.length >= 1 && v.length <= 1_024, 'file must be 1..1024 chars'),
    line: z.number().int().min(1).max(1_000_000),
    problem: z
      .string()
      .refine((v): boolean => !hasDisallowedFindingControlBytes(v), 'problem contains disallowed control bytes')
      .transform((v): string => v.trim())
      .refine((v): boolean => v.length >= 1 && v.length <= 4_000, 'problem must be 1..4000 chars'),
    consequence: z
      .string()
      .refine(
        (v): boolean => !hasDisallowedFindingControlBytes(v),
        'consequence contains disallowed control bytes',
      )
      .transform((v): string => v.trim())
      .refine((v): boolean => v.length >= 1 && v.length <= 4_000, 'consequence must be 1..4000 chars'),
    remedy: z
      .string()
      .refine((v): boolean => !hasDisallowedFindingControlBytes(v), 'remedy contains disallowed control bytes')
      .transform((v): string => v.trim())
      .refine((v): boolean => v.length >= 1 && v.length <= 4_000, 'remedy must be 1..4000 chars'),
    confidence: reviewConfidenceSchema,
    evidenceTier: reviewEvidenceTierSchema.optional(),
    reproCommand: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'reproCommand must not contain control bytes')
      .transform((v): string => v.trim())
      .refine((v): boolean => v.length >= 1 && v.length <= 1_024, 'reproCommand must be 1..1024 chars')
      .optional(),
    failureTrace: z
      .string()
      .refine(
        (v): boolean => !hasDisallowedFindingControlBytes(v),
        'failureTrace contains disallowed control bytes',
      )
      .transform((v): string => v.trim())
      .refine((v): boolean => v.length >= 1 && v.length <= 8_192, 'failureTrace must be 1..8192 chars')
      .optional(),
    refutationCondition: z
      .string()
      .refine(
        (v): boolean => !hasDisallowedFindingControlBytes(v),
        'refutationCondition contains disallowed control bytes',
      )
      .transform((v): string => v.trim())
      .refine(
        (v): boolean => v.length >= 1 && v.length <= 2_000,
        'refutationCondition must be 1..2000 chars',
      )
      .optional(),
  })
  .transform((data): ReviewFinding => ({
    severity: data.severity,
    category: data.category,
    file: data.file,
    line: data.line,
    problem: data.problem,
    consequence: data.consequence,
    remedy: data.remedy,
    confidence: data.confidence,
    ...(data.evidenceTier === undefined ? {} : { evidenceTier: data.evidenceTier }),
    ...(data.reproCommand === undefined ? {} : { reproCommand: data.reproCommand }),
    ...(data.failureTrace === undefined ? {} : { failureTrace: data.failureTrace }),
    ...(data.refutationCondition === undefined
      ? {}
      : { refutationCondition: data.refutationCondition }),
  }));

/** Strict Zod schema for a validated `PrepushReviewCacheKey`. */
export const prepushReviewCacheKeySchema: z.ZodType<PrepushReviewCacheKey> = z
  .strictObject({
    tenantId: z.string(),
    repo: z.string(),
    baseSha: z.string(),
    treeSha: z.string(),
    reviewerFingerprint: z.string(),
  })
  .superRefine((raw, ctx): void => {
    try {
      normalizePrepushReviewCacheKey(raw);
    } catch (err) {
      ctx.addIssue({
        code: 'custom',
        message: err instanceof Error ? err.message : String(err),
      });
    }
  })
  .transform((raw): PrepushReviewCacheKey => normalizePrepushReviewCacheKey(raw));

const normalizedRepoSlugSchema = z
  .string()
  .refine((v): boolean => !hasControlBytes(v), 'repo must not contain control bytes')
  .transform((v): string => v.trim().toLowerCase())
  .refine((v): boolean => REPO_SLUG_RE.test(v), 'repo must be owner/repo');

const normalizedGitShaSchema = z
  .string()
  .refine((v): boolean => !hasControlBytes(v), 'git SHA must not contain control bytes')
  .transform((v): string => v.trim().toLowerCase())
  .refine((v): boolean => GIT_SHA_40_RE.test(v), 'must be a 40-char hex git SHA');

const normalizedSessionIdSchema = z
  .string()
  .refine((v): boolean => !hasControlBytes(v), 'sessionId must not contain control bytes')
  .transform((v): string => v.trim())
  .refine((v): boolean => v.length >= 1 && v.length <= 256, 'sessionId must be 1..256 chars');

const strictNormalizedSessionIdSchema = z
  .string()
  .refine((v): boolean => !hasControlBytes(v), 'sessionId must not contain control bytes')
  .refine(
    (v): boolean => v === v.trim() && v.length >= 1 && v.length <= 256,
    'sessionId must be normalized 1..256 chars',
  );

const taskContractPathSchema = z
  .string()
  .refine((v): boolean => !hasControlBytes(v), 'ownedPath must not contain control bytes')
  .transform((v): string => v.trim())
  .refine((v): boolean => v.length >= 1 && v.length <= 1_024, 'ownedPath must be 1..1024 chars');

const taskContractStatementSchema = z
  .string()
  .refine(
    (v): boolean => !hasDisallowedFindingControlBytes(v),
    'taskContract entry contains disallowed control bytes',
  )
  .transform((v): string => v.trim())
  .refine((v): boolean => v.length >= 1 && v.length <= 1_000, 'taskContract entry must be 1..1000 chars');

/** Strict Zod schema for a bounded `TaskContract` attached to a `ReviewRequest`. */
export const taskContractSchema: z.ZodType<TaskContract> = z.strictObject({
  ownedPaths: z.array(taskContractPathSchema).max(128),
  invariants: z.array(taskContractStatementSchema).max(64),
  nonGoals: z.array(taskContractStatementSchema).max(64),
  mustRedControls: z.array(taskContractStatementSchema).max(64),
});

/** Strict Zod schema for a `ReviewRequest` passed to a `ReviewerAdapter`. */
export const reviewRequestSchema: z.ZodType<ReviewRequest> = z
  .strictObject({
    repo: normalizedRepoSlugSchema,
    baseSha: normalizedGitShaSchema,
    treeSha: normalizedGitShaSchema,
    round: z.number().int().min(1).max(MAX_INNER_REVIEW_ROUNDS),
    previousTreeSha: normalizedGitShaSchema.optional(),
    carriedFindings: z.array(prepushReviewFindingSchema).max(256).default([]),
    incrementalDiff: z
      .string()
      .refine((v): boolean => !v.includes('\0'), 'incrementalDiff must not contain NUL bytes')
      .max(MAX_DELTA_REVIEW_DIFF_CHARS)
      .optional(),
    touchedPaths: z
      .array(
        z
          .string()
          .refine((v): boolean => !hasControlBytes(v), 'touchedPath must not contain control bytes')
          .transform((v): string => normalizeRepoPath(v))
          .refine((v): boolean => v.length >= 1 && v.length <= 1_024, 'touchedPath must be 1..1024 chars'),
      )
      .max(4_096)
      .optional(),
    fullReview: z.boolean().optional(),
    intent: z
      .string()
      .refine((v): boolean => !hasDisallowedFindingControlBytes(v), 'intent contains disallowed control bytes')
      .transform((v): string => v.trim())
      .refine((v): boolean => v.length >= 1 && v.length <= 4_000, 'intent must be 1..4000 chars')
      .optional(),
    deterministicNbxContext: z
      .string()
      .refine(
        (v): boolean => !hasDisallowedFindingControlBytes(v),
        'deterministicNbxContext contains disallowed control bytes',
      )
      .max(256_000)
      .optional(),
    taskContract: taskContractSchema.optional(),
  })
  .superRefine((data, ctx): void => {
    if (data.round >= 2 && data.previousTreeSha === undefined && data.fullReview !== true) {
      ctx.addIssue({
        code: 'custom',
        path: ['previousTreeSha'],
        message: `Round ${data.round} review request requires previousTreeSha`,
      });
    }
  })
  .transform((data): ReviewRequest => ({
    repo: data.repo,
    baseSha: data.baseSha,
    treeSha: data.treeSha,
    round: data.round,
    carriedFindings: data.carriedFindings,
    ...(data.previousTreeSha === undefined ? {} : { previousTreeSha: data.previousTreeSha }),
    ...(data.incrementalDiff === undefined ? {} : { incrementalDiff: data.incrementalDiff }),
    ...(data.touchedPaths === undefined ? {} : { touchedPaths: data.touchedPaths }),
    ...(data.fullReview === undefined ? {} : { fullReview: data.fullReview }),
    ...(data.intent === undefined ? {} : { intent: data.intent }),
    ...(data.deterministicNbxContext === undefined
      ? {}
      : { deterministicNbxContext: data.deterministicNbxContext }),
    ...(data.taskContract === undefined ? {} : { taskContract: data.taskContract }),
  }));

/** Strict Zod schema for one verification command execution inside `ReviewReceiptV1`. */
export const reviewCheckRunEvidenceSchema: z.ZodType<ReviewCheckRunEvidence> = z
  .strictObject({
    command: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'command must not contain control bytes')
      .transform((v): string => v.trim())
      .refine((v): boolean => v.length >= 1 && v.length <= 1_024, 'command must be 1..1024 chars'),
    exitCode: z.number().int().min(0).max(65_535),
    durationMs: z.number().int().min(0).max(86_400_000).optional(),
  })
  .transform((data): ReviewCheckRunEvidence => ({
    command: data.command,
    exitCode: data.exitCode,
    ...(data.durationMs === undefined ? {} : { durationMs: data.durationMs }),
  }));

/** Strict Zod schema for the reviewer identity block inside `ReviewReceiptV1`. */
export const reviewReceiptReviewerSchema: z.ZodType<ReviewReceiptReviewer> = z.strictObject({
  adapter: reviewAdapterKindSchema,
  model: z
    .string()
    .refine((v): boolean => !hasControlBytes(v), 'model must not contain control bytes')
    .transform((v): string => v.trim())
    .refine((v): boolean => v.length >= 1 && v.length <= 128, 'model must be 1..128 chars'),
  lens: z
    .string()
    .refine((v): boolean => !hasControlBytes(v), 'lens must not contain control bytes')
    .transform((v): string => v.trim())
    .refine((v): boolean => v.length >= 1 && v.length <= 128, 'lens must be 1..128 chars'),
  sessionId: normalizedSessionIdSchema,
});

function validateReceiptFindingEvidenceTiers(
  findings: readonly ReviewFinding[],
  ctx: z.RefinementCtx,
): void {
  for (let idx = 0; idx < findings.length; idx += 1) {
    const finding = findings[idx];
    if (finding === undefined || finding.evidenceTier === undefined) {
      continue;
    }
    if (finding.evidenceTier === 1) {
      const hasRepro = finding.reproCommand !== undefined && finding.reproCommand.length > 0;
      const hasTrace = finding.failureTrace !== undefined && finding.failureTrace.length > 0;
      if (!hasRepro && !hasTrace) {
        ctx.addIssue({
          code: 'custom',
          path: ['findings', idx, 'evidenceTier'],
          message: 'Evidence Tier 1 finding requires reproCommand or failureTrace',
        });
      }
    } else if (finding.evidenceTier === 2 && BLOCKING_SEVERITIES.has(finding.severity)) {
      if (finding.file.length === 0 || finding.file === '.') {
        ctx.addIssue({
          code: 'custom',
          path: ['findings', idx, 'file'],
          message: 'Evidence Tier 2 blocking finding requires a concrete file path',
        });
      }
      if (finding.failureTrace === undefined || finding.failureTrace.length === 0) {
        ctx.addIssue({
          code: 'custom',
          path: ['findings', idx, 'failureTrace'],
          message: 'Evidence Tier 2 blocking finding requires failureTrace',
        });
      }
      if (finding.refutationCondition === undefined || finding.refutationCondition.length === 0) {
        ctx.addIssue({
          code: 'custom',
          path: ['findings', idx, 'refutationCondition'],
          message: 'Evidence Tier 2 blocking finding requires refutationCondition',
        });
      }
    }
  }
}

/** Strict Zod schema for `review-receipt/v1` enforcing non-self-approval, verdict/blockingCount consistency, and typed evidence tiers. */
export const reviewReceiptV1Schema: z.ZodType<ReviewReceiptV1> = z
  .strictObject({
    schema: z.literal(REVIEW_RECEIPT_SCHEMA_VERSION),
    repo: normalizedRepoSlugSchema,
    baseSha: normalizedGitShaSchema,
    headSha: normalizedGitShaSchema,
    treeSha: normalizedGitShaSchema,
    verdict: prepushVerdictOutcomeSchema,
    blockingCount: z.number().int().min(0).max(1_000),
    findings: z.array(prepushReviewFindingSchema).max(256),
    summary: z
      .string()
      .refine((v): boolean => !hasDisallowedFindingControlBytes(v), 'summary contains disallowed control bytes')
      .transform((v): string => v.trim())
      .refine((v): boolean => v.length <= 8_192, 'summary must be <= 8192 chars'),
    checksRun: z.array(reviewCheckRunEvidenceSchema).max(64),
    reviewer: reviewReceiptReviewerSchema,
    authorSessionId: normalizedSessionIdSchema,
  })
  .superRefine((data, ctx): void => {
    if (data.reviewer.sessionId.trim() === data.authorSessionId.trim()) {
      ctx.addIssue({
        code: 'custom',
        path: ['reviewer', 'sessionId'],
        message: 'Self-approval is forbidden: reviewer.sessionId must differ from authorSessionId',
      });
    }
    const computedBlockingCount = countPrepushBlockingFindings(data.findings).blockingCount;
    if (data.blockingCount !== computedBlockingCount) {
      ctx.addIssue({
        code: 'custom',
        path: ['blockingCount'],
        message: `blockingCount (${data.blockingCount}) must equal computed blocking findings count (${computedBlockingCount})`,
      });
    }
    if (data.verdict === 'pass' && data.blockingCount !== 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['verdict'],
        message: "verdict 'pass' requires blockingCount === 0",
      });
    }
    if (data.verdict === 'action_required' && data.blockingCount === 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['verdict'],
        message: "verdict 'action_required' requires blockingCount > 0",
      });
    }
    validateReceiptFindingEvidenceTiers(data.findings, ctx);
  });

const strictSignedCheckRunEvidenceSchema: z.ZodType<ReviewCheckRunEvidence> = z
  .strictObject({
    command: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'command must not contain control bytes')
      .refine(
        (v): boolean => v === v.trim() && v.length >= 1 && v.length <= 1_024,
        'command must be normalized 1..1024 chars',
      ),
    exitCode: z.number().int().min(0).max(65_535),
    durationMs: z.number().int().min(0).max(86_400_000).optional(),
  })
  .transform((data): ReviewCheckRunEvidence => ({
    command: data.command,
    exitCode: data.exitCode,
    ...(data.durationMs === undefined ? {} : { durationMs: data.durationMs }),
  }));

const strictSignedReceiptReviewerSchema: z.ZodType<ReviewReceiptReviewer> = z.strictObject({
  adapter: reviewAdapterKindSchema,
  model: z
    .string()
    .refine((v): boolean => !hasControlBytes(v), 'model must not contain control bytes')
    .refine(
      (v): boolean => v === v.trim() && v.length >= 1 && v.length <= 128,
      'model must be normalized 1..128 chars',
    ),
  lens: z
    .string()
    .refine((v): boolean => !hasControlBytes(v), 'lens must not contain control bytes')
    .refine(
      (v): boolean => v === v.trim() && v.length >= 1 && v.length <= 128,
      'lens must be normalized 1..128 chars',
    ),
  sessionId: strictNormalizedSessionIdSchema,
});

const strictSignedFindingSchema: z.ZodType<ReviewFinding> = z
  .strictObject({
    severity: reviewSeveritySchema,
    category: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'category must not contain control bytes')
      .refine((v): boolean => v === v.trim() && v.length >= 1 && v.length <= 128, 'category must be normalized 1..128 chars'),
    file: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'file must not contain control bytes')
      .refine(
        (v): boolean => v === normalizeRepoPath(v) && v.length >= 1 && v.length <= 1_024,
        'file must be normalized 1..1024 chars',
      ),
    line: z.number().int().min(1).max(1_000_000),
    problem: z
      .string()
      .refine((v): boolean => !hasDisallowedFindingControlBytes(v), 'problem contains disallowed control bytes')
      .refine((v): boolean => v === v.trim() && v.length >= 1 && v.length <= 4_000, 'problem must be normalized 1..4000 chars'),
    consequence: z
      .string()
      .refine(
        (v): boolean => !hasDisallowedFindingControlBytes(v),
        'consequence contains disallowed control bytes',
      )
      .refine((v): boolean => v === v.trim() && v.length >= 1 && v.length <= 4_000, 'consequence must be normalized 1..4000 chars'),
    remedy: z
      .string()
      .refine((v): boolean => !hasDisallowedFindingControlBytes(v), 'remedy contains disallowed control bytes')
      .refine((v): boolean => v === v.trim() && v.length >= 1 && v.length <= 4_000, 'remedy must be normalized 1..4000 chars'),
    confidence: reviewConfidenceSchema,
    evidenceTier: reviewEvidenceTierSchema.optional(),
    reproCommand: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'reproCommand must not contain control bytes')
      .refine(
        (v): boolean => v === v.trim() && v.length >= 1 && v.length <= 1_024,
        'reproCommand must be normalized 1..1024 chars',
      )
      .optional(),
    failureTrace: z
      .string()
      .refine(
        (v): boolean => !hasDisallowedFindingControlBytes(v),
        'failureTrace contains disallowed control bytes',
      )
      .refine(
        (v): boolean => v === v.trim() && v.length >= 1 && v.length <= 8_192,
        'failureTrace must be normalized 1..8192 chars',
      )
      .optional(),
    refutationCondition: z
      .string()
      .refine(
        (v): boolean => !hasDisallowedFindingControlBytes(v),
        'refutationCondition contains disallowed control bytes',
      )
      .refine(
        (v): boolean => v === v.trim() && v.length >= 1 && v.length <= 2_000,
        'refutationCondition must be normalized 1..2000 chars',
      )
      .optional(),
  })
  .transform((data): ReviewFinding => ({
    severity: data.severity,
    category: data.category,
    file: data.file,
    line: data.line,
    problem: data.problem,
    consequence: data.consequence,
    remedy: data.remedy,
    confidence: data.confidence,
    ...(data.evidenceTier === undefined ? {} : { evidenceTier: data.evidenceTier }),
    ...(data.reproCommand === undefined ? {} : { reproCommand: data.reproCommand }),
    ...(data.failureTrace === undefined ? {} : { failureTrace: data.failureTrace }),
    ...(data.refutationCondition === undefined
      ? {}
      : { refutationCondition: data.refutationCondition }),
  }));

const strictSignedReceiptV1Schema: z.ZodType<ReviewReceiptV1> = z
  .strictObject({
    schema: z.literal(REVIEW_RECEIPT_SCHEMA_VERSION),
    repo: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'repo must not contain control bytes')
      .refine((v): boolean => REPO_SLUG_RE.test(v) && v === v.toLowerCase(), 'repo must be normalized owner/repo'),
    baseSha: z.string().regex(/^[0-9a-f]{40}$/, 'baseSha must be lowercase 40-char hex'),
    headSha: z.string().regex(/^[0-9a-f]{40}$/, 'headSha must be lowercase 40-char hex'),
    treeSha: z.string().regex(/^[0-9a-f]{40}$/, 'treeSha must be lowercase 40-char hex'),
    verdict: prepushVerdictOutcomeSchema,
    blockingCount: z.number().int().min(0).max(1_000),
    findings: z.array(strictSignedFindingSchema).max(256),
    summary: z
      .string()
      .refine((v): boolean => !hasDisallowedFindingControlBytes(v), 'summary contains disallowed control bytes')
      .refine((v): boolean => v === v.trim() && v.length <= 8_192, 'summary must be normalized <= 8192 chars'),
    checksRun: z.array(strictSignedCheckRunEvidenceSchema).max(64),
    reviewer: strictSignedReceiptReviewerSchema,
    authorSessionId: strictNormalizedSessionIdSchema,
  })
  .superRefine((data, ctx): void => {
    if (data.reviewer.sessionId === data.authorSessionId) {
      ctx.addIssue({
        code: 'custom',
        path: ['reviewer', 'sessionId'],
        message: 'Self-approval is forbidden: reviewer.sessionId must differ from authorSessionId',
      });
    }
    const computedBlockingCount = countPrepushBlockingFindings(data.findings).blockingCount;
    if (data.blockingCount !== computedBlockingCount) {
      ctx.addIssue({
        code: 'custom',
        path: ['blockingCount'],
        message: `blockingCount (${data.blockingCount}) must equal computed blocking findings count (${computedBlockingCount})`,
      });
    }
    if (data.verdict === 'pass' && data.blockingCount !== 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['verdict'],
        message: "verdict 'pass' requires blockingCount === 0",
      });
    }
    if (data.verdict === 'action_required' && data.blockingCount === 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['verdict'],
        message: "verdict 'action_required' requires blockingCount > 0",
      });
    }
    validateReceiptFindingEvidenceTiers(data.findings, ctx);
  });

const strictNormalizedTouchedPathSchema = z
  .string()
  .refine((v): boolean => !hasControlBytes(v), 'touchedPath must not contain control bytes')
  .refine(
    (v): boolean => v === normalizeRepoPath(v) && v.length >= 1 && v.length <= 1_024,
    'touchedPath must be normalized 1..1024 chars',
  );

const prepushSignedPayloadClaimSchema: z.ZodType<
  PrepushReviewVerdictPayload & { readonly cacheKey: string }
> = z
  .strictObject({
    schemaVersion: z.literal(PREPUSH_ATTESTATION_SCHEMA_VERSION),
    cacheKey: z.string().regex(LOWER_SHA256_64_RE, 'cacheKey must be 64-char lowercase hex'),
    tenantId: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'tenantId must not contain control bytes')
      .refine((v): boolean => v === v.trim() && v.length >= 1 && v.length <= 128, 'tenantId must be normalized 1..128 chars'),
    repo: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'repo must not contain control bytes')
      .refine((v): boolean => REPO_SLUG_RE.test(v) && v === v.toLowerCase(), 'repo must be normalized owner/repo'),
    baseSha: z.string().regex(/^[0-9a-f]{40}$/, 'baseSha must be lowercase 40-char hex'),
    treeSha: z.string().regex(/^[0-9a-f]{40}$/, 'treeSha must be lowercase 40-char hex'),
    reviewerFingerprint: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'reviewerFingerprint must not contain control bytes')
      .refine((v): boolean => REVIEWER_FINGERPRINT_RE.test(v), 'invalid reviewerFingerprint'),
    attestationSource: prepushAttestationSourceSchema,
    isShadow: z.boolean(),
    verdict: prepushVerdictOutcomeSchema,
    blockingCount: z.number().int().min(0).max(1_000),
    findings: z.array(strictSignedFindingSchema).max(256),
    summary: z
      .string()
      .refine((v): boolean => !hasDisallowedFindingControlBytes(v), 'summary contains disallowed control bytes')
      .max(8_192),
    authorSessionId: strictNormalizedSessionIdSchema.optional(),
    reviewerSessionId: strictNormalizedSessionIdSchema.optional(),
    receipt: strictSignedReceiptV1Schema.optional(),
    prDeltaDigest: z
      .string()
      .regex(LOWER_SHA256_64_RE, 'prDeltaDigest must be 64-char lowercase hex')
      .optional(),
    touchedPaths: z.array(strictNormalizedTouchedPathSchema).max(4_096).optional(),
    policyDigest: z
      .string()
      .regex(LOWER_SHA256_64_RE, 'policyDigest must be 64-char lowercase hex')
      .optional(),
    issuedAt: z.iso.datetime({ offset: true }),
    expiresAt: z.iso.datetime({ offset: true }),
  })
  .transform((data): PrepushReviewVerdictPayload & { readonly cacheKey: string } => ({
    schemaVersion: data.schemaVersion,
    cacheKey: data.cacheKey,
    tenantId: data.tenantId,
    repo: data.repo,
    baseSha: data.baseSha,
    treeSha: data.treeSha,
    reviewerFingerprint: data.reviewerFingerprint,
    attestationSource: data.attestationSource,
    isShadow: data.isShadow,
    verdict: data.verdict,
    blockingCount: data.blockingCount,
    findings: data.findings,
    summary: data.summary,
    ...(data.authorSessionId === undefined ? {} : { authorSessionId: data.authorSessionId }),
    ...(data.reviewerSessionId === undefined ? {} : { reviewerSessionId: data.reviewerSessionId }),
    ...(data.receipt === undefined ? {} : { receipt: data.receipt }),
    ...(data.prDeltaDigest === undefined ? {} : { prDeltaDigest: data.prDeltaDigest }),
    ...(data.touchedPaths === undefined ? {} : { touchedPaths: data.touchedPaths }),
    ...(data.policyDigest === undefined ? {} : { policyDigest: data.policyDigest }),
    issuedAt: data.issuedAt,
    expiresAt: data.expiresAt,
  }));

/** Strict Zod schema for a server-signed `PrepushReviewAttestation`. */
export const prepushReviewAttestationSchema: z.ZodType<PrepushReviewAttestation> = z
  .strictObject({
    schemaVersion: z.literal(PREPUSH_ATTESTATION_SCHEMA_VERSION),
    cacheKey: z.string().regex(LOWER_SHA256_64_RE, 'cacheKey must be 64-char lowercase hex'),
    tenantId: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'tenantId must not contain control bytes')
      .refine((v): boolean => v === v.trim() && v.length >= 1 && v.length <= 128, 'tenantId must be normalized 1..128 chars'),
    repo: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'repo must not contain control bytes')
      .refine((v): boolean => REPO_SLUG_RE.test(v) && v === v.toLowerCase(), 'repo must be normalized owner/repo'),
    baseSha: z.string().regex(/^[0-9a-f]{40}$/, 'baseSha must be lowercase 40-char hex'),
    treeSha: z.string().regex(/^[0-9a-f]{40}$/, 'treeSha must be lowercase 40-char hex'),
    reviewerFingerprint: z
      .string()
      .refine((v): boolean => !hasControlBytes(v), 'reviewerFingerprint must not contain control bytes')
      .refine((v): boolean => REVIEWER_FINGERPRINT_RE.test(v), 'invalid reviewerFingerprint'),
    attestationSource: prepushAttestationSourceSchema,
    isShadow: z.boolean(),
    verdict: prepushVerdictOutcomeSchema,
    blockingCount: z.number().int().min(0).max(1_000),
    findings: z.array(strictSignedFindingSchema).max(256),
    summary: z
      .string()
      .refine((v): boolean => !hasDisallowedFindingControlBytes(v), 'summary contains disallowed control bytes')
      .max(8_192),
    authorSessionId: strictNormalizedSessionIdSchema.optional(),
    reviewerSessionId: strictNormalizedSessionIdSchema.optional(),
    receipt: strictSignedReceiptV1Schema.optional(),
    prDeltaDigest: z
      .string()
      .regex(LOWER_SHA256_64_RE, 'prDeltaDigest must be 64-char lowercase hex')
      .optional(),
    touchedPaths: z.array(strictNormalizedTouchedPathSchema).max(4_096).optional(),
    policyDigest: z
      .string()
      .regex(LOWER_SHA256_64_RE, 'policyDigest must be 64-char lowercase hex')
      .optional(),
    revokedAt: z.iso.datetime({ offset: true }).optional(),
    issuedAt: z.iso.datetime({ offset: true }),
    expiresAt: z.iso.datetime({ offset: true }),
    signature: z.string().regex(COMPACT_JWS_RE, 'signature must be a compact HS256 JWS'),
  })
  .transform((data): PrepushReviewAttestation => ({
    schemaVersion: data.schemaVersion,
    cacheKey: data.cacheKey,
    tenantId: data.tenantId,
    repo: data.repo,
    baseSha: data.baseSha,
    treeSha: data.treeSha,
    reviewerFingerprint: data.reviewerFingerprint,
    attestationSource: data.attestationSource,
    isShadow: data.isShadow,
    verdict: data.verdict,
    blockingCount: data.blockingCount,
    findings: data.findings,
    summary: data.summary,
    ...(data.authorSessionId === undefined ? {} : { authorSessionId: data.authorSessionId }),
    ...(data.reviewerSessionId === undefined ? {} : { reviewerSessionId: data.reviewerSessionId }),
    ...(data.receipt === undefined ? {} : { receipt: data.receipt }),
    ...(data.prDeltaDigest === undefined ? {} : { prDeltaDigest: data.prDeltaDigest }),
    ...(data.touchedPaths === undefined ? {} : { touchedPaths: data.touchedPaths }),
    ...(data.policyDigest === undefined ? {} : { policyDigest: data.policyDigest }),
    ...(data.revokedAt === undefined ? {} : { revokedAt: data.revokedAt }),
    issuedAt: data.issuedAt,
    expiresAt: data.expiresAt,
    signature: data.signature,
  }));

/**
 * Computes a deterministic, collision-free reviewer configuration fingerprint so any model,
 * policy, or ruleset change automatically invalidates cached pre-push verdicts.
 */
export function computePrepushReviewerFingerprint(
  params: ComputePrepushReviewerFingerprintParams,
): string {
  const fields: readonly [string, string][] = [
    ['reviewer', params.reviewer],
    ['model', params.model],
    ['policyVersion', params.policyVersion ?? 'v1'],
    ['rulesDigest', params.rulesDigest ?? 'default'],
  ];
  const normalized: string[] = [];
  for (const [label, raw] of fields) {
    if (hasControlBytes(raw)) {
      throw new PermanentFactoryError(`Reviewer fingerprint ${label} must not contain control bytes`);
    }
    const trimmed = raw.trim();
    if (trimmed.length === 0) {
      throw new PermanentFactoryError(`Reviewer fingerprint ${label} must be non-empty`);
    }
    normalized.push(trimmed);
  }
  const capRounds = params.escalationCapRounds ?? REVIEW_ESCALATION_CAP_ROUNDS;
  if (!Number.isSafeInteger(capRounds) || capRounds < 1) {
    throw new PermanentFactoryError('Reviewer fingerprint escalationCapRounds must be a positive integer');
  }

  const hash = crypto.createHash('sha256');
  writeLengthPrefixedParts(hash, [
    PREPUSH_FINGERPRINT_DOMAIN,
    ...normalized,
    String(capRounds),
  ]);
  return `revfp_${hash.digest('hex').slice(0, 32)}`;
}

/** Default server reviewer fingerprint bound to `noodlbox-pr-review`, default model, and current cap. */
export const DEFAULT_PREPUSH_REVIEWER_FINGERPRINT: string = computePrepushReviewerFingerprint({
  reviewer: 'noodlbox-pr-review',
  model: DEFAULT_AGENT_MODEL,
  policyVersion: 'v1',
  escalationCapRounds: REVIEW_ESCALATION_CAP_ROUNDS,
});

/** Derives a domain-separated server-only HMAC signing key from a master control-plane secret. */
export function derivePrepushSigningSecret(masterSecret: string): string {
  if (!isValidSigningSecret(masterSecret)) {
    throw new PermanentFactoryError(
      `Master secret for pre-push review signing must be at least ${MIN_PREPUSH_SIGNING_SECRET_LENGTH} characters without control bytes`,
    );
  }
  return crypto
    .createHmac('sha256', masterSecret)
    .update(PREPUSH_SECRET_DERIVATION_DOMAIN, 'utf8')
    .digest('hex');
}

/**
 * Validates and normalizes a `(tenantId, repo, baseSha, treeSha, reviewerFingerprint)` cache key
 * fail-closed. Control bytes are rejected prior to trimming so trailing `\n`/`\r`/`\0` cannot
 * bypass validation.
 */
export function normalizePrepushReviewCacheKey(raw: PrepushReviewCacheKey): PrepushReviewCacheKey {
  if (
    hasControlBytes(raw.tenantId) ||
    hasControlBytes(raw.repo) ||
    hasControlBytes(raw.baseSha) ||
    hasControlBytes(raw.treeSha) ||
    hasControlBytes(raw.reviewerFingerprint)
  ) {
    throw new PermanentFactoryError('Pre-push review cache key fields must not contain control bytes');
  }

  const tenantId = raw.tenantId.trim();
  if (tenantId.length === 0 || tenantId.length > 128) {
    throw new PermanentFactoryError(
      `Invalid pre-push cache key tenantId '${raw.tenantId}': expected 1..128 chars`,
    );
  }

  const repo = raw.repo.trim().toLowerCase();
  if (!REPO_SLUG_RE.test(repo)) {
    throw new PermanentFactoryError(`Invalid pre-push cache key repo '${raw.repo}': expected owner/repo`);
  }

  const baseSha = raw.baseSha.trim().toLowerCase();
  if (!GIT_SHA_40_RE.test(baseSha)) {
    throw new PermanentFactoryError(
      `Invalid pre-push cache key baseSha '${raw.baseSha}': expected 40-char hex SHA`,
    );
  }

  const treeSha = raw.treeSha.trim().toLowerCase();
  if (!GIT_SHA_40_RE.test(treeSha)) {
    throw new PermanentFactoryError(
      `Invalid pre-push cache key treeSha '${raw.treeSha}': expected 40-char hex SHA`,
    );
  }

  const reviewerFingerprint = raw.reviewerFingerprint.trim();
  if (!REVIEWER_FINGERPRINT_RE.test(reviewerFingerprint)) {
    throw new PermanentFactoryError(
      `Invalid pre-push cache key reviewerFingerprint '${raw.reviewerFingerprint}'`,
    );
  }

  return { tenantId, repo, baseSha, treeSha, reviewerFingerprint };
}

/**
 * Computes a deterministic, rebase-invariant 64-char SHA-256 PR delta digest over sorted
 * `(path, blobSha ?? 'DELETED')` entries using length-prefixed framing. Survives `git rebase`
 * onto a newer `main` whenever the PR's changed file blobs are identical.
 */
export function computePrDeltaDigest(entries: readonly PrDeltaDigestEntry[]): string {
  const seenPaths = new Set<string>();
  const normalizedEntries: { readonly path: string; readonly blobToken: string }[] = [];

  for (const entry of entries) {
    if (hasControlBytes(entry.path)) {
      throw new PermanentFactoryError('PR delta digest path must not contain control bytes');
    }
    const normalizedPath = normalizeRepoPath(entry.path);
    if (normalizedPath.length === 0 || normalizedPath.length > 1_024) {
      throw new PermanentFactoryError(`Invalid PR delta digest path '${entry.path}'`);
    }
    if (seenPaths.has(normalizedPath)) {
      throw new PermanentFactoryError(
        `Duplicate normalized path '${normalizedPath}' in computePrDeltaDigest`,
      );
    }
    seenPaths.add(normalizedPath);

    let blobToken: string;
    if (entry.blobSha === null) {
      blobToken = 'DELETED';
    } else {
      if (hasControlBytes(entry.blobSha)) {
        throw new PermanentFactoryError('PR delta digest blobSha must not contain control bytes');
      }
      const trimmedSha = entry.blobSha.trim().toLowerCase();
      if (!GIT_SHA_40_RE.test(trimmedSha)) {
        throw new PermanentFactoryError(
          `Invalid PR delta digest blobSha '${entry.blobSha}' for '${normalizedPath}': expected 40-char hex SHA or null`,
        );
      }
      blobToken = trimmedSha;
    }

    normalizedEntries.push({ path: normalizedPath, blobToken });
  }

  const sorted = normalizedEntries.toSorted((left, right): number =>
    left.path < right.path ? -1 : left.path > right.path ? 1 : 0,
  );
  const hash = crypto.createHash('sha256');
  const parts: string[] = [PREPUSH_PR_DELTA_DIGEST_DOMAIN, String(sorted.length)];
  for (const item of sorted) {
    parts.push(item.path, item.blobToken);
  }
  writeLengthPrefixedParts(hash, parts);
  return hash.digest('hex');
}

function matchesWildcardSegment(text: string, pattern: string): boolean {
  const parts = pattern.split('*');
  if (parts.length === 1) {
    return text === pattern;
  }
  const first = parts[0] ?? '';
  const last = parts[parts.length - 1] ?? '';
  if (!text.startsWith(first) || !text.endsWith(last)) {
    return false;
  }
  if (first.length + last.length > text.length) {
    return false;
  }
  let cursor = first.length;
  const endLimit = text.length - last.length;
  for (let i = 1; i < parts.length - 1; i += 1) {
    const middle = parts[i] ?? '';
    if (middle.length === 0) {
      continue;
    }
    const idx = text.indexOf(middle, cursor);
    if (idx === -1 || idx + middle.length > endLimit) {
      return false;
    }
    cursor = idx + middle.length;
  }
  return true;
}

function matchesBarrierPattern(normalizedPath: string, rawPattern: string): boolean {
  const lowerPath = normalizedPath.toLowerCase();
  const pattern = normalizeRepoPath(rawPattern).toLowerCase();
  if (pattern.length === 0) {
    return false;
  }
  if (pattern.endsWith('/')) {
    return lowerPath.startsWith(pattern) || lowerPath.includes(`/${pattern}`);
  }
  const hasSlash = pattern.includes('/');
  const hasWildcard = pattern.includes('*');
  if (hasWildcard) {
    if (hasSlash) {
      return matchesWildcardSegment(lowerPath, pattern);
    }
    const lastSlash = lowerPath.lastIndexOf('/');
    const basename = lastSlash === -1 ? lowerPath : lowerPath.slice(lastSlash + 1);
    return (
      matchesWildcardSegment(basename, pattern) || matchesWildcardSegment(lowerPath, pattern)
    );
  }
  if (hasSlash) {
    return lowerPath === pattern;
  }
  return lowerPath === pattern || lowerPath.endsWith(`/${pattern}`);
}

/**
 * Returns the deduplicated normalized subset of `paths` matching any high-risk barrier pattern
 * in `DEFAULT_HIGH_RISK_BARRIER_PATTERNS` plus optional `extraPatterns`.
 */
export function touchesHighRiskBarrierPath(
  paths: readonly string[],
  extraPatterns?: readonly string[],
): readonly string[] {
  const patterns: readonly string[] =
    extraPatterns === undefined || extraPatterns.length === 0
      ? DEFAULT_HIGH_RISK_BARRIER_PATTERNS
      : [...DEFAULT_HIGH_RISK_BARRIER_PATTERNS, ...extraPatterns];
  const matched: string[] = [];
  const seen = new Set<string>();
  for (const rawPath of paths) {
    if (hasControlBytes(rawPath)) {
      throw new PermanentFactoryError('Barrier path candidate must not contain control bytes');
    }
    const normalized = normalizeRepoPath(rawPath);
    if (normalized.length === 0 || seen.has(normalized)) {
      continue;
    }
    for (const pattern of patterns) {
      if (matchesBarrierPattern(normalized, pattern)) {
        seen.add(normalized);
        matched.push(normalized);
        break;
      }
    }
  }
  return matched;
}

/**
 * Pure disjoint-base carryover gate: returns `{ allowed: true }` ONLY when neither the attested PR
 * paths nor the base-drift paths touch any high-risk barrier path AND their normalized path sets
 * are completely disjoint.
 */
export function canCarryOverAttestationAcrossBase(
  params: CarryOverAttestationAcrossBaseParams,
): CarryOverAttestationAcrossBaseResult {
  const normalizedAttested: string[] = [];
  const attestedSet = new Set<string>();
  for (const raw of params.attestedTouchedPaths) {
    if (hasControlBytes(raw)) {
      throw new PermanentFactoryError('attestedTouchedPaths must not contain control bytes');
    }
    const normalized = normalizeRepoPath(raw);
    if (normalized.length > 0 && !attestedSet.has(normalized)) {
      attestedSet.add(normalized);
      normalizedAttested.push(normalized);
    }
  }

  const normalizedDrift: string[] = [];
  const driftSet = new Set<string>();
  for (const raw of params.baseDriftChangedPaths) {
    if (hasControlBytes(raw)) {
      throw new PermanentFactoryError('baseDriftChangedPaths must not contain control bytes');
    }
    const normalized = normalizeRepoPath(raw);
    if (normalized.length > 0 && !driftSet.has(normalized)) {
      driftSet.add(normalized);
      normalizedDrift.push(normalized);
    }
  }

  const prBarriers = touchesHighRiskBarrierPath(normalizedAttested, params.barrierPatterns);
  if (prBarriers.length > 0) {
    return {
      allowed: false,
      reason: `Attested PR touches high-risk barrier path(s): ${prBarriers.slice(0, 5).join(', ')}`,
    };
  }

  const driftBarriers = touchesHighRiskBarrierPath(normalizedDrift, params.barrierPatterns);
  if (driftBarriers.length > 0) {
    return {
      allowed: false,
      reason: `Base drift touches high-risk barrier path(s): ${driftBarriers.slice(0, 5).join(', ')}`,
    };
  }

  const overlapping = normalizedAttested.filter((filePath): boolean => driftSet.has(filePath));
  if (overlapping.length > 0) {
    return {
      allowed: false,
      reason: `Base drift overlaps attested PR path(s): ${overlapping.slice(0, 5).join(', ')}`,
    };
  }

  return { allowed: true };
}

/**
 * Computes the deterministic 64-char SHA-256 cache key ID over a normalized
 * `(tenantId, repo, baseSha, treeSha, reviewerFingerprint)` tuple using length-prefixed framing.
 */
export function computePrepushReviewCacheKeyId(key: PrepushReviewCacheKey): string {
  const normalized = normalizePrepushReviewCacheKey(key);
  const hash = crypto.createHash('sha256');
  writeLengthPrefixedParts(hash, [
    PREPUSH_CACHE_KEY_DOMAIN,
    normalized.tenantId,
    normalized.repo,
    normalized.baseSha,
    normalized.treeSha,
    normalized.reviewerFingerprint,
  ]);
  return hash.digest('hex');
}

function normalizeFindingsList(findings: readonly ReviewFinding[]): readonly ReviewFinding[] {
  return findings.map((finding): ReviewFinding => {
    const parsed = prepushReviewFindingSchema.safeParse(finding);
    if (!parsed.success) {
      const detail = parsed.error.issues
        .slice(0, 4)
        .map((issue): string => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
        .join('; ');
      throw new PermanentFactoryError(`Invalid pre-push review finding: ${detail}`);
    }
    return parsed.data;
  });
}

function assertVerdictInvariants(
  verdict: PrepushVerdictOutcome,
  blockingCount: number,
  findings: readonly ReviewFinding[],
): void {
  if (!Number.isSafeInteger(blockingCount) || blockingCount < 0 || blockingCount > findings.length) {
    throw new PermanentFactoryError(
      `Invalid blockingCount '${String(blockingCount)}' for ${findings.length} finding(s)`,
    );
  }
  const hasBlockerSeverity = findings.some((finding): boolean => finding.severity === 'blocker');
  if (hasBlockerSeverity && (blockingCount === 0 || verdict !== 'action_required')) {
    throw new PermanentFactoryError(
      "Attestation with 'blocker' severity findings must have blockingCount >= 1 and verdict 'action_required'",
    );
  }
  if (verdict === 'pass' && blockingCount !== 0) {
    throw new PermanentFactoryError("Attestation with verdict 'pass' must have blockingCount === 0");
  }
  if (verdict === 'action_required' && blockingCount === 0) {
    throw new PermanentFactoryError(
      "Attestation with verdict 'action_required' must have blockingCount >= 1",
    );
  }
}

function findingsEqual(
  left: readonly ReviewFinding[],
  right: readonly ReviewFinding[],
): boolean {
  if (left.length !== right.length) {
    return false;
  }
  for (let i = 0; i < left.length; i += 1) {
    const a = left[i];
    const b = right[i];
    if (
      a === undefined ||
      b === undefined ||
      a.severity !== b.severity ||
      a.category !== b.category ||
      a.file !== b.file ||
      a.line !== b.line ||
      a.problem !== b.problem ||
      a.consequence !== b.consequence ||
      a.remedy !== b.remedy ||
      a.confidence !== b.confidence ||
      a.evidenceTier !== b.evidenceTier ||
      a.reproCommand !== b.reproCommand ||
      a.failureTrace !== b.failureTrace ||
      a.refutationCondition !== b.refutationCondition
    ) {
      return false;
    }
  }
  return true;
}

function stringArraysEqual(
  left: readonly string[] | undefined,
  right: readonly string[] | undefined,
): boolean {
  if (left === undefined && right === undefined) {
    return true;
  }
  if (left === undefined || right === undefined || left.length !== right.length) {
    return false;
  }
  for (let i = 0; i < left.length; i += 1) {
    if (left[i] !== right[i]) {
      return false;
    }
  }
  return true;
}

function checkRunsEqual(
  left: readonly ReviewCheckRunEvidence[],
  right: readonly ReviewCheckRunEvidence[],
): boolean {
  if (left.length !== right.length) {
    return false;
  }
  for (let i = 0; i < left.length; i += 1) {
    const a = left[i];
    const b = right[i];
    if (
      a === undefined ||
      b === undefined ||
      a.command !== b.command ||
      a.exitCode !== b.exitCode ||
      a.durationMs !== b.durationMs
    ) {
      return false;
    }
  }
  return true;
}

function receiptsEqual(
  left: ReviewReceiptV1 | undefined,
  right: ReviewReceiptV1 | undefined,
): boolean {
  if (left === undefined && right === undefined) {
    return true;
  }
  if (left === undefined || right === undefined) {
    return false;
  }
  return (
    left.schema === right.schema &&
    left.repo === right.repo &&
    left.baseSha === right.baseSha &&
    left.headSha === right.headSha &&
    left.treeSha === right.treeSha &&
    left.verdict === right.verdict &&
    left.blockingCount === right.blockingCount &&
    left.summary === right.summary &&
    left.authorSessionId === right.authorSessionId &&
    left.reviewer.adapter === right.reviewer.adapter &&
    left.reviewer.model === right.reviewer.model &&
    left.reviewer.lens === right.reviewer.lens &&
    left.reviewer.sessionId === right.reviewer.sessionId &&
    findingsEqual(left.findings, right.findings) &&
    checkRunsEqual(left.checksRun, right.checksRun)
  );
}

const FAILOVER_ELIGIBLE_HTTP_STATUSES: ReadonlySet<number> = new Set([402, 429, 502, 503, 504, 529]);
const FAILOVER_ELIGIBLE_ERROR_CODES: ReadonlySet<string> = new Set([
  'BILLING_HARD_LIMIT_REACHED',
  'ECONNREFUSED',
  'ECONNRESET',
  'ENOTFOUND',
  'ETIMEDOUT',
  'INSUFFICIENT_QUOTA',
  'OVERLOADED',
  'QUOTA_EXCEEDED',
  'RATE_LIMIT_EXCEEDED',
  'RESOURCE_EXHAUSTED',
  'SERVICE_UNAVAILABLE',
  'UNAVAILABLE',
]);
const FAILOVER_ELIGIBLE_MESSAGE_RE =
  /\b(402|429|502|503|504|529)\b|quota|billing|rate[- _]?limit|insufficient[- _]?(?:quota|funds|credit)|credit[- _]?balance|payment[- _]?required|resource[- _]?exhausted|service[- _]?unavailable|temporarily[- _]?unavailable|\bunavailable\b|overloaded|capacity/i;

const failoverErrorMetaSchema = z.object({
  status: z.number().optional(),
  statusCode: z.number().optional(),
  code: z.string().optional(),
  cause: z.unknown().optional(),
});

function isFailoverEligibleAdapterErrorInternal(err: unknown, depth: number): boolean {
  if (depth > 4 || err === null || err === undefined) {
    return false;
  }
  if (err instanceof PermanentFactoryError) {
    return false;
  }
  if (err instanceof Error && err.name === 'AbortError') {
    return false;
  }
  if (err instanceof TransientFactoryError) {
    return true;
  }
  if (typeof err === 'string') {
    return FAILOVER_ELIGIBLE_MESSAGE_RE.test(err);
  }
  const meta = failoverErrorMetaSchema.safeParse(err);
  if (meta.success) {
    if (meta.data.status !== undefined && FAILOVER_ELIGIBLE_HTTP_STATUSES.has(meta.data.status)) {
      return true;
    }
    if (
      meta.data.statusCode !== undefined &&
      FAILOVER_ELIGIBLE_HTTP_STATUSES.has(meta.data.statusCode)
    ) {
      return true;
    }
    if (
      meta.data.code !== undefined &&
      FAILOVER_ELIGIBLE_ERROR_CODES.has(meta.data.code.trim().toUpperCase())
    ) {
      return true;
    }
  }
  if (err instanceof Error && FAILOVER_ELIGIBLE_MESSAGE_RE.test(err.message)) {
    return true;
  }
  if (meta.success && meta.data.cause !== undefined) {
    return isFailoverEligibleAdapterErrorInternal(meta.data.cause, depth + 1);
  }
  return false;
}

/**
 * Returns true when an adapter failure indicates provider quota, billing, rate-limit (429),
 * service unavailability (503), or transient transport failure eligible for immediate failover.
 */
export function isFailoverEligibleAdapterError(err: unknown): boolean {
  return isFailoverEligibleAdapterErrorInternal(err, 0);
}

const CONFIDENCE_RANK: Readonly<Record<ReviewFinding['confidence'], number>> = {
  high: 0,
  medium: 1,
  low: 2,
};

function mergeDeduplicatedFindings(
  receipts: readonly ReviewReceiptV1[],
): readonly ReviewFinding[] {
  const byKey = new Map<string, ReviewFinding>();
  for (const receipt of receipts) {
    for (const finding of receipt.findings) {
      const key = `${finding.file}\0${finding.line}\0${finding.category.toLowerCase()}\0${finding.problem.toLowerCase()}`;
      const existing = byKey.get(key);
      if (existing === undefined) {
        byKey.set(key, finding);
        continue;
      }
      const betterSeverity =
        SEVERITY_RANK[finding.severity] < SEVERITY_RANK[existing.severity]
          ? finding.severity
          : existing.severity;
      const betterConfidence =
        CONFIDENCE_RANK[finding.confidence] < CONFIDENCE_RANK[existing.confidence]
          ? finding.confidence
          : existing.confidence;
      const betterEvidenceTier =
        existing.evidenceTier === undefined
          ? finding.evidenceTier
          : finding.evidenceTier === undefined
            ? existing.evidenceTier
            : Math.max(existing.evidenceTier, finding.evidenceTier);
      const mergedEvidenceTier =
        betterEvidenceTier === 0 || betterEvidenceTier === 1 || betterEvidenceTier === 2
          ? betterEvidenceTier
          : undefined;
      const mergedReproCommand = existing.reproCommand ?? finding.reproCommand;
      const mergedFailureTrace = existing.failureTrace ?? finding.failureTrace;
      const mergedRefutationCondition =
        existing.refutationCondition ?? finding.refutationCondition;
      byKey.set(key, {
        ...existing,
        severity: betterSeverity,
        confidence: betterConfidence,
        ...(mergedEvidenceTier === undefined ? {} : { evidenceTier: mergedEvidenceTier }),
        ...(mergedReproCommand === undefined ? {} : { reproCommand: mergedReproCommand }),
        ...(mergedFailureTrace === undefined ? {} : { failureTrace: mergedFailureTrace }),
        ...(mergedRefutationCondition === undefined
          ? {}
          : { refutationCondition: mergedRefutationCondition }),
      });
    }
  }
  return [...byKey.values()];
}

function mergeDeduplicatedCheckRuns(
  receipts: readonly ReviewReceiptV1[],
): readonly ReviewCheckRunEvidence[] {
  const seen = new Set<string>();
  const merged: ReviewCheckRunEvidence[] = [];
  for (const receipt of receipts) {
    for (const check of receipt.checksRun) {
      const key = `${check.command}\0${check.exitCode}`;
      if (seen.has(key)) {
        continue;
      }
      seen.add(key);
      merged.push(check);
    }
  }
  return merged;
}

/**
 * Executes an ordered pool of pluggable `ReviewerAdapter` instances with immediate (`<1s`)
 * failover on quota/billing/429/503/unavailable errors, optional 2-of-N quorum aggregation,
 * and Round 2+ delta-only anti-churn filtering (escalating cleanly when `round > 3`).
 */
export async function runReviewerAdapterPool(
  config: ReviewerAdapterPoolConfig,
  request: ReviewRequest,
  options: { readonly signal?: AbortSignal } = {},
): Promise<ReviewerAdapterPoolResult> {
  if (!Number.isSafeInteger(request.round) || request.round < 1) {
    throw new PermanentFactoryError(`Invalid review round '${String(request.round)}'`);
  }
  if (request.round > MAX_INNER_REVIEW_ROUNDS) {
    throw new PermanentFactoryError(
      `Inner review round ${request.round} exceeds MAX_INNER_REVIEW_ROUNDS (${MAX_INNER_REVIEW_ROUNDS}); escalate to human review`,
    );
  }
  const parsedRequest = reviewRequestSchema.safeParse(request);
  if (!parsedRequest.success) {
    const detail = parsedRequest.error.issues
      .slice(0, 4)
      .map((issue): string => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new PermanentFactoryError(`Invalid ReviewRequest: ${detail}`);
  }
  const validatedRequest = parsedRequest.data;

  const quorumRequired: 1 | 2 = config.quorum ?? 1;
  if (quorumRequired !== 1 && quorumRequired !== 2) {
    throw new PermanentFactoryError(
      `Reviewer adapter pool quorum must be 1 or 2, got '${String(quorumRequired)}'`,
    );
  }
  if (config.adapters.length === 0) {
    throw new PermanentFactoryError('Reviewer adapter pool requires at least one adapter');
  }
  if (config.adapters.length < quorumRequired) {
    throw new PermanentFactoryError(
      `Reviewer adapter pool has ${config.adapters.length} adapter(s) but requires quorum ${quorumRequired}`,
    );
  }

  const attempts: ReviewerAdapterAttempt[] = [];
  const collectedReceipts: ReviewReceiptV1[] = [];

  for (const adapter of config.adapters) {
    if (collectedReceipts.length >= quorumRequired) {
      break;
    }
    if (options.signal?.aborted) {
      throw new PermanentFactoryError('Reviewer adapter pool aborted by caller signal');
    }
    const startedMs = Date.now();
    try {
      const rawReceipt = await adapter.review(validatedRequest, options.signal);
      const parsedReceipt = reviewReceiptV1Schema.safeParse(rawReceipt);
      if (!parsedReceipt.success) {
        const detail = parsedReceipt.error.issues
          .slice(0, 4)
          .map((issue): string => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
          .join('; ');
        throw new PermanentFactoryError(
          `Reviewer adapter '${adapter.id}' returned invalid ReviewReceiptV1: ${detail}`,
        );
      }
      const receipt = parsedReceipt.data;
      if (
        receipt.repo !== validatedRequest.repo ||
        receipt.baseSha !== validatedRequest.baseSha ||
        receipt.treeSha !== validatedRequest.treeSha
      ) {
        throw new PermanentFactoryError(
          `Reviewer adapter '${adapter.id}' receipt does not match requested (repo, baseSha, treeSha)`,
        );
      }
      collectedReceipts.push(receipt);
      attempts.push({
        adapterId: adapter.id,
        kind: adapter.kind,
        ok: true,
        durationMs: Math.max(0, Date.now() - startedMs),
      });
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedMs);
      const errorMessage = err instanceof Error ? err.message : String(err);
      if (options.signal?.aborted) {
        attempts.push({
          adapterId: adapter.id,
          kind: adapter.kind,
          ok: false,
          durationMs,
          failoverTriggered: false,
          errorMessage,
        });
        throw err;
      }
      const failoverTriggered = isFailoverEligibleAdapterError(err);
      attempts.push({
        adapterId: adapter.id,
        kind: adapter.kind,
        ok: false,
        durationMs,
        failoverTriggered,
        errorMessage,
      });
      if (!failoverTriggered) {
        throw err;
      }
    }
  }

  if (collectedReceipts.length < quorumRequired) {
    const failedSummary = attempts
      .filter((attempt): boolean => !attempt.ok)
      .map((attempt): string => `${attempt.adapterId}: ${attempt.errorMessage ?? 'failed'}`)
      .join('; ');
    throw new TransientFactoryError(
      `Reviewer adapter pool could not satisfy quorum ${quorumRequired} (collected ${collectedReceipts.length}): ${failedSummary}`,
    );
  }

  const mergedRawFindings = mergeDeduplicatedFindings(collectedReceipts);
  const carriedKeys = new Set<string>(
    validatedRequest.carriedFindings.map(
      (prior): string => `${prior.file}\0${prior.category.toLowerCase()}`,
    ),
  );

  // Round 2+ anti-churn filtering: newly introduced low/nit findings are downgraded/kept
  // strictly non-blocking (`low` -> `nit`) while carried findings and real regressions stay intact.
  const antiChurnFindings: readonly ReviewFinding[] =
    validatedRequest.round >= 2
      ? mergedRawFindings.map((finding): ReviewFinding => {
          const findingKey = `${finding.file}\0${finding.category.toLowerCase()}`;
          if (!carriedKeys.has(findingKey) && finding.severity === 'low') {
            return { ...finding, severity: 'nit' };
          }
          return finding;
        })
      : mergedRawFindings;

  const blockingSummary = countPrepushBlockingFindings(antiChurnFindings, {
    priorBlockingFindings: validatedRequest.carriedFindings,
    round: validatedRequest.round,
  });

  // Downgrade escalation-capped newly invented `high` findings on Round 3 to non-blocking `low`
  // inside the emitted receipt so the aggregated `ReviewReceiptV1` remains strictly self-consistent.
  const normalizedHeldFindings: readonly ReviewFinding[] = blockingSummary.heldFindings.map(
    (finding): ReviewFinding => ({ ...finding, severity: 'low' }),
  );
  const aggregatedFindings: readonly ReviewFinding[] = [
    ...blockingSummary.blockingFindings,
    ...normalizedHeldFindings,
    ...blockingSummary.nonBlockingFindings,
  ];
  const verdict: PrepushVerdictOutcome =
    blockingSummary.blockingCount === 0 ? 'pass' : 'action_required';

  const primaryReceipt = collectedReceipts[0];
  if (primaryReceipt === undefined) {
    throw new PermanentFactoryError('Reviewer adapter pool collected no primary receipt');
  }
  const mergedSummary =
    collectedReceipts.length === 1
      ? primaryReceipt.summary
      : collectedReceipts
          .map((item): string => `[${item.reviewer.adapter}/${item.reviewer.lens}] ${item.summary}`)
          .join(' | ')
          .slice(0, 8_192);

  const aggregatedReceipt = reviewReceiptV1Schema.parse({
    schema: REVIEW_RECEIPT_SCHEMA_VERSION,
    repo: validatedRequest.repo,
    baseSha: validatedRequest.baseSha,
    headSha: primaryReceipt.headSha,
    treeSha: validatedRequest.treeSha,
    verdict,
    blockingCount: blockingSummary.blockingCount,
    findings: aggregatedFindings,
    summary: mergedSummary,
    checksRun: mergeDeduplicatedCheckRuns(collectedReceipts),
    reviewer: primaryReceipt.reviewer,
    authorSessionId: primaryReceipt.authorSessionId,
  });

  return {
    receipt: aggregatedReceipt,
    receipts: collectedReceipts,
    verdict,
    blockingCount: blockingSummary.blockingCount,
    heldCount: blockingSummary.heldFindings.length,
    findings: aggregatedFindings,
    attempts,
    quorumSatisfied: collectedReceipts.length >= quorumRequired,
    quorumRequired,
  };
}

/**
 * Classifies pre-push findings into blocking, held (by escalation cap), and non-blocking buckets.
 * On Round 3+ (`round - 1 >= REVIEW_ESCALATION_CAP_ROUNDS`), newly invented `high` findings that
 * do not match a prior blocking finding are held as non-blocking notes while `blocker` findings
 * and carried-forward findings continue to block.
 */
export function countPrepushBlockingFindings(
  findings: readonly ReviewFinding[],
  options: {
    readonly priorBlockingFindings?: readonly ReviewFinding[];
    readonly round?: number;
  } = {},
): PrepushBlockingSummary {
  const normalizedFindings = normalizeFindingsList(findings);
  const round = options.round ?? 1;
  if (!Number.isSafeInteger(round) || round < 1) {
    throw new PermanentFactoryError(`Invalid review round '${String(round)}'`);
  }
  const escalationCapped = isReviewEscalationCapped(round - 1);
  const priorKeys = new Set<string>(
    (options.priorBlockingFindings ?? []).map(
      (prior): string => `${normalizeRepoPath(prior.file)}\0${prior.category.trim().toLowerCase()}`,
    ),
  );

  const blockingFindings: ReviewFinding[] = [];
  const heldFindings: ReviewFinding[] = [];
  const nonBlockingFindings: ReviewFinding[] = [];

  for (const finding of normalizedFindings) {
    if (!BLOCKING_SEVERITIES.has(finding.severity)) {
      nonBlockingFindings.push(finding);
      continue;
    }
    if (!escalationCapped || finding.severity === 'blocker') {
      blockingFindings.push(finding);
      continue;
    }
    const key = `${finding.file}\0${finding.category.toLowerCase()}`;
    if (priorKeys.has(key)) {
      blockingFindings.push(finding);
    } else {
      heldFindings.push(finding);
    }
  }

  return {
    blockingFindings,
    heldFindings,
    nonBlockingFindings,
    blockingCount: blockingFindings.length,
    escalationCapped,
  };
}

/**
 * Produces a server-signed `jose` `SignJWT` (`HS256`) `PrepushReviewAttestation` over the
 * canonical `(tenantId, repo, baseSha, treeSha, reviewerFingerprint, verdict, blockingCount,
 * findings, summary, issuedAt, expiresAt)` payload. Fails closed on invalid inputs, weak secrets,
 * or inconsistent verdict invariants.
 */
export async function signPrepushReviewVerdict(
  params: SignPrepushReviewVerdictParams,
): Promise<PrepushReviewAttestation> {
  if (!isValidSigningSecret(params.secret)) {
    throw new PermanentFactoryError(
      `Pre-push attestation signing secret must be at least ${MIN_PREPUSH_SIGNING_SECRET_LENGTH} characters without control bytes`,
    );
  }
  const key = normalizePrepushReviewCacheKey({
    tenantId: params.tenantId,
    repo: params.repo,
    baseSha: params.baseSha,
    treeSha: params.treeSha,
    reviewerFingerprint: params.reviewerFingerprint,
  });
  const findings = normalizeFindingsList(params.findings);
  assertVerdictInvariants(params.verdict, params.blockingCount, findings);

  const summary = (params.summary ?? '').trim();
  if (hasDisallowedFindingControlBytes(summary) || summary.length > 8_192) {
    throw new PermanentFactoryError('Pre-push review summary contains disallowed characters or exceeds 8192 chars');
  }

  const effectiveNowMs = params.nowMs ?? Date.now();
  if (!Number.isFinite(effectiveNowMs)) {
    throw new PermanentFactoryError('Invalid nowMs timestamp');
  }
  const issuedAt = params.issuedAt ?? new Date(effectiveNowMs).toISOString();
  const issuedAtMs = Date.parse(issuedAt);
  if (!Number.isFinite(issuedAtMs)) {
    throw new PermanentFactoryError(`Invalid issuedAt timestamp '${issuedAt}'`);
  }

  const ttlMs = params.ttlMs ?? DEFAULT_PREPUSH_CACHE_TTL_MS;
  if (
    params.expiresAt === undefined &&
    (!Number.isSafeInteger(ttlMs) || ttlMs < MIN_PREPUSH_CACHE_TTL_MS || ttlMs > MAX_PREPUSH_CACHE_TTL_MS)
  ) {
    throw new PermanentFactoryError(
      `Pre-push cache TTL must be an integer between ${MIN_PREPUSH_CACHE_TTL_MS}ms and ${MAX_PREPUSH_CACHE_TTL_MS}ms`,
    );
  }
  const expiresAt = params.expiresAt ?? new Date(issuedAtMs + ttlMs).toISOString();
  const expiresAtMs = Date.parse(expiresAt);
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= issuedAtMs) {
    throw new PermanentFactoryError(
      `Pre-push attestation expiresAt ('${expiresAt}') must be strictly after issuedAt ('${issuedAt}')`,
    );
  }

  const rawAttestationSource =
    params.attestationSource ?? (params.receipt !== undefined ? 'byo_submission' : 'native');
  const parsedSource = prepushAttestationSourceSchema.safeParse(rawAttestationSource);
  if (!parsedSource.success) {
    throw new PermanentFactoryError(
      `Invalid pre-push attestationSource '${String(rawAttestationSource)}'`,
    );
  }
  const attestationSource = parsedSource.data;

  let normalizedReceipt: ReviewReceiptV1 | undefined;
  if (params.receipt !== undefined) {
    const parsedReceipt = reviewReceiptV1Schema.safeParse(params.receipt);
    if (!parsedReceipt.success) {
      const detail = parsedReceipt.error.issues
        .slice(0, 4)
        .map((issue): string => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
        .join('; ');
      throw new PermanentFactoryError(`Invalid pre-push review receipt: ${detail}`);
    }
    normalizedReceipt = parsedReceipt.data;
    if (
      normalizedReceipt.repo !== key.repo ||
      normalizedReceipt.baseSha !== key.baseSha ||
      normalizedReceipt.treeSha !== key.treeSha ||
      normalizedReceipt.verdict !== params.verdict ||
      normalizedReceipt.blockingCount !== params.blockingCount
    ) {
      throw new PermanentFactoryError(
        'Pre-push review receipt does not match attestation repo/baseSha/treeSha/verdict/blockingCount',
      );
    }
  }

  let normalizedAuthorSessionId: string | undefined;
  if (params.authorSessionId !== undefined) {
    const parsedAuthor = normalizedSessionIdSchema.safeParse(params.authorSessionId);
    if (!parsedAuthor.success) {
      throw new PermanentFactoryError('Invalid pre-push attestation authorSessionId');
    }
    normalizedAuthorSessionId = parsedAuthor.data;
  }
  let normalizedReviewerSessionId: string | undefined;
  if (params.reviewerSessionId !== undefined) {
    const parsedReviewer = normalizedSessionIdSchema.safeParse(params.reviewerSessionId);
    if (!parsedReviewer.success) {
      throw new PermanentFactoryError('Invalid pre-push attestation reviewerSessionId');
    }
    normalizedReviewerSessionId = parsedReviewer.data;
  }

  if (normalizedReceipt !== undefined) {
    if (
      normalizedAuthorSessionId !== undefined &&
      normalizedAuthorSessionId !== normalizedReceipt.authorSessionId
    ) {
      throw new PermanentFactoryError(
        'Pre-push attestation authorSessionId does not match receipt.authorSessionId',
      );
    }
    if (
      normalizedReviewerSessionId !== undefined &&
      normalizedReviewerSessionId !== normalizedReceipt.reviewer.sessionId
    ) {
      throw new PermanentFactoryError(
        'Pre-push attestation reviewerSessionId does not match receipt.reviewer.sessionId',
      );
    }
    normalizedAuthorSessionId = normalizedReceipt.authorSessionId;
    normalizedReviewerSessionId = normalizedReceipt.reviewer.sessionId;
  }

  if (
    normalizedAuthorSessionId !== undefined &&
    normalizedReviewerSessionId !== undefined &&
    normalizedAuthorSessionId === normalizedReviewerSessionId
  ) {
    throw new PermanentFactoryError(
      'Self-approval is forbidden: reviewerSessionId must differ from authorSessionId',
    );
  }

  let normalizedPrDeltaDigest: string | undefined;
  if (params.prDeltaDigest !== undefined) {
    if (hasControlBytes(params.prDeltaDigest)) {
      throw new PermanentFactoryError('Pre-push prDeltaDigest must not contain control bytes');
    }
    const candidateDigest = params.prDeltaDigest.trim().toLowerCase();
    if (!LOWER_SHA256_64_RE.test(candidateDigest)) {
      throw new PermanentFactoryError(
        `Invalid pre-push prDeltaDigest '${params.prDeltaDigest}': expected 64-char hex`,
      );
    }
    normalizedPrDeltaDigest = candidateDigest;
  }

  let normalizedPolicyDigest: string | undefined;
  if (params.policyDigest !== undefined) {
    if (hasControlBytes(params.policyDigest)) {
      throw new PermanentFactoryError('Pre-push policyDigest must not contain control bytes');
    }
    const candidateDigest = params.policyDigest.trim().toLowerCase();
    if (!LOWER_SHA256_64_RE.test(candidateDigest)) {
      throw new PermanentFactoryError(
        `Invalid pre-push policyDigest '${params.policyDigest}': expected 64-char hex`,
      );
    }
    normalizedPolicyDigest = candidateDigest;
  }

  let normalizedTouchedPaths: readonly string[] | undefined;
  if (params.touchedPaths !== undefined) {
    if (params.touchedPaths.length > 4_096) {
      throw new PermanentFactoryError('Pre-push touchedPaths exceeds 4096 entries');
    }
    const seenTouched = new Set<string>();
    const pathsList: string[] = [];
    for (const rawPath of params.touchedPaths) {
      if (hasControlBytes(rawPath)) {
        throw new PermanentFactoryError('Pre-push touchedPaths must not contain control bytes');
      }
      const normalized = normalizeRepoPath(rawPath);
      if (normalized.length === 0 || normalized.length > 1_024) {
        throw new PermanentFactoryError(`Invalid pre-push touchedPath '${rawPath}'`);
      }
      if (!seenTouched.has(normalized)) {
        seenTouched.add(normalized);
        pathsList.push(normalized);
      }
    }
    normalizedTouchedPaths = pathsList.toSorted((a, b): number => (a < b ? -1 : a > b ? 1 : 0));
  }

  const payload: PrepushReviewVerdictPayload = {
    schemaVersion: PREPUSH_ATTESTATION_SCHEMA_VERSION,
    tenantId: key.tenantId,
    repo: key.repo,
    baseSha: key.baseSha,
    treeSha: key.treeSha,
    reviewerFingerprint: key.reviewerFingerprint,
    attestationSource,
    isShadow: params.isShadow ?? false,
    verdict: params.verdict,
    blockingCount: params.blockingCount,
    findings,
    summary,
    ...(normalizedAuthorSessionId === undefined
      ? {}
      : { authorSessionId: normalizedAuthorSessionId }),
    ...(normalizedReviewerSessionId === undefined
      ? {}
      : { reviewerSessionId: normalizedReviewerSessionId }),
    ...(normalizedReceipt === undefined ? {} : { receipt: normalizedReceipt }),
    ...(normalizedPrDeltaDigest === undefined ? {} : { prDeltaDigest: normalizedPrDeltaDigest }),
    ...(normalizedTouchedPaths === undefined ? {} : { touchedPaths: normalizedTouchedPaths }),
    ...(normalizedPolicyDigest === undefined ? {} : { policyDigest: normalizedPolicyDigest }),
    issuedAt,
    expiresAt,
  };
  const cacheKey = computePrepushReviewCacheKeyId(key);
  const jwtKey = derivePrepushJwtKey(params.secret);
  const signature = await new SignJWT({
    att: {
      ...payload,
      cacheKey,
    },
  })
    .setProtectedHeader({
      alg: 'HS256',
      kid: PREPUSH_JWT_KEY_ID,
      typ: PREPUSH_JWT_TYP,
      tid: key.tenantId,
    })
    .setIssuedAt(Math.floor(issuedAtMs / 1_000))
    .setNotBefore(Math.floor(issuedAtMs / 1_000))
    .setExpirationTime(Math.ceil(expiresAtMs / 1_000))
    .sign(jwtKey);

  return {
    ...payload,
    cacheKey,
    signature,
  };
}

/**
 * Verifies a `PrepushReviewAttestation` via `jose` `jwtVerify` (`HS256`), checking schema
 * structure, tenant-isolated cache-key integrity, verdict invariants, signed payload equality,
 * and millisecond TTL bounds.
 */
export async function verifyPrepushReviewAttestation(
  attestation: PrepushReviewAttestation,
  secret: string,
  nowMs: number = Date.now(),
): Promise<VerifyPrepushAttestationResult> {
  if (!isValidSigningSecret(secret)) {
    return { valid: false, reason: 'invalid_secret' };
  }
  if (!Number.isFinite(nowMs)) {
    return { valid: false, reason: 'invalid_attestation' };
  }
  const parsed = prepushReviewAttestationSchema.safeParse(attestation);
  if (!parsed.success) {
    return { valid: false, reason: 'invalid_attestation' };
  }
  const candidate = parsed.data;

  try {
    assertVerdictInvariants(candidate.verdict, candidate.blockingCount, candidate.findings);
  } catch {
    return { valid: false, reason: 'invalid_attestation' };
  }

  if (
    candidate.authorSessionId !== undefined &&
    candidate.reviewerSessionId !== undefined &&
    candidate.authorSessionId === candidate.reviewerSessionId
  ) {
    return { valid: false, reason: 'invalid_attestation' };
  }
  if (candidate.receipt !== undefined) {
    if (
      candidate.receipt.repo !== candidate.repo ||
      candidate.receipt.baseSha !== candidate.baseSha ||
      candidate.receipt.treeSha !== candidate.treeSha ||
      candidate.receipt.verdict !== candidate.verdict ||
      candidate.receipt.blockingCount !== candidate.blockingCount
    ) {
      return { valid: false, reason: 'invalid_attestation' };
    }
    if (
      candidate.authorSessionId !== undefined &&
      candidate.authorSessionId !== candidate.receipt.authorSessionId
    ) {
      return { valid: false, reason: 'invalid_attestation' };
    }
    if (
      candidate.reviewerSessionId !== undefined &&
      candidate.reviewerSessionId !== candidate.receipt.reviewer.sessionId
    ) {
      return { valid: false, reason: 'invalid_attestation' };
    }
  }

  const expectedCacheKey = computePrepushReviewCacheKeyId({
    tenantId: candidate.tenantId,
    repo: candidate.repo,
    baseSha: candidate.baseSha,
    treeSha: candidate.treeSha,
    reviewerFingerprint: candidate.reviewerFingerprint,
  });
  if (candidate.cacheKey !== expectedCacheKey) {
    return { valid: false, reason: 'invalid_attestation' };
  }

  const issuedAtMs = Date.parse(candidate.issuedAt);
  const expiresAtMs = Date.parse(candidate.expiresAt);
  if (!Number.isFinite(issuedAtMs) || !Number.isFinite(expiresAtMs) || expiresAtMs <= issuedAtMs) {
    return { valid: false, reason: 'invalid_attestation' };
  }

  const jwtKey = derivePrepushJwtKey(secret);
  // Evaluate JWS cryptographic signature at a midpoint inside [issuedAt, expiresAt] so
  // cryptographic tampering always returns 'invalid_signature' before time-window checks
  // return 'not_yet_valid' or 'expired'.
  const verifyTimestampMs = Math.floor((issuedAtMs + expiresAtMs) / 2);
  let verifiedPayload: Record<string, unknown>;
  let protectedHeader: Record<string, unknown>;
  try {
    const verified = await jwtVerify(candidate.signature, jwtKey, {
      algorithms: ['HS256'],
      typ: PREPUSH_JWT_TYP,
      currentDate: new Date(verifyTimestampMs),
    });
    verifiedPayload = verified.payload;
    protectedHeader = verified.protectedHeader;
  } catch (err) {
    if (err instanceof joseErrors.JWTExpired) {
      return { valid: false, reason: 'expired' };
    }
    return { valid: false, reason: 'invalid_signature' };
  }

  if (protectedHeader['tid'] !== candidate.tenantId) {
    return { valid: false, reason: 'invalid_signature' };
  }

  const signedClaim = prepushSignedPayloadClaimSchema.safeParse(verifiedPayload['att']);
  if (!signedClaim.success) {
    return { valid: false, reason: 'invalid_signature' };
  }
  const signed = signedClaim.data;
  if (
    signed.schemaVersion !== candidate.schemaVersion ||
    signed.cacheKey !== candidate.cacheKey ||
    signed.tenantId !== candidate.tenantId ||
    signed.repo !== candidate.repo ||
    signed.baseSha !== candidate.baseSha ||
    signed.treeSha !== candidate.treeSha ||
    signed.reviewerFingerprint !== candidate.reviewerFingerprint ||
    signed.attestationSource !== candidate.attestationSource ||
    signed.isShadow !== candidate.isShadow ||
    signed.verdict !== candidate.verdict ||
    signed.blockingCount !== candidate.blockingCount ||
    signed.summary !== candidate.summary ||
    signed.authorSessionId !== candidate.authorSessionId ||
    signed.reviewerSessionId !== candidate.reviewerSessionId ||
    signed.prDeltaDigest !== candidate.prDeltaDigest ||
    signed.policyDigest !== candidate.policyDigest ||
    signed.issuedAt !== candidate.issuedAt ||
    signed.expiresAt !== candidate.expiresAt ||
    !stringArraysEqual(signed.touchedPaths, candidate.touchedPaths) ||
    !findingsEqual(signed.findings, candidate.findings) ||
    !receiptsEqual(signed.receipt, candidate.receipt)
  ) {
    return { valid: false, reason: 'invalid_signature' };
  }

  if (candidate.revokedAt !== undefined) {
    return { valid: false, reason: 'revoked' };
  }

  if (nowMs < issuedAtMs) {
    return { valid: false, reason: 'not_yet_valid' };
  }
  if (nowMs >= expiresAtMs) {
    return { valid: false, reason: 'expired' };
  }

  return { valid: true, attestation: candidate };
}

/**
 * Bounded in-memory LRU/TTL cache storing server-signed `PrepushReviewAttestation` records
 * keyed by deterministic `(tenantId, repo, baseSha, treeSha, reviewerFingerprint)` cache keys.
 */
export class PrepushReviewCache implements PrepushReviewCacheStore {
  private readonly entries = new Map<string, PrepushReviewAttestation>();
  private readonly maxEntries: number;
  private readonly defaultTtlMs: number;
  private readonly nowClock: (() => number) | undefined;

  constructor(options: PrepushReviewCacheOptions = {}) {
    const maxEntries = options.maxEntries ?? DEFAULT_PREPUSH_CACHE_MAX_ENTRIES;
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) {
      throw new PermanentFactoryError(
        `PrepushReviewCache maxEntries must be an integer >= 1, got '${String(maxEntries)}'`,
      );
    }
    const defaultTtlMs = options.defaultTtlMs ?? DEFAULT_PREPUSH_CACHE_TTL_MS;
    if (
      !Number.isSafeInteger(defaultTtlMs) ||
      defaultTtlMs < MIN_PREPUSH_CACHE_TTL_MS ||
      defaultTtlMs > MAX_PREPUSH_CACHE_TTL_MS
    ) {
      throw new PermanentFactoryError(
        `PrepushReviewCache defaultTtlMs must be an integer between ${MIN_PREPUSH_CACHE_TTL_MS} and ${MAX_PREPUSH_CACHE_TTL_MS}`,
      );
    }
    this.maxEntries = maxEntries;
    this.defaultTtlMs = defaultTtlMs;
    this.nowClock = options.now;
  }

  get configuredDefaultTtlMs(): number {
    return this.defaultTtlMs;
  }

  get size(): number {
    return this.entries.size;
  }

  private resolveNowMs(explicitNowMs: number | undefined): number {
    const effective = explicitNowMs ?? this.nowClock?.() ?? Date.now();
    if (!Number.isFinite(effective)) {
      throw new PermanentFactoryError(`Invalid nowMs timestamp '${String(effective)}'`);
    }
    return effective;
  }

  async get(
    tenantId: string,
    cacheKey: string,
    nowMs?: number,
  ): Promise<PrepushReviewAttestation | undefined> {
    const effectiveNow = this.resolveNowMs(nowMs);
    const normalizedTenantId = tenantId.trim();
    const existing = this.entries.get(cacheKey);
    if (
      existing === undefined ||
      existing.tenantId !== normalizedTenantId ||
      existing.revokedAt !== undefined
    ) {
      return undefined;
    }
    const expiresAtMs = Date.parse(existing.expiresAt);
    if (!Number.isFinite(expiresAtMs) || effectiveNow >= expiresAtMs) {
      this.entries.delete(cacheKey);
      return undefined;
    }
    // Promote accessed entry to MRU tail.
    this.entries.delete(cacheKey);
    this.entries.set(cacheKey, existing);
    return existing;
  }

  async findLatestByTree(
    params: FindLatestPrepushAttestationParams,
  ): Promise<PrepushReviewAttestation | undefined> {
    const normalizedTenantId = params.tenantId.trim();
    const normalizedRepo = params.repo.trim().toLowerCase();
    const normalizedBaseSha = params.baseSha.trim().toLowerCase();
    const normalizedTreeSha = params.treeSha.trim().toLowerCase();
    if (
      normalizedTenantId.length === 0 ||
      !REPO_SLUG_RE.test(normalizedRepo) ||
      !GIT_SHA_40_RE.test(normalizedBaseSha) ||
      !GIT_SHA_40_RE.test(normalizedTreeSha)
    ) {
      return undefined;
    }
    const allowedSourceSet =
      params.allowedSources === undefined ? undefined : new Set(params.allowedSources);
    if (allowedSourceSet !== undefined && allowedSourceSet.size === 0) {
      return undefined;
    }

    const effectiveNow = this.resolveNowMs(params.nowMs);
    let best: PrepushReviewAttestation | undefined;
    let bestExpiresAtMs = Number.NEGATIVE_INFINITY;
    let bestIssuedAtMs = Number.NEGATIVE_INFINITY;

    for (const [key, entry] of this.entries.entries()) {
      const expiresAtMs = Date.parse(entry.expiresAt);
      if (!Number.isFinite(expiresAtMs) || effectiveNow >= expiresAtMs) {
        this.entries.delete(key);
        continue;
      }
      if (
        entry.revokedAt !== undefined ||
        entry.tenantId !== normalizedTenantId ||
        entry.repo !== normalizedRepo ||
        entry.baseSha !== normalizedBaseSha ||
        entry.treeSha !== normalizedTreeSha
      ) {
        continue;
      }
      if (allowedSourceSet !== undefined && !allowedSourceSet.has(entry.attestationSource)) {
        continue;
      }
      if (params.includeShadow !== true && entry.isShadow) {
        continue;
      }
      const issuedAtMs = Date.parse(entry.issuedAt);
      if (
        expiresAtMs > bestExpiresAtMs ||
        (expiresAtMs === bestExpiresAtMs && issuedAtMs > bestIssuedAtMs)
      ) {
        best = entry;
        bestExpiresAtMs = expiresAtMs;
        bestIssuedAtMs = issuedAtMs;
      }
    }

    return best;
  }

  async findLatestByDeltaDigest(
    params: FindLatestPrepushByDeltaDigestParams,
  ): Promise<PrepushReviewAttestation | undefined> {
    const normalizedTenantId = params.tenantId.trim();
    const normalizedRepo = params.repo.trim().toLowerCase();
    const normalizedDigest = params.prDeltaDigest.trim().toLowerCase();
    const normalizedPolicyDigest =
      params.policyDigest === undefined ? undefined : params.policyDigest.trim().toLowerCase();
    if (
      normalizedTenantId.length === 0 ||
      !REPO_SLUG_RE.test(normalizedRepo) ||
      !LOWER_SHA256_64_RE.test(normalizedDigest) ||
      (normalizedPolicyDigest !== undefined && !LOWER_SHA256_64_RE.test(normalizedPolicyDigest))
    ) {
      return undefined;
    }
    const allowedSourceSet =
      params.allowedSources === undefined ? undefined : new Set(params.allowedSources);
    if (allowedSourceSet !== undefined && allowedSourceSet.size === 0) {
      return undefined;
    }

    const effectiveNow = this.resolveNowMs(params.nowMs);
    let best: PrepushReviewAttestation | undefined;
    let bestExpiresAtMs = Number.NEGATIVE_INFINITY;
    let bestIssuedAtMs = Number.NEGATIVE_INFINITY;

    for (const [key, entry] of this.entries.entries()) {
      const expiresAtMs = Date.parse(entry.expiresAt);
      if (!Number.isFinite(expiresAtMs) || effectiveNow >= expiresAtMs) {
        this.entries.delete(key);
        continue;
      }
      if (
        entry.revokedAt !== undefined ||
        entry.tenantId !== normalizedTenantId ||
        entry.repo !== normalizedRepo ||
        entry.prDeltaDigest !== normalizedDigest
      ) {
        continue;
      }
      if (
        normalizedPolicyDigest !== undefined &&
        entry.policyDigest !== normalizedPolicyDigest
      ) {
        continue;
      }
      if (allowedSourceSet !== undefined && !allowedSourceSet.has(entry.attestationSource)) {
        continue;
      }
      if (params.includeShadow !== true && entry.isShadow) {
        continue;
      }
      const issuedAtMs = Date.parse(entry.issuedAt);
      if (
        expiresAtMs > bestExpiresAtMs ||
        (expiresAtMs === bestExpiresAtMs && issuedAtMs > bestIssuedAtMs)
      ) {
        best = entry;
        bestExpiresAtMs = expiresAtMs;
        bestIssuedAtMs = issuedAtMs;
      }
    }

    return best;
  }

  async listByTenant(
    params: ListPrepushAttestationsByTenantParams,
  ): Promise<readonly PrepushReviewAttestation[]> {
    const normalizedTenantId = params.tenantId.trim();
    if (normalizedTenantId.length === 0) {
      return [];
    }
    if (params.allowedRepos !== undefined && params.allowedRepos.length === 0) {
      return [];
    }
    const normalizedRepo =
      params.repo === undefined ? undefined : params.repo.trim().toLowerCase();
    if (normalizedRepo !== undefined && !REPO_SLUG_RE.test(normalizedRepo)) {
      return [];
    }
    const rawLimit = params.limit ?? 50;
    const limit = Number.isFinite(rawLimit)
      ? Math.max(1, Math.min(200, Math.trunc(rawLimit)))
      : 50;
    const includeShadow = params.includeShadow === true;
    const includeRevoked = params.includeRevoked === true;
    const includeExpired = params.includeExpired !== false;
    const effectiveNow = this.resolveNowMs(params.nowMs);

    const matched: PrepushReviewAttestation[] = [];
    for (const entry of this.entries.values()) {
      if (entry.tenantId !== normalizedTenantId) {
        continue;
      }
      if (normalizedRepo !== undefined && entry.repo !== normalizedRepo) {
        continue;
      }
      if (params.verdict !== undefined && entry.verdict !== params.verdict) {
        continue;
      }
      if (
        params.attestationSource !== undefined &&
        entry.attestationSource !== params.attestationSource
      ) {
        continue;
      }
      if (!matchesPrepushAllowedRepos(entry.repo, params.allowedRepos)) {
        continue;
      }
      if (!includeShadow && entry.isShadow) {
        continue;
      }
      if (!includeRevoked && entry.revokedAt !== undefined) {
        continue;
      }
      if (!includeExpired) {
        const expiresAtMs = Date.parse(entry.expiresAt);
        if (!Number.isFinite(expiresAtMs) || effectiveNow >= expiresAtMs) {
          continue;
        }
      }
      matched.push(entry);
    }

    matched.sort((left, right): number => {
      const issuedDiff = Date.parse(right.issuedAt) - Date.parse(left.issuedAt);
      if (issuedDiff !== 0) {
        return issuedDiff;
      }
      return right.cacheKey < left.cacheKey ? -1 : right.cacheKey > left.cacheKey ? 1 : 0;
    });
    return matched.slice(0, limit);
  }

  async summarize24h(
    params: SummarizePrepushAttestations24hParams,
  ): Promise<PrepushReviewSummary24h> {
    const normalizedTenantId = params.tenantId.trim();
    if (
      normalizedTenantId.length === 0 ||
      (params.allowedRepos !== undefined && params.allowedRepos.length === 0)
    ) {
      return { passed24h: 0, blocked24h: 0, byoCount24h: 0, nativeCount24h: 0 };
    }
    const effectiveNow = this.resolveNowMs(params.nowMs);
    const since24hMs = effectiveNow - 24 * 60 * 60 * 1_000;
    let passed24h = 0;
    let blocked24h = 0;
    let byoCount24h = 0;
    let nativeCount24h = 0;

    for (const entry of this.entries.values()) {
      if (
        entry.tenantId !== normalizedTenantId ||
        entry.isShadow ||
        entry.revokedAt !== undefined
      ) {
        continue;
      }
      if (!matchesPrepushAllowedRepos(entry.repo, params.allowedRepos)) {
        continue;
      }
      const issuedAtMs = Date.parse(entry.issuedAt);
      if (!Number.isFinite(issuedAtMs) || issuedAtMs < since24hMs) {
        continue;
      }
      if (entry.verdict === 'pass') {
        passed24h += 1;
      } else {
        blocked24h += 1;
      }
      if (entry.attestationSource === 'byo_submission') {
        byoCount24h += 1;
      } else {
        nativeCount24h += 1;
      }
    }

    return { passed24h, blocked24h, byoCount24h, nativeCount24h };
  }

  async set(attestation: PrepushReviewAttestation, nowMs?: number): Promise<void> {
    const parsed = prepushReviewAttestationSchema.safeParse(attestation);
    if (!parsed.success) {
      throw new PermanentFactoryError('Refusing to cache invalid PrepushReviewAttestation');
    }
    const validEntry = parsed.data;
    const expectedKey = computePrepushReviewCacheKeyId({
      tenantId: validEntry.tenantId,
      repo: validEntry.repo,
      baseSha: validEntry.baseSha,
      treeSha: validEntry.treeSha,
      reviewerFingerprint: validEntry.reviewerFingerprint,
    });
    if (validEntry.cacheKey !== expectedKey) {
      throw new PermanentFactoryError('Refusing to cache PrepushReviewAttestation with mismatched cacheKey');
    }

    const effectiveNow = this.resolveNowMs(nowMs);
    const existing = this.entries.get(validEntry.cacheKey);
    if (existing !== undefined && existing.revokedAt !== undefined) {
      return;
    }
    const expiresAtMs = Date.parse(validEntry.expiresAt);
    if (!Number.isFinite(expiresAtMs) || effectiveNow >= expiresAtMs) {
      this.entries.delete(validEntry.cacheKey);
      return;
    }

    if (existing !== undefined) {
      this.entries.delete(validEntry.cacheKey);
    }
    this.entries.set(validEntry.cacheKey, validEntry);

    while (this.entries.size > this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.entries.delete(oldestKey);
    }
  }

  async delete(tenantId: string, cacheKey: string): Promise<boolean> {
    const normalizedTenantId = tenantId.trim();
    const existing = this.entries.get(cacheKey);
    if (existing === undefined || existing.tenantId !== normalizedTenantId) {
      return false;
    }
    return this.entries.delete(cacheKey);
  }

  async revoke(tenantId: string, cacheKey: string, nowMs?: number): Promise<boolean> {
    const normalizedTenantId = tenantId.trim();
    const existing = this.entries.get(cacheKey);
    if (
      existing === undefined ||
      existing.tenantId !== normalizedTenantId ||
      existing.revokedAt !== undefined
    ) {
      return false;
    }
    const effectiveNow = this.resolveNowMs(nowMs);
    this.entries.set(cacheKey, {
      ...existing,
      revokedAt: new Date(effectiveNow).toISOString(),
    });
    return true;
  }

  pruneExpired(nowMs?: number): number {
    const effectiveNow = this.resolveNowMs(nowMs);
    let pruned = 0;
    for (const [key, entry] of this.entries.entries()) {
      const expiresAtMs = Date.parse(entry.expiresAt);
      if (!Number.isFinite(expiresAtMs) || effectiveNow >= expiresAtMs) {
        this.entries.delete(key);
        pruned += 1;
      }
    }
    return pruned;
  }

  clear(): void {
    this.entries.clear();
  }
}

/**
 * Pure webhook & HTTP fast-path lookup returning a verified `PrepushReviewAttestation` hit ONLY
 * when `(tenantId, repo, baseSha, treeSha, reviewerFingerprint)` match exactly, the server
 * `HS256` JWT verifies, invariants hold, and TTL has not expired.
 */
export async function lookupVerifiedPrepushVerdict(
  cache: PrepushReviewCacheStore,
  query: PrepushReviewCacheKey,
  secret: string,
  nowMs: number = Date.now(),
): Promise<PrepushVerdictLookupResult> {
  if (!isValidSigningSecret(secret)) {
    return { hit: false, cacheKey: null, reason: 'invalid_secret' };
  }

  let normalizedQuery: PrepushReviewCacheKey;
  try {
    normalizedQuery = normalizePrepushReviewCacheKey(query);
  } catch {
    return { hit: false, cacheKey: null, reason: 'invalid_query' };
  }

  const cacheKey = computePrepushReviewCacheKeyId(normalizedQuery);
  const stored = await cache.get(normalizedQuery.tenantId, cacheKey, nowMs);
  if (stored === undefined) {
    return { hit: false, cacheKey, reason: 'miss' };
  }

  if (
    stored.tenantId !== normalizedQuery.tenantId ||
    stored.repo !== normalizedQuery.repo ||
    stored.baseSha !== normalizedQuery.baseSha ||
    stored.treeSha !== normalizedQuery.treeSha ||
    stored.reviewerFingerprint !== normalizedQuery.reviewerFingerprint
  ) {
    await cache.delete(normalizedQuery.tenantId, cacheKey);
    return { hit: false, cacheKey, reason: 'key_mismatch' };
  }

  const verification = await verifyPrepushReviewAttestation(stored, secret, nowMs);
  if (!verification.valid) {
    if (
      verification.reason === 'expired' ||
      verification.reason === 'invalid_signature' ||
      verification.reason === 'invalid_attestation'
    ) {
      await cache.delete(normalizedQuery.tenantId, cacheKey);
    }
    return { hit: false, cacheKey, reason: verification.reason };
  }

  if (verification.attestation.isShadow) {
    return { hit: false, cacheKey, reason: 'miss' };
  }

  return {
    hit: true,
    cacheKey,
    attestation: verification.attestation,
    fastPathConclusion:
      verification.attestation.verdict === 'pass' ? 'success' : 'action_required',
  };
}

/** Builds a GitHub Check Run `SUCCESS` payload strictly from a verified passing pre-push attestation. */
export function buildPrepushFastPathCheckRunPayload(params: {
  readonly tenantId: string;
  readonly repo: string;
  readonly headSha: string;
  readonly reviewStatusContext: string;
  readonly attestation: PrepushReviewAttestation;
  readonly matchKind?: 'tree' | 'delta_carryover';
}): PrepushFastPathCheckRunPayload {
  if (params.attestation.verdict !== 'pass' || params.attestation.blockingCount !== 0) {
    throw new PermanentFactoryError(
      'Cannot build fast-path SUCCESS check run from a non-passing pre-push attestation',
    );
  }
  if (params.attestation.isShadow) {
    throw new PermanentFactoryError(
      'Cannot build fast-path SUCCESS check run from a shadow A/B pre-push attestation',
    );
  }
  const normalizedTenantId = params.tenantId.trim();
  if (normalizedTenantId !== params.attestation.tenantId) {
    throw new PermanentFactoryError(
      `Fast-path check run tenantId '${params.tenantId}' does not match attestation tenantId '${params.attestation.tenantId}'`,
    );
  }
  const normalizedHeadSha = params.headSha.trim().toLowerCase();
  if (!GIT_SHA_40_RE.test(normalizedHeadSha)) {
    throw new PermanentFactoryError(`Invalid headSha '${params.headSha}' for fast-path check run`);
  }
  const normalizedRepo = params.repo.trim().toLowerCase();
  if (normalizedRepo !== params.attestation.repo) {
    throw new PermanentFactoryError(
      `Fast-path check run repo '${params.repo}' does not match attestation repo '${params.attestation.repo}'`,
    );
  }

  return {
    tenantId: normalizedTenantId,
    repo: params.attestation.repo,
    sessionId: `prepush_fp_${params.attestation.cacheKey.slice(0, 16)}`,
    headSha: normalizedHeadSha,
    name: params.reviewStatusContext,
    status: 'completed',
    conclusion: 'success',
    externalId: `prepush:${params.attestation.cacheKey}:${normalizedHeadSha}`,
    title: 'Pre-push code review cache hit — PASS',
    summary: [
      `Fast-pathed \`${params.reviewStatusContext}\` to **SUCCESS** from verified server-signed pre-push review attestation.`,
      '',
      `- **Attestation Source:** \`${params.attestation.attestationSource}\``,
      ...(params.matchKind === undefined ? [] : [`- **Match Kind:** \`${params.matchKind}\``]),
      `- **Cache Key:** \`${params.attestation.cacheKey}\``,
      `- **Base SHA:** \`${params.attestation.baseSha.slice(0, 12)}\``,
      `- **Tree SHA:** \`${params.attestation.treeSha.slice(0, 12)}\``,
      `- **Reviewer Fingerprint:** \`${params.attestation.reviewerFingerprint}\``,
      `- **Blocking Findings:** ${params.attestation.blockingCount} (${params.attestation.findings.length} total)`,
      `- **Issued At:** ${params.attestation.issuedAt}`,
    ].join('\n'),
  };
}

function formatPrepushFixBriefEntry(finding: ReviewFinding, index: number): string {
  return `- [ ] #${index + 1} [${finding.severity.toUpperCase()}] \`${finding.file}:${finding.line}\` (${finding.category}): ${finding.problem}\n  Remedy: ${finding.remedy}`;
}

/** Formats pre-push review findings into a crisp, agent-ready fix brief grouped by actionability. */
export function formatPrepushFixBrief(params: {
  readonly repo: string;
  readonly baseSha: string;
  readonly headSha: string;
  readonly treeSha: string;
  readonly verdict: PrepushVerdictOutcome;
  readonly blockingCount: number;
  readonly findings: readonly ReviewFinding[];
  readonly summary?: string;
  readonly heldCount?: number;
  readonly cached?: boolean;
  readonly cacheKey?: string;
}): string {
  const sorted = params.findings.toSorted(
    (left, right): number =>
      SEVERITY_RANK[left.severity] - SEVERITY_RANK[right.severity] ||
      left.file.localeCompare(right.file) ||
      left.line - right.line,
  );
  const actionable = sorted.filter((finding): boolean => BLOCKING_SEVERITIES.has(finding.severity));
  const nonBlocking = sorted.filter((finding): boolean => !BLOCKING_SEVERITIES.has(finding.severity));

  const badge = params.verdict === 'pass' ? 'PASS' : 'ACTION REQUIRED';
  const cacheTag = params.cached === undefined ? '' : params.cached ? ' [CACHED]' : ' [FRESH]';
  const lines: string[] = [
    `Pre-Push Review (${params.repo}) — ${badge}${cacheTag} (${params.blockingCount} blocking / ${sorted.length} total)`,
    `Range: ${params.baseSha.slice(0, 12)}..${params.headSha.slice(0, 12)} (tree ${params.treeSha.slice(0, 12)})`,
  ];
  if (params.cacheKey !== undefined && params.cacheKey.length > 0) {
    lines.push(`Cache Key: ${params.cacheKey}`);
  }
  if (params.heldCount !== undefined && params.heldCount > 0) {
    lines.push(`Escalation Cap: ${params.heldCount} newly introduced non-blocker finding(s) held as notes`);
  }
  if (params.summary !== undefined && params.summary.trim().length > 0) {
    lines.push(`Summary: ${params.summary.trim()}`);
  }

  if (sorted.length === 0) {
    lines.push('', 'No blocking or advisory findings.');
  } else {
    if (actionable.length > 0) {
      const heading =
        params.blockingCount === 0 && (params.heldCount ?? 0) > 0
          ? `### Held Findings — Escalation Cap (${actionable.length})`
          : `### Blocking Findings (${actionable.length})`;
      lines.push('', heading);
      actionable.forEach((finding, idx) => {
        lines.push(formatPrepushFixBriefEntry(finding, idx));
      });
    }
    if (nonBlocking.length > 0) {
      lines.push('', `### Non-Blocking Findings (${nonBlocking.length})`);
      nonBlocking.forEach((finding, idx) => {
        lines.push(formatPrepushFixBriefEntry(finding, actionable.length + idx));
      });
    }
  }

  return `${lines.join('\n')}\n`;
}

/** Candidate prior `action_required` attestation record inspected for delta Round 2+ review. */
export interface PriorActionRequiredCandidate {
  readonly cacheKey: string;
  readonly repo: string;
  readonly baseSha: string;
  readonly treeSha: string;
  readonly verdict: PrepushVerdictOutcome;
  readonly blockingCount: number;
  readonly findings: readonly ReviewFinding[];
  readonly touchedPaths?: readonly string[];
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly isShadow: boolean;
}

/** Selection inputs for `selectPriorActionRequiredAttestation`. */
export interface SelectPriorActionRequiredParams {
  readonly candidates: readonly PriorActionRequiredCandidate[];
  readonly repo: string;
  readonly baseSha: string;
  readonly currentTreeSha: string;
  readonly currentTouchedPaths: readonly string[];
  readonly prNumber?: number;
  readonly linkedPrNumbersByCacheKey?: ReadonlyMap<string, number>;
  readonly nowMs: number;
}

/** Selected prior `action_required` attestation plus its normalized blocking findings. */
export interface SelectedPriorActionRequired {
  readonly candidate: PriorActionRequiredCandidate;
  readonly blockingFindings: readonly ReviewFinding[];
  readonly matchReason: 'pr_number' | 'base_and_paths';
}

function hasOverlappingNormalizedPaths(
  left: readonly string[],
  right: readonly string[],
): boolean {
  if (left.length === 0 || right.length === 0) {
    return false;
  }
  const leftSet = new Set(left.map((entry): string => normalizeRepoPath(entry)));
  for (const entry of right) {
    if (leftSet.has(normalizeRepoPath(entry))) {
      return true;
    }
  }
  return false;
}

/**
 * Selects the latest valid prior `action_required` attestation matching the current branch or PR
 * for a delta Round 2+ review. Rejects shadow, expired, same-tree, cross-repo, cross-PR, and
 * non-overlapping disjoint-branch candidates so unrelated PRs never cross-contaminate.
 */
export function selectPriorActionRequiredAttestation(
  params: SelectPriorActionRequiredParams,
): SelectedPriorActionRequired | undefined {
  const normalizedRepo = params.repo.trim().toLowerCase();
  const normalizedBaseSha = params.baseSha.trim().toLowerCase();
  const normalizedCurrentTreeSha = params.currentTreeSha.trim().toLowerCase();

  let bestPrMatch: { readonly item: SelectedPriorActionRequired; readonly issuedMs: number } | undefined;
  let bestBaseMatch: { readonly item: SelectedPriorActionRequired; readonly issuedMs: number } | undefined;

  for (const candidate of params.candidates) {
    if (candidate.isShadow || candidate.verdict !== 'action_required') {
      continue;
    }
    if (candidate.repo.trim().toLowerCase() !== normalizedRepo) {
      continue;
    }
    if (candidate.treeSha.trim().toLowerCase() === normalizedCurrentTreeSha) {
      continue;
    }
    const expiresMs = Date.parse(candidate.expiresAt);
    const issuedMs = Date.parse(candidate.issuedAt);
    if (!Number.isFinite(expiresMs) || !Number.isFinite(issuedMs) || expiresMs <= params.nowMs) {
      continue;
    }
    const blockingFindings = candidate.findings.filter((finding): boolean =>
      BLOCKING_SEVERITIES.has(finding.severity),
    );
    if (blockingFindings.length === 0) {
      continue;
    }

    const linkedPr = params.linkedPrNumbersByCacheKey?.get(candidate.cacheKey);
    if (params.prNumber !== undefined && linkedPr !== undefined) {
      if (linkedPr === params.prNumber) {
        if (bestPrMatch === undefined || issuedMs > bestPrMatch.issuedMs) {
          bestPrMatch = {
            item: { candidate, blockingFindings, matchReason: 'pr_number' },
            issuedMs,
          };
        }
      }
      // Explicitly linked to a different PR — never reuse it.
      continue;
    }

    if (candidate.baseSha.trim().toLowerCase() !== normalizedBaseSha) {
      continue;
    }
    const candidatePaths =
      candidate.touchedPaths !== undefined && candidate.touchedPaths.length > 0
        ? candidate.touchedPaths
        : blockingFindings.map((finding): string => finding.file);
    if (!hasOverlappingNormalizedPaths(params.currentTouchedPaths, candidatePaths)) {
      continue;
    }
    if (bestBaseMatch === undefined || issuedMs > bestBaseMatch.issuedMs) {
      bestBaseMatch = {
        item: { candidate, blockingFindings, matchReason: 'base_and_paths' },
        issuedMs,
      };
    }
  }

  return bestPrMatch?.item ?? bestBaseMatch?.item;
}

/** Formats exact prior blocking findings into a numbered list for delta Round 2+ review prompts. */
export function formatDeltaReviewPriorFindingsSection(
  findings: readonly ReviewFinding[],
): string {
  if (findings.length === 0) {
    return '- (none provided — verify no regressions were introduced in the incremental diff)';
  }
  const lines: string[] = [];
  findings.forEach((finding, idx): void => {
    const tierSuffix =
      finding.evidenceTier === undefined ? '' : ` [tier=${String(finding.evidenceTier)}]`;
    lines.push(
      `- #${String(idx + 1)} [${finding.severity.toUpperCase()}]${tierSuffix} ${normalizeRepoPath(finding.file)}:${String(finding.line)} (${finding.category})`,
    );
    lines.push(`  Problem: ${finding.problem}`);
    lines.push(`  Consequence: ${finding.consequence}`);
    lines.push(`  Remedy: ${finding.remedy}`);
    if (finding.reproCommand !== undefined && finding.reproCommand.length > 0) {
      lines.push(`  Repro: ${finding.reproCommand}`);
    }
  });
  return lines.join('\n');
}
