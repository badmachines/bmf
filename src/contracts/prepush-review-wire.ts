/**
 * @fileoverview Client-side wire schema and limits for `POST /api/v1/review/prepush`.
 */

import { z } from 'zod';

import {
  hasControlBytes,
  prepushReviewAttestationSchema,
  prepushReviewFindingSchema,
  prepushVerdictOutcomeSchema,
  type PrepushReviewAttestation,
  type PrepushVerdictOutcome,
} from '../domain/prepush-review.js';
import { gitShaSchema, repoSlugSchema } from '../domain/schemas.js';
import type { ReviewFinding } from '../domain/types.js';

/** Maximum unified diff character count accepted by the pre-push review endpoint. */
export const MAX_PREPUSH_UNIFIED_DIFF_CHARS = 3 * 1024 * 1024;

const PREPUSH_ASYNC_JOB_ID_RE = /^prjob_[0-9a-f]{24}$/;

/** Strict Zod schema for structured error codes returned by `/api/v1/review/prepush`. */
export const prepushReviewErrorCodeSchema = z.enum([
  'bifrost_provider_unconfigured',
  'bifrost_unavailable',
  'prepush_review_unavailable',
  'prepush_review_misconfigured',
  'request_aborted',
  'diff_materialization_failed',
  'worker_timed_out',
  'worker_execution_failed',
  'worker_verification_failed',
  'worker_artifact_invalid',
  'review_analysis_incomplete',
]);

/** Strict Zod schema for structured error payloads returned by `/api/v1/review/prepush`. */
export const prepushReviewErrorResponseSchema = z.strictObject({
  error: z.string().min(1),
  code: prepushReviewErrorCodeSchema,
  hint: z.string().optional(),
});

/** Strict Zod schema for `POST /api/v1/review/prepush` HTTP `202 Accepted` async responses. */
export const prepushReviewAcceptedResponseSchema = z.strictObject({
  status: z.literal('pending'),
  jobId: z.string().regex(PREPUSH_ASYNC_JOB_ID_RE),
  pollAfterMs: z.number().int().positive(),
  repo: repoSlugSchema,
  baseSha: gitShaSchema,
  headSha: gitShaSchema,
  treeSha: gitShaSchema,
});

/** Strict Zod schema for `GET /api/v1/review/prepush/jobs/:jobId` polling responses. */
export const prepushReviewJobStatusResponseSchema = z.discriminatedUnion('status', [
  z.strictObject({
    status: z.literal('running'),
    jobId: z.string().regex(PREPUSH_ASYNC_JOB_ID_RE),
    pollAfterMs: z.number().int().positive(),
    elapsedMs: z.number().int().nonnegative(),
  }),
  z.strictObject({
    status: z.literal('completed'),
    jobId: z.string().regex(PREPUSH_ASYNC_JOB_ID_RE),
    elapsedMs: z.number().int().nonnegative(),
    result: z.lazy(() => prepushReviewResponseSchema),
  }),
  z.strictObject({
    status: z.literal('failed'),
    jobId: z.string().regex(PREPUSH_ASYNC_JOB_ID_RE),
    elapsedMs: z.number().int().nonnegative(),
    errorStatus: z.number().int().min(400).max(599),
    error: prepushReviewErrorResponseSchema,
  }),
]);

/** Strict Zod schema for `POST /api/v1/review/prepush` JSON responses. */
export const prepushReviewResponseSchema = z.strictObject({
  status: z.literal('ok'),
  verdict: prepushVerdictOutcomeSchema,
  cacheKey: z.string().regex(/^[0-9a-f]{64}$/),
  reviewerFingerprint: z
    .string()
    .min(1)
    .max(128)
    .refine((v): boolean => !hasControlBytes(v)),
  blockingCount: z.number().int().min(0),
  heldCount: z.number().int().min(0),
  findings: z.array(prepushReviewFindingSchema),
  summary: z.string(),
  fixBrief: z.string(),
  cached: z.boolean(),
  issuedAt: z.iso.datetime({ offset: true }),
  expiresAt: z.iso.datetime({ offset: true }),
  attestation: prepushReviewAttestationSchema,
});

/** Response payload returned by `POST /api/v1/review/prepush`. */
export interface PrepushReviewResponse {
  readonly status: 'ok';
  readonly verdict: PrepushVerdictOutcome;
  readonly cacheKey: string;
  readonly reviewerFingerprint: string;
  readonly blockingCount: number;
  readonly heldCount: number;
  readonly findings: readonly ReviewFinding[];
  readonly summary: string;
  readonly fixBrief: string;
  readonly cached: boolean;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly attestation: PrepushReviewAttestation;
}
