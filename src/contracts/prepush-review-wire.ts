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
import type { ReviewFinding } from '../domain/types.js';

/** Maximum unified diff character count accepted by the pre-push review endpoint. */
export const MAX_PREPUSH_UNIFIED_DIFF_CHARS = 3 * 1024 * 1024;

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
