/**
 * @fileoverview Shared `gh` CLI transient-error classification and strict Zod JSON parsing helpers.
 */

import type { z } from 'zod';

import { FACTORY_REVIEW_COMMENT_MARKER } from '../domain/change-ops.js';
import { PermanentFactoryError, TransientFactoryError } from '../domain/errors.js';
import { formatProcessFailure, type RunProcessResult } from './process.js';

/** Environment variable allowlist keys required by the `gh` CLI. */
export const GITHUB_EXTRA_ENV_KEYS = ['GH_CONFIG_DIR', 'GH_TOKEN', 'GITHUB_TOKEN'] as const;

/** HTML marker identifying Factory's upserted PR review summary comment. */
export const REVIEW_COMMENT_MARKER = FACTORY_REVIEW_COMMENT_MARKER;

/** Shared transient GitHub / `gh` CLI output patterns eligible for retry. */
export const TRANSIENT_GH_PATTERNS: readonly RegExp[] = [
  /HTTP 5\d\d/,
  /HTTP 429/,
  /rate limit/i,
  /secondary rate limit/i,
  /temporarily unavailable/i,
  /bad gateway/i,
  /service unavailable/i,
  /gateway timeout/i,
  /TLS handshake timeout/i,
  /connection reset/i,
  /timed out/i,
  /could not resolve host/i,
];

/** Returns true when combined CLI output matches any shared or caller-supplied transient pattern. */
export function isTransientGhOutput(
  combined: string,
  extraTransientPatterns: readonly RegExp[] = [],
): boolean {
  return (
    TRANSIENT_GH_PATTERNS.some((pattern) => pattern.test(combined)) ||
    extraTransientPatterns.some((pattern) => pattern.test(combined))
  );
}

/** Classifies a failed `gh` or `git` process result as transient or permanent. */
export function classifyCliError(
  label: string,
  res: RunProcessResult,
  extraTransientPatterns: readonly RegExp[] = [],
): Error {
  const msg = formatProcessFailure(label, res);
  const combined = `${res.stderr}\n${res.stdout}`;
  if (isTransientGhOutput(combined, extraTransientPatterns)) {
    return new TransientFactoryError(msg);
  }
  return new PermanentFactoryError(msg);
}

/** Parses raw JSON text and validates it against a Zod schema, throwing `PermanentFactoryError` on failure. */
export function parseJsonWithSchema<T>(raw: string, schema: z.ZodType<T>, label: string): T {
  try {
    return schema.parse(JSON.parse(raw));
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new PermanentFactoryError(`Failed parsing ${label}: ${detail}`, { cause: err });
  }
}
