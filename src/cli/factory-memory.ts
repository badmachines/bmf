/**
 * @fileoverview Pure domain & HTTP client for two-phase `bmf memory reset`
 * (`POST /v1/tenants/:tenantId/memory/reset` + optional async polling of
 * `GET /v1/tenants/:tenantId/operations/:operationId`).
 *
 * Keeps all terminal presentation strictly out of this module (rendering lives in
 * `src/cli/bmf-ui.ts` and declarative CLI wiring lives in `src/cli/factory-cli.ts`).
 */

import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { z } from 'zod';

import { PermanentFactoryError } from '../domain/errors.js';
import { withCliTraceparent } from '../observability/cli-telemetry.js';
import { repoSlugSchema } from '../domain/schemas.js';
import { tenantIdSchema } from '../domain/tenant-schemas.js';
import type {
  PlatformOperationRecord,
  PlatformOperationStatus,
} from '../contracts/operations.js';
import type { FactoryAuthOptions } from './factory-auth.js';
import {
  createRequestAbortSignal,
  defaultBmfSleepMs,
  formatBmfHttpError,
  pollOperationUntilTerminal,
  resolveBmfApiAuth,
} from './factory-platform.js';

const MEMORY_RESET_HTTP_TIMEOUT_MS = 60_000;
const MAX_RESET_REASON_CHARS = 1_024;

const countsMapSchema = z.record(z.string(), z.number().int().nonnegative());

const memoryResetFailedObjectDeleteSchema = z.object({
  objectKey: z.string().min(1),
  error: z.string().min(1),
});

const memoryResetDryRunResponseSchema = z.object({
  ok: z.literal(true),
  dryRun: z.literal(true),
  tenantId: z.string().min(1),
  repo: z.string().min(1).nullable(),
  wouldDelete: countsMapSchema,
  objectCount: z.number().int().nonnegative(),
  confirmationToken: z.string().min(1),
  expiresAt: z.string().min(1),
});

const memoryResetExecuteResponseSchema = z.object({
  ok: z.literal(true),
  operationId: z.string().min(1),
  auditId: z.string().min(1),
  status: z.enum(['running', 'completed']),
  tenantId: z.string().min(1),
  repo: z.string().min(1).nullable(),
  deletedCounts: countsMapSchema,
  collectedObjectKeyCount: z.number().int().nonnegative(),
});

const operationResultSummarySchema = z.object({
  deletedCounts: countsMapSchema.optional(),
  collectedObjectKeyCount: z.number().int().nonnegative().optional(),
  deletedObjectCount: z.number().int().nonnegative().optional(),
  failedObjectDeletes: z.array(memoryResetFailedObjectDeleteSchema).optional(),
});

/** Per-object R2/S3 deletion failure surfaced from a completed reset operation. */
export interface BmfMemoryResetFailedObjectDelete {
  readonly objectKey: string;
  readonly error: string;
}

/** Confirmation decision returned by an interactive confirmation hook. */
export type BmfMemoryResetConfirmationDecision =
  | { readonly confirmed: true }
  | { readonly confirmed: false; readonly cancelMessage?: string };

/** Options accepted by `runBmfMemoryReset`. */
export interface BmfMemoryResetOptions extends FactoryAuthOptions {
  readonly tenantId: string;
  readonly repo?: string;
  readonly reason?: string;
  readonly dryRun?: boolean;
  readonly keepObjects?: boolean;
  readonly noWait?: boolean;
  readonly token?: string;
  readonly timeoutMs?: number;
  readonly pollIntervalMs?: number;
  readonly pollTimeoutMs?: number;
  readonly confirmReset?: (
    preview: BmfMemoryResetDryRunReport,
  ) => Promise<BmfMemoryResetConfirmationDecision>;
  readonly onExecuteStart?: (preview: BmfMemoryResetDryRunReport) => void;
  readonly onPollStart?: (operationId: string) => void;
  readonly onPollUpdate?: (operation: PlatformOperationRecord, polls: number) => void;
}

/** Structured Phase 1 blast-radius preview returned on `--dry-run` and passed to confirmation. */
export interface BmfMemoryResetDryRunReport {
  readonly ok: true;
  readonly dryRun: true;
  readonly serverUrl: string;
  readonly tenantId: string;
  readonly repo: string | null;
  readonly wouldDelete: Readonly<Record<string, number>>;
  readonly objectCount: number;
  readonly confirmationToken: string;
  readonly expiresAt: string;
}

/** Structured report returned when interactive confirmation is declined or cancelled. */
export interface BmfMemoryResetCancelledReport {
  readonly ok: true;
  readonly dryRun: false;
  readonly cancelled: true;
  readonly cancelMessage?: string;
  readonly serverUrl: string;
  readonly tenantId: string;
  readonly repo: string | null;
  readonly preview: BmfMemoryResetDryRunReport;
}

/** Structured report returned after Phase 2 execution (and optional async completion poll). */
export interface BmfMemoryResetExecutionReport {
  readonly ok: boolean;
  readonly dryRun: false;
  readonly cancelled: false;
  readonly serverUrl: string;
  readonly tenantId: string;
  readonly repo: string | null;
  readonly operationId: string;
  readonly auditId: string;
  readonly status: PlatformOperationStatus;
  readonly deletedCounts: Readonly<Record<string, number>>;
  readonly collectedObjectKeyCount: number;
  readonly deletedObjectCount?: number;
  readonly failedObjectDeletes: readonly BmfMemoryResetFailedObjectDelete[];
  readonly errorMessage?: string | null;
  readonly temporalWorkflowId?: string | null;
  readonly completedAt?: string | null;
  readonly operation?: PlatformOperationRecord;
  readonly waited: boolean;
  readonly polls: number;
}

/** Discriminated union of outcomes returned by `runBmfMemoryReset`. */
export type BmfMemoryResetReport =
  | BmfMemoryResetDryRunReport
  | BmfMemoryResetCancelledReport
  | BmfMemoryResetExecutionReport;

interface NormalizedResetScope {
  readonly tenantId: string;
  readonly repo: string | undefined;
  readonly reason: string | undefined;
}

function validateMemoryResetInputs(options: BmfMemoryResetOptions): NormalizedResetScope {
  const parsedTenant = tenantIdSchema.safeParse(options.tenantId.trim());
  if (!parsedTenant.success) {
    throw new PermanentFactoryError(
      `Invalid '--tenant' value '${options.tenantId}': ${parsedTenant.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  const tenantId = parsedTenant.data;

  let normalizedRepo: string | undefined;
  if (options.repo !== undefined) {
    const parsedRepo = repoSlugSchema.safeParse(options.repo.trim().toLowerCase());
    if (!parsedRepo.success) {
      throw new PermanentFactoryError(
        `Invalid '--repo' value '${options.repo}': expected 'owner/repo'`,
      );
    }
    normalizedRepo = parsedRepo.data;
  }

  let normalizedReason: string | undefined;
  if (options.reason !== undefined) {
    const trimmedReason = options.reason.trim();
    if (trimmedReason.length === 0) {
      throw new PermanentFactoryError("Invalid '--reason': must be non-empty");
    }
    if (trimmedReason.length > MAX_RESET_REASON_CHARS) {
      throw new PermanentFactoryError(
        `Invalid '--reason': must be at most ${MAX_RESET_REASON_CHARS} characters`,
      );
    }
    normalizedReason = trimmedReason;
  }

  if (options.dryRun !== true && normalizedReason === undefined) {
    throw new PermanentFactoryError(
      "Missing required '--reason' flag (required unless '--dry-run' is set)",
    );
  }

  return {
    tenantId,
    repo: normalizedRepo,
    reason: normalizedReason,
  };
}

/**
 * Executes the two-phase `bmf memory reset` flow:
 * 1. `POST /v1/tenants/:tenantId/memory/reset` with `{ dryRun: true, repo? }` to compute
 *    blast-radius counts and obtain a short-lived signed `confirmationToken`.
 * 2. Returns immediately on `--dry-run`, or invokes `confirmReset(preview)` when provided.
 * 3. `POST /v1/tenants/:tenantId/memory/reset` with `{ confirmationToken, reason, repo?, deleteArchiveObjects? }`.
 * 4. If the server returns `status: 'running'` and `!noWait`, polls
 *    `GET /v1/tenants/:tenantId/operations/:operationId` until `'completed'` or `'failed'`.
 */
export async function runBmfMemoryReset(
  options: BmfMemoryResetOptions,
): Promise<BmfMemoryResetReport> {
  const scope = validateMemoryResetInputs(options);
  const { serverUrl, accessToken } = await resolveBmfApiAuth(options);
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const resetPath = `/v1/tenants/${encodeURIComponent(scope.tenantId)}/memory/reset`;
  const timeoutMs = options.timeoutMs ?? MEMORY_RESET_HTTP_TIMEOUT_MS;

  // Phase 1: Dry-run blast-radius preview + signed confirmationToken.
  const dryRunResponse = await fetchFn(`${serverUrl}${resetPath}`, {
    method: 'POST',
    headers: withCliTraceparent({
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    }),
    body: JSON.stringify({
      dryRun: true,
      ...(scope.repo === undefined ? {} : { repo: scope.repo }),
    }),
    redirect: 'error',
    signal: createRequestAbortSignal(timeoutMs, options.signal),
  });

  if (!dryRunResponse.ok) {
    const errText = await dryRunResponse.text().catch((): string => '');
    throw formatBmfHttpError(
      'POST',
      resetPath,
      dryRunResponse.status,
      dryRunResponse.statusText,
      errText,
    );
  }

  let dryRunJson: unknown;
  try {
    dryRunJson = await dryRunResponse.json();
  } catch (err) {
    throw new PermanentFactoryError(`Invalid JSON response from POST ${resetPath}`, {
      cause: err,
    });
  }

  const parsedDryRun = memoryResetDryRunResponseSchema.safeParse(dryRunJson);
  if (!parsedDryRun.success) {
    throw new PermanentFactoryError(
      `Invalid dry-run schema from POST ${resetPath}: ${parsedDryRun.error.issues.map((i) => i.message).join('; ')}`,
    );
  }

  const preview: BmfMemoryResetDryRunReport = {
    ok: true,
    dryRun: true,
    serverUrl,
    tenantId: parsedDryRun.data.tenantId,
    repo: parsedDryRun.data.repo,
    wouldDelete: parsedDryRun.data.wouldDelete,
    objectCount: parsedDryRun.data.objectCount,
    confirmationToken: parsedDryRun.data.confirmationToken,
    expiresAt: parsedDryRun.data.expiresAt,
  };

  if (options.dryRun === true) {
    return preview;
  }

  // Phase 2: Optional interactive confirmation gate before destructive execution.
  if (options.confirmReset !== undefined) {
    const decision = await options.confirmReset(preview);
    if (!decision.confirmed) {
      return {
        ok: true,
        dryRun: false,
        cancelled: true,
        ...(decision.cancelMessage === undefined
          ? {}
          : { cancelMessage: decision.cancelMessage }),
        serverUrl,
        tenantId: preview.tenantId,
        repo: preview.repo,
        preview,
      };
    }
  }

  const reason = scope.reason;
  if (reason === undefined) {
    throw new PermanentFactoryError(
      "Missing required '--reason' flag (required unless '--dry-run' is set)",
    );
  }

  options.onExecuteStart?.(preview);

  // Phase 3: Commit reset using the signed confirmationToken.
  const executeResponse = await fetchFn(`${serverUrl}${resetPath}`, {
    method: 'POST',
    headers: withCliTraceparent({
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    }),
    body: JSON.stringify({
      confirmationToken: preview.confirmationToken,
      reason,
      ...(scope.repo === undefined ? {} : { repo: scope.repo }),
      ...(options.keepObjects === true ? { deleteArchiveObjects: false } : {}),
    }),
    redirect: 'error',
    signal: createRequestAbortSignal(timeoutMs, options.signal),
  });

  if (executeResponse.status !== 200 && executeResponse.status !== 202) {
    const errText = await executeResponse.text().catch((): string => '');
    throw formatBmfHttpError(
      'POST',
      resetPath,
      executeResponse.status,
      executeResponse.statusText,
      errText,
    );
  }

  let executeJson: unknown;
  try {
    executeJson = await executeResponse.json();
  } catch (err) {
    throw new PermanentFactoryError(`Invalid JSON response from POST ${resetPath}`, {
      cause: err,
    });
  }

  const parsedExecute = memoryResetExecuteResponseSchema.safeParse(executeJson);
  if (!parsedExecute.success) {
    throw new PermanentFactoryError(
      `Invalid execute schema from POST ${resetPath}: ${parsedExecute.error.issues.map((i) => i.message).join('; ')}`,
    );
  }

  const execData = parsedExecute.data;

  // Phase 4: Poll tenant operation ledger if async R2 purge is running and waiting is enabled.
  if (execData.status === 'running' && options.noWait !== true) {
    options.onPollStart?.(execData.operationId);
    const nowMs = options.nowMs ?? Date.now;
    const sleepMs = options.sleepMs ?? defaultBmfSleepMs;
    const operationPath = `/v1/tenants/${encodeURIComponent(execData.tenantId)}/operations/${encodeURIComponent(execData.operationId)}`;

    const polled = await pollOperationUntilTerminal({
      serverUrl,
      accessToken,
      path: operationPath,
      operationId: execData.operationId,
      fetchFn,
      nowMs,
      sleepMs,
      ...(options.pollIntervalMs === undefined ? {} : { pollIntervalMs: options.pollIntervalMs }),
      ...(options.pollTimeoutMs === undefined ? {} : { pollTimeoutMs: options.pollTimeoutMs }),
      requestTimeoutMs: timeoutMs,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
      ...(options.onPollUpdate === undefined ? {} : { onPollUpdate: options.onPollUpdate }),
    });

    const parsedOpResult = operationResultSummarySchema.safeParse(polled.operation.result);
    const deletedCounts =
      parsedOpResult.success && parsedOpResult.data.deletedCounts !== undefined
        ? parsedOpResult.data.deletedCounts
        : execData.deletedCounts;
    const collectedObjectKeyCount =
      parsedOpResult.success && parsedOpResult.data.collectedObjectKeyCount !== undefined
        ? parsedOpResult.data.collectedObjectKeyCount
        : execData.collectedObjectKeyCount;
    const deletedObjectCount =
      parsedOpResult.success ? parsedOpResult.data.deletedObjectCount : undefined;
    const failedObjectDeletes =
      parsedOpResult.success && parsedOpResult.data.failedObjectDeletes !== undefined
        ? parsedOpResult.data.failedObjectDeletes
        : [];

    const succeeded =
      polled.operation.status === 'completed' && failedObjectDeletes.length === 0;

    return {
      ok: succeeded,
      dryRun: false,
      cancelled: false,
      serverUrl,
      tenantId: execData.tenantId,
      repo: execData.repo,
      operationId: execData.operationId,
      auditId: execData.auditId,
      status: polled.operation.status,
      deletedCounts,
      collectedObjectKeyCount,
      ...(deletedObjectCount === undefined ? {} : { deletedObjectCount }),
      failedObjectDeletes,
      errorMessage: polled.operation.errorMessage,
      temporalWorkflowId: polled.operation.temporalWorkflowId,
      completedAt: polled.operation.completedAt,
      operation: polled.operation,
      waited: true,
      polls: polled.polls,
    };
  }

  return {
    ok: true,
    dryRun: false,
    cancelled: false,
    serverUrl,
    tenantId: execData.tenantId,
    repo: execData.repo,
    operationId: execData.operationId,
    auditId: execData.auditId,
    status: execData.status,
    deletedCounts: execData.deletedCounts,
    collectedObjectKeyCount: execData.collectedObjectKeyCount,
    ...(execData.status === 'completed' && options.keepObjects === true
      ? { deletedObjectCount: 0 }
      : {}),
    failedObjectDeletes: [],
    waited: false,
    polls: 0,
  };
}
