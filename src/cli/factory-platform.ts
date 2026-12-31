/**
 * @fileoverview Pure domain & HTTP client for `bmf platform` commands
 * (`bmf platform health`, `bmf platform queues`, `bmf platform ops`) plus shared
 * authenticated Factory API helpers and durable operation polling reused by
 * `bmf memory reset`.
 *
 * Keeps all terminal presentation strictly out of this module (rendering lives in
 * `src/cli/bmf-ui.ts` and declarative CLI wiring lives in `src/cli/factory-cli.ts`).
 */

import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { z } from 'zod';

import { PermanentFactoryError } from '../domain/errors.js';
import { withCliTraceparent } from '../observability/cli-telemetry.js';
import { jsonObjectSchema } from '../domain/ingest-schemas.js';
import { tenantIdSchema } from '../domain/tenant-schemas.js';
import type { TemporalQueueWorkflowSummary } from '../contracts/platform.js';
import {
  platformOperationStatusSchema,
  type PlatformOperationRecord,
  type PlatformOperationStatus,
} from '../contracts/operations.js';
import {
  ensureValidFactoryAuth,
  resolveFactoryServerUrl,
  type FactoryAuthOptions,
} from './factory-auth.js';

export const DEFAULT_PLATFORM_HTTP_TIMEOUT_MS = 30_000;
export const DEFAULT_OPERATION_POLL_INTERVAL_MS = 1_500;
export const DEFAULT_OPERATION_POLL_TIMEOUT_MS = 120_000;
export const DEFAULT_PLATFORM_OPS_LIMIT = 100;
export const MAX_PLATFORM_OPS_LIMIT = 500;

const serverErrorBodySchema = z.object({
  error: z.string().min(1),
  issues: z.array(z.string()).optional(),
});

/** Zod schema matching `PlatformHealthPayloadBody` from `GET /v1/platform/health`. */
export const platformHealthPayloadSchema = z.object({
  ok: z.boolean(),
  service: z.literal('badmachines-factory'),
  packageVersion: z.string().min(1),
  dbOk: z.boolean(),
  eventBusOk: z.boolean(),
  listenerConnected: z.boolean().optional(),
  connectedWorkerCount: z.number().int().nonnegative().optional(),
  temporalOk: z.boolean(),
  mode: z.string().min(1),
  temporalEnabled: z.boolean(),
  temporalNamespace: z.string().min(1),
  temporalTaskQueue: z.string().min(1),
  factorySchema: z.string().min(1),
  dbError: z.string().optional(),
  eventBusError: z.string().optional(),
  temporalError: z.string().optional(),
  githubAppAuthMode: z.enum(['in-memory-pem', 'pem-file', 'unconfigured']),
});

/** Zod schema matching `TemporalQueueWorkflowSummary` entries from `GET /v1/platform/queues`. */
export const temporalQueueWorkflowSchema = z.object({
  workflowId: z.string().min(1),
  status: z.string().min(1),
  workflowType: z.string().min(1),
  taskQueue: z.string().min(1),
  startedAt: z.string().min(1),
});

/** Zod schema matching `TemporalQueueSummary` from `GET /v1/platform/queues`. */
export const temporalQueueSummarySchema = z.object({
  taskQueue: z.string().min(1),
  namespace: z.string().min(1),
  runningCount: z.number().int().nonnegative(),
  workflows: z.array(temporalQueueWorkflowSchema),
});

/** Zod schema matching `PlatformOperationRecord` returned by `/v1/platform/operations*` and `/v1/tenants/:tenantId/operations/:operationId`. */
export const platformOperationRecordSchema = z.object({
  operationId: z.string().min(1),
  tenantId: z.string().min(1),
  kind: z.string().min(1),
  status: platformOperationStatusSchema,
  actor: z.string().min(1),
  actorRole: z.string().min(1),
  reason: z.string(),
  scope: jsonObjectSchema,
  result: jsonObjectSchema,
  errorMessage: z.string().nullable(),
  temporalWorkflowId: z.string().nullable(),
  createdAt: z.string().min(1),
  updatedAt: z.string().min(1),
  completedAt: z.string().nullable(),
});

/** Response envelope returned by `GET /v1/platform/operations`. */
export const platformOperationsListResponseSchema = z.object({
  ok: z.literal(true),
  operations: z.array(platformOperationRecordSchema),
});

/** Response envelope returned by `GET /v1/platform/operations/:operationId` and `GET /v1/tenants/:tenantId/operations/:operationId`. */
export const platformOperationDetailResponseSchema = z.object({
  ok: z.literal(true),
  operation: platformOperationRecordSchema,
});

/** Resolved Factory server URL and bearer access token. */
export interface ResolvedBmfApiAuth {
  readonly serverUrl: string;
  readonly accessToken: string;
}

/** Shared API options accepted by `bmf platform` and `bmf memory` clients. */
export interface BmfPlatformBaseOptions extends FactoryAuthOptions {
  readonly token?: string;
  readonly timeoutMs?: number;
}

/** Structured report returned by `runBmfPlatformHealth`. */
export interface BmfPlatformHealthReport {
  readonly ok: boolean;
  readonly serverUrl: string;
  readonly httpStatus: number;
  readonly service: 'badmachines-factory';
  readonly packageVersion: string;
  readonly mode: string;
  readonly factorySchema: string;
  readonly dbOk: boolean;
  readonly eventBusOk: boolean;
  readonly listenerConnected?: boolean;
  readonly connectedWorkerCount?: number;
  readonly temporalEnabled: boolean;
  readonly temporalOk: boolean;
  readonly temporalNamespace: string;
  readonly temporalTaskQueue: string;
  readonly githubAppAuthMode: 'in-memory-pem' | 'pem-file' | 'unconfigured';
  readonly dbError?: string;
  readonly eventBusError?: string;
  readonly temporalError?: string;
}

/** Structured report returned by `runBmfPlatformQueues`. */
export interface BmfPlatformQueuesReport {
  readonly ok: true;
  readonly serverUrl: string;
  readonly taskQueue: string;
  readonly namespace: string;
  readonly runningCount: number;
  readonly workflows: readonly TemporalQueueWorkflowSummary[];
}

/** Options accepted by `runBmfPlatformOps`. */
export interface BmfPlatformOpsOptions extends BmfPlatformBaseOptions {
  readonly tenantId?: string;
  readonly status?: PlatformOperationStatus;
  readonly limit?: number;
}

/** Structured report returned by `runBmfPlatformOps`. */
export interface BmfPlatformOpsReport {
  readonly ok: true;
  readonly serverUrl: string;
  readonly tenantId?: string;
  readonly status?: PlatformOperationStatus;
  readonly limit: number;
  readonly operations: readonly PlatformOperationRecord[];
}

/** Options accepted by `watchBmfPlatformOperation`. */
export interface BmfPlatformWatchOperationOptions extends BmfPlatformBaseOptions {
  readonly operationId: string;
  readonly pollIntervalMs?: number;
  readonly pollTimeoutMs?: number;
  readonly onPollUpdate?: (operation: PlatformOperationRecord, polls: number) => void;
}

/** Structured report returned by `watchBmfPlatformOperation`. */
export interface BmfPlatformOperationWatchReport {
  readonly ok: boolean;
  readonly serverUrl: string;
  readonly operation: PlatformOperationRecord;
  readonly polls: number;
}

/** Options accepted by `pollOperationUntilTerminal`. */
export interface PollOperationOptions {
  readonly serverUrl: string;
  readonly accessToken: string;
  readonly path: string;
  readonly operationId: string;
  readonly fetchFn: FetchLike;
  readonly nowMs: () => number;
  readonly sleepMs: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly pollIntervalMs?: number;
  readonly pollTimeoutMs?: number;
  readonly requestTimeoutMs?: number;
  readonly signal?: AbortSignal;
  readonly onPollUpdate?: (operation: PlatformOperationRecord, polls: number) => void;
}

/** Outcome returned by `pollOperationUntilTerminal`. */
export interface PollOperationResult {
  readonly operation: PlatformOperationRecord;
  readonly polls: number;
}

function validateNonEmptyBearerToken(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || /[\r\n\0]/.test(trimmed)) {
    throw new PermanentFactoryError('Invalid bearer token: must be a single non-empty line');
  }
  return trimmed;
}

function validateOperationId(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 128 || /[\s\r\n\0]/.test(trimmed)) {
    throw new PermanentFactoryError(
      `Invalid operation ID '${raw}': must be 1..128 non-whitespace characters`,
    );
  }
  return trimmed;
}

/** Default abort-aware sleep helper used for operation polling. */
export async function defaultBmfSleepMs(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted === true) {
    throw new PermanentFactoryError('Operation polling aborted');
  }
  const boundedMs = Math.max(0, Math.trunc(ms));
  await new Promise<void>((resolve, reject): void => {
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(new PermanentFactoryError('Operation polling aborted'));
    };
    const timer = setTimeout((): void => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, boundedMs);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/** Builds a combined abort signal bounded by a per-request timeout. */
export function createRequestAbortSignal(
  timeoutMs: number,
  callerSignal?: AbortSignal,
): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  return callerSignal === undefined ? timeoutSignal : AbortSignal.any([callerSignal, timeoutSignal]);
}

/**
 * Resolves the target Factory server URL and bearer access token from `--token`,
 * `FACTORY_API_TOKEN`, or persisted `bmf login` OAuth 2.1 credentials.
 */
export async function resolveBmfApiAuth(
  options: BmfPlatformBaseOptions,
): Promise<ResolvedBmfApiAuth> {
  const env = options.env ?? process.env;
  const explicitTokenRaw = options.token ?? env['FACTORY_API_TOKEN'];
  if (explicitTokenRaw !== undefined && explicitTokenRaw.trim().length > 0) {
    return {
      accessToken: validateNonEmptyBearerToken(explicitTokenRaw),
      serverUrl: resolveFactoryServerUrl(options.serverUrl, env),
    };
  }
  const validAuth = await ensureValidFactoryAuth(options);
  return {
    serverUrl: validAuth.auth.serverUrl,
    accessToken: validAuth.auth.accessToken,
  };
}

/** Formats a Factory HTTP error payload cleanly into a `PermanentFactoryError`. */
export function formatBmfHttpError(
  method: string,
  endpointPath: string,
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
    `${method} ${endpointPath} returned HTTP ${status}: ${detail || statusText}`,
  );
}

/** Returns `true` once a durable platform operation has reached a terminal state. */
export function isTerminalOperationStatus(status: PlatformOperationStatus): boolean {
  return status === 'completed' || status === 'failed';
}

/** Fetches a single `PlatformOperationRecord` from an authenticated operations endpoint. */
export async function fetchPlatformOperation(params: {
  readonly serverUrl: string;
  readonly accessToken: string;
  readonly path: string;
  readonly fetchFn: FetchLike;
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
}): Promise<PlatformOperationRecord> {
  const response = await params.fetchFn(`${params.serverUrl}${params.path}`, {
    method: 'GET',
    headers: withCliTraceparent({
      Authorization: `Bearer ${params.accessToken}`,
      Accept: 'application/json',
    }),
    redirect: 'error',
    signal: createRequestAbortSignal(
      params.timeoutMs ?? DEFAULT_PLATFORM_HTTP_TIMEOUT_MS,
      params.signal,
    ),
  });

  if (!response.ok) {
    const errText = await response.text().catch((): string => '');
    throw formatBmfHttpError('GET', params.path, response.status, response.statusText, errText);
  }

  let rawJson: unknown;
  try {
    rawJson = await response.json();
  } catch (err) {
    throw new PermanentFactoryError(`Invalid JSON response from GET ${params.path}`, {
      cause: err,
    });
  }

  const parsed = platformOperationDetailResponseSchema.safeParse(rawJson);
  if (!parsed.success) {
    throw new PermanentFactoryError(
      `Invalid schema from GET ${params.path}: ${parsed.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  return parsed.data.operation;
}

/** Polls an operation endpoint until `'completed'` or `'failed'`, failing closed on timeout. */
export async function pollOperationUntilTerminal(
  options: PollOperationOptions,
): Promise<PollOperationResult> {
  const intervalMs = Math.max(1, Math.trunc(options.pollIntervalMs ?? DEFAULT_OPERATION_POLL_INTERVAL_MS));
  const timeoutMs = Math.max(1, Math.trunc(options.pollTimeoutMs ?? DEFAULT_OPERATION_POLL_TIMEOUT_MS));
  const startedAtMs = options.nowMs();
  let polls = 0;

  while (true) {
    polls += 1;
    const operation = await fetchPlatformOperation({
      serverUrl: options.serverUrl,
      accessToken: options.accessToken,
      path: options.path,
      fetchFn: options.fetchFn,
      ...(options.requestTimeoutMs === undefined ? {} : { timeoutMs: options.requestTimeoutMs }),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
    options.onPollUpdate?.(operation, polls);

    if (isTerminalOperationStatus(operation.status)) {
      return { operation, polls };
    }

    const elapsedMs = options.nowMs() - startedAtMs;
    if (elapsedMs >= timeoutMs) {
      throw new PermanentFactoryError(
        `Timed out after ${Math.round(timeoutMs / 1000)}s waiting for operation '${options.operationId}' (last status: ${operation.status})`,
      );
    }

    const remainingMs = Math.max(1, timeoutMs - elapsedMs);
    await options.sleepMs(Math.min(intervalMs, remainingMs), options.signal);
  }
}

/** Calls `GET /v1/platform/health` and returns parsed control-plane diagnostics. */
export async function runBmfPlatformHealth(
  options: BmfPlatformBaseOptions = {},
): Promise<BmfPlatformHealthReport> {
  const { serverUrl, accessToken } = await resolveBmfApiAuth(options);
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const endpointPath = '/v1/platform/health';

  const response = await fetchFn(`${serverUrl}${endpointPath}`, {
    method: 'GET',
    headers: withCliTraceparent({
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
    }),
    redirect: 'error',
    signal: createRequestAbortSignal(
      options.timeoutMs ?? DEFAULT_PLATFORM_HTTP_TIMEOUT_MS,
      options.signal,
    ),
  });

  const rawText = await response.text().catch((): string => '');

  if (response.status === 200 || response.status === 503) {
    let rawJson: unknown;
    let jsonValid = false;
    try {
      rawJson = JSON.parse(rawText);
      jsonValid = true;
    } catch (err) {
      if (response.status === 200) {
        throw new PermanentFactoryError(`Invalid JSON response from GET ${endpointPath}`, {
          cause: err,
        });
      }
    }
    if (jsonValid) {
      const parsed = platformHealthPayloadSchema.safeParse(rawJson);
      if (parsed.success) {
        return {
          ok: parsed.data.ok,
          serverUrl,
          httpStatus: response.status,
          service: parsed.data.service,
          packageVersion: parsed.data.packageVersion,
          mode: parsed.data.mode,
          factorySchema: parsed.data.factorySchema,
          dbOk: parsed.data.dbOk,
          eventBusOk: parsed.data.eventBusOk,
          ...(parsed.data.listenerConnected === undefined
            ? {}
            : { listenerConnected: parsed.data.listenerConnected }),
          ...(parsed.data.connectedWorkerCount === undefined
            ? {}
            : { connectedWorkerCount: parsed.data.connectedWorkerCount }),
          temporalEnabled: parsed.data.temporalEnabled,
          temporalOk: parsed.data.temporalOk,
          temporalNamespace: parsed.data.temporalNamespace,
          temporalTaskQueue: parsed.data.temporalTaskQueue,
          githubAppAuthMode: parsed.data.githubAppAuthMode,
          ...(parsed.data.dbError === undefined ? {} : { dbError: parsed.data.dbError }),
          ...(parsed.data.eventBusError === undefined
            ? {}
            : { eventBusError: parsed.data.eventBusError }),
          ...(parsed.data.temporalError === undefined
            ? {}
            : { temporalError: parsed.data.temporalError }),
        };
      }
      if (response.status === 200) {
        throw new PermanentFactoryError(
          `Invalid schema from GET ${endpointPath}: ${parsed.error.issues.map((i) => i.message).join('; ')}`,
        );
      }
    }
  }

  throw formatBmfHttpError('GET', endpointPath, response.status, response.statusText, rawText);
}

/** Calls `GET /v1/platform/queues` and returns the Temporal task queue summary. */
export async function runBmfPlatformQueues(
  options: BmfPlatformBaseOptions = {},
): Promise<BmfPlatformQueuesReport> {
  const { serverUrl, accessToken } = await resolveBmfApiAuth(options);
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const endpointPath = '/v1/platform/queues';

  const response = await fetchFn(`${serverUrl}${endpointPath}`, {
    method: 'GET',
    headers: withCliTraceparent({
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
    }),
    redirect: 'error',
    signal: createRequestAbortSignal(
      options.timeoutMs ?? DEFAULT_PLATFORM_HTTP_TIMEOUT_MS,
      options.signal,
    ),
  });

  if (!response.ok) {
    const errText = await response.text().catch((): string => '');
    throw formatBmfHttpError('GET', endpointPath, response.status, response.statusText, errText);
  }

  let rawJson: unknown;
  try {
    rawJson = await response.json();
  } catch (err) {
    throw new PermanentFactoryError(`Invalid JSON response from GET ${endpointPath}`, {
      cause: err,
    });
  }

  const parsed = temporalQueueSummarySchema.safeParse(rawJson);
  if (!parsed.success) {
    throw new PermanentFactoryError(
      `Invalid schema from GET ${endpointPath}: ${parsed.error.issues.map((i) => i.message).join('; ')}`,
    );
  }

  return {
    ok: true,
    serverUrl,
    taskQueue: parsed.data.taskQueue,
    namespace: parsed.data.namespace,
    runningCount: parsed.data.runningCount,
    workflows: parsed.data.workflows,
  };
}

/** Calls `GET /v1/platform/operations` with optional tenant, status, and limit filters. */
export async function runBmfPlatformOps(
  options: BmfPlatformOpsOptions = {},
): Promise<BmfPlatformOpsReport> {
  let normalizedTenantId: string | undefined;
  if (options.tenantId !== undefined) {
    const parsedTenant = tenantIdSchema.safeParse(options.tenantId.trim());
    if (!parsedTenant.success) {
      throw new PermanentFactoryError(
        `Invalid '--tenant' value '${options.tenantId}': ${parsedTenant.error.issues.map((i) => i.message).join('; ')}`,
      );
    }
    normalizedTenantId = parsedTenant.data;
  }

  let normalizedStatus: PlatformOperationStatus | undefined;
  if (options.status !== undefined) {
    const parsedStatus = platformOperationStatusSchema.safeParse(options.status);
    if (!parsedStatus.success) {
      throw new PermanentFactoryError(`Invalid '--status' value '${String(options.status)}'`);
    }
    normalizedStatus = parsedStatus.data;
  }

  const limit = options.limit ?? DEFAULT_PLATFORM_OPS_LIMIT;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_PLATFORM_OPS_LIMIT) {
    throw new PermanentFactoryError(
      `Invalid '--limit' value '${String(limit)}': expected integer between 1 and ${MAX_PLATFORM_OPS_LIMIT}`,
    );
  }

  const { serverUrl, accessToken } = await resolveBmfApiAuth(options);
  const fetchFn: FetchLike = options.fetchFn ?? fetch;

  const query = new URLSearchParams();
  if (normalizedTenantId !== undefined) {
    query.set('tenantId', normalizedTenantId);
  }
  if (normalizedStatus !== undefined) {
    query.set('status', normalizedStatus);
  }
  if (options.limit !== undefined) {
    query.set('limit', String(limit));
  }
  const queryString = query.toString();
  const endpointPath =
    queryString.length > 0 ? `/v1/platform/operations?${queryString}` : '/v1/platform/operations';

  const response = await fetchFn(`${serverUrl}${endpointPath}`, {
    method: 'GET',
    headers: withCliTraceparent({
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
    }),
    redirect: 'error',
    signal: createRequestAbortSignal(
      options.timeoutMs ?? DEFAULT_PLATFORM_HTTP_TIMEOUT_MS,
      options.signal,
    ),
  });

  if (!response.ok) {
    const errText = await response.text().catch((): string => '');
    throw formatBmfHttpError('GET', endpointPath, response.status, response.statusText, errText);
  }

  let rawJson: unknown;
  try {
    rawJson = await response.json();
  } catch (err) {
    throw new PermanentFactoryError(`Invalid JSON response from GET ${endpointPath}`, {
      cause: err,
    });
  }

  const parsed = platformOperationsListResponseSchema.safeParse(rawJson);
  if (!parsed.success) {
    throw new PermanentFactoryError(
      `Invalid schema from GET ${endpointPath}: ${parsed.error.issues.map((i) => i.message).join('; ')}`,
    );
  }

  return {
    ok: true,
    serverUrl,
    ...(normalizedTenantId === undefined ? {} : { tenantId: normalizedTenantId }),
    ...(normalizedStatus === undefined ? {} : { status: normalizedStatus }),
    limit,
    operations: parsed.data.operations,
  };
}

/** Polls `GET /v1/platform/operations/:operationId` until the operation completes or fails. */
export async function watchBmfPlatformOperation(
  options: BmfPlatformWatchOperationOptions,
): Promise<BmfPlatformOperationWatchReport> {
  const operationId = validateOperationId(options.operationId);
  const { serverUrl, accessToken } = await resolveBmfApiAuth(options);
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const nowMs = options.nowMs ?? Date.now;
  const sleepMs = options.sleepMs ?? defaultBmfSleepMs;
  const endpointPath = `/v1/platform/operations/${encodeURIComponent(operationId)}`;

  const polled = await pollOperationUntilTerminal({
    serverUrl,
    accessToken,
    path: endpointPath,
    operationId,
    fetchFn,
    nowMs,
    sleepMs,
    ...(options.pollIntervalMs === undefined ? {} : { pollIntervalMs: options.pollIntervalMs }),
    ...(options.pollTimeoutMs === undefined ? {} : { pollTimeoutMs: options.pollTimeoutMs }),
    ...(options.timeoutMs === undefined ? {} : { requestTimeoutMs: options.timeoutMs }),
    ...(options.signal === undefined ? {} : { signal: options.signal }),
    ...(options.onPollUpdate === undefined ? {} : { onPollUpdate: options.onPollUpdate }),
  });

  return {
    ok: polled.operation.status === 'completed',
    serverUrl,
    operation: polled.operation,
    polls: polled.polls,
  };
}
