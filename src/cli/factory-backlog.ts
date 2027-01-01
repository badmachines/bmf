/**
 * @fileoverview Pure HTTP & MCP client helpers for `bmf tasks backlog`,
 * `bmf tasks dispatch`, `bmf tasks claim`, and `bmf tasks advance`.
 *
 * Keeps all terminal presentation in `src/cli/bmf-ui.ts` and CLI flag wiring
 * in `src/cli/work-graph-cli.ts` / `src/cli/factory-cli.ts`.
 */

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { z } from 'zod';

import { PermanentFactoryError } from '../domain/errors.js';
import { tenantIdSchema } from '../domain/tenant-schemas.js';
import { withCliTraceparent } from '../observability/cli-telemetry.js';
import { BMF_PACKAGE_VERSION } from '../version.js';
import type { FactoryAuthOptions } from './factory-auth.js';
import {
  createRequestAbortSignal,
  formatBmfHttpError,
  resolveBmfApiAuth,
} from './factory-platform.js';
import {
  resolveCliRepoSlug,
  type ResolveCliRepoOptions,
  type ReviewSatisfiedBy,
} from './work-graph-cli.js';
export { REVIEW_SATISFIED_BY_VALUES, type ReviewSatisfiedBy } from './work-graph-cli.js';

const DEFAULT_BACKLOG_LIMIT = 50;
const MAX_BACKLOG_LIMIT = 200;
const DEFAULT_BACKLOG_TIMEOUT_MS = 30_000;

export const DISPATCH_MODES = ['propose-patch', 'read-only', 'verify-only'] as const;
export type DispatchMode = (typeof DISPATCH_MODES)[number];

export const TASK_ADVANCE_STAGES = [
  'triage',
  'ready',
  'claimed',
  'working',
  'blocked',
  'handoff',
  'review',
  'verify',
  'done',
  'cancelled',
] as const;

const backlogSessionItemSchema = z.object({
  sessionId: z.string().min(1),
  tenantId: z.string().min(1).optional(),
  repo: z.string().min(1),
  title: z.string().nullable().optional(),
  description: z.string().optional(),
  phase: z.string().min(1),
  stage: z.string().min(1),
  triageType: z.string().nullable().optional(),
  triageSize: z.string().nullable().optional(),
  recommendedMode: z.string().nullable().optional(),
  temporalWorkflowId: z.string().nullable().optional(),
  createdAt: z.string().optional(),
  updatedAt: z.string().optional(),
});

const backlogListPayloadSchema = z.object({
  sessions: z.array(backlogSessionItemSchema).default([]),
  count: z.number().int().nonnegative().optional(),
});

const dispatchResponseSchema = z.object({
  ok: z.literal(true),
  backlogSessionId: z.string().min(1),
  session: z.object({
    sessionId: z.string().min(1),
    tenantId: z.string().min(1),
    repo: z.string().min(1),
    phase: z.string().min(1),
    stage: z.string().optional(),
    temporalWorkflowId: z.string().nullable().optional(),
  }),
});

const authMeTenantSchema = z.object({
  tenantId: z.string().min(1),
  allowedRepos: z.array(z.string()).default([]),
  accountLogin: z.string().optional(),
});

const authMeResponseSchema = z.object({
  authenticated: z.boolean(),
  tenantId: z.string().optional(),
  tenants: z.array(authMeTenantSchema).default([]),
});

export type BacklogSessionItem = z.infer<typeof backlogSessionItemSchema>;
export type DispatchBacklogReport = z.infer<typeof dispatchResponseSchema>;

export interface FactoryBacklogBaseOptions extends FactoryAuthOptions, ResolveCliRepoOptions {
  readonly tenantId?: string;
  readonly token?: string;
  readonly timeoutMs?: number;
}

export interface ListFactoryBacklogOptions extends FactoryBacklogBaseOptions {
  readonly repo?: string;
  readonly limit?: number;
}

export interface ListFactoryBacklogReport {
  readonly serverUrl: string;
  readonly repo?: string;
  readonly count: number;
  readonly sessions: readonly BacklogSessionItem[];
}

export interface DispatchFactoryBacklogOptions extends FactoryBacklogBaseOptions {
  readonly sessionId: string;
  readonly mode?: DispatchMode;
  readonly baseBranch?: string;
}

export interface ClaimFactoryTaskOptions extends FactoryBacklogBaseOptions {
  readonly sessionId: string;
  readonly agentId?: string;
}

export interface AdvanceFactoryTaskOptions extends FactoryBacklogBaseOptions {
  readonly sessionId: string;
  readonly stage: string;
  readonly agentId: string;
  readonly leaseEpoch: number;
  readonly evidence?: string;
  readonly reviewSatisfiedBy?: ReviewSatisfiedBy;
}

function buildAuthHeaders(
  accessToken: string,
  tenantId: string | undefined,
): Record<string, string> {
  return withCliTraceparent({
    Authorization: `Bearer ${accessToken}`,
    Accept: 'application/json, text/event-stream',
    ...(tenantId === undefined ? {} : { 'X-Factory-Tenant-Id': tenantId }),
  });
}

function parseToolTextJson(result: unknown, toolLabel: string): unknown {
  const envelope = z
    .object({
      isError: z.boolean().optional(),
      content: z
        .array(
          z.object({
            type: z.string(),
            text: z.string().optional(),
          }),
        )
        .default([]),
    })
    .safeParse(result);

  if (!envelope.success) {
    throw new PermanentFactoryError(`Invalid MCP response from ${toolLabel}`);
  }
  const textPart = envelope.data.content.find((item) => item.type === 'text' && item.text !== undefined);
  const rawText = textPart?.text ?? '';
  if (envelope.data.isError === true) {
    throw new PermanentFactoryError(rawText.length > 0 ? rawText : `${toolLabel} failed`);
  }
  if (rawText.trim().length === 0) {
    return {};
  }
  try {
    const parsed: unknown = JSON.parse(rawText);
    return parsed;
  } catch {
    throw new PermanentFactoryError(`Non-JSON MCP response from ${toolLabel}: ${rawText.slice(0, 240)}`);
  }
}

async function callFactoryTaskMcp(
  options: FactoryBacklogBaseOptions,
  args: Record<string, unknown>,
  toolLabel: string,
): Promise<{ readonly serverUrl: string; readonly payload: unknown }> {
  const normalizedTenantId =
    options.tenantId === undefined ? undefined : tenantIdSchema.parse(options.tenantId.trim());
  const { serverUrl, accessToken } = await resolveBmfApiAuth(options);
  const fetchFn: FetchLike = options.fetchFn ?? fetch;

  const transport = new StreamableHTTPClientTransport(new URL(`${serverUrl}/v1/mcp`), {
    requestInit: {
      headers: buildAuthHeaders(accessToken, normalizedTenantId),
    },
    fetch: fetchFn,
  });
  const client = new Client({
    name: 'badmachines-factory-cli',
    version: BMF_PACKAGE_VERSION,
  });

  try {
    await client.connect(transport);
    const result = await client.callTool({
      name: 'task',
      arguments: args,
    });
    return {
      serverUrl,
      payload: parseToolTextJson(result, toolLabel),
    };
  } finally {
    await client.close().catch((): undefined => undefined);
  }
}

async function resolveTenantIdForDispatch(params: {
  readonly serverUrl: string;
  readonly accessToken: string;
  readonly explicitTenantId?: string;
  readonly fetchFn: FetchLike;
  readonly timeoutMs: number;
}): Promise<string> {
  if (params.explicitTenantId !== undefined) {
    const parsed = tenantIdSchema.safeParse(params.explicitTenantId.trim());
    if (!parsed.success) {
      throw new PermanentFactoryError(`Invalid '--tenant' value '${params.explicitTenantId}'`);
    }
    return parsed.data;
  }

  const meRes = await params.fetchFn(`${params.serverUrl}/v1/auth/me`, {
    method: 'GET',
    headers: withCliTraceparent({
      Authorization: `Bearer ${params.accessToken}`,
      Accept: 'application/json',
    }),
    signal: createRequestAbortSignal(params.timeoutMs),
  });
  if (!meRes.ok) {
    throw formatBmfHttpError(
      'GET',
      '/v1/auth/me',
      meRes.status,
      meRes.statusText,
      await meRes.text(),
    );
  }
  const meParsed = authMeResponseSchema.safeParse(await meRes.json());
  if (!meParsed.success || !meParsed.data.authenticated) {
    throw new PermanentFactoryError(
      'Unable to resolve tenantId from /v1/auth/me. Pass --tenant <tenant-id>.',
    );
  }
  if (meParsed.data.tenantId !== undefined && meParsed.data.tenantId.length > 0) {
    return meParsed.data.tenantId;
  }
  const firstTenant = meParsed.data.tenants[0];
  if (meParsed.data.tenants.length === 1 && firstTenant !== undefined) {
    return firstTenant.tenantId;
  }
  throw new PermanentFactoryError(
    'Multiple or no active tenants found for your session. Pass --tenant <tenant-id>.',
  );
}

/** Lists unclaimed ready backlog tasks via Factory MCP `task(action='list')`. */
export async function listFactoryBacklog(
  options: ListFactoryBacklogOptions = {},
): Promise<ListFactoryBacklogReport> {
  const limit = options.limit ?? DEFAULT_BACKLOG_LIMIT;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_BACKLOG_LIMIT) {
    throw new PermanentFactoryError(
      `Flag '--limit' must be an integer between 1 and ${MAX_BACKLOG_LIMIT}`,
    );
  }

  let repo = options.repo;
  if (repo === undefined) {
    try {
      repo = await resolveCliRepoSlug(undefined, {
        ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
        ...(options.execGit === undefined ? {} : { execGit: options.execGit }),
      });
    } catch {
      repo = undefined;
    }
  } else {
    repo = await resolveCliRepoSlug(repo, {
      ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
      ...(options.execGit === undefined ? {} : { execGit: options.execGit }),
    });
  }

  const { serverUrl, payload } = await callFactoryTaskMcp(
    options,
    {
      action: 'list',
      ...(repo === undefined ? {} : { repo }),
      limit,
    },
    "task(action='list')",
  );
  const parsed = backlogListPayloadSchema.safeParse(payload);
  if (!parsed.success) {
    throw new PermanentFactoryError(
      `Invalid backlog response: ${parsed.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  return {
    serverUrl,
    ...(repo === undefined ? {} : { repo }),
    count: parsed.data.count ?? parsed.data.sessions.length,
    sessions: parsed.data.sessions,
  };
}

/** Dispatches an unclaimed backlog session onto a Factory remote worker. */
export async function dispatchFactoryBacklog(
  options: DispatchFactoryBacklogOptions,
): Promise<DispatchBacklogReport> {
  const sessionId = options.sessionId.trim();
  if (sessionId.length === 0) {
    throw new PermanentFactoryError('Session ID is required');
  }
  const mode = options.mode ?? 'propose-patch';
  const timeoutMs = options.timeoutMs ?? DEFAULT_BACKLOG_TIMEOUT_MS;
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const { serverUrl, accessToken } = await resolveBmfApiAuth(options);
  const tenantId = await resolveTenantIdForDispatch({
    serverUrl,
    accessToken,
    ...(options.tenantId === undefined ? {} : { explicitTenantId: options.tenantId }),
    fetchFn,
    timeoutMs,
  });

  const dispatchPath = `/v1/sessions/${encodeURIComponent(sessionId)}/dispatch`;
  const response = await fetchFn(`${serverUrl}${dispatchPath}`, {
    method: 'POST',
    headers: withCliTraceparent({
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Factory-Tenant-Id': tenantId,
    }),
    body: JSON.stringify({
      tenantId,
      mode,
      ...(options.baseBranch === undefined ? {} : { baseBranch: options.baseBranch }),
    }),
    signal: createRequestAbortSignal(timeoutMs),
  });
  if (!response.ok) {
    throw formatBmfHttpError(
      'POST',
      dispatchPath,
      response.status,
      response.statusText,
      await response.text(),
    );
  }
  const parsed = dispatchResponseSchema.safeParse(await response.json());
  if (!parsed.success) {
    throw new PermanentFactoryError(
      `Invalid dispatch response: ${parsed.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  return parsed.data;
}

/** Claims a ready backlog session via Factory MCP `task(action='claim')`. */
export async function claimFactoryTask(
  options: ClaimFactoryTaskOptions,
): Promise<unknown> {
  const sessionId = options.sessionId.trim();
  if (sessionId.length === 0) {
    throw new PermanentFactoryError('Session ID is required');
  }
  const { payload } = await callFactoryTaskMcp(
    options,
    {
      action: 'claim',
      sessionId,
      ...(options.agentId === undefined ? {} : { agentId: options.agentId }),
    },
    "task(action='claim')",
  );
  return payload;
}

/** Advances a claimed task's stage via Factory MCP `task(action='advance')`. */
export async function advanceFactoryTask(
  options: AdvanceFactoryTaskOptions,
): Promise<unknown> {
  const sessionId = options.sessionId.trim();
  if (sessionId.length === 0) {
    throw new PermanentFactoryError('Session ID is required');
  }
  const stage = options.stage.trim();
  if (stage.length === 0) {
    throw new PermanentFactoryError('Target stage is required');
  }
  const agentId = options.agentId.trim();
  if (agentId.length === 0) {
    throw new PermanentFactoryError('Agent ID is required');
  }
  if (!Number.isSafeInteger(options.leaseEpoch) || options.leaseEpoch < 1) {
    throw new PermanentFactoryError('Lease epoch must be a positive integer');
  }
  const { payload } = await callFactoryTaskMcp(
    options,
    {
      action: 'advance',
      sessionId,
      agentId,
      leaseEpoch: options.leaseEpoch,
      nextStage: stage,
      ...(options.evidence === undefined ? {} : { verificationEvidence: options.evidence }),
      ...(options.reviewSatisfiedBy === undefined
        ? {}
        : { reviewSatisfiedBy: options.reviewSatisfiedBy }),
    },
    "task(action='advance')",
  );
  return payload;
}
