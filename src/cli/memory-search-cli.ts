/**
 * @fileoverview Pure domain HTTP client for `bmf memory search`
 * (`POST /v1/memory/search`). Keeps terminal rendering strictly in
 * `src/cli/bmf-ui.ts` and CLI flag wiring in `src/cli/factory-cli.ts`.
 */

import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { z } from 'zod';

import { PermanentFactoryError } from '../domain/errors.js';
import { withCliTraceparent } from '../observability/cli-telemetry.js';
import { MEMORY_FACT_KINDS, type MemoryFactKind } from '../domain/memory-schemas.js';
import { tenantIdSchema } from '../domain/tenant-schemas.js';
import type { FactoryAuthOptions } from './factory-auth.js';
import {
  createRequestAbortSignal,
  formatBmfHttpError,
  resolveBmfApiAuth,
} from './factory-platform.js';
import { resolveCliRepoSlug, type ResolveCliRepoOptions } from './work-graph-cli.js';

/** Default maximum number of results returned by `bmf memory search`. */
export const DEFAULT_MEMORY_SEARCH_LIMIT = 10;

/** Maximum allowed `--limit` for `bmf memory search`. */
export const MAX_MEMORY_SEARCH_LIMIT = 100;

const MEMORY_SEARCH_HTTP_TIMEOUT_MS = 30_000;

const searchFactSchema = z.object({
  id: z.string().min(1),
  kind: z.enum(MEMORY_FACT_KINDS),
  statement: z.string().optional(),
  summary: z.string().optional(),
  title: z.string().optional(),
  content: z.string().optional(),
  status: z.string().optional(),
  stratum: z.number().int().optional(),
  repo: z.string().optional(),
  confidence: z.number().optional(),
  score: z.number().optional(),
  createdAt: z.string().optional(),
  updatedAt: z.string().optional(),
});

const searchCheckpointSchema = z.object({
  id: z.string().optional(),
  sessionId: z.string().optional(),
  summary: z.string().optional(),
  goal: z.string().optional(),
  nextStep: z.string().optional(),
  updatedAt: z.string().optional(),
  createdAt: z.string().optional(),
});

const searchSourceCardSchema = z.object({
  title: z.string(),
  sourceType: z.string(),
  url: z.string().nullable().optional(),
  turnIndex: z.number().int().optional(),
  excerpt: z.string(),
  repo: z.string().optional(),
  timestamp: z.string().optional(),
});

const memorySearchResponseSchema = z.object({
  ok: z.literal(true),
  tenantId: z.string().min(1),
  facts: z.array(searchFactSchema).default([]),
  checkpoints: z.array(searchCheckpointSchema).default([]),
  sourceCards: z.array(searchSourceCardSchema).optional(),
  abstain: z.boolean().optional(),
  abstainReason: z.string().optional(),
});

/** Fact item returned by `bmf memory search`. */
export type BmfMemorySearchFact = z.infer<typeof searchFactSchema>;

/** Checkpoint item returned by `bmf memory search`. */
export type BmfMemorySearchCheckpoint = z.infer<typeof searchCheckpointSchema>;

/** Compact transcript/Slack excerpt card returned by `bmf memory search`. */
export type BmfMemorySearchSourceCard = z.infer<typeof searchSourceCardSchema>;

/** Options accepted by `runBmfMemorySearch`. */
export interface BmfMemorySearchOptions extends FactoryAuthOptions, ResolveCliRepoOptions {
  readonly query: string;
  readonly repo?: string;
  readonly tenantId?: string;
  readonly limit?: number;
  readonly kinds?: readonly MemoryFactKind[];
  readonly files?: readonly string[];
  readonly symbols?: readonly string[];
  readonly includeTurns?: boolean;
  readonly token?: string;
  readonly timeoutMs?: number;
}

/** Normalized response returned by `runBmfMemorySearch`. */
export interface BmfMemorySearchReport {
  readonly ok: true;
  readonly serverUrl: string;
  readonly tenantId: string;
  readonly repo: string;
  readonly query: string;
  readonly facts: readonly BmfMemorySearchFact[];
  readonly checkpoints: readonly BmfMemorySearchCheckpoint[];
  readonly sourceCards: readonly BmfMemorySearchSourceCard[];
  readonly abstain: boolean;
  readonly abstainReason?: string;
}

/** Searches the Factory Memory Vault for ranked facts, checkpoints, and source excerpts. */
export async function runBmfMemorySearch(
  options: BmfMemorySearchOptions,
): Promise<BmfMemorySearchReport> {
  const query = options.query.trim();
  if (query.length === 0) {
    throw new PermanentFactoryError('Search query must be non-empty');
  }
  if (query.length > 4_000) {
    throw new PermanentFactoryError('Search query must be at most 4000 characters');
  }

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

  const limit = options.limit ?? DEFAULT_MEMORY_SEARCH_LIMIT;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_MEMORY_SEARCH_LIMIT) {
    throw new PermanentFactoryError(
      `Flag '--limit' must be an integer between 1 and ${MAX_MEMORY_SEARCH_LIMIT}`,
    );
  }

  const repo = await resolveCliRepoSlug(options.repo, {
    ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
    ...(options.execGit === undefined ? {} : { execGit: options.execGit }),
  });

  const { serverUrl, accessToken } = await resolveBmfApiAuth(options);
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const searchPath = '/v1/memory/search';
  const timeoutMs = options.timeoutMs ?? MEMORY_SEARCH_HTTP_TIMEOUT_MS;

  const response = await fetchFn(`${serverUrl}${searchPath}`, {
    method: 'POST',
    headers: withCliTraceparent({
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    }),
    body: JSON.stringify({
      repo,
      queryText: query,
      limit,
      includeTurns: options.includeTurns ?? true,
      ...(normalizedTenantId === undefined ? {} : { tenantId: normalizedTenantId }),
      ...(options.kinds === undefined || options.kinds.length === 0
        ? {}
        : { kinds: options.kinds }),
      ...(options.files === undefined || options.files.length === 0
        ? {}
        : { files: options.files }),
      ...(options.symbols === undefined || options.symbols.length === 0
        ? {}
        : { symbols: options.symbols }),
    }),
    redirect: 'error',
    signal: createRequestAbortSignal(timeoutMs, options.signal),
  });

  if (!response.ok) {
    const errText = await response.text().catch((): string => '');
    throw formatBmfHttpError('POST', searchPath, response.status, response.statusText, errText);
  }

  let body: unknown;
  try {
    body = await response.json();
  } catch (err) {
    throw new PermanentFactoryError(`Invalid JSON response from POST ${searchPath}`, {
      cause: err,
    });
  }

  const parsed = memorySearchResponseSchema.safeParse(body);
  if (!parsed.success) {
    throw new PermanentFactoryError(
      `Invalid search response schema from POST ${searchPath}: ${parsed.error.issues.map((i) => i.message).join('; ')}`,
    );
  }

  return {
    ok: true,
    serverUrl,
    tenantId: parsed.data.tenantId,
    repo,
    query,
    facts: parsed.data.facts,
    checkpoints: parsed.data.checkpoints,
    sourceCards: parsed.data.sourceCards ?? [],
    abstain: parsed.data.abstain ?? false,
    ...(parsed.data.abstainReason === undefined
      ? {}
      : { abstainReason: parsed.data.abstainReason }),
  };
}
