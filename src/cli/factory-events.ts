/**
 * @fileoverview Zero-polling SSE client & domain module for `bmf events wait` and
 * `bmf events listen` over Factory's `GET /v1/events/stream` endpoint.
 *
 * Keeps terminal chrome strictly out of this module (human rendering lives in
 * `src/cli/bmf-ui.ts` and declarative CLI wiring lives in `src/cli/factory-cli.ts`).
 *
 * Highlights:
 * - Native `fetch` streaming with spec-compliant UTF-8 chunk-safe SSE framing
 *   (`id:`, `event:`, multi-line `data:`, `retry:`, and `: keepalive` comments).
 * - Exponential backoff + jitter reconnect on transient stream drops / HTTP 5xx,
 *   forwarding `Last-Event-ID: <lastSeenSeq>` with client-side sequence deduplication
 *   so zero events are missed or duplicated; fail-fast on non-retryable 4xx (`400`/`401`/`403`/`404`).
 * - Crash-safe atomic `--cursor-file` persistence (`tmp` + `fsync` + `rename`).
 * - Safe `--exec` delivery (`shell: false`, quote-aware argv parsing rejecting unquoted
 *   shell metacharacters, event JSON on stdin, `FACTORY_EVENT_*` + `FACTORY_TENANT_ID`
 *   env vars, scrubbed Factory bearer tokens, strictly sequential execution).
 */

import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { z } from 'zod';

import { withCliTraceparent } from '../observability/cli-telemetry.js';

import {
  isBlockedGitEnvKey,
  ProcessTimeoutError,
  runProcess,
  type RunProcessOptions,
  type RunProcessResult,
} from '../adapters/process.js';
import { PermanentFactoryError } from '../domain/errors.js';
import { jsonObjectSchema, type JsonObject } from '../domain/ingest-schemas.js';
import { repoSlugSchema } from '../domain/schemas.js';
import { tenantIdSchema } from '../domain/tenant-schemas.js';
import {
  resolveGitCwdRepoDetail,
  type ResolveRepoFromGitCwdOptions,
} from '../lib/memory-sync-discovery.js';
import {
  ensureValidFactoryAuth,
  normalizeFactoryServerUrl,
  resolveFactoryServerUrl,
  type FactoryAuthOptions,
} from './factory-auth.js';
import {
  createRequestAbortSignal,
  defaultBmfSleepMs,
  formatBmfHttpError,
} from './factory-platform.js';

export const DEFAULT_EVENTS_WAIT_TIMEOUT_SECONDS = 1_800;
export const MAX_EVENTS_WAIT_TIMEOUT_SECONDS = 86_400;
export const DEFAULT_EVENTS_WAIT_COUNT = 1;
export const MAX_EVENTS_WAIT_COUNT = 10_000;
export const EVENTS_WAIT_TIMEOUT_EXIT_CODE = 124;
export const DEFAULT_EXEC_TIMEOUT_SECONDS = 60;
export const MAX_EXEC_TIMEOUT_SECONDS = 3_600;
export const DEFAULT_RECONNECT_BASE_DELAY_MS = 500;
export const DEFAULT_RECONNECT_MAX_DELAY_MS = 30_000;

const AUTH_ME_TIMEOUT_MS = 15_000;
const HEALTHY_CONNECTION_RESET_MS = 10_000;
const MAX_SSE_LINE_CHARS = 8 * 1024 * 1024;
const MAX_SSE_FRAME_CHARS = 8 * 1024 * 1024;
const MAX_SERVER_RETRY_MS = 60_000;
const MAX_RETRY_AFTER_MS = 60_000;
const MAX_EVENT_TYPES_FILTER = 64;
const MAX_EXEC_OUTPUT_BYTES = 1024 * 1024;

const EVENT_TYPE_TOKEN_RE = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$/;
const HEAD_SHA_PREFIX_RE = /^[0-9a-fA-F]{7,40}$/;
const UNQUOTED_SHELL_META_RE = /[;|&<>`$()\r\n]/;

const SCRUBBED_EXEC_SECRET_ENV_KEYS: ReadonlySet<string> = new Set([
  'FACTORY_API_TOKEN',
  'BMF_API_TOKEN',
  'FACTORY_REVIEW_TOKEN',
  'FACTORY_ADMIN_TOKEN',
  'FACTORY_MCP_TOKEN',
  'FACTORY_WORKER_TOKEN',
  'DATABASE_URL',
]);

const authMeTenantEntrySchema = z.object({
  tenantId: z.string().min(1),
  accountLogin: z.string().min(1).optional(),
});

const authMeSummarySchema = z.object({
  ok: z.literal(true),
  authenticated: z.boolean(),
  tenantId: z.string().min(1).nullable().optional(),
  tenants: z.array(authMeTenantEntrySchema).default([]),
});

const eventsCursorFileSchema = z.strictObject({
  version: z.literal(1),
  tenantId: tenantIdSchema,
  seq: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER),
  updatedAt: z.iso.datetime({ offset: true }),
});

/** Parsed SSE frame emitted by `SseFrameParser`. */
export interface SseFrame {
  readonly id?: string;
  readonly event?: string;
  readonly data: string;
  readonly retryMs?: number;
}

/** Validated Factory event decoded from a `/v1/events/stream` SSE frame. */
export interface ReceivedFactoryEvent {
  readonly seq?: number;
  readonly type: string;
  readonly eventId?: string;
  readonly tenantId: string;
  readonly occurredAt?: string;
  readonly repo?: string;
  readonly sessionId?: string;
  readonly prNumber?: number;
  readonly headSha?: string;
  readonly event: JsonObject;
}

/** Persisted cursor file state for crash-safe `bmf events listen --cursor-file` resume. */
export interface BmfEventsCursorState {
  readonly version: 1;
  readonly tenantId: string;
  readonly seq: number;
  readonly updatedAt: string;
}

/** Resolved server URL and bearer access token for `/v1/events/stream`. */
export interface ResolvedBmfEventsAuth {
  readonly serverUrl: string;
  readonly accessToken: string;
  readonly getAccessToken?: (opts?: { readonly forceRefresh?: boolean }) => Promise<string>;
}

/** Server-side filter parameters accepted by `GET /v1/events/stream`. */
export interface BmfEventsStreamFilters {
  readonly tenantId: string;
  readonly sinceSeq?: number;
  readonly repo?: string;
  readonly prNumber?: number;
  readonly headSha?: string;
  readonly types?: readonly string[];
}

/** Parsed `--exec` command ready for safe `shell: false` invocation. */
export interface ParsedExecCommand {
  readonly bin: string;
  readonly argv: readonly string[];
}

/** Injectable subprocess runner for deterministic unit tests. */
export type EventsExecRunner = (options: RunProcessOptions) => Promise<RunProcessResult>;

/** Reconnect metadata delivered to `onReconnect` callbacks during SSE stream retries. */
export interface BmfEventsReconnectInfo {
  readonly attempt: number;
  readonly delayMs: number;
  readonly reason: string;
  readonly lastSeenSeq?: number;
}

/** Shared options for `runBmfEventsWait` and `runBmfEventsListen`. */
export interface BmfEventsBaseOptions extends FactoryAuthOptions {
  readonly tenant?: string;
  readonly repo?: string;
  readonly currentRepo?: boolean;
  readonly prNumber?: number;
  readonly headSha?: string;
  readonly types?: readonly string[] | string;
  readonly sinceSeq?: number;
  readonly token?: string;
  readonly cwd?: string;
  readonly execGit?: ResolveRepoFromGitCwdOptions['execGit'];
  readonly reconnectBaseDelayMs?: number;
  readonly reconnectMaxDelayMs?: number;
  readonly random?: () => number;
  readonly onReconnect?: (info: BmfEventsReconnectInfo) => void;
}

/** Options for `runBmfEventsWait`. */
export interface BmfEventsWaitOptions extends BmfEventsBaseOptions {
  readonly timeoutSeconds?: number;
  readonly count?: number;
  readonly onEvent?: (event: ReceivedFactoryEvent, receivedCount: number) => void;
}

/** Outcome returned by `runBmfEventsWait`. */
export type BmfEventsWaitResult =
  | {
      readonly ok: true;
      readonly timedOut: false;
      readonly exitCode: 0;
      readonly serverUrl: string;
      readonly tenantId: string;
      readonly count: number;
      readonly lastSeq: number | null;
      readonly event?: ReceivedFactoryEvent;
      readonly events: readonly ReceivedFactoryEvent[];
    }
  | {
      readonly ok: false;
      readonly timedOut: true;
      readonly exitCode: typeof EVENTS_WAIT_TIMEOUT_EXIT_CODE;
      readonly serverUrl: string;
      readonly tenantId: string;
      readonly timeoutSeconds: number;
      readonly receivedCount: number;
      readonly expectedCount: number;
      readonly lastSeq: number | null;
      readonly events: readonly ReceivedFactoryEvent[];
      readonly error: string;
    };

/** Outcome of a single `--exec` handler invocation during `bmf events listen`. */
export interface BmfEventsExecOutcome {
  readonly ok: boolean;
  readonly exitCode: number | null;
  readonly exitSignal: NodeJS.Signals | null;
  readonly durationMs: number;
  readonly error?: string;
}

/** Options for `runBmfEventsListen`. */
export interface BmfEventsListenOptions extends BmfEventsBaseOptions {
  readonly cursorFile?: string;
  readonly execCommand?: string;
  readonly execTimeoutSeconds?: number;
  readonly execRunner?: EventsExecRunner;
  readonly installSignalHandlers?: boolean;
  readonly onEvent?: (event: ReceivedFactoryEvent) => void | Promise<void>;
  readonly onExecError?: (message: string, event: ReceivedFactoryEvent) => void;
}

/** Summary returned when `runBmfEventsListen` shuts down cleanly. */
export interface BmfEventsListenResult {
  readonly ok: true;
  readonly serverUrl: string;
  readonly tenantId: string;
  readonly processedCount: number;
  readonly execErrorCount: number;
  readonly lastSeq: number | null;
  readonly cursorFile?: string;
}

function isErrnoCode(err: unknown, code: string): boolean {
  return typeof err === 'object' && err !== null && 'code' in err && err.code === code;
}

function validateNonEmptyBearerToken(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || /[\r\n\0]/.test(trimmed)) {
    throw new PermanentFactoryError('Invalid bearer token: must be a single non-empty line');
  }
  return trimmed;
}

function stripControlCharsForEnv(raw: string): string {
  return raw.replaceAll(/[\0\r\n]/g, '');
}

/**
 * Resolves an explicit server URL override from `--url` or standard Factory/BMF env vars
 * (`BMF_API_URL`, `FACTORY_URL`, `FACTORY_API_URL`, `FACTORY_SERVER_URL`).
 */
export function resolveExplicitEventsServerUrl(
  explicitUrl: string | undefined,
  env: Readonly<Record<string, string | undefined>> = process.env,
): string | undefined {
  const candidate =
    explicitUrl?.trim() ||
    env['BMF_API_URL']?.trim() ||
    env['FACTORY_URL']?.trim() ||
    env['FACTORY_API_URL']?.trim() ||
    env['FACTORY_SERVER_URL']?.trim();
  if (candidate === undefined || candidate.length === 0) {
    return undefined;
  }
  return normalizeFactoryServerUrl(candidate);
}

/**
 * Resolves the target Factory server URL and bearer access token from `--token`,
 * `FACTORY_API_TOKEN` / `BMF_API_TOKEN`, or persisted `bmf login` OAuth 2.1 credentials.
 */
export async function resolveBmfEventsAuth(
  options: BmfEventsBaseOptions,
): Promise<ResolvedBmfEventsAuth> {
  const env = options.env ?? process.env;
  const explicitServerUrl = resolveExplicitEventsServerUrl(options.serverUrl, env);
  const explicitTokenRaw =
    options.token ?? env['FACTORY_API_TOKEN'] ?? env['BMF_API_TOKEN'];

  if (explicitTokenRaw !== undefined && explicitTokenRaw.trim().length > 0) {
    return {
      accessToken: validateNonEmptyBearerToken(explicitTokenRaw),
      serverUrl: explicitServerUrl ?? resolveFactoryServerUrl(undefined, env),
    };
  }

  const authOptions: FactoryAuthOptions = {
    ...options,
    ...(explicitServerUrl === undefined ? {} : { serverUrl: explicitServerUrl }),
  };
  const validAuth = await ensureValidFactoryAuth(authOptions);
  return {
    serverUrl: validAuth.auth.serverUrl,
    accessToken: validAuth.auth.accessToken,
    getAccessToken: async (opts?: { readonly forceRefresh?: boolean }): Promise<string> => {
      const refreshed = await ensureValidFactoryAuth({
        ...authOptions,
        ...(opts?.forceRefresh === undefined ? {} : { forceRefresh: opts.forceRefresh }),
      });
      return validateNonEmptyBearerToken(refreshed.auth.accessToken);
    },
  };
}

/**
 * Resolves the required `tenantId` for `/v1/events/stream` from `--tenant`,
 * `FACTORY_TENANT_ID` / `BMF_TENANT_ID`, or the authenticated account's default
 * tenant returned by `GET /v1/auth/me`.
 */
export async function resolveBmfEventsTenantId(params: {
  readonly explicitTenant?: string;
  readonly repo?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly serverUrl: string;
  readonly accessToken: string;
  readonly fetchFn: FetchLike;
  readonly signal?: AbortSignal;
}): Promise<string> {
  const env = params.env ?? process.env;
  const rawCandidate =
    params.explicitTenant?.trim() ||
    env['FACTORY_TENANT_ID']?.trim() ||
    env['BMF_TENANT_ID']?.trim();

  if (rawCandidate !== undefined && rawCandidate.length > 0) {
    const parsed = tenantIdSchema.safeParse(rawCandidate);
    if (!parsed.success) {
      throw new PermanentFactoryError(
        `Invalid '--tenant' value '${rawCandidate}': ${parsed.error.issues.map((i) => i.message).join('; ')}`,
      );
    }
    return parsed.data;
  }

  const endpointPath = '/v1/auth/me';
  const response = await params.fetchFn(`${params.serverUrl}${endpointPath}`, {
    method: 'GET',
    headers: withCliTraceparent({
      Authorization: `Bearer ${params.accessToken}`,
      Accept: 'application/json',
    }),
    redirect: 'error',
    signal: createRequestAbortSignal(AUTH_ME_TIMEOUT_MS, params.signal),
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

  const parsedMe = authMeSummarySchema.safeParse(rawJson);
  if (!parsedMe.success) {
    throw new PermanentFactoryError(
      `Invalid schema from GET ${endpointPath}: ${parsedMe.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  if (!parsedMe.data.authenticated) {
    throw new PermanentFactoryError(
      "Authentication rejected by GET /v1/auth/me (authenticated: false). Run 'bmf login' to authenticate.",
    );
  }

  const tenants = parsedMe.data.tenants;

  // Prefer the tenant owning `params.repo` when the authenticated account spans multiple tenants.
  if (params.repo !== undefined && tenants.length > 0) {
    const repoOwner = params.repo.split('/')[0]?.toLowerCase();
    if (repoOwner !== undefined && repoOwner.length > 0) {
      const ownerMatched = tenants.filter(
        (entry): boolean =>
          entry.accountLogin?.trim().toLowerCase() === repoOwner ||
          entry.tenantId.trim().toLowerCase() === repoOwner,
      );
      if (ownerMatched.length === 1 && ownerMatched[0] !== undefined) {
        const parsedMatched = tenantIdSchema.safeParse(ownerMatched[0].tenantId);
        if (parsedMatched.success) {
          return parsedMatched.data;
        }
      }
    }
  }

  if (parsedMe.data.tenantId !== undefined && parsedMe.data.tenantId !== null) {
    const parsedDefault = tenantIdSchema.safeParse(parsedMe.data.tenantId);
    if (parsedDefault.success) {
      return parsedDefault.data;
    }
  }

  if (tenants.length === 1 && tenants[0] !== undefined) {
    const parsedSingle = tenantIdSchema.safeParse(tenants[0].tenantId);
    if (parsedSingle.success) {
      return parsedSingle.data;
    }
  }

  if (tenants.length > 1) {
    const available = tenants.map((entry): string => entry.tenantId).join(', ');
    throw new PermanentFactoryError(
      `Multiple authorized tenants found (${available}); pass '--tenant <id>' explicitly.`,
    );
  }

  throw new PermanentFactoryError(
    "Unable to resolve a default Factory tenant from GET /v1/auth/me. Pass '--tenant <id>' explicitly.",
  );
}

/**
 * Resolves the optional `repo` filter from `--repo <owner/repo>` or `--current-repo`
 * (inspecting local git `remote.origin.url`). Fails closed on conflicting flags or
 * non-GitHub repositories when `--current-repo` is requested.
 */
export async function resolveBmfEventsRepo(params: {
  readonly repo?: string;
  readonly currentRepo?: boolean;
  readonly cwd?: string;
  readonly execGit?: ResolveRepoFromGitCwdOptions['execGit'];
}): Promise<string | undefined> {
  if (params.repo !== undefined && params.currentRepo === true) {
    throw new PermanentFactoryError("'--repo' and '--current-repo' cannot be combined");
  }

  if (params.repo !== undefined) {
    const normalized = params.repo.trim().toLowerCase();
    const parsed = repoSlugSchema.safeParse(normalized);
    if (!parsed.success) {
      throw new PermanentFactoryError(
        `Invalid '--repo' value '${params.repo}': expected 'owner/repo'`,
      );
    }
    return parsed.data;
  }

  if (params.currentRepo !== true) {
    return undefined;
  }

  const targetCwd = params.cwd ?? process.cwd();
  const resolution = await resolveGitCwdRepoDetail(
    targetCwd,
    params.execGit === undefined ? {} : { execGit: params.execGit },
  );

  switch (resolution.kind) {
    case 'github':
      return resolution.repo;
    case 'missing_dir':
      throw new PermanentFactoryError(
        `Cannot auto-detect repository for '--current-repo': directory '${targetCwd}' does not exist`,
      );
    case 'not_git_repo':
      throw new PermanentFactoryError(
        `Cannot auto-detect repository for '--current-repo': '${targetCwd}' is not inside a Git repository`,
      );
    case 'local_git_no_remote':
      throw new PermanentFactoryError(
        "Cannot auto-detect repository for '--current-repo': Git remote 'origin' is missing or invalid; pass '--repo owner/repo'",
      );
    case 'non_github_remote':
      throw new PermanentFactoryError(
        `Cannot auto-detect repository for '--current-repo': remote host '${resolution.host}' is not GitHub; pass '--repo owner/repo'`,
      );
    default: {
      const unreachable: never = resolution;
      throw new PermanentFactoryError(`Unexpected git repo resolution: ${String(unreachable)}`);
    }
  }
}

/** Parses and validates a comma-separated (or array) list of Factory event types. */
export function parseEventTypesCsv(raw: string | readonly string[]): readonly string[] {
  const parts = (typeof raw === 'string' ? raw.split(',') : raw.flatMap((entry) => entry.split(',')))
    .map((entry): string => entry.trim())
    .filter((entry): boolean => entry.length > 0);

  if (parts.length === 0) {
    throw new PermanentFactoryError(
      "Invalid '--types' value: expected at least one comma-separated event type",
    );
  }
  if (parts.length > MAX_EVENT_TYPES_FILTER) {
    throw new PermanentFactoryError(
      `Invalid '--types' value: at most ${MAX_EVENT_TYPES_FILTER} event types may be specified`,
    );
  }

  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const token of parts) {
    if (token.length > 64 || !EVENT_TYPE_TOKEN_RE.test(token)) {
      throw new PermanentFactoryError(
        `Invalid event type '${token}' in '--types': expected dot-separated lowercase identifier (e.g. github.check_run.completed)`,
      );
    }
    if (!seen.has(token)) {
      seen.add(token);
      deduped.push(token);
    }
  }
  return deduped;
}

/** Validates an optional commit SHA prefix (`7..40` hex chars), returning normalized lowercase. */
export function validateHeadShaFilter(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!HEAD_SHA_PREFIX_RE.test(trimmed)) {
    throw new PermanentFactoryError(
      `Invalid '--sha' value '${raw}': expected 7 to 40 hexadecimal characters`,
    );
  }
  return trimmed;
}

/** Validates a positive PR number filter. */
export function validatePrNumberFilter(value: number): number {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new PermanentFactoryError(
      `Invalid '--pr' value '${String(value)}': expected a positive integer`,
    );
  }
  return value;
}

/** Validates a non-negative `sinceSeq` stream sequence number. */
export function validateSinceSeqFilter(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new PermanentFactoryError(
      `Invalid '--since-seq' value '${String(value)}': expected a non-negative integer`,
    );
  }
  return value;
}

/** Builds the canonical `GET /v1/events/stream?...` URL matching Factory's server contract. */
export function buildEventsStreamUrl(
  serverUrl: string,
  filters: BmfEventsStreamFilters,
): string {
  const baseUrl = normalizeFactoryServerUrl(serverUrl);
  const query = new URLSearchParams();
  query.set('tenantId', filters.tenantId);
  if (filters.sinceSeq !== undefined) {
    query.set('sinceSeq', String(filters.sinceSeq));
  }
  if (filters.repo !== undefined) {
    query.set('repo', filters.repo);
  }
  if (filters.prNumber !== undefined) {
    query.set('prNumber', String(filters.prNumber));
  }
  if (filters.headSha !== undefined) {
    query.set('headSha', filters.headSha);
  }
  if (filters.types !== undefined && filters.types.length > 0) {
    query.set('types', filters.types.join(','));
  }
  return `${baseUrl}/v1/events/stream?${query.toString()}`;
}

/**
 * Quote-aware POSIX argv parser for `--exec` that executes with `shell: false`.
 * Rejects unquoted shell metacharacters (`;`, `|`, `&`, `<`, `>`, `` ` ``, `$`, `(`, `)`),
 * NUL bytes, and unterminated quotes so untrusted or accidental shell injection cannot occur.
 * Callers who intentionally require a shell pipeline must pass `/bin/sh -c '...'` explicitly.
 */
export function parseExecCommandArgv(command: string): ParsedExecCommand {
  if (command.includes('\0')) {
    throw new PermanentFactoryError("Invalid '--exec' command: must not contain NUL bytes");
  }
  const trimmed = command.trim();
  if (trimmed.length === 0) {
    throw new PermanentFactoryError("Invalid '--exec' command: must be non-empty");
  }

  const tokens: string[] = [];
  let current = '';
  let hasToken = false;
  let quote: "'" | '"' | null = null;

  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (ch === undefined) {
      break;
    }

    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }

    if (quote === '"') {
      if (ch === '"') {
        quote = null;
        continue;
      }
      if (ch === '\\') {
        const next = trimmed[i + 1];
        if (next === '"' || next === '\\') {
          current += next;
          i += 1;
          continue;
        }
      }
      current += ch;
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      continue;
    }

    if (ch === '\\') {
      const next = trimmed[i + 1];
      if (next === undefined) {
        throw new PermanentFactoryError(
          "Invalid '--exec' command: trailing backslash escape",
        );
      }
      current += next;
      hasToken = true;
      i += 1;
      continue;
    }

    if (ch === ' ' || ch === '\t') {
      if (hasToken) {
        tokens.push(current);
        current = '';
        hasToken = false;
      }
      continue;
    }

    if (UNQUOTED_SHELL_META_RE.test(ch)) {
      throw new PermanentFactoryError(
        `Invalid '--exec' command: unquoted shell metacharacter '${ch}' is not allowed (runs without a shell; wrap explicitly with '/bin/sh -c ...' if needed)`,
      );
    }

    current += ch;
    hasToken = true;
  }

  if (quote !== null) {
    throw new PermanentFactoryError(
      `Invalid '--exec' command: unterminated ${quote === "'" ? 'single' : 'double'} quote`,
    );
  }
  if (hasToken) {
    tokens.push(current);
  }

  const bin = tokens[0];
  if (bin === undefined || bin.length === 0) {
    throw new PermanentFactoryError("Invalid '--exec' command: missing executable name");
  }

  return {
    bin,
    argv: tokens.slice(1),
  };
}

/**
 * Stateful, UTF-8 chunk-boundary-safe WHATWG Server-Sent Events parser.
 * Handles `\n`, `\r\n` (including `\r` / `\n` split across chunks), bare `\r`,
 * multi-line `data:`, `id:`, `event:`, `retry:`, and `: comment` keepalive lines.
 */
export class SseFrameParser {
  private readonly decoder = new TextDecoder('utf-8');
  private readonly dataLines: string[] = [];
  private lineBuffer = '';
  private frameCharCount = 0;
  private pendingCr = false;
  private isFirstChunk = true;
  private eventName: string | undefined;
  private frameId: string | undefined;
  private retryMs: number | undefined;

  /** Feeds a binary chunk from an HTTP `ReadableStream` and returns all complete SSE frames. */
  pushChunk(chunk: Uint8Array): readonly SseFrame[] {
    let text = this.decoder.decode(chunk, { stream: true });
    if (text.length === 0) {
      return [];
    }
    if (this.isFirstChunk) {
      this.isFirstChunk = false;
      if (text.startsWith('\uFEFF')) {
        text = text.slice(1);
        if (text.length === 0) {
          return [];
        }
      }
    }
    return this.consumeText(text);
  }

  /** Flushes any remaining UTF-8 decoder bytes at EOF (does not dispatch unterminated frames). */
  finish(): readonly SseFrame[] {
    const tail = this.decoder.decode();
    return tail.length > 0 ? this.consumeText(tail) : [];
  }

  private consumeText(text: string): readonly SseFrame[] {
    if (text.length === 0) {
      return [];
    }
    const frames: SseFrame[] = [];
    let startIdx = 0;

    if (this.pendingCr) {
      this.pendingCr = false;
      if (text.startsWith('\n')) {
        startIdx = 1;
      }
    }

    for (let i = startIdx; i < text.length; i += 1) {
      const ch = text[i];
      if (ch === '\r') {
        const line = this.lineBuffer + text.slice(startIdx, i);
        this.lineBuffer = '';
        this.processLine(line, frames);
        if (i + 1 < text.length) {
          if (text[i + 1] === '\n') {
            i += 1;
          }
        } else {
          this.pendingCr = true;
        }
        startIdx = i + 1;
      } else if (ch === '\n') {
        const line = this.lineBuffer + text.slice(startIdx, i);
        this.lineBuffer = '';
        this.processLine(line, frames);
        startIdx = i + 1;
      }
    }

    if (startIdx < text.length) {
      const remainder = text.slice(startIdx);
      if (this.lineBuffer.length + remainder.length > MAX_SSE_LINE_CHARS) {
        throw new PermanentFactoryError(
          `SSE line exceeded maximum allowed size (${MAX_SSE_LINE_CHARS} chars)`,
        );
      }
      this.lineBuffer += remainder;
    }

    return frames;
  }

  private processLine(line: string, outFrames: SseFrame[]): void {
    if (line.length === 0) {
      if (this.dataLines.length > 0) {
        const frame: SseFrame = {
          ...(this.frameId === undefined ? {} : { id: this.frameId }),
          ...(this.eventName === undefined ? {} : { event: this.eventName }),
          data: this.dataLines.join('\n'),
          ...(this.retryMs === undefined ? {} : { retryMs: this.retryMs }),
        };
        outFrames.push(frame);
      }
      this.dataLines.length = 0;
      this.frameCharCount = 0;
      this.eventName = undefined;
      this.frameId = undefined;
      this.retryMs = undefined;
      return;
    }

    if (line.startsWith(':')) {
      return;
    }

    const colonIdx = line.indexOf(':');
    const field = colonIdx >= 0 ? line.slice(0, colonIdx) : line;
    let value = colonIdx >= 0 ? line.slice(colonIdx + 1) : '';
    if (value.startsWith(' ')) {
      value = value.slice(1);
    }

    switch (field) {
      case 'data': {
        this.frameCharCount += value.length + 1;
        if (this.frameCharCount > MAX_SSE_FRAME_CHARS) {
          throw new PermanentFactoryError(
            `SSE event payload exceeded maximum allowed size (${MAX_SSE_FRAME_CHARS} chars)`,
          );
        }
        this.dataLines.push(value);
        break;
      }
      case 'event': {
        this.eventName = value;
        break;
      }
      case 'id': {
        if (!value.includes('\0')) {
          this.frameId = value;
        }
        break;
      }
      case 'retry': {
        if (/^\d+$/.test(value)) {
          const parsed = Number(value);
          if (Number.isSafeInteger(parsed) && parsed >= 0) {
            this.retryMs = Math.min(parsed, MAX_SERVER_RETRY_MS);
          }
        }
        break;
      }
      default:
        break;
    }
  }
}

function parseOptionalSeq(rawId: string | undefined): number | undefined {
  if (rawId === undefined) {
    return undefined;
  }
  const trimmed = rawId.trim();
  if (trimmed.length === 0 || !/^\d+$/.test(trimmed)) {
    return undefined;
  }
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
}

function readOptionalStringField(obj: JsonObject, key: string): string | undefined {
  const value = obj[key];
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function readOptionalPositiveIntField(obj: JsonObject, key: string): number | undefined {
  const value = obj[key];
  if (typeof value !== 'number') {
    return undefined;
  }
  return Number.isSafeInteger(value) && value >= 1 ? value : undefined;
}

function readOptionalNonNegativeIntField(obj: JsonObject, key: string): number | undefined {
  const value = obj[key];
  if (typeof value !== 'number') {
    return undefined;
  }
  return Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

/** Parses and validates a raw SSE frame from `/v1/events/stream` into a `ReceivedFactoryEvent`. */
export function parseFactoryEventSseFrame(
  frame: SseFrame,
  fallbackTenantId: string,
): ReceivedFactoryEvent {
  let rawJson: unknown;
  try {
    rawJson = JSON.parse(frame.data);
  } catch (err) {
    throw new PermanentFactoryError('Invalid JSON payload in SSE event frame', { cause: err });
  }

  const parsedObj = jsonObjectSchema.safeParse(rawJson);
  if (!parsedObj.success) {
    throw new PermanentFactoryError('SSE event frame data must be a JSON object');
  }
  const payload = parsedObj.data;

  const seq =
    parseOptionalSeq(frame.id) ?? readOptionalNonNegativeIntField(payload, 'seq');
  const eventType =
    readOptionalStringField(payload, 'type') ??
    (frame.event !== undefined && frame.event.trim().length > 0 ? frame.event.trim() : undefined);
  if (eventType === undefined) {
    throw new PermanentFactoryError("SSE event frame is missing both 'event' header and JSON 'type'");
  }

  const eventId = readOptionalStringField(payload, 'eventId');
  const tenantId = readOptionalStringField(payload, 'tenantId') ?? fallbackTenantId;
  const occurredAt = readOptionalStringField(payload, 'occurredAt');
  const repo = readOptionalStringField(payload, 'repo');
  const sessionId = readOptionalStringField(payload, 'sessionId');
  const prNumber = readOptionalPositiveIntField(payload, 'prNumber');
  const headSha = readOptionalStringField(payload, 'headSha');

  return {
    ...(seq === undefined ? {} : { seq }),
    type: eventType,
    ...(eventId === undefined ? {} : { eventId }),
    tenantId,
    ...(occurredAt === undefined ? {} : { occurredAt }),
    ...(repo === undefined ? {} : { repo }),
    ...(sessionId === undefined ? {} : { sessionId }),
    ...(prNumber === undefined ? {} : { prNumber }),
    ...(headSha === undefined ? {} : { headSha }),
    event: payload,
  };
}

/**
 * Reads and validates an existing `--cursor-file`. Returns `null` when the file does
 * not exist (`ENOENT`); fails closed on malformed JSON or mismatched `tenantId`.
 */
export async function readEventsCursorFile(
  cursorPath: string,
  expectedTenantId: string,
): Promise<BmfEventsCursorState | null> {
  let rawText: string;
  try {
    rawText = await fs.readFile(cursorPath, 'utf8');
  } catch (err) {
    if (isErrnoCode(err, 'ENOENT')) {
      return null;
    }
    throw new PermanentFactoryError(
      `Failed reading cursor file '${cursorPath}': ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText);
  } catch (err) {
    throw new PermanentFactoryError(`Invalid JSON in cursor file '${cursorPath}'`, { cause: err });
  }

  const validated = eventsCursorFileSchema.safeParse(parsedJson);
  if (!validated.success) {
    throw new PermanentFactoryError(
      `Invalid cursor file '${cursorPath}': ${validated.error.issues.map((i) => i.message).join('; ')}`,
    );
  }

  if (validated.data.tenantId !== expectedTenantId) {
    throw new PermanentFactoryError(
      `Cursor file '${cursorPath}' belongs to tenant '${validated.data.tenantId}', not '${expectedTenantId}'`,
    );
  }

  return validated.data;
}

/** Atomically persists cursor state via same-directory temp file + `fsync` + `rename`. */
export async function writeEventsCursorFileAtomic(
  cursorPath: string,
  state: BmfEventsCursorState,
): Promise<void> {
  const validated = eventsCursorFileSchema.parse(state);
  const resolvedPath = path.resolve(cursorPath);
  const dirPath = path.dirname(resolvedPath);
  await fs.mkdir(dirPath, { recursive: true });

  const tmpPath = path.join(
    dirPath,
    `.${path.basename(resolvedPath)}.tmp.${process.pid}.${crypto.randomUUID()}`,
  );
  const serialized = `${JSON.stringify(validated)}\n`;

  try {
    const handle = await fs.open(tmpPath, 'w', 0o600);
    try {
      await handle.writeFile(serialized, 'utf8');
      await handle.sync();
    } finally {
      await handle.close();
    }
    await fs.rename(tmpPath, resolvedPath);
  } catch (err) {
    await fs.unlink(tmpPath).catch((): void => undefined);
    throw new PermanentFactoryError(
      `Failed persisting cursor file '${resolvedPath}': ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }
}

function isRetryableHttpStatus(status: number): boolean {
  return status >= 500 || status === 408 || status === 429;
}

function parseRetryAfterHeaderMs(headerValue: string | null): number | undefined {
  if (headerValue === null) {
    return undefined;
  }
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (Number.isSafeInteger(seconds) && seconds >= 0) {
      return Math.min(seconds * 1_000, MAX_RETRY_AFTER_MS);
    }
  }
  return undefined;
}

function computeReconnectDelayMs(params: {
  readonly attempt: number;
  readonly baseDelayMs: number;
  readonly maxDelayMs: number;
  readonly random: () => number;
  readonly serverRetryMs?: number;
  readonly retryAfterMs?: number;
}): number {
  if (params.retryAfterMs !== undefined && params.retryAfterMs > 0) {
    return params.retryAfterMs;
  }
  const floorMs =
    params.serverRetryMs !== undefined
      ? Math.max(params.baseDelayMs, params.serverRetryMs)
      : params.baseDelayMs;
  const exp = Math.min(params.maxDelayMs, floorMs * 2 ** Math.min(params.attempt, 10));
  const jitter = 0.5 + Math.max(0, Math.min(1, params.random())) * 0.5;
  return Math.max(1, Math.round(exp * jitter));
}

function buildExecChildEnv(
  sourceEnv: Readonly<Record<string, string | undefined>>,
  event: ReceivedFactoryEvent,
): Record<string, string> {
  const childEnv: Record<string, string> = {};
  for (const [key, value] of Object.entries(sourceEnv)) {
    if (value === undefined) {
      continue;
    }
    if (
      isBlockedGitEnvKey(key) ||
      SCRUBBED_EXEC_SECRET_ENV_KEYS.has(key) ||
      key.startsWith('FACTORY_EVENT_')
    ) {
      continue;
    }
    childEnv[key] = value;
  }

  childEnv['FACTORY_EVENT_TYPE'] = stripControlCharsForEnv(event.type);
  childEnv['FACTORY_EVENT_SEQ'] = event.seq === undefined ? '' : String(event.seq);
  childEnv['FACTORY_EVENT_ID'] = stripControlCharsForEnv(event.eventId ?? '');
  childEnv['FACTORY_TENANT_ID'] = stripControlCharsForEnv(event.tenantId);
  if (event.repo !== undefined) {
    childEnv['FACTORY_EVENT_REPO'] = stripControlCharsForEnv(event.repo);
  }
  if (event.prNumber !== undefined) {
    childEnv['FACTORY_EVENT_PR'] = String(event.prNumber);
  }
  if (event.headSha !== undefined) {
    childEnv['FACTORY_EVENT_SHA'] = stripControlCharsForEnv(event.headSha);
  }
  if (event.sessionId !== undefined) {
    childEnv['FACTORY_EVENT_SESSION_ID'] = stripControlCharsForEnv(event.sessionId);
  }

  return childEnv;
}

async function resolveStreamFiltersAndAuth(
  options: BmfEventsBaseOptions,
): Promise<{
  readonly auth: ResolvedBmfEventsAuth;
  readonly filters: BmfEventsStreamFilters;
  readonly fetchFn: FetchLike;
}> {
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const repo = await resolveBmfEventsRepo({
    ...(options.repo === undefined ? {} : { repo: options.repo }),
    ...(options.currentRepo === undefined ? {} : { currentRepo: options.currentRepo }),
    ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
    ...(options.execGit === undefined ? {} : { execGit: options.execGit }),
  });

  const prNumber =
    options.prNumber === undefined ? undefined : validatePrNumberFilter(options.prNumber);
  const headSha =
    options.headSha === undefined ? undefined : validateHeadShaFilter(options.headSha);
  const types =
    options.types === undefined ? undefined : parseEventTypesCsv(options.types);
  const sinceSeq =
    options.sinceSeq === undefined ? undefined : validateSinceSeqFilter(options.sinceSeq);

  const auth = await resolveBmfEventsAuth(options);
  const tenantId = await resolveBmfEventsTenantId({
    ...(options.tenant === undefined ? {} : { explicitTenant: options.tenant }),
    ...(repo === undefined ? {} : { repo }),
    ...(options.env === undefined ? {} : { env: options.env }),
    serverUrl: auth.serverUrl,
    accessToken: auth.accessToken,
    fetchFn,
    ...(options.signal === undefined ? {} : { signal: options.signal }),
  });

  return {
    auth,
    fetchFn,
    filters: {
      tenantId,
      ...(sinceSeq === undefined ? {} : { sinceSeq }),
      ...(repo === undefined ? {} : { repo }),
      ...(prNumber === undefined ? {} : { prNumber }),
      ...(headSha === undefined ? {} : { headSha }),
      ...(types === undefined ? {} : { types }),
    },
  };
}

/** Parameters controlling `consumeEventsStreamLoop` SSE consumption and reconnect behavior. */
export interface StreamEventsLoopParams {
  readonly serverUrl: string;
  readonly accessToken: string;
  readonly getAccessToken?: (opts?: { readonly forceRefresh?: boolean }) => Promise<string>;
  readonly filters: BmfEventsStreamFilters;
  readonly fetchFn: FetchLike;
  readonly nowMs: () => number;
  readonly sleepMs: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly random: () => number;
  readonly reconnectBaseDelayMs: number;
  readonly reconnectMaxDelayMs: number;
  readonly deadlineMs?: number;
  readonly signal: AbortSignal;
  readonly isTimeoutAborted: () => boolean;
  readonly onReconnect?: BmfEventsBaseOptions['onReconnect'];
  readonly onEvent: (event: ReceivedFactoryEvent) => Promise<'continue' | 'stop'>;
}

/** Terminal outcome returned by `consumeEventsStreamLoop`. */
export interface StreamEventsLoopOutcome {
  readonly lastSeenSeq: number | null;
  readonly stoppedByHandler: boolean;
  readonly stoppedByTimeout: boolean;
  readonly stoppedBySignal: boolean;
}

/**
 * Consumes `GET /v1/events/stream` SSE frames with automatic `Last-Event-ID` reconnect,
 * exponential backoff with jitter, fail-fast 4xx handling, and sequence deduplication.
 */
export async function consumeEventsStreamLoop(
  params: StreamEventsLoopParams,
): Promise<StreamEventsLoopOutcome> {
  let lastSeenSeq: number | undefined = params.filters.sinceSeq;
  let sendLastEventIdHeader = false;
  let reconnectAttempt = 0;
  let serverRetryMs: number | undefined;
  let currentAccessToken = params.accessToken;
  let refreshedAuthAfter401 = false;

  while (!params.signal.aborted) {
    if (params.deadlineMs !== undefined && params.nowMs() >= params.deadlineMs) {
      return {
        lastSeenSeq: lastSeenSeq ?? null,
        stoppedByHandler: false,
        stoppedByTimeout: true,
        stoppedBySignal: false,
      };
    }

    const requestFilters: BmfEventsStreamFilters = {
      tenantId: params.filters.tenantId,
      ...(params.filters.repo === undefined ? {} : { repo: params.filters.repo }),
      ...(params.filters.prNumber === undefined ? {} : { prNumber: params.filters.prNumber }),
      ...(params.filters.headSha === undefined ? {} : { headSha: params.filters.headSha }),
      ...(params.filters.types === undefined ? {} : { types: params.filters.types }),
      ...(!sendLastEventIdHeader && params.filters.sinceSeq !== undefined
        ? { sinceSeq: params.filters.sinceSeq }
        : {}),
    };
    const streamUrl = buildEventsStreamUrl(params.serverUrl, requestFilters);
    const headers: Record<string, string> = {
      Authorization: `Bearer ${currentAccessToken}`,
      Accept: 'text/event-stream',
      'Cache-Control': 'no-cache',
    };
    if (sendLastEventIdHeader && lastSeenSeq !== undefined) {
      headers['Last-Event-ID'] = String(lastSeenSeq);
    }

    let retryReason: string | undefined;
    let retryAfterMs: number | undefined;
    const connectedAtMs = params.nowMs();
    let receivedEventOnConnection = false;

    try {
      const response = await params.fetchFn(streamUrl, {
        method: 'GET',
        headers: withCliTraceparent(headers),
        redirect: 'error',
        signal: params.signal,
      });

      if (!response.ok) {
        if (
          response.status === 401 &&
          params.getAccessToken !== undefined &&
          !refreshedAuthAfter401
        ) {
          await response.body?.cancel().catch((): void => undefined);
          refreshedAuthAfter401 = true;
          currentAccessToken = validateNonEmptyBearerToken(
            await params.getAccessToken({ forceRefresh: true }),
          );
          continue;
        }
        const errBody = await response.text().catch((): string => '');
        if (!isRetryableHttpStatus(response.status)) {
          const endpointPath = new URL(streamUrl).pathname;
          throw formatBmfHttpError(
            'GET',
            endpointPath,
            response.status,
            response.statusText,
            errBody,
          );
        }
        retryAfterMs = parseRetryAfterHeaderMs(response.headers.get('retry-after'));
        retryReason = `HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ''}`;
      } else {
        refreshedAuthAfter401 = false;
        const contentType = response.headers.get('content-type');
        if (
          contentType !== null &&
          contentType.trim().length > 0 &&
          !contentType.toLowerCase().includes('text/event-stream')
        ) {
          await response.body?.cancel().catch((): void => undefined);
          throw new PermanentFactoryError(
            `GET /v1/events/stream returned unexpected Content-Type '${contentType}' (expected text/event-stream)`,
          );
        }
        if (response.body === null) {
          throw new PermanentFactoryError(
            'GET /v1/events/stream returned an empty response body',
          );
        }

        const parser = new SseFrameParser();
        const reader = response.body.getReader();
        const onAbort = (): void => {
          void reader.cancel().catch((): void => undefined);
        };
        params.signal.addEventListener('abort', onAbort, { once: true });

        try {
          while (!params.signal.aborted) {
            const readResult = await reader.read();
            if (readResult.done) {
              break;
            }
            const frames = parser.pushChunk(readResult.value);
            for (const frame of frames) {
              if (params.signal.aborted) {
                break;
              }
              if (frame.retryMs !== undefined) {
                serverRetryMs = frame.retryMs;
              }
              const parsedEvent = parseFactoryEventSseFrame(frame, params.filters.tenantId);
              if (
                parsedEvent.seq !== undefined &&
                lastSeenSeq !== undefined &&
                parsedEvent.seq <= lastSeenSeq
              ) {
                continue;
              }
              receivedEventOnConnection = true;
              reconnectAttempt = 0;
              if (parsedEvent.seq !== undefined) {
                lastSeenSeq = parsedEvent.seq;
                sendLastEventIdHeader = true;
              }
              const action = await params.onEvent(parsedEvent);
              if (action === 'stop') {
                await reader.cancel().catch((): void => undefined);
                return {
                  lastSeenSeq: lastSeenSeq ?? null,
                  stoppedByHandler: true,
                  stoppedByTimeout: false,
                  stoppedBySignal: false,
                };
              }
            }
          }
          if (!params.signal.aborted) {
            parser.finish();
          }
        } finally {
          params.signal.removeEventListener('abort', onAbort);
          await reader.cancel().catch((): void => undefined);
        }

        if (params.signal.aborted) {
          break;
        }

        if (
          receivedEventOnConnection ||
          params.nowMs() - connectedAtMs >= HEALTHY_CONNECTION_RESET_MS
        ) {
          reconnectAttempt = 0;
        }
        retryReason = 'stream closed by server';
      }
    } catch (err: unknown) {
      if (params.signal.aborted) {
        break;
      }
      if (err instanceof PermanentFactoryError) {
        throw err;
      }
      retryReason = err instanceof Error ? err.message : String(err);
    }

    if (params.signal.aborted) {
      break;
    }

    if (params.deadlineMs !== undefined && params.nowMs() >= params.deadlineMs) {
      return {
        lastSeenSeq: lastSeenSeq ?? null,
        stoppedByHandler: false,
        stoppedByTimeout: true,
        stoppedBySignal: false,
      };
    }

    let delayMs = computeReconnectDelayMs({
      attempt: reconnectAttempt,
      baseDelayMs: params.reconnectBaseDelayMs,
      maxDelayMs: params.reconnectMaxDelayMs,
      random: params.random,
      ...(serverRetryMs === undefined ? {} : { serverRetryMs }),
      ...(retryAfterMs === undefined ? {} : { retryAfterMs }),
    });
    if (params.deadlineMs !== undefined) {
      const remainingMs = params.deadlineMs - params.nowMs();
      if (remainingMs <= 0) {
        return {
          lastSeenSeq: lastSeenSeq ?? null,
          stoppedByHandler: false,
          stoppedByTimeout: true,
          stoppedBySignal: false,
        };
      }
      delayMs = Math.min(delayMs, remainingMs);
    }

    reconnectAttempt += 1;
    params.onReconnect?.({
      attempt: reconnectAttempt,
      delayMs,
      reason: retryReason ?? 'transient disconnect',
      ...(lastSeenSeq === undefined ? {} : { lastSeenSeq }),
    });

    try {
      await params.sleepMs(delayMs, params.signal);
    } catch (err: unknown) {
      if (params.signal.aborted) {
        break;
      }
      throw err;
    }
  }

  return {
    lastSeenSeq: lastSeenSeq ?? null,
    stoppedByHandler: false,
    stoppedByTimeout: params.isTimeoutAborted(),
    stoppedBySignal: !params.isTimeoutAborted(),
  };
}

/**
 * Blocks on `GET /v1/events/stream` with zero polling until `count` matching event(s)
 * arrive or `timeoutSeconds` elapses (returning `exitCode: 124` on timeout).
 */
export async function runBmfEventsWait(
  options: BmfEventsWaitOptions = {},
): Promise<BmfEventsWaitResult> {
  const timeoutSeconds = options.timeoutSeconds ?? DEFAULT_EVENTS_WAIT_TIMEOUT_SECONDS;
  if (
    !Number.isFinite(timeoutSeconds) ||
    timeoutSeconds < 0 ||
    timeoutSeconds > MAX_EVENTS_WAIT_TIMEOUT_SECONDS
  ) {
    throw new PermanentFactoryError(
      `Invalid '--timeout' value '${String(timeoutSeconds)}': expected number between 0 and ${MAX_EVENTS_WAIT_TIMEOUT_SECONDS}`,
    );
  }

  const expectedCount = options.count ?? DEFAULT_EVENTS_WAIT_COUNT;
  if (
    !Number.isSafeInteger(expectedCount) ||
    expectedCount < 1 ||
    expectedCount > MAX_EVENTS_WAIT_COUNT
  ) {
    throw new PermanentFactoryError(
      `Invalid '--count' value '${String(expectedCount)}': expected integer between 1 and ${MAX_EVENTS_WAIT_COUNT}`,
    );
  }

  const { auth, filters, fetchFn } = await resolveStreamFiltersAndAuth(options);
  const nowMs = options.nowMs ?? ((): number => Date.now());
  const sleepMs = options.sleepMs ?? defaultBmfSleepMs;
  const random = options.random ?? ((): number => Math.random());
  const reconnectBaseDelayMs = Math.max(
    1,
    Math.trunc(options.reconnectBaseDelayMs ?? DEFAULT_RECONNECT_BASE_DELAY_MS),
  );
  const reconnectMaxDelayMs = Math.max(
    reconnectBaseDelayMs,
    Math.trunc(options.reconnectMaxDelayMs ?? DEFAULT_RECONNECT_MAX_DELAY_MS),
  );

  const timeoutController = new AbortController();
  let timedOutByTimer = false;
  const timeoutMs = timeoutSeconds > 0 ? Math.max(1, Math.round(timeoutSeconds * 1_000)) : 0;
  const deadlineMs = timeoutMs > 0 ? nowMs() + timeoutMs : undefined;

  let timer: ReturnType<typeof setTimeout> | undefined;
  if (timeoutMs > 0) {
    timer = setTimeout((): void => {
      timedOutByTimer = true;
      timeoutController.abort(new Error(`Timed out after ${timeoutSeconds}s`));
    }, timeoutMs);
  }

  const effectiveSignal =
    options.signal === undefined
      ? timeoutController.signal
      : AbortSignal.any([options.signal, timeoutController.signal]);

  const received: ReceivedFactoryEvent[] = [];

  try {
    const outcome = await consumeEventsStreamLoop({
      serverUrl: auth.serverUrl,
      accessToken: auth.accessToken,
      ...(auth.getAccessToken === undefined ? {} : { getAccessToken: auth.getAccessToken }),
      filters,
      fetchFn,
      nowMs,
      sleepMs,
      random,
      reconnectBaseDelayMs,
      reconnectMaxDelayMs,
      ...(deadlineMs === undefined ? {} : { deadlineMs }),
      signal: effectiveSignal,
      isTimeoutAborted: (): boolean => timedOutByTimer || timeoutController.signal.aborted,
      ...(options.onReconnect === undefined ? {} : { onReconnect: options.onReconnect }),
      onEvent: async (event): Promise<'continue' | 'stop'> => {
        received.push(event);
        options.onEvent?.(event, received.length);
        return received.length >= expectedCount ? 'stop' : 'continue';
      },
    });

    if (received.length >= expectedCount) {
      const singleEvent = expectedCount === 1 ? received[0] : undefined;
      return {
        ok: true,
        timedOut: false,
        exitCode: 0,
        serverUrl: auth.serverUrl,
        tenantId: filters.tenantId,
        count: received.length,
        lastSeq: outcome.lastSeenSeq,
        ...(singleEvent === undefined ? {} : { event: singleEvent }),
        events: received,
      };
    }

    if (outcome.stoppedByTimeout) {
      return {
        ok: false,
        timedOut: true,
        exitCode: EVENTS_WAIT_TIMEOUT_EXIT_CODE,
        serverUrl: auth.serverUrl,
        tenantId: filters.tenantId,
        timeoutSeconds,
        receivedCount: received.length,
        expectedCount,
        lastSeq: outcome.lastSeenSeq,
        events: received,
        error: `Timed out after ${timeoutSeconds}s waiting for ${expectedCount} matching event(s) (received ${received.length})`,
      };
    }

    throw new PermanentFactoryError('Event wait aborted before receiving matching event(s)');
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

/**
 * Long-lived SSE subscriber over `GET /v1/events/stream` with atomic `--cursor-file`
 * persistence, strictly sequential `--exec` dispatch, and graceful `SIGINT`/`SIGTERM`
 * shutdown (flushes cursor and returns cleanly for exit code `0`).
 */
export async function runBmfEventsListen(
  options: BmfEventsListenOptions = {},
): Promise<BmfEventsListenResult> {
  const parsedExec =
    options.execCommand === undefined ? undefined : parseExecCommandArgv(options.execCommand);
  const execTimeoutSeconds = options.execTimeoutSeconds ?? DEFAULT_EXEC_TIMEOUT_SECONDS;
  if (
    !Number.isFinite(execTimeoutSeconds) ||
    execTimeoutSeconds <= 0 ||
    execTimeoutSeconds > MAX_EXEC_TIMEOUT_SECONDS
  ) {
    throw new PermanentFactoryError(
      `Invalid '--exec-timeout' value '${String(execTimeoutSeconds)}': expected number in (0, ${MAX_EXEC_TIMEOUT_SECONDS}]`,
    );
  }
  const execTimeoutMs = Math.max(1, Math.round(execTimeoutSeconds * 1_000));

  const { auth, filters: initialFilters, fetchFn } = await resolveStreamFiltersAndAuth(options);

  let effectiveSinceSeq = initialFilters.sinceSeq;
  let existingCursorSeq: number | null = null;
  if (options.cursorFile !== undefined) {
    const existingCursor = await readEventsCursorFile(options.cursorFile, initialFilters.tenantId);
    if (existingCursor !== null) {
      existingCursorSeq = existingCursor.seq;
      effectiveSinceSeq =
        effectiveSinceSeq === undefined
          ? existingCursor.seq
          : Math.max(existingCursor.seq, effectiveSinceSeq);
    }
  }

  const filters: BmfEventsStreamFilters = {
    tenantId: initialFilters.tenantId,
    ...(effectiveSinceSeq === undefined ? {} : { sinceSeq: effectiveSinceSeq }),
    ...(initialFilters.repo === undefined ? {} : { repo: initialFilters.repo }),
    ...(initialFilters.prNumber === undefined ? {} : { prNumber: initialFilters.prNumber }),
    ...(initialFilters.headSha === undefined ? {} : { headSha: initialFilters.headSha }),
    ...(initialFilters.types === undefined ? {} : { types: initialFilters.types }),
  };

  const nowMs = options.nowMs ?? ((): number => Date.now());
  const sleepMs = options.sleepMs ?? defaultBmfSleepMs;
  const random = options.random ?? ((): number => Math.random());
  const execRunner: EventsExecRunner = options.execRunner ?? runProcess;
  const sourceEnv = options.env ?? process.env;
  const reconnectBaseDelayMs = Math.max(
    1,
    Math.trunc(options.reconnectBaseDelayMs ?? DEFAULT_RECONNECT_BASE_DELAY_MS),
  );
  const reconnectMaxDelayMs = Math.max(
    reconnectBaseDelayMs,
    Math.trunc(options.reconnectMaxDelayMs ?? DEFAULT_RECONNECT_MAX_DELAY_MS),
  );

  const shutdownController = new AbortController();
  const installSignalHandlers = options.installSignalHandlers ?? true;
  const onOsSignal = (): void => {
    shutdownController.abort(new Error('Graceful shutdown signal received'));
  };
  if (installSignalHandlers) {
    process.on('SIGINT', onOsSignal);
    process.on('SIGTERM', onOsSignal);
  }

  const effectiveSignal =
    options.signal === undefined
      ? shutdownController.signal
      : AbortSignal.any([options.signal, shutdownController.signal]);

  let processedCount = 0;
  let execErrorCount = 0;
  let lastHandledSeq: number | null = existingCursorSeq;
  let lastPersistedSeq: number | null = existingCursorSeq;

  const persistCursorIfNeeded = async (): Promise<void> => {
    if (options.cursorFile === undefined || lastHandledSeq === null) {
      return;
    }
    if (lastPersistedSeq === lastHandledSeq) {
      return;
    }
    await writeEventsCursorFileAtomic(options.cursorFile, {
      version: 1,
      tenantId: filters.tenantId,
      seq: lastHandledSeq,
      updatedAt: new Date(nowMs()).toISOString(),
    });
    lastPersistedSeq = lastHandledSeq;
  };

  try {
    await consumeEventsStreamLoop({
      serverUrl: auth.serverUrl,
      accessToken: auth.accessToken,
      ...(auth.getAccessToken === undefined ? {} : { getAccessToken: auth.getAccessToken }),
      filters,
      fetchFn,
      nowMs,
      sleepMs,
      random,
      reconnectBaseDelayMs,
      reconnectMaxDelayMs,
      signal: effectiveSignal,
      isTimeoutAborted: (): boolean => false,
      ...(options.onReconnect === undefined ? {} : { onReconnect: options.onReconnect }),
      onEvent: async (event): Promise<'continue' | 'stop'> => {
        await options.onEvent?.(event);

        if (parsedExec !== undefined) {
          const stdinText = `${JSON.stringify(event)}\n`;
          const childEnv = buildExecChildEnv(sourceEnv, event);
          try {
            const result = await execRunner({
              bin: parsedExec.bin,
              argv: parsedExec.argv,
              ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
              env: childEnv,
              stdinText,
              timeoutMs: execTimeoutMs,
              maxStdoutBytes: MAX_EXEC_OUTPUT_BYTES,
              maxStderrBytes: MAX_EXEC_OUTPUT_BYTES,
              captureMode: 'rolling_tail',
              signal: effectiveSignal,
            });
            if (result.exitCode !== 0 || result.exitSignal !== null) {
              execErrorCount += 1;
              const statusPart =
                result.exitCode !== null
                  ? `exit code ${result.exitCode}`
                  : `signal ${String(result.exitSignal)}`;
              const stderrSnippet = result.stderr.trim().slice(0, 300);
              const detail =
                stderrSnippet.length > 0 ? `: ${stderrSnippet}` : '';
              options.onExecError?.(
                `Handler '${parsedExec.bin}' failed (${statusPart}) for ${event.type}${event.seq === undefined ? '' : ` #${event.seq}`}${detail}`,
                event,
              );
            }
          } catch (err: unknown) {
            if (effectiveSignal.aborted) {
              return 'stop';
            }
            execErrorCount += 1;
            const reason =
              err instanceof ProcessTimeoutError
                ? `timed out after ${execTimeoutSeconds}s`
                : err instanceof Error
                  ? err.message
                  : String(err);
            options.onExecError?.(
              `Handler '${parsedExec.bin}' error for ${event.type}${event.seq === undefined ? '' : ` #${event.seq}`}: ${reason}`,
              event,
            );
          }
        }

        processedCount += 1;
        if (event.seq !== undefined) {
          lastHandledSeq = event.seq;
          await persistCursorIfNeeded();
        }
        return 'continue';
      },
    });
  } finally {
    if (installSignalHandlers) {
      process.off('SIGINT', onOsSignal);
      process.off('SIGTERM', onOsSignal);
    }
    await persistCursorIfNeeded();
  }

  return {
    ok: true,
    serverUrl: auth.serverUrl,
    tenantId: filters.tenantId,
    processedCount,
    execErrorCount,
    lastSeq: lastHandledSeq,
    ...(options.cursorFile === undefined ? {} : { cursorFile: options.cursorFile }),
  };
}
