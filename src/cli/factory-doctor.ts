/**
 * @fileoverview Pure domain & parallel diagnostic runner for `bmf doctor`.
 *
 * Executes 6 bounded-timeout (<= 5s each) checks in parallel across the entire
 * Badmachines Factory + local developer tooling stack:
 * 1. Auth & Identity (`BMF_TOKEN` / saved OAuth 2.1 credentials + `GET /v1/auth/me`)
 * 2. Control Plane Health (`GET /healthz`)
 * 3. Current Repository & Review Gate (git remote + `GET /api/v1/review/prepush/status`)
 * 4. Local Review Adapters (`nbx-agent`, `codex`, `agy` on `PATH`)
 * 5. Secrets CLI (`seal --version`, zero decryption)
 * 6. MCP Client Registration (read-only key/URL presence in standard client configs)
 *
 * Strictly never prints, logs, or returns any token, API key, header, or secret value.
 * Keeps all terminal presentation out of this module (rendering lives in `src/cli/bmf-ui.ts`
 * and declarative CLI wiring lives in `src/cli/factory-cli.ts`).
 */

import { constants as fsConstants } from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { parse as parseToml } from 'smol-toml';
import { z } from 'zod';

import {
  buildScrubbedEnv,
  runProcess,
  SAFE_GIT_ARGS,
  type RunProcessOptions,
  type RunProcessResult,
} from '../adapters/process.js';
import { PermanentFactoryError } from '../domain/errors.js';
import { withCliTraceparent } from '../observability/cli-telemetry.js';
import { normalizeRepoPath } from '../domain/path-policy.js';
import {
  computePrDeltaDigest,
  hasControlBytes,
  prepushAttestationSourceSchema,
  prepushVerdictOutcomeSchema,
  reviewGateModeSchema,
  touchesHighRiskBarrierPath,
  type PrepushAttestationSource,
  type PrepushVerdictOutcome,
  type ReviewGateMode,
} from '../domain/prepush-review.js';
import { gitShaSchema, repoSlugSchema } from '../domain/schemas.js';
import { tenantIdSchema } from '../domain/tenant-schemas.js';
import { parseGithubRepoSlugFromRemoteUrl } from '../lib/memory-sync-discovery.js';
import {
  DEFAULT_FACTORY_URL,
  ensureValidFactoryAuth,
  loadFactoryAuthState,
  normalizeFactoryServerUrl,
  type FactoryAuthOptions,
  type StoredFactoryAuth,
} from './factory-auth.js';
import { createRequestAbortSignal } from './factory-platform.js';
import {
  DEFAULT_REVIEW_BASE_REF,
  parseGitDiffRawZeroOutput,
  type ReviewProcessRunner,
} from './factory-review.js';

export const DEFAULT_DOCTOR_CHECK_TIMEOUT_MS = 5_000;
export const MAX_DOCTOR_CHECK_TIMEOUT_MS = 5_000;
export const MIN_DOCTOR_CHECK_TIMEOUT_MS = 50;
export const SEAL_INSTALL_URL = 'https://github.com/badmachines/seal';

const MAX_MCP_CONFIG_BYTES = 4 * 1024 * 1024;
const FACTORY_MCP_SERVER_NAME = 'badmachines-factory';
const DEFAULT_FACTORY_HOSTNAME = 'factory.badmachines.ai';
const BEARER_HEADER_RE = /\bBearer\s+\S+/gi;

const ENV_SECRET_KEYS_TO_SCRUB: readonly string[] = [
  'BMF_TOKEN',
  'BMF_API_TOKEN',
  'FACTORY_TOKEN',
  'FACTORY_API_TOKEN',
  'FACTORY_MEMORY_TOKEN',
  'FACTORY_REVIEW_TOKEN',
  'FACTORY_ADMIN_TOKEN',
  'FACTORY_MCP_TOKEN',
  'FACTORY_WORKER_TOKEN',
];

/** Diagnostic check severity outcome. */
export const DOCTOR_CHECK_STATUSES = ['pass', 'warn', 'fail'] as const;
export type DoctorCheckStatus = (typeof DOCTOR_CHECK_STATUSES)[number];

/** Stable machine-readable check identifiers emitted by `bmf doctor`. */
export const DOCTOR_CHECK_IDS = [
  'auth',
  'control-plane',
  'repo-review',
  'review-adapters',
  'seal',
  'mcp-clients',
] as const;
export type DoctorCheckId = (typeof DOCTOR_CHECK_IDS)[number];

/** Local review adapter binaries checked on `PATH` in automatic selection priority order. */
export const DOCTOR_LOCAL_REVIEW_ADAPTERS = ['nbx-agent', 'codex', 'agy'] as const;
export type DoctorLocalReviewAdapterBin = (typeof DOCTOR_LOCAL_REVIEW_ADAPTERS)[number];

/** Adapter identifiers mapped from local review binaries (`agy` -> `agy-lens`). */
export type DoctorLocalReviewAdapterId = 'nbx-agent' | 'codex' | 'agy-lens';

/** Credential source detected for the auth check (never holds secret values). */
export type DoctorTokenSource =
  | 'env:BMF_TOKEN'
  | 'env:FACTORY_API_TOKEN'
  | 'env:BMF_API_TOKEN'
  | 'oauth_file'
  | 'none';

/** Non-secret lifecycle status of the active credential. */
export type DoctorTokenStatus =
  | 'valid'
  | 'missing'
  | 'expired'
  | 'mismatch'
  | 'rejected'
  | 'invalid'
  | 'unreachable';

/** Structured details for the `auth` check (strictly secret-free). */
export interface DoctorAuthCheckDetails {
  readonly authenticated: boolean;
  readonly tokenSource: DoctorTokenSource;
  readonly tokenStatus: DoctorTokenStatus;
  readonly actor?: string;
  readonly email?: string;
  readonly tenantId?: string;
  readonly role?: string;
  readonly authMethod?: string;
  readonly expiresAt?: string;
  readonly tenantCount?: number;
}

/** Structured details for the `control-plane` (`/healthz`) check. */
export interface DoctorControlPlaneCheckDetails {
  readonly reachable: boolean;
  readonly httpStatus?: number;
  readonly packageVersion?: string;
  readonly dbOk?: boolean;
  readonly eventBusOk?: boolean;
  readonly temporalOk?: boolean;
  readonly listenerConnected?: boolean;
  readonly connectedWorkerCount?: number;
}

/** Structured details for the `repo-review` (`GET /api/v1/review/prepush/status`) check. */
export interface DoctorRepoReviewCheckDetails {
  readonly inGitRepo: boolean;
  readonly repo?: string;
  readonly baseRef?: string;
  readonly baseSha?: string;
  readonly headSha?: string;
  readonly treeSha?: string;
  readonly dirtyWorktree?: boolean;
  readonly reviewGateMode?: ReviewGateMode;
  readonly attested?: boolean;
  readonly matchKind?: 'tree' | 'delta_carryover';
  readonly verdict?: PrepushVerdictOutcome;
  readonly blockingCount?: number;
  readonly attestationSource?: PrepushAttestationSource;
  readonly barrierPaths: readonly string[];
}

/** Single local review adapter binary probe result. */
export interface DoctorReviewAdapterEntry {
  readonly binary: DoctorLocalReviewAdapterBin;
  readonly adapter: DoctorLocalReviewAdapterId;
  readonly available: boolean;
  readonly path?: string;
}

/** Structured details for the `review-adapters` check. */
export interface DoctorReviewAdaptersCheckDetails {
  readonly available: readonly DoctorLocalReviewAdapterBin[];
  readonly missing: readonly DoctorLocalReviewAdapterBin[];
  readonly selectedBinary: DoctorLocalReviewAdapterBin | null;
  readonly selectedAdapter: DoctorLocalReviewAdapterId | null;
  readonly adapters: readonly DoctorReviewAdapterEntry[];
}

/** Structured details for the `seal` CLI check. */
export interface DoctorSealCheckDetails {
  readonly installed: boolean;
  readonly version?: string;
  readonly installUrl: string;
}

/** Supported MCP client identifiers inspected read-only by `bmf doctor`. */
export type DoctorMcpClientId = 'claude-code' | 'codex' | 'antigravity' | 'gemini-cli';

/** Read-only presence status for one MCP client config (zero secrets or raw URLs). */
export interface DoctorMcpClientStatus {
  readonly client: DoctorMcpClientId;
  readonly displayName: string;
  readonly configPath: string;
  readonly exists: boolean;
  readonly registered: boolean;
  readonly matchedBy?: 'server_name' | 'server_url';
  readonly parseError?: boolean;
}

/** Structured details for the `mcp-clients` check. */
export interface DoctorMcpClientsCheckDetails {
  readonly registeredCount: number;
  readonly totalChecked: number;
  readonly clients: readonly DoctorMcpClientStatus[];
}

interface DoctorCheckBase {
  readonly label: string;
  readonly status: DoctorCheckStatus;
  readonly summary: string;
  readonly fix?: string;
  readonly durationMs: number;
}

/** Discriminated union of all 6 diagnostic check results. */
export type DoctorCheckResult =
  | (DoctorCheckBase & {
      readonly id: 'auth';
      readonly details: DoctorAuthCheckDetails;
    })
  | (DoctorCheckBase & {
      readonly id: 'control-plane';
      readonly details: DoctorControlPlaneCheckDetails;
    })
  | (DoctorCheckBase & {
      readonly id: 'repo-review';
      readonly details: DoctorRepoReviewCheckDetails;
    })
  | (DoctorCheckBase & {
      readonly id: 'review-adapters';
      readonly details: DoctorReviewAdaptersCheckDetails;
    })
  | (DoctorCheckBase & {
      readonly id: 'seal';
      readonly details: DoctorSealCheckDetails;
    })
  | (DoctorCheckBase & {
      readonly id: 'mcp-clients';
      readonly details: DoctorMcpClientsCheckDetails;
    });

/** Aggregate status counts across all diagnostic checks. */
export interface BmfDoctorSummaryCounts {
  readonly pass: number;
  readonly warn: number;
  readonly fail: number;
}

/** Complete machine-readable diagnostic report emitted by `runBmfDoctor`. */
export interface BmfDoctorReport {
  readonly ok: boolean;
  readonly strict: boolean;
  readonly exitCode: 0 | 1;
  readonly serverUrl: string;
  readonly cwd: string;
  readonly durationMs: number;
  readonly counts: BmfDoctorSummaryCounts;
  readonly checks: readonly DoctorCheckResult[];
}

/** Injectable binary resolver for deterministic `PATH` unit testing. */
export type DoctorBinaryResolver = (bin: string) => Promise<string | null>;

/** Input options and injectable dependencies for `runBmfDoctor`. */
export interface BmfDoctorOptions extends FactoryAuthOptions {
  readonly apiUrl?: string;
  readonly tenant?: string;
  readonly repo?: string;
  readonly cwd?: string;
  readonly strict?: boolean;
  readonly timeoutMs?: number;
  readonly processRunner?: ReviewProcessRunner;
  readonly resolveBinaryOnPath?: DoctorBinaryResolver;
}

interface AuthMeTenantRecord {
  readonly tenantId: string;
  readonly accountLogin?: string;
  readonly role?: string;
  readonly allowedRepos: readonly string[];
}

interface ResolvedDoctorAuthContext {
  readonly accessToken?: string;
  readonly tenantId?: string;
  readonly tenants: readonly AuthMeTenantRecord[];
  readonly authCheck: Extract<DoctorCheckResult, { readonly id: 'auth' }>;
}

const authMeTenantSchema = z.object({
  tenantId: z.string().min(1),
  accountLogin: z.string().min(1).optional(),
  role: z.string().min(1).optional(),
  allowedRepos: z.array(z.string()).default([]),
});

const authMeResponseSchema = z.object({
  ok: z.literal(true),
  authenticated: z.boolean(),
  actor: z.string().nullable().optional(),
  email: z.string().nullable().optional(),
  displayName: z.string().nullable().optional(),
  role: z.string().nullable().optional(),
  authMethod: z.string().nullable().optional(),
  tenantId: z.string().nullable().optional(),
  tenants: z.array(authMeTenantSchema).default([]),
  allowedRepos: z.array(z.string()).default([]),
});

const doctorHealthzSchema = z.object({
  ok: z.boolean(),
  service: z.string().min(1).optional(),
  packageVersion: z.string().min(1),
  dbOk: z.boolean(),
  eventBusOk: z.boolean(),
  listenerConnected: z.boolean().optional(),
  connectedWorkerCount: z.number().int().nonnegative().optional(),
  temporalOk: z.boolean(),
});

const doctorReviewStatusSchema = z.object({
  ok: z.literal(true),
  attested: z.boolean(),
  matchKind: z.enum(['tree', 'delta_carryover']).optional(),
  reviewGateMode: reviewGateModeSchema,
  verdict: prepushVerdictOutcomeSchema.optional(),
  blockingCount: z.number().int().min(0).optional(),
  attestationSource: prepushAttestationSourceSchema.optional(),
  touchedBarrierPaths: z.array(z.string()).default([]),
});

const serverErrorBodySchema = z.object({
  error: z.string().min(1),
});

const mcpServerUrlOnlySchema = z.object({
  url: z.string().optional(),
  serverUrl: z.string().optional(),
});

const claudeConfigSchema = z.object({
  mcpServers: z.record(z.string(), z.unknown()).optional(),
  projects: z
    .record(
      z.string(),
      z.object({
        mcpServers: z.record(z.string(), z.unknown()).optional(),
      }),
    )
    .optional(),
});

const codexConfigSchema = z.object({
  mcp_servers: z.record(z.string(), z.unknown()).optional(),
});

const antigravityConfigSchema = z.object({
  mcpServers: z.record(z.string(), z.unknown()).optional(),
});

const errorWithCodeSchema = z.object({
  code: z.string().optional(),
  cause: z.unknown().optional(),
});

function clampDoctorTimeoutMs(raw: number | undefined): number {
  if (raw === undefined || !Number.isFinite(raw)) {
    return DEFAULT_DOCTOR_CHECK_TIMEOUT_MS;
  }
  return Math.min(
    MAX_DOCTOR_CHECK_TIMEOUT_MS,
    Math.max(MIN_DOCTOR_CHECK_TIMEOUT_MS, Math.trunc(raw)),
  );
}

function scrubDoctorText(text: string, secretValues: ReadonlySet<string>): string {
  let scrubbed = text.replace(BEARER_HEADER_RE, 'Bearer [REDACTED]');
  for (const secret of secretValues) {
    if (secret.length >= 4) {
      scrubbed = scrubbed.replaceAll(secret, '[REDACTED]');
    }
  }
  return scrubbed.replaceAll(/[\r\n\t]+/g, ' ').trim();
}

function extractErrorMessage(err: unknown, secretValues: ReadonlySet<string>): string {
  const raw = err instanceof Error ? err.message : String(err);
  return scrubDoctorText(raw, secretValues);
}

function extractServerErrorDetail(
  rawBody: string,
  statusText: string,
  secretValues: ReadonlySet<string>,
): string {
  let detail = rawBody.trim().slice(0, 240);
  try {
    const parsed = serverErrorBodySchema.safeParse(JSON.parse(rawBody));
    if (parsed.success) {
      detail = parsed.data.error;
    }
  } catch {
    // Non-JSON response body; keep bounded trimmed text.
  }
  return scrubDoctorText(detail || statusText, secretValues);
}

function isBinaryNotFoundError(err: unknown, depth = 0): boolean {
  if (depth > 4 || err === null || err === undefined) {
    return false;
  }
  const parsed = errorWithCodeSchema.safeParse(err);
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

function isErrnoCode(err: unknown, code: string): boolean {
  const parsed = errorWithCodeSchema.safeParse(err);
  return parsed.success && parsed.data.code === code;
}

async function runWithTimeout<T>(
  timeoutMs: number,
  label: string,
  operation: (signal: AbortSignal) => Promise<T>,
  callerSignal?: AbortSignal,
): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const onCallerAbort = (): void => {
    controller.abort(callerSignal?.reason ?? new Error(`${label} aborted`));
  };
  if (callerSignal?.aborted === true) {
    throw new Error(`${label} aborted`);
  }
  callerSignal?.addEventListener('abort', onCallerAbort, { once: true });

  const timeoutPromise = new Promise<never>((_resolve, reject): void => {
    timer = setTimeout((): void => {
      const err = new Error(`${label} timed out after ${timeoutMs}ms`);
      controller.abort(err);
      reject(err);
    }, timeoutMs);
  });

  try {
    return await Promise.race([operation(controller.signal), timeoutPromise]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    callerSignal?.removeEventListener('abort', onCallerAbort);
  }
}

function resolveExplicitDoctorServerUrl(
  explicitUrl: string | undefined,
  env: Readonly<Record<string, string | undefined>>,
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

function adapterIdForBinary(bin: DoctorLocalReviewAdapterBin): DoctorLocalReviewAdapterId {
  switch (bin) {
    case 'nbx-agent':
      return 'nbx-agent';
    case 'codex':
      return 'codex';
    case 'agy':
      return 'agy-lens';
    default: {
      const exhaustive: never = bin;
      throw new PermanentFactoryError(`Unhandled review adapter binary: ${String(exhaustive)}`);
    }
  }
}

async function isExecutableFile(filePath: string, platform: NodeJS.Platform): Promise<boolean> {
  try {
    const stat = await fs.stat(filePath);
    if (!stat.isFile()) {
      return false;
    }
    if (platform === 'win32') {
      return true;
    }
    await fs.access(filePath, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** Resolves an executable binary name on `PATH` using read-only filesystem checks. */
export async function resolveBinaryOnPath(
  bin: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
  platform: NodeJS.Platform = process.platform,
): Promise<string | null> {
  const trimmed = bin.trim();
  if (trimmed.length === 0 || hasControlBytes(trimmed)) {
    return null;
  }
  const pathEnv = env['PATH'] ?? '';
  if (pathEnv.length === 0) {
    return null;
  }
  const pathDelimiter = platform === 'win32' ? ';' : ':';
  const dirs = pathEnv
    .split(pathDelimiter)
    .map((entry): string => entry.trim())
    .filter((entry): boolean => entry.length > 0);
  const extensions: readonly string[] =
    platform === 'win32'
      ? (env['PATHEXT'] ?? '.EXE;.CMD;.BAT')
          .split(';')
          .map((ext): string => ext.trim())
          .filter((ext): boolean => ext.length > 0)
      : [''];

  for (const dir of dirs) {
    for (const ext of extensions) {
      const candidate = path.join(dir, `${trimmed}${ext}`);
      if (await isExecutableFile(candidate, platform)) {
        return candidate;
      }
    }
  }
  return null;
}

function isFactoryMcpServerName(name: string): boolean {
  const lower = name.trim().toLowerCase();
  return lower === FACTORY_MCP_SERVER_NAME || lower.includes(FACTORY_MCP_SERVER_NAME);
}

function isFactoryMcpServerUrl(rawUrl: string | undefined, targetHostname: string): boolean {
  if (rawUrl === undefined) {
    return false;
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    if (host === DEFAULT_FACTORY_HOSTNAME) {
      return true;
    }
    if (host === targetHostname.toLowerCase()) {
      const normalizedPath = parsed.pathname.replace(/\/+$/, '');
      return normalizedPath.endsWith('/v1/mcp');
    }
    return false;
  } catch {
    return false;
  }
}

function matchMcpServersMap(
  servers: Readonly<Record<string, unknown>> | undefined,
  targetHostname: string,
): 'server_name' | 'server_url' | undefined {
  if (servers === undefined) {
    return undefined;
  }
  for (const [serverName, rawEntry] of Object.entries(servers)) {
    if (isFactoryMcpServerName(serverName)) {
      return 'server_name';
    }
    const parsedEntry = mcpServerUrlOnlySchema.safeParse(rawEntry);
    if (!parsedEntry.success) {
      continue;
    }
    if (
      isFactoryMcpServerUrl(parsedEntry.data.url, targetHostname) ||
      isFactoryMcpServerUrl(parsedEntry.data.serverUrl, targetHostname)
    ) {
      return 'server_url';
    }
  }
  return undefined;
}

async function inspectSingleMcpClientConfig(params: {
  readonly client: DoctorMcpClientId;
  readonly displayName: string;
  readonly configPath: string;
  readonly fallbackConfigPath?: string;
  readonly format: 'json' | 'toml';
  readonly targetHostname: string;
}): Promise<DoctorMcpClientStatus> {
  let activeConfigPath = params.configPath;
  let raw: string;
  try {
    const stat = await fs.stat(activeConfigPath);
    if (!stat.isFile() || stat.size > MAX_MCP_CONFIG_BYTES) {
      return {
        client: params.client,
        displayName: params.displayName,
        configPath: activeConfigPath,
        exists: stat.isFile(),
        registered: false,
      };
    }
    raw = await fs.readFile(activeConfigPath, 'utf8');
  } catch (err) {
    if (isErrnoCode(err, 'ENOENT') && params.fallbackConfigPath !== undefined) {
      try {
        const fallbackStat = await fs.stat(params.fallbackConfigPath);
        if (fallbackStat.isFile() && fallbackStat.size <= MAX_MCP_CONFIG_BYTES) {
          activeConfigPath = params.fallbackConfigPath;
          raw = await fs.readFile(activeConfigPath, 'utf8');
        } else {
          return {
            client: params.client,
            displayName: params.displayName,
            configPath: params.configPath,
            exists: false,
            registered: false,
          };
        }
      } catch (fallbackErr) {
        if (isErrnoCode(fallbackErr, 'ENOENT')) {
          return {
            client: params.client,
            displayName: params.displayName,
            configPath: params.configPath,
            exists: false,
            registered: false,
          };
        }
        return {
          client: params.client,
          displayName: params.displayName,
          configPath: params.fallbackConfigPath,
          exists: true,
          registered: false,
          parseError: true,
        };
      }
    } else if (isErrnoCode(err, 'ENOENT')) {
      return {
        client: params.client,
        displayName: params.displayName,
        configPath: activeConfigPath,
        exists: false,
        registered: false,
      };
    } else {
      return {
        client: params.client,
        displayName: params.displayName,
        configPath: activeConfigPath,
        exists: true,
        registered: false,
        parseError: true,
      };
    }
  }

  let parsedRaw: unknown;
  try {
    parsedRaw = params.format === 'toml' ? parseToml(raw) : JSON.parse(raw);
  } catch {
    return {
      client: params.client,
      displayName: params.displayName,
      configPath: params.configPath,
      exists: true,
      registered: false,
      parseError: true,
    };
  }

  let matchedBy: 'server_name' | 'server_url' | undefined;
  switch (params.client) {
    case 'claude-code': {
      const parsed = claudeConfigSchema.safeParse(parsedRaw);
      if (parsed.success) {
        matchedBy = matchMcpServersMap(parsed.data.mcpServers, params.targetHostname);
        if (matchedBy === undefined && parsed.data.projects !== undefined) {
          for (const projectConfig of Object.values(parsed.data.projects)) {
            matchedBy = matchMcpServersMap(projectConfig.mcpServers, params.targetHostname);
            if (matchedBy !== undefined) {
              break;
            }
          }
        }
      }
      break;
    }
    case 'codex': {
      const parsed = codexConfigSchema.safeParse(parsedRaw);
      if (parsed.success) {
        matchedBy = matchMcpServersMap(parsed.data.mcp_servers, params.targetHostname);
      }
      break;
    }
    case 'antigravity':
    case 'gemini-cli': {
      const parsed = antigravityConfigSchema.safeParse(parsedRaw);
      if (parsed.success) {
        matchedBy = matchMcpServersMap(parsed.data.mcpServers, params.targetHostname);
      }
      break;
    }
    default: {
      const exhaustive: never = params.client;
      throw new PermanentFactoryError(`Unhandled MCP client: ${String(exhaustive)}`);
    }
  }

  return {
    client: params.client,
    displayName: params.displayName,
    configPath: activeConfigPath,
    exists: true,
    registered: matchedBy !== undefined,
    ...(matchedBy === undefined ? {} : { matchedBy }),
  };
}

function selectTenantForRepo(params: {
  readonly explicitTenant?: string;
  readonly repo: string;
  readonly authTenantId?: string;
  readonly tenants: readonly AuthMeTenantRecord[];
}): string | undefined {
  if (params.explicitTenant !== undefined) {
    return params.explicitTenant;
  }
  const byAllowedRepo = params.tenants.find((entry): boolean =>
    entry.allowedRepos.some((slug): boolean => slug.trim().toLowerCase() === params.repo),
  );
  if (byAllowedRepo !== undefined) {
    return byAllowedRepo.tenantId;
  }
  const repoOwner = params.repo.split('/')[0]?.toLowerCase();
  if (repoOwner !== undefined && repoOwner.length > 0) {
    const ownerMatches = params.tenants.filter(
      (entry): boolean => entry.accountLogin?.trim().toLowerCase() === repoOwner,
    );
    if (ownerMatches.length === 1 && ownerMatches[0] !== undefined) {
      return ownerMatches[0].tenantId;
    }
  }
  if (params.authTenantId !== undefined) {
    return params.authTenantId;
  }
  if (params.tenants.length === 1 && params.tenants[0] !== undefined) {
    return params.tenants[0].tenantId;
  }
  return undefined;
}

function mergeBarrierPaths(
  localPaths: readonly string[],
  serverPaths: readonly string[],
): readonly string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of [...localPaths, ...serverPaths]) {
    const normalized = normalizeRepoPath(raw);
    if (normalized.length > 0 && !seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  }
  return out.toSorted((left, right): number => (left < right ? -1 : left > right ? 1 : 0));
}

function resolveEnvToken(env: Readonly<Record<string, string | undefined>>): {
  readonly token?: string;
  readonly source: DoctorTokenSource;
} {
  const candidates: readonly (readonly [string, DoctorTokenSource])[] = [
    ['BMF_TOKEN', 'env:BMF_TOKEN'],
    ['FACTORY_API_TOKEN', 'env:FACTORY_API_TOKEN'],
    ['BMF_API_TOKEN', 'env:BMF_API_TOKEN'],
  ];
  for (const [key, source] of candidates) {
    const raw = env[key];
    if (raw !== undefined && raw.trim().length > 0) {
      return { token: raw, source };
    }
  }
  return { source: 'none' };
}

interface BoundedHttpTextResponse {
  readonly ok: boolean;
  readonly status: number;
  readonly statusText: string;
  readonly rawBody: string;
}

async function fetchTextWithTimeout(params: {
  readonly fetchFn: FetchLike;
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly timeoutMs: number;
  readonly label: string;
  readonly signal?: AbortSignal;
}): Promise<BoundedHttpTextResponse> {
  return runWithTimeout(
    params.timeoutMs,
    params.label,
    async (checkSignal): Promise<BoundedHttpTextResponse> => {
      const response = await params.fetchFn(params.url, {
        method: 'GET',
        headers: withCliTraceparent(params.headers),
        redirect: 'error',
        signal: createRequestAbortSignal(params.timeoutMs, checkSignal),
      });
      const rawBody = await response.text();
      return {
        ok: response.ok,
        status: response.status,
        statusText: response.statusText,
        rawBody,
      };
    },
    params.signal,
  );
}

async function runAuthCheck(params: {
  readonly serverUrl: string;
  readonly explicitServerUrl?: string;
  readonly explicitTenant?: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly homeDir: string;
  readonly fetchFn: FetchLike;
  readonly nowMs: () => number;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  readonly secretValues: Set<string>;
}): Promise<ResolvedDoctorAuthContext> {
  const startedAt = params.nowMs();
  const duration = (): number => Math.max(0, Math.round(params.nowMs() - startedAt));

  const envToken = resolveEnvToken(params.env);
  let accessToken: string | undefined;
  let tokenSource: DoctorTokenSource = envToken.source;
  let expiresAt: string | undefined;

  if (envToken.token !== undefined) {
    const trimmed = envToken.token.trim();
    params.secretValues.add(trimmed);
    if (/[\r\n\0]/.test(trimmed)) {
      return {
        tenants: [],
        authCheck: {
          id: 'auth',
          label: 'Auth & Identity',
          status: 'fail',
          summary: `Invalid token format in ${tokenSource}`,
          fix: 'bmf auth login',
          durationMs: duration(),
          details: {
            authenticated: false,
            tokenSource,
            tokenStatus: 'invalid',
          },
        },
      };
    }
    accessToken = trimmed;
  } else {
    let stored: StoredFactoryAuth | null;
    try {
      stored = await runWithTimeout(
        params.timeoutMs,
        'auth credential read',
        (): Promise<StoredFactoryAuth | null> =>
          loadFactoryAuthState({ env: params.env, homeDir: params.homeDir }),
        params.signal,
      );
    } catch (err) {
      return {
        tenants: [],
        authCheck: {
          id: 'auth',
          label: 'Auth & Identity',
          status: 'fail',
          summary: extractErrorMessage(err, params.secretValues),
          fix: 'bmf auth login',
          durationMs: duration(),
          details: {
            authenticated: false,
            tokenSource: 'oauth_file',
            tokenStatus: 'invalid',
          },
        },
      };
    }

    if (stored === null) {
      return {
        tenants: [],
        authCheck: {
          id: 'auth',
          label: 'Auth & Identity',
          status: 'fail',
          summary: 'Not authenticated (no saved bmf session or BMF_TOKEN)',
          fix: 'bmf auth login',
          durationMs: duration(),
          details: {
            authenticated: false,
            tokenSource: 'none',
            tokenStatus: 'missing',
          },
        },
      };
    }

    params.secretValues.add(stored.accessToken);
    if (stored.refreshToken !== undefined) {
      params.secretValues.add(stored.refreshToken);
    }
    if (stored.clientSecret !== undefined) {
      params.secretValues.add(stored.clientSecret);
    }
    tokenSource = 'oauth_file';
    expiresAt = stored.expiresAt;

    if (
      params.explicitServerUrl !== undefined &&
      normalizeFactoryServerUrl(stored.serverUrl) !== params.explicitServerUrl
    ) {
      return {
        tenants: [],
        authCheck: {
          id: 'auth',
          label: 'Auth & Identity',
          status: 'fail',
          summary: `Authenticated for ${stored.serverUrl}, not ${params.explicitServerUrl}`,
          fix: `bmf auth login --url ${params.explicitServerUrl}`,
          durationMs: duration(),
          details: {
            authenticated: false,
            tokenSource,
            tokenStatus: 'mismatch',
            ...(expiresAt === undefined ? {} : { expiresAt }),
          },
        },
      };
    }

    if (stored.expiresAt !== undefined) {
      const expiresMs = Date.parse(stored.expiresAt);
      if (!Number.isFinite(expiresMs) || expiresMs <= params.nowMs()) {
        if (stored.refreshToken !== undefined && stored.refreshToken.trim().length > 0) {
          try {
            const refreshed = await runWithTimeout(
              params.timeoutMs,
              'auth token refresh',
              (): Promise<{ readonly auth: StoredFactoryAuth }> =>
                ensureValidFactoryAuth({
                  env: params.env,
                  homeDir: params.homeDir,
                  fetchFn: params.fetchFn,
                  nowMs: params.nowMs,
                  serverUrl: params.explicitServerUrl ?? stored.serverUrl,
                }),
              params.signal,
            );
            params.secretValues.add(refreshed.auth.accessToken);
            if (refreshed.auth.refreshToken !== undefined) {
              params.secretValues.add(refreshed.auth.refreshToken);
            }
            if (refreshed.auth.clientSecret !== undefined) {
              params.secretValues.add(refreshed.auth.clientSecret);
            }
            expiresAt = refreshed.auth.expiresAt;
            accessToken = refreshed.auth.accessToken;
          } catch {
            return {
              tenants: [],
              authCheck: {
                id: 'auth',
                label: 'Auth & Identity',
                status: 'fail',
                summary: `Saved bmf session expired at ${stored.expiresAt}`,
                fix: 'bmf auth login',
                durationMs: duration(),
                details: {
                  authenticated: false,
                  tokenSource,
                  tokenStatus: 'expired',
                  expiresAt: stored.expiresAt,
                },
              },
            };
          }
        } else {
          return {
            tenants: [],
            authCheck: {
              id: 'auth',
              label: 'Auth & Identity',
              status: 'fail',
              summary: `Saved bmf session expired at ${stored.expiresAt}`,
              fix: 'bmf auth login',
              durationMs: duration(),
              details: {
                authenticated: false,
                tokenSource,
                tokenStatus: 'expired',
                expiresAt: stored.expiresAt,
              },
            },
          };
        }
      } else {
        accessToken = stored.accessToken;
      }
    } else {
      accessToken = stored.accessToken;
    }
  }

  const headers: Record<string, string> = {
    Authorization: `Bearer ${accessToken}`,
    Accept: 'application/json',
    ...(params.explicitTenant === undefined
      ? {}
      : { 'X-Factory-Tenant-Id': params.explicitTenant }),
  };

  let response: BoundedHttpTextResponse;
  try {
    response = await fetchTextWithTimeout({
      fetchFn: params.fetchFn,
      url: `${params.serverUrl}/v1/auth/me`,
      headers,
      timeoutMs: params.timeoutMs,
      label: 'GET /v1/auth/me',
      ...(params.signal === undefined ? {} : { signal: params.signal }),
    });
  } catch (err) {
    return {
      tenants: [],
      authCheck: {
        id: 'auth',
        label: 'Auth & Identity',
        status: 'fail',
        summary: `Unable to verify identity at /v1/auth/me: ${extractErrorMessage(err, params.secretValues)}`,
        fix: 'bmf auth login',
        durationMs: duration(),
        details: {
          authenticated: false,
          tokenSource,
          tokenStatus: 'unreachable',
          ...(expiresAt === undefined ? {} : { expiresAt }),
        },
      },
    };
  }

  const rawBody = response.rawBody;
  if (response.status === 401 || response.status === 403) {
    const detail = extractServerErrorDetail(rawBody, response.statusText, params.secretValues);
    return {
      tenants: [],
      authCheck: {
        id: 'auth',
        label: 'Auth & Identity',
        status: 'fail',
        summary: `Token rejected by /v1/auth/me (HTTP ${response.status}: ${detail})`,
        fix: 'bmf auth login',
        durationMs: duration(),
        details: {
          authenticated: false,
          tokenSource,
          tokenStatus: 'rejected',
          ...(expiresAt === undefined ? {} : { expiresAt }),
        },
      },
    };
  }

  if (!response.ok) {
    const detail = extractServerErrorDetail(rawBody, response.statusText, params.secretValues);
    return {
      tenants: [],
      authCheck: {
        id: 'auth',
        label: 'Auth & Identity',
        status: 'fail',
        summary: `GET /v1/auth/me failed (HTTP ${response.status}: ${detail})`,
        fix: 'bmf auth login',
        durationMs: duration(),
        details: {
          authenticated: false,
          tokenSource,
          tokenStatus: 'unreachable',
          ...(expiresAt === undefined ? {} : { expiresAt }),
        },
      },
    };
  }

  let rawJson: unknown;
  try {
    rawJson = JSON.parse(rawBody);
  } catch {
    return {
      tenants: [],
      authCheck: {
        id: 'auth',
        label: 'Auth & Identity',
        status: 'fail',
        summary: 'GET /v1/auth/me returned invalid JSON',
        fix: 'bmf auth login',
        durationMs: duration(),
        details: {
          authenticated: false,
          tokenSource,
          tokenStatus: 'unreachable',
        },
      },
    };
  }

  const parsed = authMeResponseSchema.safeParse(rawJson);
  if (!parsed.success) {
    return {
      tenants: [],
      authCheck: {
        id: 'auth',
        label: 'Auth & Identity',
        status: 'fail',
        summary: 'GET /v1/auth/me returned an unexpected payload schema',
        fix: 'bmf auth login',
        durationMs: duration(),
        details: {
          authenticated: false,
          tokenSource,
          tokenStatus: 'unreachable',
        },
      },
    };
  }

  if (!parsed.data.authenticated) {
    return {
      tenants: [],
      authCheck: {
        id: 'auth',
        label: 'Auth & Identity',
        status: 'fail',
        summary: 'Session rejected by /v1/auth/me (authenticated: false)',
        fix: 'bmf auth login',
        durationMs: duration(),
        details: {
          authenticated: false,
          tokenSource,
          tokenStatus: 'rejected',
          ...(expiresAt === undefined ? {} : { expiresAt }),
        },
      },
    };
  }

  const actor =
    parsed.data.actor?.trim() || parsed.data.email?.trim() || 'authenticated';
  const email = parsed.data.email?.trim() || undefined;
  const role = parsed.data.role?.trim() || 'member';
  const authMethod = parsed.data.authMethod?.trim() || undefined;
  const tenants: readonly AuthMeTenantRecord[] = parsed.data.tenants.map(
    (entry): AuthMeTenantRecord => ({
      tenantId: entry.tenantId,
      ...(entry.accountLogin === undefined ? {} : { accountLogin: entry.accountLogin }),
      ...(entry.role === undefined ? {} : { role: entry.role }),
      allowedRepos: entry.allowedRepos,
    }),
  );
  const resolvedTenantId =
    params.explicitTenant ??
    parsed.data.tenantId?.trim() ??
    (tenants.length === 1 ? tenants[0]?.tenantId : undefined);
  const tokenStatus: DoctorTokenStatus = 'valid';
  const tokenLabel =
    tokenSource === 'oauth_file'
      ? tokenStatus
      : `${tokenStatus} (${tokenSource.replace('env:', '')})`;
  const tenantPart =
    resolvedTenantId !== undefined
      ? `tenant=${resolvedTenantId}`
      : tenants.length > 1
        ? `${tenants.length} tenants`
        : 'tenant=none';

  return {
    accessToken,
    ...(resolvedTenantId === undefined ? {} : { tenantId: resolvedTenantId }),
    tenants,
    authCheck: {
      id: 'auth',
      label: 'Auth & Identity',
      status: 'pass',
      summary: `${actor} · ${tenantPart} · role=${role} · token=${tokenLabel}`,
      durationMs: duration(),
      details: {
        authenticated: true,
        tokenSource,
        tokenStatus,
        actor,
        ...(email === undefined ? {} : { email }),
        ...(resolvedTenantId === undefined ? {} : { tenantId: resolvedTenantId }),
        role,
        ...(authMethod === undefined ? {} : { authMethod }),
        ...(expiresAt === undefined ? {} : { expiresAt }),
        tenantCount: tenants.length,
      },
    },
  };
}

async function runControlPlaneCheck(params: {
  readonly serverUrl: string;
  readonly fetchFn: FetchLike;
  readonly nowMs: () => number;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  readonly secretValues: ReadonlySet<string>;
}): Promise<Extract<DoctorCheckResult, { readonly id: 'control-plane' }>> {
  const startedAt = params.nowMs();
  const duration = (): number => Math.max(0, Math.round(params.nowMs() - startedAt));

  let response: BoundedHttpTextResponse;
  try {
    response = await fetchTextWithTimeout({
      fetchFn: params.fetchFn,
      url: `${params.serverUrl}/healthz`,
      headers: { Accept: 'application/json' },
      timeoutMs: params.timeoutMs,
      label: 'GET /healthz',
      ...(params.signal === undefined ? {} : { signal: params.signal }),
    });
  } catch (err) {
    return {
      id: 'control-plane',
      label: 'Control Plane',
      status: 'fail',
      summary: `Control plane unreachable at ${params.serverUrl}/healthz: ${extractErrorMessage(err, params.secretValues)}`,
      fix: `Verify control plane or run bmf doctor --api-url ${DEFAULT_FACTORY_URL}`,
      durationMs: duration(),
      details: {
        reachable: false,
      },
    };
  }

  const rawBody = response.rawBody;
  if (response.status !== 200 && response.status !== 503) {
    const detail = extractServerErrorDetail(rawBody, response.statusText, params.secretValues);
    return {
      id: 'control-plane',
      label: 'Control Plane',
      status: 'fail',
      summary: `GET /healthz returned HTTP ${response.status}: ${detail}`,
      fix: 'bmf platform health',
      durationMs: duration(),
      details: {
        reachable: true,
        httpStatus: response.status,
      },
    };
  }

  let rawJson: unknown;
  try {
    rawJson = JSON.parse(rawBody);
  } catch {
    return {
      id: 'control-plane',
      label: 'Control Plane',
      status: 'fail',
      summary: `GET /healthz returned invalid JSON (HTTP ${response.status})`,
      fix: 'bmf platform health',
      durationMs: duration(),
      details: {
        reachable: true,
        httpStatus: response.status,
      },
    };
  }

  const parsed = doctorHealthzSchema.safeParse(rawJson);
  if (!parsed.success) {
    return {
      id: 'control-plane',
      label: 'Control Plane',
      status: 'fail',
      summary: `GET /healthz returned unexpected schema (HTTP ${response.status})`,
      fix: 'bmf platform health',
      durationMs: duration(),
      details: {
        reachable: true,
        httpStatus: response.status,
      },
    };
  }

  const data = parsed.data;
  const details: DoctorControlPlaneCheckDetails = {
    reachable: true,
    httpStatus: response.status,
    packageVersion: data.packageVersion,
    dbOk: data.dbOk,
    eventBusOk: data.eventBusOk,
    temporalOk: data.temporalOk,
    ...(data.listenerConnected === undefined
      ? {}
      : { listenerConnected: data.listenerConnected }),
    ...(data.connectedWorkerCount === undefined
      ? {}
      : { connectedWorkerCount: data.connectedWorkerCount }),
  };

  const downParts: string[] = [];
  if (!data.dbOk) {
    downParts.push('db=down');
  }
  if (!data.eventBusOk) {
    downParts.push('eventBus=down');
  }
  if (!data.temporalOk) {
    downParts.push('temporal=down');
  }

  if (!data.ok || downParts.length > 0) {
    const issueText = downParts.length > 0 ? downParts.join(', ') : `HTTP ${response.status}`;
    return {
      id: 'control-plane',
      label: 'Control Plane',
      status: 'fail',
      summary: `v${data.packageVersion} degraded (${issueText})`,
      fix: 'bmf platform health',
      durationMs: duration(),
      details,
    };
  }

  if (data.connectedWorkerCount === 0) {
    return {
      id: 'control-plane',
      label: 'Control Plane',
      status: 'warn',
      summary: `v${data.packageVersion} · db/bus/temporal ok · 0 connected workers`,
      fix: 'bmf platform health',
      durationMs: duration(),
      details,
    };
  }

  const workerSuffix =
    data.connectedWorkerCount === undefined
      ? ''
      : ` · ${data.connectedWorkerCount} ${data.connectedWorkerCount === 1 ? 'worker' : 'workers'}`;

  return {
    id: 'control-plane',
    label: 'Control Plane',
    status: 'pass',
    summary: `v${data.packageVersion} · db/bus/temporal ok${workerSuffix}`,
    durationMs: duration(),
    details,
  };
}

interface LocalDoctorGitSnapshot {
  readonly inGitRepo: boolean;
  readonly checkoutDir?: string;
  readonly repo?: string;
  readonly baseRef?: string;
  readonly baseSha?: string;
  readonly headSha?: string;
  readonly treeSha?: string;
  readonly dirtyWorktree?: boolean;
  readonly prDeltaDigest?: string;
  readonly barrierPaths: readonly string[];
  readonly warningReason?: string;
  readonly warningFix?: string;
}

async function inspectLocalGitForDoctor(params: {
  readonly cwd: string;
  readonly explicitRepo?: string;
  readonly runner: ReviewProcessRunner;
  readonly gitEnv: Readonly<Record<string, string>>;
  readonly timeoutMs: number;
}): Promise<LocalDoctorGitSnapshot> {
  const runGit = async (
    args: readonly string[],
    cwd: string = params.cwd,
  ): Promise<RunProcessResult | null> => {
    try {
      return await params.runner({
        bin: 'git',
        argv: [...SAFE_GIT_ARGS, ...args],
        cwd,
        env: params.gitEnv,
        timeoutMs: params.timeoutMs,
      });
    } catch {
      return null;
    }
  };

  const topRes = await runGit(['rev-parse', '--show-toplevel']);
  if (topRes === null || topRes.exitCode !== 0 || topRes.stdout.trim().length === 0) {
    return {
      inGitRepo: false,
      ...(params.explicitRepo === undefined ? {} : { repo: params.explicitRepo }),
      barrierPaths: [],
      warningReason:
        params.explicitRepo === undefined
          ? 'Not inside a Git repository (run inside a repo or pass --cwd)'
          : `Not inside a Git repository (cannot resolve HEAD for ${params.explicitRepo})`,
    };
  }
  const checkoutDir = topRes.stdout.trim();

  const [remoteRes, headRes, treeRes, statusRes, originHeadRes] = await Promise.all([
    params.explicitRepo === undefined
      ? runGit(['config', '--get', 'remote.origin.url'], checkoutDir)
      : Promise.resolve(null),
    runGit(['rev-parse', '--verify', 'HEAD^{commit}'], checkoutDir),
    runGit(['rev-parse', '--verify', 'HEAD^{tree}'], checkoutDir),
    runGit(['status', '--porcelain'], checkoutDir),
    runGit(['symbolic-ref', '--quiet', '--short', 'refs/remotes/origin/HEAD'], checkoutDir),
  ]);

  let repo = params.explicitRepo;
  if (repo === undefined) {
    const parsedRemote =
      remoteRes !== null && remoteRes.exitCode === 0
        ? parseGithubRepoSlugFromRemoteUrl(remoteRes.stdout)
        : null;
    if (parsedRemote === null) {
      return {
        inGitRepo: true,
        checkoutDir,
        barrierPaths: [],
        warningReason: 'Could not detect GitHub owner/repo from remote.origin.url',
        warningFix: 'Pass --repo owner/repo',
      };
    }
    repo = parsedRemote;
  }

  const parsedHead =
    headRes !== null && headRes.exitCode === 0
      ? gitShaSchema.safeParse(headRes.stdout.trim().toLowerCase())
      : null;
  const parsedTree =
    treeRes !== null && treeRes.exitCode === 0
      ? gitShaSchema.safeParse(treeRes.stdout.trim().toLowerCase())
      : null;
  if (parsedHead === null || !parsedHead.success || parsedTree === null || !parsedTree.success) {
    return {
      inGitRepo: true,
      checkoutDir,
      repo,
      barrierPaths: [],
      warningReason: `${repo} · repository has no resolvable HEAD commit`,
    };
  }

  const headSha = parsedHead.data;
  const treeSha = parsedTree.data;
  const dirtyWorktree = statusRes !== null && statusRes.exitCode === 0 && statusRes.stdout.trim().length > 0;
  const symbolicBase =
    originHeadRes !== null && originHeadRes.exitCode === 0
      ? originHeadRes.stdout.trim()
      : '';
  const baseRef =
    symbolicBase.length > 0 && !symbolicBase.startsWith('-') && !hasControlBytes(symbolicBase)
      ? symbolicBase
      : DEFAULT_REVIEW_BASE_REF;

  const mergeBaseRes = await runGit(['merge-base', baseRef, 'HEAD'], checkoutDir);
  const parsedBase =
    mergeBaseRes !== null && mergeBaseRes.exitCode === 0
      ? gitShaSchema.safeParse(mergeBaseRes.stdout.trim().toLowerCase())
      : null;
  if (parsedBase === null || !parsedBase.success) {
    return {
      inGitRepo: true,
      checkoutDir,
      repo,
      baseRef,
      headSha,
      treeSha,
      dirtyWorktree,
      barrierPaths: [],
      warningReason: `${repo} @ ${headSha.slice(0, 7)} · could not compute merge-base with ${baseRef}`,
      warningFix: 'git fetch origin',
    };
  }
  const baseSha = parsedBase.data;

  const diffRes = await runGit(
    ['diff', '--raw', '--no-abbrev', '--no-renames', '-z', baseSha, treeSha],
    checkoutDir,
  );
  let prDeltaDigest: string | undefined;
  let barrierPaths: readonly string[] = [];
  if (diffRes !== null && diffRes.exitCode === 0) {
    try {
      const entries = parseGitDiffRawZeroOutput(diffRes.stdout);
      prDeltaDigest = computePrDeltaDigest(entries);
      const touchedPaths = entries.map((entry): string => entry.path);
      barrierPaths = touchesHighRiskBarrierPath(touchedPaths);
    } catch {
      barrierPaths = [];
    }
  }

  return {
    inGitRepo: true,
    checkoutDir,
    repo,
    baseRef,
    baseSha,
    headSha,
    treeSha,
    dirtyWorktree,
    ...(prDeltaDigest === undefined ? {} : { prDeltaDigest }),
    barrierPaths,
  };
}

async function runRepoReviewCheck(params: {
  readonly serverUrl: string;
  readonly cwd: string;
  readonly explicitRepo?: string;
  readonly explicitTenant?: string;
  readonly authContextPromise: Promise<ResolvedDoctorAuthContext>;
  readonly runner: ReviewProcessRunner;
  readonly gitEnv: Readonly<Record<string, string>>;
  readonly fetchFn: FetchLike;
  readonly nowMs: () => number;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  readonly secretValues: ReadonlySet<string>;
}): Promise<Extract<DoctorCheckResult, { readonly id: 'repo-review' }>> {
  const startedAt = params.nowMs();
  const duration = (): number => Math.max(0, Math.round(params.nowMs() - startedAt));

  let snapshot: LocalDoctorGitSnapshot;
  try {
    snapshot = await runWithTimeout(
      params.timeoutMs,
      'git repo inspection',
      (): Promise<LocalDoctorGitSnapshot> =>
        inspectLocalGitForDoctor({
          cwd: params.cwd,
          ...(params.explicitRepo === undefined ? {} : { explicitRepo: params.explicitRepo }),
          runner: params.runner,
          gitEnv: params.gitEnv,
          timeoutMs: params.timeoutMs,
        }),
      params.signal,
    );
  } catch (err) {
    return {
      id: 'repo-review',
      label: 'Repo & Review Gate',
      status: 'warn',
      summary: `Git inspection failed: ${extractErrorMessage(err, params.secretValues)}`,
      fix: 'bmf review',
      durationMs: duration(),
      details: {
        inGitRepo: false,
        ...(params.explicitRepo === undefined ? {} : { repo: params.explicitRepo }),
        barrierPaths: [],
      },
    };
  }

  const baseDetails: DoctorRepoReviewCheckDetails = {
    inGitRepo: snapshot.inGitRepo,
    ...(snapshot.repo === undefined ? {} : { repo: snapshot.repo }),
    ...(snapshot.baseRef === undefined ? {} : { baseRef: snapshot.baseRef }),
    ...(snapshot.baseSha === undefined ? {} : { baseSha: snapshot.baseSha }),
    ...(snapshot.headSha === undefined ? {} : { headSha: snapshot.headSha }),
    ...(snapshot.treeSha === undefined ? {} : { treeSha: snapshot.treeSha }),
    ...(snapshot.dirtyWorktree === undefined ? {} : { dirtyWorktree: snapshot.dirtyWorktree }),
    barrierPaths: snapshot.barrierPaths,
  };

  if (
    snapshot.warningReason !== undefined ||
    snapshot.repo === undefined ||
    snapshot.baseSha === undefined ||
    snapshot.headSha === undefined ||
    snapshot.treeSha === undefined
  ) {
    return {
      id: 'repo-review',
      label: 'Repo & Review Gate',
      status: 'warn',
      summary: snapshot.warningReason ?? 'Could not inspect local repository state',
      ...(snapshot.warningFix === undefined ? {} : { fix: snapshot.warningFix }),
      durationMs: duration(),
      details: baseDetails,
    };
  }

  const authCtx = await params.authContextPromise;
  if (!authCtx.authCheck.details.authenticated || authCtx.accessToken === undefined) {
    const isUnreachable = authCtx.authCheck.details.tokenStatus === 'unreachable';
    return {
      id: 'repo-review',
      label: 'Repo & Review Gate',
      status: 'warn',
      summary: isUnreachable
        ? `${snapshot.repo} @ ${snapshot.headSha.slice(0, 7)} · review gate skipped (control plane unreachable)`
        : `${snapshot.repo} @ ${snapshot.headSha.slice(0, 7)} · review gate skipped (unauthenticated)`,
      fix: isUnreachable ? 'bmf review' : 'bmf auth login',
      durationMs: duration(),
      details: baseDetails,
    };
  }

  const tenantId = selectTenantForRepo({
    ...(params.explicitTenant === undefined ? {} : { explicitTenant: params.explicitTenant }),
    repo: snapshot.repo,
    ...(authCtx.tenantId === undefined ? {} : { authTenantId: authCtx.tenantId }),
    tenants: authCtx.tenants,
  });

  const statusUrl = new URL(`${params.serverUrl}/api/v1/review/prepush/status`);
  statusUrl.searchParams.set('repo', snapshot.repo);
  statusUrl.searchParams.set('baseSha', snapshot.baseSha);
  statusUrl.searchParams.set('treeSha', snapshot.treeSha);
  if (snapshot.prDeltaDigest !== undefined) {
    statusUrl.searchParams.set('prDeltaDigest', snapshot.prDeltaDigest);
  }

  const headers: Record<string, string> = {
    Authorization: `Bearer ${authCtx.accessToken}`,
    Accept: 'application/json',
    ...(tenantId === undefined ? {} : { 'X-Factory-Tenant-Id': tenantId }),
  };

  let response: BoundedHttpTextResponse;
  try {
    response = await fetchTextWithTimeout({
      fetchFn: params.fetchFn,
      url: statusUrl.toString(),
      headers,
      timeoutMs: params.timeoutMs,
      label: 'GET /api/v1/review/prepush/status',
      ...(params.signal === undefined ? {} : { signal: params.signal }),
    });
  } catch (err) {
    return {
      id: 'repo-review',
      label: 'Repo & Review Gate',
      status: 'fail',
      summary: `${snapshot.repo} @ ${snapshot.headSha.slice(0, 7)} · review status unreachable: ${extractErrorMessage(err, params.secretValues)}`,
      fix: 'bmf review',
      durationMs: duration(),
      details: baseDetails,
    };
  }

  const rawBody = response.rawBody;
  if (!response.ok) {
    const detail = extractServerErrorDetail(rawBody, response.statusText, params.secretValues);
    const isAuthError = response.status === 401;
    const isClientScopeError = response.status === 403 || response.status === 404;
    return {
      id: 'repo-review',
      label: 'Repo & Review Gate',
      status: isAuthError || isClientScopeError ? 'warn' : 'fail',
      summary: `${snapshot.repo} @ ${snapshot.headSha.slice(0, 7)} · review status HTTP ${response.status}: ${detail}`,
      fix: isAuthError ? 'bmf auth login' : 'bmf review',
      durationMs: duration(),
      details: baseDetails,
    };
  }

  let rawJson: unknown;
  try {
    rawJson = JSON.parse(rawBody);
  } catch {
    return {
      id: 'repo-review',
      label: 'Repo & Review Gate',
      status: 'fail',
      summary: `${snapshot.repo} @ ${snapshot.headSha.slice(0, 7)} · review status returned invalid JSON`,
      fix: 'bmf review',
      durationMs: duration(),
      details: baseDetails,
    };
  }

  const parsed = doctorReviewStatusSchema.safeParse(rawJson);
  if (!parsed.success) {
    return {
      id: 'repo-review',
      label: 'Repo & Review Gate',
      status: 'fail',
      summary: `${snapshot.repo} @ ${snapshot.headSha.slice(0, 7)} · review status returned unexpected schema`,
      fix: 'bmf review',
      durationMs: duration(),
      details: baseDetails,
    };
  }

  const data = parsed.data;
  const barrierPaths = mergeBarrierPaths(snapshot.barrierPaths, data.touchedBarrierPaths);
  const details: DoctorRepoReviewCheckDetails = {
    ...baseDetails,
    reviewGateMode: data.reviewGateMode,
    attested: data.attested,
    ...(data.matchKind === undefined ? {} : { matchKind: data.matchKind }),
    ...(data.verdict === undefined ? {} : { verdict: data.verdict }),
    ...(data.blockingCount === undefined ? {} : { blockingCount: data.blockingCount }),
    ...(data.attestationSource === undefined
      ? {}
      : { attestationSource: data.attestationSource }),
    barrierPaths,
  };

  const headShort = snapshot.headSha.slice(0, 7);
  const barrierSuffix =
    barrierPaths.length === 0
      ? ''
      : ` · barrier: ${barrierPaths.slice(0, 2).join(', ')}${barrierPaths.length > 2 ? ` (+${barrierPaths.length - 2})` : ''}`;

  if (data.attested && data.verdict === 'pass') {
    const matchNote = data.matchKind === 'delta_carryover' ? 'carryover' : 'exact';
    return {
      id: 'repo-review',
      label: 'Repo & Review Gate',
      status: 'pass',
      summary: `${snapshot.repo} @ ${headShort} · gate=${data.reviewGateMode} · attested (pass, ${matchNote})${barrierSuffix}`,
      durationMs: duration(),
      details,
    };
  }

  if (data.attested && data.verdict !== 'pass') {
    const blockingNote =
      data.blockingCount === undefined ? '' : `, ${data.blockingCount} blocking`;
    return {
      id: 'repo-review',
      label: 'Repo & Review Gate',
      status: 'warn',
      summary: `${snapshot.repo} @ ${headShort} · gate=${data.reviewGateMode} · action required (${data.verdict ?? 'blocked'}${blockingNote})${barrierSuffix}`,
      fix: 'bmf review',
      durationMs: duration(),
      details,
    };
  }

  return {
    id: 'repo-review',
    label: 'Repo & Review Gate',
    status: 'warn',
    summary: `${snapshot.repo} @ ${headShort} · gate=${data.reviewGateMode} · not attested${barrierSuffix}`,
    fix: 'bmf review',
    durationMs: duration(),
    details,
  };
}

async function runReviewAdaptersCheck(params: {
  readonly resolver: DoctorBinaryResolver;
  readonly nowMs: () => number;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
}): Promise<Extract<DoctorCheckResult, { readonly id: 'review-adapters' }>> {
  const startedAt = params.nowMs();
  const duration = (): number => Math.max(0, Math.round(params.nowMs() - startedAt));

  const resolvedEntries = await runWithTimeout(
    params.timeoutMs,
    'local review adapter scan',
    (): Promise<DoctorReviewAdapterEntry[]> =>
      Promise.all(
        DOCTOR_LOCAL_REVIEW_ADAPTERS.map(
          async (bin): Promise<DoctorReviewAdapterEntry> => {
            const resolvedPath = await params.resolver(bin).catch((): null => null);
            return {
              binary: bin,
              adapter: adapterIdForBinary(bin),
              available: resolvedPath !== null,
              ...(resolvedPath === null ? {} : { path: resolvedPath }),
            };
          },
        ),
      ),
    params.signal,
  );

  const available = resolvedEntries
    .filter((entry): boolean => entry.available)
    .map((entry): DoctorLocalReviewAdapterBin => entry.binary);
  const missing = resolvedEntries
    .filter((entry): boolean => !entry.available)
    .map((entry): DoctorLocalReviewAdapterBin => entry.binary);
  const firstAvailable = resolvedEntries.find((entry): boolean => entry.available);
  const selectedBinary = firstAvailable?.binary ?? null;
  const selectedAdapter = firstAvailable?.adapter ?? null;

  const details: DoctorReviewAdaptersCheckDetails = {
    available,
    missing,
    selectedBinary,
    selectedAdapter,
    adapters: resolvedEntries,
  };

  if (selectedBinary === null || selectedAdapter === null) {
    return {
      id: 'review-adapters',
      label: 'Review Adapters',
      status: 'warn',
      summary: `None found on PATH (checked: ${DOCTOR_LOCAL_REVIEW_ADAPTERS.join(', ')})`,
      fix: 'Install nbx-agent, codex, or agy on PATH (or run bmf review --mode server)',
      durationMs: duration(),
      details,
    };
  }

  const autoLabel =
    selectedBinary === selectedAdapter
      ? selectedBinary
      : `${selectedBinary} (${selectedAdapter})`;

  return {
    id: 'review-adapters',
    label: 'Review Adapters',
    status: 'pass',
    summary: `${available.join(', ')} · auto: ${autoLabel}`,
    durationMs: duration(),
    details,
  };
}

async function runSealCheck(params: {
  readonly cwd: string;
  readonly runner: ReviewProcessRunner;
  readonly scrubbedEnv: Readonly<Record<string, string>>;
  readonly nowMs: () => number;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  readonly secretValues: ReadonlySet<string>;
}): Promise<Extract<DoctorCheckResult, { readonly id: 'seal' }>> {
  const startedAt = params.nowMs();
  const duration = (): number => Math.max(0, Math.round(params.nowMs() - startedAt));

  let result: RunProcessResult;
  try {
    result = await runWithTimeout(
      params.timeoutMs,
      'seal --version',
      (): Promise<RunProcessResult> =>
        params.runner({
          bin: 'seal',
          argv: ['--version'],
          cwd: params.cwd,
          env: params.scrubbedEnv,
          timeoutMs: params.timeoutMs,
        }),
      params.signal,
    );
  } catch (err) {
    if (isBinaryNotFoundError(err)) {
      return {
        id: 'seal',
        label: 'Secrets CLI (seal)',
        status: 'warn',
        summary: 'seal not found on PATH',
        fix: `Install seal: ${SEAL_INSTALL_URL}`,
        durationMs: duration(),
        details: {
          installed: false,
          installUrl: SEAL_INSTALL_URL,
        },
      };
    }
    return {
      id: 'seal',
      label: 'Secrets CLI (seal)',
      status: 'warn',
      summary: `seal --version failed: ${extractErrorMessage(err, params.secretValues)}`,
      fix: `Install seal: ${SEAL_INSTALL_URL}`,
      durationMs: duration(),
      details: {
        installed: false,
        installUrl: SEAL_INSTALL_URL,
      },
    };
  }

  if (result.exitCode === 127) {
    return {
      id: 'seal',
      label: 'Secrets CLI (seal)',
      status: 'warn',
      summary: 'seal not found on PATH',
      fix: `Install seal: ${SEAL_INSTALL_URL}`,
      durationMs: duration(),
      details: {
        installed: false,
        installUrl: SEAL_INSTALL_URL,
      },
    };
  }

  if (result.exitCode !== 0) {
    const detail = scrubDoctorText(
      result.stderr.trim() || result.stdout.trim() || `exit code ${result.exitCode ?? -1}`,
      params.secretValues,
    ).slice(0, 120);
    return {
      id: 'seal',
      label: 'Secrets CLI (seal)',
      status: 'warn',
      summary: `seal --version failed (${detail})`,
      fix: `Install seal: ${SEAL_INSTALL_URL}`,
      durationMs: duration(),
      details: {
        installed: true,
        installUrl: SEAL_INSTALL_URL,
      },
    };
  }

  const rawOutput = `${result.stdout}\n${result.stderr}`;
  const firstLine =
    rawOutput
      .split(/\r?\n/)
      .map((line): string => line.trim())
      .find((line): boolean => line.length > 0) ?? 'seal installed';
  const version = scrubDoctorText(firstLine, params.secretValues).slice(0, 120);

  return {
    id: 'seal',
    label: 'Secrets CLI (seal)',
    status: 'pass',
    summary: version,
    durationMs: duration(),
    details: {
      installed: true,
      version,
      installUrl: SEAL_INSTALL_URL,
    },
  };
}

async function runMcpClientsCheck(params: {
  readonly homeDir: string;
  readonly targetHostname: string;
  readonly nowMs: () => number;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
}): Promise<Extract<DoctorCheckResult, { readonly id: 'mcp-clients' }>> {
  const startedAt = params.nowMs();
  const duration = (): number => Math.max(0, Math.round(params.nowMs() - startedAt));

  const targets: readonly {
    readonly client: DoctorMcpClientId;
    readonly displayName: string;
    readonly configPath: string;
    readonly fallbackConfigPath?: string;
    readonly format: 'json' | 'toml';
  }[] = [
    {
      client: 'claude-code',
      displayName: 'Claude Code',
      configPath: path.join(params.homeDir, '.claude.json'),
      format: 'json',
    },
    {
      client: 'codex',
      displayName: 'Codex',
      configPath: path.join(params.homeDir, '.codex', 'config.toml'),
      format: 'toml',
    },
    {
      client: 'antigravity',
      displayName: 'Antigravity',
      configPath: path.join(params.homeDir, '.gemini', 'config', 'mcp_config.json'),
      fallbackConfigPath: path.join(params.homeDir, '.gemini', 'antigravity-cli', 'mcp_config.json'),
      format: 'json',
    },
    {
      client: 'gemini-cli',
      displayName: 'Gemini CLI',
      configPath: path.join(params.homeDir, '.gemini', 'settings.json'),
      format: 'json',
    },
  ];

  const clients = await runWithTimeout(
    params.timeoutMs,
    'MCP client config check',
    (): Promise<DoctorMcpClientStatus[]> =>
      Promise.all(
        targets.map(
          (target): Promise<DoctorMcpClientStatus> =>
            inspectSingleMcpClientConfig({
              ...target,
              targetHostname: params.targetHostname,
            }),
        ),
      ),
    params.signal,
  );

  const registeredClients = clients.filter((entry): boolean => entry.registered);
  const details: DoctorMcpClientsCheckDetails = {
    registeredCount: registeredClients.length,
    totalChecked: clients.length,
    clients,
  };

  if (registeredClients.length === 0) {
    return {
      id: 'mcp-clients',
      label: 'MCP Clients',
      status: 'warn',
      summary: `Not registered in any checked client (${clients.map((c): string => c.displayName).join(', ')})`,
      fix: 'bmf connect',
      durationMs: duration(),
      details,
    };
  }

  return {
    id: 'mcp-clients',
    label: 'MCP Clients',
    status: 'pass',
    summary: `Registered in ${registeredClients.map((c): string => c.displayName).join(', ')} (${registeredClients.length}/${clients.length})`,
    durationMs: duration(),
    details,
  };
}

/**
 * Runs all 6 Badmachines Factory full-stack diagnostic checks in parallel with strict
 * per-check timeouts (<= 5s) and zero secret leakage.
 */
export async function runBmfDoctor(options: BmfDoctorOptions = {}): Promise<BmfDoctorReport> {
  const env = options.env ?? process.env;
  const homeDir = options.homeDir ?? os.homedir();
  const platform = options.platform ?? process.platform;
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const nowMs = options.nowMs ?? ((): number => Date.now());
  const runner: ReviewProcessRunner =
    options.processRunner ?? ((procOpts: RunProcessOptions): Promise<RunProcessResult> => runProcess(procOpts));
  const resolver: DoctorBinaryResolver =
    options.resolveBinaryOnPath ??
    ((bin: string): Promise<string | null> => resolveBinaryOnPath(bin, env, platform));
  const timeoutMs = clampDoctorTimeoutMs(options.timeoutMs);
  const strict = options.strict === true;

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

  let normalizedTenant: string | undefined;
  const rawTenant =
    options.tenant?.trim() ||
    env['FACTORY_TENANT_ID']?.trim() ||
    env['BMF_TENANT_ID']?.trim();
  if (rawTenant !== undefined && rawTenant.length > 0) {
    const parsedTenant = tenantIdSchema.safeParse(rawTenant);
    if (!parsedTenant.success) {
      throw new PermanentFactoryError(
        `Invalid '--tenant' value '${rawTenant}': ${parsedTenant.error.issues.map((i): string => i.message).join('; ')}`,
      );
    }
    normalizedTenant = parsedTenant.data;
  }

  const explicitServerUrl = resolveExplicitDoctorServerUrl(
    options.apiUrl ?? options.serverUrl,
    env,
  );
  let serverUrl = explicitServerUrl;
  if (serverUrl === undefined) {
    try {
      const stored = await loadFactoryAuthState({ env, homeDir });
      if (stored !== null) {
        serverUrl = normalizeFactoryServerUrl(stored.serverUrl);
      }
    } catch {
      // Corrupt auth.json is surfaced cleanly by the Auth & Identity check.
    }
  }
  const effectiveServerUrl = serverUrl ?? DEFAULT_FACTORY_URL;
  const targetHostname = new URL(effectiveServerUrl).hostname.toLowerCase();

  const secretValues = new Set<string>();
  for (const key of ENV_SECRET_KEYS_TO_SCRUB) {
    const val = env[key]?.trim();
    if (val !== undefined && val.length >= 4) {
      secretValues.add(val);
    }
  }

  const scrubbedEnv = buildScrubbedEnv(env);
  const startedAt = nowMs();

  const authContextPromise = runAuthCheck({
    serverUrl: effectiveServerUrl,
    ...(explicitServerUrl === undefined ? {} : { explicitServerUrl }),
    ...(normalizedTenant === undefined ? {} : { explicitTenant: normalizedTenant }),
    env,
    homeDir,
    fetchFn,
    nowMs,
    timeoutMs,
    ...(options.signal === undefined ? {} : { signal: options.signal }),
    secretValues,
  });

  const [
    authCtx,
    controlPlaneCheck,
    repoReviewCheck,
    reviewAdaptersCheck,
    sealCheck,
    mcpClientsCheck,
  ] = await Promise.all([
    authContextPromise,
    runControlPlaneCheck({
      serverUrl: effectiveServerUrl,
      fetchFn,
      nowMs,
      timeoutMs,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
      secretValues,
    }),
    runRepoReviewCheck({
      serverUrl: effectiveServerUrl,
      cwd,
      ...(normalizedRepo === undefined ? {} : { explicitRepo: normalizedRepo }),
      ...(normalizedTenant === undefined ? {} : { explicitTenant: normalizedTenant }),
      authContextPromise,
      runner,
      gitEnv: scrubbedEnv,
      fetchFn,
      nowMs,
      timeoutMs,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
      secretValues,
    }),
    runReviewAdaptersCheck({
      resolver,
      nowMs,
      timeoutMs,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    }),
    runSealCheck({
      cwd,
      runner,
      scrubbedEnv,
      nowMs,
      timeoutMs,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
      secretValues,
    }),
    runMcpClientsCheck({
      homeDir,
      targetHostname,
      nowMs,
      timeoutMs,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    }),
  ]);

  const checks: readonly DoctorCheckResult[] = [
    authCtx.authCheck,
    controlPlaneCheck,
    repoReviewCheck,
    reviewAdaptersCheck,
    sealCheck,
    mcpClientsCheck,
  ];

  let pass = 0;
  let warn = 0;
  let fail = 0;
  for (const check of checks) {
    switch (check.status) {
      case 'pass':
        pass += 1;
        break;
      case 'warn':
        warn += 1;
        break;
      case 'fail':
        fail += 1;
        break;
      default: {
        const exhaustive: never = check.status;
        throw new PermanentFactoryError(`Unhandled check status: ${String(exhaustive)}`);
      }
    }
  }

  const exitCode: 0 | 1 = fail > 0 || (strict && warn > 0) ? 1 : 0;

  return {
    ok: exitCode === 0,
    strict,
    exitCode,
    serverUrl: effectiveServerUrl,
    cwd,
    durationMs: Math.max(0, Math.round(nowMs() - startedAt)),
    counts: { pass, warn, fail },
    checks,
  };
}
