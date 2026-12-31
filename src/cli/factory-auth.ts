/**
 * @fileoverview WorkOS OAuth 2.1 CLI authentication (`bmf login`, `bmf logout`,
 * `bmf whoami`) with first-party RFC 8628 Device Authorization Grant via
 * `GET /v1/auth/cli-config` as the primary flow, opt-in browser PKCE via
 * `@modelcontextprotocol/sdk/client/auth.js`, transparent refresh-token rotation,
 * revocation on logout, and mode-`0600` credential persistence.
 */

import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

import {
  discoverAuthorizationServerMetadata,
  discoverOAuthProtectedResourceMetadata,
  exchangeAuthorization,
  refreshAuthorization,
  registerClient,
  startAuthorization,
} from '@modelcontextprotocol/sdk/client/auth.js';
import {
  OAuthTokensSchema,
  type AuthorizationServerMetadata,
  type OAuthClientInformationMixed,
  type OAuthTokens,
} from '@modelcontextprotocol/sdk/shared/auth.js';
import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import open from 'open';
import { z } from 'zod';

import { PermanentFactoryError } from '../domain/errors.js';
import { withCliTraceparent } from '../observability/cli-telemetry.js';
import {
  assertHttpsOrLoopbackHttpUrl,
  isLoopbackHostname,
} from '../domain/worker-schemas.js';

export { isLoopbackHostname };

export const DEFAULT_FACTORY_URL = 'https://factory.badmachines.ai';
export const FACTORY_OAUTH_SCOPE = 'openid profile email offline_access';
export const DEVICE_CODE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';

const TOKEN_REFRESH_LEAD_MS = 60_000;
const DEFAULT_HTTP_TIMEOUT_MS = 15_000;
const DEFAULT_BROWSER_CALLBACK_TIMEOUT_MS = 5 * 60 * 1_000;
const DEFAULT_DEVICE_POLL_INTERVAL_SECONDS = 5;

/** Error thrown when a CLI command requires authentication or token refresh fails. */
export class FactoryAuthRequiredError extends PermanentFactoryError {
  constructor(message: string, options?: { readonly cause?: unknown }) {
    super(message, options);
    this.name = 'FactoryAuthRequiredError';
  }
}

const storedFactoryAuthSchema = z.object({
  version: z.literal(1),
  serverUrl: z.string().url(),
  authorizationServerUrl: z.string().url(),
  tokenEndpoint: z.string().url().optional(),
  revocationEndpoint: z.string().url().optional(),
  clientId: z.string().min(1),
  clientSecret: z.string().min(1).optional(),
  accessToken: z.string().min(1),
  refreshToken: z.string().min(1).optional(),
  tokenType: z.string().min(1).default('Bearer'),
  scope: z.string().optional(),
  expiresAt: z.string().datetime().optional(),
  subject: z.string().optional(),
  email: z.string().optional(),
  updatedAt: z.string().datetime(),
});

/** Mode-`0600` persisted OAuth 2.1 credential state stored in `auth.json`. */
export type StoredFactoryAuth = z.infer<typeof storedFactoryAuthSchema>;

const cliAuthConfigResponseSchema = z.object({
  ok: z.literal(true),
  enabled: z.boolean(),
  authkitDomain: z.string().url().nullable(),
  clientId: z.string().min(1).nullable(),
  resource: z.string().url().optional(),
});

const deviceAuthorizationResponseSchema = z.object({
  device_code: z.string().min(1),
  user_code: z.string().min(1),
  verification_uri: z.string().url(),
  verification_uri_complete: z.string().url().optional(),
  expires_in: z.coerce.number().positive(),
  interval: z.coerce.number().positive().optional(),
});

const oauthErrorBodySchema = z.object({
  error: z.string().min(1),
  error_description: z.string().optional(),
});

const jwtPayloadClaimsSchema = z.object({
  sub: z.string().min(1).optional(),
  email: z.string().min(1).optional(),
  exp: z.number().finite().positive().optional(),
});

const metadataDeviceEndpointSchema = z.object({
  device_authorization_endpoint: z.string().url().optional(),
  revocation_endpoint: z.string().url().optional(),
});

/** Shared environment and I/O dependencies for auth operations (injectable for tests). */
export interface FactoryAuthOptions {
  readonly serverUrl?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
  readonly platform?: NodeJS.Platform;
  readonly fetchFn?: FetchLike;
  readonly nowMs?: () => number;
  readonly sleepMs?: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly openBrowser?: (url: string) => Promise<void>;
  readonly writeStdout?: (text: string) => void;
  readonly writeStderr?: (text: string) => void;
  readonly browserCallbackTimeoutMs?: number;
  readonly devicePollIntervalMsOverride?: number;
  readonly signal?: AbortSignal;
}

/** Payload emitted when RFC 8628 device authorization is ready for the user. */
export interface DeviceAuthPromptInfo {
  readonly serverUrl: string;
  readonly verificationUri: string;
  readonly verificationUriComplete?: string;
  readonly userCode: string;
  readonly expiresInSeconds: number;
}

/** Payload emitted when localhost PKCE browser authorization is ready. */
export interface BrowserAuthPromptInfo {
  readonly serverUrl: string;
  readonly authorizationUrl: string;
}

/** Progress event emitted while polling RFC 8628 device token authorization. */
export interface DevicePollProgressEvent {
  readonly status: 'pending' | 'slow_down';
  readonly intervalSeconds: number;
}

/** Input options for `runFactoryLogin`. */
export interface FactoryLoginOptions extends FactoryAuthOptions {
  readonly device?: boolean;
  readonly browser?: boolean;
  readonly onDeviceCode?: (info: DeviceAuthPromptInfo) => void | Promise<void>;
  readonly onBrowserAuthUrl?: (info: BrowserAuthPromptInfo) => void | Promise<void>;
  readonly onPollProgress?: (event: DevicePollProgressEvent) => void;
}

/** Redacted public identity summary returned by `getFactoryWhoami` (zero tokens). */
export interface FactoryWhoamiReport {
  readonly authenticated: true;
  readonly serverUrl: string;
  readonly authorizationServerUrl: string;
  readonly clientId: string;
  readonly subject?: string;
  readonly email?: string;
  readonly scope?: string;
  readonly expiresAt?: string;
  readonly refreshed: boolean;
  readonly configPath: string;
}

/** Summary returned by `runFactoryLogout`. */
export interface FactoryLogoutReport {
  readonly ok: true;
  readonly loggedOut: boolean;
  readonly revoked: boolean;
  readonly configPath: string;
}

interface ResolvedCliConfig {
  readonly authkitDomain: string;
  readonly clientId: string;
  readonly resource?: string;
}

interface DecodedJwtClaims {
  readonly subject?: string;
  readonly email?: string;
  readonly expiresAt?: string;
}

/**
 * Validates that a browser/verification URL uses `https://` (or loopback `http://` for local dev),
 * contains no control bytes, and embeds no credentials. Fails closed with `PermanentFactoryError`.
 */
export function assertSafeBrowserUrl(rawUrl: string, label = 'URL'): string {
  return assertHttpsOrLoopbackHttpUrl(rawUrl, label);
}

/**
 * Normalizes a Factory server URL, enforcing `https://` for all non-loopback hosts (allowing
 * `http://127.0.0.1` / `http://localhost` / `http://[::1]` only for local dev/tests) and
 * stripping trailing slashes and `/v1/mcp`.
 */
export function normalizeFactoryServerUrl(rawUrl: string): string {
  const safeUrl = assertHttpsOrLoopbackHttpUrl(rawUrl, 'server URL');
  const parsed = new URL(safeUrl);
  parsed.search = '';
  parsed.hash = '';
  let pathname = parsed.pathname.replace(/\/+$/, '');
  if (pathname.endsWith('/v1/mcp')) {
    pathname = pathname.slice(0, -'/v1/mcp'.length);
  }
  parsed.pathname = pathname;
  return parsed.toString().replace(/\/+$/, '');
}

/** Resolves the effective Factory server base URL from flag, `FACTORY_URL`, or default. */
export function resolveFactoryServerUrl(
  explicitUrl: string | undefined,
  env: Readonly<Record<string, string | undefined>> = process.env,
): string {
  const raw = explicitUrl?.trim() || env['FACTORY_URL']?.trim() || DEFAULT_FACTORY_URL;
  return normalizeFactoryServerUrl(raw);
}

/** Resolves the config directory (`FACTORY_CONFIG_DIR` -> `XDG_CONFIG_HOME` -> `~/.config/badmachines-factory`). */
export function resolveFactoryConfigDir(
  env: Readonly<Record<string, string | undefined>> = process.env,
  homeDir: string = os.homedir(),
): string {
  const override = env['FACTORY_CONFIG_DIR']?.trim();
  if (override !== undefined && override.length > 0) {
    return path.resolve(override);
  }
  const xdgConfig = env['XDG_CONFIG_HOME']?.trim();
  if (xdgConfig !== undefined && xdgConfig.length > 0) {
    return path.join(path.resolve(xdgConfig), 'badmachines-factory');
  }
  return path.join(path.resolve(homeDir), '.config', 'badmachines-factory');
}

/** Resolves the path to the mode-`0600` OAuth credential file (`auth.json`). */
export function resolveFactoryAuthFilePath(
  env: Readonly<Record<string, string | undefined>> = process.env,
  homeDir: string = os.homedir(),
): string {
  return path.join(resolveFactoryConfigDir(env, homeDir), 'auth.json');
}

/** Detects headless SSH Linux sessions where browser redirect flows cannot open a local browser. */
export function isHeadlessSshEnvironment(
  env: Readonly<Record<string, string | undefined>> = process.env,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (platform !== 'linux') {
    return false;
  }
  const hasSsh =
    (env['SSH_CONNECTION']?.trim().length ?? 0) > 0 ||
    (env['SSH_TTY']?.trim().length ?? 0) > 0;
  const hasDisplay =
    (env['DISPLAY']?.trim().length ?? 0) > 0 ||
    (env['WAYLAND_DISPLAY']?.trim().length ?? 0) > 0;
  return hasSsh && !hasDisplay;
}

/** Decodes non-verified standard display claims (`sub`, `email`, `exp`) from a JWT payload segment. */
export function decodeJwtClaims(token: string): DecodedJwtClaims {
  const segments = token.split('.');
  const payloadSegment = segments[1];
  if (segments.length < 2 || payloadSegment === undefined || payloadSegment.length === 0) {
    return {};
  }
  try {
    const rawJson = Buffer.from(payloadSegment, 'base64url').toString('utf8');
    const parsedJson: unknown = JSON.parse(rawJson);
    const parsed = jwtPayloadClaimsSchema.safeParse(parsedJson);
    if (!parsed.success) {
      return {};
    }
    const expiresAt =
      parsed.data.exp !== undefined
        ? new Date(parsed.data.exp * 1_000).toISOString()
        : undefined;
    return {
      ...(parsed.data.sub === undefined ? {} : { subject: parsed.data.sub }),
      ...(parsed.data.email === undefined ? {} : { email: parsed.data.email }),
      ...(expiresAt === undefined ? {} : { expiresAt }),
    };
  } catch {
    return {};
  }
}

function defaultSleepMs(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error('Operation aborted'));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, Math.max(0, ms));
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(new Error('Operation aborted'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function defaultOpenBrowser(url: string): Promise<void> {
  const safeUrl = assertSafeBrowserUrl(url, 'browser URL');
  try {
    await open(safeUrl);
  } catch {
    // Best-effort browser launch; the verification URL is always printed to stdout.
  }
}

function isErrnoCode(err: unknown, code: string): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    err.code === code
  );
}

const AUTH_LOCK_TIMEOUT_MS = 15_000;
const AUTH_LOCK_STALE_MS = 30_000;
const AUTH_LOCK_POLL_INITIAL_MS = 25;
const AUTH_LOCK_POLL_MAX_MS = 100;

const authLockFileSchema = z.object({
  pid: z.number().int().positive(),
  createdAtMs: z.number().finite().nonnegative(),
  nonce: z.string().min(1),
});

const inProcessAuthLocks = new Map<string, Promise<void>>();

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return isErrnoCode(err, 'EPERM');
  }
}

async function delayMs(ms: number): Promise<void> {
  await new Promise<void>((resolve): void => {
    setTimeout(resolve, ms);
  });
}

async function readFactoryAuthRawState(
  authPath: string,
): Promise<{ readonly raw: string; readonly state: StoredFactoryAuth } | null> {
  let raw: string;
  try {
    raw = await fs.readFile(authPath, 'utf8');
  } catch (err) {
    if (isErrnoCode(err, 'ENOENT')) {
      return null;
    }
    throw new PermanentFactoryError(`Failed to read Factory auth file at ${authPath}`, {
      cause: err,
    });
  }
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(raw);
  } catch (err) {
    throw new FactoryAuthRequiredError(
      `Corrupted Factory auth file at ${authPath}. Run 'bmf login' to re-authenticate.`,
      { cause: err },
    );
  }
  const parsed = storedFactoryAuthSchema.safeParse(parsedJson);
  if (!parsed.success) {
    throw new FactoryAuthRequiredError(
      `Invalid Factory auth file at ${authPath}. Run 'bmf login' to re-authenticate.`,
    );
  }
  return { raw, state: parsed.data };
}

async function clearFactoryAuthStateIfUnchanged(
  authPath: string,
  expectedRaw: string,
): Promise<boolean> {
  let currentRaw: string;
  try {
    currentRaw = await fs.readFile(authPath, 'utf8');
  } catch (err) {
    if (isErrnoCode(err, 'ENOENT')) {
      return false;
    }
    throw new PermanentFactoryError(`Failed to read Factory auth file at ${authPath}`, {
      cause: err,
    });
  }
  if (currentRaw !== expectedRaw) {
    return false;
  }
  try {
    await fs.unlink(authPath);
    return true;
  } catch (err) {
    if (isErrnoCode(err, 'ENOENT')) {
      return false;
    }
    throw new PermanentFactoryError(`Failed to remove Factory auth file at ${authPath}`, {
      cause: err,
    });
  }
}

async function tryReclaimStaleAuthLock(lockPath: string): Promise<boolean> {
  let lockStat: Awaited<ReturnType<typeof fs.stat>>;
  try {
    lockStat = await fs.stat(lockPath);
  } catch (err) {
    return isErrnoCode(err, 'ENOENT');
  }

  let parsedLock: z.infer<typeof authLockFileSchema> | null = null;
  try {
    const raw = await fs.readFile(lockPath, 'utf8');
    const json: unknown = JSON.parse(raw);
    const parsed = authLockFileSchema.safeParse(json);
    if (parsed.success) {
      parsedLock = parsed.data;
    }
  } catch {
    parsedLock = null;
  }

  const ageMs = Date.now() - lockStat.mtimeMs;
  const shouldReclaim =
    parsedLock !== null ? !isProcessAlive(parsedLock.pid) : ageMs > AUTH_LOCK_STALE_MS;

  if (!shouldReclaim) {
    return false;
  }
  try {
    await fs.unlink(lockPath);
    return true;
  } catch (err) {
    return isErrnoCode(err, 'ENOENT');
  }
}

async function withFactoryAuthLock<T>(
  authPath: string,
  operation: () => Promise<T>,
): Promise<T> {
  const lockKey = path.resolve(authPath);
  const previous = inProcessAuthLocks.get(lockKey) ?? Promise.resolve();
  let releaseInProcess: (() => void) | undefined;
  const current = new Promise<void>((resolve): void => {
    releaseInProcess = resolve;
  });
  inProcessAuthLocks.set(lockKey, current);

  await previous;
  try {
    const lockDir = path.dirname(lockKey);
    const lockPath = `${lockKey}.lock`;
    await fs.mkdir(lockDir, { recursive: true, mode: 0o700 });

    const nonce = crypto.randomBytes(12).toString('hex');
    const deadlineMs = Date.now() + AUTH_LOCK_TIMEOUT_MS;
    let pollMs = AUTH_LOCK_POLL_INITIAL_MS;
    let acquired = false;

    while (!acquired) {
      try {
        const handle = await fs.open(lockPath, 'wx', 0o600);
        try {
          const payload = JSON.stringify({
            pid: process.pid,
            createdAtMs: Date.now(),
            nonce,
          });
          await handle.writeFile(payload, 'utf8');
        } finally {
          await handle.close();
        }
        acquired = true;
      } catch (err) {
        if (!isErrnoCode(err, 'EEXIST')) {
          throw new PermanentFactoryError(`Failed to acquire Factory auth lock at ${lockPath}`, {
            cause: err,
          });
        }
        const reclaimed = await tryReclaimStaleAuthLock(lockPath);
        if (reclaimed) {
          continue;
        }
        if (Date.now() >= deadlineMs) {
          throw new PermanentFactoryError(
            `Timed out waiting for Factory auth lock at ${lockPath}`,
          );
        }
        await delayMs(pollMs);
        pollMs = Math.min(AUTH_LOCK_POLL_MAX_MS, pollMs * 2);
      }
    }

    try {
      return await operation();
    } finally {
      try {
        const raw = await fs.readFile(lockPath, 'utf8');
        const json: unknown = JSON.parse(raw);
        const parsed = authLockFileSchema.safeParse(json);
        if (parsed.success && parsed.data.nonce === nonce) {
          await fs.unlink(lockPath);
        }
      } catch {
        // Lock already removed or replaced; leave intact.
      }
    }
  } finally {
    releaseInProcess?.();
    if (inProcessAuthLocks.get(lockKey) === current) {
      inProcessAuthLocks.delete(lockKey);
    }
  }
}

/** Loads persisted `auth.json` if present, or returns `null` when unauthenticated. */
export async function loadFactoryAuthState(
  options: Pick<FactoryAuthOptions, 'env' | 'homeDir'> = {},
): Promise<StoredFactoryAuth | null> {
  const authPath = resolveFactoryAuthFilePath(options.env, options.homeDir);
  const loaded = await readFactoryAuthRawState(authPath);
  return loaded === null ? null : loaded.state;
}

/** Atomically writes `auth.json` with strict `0600` file permissions and `0700` parent directory. */
export async function saveFactoryAuthState(
  state: StoredFactoryAuth,
  options: Pick<FactoryAuthOptions, 'env' | 'homeDir'> = {},
): Promise<string> {
  const configDir = resolveFactoryConfigDir(options.env, options.homeDir);
  const authPath = path.join(configDir, 'auth.json');
  await fs.mkdir(configDir, { recursive: true, mode: 0o700 });
  const tempPath = path.join(
    configDir,
    `.auth.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`,
  );
  const serialized = `${JSON.stringify(state, null, 2)}\n`;
  await fs.writeFile(tempPath, serialized, { encoding: 'utf8', mode: 0o600 });
  await fs.chmod(tempPath, 0o600);
  await fs.rename(tempPath, authPath);
  return authPath;
}

/** Removes persisted `auth.json` if it exists; returns `true` if a file was deleted. */
export async function clearFactoryAuthState(
  options: Pick<FactoryAuthOptions, 'env' | 'homeDir'> = {},
): Promise<{ readonly removed: boolean; readonly configPath: string }> {
  const authPath = resolveFactoryAuthFilePath(options.env, options.homeDir);
  try {
    await fs.unlink(authPath);
    return { removed: true, configPath: authPath };
  } catch (err) {
    if (isErrnoCode(err, 'ENOENT')) {
      return { removed: false, configPath: authPath };
    }
    throw new PermanentFactoryError(`Failed to remove Factory auth file at ${authPath}`, {
      cause: err,
    });
  }
}

function buildStoredAuthFromTokens(params: {
  readonly serverUrl: string;
  readonly authorizationServerUrl: string;
  readonly tokenEndpoint?: string;
  readonly revocationEndpoint?: string;
  readonly clientId: string;
  readonly clientSecret?: string;
  readonly tokens: OAuthTokens;
  readonly nowMs: number;
  readonly fallbackRefreshToken?: string;
  readonly fallbackSubject?: string;
  readonly fallbackEmail?: string;
}): StoredFactoryAuth {
  const idClaims =
    params.tokens.id_token !== undefined ? decodeJwtClaims(params.tokens.id_token) : {};
  const accessClaims = decodeJwtClaims(params.tokens.access_token);
  const expiresAt =
    params.tokens.expires_in !== undefined && Number.isFinite(params.tokens.expires_in)
      ? new Date(params.nowMs + params.tokens.expires_in * 1_000).toISOString()
      : accessClaims.expiresAt ?? idClaims.expiresAt;
  const subject = idClaims.subject ?? accessClaims.subject ?? params.fallbackSubject;
  const email = idClaims.email ?? accessClaims.email ?? params.fallbackEmail;
  const refreshToken =
    params.tokens.refresh_token !== undefined && params.tokens.refresh_token.length > 0
      ? params.tokens.refresh_token
      : params.fallbackRefreshToken;

  return {
    version: 1,
    serverUrl: params.serverUrl,
    authorizationServerUrl: params.authorizationServerUrl,
    ...(params.tokenEndpoint === undefined ? {} : { tokenEndpoint: params.tokenEndpoint }),
    ...(params.revocationEndpoint === undefined
      ? {}
      : { revocationEndpoint: params.revocationEndpoint }),
    clientId: params.clientId,
    ...(params.clientSecret === undefined ? {} : { clientSecret: params.clientSecret }),
    accessToken: params.tokens.access_token,
    ...(refreshToken === undefined ? {} : { refreshToken }),
    tokenType: params.tokens.token_type || 'Bearer',
    ...(params.tokens.scope === undefined ? {} : { scope: params.tokens.scope }),
    ...(expiresAt === undefined ? {} : { expiresAt }),
    ...(subject === undefined ? {} : { subject }),
    ...(email === undefined ? {} : { email }),
    updatedAt: new Date(params.nowMs).toISOString(),
  };
}

async function fetchCliAuthConfig(
  serverUrl: string,
  fetchFn: FetchLike,
): Promise<ResolvedCliConfig | null> {
  const url = `${serverUrl}/v1/auth/cli-config`;
  let response: Response;
  try {
    response = await fetchFn(url, {
      method: 'GET',
      headers: withCliTraceparent({ accept: 'application/json' }),
      signal: AbortSignal.timeout(DEFAULT_HTTP_TIMEOUT_MS),
    });
  } catch {
    return null;
  }
  if (!response.ok) {
    await response.body?.cancel();
    return null;
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return null;
  }
  const parsed = cliAuthConfigResponseSchema.safeParse(body);
  if (
    !parsed.success ||
    !parsed.data.enabled ||
    parsed.data.authkitDomain === null ||
    parsed.data.clientId === null
  ) {
    return null;
  }
  return {
    authkitDomain: assertHttpsOrLoopbackHttpUrl(parsed.data.authkitDomain, 'authkitDomain').replace(
      /\/+$/,
      '',
    ),
    clientId: parsed.data.clientId,
    ...(parsed.data.resource === undefined ? {} : { resource: parsed.data.resource }),
  };
}

function extractExtraEndpoints(metadata: AuthorizationServerMetadata | undefined): {
  readonly deviceAuthorizationEndpoint?: string;
  readonly revocationEndpoint?: string;
} {
  if (metadata === undefined) {
    return {};
  }
  const parsed = metadataDeviceEndpointSchema.safeParse(metadata);
  if (!parsed.success) {
    return {};
  }
  return {
    ...(parsed.data.device_authorization_endpoint === undefined
      ? {}
      : { deviceAuthorizationEndpoint: parsed.data.device_authorization_endpoint }),
    ...(parsed.data.revocation_endpoint === undefined
      ? {}
      : { revocationEndpoint: parsed.data.revocation_endpoint }),
  };
}

async function discoverAuthServer(
  serverUrl: string,
  cliConfig: ResolvedCliConfig | null,
  fetchFn: FetchLike,
): Promise<{
  readonly authorizationServerUrl: string;
  readonly metadata: AuthorizationServerMetadata | undefined;
  readonly resourceUrl: string;
}> {
  if (cliConfig !== null) {
    const metadata = await discoverAuthorizationServerMetadata(cliConfig.authkitDomain, {
      fetchFn,
    }).catch((): undefined => undefined);
    return {
      authorizationServerUrl: cliConfig.authkitDomain,
      metadata,
      resourceUrl: cliConfig.resource ?? `${serverUrl}/v1/mcp`,
    };
  }

  const mcpUrl = `${serverUrl}/v1/mcp`;
  const resourceMetadata = await discoverOAuthProtectedResourceMetadata(
    mcpUrl,
    undefined,
    fetchFn,
  );
  const authServerUrl = resourceMetadata.authorization_servers?.[0]?.replace(/\/+$/, '');
  if (authServerUrl === undefined || authServerUrl.length === 0) {
    throw new PermanentFactoryError(
      `Server ${serverUrl} did not advertise any OAuth authorization_servers`,
    );
  }
  const validatedAuthServerUrl = assertHttpsOrLoopbackHttpUrl(
    authServerUrl,
    'authorization server URL',
  ).replace(/\/+$/, '');
  const metadata = await discoverAuthorizationServerMetadata(validatedAuthServerUrl, { fetchFn });
  return {
    authorizationServerUrl: validatedAuthServerUrl,
    metadata,
    resourceUrl: resourceMetadata.resource || mcpUrl,
  };
}

function parseOAuthErrorBody(rawBody: string): {
  readonly error?: string;
  readonly description?: string;
} {
  try {
    const parsedJson: unknown = JSON.parse(rawBody);
    const parsed = oauthErrorBodySchema.safeParse(parsedJson);
    if (parsed.success) {
      return {
        error: parsed.data.error,
        ...(parsed.data.error_description === undefined
          ? {}
          : { description: parsed.data.error_description }),
      };
    }
  } catch {
    // Non-JSON error body; fall through cleanly.
  }
  return {};
}

async function loginWithDeviceAuthorization(params: {
  readonly serverUrl: string;
  readonly authorizationServerUrl: string;
  readonly metadata: AuthorizationServerMetadata | undefined;
  readonly clientId: string;
  readonly fetchFn: FetchLike;
  readonly nowMs: () => number;
  readonly sleepMs: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly writeStdout: (text: string) => void;
  readonly onDeviceCode?: (info: DeviceAuthPromptInfo) => void | Promise<void>;
  readonly onPollProgress?: (event: DevicePollProgressEvent) => void;
  readonly pollIntervalMsOverride?: number;
  readonly signal?: AbortSignal;
}): Promise<StoredFactoryAuth> {
  const extra = extractExtraEndpoints(params.metadata);
  const deviceEndpoint = assertHttpsOrLoopbackHttpUrl(
    extra.deviceAuthorizationEndpoint ??
      `${params.authorizationServerUrl}/oauth2/device_authorization`,
    'device authorization endpoint',
  );
  const tokenEndpoint = assertHttpsOrLoopbackHttpUrl(
    params.metadata?.token_endpoint ?? `${params.authorizationServerUrl}/oauth2/token`,
    'token endpoint',
  );
  const revocationEndpoint = assertHttpsOrLoopbackHttpUrl(
    extra.revocationEndpoint ?? `${params.authorizationServerUrl}/oauth2/revoke`,
    'revocation endpoint',
  );

  const initBody = new URLSearchParams({
    client_id: params.clientId,
    scope: FACTORY_OAUTH_SCOPE,
  });
  const initResponse = await params.fetchFn(deviceEndpoint, {
    method: 'POST',
    headers: withCliTraceparent({
      'content-type': 'application/x-www-form-urlencoded',
      accept: 'application/json',
    }),
    body: initBody,
    signal: params.signal ?? AbortSignal.timeout(DEFAULT_HTTP_TIMEOUT_MS),
  });

  const initRawText = await initResponse.text();
  if (!initResponse.ok) {
    const parsedErr = parseOAuthErrorBody(initRawText);
    const detail = parsedErr.description ?? parsedErr.error ?? `HTTP ${initResponse.status}`;
    throw new PermanentFactoryError(`Device authorization request failed: ${detail}`);
  }

  let initJson: unknown;
  try {
    initJson = JSON.parse(initRawText);
  } catch (err) {
    throw new PermanentFactoryError('Device authorization endpoint returned invalid JSON', {
      cause: err,
    });
  }
  const deviceAuth = deviceAuthorizationResponseSchema.safeParse(initJson);
  if (!deviceAuth.success) {
    throw new PermanentFactoryError(
      `Device authorization response missing required fields: ${deviceAuth.error.issues.map((i) => i.message).join('; ')}`,
    );
  }

  const safeVerificationUri = assertSafeBrowserUrl(
    deviceAuth.data.verification_uri,
    'verification_uri',
  );
  const safeVerificationUriComplete =
    deviceAuth.data.verification_uri_complete === undefined
      ? undefined
      : assertSafeBrowserUrl(
          deviceAuth.data.verification_uri_complete,
          'verification_uri_complete',
        );

  const promptInfo: DeviceAuthPromptInfo = {
    serverUrl: params.serverUrl,
    verificationUri: safeVerificationUri,
    ...(safeVerificationUriComplete === undefined
      ? {}
      : { verificationUriComplete: safeVerificationUriComplete }),
    userCode: deviceAuth.data.user_code,
    expiresInSeconds: deviceAuth.data.expires_in,
  };
  if (params.onDeviceCode !== undefined) {
    await params.onDeviceCode(promptInfo);
  } else {
    const lines: string[] = [
      `Authenticate with Badmachines Factory (${params.serverUrl}):`,
      `  1. Open: ${safeVerificationUri}`,
      `  2. Enter code: ${deviceAuth.data.user_code}`,
    ];
    if (safeVerificationUriComplete !== undefined) {
      lines.push(`  Direct link: ${safeVerificationUriComplete}`);
    }
    lines.push('Waiting for authorization...');
    params.writeStdout(`${lines.join('\n')}\n`);
  }

  const deadlineMs = params.nowMs() + deviceAuth.data.expires_in * 1_000;
  let intervalSeconds = deviceAuth.data.interval ?? DEFAULT_DEVICE_POLL_INTERVAL_SECONDS;

  while (params.nowMs() < deadlineMs) {
    const remainingMs = deadlineMs - params.nowMs();
    const waitMs =
      params.pollIntervalMsOverride !== undefined
        ? Math.min(params.pollIntervalMsOverride, remainingMs)
        : Math.min(intervalSeconds * 1_000, remainingMs);
    if (waitMs > 0) {
      await params.sleepMs(waitMs, params.signal);
    }
    if (params.nowMs() >= deadlineMs) {
      break;
    }

    const pollBody = new URLSearchParams({
      grant_type: DEVICE_CODE_GRANT_TYPE,
      device_code: deviceAuth.data.device_code,
      client_id: params.clientId,
    });
    const tokenTimeoutSignal = AbortSignal.timeout(
      Math.max(1_000, Math.min(DEFAULT_HTTP_TIMEOUT_MS, Math.max(1_000, deadlineMs - params.nowMs()))),
    );
    const pollSignal =
      params.signal === undefined
        ? tokenTimeoutSignal
        : AbortSignal.any([params.signal, tokenTimeoutSignal]);

    const pollResponse = await params.fetchFn(tokenEndpoint, {
      method: 'POST',
      headers: withCliTraceparent({
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      }),
      body: pollBody,
      signal: pollSignal,
    });

    const pollRawText = await pollResponse.text();
    if (pollResponse.ok) {
      let pollJson: unknown;
      try {
        pollJson = JSON.parse(pollRawText);
      } catch (err) {
        throw new PermanentFactoryError('Token endpoint returned invalid JSON', { cause: err });
      }
      const parsedTokens = OAuthTokensSchema.safeParse(pollJson);
      if (!parsedTokens.success) {
        throw new PermanentFactoryError(
          `Token response missing required OAuth fields: ${parsedTokens.error.issues.map((i) => i.message).join('; ')}`,
        );
      }
      return buildStoredAuthFromTokens({
        serverUrl: params.serverUrl,
        authorizationServerUrl: params.authorizationServerUrl,
        tokenEndpoint,
        revocationEndpoint,
        clientId: params.clientId,
        tokens: parsedTokens.data,
        nowMs: params.nowMs(),
      });
    }

    const errInfo = parseOAuthErrorBody(pollRawText);
    if (errInfo.error === 'authorization_pending') {
      params.onPollProgress?.({ status: 'pending', intervalSeconds });
      continue;
    }
    if (errInfo.error === 'slow_down') {
      intervalSeconds += 1;
      params.onPollProgress?.({ status: 'slow_down', intervalSeconds });
      continue;
    }
    if (errInfo.error === 'access_denied') {
      throw new PermanentFactoryError('Authorization was denied by the user.');
    }
    if (errInfo.error === 'expired_token') {
      throw new PermanentFactoryError(
        "Device authorization code expired. Run 'bmf login' to try again.",
      );
    }

    const detail = errInfo.description ?? errInfo.error ?? `HTTP ${pollResponse.status}`;
    throw new PermanentFactoryError(`Device token polling failed: ${detail}`);
  }

  throw new PermanentFactoryError(
    "Device authorization timed out. Run 'bmf login' to try again.",
  );
}

interface LocalhostCallbackServer {
  readonly redirectUri: string;
  readonly waitForCode: () => Promise<{ readonly code: string; readonly state: string }>;
  readonly close: () => Promise<void>;
}

async function startLocalhostCallbackServer(
  expectedState: string,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<LocalhostCallbackServer> {
  let resolveCallback:
    | ((value: { readonly code: string; readonly state: string }) => void)
    | undefined;
  let rejectCallback: ((reason: Error) => void) | undefined;
  let settled = false;

  const callbackPromise = new Promise<{ readonly code: string; readonly state: string }>(
    (resolve, reject) => {
      resolveCallback = resolve;
      rejectCallback = reject;
    },
  );

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (reqUrl.pathname !== '/callback') {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }

    const errorParam = reqUrl.searchParams.get('error');
    const errorDescription = reqUrl.searchParams.get('error_description');
    const code = reqUrl.searchParams.get('code');
    const state = reqUrl.searchParams.get('state');

    if (errorParam !== null) {
      res.writeHead(400, { 'content-type': 'text/html; charset=utf-8' });
      res.end(
        '<!doctype html><html><body><h1>Authentication failed</h1><p>You may close this window and return to your terminal.</p></body></html>',
      );
      if (!settled) {
        settled = true;
        rejectCallback?.(
          new PermanentFactoryError(
            `OAuth authorization failed: ${errorDescription ?? errorParam}`,
          ),
        );
      }
      return;
    }

    const expectedBuf = Buffer.from(expectedState, 'utf8');
    const actualBuf = Buffer.from(state ?? '', 'utf8');
    const stateValid =
      state !== null &&
      expectedBuf.length === actualBuf.length &&
      crypto.timingSafeEqual(expectedBuf, actualBuf);

    if (code === null || code.length === 0 || !stateValid) {
      res.writeHead(400, { 'content-type': 'text/html; charset=utf-8' });
      res.end(
        '<!doctype html><html><body><h1>Invalid callback</h1><p>Missing authorization code or mismatched OAuth state.</p></body></html>',
      );
      if (!settled) {
        settled = true;
        rejectCallback?.(
          new PermanentFactoryError('OAuth callback failed state or authorization code validation'),
        );
      }
      return;
    }

    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(
      '<!doctype html><html><body><h1>Signed in to Badmachines Factory</h1><p>You may close this window and return to your terminal.</p></body></html>',
    );
    if (!settled) {
      settled = true;
      resolveCallback?.({ code, state });
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const address = server.address();
  if (address === null || typeof address === 'string') {
    server.close();
    throw new PermanentFactoryError('Failed to bind localhost OAuth callback port');
  }
  const redirectUri = `http://127.0.0.1:${address.port}/callback`;

  const close = async (): Promise<void> => {
    await new Promise<void>((resolve) => {
      server.close(() => {
        resolve();
      });
    });
  };

  const onAbort = (): void => {
    if (!settled) {
      settled = true;
      rejectCallback?.(new PermanentFactoryError('OAuth login cancelled'));
    }
  };

  const waitForCode = async (): Promise<{ readonly code: string; readonly state: string }> => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    if (signal?.aborted) {
      onAbort();
    } else {
      signal?.addEventListener('abort', onAbort, { once: true });
    }
    try {
      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          if (!settled) {
            settled = true;
            reject(
              new PermanentFactoryError(
                "Timed out waiting for browser authentication callback. Run 'bmf login' to try again.",
              ),
            );
          }
        }, timeoutMs);
      });
      return await Promise.race([callbackPromise, timeoutPromise]);
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
      signal?.removeEventListener('abort', onAbort);
    }
  };

  return { redirectUri, waitForCode, close };
}

async function loginWithBrowserPkce(params: {
  readonly serverUrl: string;
  readonly authorizationServerUrl: string;
  readonly metadata: AuthorizationServerMetadata | undefined;
  readonly resourceUrl: string;
  readonly fetchFn: FetchLike;
  readonly nowMs: () => number;
  readonly openBrowser: (url: string) => Promise<void>;
  readonly writeStdout: (text: string) => void;
  readonly onBrowserAuthUrl?: (info: BrowserAuthPromptInfo) => void | Promise<void>;
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
}): Promise<StoredFactoryAuth> {
  const state = crypto.randomBytes(24).toString('base64url');
  const callbackServer = await startLocalhostCallbackServer(
    state,
    params.timeoutMs,
    params.signal,
  );

  try {
    const supportedGrants = params.metadata?.grant_types_supported ?? [];
    const grantTypes = supportedGrants.includes(DEVICE_CODE_GRANT_TYPE)
      ? ['authorization_code', 'refresh_token', DEVICE_CODE_GRANT_TYPE]
      : ['authorization_code', 'refresh_token'];

    const clientInfo = await registerClient(params.authorizationServerUrl, {
      ...(params.metadata === undefined ? {} : { metadata: params.metadata }),
      clientMetadata: {
        client_name: 'Badmachines Factory CLI',
        redirect_uris: [callbackServer.redirectUri],
        grant_types: grantTypes,
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
        scope: FACTORY_OAUTH_SCOPE,
      },
      fetchFn: params.fetchFn,
    });

    const { authorizationUrl, codeVerifier } = await startAuthorization(
      params.authorizationServerUrl,
      {
        ...(params.metadata === undefined ? {} : { metadata: params.metadata }),
        clientInformation: clientInfo,
        redirectUrl: callbackServer.redirectUri,
        scope: FACTORY_OAUTH_SCOPE,
        state,
        resource: params.resourceUrl,
      },
    );

    const safeAuthUrl = assertSafeBrowserUrl(authorizationUrl.toString(), 'authorization URL');
    if (params.onBrowserAuthUrl !== undefined) {
      await params.onBrowserAuthUrl({
        serverUrl: params.serverUrl,
        authorizationUrl: safeAuthUrl,
      });
    } else {
      params.writeStdout(
        `Open this URL in your browser to authenticate with Badmachines Factory:\n  ${safeAuthUrl}\nWaiting for callback...\n`,
      );
    }
    await params.openBrowser(safeAuthUrl);

    const { code } = await callbackServer.waitForCode();
    const tokens = await exchangeAuthorization(params.authorizationServerUrl, {
      ...(params.metadata === undefined ? {} : { metadata: params.metadata }),
      clientInformation: clientInfo,
      authorizationCode: code,
      codeVerifier,
      redirectUri: callbackServer.redirectUri,
      resource: params.resourceUrl,
      fetchFn: params.fetchFn,
    });

    const extra = extractExtraEndpoints(params.metadata);
    const tokenEndpoint = assertHttpsOrLoopbackHttpUrl(
      params.metadata?.token_endpoint ?? `${params.authorizationServerUrl}/oauth2/token`,
      'token endpoint',
    );
    const revocationEndpoint = assertHttpsOrLoopbackHttpUrl(
      extra.revocationEndpoint ?? `${params.authorizationServerUrl}/oauth2/revoke`,
      'revocation endpoint',
    );

    return buildStoredAuthFromTokens({
      serverUrl: params.serverUrl,
      authorizationServerUrl: params.authorizationServerUrl,
      tokenEndpoint,
      revocationEndpoint,
      clientId: clientInfo.client_id,
      ...(clientInfo.client_secret === undefined ? {} : { clientSecret: clientInfo.client_secret }),
      tokens,
      nowMs: params.nowMs(),
    });
  } finally {
    await callbackServer.close();
  }
}

/**
 * Authenticates the local user against Badmachines Factory and saves mode-`0600` tokens.
 * Uses WorkOS Connect RFC 8628 Device Authorization via `GET /v1/auth/cli-config` as the
 * primary flow, falling back to browser PKCE when `--browser` is requested or `/v1/auth/cli-config`
 * is unavailable.
 */
export async function runFactoryLogin(
  options: FactoryLoginOptions = {},
): Promise<{ readonly auth: StoredFactoryAuth; readonly configPath: string }> {
  const env = options.env ?? process.env;
  const homeDir = options.homeDir ?? os.homedir();
  const platform = options.platform ?? process.platform;
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const nowMs = options.nowMs ?? ((): number => Date.now());
  const sleepMs = options.sleepMs ?? defaultSleepMs;
  const writeStdout =
    options.writeStdout ?? ((text: string): void => {
      process.stdout.write(text);
    });
  const openBrowser =
    options.openBrowser ?? ((url: string): Promise<void> => defaultOpenBrowser(url));

  const serverUrl = resolveFactoryServerUrl(options.serverUrl, env);
  const cliConfig = await fetchCliAuthConfig(serverUrl, fetchFn);
  const discovered = await discoverAuthServer(serverUrl, cliConfig, fetchFn);
  const extraEndpoints = extractExtraEndpoints(discovered.metadata);

  const wantsBrowserFlow =
    options.browser === true &&
    options.device !== true &&
    !isHeadlessSshEnvironment(env, platform);

  const canUseDeviceFlow =
    !wantsBrowserFlow &&
    (cliConfig !== null || extraEndpoints.deviceAuthorizationEndpoint !== undefined);

  let stored: StoredFactoryAuth;
  if (canUseDeviceFlow) {
    let clientId = cliConfig?.clientId;
    if (clientId === undefined) {
      const registered = await registerClient(discovered.authorizationServerUrl, {
        ...(discovered.metadata === undefined ? {} : { metadata: discovered.metadata }),
        clientMetadata: {
          client_name: 'Badmachines Factory CLI',
          redirect_uris: ['http://127.0.0.1/callback'],
          grant_types: ['authorization_code', 'refresh_token', DEVICE_CODE_GRANT_TYPE],
          response_types: ['code'],
          token_endpoint_auth_method: 'none',
          scope: FACTORY_OAUTH_SCOPE,
        },
        fetchFn,
      });
      clientId = registered.client_id;
    }

    stored = await loginWithDeviceAuthorization({
      serverUrl,
      authorizationServerUrl: discovered.authorizationServerUrl,
      metadata: discovered.metadata,
      clientId,
      fetchFn,
      nowMs,
      sleepMs,
      writeStdout,
      ...(options.onDeviceCode === undefined ? {} : { onDeviceCode: options.onDeviceCode }),
      ...(options.onPollProgress === undefined ? {} : { onPollProgress: options.onPollProgress }),
      ...(options.devicePollIntervalMsOverride === undefined
        ? {}
        : { pollIntervalMsOverride: options.devicePollIntervalMsOverride }),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
  } else {
    stored = await loginWithBrowserPkce({
      serverUrl,
      authorizationServerUrl: discovered.authorizationServerUrl,
      metadata: discovered.metadata,
      resourceUrl: discovered.resourceUrl,
      fetchFn,
      nowMs,
      openBrowser,
      writeStdout,
      ...(options.onBrowserAuthUrl === undefined
        ? {}
        : { onBrowserAuthUrl: options.onBrowserAuthUrl }),
      timeoutMs: options.browserCallbackTimeoutMs ?? DEFAULT_BROWSER_CALLBACK_TIMEOUT_MS,
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
  }

  const configPath = await saveFactoryAuthState(stored, { env, homeDir });
  return { auth: stored, configPath };
}

function isTokenExpiringSoon(auth: StoredFactoryAuth, nowMs: number): boolean {
  if (auth.expiresAt === undefined) {
    return false;
  }
  const expiresMs = Date.parse(auth.expiresAt);
  if (!Number.isFinite(expiresMs)) {
    return true;
  }
  return expiresMs <= nowMs + TOKEN_REFRESH_LEAD_MS;
}

function isInvalidGrantError(err: unknown): boolean {
  if (err instanceof Error) {
    const msg = err.message.toLowerCase();
    if (msg.includes('invalid_grant') || err.name === 'InvalidGrantError') {
      return true;
    }
  }
  return false;
}

/**
 * Loads stored Factory auth and transparently refreshes expired access tokens using
 * `refreshAuthorization`, persisting rotated refresh tokens atomically (`0600`).
 * Fails closed with `FactoryAuthRequiredError` when unauthenticated or refresh fails.
 */
export async function ensureValidFactoryAuth(
  options: FactoryAuthOptions & { readonly forceRefresh?: boolean } = {},
): Promise<{
  readonly auth: StoredFactoryAuth;
  readonly refreshed: boolean;
  readonly configPath: string;
}> {
  const env = options.env ?? process.env;
  const homeDir = options.homeDir ?? os.homedir();
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const nowMs = options.nowMs ?? ((): number => Date.now());
  const configPath = resolveFactoryAuthFilePath(env, homeDir);

  return withFactoryAuthLock(configPath, async () => {
    const loaded = await readFactoryAuthRawState(configPath);
    if (loaded === null) {
      throw new FactoryAuthRequiredError("Not authenticated. Run 'bmf login' to authenticate.");
    }
    const stored = loaded.state;

    const requestedUrlRaw = options.serverUrl?.trim() || env['FACTORY_URL']?.trim();
    if (requestedUrlRaw !== undefined && requestedUrlRaw.length > 0) {
      const requestedUrl = normalizeFactoryServerUrl(requestedUrlRaw);
      if (requestedUrl !== stored.serverUrl) {
        throw new FactoryAuthRequiredError(
          `Authenticated for ${stored.serverUrl}, not ${requestedUrl}. Run 'bmf login --url ${requestedUrl}' to authenticate.`,
        );
      }
    }

    if (!options.forceRefresh && !isTokenExpiringSoon(stored, nowMs())) {
      return { auth: stored, refreshed: false, configPath };
    }

    if (stored.refreshToken === undefined || stored.refreshToken.length === 0) {
      await clearFactoryAuthStateIfUnchanged(configPath, loaded.raw);
      throw new FactoryAuthRequiredError(
        "Access token expired and no refresh token is available. Run 'bmf login' to authenticate.",
      );
    }

    const safeAuthorizationServerUrl = assertHttpsOrLoopbackHttpUrl(
      stored.authorizationServerUrl,
      'authorization server URL',
    ).replace(/\/+$/, '');
    const discoveredMetadata = await discoverAuthorizationServerMetadata(
      safeAuthorizationServerUrl,
      { fetchFn },
    ).catch((): undefined => undefined);

    const fallbackMetadata: AuthorizationServerMetadata | undefined =
      discoveredMetadata ??
      (stored.tokenEndpoint !== undefined
        ? {
            issuer: safeAuthorizationServerUrl,
            authorization_endpoint: `${safeAuthorizationServerUrl}/oauth2/authorize`,
            token_endpoint: assertHttpsOrLoopbackHttpUrl(stored.tokenEndpoint, 'token endpoint'),
            response_types_supported: ['code'],
            token_endpoint_auth_methods_supported: ['none'],
          }
        : undefined);
    if (fallbackMetadata !== undefined) {
      assertHttpsOrLoopbackHttpUrl(fallbackMetadata.token_endpoint, 'token endpoint');
    }

    const clientInformation: OAuthClientInformationMixed = {
      client_id: stored.clientId,
      ...(stored.clientSecret === undefined ? {} : { client_secret: stored.clientSecret }),
    };

    let refreshedTokens: OAuthTokens;
    try {
      refreshedTokens = await refreshAuthorization(safeAuthorizationServerUrl, {
        ...(fallbackMetadata === undefined ? {} : { metadata: fallbackMetadata }),
        clientInformation,
        refreshToken: stored.refreshToken,
        fetchFn,
      });
    } catch (err) {
      if (isInvalidGrantError(err)) {
        await clearFactoryAuthStateIfUnchanged(configPath, loaded.raw);
      }
      throw new FactoryAuthRequiredError(
        "Session expired and token refresh failed. Run 'bmf login' to authenticate.",
        { cause: err },
      );
    }

    const extra = extractExtraEndpoints(discoveredMetadata);
    const updated = buildStoredAuthFromTokens({
      serverUrl: stored.serverUrl,
      authorizationServerUrl: stored.authorizationServerUrl,
      ...(fallbackMetadata?.token_endpoint !== undefined
        ? { tokenEndpoint: fallbackMetadata.token_endpoint }
        : stored.tokenEndpoint === undefined
          ? {}
          : { tokenEndpoint: stored.tokenEndpoint }),
      ...(extra.revocationEndpoint !== undefined
        ? { revocationEndpoint: extra.revocationEndpoint }
        : stored.revocationEndpoint === undefined
          ? {}
          : { revocationEndpoint: stored.revocationEndpoint }),
      clientId: stored.clientId,
      ...(stored.clientSecret === undefined ? {} : { clientSecret: stored.clientSecret }),
      tokens: refreshedTokens,
      nowMs: nowMs(),
      fallbackRefreshToken: stored.refreshToken,
      ...(stored.subject === undefined ? {} : { fallbackSubject: stored.subject }),
      ...(stored.email === undefined ? {} : { fallbackEmail: stored.email }),
    });

    await saveFactoryAuthState(updated, { env, homeDir });
    return { auth: updated, refreshed: true, configPath };
  });
}

/** Returns authenticated identity details (transparently refreshing if needed), never exposing tokens. */
export async function getFactoryWhoami(
  options: FactoryAuthOptions = {},
): Promise<FactoryWhoamiReport> {
  const { auth, refreshed, configPath } = await ensureValidFactoryAuth(options);
  return {
    authenticated: true,
    serverUrl: auth.serverUrl,
    authorizationServerUrl: auth.authorizationServerUrl,
    clientId: auth.clientId,
    ...(auth.subject === undefined ? {} : { subject: auth.subject }),
    ...(auth.email === undefined ? {} : { email: auth.email }),
    ...(auth.scope === undefined ? {} : { scope: auth.scope }),
    ...(auth.expiresAt === undefined ? {} : { expiresAt: auth.expiresAt }),
    refreshed,
    configPath,
  };
}

/**
 * Best-effort revokes this device's refresh token at the authorization server's
 * RFC 7009 `revocation_endpoint` before deleting local `auth.json`.
 */
export async function runFactoryLogout(
  options: FactoryAuthOptions = {},
): Promise<FactoryLogoutReport> {
  const env = options.env ?? process.env;
  const homeDir = options.homeDir ?? os.homedir();
  const fetchFn: FetchLike = options.fetchFn ?? fetch;

  let stored: StoredFactoryAuth | null = null;
  try {
    stored = await loadFactoryAuthState({ env, homeDir });
  } catch {
    stored = null;
  }

  let revoked = false;
  if (stored !== null && stored.refreshToken !== undefined && stored.refreshToken.length > 0) {
    const discoveredMetadata = await discoverAuthorizationServerMetadata(
      stored.authorizationServerUrl,
      { fetchFn },
    ).catch((): undefined => undefined);
    const extra = extractExtraEndpoints(discoveredMetadata);
    const revocationEndpoint =
      extra.revocationEndpoint ??
      stored.revocationEndpoint ??
      `${stored.authorizationServerUrl}/oauth2/revoke`;

    try {
      const safeRevocationEndpoint = assertHttpsOrLoopbackHttpUrl(
        revocationEndpoint,
        'revocation endpoint',
      );
      const revokeBody = new URLSearchParams({
        client_id: stored.clientId,
        token: stored.refreshToken,
        token_type_hint: 'refresh_token',
      });
      const response = await fetchFn(safeRevocationEndpoint, {
        method: 'POST',
        headers: withCliTraceparent({
          'content-type': 'application/x-www-form-urlencoded',
          accept: 'application/json',
        }),
        body: revokeBody,
        signal: AbortSignal.timeout(DEFAULT_HTTP_TIMEOUT_MS),
      });
      revoked = response.ok;
      await response.body?.cancel();
    } catch {
      revoked = false;
    }
  }

  const cleared = await clearFactoryAuthState({ env, homeDir });
  return {
    ok: true,
    loggedOut: cleared.removed,
    revoked,
    configPath: cleared.configPath,
  };
}

/** Formats `FactoryWhoamiReport` for human-readable terminal output. */
export function formatFactoryWhoamiHuman(report: FactoryWhoamiReport): string {
  const lines: string[] = [
    `Authenticated to ${report.serverUrl}`,
    ...(report.email === undefined ? [] : [`  Email:       ${report.email}`]),
    ...(report.subject === undefined ? [] : [`  Subject:     ${report.subject}`]),
    `  Auth server: ${report.authorizationServerUrl}`,
    `  Client ID:   ${report.clientId}`,
    ...(report.expiresAt === undefined ? [] : [`  Expires at:  ${report.expiresAt}`]),
    ...(report.refreshed ? ['  Token:       refreshed'] : []),
    `  Config file: ${report.configPath}`,
    '',
  ];
  return lines.join('\n');
}
