/**
 * @fileoverview Strict Zod schemas and domain types for Factory v2 worker registration,
 * capability profiles, authentication tokens, and control-plane URL validation.
 */

import { z } from 'zod';

import { PermanentFactoryError } from './errors.js';
import { tenantIdSchema } from './schemas.js';
import {
  WORKER_AVAILABILITY_CLASSES,
  WORKER_TRANSPORTS,
  workerAvailabilityClassSchema,
  workerTransportSchema,
  type WorkerAvailabilityClass,
  type WorkerTransport,
} from './triage-schemas.js';

export {
  WORKER_AVAILABILITY_CLASSES,
  WORKER_TRANSPORTS,
  workerAvailabilityClassSchema,
  workerTransportSchema,
  type WorkerAvailabilityClass,
  type WorkerTransport,
};

export const DEFAULT_WORKER_HEARTBEAT_INTERVAL_MS = 30_000;
export const MIN_WORKER_HEARTBEAT_INTERVAL_MS = 1_000;
export const MAX_WORKER_HEARTBEAT_INTERVAL_MS = 300_000;

export const workerPrincipalIdSchema = z.string().trim().min(1).max(128);
export const workerInstanceIdSchema = z.string().trim().min(1).max(128);
export const workerHeartbeatIntervalMsSchema = z
  .number()
  .int()
  .min(MIN_WORKER_HEARTBEAT_INTERVAL_MS)
  .max(MAX_WORKER_HEARTBEAT_INTERVAL_MS);
export const WORKER_STATUSES = ['active', 'revoked'] as const;
export type WorkerStatus = (typeof WORKER_STATUSES)[number];
export const workerStatusSchema = z.enum(WORKER_STATUSES);

export const WORKER_TOKEN_PREFIX = 'bfwrk_';
export const WORKER_TOKEN_RE = /^bfwrk_[0-9a-f]{48}$/;

export const workerIdSchema = z.string().trim().min(1).max(128);
export const workerTenantIdSchema = tenantIdSchema;
export const workerNameSchema = z.string().trim().min(1).max(128);
export const workerLabelSchema = z.string().trim().min(1).max(64);
export const workerTokenSchema = z
  .string()
  .trim()
  .regex(WORKER_TOKEN_RE, 'must be a bfwrk_<48hex> worker token');

export const WORKER_SANDBOX_DRIVERS = [
  'bwrap',
  'incus',
  'docker',
  'e2b',
  'sprites',
  'seatbelt',
  'process',
  'none',
] as const;
export type WorkerSandboxDriver = (typeof WORKER_SANDBOX_DRIVERS)[number];
export const workerSandboxDriverSchema = z.enum(WORKER_SANDBOX_DRIVERS);

export const WORKER_BILLING_MODES = [
  'byoc',
  'managed',
  'subscription',
  'api_key',
  'metered',
] as const;
export type WorkerBillingMode = (typeof WORKER_BILLING_MODES)[number];
export const workerBillingModeSchema = z.enum(WORKER_BILLING_MODES);

export const workerAgentNameSchema = z.string().trim().min(1).max(64);

/** Validated capability profile advertised by a remote worker. */
export interface WorkerCapabilities {
  readonly sandboxDriver: WorkerSandboxDriver;
  readonly agents: readonly string[];
  readonly labels: readonly string[];
  readonly billingMode: WorkerBillingMode;
  readonly maxConcurrency: number;
  readonly nbxStoreMounted: boolean;
}

export const workerCapabilitiesSchema = z
  .strictObject({
    sandboxDriver: workerSandboxDriverSchema.default('bwrap'),
    agents: z.array(workerAgentNameSchema).max(32).default([]),
    labels: z.array(workerLabelSchema).max(32).default([]),
    billingMode: workerBillingModeSchema.default('byoc'),
    maxConcurrency: z.number().int().min(1).max(128).default(1),
    nbxStoreMounted: z.boolean().default(false),
  })
  .transform((parsed): WorkerCapabilities => ({
    sandboxDriver: parsed.sandboxDriver,
    agents: parsed.agents,
    labels: parsed.labels,
    billingMode: parsed.billingMode,
    maxConcurrency: parsed.maxConcurrency,
    nbxStoreMounted: parsed.nbxStoreMounted,
  }));

/** Input shape for worker capabilities where omitted fields fall back to safe defaults. */
export interface WorkerCapabilitiesInput {
  readonly sandboxDriver?: WorkerSandboxDriver | undefined;
  readonly agents?: readonly string[] | undefined;
  readonly labels?: readonly string[] | undefined;
  readonly billingMode?: WorkerBillingMode | undefined;
  readonly maxConcurrency?: number | undefined;
  readonly nbxStoreMounted?: boolean | undefined;
}

/** Registered BYOC or MCP worker record (never includes the token hash). */
export interface WorkerRecord {
  readonly workerId: string;
  readonly tenantId: string;
  readonly workerName: string;
  readonly labels: readonly string[];
  readonly status: WorkerStatus;
  readonly transport: WorkerTransport;
  readonly availabilityClass: WorkerAvailabilityClass;
  readonly principalId: string | null;
  readonly instanceId: string | null;
  readonly heartbeatIntervalMs: number;
  readonly capabilities?: WorkerCapabilities;
  readonly lastHeartbeatAt: string | null;
  readonly createdAt: string;
}

export const workerRecordSchema: z.ZodType<WorkerRecord> = z
  .object({
    workerId: workerIdSchema,
    tenantId: workerTenantIdSchema,
    workerName: workerNameSchema,
    labels: z.array(workerLabelSchema),
    status: workerStatusSchema,
    transport: workerTransportSchema.default('ws'),
    availabilityClass: workerAvailabilityClassSchema.default('managed'),
    principalId: workerPrincipalIdSchema.nullable().default(null),
    instanceId: workerInstanceIdSchema.nullable().default(null),
    heartbeatIntervalMs: workerHeartbeatIntervalMsSchema.default(
      DEFAULT_WORKER_HEARTBEAT_INTERVAL_MS,
    ),
    capabilities: workerCapabilitiesSchema.optional(),
    lastHeartbeatAt: z.string().nullable(),
    createdAt: z.string().min(1),
  })
  .transform((parsed): WorkerRecord => ({
    workerId: parsed.workerId,
    tenantId: parsed.tenantId,
    workerName: parsed.workerName,
    labels: parsed.labels,
    status: parsed.status,
    transport: parsed.transport,
    availabilityClass: parsed.availabilityClass,
    principalId: parsed.principalId,
    instanceId: parsed.instanceId,
    heartbeatIntervalMs: parsed.heartbeatIntervalMs,
    ...(parsed.capabilities === undefined ? {} : { capabilities: parsed.capabilities }),
    lastHeartbeatAt: parsed.lastHeartbeatAt,
    createdAt: parsed.createdAt,
  }));

/** Input for registering a new worker and minting a one-time token. */
export interface RegisterWorkerInput {
  readonly tenantId: string;
  readonly workerName: string;
  readonly labels?: readonly string[];
  readonly workerId?: string;
  readonly transport?: WorkerTransport;
  readonly availabilityClass?: WorkerAvailabilityClass;
  readonly principalId?: string | null;
  readonly instanceId?: string | null;
  readonly heartbeatIntervalMs?: number;
  readonly capabilities?: WorkerCapabilitiesInput;
}

export const registerWorkerInputSchema: z.ZodType<RegisterWorkerInput> = z
  .object({
    tenantId: workerTenantIdSchema,
    workerName: workerNameSchema,
    labels: z.array(workerLabelSchema).max(32).optional(),
    workerId: workerIdSchema.optional(),
    transport: workerTransportSchema.optional(),
    availabilityClass: workerAvailabilityClassSchema.optional(),
    principalId: workerPrincipalIdSchema.nullable().optional(),
    instanceId: workerInstanceIdSchema.nullable().optional(),
    heartbeatIntervalMs: workerHeartbeatIntervalMsSchema.optional(),
    capabilities: workerCapabilitiesSchema.optional(),
  })
  .transform((parsed): RegisterWorkerInput => ({
    tenantId: parsed.tenantId,
    workerName: parsed.workerName,
    ...(parsed.labels === undefined ? {} : { labels: parsed.labels }),
    ...(parsed.workerId === undefined ? {} : { workerId: parsed.workerId }),
    ...(parsed.transport === undefined ? {} : { transport: parsed.transport }),
    ...(parsed.availabilityClass === undefined
      ? {}
      : { availabilityClass: parsed.availabilityClass }),
    ...(parsed.principalId === undefined ? {} : { principalId: parsed.principalId }),
    ...(parsed.instanceId === undefined ? {} : { instanceId: parsed.instanceId }),
    ...(parsed.heartbeatIntervalMs === undefined
      ? {}
      : { heartbeatIntervalMs: parsed.heartbeatIntervalMs }),
    ...(parsed.capabilities === undefined ? {} : { capabilities: parsed.capabilities }),
  }));

/** Input for idempotent MCP agent registration (`factory.register_agent`). */
export interface RegisterMcpAgentInput {
  readonly tenantId: string;
  readonly principalId: string;
  readonly instanceId: string;
  readonly workerName?: string;
  readonly availabilityClass?: WorkerAvailabilityClass;
  readonly labels?: readonly string[];
  readonly capabilities?: WorkerCapabilitiesInput;
  readonly heartbeatIntervalMs?: number;
}

export const registerMcpAgentInputSchema: z.ZodType<RegisterMcpAgentInput> = z
  .strictObject({
    tenantId: workerTenantIdSchema,
    principalId: workerPrincipalIdSchema,
    instanceId: workerInstanceIdSchema,
    workerName: workerNameSchema.optional(),
    availabilityClass: workerAvailabilityClassSchema.optional(),
    labels: z.array(workerLabelSchema).max(32).optional(),
    capabilities: workerCapabilitiesSchema.optional(),
    heartbeatIntervalMs: workerHeartbeatIntervalMsSchema.optional(),
  })
  .transform((parsed): RegisterMcpAgentInput => ({
    tenantId: parsed.tenantId,
    principalId: parsed.principalId,
    instanceId: parsed.instanceId,
    ...(parsed.workerName === undefined ? {} : { workerName: parsed.workerName }),
    ...(parsed.availabilityClass === undefined
      ? {}
      : { availabilityClass: parsed.availabilityClass }),
    ...(parsed.labels === undefined ? {} : { labels: parsed.labels }),
    ...(parsed.capabilities === undefined ? {} : { capabilities: parsed.capabilities }),
    ...(parsed.heartbeatIntervalMs === undefined
      ? {}
      : { heartbeatIntervalMs: parsed.heartbeatIntervalMs }),
  }));

/** Result returned once on worker registration, including the plaintext token. */
export interface RegisterWorkerResult {
  readonly worker: WorkerRecord;
  readonly plaintextToken: string;
}

const LOOPBACK_HOSTNAMES: ReadonlySet<string> = new Set([
  '127.0.0.1',
  'localhost',
  '::1',
  '[::1]',
]);

const SINGLE_LABEL_SERVICE_HOST_RE = /^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PRIVATE_CLUSTER_HOST_SUFFIXES: readonly string[] = [
  '.internal',
  '.svc.cluster.local',
  '.local',
];

/** Returns `true` strictly for loopback hostnames (`127.0.0.1`, `localhost`, `::1`, `[::1]`). */
export function isLoopbackHostname(hostname: string): boolean {
  return LOOPBACK_HOSTNAMES.has(hostname.trim().toLowerCase());
}

/**
 * Returns `true` for private in-cluster service DNS hostnames (single-label DNS names starting
 * with a letter so numeric/hex IP literals are rejected, plus `.internal`, `.svc.cluster.local`,
 * and `.local`).
 */
export function isPrivateClusterHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  if (normalized.length === 0) {
    return false;
  }
  if (SINGLE_LABEL_SERVICE_HOST_RE.test(normalized)) {
    return true;
  }
  return PRIVATE_CLUSTER_HOST_SUFFIXES.some(
    (suffix) => normalized.length > suffix.length && normalized.endsWith(suffix),
  );
}

/**
 * Validates that a URL uses `https:` (or `http:` strictly on loopback hosts, plus private cluster
 * service DNS only when `options.allowPrivateClusterHttp` is explicitly enabled), contains no
 * control characters, has a non-empty hostname, and embeds no credentials.
 * Fails closed with `PermanentFactoryError`.
 */
export function assertHttpsOrLoopbackHttpUrl(
  rawUrl: string,
  label = 'URL',
  options?: { readonly allowPrivateClusterHttp?: boolean },
): string {
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || /[\0\r\n\t]/.test(trimmed)) {
    throw new PermanentFactoryError(`Invalid ${label}: empty or contains control characters`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch (err) {
    throw new PermanentFactoryError(`Invalid ${label} '${rawUrl}': must be a valid URL`, {
      cause: err,
    });
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new PermanentFactoryError(`Refusing ${label} with embedded credentials`);
  }
  if (parsed.hostname.length === 0) {
    throw new PermanentFactoryError(`Invalid ${label} '${rawUrl}': hostname is required`);
  }
  if (parsed.protocol === 'https:') {
    return parsed.toString();
  }
  if (parsed.protocol === 'http:') {
    if (isLoopbackHostname(parsed.hostname)) {
      return parsed.toString();
    }
    if (options?.allowPrivateClusterHttp === true && isPrivateClusterHostname(parsed.hostname)) {
      return parsed.toString();
    }
  }
  throw new PermanentFactoryError(
    `Refusing insecure ${label} '${rawUrl}': https:// is required for non-loopback hosts`,
  );
}

/** Validates that a control plane URL uses HTTPS, or HTTP strictly on loopback for local tests. */
export function isAllowedControlPlaneUrl(rawUrl: string): boolean {
  try {
    assertHttpsOrLoopbackHttpUrl(rawUrl, 'controlPlaneUrl');
    return true;
  } catch {
    return false;
  }
}

/** Normalizes a validated control plane base URL by trimming trailing slashes. */
export function normalizeControlPlaneUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  const parsed = new URL(trimmed);
  const href = parsed.toString();
  return href.endsWith('/') ? href.slice(0, -1) : href;
}
