/**
 * @fileoverview Direct-to-R2 Zstd Parquet pack + SHA-256 CAS blob uploader for `bmf ingest`.
 *
 * Security & operational invariants:
 * - Client-side edge redaction (`redactLinesStream`) MUST run before bytes enter this module.
 * - Oversized payloads (`>= 64 KiB`) are externalized to tenant SHA-256 CAS blobs via
 *   `externalizeLargeBlobsFromTurns` and deduplicated via `memory(action='archive_blobs_check')`.
 * - Multi-session batches are packed into standard Zstd Parquet (`encodeParquetPack`) with
 *   Iceberg `field_id`s, Bloom filters, min/max statistics, and bounded row groups.
 * - Presigned direct R2 `PUT` URLs are validated strictly against explicit HTTPS origin
 *   allowlists and `ipaddr.js` non-unicast IP blocking (`isBlockedIpAddress`), with
 *   `redirect: 'error'`, and NEVER receive WorkOS `Authorization: Bearer` tokens.
 */

import net from 'node:net';
import type { Client } from '@modelcontextprotocol/sdk/client/index.js';
import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { z } from 'zod';

import { ingestHarvestedTurns, ingestStsJsonl } from '../adapters/memory-ingestors.js';
import {
  parseCoordinatorTranscript,
  type TranscriptFormat,
} from '../adapters/session-harvester.js';
import {
  DEFAULT_ARCHIVE_CONTENT_KIND,
  DEFAULT_ARCHIVE_PROVIDER,
} from '../domain/archive-schemas.js';
import { PermanentFactoryError } from '../domain/errors.js';
import { SHA256_HEX_RE } from '../domain/hash.js';
import { jsonObjectSchema, type JsonObject, type TrimmedTurn } from '../domain/ingest-schemas.js';
import { isBlockedIpAddress } from '../lib/ssrf-guard.js';
import {
  DEFAULT_CAS_BLOB_THRESHOLD_BYTES,
  externalizeLargeBlobsFromTurns,
  type EncodedCasBlob,
} from '../storage/blob-cas.js';
import {
  encodeParquetPack,
  PARQUET_CONTENT_TYPE,
  type ArchiveParquetRecord,
  type EncodedParquetPack,
} from '../storage/parquet-pack.js';
import { isLoopbackHostname, normalizeFactoryServerUrl } from './factory-auth.js';

const MAX_UPLOAD_RETRIES = 4;
const INITIAL_POLL_DELAY_MS = 500;
const MAX_POLL_DELAY_MS = 4_000;
const DEFAULT_POLL_TIMEOUT_MS = 120_000;
/** Bounded per-attempt timeout for direct presigned archive and transcript PUT uploads. */
export const DEFAULT_PRESIGNED_PUT_TIMEOUT_MS = 120_000;
const MAX_ARCHIVE_BLOBS_CHECK_BATCH = 256;
const MAX_CAS_BLOB_UPLOAD_CONCURRENCY = 8;
/** Target raw redacted byte budget per Zstd Parquet archive pack to keep RSS & pack size bounded. */
export const DEFAULT_TARGET_PARQUET_BATCH_RAW_BYTES = 64 * 1024 * 1024;
const BLOCKED_INTERNAL_HOST_SUFFIXES: readonly string[] = [
  '.local',
  '.localdomain',
  '.internal',
  '.arpa',
  '.home.arpa',
  '.lan',
  '.localnet',
];

const archiveBlobUploadTargetSchema = z.object({
  sha256: z.string().regex(SHA256_HEX_RE),
  objectKey: z.string().min(1),
  stagedObjectKey: z.string().min(1),
  compression: z.enum(['zstd', 'none']),
  url: z.string().min(1),
  method: z.literal('PUT'),
  headers: z.record(z.string(), z.string()),
  expiresAt: z.string().optional(),
});

const archiveBlobsCheckResponseSchema = z.discriminatedUnion('status', [
  z.object({
    status: z.literal('archive_unconfigured'),
    existingSha256s: z.array(z.string()).default([]),
    uploadTargets: z.array(archiveBlobUploadTargetSchema).default([]),
  }),
  z.object({
    status: z.literal('archive_blobs_check'),
    existingSha256s: z.array(z.string()),
    uploadTargets: z.array(archiveBlobUploadTargetSchema),
    allowedUploadOrigins: z.array(z.string()).default([]),
  }),
]);

const archivePackInitResponseSchema = z.discriminatedUnion('status', [
  z.object({
    status: z.literal('archive_unconfigured'),
    uploadMode: z.string().optional(),
  }),
  z.object({
    status: z.literal('upload_required'),
    uploadMode: z.literal('r2_parquet_direct'),
    uploadId: z.string().min(1),
    packId: z.string().min(1),
    requestState: z.string().min(1),
    uploadTarget: z.object({
      url: z.string().min(1),
      method: z.literal('PUT'),
      headers: z.record(z.string(), z.string()),
      maxBytes: z.number().int().positive(),
      expiresAt: z.string().optional(),
    }),
    allowedUploadOrigins: z.array(z.string()).default([]),
  }),
]);

const archivePackFinalizeResponseSchema = z.object({
  status: z.enum(['ingested', 'skipped', 'processing', 'failed']),
  uploadId: z.string().optional(),
  archivePackId: z.string().optional(),
  objectKey: z.string().optional(),
  temporalWorkflowId: z.string().optional(),
  conversationId: z.string().optional(),
  itemsIngested: z.number().int().nonnegative().optional(),
  chunksWritten: z.number().int().nonnegative().optional(),
  pointersWritten: z.number().int().nonnegative().optional(),
  turnsIngested: z.number().int().nonnegative().optional(),
  factsWritten: z.number().int().nonnegative().optional(),
  edgesWritten: z.number().int().nonnegative().optional(),
  chunksPendingEmbedding: z.number().int().nonnegative().optional(),
  embeddingsDeferred: z.boolean().optional(),
  embedError: z.string().optional(),
  redacted: z.boolean().optional(),
  skippedReason: z.string().optional(),
  error: z.string().optional(),
  pollAgain: z.boolean().optional(),
});

/** Options accepted by `validateDirectArchiveUploadUrl`. */
export interface ValidateUploadTargetUrlOptions {
  /** Explicit HTTPS origin allowlist (or loopback `http://` when `serverUrl` is loopback). */
  readonly allowedOrigins?: readonly string[];
}

function normalizeOriginStrict(rawOrigin: string, allowLoopbackHttp: boolean): string {
  const trimmed = rawOrigin.trim();
  if (trimmed.length === 0 || trimmed.includes('*')) {
    throw new PermanentFactoryError(
      `Invalid allowed upload origin '${rawOrigin}': wildcards and empty strings are forbidden`,
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch (err) {
    throw new PermanentFactoryError(`Invalid allowed upload origin '${rawOrigin}'`, { cause: err });
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new PermanentFactoryError(
      `Allowed upload origin '${rawOrigin}' must not embed credentials`,
    );
  }
  if (parsed.protocol === 'https:') {
    return parsed.origin;
  }
  if (parsed.protocol === 'http:' && allowLoopbackHttp && isLoopbackHostname(parsed.hostname)) {
    return parsed.origin;
  }
  throw new PermanentFactoryError(
    `Allowed upload origin '${rawOrigin}' must use https:// (http:// only for local loopback dev)`,
  );
}

function assertSafeCrossOriginUploadHost(hostname: string, allowLoopbackDev: boolean): void {
  const lowered = hostname.trim().toLowerCase();
  const unbracketed =
    lowered.startsWith('[') && lowered.endsWith(']') ? lowered.slice(1, -1) : lowered;
  if (allowLoopbackDev && isLoopbackHostname(unbracketed)) {
    return;
  }
  if (net.isIP(unbracketed) !== 0) {
    if (isBlockedIpAddress(unbracketed)) {
      throw new PermanentFactoryError(
        `Refusing uploadTarget.url pointing to non-unicast IP address '${unbracketed}'`,
      );
    }
    return;
  }
  if (!unbracketed.includes('.') || unbracketed === 'localhost') {
    throw new PermanentFactoryError(
      `Refusing uploadTarget.url with internal/single-label hostname '${hostname}'`,
    );
  }
  for (const suffix of BLOCKED_INTERNAL_HOST_SUFFIXES) {
    if (unbracketed.endsWith(suffix)) {
      throw new PermanentFactoryError(
        `Refusing uploadTarget.url with internal hostname suffix '${suffix}'`,
      );
    }
  }
}

/**
 * Validates `uploadTarget.url` safely for both same-origin control-plane uploads and explicit
 * cross-origin direct-to-R2/S3 presigned `PUT` URLs:
 * - Enforces `https://` strictly (loopback `http://` allowed ONLY when `serverUrl` is loopback).
 * - Rejects embedded credentials and control characters.
 * - Rejects non-unicast IP literals via `ipaddr.js` (`isBlockedIpAddress`) and internal hostnames.
 * - Enforces same-origin with `serverUrl` UNLESS `targetUrl.origin` matches an explicit origin
 *   in `options.allowedOrigins` (never wildcard `*`).
 */
export function validateDirectArchiveUploadUrl(
  rawUploadUrl: string,
  serverUrl: string,
  options?: ValidateUploadTargetUrlOptions,
): string {
  const normalizedBase = normalizeFactoryServerUrl(serverUrl);
  const baseUrl = new URL(normalizedBase);
  const serverIsLoopback = isLoopbackHostname(baseUrl.hostname);

  if (/[\0\r\n\t]/.test(rawUploadUrl)) {
    throw new PermanentFactoryError('Refusing uploadTarget.url containing control characters');
  }

  let targetUrl: URL;
  try {
    targetUrl = new URL(rawUploadUrl, `${normalizedBase}/`);
  } catch (err) {
    throw new PermanentFactoryError(`Invalid uploadTarget.url '${rawUploadUrl}'`, { cause: err });
  }
  if (targetUrl.username.length > 0 || targetUrl.password.length > 0) {
    throw new PermanentFactoryError('Refusing uploadTarget.url with embedded credentials');
  }
  if (
    targetUrl.protocol !== 'https:' &&
    !(targetUrl.protocol === 'http:' && serverIsLoopback && isLoopbackHostname(targetUrl.hostname))
  ) {
    throw new PermanentFactoryError(
      `Refusing insecure uploadTarget.url '${rawUploadUrl}': https:// is required for non-loopback hosts`,
    );
  }

  if (targetUrl.origin === baseUrl.origin) {
    return targetUrl.toString();
  }

  const allowedSet = new Set<string>();
  for (const rawOrigin of options?.allowedOrigins ?? []) {
    allowedSet.add(normalizeOriginStrict(rawOrigin, serverIsLoopback));
  }
  if (!allowedSet.has(targetUrl.origin)) {
    throw new PermanentFactoryError(
      `Refusing cross-origin uploadTarget.url '${targetUrl.origin}' (expected '${baseUrl.origin}' or explicitly allowlisted archive origin)`,
    );
  }

  assertSafeCrossOriginUploadHost(targetUrl.hostname, serverIsLoopback);
  return targetUrl.toString();
}

/** One edge-redacted local transcript prepared for Parquet pack encoding. */
export interface RedactedTranscriptForParquet {
  readonly filePath: string;
  readonly harness: TranscriptFormat;
  readonly sessionId: string;
  readonly repo?: string;
  readonly attributedRepo?: string;
  readonly tenantScopeKind?: 'unregistered_org_repo' | 'home_dir_session';
  readonly sha256: string;
  readonly sizeBytes: number;
  readonly mtimeMs: number;
  readonly commitSha?: string;
  readonly redactedText: string;
  /** Runtime-checked marker stamped only after `redactLinesStream()` succeeds on the client edge. */
  readonly redactedByEdge: true;
}

/** Encoded Parquet pack + deduplicated CAS blobs ready for direct R2 `PUT`. */
export interface BuiltParquetArchiveBatch {
  readonly pack: EncodedParquetPack;
  readonly blobs: readonly EncodedCasBlob[];
  readonly itemLastRecordIndexBySessionId: ReadonlyMap<string, number>;
  readonly itemTurnCountBySessionId: ReadonlyMap<string, number>;
}

function looksLikeStsJsonl(raw: string): boolean {
  const firstLine = raw.split(/\r?\n/, 1)[0]?.trim() ?? '';
  if (!firstLine.startsWith('{')) {
    return false;
  }
  try {
    const parsed: unknown = JSON.parse(firstLine);
    return (
      typeof parsed === 'object' &&
      parsed !== null &&
      'type' in parsed &&
      (parsed.type === 'session' || parsed.type === 'message')
    );
  } catch {
    return false;
  }
}

/** Partitions prepared Parquet transcripts into raw-byte-bounded sub-batches (min 1 item per pack). */
export function partitionParquetCandidatesByRawBytes(
  candidates: readonly RedactedTranscriptForParquet[],
  maxRawBytesPerPack: number = DEFAULT_TARGET_PARQUET_BATCH_RAW_BYTES,
): readonly (readonly RedactedTranscriptForParquet[])[] {
  const batches: RedactedTranscriptForParquet[][] = [];
  let current: RedactedTranscriptForParquet[] = [];
  let currentBytes = 0;

  for (const item of candidates) {
    if (current.length > 0 && currentBytes + item.sizeBytes > maxRawBytesPerPack) {
      batches.push(current);
      current = [];
      currentBytes = 0;
    }
    current.push(item);
    currentBytes += item.sizeBytes;
    if (currentBytes >= maxRawBytesPerPack) {
      batches.push(current);
      current = [];
      currentBytes = 0;
    }
  }
  if (current.length > 0) {
    batches.push(current);
  }
  return batches;
}

/**
 * Parses edge-redacted transcripts into canonical turns, externalizes payloads `>= 64 KiB`
 * into tenant CAS blobs (auto-skipping Zstd on already-compressed media/PDFs), and encodes a
 * single Zstd Parquet pack ordered by `(repo, source_id, record_idx)`.
 */
export async function buildParquetArchiveBatchForTranscripts(params: {
  readonly tenantId: string;
  readonly items: readonly RedactedTranscriptForParquet[];
  readonly casThresholdBytes?: number;
  readonly nowIso?: string;
}): Promise<BuiltParquetArchiveBatch> {
  const nowIso = params.nowIso ?? new Date().toISOString();
  const casThreshold = params.casThresholdBytes ?? DEFAULT_CAS_BLOB_THRESHOLD_BYTES;
  const allRecords: ArchiveParquetRecord[] = [];
  const blobsBySha = new Map<string, EncodedCasBlob>();
  const itemLastRecordIndexBySessionId = new Map<string, number>();
  const itemTurnCountBySessionId = new Map<string, number>();

  for (const item of params.items) {
    if (item.redactedByEdge !== true) {
      throw new PermanentFactoryError(
        `Refusing to pack unredacted transcript '${item.sessionId}': redactedByEdge must be true`,
      );
    }
    const normalizedRepo = item.repo?.trim().toLowerCase();
    const parseRepo =
      normalizedRepo ?? item.attributedRepo?.trim().toLowerCase() ?? '_tenant/_home';
    const sourceUrl = `urn:badmachines:byo:r2_parquet:${item.sessionId}`;
    const conversationId = `session:${params.tenantId}:${item.sessionId}`;

    let rawTurns: readonly TrimmedTurn[];
    if (looksLikeStsJsonl(item.redactedText)) {
      const sts = ingestStsJsonl(item.redactedText, {
        repo: parseRepo,
        tenantId: params.tenantId,
        conversationId,
        sourceUrl,
        onSecret: 'redact',
        alreadyRedacted: true,
        toolOutputHeadChars: 16 * 1024 * 1024,
      });
      rawTurns = sts.turns;
    } else {
      const harvested = await parseCoordinatorTranscript(item.redactedText, {
        format: item.harness,
        repo: parseRepo,
        tenantId: params.tenantId,
        sessionId: item.sessionId,
        onSecret: 'redact',
        alreadyRedacted: true,
        skipStsJsonl: true,
        toolOutputHeadChars: 16 * 1024 * 1024,
      });
      if (harvested.turns.length > 0) {
        const sts = ingestHarvestedTurns(harvested.header, harvested.turns, {
          repo: parseRepo,
          tenantId: params.tenantId,
          conversationId,
          sourceUrl,
          onSecret: 'redact',
          alreadyRedacted: true,
          toolOutputHeadChars: 16 * 1024 * 1024,
        });
        rawTurns = sts.turns;
      } else {
        rawTurns = [];
      }
    }

    if (rawTurns.length === 0) {
      rawTurns = [
        {
          turnIndex: 0,
          role: 'assistant',
          actor: item.harness,
          content: item.redactedText,
          files: [],
          sourceUrl,
          createdAt: nowIso,
          secretsRedacted: 0,
        },
      ];
    }

    const externalized = externalizeLargeBlobsFromTurns(rawTurns, casThreshold);
    for (const blob of externalized.blobs) {
      if (!blobsBySha.has(blob.sha256)) {
        blobsBySha.set(blob.sha256, blob);
      }
    }

    let maxRecordIdx = 0;
    for (const turn of externalized.turns) {
      if (turn.turnIndex > maxRecordIdx) {
        maxRecordIdx = turn.turnIndex;
      }
      allRecords.push({
        tenantId: params.tenantId,
        contentKind: DEFAULT_ARCHIVE_CONTENT_KIND,
        provider: item.harness,
        ...(normalizedRepo === undefined ? {} : { repo: normalizedRepo }),
        sourceId: item.sessionId,
        recordIdx: turn.turnIndex,
        role: turn.role,
        actor: turn.actor,
        ...(turn.modelId === undefined ? {} : { modelId: turn.modelId }),
        content: turn.content,
        ...(turn.reasoningContent === undefined ? {} : { reasoningContent: turn.reasoningContent }),
        ...(turn.toolCalls === undefined ? {} : { toolCalls: turn.toolCalls }),
        files: turn.files,
        sourceUrl: turn.sourceUrl,
        createdAt: turn.createdAt,
        secretsRedacted: turn.secretsRedacted,
        metadata: {
          harness: item.harness,
          sessionId: item.sessionId,
          ...(item.attributedRepo === undefined ? {} : { attributedRepo: item.attributedRepo }),
          ...(item.tenantScopeKind === undefined ? {} : { tenantScopeKind: item.tenantScopeKind }),
          ...(item.commitSha === undefined ? {} : { baseSha: item.commitSha }),
        },
      });
    }

    itemLastRecordIndexBySessionId.set(item.sessionId, maxRecordIdx);
    itemTurnCountBySessionId.set(item.sessionId, externalized.turns.length);
  }

  const distinctHarnesses = new Set(params.items.map((item) => item.harness.trim().toLowerCase()));
  const packProvider =
    distinctHarnesses.size === 1
      ? ([...distinctHarnesses][0] ?? DEFAULT_ARCHIVE_PROVIDER)
      : DEFAULT_ARCHIVE_PROVIDER;

  const pack = encodeParquetPack(allRecords, {
    contentKind: DEFAULT_ARCHIVE_CONTENT_KIND,
    provider: packProvider,
    createdAt: nowIso,
  });

  return {
    pack,
    blobs: [...blobsBySha.values()],
    itemLastRecordIndexBySessionId,
    itemTurnCountBySessionId,
  };
}

function buildPresignedPutHeadersWithoutAuth(
  signedHeaders: Readonly<Record<string, string>>,
  byteLength: number,
  defaultContentType: string,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(signedHeaders)) {
    const lower = key.toLowerCase();
    // Security invariant: NEVER forward WorkOS Bearer tokens or Factory auth headers to R2/S3.
    if (lower === 'authorization' || lower === 'cookie' || lower === 'x-factory-tenant-id') {
      continue;
    }
    out[lower] = value;
  }
  if (out['content-type'] === undefined) {
    out['content-type'] = defaultContentType;
  }
  out['content-length'] = String(byteLength);
  return out;
}

async function putBytesToPresignedArchiveUrl(params: {
  readonly rawUrl: string;
  readonly serverUrl: string;
  readonly allowedOrigins: readonly string[];
  readonly signedHeaders: Readonly<Record<string, string>>;
  readonly contentType: string;
  readonly body: Uint8Array;
  readonly fetchFn: FetchLike;
  readonly sleepMs: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
}): Promise<void> {
  const validatedUrl = validateDirectArchiveUploadUrl(params.rawUrl, params.serverUrl, {
    allowedOrigins: params.allowedOrigins,
  });
  const headers = buildPresignedPutHeadersWithoutAuth(
    params.signedHeaders,
    params.body.byteLength,
    params.contentType,
  );
  const bodyCopy = new Uint8Array(params.body.byteLength);
  bodyCopy.set(params.body);
  const timeoutMs = params.timeoutMs ?? DEFAULT_PRESIGNED_PUT_TIMEOUT_MS;

  let lastStatus = 0;
  let lastPreview = '';
  for (let attempt = 0; attempt <= MAX_UPLOAD_RETRIES; attempt += 1) {
    const attemptTimeoutSignal = AbortSignal.timeout(timeoutMs);
    const attemptSignal =
      params.signal === undefined
        ? attemptTimeoutSignal
        : AbortSignal.any([params.signal, attemptTimeoutSignal]);
    const response = await params.fetchFn(validatedUrl, {
      method: 'PUT',
      headers,
      body: bodyCopy,
      redirect: 'error',
      signal: attemptSignal,
    });
    if (response.ok) {
      await response.body?.cancel().catch(() => undefined);
      return;
    }
    lastStatus = response.status;
    lastPreview = (await response.text().catch(() => '')).slice(0, 240);
    if ((response.status === 429 || response.status >= 500) && attempt < MAX_UPLOAD_RETRIES) {
      const waitMs = Math.min(30_000, 500 * 2 ** attempt);
      await params.sleepMs(waitMs, params.signal);
      continue;
    }
    break;
  }

  throw new PermanentFactoryError(
    `Direct R2 archive PUT failed (HTTP ${lastStatus}): ${lastPreview || 'upload rejected'}`,
  );
}

/** Discriminated outcome returned by `uploadParquetArchiveBatch`. */
export type UploadParquetArchiveBatchOutcome =
  | { readonly kind: 'archive_unconfigured' }
  | {
      readonly kind: 'completed';
      readonly status: 'ingested' | 'skipped' | 'processing' | 'failed';
      readonly archivePackId: string;
      readonly requestState: string;
      readonly objectKey?: string;
      readonly temporalWorkflowId?: string;
      readonly conversationId?: string;
      readonly turnsIngested?: number;
      readonly factsWritten?: number;
      readonly edgesWritten?: number;
      readonly chunksPendingEmbedding?: number;
      readonly embeddingsDeferred?: boolean;
      readonly embedError?: string;
      readonly redacted?: boolean;
      readonly skippedReason?: string;
      readonly error?: string;
      readonly uploadedBlobCount: number;
      readonly itemLastRecordIndexBySessionId: ReadonlyMap<string, number>;
      readonly itemTurnCountBySessionId: ReadonlyMap<string, number>;
    };

/** Parsed receipt returned by `pollParquetArchivePackFinalization`. */
export interface ArchivePackFinalizeReceipt {
  readonly status: 'ingested' | 'skipped' | 'processing' | 'failed';
  readonly archivePackId: string;
  readonly objectKey?: string;
  readonly temporalWorkflowId?: string;
  readonly conversationId?: string;
  readonly turnsIngested?: number;
  readonly factsWritten?: number;
  readonly edgesWritten?: number;
  readonly chunksPendingEmbedding?: number;
  readonly embeddingsDeferred?: boolean;
  readonly embedError?: string;
  readonly redacted?: boolean;
  readonly skippedReason?: string;
  readonly error?: string;
}

function toArchivePackFinalizeReceipt(
  receipt: z.infer<typeof archivePackFinalizeResponseSchema>,
  fallbackPackId: string,
): ArchivePackFinalizeReceipt {
  return {
    status: receipt.status,
    archivePackId: receipt.archivePackId ?? fallbackPackId,
    ...(receipt.objectKey === undefined ? {} : { objectKey: receipt.objectKey }),
    ...(receipt.temporalWorkflowId === undefined
      ? {}
      : { temporalWorkflowId: receipt.temporalWorkflowId }),
    ...(receipt.conversationId === undefined ? {} : { conversationId: receipt.conversationId }),
    ...(receipt.turnsIngested === undefined ? {} : { turnsIngested: receipt.turnsIngested }),
    ...(receipt.factsWritten === undefined ? {} : { factsWritten: receipt.factsWritten }),
    ...(receipt.edgesWritten === undefined ? {} : { edgesWritten: receipt.edgesWritten }),
    ...(receipt.chunksPendingEmbedding === undefined
      ? {}
      : { chunksPendingEmbedding: receipt.chunksPendingEmbedding }),
    ...(receipt.embeddingsDeferred === undefined
      ? {}
      : { embeddingsDeferred: receipt.embeddingsDeferred }),
    ...(receipt.embedError === undefined ? {} : { embedError: receipt.embedError }),
    ...(receipt.redacted === undefined ? {} : { redacted: receipt.redacted }),
    ...(receipt.skippedReason === undefined ? {} : { skippedReason: receipt.skippedReason }),
    ...(receipt.error === undefined ? {} : { error: receipt.error }),
  };
}

/**
 * Polls `archive_pack_finalize` with bounded backoff until the pack reaches a terminal state
 * (`ingested`, `skipped`, `failed`) or `pollTimeoutMs` expires.
 */
export async function pollParquetArchivePackFinalization(params: {
  readonly mcpClient: Client;
  readonly repo?: string;
  readonly requestState: string;
  readonly fallbackPackId: string;
  readonly sleepMs: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly nowMs: () => number;
  readonly pollTimeoutMs?: number;
  readonly pollIntervalMs?: number;
  readonly waitBeforeFirstPoll?: boolean;
  readonly signal?: AbortSignal;
}): Promise<ArchivePackFinalizeReceipt> {
  const deadlineMs = params.nowMs() + (params.pollTimeoutMs ?? DEFAULT_POLL_TIMEOUT_MS);
  let delayMs = params.pollIntervalMs ?? INITIAL_POLL_DELAY_MS;
  let shouldWaitFirst = params.waitBeforeFirstPoll ?? false;

  while (true) {
    if (shouldWaitFirst) {
      const remainingMs = deadlineMs - params.nowMs();
      if (remainingMs <= 0) {
        return {
          status: 'processing',
          archivePackId: params.fallbackPackId,
        };
      }
      await params.sleepMs(Math.min(delayMs, remainingMs), params.signal);
      if (params.pollIntervalMs === undefined) {
        delayMs = Math.min(MAX_POLL_DELAY_MS, Math.round(delayMs * 1.5));
      }
    }
    shouldWaitFirst = true;

    const finRaw = await params.mcpClient.callTool({
      name: 'memory',
      arguments: {
        action: 'archive_pack_finalize',
        ...(params.repo === undefined ? {} : { repo: params.repo }),
        requestState: params.requestState,
      },
    });
    const finParsed = archivePackFinalizeResponseSchema.safeParse(extractMcpToolStructured(finRaw));
    if (!finParsed.success) {
      throw new PermanentFactoryError(
        `Unexpected archive_pack_finalize response: ${finParsed.error.issues.map((i) => i.message).join('; ')}`,
      );
    }
    const receipt = finParsed.data;
    if (receipt.status !== 'processing') {
      return toArchivePackFinalizeReceipt(receipt, params.fallbackPackId);
    }

    const remainingMs = deadlineMs - params.nowMs();
    if (remainingMs <= 0) {
      return toArchivePackFinalizeReceipt(receipt, params.fallbackPackId);
    }
  }
}

const mcpContentBlockSchema = z.object({
  type: z.string().optional(),
  text: z.string().optional(),
});

const mcpToolResultSchema = z.object({
  isError: z.boolean().optional(),
  structuredContent: jsonObjectSchema.optional(),
  content: z.array(mcpContentBlockSchema).optional(),
});

function parseJsonObjectText(raw: string): JsonObject | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    if (err instanceof SyntaxError) {
      return null;
    }
    throw err;
  }
  const validated = jsonObjectSchema.safeParse(parsed);
  return validated.success ? validated.data : null;
}

function extractMcpToolStructured(callResult: unknown): JsonObject {
  const parsed = mcpToolResultSchema.safeParse(callResult);
  if (!parsed.success) {
    throw new PermanentFactoryError(
      `Unexpected MCP tool response shape: ${parsed.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  if (parsed.data.isError === true) {
    const firstText = (parsed.data.content ?? [])
      .map((entry) => entry.text ?? '')
      .filter((t) => t.length > 0)
      .join(' ');
    throw new PermanentFactoryError(firstText || 'MCP tool call returned an error');
  }
  if (parsed.data.structuredContent !== undefined) {
    return parsed.data.structuredContent;
  }
  for (const entry of parsed.data.content ?? []) {
    if (entry.text !== undefined) {
      const jsonObj = parseJsonObjectText(entry.text);
      if (jsonObj !== null) {
        return jsonObj;
      }
    }
  }
  throw new PermanentFactoryError('MCP tool response did not contain structured JSON content');
}

/**
 * Executes the complete direct-to-R2 Parquet pack + SHA-256 CAS blob upload flow over MCP:
 * 1. `archive_pack_init` (detects `archive_unconfigured` cleanly with zero thrown fallback).
 * 2. `archive_blobs_check` + direct presigned R2 `PUT`s for missing CAS blobs (`>= 64 KiB`).
 * 3. Direct presigned R2 `PUT` of the Zstd Parquet pack (zero WorkOS Bearer token sent to R2).
 * 4. `archive_pack_finalize` once to durably commit (returns immediately when `wait` is `false`,
 *    or polls with bounded backoff until terminal when `wait` is `true`).
 */
export async function uploadParquetArchiveBatch(params: {
  readonly mcpClient: Client;
  readonly serverUrl: string;
  readonly tenantId: string;
  readonly repo?: string;
  readonly items: readonly RedactedTranscriptForParquet[];
  readonly wait: boolean;
  readonly fetchFn: FetchLike;
  readonly sleepMs: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly nowMs: () => number;
  readonly pollTimeoutMs?: number;
  readonly pollIntervalMs?: number;
  readonly signal?: AbortSignal;
}): Promise<UploadParquetArchiveBatchOutcome> {
  const built = await buildParquetArchiveBatchForTranscripts({
    tenantId: params.tenantId,
    items: params.items,
    nowIso: new Date(params.nowMs()).toISOString(),
  });

  const itemBySessionId = new Map(params.items.map((item) => [item.sessionId, item]));
  const initRaw = await params.mcpClient.callTool({
    name: 'memory',
    arguments: {
      action: 'archive_pack_init',
      contentKind: built.pack.manifest.contentKind,
      provider: built.pack.manifest.provider,
      ...(params.repo === undefined ? {} : { repo: params.repo }),
      packSha256: built.pack.sha256,
      byteLength: built.pack.byteLength,
      rowGroupCount: built.pack.rowGroupCount,
      itemCount: built.pack.itemCount,
      recordCount: built.pack.recordCount,
      items: built.pack.manifest.items.map((manifestItem) => {
        const src = itemBySessionId.get(manifestItem.sourceId);
        return {
          sourceId: manifestItem.sourceId,
          ...(manifestItem.repo === undefined ? {} : { repo: manifestItem.repo }),
          sessionId: manifestItem.sourceId,
          ...(src === undefined ? {} : { harness: src.harness }),
          ...(src?.commitSha === undefined ? {} : { baseSha: src.commitSha }),
          rowGroupIndex: manifestItem.rowGroupIndex,
          rowStart: manifestItem.rowStart,
          rowCount: manifestItem.rowCount,
          itemSha256: manifestItem.itemSha256,
          uncompressedBytes: manifestItem.uncompressedBytes,
          ...(manifestItem.blobRefs.length === 0 ? {} : { blobRefs: [...manifestItem.blobRefs] }),
        };
      }),
    },
  });

  const initParsed = archivePackInitResponseSchema.safeParse(extractMcpToolStructured(initRaw));
  if (!initParsed.success) {
    throw new PermanentFactoryError(
      `Unexpected archive_pack_init response: ${initParsed.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  if (initParsed.data.status === 'archive_unconfigured') {
    return { kind: 'archive_unconfigured' };
  }

  const initData = initParsed.data;
  const uploadedBlobsMetadata: Array<{
    readonly sha256: string;
    readonly contentType: string;
    readonly compression: 'zstd' | 'none';
    readonly uncompressedBytes: number;
    readonly storedBytes: number;
    readonly stagedObjectKey: string;
  }> = [];

  // 1. Check & upload any missing CAS blobs (`>= 64 KiB`) directly to presigned R2 staging URLs,
  // chunking `archive_blobs_check` at 256 blobs per MCP call so large packs never exceed schema caps.
  if (built.blobs.length > 0) {
    const blobBySha = new Map(built.blobs.map((b) => [b.sha256, b]));
    for (let blobOffset = 0; blobOffset < built.blobs.length; blobOffset += MAX_ARCHIVE_BLOBS_CHECK_BATCH) {
      const blobSlice = built.blobs.slice(blobOffset, blobOffset + MAX_ARCHIVE_BLOBS_CHECK_BATCH);
      const checkRaw = await params.mcpClient.callTool({
        name: 'memory',
        arguments: {
          action: 'archive_blobs_check',
          ...(params.repo === undefined ? {} : { repo: params.repo }),
          uploadId: initData.uploadId,
          blobs: blobSlice.map((b) => ({
            sha256: b.sha256,
            contentType: b.contentType,
            compression: b.compression,
            uncompressedBytes: b.uncompressedBytes,
            storedBytes: b.storedBytes,
          })),
        },
      });
      const checkParsed = archiveBlobsCheckResponseSchema.safeParse(
        extractMcpToolStructured(checkRaw),
      );
      if (!checkParsed.success) {
        throw new PermanentFactoryError(
          `Unexpected archive_blobs_check response: ${checkParsed.error.issues.map((i) => i.message).join('; ')}`,
        );
      }
      if (checkParsed.data.status === 'archive_blobs_check') {
        const blobAllowedOrigins =
          checkParsed.data.allowedUploadOrigins.length > 0
            ? checkParsed.data.allowedUploadOrigins
            : initData.allowedUploadOrigins;
        const existingShas = new Set(checkParsed.data.existingSha256s);
        const uploadedTargetShas = new Set<string>();
        const targetsToUpload = checkParsed.data.uploadTargets.filter((target): boolean =>
          blobBySha.has(target.sha256),
        );
        if (targetsToUpload.length > 0) {
          const uploadAbort = new AbortController();
          const onOuterAbort = (): void => {
            uploadAbort.abort(params.signal?.reason);
          };
          params.signal?.addEventListener('abort', onOuterAbort, { once: true });
          const uploadSignal =
            params.signal === undefined
              ? uploadAbort.signal
              : AbortSignal.any([params.signal, uploadAbort.signal]);
          let nextTargetIdx = 0;
          let firstUploadError: unknown;
          let hasUploadError = false;
          const workerCount = Math.max(
            1,
            Math.min(MAX_CAS_BLOB_UPLOAD_CONCURRENCY, targetsToUpload.length),
          );
          try {
            const workers: Promise<void>[] = [];
            for (let w = 0; w < workerCount; w += 1) {
              workers.push(
                (async (): Promise<void> => {
                  while (!hasUploadError) {
                    const idx = nextTargetIdx;
                    nextTargetIdx += 1;
                    const target = targetsToUpload[idx];
                    if (target === undefined) {
                      return;
                    }
                    const blob = blobBySha.get(target.sha256);
                    if (blob === undefined) {
                      continue;
                    }
                    try {
                      await putBytesToPresignedArchiveUrl({
                        rawUrl: target.url,
                        serverUrl: params.serverUrl,
                        allowedOrigins: blobAllowedOrigins,
                        signedHeaders: target.headers,
                        contentType: blob.contentType,
                        body: blob.storedPayload,
                        fetchFn: params.fetchFn,
                        sleepMs: params.sleepMs,
                        signal: uploadSignal,
                      });
                      uploadedTargetShas.add(blob.sha256);
                      uploadedBlobsMetadata.push({
                        sha256: blob.sha256,
                        contentType: blob.contentType,
                        compression: blob.compression,
                        uncompressedBytes: blob.uncompressedBytes,
                        storedBytes: blob.storedBytes,
                        stagedObjectKey: target.stagedObjectKey,
                      });
                    } catch (err) {
                      if (!hasUploadError) {
                        hasUploadError = true;
                        firstUploadError = err;
                        uploadAbort.abort(err);
                      }
                      return;
                    }
                  }
                })(),
              );
            }
            await Promise.all(workers);
          } finally {
            params.signal?.removeEventListener('abort', onOuterAbort);
          }
          if (hasUploadError) {
            throw firstUploadError;
          }
        }
        const missingShas = blobSlice
          .map((blob) => blob.sha256)
          .filter((sha) => !existingShas.has(sha) && !uploadedTargetShas.has(sha));
        if (missingShas.length > 0) {
          throw new PermanentFactoryError(
            `archive_blobs_check omitted upload targets for missing CAS blob(s): ${missingShas.join(', ')}`,
          );
        }
      } else {
        throw new PermanentFactoryError(
          'Unexpected archive_unconfigured response from archive_blobs_check after archive_pack_init returned upload_required',
        );
      }
    }
  }

  // 2. Direct presigned R2 PUT of the Zstd Parquet pack (NEVER sends WorkOS Bearer token).
  await putBytesToPresignedArchiveUrl({
    rawUrl: initData.uploadTarget.url,
    serverUrl: params.serverUrl,
    allowedOrigins: initData.allowedUploadOrigins,
    signedHeaders: initData.uploadTarget.headers,
    contentType: PARQUET_CONTENT_TYPE,
    body: built.pack.buffer,
    fetchFn: params.fetchFn,
    sleepMs: params.sleepMs,
    ...(params.signal === undefined ? {} : { signal: params.signal }),
  });

  // 3. Finalize once to durably commit pack in R2 + Postgres + start Temporal.
  //    Return immediately on `status: 'processing'` unless `wait: true` was explicitly requested.
  const finRaw = await params.mcpClient.callTool({
    name: 'memory',
    arguments: {
      action: 'archive_pack_finalize',
      ...(params.repo === undefined ? {} : { repo: params.repo }),
      requestState: initData.requestState,
      ...(uploadedBlobsMetadata.length > 0 ? { uploadedBlobs: uploadedBlobsMetadata } : {}),
    },
  });
  const finParsed = archivePackFinalizeResponseSchema.safeParse(extractMcpToolStructured(finRaw));
  if (!finParsed.success) {
    throw new PermanentFactoryError(
      `Unexpected archive_pack_finalize response: ${finParsed.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  const initialReceipt = toArchivePackFinalizeReceipt(finParsed.data, initData.packId);
  const finalReceipt =
    initialReceipt.status === 'processing' && params.wait
      ? await pollParquetArchivePackFinalization({
          mcpClient: params.mcpClient,
          ...(params.repo === undefined ? {} : { repo: params.repo }),
          requestState: initData.requestState,
          fallbackPackId: initialReceipt.archivePackId,
          sleepMs: params.sleepMs,
          nowMs: params.nowMs,
          ...(params.pollTimeoutMs === undefined ? {} : { pollTimeoutMs: params.pollTimeoutMs }),
          ...(params.pollIntervalMs === undefined
            ? {}
            : { pollIntervalMs: params.pollIntervalMs }),
          waitBeforeFirstPoll: true,
          ...(params.signal === undefined ? {} : { signal: params.signal }),
        })
      : initialReceipt;

  return {
    kind: 'completed',
    status: finalReceipt.status,
    archivePackId: finalReceipt.archivePackId,
    requestState: initData.requestState,
    ...(finalReceipt.objectKey === undefined ? {} : { objectKey: finalReceipt.objectKey }),
    ...(finalReceipt.temporalWorkflowId === undefined
      ? {}
      : { temporalWorkflowId: finalReceipt.temporalWorkflowId }),
    ...(finalReceipt.conversationId === undefined
      ? {}
      : { conversationId: finalReceipt.conversationId }),
    ...(finalReceipt.turnsIngested === undefined
      ? {}
      : { turnsIngested: finalReceipt.turnsIngested }),
    ...(finalReceipt.factsWritten === undefined ? {} : { factsWritten: finalReceipt.factsWritten }),
    ...(finalReceipt.edgesWritten === undefined ? {} : { edgesWritten: finalReceipt.edgesWritten }),
    ...(finalReceipt.chunksPendingEmbedding === undefined
      ? {}
      : { chunksPendingEmbedding: finalReceipt.chunksPendingEmbedding }),
    ...(finalReceipt.embeddingsDeferred === undefined
      ? {}
      : { embeddingsDeferred: finalReceipt.embeddingsDeferred }),
    ...(finalReceipt.embedError === undefined ? {} : { embedError: finalReceipt.embedError }),
    ...(finalReceipt.redacted === undefined ? {} : { redacted: finalReceipt.redacted }),
    ...(finalReceipt.skippedReason === undefined
      ? {}
      : { skippedReason: finalReceipt.skippedReason }),
    ...(finalReceipt.error === undefined ? {} : { error: finalReceipt.error }),
    uploadedBlobCount: uploadedBlobsMetadata.length,
    itemLastRecordIndexBySessionId: built.itemLastRecordIndexBySessionId,
    itemTurnCountBySessionId: built.itemTurnCountBySessionId,
  };
}
