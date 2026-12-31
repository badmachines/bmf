/**
 * @fileoverview Pure Zod v4 domain contracts for the 2-primitive R2 archive lakehouse
 * (`archive_blobs` + Zstd `Parquet` packs), structural content taxonomy + open provider slug,
 * hot `memory_chunks`, and structural pointer records.
 *
 * Contains ZERO Node.js imports so this module is safely importable inside Temporal's
 * deterministic workflow bundle, control plane, MCP front door, and `bmf` CLI.
 */

import { z } from 'zod';

import { jsonObjectSchema, type IngestSourceType, type JsonObject } from './ingest-schemas.js';

/** Canonical `blob:sha256:<64-lowercase-hex>` reference pattern. */
export const BLOB_REF_RE = /^blob:sha256:([0-9a-f]{64})$/;
/** Canonical lowercase 64-character SHA-256 hex pattern (kept pure without Node imports). */
const ARCHIVE_SHA256_HEX_RE = /^[0-9a-f]{64}$/;
/** Open integration/provider slug pattern (`claude_code`, `github`, `slack`, `otel`, etc.). */
export const ARCHIVE_PROVIDER_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

/** Closed structural content taxonomy shared across all archive lakehouse tables. */
export const ARCHIVE_CONTENT_KINDS = [
  'conversation',
  'code_change',
  'work_item',
  'document',
  'log_stream',
  'telemetry',
  'evaluation',
  'artifact',
] as const;

export type ArchiveContentKind = (typeof ARCHIVE_CONTENT_KINDS)[number];
export const archiveContentKindSchema: z.ZodType<ArchiveContentKind> =
  z.enum(ARCHIVE_CONTENT_KINDS);

/** Canonical default structural content kind for agent conversation transcripts. */
export const DEFAULT_ARCHIVE_CONTENT_KIND: ArchiveContentKind = 'conversation';
/** Canonical default open provider slug when no single harness/provider is specified. */
export const DEFAULT_ARCHIVE_PROVIDER = 'agent_trace';

/** Open integration/provider slug validated against `ARCHIVE_PROVIDER_RE` (never vendor-enumerated in DDL). */
export const archiveProviderSchema: z.ZodType<string> = z
  .string()
  .trim()
  .toLowerCase()
  .regex(ARCHIVE_PROVIDER_RE, 'provider must match ^[a-z0-9][a-z0-9._-]{0,63}$');

/** Maps archive `provider` slug to legacy `memory_conversations.source_type`. */
export function mapArchiveProviderToConversationSourceType(provider: string): IngestSourceType {
  const normalized = provider.trim().toLowerCase();
  if (normalized === 'slack') {
    return 'slack';
  }
  if (normalized === 'sts') {
    return 'sts';
  }
  return 'agent_trace';
}

/** Resolves the expected Parquet `sourceId` for an archived conversation row. */
export function resolveExpectedArchiveSourceId(conversation: {
  readonly metadata: JsonObject;
  readonly session_id: string | null;
  readonly conversation_id: string;
}): string {
  const archiveSourceIdRaw = conversation.metadata['archiveSourceId'];
  if (typeof archiveSourceIdRaw === 'string' && archiveSourceIdRaw.trim().length > 0) {
    return archiveSourceIdRaw.trim();
  }
  return conversation.session_id ?? conversation.conversation_id;
}

/** Parses `metadata.blobRefs` into a fail-closed allowlist (empty set when missing or invalid). */
export function parseAllowedBlobRefs(metadata: JsonObject): ReadonlySet<string> {
  const raw = metadata['blobRefs'];
  if (!Array.isArray(raw)) {
    return new Set<string>();
  }
  return new Set(
    raw.filter((entry): entry is string => typeof entry === 'string' && BLOB_REF_RE.test(entry)),
  );
}

/** Supported `archive_packs.payload_format` encodings (`parquet_v1` and raw CAS blob). */
export const ARCHIVE_PAYLOAD_FORMATS = ['parquet_v1', 'raw_blob'] as const;
export type ArchivePayloadFormat = (typeof ARCHIVE_PAYLOAD_FORMATS)[number];
export const archivePayloadFormatSchema: z.ZodType<ArchivePayloadFormat> =
  z.enum(ARCHIVE_PAYLOAD_FORMATS);

/** Supported `archive_packs.status` lifecycle states. */
export const ARCHIVE_PACK_STATUSES = ['staging', 'verified', 'quarantined', 'deleted'] as const;
export type ArchivePackStatus = (typeof ARCHIVE_PACK_STATUSES)[number];
export const archivePackStatusSchema: z.ZodType<ArchivePackStatus> = z.enum(ARCHIVE_PACK_STATUSES);

/** Supported on-disk compression modes for tenant CAS blobs and Parquet packs. */
export const ARCHIVE_BLOB_COMPRESSIONS = ['zstd', 'none'] as const;
export type ArchiveBlobCompression = (typeof ARCHIVE_BLOB_COMPRESSIONS)[number];
export const archiveBlobCompressionSchema: z.ZodType<ArchiveBlobCompression> =
  z.enum(ARCHIVE_BLOB_COMPRESSIONS);

/** Supported conversation turn storage tiers (`pg_turns` hot legacy vs `r2_parquet` lakehouse). */
export const ARCHIVE_STORAGE_TIERS = ['pg_turns', 'r2_parquet'] as const;
export type ArchiveStorageTier = (typeof ARCHIVE_STORAGE_TIERS)[number];
export const archiveStorageTierSchema: z.ZodType<ArchiveStorageTier> =
  z.enum(ARCHIVE_STORAGE_TIERS);

/** Supported upload modes on `transcript_upload_tickets`. */
export const ARCHIVE_UPLOAD_MODES = ['jwe_server_put', 'r2_parquet_direct'] as const;
export type ArchiveUploadMode = (typeof ARCHIVE_UPLOAD_MODES)[number];
export const archiveUploadModeSchema: z.ZodType<ArchiveUploadMode> = z.enum(ARCHIVE_UPLOAD_MODES);

/** Semantic chunking boundary classifications stored in `memory_chunks.boundary_kind`. */
export const MEMORY_CHUNK_BOUNDARY_KINDS = [
  'compaction',
  'task_boundary',
  'heading',
  'pr_review',
  'trace_span',
  'window',
  'single_item',
] as const;
export type MemoryChunkBoundaryKind = (typeof MEMORY_CHUNK_BOUNDARY_KINDS)[number];
export const memoryChunkBoundaryKindSchema: z.ZodType<MemoryChunkBoundaryKind> = z.enum(
  MEMORY_CHUNK_BOUNDARY_KINDS,
);

export const PARQUET_PACK_FORMAT = 'parquet_v1' as const;

/** Per-item catalog summary recorded inside Parquet `kvMetadata` and Postgres catalog tables. */
export interface ParquetPackManifestItem {
  readonly sourceId: string;
  readonly contentKind: ArchiveContentKind;
  readonly provider: string;
  readonly repo?: string;
  readonly rowGroupIndex: number;
  readonly rowStart: number;
  readonly rowCount: number;
  readonly itemSha256: string;
  readonly uncompressedBytes: number;
  readonly blobRefs: readonly string[];
  readonly metadata?: JsonObject;
}

/** Self-describing pack manifest embedded in Parquet `kvMetadata` and upload ticket metadata. */
export interface ParquetPackManifest {
  readonly format: typeof PARQUET_PACK_FORMAT;
  readonly packId?: string;
  readonly contentKind: ArchiveContentKind;
  readonly provider: string;
  readonly createdAt: string;
  readonly compressionCodec: 'zstd';
  readonly rowGroupCount: number;
  readonly itemCount: number;
  readonly recordCount: number;
  readonly items: readonly ParquetPackManifestItem[];
}

export const parquetPackManifestItemSchema: z.ZodType<ParquetPackManifestItem> = z
  .strictObject({
    sourceId: z.string().trim().min(1).max(256),
    contentKind: archiveContentKindSchema,
    provider: archiveProviderSchema,
    repo: z.string().trim().min(1).max(256).optional(),
    rowGroupIndex: z.number().int().min(0),
    rowStart: z.number().int().min(0),
    rowCount: z.number().int().min(1),
    itemSha256: z
      .string()
      .regex(ARCHIVE_SHA256_HEX_RE, 'itemSha256 must be 64 lowercase hex characters'),
    uncompressedBytes: z.number().int().min(0),
    blobRefs: z.array(
      z.string().refine((value) => BLOB_REF_RE.test(value), {
        message: 'blobRefs entries must match blob:sha256:<64-lowercase-hex>',
      }),
    ),
    metadata: jsonObjectSchema.optional(),
  })
  .transform((parsed): ParquetPackManifestItem => ({
    sourceId: parsed.sourceId,
    contentKind: parsed.contentKind,
    provider: parsed.provider,
    ...(parsed.repo === undefined ? {} : { repo: parsed.repo }),
    rowGroupIndex: parsed.rowGroupIndex,
    rowStart: parsed.rowStart,
    rowCount: parsed.rowCount,
    itemSha256: parsed.itemSha256,
    uncompressedBytes: parsed.uncompressedBytes,
    blobRefs: parsed.blobRefs,
    ...(parsed.metadata === undefined ? {} : { metadata: parsed.metadata }),
  }));

export const parquetPackManifestSchema: z.ZodType<ParquetPackManifest> = z
  .strictObject({
    format: z.literal(PARQUET_PACK_FORMAT),
    packId: z.string().trim().min(1).max(256).optional(),
    contentKind: archiveContentKindSchema,
    provider: archiveProviderSchema,
    createdAt: z.string().trim().min(1).max(64),
    compressionCodec: z.literal('zstd'),
    rowGroupCount: z.number().int().min(1),
    itemCount: z.number().int().min(1),
    recordCount: z.number().int().min(1),
    items: z.array(parquetPackManifestItemSchema).min(1),
  })
  .transform((parsed): ParquetPackManifest => ({
    format: parsed.format,
    ...(parsed.packId === undefined ? {} : { packId: parsed.packId }),
    contentKind: parsed.contentKind,
    provider: parsed.provider,
    createdAt: parsed.createdAt,
    compressionCodec: parsed.compressionCodec,
    rowGroupCount: parsed.rowGroupCount,
    itemCount: parsed.itemCount,
    recordCount: parsed.recordCount,
    items: parsed.items,
  }));
