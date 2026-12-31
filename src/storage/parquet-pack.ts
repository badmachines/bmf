/**
 * @fileoverview Source-agnostic Zstd Parquet archive pack encoder and Range-read decoder built on
 * zero-dep MIT `hyparquet` + `hyparquet-writer` + native `node:zlib` Zstd.
 *
 * Design invariants:
 * - First-class support for all structural `ArchiveContentKind`s + open `provider` slugs.
 * - Iceberg-compatible `field_id`s (`1..17`) stamped on every Parquet schema element on Day 1.
 * - Records canonically ordered by `(repo, content_kind, provider, source_id, record_idx)` with bounded row groups
 *   computed so small/medium items sit cleanly inside a single contiguous row group while huge
 *   sessions remain bounded for fast single-row-group HTTP Range hydration.
 * - Split-block Bloom filters on `source_id` and `repo`, non-truncated min/max statistics,
 *   column & offset page indexes (`columnIndex: 'always'`, `offsetIndex: 'always'`), and
 *   self-describing `kvMetadata` item manifest.
 * - Strict zip-bomb protection via `maxOutputLength` cap on every Zstd page decompression.
 */

import {
  parquetMetadata,
  parquetMetadataAsync,
  parquetReadObjects,
  type AsyncBuffer,
  type CompressionCodec,
  type Compressors as ReadCompressors,
  type FileMetaData,
  type KeyValue,
  type ParquetQueryFilter,
  type SchemaElement,
} from 'hyparquet';
import {
  parquetWriteBuffer,
  type ColumnSource,
} from 'hyparquet-writer';
import { z } from 'zod';

import {
  archiveContentKindSchema,
  archiveProviderSchema,
  DEFAULT_ARCHIVE_CONTENT_KIND,
  DEFAULT_ARCHIVE_PROVIDER,
  PARQUET_PACK_FORMAT,
  parquetPackManifestSchema,
  type ArchiveContentKind,
  type ParquetPackManifest,
  type ParquetPackManifestItem,
} from '../domain/archive-schemas.js';
import { PermanentFactoryError } from '../domain/errors.js';
import { sha256Hex } from '../domain/hash.js';
import { jsonObjectSchema, type JsonObject } from '../domain/ingest-schemas.js';
import {
  hydrateBlobsInTurns,
  isBlobRef,
  type CasExternalizableToolCall,
  type FetchCasBlobFn,
} from './blob-cas.js';
import {
  MAX_ARCHIVE_RANGE_BYTES,
  validateTenantIdForArchive,
  validateTenantObjectKey,
  type ArchiveObjectStore,
} from '../lib/archive-key-policy.js';
import {
  DEFAULT_ZSTD_LEVEL,
  validateZstdLevel,
  zstdCompressBytes,
  zstdDecompressBytes,
} from './zstd-codec.js';

export const PARQUET_CONTENT_TYPE = 'application/vnd.apache.parquet' as const;
export const PARQUET_CREATED_BY = 'badmachines-factory/parquet_v1' as const;
export const DEFAULT_PARQUET_ZSTD_LEVEL = DEFAULT_ZSTD_LEVEL;
export const DEFAULT_PARQUET_MAX_ROWS_PER_GROUP = 2_048;
export const DEFAULT_PARQUET_MAX_ROW_GROUP_BYTES = 4 * 1024 * 1024;
export const DEFAULT_PARQUET_PAGE_SIZE_BYTES = 256 * 1024;
export const DEFAULT_PARQUET_MAX_PAGE_DECOMPRESS_BYTES = 16 * 1024 * 1024;
export const MAX_PARQUET_CUMULATIVE_DECOMPRESSED_BYTES = 256 * 1024 * 1024;
export const DEFAULT_PARQUET_STATISTICS_TRUNCATE_LENGTH = 256;
export const MAX_PARQUET_PACK_BYTES = 256 * 1024 * 1024;

const PARQUET_MAGIC_BYTES = 4;
const PARQUET_FOOTER_LEN_BYTES = 4;
const PARQUET_MIN_FILE_BYTES = PARQUET_MAGIC_BYTES + PARQUET_FOOTER_LEN_BYTES + PARQUET_MAGIC_BYTES;

/** Parquet `kvMetadata` keys stamped on every Factory archive pack. */
export const PARQUET_KV_FORMAT = 'factory.pack_format' as const;
export const PARQUET_KV_PACK_ID = 'factory.pack_id' as const;
export const PARQUET_KV_CONTENT_KIND = 'factory.content_kind' as const;
export const PARQUET_KV_PROVIDER = 'factory.provider' as const;
export const PARQUET_KV_CREATED_AT = 'factory.created_at' as const;
export const PARQUET_KV_MANIFEST = 'factory.item_manifest_json' as const;

/** Iceberg-compatible Parquet column field IDs (immutable once assigned). */
export const PARQUET_FIELD_IDS = {
  tenant_id: 1,
  content_kind: 2,
  repo: 3,
  source_id: 4,
  record_idx: 5,
  role: 6,
  actor: 7,
  model_id: 8,
  content: 9,
  reasoning_content: 10,
  tool_calls_json: 11,
  files_json: 12,
  source_url: 13,
  created_at: 14,
  secrets_redacted: 15,
  metadata_json: 16,
  provider: 17,
} as const;

/** Canonical Parquet schema with Iceberg `field_id`s (`1..17`) stamped on Day 1. */
export const ARCHIVE_PARQUET_SCHEMA: readonly SchemaElement[] = [
  { name: 'root', num_children: 17 },
  {
    name: 'tenant_id',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'REQUIRED',
    field_id: PARQUET_FIELD_IDS.tenant_id,
  },
  {
    name: 'content_kind',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'REQUIRED',
    field_id: PARQUET_FIELD_IDS.content_kind,
  },
  {
    name: 'provider',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'REQUIRED',
    field_id: PARQUET_FIELD_IDS.provider,
  },
  {
    name: 'repo',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'OPTIONAL',
    field_id: PARQUET_FIELD_IDS.repo,
  },
  {
    name: 'source_id',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'REQUIRED',
    field_id: PARQUET_FIELD_IDS.source_id,
  },
  {
    name: 'record_idx',
    type: 'INT32',
    repetition_type: 'REQUIRED',
    field_id: PARQUET_FIELD_IDS.record_idx,
  },
  {
    name: 'role',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'OPTIONAL',
    field_id: PARQUET_FIELD_IDS.role,
  },
  {
    name: 'actor',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'OPTIONAL',
    field_id: PARQUET_FIELD_IDS.actor,
  },
  {
    name: 'model_id',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'OPTIONAL',
    field_id: PARQUET_FIELD_IDS.model_id,
  },
  {
    name: 'content',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'REQUIRED',
    field_id: PARQUET_FIELD_IDS.content,
  },
  {
    name: 'reasoning_content',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'OPTIONAL',
    field_id: PARQUET_FIELD_IDS.reasoning_content,
  },
  {
    name: 'tool_calls_json',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'OPTIONAL',
    field_id: PARQUET_FIELD_IDS.tool_calls_json,
  },
  {
    name: 'files_json',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'REQUIRED',
    field_id: PARQUET_FIELD_IDS.files_json,
  },
  {
    name: 'source_url',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'REQUIRED',
    field_id: PARQUET_FIELD_IDS.source_url,
  },
  {
    name: 'created_at',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'REQUIRED',
    field_id: PARQUET_FIELD_IDS.created_at,
  },
  {
    name: 'secrets_redacted',
    type: 'INT32',
    repetition_type: 'REQUIRED',
    field_id: PARQUET_FIELD_IDS.secrets_redacted,
  },
  {
    name: 'metadata_json',
    type: 'BYTE_ARRAY',
    converted_type: 'UTF8',
    logical_type: { type: 'STRING' },
    repetition_type: 'OPTIONAL',
    field_id: PARQUET_FIELD_IDS.metadata_json,
  },
];

const casToolCallSchema: z.ZodType<CasExternalizableToolCall> = z
  .strictObject({
    id: z.string().optional(),
    name: z.string().min(1),
    arguments: z.string().optional(),
    outputSummary: z.string().optional(),
  })
  .transform((parsed): CasExternalizableToolCall => ({
    ...(parsed.id === undefined ? {} : { id: parsed.id }),
    name: parsed.name,
    ...(parsed.arguments === undefined ? {} : { arguments: parsed.arguments }),
    ...(parsed.outputSummary === undefined ? {} : { outputSummary: parsed.outputSummary }),
  }));

const toolCallsArraySchema = z.array(casToolCallSchema);
const filesArraySchema = z.array(z.string());

/** One source-agnostic record row stored in a Factory Zstd Parquet archive pack. */
export interface ArchiveParquetRecord {
  readonly tenantId: string;
  readonly contentKind: ArchiveContentKind;
  readonly provider: string;
  readonly repo?: string;
  readonly sourceId: string;
  readonly recordIdx: number;
  readonly role?: string;
  readonly actor?: string;
  readonly modelId?: string;
  readonly content: string;
  readonly reasoningContent?: string;
  readonly toolCalls?: readonly CasExternalizableToolCall[];
  readonly files: readonly string[];
  readonly sourceUrl: string;
  readonly createdAt: string;
  readonly secretsRedacted: number;
  readonly metadata?: JsonObject;
}

/** Options accepted by `encodeParquetPack` and `buildParquetPackManifest`. */
export interface EncodeParquetPackOptions {
  readonly packId?: string;
  readonly contentKind?: ArchiveContentKind;
  readonly provider?: string;
  readonly createdAt?: string;
  readonly compressionLevel?: number;
  readonly maxRowsPerRowGroup?: number;
  readonly maxRowGroupBytes?: number;
  readonly pageSize?: number;
  readonly statisticsTruncateLength?: number;
  readonly itemMetadataByKey?: ReadonlyMap<string, JsonObject>;
}

/** Result returned by `encodeParquetPack`. */
export interface EncodedParquetPack {
  readonly buffer: Uint8Array;
  readonly byteLength: number;
  readonly sha256: string;
  readonly rowGroupCount: number;
  readonly footerOffset: number;
  readonly footerLength: number;
  readonly itemCount: number;
  readonly recordCount: number;
  readonly manifest: ParquetPackManifest;
  readonly metadata: FileMetaData;
}

/** Range-read telemetry emitted by `createObjectStoreAsyncBuffer`. */
export interface ParquetRangeReadEvent {
  readonly offset: number;
  readonly length: number;
}

/** Options accepted by `createObjectStoreAsyncBuffer`. */
export interface ObjectStoreAsyncBufferOptions {
  readonly store: Pick<ArchiveObjectStore, 'getObjectRange'>;
  readonly tenantId: string;
  readonly objectKey: string;
  readonly byteLength: number;
  readonly maxRangeBytes?: number;
  readonly signal?: AbortSignal;
  readonly onRangeRead?: (event: ParquetRangeReadEvent) => void;
}

/** Options accepted by `readParquetPackRecords`. */
export interface ReadParquetPackRecordsOptions {
  readonly file: AsyncBuffer;
  readonly metadata?: FileMetaData;
  readonly footerLength?: number;
  readonly contentKind?: ArchiveContentKind;
  readonly provider?: string;
  readonly sourceId?: string;
  readonly repo?: string;
  readonly rowStart?: number;
  readonly rowEnd?: number;
  readonly maxPageDecompressBytes?: number;
  readonly maxCumulativeDecompressBytes?: number;
  readonly useBloomFilters?: boolean;
  readonly usePageIndex?: boolean;
  readonly useOffsetIndex?: boolean;
}

/** Decoded Parquet archive pack returned by `decodeParquetPackFromBuffer`. */
export interface DecodedParquetPack {
  readonly metadata: FileMetaData;
  readonly manifest: ParquetPackManifest | null;
  readonly footerOffset: number;
  readonly footerLength: number;
  readonly records: readonly ArchiveParquetRecord[];
}

const rawParquetRowSchema = z.object({
  tenant_id: z.string().min(1),
  content_kind: archiveContentKindSchema,
  provider: archiveProviderSchema,
  repo: z.string().nullable().optional(),
  source_id: z.string().min(1),
  record_idx: z.number().int().min(0),
  role: z.string().nullable().optional(),
  actor: z.string().nullable().optional(),
  model_id: z.string().nullable().optional(),
  content: z.string(),
  reasoning_content: z.string().nullable().optional(),
  tool_calls_json: z.string().nullable().optional(),
  files_json: z.string(),
  source_url: z.string(),
  created_at: z.string(),
  secrets_redacted: z.number().int().min(0),
  metadata_json: z.string().nullable().optional(),
});

/** Compressor callback map compatible with `hyparquet-writer` `parquetWriteBuffer`. */
export type ParquetWriteCompressors = {
  [K in CompressionCodec]?: (input: Uint8Array) => Uint8Array;
};

/** Creates a native `node:zlib` Zstd compressor map compatible with `hyparquet-writer`. */
export function createParquetZstdWriteCompressors(
  level: number = DEFAULT_PARQUET_ZSTD_LEVEL,
): ParquetWriteCompressors {
  const validLevel = validateZstdLevel(level, DEFAULT_PARQUET_ZSTD_LEVEL);
  return {
    ZSTD: (input: Uint8Array): Uint8Array => zstdCompressBytes(input, validLevel),
  };
}

function rejectUnsupportedCodec(codec: string): () => Uint8Array {
  return (): Uint8Array => {
    throw new PermanentFactoryError(
      `Unsupported Parquet compression codec '${codec}'; only ZSTD and UNCOMPRESSED are permitted`,
    );
  };
}

/**
 * Creates a zip-bomb-safe native `node:zlib` Zstd decompressor map compatible with `hyparquet`.
 * Enforces both per-page `maxPageDecompressBytes` AND cumulative `maxCumulativeDecompressBytes`
 * across all decompressed pages in a single read operation, rejecting size mismatches.
 */
export function createParquetZstdReadCompressors(
  maxPageDecompressBytes: number = DEFAULT_PARQUET_MAX_PAGE_DECOMPRESS_BYTES,
  maxCumulativeDecompressBytes: number = MAX_PARQUET_CUMULATIVE_DECOMPRESSED_BYTES,
): ReadCompressors {
  if (!Number.isSafeInteger(maxPageDecompressBytes) || maxPageDecompressBytes <= 0) {
    throw new PermanentFactoryError(
      `Invalid maxPageDecompressBytes: ${String(maxPageDecompressBytes)}`,
    );
  }
  if (!Number.isSafeInteger(maxCumulativeDecompressBytes) || maxCumulativeDecompressBytes <= 0) {
    throw new PermanentFactoryError(
      `Invalid maxCumulativeDecompressBytes: ${String(maxCumulativeDecompressBytes)}`,
    );
  }

  let totalDecompressedBytes = 0;

  return {
    SNAPPY: rejectUnsupportedCodec('SNAPPY'),
    GZIP: rejectUnsupportedCodec('GZIP'),
    LZO: rejectUnsupportedCodec('LZO'),
    BROTLI: rejectUnsupportedCodec('BROTLI'),
    LZ4: rejectUnsupportedCodec('LZ4'),
    LZ4_RAW: rejectUnsupportedCodec('LZ4_RAW'),
    ZSTD: (input: Uint8Array, outputLength: number): Uint8Array => {
      if (!Number.isSafeInteger(outputLength) || outputLength < 0) {
        throw new PermanentFactoryError(
          `Invalid Parquet Zstd page outputLength: ${String(outputLength)}`,
        );
      }
      if (outputLength > maxPageDecompressBytes) {
        throw new PermanentFactoryError(
          `Parquet Zstd page uncompressed size (${outputLength} bytes) exceeds maxOutputLength cap (${maxPageDecompressBytes} bytes)`,
        );
      }
      if (totalDecompressedBytes + outputLength > maxCumulativeDecompressBytes) {
        throw new PermanentFactoryError(
          `Parquet cumulative decompressed size (${totalDecompressedBytes + outputLength} bytes) exceeds budget (${maxCumulativeDecompressBytes} bytes)`,
        );
      }
      const decompressed = zstdDecompressBytes(
        input,
        Math.min(outputLength, maxPageDecompressBytes),
        'Parquet Zstd page',
      );
      if (decompressed.byteLength !== outputLength) {
        throw new PermanentFactoryError(
          `Parquet Zstd page decompressed size mismatch: expected ${outputLength} bytes, got ${decompressed.byteLength}`,
        );
      }
      totalDecompressedBytes += decompressed.byteLength;
      return decompressed;
    },
  };
}

function estimateRecordByteSize(record: ArchiveParquetRecord): number {
  let total =
    Buffer.byteLength(record.tenantId, 'utf8') +
    Buffer.byteLength(record.contentKind, 'utf8') +
    Buffer.byteLength(record.provider, 'utf8') +
    Buffer.byteLength(record.repo ?? '', 'utf8') +
    Buffer.byteLength(record.sourceId, 'utf8') +
    Buffer.byteLength(record.role ?? '', 'utf8') +
    Buffer.byteLength(record.actor ?? '', 'utf8') +
    Buffer.byteLength(record.modelId ?? '', 'utf8') +
    Buffer.byteLength(record.content, 'utf8') +
    Buffer.byteLength(record.reasoningContent ?? '', 'utf8') +
    Buffer.byteLength(record.sourceUrl, 'utf8') +
    Buffer.byteLength(record.createdAt, 'utf8') +
    64;
  if (record.toolCalls !== undefined) {
    total += Buffer.byteLength(JSON.stringify(record.toolCalls), 'utf8');
  }
  if (record.files.length > 0) {
    total += Buffer.byteLength(JSON.stringify(record.files), 'utf8');
  }
  if (record.metadata !== undefined) {
    total += Buffer.byteLength(JSON.stringify(record.metadata), 'utf8');
  }
  return total;
}

function collectBlobRefsFromRecord(record: ArchiveParquetRecord, out: Set<string>): void {
  if (isBlobRef(record.content)) {
    out.add(record.content);
  }
  if (record.reasoningContent !== undefined && isBlobRef(record.reasoningContent)) {
    out.add(record.reasoningContent);
  }
  if (record.toolCalls !== undefined) {
    for (const tc of record.toolCalls) {
      if (tc.arguments !== undefined && isBlobRef(tc.arguments)) {
        out.add(tc.arguments);
      }
      if (tc.outputSummary !== undefined && isBlobRef(tc.outputSummary)) {
        out.add(tc.outputSummary);
      }
    }
  }
}

const MAX_INT32 = 0x7fff_ffff;

function computeManifestItemMetrics(itemRecords: readonly ArchiveParquetRecord[]): {
  readonly itemSha256: string;
  readonly uncompressedBytes: number;
  readonly blobRefs: readonly string[];
} {
  const blobRefSet = new Set<string>();
  let uncompressedBytes = 0;
  const hashParts: string[] = [];
  for (const rec of itemRecords) {
    collectBlobRefsFromRecord(rec, blobRefSet);
    const serialized = JSON.stringify({
      recordIdx: rec.recordIdx,
      role: rec.role ?? null,
      actor: rec.actor ?? null,
      modelId: rec.modelId ?? null,
      content: rec.content,
      reasoningContent: rec.reasoningContent ?? null,
      toolCalls: rec.toolCalls ?? null,
      files: rec.files,
      sourceUrl: rec.sourceUrl,
      createdAt: rec.createdAt,
      secretsRedacted: rec.secretsRedacted,
    });
    uncompressedBytes += Buffer.byteLength(serialized, 'utf8');
    hashParts.push(serialized);
  }
  return {
    itemSha256: sha256Hex(hashParts.join('\n')),
    uncompressedBytes,
    blobRefs: [...blobRefSet].toSorted(),
  };
}

function compareStringsCodeUnit(left: string, right: string): number {
  if (left < right) {
    return -1;
  }
  if (left > right) {
    return 1;
  }
  return 0;
}

function compareArchiveRecords(left: ArchiveParquetRecord, right: ArchiveParquetRecord): number {
  const repoCmp = compareStringsCodeUnit(left.repo ?? '', right.repo ?? '');
  if (repoCmp !== 0) {
    return repoCmp;
  }
  const kindCmp = compareStringsCodeUnit(left.contentKind, right.contentKind);
  if (kindCmp !== 0) {
    return kindCmp;
  }
  const providerCmp = compareStringsCodeUnit(left.provider, right.provider);
  if (providerCmp !== 0) {
    return providerCmp;
  }
  const sourceCmp = compareStringsCodeUnit(left.sourceId, right.sourceId);
  if (sourceCmp !== 0) {
    return sourceCmp;
  }
  return left.recordIdx - right.recordIdx;
}

function toExactArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/** Extracts validated Parquet footer byte offset and length from a Parquet file tail. */
export function extractParquetFooterBounds(
  fileBytes: Uint8Array,
): { readonly footerOffset: number; readonly footerLength: number } {
  if (fileBytes.byteLength < PARQUET_MIN_FILE_BYTES) {
    throw new PermanentFactoryError(
      `Invalid Parquet buffer: length ${fileBytes.byteLength} is smaller than minimum ${PARQUET_MIN_FILE_BYTES} bytes`,
    );
  }
  const view = new DataView(fileBytes.buffer, fileBytes.byteOffset, fileBytes.byteLength);
  const headMagic = view.getUint32(0, true);
  const tailMagic = view.getUint32(fileBytes.byteLength - PARQUET_MAGIC_BYTES, true);
  const expectedMagic = 0x31524150; // 'PAR1' LE
  if (headMagic !== expectedMagic || tailMagic !== expectedMagic) {
    throw new PermanentFactoryError('Invalid Parquet buffer: missing PAR1 header/footer magic');
  }
  const footerMetaLength = view.getUint32(
    fileBytes.byteLength - PARQUET_MAGIC_BYTES - PARQUET_FOOTER_LEN_BYTES,
    true,
  );
  const totalFooterLength = footerMetaLength + PARQUET_FOOTER_LEN_BYTES + PARQUET_MAGIC_BYTES;
  const footerOffset = fileBytes.byteLength - totalFooterLength;
  if (footerOffset < PARQUET_MAGIC_BYTES) {
    throw new PermanentFactoryError(
      `Invalid Parquet footer length ${footerMetaLength} for ${fileBytes.byteLength}-byte file`,
    );
  }
  return {
    footerOffset,
    footerLength: totalFooterLength,
  };
}

/** Canonical 4-tuple archive item identity key matching Postgres unique keys. */
export function buildArchiveItemKey(
  repo: string | undefined,
  contentKind: ArchiveContentKind,
  provider: string,
  sourceId: string,
): string {
  const normalizedRepo = repo?.trim().toLowerCase() ?? '';
  return `${normalizedRepo}\0${contentKind}\0${provider}\0${sourceId}`;
}

/** Canonical 5-tuple archive record key including `recordIdx` (used for taint tracking). */
export function buildArchiveRecordKey(
  repo: string | undefined,
  contentKind: ArchiveContentKind,
  provider: string,
  sourceId: string,
  recordIdx: number,
): string {
  return `${buildArchiveItemKey(repo, contentKind, provider, sourceId)}\0${recordIdx}`;
}

/**
 * Computes bounded row-group sizes (`number[]`) over canonically ordered
 * `(repo, contentKind, provider, sourceId, recordIdx)` records so small/medium items stay contiguous
 * inside a SINGLE row group while large items or batches are bounded by `maxRowsPerRowGroup` and
 * `maxRowGroupBytes`.
 */
interface PlannedItemLocation {
  readonly repo?: string;
  readonly sourceId: string;
  readonly rowGroupIndex: number;
  readonly rowStart: number;
  readonly rowCount: number;
}

function planBoundedRowGroups(
  sortedRecords: readonly ArchiveParquetRecord[],
  maxRowsPerRowGroup: number,
  maxRowGroupBytes: number,
): {
  readonly rowGroupSizes: readonly number[];
  readonly itemLocations: readonly PlannedItemLocation[];
} {
  interface SourceSlice {
    readonly repo?: string;
    readonly sourceId: string;
    readonly rowStart: number;
    readonly rowCount: number;
    readonly approxBytes: number;
  }

  const slices: SourceSlice[] = [];
  let cursor = 0;
  while (cursor < sortedRecords.length) {
    const first = sortedRecords[cursor];
    if (first === undefined) {
      break;
    }
    const sliceRepo = first.repo;
    const sliceContentKind = first.contentKind;
    const sliceProvider = first.provider;
    const sliceSourceId = first.sourceId;
    let end = cursor + 1;
    let approxBytes = estimateRecordByteSize(first);
    while (end < sortedRecords.length) {
      const next = sortedRecords[end];
      if (next === undefined) {
        break;
      }
      if (
        next.repo !== sliceRepo ||
        next.contentKind !== sliceContentKind ||
        next.provider !== sliceProvider ||
        next.sourceId !== sliceSourceId
      ) {
        break;
      }
      approxBytes += estimateRecordByteSize(next);
      end += 1;
    }
    slices.push({
      ...(sliceRepo === undefined ? {} : { repo: sliceRepo }),
      sourceId: sliceSourceId,
      rowStart: cursor,
      rowCount: end - cursor,
      approxBytes,
    });
    cursor = end;
  }

  const rowGroupSizes: number[] = [];
  const itemLocations: PlannedItemLocation[] = [];

  let currentGroupRows = 0;
  let currentGroupBytes = 0;

  const flushGroup = (): void => {
    if (currentGroupRows > 0) {
      rowGroupSizes.push(currentGroupRows);
      currentGroupRows = 0;
      currentGroupBytes = 0;
    }
  };

  for (const slice of slices) {
    // Oversized single item: flush current group, then split this item into bounded row groups.
    if (slice.rowCount > maxRowsPerRowGroup || slice.approxBytes > maxRowGroupBytes) {
      flushGroup();
      const firstGroupIndex = rowGroupSizes.length;
      itemLocations.push({
        ...(slice.repo === undefined ? {} : { repo: slice.repo }),
        sourceId: slice.sourceId,
        rowGroupIndex: firstGroupIndex,
        rowStart: slice.rowStart,
        rowCount: slice.rowCount,
      });

      let localOffset = 0;
      while (localOffset < slice.rowCount) {
        let groupRows = 0;
        let groupBytes = 0;
        while (localOffset + groupRows < slice.rowCount && groupRows < maxRowsPerRowGroup) {
          const rec = sortedRecords[slice.rowStart + localOffset + groupRows];
          if (rec === undefined) {
            break;
          }
          const recBytes = estimateRecordByteSize(rec);
          if (groupRows > 0 && groupBytes + recBytes > maxRowGroupBytes) {
            break;
          }
          groupRows += 1;
          groupBytes += recBytes;
        }
        rowGroupSizes.push(Math.max(1, groupRows));
        localOffset += Math.max(1, groupRows);
      }
      continue;
    }

    // Normal item: keep intact in one row group; start a new group if adding would exceed bounds.
    if (
      currentGroupRows > 0 &&
      (currentGroupRows + slice.rowCount > maxRowsPerRowGroup ||
        currentGroupBytes + slice.approxBytes > maxRowGroupBytes)
    ) {
      flushGroup();
    }

    const assignedGroupIndex = rowGroupSizes.length;
    itemLocations.push({
      ...(slice.repo === undefined ? {} : { repo: slice.repo }),
      sourceId: slice.sourceId,
      rowGroupIndex: assignedGroupIndex,
      rowStart: slice.rowStart,
      rowCount: slice.rowCount,
    });
    currentGroupRows += slice.rowCount;
    currentGroupBytes += slice.approxBytes;
  }

  flushGroup();

  return { rowGroupSizes, itemLocations };
}

function normalizeAndSortParquetRecords(
  records: readonly ArchiveParquetRecord[],
): readonly ArchiveParquetRecord[] {
  const firstRecord = records[0];
  if (firstRecord === undefined) {
    throw new PermanentFactoryError('Cannot encode an empty Parquet archive pack');
  }
  const canonicalTenant = validateTenantIdForArchive(firstRecord.tenantId);

  const normalizedRecords: ArchiveParquetRecord[] = records.map((rec): ArchiveParquetRecord => {
    const recTenant = validateTenantIdForArchive(rec.tenantId);
    if (recTenant !== canonicalTenant) {
      throw new PermanentFactoryError(
        `Parquet archive pack cannot mix tenants ('${canonicalTenant}' vs '${recTenant}')`,
      );
    }
    const parsedKind = archiveContentKindSchema.safeParse(rec.contentKind);
    if (!parsedKind.success) {
      throw new PermanentFactoryError(
        `Unsupported archive contentKind: '${String(rec.contentKind)}'`,
      );
    }
    const parsedProvider = archiveProviderSchema.safeParse(rec.provider);
    if (!parsedProvider.success) {
      throw new PermanentFactoryError(
        `Invalid archive provider slug: '${String(rec.provider)}'`,
      );
    }
    const trimmedSourceId = rec.sourceId.trim();
    if (trimmedSourceId.length === 0) {
      throw new PermanentFactoryError('ArchiveParquetRecord.sourceId must be non-empty');
    }
    if (!Number.isSafeInteger(rec.recordIdx) || rec.recordIdx < 0 || rec.recordIdx > MAX_INT32) {
      throw new PermanentFactoryError(
        `Invalid ArchiveParquetRecord.recordIdx: ${String(rec.recordIdx)}`,
      );
    }
    if (
      !Number.isSafeInteger(rec.secretsRedacted) ||
      rec.secretsRedacted < 0 ||
      rec.secretsRedacted > MAX_INT32
    ) {
      throw new PermanentFactoryError(
        `Invalid ArchiveParquetRecord.secretsRedacted: ${String(rec.secretsRedacted)}`,
      );
    }
    const normalizedRepo = rec.repo?.trim().toLowerCase();
    return {
      ...rec,
      tenantId: canonicalTenant,
      contentKind: parsedKind.data,
      provider: parsedProvider.data,
      sourceId: trimmedSourceId,
      ...(normalizedRepo !== undefined && normalizedRepo.length > 0
        ? { repo: normalizedRepo }
        : {}),
    };
  });

  return normalizedRecords.toSorted(compareArchiveRecords);
}

function prepareParquetPackPlan(
  records: readonly ArchiveParquetRecord[],
  options?: EncodeParquetPackOptions,
): {
  readonly sortedRecords: readonly ArchiveParquetRecord[];
  readonly rowGroupSizes: readonly number[];
  readonly manifest: ParquetPackManifest;
  readonly packContentKind: ArchiveContentKind;
  readonly packProvider: string;
  readonly createdAt: string;
} {
  if (records.length === 0) {
    throw new PermanentFactoryError('Cannot encode an empty Parquet archive pack');
  }
  const maxRowsPerRowGroup = options?.maxRowsPerRowGroup ?? DEFAULT_PARQUET_MAX_ROWS_PER_GROUP;
  const maxRowGroupBytes = options?.maxRowGroupBytes ?? DEFAULT_PARQUET_MAX_ROW_GROUP_BYTES;
  if (!Number.isSafeInteger(maxRowsPerRowGroup) || maxRowsPerRowGroup < 1) {
    throw new PermanentFactoryError(`Invalid maxRowsPerRowGroup: ${String(maxRowsPerRowGroup)}`);
  }
  if (!Number.isSafeInteger(maxRowGroupBytes) || maxRowGroupBytes < 1024) {
    throw new PermanentFactoryError(`Invalid maxRowGroupBytes: ${String(maxRowGroupBytes)}`);
  }

  const sortedRecords = normalizeAndSortParquetRecords(records);
  const { rowGroupSizes, itemLocations } = planBoundedRowGroups(
    sortedRecords,
    maxRowsPerRowGroup,
    maxRowGroupBytes,
  );
  const assembled = assembleParquetPackManifest(
    sortedRecords,
    rowGroupSizes,
    itemLocations,
    options,
  );
  return {
    sortedRecords,
    rowGroupSizes,
    ...assembled,
  };
}

/**
 * Pure manifest builder deriving the canonical `ParquetPackManifest` without running Parquet
 * column encoding or Zstd compression (used during crash recovery when a client omitted metadata).
 */
export function buildParquetPackManifest(
  records: readonly ArchiveParquetRecord[],
  options?: EncodeParquetPackOptions,
): ParquetPackManifest {
  return prepareParquetPackPlan(records, options).manifest;
}

function assembleParquetPackManifest(
  sortedRecords: readonly ArchiveParquetRecord[],
  rowGroupSizes: readonly number[],
  itemLocations: readonly PlannedItemLocation[],
  options?: EncodeParquetPackOptions,
): {
  readonly manifest: ParquetPackManifest;
  readonly packContentKind: ArchiveContentKind;
  readonly packProvider: string;
  readonly createdAt: string;
} {
  const manifestItems: ParquetPackManifestItem[] = [];
  for (const loc of itemLocations) {
    const itemRecords = sortedRecords.slice(loc.rowStart, loc.rowStart + loc.rowCount);
    const sample = itemRecords[0];
    if (sample === undefined) {
      continue;
    }
    const { itemSha256, uncompressedBytes, blobRefs } = computeManifestItemMetrics(itemRecords);
    const extraMeta = options?.itemMetadataByKey?.get(
      buildArchiveItemKey(loc.repo, sample.contentKind, sample.provider, sample.sourceId),
    );

    manifestItems.push({
      sourceId: sample.sourceId,
      contentKind: sample.contentKind,
      provider: sample.provider,
      ...(loc.repo === undefined ? {} : { repo: loc.repo }),
      rowGroupIndex: loc.rowGroupIndex,
      rowStart: loc.rowStart,
      rowCount: loc.rowCount,
      itemSha256,
      uncompressedBytes,
      blobRefs,
      ...(extraMeta === undefined ? {} : { metadata: extraMeta }),
    });
  }

  const createdAt = options?.createdAt ?? new Date().toISOString();
  const packContentKind =
    options?.contentKind ?? sortedRecords[0]?.contentKind ?? DEFAULT_ARCHIVE_CONTENT_KIND;
  const packProvider =
    options?.provider ?? sortedRecords[0]?.provider ?? DEFAULT_ARCHIVE_PROVIDER;
  const manifest: ParquetPackManifest = {
    format: PARQUET_PACK_FORMAT,
    ...(options?.packId === undefined ? {} : { packId: options.packId }),
    contentKind: packContentKind,
    provider: packProvider,
    createdAt,
    compressionCodec: 'zstd',
    rowGroupCount: rowGroupSizes.length,
    itemCount: manifestItems.length,
    recordCount: sortedRecords.length,
    items: manifestItems,
  };
  return { manifest, packContentKind, packProvider, createdAt };
}

/**
 * Encodes source-agnostic records into a standard Zstd-compressed Apache Parquet archive pack
 * ordered by `(repo, content_kind, provider, source_id, record_idx)` with bounded row groups, Iceberg `field_id`s,
 * split-block Bloom filters on `source_id` & `repo`, min/max statistics, and page/offset indexes.
 */
export function encodeParquetPack(
  records: readonly ArchiveParquetRecord[],
  options?: EncodeParquetPackOptions,
): EncodedParquetPack {
  const pageSize = options?.pageSize ?? DEFAULT_PARQUET_PAGE_SIZE_BYTES;
  const statisticsTruncateLength =
    options?.statisticsTruncateLength ?? DEFAULT_PARQUET_STATISTICS_TRUNCATE_LENGTH;

  const { sortedRecords, rowGroupSizes, manifest, packContentKind, packProvider, createdAt } =
    prepareParquetPackPlan(records, options);

  // Transpose sorted rows into Parquet columns matching ARCHIVE_PARQUET_SCHEMA order.
  const tenantIds: string[] = [];
  const contentKinds: string[] = [];
  const providers: string[] = [];
  const repos: (string | null)[] = [];
  const sourceIds: string[] = [];
  const recordIdxs = new Int32Array(sortedRecords.length);
  const roles: (string | null)[] = [];
  const actors: (string | null)[] = [];
  const modelIds: (string | null)[] = [];
  const contents: string[] = [];
  const reasoningContents: (string | null)[] = [];
  const toolCallsJsons: (string | null)[] = [];
  const filesJsons: string[] = [];
  const sourceUrls: string[] = [];
  const createdAts: string[] = [];
  const secretsRedacted = new Int32Array(sortedRecords.length);
  const metadataJsons: (string | null)[] = [];

  for (let i = 0; i < sortedRecords.length; i += 1) {
    const rec = sortedRecords[i];
    if (rec === undefined) {
      continue;
    }
    tenantIds.push(rec.tenantId);
    contentKinds.push(rec.contentKind);
    providers.push(rec.provider);
    repos.push(rec.repo ?? null);
    sourceIds.push(rec.sourceId);
    recordIdxs[i] = rec.recordIdx;
    roles.push(rec.role ?? null);
    actors.push(rec.actor ?? null);
    modelIds.push(rec.modelId ?? null);
    contents.push(rec.content);
    reasoningContents.push(rec.reasoningContent ?? null);
    toolCallsJsons.push(rec.toolCalls === undefined ? null : JSON.stringify(rec.toolCalls));
    filesJsons.push(JSON.stringify(rec.files));
    sourceUrls.push(rec.sourceUrl);
    createdAts.push(rec.createdAt);
    secretsRedacted[i] = rec.secretsRedacted;
    metadataJsons.push(rec.metadata === undefined ? null : JSON.stringify(rec.metadata));
  }

  const columnData: ColumnSource[] = [
    { name: 'tenant_id', data: tenantIds },
    { name: 'content_kind', data: contentKinds },
    { name: 'provider', data: providers },
    { name: 'repo', data: repos, bloomFilter: true },
    { name: 'source_id', data: sourceIds, bloomFilter: true },
    { name: 'record_idx', data: recordIdxs },
    { name: 'role', data: roles },
    { name: 'actor', data: actors },
    { name: 'model_id', data: modelIds },
    { name: 'content', data: contents },
    { name: 'reasoning_content', data: reasoningContents },
    { name: 'tool_calls_json', data: toolCallsJsons },
    { name: 'files_json', data: filesJsons },
    { name: 'source_url', data: sourceUrls },
    { name: 'created_at', data: createdAts },
    { name: 'secrets_redacted', data: secretsRedacted },
    { name: 'metadata_json', data: metadataJsons },
  ];

  const kvMetadata: KeyValue[] = [
    { key: PARQUET_KV_FORMAT, value: PARQUET_PACK_FORMAT },
    ...(options?.packId === undefined ? [] : [{ key: PARQUET_KV_PACK_ID, value: options.packId }]),
    { key: PARQUET_KV_CONTENT_KIND, value: packContentKind },
    { key: PARQUET_KV_PROVIDER, value: packProvider },
    { key: PARQUET_KV_CREATED_AT, value: createdAt },
    { key: PARQUET_KV_MANIFEST, value: JSON.stringify(manifest) },
  ];

  const arrayBuffer = parquetWriteBuffer({
    schema: [...ARCHIVE_PARQUET_SCHEMA],
    columnData,
    codec: 'ZSTD',
    compressors: createParquetZstdWriteCompressors(options?.compressionLevel),
    statistics: true,
    statisticsTruncateLength,
    columnIndex: 'always',
    offsetIndex: 'always',
    rowGroupSize: [...rowGroupSizes],
    pageSize,
    kvMetadata,
    createdBy: PARQUET_CREATED_BY,
  });

  const buffer = new Uint8Array(arrayBuffer);
  if (buffer.byteLength > MAX_PARQUET_PACK_BYTES) {
    throw new PermanentFactoryError(
      `Encoded Parquet pack (${buffer.byteLength} bytes) exceeds maximum allowed (${MAX_PARQUET_PACK_BYTES} bytes)`,
    );
  }
  const { footerOffset, footerLength } = extractParquetFooterBounds(buffer);
  const metadata = parquetMetadata(arrayBuffer);

  return {
    buffer,
    byteLength: buffer.byteLength,
    sha256: sha256Hex(buffer),
    rowGroupCount: metadata.row_groups.length,
    footerOffset,
    footerLength,
    itemCount: manifest.itemCount,
    recordCount: sortedRecords.length,
    manifest,
    metadata,
  };
}

/** Extracts and strictly validates the embedded `ParquetPackManifest` from Parquet `FileMetaData`. */
export function parseParquetPackManifestFromMetadata(
  metadata: FileMetaData,
): ParquetPackManifest | null {
  const entry = metadata.key_value_metadata?.find((kv) => kv.key === PARQUET_KV_MANIFEST);
  if (entry?.value === undefined || entry.value.trim().length === 0) {
    return null;
  }
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(entry.value);
  } catch (err) {
    throw new PermanentFactoryError('Corrupt JSON in Parquet kvMetadata manifest', { cause: err });
  }
  const validated = parquetPackManifestSchema.safeParse(parsedJson);
  if (!validated.success) {
    throw new PermanentFactoryError(
      `Invalid Parquet pack manifest: ${validated.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  return validated.data;
}

/**
 * Wraps an `ArchiveObjectStore` object into a `hyparquet` `AsyncBuffer` backed strictly by
 * tenant-isolated HTTP Range reads (`getObjectRange`).
 */
export function createObjectStoreAsyncBuffer(
  options: ObjectStoreAsyncBufferOptions,
): AsyncBuffer {
  const safeTenant = validateTenantIdForArchive(options.tenantId);
  const safeKey = validateTenantObjectKey(safeTenant, options.objectKey);
  if (!Number.isSafeInteger(options.byteLength) || options.byteLength < PARQUET_MIN_FILE_BYTES) {
    throw new PermanentFactoryError(
      `Invalid Parquet object byteLength (${String(options.byteLength)}) for '${safeKey}'`,
    );
  }
  const maxRangeBytes = options.maxRangeBytes ?? MAX_ARCHIVE_RANGE_BYTES;

  return {
    byteLength: options.byteLength,
    async slice(start: number, end?: number): Promise<ArrayBuffer> {
      const resolvedEnd = end === undefined ? options.byteLength : Math.min(end, options.byteLength);
      if (
        !Number.isSafeInteger(start) ||
        start < 0 ||
        !Number.isSafeInteger(resolvedEnd) ||
        resolvedEnd < start
      ) {
        throw new PermanentFactoryError(
          `Invalid Parquet slice range [${String(start)}, ${String(resolvedEnd)}) for '${safeKey}'`,
        );
      }
      const length = resolvedEnd - start;
      if (length === 0) {
        return new ArrayBuffer(0);
      }
      if (length > maxRangeBytes) {
        throw new PermanentFactoryError(
          `Parquet Range read (${length} bytes) exceeds maxRangeBytes (${maxRangeBytes} bytes)`,
        );
      }
      options.onRangeRead?.({ offset: start, length });
      const chunk = await options.store.getObjectRange(safeTenant, safeKey, {
        offset: start,
        length,
        ...(options.signal === undefined ? {} : { signal: options.signal }),
      });
      return toExactArrayBuffer(chunk);
    },
  };
}

/** Wraps an in-memory `Uint8Array` into a `hyparquet` `AsyncBuffer`. */
export function createBufferAsyncBuffer(bytes: Uint8Array): AsyncBuffer {
  const copy = toExactArrayBuffer(bytes);
  return {
    byteLength: copy.byteLength,
    slice(start: number, end?: number): ArrayBuffer {
      return copy.slice(start, end);
    },
  };
}

/**
 * Reads ONLY the Parquet tail footer metadata from an `AsyncBuffer` (e.g., R2 Range GET).
 * When `footerLength` is provided from the `archive_packs` catalog, `initialFetchSize` is set to
 * exact `footerLength` bytes so `hyparquet` fetches ONLY the tail footer in one minimal Range GET
 * instead of a default 512 KiB tail read.
 */
export async function readParquetPackMetadata(
  file: AsyncBuffer,
  options?: { readonly footerLength?: number },
): Promise<FileMetaData> {
  const initialFetchSize =
    options?.footerLength !== undefined &&
    Number.isSafeInteger(options.footerLength) &&
    options.footerLength >= PARQUET_MIN_FILE_BYTES
      ? options.footerLength
      : undefined;
  return parquetMetadataAsync(
    file,
    initialFetchSize === undefined ? undefined : { initialFetchSize },
  );
}

function parseDecodedParquetRow(rawRow: unknown): ArchiveParquetRecord {
  const parsed = rawParquetRowSchema.safeParse(rawRow);
  if (!parsed.success) {
    throw new PermanentFactoryError(
      `Invalid Parquet archive record row: ${parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`,
    );
  }
  const row = parsed.data;

  let files: readonly string[];
  try {
    const parsedFiles = filesArraySchema.safeParse(JSON.parse(row.files_json));
    if (!parsedFiles.success) {
      throw new PermanentFactoryError('Invalid files_json array in Parquet record');
    }
    files = parsedFiles.data;
  } catch (err) {
    if (err instanceof PermanentFactoryError) {
      throw err;
    }
    throw new PermanentFactoryError('Corrupt files_json in Parquet record', { cause: err });
  }

  let toolCalls: readonly CasExternalizableToolCall[] | undefined;
  if (row.tool_calls_json !== null && row.tool_calls_json !== undefined) {
    try {
      const parsedTools = toolCallsArraySchema.safeParse(JSON.parse(row.tool_calls_json));
      if (!parsedTools.success) {
        throw new PermanentFactoryError('Invalid tool_calls_json array in Parquet record');
      }
      toolCalls = parsedTools.data;
    } catch (err) {
      if (err instanceof PermanentFactoryError) {
        throw err;
      }
      throw new PermanentFactoryError('Corrupt tool_calls_json in Parquet record', { cause: err });
    }
  }

  let metadata: JsonObject | undefined;
  if (row.metadata_json !== null && row.metadata_json !== undefined) {
    try {
      const parsedMeta = jsonObjectSchema.safeParse(JSON.parse(row.metadata_json));
      if (!parsedMeta.success) {
        throw new PermanentFactoryError('Invalid metadata_json object in Parquet record');
      }
      metadata = parsedMeta.data;
    } catch (err) {
      if (err instanceof PermanentFactoryError) {
        throw err;
      }
      throw new PermanentFactoryError('Corrupt metadata_json in Parquet record', { cause: err });
    }
  }

  return {
    tenantId: row.tenant_id,
    contentKind: row.content_kind,
    provider: row.provider,
    ...(row.repo !== null && row.repo !== undefined && row.repo.length > 0 ? { repo: row.repo } : {}),
    sourceId: row.source_id,
    recordIdx: row.record_idx,
    ...(row.role !== null && row.role !== undefined ? { role: row.role } : {}),
    ...(row.actor !== null && row.actor !== undefined ? { actor: row.actor } : {}),
    ...(row.model_id !== null && row.model_id !== undefined ? { modelId: row.model_id } : {}),
    content: row.content,
    ...(row.reasoning_content !== null && row.reasoning_content !== undefined
      ? { reasoningContent: row.reasoning_content }
      : {}),
    ...(toolCalls === undefined ? {} : { toolCalls }),
    files,
    sourceUrl: row.source_url,
    createdAt: row.created_at,
    secretsRedacted: row.secrets_redacted,
    ...(metadata === undefined ? {} : { metadata }),
  };
}

/**
 * Reads Parquet archive records via bounded HTTP Range requests, pruning non-matching row groups
 * via exact `[rowStart, rowEnd)` offsets OR Bloom filters + min/max statistics + page/offset indexes.
 */
export async function readParquetPackRecords(
  options: ReadParquetPackRecordsOptions,
): Promise<readonly ArchiveParquetRecord[]> {
  let filter: ParquetQueryFilter | undefined;
  const clauses: ParquetQueryFilter[] = [];
  if (options.contentKind !== undefined) {
    clauses.push({ content_kind: { $eq: options.contentKind } });
  }
  if (options.provider !== undefined) {
    clauses.push({ provider: { $eq: options.provider } });
  }
  if (options.sourceId !== undefined) {
    clauses.push({ source_id: { $eq: options.sourceId } });
  }
  if (options.repo !== undefined) {
    clauses.push({ repo: { $eq: options.repo.trim().toLowerCase() } });
  }
  if (clauses.length === 1 && clauses[0] !== undefined) {
    filter = clauses[0];
  } else if (clauses.length > 1) {
    filter = { $and: clauses };
  }

  const resolvedMetadata =
    options.metadata !== undefined
      ? options.metadata
      : options.footerLength !== undefined
        ? await readParquetPackMetadata(options.file, { footerLength: options.footerLength })
        : undefined;

  const rows = await parquetReadObjects({
    file: options.file,
    ...(resolvedMetadata === undefined ? {} : { metadata: resolvedMetadata }),
    ...(filter === undefined ? {} : { filter }),
    ...(options.rowStart === undefined ? {} : { rowStart: options.rowStart }),
    ...(options.rowEnd === undefined ? {} : { rowEnd: options.rowEnd }),
    compressors: createParquetZstdReadCompressors(
      options.maxPageDecompressBytes,
      options.maxCumulativeDecompressBytes,
    ),
    useBloomFilters: options.useBloomFilters ?? true,
    usePageIndex: options.usePageIndex ?? true,
    useOffsetIndex: options.useOffsetIndex ?? true,
  });

  return rows.map((row): ArchiveParquetRecord => parseDecodedParquetRow(row));
}

/** Decodes and verifies a full Parquet archive pack buffer in memory (e.g., during Temporal ingest). */
export async function decodeParquetPackFromBuffer(
  bytes: Uint8Array,
  options?: {
    readonly maxPageDecompressBytes?: number;
    readonly maxCumulativeDecompressBytes?: number;
  },
): Promise<DecodedParquetPack> {
  if (bytes.byteLength > MAX_PARQUET_PACK_BYTES) {
    throw new PermanentFactoryError(
      `Parquet archive pack (${bytes.byteLength} bytes) exceeds maximum allowed (${MAX_PARQUET_PACK_BYTES} bytes)`,
    );
  }
  const { footerOffset, footerLength } = extractParquetFooterBounds(bytes);
  const asyncBuf = createBufferAsyncBuffer(bytes);
  const metadata = await readParquetPackMetadata(asyncBuf);
  const manifest = parseParquetPackManifestFromMetadata(metadata);
  const records = await readParquetPackRecords({
    file: asyncBuf,
    metadata,
    ...(options?.maxPageDecompressBytes === undefined
      ? {}
      : { maxPageDecompressBytes: options.maxPageDecompressBytes }),
    ...(options?.maxCumulativeDecompressBytes === undefined
      ? {}
      : { maxCumulativeDecompressBytes: options.maxCumulativeDecompressBytes }),
    useBloomFilters: false,
    usePageIndex: false,
    useOffsetIndex: true,
  });

  return {
    metadata,
    manifest,
    footerOffset,
    footerLength,
    records,
  };
}

/**
 * Cryptographically and structurally verifies that a decoded Parquet pack's embedded `manifest`
 * matches the actual decoded records and Parquet `FileMetaData.row_groups` (canonical ordering,
 * contiguous non-overlapping row ranges, exact `rowGroupIndex`, `repo`, `contentKind`, `provider`,
 * `sourceId`, `itemSha256`, `uncompressedBytes`, and `blobRefs`). Fails closed on any forged or drifted manifest.
 */
export function verifyParquetPackManifest(decoded: DecodedParquetPack): ParquetPackManifest {
  const manifest = decoded.manifest;
  if (manifest === null) {
    throw new PermanentFactoryError('Parquet archive pack is missing embedded manifest metadata');
  }
  const records = decoded.records;
  const rowGroups = decoded.metadata.row_groups;
  if (manifest.rowGroupCount !== rowGroups.length) {
    throw new PermanentFactoryError(
      `Parquet manifest rowGroupCount mismatch: manifest=${manifest.rowGroupCount}, file=${rowGroups.length}`,
    );
  }
  if (manifest.recordCount !== records.length) {
    throw new PermanentFactoryError(
      `Parquet manifest recordCount mismatch: manifest=${manifest.recordCount}, file=${records.length}`,
    );
  }
  if (manifest.itemCount !== manifest.items.length) {
    throw new PermanentFactoryError(
      `Parquet manifest itemCount mismatch: declared=${manifest.itemCount}, items=${manifest.items.length}`,
    );
  }

  // Verify canonical `(repo, contentKind, provider, sourceId, recordIdx)` sort order across all rows.
  for (let i = 1; i < records.length; i += 1) {
    const prev = records[i - 1];
    const curr = records[i];
    if (prev !== undefined && curr !== undefined && compareArchiveRecords(prev, curr) > 0) {
      throw new PermanentFactoryError(
        `Parquet archive pack rows are not canonically ordered by (repo, content_kind, provider, source_id, record_idx) at row ${i}`,
      );
    }
  }

  // Build cumulative row-group start/end table from Parquet `FileMetaData.row_groups`.
  const rowGroupBounds: Array<{ readonly start: number; readonly end: number }> = [];
  let rgRowCursor = 0;
  for (const rg of rowGroups) {
    const numRows = Number(rg.num_rows);
    if (!Number.isSafeInteger(numRows) || numRows < 0) {
      throw new PermanentFactoryError('Invalid Parquet row group num_rows');
    }
    rowGroupBounds.push({ start: rgRowCursor, end: rgRowCursor + numRows });
    rgRowCursor += numRows;
  }
  if (rgRowCursor !== records.length) {
    throw new PermanentFactoryError(
      `Parquet row-group row sum (${rgRowCursor}) does not match decoded record count (${records.length})`,
    );
  }

  const findRowGroupForRow = (rowIndex: number): number => {
    for (let idx = 0; idx < rowGroupBounds.length; idx += 1) {
      const bounds = rowGroupBounds[idx];
      if (bounds !== undefined && rowIndex >= bounds.start && rowIndex < bounds.end) {
        return idx;
      }
    }
    return -1;
  };

  let expectedRowCursor = 0;
  const seenItemKeys = new Set<string>();
  for (const item of manifest.items) {
    if (item.rowStart !== expectedRowCursor) {
      throw new PermanentFactoryError(
        `Parquet manifest item '${item.sourceId}' has non-contiguous rowStart=${item.rowStart} (expected ${expectedRowCursor})`,
      );
    }
    const rowEnd = item.rowStart + item.rowCount;
    if (rowEnd > records.length) {
      throw new PermanentFactoryError(
        `Parquet manifest item '${item.sourceId}' row slice [${item.rowStart}, ${rowEnd}) exceeds recordCount=${records.length}`,
      );
    }
    const actualRowGroupIndex = findRowGroupForRow(item.rowStart);
    if (actualRowGroupIndex !== item.rowGroupIndex) {
      throw new PermanentFactoryError(
        `Parquet manifest item '${item.sourceId}' rowGroupIndex mismatch: manifest=${item.rowGroupIndex}, actual=${actualRowGroupIndex}`,
      );
    }

    const slice = records.slice(item.rowStart, rowEnd);
    const normalizedItemRepo = item.repo?.trim().toLowerCase();
    const itemKey = buildArchiveItemKey(
      normalizedItemRepo,
      item.contentKind,
      item.provider,
      item.sourceId,
    );
    if (seenItemKeys.has(itemKey)) {
      throw new PermanentFactoryError(
        `Parquet manifest contains duplicate item entry for '${item.sourceId}' (${item.contentKind}:${item.provider})`,
      );
    }
    seenItemKeys.add(itemKey);

    for (const rec of slice) {
      const recRepo = rec.repo?.trim().toLowerCase();
      if (
        rec.sourceId !== item.sourceId ||
        rec.contentKind !== item.contentKind ||
        rec.provider !== item.provider ||
        (recRepo ?? undefined) !== (normalizedItemRepo ?? undefined)
      ) {
        throw new PermanentFactoryError(
          `Parquet manifest item '${item.sourceId}' does not match underlying record identity/repo at row ${item.rowStart}`,
        );
      }
    }

    const metrics = computeManifestItemMetrics(slice);
    if (metrics.itemSha256 !== item.itemSha256) {
      throw new PermanentFactoryError(
        `Parquet manifest item '${item.sourceId}' SHA-256 mismatch: manifest=${item.itemSha256}, computed=${metrics.itemSha256}`,
      );
    }
    if (metrics.uncompressedBytes !== item.uncompressedBytes) {
      throw new PermanentFactoryError(
        `Parquet manifest item '${item.sourceId}' uncompressedBytes mismatch: manifest=${item.uncompressedBytes}, computed=${metrics.uncompressedBytes}`,
      );
    }
    const sortedManifestRefs = [...item.blobRefs].toSorted();
    if (
      sortedManifestRefs.length !== metrics.blobRefs.length ||
      sortedManifestRefs.some((ref, idx) => ref !== metrics.blobRefs[idx])
    ) {
      throw new PermanentFactoryError(
        `Parquet manifest item '${item.sourceId}' blobRefs do not match underlying records`,
      );
    }

    expectedRowCursor = rowEnd;
  }

  if (expectedRowCursor !== records.length) {
    throw new PermanentFactoryError(
      `Parquet manifest covers ${expectedRowCursor} rows, leaving ${records.length - expectedRowCursor} unmanifested rows`,
    );
  }

  return manifest;
}

/**
 * Hydrates any `blob:sha256:<hex>` CAS references inside decoded `ArchiveParquetRecord`s using
 * `fetchBlob`, preserving exact record fields and enforcing SHA-256 + `maxOutputLength` checks.
 */
export async function hydrateParquetRecordsWithCas(
  records: readonly ArchiveParquetRecord[],
  fetchBlob: FetchCasBlobFn,
  options?: {
    readonly maxBlobBytes?: number;
    readonly allowedBlobRefs?: ReadonlySet<string>;
  },
): Promise<{
  readonly records: readonly ArchiveParquetRecord[];
  readonly hydratedBlobCount: number;
  readonly hydratedFieldCount: number;
}> {
  const hydrated = await hydrateBlobsInTurns(records, fetchBlob, options);
  return {
    records: hydrated.turns,
    hydratedBlobCount: hydrated.hydratedBlobCount,
    hydratedFieldCount: hydrated.hydratedFieldCount,
  };
}
