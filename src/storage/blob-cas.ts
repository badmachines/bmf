/**
 * @fileoverview Source-agnostic, tenant-scoped Content-Addressed Storage (CAS) helpers for
 * externalizing large text or binary/media payloads out of Parquet archive rows and hydrating them
 * with strict SHA-256 verification and bounded Zstd decompression.
 *
 * Compression policy (`compression: 'zstd' | 'none'`):
 *   - Compressible text/JSON/diff/log/code payloads default to Zstd -> `.zst`
 *   - Already-compressed binary/media formats (PNG/JPEG/WebP/AVIF/MP4/WebM/PDF/ZIP/GZIP/ZSTD/WASM)
 *     automatically skip Zstd (`compression: 'none'`) -> `.bin`
 *   - SHA-256 is ALWAYS computed and verified against the uncompressed bytes.
 */

import {
  ARCHIVE_BLOB_COMPRESSIONS,
  BLOB_REF_RE,
  type ArchiveBlobCompression,
} from '../domain/archive-schemas.js';
import { NotFoundFactoryError, PermanentFactoryError } from '../domain/errors.js';
import { isSha256Hex, sha256Hex } from '../domain/hash.js';
import { validateTenantIdForArchive, validateTenantObjectKey } from '../lib/archive-key-policy.js';
import {
  DEFAULT_ZSTD_LEVEL,
  validateZstdLevel,
  zstdCompressBytes,
  zstdDecompressBytes,
} from './zstd-codec.js';

export { ARCHIVE_BLOB_COMPRESSIONS, type ArchiveBlobCompression };

/** Default threshold above which inline text payloads are externalized to tenant CAS (64 KiB). */
export const DEFAULT_CAS_BLOB_THRESHOLD_BYTES = 64 * 1024;
/** Maximum allowed uncompressed byte length for a single CAS blob (32 MiB). */
export const DEFAULT_MAX_CAS_BLOB_BYTES = 32 * 1024 * 1024;
/** Default Zstd compression level for compressible CAS blobs. */
export const DEFAULT_CAS_COMPRESSION_LEVEL = DEFAULT_ZSTD_LEVEL;
/** Default MIME content type for text CAS blobs. */
export const DEFAULT_CAS_TEXT_CONTENT_TYPE = 'text/plain; charset=utf-8';
/** Default MIME content type for untyped binary CAS blobs. */
export const DEFAULT_CAS_BINARY_CONTENT_TYPE = 'application/octet-stream';
/** Canonical prefix for CAS blob references embedded in archived items/turns. */
export const BLOB_REF_PREFIX = 'blob:sha256:';

/** Compression selection input accepting `'auto'` MIME/extension detection or explicit mode. */
export type CasBlobCompressionPreference = 'auto' | ArchiveBlobCompression;

const YEAR_MONTH_RE = /^\d{4}-(?:0[1-9]|1[0-2])$/;
const SAFE_ID_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SAFE_EXTENSION_RE = /^[a-z0-9]{1,16}$/;

/** MIME types that are already compressed and MUST NOT be re-compressed with Zstd. */
const PRECOMPRESSED_MIME_TYPES: ReadonlySet<string> = new Set([
  'image/png',
  'image/jpeg',
  'image/jpg',
  'image/webp',
  'image/avif',
  'image/gif',
  'image/heic',
  'image/heif',
  'image/jxl',
  'video/mp4',
  'video/webm',
  'video/quicktime',
  'video/x-matroska',
  'audio/mpeg',
  'audio/mp4',
  'audio/ogg',
  'audio/opus',
  'audio/aac',
  'audio/flac',
  'audio/webm',
  'application/pdf',
  'application/zip',
  'application/x-zip-compressed',
  'application/gzip',
  'application/x-gzip',
  'application/zstd',
  'application/x-zstd',
  'application/wasm',
  'application/x-bzip2',
  'application/x-xz',
  'application/x-7z-compressed',
  'application/vnd.rar',
  'application/x-rar-compressed',
  'font/woff',
  'font/woff2',
]);

/** File extensions (lowercase, without leading dot) that are already compressed. */
const PRECOMPRESSED_EXTENSIONS: ReadonlySet<string> = new Set([
  'png',
  'jpg',
  'jpeg',
  'webp',
  'avif',
  'gif',
  'heic',
  'heif',
  'jxl',
  'mp4',
  'webm',
  'mov',
  'mkv',
  'mp3',
  'm4a',
  'ogg',
  'opus',
  'aac',
  'flac',
  'pdf',
  'zip',
  'gz',
  'gzip',
  'tgz',
  'zst',
  'zstd',
  'bz2',
  'xz',
  '7z',
  'rar',
  'wasm',
  'woff',
  'woff2',
]);

const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

/** Parsed canonical CAS blob reference (`blob:sha256:<64-lowercase-hex>`). */
export interface ParsedBlobRef {
  readonly algorithm: 'sha256';
  readonly sha256: string;
}

/** Single encoded content-addressed blob ready for object-store upload (`zstd` or raw `none`). */
export interface EncodedCasBlob {
  readonly sha256: string;
  readonly blobRef: string;
  readonly compression: ArchiveBlobCompression;
  readonly uncompressedBytes: number;
  readonly storedBytes: number;
  readonly storedPayload: Uint8Array;
  readonly contentType: string;
}

/** Options accepted by `encodeCasBlob`. */
export interface EncodeCasBlobOptions {
  readonly compression?: CasBlobCompressionPreference;
  readonly compressionLevel?: number;
  readonly contentType?: string;
  readonly fileName?: string;
  readonly maxBlobBytes?: number;
}

/** Options accepted by `decodeCasBlob`. */
export interface DecodeCasBlobOptions {
  readonly compression?: ArchiveBlobCompression;
  readonly maxOutputLength?: number;
}

/** Structural tool-call shape eligible for CAS externalization/hydration. */
export interface CasExternalizableToolCall {
  readonly id?: string;
  readonly name: string;
  readonly arguments?: string;
  readonly outputSummary?: string;
}

/** Structural turn shape eligible for CAS externalization/hydration. */
export interface CasExternalizableTurn {
  readonly content: string;
  readonly reasoningContent?: string;
  readonly toolCalls?: readonly CasExternalizableToolCall[];
}

/** Turn type with string payload fields updated in place after externalization or hydration. */
export type CasTransformedTurn<T extends CasExternalizableTurn> = Omit<
  T,
  'content' | 'reasoningContent' | 'toolCalls'
> & {
  readonly content: string;
  readonly reasoningContent?: string;
  readonly toolCalls?: readonly CasExternalizableToolCall[];
};

/** Options accepted by `externalizeLargeBlobsFromTurns`. */
export interface ExternalizeBlobsOptions {
  readonly compression?: CasBlobCompressionPreference;
  readonly compressionLevel?: number;
  readonly contentType?: string;
  readonly maxBlobBytes?: number;
}

/** Result returned by `externalizeLargeBlobsFromTurns`. */
export interface ExternalizeBlobsResult<T extends CasExternalizableTurn> {
  readonly turns: readonly CasTransformedTurn<T>[];
  readonly blobs: readonly EncodedCasBlob[];
  readonly blobRefs: readonly string[];
  readonly externalizedFieldCount: number;
  readonly externalizedBytes: number;
}

/** Loaded blob record returned by `FetchCasBlobFn` when specifying explicit compression metadata. */
export interface FetchedCasBlobPayload {
  readonly payload: Uint8Array;
  readonly compression: ArchiveBlobCompression;
}

/**
 * Async loader supplied to `hydrateBlobsInTurns`.
 * May return raw `.zst` `Uint8Array` (defaults to `compression: 'zstd'`) or an explicit
 * `{ payload, compression }` record when hydrating mixed compressed/raw blobs.
 */
export type FetchCasBlobFn = (
  sha256: string,
  blobRef: string,
) => Promise<Uint8Array | FetchedCasBlobPayload | null>;

/** Options accepted by `hydrateBlobsInTurns`. */
export interface HydrateBlobsOptions {
  readonly maxBlobBytes?: number;
  readonly allowedBlobRefs?: ReadonlySet<string>;
}

/** Result returned by `hydrateBlobsInTurns`. */
export interface HydrateBlobsResult<T extends CasExternalizableTurn> {
  readonly turns: readonly CasTransformedTurn<T>[];
  readonly hydratedBlobCount: number;
  readonly hydratedFieldCount: number;
}

/** Returns `true` iff `value` is a canonical 64-character lowercase SHA-256 hex digest. */
export function isValidSha256Hex(value: string): boolean {
  return isSha256Hex(value);
}

/** Returns `true` iff `value` matches the canonical `blob:sha256:<64-lowercase-hex>` format. */
export function isBlobRef(value: string): boolean {
  return BLOB_REF_RE.test(value);
}

/** Formats a canonical `blob:sha256:<64-lowercase-hex>` reference after validating `sha256`. */
export function formatBlobRef(sha256: string): string {
  if (!isSha256Hex(sha256)) {
    throw new PermanentFactoryError(`Invalid SHA-256 hex digest for blob ref: '${sha256}'`);
  }
  return `${BLOB_REF_PREFIX}${sha256}`;
}

/** Parses a canonical `blob:sha256:<64-lowercase-hex>` reference, returning `null` if not a ref. */
export function tryParseBlobRef(ref: string): ParsedBlobRef | null {
  const match = BLOB_REF_RE.exec(ref);
  if (match === null || match[1] === undefined) {
    return null;
  }
  return {
    algorithm: 'sha256',
    sha256: match[1],
  };
}

/** Strictly parses a canonical `blob:sha256:<64-lowercase-hex>` reference, throwing on mismatch. */
export function parseBlobRef(ref: string): ParsedBlobRef {
  const parsed = tryParseBlobRef(ref);
  if (parsed === null) {
    throw new PermanentFactoryError(`Invalid CAS blob reference: '${ref}'`);
  }
  return parsed;
}

function normalizeMimeEssence(contentType: string | undefined): string {
  if (contentType === undefined) {
    return '';
  }
  const semi = contentType.indexOf(';');
  const rawEssence = semi === -1 ? contentType : contentType.slice(0, semi);
  return rawEssence.trim().toLowerCase();
}

function extractFileExtension(fileName: string | undefined): string {
  if (fileName === undefined) {
    return '';
  }
  const trimmed = fileName.trim();
  const lastDot = trimmed.lastIndexOf('.');
  if (lastDot <= 0 || lastDot === trimmed.length - 1) {
    return '';
  }
  return trimmed.slice(lastDot + 1).toLowerCase();
}

/**
 * Returns `false` for already-compressed binary/media MIME types and file extensions
 * (PNG, JPEG, WebP, AVIF, MP4, WebM, PDF, ZIP, GZIP, ZSTD, WASM, etc.) so Zstd is skipped.
 */
export function shouldCompressCasBlob(contentType?: string, fileName?: string): boolean {
  const mime = normalizeMimeEssence(contentType);
  if (mime.length > 0 && PRECOMPRESSED_MIME_TYPES.has(mime)) {
    return false;
  }
  const ext = extractFileExtension(fileName);
  if (ext.length > 0 && PRECOMPRESSED_EXTENSIONS.has(ext)) {
    return false;
  }
  return true;
}

/** Resolves effective CAS blob compression (`'zstd' | 'none'`) from preference, MIME, and filename. */
export function resolveCasBlobCompression(options?: {
  readonly compression?: CasBlobCompressionPreference;
  readonly contentType?: string;
  readonly fileName?: string;
}): ArchiveBlobCompression {
  const pref = options?.compression ?? 'auto';
  if (pref === 'zstd' || pref === 'none') {
    return pref;
  }
  return shouldCompressCasBlob(options?.contentType, options?.fileName) ? 'zstd' : 'none';
}

/**
 * Builds a tenant-isolated CAS blob object key:
 *   - `compression === 'zstd'`: `tenants/<tenantId>/blobs/<sha256[0:2]>/<sha256>.zst`
 *   - `compression === 'none'`: `tenants/<tenantId>/blobs/<sha256[0:2]>/<sha256>.bin`
 */
export function buildTenantBlobKey(
  tenantId: string,
  sha256: string,
  compression: ArchiveBlobCompression = 'zstd',
): string {
  const safeTenant = validateTenantIdForArchive(tenantId);
  if (!isSha256Hex(sha256)) {
    throw new PermanentFactoryError(`Invalid SHA-256 hex digest for blob key: '${sha256}'`);
  }
  const ext = compression === 'zstd' ? 'zst' : 'bin';
  const key = `tenants/${safeTenant}/blobs/${sha256.slice(0, 2)}/${sha256}.${ext}`;
  return validateTenantObjectKey(safeTenant, key);
}

/**
 * Builds the validated tenant- and upload-scoped staging prefix:
 *   `tenants/<tenantId>/staging-blobs/<uploadId>/`
 */
export function buildTenantStagedBlobPrefix(tenantId: string, uploadId: string): string {
  const safeTenant = validateTenantIdForArchive(tenantId);
  const safeUploadId = uploadId.trim();
  if (!SAFE_ID_SEGMENT_RE.test(safeUploadId) || safeUploadId.includes('..')) {
    throw new PermanentFactoryError(`Invalid uploadId '${uploadId}' for staged blob prefix`);
  }
  return `tenants/${safeTenant}/staging-blobs/${safeUploadId}/`;
}

/**
 * Builds a tenant- and upload-isolated staging CAS blob object key so unverified/concurrent
 * uploads NEVER write to or delete canonical `tenants/<tenantId>/blobs/...` keys before
 * SHA-256 + guardrail verification succeeds:
 *   `tenants/<tenantId>/staging-blobs/<uploadId>/<sha256>.{zst,bin}`
 */
export function buildTenantStagedBlobKey(
  tenantId: string,
  uploadId: string,
  sha256: string,
  compression: ArchiveBlobCompression = 'zstd',
): string {
  const prefix = buildTenantStagedBlobPrefix(tenantId, uploadId);
  if (!isSha256Hex(sha256)) {
    throw new PermanentFactoryError(`Invalid SHA-256 hex digest for staged blob key: '${sha256}'`);
  }
  const ext = compression === 'zstd' ? 'zst' : 'bin';
  return validateTenantObjectKey(tenantId.trim(), `${prefix}${sha256}.${ext}`);
}

/**
 * Builds a tenant-isolated archive pack object key:
 * `tenants/<tenantId>/packs/<repoHash|org>/<yyyy-mm>/<packId>.<ext>` (default `.parquet`).
 * Passing `repoSlug = null | undefined` scopes org-wide packs (Slack/Discord/Linear/Notion/OTel/docs)
 * under `org`.
 */
export function buildTenantPackKey(
  tenantId: string,
  repoSlug: string | null | undefined,
  yearMonth: string,
  packId: string,
  options?: { readonly extension?: string },
): string {
  const safeTenant = validateTenantIdForArchive(tenantId);
  let scopeSegment: string;
  if (repoSlug === null || repoSlug === undefined) {
    scopeSegment = 'org';
  } else {
    const normalizedRepo = repoSlug.trim().toLowerCase();
    if (normalizedRepo.length === 0) {
      throw new PermanentFactoryError('repoSlug must be non-empty when provided (or null/undefined for org-wide packs)');
    }
    scopeSegment = sha256Hex(normalizedRepo).slice(0, 16);
  }
  if (!YEAR_MONTH_RE.test(yearMonth)) {
    throw new PermanentFactoryError(
      `Invalid yearMonth '${yearMonth}' for archive pack key (expected YYYY-MM)`,
    );
  }
  const safePackId = packId.trim();
  if (!SAFE_ID_SEGMENT_RE.test(safePackId) || safePackId.includes('..')) {
    throw new PermanentFactoryError(`Invalid packId '${packId}' for archive pack key`);
  }
  const ext = (options?.extension ?? 'parquet').trim().toLowerCase();
  if (!SAFE_EXTENSION_RE.test(ext)) {
    throw new PermanentFactoryError(`Invalid archive pack file extension: '${ext}'`);
  }
  const key = `tenants/${safeTenant}/packs/${scopeSegment}/${yearMonth}/${safePackId}.${ext}`;
  return validateTenantObjectKey(safeTenant, key);
}

/**
 * Builds a tenant-isolated staging object key for direct presigned archive uploads:
 * `tenants/<tenantId>/staging/<uploadId>.<ext>` (default `.parquet`).
 */
export function buildTenantStagedPackKey(
  tenantId: string,
  uploadId: string,
  options?: { readonly extension?: string },
): string {
  const safeTenant = validateTenantIdForArchive(tenantId);
  const safeUploadId = uploadId.trim();
  if (!SAFE_ID_SEGMENT_RE.test(safeUploadId) || safeUploadId.includes('..')) {
    throw new PermanentFactoryError(`Invalid uploadId '${uploadId}' for staged pack key`);
  }
  const ext = (options?.extension ?? 'parquet').trim().toLowerCase();
  if (!SAFE_EXTENSION_RE.test(ext)) {
    throw new PermanentFactoryError(`Invalid staged pack file extension: '${ext}'`);
  }
  const key = `tenants/${safeTenant}/staging/${safeUploadId}.${ext}`;
  return validateTenantObjectKey(safeTenant, key);
}

/**
 * Encodes a single CAS blob with automatic (or explicit) `zstd` vs raw `none` storage selection.
 * Always computes `sha256` against the uncompressed bytes so `blob:sha256:<hex>` is invariant to
 * compression policy.
 */
export function encodeCasBlob(
  content: string | Uint8Array,
  options?: EncodeCasBlobOptions,
): EncodedCasBlob {
  const maxBlobBytes = options?.maxBlobBytes ?? DEFAULT_MAX_CAS_BLOB_BYTES;
  if (!Number.isSafeInteger(maxBlobBytes) || maxBlobBytes <= 0) {
    throw new PermanentFactoryError(`Invalid maxBlobBytes: ${String(maxBlobBytes)}`);
  }
  const rawBytes =
    typeof content === 'string'
      ? Buffer.from(content, 'utf8')
      : new Uint8Array(content.buffer, content.byteOffset, content.byteLength);
  if (rawBytes.byteLength > maxBlobBytes) {
    throw new PermanentFactoryError(
      `CAS blob size (${rawBytes.byteLength} bytes) exceeds maximum allowed (${maxBlobBytes} bytes)`,
    );
  }

  const contentType =
    options?.contentType ??
    (typeof content === 'string'
      ? DEFAULT_CAS_TEXT_CONTENT_TYPE
      : DEFAULT_CAS_BINARY_CONTENT_TYPE);
  const compression = resolveCasBlobCompression({
    ...(options?.compression === undefined ? {} : { compression: options.compression }),
    contentType,
    ...(options?.fileName === undefined ? {} : { fileName: options.fileName }),
  });

  const sha256 = sha256Hex(rawBytes);
  let storedPayload: Uint8Array;
  if (compression === 'zstd') {
    const level = validateZstdLevel(options?.compressionLevel, DEFAULT_CAS_COMPRESSION_LEVEL);
    storedPayload = zstdCompressBytes(rawBytes, level);
  } else {
    storedPayload = new Uint8Array(rawBytes.byteLength);
    storedPayload.set(rawBytes);
  }

  return {
    sha256,
    blobRef: formatBlobRef(sha256),
    compression,
    uncompressedBytes: rawBytes.byteLength,
    storedBytes: storedPayload.byteLength,
    storedPayload,
    contentType,
  };
}

/**
 * Decodes a single CAS blob (`compression: 'zstd' | 'none'`), enforcing `maxOutputLength`
 * zip-bomb / size bounds and verifying SHA-256 strictly against the uncompressed bytes.
 */
export function decodeCasBlob(
  storedPayload: Uint8Array,
  expectedSha256: string,
  options?: DecodeCasBlobOptions,
): Uint8Array {
  if (!isSha256Hex(expectedSha256)) {
    throw new PermanentFactoryError(`Invalid expectedSha256: '${expectedSha256}'`);
  }
  const compression = options?.compression ?? 'zstd';
  const maxOutputLength = options?.maxOutputLength ?? DEFAULT_MAX_CAS_BLOB_BYTES;
  if (!Number.isSafeInteger(maxOutputLength) || maxOutputLength <= 0) {
    throw new PermanentFactoryError(`Invalid maxOutputLength: ${String(maxOutputLength)}`);
  }

  let uncompressed: Uint8Array;
  if (compression === 'none') {
    if (storedPayload.byteLength > maxOutputLength) {
      throw new PermanentFactoryError(
        `Raw CAS blob '${expectedSha256}' (${storedPayload.byteLength} bytes) exceeds maxOutputLength (${maxOutputLength} bytes)`,
      );
    }
    uncompressed = new Uint8Array(storedPayload.byteLength);
    uncompressed.set(storedPayload);
  } else {
    if (storedPayload.byteLength === 0) {
      throw new PermanentFactoryError('Compressed CAS blob payload must not be empty');
    }
    uncompressed = zstdDecompressBytes(
      storedPayload,
      maxOutputLength,
      `CAS blob '${expectedSha256}'`,
    );
  }

  const actualSha256 = sha256Hex(uncompressed);
  if (actualSha256 !== expectedSha256) {
    throw new PermanentFactoryError(
      `CAS blob SHA-256 verification failed: expected ${expectedSha256}, computed ${actualSha256}`,
    );
  }
  return uncompressed;
}

/**
 * Replaces oversized UTF-8 string payloads (`>= thresholdBytes`) in turn `content`,
 * `reasoningContent`, and `toolCalls.{arguments,outputSummary}` with canonical `blob:sha256:...`
 * references, returning deduplicated encoded blobs ready for tenant CAS upload.
 */
export function externalizeLargeBlobsFromTurns<T extends CasExternalizableTurn>(
  turns: readonly T[],
  thresholdBytes: number = DEFAULT_CAS_BLOB_THRESHOLD_BYTES,
  options?: ExternalizeBlobsOptions,
): ExternalizeBlobsResult<T> {
  if (!Number.isSafeInteger(thresholdBytes) || thresholdBytes <= 0) {
    throw new PermanentFactoryError(`Invalid CAS thresholdBytes: ${String(thresholdBytes)}`);
  }

  const blobsBySha = new Map<string, EncodedCasBlob>();
  let externalizedFieldCount = 0;
  let externalizedBytes = 0;

  const maybeExternalize = (value: string): string => {
    const byteLength = Buffer.byteLength(value, 'utf8');
    if (byteLength < thresholdBytes) {
      return value;
    }
    const encoded = encodeCasBlob(value, options);
    if (!blobsBySha.has(encoded.sha256)) {
      blobsBySha.set(encoded.sha256, encoded);
    }
    externalizedFieldCount += 1;
    externalizedBytes += byteLength;
    return encoded.blobRef;
  };

  const transformedTurns: CasTransformedTurn<T>[] = turns.map((turn): CasTransformedTurn<T> => {
    const nextContent = maybeExternalize(turn.content);
    const nextReasoning =
      turn.reasoningContent === undefined ? undefined : maybeExternalize(turn.reasoningContent);
    const nextToolCalls =
      turn.toolCalls === undefined
        ? undefined
        : turn.toolCalls.map((toolCall): CasExternalizableToolCall => ({
            ...(toolCall.id === undefined ? {} : { id: toolCall.id }),
            name: toolCall.name,
            ...(toolCall.arguments === undefined
              ? {}
              : { arguments: maybeExternalize(toolCall.arguments) }),
            ...(toolCall.outputSummary === undefined
              ? {}
              : { outputSummary: maybeExternalize(toolCall.outputSummary) }),
          }));

    return {
      ...turn,
      content: nextContent,
      ...(nextReasoning === undefined ? {} : { reasoningContent: nextReasoning }),
      ...(nextToolCalls === undefined ? {} : { toolCalls: nextToolCalls }),
    };
  });

  const blobs = [...blobsBySha.values()];
  return {
    turns: transformedTurns,
    blobs,
    blobRefs: blobs.map((blob) => blob.blobRef),
    externalizedFieldCount,
    externalizedBytes,
  };
}

/**
 * Hydrates `blob:sha256:<hex>` references in archived turns by fetching stored blobs via
 * `fetchBlob`, enforcing bounded decompression / raw-size caps and SHA-256 verification, and
 * caching decoded text per invocation so duplicate references are fetched only once.
 */
export async function hydrateBlobsInTurns<T extends CasExternalizableTurn>(
  turns: readonly T[],
  fetchBlob: FetchCasBlobFn,
  options?: HydrateBlobsOptions,
): Promise<HydrateBlobsResult<T>> {
  const maxBlobBytes = options?.maxBlobBytes ?? DEFAULT_MAX_CAS_BLOB_BYTES;
  const allowedBlobRefs = options?.allowedBlobRefs;
  const decodedCache = new Map<string, string>();
  let hydratedFieldCount = 0;

  const resolveField = async (value: string): Promise<string> => {
    const parsed = tryParseBlobRef(value);
    if (parsed === null) {
      return value;
    }
    if (allowedBlobRefs !== undefined && !allowedBlobRefs.has(value)) {
      return value;
    }
    const cached = decodedCache.get(parsed.sha256);
    if (cached !== undefined) {
      hydratedFieldCount += 1;
      return cached;
    }
    const fetched = await fetchBlob(parsed.sha256, value);
    if (fetched === null) {
      throw new NotFoundFactoryError(`Referenced CAS blob not found: '${value}'`);
    }
    const storedPayload = fetched instanceof Uint8Array ? fetched : fetched.payload;
    const compression: ArchiveBlobCompression =
      fetched instanceof Uint8Array ? 'zstd' : fetched.compression;

    const decompressed = decodeCasBlob(storedPayload, parsed.sha256, {
      compression,
      maxOutputLength: maxBlobBytes,
    });
    let decodedText: string;
    try {
      decodedText = utf8Decoder.decode(decompressed);
    } catch (err) {
      throw new PermanentFactoryError(`CAS blob '${value}' is not valid UTF-8`, { cause: err });
    }
    decodedCache.set(parsed.sha256, decodedText);
    hydratedFieldCount += 1;
    return decodedText;
  };

  const hydratedTurns: CasTransformedTurn<T>[] = [];
  for (const turn of turns) {
    const nextContent = await resolveField(turn.content);
    const nextReasoning =
      turn.reasoningContent === undefined ? undefined : await resolveField(turn.reasoningContent);
    let nextToolCalls: CasExternalizableToolCall[] | undefined;
    if (turn.toolCalls !== undefined) {
      nextToolCalls = [];
      for (const toolCall of turn.toolCalls) {
        const nextArgs =
          toolCall.arguments === undefined ? undefined : await resolveField(toolCall.arguments);
        const nextOutput =
          toolCall.outputSummary === undefined
            ? undefined
            : await resolveField(toolCall.outputSummary);
        nextToolCalls.push({
          ...(toolCall.id === undefined ? {} : { id: toolCall.id }),
          name: toolCall.name,
          ...(nextArgs === undefined ? {} : { arguments: nextArgs }),
          ...(nextOutput === undefined ? {} : { outputSummary: nextOutput }),
        });
      }
    }

    hydratedTurns.push({
      ...turn,
      content: nextContent,
      ...(nextReasoning === undefined ? {} : { reasoningContent: nextReasoning }),
      ...(nextToolCalls === undefined ? {} : { toolCalls: nextToolCalls }),
    });
  }

  return {
    turns: hydratedTurns,
    hydratedBlobCount: decodedCache.size,
    hydratedFieldCount,
  };
}
