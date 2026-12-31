/**
 * @fileoverview Shared native `node:zlib` Zstd compression and zip-bomb-safe decompression helpers
 * used by both Parquet archive packs and tenant CAS blobs.
 */

import zlib from 'node:zlib';

import { PermanentFactoryError } from '../domain/errors.js';

export const DEFAULT_ZSTD_LEVEL = 6;

/** Validates Zstd compression level (`1..22`), defaulting to `fallbackLevel`. */
export function validateZstdLevel(
  level: number | undefined,
  fallbackLevel: number = DEFAULT_ZSTD_LEVEL,
): number {
  const resolved = level ?? fallbackLevel;
  if (!Number.isSafeInteger(resolved) || resolved < 1 || resolved > 22) {
    throw new PermanentFactoryError(
      `Invalid Zstd compression level ${String(resolved)}; expected integer 1..22`,
    );
  }
  return resolved;
}

/** Compresses `input` bytes synchronously using native `node:zlib` Zstd. */
export function zstdCompressBytes(
  input: Uint8Array,
  level: number = DEFAULT_ZSTD_LEVEL,
): Uint8Array {
  const validLevel = validateZstdLevel(level);
  const compressed = zlib.zstdCompressSync(input, {
    params: {
      [zlib.constants.ZSTD_c_compressionLevel]: validLevel,
    },
  });
  return new Uint8Array(compressed.buffer, compressed.byteOffset, compressed.byteLength);
}

/**
 * Decompresses `input` bytes synchronously using native `node:zlib` Zstd with strict
 * `maxOutputLength` enforcement against zip-bomb payloads.
 */
export function zstdDecompressBytes(
  input: Uint8Array,
  maxOutputLength: number,
  label: string,
): Uint8Array {
  if (!Number.isSafeInteger(maxOutputLength) || maxOutputLength < 0) {
    throw new PermanentFactoryError(
      `Invalid maxOutputLength for ${label}: ${String(maxOutputLength)}`,
    );
  }
  let decompressed: Buffer;
  try {
    decompressed = zlib.zstdDecompressSync(input, { maxOutputLength });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new PermanentFactoryError(`Zstd decompression failed for ${label}: ${message}`, {
      cause: err,
    });
  }
  return new Uint8Array(decompressed.buffer, decompressed.byteOffset, decompressed.byteLength);
}
