/**
 * @fileoverview Minimal in-memory `ArchiveObjectStore` test double enforcing tenant-scoped
 * key validation and HTTP Range semantics for unit tests.
 */

import { NotFoundFactoryError, PermanentFactoryError } from '../../src/domain/errors.js';
import { sha256Hex } from '../../src/domain/hash.js';
import {
  MAX_ARCHIVE_RANGE_BYTES,
  validateTenantObjectKey,
  type ArchiveGetRangeOptions,
  type ArchiveObjectStore,
} from '../../src/lib/archive-key-policy.js';

/** Optional configuration for `InMemoryArchiveObjectStore`. */
export interface InMemoryArchiveObjectStoreOptions {
  readonly bucket?: string;
}

/** Optional metadata passed to `putObject` in tests. */
export interface InMemoryPutObjectOptions {
  readonly contentType?: string;
  readonly sha256Hex?: string;
}

/** Deterministic in-memory object store for Parquet range-read and CAS unit tests. */
export class InMemoryArchiveObjectStore implements ArchiveObjectStore {
  readonly bucket: string;
  private readonly objects = new Map<string, Uint8Array>();

  constructor(options: InMemoryArchiveObjectStoreOptions = {}) {
    this.bucket = options.bucket ?? 'test-bucket';
  }

  async putObject(
    tenantId: string,
    key: string,
    body: Uint8Array,
    options: InMemoryPutObjectOptions = {},
  ): Promise<{ readonly key: string; readonly byteLength: number }> {
    const safeKey = validateTenantObjectKey(tenantId, key);
    if (options.sha256Hex !== undefined) {
      const actual = sha256Hex(body);
      if (actual !== options.sha256Hex.toLowerCase()) {
        throw new PermanentFactoryError(
          `SHA-256 mismatch for '${safeKey}': expected ${options.sha256Hex}, got ${actual}`,
        );
      }
    }
    this.objects.set(safeKey, new Uint8Array(body));
    return { key: safeKey, byteLength: body.byteLength };
  }

  async getObject(tenantId: string, key: string): Promise<Uint8Array> {
    const safeKey = validateTenantObjectKey(tenantId, key);
    const stored = this.objects.get(safeKey);
    if (stored === undefined) {
      throw new NotFoundFactoryError(`Archive object not found: '${safeKey}'`);
    }
    return new Uint8Array(stored);
  }

  async getObjectRange(
    tenantId: string,
    key: string,
    options: ArchiveGetRangeOptions,
  ): Promise<Uint8Array> {
    const safeKey = validateTenantObjectKey(tenantId, key);
    if (
      !Number.isSafeInteger(options.offset) ||
      options.offset < 0 ||
      !Number.isSafeInteger(options.length) ||
      options.length < 0 ||
      options.length > MAX_ARCHIVE_RANGE_BYTES
    ) {
      throw new PermanentFactoryError(
        `Invalid archive range request: offset=${options.offset}, length=${options.length}`,
      );
    }
    const stored = this.objects.get(safeKey);
    if (stored === undefined) {
      throw new NotFoundFactoryError(`Archive object not found: '${safeKey}'`);
    }
    const start = Math.min(options.offset, stored.byteLength);
    const end = Math.min(start + options.length, stored.byteLength);
    return new Uint8Array(stored.subarray(start, end));
  }
}
