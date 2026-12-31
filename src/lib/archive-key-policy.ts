/**
 * @fileoverview Pure tenant-scoped archive object-key validation helpers and minimal
 * range-read interface consumed by Parquet archive packing/reading.
 */

import { PermanentFactoryError } from '../domain/errors.js';

/** Maximum single byte-range read permitted from an archive object store (64 MiB). */
export const MAX_ARCHIVE_RANGE_BYTES = 64 * 1024 * 1024;

const SAFE_TENANT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$/;
const MAX_OBJECT_KEY_LENGTH = 1024;

/** Options accepted by `ArchiveObjectStore.getObjectRange`. */
export interface ArchiveGetRangeOptions {
  readonly offset: number;
  readonly length: number;
  readonly signal?: AbortSignal;
}

/** Minimal object-store interface required by client-side Parquet range readers. */
export interface ArchiveObjectStore {
  getObjectRange(
    tenantId: string,
    key: string,
    options: ArchiveGetRangeOptions,
  ): Promise<Uint8Array>;
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Validates and normalizes `tenantId` for use as the leading archive object-key namespace.
 * Rejects path separators, traversal sequences, control characters, and blank strings.
 */
export function validateTenantIdForArchive(tenantId: string): string {
  const trimmed = tenantId.trim();
  if (
    trimmed.length === 0 ||
    trimmed.includes('..') ||
    !SAFE_TENANT_ID_RE.test(trimmed)
  ) {
    throw new PermanentFactoryError(`Invalid tenantId for archive storage: '${tenantId}'`);
  }
  return trimmed;
}

/**
 * Strictly validates that `key` is a normalized, traversal-free tenant-scoped archive object key
 * (`tenants/<tenantId>/...`). Throws `PermanentFactoryError` on cross-tenant keys, leading `/`,
 * `..` segments, empty segments, or control/query/fragment characters.
 */
export function validateTenantObjectKey(tenantId: string, key: string): string {
  const safeTenant = validateTenantIdForArchive(tenantId);
  if (key.length === 0 || key.length > MAX_OBJECT_KEY_LENGTH) {
    throw new PermanentFactoryError(
      `Invalid archive object key length (${key.length}); expected 1..${MAX_OBJECT_KEY_LENGTH}`,
    );
  }
  if (
    key.startsWith('/') ||
    key.startsWith('\\') ||
    key.includes('\\') ||
    key.includes('?') ||
    key.includes('#') ||
    hasControlChars(key)
  ) {
    throw new PermanentFactoryError(`Invalid characters in archive object key: '${key}'`);
  }

  const segments = key.split('/');
  if (segments.length < 3) {
    throw new PermanentFactoryError(
      `Archive object key must be scoped under 'tenants/${safeTenant}/...': '${key}'`,
    );
  }
  for (const segment of segments) {
    if (segment.length === 0 || segment === '.' || segment === '..') {
      throw new PermanentFactoryError(
        `Archive object key contains invalid path segment: '${key}'`,
      );
    }
  }
  if (segments[0] !== 'tenants' || segments[1] !== safeTenant) {
    throw new PermanentFactoryError(
      `Cross-tenant archive object key rejected for tenant '${safeTenant}': '${key}'`,
    );
  }
  return key;
}
