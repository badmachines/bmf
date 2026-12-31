/**
 * @fileoverview Shared SHA-256 hashing and constant-time secret comparison primitives.
 */

import crypto from 'node:crypto';

/** Canonical lowercase 64-character SHA-256 hex digest pattern. */
export const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/** Returns `true` iff `value` is a canonical 64-character lowercase SHA-256 hex digest. */
export function isSha256Hex(value: string): boolean {
  return SHA256_HEX_RE.test(value);
}

/** Computes a raw SHA-256 digest buffer of `value`. */
export function sha256Digest(value: Uint8Array | string): Buffer {
  const hash = crypto.createHash('sha256');
  if (typeof value === 'string') {
    hash.update(value, 'utf8');
  } else {
    hash.update(value);
  }
  return hash.digest();
}

/** Computes a lowercase SHA-256 hex digest of `value`. */
export function sha256Hex(value: Uint8Array | string): string {
  const hash = crypto.createHash('sha256');
  if (typeof value === 'string') {
    hash.update(value, 'utf8');
  } else {
    hash.update(value);
  }
  return hash.digest('hex');
}

/** Compares two non-empty secret tokens in constant time without leaking token length. */
export function timingSafeTokenEqual(provided: string, expected: string): boolean {
  if (provided.length === 0 || expected.length === 0) {
    return false;
  }
  return crypto.timingSafeEqual(sha256Digest(provided), sha256Digest(expected));
}
