/**
 * @fileoverview End-to-end encryption (E2EE) for transcript uploads using standard
 * RFC 7516 Compact JWE (`jose`, `ECDH-ES+A256KW` over X25519 + `A256GCM`).
 *
 * Ensures raw or gzipped transcript bytes are encrypted on the client with the
 * server's public X25519 JWK before leaving the machine, so TLS-terminating edges
 * (Cloudflare, `cloudflared`, reverse proxies) only ever observe ciphertext.
 * Zero hand-rolled cryptography — delegates key conversion, ECDH key wrapping,
 * and AEAD encryption/authentication entirely to `jose` and Node.js `crypto`.
 */

import crypto from 'node:crypto';
import { CompactEncrypt, compactDecrypt, exportJWK, importJWK } from 'jose';
import { z } from 'zod';

import { FactoryConfigError, PermanentFactoryError } from '../domain/errors.js';
import { sha256Hex } from '../domain/hash.js';

/** Canonical MIME type for RFC 7516 Compact JWE payloads on the wire. */
export const UPLOAD_JWE_WIRE_CONTENT_TYPE = 'application/jose';

/** JWE `cty` value for gzip-compressed redacted NDJSON transcript payloads. */
export const UPLOAD_JWE_CTY_NDJSON_GZIP = 'application/x-ndjson+gzip';

/** JWE `cty` value for uncompressed redacted NDJSON transcript payloads. */
export const UPLOAD_JWE_CTY_NDJSON = 'application/x-ndjson';

/** Minimum secret key length (UTF-8 bytes) required to derive the X25519 key pair. */
export const MIN_UPLOAD_E2EE_SECRET_LENGTH = 32;

const UPLOAD_E2EE_HKDF_SALT = 'badmachines-factory-upload-e2ee-v1';
const UPLOAD_E2EE_HKDF_INFO = 'x25519-private-key';

/** RFC 8410 DER PKCS#8 header for a raw 32-byte X25519 private key. */
const PKCS8_X25519_DER_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');

/** Strict schema for the server's public X25519 encryption JWK returned in `uploadTarget`. */
export const uploadEncryptionPublicJwkSchema = z.object({
  kty: z.literal('OKP'),
  crv: z.literal('X25519'),
  x: z.string().min(40).max(64),
  kid: z.string().min(1).max(64),
  alg: z.literal('ECDH-ES+A256KW'),
  use: z.literal('enc'),
});

/** Public X25519 encryption JWK published to upload clients. */
export type UploadEncryptionPublicJwk = z.infer<typeof uploadEncryptionPublicJwkSchema>;

/** Derived server-side X25519 key pair + public JWK metadata. */
export interface DerivedUploadE2eeKeyPair {
  readonly privateKey: crypto.KeyObject;
  readonly publicJwk: UploadEncryptionPublicJwk;
}

const keyPairCache = new Map<string, Promise<DerivedUploadE2eeKeyPair>>();

/**
 * Deterministically derives the server's X25519 JWE key pair from a >=32-byte
 * secret key via HKDF-SHA256 + RFC 8410 PKCS#8 DER encoding (cached by key digest).
 */
export async function deriveUploadE2eeKeyPair(
  secretKey: string,
): Promise<DerivedUploadE2eeKeyPair> {
  const trimmed = secretKey.trim();
  if (Buffer.byteLength(trimmed, 'utf8') < MIN_UPLOAD_E2EE_SECRET_LENGTH) {
    throw new FactoryConfigError(
      `Upload E2EE key derivation requires a secret of at least ${MIN_UPLOAD_E2EE_SECRET_LENGTH} bytes`,
    );
  }
  const cacheKey = sha256Hex(trimmed);
  const existing = keyPairCache.get(cacheKey);
  if (existing !== undefined) {
    return existing;
  }

  const pending = (async (): Promise<DerivedUploadE2eeKeyPair> => {
    const seed = Buffer.from(
      crypto.hkdfSync(
        'sha256',
        Buffer.from(trimmed, 'utf8'),
        Buffer.from(UPLOAD_E2EE_HKDF_SALT, 'utf8'),
        Buffer.from(UPLOAD_E2EE_HKDF_INFO, 'utf8'),
        32,
      ),
    );
    const pkcs8Der = Buffer.concat([PKCS8_X25519_DER_PREFIX, seed]);
    const privateKey = crypto.createPrivateKey({
      key: pkcs8Der,
      format: 'der',
      type: 'pkcs8',
    });
    const publicKey = crypto.createPublicKey(privateKey);
    const exported = await exportJWK(publicKey);
    if (exported.kty !== 'OKP' || exported.crv !== 'X25519' || typeof exported.x !== 'string') {
      throw new PermanentFactoryError('Failed to export X25519 public JWK for upload E2EE');
    }
    const kid = `upload-x25519-${sha256Hex(exported.x).slice(0, 12)}`;
    return {
      privateKey,
      publicJwk: {
        kty: 'OKP',
        crv: 'X25519',
        x: exported.x,
        kid,
        alg: 'ECDH-ES+A256KW',
        use: 'enc',
      },
    };
  })();

  const cached = pending.catch((err: unknown): never => {
    if (keyPairCache.get(cacheKey) === cached) {
      keyPairCache.delete(cacheKey);
    }
    throw err;
  });

  keyPairCache.set(cacheKey, cached);
  return cached;
}

/** Input accepted by `encryptUploadPayloadJwe`. */
export interface EncryptUploadPayloadJweInput {
  readonly payload: Uint8Array;
  readonly publicJwk: UploadEncryptionPublicJwk;
  readonly uploadId: string;
  readonly tenantId: string;
  readonly contentSha256: string;
  readonly contentType: typeof UPLOAD_JWE_CTY_NDJSON_GZIP | typeof UPLOAD_JWE_CTY_NDJSON;
}

/**
 * Encrypts a transcript payload client-side as an RFC 7516 Compact JWE
 * (`alg: 'ECDH-ES+A256KW'`, `enc: 'A256GCM'`) binding `(kid, cty, uid, tid, sha256)`
 * as authenticated Protected Header AAD.
 */
export async function encryptUploadPayloadJwe(
  input: EncryptUploadPayloadJweInput,
): Promise<string> {
  const validJwk = uploadEncryptionPublicJwkSchema.parse(input.publicJwk);
  const recipientKey = await importJWK(
    { kty: validJwk.kty, crv: validJwk.crv, x: validJwk.x, alg: validJwk.alg, use: validJwk.use },
    'ECDH-ES+A256KW',
  );
  return new CompactEncrypt(input.payload)
    .setProtectedHeader({
      alg: 'ECDH-ES+A256KW',
      enc: 'A256GCM',
      kid: validJwk.kid,
      cty: input.contentType,
      uid: input.uploadId,
      tid: input.tenantId,
      sha256: input.contentSha256.toLowerCase(),
    })
    .encrypt(recipientKey);
}

/** Input accepted by `decryptUploadPayloadJwe`. */
export interface DecryptUploadPayloadJweInput {
  readonly jwe: string;
  readonly secretKey: string;
  readonly expectedUploadId: string;
  readonly expectedTenantId: string;
  readonly expectedContentSha256?: string;
}

/** Result returned by `decryptUploadPayloadJwe`. */
export interface DecryptUploadPayloadJweResult {
  readonly plaintext: Buffer;
  readonly contentType: string;
}

/**
 * Decrypts and authenticates an RFC 7516 Compact JWE transcript upload, enforcing
 * algorithm allowlists and verifying Protected Header `(uid, tid, sha256)` bindings fail-closed.
 */
export async function decryptUploadPayloadJwe(
  input: DecryptUploadPayloadJweInput,
): Promise<DecryptUploadPayloadJweResult> {
  const trimmed = input.jwe.trim();
  if (trimmed.length === 0) {
    throw new PermanentFactoryError('Encrypted upload JWE body must not be empty');
  }
  const { privateKey, publicJwk } = await deriveUploadE2eeKeyPair(input.secretKey);

  let plaintext: Uint8Array;
  let protectedHeader: Record<string, unknown>;
  try {
    const result = await compactDecrypt(trimmed, privateKey, {
      keyManagementAlgorithms: ['ECDH-ES+A256KW'],
      contentEncryptionAlgorithms: ['A256GCM'],
    });
    plaintext = result.plaintext;
    protectedHeader = result.protectedHeader;
  } catch (err) {
    throw new PermanentFactoryError('Failed to decrypt or authenticate upload JWE payload', {
      cause: err,
    });
  }

  const kid = protectedHeader['kid'];
  const uid = protectedHeader['uid'];
  const tid = protectedHeader['tid'];
  const cty = protectedHeader['cty'];
  const sha = protectedHeader['sha256'];

  if (kid !== publicJwk.kid) {
    throw new PermanentFactoryError('Upload JWE key ID mismatch');
  }
  if (uid !== input.expectedUploadId) {
    throw new PermanentFactoryError('Upload JWE uploadId AAD mismatch');
  }
  if (tid !== input.expectedTenantId) {
    throw new PermanentFactoryError('Upload JWE tenantId AAD mismatch');
  }
  if (
    input.expectedContentSha256 !== undefined &&
    sha !== input.expectedContentSha256.toLowerCase()
  ) {
    throw new PermanentFactoryError('Upload JWE contentSha256 AAD mismatch');
  }
  if (cty !== UPLOAD_JWE_CTY_NDJSON_GZIP && cty !== UPLOAD_JWE_CTY_NDJSON) {
    throw new PermanentFactoryError('Upload JWE contains unsupported cty header');
  }

  return {
    plaintext: Buffer.from(plaintext),
    contentType: cty,
  };
}
