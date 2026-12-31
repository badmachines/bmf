/**
 * @fileoverview Unit tests for source-agnostic tenant-scoped large-blob Content-Addressed
 * Storage (CAS): canonical `blob:sha256:<hex>` refs, auto `zstd` vs raw `none` compression for
 * binary/media formats, tenant object keys (`.zst` vs `.bin`, repo vs org-wide packs), bounded
 * decode + SHA-256 verification, and turn externalization/hydration round-trips.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { NotFoundFactoryError, PermanentFactoryError } from '../src/domain/errors.js';
import { sha256Hex } from '../src/domain/hash.js';
import {
  buildTenantBlobKey,
  buildTenantPackKey,
  buildTenantStagedPackKey,
  decodeCasBlob,
  DEFAULT_CAS_BLOB_THRESHOLD_BYTES,
  encodeCasBlob,
  externalizeLargeBlobsFromTurns,
  formatBlobRef,
  hydrateBlobsInTurns,
  isBlobRef,
  isValidSha256Hex,
  parseBlobRef,
  resolveCasBlobCompression,
  shouldCompressCasBlob,
  tryParseBlobRef,
} from '../src/storage/blob-cas.js';

describe('Source-Agnostic Large-Blob CAS & Tenant Object Keys', () => {
  it('validates canonical blob:sha256:<64-hex> references and tenant-scoped object keys', () => {
    assert.equal(DEFAULT_CAS_BLOB_THRESHOLD_BYTES, 64 * 1024);

    const digest = sha256Hex('sample-diff');
    assert.equal(isValidSha256Hex(digest), true);
    assert.equal(isValidSha256Hex(digest.toUpperCase()), false);
    assert.equal(isValidSha256Hex(digest.slice(0, 63)), false);

    const ref = formatBlobRef(digest);
    assert.equal(ref, `blob:sha256:${digest}`);
    assert.equal(isBlobRef(ref), true);
    assert.deepEqual(parseBlobRef(ref), { algorithm: 'sha256', sha256: digest });
    assert.equal(tryParseBlobRef(`plain text mentioning ${ref}`), null);
    assert.throws(() => parseBlobRef(`blob:sha256:${digest.toUpperCase()}`), PermanentFactoryError);
    assert.throws(() => formatBlobRef('not-a-sha'), PermanentFactoryError);

    // Tenant-scoped blob key layout: .zst (compressed) vs .bin (raw binary/media).
    assert.equal(
      buildTenantBlobKey('tenant_acme-1', digest, 'zstd'),
      `tenants/tenant_acme-1/blobs/${digest.slice(0, 2)}/${digest}.zst`,
    );
    assert.equal(
      buildTenantBlobKey('tenant_acme-1', digest, 'none'),
      `tenants/tenant_acme-1/blobs/${digest.slice(0, 2)}/${digest}.bin`,
    );

    // Repo-scoped vs org-wide pack key layout (defaults to `.parquet`).
    const expectedRepoHash = sha256Hex('badmachines/factory').slice(0, 16);
    assert.equal(
      buildTenantPackKey('tenant_acme-1', 'BadMachines/Factory', '2026-12', 'pack-001'),
      `tenants/tenant_acme-1/packs/${expectedRepoHash}/2026-12/pack-001.parquet`,
    );
    assert.equal(
      buildTenantPackKey('tenant_acme-1', null, '2026-12', 'pack-slack-01'),
      'tenants/tenant_acme-1/packs/org/2026-12/pack-slack-01.parquet',
    );
    assert.equal(
      buildTenantPackKey('tenant_acme-1', undefined, '2026-12', 'eval-01', { extension: 'vortex' }),
      'tenants/tenant_acme-1/packs/org/2026-12/eval-01.vortex',
    );

    // Staged pack key layout.
    assert.equal(
      buildTenantStagedPackKey('tenant_acme-1', 'upl_12345'),
      'tenants/tenant_acme-1/staging/upl_12345.parquet',
    );

    // Reject path traversal and malformed segments.
    assert.throws(() => buildTenantBlobKey('../other', digest), PermanentFactoryError);
    assert.throws(() => buildTenantBlobKey('tenant_acme-1', 'deadbeef'), PermanentFactoryError);
    assert.throws(
      () => buildTenantPackKey('tenant_acme-1', '   ', '2026-12', 'pack-1'),
      PermanentFactoryError,
    );
    assert.throws(
      () => buildTenantPackKey('tenant_acme-1', 'badmachines/factory', '2026-13', 'pack-1'),
      PermanentFactoryError,
    );
    assert.throws(
      () => buildTenantPackKey('tenant_acme-1', 'badmachines/factory', '2026-12', '../escape'),
      PermanentFactoryError,
    );
    assert.throws(
      () => buildTenantStagedPackKey('tenant_acme-1', 'a/b'),
      PermanentFactoryError,
    );
  });

  it('auto-selects zstd for compressible text/JSON and none for already-compressed binary/media formats', () => {
    const precompressedCases: readonly [string | undefined, string | undefined][] = [
      ['image/png', undefined],
      ['image/jpeg', undefined],
      ['image/webp', undefined],
      ['image/avif', undefined],
      ['video/mp4', undefined],
      ['video/webm', undefined],
      ['application/pdf', undefined],
      ['application/zip', undefined],
      ['application/gzip', undefined],
      ['application/zstd', undefined],
      ['application/wasm', undefined],
      ['application/octet-stream', 'screenshot.PNG'],
      ['application/octet-stream', 'design-spec.pdf'],
      [undefined, 'recording.mp4'],
      [undefined, 'module.wasm'],
    ];
    for (const [mime, fileName] of precompressedCases) {
      assert.equal(
        shouldCompressCasBlob(mime, fileName),
        false,
        `Expected compression=none for mime=${String(mime)} fileName=${String(fileName)}`,
      );
      assert.equal(
        resolveCasBlobCompression({
          ...(mime === undefined ? {} : { contentType: mime }),
          ...(fileName === undefined ? {} : { fileName }),
        }),
        'none',
      );
    }

    const compressibleCases: readonly [string | undefined, string | undefined][] = [
      ['text/plain; charset=utf-8', 'ci.log'],
      ['application/json', 'trace.json'],
      ['application/x-ndjson', 'session.jsonl'],
      ['text/markdown', 'README.md'],
      ['image/svg+xml', 'diagram.svg'],
      ['application/octet-stream', 'patch.diff'],
    ];
    for (const [mime, fileName] of compressibleCases) {
      assert.equal(
        shouldCompressCasBlob(mime, fileName),
        true,
        `Expected compression=zstd for mime=${String(mime)} fileName=${String(fileName)}`,
      );
    }

    // Raw binary PNG skips Zstd -> compression='none', storedPayload === raw bytes, SHA-256 verified.
    const fakePngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]);
    const encodedPng = encodeCasBlob(fakePngBytes, {
      contentType: 'image/png',
      fileName: 'capture.png',
    });
    assert.equal(encodedPng.compression, 'none');
    assert.equal(encodedPng.uncompressedBytes, fakePngBytes.byteLength);
    assert.equal(encodedPng.storedBytes, fakePngBytes.byteLength);
    assert.equal(encodedPng.sha256, sha256Hex(fakePngBytes));
    assert.deepEqual(Buffer.from(encodedPng.storedPayload), Buffer.from(fakePngBytes));

    const decodedPng = decodeCasBlob(encodedPng.storedPayload, encodedPng.sha256, {
      compression: 'none',
    });
    assert.deepEqual(Buffer.from(decodedPng), Buffer.from(fakePngBytes));

    // Raw decode enforces maxOutputLength & SHA-256 check too.
    assert.throws(
      () =>
        decodeCasBlob(encodedPng.storedPayload, encodedPng.sha256, {
          compression: 'none',
          maxOutputLength: 4,
        }),
      PermanentFactoryError,
    );
    assert.throws(
      () =>
        decodeCasBlob(encodedPng.storedPayload, '0'.repeat(64), {
          compression: 'none',
        }),
      PermanentFactoryError,
    );

    // Compressible text/diff uses Zstd, compresses >10x, and enforces maxOutputLength zip-bomb cap.
    const payload = 'diff --git a/src/app.ts b/src/app.ts\n'.repeat(3000);
    const encodedDiff = encodeCasBlob(payload, { compressionLevel: 6 });
    assert.equal(encodedDiff.compression, 'zstd');
    assert.equal(encodedDiff.sha256, sha256Hex(payload));
    assert.equal(encodedDiff.uncompressedBytes, Buffer.byteLength(payload, 'utf8'));
    assert.ok(encodedDiff.storedBytes < encodedDiff.uncompressedBytes / 10);

    const decodedDiff = decodeCasBlob(encodedDiff.storedPayload, encodedDiff.sha256, {
      compression: 'zstd',
    });
    assert.equal(Buffer.from(decodedDiff).toString('utf8'), payload);

    assert.throws(
      () =>
        decodeCasBlob(encodedDiff.storedPayload, encodedDiff.sha256, {
          compression: 'zstd',
          maxOutputLength: 1024,
        }),
      PermanentFactoryError,
    );
    assert.throws(
      () => decodeCasBlob(new Uint8Array(0), encodedDiff.sha256, { compression: 'zstd' }),
      PermanentFactoryError,
    );
  });

  it('externalizes oversized fields (>= threshold), deduplicates identical blobs, and hydrates mixed zstd/none blobs', async () => {
    const hugeDiff = `@@ -1,500 +1,500 @@\n${'+const line = "hello world";\n'.repeat(3000)}`;
    const hugeLog = `FAIL tests/example.test.ts\n${'AssertionError: expected 1 to equal 2\n'.repeat(2500)}`;
    const literalBlobRefText = formatBlobRef(sha256Hex('not-an-externalized-blob'));

    assert.ok(Buffer.byteLength(hugeDiff, 'utf8') >= DEFAULT_CAS_BLOB_THRESHOLD_BYTES);
    assert.ok(Buffer.byteLength(hugeLog, 'utf8') >= DEFAULT_CAS_BLOB_THRESHOLD_BYTES);

    const turns = [
      {
        turnIndex: 0,
        role: 'user',
        content: 'Short user prompt stays inline.',
      },
      {
        turnIndex: 1,
        role: 'assistant',
        content: 'Running diff inspection...',
        reasoningContent: hugeDiff,
        toolCalls: [
          {
            id: 'call-1',
            name: 'read_diff',
            arguments: '{"path":"src/index.ts"}',
            outputSummary: hugeDiff,
          },
          {
            id: 'call-2',
            name: 'run_tests',
            arguments: hugeLog,
            outputSummary: 'exit 1',
          },
        ],
      },
      {
        turnIndex: 2,
        role: 'tool',
        content: hugeLog,
      },
      {
        turnIndex: 3,
        role: 'user',
        content: literalBlobRefText,
      },
    ] as const;

    const externalized = externalizeLargeBlobsFromTurns(turns);
    assert.equal(externalized.externalizedFieldCount, 4);
    assert.equal(externalized.blobs.length, 2);
    assert.equal(externalized.blobRefs.length, 2);

    assert.equal(externalized.turns[0]?.content, 'Short user prompt stays inline.');
    assert.equal(externalized.turns[1]?.reasoningContent, formatBlobRef(sha256Hex(hugeDiff)));
    assert.equal(
      externalized.turns[1]?.toolCalls?.[0]?.outputSummary,
      formatBlobRef(sha256Hex(hugeDiff)),
    );
    assert.equal(
      externalized.turns[1]?.toolCalls?.[1]?.arguments,
      formatBlobRef(sha256Hex(hugeLog)),
    );
    assert.equal(externalized.turns[2]?.content, formatBlobRef(sha256Hex(hugeLog)));
    assert.equal(externalized.turns[3]?.content, literalBlobRefText);

    // Hydrate with explicit `{ payload, compression }` record; verify deduped fetch count === 2.
    const blobStore = new Map(
      externalized.blobs.map((b) => [
        b.sha256,
        { payload: b.storedPayload, compression: b.compression },
      ]),
    );
    let fetchCount = 0;
    const hydrated = await hydrateBlobsInTurns(
      externalized.turns,
      async (sha256) => {
        fetchCount += 1;
        return blobStore.get(sha256) ?? null;
      },
      { allowedBlobRefs: new Set(externalized.blobRefs) },
    );

    assert.equal(fetchCount, 2);
    assert.equal(hydrated.hydratedBlobCount, 2);
    assert.equal(hydrated.hydratedFieldCount, 4);
    assert.equal(hydrated.turns[0]?.content, 'Short user prompt stays inline.');
    assert.equal(hydrated.turns[1]?.reasoningContent, hugeDiff);
    assert.equal(hydrated.turns[1]?.toolCalls?.[0]?.outputSummary, hugeDiff);
    assert.equal(hydrated.turns[1]?.toolCalls?.[1]?.arguments, hugeLog);
    assert.equal(hydrated.turns[2]?.content, hugeLog);
    assert.equal(hydrated.turns[3]?.content, literalBlobRefText);

    // Missing blob fails closed with NotFoundFactoryError.
    await assert.rejects(
      () => hydrateBlobsInTurns(externalized.turns, async () => null),
      NotFoundFactoryError,
    );

    // Corrupted blob payload fails closed with PermanentFactoryError.
    const wrongBlob = encodeCasBlob('tampered payload').storedPayload;
    await assert.rejects(
      () =>
        hydrateBlobsInTurns(
          externalized.turns,
          async () => wrongBlob,
          { allowedBlobRefs: new Set(externalized.blobRefs) },
        ),
      PermanentFactoryError,
    );
  });
});
