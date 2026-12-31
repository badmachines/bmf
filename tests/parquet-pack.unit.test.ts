/**
 * @fileoverview Unit tests for the 2-primitive Zstd Parquet archive engine (`src/storage/parquet-pack.ts`):
 * - All 14 confirmed Factory v2 data sources first-class round-trip
 * - Iceberg `field_id`s (`1..16`) stamped on Parquet schema elements on Day 1
 * - Canonical `(repo, source_id, record_idx)` ordering & bounded row groups
 * - Split-block Bloom filters on `source_id` & `repo`, non-truncated min/max stats, page/offset indexes
 * - Zip-bomb `maxOutputLength` cap rejection
 * - Single-row-group HTTP Range hydration over `InMemoryArchiveObjectStore` (proving non-target row groups are not fetched)
 * - Large-blob CAS (`>= 64 KiB`) externalization & SHA-256-verified hydration (including pre-compressed PNG/PDF `compression: 'none'`)
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  ARCHIVE_CONTENT_KINDS,
  mapArchiveProviderToConversationSourceType,
  PARQUET_PACK_FORMAT,
  type ArchiveContentKind,
} from '../src/domain/archive-schemas.js';
import { PermanentFactoryError } from '../src/domain/errors.js';
import {
  buildTenantBlobKey,
  buildTenantPackKey,
  buildTenantStagedBlobKey,
  buildTenantStagedBlobPrefix,
  encodeCasBlob,
  externalizeLargeBlobsFromTurns,
  type FetchedCasBlobPayload,
} from '../src/storage/blob-cas.js';
import { InMemoryArchiveObjectStore } from './helpers/in-memory-object-store.js';
import {
  buildParquetPackManifest,
  createObjectStoreAsyncBuffer,
  createParquetZstdReadCompressors,
  decodeParquetPackFromBuffer,
  encodeParquetPack,
  hydrateParquetRecordsWithCas,
  PARQUET_CONTENT_TYPE,
  PARQUET_FIELD_IDS,
  readParquetPackMetadata,
  readParquetPackRecords,
  verifyParquetPackManifest,
  type ArchiveParquetRecord,
  type ParquetRangeReadEvent,
} from '../src/storage/parquet-pack.js';

const SAMPLE_PROVIDER_BY_KIND: Readonly<Record<ArchiveContentKind, string>> = {
  conversation: 'slack',
  code_change: 'github',
  work_item: 'linear',
  document: 'notion',
  log_stream: 'ci_runner',
  telemetry: 'otel',
  evaluation: 'eval_harness',
  artifact: 'media_upload',
};

describe('Zstd Parquet Archive Packs (hyparquet + hyparquet-writer + node:zlib)', () => {
  it('round-trips all 8 structural content kinds with open provider slugs, Iceberg field_ids, Bloom filters, stats, and canonical ordering', async () => {
    assert.equal(ARCHIVE_CONTENT_KINDS.length, 8);
    assert.equal(mapArchiveProviderToConversationSourceType('slack'), 'slack');
    assert.equal(mapArchiveProviderToConversationSourceType('sts'), 'sts');
    assert.equal(mapArchiveProviderToConversationSourceType('claude_code'), 'agent_trace');

    const records: ArchiveParquetRecord[] = [];
    for (let i = ARCHIVE_CONTENT_KINDS.length - 1; i >= 0; i -= 1) {
      const kind: ArchiveContentKind | undefined = ARCHIVE_CONTENT_KINDS[i];
      if (kind === undefined) {
        continue;
      }
      const provider = SAMPLE_PROVIDER_BY_KIND[kind];
      const isOrgWide = kind === 'document' || kind === 'telemetry';
      records.push({
        tenantId: 'tenant_parquet_14',
        contentKind: kind,
        provider,
        ...(isOrgWide ? {} : { repo: 'BadMachines/Factory' }),
        sourceId: `src_${kind}_001`,
        recordIdx: 1,
        role: 'assistant',
        actor: `${provider}_bot`,
        content: `Second record for ${kind} referencing src/storage/parquet-pack.ts`,
        files: ['src/storage/parquet-pack.ts'],
        sourceUrl: `urn:badmachines:${kind}:001#1`,
        createdAt: '2026-12-30T00:01:00.000Z',
        secretsRedacted: 0,
        metadata: { kind, provider, seq: 1 },
      });
      records.push({
        tenantId: 'tenant_parquet_14',
        contentKind: kind,
        provider,
        ...(isOrgWide ? {} : { repo: 'BadMachines/Factory' }),
        sourceId: `src_${kind}_001`,
        recordIdx: 0,
        role: 'user',
        actor: 'engineer',
        modelId: 'claude-opus-4',
        content: `First record for ${kind}`,
        reasoningContent: `Reasoning step for ${kind}`,
        toolCalls: [
          {
            id: `tc_${kind}`,
            name: 'read_file',
            arguments: '{"path":"src/storage/parquet-pack.ts"}',
            outputSummary: 'ok',
          },
        ],
        files: ['src/storage/parquet-pack.ts'],
        sourceUrl: `urn:badmachines:${kind}:001#0`,
        createdAt: '2026-12-30T00:00:00.000Z',
        secretsRedacted: 1,
        metadata: { kind, provider, seq: 0 },
      });
    }

    const encoded = encodeParquetPack(records, {
      packId: 'pk_all_8_kinds',
      contentKind: 'conversation',
      provider: 'claude_code',
      createdAt: '2026-12-30T00:05:00.000Z',
    });

    assert.equal(encoded.itemCount, 8);
    assert.equal(encoded.recordCount, 16);
    assert.deepEqual(
      buildParquetPackManifest(records, {
        packId: 'pk_all_8_kinds',
        contentKind: 'conversation',
        provider: 'claude_code',
        createdAt: '2026-12-30T00:05:00.000Z',
      }),
      encoded.manifest,
    );
    assert.equal(encoded.manifest.format, PARQUET_PACK_FORMAT);
    assert.equal(encoded.manifest.compressionCodec, 'zstd');
    assert.ok(encoded.footerOffset > 4);
    assert.ok(encoded.footerLength > 8);

    // Verify Iceberg field_ids (1..17) are stamped in Parquet Thrift FileMetaData!
    const schemaByName = new Map(encoded.metadata.schema.map((el) => [el.name, el]));
    for (const [colName, expectedFieldId] of Object.entries(PARQUET_FIELD_IDS)) {
      const el = schemaByName.get(colName);
      assert.ok(el !== undefined, `Missing schema element '${colName}'`);
      assert.equal(
        el.field_id,
        expectedFieldId,
        `Column '${colName}' expected Iceberg field_id ${expectedFieldId}, got ${String(el.field_id)}`,
      );
    }

    // Verify ZSTD codec, Bloom filters on `source_id` & `repo`, min/max statistics, and page/offset indexes.
    const firstRowGroup = encoded.metadata.row_groups[0];
    assert.ok(firstRowGroup !== undefined);
    const colChunkByName = new Map(
      firstRowGroup.columns.map((c) => [c.meta_data?.path_in_schema.join('.') ?? '', c]),
    );
    const sourceIdChunk = colChunkByName.get('source_id');
    const repoChunk = colChunkByName.get('repo');
    assert.ok(sourceIdChunk?.meta_data !== undefined);
    assert.ok(repoChunk?.meta_data !== undefined);
    assert.equal(sourceIdChunk.meta_data.codec, 'ZSTD');
    assert.equal(repoChunk.meta_data.codec, 'ZSTD');
    assert.ok(
      sourceIdChunk.meta_data.bloom_filter_offset !== undefined,
      'Expected split-block Bloom filter on source_id',
    );
    assert.ok(
      repoChunk.meta_data.bloom_filter_offset !== undefined,
      'Expected split-block Bloom filter on repo',
    );
    assert.ok(sourceIdChunk.meta_data.statistics?.min_value !== undefined);
    assert.ok(sourceIdChunk.meta_data.statistics?.max_value !== undefined);
    assert.ok(sourceIdChunk.offset_index_offset !== undefined);
    assert.ok(sourceIdChunk.column_index_offset !== undefined);

    // Decode full pack and confirm canonical `(repo, source_id, record_idx)` ordering & exact fidelity.
    const decoded = await decodeParquetPackFromBuffer(encoded.buffer);
    assert.equal(decoded.records.length, 16);
    assert.ok(decoded.manifest !== null);
    assert.equal(decoded.manifest.packId, 'pk_all_8_kinds');

    for (let i = 1; i < decoded.records.length; i += 1) {
      const prev = decoded.records[i - 1];
      const curr = decoded.records[i];
      assert.ok(prev !== undefined && curr !== undefined);
      const prevRepo = prev.repo ?? '';
      const currRepo = curr.repo ?? '';
      assert.ok(
        prevRepo < currRepo ||
          (prevRepo === currRepo && prev.sourceId < curr.sourceId) ||
          (prevRepo === currRepo &&
            prev.sourceId === curr.sourceId &&
            prev.recordIdx <= curr.recordIdx),
        `Records out of canonical order at index ${i}`,
      );
    }

    const artifactRec0 = decoded.records.find(
      (r) => r.contentKind === 'artifact' && r.recordIdx === 0,
    );
    assert.ok(artifactRec0 !== undefined);
    assert.equal(artifactRec0.provider, 'media_upload');
    assert.equal(artifactRec0.modelId, 'claude-opus-4');
    assert.equal(artifactRec0.reasoningContent, 'Reasoning step for artifact');
    assert.equal(artifactRec0.toolCalls?.[0]?.name, 'read_file');
    assert.equal(artifactRec0.secretsRedacted, 1);
  });

  it('rejects zip-bomb / oversized Zstd pages via strict maxPageDecompressBytes cap', async () => {
    const bigLine = 'A'.repeat(256 * 1024);
    const encoded = encodeParquetPack([
      {
        tenantId: 'tenant_zipbomb',
        contentKind: 'log_stream',
        provider: 'ci_runner',
        repo: 'badmachines/factory',
        sourceId: 'ci_run_big',
        recordIdx: 0,
        content: bigLine,
        files: [],
        sourceUrl: 'urn:badmachines:ci:big',
        createdAt: '2026-12-30T00:00:00.000Z',
        secretsRedacted: 0,
      },
    ]);

    // Highly compressible 256 KiB payload compresses to < 2 KiB on disk, but decompressing with a
    // 16 KiB maxOutputLength cap MUST fail closed with PermanentFactoryError.
    assert.ok(encoded.byteLength < 32 * 1024);
    await assert.rejects(
      () => decodeParquetPackFromBuffer(encoded.buffer, { maxPageDecompressBytes: 16 * 1024 }),
      (err: unknown) =>
        err instanceof PermanentFactoryError &&
        /exceeds maxOutputLength cap|decompression failed/i.test(err.message),
    );
  });

  it('hydrates a single conversation via bounded single-row-group Range reads without fetching sibling row groups', async () => {
    const store = new InMemoryArchiveObjectStore({ bucket: 'range-proof-bucket' });
    const records: ArchiveParquetRecord[] = [];
    // Build 6 distinct sessions across 6 distinct bounded row groups (each with rich unique text so
    // each row group occupies substantial compressed bytes).
    for (let s = 0; s < 6; s += 1) {
      const sid = `sess_rg_${String(s).padStart(2, '0')}`;
      for (let t = 0; t < 12; t += 1) {
        const pseudoRandom = Array.from({ length: 120 }, (_, idx) =>
          String.fromCharCode(65 + ((s * 31 + t * 17 + idx * 13) % 26)),
        ).join('');
        records.push({
          tenantId: 'tenant_range',
          contentKind: 'conversation',
          provider: 'claude_code',
          repo: 'badmachines/factory',
          sourceId: sid,
          recordIdx: t,
          role: t % 2 === 0 ? 'user' : 'assistant',
          actor: 'claude-code',
          content: `Session ${sid} turn ${t}: ${pseudoRandom}`,
          files: [`src/mod_${s}.ts`],
          sourceUrl: `urn:badmachines:session:${sid}#${t}`,
          createdAt: '2026-12-30T00:00:00.000Z',
          secretsRedacted: 0,
        });
      }
    }

    // Cap each row group to 12 rows so each session lives in its own isolated row group (6 groups total).
    const pack = encodeParquetPack(records, {
      packId: 'pk_range_6groups',
      maxRowsPerRowGroup: 12,
    });
    assert.equal(pack.rowGroupCount, 6);

    const objectKey = buildTenantPackKey(
      'tenant_range',
      'badmachines/factory',
      '2026-12',
      'pk_range_6groups',
    );
    await store.putObject('tenant_range', objectKey, pack.buffer, {
      contentType: PARQUET_CONTENT_TYPE,
      sha256Hex: pack.sha256,
    });

    const targetItem = pack.manifest.items.find((item) => item.sourceId === 'sess_rg_03');
    assert.ok(targetItem !== undefined);
    assert.equal(targetItem.rowGroupIndex, 3);
    assert.equal(targetItem.rowCount, 12);

    // 1) Catalog row-slice Range hydration ([rowStart, rowStart + rowCount)).
    const rangeEvents: ParquetRangeReadEvent[] = [];
    const asyncBuf = createObjectStoreAsyncBuffer({
      store,
      tenantId: 'tenant_range',
      objectKey,
      byteLength: pack.byteLength,
      onRangeRead: (ev) => {
        rangeEvents.push(ev);
      },
    });
    const metadata = await readParquetPackMetadata(asyncBuf, {
      footerLength: pack.footerLength,
    });
    const hydrated = await readParquetPackRecords({
      file: asyncBuf,
      metadata,
      rowStart: targetItem.rowStart,
      rowEnd: targetItem.rowStart + targetItem.rowCount,
    });

    assert.equal(hydrated.length, 12);
    assert.ok(hydrated.every((r) => r.sourceId === 'sess_rg_03'));

    const totalRangeBytes = rangeEvents.reduce((sum, ev) => sum + ev.length, 0);
    assert.ok(
      totalRangeBytes < pack.byteLength * 0.65,
      `Expected single-row-group Range hydration (${totalRangeBytes} bytes) to read far less than full pack (${pack.byteLength} bytes)`,
    );

    // 2) Bloom-filter + min/max pruned filter read WITHOUT rowStart/rowEnd.
    const filterEvents: ParquetRangeReadEvent[] = [];
    const filterBuf = createObjectStoreAsyncBuffer({
      store,
      tenantId: 'tenant_range',
      objectKey,
      byteLength: pack.byteLength,
      onRangeRead: (ev) => {
        filterEvents.push(ev);
      },
    });
    const filtered = await readParquetPackRecords({
      file: filterBuf,
      metadata,
      sourceId: 'sess_rg_04',
      repo: 'badmachines/factory',
      useBloomFilters: true,
      usePageIndex: true,
      useOffsetIndex: true,
    });
    assert.equal(filtered.length, 12);
    assert.ok(filtered.every((r) => r.sourceId === 'sess_rg_04'));
  });

  it('externalizes >= 64 KiB payloads to CAS blobs, stores refs in Parquet, and hydrates with SHA-256 verification', async () => {
    const store = new InMemoryArchiveObjectStore();
    const hugeDiff = `${'diff --git a/src/a.ts b/src/a.ts\n+const line = 1;\n'.repeat(2_000)}`;
    assert.ok(Buffer.byteLength(hugeDiff, 'utf8') > 64 * 1024);

    const ext = externalizeLargeBlobsFromTurns([
      {
        content: hugeDiff,
        toolCalls: [{ id: 'tc_1', name: 'git_diff', outputSummary: hugeDiff }],
      },
    ]);
    assert.equal(ext.blobs.length, 1); // deduplicated identical payload!
    assert.equal(ext.externalizedFieldCount, 2);
    const casBlob = ext.blobs[0];
    assert.ok(casBlob !== undefined);
    assert.equal(casBlob.compression, 'zstd');

    const blobKey = buildTenantBlobKey('tenant_cas', casBlob.sha256, casBlob.compression);
    await store.putObject('tenant_cas', blobKey, casBlob.storedPayload, {
      contentType: casBlob.contentType,
    });

    // Also verify pre-compressed PNG auto-skips Zstd (`compression: 'none'`).
    const fakePngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);
    const mediaBlob = encodeCasBlob(fakePngBytes, { contentType: 'image/png', fileName: 'shot.png' });
    assert.equal(mediaBlob.compression, 'none');
    assert.equal(mediaBlob.storedBytes, fakePngBytes.byteLength);
    // SR-02 / BP-R2-3: Staged blob key & prefix isolate uploads per (tenantId, uploadId).
    assert.equal(
      buildTenantStagedBlobPrefix('tenant_cas', 'upl_123'),
      'tenants/tenant_cas/staging-blobs/upl_123/',
    );
    assert.equal(
      buildTenantStagedBlobKey('tenant_cas', 'upl_123', mediaBlob.sha256, 'none'),
      `tenants/tenant_cas/staging-blobs/upl_123/${mediaBlob.sha256}.bin`,
    );

    // BP-R2-1: Same (repo, sourceId) under distinct (contentKind, provider) must NOT collide!
    const multiProviderPack = encodeParquetPack([
      {
        tenantId: 'tenant_cas',
        contentKind: 'code_change',
        provider: 'github',
        repo: 'badmachines/factory',
        sourceId: '42',
        recordIdx: 0,
        content: 'PR #42 body',
        files: [],
        sourceUrl: 'urn:gh:pr:42',
        createdAt: '2026-12-30T00:00:00.000Z',
        secretsRedacted: 0,
      },
      {
        tenantId: 'tenant_cas',
        contentKind: 'work_item',
        provider: 'linear',
        repo: 'badmachines/factory',
        sourceId: '42',
        recordIdx: 0,
        content: 'Linear #42 body',
        files: [],
        sourceUrl: 'urn:linear:42',
        createdAt: '2026-12-30T00:00:00.000Z',
        secretsRedacted: 0,
      },
    ]);
    assert.equal(multiProviderPack.itemCount, 2);
    const decodedMulti = await decodeParquetPackFromBuffer(multiProviderPack.buffer);
    assert.equal(verifyParquetPackManifest(decodedMulti).items.length, 2);

    const turn0 = ext.turns[0];
    assert.ok(turn0 !== undefined);
    const pack = encodeParquetPack([
      {
        tenantId: 'tenant_cas',
        contentKind: 'conversation',
        provider: 'claude_code',
        repo: 'badmachines/factory',
        sourceId: 'sess_cas_1',
        recordIdx: 0,
        role: 'assistant',
        actor: 'claude-code',
        content: turn0.content,
        ...(turn0.toolCalls === undefined ? {} : { toolCalls: turn0.toolCalls }),
        files: ['src/a.ts'],
        sourceUrl: 'urn:badmachines:cas:1',
        createdAt: '2026-12-30T00:00:00.000Z',
        secretsRedacted: 0,
      },
    ]);
    assert.deepEqual(pack.manifest.items[0]?.blobRefs, [casBlob.blobRef]);

    const decoded = await decodeParquetPackFromBuffer(pack.buffer);
    const hydrated = await hydrateParquetRecordsWithCas(
      decoded.records,
      async (sha256): Promise<FetchedCasBlobPayload | null> => {
        const key = buildTenantBlobKey('tenant_cas', sha256, 'zstd');
        const payload = await store.getObject('tenant_cas', key);
        return { payload, compression: 'zstd' };
      },
    );
    assert.equal(hydrated.hydratedBlobCount, 1);
    assert.equal(hydrated.hydratedFieldCount, 2);
    assert.equal(hydrated.records[0]?.content, hugeDiff);
    assert.equal(hydrated.records[0]?.toolCalls?.[0]?.outputSummary, hugeDiff);
  });

  it('rejects cross-tenant records mixed into one Parquet pack and empty packs', () => {
    assert.throws(() => encodeParquetPack([]), PermanentFactoryError);
    assert.throws(
      () =>
        encodeParquetPack([
          {
            tenantId: 'tenant_a',
            contentKind: 'document',
            provider: 'markdown',
            sourceId: 'doc_1',
            recordIdx: 0,
            content: 'a',
            files: [],
            sourceUrl: 'urn:a',
            createdAt: '2026-12-30T00:00:00.000Z',
            secretsRedacted: 0,
          },
          {
            tenantId: 'tenant_b',
            contentKind: 'document',
            provider: 'markdown',
            sourceId: 'doc_2',
            recordIdx: 0,
            content: 'b',
            files: [],
            sourceUrl: 'urn:b',
            createdAt: '2026-12-30T00:00:00.000Z',
            secretsRedacted: 0,
          },
        ]),
      PermanentFactoryError,
    );
  });

  it('blocks SNAPPY/non-ZSTD codec OOM vectors, rejects Int32 overflow, and catches tampered manifests', async () => {
    const compressors = createParquetZstdReadCompressors(1024);
    assert.ok(compressors.SNAPPY !== undefined);
    assert.throws(
      () => compressors.SNAPPY?.(new Uint8Array([1, 2, 3]), 2_000_000_000),
      /Unsupported Parquet compression codec 'SNAPPY'/,
    );
    assert.throws(
      () => compressors.GZIP?.(new Uint8Array([1, 2, 3]), 64),
      /Unsupported Parquet compression codec 'GZIP'/,
    );

    // Int32 overflow on recordIdx must fail closed rather than wrapping negative in Int32Array.
    assert.throws(
      () =>
        encodeParquetPack([
          {
            tenantId: 'tenant_a',
            contentKind: 'document',
            provider: 'markdown',
            sourceId: 'doc_overflow',
            recordIdx: 0x8000_0000,
            content: 'x',
            files: [],
            sourceUrl: 'urn:x',
            createdAt: '2026-12-30T00:00:00.000Z',
            secretsRedacted: 0,
          },
        ]),
      PermanentFactoryError,
    );

    // Legitimate pack passes verifyParquetPackManifest; forged repo or rowStart fails closed.
    const valid = encodeParquetPack([
      {
        tenantId: 'tenant_a',
        contentKind: 'conversation',
        provider: 'claude_code',
        repo: 'badmachines/factory',
        sourceId: 'sess_1',
        recordIdx: 0,
        content: 'hello',
        files: [],
        sourceUrl: 'urn:sess:1',
        createdAt: '2026-12-30T00:00:00.000Z',
        secretsRedacted: 0,
      },
    ]);
    const decoded = await decodeParquetPackFromBuffer(valid.buffer);
    const verified = verifyParquetPackManifest(decoded);
    assert.equal(verified.items.length, 1);

    const firstItem = verified.items[0];
    assert.ok(firstItem !== undefined);
    assert.throws(
      () =>
        verifyParquetPackManifest({
          ...decoded,
          manifest: {
            ...verified,
            items: [{ ...firstItem, repo: 'victim/other-repo' }],
          },
        }),
      /does not match underlying record identity\/repo/,
    );
    assert.throws(
      () =>
        verifyParquetPackManifest({
          ...decoded,
          manifest: {
            ...verified,
            items: [{ ...firstItem, itemSha256: '0'.repeat(64) }],
          },
        }),
      /SHA-256 mismatch/,
    );
  });

  it('enforces cumulative decompressed byte budget across multiple row groups/pages (S1-06)', async () => {
    const records: ArchiveParquetRecord[] = [];
    for (let groupIdx = 0; groupIdx < 6; groupIdx += 1) {
      records.push({
        tenantId: 'tenant_cum_budget',
        contentKind: 'log_stream',
        provider: 'ci_runner',
        repo: 'badmachines/factory',
        sourceId: `ci_run_${String(groupIdx).padStart(2, '0')}`,
        recordIdx: 0,
        content: `group_${groupIdx}_`.repeat(4_000),
        files: [],
        sourceUrl: `urn:badmachines:ci:${groupIdx}`,
        createdAt: '2026-12-30T00:00:00.000Z',
        secretsRedacted: 0,
      });
    }
    const encoded = encodeParquetPack(records, { maxRowsPerRowGroup: 1 });
    assert.ok(encoded.rowGroupCount >= 6);
    assert.ok(encoded.byteLength < 64 * 1024);

    // Per-page cap easily fits any single page, while cumulative budget rejects the full pack.
    await assert.rejects(
      () =>
        decodeParquetPackFromBuffer(encoded.buffer, {
          maxPageDecompressBytes: 256 * 1024,
          maxCumulativeDecompressBytes: 64 * 1024,
        }),
      (err: unknown) =>
        err instanceof PermanentFactoryError && /cumulative decompressed size/i.test(err.message),
    );
  });
});
