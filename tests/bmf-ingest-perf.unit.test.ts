/**
 * @fileoverview Unit tests for ingest performance optimizations:
 * - 4 MiB line-batched `redactLinesStream` (cross-line & chunk-boundary redaction, exact newlines, image stripping)
 * - Direct `ingestHarvestedTurns` parity with `ingestStsJsonl(..., { alreadyRedacted: true })`
 * - Bounded concurrent CAS blob uploads in `uploadParquetArchiveBatch` (concurrency, retry, missing target, abort)
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';

import { ingestHarvestedTurns, ingestStsJsonl } from '../src/adapters/memory-ingestors.js';
import { redactLinesStream, stripBase64Images } from '../src/adapters/redact.js';
import { parseCoordinatorTranscript } from '../src/adapters/session-harvester.js';
import {
  uploadParquetArchiveBatch,
  type RedactedTranscriptForParquet,
} from '../src/cli/factory-ingest-archive.js';

function makeMultiBlobTranscriptItem(
  sessionId: string,
  repo: string,
  blobCount: number,
): RedactedTranscriptForParquet {
  const lines: string[] = [];
  for (let i = 0; i < blobCount; i += 1) {
    const bigPayload = `blob-${i}-${String(i).padStart(4, '0')}-${'Z'.repeat(70 * 1024)}`;
    lines.push(
      JSON.stringify({
        type: 'user',
        uuid: `${sessionId}-u-${i}`,
        timestamp: `2026-12-30T16:00:${String(i).padStart(2, '0')}.000Z`,
        cwd: `/home/dev/src/github.com/${repo}`,
        message: { role: 'user', content: bigPayload },
      }),
    );
  }
  const redactedText = `${lines.join('\n')}\n`;
  return {
    filePath: `/home/dev/.claude/projects/${sessionId}.jsonl`,
    harness: 'claude-code',
    sessionId,
    repo,
    sha256: crypto.createHash('sha256').update(redactedText, 'utf8').digest('hex'),
    sizeBytes: Buffer.byteLength(redactedText, 'utf8'),
    mtimeMs: 1_700_000_000_000,
    redactedText,
    redactedByEdge: true,
  };
}

function extractBlobShas(args: unknown): string[] {
  if (typeof args !== 'object' || args === null || !('blobs' in args)) {
    return [];
  }
  const blobsVal = Reflect.get(args, 'blobs');
  if (!Array.isArray(blobsVal)) {
    return [];
  }
  const shas: string[] = [];
  for (const entry of blobsVal) {
    if (typeof entry === 'object' && entry !== null && 'sha256' in entry) {
      const sha = Reflect.get(entry, 'sha256');
      if (typeof sha === 'string') {
        shas.push(sha);
      }
    }
  }
  return shas;
}

describe('stripBase64Images fast path and matching', () => {
  it('returns input unchanged with zero strippedCount when no image data URI is present', () => {
    const plain = 'normal engineering log line with no embedded images';
    const res = stripBase64Images(plain);
    assert.equal(res.text, plain);
    assert.equal(res.strippedCount, 0);
  });

  it('strips both lowercase and uppercase base64 image data URIs', () => {
    const b64 = 'A'.repeat(64);
    const input = `one data:image/png;base64,${b64}|DATA:IMAGE/JPEG;base64,${b64}`;
    const res = stripBase64Images(input);
    assert.equal(res.strippedCount, 2);
    assert.equal(res.text, 'one [IMAGE_STRIPPED: image/png]|[IMAGE_STRIPPED: image/jpeg]');
  });
});

describe('redactLinesStream 4 MiB line-batched redactText', () => {
  it('redacts cross-line PEM private keys and preserves surrounding lines and exact newlines', async () => {
    const beginLine = ['-----BEGIN', 'RSA', 'PRIVATE', 'KEY-----'].join(' ');
    const endLine = ['-----END', 'RSA', 'PRIVATE', 'KEY-----'].join(' ');
    const input = `header-line\r\n${beginLine}\nMIIEowIBAAKCAQEAsecretbody\n${endLine}\ntrailer-line\n`;
    const chunks = [input.slice(0, 20), input.slice(20, 55), input.slice(55)];

    async function* generateChunks(): AsyncGenerator<string> {
      for (const chunk of chunks) {
        yield chunk;
      }
    }

    const parts: string[] = [];
    for await (const piece of redactLinesStream(generateChunks(), { stripImages: true })) {
      parts.push(piece);
    }
    const output = parts.join('');
    assert.equal(output.includes('MIIEowIBAAKCAQEAsecretbody'), false, output);
    assert.equal(output.includes(beginLine), false, output);
    assert.equal(output.includes(endLine), false, output);
    assert.equal(output, 'header-line\r\n[REDACTED]\ntrailer-line\n');
  });

  it('handles secrets across 4 MiB batch boundaries and strips images without splitting lines', async () => {
    const ghSecret = ['ghp', '9xK2mN7pQ4rT8vW1yZ5aB3cD6eF0gH2j'].join('_');
    const stripeSecret = ['sk_live', '4eC39HqLyjWDarjtT1zdp7dc'].join('_');
    const fillerLine = `${'f'.repeat(1023)}\n`;
    const imageUri = `data:image/png;base64,${'B'.repeat(48)}`;
    const secretLine = `{"img":"${imageUri}","gh":"${ghSecret}","sk":"${stripeSecret}"}\n`;

    // Place a secret line immediately before and after the ~4 MiB batch threshold.
    const prefix = fillerLine.repeat(4095);
    const fullInput = `${prefix}${secretLine}${fillerLine}${secretLine}final-no-newline`;

    async function* generateBytes(): AsyncGenerator<Uint8Array> {
      const buf = Buffer.from(fullInput, 'utf8');
      for (let i = 0; i < buf.length; i += 65_536) {
        yield buf.subarray(i, i + 65_536);
      }
    }

    const parts: string[] = [];
    for await (const chunk of redactLinesStream(generateBytes(), { stripImages: true })) {
      parts.push(chunk);
    }
    const output = parts.join('');
    assert.ok(parts.length >= 2, `expected multiple 4 MiB batches, got ${parts.length}`);
    assert.equal(output.includes(ghSecret), false);
    assert.equal(output.includes(stripeSecret), false);
    assert.equal(output.includes('data:image/png'), false);
    assert.equal(
      output.includes('[IMAGE_STRIPPED: image/png]'),
      true,
    );
    assert.equal(output.endsWith('final-no-newline'), true);
    assert.equal((output.match(/\[REDACTED\]/g) ?? []).length, 4);
    assert.equal(
      (output.match(/\n/g) ?? []).length,
      (fullInput.match(/\n/g) ?? []).length,
    );
  });
});

describe('ingestHarvestedTurns direct conversion parity', () => {
  it('matches ingestStsJsonl(harvested.stsJsonl, { alreadyRedacted: true }) exactly', async () => {
    const repo = 'badmachines/factory';
    const tenantId = 'tenant_1';
    const sessionId = 'claude-code:parity-test-1';
    const conversationId = `session:${tenantId}:${sessionId}`;
    const sourceUrl = `urn:badmachines:byo:r2_parquet:${sessionId}`;

    const rawTranscript = [
      JSON.stringify({
        type: 'user',
        uuid: 'u1',
        timestamp: '2026-12-30T10:00:00.000Z',
        cwd: '/home/dev/src/github.com/badmachines/factory',
        message: { role: 'user', content: 'Please inspect src/cli/factory-ingest.ts' },
      }),
      JSON.stringify({
        type: 'assistant',
        uuid: 'a1',
        timestamp: '2026-12-30T10:00:05.000Z',
        message: {
          role: 'assistant',
          model: 'claude-sonnet-4',
          content: [
            { type: 'text', text: 'Reading src/cli/factory-ingest.ts now.' },
            {
              type: 'tool_use',
              id: 'call_1',
              name: 'read_file',
              input: { path: 'src/cli/factory-ingest.ts' },
            },
          ],
        },
      }),
      JSON.stringify({
        type: 'user',
        uuid: 't1',
        timestamp: '2026-12-30T10:00:06.000Z',
        message: {
          role: 'user',
          content: [
            {
              type: 'tool_result',
              tool_use_id: 'call_1',
              content: `line1\n${'x'.repeat(800)}`,
            },
          ],
        },
      }),
    ].join('\n');

    const withJsonl = await parseCoordinatorTranscript(rawTranscript, {
      format: 'claude-code',
      repo,
      tenantId,
      sessionId,
      onSecret: 'redact',
      alreadyRedacted: true,
      toolOutputHeadChars: 200,
    });
    const skippedJsonl = await parseCoordinatorTranscript(rawTranscript, {
      format: 'claude-code',
      repo,
      tenantId,
      sessionId,
      onSecret: 'redact',
      alreadyRedacted: true,
      skipStsJsonl: true,
      toolOutputHeadChars: 200,
    });

    assert.ok(withJsonl.stsJsonl.length > 0);
    assert.equal(skippedJsonl.stsJsonl, '');

    const fromJsonl = ingestStsJsonl(withJsonl.stsJsonl, {
      repo,
      tenantId,
      conversationId,
      sourceUrl,
      onSecret: 'redact',
      alreadyRedacted: true,
      toolOutputHeadChars: 200,
    });
    const fromTurns = ingestHarvestedTurns(skippedJsonl.header, skippedJsonl.turns, {
      repo,
      tenantId,
      conversationId,
      sourceUrl,
      onSecret: 'redact',
      alreadyRedacted: true,
      toolOutputHeadChars: 200,
    });

    assert.deepEqual(fromTurns, fromJsonl);
  });
});

describe('uploadParquetArchiveBatch concurrent CAS blob uploads', () => {
  it('uploads multiple missing CAS blobs concurrently, retries 503, and enforces missing targets', async () => {
    const serverUrl = 'https://factory.example.test';
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const server = new Server({ name: 'test-factory', version: '1.0.0' }, { capabilities: { tools: {} } });

    let omitOneTarget = false;
    let firstBlobUrl = '';

    server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const args = request.params.arguments ?? {};
      const action = Reflect.get(args, 'action');
      if (action === 'archive_pack_init') {
        return {
          structuredContent: {
            status: 'upload_required',
            uploadMode: 'r2_parquet_direct',
            uploadId: 'upload_1',
            packId: 'pack_1',
            requestState: 'state_1',
            uploadTarget: {
              url: `${serverUrl}/pack`,
              method: 'PUT',
              headers: { 'content-type': 'application/vnd.apache.parquet' },
              maxBytes: 16 * 1024 * 1024,
            },
            allowedUploadOrigins: [serverUrl],
          },
          content: [],
        };
      }
      if (action === 'archive_blobs_check') {
        const shas = extractBlobShas(args);
        const targetShas = omitOneTarget ? shas.slice(1) : shas;
        firstBlobUrl = `${serverUrl}/blob/${targetShas[0] ?? ''}`;
        return {
          structuredContent: {
            status: 'archive_blobs_check',
            existingSha256s: [],
            uploadTargets: targetShas.map((sha) => ({
              sha256: sha,
              objectKey: `cas/${sha}`,
              stagedObjectKey: `staged/${sha}`,
              compression: 'zstd',
              url: `${serverUrl}/blob/${sha}`,
              method: 'PUT',
              headers: {},
            })),
            allowedUploadOrigins: [serverUrl],
          },
          content: [],
        };
      }
      if (action === 'archive_pack_finalize') {
        return {
          structuredContent: {
            status: 'ingested',
            archivePackId: 'pack_1',
          },
          content: [],
        };
      }
      return {
        isError: true,
        content: [{ type: 'text', text: `Unexpected action: ${String(action)}` }],
      };
    });

    await server.connect(serverTransport);
    const client = new Client({ name: 'test-client', version: '1.0.0' });
    await client.connect(clientTransport);

    try {
      let inFlight = 0;
      let maxInFlight = 0;
      let retriedFirstBlob = false;
      const item = makeMultiBlobTranscriptItem('parallel-cas-1', 'badmachines/factory', 10);

      const outcome = await uploadParquetArchiveBatch({
        mcpClient: client,
        serverUrl,
        tenantId: 'tenant_1',
        repo: 'badmachines/factory',
        items: [item],
        noWait: false,
        sleepMs: async (): Promise<void> => undefined,
        nowMs: (): number => 1_700_000_000_000,
        fetchFn: async (input): Promise<Response> => {
          const url = String(input);
          if (url.includes('/blob/')) {
            inFlight += 1;
            maxInFlight = Math.max(maxInFlight, inFlight);
            await new Promise<void>((resolve) => {
              setTimeout(resolve, 25);
            });
            inFlight -= 1;
            if (!retriedFirstBlob && url === firstBlobUrl) {
              retriedFirstBlob = true;
              return new Response('temporary overload', { status: 503 });
            }
          }
          return new Response('', { status: 200 });
        },
      });

      assert.equal(outcome.kind, 'completed');
      assert.equal(outcome.status, 'ingested');
      assert.equal(outcome.uploadedBlobCount, 10);
      assert.equal(retriedFirstBlob, true);
      assert.ok(maxInFlight > 1, `expected concurrent blob uploads, maxInFlight=${maxInFlight}`);

      omitOneTarget = true;
      await assert.rejects(
        () =>
          uploadParquetArchiveBatch({
            mcpClient: client,
            serverUrl,
            tenantId: 'tenant_1',
            repo: 'badmachines/factory',
            items: [item],
            noWait: false,
            sleepMs: async (): Promise<void> => undefined,
            nowMs: (): number => 1_700_000_000_000,
            fetchFn: async (): Promise<Response> => new Response('', { status: 200 }),
          }),
        /omitted upload targets for missing CAS blob/,
      );

      omitOneTarget = false;
      const controller = new AbortController();
      await assert.rejects(
        () =>
          uploadParquetArchiveBatch({
            mcpClient: client,
            serverUrl,
            tenantId: 'tenant_1',
            repo: 'badmachines/factory',
            items: [item],
            noWait: false,
            signal: controller.signal,
            sleepMs: async (): Promise<void> => undefined,
            nowMs: (): number => 1_700_000_000_000,
            fetchFn: async (input, init): Promise<Response> => {
              if (String(input).includes('/blob/')) {
                controller.abort(new DOMException('cancelled', 'AbortError'));
                init?.signal?.throwIfAborted();
              }
              return new Response('', { status: 200 });
            },
          }),
      );
    } finally {
      await client.close();
      await server.close();
    }
  });
});
