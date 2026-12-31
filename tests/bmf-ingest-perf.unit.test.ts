/**
 * @fileoverview Unit tests for ingest performance optimizations:
 * - 1 MiB ordered parallel line-batched `redactLinesStream` (cross-line & chunk-boundary redaction, deterministic order/SHA-256, image stripping)
 * - Custom secret-rule Aho-Corasick `keywords` (NATS seed, JDBC password/PWD, shell-stdin echo/printf)
 * - Direct `ingestHarvestedTurns` parity with `ingestStsJsonl(..., { alreadyRedacted: true })`
 * - Bounded concurrent CAS blob uploads in `uploadParquetArchiveBatch` (concurrency, retry, missing target, abort)
 * - Async-after-commit default (`wait: false`) persisting `processing` ledger entries + parallel `--wait` polling
 * - Parallel `discoverAllLocalTranscripts` parity with `huihua` metadata priority
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';

import { ingestHarvestedTurns, ingestStsJsonl } from '../src/adapters/memory-ingestors.js';
import {
  redactLinesStream,
  redactTextAsync,
  scanSecretsAsync,
  stripBase64Images,
} from '../src/adapters/redact.js';
import { parseCoordinatorTranscript } from '../src/adapters/session-harvester.js';
import {
  uploadParquetArchiveBatch,
  type RedactedTranscriptForParquet,
} from '../src/cli/factory-ingest-archive.js';
import {
  discoverAllLocalTranscripts,
  formatFactoryIngestReportHuman,
  formatQueuedBackgroundSummary,
  loadIngestLedger,
  runFactoryIngest,
} from '../src/cli/factory-ingest.js';
import { MCP_ARCHIVE_PARQUET_EXTENSION_URI } from '../src/contracts/ingest-limits.js';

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

describe('redactLinesStream 1 MiB ordered parallel line-batched redactText', () => {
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

  it('handles secrets across 1 MiB parallel batch boundaries with deterministic order and SHA-256', async () => {
    const ghSecret = ['ghp', '9xK2mN7pQ4rT8vW1yZ5aB3cD6eF0gH2j'].join('_');
    const stripeSecret = ['sk_live', '4eC39HqLyjWDarjtT1zdp7dc'].join('_');
    const imageUri = `data:image/png;base64,${'B'.repeat(48)}`;

    // Build > 4 MiB across 5+ ordered 1 MiB batches with unique sequence prefixes and secrets at boundaries.
    const lines: string[] = [];
    for (let i = 0; i < 4500; i += 1) {
      const seq = String(i).padStart(4, '0');
      if (i === 1000 || i === 2500) {
        lines.push(`{"seq":"${seq}","img":"${imageUri}","gh":"${ghSecret}","sk":"${stripeSecret}"}\n`);
      } else {
        lines.push(`{"seq":"${seq}","pad":"${'f'.repeat(1000)}"}\n`);
      }
    }
    lines.push('final-no-newline');
    const fullInput = lines.join('');

    async function* generateBytes(): AsyncGenerator<Uint8Array> {
      const buf = Buffer.from(fullInput, 'utf8');
      for (let i = 0; i < buf.length; i += 65_536) {
        yield buf.subarray(i, i + 65_536);
      }
    }

    const partsA: string[] = [];
    for await (const chunk of redactLinesStream(generateBytes(), { stripImages: true })) {
      partsA.push(chunk);
    }
    const outputA = partsA.join('');

    const partsB: string[] = [];
    for await (const chunk of redactLinesStream(generateBytes(), { stripImages: true })) {
      partsB.push(chunk);
    }
    const outputB = partsB.join('');

    const shaA = crypto.createHash('sha256').update(outputA, 'utf8').digest('hex');
    const shaB = crypto.createHash('sha256').update(outputB, 'utf8').digest('hex');
    assert.equal(shaA, shaB);
    assert.ok(partsA.length >= 4, `expected >= 4 1 MiB batches, got ${partsA.length}`);
    assert.equal(outputA.includes(ghSecret), false);
    assert.equal(outputA.includes(stripeSecret), false);
    assert.equal(outputA.includes('data:image/png'), false);
    assert.equal(outputA.includes('[IMAGE_STRIPPED: image/png]'), true);
    assert.equal(outputA.endsWith('final-no-newline'), true);
    assert.equal((outputA.match(/\[REDACTED\]/g) ?? []).length, 4);
    assert.equal(
      (outputA.match(/\n/g) ?? []).length,
      (fullInput.match(/\n/g) ?? []).length,
    );

    // Verify strict monotonic sequence ordering across all parallel batches.
    const seqMatches = [...outputA.matchAll(/"seq":"(\d{4})"/g)].map((m) => Number(m[1]));
    assert.equal(seqMatches.length, 4500);
    for (let i = 0; i < seqMatches.length; i += 1) {
      assert.equal(seqMatches[i], i);
    }
  });
});

describe('custom secret rules with Aho-Corasick keywords', () => {
  it('matches and redacts nats-nkey-seed, jdbc-password-param (including uppercase PWD=), and shell-stdin-secret', async () => {
    const natsSeed = `SU${'A'.repeat(56)}`;
    const jdbcPw = 'JdbcPassw0rd99!';
    const odbcPwd = 'OdbcUpperPw88!';
    const sopsTok = 'sops-stdin-secret-tok';
    const vaultTok = 'vault-stdin-secret-tok';

    const cases: readonly { readonly ruleId: string; readonly input: string; readonly secret: string }[] = [
      { ruleId: 'nats-nkey-seed', input: `nats seed ${natsSeed} end`, secret: natsSeed },
      {
        ruleId: 'jdbc-password-param',
        input: `jdbc:mysql://db.internal:3306/app;password=${jdbcPw};ssl=true`,
        secret: jdbcPw,
      },
      {
        ruleId: 'jdbc-password-param',
        input: `Data Source=sql.internal;Initial Catalog=app;PWD=${odbcPwd};Encrypt=True`,
        secret: odbcPwd,
      },
      {
        ruleId: 'shell-stdin-secret',
        input: `echo '${sopsTok}' | sops set secrets.yaml '["KEY"]' 'val'`,
        secret: sopsTok,
      },
      {
        ruleId: 'shell-stdin-secret',
        input: `printf '${vaultTok}' | vault kv put secret/app token=-`,
        secret: vaultTok,
      },
    ];

    for (const tc of cases) {
      const scanned = await scanSecretsAsync(tc.input);
      assert.ok(
        scanned.matchedRules.includes(tc.ruleId),
        `expected rule ${tc.ruleId} to match ${tc.input}, got ${JSON.stringify(scanned.matchedRules)}`,
      );
      const redacted = await redactTextAsync(tc.input);
      assert.equal(redacted.includes(tc.secret), false, `secret leaked in: ${redacted}`);
      assert.ok(redacted.includes('[REDACTED]'), `expected [REDACTED] in: ${redacted}`);
    }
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
        wait: false,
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
            wait: false,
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
            wait: false,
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

function mockAsyncExecGit(args: readonly string[]): Promise<string | null> {
  const joined = args.join(' ');
  if (joined.includes('badmachines/factory')) {
    return Promise.resolve('https://github.com/badmachines/factory.git');
  }
  if (joined.includes('badmachines/other')) {
    return Promise.resolve('https://github.com/badmachines/other.git');
  }
  return Promise.resolve(null);
}

describe('async-after-commit ingest default and parallel --wait polling', () => {
  it('returns immediately on processing, persists archivePackId in ledger, skips on re-run, and polls all packs in parallel with --wait', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'bmf-async-commit-'));
    const fakeHome = path.join(tmpDir, 'home');
    const stateDir = path.join(tmpDir, 'state');
    const configDir = path.join(tmpDir, 'config');
    const claudeDir = path.join(fakeHome, '.claude', 'projects', 'proj-async');
    await fs.mkdir(claudeDir, { recursive: true });
    await fs.mkdir(stateDir, { recursive: true });
    await fs.mkdir(configDir, { recursive: true });

    const makeSessionFile = async (name: string, repo: string): Promise<void> => {
      const content = `${JSON.stringify({
        type: 'user',
        uuid: `u-${name}`,
        timestamp: '2026-12-31T08:00:00.000Z',
        cwd: `/home/dev/src/github.com/${repo}`,
        message: { role: 'user', content: `hello from ${name}` },
      })}\n`;
      await fs.writeFile(path.join(claudeDir, name), content, 'utf8');
    };
    await makeSessionFile('pack-a.jsonl', 'badmachines/factory');
    await makeSessionFile('pack-b.jsonl', 'badmachines/other');

    const env = { FACTORY_STATE_DIR: stateDir, FACTORY_CONFIG_DIR: configDir };
    const tenantId = 'tenant_async_1';
    const finalizeCallsByState = new Map<string, number>();
    const finalizeEvents: string[] = [];
    let pollInFlight = 0;
    let maxPollInFlight = 0;
    let seq = 0;
    let failSecondPackOnPoll = false;
    let serverOrigin = '';

    const repositories = ['badmachines/factory', 'badmachines/other'];
    const httpServer = http.createServer((req, res) => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'GET' && reqUrl.pathname === '/v1/auth/me') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            authenticated: true,
            tenantId,
            allowedRepos: repositories,
            tenants: [{ tenantId, accountLogin: 'badmachines', allowedRepos: repositories }],
          }),
        );
        return;
      }
      if (
        req.method === 'GET' &&
        reqUrl.pathname === `/v1/tenants/${encodeURIComponent(tenantId)}/repositories`
      ) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            tenantId,
            repositories: repositories.map((repo) => ({ repo, enabled: true })),
          }),
        );
        return;
      }
      if (req.method === 'PUT' && reqUrl.pathname.startsWith('/r2-put/')) {
        req.resume();
        req.on('end', () => res.writeHead(200).end());
        return;
      }
      if (req.method === 'POST' && reqUrl.pathname === '/v1/mcp') {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => {
          void (async (): Promise<void> => {
            const mcpServer = new Server(
              { name: 'mock-async-factory', version: '1.0.0' },
              {
                capabilities: {
                  tools: {},
                  extensions: { [MCP_ARCHIVE_PARQUET_EXTENSION_URI]: {} },
                },
              },
            );
            mcpServer.setRequestHandler(CallToolRequestSchema, async (toolReq) => {
              const args = toolReq.params.arguments ?? {};
              const action = typeof args['action'] === 'string' ? args['action'] : '';
              if (action === 'archive_pack_init') {
                seq += 1;
                const state = `state_${seq}`;
                return {
                  structuredContent: {
                    status: 'upload_required',
                    uploadMode: 'r2_parquet_direct',
                    uploadId: `upload_${seq}`,
                    packId: `pack_${seq}`,
                    requestState: state,
                    uploadTarget: {
                      url: `${serverOrigin}/r2-put/${seq}`,
                      method: 'PUT',
                      headers: { 'content-type': 'application/vnd.apache.parquet' },
                      maxBytes: 1024 * 1024,
                    },
                    allowedUploadOrigins: [serverOrigin],
                  },
                  content: [],
                };
              }
              if (action === 'archive_pack_finalize') {
                const state = typeof args['requestState'] === 'string' ? args['requestState'] : '';
                const count = (finalizeCallsByState.get(state) ?? 0) + 1;
                finalizeCallsByState.set(state, count);
                finalizeEvents.push(`${state}#${count}`);
                if (count === 1) {
                  return {
                    structuredContent: {
                      status: 'processing',
                      archivePackId: `pack_for_${state}`,
                      temporalWorkflowId: `wf_for_${state}`,
                      pollAgain: true,
                    },
                    content: [],
                  };
                }
                pollInFlight += 1;
                maxPollInFlight = Math.max(maxPollInFlight, pollInFlight);
                await new Promise<void>((resolve) => {
                  setTimeout(resolve, 40);
                });
                pollInFlight -= 1;
                if (failSecondPackOnPoll && state.endsWith('_4')) {
                  return {
                    structuredContent: {
                      status: 'failed',
                      archivePackId: `pack_for_${state}`,
                      error: 'temporal activity failed',
                    },
                    content: [],
                  };
                }
                return {
                  structuredContent: {
                    status: 'ingested',
                    archivePackId: `pack_for_${state}`,
                    temporalWorkflowId: `wf_for_${state}`,
                    turnsIngested: 1,
                    factsWritten: 1,
                    edgesWritten: 2,
                  },
                  content: [],
                };
              }
              return {
                isError: true,
                content: [{ type: 'text', text: `Unexpected action: ${action}` }],
              };
            });

            const transport = new StreamableHTTPServerTransport({ enableJsonResponse: true });
            await mcpServer.connect(transport);
            const rawBody = Buffer.concat(chunks).toString('utf8');
            const parsedBody: unknown = rawBody.length > 0 ? JSON.parse(rawBody) : undefined;
            await transport.handleRequest(req, res, parsedBody);
            await mcpServer.close();
          })();
        });
        return;
      }
      res.writeHead(404).end();
    });

    await new Promise<void>((resolve) => {
      httpServer.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = httpServer.address();
    assert.ok(addr !== null && typeof addr === 'object');
    serverOrigin = `http://127.0.0.1:${addr.port}`;

    try {
      // 1. Default (wait omitted -> false): calls archive_pack_finalize ONCE per pack, returns processing, persists ledger.
      const firstReport = await runFactoryIngest({
        archiveMode: 'parquet',
        homeDir: fakeHome,
        platform: 'linux',
        env,
        serverUrl: serverOrigin,
        accessTokenOverride: 'test_bearer_token',
        execGit: mockAsyncExecGit,
      });
      assert.equal(firstReport.ok, true);
      assert.equal(firstReport.counts.processing, 2);
      assert.equal(firstReport.counts.ingested, 0);
      assert.equal(finalizeCallsByState.get('state_1'), 1);
      assert.equal(finalizeCallsByState.get('state_2'), 1);
      assert.equal(
        formatQueuedBackgroundSummary(firstReport),
        'Queued 2 transcripts across 2 packs · server indexing in background',
      );
      assert.ok(
        formatFactoryIngestReportHuman(firstReport).includes(
          'Queued 2 transcripts across 2 packs · server indexing in background',
        ),
      );

      const ledgerAfterFirst = await loadIngestLedger(env, fakeHome);
      const processingEntries = Object.values(ledgerAfterFirst.entries);
      assert.equal(processingEntries.length, 2);
      for (const entry of processingEntries) {
        assert.equal(entry.status, 'processing');
        assert.ok(entry.archivePackId?.startsWith('pack_for_state_'));
        assert.ok(entry.temporalWorkflowId?.startsWith('wf_for_state_'));
      }

      // 2. Re-run skips already-queued packs in 0 ms as unchanged.
      const secondReport = await runFactoryIngest({
        archiveMode: 'parquet',
        homeDir: fakeHome,
        platform: 'linux',
        env,
        serverUrl: serverOrigin,
        accessTokenOverride: 'test_bearer_token',
        execGit: mockAsyncExecGit,
      });
      assert.equal(secondReport.ok, true);
      assert.equal(secondReport.counts.unchanged, 2);
      assert.equal(secondReport.counts.processing, 0);
      assert.equal(seq, 2);

      // 3. With wait: true + force: true, commits ALL chunks first then polls both packs in parallel.
      finalizeEvents.length = 0;
      failSecondPackOnPoll = true;
      const waitReport = await runFactoryIngest({
        archiveMode: 'parquet',
        homeDir: fakeHome,
        platform: 'linux',
        env,
        serverUrl: serverOrigin,
        accessTokenOverride: 'test_bearer_token',
        wait: true,
        force: true,
        pollIntervalMs: 5,
        sleepMs: async (): Promise<void> => undefined,
        execGit: mockAsyncExecGit,
      });
      assert.equal(waitReport.ok, false);
      assert.equal(waitReport.counts.ingested, 1);
      assert.equal(waitReport.counts.failed, 1);
      assert.deepEqual(finalizeEvents.slice(0, 2).toSorted(), ['state_3#1', 'state_4#1']);
      assert.ok(maxPollInFlight >= 2, `expected parallel pack polling, maxPollInFlight=${maxPollInFlight}`);

      // Ledger transitions state_3 -> ingested and drops failed state_4 so next run retries it.
      const ledgerAfterWait = await loadIngestLedger(env, fakeHome);
      const remainingEntries = Object.values(ledgerAfterWait.entries);
      assert.equal(remainingEntries.length, 1);
      assert.equal(remainingEntries[0]?.status, 'ingested');
    } finally {
      await new Promise<void>((resolve) => {
        httpServer.close(() => resolve());
      });
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('discoverAllLocalTranscripts parallel parity', () => {
  it('merges huihua metadata and recursive harness walks deterministically across harnesses', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'bmf-parallel-discover-'));
    try {
      const claudeDir = path.join(tmpDir, '.claude', 'projects', '-home-dev-src-github-com-badmachines-bmf');
      const antigravityDir = path.join(tmpDir, '.gemini', 'antigravity', 'brain', 'sess-ag-1', '.system_generated', 'logs');
      const geminiDir = path.join(tmpDir, '.gemini', 'tmp', 'proj', 'chats');
      await fs.mkdir(claudeDir, { recursive: true });
      await fs.mkdir(antigravityDir, { recursive: true });
      await fs.mkdir(geminiDir, { recursive: true });

      const claudeFile = path.join(claudeDir, '11111111-1111-1111-1111-111111111111.jsonl');
      await fs.writeFile(
        claudeFile,
        `${JSON.stringify({
          type: 'user',
          sessionId: '11111111-1111-1111-1111-111111111111',
          cwd: '/home/dev/src/github.com/badmachines/bmf',
          timestamp: '2026-12-31T08:00:00.000Z',
          message: { role: 'user', content: 'test' },
        })}\n`,
        'utf8',
      );
      const agFile = path.join(antigravityDir, 'transcript.jsonl');
      await fs.writeFile(agFile, '{"role":"user","content":"ag"}\n', 'utf8');
      const geminiFile = path.join(geminiDir, 'session-2026-12-31.json');
      await fs.writeFile(geminiFile, '{"messages":[]}\n', 'utf8');

      const discoveredA = await discoverAllLocalTranscripts({ homeDir: tmpDir, platform: 'linux' });
      const discoveredB = await discoverAllLocalTranscripts({ homeDir: tmpDir, platform: 'linux' });

      assert.deepEqual(discoveredA, discoveredB);
      assert.equal(discoveredA.length, 3);
      assert.deepEqual(
        discoveredA.map((d) => d.filePath),
        [claudeFile, agFile, geminiFile].toSorted((a, b) => a.localeCompare(b)),
      );
      const claudeEntry = discoveredA.find((d) => d.filePath === claudeFile);
      assert.equal(claudeEntry?.harness, 'claude-code');
      assert.equal(claudeEntry?.cwd, '/home/dev/src/github.com/badmachines/bmf');
      assert.equal(discoveredA.find((d) => d.filePath === agFile)?.harness, 'antigravity');
      assert.equal(discoveredA.find((d) => d.filePath === geminiFile)?.harness, 'gemini-cli');
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
