/**
 * @fileoverview Unit tests verifying deferred embedding telemetry propagation
 * (`embeddingsDeferred`, `chunksPendingEmbedding`, `embedError`) from
 * `archive_pack_finalize` through `uploadParquetArchiveBatch`, `runFactoryIngest`,
 * `--json` output, `formatFactoryIngestReportHuman`, and `renderIngestSummary`.
 */

import assert from 'node:assert/strict';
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

import { createBmfUi } from '../src/cli/bmf-ui.js';
import { renderIngestSummary } from '../src/cli/bmf-ui.js';
import { runFactoryCli } from '../src/cli/factory-cli.js';
import {
  formatDeferredEmbeddingsSummary,
  formatFactoryIngestReportHuman,
  partitionIngestItemsByRawBytes,
  runFactoryIngest,
  stageClientRedactedTranscript,
  type FactoryIngestReport,
} from '../src/cli/factory-ingest.js';
import {
  buildParquetArchiveBatchForTranscripts,
  uploadParquetArchiveBatch,
  type RedactedTranscriptForParquet,
} from '../src/cli/factory-ingest-archive.js';
import { redactLinesStream, spliceGitleaksFindings } from '../src/adapters/redact.js';
import { MCP_ARCHIVE_PARQUET_EXTENSION_URI } from '../src/contracts/ingest-limits.js';
import { decodeParquetPackFromBuffer } from '../src/storage/parquet-pack.js';

function makeTranscriptItem(sessionId: string, repo: string): RedactedTranscriptForParquet {
  const redactedText = JSON.stringify({
    type: 'user',
    uuid: `${sessionId}-u1`,
    timestamp: '2026-12-30T16:00:00.000Z',
    cwd: `/home/dev/src/github.com/${repo}`,
    message: { role: 'user', content: `Deferred embedding test for ${sessionId}` },
  });
  return {
    filePath: `/home/dev/.claude/projects/${sessionId}.jsonl`,
    harness: 'claude-code',
    sessionId,
    repo,
    sha256: 'a'.repeat(64),
    sizeBytes: Buffer.byteLength(redactedText, 'utf8'),
    mtimeMs: 1_700_000_000_000,
    redactedText,
    redactedByEdge: true,
  };
}

function makeMinimalReport(overrides: {
  readonly dryRun?: boolean;
  readonly chunksPendingEmbedding: number;
  readonly packsEmbeddingsDeferred: number;
}): FactoryIngestReport {
  return {
    ok: true,
    serverUrl: 'https://factory.badmachines.ai',
    dryRun: overrides.dryRun ?? false,
    force: false,
    discovered: 1,
    counts: {
      ingested: overrides.dryRun === true ? 0 : 1,
      processing: 0,
      unchanged: 0,
      skipped: 0,
      failed: 0,
      dryRun: overrides.dryRun === true ? 1 : 0,
    },
    skippedByReason: {},
    totals: {
      turnsIngested: 12,
      factsWritten: 3,
      edgesWritten: 8,
      chunksPendingEmbedding: overrides.chunksPendingEmbedding,
      packsEmbeddingsDeferred: overrides.packsEmbeddingsDeferred,
    },
    temporalWorkflowIds: ['wf-test-1'],
    items: [
      {
        filePath: '/home/dev/.claude/projects/s1.jsonl',
        harness: 'claude-code',
        sessionId: 's1',
        repo: 'badmachines/factory',
        sizeBytes: 512,
        status: overrides.dryRun === true ? 'dry_run' : 'ingested',
        turnsIngested: 12,
        factsWritten: 3,
        edgesWritten: 8,
        ...(overrides.chunksPendingEmbedding > 0
          ? { chunksPendingEmbedding: overrides.chunksPendingEmbedding }
          : {}),
        ...(overrides.packsEmbeddingsDeferred > 0 ? { embeddingsDeferred: true } : {}),
      },
    ],
  };
}

const okPutFetch: typeof fetch = async (): Promise<Response> =>
  new Response(null, { status: 200 });

async function mockTenantFirstExecGit(args: readonly string[]): Promise<string | null> {
  const joined = args.join(' ');
  if (joined.includes('badmachines/factory')) {
    return 'https://github.com/badmachines/factory.git';
  }
  if (joined.includes('badmachines/scratch-lab')) {
    return 'https://github.com/badmachines/scratch-lab.git';
  }
  if (joined.includes('outsider-corp/secret-app')) {
    return 'https://github.com/outsider-corp/secret-app.git';
  }
  return null;
}

describe('bmf ingest deferred embedding UX', () => {
  it('parses and returns embeddingsDeferred, chunksPendingEmbedding, and embedError from archive_pack_finalize', async () => {
    const serverUrl = 'http://127.0.0.1:4199';
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const server = new Server(
      { name: 'mock-factory-mcp', version: '1.0.0' },
      { capabilities: { tools: {} } },
    );

    const finalizeResponses: Array<Record<string, unknown>> = [
      {
        status: 'ingested',
        archivePackId: 'pack_deferred_1',
        temporalWorkflowId: 'wf_1',
        turnsIngested: 1,
        factsWritten: 2,
        edgesWritten: 4,
        chunksPendingEmbedding: 2265,
        embeddingsDeferred: true,
        embedError: 'Deferred: pack exceeds inline embedding chunk budget (2265 > 32)',
      },
      {
        status: 'ingested',
        archivePackId: 'pack_clean_2',
        temporalWorkflowId: 'wf_2',
        turnsIngested: 1,
        factsWritten: 1,
        edgesWritten: 2,
      },
      {
        status: 'processing',
        archivePackId: 'pack_timeout_3',
        temporalWorkflowId: 'wf_3',
        pollAgain: true,
      },
    ];
    let finalizeIndex = 0;

    server.setRequestHandler(CallToolRequestSchema, async (req) => {
      const args = req.params.arguments ?? {};
      const action = typeof args['action'] === 'string' ? args['action'] : '';
      if (action === 'archive_pack_init') {
        const packNum = finalizeIndex + 1;
        return {
          structuredContent: {
            status: 'upload_required',
            uploadMode: 'r2_parquet_direct',
            uploadId: `upload_${packNum}`,
            packId: `pack_${packNum}`,
            requestState: `state_${packNum}`,
            uploadTarget: {
              url: `${serverUrl}/upload/${packNum}`,
              method: 'PUT',
              headers: { 'content-type': 'application/vnd.apache.parquet' },
              maxBytes: 1024 * 1024,
            },
            allowedUploadOrigins: [serverUrl],
          },
          content: [],
        };
      }
      if (action === 'archive_pack_finalize') {
        const next = finalizeResponses[finalizeIndex];
        finalizeIndex += 1;
        return {
          structuredContent: next ?? { status: 'failed', error: 'unexpected finalize call' },
          content: [],
        };
      }
      return {
        isError: true,
        content: [{ type: 'text', text: `Unexpected action: ${action}` }],
      };
    });

    await server.connect(serverTransport);
    const client = new Client({ name: 'test-client', version: '1.0.0' });
    await client.connect(clientTransport);

    try {
      const common = {
        mcpClient: client,
        serverUrl,
        tenantId: 'tenant_1',
        repo: 'badmachines/factory',
        items: [makeTranscriptItem('session_a', 'badmachines/factory')],
        noWait: false,
        fetchFn: okPutFetch,
        sleepMs: async (): Promise<void> => undefined,
        nowMs: (): number => 1_700_000_000_000,
      };

      const deferred = await uploadParquetArchiveBatch(common);
      assert.equal(deferred.kind, 'completed');
      assert.equal(deferred.status, 'ingested');
      assert.equal(deferred.archivePackId, 'pack_deferred_1');
      assert.equal(deferred.chunksPendingEmbedding, 2265);
      assert.equal(deferred.embeddingsDeferred, true);
      assert.equal(
        deferred.embedError,
        'Deferred: pack exceeds inline embedding chunk budget (2265 > 32)',
      );

      const clean = await uploadParquetArchiveBatch(common);
      assert.equal(clean.kind, 'completed');
      assert.equal(clean.status, 'ingested');
      assert.equal(clean.chunksPendingEmbedding, undefined);
      assert.equal(clean.embeddingsDeferred, undefined);
      assert.equal(clean.embedError, undefined);

      const timedOut = await uploadParquetArchiveBatch({
        ...common,
        pollTimeoutMs: 0,
      });
      assert.equal(timedOut.kind, 'completed');
      assert.equal(timedOut.status, 'processing');
      assert.equal(timedOut.chunksPendingEmbedding, undefined);
      assert.equal(timedOut.embeddingsDeferred, undefined);
      assert.equal(timedOut.embedError, undefined);
    } finally {
      await client.close();
      await server.close();
    }
  });

  it('propagates deferred embedding fields through runFactoryIngest without double-counting multi-file packs', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'bmf-ingest-ux-'));
    const fakeHome = path.join(tmpDir, 'home');
    const stateDir = path.join(tmpDir, 'state');
    const configDir = path.join(tmpDir, 'config');
    const claudeDir = path.join(fakeHome, '.claude', 'projects', 'proj-a');
    await fs.mkdir(claudeDir, { recursive: true });
    await fs.mkdir(stateDir, { recursive: true });
    await fs.mkdir(configDir, { recursive: true });

    const writeTranscript = async (name: string, repo: string, uuid: string): Promise<void> => {
      const repoDir = path.join(tmpDir, 'src', 'github.com', repo);
      await fs.mkdir(repoDir, { recursive: true });
      const line = JSON.stringify({
        type: 'user',
        uuid,
        timestamp: '2026-12-30T16:00:00.000Z',
        cwd: repoDir,
        message: { role: 'user', content: `Prompt for ${name}` },
      });
      await fs.writeFile(path.join(claudeDir, `${name}.jsonl`), `${line}\n`, 'utf8');
    };

    // Two transcripts in badmachines/factory share one pack; one transcript in badmachines/other forms a second pack.
    await writeTranscript('fac-1', 'badmachines/factory', 'u-fac-1');
    await writeTranscript('fac-2', 'badmachines/factory', 'u-fac-2');
    await writeTranscript('oth-1', 'badmachines/other', 'u-oth-1');

    const tenantId = 'tenant_ux';
    const repositories = ['badmachines/factory', 'badmachines/other'];
    const pendingByRepo = new Map<string, { packId: string; chunks: number; wfId: string }>([
      ['badmachines/factory', { packId: 'pack_fac', chunks: 2265, wfId: 'wf_fac' }],
      ['badmachines/other', { packId: 'pack_oth', chunks: 28_840, wfId: 'wf_oth' }],
    ]);
    const repoByState = new Map<string, string>();
    let seq = 0;
    let serverOrigin = '';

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
        req.on('end', () => {
          res.writeHead(200, { etag: '"etag-1"' }).end();
        });
        return;
      }
      if (reqUrl.pathname === '/v1/mcp') {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => {
          void (async (): Promise<void> => {
            const mcpServer = new Server(
              { name: 'mock-factory-ux', version: '1.0.0' },
              {
                capabilities: {
                  tools: {},
                  extensions: {
                    [MCP_ARCHIVE_PARQUET_EXTENSION_URI]: {},
                  },
                },
              },
            );
            mcpServer.setRequestHandler(CallToolRequestSchema, async (toolReq) => {
              const args = toolReq.params.arguments ?? {};
              const action = typeof args['action'] === 'string' ? args['action'] : '';
              const repo = typeof args['repo'] === 'string' ? args['repo'] : '';
              if (action === 'archive_pack_init') {
                seq += 1;
                const state = `state_${seq}`;
                repoByState.set(state, repo);
                const meta = pendingByRepo.get(repo);
                return {
                  structuredContent: {
                    status: 'upload_required',
                    uploadMode: 'r2_parquet_direct',
                    uploadId: `upload_${seq}`,
                    packId: meta?.packId ?? `pack_${seq}`,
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
                const finRepo = repoByState.get(state) ?? repo;
                const meta = pendingByRepo.get(finRepo);
                const pendingChunks = meta?.chunks ?? 0;
                return {
                  structuredContent: {
                    status: 'ingested',
                    archivePackId: meta?.packId ?? 'pack_unknown',
                    temporalWorkflowId: meta?.wfId ?? 'wf_unknown',
                    turnsIngested: 2,
                    factsWritten: 1,
                    edgesWritten: 3,
                    chunksPendingEmbedding: pendingChunks,
                    embeddingsDeferred: true,
                    embedError: `Deferred: pack exceeds inline embedding chunk budget (${pendingChunks} > 32)`,
                  },
                  content: [],
                };
              }
              return {
                isError: true,
                content: [{ type: 'text', text: `Unexpected action: ${action}` }],
              };
            });

            const transport = new StreamableHTTPServerTransport({
              enableJsonResponse: true,
            });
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
      const report = await runFactoryIngest({
        archiveMode: 'parquet',
        homeDir: fakeHome,
        platform: 'linux',
        env: {
          FACTORY_STATE_DIR: stateDir,
          FACTORY_CONFIG_DIR: configDir,
        },
        serverUrl: serverOrigin,
        accessTokenOverride: 'test_bearer_token',
        force: true,
        execGit: async (args) => {
          const joined = args.join(' ');
          if (joined.includes('badmachines/factory')) {
            return 'https://github.com/badmachines/factory.git';
          }
          if (joined.includes('badmachines/other')) {
            return 'https://github.com/badmachines/other.git';
          }
          return null;
        },
      });

      assert.equal(report.ok, true);
      assert.equal(report.counts.ingested, 3);
      assert.equal(report.totals.chunksPendingEmbedding, 31_105);
      assert.equal(report.totals.packsEmbeddingsDeferred, 2);

      // Every item in a deferred pack carries embeddingsDeferred + embedError.
      for (const item of report.items) {
        assert.equal(item.embeddingsDeferred, true);
        assert.match(item.embedError ?? '', /inline embedding chunk budget/);
      }

      // Pack-level chunksPendingEmbedding attaches only once per pack (matching factsWritten / edgesWritten).
      const facItems = report.items.filter((item) => item.repo === 'badmachines/factory');
      assert.equal(facItems.length, 2);
      const facPendingValues = facItems
        .map((item) => item.chunksPendingEmbedding)
        .filter((value): value is number => value !== undefined);
      assert.deepEqual(facPendingValues, [2265]);

      const othItems = report.items.filter((item) => item.repo === 'badmachines/other');
      assert.equal(othItems.length, 1);
      assert.equal(othItems[0]?.chunksPendingEmbedding, 28_840);

      // Verify JSON output round-trips all fields cleanly.
      const serialized = JSON.stringify(report);
      assert.ok(serialized.includes('"chunksPendingEmbedding":31105'));
      assert.ok(serialized.includes('"packsEmbeddingsDeferred":2'));
      assert.ok(serialized.includes('"embeddingsDeferred":true'));
      assert.ok(serialized.includes('"embedError":"Deferred: pack exceeds inline embedding chunk budget (2265 > 32)"'));

      // Verify human summary output.
      const human = formatFactoryIngestReportHuman(report);
      assert.ok(
        human.includes('Deferred embeddings: 31,105 chunks across 2 packs queued for backfill'),
        human,
      );

      // Verify @clack/prompts UI summary output.
      let uiOut = '';
      const ui = createBmfUi({
        isTty: false,
        writeStdout: (chunk) => {
          uiOut += chunk;
        },
      });
      renderIngestSummary(ui, report);
      assert.ok(uiOut.includes('Deferred embeddings'), uiOut);
      assert.ok(uiOut.includes('31,105 chunks across 2 packs queued for backfill'), uiOut);
    } finally {
      await new Promise<void>((resolve) => {
        httpServer.close(() => resolve());
      });
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('formats singular/zero cases and omits deferred line when no chunks are pending', () => {
    assert.equal(
      formatDeferredEmbeddingsSummary({ chunksPendingEmbedding: 0, packsEmbeddingsDeferred: 0 }),
      undefined,
    );
    assert.equal(
      formatDeferredEmbeddingsSummary({ chunksPendingEmbedding: 1, packsEmbeddingsDeferred: 1 }),
      '1 chunk across 1 pack queued for backfill',
    );
    assert.equal(
      formatDeferredEmbeddingsSummary({ chunksPendingEmbedding: 500, packsEmbeddingsDeferred: 0 }),
      '500 chunks queued for backfill',
    );

    const cleanReport = makeMinimalReport({
      chunksPendingEmbedding: 0,
      packsEmbeddingsDeferred: 0,
    });
    assert.equal(formatFactoryIngestReportHuman(cleanReport).includes('Deferred embeddings'), false);

    let cleanUiOut = '';
    const cleanUi = createBmfUi({
      isTty: false,
      writeStdout: (chunk) => {
        cleanUiOut += chunk;
      },
    });
    renderIngestSummary(cleanUi, cleanReport);
    assert.equal(cleanUiOut.includes('Deferred embeddings'), false);

    const dryRunReport = makeMinimalReport({
      dryRun: true,
      chunksPendingEmbedding: 100,
      packsEmbeddingsDeferred: 1,
    });
    assert.equal(formatFactoryIngestReportHuman(dryRunReport).includes('Deferred embeddings'), false);
  });

  it('supports opt-in --include-org-repos and --include-home-sessions at tenant scope while keeping external_repo strictly blocked', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'bmf-ingest-tenant-first-'));
    const fakeHome = path.join(tmpDir, 'home');
    const stateDir = path.join(tmpDir, 'state');
    const configDir = path.join(tmpDir, 'config');
    const claudeDir = path.join(fakeHome, '.claude', 'projects', 'proj-mixed');
    await fs.mkdir(claudeDir, { recursive: true });
    await fs.mkdir(stateDir, { recursive: true });
    await fs.mkdir(configDir, { recursive: true });

    const registeredDir = path.join(tmpDir, 'src', 'github.com', 'badmachines', 'factory');
    const unregisteredOrgDir = path.join(tmpDir, 'src', 'github.com', 'badmachines', 'scratch-lab');
    const externalDir = path.join(tmpDir, 'src', 'github.com', 'outsider-corp', 'secret-app');
    await fs.mkdir(registeredDir, { recursive: true });
    await fs.mkdir(unregisteredOrgDir, { recursive: true });
    await fs.mkdir(externalDir, { recursive: true });

    const writeSession = async (name: string, cwd: string, prompt: string): Promise<void> => {
      const line = JSON.stringify({
        type: 'user',
        uuid: `u-${name}`,
        timestamp: '2026-12-30T18:00:00.000Z',
        cwd,
        message: { role: 'user', content: prompt },
      });
      await fs.writeFile(path.join(claudeDir, `${name}.jsonl`), `${line}\n`, 'utf8');
    };

    await writeSession('registered', registeredDir, 'Registered repo transcript');
    await writeSession('org-unregistered', unregisteredOrgDir, 'Unregistered org repo transcript');
    await writeSession('home-session', fakeHome, 'Home directory transcript');
    await writeSession('external', externalDir, 'External org transcript that must stay blocked');

    const tenantId = 'tenant_bm';
    const initCalls: Array<{
      readonly repo: string | undefined;
      readonly tenantHeader: string | undefined;
      readonly itemRepos: readonly (string | undefined)[];
    }> = [];
    const uploadedParquetBuffers: Buffer[] = [];
    let seq = 0;
    let serverOrigin = '';

    const httpServer = http.createServer((req, res) => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'GET' && reqUrl.pathname === '/v1/auth/me') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            authenticated: true,
            tenantId,
            allowedRepos: [],
            tenants: [{ tenantId, accountLogin: 'badmachines', allowedRepos: [] }],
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
            repositories: [{ repo: 'badmachines/factory', enabled: true }],
          }),
        );
        return;
      }
      if (req.method === 'PUT' && reqUrl.pathname.startsWith('/r2-put/')) {
        const putChunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => putChunks.push(chunk));
        req.on('end', () => {
          uploadedParquetBuffers.push(Buffer.concat(putChunks));
          res.writeHead(200, { etag: '"etag-tenant"' }).end();
        });
        return;
      }
      if (reqUrl.pathname === '/v1/mcp') {
        const chunks: Buffer[] = [];
        req.on('data', (chunk: Buffer) => chunks.push(chunk));
        req.on('end', () => {
          const tenantHeader =
            typeof req.headers['x-factory-tenant-id'] === 'string'
              ? req.headers['x-factory-tenant-id']
              : undefined;
          void (async (): Promise<void> => {
            const mcpServer = new Server(
              { name: 'mock-factory-tenant-first', version: '1.0.0' },
              {
                capabilities: {
                  tools: {},
                  extensions: {
                    [MCP_ARCHIVE_PARQUET_EXTENSION_URI]: {},
                  },
                },
              },
            );
            mcpServer.setRequestHandler(CallToolRequestSchema, async (toolReq) => {
              const args = toolReq.params.arguments ?? {};
              const action = typeof args['action'] === 'string' ? args['action'] : '';
              if (action === 'archive_pack_init') {
                seq += 1;
                const rawItems = Array.isArray(args['items']) ? args['items'] : [];
                const itemRepos = rawItems.map((entry: unknown) =>
                  typeof entry === 'object' &&
                  entry !== null &&
                  'repo' in entry &&
                  typeof entry.repo === 'string'
                    ? entry.repo
                    : undefined,
                );
                initCalls.push({
                  repo: typeof args['repo'] === 'string' ? args['repo'] : undefined,
                  tenantHeader,
                  itemRepos,
                });
                return {
                  structuredContent: {
                    status: 'upload_required',
                    uploadMode: 'r2_parquet_direct',
                    uploadId: `upload_${seq}`,
                    packId: `pack_${seq}`,
                    requestState: `state_${seq}`,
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
                return {
                  structuredContent: {
                    status: 'ingested',
                    archivePackId: `pack_${seq}`,
                    temporalWorkflowId: `wf_${seq}`,
                    turnsIngested: 1,
                    factsWritten: 0,
                    edgesWritten: 0,
                  },
                  content: [],
                };
              }
              return {
                isError: true,
                content: [{ type: 'text', text: `Unexpected action: ${action}` }],
              };
            });

            const transport = new StreamableHTTPServerTransport({
              enableJsonResponse: true,
            });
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

    const env = {
      FACTORY_STATE_DIR: stateDir,
      FACTORY_CONFIG_DIR: configDir,
    };

    try {
      // 1. Default behavior skips unregistered_org_repo, home_dir_session, and external_repo.
      const defaultDry = await runFactoryIngest({
        archiveMode: 'parquet',
        homeDir: fakeHome,
        platform: 'linux',
        env,
        serverUrl: serverOrigin,
        accessTokenOverride: 'test_bearer_token',
        dryRun: true,
        execGit: mockTenantFirstExecGit,
      });
      assert.equal(defaultDry.ok, true);
      assert.equal(defaultDry.counts.dryRun, 1);
      assert.deepEqual(defaultDry.skippedByReason, {
        unregistered_org_repo: 1,
        home_dir_session: 1,
        external_repo: 1,
      });

      // 2. `--archive-mode jwe_legacy` rejects opt-in tenant-scoped flags cleanly (fail-closed).
      await assert.rejects(
        () =>
          runFactoryIngest({
            archiveMode: 'jwe_legacy',
            includeOrgRepos: true,
            homeDir: fakeHome,
            platform: 'linux',
            env,
            serverUrl: serverOrigin,
            accessTokenOverride: 'test_bearer_token',
            dryRun: true,
            execGit: mockTenantFirstExecGit,
          }),
        /require direct R2 Parquet mode/i,
      );

      // 3. `--include-org-repos` + `--include-home-sessions` ingests registered + org repo + home session
      //    while external_repo stays strictly blocked!
      const liveReport = await runFactoryIngest({
        archiveMode: 'parquet',
        includeOrgRepos: true,
        includeHomeSessions: true,
        homeDir: fakeHome,
        platform: 'linux',
        env,
        serverUrl: serverOrigin,
        accessTokenOverride: 'test_bearer_token',
        execGit: mockTenantFirstExecGit,
      });
      assert.equal(liveReport.ok, true);
      assert.equal(liveReport.counts.ingested, 3);
      assert.deepEqual(liveReport.skippedByReason, { external_repo: 1 });
      assert.equal(
        liveReport.items.find((i) => i.repo === 'outsider-corp/secret-app')?.reason,
        'external_repo',
      );
      assert.equal(
        liveReport.items.find((i) => i.repo === 'badmachines/scratch-lab')?.status,
        'ingested',
      );
      assert.equal(
        liveReport.items.find((i) => i.filePath.endsWith('home-session.jsonl'))?.status,
        'ingested',
      );

      // Verify MCP archive_pack_init calls: one repo-scoped call for badmachines/factory,
      // and one tenant-scoped call (`repo: undefined`) for the org repo + home session!
      assert.equal(initCalls.length, 2);
      const repoScopedCall = initCalls.find((c) => c.repo === 'badmachines/factory');
      const tenantScopedCall = initCalls.find((c) => c.repo === undefined);
      assert.ok(repoScopedCall !== undefined);
      assert.ok(tenantScopedCall !== undefined);
      assert.equal(tenantScopedCall.tenantHeader, tenantId);
      assert.deepEqual(tenantScopedCall.itemRepos, [undefined, undefined]);

      // Verify decoded Parquet records for the tenant-scoped pack carry repo=undefined and scope metadata.
      const decodedPacks = await Promise.all(
        uploadedParquetBuffers.map((buf) => decodeParquetPackFromBuffer(buf)),
      );
      const tenantRecords = decodedPacks
        .flatMap((p) => p.records)
        .filter((rec) => rec.repo === undefined);
      assert.equal(tenantRecords.length, 2);
      assert.ok(
        tenantRecords.some(
          (rec) =>
            rec.metadata?.['attributedRepo'] === 'badmachines/scratch-lab' &&
            rec.metadata?.['tenantScopeKind'] === 'unregistered_org_repo',
        ),
      );
      assert.ok(
        tenantRecords.some((rec) => rec.metadata?.['tenantScopeKind'] === 'home_dir_session'),
      );

      // 4. Re-running with the same flags deduplicates all 3 via ingest-state.json ledger.
      const secondRun = await runFactoryIngest({
        archiveMode: 'parquet',
        includeOrgRepos: true,
        includeHomeSessions: true,
        homeDir: fakeHome,
        platform: 'linux',
        env,
        serverUrl: serverOrigin,
        accessTokenOverride: 'test_bearer_token',
        execGit: mockTenantFirstExecGit,
      });
      assert.equal(secondRun.ok, true);
      assert.equal(secondRun.counts.unchanged, 3);
      assert.equal(secondRun.counts.ingested, 0);
      assert.deepEqual(secondRun.skippedByReason, { external_repo: 1 });

      // 5. CLI wiring accepts `--include-org-repos --include-home-sessions --dry-run --json`.
      let cliOut = '';
      let cliErr = '';
      const cliCode = await runFactoryCli(
        [
          'memory',
          'ingest',
          '--include-org-repos',
          '--include-home-sessions',
          '--dry-run',
          '--json',
          '--url',
          serverOrigin,
        ],
        {
          homeDir: fakeHome,
          platform: 'linux',
          env,
          execGit: mockTenantFirstExecGit,
          writeStdout: (chunk) => {
            cliOut += chunk;
          },
          writeStderr: (chunk) => {
            cliErr += chunk;
          },
        },
      );
      assert.equal(cliCode, 0, cliErr);
      assert.ok(cliOut.includes('"dryRun": true'));
    } finally {
      await new Promise<void>((resolve) => {
        httpServer.close(() => resolve());
      });
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('skips synchronous secret re-scanning in buildParquetArchiveBatchForTranscripts when redactedByEdge is true and rejects missing marker', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'bmf-ingest-edge-redact-'));
    const rawFile = path.join(tmpDir, 'session-secret.jsonl');
    const fakeSecret = ['ghp', '1234567890abcdef1234567890abcdef1234'].join('_');
    const transcriptLine = JSON.stringify({
      type: 'user',
      uuid: 'u-secret-1',
      timestamp: '2026-12-31T00:00:00.000Z',
      cwd: '/home/dev/src/github.com/badmachines/bmf',
      message: {
        role: 'user',
        content: `Debug token ${fakeSecret} please`,
      },
    });
    await fs.writeFile(rawFile, `${transcriptLine}\n`, 'utf8');

    try {
      const staged = await stageClientRedactedTranscript(rawFile, {
        persistTempFile: false,
        collectText: true,
      });
      assert.equal(staged.redactedByEdge, true);
      assert.equal(staged.redactedText?.includes(fakeSecret), false);

      // Fail-closed runtime guard if caller omits redactedByEdge: true.
      const unredactedPayload = Object.assign(
        {
          filePath: rawFile,
          harness: 'claude-code' as const,
          sessionId: 'claude-code:unredacted',
          repo: 'badmachines/bmf',
          sha256: staged.sha256,
          sizeBytes: staged.sizeBytes,
          mtimeMs: 1_700_000_000_000,
          redactedText: staged.redactedText ?? '',
        },
        { redactedByEdge: false },
      );
      await assert.rejects(
        () =>
          buildParquetArchiveBatchForTranscripts({
            tenantId: 'tenant_1',
            // @ts-expect-error runtime guard verification for untyped callers
            items: [unredactedPayload],
          }),
        /redactedByEdge must be true/,
      );

      // With redactedByEdge: true, packing succeeds even when gitleaks is completely absent from PATH
      // AND a fake secret marker proves zero synchronous re-scan runs inside the packer.
      const originalPath = process.env['PATH'];
      process.env['PATH'] = '';
      try {
        const built = await buildParquetArchiveBatchForTranscripts({
          tenantId: 'tenant_1',
          items: [
            {
              filePath: rawFile,
              harness: 'claude-code',
              sessionId: 'claude-code:secret-test',
              repo: 'badmachines/bmf',
              sha256: staged.sha256,
              sizeBytes: staged.sizeBytes,
              mtimeMs: 1_700_000_000_000,
              redactedText: staged.redactedText ?? '',
              redactedByEdge: staged.redactedByEdge,
            },
          ],
          nowIso: '2026-12-31T00:00:00.000Z',
        });
        assert.equal(built.pack.itemCount, 1);
        const decoded = await decodeParquetPackFromBuffer(Buffer.from(built.pack.buffer));
        assert.equal(decoded.records.length, 1);
        assert.equal(decoded.records[0]?.content.includes(fakeSecret), false);
      } finally {
        process.env['PATH'] = originalPath;
      }
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('partitions ingest items by raw byte budget before staging', () => {
    const items = [
      { id: 'a', rawSizeBytes: 12 * 1024 * 1024 },
      { id: 'b', rawSizeBytes: 12 * 1024 * 1024 },
      { id: 'c', rawSizeBytes: 12 * 1024 * 1024 },
      { id: 'oversized', rawSizeBytes: 50 * 1024 * 1024 },
      { id: 'd', rawSizeBytes: 4 * 1024 * 1024 },
      { id: 'e', rawSizeBytes: 4 * 1024 * 1024 },
    ];
    const batches = partitionIngestItemsByRawBytes(items, 20, 32 * 1024 * 1024);
    assert.deepEqual(
      batches.map((b) => b.map((x) => x.id)),
      [['a', 'b'], ['c'], ['oversized'], ['d', 'e']],
    );

    const cappedByCount = partitionIngestItemsByRawBytes(items, 2, 100 * 1024 * 1024);
    assert.deepEqual(
      cappedByCount.map((b) => b.map((x) => x.id)),
      [['a', 'b'], ['c', 'oversized'], ['d', 'e']],
    );
  });

  it('handles multi-MB lines cleanly in redactLinesStream and honors AbortSignal', async () => {
    const payload = `${'x'.repeat(3 * 1024 * 1024)}\nsecond-line\n`;
    const chunks: string[] = [];
    for (let i = 0; i < payload.length; i += 64 * 1024) {
      chunks.push(payload.slice(i, i + 64 * 1024));
    }
    async function* generateChunks(): AsyncGenerator<string> {
      for (const chunk of chunks) {
        yield chunk;
      }
    }
    let totalLen = 0;
    for await (const line of redactLinesStream(generateChunks(), { stripImages: true })) {
      totalLen += line.length;
    }
    assert.equal(totalLen, payload.length);

    const controller = new AbortController();
    controller.abort(new DOMException('cancelled by test', 'AbortError'));
    await assert.rejects(async () => {
      for await (const _line of redactLinesStream(generateChunks(), {
        stripImages: true,
        signal: controller.signal,
      })) {
        // should abort before yielding
      }
    });
  });

  it('renders distinct empty progress bar glyphs at 0/N instead of solid filled blocks', async () => {
    let out = '';
    const ui = createBmfUi({
      isTty: false,
      writeStdout: (chunk) => {
        out += chunk;
      },
    });
    const bar = ui.progress({ max: 100, indicator: 'timer' });
    bar.start('Scanning 0/100');
    await new Promise<void>((resolve) => {
      setTimeout(resolve, 220);
    });
    bar.stop('Done');
    assert.ok(out.includes('░░░░░░░░░░░░░░░░░░░░'), out);
    assert.equal(out.includes('████████████████████'), false, out);
  });

  it('splices gitleaks findings with EndColumn=0 fail-closed instead of dropping them', () => {
    const marker = ['-----BEGIN', 'PRIVATE', 'KEY-----'].join(' ');
    const sample = `prefix ${marker} truncated tail\nnext line\n`;
    const redacted = spliceGitleaksFindings(sample, [
      {
        RuleID: 'pem-private-key-truncated',
        StartLine: 1,
        EndLine: 1,
        StartColumn: 8,
        EndColumn: 0,
        Secret: marker,
      },
    ]);
    assert.equal(redacted.includes(marker), false, redacted);
    assert.equal(redacted, 'prefix [REDACTED] truncated tail\nnext line\n');

    // Without a narrow Secret/Match, EndColumn=0 redacts through the end of the line (fail-closed).
    const redactedWholeTail = spliceGitleaksFindings(sample, [
      {
        RuleID: 'pem-private-key-truncated',
        StartLine: 1,
        EndLine: 1,
        StartColumn: 8,
        EndColumn: 0,
      },
    ]);
    assert.equal(redactedWholeTail, 'prefix [REDACTED]\nnext line\n');
  });
});
