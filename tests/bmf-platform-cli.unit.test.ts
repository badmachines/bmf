/**
 * @fileoverview Unit tests for the unified `bmf` CLI:
 * - `bmf platform health` (`200` healthy, `503` degraded, `403` error, OAuth `auth.json` + `--token`)
 * - `bmf platform queues` (`GET /v1/platform/queues`)
 * - `bmf platform ops` (`GET /v1/platform/operations` filters + `--watch <operationId>` polling)
 * - Two-phase `bmf memory reset` (`--dry-run`, interactive blast-radius preview & cancel on
 *   Ctrl-C / mismatch, `--json` without `--yes` fail-fast, `--yes` + `202` async poll to
 *   `completed` / `failed`, `--no-wait`, `--keep-objects`, `403` error display, zero pipe-DSL)
 */

import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { z } from 'zod';

import { saveFactoryAuthState } from '../src/cli/factory-auth.js';
import { runFactoryCli } from '../src/cli/factory-cli.js';
import type { PlatformOperationRecord } from '../src/contracts/operations.js';

interface TestHttpServer {
  readonly baseUrl: string;
  readonly close: () => Promise<void>;
}

async function readIncomingBody(req: http.IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function listenHttpServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void | Promise<void>,
): Promise<TestHttpServer> {
  const server = http.createServer((req, res): void => {
    void Promise.resolve(handler(req, res)).catch((err: unknown): void => {
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' });
      }
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
    });
  });

  await new Promise<void>((resolve, reject): void => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', (): void => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  assert.ok(addr !== null && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    close: (): Promise<void> =>
      new Promise<void>((resolve): void => {
        server.close((): void => {
          resolve();
        });
      }),
  };
}

async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'bmf-platform-cli-test-'));
  try {
    return await fn(tmpDir);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

function makeOperationRecord(
  overrides: Partial<PlatformOperationRecord> = {},
): PlatformOperationRecord {
  return {
    operationId: overrides.operationId ?? 'op_reset_001',
    tenantId: overrides.tenantId ?? 'acme',
    kind: overrides.kind ?? 'memory.reset',
    status: overrides.status ?? 'completed',
    actor: overrides.actor ?? 'alice@acme.io',
    actorRole: overrides.actorRole ?? 'owner',
    reason: overrides.reason ?? 'clean re-ingest after schema upgrade',
    scope: overrides.scope ?? { repo: null, deleteArchiveObjects: true },
    result: overrides.result ?? {
      deletedCounts: {
        memoryChunks: 120,
        memoryFacts: 34,
        memoryEdges: 48,
        memoryConversations: 12,
        archivePacks: 6,
        archiveBlobs: 4,
      },
      collectedObjectKeyCount: 10,
      deletedObjectCount: 10,
      failedObjectDeletes: [],
    },
    errorMessage: overrides.errorMessage ?? null,
    temporalWorkflowId: overrides.temporalWorkflowId ?? 'memory-reset-op_reset_001',
    createdAt: overrides.createdAt ?? '2026-12-30T22:00:00.000Z',
    updatedAt: overrides.updatedAt ?? '2026-12-30T22:00:05.000Z',
    completedAt: overrides.completedAt ?? '2026-12-30T22:00:05.000Z',
  };
}

describe('bmf platform CLI (health, queues, ops, ops --watch)', () => {
  it('renders healthy (200) and degraded (503) /v1/platform/health using stored OAuth 2.1 auth.json and --token override', async () => {
    await withTempDir(async (tmpDir): Promise<void> => {
      let mode: 'healthy' | 'degraded' | 'forbidden' = 'healthy';
      const authHeaders: string[] = [];

      const server = await listenHttpServer((req, res): void => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (req.method === 'GET' && reqUrl.pathname === '/v1/platform/health') {
          if (typeof req.headers.authorization === 'string') {
            authHeaders.push(req.headers.authorization);
          }
          if (mode === 'forbidden') {
            res.writeHead(403, { 'content-type': 'application/json' });
            res.end(
              JSON.stringify({
                error: 'Platform health_read permission is required for /v1/platform/health',
              }),
            );
            return;
          }
          const healthy = mode === 'healthy';
          res.writeHead(healthy ? 200 : 503, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: healthy,
              service: 'badmachines-factory',
              packageVersion: '2.34.0',
              dbOk: healthy,
              eventBusOk: true,
              listenerConnected: true,
              connectedWorkerCount: 3,
              temporalOk: healthy,
              mode: 'control-plane',
              temporalEnabled: true,
              temporalNamespace: 'factory-prod',
              temporalTaskQueue: 'factory-tasks',
              factorySchema: 'factory_v1',
              ...(healthy
                ? {}
                : {
                    dbError: 'connection refused',
                    temporalError: 'deadline exceeded',
                  }),
              githubAppAuthMode: 'in-memory-pem',
            }),
          );
          return;
        }
        res.writeHead(404).end();
      });

      try {
        const configDir = path.join(tmpDir, 'cfg');
        const env: Record<string, string> = { FACTORY_CONFIG_DIR: configDir };
        await saveFactoryAuthState(
          {
            version: 1,
            serverUrl: server.baseUrl,
            authorizationServerUrl: server.baseUrl,
            clientId: 'cli_oauth_client',
            accessToken: 'oauth_stored_access_token',
            tokenType: 'Bearer',
            expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
            email: 'ops@badmachines.ai',
            updatedAt: new Date().toISOString(),
          },
          { env },
        );

        // 1. Uses stored OAuth 2.1 auth.json by default in --json mode
        let jsonOut = '';
        let stderr = '';
        const okJsonCode = await runFactoryCli(['platform', 'health', '--json'], {
          env,
          writeStdout: (chunk): void => {
            jsonOut += chunk;
          },
          writeStderr: (chunk): void => {
            stderr += chunk;
          },
        });
        assert.equal(okJsonCode, 0, stderr);
        assert.equal(authHeaders[0], 'Bearer oauth_stored_access_token');
        const parsedHealth = z
          .object({
            ok: z.literal(true),
            httpStatus: z.literal(200),
            service: z.literal('badmachines-factory'),
            dbOk: z.literal(true),
            temporalNamespace: z.literal('factory-prod'),
            connectedWorkerCount: z.literal(3),
          })
          .parse(JSON.parse(jsonOut));
        assert.equal(parsedHealth.httpStatus, 200);

        // 2. Degraded 503 returns structured health card in human mode and exits 1
        mode = 'degraded';
        let degradedOut = '';
        const degradedCode = await runFactoryCli(
          ['platform', 'health', '--token', 'explicit_admin_token', '--url', server.baseUrl],
          {
            isTty: false,
            env,
            writeStdout: (chunk): void => {
              degradedOut += chunk;
            },
            writeStderr: (): void => undefined,
          },
        );
        assert.equal(degradedCode, 1);
        assert.equal(authHeaders[1], 'Bearer explicit_admin_token');
        assert.ok(degradedOut.includes('DEGRADED'));
        assert.ok(degradedOut.includes('connection refused'));
        assert.ok(degradedOut.includes('deadline exceeded'));

        // 3. 403 error display
        mode = 'forbidden';
        let forbiddenOut = '';
        const forbiddenCode = await runFactoryCli(
          ['platform', 'health', '--token', 'non_admin_tok', '--url', server.baseUrl],
          {
            isTty: false,
            env,
            writeStdout: (chunk): void => {
              forbiddenOut += chunk;
            },
            writeStderr: (): void => undefined,
          },
        );
        assert.equal(forbiddenCode, 1);
        assert.ok(forbiddenOut.includes('HTTP 403'));
        assert.ok(forbiddenOut.includes('health_read'));
      } finally {
        await server.close();
      }
    });
  });

  it('inspects Temporal task queues via GET /v1/platform/queues in --json and human modes', async () => {
    const server = await listenHttpServer((req, res): void => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'GET' && reqUrl.pathname === '/v1/platform/queues') {
        assert.equal(req.headers.authorization, 'Bearer tok_queues');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            taskQueue: 'factory-tasks',
            namespace: 'factory-prod',
            runningCount: 2,
            workflows: [
              {
                workflowId: 'wf-dag-101',
                status: 'RUNNING',
                workflowType: 'factoryDagWorkflow',
                taskQueue: 'factory-tasks',
                startedAt: '2026-12-30T21:55:00.000Z',
              },
              {
                workflowId: 'memory-reset-op_77',
                status: 'RUNNING',
                workflowType: 'memoryResetOperationWorkflow',
                taskQueue: 'factory-tasks',
                startedAt: '2026-12-30T21:59:00.000Z',
              },
            ],
          }),
        );
        return;
      }
      res.writeHead(404).end();
    });

    try {
      let jsonOut = '';
      const jsonCode = await runFactoryCli(
        ['platform', 'queues', '--token', 'tok_queues', '--url', server.baseUrl, '--json'],
        {
          writeStdout: (chunk): void => {
            jsonOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(jsonCode, 0);
      const parsedQueues = z
        .object({
          ok: z.literal(true),
          taskQueue: z.literal('factory-tasks'),
          namespace: z.literal('factory-prod'),
          runningCount: z.literal(2),
          workflows: z.array(z.object({ workflowId: z.string(), workflowType: z.string() })),
        })
        .parse(JSON.parse(jsonOut));
      assert.equal(parsedQueues.workflows.length, 2);

      let humanOut = '';
      const humanCode = await runFactoryCli(
        ['platform', 'queues', '--token', 'tok_queues', '--url', server.baseUrl],
        {
          isTty: false,
          writeStdout: (chunk): void => {
            humanOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(humanCode, 0);
      assert.ok(humanOut.includes('factory-tasks'));
      assert.ok(humanOut.includes('wf-dag-101'));
      assert.ok(humanOut.includes('memoryResetOperationWorkflow'));
    } finally {
      await server.close();
    }
  });

  it('lists filtered operations via GET /v1/platform/operations and polls --watch until terminal state', async () => {
    const receivedQueries: string[] = [];
    let watchPolls = 0;
    let failWatch = false;

    const server = await listenHttpServer((req, res): void => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'GET' && reqUrl.pathname === '/v1/platform/operations') {
        receivedQueries.push(reqUrl.search);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            operations: [
              makeOperationRecord({
                operationId: 'op_list_1',
                tenantId: 'acme',
                status: 'running',
                completedAt: null,
              }),
            ],
          }),
        );
        return;
      }

      if (req.method === 'GET' && reqUrl.pathname === '/v1/platform/operations/op_watch_42') {
        watchPolls += 1;
        const status =
          watchPolls === 1
            ? 'pending'
            : watchPolls === 2
              ? 'running'
              : failWatch
                ? 'failed'
                : 'completed';
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            operation: makeOperationRecord({
              operationId: 'op_watch_42',
              tenantId: 'acme',
              status,
              completedAt:
                status === 'completed' || status === 'failed'
                  ? '2026-12-30T22:05:00.000Z'
                  : null,
              errorMessage: status === 'failed' ? 'R2 delete batch exhausted retries' : null,
            }),
          }),
        );
        return;
      }

      res.writeHead(404).end();
    });

    try {
      // 1. Filtered list (--tenant, --status, --limit) in --json mode
      let listJson = '';
      const listCode = await runFactoryCli(
        [
          'platform',
          'ops',
          '--tenant',
          'acme',
          '--status',
          'running',
          '--limit',
          '25',
          '--token',
          'tok_ops',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          writeStdout: (chunk): void => {
            listJson += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(listCode, 0);
      assert.equal(receivedQueries[0], '?tenantId=acme&status=running&limit=25');
      const parsedList = z
        .object({
          ok: z.literal(true),
          tenantId: z.literal('acme'),
          status: z.literal('running'),
          limit: z.literal(25),
          operations: z.array(z.object({ operationId: z.string() })),
        })
        .parse(JSON.parse(listJson));
      assert.equal(parsedList.operations[0]?.operationId, 'op_list_1');

      // 2. Filtered list in human mode
      let listHuman = '';
      const listHumanCode = await runFactoryCli(
        ['platform', 'ops', '--token', 'tok_ops', '--url', server.baseUrl],
        {
          isTty: false,
          writeStdout: (chunk): void => {
            listHuman += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(listHumanCode, 0);
      assert.ok(listHuman.includes('op_list_1'));
      assert.ok(listHuman.includes('memory.reset'));

      // 3. --watch polls pending -> running -> completed (human mode)
      let watchHuman = '';
      const watchCode = await runFactoryCli(
        [
          'platform',
          'ops',
          '--watch',
          'op_watch_42',
          '--token',
          'tok_ops',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: false,
          pollIntervalMs: 1,
          pollTimeoutMs: 5_000,
          sleepMs: async (): Promise<void> => undefined,
          writeStdout: (chunk): void => {
            watchHuman += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(watchCode, 0);
      assert.equal(watchPolls, 3);
      assert.ok(watchHuman.includes('op_watch_42'));
      assert.ok(watchHuman.includes('COMPLETED'));

      // 4. --watch on a failed operation exits 1 and surfaces errorMessage in --json mode
      watchPolls = 0;
      failWatch = true;
      let watchFailJson = '';
      const watchFailCode = await runFactoryCli(
        [
          'platform',
          'ops',
          '--watch',
          'op_watch_42',
          '--token',
          'tok_ops',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          pollIntervalMs: 1,
          pollTimeoutMs: 5_000,
          sleepMs: async (): Promise<void> => undefined,
          writeStdout: (chunk): void => {
            watchFailJson += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(watchFailCode, 1);
      const parsedFail = z
        .object({
          ok: z.literal(false),
          polls: z.literal(3),
          operation: z.object({
            status: z.literal('failed'),
            errorMessage: z.literal('R2 delete batch exhausted retries'),
          }),
        })
        .parse(JSON.parse(watchFailJson));
      assert.equal(parsedFail.operation.status, 'failed');

      // 5. --watch fails closed on poll timeout and rejects conflicting list filters
      watchPolls = 0;
      failWatch = false;
      let currentMs = 1_000;
      let timeoutStderr = '';
      const timeoutCode = await runFactoryCli(
        [
          'platform',
          'ops',
          '--watch',
          'op_watch_42',
          '--token',
          'tok_ops',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          pollIntervalMs: 1_000,
          pollTimeoutMs: 1_000,
          nowMs: (): number => currentMs,
          sleepMs: async (ms): Promise<void> => {
            currentMs += ms;
          },
          writeStdout: (): void => undefined,
          writeStderr: (chunk): void => {
            timeoutStderr += chunk;
          },
        },
      );
      assert.equal(timeoutCode, 1);
      assert.ok(timeoutStderr.includes('Timed out'));

      let conflictStderr = '';
      const conflictCode = await runFactoryCli(
        [
          'platform',
          'ops',
          '--watch',
          'op_watch_42',
          '--tenant',
          'acme',
          '--json',
        ],
        {
          writeStdout: (): void => undefined,
          writeStderr: (chunk): void => {
            conflictStderr += chunk;
          },
        },
      );
      assert.equal(conflictCode, 1);
      assert.ok(conflictStderr.includes('--watch'));
    } finally {
      await server.close();
    }
  });
});

describe('bmf memory reset two-phase CLI', () => {
  it('permanently removes legacy --confirm, --content-kind, and --provider pipe-DSL flags', async () => {
    for (const legacyArgs of [
      ['memory', 'reset', '--tenant', 'acme', '--reason', 'wipe', '--confirm', 'acme'],
      ['memory', 'reset', '--tenant', 'acme', '--dry-run', '--content-kind', 'conversation'],
      ['memory', 'reset', '--tenant', 'acme', '--dry-run', '--provider', 'claude_code'],
    ]) {
      let stderr = '';
      const code = await runFactoryCli(legacyArgs, {
        writeStdout: (): void => undefined,
        writeStderr: (chunk): void => {
          stderr += chunk;
        },
      });
      assert.equal(code, 1, `expected legacy args ${legacyArgs.join(' ')} to fail`);
      assert.ok(stderr.length > 0);
    }

    // Verify help output advertises platform + new reset flags and omits removed pipe-DSL flags
    let rootHelp = '';
    assert.equal(
      await runFactoryCli(['--help'], {
        writeStdout: (chunk): void => {
          rootHelp += chunk;
        },
        writeStderr: (): void => undefined,
      }),
      0,
    );
    assert.ok(rootHelp.includes('platform'));

    let resetHelp = '';
    assert.equal(
      await runFactoryCli(['memory', 'reset', '--help'], {
        writeStdout: (chunk): void => {
          resetHelp += chunk;
        },
        writeStderr: (): void => undefined,
      }),
      0,
    );
    assert.ok(resetHelp.includes('--dry-run'));
    assert.ok(resetHelp.includes('--yes'));
    assert.ok(resetHelp.includes('--no-wait'));
    assert.ok(resetHelp.includes('--keep-objects'));
    assert.equal(resetHelp.includes('--confirm'), false);
    assert.equal(resetHelp.includes('--content-kind'), false);
    assert.equal(resetHelp.includes('--provider'), false);
  });

  it('supports --dry-run, interactive cancel (mismatch & Ctrl-C), --json fail-fast without --yes, --yes + 202 async poll to completed, --no-wait, --keep-objects, and 403 error display', async () => {
    const resetPosts: Array<{
      readonly path: string;
      readonly auth: string | undefined;
      readonly body: unknown;
    }> = [];
    let tenantOpPolls = 0;
    let nextExecuteMode: 'async_202' | 'sync_200' | 'async_fail' = 'async_202';
    let forceForbidden = false;

    const wouldDelete = {
      memoryChunks: 145,
      memoryFacts: 27,
      memoryEdges: 41,
      memoryConversations: 9,
      archivePacks: 5,
      archiveBlobs: 3,
      memoryTurns: 88,
    };

    const server = await listenHttpServer(async (req, res): Promise<void> => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');

      if (req.method === 'POST' && reqUrl.pathname === '/v1/tenants/acme/memory/reset') {
        const rawBody = await readIncomingBody(req);
        const parsedBody: unknown = JSON.parse(rawBody);
        resetPosts.push({
          path: reqUrl.pathname,
          auth: typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined,
          body: parsedBody,
        });

        if (forceForbidden) {
          res.writeHead(403, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              error:
                'Named operator identity is required for destructive memory reset; anonymous static root tokens are forbidden',
            }),
          );
          return;
        }

        const bodySchema = z.object({
          dryRun: z.boolean().optional(),
          repo: z.string().optional(),
          confirmationToken: z.string().optional(),
          reason: z.string().optional(),
          deleteArchiveObjects: z.boolean().optional(),
        });
        const body = bodySchema.parse(parsedBody);

        if (body.dryRun === true) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              dryRun: true,
              tenantId: 'acme',
              repo: body.repo ?? null,
              wouldDelete,
              objectCount: 8,
              confirmationToken: 'mrst_signed_preview_token.abcdef123456',
              expiresAt: '2026-12-30T22:15:00.000Z',
            }),
          );
          return;
        }

        assert.equal(body.confirmationToken, 'mrst_signed_preview_token.abcdef123456');
        assert.ok(typeof body.reason === 'string' && body.reason.length > 0);
        const isAsync = nextExecuteMode === 'async_202' || nextExecuteMode === 'async_fail';
        res.writeHead(isAsync ? 202 : 200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            operationId: 'op_mem_reset_99',
            auditId: 'aud_mem_reset_99',
            status: isAsync ? 'running' : 'completed',
            tenantId: 'acme',
            repo: body.repo ?? null,
            deletedCounts: wouldDelete,
            collectedObjectKeyCount: body.deleteArchiveObjects === false ? 0 : 8,
          }),
        );
        return;
      }

      if (
        req.method === 'GET' &&
        reqUrl.pathname === '/v1/tenants/acme/operations/op_mem_reset_99'
      ) {
        tenantOpPolls += 1;
        const finished = tenantOpPolls >= 2;
        const status = !finished
          ? 'running'
          : nextExecuteMode === 'async_fail'
            ? 'failed'
            : 'completed';
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: true,
            operation: makeOperationRecord({
              operationId: 'op_mem_reset_99',
              tenantId: 'acme',
              status,
              result: {
                deletedCounts: wouldDelete,
                collectedObjectKeyCount: 8,
                deletedObjectCount: status === 'completed' ? 8 : 3,
                failedObjectDeletes: [],
              },
              errorMessage: status === 'failed' ? 'R2 purge failed on batch 2' : null,
              completedAt: finished ? '2026-12-30T22:11:00.000Z' : null,
            }),
          }),
        );
        return;
      }

      res.writeHead(404).end();
    });

    try {
      // 1. --dry-run (no --reason required!) prints blast-radius table and exits 0
      let dryRunOut = '';
      const dryRunCode = await runFactoryCli(
        [
          'memory',
          'reset',
          '--tenant',
          'acme',
          '--repo',
          'Acme/App',
          '--dry-run',
          '--token',
          'tok_owner',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: false,
          writeStdout: (chunk): void => {
            dryRunOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(dryRunCode, 0);
      assert.equal(resetPosts.length, 1);
      assert.deepEqual(resetPosts[0]?.body, { dryRun: true, repo: 'acme/app' });
      assert.ok(dryRunOut.includes('Memory reset blast radius'));
      assert.ok(dryRunOut.includes('145'));
      assert.ok(dryRunOut.includes('27'));
      assert.ok(dryRunOut.includes('41'));
      assert.ok(dryRunOut.includes('Archive objects'));

      // 2. --json without --yes fails fast before any HTTP request
      let jsonFailStderr = '';
      const jsonFailCode = await runFactoryCli(
        [
          'memory',
          'reset',
          '--tenant',
          'acme',
          '--reason',
          'scripted reset',
          '--json',
          '--token',
          'tok_owner',
          '--url',
          server.baseUrl,
        ],
        {
          writeStdout: (): void => undefined,
          writeStderr: (chunk): void => {
            jsonFailStderr += chunk;
          },
        },
      );
      assert.equal(jsonFailCode, 1);
      assert.ok(jsonFailStderr.includes('--yes'));
      assert.ok(jsonFailStderr.includes('--dry-run'));
      assert.equal(resetPosts.length, 1);

      // 3. Interactive cancel on Ctrl-C (null) renders blast-radius preview and skips Phase 2 execute
      let promptSeen = '';
      let cancelOut = '';
      const ctrlCCode = await runFactoryCli(
        [
          'memory',
          'reset',
          '--tenant',
          'acme',
          '--reason',
          'interactive test',
          '--token',
          'tok_owner',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: true,
          textPrompt: async (message): Promise<string | null> => {
            promptSeen = message;
            return null;
          },
          writeStdout: (chunk): void => {
            cancelOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(ctrlCCode, 0);
      assert.ok(promptSeen.includes('Type "acme" to permanently wipe'));
      assert.ok(cancelOut.includes('Memory reset blast radius'));
      assert.ok(cancelOut.includes('cancelled'));
      assert.equal(resetPosts.length, 2, 'only dry-run POST should be sent on cancel');

      // 4. Interactive cancel on mismatched tenant ID also skips Phase 2 execute
      let mismatchOut = '';
      const mismatchCode = await runFactoryCli(
        [
          'memory',
          'reset',
          '--tenant',
          'acme',
          '--reason',
          'interactive mismatch',
          '--token',
          'tok_owner',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: true,
          textPrompt: async (): Promise<string | null> => 'wrong-tenant',
          writeStdout: (chunk): void => {
            mismatchOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(mismatchCode, 0);
      assert.ok(mismatchOut.includes('Confirmation mismatch'));
      assert.equal(resetPosts.length, 3, 'mismatch must never trigger Phase 2 execute');

      // 5. --yes + 202 async poll to completed in --json mode
      tenantOpPolls = 0;
      nextExecuteMode = 'async_202';
      let asyncJsonOut = '';
      let asyncJsonErr = '';
      const asyncCode = await runFactoryCli(
        [
          'memory',
          'reset',
          '--tenant',
          'acme',
          '--reason',
          'clean rebuild',
          '--yes',
          '--json',
          '--token',
          'tok_owner',
          '--url',
          server.baseUrl,
        ],
        {
          pollIntervalMs: 1,
          pollTimeoutMs: 5_000,
          sleepMs: async (): Promise<void> => undefined,
          writeStdout: (chunk): void => {
            asyncJsonOut += chunk;
          },
          writeStderr: (chunk): void => {
            asyncJsonErr += chunk;
          },
        },
      );
      assert.equal(asyncCode, 0, asyncJsonErr);
      assert.equal(tenantOpPolls, 2);
      assert.equal(resetPosts.length, 5);
      assert.deepEqual(resetPosts[3]?.body, { dryRun: true });
      assert.deepEqual(resetPosts[4]?.body, {
        confirmationToken: 'mrst_signed_preview_token.abcdef123456',
        reason: 'clean rebuild',
      });
      const parsedAsync = z
        .object({
          ok: z.literal(true),
          dryRun: z.literal(false),
          operationId: z.literal('op_mem_reset_99'),
          auditId: z.literal('aud_mem_reset_99'),
          status: z.literal('completed'),
          collectedObjectKeyCount: z.literal(8),
          deletedObjectCount: z.literal(8),
          waited: z.literal(true),
          polls: z.literal(2),
        })
        .parse(JSON.parse(asyncJsonOut));
      assert.equal(parsedAsync.deletedObjectCount, 8);

      // 6. --yes + --no-wait skips operation polling and exits 0 with status 'running'
      tenantOpPolls = 0;
      let noWaitHuman = '';
      const noWaitCode = await runFactoryCli(
        [
          'memory',
          'reset',
          '--tenant',
          'acme',
          '--reason',
          'background wipe',
          '--yes',
          '--no-wait',
          '--token',
          'tok_owner',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: false,
          writeStdout: (chunk): void => {
            noWaitHuman += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(noWaitCode, 0);
      assert.equal(tenantOpPolls, 0);
      assert.ok(noWaitHuman.includes('op_mem_reset_99'));
      assert.ok(noWaitHuman.includes('bmf platform ops --watch op_mem_reset_99'));

      // 7. --keep-objects sends deleteArchiveObjects: false and handles 200 sync completion
      nextExecuteMode = 'sync_200';
      let keepObjOut = '';
      const keepObjCode = await runFactoryCli(
        [
          'memory',
          'reset',
          '--tenant',
          'acme',
          '--reason',
          'keep blobs',
          '--keep-objects',
          '--yes',
          '--json',
          '--token',
          'tok_owner',
          '--url',
          server.baseUrl,
        ],
        {
          writeStdout: (chunk): void => {
            keepObjOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(keepObjCode, 0);
      const lastExecPost = resetPosts[resetPosts.length - 1];
      assert.deepEqual(lastExecPost?.body, {
        confirmationToken: 'mrst_signed_preview_token.abcdef123456',
        reason: 'keep blobs',
        deleteArchiveObjects: false,
      });
      const keepParsed = z
        .object({
          ok: z.literal(true),
          status: z.literal('completed'),
          waited: z.literal(false),
        })
        .parse(JSON.parse(keepObjOut));
      assert.equal(keepParsed.waited, false);

      // 8. Async operation failure returns exit 1 and renders error message
      tenantOpPolls = 0;
      nextExecuteMode = 'async_fail';
      let failOut = '';
      const failCode = await runFactoryCli(
        [
          'memory',
          'reset',
          '--tenant',
          'acme',
          '--reason',
          'expect failure',
          '--yes',
          '--token',
          'tok_owner',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: false,
          pollIntervalMs: 1,
          pollTimeoutMs: 5_000,
          sleepMs: async (): Promise<void> => undefined,
          writeStdout: (chunk): void => {
            failOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(failCode, 1);
      assert.ok(failOut.includes('R2 purge failed on batch 2'));

      // 9. 403 error surfaces clean error message in human mode and exits 1
      forceForbidden = true;
      let forbiddenOut = '';
      const forbiddenCode = await runFactoryCli(
        [
          'memory',
          'reset',
          '--tenant',
          'acme',
          '--reason',
          'unauthorized wipe',
          '--yes',
          '--token',
          'anonymous_token',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: false,
          writeStdout: (chunk): void => {
            forbiddenOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(forbiddenCode, 1);
      assert.ok(forbiddenOut.includes('HTTP 403'));
      assert.ok(forbiddenOut.includes('Named operator identity'));

      // 10. Interactive exact tenant-ID match proceeds to Phase 2 execute and completes
      forceForbidden = false;
      nextExecuteMode = 'sync_200';
      const postsBeforeInteractiveConfirm = resetPosts.length;
      let interactiveOkOut = '';
      const interactiveOkCode = await runFactoryCli(
        [
          'memory',
          'reset',
          '--tenant',
          'acme',
          '--reason',
          'interactive confirmed wipe',
          '--token',
          'tok_owner',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: true,
          textPrompt: async (): Promise<string | null> => 'acme',
          writeStdout: (chunk): void => {
            interactiveOkOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(interactiveOkCode, 0);
      assert.equal(resetPosts.length, postsBeforeInteractiveConfirm + 2);
      assert.ok(interactiveOkOut.includes('Reset complete'));

      // 11. Missing --reason without --dry-run and non-TTY without --yes fail fast before HTTP
      const postsBeforeFailFast = resetPosts.length;
      let noReasonOut = '';
      const noReasonCode = await runFactoryCli(
        [
          'memory',
          'reset',
          '--tenant',
          'acme',
          '--yes',
          '--token',
          'tok_owner',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: false,
          writeStdout: (chunk): void => {
            noReasonOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(noReasonCode, 1);
      assert.ok(noReasonOut.includes('--reason'));

      let nonTtyOut = '';
      const nonTtyCode = await runFactoryCli(
        [
          'memory',
          'reset',
          '--tenant',
          'acme',
          '--reason',
          'headless run',
          '--token',
          'tok_owner',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: false,
          writeStdout: (chunk): void => {
            nonTtyOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(nonTtyCode, 1);
      assert.ok(nonTtyOut.includes('--yes'));
      assert.equal(resetPosts.length, postsBeforeFailFast);
    } finally {
      await server.close();
    }
  });
});
