/**
 * @fileoverview Unit tests for zero-polling `bmf events wait` and `bmf events listen` CLI:
 * - Chunked SSE framing across multi-byte UTF-8 boundaries, split `\r\n`, multi-line `data:`,
 *   and `: keepalive` comments
 * - Full `/v1/events/stream` query param contract (`tenantId`, `sinceSeq`, `repo`, `prNumber`,
 *   `headSha`, `types`), `BMF_API_URL`, saved OAuth `auth.json` + `/v1/auth/me` default tenant,
 *   and `--current-repo` git remote auto-detection
 * - Exponential backoff + jitter reconnect with `Last-Event-ID` replay & client deduplication
 *   across dropped streams and HTTP 503
 * - `--timeout` exit code `124` (JSON and TTY modes)
 * - Fail-fast (zero retries) on HTTP `400`/`401`/`403`/`404`
 * - `bmf events listen` `--cursor-file` atomic persistence & restart resume without duplicates
 * - `bmf events listen` `--exec` stdin JSON + `FACTORY_EVENT_*` / `FACTORY_TENANT_ID` env delivery,
 *   credential scrubbing, sequential execution, and error resilience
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
import {
  buildEventsStreamUrl,
  consumeEventsStreamLoop,
  EVENTS_WAIT_TIMEOUT_EXIT_CODE,
  parseEventTypesCsv,
  parseExecCommandArgv,
  SseFrameParser,
  type ReceivedFactoryEvent,
} from '../src/cli/factory-events.js';
import type { JsonObject } from '../src/domain/ingest-schemas.js';

interface TestSseServer {
  readonly baseUrl: string;
  readonly close: () => Promise<void>;
}

async function listenSseServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void | Promise<void>,
): Promise<TestSseServer> {
  const openSockets = new Set<import('node:net').Socket>();
  const server = http.createServer((req, res): void => {
    void Promise.resolve(handler(req, res)).catch((err: unknown): void => {
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' });
      }
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
    });
  });

  server.on('connection', (socket): void => {
    openSockets.add(socket);
    socket.once('close', (): void => {
      openSockets.delete(socket);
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
    close: async (): Promise<void> => {
      for (const socket of openSockets) {
        socket.destroy();
      }
      await new Promise<void>((resolve): void => {
        server.close((): void => {
          resolve();
        });
      });
    },
  };
}

async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'bmf-events-cli-test-'));
  try {
    return await fn(tmpDir);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

function makeCheckRunEvent(overrides: {
  readonly eventId?: string;
  readonly tenantId?: string;
  readonly type?: string;
  readonly repo?: string;
  readonly prNumber?: number;
  readonly headSha?: string;
  readonly summary?: string;
} = {}): JsonObject {
  return {
    eventId: overrides.eventId ?? 'evt_check_001',
    type: overrides.type ?? 'github.check_run.completed',
    tenantId: overrides.tenantId ?? 'acme',
    occurredAt: '2026-12-30T22:55:00.000Z',
    repo: overrides.repo ?? 'badmachines/factory',
    prNumber: overrides.prNumber ?? 170,
    headSha: overrides.headSha ?? 'abcdef1234567890abcdef1234567890abcdef12',
    checkName: 'CI / PR Fast Gates',
    conclusion: 'success',
    ...(overrides.summary === undefined ? {} : { summary: overrides.summary }),
  };
}

function writeSseHeaders(res: http.ServerResponse): void {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
  });
}

describe('SSE framing & parser primitives', () => {
  it('parses chunked UTF-8 bytes, split CRLF, multi-line data, and ignores keepalive comments', () => {
    const parser = new SseFrameParser();
    const rawStream = [
      '\uFEFF: connected\r\n\r\n',
      ': keepalive\n',
      'id: 42\r\n',
      'event: github.pr.reviewed\r\n',
      'retry: 2500\r\n',
      'data: {"eventId":"evt_utf8",\r\n',
      'data: "type":"github.pr.reviewed",\r\n',
      'data: "tenantId":"acme",\r\n',
      'data: "note":"ship 🚀 café 日本語"}\r\n',
      '\r\n',
      ': trailing keepalive\n\n',
    ].join('');

    const fullBytes = Buffer.from(rawStream, 'utf8');
    const frames = [];
    // Feed 3 bytes at a time so multi-byte UTF-8 sequences and \r\n pairs split mid-sequence.
    for (let offset = 0; offset < fullBytes.length; offset += 3) {
      const slice = fullBytes.subarray(offset, Math.min(offset + 3, fullBytes.length));
      frames.push(...parser.pushChunk(slice));
    }
    frames.push(...parser.finish());

    assert.equal(frames.length, 1);
    const frame = frames[0];
    assert.ok(frame !== undefined);
    assert.equal(frame.id, '42');
    assert.equal(frame.event, 'github.pr.reviewed');
    assert.equal(frame.retryMs, 2500);
    const parsed = z
      .object({
        eventId: z.literal('evt_utf8'),
        type: z.literal('github.pr.reviewed'),
        tenantId: z.literal('acme'),
        note: z.literal('ship 🚀 café 日本語'),
      })
      .parse(JSON.parse(frame.data));
    assert.equal(parsed.note, 'ship 🚀 café 日本語');
  });

  it('preserves pendingCr and BOM handling across empty chunks between \\r and \\n', () => {
    const parser = new SseFrameParser();
    const chunks: Uint8Array[] = [
      new Uint8Array(0),
      Buffer.from('\uFEFFid: 99\r', 'utf8'),
      new Uint8Array(0),
      Buffer.from('\nevent: github.pr.reviewed\r', 'utf8'),
      new Uint8Array(0),
      Buffer.from('\ndata: {"eventId":"evt_split_crlf",\r', 'utf8'),
      new Uint8Array(0),
      Buffer.from('\ndata: "type":"github.pr.reviewed"}\r', 'utf8'),
      new Uint8Array(0),
      Buffer.from('\n\r', 'utf8'),
      new Uint8Array(0),
      Buffer.from('\n', 'utf8'),
    ];

    const frames = [];
    for (const chunk of chunks) {
      frames.push(...parser.pushChunk(chunk));
    }
    frames.push(...parser.finish());

    assert.equal(frames.length, 1);
    const frame = frames[0];
    assert.ok(frame !== undefined);
    assert.equal(frame.id, '99');
    assert.equal(frame.event, 'github.pr.reviewed');
    const parsed = z
      .object({
        eventId: z.literal('evt_split_crlf'),
        type: z.literal('github.pr.reviewed'),
      })
      .parse(JSON.parse(frame.data));
    assert.equal(parsed.eventId, 'evt_split_crlf');
  });

  it('validates event types, stream URL query params, and safe --exec argv parsing', () => {
    assert.deepEqual(
      parseEventTypesCsv('github.check_run.completed, github.pr.reviewed, github.pr.reviewed'),
      ['github.check_run.completed', 'github.pr.reviewed'],
    );
    assert.throws(() => parseEventTypesCsv(' , '), /at least one/);
    assert.throws(() => parseEventTypesCsv('INVALID TYPE'), /Invalid event type/);

    const url = buildEventsStreamUrl('http://127.0.0.1:4100/', {
      tenantId: 'acme',
      sinceSeq: 12,
      repo: 'badmachines/factory',
      prNumber: 170,
      headSha: 'abcdef1',
      types: ['github.check_run.completed', 'github.pr.reviewed'],
    });
    const parsedUrl = new URL(url);
    assert.equal(parsedUrl.pathname, '/v1/events/stream');
    assert.equal(parsedUrl.searchParams.get('tenantId'), 'acme');
    assert.equal(parsedUrl.searchParams.get('sinceSeq'), '12');
    assert.equal(parsedUrl.searchParams.get('repo'), 'badmachines/factory');
    assert.equal(parsedUrl.searchParams.get('prNumber'), '170');
    assert.equal(parsedUrl.searchParams.get('headSha'), 'abcdef1');
    assert.equal(
      parsedUrl.searchParams.get('types'),
      'github.check_run.completed,github.pr.reviewed',
    );

    assert.deepEqual(parseExecCommandArgv(`node /tmp/hook.mjs --msg "hello world" 'a b'`), {
      bin: 'node',
      argv: ['/tmp/hook.mjs', '--msg', 'hello world', 'a b'],
    });
    assert.deepEqual(parseExecCommandArgv(`/bin/sh -c 'cat > /tmp/out.json'`), {
      bin: '/bin/sh',
      argv: ['-c', 'cat > /tmp/out.json'],
    });
    assert.throws(() => parseExecCommandArgv('echo hi; rm -rf /'), /metacharacter ';'/);
    assert.throws(() => parseExecCommandArgv('echo hi | cat'), /metacharacter '\|'/);
    assert.throws(() => parseExecCommandArgv('echo hi && echo bye'), /metacharacter '&'/);
    assert.throws(() => parseExecCommandArgv('echo $(whoami)'), /metacharacter '\$'/);
    assert.throws(() => parseExecCommandArgv('echo "unterminated'), /unterminated double quote/);
  });
});

describe('bmf events wait', () => {
  it('streams chunked SSE frames, resolves BMF_API_URL + saved OAuth + /v1/auth/me tenant + --current-repo, and exits 0 immediately', async () => {
    await withTempDir(async (tmpDir): Promise<void> => {
      const capturedRequests: {
        readonly path: string;
        readonly query: Readonly<Record<string, string>>;
        readonly auth: string | undefined;
        readonly accept: string | undefined;
      }[] = [];

      const server = await listenSseServer((req, res): void => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (req.method === 'GET' && reqUrl.pathname === '/v1/auth/me') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              authenticated: true,
              tenantId: 'tenant_oauth_default',
              tenants: [{ tenantId: 'tenant_oauth_default', accountLogin: 'badmachines' }],
            }),
          );
          return;
        }
        if (req.method === 'GET' && reqUrl.pathname === '/v1/events/stream') {
          capturedRequests.push({
            path: reqUrl.pathname,
            query: Object.fromEntries(reqUrl.searchParams.entries()),
            auth: typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined,
            accept: typeof req.headers.accept === 'string' ? req.headers.accept : undefined,
          });
          writeSseHeaders(res);
          res.write(': connected\n\n');
          res.write(': keepalive\n\n');

          const prettyPayload = JSON.stringify(
            makeCheckRunEvent({
              eventId: 'evt_chunk_utf8',
              tenantId: 'tenant_oauth_default',
              type: 'github.pr.reviewed',
              repo: 'badmachines/factory',
              prNumber: 170,
              headSha: 'abcdef1234567890abcdef1234567890abcdef12',
              summary: 'LGTM 🎉',
            }),
            null,
            2,
          );
          const dataLines = prettyPayload
            .split('\n')
            .map((line): string => `data: ${line}`)
            .join('\r\n');
          const fullFrame = Buffer.from(
            `id: 77\r\nevent: github.pr.reviewed\r\n${dataLines}\r\n\r\n`,
            'utf8',
          );
          const emojiIdx = fullFrame.indexOf(Buffer.from('🎉', 'utf8'));
          assert.ok(emojiIdx > 0);
          const splitPoint = emojiIdx + 2;
          res.write(fullFrame.subarray(0, splitPoint));
          setTimeout((): void => {
            if (!res.destroyed && !res.writableEnded) {
              res.write(fullFrame.subarray(splitPoint));
            }
          }, 15);
          return;
        }
        res.writeHead(404).end();
      });

      try {
        const configDir = path.join(tmpDir, 'cfg');
        const env: Record<string, string> = {
          FACTORY_CONFIG_DIR: configDir,
          BMF_API_URL: server.baseUrl,
        };
        await saveFactoryAuthState(
          {
            version: 1,
            serverUrl: server.baseUrl,
            authorizationServerUrl: server.baseUrl,
            clientId: 'cli_oauth_client',
            accessToken: 'oauth_events_access_tok',
            tokenType: 'Bearer',
            expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
            email: 'agent@badmachines.ai',
            updatedAt: new Date().toISOString(),
          },
          { env },
        );

        let stdout = '';
        let stderr = '';
        const exitCode = await runFactoryCli(
          [
            'watch',
            '--current-repo',
            '--pr',
            '170',
            '--sha',
            'ABCDEF1',
            '--types',
            'github.check_run.completed,github.pr.reviewed',
            '--since-seq',
            '70',
            '--timeout',
            '5',
          ],
          {
            isTty: false,
            env,
            cwd: tmpDir,
            execGit: async (): Promise<string | null> => 'git@github.com:Badmachines/Factory.git',
            writeStdout: (chunk): void => {
              stdout += chunk;
            },
            writeStderr: (chunk): void => {
              stderr += chunk;
            },
          },
        );

        assert.equal(exitCode, 0, stderr);
        assert.equal(capturedRequests.length, 1);
        const firstReq = capturedRequests[0];
        assert.ok(firstReq !== undefined);
        assert.equal(firstReq.auth, 'Bearer oauth_events_access_tok');
        assert.equal(firstReq.accept, 'text/event-stream');
        assert.deepEqual(firstReq.query, {
          tenantId: 'tenant_oauth_default',
          sinceSeq: '70',
          repo: 'badmachines/factory',
          prNumber: '170',
          headSha: 'abcdef1',
          types: 'github.check_run.completed,github.pr.reviewed',
        });

        const parsed = z
          .object({
            ok: z.literal(true),
            timedOut: z.literal(false),
            exitCode: z.literal(0),
            tenantId: z.literal('tenant_oauth_default'),
            count: z.literal(1),
            lastSeq: z.literal(77),
            event: z.object({
              seq: z.literal(77),
              type: z.literal('github.pr.reviewed'),
              eventId: z.literal('evt_chunk_utf8'),
              repo: z.literal('badmachines/factory'),
              prNumber: z.literal(170),
            }),
            events: z.array(z.object({ seq: z.literal(77) })).length(1),
          })
          .parse(JSON.parse(stdout));
        assert.equal(parsed.event.seq, 77);
      } finally {
        await server.close();
      }
    });
  });

  it('auto-reconnects across dropped stream and HTTP 503 using Last-Event-ID without missing or duplicating events', async () => {
    let attempt = 0;
    const seenLastEventIds: (string | undefined)[] = [];

    const server = await listenSseServer((req, res): void => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method !== 'GET' || reqUrl.pathname !== '/v1/events/stream') {
        res.writeHead(404).end();
        return;
      }
      attempt += 1;
      const lastEventId =
        typeof req.headers['last-event-id'] === 'string'
          ? req.headers['last-event-id']
          : undefined;
      seenLastEventIds.push(lastEventId);

      if (attempt === 1) {
        writeSseHeaders(res);
        res.write(': connected\n\n');
        res.write(
          `id: 10\nevent: github.check_run.completed\ndata: ${JSON.stringify(
            makeCheckRunEvent({ eventId: 'evt_10' }),
          )}\n\n`,
        );
        // Simulate abrupt upstream drop after event #10
        res.end();
        return;
      }

      if (attempt === 2) {
        res.writeHead(503, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'temporary upstream restart' }));
        return;
      }

      writeSseHeaders(res);
      res.write(': reconnected\n\n');
      // Deliberately replay duplicate seq 10 before delivering seq 11 to test deduplication
      res.write(
        `id: 10\nevent: github.check_run.completed\ndata: ${JSON.stringify(
          makeCheckRunEvent({ eventId: 'evt_10' }),
        )}\n\n`,
      );
      res.write(
        `id: 11\nevent: github.pr.reviewed\ndata: ${JSON.stringify(
          makeCheckRunEvent({ eventId: 'evt_11', type: 'github.pr.reviewed' }),
        )}\n\n`,
      );
    });

    try {
      let stdout = '';
      let stderr = '';
      const exitCode = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--count',
          '2',
          '--timeout',
          '5',
          '--token',
          'tok_reconnect',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          eventsReconnectBaseDelayMs: 10,
          eventsReconnectMaxDelayMs: 50,
          eventsRandom: (): number => 0.5,
          writeStdout: (chunk): void => {
            stdout += chunk;
          },
          writeStderr: (chunk): void => {
            stderr += chunk;
          },
        },
      );

      assert.equal(exitCode, 0, stderr);
      assert.equal(attempt, 3);
      assert.deepEqual(seenLastEventIds, [undefined, '10', '10']);
      assert.ok(stderr.includes('Last-Event-ID=10'));
      assert.ok(stderr.includes('HTTP 503'));

      const parsed = z
        .object({
          ok: z.literal(true),
          count: z.literal(2),
          lastSeq: z.literal(11),
          events: z.array(
            z.object({
              seq: z.number().int(),
              eventId: z.string(),
            }),
          ),
        })
        .parse(JSON.parse(stdout));
      assert.deepEqual(
        parsed.events.map((evt): [number, string] => [evt.seq, evt.eventId]),
        [
          [10, 'evt_10'],
          [11, 'evt_11'],
        ],
      );
    } finally {
      await server.close();
    }
  });

  it('exits with code 124 on --timeout in both JSON and TTY modes', async () => {
    const server = await listenSseServer((req, res): void => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'GET' && reqUrl.pathname === '/v1/events/stream') {
        writeSseHeaders(res);
        res.write(': connected\n\n');
        const timer = setInterval((): void => {
          if (!res.destroyed && !res.writableEnded) {
            res.write(': keepalive\n\n');
          }
        }, 40);
        res.once('close', (): void => {
          clearInterval(timer);
        });
        return;
      }
      res.writeHead(404).end();
    });

    try {
      let jsonOut = '';
      const jsonCode = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--count',
          '1',
          '--timeout',
          '0.15',
          '--token',
          'tok_timeout',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          writeStdout: (chunk): void => {
            jsonOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(jsonCode, EVENTS_WAIT_TIMEOUT_EXIT_CODE);
      const parsed = z
        .object({
          ok: z.literal(false),
          timedOut: z.literal(true),
          exitCode: z.literal(124),
          tenantId: z.literal('acme'),
          receivedCount: z.literal(0),
          expectedCount: z.literal(1),
          error: z.string().includes('Timed out'),
        })
        .parse(JSON.parse(jsonOut));
      assert.equal(parsed.exitCode, 124);

      let ttyOut = '';
      const ttyCode = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--count',
          '1',
          '--timeout',
          '0.15',
          '--token',
          'tok_timeout',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: true,
          writeStdout: (chunk): void => {
            ttyOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(ttyCode, EVENTS_WAIT_TIMEOUT_EXIT_CODE);
      assert.ok(ttyOut.includes('Timed out'));
    } finally {
      await server.close();
    }
  });

  it('fails fast with zero retries on HTTP 400, 401, 403, and 404', async () => {
    for (const status of [400, 401, 403, 404] as const) {
      let requestCount = 0;
      const server = await listenSseServer((_req, res): void => {
        requestCount += 1;
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: `rejected with ${status}` }));
      });

      try {
        let stderr = '';
        const exitCode = await runFactoryCli(
          [
            'watch',
            '--tenant',
            'acme',
            '--count',
            '1',
            '--timeout',
            '5',
            '--token',
            'tok_failfast',
            '--url',
            server.baseUrl,
            '--json',
          ],
          {
            eventsReconnectBaseDelayMs: 5,
            writeStdout: (): void => undefined,
            writeStderr: (chunk): void => {
              stderr += chunk;
            },
          },
        );

        assert.equal(exitCode, 1, `expected exit 1 for HTTP ${status}`);
        assert.equal(requestCount, 1, `expected zero retries for HTTP ${status}`);
        assert.ok(stderr.includes(`HTTP ${status}`), `stderr missing HTTP ${status}: ${stderr}`);
        assert.ok(stderr.includes(`rejected with ${status}`));
      } finally {
        await server.close();
      }
    }
  });
});

describe('bmf events listen', () => {
  it('streams --jsonl, atomically persists --cursor-file, shuts down cleanly (exit 0), and resumes without duplicates', async () => {
    await withTempDir(async (tmpDir): Promise<void> => {
      const cursorFile = path.join(tmpDir, 'state', 'events-cursor.json');
      const seenSinceSeqs: (string | null)[] = [];
      let runNumber = 0;

      const server = await listenSseServer((req, res): void => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (req.method !== 'GET' || reqUrl.pathname !== '/v1/events/stream') {
          res.writeHead(404).end();
          return;
        }
        runNumber += 1;
        seenSinceSeqs.push(reqUrl.searchParams.get('sinceSeq'));
        writeSseHeaders(res);
        res.write(': connected\n\n');

        if (runNumber === 1) {
          res.write(
            `id: 101\nevent: github.check_run.completed\ndata: ${JSON.stringify(
              makeCheckRunEvent({ eventId: 'evt_101' }),
            )}\n\n`,
          );
          res.write(
            `id: 102\nevent: github.pr.reviewed\ndata: ${JSON.stringify(
              makeCheckRunEvent({ eventId: 'evt_102', type: 'github.pr.reviewed' }),
            )}\n\n`,
          );
          return;
        }

        // Run 2: include duplicate seq 102 plus new seq 103
        res.write(
          `id: 102\nevent: github.pr.reviewed\ndata: ${JSON.stringify(
            makeCheckRunEvent({ eventId: 'evt_102', type: 'github.pr.reviewed' }),
          )}\n\n`,
        );
        res.write(
          `id: 103\nevent: session.completed\ndata: ${JSON.stringify(
            makeCheckRunEvent({ eventId: 'evt_103', type: 'session.completed' }),
          )}\n\n`,
        );
      });

      try {
        // Run 1: receives 101 & 102 then receives graceful shutdown signal
        const controller1 = new AbortController();
        const lines1: string[] = [];
        const code1 = await runFactoryCli(
          [
            'watch',
            '--listen',
            '--tenant',
            'acme',
            '--since-seq',
            '100',
            '--cursor-file',
            cursorFile,
            '--jsonl',
            '--token',
            'tok_listen',
            '--url',
            server.baseUrl,
          ],
          {
            signal: controller1.signal,
            installSignalHandlers: false,
            writeStdout: (chunk): void => {
              for (const line of chunk.split('\n')) {
                if (line.trim().length > 0) {
                  lines1.push(line);
                }
              }
              if (lines1.length >= 2) {
                controller1.abort();
              }
            },
            writeStderr: (): void => undefined,
          },
        );
        assert.equal(code1, 0);
        assert.equal(lines1.length, 2);
        const parsed1 = lines1.map((line) =>
          z.object({ seq: z.number().int(), eventId: z.string() }).parse(JSON.parse(line)),
        );
        assert.deepEqual(parsed1, [
          { seq: 101, eventId: 'evt_101' },
          { seq: 102, eventId: 'evt_102' },
        ]);

        // Verify atomic cursor persistence & zero leftover temp files
        const stateEntries = await fs.readdir(path.dirname(cursorFile));
        assert.deepEqual(stateEntries, ['events-cursor.json']);
        const savedCursor1 = z
          .object({
            version: z.literal(1),
            tenantId: z.literal('acme'),
            seq: z.literal(102),
            updatedAt: z.string(),
          })
          .parse(JSON.parse(await fs.readFile(cursorFile, 'utf8')));
        assert.equal(savedCursor1.seq, 102);

        // Run 2: restarts with same --cursor-file & original --since-seq 100 -> resumes from 102!
        const controller2 = new AbortController();
        const lines2: string[] = [];
        const code2 = await runFactoryCli(
          [
            'watch',
            '--listen',
            '--tenant',
            'acme',
            '--since-seq',
            '100',
            '--cursor-file',
            cursorFile,
            '--jsonl',
            '--token',
            'tok_listen',
            '--url',
            server.baseUrl,
          ],
          {
            signal: controller2.signal,
            installSignalHandlers: false,
            writeStdout: (chunk): void => {
              for (const line of chunk.split('\n')) {
                if (line.trim().length > 0) {
                  lines2.push(line);
                }
              }
              if (lines2.length >= 1) {
                controller2.abort();
              }
            },
            writeStderr: (): void => undefined,
          },
        );
        assert.equal(code2, 0);
        assert.deepEqual(seenSinceSeqs, ['100', '102']);
        assert.equal(lines2.length, 1);
        const parsed2 = z
          .object({
            seq: z.literal(103),
            type: z.literal('session.completed'),
            eventId: z.literal('evt_103'),
          })
          .parse(JSON.parse(lines2[0] ?? ''));
        assert.equal(parsed2.seq, 103);

        const savedCursor2 = z
          .object({ seq: z.literal(103) })
          .parse(JSON.parse(await fs.readFile(cursorFile, 'utf8')));
        assert.equal(savedCursor2.seq, 103);
      } finally {
        await server.close();
      }
    });
  });

  it('delivers event JSON on stdin + FACTORY_EVENT_* env to --exec sequentially, scrubs auth tokens, and survives handler errors', async () => {
    await withTempDir(async (tmpDir): Promise<void> => {
      const handlerScript = path.join(tmpDir, 'handler.mjs');
      const outputLog = path.join(tmpDir, 'invocations.jsonl');
      const activeLock = path.join(tmpDir, 'active.lock');

      await fs.writeFile(
        handlerScript,
        [
          "import fs from 'node:fs';",
          `const logPath = ${JSON.stringify(outputLog)};`,
          `const lockPath = ${JSON.stringify(activeLock)};`,
          'if (fs.existsSync(lockPath)) {',
          "  process.stderr.write('CONCURRENCY_VIOLATION\\n');",
          '  process.exit(99);',
          '}',
          "fs.writeFileSync(lockPath, String(process.pid), 'utf8');",
          "const chunks = [];",
          'for await (const chunk of process.stdin) { chunks.push(chunk); }',
          "const stdinText = Buffer.concat(chunks).toString('utf8').trim();",
          'const payload = JSON.parse(stdinText);',
          'await new Promise((r) => setTimeout(r, 25));',
          'fs.appendFileSync(logPath, JSON.stringify({',
          '  type: process.env.FACTORY_EVENT_TYPE,',
          '  seq: process.env.FACTORY_EVENT_SEQ,',
          '  id: process.env.FACTORY_EVENT_ID,',
          '  tenant: process.env.FACTORY_TENANT_ID,',
          '  repo: process.env.FACTORY_EVENT_REPO,',
          '  pr: process.env.FACTORY_EVENT_PR,',
          '  sha: process.env.FACTORY_EVENT_SHA,',
          '  sessionId: process.env.FACTORY_EVENT_SESSION_ID,',
          '  staleCustomEventVar: process.env.FACTORY_EVENT_STALE_EXTRA,',
          '  apiTokenLeaked: process.env.FACTORY_API_TOKEN !== undefined || process.env.BMF_API_TOKEN !== undefined,',
          '  customEnvPreserved: process.env.MY_CUSTOM_PANE,',
          '  stdinEventId: payload.eventId,',
          '  stdinSeq: payload.seq,',
          "}) + '\\n', 'utf8');",
          'fs.unlinkSync(lockPath);',
          "if (process.env.FACTORY_EVENT_ID === 'evt_fail_2') {",
          "  process.stderr.write('intentional handler failure\\n');",
          '  process.exit(2);',
          '}',
        ].join('\n'),
        'utf8',
      );

      const server = await listenSseServer((req, res): void => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (req.method !== 'GET' || reqUrl.pathname !== '/v1/events/stream') {
          res.writeHead(404).end();
          return;
        }
        writeSseHeaders(res);
        res.write(': connected\n\n');
        // Emit 3 events in a single burst to verify strict sequential execution + error resilience
        res.write(
          [
            `id: 201\nevent: github.check_run.completed\ndata: ${JSON.stringify(
              makeCheckRunEvent({ eventId: 'evt_ok_1' }),
            )}\n\n`,
            `id: 202\nevent: github.pr.reviewed\ndata: ${JSON.stringify(
              makeCheckRunEvent({ eventId: 'evt_fail_2', type: 'github.pr.reviewed' }),
            )}\n\n`,
            `id: 203\nevent: session.completed\ndata: ${JSON.stringify({
              eventId: 'evt_ok_3',
              type: 'session.completed',
              tenantId: 'acme',
              occurredAt: '2026-12-30T22:55:00.000Z',
            })}\n\n`,
          ].join(''),
        );
      });

      try {
        const controller = new AbortController();
        const cursorFile = path.join(tmpDir, 'exec-cursor.json');
        let stderr = '';
        let seenJsonl = 0;

        // Wait until all 3 invocations complete by observing --jsonl output + polling log after 3rd event
        const exitPromise = runFactoryCli(
          [
            'watch',
            '--listen',
            '--tenant',
            'acme',
            '--cursor-file',
            cursorFile,
            '--jsonl',
            '--exec',
            `"${process.execPath}" "${handlerScript}"`,
            '--url',
            server.baseUrl,
          ],
          {
            env: {
              ...process.env,
              FACTORY_API_TOKEN: 'secret_factory_tok_must_not_leak',
              BMF_API_TOKEN: 'secret_bmf_tok_must_not_leak',
              FACTORY_EVENT_REPO: 'stale/repo-must-not-leak',
              FACTORY_EVENT_PR: '999999',
              FACTORY_EVENT_SHA: 'deadbeefdeadbeef',
              FACTORY_EVENT_SESSION_ID: 'stale_session_must_not_leak',
              FACTORY_EVENT_STALE_EXTRA: 'stale_extra',
              MY_CUSTOM_PANE: 'term-pane-7',
            },
            signal: controller.signal,
            installSignalHandlers: false,
            writeStdout: (chunk): void => {
              for (const line of chunk.split('\n')) {
                if (line.trim().length > 0) {
                  seenJsonl += 1;
                }
              }
            },
            writeStderr: (chunk): void => {
              stderr += chunk;
            },
          },
        );

        // Wait until cursor reaches 203 (meaning all 3 sequential --exec calls completed)
        const deadline = Date.now() + 5_000;
        while (Date.now() < deadline) {
          try {
            const raw = await fs.readFile(cursorFile, 'utf8');
            const parsedCursor = z.object({ seq: z.number().int() }).parse(JSON.parse(raw));
            if (parsedCursor.seq >= 203) {
              break;
            }
          } catch {
            // Cursor file not written yet.
          }
          await new Promise<void>((resolve): void => {
            setTimeout(resolve, 20);
          });
        }

        controller.abort();
        const exitCode = await exitPromise;

        assert.equal(exitCode, 0);
        assert.equal(seenJsonl, 3);
        assert.ok(stderr.includes('intentional handler failure'), stderr);
        assert.ok(stderr.includes('exit code 2'), stderr);

        const rawLines = (await fs.readFile(outputLog, 'utf8')).trim().split('\n');
        assert.equal(rawLines.length, 3);

        const invocationSchema = z.object({
          type: z.string(),
          seq: z.string(),
          id: z.string(),
          tenant: z.literal('acme'),
          repo: z.string().optional(),
          pr: z.string().optional(),
          sha: z.string().optional(),
          sessionId: z.string().optional(),
          staleCustomEventVar: z.string().optional(),
          apiTokenLeaked: z.literal(false),
          customEnvPreserved: z.literal('term-pane-7'),
          stdinEventId: z.string(),
          stdinSeq: z.number().int(),
        });

        const records = rawLines.map((line) => invocationSchema.parse(JSON.parse(line)));
        assert.deepEqual(
          records.map((r): [string, string, string, number] => [
            r.seq,
            r.type,
            r.id,
            r.stdinSeq,
          ]),
          [
            ['201', 'github.check_run.completed', 'evt_ok_1', 201],
            ['202', 'github.pr.reviewed', 'evt_fail_2', 202],
            ['203', 'session.completed', 'evt_ok_3', 203],
          ],
        );
        // First two events include repo/pr/sha; third omits them and must NOT inherit stale parent FACTORY_EVENT_* env vars
        assert.equal(records[0]?.repo, 'badmachines/factory');
        assert.equal(records[0]?.pr, '170');
        assert.equal(records[2]?.repo, undefined);
        assert.equal(records[2]?.pr, undefined);
        assert.equal(records[2]?.sha, undefined);
        assert.equal(records[2]?.sessionId, undefined);
        for (const r of records) {
          assert.equal(r.staleCustomEventVar, undefined);
        }
      } finally {
        await server.close();
      }
    });
  });

  it('rejects conflicting --repo and --current-repo flags and invalid --sha values', async () => {
    let stderr1 = '';
    const code1 = await runFactoryCli(
      [
        'watch',
        '--tenant',
        'acme',
        '--count',
        '1',
        '--repo',
        'badmachines/factory',
        '--current-repo',
        '--token',
        'tok_1',
        '--url',
        'http://127.0.0.1:1',
        '--json',
      ],
      {
        writeStdout: (): void => undefined,
        writeStderr: (chunk): void => {
          stderr1 += chunk;
        },
      },
    );
    assert.equal(code1, 1);
    assert.ok(stderr1.includes('cannot be combined'));

    let stderr2 = '';
    const code2 = await runFactoryCli(
      [
        'watch',
        '--tenant',
        'acme',
        '--count',
        '1',
        '--sha',
        'short',
        '--token',
        'tok_1',
        '--url',
        'http://127.0.0.1:1',
        '--json',
      ],
      {
        writeStdout: (): void => undefined,
        writeStderr: (chunk): void => {
          stderr2 += chunk;
        },
      },
    );
    assert.equal(code2, 1);
    assert.ok(stderr2.includes('7 to 40 hexadecimal'));
  });

  it('refreshes OAuth access token once on HTTP 401 during SSE connect/reconnect and fails fast on persistent 401', async () => {
    const encoder = new TextEncoder();
    const seenAuthHeaders: (string | undefined)[] = [];
    const seenLastEventIds: (string | undefined)[] = [];
    const refreshCalls: boolean[] = [];
    let attempt = 0;

    const received: ReceivedFactoryEvent[] = [];
    const controller = new AbortController();

    const outcome = await consumeEventsStreamLoop({
      serverUrl: 'http://127.0.0.1:4100',
      accessToken: 'expired_tok_1',
      getAccessToken: async (opts): Promise<string> => {
        refreshCalls.push(opts?.forceRefresh === true);
        return refreshCalls.length === 1 ? 'fresh_tok_2' : 'fresh_tok_3';
      },
      filters: { tenantId: 'acme' },
      fetchFn: async (_input, init): Promise<Response> => {
        attempt += 1;
        const headers = new Headers(init?.headers);
        seenAuthHeaders.push(headers.get('authorization') ?? undefined);
        seenLastEventIds.push(headers.get('last-event-id') ?? undefined);

        if (attempt === 1) {
          // Initial connect gets 401 -> refresh to fresh_tok_2
          return new Response(JSON.stringify({ error: 'token expired' }), {
            status: 401,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (attempt === 2) {
          // Retry succeeds, delivers seq 10, then drops stream
          return new Response(
            new ReadableStream<Uint8Array>({
              start(streamController): void {
                streamController.enqueue(
                  encoder.encode(
                    `id: 10\nevent: github.check_run.completed\ndata: ${JSON.stringify(
                      makeCheckRunEvent({ eventId: 'evt_after_refresh_1' }),
                    )}\n\n`,
                  ),
                );
                streamController.close();
              },
            }),
            {
              status: 200,
              headers: { 'content-type': 'text/event-stream' },
            },
          );
        }
        if (attempt === 3) {
          // Reconnect gets 401 -> refresh again to fresh_tok_3
          return new Response(JSON.stringify({ error: 'token expired again' }), {
            status: 401,
            headers: { 'content-type': 'application/json' },
          });
        }
        // Retry with fresh_tok_3 and Last-Event-ID=10 delivers seq 11
        return new Response(
          new ReadableStream<Uint8Array>({
            start(streamController): void {
              streamController.enqueue(
                encoder.encode(
                  `id: 11\nevent: github.pr.reviewed\ndata: ${JSON.stringify(
                    makeCheckRunEvent({
                      eventId: 'evt_after_refresh_2',
                      type: 'github.pr.reviewed',
                    }),
                  )}\n\n`,
                ),
              );
              streamController.close();
            },
          }),
          {
            status: 200,
            headers: { 'content-type': 'text/event-stream' },
          },
        );
      },
      nowMs: (): number => 1_000,
      sleepMs: async (): Promise<void> => undefined,
      random: (): number => 0.5,
      reconnectBaseDelayMs: 5,
      reconnectMaxDelayMs: 10,
      signal: controller.signal,
      isTimeoutAborted: (): boolean => false,
      onEvent: async (event): Promise<'continue' | 'stop'> => {
        received.push(event);
        return received.length >= 2 ? 'stop' : 'continue';
      },
    });

    assert.equal(outcome.stoppedByHandler, true);
    assert.equal(outcome.lastSeenSeq, 11);
    assert.deepEqual(refreshCalls, [true, true]);
    assert.deepEqual(seenAuthHeaders, [
      'Bearer expired_tok_1',
      'Bearer fresh_tok_2',
      'Bearer fresh_tok_2',
      'Bearer fresh_tok_3',
    ]);
    assert.deepEqual(seenLastEventIds, [undefined, undefined, '10', '10']);
    assert.deepEqual(
      received.map((evt): string | undefined => evt.eventId),
      ['evt_after_refresh_1', 'evt_after_refresh_2'],
    );

    // Persistent 401 after refresh fails fast after exactly 1 refresh attempt (zero retry loops).
    let persistentCalls = 0;
    let persistentRefreshes = 0;
    await assert.rejects(
      async (): Promise<void> => {
        await consumeEventsStreamLoop({
          serverUrl: 'http://127.0.0.1:4100',
          accessToken: 'revoked_1',
          getAccessToken: async (): Promise<string> => {
            persistentRefreshes += 1;
            return 'still_revoked_2';
          },
          filters: { tenantId: 'acme' },
          fetchFn: async (): Promise<Response> => {
            persistentCalls += 1;
            return new Response(JSON.stringify({ error: 'unauthorized' }), {
              status: 401,
              headers: { 'content-type': 'application/json' },
            });
          },
          nowMs: (): number => 1_000,
          sleepMs: async (): Promise<void> => undefined,
          random: (): number => 0.5,
          reconnectBaseDelayMs: 5,
          reconnectMaxDelayMs: 10,
          signal: new AbortController().signal,
          isTimeoutAborted: (): boolean => false,
          onEvent: async (): Promise<'continue'> => 'continue',
        });
      },
      /HTTP 401/,
    );
    assert.equal(persistentRefreshes, 1);
    assert.equal(persistentCalls, 2);
  });
});
