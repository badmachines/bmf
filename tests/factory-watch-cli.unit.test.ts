/**
 * @fileoverview Unit tests for zero-flag, zero-polling `bmf watch` PR/CI SSE waiter:
 * - Zero-flag auto-detection (git remote origin -> repo, gh pr view -> PR + head SHA,
 *   saved OAuth + /v1/auth/me -> tenantId, canonical 5-type SSE subscription)
 * - Fail-fast with actionable error when no PR exists for current branch and --pr is omitted
 * - Live check pass/fail exit codes (0 vs 1), stale SHA filtering, quiet settle window,
 *   --no-fail-fast accumulation, and github.pr.synchronized headSha reset
 * - github.pr.reviewed (approved -> 0 vs changes_requested -> 1), factory.review.findings
 *   blocking findings -> 1, and --until review / --until failure / --until merged milestones
 * - github.pr.closed merge wakeup (merged: true -> 0; merged: false under --until merged -> 1)
 * - --timeout exit code 124 (JSON and TTY modes), graceful interrupt exit 130
 * - Last-Event-ID automatic reconnect across dropped SSE streams
 * - Clean TTY live status lines + summary card and machine-readable --json output
 */

import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { stripVTControlCharacters } from 'node:util';

import { z } from 'zod';

import { saveFactoryAuthState } from '../src/cli/factory-auth.js';
import { runFactoryCli } from '../src/cli/factory-cli.js';
import {
  BMF_WATCH_EVENT_TYPES,
  resolvePrFromGhCli,
  WATCH_SIGINT_EXIT_CODE,
  WATCH_TIMEOUT_EXIT_CODE,
  type WatchPrInfo,
} from '../src/cli/factory-watch.js';
import type { JsonObject } from '../src/domain/ingest-schemas.js';

interface TestSseServer {
  readonly baseUrl: string;
  readonly close: () => Promise<void>;
}

const HEAD_SHA_A = 'aaaaaaa1234567890abcdef1234567890abcdef1';
const HEAD_SHA_B = 'bbbbbbb1234567890abcdef1234567890abcdef2';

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
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'bmf-watch-cli-test-'));
  try {
    return await fn(tmpDir);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

function writeSseHeaders(res: http.ServerResponse): void {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
  });
}

function writeSseEvent(
  res: http.ServerResponse,
  seq: number,
  eventType: string,
  payload: JsonObject,
): void {
  res.write(`id: ${seq}\nevent: ${eventType}\ndata: ${JSON.stringify(payload)}\n\n`);
}

function makeCheckRunEvent(overrides: {
  readonly eventId?: string;
  readonly name?: string;
  readonly conclusion?: string;
  readonly headSha?: string;
  readonly prNumber?: number;
  readonly repo?: string;
  readonly tenantId?: string;
} = {}): JsonObject {
  return {
    eventId: overrides.eventId ?? 'evt_check_1',
    type: 'github.check_run.completed',
    tenantId: overrides.tenantId ?? 'acme',
    occurredAt: '2026-12-31T01:10:00.000Z',
    repo: overrides.repo ?? 'badmachines/factory',
    prNumber: overrides.prNumber ?? 180,
    checkRunId: 5001,
    name: overrides.name ?? 'CI / PR Fast Gates',
    headSha: overrides.headSha ?? HEAD_SHA_A,
    conclusion: overrides.conclusion ?? 'success',
  };
}

function makeReviewedEvent(overrides: {
  readonly eventId?: string;
  readonly reviewState?: 'approved' | 'changes_requested' | 'commented' | 'dismissed';
  readonly reviewerLogin?: string;
  readonly bodySummary?: string;
  readonly prNumber?: number;
  readonly repo?: string;
  readonly tenantId?: string;
} = {}): JsonObject {
  return {
    eventId: overrides.eventId ?? 'evt_review_1',
    type: 'github.pr.reviewed',
    tenantId: overrides.tenantId ?? 'acme',
    occurredAt: '2026-12-31T01:11:00.000Z',
    repo: overrides.repo ?? 'badmachines/factory',
    prNumber: overrides.prNumber ?? 180,
    reviewId: 9001,
    reviewerLogin: overrides.reviewerLogin ?? 'pr-verifier',
    reviewState: overrides.reviewState ?? 'approved',
    ...(overrides.bodySummary === undefined ? {} : { bodySummary: overrides.bodySummary }),
  };
}

function makePrClosedEvent(overrides: {
  readonly eventId?: string;
  readonly merged?: boolean;
  readonly actor?: string;
  readonly headSha?: string;
  readonly prNumber?: number;
  readonly repo?: string;
  readonly tenantId?: string;
} = {}): JsonObject {
  return {
    eventId: overrides.eventId ?? 'evt_closed_1',
    type: 'github.pr.closed',
    tenantId: overrides.tenantId ?? 'acme',
    occurredAt: '2026-12-31T01:12:00.000Z',
    repo: overrides.repo ?? 'badmachines/factory',
    prNumber: overrides.prNumber ?? 180,
    headSha: overrides.headSha ?? HEAD_SHA_A,
    merged: overrides.merged ?? true,
    actor: overrides.actor ?? 'merge-bot',
  };
}

function makePrSynchronizedEvent(overrides: {
  readonly eventId?: string;
  readonly headSha?: string;
  readonly beforeSha?: string;
  readonly actor?: string;
  readonly prNumber?: number;
  readonly repo?: string;
  readonly tenantId?: string;
} = {}): JsonObject {
  return {
    eventId: overrides.eventId ?? 'evt_sync_1',
    type: 'github.pr.synchronized',
    tenantId: overrides.tenantId ?? 'acme',
    occurredAt: '2026-12-31T01:10:30.000Z',
    repo: overrides.repo ?? 'badmachines/factory',
    prNumber: overrides.prNumber ?? 180,
    beforeSha: overrides.beforeSha ?? HEAD_SHA_A,
    headSha: overrides.headSha ?? HEAD_SHA_B,
    actor: overrides.actor ?? 'dev-author',
  };
}

function makeReviewFindingsEvent(overrides: {
  readonly eventId?: string;
  readonly conclusion?: 'approved' | 'changes_requested' | 'commented';
  readonly reviewer?: string;
  readonly findingCount?: number;
  readonly blockingCount?: number;
  readonly summary?: string;
  readonly prNumber?: number;
  readonly repo?: string;
  readonly tenantId?: string;
} = {}): JsonObject {
  return {
    eventId: overrides.eventId ?? 'evt_findings_1',
    type: 'factory.review.findings',
    tenantId: overrides.tenantId ?? 'acme',
    occurredAt: '2026-12-31T01:11:30.000Z',
    repo: overrides.repo ?? 'badmachines/factory',
    prNumber: overrides.prNumber ?? 180,
    reviewer: overrides.reviewer ?? 'codex',
    conclusion: overrides.conclusion ?? 'changes_requested',
    findingCount: overrides.findingCount ?? 2,
    blockingCount: overrides.blockingCount ?? 1,
    summary: overrides.summary ?? 'Found 1 blocking issue',
  };
}

describe('resolvePrFromGhCli', () => {
  it('parses gh pr view JSON output and normalizes headRefOid to lowercase', async () => {
    let seenBin = '';
    let seenArgv: readonly string[] = [];

    const info = await resolvePrFromGhCli({
      cwd: '/tmp',
      env: { PATH: '/usr/bin', GH_TOKEN: 'ghp_test_token' },
      runner: async (opts) => {
        seenBin = opts.bin;
        seenArgv = opts.argv;
        return {
          exitCode: 0,
          exitSignal: null,
          stdout: JSON.stringify({
            number: 180,
            headRefOid: 'ABCDEF1234567890ABCDEF1234567890ABCDEF12',
            title: 'feat(cli): zero-flag bmf watch',
            url: 'https://github.com/badmachines/factory/pull/180',
            state: 'OPEN',
          }),
          stderr: '',
          durationMs: 12,
        };
      },
    });

    assert.equal(seenBin, 'gh');
    assert.deepEqual(seenArgv, ['pr', 'view', '--json', 'number,headRefOid,title,url,state']);
    assert.deepEqual(info, {
      number: 180,
      headRefOid: 'abcdef1234567890abcdef1234567890abcdef12',
      title: 'feat(cli): zero-flag bmf watch',
      url: 'https://github.com/badmachines/factory/pull/180',
      state: 'OPEN',
    });
  });

  it('fails fast with an actionable message when no PR exists for the current branch', async () => {
    await assert.rejects(
      async (): Promise<WatchPrInfo> =>
        resolvePrFromGhCli({
          cwd: '/tmp',
          runner: async () => ({
            exitCode: 1,
            exitSignal: null,
            stdout: '',
            stderr: 'no pull requests found for branch "feat/no-pr-yet"',
            durationMs: 8,
          }),
        }),
      /No active pull request found for the current branch.*--pr <number>/,
    );
  });
});

describe('bmf watch CLI', () => {
  it('supports zero-flag auto-detection (git origin + gh pr view + saved OAuth + /v1/auth/me) and emits --json summary', async () => {
    await withTempDir(async (tmpDir): Promise<void> => {
      const capturedQueries: Readonly<Record<string, string>>[] = [];
      let capturedAuth: string | undefined;

      const server = await listenSseServer((req, res): void => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (req.method === 'GET' && reqUrl.pathname === '/v1/auth/me') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              authenticated: true,
              tenantId: 'tenant_other_default',
              tenants: [
                { tenantId: 'tenant_other_default', accountLogin: 'other-org' },
                { tenantId: 'tenant_zero_flag', accountLogin: 'badmachines' },
              ],
            }),
          );
          return;
        }
        if (req.method === 'GET' && reqUrl.pathname === '/v1/events/stream') {
          capturedQueries.push(Object.fromEntries(reqUrl.searchParams.entries()));
          capturedAuth =
            typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined;
          writeSseHeaders(res);
          res.write(': connected\n\n');
          writeSseEvent(
            res,
            51,
            'github.check_run.completed',
            makeCheckRunEvent({
              tenantId: 'tenant_zero_flag',
              prNumber: 180,
              headSha: HEAD_SHA_A,
              name: 'CI / PR Fast Gates',
              conclusion: 'success',
            }),
          );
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
            clientId: 'cli_watch_client',
            accessToken: 'oauth_watch_tok',
            tokenType: 'Bearer',
            expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
            email: 'dev@badmachines.ai',
            updatedAt: new Date().toISOString(),
          },
          { env },
        );

        let stdout = '';
        let stderr = '';
        // Zero CLI flags! Non-TTY defaults to --until event + JSON output.
        const exitCode = await runFactoryCli(['watch'], {
          isTty: false,
          env,
          cwd: tmpDir,
          installSignalHandlers: false,
          execGit: async (): Promise<string | null> => 'git@github.com:Badmachines/Factory.git',
          watchResolvePr: async (): Promise<WatchPrInfo> => ({
            number: 180,
            headRefOid: HEAD_SHA_A,
            title: 'feat(cli): zero-flag bmf watch',
            url: 'https://github.com/badmachines/factory/pull/180',
            state: 'OPEN',
          }),
          writeStdout: (chunk): void => {
            stdout += chunk;
          },
          writeStderr: (chunk): void => {
            stderr += chunk;
          },
        });

        assert.equal(exitCode, 0, stderr);
        assert.equal(capturedAuth, 'Bearer oauth_watch_tok');
        assert.equal(capturedQueries.length, 1);
        assert.deepEqual(capturedQueries[0], {
          tenantId: 'tenant_zero_flag',
          repo: 'badmachines/factory',
          prNumber: '180',
          types: BMF_WATCH_EVENT_TYPES.join(','),
        });

        const parsed = z
          .object({
            ok: z.literal(true),
            exitCode: z.literal(0),
            reason: z.literal('check_passed'),
            until: z.literal('event'),
            tenantId: z.literal('tenant_zero_flag'),
            repo: z.literal('badmachines/factory'),
            prNumber: z.literal(180),
            headSha: z.literal(HEAD_SHA_A),
            prTitle: z.literal('feat(cli): zero-flag bmf watch'),
            lastSeq: z.literal(51),
            eventCount: z.literal(1),
            checks: z
              .array(
                z.object({
                  name: z.literal('CI / PR Fast Gates'),
                  conclusion: z.literal('success'),
                  passed: z.literal(true),
                  failed: z.literal(false),
                }),
              )
              .length(1),
          })
          .parse(JSON.parse(stdout));
        assert.equal(parsed.lastSeq, 51);
      } finally {
        await server.close();
      }
    });
  });

  it('fails fast with clear message when no PR exists for the current branch and --pr is omitted', async () => {
    await withTempDir(async (tmpDir): Promise<void> => {
      let stderr = '';
      const exitCode = await runFactoryCli(['watch', '--json'], {
        cwd: tmpDir,
        installSignalHandlers: false,
        execGit: async (): Promise<string | null> => 'https://github.com/badmachines/factory.git',
        watchResolvePr: async (): Promise<WatchPrInfo> => {
          throw new Error(
            "No active pull request found for the current branch. Open a PR first (e.g. 'gh pr create') or pass '--pr <number>' explicitly.",
          );
        },
        writeStdout: (): void => undefined,
        writeStderr: (chunk): void => {
          stderr += chunk;
        },
      });

      assert.equal(exitCode, 1);
      assert.ok(stderr.includes('No active pull request found for the current branch'));
      assert.ok(stderr.includes('--pr <number>'));
    });
  });

  it('exits 1 immediately on failed check run and supports --until settled with stale SHA filtering, synchronize reset, and --no-fail-fast', async () => {
    let scenario = 0;
    const server = await listenSseServer((req, res): void => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method !== 'GET' || reqUrl.pathname !== '/v1/events/stream') {
        res.writeHead(404).end();
        return;
      }
      scenario += 1;
      writeSseHeaders(res);
      res.write(': connected\n\n');

      if (scenario === 1) {
        // Scenario 1: immediate failure exit 1
        writeSseEvent(
          res,
          10,
          'github.check_run.completed',
          makeCheckRunEvent({
            eventId: 'evt_fail_10',
            name: 'CI / Unit Tests',
            conclusion: 'failure',
            headSha: HEAD_SHA_A,
          }),
        );
        return;
      }

      if (scenario === 2) {
        // Scenario 2: settled mode with stale SHA ignored, synchronize -> new SHA, 2 checks pass -> settle exit 0
        writeSseEvent(
          res,
          20,
          'github.check_run.completed',
          makeCheckRunEvent({
            eventId: 'evt_stale_20',
            name: 'CI / Old Commit Fail',
            conclusion: 'failure',
            headSha: '99999991234567890abcdef1234567890abcdef9',
          }),
        );
        writeSseEvent(
          res,
          21,
          'github.check_run.completed',
          makeCheckRunEvent({
            eventId: 'evt_pass_a_21',
            name: 'CI / Lint',
            conclusion: 'success',
            headSha: HEAD_SHA_A,
          }),
        );
        setTimeout((): void => {
          if (res.destroyed || res.writableEnded) {
            return;
          }
          writeSseEvent(
            res,
            22,
            'github.pr.synchronized',
            makePrSynchronizedEvent({
              eventId: 'evt_sync_22',
              beforeSha: HEAD_SHA_A,
              headSha: HEAD_SHA_B,
            }),
          );
          writeSseEvent(
            res,
            23,
            'github.check_run.completed',
            makeCheckRunEvent({
              eventId: 'evt_pass_b1_23',
              name: 'CI / Lint',
              conclusion: 'success',
              headSha: HEAD_SHA_B,
            }),
          );
          writeSseEvent(
            res,
            24,
            'github.check_run.completed',
            makeCheckRunEvent({
              eventId: 'evt_pass_b2_24',
              name: 'CI / Typecheck',
              conclusion: 'success',
              headSha: HEAD_SHA_B,
            }),
          );
        }, 20);
        return;
      }

      // Scenario 3: --until settled --no-fail-fast collects both failed and passing checks, then exits 1
      writeSseEvent(
        res,
        30,
        'github.check_run.completed',
        makeCheckRunEvent({
          eventId: 'evt_nff_fail_30',
          name: 'CI / Lint',
          conclusion: 'failure',
          headSha: HEAD_SHA_A,
        }),
      );
      setTimeout((): void => {
        if (res.destroyed || res.writableEnded) {
          return;
        }
        writeSseEvent(
          res,
          31,
          'github.check_run.completed',
          makeCheckRunEvent({
            eventId: 'evt_nff_pass_31',
            name: 'CI / Typecheck',
            conclusion: 'success',
            headSha: HEAD_SHA_A,
          }),
        );
      }, 15);
    });

    try {
      // Scenario 1: Fail fast -> exit 1
      let out1 = '';
      const code1 = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--repo',
          'badmachines/factory',
          '--pr',
          '180',
          '--token',
          'tok_watch',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          installSignalHandlers: false,
          writeStdout: (chunk): void => {
            out1 += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(code1, 1);
      const parsed1 = z
        .object({
          ok: z.literal(false),
          exitCode: z.literal(1),
          reason: z.literal('check_failed'),
          summary: z.string().includes('CI / Unit Tests'),
        })
        .parse(JSON.parse(out1));
      assert.equal(parsed1.reason, 'check_failed');

      // Scenario 2: Settled mode with stale SHA ignored + sync reset + 2 checks settle passing
      let out2 = '';
      const code2 = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--repo',
          'badmachines/factory',
          '--until',
          'settled',
          '--settle-seconds',
          '0.08',
          '--token',
          'tok_watch',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          installSignalHandlers: false,
          watchResolvePr: async (): Promise<WatchPrInfo> => ({
            number: 180,
            headRefOid: HEAD_SHA_A,
          }),
          writeStdout: (chunk): void => {
            out2 += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(code2, 0);
      const parsed2 = z
        .object({
          ok: z.literal(true),
          exitCode: z.literal(0),
          reason: z.literal('checks_settled'),
          headSha: z.literal(HEAD_SHA_B),
          checks: z
            .array(
              z.object({
                name: z.string(),
                passed: z.literal(true),
                headSha: z.literal(HEAD_SHA_B),
              }),
            )
            .length(2),
        })
        .parse(JSON.parse(out2));
      assert.deepEqual(
        parsed2.checks.map((c): string => c.name),
        ['CI / Lint', 'CI / Typecheck'],
      );

      // Scenario 3: --no-fail-fast collects all checks before exiting 1
      let out3 = '';
      const code3 = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--repo',
          'badmachines/factory',
          '--pr',
          '180',
          '--until',
          'settled',
          '--no-fail-fast',
          '--settle-seconds',
          '0.06',
          '--token',
          'tok_watch',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          installSignalHandlers: false,
          writeStdout: (chunk): void => {
            out3 += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(code3, 1);
      const parsed3 = z
        .object({
          ok: z.literal(false),
          exitCode: z.literal(1),
          reason: z.literal('checks_settled_with_failures'),
          checks: z.array(z.object({ name: z.string(), failed: z.boolean() })).length(2),
        })
        .parse(JSON.parse(out3));
      assert.equal(parsed3.checks.length, 2);
    } finally {
      await server.close();
    }
  });

  it('handles github.pr.reviewed (approved vs changes_requested), factory.review.findings, and --until review', async () => {
    let scenario = 0;
    const server = await listenSseServer((req, res): void => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method !== 'GET' || reqUrl.pathname !== '/v1/events/stream') {
        res.writeHead(404).end();
        return;
      }
      scenario += 1;
      writeSseHeaders(res);
      res.write(': connected\n\n');

      if (scenario === 1) {
        // Under --until review, ignore check runs and wake on approved review -> exit 0
        writeSseEvent(
          res,
          40,
          'github.check_run.completed',
          makeCheckRunEvent({ eventId: 'evt_chk_40', conclusion: 'success' }),
        );
        writeSseEvent(
          res,
          41,
          'github.pr.reviewed',
          makeReviewedEvent({
            eventId: 'evt_rev_41',
            reviewState: 'approved',
            reviewerLogin: 'alice',
            bodySummary: 'LGTM!',
          }),
        );
        return;
      }

      if (scenario === 2) {
        // changes_requested -> exit 1
        writeSseEvent(
          res,
          42,
          'github.pr.reviewed',
          makeReviewedEvent({
            eventId: 'evt_rev_42',
            reviewState: 'changes_requested',
            reviewerLogin: 'bob',
            bodySummary: 'Please handle edge case',
          }),
        );
        return;
      }

      // Scenario 3: factory.review.findings with blockingCount > 0 -> exit 1
      writeSseEvent(
        res,
        43,
        'factory.review.findings',
        makeReviewFindingsEvent({
          eventId: 'evt_find_43',
          conclusion: 'changes_requested',
          blockingCount: 2,
          findingCount: 3,
        }),
      );
    });

    try {
      // Scenario 1: approved -> 0
      let out1 = '';
      const code1 = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--repo',
          'badmachines/factory',
          '--pr',
          '180',
          '--until',
          'review',
          '--token',
          'tok_review',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          installSignalHandlers: false,
          writeStdout: (chunk): void => {
            out1 += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(code1, 0);
      const parsed1 = z
        .object({
          ok: z.literal(true),
          reason: z.literal('pr_approved'),
          eventCount: z.literal(2),
          lastSeq: z.literal(41),
        })
        .parse(JSON.parse(out1));
      assert.equal(parsed1.lastSeq, 41);

      // Scenario 2: changes_requested -> 1
      let out2 = '';
      const code2 = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--repo',
          'badmachines/factory',
          '--pr',
          '180',
          '--until',
          'settled',
          '--token',
          'tok_review',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          installSignalHandlers: false,
          writeStdout: (chunk): void => {
            out2 += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(code2, 1);
      const parsed2 = z
        .object({
          ok: z.literal(false),
          reason: z.literal('changes_requested'),
          summary: z.string().includes('@bob'),
        })
        .parse(JSON.parse(out2));
      assert.equal(parsed2.reason, 'changes_requested');

      // Scenario 3: factory.review.findings blocking -> 1
      let out3 = '';
      const code3 = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--repo',
          'badmachines/factory',
          '--pr',
          '180',
          '--token',
          'tok_review',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          installSignalHandlers: false,
          writeStdout: (chunk): void => {
            out3 += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(code3, 1);
      const parsed3 = z
        .object({
          ok: z.literal(false),
          reason: z.literal('review_findings_blocking'),
          summary: z.string().includes('2 blocking'),
        })
        .parse(JSON.parse(out3));
      assert.equal(parsed3.reason, 'review_findings_blocking');
    } finally {
      await server.close();
    }
  });

  it('handles github.pr.closed merge wakeup (--until merged and --until failure)', async () => {
    let scenario = 0;
    const server = await listenSseServer((req, res): void => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method !== 'GET' || reqUrl.pathname !== '/v1/events/stream') {
        res.writeHead(404).end();
        return;
      }
      scenario += 1;
      writeSseHeaders(res);
      res.write(': connected\n\n');

      if (scenario === 1) {
        // --until merged ignores check failure and exits 0 when merged: true arrives
        writeSseEvent(
          res,
          60,
          'github.check_run.completed',
          makeCheckRunEvent({ eventId: 'evt_m_chk_60', conclusion: 'failure' }),
        );
        writeSseEvent(
          res,
          61,
          'github.pr.closed',
          makePrClosedEvent({ eventId: 'evt_m_61', merged: true, actor: 'carol' }),
        );
        return;
      }

      if (scenario === 2) {
        // --until merged exits 1 when closed without merge
        writeSseEvent(
          res,
          62,
          'github.pr.closed',
          makePrClosedEvent({ eventId: 'evt_m_62', merged: false, actor: 'carol' }),
        );
        return;
      }

      // Scenario 3: --until failure ignores passing check and exits 1 on failing check
      writeSseEvent(
        res,
        63,
        'github.check_run.completed',
        makeCheckRunEvent({ eventId: 'evt_f_63', name: 'CI / Build', conclusion: 'success' }),
      );
      writeSseEvent(
        res,
        64,
        'github.check_run.completed',
        makeCheckRunEvent({ eventId: 'evt_f_64', name: 'CI / E2E', conclusion: 'timed_out' }),
      );
    });

    try {
      let out1 = '';
      const code1 = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--repo',
          'badmachines/factory',
          '--pr',
          '180',
          '--until',
          'merged',
          '--token',
          'tok_merge',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          installSignalHandlers: false,
          writeStdout: (chunk): void => {
            out1 += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(code1, 0);
      const parsed1 = z
        .object({
          ok: z.literal(true),
          reason: z.literal('pr_merged'),
          summary: z.string().includes('merged'),
        })
        .parse(JSON.parse(out1));
      assert.equal(parsed1.reason, 'pr_merged');

      let out2 = '';
      const code2 = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--repo',
          'badmachines/factory',
          '--pr',
          '180',
          '--until',
          'merged',
          '--token',
          'tok_merge',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          installSignalHandlers: false,
          writeStdout: (chunk): void => {
            out2 += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(code2, 1);
      const parsed2 = z
        .object({
          ok: z.literal(false),
          reason: z.literal('pr_closed_unmerged'),
        })
        .parse(JSON.parse(out2));
      assert.equal(parsed2.reason, 'pr_closed_unmerged');

      let out3 = '';
      const code3 = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--repo',
          'badmachines/factory',
          '--pr',
          '180',
          '--until',
          'failure',
          '--token',
          'tok_merge',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          installSignalHandlers: false,
          writeStdout: (chunk): void => {
            out3 += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(code3, 1);
      const parsed3 = z
        .object({
          ok: z.literal(false),
          reason: z.literal('check_failed'),
          summary: z.string().includes('CI / E2E'),
        })
        .parse(JSON.parse(out3));
      assert.equal(parsed3.reason, 'check_failed');
    } finally {
      await server.close();
    }
  });

  it('exits with code 124 on --timeout in both JSON and TTY modes, and 130 on graceful interrupt', async () => {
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
          '--repo',
          'badmachines/factory',
          '--pr',
          '180',
          '--timeout',
          '0.12',
          '--token',
          'tok_timeout',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          installSignalHandlers: false,
          writeStdout: (chunk): void => {
            jsonOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(jsonCode, WATCH_TIMEOUT_EXIT_CODE);
      const parsed = z
        .object({
          ok: z.literal(false),
          timedOut: z.literal(true),
          exitCode: z.literal(124),
          reason: z.literal('timeout'),
          summary: z.string().includes('Timed out'),
        })
        .parse(JSON.parse(jsonOut));
      assert.equal(parsed.exitCode, 124);

      let ttyOut = '';
      const ttyCode = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--repo',
          'badmachines/factory',
          '--pr',
          '180',
          '--timeout',
          '0.12',
          '--token',
          'tok_timeout',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: true,
          installSignalHandlers: false,
          writeStdout: (chunk): void => {
            ttyOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(ttyCode, WATCH_TIMEOUT_EXIT_CODE);
      assert.ok(ttyOut.includes('TIMED OUT'));
      assert.ok(ttyOut.includes('Watch summary'));

      // Graceful signal abort -> exit 130
      const abortController = new AbortController();
      setTimeout((): void => {
        abortController.abort(new Error('SIGINT'));
      }, 40);
      let interruptOut = '';
      const interruptCode = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--repo',
          'badmachines/factory',
          '--pr',
          '180',
          '--timeout',
          '10',
          '--token',
          'tok_abort',
          '--url',
          server.baseUrl,
          '--json',
        ],
        {
          signal: abortController.signal,
          installSignalHandlers: false,
          writeStdout: (chunk): void => {
            interruptOut += chunk;
          },
          writeStderr: (): void => undefined,
        },
      );
      assert.equal(interruptCode, WATCH_SIGINT_EXIT_CODE);
      const parsedInterrupt = z
        .object({
          ok: z.literal(false),
          interrupted: z.literal(true),
          exitCode: z.literal(130),
          reason: z.literal('interrupted'),
        })
        .parse(JSON.parse(interruptOut));
      assert.equal(parsedInterrupt.interrupted, true);
    } finally {
      await server.close();
    }
  });

  it('reconnects automatically with Last-Event-ID, forwards explicit --sha, and renders formatted TTY live lines', async () => {
    let attempt = 0;
    const seenLastEventIds: (string | undefined)[] = [];
    const seenHeadShas: (string | null)[] = [];

    const server = await listenSseServer((req, res): void => {
      const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method !== 'GET' || reqUrl.pathname !== '/v1/events/stream') {
        res.writeHead(404).end();
        return;
      }
      attempt += 1;
      seenLastEventIds.push(
        typeof req.headers['last-event-id'] === 'string'
          ? req.headers['last-event-id']
          : undefined,
      );
      seenHeadShas.push(reqUrl.searchParams.get('headSha'));
      writeSseHeaders(res);
      res.write(': connected\n\n');

      if (attempt === 1) {
        writeSseEvent(
          res,
          80,
          'github.check_run.completed',
          makeCheckRunEvent({
            eventId: 'evt_tty_80',
            name: 'CI / Fast Gates',
            conclusion: 'success',
            headSha: HEAD_SHA_A,
          }),
        );
        // Simulate abrupt upstream drop before review arrives
        res.end();
        return;
      }

      writeSseEvent(
        res,
        81,
        'github.pr.reviewed',
        makeReviewedEvent({
          eventId: 'evt_tty_81',
          reviewState: 'approved',
          reviewerLogin: 'dana',
        }),
      );
    });

    try {
      let ttyOut = '';
      let stderr = '';
      const exitCode = await runFactoryCli(
        [
          'watch',
          '--tenant',
          'acme',
          '--repo',
          'badmachines/factory',
          '--pr',
          '180',
          '--sha',
          'AAAAAAA',
          '--settle-seconds',
          '5',
          '--token',
          'tok_tty',
          '--url',
          server.baseUrl,
        ],
        {
          isTty: true,
          installSignalHandlers: false,
          eventsReconnectBaseDelayMs: 10,
          eventsReconnectMaxDelayMs: 40,
          eventsRandom: (): number => 0.5,
          writeStdout: (chunk): void => {
            ttyOut += chunk;
          },
          writeStderr: (chunk): void => {
            stderr += chunk;
          },
        },
      );

      assert.equal(exitCode, 0, stderr);
      assert.equal(attempt, 2);
      assert.deepEqual(seenLastEventIds, [undefined, '80']);
      assert.deepEqual(seenHeadShas, ['aaaaaaa', 'aaaaaaa']);
      assert.ok(stderr.includes('Last-Event-ID=80'));
      const plainTtyOut = stripVTControlCharacters(ttyOut);
      assert.ok(plainTtyOut.includes('CI / Fast Gates'));
      assert.ok(plainTtyOut.includes('Review approved by @dana'));
      assert.ok(plainTtyOut.includes('Watch summary'));
    } finally {
      await server.close();
    }
  });
});
