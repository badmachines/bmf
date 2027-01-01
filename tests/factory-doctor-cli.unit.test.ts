/**
 * @fileoverview Deterministic unit tests for `bmf doctor` (`src/cli/factory-doctor.ts`,
 * `src/cli/bmf-ui.ts` `renderDoctorCard`, and `src/cli/factory-cli.ts` wiring).
 */

import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { z } from 'zod';

import type { RunProcessOptions, RunProcessResult } from '../src/adapters/process.js';
import { saveFactoryAuthState } from '../src/cli/factory-auth.js';
import { runFactoryCli } from '../src/cli/factory-cli.js';
import {
  DOCTOR_CHECK_IDS,
  runBmfDoctor,
  SEAL_INSTALL_URL,
  type DoctorCheckResult,
} from '../src/cli/factory-doctor.js';

const HEAD_SHA = '57dc37fa93cf62eca929816123788780a38f3eb3';
const BASE_SHA = '1111111111111111111111111111111111111111';
const TREE_SHA = '2222222222222222222222222222222222222222';
const BLOB_SHA = '3333333333333333333333333333333333333333';

const doctorReportJsonSchema = z.object({
  ok: z.boolean(),
  strict: z.boolean(),
  exitCode: z.union([z.literal(0), z.literal(1)]),
  serverUrl: z.string().url(),
  cwd: z.string().min(1),
  durationMs: z.number().nonnegative(),
  counts: z.object({
    pass: z.number().int().nonnegative(),
    warn: z.number().int().nonnegative(),
    fail: z.number().int().nonnegative(),
  }),
  checks: z.array(
    z.object({
      id: z.enum(DOCTOR_CHECK_IDS),
      label: z.string().min(1),
      status: z.enum(['pass', 'warn', 'fail']),
      summary: z.string().min(1),
      fix: z.string().min(1).optional(),
      durationMs: z.number().nonnegative(),
      details: z.record(z.string(), z.unknown()),
    }),
  ),
});

type ParsedDoctorReport = z.infer<typeof doctorReportJsonSchema>;

async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'bmf-doctor-test-'));
  try {
    return await fn(dir);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

async function createExecutableStub(binDir: string, name: string): Promise<string> {
  await fs.mkdir(binDir, { recursive: true });
  const target = path.join(binDir, name);
  await fs.writeFile(target, '#!/bin/sh\necho ok\n', { mode: 0o755 });
  await fs.chmod(target, 0o755);
  return target;
}

function makeJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function makeProcResult(stdout: string, exitCode = 0, stderr = ''): RunProcessResult {
  return {
    stdout,
    stderr,
    exitCode,
    exitSignal: null,
    durationMs: 2,
  };
}

interface MockProcessConfig {
  readonly repoRoot?: string;
  readonly remoteUrl?: string;
  readonly inGitRepo?: boolean;
  readonly diffRawStdout?: string;
  readonly sealBehavior?: 'ok' | 'missing' | 'error';
  readonly sealVersion?: string;
}

function createMockProcessRunner(
  config: MockProcessConfig = {},
): (opts: RunProcessOptions) => Promise<RunProcessResult> {
  const inGitRepo = config.inGitRepo ?? true;
  const repoRoot = config.repoRoot ?? '/tmp/mock-factory-repo';
  const remoteUrl = config.remoteUrl ?? 'git@github.com:badmachines/factory.git';
  const diffRawStdout =
    config.diffRawStdout ?? `:100644 100644 ${BASE_SHA} ${BLOB_SHA} M\0src/cli/factory-doctor.ts\0`;
  const sealBehavior = config.sealBehavior ?? 'ok';
  const sealVersion = config.sealVersion ?? 'seal 0.5.0';

  return async (opts: RunProcessOptions): Promise<RunProcessResult> => {
    if (opts.bin === 'seal') {
      if (sealBehavior === 'missing') {
        const err: Error & { code?: string } = new Error('spawn seal ENOENT');
        err.code = 'ENOENT';
        throw err;
      }
      if (sealBehavior === 'error') {
        return makeProcResult('', 2, 'seal unexpected error');
      }
      return makeProcResult(`${sealVersion}\n`, 0);
    }

    if (opts.bin === 'git') {
      const joined = opts.argv.join(' ');
      if (joined.includes('rev-parse --show-toplevel')) {
        return inGitRepo
          ? makeProcResult(`${repoRoot}\n`, 0)
          : makeProcResult('', 128, 'fatal: not a git repository');
      }
      if (joined.includes('config --get remote.origin.url')) {
        return makeProcResult(`${remoteUrl}\n`, 0);
      }
      if (joined.includes('rev-parse --verify HEAD^{commit}')) {
        return makeProcResult(`${HEAD_SHA}\n`, 0);
      }
      if (joined.includes('rev-parse --verify HEAD^{tree}')) {
        return makeProcResult(`${TREE_SHA}\n`, 0);
      }
      if (joined.includes('status --porcelain')) {
        return makeProcResult('', 0);
      }
      if (joined.includes('symbolic-ref --quiet --short refs/remotes/origin/HEAD')) {
        return makeProcResult('origin/main\n', 0);
      }
      if (joined.includes('merge-base')) {
        return makeProcResult(`${BASE_SHA}\n`, 0);
      }
      if (joined.includes('diff --raw')) {
        return makeProcResult(diffRawStdout, 0);
      }
    }

    return makeProcResult('', 1, `unexpected command: ${opts.bin} ${opts.argv.join(' ')}`);
  };
}

interface MockApiConfig {
  readonly authMe?: () => Promise<Response> | Response;
  readonly healthz?: () => Promise<Response> | Response;
  readonly reviewStatus?: (url: URL, headers: Headers) => Promise<Response> | Response;
}

function createMockFetch(config: MockApiConfig = {}): FetchLike {
  return async (input, init): Promise<Response> => {
    const rawUrl = typeof input === 'string' ? input : input.toString();
    const parsedUrl = new URL(rawUrl);
    const headers = new Headers(init?.headers);

    if (parsedUrl.pathname === '/v1/auth/me') {
      if (config.authMe !== undefined) {
        return config.authMe();
      }
      return makeJsonResponse({
        ok: true,
        authenticated: true,
        actor: 'alice@badmachines.ai',
        email: 'alice@badmachines.ai',
        role: 'tenant_admin',
        authMethod: 'oauth',
        tenantId: 'tenant_bm',
        tenants: [
          {
            tenantId: 'tenant_bm',
            accountLogin: 'badmachines',
            role: 'tenant_admin',
            allowedRepos: ['badmachines/factory'],
          },
        ],
        allowedRepos: ['badmachines/factory'],
      });
    }

    if (parsedUrl.pathname === '/healthz') {
      if (config.healthz !== undefined) {
        return config.healthz();
      }
      return makeJsonResponse({
        ok: true,
        service: 'badmachines-factory',
        packageVersion: '2.36.2',
        dbOk: true,
        eventBusOk: true,
        listenerConnected: true,
        connectedWorkerCount: 2,
        temporalOk: true,
      });
    }

    if (parsedUrl.pathname === '/api/v1/review/prepush/status') {
      if (config.reviewStatus !== undefined) {
        return config.reviewStatus(parsedUrl, headers);
      }
      return makeJsonResponse({
        ok: true,
        attested: true,
        matchKind: 'tree',
        reviewGateMode: 'native_or_byo',
        verdict: 'pass',
        blockingCount: 0,
        attestationSource: 'native',
        touchedBarrierPaths: [],
      });
    }

    return makeJsonResponse({ error: `unexpected path ${parsedUrl.pathname}` }, 404);
  };
}

async function writeMcpConfigs(
  homeDir: string,
  options: {
    readonly claude?: boolean;
    readonly codex?: boolean;
    readonly antigravity?: boolean;
    readonly geminiCli?: boolean;
    readonly secretSentinel?: string;
  } = {},
): Promise<void> {
  const secret = options.secretSentinel ?? 'secret_mcp_header_never_leak_0001';
  if (options.claude === true) {
    await fs.writeFile(
      path.join(homeDir, '.claude.json'),
      JSON.stringify(
        {
          mcpServers: {
            'badmachines-factory': {
              type: 'http',
              url: 'https://factory.badmachines.ai/v1/mcp',
              headers: {
                Authorization: `Bearer ${secret}_claude`,
              },
            },
          },
        },
        null,
        2,
      ),
      'utf8',
    );
  }
  if (options.codex === true) {
    await fs.mkdir(path.join(homeDir, '.codex'), { recursive: true });
    await fs.writeFile(
      path.join(homeDir, '.codex', 'config.toml'),
      [
        '[mcp_servers.badmachines-factory]',
        'url = "https://factory.badmachines.ai/v1/mcp"',
        '',
        '[mcp_servers.badmachines-factory.http_headers]',
        `Authorization = "Bearer ${secret}_codex"`,
        '',
      ].join('\n'),
      'utf8',
    );
  }
  if (options.antigravity === true) {
    await fs.mkdir(path.join(homeDir, '.gemini', 'antigravity-cli'), { recursive: true });
    await fs.writeFile(
      path.join(homeDir, '.gemini', 'antigravity-cli', 'mcp_config.json'),
      JSON.stringify(
        {
          mcpServers: {
            factory: {
              serverUrl: 'https://factory.badmachines.ai/v1/mcp',
              headers: {
                Authorization: `Bearer ${secret}_agy`,
              },
            },
          },
        },
        null,
        2,
      ),
      'utf8',
    );
  }
  if (options.geminiCli === true) {
    await fs.mkdir(path.join(homeDir, '.gemini'), { recursive: true });
    await fs.writeFile(
      path.join(homeDir, '.gemini', 'settings.json'),
      JSON.stringify(
        {
          mcpServers: {
            'badmachines-factory': {
              url: 'https://factory.badmachines.ai/v1/mcp',
              headers: {
                Authorization: `Bearer ${secret}_gemini`,
              },
            },
          },
        },
        null,
        2,
      ),
      'utf8',
    );
  }
}

function findCheck(
  checks: readonly DoctorCheckResult[],
  id: DoctorCheckResult['id'],
): DoctorCheckResult {
  const found = checks.find((entry): boolean => entry.id === id);
  assert.ok(found !== undefined, `Expected check '${id}' in report`);
  return found;
}

describe('bmf doctor full-stack diagnostics', () => {
  it('passes all 6 checks in parallel with exit 0 and renders clean TTY card without Fix footer', async () => {
    await withTempDir(async (tmpDir) => {
      const homeDir = path.join(tmpDir, 'home');
      const binDir = path.join(tmpDir, 'bin');
      await fs.mkdir(homeDir, { recursive: true });
      await createExecutableStub(binDir, 'nbx-agent');
      await createExecutableStub(binDir, 'codex');
      await writeMcpConfigs(homeDir, {
        claude: true,
        codex: true,
        antigravity: true,
        geminiCli: true,
      });

      const env: Record<string, string> = {
        HOME: homeDir,
        PATH: binDir,
        BMF_TOKEN: 'bfwrk_valid_test_token_all_green',
      };

      const seenReviewParams: Array<{ readonly repo: string | null; readonly tenantHeader: string | null }> = [];
      const fetchFn = createMockFetch({
        reviewStatus: (url, headers): Response => {
          seenReviewParams.push({
            repo: url.searchParams.get('repo'),
            tenantHeader: headers.get('x-factory-tenant-id'),
          });
          return makeJsonResponse({
            ok: true,
            attested: true,
            matchKind: 'tree',
            reviewGateMode: 'native_or_byo',
            verdict: 'pass',
            blockingCount: 0,
            attestationSource: 'native',
            touchedBarrierPaths: [],
          });
        },
      });

      const ttyChunks: string[] = [];
      const exitCode = await runFactoryCli(
        ['doctor', '--api-url', 'http://127.0.0.1:4100', '--cwd', tmpDir],
        {
          isTty: true,
          env,
          homeDir,
          platform: 'linux',
          fetchFn,
          processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
          writeStdout: (chunk): void => {
            ttyChunks.push(chunk);
          },
          writeStderr: (): void => undefined,
        },
      );

      assert.equal(exitCode, 0);
      assert.equal(seenReviewParams.length, 1);
      assert.equal(seenReviewParams[0]?.repo, 'badmachines/factory');
      assert.equal(seenReviewParams[0]?.tenantHeader, 'tenant_bm');

      const ttyOut = ttyChunks.join('');
      assert.ok(ttyOut.includes('bmf doctor · 127.0.0.1:4100'));
      assert.ok(ttyOut.includes('✓'));
      assert.ok(ttyOut.includes('alice@badmachines.ai'));
      assert.ok(ttyOut.includes('v2.36.2'));
      assert.ok(ttyOut.includes('badmachines/factory'));
      assert.ok(ttyOut.includes('nbx-agent, codex · auto: nbx-agent'));
      assert.ok(ttyOut.includes('seal 0.5.0'));
      assert.ok(
        ttyOut
          .replaceAll(/[│\r\n]+/g, ' ')
          .replaceAll(/\s+/g, ' ')
          .includes('Registered in Claude Code, Codex, Antigravity, Gemini CLI (4/4)'),
      );
      assert.ok(!ttyOut.includes('Fix:'), 'All-green card must omit Fix footer');
      assert.ok(!ttyOut.includes('bfwrk_valid_test_token_all_green'));
    });
  });

  it('reports unauthenticated failure with bmf login fix hint and exits 1', async () => {
    await withTempDir(async (tmpDir) => {
      const homeDir = path.join(tmpDir, 'home');
      const binDir = path.join(tmpDir, 'bin');
      await fs.mkdir(homeDir, { recursive: true });
      await createExecutableStub(binDir, 'nbx-agent');
      await writeMcpConfigs(homeDir, { codex: true });

      const env: Record<string, string> = {
        HOME: homeDir,
        PATH: binDir,
      };

      const ttyChunks: string[] = [];
      const exitCode = await runFactoryCli(
        ['doctor', '--api-url', 'http://127.0.0.1:4100'],
        {
          isTty: true,
          env,
          homeDir,
          cwd: tmpDir,
          platform: 'linux',
          fetchFn: createMockFetch(),
          processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
          writeStdout: (chunk): void => {
            ttyChunks.push(chunk);
          },
          writeStderr: (): void => undefined,
        },
      );

      assert.equal(exitCode, 1);
      const ttyOut = ttyChunks.join('');
      assert.ok(ttyOut.includes('✗'));
      assert.ok(ttyOut.includes('Fix:'));
      assert.ok(ttyOut.includes('bmf auth login'));

      const report = await runBmfDoctor({
        apiUrl: 'http://127.0.0.1:4100',
        env,
        homeDir,
        cwd: tmpDir,
        platform: 'linux',
        fetchFn: createMockFetch(),
        processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
      });

      assert.equal(report.exitCode, 1);
      assert.equal(report.ok, false);
      const authCheck = findCheck(report.checks, 'auth');
      assert.equal(authCheck.id, 'auth');
      assert.equal(authCheck.status, 'fail');
      assert.equal(authCheck.fix, 'bmf auth login');
      assert.equal(authCheck.details.authenticated, false);
      assert.equal(authCheck.details.tokenStatus, 'missing');

      const repoCheck = findCheck(report.checks, 'repo-review');
      assert.equal(repoCheck.status, 'warn');
      assert.equal(repoCheck.fix, 'bmf auth login');
    });
  });

  it('flags control-plane unreachable as fail and connectedWorkerCount === 0 as warn', async () => {
    await withTempDir(async (tmpDir) => {
      const homeDir = path.join(tmpDir, 'home');
      const binDir = path.join(tmpDir, 'bin');
      await fs.mkdir(homeDir, { recursive: true });
      await createExecutableStub(binDir, 'codex');
      await writeMcpConfigs(homeDir, { antigravity: true });

      const env: Record<string, string> = {
        HOME: homeDir,
        PATH: binDir,
        BMF_TOKEN: 'bfwrk_valid_token_cp_test',
      };

      // 1. Control plane unreachable -> fail, exit 1
      const unreachableReport = await runBmfDoctor({
        apiUrl: 'http://127.0.0.1:4199',
        env,
        homeDir,
        cwd: tmpDir,
        platform: 'linux',
        fetchFn: createMockFetch({
          healthz: (): Promise<Response> => Promise.reject(new Error('connect ECONNREFUSED 127.0.0.1:4199')),
        }),
        processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
      });

      assert.equal(unreachableReport.exitCode, 1);
      const cpFail = findCheck(unreachableReport.checks, 'control-plane');
      assert.equal(cpFail.id, 'control-plane');
      assert.equal(cpFail.status, 'fail');
      assert.equal(cpFail.details.reachable, false);
      assert.ok(cpFail.summary.includes('ECONNREFUSED'));

      // 2. Control plane healthy but connectedWorkerCount === 0 -> warn, exit 0 (1 with --strict)
      const zeroWorkerFetch = createMockFetch({
        healthz: (): Response =>
          makeJsonResponse({
            ok: true,
            service: 'badmachines-factory',
            packageVersion: '2.36.2',
            dbOk: true,
            eventBusOk: true,
            connectedWorkerCount: 0,
            temporalOk: true,
          }),
      });

      const zeroWorkerReport = await runBmfDoctor({
        apiUrl: 'http://127.0.0.1:4199',
        env,
        homeDir,
        cwd: tmpDir,
        platform: 'linux',
        fetchFn: zeroWorkerFetch,
        processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
      });

      assert.equal(zeroWorkerReport.exitCode, 0);
      assert.equal(zeroWorkerReport.counts.fail, 0);
      assert.equal(zeroWorkerReport.counts.warn, 1);
      const cpWarn = findCheck(zeroWorkerReport.checks, 'control-plane');
      assert.equal(cpWarn.id, 'control-plane');
      assert.equal(cpWarn.status, 'warn');
      assert.equal(cpWarn.details.connectedWorkerCount, 0);
      assert.ok(cpWarn.summary.includes('0 connected workers'));

      const strictZeroWorker = await runBmfDoctor({
        apiUrl: 'http://127.0.0.1:4199',
        env,
        homeDir,
        cwd: tmpDir,
        strict: true,
        platform: 'linux',
        fetchFn: zeroWorkerFetch,
        processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
      });
      assert.equal(strictZeroWorker.exitCode, 1);
    });
  });

  it('detects local review adapters in priority order (nbx-agent > codex > agy) with zero claude recommendation', async () => {
    await withTempDir(async (tmpDir) => {
      const homeDir = path.join(tmpDir, 'home');
      const binDirCodexAgy = path.join(tmpDir, 'bin-codex-agy');
      const binDirAgyOnly = path.join(tmpDir, 'bin-agy-only');
      const binDirClaudeOnly = path.join(tmpDir, 'bin-claude-only');
      await fs.mkdir(homeDir, { recursive: true });
      await writeMcpConfigs(homeDir, { codex: true });

      await createExecutableStub(binDirCodexAgy, 'codex');
      await createExecutableStub(binDirCodexAgy, 'agy');
      await createExecutableStub(binDirAgyOnly, 'agy');
      await createExecutableStub(binDirClaudeOnly, 'claude');

      // 1. codex + agy -> picks codex
      const codexFirst = await runBmfDoctor({
        apiUrl: 'http://127.0.0.1:4100',
        env: { HOME: homeDir, PATH: binDirCodexAgy, BMF_TOKEN: 'bfwrk_adapter_test' },
        homeDir,
        cwd: tmpDir,
        platform: 'linux',
        fetchFn: createMockFetch(),
        processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
      });
      const adapters1 = findCheck(codexFirst.checks, 'review-adapters');
      assert.equal(adapters1.id, 'review-adapters');
      assert.equal(adapters1.status, 'pass');
      assert.deepEqual(adapters1.details.available, ['codex', 'agy']);
      assert.deepEqual(adapters1.details.missing, ['nbx-agent']);
      assert.equal(adapters1.details.selectedBinary, 'codex');
      assert.equal(adapters1.details.selectedAdapter, 'codex');

      // 2. agy only -> picks agy (agy-lens)
      const agyOnly = await runBmfDoctor({
        apiUrl: 'http://127.0.0.1:4100',
        env: { HOME: homeDir, PATH: binDirAgyOnly, BMF_TOKEN: 'bfwrk_adapter_test' },
        homeDir,
        cwd: tmpDir,
        platform: 'linux',
        fetchFn: createMockFetch(),
        processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
      });
      const adapters2 = findCheck(agyOnly.checks, 'review-adapters');
      assert.equal(adapters2.id, 'review-adapters');
      assert.equal(adapters2.status, 'pass');
      assert.deepEqual(adapters2.details.available, ['agy']);
      assert.equal(adapters2.details.selectedBinary, 'agy');
      assert.equal(adapters2.details.selectedAdapter, 'agy-lens');

      // 3. Only claude on PATH -> warn, ZERO claude recommendation
      const noneFound = await runBmfDoctor({
        apiUrl: 'http://127.0.0.1:4100',
        env: { HOME: homeDir, PATH: binDirClaudeOnly, BMF_TOKEN: 'bfwrk_adapter_test' },
        homeDir,
        cwd: tmpDir,
        platform: 'linux',
        fetchFn: createMockFetch(),
        processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
      });
      const adapters3 = findCheck(noneFound.checks, 'review-adapters');
      assert.equal(adapters3.id, 'review-adapters');
      assert.equal(adapters3.status, 'warn');
      assert.deepEqual(adapters3.details.available, []);
      assert.equal(adapters3.details.selectedBinary, null);
      assert.equal(adapters3.details.selectedAdapter, null);
      const serialized = JSON.stringify(adapters3).toLowerCase();
      assert.ok(!serialized.includes('claude'), `Must never recommend claude, got: ${serialized}`);
    });
  });

  it('emits seal missing warning with install link and respects --strict exit code', async () => {
    await withTempDir(async (tmpDir) => {
      const homeDir = path.join(tmpDir, 'home');
      const binDir = path.join(tmpDir, 'bin');
      await fs.mkdir(homeDir, { recursive: true });
      await createExecutableStub(binDir, 'nbx-agent');
      await writeMcpConfigs(homeDir, { claude: true });

      const env: Record<string, string> = {
        HOME: homeDir,
        PATH: binDir,
        BMF_TOKEN: 'bfwrk_seal_warn_test',
      };

      const stdoutNormal: string[] = [];
      const exitNormal = await runFactoryCli(
        ['doctor', '--json', '--api-url', 'http://127.0.0.1:4100'],
        {
          isTty: true,
          env,
          homeDir,
          cwd: tmpDir,
          platform: 'linux',
          fetchFn: createMockFetch(),
          processRunner: createMockProcessRunner({ repoRoot: tmpDir, sealBehavior: 'missing' }),
          writeStdout: (chunk): void => {
            stdoutNormal.push(chunk);
          },
          writeStderr: (): void => undefined,
        },
      );

      assert.equal(exitNormal, 0);
      const parsedNormal: ParsedDoctorReport = doctorReportJsonSchema.parse(
        JSON.parse(stdoutNormal.join('')),
      );
      assert.equal(parsedNormal.ok, true);
      assert.equal(parsedNormal.strict, false);
      assert.equal(parsedNormal.exitCode, 0);
      assert.equal(parsedNormal.counts.warn, 1);
      assert.equal(parsedNormal.counts.fail, 0);

      const sealCheck = parsedNormal.checks.find((c): boolean => c.id === 'seal');
      assert.ok(sealCheck !== undefined);
      assert.equal(sealCheck.status, 'warn');
      assert.equal(sealCheck.fix, `Install seal: ${SEAL_INSTALL_URL}`);
      assert.equal(sealCheck.details['installed'], false);

      // Same state with --strict -> exit code 1
      const stdoutStrict: string[] = [];
      const exitStrict = await runFactoryCli(
        ['doctor', '--json', '--strict', '--api-url', 'http://127.0.0.1:4100'],
        {
          isTty: true,
          env,
          homeDir,
          cwd: tmpDir,
          platform: 'linux',
          fetchFn: createMockFetch(),
          processRunner: createMockProcessRunner({ repoRoot: tmpDir, sealBehavior: 'missing' }),
          writeStdout: (chunk): void => {
            stdoutStrict.push(chunk);
          },
          writeStderr: (): void => undefined,
        },
      );

      assert.equal(exitStrict, 1);
      const parsedStrict: ParsedDoctorReport = doctorReportJsonSchema.parse(
        JSON.parse(stdoutStrict.join('')),
      );
      assert.equal(parsedStrict.ok, false);
      assert.equal(parsedStrict.strict, true);
      assert.equal(parsedStrict.exitCode, 1);
    });
  });

  it('reports unattested repo review gate with barrier paths and bmf review fix hint', async () => {
    await withTempDir(async (tmpDir) => {
      const homeDir = path.join(tmpDir, 'home');
      const binDir = path.join(tmpDir, 'bin');
      await fs.mkdir(homeDir, { recursive: true });
      await createExecutableStub(binDir, 'nbx-agent');
      await writeMcpConfigs(homeDir, { codex: true });

      const report = await runBmfDoctor({
        apiUrl: 'http://127.0.0.1:4100',
        repo: 'badmachines/custom-repo',
        tenant: 'tenant_override',
        env: { HOME: homeDir, PATH: binDir, BMF_TOKEN: 'bfwrk_barrier_test' },
        homeDir,
        cwd: tmpDir,
        platform: 'linux',
        fetchFn: createMockFetch({
          reviewStatus: (url, headers): Response => {
            assert.equal(url.searchParams.get('repo'), 'badmachines/custom-repo');
            assert.equal(headers.get('x-factory-tenant-id'), 'tenant_override');
            return makeJsonResponse({
              ok: true,
              attested: false,
              reviewGateMode: 'native_only',
              touchedBarrierPaths: ['migrations/0042_rbac.sql'],
            });
          },
        }),
        processRunner: createMockProcessRunner({
          repoRoot: tmpDir,
          diffRawStdout: `:100644 100644 ${BASE_SHA} ${BLOB_SHA} M\0migrations/0042_rbac.sql\0`,
        }),
      });

      assert.equal(report.exitCode, 0);
      const repoCheck = findCheck(report.checks, 'repo-review');
      assert.equal(repoCheck.id, 'repo-review');
      assert.equal(repoCheck.status, 'warn');
      assert.equal(repoCheck.fix, 'bmf review');
      assert.equal(repoCheck.details.reviewGateMode, 'native_only');
      assert.equal(repoCheck.details.attested, false);
      assert.deepEqual(repoCheck.details.barrierPaths, ['migrations/0042_rbac.sql']);
      assert.ok(repoCheck.summary.includes('migrations/0042_rbac.sql'));
    });
  });

  it('validates --json schema, non-TTY auto-JSON, and guarantees zero secret leakage across tokens and MCP headers', async () => {
    await withTempDir(async (tmpDir) => {
      const homeDir = path.join(tmpDir, 'home');
      const binDir = path.join(tmpDir, 'bin');
      await fs.mkdir(homeDir, { recursive: true });
      await createExecutableStub(binDir, 'nbx-agent');

      const savedAccessMarker = ['dummy', 'oauth', 'access', '111111'].join('_');
      const savedRefreshMarker = ['dummy', 'oauth', 'refresh', '222222'].join('_');
      const savedClientMarker = ['dummy', 'oauth', 'client', '333333'].join('_');
      const mcpHeaderMarker = ['dummy', 'mcp', 'header', '444444'].join('_');

      await saveFactoryAuthState(
        {
          version: 1,
          serverUrl: 'http://127.0.0.1:4150',
          authorizationServerUrl: 'https://auth.example.test',
          clientId: 'client_bmf_doctor_test',
          clientSecret: savedClientMarker,
          accessToken: savedAccessMarker,
          refreshToken: savedRefreshMarker,
          tokenType: 'Bearer',
          expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
          email: 'dev@badmachines.ai',
          updatedAt: new Date().toISOString(),
        },
        { env: { HOME: homeDir }, homeDir },
      );

      await writeMcpConfigs(homeDir, {
        claude: true,
        codex: true,
        antigravity: true,
        secretSentinel: mcpHeaderMarker,
      });

      // Even if a hostile server echoes the Authorization bearer token in an error body,
      // doctor must scrub it before emitting JSON or TTY text.
      const echoingAuthFailFetch = createMockFetch({
        authMe: (): Response =>
          makeJsonResponse(
            { error: `Invalid Authorization: Bearer ${savedAccessMarker} for token ${savedAccessMarker}` },
            401,
          ),
      });

      const nonTtyOut: string[] = [];
      const nonTtyErr: string[] = [];
      const exitNonTty = await runFactoryCli(['doctor'], {
        isTty: false,
        env: { HOME: homeDir, PATH: binDir },
        homeDir,
        cwd: tmpDir,
        platform: 'linux',
        fetchFn: echoingAuthFailFetch,
        processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
        writeStdout: (chunk): void => {
          nonTtyOut.push(chunk);
        },
        writeStderr: (chunk): void => {
          nonTtyErr.push(chunk);
        },
      });

      assert.equal(exitNonTty, 1);
      const rawJsonOutput = nonTtyOut.join('');
      const parsed: ParsedDoctorReport = doctorReportJsonSchema.parse(JSON.parse(rawJsonOutput));
      assert.deepEqual(
        parsed.checks.map((c): string => c.id),
        [...DOCTOR_CHECK_IDS],
      );
      assert.equal(parsed.serverUrl, 'http://127.0.0.1:4150');

      const allOutput = `${rawJsonOutput}\n${nonTtyErr.join('')}`;
      for (const forbidden of [
        savedAccessMarker,
        savedRefreshMarker,
        savedClientMarker,
        mcpHeaderMarker,
        `${mcpHeaderMarker}_claude`,
        `${mcpHeaderMarker}_codex`,
        `${mcpHeaderMarker}_agy`,
      ]) {
        assert.ok(
          !allOutput.includes(forbidden),
          `Leaked secret '${forbidden}' in doctor output`,
        );
      }

      // Also verify TTY output never leaks secrets and reports MCP missing fix hint when unconfigured.
      const cleanHome = path.join(tmpDir, 'clean-home');
      await fs.mkdir(cleanHome, { recursive: true });
      const envTokenMarker = ['dummy', 'env', 'token', '555555'].join('_');
      const ttyChunks: string[] = [];
      const exitTty = await runFactoryCli(['doctor', '--api-url', 'http://127.0.0.1:4150'], {
        isTty: true,
        env: { HOME: cleanHome, PATH: binDir, BMF_TOKEN: envTokenMarker },
        homeDir: cleanHome,
        cwd: tmpDir,
        platform: 'linux',
        fetchFn: createMockFetch(),
        processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
        writeStdout: (chunk): void => {
          ttyChunks.push(chunk);
        },
        writeStderr: (): void => undefined,
      });

      assert.equal(exitTty, 0);
      const ttyOutput = ttyChunks.join('');
      assert.ok(!ttyOutput.includes(envTokenMarker), 'Leaked BMF_TOKEN in TTY output');
      assert.ok(ttyOutput.includes('bmf connect'), 'Expected bmf connect fix hint when no MCP client registered');
    });
  });

  it('bounds slow checks cleanly with per-check timeout', async () => {
    await withTempDir(async (tmpDir) => {
      const homeDir = path.join(tmpDir, 'home');
      const binDir = path.join(tmpDir, 'bin');
      await fs.mkdir(homeDir, { recursive: true });
      await createExecutableStub(binDir, 'nbx-agent');
      await writeMcpConfigs(homeDir, { codex: true });

      const startedAt = Date.now();
      const report = await runBmfDoctor({
        apiUrl: 'http://127.0.0.1:4100',
        env: { HOME: homeDir, PATH: binDir, BMF_TOKEN: 'bfwrk_timeout_test' },
        homeDir,
        cwd: tmpDir,
        platform: 'linux',
        timeoutMs: 100,
        fetchFn: createMockFetch({
          healthz: (): Promise<Response> =>
            new Promise<Response>((): void => {
              // Intentionally never resolves to verify bounded timeout enforcement.
            }),
        }),
        processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
      });

      const elapsedMs = Date.now() - startedAt;
      assert.ok(elapsedMs < 2_000, `Expected bounded timeout, took ${elapsedMs}ms`);
      assert.equal(report.exitCode, 1);
      const cpCheck = findCheck(report.checks, 'control-plane');
      assert.equal(cpCheck.id, 'control-plane');
      assert.equal(cpCheck.status, 'fail');
      assert.ok(cpCheck.summary.includes('timed out'));
    });
  });

  it('stays strictly read-only on expired auth.json without refreshToken (no lockfile, no token refresh, no file deletion)', async () => {
    await withTempDir(async (tmpDir) => {
      const homeDir = path.join(tmpDir, 'home');
      const binDir = path.join(tmpDir, 'bin');
      await fs.mkdir(homeDir, { recursive: true });
      await createExecutableStub(binDir, 'nbx-agent');
      await writeMcpConfigs(homeDir, { codex: true });

      const authPath = await saveFactoryAuthState(
        {
          version: 1,
          serverUrl: 'http://127.0.0.1:4155',
          authorizationServerUrl: 'https://auth.example.test',
          clientId: 'client_readonly_test',
          accessToken: ['dummy', 'expired', 'access', '777777'].join('_'),
          tokenType: 'Bearer',
          expiresAt: '2020-01-01T00:00:00.000Z',
          email: 'dev@badmachines.ai',
          updatedAt: '2020-01-01T00:00:00.000Z',
        },
        { env: { HOME: homeDir }, homeDir },
      );
      const beforeBytes = await fs.readFile(authPath, 'utf8');

      const seenUrls: string[] = [];
      const fetchFn: FetchLike = async (input, init): Promise<Response> => {
        const url = typeof input === 'string' ? input : input.toString();
        seenUrls.push(url);
        return createMockFetch()(input, init);
      };

      const report = await runBmfDoctor({
        env: { HOME: homeDir, PATH: binDir },
        homeDir,
        cwd: tmpDir,
        platform: 'linux',
        fetchFn,
        processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
      });

      assert.equal(report.exitCode, 1);
      const authCheck = findCheck(report.checks, 'auth');
      assert.equal(authCheck.id, 'auth');
      assert.equal(authCheck.status, 'fail');
      assert.equal(authCheck.details.tokenStatus, 'expired');
      assert.equal(authCheck.fix, 'bmf auth login');

      // Strictly read-only: no OAuth token refresh POST, auth.json unchanged, no .lock file created.
      assert.ok(
        !seenUrls.some((u): boolean => u.includes('/oauth2/') || u.includes('/.well-known/')),
        `Expected zero OAuth refresh calls, saw: ${seenUrls.join(', ')}`,
      );
      const afterBytes = await fs.readFile(authPath, 'utf8');
      assert.equal(afterBytes, beforeBytes);
      const configDirEntries = await fs.readdir(path.dirname(authPath));
      assert.deepEqual(configDirEntries, ['auth.json']);
    });
  });

  it('avoids double timeout when /v1/auth/me hangs and bounds stalled response body reads', async () => {
    await withTempDir(async (tmpDir) => {
      const homeDir = path.join(tmpDir, 'home');
      const binDir = path.join(tmpDir, 'bin');
      await fs.mkdir(homeDir, { recursive: true });
      await createExecutableStub(binDir, 'nbx-agent');
      await writeMcpConfigs(homeDir, { codex: true });

      let reviewStatusCalls = 0;
      const stalledBodyStream = new ReadableStream<Uint8Array>({
        start(): void {
          // Intentionally never closes to verify response.text() is bounded by timeoutMs.
        },
      });

      const startedAt = Date.now();
      const report = await runBmfDoctor({
        apiUrl: 'http://127.0.0.1:4199',
        env: { HOME: homeDir, PATH: binDir, BMF_TOKEN: 'dummy_hung_server_token' },
        homeDir,
        cwd: tmpDir,
        platform: 'linux',
        timeoutMs: 120,
        fetchFn: createMockFetch({
          authMe: (): Promise<Response> =>
            new Promise<Response>((): void => {
              // Intentionally hangs.
            }),
          healthz: (): Response =>
            new Response(stalledBodyStream, {
              status: 200,
              headers: { 'content-type': 'application/json' },
            }),
          reviewStatus: (): Response => {
            reviewStatusCalls += 1;
            return makeJsonResponse({ ok: true, attested: true, reviewGateMode: 'native_only', touchedBarrierPaths: [] });
          },
        }),
        processRunner: createMockProcessRunner({ repoRoot: tmpDir }),
      });

      const elapsedMs = Date.now() - startedAt;
      assert.equal(reviewStatusCalls, 0, 'Must not fire review status call when auth check failed/unreachable');
      assert.ok(elapsedMs < 220, `Expected single-timeout bound (<220ms), took ${elapsedMs}ms`);
      assert.equal(report.exitCode, 1);

      const authCheck = findCheck(report.checks, 'auth');
      assert.equal(authCheck.id, 'auth');
      assert.equal(authCheck.status, 'fail');
      assert.equal(authCheck.details.tokenStatus, 'unreachable');

      const cpCheck = findCheck(report.checks, 'control-plane');
      assert.equal(cpCheck.id, 'control-plane');
      assert.equal(cpCheck.status, 'fail');
      assert.ok(cpCheck.summary.includes('timed out'));

      const repoCheck = findCheck(report.checks, 'repo-review');
      assert.equal(repoCheck.status, 'warn');
      assert.ok(repoCheck.summary.includes('control plane unreachable'));
    });
  });
});
