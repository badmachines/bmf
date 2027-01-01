/**
 * @fileoverview Unit and in-process end-to-end tests for unified `bmf review`
 * (`bmf review status`, `bmf review submit`, `bmf review run`):
 * - `captureLocalReviewTreeContext` with `--shadow` temp-index `git add -A` + `git write-tree`
 *   including newly created untracked files, `.gitignore` enforcement, zero real index mutation,
 *   temp index cleanup, and rebase-invariant `prDeltaDigest` across unrelated `main` commits.
 * - `bmf review status` mechanical exit-code contract (`0` iff `attested && verdict === 'pass'`,
 *   `1` on miss or `action_required`), WorkOS OAuth 2.1 + `X-Factory-Tenant-Id`, pure `--json`,
 *   and `@clack/prompts` status card.
 * - `bmf review submit` strict `ReviewReceipt/v1` validation (rejects self-approval, invalid
 *   evidence tiers, `treeSha` mismatch, dirty worktree without `--shadow`/`--allow-dirty`),
 *   stdin (`--receipt -`) and file support, and `prDeltaDigest` + `touchedPaths` + `X-Factory-Tenant-Id`.
 * - `bmf review run` server mode (`POST /api/v1/review/prepush`) and local adapter pool
 *   `<1s` quota/billing failover + Round 2+ delta guard + `--submit`.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  buildScrubbedEnv,
  formatProcessFailure,
  runProcess,
  SAFE_GIT_ARGS,
  type RunProcessOptions,
  type RunProcessResult,
} from '../src/adapters/process.js';
import { saveFactoryAuthState } from '../src/cli/factory-auth.js';
import { runFactoryCli } from '../src/cli/factory-cli.js';
import {
  buildGenericCliPrompt,
  captureLocalReviewTreeContext,
  clearPriorActionRequiredReceipt,
  createLocalReviewerAdapter,
  DEFAULT_LOCAL_REVIEW_ADAPTERS,
  detectAvailableLocalReviewAdapters,
  formatLocalReceiptCacheReuseNote,
  loadLocalReviewTomlDefaults,
  LOCAL_CLI_REVIEW_OUTPUT_JSON_SCHEMA,
  LOCAL_RECEIPT_CACHE_TTL_MS,
  parseLocalReviewAdapterList,
  readCodexDefaultModelFromConfig,
  readLocalReceiptCache,
  readPriorActionRequiredReceipt,
  resolveDefaultReviewBaseRef,
  resolveLocalReceiptCachePath,
  runBmfPush,
  runBmfReviewRun,
  runBmfReviewStatus,
  runBmfReviewSubmit,
  writeLocalReceiptCache,
  writePriorActionRequiredReceipt,
} from '../src/cli/factory-review.js';
import { PermanentFactoryError, TransientFactoryError } from '../src/domain/errors.js';
import {
  computePrepushReviewerFingerprint,
  formatPrepushFixBrief,
  PREPUSH_VERDICT_OUTCOMES,
  prepushReviewFindingSchema,
  REVIEW_RECEIPT_SCHEMA_VERSION,
  reviewReceiptV1Schema,
  signPrepushReviewVerdict,
  type PrepushReviewAttestation,
  type ReviewerAdapter,
  type ReviewReceiptV1,
  type ReviewRequest,
} from '../src/domain/prepush-review.js';
import { REVIEW_CONFIDENCES, REVIEW_SEVERITIES } from '../src/domain/types.js';

const TEST_SIGNING_SECRET = 'bmf-review-cli-test-signing-secret-'.padEnd(48, '0');
const TEST_ACCESS_TOKEN = 'workos_access_token_test_123456';

async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'bmf-review-cli-test-'));
  try {
    return await fn(tmpDir);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

async function execGit(cwd: string, args: readonly string[]): Promise<string> {
  const res = await runProcess({
    bin: 'git',
    argv: [...SAFE_GIT_ARGS, ...args],
    cwd,
    env: {
      ...buildScrubbedEnv(process.env),
      GIT_AUTHOR_NAME: 'Test Author',
      GIT_AUTHOR_EMAIL: 'author@badmachines.ai',
      GIT_COMMITTER_NAME: 'Test Author',
      GIT_COMMITTER_EMAIL: 'author@badmachines.ai',
    },
    timeoutMs: 15_000,
  });
  assert.equal(
    res.exitCode,
    0,
    `git ${args.join(' ')} failed (code=${String(res.exitCode)}): ${res.stderr}`,
  );
  return res.stdout;
}

async function execGitLocalTransport(cwd: string, args: readonly string[]): Promise<string> {
  const res = await runProcess({
    bin: 'git',
    argv: ['-c', 'protocol.file.allow=always', ...args],
    cwd,
    env: {
      ...buildScrubbedEnv(process.env, [], { GIT_ALLOW_PROTOCOL: 'file' }),
      GIT_AUTHOR_NAME: 'Test Author',
      GIT_AUTHOR_EMAIL: 'author@badmachines.ai',
      GIT_COMMITTER_NAME: 'Test Author',
      GIT_COMMITTER_EMAIL: 'author@badmachines.ai',
    },
    timeoutMs: 15_000,
  });
  assert.equal(
    res.exitCode,
    0,
    `git ${args.join(' ')} failed (code=${String(res.exitCode)}): ${res.stderr}`,
  );
  return res.stdout;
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
): Promise<{ readonly baseUrl: string; readonly close: () => Promise<void> }> {
  const server = http.createServer((req, res) => {
    void Promise.resolve(handler(req, res)).catch((err: unknown) => {
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json' });
      }
      res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  assert.ok(addr !== null && typeof addr !== 'string');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    close: (): Promise<void> =>
      new Promise<void>((resolve) => {
        server.close(() => {
          resolve();
        });
      }),
  };
}

async function createSampleGitRepo(baseDir: string): Promise<{
  readonly repoDir: string;
  readonly mainSha: string;
  readonly featSha: string;
}> {
  const repoDir = path.join(baseDir, 'repo');
  await fs.mkdir(path.join(repoDir, 'src'), { recursive: true });
  await execGit(repoDir, ['init', '-b', 'main']);
  await execGit(repoDir, ['remote', 'add', 'origin', 'git@github.com:badmachines/factory.git']);

  await fs.writeFile(path.join(repoDir, '.gitignore'), 'ignored.log\n', 'utf8');
  await fs.writeFile(path.join(repoDir, 'src/keep.ts'), 'export const keep = 1;\n', 'utf8');
  await fs.writeFile(path.join(repoDir, 'src/remove.ts'), 'export const removeMe = true;\n', 'utf8');
  await execGit(repoDir, ['add', '-A']);
  await execGit(repoDir, ['commit', '-m', 'initial commit']);
  const mainSha = (await execGit(repoDir, ['rev-parse', 'HEAD'])).trim();

  await execGit(repoDir, ['checkout', '-b', 'feat/review-test']);
  await fs.writeFile(path.join(repoDir, 'src/keep.ts'), 'export const keep = 2;\n', 'utf8');
  await fs.rm(path.join(repoDir, 'src/remove.ts'));
  await execGit(repoDir, ['add', '-A']);
  await execGit(repoDir, ['commit', '-m', 'feature change']);
  const featSha = (await execGit(repoDir, ['rev-parse', 'HEAD'])).trim();

  return { repoDir, mainSha, featSha };
}

async function seedStoredWorkosAuth(
  configDir: string,
  serverUrl: string,
): Promise<Readonly<Record<string, string>>> {
  const env: Record<string, string> = { FACTORY_CONFIG_DIR: configDir };
  await saveFactoryAuthState(
    {
      version: 1,
      serverUrl,
      authorizationServerUrl: serverUrl,
      clientId: 'client_bmf_review_test',
      accessToken: TEST_ACCESS_TOKEN,
      refreshToken: 'rt_test_1',
      tokenType: 'Bearer',
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      subject: 'user_dev',
      email: 'dev@badmachines.ai',
      updatedAt: new Date().toISOString(),
    },
    { env },
  );
  return env;
}

function buildPassingReceipt(params: {
  readonly repo: string;
  readonly baseSha: string;
  readonly headSha: string;
  readonly treeSha: string;
  readonly authorSessionId?: string;
  readonly reviewerSessionId?: string;
  readonly adapter?: ReviewReceiptV1['reviewer']['adapter'];
}): ReviewReceiptV1 {
  return {
    schema: REVIEW_RECEIPT_SCHEMA_VERSION,
    repo: params.repo,
    baseSha: params.baseSha,
    headSha: params.headSha,
    treeSha: params.treeSha,
    verdict: 'pass',
    blockingCount: 0,
    findings: [],
    summary: 'Independent pre-push review passed with 0 blocking findings.',
    checksRun: [{ command: 'bun run typecheck', exitCode: 0, durationMs: 420 }],
    reviewer: {
      adapter: params.adapter ?? 'codex',
      model: 'gpt-5.3-codex',
      lens: 'security-correctness',
      sessionId: params.reviewerSessionId ?? 'rev_session_independent_1',
    },
    authorSessionId: params.authorSessionId ?? 'author_session_1',
  };
}

async function signTestAttestation(params: {
  readonly tenantId: string;
  readonly receipt: ReviewReceiptV1;
  readonly prDeltaDigest: string;
  readonly touchedPaths: readonly string[];
  readonly isShadow?: boolean;
  readonly attestationSource?: 'native' | 'byo_submission';
}): Promise<PrepushReviewAttestation> {
  const reviewerFingerprint = computePrepushReviewerFingerprint({
    reviewer: params.receipt.reviewer.adapter,
    model: params.receipt.reviewer.model,
    policyVersion: 'v1',
  });
  return await signPrepushReviewVerdict({
    tenantId: params.tenantId,
    repo: params.receipt.repo,
    baseSha: params.receipt.baseSha,
    treeSha: params.receipt.treeSha,
    reviewerFingerprint,
    attestationSource: params.attestationSource ?? 'byo_submission',
    isShadow: params.isShadow ?? false,
    verdict: params.receipt.verdict,
    blockingCount: params.receipt.blockingCount,
    findings: params.receipt.findings,
    summary: params.receipt.summary,
    authorSessionId: params.receipt.authorSessionId,
    reviewerSessionId: params.receipt.reviewer.sessionId,
    receipt: params.receipt,
    prDeltaDigest: params.prDeltaDigest,
    touchedPaths: params.touchedPaths,
    secret: TEST_SIGNING_SECRET,
  });
}

function handleAuthScopeRoutes(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  reqUrl: URL,
  expectedToken: string,
  tenantId = 'badmachines',
  repos: readonly string[] = ['badmachines/factory'],
): boolean {
  if (req.method === 'GET' && reqUrl.pathname === '/v1/auth/me') {
    const authHeader = req.headers['authorization'];
    if (authHeader !== `Bearer ${expectedToken}`) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return true;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        ok: true,
        authenticated: true,
        tenantId,
        tenants: [{ tenantId, accountLogin: tenantId, allowedRepos: [] }],
        allowedRepos: [],
      }),
    );
    return true;
  }

  if (req.method === 'GET' && reqUrl.pathname === `/v1/tenants/${tenantId}/repositories`) {
    const authHeader = req.headers['authorization'];
    if (authHeader !== `Bearer ${expectedToken}`) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return true;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({
        ok: true,
        tenantId,
        repositories: repos.map((repo) => ({ repo, enabled: true })),
      }),
    );
    return true;
  }

  return false;
}

describe('bmf review — captureLocalReviewTreeContext (shadow write-tree & rebase-invariant prDeltaDigest)', () => {
  it('snapshots modified + deleted + newly created untracked files via temp-index git add -A without mutating real git status or leaking temp index', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir, mainSha, featSha } = await createSampleGitRepo(tmpDir);
      const tempIdxParent = path.join(tmpDir, 'shadow-tmp');
      await fs.mkdir(tempIdxParent, { recursive: true });

      // Add a newly created untracked file, an unstaged edit, AND a gitignored file.
      await fs.writeFile(
        path.join(repoDir, 'src/brand-new-untracked.ts'),
        'export const untrackedValue = 42;\n',
        'utf8',
      );
      await fs.writeFile(path.join(repoDir, 'src/keep.ts'), 'export const keep = 3;\n', 'utf8');
      await fs.writeFile(path.join(repoDir, 'ignored.log'), 'should never be indexed\n', 'utf8');

      const realIndexPath = path.join(repoDir, '.git', 'index');
      const indexBefore = await fs.readFile(realIndexPath);
      const statusBefore = await execGit(repoDir, ['status', '--porcelain']);
      const headTreeSha = (await execGit(repoDir, ['rev-parse', 'HEAD^{tree}'])).trim();

      const committedCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
        tempDirBase: tempIdxParent,
      });
      assert.equal(committedCtx.repo, 'badmachines/factory');
      assert.equal(committedCtx.baseSha, mainSha);
      assert.equal(committedCtx.headSha, featSha);
      assert.equal(committedCtx.treeSha, headTreeSha);
      assert.equal(committedCtx.dirtyWorktree, true);
      assert.deepEqual(committedCtx.touchedPaths, ['src/keep.ts', 'src/remove.ts']);

      const shadowCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: true,
        tempDirBase: tempIdxParent,
      });
      assert.equal(shadowCtx.shadow, true);
      assert.equal(shadowCtx.dirtyWorktree, true);
      assert.notEqual(
        shadowCtx.treeSha,
        headTreeSha,
        'shadow treeSha must reflect uncommitted + untracked edits',
      );
      assert.notEqual(shadowCtx.prDeltaDigest, committedCtx.prDeltaDigest);
      assert.deepEqual(shadowCtx.touchedPaths, [
        'src/brand-new-untracked.ts',
        'src/keep.ts',
        'src/remove.ts',
      ]);
      assert.equal(
        shadowCtx.touchedPaths.includes('ignored.log'),
        false,
        '.gitignore must be respected by shadow git add -A',
      );

      // Verify real .git/index and git status are 100% untouched!
      const statusAfter = await execGit(repoDir, ['status', '--porcelain']);
      const indexAfter = await fs.readFile(realIndexPath);
      assert.equal(statusAfter, statusBefore);
      assert.equal(Buffer.compare(indexAfter, indexBefore), 0);
      assert.ok(statusAfter.includes('?? src/brand-new-untracked.ts'));

      // Verify temp index directory was cleanly unlinked in finally!
      const remainingTempEntries = await fs.readdir(tempIdxParent);
      assert.deepEqual(remainingTempEntries, []);
    });
  });

  it('keeps prDeltaDigest identical after rebasing onto an unrelated commit on main', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);

      const beforeRebase = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
      });
      assert.equal(beforeRebase.dirtyWorktree, false);
      assert.match(beforeRebase.prDeltaDigest, /^[0-9a-f]{64}$/);
      assert.deepEqual(beforeRebase.touchedPaths, ['src/keep.ts', 'src/remove.ts']);

      // Advance main with an unrelated commit and rebase feat/review-test onto it.
      await execGit(repoDir, ['checkout', 'main']);
      await fs.mkdir(path.join(repoDir, 'docs'), { recursive: true });
      await fs.writeFile(path.join(repoDir, 'docs/unrelated.md'), '# Unrelated update\n', 'utf8');
      await execGit(repoDir, ['add', '-A']);
      await execGit(repoDir, ['commit', '-m', 'unrelated main commit']);

      await execGit(repoDir, ['checkout', 'feat/review-test']);
      await execGit(repoDir, ['rebase', 'main']);

      const afterRebase = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
      });

      assert.notEqual(afterRebase.baseSha, beforeRebase.baseSha);
      assert.notEqual(afterRebase.headSha, beforeRebase.headSha);
      assert.notEqual(
        afterRebase.treeSha,
        beforeRebase.treeSha,
        'root treeSha changes on rebase when main advances',
      );
      assert.equal(
        afterRebase.prDeltaDigest,
        beforeRebase.prDeltaDigest,
        'prDeltaDigest must stay identical after rebasing onto an unrelated main commit',
      );
      assert.deepEqual(afterRebase.touchedPaths, beforeRebase.touchedPaths);
    });
  });
});

describe('bmf review status — WorkOS OAuth 2.1, exit code contract, --json purity, and UI card', () => {
  it('exits 0 on attested pass, 1 on miss/action_required, sends X-Factory-Tenant-Id, and keeps --json pure', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const localCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
      });

      let serverMode: 'pass' | 'miss' | 'action_required' = 'pass';
      const seenRequests: Array<{
        readonly auth: string | undefined;
        readonly tenantId: string | undefined;
        readonly repo: string | null;
        readonly baseSha: string | null;
        readonly treeSha: string | null;
        readonly prDeltaDigest: string | null;
      }> = [];

      const server = await listenHttpServer((req, res) => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (handleAuthScopeRoutes(req, res, reqUrl, TEST_ACCESS_TOKEN)) {
          return;
        }
        if (req.method === 'GET' && reqUrl.pathname === '/api/v1/review/prepush/status') {
          const authHeader = req.headers['authorization'];
          const tenantHeader = req.headers['x-factory-tenant-id'];
          seenRequests.push({
            auth: Array.isArray(authHeader) ? authHeader[0] : authHeader,
            tenantId: Array.isArray(tenantHeader) ? tenantHeader[0] : tenantHeader,
            repo: reqUrl.searchParams.get('repo'),
            baseSha: reqUrl.searchParams.get('baseSha'),
            treeSha: reqUrl.searchParams.get('treeSha'),
            prDeltaDigest: reqUrl.searchParams.get('prDeltaDigest'),
          });

          res.writeHead(200, { 'content-type': 'application/json' });
          if (serverMode === 'miss') {
            res.end(
              JSON.stringify({
                ok: true,
                attested: false,
                reviewGateMode: 'byo_submission',
                touchedBarrierPaths: [],
              }),
            );
            return;
          }
          if (serverMode === 'action_required') {
            res.end(
              JSON.stringify({
                ok: true,
                attested: true,
                matchKind: 'tree',
                reviewGateMode: 'native_or_byo',
                verdict: 'action_required',
                blockingCount: 2,
                attestationSource: 'byo_submission',
                cacheKey: 'a'.repeat(64),
                issuedAt: '2026-12-29T18:00:00.000Z',
                expiresAt: '2026-12-29T19:00:00.000Z',
                touchedBarrierPaths: [],
              }),
            );
            return;
          }
          res.end(
            JSON.stringify({
              ok: true,
              attested: true,
              matchKind: 'delta_carryover',
              reviewGateMode: 'native_or_byo',
              verdict: 'pass',
              blockingCount: 0,
              attestationSource: 'byo_submission',
              cacheKey: 'b'.repeat(64),
              issuedAt: '2026-12-29T18:00:00.000Z',
              expiresAt: '2026-12-29T19:00:00.000Z',
              reviewer: {
                adapter: 'codex',
                model: 'gpt-5.3-codex',
                lens: 'correctness',
                sessionId: 'rev_99',
              },
              touchedBarrierPaths: [],
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });

      try {
        const configDir = path.join(tmpDir, 'cfg');
        const env = await seedStoredWorkosAuth(configDir, server.baseUrl);

        // 1. Attested PASS -> exit 0, pure JSON (no ANSI, no clack box chars)
        const passJsonOut: string[] = [];
        const passExit = await runFactoryCli(['review', 'status', '--base', 'main', '--json'], {
          cwd: repoDir,
          env,
          writeStdout: (t): void => {
            passJsonOut.push(t);
          },
          writeStderr: (): void => undefined,
        });
        assert.equal(passExit, 0);
        const passRaw = passJsonOut.join('');
        assert.equal(passRaw.includes('\x1b['), false);
        assert.equal(passRaw.includes('┌'), false);
        const parsedPass: unknown = JSON.parse(passRaw);
        assert.ok(typeof parsedPass === 'object' && parsedPass !== null);
        assert.equal('attested' in parsedPass && parsedPass.attested, true);
        assert.equal('verdict' in parsedPass && parsedPass.verdict, 'pass');
        assert.equal('matchKind' in parsedPass && parsedPass.matchKind, 'delta_carryover');

        assert.equal(seenRequests.length, 1);
        assert.equal(seenRequests[0]?.auth, `Bearer ${TEST_ACCESS_TOKEN}`);
        assert.equal(seenRequests[0]?.tenantId, 'badmachines');
        assert.equal(seenRequests[0]?.repo, 'badmachines/factory');
        assert.equal(seenRequests[0]?.baseSha, localCtx.baseSha);
        assert.equal(seenRequests[0]?.treeSha, localCtx.treeSha);
        assert.equal(seenRequests[0]?.prDeltaDigest, localCtx.prDeltaDigest);

        // 2. Human @clack/prompts card renders cleanly
        const passHumanOut: string[] = [];
        const passHumanExit = await runFactoryCli(['review', 'status', '--base', 'main'], {
          cwd: repoDir,
          env,
          isTty: false,
          writeStdout: (t): void => {
            passHumanOut.push(t);
          },
          writeStderr: (): void => undefined,
        });
        assert.equal(passHumanExit, 0);
        const humanText = passHumanOut.join('');
        assert.ok(humanText.includes('Pre-push review status'));
        assert.ok(humanText.includes('ATTESTED · PASS'));
        assert.ok(humanText.includes('badmachines/factory'));

        // 3. Attestation MISS -> exit 1
        serverMode = 'miss';
        const missJsonOut: string[] = [];
        const missExit = await runFactoryCli(['review', 'status', '--base', 'main', '--json'], {
          cwd: repoDir,
          env,
          writeStdout: (t): void => {
            missJsonOut.push(t);
          },
          writeStderr: (): void => undefined,
        });
        assert.equal(missExit, 1);
        const parsedMiss: unknown = JSON.parse(missJsonOut.join(''));
        assert.ok(
          typeof parsedMiss === 'object' &&
            parsedMiss !== null &&
            'attested' in parsedMiss &&
            parsedMiss.attested === false,
        );

        // 4. Attested ACTION_REQUIRED -> exit 1
        serverMode = 'action_required';
        const actionExit = await runFactoryCli(['review', 'status', '--base', 'main', '--json'], {
          cwd: repoDir,
          env,
          writeStdout: (): void => undefined,
          writeStderr: (): void => undefined,
        });
        assert.equal(actionExit, 1);

        // 5. Isolated reviewd runner using FACTORY_REVIEW_TOKEN without auth.json
        serverMode = 'pass';
        const tokenReport = await runBmfReviewStatus({
          cwd: repoDir,
          baseRef: 'main',
          serverUrl: server.baseUrl,
          env: {
            FACTORY_CONFIG_DIR: path.join(tmpDir, 'empty-cfg'),
            FACTORY_REVIEW_TOKEN: 'reviewd_static_tok_999',
            FACTORY_TENANT_ID: 'badmachines',
          },
        });
        assert.equal(tokenReport.attested, true);
        assert.equal(tokenReport.verdict, 'pass');
        assert.equal(seenRequests[seenRequests.length - 1]?.auth, 'Bearer reviewd_static_tok_999');
        assert.equal(seenRequests[seenRequests.length - 1]?.tenantId, 'badmachines');
      } finally {
        await server.close();
      }
    });
  });
});

describe('bmf review submit — fail-closed validation, dirty-tree guard, stdin, and WorkOS submit', () => {
  it('rejects self-approval, treeSha mismatch, and dirty worktree without --shadow/--allow-dirty; submits cleanly with prDeltaDigest + touchedPaths + X-Factory-Tenant-Id', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const localCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
      });

      const receivedSubmissions: Array<{
        readonly auth: string | undefined;
        readonly tenantId: string | undefined;
        readonly body: Record<string, unknown>;
      }> = [];

      const server = await listenHttpServer(async (req, res) => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (handleAuthScopeRoutes(req, res, reqUrl, TEST_ACCESS_TOKEN)) {
          return;
        }
        if (req.method === 'POST' && reqUrl.pathname === '/api/v1/review/prepush/submit') {
          const authHeader = req.headers['authorization'];
          const tenantHeader = req.headers['x-factory-tenant-id'];
          const rawBody = await readIncomingBody(req);
          const parsedBody: unknown = JSON.parse(rawBody);
          assert.ok(typeof parsedBody === 'object' && parsedBody !== null);
          const bodyEntries = Object.entries(parsedBody);
          const bodyRecord: Record<string, unknown> = Object.fromEntries(bodyEntries);
          receivedSubmissions.push({
            auth: Array.isArray(authHeader) ? authHeader[0] : authHeader,
            tenantId: Array.isArray(tenantHeader) ? tenantHeader[0] : tenantHeader,
            body: bodyRecord,
          });

          const receipt = buildPassingReceipt({
            repo: localCtx.repo,
            baseSha: localCtx.baseSha,
            headSha: localCtx.headSha,
            treeSha:
              typeof bodyRecord['receipt'] === 'object' &&
              bodyRecord['receipt'] !== null &&
              'treeSha' in bodyRecord['receipt'] &&
              typeof bodyRecord['receipt'].treeSha === 'string'
                ? bodyRecord['receipt'].treeSha
                : localCtx.treeSha,
          });
          const attestation = await signTestAttestation({
            tenantId: 'badmachines',
            receipt,
            prDeltaDigest:
              typeof bodyRecord['prDeltaDigest'] === 'string'
                ? bodyRecord['prDeltaDigest']
                : localCtx.prDeltaDigest,
            touchedPaths: Array.isArray(bodyRecord['touchedPaths'])
              ? bodyRecord['touchedPaths'].filter(
                  (entry): entry is string => typeof entry === 'string',
                )
              : localCtx.touchedPaths,
            isShadow: bodyRecord['isShadow'] === true,
          });

          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'ok',
              cacheKey: attestation.cacheKey,
              verdict: attestation.verdict,
              blockingCount: attestation.blockingCount,
              attestationSource: attestation.attestationSource,
              isShadow: attestation.isShadow,
              reviewGateMode: 'native_or_byo',
              issuedAt: attestation.issuedAt,
              expiresAt: attestation.expiresAt,
              attestation,
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });

      try {
        const configDir = path.join(tmpDir, 'cfg');
        const env = await seedStoredWorkosAuth(configDir, server.baseUrl);

        // 1. Reject self-approval (reviewer.sessionId === authorSessionId) locally with 0 network calls
        const selfApprovalReceipt = buildPassingReceipt({
          repo: localCtx.repo,
          baseSha: localCtx.baseSha,
          headSha: localCtx.headSha,
          treeSha: localCtx.treeSha,
          authorSessionId: 'same_session_42',
          reviewerSessionId: 'same_session_42',
        });
        const selfApprovalPath = path.join(tmpDir, 'self-approval.json');
        await fs.writeFile(selfApprovalPath, JSON.stringify(selfApprovalReceipt), 'utf8');

        await assert.rejects(
          (): Promise<unknown> =>
            runBmfReviewSubmit({
              cwd: repoDir,
              baseRef: 'main',
              receiptPath: selfApprovalPath,
              env,
            }),
          (err: unknown): boolean =>
            err instanceof PermanentFactoryError && /Self-approval is forbidden/i.test(err.message),
        );
        assert.equal(receivedSubmissions.length, 0);

        // 1b. Reject invalid Evidence Tier 2 blocking finding (missing refutationCondition) with 0 network calls
        const invalidEvidencePath = path.join(tmpDir, 'invalid-tier2.json');
        await fs.writeFile(
          invalidEvidencePath,
          JSON.stringify({
            ...buildPassingReceipt({
              repo: localCtx.repo,
              baseSha: localCtx.baseSha,
              headSha: localCtx.headSha,
              treeSha: localCtx.treeSha,
            }),
            verdict: 'action_required',
            blockingCount: 1,
            findings: [
              {
                severity: 'high',
                category: 'security',
                file: 'src/keep.ts',
                line: 1,
                problem: 'Missing input validation',
                consequence: 'Invalid value accepted',
                remedy: 'Validate input with Zod',
                confidence: 'high',
                evidenceTier: 2,
                failureTrace: 'Trace: invalid input reaches handler',
              },
            ],
          }),
          'utf8',
        );
        await assert.rejects(
          (): Promise<unknown> =>
            runBmfReviewSubmit({
              cwd: repoDir,
              baseRef: 'main',
              receiptPath: invalidEvidencePath,
              env,
            }),
          (err: unknown): boolean =>
            err instanceof PermanentFactoryError && /refutationCondition/i.test(err.message),
        );
        assert.equal(receivedSubmissions.length, 0);

        // 2a. Reject baseSha mismatch locally with 0 network calls
        const mismatchedBaseReceipt = buildPassingReceipt({
          repo: localCtx.repo,
          baseSha: 'e'.repeat(40),
          headSha: localCtx.headSha,
          treeSha: localCtx.treeSha,
        });
        const mismatchBasePath = path.join(tmpDir, 'mismatch-base.json');
        await fs.writeFile(mismatchBasePath, JSON.stringify(mismatchedBaseReceipt), 'utf8');

        await assert.rejects(
          (): Promise<unknown> =>
            runBmfReviewSubmit({
              cwd: repoDir,
              baseRef: 'main',
              receiptPath: mismatchBasePath,
              env,
            }),
          (err: unknown): boolean =>
            err instanceof PermanentFactoryError && /does not match local baseSha/i.test(err.message),
        );
        assert.equal(receivedSubmissions.length, 0);

        // 2b. Reject treeSha mismatch locally with 0 network calls
        const mismatchedTreeReceipt = buildPassingReceipt({
          repo: localCtx.repo,
          baseSha: localCtx.baseSha,
          headSha: localCtx.headSha,
          treeSha: 'f'.repeat(40),
        });
        const mismatchPath = path.join(tmpDir, 'mismatch.json');
        await fs.writeFile(mismatchPath, JSON.stringify(mismatchedTreeReceipt), 'utf8');

        await assert.rejects(
          (): Promise<unknown> =>
            runBmfReviewSubmit({
              cwd: repoDir,
              baseRef: 'main',
              receiptPath: mismatchPath,
              env,
            }),
          (err: unknown): boolean =>
            err instanceof PermanentFactoryError && /does not match local treeSha/i.test(err.message),
        );
        assert.equal(receivedSubmissions.length, 0);

        // 3. Valid submit via stdin (`--receipt -`) on clean tree sends prDeltaDigest + touchedPaths + X-Factory-Tenant-Id
        const validReceipt = buildPassingReceipt({
          repo: localCtx.repo,
          baseSha: localCtx.baseSha,
          headSha: localCtx.headSha,
          treeSha: localCtx.treeSha,
        });
        const submitJsonOut: string[] = [];
        const submitExit = await runFactoryCli(
          ['review', 'submit', '--receipt', '-', '--base', 'main', '--json'],
          {
            cwd: repoDir,
            env,
            readStdin: async (): Promise<string> => JSON.stringify(validReceipt),
            writeStdout: (t): void => {
              submitJsonOut.push(t);
            },
            writeStderr: (): void => undefined,
          },
        );
        assert.equal(submitExit, 0);
        const parsedSubmit: unknown = JSON.parse(submitJsonOut.join(''));
        assert.ok(
          typeof parsedSubmit === 'object' &&
            parsedSubmit !== null &&
            'verdict' in parsedSubmit &&
            parsedSubmit.verdict === 'pass',
        );
        assert.equal(receivedSubmissions.length, 1);
        assert.equal(receivedSubmissions[0]?.auth, `Bearer ${TEST_ACCESS_TOKEN}`);
        assert.equal(receivedSubmissions[0]?.tenantId, 'badmachines');
        assert.equal(receivedSubmissions[0]?.body['prDeltaDigest'], localCtx.prDeltaDigest);
        assert.deepEqual(receivedSubmissions[0]?.body['touchedPaths'], localCtx.touchedPaths);
        assert.equal(receivedSubmissions[0]?.body['isShadow'], false);

        // 4. Dirty worktree rejected without --shadow or --allow-dirty
        await fs.writeFile(
          path.join(repoDir, 'src/uncommitted.ts'),
          'export const dirty = true;\n',
          'utf8',
        );
        const validPath = path.join(tmpDir, 'valid.json');
        await fs.writeFile(validPath, JSON.stringify(validReceipt), 'utf8');

        await assert.rejects(
          (): Promise<unknown> =>
            runBmfReviewSubmit({
              cwd: repoDir,
              baseRef: 'main',
              receiptPath: validPath,
              env,
            }),
          (err: unknown): boolean =>
            err instanceof PermanentFactoryError && /uncommitted changes/i.test(err.message),
        );
        assert.equal(receivedSubmissions.length, 1);

        // 5. Dirty worktree succeeds with --shadow (matching shadow treeSha including untracked file)
        const shadowCtx = await captureLocalReviewTreeContext({
          cwd: repoDir,
          baseRef: 'main',
          shadow: true,
        });
        assert.ok(shadowCtx.touchedPaths.includes('src/uncommitted.ts'));
        const shadowReceipt = buildPassingReceipt({
          repo: shadowCtx.repo,
          baseSha: shadowCtx.baseSha,
          headSha: shadowCtx.headSha,
          treeSha: shadowCtx.treeSha,
        });
        const shadowReceiptPath = path.join(tmpDir, 'shadow-receipt.json');
        await fs.writeFile(shadowReceiptPath, JSON.stringify(shadowReceipt), 'utf8');
        const shadowSubmitReport = await runBmfReviewSubmit({
          cwd: repoDir,
          baseRef: 'main',
          receiptPath: shadowReceiptPath,
          shadow: true,
          env,
        });
        assert.equal(shadowSubmitReport.treeSha, shadowCtx.treeSha);
        assert.equal(receivedSubmissions.length, 2);
        assert.equal(receivedSubmissions[1]?.body['prDeltaDigest'], shadowCtx.prDeltaDigest);

        // 6. Dirty worktree also succeeds with --allow-dirty and renders @clack/prompts submit card
        const humanSubmitOut: string[] = [];
        const allowDirtyExit = await runFactoryCli(
          ['review', 'submit', '--receipt', validPath, '--base', 'main', '--allow-dirty', '--is-shadow-run'],
          {
            cwd: repoDir,
            env,
            isTty: false,
            writeStdout: (t): void => {
              humanSubmitOut.push(t);
            },
            writeStderr: (): void => undefined,
          },
        );
        assert.equal(allowDirtyExit, 0);
        assert.ok(humanSubmitOut.join('').includes('Review receipt attested'));
        assert.equal(receivedSubmissions.length, 3);
        assert.equal(receivedSubmissions[2]?.body['isShadow'], true);
      } finally {
        await server.close();
      }
    });
  });
});

describe('bmf review run — server mode & local adapter pool failover', () => {
  it('runs --mode server over WorkOS OAuth 2.1 with unified diff and returns normalized ReviewReceipt/v1', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const localCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
      });

      let capturedRequestBody: Record<string, unknown> | undefined;
      let capturedTenantHeader: string | undefined;

      const server = await listenHttpServer(async (req, res) => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (handleAuthScopeRoutes(req, res, reqUrl, TEST_ACCESS_TOKEN)) {
          return;
        }
        if (req.method === 'POST' && reqUrl.pathname === '/api/v1/review/prepush') {
          const tenantHeader = req.headers['x-factory-tenant-id'];
          capturedTenantHeader = Array.isArray(tenantHeader) ? tenantHeader[0] : tenantHeader;
          const rawBody = await readIncomingBody(req);
          const parsedBody: unknown = JSON.parse(rawBody);
          assert.ok(typeof parsedBody === 'object' && parsedBody !== null);
          capturedRequestBody = Object.fromEntries(Object.entries(parsedBody));

          const receipt = buildPassingReceipt({
            repo: localCtx.repo,
            baseSha: localCtx.baseSha,
            headSha: localCtx.headSha,
            treeSha: localCtx.treeSha,
            adapter: 'nbx-agent',
          });
          const attestation = await signTestAttestation({
            tenantId: 'badmachines',
            receipt,
            prDeltaDigest: localCtx.prDeltaDigest,
            touchedPaths: localCtx.touchedPaths,
            attestationSource: 'native',
          });
          const fixBrief = formatPrepushFixBrief({
            repo: localCtx.repo,
            baseSha: localCtx.baseSha,
            headSha: localCtx.headSha,
            treeSha: localCtx.treeSha,
            verdict: 'pass',
            blockingCount: 0,
            findings: [],
            summary: attestation.summary,
            cached: false,
            cacheKey: attestation.cacheKey,
          });

          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'ok',
              verdict: 'pass',
              cacheKey: attestation.cacheKey,
              reviewerFingerprint: attestation.reviewerFingerprint,
              blockingCount: 0,
              heldCount: 0,
              findings: [],
              summary: attestation.summary,
              fixBrief,
              cached: false,
              issuedAt: attestation.issuedAt,
              expiresAt: attestation.expiresAt,
              attestation,
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });

      try {
        const configDir = path.join(tmpDir, 'cfg');
        const env = await seedStoredWorkosAuth(configDir, server.baseUrl);
        const jsonOut: string[] = [];

        const exitCode = await runFactoryCli(
          ['review', '--mode', 'server', '--base', 'main', '--json'],
          {
            cwd: repoDir,
            env,
            writeStdout: (t): void => {
              jsonOut.push(t);
            },
            writeStderr: (): void => undefined,
          },
        );
        assert.equal(exitCode, 0);
        assert.equal(capturedTenantHeader, 'badmachines');
        assert.equal(capturedRequestBody?.['repo'], 'badmachines/factory');
        assert.equal(capturedRequestBody?.['treeSha'], localCtx.treeSha);
        assert.equal(typeof capturedRequestBody?.['unifiedDiff'], 'string');
        assert.ok(String(capturedRequestBody?.['unifiedDiff']).includes('src/keep.ts'));

        const parsed: unknown = JSON.parse(jsonOut.join(''));
        assert.ok(
          typeof parsed === 'object' &&
            parsed !== null &&
            'verdict' in parsed &&
            parsed.verdict === 'pass' &&
            'receipt' in parsed &&
            typeof parsed.receipt === 'object' &&
            parsed.receipt !== null &&
            'schema' in parsed.receipt &&
            parsed.receipt.schema === REVIEW_RECEIPT_SCHEMA_VERSION,
        );
      } finally {
        await server.close();
      }
    });
  });

  it('preserves leading real blocking high findings and downgrades only trailing held findings when building a server receipt with blockingCount > 0 and heldCount > 0', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const localCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
      });

      const realBlockingHigh = {
        severity: 'high' as const,
        category: 'security',
        file: 'src/keep.ts',
        line: 1,
        problem: 'Real carried blocking high defect',
        consequence: 'Breaks tenant isolation',
        remedy: 'Enforce tenant check',
        confidence: 'high' as const,
      };
      const trailingHeldHigh = {
        severity: 'high' as const,
        category: 'maintainability',
        file: 'src/keep.ts',
        line: 2,
        problem: 'Newly invented round-3 held finding',
        consequence: 'Minor duplication',
        remedy: 'Extract helper later',
        confidence: 'medium' as const,
      };
      const trailingMedium = {
        severity: 'medium' as const,
        category: 'style',
        file: 'src/keep.ts',
        line: 3,
        problem: 'Non-blocking medium note',
        consequence: 'Readability',
        remedy: 'Rename variable',
        confidence: 'medium' as const,
      };

      const server = await listenHttpServer(async (req, res) => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (handleAuthScopeRoutes(req, res, reqUrl, TEST_ACCESS_TOKEN)) {
          return;
        }
        if (req.method === 'POST' && reqUrl.pathname === '/api/v1/review/prepush') {
          const reviewerFingerprint = computePrepushReviewerFingerprint({
            reviewer: 'nbx-agent',
            model: 'gpt-5.3-codex',
            policyVersion: 'v1',
          });
          // Native server attestation without embedded receipt, ordered [...blocking, ...held, ...nonBlocking]
          const orderedFindings = [realBlockingHigh, trailingHeldHigh, trailingMedium];
          const attestation = await signPrepushReviewVerdict({
            tenantId: 'badmachines',
            repo: localCtx.repo,
            baseSha: localCtx.baseSha,
            treeSha: localCtx.treeSha,
            reviewerFingerprint,
            attestationSource: 'native',
            verdict: 'action_required',
            blockingCount: 1,
            findings: orderedFindings,
            summary: '1 blocking finding and 1 held finding',
            secret: TEST_SIGNING_SECRET,
          });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'ok',
              verdict: 'action_required',
              cacheKey: attestation.cacheKey,
              reviewerFingerprint: attestation.reviewerFingerprint,
              blockingCount: 1,
              heldCount: 1,
              findings: orderedFindings,
              summary: attestation.summary,
              fixBrief: 'Action required',
              cached: false,
              issuedAt: attestation.issuedAt,
              expiresAt: attestation.expiresAt,
              attestation,
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });

      try {
        const configDir = path.join(tmpDir, 'cfg-held');
        const env = await seedStoredWorkosAuth(configDir, server.baseUrl);
        const report = await runBmfReviewRun({
          cwd: repoDir,
          baseRef: 'main',
          mode: 'server',
          round: 3,
          previousTreeSha: 'd'.repeat(40),
          env,
        });

        assert.equal(report.verdict, 'action_required');
        assert.equal(report.blockingCount, 1);
        assert.equal(report.heldCount, 1);
        assert.equal(report.receipt.verdict, 'action_required');
        assert.equal(report.receipt.blockingCount, 1);
        assert.equal(report.receipt.findings.length, 3);
        assert.equal(report.receipt.findings[0]?.problem, 'Real carried blocking high defect');
        assert.equal(report.receipt.findings[0]?.severity, 'high');
        assert.equal(report.receipt.findings[1]?.problem, 'Newly invented round-3 held finding');
        assert.equal(report.receipt.findings[1]?.severity, 'low');
        assert.equal(report.receipt.findings[2]?.severity, 'medium');
      } finally {
        await server.close();
      }
    });
  });

  it('fails over <1s on quota/429 in local adapter pool, enforces Round 2+ previousTreeSha, and optionally submits', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const localCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
      });

      assert.deepEqual(parseLocalReviewAdapterList('nbx-agent,codex'), ['nbx-agent', 'codex']);
      assert.throws(
        (): readonly string[] => parseLocalReviewAdapterList('unknown-tool'),
        PermanentFactoryError,
      );

      // Round 2 without any prior receipt falls back cleanly to full review and explains why.
      const fallbackReport = await runBmfReviewRun({
        cwd: repoDir,
        baseRef: 'main',
        mode: 'local',
        round: 2,
        submit: false,
        homeDir: tmpDir,
        env: { PATH: process.env['PATH'] ?? '' },
        adapters: [
          {
            id: 'fallback-test',
            kind: 'codex',
            async review(req): Promise<ReviewReceiptV1> {
              assert.equal(req.round, 1);
              assert.equal(req.previousTreeSha, undefined);
              return {
                schema: REVIEW_RECEIPT_SCHEMA_VERSION,
                repo: req.repo,
                baseSha: req.baseSha,
                headSha: localCtx.headSha,
                treeSha: req.treeSha,
                verdict: 'pass',
                blockingCount: 0,
                findings: [],
                summary: 'Fallback full review passed.',
                checksRun: [],
                reviewer: {
                  adapter: 'codex',
                  model: 'gpt-5.4',
                  lens: 'local-codex',
                  sessionId: 'rev_fallback_1',
                },
                authorSessionId: 'author_fallback_1',
              };
            },
          },
        ],
      });
      assert.equal(fallbackReport.reviewScopeMode, 'full');
      assert.equal(fallbackReport.deltaFallbackReason, 'no_prior_receipt');
      assert.match(fallbackReport.deltaFallbackDetail ?? '', /No prior action_required receipt/);

      // Warm up one-time lazy secret-rules.toml regex compilation so the <1s failover
      // assertion measures adapter failover latency rather than cold-start TOML regex parsing
      // under parallel unit-test CPU contention.
      formatProcessFailure('warmup', {
        exitCode: 0,
        exitSignal: null,
        stdout: '',
        stderr: '',
        durationMs: 0,
      });

      // Test CLI subprocess failover: nbx-agent exits non-zero with HTTP 429 quota exceeded -> codex succeeds!
      let invokedBins: string[] = [];
      let nbxInvokedAtMs: number | undefined;
      let codexInvokedAtMs: number | undefined;
      const mockRunner = async (opts: RunProcessOptions): Promise<RunProcessResult> => {
        if (opts.bin === 'git') {
          return await runProcess(opts);
        }
        invokedBins.push(opts.bin);
        if (opts.bin === 'nbx-agent') {
          nbxInvokedAtMs = Date.now();
          return {
            exitCode: 1,
            exitSignal: null,
            stdout: '',
            stderr: 'HTTP 429 insufficient_quota: provider billing limit reached',
            durationMs: 12,
          };
        }
        if (opts.bin === 'codex') {
          codexInvokedAtMs = Date.now();
          return {
            exitCode: 0,
            exitSignal: null,
            stdout: JSON.stringify({
              verdict: 'pass',
              findings: [],
              summary: 'Codex failover review passed cleanly.',
            }),
            stderr: '',
            durationMs: 25,
          };
        }
        throw new Error(`Unexpected binary ${opts.bin}`);
      };

      const isolatedEnv: Record<string, string> = {
        FACTORY_CONFIG_DIR: path.join(tmpDir, 'isolated-cfg'),
        XDG_CACHE_HOME: path.join(tmpDir, 'isolated-cache'),
      };

      const cliFailoverReport = await runBmfReviewRun({
        cwd: repoDir,
        baseRef: 'main',
        mode: 'local',
        adapterNames: ['nbx-agent', 'codex'],
        env: isolatedEnv,
        runner: mockRunner,
      });

      assert.ok(nbxInvokedAtMs !== undefined && codexInvokedAtMs !== undefined);
      const failoverMs = codexInvokedAtMs - nbxInvokedAtMs;
      assert.ok(failoverMs < 1_000, `Expected <1s failover, took ${failoverMs}ms`);
      assert.deepEqual(invokedBins, ['nbx-agent', 'codex']);
      assert.equal(cliFailoverReport.verdict, 'pass');
      assert.equal(cliFailoverReport.receipt.reviewer.adapter, 'codex');
      assert.equal(cliFailoverReport.attempts.length, 2);
      assert.equal(cliFailoverReport.attempts[0]?.ok, false);
      assert.equal(cliFailoverReport.attempts[0]?.failoverTriggered, true);
      assert.equal(cliFailoverReport.attempts[1]?.ok, true);

      // Test injected adapter pool failover + --submit end-to-end through runFactoryCli
      let submittedCount = 0;
      const submitServer = await listenHttpServer(async (req, res) => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (handleAuthScopeRoutes(req, res, reqUrl, TEST_ACCESS_TOKEN)) {
          return;
        }
        if (req.method === 'POST' && reqUrl.pathname === '/api/v1/review/prepush/submit') {
          submittedCount += 1;
          const receipt = buildPassingReceipt({
            repo: localCtx.repo,
            baseSha: localCtx.baseSha,
            headSha: localCtx.headSha,
            treeSha: localCtx.treeSha,
            adapter: 'codex',
          });
          const attestation = await signTestAttestation({
            tenantId: 'badmachines',
            receipt,
            prDeltaDigest: localCtx.prDeltaDigest,
            touchedPaths: localCtx.touchedPaths,
          });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'ok',
              cacheKey: attestation.cacheKey,
              verdict: attestation.verdict,
              blockingCount: attestation.blockingCount,
              attestationSource: attestation.attestationSource,
              isShadow: attestation.isShadow,
              reviewGateMode: 'native_or_byo',
              issuedAt: attestation.issuedAt,
              expiresAt: attestation.expiresAt,
              attestation,
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });

      try {
        const configDir = path.join(tmpDir, 'cfg-submit');
        const env = {
          ...(await seedStoredWorkosAuth(configDir, submitServer.baseUrl)),
          XDG_CACHE_HOME: path.join(tmpDir, 'cache-submit'),
        };
        invokedBins = [];

        const primaryFailAdapter: ReviewerAdapter = {
          id: 'primary-nbx',
          kind: 'nbx-agent',
          review: async (): Promise<ReviewReceiptV1> => {
            throw new TransientFactoryError('429 rate limit exceeded');
          },
        };
        const secondaryPassAdapter: ReviewerAdapter = {
          id: 'secondary-codex',
          kind: 'codex',
          review: async (req: ReviewRequest): Promise<ReviewReceiptV1> =>
            buildPassingReceipt({
              repo: req.repo,
              baseSha: req.baseSha,
              headSha: localCtx.headSha,
              treeSha: req.treeSha,
              adapter: 'codex',
            }),
        };

        const runOut: string[] = [];
        const runErr: string[] = [];
        const exitCode = await runFactoryCli(
          [
            'review',
            '--mode',
            'local',
            '--base',
            'main',
            '--round',
            '2',
            '--previous-tree-sha',
            'c'.repeat(40),
            '--submit',
            '--json',
          ],
          {
            cwd: repoDir,
            env,
            reviewAdapters: [primaryFailAdapter, secondaryPassAdapter],
            writeStdout: (t): void => {
              runOut.push(t);
            },
            writeStderr: (t): void => {
              runErr.push(t);
            },
          },
        );
        const dirtyStatus = exitCode === 0 ? '' : await execGit(repoDir, ['status', '--porcelain']);
        assert.equal(
          exitCode,
          0,
          `Expected exitCode 0, got ${String(exitCode)}; stderr=${runErr.join('')}; stdout=${runOut.join('')}; status=${JSON.stringify(dirtyStatus)}`,
        );
        assert.equal(submittedCount, 1);
        const parsedRun: unknown = JSON.parse(runOut.join(''));
        assert.ok(
          typeof parsedRun === 'object' &&
            parsedRun !== null &&
            'submission' in parsedRun &&
            typeof parsedRun.submission === 'object' &&
            parsedRun.submission !== null &&
            'verdict' in parsedRun.submission &&
            parsedRun.submission.verdict === 'pass',
        );
      } finally {
        await submitServer.close();
      }
    });
  });

  it('omits --model when not explicitly passed, reads ~/.codex/config.toml read-only for receipt provenance, and auto-fails over ENOENT from nbx-agent to codex with zero extra flags', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const localCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
      });

      assert.deepEqual(DEFAULT_LOCAL_REVIEW_ADAPTERS, ['nbx-agent', 'codex', 'agy-lens']);

      // 1. readCodexDefaultModelFromConfig reads CODEX_HOME/config.toml read-only and returns undefined when absent/malformed.
      const codexHome = path.join(tmpDir, 'codex-home');
      await fs.mkdir(codexHome, { recursive: true });
      assert.equal(await readCodexDefaultModelFromConfig({ CODEX_HOME: codexHome }), undefined);

      await fs.writeFile(
        path.join(codexHome, 'config.toml'),
        'model = "gpt-5.4"\napproval_policy = "on-request"\n',
        'utf8',
      );
      assert.equal(await readCodexDefaultModelFromConfig({ CODEX_HOME: codexHome }), 'gpt-5.4');

      const brokenCodexHome = path.join(tmpDir, 'codex-home-broken');
      await fs.mkdir(brokenCodexHome, { recursive: true });
      await fs.writeFile(
        path.join(brokenCodexHome, 'config.toml'),
        'model = [broken toml\n',
        'utf8',
      );
      assert.equal(
        await readCodexDefaultModelFromConfig({ CODEX_HOME: brokenCodexHome }),
        undefined,
      );

      // 2. Zero extra flags (`--mode local --submit`, no `--adapter`, no `--model`):
      //    `nbx-agent` fails with runProcess-wrapped ENOENT -> falls back to `codex`,
      //    does NOT inject `--model` or `gpt-5.3-codex`, records `~/.codex/config.toml` model, and submits cleanly.
      let submittedModel: string | undefined;
      const submitServer = await listenHttpServer(async (req, res) => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (handleAuthScopeRoutes(req, res, reqUrl, TEST_ACCESS_TOKEN)) {
          return;
        }
        if (req.method === 'POST' && reqUrl.pathname === '/api/v1/review/prepush/submit') {
          const rawBody = await readIncomingBody(req);
          const parsedBody: unknown = JSON.parse(rawBody);
          if (
            typeof parsedBody === 'object' &&
            parsedBody !== null &&
            'receipt' in parsedBody &&
            typeof parsedBody.receipt === 'object' &&
            parsedBody.receipt !== null &&
            'reviewer' in parsedBody.receipt &&
            typeof parsedBody.receipt.reviewer === 'object' &&
            parsedBody.receipt.reviewer !== null &&
            'model' in parsedBody.receipt.reviewer &&
            typeof parsedBody.receipt.reviewer.model === 'string'
          ) {
            submittedModel = parsedBody.receipt.reviewer.model;
          }
          const receipt = buildPassingReceipt({
            repo: localCtx.repo,
            baseSha: localCtx.baseSha,
            headSha: localCtx.headSha,
            treeSha: localCtx.treeSha,
            adapter: 'codex',
          });
          const attestation = await signTestAttestation({
            tenantId: 'badmachines',
            receipt,
            prDeltaDigest: localCtx.prDeltaDigest,
            touchedPaths: localCtx.touchedPaths,
          });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'ok',
              cacheKey: attestation.cacheKey,
              verdict: attestation.verdict,
              blockingCount: attestation.blockingCount,
              attestationSource: attestation.attestationSource,
              isShadow: attestation.isShadow,
              reviewGateMode: 'native_or_byo',
              issuedAt: attestation.issuedAt,
              expiresAt: attestation.expiresAt,
              attestation,
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });

      try {
        const configDir = path.join(tmpDir, 'cfg-default-fallback');
        const baseAuthEnv = {
          ...(await seedStoredWorkosAuth(configDir, submitServer.baseUrl)),
          XDG_CACHE_HOME: path.join(tmpDir, 'cache-default-fallback'),
        };
        const invokedCommands: Array<{ readonly bin: string; readonly argv: readonly string[] }> =
          [];

        const enoentRunner = async (opts: RunProcessOptions): Promise<RunProcessResult> => {
          if (opts.bin === 'git') {
            return await runProcess(opts);
          }
          invokedCommands.push({ bin: opts.bin, argv: opts.argv });
          if (opts.bin === 'nbx-agent') {
            // Simulate exact error shape produced by `runProcess` on ENOENT.
            const enoentErr = Object.assign(new Error('spawn nbx-agent ENOENT'), {
              code: 'ENOENT',
            });
            throw new PermanentFactoryError(
              "Failed to spawn 'nbx-agent': spawn nbx-agent ENOENT",
              { cause: enoentErr },
            );
          }
          if (opts.bin === 'codex') {
            return {
              exitCode: 0,
              exitSignal: null,
              stdout: JSON.stringify({
                verdict: 'pass',
                findings: [],
                summary: 'Codex review passed with user config default model.',
              }),
              stderr: '',
              durationMs: 18,
            };
          }
          throw new Error(`Unexpected binary ${opts.bin}`);
        };

        const report = await runBmfReviewRun({
          cwd: repoDir,
          baseRef: 'main',
          mode: 'local',
          submit: true,
          env: {
            ...baseAuthEnv,
            CODEX_HOME: codexHome,
          },
          runner: enoentRunner,
        });

        assert.equal(report.verdict, 'pass');
        assert.equal(report.receipt.reviewer.adapter, 'codex');
        assert.equal(report.receipt.reviewer.model, 'gpt-5.4');
        assert.equal(submittedModel, 'gpt-5.4');
        assert.equal(report.attempts.length, 2);
        assert.equal(report.attempts[0]?.adapterId, 'local:nbx-agent');
        assert.equal(report.attempts[0]?.ok, false);
        assert.equal(report.attempts[0]?.failoverTriggered, true);
        assert.match(report.attempts[0]?.errorMessage ?? '', /not found on PATH \(ENOENT\)/);
        assert.equal(report.attempts[1]?.adapterId, 'local:codex');
        assert.equal(report.attempts[1]?.ok, true);

        const nbxCall = invokedCommands.find((cmd): boolean => cmd.bin === 'nbx-agent');
        const codexCall = invokedCommands.find((cmd): boolean => cmd.bin === 'codex');
        assert.ok(nbxCall !== undefined);
        assert.ok(codexCall !== undefined);
        assert.equal(nbxCall.argv.includes('--model'), false);
        assert.equal(codexCall.argv.includes('--model'), false);
        assert.equal(codexCall.argv.includes('-m'), false);
        assert.equal(
          codexCall.argv.some((arg): boolean => arg.includes('gpt-5.3-codex')),
          false,
        );

        // 3. When ~/.codex/config.toml is absent, receipt records honest `'default'` without failing.
        const missingCodexHome = path.join(tmpDir, 'codex-home-missing');
        const noConfigReport = await runBmfReviewRun({
          cwd: repoDir,
          baseRef: 'main',
          mode: 'local',
          adapterNames: ['codex'],
          fresh: true,
          submit: false,
          env: {
            ...baseAuthEnv,
            CODEX_HOME: missingCodexHome,
          },
          runner: enoentRunner,
        });
        assert.equal(noConfigReport.receipt.reviewer.model, 'default');

        // 4. Explicit `--model` IS forwarded to `codex` and recorded in receipt.
        invokedCommands.length = 0;
        const explicitModelReport = await runBmfReviewRun({
          cwd: repoDir,
          baseRef: 'main',
          mode: 'local',
          adapterNames: ['codex'],
          model: 'o4-mini',
          fresh: true,
          submit: false,
          env: {
            ...baseAuthEnv,
            CODEX_HOME: codexHome,
          },
          runner: enoentRunner,
        });
        const explicitCodexCall = invokedCommands.find((cmd): boolean => cmd.bin === 'codex');
        assert.ok(explicitCodexCall !== undefined);
        const modelFlagIdx = explicitCodexCall.argv.indexOf('--model');
        assert.ok(modelFlagIdx >= 0);
        assert.equal(explicitCodexCall.argv[modelFlagIdx + 1], 'o4-mini');
        assert.equal(explicitModelReport.receipt.reviewer.model, 'o4-mini');
      } finally {
        await submitServer.close();
      }
    });
  });

  it('passes a strict mode-0600 --output-schema JSON Schema to codex exec, parses non-empty multi-finding outputs into valid ReviewReceipt/v1, and cleans up temp schema files in finally', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const schemaTmpDir = path.join(tmpDir, 'codex-schema-tmp');
      await fs.mkdir(schemaTmpDir, { recursive: true });

      const realisticFindings = [
        {
          severity: 'high' as const,
          category: 'security',
          file: 'src/keep.ts',
          line: 1,
          problem: 'Exported constant bypasses tenant isolation check.',
          consequence: 'Cross-tenant callers can read protected configuration.',
          remedy: 'Scope the lookup by authenticated tenantId before returning.',
          confidence: 'high' as const,
        },
        {
          severity: 'medium' as const,
          category: 'correctness',
          file: 'src/keep.ts',
          line: 1,
          problem: 'Missing boundary assertion when keep value transitions.',
          consequence: 'Unexpected downstream state if value becomes negative.',
          remedy: 'Validate keep is a positive integer via Zod schema.',
          confidence: 'medium' as const,
        },
        {
          severity: 'nit' as const,
          category: 'maintainability',
          file: 'src/keep.ts',
          line: 1,
          problem: 'Exported symbol lacks brief JSDoc comment.',
          consequence: 'Slower onboarding for readers.',
          remedy: 'Add concise JSDoc explaining the constant contract.',
          confidence: 'low' as const,
        },
      ];

      // Validate that a strict JSON Schema document enforces OpenAI strict-mode rules and
      // validates both `findings: []` and realistic multi-finding `findings: [...]` payloads
      // in lockstep with `prepushReviewFindingSchema`.
      const assertStrictOpenAiReviewSchema = (schemaUnknown: unknown): void => {
        assert.ok(typeof schemaUnknown === 'object' && schemaUnknown !== null);
        const root = Object.fromEntries(Object.entries(schemaUnknown));
        assert.equal(root['type'], 'object');
        assert.equal(root['additionalProperties'], false);
        assert.ok(Array.isArray(root['required']));
        assert.ok(typeof root['properties'] === 'object' && root['properties'] !== null);
        const rootProps = Object.fromEntries(Object.entries(root['properties']));
        const rootRequiredKeys = root['required'].filter(
          (entry): entry is string => typeof entry === 'string',
        );
        assert.equal(rootRequiredKeys.length, root['required'].length);
        assert.deepEqual(
          [...rootRequiredKeys].toSorted(),
          Object.keys(rootProps).toSorted(),
          'OpenAI strict JSON Schema requires every root property to be in required',
        );

        const verdictProp = rootProps['verdict'];
        assert.ok(typeof verdictProp === 'object' && verdictProp !== null);
        const verdictSpec = Object.fromEntries(Object.entries(verdictProp));
        assert.equal(verdictSpec['type'], 'string');
        assert.deepEqual(verdictSpec['enum'], [...PREPUSH_VERDICT_OUTCOMES]);

        const summaryProp = rootProps['summary'];
        assert.ok(typeof summaryProp === 'object' && summaryProp !== null);
        const summarySpec = Object.fromEntries(Object.entries(summaryProp));
        assert.equal(summarySpec['type'], 'string');
        assert.equal('maxLength' in summarySpec, false);

        const findingsProp = rootProps['findings'];
        assert.ok(typeof findingsProp === 'object' && findingsProp !== null);
        const findingsSpec = Object.fromEntries(Object.entries(findingsProp));
        assert.equal(findingsSpec['type'], 'array');
        assert.ok(typeof findingsSpec['items'] === 'object' && findingsSpec['items'] !== null);

        const itemSchema = Object.fromEntries(Object.entries(findingsSpec['items']));
        assert.equal(itemSchema['type'], 'object');
        assert.equal(itemSchema['additionalProperties'], false);
        assert.ok(Array.isArray(itemSchema['required']));
        assert.ok(
          typeof itemSchema['properties'] === 'object' && itemSchema['properties'] !== null,
        );
        const itemProps = Object.fromEntries(Object.entries(itemSchema['properties']));
        const itemRequiredKeys = itemSchema['required'].filter(
          (entry): entry is string => typeof entry === 'string',
        );
        assert.deepEqual(
          [...itemRequiredKeys].toSorted(),
          Object.keys(itemProps).toSorted(),
          'OpenAI strict JSON Schema requires every finding property to be in required',
        );

        const severityProp = itemProps['severity'];
        assert.ok(typeof severityProp === 'object' && severityProp !== null);
        assert.deepEqual(Object.fromEntries(Object.entries(severityProp))['enum'], [
          ...REVIEW_SEVERITIES,
        ]);

        const confidenceProp = itemProps['confidence'];
        assert.ok(typeof confidenceProp === 'object' && confidenceProp !== null);
        assert.deepEqual(Object.fromEntries(Object.entries(confidenceProp))['enum'], [
          ...REVIEW_CONFIDENCES,
        ]);

        const lineProp = itemProps['line'];
        assert.ok(typeof lineProp === 'object' && lineProp !== null);
        const lineSpec = Object.fromEntries(Object.entries(lineProp));
        assert.equal(lineSpec['type'], 'integer');
        assert.equal(lineSpec['minimum'], 1);

        // Verify every string property omits maxLength/minLength for OpenAI strict compatibility.
        for (const propSpec of Object.values(itemProps)) {
          assert.ok(typeof propSpec === 'object' && propSpec !== null);
          const propRecord = Object.fromEntries(Object.entries(propSpec));
          assert.equal('maxLength' in propRecord, false);
          assert.equal('minLength' in propRecord, false);
        }

        // Validate both empty `findings: []` and multi-finding payloads against the schema keys
        // AND `prepushReviewFindingSchema`, plus prove omitting ANY required key fails Zod.
        const validatePayloadAgainstStrictSchema = (payload: {
          readonly verdict: string;
          readonly findings: readonly Record<string, unknown>[];
          readonly summary: string;
        }): void => {
          assert.ok(
            Array.isArray(verdictSpec['enum']) && verdictSpec['enum'].includes(payload.verdict),
          );
          assert.equal(typeof payload.summary, 'string');
          for (const finding of payload.findings) {
            assert.deepEqual(Object.keys(finding).toSorted(), [...itemRequiredKeys].toSorted());
            const parsedFinding = prepushReviewFindingSchema.safeParse(finding);
            assert.equal(
              parsedFinding.success,
              true,
              parsedFinding.success ? '' : parsedFinding.error.message,
            );
          }
        };

        validatePayloadAgainstStrictSchema({
          verdict: 'pass',
          findings: [],
          summary: 'Clean diff with no findings.',
        });
        validatePayloadAgainstStrictSchema({
          verdict: 'action_required',
          findings: realisticFindings,
          summary: 'Found 1 blocking and 2 non-blocking issues.',
        });

        // Prove every key listed in `itemRequiredKeys` is genuinely required by `prepushReviewFindingSchema`.
        const sampleFinding = realisticFindings[0];
        assert.ok(sampleFinding !== undefined);
        for (const requiredKey of itemRequiredKeys) {
          const withoutKey = Object.fromEntries(
            Object.entries(sampleFinding).filter(([key]): boolean => key !== requiredKey),
          );
          const res = prepushReviewFindingSchema.safeParse(withoutKey);
          assert.equal(
            res.success,
            false,
            `prepushReviewFindingSchema must reject finding missing '${requiredKey}'`,
          );
        }
      };

      assertStrictOpenAiReviewSchema(LOCAL_CLI_REVIEW_OUTPUT_JSON_SCHEMA);

      let capturedSchemaPath: string | undefined;
      let capturedSchemaMode: number | undefined;
      let capturedSchemaJson: unknown;
      let capturedPrompt: string | undefined;
      let codexMode: 'multi-finding' | 'empty' | 'non-blocking-only' | 'fail' = 'multi-finding';

      const codexRunner = async (opts: RunProcessOptions): Promise<RunProcessResult> => {
        if (opts.bin === 'git') {
          return await runProcess(opts);
        }
        assert.equal(opts.bin, 'codex');
        const schemaFlagIdx = opts.argv.indexOf('--output-schema');
        assert.ok(schemaFlagIdx >= 0, 'codex exec must receive --output-schema <file>');
        const schemaPath = opts.argv[schemaFlagIdx + 1];
        assert.ok(schemaPath !== undefined && schemaPath.length > 0);
        capturedSchemaPath = schemaPath;
        const stat = await fs.stat(schemaPath);
        capturedSchemaMode = stat.mode & 0o777;
        capturedSchemaJson = JSON.parse(await fs.readFile(schemaPath, 'utf8'));
        assert.equal(opts.argv[opts.argv.length - 1], '-', 'codex exec must read prompt from stdin');
        capturedPrompt = opts.stdinText;

        if (codexMode === 'fail') {
          return {
            exitCode: 1,
            exitSignal: null,
            stdout: '',
            stderr: 'codex execution failed fatally',
            durationMs: 10,
          };
        }
        if (codexMode === 'empty') {
          return {
            exitCode: 0,
            exitSignal: null,
            stdout: JSON.stringify({
              verdict: 'pass',
              findings: [],
              summary: 'Codex found no defects.',
            }),
            stderr: '',
            durationMs: 15,
          };
        }
        if (codexMode === 'non-blocking-only') {
          return {
            exitCode: 0,
            exitSignal: null,
            stdout: JSON.stringify({
              verdict: 'pass',
              findings: realisticFindings.slice(1),
              summary: 'Only non-blocking findings.',
            }),
            stderr: '',
            durationMs: 16,
          };
        }
        return {
          exitCode: 0,
          exitSignal: null,
          stdout: JSON.stringify({
            verdict: 'action_required',
            findings: realisticFindings,
            summary: 'Codex found 1 high blocking issue and 2 non-blocking issues.',
          }),
          stderr: '',
          durationMs: 22,
        };
      };

      const isolatedSchemaEnv: Record<string, string> = {
        FACTORY_CONFIG_DIR: path.join(tmpDir, 'codex-schema-cfg'),
        XDG_CACHE_HOME: path.join(tmpDir, 'codex-schema-cache'),
      };

      // 1. Realistic multi-finding response from codex parses cleanly into valid ReviewReceipt/v1.
      const multiFindingReport = await runBmfReviewRun({
        cwd: repoDir,
        baseRef: 'main',
        mode: 'local',
        adapterNames: ['codex'],
        env: isolatedSchemaEnv,
        runner: codexRunner,
        tempDirBase: schemaTmpDir,
      });

      assert.equal(capturedSchemaMode, 0o600, 'temp schema file must be mode 0600');
      assertStrictOpenAiReviewSchema(capturedSchemaJson);
      assert.deepEqual(capturedSchemaJson, LOCAL_CLI_REVIEW_OUTPUT_JSON_SCHEMA);
      assert.ok(capturedSchemaPath !== undefined);
      await assert.rejects((): Promise<unknown> => fs.stat(capturedSchemaPath ?? ''));
      assert.deepEqual(
        await fs.readdir(schemaTmpDir),
        [],
        'temp schema directory must be cleaned up in finally',
      );

      assert.ok(capturedPrompt !== undefined);
      for (const requiredField of [
        'severity',
        'category',
        'file',
        'line',
        'problem',
        'consequence',
        'remedy',
        'confidence',
      ]) {
        assert.ok(
          capturedPrompt.includes(requiredField),
          `buildGenericCliPrompt must document required field '${requiredField}'`,
        );
      }
      for (const enumValue of [...REVIEW_SEVERITIES, ...REVIEW_CONFIDENCES, ...PREPUSH_VERDICT_OUTCOMES]) {
        assert.ok(
          capturedPrompt.includes(`"${enumValue}"`),
          `buildGenericCliPrompt must document enum value '${enumValue}'`,
        );
      }

      assert.equal(multiFindingReport.verdict, 'action_required');
      assert.equal(multiFindingReport.blockingCount, 1);
      assert.equal(multiFindingReport.receipt.verdict, 'action_required');
      assert.equal(multiFindingReport.receipt.blockingCount, 1);
      assert.equal(multiFindingReport.receipt.findings.length, 3);
      assert.equal(multiFindingReport.receipt.reviewer.adapter, 'codex');
      const validatedMultiReceipt = reviewReceiptV1Schema.safeParse(multiFindingReport.receipt);
      assert.equal(
        validatedMultiReceipt.success,
        true,
        validatedMultiReceipt.success ? '' : validatedMultiReceipt.error.message,
      );

      // 2. Non-blocking findings parse cleanly with verdict 'pass'.
      codexMode = 'non-blocking-only';
      const nonBlockingReport = await runBmfReviewRun({
        cwd: repoDir,
        baseRef: 'main',
        mode: 'local',
        adapterNames: ['codex'],
        env: isolatedSchemaEnv,
        runner: codexRunner,
        tempDirBase: schemaTmpDir,
      });
      assert.equal(nonBlockingReport.verdict, 'pass');
      assert.equal(nonBlockingReport.blockingCount, 0);
      assert.equal(nonBlockingReport.receipt.findings.length, 2);
      assert.deepEqual(await fs.readdir(schemaTmpDir), []);

      // 3. Empty findings parse cleanly with verdict 'pass' when --fresh bypasses local cache.
      codexMode = 'empty';
      const emptyReport = await runBmfReviewRun({
        cwd: repoDir,
        baseRef: 'main',
        mode: 'local',
        adapterNames: ['codex'],
        fresh: true,
        env: isolatedSchemaEnv,
        runner: codexRunner,
        tempDirBase: schemaTmpDir,
      });
      assert.equal(emptyReport.verdict, 'pass');
      assert.equal(emptyReport.blockingCount, 0);
      assert.equal(emptyReport.receipt.findings.length, 0);
      assert.deepEqual(await fs.readdir(schemaTmpDir), []);

      // 4. Temp schema directory is ALSO cleaned up in finally when codex exits non-zero!
      codexMode = 'fail';
      await assert.rejects(
        (): Promise<unknown> =>
          runBmfReviewRun({
            cwd: repoDir,
            baseRef: 'main',
            mode: 'local',
            adapterNames: ['codex'],
            fresh: true,
            env: isolatedSchemaEnv,
            runner: codexRunner,
            tempDirBase: schemaTmpDir,
          }),
        PermanentFactoryError,
      );
      assert.deepEqual(
        await fs.readdir(schemaTmpDir),
        [],
        'temp schema directory must be cleaned up even when codex fails',
      );
    });
  });

  it('surfaces exact Zod field paths when a non-codex adapter emits malformed findings or an invalid ReviewReceipt/v1', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const localCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
      });

      const prompt = buildGenericCliPrompt({
        repo: localCtx.repo,
        baseSha: localCtx.baseSha,
        treeSha: localCtx.treeSha,
        round: 2,
        previousTreeSha: 'a'.repeat(40),
        carriedFindings: [],
      });
      assert.ok(prompt.includes('Round 2 delta-only review'));
      assert.ok(prompt.includes('consequence'));
      assert.ok(prompt.includes('remedy'));

      let claudeStdout = JSON.stringify({
        verdict: 'action_required',
        findings: [
          {
            severity: 'high',
            file: 'src/keep.ts',
            line: 1,
            confidence: 'high',
          },
        ],
        summary: 'Malformed finding missing category/problem/consequence/remedy.',
      });

      const claudeRunner = async (opts: RunProcessOptions): Promise<RunProcessResult> => {
        if (opts.bin === 'git') {
          return await runProcess(opts);
        }
        assert.equal(opts.bin, 'claude');
        return {
          exitCode: 0,
          exitSignal: null,
          stdout: claudeStdout,
          stderr: '',
          durationMs: 12,
        };
      };

      await assert.rejects(
        (): Promise<unknown> =>
          runBmfReviewRun({
            cwd: repoDir,
            baseRef: 'main',
            mode: 'local',
            adapterNames: ['claude'],
            runner: claudeRunner,
          }),
        (err: unknown): boolean =>
          err instanceof PermanentFactoryError &&
          err.message.includes('findings.0.category') &&
          err.message.includes('findings.0.problem') &&
          err.message.includes('findings.0.consequence') &&
          err.message.includes('findings.0.remedy'),
      );

      // Declared ReviewReceipt/v1 with self-approval surfaces reviewReceiptV1Schema field path instead of silently falling through.
      claudeStdout = JSON.stringify({
        ...buildPassingReceipt({
          repo: localCtx.repo,
          baseSha: localCtx.baseSha,
          headSha: localCtx.headSha,
          treeSha: localCtx.treeSha,
          adapter: 'claude',
          authorSessionId: 'same_sess',
          reviewerSessionId: 'same_sess',
        }),
      });
      await assert.rejects(
        (): Promise<unknown> =>
          runBmfReviewRun({
            cwd: repoDir,
            baseRef: 'main',
            mode: 'local',
            adapterNames: ['claude'],
            runner: claudeRunner,
          }),
        (err: unknown): boolean =>
          err instanceof PermanentFactoryError &&
          err.message.includes('reviewer.sessionId') &&
          /Self-approval is forbidden/i.test(err.message),
      );
    });
  });

  it('invokes agy-lens with supported headless agy flags (--output-format json --json-schema <file> --sandbox --disable-slash-commands --print <prompt>), unwraps agy JSON envelope, and never calls nonexistent agy review', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const schemaTmpDir = path.join(tmpDir, 'agy-schema-tmp');
      await fs.mkdir(schemaTmpDir, { recursive: true });

      const invokedArgvs: Array<readonly string[]> = [];
      let observedSchemaMode: number | undefined;
      let observedSchemaPayload: unknown;
      let agyResponseMode: 'structured' | 'response-only' | 'error-envelope' | 'quota-envelope' =
        'structured';

      const agyRunner = async (opts: RunProcessOptions): Promise<RunProcessResult> => {
        if (opts.bin === 'git') {
          return await runProcess(opts);
        }
        assert.equal(opts.bin, 'agy');
        invokedArgvs.push(opts.argv);
        assert.equal(
          opts.argv.includes('review'),
          false,
          'agy-lens must never invoke nonexistent `agy review` subcommand',
        );

        const schemaIdx = opts.argv.indexOf('--json-schema');
        assert.ok(schemaIdx >= 0, 'agy-lens must pass --json-schema <file>');
        const schemaPath = opts.argv[schemaIdx + 1];
        assert.ok(schemaPath !== undefined);
        const stat = await fs.stat(schemaPath);
        observedSchemaMode = stat.mode & 0o777;
        observedSchemaPayload = JSON.parse(await fs.readFile(schemaPath, 'utf8'));

        const printIdx = opts.argv.indexOf('--print');
        assert.ok(printIdx >= 0, 'agy-lens must pass --print <prompt>');
        assert.equal(
          printIdx,
          opts.argv.length - 2,
          '--print must immediately precede the prompt argument',
        );
        const promptArg = opts.argv[printIdx + 1];
        assert.ok(promptArg !== undefined && !promptArg.startsWith('-'));

        if (agyResponseMode === 'error-envelope') {
          return {
            exitCode: 0,
            exitSignal: null,
            stdout: JSON.stringify({
              conversation_id: '',
              status: 'ERROR',
              response: '',
              error: 'invalid model selection',
            }),
            stderr: '',
            durationMs: 8,
          };
        }
        if (agyResponseMode === 'quota-envelope') {
          return {
            exitCode: 0,
            exitSignal: null,
            stdout: JSON.stringify({
              conversation_id: '',
              status: 'ERROR',
              response: '',
              error: 'HTTP 429 rate limit exceeded',
            }),
            stderr: '',
            durationMs: 8,
          };
        }
        if (agyResponseMode === 'response-only') {
          return {
            exitCode: 0,
            exitSignal: null,
            stdout: JSON.stringify({
              conversation_id: 'agy_conv_fallback_2',
              status: 'SUCCESS',
              response: JSON.stringify({
                verdict: 'pass',
                findings: [],
                summary: 'AGY response-only fallback passed cleanly.',
              }),
            }),
            stderr: '',
            durationMs: 14,
          };
        }
        return {
          exitCode: 0,
          exitSignal: null,
          stdout: JSON.stringify({
            conversation_id: 'agy_conv_structured_1',
            status: 'SUCCESS',
            response: '{"verdict":"action_required","findings":[...],"summary":"..."}',
            structured_output: {
              verdict: 'action_required',
              findings: [
                {
                  severity: 'high',
                  category: 'correctness',
                  file: 'src/keep.ts',
                  line: 1,
                  problem: 'Race condition on concurrent update.',
                  consequence: 'Lost write under concurrent traffic.',
                  remedy: 'Use compare-and-swap transaction.',
                  confidence: 'high',
                },
              ],
              summary: 'AGY structured_output detected 1 blocking issue.',
            },
          }),
          stderr: '',
          durationMs: 20,
        };
      };

      const isolatedAgyEnv: Record<string, string> = {
        FACTORY_CONFIG_DIR: path.join(tmpDir, 'agy-cfg'),
        XDG_CACHE_HOME: path.join(tmpDir, 'agy-cache'),
      };

      // 1. Structured output envelope + explicit --model parses cleanly and cleans up temp schema.
      const structuredReport = await runBmfReviewRun({
        cwd: repoDir,
        baseRef: 'main',
        mode: 'local',
        adapterNames: ['agy-lens'],
        model: 'Gemini Carbon (High)',
        env: isolatedAgyEnv,
        runner: agyRunner,
        tempDirBase: schemaTmpDir,
      });

      assert.equal(observedSchemaMode, 0o600);
      assert.deepEqual(observedSchemaPayload, LOCAL_CLI_REVIEW_OUTPUT_JSON_SCHEMA);
      assert.deepEqual(await fs.readdir(schemaTmpDir), []);

      const firstArgv = invokedArgvs[0];
      assert.ok(firstArgv !== undefined);
      assert.equal(firstArgv[0], '--output-format');
      assert.equal(firstArgv[1], 'json');
      assert.equal(firstArgv.includes('--sandbox'), true);
      assert.equal(firstArgv.includes('--disable-slash-commands'), true);
      const modelIdx = firstArgv.indexOf('--model');
      assert.ok(modelIdx >= 0);
      assert.equal(firstArgv[modelIdx + 1], 'Gemini Carbon (High)');

      assert.equal(structuredReport.verdict, 'action_required');
      assert.equal(structuredReport.blockingCount, 1);
      assert.equal(structuredReport.receipt.reviewer.adapter, 'agy-lens');
      assert.equal(structuredReport.receipt.reviewer.model, 'Gemini Carbon (High)');
      assert.equal(structuredReport.receipt.reviewer.sessionId, 'agy_conv_structured_1');
      assert.equal(reviewReceiptV1Schema.safeParse(structuredReport.receipt).success, true);

      // 2. Fallback to `response` JSON when `structured_output` is omitted.
      agyResponseMode = 'response-only';
      const fallbackReport = await runBmfReviewRun({
        cwd: repoDir,
        baseRef: 'main',
        mode: 'local',
        adapterNames: ['agy-lens'],
        env: isolatedAgyEnv,
        runner: agyRunner,
        tempDirBase: schemaTmpDir,
      });
      assert.equal(fallbackReport.verdict, 'pass');
      assert.equal(fallbackReport.receipt.reviewer.sessionId, 'agy_conv_fallback_2');
      assert.deepEqual(await fs.readdir(schemaTmpDir), []);

      // 3. Error envelope fails closed with PermanentFactoryError.
      agyResponseMode = 'error-envelope';
      await assert.rejects(
        (): Promise<unknown> =>
          runBmfReviewRun({
            cwd: repoDir,
            baseRef: 'main',
            mode: 'local',
            adapterNames: ['agy-lens'],
            fresh: true,
            env: isolatedAgyEnv,
            runner: agyRunner,
            tempDirBase: schemaTmpDir,
          }),
        (err: unknown): boolean =>
          err instanceof PermanentFactoryError && /invalid model selection/i.test(err.message),
      );
      assert.deepEqual(await fs.readdir(schemaTmpDir), []);

      // 4. Quota/rate-limit error envelope triggers adapter pool failover cleanly.
      agyResponseMode = 'quota-envelope';
      const failoverRunner = async (opts: RunProcessOptions): Promise<RunProcessResult> => {
        if (opts.bin === 'codex') {
          return {
            exitCode: 0,
            exitSignal: null,
            stdout: JSON.stringify({
              verdict: 'pass',
              findings: [],
              summary: 'Codex succeeded after agy-lens quota failover.',
            }),
            stderr: '',
            durationMs: 10,
          };
        }
        return await agyRunner(opts);
      };
      const failoverReport = await runBmfReviewRun({
        cwd: repoDir,
        baseRef: 'main',
        mode: 'local',
        adapterNames: ['agy-lens', 'codex'],
        fresh: true,
        env: isolatedAgyEnv,
        runner: failoverRunner,
        tempDirBase: schemaTmpDir,
      });
      assert.equal(failoverReport.verdict, 'pass');
      assert.equal(failoverReport.receipt.reviewer.adapter, 'codex');
      assert.equal(failoverReport.attempts.length, 2);
      assert.equal(failoverReport.attempts[0]?.failoverTriggered, true);
      assert.deepEqual(await fs.readdir(schemaTmpDir), []);
    });
  });
});

async function createExecutableStub(binDir: string, name: string): Promise<void> {
  await fs.mkdir(binDir, { recursive: true });
  const filePath = path.join(binDir, name);
  await fs.writeFile(filePath, '#!/bin/sh\nexit 0\n', { encoding: 'utf8', mode: 0o755 });
  await fs.chmod(filePath, 0o755);
}

describe('zero-flag bmf review, auto-base detection, local receipt cache, and bmf push', () => {

  it('auto-detects base ref from refs/remotes/origin/HEAD (e.g. origin/master) and falls back to origin/main when unset', async () => {
    await withTempDir(async (tmpDir) => {
      // 1. Repo with bare remote whose default branch is `master` -> origin/HEAD points to origin/master
      const bareMaster = path.join(tmpDir, 'remote-master.git');
      await execGit(tmpDir, ['init', '--bare', '-b', 'master', bareMaster]);

      const cloneMaster = path.join(tmpDir, 'clone-master');
      await execGitLocalTransport(tmpDir, ['clone', bareMaster, cloneMaster]);
      await fs.writeFile(path.join(cloneMaster, 'README.md'), '# master\n', 'utf8');
      await execGit(cloneMaster, ['add', '-A']);
      await execGit(cloneMaster, ['commit', '-m', 'init master']);
      await execGitLocalTransport(cloneMaster, ['push', '-u', 'origin', 'master']);
      await execGit(cloneMaster, ['remote', 'set-head', 'origin', 'master']);

      await execGit(cloneMaster, ['checkout', '-b', 'feat/auto-base']);
      await fs.writeFile(path.join(cloneMaster, 'feature.ts'), 'export const x = 1;\n', 'utf8');
      await execGit(cloneMaster, ['add', '-A']);
      await execGit(cloneMaster, ['commit', '-m', 'add feature']);

      const detectedMaster = await resolveDefaultReviewBaseRef({ cwd: cloneMaster });
      assert.equal(detectedMaster, 'origin/master');

      const ctx = await captureLocalReviewTreeContext({
        cwd: cloneMaster,
        repo: 'badmachines/factory',
      });
      assert.equal(ctx.baseRef, 'origin/master');
      assert.deepEqual(ctx.touchedPaths, ['feature.ts']);

      // 2. When refs/remotes/origin/HEAD is absent -> falls back cleanly to origin/main
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const fallbackRef = await resolveDefaultReviewBaseRef({ cwd: repoDir });
      assert.equal(fallbackRef, 'origin/main');
    });
  });

  it('runs zero-flag bmf review (no subcommand), auto-selects local adapter on PATH, auto-submits via saved auth or BMF_TOKEN, and honors --no-submit', async () => {
    await withTempDir(async (tmpDir) => {
      const bareRemote = path.join(tmpDir, 'origin.git');
      await execGit(tmpDir, ['init', '--bare', '-b', 'main', bareRemote]);

      const repoDir = path.join(tmpDir, 'work');
      await execGitLocalTransport(tmpDir, ['clone', bareRemote, repoDir]);
      await fs.mkdir(path.join(repoDir, 'src'), { recursive: true });
      await fs.writeFile(path.join(repoDir, 'src/a.ts'), 'export const a = 1;\n', 'utf8');
      await execGit(repoDir, ['add', '-A']);
      await execGit(repoDir, ['commit', '-m', 'init main']);
      await execGitLocalTransport(repoDir, ['push', '-u', 'origin', 'main']);
      await execGit(repoDir, ['remote', 'set-head', 'origin', 'main']);
      // Point origin URL at GitHub slug while keeping origin/main ref intact.
      await execGit(repoDir, ['remote', 'set-url', 'origin', 'git@github.com:badmachines/factory.git']);

      await execGit(repoDir, ['checkout', '-b', 'feat/zero-flag']);
      await fs.writeFile(path.join(repoDir, 'src/a.ts'), 'export const a = 2;\n', 'utf8');
      await execGit(repoDir, ['add', '-A']);
      await execGit(repoDir, ['commit', '-m', 'change a']);

      const localCtx = await captureLocalReviewTreeContext({ cwd: repoDir });
      assert.equal(localCtx.baseRef, 'origin/main');

      const fakeBinDir = path.join(tmpDir, 'fake-bin');
      await createExecutableStub(fakeBinDir, 'codex');
      const detected = await detectAvailableLocalReviewAdapters({ PATH: fakeBinDir });
      assert.deepEqual(detected, ['codex']);
      assert.deepEqual(await detectAvailableLocalReviewAdapters({ PATH: '' }), []);

      const submittedAuthHeaders: string[] = [];
      const server = await listenHttpServer(async (req, res) => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (handleAuthScopeRoutes(req, res, reqUrl, TEST_ACCESS_TOKEN)) {
          return;
        }
        if (req.method === 'POST' && reqUrl.pathname === '/api/v1/review/prepush/submit') {
          const authHeader = req.headers['authorization'];
          submittedAuthHeaders.push(Array.isArray(authHeader) ? (authHeader[0] ?? '') : (authHeader ?? ''));
          const receipt = buildPassingReceipt({
            repo: localCtx.repo,
            baseSha: localCtx.baseSha,
            headSha: localCtx.headSha,
            treeSha: localCtx.treeSha,
            adapter: 'codex',
          });
          const attestation = await signTestAttestation({
            tenantId: 'badmachines',
            receipt,
            prDeltaDigest: localCtx.prDeltaDigest,
            touchedPaths: localCtx.touchedPaths,
          });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'ok',
              cacheKey: attestation.cacheKey,
              verdict: attestation.verdict,
              blockingCount: attestation.blockingCount,
              attestationSource: attestation.attestationSource,
              isShadow: attestation.isShadow,
              reviewGateMode: 'native_or_byo',
              issuedAt: attestation.issuedAt,
              expiresAt: attestation.expiresAt,
              attestation,
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });

      try {
        let codexInvocations = 0;
        const mockRunner = async (opts: RunProcessOptions): Promise<RunProcessResult> => {
          if (opts.bin === 'git') {
            return await runProcess(opts);
          }
          assert.equal(opts.bin, 'codex');
          assert.equal(opts.argv.includes('--model'), false);
          codexInvocations += 1;
          return {
            exitCode: 0,
            exitSignal: null,
            stdout: JSON.stringify({
              verdict: 'pass',
              findings: [],
              summary: 'Zero-flag codex review passed.',
            }),
            stderr: '',
            durationMs: 12,
          };
        };

        const cacheDir = path.join(tmpDir, 'xdg-cache');
        const pathWithGit = `${fakeBinDir}${path.delimiter}${process.env['PATH'] ?? ''}`;

        // 1. Zero-flag `bmf review` with saved OAuth auth -> auto-detects base, mode=local, codex, auto-submits!
        const cfgDir = path.join(tmpDir, 'cfg');
        const savedAuthEnv = {
          ...(await seedStoredWorkosAuth(cfgDir, server.baseUrl)),
          PATH: pathWithGit,
          XDG_CACHE_HOME: cacheDir,
        };
        const out1: string[] = [];
        const exit1 = await runFactoryCli(['review', '--mode', 'local'], {
          cwd: repoDir,
          env: savedAuthEnv,
          isTty: false,
          processRunner: mockRunner,
          writeStdout: (t): void => {
            out1.push(t);
          },
          writeStderr: (): void => undefined,
        });
        assert.equal(exit1, 0);
        assert.equal(codexInvocations, 1);
        assert.equal(submittedAuthHeaders.length, 1);
        assert.equal(submittedAuthHeaders[0], `Bearer ${TEST_ACCESS_TOKEN}`);
        assert.ok(out1.join('').includes('bmf review'));

        // 2. `bmf review --no-submit --fresh --json` with BMF_TOKEN -> skips submission cleanly!
        const bmfTokenEnv: Record<string, string> = {
          FACTORY_CONFIG_DIR: path.join(tmpDir, 'empty-cfg'),
          FACTORY_URL: server.baseUrl,
          FACTORY_TENANT_ID: 'badmachines',
          BMF_TOKEN: 'bmf_tok_dry_run_123',
          PATH: pathWithGit,
          XDG_CACHE_HOME: cacheDir,
        };
        const dryOut: string[] = [];
        const dryExit = await runFactoryCli(
          ['review', '--mode', 'local', '--no-submit', '--fresh', '--json'],
          {
          cwd: repoDir,
          env: bmfTokenEnv,
          processRunner: mockRunner,
          writeStdout: (t): void => {
            dryOut.push(t);
          },
          writeStderr: (): void => undefined,
        });
        assert.equal(dryExit, 0);
        assert.equal(codexInvocations, 2);
        assert.equal(submittedAuthHeaders.length, 1, '--no-submit must skip submission');
        const dryParsed: unknown = JSON.parse(dryOut.join(''));
        assert.ok(
          typeof dryParsed === 'object' &&
            dryParsed !== null &&
            'mode' in dryParsed &&
            dryParsed.mode === 'local' &&
            !('submission' in dryParsed),
        );

        // 3. Zero-flag `bmf review --json` with BMF_TOKEN -> reuses warm receipt cache and auto-submits via BMF_TOKEN!
        const bmfOut: string[] = [];
        const bmfExit = await runFactoryCli(['review', '--mode', 'local', '--json'], {
          cwd: repoDir,
          env: bmfTokenEnv,
          processRunner: mockRunner,
          writeStdout: (t): void => {
            bmfOut.push(t);
          },
          writeStderr: (): void => undefined,
        });
        assert.equal(bmfExit, 0);
        assert.equal(codexInvocations, 2, 'warm cache hit must not re-run codex');
        assert.equal(submittedAuthHeaders.length, 2);
        assert.equal(submittedAuthHeaders[1], 'Bearer bmf_tok_dry_run_123');
        const bmfParsed: unknown = JSON.parse(bmfOut.join(''));
        assert.ok(
          typeof bmfParsed === 'object' &&
            bmfParsed !== null &&
            'cached' in bmfParsed &&
            bmfParsed.cached === true &&
            'submission' in bmfParsed,
        );
      } finally {
        await server.close();
      }
    });
  });

  it('persists local ReviewReceipt/v1 atomically at mode 0600, reuses on submit retry with UX note, expires after 30m TTL, and bypasses on --fresh', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const localCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
      });

      const cacheRoot = path.join(tmpDir, 'cache-root');
      const expectedCachePath = resolveLocalReceiptCachePath({
        repo: localCtx.repo,
        treeSha: localCtx.treeSha,
        env: { XDG_CACHE_HOME: cacheRoot },
      });
      assert.ok(
        expectedCachePath.endsWith(`-${localCtx.treeSha}.json`),
        `Expected <sha256(repo)>-<treeSha>.json, got ${expectedCachePath}`,
      );

      let submitShouldFail = true;
      let submitCalls = 0;
      const server = await listenHttpServer(async (req, res) => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (handleAuthScopeRoutes(req, res, reqUrl, TEST_ACCESS_TOKEN)) {
          return;
        }
        if (req.method === 'POST' && reqUrl.pathname === '/api/v1/review/prepush/submit') {
          submitCalls += 1;
          if (submitShouldFail) {
            res.writeHead(503, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: 'Temporary outage' }));
            return;
          }
          const receipt = buildPassingReceipt({
            repo: localCtx.repo,
            baseSha: localCtx.baseSha,
            headSha: localCtx.headSha,
            treeSha: localCtx.treeSha,
            adapter: 'codex',
          });
          const attestation = await signTestAttestation({
            tenantId: 'badmachines',
            receipt,
            prDeltaDigest: localCtx.prDeltaDigest,
            touchedPaths: localCtx.touchedPaths,
          });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'ok',
              cacheKey: attestation.cacheKey,
              verdict: attestation.verdict,
              blockingCount: attestation.blockingCount,
              attestationSource: attestation.attestationSource,
              isShadow: attestation.isShadow,
              reviewGateMode: 'native_or_byo',
              issuedAt: attestation.issuedAt,
              expiresAt: attestation.expiresAt,
              attestation,
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });

      try {
        const cfgDir = path.join(tmpDir, 'cfg-cache');
        const env = {
          ...(await seedStoredWorkosAuth(cfgDir, server.baseUrl)),
          XDG_CACHE_HOME: cacheRoot,
        };

        let adapterCalls = 0;
        const adapter: ReviewerAdapter = {
          id: 'local:codex',
          kind: 'codex',
          review: async (req: ReviewRequest): Promise<ReviewReceiptV1> => {
            adapterCalls += 1;
            return buildPassingReceipt({
              repo: req.repo,
              baseSha: req.baseSha,
              headSha: localCtx.headSha,
              treeSha: req.treeSha,
              adapter: 'codex',
            });
          },
        };

        let currentNowMs = 1_750_000_000_000;

        // 1. First run: LLM passes, caches atomically at 0600, then submit fails with 503.
        await assert.rejects(
          (): Promise<unknown> =>
            runBmfReviewRun({
              cwd: repoDir,
              baseRef: 'main',
              mode: 'local',
              adapters: [adapter],
              env,
              nowMs: (): number => currentNowMs,
            }),
          (err: unknown): boolean =>
            err instanceof PermanentFactoryError && /503/.test(err.message),
        );
        assert.equal(adapterCalls, 1);
        assert.equal(submitCalls, 1);

        // Verify atomic file mode 0600 and no stray .tmp files
        const cacheStat = await fs.stat(expectedCachePath);
        assert.equal(cacheStat.mode & 0o777, 0o600);
        const dirEntries = await fs.readdir(path.dirname(expectedCachePath));
        assert.equal(
          dirEntries.some((name): boolean => name.endsWith('.tmp')),
          false,
        );

        // 2. Retry via CLI `bmf review --base main` after outage clears -> 0 LLM calls, clear UX note, submits!
        submitShouldFail = false;
        const retryHumanOut: string[] = [];
        const retryStderr: string[] = [];
        const retryExit = await runFactoryCli(['review', '--base', 'main'], {
          cwd: repoDir,
          env,
          isTty: false,
          reviewAdapters: [adapter],
          nowMs: (): number => currentNowMs + 60_000,
          writeStdout: (t): void => {
            retryHumanOut.push(t);
          },
          writeStderr: (t): void => {
            retryStderr.push(t);
          },
        });
        assert.equal(
          retryExit,
          0,
          `Expected retryExit=0; stdout=${retryHumanOut.join('')}; stderr=${retryStderr.join('')}`,
        );
        assert.equal(adapterCalls, 1, 'Retry must reuse cached receipt without re-running LLM');
        assert.equal(submitCalls, 2);
        assert.ok(
          retryHumanOut.join('').includes(formatLocalReceiptCacheReuseNote(localCtx.treeSha)),
          'Human CLI output must print the cache reuse UX note',
        );

        // 3. `--fresh` bypasses valid cache and re-runs LLM!
        const freshReport = await runBmfReviewRun({
          cwd: repoDir,
          baseRef: 'main',
          mode: 'local',
          fresh: true,
          adapters: [adapter],
          env,
          nowMs: (): number => currentNowMs + 120_000,
        });
        assert.equal(adapterCalls, 2);
        assert.equal(freshReport.cached, false);
        assert.equal(submitCalls, 3);

        // 4. After 30-minute TTL expires, readLocalReceiptCache returns null and runBmfReviewRun runs fresh LLM!
        const expiredNowMs = currentNowMs + 120_000 + LOCAL_RECEIPT_CACHE_TTL_MS + 1;
        const expiredLookup = await readLocalReceiptCache({
          repo: localCtx.repo,
          baseSha: localCtx.baseSha,
          treeSha: localCtx.treeSha,
          prDeltaDigest: localCtx.prDeltaDigest,
          nowMs: expiredNowMs,
          env,
        });
        assert.equal(expiredLookup, null);

        currentNowMs = expiredNowMs;
        const postExpiryReport = await runBmfReviewRun({
          cwd: repoDir,
          baseRef: 'main',
          mode: 'local',
          adapters: [adapter],
          env,
          nowMs: (): number => currentNowMs,
        });
        assert.equal(adapterCalls, 3);
        assert.equal(postExpiryReport.cached, false);

        // 5. Shadow receipts are rejected by writeLocalReceiptCache
        await assert.rejects(
          (): Promise<unknown> =>
            writeLocalReceiptCache({
              receipt: buildPassingReceipt({
                repo: localCtx.repo,
                baseSha: localCtx.baseSha,
                headSha: localCtx.headSha,
                treeSha: localCtx.treeSha,
              }),
              prDeltaDigest: localCtx.prDeltaDigest,
              isShadow: true,
              env,
            }),
          PermanentFactoryError,
        );

        // 6. Explicit --quorum 2, mismatched --adapter, or mismatched --model must NOT reuse cached receipt!
        const secondAdapter: ReviewerAdapter = {
          id: 'local:agy-lens',
          kind: 'agy-lens',
          review: async (req: ReviewRequest): Promise<ReviewReceiptV1> => {
            adapterCalls += 1;
            return buildPassingReceipt({
              repo: req.repo,
              baseSha: req.baseSha,
              headSha: localCtx.headSha,
              treeSha: req.treeSha,
              adapter: 'agy-lens',
              reviewerSessionId: 'rev_session_agy_2',
            });
          },
        };
        const quorum2Report = await runBmfReviewRun({
          cwd: repoDir,
          baseRef: 'main',
          mode: 'local',
          quorum: 2,
          submit: false,
          adapters: [adapter, secondAdapter],
          env,
          nowMs: (): number => currentNowMs + 1_000,
        });
        assert.equal(quorum2Report.cached, false);
        assert.equal(adapterCalls, 5, '--quorum 2 must bypass local receipt cache');

        const mismatchAdapterReport = await runBmfReviewRun({
          cwd: repoDir,
          baseRef: 'main',
          mode: 'local',
          adapterNames: ['agy-lens'],
          submit: false,
          adapters: [secondAdapter],
          env,
          nowMs: (): number => currentNowMs + 2_000,
        });
        assert.equal(mismatchAdapterReport.cached, false);
        assert.equal(adapterCalls, 6, 'mismatched --adapter must bypass cached codex receipt');

        const mismatchModelReport = await runBmfReviewRun({
          cwd: repoDir,
          baseRef: 'main',
          mode: 'local',
          model: 'o4-mini',
          submit: false,
          adapters: [secondAdapter],
          env,
          nowMs: (): number => currentNowMs + 3_000,
        });
        assert.equal(mismatchModelReport.cached, false);
        assert.equal(adapterCalls, 7, 'mismatched --model must bypass cached receipt');

        // 7. Symlink cache file & symlink cache dir & inverted timestamps (expiresAt <= cachedAt) are refused fail-closed.
        const symlinkCacheRoot = path.join(tmpDir, 'symlink-cache-root');
        const symlinkCachePath = resolveLocalReceiptCachePath({
          repo: localCtx.repo,
          treeSha: localCtx.treeSha,
          env: { XDG_CACHE_HOME: symlinkCacheRoot },
        });
        await fs.mkdir(path.dirname(symlinkCachePath), { recursive: true, mode: 0o700 });
        await fs.symlink(expectedCachePath, symlinkCachePath);
        const symlinkRead = await readLocalReceiptCache({
          repo: localCtx.repo,
          baseSha: localCtx.baseSha,
          treeSha: localCtx.treeSha,
          prDeltaDigest: localCtx.prDeltaDigest,
          nowMs: currentNowMs + 1_000,
          env: { XDG_CACHE_HOME: symlinkCacheRoot },
        });
        assert.equal(symlinkRead, null, 'readLocalReceiptCache must refuse symlinked receipt files');

        const symlinkDirRoot = path.join(tmpDir, 'symlink-dir-root');
        const realTargetDir = path.join(tmpDir, 'real-dir-target');
        await fs.mkdir(realTargetDir, { recursive: true });
        await fs.mkdir(path.join(symlinkDirRoot, 'bmf'), { recursive: true });
        await fs.symlink(realTargetDir, path.join(symlinkDirRoot, 'bmf', 'receipts'));
        await assert.rejects(
          (): Promise<unknown> =>
            writeLocalReceiptCache({
              receipt: buildPassingReceipt({
                repo: localCtx.repo,
                baseSha: localCtx.baseSha,
                headSha: localCtx.headSha,
                treeSha: localCtx.treeSha,
              }),
              prDeltaDigest: localCtx.prDeltaDigest,
              env: { XDG_CACHE_HOME: symlinkDirRoot },
            }),
          PermanentFactoryError,
        );

        const invertedCacheRoot = path.join(tmpDir, 'inverted-ttl-cache');
        await writeLocalReceiptCache({
          receipt: buildPassingReceipt({
            repo: localCtx.repo,
            baseSha: localCtx.baseSha,
            headSha: localCtx.headSha,
            treeSha: localCtx.treeSha,
          }),
          prDeltaDigest: localCtx.prDeltaDigest,
          ttlMs: 0,
          nowMs: currentNowMs,
          env: { XDG_CACHE_HOME: invertedCacheRoot },
        });
        const invertedRead = await readLocalReceiptCache({
          repo: localCtx.repo,
          baseSha: localCtx.baseSha,
          treeSha: localCtx.treeSha,
          prDeltaDigest: localCtx.prDeltaDigest,
          nowMs: currentNowMs - 1_000,
          env: { XDG_CACHE_HOME: invertedCacheRoot },
        });
        assert.equal(
          invertedRead,
          null,
          'readLocalReceiptCache must reject entries where expiresAt <= cachedAt',
        );
      } finally {
        await server.close();
      }
    });
  });

  it('bmf push: fast-pushes when already attested, reviews-then-pushes when unattested, and aborts push with exit 1 on blocking findings', async () => {
    await withTempDir(async (tmpDir) => {
      const bareRemote = path.join(tmpDir, 'origin.git');
      await execGit(tmpDir, ['init', '--bare', '-b', 'main', bareRemote]);

      const repoDir = path.join(tmpDir, 'work');
      await execGitLocalTransport(tmpDir, ['clone', bareRemote, repoDir]);
      await fs.mkdir(path.join(repoDir, 'src'), { recursive: true });
      await fs.writeFile(path.join(repoDir, 'src/app.ts'), 'export const app = 1;\n', 'utf8');
      await execGit(repoDir, ['add', '-A']);
      await execGit(repoDir, ['commit', '-m', 'init main']);
      await execGitLocalTransport(repoDir, ['push', '-u', 'origin', 'main']);
      await execGit(repoDir, ['remote', 'set-head', 'origin', 'main']);

      await execGit(repoDir, ['checkout', '-b', 'feat/push-flow']);
      await fs.writeFile(path.join(repoDir, 'src/app.ts'), 'export const app = 2;\n', 'utf8');
      await execGit(repoDir, ['add', '-A']);
      await execGit(repoDir, ['commit', '-m', 'update app']);

      const localCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        repo: 'badmachines/factory',
      });

      let statusAttested = true;
      let statusCalls = 0;
      let submitCalls = 0;

      const server = await listenHttpServer(async (req, res) => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (handleAuthScopeRoutes(req, res, reqUrl, TEST_ACCESS_TOKEN)) {
          return;
        }
        if (req.method === 'GET' && reqUrl.pathname === '/api/v1/review/prepush/status') {
          statusCalls += 1;
          res.writeHead(200, { 'content-type': 'application/json' });
          if (statusAttested) {
            res.end(
              JSON.stringify({
                ok: true,
                attested: true,
                matchKind: 'tree',
                reviewGateMode: 'byo_submission',
                verdict: 'pass',
                blockingCount: 0,
                attestationSource: 'byo_submission',
                cacheKey: 'a'.repeat(64),
                issuedAt: '2026-12-31T00:00:00.000Z',
                expiresAt: '2026-12-31T01:00:00.000Z',
                touchedBarrierPaths: [],
              }),
            );
          } else {
            res.end(
              JSON.stringify({
                ok: true,
                attested: false,
                reviewGateMode: 'byo_submission',
                touchedBarrierPaths: [],
              }),
            );
          }
          return;
        }
        if (req.method === 'POST' && reqUrl.pathname === '/api/v1/review/prepush/submit') {
          submitCalls += 1;
          const receipt = buildPassingReceipt({
            repo: localCtx.repo,
            baseSha: localCtx.baseSha,
            headSha: localCtx.headSha,
            treeSha: localCtx.treeSha,
            adapter: 'codex',
          });
          const attestation = await signTestAttestation({
            tenantId: 'badmachines',
            receipt,
            prDeltaDigest: localCtx.prDeltaDigest,
            touchedPaths: localCtx.touchedPaths,
          });
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'ok',
              cacheKey: attestation.cacheKey,
              verdict: attestation.verdict,
              blockingCount: attestation.blockingCount,
              attestationSource: attestation.attestationSource,
              isShadow: attestation.isShadow,
              reviewGateMode: 'byo_submission',
              issuedAt: attestation.issuedAt,
              expiresAt: attestation.expiresAt,
              attestation,
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });

      try {
        const cfgDir = path.join(tmpDir, 'cfg-push');
        const cacheDir = path.join(tmpDir, 'cache-push');
        const env = {
          ...(await seedStoredWorkosAuth(cfgDir, server.baseUrl)),
          XDG_CACHE_HOME: cacheDir,
          PATH: process.env['PATH'] ?? '',
        };

        const recordedPushes: Array<readonly string[]> = [];
        const trackingRunner = async (opts: RunProcessOptions): Promise<RunProcessResult> => {
          if (opts.bin === 'git' && opts.argv[0] === 'push') {
            recordedPushes.push(opts.argv);
          }
          return await runProcess(opts);
        };

        let adapterCalls = 0;
        let adapterBlocking = false;
        const testAdapter: ReviewerAdapter = {
          id: 'local:codex',
          kind: 'codex',
          review: async (req: ReviewRequest): Promise<ReviewReceiptV1> => {
            adapterCalls += 1;
            if (adapterBlocking) {
              return {
                ...buildPassingReceipt({
                  repo: req.repo,
                  baseSha: req.baseSha,
                  headSha: localCtx.headSha,
                  treeSha: req.treeSha,
                  adapter: 'codex',
                }),
                verdict: 'action_required',
                blockingCount: 1,
                findings: [
                  {
                    severity: 'high',
                    category: 'security',
                    file: 'src/app.ts',
                    line: 1,
                    problem: 'Unchecked tenant access',
                    consequence: 'Cross-tenant leak',
                    remedy: 'Add tenant guard',
                    confidence: 'high',
                  },
                ],
                summary: '1 blocking issue found.',
              };
            }
            return buildPassingReceipt({
              repo: req.repo,
              baseSha: req.baseSha,
              headSha: localCtx.headSha,
              treeSha: req.treeSha,
              adapter: 'codex',
            });
          },
        };

        // 1. Already attested -> runs `git push` immediately with 0 review calls!
        const fastOut: string[] = [];
        const fastExit = await runFactoryCli(
          [
            'push',
            '--repo',
            'badmachines/factory',
            '--remote',
            'origin',
            '--branch',
            'feat/push-flow',
            '--force-with-lease',
            '--json',
          ],
          {
            cwd: repoDir,
            env,
            processRunner: trackingRunner,
            reviewAdapters: [testAdapter],
            writeStdout: (t): void => {
              fastOut.push(t);
            },
            writeStderr: (): void => undefined,
          },
        );
        assert.equal(fastExit, 0);
        assert.equal(statusCalls, 1);
        assert.equal(adapterCalls, 0);
        assert.equal(submitCalls, 0);
        assert.deepEqual(recordedPushes, [['push', '--force-with-lease', 'origin', 'feat/push-flow']]);
        const fastJson: unknown = JSON.parse(fastOut.join(''));
        assert.ok(
          typeof fastJson === 'object' &&
            fastJson !== null &&
            'pushed' in fastJson &&
            fastJson.pushed === true &&
            'alreadyAttested' in fastJson &&
            fastJson.alreadyAttested === true,
        );
        // Verify commit actually arrived at the bare remote!
        const remoteHead = (
          await execGit(bareRemote, ['rev-parse', 'refs/heads/feat/push-flow'])
        ).trim();
        assert.equal(remoteHead, localCtx.headSha);

        // 2. Unattested + blocking findings -> aborts push cleanly with exit 1 and 0 git push calls!
        statusAttested = false;
        adapterBlocking = true;
        const abortOut: string[] = [];
        const abortExit = await runFactoryCli(
          ['push', '--repo', 'badmachines/factory', '--remote', 'origin', '--branch', 'feat/push-flow'],
          {
            cwd: repoDir,
            env,
            isTty: false,
            processRunner: trackingRunner,
            reviewAdapters: [testAdapter],
            writeStdout: (t): void => {
              abortOut.push(t);
            },
            writeStderr: (): void => undefined,
          },
        );
        assert.equal(abortExit, 1);
        assert.equal(adapterCalls, 1);
        assert.equal(submitCalls, 0);
        assert.equal(recordedPushes.length, 1, 'Blocking findings must abort before git push');
        assert.ok(abortOut.join('').includes('PUSH ABORTED'));

        // 3. Unattested + passing review -> runs review, caches receipt, submits, then pushes!
        adapterBlocking = false;
        const reviewPushReport = await runBmfPush({
          cwd: repoDir,
          repo: 'badmachines/factory',
          remote: 'origin',
          branch: 'feat/push-flow',
          env,
          runner: trackingRunner,
          adapters: [testAdapter],
        });
        assert.equal(reviewPushReport.ok, true);
        assert.equal(reviewPushReport.pushed, true);
        assert.equal(reviewPushReport.alreadyAttested, false);
        assert.equal(reviewPushReport.review?.cached, false);
        assert.equal(adapterCalls, 2);
        assert.equal(submitCalls, 1);
        assert.equal(recordedPushes.length, 2);
        assert.deepEqual(recordedPushes[1], ['push', 'origin', 'feat/push-flow']);

        // 4. Unattested + warm local receipt cache -> reuses cached receipt (0 LLM calls), submits, and pushes!
        const cacheHitMessages: string[] = [];
        const warmCachePushReport = await runBmfPush({
          cwd: repoDir,
          repo: 'badmachines/factory',
          remote: 'origin',
          branch: 'feat/push-flow',
          env,
          runner: trackingRunner,
          adapters: [testAdapter],
          onLocalReceiptCacheHit: (info): void => {
            cacheHitMessages.push(info.message);
          },
        });
        assert.equal(warmCachePushReport.ok, true);
        assert.equal(warmCachePushReport.pushed, true);
        assert.equal(warmCachePushReport.alreadyAttested, false);
        assert.equal(warmCachePushReport.review?.cached, true);
        assert.equal(adapterCalls, 2, 'warm receipt cache must skip LLM on bmf push');
        assert.equal(submitCalls, 2);
        assert.equal(recordedPushes.length, 3);
        assert.deepEqual(cacheHitMessages, [formatLocalReceiptCacheReuseNote(localCtx.treeSha)]);
      } finally {
        await server.close();
      }
    });
  });

  it('reads .badmachines/factory.toml [review] CLI defaults (mode, adapter, model, base, submit) and ignores server-only mode values', async () => {
    await withTempDir(async (tmpDir) => {
      assert.deepEqual(await loadLocalReviewTomlDefaults(tmpDir), {});

      const configDir = path.join(tmpDir, '.badmachines');
      await fs.mkdir(configDir, { recursive: true });
      await fs.writeFile(
        path.join(configDir, 'factory.toml'),
        [
          '[review]',
          'mode = "local"',
          'adapter = ["codex", "nbx-agent"]',
          'model = "gpt-5.4"',
          'base = "origin/develop"',
          'submit = false',
          'auto_fix = true',
          'max_rounds = 2',
          '',
        ].join('\n'),
      );
      assert.deepEqual(await loadLocalReviewTomlDefaults(tmpDir), {
        mode: 'local',
        adapterNames: ['codex', 'nbx-agent'],
        model: 'gpt-5.4',
        baseRef: 'origin/develop',
        submit: false,
      });

      // Server-side policy mode ("enforce" | "observe" | "off") must be ignored cleanly
      await fs.writeFile(
        path.join(configDir, 'factory.toml'),
        ['[review]', 'mode = "enforce"', 'adapter = "codex"', 'submit = true', ''].join('\n'),
      );
      assert.deepEqual(await loadLocalReviewTomlDefaults(tmpDir), {
        adapterNames: ['codex'],
        submit: true,
      });

      // Invalid CLI value fails closed
      await fs.writeFile(
        path.join(configDir, 'factory.toml'),
        ['[review]', 'mode = "bogus"', ''].join('\n'),
      );
      await assert.rejects(
        () => loadLocalReviewTomlDefaults(tmpDir),
        /Invalid \[review\] CLI defaults/,
      );
    });
  });
});

async function forbiddingLocalFetch(): Promise<Response> {
  throw new Error('fetch must not be called for bmf review status --local');
}

describe('bmf review status --local — offline receipt cache & shadow untracked files', () => {
  it('checks local receipt cache offline (zero fetch calls) for pass, adapter/model filters, miss, expiry, and --shadow untracked files', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const cacheRoot = path.join(tmpDir, 'xdg-cache');
      const env: Record<string, string | undefined> = {
        ...process.env,
        XDG_CACHE_HOME: cacheRoot,
        HOME: tmpDir,
      };

      const localCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        env,
      });

      // 1. Cache miss returns exit 1 with Next: bmf review hint and zero fetch calls.
      let missStdout = '';
      let missStderr = '';
      const missCode = await runFactoryCli(
        ['review', 'status', '--local', '--base', 'main', '--json'],
        {
          cwd: repoDir,
          env,
          fetchFn: forbiddingLocalFetch,
          writeStdout: (chunk): void => {
            missStdout += chunk;
          },
          writeStderr: (chunk): void => {
            missStderr += chunk;
          },
        },
      );
      assert.equal(missCode, 1);
      assert.match(missStderr, /Next: bmf review/);
      const missRaw: unknown = JSON.parse(missStdout);
      assert.ok(typeof missRaw === 'object' && missRaw !== null);
      assert.ok('local' in missRaw && missRaw.local === true);
      assert.ok('attested' in missRaw && missRaw.attested === false);
      assert.ok('serverUrl' in missRaw && missRaw.serverUrl === 'local');

      // 2. Write a valid non-shadow passing receipt and verify offline exit 0.
      const baseNowMs = Date.parse('2026-12-31T00:00:00.000Z');
      const receipt = buildPassingReceipt({
        repo: localCtx.repo,
        baseSha: localCtx.baseSha,
        headSha: localCtx.headSha,
        treeSha: localCtx.treeSha,
        adapter: 'codex',
      });
      await writeLocalReceiptCache({
        receipt,
        prDeltaDigest: localCtx.prDeltaDigest,
        isShadow: false,
        nowMs: baseNowMs,
        env,
      });

      const passReport = await runBmfReviewStatus({
        cwd: repoDir,
        baseRef: 'main',
        local: true,
        adapter: 'codex',
        model: 'gpt-5.3-codex',
        nowMs: (): number => baseNowMs + 60_000,
        env,
        fetchFn: forbiddingLocalFetch,
      });
      assert.equal(passReport.local, true);
      assert.equal(passReport.attested, true);
      assert.equal(passReport.verdict, 'pass');
      assert.equal(passReport.blockingCount, 0);

      // 3. Mismatched --adapter or --model fails closed offline.
      const wrongAdapter = await runBmfReviewStatus({
        cwd: repoDir,
        baseRef: 'main',
        local: true,
        adapter: 'claude',
        nowMs: (): number => baseNowMs + 60_000,
        env,
        fetchFn: forbiddingLocalFetch,
      });
      assert.equal(wrongAdapter.attested, false);

      const wrongModel = await runBmfReviewStatus({
        cwd: repoDir,
        baseRef: 'main',
        local: true,
        model: 'other-model',
        nowMs: (): number => baseNowMs + 60_000,
        env,
        fetchFn: forbiddingLocalFetch,
      });
      assert.equal(wrongModel.attested, false);

      // 4. Expired receipt fails closed offline.
      const expiredReport = await runBmfReviewStatus({
        cwd: repoDir,
        baseRef: 'main',
        local: true,
        nowMs: (): number => baseNowMs + LOCAL_RECEIPT_CACHE_TTL_MS + 1,
        env,
        fetchFn: forbiddingLocalFetch,
      });
      assert.equal(expiredReport.attested, false);

      // 5. CLI --json returns exit 0 on live cached pass (using real clock) with zero fetch calls.
      const liveNowMs = Date.now();
      await writeLocalReceiptCache({
        receipt,
        prDeltaDigest: localCtx.prDeltaDigest,
        isShadow: false,
        nowMs: liveNowMs,
        env,
      });
      let passStdout = '';
      let passStderr = '';
      const passCode = await runFactoryCli(
        ['review', 'status', '--local', '--base', 'main', '--adapter', 'codex', '--json'],
        {
          cwd: repoDir,
          env,
          fetchFn: forbiddingLocalFetch,
          writeStdout: (chunk): void => {
            passStdout += chunk;
          },
          writeStderr: (chunk): void => {
            passStderr += chunk;
          },
        },
      );
      assert.equal(passCode, 0);
      assert.equal(passStderr, '');
      const passRaw: unknown = JSON.parse(passStdout);
      assert.ok(typeof passRaw === 'object' && passRaw !== null);
      assert.ok('attested' in passRaw && passRaw.attested === true);
      assert.ok('verdict' in passRaw && passRaw.verdict === 'pass');

      // 6. Untracked new file in a nested directory changes --shadow treeSha and invalidates cached pass.
      const nestedDir = path.join(repoDir, 'src', 'nested');
      await fs.mkdir(nestedDir, { recursive: true });
      await fs.writeFile(path.join(nestedDir, 'brand-new.ts'), 'export const fresh = 1;\n');
      const shadowCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: true,
        env,
      });
      assert.notEqual(shadowCtx.treeSha, localCtx.treeSha);
      assert.ok(shadowCtx.touchedPaths.includes('src/nested/brand-new.ts'));

      const shadowStatus = await runBmfReviewStatus({
        cwd: repoDir,
        baseRef: 'main',
        shadow: true,
        local: true,
        nowMs: (): number => liveNowMs + 1_000,
        env,
        fetchFn: forbiddingLocalFetch,
      });
      assert.equal(shadowStatus.attested, false);
    });
  });

  it('defaults bare bmf review to server, ignores mode="auto" in factory.toml, sends delta metadata + async:true, and polls 202 jobs', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const localCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
      });

      const cfgDir = path.join(repoDir, '.badmachines');
      await fs.mkdir(cfgDir, { recursive: true });
      await fs.writeFile(path.join(cfgDir, 'factory.toml'), '[review]\nmode = "auto"\n', 'utf8');
      const tomlDefaults = await loadLocalReviewTomlDefaults(repoDir);
      assert.equal(tomlDefaults.mode, undefined);

      let postBody: Record<string, unknown> | undefined;
      let pollCount = 0;
      const jobId = 'prjob_0123456789abcdef01234567';
      const signingSecret = 'bmf-async-test-signing-secret-32-chars';
      const attestation = await signPrepushReviewVerdict({
        tenantId: 'badmachines',
        repo: localCtx.repo,
        baseSha: localCtx.baseSha,
        treeSha: localCtx.treeSha,
        reviewerFingerprint: 'noodlbox-native:v1',
        verdict: 'pass',
        blockingCount: 0,
        findings: [],
        summary: 'Async server pass.',
        prDeltaDigest: localCtx.prDeltaDigest,
        touchedPaths: localCtx.touchedPaths,
        nowMs: Date.now(),
        ttlMs: 300_000,
        secret: signingSecret,
      });
      const completedPayload = {
        status: 'ok' as const,
        verdict: 'pass' as const,
        cacheKey: attestation.cacheKey,
        reviewerFingerprint: attestation.reviewerFingerprint,
        blockingCount: 0,
        heldCount: 0,
        findings: [],
        summary: 'Async server pass.',
        fixBrief: 'Pass.',
        cached: false,
        issuedAt: attestation.issuedAt,
        expiresAt: attestation.expiresAt,
        attestation,
      };

      const server = await listenHttpServer(async (req, res) => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (handleAuthScopeRoutes(req, res, reqUrl, TEST_ACCESS_TOKEN)) {
          return;
        }
        if (req.method === 'POST' && reqUrl.pathname === '/api/v1/review/prepush') {
          const chunks: Buffer[] = [];
          for await (const chunk of req) {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
          }
          const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (typeof parsed === 'object' && parsed !== null) {
            postBody = Object.fromEntries(Object.entries(parsed));
          }
          res.writeHead(202, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'pending',
              jobId,
              pollAfterMs: 10,
              repo: localCtx.repo,
              baseSha: localCtx.baseSha,
              headSha: localCtx.headSha,
              treeSha: localCtx.treeSha,
            }),
          );
          return;
        }
        if (req.method === 'GET' && reqUrl.pathname === `/api/v1/review/prepush/jobs/${jobId}`) {
          pollCount += 1;
          if (pollCount === 1) {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(
              JSON.stringify({
                status: 'running',
                jobId,
                pollAfterMs: 10,
                elapsedMs: 12,
              }),
            );
          } else if (pollCount === 2) {
            res.writeHead(401, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: 'Unauthorized' }));
          } else {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(
              JSON.stringify({
                status: 'completed',
                jobId,
                elapsedMs: 35,
                result: completedPayload,
              }),
            );
          }
          return;
        }
        if (req.method === 'POST' && reqUrl.pathname === '/token') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              access_token: 'refreshed-access-token',
              refresh_token: 'refreshed-refresh-token',
              token_type: 'Bearer',
              expires_in: 300,
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });

      try {
        const authCfg = path.join(tmpDir, 'auth-cfg');
        const env = {
          ...(await seedStoredWorkosAuth(authCfg, server.baseUrl)),
          PATH: process.env['PATH'] ?? '',
        };
        const report = await runBmfReviewRun({
          cwd: repoDir,
          baseRef: 'main',
          prNumber: 217,
          round: 2,
          previousTreeSha: '1'.repeat(40),
          env,
        });
        assert.equal(report.mode, 'server');
        assert.equal(report.verdict, 'pass');
        assert.equal(pollCount, 3);
        assert.equal(postBody?.['async'], true);
        assert.equal(postBody?.['prNumber'], 217);
        assert.equal(postBody?.['previousTreeSha'], '1'.repeat(40));
        // Only send previousHeadSha when a real prior commit SHA is known (never copy a tree SHA).
        assert.equal(postBody?.['previousHeadSha'], undefined);
        assert.equal(postBody?.['prDeltaDigest'], localCtx.prDeltaDigest);
        assert.deepEqual(postBody?.['touchedPaths'], localCtx.touchedPaths);
      } finally {
        await server.close();
      }
    });
  });

  it('submits qualified action_required blocking receipts with prNumber, previousTreeSha, and unifiedDiff when --submit is set', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const localCtx = await captureLocalReviewTreeContext({
        cwd: repoDir,
        baseRef: 'main',
        shadow: false,
      });

      let submittedBody: Record<string, unknown> | undefined;
      const signingSecret = 'bmf-submit-blocking-secret-32-chars!!';
      const blockingFinding = {
        file: 'src/app.ts',
        line: 10,
        severity: 'high' as const,
        confidence: 'high' as const,
        category: 'correctness' as const,
        problem: 'Null dereference',
        consequence: 'Crashes on missing value',
        remedy: 'Guard before dereference',
      };
      const attestation = await signPrepushReviewVerdict({
        tenantId: 'badmachines',
        repo: localCtx.repo,
        baseSha: localCtx.baseSha,
        treeSha: localCtx.treeSha,
        reviewerFingerprint: 'codex:local-v1',
        verdict: 'action_required',
        blockingCount: 1,
        findings: [blockingFinding],
        summary: 'One blocking finding.',
        prDeltaDigest: localCtx.prDeltaDigest,
        touchedPaths: localCtx.touchedPaths,
        nowMs: Date.now(),
        ttlMs: 300_000,
        secret: signingSecret,
      });

      const server = await listenHttpServer(async (req, res) => {
        const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        if (handleAuthScopeRoutes(req, res, reqUrl, TEST_ACCESS_TOKEN)) {
          return;
        }
        if (req.method === 'POST' && reqUrl.pathname === '/api/v1/review/prepush/submit') {
          const chunks: Buffer[] = [];
          for await (const chunk of req) {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
          }
          const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (typeof parsed === 'object' && parsed !== null) {
            submittedBody = Object.fromEntries(Object.entries(parsed));
          }
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'ok',
              cacheKey: attestation.cacheKey,
              verdict: 'action_required',
              blockingCount: 1,
              attestationSource: 'byo_submission',
              isShadow: false,
              reviewGateMode: 'native_or_byo',
              issuedAt: attestation.issuedAt,
              expiresAt: attestation.expiresAt,
              attestation,
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      });

      try {
        const authCfg = path.join(tmpDir, 'auth-cfg');
        const env = {
          ...(await seedStoredWorkosAuth(authCfg, server.baseUrl)),
          PATH: process.env['PATH'] ?? '',
        };
        const report = await runBmfReviewRun({
          cwd: repoDir,
          baseRef: 'main',
          mode: 'local',
          submit: true,
          prNumber: 42,
          previousTreeSha: '2'.repeat(40),
          env,
          adapters: [
            {
              id: 'codex-test',
              kind: 'codex',
              async review(req): Promise<ReviewReceiptV1> {
                return {
                  schema: 'review-receipt/v1',
                  repo: req.repo,
                  baseSha: req.baseSha,
                  headSha: localCtx.headSha,
                  treeSha: req.treeSha,
                  verdict: 'action_required',
                  blockingCount: 1,
                  findings: [blockingFinding],
                  summary: 'One blocking finding.',
                  checksRun: [],
                  reviewer: {
                    adapter: 'codex',
                    model: 'gpt-6.2-sol',
                    lens: 'local-codex',
                    sessionId: 'reviewer_test_1',
                  },
                  authorSessionId: 'author_test_1',
                };
              },
            },
          ],
        });
        assert.equal(report.verdict, 'action_required');
        assert.equal(report.blockingCount, 1);
        assert.equal(submittedBody?.['prNumber'], 42);
        assert.equal(submittedBody?.['previousTreeSha'], '2'.repeat(40));
        assert.equal(typeof submittedBody?.['unifiedDiff'], 'string');
      } finally {
        await server.close();
      }
    });
  });

  it('auto-detects delta Round 2+ review from prior action_required receipt, supports --full, and clears on pass', async () => {
    await withTempDir(async (tmpDir) => {
      const { repoDir } = await createSampleGitRepo(tmpDir);
      const cacheEnv = {
        PATH: process.env['PATH'] ?? '',
        XDG_CACHE_HOME: path.join(tmpDir, 'cache'),
      };
      const priorFinding = {
        severity: 'high' as const,
        category: 'correctness',
        file: 'src/keep.ts',
        line: 1,
        problem: 'Unchecked null return on cold path.',
        consequence: 'Runtime crash on empty input.',
        remedy: 'Guard null return before dereference.',
        confidence: 'high' as const,
      };
      const r1Ctx = await captureLocalReviewTreeContext({ cwd: repoDir, baseRef: 'main' });

      const r1 = await runBmfReviewRun({
        cwd: repoDir,
        baseRef: 'main',
        mode: 'local',
        submit: false,
        fresh: true,
        env: cacheEnv,
        adapters: [
          {
            id: 'r1-test',
            kind: 'codex',
            async review(req): Promise<ReviewReceiptV1> {
              assert.equal(req.round, 1);
              return {
                schema: REVIEW_RECEIPT_SCHEMA_VERSION,
                repo: req.repo,
                baseSha: req.baseSha,
                headSha: r1Ctx.headSha,
                treeSha: req.treeSha,
                verdict: 'action_required',
                blockingCount: 1,
                findings: [priorFinding],
                summary: 'Found null dereference.',
                checksRun: [],
                reviewer: {
                  adapter: 'codex',
                  model: 'gpt-5.4',
                  lens: 'local-codex',
                  sessionId: 'rev_r1_delta',
                },
                authorSessionId: 'author_delta_1',
              };
            },
          },
        ],
      });
      assert.equal(r1.verdict, 'action_required');
      assert.equal(r1.reviewScopeMode, 'full');

      await fs.writeFile(path.join(repoDir, 'src', 'keep.ts'), 'export const keep = 42;\n', 'utf8');
      await runProcess({
        bin: 'git',
        argv: ['add', 'src/keep.ts'],
        cwd: repoDir,
        env: cacheEnv,
        timeoutMs: 10_000,
      });
      await runProcess({
        bin: 'git',
        argv: [
          '-c',
          'user.name=Test User',
          '-c',
          'user.email=test@example.com',
          'commit',
          '-m',
          'fix null return',
        ],
        cwd: repoDir,
        env: cacheEnv,
        timeoutMs: 10_000,
      });
      const r2Ctx = await captureLocalReviewTreeContext({ cwd: repoDir, baseRef: 'main' });

      // Auto-detect delta Round 2+ review from prior action_required receipt without explicit flags.
      let autoPrompt = '';
      const autoDelta = await runBmfReviewRun({
        cwd: repoDir,
        baseRef: 'main',
        mode: 'local',
        submit: false,
        fresh: true,
        env: cacheEnv,
        adapters: [
          {
            id: 'auto-delta',
            kind: 'codex',
            async review(req): Promise<ReviewReceiptV1> {
              assert.equal(req.round, 2);
              assert.equal(req.previousTreeSha, r1.treeSha);
              assert.ok((req.incrementalDiff ?? '').includes('export const keep = 42;'));
              assert.ok((req.touchedPaths ?? []).includes('src/keep.ts'));
              autoPrompt = buildGenericCliPrompt(req);
              return {
                schema: REVIEW_RECEIPT_SCHEMA_VERSION,
                repo: req.repo,
                baseSha: req.baseSha,
                headSha: r2Ctx.headSha,
                treeSha: req.treeSha,
                verdict: 'action_required',
                blockingCount: 1,
                findings: [priorFinding],
                summary: 'Still blocking.',
                checksRun: [],
                reviewer: {
                  adapter: 'codex',
                  model: 'gpt-5.4',
                  lens: 'local-codex',
                  sessionId: 'rev_auto_delta',
                },
                authorSessionId: 'author_delta_1',
              };
            },
          },
        ],
      });
      assert.equal(autoDelta.reviewScopeMode, 'delta');
      assert.equal(autoDelta.priorReceiptSource, 'local');
      assert.ok(autoPrompt.includes('Unchecked null return on cold path.'));
      assert.ok(autoPrompt.includes('export const keep = 42;'));

      // --full escape hatch forces full review even with prior receipt present.
      const forcedFull = await runBmfReviewRun({
        cwd: repoDir,
        baseRef: 'main',
        mode: 'local',
        submit: false,
        full: true,
        fresh: true,
        env: cacheEnv,
        adapters: [
          {
            id: 'full-escape',
            kind: 'codex',
            async review(req): Promise<ReviewReceiptV1> {
              assert.equal(req.round, 1);
              assert.equal(req.fullReview, true);
              return {
                schema: REVIEW_RECEIPT_SCHEMA_VERSION,
                repo: req.repo,
                baseSha: req.baseSha,
                headSha: r2Ctx.headSha,
                treeSha: req.treeSha,
                verdict: 'action_required',
                blockingCount: 1,
                findings: [priorFinding],
                summary: 'Still blocking.',
                checksRun: [],
                reviewer: {
                  adapter: 'codex',
                  model: 'gpt-5.4',
                  lens: 'local-codex',
                  sessionId: 'rev_full_escape',
                },
                authorSessionId: 'author_delta_1',
              };
            },
          },
        ],
      });
      assert.equal(forcedFull.reviewScopeMode, 'full');
      assert.equal(forcedFull.deltaFallbackReason, 'forced_full');

      let capturedPrompt = '';
      const deltaPass = await runBmfReviewRun({
        cwd: repoDir,
        baseRef: 'main',
        mode: 'local',
        submit: false,
        fresh: true,
        previousTreeSha: r1.treeSha,
        carriedFindings: [priorFinding],
        env: cacheEnv,
        adapters: [
          {
            id: 'r2-delta',
            kind: 'codex',
            async review(req): Promise<ReviewReceiptV1> {
              assert.equal(req.round, 2);
              assert.equal(req.previousTreeSha, r1.treeSha);
              assert.ok((req.incrementalDiff ?? '').includes('export const keep = 42;'));
              assert.ok((req.touchedPaths ?? []).includes('src/keep.ts'));
              capturedPrompt = buildGenericCliPrompt(req);
              return {
                schema: REVIEW_RECEIPT_SCHEMA_VERSION,
                repo: req.repo,
                baseSha: req.baseSha,
                headSha: r2Ctx.headSha,
                treeSha: req.treeSha,
                verdict: 'pass',
                blockingCount: 0,
                findings: [],
                summary: 'Prior finding resolved cleanly.',
                checksRun: [],
                reviewer: {
                  adapter: 'codex',
                  model: 'gpt-5.4',
                  lens: 'local-codex',
                  sessionId: 'rev_r2_pass',
                },
                authorSessionId: 'author_delta_1',
              };
            },
          },
        ],
      });
      assert.equal(deltaPass.reviewScopeMode, 'delta');
      assert.equal(deltaPass.priorFindingsCount, 1);
      assert.ok(capturedPrompt.includes('Unchecked null return on cold path.'));
      assert.ok(capturedPrompt.includes('export const keep = 42;'));
      assert.ok(capturedPrompt.includes('Do NOT re-litigate unchanged lines from earlier rounds'));

      await clearPriorActionRequiredReceipt({ repo: r1.repo, branch: 'feat', env: cacheEnv });
      assert.equal(
        await readPriorActionRequiredReceipt({ repo: r1.repo, branch: 'feat', env: cacheEnv }),
        null,
      );

      // R1 regression: codex/claude receive large (>150KB) delta prompts via stdinText (no E2BIG).
      const bigDiff = `+${'x'.repeat(160_000)}\n`;
      const seenStdin: string[] = [];
      const seenArgvLens: number[] = [];
      const bigRunner = async (opts: RunProcessOptions): Promise<RunProcessResult> => {
        if (opts.stdinText !== undefined) {
          seenStdin.push(opts.stdinText);
        }
        seenArgvLens.push(opts.argv.reduce((acc, arg): number => acc + arg.length, 0));
        return {
          exitCode: 0,
          exitSignal: null,
          stdout: JSON.stringify({ verdict: 'pass', findings: [], summary: 'ok' }),
          stderr: '',
          durationMs: 5,
        };
      };
      for (const kind of ['codex', 'claude', 'agy-lens'] as const) {
        const adapter = createLocalReviewerAdapter({
          kind,
          checkoutDir: repoDir,
          headSha: r2Ctx.headSha,
          authorSessionId: 'author_big_1',
          runner: bigRunner,
          env: cacheEnv,
        });
        await adapter.review({
          repo: r1.repo,
          baseSha: r2Ctx.baseSha,
          treeSha: r2Ctx.treeSha,
          round: 2,
          previousTreeSha: r1.treeSha,
          carriedFindings: [priorFinding],
          incrementalDiff: bigDiff,
          touchedPaths: ['src/keep.ts'],
        });
      }
      assert.equal(seenStdin.length, 2);
      assert.ok((seenStdin[0]?.length ?? 0) > 160_000);
      assert.ok((seenStdin[1]?.length ?? 0) > 160_000);
      assert.ok((seenArgvLens[2] ?? Number.MAX_SAFE_INTEGER) < 100_000);

      // R1 regression: conditional clear protects newer tree & PR mismatch isolates branch records.
      await writePriorActionRequiredReceipt({
        receipt: { ...r1.receipt, treeSha: 'a'.repeat(40) },
        round: 1,
        branch: 'feat',
        prNumber: 77,
        touchedPaths: ['src/keep.ts'],
        env: cacheEnv,
      });
      await clearPriorActionRequiredReceipt({
        repo: r1.repo,
        branch: 'feat',
        prNumber: 77,
        expectedTreeShas: ['b'.repeat(40)],
        env: cacheEnv,
      });
      assert.equal(
        (await readPriorActionRequiredReceipt({ repo: r1.repo, prNumber: 77, env: cacheEnv }))
          ?.treeSha,
        'a'.repeat(40),
      );
      assert.equal(
        await readPriorActionRequiredReceipt({
          repo: r1.repo,
          branch: 'feat',
          prNumber: 88,
          env: cacheEnv,
        }),
        null,
      );
    });
  });
});
