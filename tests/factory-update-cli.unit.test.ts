/**
 * @fileoverview Hermetic unit tests for `bmf update` (`src/cli/factory-update.ts`).
 * Covers install-method detection (git, global bun/npm, standalone),
 * `--check` read-only mode, dirty git checkout refusal, SHA-256 mismatch & missing
 * checksum fail-closed behavior, atomic mode-0755 standalone replacement, and `--json`.
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import type { RunProcessOptions, RunProcessResult } from '../src/adapters/process.js';
import { runFactoryCli } from '../src/cli/factory-cli.js';
import {
  assertTrustedGithubDownloadUrl,
  detectBmfInstallMethod,
  parseSha256Sums,
  runBmfUpdate,
} from '../src/cli/factory-update.js';

async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'bmf-update-test-'));
  try {
    return await fn(dir);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

function makeOkResult(stdout = ''): RunProcessResult {
  return { exitCode: 0, exitSignal: null, stdout, stderr: '', durationMs: 1 };
}

const noGit = (): boolean => false;

const releaseFetch = async (): Promise<Response> =>
  new Response(JSON.stringify({ tag_name: 'v2.37.0', assets: [] }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });

describe('bmf update', () => {
  it('detects global bun/npm, git source checkout, and standalone binary installs', () => {
    assert.equal(
      detectBmfInstallMethod(
        '/home/dev/.bun/install/global/node_modules/@badmachines/bmf/dist/src/cli/factory-cli.js',
        noGit,
      ).method,
      'global_bun',
    );
    assert.equal(
      detectBmfInstallMethod(
        '/usr/local/lib/node_modules/@badmachines/bmf/dist/src/cli/factory-cli.js',
        noGit,
      ).method,
      'global_npm',
    );
    assert.equal(
      detectBmfInstallMethod(
        '/home/dev/src/factory/dist/src/cli/factory-cli.js',
        (p): boolean => p === '/home/dev/src/factory/.git',
      ).method,
      'git',
    );
    assert.equal(detectBmfInstallMethod('/usr/local/bin/bmf', noGit).method, 'standalone');
  });

  it('parses SHA256SUMS entries accurately and ignores comments/non-matching assets', () => {
    const sum = 'a'.repeat(64);
    const content = [
      '# release checksums',
      `${'b'.repeat(64)}  bmf-darwin-arm64`,
      `${sum}  *dist/bmf-linux-x64`,
      '',
    ].join('\n');
    assert.equal(parseSha256Sums(content, 'bmf-linux-x64'), sum);
    assert.equal(parseSha256Sums(content, 'bmf-win32-x64.exe'), null);
  });

  it('supports --check read-only mode and --json purity for standalone and global bun installs', async () => {
    const ran: string[] = [];
    const runner = async (opts: RunProcessOptions): Promise<RunProcessResult> => {
      ran.push(`${opts.bin} ${opts.argv.join(' ')}`);
      return makeOkResult();
    };

    let jsonOut = '';
    const code = await runFactoryCli(['update', '--check', '--json'], {
      updateExecutablePath: '/usr/local/bin/bmf',
      updateCurrentVersion: '2.36.2',
      fetchFn: releaseFetch,
      processRunner: runner,
      writeStdout: (chunk): void => {
        jsonOut += chunk;
      },
      writeStderr: (): void => undefined,
    });
    assert.equal(code, 0);
    assert.equal(ran.length, 0);
    const parsed: unknown = JSON.parse(jsonOut);
    assert.ok(typeof parsed === 'object' && parsed !== null);
    assert.ok('method' in parsed && parsed.method === 'standalone');
    assert.ok('repo' in parsed && parsed.repo === 'badmachines/bmf');
    assert.ok('updateAvailable' in parsed && parsed.updateAvailable === true);
    assert.ok('updated' in parsed && parsed.updated === false);
    assert.ok(
      'assetName' in parsed &&
        typeof parsed.assetName === 'string' &&
        parsed.assetName.startsWith('bmf-'),
    );

    const bunReport = await runBmfUpdate({
      executablePath:
        '/home/dev/.bun/install/global/node_modules/@badmachines/bmf/dist/src/cli/factory-cli.js',
      currentVersion: '2.36.2',
      fetchFn: releaseFetch,
      runner,
    });
    assert.equal(bunReport.method, 'global_bun');
    assert.equal(bunReport.updated, true);
    assert.deepEqual(ran, ['bun add -g @badmachines/bmf@2.37.0']);
  });

  it('refuses dirty git checkouts and updates clean git checkouts strictly via tag checkout + frozen install + build', async () => {
    await withTempDir(async (tmpDir) => {
      await fs.mkdir(path.join(tmpDir, '.git'), { recursive: true });
      const entryPath = path.join(tmpDir, 'dist', 'src', 'cli', 'factory-cli.js');
      await fs.mkdir(path.dirname(entryPath), { recursive: true });
      await fs.writeFile(entryPath, '// bin\n');

      // 1. Dirty tree fails fast before fetching or checking out
      const dirtyCalls: string[] = [];
      await assert.rejects(
        () =>
          runBmfUpdate({
            executablePath: entryPath,
            currentVersion: '2.36.2',
            runner: async (opts): Promise<RunProcessResult> => {
              dirtyCalls.push(`${opts.bin} ${opts.argv.join(' ')}`);
              if (opts.argv.includes('status')) {
                return makeOkResult(' M src/cli/factory-cli.ts\n');
              }
              return makeOkResult();
            },
          }),
        /dirty git checkout/,
      );
      assert.equal(dirtyCalls.length, 1);

      // 2. Clean tree fetches tags, resolves highest semver tag, checks out, installs frozen, builds
      const cleanCalls: string[] = [];
      const report = await runBmfUpdate({
        executablePath: entryPath,
        currentVersion: '2.36.2',
        runner: async (opts): Promise<RunProcessResult> => {
          cleanCalls.push(`${opts.bin} ${opts.argv.join(' ')}`);
          if (opts.argv.includes('status')) {
            return makeOkResult('');
          }
          if (opts.argv.includes('tag')) {
            return makeOkResult('v2.36.1\nv2.37.0\nv2.36.2\n');
          }
          return makeOkResult();
        },
      });
      assert.equal(report.method, 'git');
      assert.equal(report.latestVersion, 'v2.37.0');
      assert.equal(report.updated, true);
      assert.ok(cleanCalls.some((c) => c.includes('checkout v2.37.0')));
      assert.ok(cleanCalls.includes('bun install --frozen-lockfile'));
      assert.ok(cleanCalls.includes('bun run build'));
    });
  });

  it('fails closed on missing/mismatched SHA256SUMS and atomically replaces standalone binary at mode 0755 on valid checksum', async () => {
    await withTempDir(async (tmpDir) => {
      const binPath = path.join(tmpDir, 'bmf');
      const originalContent = Buffer.from('#!/bin/sh\necho old\n');
      await fs.writeFile(binPath, originalContent, { mode: 0o755 });

      const newContent = Buffer.from('#!/bin/sh\necho v2.37.0\n');
      const goodSha = crypto.createHash('sha256').update(newContent).digest('hex');
      const badSha = 'f'.repeat(64);
      const assetName = 'bmf-linux-x64';

      const seenDownloadAuthHeaders: Array<string | null> = [];
      const makeFetch = (sumsBody: string, includeSums = true, downloadHost = 'https://github.com/badmachines/bmf/releases/download/v2.37.0') =>
        async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
          const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
          if (url.includes('/releases/latest') || url.includes('/releases/tags/')) {
            return new Response(
              JSON.stringify({
                tag_name: 'v2.37.0',
                assets: [
                  { name: assetName, browser_download_url: `${downloadHost}/${assetName}` },
                  ...(includeSums
                    ? [{ name: 'SHA256SUMS', browser_download_url: `${downloadHost}/SHA256SUMS` }]
                    : []),
                ],
              }),
              { status: 200, headers: { 'content-type': 'application/json' } },
            );
          }
          const reqHeaders = new Headers(init?.headers);
          seenDownloadAuthHeaders.push(reqHeaders.get('authorization'));
          if (url.endsWith('/SHA256SUMS')) {
            return new Response(sumsBody, { status: 200 });
          }
          return new Response(newContent, { status: 200 });
        };

      // 1. Missing SHA256SUMS asset -> fail closed
      await assert.rejects(
        () =>
          runBmfUpdate({
            executablePath: binPath,
            currentVersion: '2.36.2',
            platform: 'linux',
            arch: 'x64',
            fetchFn: makeFetch('', false),
          }),
        /missing required 'SHA256SUMS'/,
      );

      // 2. Checksum mismatch -> fail closed, binary untouched
      await assert.rejects(
        () =>
          runBmfUpdate({
            executablePath: binPath,
            currentVersion: '2.36.2',
            platform: 'linux',
            arch: 'x64',
            fetchFn: makeFetch(`${badSha}  ${assetName}\n`),
          }),
        /SHA-256 checksum mismatch/,
      );
      assert.deepEqual(await fs.readFile(binPath), originalContent);

      // 3. Valid checksum -> atomic replace, mode 0755, zero leftover temp files, zero Authorization header sent on download
      seenDownloadAuthHeaders.length = 0;
      const okReport = await runBmfUpdate({
        executablePath: binPath,
        currentVersion: '2.36.2',
        platform: 'linux',
        arch: 'x64',
        env: { GITHUB_TOKEN: 'test_no_forward' },
        fetchFn: makeFetch(`${goodSha}  ${assetName}\n`),
      });
      assert.equal(okReport.method, 'standalone');
      assert.equal(okReport.updated, true);
      assert.equal(okReport.sha256, goodSha);
      assert.deepEqual(seenDownloadAuthHeaders, [null, null]);
      assert.deepEqual(await fs.readFile(binPath), newContent);
      const stat = await fs.stat(binPath);
      assert.equal(stat.mode & 0o777, 0o755);
      const files = await fs.readdir(tmpDir);
      assert.deepEqual(files, ['bmf']);

      // 4. Rejects non-HTTPS and untrusted download hosts fail-closed
      assert.throws(
        () => assertTrustedGithubDownloadUrl('http://github.com/badmachines/bmf/releases/download/v2.37.0/bmf-linux-x64'),
        /non-HTTPS/,
      );
      assert.throws(
        () => assertTrustedGithubDownloadUrl('https://user:pass@github.com/badmachines/bmf/releases/download/v2.37.0/bmf-linux-x64'),
        /embedded credentials/,
      );
      let evilContacted = false;
      await assert.rejects(
        () =>
          runBmfUpdate({
            executablePath: binPath,
            currentVersion: '2.36.2',
            platform: 'linux',
            arch: 'x64',
            env: { GITHUB_TOKEN: 'test_no_forward' },
            fetchFn: async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
              const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
              if (url.includes('evil.example.com')) {
                evilContacted = true;
              }
              return makeFetch(`${goodSha}  ${assetName}\n`, true, 'https://evil.example.com/releases')(input, init);
            },
          }),
        /untrusted release download host 'evil\.example\.com'/,
      );
      assert.equal(evilContacted, false);
    });
  });

  it('scrubs GITHUB_TOKEN from git subprocess failure errors and update CLI failure output', async () => {
    const secret = 'ghp_secret_update_token_123456';
    await withTempDir(async (tmpDir) => {
      await fs.mkdir(path.join(tmpDir, '.git'), { recursive: true });
      const entryPath = path.join(tmpDir, 'dist', 'src', 'cli', 'factory-cli.js');
      await fs.mkdir(path.dirname(entryPath), { recursive: true });
      await fs.writeFile(entryPath, '// bin\n');

      await assert.rejects(
        () =>
          runBmfUpdate({
            executablePath: entryPath,
            currentVersion: '2.36.2',
            env: { GITHUB_TOKEN: secret },
            runner: async (opts): Promise<RunProcessResult> => {
              if (opts.argv.includes('fetch')) {
                return {
                  exitCode: 128,
                  exitSignal: null,
                  stdout: '',
                  stderr: `fatal: auth failed with ${secret}`,
                  durationMs: 1,
                };
              }
              return makeOkResult('');
            },
          }),
        (err: Error): boolean => {
          assert.equal(err.message.includes(secret), false);
          assert.ok(err.message.includes('<redacted>'));
          return true;
        },
      );
    });

    let out = '';
    const code = await runFactoryCli(['update', '--check'], {
      env: { GITHUB_TOKEN: secret },
      updateExecutablePath: '/usr/local/bin/bmf',
      updateCurrentVersion: '2.36.2',
      isTty: false,
      fetchFn: async (): Promise<Response> =>
        new Response(`unauthorized token=${secret}`, { status: 401 }),
      writeStdout: (chunk): void => {
        out += chunk;
      },
      writeStderr: (): void => undefined,
    });
    assert.equal(code, 1);
    assert.equal(out.includes(secret), false);
    assert.ok(out.includes('Next: bmf update --check'));
  });

  it('resolves Bun compiled virtual /$bunfs/ and ~BUN paths to process.execPath', () => {
    const linuxResolved = detectBmfInstallMethod(
      '/$bunfs/root/bmf-linux-x64',
      noGit,
      '/home/dev/.local/bin/bmf',
    );
    assert.equal(linuxResolved.method, 'standalone');
    assert.equal(linuxResolved.executablePath, '/home/dev/.local/bin/bmf');

    const windowsResolved = detectBmfInstallMethod(
      'B:\\~BUN\\root\\bmf-win32-x64.exe',
      noGit,
      '/home/dev/.local/bin/bmf',
    );
    assert.equal(windowsResolved.method, 'standalone');
    assert.equal(windowsResolved.executablePath, '/home/dev/.local/bin/bmf');
  });
});
