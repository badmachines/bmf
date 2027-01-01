/**
 * @fileoverview Unit tests for `bmf` root and group help formatting.
 * Verifies every registered subcommand is listed explicitly in `formatBmfRootHelp()`,
 * bare group commands (`auth`, `memory`, `platform`) print clean subcommand help
 * without Effect CLI's `--wizard` / `--log-level` noise, and leaf `--help` remains intact.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { formatBmfGroupHelp, formatBmfRootHelp, runFactoryCli } from '../src/cli/factory-cli.js';
import { BMF_PACKAGE_VERSION } from '../src/version.js';

const EXPECTED_EXPLICIT_SUBCOMMANDS: readonly string[] = [
  'review status',
  'review findings',
  'review submit',
  'tasks list',
  'tasks new',
  'tasks link',
  'memory ingest',
  'memory search',
  'memory reset',
  'auth login',
  'auth logout',
  'auth status',
  'platform health',
  'platform queues',
  'platform ops',
];

const EXPECTED_GROUP_SUBCOMMANDS: Readonly<Record<'auth' | 'memory' | 'platform', readonly string[]>> = {
  auth: ['login', 'logout', 'status'],
  memory: ['ingest', 'search', 'reset'],
  platform: ['health', 'queues', 'ops'],
};

async function captureCli(argv: readonly string[]): Promise<{
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}> {
  let stdout = '';
  let stderr = '';
  const code = await runFactoryCli(argv, {
    writeStdout: (text: string): void => {
      stdout += text;
    },
    writeStderr: (text: string): void => {
      stderr += text;
    },
    isTty: false,
  });
  return { code, stdout, stderr };
}

describe('bmf CLI help output', () => {
  it('lists every registered command and subcommand explicitly under Ship, Plan & Memory, and Setup & Ops', () => {
    const help = formatBmfRootHelp();

    assert.ok(help.includes('Ship\n'));
    assert.ok(help.includes('Plan & Memory\n'));
    assert.ok(help.includes('Setup & Ops\n'));

    for (const cmd of ['review', 'push', 'watch', 'tasks', 'connect', 'doctor', 'update']) {
      assert.ok(
        help.includes(`  ${cmd} `),
        `expected root help to include top-level command '${cmd}'`,
      );
    }

    for (const sub of EXPECTED_EXPLICIT_SUBCOMMANDS) {
      assert.ok(
        help.includes(`  ${sub} `),
        `expected root help to explicitly include '${sub}'`,
      );
    }

    for (const example of [
      'bmf auth login',
      'bmf connect',
      'bmf tasks',
      'bmf memory ingest',
      'bmf memory search "token refresh"',
      'bmf review',
      'bmf push',
      'bmf watch',
    ]) {
      assert.ok(help.includes(`  ${example}`), `expected Examples to include '${example}'`);
    }

    assert.ok(!help.includes('--wizard'));
    assert.ok(!help.includes('--log-level'));
  });

  it('serves clean root help for empty argv, --help, and -h', async () => {
    const expected = formatBmfRootHelp();
    for (const argv of [[], ['--help'], ['-h']] as const) {
      const result = await captureCli(argv);
      assert.equal(result.code, 0);
      assert.equal(result.stderr, '');
      assert.equal(result.stdout, expected);
    }
  });

  it('prints clean subcommand help without --wizard or --log-level noise for bare group commands', async () => {
    for (const group of ['auth', 'memory', 'platform'] as const) {
      const expected = formatBmfGroupHelp(group);
      for (const argv of [[group], [group, '--help'], [group, '-h']] as const) {
        const result = await captureCli(argv);
        assert.equal(result.code, 0);
        assert.equal(result.stderr, '');
        assert.equal(result.stdout, expected);
        assert.ok(result.stdout.includes('Usage:'));
        assert.ok(result.stdout.includes('Subcommands:'));
        assert.ok(result.stdout.includes(`Run 'bmf ${group} <subcommand> --help' for options.`));
        assert.ok(!result.stdout.includes('--wizard'));
        assert.ok(!result.stdout.includes('--log-level'));
        for (const sub of EXPECTED_GROUP_SUBCOMMANDS[group]) {
          assert.ok(
            result.stdout.includes(`  ${sub} `),
            `expected 'bmf ${group}' help to include subcommand '${sub}'`,
          );
        }
      }
    }
  });

  it('keeps leaf and default-action command --help routed through effect/cli', async () => {
    const ingestHelp = await captureCli(['memory', 'ingest', '--help']);
    assert.equal(ingestHelp.code, 0);
    assert.equal(ingestHelp.stderr, '');
    assert.ok(ingestHelp.stdout.includes('FLAGS'));
    assert.ok(ingestHelp.stdout.includes('--dry-run'));

    const reviewHelp = await captureCli(['review', '--help']);
    assert.equal(reviewHelp.code, 0);
    assert.equal(reviewHelp.stderr, '');
    assert.ok(reviewHelp.stdout.includes('SUBCOMMANDS'));
    assert.ok(reviewHelp.stdout.includes('status'));
    assert.ok(reviewHelp.stdout.includes('findings'));
    assert.ok(reviewHelp.stdout.includes('submit'));

    const tasksHelp = await captureCli(['tasks', '--help']);
    assert.equal(tasksHelp.code, 0);
    assert.equal(tasksHelp.stderr, '');
    assert.ok(tasksHelp.stdout.includes('SUBCOMMANDS'));
    assert.ok(tasksHelp.stdout.includes('list'));
    assert.ok(tasksHelp.stdout.includes('new'));
    assert.ok(tasksHelp.stdout.includes('link'));
  });

  it('reports package version matching package.json from BMF_PACKAGE_VERSION and --version', async () => {
    const repoPackageJsonPath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '..',
      '..',
      'package.json',
    );
    const parsed: unknown = JSON.parse(fs.readFileSync(repoPackageJsonPath, 'utf8'));
    assert.ok(typeof parsed === 'object' && parsed !== null && 'version' in parsed);
    const expectedVersion = parsed.version;
    assert.ok(typeof expectedVersion === 'string' && expectedVersion.length > 0);
    assert.equal(BMF_PACKAGE_VERSION, expectedVersion);

    const result = await captureCli(['--version']);
    assert.equal(result.code, 0);
    assert.equal(result.stderr, '');
    assert.ok(result.stdout.includes(expectedVersion));
  });
});
