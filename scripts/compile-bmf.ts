/**
 * @fileoverview Compiles standalone `bmf` single-file executables via `bun build --compile`
 * with the current platform's `@betterleaks/sdk-<platform>-<arch>/betterleaks.node` addon
 * statically embedded via `with { type: 'file' }` so client-edge redaction runs natively with
 * zero external `gitleaks` dependency.
 */

import { spawnSync } from 'node:child_process';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

interface ParsedArgs {
  readonly outfile: string;
}

function parseArgs(argv: readonly string[]): ParsedArgs {
  let outfile = 'bmf';
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === undefined) {
      continue;
    }
    if (arg === '--outfile' || arg === '-o') {
      const next = argv[i + 1];
      if (next === undefined || next.trim().length === 0) {
        throw new Error(`Missing value after '${arg}'`);
      }
      outfile = next;
      i += 1;
    } else if (arg.startsWith('--outfile=')) {
      const value = arg.slice('--outfile='.length);
      if (value.trim().length === 0) {
        throw new Error('Empty value for --outfile=');
      }
      outfile = value;
    } else {
      throw new Error(`Unknown compile argument: '${arg}'`);
    }
  }
  return { outfile };
}

function readPackageVersion(packageJsonPath: string): string {
  const raw = fsSync.readFileSync(packageJsonPath, 'utf8');
  const parsed: unknown = JSON.parse(raw);
  if (typeof parsed !== 'object' || parsed === null || !('version' in parsed)) {
    throw new Error(`Package manifest at '${packageJsonPath}' is missing 'version'`);
  }
  const version = Reflect.get(parsed, 'version');
  if (typeof version !== 'string' || version.trim().length === 0) {
    throw new Error(`Package manifest at '${packageJsonPath}' has invalid 'version'`);
  }
  return version;
}

function main(): void {
  const { outfile } = parseArgs(process.argv.slice(2));
  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(scriptDir, '..');
  const platform = process.platform;
  const arch = process.arch;
  const sdkPkgName = `@betterleaks/sdk-${platform}-${arch}`;
  const sdkDir = path.join(repoRoot, 'node_modules', '@betterleaks', 'sdk');
  const platformPkgDir = path.join(repoRoot, 'node_modules', '@betterleaks', `sdk-${platform}-${arch}`);
  const addonPath = path.join(platformPkgDir, 'betterleaks.node');
  const platformPkgJson = path.join(platformPkgDir, 'package.json');
  const sdkPkgJson = path.join(sdkDir, 'package.json');

  if (!fsSync.existsSync(addonPath)) {
    throw new Error(
      `Missing native betterleaks addon at '${addonPath}'. Install optional dependencies for ${sdkPkgName}.`,
    );
  }
  if (!fsSync.existsSync(platformPkgJson)) {
    throw new Error(`Missing platform package manifest at '${platformPkgJson}'.`);
  }
  const sdkVersion = readPackageVersion(sdkPkgJson);
  const platformVersion = readPackageVersion(platformPkgJson);
  if (sdkVersion !== platformVersion) {
    throw new Error(
      `Version mismatch: @betterleaks/sdk is ${sdkVersion}, but ${sdkPkgName} is ${platformVersion}`,
    );
  }

  const nativeAdapterPath = path.join(repoRoot, 'src', 'adapters', 'betterleaks-native.ts');
  const cliEntryPath = path.join(repoRoot, 'src', 'cli', 'factory-cli.ts');
  const runnerEntryPath = path.join(repoRoot, 'src', 'cli', 'effect-cli-runner.ts');

  const tmpDir = fsSync.mkdtempSync(path.join(os.tmpdir(), 'bmf-compile-'));
  const registerPath = path.join(tmpDir, 'register-embedded-betterleaks.ts');
  const entryPath = path.join(tmpDir, 'bmf-compiled-entry.ts');
  const resolvedOutfile = path.resolve(outfile);

  try {
    const registerSource = [
      `import embeddedBetterleaksPath from ${JSON.stringify(addonPath)} with { type: 'file' };`,
      `import { registerEmbeddedBetterleaksAddon } from ${JSON.stringify(nativeAdapterPath)};`,
      '',
      'registerEmbeddedBetterleaksAddon({',
      '  embeddedPath: embeddedBetterleaksPath,',
      `  version: ${JSON.stringify(platformVersion)},`,
      `  platform: ${JSON.stringify(platform)},`,
      `  arch: ${JSON.stringify(arch)},`,
      '});',
      '',
      'export const embeddedBetterleaksRegistered = true;',
      '',
    ].join('\n');

    const entrySource = [
      "import { embeddedBetterleaksRegistered } from './register-embedded-betterleaks.ts';",
      `import { runFactoryCli } from ${JSON.stringify(cliEntryPath)};`,
      `import { scrubCliText } from ${JSON.stringify(runnerEntryPath)};`,
      '',
      'void embeddedBetterleaksRegistered;',
      '',
      'async function runCompiledMain(): Promise<void> {',
      '  const argv = process.argv.slice(2);',
      '  try {',
      '    process.exitCode = await runFactoryCli(argv);',
      '  } catch (err: unknown) {',
      '    const msg = err instanceof Error ? err.message : String(err);',
      '    process.stderr.write(`${scrubCliText(msg, argv)}\\n`);',
      '    process.exitCode = 1;',
      '  }',
      '}',
      '',
      'void runCompiledMain();',
      '',
    ].join('\n');

    fsSync.writeFileSync(registerPath, registerSource, 'utf8');
    fsSync.writeFileSync(entryPath, entrySource, 'utf8');

    const result = spawnSync(
      'bun',
      ['build', '--compile', entryPath, '--outfile', resolvedOutfile],
      {
        cwd: repoRoot,
        stdio: 'inherit',
      },
    );
    if (result.error !== undefined) {
      throw result.error;
    }
    if (result.status !== 0) {
      process.exitCode = result.status ?? 1;
    }
  } finally {
    fsSync.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();
