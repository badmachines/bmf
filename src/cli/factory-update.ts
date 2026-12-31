/**
 * @fileoverview Generic, self-contained `bmf update` implementation.
 *
 * Auto-detects install method from `fs.realpathSync(process.argv[1])`:
 *   1. Homebrew (`/Cellar/bmf/`)
 *   2. Git source checkout (`.git` at package root; fails fast if dirty)
 *   3. Global package manager (`node_modules/@badmachines/bmf`: `bun` or `npm`)
 *   4. Standalone binary (GitHub Release asset + strict `SHA256SUMS` verification
 *      and atomic mode-`0755` rename)
 */

import crypto from 'node:crypto';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';

import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { z } from 'zod';

import {
  buildScrubbedEnv,
  runProcess,
  SAFE_GIT_ARGS,
  type RunProcessOptions,
  type RunProcessResult,
} from '../adapters/process.js';
import { BMF_PACKAGE_VERSION } from '../version.js';
import { PermanentFactoryError } from '../domain/errors.js';
import { repoSlugSchema } from '../domain/schemas.js';

/** Default GitHub repository used for `bmf update` releases and tags. */
export const DEFAULT_UPDATE_REPO = 'badmachines/bmf';

/** Bounded HTTP timeout for GitHub Release metadata and asset downloads. */
export const UPDATE_FETCH_TIMEOUT_MS = 30_000;

const UPDATE_PROCESS_TIMEOUT_MS = 180_000;
const SEMVER_TAG_RE = /^v?(\d+)\.(\d+)\.(\d+)$/;

/** Detected installation method for the running `bmf` binary. */
export type BmfInstallMethod = 'homebrew' | 'git' | 'global_bun' | 'global_npm' | 'standalone';

/** Resolved installation metadata for the running `bmf` executable. */
export interface DetectedBmfInstall {
  readonly method: BmfInstallMethod;
  readonly executablePath: string;
  readonly packageRoot?: string;
}

/** Injectable subprocess runner for deterministic unit testing. */
export type UpdateProcessRunner = (options: RunProcessOptions) => Promise<RunProcessResult>;

/** Options accepted by `runBmfUpdate`. */
export interface BmfUpdateOptions {
  readonly checkOnly?: boolean;
  readonly targetVersion?: string;
  readonly repo?: string;
  readonly currentVersion?: string;
  readonly executablePath?: string;
  readonly platform?: NodeJS.Platform;
  readonly arch?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly fetchFn?: FetchLike;
  readonly runner?: UpdateProcessRunner;
  readonly timeoutMs?: number;
}

/** Structured result returned by `runBmfUpdate`. */
export interface BmfUpdateReport {
  readonly ok: true;
  readonly method: BmfInstallMethod;
  readonly repo: string;
  readonly currentVersion: string;
  readonly latestVersion: string;
  readonly updateAvailable: boolean;
  readonly updated: boolean;
  readonly checkOnly: boolean;
  readonly executablePath: string;
  readonly command?: string;
  readonly assetName?: string;
  readonly sha256?: string;
  readonly message: string;
}

const ALLOWED_GITHUB_DOWNLOAD_HOSTS: ReadonlySet<string> = new Set([
  'github.com',
  'api.github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]);

/**
 * Validates that a release asset download URL uses HTTPS on an allowlisted GitHub
 * host with no embedded userinfo. Fails closed on `http:` or untrusted hosts.
 */
export function assertTrustedGithubDownloadUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new PermanentFactoryError(`Invalid release asset download URL '${rawUrl}'`);
  }
  if (parsed.protocol !== 'https:') {
    throw new PermanentFactoryError(
      `Refusing insecure non-HTTPS release download URL '${rawUrl}'`,
    );
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new PermanentFactoryError(
      `Refusing release download URL containing embedded credentials`,
    );
  }
  if (!ALLOWED_GITHUB_DOWNLOAD_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new PermanentFactoryError(
      `Refusing untrusted release download host '${parsed.hostname}'`,
    );
  }
  return parsed.toString();
}

const githubReleaseAssetSchema = z.object({
  name: z.string().min(1),
  browser_download_url: z.string().min(1),
});

const githubReleaseSchema = z.object({
  tag_name: z.string().min(1),
  assets: z.array(githubReleaseAssetSchema).default([]),
});

interface ParsedSemver {
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
  readonly tag: string;
}

function parseSemverTag(raw: string): ParsedSemver | null {
  const match = SEMVER_TAG_RE.exec(raw.trim());
  if (match === null) {
    return null;
  }
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }
  return { major, minor, patch, tag: `v${major}.${minor}.${patch}` };
}

function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) {
    return a.major - b.major;
  }
  if (a.minor !== b.minor) {
    return a.minor - b.minor;
  }
  return a.patch - b.patch;
}

function normalizeTagVersion(raw: string): string {
  const parsed = parseSemverTag(raw);
  if (parsed === null) {
    throw new PermanentFactoryError(
      `Invalid version '${raw}': expected semver tag like 'v2.37.0'`,
    );
  }
  return parsed.tag;
}

function resolveRealExecutablePath(rawPath: string | undefined): string {
  const candidate = rawPath ?? process.argv[1];
  if (candidate === undefined || candidate.trim().length === 0) {
    throw new PermanentFactoryError('Cannot determine running bmf executable path');
  }
  try {
    return fsSync.realpathSync(candidate);
  } catch {
    return path.resolve(candidate);
  }
}

function findGitPackageRoot(
  startPath: string,
  existsSyncFn: (targetPath: string) => boolean,
): string | undefined {
  let current = path.dirname(startPath);
  for (let depth = 0; depth < 8; depth += 1) {
    if (existsSyncFn(path.join(current, '.git'))) {
      return current;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return undefined;
    }
    current = parent;
  }
  return undefined;
}

/**
 * Classifies how `bmf` was installed strictly from its realpath and filesystem layout.
 */
export function detectBmfInstallMethod(
  rawExecutablePath?: string,
  existsSyncFn: (targetPath: string) => boolean = fsSync.existsSync,
): DetectedBmfInstall {
  const executablePath = resolveRealExecutablePath(rawExecutablePath);
  const normalized = executablePath.replaceAll('\\', '/');

  if (normalized.includes('/Cellar/bmf/')) {
    return { method: 'homebrew', executablePath };
  }

  if (normalized.includes('/node_modules/@badmachines/bmf')) {
    const isBun =
      normalized.includes('/.bun/') ||
      normalized.includes('/bun/install/global/');
    return {
      method: isBun ? 'global_bun' : 'global_npm',
      executablePath,
    };
  }

  const gitRoot = findGitPackageRoot(executablePath, existsSyncFn);
  if (gitRoot !== undefined) {
    return { method: 'git', executablePath, packageRoot: gitRoot };
  }

  return { method: 'standalone', executablePath };
}

function buildGithubApiHeaders(
  env: Readonly<Record<string, string | undefined>>,
): Record<string, string> {
  const token = env['GITHUB_TOKEN']?.trim() || env['GH_TOKEN']?.trim();
  return {
    Accept: 'application/vnd.github+json',
    'User-Agent': `bmf/${BMF_PACKAGE_VERSION}`,
    ...(token === undefined || token.length === 0 ? {} : { Authorization: `Bearer ${token}` }),
  };
}

function buildGithubDownloadHeaders(): Record<string, string> {
  return {
    Accept: 'application/octet-stream',
    'User-Agent': `bmf/${BMF_PACKAGE_VERSION}`,
  };
}

function formatUpdateSubprocessError(
  label: string,
  res: RunProcessResult,
  env: Readonly<Record<string, string | undefined>>,
): string {
  const detail = res.stderr.trim() || res.stdout.trim();
  return scrubTokenFromText(
    `${label} (exit ${res.exitCode})${detail.length > 0 ? `: ${detail}` : ''}`,
    env,
  );
}

function scrubTokenFromText(
  text: string,
  env: Readonly<Record<string, string | undefined>>,
): string {
  let out = text;
  for (const key of ['GITHUB_TOKEN', 'GH_TOKEN'] as const) {
    const value = env[key]?.trim();
    if (value !== undefined && value.length >= 4) {
      out = out.replaceAll(value, '<redacted>');
    }
  }
  return out;
}

/** Parses a `SHA256SUMS` file and returns the expected lowercase hex digest for `assetName`. */
export function parseSha256Sums(content: string, assetName: string): string | null {
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0 || line.startsWith('#')) {
      continue;
    }
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (match === null) {
      continue;
    }
    const digest = match[1];
    const file = match[2];
    if (digest !== undefined && file !== undefined && path.basename(file.trim()) === assetName) {
      return digest.toLowerCase();
    }
  }
  return null;
}

async function fetchGithubRelease(params: {
  readonly repo: string;
  readonly targetTag?: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly fetchFn: FetchLike;
  readonly timeoutMs: number;
}): Promise<z.infer<typeof githubReleaseSchema>> {
  const endpoint =
    params.targetTag === undefined
      ? `https://api.github.com/repos/${params.repo}/releases/latest`
      : `https://api.github.com/repos/${params.repo}/releases/tags/${encodeURIComponent(params.targetTag)}`;

  const response = await params.fetchFn(endpoint, {
    method: 'GET',
    headers: buildGithubApiHeaders(params.env),
    redirect: 'error',
    signal: AbortSignal.timeout(params.timeoutMs),
  });

  if (!response.ok) {
    const detail = scrubTokenFromText(
      await response.text().catch((): string => ''),
      params.env,
    );
    throw new PermanentFactoryError(
      `Failed to fetch release metadata from ${params.repo} (HTTP ${response.status})${detail.length > 0 ? `: ${detail.slice(0, 200)}` : ''}`,
    );
  }

  let body: unknown;
  try {
    body = await response.json();
  } catch (err: unknown) {
    throw new PermanentFactoryError(
      `Invalid JSON from GitHub Releases API for ${params.repo}`,
      { cause: err },
    );
  }

  const parsed = githubReleaseSchema.safeParse(body);
  if (!parsed.success) {
    throw new PermanentFactoryError(
      `Unexpected release schema from ${params.repo}: ${parsed.error.issues.map((i): string => i.message).join('; ')}`,
    );
  }
  return parsed.data;
}

function buildStandaloneAssetName(platform: NodeJS.Platform, arch: string): string {
  const ext = platform === 'win32' ? '.exe' : '';
  return `bmf-${platform}-${arch}${ext}`;
}

function isNewerVersion(currentTag: string, latestTag: string): boolean {
  const current = parseSemverTag(currentTag);
  const latest = parseSemverTag(latestTag);
  if (current === null || latest === null) {
    return currentTag !== latestTag;
  }
  return compareSemver(latest, current) > 0;
}

function selectHighestSemverTag(stdout: string): string | null {
  let best: ParsedSemver | null = null;
  for (const rawLine of stdout.split(/\r?\n/)) {
    const parsed = parseSemverTag(rawLine.trim());
    if (parsed !== null && (best === null || compareSemver(parsed, best) > 0)) {
      best = parsed;
    }
  }
  return best?.tag ?? null;
}

/**
 * Checks for or installs a `bmf` update using the auto-detected install method.
 * Fails closed on dirty git checkouts, missing checksums, checksum mismatches, or HTTP errors.
 */
export async function runBmfUpdate(options: BmfUpdateOptions = {}): Promise<BmfUpdateReport> {
  const env = options.env ?? process.env;
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const runner: UpdateProcessRunner = options.runner ?? runProcess;
  const timeoutMs = options.timeoutMs ?? UPDATE_FETCH_TIMEOUT_MS;
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;
  const checkOnly = options.checkOnly === true;

  const rawRepo = (options.repo ?? DEFAULT_UPDATE_REPO).trim().toLowerCase();
  const parsedRepo = repoSlugSchema.safeParse(rawRepo);
  if (!parsedRepo.success) {
    throw new PermanentFactoryError(
      `Invalid '--repo' value '${options.repo ?? ''}': expected 'owner/repo'`,
    );
  }
  const repo = parsedRepo.data;

  const currentTag = normalizeTagVersion(options.currentVersion ?? BMF_PACKAGE_VERSION);
  const requestedTag =
    options.targetVersion === undefined ? undefined : normalizeTagVersion(options.targetVersion);
  const install = detectBmfInstallMethod(options.executablePath);

  if (install.method === 'homebrew') {
    const command = 'brew upgrade badmachines/bmf/bmf';
    const release = await fetchGithubRelease({
      repo,
      ...(requestedTag === undefined ? {} : { targetTag: requestedTag }),
      env,
      fetchFn,
      timeoutMs,
    });
    const latestTag = normalizeTagVersion(release.tag_name);
    const updateAvailable =
      requestedTag !== undefined ? currentTag !== latestTag : isNewerVersion(currentTag, latestTag);

    if (checkOnly || !updateAvailable) {
      return {
        ok: true,
        method: 'homebrew',
        repo,
        currentVersion: currentTag,
        latestVersion: latestTag,
        updateAvailable,
        updated: false,
        checkOnly,
        executablePath: install.executablePath,
        command,
        message: updateAvailable
          ? `Run '${command}' to update bmf ${currentTag} → ${latestTag}`
          : `bmf ${currentTag} is up to date`,
      };
    }

    const res = await runner({
      bin: 'brew',
      argv: ['upgrade', 'badmachines/bmf/bmf'],
      cwd: path.dirname(install.executablePath),
      env: buildScrubbedEnv(env),
      timeoutMs: UPDATE_PROCESS_TIMEOUT_MS,
    });
    if (res.exitCode !== 0) {
      throw new PermanentFactoryError(
        formatUpdateSubprocessError('Homebrew upgrade failed', res, env),
      );
    }

    return {
      ok: true,
      method: 'homebrew',
      repo,
      currentVersion: currentTag,
      latestVersion: latestTag,
      updateAvailable: true,
      updated: true,
      checkOnly: false,
      executablePath: install.executablePath,
      command,
      message: `Updated bmf ${currentTag} → ${latestTag} via Homebrew`,
    };
  }

  if (install.method === 'global_bun' || install.method === 'global_npm') {
    const release = await fetchGithubRelease({
      repo,
      ...(requestedTag === undefined ? {} : { targetTag: requestedTag }),
      env,
      fetchFn,
      timeoutMs,
    });
    const latestTag = normalizeTagVersion(release.tag_name);
    const versionNoV = latestTag.slice(1);
    const updateAvailable =
      requestedTag !== undefined ? currentTag !== latestTag : isNewerVersion(currentTag, latestTag);
    const bin = install.method === 'global_bun' ? 'bun' : 'npm';
    const argv =
      install.method === 'global_bun'
        ? ['add', '-g', `@badmachines/bmf@${versionNoV}`]
        : ['install', '-g', `@badmachines/bmf@${versionNoV}`];
    const command = `${bin} ${argv.join(' ')}`;

    if (checkOnly || !updateAvailable) {
      return {
        ok: true,
        method: install.method,
        repo,
        currentVersion: currentTag,
        latestVersion: latestTag,
        updateAvailable,
        updated: false,
        checkOnly,
        executablePath: install.executablePath,
        command,
        message: updateAvailable
          ? `Run '${command}' to update bmf ${currentTag} → ${latestTag}`
          : `bmf ${currentTag} is up to date`,
      };
    }

    const res = await runner({
      bin,
      argv,
      cwd: path.dirname(install.executablePath),
      env: buildScrubbedEnv(env),
      timeoutMs: UPDATE_PROCESS_TIMEOUT_MS,
    });
    if (res.exitCode !== 0) {
      throw new PermanentFactoryError(
        formatUpdateSubprocessError('Global update failed', res, env),
      );
    }

    return {
      ok: true,
      method: install.method,
      repo,
      currentVersion: currentTag,
      latestVersion: latestTag,
      updateAvailable: true,
      updated: true,
      checkOnly: false,
      executablePath: install.executablePath,
      command,
      message: `Updated bmf ${currentTag} → ${latestTag} via ${bin}`,
    };
  }

  if (install.method === 'git') {
    const packageRoot = install.packageRoot;
    if (packageRoot === undefined) {
      throw new PermanentFactoryError('Unable to locate git package root for bmf checkout');
    }
    const gitEnv = buildScrubbedEnv(env);

    const statusRes = await runner({
      bin: 'git',
      argv: [...SAFE_GIT_ARGS, 'status', '--porcelain'],
      cwd: packageRoot,
      env: gitEnv,
      timeoutMs: UPDATE_FETCH_TIMEOUT_MS,
    });
    if (statusRes.exitCode !== 0) {
      throw new PermanentFactoryError(
        formatUpdateSubprocessError(`Failed to inspect git status in ${packageRoot}`, statusRes, env),
      );
    }
    if (!checkOnly && statusRes.stdout.trim().length > 0) {
      throw new PermanentFactoryError(
        `Refusing to update dirty git checkout at ${packageRoot}. Commit or stash your changes first.`,
      );
    }

    const fetchRes = await runner({
      bin: 'git',
      argv: [...SAFE_GIT_ARGS, 'fetch', 'origin', '--tags'],
      cwd: packageRoot,
      env: gitEnv,
      timeoutMs: UPDATE_PROCESS_TIMEOUT_MS,
    });
    if (fetchRes.exitCode !== 0) {
      throw new PermanentFactoryError(
        formatUpdateSubprocessError(
          `Failed to fetch tags from origin in ${packageRoot}`,
          fetchRes,
          env,
        ),
      );
    }

    let latestTag = requestedTag;
    if (latestTag === undefined) {
      const tagsRes = await runner({
        bin: 'git',
        argv: [...SAFE_GIT_ARGS, 'tag', '--list', 'v*.*.*'],
        cwd: packageRoot,
        env: gitEnv,
        timeoutMs: UPDATE_FETCH_TIMEOUT_MS,
      });
      if (tagsRes.exitCode !== 0) {
        throw new PermanentFactoryError(
          formatUpdateSubprocessError(`Failed to list git tags in ${packageRoot}`, tagsRes, env),
        );
      }
      latestTag = selectHighestSemverTag(tagsRes.stdout) ?? undefined;
      if (latestTag === undefined) {
        throw new PermanentFactoryError(`No semver v*.*.* tags found in ${packageRoot}`);
      }
    }

    const updateAvailable =
      requestedTag !== undefined ? currentTag !== latestTag : isNewerVersion(currentTag, latestTag);
    const command = `git checkout ${latestTag} && bun install --frozen-lockfile && bun run build`;

    if (checkOnly || !updateAvailable) {
      return {
        ok: true,
        method: 'git',
        repo,
        currentVersion: currentTag,
        latestVersion: latestTag,
        updateAvailable,
        updated: false,
        checkOnly,
        executablePath: install.executablePath,
        command,
        message: updateAvailable
          ? `Update available: bmf ${currentTag} → ${latestTag} (${packageRoot})`
          : `bmf ${currentTag} is up to date`,
      };
    }

    const checkoutRes = await runner({
      bin: 'git',
      argv: [...SAFE_GIT_ARGS, 'checkout', latestTag],
      cwd: packageRoot,
      env: gitEnv,
      timeoutMs: UPDATE_FETCH_TIMEOUT_MS,
    });
    if (checkoutRes.exitCode !== 0) {
      throw new PermanentFactoryError(
        formatUpdateSubprocessError(
          `Failed to checkout ${latestTag} in ${packageRoot}`,
          checkoutRes,
          env,
        ),
      );
    }

    const installRes = await runner({
      bin: 'bun',
      argv: ['install', '--frozen-lockfile'],
      cwd: packageRoot,
      env: gitEnv,
      timeoutMs: UPDATE_PROCESS_TIMEOUT_MS,
    });
    if (installRes.exitCode !== 0) {
      throw new PermanentFactoryError(
        formatUpdateSubprocessError('bun install --frozen-lockfile failed', installRes, env),
      );
    }

    const buildRes = await runner({
      bin: 'bun',
      argv: ['run', 'build'],
      cwd: packageRoot,
      env: gitEnv,
      timeoutMs: UPDATE_PROCESS_TIMEOUT_MS,
    });
    if (buildRes.exitCode !== 0) {
      throw new PermanentFactoryError(
        formatUpdateSubprocessError('bun run build failed', buildRes, env),
      );
    }

    return {
      ok: true,
      method: 'git',
      repo,
      currentVersion: currentTag,
      latestVersion: latestTag,
      updateAvailable: true,
      updated: true,
      checkOnly: false,
      executablePath: install.executablePath,
      command,
      message: `Updated bmf ${currentTag} → ${latestTag} from git source checkout`,
    };
  }

  // Standalone binary path: fetch asset + SHA256SUMS, verify strictly, atomic rename at mode 0755.
  const assetName = buildStandaloneAssetName(platform, arch);
  const release = await fetchGithubRelease({
    repo,
    ...(requestedTag === undefined ? {} : { targetTag: requestedTag }),
    env,
    fetchFn,
    timeoutMs,
  });
  const latestTag = normalizeTagVersion(release.tag_name);
  const updateAvailable =
    requestedTag !== undefined ? currentTag !== latestTag : isNewerVersion(currentTag, latestTag);

  if (checkOnly || !updateAvailable) {
    return {
      ok: true,
      method: 'standalone',
      repo,
      currentVersion: currentTag,
      latestVersion: latestTag,
      updateAvailable,
      updated: false,
      checkOnly,
      executablePath: install.executablePath,
      assetName,
      message: updateAvailable
        ? `Update available: bmf ${currentTag} → ${latestTag} (${assetName})`
        : `bmf ${currentTag} is up to date`,
    };
  }

  const binaryAsset = release.assets.find((asset): boolean => asset.name === assetName);
  if (binaryAsset === undefined) {
    throw new PermanentFactoryError(
      `Release ${latestTag} in ${repo} is missing standalone binary asset '${assetName}'`,
    );
  }
  const sumsAsset = release.assets.find((asset): boolean => asset.name === 'SHA256SUMS');
  if (sumsAsset === undefined) {
    throw new PermanentFactoryError(
      `Release ${latestTag} in ${repo} is missing required 'SHA256SUMS' checksum file`,
    );
  }

  const sumsUrl = assertTrustedGithubDownloadUrl(sumsAsset.browser_download_url);
  const binaryUrl = assertTrustedGithubDownloadUrl(binaryAsset.browser_download_url);

  // Never send Authorization/GITHUB_TOKEN to asset download URLs (public GitHub releases
  // require no auth, and stripping Authorization prevents any credential leak across CDN redirects).
  const downloadHeaders = buildGithubDownloadHeaders();
  const sumsResponse = await fetchFn(sumsUrl, {
    method: 'GET',
    headers: downloadHeaders,
    redirect: 'follow',
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!sumsResponse.ok) {
    throw new PermanentFactoryError(
      `Failed to download SHA256SUMS for ${latestTag} (HTTP ${sumsResponse.status})`,
    );
  }
  const sumsText = await sumsResponse.text();
  const expectedSha256 = parseSha256Sums(sumsText, assetName);
  if (expectedSha256 === null) {
    throw new PermanentFactoryError(
      `SHA256SUMS for ${latestTag} does not contain a checksum entry for '${assetName}'`,
    );
  }

  const binResponse = await fetchFn(binaryUrl, {
    method: 'GET',
    headers: downloadHeaders,
    redirect: 'follow',
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!binResponse.ok) {
    throw new PermanentFactoryError(
      `Failed to download ${assetName} for ${latestTag} (HTTP ${binResponse.status})`,
    );
  }
  const binaryBytes = Buffer.from(await binResponse.arrayBuffer());
  const actualSha256 = crypto.createHash('sha256').update(binaryBytes).digest('hex');
  if (actualSha256 !== expectedSha256) {
    throw new PermanentFactoryError(
      `SHA-256 checksum mismatch for '${assetName}': expected ${expectedSha256}, got ${actualSha256}`,
    );
  }

  const tempPath = path.join(
    path.dirname(install.executablePath),
    `.${path.basename(install.executablePath)}.update-${process.pid}-${crypto.randomBytes(6).toString('hex')}`,
  );
  try {
    const handle = await fs.open(tempPath, 'wx', 0o755);
    try {
      await handle.writeFile(binaryBytes);
      await handle.chmod(0o755);
    } finally {
      await handle.close();
    }
    await fs.rename(tempPath, install.executablePath);
  } catch (err: unknown) {
    await fs.unlink(tempPath).catch((): void => undefined);
    throw new PermanentFactoryError(
      `Failed to atomically install updated binary at ${install.executablePath}: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }

  return {
    ok: true,
    method: 'standalone',
    repo,
    currentVersion: currentTag,
    latestVersion: latestTag,
    updateAvailable: true,
    updated: true,
    checkOnly: false,
    executablePath: install.executablePath,
    assetName,
    sha256: actualSha256,
    message: `Updated bmf ${currentTag} → ${latestTag}`,
  };
}
