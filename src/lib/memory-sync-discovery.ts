/**
 * @fileoverview Multi-harness local transcript directory discovery and Git remote
 * `owner/repo` inference for zero-config `badmachines-worker memory sync`.
 */

import fs from 'node:fs/promises';
import path from 'node:path';

import { buildScrubbedEnv, runProcess, SAFE_GIT_ARGS } from '../adapters/process.js';
import {
  resolveGitTopLevel,
  type TranscriptFormat,
} from '../adapters/session-harvester.js';
import { repoSlugSchema } from '../domain/schemas.js';

const GIT_REMOTE_TIMEOUT_MS = 3_000;

/** Existing local transcript directory paired with its expected harness format. */
export interface DiscoveredHarnessDir {
  readonly harness: TranscriptFormat;
  readonly dirPath: string;
}

/** Injectable Git command runner for deterministic unit testing of repo inference. */
export interface ResolveRepoFromGitCwdOptions {
  readonly execGit?: (args: readonly string[]) => Promise<string | null>;
}

interface HarnessCandidate {
  readonly harness: TranscriptFormat;
  readonly dirPath: string;
}

function buildDefaultHarnessCandidates(
  homeDir: string,
  platform: NodeJS.Platform,
): readonly HarnessCandidate[] {
  const candidates: HarnessCandidate[] = [
    { harness: 'claude-code', dirPath: path.join(homeDir, '.claude', 'projects') },
    { harness: 'codex', dirPath: path.join(homeDir, '.codex', 'sessions') },
    { harness: 'gemini-cli', dirPath: path.join(homeDir, '.gemini', 'tmp') },
    { harness: 'opencode', dirPath: path.join(homeDir, '.local', 'share', 'opencode') },
    { harness: 'cursor', dirPath: path.join(homeDir, '.cursor', 'projects') },
  ];

  if (platform === 'darwin') {
    candidates.push({
      harness: 'cursor',
      dirPath: path.join(
        homeDir,
        'Library',
        'Application Support',
        'Cursor',
        'User',
        'workspaceStorage',
      ),
    });
  } else {
    candidates.push({
      harness: 'cursor',
      dirPath: path.join(homeDir, '.config', 'Cursor', 'User', 'workspaceStorage'),
    });
  }

  candidates.push(
    { harness: 'antigravity', dirPath: path.join(homeDir, '.gemini', 'antigravity', 'brain') },
    {
      harness: 'antigravity',
      dirPath: path.join(homeDir, '.gemini', 'antigravity-cli', 'brain'),
    },
  );

  return candidates;
}

async function isAccessibleDirectory(dirPath: string): Promise<boolean> {
  try {
    const stat = await fs.stat(dirPath);
    return stat.isDirectory();
  } catch {
    return false;
  }
}

/**
 * Probes standard local directories for Claude Code, Codex, Gemini CLI, OpenCode,
 * Cursor, and Antigravity, returning only existing directories in deterministic order.
 */
export async function discoverDefaultHarnessDirectories(
  homeDir: string,
  platform: NodeJS.Platform = process.platform,
): Promise<readonly DiscoveredHarnessDir[]> {
  const candidates = buildDefaultHarnessCandidates(homeDir, platform);
  const discovered: DiscoveredHarnessDir[] = [];
  const seen = new Set<string>();

  for (const candidate of candidates) {
    const resolved = path.resolve(candidate.dirPath);
    if (seen.has(resolved)) {
      continue;
    }
    if (await isAccessibleDirectory(resolved)) {
      seen.add(resolved);
      discovered.push({ harness: candidate.harness, dirPath: resolved });
    }
  }

  return discovered;
}

/** Classification of a parsed Git remote URL for attribution and skip diagnostics. */
export type GitRemoteClassification =
  | { readonly kind: 'github'; readonly repo: string }
  | { readonly kind: 'non_github'; readonly host: string }
  | { readonly kind: 'invalid' };

/** Detailed outcome of resolving a GitHub `owner/repo` slug from a local `cwd`. */
export type GitCwdRepoResolution =
  | { readonly kind: 'github'; readonly repo: string }
  | { readonly kind: 'non_github_remote'; readonly host: string }
  | { readonly kind: 'local_git_no_remote' }
  | { readonly kind: 'not_git_repo' }
  | { readonly kind: 'missing_dir' };

function isGithubHostname(rawHost: string): boolean {
  const normalized = rawHost.trim().toLowerCase();
  return normalized === 'github.com' || normalized === 'www.github.com';
}

function normalizeCandidateRepoSlug(rawPath: string): string | null {
  const cleaned = rawPath
    .trim()
    .replace(/^\/+/, '')
    .replace(/\/+$/, '')
    .replace(/\.git$/i, '');
  const segments = cleaned.split('/').filter((segment) => segment.length > 0);
  if (segments.length < 2) {
    return null;
  }
  const owner = segments[segments.length - 2];
  const repo = segments[segments.length - 1];
  if (owner === undefined || repo === undefined) {
    return null;
  }
  const candidate = `${owner}/${repo}`.toLowerCase();
  const parsed = repoSlugSchema.safeParse(candidate);
  return parsed.success ? parsed.data : null;
}

/**
 * Classifies an SSH (`git@host:owner/repo.git`, `ssh://git@host/owner/repo.git`) or
 * HTTP(S)/git (`https://user:pass@host/owner/repo.git`) remote URL as a GitHub repo slug,
 * a non-GitHub remote host (e.g. GitLab/Bitbucket/self-hosted), or invalid.
 */
export function classifyGitRemoteUrl(rawUrl: string): GitRemoteClassification {
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0) {
    return { kind: 'invalid' };
  }

  // SCP-style SSH remote: git@github.com:owner/repo.git
  const scpMatch = /^[A-Za-z0-9._-]+@([A-Za-z0-9.-]+):(.+)$/.exec(trimmed);
  if (scpMatch !== null && scpMatch[1] !== undefined && scpMatch[2] !== undefined) {
    const host = scpMatch[1].trim().toLowerCase();
    if (!isGithubHostname(host)) {
      return { kind: 'non_github', host };
    }
    const slug = normalizeCandidateRepoSlug(scpMatch[2]);
    return slug === null ? { kind: 'invalid' } : { kind: 'github', repo: slug };
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(trimmed);
  } catch {
    return { kind: 'invalid' };
  }

  if (
    parsedUrl.protocol !== 'https:' &&
    parsedUrl.protocol !== 'http:' &&
    parsedUrl.protocol !== 'ssh:' &&
    parsedUrl.protocol !== 'git:'
  ) {
    return { kind: 'invalid' };
  }

  const host = parsedUrl.hostname.trim().toLowerCase();
  if (host.length === 0) {
    return { kind: 'invalid' };
  }
  if (!isGithubHostname(host)) {
    return { kind: 'non_github', host };
  }

  const slug = normalizeCandidateRepoSlug(parsedUrl.pathname);
  return slug === null ? { kind: 'invalid' } : { kind: 'github', repo: slug };
}

/**
 * Parses GitHub SSH (`git@github.com:owner/repo.git`, `ssh://git@github.com/owner/repo.git`)
 * and HTTP(S)/git (`https://user:pass@github.com/owner/repo.git`) remote URLs into a
 * normalized lowercase `owner/repo` slug, returning `null` for non-GitHub hosts or invalid URLs.
 */
export function parseGithubRepoSlugFromRemoteUrl(rawUrl: string): string | null {
  const classified = classifyGitRemoteUrl(rawUrl);
  return classified.kind === 'github' ? classified.repo : null;
}

async function defaultExecGit(args: readonly string[]): Promise<string | null> {
  try {
    const result = await runProcess({
      bin: 'git',
      argv: [...SAFE_GIT_ARGS, ...args],
      env: buildScrubbedEnv(),
      timeoutMs: GIT_REMOTE_TIMEOUT_MS,
      maxStdoutBytes: 64 * 1024,
    });
    if (result.exitCode !== 0) {
      return null;
    }
    const stdout = result.stdout.trim();
    return stdout.length > 0 ? stdout : null;
  } catch {
    return null;
  }
}

/**
 * Inspects a local session `cwd` and classifies why a GitHub `owner/repo` slug
 * resolved or failed (`missing_dir`, `not_git_repo`, `local_git_no_remote`, `non_github_remote`).
 */
export async function resolveGitCwdRepoDetail(
  cwd: string,
  options: ResolveRepoFromGitCwdOptions = {},
): Promise<GitCwdRepoResolution> {
  const trimmed = cwd.trim();
  if (trimmed.length === 0) {
    return { kind: 'missing_dir' };
  }
  const execGit = options.execGit ?? defaultExecGit;
  let gitRoot: string | undefined;
  if (options.execGit === undefined) {
    if (trimmed.includes('\0') || !(await isAccessibleDirectory(trimmed))) {
      return { kind: 'missing_dir' };
    }
    gitRoot = await resolveGitTopLevel(trimmed);
    if (gitRoot === undefined || gitRoot.length === 0) {
      return { kind: 'not_git_repo' };
    }
  } else {
    gitRoot = trimmed;
  }
  if (gitRoot.startsWith('-') || gitRoot.includes('\0')) {
    return { kind: 'not_git_repo' };
  }
  const remoteUrl = await execGit(['-C', gitRoot, 'config', '--get', 'remote.origin.url']);
  if (remoteUrl === null) {
    return { kind: 'local_git_no_remote' };
  }
  const classified = classifyGitRemoteUrl(remoteUrl);
  if (classified.kind === 'github') {
    return { kind: 'github', repo: classified.repo };
  }
  if (classified.kind === 'non_github') {
    return { kind: 'non_github_remote', host: classified.host };
  }
  return { kind: 'local_git_no_remote' };
}

/**
 * Resolves a normalized `owner/repo` slug from a local session `cwd` by inspecting
 * its Git repository's `remote.origin.url` without shell interpolation.
 */
export async function resolveRepoFromGitCwd(
  cwd: string,
  options: ResolveRepoFromGitCwdOptions = {},
): Promise<string | null> {
  const detail = await resolveGitCwdRepoDetail(cwd, options);
  return detail.kind === 'github' ? detail.repo : null;
}
