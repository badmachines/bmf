/**
 * @fileoverview Zero-dependency workspace path normalization and protected-path confinement rules
 * shared across control-plane guards and sandboxed `factory-mcp` tool servers.
 */

const SENSITIVE_EXACT_BASENAMES: ReadonlySet<string> = new Set([
  '.npmrc',
  '.netrc',
  '.pgpass',
  '.pypirc',
  '.vault-token',
  '.htpasswd',
  '.dockercfg',
  'credentials.json',
  'application_default_credentials.json',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
  'id_ed25519_sk',
  'id_ecdsa_sk',
]);

const SENSITIVE_FILE_EXTENSIONS: readonly string[] = [
  '.pem',
  '.key',
  '.p12',
  '.pfx',
  '.kdbx',
  '.gpg',
  '.asc',
];

const SENSITIVE_NESTED_SUFFIXES: readonly string[] = [
  '.kube/config',
  '.docker/config.json',
  '.aws/credentials',
  '.gem/credentials',
];

const PROTECTED_AGENT_CONFIG_DIRS: ReadonlySet<string> = new Set([
  '.claude',
  '.codex',
  '.agents',
  '.cursor',
  '.pi',
]);

const PROTECTED_GIT_HOOK_DIRS: ReadonlySet<string> = new Set([
  '.githooks',
  '.husky',
]);

/**
 * Canonical workspace-relative paths unconditionally denied writes in sandbox runtimes (`srt` and
 * writable `bwrap`) to prevent tampering with VCS metadata, hooks, CI workflows, Factory/nbx
 * contracts, agent configs, and secrets.
 */
export const PROTECTED_SANDBOX_DENY_WRITE_REL_PATHS: readonly string[] = [
  '.git',
  '.git/hooks',
  '.git/config',
  '.jj',
  '.github/workflows',
  '.github/actions',
  '.githooks',
  '.husky',
  '.mcp.json',
  '.claude',
  '.codex',
  '.agents',
  '.cursor',
  '.pi',
  '.badmachines/factory.toml',
  '.badmachines/verify.json',
  '.nbx/config.toml',
  '.sops.yaml',
  '.env',
  'secrets',
];

const PROTECTED_LOCKFILE_BASENAMES: ReadonlySet<string> = new Set([
  'bun.lock',
  'bun.lockb',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'cargo.lock',
  'uv.lock',
  'poetry.lock',
  'go.sum',
]);

/** Normalizes a workspace-relative POSIX path for consistent comparisons. */
export function normalizeRepoPath(rawPath: string): string {
  const slashNormalized = rawPath.trim().replaceAll('\\', '/').replace(/\/{2,}/g, '/');
  if (slashNormalized.length === 0) {
    return '';
  }
  const isAbsolute = slashNormalized.startsWith('/');
  const hasTrailingSlash = slashNormalized.endsWith('/');
  const clean: string[] = [];
  for (const segment of slashNormalized.split('/')) {
    if (segment.length === 0 || segment === '.') {
      continue;
    }
    clean.push(segment);
  }
  if (isAbsolute) {
    if (clean.length === 0) {
      return '/';
    }
    return hasTrailingSlash ? `/${clean.join('/')}/` : `/${clean.join('/')}`;
  }
  if (clean.length === 0) {
    return !hasTrailingSlash && slashNormalized.length > 0 ? '.' : '';
  }
  return hasTrailingSlash ? `${clean.join('/')}/` : clean.join('/');
}

function splitCleanSegments(rawPath: string): {
  readonly normalized: string;
  readonly lower: string;
  readonly segments: readonly string[];
  readonly invalid: boolean;
} {
  const normalized = normalizeRepoPath(rawPath);
  if (normalized.length === 0 || normalized.startsWith('/')) {
    return { normalized, lower: normalized.toLowerCase(), segments: [], invalid: true };
  }
  const lower = normalized.toLowerCase();
  const segments = lower.split('/').filter((segment) => segment.length > 0);
  if (segments.length === 0 || segments.includes('..')) {
    return { normalized, lower, segments, invalid: true };
  }
  return { normalized, lower, segments, invalid: false };
}

/**
 * Blocks secret, credential-store, private-key, and git-metadata paths from being read by
 * sandboxed review agents while still allowing read-only inspection of `.github/workflows/*`
 * and `.sops.yaml` during code review.
 */
export function isSensitiveReadBlockedPath(rawPath: string): boolean {
  const { lower, segments, invalid } = splitCleanSegments(rawPath);
  if (invalid) {
    return true;
  }
  if (
    segments.includes('.git') ||
    segments.includes('.jj') ||
    segments.includes('secrets') ||
    segments.includes('.ssh')
  ) {
    return true;
  }
  const baseName = segments.at(-1) ?? '';
  if (baseName !== '.sops.yaml' && baseName.includes('.sops.')) {
    return true;
  }
  if (segments.slice(0, -1).some((segment) => segment.includes('.sops.'))) {
    return true;
  }
  if (baseName === '.env' || baseName.startsWith('.env.')) {
    return true;
  }
  if (SENSITIVE_EXACT_BASENAMES.has(baseName)) {
    return true;
  }
  if (SENSITIVE_FILE_EXTENSIONS.some((ext) => baseName.endsWith(ext) && baseName.length > ext.length)) {
    return true;
  }
  if (
    SENSITIVE_NESTED_SUFFIXES.some(
      (suffix) => lower === suffix || lower.endsWith(`/${suffix}`),
    )
  ) {
    return true;
  }
  return false;
}

/**
 * Deterministic protected-path gate: auto-fix agents must never edit git metadata, GitHub Actions
 * workflows, `.badmachines/factory.toml`, `.badmachines/verify.json`, SOPS config/encrypted
 * secrets, `secrets/` trees, `.env` / credential-store files, agent config directories
 * (`.claude/`, `.codex/`, `.agents/`, `.cursor/`, `.pi/`, `.mcp.json`), git hooks
 * (`.githooks/`, `.husky/`), or package lockfiles.
 */
export function isProtectedAutoFixPath(rawPath: string): boolean {
  const { lower, segments, invalid } = splitCleanSegments(rawPath);
  if (invalid) {
    return true;
  }
  if (isSensitiveReadBlockedPath(rawPath)) {
    return true;
  }
  if (
    lower === '.badmachines/factory.toml' ||
    lower === '.badmachines/verify.json' ||
    lower === '.nbx/config.toml'
  ) {
    return true;
  }
  if (
    lower === '.github/workflows' ||
    lower.startsWith('.github/workflows/') ||
    lower === '.github/actions' ||
    lower.startsWith('.github/actions/')
  ) {
    return true;
  }
  const baseName = segments.at(-1) ?? '';
  if (baseName === '.sops.yaml' || baseName === '.mcp.json') {
    return true;
  }
  if (PROTECTED_LOCKFILE_BASENAMES.has(baseName)) {
    return true;
  }
  if (
    segments.some(
      (segment) =>
        PROTECTED_AGENT_CONFIG_DIRS.has(segment) || PROTECTED_GIT_HOOK_DIRS.has(segment),
    )
  ) {
    return true;
  }
  return false;
}

/** Returns any changed paths violating the protected-path gate. */
export function findProtectedPathViolations(changedFiles: readonly string[]): readonly string[] {
  const violations: string[] = [];
  for (const file of changedFiles) {
    if (isProtectedAutoFixPath(file)) {
      violations.push(normalizeRepoPath(file));
    }
  }
  return violations.toSorted();
}
