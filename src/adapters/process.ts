/**
 * @fileoverview Hardened subprocess runner with explicit-allowlist environment scrubbing,
 * bounded buffering, process-group termination, and shared git/shell safety primitives.
 */

import { spawn } from 'node:child_process';

import {
  isWorkflowControlError,
  PermanentFactoryError,
  TransientFactoryError,
} from '../domain/errors.js';
import { normalizeRepoPath } from '../domain/policy.js';
import { redactAuthorizationHeaders } from './redact.js';

export class ProcessTimeoutError extends TransientFactoryError {}

const DEFAULT_MAX_STDOUT_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_STDERR_BYTES = 4 * 1024 * 1024;
const SIGKILL_GRACE_MS = 2_000;
const CLOSE_SETTLE_CAP_MS = 2_500;

/**
 * Explicit baseline environment allowlist forwarded to child processes. Every secret or
 * tool-specific credential variable must be explicitly named in `extraAllowKeys` or `extraOverrides`.
 */
export const BASE_SUBPROCESS_ENV_KEYS: ReadonlySet<string> = new Set([
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'TERM',
  'TMPDIR',
  'TZ',
  'XDG_CONFIG_HOME',
  'XDG_CACHE_HOME',
  'XDG_DATA_HOME',
  'XDG_STATE_HOME',
  'NO_COLOR',
  'COLORTERM',
  'SSH_AUTH_SOCK',
  'HTTPS_PROXY',
  'HTTP_PROXY',
  'NO_PROXY',
  'https_proxy',
  'http_proxy',
  'no_proxy',
]);

/**
 * Single authoritative hardened `git` prefix preventing optional locks, hooks, fsmonitor,
 * file:// protocols, external excludes/attributes, submodule recursion, mailmap/signature
 * expansion, custom diff ordering, and custom SSH commands (ADR 0004).
 */
export const SAFE_GIT_ARGS: readonly string[] = [
  '--no-optional-locks',
  '-c',
  'protocol.file.allow=never',
  '-c',
  'core.hooksPath=/dev/null',
  '-c',
  'core.fsmonitor=false',
  '-c',
  'core.pager=cat',
  '-c',
  'core.sshCommand=false',
  '-c',
  'credential.helper=',
  '-c',
  'core.excludesFile=',
  '-c',
  'core.attributesFile=',
  '-c',
  'core.symlinks=false',
  '-c',
  'submodule.recurse=false',
  '-c',
  'log.mailmap=false',
  '-c',
  'log.showSignature=false',
  '-c',
  'diff.orderFile=/dev/null',
];

/** Default fail-closed Git subprocess environment variables applied by `buildScrubbedEnv` (ADR 0004). */
export const HARDENED_GIT_ENV_DEFAULTS: Readonly<Record<string, string>> = {
  GIT_TERMINAL_PROMPT: '0',
  GIT_OPTIONAL_LOCKS: '0',
  GIT_NO_LAZY_FETCH: '1',
  GIT_ALLOW_PROTOCOL: '',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
};

/**
 * Git worktree/config override environment variables stripped unconditionally from ambient
 * `sourceEnv` and `extraAllowKeys` by `buildScrubbedEnv` to prevent cross-worktree corruption
 * (`GIT_DIR` -> `core.bare=true`) and ambient config injection.
 */
export const BLOCKED_GIT_WORKTREE_ISOLATION_KEYS: ReadonlySet<string> = new Set([
  'GIT_DIR',
  'GIT_WORK_TREE',
  'GIT_COMMON_DIR',
  'GIT_INDEX_FILE',
  'GIT_OBJECT_DIRECTORY',
  'GIT_ALTERNATE_OBJECT_DIRECTORIES',
  'GIT_NAMESPACE',
  'GIT_SUPER_PREFIX',
  'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_COUNT',
  'GIT_TEXTDOMAINDIR',
]);

function isExplicitGitConfigOverrideKey(key: string): boolean {
  return (
    key === 'GIT_CONFIG_COUNT' ||
    key.startsWith('GIT_CONFIG_KEY_') ||
    key.startsWith('GIT_CONFIG_VALUE_')
  );
}

/**
 * Explicit opt-in `GIT_ALLOW_PROTOCOL` override for intentional remote Git transport commands
 * (`clone`, `fetch`, `push`, `ls-remote`). Local Git commands keep `GIT_ALLOW_PROTOCOL=''`.
 */
export function buildGitRemoteProtocolEnv(
  allowLocalFile = false,
): Readonly<Record<string, string>> {
  return {
    GIT_ALLOW_PROTOCOL: allowLocalFile ? 'https:http:file' : 'https',
  };
}

/** Returns true when `key` is a dangerous Git trace, redirect, config, or worktree-override env var. */
export function isBlockedGitEnvKey(key: string): boolean {
  return (
    BLOCKED_GIT_WORKTREE_ISOLATION_KEYS.has(key) ||
    key.startsWith('GIT_TRACE') ||
    key.startsWith('GIT_REDIRECT_') ||
    key.startsWith('GIT_CONFIG_KEY_') ||
    key.startsWith('GIT_CONFIG_VALUE_')
  );
}

const TRANSIENT_SPAWN_CODES: ReadonlySet<string> = new Set(['EAGAIN', 'EMFILE', 'ENFILE', 'ENOMEM']);

/** Output capture policy: `'strict'` kills the child on cap overflow; `'rolling_tail'` drains continuously and keeps only the latest bounded byte tail. */
export type ProcessCaptureMode = 'strict' | 'rolling_tail';

/** Options for spawning a detached, bounded, abortable subprocess. */
export interface RunProcessOptions {
  readonly bin: string;
  readonly argv: readonly string[];
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string>>;
  readonly stdinText?: string;
  readonly timeoutMs: number;
  readonly maxStdoutBytes?: number;
  readonly maxStderrBytes?: number;
  readonly captureMode?: ProcessCaptureMode;
  readonly signal?: AbortSignal;
}

/** Captured exit status, output buffers, and duration of a finished subprocess. */
export interface RunProcessResult {
  readonly exitCode: number | null;
  readonly exitSignal: NodeJS.Signals | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly durationMs: number;
}

/** Single-quotes an arbitrary value safely for POSIX `sh` / `bash` command construction. */
export function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

/** Parses `git status --porcelain=v1 -z` output into sorted, deduplicated normalized workspace-relative paths. */
export function parsePorcelainZeroPaths(raw: string): readonly string[] {
  const tokens = raw.split('\0');
  const paths = new Set<string>();
  let idx = 0;
  while (idx < tokens.length) {
    const token = tokens[idx];
    idx += 1;
    if (token === undefined || token.length < 4) {
      continue;
    }
    const statusX = token[0];
    const statusY = token[1];
    const currentPath = token.slice(3);
    if (currentPath.length > 0) {
      paths.add(normalizeRepoPath(currentPath));
    }
    if (statusX === 'R' || statusY === 'R' || statusX === 'C' || statusY === 'C') {
      const origPath = tokens[idx];
      idx += 1;
      if (origPath !== undefined && origPath.length > 0) {
        paths.add(normalizeRepoPath(origPath));
      }
    }
  }
  return [...paths].toSorted();
}

/**
 * Builds a minimal subprocess environment from an explicit allowlist (`BASE_SUBPROCESS_ENV_KEYS`
 * plus caller-named `extraAllowKeys`), applies fail-closed `HARDENED_GIT_ENV_DEFAULTS`, strips
 * dangerous `GIT_TRACE*` / `GIT_REDIRECT_*` / `GIT_TEXTDOMAINDIR` variables, and applies
 * `extraOverrides`.
 */
export function buildScrubbedEnv(
  sourceEnv: Readonly<Record<string, string | undefined>> = process.env,
  extraAllowKeys: readonly string[] = [],
  extraOverrides: Readonly<Record<string, string>> = {},
): Record<string, string> {
  const allowSet = new Set<string>(BASE_SUBPROCESS_ENV_KEYS);
  for (const key of extraAllowKeys) {
    if (!isBlockedGitEnvKey(key)) {
      allowSet.add(key);
    }
  }
  const env: Record<string, string> = { ...HARDENED_GIT_ENV_DEFAULTS };
  for (const [key, value] of Object.entries(sourceEnv)) {
    if (value === undefined) {
      continue;
    }
    if (isBlockedGitEnvKey(key) || !allowSet.has(key)) {
      continue;
    }
    if (Object.hasOwn(HARDENED_GIT_ENV_DEFAULTS, key)) {
      continue;
    }
    env[key] = value;
  }
  for (const [key, value] of Object.entries(extraOverrides)) {
    if (isBlockedGitEnvKey(key) && !isExplicitGitConfigOverrideKey(key)) {
      continue;
    }
    env[key] = value;
  }
  return env;
}

/** Sends `sig` to the entire detached process group `-pid`, falling back to `pid`. */
export function signalProcessGroup(pid: number | undefined, sig: NodeJS.Signals): void {
  if (pid === undefined || pid <= 0) {
    return;
  }
  try {
    process.kill(-pid, sig);
  } catch {
    try {
      process.kill(pid, sig);
    } catch {
      // Process group already exited.
    }
  }
}

/** Returns `true` for benign broken-pipe / closed-stream stdin errors emitted when a child exits early. */
export function isBenignStdinError(err: NodeJS.ErrnoException): boolean {
  return err.code === 'EPIPE' || err.code === 'ECONNRESET' || err.code === 'ERR_STREAM_DESTROYED';
}

function buildAbortError(bin: string, signal: AbortSignal): Error {
  if (signal.reason instanceof Error && isWorkflowControlError(signal.reason)) {
    return signal.reason;
  }
  const reasonMsg =
    signal.reason instanceof Error
      ? signal.reason.message
      : signal.reason !== undefined
        ? String(signal.reason)
        : 'aborted by signal';
  return new PermanentFactoryError(`Command '${bin}' aborted: ${reasonMsg}`, {
    cause: signal.reason,
  });
}

class BoundedOutputBuffer {
  private readonly chunks: Buffer[] = [];
  private retainedBytes = 0;
  private totalBytes = 0;
  private readonly maxBytes: number;
  private readonly captureMode: ProcessCaptureMode;

  constructor(maxBytes: number, captureMode: ProcessCaptureMode) {
    this.maxBytes = maxBytes;
    this.captureMode = captureMode;
  }

  append(chunk: Buffer): boolean {
    this.totalBytes += chunk.length;
    if (this.captureMode === 'strict') {
      if (this.totalBytes > this.maxBytes) {
        return false;
      }
      this.chunks.push(chunk);
      this.retainedBytes += chunk.length;
      return true;
    }

    if (this.maxBytes <= 0) {
      return true;
    }
    if (chunk.length >= this.maxBytes) {
      this.chunks.length = 0;
      this.chunks.push(chunk.subarray(chunk.length - this.maxBytes));
      this.retainedBytes = this.maxBytes;
      return true;
    }
    this.chunks.push(chunk);
    this.retainedBytes += chunk.length;
    while (this.retainedBytes > this.maxBytes) {
      const excess = this.retainedBytes - this.maxBytes;
      const head = this.chunks[0];
      if (head === undefined) {
        this.retainedBytes = 0;
        break;
      }
      if (head.length <= excess) {
        this.chunks.shift();
        this.retainedBytes -= head.length;
      } else {
        this.chunks[0] = head.subarray(excess);
        this.retainedBytes -= excess;
      }
    }
    return true;
  }

  toUtf8(): string {
    return Buffer.concat(this.chunks, this.retainedBytes).toString('utf8');
  }
}

/**
 * Spawns a detached child process with bounded stdout/stderr buffering, timeout, and `AbortSignal`
 * handling that terminates the entire process group (`SIGTERM` then `SIGKILL` after 2s grace).
 */
export function runProcess(options: RunProcessOptions): Promise<RunProcessResult> {
  const maxStdoutBytes = options.maxStdoutBytes ?? DEFAULT_MAX_STDOUT_BYTES;
  const maxStderrBytes = options.maxStderrBytes ?? DEFAULT_MAX_STDERR_BYTES;
  const captureMode: ProcessCaptureMode = options.captureMode ?? 'strict';

  if (options.signal?.aborted === true) {
    return Promise.reject(buildAbortError(options.bin, options.signal));
  }

  return new Promise<RunProcessResult>((resolve, reject) => {
    const startedAt = Date.now();
    const spawnEnv = options.env ?? buildScrubbedEnv();
    const child = spawn(options.bin, [...options.argv], {
      stdio: ['pipe', 'pipe', 'pipe'],
      detached: true,
      env: spawnEnv,
      ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
    });

    const stdoutBuffer = new BoundedOutputBuffer(maxStdoutBytes, captureMode);
    const stderrBuffer = new BoundedOutputBuffer(maxStderrBytes, captureMode);
    let terminating = false;
    let closed = false;
    let settled = false;
    let killGraceTimer: ReturnType<typeof setTimeout> | undefined;
    let settleCapTimer: ReturnType<typeof setTimeout> | undefined;

    const clearAllTimers = (): void => {
      clearTimeout(timeoutTimer);
      if (killGraceTimer !== undefined) {
        clearTimeout(killGraceTimer);
        killGraceTimer = undefined;
      }
      if (settleCapTimer !== undefined) {
        clearTimeout(settleCapTimer);
        settleCapTimer = undefined;
      }
      if (options.signal !== undefined) {
        options.signal.removeEventListener('abort', onAbort);
      }
    };

    const failAndTerminate = (err: Error): void => {
      if (terminating || settled) {
        return;
      }
      terminating = true;
      clearTimeout(timeoutTimer);
      if (options.signal !== undefined) {
        options.signal.removeEventListener('abort', onAbort);
      }

      // Even if the direct child already exited, grandchildren in the same process group may
      // still be holding stdio pipes open; signal `-child.pid` until `close` fires.
      if (child.pid === undefined || closed) {
        settled = true;
        clearAllTimers();
        reject(err);
        return;
      }

      signalProcessGroup(child.pid, 'SIGTERM');
      killGraceTimer = setTimeout(() => {
        signalProcessGroup(child.pid, 'SIGKILL');
      }, SIGKILL_GRACE_MS);
      killGraceTimer.unref();

      const finishReject = (): void => {
        if (settled) {
          return;
        }
        settled = true;
        clearAllTimers();
        reject(err);
      };

      settleCapTimer = setTimeout(finishReject, CLOSE_SETTLE_CAP_MS);
      settleCapTimer.unref();
      child.once('close', finishReject);
    };

    const onAbort = (): void => {
      if (options.signal !== undefined) {
        failAndTerminate(buildAbortError(options.bin, options.signal));
      }
    };

    const timeoutTimer = setTimeout(() => {
      failAndTerminate(
        new ProcessTimeoutError(
          `Command '${options.bin}' timed out after ${options.timeoutMs}ms`,
        ),
      );
    }, options.timeoutMs);

    if (options.signal !== undefined) {
      options.signal.addEventListener('abort', onAbort, { once: true });
    }

    child.stdin.on('error', (err: NodeJS.ErrnoException) => {
      if (isBenignStdinError(err)) {
        return;
      }
      failAndTerminate(
        new PermanentFactoryError(`Failed writing stdin to '${options.bin}': ${err.message}`, {
          cause: err,
        }),
      );
    });

    child.stdout.on('data', (chunk: Buffer) => {
      if (terminating || settled) {
        return;
      }
      if (!stdoutBuffer.append(chunk)) {
        failAndTerminate(
          new PermanentFactoryError(
            `Command '${options.bin}' exceeded stdout cap of ${maxStdoutBytes} bytes`,
          ),
        );
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (terminating || settled) {
        return;
      }
      if (!stderrBuffer.append(chunk)) {
        failAndTerminate(
          new PermanentFactoryError(
            `Command '${options.bin}' exceeded stderr cap of ${maxStderrBytes} bytes`,
          ),
        );
      }
    });

    child.once('error', (err: NodeJS.ErrnoException) => {
      const ErrorCtor =
        err.code !== undefined && TRANSIENT_SPAWN_CODES.has(err.code)
          ? TransientFactoryError
          : PermanentFactoryError;
      failAndTerminate(
        new ErrorCtor(`Failed to spawn '${options.bin}': ${err.message}`, { cause: err }),
      );
    });

    child.once('close', (exitCode, exitSignal) => {
      closed = true;
      if (terminating || settled) {
        return;
      }
      settled = true;
      clearAllTimers();
      resolve({
        exitCode,
        exitSignal,
        stdout: stdoutBuffer.toUtf8(),
        stderr: stderrBuffer.toUtf8(),
        durationMs: Date.now() - startedAt,
      });
    });

    if (options.stdinText !== undefined) {
      child.stdin.end(options.stdinText, 'utf8');
    } else {
      child.stdin.end();
    }
  });
}

/** Returns true when a subprocess failed via SSH connect drop (255), timeout (124), or signal termination. */
export function isTransientProcessFailure(result: RunProcessResult): boolean {
  return (
    result.exitCode === 255 ||
    result.exitCode === 124 ||
    (result.exitCode === null && result.exitSignal !== null)
  );
}

/** Formats a non-zero or signal-terminated process result with a bounded, auth-redacted stderr/stdout snippet. */
export function formatProcessFailure(
  label: string,
  result: RunProcessResult,
  maxDetailChars = 600,
): string {
  const status =
    result.exitSignal !== null
      ? `terminated by signal ${result.exitSignal}`
      : `exited with code ${result.exitCode ?? -1}`;
  const safeLabel = redactAuthorizationHeaders(label);
  const rawDetail = result.stderr.trim() || result.stdout.trim();
  const detail = redactAuthorizationHeaders(rawDetail).slice(0, maxDetailChars);
  return detail.length > 0 ? `${safeLabel} ${status}: ${detail}` : `${safeLabel} ${status}`;
}
