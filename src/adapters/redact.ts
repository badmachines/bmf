/**
 * @fileoverview Unified secret detection and redaction adapter backed by `@betterleaks/sdk`
 * (`2.0.3`) + shared `config/secret-rules.toml`, with clean `gitleaks` CLI span-splicing fallback
 * on platforms lacking a prebuilt native addon (e.g. macOS CLI). Fails closed if neither engine
 * is available — never silently passes unredacted secrets.
 */

import { execFile, execFileSync } from 'node:child_process';
import fsSync from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { MessageChannel, receiveMessageOnPort, Worker, type MessagePort } from 'node:worker_threads';

import type { Redactor, Scanner, TextChunks } from '@betterleaks/sdk';
import { z } from 'zod';

import { PermanentFactoryError } from '../domain/errors.js';
import {
  checkpointRecordSchema,
  type CheckpointRecord,
} from '../domain/memory-schemas.js';
import { loadBetterleaksNativeEngines } from './betterleaks-native.js';
import type { RedactionEngineKind } from '../observability/cli-telemetry.js';
import type { SyncWorkerReply } from './redact-sync-worker.js';
import { DEFAULT_SECRET_RULES_TOML } from './secret-rules.js';

let lastRedactionEngine: RedactionEngineKind | undefined;

/** Returns the redaction engine used by the most recent `redactLinesStream` call, if any. */
export function getLastRedactionEngine(): RedactionEngineKind | undefined {
  return lastRedactionEngine;
}

export type SecretScanMode = 'redact' | 'drop';
export type SecretMarkerStyle = 'upper' | 'tag';

export interface SecretScanResult {
  readonly text: string;
  readonly redactedCount: number;
  readonly matchedRules: readonly string[];
  readonly dropped: boolean;
}

export interface SecretScanOptions {
  readonly mode?: SecretScanMode;
  readonly style?: SecretMarkerStyle;
  readonly includeKeyValueSecrets?: boolean;
  readonly includeEntropySecrets?: boolean;
}

/** Result returned by `stripBase64Images`. */
export interface StripBase64ImagesResult {
  readonly text: string;
  readonly strippedCount: number;
}

const execFileAsync = promisify(execFile);

const MAX_ENGINE_INPUT_BYTES = 64 * 1024 * 1024;
const REDACT_STREAM_BATCH_BYTES = 1 * 1024 * 1024;
const MAX_REDACT_STREAM_CONCURRENCY = 8;
const SYNC_WORKER_TIMEOUT_MS = 30_000;
const GITLEAKS_TIMEOUT_MS = 60_000;
const GITLEAKS_MAX_BUFFER_BYTES = 64 * 1024 * 1024;
const BASE64_IMAGE_PREFIX_RE = /data:image\//i;
const BASE64_IMAGE_DATA_URI_RE =
  /data:(image\/[A-Za-z0-9.+-]+);base64,[A-Za-z0-9+/=\s]{32,}/gi;

const KV_ONLY_RULE_IDS: ReadonlySet<string> = new Set([
  'generic-api-key',
  'generic-password',
  'kv-secret-assignment',
]);

const gitleaksFindingSchema = z.object({
  RuleID: z.string().min(1),
  StartLine: z.number().int().positive(),
  EndLine: z.number().int().positive(),
  StartColumn: z.number().int().nonnegative(),
  EndColumn: z.number().int().nonnegative(),
  Secret: z.string().optional(),
  Match: z.string().optional(),
});

type GitleaksFinding = z.infer<typeof gitleaksFindingSchema>;

const gitleaksReportSchema = z.array(gitleaksFindingSchema);

const syncWorkerReplySchema = z.discriminatedUnion('ok', [
  z.strictObject({
    ok: z.literal(true),
    text: z.string(),
    redactedCount: z.number().int().nonnegative(),
    matchedRules: z.array(z.string()),
  }),
  z.strictObject({
    ok: z.literal(false),
    nativeUnavailable: z.boolean(),
    message: z.string(),
  }),
]);

interface LoadedSecretRulesConfig {
  readonly configPath: string;
  readonly configToml: string;
}

let cachedRulesConfig: LoadedSecretRulesConfig | undefined;

/**
 * Loads and caches secret-detection rules (honoring `FACTORY_SECRET_RULES_PATH` when set,
 * otherwise using the embedded `DEFAULT_SECRET_RULES_TOML` ruleset).
 */
export function loadSecretRulesConfig(
  env: Readonly<Record<string, string | undefined>> = process.env,
): LoadedSecretRulesConfig {
  if (cachedRulesConfig !== undefined && env === process.env) {
    return cachedRulesConfig;
  }
  const override = env['FACTORY_SECRET_RULES_PATH']?.trim();
  let configPath: string;
  let configToml: string;
  if (override !== undefined && override.length > 0) {
    configPath = path.resolve(override);
    if (!fsSync.existsSync(configPath)) {
      throw new PermanentFactoryError(
        `Configured FACTORY_SECRET_RULES_PATH does not exist: ${configPath}`,
      );
    }
    try {
      configToml = fsSync.readFileSync(configPath, 'utf8');
    } catch (err) {
      throw new PermanentFactoryError(
        `Failed to read secret rules configuration at ${configPath}`,
        { cause: err },
      );
    }
  } else {
    configPath = 'embedded:secret-rules.toml';
    configToml = DEFAULT_SECRET_RULES_TOML;
  }
  const loaded: LoadedSecretRulesConfig = { configPath, configToml };
  if (env === process.env) {
    cachedRulesConfig = loaded;
  }
  return loaded;
}

function isNativeAddonUnavailableError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return (
    message.includes('Betterleaks bindings support') ||
    message.includes('optional dependencies enabled') ||
    message.includes('Cannot find module') ||
    message.includes('ERR_DLOPEN_FAILED')
  );
}

function buildMinimalGitleaksEnv(): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const key of ['PATH', 'HOME', 'TMPDIR', 'TEMP', 'TMP', 'LANG', 'LC_ALL']) {
    const value = process.env[key];
    if (value !== undefined) {
      out[key] = value;
    }
  }
  return out;
}

/**
 * Splices gitleaks `(StartLine, EndLine, StartColumn, EndColumn)` 1-based line/byte-column
 * spans in `text` with `[REDACTED]` (and masks exact `Secret` substrings when columns are
 * line-wide).
 */
export function spliceGitleaksFindings(
  text: string,
  findings: readonly GitleaksFinding[],
  replacement = '[REDACTED]',
): string {
  if (findings.length === 0 || text.length === 0) {
    return text;
  }

  const buf = Buffer.from(text, 'utf8');
  // Build 0-based byte offset for the start of each 1-based line.
  const lineStarts: number[] = [0];
  for (let i = 0; i < buf.length; i += 1) {
    if (buf[i] === 0x0a) {
      lineStarts.push(i + 1);
    }
  }

  interface ByteRange {
    readonly start: number;
    readonly end: number;
  }

  const ranges: ByteRange[] = [];
  for (const finding of findings) {
    const startLineOffset = lineStarts[finding.StartLine - 1];
    const endLineOffset = lineStarts[finding.EndLine - 1];
    if (startLineOffset === undefined || endLineOffset === undefined) {
      continue;
    }
    const nextLineStart = lineStarts[finding.EndLine];
    const endLineEndOffset = nextLineStart === undefined ? buf.length : Math.max(endLineOffset, nextLineStart - 1);
    const startColOffset = Math.max(0, finding.StartColumn - 1);
    const rawStart = Math.max(0, Math.min(buf.length, startLineOffset + startColOffset));
    // gitleaks 8.x can emit `EndColumn: 0` on certain rules (e.g. `pem-private-key-truncated`
    // at line boundaries). Fail closed by spanning through the end of `EndLine` instead of
    // dropping the finding.
    const rawEnd =
      finding.EndColumn === 0
        ? Math.max(rawStart, endLineEndOffset)
        : Math.min(buf.length, endLineOffset + finding.EndColumn);
    if (rawStart >= rawEnd) {
      continue;
    }

    // If gitleaks reported a narrower `Secret` (or `Match`) inside the matched span, splice just
    // that substring so surrounding key names or JSON delimiters stay intact.
    const narrowCandidate =
      finding.Secret !== undefined && finding.Secret.length > 0
        ? finding.Secret
        : finding.Match !== undefined && finding.Match.length > 0
          ? finding.Match
          : undefined;
    if (narrowCandidate !== undefined) {
      const secretBuf = Buffer.from(narrowCandidate, 'utf8');
      const slice = buf.subarray(rawStart, rawEnd);
      const innerIdx = slice.indexOf(secretBuf);
      if (innerIdx >= 0) {
        ranges.push({
          start: rawStart + innerIdx,
          end: rawStart + innerIdx + secretBuf.length,
        });
        continue;
      }
    }

    ranges.push({ start: rawStart, end: rawEnd });
  }

  if (ranges.length === 0) {
    return text;
  }

  ranges.sort((a, b): number => a.start - b.start || a.end - b.end);
  const merged: ByteRange[] = [];
  for (const range of ranges) {
    const prev = merged[merged.length - 1];
    if (prev !== undefined && range.start <= prev.end) {
      merged[merged.length - 1] = {
        start: prev.start,
        end: Math.max(prev.end, range.end),
      };
    } else {
      merged.push(range);
    }
  }

  const replacementBuf = Buffer.from(replacement, 'utf8');
  const chunks: Buffer[] = [];
  let cursor = 0;
  for (const range of merged) {
    if (range.start > cursor) {
      chunks.push(buf.subarray(cursor, range.start));
    }
    chunks.push(replacementBuf);
    cursor = range.end;
  }
  if (cursor < buf.length) {
    chunks.push(buf.subarray(cursor));
  }

  return Buffer.concat(chunks).toString('utf8');
}

function parseGitleaksStdout(stdout: string): readonly GitleaksFinding[] {
  const trimmed = stdout.trim();
  if (trimmed.length === 0 || trimmed === 'null') {
    return [];
  }
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(trimmed);
  } catch (err) {
    throw new PermanentFactoryError('gitleaks fallback returned invalid JSON report', {
      cause: err,
    });
  }
  const parsed = gitleaksReportSchema.safeParse(parsedJson);
  if (!parsed.success) {
    throw new PermanentFactoryError(
      `gitleaks fallback report failed schema validation: ${parsed.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  return parsed.data;
}

function buildGitleaksArgs(configPath: string): readonly string[] {
  return [
    'stdin',
    '--config',
    configPath,
    '--report-format',
    'json',
    '--report-path',
    '-',
    '--no-banner',
    '--exit-code',
    '0',
  ];
}

const EMBEDDED_SECRET_RULES_PATH = 'embedded:secret-rules.toml';

interface CachedMaterializedRules {
  readonly configToml: string;
  readonly tempDir: string;
  readonly filePath: string;
}

let cachedMaterializedRules: CachedMaterializedRules | undefined;
let rulesExitHookRegistered = false;

function cleanupCachedMaterializedRules(): void {
  const cached = cachedMaterializedRules;
  cachedMaterializedRules = undefined;
  if (cached === undefined) {
    return;
  }
  try {
    fsSync.rmSync(cached.tempDir, { recursive: true, force: true });
  } catch {
    // Best-effort cleanup of non-secret rules temp dir on process exit.
  }
}

function resolveMaterializedRulesConfigPath(configPath: string): string {
  if (configPath !== EMBEDDED_SECRET_RULES_PATH) {
    return configPath;
  }
  const { configToml } = loadSecretRulesConfig();
  if (
    cachedMaterializedRules !== undefined &&
    cachedMaterializedRules.configToml === configToml &&
    fsSync.existsSync(cachedMaterializedRules.filePath)
  ) {
    return cachedMaterializedRules.filePath;
  }
  cleanupCachedMaterializedRules();
  const tempDir = fsSync.mkdtempSync(path.join(os.tmpdir(), 'bmf-rules-'));
  fsSync.chmodSync(tempDir, 0o700);
  const tempFile = path.join(tempDir, 'secret-rules.toml');
  fsSync.writeFileSync(tempFile, configToml, { encoding: 'utf8', mode: 0o600 });
  cachedMaterializedRules = {
    configToml,
    tempDir,
    filePath: tempFile,
  };
  if (!rulesExitHookRegistered) {
    rulesExitHookRegistered = true;
    process.once('exit', cleanupCachedMaterializedRules);
  }
  return tempFile;
}

function isAbortSignalError(err: unknown, signal: AbortSignal | undefined): boolean {
  if (signal?.aborted === true) {
    return true;
  }
  return err instanceof Error && (err.name === 'AbortError' || ('code' in err && err.code === 'ABORT_ERR'));
}

function runGitleaksScanSync(
  text: string,
  includeKeyValueSecrets: boolean,
  configPath: string,
): { readonly text: string; readonly redactedCount: number; readonly matchedRules: readonly string[] } {
  const rulesPath = resolveMaterializedRulesConfigPath(configPath);
  let stdout: string;
  try {
    stdout = execFileSync('gitleaks', buildGitleaksArgs(rulesPath), {
      input: text,
      encoding: 'utf8',
      env: buildMinimalGitleaksEnv(),
      timeout: GITLEAKS_TIMEOUT_MS,
      maxBuffer: GITLEAKS_MAX_BUFFER_BYTES,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch (err) {
    throw new PermanentFactoryError(
      'Secret redaction failed closed: neither @betterleaks/sdk native addon nor gitleaks CLI is available',
      { cause: err },
    );
  }
  const findings = parseGitleaksStdout(stdout);
  const filtered = includeKeyValueSecrets
    ? findings
    : findings.filter((f): boolean => !KV_ONLY_RULE_IDS.has(f.RuleID));
  if (filtered.length === 0) {
    return { text, redactedCount: 0, matchedRules: [] };
  }
  const redactedText = spliceGitleaksFindings(text, filtered, '[REDACTED]');
  const matchedRules = [...new Set(filtered.map((f): string => f.RuleID))].toSorted();
  return {
    text: redactedText,
    redactedCount: filtered.length,
    matchedRules,
  };
}

async function runGitleaksScanAsync(
  text: string,
  includeKeyValueSecrets: boolean,
  configPath: string,
  signal?: AbortSignal,
): Promise<{
  readonly text: string;
  readonly redactedCount: number;
  readonly matchedRules: readonly string[];
}> {
  signal?.throwIfAborted();
  const rulesPath = resolveMaterializedRulesConfigPath(configPath);
  let stdout: string;
  try {
    const childPromise = execFileAsync('gitleaks', [...buildGitleaksArgs(rulesPath)], {
      encoding: 'utf8',
      env: buildMinimalGitleaksEnv(),
      timeout: GITLEAKS_TIMEOUT_MS,
      maxBuffer: GITLEAKS_MAX_BUFFER_BYTES,
      ...(signal === undefined ? {} : { signal }),
    });
    const child = childPromise.child;
    child.stdin?.on('error', (err: NodeJS.ErrnoException): void => {
      if (err.code !== 'EPIPE') {
        child.kill();
      }
    });
    child.stdin?.end(text, 'utf8');
    const res = await childPromise;
    stdout = res.stdout;
  } catch (err) {
    if (isAbortSignalError(err, signal)) {
      if (signal?.aborted === true) {
        signal.throwIfAborted();
      }
      throw err;
    }
    throw new PermanentFactoryError(
      'Secret redaction failed closed: neither @betterleaks/sdk native addon nor gitleaks CLI is available',
      { cause: err },
    );
  }
  const findings = parseGitleaksStdout(stdout);
  const filtered = includeKeyValueSecrets
    ? findings
    : findings.filter((f): boolean => !KV_ONLY_RULE_IDS.has(f.RuleID));
  if (filtered.length === 0) {
    return { text, redactedCount: 0, matchedRules: [] };
  }
  const redactedText = spliceGitleaksFindings(text, filtered, '[REDACTED]');
  const matchedRules = [...new Set(filtered.map((f): string => f.RuleID))].toSorted();
  return {
    text: redactedText,
    redactedCount: filtered.length,
    matchedRules,
  };
}

// --- Async in-process @betterleaks/sdk engines ---

let asyncEnginesPromise: Promise<{ readonly scanner: Scanner; readonly redactor: Redactor }> | undefined;
let nativeAddonUnavailable = false;

async function getAsyncBetterleaksEngines(): Promise<{
  readonly scanner: Scanner;
  readonly redactor: Redactor;
}> {
  if (nativeAddonUnavailable) {
    throw new Error('Betterleaks native addon unavailable on this platform');
  }
  const { configToml } = loadSecretRulesConfig();
  if (asyncEnginesPromise === undefined) {
    asyncEnginesPromise = loadBetterleaksNativeEngines(configToml, {
      maxInputBytes: MAX_ENGINE_INPUT_BYTES,
      maxDecodeDepth: 1,
      workers: Math.min(8, Math.max(2, os.availableParallelism())),
    });
  }
  try {
    return await asyncEnginesPromise;
  } catch (err) {
    asyncEnginesPromise = undefined;
    if (isNativeAddonUnavailableError(err)) {
      nativeAddonUnavailable = true;
    }
    throw err;
  }
}

// --- Synchronous @betterleaks/sdk worker bridge ---

interface SyncBridgeState {
  readonly worker: Worker;
  readonly signal: Int32Array;
  readonly replyPort: MessagePort;
  lastErrorMessage?: string;
}

let syncBridge: SyncBridgeState | undefined;

function getOrStartSyncBridge(): SyncBridgeState {
  if (syncBridge !== undefined) {
    return syncBridge;
  }
  const { configToml } = loadSecretRulesConfig();
  const signalBuffer = new SharedArrayBuffer(4);
  const signal = new Int32Array(signalBuffer);
  const { port1, port2 } = new MessageChannel();

  const worker = new Worker(new URL('./redact-sync-worker.js', import.meta.url), {
    workerData: {
      configToml,
      signalBuffer,
      replyPort: port2,
    },
    transferList: [port2],
  });

  // Never keep Node process alive waiting on the background redaction worker.
  worker.unref();
  port1.unref();

  const state: SyncBridgeState = { worker, signal, replyPort: port1 };

  worker.once('error', (err: Error): void => {
    state.lastErrorMessage = err.message;
    Atomics.store(signal, 0, 2);
    Atomics.notify(signal, 0, 1);
    if (syncBridge?.worker === worker) {
      syncBridge = undefined;
    }
  });

  worker.once('exit', (code: number): void => {
    if (Atomics.load(signal, 0) === 0 && code !== 0) {
      state.lastErrorMessage = `Secret redaction worker exited with code ${code}`;
      Atomics.store(signal, 0, 2);
      Atomics.notify(signal, 0, 1);
    }
    if (syncBridge?.worker === worker) {
      syncBridge = undefined;
    }
  });

  syncBridge = state;
  return syncBridge;
}

function callSyncBridge(
  request:
    | { readonly op: 'scan'; readonly text: string; readonly includeKeyValueSecrets: boolean }
    | { readonly op: 'redact'; readonly text: string },
): { readonly text: string; readonly redactedCount: number; readonly matchedRules: readonly string[] } {
  // In standalone Bun single-file binaries (`file:///$bunfs/`), `@betterleaks/sdk` cannot load
  // its dynamic optional native addon via `require()`. Skip the worker bridge to avoid deadlocking
  // `Atomics.wait` inside `effect/cli` presenters and invoke `gitleaks` directly (still fail-closed).
  if (nativeAddonUnavailable || import.meta.url.startsWith('file:///$bunfs/')) {
    nativeAddonUnavailable = true;
    const { configPath } = loadSecretRulesConfig();
    return runGitleaksScanSync(
      request.text,
      request.op === 'redact' ? true : request.includeKeyValueSecrets,
      configPath,
    );
  }

  let bridge: SyncBridgeState;
  try {
    bridge = getOrStartSyncBridge();
  } catch (err) {
    if (isNativeAddonUnavailableError(err)) {
      nativeAddonUnavailable = true;
      const { configPath } = loadSecretRulesConfig();
      return runGitleaksScanSync(
        request.text,
        request.op === 'redact' ? true : request.includeKeyValueSecrets,
        configPath,
      );
    }
    throw new PermanentFactoryError(
      `Secret redaction worker initialization failed: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }

  Atomics.store(bridge.signal, 0, 0);
  bridge.worker.postMessage(request);

  // Atomics.wait allows spurious wakeups (POSIX FUTEX_WAIT interrupted by signals);
  // loop on the shared flag with a monotonic deadline until the worker actually signals.
  const deadlineMs = performance.now() + SYNC_WORKER_TIMEOUT_MS;
  while (Atomics.load(bridge.signal, 0) === 0) {
    const remainingMs = deadlineMs - performance.now();
    if (remainingMs <= 0) {
      void bridge.worker.terminate();
      syncBridge = undefined;
      throw new PermanentFactoryError(
        `Secret redaction worker timed out after ${SYNC_WORKER_TIMEOUT_MS}ms (fail-closed)`,
      );
    }
    const waitOutcome = Atomics.wait(bridge.signal, 0, 0, remainingMs);
    if (waitOutcome === 'timed-out') {
      void bridge.worker.terminate();
      syncBridge = undefined;
      throw new PermanentFactoryError(
        `Secret redaction worker timed out after ${SYNC_WORKER_TIMEOUT_MS}ms (fail-closed)`,
      );
    }
  }

  if (Atomics.load(bridge.signal, 0) === 2) {
    void bridge.worker.terminate();
    syncBridge = undefined;
    const message = bridge.lastErrorMessage ?? 'Secret redaction worker failed';
    if (isNativeAddonUnavailableError(new Error(message))) {
      nativeAddonUnavailable = true;
      const { configPath } = loadSecretRulesConfig();
      return runGitleaksScanSync(
        request.text,
        request.op === 'redact' ? true : request.includeKeyValueSecrets,
        configPath,
      );
    }
    throw new PermanentFactoryError(`Secret redaction worker failed closed: ${message}`);
  }

  const received = receiveMessageOnPort(bridge.replyPort);
  if (received === undefined) {
    void bridge.worker.terminate();
    syncBridge = undefined;
    throw new PermanentFactoryError('Secret redaction worker signalled without delivering reply');
  }

  const parsedReply = syncWorkerReplySchema.safeParse(received.message);
  if (!parsedReply.success) {
    void bridge.worker.terminate();
    syncBridge = undefined;
    throw new PermanentFactoryError('Secret redaction worker returned malformed reply');
  }
  const reply: SyncWorkerReply = parsedReply.data;
  if (!reply.ok) {
    if (reply.nativeUnavailable) {
      nativeAddonUnavailable = true;
      void bridge.worker.terminate();
      syncBridge = undefined;
      const { configPath } = loadSecretRulesConfig();
      return runGitleaksScanSync(
        request.text,
        request.op === 'redact' ? true : request.includeKeyValueSecrets,
        configPath,
      );
    }
    throw new PermanentFactoryError(`Secret redaction failed closed: ${reply.message}`);
  }

  return {
    text: reply.text,
    redactedCount: reply.redactedCount,
    matchedRules: reply.matchedRules,
  };
}

/** Releases cached async `@betterleaks/sdk` handles and terminates the sync worker if running. */
export function closeSecretRedactor(): void {
  if (asyncEnginesPromise !== undefined) {
    void asyncEnginesPromise
      .then((engines): undefined => {
        engines.redactor.close();
        engines.scanner.close();
        return undefined;
      })
      .catch((): undefined => undefined);
    asyncEnginesPromise = undefined;
  }
  if (syncBridge !== undefined) {
    void syncBridge.worker.terminate();
    syncBridge = undefined;
  }
}

/**
 * Strips embedded base64 `data:image/*;base64,...` URIs from text/transcripts, replacing each
 * with a compact `[IMAGE_STRIPPED: image/<type>]` placeholder.
 */
export function stripBase64Images(text: string): StripBase64ImagesResult {
  if (!text.includes('data:image/') && !BASE64_IMAGE_PREFIX_RE.test(text)) {
    return { text, strippedCount: 0 };
  }
  let strippedCount = 0;
  const next = text.replace(BASE64_IMAGE_DATA_URI_RE, (_full, mime: string): string => {
    strippedCount += 1;
    return `[IMAGE_STRIPPED: ${mime.toLowerCase()}]`;
  });
  return { text: next, strippedCount };
}

/**
 * Asynchronously redacts secrets in `text` via `@betterleaks/sdk` + `config/secret-rules.toml`
 * (falling back to `gitleaks` on unsupported platforms; failing closed if neither is available).
 */
export async function redactTextAsync(text: string): Promise<string> {
  if (text.length === 0) {
    return text;
  }
  try {
    const { redactor } = await getAsyncBetterleaksEngines();
    return await redactor.redactText(text);
  } catch (err) {
    if (nativeAddonUnavailable || isNativeAddonUnavailableError(err)) {
      nativeAddonUnavailable = true;
      const { configPath } = loadSecretRulesConfig();
      const res = await runGitleaksScanAsync(text, true, configPath);
      return res.text;
    }
    throw new PermanentFactoryError(
      `Secret redaction failed closed: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }
}

/**
 * Streams line-oriented text or UTF-8 byte chunks through `@betterleaks/sdk`'s `redactText()` in
 * ~1 MiB complete-line batches (never splitting mid-line, pipelined through a bounded in-order
 * sliding window for deterministic output order and SHA-256, with `stripBase64Images` applied per
 * line and `gitleaks` CLI fallback on unsupported platforms). Yields exact UTF-8 redacted chunks
 * and fails closed if neither engine is available.
 */
export async function* redactLinesStream(
  input: TextChunks,
  options: { readonly stripImages?: boolean; readonly signal?: AbortSignal } = {},
): AsyncGenerator<string> {
  const shouldStripImages = options.stripImages ?? false;
  const signal = options.signal;
  signal?.throwIfAborted();

  const maybeStripInput = async function* (source: TextChunks): AsyncGenerator<string> {
    const decoder = new TextDecoder('utf-8');
    let carry = '';
    for await (const chunk of source) {
      signal?.throwIfAborted();
      const piece =
        typeof chunk === 'string'
          ? chunk
          : decoder.decode(chunk, { stream: true });
      carry += piece;
      let start = 0;
      let newlineIdx = carry.indexOf('\n', start);
      while (newlineIdx >= 0) {
        const line = carry.slice(start, newlineIdx + 1);
        start = newlineIdx + 1;
        yield shouldStripImages ? stripBase64Images(line).text : line;
        newlineIdx = carry.indexOf('\n', start);
      }
      if (start > 0) {
        carry = start >= carry.length ? '' : carry.slice(start);
      }
    }
    const flushed = decoder.decode();
    if (flushed.length > 0) {
      carry += flushed;
    }
    if (carry.length > 0) {
      yield shouldStripImages ? stripBase64Images(carry).text : carry;
    }
  };

  let nativeRedactor: Redactor | undefined;
  try {
    const engines = await getAsyncBetterleaksEngines();
    nativeRedactor = engines.redactor;
  } catch (err) {
    if (isAbortSignalError(err, signal)) {
      if (signal?.aborted === true) {
        signal.throwIfAborted();
      }
      throw err;
    }
    if (!nativeAddonUnavailable && !isNativeAddonUnavailableError(err)) {
      throw new PermanentFactoryError(
        `Streaming secret redaction failed closed: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
    nativeAddonUnavailable = true;
  }

  if (nativeRedactor !== undefined) {
    lastRedactionEngine = 'betterleaks_native';
    const maxInFlight = Math.max(
      1,
      Math.min(MAX_REDACT_STREAM_CONCURRENCY, os.availableParallelism()),
    );
    const inFlight: Promise<string>[] = [];
    const dispatchBatch = (chunk: string): Promise<string> => {
      const promise = nativeRedactor.redactText(chunk);
      // Prevent unhandled rejection warnings if an earlier batch or AbortSignal throws first.
      void promise.catch((): undefined => undefined);
      return promise;
    };

    let batch = '';
    let batchBytes = 0;
    for await (const line of maybeStripInput(input)) {
      signal?.throwIfAborted();
      const lineBytes = Buffer.byteLength(line, 'utf8');
      if (batchBytes > 0 && batchBytes + lineBytes > REDACT_STREAM_BATCH_BYTES) {
        inFlight.push(dispatchBatch(batch));
        batch = '';
        batchBytes = 0;
        if (inFlight.length >= maxInFlight) {
          const oldest = inFlight.shift();
          if (oldest !== undefined) {
            const redactedBatch = await oldest;
            signal?.throwIfAborted();
            yield redactedBatch;
          }
        }
      }
      batch += line;
      batchBytes += lineBytes;
    }
    if (batch.length > 0) {
      signal?.throwIfAborted();
      inFlight.push(dispatchBatch(batch));
    }
    while (inFlight.length > 0) {
      const oldest = inFlight.shift();
      if (oldest !== undefined) {
        const redactedBatch = await oldest;
        signal?.throwIfAborted();
        yield redactedBatch;
      }
    }
    return;
  }

  // Fallback for platforms without prebuilt @betterleaks/sdk native addon:
  // batch lines in ~2 MiB chunks through `gitleaks stdin` so RSS stays bounded and fail-closed.
  lastRedactionEngine = 'gitleaks_fallback';
  const { configPath } = loadSecretRulesConfig();
  const MAX_FALLBACK_BATCH_BYTES = 2 * 1024 * 1024;
  let batch = '';
  let batchBytes = 0;

  for await (const line of maybeStripInput(input)) {
    signal?.throwIfAborted();
    const lineBytes = Buffer.byteLength(line, 'utf8');
    if (batchBytes > 0 && batchBytes + lineBytes > MAX_FALLBACK_BATCH_BYTES) {
      const res = await runGitleaksScanAsync(batch, true, configPath, signal);
      yield res.text;
      batch = '';
      batchBytes = 0;
    }
    batch += line;
    batchBytes += lineBytes;
  }
  if (batch.length > 0) {
    signal?.throwIfAborted();
    const res = await runGitleaksScanAsync(batch, true, configPath, signal);
    yield res.text;
  }
}

/**
 * Asynchronously scans and redacts secrets in `text` using `@betterleaks/sdk` +
 * `config/secret-rules.toml` (falling back to `gitleaks`; fail-closed if neither available).
 */
export async function scanSecretsAsync(
  text: string,
  options: SecretScanOptions = {},
): Promise<SecretScanResult> {
  if (text.length === 0) {
    return { text: '', redactedCount: 0, matchedRules: [], dropped: false };
  }
  const mode: SecretScanMode = options.mode ?? 'redact';
  const includeKeyValueSecrets = options.includeKeyValueSecrets ?? true;

  let outcome: {
    readonly text: string;
    readonly redactedCount: number;
    readonly matchedRules: readonly string[];
  };
  try {
    const { scanner, redactor } = await getAsyncBetterleaksEngines();
    const scanRes = await scanner.scanText(text);
    const filtered = includeKeyValueSecrets
      ? scanRes.findings
      : scanRes.findings.filter((f): boolean => !KV_ONLY_RULE_IDS.has(f.rule_id));
    if (filtered.length === 0) {
      outcome = { text, redactedCount: 0, matchedRules: [] };
    } else {
      const redacted = await redactor.redactText(text);
      outcome = {
        text: redacted,
        redactedCount: Math.max(filtered.length, redacted === text ? 0 : 1),
        matchedRules: [...new Set(filtered.map((f): string => f.rule_id))].toSorted(),
      };
    }
  } catch (err) {
    if (nativeAddonUnavailable || isNativeAddonUnavailableError(err)) {
      nativeAddonUnavailable = true;
      const { configPath } = loadSecretRulesConfig();
      outcome = await runGitleaksScanAsync(text, includeKeyValueSecrets, configPath);
    } else {
      throw new PermanentFactoryError(
        `Secret scan failed closed: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
  }

  if (mode === 'drop' && outcome.matchedRules.length > 0) {
    return {
      text: '',
      redactedCount: outcome.redactedCount,
      matchedRules: outcome.matchedRules,
      dropped: true,
    };
  }

  return {
    text: outcome.text,
    redactedCount: outcome.redactedCount,
    matchedRules: outcome.matchedRules,
    dropped: false,
  };
}

/**
 * Redacts authorization headers, GitHub tokens, and all configured secrets from error messages
 * and subprocess output using `@betterleaks/sdk` + `config/secret-rules.toml`.
 */
export function redactAuthorizationHeaders(text: string): string {
  if (text.length === 0) {
    return text;
  }
  return redactSecrets(text);
}

/**
 * Synchronous secret scanner and redactor powered by `@betterleaks/sdk@2.0.3` +
 * `config/secret-rules.toml` (with `gitleaks` CLI fallback on unsupported platforms; fail-closed).
 */
export function scanSecretPatterns(
  text: string,
  options: SecretScanOptions = {},
): SecretScanResult {
  if (text.length === 0) {
    return { text: '', redactedCount: 0, matchedRules: [], dropped: false };
  }
  const mode: SecretScanMode = options.mode ?? 'redact';
  const includeKeyValueSecrets = options.includeKeyValueSecrets ?? true;

  const outcome = callSyncBridge({
    op: 'scan',
    text,
    includeKeyValueSecrets,
  });

  if (mode === 'drop' && outcome.matchedRules.length > 0) {
    return {
      text: '',
      redactedCount: outcome.redactedCount,
      matchedRules: outcome.matchedRules,
      dropped: true,
    };
  }

  return {
    text: outcome.text,
    redactedCount: outcome.redactedCount,
    matchedRules: outcome.matchedRules,
    dropped: false,
  };
}

/** Redacts all recognized headers, tokens, keys, credentials, and key-value secrets in `text`. */
export function redactSecrets(text: string): string {
  if (text.length === 0) {
    return text;
  }
  return callSyncBridge({ op: 'redact', text }).text;
}

/**
 * Redacts authorization headers, GitHub/API tokens, JWTs, PEM/PGP private keys, URL/DB
 * credentials, NATS seeds, and key-value secrets from checkpoint text fields.
 */
export function redactCheckpointSecrets(text: string): string {
  return redactSecrets(text);
}

/** Redacts all free-form text fields in a `CheckpointRecord` and re-validates against the schema. */
export function redactCheckpointRecord(checkpoint: CheckpointRecord): CheckpointRecord {
  const parsed = checkpointRecordSchema.safeParse(checkpoint);
  if (!parsed.success) {
    throw new PermanentFactoryError(
      `Invalid CheckpointRecord: ${parsed.error.issues.map((issue) => issue.message).join('; ')}`,
    );
  }
  const input = parsed.data;
  const redacted: CheckpointRecord = {
    commitSha: input.commitSha,
    repo: input.repo,
    ...(input.tenantId === undefined ? {} : { tenantId: input.tenantId }),
    workflowId: redactCheckpointSecrets(input.workflowId),
    workflowKind: input.workflowKind,
    ...(input.sessionId === undefined
      ? {}
      : { sessionId: redactCheckpointSecrets(input.sessionId) }),
    promptSummary: redactCheckpointSecrets(input.promptSummary),
    reasoningSummary: redactCheckpointSecrets(input.reasoningSummary),
    decisions: input.decisions.map((decision) => redactCheckpointSecrets(decision)),
    files: input.files.map((filePath) => redactCheckpointSecrets(filePath)),
    symbols: input.symbols.map((symbol) => redactCheckpointSecrets(symbol)),
    humanLines: input.humanLines,
    agentLines: input.agentLines,
    gateOutcome: input.gateOutcome,
    ...(input.totalCostUsd === undefined ? {} : { totalCostUsd: input.totalCostUsd }),
    createdAt: input.createdAt,
  };
  return checkpointRecordSchema.parse(redacted);
}
