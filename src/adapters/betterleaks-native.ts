/**
 * @fileoverview Loads `@betterleaks/sdk` native scanner and redactor engines in both Node/Bun dev
 * runs and standalone `bun build --compile` binaries (where the platform `.node` addon is embedded
 * via `with { type: 'file' }` and extracted once atomically into the user's cache directory).
 */

import crypto from 'node:crypto';
import fsSync from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';

import {
  createRedactor,
  createScanner,
  type Analysis,
  type Finding,
  type Location,
  type Match,
  type Redactor,
  type Scanner,
  type ScanResult,
  type Span,
  type TextChunks,
} from '@betterleaks/sdk';
import { z } from 'zod';

/** Metadata describing a `.node` addon embedded into a compiled `bmf` binary. */
export interface EmbeddedBetterleaksAddonSpec {
  readonly embeddedPath: string;
  readonly version: string;
  readonly platform: string;
  readonly arch: string;
}

/** Shared configuration passed when instantiating native betterleaks engines. */
export interface BetterleaksNativeEngineOptions {
  readonly maxInputBytes: number;
  readonly maxDecodeDepth: number;
  readonly workers: number;
}

/** Pair of compiled scanner and redactor handles sharing one ruleset. */
export interface BetterleaksNativeEngines {
  readonly scanner: Scanner;
  readonly redactor: Redactor;
}

const DEFAULT_REDACTION_REPLACEMENT = '[REDACTED]';
const DEFAULT_MAX_INPUT_BYTES = 8 << 20;
const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;

type NativeAsyncStringFn = (first: string, second?: string) => Promise<string>;
type NativeAsyncFileFn = (filePath: string) => Promise<string>;
type NativeCloseFn = () => void;

interface NativeCursorHandle {
  readonly next: (arg: string) => Promise<string>;
  readonly cancel: () => void;
  readonly close: NativeCloseFn;
}

interface NativeScannerHandle {
  readonly scanSpans: NativeAsyncStringFn;
  readonly scanText: NativeAsyncStringFn;
  readonly scanFile: NativeAsyncFileFn;
  readonly startScan: NativeAsyncStringFn;
  readonly close: NativeCloseFn;
}

interface NativeRedactorHandle {
  readonly redactText: NativeAsyncStringFn;
  readonly close: NativeCloseFn;
}

interface NativeAddonBindings {
  readonly createScanner: (configJson: string) => Promise<NativeScannerHandle>;
  readonly createRedactor: (configJson: string) => Promise<NativeRedactorHandle>;
  readonly scanSpans: NativeAsyncStringFn;
  readonly scanText: NativeAsyncStringFn;
  readonly scanFile: NativeAsyncFileFn;
  readonly startScan: NativeAsyncStringFn;
}

const spanSchema = z.object({
  start: z.number(),
  end: z.number(),
});

const spansSchema = z.array(spanSchema);

const matchSchema = z.object({
  full: z.string(),
  value: z.string(),
  entropy: z.number().optional(),
  fingerprint: z.string().optional(),
  captures: z.record(z.string(), z.string()).optional(),
  context: z.string().optional(),
});

const locationSchema = z.object({
  path: z.string().optional(),
  start_line: z.number().optional(),
  end_line: z.number().optional(),
  start_column: z.number().optional(),
  end_column: z.number().optional(),
});

const validationStatusSchema = z.enum([
  'valid',
  'invalid',
  'revoked',
  'unknown',
  'error',
  'needs_validation',
]);

const capabilitySchema = z.enum([
  'read',
  'write',
  'read_secrets',
  'create_credentials',
  'manage_users',
  'admin',
]);

const analysisSchema = z.object({
  status: validationStatusSchema,
  status_reason: z.string().optional(),
  status_metadata: z.record(z.string(), z.unknown()).optional(),
  severity: z.enum(['unknown', 'medium', 'high']).optional(),
  identity: z
    .object({
      id: z.string().optional(),
      name: z.string().optional(),
      username: z.string().optional(),
      email: z.string().optional(),
      account: z
        .object({
          id: z.string().optional(),
          name: z.string().optional(),
          domains: z.array(z.string()).optional(),
        })
        .optional(),
    })
    .optional(),
  capabilities: z.array(capabilitySchema).optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

const findingSchema = z.object({
  rule_id: z.string(),
  rule_hash: z.string().optional(),
  match: matchSchema,
  location: locationSchema,
  encodings: z.array(z.string()).optional(),
  decode_depth: z.number().optional(),
  analysis: analysisSchema.optional(),
  description: z.string(),
  confidence: z.string(),
  tags: z.array(z.string()).optional(),
  attributes: z.record(z.string(), z.string()).optional(),
  component_sets_truncated: z.boolean().optional(),
});

const scanResultSchema = z.object({
  schema_version: z.literal(1),
  engine_version: z.string(),
  config_hash: z.string(),
  findings: z.array(findingSchema),
  summary: z.object({
    bytes_inspected: z.number(),
    findings: z.number(),
    warnings: z.number().optional(),
  }),
});

const streamPartSchema = z.object({
  findings: z.array(findingSchema).optional(),
  schema_version: z.literal(1).optional(),
  engine_version: z.string().optional(),
  config_hash: z.string().optional(),
  summary: z
    .object({
      bytes_inspected: z.number(),
      findings: z.number(),
      warnings: z.number().optional(),
    })
    .optional(),
});

let embeddedAddonSpec: EmbeddedBetterleaksAddonSpec | undefined;
let cachedAddonBindings: NativeAddonBindings | undefined;
let cachedAddonPath: string | undefined;

/** Returns `true` when a compiled binary has registered an embedded `.node` addon. */
export function isEmbeddedBetterleaksAddonRegistered(): boolean {
  return embeddedAddonSpec !== undefined;
}

/**
 * Registers the embedded `.node` addon asset bundled into a compiled `bmf` binary.
 * Must be called before `loadBetterleaksNativeEngines`.
 */
export function registerEmbeddedBetterleaksAddon(spec: EmbeddedBetterleaksAddonSpec): void {
  if (spec.embeddedPath.trim().length === 0) {
    throw new Error('Embedded betterleaks addon path must be non-empty');
  }
  if (
    !SAFE_SEGMENT_RE.test(spec.version) ||
    !SAFE_SEGMENT_RE.test(spec.platform) ||
    !SAFE_SEGMENT_RE.test(spec.arch)
  ) {
    throw new Error(
      `Invalid embedded betterleaks addon metadata: ${spec.version}/${spec.platform}/${spec.arch}`,
    );
  }
  embeddedAddonSpec = spec;
  cachedAddonBindings = undefined;
  cachedAddonPath = undefined;
}

function getProperty(target: object, key: string): unknown {
  return Reflect.get(target, key);
}

function requireMethod(target: object, key: string, label: string): (...args: unknown[]) => unknown {
  const value = getProperty(target, key);
  if (typeof value !== 'function') {
    throw new TypeError(`${label} is missing function '${key}'`);
  }
  return (...args: unknown[]): unknown => Reflect.apply(value, target, args);
}

async function callAsyncStringMethod(
  invoke: (...args: unknown[]) => unknown,
  label: string,
  first: string,
  second?: string,
): Promise<string> {
  const raw = second === undefined ? await invoke(first) : await invoke(first, second);
  if (typeof raw !== 'string') {
    throw new TypeError(`${label} returned non-string result`);
  }
  return raw;
}

function wrapNativeCursor(raw: unknown): NativeCursorHandle {
  if (typeof raw !== 'object' || raw === null) {
    throw new TypeError('Native betterleaks startScan did not return a cursor object');
  }
  const nextFn = requireMethod(raw, 'next', 'betterleaks cursor');
  const cancelFn = requireMethod(raw, 'cancel', 'betterleaks cursor');
  const closeFn = requireMethod(raw, 'close', 'betterleaks cursor');
  return {
    next: (arg: string): Promise<string> => callAsyncStringMethod(nextFn, 'cursor.next', arg),
    cancel: (): void => {
      cancelFn();
    },
    close: (): void => {
      closeFn();
    },
  };
}

function wrapNativeScannerHandle(raw: unknown): NativeScannerHandle {
  if (typeof raw !== 'object' || raw === null) {
    throw new TypeError('Native betterleaks createScanner did not return an object');
  }
  const scanSpansFn = requireMethod(raw, 'scanSpans', 'betterleaks scanner');
  const scanTextFn = requireMethod(raw, 'scanText', 'betterleaks scanner');
  const scanFileFn = requireMethod(raw, 'scanFile', 'betterleaks scanner');
  const startScanFn = requireMethod(raw, 'startScan', 'betterleaks scanner');
  const closeFn = requireMethod(raw, 'close', 'betterleaks scanner');
  return {
    scanSpans: (text: string, attrs?: string): Promise<string> =>
      callAsyncStringMethod(scanSpansFn, 'scanner.scanSpans', text, attrs),
    scanText: (text: string, attrs?: string): Promise<string> =>
      callAsyncStringMethod(scanTextFn, 'scanner.scanText', text, attrs),
    scanFile: (filePath: string): Promise<string> =>
      callAsyncStringMethod(scanFileFn, 'scanner.scanFile', filePath),
    startScan: (input: string, requestJson?: string): Promise<string> =>
      callAsyncStringMethod(startScanFn, 'scanner.startScan', input, requestJson),
    close: (): void => {
      closeFn();
    },
  };
}

function wrapNativeRedactorHandle(raw: unknown): NativeRedactorHandle {
  if (typeof raw !== 'object' || raw === null) {
    throw new TypeError('Native betterleaks createRedactor did not return an object');
  }
  const redactTextFn = requireMethod(raw, 'redactText', 'betterleaks redactor');
  const closeFn = requireMethod(raw, 'close', 'betterleaks redactor');
  return {
    redactText: (text: string, attrs?: string): Promise<string> =>
      callAsyncStringMethod(redactTextFn, 'redactor.redactText', text, attrs),
    close: (): void => {
      closeFn();
    },
  };
}

function loadAddonBindings(cachedFilePath: string): NativeAddonBindings {
  const requireFn = createRequire(import.meta.url);
  const rawModule: unknown = requireFn(cachedFilePath);
  if (typeof rawModule !== 'object' || rawModule === null) {
    throw new TypeError(`Native betterleaks addon at '${cachedFilePath}' did not export an object`);
  }
  const createScannerFn = requireMethod(rawModule, 'createScanner', 'betterleaks addon');
  const createRedactorFn = requireMethod(rawModule, 'createRedactor', 'betterleaks addon');
  const scanSpansFn = requireMethod(rawModule, 'scanSpans', 'betterleaks addon');
  const scanTextFn = requireMethod(rawModule, 'scanText', 'betterleaks addon');
  const scanFileFn = requireMethod(rawModule, 'scanFile', 'betterleaks addon');
  const startScanFn = requireMethod(rawModule, 'startScan', 'betterleaks addon');

  return {
    createScanner: async (configJson: string): Promise<NativeScannerHandle> =>
      wrapNativeScannerHandle(await createScannerFn(configJson)),
    createRedactor: async (configJson: string): Promise<NativeRedactorHandle> =>
      wrapNativeRedactorHandle(await createRedactorFn(configJson)),
    scanSpans: (text: string, attrs?: string): Promise<string> =>
      callAsyncStringMethod(scanSpansFn, 'addon.scanSpans', text, attrs),
    scanText: (text: string, attrs?: string): Promise<string> =>
      callAsyncStringMethod(scanTextFn, 'addon.scanText', text, attrs),
    scanFile: (filePath: string): Promise<string> =>
      callAsyncStringMethod(scanFileFn, 'addon.scanFile', filePath),
    startScan: (input: string, requestJson?: string): Promise<string> =>
      callAsyncStringMethod(startScanFn, 'addon.startScan', input, requestJson),
  };
}

function resolveNativeCacheDir(): string {
  const xdgCache = process.env['XDG_CACHE_HOME']?.trim();
  const cacheRoot =
    xdgCache !== undefined && xdgCache.length > 0
      ? path.resolve(xdgCache)
      : path.join(os.homedir(), '.cache');
  return path.join(cacheRoot, 'badmachines-factory', 'native');
}

function extractEmbeddedAddonToCache(spec: EmbeddedBetterleaksAddonSpec): string {
  const nativeDir = resolveNativeCacheDir();
  const basenameHash = crypto
    .createHash('sha256')
    .update(path.basename(spec.embeddedPath), 'utf8')
    .digest('hex')
    .slice(0, 12);
  const fileName = `betterleaks-${spec.version}-${spec.platform}-${spec.arch}-${basenameHash}.node`;
  const targetPath = path.join(nativeDir, fileName);

  try {
    const stat = fsSync.statSync(targetPath);
    if (stat.isFile() && stat.size > 0) {
      return targetPath;
    }
  } catch {
    // Not cached yet; extract atomically below.
  }

  fsSync.mkdirSync(nativeDir, { recursive: true, mode: 0o700 });
  try {
    fsSync.chmodSync(nativeDir, 0o700);
  } catch {
    // Best-effort tightening if directory already existed with a broader umask.
  }

  const addonBytes = fsSync.readFileSync(spec.embeddedPath);
  if (addonBytes.byteLength === 0) {
    throw new Error(`Embedded betterleaks addon at '${spec.embeddedPath}' is empty`);
  }

  const tempPath = path.join(
    nativeDir,
    `.${fileName}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`,
  );
  try {
    fsSync.writeFileSync(tempPath, addonBytes, { mode: 0o755 });
    fsSync.chmodSync(tempPath, 0o755);
    fsSync.renameSync(tempPath, targetPath);
  } catch (err) {
    try {
      fsSync.unlinkSync(tempPath);
    } catch {
      // Ignore temp cleanup failure after extraction error.
    }
    throw err;
  }

  return targetPath;
}

function attributesToJson(attributes?: Record<string, string>): string {
  if (attributes === undefined) {
    return '';
  }
  return JSON.stringify(attributes);
}

function toTypedMatch(raw: z.infer<typeof matchSchema>): Match {
  return {
    full: raw.full,
    value: raw.value,
    ...(raw.entropy === undefined ? {} : { entropy: raw.entropy }),
    ...(raw.fingerprint === undefined ? {} : { fingerprint: raw.fingerprint }),
    ...(raw.captures === undefined ? {} : { captures: raw.captures }),
    ...(raw.context === undefined ? {} : { context: raw.context }),
  };
}

function toTypedLocation(raw: z.infer<typeof locationSchema>): Location {
  return {
    ...(raw.path === undefined ? {} : { path: raw.path }),
    ...(raw.start_line === undefined ? {} : { start_line: raw.start_line }),
    ...(raw.end_line === undefined ? {} : { end_line: raw.end_line }),
    ...(raw.start_column === undefined ? {} : { start_column: raw.start_column }),
    ...(raw.end_column === undefined ? {} : { end_column: raw.end_column }),
  };
}

function toTypedAnalysis(raw: z.infer<typeof analysisSchema>): Analysis {
  const account = raw.identity?.account;
  const identity =
    raw.identity === undefined
      ? undefined
      : {
          ...(raw.identity.id === undefined ? {} : { id: raw.identity.id }),
          ...(raw.identity.name === undefined ? {} : { name: raw.identity.name }),
          ...(raw.identity.username === undefined ? {} : { username: raw.identity.username }),
          ...(raw.identity.email === undefined ? {} : { email: raw.identity.email }),
          ...(account === undefined
            ? {}
            : {
                account: {
                  ...(account.id === undefined ? {} : { id: account.id }),
                  ...(account.name === undefined ? {} : { name: account.name }),
                  ...(account.domains === undefined ? {} : { domains: account.domains }),
                },
              }),
        };
  return {
    status: raw.status,
    ...(raw.status_reason === undefined ? {} : { status_reason: raw.status_reason }),
    ...(raw.status_metadata === undefined ? {} : { status_metadata: raw.status_metadata }),
    ...(raw.severity === undefined ? {} : { severity: raw.severity }),
    ...(identity === undefined ? {} : { identity }),
    ...(raw.capabilities === undefined ? {} : { capabilities: raw.capabilities }),
    ...(raw.metadata === undefined ? {} : { metadata: raw.metadata }),
  };
}

function toTypedFinding(raw: z.infer<typeof findingSchema>): Finding {
  return {
    rule_id: raw.rule_id,
    ...(raw.rule_hash === undefined ? {} : { rule_hash: raw.rule_hash }),
    match: toTypedMatch(raw.match),
    location: toTypedLocation(raw.location),
    ...(raw.encodings === undefined ? {} : { encodings: raw.encodings }),
    ...(raw.decode_depth === undefined ? {} : { decode_depth: raw.decode_depth }),
    ...(raw.analysis === undefined ? {} : { analysis: toTypedAnalysis(raw.analysis) }),
    description: raw.description,
    confidence: raw.confidence,
    ...(raw.tags === undefined ? {} : { tags: raw.tags }),
    ...(raw.attributes === undefined ? {} : { attributes: raw.attributes }),
    ...(raw.component_sets_truncated === undefined
      ? {}
      : { component_sets_truncated: raw.component_sets_truncated }),
  };
}

function toTypedScanResult(raw: z.infer<typeof scanResultSchema>): ScanResult {
  return {
    schema_version: raw.schema_version,
    engine_version: raw.engine_version,
    config_hash: raw.config_hash,
    findings: raw.findings.map((finding) => toTypedFinding(finding)),
    summary: {
      bytes_inspected: raw.summary.bytes_inspected,
      findings: raw.summary.findings,
      ...(raw.summary.warnings === undefined ? {} : { warnings: raw.summary.warnings }),
    },
  };
}

function parseSpansJson(rawJson: string): Span[] {
  const parsedJson: unknown = JSON.parse(rawJson);
  return spansSchema.parse(parsedJson);
}

function parseScanResultJson(rawJson: string): ScanResult {
  const parsedJson: unknown = JSON.parse(rawJson);
  return toTypedScanResult(scanResultSchema.parse(parsedJson));
}

async function* utf8Chunks(source: TextChunks): AsyncGenerator<Buffer> {
  let high = '';
  for await (const chunk of source) {
    if (chunk instanceof Uint8Array) {
      if (high.length > 0) {
        throw new TypeError('Incomplete Unicode before byte input');
      }
      yield Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
      continue;
    }
    if (typeof chunk !== 'string') {
      throw new TypeError('Expected text or UTF-8 byte chunks');
    }
    for (let i = 0; i < chunk.length; i += 65_536) {
      let text = high + chunk.slice(i, i + 65_536);
      high = '';
      const last = text.charCodeAt(text.length - 1);
      if (last >= 0xd800 && last <= 0xdbff) {
        high = text.slice(-1);
        text = text.slice(0, -1);
      }
      yield Buffer.from(text, 'utf8');
    }
  }
  if (high.length > 0) {
    throw new TypeError('Incomplete Unicode input');
  }
}

async function* lineRecords(
  source: TextChunks,
  limit: number,
  redact: (text: string) => Promise<string>,
): AsyncGenerator<string> {
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  let line = Buffer.alloc(0);
  let size = 0;
  for await (const chunk of utf8Chunks(source)) {
    let start = 0;
    while (start < chunk.length) {
      const lf = chunk.indexOf(10, start);
      const end = lf < 0 ? chunk.length : lf;
      const length = size + end - start;
      if (length > limit + 1 || (length > limit && end > start && chunk[end - 1] !== 13)) {
        throw new RangeError('Line exceeds max_input_bytes');
      }
      if (line.length < length) {
        const next = Buffer.alloc(Math.min(limit + 1, Math.max(256, length, 2 * line.length)));
        line.copy(next, 0, 0, size);
        line = next;
      }
      chunk.copy(line, size, start, end);
      size = length;
      if (lf < 0) {
        break;
      }
      const crlf = size > 0 && line[size - 1] === 13;
      const text = decoder.decode(line.subarray(0, crlf ? size - 1 : size));
      yield `${await redact(text)}${crlf ? '\r\n' : '\n'}`;
      size = 0;
      start = lf + 1;
    }
  }
  if (size > 0) {
    yield await redact(decoder.decode(line.subarray(0, size)));
  }
}

async function runNativeSourceScan(
  rawScanner: object,
  kind: 'git' | 'git_diff' | 'directory' | 'container',
  input: string,
  options: Record<string, unknown>,
  maxInputBytes: number,
): Promise<ScanResult> {
  const signalVal = options['signal'];
  const signal = signalVal instanceof AbortSignal ? signalVal : undefined;
  const onFindingVal = options['onFinding'];
  const onFinding =
    typeof onFindingVal === 'function'
      ? (finding: Finding): unknown => Reflect.apply(onFindingVal, undefined, [finding])
      : undefined;
  const timeoutMs = options['timeoutMs'];
  const strict = options['strict'];
  const sourcePayload: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(options)) {
    if (
      key === 'signal' ||
      key === 'onFinding' ||
      key === 'timeoutMs' ||
      key === 'strict' ||
      value === undefined
    ) {
      continue;
    }
    const snakeKey = key.replace(/[A-Z]/g, (c): string => `_${c.toLowerCase()}`);
    sourcePayload[snakeKey] = value;
  }
  const request: Record<string, unknown> = {
    ...(typeof timeoutMs === 'number' ? { timeout_ms: timeoutMs } : {}),
    ...(typeof strict === 'boolean' ? { strict } : {}),
    [kind]: sourcePayload,
  };

  signal?.throwIfAborted();
  const limit = kind === 'git_diff' ? maxInputBytes : 1 << 20;
  if (Buffer.byteLength(input, 'utf8') > limit) {
    throw new RangeError('Source input exceeds the byte limit');
  }
  const startScanFn = requireMethod(rawScanner, 'startScan', 'betterleaks scanner');
  const cursor = wrapNativeCursor(await startScanFn(input, JSON.stringify(request)));
  const cancel = (): void => {
    cursor.cancel();
  };
  try {
    signal?.addEventListener('abort', cancel, { once: true });
    signal?.throwIfAborted();
    const findings: Finding[] = [];
    while (true) {
      const partJson: unknown = JSON.parse(await cursor.next(''));
      signal?.throwIfAborted();
      const part = streamPartSchema.parse(partJson);
      if (
        part.summary !== undefined &&
        part.schema_version !== undefined &&
        part.engine_version !== undefined &&
        part.config_hash !== undefined
      ) {
        return {
          schema_version: part.schema_version,
          engine_version: part.engine_version,
          config_hash: part.config_hash,
          findings,
          summary: {
            bytes_inspected: part.summary.bytes_inspected,
            findings: part.summary.findings,
            ...(part.summary.warnings === undefined ? {} : { warnings: part.summary.warnings }),
          },
        };
      }
      for (const rawFinding of part.findings ?? []) {
        const finding = toTypedFinding(rawFinding);
        if (onFinding === undefined) {
          findings.push(finding);
        } else if ((await onFinding(finding)) === false) {
          throw new Error('scan cancelled');
        }
      }
    }
  } catch (err) {
    signal?.throwIfAborted();
    throw err;
  } finally {
    cursor.close();
    signal?.removeEventListener('abort', cancel);
  }
}

function wrapEmbeddedScanner(handle: NativeScannerHandle, maxInputBytes: number): Scanner {
  return {
    async scanSpans(text: string, attributes?: Record<string, string>): Promise<Span[]> {
      return parseSpansJson(await handle.scanSpans(text, attributesToJson(attributes)));
    },
    async scanText(text: string, attributes?: Record<string, string>): Promise<ScanResult> {
      return parseScanResultJson(await handle.scanText(text, attributesToJson(attributes)));
    },
    async scanFile(filePath: string): Promise<ScanResult> {
      return parseScanResultJson(await handle.scanFile(filePath));
    },
    scanGit(filePath: string, options = {}): Promise<ScanResult> {
      return runNativeSourceScan(handle, 'git', filePath, { ...options }, maxInputBytes);
    },
    scanGitDiff(diff: string, options = {}): Promise<ScanResult> {
      return runNativeSourceScan(handle, 'git_diff', diff, { ...options }, maxInputBytes);
    },
    scanDirectory(filePath: string, options = {}): Promise<ScanResult> {
      return runNativeSourceScan(handle, 'directory', filePath, { ...options }, maxInputBytes);
    },
    scanContainer(options): Promise<ScanResult> {
      let target: string | undefined;
      let input: string | undefined;
      const rest: Record<string, unknown> = {};
      if (options.archive !== undefined) {
        target = 'archive';
        input = options.archive;
      } else if (options.ociLayout !== undefined) {
        target = 'oci_layout';
        input = options.ociLayout;
      } else if (options.registry !== undefined) {
        target = 'registry';
        input = options.registry;
        if (options.useLocalCredentials !== undefined) {
          rest['useLocalCredentials'] = options.useLocalCredentials;
        }
      } else if (options.docker !== undefined) {
        target = 'docker';
        input = options.docker;
        if (options.daemonHost !== undefined) {
          rest['daemonHost'] = options.daemonHost;
        }
      } else if (options.podman !== undefined) {
        target = 'podman';
        input = options.podman;
        if (options.daemonHost !== undefined) {
          rest['daemonHost'] = options.daemonHost;
        }
      }
      if (target === undefined || input === undefined) {
        throw new TypeError('Supply exactly one of archive, ociLayout, registry, docker or podman');
      }
      rest['target'] = target;
      if (options.platforms !== undefined) {
        rest['platforms'] = options.platforms;
      }
      if (options.maxFileBytes !== undefined) {
        rest['maxFileBytes'] = options.maxFileBytes;
      }
      if (options.maxArchiveBytes !== undefined) {
        rest['maxArchiveBytes'] = options.maxArchiveBytes;
      }
      if (options.maxArchiveDepth !== undefined) {
        rest['maxArchiveDepth'] = options.maxArchiveDepth;
      }
      if (options.signal !== undefined) {
        rest['signal'] = options.signal;
      }
      if (options.timeoutMs !== undefined) {
        rest['timeoutMs'] = options.timeoutMs;
      }
      if (options.strict !== undefined) {
        rest['strict'] = options.strict;
      }
      if (options.onFinding !== undefined) {
        rest['onFinding'] = options.onFinding;
      }
      return runNativeSourceScan(handle, 'container', input, rest, maxInputBytes);
    },
    close(): void {
      handle.close();
    },
  };
}

function wrapEmbeddedRedactor(handle: NativeRedactorHandle, maxInputBytes: number): Redactor {
  const limit = maxInputBytes > 0 ? maxInputBytes : DEFAULT_MAX_INPUT_BYTES;
  const redactLines = (
    input: TextChunks,
    attributes?: Record<string, string>,
  ): AsyncGenerator<string> => {
    const attrs = attributesToJson(attributes);
    return lineRecords(input, limit, (text): Promise<string> => handle.redactText(text, attrs));
  };
  return {
    redactLines,
    createTransform(attributes?: Record<string, string>): (source: TextChunks) => AsyncGenerator<string> {
      return (source: TextChunks): AsyncGenerator<string> => redactLines(source, attributes);
    },
    redactText(text: string, attributes?: Record<string, string>): Promise<string> {
      return handle.redactText(text, attributesToJson(attributes));
    },
    close(): void {
      handle.close();
    },
  };
}

function getEmbeddedBindings(spec: EmbeddedBetterleaksAddonSpec): NativeAddonBindings {
  const extractedPath = extractEmbeddedAddonToCache(spec);
  if (cachedAddonBindings !== undefined && cachedAddonPath === extractedPath) {
    return cachedAddonBindings;
  }
  const bindings = loadAddonBindings(extractedPath);
  cachedAddonBindings = bindings;
  cachedAddonPath = extractedPath;
  return bindings;
}

/**
 * Loads compiled `@betterleaks/sdk` scanner and redactor engines, using the registered embedded
 * `.node` addon in compiled binaries and delegating to `@betterleaks/sdk` in Node/Bun dev runs.
 */
export async function loadBetterleaksNativeEngines(
  configToml: string,
  options: BetterleaksNativeEngineOptions,
): Promise<BetterleaksNativeEngines> {
  const spec = embeddedAddonSpec;
  if (spec !== undefined && spec.platform === process.platform && spec.arch === process.arch) {
    const bindings = getEmbeddedBindings(spec);
    const scannerConfigJson = JSON.stringify({
      config_toml: configToml,
      max_decode_depth: options.maxDecodeDepth,
      max_input_bytes: options.maxInputBytes,
      workers: options.workers,
    });
    const redactorConfigJson = JSON.stringify({
      config_toml: configToml,
      replacement: DEFAULT_REDACTION_REPLACEMENT,
      max_decode_depth: options.maxDecodeDepth,
      max_input_bytes: options.maxInputBytes,
      workers: options.workers,
    });
    const [scannerHandle, redactorHandle] = await Promise.all([
      bindings.createScanner(scannerConfigJson),
      bindings.createRedactor(redactorConfigJson),
    ]);
    return {
      scanner: wrapEmbeddedScanner(scannerHandle, options.maxInputBytes),
      redactor: wrapEmbeddedRedactor(redactorHandle, options.maxInputBytes),
    };
  }

  const [scanner, redactor] = await Promise.all([
    createScanner({
      configToml,
      maxDecodeDepth: options.maxDecodeDepth,
      maxInputBytes: options.maxInputBytes,
      workers: options.workers,
    }),
    createRedactor({
      configToml,
      replacement: DEFAULT_REDACTION_REPLACEMENT,
      maxDecodeDepth: options.maxDecodeDepth,
      maxInputBytes: options.maxInputBytes,
      workers: options.workers,
    }),
  ]);
  return { scanner, redactor };
}
