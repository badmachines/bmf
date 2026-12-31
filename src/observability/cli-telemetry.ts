/**
 * @fileoverview Zero-dependency W3C `traceparent` propagation and strictly opt-in,
 * privacy-safe OTLP/HTTP JSON telemetry for the standalone `bmf` CLI.
 *
 * Security and privacy invariants:
 * - Zero `@opentelemetry/*` SDK dependencies (keeps compiled standalone binary lean).
 * - Export is disabled by default unless an OTLP endpoint is explicitly configured,
 *   and is immediately suppressed when `DO_NOT_TRACK=1` or `BMF_TELEMETRY=0`.
 * - Only allowlisted low-cardinality operational attributes are ever serialized;
 *   file paths, prompts, source code, tokens, URLs, and tenant IDs are never emitted.
 * - Export headers (e.g. auth tokens) are never logged or serialized.
 * - Flushing is best-effort, non-blocking, and capped at 500ms; transport failures
 *   are silently swallowed so telemetry never breaks or stalls CLI commands.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import { randomBytes } from 'node:crypto';
import os from 'node:os';

import { BMF_PACKAGE_VERSION } from '../version.js';

/** OTLP/HTTP JSON export flush deadline in milliseconds. */
export const DEFAULT_TELEMETRY_FLUSH_TIMEOUT_MS = 500;

const MAX_BUFFERED_SPANS = 256;
const MAX_METRIC_SERIES_PER_INSTRUMENT = 64;
const OTLP_SPAN_KIND_INTERNAL = 1;
const OTLP_STATUS_CODE_UNSET = 0;
const OTLP_STATUS_CODE_OK = 1;
const OTLP_STATUS_CODE_ERROR = 2;
const OTLP_TEMPORALITY_DELTA = 1;
const NANOS_PER_MILLISECOND = 1_000_000n;
const DURATION_HISTOGRAM_BOUNDS_MS: readonly number[] = [
  10, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 30_000, 60_000,
];

const SAFE_ERROR_TYPE_RE = /^[A-Za-z][A-Za-z0-9_]{0,47}$/;
const VALID_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const W3C_TRACE_ID_RE = /^[0-9a-f]{32}$/;
const W3C_SPAN_ID_RE = /^[0-9a-f]{16}$/;

const ALLOWED_ATTRIBUTE_KEYS: ReadonlySet<string> = new Set([
  'bmf.command',
  'bmf.exit_code',
  'error.type',
  'bmf.ingest.status',
  'bmf.ingest.mode',
  'bmf.redaction.engine',
  'bmf.review.verdict',
  'bmf.review.mode',
  'bmf.review.cached',
  'bmf.review.shadow',
]);

const KNOWN_TOP_LEVEL_COMMANDS: ReadonlySet<string> = new Set([
  'review',
  'push',
  'watch',
  'tasks',
  'memory',
  'auth',
  'connect',
  'doctor',
  'update',
  'platform',
]);

const KNOWN_SUBCOMMANDS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ['auth', new Set(['login', 'logout', 'status'])],
  ['memory', new Set(['ingest', 'search', 'reset'])],
  ['platform', new Set(['health', 'queues', 'ops'])],
  ['review', new Set(['status', 'submit', 'findings'])],
  ['tasks', new Set(['list', 'new', 'link'])],
]);

/** Active secret redaction engine recorded in ingest telemetry. */
export type RedactionEngineKind = 'betterleaks_native' | 'gitleaks_fallback';

/** Span outcome classification mapped to OTLP status codes. */
export type CliSpanStatus = 'unset' | 'ok' | 'error';

/** Primitive attribute value accepted by OTLP/HTTP JSON serialization. */
export type CliTelemetryAttributeValue = string | number | boolean;

/** Read-only map of low-cardinality telemetry attributes. */
export type CliTelemetryAttributes = Readonly<Record<string, CliTelemetryAttributeValue>>;

/** Handle representing an active or completed child span. */
export interface CliSpanHandle {
  readonly traceId: string;
  readonly spanId: string;
  end(options?: {
    readonly status?: CliSpanStatus;
    readonly errorType?: string;
    readonly attributes?: CliTelemetryAttributes;
  }): void;
}

/** Options passed when starting a per-invocation CLI telemetry session. */
export interface CliTelemetrySessionOptions {
  readonly command: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly fetchFn?: typeof globalThis.fetch;
  readonly timeoutMs?: number;
}

/** Per-invocation telemetry session handle bound via AsyncLocalStorage. */
export interface CliTelemetrySession {
  readonly traceId: string;
  readonly rootSpanId: string;
  readonly traceparent: string;
  readonly enabled: boolean;
  readonly command: string;
  finish(exitCode: number, errorType?: string): void;
  flush(): Promise<void>;
}

interface OtlpAnyValue {
  readonly stringValue?: string;
  readonly intValue?: string;
  readonly doubleValue?: number;
  readonly boolValue?: boolean;
}

interface OtlpKeyValue {
  readonly key: string;
  readonly value: OtlpAnyValue;
}

interface OtlpSpan {
  readonly traceId: string;
  readonly spanId: string;
  readonly parentSpanId?: string;
  readonly name: string;
  readonly kind: number;
  readonly startTimeUnixNano: string;
  readonly endTimeUnixNano: string;
  readonly attributes: readonly OtlpKeyValue[];
  readonly status: { readonly code: number };
}

interface SumSeries {
  readonly attributes: readonly OtlpKeyValue[];
  readonly startTimeUnixNano: string;
  timeUnixNano: string;
  total: number;
  readonly isDouble: boolean;
}

interface HistogramSeries {
  readonly attributes: readonly OtlpKeyValue[];
  readonly startTimeUnixNano: string;
  timeUnixNano: string;
  count: number;
  sum: number;
  min: number;
  max: number;
  readonly bucketCounts: number[];
}

interface CounterInstrument {
  readonly name: string;
  readonly unit: string;
  readonly series: Map<string, SumSeries>;
}

interface HistogramInstrument {
  readonly name: string;
  readonly unit: string;
  readonly series: Map<string, HistogramSeries>;
}

interface ResolvedOtlpConfig {
  readonly enabled: boolean;
  readonly tracesEndpoint?: string;
  readonly metricsEndpoint?: string;
  readonly headers: Readonly<Record<string, string>>;
}

interface InternalTelemetrySession {
  readonly traceId: string;
  readonly rootSpanId: string;
  readonly traceparent: string;
  readonly command: string;
  readonly config: ResolvedOtlpConfig;
  readonly fetchFn: typeof globalThis.fetch;
  readonly timeoutMs: number;
  readonly baseWallUnixNano: bigint;
  readonly baseHrTimeNano: bigint;
  readonly startTimeUnixNano: string;
  readonly spans: OtlpSpan[];
  readonly counters: Map<string, CounterInstrument>;
  readonly histograms: Map<string, HistogramInstrument>;
  readonly recordedRedactionEngines: Set<RedactionEngineKind>;
  finished: boolean;
  flushed: boolean;
}

const sessionStorage = new AsyncLocalStorage<InternalTelemetrySession>();
const spanIdStorage = new AsyncLocalStorage<string>();

let fallbackProcessTraceparent: string | undefined;

function generateRandomHex(byteLength: number): string {
  const bytes = randomBytes(byteLength);
  // Ensure traceId / spanId are never all-zero (invalid per W3C Trace Context).
  if (bytes.every((byte): boolean => byte === 0)) {
    bytes[bytes.length - 1] = 1;
  }
  return bytes.toString('hex');
}

function generateTraceId(): string {
  return generateRandomHex(16);
}

function generateSpanId(): string {
  return generateRandomHex(8);
}

/** Formats a sampled W3C `traceparent` header value (`00-<32hex>-<16hex>-01`). */
export function formatW3cTraceparent(traceId: string, spanId: string): string {
  if (!W3C_TRACE_ID_RE.test(traceId) || !W3C_SPAN_ID_RE.test(spanId)) {
    return `00-${generateTraceId()}-${generateSpanId()}-01`;
  }
  return `00-${traceId}-${spanId}-01`;
}

/** Returns the normalized OTel `os.type` value for the current platform. */
function resolveOsType(): string {
  const platform = os.platform();
  switch (platform) {
    case 'darwin':
      return 'darwin';
    case 'linux':
      return 'linux';
    case 'win32':
      return 'windows';
    default:
      return platform;
  }
}

function buildResourceAttributes(): readonly OtlpKeyValue[] {
  return [
    { key: 'service.name', value: { stringValue: 'bmf-cli' } },
    { key: 'service.version', value: { stringValue: BMF_PACKAGE_VERSION } },
    { key: 'os.type', value: { stringValue: resolveOsType() } },
    { key: 'host.arch', value: { stringValue: os.arch() } },
  ];
}

function encodeAttributeValue(value: CliTelemetryAttributeValue): OtlpAnyValue {
  if (typeof value === 'boolean') {
    return { boolValue: value };
  }
  if (typeof value === 'number') {
    if (Number.isSafeInteger(value)) {
      return { intValue: String(value) };
    }
    return { doubleValue: Number.isFinite(value) ? value : 0 };
  }
  return { stringValue: value };
}

function sanitizeAttributes(
  raw: CliTelemetryAttributes | undefined,
): readonly OtlpKeyValue[] {
  if (raw === undefined) {
    return [];
  }
  const encoded: OtlpKeyValue[] = [];
  for (const key of Object.keys(raw).toSorted()) {
    if (!ALLOWED_ATTRIBUTE_KEYS.has(key)) {
      continue;
    }
    const value = raw[key];
    if (value === undefined) {
      continue;
    }
    encoded.push({ key, value: encodeAttributeValue(value) });
  }
  return encoded;
}

function buildSeriesKey(attributes: readonly OtlpKeyValue[]): string {
  if (attributes.length === 0) {
    return '';
  }
  return JSON.stringify(attributes);
}

function validateOtlpEndpoint(raw: string | undefined): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return undefined;
    }
    return parsed.toString();
  } catch {
    return undefined;
  }
}

function joinSignalPath(baseEndpoint: string | undefined, signalPath: 'traces' | 'metrics'): string | undefined {
  const validated = validateOtlpEndpoint(baseEndpoint);
  if (validated === undefined) {
    return undefined;
  }
  const parsed = new URL(validated);
  const trimmedPath = parsed.pathname.replace(/\/+$/, '');
  parsed.pathname = `${trimmedPath}/v1/${signalPath}`;
  return parsed.toString();
}

function safeDecodeHeaderValue(rawValue: string): string {
  try {
    return decodeURIComponent(rawValue);
  } catch {
    return rawValue;
  }
}

function parseOtlpHeaders(rawHeaders: string | undefined): Readonly<Record<string, string>> {
  if (rawHeaders === undefined) {
    return {};
  }
  const parsed: Record<string, string> = {};
  for (const entry of rawHeaders.split(',')) {
    const trimmed = entry.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const sepIdx = trimmed.indexOf('=');
    if (sepIdx <= 0) {
      continue;
    }
    const name = trimmed.slice(0, sepIdx).trim();
    const rawValue = trimmed.slice(sepIdx + 1).trim();
    const value = safeDecodeHeaderValue(rawValue);
    if (
      !VALID_HEADER_NAME_RE.test(name) ||
      value.includes('\r') ||
      value.includes('\n') ||
      name.toLowerCase() === 'content-type'
    ) {
      continue;
    }
    parsed[name] = value;
  }
  return parsed;
}

function readEnvValue(
  env: Readonly<Record<string, string | undefined>>,
  key: string,
): string | undefined {
  const value = env[key];
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function resolveOtlpConfig(
  env: Readonly<Record<string, string | undefined>>,
): ResolvedOtlpConfig {
  const doNotTrack = readEnvValue(env, 'DO_NOT_TRACK');
  const bmfTelemetry = readEnvValue(env, 'BMF_TELEMETRY');
  if (doNotTrack === '1' || bmfTelemetry === '0') {
    return { enabled: false, headers: {} };
  }

  const baseEndpoint = readEnvValue(env, 'OTEL_EXPORTER_OTLP_ENDPOINT');
  const tracesEndpoint =
    validateOtlpEndpoint(readEnvValue(env, 'BMF_OTLP_TRACES_ENDPOINT')) ??
    validateOtlpEndpoint(readEnvValue(env, 'OTEL_EXPORTER_OTLP_TRACES_ENDPOINT')) ??
    joinSignalPath(baseEndpoint, 'traces');
  const metricsEndpoint =
    validateOtlpEndpoint(readEnvValue(env, 'BMF_OTLP_METRICS_ENDPOINT')) ??
    validateOtlpEndpoint(readEnvValue(env, 'OTEL_EXPORTER_OTLP_METRICS_ENDPOINT')) ??
    joinSignalPath(baseEndpoint, 'metrics');

  if (tracesEndpoint === undefined && metricsEndpoint === undefined) {
    return { enabled: false, headers: {} };
  }

  const rawHeaders =
    readEnvValue(env, 'BMF_OTLP_HEADERS') ?? readEnvValue(env, 'OTEL_EXPORTER_OTLP_HEADERS');
  const headers = parseOtlpHeaders(rawHeaders);

  return {
    enabled: true,
    ...(tracesEndpoint === undefined ? {} : { tracesEndpoint }),
    ...(metricsEndpoint === undefined ? {} : { metricsEndpoint }),
    headers,
  };
}

function currentUnixNano(session: InternalTelemetrySession): string {
  const elapsed = process.hrtime.bigint() - session.baseHrTimeNano;
  const clamped = elapsed > 0n ? elapsed : 0n;
  return (session.baseWallUnixNano + clamped).toString();
}

function mapSpanStatusCode(status: CliSpanStatus): number {
  switch (status) {
    case 'ok':
      return OTLP_STATUS_CODE_OK;
    case 'error':
      return OTLP_STATUS_CODE_ERROR;
    case 'unset':
    default:
      return OTLP_STATUS_CODE_UNSET;
  }
}

/**
 * Resolves a bounded, low-cardinality CLI command name strictly from an allowlist.
 * Arbitrary positional arguments, file paths, or unknown tokens are never returned.
 */
export function resolveCliCommandName(argv: readonly string[]): string {
  const first = argv[0];
  if (first === undefined || first === '--help' || first === '-h') {
    return 'help';
  }
  if (first === '--version' || first === '-v' || first === '-V') {
    return 'version';
  }
  if (!KNOWN_TOP_LEVEL_COMMANDS.has(first)) {
    return 'unknown';
  }
  const subcommands = KNOWN_SUBCOMMANDS.get(first);
  const second = argv[1];
  if (subcommands !== undefined && second !== undefined && subcommands.has(second)) {
    return `${first}.${second}`;
  }
  return first;
}

/**
 * Extracts a safe, bounded error class name for `error.type` without leaking
 * message content, file paths, tokens, or stack traces.
 */
export function extractCliErrorType(err: unknown): string {
  if (err instanceof Error) {
    const candidate = err.name.trim();
    if (SAFE_ERROR_TYPE_RE.test(candidate)) {
      return candidate;
    }
    return 'Error';
  }
  return 'unknown_error';
}

/**
 * Returns the active W3C `traceparent` header for the current CLI invocation.
 * Always returns a valid `00-<32hex>-<16hex>-01` value even when OTLP export is disabled.
 */
export function getCurrentCliTraceparent(): string {
  const session = sessionStorage.getStore();
  if (session !== undefined) {
    const activeSpanId = spanIdStorage.getStore() ?? session.rootSpanId;
    return formatW3cTraceparent(session.traceId, activeSpanId);
  }
  if (fallbackProcessTraceparent === undefined) {
    fallbackProcessTraceparent = formatW3cTraceparent(generateTraceId(), generateSpanId());
  }
  return fallbackProcessTraceparent;
}

/**
 * Returns a copy of `headers` containing the current W3C `traceparent` header
 * unless a `traceparent` header is already present (case-insensitive).
 */
export function withCliTraceparent(
  headers?: Readonly<Record<string, string>>,
): Record<string, string> {
  const result: Record<string, string> = {};
  let hasTraceparent = false;
  if (headers !== undefined) {
    for (const [key, value] of Object.entries(headers)) {
      result[key] = value;
      if (key.toLowerCase() === 'traceparent') {
        hasTraceparent = true;
      }
    }
  }
  if (!hasTraceparent) {
    result['traceparent'] = getCurrentCliTraceparent();
  }
  return result;
}

/**
 * Mutates and returns `headers` with the current W3C `traceparent` header if absent.
 */
export function applyCliTraceparentHeader(headers: Headers): Headers {
  if (!headers.has('traceparent')) {
    headers.set('traceparent', getCurrentCliTraceparent());
  }
  return headers;
}

function recordCounterInternal(
  session: InternalTelemetrySession,
  name: string,
  value: number,
  rawAttributes: CliTelemetryAttributes | undefined,
  unit: string,
): void {
  if (!session.config.enabled || session.config.metricsEndpoint === undefined) {
    return;
  }
  if (!Number.isFinite(value) || value < 0) {
    return;
  }
  const attributes = sanitizeAttributes(rawAttributes);
  const seriesKey = buildSeriesKey(attributes);
  const nowNano = currentUnixNano(session);
  let instrument = session.counters.get(name);
  if (instrument === undefined) {
    instrument = { name, unit, series: new Map<string, SumSeries>() };
    session.counters.set(name, instrument);
  }
  const existing = instrument.series.get(seriesKey);
  if (existing !== undefined) {
    existing.total += value;
    existing.timeUnixNano = nowNano;
    return;
  }
  if (instrument.series.size >= MAX_METRIC_SERIES_PER_INSTRUMENT) {
    return;
  }
  instrument.series.set(seriesKey, {
    attributes,
    startTimeUnixNano: session.startTimeUnixNano,
    timeUnixNano: nowNano,
    total: value,
    isDouble: !Number.isInteger(value),
  });
}

function findHistogramBucketIndex(value: number): number {
  for (let i = 0; i < DURATION_HISTOGRAM_BOUNDS_MS.length; i += 1) {
    const bound = DURATION_HISTOGRAM_BOUNDS_MS[i];
    if (bound !== undefined && value <= bound) {
      return i;
    }
  }
  return DURATION_HISTOGRAM_BOUNDS_MS.length;
}

function recordHistogramInternal(
  session: InternalTelemetrySession,
  name: string,
  value: number,
  rawAttributes: CliTelemetryAttributes | undefined,
  unit: string,
): void {
  if (!session.config.enabled || session.config.metricsEndpoint === undefined) {
    return;
  }
  if (!Number.isFinite(value) || value < 0) {
    return;
  }
  const attributes = sanitizeAttributes(rawAttributes);
  const seriesKey = buildSeriesKey(attributes);
  const nowNano = currentUnixNano(session);
  let instrument = session.histograms.get(name);
  if (instrument === undefined) {
    instrument = { name, unit, series: new Map<string, HistogramSeries>() };
    session.histograms.set(name, instrument);
  }
  const bucketIdx = findHistogramBucketIndex(value);
  const existing = instrument.series.get(seriesKey);
  if (existing !== undefined) {
    existing.count += 1;
    existing.sum += value;
    existing.min = Math.min(existing.min, value);
    existing.max = Math.max(existing.max, value);
    existing.bucketCounts[bucketIdx] = (existing.bucketCounts[bucketIdx] ?? 0) + 1;
    existing.timeUnixNano = nowNano;
    return;
  }
  if (instrument.series.size >= MAX_METRIC_SERIES_PER_INSTRUMENT) {
    return;
  }
  const bucketCounts = Array.from(
    { length: DURATION_HISTOGRAM_BOUNDS_MS.length + 1 },
    (): number => 0,
  );
  bucketCounts[bucketIdx] = 1;
  instrument.series.set(seriesKey, {
    attributes,
    startTimeUnixNano: session.startTimeUnixNano,
    timeUnixNano: nowNano,
    count: 1,
    sum: value,
    min: value,
    max: value,
    bucketCounts,
  });
}

/** Records a monotonic counter data point on the active CLI telemetry session. */
export function recordCliCounter(
  name: string,
  value: number,
  attributes?: CliTelemetryAttributes,
  unit = '1',
): void {
  const session = sessionStorage.getStore();
  if (session === undefined) {
    return;
  }
  recordCounterInternal(session, name, value, attributes, unit);
}

/** Records a histogram measurement on the active CLI telemetry session. */
export function recordCliHistogram(
  name: string,
  value: number,
  attributes?: CliTelemetryAttributes,
  unit = 'ms',
): void {
  const session = sessionStorage.getStore();
  if (session === undefined) {
    return;
  }
  recordHistogramInternal(session, name, value, attributes, unit);
}

/** Records the ingest file count metric by low-cardinality status. */
export function recordIngestFilesMetric(
  status: 'discovered' | 'ingested' | 'processing' | 'unchanged' | 'skipped' | 'failed',
  count: number,
): void {
  if (count <= 0) {
    return;
  }
  const session = sessionStorage.getStore();
  if (session === undefined) {
    return;
  }
  recordCounterInternal(
    session,
    'bmf.ingest.files',
    count,
    { 'bmf.ingest.status': status },
    '{file}',
  );
}

/** Records the total redacted bytes processed during ingest. */
export function recordIngestBytesMetric(bytes: number): void {
  if (bytes <= 0) {
    return;
  }
  recordCliCounter('bmf.ingest.bytes', bytes, undefined, 'By');
}

/** Records which secret redaction engine ran during this CLI invocation. */
export function recordIngestRedactionEngine(engine: RedactionEngineKind): void {
  const session = sessionStorage.getStore();
  if (session === undefined || !session.config.enabled) {
    return;
  }
  if (session.recordedRedactionEngines.has(engine)) {
    return;
  }
  session.recordedRedactionEngines.add(engine);
  recordCounterInternal(
    session,
    'bmf.ingest.redaction_engine',
    1,
    { 'bmf.redaction.engine': engine },
    '1',
  );
}

/** Records a pre-push review verdict count metric. */
export function recordReviewVerdictMetric(
  verdict: string,
  mode?: 'local' | 'server' | 'submit',
): void {
  const normalizedVerdict =
    verdict === 'pass' || verdict === 'fail' || verdict === 'error' ? verdict : 'other';
  recordCliCounter('bmf.review.verdicts', 1, {
    'bmf.review.verdict': normalizedVerdict,
    ...(mode === undefined ? {} : { 'bmf.review.mode': mode }),
  });
}

function isKnownCliCommandName(candidate: string): boolean {
  if (candidate === 'help' || candidate === 'version' || candidate === 'unknown') {
    return true;
  }
  if (KNOWN_TOP_LEVEL_COMMANDS.has(candidate)) {
    return true;
  }
  const dotIdx = candidate.indexOf('.');
  if (dotIdx <= 0) {
    return false;
  }
  const top = candidate.slice(0, dotIdx);
  const sub = candidate.slice(dotIdx + 1);
  return KNOWN_SUBCOMMANDS.get(top)?.has(sub) === true;
}

/** Starts a child span under the current active span (no-op when export is disabled). */
export function startCliChildSpan(
  name: string,
  attributes?: CliTelemetryAttributes,
): CliSpanHandle {
  const session = sessionStorage.getStore();
  if (session === undefined || !session.config.enabled || session.config.tracesEndpoint === undefined) {
    const traceId = session?.traceId ?? generateTraceId();
    const spanId = generateSpanId();
    return {
      traceId,
      spanId,
      end: (): void => undefined,
    };
  }
  const spanId = generateSpanId();
  const parentSpanId = spanIdStorage.getStore() ?? session.rootSpanId;
  const startTimeUnixNano = currentUnixNano(session);
  const initialAttrs = sanitizeAttributes(attributes);
  let ended = false;

  return {
    traceId: session.traceId,
    spanId,
    end: (options): void => {
      if (ended || session.spans.length >= MAX_BUFFERED_SPANS) {
        return;
      }
      ended = true;
      const mergedAttrs = [
        ...initialAttrs,
        ...sanitizeAttributes(options?.attributes),
        ...(options?.errorType === undefined
          ? []
          : sanitizeAttributes({ 'error.type': options.errorType })),
      ];
      session.spans.push({
        traceId: session.traceId,
        spanId,
        parentSpanId,
        name,
        kind: OTLP_SPAN_KIND_INTERNAL,
        startTimeUnixNano,
        endTimeUnixNano: currentUnixNano(session),
        attributes: mergedAttrs,
        status: { code: mapSpanStatusCode(options?.status ?? 'ok') },
      });
    },
  };
}

/** Executes `fn` within a child span, propagating its span ID to nested spans and outgoing requests. */
export async function withCliChildSpan<T>(
  name: string,
  attributes: CliTelemetryAttributes | undefined,
  fn: () => Promise<T>,
): Promise<T> {
  const session = sessionStorage.getStore();
  if (session === undefined || !session.config.enabled || session.config.tracesEndpoint === undefined) {
    return fn();
  }
  const handle = startCliChildSpan(name, attributes);
  try {
    const result = await spanIdStorage.run(handle.spanId, fn);
    handle.end({ status: 'ok' });
    return result;
  } catch (err: unknown) {
    handle.end({ status: 'error', errorType: extractCliErrorType(err) });
    throw err;
  }
}

function buildTracesPayload(session: InternalTelemetrySession): object {
  return {
    resourceSpans: [
      {
        resource: { attributes: buildResourceAttributes() },
        scopeSpans: [
          {
            scope: { name: 'bmf-cli', version: BMF_PACKAGE_VERSION },
            spans: session.spans,
          },
        ],
      },
    ],
  };
}

function buildMetricsPayload(session: InternalTelemetrySession): object {
  const metrics: object[] = [];
  for (const counter of session.counters.values()) {
    if (counter.series.size === 0) {
      continue;
    }
    const dataPoints = [...counter.series.values()].map((point): object => ({
      attributes: point.attributes,
      startTimeUnixNano: point.startTimeUnixNano,
      timeUnixNano: point.timeUnixNano,
      ...(point.isDouble ? { asDouble: point.total } : { asInt: String(Math.round(point.total)) }),
    }));
    metrics.push({
      name: counter.name,
      unit: counter.unit,
      sum: {
        aggregationTemporality: OTLP_TEMPORALITY_DELTA,
        isMonotonic: true,
        dataPoints,
      },
    });
  }
  for (const histogram of session.histograms.values()) {
    if (histogram.series.size === 0) {
      continue;
    }
    const dataPoints = [...histogram.series.values()].map((point): object => ({
      attributes: point.attributes,
      startTimeUnixNano: point.startTimeUnixNano,
      timeUnixNano: point.timeUnixNano,
      count: String(point.count),
      sum: point.sum,
      bucketCounts: point.bucketCounts.map((c): string => String(c)),
      explicitBounds: DURATION_HISTOGRAM_BOUNDS_MS,
      min: point.min,
      max: point.max,
    }));
    metrics.push({
      name: histogram.name,
      unit: histogram.unit,
      histogram: {
        aggregationTemporality: OTLP_TEMPORALITY_DELTA,
        dataPoints,
      },
    });
  }
  return {
    resourceMetrics: [
      {
        resource: { attributes: buildResourceAttributes() },
        scopeMetrics: [
          {
            scope: { name: 'bmf-cli', version: BMF_PACKAGE_VERSION },
            metrics,
          },
        ],
      },
    ],
  };
}

async function postOtlpJson(
  fetchFn: typeof globalThis.fetch,
  endpoint: string,
  headers: Readonly<Record<string, string>>,
  payload: object,
  timeoutMs: number,
): Promise<void> {
  try {
    const response = await fetchFn(endpoint, {
      method: 'POST',
      headers: {
        ...headers,
        'content-type': 'application/json',
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
    await response.body?.cancel().catch((): undefined => undefined);
  } catch {
    // Best-effort telemetry export: swallow transport errors silently.
  }
}

async function flushInternalSession(session: InternalTelemetrySession): Promise<void> {
  if (session.flushed || !session.config.enabled) {
    return;
  }
  session.flushed = true;

  const tasks: Promise<void>[] = [];
  if (session.config.tracesEndpoint !== undefined && session.spans.length > 0) {
    tasks.push(
      postOtlpJson(
        session.fetchFn,
        session.config.tracesEndpoint,
        session.config.headers,
        buildTracesPayload(session),
        session.timeoutMs,
      ),
    );
  }
  if (
    session.config.metricsEndpoint !== undefined &&
    (session.counters.size > 0 || session.histograms.size > 0)
  ) {
    tasks.push(
      postOtlpJson(
        session.fetchFn,
        session.config.metricsEndpoint,
        session.config.headers,
        buildMetricsPayload(session),
        session.timeoutMs,
      ),
    );
  }
  if (tasks.length === 0) {
    return;
  }
  await Promise.allSettled(tasks);
}

/**
 * Performs a best-effort flush of the active CLI telemetry session (capped at 500ms).
 * Never throws.
 */
export async function flushCliTelemetry(): Promise<void> {
  const session = sessionStorage.getStore();
  if (session === undefined) {
    return;
  }
  await flushInternalSession(session);
}

/**
 * Creates a fresh per-invocation W3C trace context and runs `fn` inside it.
 * Export is performed only when explicitly opted-in via OTLP endpoint env vars
 * and not disabled by `DO_NOT_TRACK=1` or `BMF_TELEMETRY=0`.
 */
export async function runWithCliTelemetry<T>(
  options: CliTelemetrySessionOptions,
  fn: (session: CliTelemetrySession) => Promise<T>,
): Promise<T> {
  const env = options.env ?? process.env;
  const config = resolveOtlpConfig(env);
  const traceId = generateTraceId();
  const rootSpanId = generateSpanId();
  const traceparent = formatW3cTraceparent(traceId, rootSpanId);
  const baseWallUnixNano = BigInt(Date.now()) * NANOS_PER_MILLISECOND;
  const baseHrTimeNano = process.hrtime.bigint();
  const command = isKnownCliCommandName(options.command) ? options.command : 'unknown';

  const internal: InternalTelemetrySession = {
    traceId,
    rootSpanId,
    traceparent,
    command,
    config,
    fetchFn: options.fetchFn ?? globalThis.fetch,
    timeoutMs: options.timeoutMs ?? DEFAULT_TELEMETRY_FLUSH_TIMEOUT_MS,
    baseWallUnixNano,
    baseHrTimeNano,
    startTimeUnixNano: baseWallUnixNano.toString(),
    spans: [],
    counters: new Map<string, CounterInstrument>(),
    histograms: new Map<string, HistogramInstrument>(),
    recordedRedactionEngines: new Set<RedactionEngineKind>(),
    finished: false,
    flushed: false,
  };

  const session: CliTelemetrySession = {
    traceId,
    rootSpanId,
    traceparent,
    enabled: config.enabled,
    command,
    finish: (exitCode: number, errorType?: string): void => {
      if (internal.finished) {
        return;
      }
      internal.finished = true;
      const elapsedHrNano = process.hrtime.bigint() - internal.baseHrTimeNano;
      const durationMs = Number(elapsedHrNano > 0n ? elapsedHrNano : 0n) / 1_000_000;
      const endTimeUnixNano = currentUnixNano(internal);
      const safeErrorType =
        errorType !== undefined && SAFE_ERROR_TYPE_RE.test(errorType) ? errorType : undefined;
      const baseAttributes: CliTelemetryAttributes = {
        'bmf.command': command,
        'bmf.exit_code': exitCode,
        ...(safeErrorType === undefined ? {} : { 'error.type': safeErrorType }),
      };

      if (config.enabled && config.tracesEndpoint !== undefined) {
        internal.spans.push({
          traceId,
          spanId: rootSpanId,
          name: `bmf.${command}`,
          kind: OTLP_SPAN_KIND_INTERNAL,
          startTimeUnixNano: internal.startTimeUnixNano,
          endTimeUnixNano,
          attributes: sanitizeAttributes(baseAttributes),
          status: {
            code: exitCode === 0 ? OTLP_STATUS_CODE_OK : OTLP_STATUS_CODE_ERROR,
          },
        });
      }

      recordCounterInternal(internal, 'bmf.command.runs', 1, baseAttributes, '1');
      recordHistogramInternal(
        internal,
        'bmf.command.duration_ms',
        durationMs,
        {
          'bmf.command': command,
          'bmf.exit_code': exitCode,
        },
        'ms',
      );
    },
    flush: async (): Promise<void> => {
      await flushInternalSession(internal);
    },
  };

  return sessionStorage.run(internal, async (): Promise<T> => fn(session));
}
