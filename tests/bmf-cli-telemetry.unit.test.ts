/**
 * @fileoverview Unit tests for zero-SDK W3C `traceparent` propagation and opt-in
 * OTLP/HTTP JSON telemetry (`src/observability/cli-telemetry.ts`).
 */

import assert from 'node:assert/strict';
import http from 'node:http';
import os from 'node:os';
import { afterEach, describe, it } from 'node:test';

import { runFactoryCli } from '../src/cli/factory-cli.js';
import {
  applyCliTraceparentHeader,
  extractCliErrorType,
  getCurrentCliTraceparent,
  recordIngestBytesMetric,
  recordIngestFilesMetric,
  recordIngestRedactionEngine,
  recordReviewVerdictMetric,
  resolveCliCommandName,
  runWithCliTelemetry,
  withCliChildSpan,
  withCliTraceparent,
} from '../src/observability/cli-telemetry.js';
import { BMF_PACKAGE_VERSION } from '../src/version.js';

interface RecordedRequest {
  readonly method: string;
  readonly path: string;
  readonly headers: http.IncomingHttpHeaders;
  readonly bodyText: string;
}

interface MockCollector {
  readonly baseUrl: string;
  readonly tracesUrl: string;
  readonly metricsUrl: string;
  readonly requests: RecordedRequest[];
  close(): Promise<void>;
}

const W3C_TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-01$/;

const openServers: http.Server[] = [];

async function startMockCollector(options?: {
  readonly delayMs?: number;
  readonly statusCode?: number;
}): Promise<MockCollector> {
  const requests: RecordedRequest[] = [];
  const server = http.createServer((req, res): void => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer): void => {
      chunks.push(chunk);
    });
    req.on('end', (): void => {
      requests.push({
        method: req.method ?? '',
        path: req.url ?? '',
        headers: req.headers,
        bodyText: Buffer.concat(chunks).toString('utf8'),
      });
      const finish = (): void => {
        if (!res.writableEnded) {
          res.writeHead(options?.statusCode ?? 200, { 'content-type': 'application/json' });
          res.end('{}');
        }
      };
      if (options?.delayMs !== undefined && options.delayMs > 0) {
        const timer = setTimeout(finish, options.delayMs);
        res.on('close', (): void => {
          clearTimeout(timer);
        });
        return;
      }
      finish();
    });
  });

  await new Promise<void>((resolve): void => {
    server.listen(0, '127.0.0.1', (): void => {
      resolve();
    });
  });
  openServers.push(server);

  const addr = server.address();
  if (addr === null || typeof addr === 'string') {
    throw new Error('Expected TCP AddressInfo for mock OTLP collector');
  }
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    tracesUrl: `${baseUrl}/v1/traces`,
    metricsUrl: `${baseUrl}/v1/metrics`,
    requests,
    close: async (): Promise<void> => {
      await new Promise<void>((resolve): void => {
        server.closeAllConnections();
        server.close((): void => {
          resolve();
        });
      });
    },
  };
}

function getAttrMap(rawAttributes: unknown): Map<string, string | number | boolean> {
  const result = new Map<string, string | number | boolean>();
  if (!Array.isArray(rawAttributes)) {
    return result;
  }
  for (const entry of rawAttributes) {
    if (typeof entry !== 'object' || entry === null) {
      continue;
    }
    const key = Reflect.get(entry, 'key');
    const valueObj = Reflect.get(entry, 'value');
    if (typeof key !== 'string' || typeof valueObj !== 'object' || valueObj === null) {
      continue;
    }
    const strVal = Reflect.get(valueObj, 'stringValue');
    const intVal = Reflect.get(valueObj, 'intValue');
    const dblVal = Reflect.get(valueObj, 'doubleValue');
    const boolVal = Reflect.get(valueObj, 'boolValue');
    if (typeof strVal === 'string') {
      result.set(key, strVal);
    } else if (typeof intVal === 'string') {
      result.set(key, Number(intVal));
    } else if (typeof dblVal === 'number') {
      result.set(key, dblVal);
    } else if (typeof boolVal === 'boolean') {
      result.set(key, boolVal);
    }
  }
  return result;
}

function readObjectArrayProp(target: unknown, key: string): readonly unknown[] {
  if (typeof target !== 'object' || target === null) {
    return [];
  }
  const val = Reflect.get(target, key);
  return Array.isArray(val) ? val : [];
}

function expectedOsType(): string {
  const platform = os.platform();
  if (platform === 'win32') {
    return 'windows';
  }
  return platform;
}

afterEach(async (): Promise<void> => {
  while (openServers.length > 0) {
    const server = openServers.pop();
    if (server !== undefined) {
      await new Promise<void>((resolve): void => {
        server.closeAllConnections();
        server.close((): void => {
          resolve();
        });
      });
    }
  }
});

describe('bmf CLI telemetry', () => {
  it('sends zero requests when unconfigured, DO_NOT_TRACK=1, or BMF_TELEMETRY=0', async () => {
    const collector = await startMockCollector();

    const envs: readonly Readonly<Record<string, string | undefined>>[] = [
      {},
      {
        DO_NOT_TRACK: '1',
        BMF_OTLP_TRACES_ENDPOINT: collector.tracesUrl,
        BMF_OTLP_METRICS_ENDPOINT: collector.metricsUrl,
      },
      {
        BMF_TELEMETRY: '0',
        BMF_OTLP_TRACES_ENDPOINT: collector.tracesUrl,
        BMF_OTLP_METRICS_ENDPOINT: collector.metricsUrl,
      },
      {
        DO_NOT_TRACK: '1',
        OTEL_EXPORTER_OTLP_ENDPOINT: collector.baseUrl,
      },
    ];

    for (const env of envs) {
      await runWithCliTelemetry(
        { command: 'platform.health', env },
        async (session): Promise<void> => {
          assert.equal(session.enabled, false);
          assert.match(session.traceparent, W3C_TRACEPARENT_RE);
          assert.equal(getCurrentCliTraceparent(), session.traceparent);
          recordIngestFilesMetric('discovered', 5);
          recordIngestBytesMetric(1024);
          recordIngestRedactionEngine('betterleaks_native');
          recordReviewVerdictMetric('pass', 'local');
          session.finish(0);
          await session.flush();
        },
      );
    }

    assert.equal(collector.requests.length, 0);
  });

  it('exports valid OTLP/HTTP JSON traces and metrics with exact resource attributes and zero PII/paths', async () => {
    const collector = await startMockCollector();

    let capturedTraceId = '';
    await runWithCliTelemetry(
      {
        command: 'memory.ingest',
        env: {
          BMF_OTLP_TRACES_ENDPOINT: collector.tracesUrl,
          BMF_OTLP_METRICS_ENDPOINT: collector.metricsUrl,
          BMF_OTLP_HEADERS: 'X-Custom-Header=secret-value,Authorization=Bearer%20tok%3D123',
        },
      },
      async (session): Promise<void> => {
        capturedTraceId = session.traceId;
        assert.equal(session.enabled, true);

        await withCliChildSpan(
          'bmf.ingest.discover',
          {
            'file.path': '/home/alice/.claude/secret-session.jsonl',
            'bmf.ingest.mode': 'parquet',
          },
          async (): Promise<void> => {
            recordIngestFilesMetric('discovered', 3);
          },
        );
        await withCliChildSpan('bmf.ingest.redact', undefined, async (): Promise<void> => {
          recordIngestBytesMetric(4096);
          recordIngestRedactionEngine('betterleaks_native');
          recordIngestRedactionEngine('betterleaks_native');
        });
        await withCliChildSpan('bmf.ingest.pack_upload', undefined, async (): Promise<void> => {
          recordIngestFilesMetric('ingested', 2);
          recordIngestFilesMetric('skipped', 1);
        });
        await withCliChildSpan('bmf.review.run', undefined, async (): Promise<void> => {
          await withCliChildSpan('bmf.review.submit', undefined, async (): Promise<void> => {
            recordReviewVerdictMetric('pass', 'submit');
          });
        });

        session.finish(0);
        await session.flush();
      },
    );

    assert.equal(collector.requests.length, 2);

    const tracesReq = collector.requests.find((r): boolean => r.path === '/v1/traces');
    const metricsReq = collector.requests.find((r): boolean => r.path === '/v1/metrics');
    assert.ok(tracesReq !== undefined);
    assert.ok(metricsReq !== undefined);

    assert.equal(tracesReq.method, 'POST');
    assert.equal(tracesReq.headers['content-type'], 'application/json');
    assert.equal(tracesReq.headers['x-custom-header'], 'secret-value');
    assert.equal(tracesReq.headers['authorization'], 'Bearer tok=123');
    assert.equal(metricsReq.headers['x-custom-header'], 'secret-value');

    // Verify zero PII/path leakage in either payload.
    for (const raw of [tracesReq.bodyText, metricsReq.bodyText]) {
      assert.equal(raw.includes('/home/alice'), false);
      assert.equal(raw.includes('secret-session.jsonl'), false);
      assert.equal(raw.includes('secret-value'), false);
      assert.equal(raw.includes('tok=123'), false);
    }

    const tracesJson: unknown = JSON.parse(tracesReq.bodyText);
    const resourceSpans = readObjectArrayProp(tracesJson, 'resourceSpans');
    assert.equal(resourceSpans.length, 1);
    const firstRs = resourceSpans[0];
    const traceResourceAttrs = getAttrMap(
      typeof firstRs === 'object' && firstRs !== null
        ? Reflect.get(Reflect.get(firstRs, 'resource'), 'attributes')
        : undefined,
    );
    assert.equal(traceResourceAttrs.get('service.name'), 'bmf-cli');
    assert.equal(traceResourceAttrs.get('service.version'), BMF_PACKAGE_VERSION);
    assert.equal(traceResourceAttrs.get('os.type'), expectedOsType());
    assert.equal(traceResourceAttrs.get('host.arch'), os.arch());

    const scopeSpans = readObjectArrayProp(firstRs, 'scopeSpans');
    const spans = readObjectArrayProp(scopeSpans[0], 'spans');
    const spanNames = new Set(
      spans.map((s): unknown =>
        typeof s === 'object' && s !== null ? Reflect.get(s, 'name') : undefined,
      ),
    );
    assert.ok(spanNames.has('bmf.memory.ingest'));
    assert.ok(spanNames.has('bmf.ingest.discover'));
    assert.ok(spanNames.has('bmf.ingest.redact'));
    assert.ok(spanNames.has('bmf.ingest.pack_upload'));
    assert.ok(spanNames.has('bmf.review.run'));
    assert.ok(spanNames.has('bmf.review.submit'));

    const spanIdsByName = new Map<string, string>();
    for (const span of spans) {
      if (typeof span !== 'object' || span === null) {
        continue;
      }
      assert.equal(Reflect.get(span, 'traceId'), capturedTraceId);
      const name = Reflect.get(span, 'name');
      const spanId = Reflect.get(span, 'spanId');
      if (typeof name === 'string' && typeof spanId === 'string') {
        spanIdsByName.set(name, spanId);
      }
    }
    for (const span of spans) {
      if (typeof span !== 'object' || span === null) {
        continue;
      }
      const name = Reflect.get(span, 'name');
      if (name === 'bmf.ingest.discover') {
        const attrs = getAttrMap(Reflect.get(span, 'attributes'));
        assert.equal(attrs.has('file.path'), false);
        assert.equal(attrs.get('bmf.ingest.mode'), 'parquet');
      }
      if (name === 'bmf.review.submit') {
        assert.equal(Reflect.get(span, 'parentSpanId'), spanIdsByName.get('bmf.review.run'));
      }
    }

    const metricsJson: unknown = JSON.parse(metricsReq.bodyText);
    const resourceMetrics = readObjectArrayProp(metricsJson, 'resourceMetrics');
    assert.equal(resourceMetrics.length, 1);
    const firstRm = resourceMetrics[0];
    const metricResourceAttrs = getAttrMap(
      typeof firstRm === 'object' && firstRm !== null
        ? Reflect.get(Reflect.get(firstRm, 'resource'), 'attributes')
        : undefined,
    );
    assert.equal(metricResourceAttrs.get('service.name'), 'bmf-cli');
    assert.equal(metricResourceAttrs.get('service.version'), BMF_PACKAGE_VERSION);
    assert.equal(metricResourceAttrs.get('os.type'), expectedOsType());
    assert.equal(metricResourceAttrs.get('host.arch'), os.arch());

    const scopeMetrics = readObjectArrayProp(firstRm, 'scopeMetrics');
    const metrics = readObjectArrayProp(scopeMetrics[0], 'metrics');
    const metricNames = new Set(
      metrics.map((m): unknown =>
        typeof m === 'object' && m !== null ? Reflect.get(m, 'name') : undefined,
      ),
    );
    assert.ok(metricNames.has('bmf.command.runs'));
    assert.ok(metricNames.has('bmf.command.duration_ms'));
    assert.ok(metricNames.has('bmf.ingest.files'));
    assert.ok(metricNames.has('bmf.ingest.bytes'));
    assert.ok(metricNames.has('bmf.ingest.redaction_engine'));
    assert.ok(metricNames.has('bmf.review.verdicts'));

    const engineMetric = metrics.find(
      (m): boolean =>
        typeof m === 'object' && m !== null && Reflect.get(m, 'name') === 'bmf.ingest.redaction_engine',
    );
    const enginePoints = readObjectArrayProp(
      typeof engineMetric === 'object' && engineMetric !== null
        ? Reflect.get(engineMetric, 'sum')
        : undefined,
      'dataPoints',
    );
    assert.equal(enginePoints.length, 1);
    const firstEnginePoint = enginePoints[0];
    const engineAttrs = getAttrMap(
      typeof firstEnginePoint === 'object' && firstEnginePoint !== null
        ? Reflect.get(firstEnginePoint, 'attributes')
        : undefined,
    );
    assert.equal(engineAttrs.get('bmf.redaction.engine'), 'betterleaks_native');
    assert.equal(
      typeof firstEnginePoint === 'object' && firstEnginePoint !== null
        ? Reflect.get(firstEnginePoint, 'asInt')
        : undefined,
      '1',
    );
  });

  it('propagates a matching W3C traceparent header on outgoing Factory API requests', async () => {
    const collector = await startMockCollector();
    let seenTraceparent = '';

    let stderr = '';
    const exitCode = await runFactoryCli(
      ['platform', 'health', '--json', '--token', 'tok-test', '--url', 'https://factory.example'],
      {
        env: {
          OTEL_EXPORTER_OTLP_ENDPOINT: collector.baseUrl,
        },
        writeStdout: (): void => undefined,
        writeStderr: (text): void => {
          stderr += text;
        },
        fetchFn: async (input, init): Promise<Response> => {
          assert.ok(String(input).includes('/v1/platform/health'));
          const headers = new Headers(init?.headers);
          seenTraceparent = headers.get('traceparent') ?? '';
          return new Response(
            JSON.stringify({
              ok: true,
              service: 'badmachines-factory',
              packageVersion: '1.0.0',
              mode: 'control-plane',
              factorySchema: 'factory_v1',
              dbOk: true,
              eventBusOk: true,
              listenerConnected: true,
              connectedWorkerCount: 1,
              temporalEnabled: true,
              temporalOk: true,
              temporalNamespace: 'default',
              temporalTaskQueue: 'factory-default',
              githubAppAuthMode: 'in-memory-pem',
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        },
      },
    );

    assert.equal(exitCode, 0, stderr);
    const match = W3C_TRACEPARENT_RE.exec(seenTraceparent);
    assert.ok(match !== null, `expected valid W3C traceparent, got '${seenTraceparent}'`);
    const headerTraceId = match[1];
    const headerSpanId = match[2];

    const tracesReq = collector.requests.find((r): boolean => r.path === '/v1/traces');
    assert.ok(tracesReq !== undefined);
    const tracesJson: unknown = JSON.parse(tracesReq.bodyText);
    const resourceSpans = readObjectArrayProp(tracesJson, 'resourceSpans');
    const scopeSpans = readObjectArrayProp(resourceSpans[0], 'scopeSpans');
    const spans = readObjectArrayProp(scopeSpans[0], 'spans');
    const rootSpan = spans.find(
      (s): boolean => typeof s === 'object' && s !== null && Reflect.get(s, 'name') === 'bmf.platform.health',
    );
    assert.ok(typeof rootSpan === 'object' && rootSpan !== null);
    assert.equal(Reflect.get(rootSpan, 'traceId'), headerTraceId);
    assert.equal(Reflect.get(rootSpan, 'spanId'), headerSpanId);
  });

  it('preserves caller-provided traceparent headers and sanitizes command/error names', () => {
    const existing = '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01';
    assert.equal(withCliTraceparent({ Traceparent: existing })['Traceparent'], existing);
    assert.equal(withCliTraceparent({ Traceparent: existing })['traceparent'], undefined);

    const h = new Headers({ traceparent: existing });
    assert.equal(applyCliTraceparentHeader(h).get('traceparent'), existing);

    assert.equal(resolveCliCommandName(['memory', 'ingest', '/secret/path']), 'memory.ingest');
    assert.equal(resolveCliCommandName(['review', '--repo', 'foo/bar']), 'review');
    assert.equal(resolveCliCommandName(['/home/alice/secret']), 'unknown');
    assert.equal(extractCliErrorType(new TypeError('sensitive /path/token')), 'TypeError');
    assert.equal(extractCliErrorType('raw secret string'), 'unknown_error');
  });

  it('swallows unreachable and hanging collector errors within the 500ms timeout cap', async () => {
    const hanging = await startMockCollector({ delayMs: 5_000 });
    const closed = await startMockCollector();
    const closedUrl = closed.tracesUrl;
    await closed.close();

    const startedAt = Date.now();
    await runWithCliTelemetry(
      {
        command: 'doctor',
        env: {
          BMF_OTLP_TRACES_ENDPOINT: hanging.tracesUrl,
        },
      },
      async (session): Promise<void> => {
        session.finish(0);
        await session.flush();
      },
    );
    const hangingElapsedMs = Date.now() - startedAt;
    assert.ok(hangingElapsedMs < 1_500, `expected flush timeout near 500ms, got ${hangingElapsedMs}ms`);
    assert.ok(hangingElapsedMs >= 450, `expected timeout to wait ~500ms, got ${hangingElapsedMs}ms`);

    await runWithCliTelemetry(
      {
        command: 'doctor',
        env: {
          BMF_OTLP_TRACES_ENDPOINT: closedUrl,
        },
      },
      async (session): Promise<void> => {
        session.finish(1, 'PermanentFactoryError');
        await session.flush();
      },
    );
  });
});
