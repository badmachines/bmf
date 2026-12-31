/**
 * @fileoverview Dedicated background `node:worker_threads` bridge that keeps a compiled
 * `@betterleaks/sdk` scanner + redactor warm off the main thread so synchronous callers
 * (`scanSecretPatterns`, `redactSecrets`, `redactCredentials`) can invoke `@betterleaks/sdk`
 * via `SharedArrayBuffer` + `Atomics.wait` + `MessagePort` without duplicating regex scanners.
 */

import { MessagePort, parentPort, workerData } from 'node:worker_threads';

import {
  createRedactor,
  createScanner,
  type Redactor,
  type Scanner,
} from '@betterleaks/sdk';
import { z } from 'zod';

const MAX_ENGINE_INPUT_BYTES = 64 * 1024 * 1024;
const KV_ONLY_RULE_IDS: ReadonlySet<string> = new Set([
  'generic-api-key',
  'generic-password',
  'kv-secret-assignment',
]);

const workerInitSchema = z.strictObject({
  configToml: z.string().min(1),
  signalBuffer: z.instanceof(SharedArrayBuffer),
});

const requestSchema = z.discriminatedUnion('op', [
  z.strictObject({
    op: z.literal('scan'),
    text: z.string(),
    includeKeyValueSecrets: z.boolean(),
  }),
  z.strictObject({
    op: z.literal('redact'),
    text: z.string(),
  }),
]);

export interface SyncWorkerScanReply {
  readonly ok: true;
  readonly text: string;
  readonly redactedCount: number;
  readonly matchedRules: readonly string[];
}

export interface SyncWorkerErrorReply {
  readonly ok: false;
  readonly nativeUnavailable: boolean;
  readonly message: string;
}

export type SyncWorkerReply = SyncWorkerScanReply | SyncWorkerErrorReply;

function isNativeAddonUnavailableError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return (
    message.includes('Betterleaks bindings support') ||
    message.includes('optional dependencies enabled') ||
    message.includes('Cannot find module') ||
    message.includes('ERR_DLOPEN_FAILED')
  );
}

function extractReplyPort(raw: unknown): MessagePort {
  if (
    typeof raw === 'object' &&
    raw !== null &&
    'replyPort' in raw &&
    raw.replyPort instanceof MessagePort
  ) {
    return raw.replyPort;
  }
  throw new Error('redact-sync-worker missing replyPort in workerData');
}

function extractInitParams(raw: unknown): {
  readonly configToml: string;
  readonly signalBuffer: SharedArrayBuffer;
  readonly replyPort: MessagePort;
} {
  if (typeof raw !== 'object' || raw === null || !('configToml' in raw) || !('signalBuffer' in raw)) {
    throw new Error('redact-sync-worker received malformed workerData');
  }
  const parsed = workerInitSchema.parse({
    configToml: raw.configToml,
    signalBuffer: raw.signalBuffer,
  });
  return {
    configToml: parsed.configToml,
    signalBuffer: parsed.signalBuffer,
    replyPort: extractReplyPort(raw),
  };
}

const initParams = extractInitParams(workerData);
const signal = new Int32Array(initParams.signalBuffer);
const replyPort = initParams.replyPort;

let scannerPromise: Promise<Scanner> | undefined;
let redactorPromise: Promise<Redactor> | undefined;

async function getEngines(): Promise<{ readonly scanner: Scanner; readonly redactor: Redactor }> {
  if (scannerPromise === undefined) {
    scannerPromise = createScanner({
      configToml: initParams.configToml,
      maxDecodeDepth: 5,
      maxInputBytes: MAX_ENGINE_INPUT_BYTES,
    });
  }
  if (redactorPromise === undefined) {
    redactorPromise = createRedactor({
      configToml: initParams.configToml,
      replacement: '[REDACTED]',
      maxDecodeDepth: 5,
      maxInputBytes: MAX_ENGINE_INPUT_BYTES,
    });
  }
  const [scanner, redactor] = await Promise.all([scannerPromise, redactorPromise]);
  return { scanner, redactor };
}

function sendReply(reply: SyncWorkerReply): void {
  replyPort.postMessage(reply);
  Atomics.store(signal, 0, 1);
  Atomics.notify(signal, 0, 1);
}

if (parentPort !== null) {
  parentPort.on('message', (rawMessage: unknown): void => {
    void (async (): Promise<void> => {
      const parsed = requestSchema.safeParse(rawMessage);
      if (!parsed.success) {
        sendReply({
          ok: false,
          nativeUnavailable: false,
          message: 'Invalid request sent to redact-sync-worker',
        });
        return;
      }

      try {
        const { scanner, redactor } = await getEngines();
        const req = parsed.data;
        if (req.op === 'redact') {
          const redacted = await redactor.redactText(req.text);
          sendReply({
            ok: true,
            text: redacted,
            redactedCount: redacted === req.text ? 0 : 1,
            matchedRules: [],
          });
          return;
        }

        const scanResult = await scanner.scanText(req.text);
        const filteredFindings = req.includeKeyValueSecrets
          ? scanResult.findings
          : scanResult.findings.filter((f): boolean => !KV_ONLY_RULE_IDS.has(f.rule_id));

        if (filteredFindings.length === 0) {
          sendReply({
            ok: true,
            text: req.text,
            redactedCount: 0,
            matchedRules: [],
          });
          return;
        }

        const matchedRules = [...new Set(filteredFindings.map((f): string => f.rule_id))].toSorted();
        const redacted = await redactor.redactText(req.text);
        sendReply({
          ok: true,
          text: redacted,
          redactedCount: Math.max(filteredFindings.length, redacted === req.text ? 0 : 1),
          matchedRules,
        });
      } catch (err) {
        // Reset cached promises if initialization failed so subsequent calls can report cleanly.
        scannerPromise = undefined;
        redactorPromise = undefined;
        sendReply({
          ok: false,
          nativeUnavailable: isNativeAddonUnavailableError(err),
          message: err instanceof Error ? err.message : String(err),
        });
      }
    })();
  });
}
