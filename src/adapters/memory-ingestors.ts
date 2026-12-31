/**
 * @fileoverview Canonical STS JSONL normalizer, deterministic secret scanning/redaction, and Slack
 * mrkdwn text normalization shared by the 2 canonical Memory Vault ingestion doors (Live Door
 * `FACTORY_EVENTS` + OTLP / opt-in Slack Events, and Batch signed `PUT` STS transcript upload).
 */

import { z } from 'zod';

import {
  extractPlausibleRepoFilePaths,
  extractStructuredToolCallPathCandidates,
  isPlausibleRepoFilePath,
  normalizePlausibleRepoFilePath,
} from '../domain/compaction.js';
import { PermanentFactoryError } from '../domain/errors.js';
import { sha256Hex } from '../domain/hash.js';
import {
  formatZone1LibraryIdiomCardsMarkdown,
  ingestLibraryIdiomCardsScopeSchema,
  MAX_ZONE1_LIBRARY_IDIOM_CARDS,
  parseLibraryIdiomCard,
  toLibraryIdiomMemoryFactDraft,
  type LibraryIdiomCard,
  type LibraryIdiomCardInput,
  type LibraryIdiomMemoryFactDraft,
} from '../domain/library-idiom-cards.js';
import {
  normalizeIsoUtcTimestamp,
  stsIngestOptionsSchema,
  stsMessageEnvelopeSchema,
  stsMessageSchema,
  stsSessionHeaderSchema,
  type IngestedConversation,
  type JsonObject,
  type JsonValue,
  type OnSecretMode,
  type SourceCard,
  type StsIngestOptions,
  type StsMessage,
  type StsSessionHeader,
  type StsToolCall,
  type TrimmedTurn,
} from '../domain/ingest-schemas.js';
import { scanSecretPatterns, type SecretScanResult } from './redact.js';

export type { SecretScanResult };
export { extractPlausibleRepoFilePaths, isPlausibleRepoFilePath, normalizePlausibleRepoFilePath };

const DEFAULT_TOOL_OUTPUT_HEAD_CHARS = 500;
const DEFAULT_TOOL_CALL_ARG_CHARS = 500;
const DEFAULT_EXCERPT_CHARS = 240;

/**
 * Scans `text` for credentials (`Authorization` headers, Bearer, AWS `AKIA...`, GitHub `ghp_`/`gho_`/`github_pat_`,
 * Slack `xoxb-`/`xoxp-`/webhooks, and PEM private keys).
 * In `'redact'` mode, replaces matched secrets; in `'drop'` mode, flags `dropped: true` with empty text.
 */
export function scanAndSanitizeSecrets(text: string, mode: OnSecretMode): SecretScanResult {
  return scanSecretPatterns(text, {
    mode,
    style: 'tag',
    includeKeyValueSecrets: false,
  });
}

function sha256Short(input: string): string {
  return sha256Hex(input).slice(0, 16);
}

function decodeUriComponentSafe(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function containsSecretText(text: string, includeKeyValueSecrets = true): boolean {
  const rawScan = scanSecretPatterns(text, {
    mode: 'redact',
    style: 'tag',
    includeKeyValueSecrets,
  });
  if (rawScan.redactedCount > 0) {
    return true;
  }
  const decoded = decodeUriComponentSafe(text);
  if (decoded !== text) {
    const decodedScan = scanSecretPatterns(decoded, {
      mode: 'redact',
      style: 'tag',
      includeKeyValueSecrets,
    });
    if (decodedScan.redactedCount > 0) {
      return true;
    }
  }
  return false;
}

function buildNeutralRedactedUrl(parsed: URL | null, rawUrl: string): string {
  const urlHash = sha256Hex(rawUrl).slice(0, 16);
  if (parsed !== null) {
    const protocol = parsed.protocol.toLowerCase();
    if ((protocol === 'http:' || protocol === 'https:') && !containsSecretText(parsed.origin)) {
      return `${parsed.origin}/redacted/${urlHash}`;
    }
  }
  return `https://redacted.invalid/redacted/${urlHash}`;
}

function skipSecretScan(text: string): SecretScanResult {
  return { text, redactedCount: 0, matchedRules: [], dropped: false };
}

function sanitizeConversationUrl(
  rawUrl: string,
  mode: OnSecretMode = 'redact',
  alreadyRedacted = false,
): { readonly url: string; readonly redactedCount: number } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new PermanentFactoryError(`Invalid conversation URL '${rawUrl}'`);
  }
  const protocol = parsed.protocol.toLowerCase();
  const isAllowedUrn =
    protocol === 'urn:' && parsed.pathname.toLowerCase().startsWith('badmachines:');
  if (
    protocol !== 'https:' &&
    protocol !== 'http:' &&
    protocol !== 'paperbox:' &&
    !isAllowedUrn
  ) {
    throw new PermanentFactoryError(
      `Unsupported conversation URL protocol '${parsed.protocol}' in '${rawUrl}'`,
    );
  }

  let redactedCount = 0;
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    parsed.username = '';
    parsed.password = '';
    redactedCount += 1;
  }

  if (alreadyRedacted) {
    return { url: parsed.toString(), redactedCount };
  }

  const strippedUrl = parsed.toString();
  const decodedStrippedUrl = decodeUriComponentSafe(strippedUrl);
  const fullRawScan = scanSecretPatterns(strippedUrl, {
    mode: 'redact',
    style: 'tag',
    includeKeyValueSecrets: false,
  });
  const fullDecodedScan = scanSecretPatterns(decodedStrippedUrl, {
    mode: 'redact',
    style: 'tag',
    includeKeyValueSecrets: false,
  });
  const fullUrlHits = Math.max(fullRawScan.redactedCount, fullDecodedScan.redactedCount);
  let finalUrl: string;
  if (fullUrlHits > 0) {
    redactedCount += fullUrlHits;
    if (mode === 'drop') {
      throw new PermanentFactoryError(
        'Refusing conversation ingestion under onSecret=drop: sourceUrl contains a recognized secret',
      );
    }
    finalUrl = buildNeutralRedactedUrl(parsed, rawUrl);
  } else {
    // Scan pathname segments (both raw and decoded) for secret tokens.
    const segments = parsed.pathname.split('/');
    let pathnameChanged = false;
    const cleanSegments = segments.map((seg): string => {
      if (seg.length === 0) {
        return seg;
      }
      const decoded = decodeUriComponentSafe(seg);
      const rawScan = scanSecretPatterns(seg, {
        mode: 'redact',
        style: 'tag',
        includeKeyValueSecrets: false,
      });
      const decodedScan = scanSecretPatterns(decoded, {
        mode: 'redact',
        style: 'tag',
        includeKeyValueSecrets: false,
      });
      const hits = Math.max(rawScan.redactedCount, decodedScan.redactedCount);
      if (hits > 0) {
        redactedCount += hits;
        pathnameChanged = true;
        return `redacted_${sha256Hex(seg).slice(0, 12)}`;
      }
      return seg;
    });
    if (pathnameChanged) {
      parsed.pathname = cleanSegments.join('/');
    }

    // Rebuild query parameters, scanning BOTH keys and values independently.
    const cleanParams = new URLSearchParams();
    let queryChanged = false;
    for (const [key, val] of parsed.searchParams.entries()) {
      const keyScan = scanSecretPatterns(key, {
        mode: 'redact',
        style: 'tag',
        includeKeyValueSecrets: false,
      });
      const decodedKeyScan = scanSecretPatterns(decodeUriComponentSafe(key), {
        mode: 'redact',
        style: 'tag',
        includeKeyValueSecrets: false,
      });
      const valScan = scanSecretPatterns(val, {
        mode: 'redact',
        style: 'tag',
        includeKeyValueSecrets: false,
      });
      const decodedValScan = scanSecretPatterns(decodeUriComponentSafe(val), {
        mode: 'redact',
        style: 'tag',
        includeKeyValueSecrets: false,
      });
      const kvScan = scanSecretPatterns(`${key}=${val}`, {
        mode: 'redact',
        style: 'tag',
        includeKeyValueSecrets: true,
      });
      const keyHits = Math.max(keyScan.redactedCount, decodedKeyScan.redactedCount);
      const valOrKvHits = Math.max(
        valScan.redactedCount,
        decodedValScan.redactedCount,
        kvScan.redactedCount,
      );
      if (keyHits > 0 || valOrKvHits > 0) {
        redactedCount += Math.max(keyHits, valOrKvHits);
        queryChanged = true;
        const paramHash = sha256Hex(`${key}=${val}`).slice(0, 12);
        cleanParams.append(`redacted_param_${paramHash}`, 'redacted');
      } else {
        cleanParams.append(key, val);
      }
    }
    if (queryChanged) {
      parsed.search = cleanParams.toString();
    }

    // Scan URL fragment/hash.
    if (parsed.hash.length > 1) {
      const hashBody = parsed.hash.slice(1);
      const decodedHash = decodeUriComponentSafe(hashBody);
      const rawHashScan = scanSecretPatterns(hashBody, {
        mode: 'redact',
        style: 'tag',
        includeKeyValueSecrets: true,
      });
      const decodedHashScan = scanSecretPatterns(decodedHash, {
        mode: 'redact',
        style: 'tag',
        includeKeyValueSecrets: true,
      });
      const hits = Math.max(rawHashScan.redactedCount, decodedHashScan.redactedCount);
      if (hits > 0) {
        redactedCount += hits;
        parsed.hash = `#redacted_${sha256Hex(hashBody).slice(0, 12)}`;
      }
    }

    if (mode === 'drop' && redactedCount > 0) {
      throw new PermanentFactoryError(
        'Refusing conversation ingestion under onSecret=drop: sourceUrl contains a recognized secret',
      );
    }

    finalUrl = parsed.toString();
  }

  // Belt-and-suspenders check on serialized URL to guarantee no credential ever survives.
  const finalRawScan = scanSecretPatterns(finalUrl, {
    mode: 'redact',
    style: 'tag',
    includeKeyValueSecrets: true,
  });
  const finalDecodedScan = scanSecretPatterns(decodeUriComponentSafe(finalUrl), {
    mode: 'redact',
    style: 'tag',
    includeKeyValueSecrets: true,
  });
  const finalHits = Math.max(finalRawScan.redactedCount, finalDecodedScan.redactedCount);
  if (finalHits > 0) {
    redactedCount += finalHits;
    if (mode === 'drop') {
      throw new PermanentFactoryError(
        'Refusing conversation ingestion under onSecret=drop: sourceUrl contains a recognized secret',
      );
    }
    finalUrl = buildNeutralRedactedUrl(parsed, rawUrl);
  }

  return { url: finalUrl, redactedCount };
}

function sanitizeIdentityField(
  rawValue: string,
  mode: OnSecretMode,
  fieldLabel: string,
  alreadyRedacted = false,
): { readonly value: string; readonly redactedCount: number } {
  if (alreadyRedacted) {
    return { value: rawValue, redactedCount: 0 };
  }
  const scan = scanSecretPatterns(rawValue, {
    mode: 'redact',
    style: 'tag',
    includeKeyValueSecrets: false,
  });
  if (scan.redactedCount === 0) {
    return { value: rawValue, redactedCount: 0 };
  }
  if (mode === 'drop') {
    throw new PermanentFactoryError(
      `Refusing conversation ingestion under onSecret=drop: ${fieldLabel} contains a recognized secret`,
    );
  }
  return {
    value: `redacted-id-${sha256Short(rawValue)}`,
    redactedCount: scan.redactedCount,
  };
}

function buildExcerpt(text: string, maxChars: number = DEFAULT_EXCERPT_CHARS): string {
  const compact = text.replaceAll(/\s+/g, ' ').trim();
  if (compact.length <= maxChars) {
    return compact;
  }
  if (maxChars <= 3) {
    return compact.slice(0, maxChars);
  }
  return `${compact.slice(0, maxChars - 3)}...`;
}

function extractFilePathsFromText(text: string): readonly string[] {
  return [...extractPlausibleRepoFilePaths(text)].toSorted();
}

export interface StsIngestResult {
  readonly conversation: IngestedConversation;
  readonly turns: readonly TrimmedTurn[];
  readonly sourceCards: readonly SourceCard[];
  readonly secretsRedacted: number;
  readonly droppedTurns: number;
}

function formatTrimmedToolOutput(text: string, headChars: number): string {
  if (headChars === 0) {
    return text.length === 0 ? '' : `[trimmed: ${text.length} chars]`;
  }
  if (text.length <= headChars) {
    return text;
  }
  const omitted = text.length - headChars;
  return `${text.slice(0, headChars)}\n[trimmed: ${omitted} chars]`;
}

function formatToolCallsSuffix(
  toolCalls: readonly NonNullable<StsMessage['toolCalls']>[number][],
  onSecret: OnSecretMode,
  alreadyRedacted = false,
): { readonly suffix: string; readonly redactedCount: number; readonly dropped: boolean } {
  const scanField = (value: string): SecretScanResult =>
    alreadyRedacted ? skipSecretScan(value) : scanAndSanitizeSecrets(value, onSecret);
  let redactedCount = 0;
  const formatted: string[] = [];
  for (const call of toolCalls) {
    const idScan = scanField(call.id);
    if (idScan.dropped) {
      return { suffix: '', redactedCount: idScan.redactedCount, dropped: true };
    }
    const nameScan = scanField(call.name);
    if (nameScan.dropped) {
      return {
        suffix: '',
        redactedCount: idScan.redactedCount + nameScan.redactedCount,
        dropped: true,
      };
    }
    const argsScan = scanField(call.arguments);
    if (argsScan.dropped) {
      return {
        suffix: '',
        redactedCount: idScan.redactedCount + nameScan.redactedCount + argsScan.redactedCount,
        dropped: true,
      };
    }
    let summaryPart = '';
    let summaryRedactions = 0;
    if (call.outputSummary !== undefined && call.outputSummary.length > 0) {
      const summaryScan = scanField(call.outputSummary);
      if (summaryScan.dropped) {
        return {
          suffix: '',
          redactedCount:
            idScan.redactedCount +
            nameScan.redactedCount +
            argsScan.redactedCount +
            summaryScan.redactedCount,
          dropped: true,
        };
      }
      summaryRedactions = summaryScan.redactedCount;
      summaryPart = ` => ${summaryScan.text}`;
    }

    redactedCount +=
      idScan.redactedCount + nameScan.redactedCount + argsScan.redactedCount + summaryRedactions;
    const trimmedArgs =
      argsScan.text.length <= DEFAULT_TOOL_CALL_ARG_CHARS
        ? argsScan.text
        : `${argsScan.text.slice(0, DEFAULT_TOOL_CALL_ARG_CHARS)}...[trimmed]`;
    formatted.push(`[tool_call:${nameScan.text}] ${trimmedArgs}${summaryPart}`);
  }
  return { suffix: formatted.join('\n'), redactedCount, dropped: false };
}

function normalizeStsMessagesToResult(
  header: StsSessionHeader | null,
  rawMessages: readonly StsMessage[],
  opts: StsIngestOptions,
  fallbackHashInput: string,
): StsIngestResult {
  if (rawMessages.length === 0) {
    throw new PermanentFactoryError('STS JSONL must contain at least one message');
  }

  const onSecret: OnSecretMode = opts.onSecret ?? 'redact';
  const toolOutputHeadChars = opts.toolOutputHeadChars ?? DEFAULT_TOOL_OUTPUT_HEAD_CHARS;
  const dropReasoning = opts.dropReasoning ?? true;
  const alreadyRedacted = opts.alreadyRedacted === true;
  const scanField = (value: string, mode: OnSecretMode = onSecret): SecretScanResult =>
    alreadyRedacted ? skipSecretScan(value) : scanAndSanitizeSecrets(value, mode);

  const repo = (opts.repo ?? header?.repo ?? '').trim().toLowerCase();
  if (repo.length === 0 || !repo.includes('/')) {
    throw new PermanentFactoryError(
      'STS ingestion requires a valid owner/repo via options.repo or session header repo',
    );
  }

  let secretsRedacted = 0;
  let safeHeaderId: string | undefined;
  if (header?.id !== undefined) {
    const idScan = sanitizeIdentityField(header.id, onSecret, 'header.id', alreadyRedacted);
    secretsRedacted += idScan.redactedCount;
    safeHeaderId = idScan.value;
  }
  let safeOptsConversationId: string | undefined;
  if (opts.conversationId !== undefined) {
    const convScan = sanitizeIdentityField(
      opts.conversationId,
      onSecret,
      'options.conversationId',
      alreadyRedacted,
    );
    secretsRedacted += convScan.redactedCount;
    safeOptsConversationId = convScan.value;
  }

  const externalId = safeHeaderId ?? safeOptsConversationId ?? `sts-${sha256Short(fallbackHashInput)}`;
  const tenantPrefix = opts.tenantId === undefined ? '' : `${opts.tenantId}:`;
  const conversationId = safeOptsConversationId ?? `sts:${tenantPrefix}${repo}:${externalId}`;
  const urlScan = sanitizeConversationUrl(
    opts.sourceUrl ?? `paperbox://sessions/${encodeURIComponent(externalId)}`,
    onSecret,
    alreadyRedacted,
  );
  const sourceUrl = urlScan.url;
  secretsRedacted += urlScan.redactedCount;
  const createdAt = header?.started_at ?? rawMessages[0]?.timestamp ?? new Date().toISOString();

  let droppedTurns = 0;
  const turns: TrimmedTurn[] = [];
  const sourceCards: SourceCard[] = [];
  const allFiles = new Set<string>();

  for (let i = 0; i < rawMessages.length; i += 1) {
    const msg = rawMessages[i];
    if (msg === undefined) {
      continue;
    }

    // Secret scan always runs BEFORE trimming so truncation never splits a secret token.
    const contentScan = scanField(msg.content);
    if (contentScan.dropped) {
      droppedTurns += 1;
      secretsRedacted += contentScan.redactedCount;
      continue;
    }

    let toolCallsSuffix = '';
    let toolCallsRedacted = 0;
    if (msg.toolCalls !== undefined && msg.toolCalls.length > 0) {
      const toolScan = formatToolCallsSuffix(msg.toolCalls, onSecret, alreadyRedacted);
      if (toolScan.dropped) {
        droppedTurns += 1;
        secretsRedacted += contentScan.redactedCount + toolScan.redactedCount;
        continue;
      }
      toolCallsSuffix = toolScan.suffix;
      toolCallsRedacted = toolScan.redactedCount;
    }

    let turnText =
      msg.role === 'tool'
        ? formatTrimmedToolOutput(contentScan.text, toolOutputHeadChars)
        : contentScan.text;

    let reasoningRedacted = 0;
    if (!dropReasoning && msg.reasoningContent !== undefined && msg.reasoningContent.length > 0) {
      const reasoningScan = scanField(msg.reasoningContent);
      if (reasoningScan.dropped) {
        droppedTurns += 1;
        secretsRedacted +=
          contentScan.redactedCount + toolCallsRedacted + reasoningScan.redactedCount;
        continue;
      }
      reasoningRedacted = reasoningScan.redactedCount;
      turnText = `${turnText}\n[reasoning]\n${reasoningScan.text}`;
    }

    if (toolCallsSuffix.length > 0) {
      turnText = turnText.length > 0 ? `${turnText}\n${toolCallsSuffix}` : toolCallsSuffix;
    }

    const rawActor =
      msg.actor ??
      (msg.role === 'assistant' ? (msg.model ?? header?.harness ?? 'assistant') : msg.role);
    const actorScan = scanField(rawActor);
    if (actorScan.dropped) {
      droppedTurns += 1;
      secretsRedacted +=
        contentScan.redactedCount + toolCallsRedacted + reasoningRedacted + actorScan.redactedCount;
      continue;
    }

    const rawModelId = msg.model ?? (msg.role === 'assistant' ? header?.model : undefined);
    let sanitizedModelId: string | undefined;
    let modelIdRedacted = 0;
    if (rawModelId !== undefined) {
      const modelScan = scanField(rawModelId);
      if (modelScan.dropped) {
        droppedTurns += 1;
        secretsRedacted +=
          contentScan.redactedCount +
          toolCallsRedacted +
          reasoningRedacted +
          actorScan.redactedCount +
          modelScan.redactedCount;
        continue;
      }
      sanitizedModelId = modelScan.text;
      modelIdRedacted = modelScan.redactedCount;
    }

    if (msg.toolCallId !== undefined) {
      const toolCallIdScan = scanField(msg.toolCallId);
      if (toolCallIdScan.dropped) {
        droppedTurns += 1;
        secretsRedacted +=
          contentScan.redactedCount +
          toolCallsRedacted +
          reasoningRedacted +
          actorScan.redactedCount +
          modelIdRedacted +
          toolCallIdScan.redactedCount;
        continue;
      }
      secretsRedacted += toolCallIdScan.redactedCount;
    }

    const turnRedactions =
      contentScan.redactedCount +
      toolCallsRedacted +
      reasoningRedacted +
      actorScan.redactedCount +
      modelIdRedacted;
    secretsRedacted += turnRedactions;

    const turnFileSet = new Set<string>(extractFilePathsFromText(turnText));
    for (const call of msg.toolCalls ?? []) {
      for (const rawToolPath of extractStructuredToolCallPathCandidates(call.arguments)) {
        const valid = normalizePlausibleRepoFilePath(rawToolPath, {
          allowSingleSegmentWithExtension: true,
        });
        if (valid !== null) {
          turnFileSet.add(valid);
        }
      }
    }
    const turnFiles = [...turnFileSet].toSorted();
    for (const filePath of turnFiles) {
      allFiles.add(filePath);
    }

    const turnTimestamp = msg.timestamp ?? createdAt;
    const turnIndex = turns.length;

    turns.push({
      turnIndex,
      role: msg.role,
      actor: actorScan.text,
      ...(sanitizedModelId === undefined ? {} : { modelId: sanitizedModelId }),
      content: turnText,
      files: turnFiles,
      sourceUrl,
      createdAt: turnTimestamp,
      secretsRedacted: turnRedactions,
    });
  }

  const rawTitle = opts.title ?? header?.name ?? `STS session ${externalId}`;
  const titleScan = scanField(rawTitle, 'redact');
  secretsRedacted += titleScan.redactedCount;
  const rawSummary = opts.summary ?? header?.summary ?? '';
  const summaryScan = scanField(rawSummary, 'redact');
  secretsRedacted += summaryScan.redactedCount;

  let sanitizedHarness: string | undefined;
  if (header?.harness !== undefined) {
    const scan = scanField(header.harness, 'redact');
    secretsRedacted += scan.redactedCount;
    sanitizedHarness = scan.text;
  }
  let sanitizedCwd: string | undefined;
  if (header?.cwd !== undefined) {
    const scan = scanField(header.cwd, 'redact');
    secretsRedacted += scan.redactedCount;
    sanitizedCwd = scan.text;
  }
  let sanitizedModel: string | undefined;
  if (header?.model !== undefined) {
    const scan = scanField(header.model, 'redact');
    secretsRedacted += scan.redactedCount;
    sanitizedModel = scan.text;
  }

  for (const turn of turns) {
    sourceCards.push({
      title: titleScan.text,
      sourceType: 'sts',
      url: sourceUrl,
      turnIndex: turn.turnIndex,
      excerpt: buildExcerpt(turn.content),
      repo,
      timestamp: turn.createdAt,
    });
  }

  const metadata: JsonObject = {
    ...(sanitizedHarness === undefined ? {} : { harness: sanitizedHarness }),
    ...(sanitizedCwd === undefined ? {} : { cwd: sanitizedCwd }),
    ...(sanitizedModel === undefined ? {} : { model: sanitizedModel }),
    onSecret,
    toolOutputHeadChars,
    dropReasoning,
    secretsRedacted,
    droppedTurns,
  };

  return {
    conversation: {
      conversationId,
      ...(opts.tenantId === undefined ? {} : { tenantId: opts.tenantId }),
      repo,
      sourceType: 'sts',
      sourceUrl,
      externalId,
      title: titleScan.text,
      summary: summaryScan.text,
      files: [...allFiles].toSorted(),
      metadata,
      createdAt,
    },
    turns,
    sourceCards,
    secretsRedacted,
    droppedTurns,
  };
}

/** Structural input matching `StsTurn` from `session-harvester.ts` without creating import cycles. */
export interface HarvestedStsTurnInput {
  readonly role: StsMessage['role'];
  readonly content: string;
  readonly toolCalls?: readonly {
    readonly id?: string;
    readonly name: string;
    readonly arguments?: string;
    readonly outputSummary?: string;
  }[];
  readonly toolCallId?: string;
  readonly timestamp?: string;
  readonly model?: string;
}

/** Structural input matching `StsSessionHeader` from `session-harvester.ts` without creating import cycles. */
export interface HarvestedStsHeaderInput {
  readonly harness: string;
  readonly id: string;
  readonly name?: string;
  readonly summary?: string;
  readonly cwd?: string;
  readonly repo?: string;
  readonly startedAt?: string;
  readonly endedAt?: string;
  readonly model?: string;
}

/**
 * Converts already-parsed coordinator turns directly into normalized `TrimmedTurn[]` (and
 * `StsIngestResult`), bypassing intermediate `JSON.stringify` + `JSON.parse` serialization.
 */
export function ingestHarvestedTurns(
  header: HarvestedStsHeaderInput | null,
  rawTurns: readonly HarvestedStsTurnInput[],
  options: StsIngestOptions = {},
): StsIngestResult {
  const parsedOpts = stsIngestOptionsSchema.safeParse(options);
  if (!parsedOpts.success) {
    const detail = parsedOpts.error.issues
      .map((issue) => `${issue.path.join('.') || '<options>'}: ${issue.message}`)
      .join('; ');
    throw new PermanentFactoryError(`Invalid STS ingest options: ${detail}`);
  }
  const normalizedHeader: StsSessionHeader | null =
    header === null
      ? null
      : {
          type: 'session',
          harness: header.harness,
          id: header.id,
          ...(header.name === undefined ? {} : { name: header.name }),
          ...(header.summary === undefined ? {} : { summary: header.summary }),
          ...(header.cwd === undefined ? {} : { cwd: header.cwd }),
          ...(header.repo === undefined ? {} : { repo: header.repo }),
          ...(header.startedAt === undefined
            ? {}
            : { started_at: normalizeIsoUtcTimestamp(header.startedAt) ?? header.startedAt }),
          ...(header.endedAt === undefined
            ? {}
            : { ended_at: normalizeIsoUtcTimestamp(header.endedAt) ?? header.endedAt }),
          ...(header.model === undefined ? {} : { model: header.model }),
        };

  const messages: StsMessage[] = rawTurns.map((turn): StsMessage => {
    const toolCalls: StsToolCall[] | undefined =
      turn.toolCalls === undefined
        ? undefined
        : turn.toolCalls.map((call, idx): StsToolCall => {
            const rawId = call.id?.trim() ?? '';
            const rawName = call.name.trim();
            return {
              id: rawId.length > 0 ? rawId : `tool-${idx + 1}`,
              name: rawName.length > 0 ? rawName : 'unknown_tool',
              arguments: call.arguments ?? '',
              ...(call.outputSummary === undefined ? {} : { outputSummary: call.outputSummary }),
            };
          });
    const normalizedTs = normalizeIsoUtcTimestamp(turn.timestamp);
    return {
      role: turn.role,
      content: turn.content,
      ...(toolCalls === undefined ? {} : { toolCalls }),
      ...(turn.toolCallId === undefined ? {} : { toolCallId: turn.toolCallId }),
      ...(normalizedTs === undefined
        ? {}
        : { timestamp: normalizedTs }),
      ...(turn.model === undefined ? {} : { model: turn.model }),
    };
  });

  return normalizeStsMessagesToResult(
    normalizedHeader,
    messages,
    parsedOpts.data,
    normalizedHeader?.id ?? `turns-${messages.length}`,
  );
}

/**
 * Parses and normalizes STS JSONL:
 * - Preserves `user` and `assistant` turns verbatim (after secret scan).
 * - Trims `tool` outputs to `toolOutputHeadChars` (default 500) and drops verbose `reasoningContent`.
 * - Applies `onSecret: 'redact' | 'drop'` across every turn and header text before trimming.
 */
export function ingestStsJsonl(
  jsonlText: string,
  options: StsIngestOptions = {},
): StsIngestResult {
  const parsedOpts = stsIngestOptionsSchema.safeParse(options);
  if (!parsedOpts.success) {
    const detail = parsedOpts.error.issues
      .map((issue) => `${issue.path.join('.') || '<options>'}: ${issue.message}`)
      .join('; ');
    throw new PermanentFactoryError(`Invalid STS ingest options: ${detail}`);
  }
  const opts = parsedOpts.data;

  const lines = jsonlText.replaceAll('\r\n', '\n').split('\n');
  let header: StsSessionHeader | null = null;
  const rawMessages: StsMessage[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const trimmed = (lines[i] ?? '').trim();
    if (trimmed.length === 0) {
      continue;
    }
    let parsedJson: JsonValue;
    try {
      const validatedJson = z.json().safeParse(JSON.parse(trimmed));
      if (!validatedJson.success) {
        throw new PermanentFactoryError(`Non-JSON value in STS JSONL on line ${lineNo}`);
      }
      parsedJson = validatedJson.data;
    } catch (err) {
      if (err instanceof PermanentFactoryError) {
        throw err;
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new PermanentFactoryError(`Invalid JSON in STS JSONL on line ${lineNo}: ${msg}`);
    }

    if (header === null && rawMessages.length === 0) {
      const headerAttempt = stsSessionHeaderSchema.safeParse(parsedJson);
      if (headerAttempt.success) {
        header = headerAttempt.data;
        continue;
      }
    }

    const envelopeAttempt = stsMessageEnvelopeSchema.safeParse(parsedJson);
    if (envelopeAttempt.success) {
      rawMessages.push(envelopeAttempt.data.message);
      continue;
    }

    const bareAttempt = stsMessageSchema.safeParse(parsedJson);
    if (bareAttempt.success) {
      rawMessages.push(bareAttempt.data);
      continue;
    }

    throw new PermanentFactoryError(`Invalid STS message on line ${lineNo}`);
  }

  return normalizeStsMessagesToResult(header, rawMessages, opts, jsonlText);
}

/** Normalizes Slack mrkdwn links, user/channel mentions, and HTML entities into clean UTF-8 text. */
export function normalizeSlackMrkdwn(rawText: string): string {
  return rawText
    .replace(/<!subteam\^[A-Za-z0-9]+\|([^>]+)>/g, '$1')
    .replace(/<!(here|channel|everyone)(?:\|[^>]+)?>/g, '@$1')
    .replace(/<@([A-Za-z0-9]+)\|([^>]+)>/g, '@$2')
    .replace(/<@([A-Za-z0-9]+)>/g, '@$1')
    .replace(/<#([A-Za-z0-9]+)\|([^>]+)>/g, '#$2')
    .replace(/<#([A-Za-z0-9]+)>/g, '#$1')
    .replace(/<mailto:[^|>]+?\|([^>]+)>/g, '$1')
    .replace(/<mailto:([^>]+)>/g, '$1')
    .replace(/<(https?:\/\/[^|>]+)\|([^>]+)>/g, '$2 ($1)')
    .replace(/<(https?:\/\/[^>]+)>/g, '$1')
    .replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>');
}

/** Input accepted by `ingestLibraryIdiomCards` for Memory Vault Zone 1 distillation. */
export interface IngestLibraryIdiomCardsInput {
  readonly tenantId: string;
  readonly repo: string;
  readonly baseSha?: string;
  readonly cards: readonly LibraryIdiomCardInput[];
  readonly onSecret?: OnSecretMode;
  readonly maxZone1Lines?: number;
}

/** Validated, secret-scrubbed Memory Vault Zone 1 library idiom card ingestion result. */
export interface IngestLibraryIdiomCardsResult {
  readonly tenantId: string;
  readonly repo: string;
  readonly baseSha?: string;
  readonly cards: readonly LibraryIdiomCard[];
  readonly factInputs: readonly LibraryIdiomMemoryFactDraft[];
  readonly zone1Markdown: string;
  readonly cardIds: readonly string[];
  readonly secretsRedacted: number;
  readonly droppedCards: number;
}

/**
 * Validates, secret-scans, deduplicates, and formats version-pinned, source-verified `nbx` Hub
 * Dependency Box library idiom/anti-pattern cards for Memory Vault Zone 1 ingestion and
 * cache-safe prefix rendering.
 */
export function ingestLibraryIdiomCards(
  input: IngestLibraryIdiomCardsInput,
): IngestLibraryIdiomCardsResult {
  const parsedScope = ingestLibraryIdiomCardsScopeSchema.safeParse({
    tenantId: input.tenantId,
    repo: input.repo,
    ...(input.baseSha === undefined ? {} : { baseSha: input.baseSha }),
  });
  if (!parsedScope.success) {
    const detail = parsedScope.error.issues
      .map((issue): string => `${issue.path.join('.') || '<scope>'}: ${issue.message}`)
      .join('; ');
    throw new PermanentFactoryError(`Invalid library idiom cards ingest scope: ${detail}`);
  }
  if (input.cards.length > MAX_ZONE1_LIBRARY_IDIOM_CARDS) {
    throw new PermanentFactoryError(
      `Too many library idiom cards (${input.cards.length} exceeds cap ${MAX_ZONE1_LIBRARY_IDIOM_CARDS})`,
    );
  }

  const onSecret: OnSecretMode = input.onSecret ?? 'redact';
  let secretsRedacted = 0;
  let droppedCards = 0;
  const dedupedById = new Map<string, LibraryIdiomCard>();

  for (const rawCard of input.cards) {
    const validated = parseLibraryIdiomCard(rawCard);

    const titleScan = scanAndSanitizeSecrets(validated.title, onSecret);
    const guidanceScan = scanAndSanitizeSecrets(validated.guidance, onSecret);
    const symbolScan =
      validated.symbol === undefined
        ? { text: '', redactedCount: 0, dropped: false }
        : scanAndSanitizeSecrets(validated.symbol, onSecret);
    const doScan =
      validated.doExample === undefined
        ? { text: '', redactedCount: 0, dropped: false }
        : scanAndSanitizeSecrets(validated.doExample, onSecret);
    const dontScan =
      validated.dontExample === undefined
        ? { text: '', redactedCount: 0, dropped: false }
        : scanAndSanitizeSecrets(validated.dontExample, onSecret);
    const pathScan = scanAndSanitizeSecrets(validated.sourceCitation.filePath, onSecret);

    const cardRedactions =
      titleScan.redactedCount +
      guidanceScan.redactedCount +
      symbolScan.redactedCount +
      doScan.redactedCount +
      dontScan.redactedCount +
      pathScan.redactedCount;
    secretsRedacted += cardRedactions;

    if (
      titleScan.dropped ||
      guidanceScan.dropped ||
      symbolScan.dropped ||
      doScan.dropped ||
      dontScan.dropped ||
      pathScan.dropped
    ) {
      droppedCards += 1;
      continue;
    }

    const sanitizedCard = parseLibraryIdiomCard({
      cardId: validated.cardId,
      hubRef: validated.hubRef,
      packageName: validated.packageName,
      version: validated.version,
      cardKind: validated.cardKind,
      title: titleScan.text,
      guidance: guidanceScan.text,
      ...(validated.symbol === undefined ? {} : { symbol: symbolScan.text }),
      sourceVerified: true,
      sourceCitation: {
        filePath: pathScan.text,
        startLine: validated.sourceCitation.startLine,
        ...(validated.sourceCitation.endLine === undefined
          ? {}
          : { endLine: validated.sourceCitation.endLine }),
        ...(validated.sourceCitation.boxDigest === undefined
          ? {}
          : { boxDigest: validated.sourceCitation.boxDigest }),
      },
      ...(validated.doExample === undefined ? {} : { doExample: doScan.text }),
      ...(validated.dontExample === undefined ? {} : { dontExample: dontScan.text }),
      ...(validated.tags.length === 0 ? {} : { tags: validated.tags }),
    });

    dedupedById.set(sanitizedCard.cardId, sanitizedCard);
  }

  const orderedCards = [...dedupedById.values()].toSorted((left, right): number => {
    const pkgDiff = left.packageName.localeCompare(right.packageName);
    if (pkgDiff !== 0) {
      return pkgDiff;
    }
    const verDiff = left.version.localeCompare(right.version);
    if (verDiff !== 0) {
      return verDiff;
    }
    const kindDiff = left.cardKind.localeCompare(right.cardKind);
    if (kindDiff !== 0) {
      return kindDiff;
    }
    const titleDiff = left.title.localeCompare(right.title);
    if (titleDiff !== 0) {
      return titleDiff;
    }
    return left.cardId.localeCompare(right.cardId);
  });

  const normalizedRepo = parsedScope.data.repo.toLowerCase();
  const factInputs = orderedCards.map(
    (card): LibraryIdiomMemoryFactDraft =>
      toLibraryIdiomMemoryFactDraft({
        tenantId: parsedScope.data.tenantId,
        repo: normalizedRepo,
        ...(parsedScope.data.baseSha === undefined ? {} : { baseSha: parsedScope.data.baseSha }),
        card,
      }),
  );

  const formatted = formatZone1LibraryIdiomCardsMarkdown({
    cards: orderedCards,
    ...(input.maxZone1Lines === undefined ? {} : { maxLines: input.maxZone1Lines }),
  });

  return {
    tenantId: parsedScope.data.tenantId,
    repo: normalizedRepo,
    ...(parsedScope.data.baseSha === undefined ? {} : { baseSha: parsedScope.data.baseSha }),
    cards: orderedCards,
    factInputs,
    zone1Markdown: formatted.markdown,
    cardIds: formatted.cardIds,
    secretsRedacted,
    droppedCards,
  };
}
