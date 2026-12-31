/**
 * @fileoverview Coordinator session harvester delegating Claude Code, Codex CLI, Antigravity,
 * Cursor (`agent-transcripts/` JSONL + `state.vscdb`), and OpenCode (`opencode.db`) parsing to
 * `huihua@0.4.10`, layered with Factory's STS JSONL emission, secret redaction/drop policies,
 * Gemini CLI JSON parsing, Antigravity enrichment, and git-root-normalized path extraction.
 */

import crypto from 'node:crypto';
import type { Dirent } from 'node:fs';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync, type SQLOutputValue } from 'node:sqlite';

import type {
  ContentBlock as HuihuaContentBlock,
  RawRecord as HuihuaRawRecord,
  ScanEvent as HuihuaScanEvent,
  Session as HuihuaSession,
  SessionEvent as HuihuaSessionEvent,
  SessionRef as HuihuaSessionRef,
  Timestamp as HuihuaTimestamp,
} from 'huihua';
import { antigravityProvider } from 'huihua/providers/antigravity';
import { claudeProvider } from 'huihua/providers/claude';
import { codexProvider } from 'huihua/providers/codex';
import { cursorProvider } from 'huihua/providers/cursor';
import { opencodeProvider } from 'huihua/providers/opencode';

import {
  extractPlausibleRepoFilePaths,
  extractStructuredToolCallPathCandidates,
  extractUnifiedDiffFilePaths,
  normalizePlausibleRepoFilePath,
} from '../domain/compaction.js';
import { PermanentFactoryError } from '../domain/errors.js';
import { normalizeIsoUtcTimestamp } from '../domain/ingest-schemas.js';
import { repoSlugSchema } from '../domain/schemas.js';
import { buildScrubbedEnv, runProcess, SAFE_GIT_ARGS } from './process.js';
import { redactCheckpointSecrets, scanSecretPatterns, stripBase64Images } from './redact.js';

const DEFAULT_TOOL_OUTPUT_HEAD_CHARS = 500;
const DEFAULT_MAX_HARVEST_FILES = 500;
const SQLITE_BUSY_TIMEOUT_MS = 2_000;
const GIT_TOPLEVEL_TIMEOUT_MS = 3_000;
const CLAUDE_SUBAGENT_PATH_RE = /(?:^|[\\/])([^\\/]+)[\\/]subagents(?:[\\/].*)?[\\/](agent-[^\\/]+)\.jsonl$/i;
const CURSOR_AGENT_TRANSCRIPTS_SEGMENT_RE = /(?:^|[\\/])agent-transcripts(?:[\\/]|$)/i;

const FULL_HEX_SHA_RE = /\b[0-9a-f]{40}\b/gi;
const CONTEXT_SHORT_SHA_RE = /\b(?:commit|sha|rev(?:ision)?|head)\s*[:=#]?\s*([0-9a-f]{7,40})\b/gi;
const MIXED_SHORT_SHA_RE = /\b(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]{7,12}\b/g;

const AGY_ADDITIONAL_METADATA_RE = /<ADDITIONAL_METADATA>[\s\S]*?(?:<\/ADDITIONAL_METADATA>|$)/g;
const AGY_USER_SETTINGS_CHANGE_RE = /<USER_SETTINGS_CHANGE>[\s\S]*?(?:<\/USER_SETTINGS_CHANGE>|$)/g;
const AGY_CLOSED_USER_REQUEST_RE = /<USER_REQUEST>([\s\S]*?)<\/USER_REQUEST>/;
const AGY_OPEN_USER_REQUEST_RE = /<USER_REQUEST>([\s\S]*)$/;

const HUIHUA_NON_CONVERSATION_SYSTEM_TYPES = new Set([
  'session_meta',
  'turn_context',
  'compacted',
  'task_complete',
  'turn_aborted',
  'collab_agent_spawn_begin',
  'subagent_metadata',
  'desktop_metadata',
  'custom-title',
  'composerData',
  'cursor_persisted_metadata',
  'cursor_persisted_meta',
  'cursor_conversation_root',
  'cursor_agent_turn',
  'cursor_assistant_step',
  'session',
  'session_v2',
  'message_metadata',
  'step-start',
  'snapshot',
  'compaction',
]);

/** Supported coordinator transcript formats. */
export const TRANSCRIPT_FORMATS = [
  'claude-code',
  'codex',
  'gemini-cli',
  'opencode',
  'cursor',
  'antigravity',
] as const;
export type TranscriptFormat = (typeof TRANSCRIPT_FORMATS)[number];

/** Aggregated LLM token usage extracted directly from transcript metadata (e.g. Antigravity `PLANNER_RESPONSE`). */
export interface StsTokenUsage {
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly cachedInputTokens?: number;
  readonly totalTokens: number;
}

/** Secret-handling mode applied to transcript turns before trimming and export. */
export type SecretHandlingMode = 'redact' | 'drop';

/** Normalized STS tool call attached to an assistant turn. */
export interface StsToolCall {
  readonly id?: string;
  readonly name: string;
  readonly arguments?: string;
  readonly outputSummary?: string;
}

/** Normalized STS message turn. */
export interface StsTurn {
  readonly role: 'user' | 'assistant' | 'tool' | 'system';
  readonly content: string;
  readonly toolCalls?: readonly StsToolCall[];
  readonly toolCallId?: string;
  readonly timestamp?: string;
  readonly model?: string;
}

/** STS JSONL header line (`type: "session"`). */
export interface StsSessionHeader {
  readonly type: 'session';
  readonly harness: TranscriptFormat;
  readonly id: string;
  readonly tenantId: string;
  readonly repo: string;
  readonly parentSessionId?: string;
  readonly isSidechain?: boolean;
  readonly cwd?: string;
  readonly summary?: string;
  readonly startedAt?: string;
  readonly endedAt?: string;
  readonly model?: string;
  readonly tokenUsage?: StsTokenUsage;
  readonly skippedLines: number;
  readonly secretsRedacted: number;
  readonly turnsDropped: number;
}

/** Normalized, sanitized output produced by `parseCoordinatorTranscript` and `harvestSessionDirectory`. */
export interface HarvestedSessionRecord {
  readonly sessionId: string;
  readonly tenantId: string;
  readonly repo: string;
  readonly format: TranscriptFormat;
  readonly parentSessionId?: string;
  readonly isSidechain?: boolean;
  readonly header: StsSessionHeader;
  readonly turns: readonly StsTurn[];
  readonly stsJsonl: string;
  readonly touchedFiles: readonly string[];
  readonly commitShas: readonly string[];
  readonly tokenUsage?: StsTokenUsage;
  readonly skippedLines: number;
  readonly secretsRedacted: number;
  readonly turnsDropped: number;
  readonly sourcePath?: string;
}

/** Options accepted by `parseCoordinatorTranscript`. */
export interface ParseCoordinatorTranscriptOptions {
  readonly format: TranscriptFormat;
  readonly tenantId: string;
  readonly repo: string;
  readonly sessionId?: string;
  readonly fallbackSessionId?: string;
  readonly onSecret?: SecretHandlingMode;
  readonly toolOutputHeadChars?: number;
  readonly sourcePath?: string;
  readonly gitRoot?: string;
  /**
   * When `true`, trailing bytes without a terminating newline are treated as an incomplete
   * in-flight JSONL line rather than being parsed and counted as `skippedLines`.
   */
  readonly allowTrailingPartialLine?: boolean;
  /**
   * When `true`, strips/blanks `role: 'system'` prompt content (e.g. bulky Antigravity system
   * prompt preambles) before STS emission.
   */
  readonly blankSystemPrompts?: boolean;
  /**
   * When `true`, caller asserts the transcript was already redacted at the client edge
   * (skipping redundant per-field secret scans while preserving parsing, trimming, and validation).
   * Defaults to `false` so direct callers stay fail-closed.
   */
  readonly alreadyRedacted?: boolean;
  /**
   * When `true`, skips serializing `stsJsonl` (leaving it `''`) for callers that consume
   * `turns` directly without an intermediate `JSON.stringify` + `JSON.parse` round-trip.
   */
  readonly skipStsJsonl?: boolean;
}

/** Options accepted by `harvestSessionDirectory`. */
export interface HarvestSessionDirectoryOptions {
  readonly dirPath: string;
  readonly format?: TranscriptFormat | 'auto';
  readonly tenantId: string;
  readonly repo: string;
  readonly onSecret?: SecretHandlingMode;
  readonly toolOutputHeadChars?: number;
  readonly maxFiles?: number;
  readonly gitRoot?: string;
  readonly blankSystemPrompts?: boolean;
}

/** Options accepted by read-only SQLite transcript harvesters (`opencode.db`, Cursor `state.vscdb`). */
export interface HarvestSqliteTranscriptOptions {
  readonly tenantId: string;
  readonly repo: string;
  readonly onSecret?: SecretHandlingMode;
  readonly toolOutputHeadChars?: number;
  readonly gitRoot?: string;
}

/** Result of splitting streaming JSONL text into newline-complete records and any trailing incomplete line. */
export interface SplitCompleteJsonlLinesResult {
  readonly completeText: string;
  readonly completeByteLength: number;
  readonly trailingPartial: string;
}

/** Structured error entry recorded when a single transcript file cannot be harvested. */
export interface HarvestFileError {
  readonly filePath: string;
  readonly error: string;
}

/** Result returned by `harvestSessionDirectory`. */
export interface HarvestDirectoryResult {
  readonly sessions: readonly HarvestedSessionRecord[];
  readonly totalFiles: number;
  readonly totalSkippedLines: number;
  readonly truncated: boolean;
  readonly errors: readonly HarvestFileError[];
}

export type HarvestResult = HarvestDirectoryResult;

interface RawTurnEntry {
  readonly turn: StsTurn;
  readonly codexSource?: 'response_item' | 'event_msg';
  readonly coalesceKey?: string;
}

interface RawExtractedState {
  sessionId: string | undefined;
  parentSessionId: string | undefined;
  isSidechain: boolean;
  cwd: string | undefined;
  summary: string | undefined;
  model: string | undefined;
  startedAt: string | undefined;
  endedAt: string | undefined;
  turns: RawTurnEntry[];
  skippedLines: number;
  codexResponseMessageKeys: Set<string>;
  inputTokens: number;
  outputTokens: number;
  cachedInputTokens: number;
}

interface ExtractedBlocks {
  readonly textParts: string[];
  readonly toolCalls: StsToolCall[];
  readonly toolResults: { readonly toolCallId: string; readonly output: string }[];
}

function createRawExtractedState(): RawExtractedState {
  return {
    sessionId: undefined,
    parentSessionId: undefined,
    isSidechain: false,
    cwd: undefined,
    summary: undefined,
    model: undefined,
    startedAt: undefined,
    endedAt: undefined,
    turns: [],
    skippedLines: 0,
    codexResponseMessageKeys: new Set<string>(),
    inputTokens: 0,
    outputTokens: 0,
    cachedInputTokens: 0,
  };
}

/**
 * Splits streaming JSONL content at the last `\n` boundary so an in-flight partial trailing line
 * is buffered for the next read instead of being dropped as a malformed `skippedLine`.
 */
export function splitCompleteJsonlLines(rawText: string): SplitCompleteJsonlLinesResult {
  const lastNewline = rawText.lastIndexOf('\n');
  if (lastNewline === -1) {
    return { completeText: '', completeByteLength: 0, trailingPartial: rawText };
  }
  const completeText = rawText.slice(0, lastNewline + 1);
  return {
    completeText,
    completeByteLength: Buffer.byteLength(completeText, 'utf8'),
    trailingPartial: rawText.slice(lastNewline + 1),
  };
}

/**
 * Returns the raw `messages.length` count for a Gemini CLI single-document JSON session file,
 * or `null` when the payload is not a single JSON object with a `messages` array.
 */
export function extractGeminiRawMessageCount(rawText: string): number | null {
  const trimmed = rawText.trim();
  if (!trimmed.startsWith('{')) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (isPlainRecord(parsed) && Array.isArray(parsed['messages'])) {
      return parsed['messages'].length;
    }
  } catch {
    return null;
  }
  return null;
}

/** Resolves the Git repository root (`git rev-parse --show-toplevel`) for `dir`, or `undefined` outside Git repos. */
export async function resolveGitTopLevel(
  dir: string,
  sourceEnv: Readonly<Record<string, string | undefined>> = process.env,
): Promise<string | undefined> {
  try {
    const env = buildScrubbedEnv(sourceEnv, [], { GIT_TERMINAL_PROMPT: '0' });
    const res = await runProcess({
      bin: 'git',
      argv: [...SAFE_GIT_ARGS, '-C', path.resolve(dir), 'rev-parse', '--show-toplevel'],
      env,
      timeoutMs: GIT_TOPLEVEL_TIMEOUT_MS,
    });
    const topLevel = res.exitCode === 0 ? res.stdout.trim() : '';
    return topLevel.length > 0 ? topLevel : undefined;
  } catch {
    return undefined;
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readOptionalString(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function firstString(record: Record<string, unknown>, keys: readonly string[]): string | undefined {
  for (const key of keys) {
    const val = readOptionalString(record, key);
    if (val !== undefined) {
      return val;
    }
  }
  return undefined;
}

function normalizeCwdPath(raw: string | undefined): string | undefined {
  if (raw === undefined || raw.length === 0) {
    return undefined;
  }
  return raw.startsWith('file://') ? raw.slice('file://'.length) : raw;
}

function sha256Hex16(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 16);
}

function sanitizeSessionId(raw: string): string {
  const cleaned = raw.trim().replace(/[^A-Za-z0-9._-]+/g, '-').slice(0, 128);
  if (
    cleaned.length === 0 ||
    cleaned === '.' ||
    cleaned === '..' ||
    cleaned.includes('..') ||
    !/^[A-Za-z0-9]/.test(cleaned)
  ) {
    return `sess-${sha256Hex16(raw).slice(0, 12)}`;
  }
  return cleaned;
}

function truncateToolText(text: string, maxChars: number): string {
  if (maxChars <= 0) {
    return '';
  }
  return text.length <= maxChars
    ? text
    : `${text.slice(0, maxChars)}\n... [trimmed ${text.length - maxChars} chars]`;
}

function serializeToolPayload(value: unknown): string {
  if (typeof value === 'string') {
    return value;
  }
  if (value === undefined || value === null) {
    return '';
  }
  try {
    return JSON.stringify(value);
  } catch {
    if (typeof value === 'bigint' || typeof value === 'symbol') {
      return value.toString();
    }
    return typeof value === 'number' || typeof value === 'boolean' ? String(value) : '[unserializable]';
  }
}

function readTimestampFromUnknown(value: unknown): string | undefined {
  if (typeof value === 'string') {
    return normalizeIsoUtcTimestamp(value);
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    const ms = value < 1_000_000_000_000 ? value * 1_000 : value;
    return normalizeIsoUtcTimestamp(new Date(ms).toISOString());
  }
  return undefined;
}

function normalizeHuihuaTimestamp(ts: HuihuaTimestamp | undefined): string | undefined {
  if (ts === undefined) {
    return undefined;
  }
  return ts.format === 'rfc3339'
    ? normalizeIsoUtcTimestamp(ts.value)
    : readTimestampFromUnknown(ts.value);
}

function recordTimestampBounds(state: RawExtractedState, ts: string | undefined): void {
  const normalized = normalizeIsoUtcTimestamp(ts);
  if (normalized === undefined) {
    return;
  }
  const ms = Date.parse(normalized);
  if (state.startedAt === undefined || ms < Date.parse(state.startedAt)) {
    state.startedAt = normalized;
  }
  if (state.endedAt === undefined || ms > Date.parse(state.endedAt)) {
    state.endedAt = normalized;
  }
}

function mergeStreamingText(existing: string, incoming: string): string {
  if (existing.length === 0) {
    return incoming;
  }
  if (incoming.length === 0) {
    return existing;
  }
  return existing.endsWith('\n') ||
    existing.endsWith(' ') ||
    incoming.startsWith('\n') ||
    incoming.startsWith(' ')
    ? `${existing}${incoming}`
    : `${existing}\n${incoming}`;
}

function appendOrCoalesceTurn(
  state: RawExtractedState,
  entry: {
    readonly role: StsTurn['role'];
    readonly content: string;
    readonly toolCalls?: readonly StsToolCall[];
    readonly toolCallId?: string;
    readonly timestamp?: string;
    readonly model?: string;
    readonly coalesceKey?: string;
    readonly codexSource?: 'response_item' | 'event_msg';
  },
): void {
  const incomingCalls = entry.toolCalls ?? [];
  const last = state.turns[state.turns.length - 1];
  if (
    last !== undefined &&
    last.turn.role === entry.role &&
    (entry.role === 'assistant' || entry.role === 'user') &&
    entry.coalesceKey !== undefined &&
    last.coalesceKey === entry.coalesceKey &&
    last.codexSource === entry.codexSource
  ) {
    const mergedToolCalls = [...(last.turn.toolCalls ?? []), ...incomingCalls];
    const mergedTs = entry.timestamp ?? last.turn.timestamp;
    const mergedModel = last.turn.model ?? entry.model;
    state.turns[state.turns.length - 1] = {
      turn: {
        role: entry.role,
        content: mergeStreamingText(last.turn.content, entry.content),
        ...(mergedToolCalls.length > 0 ? { toolCalls: mergedToolCalls } : {}),
        ...(mergedTs === undefined ? {} : { timestamp: mergedTs }),
        ...(mergedModel === undefined ? {} : { model: mergedModel }),
      },
      ...(entry.codexSource === undefined ? {} : { codexSource: entry.codexSource }),
      coalesceKey: entry.coalesceKey,
    };
    return;
  }

  state.turns.push({
    turn: {
      role: entry.role,
      content: entry.content,
      ...(incomingCalls.length > 0 ? { toolCalls: incomingCalls } : {}),
      ...(entry.toolCallId === undefined ? {} : { toolCallId: entry.toolCallId }),
      ...(entry.timestamp === undefined ? {} : { timestamp: entry.timestamp }),
      ...(entry.model === undefined ? {} : { model: entry.model }),
    },
    ...(entry.codexSource === undefined ? {} : { codexSource: entry.codexSource }),
    ...(entry.coalesceKey === undefined ? {} : { coalesceKey: entry.coalesceKey }),
  });
}

function emitExtractedTurn(
  state: RawExtractedState,
  role: StsTurn['role'],
  extracted: ExtractedBlocks,
  timestamp: string | undefined,
  model: string | undefined,
): void {
  const content = extracted.textParts.join('\n');
  if (content.length > 0 || extracted.toolCalls.length > 0) {
    appendOrCoalesceTurn(state, {
      role,
      content,
      ...(extracted.toolCalls.length > 0 ? { toolCalls: extracted.toolCalls } : {}),
      ...(timestamp === undefined ? {} : { timestamp }),
      ...(role === 'assistant' && model !== undefined ? { model } : {}),
    });
  }
  for (const res of extracted.toolResults) {
    appendOrCoalesceTurn(state, {
      role: 'tool',
      content: res.output,
      ...(res.toolCallId.length > 0 ? { toolCallId: res.toolCallId } : {}),
      ...(timestamp === undefined ? {} : { timestamp }),
    });
  }
}

function extractTextFromBlocks(content: unknown): ExtractedBlocks {
  const textParts: string[] = [];
  const toolCalls: StsToolCall[] = [];
  const toolResults: { readonly toolCallId: string; readonly output: string }[] = [];

  if (typeof content === 'string') {
    if (content.length > 0) {
      textParts.push(content);
    }
    return { textParts, toolCalls, toolResults };
  }
  if (!Array.isArray(content)) {
    return { textParts, toolCalls, toolResults };
  }

  for (const item of content) {
    if (!isPlainRecord(item)) {
      continue;
    }
    const blockType = readOptionalString(item, 'type');
    if (blockType === 'thinking' || blockType === 'reasoning') {
      continue;
    }
    if (blockType === 'text' || blockType === 'input_text' || blockType === 'output_text') {
      const text = readOptionalString(item, 'text');
      if (text !== undefined) {
        textParts.push(text);
      }
    } else if (blockType === 'image') {
      textParts.push('[image]');
    } else if (blockType === 'document' || blockType === 'attachment') {
      const name = firstString(item, ['name', 'title']);
      textParts.push(name === undefined ? '[attachment]' : `[attachment: ${name}]`);
    } else if (blockType === 'tool_use') {
      const id = readOptionalString(item, 'id');
      const rawArgs = serializeToolPayload(item['input']);
      toolCalls.push({
        ...(id === undefined ? {} : { id }),
        name: readOptionalString(item, 'name') ?? 'unknown_tool',
        ...(rawArgs.length > 0 ? { arguments: rawArgs } : {}),
      });
    } else if (blockType === 'tool_result') {
      const nested = extractTextFromBlocks(item['content']);
      toolResults.push({
        toolCallId: readOptionalString(item, 'tool_use_id') ?? '',
        output:
          nested.textParts.length > 0
            ? nested.textParts.join('\n')
            : serializeToolPayload(item['content']),
      });
    } else if (isPlainRecord(item['functionCall'])) {
      const fn = item['functionCall'];
      const id = readOptionalString(fn, 'id');
      const argsText = serializeToolPayload(fn['args']);
      toolCalls.push({
        ...(id === undefined ? {} : { id }),
        name: readOptionalString(fn, 'name') ?? 'function_call',
        ...(argsText.length > 0 ? { arguments: argsText } : {}),
      });
    } else if (isPlainRecord(item['functionResponse'])) {
      const resp = item['functionResponse'];
      toolResults.push({
        toolCallId: firstString(resp, ['id', 'name']) ?? '',
        output: serializeToolPayload(resp['response'] ?? resp['output']),
      });
    } else if (blockType === 'tool' || blockType === 'tool-invocation') {
      const id = firstString(item, ['callID', 'id']);
      const stateRec = isPlainRecord(item['state']) ? item['state'] : undefined;
      const argsText = serializeToolPayload(
        stateRec?.['input'] ?? item['args'] ?? item['input'] ?? item['arguments'],
      );
      const outputText = serializeToolPayload(
        stateRec?.['output'] ?? item['output'] ?? item['result'],
      );
      toolCalls.push({
        ...(id === undefined ? {} : { id }),
        name: firstString(item, ['tool', 'toolName', 'name']) ?? 'tool',
        ...(argsText.length > 0 ? { arguments: argsText } : {}),
      });
      if (outputText.length > 0) {
        toolResults.push({ toolCallId: id ?? '', output: outputText });
      }
    }
  }
  return { textParts, toolCalls, toolResults };
}

function extractHuihuaContentText(blocks: readonly HuihuaContentBlock[]): string {
  const parts: string[] = [];
  for (const block of blocks) {
    if (block.type === 'text') {
      if (block.data.length > 0) {
        parts.push(block.data);
      }
    } else if (block.type === 'image') {
      parts.push('[image]');
    } else if (block.type === 'file') {
      const name = firstString(block.data.metadata, ['name', 'title']) ?? block.data.uri;
      parts.push(name === undefined ? '[attachment]' : `[attachment: ${name}]`);
    } else if (isPlainRecord(block.data)) {
      const itemType = readOptionalString(block.data, 'type');
      if (itemType === 'document' || itemType === 'attachment') {
        const name = firstString(block.data, ['name', 'title']);
        parts.push(name === undefined ? '[attachment]' : `[attachment: ${name}]`);
      } else {
        const text = readOptionalString(block.data, 'text');
        if (text !== undefined) {
          parts.push(text);
        }
      }
    }
  }
  return parts.join('\n');
}

function extractToolResultText(result: unknown): string {
  if (typeof result === 'string') {
    return result;
  }
  if (Array.isArray(result)) {
    const nested = extractTextFromBlocks(result);
    return nested.textParts.length > 0 ? nested.textParts.join('\n') : serializeToolPayload(result);
  }
  if (isPlainRecord(result) && 'output' in result) {
    return extractToolResultText(result['output']);
  }
  return serializeToolPayload(result);
}

// ---------------------------------------------------------------------------
// Antigravity enrichment (on top of huihua's antigravityProvider)
// ---------------------------------------------------------------------------

function readNonNegativeTokenInt(record: Record<string, unknown>, keys: readonly string[]): number {
  for (const key of keys) {
    const val = record[key];
    if (typeof val === 'number' && Number.isFinite(val) && val >= 0) {
      return Math.trunc(val);
    }
    if (typeof val === 'string' && /^\d+$/.test(val.trim())) {
      const parsed = Number.parseInt(val.trim(), 10);
      if (Number.isSafeInteger(parsed) && parsed >= 0) {
        return parsed;
      }
    }
  }
  return 0;
}

function accumulateTokenUsage(
  candidate: Record<string, unknown> | undefined,
  state: RawExtractedState,
): void {
  if (candidate === undefined) {
    return;
  }
  state.inputTokens += readNonNegativeTokenInt(candidate, [
    'inputTokens',
    'input_tokens',
    'promptTokenCount',
    'prompt_token_count',
  ]);
  state.outputTokens += readNonNegativeTokenInt(candidate, [
    'outputTokens',
    'output_tokens',
    'candidatesTokenCount',
    'candidates_token_count',
  ]);
  state.cachedInputTokens += readNonNegativeTokenInt(candidate, [
    'cache_read_tokens',
    'cacheReadTokens',
    'cachedInputTokens',
    'cached_input_tokens',
    'cachedContentTokenCount',
  ]);
}

function unwrapAntigravityUserInput(text: string): string {
  const closedMatch = AGY_CLOSED_USER_REQUEST_RE.exec(text);
  if (closedMatch !== null && closedMatch[1] !== undefined) {
    return closedMatch[1]
      .replaceAll(AGY_ADDITIONAL_METADATA_RE, '')
      .replaceAll(AGY_USER_SETTINGS_CHANGE_RE, '')
      .trim();
  }
  const withoutNoise = text
    .replaceAll(AGY_ADDITIONAL_METADATA_RE, '')
    .replaceAll(AGY_USER_SETTINGS_CHANGE_RE, '')
    .trim();
  const openMatch = AGY_OPEN_USER_REQUEST_RE.exec(withoutNoise);
  return openMatch !== null && openMatch[1] !== undefined ? openMatch[1].trim() : withoutNoise;
}

function normalizeAntigravityToolArgs(rawArgs: unknown): string | undefined {
  if (rawArgs === undefined || rawArgs === null) {
    return undefined;
  }
  let current: unknown = rawArgs;
  for (let depth = 0; depth < 2 && typeof current === 'string'; depth += 1) {
    const trimmed = current.trim();
    if (
      !(trimmed.startsWith('{') || trimmed.startsWith('[') || (trimmed.startsWith('"') && trimmed.endsWith('"')))
    ) {
      break;
    }
    try {
      current = JSON.parse(trimmed);
    } catch {
      break;
    }
  }
  const serialized = serializeToolPayload(current);
  return serialized.length > 0 ? serialized : undefined;
}

function extractAntigravityText(value: unknown): string {
  if (typeof value === 'string') {
    return value;
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (const item of value) {
      if (typeof item === 'string' && item.length > 0) {
        parts.push(item);
      } else if (isPlainRecord(item)) {
        const t = readOptionalString(item, 'type')?.toLowerCase();
        if (t !== 'thought' && t !== 'thinking' && t !== 'reasoning') {
          const text = firstString(item, ['text', 'content', 'value']);
          if (text !== undefined) {
            parts.push(text);
          }
        }
      }
    }
    return parts.join('\n');
  }
  if (isPlainRecord(value)) {
    const direct = firstString(value, ['modifiedResponse', 'response', 'userResponse', 'text', 'content']);
    if (direct !== undefined) {
      return direct;
    }
    return extractAntigravityText(value['items'] ?? value['parts']);
  }
  return '';
}

function processAntigravityNativeUnknown(
  native: Record<string, unknown>,
  sourceType: string,
  timestamp: string | undefined,
  state: RawExtractedState,
  recordSeq: number,
): void {
  const ts = timestamp ?? readTimestampFromUnknown(native['created_at'] ?? native['timestamp']);
  recordTimestampBounds(state, ts);
  state.sessionId ??= firstString(native, ['conversationId', 'cascadeId', 'trajectoryId', 'sessionId']);
  state.cwd ??= normalizeCwdPath(firstString(native, ['cwd', 'workspaceRoot', 'workspaceUri']));

  if (sourceType === 'GENERIC') {
    const content = extractAntigravityText(native['content'] ?? native['output'] ?? native['result']);
    const toolCallId = firstString(native, ['tool_call_id', 'call_id', 'toolCallId']);
    if (content.length > 0) {
      appendOrCoalesceTurn(state, {
        role: 'tool',
        content,
        ...(toolCallId === undefined ? {} : { toolCallId }),
        ...(ts === undefined ? {} : { timestamp: ts }),
      });
    }
    return;
  }

  const stepType = (firstString(native, ['stepType', 'step_type']) ?? '').toUpperCase();
  const plannerObj = isPlainRecord(native['plannerResponse']) ? native['plannerResponse'] : undefined;
  const userInputObj = isPlainRecord(native['userInput']) ? native['userInput'] : undefined;

  if (stepType.includes('SYSTEM') || 'systemPrompt' in native) {
    const content = extractAntigravityText(native['systemPrompt'] ?? native['content'] ?? native['text']);
    if (content.length > 0) {
      appendOrCoalesceTurn(state, { role: 'system', content, ...(ts === undefined ? {} : { timestamp: ts }) });
    }
  } else if (userInputObj !== undefined || stepType.includes('USER_INPUT')) {
    const content = unwrapAntigravityUserInput(extractAntigravityText(userInputObj ?? native['content']));
    if (content.length > 0) {
      appendOrCoalesceTurn(state, { role: 'user', content, ...(ts === undefined ? {} : { timestamp: ts }) });
    }
  } else if (plannerObj !== undefined || stepType.includes('PLANNER_RESPONSE')) {
    const src = plannerObj ?? native;
    const model = readOptionalString(src, 'model') ?? readOptionalString(native, 'model');
    if (model !== undefined) {
      state.model = model;
    }
    const usageObj =
      (isPlainRecord(src['tokenUsage']) ? src['tokenUsage'] : undefined) ??
      (isPlainRecord(src['usage']) ? src['usage'] : undefined);
    accumulateTokenUsage(usageObj ?? src, state);
    const content = extractAntigravityText(src['modifiedResponse'] ?? src['response'] ?? src['content']);
    const rawToolCalls = src['toolCalls'] ?? src['tool_calls'];
    const toolCalls: StsToolCall[] = [];
    if (Array.isArray(rawToolCalls)) {
      for (const rawCall of rawToolCalls) {
        if (!isPlainRecord(rawCall)) {
          continue;
        }
        const name = firstString(rawCall, ['name', 'toolName']);
        if (name === undefined) {
          continue;
        }
        const id = firstString(rawCall, ['id', 'callId', 'toolCallId']);
        const argsStr = normalizeAntigravityToolArgs(
          rawCall['argumentsJson'] ?? rawCall['arguments'] ?? rawCall['args'] ?? rawCall['input'],
        );
        const rawRes = rawCall['outputSummary'] ?? rawCall['result'] ?? rawCall['output'];
        const outSum = rawRes === undefined || rawRes === null ? undefined : serializeToolPayload(rawRes);
        toolCalls.push({
          ...(id === undefined ? {} : { id }),
          name,
          ...(argsStr === undefined ? {} : { arguments: argsStr }),
          ...(outSum === undefined || outSum.length === 0 ? {} : { outputSummary: outSum }),
        });
      }
    }
    if (content.length > 0 || toolCalls.length > 0) {
      appendOrCoalesceTurn(state, {
        role: 'assistant',
        content,
        toolCalls,
        ...(ts === undefined ? {} : { timestamp: ts }),
        ...(model === undefined ? {} : { model }),
        coalesceKey: `record:${recordSeq}`,
      });
    }
  }
}

// ---------------------------------------------------------------------------
// Minimal Factory-owned adapters (Gemini CLI, in-memory OpenCode, flat Cursor, Codex exec)
// ---------------------------------------------------------------------------

function resolveRole(rawRole: string | undefined, entryType: string | undefined): StsTurn['role'] | undefined {
  if (rawRole === 'user' || entryType === 'user') {
    return 'user';
  }
  if (
    rawRole === 'assistant' ||
    rawRole === 'model' ||
    entryType === 'assistant' ||
    entryType === 'gemini' ||
    entryType === 'model' ||
    entryType === 'ai'
  ) {
    return 'assistant';
  }
  if (rawRole === 'system' || entryType === 'system') {
    return 'system';
  }
  return rawRole === 'tool' || entryType === 'tool' ? 'tool' : undefined;
}

/** Gemini CLI single-document JSON / JSONL parser (not supported by huihua). */
function processGeminiCliEntry(entry: Record<string, unknown>, state: RawExtractedState): void {
  state.sessionId ??= readOptionalString(entry, 'sessionId');
  state.cwd ??= firstString(entry, ['cwd', 'workspaceRoot']);
  state.model ??= readOptionalString(entry, 'model');
  recordTimestampBounds(state, readTimestampFromUnknown(entry['startTime']));
  recordTimestampBounds(state, readTimestampFromUnknown(entry['lastUpdated']));

  if (Array.isArray(entry['messages'])) {
    for (const msg of entry['messages']) {
      if (isPlainRecord(msg)) {
        processGeminiCliEntry(msg, state);
      }
    }
    return;
  }

  const timestamp = readTimestampFromUnknown(entry['timestamp'] ?? entry['createdAt']);
  recordTimestampBounds(state, timestamp);
  const entryType = readOptionalString(entry, 'type')?.toLowerCase();
  const model = readOptionalString(entry, 'model');
  if (model !== undefined) {
    state.model ??= model;
  }
  if (entryType === 'thought' || entryType === 'thinking' || entryType === 'reasoning') {
    return;
  }
  if (entryType === 'tool_call') {
    const id = firstString(entry, ['id', 'callId']);
    const argsText = serializeToolPayload(entry['args'] ?? entry['arguments'] ?? entry['input']);
    appendOrCoalesceTurn(state, {
      role: 'assistant',
      content: '',
      toolCalls: [
        {
          ...(id === undefined ? {} : { id }),
          name: firstString(entry, ['name', 'tool']) ?? 'tool',
          ...(argsText.length > 0 ? { arguments: argsText } : {}),
        },
      ],
      ...(timestamp === undefined ? {} : { timestamp }),
      ...(model === undefined ? {} : { model }),
    });
    return;
  }
  if (entryType === 'tool_result') {
    const id = firstString(entry, ['callId', 'id']);
    appendOrCoalesceTurn(state, {
      role: 'tool',
      content: serializeToolPayload(entry['result'] ?? entry['output'] ?? entry['content']),
      ...(id === undefined ? {} : { toolCallId: id }),
      ...(timestamp === undefined ? {} : { timestamp }),
    });
    return;
  }

  const role = resolveRole(readOptionalString(entry, 'role')?.toLowerCase(), entryType);
  if (role === undefined) {
    return;
  }
  const extracted = extractTextFromBlocks(entry['parts'] ?? entry['content'] ?? entry['text']);
  if (Array.isArray(entry['toolCalls'])) {
    for (const rawTc of entry['toolCalls']) {
      if (!isPlainRecord(rawTc)) {
        continue;
      }
      const id = readOptionalString(rawTc, 'id');
      const argsText = serializeToolPayload(rawTc['args'] ?? rawTc['arguments']);
      extracted.toolCalls.push({
        ...(id === undefined ? {} : { id }),
        name: readOptionalString(rawTc, 'name') ?? 'tool',
        ...(argsText.length > 0 ? { arguments: argsText } : {}),
      });
      if (rawTc['result'] !== undefined) {
        extracted.toolResults.push({ toolCallId: id ?? '', output: serializeToolPayload(rawTc['result']) });
      }
    }
  }
  emitExtractedTurn(state, role, extracted, timestamp, model);
}

/** In-memory OpenCode JSON entry parser (huihua's opencodeProvider reads SQLite/files only). */
function processOpenCodeEntry(entry: Record<string, unknown>, state: RawExtractedState): void {
  state.sessionId ??= firstString(entry, ['sessionID', 'sessionId', 'id']);
  state.parentSessionId ??= firstString(entry, ['parentID', 'parentSessionId', 'parent_id']);
  if (state.parentSessionId !== undefined) {
    state.isSidechain = true;
  }
  state.cwd ??= firstString(entry, ['directory', 'cwd']);
  state.summary ??= firstString(entry, ['title', 'summary']);
  const timeObj = isPlainRecord(entry['time']) ? entry['time'] : undefined;
  recordTimestampBounds(state, readTimestampFromUnknown(timeObj?.['created']));
  recordTimestampBounds(state, readTimestampFromUnknown(timeObj?.['updated']));

  if (Array.isArray(entry['messages'])) {
    for (const msg of entry['messages']) {
      if (isPlainRecord(msg)) {
        processOpenCodeEntry(msg, state);
      }
    }
    return;
  }

  const info = isPlainRecord(entry['info']) ? entry['info'] : undefined;
  const infoTime = isPlainRecord(info?.['time']) ? info['time'] : undefined;
  const timestamp = readTimestampFromUnknown(
    entry['timestamp'] ?? entry['time_created'] ?? infoTime?.['created'] ?? timeObj?.['created'],
  );
  recordTimestampBounds(state, timestamp);
  if (info !== undefined) {
    state.sessionId ??= readOptionalString(info, 'sessionID');
  }
  const model =
    (info === undefined ? undefined : readOptionalString(info, 'modelID')) ??
    firstString(entry, ['modelID', 'model_id', 'model']);
  if (model !== undefined) {
    state.model ??= model;
  }

  const entryType = readOptionalString(entry, 'type')?.toLowerCase();
  if (entryType === 'step-start' || entryType === 'step-finish' || entryType === 'reasoning') {
    return;
  }
  const rawRole = (
    (info === undefined ? undefined : readOptionalString(info, 'role')) ??
    readOptionalString(entry, 'role')
  )?.toLowerCase();
  const role = resolveRole(rawRole, entryType);
  if (role === undefined) {
    return;
  }
  emitExtractedTurn(
    state,
    role,
    extractTextFromBlocks(entry['parts'] ?? entry['content'] ?? entry['text']),
    timestamp,
    model,
  );
}

/** Handles flat/legacy Cursor records (`{ role, content, toolFormerData }` and legacy `bubbles`). */
function processCursorFlatRecord(
  native: Record<string, unknown>,
  timestamp: string | undefined,
  state: RawExtractedState,
): void {
  state.sessionId ??= firstString(native, ['composerId', 'conversationId', 'tabId', 'sessionId']);
  state.cwd ??= firstString(native, ['workspaceRoot', 'cwd']);
  state.summary ??= firstString(native, ['name', 'chatTitle', 'summary']);
  const listItems = native['bubbles'] ?? native['conversation'] ?? native['messages'];
  if (Array.isArray(listItems)) {
    for (const item of listItems) {
      if (isPlainRecord(item)) {
        processCursorFlatRecord(item, timestamp, state);
      }
    }
    return;
  }

  const ts = timestamp ?? readTimestampFromUnknown(native['timestamp'] ?? native['createdAt']);
  recordTimestampBounds(state, ts);
  const model = readOptionalString(native, 'model');
  if (model !== undefined) {
    state.model ??= model;
  }
  const typeStr = readOptionalString(native, 'type')?.toLowerCase();
  const role =
    native['type'] === 1
      ? 'user'
      : native['type'] === 2
        ? 'assistant'
        : resolveRole(readOptionalString(native, 'role')?.toLowerCase(), typeStr);
  if (role === undefined) {
    return;
  }

  const extracted = extractTextFromBlocks(native['content'] ?? native['text']);
  const toolFormer = isPlainRecord(native['toolFormerData']) ? native['toolFormerData'] : undefined;
  if (toolFormer !== undefined) {
    const id = firstString(toolFormer, ['toolCallId', 'id']);
    const argsText = serializeToolPayload(toolFormer['rawArgs'] ?? toolFormer['params']);
    const resultText = serializeToolPayload(toolFormer['result']);
    extracted.toolCalls.push({
      ...(id === undefined ? {} : { id }),
      name: readOptionalString(toolFormer, 'name') ?? 'tool',
      ...(argsText.length > 0 ? { arguments: argsText } : {}),
    });
    if (resultText.length > 0) {
      extracted.toolResults.push({ toolCallId: id ?? '', output: resultText });
    }
  }
  emitExtractedTurn(state, role, extracted, ts, model);
}

/** Handles `codex exec --json` `item.completed` events preserved by huihua as `unknown`. */
function processCodexExecItem(
  item: Record<string, unknown>,
  timestamp: string | undefined,
  state: RawExtractedState,
): void {
  const itemType = readOptionalString(item, 'type');
  if (itemType === 'agent_message' || itemType === 'user_message') {
    const text = readOptionalString(item, 'text') ?? '';
    if (text.length > 0) {
      appendOrCoalesceTurn(state, {
        role: itemType === 'user_message' ? 'user' : 'assistant',
        content: text,
        ...(timestamp === undefined ? {} : { timestamp }),
      });
    }
  } else if (itemType === 'command_execution' || itemType === 'mcp_tool_call') {
    const callId = readOptionalString(item, 'id');
    const name =
      itemType === 'command_execution'
        ? 'command_execution'
        : (readOptionalString(item, 'tool') ?? 'mcp_tool');
    const argsText =
      itemType === 'command_execution'
        ? (readOptionalString(item, 'command') ?? 'shell')
        : serializeToolPayload(item['arguments']);
    const outText =
      itemType === 'command_execution'
        ? (readOptionalString(item, 'aggregated_output') ?? '')
        : serializeToolPayload(item['result']);
    emitExtractedTurn(
      state,
      'assistant',
      {
        textParts: [],
        toolCalls: [
          {
            ...(callId === undefined ? {} : { id: callId }),
            name,
            ...(argsText.length > 0 ? { arguments: argsText } : {}),
          },
        ],
        toolResults: outText.length > 0 ? [{ toolCallId: callId ?? '', output: outText }] : [],
      },
      timestamp,
      undefined,
    );
  }
}

// ---------------------------------------------------------------------------
// Huihua Session -> RawExtractedState adapter
// ---------------------------------------------------------------------------

function extractMessageCoalesceKey(
  format: TranscriptFormat,
  event: HuihuaSessionEvent,
  native: Record<string, unknown> | undefined,
): string {
  if (native !== undefined) {
    if (format === 'claude-code') {
      const msg = isPlainRecord(native['message']) ? native['message'] : undefined;
      const msgId =
        (msg === undefined ? undefined : readOptionalString(msg, 'id')) ??
        readOptionalString(native, 'messageId');
      if (msgId !== undefined) {
        return `msg:${msgId}`;
      }
    } else if (format === 'codex') {
      const payload = isPlainRecord(native['payload']) ? native['payload'] : undefined;
      const itemId = payload === undefined ? undefined : firstString(payload, ['id', 'item_id']);
      if (itemId !== undefined) {
        return `msg:${itemId}`;
      }
    }
  }
  return `record:${event.record}`;
}

function ingestHuihuaSessionIntoState(
  session: HuihuaSession,
  format: TranscriptFormat,
  state: RawExtractedState,
): void {
  if (
    session.id.length > 0 &&
    !session.id.startsWith('source:') &&
    session.metadata['id_origin'] !== 'source_locator'
  ) {
    state.sessionId ??= session.id;
  }
  if (session.parentSessionId !== undefined && session.parentSessionId.length > 0) {
    state.parentSessionId ??= session.parentSessionId;
    state.isSidechain = true;
  }
  if (session.title !== undefined && session.title.length > 0) {
    state.summary ??= session.title;
  }
  state.cwd ??= normalizeCwdPath(session.workspace?.path);
  recordTimestampBounds(state, normalizeHuihuaTimestamp(session.createdAt));
  recordTimestampBounds(state, normalizeHuihuaTimestamp(session.updatedAt));

  const recordBySeq = new Map<number, HuihuaRawRecord>();
  const countedMalformed = new Set<number>();
  for (const record of session.records) {
    recordBySeq.set(record.sequence, record);
    if (!isPlainRecord(record.native)) {
      continue;
    }
    const native = record.native;
    if (format === 'claude-code') {
      if (native['isSidechain'] === true) {
        state.isSidechain = true;
      }
      state.parentSessionId ??= firstString(native, ['parent_session_id', 'agentParentSessionId']);
    } else if (format === 'antigravity' && readOptionalString(native, 'type') === 'PLANNER_RESPONSE') {
      accumulateTokenUsage(native, state);
      const plannerModel = readOptionalString(native, 'model');
      if (plannerModel !== undefined) {
        state.model = plannerModel;
      }
    } else if (format === 'cursor') {
      state.sessionId ??= firstString(native, ['composerId', 'conversationId']);
      state.cwd ??= readOptionalString(native, 'workspaceRoot');
      state.summary ??= readOptionalString(native, 'name');
    }
  }

  for (const event of session.events) {
    const record = recordBySeq.get(event.record);
    const native = record !== undefined && isPlainRecord(record.native) ? record.native : undefined;
    const timestamp =
      normalizeHuihuaTimestamp(event.timestamp) ??
      (native === undefined
        ? undefined
        : readTimestampFromUnknown(native['created_at'] ?? native['timestamp'] ?? native['createdAt']));
    recordTimestampBounds(state, timestamp);
    const codexSource: 'response_item' | 'event_msg' | undefined =
      format === 'codex' && native !== undefined
        ? native['type'] === 'response_item'
          ? 'response_item'
          : native['type'] === 'event_msg'
            ? 'event_msg'
            : undefined
        : undefined;

    switch (event.type) {
      case 'user_message': {
        if (format === 'claude-code' && native?.['isMeta'] === true) {
          break;
        }
        const rawText = extractHuihuaContentText(event.data.content);
        const content = format === 'antigravity' ? unwrapAntigravityUserInput(rawText) : rawText;
        if (content.length > 0) {
          if (codexSource === 'response_item') {
            state.codexResponseMessageKeys.add(`user\0${content}`);
          }
          appendOrCoalesceTurn(state, {
            role: 'user',
            content,
            ...(timestamp === undefined ? {} : { timestamp }),
            coalesceKey: `record:${event.record}`,
            ...(codexSource === undefined ? {} : { codexSource }),
          });
        }
        break;
      }
      case 'assistant_message': {
        const content = extractHuihuaContentText(event.data.content);
        const model =
          event.data.model ??
          (format === 'antigravity' && native !== undefined ? readOptionalString(native, 'model') : undefined);
        if (model !== undefined) {
          state.model ??= model;
        }
        if (content.length > 0) {
          if (codexSource === 'response_item') {
            state.codexResponseMessageKeys.add(`assistant\0${content}`);
          }
          appendOrCoalesceTurn(state, {
            role: 'assistant',
            content,
            ...(timestamp === undefined ? {} : { timestamp }),
            ...(model === undefined ? {} : { model }),
            coalesceKey: extractMessageCoalesceKey(format, event, native),
            ...(codexSource === undefined ? {} : { codexSource }),
          });
        }
        break;
      }
      case 'tool_call': {
        const model =
          format === 'antigravity' && native !== undefined ? readOptionalString(native, 'model') : undefined;
        const rawArgs =
          format === 'antigravity'
            ? (normalizeAntigravityToolArgs(event.data.arguments) ?? '')
            : serializeToolPayload(event.data.arguments);
        appendOrCoalesceTurn(state, {
          role: 'assistant',
          content: '',
          toolCalls: [
            {
              ...(event.data.callId === undefined ? {} : { id: event.data.callId }),
              name: event.data.toolName,
              ...(rawArgs.length > 0 ? { arguments: rawArgs } : {}),
            },
          ],
          ...(timestamp === undefined ? {} : { timestamp }),
          ...(model === undefined ? {} : { model }),
          coalesceKey: extractMessageCoalesceKey(format, event, native),
          ...(codexSource === undefined ? {} : { codexSource }),
        });
        break;
      }
      case 'tool_result': {
        appendOrCoalesceTurn(state, {
          role: 'tool',
          content: extractToolResultText(event.data.result),
          ...(event.data.callId === undefined ? {} : { toolCallId: event.data.callId }),
          ...(timestamp === undefined ? {} : { timestamp }),
          ...(codexSource === undefined ? {} : { codexSource }),
        });
        break;
      }
      case 'command': {
        const cmdStr = serializeToolPayload(event.data.command);
        const outStr = serializeToolPayload(event.data.output);
        if (cmdStr.length > 0) {
          appendOrCoalesceTurn(state, {
            role: 'assistant',
            content: '',
            toolCalls: [{ name: 'command_execution', arguments: cmdStr }],
            ...(timestamp === undefined ? {} : { timestamp }),
          });
        }
        if (outStr.length > 0) {
          appendOrCoalesceTurn(state, {
            role: 'tool',
            content: outStr,
            ...(timestamp === undefined ? {} : { timestamp }),
          });
        }
        break;
      }
      case 'system': {
        const srcType = event.data.sourceType;
        if (format === 'claude-code' && srcType === 'summary') {
          state.summary ??= native === undefined ? undefined : readOptionalString(native, 'summary');
        } else if (format === 'codex' && srcType === 'session_meta') {
          const payload = isPlainRecord(event.data.payload) ? event.data.payload : undefined;
          const parentId = payload === undefined ? undefined : readOptionalString(payload, 'parent_session_id');
          if (parentId !== undefined) {
            state.parentSessionId ??= parentId;
            state.isSidechain = true;
          }
          if (payload?.['is_subagent'] === true || readOptionalString(payload ?? {}, 'source')?.toLowerCase() === 'subagent') {
            state.isSidechain = true;
          }
        } else if (format === 'codex' && srcType === 'turn_context') {
          const payload = native !== undefined && isPlainRecord(native['payload']) ? native['payload'] : undefined;
          if (payload !== undefined) {
            state.cwd ??= readOptionalString(payload, 'cwd');
            state.model ??= readOptionalString(payload, 'model');
          }
        } else if (format === 'codex' && srcType === 'response_message') {
          const payload = isPlainRecord(event.data.payload) ? event.data.payload : undefined;
          if (payload !== undefined && readOptionalString(payload, 'role') === 'system') {
            const text = extractTextFromBlocks(payload['content']).textParts.join('\n');
            if (text.length > 0) {
              appendOrCoalesceTurn(state, {
                role: 'system',
                content: text,
                ...(timestamp === undefined ? {} : { timestamp }),
                codexSource: 'response_item',
              });
            }
          }
        } else if (format === 'antigravity') {
          const src =
            (native === undefined ? undefined : readOptionalString(native, 'source')) ??
            readOptionalString(event.providerMetadata, 'source');
          if (srcType === 'SYSTEM_MESSAGE' && src === 'SYSTEM_SDK') {
            break;
          }
          const content = native === undefined ? '' : extractAntigravityText(native['content'] ?? native['text']);
          if (content.length > 0) {
            appendOrCoalesceTurn(state, { role: 'system', content, ...(timestamp === undefined ? {} : { timestamp }) });
          }
        } else if (!HUIHUA_NON_CONVERSATION_SYSTEM_TYPES.has(srcType) && srcType === 'system' && native !== undefined) {
          const msg = isPlainRecord(native['message']) ? native['message'] : native;
          const text = extractTextFromBlocks(msg['content'] ?? msg['text']).textParts.join('\n');
          if (text.length > 0) {
            appendOrCoalesceTurn(state, { role: 'system', content: text, ...(timestamp === undefined ? {} : { timestamp }) });
          }
        }
        break;
      }
      case 'unknown': {
        const srcType = event.data.sourceType;
        if (srcType === 'malformed_jsonl' || srcType === 'malformed_json' || native === undefined) {
          if (record !== undefined && !countedMalformed.has(event.record)) {
            countedMalformed.add(event.record);
            state.skippedLines += 1;
          }
        } else if (format === 'antigravity') {
          processAntigravityNativeUnknown(native, srcType, timestamp, state, event.record);
        } else if (format === 'codex') {
          if (srcType === 'thread.started') {
            state.sessionId ??= readOptionalString(native, 'thread_id');
          } else if (srcType === 'item.completed' && isPlainRecord(native['item'])) {
            processCodexExecItem(native['item'], timestamp, state);
          }
        } else if (format === 'cursor') {
          processCursorFlatRecord(native, timestamp, state);
        } else if (format === 'opencode' && srcType === 'session_message') {
          const nativeRow = isPlainRecord(native['native_row']) ? native['native_row'] : undefined;
          const rowData = isPlainRecord(native['data']) ? native['data'] : undefined;
          processOpenCodeEntry(
            {
              ...rowData,
              ...(nativeRow === undefined ? {} : nativeRow),
              ...(rowData?.['parts'] === undefined ? {} : { parts: rowData['parts'] }),
              ...(rowData?.['content'] !== undefined && nativeRow?.['content'] === null
                ? { content: rowData['content'] }
                : {}),
            },
            state,
          );
        }
        break;
      }
      case 'reasoning':
      case 'usage':
      case 'file_change':
      case 'permission_request':
      case 'subagent':
      case 'error':
      default:
        break;
    }
  }
}

// ---------------------------------------------------------------------------
// Format detection (zero-LLM, deterministic)
// ---------------------------------------------------------------------------

function detectFormatFromDecodedRecord(decoded: Record<string, unknown>): TranscriptFormat | null {
  const harnessField = readOptionalString(decoded, 'harness')?.toLowerCase();
  if (harnessField === 'antigravity' || harnessField === 'agy' || harnessField === 'antigravity-acp') {
    return 'antigravity';
  }
  const stepType = (firstString(decoded, ['stepType', 'step_type', 'type']) ?? '').toUpperCase();
  if (
    stepType.includes('PLANNER_RESPONSE') ||
    stepType.includes('USER_INPUT') ||
    stepType.startsWith('CORTEX_STEP_TYPE_') ||
    ('step_index' in decoded && typeof decoded['type'] === 'string') ||
    'plannerResponse' in decoded ||
    'planner_response' in decoded ||
    'userInput' in decoded ||
    'user_input' in decoded ||
    'cascadeId' in decoded ||
    'cascade_id' in decoded ||
    'trajectoryId' in decoded ||
    'trajectory_id' in decoded
  ) {
    return 'antigravity';
  }
  const lineType = readOptionalString(decoded, 'type');
  if (
    lineType === 'thread.started' ||
    lineType === 'session_meta' ||
    lineType === 'turn_context' ||
    lineType === 'response_item' ||
    lineType === 'event_msg' ||
    lineType === 'item.completed'
  ) {
    return 'codex';
  }
  if (
    'composerId' in decoded ||
    'conversationId' in decoded ||
    'bubbles' in decoded ||
    'toolFormerData' in decoded ||
    decoded['type'] === 1 ||
    decoded['type'] === 2
  ) {
    return 'cursor';
  }
  if ('sessionID' in decoded || 'info' in decoded || lineType === 'step-start' || lineType === 'step-finish') {
    return 'opencode';
  }
  if (Array.isArray(decoded['messages'])) {
    const firstMsg = decoded['messages'][0];
    if (isPlainRecord(firstMsg)) {
      if ('info' in firstMsg && 'parts' in firstMsg) {
        return 'opencode';
      }
      if ('toolFormerData' in firstMsg || firstMsg['type'] === 1 || firstMsg['type'] === 2) {
        return 'cursor';
      }
      if (
        'thoughts' in firstMsg ||
        'startTime' in decoded ||
        'projectHash' in decoded ||
        firstMsg['type'] === 'gemini' ||
        firstMsg['role'] === 'model'
      ) {
        return 'gemini-cli';
      }
    }
    if ('startTime' in decoded || 'projectHash' in decoded) {
      return 'gemini-cli';
    }
  }
  if (lineType === 'gemini' || lineType === 'model' || decoded['role'] === 'model' || 'parts' in decoded) {
    if (
      Array.isArray(decoded['parts']) &&
      decoded['parts'].some((p) => isPlainRecord(p) && (p['type'] === 'tool' || p['type'] === 'tool-invocation'))
    ) {
      return 'opencode';
    }
    return 'gemini-cli';
  }
  if (
    (lineType === 'user' ||
      lineType === 'assistant' ||
      lineType === 'summary' ||
      lineType === 'progress' ||
      lineType === 'file-history-snapshot') &&
    ('message' in decoded || 'isMeta' in decoded || 'summary' in decoded)
  ) {
    return 'claude-code';
  }
  return null;
}

/**
 * Deterministically detects transcript format (`claude-code`, `codex`, `gemini-cli`,
 * `opencode`, `cursor`, `antigravity`) from transcript contents and optional file path without
 * any LLM calls.
 */
export function detectTranscriptFormat(rawText: string, filePath?: string): TranscriptFormat {
  const trimmed = rawText.trim();
  if (trimmed.startsWith('{')) {
    try {
      const singleDoc: unknown = JSON.parse(trimmed);
      if (isPlainRecord(singleDoc)) {
        const detected = detectFormatFromDecodedRecord(singleDoc);
        if (detected !== null) {
          return detected;
        }
      }
    } catch {
      // Multi-line JSONL falls through to line-by-line inspection
    }
  }

  let inspected = 0;
  for (const rawLine of rawText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0) {
      continue;
    }
    try {
      const decoded: unknown = JSON.parse(line);
      if (isPlainRecord(decoded)) {
        const detected = detectFormatFromDecodedRecord(decoded);
        if (detected !== null) {
          return detected;
        }
        inspected += 1;
        if (inspected >= 10) {
          break;
        }
      }
    } catch {
      // Skip malformed line during sniffing
    }
  }

  const lowerPath = (filePath ?? '').toLowerCase();
  if (
    lowerPath.includes('antigravity') ||
    lowerPath.includes('/agy/') ||
    lowerPath.includes('\\agy\\') ||
    path.basename(lowerPath) === 'transcript.jsonl'
  ) {
    return 'antigravity';
  }
  if (lowerPath.includes('gemini')) {
    return 'gemini-cli';
  }
  if (lowerPath.includes('opencode')) {
    return 'opencode';
  }
  if (lowerPath.includes('cursor')) {
    return 'cursor';
  }
  if (lowerPath.includes('codex') || lowerPath.includes('rollout')) {
    return 'codex';
  }
  return 'claude-code';
}

// ---------------------------------------------------------------------------
// Factory STS sanitization, trimming, path/SHA extraction, and finalization
// ---------------------------------------------------------------------------

function sanitizeCorrelationCallId(
  rawId: string,
  alreadyRedacted = false,
): { readonly value: string; readonly detected: boolean } {
  if (alreadyRedacted) {
    return { value: rawId, detected: false };
  }
  const scan = scanSecretPatterns(rawId, { mode: 'redact', style: 'upper', includeKeyValueSecrets: true });
  return scan.redactedCount === 0
    ? { value: rawId, detected: false }
    : { value: `redacted-call-${sha256Hex16(rawId)}`, detected: true };
}

function buildPathScopedFallbackSessionId(rootDir: string, filePath: string): string {
  const relPosix = path.relative(rootDir, filePath).replaceAll('\\', '/').replace(/\.jsonl?$/i, '');
  const relHash = sha256Hex16(relPosix).slice(0, 8);
  return sanitizeSessionId(`${sanitizeSessionId(relPosix).slice(0, 110)}-${relHash}`);
}

function sanitizeAndTrimTurn(
  turn: StsTurn,
  onSecret: SecretHandlingMode,
  toolOutputHeadChars: number,
  alreadyRedacted = false,
): { readonly kept: StsTurn | null; readonly secretsDetected: number; readonly dropped: boolean } {
  let secretsDetected = 0;

  const strippedContent = stripBase64Images(turn.content).text;
  const scannedContent = alreadyRedacted ? strippedContent : redactCheckpointSecrets(strippedContent);
  if (scannedContent !== strippedContent) {
    secretsDetected += 1;
  }

  const scannedModel =
    turn.model === undefined
      ? undefined
      : alreadyRedacted
        ? turn.model
        : redactCheckpointSecrets(turn.model);
  if (turn.model !== undefined && scannedModel !== turn.model) {
    secretsDetected += 1;
  }

  let safeToolCallId = turn.toolCallId;
  if (turn.toolCallId !== undefined && turn.toolCallId.trim().length > 0) {
    const callIdRes = sanitizeCorrelationCallId(turn.toolCallId.trim(), alreadyRedacted);
    if (callIdRes.detected) {
      secretsDetected += 1;
    }
    safeToolCallId = callIdRes.value;
  }

  const scannedToolCalls: StsToolCall[] = [];
  if (turn.toolCalls !== undefined) {
    for (let idx = 0; idx < turn.toolCalls.length; idx += 1) {
      const call = turn.toolCalls[idx];
      if (call === undefined) {
        continue;
      }
      const rawArgs = call.arguments ?? '';
      const scannedArgs = alreadyRedacted ? rawArgs : redactCheckpointSecrets(rawArgs);
      if (scannedArgs !== rawArgs) {
        secretsDetected += 1;
      }
      const scannedNameRaw = (alreadyRedacted ? call.name : redactCheckpointSecrets(call.name)).trim();
      if (scannedNameRaw !== call.name.trim()) {
        secretsDetected += 1;
      }
      const rawId = call.id?.trim() ?? '';
      let safeId = `tool-${idx + 1}`;
      if (rawId.length > 0) {
        const idRes = sanitizeCorrelationCallId(rawId, alreadyRedacted);
        if (idRes.detected) {
          secretsDetected += 1;
        }
        safeId = idRes.value;
      }
      let safeOutputSummary: string | undefined;
      if (call.outputSummary !== undefined) {
        const scannedSummary = alreadyRedacted
          ? call.outputSummary
          : redactCheckpointSecrets(call.outputSummary);
        if (scannedSummary !== call.outputSummary) {
          secretsDetected += 1;
        }
        safeOutputSummary = truncateToolText(scannedSummary, toolOutputHeadChars);
      }

      scannedToolCalls.push({
        id: safeId,
        name: scannedNameRaw.length > 0 ? scannedNameRaw : 'unknown_tool',
        arguments: scannedArgs.length > 0 ? truncateToolText(scannedArgs, toolOutputHeadChars) : '',
        ...(safeOutputSummary === undefined ? {} : { outputSummary: safeOutputSummary }),
      });
    }
  }

  if (secretsDetected > 0 && onSecret === 'drop') {
    return { kept: null, secretsDetected, dropped: true };
  }

  const normalizedTs = normalizeIsoUtcTimestamp(turn.timestamp);
  return {
    kept: {
      role: turn.role,
      content: turn.role === 'tool' ? truncateToolText(scannedContent, toolOutputHeadChars) : scannedContent,
      ...(scannedToolCalls.length > 0 ? { toolCalls: scannedToolCalls } : {}),
      ...(safeToolCallId === undefined ? {} : { toolCallId: safeToolCallId }),
      ...(normalizedTs === undefined ? {} : { timestamp: normalizedTs }),
      ...(scannedModel === undefined ? {} : { model: scannedModel }),
    },
    secretsDetected,
    dropped: false,
  };
}

function escapeRegExpLiteral(value: string): string {
  return value.replaceAll(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function extractToolCallPathCandidates(turns: readonly StsTurn[]): readonly string[] {
  const candidates: string[] = [];
  for (const turn of turns) {
    for (const call of turn.toolCalls ?? []) {
      if (call.arguments !== undefined) {
        candidates.push(...extractStructuredToolCallPathCandidates(call.arguments));
      }
    }
  }
  return candidates;
}

function extractTouchedFiles(
  turns: readonly StsTurn[],
  cwd: string | undefined,
  gitRoot: string | undefined,
): readonly string[] {
  const files = new Set<string>();
  const normalizedGitRoot = gitRoot?.replaceAll('\\', '/').replace(/\/+$/, '');
  const normalizedCwd = cwd?.replaceAll('\\', '/').replace(/\/+$/, '');
  const cwdSubdirPrefix =
    normalizedGitRoot !== undefined &&
    normalizedCwd !== undefined &&
    normalizedCwd.startsWith(`${normalizedGitRoot}/`)
      ? normalizedCwd.slice(normalizedGitRoot.length + 1)
      : undefined;
  const gitRootAbsPathRe =
    normalizedGitRoot !== undefined && normalizedGitRoot.length > 1
      ? new RegExp(`${escapeRegExpLiteral(normalizedGitRoot)}/([^\\s'"\`()[\\]{}<>,;:]+)`, 'g')
      : undefined;

  const resolveAndAddRelative = (
    rawRel: string,
    opts?: { readonly allowSingleSegmentWithExtension?: boolean },
  ): void => {
    const normalized = normalizePlausibleRepoFilePath(rawRel, opts);
    if (normalized === null) {
      return;
    }
    if (
      cwdSubdirPrefix !== undefined &&
      cwdSubdirPrefix.length > 0 &&
      !normalized.startsWith(`${cwdSubdirPrefix}/`)
    ) {
      const existsAtGitRoot =
        normalizedGitRoot !== undefined && fsSync.existsSync(path.join(normalizedGitRoot, normalized));
      const existsAtCwd =
        normalizedCwd !== undefined && fsSync.existsSync(path.join(normalizedCwd, normalized));
      if (existsAtGitRoot && !existsAtCwd) {
        files.add(normalized);
      } else {
        const joined = normalizePlausibleRepoFilePath(
          path.posix.normalize(`${cwdSubdirPrefix}/${normalized}`),
          opts,
        );
        if (joined !== null) {
          files.add(joined);
        }
      }
    } else {
      files.add(normalized);
    }
  };

  // 1. Structured tool-call path arguments (highest signal).
  for (const rawToolPath of extractToolCallPathCandidates(turns)) {
    const posixPath = rawToolPath.trim().replaceAll('\\', '/');
    if (
      normalizedGitRoot !== undefined &&
      normalizedGitRoot.length > 1 &&
      posixPath.startsWith(`${normalizedGitRoot}/`)
    ) {
      const valid = normalizePlausibleRepoFilePath(posixPath.slice(normalizedGitRoot.length + 1), {
        allowSingleSegmentWithExtension: true,
      });
      if (valid !== null) {
        files.add(valid);
      }
      continue;
    }
    if (
      normalizedCwd !== undefined &&
      normalizedCwd.length > 1 &&
      posixPath.startsWith(`${normalizedCwd}/`)
    ) {
      resolveAndAddRelative(posixPath.slice(normalizedCwd.length + 1), {
        allowSingleSegmentWithExtension: true,
      });
      continue;
    }
    resolveAndAddRelative(posixPath, { allowSingleSegmentWithExtension: true });
  }

  // 2. Structured unified diff headers + explicit gitRoot paths + plausible file references in turns.
  const fragments = turns.flatMap((turn) => [
    turn.content,
    ...(turn.toolCalls ?? []).map((call) => call.arguments ?? ''),
  ]);
  for (const fragment of fragments) {
    let cleaned = fragment.replaceAll('\\', '/');
    for (const diffPath of extractUnifiedDiffFilePaths(cleaned)) {
      resolveAndAddRelative(diffPath, { allowSingleSegmentWithExtension: true });
    }
    if (gitRootAbsPathRe !== undefined) {
      cleaned = cleaned.replaceAll(gitRootAbsPathRe, (_match, relGroup: string): string => {
        const valid = normalizePlausibleRepoFilePath(relGroup, {
          allowSingleSegmentWithExtension: true,
        });
        if (valid !== null) {
          files.add(valid);
        }
        return ' ';
      });
    } else if (normalizedCwd !== undefined && normalizedCwd.length > 1) {
      cleaned = cleaned.replaceAll(`${normalizedCwd}/`, '');
    }

    for (const relPath of extractPlausibleRepoFilePaths(cleaned)) {
      resolveAndAddRelative(relPath);
    }
  }
  return [...files].toSorted();
}

function extractCommitShas(fragments: readonly string[]): readonly string[] {
  const shas = new Set<string>();
  for (const fragment of fragments) {
    for (const match of fragment.matchAll(FULL_HEX_SHA_RE)) {
      if (match[0] !== undefined) {
        shas.add(match[0].toLowerCase());
      }
    }
    for (const match of fragment.matchAll(CONTEXT_SHORT_SHA_RE)) {
      if (match[1] !== undefined) {
        shas.add(match[1].toLowerCase());
      }
    }
    for (const match of fragment.matchAll(MIXED_SHORT_SHA_RE)) {
      if (match[0] !== undefined) {
        shas.add(match[0].toLowerCase());
      }
    }
  }
  return [...shas].toSorted();
}

function validateParseOptions(options: {
  readonly tenantId: string;
  readonly repo: string;
  readonly onSecret?: SecretHandlingMode;
  readonly toolOutputHeadChars?: number;
}): {
  readonly tenantId: string;
  readonly repo: string;
  readonly onSecret: SecretHandlingMode;
  readonly toolOutputHeadChars: number;
} {
  const tenantId = options.tenantId.trim();
  if (tenantId.length === 0 || /[\0\r\n]/.test(tenantId)) {
    throw new PermanentFactoryError('parseCoordinatorTranscript requires a valid non-empty tenantId');
  }
  const parsedRepo = repoSlugSchema.safeParse(options.repo);
  if (!parsedRepo.success) {
    throw new PermanentFactoryError(`Invalid repository slug '${options.repo}'`);
  }
  return {
    tenantId,
    repo: parsedRepo.data.toLowerCase(),
    onSecret: options.onSecret ?? 'redact',
    toolOutputHeadChars: Math.max(0, Math.trunc(options.toolOutputHeadChars ?? DEFAULT_TOOL_OUTPUT_HEAD_CHARS)),
  };
}

function finalizeHarvestedSession(
  state: RawExtractedState,
  fallbackHashInput: string,
  options: ParseCoordinatorTranscriptOptions,
): HarvestedSessionRecord {
  const validated = validateParseOptions(options);

  let subagentPathDerivedId: string | undefined;
  if (options.sourcePath !== undefined) {
    const subMatch = CLAUDE_SUBAGENT_PATH_RE.exec(options.sourcePath);
    if (subMatch !== null) {
      const pathParent = subMatch[1];
      const agentStem = subMatch[2];
      state.isSidechain = true;
      if (pathParent !== undefined && pathParent.length > 0) {
        state.parentSessionId ??= pathParent;
        if (agentStem !== undefined && (state.sessionId === undefined || state.sessionId === pathParent)) {
          subagentPathDerivedId = `${pathParent}--${agentStem}`;
        }
      }
    }
  }

  const alreadyRedacted = options.alreadyRedacted === true;
  const rawSessionId =
    options.sessionId ??
    subagentPathDerivedId ??
    state.sessionId ??
    options.fallbackSessionId ??
    `sess-${sha256Hex16(fallbackHashInput)}`;
  const idScan = alreadyRedacted
    ? { redactedCount: 0 }
    : scanSecretPatterns(rawSessionId, { mode: 'redact', style: 'upper', includeKeyValueSecrets: false });
  const sessionId = sanitizeSessionId(
    idScan.redactedCount > 0 ? `redacted-id-${sha256Hex16(rawSessionId)}` : rawSessionId,
  );

  let parentSessionId: string | undefined;
  let parentIdRedactions = 0;
  if (state.parentSessionId !== undefined && state.parentSessionId.trim().length > 0) {
    const parentScan = alreadyRedacted
      ? { redactedCount: 0 }
      : scanSecretPatterns(state.parentSessionId, {
          mode: 'redact',
          style: 'upper',
          includeKeyValueSecrets: false,
        });
    parentIdRedactions = parentScan.redactedCount;
    const sanitizedParent = sanitizeSessionId(
      parentScan.redactedCount > 0 ? `redacted-id-${sha256Hex16(state.parentSessionId)}` : state.parentSessionId,
    );
    if (sanitizedParent !== sessionId) {
      parentSessionId = sanitizedParent;
    }
  }

  const sanitizedTurns: StsTurn[] = [];
  let secretsRedacted = idScan.redactedCount + parentIdRedactions;
  let turnsDropped = 0;

  for (const entry of state.turns) {
    if (
      entry.codexSource === 'event_msg' &&
      state.codexResponseMessageKeys.has(`${entry.turn.role}\0${entry.turn.content}`)
    ) {
      continue;
    }
    if (options.blankSystemPrompts === true && entry.turn.role === 'system') {
      continue;
    }
    const res = sanitizeAndTrimTurn(
      entry.turn,
      validated.onSecret,
      validated.toolOutputHeadChars,
      alreadyRedacted,
    );
    secretsRedacted += res.secretsDetected;
    if (res.dropped || res.kept === null) {
      turnsDropped += 1;
    } else {
      sanitizedTurns.push(res.kept);
    }
  }

  const scrubHeaderField = (raw: string | undefined): string | undefined => {
    if (raw === undefined) {
      return undefined;
    }
    if (alreadyRedacted) {
      return raw;
    }
    const safe = redactCheckpointSecrets(raw);
    if (safe !== raw) {
      secretsRedacted += 1;
    }
    return safe;
  };
  const safeSummary = scrubHeaderField(state.summary);
  const safeModel = scrubHeaderField(state.model);
  const safeCwd = scrubHeaderField(state.cwd);

  const totalTokens = state.inputTokens + state.outputTokens;
  const tokenUsage: StsTokenUsage | undefined =
    totalTokens > 0 || state.cachedInputTokens > 0
      ? {
          inputTokens: state.inputTokens,
          outputTokens: state.outputTokens,
          ...(state.cachedInputTokens > 0 ? { cachedInputTokens: state.cachedInputTokens } : {}),
          totalTokens,
        }
      : undefined;

  const header: StsSessionHeader = {
    type: 'session',
    harness: options.format,
    id: sessionId,
    tenantId: validated.tenantId,
    repo: validated.repo,
    ...(parentSessionId === undefined ? {} : { parentSessionId }),
    ...(state.isSidechain ? { isSidechain: true } : {}),
    ...(safeCwd === undefined ? {} : { cwd: safeCwd }),
    ...(safeSummary === undefined ? {} : { summary: safeSummary }),
    ...(state.startedAt === undefined ? {} : { startedAt: state.startedAt }),
    ...(state.endedAt === undefined ? {} : { endedAt: state.endedAt }),
    ...(safeModel === undefined ? {} : { model: safeModel }),
    ...(tokenUsage === undefined ? {} : { tokenUsage }),
    skippedLines: state.skippedLines,
    secretsRedacted,
    turnsDropped,
  };

  const stsJsonl =
    options.skipStsJsonl === true
      ? ''
      : `${[
          JSON.stringify(header),
          ...sanitizedTurns.map((turn) => JSON.stringify({ type: 'message', message: turn })),
        ].join('\n')}\n`;
  const sanitizedFragments = sanitizedTurns.flatMap((turn) => [
    turn.content,
    ...(turn.toolCalls ?? []).map((call) => call.arguments ?? ''),
  ]);

  return {
    sessionId,
    tenantId: validated.tenantId,
    repo: validated.repo,
    format: options.format,
    ...(parentSessionId === undefined ? {} : { parentSessionId }),
    ...(state.isSidechain ? { isSidechain: true } : {}),
    header,
    turns: sanitizedTurns,
    stsJsonl,
    touchedFiles: extractTouchedFiles(sanitizedTurns, state.cwd, options.gitRoot),
    commitShas: extractCommitShas(sanitizedFragments),
    ...(tokenUsage === undefined ? {} : { tokenUsage }),
    skippedLines: state.skippedLines,
    secretsRedacted,
    turnsDropped,
    ...(options.sourcePath === undefined ? {} : { sourcePath: options.sourcePath }),
  };
}

function parseSingleOrJsonlRecords(
  rawText: string,
  allowTrailingPartialLine: boolean,
  onRecord: (decoded: Record<string, unknown>) => void,
  state: RawExtractedState,
): void {
  const trimmed = rawText.trim();
  if (trimmed.startsWith('{')) {
    try {
      const singleDoc: unknown = JSON.parse(trimmed);
      if (isPlainRecord(singleDoc)) {
        onRecord(singleDoc);
        return;
      }
    } catch {
      // Multi-line JSONL falls through below
    }
  }
  const sourceText = allowTrailingPartialLine ? splitCompleteJsonlLines(rawText).completeText : rawText;
  for (const rawLine of sourceText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0) {
      continue;
    }
    let decoded: unknown;
    try {
      decoded = JSON.parse(line);
    } catch {
      state.skippedLines += 1;
      continue;
    }
    if (!isPlainRecord(decoded)) {
      state.skippedLines += 1;
      continue;
    }
    onRecord(decoded);
  }
}

/**
 * Parses a coordinator transcript (`claude-code`, `codex`, `antigravity`, `cursor`, `opencode`,
 * `gemini-cli`) into secret-sanitized, STS-compatible turns, delegating Claude Code, Codex CLI,
 * Antigravity, and Cursor JSONL parsing to `huihua@0.4.10`.
 */
export async function parseCoordinatorTranscript(
  jsonlText: string,
  options: ParseCoordinatorTranscriptOptions,
): Promise<HarvestedSessionRecord> {
  validateParseOptions(options);
  const state = createRawExtractedState();
  const parseSourceText =
    options.allowTrailingPartialLine === true ? splitCompleteJsonlLines(jsonlText).completeText : jsonlText;
  const jsonlInput = {
    jsonl: parseSourceText,
    ...(options.sourcePath === undefined ? {} : { source: options.sourcePath }),
  };

  switch (options.format) {
    case 'claude-code':
      ingestHuihuaSessionIntoState(await claudeProvider.parse(jsonlInput), 'claude-code', state);
      break;
    case 'codex':
      ingestHuihuaSessionIntoState(await codexProvider.parse(jsonlInput), 'codex', state);
      break;
    case 'antigravity':
      ingestHuihuaSessionIntoState(await antigravityProvider.parse(jsonlInput), 'antigravity', state);
      break;
    case 'cursor': {
      const trimmed = parseSourceText.trim();
      let handledSingleDoc = false;
      if (trimmed.startsWith('{') && trimmed.includes('\n')) {
        try {
          const singleDoc: unknown = JSON.parse(trimmed);
          if (isPlainRecord(singleDoc)) {
            processCursorFlatRecord(singleDoc, undefined, state);
            handledSingleDoc = true;
          }
        } catch {
          // Multi-line JSONL falls through to huihua cursorProvider
        }
      }
      if (!handledSingleDoc) {
        ingestHuihuaSessionIntoState(await cursorProvider.parse(jsonlInput), 'cursor', state);
      }
      break;
    }
    case 'gemini-cli':
      parseSingleOrJsonlRecords(
        jsonlText,
        options.allowTrailingPartialLine === true,
        (decoded) => processGeminiCliEntry(decoded, state),
        state,
      );
      break;
    case 'opencode':
      parseSingleOrJsonlRecords(
        jsonlText,
        options.allowTrailingPartialLine === true,
        (decoded) => processOpenCodeEntry(decoded, state),
        state,
      );
      break;
    default: {
      const exhaustive: never = options.format;
      throw new PermanentFactoryError(`Unsupported transcript format '${String(exhaustive)}'`);
    }
  }

  return finalizeHarvestedSession(state, jsonlText, options);
}

// ---------------------------------------------------------------------------
// Read-only SQLite harvesters (huihua opencodeProvider & cursorProvider)
// ---------------------------------------------------------------------------

function buildSqliteFinalizeOptions(
  format: 'opencode' | 'cursor',
  resolvedDbPath: string,
  sessionId: string,
  options: HarvestSqliteTranscriptOptions,
): ParseCoordinatorTranscriptOptions {
  return {
    format,
    tenantId: options.tenantId,
    repo: options.repo,
    fallbackSessionId: sessionId,
    ...(options.onSecret === undefined ? {} : { onSecret: options.onSecret }),
    ...(options.toolOutputHeadChars === undefined
      ? {}
      : { toolOutputHeadChars: options.toolOutputHeadChars }),
    ...(options.gitRoot === undefined ? {} : { gitRoot: options.gitRoot }),
    sourcePath: `${resolvedDbPath}#${sessionId}`,
  };
}

async function harvestSqliteProviderSessions(params: {
  readonly format: 'opencode' | 'cursor';
  readonly resolvedDbPath: string;
  readonly scanEvents: AsyncIterable<HuihuaScanEvent>;
  readonly readSession: (ref: HuihuaSessionRef) => Promise<HuihuaSession>;
  readonly skipEmptyTurns: boolean;
  readonly options: HarvestSqliteTranscriptOptions;
}): Promise<{ readonly records: HarvestedSessionRecord[]; readonly seenIds: Set<string> }> {
  const records: HarvestedSessionRecord[] = [];
  const seenIds = new Set<string>();
  for await (const scanEvent of params.scanEvents) {
    if (scanEvent.type === 'failure') {
      throw new PermanentFactoryError(
        `Failed to scan ${params.format} SQLite database '${params.resolvedDbPath}': ${scanEvent.failure.message}`,
        { cause: scanEvent.failure.cause },
      );
    }
    const state = createRawExtractedState();
    ingestHuihuaSessionIntoState(await params.readSession(scanEvent.ref), params.format, state);
    if (params.skipEmptyTurns && state.turns.length === 0) {
      continue;
    }
    seenIds.add(scanEvent.ref.id);
    records.push(
      finalizeHarvestedSession(
        state,
        `${params.resolvedDbPath}#${scanEvent.ref.id}`,
        buildSqliteFinalizeOptions(params.format, params.resolvedDbPath, scanEvent.ref.id, params.options),
      ),
    );
  }
  return { records, seenIds };
}

/**
 * Harvests an OpenCode SQLite database (`opencode.db` v1 & v2, WAL-safe read-only) via
 * `huihua@0.4.10`'s `opencodeProvider` into secret-sanitized STS `HarvestedSessionRecord` records.
 */
export async function harvestOpenCodeSqliteDb(
  dbPath: string,
  options: HarvestSqliteTranscriptOptions,
): Promise<readonly HarvestedSessionRecord[]> {
  validateParseOptions(options);
  const resolvedDbPath = path.resolve(dbPath);
  const { records } = await harvestSqliteProviderSessions({
    format: 'opencode',
    resolvedDbPath,
    scanEvents: opencodeProvider.scan({ roots: { opencode: [resolvedDbPath] } }),
    readSession: (ref) => opencodeProvider.read(ref),
    skipEmptyTurns: false,
    options,
  });
  return records;
}

function readSqliteString(value: SQLOutputValue | undefined): string | undefined {
  if (typeof value === 'string') {
    return value.length > 0 ? value : undefined;
  }
  if (value instanceof Uint8Array) {
    const decoded = Buffer.from(value).toString('utf8');
    return decoded.length > 0 ? decoded : undefined;
  }
  return undefined;
}

/** Legacy Cursor `ItemTable` fallback for `workbench.panel.aichat.view.aichat.chatdata` tabs. */
function harvestCursorLegacyItemTableFallback(
  resolvedDbPath: string,
  alreadyHarvestedIds: ReadonlySet<string>,
  options: HarvestSqliteTranscriptOptions,
): readonly HarvestedSessionRecord[] {
  const db = new DatabaseSync(resolvedDbPath, { readOnly: true, timeout: SQLITE_BUSY_TIMEOUT_MS });
  try {
    db.exec(`PRAGMA busy_timeout = ${SQLITE_BUSY_TIMEOUT_MS};`);
    if (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'ItemTable'").get() === undefined) {
      return [];
    }
    const rows = db
      .prepare(
        "SELECT value FROM ItemTable WHERE key IN ('workbench.panel.aichat.view.aichat.chatdata', 'composer.composerData') ORDER BY rowid ASC",
      )
      .all();
    const harvested: HarvestedSessionRecord[] = [];
    for (const row of rows) {
      const rawVal = readSqliteString(row['value']);
      if (rawVal === undefined) {
        continue;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawVal);
      } catch {
        continue;
      }
      if (!isPlainRecord(parsed)) {
        continue;
      }
      const entries = Array.isArray(parsed['tabs'])
        ? parsed['tabs']
        : Array.isArray(parsed['allComposers'])
          ? parsed['allComposers']
          : [];
      for (let i = 0; i < entries.length; i += 1) {
        const entry = entries[i];
        if (!isPlainRecord(entry)) {
          continue;
        }
        const entryId = firstString(entry, ['composerId', 'conversationId', 'tabId']) ?? `cursor-tab-${i + 1}`;
        if (alreadyHarvestedIds.has(entryId)) {
          continue;
        }
        const state = createRawExtractedState();
        processCursorFlatRecord(entry, undefined, state);
        if (state.turns.length > 0) {
          harvested.push(
            finalizeHarvestedSession(
              state,
              `${resolvedDbPath}#${entryId}`,
              buildSqliteFinalizeOptions('cursor', resolvedDbPath, entryId, options),
            ),
          );
        }
      }
    }
    return harvested;
  } finally {
    db.close();
  }
}

/**
 * Harvests a Cursor `state.vscdb` SQLite database strictly read-only via `huihua@0.4.10`'s
 * `cursorProvider` (`cursorDiskKV` + `ItemTable` `composer.composerData`) plus a minimal legacy
 * `workbench.panel.aichat.view.aichat.chatdata` fallback.
 */
export async function harvestCursorStateVscdb(
  dbPath: string,
  options: HarvestSqliteTranscriptOptions,
): Promise<readonly HarvestedSessionRecord[]> {
  validateParseOptions(options);
  const resolvedDbPath = path.resolve(dbPath);
  const { records, seenIds } = await harvestSqliteProviderSessions({
    format: 'cursor',
    resolvedDbPath,
    scanEvents: cursorProvider.scan({ roots: { cursor: [resolvedDbPath] } }),
    readSession: (ref) => cursorProvider.read(ref),
    skipEmptyTurns: true,
    options,
  });
  records.push(...harvestCursorLegacyItemTableFallback(resolvedDbPath, seenIds, options));
  return records;
}

// ---------------------------------------------------------------------------
// Directory harvesting
// ---------------------------------------------------------------------------

interface CollectedTranscriptSources {
  readonly files: readonly string[];
  readonly openCodeDbs: readonly string[];
  readonly cursorVscdbs: readonly string[];
  readonly errors: readonly HarvestFileError[];
  readonly truncated: boolean;
}

async function collectTranscriptFiles(
  rootDir: string,
  maxFiles: number,
  includeJsonFiles: boolean,
  includeOpenCodeSqlite: boolean,
  includeCursorSqlite: boolean,
): Promise<CollectedTranscriptSources> {
  const discovered: string[] = [];
  const openCodeDbs: string[] = [];
  const cursorVscdbs: string[] = [];
  const errors: HarvestFileError[] = [];
  let truncated = false;
  let totalCount = 0;

  const pushIfRoom = (target: string[], fullPath: string): boolean => {
    if (totalCount >= maxFiles) {
      truncated = true;
      return false;
    }
    target.push(fullPath);
    totalCount += 1;
    return true;
  };

  const walk = async (currentDir: string): Promise<void> => {
    if (truncated) {
      return;
    }
    let entries: Dirent[];
    try {
      entries = await fs.readdir(currentDir, { withFileTypes: true });
    } catch (err) {
      errors.push({ filePath: currentDir, error: err instanceof Error ? err.message : String(err) });
      return;
    }
    for (const entry of entries.toSorted((left, right) => left.name.localeCompare(right.name))) {
      if (truncated) {
        break;
      }
      if (entry.isSymbolicLink()) {
        continue;
      }
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        await walk(fullPath);
      } else if (entry.isFile()) {
        const lowerName = entry.name.toLowerCase();
        if (lowerName.endsWith('.jsonl') || (includeJsonFiles && lowerName.endsWith('.json'))) {
          if (!pushIfRoom(discovered, fullPath)) {
            break;
          }
        } else if (includeOpenCodeSqlite && lowerName === 'opencode.db') {
          if (!pushIfRoom(openCodeDbs, fullPath)) {
            break;
          }
        } else if (includeCursorSqlite && lowerName === 'state.vscdb') {
          if (!pushIfRoom(cursorVscdbs, fullPath)) {
            break;
          }
        }
      }
    }
  };

  await walk(rootDir);
  return { files: discovered, openCodeDbs, cursorVscdbs, errors, truncated };
}

/**
 * Recursively scans a coordinator session directory for transcript files (`*.jsonl`, `*.json` for
 * `gemini-cli`/`opencode`/`cursor`/`auto`, read-only `opencode.db`, and Cursor `state.vscdb` with
 * `agent-transcripts/` JSONL preference), normalizing touched paths against Git top-level roots.
 */
export async function harvestSessionDirectory(
  options: HarvestSessionDirectoryOptions,
): Promise<HarvestDirectoryResult> {
  const resolvedDir = path.resolve(options.dirPath);
  let stat: Awaited<ReturnType<typeof fs.stat>>;
  try {
    stat = await fs.stat(resolvedDir);
  } catch (err) {
    throw new PermanentFactoryError(`Coordinator session directory not accessible: '${resolvedDir}'`, {
      cause: err,
    });
  }
  if (!stat.isDirectory()) {
    throw new PermanentFactoryError(`Coordinator session path is not a directory: '${resolvedDir}'`);
  }

  const maxFiles = Math.max(1, Math.min(5_000, Math.trunc(options.maxFiles ?? DEFAULT_MAX_HARVEST_FILES)));
  const requestedFormat = options.format ?? 'auto';
  const discovery = await collectTranscriptFiles(
    resolvedDir,
    maxFiles,
    requestedFormat !== 'claude-code' && requestedFormat !== 'codex',
    requestedFormat === 'auto' || requestedFormat === 'opencode',
    requestedFormat === 'auto' || requestedFormat === 'cursor',
  );
  const sessions: HarvestedSessionRecord[] = [];
  const errors: HarvestFileError[] = [...discovery.errors];
  let totalSkippedLines = 0;

  const gitRootCache = new Map<string, string | undefined>();
  const resolveCachedGitRoot = async (candidateDir: string | undefined): Promise<string | undefined> => {
    if (options.gitRoot !== undefined) {
      return options.gitRoot;
    }
    if (candidateDir === undefined || candidateDir.trim().length === 0) {
      return undefined;
    }
    const key = path.resolve(candidateDir);
    if (gitRootCache.has(key)) {
      return gitRootCache.get(key);
    }
    const top = await resolveGitTopLevel(key);
    gitRootCache.set(key, top);
    return top;
  };

  const cursorAgentTranscriptSessionIds = new Set<string>();
  const hasCursorAgentTranscriptFiles = discovery.files.some((filePath) =>
    CURSOR_AGENT_TRANSCRIPTS_SEGMENT_RE.test(filePath),
  );
  const sqliteOpts: HarvestSqliteTranscriptOptions = {
    tenantId: options.tenantId,
    repo: options.repo,
    ...(options.onSecret === undefined ? {} : { onSecret: options.onSecret }),
    ...(options.toolOutputHeadChars === undefined
      ? {}
      : { toolOutputHeadChars: options.toolOutputHeadChars }),
    ...(options.gitRoot === undefined ? {} : { gitRoot: options.gitRoot }),
  };

  for (const filePath of discovery.files) {
    try {
      const content = await fs.readFile(filePath, 'utf8');
      const format = requestedFormat === 'auto' ? detectTranscriptFormat(content, filePath) : requestedFormat;
      const baseOpts: ParseCoordinatorTranscriptOptions = {
        format,
        tenantId: options.tenantId,
        repo: options.repo,
        fallbackSessionId: buildPathScopedFallbackSessionId(resolvedDir, filePath),
        ...(options.onSecret === undefined ? {} : { onSecret: options.onSecret }),
        ...(options.toolOutputHeadChars === undefined
          ? {}
          : { toolOutputHeadChars: options.toolOutputHeadChars }),
        ...(options.gitRoot === undefined ? {} : { gitRoot: options.gitRoot }),
        ...(options.blankSystemPrompts === undefined
          ? {}
          : { blankSystemPrompts: options.blankSystemPrompts }),
        sourcePath: filePath,
      };
      let record = await parseCoordinatorTranscript(content, baseOpts);
      if (options.gitRoot === undefined && record.header.cwd !== undefined) {
        const resolvedGitRoot = await resolveCachedGitRoot(record.header.cwd);
        if (resolvedGitRoot !== undefined) {
          record = await parseCoordinatorTranscript(content, { ...baseOpts, gitRoot: resolvedGitRoot });
        }
      }
      if (CURSOR_AGENT_TRANSCRIPTS_SEGMENT_RE.test(filePath)) {
        cursorAgentTranscriptSessionIds.add(record.sessionId);
      }
      totalSkippedLines += record.skippedLines;
      sessions.push(record);
    } catch (err) {
      errors.push({ filePath, error: err instanceof Error ? err.message : String(err) });
    }
  }

  for (const dbPath of discovery.openCodeDbs) {
    try {
      for (const rec of await harvestOpenCodeSqliteDb(dbPath, sqliteOpts)) {
        totalSkippedLines += rec.skippedLines;
        sessions.push(rec);
      }
    } catch (err) {
      errors.push({ filePath: dbPath, error: err instanceof Error ? err.message : String(err) });
    }
  }

  for (const vscdbPath of discovery.cursorVscdbs) {
    try {
      for (const rec of await harvestCursorStateVscdb(vscdbPath, sqliteOpts)) {
        if (hasCursorAgentTranscriptFiles && cursorAgentTranscriptSessionIds.has(rec.sessionId)) {
          continue;
        }
        totalSkippedLines += rec.skippedLines;
        sessions.push(rec);
      }
    } catch (err) {
      errors.push({ filePath: vscdbPath, error: err instanceof Error ? err.message : String(err) });
    }
  }

  return {
    sessions,
    totalFiles: discovery.files.length + discovery.openCodeDbs.length + discovery.cursorVscdbs.length,
    totalSkippedLines,
    truncated: discovery.truncated,
    errors,
  };
}
