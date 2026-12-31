/**
 * @fileoverview Strict Zod v4 schemas and normalized domain contracts for multi-source memory ingestion
 * (Agent Trace v0.1.0, STS JSONL, Slack threads, and Source Cards).
 */

import { z } from 'zod';

export const INGEST_SOURCE_TYPES = ['slack', 'sts', 'agent_trace'] as const;
export type IngestSourceType = (typeof INGEST_SOURCE_TYPES)[number];

export const ON_SECRET_MODES = ['redact', 'drop'] as const;
export type OnSecretMode = (typeof ON_SECRET_MODES)[number];

export const AGENT_TRACE_CONTRIBUTOR_TYPES = ['ai', 'human', 'mixed', 'unknown'] as const;
export type AgentTraceContributorType = (typeof AGENT_TRACE_CONTRIBUTOR_TYPES)[number];

export const STS_MESSAGE_ROLES = ['user', 'assistant', 'tool', 'system', 'developer'] as const;
export type StsMessageRole = (typeof STS_MESSAGE_ROLES)[number];

export type JsonValue = z.infer<ReturnType<typeof z.json>>;
export type JsonObject = { readonly [key: string]: JsonValue };

export const jsonObjectSchema: z.ZodType<JsonObject> = z.record(z.string(), z.json());

/** Agent Trace v0.1.0 range record linking lines of a file to a conversation. */
export interface AgentTraceRange {
  readonly start_line: number;
  readonly end_line: number;
  readonly content_hash?: string;
}

export const agentTraceRangeSchema: z.ZodType<AgentTraceRange> = z
  .object({
    start_line: z.number().int().min(1),
    end_line: z.number().int().min(1),
    content_hash: z.string().trim().min(1).optional(),
  })
  .refine((range) => range.end_line >= range.start_line, {
    message: 'end_line must be >= start_line',
  })
  .transform((parsed): AgentTraceRange => ({
    start_line: parsed.start_line,
    end_line: parsed.end_line,
    ...(parsed.content_hash === undefined ? {} : { content_hash: parsed.content_hash }),
  }));

export interface AgentTraceContributor {
  readonly type: AgentTraceContributorType;
  readonly model_id?: string;
}

export const agentTraceContributorSchema: z.ZodType<AgentTraceContributor> = z
  .object({
    type: z.enum(AGENT_TRACE_CONTRIBUTOR_TYPES),
    model_id: z.string().trim().min(1).optional(),
  })
  .transform((parsed): AgentTraceContributor => ({
    type: parsed.type,
    ...(parsed.model_id === undefined ? {} : { model_id: parsed.model_id }),
  }));

export interface AgentTraceConversationRef {
  readonly url: string;
  readonly contributor: AgentTraceContributor;
  readonly ranges: readonly AgentTraceRange[];
}

export const agentTraceConversationRefSchema: z.ZodType<AgentTraceConversationRef> = z.object({
  url: z.string().trim().min(1),
  contributor: agentTraceContributorSchema,
  ranges: z.array(agentTraceRangeSchema).min(1),
});

export interface AgentTraceFileEntry {
  readonly path: string;
  readonly conversations: readonly AgentTraceConversationRef[];
}

export const agentTraceFileEntrySchema: z.ZodType<AgentTraceFileEntry> = z.object({
  path: z.string().trim().min(1),
  conversations: z.array(agentTraceConversationRefSchema).min(1),
});

export type AgentTraceToolInfo =
  | string
  | { readonly name: string; readonly version?: string };

export const agentTraceToolInfoSchema: z.ZodType<AgentTraceToolInfo> = z.union([
  z.string().trim().min(1),
  z
    .object({
      name: z.string().trim().min(1),
      version: z.string().trim().min(1).optional(),
    })
    .transform((parsed): { readonly name: string; readonly version?: string } => ({
      name: parsed.name,
      ...(parsed.version === undefined ? {} : { version: parsed.version }),
    })),
]);

export interface AgentTraceRecord {
  readonly version: '0.1.0';
  readonly id: string;
  readonly timestamp: string;
  readonly vcs: { readonly type: 'git'; readonly revision: string };
  readonly tool?: AgentTraceToolInfo;
  readonly files: readonly AgentTraceFileEntry[];
  readonly metadata?: JsonObject;
}

export const agentTraceSchema: z.ZodType<AgentTraceRecord> = z
  .object({
    version: z.literal('0.1.0'),
    id: z.string().trim().min(1),
    timestamp: z.string().trim().min(1),
    vcs: z.object({
      type: z.literal('git'),
      revision: z.string().trim().min(1),
    }),
    tool: agentTraceToolInfoSchema.optional(),
    files: z.array(agentTraceFileEntrySchema).min(1),
    metadata: jsonObjectSchema.optional(),
  })
  .transform((parsed): AgentTraceRecord => ({
    version: parsed.version,
    id: parsed.id,
    timestamp: parsed.timestamp,
    vcs: parsed.vcs,
    ...(parsed.tool === undefined ? {} : { tool: parsed.tool }),
    files: parsed.files,
    ...(parsed.metadata === undefined ? {} : { metadata: parsed.metadata }),
  }));

/** Normalizes a date/time string to canonical ISO-8601 UTC (`YYYY-MM-DDTHH:mm:ss.sssZ`), returning `undefined` when invalid. */
export function normalizeIsoUtcTimestamp(raw: string | undefined): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  const ms = Date.parse(trimmed);
  if (!Number.isFinite(ms)) {
    return undefined;
  }
  return new Date(ms).toISOString();
}

/** STS tool invocation record. */
export interface StsToolCall {
  readonly id: string;
  readonly name: string;
  readonly arguments: string;
  readonly outputSummary?: string;
}

export const stsToolCallSchema: z.ZodType<StsToolCall> = z
  .strictObject({
    id: z.string().trim().min(1),
    name: z.string().trim().min(1),
    arguments: z.string(),
    outputSummary: z.string().optional(),
  })
  .transform((parsed): StsToolCall => ({
    id: parsed.id,
    name: parsed.name,
    arguments: parsed.arguments,
    ...(parsed.outputSummary === undefined ? {} : { outputSummary: parsed.outputSummary }),
  }));

/** STS message (`StsMessageSchema` parity). */
export interface StsMessage {
  readonly role: StsMessageRole;
  readonly content: string;
  readonly actor?: string;
  readonly reasoningContent?: string;
  readonly toolCalls?: readonly StsToolCall[];
  readonly toolCallId?: string;
  readonly timestamp?: string;
  readonly model?: string;
}

export const stsMessageSchema: z.ZodType<StsMessage> = z
  .strictObject({
    role: z.enum(STS_MESSAGE_ROLES),
    content: z.string(),
    actor: z.string().max(256).optional(),
    reasoningContent: z.string().optional(),
    toolCalls: z.array(stsToolCallSchema).optional(),
    toolCallId: z.string().optional(),
    timestamp: z
      .string()
      .trim()
      .min(1)
      .refine((value) => normalizeIsoUtcTimestamp(value) !== undefined, {
        message: 'timestamp must be a valid ISO-8601 datetime',
      })
      .transform((value) => normalizeIsoUtcTimestamp(value) ?? value)
      .optional(),
    model: z.string().max(256).optional(),
  })
  .transform((parsed): StsMessage => ({
    role: parsed.role,
    content: parsed.content,
    ...(parsed.actor === undefined ? {} : { actor: parsed.actor }),
    ...(parsed.reasoningContent === undefined ? {} : { reasoningContent: parsed.reasoningContent }),
    ...(parsed.toolCalls === undefined ? {} : { toolCalls: parsed.toolCalls }),
    ...(parsed.toolCallId === undefined ? {} : { toolCallId: parsed.toolCallId }),
    ...(parsed.timestamp === undefined ? {} : { timestamp: parsed.timestamp }),
    ...(parsed.model === undefined ? {} : { model: parsed.model }),
  }));

/** STS JSONL session header line (`type: "session"`). */
export interface StsSessionHeader {
  readonly type: 'session';
  readonly harness: string;
  readonly id: string;
  readonly name?: string;
  readonly summary?: string;
  readonly cwd?: string;
  readonly repo?: string;
  readonly started_at?: string;
  readonly ended_at?: string;
  readonly model?: string;
}

export const stsSessionHeaderSchema: z.ZodType<StsSessionHeader> = z
  .object({
    type: z.literal('session'),
    harness: z.string().trim().min(1),
    id: z.string().trim().min(1),
    name: z.string().trim().min(1).optional(),
    summary: z.string().trim().min(1).optional(),
    cwd: z.string().trim().min(1).optional(),
    repo: z.string().trim().min(1).optional(),
    started_at: z.string().trim().min(1).optional(),
    startedAt: z.string().trim().min(1).optional(),
    ended_at: z.string().trim().min(1).optional(),
    endedAt: z.string().trim().min(1).optional(),
    model: z.string().trim().min(1).optional(),
  })
  .transform((parsed): StsSessionHeader => {
    const rawStart = parsed.started_at ?? parsed.startedAt;
    const rawEnd = parsed.ended_at ?? parsed.endedAt;
    const startedAt = normalizeIsoUtcTimestamp(rawStart) ?? rawStart;
    const endedAt = normalizeIsoUtcTimestamp(rawEnd) ?? rawEnd;
    return {
      type: parsed.type,
      harness: parsed.harness,
      id: parsed.id,
      ...(parsed.name === undefined ? {} : { name: parsed.name }),
      ...(parsed.summary === undefined ? {} : { summary: parsed.summary }),
      ...(parsed.cwd === undefined ? {} : { cwd: parsed.cwd }),
      ...(parsed.repo === undefined ? {} : { repo: parsed.repo }),
      ...(startedAt === undefined ? {} : { started_at: startedAt }),
      ...(endedAt === undefined ? {} : { ended_at: endedAt }),
      ...(parsed.model === undefined ? {} : { model: parsed.model }),
    };
  });

export interface StsMessageEnvelope {
  readonly type: 'message';
  readonly message: StsMessage;
}

export const stsMessageEnvelopeSchema: z.ZodType<StsMessageEnvelope> = z.strictObject({
  type: z.literal('message'),
  message: stsMessageSchema,
});

export interface StsIngestOptions {
  readonly repo?: string;
  readonly tenantId?: string;
  readonly conversationId?: string;
  readonly sourceUrl?: string;
  readonly title?: string;
  readonly summary?: string;
  readonly onSecret?: OnSecretMode;
  readonly toolOutputHeadChars?: number;
  readonly dropReasoning?: boolean;
  /**
   * When `true`, caller asserts the input JSONL was already redacted at the client edge
   * (skipping redundant per-field secret scans while preserving parsing, trimming, and validation).
   * Defaults to `false` so direct callers stay fail-closed.
   */
  readonly alreadyRedacted?: boolean;
}

export const stsIngestOptionsSchema: z.ZodType<StsIngestOptions> = z
  .strictObject({
    repo: z.string().trim().min(1).optional(),
    tenantId: z.string().trim().min(1).optional(),
    conversationId: z.string().trim().min(1).optional(),
    sourceUrl: z.string().trim().min(1).optional(),
    title: z.string().trim().min(1).optional(),
    summary: z.string().trim().min(1).optional(),
    onSecret: z.enum(ON_SECRET_MODES).optional(),
    toolOutputHeadChars: z.number().int().min(0).max(32 * 1024 * 1024).optional(),
    dropReasoning: z.boolean().optional(),
    alreadyRedacted: z.boolean().optional(),
  })
  .transform((parsed): StsIngestOptions => ({
    ...(parsed.repo === undefined ? {} : { repo: parsed.repo }),
    ...(parsed.tenantId === undefined ? {} : { tenantId: parsed.tenantId }),
    ...(parsed.conversationId === undefined ? {} : { conversationId: parsed.conversationId }),
    ...(parsed.sourceUrl === undefined ? {} : { sourceUrl: parsed.sourceUrl }),
    ...(parsed.title === undefined ? {} : { title: parsed.title }),
    ...(parsed.summary === undefined ? {} : { summary: parsed.summary }),
    ...(parsed.onSecret === undefined ? {} : { onSecret: parsed.onSecret }),
    ...(parsed.toolOutputHeadChars === undefined
      ? {}
      : { toolOutputHeadChars: parsed.toolOutputHeadChars }),
    ...(parsed.dropReasoning === undefined ? {} : { dropReasoning: parsed.dropReasoning }),
    ...(parsed.alreadyRedacted === undefined ? {} : { alreadyRedacted: parsed.alreadyRedacted }),
  }));

/** Slack thread message entry. */
export interface SlackThreadMessage {
  readonly user: string;
  readonly ts: string;
  readonly text: string;
  readonly botId?: string;
}

export const slackThreadMessageSchema: z.ZodType<SlackThreadMessage> = z
  .object({
    user: z.string().trim().min(1),
    ts: z.string().trim().min(1),
    text: z.string(),
    botId: z.string().trim().min(1).optional(),
  })
  .transform((parsed): SlackThreadMessage => ({
    user: parsed.user,
    ts: parsed.ts,
    text: parsed.text,
    ...(parsed.botId === undefined ? {} : { botId: parsed.botId }),
  }));

/** Slack thread ingestion payload. */
export interface SlackThreadPayload {
  readonly teamId: string;
  readonly channelId: string;
  readonly channelName?: string;
  readonly threadTs: string;
  readonly permalink: string;
  readonly repo?: string;
  readonly tenantId?: string;
  readonly messages: readonly SlackThreadMessage[];
}

export const slackThreadPayloadSchema: z.ZodType<SlackThreadPayload> = z
  .object({
    teamId: z.string().trim().min(1),
    channelId: z.string().trim().min(1),
    channelName: z.string().trim().min(1).optional(),
    threadTs: z.string().trim().min(1),
    permalink: z.string().trim().url(),
    repo: z.string().trim().min(1).optional(),
    tenantId: z.string().trim().min(1).optional(),
    messages: z.array(slackThreadMessageSchema).min(1),
  })
  .transform((parsed): SlackThreadPayload => ({
    teamId: parsed.teamId,
    channelId: parsed.channelId,
    ...(parsed.channelName === undefined ? {} : { channelName: parsed.channelName }),
    threadTs: parsed.threadTs,
    permalink: parsed.permalink,
    ...(parsed.repo === undefined ? {} : { repo: parsed.repo }),
    ...(parsed.tenantId === undefined ? {} : { tenantId: parsed.tenantId }),
    messages: parsed.messages,
  }));

/** Normalized ingested conversation header stored in `memory_conversations`. */
export interface IngestedConversation {
  readonly conversationId: string;
  readonly tenantId?: string;
  readonly repo: string;
  readonly sourceType: IngestSourceType;
  readonly sourceUrl: string;
  readonly externalId: string;
  readonly title: string;
  readonly summary: string;
  readonly files: readonly string[];
  readonly metadata: JsonObject;
  readonly createdAt: string;
}

/** Normalized turn stored verbatim (or tool-trimmed) in `memory_turns`. */
export interface TrimmedTurn {
  readonly turnIndex: number;
  readonly role: string;
  readonly actor: string;
  readonly modelId?: string;
  readonly content: string;
  readonly files: readonly string[];
  readonly sourceUrl: string;
  readonly createdAt: string;
  readonly secretsRedacted: number;
}

/** Normalized Agent Trace line-to-conversation link stored in `agent_trace_links`. */
export interface AgentTraceLink {
  readonly traceId: string;
  readonly tenantId?: string;
  readonly repo: string;
  readonly vcsRevision: string;
  readonly filePath: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly contributorType: AgentTraceContributorType;
  readonly modelId?: string;
  readonly conversationUrl: string;
  readonly contentHash?: string;
  readonly createdAt: string;
}

/** Citation card pairing a search hit or trace match back to its authoritative source. */
export interface SourceCard {
  readonly title: string;
  readonly sourceType: IngestSourceType;
  readonly url: string;
  readonly turnIndex?: number;
  readonly excerpt: string;
  readonly repo: string;
  readonly timestamp: string;
}
