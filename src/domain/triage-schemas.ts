/**
 * @fileoverview Pure Zod v4 contracts for composable Triage, Multiplayer Task Rail,
 * Remote `/swarm` coordination, First-Class Handoff Briefs, Graph-Augmented Context Packs,
 * Worker Availability Classes, and out-of-band BYO Transcript Upload Tickets.
 * Contains ZERO Node.js imports so this module can be safely imported inside Temporal's
 * deterministic workflow bundle as well as Control Plane, MCP, and store modules.
 */

import { z } from 'zod';

import {
  archiveContentKindSchema,
  archiveProviderSchema,
  archiveUploadModeSchema,
  type ArchiveContentKind,
  type ArchiveUploadMode,
} from './archive-schemas.js';
import { jsonObjectSchema, type JsonObject } from './ingest-schemas.js';
import {
  invalidatedSymbolDeltaSchema,
  type InvalidatedSymbolDelta,
} from './mtpo.js';

/** Worker availability classification enforcing 24/7 always-on vs attended workstation isolation. */
export const WORKER_AVAILABILITY_CLASSES = ['managed', 'vpc_always_on', 'workstation'] as const;
export type WorkerAvailabilityClass = (typeof WORKER_AVAILABILITY_CLASSES)[number];
export const workerAvailabilityClassSchema = z.enum(WORKER_AVAILABILITY_CLASSES);

/** Transport protocol used by a registered worker or MCP agent. */
export const WORKER_TRANSPORTS = ['ws', 'mcp'] as const;
export type WorkerTransport = (typeof WORKER_TRANSPORTS)[number];
export const workerTransportSchema = z.enum(WORKER_TRANSPORTS);

/** Composable triage work-item classification types. */
export const TRIAGE_TASK_TYPES = ['bug', 'improvement', 'feature', 'incident', 'chore'] as const;
export type TriageTaskType = (typeof TRIAGE_TASK_TYPES)[number];
export const triageTaskTypeSchema = z.enum(TRIAGE_TASK_TYPES);

/** T-shirt complexity sizing emitted by the optional triage stage. */
export const TRIAGE_SIZES = ['XS', 'S', 'M', 'L', 'XL'] as const;
export type TriageSize = (typeof TRIAGE_SIZES)[number];
export const triageSizeSchema = z.enum(TRIAGE_SIZES);

/** Recommended execution mode emitted by the optional triage stage. */
export const TRIAGE_RECOMMENDED_MODES = ['single-pass', 'plan-and-execute', 'swarm'] as const;
export type TriageRecommendedMode = (typeof TRIAGE_RECOMMENDED_MODES)[number];
export const triageRecommendedModeSchema = z.enum(TRIAGE_RECOMMENDED_MODES);

/** Priority tiers assigned by semantic or heuristic triage classification. */
export const TRIAGE_PRIORITIES = ['P0', 'P1', 'P2', 'P3'] as const;
export type TriagePriority = (typeof TRIAGE_PRIORITIES)[number];
export const triagePrioritySchema = z.enum(TRIAGE_PRIORITIES);

/** Provenance indicating whether a triage classification came from an LLM or deterministic heuristics. */
export const TRIAGE_CLASSIFICATION_SOURCES = ['llm', 'heuristic'] as const;
export type TriageClassificationSource = (typeof TRIAGE_CLASSIFICATION_SOURCES)[number];
export const triageClassificationSourceSchema = z.enum(TRIAGE_CLASSIFICATION_SOURCES);

/** Composable quality gates attached to a triaged multiplayer task. */
export const QUALITY_GATE_KINDS = ['verify', 'code-review', 'human-approval'] as const;
export type QualityGateKind = (typeof QUALITY_GATE_KINDS)[number];
export const qualityGateKindSchema = z.enum(QUALITY_GATE_KINDS);

/** Authoritative state-machine rail stages for multiplayer tasks. */
export const MULTIPLAYER_TASK_STAGES = [
  'ready',
  'claimed',
  'planning',
  'implementing',
  'verifying',
  'in_review',
  'done',
  'cancelled',
] as const;
export type MultiplayerTaskStage = (typeof MULTIPLAYER_TASK_STAGES)[number];
export const multiplayerTaskStageSchema = z.enum(MULTIPLAYER_TASK_STAGES);

/** Explicit allowed transitions for the multiplayer anti-drift stage rail. */
export const MULTIPLAYER_TASK_STAGE_TRANSITIONS: Readonly<
  Record<MultiplayerTaskStage, readonly MultiplayerTaskStage[]>
> = {
  ready: ['claimed', 'cancelled'],
  claimed: ['planning', 'implementing', 'ready', 'cancelled'],
  planning: ['implementing', 'ready', 'cancelled'],
  implementing: ['verifying', 'planning', 'ready', 'cancelled'],
  verifying: ['in_review', 'implementing', 'ready', 'cancelled'],
  in_review: ['done', 'implementing', 'verifying', 'ready', 'cancelled'],
  done: [],
  cancelled: [],
};

/** Returns true iff transitioning a multiplayer task from `fromStage` to `toStage` is allowed. */
export function isValidTaskStageTransition(
  fromStage: MultiplayerTaskStage,
  toStage: MultiplayerTaskStage,
): boolean {
  return MULTIPLAYER_TASK_STAGE_TRANSITIONS[fromStage].includes(toStage);
}

/** First-class handoff target modes spanning IDE, remote `/swarm`, teammates, Slack, and Native agents. */
export const HANDOFF_TARGET_MODES = [
  'local_ide',
  'remote_swarm',
  'teammate',
  'native_review',
  'slack',
  'mission_control',
] as const;
export type HandoffTargetMode = (typeof HANDOFF_TARGET_MODES)[number];
export const handoffTargetModeSchema = z.enum(HANDOFF_TARGET_MODES);

/** Sender classification on remote `/swarm` board messages. */
export const SWARM_BOARD_SENDER_KINDS = ['coordinator', 'worker', 'human', 'system'] as const;
export type SwarmBoardSenderKind = (typeof SWARM_BOARD_SENDER_KINDS)[number];
export const swarmBoardSenderKindSchema = z.enum(SWARM_BOARD_SENDER_KINDS);

/** Lifecycle states for a Path B1 remote `/swarm` worker. */
export const SWARM_WORKER_STATUSES = [
  'starting',
  'running',
  'paused',
  'completed',
  'failed',
  'cancelled',
] as const;
export type SwarmWorkerStatus = (typeof SWARM_WORKER_STATUSES)[number];
export const swarmWorkerStatusSchema = z.enum(SWARM_WORKER_STATUSES);

/** Monotonic authority tiers for the 3-Strata Engineering Memory Knowledge Graph. */
export const MEMORY_AUTHORITY_TIERS = [
  'provisional',
  'observed',
  'verified_by_tests',
  'merged_to_main',
  'human_confirmed',
] as const;
export type MemoryAuthorityTier = (typeof MEMORY_AUTHORITY_TIERS)[number];
export const memoryAuthorityTierSchema = z.enum(MEMORY_AUTHORITY_TIERS);

/** Status values for single-use signed out-of-band BYO transcript upload tickets. */
export const TRANSCRIPT_UPLOAD_TICKET_STATUSES = ['pending', 'consumed', 'expired'] as const;
export type TranscriptUploadTicketStatus = (typeof TRANSCRIPT_UPLOAD_TICKET_STATUSES)[number];
export const transcriptUploadTicketStatusSchema = z.enum(TRANSCRIPT_UPLOAD_TICKET_STATUSES);

/** Durable Temporal ingest lifecycle statuses tracked on `transcript_upload_tickets`. */
export const TRANSCRIPT_UPLOAD_INGEST_STATUSES = [
  'queued',
  'running',
  'ingested',
  'skipped',
  'failed',
] as const;
export type TranscriptUploadIngestStatus = (typeof TRANSCRIPT_UPLOAD_INGEST_STATUSES)[number];
export const transcriptUploadIngestStatusSchema = z.enum(TRANSCRIPT_UPLOAD_INGEST_STATUSES);

const safeIdSchema = z.string().trim().min(1).max(128);
const safeSegmentSchema = z.string().trim().regex(/^[A-Za-z0-9_-]{1,64}$/);
const safeRepoSlugSchema = z.string().trim().regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/);
const safeGitShaSchema = z.string().trim().regex(/^[0-9a-f]{40}$/);
const safeSha256Schema = z.string().trim().regex(/^[0-9a-f]{64}$/);
const safeIsoTimestampSchema = z.iso.datetime({ offset: true });
const shortTextSchema = z.string().trim().min(1).max(1_024);
const mediumTextSchema = z.string().trim().min(1).max(16_384);

/** Strict W3C `traceparent` format (`00-<32hex>-<16hex>-<2hex>`), rejecting all-zero trace/span IDs. */
export const W3C_TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/;
const ZERO_TRACE_ID = '0'.repeat(32);
const ZERO_SPAN_ID = '0'.repeat(16);

export const w3cTraceparentSchema: z.ZodType<string> = z
  .string()
  .trim()
  .toLowerCase()
  .refine(
    (value) => {
      const match = W3C_TRACEPARENT_RE.exec(value);
      if (match === null) {
        return false;
      }
      return match[1] !== ZERO_TRACE_ID && match[2] !== ZERO_SPAN_ID;
    },
    { message: 'traceparent must match W3C 00-<32hex>-<16hex>-<2hex> with non-zero trace and span IDs' },
  );

/** Composable triage classification, sizing, mode recommendation, and quality gates. */
export interface TriageResult {
  readonly type: TriageTaskType;
  readonly size: TriageSize;
  readonly priority?: TriagePriority;
  readonly recommendedMode: TriageRecommendedMode;
  readonly qualityGates: readonly QualityGateKind[];
  readonly confidence?: number;
  readonly rationale?: string;
  readonly duplicateOfSessionId?: string;
  readonly actionable?: boolean;
  readonly classificationSource?: TriageClassificationSource;
  readonly classifiedAt: string;
  readonly skipped?: boolean;
}

/** Strict Zod schema for `TriageResult`. */
export const triageResultSchema: z.ZodType<TriageResult> = z
  .strictObject({
    type: triageTaskTypeSchema,
    size: triageSizeSchema,
    priority: triagePrioritySchema.optional(),
    recommendedMode: triageRecommendedModeSchema,
    qualityGates: z.array(qualityGateKindSchema).max(QUALITY_GATE_KINDS.length),
    confidence: z.number().finite().min(0).max(1).optional(),
    rationale: z.string().trim().min(1).max(2_048).optional(),
    duplicateOfSessionId: safeIdSchema.optional(),
    actionable: z.boolean().optional(),
    classificationSource: triageClassificationSourceSchema.optional(),
    classifiedAt: safeIsoTimestampSchema,
    skipped: z.boolean().optional(),
  })
  .transform(
    (parsed): TriageResult => ({
      type: parsed.type,
      size: parsed.size,
      ...(parsed.priority === undefined ? {} : { priority: parsed.priority }),
      recommendedMode: parsed.recommendedMode,
      qualityGates: parsed.qualityGates,
      ...(parsed.confidence === undefined ? {} : { confidence: parsed.confidence }),
      ...(parsed.rationale === undefined ? {} : { rationale: parsed.rationale }),
      ...(parsed.duplicateOfSessionId === undefined
        ? {}
        : { duplicateOfSessionId: parsed.duplicateOfSessionId }),
      ...(parsed.actionable === undefined ? {} : { actionable: parsed.actionable }),
      ...(parsed.classificationSource === undefined
        ? {}
        : { classificationSource: parsed.classificationSource }),
      classifiedAt: parsed.classifiedAt,
      ...(parsed.skipped === undefined ? {} : { skipped: parsed.skipped }),
    }),
  );

/** Authority-ranked context item inside a Graph-Augmented Context Pack section. */
export interface ContextPackItem {
  readonly factId: string;
  readonly kind: string;
  readonly title: string;
  readonly content: string;
  readonly authorityTier: MemoryAuthorityTier;
  readonly staleCandidate?: boolean;
  readonly staleAt?: string | null;
  readonly score?: number;
  readonly repo?: string;
  readonly sourceRef?: string;
  readonly citations: readonly string[];
}

/** Strict Zod schema for `ContextPackItem`. */
export const contextPackItemSchema: z.ZodType<ContextPackItem> = z
  .strictObject({
    factId: safeIdSchema,
    kind: z.string().trim().min(1).max(64),
    title: z.string().trim().min(1).max(512),
    content: z.string().trim().min(1).max(16_384),
    authorityTier: memoryAuthorityTierSchema,
    staleCandidate: z.boolean().optional(),
    staleAt: safeIsoTimestampSchema.nullable().optional(),
    score: z.number().finite().optional(),
    repo: safeRepoSlugSchema.optional(),
    sourceRef: z.string().trim().min(1).max(1_024).optional(),
    citations: z.array(z.string().trim().min(1).max(1_024)).max(32),
  })
  .transform(
    (parsed): ContextPackItem => ({
      factId: parsed.factId,
      kind: parsed.kind,
      title: parsed.title,
      content: parsed.content,
      authorityTier: parsed.authorityTier,
      ...(parsed.staleCandidate === undefined ? {} : { staleCandidate: parsed.staleCandidate }),
      ...(parsed.staleAt === undefined ? {} : { staleAt: parsed.staleAt }),
      ...(parsed.score === undefined ? {} : { score: parsed.score }),
      ...(parsed.repo === undefined ? {} : { repo: parsed.repo }),
      ...(parsed.sourceRef === undefined ? {} : { sourceRef: parsed.sourceRef }),
      citations: parsed.citations,
    }),
  );

/** Sectioned, authority-ranked Graph-Augmented Context Pack attached to tasks and handoffs. */
export interface GraphContextPack {
  readonly verifiedInvariantsAndDecisions: readonly ContextPackItem[];
  readonly pastPrsReviewsAndSlack: readonly ContextPackItem[];
  readonly knownPitfalls: readonly ContextPackItem[];
  readonly liveSiblingWork: readonly ContextPackItem[];
  readonly markdown: string;
  readonly generatedAt: string;
}

/** Strict Zod schema for `GraphContextPack`. */
export const graphContextPackSchema: z.ZodType<GraphContextPack> = z.strictObject({
  verifiedInvariantsAndDecisions: z.array(contextPackItemSchema).max(64),
  pastPrsReviewsAndSlack: z.array(contextPackItemSchema).max(64),
  knownPitfalls: z.array(contextPackItemSchema).max(64),
  liveSiblingWork: z.array(contextPackItemSchema).max(64),
  markdown: z.string().max(131_072),
  generatedAt: safeIsoTimestampSchema,
});

/** Fenced multiplayer MCP lease bound to `(tenantId, principalId, agentId, leaseEpoch)`. */
export interface McpTaskLease {
  readonly tenantId: string;
  readonly principalId: string;
  readonly agentId: string;
  readonly leaseEpoch: number;
  readonly acquiredAt: string;
  readonly expiresAt?: string;
}

/** Strict Zod schema for `McpTaskLease`. */
export const mcpTaskLeaseSchema: z.ZodType<McpTaskLease> = z
  .strictObject({
    tenantId: safeSegmentSchema,
    principalId: safeIdSchema,
    agentId: safeIdSchema,
    leaseEpoch: z.number().int().positive(),
    acquiredAt: safeIsoTimestampSchema,
    expiresAt: safeIsoTimestampSchema.optional(),
  })
  .transform(
    (parsed): McpTaskLease => ({
      tenantId: parsed.tenantId,
      principalId: parsed.principalId,
      agentId: parsed.agentId,
      leaseEpoch: parsed.leaseEpoch,
      acquiredAt: parsed.acquiredAt,
      ...(parsed.expiresAt === undefined ? {} : { expiresAt: parsed.expiresAt }),
    }),
  );

/** Structured anti-drift checkpoint persisted on a multiplayer task. */
export interface TaskCheckpointRecord {
  readonly checkpointId: string;
  readonly stage: MultiplayerTaskStage;
  readonly agentId: string;
  readonly principalId: string;
  readonly leaseEpoch: number;
  readonly summary: string;
  readonly decisions: readonly string[];
  readonly pitfalls: readonly string[];
  readonly touchedFiles: readonly string[];
  readonly verificationEvidence?: string;
  readonly createdAt: string;
}

/** Strict Zod schema for `TaskCheckpointRecord`. */
export const taskCheckpointRecordSchema: z.ZodType<TaskCheckpointRecord> = z
  .strictObject({
    checkpointId: safeIdSchema,
    stage: multiplayerTaskStageSchema,
    agentId: safeIdSchema,
    principalId: safeIdSchema,
    leaseEpoch: z.number().int().positive(),
    summary: mediumTextSchema,
    decisions: z.array(shortTextSchema).max(64).default([]),
    pitfalls: z.array(shortTextSchema).max(64).default([]),
    touchedFiles: z.array(z.string().trim().min(1).max(1_024)).max(256).default([]),
    verificationEvidence: z.string().trim().min(1).max(16_384).optional(),
    createdAt: safeIsoTimestampSchema,
  })
  .transform(
    (parsed): TaskCheckpointRecord => ({
      checkpointId: parsed.checkpointId,
      stage: parsed.stage,
      agentId: parsed.agentId,
      principalId: parsed.principalId,
      leaseEpoch: parsed.leaseEpoch,
      summary: parsed.summary,
      decisions: parsed.decisions,
      pitfalls: parsed.pitfalls,
      touchedFiles: parsed.touchedFiles,
      ...(parsed.verificationEvidence === undefined
        ? {}
        : { verificationEvidence: parsed.verificationEvidence }),
      createdAt: parsed.createdAt,
    }),
  );

/** `TRACE` Return-View Gate diff summary flagging files & assumptions invalidated since `baseSha`. */
export interface HandoffReturnView {
  readonly baseSha: string; readonly currentHeadSha: string;
  readonly changedFiles: readonly string[]; readonly invalidatedAssumptions: readonly string[];
  readonly footprintVersion?: number; readonly conflictDigest?: string;
  readonly invalidatedSymbols?: readonly InvalidatedSymbolDelta[];
  readonly filteredBenignFiles?: readonly string[]; readonly returnViewToken?: string;
  readonly checkedAt: string;
}

/** Strict Zod schema for `HandoffReturnView`. */
export const handoffReturnViewSchema: z.ZodType<HandoffReturnView> = z
  .strictObject({
    baseSha: safeGitShaSchema, currentHeadSha: safeGitShaSchema,
    changedFiles: z.array(z.string().trim().min(1).max(1_024)).max(512),
    invalidatedAssumptions: z.array(shortTextSchema).max(128),
    footprintVersion: z.number().int().positive().optional(),
    conflictDigest: safeSha256Schema.optional(),
    invalidatedSymbols: z.array(invalidatedSymbolDeltaSchema).max(256).optional(),
    filteredBenignFiles: z.array(z.string().trim().min(1).max(1_024)).max(512).optional(),
    returnViewToken: z.string().trim().min(1).max(8_192).optional(),
    checkedAt: safeIsoTimestampSchema,
  })
  .transform((p): HandoffReturnView => ({
    baseSha: p.baseSha, currentHeadSha: p.currentHeadSha,
    changedFiles: p.changedFiles, invalidatedAssumptions: p.invalidatedAssumptions,
    ...(p.footprintVersion === undefined ? {} : { footprintVersion: p.footprintVersion }),
    ...(p.conflictDigest === undefined ? {} : { conflictDigest: p.conflictDigest }),
    ...(p.invalidatedSymbols === undefined ? {} : { invalidatedSymbols: p.invalidatedSymbols }),
    ...(p.filteredBenignFiles === undefined ? {} : { filteredBenignFiles: p.filteredBenignFiles }),
    ...(p.returnViewToken === undefined ? {} : { returnViewToken: p.returnViewToken }),
    checkedAt: p.checkedAt,
  }));

/** Compact persistent handoff audit entry stored in `sessions.handoff_history`. */
export interface SessionHandoffRecord {
  readonly handoffId: string;
  readonly sessionId: string;
  readonly tenantId: string;
  readonly fromPrincipalId: string | null;
  readonly fromAgentId: string | null;
  readonly fromMode: HandoffTargetMode | null;
  readonly toMode: HandoffTargetMode;
  readonly targetAgentId: string | null;
  readonly leaseEpoch: number;
  readonly stage: MultiplayerTaskStage;
  readonly baseSha: string | null;
  readonly branchRef: string | null;
  readonly patchArtifactId: string | null;
  readonly summary: string;
  readonly decisions: readonly string[];
  readonly pitfalls: readonly string[];
  readonly touchedFiles: readonly string[];
  readonly createdAt: string;
}

/** Strict Zod schema for `SessionHandoffRecord`. */
export const sessionHandoffRecordSchema: z.ZodType<SessionHandoffRecord> = z.strictObject({
  handoffId: safeIdSchema,
  sessionId: safeIdSchema,
  tenantId: safeSegmentSchema,
  fromPrincipalId: safeIdSchema.nullable(),
  fromAgentId: safeIdSchema.nullable(),
  fromMode: handoffTargetModeSchema.nullable(),
  toMode: handoffTargetModeSchema,
  targetAgentId: safeIdSchema.nullable(),
  leaseEpoch: z.number().int().positive(),
  stage: multiplayerTaskStageSchema,
  baseSha: safeGitShaSchema.nullable(),
  branchRef: z.string().trim().min(1).max(256).nullable(),
  patchArtifactId: safeIdSchema.nullable(),
  summary: mediumTextSchema,
  decisions: z.array(shortTextSchema).max(128),
  pitfalls: z.array(shortTextSchema).max(128),
  touchedFiles: z.array(z.string().trim().min(1).max(1_024)).max(512),
  createdAt: safeIsoTimestampSchema,
});

/** Canonical human + agent-readable Handoff Brief (`factory://sessions/:id/handoff-brief`). */
export interface HandoffBrief {
  readonly handoffId?: string;
  readonly sessionId: string;
  readonly tenantId: string;
  readonly repo: string;
  readonly title: string;
  readonly stage: MultiplayerTaskStage;
  readonly baseSha: string | null;
  readonly headSha?: string | null;
  readonly branchRef: string | null;
  readonly patchArtifactId: string | null;
  readonly activeLease: McpTaskLease | null;
  readonly checkpoints: readonly TaskCheckpointRecord[];
  readonly remainingGates: readonly QualityGateKind[];
  readonly decisions: readonly string[];
  readonly pitfalls: readonly string[];
  readonly touchedFiles: readonly string[];
  readonly contextPack?: GraphContextPack;
  readonly returnView?: HandoffReturnView;
  readonly openThreads: readonly string[];
  readonly summary?: string;
  readonly handedOffBy?: string;
  readonly handedOffAt?: string;
  readonly target?: HandoffTargetMode;
  readonly resumeCommand: string;
  readonly markdown: string;
  readonly generatedAt: string;
}

/** Strict Zod schema for `HandoffBrief`. */
export const handoffBriefSchema: z.ZodType<HandoffBrief> = z
  .strictObject({
    handoffId: safeIdSchema.optional(),
    sessionId: safeIdSchema,
    tenantId: safeSegmentSchema,
    repo: safeRepoSlugSchema,
    title: z.string().trim().min(1).max(512),
    stage: multiplayerTaskStageSchema,
    baseSha: safeGitShaSchema.nullable(),
    headSha: safeGitShaSchema.nullable().optional(),
    branchRef: z.string().trim().min(1).max(256).nullable(),
    patchArtifactId: safeIdSchema.nullable(),
    activeLease: mcpTaskLeaseSchema.nullable(),
    checkpoints: z.array(taskCheckpointRecordSchema).max(128),
    remainingGates: z.array(qualityGateKindSchema).max(QUALITY_GATE_KINDS.length),
    decisions: z.array(shortTextSchema).max(128),
    pitfalls: z.array(shortTextSchema).max(128),
    touchedFiles: z.array(z.string().trim().min(1).max(1_024)).max(512),
    contextPack: graphContextPackSchema.optional(),
    returnView: handoffReturnViewSchema.optional(),
    openThreads: z.array(z.string().trim().min(1).max(1_024)).max(64),
    summary: mediumTextSchema.optional(),
    handedOffBy: safeIdSchema.optional(),
    handedOffAt: safeIsoTimestampSchema.optional(),
    target: handoffTargetModeSchema.optional(),
    resumeCommand: z.string().trim().min(1).max(2_048),
    markdown: z.string().max(131_072),
    generatedAt: safeIsoTimestampSchema,
  })
  .transform(
    (parsed): HandoffBrief => ({
      ...(parsed.handoffId === undefined ? {} : { handoffId: parsed.handoffId }),
      sessionId: parsed.sessionId,
      tenantId: parsed.tenantId,
      repo: parsed.repo,
      title: parsed.title,
      stage: parsed.stage,
      baseSha: parsed.baseSha,
      ...(parsed.headSha === undefined ? {} : { headSha: parsed.headSha }),
      branchRef: parsed.branchRef,
      patchArtifactId: parsed.patchArtifactId,
      activeLease: parsed.activeLease,
      checkpoints: parsed.checkpoints,
      remainingGates: parsed.remainingGates,
      decisions: parsed.decisions,
      pitfalls: parsed.pitfalls,
      touchedFiles: parsed.touchedFiles,
      ...(parsed.contextPack === undefined ? {} : { contextPack: parsed.contextPack }),
      ...(parsed.returnView === undefined ? {} : { returnView: parsed.returnView }),
      openThreads: parsed.openThreads,
      ...(parsed.summary === undefined ? {} : { summary: parsed.summary }),
      ...(parsed.handedOffBy === undefined ? {} : { handedOffBy: parsed.handedOffBy }),
      ...(parsed.handedOffAt === undefined ? {} : { handedOffAt: parsed.handedOffAt }),
      ...(parsed.target === undefined ? {} : { target: parsed.target }),
      resumeCommand: parsed.resumeCommand,
      markdown: parsed.markdown,
      generatedAt: parsed.generatedAt,
    }),
  );

/** Sequence-ordered message posted to a session's remote `/swarm` board. */
export interface SwarmBoardMessage {
  readonly seq: number;
  readonly messageId: string;
  readonly sessionId: string;
  readonly tenantId: string;
  readonly senderId: string;
  readonly senderKind: SwarmBoardSenderKind;
  readonly mentions: readonly string[];
  readonly body: string;
  readonly createdAt: string;
}

/** Strict Zod schema for `SwarmBoardMessage`. */
export const swarmBoardMessageSchema: z.ZodType<SwarmBoardMessage> = z.strictObject({
  seq: z.number().int().positive(),
  messageId: safeIdSchema,
  sessionId: safeIdSchema,
  tenantId: safeSegmentSchema,
  senderId: safeIdSchema,
  senderKind: swarmBoardSenderKindSchema,
  mentions: z.array(safeIdSchema).max(32),
  body: mediumTextSchema,
  createdAt: safeIsoTimestampSchema,
});

/** Durable receipt persisted in `transcript_upload_tickets.ingest_result` once ingestion completes. */
export interface TranscriptUploadIngestResult {
  readonly conversationId?: string;
  readonly archivePackId?: string;
  readonly objectKey?: string;
  readonly itemsIngested?: number;
  readonly chunksWritten?: number;
  readonly chunksPendingEmbedding?: number;
  readonly embeddingsDeferred?: boolean;
  readonly embedError?: string;
  readonly pointersWritten?: number;
  readonly turnsIngested: number;
  readonly compactedChunks: number;
  readonly factsWritten: number;
  readonly edgesWritten: number;
  readonly factIds: readonly string[];
  readonly distilledFactsWritten?: number;
  readonly pinnedConstraintsCount?: number;
  readonly closedNegativeFactsWritten?: number;
  readonly redacted: boolean;
  readonly skipped: boolean;
  readonly skippedReason?: string;
  readonly contentSha256?: string;
  readonly bytesReceived?: number;
}

/** Strict Zod schema for `TranscriptUploadIngestResult`. */
export const transcriptUploadIngestResultSchema: z.ZodType<TranscriptUploadIngestResult> = z
  .strictObject({
    conversationId: safeIdSchema.optional(),
    archivePackId: safeIdSchema.optional(),
    objectKey: z.string().trim().min(1).max(1_024).optional(),
    itemsIngested: z.number().int().nonnegative().optional(),
    chunksWritten: z.number().int().nonnegative().optional(),
    chunksPendingEmbedding: z.number().int().nonnegative().optional(),
    embeddingsDeferred: z.boolean().optional(),
    embedError: z.string().trim().min(1).max(1_024).optional(),
    pointersWritten: z.number().int().nonnegative().optional(),
    turnsIngested: z.number().int().nonnegative(),
    compactedChunks: z.number().int().nonnegative(),
    factsWritten: z.number().int().nonnegative(),
    edgesWritten: z.number().int().nonnegative(),
    factIds: z.array(safeIdSchema).max(1_024),
    distilledFactsWritten: z.number().int().nonnegative().optional(),
    pinnedConstraintsCount: z.number().int().nonnegative().optional(),
    closedNegativeFactsWritten: z.number().int().nonnegative().optional(),
    redacted: z.boolean(),
    skipped: z.boolean(),
    skippedReason: z.string().trim().min(1).max(256).optional(),
    contentSha256: safeSha256Schema.optional(),
    bytesReceived: z.number().int().nonnegative().optional(),
  })
  .transform(
    (parsed): TranscriptUploadIngestResult => ({
      ...(parsed.conversationId === undefined ? {} : { conversationId: parsed.conversationId }),
      ...(parsed.archivePackId === undefined ? {} : { archivePackId: parsed.archivePackId }),
      ...(parsed.objectKey === undefined ? {} : { objectKey: parsed.objectKey }),
      ...(parsed.itemsIngested === undefined ? {} : { itemsIngested: parsed.itemsIngested }),
      ...(parsed.chunksWritten === undefined ? {} : { chunksWritten: parsed.chunksWritten }),
      ...(parsed.chunksPendingEmbedding === undefined
        ? {}
        : { chunksPendingEmbedding: parsed.chunksPendingEmbedding }),
      ...(parsed.embeddingsDeferred === undefined
        ? {}
        : { embeddingsDeferred: parsed.embeddingsDeferred }),
      ...(parsed.embedError === undefined ? {} : { embedError: parsed.embedError }),
      ...(parsed.pointersWritten === undefined ? {} : { pointersWritten: parsed.pointersWritten }),
      turnsIngested: parsed.turnsIngested,
      compactedChunks: parsed.compactedChunks,
      factsWritten: parsed.factsWritten,
      edgesWritten: parsed.edgesWritten,
      factIds: parsed.factIds,
      ...(parsed.distilledFactsWritten === undefined
        ? {}
        : { distilledFactsWritten: parsed.distilledFactsWritten }),
      ...(parsed.pinnedConstraintsCount === undefined
        ? {}
        : { pinnedConstraintsCount: parsed.pinnedConstraintsCount }),
      ...(parsed.closedNegativeFactsWritten === undefined
        ? {}
        : { closedNegativeFactsWritten: parsed.closedNegativeFactsWritten }),
      redacted: parsed.redacted,
      skipped: parsed.skipped,
      ...(parsed.skippedReason === undefined ? {} : { skippedReason: parsed.skippedReason }),
      ...(parsed.contentSha256 === undefined ? {} : { contentSha256: parsed.contentSha256 }),
      ...(parsed.bytesReceived === undefined ? {} : { bytesReceived: parsed.bytesReceived }),
    }),
  );

/** Single-use short-lived signed upload ticket for out-of-band BYO transcript or archive pack ingestion. */
export interface TranscriptUploadTicket {
  readonly uploadId: string;
  readonly tenantId: string;
  readonly principalId: string;
  readonly sessionId: string | null;
  readonly repo: string;
  readonly harness: string | null;
  readonly baseSha: string | null;
  readonly prNumber: number | null;
  readonly contentSha256: string;
  readonly maxBytes: number;
  readonly status: TranscriptUploadTicketStatus;
  readonly temporalWorkflowId: string | null;
  readonly ingestStatus: TranscriptUploadIngestStatus | null;
  readonly ingestResult: TranscriptUploadIngestResult | null;
  readonly ingestError: string | null;
  readonly ingestedAt: string | null;
  readonly expiresAt: string;
  readonly consumedAt: string | null;
  readonly createdAt: string;
  readonly uploadMode?: ArchiveUploadMode;
  readonly contentKind?: ArchiveContentKind;
  readonly provider?: string;
  readonly stagedObjectKey?: string | null;
  readonly archivePackId?: string | null;
  readonly packManifest?: JsonObject | null;
}

/** Strict Zod schema for `TranscriptUploadTicket`. */
export const transcriptUploadTicketSchema: z.ZodType<TranscriptUploadTicket> = z
  .strictObject({
    uploadId: safeIdSchema,
    tenantId: safeSegmentSchema,
    principalId: safeIdSchema,
    sessionId: safeIdSchema.nullable(),
    repo: z.string().trim().min(1).max(256),
    harness: z.string().trim().min(1).max(64).nullable(),
    baseSha: safeGitShaSchema.nullable(),
    prNumber: z.number().int().positive().nullable(),
    contentSha256: safeSha256Schema,
    maxBytes: z.number().int().positive().max(256 * 1024 * 1024),
    status: transcriptUploadTicketStatusSchema,
    temporalWorkflowId: z.string().trim().min(1).max(256).nullable(),
    ingestStatus: transcriptUploadIngestStatusSchema.nullable(),
    ingestResult: transcriptUploadIngestResultSchema.nullable(),
    ingestError: z.string().trim().min(1).max(16_384).nullable(),
    ingestedAt: safeIsoTimestampSchema.nullable(),
    expiresAt: safeIsoTimestampSchema,
    consumedAt: safeIsoTimestampSchema.nullable(),
    createdAt: safeIsoTimestampSchema,
    uploadMode: archiveUploadModeSchema.optional(),
    contentKind: archiveContentKindSchema.optional(),
    provider: archiveProviderSchema.optional(),
    stagedObjectKey: z.string().trim().min(1).max(1_024).nullable().optional(),
    archivePackId: safeIdSchema.nullable().optional(),
    packManifest: jsonObjectSchema.nullable().optional(),
  })
  .transform(
    (parsed): TranscriptUploadTicket => ({
      uploadId: parsed.uploadId,
      tenantId: parsed.tenantId,
      principalId: parsed.principalId,
      sessionId: parsed.sessionId,
      repo: parsed.repo,
      harness: parsed.harness,
      baseSha: parsed.baseSha,
      prNumber: parsed.prNumber,
      contentSha256: parsed.contentSha256,
      maxBytes: parsed.maxBytes,
      status: parsed.status,
      temporalWorkflowId: parsed.temporalWorkflowId,
      ingestStatus: parsed.ingestStatus,
      ingestResult: parsed.ingestResult,
      ingestError: parsed.ingestError,
      ingestedAt: parsed.ingestedAt,
      expiresAt: parsed.expiresAt,
      consumedAt: parsed.consumedAt,
      createdAt: parsed.createdAt,
      ...(parsed.uploadMode === undefined ? {} : { uploadMode: parsed.uploadMode }),
      ...(parsed.contentKind === undefined ? {} : { contentKind: parsed.contentKind }),
      ...(parsed.provider === undefined ? {} : { provider: parsed.provider }),
      ...(parsed.stagedObjectKey === undefined ? {} : { stagedObjectKey: parsed.stagedObjectKey }),
      ...(parsed.archivePackId === undefined ? {} : { archivePackId: parsed.archivePackId }),
      ...(parsed.packManifest === undefined ? {} : { packManifest: parsed.packManifest }),
    }),
  );
