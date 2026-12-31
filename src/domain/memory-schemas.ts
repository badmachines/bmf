/**
 * @fileoverview Strict Zod v4 validation schemas and inferred types for Git-native workflow
 * checkpoints, outcome-ranked memory facts, hybrid search queries, and budgeted memory briefs.
 */

import { z } from 'zod';

import { gitShaSchema, repoSlugSchema } from './schemas.js';

export const MEMORY_WORKFLOW_KINDS = [
  'pr_review',
  'issue_intake',
  'plan_execute',
  'merge_train',
] as const;

export const memoryWorkflowKindSchema = z.enum(MEMORY_WORKFLOW_KINDS);
export type MemoryWorkflowKind = z.infer<typeof memoryWorkflowKindSchema>;

export const CHECKPOINT_GATE_OUTCOMES = ['passed', 'failed', 'skipped'] as const;

export const checkpointGateOutcomeSchema = z.enum(CHECKPOINT_GATE_OUTCOMES);
export type CheckpointGateOutcome = z.infer<typeof checkpointGateOutcomeSchema>;

export const MEMORY_FACT_KINDS = ['decision', 'pitfall', 'invariant', 'review_lesson'] as const;

export const memoryFactKindSchema = z.enum(MEMORY_FACT_KINDS);
export type MemoryFactKind = z.infer<typeof memoryFactKindSchema>;

/** Knowledge triage classes distinguishing 0-distortion pinned constraints from compressible narrative. */
export const MEMORY_TRIAGE_CLASSES = [
  'hard_constraint',
  'architecture_rule',
  'security_boundary',
  'user_repo_constraint',
  'decision',
  'closed_negative',
  'episodic_pattern',
] as const;
export type MemoryTriageClass = (typeof MEMORY_TRIAGE_CLASSES)[number];
export const memoryTriageClassSchema = z.enum(MEMORY_TRIAGE_CLASSES);

export const MEMORY_FACT_OUTCOMES = ['useful', 'stale'] as const;

export const memoryFactOutcomeSchema = z.enum(MEMORY_FACT_OUTCOMES);
export type MemoryFactOutcome = z.infer<typeof memoryFactOutcomeSchema>;

export const MEMORY_TOKEN_SCOPES = ['read', 'write', 'admin'] as const;

export const memoryTokenScopeSchema = z.enum(MEMORY_TOKEN_SCOPES);
export type MemoryTokenScope = z.infer<typeof memoryTokenScopeSchema>;

export const MEMORY_TOKEN_STATUSES = ['active', 'revoked'] as const;

export const memoryTokenStatusSchema = z.enum(MEMORY_TOKEN_STATUSES);
export type MemoryTokenStatus = z.infer<typeof memoryTokenStatusSchema>;

/** Monotonic authority tiers ordered from lowest (`provisional`) to highest (`human_confirmed`). */
export const AUTHORITY_TIERS = [
  'provisional',
  'observed',
  'verified_by_tests',
  'merged_to_main',
  'human_confirmed',
] as const;
export type AuthorityTier = (typeof AUTHORITY_TIERS)[number];
export const authorityTierSchema = z.enum(AUTHORITY_TIERS);

/** Strict numeric ordering for monotonic authority promotion comparisons. */
export const AUTHORITY_TIER_RANK: Readonly<Record<AuthorityTier, number>> = {
  provisional: 0,
  observed: 1,
  verified_by_tests: 2,
  merged_to_main: 3,
  human_confirmed: 4,
};

/** Retrieval ranking multipliers separating settled repo truth from provisional hypotheses. */
export const AUTHORITY_TIER_WEIGHT: Readonly<Record<AuthorityTier, number>> = {
  provisional: 0.35,
  observed: 0.8,
  verified_by_tests: 1.15,
  merged_to_main: 1.45,
  human_confirmed: 1.65,
};

/** Lifecycle status for memory facts. */
export const MEMORY_FACT_STATUSES = [
  'provisional',
  'active',
  'stale_candidate',
  'superseded',
  'retracted',
] as const;
export type MemoryFactStatus = (typeof MEMORY_FACT_STATUSES)[number];
export const memoryFactStatusSchema = z.enum(MEMORY_FACT_STATUSES);

/** Epistemic evidence classification distinguishing execution-verified facts from agent inferences. */
export const MEMORY_EVIDENCE_KINDS = ['execution_artifact', 'agent_inference'] as const;
export type MemoryEvidenceKind = (typeof MEMORY_EVIDENCE_KINDS)[number];
export const memoryEvidenceKindSchema = z.enum(MEMORY_EVIDENCE_KINDS);

/** Provenance taint tiers enforcing OWASP ASI06 / MemoryGraft promotion barriers. */
export const MEMORY_TAINT_LEVELS = [
  'untrusted_external',
  'internal_maintainer',
  'execution_verified',
] as const;
export type MemoryTaintLevel = (typeof MEMORY_TAINT_LEVELS)[number];
export const memoryTaintLevelSchema = z.enum(MEMORY_TAINT_LEVELS);

/** Memory strata (`1` = live working memory, `2` = episodic run memory, `3` = grounded graph). */
export type MemoryStratum = 1 | 2 | 3;
export const memoryStratumSchema = z.union([z.literal(1), z.literal(2), z.literal(3)]);

/** Citation source types carried in strict provenance records. */
export const GRAPH_CITATION_SOURCE_TYPES = [
  'pr',
  'commit',
  'session',
  'slack',
  'review',
  'verify',
  'incident',
  'file',
  'otel',
] as const;
export type GraphCitationSourceType = (typeof GRAPH_CITATION_SOURCE_TYPES)[number];
export const graphCitationSourceTypeSchema = z.enum(GRAPH_CITATION_SOURCE_TYPES);

/** Structured provenance citation attached to every grounded graph fact or search hit. */
export interface GraphCitation {
  readonly label: string;
  readonly url: string;
  readonly sourceType: GraphCitationSourceType;
  readonly commitSha?: string;
  readonly prNumber?: number;
  readonly filePath?: string;
  readonly line?: number;
}

const graphCitationString = (maxLength: number): z.ZodString =>
  z.string().trim().min(1).max(maxLength);

export const graphCitationSchema: z.ZodType<GraphCitation> = z
  .strictObject({
    label: graphCitationString(256),
    url: graphCitationString(2_048),
    sourceType: graphCitationSourceTypeSchema,
    commitSha: gitShaSchema.optional(),
    prNumber: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER).optional(),
    filePath: graphCitationString(512).optional(),
    line: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER).optional(),
  })
  .transform((parsed): GraphCitation => ({
    label: parsed.label,
    url: parsed.url,
    sourceType: parsed.sourceType,
    ...(parsed.commitSha === undefined ? {} : { commitSha: parsed.commitSha }),
    ...(parsed.prNumber === undefined ? {} : { prNumber: parsed.prNumber }),
    ...(parsed.filePath === undefined ? {} : { filePath: parsed.filePath }),
    ...(parsed.line === undefined ? {} : { line: parsed.line }),
  }));

const isoTimestampSchema = z
  .string()
  .trim()
  .min(1)
  .max(64)
  .refine((value) => Number.isFinite(Date.parse(value)), {
    message: 'must be a valid ISO-8601 timestamp',
  });

const nonEmptyBoundedString = (maxLength: number): z.ZodString =>
  z.string().trim().min(1).max(maxLength);

/** Shared identifier validator used across fact creation and outcome routes. */
export const memoryFactIdSchema = nonEmptyBoundedString(256);

const tenantIdSchema = nonEmptyBoundedString(128).refine(
  (value) => !/[\0\r\n]/.test(value),
  'tenantId must not contain NUL or newline characters',
);

const pathListSchema = z.array(nonEmptyBoundedString(512)).max(2_000);
const symbolListSchema = z.array(nonEmptyBoundedString(512)).max(2_000);

/** Portable checkpoint record persisted in PostgreSQL and Git orphan refs (`refs/badmachines/checkpoints/v1/<commitSha>`). */
export const checkpointRecordSchema = z.strictObject({
  commitSha: gitShaSchema,
  repo: repoSlugSchema,
  tenantId: tenantIdSchema.optional(),
  workflowId: nonEmptyBoundedString(256),
  workflowKind: memoryWorkflowKindSchema,
  sessionId: nonEmptyBoundedString(256).optional(),
  promptSummary: z.string().max(16_000),
  reasoningSummary: z.string().max(32_000),
  decisions: z.array(nonEmptyBoundedString(4_000)).max(200),
  files: pathListSchema,
  symbols: symbolListSchema,
  humanLines: z.number().int().min(0),
  agentLines: z.number().int().min(0),
  gateOutcome: checkpointGateOutcomeSchema,
  totalCostUsd: z.number().finite().min(0).optional(),
  createdAt: isoTimestampSchema,
});

export type CheckpointRecord = z.infer<typeof checkpointRecordSchema>;

/** Outcome-ranked repository memory fact extracted from reviews, plans, or checkpoints. */
export const memoryFactSchema = z.strictObject({
  factId: memoryFactIdSchema,
  repo: repoSlugSchema,
  tenantId: tenantIdSchema.optional(),
  kind: memoryFactKindSchema,
  title: nonEmptyBoundedString(512),
  summary: nonEmptyBoundedString(8_000),
  files: pathListSchema,
  symbols: symbolListSchema,
  sourceCommitSha: gitShaSchema.optional(),
  sourceWorkflowId: nonEmptyBoundedString(256).optional(),
  confidence: z.number().finite().min(0).max(1),
  usefulCount: z.number().int().min(0),
  staleCount: z.number().int().min(0),
  createdAt: isoTimestampSchema,
  updatedAt: isoTimestampSchema,
});

export type MemoryFact = z.infer<typeof memoryFactSchema>;

/** Input accepted by `MemoryStore.upsertMemoryFact` (defaults outcome counters and timestamps when omitted). */
export const upsertMemoryFactInputSchema = z
  .strictObject({
    factId: memoryFactIdSchema,
    repo: repoSlugSchema,
    tenantId: tenantIdSchema.optional(),
    kind: memoryFactKindSchema,
    title: nonEmptyBoundedString(512),
    summary: nonEmptyBoundedString(8_000),
    files: pathListSchema,
    symbols: symbolListSchema,
    sourceCommitSha: gitShaSchema.optional(),
    sourceWorkflowId: nonEmptyBoundedString(256).optional(),
    confidence: z.number().finite().min(0).max(1),
    authorityTier: authorityTierSchema.optional(),
    triageClass: memoryTriageClassSchema.optional(),
    verbatimConstraint: nonEmptyBoundedString(2_000).optional(),
    rejectedApproach: nonEmptyBoundedString(1_000).optional(),
    rootCause: nonEmptyBoundedString(2_000).optional(),
    revisitCriteria: nonEmptyBoundedString(1_000).optional(),
    usefulCount: z.number().int().min(0).optional(),
    staleCount: z.number().int().min(0).optional(),
    createdAt: isoTimestampSchema.optional(),
    updatedAt: isoTimestampSchema.optional(),
  })
  .superRefine((data, ctx) => {
    const provided = [
      data.rejectedApproach !== undefined,
      data.rootCause !== undefined,
      data.revisitCriteria !== undefined,
    ].filter(Boolean).length;
    if (provided > 0 && provided < 3) {
      ctx.addIssue({
        code: 'custom',
        message:
          'closedNegative fields (rejectedApproach, rootCause, revisitCriteria) must all be provided together',
        path: ['rejectedApproach'],
      });
    }
  });

export type UpsertMemoryFactInput = z.infer<typeof upsertMemoryFactInputSchema>;

/** Optional caller-supplied lexical BM25 sub-queries fused via RRF (1..8 queries, <=512 chars each). */
export const memoryLexQueriesSchema = z.array(nonEmptyBoundedString(512)).min(1).max(8);

/** Optional caller-supplied dense vector sub-queries fused via RRF (1..4 queries, <=1000 chars each). */
export const memoryVecQueriesSchema = z.array(nonEmptyBoundedString(1_000)).min(1).max(4);

/** Hybrid search query combining full-text query, caller-supplied sub-queries, touched files/symbols, kind filter, and tenant scope. */
export const memorySearchQuerySchema = z.strictObject({
  repo: repoSlugSchema,
  tenantId: tenantIdSchema.optional(),
  unscopedOnly: z.boolean().optional(),
  queryText: z.string().trim().max(4_000).optional(),
  lexQueries: memoryLexQueriesSchema.optional(),
  vecQueries: memoryVecQueriesSchema.optional(),
  files: z.array(nonEmptyBoundedString(512)).max(500).optional(),
  symbols: z.array(nonEmptyBoundedString(512)).max(500).optional(),
  kinds: z.array(memoryFactKindSchema).min(1).max(10).optional(),
  limit: z.number().int().min(1).max(100).optional(),
});

export type MemorySearchQuery = z.infer<typeof memorySearchQuerySchema>;

/** Strictly character-budgeted Markdown brief produced from ranked memory facts and checkpoints. */
export const memoryBriefResultSchema = z.strictObject({
  briefMarkdown: z.string(),
  totalChars: z.number().int().min(0),
  checkpointsUsed: z.number().int().min(0),
  factsUsed: z.number().int().min(0),
});

export type MemoryBriefResult = z.infer<typeof memoryBriefResultSchema>;

/** Harvest/export completeness omission counters recorded inside `MemoryExportManifest`. */
export const exportOmissionsSchema = z.strictObject({
  errorsCount: z.number().int().min(0),
  skippedLines: z.number().int().min(0),
  truncated: z.boolean(),
});

export type ExportOmissionsSummary = z.infer<typeof exportOmissionsSchema>;

/** Public metadata for a tenant-scoped `bfmem_` memory access token (never includes hash or plaintext). */
export const memoryAccessTokenRecordSchema = z.strictObject({
  tokenId: nonEmptyBoundedString(128),
  tenantId: tenantIdSchema,
  label: nonEmptyBoundedString(256),
  scope: memoryTokenScopeSchema,
  status: memoryTokenStatusSchema,
  expiresAt: isoTimestampSchema.optional(),
  createdAt: isoTimestampSchema,
});

export type MemoryAccessTokenRecord = z.infer<typeof memoryAccessTokenRecordSchema>;

/** Input accepted when minting a new tenant-scoped memory access token. */
export const issueMemoryAccessTokenInputSchema = z.strictObject({
  tenantId: tenantIdSchema,
  label: nonEmptyBoundedString(256),
  scope: memoryTokenScopeSchema,
  expiresAt: isoTimestampSchema.optional(),
});

export type IssueMemoryAccessTokenInput = z.infer<typeof issueMemoryAccessTokenInputSchema>;

