/**
 * @fileoverview KG-1 Silent-Default LLM Distillation & Type-Triaged Constraint Pinning
 * (`TypeCompact` / `TypeRetrieve`).
 *
 * Grounded in:
 * - *The Compaction Cliff* (arXiv:2608.22752): Knowledge triage separating 0-distortion pinned
 *   constraints (`hard_constraint`, `architecture_rule`, `security_boundary`, `user_repo_constraint`)
 *   from compressible episodic narrative across compaction (`TypeCompact`) and prioritizing pinned
 *   constraints ahead of general similarity hits during recall (`TypeRetrieve`).
 * - *Structured Distillation* (arXiv:2603.13017): Surviving-vocabulary preservation of exact
 *   repository file paths, symbols, error codes, and identifiers.
 * - `entireio/entire-brain`: Silent-default chunk distillation (`MaxPerChunk = 6`), distilling
 *   both successful decisions/invariants and `closed-negative` rejected approaches with explicit
 *   revisit criteria, and deterministic content-derived fact IDs (`sha256(normText + "\0" + sortedPaths)`).
 */

import { z } from 'zod';

import { PermanentFactoryError } from './errors.js';
import { scanPromptInjection } from './guardrails.js';
import { sha256Hex } from './hash.js';
import { jsonObjectSchema, type TrimmedTurn } from './ingest-schemas.js';
import {
  graphCitationSchema,
  MEMORY_TRIAGE_CLASSES,
  memoryFactIdSchema,
  memoryTriageClassSchema,
  type GraphCitation,
  type MemoryFactKind,
  type MemoryTriageClass,
} from './memory-schemas.js';
import { normalizeRepoPath } from './policy.js';

/** Hard per-chunk claim cap preventing noisy filler extraction (`MaxPerChunk = 6`). */
export const MAX_DISTILLED_CLAIMS_PER_CHUNK = 6;

/** Default maximum character size for each transcript distillation chunk. */
export const DEFAULT_DISTILL_CHUNK_MAX_CHARS = 12_000;

/** Default upper bound on chunks distilled per session ingest to bound latency and cost. */
export const MAX_DISTILL_CHUNKS_PER_SESSION = 16;

/** Polarity separating positive durable patterns from `closed_negative` rejected approaches. */
export const DISTILLATION_CLAIM_POLARITIES = ['positive', 'closed_negative'] as const;
export type DistillationClaimPolarity = (typeof DISTILLATION_CLAIM_POLARITIES)[number];
export const distillationClaimPolaritySchema = z.enum(DISTILLATION_CLAIM_POLARITIES);

export { MEMORY_TRIAGE_CLASSES, memoryTriageClassSchema, type MemoryTriageClass };

/** Subset of `MemoryTriageClass` pinned verbatim (0 distortion) across `TypeCompact` and prioritized in `TypeRetrieve`. */
export const PINNED_CONSTRAINT_TRIAGE_CLASSES = [
  'hard_constraint',
  'architecture_rule',
  'security_boundary',
  'user_repo_constraint',
] as const;
export type PinnedConstraintTriageClass = (typeof PINNED_CONSTRAINT_TRIAGE_CLASSES)[number];

const PINNED_CONSTRAINT_CLASS_SET: ReadonlySet<MemoryTriageClass> = new Set(
  PINNED_CONSTRAINT_TRIAGE_CLASSES,
);

/** Retention fidelity mode governing `TypeCompact` compaction behavior. */
export const MEMORY_RETENTION_MODES = ['verbatim_pinned', 'distilled_standard'] as const;
export type MemoryRetentionMode = (typeof MEMORY_RETENTION_MODES)[number];
export const memoryRetentionModeSchema = z.enum(MEMORY_RETENTION_MODES);

/** Deterministic `TypeRetrieve` ranking priority multiplier per knowledge triage class. */
export const TYPE_RETRIEVE_PRIORITY_MULTIPLIER: Readonly<Record<MemoryTriageClass, number>> = {
  security_boundary: 1.35,
  hard_constraint: 1.32,
  architecture_rule: 1.25,
  user_repo_constraint: 1.25,
  closed_negative: 1.12,
  decision: 1.0,
  episodic_pattern: 1.0,
};

/** Non-retryable error raised when an LLM distillation response violates the strict KG-1 schema. */
export class MemoryDistillationSchemaError extends PermanentFactoryError {
  constructor(message: string, options?: { readonly cause?: unknown }) {
    super(message, options);
    this.name = 'MemoryDistillationSchemaError';
  }
}

const nonEmptyBoundedString = (maxLength: number): z.ZodString =>
  z.string().trim().min(1).max(maxLength);

/** Structured metadata for `closed_negative` rejected approaches and dead ends. */
export interface ClosedNegativeDetails {
  readonly rejectedApproach: string;
  readonly rootCause: string;
  readonly revisitCriteria: string;
}

export const closedNegativeDetailsSchema: z.ZodType<ClosedNegativeDetails> = z.strictObject({
  rejectedApproach: nonEmptyBoundedString(1_000),
  rootCause: nonEmptyBoundedString(2_000),
  revisitCriteria: nonEmptyBoundedString(1_000),
});

/** Type-triaged retention & retrieval priority metadata persisted in `memory_facts.provenance.triage`. */
export interface MemoryConstraintTriageMetadata {
  readonly triageClass: MemoryTriageClass;
  readonly retentionMode: MemoryRetentionMode;
  readonly typeCompactPinned: boolean;
  readonly typeRetrievePriority: number;
  readonly verbatimConstraint?: string;
}

export const memoryConstraintTriageMetadataSchema: z.ZodType<MemoryConstraintTriageMetadata> = z
  .strictObject({
    triageClass: memoryTriageClassSchema,
    retentionMode: memoryRetentionModeSchema,
    typeCompactPinned: z.boolean(),
    typeRetrievePriority: z.number().finite().min(1).max(2),
    verbatimConstraint: nonEmptyBoundedString(2_000).optional(),
  })
  .transform(
    (parsed): MemoryConstraintTriageMetadata => ({
      triageClass: parsed.triageClass,
      retentionMode: parsed.retentionMode,
      typeCompactPinned: parsed.typeCompactPinned,
      typeRetrievePriority: parsed.typeRetrievePriority,
      ...(parsed.verbatimConstraint === undefined
        ? {}
        : { verbatimConstraint: parsed.verbatimConstraint }),
    }),
  );

/** Returns `true` when `triageClass` requires 0-distortion verbatim pinning across compaction & retrieval. */
export function isPinnedConstraintClass(triageClass: MemoryTriageClass): boolean {
  return PINNED_CONSTRAINT_CLASS_SET.has(triageClass);
}

/** Normalizes claim text deterministically before hashing content-derived fact IDs. */
export function normalizeFactTextForContentId(text: string): string {
  return text.normalize('NFC').replaceAll(/\s+/g, ' ').trim().toLowerCase();
}

/** Normalizes, deduplicates, and lexicographically sorts repo-relative anchor paths. */
export function normalizeAndSortAnchorPaths(files: readonly string[]): readonly string[] {
  const unique = new Set<string>();
  for (const raw of files) {
    const trimmed = raw.trim();
    if (trimmed.length === 0 || trimmed.includes('\0')) {
      continue;
    }
    const normalized = normalizeRepoPath(trimmed);
    if (normalized.length > 0 && !normalized.startsWith('/')) {
      unique.add(normalized);
    }
  }
  return [...unique].toSorted();
}

/**
 * Computes a deterministic content-derived fact ID:
 * `sha256(normText + "\0" + sortedPaths.join("\n"))`.
 */
export function computeContentDerivedFactId(params: {
  readonly text: string;
  readonly files: readonly string[];
  readonly prefix?: string;
}): string {
  const normText = normalizeFactTextForContentId(params.text);
  if (normText.length === 0) {
    throw new PermanentFactoryError('computeContentDerivedFactId requires non-empty text');
  }
  const sortedPaths = normalizeAndSortAnchorPaths(params.files);
  const prefix = (params.prefix ?? 'kg').trim().replaceAll(/[^a-zA-Z0-9_-]/g, '') || 'kg';
  const digest = sha256Hex(`${normText}\0${sortedPaths.join('\n')}`).slice(0, 32);
  return `${prefix}:${digest}`;
}

const SECURITY_BOUNDARY_RE =
  /\b(?:security\s+boundary|rls|row[- ]level\s+security|authz|rbac|oauth|jwt|jwe|csrf|ssrf|secret|credential|private\s+key|token|bypass|tenant\s+isolation|fail[- ]closed|quarantine|taint|prompt\s+injection)\b/i;

const ARCHITECTURE_RULE_RE =
  /\b(?:architecture\s+rule|layer\s+boundary|import\s+graph|circular\s+dependenc|single[- ]pool|separation\s+of\s+concerns|temporal\s+workflow|deterministic|no\s+node:\*|strict\s+schema|composite\s+pk|foreign\s+key|migration|contract)\b/i;

const USER_REPO_CONSTRAINT_RE =
  /\b(?:repo\s+constraint|user\s+constraint|repo\s+rule|never\s+edit|only\s+edit|zero\s+any|zero\s+as\s+casts|do\s+not\s+disable|never\s+disable|must\s+not\s+set\s+cancel-in-progress|non-negotiable|workspace\s+boundary)\b/i;

const HARD_INVARIANT_RE =
  /\b(?:hard\s+invariant|invariant|must\s+never|must\s+not|never\s+(?:allow|bypass|overwrite|drop|print|expose|skip|fallback|fall\s+back)|forbidden|strictly\s+(?:required|enforced|prohibited)|always\s+(?:enforce|verify|validate|require))\b/i;

const PINNED_LINE_PREFIX_RE =
  /^(?:>\s+|#{1,6}\s+|[-*•]\s+|\d+\.\s+)*\*{0,2}(security\s+boundary|architecture\s+rule|repo\s+constraint|user\s+constraint|hard\s+constraint|constraint|invariant|rule|non-negotiable)\*{0,2}\s*:\s*(.+)$/i;

/**
 * Classifies a fact or distilled claim into a `TypeCompact` / `TypeRetrieve` triage class.
 * Never downgrades an explicitly pinned constraint class.
 */
export function classifyConstraintTriage(input: {
  readonly kind: MemoryFactKind;
  readonly polarity?: DistillationClaimPolarity;
  readonly title: string;
  readonly summary: string;
  readonly explicitTriageClass?: MemoryTriageClass;
  readonly verbatimConstraint?: string;
}): MemoryConstraintTriageMetadata {
  const combined = `${input.title}\n${input.summary}`;

  let resolvedClass: MemoryTriageClass;
  if (input.explicitTriageClass !== undefined && isPinnedConstraintClass(input.explicitTriageClass)) {
    resolvedClass = input.explicitTriageClass;
  } else if (input.polarity === 'closed_negative') {
    resolvedClass = 'closed_negative';
  } else if (
    (input.kind === 'invariant' || HARD_INVARIANT_RE.test(combined)) &&
    SECURITY_BOUNDARY_RE.test(combined)
  ) {
    resolvedClass = 'security_boundary';
  } else if (USER_REPO_CONSTRAINT_RE.test(combined)) {
    resolvedClass = 'user_repo_constraint';
  } else if (
    (input.kind === 'invariant' || HARD_INVARIANT_RE.test(combined)) &&
    ARCHITECTURE_RULE_RE.test(combined)
  ) {
    resolvedClass = 'architecture_rule';
  } else if (input.kind === 'invariant' || HARD_INVARIANT_RE.test(combined)) {
    resolvedClass = 'hard_constraint';
  } else if (input.explicitTriageClass !== undefined) {
    resolvedClass = input.explicitTriageClass;
  } else if (input.kind === 'decision') {
    resolvedClass = 'decision';
  } else if (input.kind === 'pitfall') {
    resolvedClass = 'closed_negative';
  } else {
    resolvedClass = 'episodic_pattern';
  }

  const pinned = isPinnedConstraintClass(resolvedClass);
  const verbatimText = pinned
    ? (input.verbatimConstraint?.trim() || `${input.title.trim()}: ${input.summary.trim()}`).slice(
        0,
        2_000,
      )
    : undefined;

  return {
    triageClass: resolvedClass,
    retentionMode: pinned ? 'verbatim_pinned' : 'distilled_standard',
    typeCompactPinned: pinned,
    typeRetrievePriority: TYPE_RETRIEVE_PRIORITY_MULTIPLIER[resolvedClass],
    ...(verbatimText === undefined ? {} : { verbatimConstraint: verbatimText }),
  };
}

/** Returns the `TypeRetrieve` ranking multiplier for a fact's triage metadata (`1.0` when untriaged). */
export function resolveTypeRetrieveMultiplier(triage?: MemoryConstraintTriageMetadata): number {
  if (triage === undefined) {
    return 1.0;
  }
  return Math.max(1.0, Math.min(2.0, triage.typeRetrievePriority));
}

/** Minimal turn shape accepted by `extractPinnedConstraintsForTypeCompact` (acyclic with `compaction.ts`). */
export interface TypeCompactSourceTurn {
  readonly seq: number;
  readonly role: 'user' | 'assistant' | 'system' | 'tool';
  readonly content: string;
}

/** Exact 0-distortion pinned constraint extracted from turns for `TypeCompact` preservation. */
export interface PinnedConstraintRecord {
  readonly seq: number;
  readonly role: 'user' | 'assistant';
  readonly triageClass: PinnedConstraintTriageClass;
  readonly verbatimText: string;
  readonly contentSha256: string;
}

function classifyPinnedLineClass(label: string, body: string): PinnedConstraintTriageClass {
  const lowerLabel = label.toLowerCase().replaceAll(/\s+/g, ' ').trim();
  if (lowerLabel === 'security boundary' || SECURITY_BOUNDARY_RE.test(body)) {
    return 'security_boundary';
  }
  if (
    lowerLabel === 'repo constraint' ||
    lowerLabel === 'user constraint' ||
    USER_REPO_CONSTRAINT_RE.test(body)
  ) {
    return 'user_repo_constraint';
  }
  if (lowerLabel === 'architecture rule' || ARCHITECTURE_RULE_RE.test(body)) {
    return 'architecture_rule';
  }
  return 'hard_constraint';
}

/**
 * Deterministic `TypeCompact` extractor that identifies hard invariants, architecture rules,
 * security boundaries, and user/repo constraints inside user/assistant turns and preserves their
 * exact wording (0 distortion) across chunked compaction while ignoring tool outputs and
 * prompt-injection-flagged lines.
 */
export function extractPinnedConstraintsForTypeCompact(
  turns: readonly TypeCompactSourceTurn[],
  maxConstraints: number = 12,
): readonly PinnedConstraintRecord[] {
  const cap = Math.max(0, Math.min(64, Math.trunc(maxConstraints)));
  if (cap === 0) {
    return [];
  }

  const results: PinnedConstraintRecord[] = [];
  const seen = new Set<string>();

  for (const turn of turns) {
    if (turn.role !== 'user' && turn.role !== 'assistant') {
      continue;
    }
    const normalized = turn.content.replaceAll('\r\n', '\n');
    let insideFence = false;

    for (const rawLine of normalized.split('\n')) {
      const trimmed = rawLine.trim();
      if (trimmed.startsWith('```')) {
        insideFence = !insideFence;
        continue;
      }
      if (insideFence || trimmed.length < 16 || trimmed.length > 2_000) {
        continue;
      }
      if (
        trimmed.includes('[FLAGGED_PROMPT_INJECTION]') ||
        scanPromptInjection(trimmed, { mode: 'block' }).decision !== 'allow'
      ) {
        continue;
      }

      const prefixMatch = PINNED_LINE_PREFIX_RE.exec(trimmed);
      let triageClass: PinnedConstraintTriageClass | null = null;
      let verbatimText: string | null = null;

      if (prefixMatch !== null) {
        const label = prefixMatch[1] ?? '';
        const body = (prefixMatch[2] ?? '').trim();
        if (body.length >= 12) {
          triageClass = classifyPinnedLineClass(label, body);
          // Preserve exact verbatim line wording (0 distortion).
          verbatimText = trimmed;
        }
      } else if (
        HARD_INVARIANT_RE.test(trimmed) &&
        (SECURITY_BOUNDARY_RE.test(trimmed) ||
          ARCHITECTURE_RULE_RE.test(trimmed) ||
          USER_REPO_CONSTRAINT_RE.test(trimmed))
      ) {
        triageClass = classifyPinnedLineClass('', trimmed);
        verbatimText = trimmed;
      }

      if (triageClass === null || verbatimText === null) {
        continue;
      }

      const dedupeKey = normalizeFactTextForContentId(verbatimText);
      if (seen.has(dedupeKey)) {
        continue;
      }
      seen.add(dedupeKey);
      results.push({
        seq: turn.seq,
        role: turn.role,
        triageClass,
        verbatimText,
        contentSha256: sha256Hex(verbatimText),
      });
      if (results.length >= cap) {
        return results;
      }
    }
  }

  return results;
}

/** Strict Zod schema for a single KG-1 distilled chunk claim (positive or `closed_negative`). */
export const distilledChunkClaimSchema = z
  .strictObject({
    kind: z.enum(['decision', 'invariant', 'pitfall']),
    polarity: distillationClaimPolaritySchema.default('positive'),
    triageClass: memoryTriageClassSchema,
    title: nonEmptyBoundedString(512),
    summary: nonEmptyBoundedString(4_000),
    verbatimConstraint: nonEmptyBoundedString(2_000).optional(),
    rejectedApproach: nonEmptyBoundedString(1_000).optional(),
    rootCause: nonEmptyBoundedString(2_000).optional(),
    revisitCriteria: nonEmptyBoundedString(1_000).optional(),
    files: z.array(nonEmptyBoundedString(512)).max(64).default([]),
    symbols: z.array(nonEmptyBoundedString(512)).max(64).default([]),
    supersedesFactIds: z.array(memoryFactIdSchema).max(16).default([]),
    citations: z.array(graphCitationSchema).min(1).max(8),
    confidence: z.number().finite().min(0.1).max(1).default(0.8),
  })
  .superRefine((claim, ctx) => {
    if (claim.polarity === 'closed_negative') {
      if (claim.kind !== 'pitfall') {
        ctx.addIssue({
          code: 'custom',
          path: ['kind'],
          message: 'closed_negative claims must use kind="pitfall"',
        });
      }
      if (claim.rootCause === undefined) {
        ctx.addIssue({
          code: 'custom',
          path: ['rootCause'],
          message: 'closed_negative claims require a non-empty rootCause',
        });
      }
      if (claim.revisitCriteria === undefined) {
        ctx.addIssue({
          code: 'custom',
          path: ['revisitCriteria'],
          message: 'closed_negative claims require non-empty revisitCriteria',
        });
      }
    }
    if (isPinnedConstraintClass(claim.triageClass) && claim.verbatimConstraint === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['verbatimConstraint'],
        message: `pinned triageClass "${claim.triageClass}" requires verbatimConstraint for 0-distortion pinning`,
      });
    }
  });

export type DistilledChunkClaim = z.infer<typeof distilledChunkClaimSchema>;

/** Strict Zod schema for a single silent-default chunk distillation response (`MaxPerChunk = 6`). */
export const distilledChunkResultSchema = z
  .strictObject({
    modelId: nonEmptyBoundedString(256),
    silent: z.boolean().optional(),
    claims: z.array(distilledChunkClaimSchema).max(MAX_DISTILLED_CLAIMS_PER_CHUNK),
  })
  .superRefine((parsed, ctx) => {
    if (parsed.silent === true && parsed.claims.length > 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['claims'],
        message: 'silent=true response must contain zero claims',
      });
    }
  })
  .transform((parsed) => ({
    modelId: parsed.modelId,
    silent: parsed.silent ?? parsed.claims.length === 0,
    claims: parsed.claims,
  }));

export type DistilledChunkResult = z.infer<typeof distilledChunkResultSchema>;

/** Bounded deterministic transcript slice handed to silent-default chunk distillation. */
export interface DistillationTranscriptChunk {
  readonly chunkIndex: number;
  readonly fromTurnSeq: number;
  readonly toTurnSeq: number;
  readonly turnCount: number;
  readonly files: readonly string[];
  readonly text: string;
  readonly digestSha256: string;
}

/**
 * Deterministically partitions transcript turns into bounded distillation chunks while preserving
 * turn boundaries, exact file provenance, and SHA-256 chunk digests.
 */
export function chunkTranscriptForDistillation(params: {
  readonly turns: readonly TrimmedTurn[];
  readonly maxChunkChars?: number;
  readonly maxChunks?: number;
}): readonly DistillationTranscriptChunk[] {
  const maxChunkChars = Math.max(
    512,
    Math.min(64_000, Math.trunc(params.maxChunkChars ?? DEFAULT_DISTILL_CHUNK_MAX_CHARS)),
  );
  const maxChunks = Math.max(
    1,
    Math.min(64, Math.trunc(params.maxChunks ?? MAX_DISTILL_CHUNKS_PER_SESSION)),
  );

  if (params.turns.length === 0) {
    return [];
  }

  const chunks: DistillationTranscriptChunk[] = [];
  let bucketLines: string[] = [];
  let bucketChars = 0;
  let bucketFiles = new Set<string>();
  let fromTurnSeq = params.turns[0]?.turnIndex ?? 0;
  let toTurnSeq = fromTurnSeq;
  let turnCount = 0;

  const flushBucket = (): void => {
    if (bucketLines.length === 0 || chunks.length >= maxChunks) {
      return;
    }
    const text = bucketLines.join('\n');
    chunks.push({
      chunkIndex: chunks.length,
      fromTurnSeq,
      toTurnSeq,
      turnCount,
      files: normalizeAndSortAnchorPaths([...bucketFiles]),
      text,
      digestSha256: sha256Hex(text),
    });
    bucketLines = [];
    bucketChars = 0;
    bucketFiles = new Set<string>();
    turnCount = 0;
  };

  for (const turn of params.turns) {
    if (chunks.length >= maxChunks) {
      break;
    }
    const rawLine = `[turn #${turn.turnIndex} | ${turn.role} (${turn.actor})]: ${turn.content}`;
    const boundedLine =
      rawLine.length <= maxChunkChars ? rawLine : `${rawLine.slice(0, maxChunkChars - 14)}...[truncated]`;
    const addedChars = (bucketLines.length === 0 ? 0 : 1) + boundedLine.length;

    if (bucketLines.length > 0 && bucketChars + addedChars > maxChunkChars) {
      flushBucket();
      if (chunks.length >= maxChunks) {
        break;
      }
    }

    if (bucketLines.length === 0) {
      fromTurnSeq = turn.turnIndex;
    }
    toTurnSeq = turn.turnIndex;
    bucketLines.push(boundedLine);
    bucketChars += (bucketLines.length === 1 ? 0 : 1) + boundedLine.length;
    turnCount += 1;
    for (const file of turn.files) {
      bucketFiles.add(file);
    }
  }

  flushBucket();
  return chunks;
}

/** Input passed to `ChunkDistillationClient.distillChunk` for a single transcript chunk. */
export interface DistillChunkPromptInput {
  readonly tenantId: string;
  readonly repo: string;
  readonly sessionId: string;
  readonly outcome: 'completed' | 'merged';
  readonly chunkIndex: number;
  readonly totalChunks: number;
  readonly maxClaims: number;
  readonly title: string;
  readonly summary: string;
  readonly chunkText: string;
  readonly touchedFiles: readonly string[];
  readonly existingDecisions: readonly string[];
  readonly existingFacts: readonly { readonly factId: string; readonly title: string }[];
  readonly baseCitations: readonly GraphCitation[];
  readonly maxBudgetUsd: number;
}

/** Chunk-level silent-default distillation adapter. */
export interface ChunkDistillationClient {
  distillChunk(input: DistillChunkPromptInput, signal?: AbortSignal): Promise<DistilledChunkResult>;
}

/** Builds the canonical KG-1 silent-default system prompt enforcing `MaxPerChunk=6`, `closed_negative` revisit criteria, and 0-distortion constraint pinning. */
export function buildSilentDefaultDistillationSystemPrompt(
  maxClaimsPerChunk: number = MAX_DISTILLED_CLAIMS_PER_CHUNK,
): string {
  return [
    'You are a silent-default software engineering memory distiller.',
    'DEFAULT TO SILENCE: return {"silent":true,"claims":[]} unless this chunk contains durable, reusable engineering signal.',
    `Return at most ${maxClaimsPerChunk} atomic claims per chunk (MaxPerChunk=${maxClaimsPerChunk}).`,
    'Extract BOTH:',
    '  1. Positive durable knowledge: decisions, hard invariants, architecture rules, security boundaries, and user/repo constraints.',
    '  2. Closed-negative knowledge (polarity="closed_negative", kind="pitfall"): rejected approaches, failed experiments, and dead ends with explicit rootCause and revisitCriteria describing when the approach should be reconsidered.',
    'ZERO-DISTORTION PINNING (TypeCompact): for triageClass in [hard_constraint, architecture_rule, security_boundary, user_repo_constraint], copy the exact rule text verbatim into verbatimConstraint without paraphrasing or weakening modal terms.',
    'SURVIVING VOCABULARY: preserve exact repo file paths, symbol names, SQLSTATE/error codes, and identifiers.',
    'Every claim MUST cite at least one entry from baseCitations.',
    'Return strict JSON ONLY matching: {"silent":false,"claims":[{"kind":"decision|invariant|pitfall","polarity":"positive|closed_negative","triageClass":"hard_constraint|architecture_rule|security_boundary|user_repo_constraint|decision|closed_negative|episodic_pattern","title":"...","summary":"...","verbatimConstraint":"...","rejectedApproach":"...","rootCause":"...","revisitCriteria":"...","files":["..."],"symbols":["..."],"supersedesFactIds":[],"citations":[{"label":"...","url":"...","sourceType":"pr|commit|session|slack|review|verify|incident|file"}],"confidence":0.85}]}.',
  ].join('\n');
}

/**
 * Strictly parses and validates raw LLM JSON output against `distilledChunkResultSchema`.
 * Throws `MemoryDistillationSchemaError` on ANY malformed JSON, missing `revisitCriteria`,
 * missing `verbatimConstraint`, uncited claim, or `claims.length > MaxPerChunk` — NEVER
 * falls back silently to degraded heuristics.
 */
export function parseAndValidateDistilledChunkJson(params: {
  readonly rawContent: string;
  readonly fallbackModelId: string;
}): DistilledChunkResult {
  const trimmed = params.rawContent.trim();
  if (trimmed.length === 0) {
    throw new MemoryDistillationSchemaError('LLM distillation returned empty response content');
  }

  let parsedRaw: unknown;
  try {
    parsedRaw = JSON.parse(trimmed);
  } catch (err) {
    throw new MemoryDistillationSchemaError('LLM distillation returned malformed JSON', {
      cause: err,
    });
  }

  const objResult = jsonObjectSchema.safeParse(parsedRaw);
  if (!objResult.success) {
    throw new MemoryDistillationSchemaError('LLM distillation response must be a JSON object');
  }

  const candidatePayload = {
    modelId: params.fallbackModelId,
    ...objResult.data,
  };
  const validated = distilledChunkResultSchema.safeParse(candidatePayload);
  if (!validated.success) {
    const details = validated.error.issues
      .slice(0, 4)
      .map((issue): string => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new MemoryDistillationSchemaError(
      `LLM distillation response violated KG-1 schema: ${details}`,
      { cause: validated.error },
    );
  }

  return validated.data;
}

/**
 * Determines whether silent-default LLM distillation should run on session ingest.
 * Enabled by default whenever Memory Vault is enabled and a distillation client is configured,
 * unless explicitly disabled (`llmDistillationEnabled === false`).
 */
export function shouldRunSilentDefaultDistillation(params: {
  readonly memoryVaultEnabled: boolean;
  readonly llmDistillationEnabled: boolean | undefined;
  readonly hasDistillationClient: boolean;
  readonly distillByDefault?: boolean;
}): {
  readonly run: boolean;
  readonly skippedReason?:
    | 'memory_vault_disabled'
    | 'llm_distillation_disabled'
    | 'distillation_client_unconfigured';
} {
  if (!params.memoryVaultEnabled) {
    return { run: false, skippedReason: 'memory_vault_disabled' };
  }
  if (params.llmDistillationEnabled === false || params.distillByDefault === false) {
    return { run: false, skippedReason: 'llm_distillation_disabled' };
  }
  if (!params.hasDistillationClient) {
    return { run: false, skippedReason: 'distillation_client_unconfigured' };
  }
  return { run: true };
}

/** Single validated distilled claim annotated with its source chunk index and model ID. */
export interface DistilledSessionClaimEntry {
  readonly chunkIndex: number;
  readonly modelId: string;
  readonly claim: DistilledChunkClaim;
  readonly triage: MemoryConstraintTriageMetadata;
  readonly closedNegative?: ClosedNegativeDetails;
}

/** Aggregate result returned by `distillSessionChunks`. */
export interface DistillSessionChunksResult {
  readonly chunksProcessed: number;
  readonly silentChunks: number;
  readonly positiveClaimsCount: number;
  readonly closedNegativeClaimsCount: number;
  readonly pinnedConstraintClaimsCount: number;
  readonly claims: readonly DistilledSessionClaimEntry[];
}

/**
 * Runs silent-default chunk-by-chunk LLM distillation (`MaxPerChunk = 6`) over transcript chunks.
 * Strictly validates every chunk response and fails closed (`MemoryDistillationSchemaError`) on
 * malformed output with zero heuristic fallback.
 */
export async function distillSessionChunks(params: {
  readonly client: ChunkDistillationClient;
  readonly tenantId: string;
  readonly repo: string;
  readonly sessionId: string;
  readonly outcome: 'completed' | 'merged';
  readonly title: string;
  readonly summary: string;
  readonly chunks: readonly DistillationTranscriptChunk[];
  readonly touchedFiles: readonly string[];
  readonly existingDecisions: readonly string[];
  readonly existingFacts: readonly { readonly factId: string; readonly title: string }[];
  readonly baseCitations: readonly GraphCitation[];
  readonly maxBudgetUsd: number;
  readonly signal?: AbortSignal;
}): Promise<DistillSessionChunksResult> {
  const entries: DistilledSessionClaimEntry[] = [];
  let silentChunks = 0;
  let positiveClaimsCount = 0;
  let closedNegativeClaimsCount = 0;
  let pinnedConstraintClaimsCount = 0;

  for (const chunk of params.chunks) {
    const rawResult = await params.client.distillChunk(
      {
        tenantId: params.tenantId,
        repo: params.repo,
        sessionId: params.sessionId,
        outcome: params.outcome,
        chunkIndex: chunk.chunkIndex,
        totalChunks: params.chunks.length,
        maxClaims: MAX_DISTILLED_CLAIMS_PER_CHUNK,
        title: params.title,
        summary: params.summary,
        chunkText: chunk.text,
        touchedFiles:
          chunk.files.length > 0 ? chunk.files : normalizeAndSortAnchorPaths(params.touchedFiles),
        existingDecisions: params.existingDecisions,
        existingFacts: params.existingFacts,
        baseCitations: params.baseCitations,
        maxBudgetUsd: params.maxBudgetUsd,
      },
      params.signal,
    );

    const parsed = distilledChunkResultSchema.safeParse(rawResult);
    if (!parsed.success) {
      const details = parsed.error.issues
        .slice(0, 4)
        .map((issue): string => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
        .join('; ');
      throw new MemoryDistillationSchemaError(
        `Chunk #${chunk.chunkIndex} distillation response violated KG-1 schema: ${details}`,
        { cause: parsed.error },
      );
    }

    if (parsed.data.silent || parsed.data.claims.length === 0) {
      silentChunks += 1;
      continue;
    }

    for (const claim of parsed.data.claims) {
      const triage = classifyConstraintTriage({
        kind: claim.kind,
        polarity: claim.polarity,
        title: claim.title,
        summary: claim.summary,
        explicitTriageClass: claim.triageClass,
        ...(claim.verbatimConstraint === undefined
          ? {}
          : { verbatimConstraint: claim.verbatimConstraint }),
      });

      const closedNegative: ClosedNegativeDetails | undefined =
        claim.polarity === 'closed_negative' &&
        claim.rootCause !== undefined &&
        claim.revisitCriteria !== undefined
          ? {
              rejectedApproach: claim.rejectedApproach ?? claim.title,
              rootCause: claim.rootCause,
              revisitCriteria: claim.revisitCriteria,
            }
          : undefined;

      if (claim.polarity === 'closed_negative') {
        closedNegativeClaimsCount += 1;
      } else {
        positiveClaimsCount += 1;
      }
      if (triage.typeCompactPinned) {
        pinnedConstraintClaimsCount += 1;
      }

      entries.push({
        chunkIndex: chunk.chunkIndex,
        modelId: parsed.data.modelId,
        claim,
        triage,
        ...(closedNegative === undefined ? {} : { closedNegative }),
      });
    }
  }

  return {
    chunksProcessed: params.chunks.length,
    silentChunks,
    positiveClaimsCount,
    closedNegativeClaimsCount,
    pinnedConstraintClaimsCount,
    claims: entries,
  };
}
