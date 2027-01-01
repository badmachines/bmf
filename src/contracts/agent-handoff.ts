/**
 * @fileoverview Strict Zod schemas, fail-closed `#5612` invariants, deterministic
 * `HandoffNoticeRecord` -> Factory `agent.finding` mapping, and authoritative Factory delivery /
 * deduplication gating for headless CLI code review.
 */

import crypto from 'node:crypto';
import { z } from 'zod';

import { PermanentFactoryError } from '../domain/errors.js';
import { jsonObjectSchema, type JsonObject, type JsonValue } from '../domain/ingest-schemas.js';

export const AGENT_HEADLESS_REVIEW_SCHEMA_VERSION = 'noodlbox.headless_pr_review.v1' as const;
export const AGENT_FACTORY_HANDOFF_SCHEMA_VERSION = 'noodlbox.factory_handoff.v1' as const;
export const AGENT_REVIEW_GRANT = 'read_only_no_edit_no_merge_no_publish' as const;
export const DEFAULT_AGENT_MODEL = 'gpt-6-luna' as const;
export const MAX_AGENT_PAYLOAD_BYTES = 4 * 1024 * 1024;
export const MAX_HANDOFF_NOTICES = 256;
export const MAX_HANDOFF_NOTES = 16;
export const MAX_HANDOFF_TEXT_BYTES = 512;

const HANDOFF_KEY_DOMAIN = 'noodlbox.factory_handoff.key.v1';
const GIT_SHA_40_RE = /^[0-9a-f]{40}$/i;
const LOWER_GIT_SHA_40_RE = /^[0-9a-f]{40}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const GITHUB_REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const EVIDENCE_LOC_RE = /^loc:(.+):(\d+)-(\d+)$/;

export const AGENT_CHECK_CONCLUSIONS = ['success', 'failure', 'neutral'] as const;
export type AgentCheckConclusion = (typeof AGENT_CHECK_CONCLUSIONS)[number];
export const agentCheckConclusionSchema = z.enum(AGENT_CHECK_CONCLUSIONS);
export const agentReviewGrantSchema = z.literal(AGENT_REVIEW_GRANT);
export type AgentReviewGrant = z.infer<typeof agentReviewGrantSchema>;
export const HANDOFF_OBLIGATION_SOURCES = ['confirmed_omission', 'blocking_team_rule', 'advisory_companion', 'analysis_uncertainty'] as const;
export type HandoffObligationSource = (typeof HANDOFF_OBLIGATION_SOURCES)[number];
export const handoffObligationSourceSchema = z.enum(HANDOFF_OBLIGATION_SOURCES);
export const HANDOFF_DELIVERY_DISPOSITIONS = ['delivered', 'withheld', 'truncated', 'stale_revision', 'duplicate_event', 'over_budget', 'unavailable_analysis', 'delivery_failed'] as const;
export type HandoffDeliveryDisposition = (typeof HANDOFF_DELIVERY_DISPOSITIONS)[number];
export const handoffDeliveryDispositionSchema = z.enum(HANDOFF_DELIVERY_DISPOSITIONS);

function hasDisallowedControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if ((code < 0x20 && code !== 0x09) || code === 0x7f) {
      return true;
    }
  }
  return false;
}

const boundedHandoffTextSchema = z
  .string()
  .refine((v): boolean => v.trim().length > 0, 'handoff text must be non-empty')
  .refine((v): boolean => Buffer.byteLength(v, 'utf8') <= MAX_HANDOFF_TEXT_BYTES, 'text exceeds 512B')
  .refine((v): boolean => !hasDisallowedControlChars(v), 'control characters are forbidden');

const gitSha40Schema = z.string().regex(GIT_SHA_40_RE, 'must be 40-char hex Git SHA');
const lowerGitSha40Schema = z.string().regex(LOWER_GIT_SHA_40_RE, 'must be 40-char lowercase hex');
const sha256HexSchema = z.string().regex(SHA256_HEX_RE, 'must be 64-char SHA-256 hex digest');
const githubRepoSlugSchema = z.string().regex(GITHUB_REPO_SLUG_RE, 'must be owner/repo');

export const handoffUncertaintySchema = z
  .strictObject({
    complete: z.boolean(),
    analysis_unavailable: z.boolean(),
    notes: z.array(boundedHandoffTextSchema).max(MAX_HANDOFF_NOTES),
  })
  .superRefine((val, ctx): void => {
    if (val.complete && (val.analysis_unavailable || val.notes.length > 0)) {
      ctx.addIssue({ code: 'custom', message: 'complete uncertainty cannot carry notes or unavailable analysis' });
    }
  });
export type HandoffUncertainty = z.infer<typeof handoffUncertaintySchema>;

export const sinkDeliveryReceiptSchema = z.strictObject({
  sink_name: z.string().trim().min(1).max(128),
  writes_performed: z.number().int().nonnegative(),
  shadow_suppressed: z.boolean(),
  sarif_results_count: z.number().int().nonnegative(),
  github_inline_comments: z.number().int().nonnegative(),
  github_digest_emitted: z.boolean(),
  check_conclusion: agentCheckConclusionSchema,
});
export type SinkDeliveryReceipt = z.infer<typeof sinkDeliveryReceiptSchema>;

export const MODEL_ROUTE_PROVIDERS = ['openrouter', 'openai_compatible_gateway'] as const;
export type ModelRouteProvider = (typeof MODEL_ROUTE_PROVIDERS)[number];
export const modelRouteProviderSchema = z.enum(MODEL_ROUTE_PROVIDERS);

export const MODEL_ROUTE_POLICY_STATUSES = [
  'openrouter_standard',
  'openrouter_zdr',
  'openrouter_azure_zdr',
  'custom_gateway',
] as const;
export type ModelRoutePolicyStatus = (typeof MODEL_ROUTE_POLICY_STATUSES)[number];
export const modelRoutePolicyStatusSchema = z.enum(MODEL_ROUTE_POLICY_STATUSES);

export const resolvedModelRouteSchema = z.strictObject({
  provider_mode: modelRouteProviderSchema,
  catalog_model_id: boundedHandoffTextSchema,
  endpoint_base_url: boundedHandoffTextSchema,
  pinned_provider: boundedHandoffTextSchema,
  require_zdr: z.boolean(),
  policy_status: modelRoutePolicyStatusSchema,
});
export type ResolvedModelRoute = z.infer<typeof resolvedModelRouteSchema>;

export const MODEL_VIEW_MODES = ['off', 'observe', 'delta-dedup', 'coverage-guard'] as const;
export type ModelViewMode = (typeof MODEL_VIEW_MODES)[number];
export const modelViewModeSchema = z.enum(MODEL_VIEW_MODES);

export const modelViewTelemetrySchema = z.strictObject({
  mode: modelViewModeSchema,
  predicted_lcp_tokens_total: z.number().int().nonnegative(),
  actual_cached_tokens_total: z.number().int().nonnegative(),
  accidental_prefix_busts: z.number().int().nonnegative(),
  unexpected_evictions: z.number().int().nonnegative(),
  duplicate_span_lines_observed: z.number().int().nonnegative(),
  duplicate_span_lines_suppressed: z.number().int().nonnegative(),
  unseen_obligations_injected: z.number().int().nonnegative(),
  unread_citations_rejected: z.number().int().nonnegative(),
});
export type ModelViewTelemetry = z.infer<typeof modelViewTelemetrySchema>;

export const agentHeadlessReportSchema = z.strictObject({
  schema_version: z.literal(AGENT_HEADLESS_REVIEW_SCHEMA_VERSION),
  base_sha: gitSha40Schema,
  head_sha: gitSha40Schema,
  shadow_mode: z.boolean(),
  review_grant: agentReviewGrantSchema,
  check_conclusion: agentCheckConclusionSchema,
  model_route: resolvedModelRouteSchema.optional(),
  model_view_mode: modelViewModeSchema.optional(),
  model_view_telemetry: modelViewTelemetrySchema.optional(),
  uncertainty: handoffUncertaintySchema,
  sink_receipt: sinkDeliveryReceiptSchema,
});
export type AgentHeadlessReport = z.infer<typeof agentHeadlessReportSchema>;

export const handoffNoticeRecordSchema = z
  .strictObject({
    schema_version: z.literal(AGENT_FACTORY_HANDOFF_SCHEMA_VERSION),
    repository: githubRepoSlugSchema,
    reviewed_revision: lowerGitSha40Schema,
    finding_id: boundedHandoffTextSchema,
    idempotency_key: sha256HexSchema,
    obligation: boundedHandoffTextSchema,
    source: handoffObligationSourceSchema,
    affected_behavior: boundedHandoffTextSchema,
    evidence: z.array(boundedHandoffTextSchema).max(MAX_HANDOFF_NOTES),
    uncertainty: handoffUncertaintySchema,
    smallest_next_check: boundedHandoffTextSchema,
    review_grant: agentReviewGrantSchema,
    disposition: handoffDeliveryDispositionSchema,
    extra_turn_granted: z.literal(false),
    failure_detail: boundedHandoffTextSchema.nullable(),
  })
  .superRefine((notice, ctx): void => {
    const sent = notice.disposition === 'delivered' || notice.disposition === 'truncated';
    if (notice.uncertainty.analysis_unavailable && sent) {
      ctx.addIssue({ code: 'custom', message: 'cannot deliver/truncate when analysis_unavailable' });
    }
    const expected = computeHandoffIdempotencyKey(notice.repository, notice.reviewed_revision, notice.finding_id);
    if (notice.idempotency_key !== expected) {
      ctx.addIssue({ code: 'custom', path: ['idempotency_key'], message: 'idempotency_key mismatch' });
    }
  });
export type HandoffNoticeRecord = z.infer<typeof handoffNoticeRecordSchema>;

export const factoryHandoffEnvelopeSchema = z
  .strictObject({
    schema_version: z.literal(AGENT_FACTORY_HANDOFF_SCHEMA_VERSION),
    repository: githubRepoSlugSchema,
    reviewed_revision: lowerGitSha40Schema,
    review_grant: agentReviewGrantSchema,
    shadow_mode: z.boolean(),
    check_conclusion: agentCheckConclusionSchema,
    model_route: resolvedModelRouteSchema.optional(),
    uncertainty: handoffUncertaintySchema,
    notices: z.array(handoffNoticeRecordSchema).max(MAX_HANDOFF_NOTICES),
  })
  .superRefine((env, ctx): void => {
    for (let i = 0; i < env.notices.length; i += 1) {
      const n = env.notices[i];
      if (n === undefined) {
        continue;
      }
      if (n.repository !== env.repository) {
        ctx.addIssue({ code: 'custom', path: ['notices', i, 'repository'], message: 'repo mismatch' });
      }
      if (n.reviewed_revision !== env.reviewed_revision && n.disposition !== 'stale_revision') {
        ctx.addIssue({ code: 'custom', path: ['notices', i, 'reviewed_revision'], message: 'rev mismatch' });
      }
    }
  });
export type FactoryHandoffEnvelope = z.infer<typeof factoryHandoffEnvelopeSchema>;

export const agentSarifLogSchema = z.looseObject({
  version: z.literal('2.1.0'),
  runs: z.array(jsonObjectSchema),
});

export interface ParsedEvidenceLocation {
  readonly filePath: string;
  readonly startLine: number;
  readonly endLine: number;
}
export type MappedHandoffSeverity = 'high' | 'medium' | 'info';
export interface MappedFactoryFinding {
  readonly idempotencyKey: string;
  readonly findingId: string;
  readonly severity: MappedHandoffSeverity;
  readonly title: string;
  readonly obligation: string;
  readonly affectedBehavior: string;
  readonly smallestNextCheck: string;
  readonly source: HandoffObligationSource;
  readonly disposition: HandoffDeliveryDisposition;
  readonly filePath?: string;
  readonly line?: number;
  readonly endLine?: number;
}
export interface EvaluateFactoryHandoffGateParams {
  readonly envelope: FactoryHandoffEnvelope;
  readonly expectedHeadSha: string;
  readonly expectedRepo?: string;
  readonly seenKeys?: ReadonlySet<string>;
}
export interface FactoryHandoffGateResult {
  readonly reviewedRevision: string;
  readonly deliverableNotices: readonly HandoffNoticeRecord[];
  readonly unavailableAnalysisNotices: readonly HandoffNoticeRecord[];
  readonly findings: readonly MappedFactoryFinding[];
  readonly acceptedDedupeKeys: readonly string[];
  readonly skippedStaleCount: number;
  readonly skippedDuplicateCount: number;
  readonly skippedDispositionCount: number;
  readonly uncertainty: { readonly complete: boolean; readonly analysisUnavailable: boolean; readonly notes: readonly string[] };
  readonly effectiveCheckConclusion: AgentCheckConclusion;
}

/** Computes canonical `#5612` `idempotency_key` matching Rust `compute_handoff_idempotency_key`. */
export function computeHandoffIdempotencyKey(repo: string, reviewedRevision: string, findingId: string): string {
  const hash = crypto.createHash('sha256');
  for (const part of [HANDOFF_KEY_DOMAIN, repo, reviewedRevision.toLowerCase(), findingId]) {
    const partBytes = Buffer.from(part, 'utf8');
    const lenBuf = Buffer.alloc(8);
    lenBuf.writeBigUInt64BE(BigInt(partBytes.byteLength), 0);
    hash.update(lenBuf);
    hash.update(partBytes);
  }
  return hash.digest('hex');
}

/** Enforces the `<= 4 MiB` byte cap before parsing untrusted headless output files. */
export function assertAgentPayloadWithinCap(
  byteLength: number,
  label: string,
  maxBytes: number = MAX_AGENT_PAYLOAD_BYTES,
): void {
  if (!Number.isSafeInteger(byteLength) || byteLength < 0 || byteLength > maxBytes) {
    throw new PermanentFactoryError(`${label} payload (${byteLength}B) exceeds ${maxBytes}B cap`);
  }
}

/** Parses and strictly Zod-validates a bounded (`<= 4 MiB`) JSON payload fail-closed. */
export function parseBoundedAgentJson<T>(
  rawText: string,
  schema: z.ZodType<T>,
  label: string,
  maxBytes: number = MAX_AGENT_PAYLOAD_BYTES,
): T {
  assertAgentPayloadWithinCap(Buffer.byteLength(rawText, 'utf8'), label, maxBytes);
  let rawJson: JsonValue;
  try {
    const parsedJson = z.json().safeParse(JSON.parse(rawText));
    if (!parsedJson.success) {
      throw new PermanentFactoryError(`${label} did not parse to valid JSON`);
    }
    rawJson = parsedJson.data;
  } catch (err) {
    if (err instanceof PermanentFactoryError) {
      throw err;
    }
    throw new PermanentFactoryError(`Failed parsing ${label}: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
  }
  const validated = schema.safeParse(rawJson);
  if (!validated.success) {
    const issues = validated.error.issues.slice(0, 8).map((i): string => `${i.path.join('.') || '<root>'}: ${i.message}`).join('; ');
    throw new PermanentFactoryError(`Invalid ${label} schema: ${issues}`);
  }
  return validated.data;
}

/** Parses a `#5612` evidence locator matching `/^loc:(.+):(\d+)-(\d+)$/`. */
export function parseEvidenceLocation(evidence: string): ParsedEvidenceLocation | null {
  const match = EVIDENCE_LOC_RE.exec(evidence.trim());
  if (match?.[1] === undefined || match[2] === undefined || match[3] === undefined) {
    return null;
  }
  const filePath = match[1].trim();
  if (
    filePath.length === 0 || filePath.startsWith('/') || filePath.includes('\\') ||
    hasDisallowedControlChars(filePath) ||
    filePath.split('/').some((seg): boolean => seg === '' || seg === '.' || seg === '..')
  ) {
    return null;
  }
  const startLine = Number(match[2]);
  const endLine = Number(match[3]);
  return Number.isSafeInteger(startLine) && startLine > 0 && Number.isSafeInteger(endLine) && endLine >= startLine
    ? { filePath, startLine, endLine }
    : null;
}

/** Deterministic `HandoffObligationSource` -> Factory `agent.finding` severity mapping. */
export function mapHandoffSourceToSeverity(source: HandoffObligationSource): MappedHandoffSeverity {
  switch (source) {
    case 'confirmed_omission':
    case 'blocking_team_rule':
      return 'high';
    case 'advisory_companion':
      return 'medium';
    case 'analysis_uncertainty':
      return 'info';
    default: {
      const exhaustive: never = source;
      throw new PermanentFactoryError(`Unhandled handoff obligation source: ${String(exhaustive)}`);
    }
  }
}

/** Maps a validated `#5612` `HandoffNoticeRecord` to a Factory finding fail-closed. */
export function mapNoticeToFactoryFinding(notice: HandoffNoticeRecord): MappedFactoryFinding {
  if (notice.extra_turn_granted !== false || notice.review_grant !== AGENT_REVIEW_GRANT) {
    throw new PermanentFactoryError(`Notice '${notice.finding_id}' violated read-only invariants`);
  }
  let loc: ParsedEvidenceLocation | null = null;
  if (notice.source !== 'analysis_uncertainty') {
    for (const entry of notice.evidence) {
      loc = parseEvidenceLocation(entry);
      if (loc !== null) {
        break;
      }
    }
  }
  return {
    idempotencyKey: notice.idempotency_key,
    findingId: notice.finding_id,
    severity: mapHandoffSourceToSeverity(notice.source),
    title: notice.obligation.trim().slice(0, 256),
    obligation: notice.obligation,
    affectedBehavior: notice.affected_behavior,
    smallestNextCheck: notice.smallest_next_check,
    source: notice.source,
    disposition: notice.disposition,
    ...(loc === null ? {} : { filePath: loc.filePath, line: loc.startLine, endLine: loc.endLine }),
  };
}

/**
 * Authoritative Factory `#5612` delivery/deduplication gate keyed by `(reviewed_revision,
 * idempotency_key)`. Treats CLI `disposition: 'withheld'` notices as deliverable candidates
 * (`agent_headless.rs:104` passes `deliver = None`) while preserving `unavailable_analysis` /
 * `uncertainty.complete === false` honesty.
 */
export function evaluateFactoryHandoffGate(params: EvaluateFactoryHandoffGateParams): FactoryHandoffGateResult {
  const expectedHeadSha = params.expectedHeadSha.trim().toLowerCase();
  if (!LOWER_GIT_SHA_40_RE.test(expectedHeadSha)) {
    throw new PermanentFactoryError(`Invalid expectedHeadSha '${params.expectedHeadSha}'`);
  }
  const envelope = factoryHandoffEnvelopeSchema.parse(params.envelope);
  if (envelope.reviewed_revision.toLowerCase() !== expectedHeadSha) {
    throw new PermanentFactoryError(`Handoff reviewed_revision '${envelope.reviewed_revision}' mismatches '${expectedHeadSha}'`);
  }
  if (params.expectedRepo !== undefined && envelope.repository !== params.expectedRepo.trim()) {
    throw new PermanentFactoryError(`Handoff repository '${envelope.repository}' mismatches '${params.expectedRepo}'`);
  }

  const seenKeys = new Set<string>(params.seenKeys);
  const deliverableNotices: HandoffNoticeRecord[] = [];
  const unavailableAnalysisNotices: HandoffNoticeRecord[] = [];
  const findings: MappedFactoryFinding[] = [];
  const acceptedDedupeKeys: string[] = [];
  const noteSet = new Set<string>(envelope.uncertainty.notes);
  let analysisUnavailable = envelope.uncertainty.analysis_unavailable;
  let uncertaintyComplete = envelope.uncertainty.complete;
  let skippedStaleCount = 0;
  let skippedDuplicateCount = 0;
  let skippedDispositionCount = 0;

  for (const notice of envelope.notices) {
    const noticeRev = notice.reviewed_revision.toLowerCase();
    if (noticeRev !== expectedHeadSha || notice.disposition === 'stale_revision') {
      skippedStaleCount += 1;
      continue;
    }
    const compositeKey = `${noticeRev}:${notice.idempotency_key}`;
    if (seenKeys.has(compositeKey) || seenKeys.has(notice.idempotency_key)) {
      skippedDuplicateCount += 1;
      continue;
    }
    if (notice.uncertainty.analysis_unavailable || !notice.uncertainty.complete) {
      uncertaintyComplete = false;
      analysisUnavailable = analysisUnavailable || notice.uncertainty.analysis_unavailable;
    }
    for (const note of notice.uncertainty.notes) {
      noteSet.add(note);
    }
    const accept = (): void => {
      seenKeys.add(compositeKey);
      seenKeys.add(notice.idempotency_key);
      acceptedDedupeKeys.push(compositeKey);
      findings.push(mapNoticeToFactoryFinding(notice));
    };
    switch (notice.disposition) {
      case 'withheld':
      case 'delivered':
      case 'truncated':
        accept();
        deliverableNotices.push(notice);
        break;
      case 'unavailable_analysis':
        accept();
        analysisUnavailable = true;
        uncertaintyComplete = false;
        unavailableAnalysisNotices.push(notice);
        break;
      case 'duplicate_event':
        skippedDuplicateCount += 1;
        break;
      case 'over_budget':
      case 'delivery_failed':
        skippedDispositionCount += 1;
        break;
      default: {
        const exhaustive: never = notice.disposition;
        throw new PermanentFactoryError(`Unhandled disposition: ${String(exhaustive)}`);
      }
    }
  }

  const notes = [...noteSet];
  const finalComplete = uncertaintyComplete && !analysisUnavailable && notes.length === 0;
  const effectiveCheckConclusion: AgentCheckConclusion =
    envelope.shadow_mode || !finalComplete || analysisUnavailable ? 'neutral' : envelope.check_conclusion;

  return {
    reviewedRevision: expectedHeadSha, deliverableNotices, unavailableAnalysisNotices,
    findings, acceptedDedupeKeys, skippedStaleCount, skippedDuplicateCount, skippedDispositionCount,
    uncertainty: { complete: finalComplete, analysisUnavailable, notes }, effectiveCheckConclusion,
  };
}

/** Builds a strict `JsonObject` `review_findings` artifact payload for Factory storage & effectors. */
export function buildAgentReviewFindingsArtifact(params: {
  readonly report: AgentHeadlessReport;
  readonly handoff: FactoryHandoffEnvelope;
  readonly sarif: JsonObject;
  readonly shadowMode: boolean;
  readonly checkConclusion: AgentCheckConclusion;
  readonly summary: string;
  readonly findings: readonly MappedFactoryFinding[];
  readonly uncertainty: FactoryHandoffGateResult['uncertainty'];
}): JsonObject {
  const findingsList: JsonObject[] = params.findings.map((f): JsonObject => ({
    eventId: f.idempotencyKey, findingId: f.findingId, idempotencyKey: f.idempotencyKey,
    severity: f.severity, title: f.title, obligation: f.obligation, affectedBehavior: f.affectedBehavior,
    smallestNextCheck: f.smallestNextCheck, source: f.source, disposition: f.disposition,
    ...(f.filePath === undefined ? {} : { filePath: f.filePath }),
    ...(f.line === undefined ? {} : { line: f.line }),
    ...(f.endLine === undefined ? {} : { endLine: f.endLine }),
  }));
  return {
    schemaVersion: 'noodlbox.review_findings_artifact.v1', shadowMode: params.shadowMode,
    checkConclusion: params.checkConclusion, summary: params.summary,
    uncertainty: { complete: params.uncertainty.complete, analysis_unavailable: params.uncertainty.analysisUnavailable, notes: [...params.uncertainty.notes] },
    findings: findingsList, report: jsonObjectSchema.parse(params.report),
    handoff: jsonObjectSchema.parse(params.handoff), sarif: params.sarif,
  };
}
