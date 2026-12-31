/**
 * @fileoverview Pure deterministic PR review policies: repo matching, protected-path gate, finding deduplication, shared-head aggregation, and blocker selection.
 */

import path from 'node:path';

import { PermanentFactoryError } from './errors.js';
import {
  findProtectedPathViolations,
  isProtectedAutoFixPath,
  isSensitiveReadBlockedPath,
  normalizeRepoPath,
} from './path-policy.js';
import { diffPreview } from './review-diff.js';
import { coordinatorNameSchema, gitShaSchema } from './schemas.js';
import type {
  AttributedFinding,
  ChangedFileEntry,
  ConsolidatedFinding,
  ImplementationPlanOutput,
  IssuePlanExecutionMode,
  LensReviewResult,
  PrReviewConclusion,
  ReviewFinding,
  ReviewLensFinding,
  ReviewLensName,
  ReviewRuntimeId,
  ReviewSeverity,
} from './types.js';

export {
  findProtectedPathViolations,
  isProtectedAutoFixPath,
  isSensitiveReadBlockedPath,
  normalizeRepoPath,
};

const SEVERITY_RANK: Readonly<Record<ReviewSeverity, number>> = {
  blocker: 0,
  high: 1,
  medium: 2,
  low: 3,
  nit: 4,
};

const BLOCKING_SEVERITIES: ReadonlySet<ReviewSeverity> = new Set(['blocker', 'high']);
const NO_AUTOFIX_LABELS: ReadonlySet<string> = new Set(['no-autofix', 'no-auto-fix']);
const DOCS_OR_CONFIG_EXTENSIONS: readonly string[] = [
  '.md',
  '.txt',
  '.rst',
  '.toml',
  '.json',
  '.yaml',
  '.yml',
];

/**
 * Consecutive blocking reviews of a PR after which its re-reviews stop escalating: from the next
 * round on, a finding that does not carry a prior-round finding forward blocks only at `blocker`.
 * Tightened from 3 -> 2 to prevent 3-round ping-pong on newly invented non-blocker findings.
 */
export const REVIEW_ESCALATION_CAP_ROUNDS = 2;

/** Maximum combined additions + deletions for the single-lens fast review path. */
export const TINY_PR_MAX_LINE_DELTA = 50;

/** Runtime and lens pair selected for Turn 1 review. */
export interface ReviewLensAssignment {
  readonly runtime: ReviewRuntimeId;
  readonly lens: ReviewLensName;
}

/** Returns true when every changed file is a documentation or configuration file. */
export function isDocsOrConfigOnlyFiles(changedFiles: readonly ChangedFileEntry[]): boolean {
  if (changedFiles.length === 0) {
    return false;
  }
  return changedFiles.every((entry) => {
    const lower = entry.path.trim().toLowerCase();
    return DOCS_OR_CONFIG_EXTENSIONS.some((ext) => lower.endsWith(ext));
  });
}

/**
 * Selects the default PR review lens assignment.
 */
export function selectTurn1ReviewLenses(
  _changedFiles: readonly ChangedFileEntry[],
): readonly ReviewLensAssignment[] {
  return [{ runtime: 'noodlbox-pr-review', lens: 'noodlbox-pr-review' }];
}

/** Matches `owner/repo` against an allowlist of `owner/repo` or `owner/*` patterns (case-insensitive). */
export function matchesRepoPatterns(repo: string, patterns: readonly string[]): boolean {
  const normalizedRepo = repo.trim().toLowerCase();
  const slashIdx = normalizedRepo.indexOf('/');
  if (slashIdx <= 0) {
    return false;
  }
  const repoOwner = normalizedRepo.slice(0, slashIdx);
  for (const rawPattern of patterns) {
    const pattern = rawPattern.trim().toLowerCase();
    if (pattern === normalizedRepo) {
      return true;
    }
    if (pattern.endsWith('/*') && pattern.slice(0, -2) === repoOwner) {
      return true;
    }
  }
  return false;
}

/** Fail-closed repo allowlist check (`false` when allowlist is empty or repo does not match). */
export function isRepoAllowed(repo: string, allowedPatterns: readonly string[]): boolean {
  if (allowedPatterns.length === 0) {
    return false;
  }
  return matchesRepoPatterns(repo, allowedPatterns);
}

/** Result of evaluating whether a planned issue qualifies for the `one_shot_pr` fast lane. */
export type OneShotPrEligibilityResult =
  | { readonly eligible: true; readonly lane: 'one_shot_pr' }
  | { readonly eligible: false; readonly lane: 'plan_and_approve'; readonly reason: string };

/**
 * Fail-closed eligibility gate for the `one_shot_pr` fast lane (skipping `/approve`).
 * Returns `eligible: true` ONLY when all of the following hold:
 * 1. `repo` is opted into `oneShotPrRepos` (`FACTORY_ONE_SHOT_PR_REPOS`),
 * 2. `repo` is opted into `autonomousExecuteRepos` (`FACTORY_AUTONOMOUS_EXECUTE_REPOS`),
 * 3. the RO plan has `executionMode === 'autonomous_pr'` and `estimatedRisk === 'low'`,
 * 4. zero `plan.affectedFiles` match `isProtectedAutoFixPath` or `isSensitiveReadBlockedPath`.
 *
 * Otherwise transparently downgrades to `plan_and_approve`.
 */
export function evaluateOneShotPrEligibility(params: {
  readonly repo: string | undefined;
  readonly plan: ImplementationPlanOutput;
  readonly oneShotPrRepos: readonly string[];
  readonly autonomousExecuteRepos: readonly string[];
}): OneShotPrEligibilityResult {
  const { repo, plan, oneShotPrRepos, autonomousExecuteRepos } = params;
  if (repo === undefined || repo.trim().length === 0) {
    return {
      eligible: false,
      lane: 'plan_and_approve',
      reason: 'no target repository attached',
    };
  }
  if (!isRepoAllowed(repo, oneShotPrRepos)) {
    return {
      eligible: false,
      lane: 'plan_and_approve',
      reason: `repository '${repo}' is not opted into FACTORY_ONE_SHOT_PR_REPOS`,
    };
  }
  if (!isRepoAllowed(repo, autonomousExecuteRepos)) {
    return {
      eligible: false,
      lane: 'plan_and_approve',
      reason: `repository '${repo}' is not opted into FACTORY_AUTONOMOUS_EXECUTE_REPOS`,
    };
  }
  if (plan.executionMode !== 'autonomous_pr') {
    return {
      eligible: false,
      lane: 'plan_and_approve',
      reason: `plan executionMode is '${plan.executionMode}', expected 'autonomous_pr'`,
    };
  }
  if (plan.estimatedRisk !== 'low') {
    return {
      eligible: false,
      lane: 'plan_and_approve',
      reason: `plan estimatedRisk is '${plan.estimatedRisk}', expected 'low'`,
    };
  }
  const blockedFiles = plan.affectedFiles.filter(
    (filePath) => isProtectedAutoFixPath(filePath) || isSensitiveReadBlockedPath(filePath),
  );
  if (blockedFiles.length > 0) {
    return {
      eligible: false,
      lane: 'plan_and_approve',
      reason: `plan touches protected or sensitive path(s): ${blockedFiles.map((f) => normalizeRepoPath(f)).join(', ')}`,
    };
  }
  return { eligible: true, lane: 'one_shot_pr' };
}

/** Returns true only when `headRepoFullName` is present and matches `repo` (fail-closed against forks). */
export function isSameRepoPullRequest(
  repo: string,
  headRepoFullName: string | null | undefined,
): boolean {
  if (headRepoFullName === null || headRepoFullName === undefined) {
    return false;
  }
  return headRepoFullName.trim().toLowerCase() === repo.trim().toLowerCase();
}

/** Returns true when a PR carries an explicit `no-autofix` opt-out label. */
export function hasNoAutoFixLabel(labels: readonly string[]): boolean {
  return labels.some((label) => NO_AUTOFIX_LABELS.has(label.trim().toLowerCase()));
}

/**
 * Deduplicates findings across lenses by `(file, proximity within 5 lines, category)` and sorts by
 * severity. A merged finding carries a prior-round finding forward when any lens referenced one of
 * `priorFindings` by number, or when it shares a prior finding's file and category. The second rule
 * keeps a re-reported finding blocking even when the lens omits its reference.
 */
export function consolidateLensFindings(
  results: readonly LensReviewResult[],
  priorFindings: readonly ReviewFinding[],
): readonly ConsolidatedFinding[] {
  const merged: Array<{
    finding: ReviewLensFinding;
    sources: Set<ReviewRuntimeId>;
    carriedForward: boolean;
  }> = [];

  for (const result of results) {
    for (const rawFinding of result.output.findings) {
      const finding: ReviewLensFinding = {
        ...rawFinding,
        file: normalizeRepoPath(rawFinding.file),
      };
      const carriedForward =
        (finding.priorFindingRef !== null && finding.priorFindingRef <= priorFindings.length) ||
        priorFindings.some(
          (prior) =>
            normalizeRepoPath(prior.file) === finding.file &&
            prior.category.toLowerCase() === finding.category.toLowerCase(),
        );
      const existing = merged.find(
        (entry) =>
          entry.finding.file === finding.file &&
          Math.abs(entry.finding.line - finding.line) <= 5 &&
          entry.finding.category.toLowerCase() === finding.category.toLowerCase(),
      );
      if (existing !== undefined) {
        existing.sources.add(result.runtime);
        existing.carriedForward ||= carriedForward;
        if (SEVERITY_RANK[finding.severity] < SEVERITY_RANK[existing.finding.severity]) {
          existing.finding = finding;
        }
      } else {
        merged.push({
          finding,
          sources: new Set([result.runtime]),
          carriedForward,
        });
      }
    }
  }

  const ordered = merged.toSorted((left, right) => {
    const sevDiff = SEVERITY_RANK[left.finding.severity] - SEVERITY_RANK[right.finding.severity];
    if (sevDiff !== 0) {
      return sevDiff;
    }
    const fileDiff = left.finding.file.localeCompare(right.finding.file);
    if (fileDiff !== 0) {
      return fileDiff;
    }
    return left.finding.line - right.finding.line;
  });

  return ordered.map((entry, idx) => ({
    severity: entry.finding.severity,
    category: entry.finding.category,
    file: entry.finding.file,
    line: entry.finding.line,
    problem: entry.finding.problem,
    consequence: entry.finding.consequence,
    remedy: entry.finding.remedy,
    confidence: entry.finding.confidence,
    id: idx + 1,
    sources: [...entry.sources].toSorted(),
    carriedForward: entry.carriedForward,
  }));
}

/** Returns findings that warrant blocking / auto-fixing under the configured policy. */
export function selectActionableFindings<T extends AttributedFinding>(
  findings: readonly T[],
  blockOnAll: boolean,
): readonly T[] {
  if (blockOnAll) {
    return findings;
  }
  return findings.filter((finding) => BLOCKING_SEVERITIES.has(finding.severity));
}

/** Returns true when a PR's re-reviews have blocked `REVIEW_ESCALATION_CAP_ROUNDS` times in a row. */
export function isReviewEscalationCapped(blockingRounds: number): boolean {
  return blockingRounds >= REVIEW_ESCALATION_CAP_ROUNDS;
}

/** Actionable findings split by the re-review escalation cap. */
export interface EscalationCapResult {
  readonly blocking: readonly ConsolidatedFinding[];
  /** New, non-`blocker` findings the cap published as notes instead of blocking. */
  readonly held: readonly ConsolidatedFinding[];
}

/**
 * Applies the re-review escalation cap to severity-actionable findings. While capped, findings that
 * carry a prior-round finding forward and `blocker` findings still block; other new findings are held.
 */
export function applyReviewEscalationCap(
  actionable: readonly ConsolidatedFinding[],
  capped: boolean,
): EscalationCapResult {
  if (!capped) {
    return { blocking: actionable, held: [] };
  }
  const blocking: ConsolidatedFinding[] = [];
  const held: ConsolidatedFinding[] = [];
  for (const finding of actionable) {
    if (finding.carriedForward || finding.severity === 'blocker') {
      blocking.push(finding);
    } else {
      held.push(finding);
    }
  }
  return { blocking, held };
}

/** Input parameters for `buildIncrementalReviewScope`. */
export interface BuildIncrementalReviewScopeParams {
  readonly round: number;
  readonly priorBlockingFindings: readonly ReviewFinding[];
  readonly baseSha: string;
  readonly previousHeadSha?: string | null;
  readonly currentHeadSha: string;
  readonly incrementalDiff?: string;
}

/** Deterministic review prompt scope for Round 1 (full diff) and Round 2+ (incremental fix diff). */
export interface IncrementalReviewScope {
  readonly mode: 'full' | 'incremental';
  readonly round: number;
  readonly baseSha: string;
  readonly diffBaseSha: string;
  readonly headSha: string;
  readonly escalationCapped: boolean;
  readonly priorBlockingFindings: readonly ReviewFinding[];
  readonly focusDiff: string;
  readonly instructions: readonly string[];
  readonly promptSection: string;
}

function validateStrictReviewSha(raw: string, label: string): string {
  const parsed = gitShaSchema.safeParse(raw);
  if (!parsed.success) {
    throw new PermanentFactoryError(`Invalid ${label}: expected 40-character hex commit SHA`);
  }
  return parsed.data;
}

/**
 * Builds a deterministic review scope for PR/pre-push review rounds.
 * - Round 1: full diff scope (`baseSha..currentHeadSha`).
 * - Round 2+: strictly scoped incremental scope focused on verifying resolution of
 *   `priorBlockingFindings` plus the incremental fix diff (`previousHeadSha..currentHeadSha`),
 *   with explicit anti-churn directives preventing newly invented non-blocker redesigns.
 */
export function buildIncrementalReviewScope(
  params: BuildIncrementalReviewScopeParams,
): IncrementalReviewScope {
  if (!Number.isSafeInteger(params.round) || params.round < 1) {
    throw new PermanentFactoryError(
      `Invalid review round '${String(params.round)}': expected positive integer >= 1`,
    );
  }
  const baseSha = validateStrictReviewSha(params.baseSha, 'baseSha');
  const headSha = validateStrictReviewSha(params.currentHeadSha, 'currentHeadSha');
  const rawDiff = params.incrementalDiff ?? '';
  const focusDiff = diffPreview(rawDiff);

  if (params.round === 1) {
    const instructions: readonly string[] = [
      `Review the full diff (${baseSha.slice(0, 12)}..${headSha.slice(0, 12)}) for correctness, security, and soundness defects.`,
      'Report only concrete, evidence-backed findings with actionable remedies.',
    ];
    const promptLines: string[] = [
      '### Full Review Scope (Round 1)',
      `Commit range: \`${baseSha}..${headSha}\``,
      '',
      '#### Directives',
      ...instructions.map((line) => `- ${line}`),
    ];
    if (focusDiff.trim().length > 0) {
      promptLines.push('', '#### Diff', '```diff', focusDiff, '```');
    }
    return {
      mode: 'full',
      round: 1,
      baseSha,
      diffBaseSha: baseSha,
      headSha,
      escalationCapped: false,
      priorBlockingFindings: [],
      focusDiff,
      instructions,
      promptSection: promptLines.join('\n'),
    };
  }

  if (params.previousHeadSha === undefined || params.previousHeadSha === null) {
    throw new PermanentFactoryError(
      `Incremental Round ${params.round} review scope requires a valid 40-character previousHeadSha`,
    );
  }
  const previousHeadSha = validateStrictReviewSha(params.previousHeadSha, 'previousHeadSha');
  const normalizedPrior: readonly ReviewFinding[] = params.priorBlockingFindings.map(
    (finding): ReviewFinding => ({
      ...finding,
      file: normalizeRepoPath(finding.file),
    }),
  );
  const escalationCapped = isReviewEscalationCapped(params.round - 1);

  const instructions: string[] = [
    `Focus strictly on verifying resolution of the ${normalizedPrior.length} prior blocking finding(s) and inspecting the incremental fix diff (${previousHeadSha.slice(0, 12)}..${headSha.slice(0, 12)}).`,
    'Do not invent fresh non-blocker architectural redesigns, speculative refactors, or unrelated style nitpicks on Round 2+.',
    'Report only unresolved prior blocking findings or genuine defects introduced in the incremental fix diff.',
  ];
  if (escalationCapped) {
    instructions.push(
      `Re-review escalation cap is active (>= ${REVIEW_ESCALATION_CAP_ROUNDS} blocking rounds): only findings carried forward from prior rounds or true 'blocker' defects may block merge.`,
    );
  }

  const promptLines: string[] = [
    `### Incremental Re-Review Scope (Round ${params.round})`,
    `Base: \`${baseSha}\` | Incremental Fix Diff: \`${previousHeadSha}..${headSha}\``,
    `Escalation Cap Active: ${escalationCapped ? 'yes' : 'no'}`,
    '',
    '#### Directives',
    ...instructions.map((line) => `- ${line}`),
    '',
    `#### Prior Blocking Findings (${normalizedPrior.length})`,
  ];
  if (normalizedPrior.length === 0) {
    promptLines.push('- (none)');
  } else {
    normalizedPrior.forEach((finding, idx) => {
      promptLines.push(
        `- #${idx + 1} [${finding.severity.toUpperCase()}] \`${finding.file}:${finding.line}\` (${finding.category}) — ${finding.problem} Remedy: ${finding.remedy}`,
      );
    });
  }
  if (focusDiff.trim().length > 0) {
    promptLines.push('', '#### Incremental Fix Diff', '```diff', focusDiff, '```');
  }

  return {
    mode: 'incremental',
    round: params.round,
    baseSha,
    diffBaseSha: previousHeadSha,
    headSha,
    escalationCapped,
    priorBlockingFindings: normalizedPrior,
    focusDiff,
    instructions,
    promptSection: promptLines.join('\n'),
  };
}

/**
 * Picks which warm reviewer session owns remediation and assigns the complementary runtime as the
 * independent cross-model rechecker.
 *
 * Requires both `'claude'` and `'codex'` to be available so the fixer and rechecker are always
 * distinct models.
 */
export function selectPrimaryFixAndRecheckRuntimes(
  actionable: readonly AttributedFinding[],
  availableRuntimes: readonly ReviewRuntimeId[],
): { readonly fixer: ReviewRuntimeId; readonly rechecker: ReviewRuntimeId } {
  const hasClaude = availableRuntimes.includes('claude');
  const hasCodex = availableRuntimes.includes('codex');
  if (!hasClaude || !hasCodex) {
    throw new PermanentFactoryError(
      `Cross-model remediation requires both 'claude' and 'codex' sessions (available: ${availableRuntimes.join(', ') || 'none'})`,
    );
  }

  let claudeBest = Number.POSITIVE_INFINITY;
  let codexBest = Number.POSITIVE_INFINITY;
  let claudeCount = 0;
  let codexCount = 0;

  for (const finding of actionable) {
    const rank = SEVERITY_RANK[finding.severity];
    if (finding.sources.includes('claude')) {
      claudeCount += 1;
      claudeBest = Math.min(claudeBest, rank);
    }
    if (finding.sources.includes('codex')) {
      codexCount += 1;
      codexBest = Math.min(codexBest, rank);
    }
  }

  if (codexCount > 0 && claudeCount === 0) {
    return { fixer: 'codex', rechecker: 'claude' };
  }
  if (claudeCount > 0 && codexCount === 0) {
    return { fixer: 'claude', rechecker: 'codex' };
  }
  if (codexBest < claudeBest) {
    return { fixer: 'codex', rechecker: 'claude' };
  }
  return { fixer: 'claude', rechecker: 'codex' };
}

/**
 * Fail-closed shared-head commit status aggregation across all open PRs pointing at the same SHA.
 * Any open PR with `'action_required'` or no recorded conclusion (`null`) fails the shared status.
 */
export function aggregateHeadCommitConclusion(
  conclusions: readonly (PrReviewConclusion | null)[],
): PrReviewConclusion {
  if (conclusions.length === 0) {
    return 'action_required';
  }
  let sawSuccess = false;
  for (const conclusion of conclusions) {
    if (conclusion === null || conclusion === 'action_required') {
      return 'action_required';
    }
    if (conclusion === 'success') {
      sawSuccess = true;
    }
  }
  return sawSuccess ? 'success' : 'neutral';
}

/** Detects maintainer `break glass` override command in a PR comment body. */
export function isBreakGlassComment(commentBody: string): boolean {
  return /(?:^|\n)\s*(?:\/\s*)?break[- ]glass\b/i.test(commentBody);
}

/** Detects explicit `/review` re-trigger command in a PR comment body. */
export function isManualReviewComment(commentBody: string): boolean {
  return /(?:^|\n)\s*\/review\b/i.test(commentBody);
}

/** Parsed slash command from a non-PR GitHub issue comment. */
export type IssueCommentCommand =
  | { readonly kind: 'triage' }
  | { readonly kind: 'plan' }
  | {
      readonly kind: 'approve';
      readonly approvedDigest?: string;
      readonly approvedSha?: string;
      readonly modeOverride?: IssuePlanExecutionMode;
      readonly targetCoordinatorOverride?: string;
    }
  | { readonly kind: 'revise'; readonly feedback: string }
  | { readonly kind: 'cancel' };

/**
 * Parses a Factory issue-intake slash command (`/triage`, `/plan`, `/approve`, `/approve pr`,
 * `/approve delegate [coordinator]`, `/revise <feedback>`, `/cancel`) from a comment body,
 * ignoring fenced code blocks and quoted lines.
 */
export function parseIssueCommentCommand(commentBody: string): IssueCommentCommand | null {
  const lines = commentBody.replaceAll('\r\n', '\n').split('\n');
  let inFence = false;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const rawLine = lines[idx] ?? '';
    const trimmed = rawLine.trim();
    if (trimmed.startsWith('```') || trimmed.startsWith('~~~')) {
      inFence = !inFence;
      continue;
    }
    if (inFence || trimmed.length === 0 || trimmed.startsWith('>')) {
      continue;
    }
    if (!trimmed.startsWith('/')) {
      continue;
    }

    if (/^\/triage(?:\s|$)/i.test(trimmed)) {
      return { kind: 'triage' };
    }
    if (/^\/plan(?:\s|$)/i.test(trimmed)) {
      return { kind: 'plan' };
    }
    if (/^\/cancel(?:\s|$)/i.test(trimmed)) {
      return { kind: 'cancel' };
    }

    const approveMatch = /^\/approve(?:\s+(.*))?$/i.exec(trimmed);
    if (approveMatch !== null) {
      const args = (approveMatch[1] ?? '').trim();
      const binding = /(?:^|\s)([a-f0-9]{64})@([a-f0-9]{40})$/i.exec(args);
      const approval = binding?.[1] === undefined || binding[2] === undefined ? {} : {
        approvedDigest: binding[1].toLowerCase(),
        approvedSha: binding[2].toLowerCase(),
      };
      const rest = binding === null ? args : args.slice(0, binding.index).trim();
      if (rest.length === 0) {
        return { kind: 'approve', ...approval };
      }
      const tokens = rest.split(/\s+/);
      const subcommand = (tokens[0] ?? '').toLowerCase();
      if (subcommand === 'pr' && tokens.length === 1) {
        return { kind: 'approve', ...approval, modeOverride: 'autonomous_pr' };
      }
      if (subcommand === 'delegate' && tokens.length <= 2) {
        const rawTarget = tokens[1]?.toLowerCase();
        if (rawTarget !== undefined && !coordinatorNameSchema.safeParse(rawTarget).success) {
          return null;
        }
        return {
          kind: 'approve',
          ...approval,
          modeOverride: 'delegate_coordinator',
          ...(rawTarget !== undefined && rawTarget.length > 0
            ? { targetCoordinatorOverride: rawTarget }
            : {}),
        };
      }
      return null;
    }

    const reviseMatch = /^\/revise(?:\s+(.*))?$/i.exec(trimmed);
    if (reviseMatch !== null) {
      const firstLine = (reviseMatch[1] ?? '').trim();
      const tailLines: string[] = [];
      for (let j = idx + 1; j < lines.length; j += 1) {
        const nextLine = lines[j] ?? '';
        if (nextLine.trim().startsWith('```') || nextLine.trim().startsWith('~~~')) {
          break;
        }
        tailLines.push(nextLine);
      }
      const combined = [firstLine, tailLines.join('\n').trim()]
        .filter((part) => part.length > 0)
        .join('\n')
        .trim();
      if (combined.length > 0) {
        return { kind: 'revise', feedback: combined.slice(0, 8_000) };
      }
      return null;
    }
  }

  return null;
}

/** Returns true when `resolvedTarget` stays strictly within `resolvedRoot`. */
export function isPathContainedInRoot(resolvedTarget: string, resolvedRoot: string): boolean {
  const normalizedTarget = path.resolve(resolvedTarget);
  const normalizedRoot = path.resolve(resolvedRoot);
  return (
    normalizedTarget === normalizedRoot ||
    normalizedTarget.startsWith(`${normalizedRoot}${path.sep}`)
  );
}
