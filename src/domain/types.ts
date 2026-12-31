/**
 * @fileoverview Core domain types for PR review, warm-session auto-fix, sandbox verification, and GitOps deployment.
 */

export const ZERO_GIT_COMMIT_SHA = '0000000000000000000000000000000000000000';

export const REVIEW_RUNTIMES = ['claude', 'codex', 'noodlbox-pr-review'] as const;
export type ReviewRuntimeId = (typeof REVIEW_RUNTIMES)[number];

export const REVIEW_LENS_NAMES = [
  'best-practices-reviewer',
  'senior-code-reviewer',
  'noodlbox-pr-review',
] as const;
export type ReviewLensName = (typeof REVIEW_LENS_NAMES)[number];

export const REVIEW_SEVERITIES = ['blocker', 'high', 'medium', 'low', 'nit'] as const;
export type ReviewSeverity = (typeof REVIEW_SEVERITIES)[number];

export const REVIEW_CONFIDENCES = ['high', 'medium', 'low'] as const;
export type ReviewConfidence = (typeof REVIEW_CONFIDENCES)[number];

export type PrCommentCommand = 'review' | 'break_glass';

export interface PrReviewRequest {
  readonly tenantId?: string;
  readonly repo: string;
  readonly prNumber: number;
  readonly headSha: string;
  readonly baseSha: string;
  readonly headRef: string;
  readonly baseRef: string;
  readonly title: string;
  readonly body: string;
  readonly author: string;
  readonly deliveryId: string;
  readonly triggerEvent: 'pull_request' | 'issue_comment' | 'check_run';
  readonly autofixCommit?: boolean;
  readonly command?: PrCommentCommand;
  readonly commandAuthor?: string;
  readonly commandCommentId?: number;
  readonly labels?: readonly string[];
}

export interface PullRequestSnapshot {
  readonly repo: string;
  readonly prNumber: number;
  readonly state: 'open' | 'closed';
  readonly draft: boolean;
  readonly headSha: string;
  readonly baseSha: string;
  readonly headRef: string;
  readonly baseRef: string;
  readonly headRepoFullName: string | null;
  readonly defaultBranch?: string;
  readonly title: string;
  readonly body: string;
  readonly author: string;
  readonly labels: readonly string[];
}

export type AutoFixEligibilityResult =
  | { readonly eligible: true }
  | { readonly eligible: false; readonly reason: string };

export interface ChangedFileEntry {
  readonly status: 'A' | 'M' | 'D' | 'R' | 'C' | 'T';
  readonly path: string;
  readonly previousPath?: string;
  readonly similarity?: number;
  readonly additions: number;
  readonly deletions: number;
}

export interface PreparedPrWorkspace {
  readonly worktreeDir: string;
  readonly sessionDir: string;
  readonly baseSha: string;
  readonly headSha: string;
  readonly changedFiles: readonly ChangedFileEntry[];
  readonly diffStat: string;
  readonly diffText: string;
  readonly diffTruncated: boolean;
  readonly fullDiffPath?: string;
  readonly priorFindings: readonly ReviewFinding[];
}

export const REVIEW_EVIDENCE_TIERS = [0, 1, 2] as const;
export type ReviewEvidenceTier = (typeof REVIEW_EVIDENCE_TIERS)[number];

export interface ReviewFinding {
  readonly severity: ReviewSeverity;
  readonly category: string;
  readonly file: string;
  readonly line: number;
  readonly problem: string;
  readonly consequence: string;
  readonly remedy: string;
  readonly confidence: ReviewConfidence;
  readonly evidenceTier?: ReviewEvidenceTier;
  readonly reproCommand?: string;
  readonly failureTrace?: string;
  readonly refutationCondition?: string;
}

/**
 * A Turn 1 lens finding. `priorFindingRef` is the 1-based number of the prior-round finding this
 * re-reports as still unresolved, or `null` when the finding is new in this round.
 */
export interface ReviewLensFinding extends ReviewFinding {
  readonly priorFindingRef: number | null;
}

export interface ReviewLensOutput {
  readonly summary: string;
  readonly findings: readonly ReviewLensFinding[];
  readonly openQuestions: readonly string[];
  readonly checkedScope: string;
}

export interface AttributedFinding extends ReviewFinding {
  readonly id: number;
  readonly sources: readonly ReviewRuntimeId[];
}

/** A cross-lens consolidated Turn 1 finding that records whether it carries a prior-round finding forward. */
export interface ConsolidatedFinding extends AttributedFinding {
  readonly carriedForward: boolean;
}

export interface LensReviewResult {
  readonly runtime: ReviewRuntimeId;
  readonly lens: ReviewLensName;
  readonly sessionId: string;
  readonly output: ReviewLensOutput;
  readonly durationMs: number;
}

export interface WarmFixDisposition {
  readonly findingId: number;
  readonly status: 'fixed' | 'not_fixed' | 'false_positive';
  readonly reason: string;
  readonly files: readonly string[];
}

export interface WarmFixOutput {
  readonly commitTitle: string;
  readonly summary: string;
  readonly dispositions: readonly WarmFixDisposition[];
}

export interface WarmFixResult {
  readonly runtime: ReviewRuntimeId;
  readonly sessionId: string;
  readonly output: WarmFixOutput;
  readonly changedFiles: readonly string[];
  readonly patchText: string;
  readonly durationMs: number;
}

export interface RecheckOutput {
  readonly approved: boolean;
  readonly summary: string;
  readonly remainingFindings: readonly ReviewFinding[];
}

export interface RecheckResult {
  readonly runtime: ReviewRuntimeId;
  readonly sessionId: string;
  readonly output: RecheckOutput;
  readonly durationMs: number;
}

export type PrReviewPhase =
  | 'queued'
  | 'preparing'
  | 'reviewing'
  | 'fixing'
  | 'verifying'
  | 'rechecking'
  | 'pushing'
  | 'publishing'
  | 'completed';

export type PrReviewConclusion = 'success' | 'action_required' | 'neutral';

export interface PrReviewState {
  readonly phase: PrReviewPhase;
  readonly repo: string;
  readonly prNumber: number;
  readonly headSha: string;
  readonly detail: string;
  readonly updatedAt: string;
  readonly autoFixSha?: string;
  readonly conclusion?: PrReviewConclusion;
}

export interface PrReviewReport {
  readonly repo: string;
  readonly prNumber: number;
  readonly headSha: string;
  readonly finalSha: string;
  readonly conclusion: PrReviewConclusion;
  readonly breakGlassAuthor?: string;
  readonly findings: readonly AttributedFinding[];
  /** IDs of `findings` the re-review escalation cap published as non-blocking notes. */
  readonly heldFindingIds?: readonly number[];
  readonly remainingFindings: readonly ReviewFinding[];
  readonly autoFixRounds: number;
  readonly autoFixSha?: string;
  readonly primaryFixRuntime?: ReviewRuntimeId;
  readonly verificationSummary?: string;
  readonly statusUrl?: string;
  readonly commentUrl?: string;
  readonly checkRunUrl?: string;
  readonly autofixWorkflowId?: string;
  readonly summary: string;
}

export type PrAutofixPhase =
  | 'queued'
  | 'fixing'
  | 'rechecking'
  | 'verifying'
  | 'pushing'
  | 'publishing'
  | 'completed';

export type PrAutofixOutcome = 'fixed' | 'skipped' | 'failed';

export interface PrAutofixState {
  readonly phase: PrAutofixPhase;
  readonly repo: string;
  readonly prNumber: number;
  readonly headSha: string;
  readonly detail: string;
  readonly updatedAt: string;
  readonly autoFixSha?: string;
  readonly outcome?: PrAutofixOutcome;
}

export interface PrAutofixRequest {
  readonly tenantId?: string;
  readonly request: PrReviewRequest;
  readonly actionable: readonly AttributedFinding[];
  readonly fixer: ReviewRuntimeId;
  readonly rechecker: ReviewRuntimeId;
  readonly fixerSessionId: string;
  readonly recheckerSessionId?: string;
  readonly contractSnapshot: string | null;
  readonly worktreeDir?: string;
  readonly sessionDir?: string;
  readonly fullDiffPath?: string;
  readonly runRoot?: string;
  readonly baseSha?: string;
  readonly diffStat?: string;
  readonly diffText?: string;
  readonly diffTruncated?: boolean;
  readonly changedFiles?: readonly ChangedFileEntry[];
  readonly priorFindings?: readonly ReviewFinding[];
}

export interface PrAutofixReport {
  readonly repo: string;
  readonly prNumber: number;
  readonly headSha: string;
  readonly finalSha: string;
  readonly outcome: PrAutofixOutcome;
  readonly autoFixRounds: number;
  readonly autoFixSha?: string;
  readonly primaryFixRuntime: ReviewRuntimeId;
  readonly recheckRuntime: ReviewRuntimeId;
  readonly remainingFindings: readonly ReviewFinding[];
  readonly verificationSummary?: string;
  readonly statusUrl?: string;
  readonly summary: string;
}

export interface PrReviewHistoryRecord {
  readonly repo: string;
  readonly prNumber: number;
  readonly headSha: string;
  readonly conclusion: PrReviewConclusion;
  readonly findings: readonly ReviewFinding[];
  readonly updatedAt: string;
}

/** Latest review state of one PR, with the number of consecutive blocking reviews ending at `headSha`. */
export interface LastPrReviewHistory extends PrReviewHistoryRecord {
  readonly blockingRounds: number;
}

export interface GitopsDeployRequest {
  readonly repo: string;
  readonly ref: string;
  readonly headSha: string;
  readonly deliveryId: string;
  readonly pusher: string;
}

export interface GitopsDeployRunResult {
  readonly scriptPath: string;
  readonly durationMs: number;
  readonly stdoutSummary: string;
  readonly handoffStatusFile?: string;
  readonly supersededBySha?: string;
}

export type GitopsCutoverStatus =
  | { readonly state: 'pending' }
  | { readonly state: 'succeeded'; readonly convergedSha: string }
  | { readonly state: 'superseded'; readonly supersededBySha: string }
  | { readonly state: 'failed'; readonly detail: string };

export interface GitopsDeployReport {
  readonly repo: string;
  readonly ref: string;
  readonly headSha: string;
  readonly outcome: 'deployed' | 'superseded';
  readonly supersededBySha?: string;
  readonly durationMs: number;
  readonly summary: string;
}

export type PrMergeTrainTriggerEvent =
  | 'pull_request'
  | 'status'
  | 'check_suite'
  | 'manual';

export interface PrMergeTrainRequest {
  readonly tenantId?: string;
  readonly repo: string;
  readonly prNumber: number;
  readonly deliveryId: string;
  readonly triggerEvent: PrMergeTrainTriggerEvent;
  readonly headSha?: string;
}

export type PrMergeTrainPhase =
  | 'queued'
  | 'checking'
  | 'updating_branch'
  | 'waiting_for_checks'
  | 'merging'
  | 'finalizing'
  | 'completed';

export type PrMergeTrainOutcome =
  | 'merged'
  | 'already_merged'
  | 'closed'
  | 'ineligible'
  | 'conflict'
  | 'checks_failed'
  | 'blocked'
  | 'timed_out'
  | 'max_updates_exceeded';

export interface PrMergeTrainState {
  readonly phase: PrMergeTrainPhase;
  readonly repo: string;
  readonly prNumber: number;
  readonly headSha?: string;
  readonly detail: string;
  readonly updateAttempts: number;
  readonly updatedAt: string;
  readonly outcome?: PrMergeTrainOutcome;
}

export interface PrMergeTrainReport {
  readonly repo: string;
  readonly prNumber: number;
  readonly headSha?: string;
  readonly mergeCommitSha?: string;
  readonly outcome: PrMergeTrainOutcome;
  readonly updateAttempts: number;
  readonly successorWorkflowId?: string;
  readonly summary: string;
}

export interface CommitStatusContextSnapshot {
  readonly kind: 'status';
  readonly context: string;
  readonly state: string;
}

export interface CommitCheckRunSnapshot {
  readonly kind: 'check_run';
  readonly name: string;
  readonly status: string;
  readonly conclusion: string | null;
}

export type CommitCheckSnapshot = CommitStatusContextSnapshot | CommitCheckRunSnapshot;

export interface PullRequestMergeInspection {
  readonly repo: string;
  readonly prNumber: number;
  readonly state: 'OPEN' | 'CLOSED' | 'MERGED';
  readonly isDraft: boolean;
  readonly isCrossRepository: boolean;
  readonly baseRefName: string;
  readonly baseRefOid?: string;
  readonly defaultBranch: string;
  readonly headRefName: string;
  readonly headRefOid: string;
  readonly title: string;
  readonly mergeable: 'MERGEABLE' | 'CONFLICTING' | 'UNKNOWN';
  readonly mergeStateStatus:
    | 'BEHIND'
    | 'BLOCKED'
    | 'CLEAN'
    | 'DIRTY'
    | 'DRAFT'
    | 'HAS_HOOKS'
    | 'UNKNOWN'
    | 'UNSTABLE';
  readonly reviewDecision: 'APPROVED' | 'CHANGES_REQUESTED' | 'REVIEW_REQUIRED' | null;
  readonly autoMergeEnabled: boolean;
  readonly labels: readonly string[];
  readonly labelsTruncated: boolean;
  readonly checks: readonly CommitCheckSnapshot[];
  readonly checksTruncated: boolean;
}

export type UpdateBranchResult =
  | { readonly updated: true; readonly message?: string }
  | { readonly updated: false; readonly reason: 'conflict' | 'head_mismatch' | 'rejected'; readonly detail: string };

export type SquashMergeResult =
  | { readonly outcome: 'merged'; readonly mergeCommitSha: string }
  | { readonly outcome: 'head_mismatch' | 'conflict' | 'not_mergeable'; readonly detail: string };

/** Adapter contract for serialized per-repo PR merge train operations against GitHub. */
/** Changed files and per-file unified diff patches inspected for PR tamper signals. */
export interface PrTamperInspectionPayload {
  readonly changedFiles: readonly ChangedFileEntry[];
  readonly filePatches: Readonly<Record<string, string>>;
}

/** PR author/pusher/approver metadata used for merge separation-of-duties verification. */
export interface PrApprovalInspectionContext {
  readonly prAuthor: string;
  readonly lastPusher?: string | null;
  readonly approver?: string | null;
  readonly commitAuthors?: readonly string[];
  readonly approvedHeadSha?: string | null;
}

export interface GithubMergeTrainAdapter {
  inspectPullRequestForMerge(params: {
    readonly tenantId?: string;
    readonly repo: string;
    readonly prNumber: number;
    readonly signal?: AbortSignal;
  }): Promise<PullRequestMergeInspection>;

  findOpenPullRequestsForCommit(params: {
    readonly tenantId?: string;
    readonly repo: string;
    readonly headSha: string;
    readonly signal?: AbortSignal;
  }): Promise<readonly number[]>;

  updatePullRequestBranch(params: {
    readonly tenantId?: string;
    readonly repo: string;
    readonly prNumber: number;
    readonly expectedHeadSha: string;
    readonly signal?: AbortSignal;
  }): Promise<UpdateBranchResult>;

  squashMergePullRequest(params: {
    readonly tenantId?: string;
    readonly repo: string;
    readonly prNumber: number;
    readonly expectedHeadSha: string;
    readonly commitTitle?: string;
    readonly signal?: AbortSignal;
  }): Promise<SquashMergeResult>;

  postMergeTrainComment(params: {
    readonly tenantId?: string;
    readonly repo: string;
    readonly prNumber: number;
    readonly body: string;
    readonly signal?: AbortSignal;
  }): Promise<void>;

  inspectPrChangesForTamper?(params: {
    readonly tenantId?: string;
    readonly repo: string;
    readonly prNumber: number;
    readonly headSha: string;
    readonly signal?: AbortSignal;
  }): Promise<PrTamperInspectionPayload | null>;

  inspectPrApprovalContext?(params: {
    readonly tenantId?: string;
    readonly repo: string;
    readonly prNumber: number;
    readonly headSha: string;
    readonly signal?: AbortSignal;
  }): Promise<PrApprovalInspectionContext | null>;
}

/** Adapter contract for executing review, warm-session fix, and warm cross-model recheck turns. */
export interface ReviewAgentRunner {
  review(params: {
    readonly runtime: ReviewRuntimeId;
    readonly lens: ReviewLensName;
    readonly workspaceDir: string;
    readonly sessionDir: string;
    readonly prompt: string;
    readonly diffFilePath?: string;
    readonly model?: string;
    readonly signal?: AbortSignal;
    readonly timeoutMs: number;
  }): Promise<LensReviewResult>;

  fixWarm(params: {
    readonly runtime: ReviewRuntimeId;
    readonly sessionId?: string;
    readonly workspaceDir: string;
    readonly sessionDir: string;
    readonly prompt: string;
    readonly model?: string;
    readonly signal?: AbortSignal;
    readonly timeoutMs: number;
  }): Promise<WarmFixResult>;

  recheckWarm(params: {
    readonly runtime: ReviewRuntimeId;
    readonly sessionId?: string;
    readonly workspaceDir: string;
    readonly sessionDir: string;
    readonly prompt: string;
    readonly model?: string;
    readonly signal?: AbortSignal;
    readonly timeoutMs: number;
  }): Promise<RecheckResult>;
}

/** Short-lived GitHub App installation token and its ISO-8601 expiry timestamp. */
export interface GithubAppInstallationToken {
  readonly token: string;
  readonly expiresAt: string;
}

/** GitHub App installation token provider scoped strictly per tenant and repository. */
export interface GithubAppTokenProvider {
  getTokenForRepo(tenantId: string, repo: string): Promise<string>;
  getTokenWithExpiryForRepo?(tenantId: string, repo: string): Promise<GithubAppInstallationToken>;
  getBotLogin(): string;
}

/** Inline file/line annotation for the GitHub Checks API. */
export interface CheckRunAnnotation {
  readonly path: string;
  readonly start_line: number;
  readonly end_line: number;
  readonly annotation_level: 'notice' | 'warning' | 'failure';
  readonly message: string;
  readonly title: string;
}

/** Parameters for publishing a native GitHub Checks API check run. */
export interface PublishCheckRunParams {
  readonly repo: string;
  readonly headSha: string;
  readonly name: string;
  readonly report: PrReviewReport;
  readonly conclusion?: 'success' | 'failure';
  readonly detailsUrl?: string;
  readonly blockingOtherPrs?: readonly number[];
  readonly signal?: AbortSignal;
}

/** Result returned after creating a GitHub Checks API check run. */
export interface PublishCheckRunResult {
  readonly checkRunId?: number;
  readonly checkRunUrl?: string;
}

/** Adapter contract for GitHub PR inspection, checkout, diff planning, push, and Check Run publication. */
export interface GithubPrAdapter {
  fetchPullRequest(params: {
    readonly repo: string;
    readonly prNumber: number;
    readonly signal?: AbortSignal;
  }): Promise<PullRequestSnapshot>;

  hasRepoPermission(params: {
    readonly repo: string;
    readonly username: string;
    readonly minLevel: 'write' | 'maintain';
    readonly signal?: AbortSignal;
  }): Promise<boolean>;

  checkAutoFixEligibility(params: {
    readonly request: PrReviewRequest;
    readonly signal?: AbortSignal;
  }): Promise<AutoFixEligibilityResult>;

  prepareWorktree(params: {
    readonly request: PrReviewRequest;
    readonly worktreeDir: string;
    readonly sessionDir: string;
    readonly priorFindings: readonly ReviewFinding[];
    readonly signal?: AbortSignal;
  }): Promise<PreparedPrWorkspace>;

  listChangedFiles(workspaceDir: string, signal?: AbortSignal): Promise<readonly string[]>;

  createAutoFixCommit(params: {
    readonly workspaceDir: string;
    readonly commitTitle: string;
    readonly commitBody: string;
    readonly signal?: AbortSignal;
  }): Promise<{ readonly commitSha: string; readonly patchText: string }>;

  pushAutoFixCommit(params: {
    readonly workspaceDir: string;
    readonly repo: string;
    readonly headRef: string;
    readonly expectedRemoteHeadSha: string;
    readonly commitSha: string;
    readonly signal?: AbortSignal;
  }): Promise<void>;

  resetWorkingTree(workspaceDir: string, headSha: string, signal?: AbortSignal): Promise<void>;

  publishReview(params: {
    readonly request: PrReviewRequest;
    readonly report: PrReviewReport;
    readonly statusContext: string;
    readonly getReviewHistory?: (
      repo: string,
      prNumber: number,
    ) => Promise<PrReviewHistoryRecord | null>;
    readonly signal?: AbortSignal;
  }): Promise<{
    readonly checkRunId?: number;
    readonly checkRunUrl?: string;
    readonly commentUrl?: string;
    readonly effectiveConclusion?: PrReviewConclusion;
    readonly blockingOtherPrs?: readonly number[];
  }>;

  publishCheckRun?(params: PublishCheckRunParams): Promise<PublishCheckRunResult>;

  publishAutofixStatus?(params: {
    readonly repo: string;
    readonly headSha: string;
    readonly statusContext: string;
    readonly state: 'success' | 'failure' | 'error' | 'pending';
    readonly description: string;
    readonly targetUrl?: string;
    readonly signal?: AbortSignal;
  }): Promise<PublishCheckRunResult>;

  cleanupWorktree(worktreeDir: string, sessionDir: string): Promise<void>;
}

/** Adapter contract for SHA-pinned GitOps deployment. */
export interface GitopsDeployAdapter {
  resolveRemoteHeadSha(repo: string, ref: string, signal?: AbortSignal): Promise<string>;
  resumeExistingDeploy(
    request: GitopsDeployRequest,
    workflowId: string,
  ): Promise<GitopsDeployRunResult | null>;
  runMainDeploy(
    request: GitopsDeployRequest,
    workflowId: string,
    signal?: AbortSignal,
  ): Promise<GitopsDeployRunResult>;
  checkDetachedCutoverStatus(
    statusFile: string,
    expectedSha: string,
  ): Promise<GitopsCutoverStatus>;
}

export const ISSUE_KINDS = ['bug', 'feature', 'chore', 'question', 'ops'] as const;
export type IssueKind = (typeof ISSUE_KINDS)[number];

export const ISSUE_PRIORITIES = ['p0', 'p1', 'p2', 'p3'] as const;
export type IssuePriority = (typeof ISSUE_PRIORITIES)[number];

export const ISSUE_ROUTES = ['ignore', 'clarify', 'actionable'] as const;
export type IssueRoute = (typeof ISSUE_ROUTES)[number];

export const ISSUE_INTAKE_LANES = [
  'ignore',
  'clarify',
  'one_shot_pr',
  'plan_and_approve',
] as const;
export type IssueIntakeLane = (typeof ISSUE_INTAKE_LANES)[number];
export type IssueIntakeStatus = IssueIntakeLane;

export const ISSUE_PLAN_EXECUTION_MODES = ['autonomous_pr', 'delegate_coordinator'] as const;
export type IssuePlanExecutionMode = (typeof ISSUE_PLAN_EXECUTION_MODES)[number];

export const ISSUE_PLAN_RISK_LEVELS = ['low', 'medium', 'high'] as const;
export type IssuePlanRiskLevel = (typeof ISSUE_PLAN_RISK_LEVELS)[number];

export type IssueIntakeSource = 'github_issue' | 'github_comment' | 'api_intake';

export type IssueIntakeTriggerMode = 'triage' | 'plan';

/** Structured output emitted by Step 1 fast issue classification (no repository checkout). */
export interface IssueClassificationOutput {
  readonly kind: IssueKind;
  readonly priority: IssuePriority;
  readonly route: IssueRoute;
  readonly labels: readonly string[];
  readonly affectedAreas: readonly string[];
  readonly summary: string;
  readonly clarifyingQuestions: readonly string[];
  readonly rationale: string;
}

/** Structured output emitted by Step 2 code-grounded implementation planning (RO Codex sandbox). */
export interface ImplementationPlanOutput {
  readonly title: string;
  readonly summary: string;
  readonly executionMode: IssuePlanExecutionMode;
  readonly targetCoordinator: string | null;
  readonly estimatedRisk: IssuePlanRiskLevel;
  readonly routingLane?: 'one_shot_pr' | 'plan_and_approve';
  readonly affectedFiles: readonly string[];
  readonly steps: readonly string[];
  readonly risks: readonly string[];
  readonly acceptanceCriteria: readonly string[];
  readonly verificationCommands: readonly string[];
}

/** Contract passed to autonomous PR execution (`plan_execute`) when a plan is approved for PR mode. */
export interface ApprovedPlanDispatchParams {
  readonly tenantId?: string;
  readonly approvedBaseSha?: string;
  readonly repo: string;
  readonly issueNumber: number;
  readonly issueTitle: string;
  readonly issueBody: string;
  readonly issueUrl?: string;
  readonly defaultBranch?: string;
  readonly plan: ImplementationPlanOutput;
  readonly approvedBy: string;
  readonly intakeWorkflowId?: string;
  readonly deliveryId: string;
}

/** Request payload accepted by `executePlanWorkflow` (aligned with `ApprovedPlanDispatchParams`). */
export type ExecutePlanRequest = ApprovedPlanDispatchParams;

/** Injectable hook dispatching an approved autonomous-PR implementation plan. */
export type DispatchApprovedPlanFn = (
  params: ApprovedPlanDispatchParams,
) => Promise<{ readonly workflowId: string }>;

/** Normalized input request for the unified `issue_intake` Temporal workflow. */
export interface IssueIntakeRequest {
  readonly triggerStrength?: 'explicit' | 'inferred';
  readonly triggerActor?: string;
  readonly tenantId?: string;
  readonly source: IssueIntakeSource;
  readonly repo?: string;
  readonly issueNumber?: number;
  readonly externalId?: string;
  readonly title: string;
  readonly body: string;
  readonly author: string;
  readonly labels?: readonly string[];
  readonly issueUrl?: string;
  readonly deliveryId: string;
  readonly triggerMode?: IssueIntakeTriggerMode;
  readonly waitForDecision?: boolean;
}

/** Reply payload sent via Temporal Update when clarifying an issue. */
export interface IssueReplyMessage {
  readonly author: string;
  readonly body: string;
  readonly commentId?: number;
  readonly receivedAt: string;
}

/** Decision payload sent via Temporal Update on an awaiting plan. */
export type PlanDecisionMessage =
  | {
      readonly kind: 'approve';
      readonly modeOverride?: IssuePlanExecutionMode;
      readonly targetCoordinatorOverride?: string;
      readonly approvedDigest?: string;
      readonly approvedSha?: string;
      readonly author: string;
      readonly commentId?: number;
      readonly deliveryId?: string;
    }
  | {
      readonly kind: 'revise';
      readonly feedback: string;
      readonly author: string;
      readonly commentId?: number;
      readonly deliveryId?: string;
    }
  | {
      readonly kind: 'cancel';
      readonly author: string;
      readonly commentId?: number;
      readonly deliveryId?: string;
    };

export type IssueIntakePhase =
  | 'queued'
  | 'classifying'
  | 'awaiting_clarification'
  | 'planning'
  | 'awaiting_approval'
  | 'dispatching'
  | 'completed';

export type IssueIntakeOutcome =
  | 'ignored'
  | 'clarification_needed'
  | 'clarification_timed_out'
  | 'planned'
  | 'one_shot_pr_dispatched'
  | 'approved_pr_dispatched'
  | 'approved_delegated'
  | 'delegation_unconfirmed'
  | 'approved_no_executor'
  | 'cancelled'
  | 'approval_timed_out'
  | 'issue_closed';

/** Live progress state exposed via Temporal query for an `issue_intake` workflow. */
export interface IssueIntakeState {
  readonly phase: IssueIntakePhase;
  readonly source: IssueIntakeSource;
  readonly repo?: string;
  readonly issueNumber?: number;
  readonly externalId?: string;
  readonly revision: number;
  readonly detail: string;
  readonly updatedAt: string;
  readonly lane?: IssueIntakeLane;
  readonly classification?: IssueClassificationOutput;
  readonly plan?: ImplementationPlanOutput;
  readonly planDigest?: string;
  readonly planBaseSha?: string;
  readonly outcome?: IssueIntakeOutcome;
}

/** Final report exposed via Temporal query and returned by `issueIntakeWorkflow`. */
export interface IssueIntakeReport {
  readonly source: IssueIntakeSource;
  readonly repo?: string;
  readonly issueNumber?: number;
  readonly externalId?: string;
  readonly outcome: IssueIntakeOutcome;
  readonly lane?: IssueIntakeLane;
  readonly classification?: IssueClassificationOutput;
  readonly plan?: ImplementationPlanOutput;
  readonly revisions: number;
  readonly approvedBy?: string;
  readonly executionMode?: IssuePlanExecutionMode;
  readonly targetCoordinator?: string;
  readonly dispatchedWorkflowId?: string;
  readonly delegationMessageId?: string;
  readonly commentUrl?: string;
  readonly summary: string;
}

/** Snapshot of a GitHub issue retrieved via REST API. */
export interface GithubIssueSnapshot {
  readonly repo: string;
  readonly issueNumber: number;
  readonly state: 'open' | 'closed';
  readonly title: string;
  readonly body: string;
  readonly author: string;
  readonly labels: readonly string[];
  readonly htmlUrl?: string;
  readonly isPullRequest: boolean;
}

/** Snapshot of a single GitHub issue comment. */
export interface GithubIssueComment {
  readonly id: number;
  readonly body: string;
  readonly author: string;
  readonly authorAssociation: string;
  readonly createdAt?: string;
  readonly updatedAt?: string;
}

/** Prepared read-only repository checkout metadata for issue planning or inspection. */
export interface PreparedIssueWorktree {
  readonly worktreeDir: string;
  readonly defaultBranch: string;
  readonly headSha: string;
}

/** Metadata returned after creating a GitHub pull request. */
export interface CreatedPullRequest {
  readonly prNumber: number;
  readonly htmlUrl: string;
  readonly headSha?: string;
}

/** Result returned after upserting an idempotent marked GitHub issue. */
export interface UpsertMarkedIssueResult {
  readonly issueNumber: number;
  readonly issueUrl?: string;
  readonly created: boolean;
}

/** Adapter contract for GitHub issue inspection, comment upserts, labeling, RO worktrees, and PR creation. */
export interface GithubIssueAdapter {
  getIssue(params: {
    readonly repo: string;
    readonly issueNumber: number;
    readonly signal?: AbortSignal;
  }): Promise<GithubIssueSnapshot>;

  listIssueComments(params: {
    readonly repo: string;
    readonly issueNumber: number;
    readonly signal?: AbortSignal;
  }): Promise<readonly GithubIssueComment[]>;

  upsertMarkedIssueComment(params: {
    readonly repo: string;
    readonly issueNumber: number;
    readonly marker: string;
    readonly body: string;
    readonly signal?: AbortSignal;
  }): Promise<{ readonly commentId: number; readonly commentUrl?: string }>;

  upsertMarkedIssue?(params: {
    readonly repo: string;
    readonly marker: string;
    readonly title: string;
    readonly body: string;
    readonly labels?: readonly string[];
    readonly signal?: AbortSignal;
  }): Promise<UpsertMarkedIssueResult>;

  addIssueLabels(params: {
    readonly repo: string;
    readonly issueNumber: number;
    readonly labels: readonly string[];
    readonly signal?: AbortSignal;
  }): Promise<void>;

  prepareReadOnlyRepoWorktree(params: {
    readonly repo: string;
    readonly worktreeDir: string;
    readonly ref?: string;
    readonly signal?: AbortSignal;
  }): Promise<PreparedIssueWorktree>;

  cleanupWorktree(worktreeDir: string): Promise<void>;

  createPullRequest(params: {
    readonly repo: string;
    readonly title: string;
    readonly body: string;
    readonly head: string;
    readonly base: string;
    readonly draft?: boolean;
    readonly signal?: AbortSignal;
  }): Promise<CreatedPullRequest>;
}

export interface PlanExecutionAgentOutput {
  readonly commitTitle: string;
  readonly prTitle: string;
  readonly summary: string;
  readonly completedSteps: readonly string[];
  readonly notes: readonly string[];
}

export interface PlanExecutionAgentResult {
  readonly sessionId: string;
  readonly output: PlanExecutionAgentOutput;
  readonly durationMs: number;
}

export interface PreparedPlanWorkspace {
  readonly worktreeDir: string;
  readonly sessionDir: string;
  readonly defaultBranch: string;
  readonly baseSha: string;
  readonly branchName: string;
}

export type PlanExecutePhase =
  | 'queued'
  | 'checking_policy'
  | 'preparing'
  | 'executing'
  | 'verifying'
  | 'pushing'
  | 'opening_pr'
  | 'reporting'
  | 'completed';

export type PlanExecuteFailureOutcome =
  | 'no_changes'
  | 'protected_path_rejected'
  | 'verification_failed'
  | 'verification_uncovered'
  | 'holdout_failed';

export type PlanExecuteOutcome =
  | 'pr_opened'
  | 'declined_mode'
  | 'declined_opt_in'
  | PlanExecuteFailureOutcome;

export interface PlanExecuteState {
  readonly phase: PlanExecutePhase;
  readonly repo: string;
  readonly issueNumber: number;
  readonly branchName?: string;
  readonly round?: number;
  readonly detail: string;
  readonly updatedAt: string;
  readonly prNumber?: number;
  readonly prUrl?: string;
  readonly outcome?: PlanExecuteOutcome;
}

export interface PlanExecuteReport {
  readonly repo: string;
  readonly issueNumber: number;
  readonly outcome: PlanExecuteOutcome;
  readonly branchName?: string;
  readonly baseBranch?: string;
  readonly baseSha?: string;
  readonly commitSha?: string;
  readonly prNumber?: number;
  readonly prUrl?: string;
  readonly issueCommentUrl?: string;
  readonly changedFiles: readonly string[];
  readonly roundsAttempted: number;
  readonly verifiedCommands: readonly string[];
  readonly verificationSummary?: string;
  readonly holdoutStatus?: HoldoutVerifyStatus;
  readonly holdoutSummary?: string;
  readonly summary: string;
}

/** Adapter contract for executing an approved implementation plan in an isolated Codex RW sandbox. */
export interface PlanExecutorAgentRunner {
  executePlan(params: {
    readonly workspaceDir: string;
    readonly sessionDir: string;
    readonly prompt: string;
    readonly resumeSessionId?: string;
    readonly model?: string;
    readonly signal?: AbortSignal;
    readonly timeoutMs: number;
  }): Promise<PlanExecutionAgentResult>;
}

/** Adapter contract for autonomous plan-execution branch preparation, recoverable commits, non-force push, SHA-verified PR creation, and idempotent issue comments. */
export interface PlanExecuteGithubAdapter {
  prepareFeatureBranch(params: {
    readonly repo: string;
    readonly issueNumber: number;
    readonly branchName: string;
    readonly defaultBranch?: string;
    readonly worktreeDir: string;
    readonly sessionDir: string;
    readonly signal?: AbortSignal;
  }): Promise<PreparedPlanWorkspace>;

  listChangedFiles(workspaceDir: string, signal?: AbortSignal): Promise<readonly string[]>;

  resetWorkingTree(workspaceDir: string, baseSha: string, signal?: AbortSignal): Promise<void>;

  candidateTree(workspaceDir: string, signal?: AbortSignal): Promise<string>;

  commitChanges(params: {
    readonly verifiedTree?: string;
    readonly workspaceDir: string;
    readonly sessionDir: string;
    readonly baseSha: string;
    readonly commitTitle: string;
    readonly commitBody: string;
    readonly signal?: AbortSignal;
  }): Promise<{
    readonly commitSha: string;
    readonly changedFiles: readonly string[];
    readonly patchText: string;
  }>;

  pushNewBranch(params: {
    readonly workspaceDir: string;
    readonly repo: string;
    readonly branchName: string;
    readonly baseSha: string;
    readonly commitSha: string;
    readonly signal?: AbortSignal;
  }): Promise<void>;

  createPullRequest(params: {
    readonly repo: string;
    readonly headBranch: string;
    readonly baseBranch: string;
    readonly expectedHeadSha: string;
    readonly title: string;
    readonly body: string;
    readonly signal?: AbortSignal;
  }): Promise<{ readonly prNumber: number; readonly prUrl: string; readonly headSha: string }>;

  upsertMarkedIssueComment(params: {
    readonly repo: string;
    readonly issueNumber: number;
    readonly marker: string;
    readonly body: string;
    readonly signal?: AbortSignal;
  }): Promise<{ readonly commentId: number; readonly commentUrl?: string }>;

  cleanupWorktree(worktreeDir: string, sessionDir: string): Promise<void>;
}

/** Input parameters for deterministic pre-hydration of repository context. */
export interface ContextHydrateParams {
  readonly workspaceDir: string;
  readonly repo: string;
  readonly tenantId?: string;
  readonly issueTitle: string;
  readonly issueBody: string;
  readonly signal?: AbortSignal;
}

/** A single workspace-contained file snippet included in pre-hydrated context. */
export interface HydratedFileSnippet {
  readonly path: string;
  readonly content: string;
  readonly truncated: boolean;
  readonly byteLength: number;
}

/** Result returned by `ContextHydrator.hydrate`. */
export interface HydratedContextResult {
  readonly summary: string;
  readonly files: readonly HydratedFileSnippet[];
  readonly nbxSummary?: string;
  readonly totalBytes: number;
}

/** Adapter contract for deterministic pre-hydration of repository docs, mentioned files, and optional `nbx` context. */
export interface ContextHydrator {
  hydrate(params: ContextHydrateParams): Promise<HydratedContextResult>;
}

export type HoldoutVerifyStatus = 'passed' | 'failed' | 'skipped_no_holdout';

/** Single blind holdout check specification stored under `<FACTORY_HOLDOUT_ROOT>/<owner>/<repo>/holdout.json`. */
export interface HoldoutCheckSpec {
  readonly name: string;
  readonly command: string | readonly string[];
  readonly timeoutMs?: number;
}

/** Validated blind holdout verification contract loaded outside the agent workspace. */
export interface HoldoutContract {
  readonly version: 1;
  readonly checks: readonly HoldoutCheckSpec[];
}

/** Per-check execution outcome from `HoldoutVerifier.verify`. */
export interface HoldoutCheckOutcome {
  readonly name: string;
  readonly passed: boolean;
  readonly exitCode: number | null;
  readonly durationMs: number;
}

/** Aggregate result returned by `HoldoutVerifier.verify`. */
export interface HoldoutVerifyResult {
  readonly status: HoldoutVerifyStatus;
  readonly summary: string;
  readonly checks: readonly HoldoutCheckOutcome[];
  readonly durationMs: number;
}

/** Adapter contract for executing blind holdout checks against a candidate worktree. */
export interface HoldoutVerifier {
  verify(params: {
    readonly repo: string;
    readonly workspaceDir: string;
    readonly timeoutMs?: number;
    readonly signal?: AbortSignal;
  }): Promise<HoldoutVerifyResult>;
}

export const MEMORY_IMPROVEMENT_TARGETS = [
  'lint_rule',
  'agents_md',
  'ci_check',
  'skill_rule',
  'architecture',
] as const;
export type MemoryImprovementTarget = (typeof MEMORY_IMPROVEMENT_TARGETS)[number];

/** Deterministic cluster of recurring actionable PR review findings for one category. */
export interface MemoryLoopFindingCluster {
  readonly category: string;
  readonly count: number;
  readonly prNumbers: readonly number[];
  readonly files: readonly string[];
  readonly highestSeverity: ReviewSeverity;
  readonly examples: readonly {
    readonly prNumber: number;
    readonly severity: ReviewSeverity;
    readonly file: string;
    readonly line: number;
    readonly problem: string;
    readonly remedy: string;
  }[];
}

/** Single concrete guardrail/rule recommendation synthesized by the weekly memory loop. */
export interface MemoryLoopRecommendation {
  readonly title: string;
  readonly target: MemoryImprovementTarget;
  readonly category: string;
  readonly occurrences: number;
  readonly targetFiles: readonly string[];
  readonly rationale: string;
  readonly proposedChange: string;
}

/** Structured JSON output synthesized by RO Codex for recurring review findings. */
export interface MemoryLoopSynthesisOutput {
  readonly title: string;
  readonly summary: string;
  readonly recommendations: readonly MemoryLoopRecommendation[];
}

/** Input payload for `memoryLoopWorkflow`. */
export interface MemoryLoopRequest {
  readonly repo: string;
  readonly weekKey?: string;
  readonly lookbackDays?: number;
  readonly minOccurrences?: number;
}

export type MemoryLoopOutcome =
  | 'skipped_below_threshold'
  | 'skipped_no_recommendations'
  | 'delegation_unconfirmed'
  | 'issue_published';

/** Final report returned by `memoryLoopWorkflow`. */
export interface MemoryLoopReport {
  readonly repo: string;
  readonly weekKey: string;
  readonly outcome: MemoryLoopOutcome;
  readonly lookbackDays: number;
  readonly minOccurrences: number;
  readonly totalActionableFindings: number;
  readonly qualifyingClusters: number;
  readonly issueNumber?: number;
  readonly issueUrl?: string;
  readonly issueCreated?: boolean;
  readonly delegatedCoordinator?: string;
  readonly delegationMessageId?: string;
  readonly synthesis?: MemoryLoopSynthesisOutput;
  readonly summary: string;
}
