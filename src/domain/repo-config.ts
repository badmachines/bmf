/**
 * @fileoverview Strict `.badmachines/factory.toml` parser powered by `smol-toml` and fail-closed Zod schemas.
 * Supports both legacy v1 lane policies and Factory v2 declarative `[[workflows]]` rules + `preset = "standard"` / `"rpi"`,
 * while rejecting operator-only keys/tables at any nesting depth.
 */

import { parse as parseToml, TomlDate, TomlError } from 'smol-toml';
import type { TomlTableWithoutBigInt, TomlValueWithoutBigInt } from 'smol-toml';
import { z } from 'zod';

import { validateReadOnlyMcpToolPatterns } from '../lib/mcp-tool-patterns.js';
import {
  DAG_EFFECT_KINDS,
  DAG_NODE_KINDS,
  DagValidationError,
  isWriteCapableEffectKind,
  MAX_DAG_DEPTH,
  MAX_DAG_NODES,
  MAX_FOR_EACH_CONCURRENCY,
  MAX_FOR_EACH_ITEMS,
  MAX_GATE_OPTIONS,
  validateDagTopology,
  type DagAgentNode,
  type DagAskUserQuestionGateNode,
  type DagCiCheckGateNode,
  type DagEffectNode,
  type DagForEachNode,
  type DagGateNode,
  type DagHumanApprovalGateNode,
  type DagNode,
  type DagPlanSubdagNode,
  type DagSpec,
  type DagSubworkflowNode,
  type GateQuestionOption,
  type PolicyCeiling,
} from './dag-schema.js';
import { PermanentFactoryError } from './errors.js';
import {
  evaluatePrActivityLock,
  evaluateStageTransition,
  INTAKE_DEDUPE_KEYS,
  INTAKE_SOURCES,
  MERGE_CONFIDENCE_CHECKS,
  OWNER_RESOLUTION_STEPS,
  parsePipelineDurationMs,
  PR_ACTIVITY_LOCK_ACCESS,
  PR_ACTIVITY_LOCK_SCOPES,
  repoIntakeConfigSchema,
  repoMergeConfidenceConfigSchema,
  repoPrActivityLockSchema,
  repoReviewRequestSchema,
  repoStageConfigSchema,
  REVIEW_REQUEST_THRESHOLDS,
  selectEligibleReviewer,
  STAGE_READINESS_GATES,
  validatePipelineCrossReferences,
  type ActivePrActivityLock,
  type IntakeDedupeKey,
  type IntakeSource,
  type MergeConfidenceCheck,
  type OwnerResolutionStep,
  type PrActivityLockAccess,
  type PrActivityLockDecision,
  type PrActivityLockScope,
  type RepoIntakeConfig,
  type RepoMergeConfidenceConfig,
  type RepoPrActivityLockConfig,
  type RepoReviewRequestConfig,
  type RepoStageConfig,
  type ReviewerSelectionResult,
  type ReviewRequestThreshold,
  type StageReadinessGate,
  type StageTransitionDecision,
} from './factory-pipeline-config.js';
import {
  workerAvailabilityClassSchema,
  type WorkerAvailabilityClass,
} from './triage-schemas.js';
import type { ReviewGateMode } from './prepush-review.js';

export const REPO_FACTORY_CONFIG_PATH = '.badmachines/factory.toml';
export const DEFAULT_MAX_REPO_FACTORY_TOML_BYTES = 64 * 1024;
const MAX_TOML_PARSE_DEPTH = 32;

export const LANE_MODES = ['off', 'observe', 'auto'] as const;
export type LaneMode = (typeof LANE_MODES)[number];

export const REPO_POLICY_LANES = [
  'review',
  'merge_train',
  'triage',
  'execute',
  'memory_loop',
  'gates',
] as const;
export type RepoPolicyLane = (typeof REPO_POLICY_LANES)[number];

export const REVIEW_BLOCK_ON_SEVERITIES = ['blocker', 'high', 'medium', 'low', 'nit'] as const;
export type ReviewBlockOnSeverity = (typeof REVIEW_BLOCK_ON_SEVERITIES)[number];
export type ReviewBlockOnSetting =
  | 'all'
  | 'blocking'
  | ReviewBlockOnSeverity
  | readonly ReviewBlockOnSeverity[];

export const WORKFLOW_EXECUTION_MODES = ['read-only', 'propose-patch', 'verify-only'] as const;
export type WorkflowExecutionMode = (typeof WORKFLOW_EXECUTION_MODES)[number];

export const WORKFLOW_PRESETS = ['standard', 'rpi'] as const;
export const ALL_WORKFLOW_PRESETS = ['standard', 'rpi', 'incident-response'] as const;
export type WorkflowPreset = (typeof ALL_WORKFLOW_PRESETS)[number];

export const WORKFLOW_ROLES = ['investigator', 'patcher', 'reviewer', 'planner', 'coder'] as const;
export type WorkflowRole = (typeof WORKFLOW_ROLES)[number];

export const WORKFLOW_OUTPUT_EFFECTS = ['none', 'comment', 'draft_pr', 'pr'] as const;
export type WorkflowOutputEffect = (typeof WORKFLOW_OUTPUT_EFFECTS)[number];

export const WORKFLOW_TRUST_MODES = ['off', 'observe', 'draft-pr', 'auto'] as const;
export type WorkflowTrustMode = (typeof WORKFLOW_TRUST_MODES)[number];

export const WORKFLOW_INCIDENT_VERDICTS = [
  'noise',
  'infra_or_external',
  'actionable_code_bug',
] as const;
export type WorkflowIncidentVerdict = (typeof WORKFLOW_INCIDENT_VERDICTS)[number];

/** Turnkey Platform-Native flow kinds isolated from custom BYO-Agent trigger bindings. */
export const PLATFORM_NATIVE_FLOW_KINDS = [
  'code_review',
  'slack_agent',
  'incident_rca',
  'merge_train',
] as const;
export type PlatformNativeFlowKind = (typeof PLATFORM_NATIVE_FLOW_KINDS)[number];
export const platformNativeFlowKindSchema = z.enum(PLATFORM_NATIVE_FLOW_KINDS);

/** Flow classification declared on a `[[workflows]]` rule. */
export const WORKFLOW_FLOW_KINDS = [
  'code_review',
  'slack_agent',
  'incident_rca',
  'merge_train',
  'byo_agent',
] as const;
export type WorkflowFlowKind = (typeof WORKFLOW_FLOW_KINDS)[number];
export const workflowFlowKindSchema = z.enum(WORKFLOW_FLOW_KINDS);

/** Implementation execution routing policy under `[routing]`. */
export const ROUTING_IMPLEMENTATION_MODES = [
  'auto',
  'byo_remote_swarm',
  'byo_local_pull',
] as const;
export type RoutingImplementationMode = (typeof ROUTING_IMPLEMENTATION_MODES)[number];
export const routingImplementationModeSchema = z.enum(ROUTING_IMPLEMENTATION_MODES);

/** Code review routing policy under `[routing]`. */
export const ROUTING_REVIEW_MODES = ['native', 'byo_mcp', 'human'] as const;
export type RoutingReviewMode = (typeof ROUTING_REVIEW_MODES)[number];
export const routingReviewModeSchema = z.enum(ROUTING_REVIEW_MODES);

/** Isolation policy separating Platform-Native flows from custom BYO-Agent bindings. */
export const ROUTING_FLOW_ISOLATION_MODES = ['strict', 'shared'] as const;
export type RoutingFlowIsolationMode = (typeof ROUTING_FLOW_ISOLATION_MODES)[number];
export const routingFlowIsolationModeSchema = z.enum(ROUTING_FLOW_ISOLATION_MODES);

export type WorkflowOnFindingsAction = 'ignore' | 'comment' | `emit:${string}`;
export type WorkflowVerdictActionMap = Readonly<
  Partial<Record<WorkflowIncidentVerdict, WorkflowOnFindingsAction>>
>;

/** Operator-only sections and keys that must NEVER be accepted from a repository-controlled TOML file. */
export const FORBIDDEN_OPERATOR_KEYS: ReadonlySet<string> = new Set([
  'gitops',
  'gitops_deploy',
  'secrets',
  'tenants',
  'workers',
  'api_token',
  'webhook_secret',
  'webhook_url',
  'billing',
  'installation',
  'installations',
  'bifrost',
  'nats',
  'database_url',
]);

const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

const WORKFLOW_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const WORKFLOW_POOL_SELECTOR_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const WORKFLOW_AGENT_RE = /^[A-Za-z0-9._-]{1,64}$/;
const WORKFLOW_EVENT_TRIGGER_RE = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$/;
const WORKFLOW_EVENT_WILDCARD_RE = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*\.\*$/;
const WORKFLOW_SIGNAL_PREFIX = 'workflow.signal:';
const WORKFLOW_SIGNAL_TRIGGER_RE = /^workflow\.signal:(?:\*|[A-Za-z0-9][A-Za-z0-9_.:-]{0,127})$/;
const WORKFLOW_TRIGGER_FIRED_PREFIX = 'trigger.fired:';
const WORKFLOW_TRIGGER_FIRED_SCOPED_RE = /^trigger\.fired:(?:\*|[A-Za-z0-9][A-Za-z0-9_-]{0,63})$/;
export const WORKFLOW_PR_REVIEW_COMMENT_TRIGGER = 'github.issue.commented:pr_review';
const WORKFLOW_EMIT_PREFIX = 'emit:';
const WORKFLOW_EMIT_SIGNAL_RE = /^emit:[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const WORKFLOW_INPUT_REF_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const MCP_SERVER_NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;

export interface RepoReviewConfig {
  readonly mode?: LaneMode;
  readonly auto_fix?: boolean;
  readonly max_rounds?: number;
  readonly block_on?: ReviewBlockOnSetting;
}

export interface RepoMergeTrainConfig {
  readonly mode?: LaneMode;
  readonly auto_enqueue?: boolean;
  readonly require_distinct_approver?: boolean;
}

export interface RepoTriageConfig {
  readonly mode?: LaneMode;
  readonly auto_classify?: boolean;
}

export interface RepoExecuteConfig {
  readonly mode?: LaneMode;
  readonly one_shot_pr?: boolean;
  readonly require_exact_sha_approval?: boolean;
}

export interface RepoMemoryLoopConfig {
  readonly mode?: LaneMode;
}

export interface RepoGatesConfig {
  readonly mode?: LaneMode;
  readonly tamper_guard?: boolean;
  readonly offline_verify?: boolean;
}

/** Composable optional capability toggles parsed from `[features]` in `.badmachines/factory.toml`. */
export interface RepoFeaturesConfig {
  readonly memory_vault?: boolean;
  readonly triage_classification?: boolean;
  readonly slack_memory_ingestion?: boolean;
  readonly native_code_review?: boolean;
  readonly slack_agent?: boolean;
  readonly llm_distillation?: boolean;
}

/** Resolved runtime feature toggles for composable optional Factory stages. */
export interface FeatureToggles {
  readonly memoryVaultEnabled: boolean;
  readonly triageClassificationEnabled: boolean;
  readonly slackMemoryIngestionEnabled: boolean;
  readonly nativeCodeReviewEnabled: boolean;
  readonly slackAgentEnabled: boolean;
  readonly llmDistillationEnabled: boolean;
}

/** Explicit optional overrides (e.g. tenant-level or operator policy) applied over repo `[features]`. */
export interface FeatureToggleOverrides {
  readonly memoryVaultEnabled?: boolean;
  readonly triageClassificationEnabled?: boolean;
  readonly slackMemoryIngestionEnabled?: boolean;
  readonly nativeCodeReviewEnabled?: boolean;
  readonly slackAgentEnabled?: boolean;
  readonly llmDistillationEnabled?: boolean;
}

/** Default toggle state: opt-in Memory Vault / Slack / LLM distillation; composable triage & native review. */
export const DEFAULT_FEATURE_TOGGLES: FeatureToggles = {
  memoryVaultEnabled: false,
  triageClassificationEnabled: true,
  slackMemoryIngestionEnabled: false,
  nativeCodeReviewEnabled: true,
  slackAgentEnabled: false,
  llmDistillationEnabled: false,
};

/** Full tenant-level runtime feature flag surface managed in Postgres (`tenant_feature_flags`). */
export interface TenantFeatureFlags extends FeatureToggles {
  readonly nbxGateEnabled: boolean;
  readonly mergeTrainEnabled: boolean;
}

/** Nullable per-tenant feature flag overrides (`null` or omitted inherits baseline default). */
export interface TenantFeatureFlagOverrides {
  readonly memoryVaultEnabled?: boolean | null;
  readonly triageClassificationEnabled?: boolean | null;
  readonly slackMemoryIngestionEnabled?: boolean | null;
  readonly nativeCodeReviewEnabled?: boolean | null;
  readonly slackAgentEnabled?: boolean | null;
  readonly llmDistillationEnabled?: boolean | null;
  readonly nbxGateEnabled?: boolean | null;
  readonly mergeTrainEnabled?: boolean | null;
}

/** Default tenant feature flags when neither operator env nor tenant overrides are configured. */
export const DEFAULT_TENANT_FEATURE_FLAGS: TenantFeatureFlags = {
  ...DEFAULT_FEATURE_TOGGLES,
  nbxGateEnabled: false,
  mergeTrainEnabled: true,
};

/** Resolves effective `TenantFeatureFlags` (`tenantOverrides` > `baselineDefaults` > `DEFAULT_TENANT_FEATURE_FLAGS`). */
export function resolveTenantFeatureFlags(
  tenantOverrides?: TenantFeatureFlagOverrides,
  baselineDefaults?: Partial<TenantFeatureFlags>,
): TenantFeatureFlags {
  return {
    memoryVaultEnabled:
      tenantOverrides?.memoryVaultEnabled ??
      baselineDefaults?.memoryVaultEnabled ??
      DEFAULT_TENANT_FEATURE_FLAGS.memoryVaultEnabled,
    triageClassificationEnabled:
      tenantOverrides?.triageClassificationEnabled ??
      baselineDefaults?.triageClassificationEnabled ??
      DEFAULT_TENANT_FEATURE_FLAGS.triageClassificationEnabled,
    slackMemoryIngestionEnabled:
      tenantOverrides?.slackMemoryIngestionEnabled ??
      baselineDefaults?.slackMemoryIngestionEnabled ??
      DEFAULT_TENANT_FEATURE_FLAGS.slackMemoryIngestionEnabled,
    nativeCodeReviewEnabled:
      tenantOverrides?.nativeCodeReviewEnabled ??
      baselineDefaults?.nativeCodeReviewEnabled ??
      DEFAULT_TENANT_FEATURE_FLAGS.nativeCodeReviewEnabled,
    slackAgentEnabled:
      tenantOverrides?.slackAgentEnabled ??
      baselineDefaults?.slackAgentEnabled ??
      DEFAULT_TENANT_FEATURE_FLAGS.slackAgentEnabled,
    llmDistillationEnabled:
      tenantOverrides?.llmDistillationEnabled ??
      baselineDefaults?.llmDistillationEnabled ??
      DEFAULT_TENANT_FEATURE_FLAGS.llmDistillationEnabled,
    nbxGateEnabled:
      tenantOverrides?.nbxGateEnabled ??
      baselineDefaults?.nbxGateEnabled ??
      DEFAULT_TENANT_FEATURE_FLAGS.nbxGateEnabled,
    mergeTrainEnabled:
      tenantOverrides?.mergeTrainEnabled ??
      baselineDefaults?.mergeTrainEnabled ??
      DEFAULT_TENANT_FEATURE_FLAGS.mergeTrainEnabled,
  };
}

/** Permitted minimum RBAC role levels configurable per deployment environment in `[approvals.environments.*]`. */
export const ENVIRONMENT_APPROVAL_ROLES = ['member', 'operator', 'admin', 'owner'] as const;
export type EnvironmentApprovalRole = (typeof ENVIRONMENT_APPROVAL_ROLES)[number];

/** Fine-grained approval requirements for a single deployment environment (e.g. `staging`, `production`). */
export interface RepoEnvironmentApprovalPolicy {
  readonly requiredRole?: EnvironmentApprovalRole;
  readonly minApprovals?: number;
  readonly allowedActors?: readonly string[];
}

/** Per-environment approval policy map parsed from `[approvals]` in `.badmachines/factory.toml`. */
export interface RepoApprovalsConfig {
  readonly environments?: Readonly<Record<string, RepoEnvironmentApprovalPolicy>>;
}

/** Declarative execution and review routing parsed from `[routing]` in `.badmachines/factory.toml`. */
export interface RepoRoutingConfig {
  readonly implementation?: RoutingImplementationMode;
  readonly review?: RoutingReviewMode;
  readonly flow_isolation?: RoutingFlowIsolationMode;
}

/**
 * Resolves effective runtime feature toggles with strict precedence:
 * `overrides` (tenant/operator) > `config.features` (repo TOML) > `config.routing.review` (for `nativeCodeReviewEnabled`) > `DEFAULT_FEATURE_TOGGLES`.
 */
export function resolveFeatureToggles(
  config?: RepoFactoryConfig,
  overrides?: FeatureToggleOverrides,
): FeatureToggles {
  const features = config?.features;
  const routingReviewNativeDefault =
    config?.routing?.review === undefined
      ? DEFAULT_FEATURE_TOGGLES.nativeCodeReviewEnabled
      : config.routing.review === 'native';
  return {
    memoryVaultEnabled:
      overrides?.memoryVaultEnabled ??
      features?.memory_vault ??
      DEFAULT_FEATURE_TOGGLES.memoryVaultEnabled,
    triageClassificationEnabled:
      overrides?.triageClassificationEnabled ??
      features?.triage_classification ??
      DEFAULT_FEATURE_TOGGLES.triageClassificationEnabled,
    slackMemoryIngestionEnabled:
      overrides?.slackMemoryIngestionEnabled ??
      features?.slack_memory_ingestion ??
      DEFAULT_FEATURE_TOGGLES.slackMemoryIngestionEnabled,
    nativeCodeReviewEnabled:
      overrides?.nativeCodeReviewEnabled ??
      features?.native_code_review ??
      routingReviewNativeDefault,
    slackAgentEnabled:
      overrides?.slackAgentEnabled ??
      features?.slack_agent ??
      DEFAULT_FEATURE_TOGGLES.slackAgentEnabled,
    llmDistillationEnabled:
      overrides?.llmDistillationEnabled ??
      features?.llm_distillation ??
      DEFAULT_FEATURE_TOGGLES.llmDistillationEnabled,
  };
}

/** Declarative Factory v2 workflow rule parsed from `[[workflows]]` or expanded from a preset. */
export interface WorkflowRuleConfig {
  readonly name: string;
  readonly enabled?: boolean;
  readonly on: readonly string[];
  readonly pool: readonly string[];
  readonly agent: string;
  readonly mode: WorkflowExecutionMode;
  readonly verify: boolean;
  readonly max_rounds: number;
  readonly on_findings?: WorkflowOnFindingsAction;
  readonly require_approval: boolean;
  readonly repo_checkout?: boolean;
  readonly role?: WorkflowRole;
  readonly mcp_servers?: Readonly<Record<string, readonly string[]>>;
  readonly inputs_from?: readonly string[];
  readonly on_verdict?: WorkflowVerdictActionMap;
  readonly tamper_guard?: boolean;
  readonly output_effect?: WorkflowOutputEffect;
  readonly trust_mode?: WorkflowTrustMode;
  readonly flow_kind?: WorkflowFlowKind;
  readonly availability_class?: WorkerAvailabilityClass;
}

/** Declarative reusable subworkflow parsed from `[[subworkflows]]` in `.badmachines/factory.toml`. */
export interface RepoSubworkflowConfig {
  readonly name: string;
  readonly max_usd_budget?: number;
  readonly nodes: readonly DagNode[];
}

/** Validated repository-level `.badmachines/factory.toml` policy and workflow configuration. */
export interface RepoFactoryConfig {
  readonly review?: RepoReviewConfig;
  readonly merge_train?: RepoMergeTrainConfig;
  readonly triage?: RepoTriageConfig;
  readonly execute?: RepoExecuteConfig;
  readonly memory_loop?: RepoMemoryLoopConfig;
  readonly gates?: RepoGatesConfig;
  readonly features?: RepoFeaturesConfig;
  readonly routing?: RepoRoutingConfig;
  readonly approvals?: RepoApprovalsConfig;
  readonly preset?: WorkflowPreset;
  readonly presets?: readonly WorkflowPreset[];
  readonly trust_mode?: WorkflowTrustMode;
  readonly max_usd_budget?: number;
  readonly workflows?: readonly WorkflowRuleConfig[];
  readonly nodes?: readonly DagNode[];
  readonly subworkflows?: readonly RepoSubworkflowConfig[];
  readonly intakes?: readonly RepoIntakeConfig[];
  readonly stages?: readonly RepoStageConfig[];
  readonly merge_confidence?: RepoMergeConfidenceConfig;
}

/** Supported values for `FACTORY_DEFAULT_REVIEW_AGENT` (defaults remain vendor-neutral). */
export const SUPPORTED_DEFAULT_REVIEW_AGENTS = [
  'codex',
  'gemini',
  'agy',
  'agy-lens',
  'nbx-agent',
  'noodlbox-pr-review',
  'cursor',
  'opencode',
  'claude',
] as const;
export type DefaultReviewAgent = (typeof SUPPORTED_DEFAULT_REVIEW_AGENTS)[number];

/** Default agent used for native review and read-only preset workflows when unset by config. */
export const DEFAULT_REVIEW_AGENT: DefaultReviewAgent = 'codex';

/** Options controlling default preset agent expansion in `parseRepoFactoryToml`. */
export interface ParseRepoFactoryTomlOptions {
  readonly defaultReviewAgent?: DefaultReviewAgent;
}

/** Tenant policy inputs used to build a default `RepoFactoryConfig` when `.badmachines/factory.toml` is absent. */
export interface DefaultTenantReviewPolicyInput {
  readonly reviewGateMode: ReviewGateMode;
  readonly nativeCodeReviewEnabled?: boolean;
  readonly defaultReviewAgent?: DefaultReviewAgent;
}

/**
 * Canonical default `pr-review` workflow rule used when a repository has no
 * `.badmachines/factory.toml` on its base ref and tenant policy enables native review.
 * Matches PR lifecycle events and explicit `/review` PR comment commands (`github.issue.commented:pr_review`).
 */
export const DEFAULT_NATIVE_PR_REVIEW_WORKFLOW: WorkflowRuleConfig = {
  name: 'pr-review',
  on: [
    'github.pr.opened',
    'github.pr.synchronized',
    'github.pr.reopened',
    'github.pr.ready_for_review',
    'github.pr.review_requested',
    WORKFLOW_PR_REVIEW_COMMENT_TRIGGER,
  ],
  pool: ['byoc', 'hosted'],
  agent: DEFAULT_REVIEW_AGENT,
  mode: 'read-only',
  verify: false,
  max_rounds: 2,
  on_findings: 'comment',
  require_approval: false,
  role: 'reviewer',
  flow_kind: 'code_review',
  trust_mode: 'observe',
};

/**
 * Builds the canonical default `RepoFactoryConfig` when `.badmachines/factory.toml`
 * is missing (`404`) on a repository's base branch.
 * Returns `null` when native review is disabled by tenant policy (`byo_submission`
 * or `nativeCodeReviewEnabled === false`).
 */
export function buildDefaultRepoConfigFromTenantPolicy(
  input: DefaultTenantReviewPolicyInput,
): RepoFactoryConfig | null {
  if (input.reviewGateMode === 'byo_submission' || input.nativeCodeReviewEnabled === false) {
    return null;
  }
  const reviewAgent = input.defaultReviewAgent ?? DEFAULT_REVIEW_AGENT;
  const reviewWorkflow: WorkflowRuleConfig =
    reviewAgent === DEFAULT_NATIVE_PR_REVIEW_WORKFLOW.agent
      ? DEFAULT_NATIVE_PR_REVIEW_WORKFLOW
      : { ...DEFAULT_NATIVE_PR_REVIEW_WORKFLOW, agent: reviewAgent };
  return {
    review: {
      mode: 'auto',
    },
    features: {
      native_code_review: true,
    },
    routing: {
      review: 'native',
      flow_isolation: 'strict',
    },
    workflows: [reviewWorkflow],
  };
}

function buildStandardPresetWorkflows(
  defaultReviewAgent: DefaultReviewAgent,
): readonly WorkflowRuleConfig[] {
  return [
    {
      name: 'pr-review',
      on: ['github.pr.opened', 'github.pr.synchronized'],
      pool: ['hosted'],
      agent: defaultReviewAgent,
      mode: 'read-only',
      verify: false,
      max_rounds: 1,
      on_findings: 'comment',
      require_approval: false,
    },
    {
      name: 'issue-triage',
      on: ['github.issue.opened'],
      pool: ['hosted'],
      agent: defaultReviewAgent,
      mode: 'read-only',
      verify: false,
      max_rounds: 1,
      on_findings: 'comment',
      require_approval: false,
    },
    {
      name: 'issue-execute',
      on: ['human.approved'],
      pool: ['hosted'],
      agent: 'codex',
      mode: 'propose-patch',
      verify: true,
      max_rounds: 3,
      on_findings: 'comment',
      require_approval: true,
    },
  ];
}

function buildRpiPresetWorkflows(
  defaultReviewAgent: DefaultReviewAgent,
): readonly WorkflowRuleConfig[] {
  return [
    {
      name: 'rpi-research',
      on: ['github.issue.opened', 'github.pr.opened'],
      pool: ['hosted'],
      agent: defaultReviewAgent,
      mode: 'read-only',
      verify: false,
      max_rounds: 1,
      on_findings: 'emit:rpi.research.completed',
      require_approval: false,
    },
    {
      name: 'rpi-plan',
      on: ['workflow.signal:rpi.research.completed'],
      pool: ['hosted'],
      agent: defaultReviewAgent,
      mode: 'read-only',
      verify: false,
      max_rounds: 1,
      on_findings: 'comment',
      require_approval: false,
    },
    {
      name: 'rpi-implement',
      on: ['human.approved'],
      pool: ['hosted'],
      agent: 'codex',
      mode: 'propose-patch',
      verify: true,
      max_rounds: 3,
      on_findings: 'comment',
      require_approval: true,
    },
  ];
}

function buildIncidentResponsePresetWorkflows(
  defaultReviewAgent: DefaultReviewAgent,
): readonly WorkflowRuleConfig[] {
  return [
    {
      name: 'incident-investigator',
      on: ['trigger.fired'],
      pool: ['hosted'],
      agent: defaultReviewAgent,
      mode: 'read-only',
      verify: false,
      max_rounds: 1,
      require_approval: false,
      repo_checkout: false,
      role: 'investigator',
      on_verdict: {
        noise: 'ignore',
        infra_or_external: 'comment',
        actionable_code_bug: 'emit:incident.actionable',
      },
    },
    {
      name: 'incident-patcher',
      on: ['workflow.signal:incident.actionable'],
      pool: ['hosted'],
      agent: 'codex',
      mode: 'propose-patch',
      verify: true,
      max_rounds: 3,
      on_findings: 'emit:incident.patch_ready',
      require_approval: false,
      role: 'patcher',
      inputs_from: ['rca_report'],
      tamper_guard: true,
      output_effect: 'none',
    },
    {
      name: 'incident-reviewer',
      on: ['workflow.signal:incident.patch_ready'],
      pool: ['hosted'],
      agent: defaultReviewAgent,
      mode: 'read-only',
      verify: false,
      max_rounds: 1,
      require_approval: true,
      role: 'reviewer',
      inputs_from: ['rca_report', 'unified_patch', 'verify_report'],
      output_effect: 'draft_pr',
    },
  ];
}

/**
 * Default workflows expanded when `preset = "standard"` is enabled.
 * Explicit `[[workflows]]` entries with the same `name` replace the corresponding preset entry
 * in place; explicit entries with new names are appended in declaration order.
 */
export const STANDARD_PRESET_WORKFLOWS: readonly WorkflowRuleConfig[] =
  buildStandardPresetWorkflows(DEFAULT_REVIEW_AGENT);

/**
 * Default workflows expanded when `preset = "rpi"` (Research -> Plan -> Implement) is enabled.
 * `rpi-research` runs read-only and emits `rpi.research.completed`; `rpi-plan` synthesizes a plan
 * awaiting human approval; `rpi-implement` executes `propose-patch` with verification only after `human.approved`.
 */
export const RPI_PRESET_WORKFLOWS: readonly WorkflowRuleConfig[] =
  buildRpiPresetWorkflows(DEFAULT_REVIEW_AGENT);

/**
 * Default workflows expanded when `preset = "incident-response"` (or `presets = ["incident-response"]`) is enabled.
 * Purely composed of 3 orthogonal `WorkflowRuleConfig` stages:
 * `incident-investigator` (repo-free RCA) -> `incident-patcher` (verified + tamper-guarded patch)
 * -> `incident-reviewer` (read-only review + Draft PR handoff).
 */
export const INCIDENT_RESPONSE_PRESET_WORKFLOWS: readonly WorkflowRuleConfig[] =
  buildIncidentResponsePresetWorkflows(DEFAULT_REVIEW_AGENT);

function isValidWorkflowTriggerPattern(pattern: string): boolean {
  if (pattern === WORKFLOW_PR_REVIEW_COMMENT_TRIGGER) {
    return true;
  }
  if (pattern.startsWith(WORKFLOW_SIGNAL_PREFIX)) {
    return WORKFLOW_SIGNAL_TRIGGER_RE.test(pattern);
  }
  if (pattern.startsWith(WORKFLOW_TRIGGER_FIRED_PREFIX)) {
    return WORKFLOW_TRIGGER_FIRED_SCOPED_RE.test(pattern);
  }
  return WORKFLOW_EVENT_TRIGGER_RE.test(pattern) || WORKFLOW_EVENT_WILDCARD_RE.test(pattern);
}

const laneModeSchema = z.enum(LANE_MODES);
const severitySchema = z.enum(REVIEW_BLOCK_ON_SEVERITIES);
const workflowExecutionModeSchema = z.enum(WORKFLOW_EXECUTION_MODES);
const workflowPresetSchema = z.enum(ALL_WORKFLOW_PRESETS);
const workflowRoleSchema = z.enum(WORKFLOW_ROLES);
const workflowOutputEffectSchema = z.enum(WORKFLOW_OUTPUT_EFFECTS);
const triggerTrustModeSchema = z.enum(WORKFLOW_TRUST_MODES);

const reviewBlockOnSchema = z.union([
  z.enum(['all', 'blocking', ...REVIEW_BLOCK_ON_SEVERITIES]),
  z.array(severitySchema).min(1).max(REVIEW_BLOCK_ON_SEVERITIES.length),
]);

const reviewConfigSchema: z.ZodType<RepoReviewConfig> = z
  .strictObject({
    mode: laneModeSchema.optional(),
    auto_fix: z.boolean().optional(),
    max_rounds: z.number().int().min(0).max(10).optional(),
    block_on: reviewBlockOnSchema.optional(),
  })
  .transform((parsed): RepoReviewConfig => ({
    ...(parsed.mode === undefined ? {} : { mode: parsed.mode }),
    ...(parsed.auto_fix === undefined ? {} : { auto_fix: parsed.auto_fix }),
    ...(parsed.max_rounds === undefined ? {} : { max_rounds: parsed.max_rounds }),
    ...(parsed.block_on === undefined ? {} : { block_on: parsed.block_on }),
  }));

const mergeTrainConfigSchema: z.ZodType<RepoMergeTrainConfig> = z
  .strictObject({
    mode: laneModeSchema.optional(),
    auto_enqueue: z.boolean().optional(),
    require_distinct_approver: z.boolean().optional(),
  })
  .transform((parsed): RepoMergeTrainConfig => ({
    ...(parsed.mode === undefined ? {} : { mode: parsed.mode }),
    ...(parsed.auto_enqueue === undefined ? {} : { auto_enqueue: parsed.auto_enqueue }),
    ...(parsed.require_distinct_approver === undefined
      ? {}
      : { require_distinct_approver: parsed.require_distinct_approver }),
  }));

const triageConfigSchema: z.ZodType<RepoTriageConfig> = z
  .strictObject({
    mode: laneModeSchema.optional(),
    auto_classify: z.boolean().optional(),
  })
  .transform((parsed): RepoTriageConfig => ({
    ...(parsed.mode === undefined ? {} : { mode: parsed.mode }),
    ...(parsed.auto_classify === undefined ? {} : { auto_classify: parsed.auto_classify }),
  }));

const executeConfigSchema: z.ZodType<RepoExecuteConfig> = z
  .strictObject({
    mode: laneModeSchema.optional(),
    one_shot_pr: z.boolean().optional(),
    require_exact_sha_approval: z.boolean().optional(),
  })
  .transform((parsed): RepoExecuteConfig => ({
    ...(parsed.mode === undefined ? {} : { mode: parsed.mode }),
    ...(parsed.one_shot_pr === undefined ? {} : { one_shot_pr: parsed.one_shot_pr }),
    ...(parsed.require_exact_sha_approval === undefined
      ? {}
      : { require_exact_sha_approval: parsed.require_exact_sha_approval }),
  }));

const memoryLoopConfigSchema: z.ZodType<RepoMemoryLoopConfig> = z
  .strictObject({
    mode: laneModeSchema.optional(),
  })
  .transform((parsed): RepoMemoryLoopConfig =>
    parsed.mode === undefined ? {} : { mode: parsed.mode },
  );

const gatesConfigSchema: z.ZodType<RepoGatesConfig> = z
  .strictObject({
    mode: laneModeSchema.optional(),
    tamper_guard: z.boolean().optional(),
    offline_verify: z.boolean().optional(),
  })
  .transform((parsed): RepoGatesConfig => ({
    ...(parsed.mode === undefined ? {} : { mode: parsed.mode }),
    ...(parsed.tamper_guard === undefined ? {} : { tamper_guard: parsed.tamper_guard }),
    ...(parsed.offline_verify === undefined ? {} : { offline_verify: parsed.offline_verify }),
  }));

const featuresConfigSchema: z.ZodType<RepoFeaturesConfig> = z
  .strictObject({
    memory_vault: z.boolean().optional(),
    triage_classification: z.boolean().optional(),
    slack_memory_ingestion: z.boolean().optional(),
    native_code_review: z.boolean().optional(),
    slack_agent: z.boolean().optional(),
    llm_distillation: z.boolean().optional(),
  })
  .transform((parsed): RepoFeaturesConfig => ({
    ...(parsed.memory_vault === undefined ? {} : { memory_vault: parsed.memory_vault }),
    ...(parsed.triage_classification === undefined
      ? {}
      : { triage_classification: parsed.triage_classification }),
    ...(parsed.slack_memory_ingestion === undefined
      ? {}
      : { slack_memory_ingestion: parsed.slack_memory_ingestion }),
    ...(parsed.native_code_review === undefined
      ? {}
      : { native_code_review: parsed.native_code_review }),
    ...(parsed.slack_agent === undefined ? {} : { slack_agent: parsed.slack_agent }),
    ...(parsed.llm_distillation === undefined
      ? {}
      : { llm_distillation: parsed.llm_distillation }),
  }));

const routingConfigSchema: z.ZodType<RepoRoutingConfig> = z
  .strictObject({
    implementation: routingImplementationModeSchema.optional(),
    review: routingReviewModeSchema.optional(),
    flow_isolation: routingFlowIsolationModeSchema.optional(),
  })
  .transform((parsed): RepoRoutingConfig => ({
    ...(parsed.implementation === undefined ? {} : { implementation: parsed.implementation }),
    ...(parsed.review === undefined ? {} : { review: parsed.review }),
    ...(parsed.flow_isolation === undefined ? {} : { flow_isolation: parsed.flow_isolation }),
  }));

const ENVIRONMENT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

const environmentApprovalPolicySchema: z.ZodType<RepoEnvironmentApprovalPolicy> = z
  .strictObject({
    requiredRole: z.enum(ENVIRONMENT_APPROVAL_ROLES).optional(),
    minApprovals: z.number().int().min(1).max(20).optional(),
    allowedActors: z.array(z.string().trim().min(1).max(160)).min(1).max(200).optional(),
  })
  .transform((parsed): RepoEnvironmentApprovalPolicy => ({
    ...(parsed.requiredRole === undefined ? {} : { requiredRole: parsed.requiredRole }),
    ...(parsed.minApprovals === undefined ? {} : { minApprovals: parsed.minApprovals }),
    ...(parsed.allowedActors === undefined ? {} : { allowedActors: parsed.allowedActors }),
  }));

const approvalsConfigSchema: z.ZodType<RepoApprovalsConfig> = z
  .strictObject({
    environments: z
      .record(
        z.string().regex(ENVIRONMENT_NAME_RE, {
          message: 'Environment name must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$',
        }),
        environmentApprovalPolicySchema,
      )
      .optional(),
  })
  .transform((parsed): RepoApprovalsConfig =>
    parsed.environments === undefined ? {} : { environments: parsed.environments },
  );

const workflowTriggerSchema = z.string().refine(isValidWorkflowTriggerPattern, {
  message:
    "Invalid workflow trigger pattern; expected dotted event name (e.g. 'github.pr.opened'), 'github.issue.commented:pr_review', 'trigger.fired:<sourceKind|triggerId>', or 'workflow.signal:<signalName>'",
});

const workflowPoolSelectorSchema = z.string().regex(WORKFLOW_POOL_SELECTOR_RE, {
  message: 'Worker pool selector must match ^[a-z0-9][a-z0-9._-]{0,63}$',
});

const workflowOnFindingsSchema: z.ZodType<WorkflowOnFindingsAction> = z.union([
  z.literal('ignore'),
  z.literal('comment'),
  z
    .string()
    .regex(WORKFLOW_EMIT_SIGNAL_RE, {
      message: "on_findings must be 'ignore', 'comment', or 'emit:<signalName>'",
    })
    .transform((value): `emit:${string}` => {
      const signalName = value.slice(WORKFLOW_EMIT_PREFIX.length);
      return `emit:${signalName}`;
    }),
]);

const workflowMcpPatternsSchema = z
  .array(z.string())
  .min(1)
  .max(128)
  .superRefine((patterns, ctx): void => {
    try {
      validateReadOnlyMcpToolPatterns(patterns);
    } catch (err) {
      ctx.addIssue({
        code: 'custom',
        message: err instanceof Error ? err.message : String(err),
      });
    }
  });

const workflowMcpServersSchema = z.record(
  z.string().regex(MCP_SERVER_NAME_RE, {
    message: 'MCP server name must match ^[A-Za-z0-9._-]{1,64}$',
  }),
  workflowMcpPatternsSchema,
);

const workflowInputsFromSchema = z
  .array(
    z.string().regex(WORKFLOW_INPUT_REF_RE, {
      message: 'inputs_from entries must match ^[a-z0-9][a-z0-9_-]{0,63}$',
    }),
  )
  .min(1)
  .max(32);

const workflowOnVerdictSchema: z.ZodType<WorkflowVerdictActionMap> = z
  .strictObject({
    noise: workflowOnFindingsSchema.optional(),
    infra_or_external: workflowOnFindingsSchema.optional(),
    actionable_code_bug: workflowOnFindingsSchema.optional(),
  })
  .superRefine((verdictMap, ctx): void => {
    if (
      verdictMap.noise === undefined &&
      verdictMap.infra_or_external === undefined &&
      verdictMap.actionable_code_bug === undefined
    ) {
      ctx.addIssue({
        code: 'custom',
        message: `on_verdict must specify at least one of: ${WORKFLOW_INCIDENT_VERDICTS.join(', ')}`,
      });
    }
  })
  .transform((parsed): WorkflowVerdictActionMap => ({
    ...(parsed.noise === undefined ? {} : { noise: parsed.noise }),
    ...(parsed.infra_or_external === undefined
      ? {}
      : { infra_or_external: parsed.infra_or_external }),
    ...(parsed.actionable_code_bug === undefined
      ? {}
      : { actionable_code_bug: parsed.actionable_code_bug }),
  }));

const workflowNameSchema = z.string().regex(WORKFLOW_NAME_RE, {
  message: 'Workflow name must match ^[a-z0-9][a-z0-9_-]{0,63}$',
});

const workflowAgentSchema = z.string().regex(WORKFLOW_AGENT_RE, {
  message: 'Workflow agent must match ^[A-Za-z0-9._-]{1,64}$',
});

/** Zod schema for validating a single declarative `[[workflows]]` entry. */
export const workflowRuleSchema: z.ZodType<WorkflowRuleConfig> = z
  .strictObject({
    name: workflowNameSchema,
    enabled: z.boolean().optional(),
    on: z.array(workflowTriggerSchema).min(1),
    pool: z.array(workflowPoolSelectorSchema).min(1),
    agent: workflowAgentSchema,
    mode: workflowExecutionModeSchema,
    verify: z.boolean().default(false),
    max_rounds: z.number().int().min(1).max(5).default(1),
    on_findings: workflowOnFindingsSchema.optional(),
    require_approval: z.boolean().default(false),
    repo_checkout: z.boolean().optional(),
    role: workflowRoleSchema.optional(),
    mcp_servers: workflowMcpServersSchema.optional(),
    inputs_from: workflowInputsFromSchema.optional(),
    on_verdict: workflowOnVerdictSchema.optional(),
    tamper_guard: z.boolean().optional(),
    output_effect: workflowOutputEffectSchema.optional(),
    trust_mode: triggerTrustModeSchema.optional(),
    flow_kind: workflowFlowKindSchema.optional(),
    availability_class: workerAvailabilityClassSchema.optional(),
  })
  .transform((parsed): WorkflowRuleConfig => ({
    name: parsed.name,
    ...(parsed.enabled === undefined ? {} : { enabled: parsed.enabled }),
    on: parsed.on,
    pool: parsed.pool,
    agent: parsed.agent,
    mode: parsed.mode,
    verify: parsed.verify,
    max_rounds: parsed.max_rounds,
    ...(parsed.on_findings === undefined ? {} : { on_findings: parsed.on_findings }),
    require_approval: parsed.require_approval,
    ...(parsed.repo_checkout === undefined ? {} : { repo_checkout: parsed.repo_checkout }),
    ...(parsed.role === undefined ? {} : { role: parsed.role }),
    ...(parsed.mcp_servers === undefined ? {} : { mcp_servers: parsed.mcp_servers }),
    ...(parsed.inputs_from === undefined ? {} : { inputs_from: parsed.inputs_from }),
    ...(parsed.on_verdict === undefined ? {} : { on_verdict: parsed.on_verdict }),
    ...(parsed.tamper_guard === undefined ? {} : { tamper_guard: parsed.tamper_guard }),
    ...(parsed.output_effect === undefined ? {} : { output_effect: parsed.output_effect }),
    ...(parsed.trust_mode === undefined ? {} : { trust_mode: parsed.trust_mode }),
    ...(parsed.flow_kind === undefined ? {} : { flow_kind: parsed.flow_kind }),
    ...(parsed.availability_class === undefined
      ? {}
      : { availability_class: parsed.availability_class }),
  }));

const rawWorkflowEntrySchema = z.strictObject({
  name: workflowNameSchema,
  enabled: z.boolean().optional(),
  on: z.array(workflowTriggerSchema).min(1).optional(),
  pool: z.array(workflowPoolSelectorSchema).min(1).optional(),
  agent: workflowAgentSchema.optional(),
  mode: workflowExecutionModeSchema.optional(),
  verify: z.boolean().optional(),
  max_rounds: z.number().int().min(1).max(5).optional(),
  on_findings: workflowOnFindingsSchema.optional(),
  require_approval: z.boolean().optional(),
  repo_checkout: z.boolean().optional(),
  role: workflowRoleSchema.optional(),
  mcp_servers: workflowMcpServersSchema.optional(),
  inputs_from: workflowInputsFromSchema.optional(),
  on_verdict: workflowOnVerdictSchema.optional(),
  tamper_guard: z.boolean().optional(),
  output_effect: workflowOutputEffectSchema.optional(),
  trust_mode: triggerTrustModeSchema.optional(),
  flow_kind: workflowFlowKindSchema.optional(),
  availability_class: workerAvailabilityClassSchema.optional(),
});

type RawWorkflowEntry = z.infer<typeof rawWorkflowEntrySchema>;

function workflowsForPreset(
  preset: WorkflowPreset,
  defaultReviewAgent: DefaultReviewAgent,
): readonly WorkflowRuleConfig[] {
  switch (preset) {
    case 'standard':
      return defaultReviewAgent === DEFAULT_REVIEW_AGENT
        ? STANDARD_PRESET_WORKFLOWS
        : buildStandardPresetWorkflows(defaultReviewAgent);
    case 'rpi':
      return defaultReviewAgent === DEFAULT_REVIEW_AGENT
        ? RPI_PRESET_WORKFLOWS
        : buildRpiPresetWorkflows(defaultReviewAgent);
    case 'incident-response':
      return defaultReviewAgent === DEFAULT_REVIEW_AGENT
        ? INCIDENT_RESPONSE_PRESET_WORKFLOWS
        : buildIncidentResponsePresetWorkflows(defaultReviewAgent);
    default: {
      const exhaustive: never = preset;
      return exhaustive;
    }
  }
}

function expandSelectedPresets(
  selectedPresets: readonly WorkflowPreset[],
  defaultReviewAgent: DefaultReviewAgent,
): readonly WorkflowRuleConfig[] {
  const merged: WorkflowRuleConfig[] = [];
  const indexByName = new Map<string, number>();
  for (const preset of selectedPresets) {
    for (const rule of workflowsForPreset(preset, defaultReviewAgent)) {
      const existingIdx = indexByName.get(rule.name);
      if (existingIdx !== undefined) {
        merged[existingIdx] = rule;
      } else {
        indexByName.set(rule.name, merged.length);
        merged.push(rule);
      }
    }
  }
  return merged;
}

function materializeFullRule(entry: RawWorkflowEntry): WorkflowRuleConfig {
  return workflowRuleSchema.parse(entry);
}

function mergeDisabledPresetRule(
  baseRule: WorkflowRuleConfig,
  entry: RawWorkflowEntry,
): WorkflowRuleConfig {
  return {
    ...baseRule,
    enabled: false,
    ...(entry.on === undefined ? {} : { on: entry.on }),
    ...(entry.pool === undefined ? {} : { pool: entry.pool }),
    ...(entry.agent === undefined ? {} : { agent: entry.agent }),
    ...(entry.mode === undefined ? {} : { mode: entry.mode }),
    ...(entry.verify === undefined ? {} : { verify: entry.verify }),
    ...(entry.max_rounds === undefined ? {} : { max_rounds: entry.max_rounds }),
    ...(entry.on_findings === undefined ? {} : { on_findings: entry.on_findings }),
    ...(entry.require_approval === undefined ? {} : { require_approval: entry.require_approval }),
    ...(entry.repo_checkout === undefined ? {} : { repo_checkout: entry.repo_checkout }),
    ...(entry.role === undefined ? {} : { role: entry.role }),
    ...(entry.mcp_servers === undefined ? {} : { mcp_servers: entry.mcp_servers }),
    ...(entry.inputs_from === undefined ? {} : { inputs_from: entry.inputs_from }),
    ...(entry.on_verdict === undefined ? {} : { on_verdict: entry.on_verdict }),
    ...(entry.tamper_guard === undefined ? {} : { tamper_guard: entry.tamper_guard }),
    ...(entry.output_effect === undefined ? {} : { output_effect: entry.output_effect }),
    ...(entry.trust_mode === undefined ? {} : { trust_mode: entry.trust_mode }),
    ...(entry.flow_kind === undefined ? {} : { flow_kind: entry.flow_kind }),
    ...(entry.availability_class === undefined
      ? {}
      : { availability_class: entry.availability_class }),
  };
}

function mergePresetWorkflows(
  selectedPresets: readonly WorkflowPreset[],
  explicitWorkflows: readonly RawWorkflowEntry[] | undefined,
  defaultReviewAgent: DefaultReviewAgent = DEFAULT_REVIEW_AGENT,
): readonly WorkflowRuleConfig[] | undefined {
  if (selectedPresets.length === 0) {
    if (explicitWorkflows === undefined) {
      return undefined;
    }
    return explicitWorkflows.map(materializeFullRule);
  }
  const baseWorkflows = expandSelectedPresets(selectedPresets, defaultReviewAgent);
  if (explicitWorkflows === undefined || explicitWorkflows.length === 0) {
    return [...baseWorkflows];
  }

  const overridesByName = new Map<string, RawWorkflowEntry>();
  for (const rule of explicitWorkflows) {
    overridesByName.set(rule.name, rule);
  }

  const merged: WorkflowRuleConfig[] = [];
  const consumedOverrides = new Set<string>();
  for (const baseRule of baseWorkflows) {
    const override = overridesByName.get(baseRule.name);
    if (override !== undefined) {
      const hasFullFields =
        override.on !== undefined &&
        override.pool !== undefined &&
        override.agent !== undefined &&
        override.mode !== undefined;
      merged.push(
        hasFullFields ? materializeFullRule(override) : mergeDisabledPresetRule(baseRule, override),
      );
      consumedOverrides.add(baseRule.name);
    } else {
      merged.push(baseRule);
    }
  }
  for (const rule of explicitWorkflows) {
    if (!consumedOverrides.has(rule.name)) {
      merged.push(materializeFullRule(rule));
    }
  }
  return merged;
}

const DAG_REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const DAG_ACTOR_RE = /^[A-Za-z0-9][A-Za-z0-9_.\-[\]]{0,127}$/;

const tomlDagIdSchema = workflowNameSchema;
const tomlDagRepoSchema = z.string().regex(DAG_REPO_SLUG_RE, {
  message: 'Repo slug must match owner/repo',
});
const tomlDagActorSchema = z.string().regex(DAG_ACTOR_RE, {
  message: 'Actor identifier contains invalid characters',
});
const tomlUsdSchema = z.number().finite().min(0).max(100_000);
const tomlTimeoutSecondsSchema = z.number().int().min(1).max(86_400);
const tomlDependsOnSchema = z.array(tomlDagIdSchema).max(MAX_DAG_NODES).default([]);
const tomlInputsFromSchema = z.array(tomlDagIdSchema).min(1).max(32);

const tomlPolicyCeilingSchema: z.ZodType<PolicyCeiling> = z
  .strictObject({
    remaining_usd_budget: tomlUsdSchema,
    max_depth: z.number().int().min(0).max(MAX_DAG_DEPTH),
    allowed_modes: z.array(workflowExecutionModeSchema).min(1).max(WORKFLOW_EXECUTION_MODES.length),
    allowed_effects: z.array(z.enum(DAG_EFFECT_KINDS)).max(DAG_EFFECT_KINDS.length).default([]),
    allowed_repos: z.array(tomlDagRepoSchema).max(512),
    actor_allowlist: z.array(tomlDagActorSchema).max(512),
  })
  .superRefine((raw, ctx): void => {
    const checkUnique = (items: readonly string[], field: string): void => {
      const seen = new Set<string>();
      for (let idx = 0; idx < items.length; idx += 1) {
        const value = items[idx];
        if (value === undefined) {
          continue;
        }
        const key = value.toLowerCase();
        if (seen.has(key)) {
          ctx.addIssue({
            code: 'custom',
            path: [field, idx],
            message: `Duplicate entry '${value}' in ${field}`,
          });
        }
        seen.add(key);
      }
    };
    checkUnique(raw.allowed_modes, 'allowed_modes');
    checkUnique(raw.allowed_effects, 'allowed_effects');
    checkUnique(raw.allowed_repos, 'allowed_repos');
    checkUnique(raw.actor_allowlist, 'actor_allowlist');
    if (!raw.allowed_modes.includes('propose-patch')) {
      for (let idx = 0; idx < raw.allowed_effects.length; idx += 1) {
        const effectKind = raw.allowed_effects[idx];
        if (effectKind !== undefined && isWriteCapableEffectKind(effectKind)) {
          ctx.addIssue({
            code: 'custom',
            path: ['allowed_effects', idx],
            message: `Write-capable effect '${effectKind}' requires 'propose-patch' in allowed_modes`,
          });
        }
      }
    }
  })
  .transform(
    (parsed): PolicyCeiling => ({
      remainingUsdBudget: parsed.remaining_usd_budget,
      maxDepth: parsed.max_depth,
      allowedModes: parsed.allowed_modes,
      allowedEffects: parsed.allowed_effects,
      allowedRepos: parsed.allowed_repos,
      actorAllowlist: parsed.actor_allowlist,
    }),
  );

const tomlGateOptionSchema: z.ZodType<GateQuestionOption> = z
  .strictObject({
    id: tomlDagIdSchema,
    label: z.string().trim().min(1).max(200),
    description: z.string().trim().min(1).max(1_000).optional(),
  })
  .transform(
    (parsed): GateQuestionOption => ({
      id: parsed.id,
      label: parsed.label,
      ...(parsed.description === undefined ? {} : { description: parsed.description }),
    }),
  );

const tomlDagAgentNodeSchema: z.ZodType<DagAgentNode> = z
  .strictObject({
    id: tomlDagIdSchema,
    kind: z.literal('agent'),
    depends_on: tomlDependsOnSchema,
    agent: workflowAgentSchema,
    pool: z.array(workflowPoolSelectorSchema).min(1).max(32),
    mode: workflowExecutionModeSchema,
    role: workflowRoleSchema.optional(),
    repo_checkout: z.boolean().optional(),
    verify: z.boolean().optional(),
    max_rounds: z.number().int().min(1).max(5).optional(),
    tamper_guard: z.boolean().optional(),
    mcp_servers: workflowMcpServersSchema.optional(),
    inputs_from: tomlInputsFromSchema.optional(),
    prompt: z.string().trim().min(1).max(32_768).optional(),
    repo: tomlDagRepoSchema.optional(),
    estimated_usd: tomlUsdSchema.optional(),
    timeout_seconds: tomlTimeoutSecondsSchema.optional(),
  })
  .superRefine((node, ctx): void => {
    if (node.mode === 'propose-patch' && node.mcp_servers !== undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['mcp_servers'],
        message: 'mcp_servers must not be configured on propose-patch agent nodes',
      });
    }
  })
  .transform(
    (parsed): DagAgentNode => ({
      id: parsed.id,
      kind: 'agent',
      dependsOn: parsed.depends_on,
      agent: parsed.agent,
      pool: parsed.pool,
      mode: parsed.mode,
      ...(parsed.role === undefined ? {} : { role: parsed.role }),
      ...(parsed.repo_checkout === undefined ? {} : { repoCheckout: parsed.repo_checkout }),
      ...(parsed.verify === undefined ? {} : { verify: parsed.verify }),
      ...(parsed.max_rounds === undefined ? {} : { maxRounds: parsed.max_rounds }),
      ...(parsed.tamper_guard === undefined ? {} : { tamperGuard: parsed.tamper_guard }),
      ...(parsed.mcp_servers === undefined ? {} : { mcpServers: parsed.mcp_servers }),
      ...(parsed.inputs_from === undefined ? {} : { inputsFrom: parsed.inputs_from }),
      ...(parsed.prompt === undefined ? {} : { prompt: parsed.prompt }),
      ...(parsed.repo === undefined ? {} : { repo: parsed.repo }),
      ...(parsed.estimated_usd === undefined ? {} : { estimatedUsd: parsed.estimated_usd }),
      ...(parsed.timeout_seconds === undefined ? {} : { timeoutSeconds: parsed.timeout_seconds }),
    }),
  );

const tomlHumanApprovalGateSchema: z.ZodType<DagHumanApprovalGateNode> = z
  .strictObject({
    id: tomlDagIdSchema,
    kind: z.literal('gate'),
    depends_on: tomlDependsOnSchema,
    gate_type: z.literal('human_approval'),
    prompt: z.string().trim().min(1).max(8_192),
    required_approvers: z.array(tomlDagActorSchema).min(1).max(64).optional(),
    require_exact_sha: z.boolean().optional(),
    inputs_from: tomlInputsFromSchema.optional(),
    timeout_seconds: tomlTimeoutSecondsSchema.optional(),
  })
  .transform(
    (parsed): DagHumanApprovalGateNode => ({
      id: parsed.id,
      kind: 'gate',
      dependsOn: parsed.depends_on,
      gateType: 'human_approval',
      prompt: parsed.prompt,
      ...(parsed.required_approvers === undefined
        ? {}
        : { requiredApprovers: parsed.required_approvers }),
      ...(parsed.require_exact_sha === undefined
        ? {}
        : { requireExactSha: parsed.require_exact_sha }),
      ...(parsed.inputs_from === undefined ? {} : { inputsFrom: parsed.inputs_from }),
      ...(parsed.timeout_seconds === undefined ? {} : { timeoutSeconds: parsed.timeout_seconds }),
    }),
  );

const tomlAskUserQuestionGateSchema: z.ZodType<DagAskUserQuestionGateNode> = z
  .strictObject({
    id: tomlDagIdSchema,
    kind: z.literal('gate'),
    depends_on: tomlDependsOnSchema,
    gate_type: z.literal('ask_user_question'),
    question: z.string().trim().min(1).max(4_096),
    options: z.array(tomlGateOptionSchema).min(1).max(MAX_GATE_OPTIONS),
    allow_multiple: z.boolean().optional(),
    inputs_from: tomlInputsFromSchema.optional(),
    timeout_seconds: tomlTimeoutSecondsSchema.optional(),
  })
  .superRefine((gate, ctx): void => {
    const seen = new Set<string>();
    for (let idx = 0; idx < gate.options.length; idx += 1) {
      const option = gate.options[idx];
      if (option === undefined) {
        continue;
      }
      if (seen.has(option.id)) {
        ctx.addIssue({
          code: 'custom',
          path: ['options', idx, 'id'],
          message: `Duplicate option id '${option.id}' in ask_user_question gate '${gate.id}'`,
        });
      }
      seen.add(option.id);
    }
  })
  .transform(
    (parsed): DagAskUserQuestionGateNode => ({
      id: parsed.id,
      kind: 'gate',
      dependsOn: parsed.depends_on,
      gateType: 'ask_user_question',
      question: parsed.question,
      options: parsed.options,
      ...(parsed.allow_multiple === undefined ? {} : { allowMultiple: parsed.allow_multiple }),
      ...(parsed.inputs_from === undefined ? {} : { inputsFrom: parsed.inputs_from }),
      ...(parsed.timeout_seconds === undefined ? {} : { timeoutSeconds: parsed.timeout_seconds }),
    }),
  );

const tomlCiCheckGateSchema: z.ZodType<DagCiCheckGateNode> = z
  .strictObject({
    id: tomlDagIdSchema,
    kind: z.literal('gate'),
    depends_on: tomlDependsOnSchema,
    gate_type: z.literal('ci_check'),
    check_name: z.string().trim().min(1).max(256),
    require_success: z.boolean().optional(),
    inputs_from: tomlInputsFromSchema.optional(),
    timeout_seconds: tomlTimeoutSecondsSchema.optional(),
  })
  .transform(
    (parsed): DagCiCheckGateNode => ({
      id: parsed.id,
      kind: 'gate',
      dependsOn: parsed.depends_on,
      gateType: 'ci_check',
      checkName: parsed.check_name,
      ...(parsed.require_success === undefined ? {} : { requireSuccess: parsed.require_success }),
      ...(parsed.inputs_from === undefined ? {} : { inputsFrom: parsed.inputs_from }),
      ...(parsed.timeout_seconds === undefined ? {} : { timeoutSeconds: parsed.timeout_seconds }),
    }),
  );

const tomlDagGateNodeSchema: z.ZodType<DagGateNode> = z.union([
  tomlHumanApprovalGateSchema,
  tomlAskUserQuestionGateSchema,
  tomlCiCheckGateSchema,
]);

const tomlDagEffectNodeSchema: z.ZodType<DagEffectNode> = z
  .strictObject({
    id: tomlDagIdSchema,
    kind: z.literal('effect'),
    depends_on: tomlDependsOnSchema,
    effect_kind: z.enum(DAG_EFFECT_KINDS),
    inputs_from: tomlInputsFromSchema.optional(),
    repo: tomlDagRepoSchema.optional(),
    channel: z.string().trim().min(1).max(128).optional(),
    draft: z.boolean().optional(),
    require_tamper_pass: z.boolean().optional(),
    estimated_usd: tomlUsdSchema.optional(),
    timeout_seconds: tomlTimeoutSecondsSchema.optional(),
  })
  .superRefine((effect, ctx): void => {
    if (effect.effect_kind === 'slack_post' && effect.channel === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['channel'],
        message: "slack_post effect requires 'channel'",
      });
    }
    if (effect.effect_kind === 'git_draft_pr' && effect.draft === false) {
      ctx.addIssue({
        code: 'custom',
        path: ['draft'],
        message: 'git_draft_pr effect must not set draft=false',
      });
    }
    if (
      (effect.effect_kind === 'git_draft_pr' || effect.effect_kind === 'git_push') &&
      effect.require_tamper_pass === false
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['require_tamper_pass'],
        message: `${effect.effect_kind} effect must not disable patch verification via require_tamper_pass=false`,
      });
    }
  })
  .transform(
    (parsed): DagEffectNode => ({
      id: parsed.id,
      kind: 'effect',
      dependsOn: parsed.depends_on,
      effectKind: parsed.effect_kind,
      ...(parsed.inputs_from === undefined ? {} : { inputsFrom: parsed.inputs_from }),
      ...(parsed.repo === undefined ? {} : { repo: parsed.repo }),
      ...(parsed.channel === undefined ? {} : { channel: parsed.channel }),
      ...(parsed.draft === undefined ? {} : { draft: parsed.draft }),
      ...(parsed.require_tamper_pass === undefined
        ? {}
        : { requireTamperPass: parsed.require_tamper_pass }),
      ...(parsed.estimated_usd === undefined ? {} : { estimatedUsd: parsed.estimated_usd }),
      ...(parsed.timeout_seconds === undefined ? {} : { timeoutSeconds: parsed.timeout_seconds }),
    }),
  );

const tomlDagPlanSubdagNodeSchema: z.ZodType<DagPlanSubdagNode> = z
  .strictObject({
    id: tomlDagIdSchema,
    kind: z.literal('plan_subdag'),
    depends_on: tomlDependsOnSchema,
    agent: workflowAgentSchema,
    pool: z.array(workflowPoolSelectorSchema).min(1).max(32),
    mode: z.literal('read-only').default('read-only'),
    policy_ceiling: tomlPolicyCeilingSchema.optional(),
    max_nodes: z.number().int().min(1).max(MAX_DAG_NODES).optional(),
    prompt: z.string().trim().min(1).max(32_768).optional(),
    repo: tomlDagRepoSchema.optional(),
    repo_checkout: z.boolean().optional(),
    mcp_servers: workflowMcpServersSchema.optional(),
    inputs_from: tomlInputsFromSchema.optional(),
    estimated_usd: tomlUsdSchema.optional(),
    timeout_seconds: tomlTimeoutSecondsSchema.optional(),
  })
  .transform(
    (parsed): DagPlanSubdagNode => ({
      id: parsed.id,
      kind: 'plan_subdag',
      dependsOn: parsed.depends_on,
      agent: parsed.agent,
      pool: parsed.pool,
      mode: 'read-only',
      ...(parsed.policy_ceiling === undefined ? {} : { policyCeiling: parsed.policy_ceiling }),
      ...(parsed.max_nodes === undefined ? {} : { maxNodes: parsed.max_nodes }),
      ...(parsed.prompt === undefined ? {} : { prompt: parsed.prompt }),
      ...(parsed.repo === undefined ? {} : { repo: parsed.repo }),
      ...(parsed.repo_checkout === undefined ? {} : { repoCheckout: parsed.repo_checkout }),
      ...(parsed.mcp_servers === undefined ? {} : { mcpServers: parsed.mcp_servers }),
      ...(parsed.inputs_from === undefined ? {} : { inputsFrom: parsed.inputs_from }),
      ...(parsed.estimated_usd === undefined ? {} : { estimatedUsd: parsed.estimated_usd }),
      ...(parsed.timeout_seconds === undefined ? {} : { timeoutSeconds: parsed.timeout_seconds }),
    }),
  );

const tomlDagNodeUnionSchema: z.ZodType<DagNode> = z.lazy((): z.ZodType<DagNode> => {
  const tomlSubworkflowNodeSchema: z.ZodType<DagSubworkflowNode> = z
    .strictObject({
      id: tomlDagIdSchema,
      kind: z.literal('subworkflow'),
      depends_on: tomlDependsOnSchema,
      subworkflow_ref: tomlDagIdSchema.optional(),
      dag: tomlDagSpecSchema.optional(),
      policy_ceiling: tomlPolicyCeilingSchema.optional(),
      inputs_from: tomlInputsFromSchema.optional(),
      estimated_usd: tomlUsdSchema.optional(),
      timeout_seconds: tomlTimeoutSecondsSchema.optional(),
    })
    .superRefine((node, ctx): void => {
      const hasRef = node.subworkflow_ref !== undefined;
      const hasDag = node.dag !== undefined;
      if (hasRef === hasDag) {
        ctx.addIssue({
          code: 'custom',
          message: `subworkflow node '${node.id}' must specify exactly one of 'subworkflow_ref' or 'dag'`,
        });
      }
    })
    .transform(
      (parsed): DagSubworkflowNode => ({
        id: parsed.id,
        kind: 'subworkflow',
        dependsOn: parsed.depends_on,
        ...(parsed.subworkflow_ref === undefined
          ? {}
          : { subworkflowRef: parsed.subworkflow_ref }),
        ...(parsed.dag === undefined ? {} : { dag: parsed.dag }),
        ...(parsed.policy_ceiling === undefined ? {} : { policyCeiling: parsed.policy_ceiling }),
        ...(parsed.inputs_from === undefined ? {} : { inputsFrom: parsed.inputs_from }),
        ...(parsed.estimated_usd === undefined ? {} : { estimatedUsd: parsed.estimated_usd }),
        ...(parsed.timeout_seconds === undefined ? {} : { timeoutSeconds: parsed.timeout_seconds }),
      }),
    );

  const tomlForEachNodeSchema: z.ZodType<DagForEachNode> = z
    .strictObject({
      id: tomlDagIdSchema,
      kind: z.literal('for_each'),
      depends_on: tomlDependsOnSchema,
      items_from: tomlDagIdSchema,
      max_concurrency: z.number().int().min(1).max(MAX_FOR_EACH_CONCURRENCY),
      max_items: z.number().int().min(1).max(MAX_FOR_EACH_ITEMS).optional(),
      item_dag: tomlDagSpecSchema,
      policy_ceiling: tomlPolicyCeilingSchema.optional(),
      estimated_usd_per_item: tomlUsdSchema.optional(),
      timeout_seconds: tomlTimeoutSecondsSchema.optional(),
    })
    .superRefine((node, ctx): void => {
      if (!node.depends_on.includes(node.items_from)) {
        ctx.addIssue({
          code: 'custom',
          path: ['items_from'],
          message: `for_each node '${node.id}' must list items_from '${node.items_from}' in depends_on`,
        });
      }
    })
    .transform(
      (parsed): DagForEachNode => ({
        id: parsed.id,
        kind: 'for_each',
        dependsOn: parsed.depends_on,
        itemsFrom: parsed.items_from,
        maxConcurrency: parsed.max_concurrency,
        ...(parsed.max_items === undefined ? {} : { maxItems: parsed.max_items }),
        itemDag: parsed.item_dag,
        ...(parsed.policy_ceiling === undefined ? {} : { policyCeiling: parsed.policy_ceiling }),
        ...(parsed.estimated_usd_per_item === undefined
          ? {}
          : { estimatedUsdPerItem: parsed.estimated_usd_per_item }),
        ...(parsed.timeout_seconds === undefined ? {} : { timeoutSeconds: parsed.timeout_seconds }),
      }),
    );

  return z.union([
    tomlDagAgentNodeSchema,
    tomlSubworkflowNodeSchema,
    tomlForEachNodeSchema,
    tomlDagPlanSubdagNodeSchema,
    tomlDagGateNodeSchema,
    tomlDagEffectNodeSchema,
  ]);
});

const tomlDagSpecSchema: z.ZodType<DagSpec> = z.lazy((): z.ZodType<DagSpec> =>
  z
    .strictObject({
      name: tomlDagIdSchema,
      max_usd_budget: tomlUsdSchema.optional(),
      nodes: z.array(tomlDagNodeUnionSchema).min(1).max(MAX_DAG_NODES),
      subworkflows: z.record(tomlDagIdSchema, tomlDagSpecSchema).optional(),
    })
    .transform(
      (parsed): DagSpec => ({
        name: parsed.name,
        nodes: parsed.nodes,
        ...(parsed.max_usd_budget === undefined ? {} : { maxUsdBudget: parsed.max_usd_budget }),
        ...(parsed.subworkflows === undefined ? {} : { subworkflows: parsed.subworkflows }),
      }),
    ),
);

const tomlSubworkflowEntrySchema: z.ZodType<RepoSubworkflowConfig> = tomlDagSpecSchema.transform(
  (spec): RepoSubworkflowConfig => ({
    name: spec.name,
    ...(spec.maxUsdBudget === undefined ? {} : { max_usd_budget: spec.maxUsdBudget }),
    nodes: spec.nodes,
  }),
);

function buildSubworkflowsRecord(
  subworkflows: readonly RepoSubworkflowConfig[] | undefined,
): Readonly<Record<string, DagSpec>> {
  const record: Record<string, DagSpec> = {};
  if (subworkflows === undefined) {
    return record;
  }
  for (const entry of subworkflows) {
    record[entry.name] = {
      name: entry.name,
      nodes: entry.nodes,
      ...(entry.max_usd_budget === undefined ? {} : { maxUsdBudget: entry.max_usd_budget }),
    };
  }
  return record;
}

function createRepoFactoryConfigSchema(
  defaultReviewAgent: DefaultReviewAgent,
): z.ZodType<RepoFactoryConfig> {
  return z
  .strictObject({
    review: reviewConfigSchema.optional(),
    merge_train: mergeTrainConfigSchema.optional(),
    triage: triageConfigSchema.optional(),
    execute: executeConfigSchema.optional(),
    memory_loop: memoryLoopConfigSchema.optional(),
    gates: gatesConfigSchema.optional(),
    features: featuresConfigSchema.optional(),
    routing: routingConfigSchema.optional(),
    approvals: approvalsConfigSchema.optional(),
    preset: workflowPresetSchema.optional(),
    presets: z.array(workflowPresetSchema).min(1).max(ALL_WORKFLOW_PRESETS.length).optional(),
    trust_mode: triggerTrustModeSchema.optional(),
    max_usd_budget: tomlUsdSchema.optional(),
    workflows: z.array(rawWorkflowEntrySchema).optional(),
    nodes: z.array(tomlDagNodeUnionSchema).min(1).max(MAX_DAG_NODES).optional(),
    subworkflows: z.array(tomlSubworkflowEntrySchema).min(1).max(64).optional(),
    intakes: z.array(repoIntakeConfigSchema).min(1).max(32).optional(),
    stages: z.array(repoStageConfigSchema).min(1).max(16).optional(),
    merge_confidence: repoMergeConfidenceConfigSchema.optional(),
  })
  .superRefine((parsed, ctx): void => {
    if (parsed.preset !== undefined && parsed.presets !== undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['presets'],
        message: "Specify either 'preset' or 'presets', not both",
      });
    }

    const seenPresets = new Set<WorkflowPreset>();
    if (parsed.presets !== undefined) {
      for (let idx = 0; idx < parsed.presets.length; idx += 1) {
        const presetName = parsed.presets[idx];
        if (presetName === undefined) {
          continue;
        }
        if (seenPresets.has(presetName)) {
          ctx.addIssue({
            code: 'custom',
            path: ['presets', idx],
            message: `Duplicate preset '${presetName}' in presets`,
          });
        }
        seenPresets.add(presetName);
      }
    }

    if (parsed.workflows !== undefined) {
      const selectedPresets =
        parsed.presets !== undefined
          ? parsed.presets
          : parsed.preset !== undefined
            ? [parsed.preset]
            : [];
      const presetRuleNames = new Set(
        expandSelectedPresets(selectedPresets, defaultReviewAgent).map((rule) => rule.name),
      );

      const seenNames = new Set<string>();
      for (let idx = 0; idx < parsed.workflows.length; idx += 1) {
        const rule = parsed.workflows[idx];
        if (rule === undefined) {
          continue;
        }
        if (seenNames.has(rule.name)) {
          ctx.addIssue({
            code: 'custom',
            path: ['workflows', idx, 'name'],
            message: `Duplicate workflow name '${rule.name}' in [[workflows]]`,
          });
        }
        seenNames.add(rule.name);

        const isPresetDisable = rule.enabled === false && presetRuleNames.has(rule.name);
        if (!isPresetDisable) {
          if (rule.on === undefined) {
            ctx.addIssue({
              code: 'custom',
              path: ['workflows', idx, 'on'],
              message: `Workflow '${rule.name}' requires 'on' triggers`,
            });
          }
          if (rule.pool === undefined) {
            ctx.addIssue({
              code: 'custom',
              path: ['workflows', idx, 'pool'],
              message: `Workflow '${rule.name}' requires 'pool' selectors`,
            });
          }
          if (rule.agent === undefined) {
            ctx.addIssue({
              code: 'custom',
              path: ['workflows', idx, 'agent'],
              message: `Workflow '${rule.name}' requires 'agent'`,
            });
          }
          if (rule.mode === undefined) {
            ctx.addIssue({
              code: 'custom',
              path: ['workflows', idx, 'mode'],
              message: `Workflow '${rule.name}' requires 'mode'`,
            });
          }
        }
      }
    }

    const subworkflowList = parsed.subworkflows ?? [];
    if (parsed.subworkflows !== undefined) {
      const seenSubNames = new Set<string>();
      for (let idx = 0; idx < parsed.subworkflows.length; idx += 1) {
        const entry = parsed.subworkflows[idx];
        if (entry === undefined) {
          continue;
        }
        if (seenSubNames.has(entry.name)) {
          ctx.addIssue({
            code: 'custom',
            path: ['subworkflows', idx, 'name'],
            message: `Duplicate subworkflow name '${entry.name}' in [[subworkflows]]`,
          });
        }
        seenSubNames.add(entry.name);
      }
    }

    const subworkflowRecord = buildSubworkflowsRecord(
      subworkflowList.length > 0 ? subworkflowList : undefined,
    );
    for (const sub of subworkflowList) {
      const subSpec: DagSpec = {
        name: sub.name,
        nodes: sub.nodes,
        ...(sub.max_usd_budget === undefined ? {} : { maxUsdBudget: sub.max_usd_budget }),
      };
      try {
        validateDagTopology(subSpec, subworkflowRecord, new Set<string>([sub.name]));
      } catch (err) {
        if (err instanceof DagValidationError) {
          ctx.addIssue({
            code: 'custom',
            path: ['subworkflows'],
            message: err.message,
          });
        } else {
          throw err;
        }
      }
    }

    if (parsed.nodes !== undefined) {
      const rootSpec: DagSpec = {
        name: 'root',
        nodes: parsed.nodes,
        ...(parsed.max_usd_budget === undefined ? {} : { maxUsdBudget: parsed.max_usd_budget }),
      };
      try {
        validateDagTopology(rootSpec, subworkflowRecord);
      } catch (err) {
        if (err instanceof DagValidationError) {
          ctx.addIssue({
            code: 'custom',
            path: ['nodes'],
            message: err.message,
          });
        } else {
          throw err;
        }
      }
    }

    validatePipelineCrossReferences(
      {
        ...(parsed.intakes === undefined ? {} : { intakes: parsed.intakes }),
        ...(parsed.stages === undefined ? {} : { stages: parsed.stages }),
      },
      ctx,
    );
  })
  .transform((parsed): RepoFactoryConfig => {
    const selectedPresets =
      parsed.presets !== undefined
        ? parsed.presets
        : parsed.preset !== undefined
          ? [parsed.preset]
          : [];
    const resolvedWorkflows = mergePresetWorkflows(
      selectedPresets,
      parsed.workflows,
      defaultReviewAgent,
    );
    return {
      ...(parsed.review === undefined ? {} : { review: parsed.review }),
      ...(parsed.merge_train === undefined ? {} : { merge_train: parsed.merge_train }),
      ...(parsed.triage === undefined ? {} : { triage: parsed.triage }),
      ...(parsed.execute === undefined ? {} : { execute: parsed.execute }),
      ...(parsed.memory_loop === undefined ? {} : { memory_loop: parsed.memory_loop }),
      ...(parsed.gates === undefined ? {} : { gates: parsed.gates }),
      ...(parsed.features === undefined ? {} : { features: parsed.features }),
      ...(parsed.routing === undefined ? {} : { routing: parsed.routing }),
      ...(parsed.approvals === undefined ? {} : { approvals: parsed.approvals }),
      ...(parsed.preset === undefined ? {} : { preset: parsed.preset }),
      ...(parsed.presets === undefined ? {} : { presets: parsed.presets }),
      ...(parsed.trust_mode === undefined ? {} : { trust_mode: parsed.trust_mode }),
      ...(parsed.max_usd_budget === undefined ? {} : { max_usd_budget: parsed.max_usd_budget }),
      ...(resolvedWorkflows === undefined ? {} : { workflows: resolvedWorkflows }),
      ...(parsed.nodes === undefined ? {} : { nodes: parsed.nodes }),
      ...(parsed.subworkflows === undefined ? {} : { subworkflows: parsed.subworkflows }),
      ...(parsed.intakes === undefined ? {} : { intakes: parsed.intakes }),
      ...(parsed.stages === undefined ? {} : { stages: parsed.stages }),
      ...(parsed.merge_confidence === undefined
        ? {}
        : { merge_confidence: parsed.merge_confidence }),
    };
  });
}

/** Fail-closed Zod schema validating `.badmachines/factory.toml` and expanding `preset` / `presets`. */
export const repoFactoryConfigSchema: z.ZodType<RepoFactoryConfig> =
  createRepoFactoryConfigSchema(DEFAULT_REVIEW_AGENT);

/**
 * Converts declared `nodes` + `[[subworkflows]]` from a parsed `.badmachines/factory.toml`
 * into a root `DagSpec`, or returns `undefined` when no DAG `nodes` are declared.
 */
export function toRootDagSpec(config: RepoFactoryConfig, name = 'root'): DagSpec | undefined {
  if (config.nodes === undefined || config.nodes.length === 0) {
    return undefined;
  }
  const subworkflows =
    config.subworkflows === undefined ? undefined : buildSubworkflowsRecord(config.subworkflows);
  return {
    name,
    nodes: config.nodes,
    ...(config.max_usd_budget === undefined ? {} : { maxUsdBudget: config.max_usd_budget }),
    ...(subworkflows === undefined ? {} : { subworkflows }),
  };
}

export {
  DAG_NODE_KINDS,
  evaluatePrActivityLock,
  evaluateStageTransition,
  INTAKE_DEDUPE_KEYS,
  INTAKE_SOURCES,
  MERGE_CONFIDENCE_CHECKS,
  OWNER_RESOLUTION_STEPS,
  parsePipelineDurationMs,
  PR_ACTIVITY_LOCK_ACCESS,
  PR_ACTIVITY_LOCK_SCOPES,
  repoIntakeConfigSchema,
  repoMergeConfidenceConfigSchema,
  repoPrActivityLockSchema,
  repoReviewRequestSchema,
  repoStageConfigSchema,
  REVIEW_REQUEST_THRESHOLDS,
  selectEligibleReviewer,
  STAGE_READINESS_GATES,
  validatePipelineCrossReferences,
  type ActivePrActivityLock,
  type IntakeDedupeKey,
  type IntakeSource,
  type MergeConfidenceCheck,
  type OwnerResolutionStep,
  type PrActivityLockAccess,
  type PrActivityLockDecision,
  type PrActivityLockScope,
  type RepoIntakeConfig,
  type RepoMergeConfidenceConfig,
  type RepoPrActivityLockConfig,
  type RepoReviewRequestConfig,
  type RepoStageConfig,
  type ReviewerSelectionResult,
  type ReviewRequestThreshold,
  type StageReadinessGate,
  type StageTransitionDecision,
};

type NormalizedTomlValue =
  | string
  | number
  | boolean
  | Date
  | readonly NormalizedTomlValue[]
  | { readonly [key: string]: NormalizedTomlValue };

function assertNotForbiddenIdentifier(identifier: string, path: string): void {
  const lower = identifier.toLowerCase();
  if (FORBIDDEN_OBJECT_KEYS.has(lower)) {
    throw new PermanentFactoryError(
      `Invalid key '${identifier}' at '${path}' in ${REPO_FACTORY_CONFIG_PATH}`,
    );
  }
  if (FORBIDDEN_OPERATOR_KEYS.has(lower)) {
    throw new PermanentFactoryError(
      `Forbidden operator-only key '${identifier}' at '${path}' in ${REPO_FACTORY_CONFIG_PATH}`,
    );
  }
}

function normalizeAndValidateTomlValue(
  value: TomlValueWithoutBigInt,
  currentPath: string,
): NormalizedTomlValue {
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }
  if (value instanceof TomlDate || value instanceof Date) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item, idx): NormalizedTomlValue =>
      normalizeAndValidateTomlValue(item, `${currentPath}[${idx}]`),
    );
  }

  const normalized: Record<string, NormalizedTomlValue> = {};
  for (const [key, child] of Object.entries(value)) {
    const childPath = currentPath.length === 0 ? key : `${currentPath}.${key}`;
    assertNotForbiddenIdentifier(key, childPath);
    normalized[key] = normalizeAndValidateTomlValue(child, childPath);
  }
  return normalized;
}

/**
 * Parses and strictly validates a `.badmachines/factory.toml` document using `smol-toml`.
 * Throws `PermanentFactoryError` on syntax errors, size limits, operator-only sections/keys
 * at any depth, unknown keys, duplicate definitions, or invalid schema values.
 */
export function parseRepoFactoryToml(
  tomlText: string,
  maxBytes = DEFAULT_MAX_REPO_FACTORY_TOML_BYTES,
  options?: ParseRepoFactoryTomlOptions,
): RepoFactoryConfig {
  if (tomlText.includes('\0')) {
    throw new PermanentFactoryError(`${REPO_FACTORY_CONFIG_PATH} must not contain NUL bytes`);
  }
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    throw new PermanentFactoryError(`Invalid maxBytes '${maxBytes}' for ${REPO_FACTORY_CONFIG_PATH}`);
  }
  if (Buffer.byteLength(tomlText, 'utf8') > maxBytes) {
    throw new PermanentFactoryError(
      `${REPO_FACTORY_CONFIG_PATH} exceeds maximum allowed size of ${maxBytes} bytes`,
    );
  }

  let parsedToml: TomlTableWithoutBigInt;
  try {
    parsedToml = parseToml(tomlText, {
      integersAsBigInt: false,
      useLegacyDate: true,
      unsafeKeyBehaviour: 'throw',
      maxDepth: MAX_TOML_PARSE_DEPTH,
    });
  } catch (err) {
    if (err instanceof TomlError) {
      throw new PermanentFactoryError(
        `Invalid TOML syntax in ${REPO_FACTORY_CONFIG_PATH} (line ${err.line}, column ${err.column}): ${err.message}`,
        { cause: err },
      );
    }
    const detail = err instanceof Error ? err.message : String(err);
    throw new PermanentFactoryError(
      `Invalid TOML syntax in ${REPO_FACTORY_CONFIG_PATH}: ${detail}`,
      { cause: err },
    );
  }

  const normalizedRoot = normalizeAndValidateTomlValue(parsedToml, '');
  const defaultReviewAgent = options?.defaultReviewAgent ?? DEFAULT_REVIEW_AGENT;
  const activeSchema =
    defaultReviewAgent === DEFAULT_REVIEW_AGENT
      ? repoFactoryConfigSchema
      : createRepoFactoryConfigSchema(defaultReviewAgent);
  const validated = activeSchema.safeParse(normalizedRoot);
  if (!validated.success) {
    const detail = validated.error.issues
      .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new PermanentFactoryError(
      `Invalid ${REPO_FACTORY_CONFIG_PATH}: ${detail}`,
    );
  }
  return validated.data;
}

/** Optional scoped matching context for `matchWorkflowRules` (trigger sourceKind/triggerId and workflow filter). */
export interface WorkflowMatchContext {
  readonly sourceKind?: string;
  readonly triggerId?: string;
  readonly workflowName?: string;
  readonly isPrReviewComment?: boolean;
}

function matchesWorkflowTrigger(
  pattern: string,
  eventType: string,
  signalName: string | undefined,
  context: WorkflowMatchContext | undefined,
): boolean {
  if (eventType === 'workflow.signal') {
    if (signalName === undefined || signalName.length === 0) {
      return false;
    }
    if (pattern === 'workflow.signal:*') {
      return true;
    }
    return pattern === `${WORKFLOW_SIGNAL_PREFIX}${signalName}`;
  }

  if (eventType.startsWith(WORKFLOW_SIGNAL_PREFIX)) {
    const inlineSignal = eventType.slice(WORKFLOW_SIGNAL_PREFIX.length);
    if (inlineSignal.length === 0) {
      return false;
    }
    if (signalName !== undefined && signalName !== inlineSignal) {
      return false;
    }
    if (pattern === 'workflow.signal:*') {
      return true;
    }
    return pattern === `${WORKFLOW_SIGNAL_PREFIX}${inlineSignal}`;
  }

  if (signalName !== undefined) {
    return false;
  }

  if (eventType === 'trigger.fired') {
    if (pattern === 'trigger.fired' || pattern === 'trigger.*' || pattern === 'trigger.fired:*') {
      return true;
    }
    if (
      context?.sourceKind !== undefined &&
      context.sourceKind.length > 0 &&
      pattern === `${WORKFLOW_TRIGGER_FIRED_PREFIX}${context.sourceKind}`
    ) {
      return true;
    }
    if (
      context?.triggerId !== undefined &&
      context.triggerId.length > 0 &&
      pattern === `${WORKFLOW_TRIGGER_FIRED_PREFIX}${context.triggerId}`
    ) {
      return true;
    }
    return false;
  }

  if (eventType.startsWith(WORKFLOW_TRIGGER_FIRED_PREFIX)) {
    const inlineScope = eventType.slice(WORKFLOW_TRIGGER_FIRED_PREFIX.length);
    if (inlineScope.length === 0) {
      return false;
    }
    if (pattern === 'trigger.fired' || pattern === 'trigger.*' || pattern === 'trigger.fired:*') {
      return true;
    }
    return pattern === `${WORKFLOW_TRIGGER_FIRED_PREFIX}${inlineScope}`;
  }

  if (pattern === WORKFLOW_PR_REVIEW_COMMENT_TRIGGER) {
    return eventType === 'github.issue.commented' && context?.isPrReviewComment === true;
  }

  if (pattern === eventType) {
    return true;
  }
  if (pattern.endsWith('.*')) {
    const prefix = pattern.slice(0, -1);
    return eventType.startsWith(prefix) && eventType.length > prefix.length;
  }
  return false;
}

/** Returns all active (`enabled !== false`) workflows from `config` in declaration order. */
export function getActiveWorkflowRules(config: RepoFactoryConfig): readonly WorkflowRuleConfig[] {
  const workflows = config.workflows;
  if (workflows === undefined || workflows.length === 0) {
    return [];
  }
  return workflows.filter((rule) => rule.enabled !== false);
}

/**
 * Pure helper selecting active (`enabled !== false`) declarative `workflows` entries matching
 * `eventType` (and optional `signalName` or scoped trigger `context`) in declaration order.
 */
export function matchWorkflowRules(
  config: RepoFactoryConfig,
  eventType: string,
  signalName?: string,
  context?: WorkflowMatchContext,
): readonly WorkflowRuleConfig[] {
  const activeWorkflows = getActiveWorkflowRules(config);
  if (activeWorkflows.length === 0) {
    return [];
  }

  const normalizedEvent = eventType.trim();
  if (normalizedEvent.length === 0) {
    return [];
  }

  const normalizedSignal = signalName === undefined ? undefined : signalName.trim();
  if (signalName !== undefined && normalizedSignal === '') {
    return [];
  }

  const workflowFilter = context?.workflowName?.trim();
  const scopedContext: WorkflowMatchContext | undefined =
    context === undefined
      ? undefined
      : {
          ...(context.sourceKind === undefined ? {} : { sourceKind: context.sourceKind.trim() }),
          ...(context.triggerId === undefined ? {} : { triggerId: context.triggerId.trim() }),
          ...(context.isPrReviewComment === undefined
            ? {}
            : { isPrReviewComment: context.isPrReviewComment }),
        };

  return activeWorkflows.filter((rule) => {
    if (workflowFilter !== undefined && workflowFilter.length > 0 && rule.name !== workflowFilter) {
      return false;
    }
    return rule.on.some((pattern) =>
      matchesWorkflowTrigger(pattern, normalizedEvent, normalizedSignal, scopedContext),
    );
  });
}
