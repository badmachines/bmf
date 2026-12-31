/**
 * @fileoverview Pure Zod v4 recursive DAG schema, monotonic PolicyCeiling narrowing,
 * and structural/policy DAG validation. Zero Node.js built-in imports so this module
 * is safe to bundle directly inside Temporal's deterministic workflow sandbox.
 */

import { z } from 'zod';

export const DAG_NODE_KINDS = [
  'agent',
  'subworkflow',
  'for_each',
  'plan_subdag',
  'fork',
  'gate',
  'effect',
] as const;
export type DagNodeKind = (typeof DAG_NODE_KINDS)[number];

export const DAG_EXECUTION_MODES = ['read-only', 'propose-patch', 'verify-only'] as const;
export type DagExecutionMode = (typeof DAG_EXECUTION_MODES)[number];

export const DAG_AGENT_ROLES = ['investigator', 'patcher', 'reviewer', 'planner', 'coder'] as const;
export type DagAgentRole = (typeof DAG_AGENT_ROLES)[number];

export const DAG_GATE_TYPES = ['human_approval', 'ask_user_question', 'ci_check'] as const;
export type DagGateType = (typeof DAG_GATE_TYPES)[number];

export const DAG_EFFECT_KINDS = [
  'git_draft_pr',
  'git_push',
  'github_review',
  'merge_train',
  'slack_post',
] as const;
export type DagEffectKind = (typeof DAG_EFFECT_KINDS)[number];

/** Write-capable repository/merge effects forbidden under read-only or verify-only ceilings. */
export const WRITE_CAPABLE_EFFECT_KINDS = [
  'git_draft_pr',
  'git_push',
  'merge_train',
] as const satisfies readonly DagEffectKind[];

/** Non-repository-mutating notification/review effects. */
export const READ_ONLY_EFFECT_KINDS = [
  'github_review',
  'slack_post',
] as const satisfies readonly DagEffectKind[];

const WRITE_CAPABLE_EFFECT_SET: ReadonlySet<DagEffectKind> = new Set(WRITE_CAPABLE_EFFECT_KINDS);

/** Returns true when `effectKind` mutates git branches, pull requests, or merge queues. */
export function isWriteCapableEffectKind(effectKind: DagEffectKind): boolean {
  return WRITE_CAPABLE_EFFECT_SET.has(effectKind);
}

export const SANDBOX_DRIVERS = ['incus', 'srt', 'docker', 'e2b', 'sprites'] as const;
export type SandboxDriverKind = (typeof SANDBOX_DRIVERS)[number];
export const sandboxDriverKindSchema = z.enum(SANDBOX_DRIVERS);

/** Strict dot-free, slash-free opaque sandbox reference identifier safe for control plane & Temporal state. */
export const OPAQUE_SANDBOX_REF_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
export const opaqueSandboxRefIdSchema = z
  .string()
  .trim()
  .regex(
    OPAQUE_SANDBOX_REF_ID_RE,
    'Opaque sandboxRefId must match ^[A-Za-z0-9_-]{1,128}$',
  );

export const MAX_DAG_NODES = 128;
export const MAX_DAG_DEPTH = 16;
export const MAX_FOR_EACH_CONCURRENCY = 64;
export const MAX_FOR_EACH_ITEMS = 256;
export const DEFAULT_MAX_FOR_EACH_ITEMS = 64;
export const DEFAULT_FORK_MAX_CONCURRENT = 6;
export const MAX_FORK_CONCURRENCY = 12;
export const MAX_FORK_BRANCHES = 32;
export const FORK_NESTED_ERROR_CODE = 'fork_nested';
export const MAX_GATE_OPTIONS = 16;

const DAG_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const DAG_AGENT_RE = /^[A-Za-z0-9._-]{1,64}$/;
const DAG_POOL_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const DAG_REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const DAG_ACTOR_RE = /^[A-Za-z0-9][A-Za-z0-9_.\-[\]]{0,127}$/;
const MCP_SERVER_NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;
const UNSAFE_MCP_TOOL_NAME_RE =
  /(?:^|[.:/_-])(?:delete|remove|drop|truncate|destroy|purge|write|create|update|patch|put|post|exec|execute|run|shell|bash|ssh|merge|push|commit|close|reopen|assign|label|comment|approve|reject|dismiss|trigger|invoke|deploy|rollback|restart|kill|scale|modify|edit|set|reset|send|publish|mint|revoke)(?:$|[.:/_-])/i;

/** Validation error raised for malformed or cyclic DAG specs. */
export class DagValidationError extends Error {
  constructor(message: string, options?: { readonly cause?: Error }) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'DagValidationError';
  }
}

/** Policy error raised when a child DAG or subworkflow attempts to widen a parent PolicyCeiling. */
export class PolicyCeilingError extends Error {
  constructor(message: string, options?: { readonly cause?: Error }) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause });
    this.name = 'PolicyCeilingError';
  }
}

/** Safe identifier for DAG nodes, workflow names, and subworkflow references. */
export type DagNodeId = string;

/** Lightweight serializable reference to a suspended or reusable sandbox across turns. */
export interface SandboxRef {
  readonly driver: SandboxDriverKind;
  readonly sandboxId: string;
  readonly volumeId?: string;
  readonly snapshotName?: string;
  readonly workspacePath?: string;
  readonly suspendedAt?: string;
  readonly metadata?: Readonly<Record<string, string>>;
}

/** Monotonic policy boundary inherited and strictly narrowed across recursive DAG boundaries. */
export interface PolicyCeiling {
  readonly remainingUsdBudget: number;
  readonly maxDepth: number;
  readonly allowedModes: readonly DagExecutionMode[];
  readonly allowedEffects: readonly DagEffectKind[];
  readonly allowedRepos: readonly string[];
  readonly actorAllowlist: readonly string[];
}

/** Selectable option presented by an `ask_user_question` gate node. */
export interface GateQuestionOption {
  readonly id: string;
  readonly label: string;
  readonly description?: string;
}

/** Agent node dispatched to an external worker pool over the fenced async protocol. */
export interface DagAgentNode {
  readonly id: DagNodeId;
  readonly kind: 'agent';
  readonly dependsOn: readonly DagNodeId[];
  readonly agent: string;
  readonly pool: readonly string[];
  readonly mode: DagExecutionMode;
  readonly role?: DagAgentRole;
  readonly repoCheckout?: boolean;
  readonly verify?: boolean;
  readonly maxRounds?: number;
  readonly tamperGuard?: boolean;
  readonly mcpServers?: Readonly<Record<string, readonly string[]>>;
  readonly inputsFrom?: readonly string[];
  readonly prompt?: string;
  readonly repo?: string;
  readonly estimatedUsd?: number;
  readonly timeoutSeconds?: number;
}

/** Recursive child workflow invocation referencing a named subworkflow or inline `DagSpec`. */
export interface DagSubworkflowNode {
  readonly id: DagNodeId;
  readonly kind: 'subworkflow';
  readonly dependsOn: readonly DagNodeId[];
  readonly subworkflowRef?: string;
  readonly dag?: DagSpec;
  readonly policyCeiling?: PolicyCeiling;
  readonly inputsFrom?: readonly string[];
  readonly estimatedUsd?: number;
  readonly timeoutSeconds?: number;
}

/** Bounded-concurrency dynamic fan-out over an array emitted by an upstream node. */
export interface DagForEachNode {
  readonly id: DagNodeId;
  readonly kind: 'for_each';
  readonly dependsOn: readonly DagNodeId[];
  readonly itemsFrom: DagNodeId;
  readonly maxConcurrency: number;
  readonly maxItems?: number;
  readonly itemDag: DagSpec;
  readonly policyCeiling?: PolicyCeiling;
  readonly estimatedUsdPerItem?: number;
  readonly timeoutSeconds?: number;
}

/** Read-only planner node that emits a Zod-validated child `DagSpec` at runtime. */
export interface DagPlanSubdagNode {
  readonly id: DagNodeId;
  readonly kind: 'plan_subdag';
  readonly dependsOn: readonly DagNodeId[];
  readonly agent: string;
  readonly pool: readonly string[];
  readonly mode: 'read-only';
  readonly policyCeiling?: PolicyCeiling;
  readonly maxNodes?: number;
  readonly prompt?: string;
  readonly repo?: string;
  readonly repoCheckout?: boolean;
  readonly mcpServers?: Readonly<Record<string, readonly string[]>>;
  readonly inputsFrom?: readonly string[];
  readonly estimatedUsd?: number;
  readonly timeoutSeconds?: number;
}

/** Human approval gate suspended inside Temporal via `condition()` and `submitHumanDecision`. */
export interface DagHumanApprovalGateNode {
  readonly id: DagNodeId;
  readonly kind: 'gate';
  readonly dependsOn: readonly DagNodeId[];
  readonly gateType: 'human_approval';
  readonly prompt: string;
  readonly requiredApprovers?: readonly string[];
  readonly requireExactSha?: boolean;
  readonly inputsFrom?: readonly string[];
  readonly timeoutSeconds?: number;
}

/** Structured user question gate answered via Temporal `answerUserQuestion` Update. */
export interface DagAskUserQuestionGateNode {
  readonly id: DagNodeId;
  readonly kind: 'gate';
  readonly dependsOn: readonly DagNodeId[];
  readonly gateType: 'ask_user_question';
  readonly question: string;
  readonly options: readonly GateQuestionOption[];
  readonly allowMultiple?: boolean;
  readonly inputsFrom?: readonly string[];
  readonly timeoutSeconds?: number;
}

/** CI check gate resolved via `checkCiStatus` probe or `submitCiCheckResult` Update. */
export interface DagCiCheckGateNode {
  readonly id: DagNodeId;
  readonly kind: 'gate';
  readonly dependsOn: readonly DagNodeId[];
  readonly gateType: 'ci_check';
  readonly checkName: string;
  readonly requireSuccess?: boolean;
  readonly inputsFrom?: readonly string[];
  readonly timeoutSeconds?: number;
}

/** Union of all supported gate primitives. */
export type DagGateNode =
  | DagHumanApprovalGateNode
  | DagAskUserQuestionGateNode
  | DagCiCheckGateNode;

/** Trusted Control Plane side-effect node (never executed inside an untrusted worker sandbox). */
export interface DagEffectNode {
  readonly id: DagNodeId;
  readonly kind: 'effect';
  readonly dependsOn: readonly DagNodeId[];
  readonly effectKind: DagEffectKind;
  readonly inputsFrom?: readonly string[];
  readonly repo?: string;
  readonly channel?: string;
  readonly draft?: boolean;
  readonly requireTamperPass?: boolean;
  readonly estimatedUsd?: number;
  readonly timeoutSeconds?: number;
}

/** Static branch definition executed concurrently inside a `fork` node. */
export interface DagForkBranch {
  readonly id: DagNodeId;
  readonly prompt: string;
  readonly agent?: string;
  readonly pool?: readonly string[];
  readonly mode?: DagExecutionMode;
  readonly role?: DagAgentRole;
  readonly repoCheckout?: boolean;
  readonly mcpServers?: Readonly<Record<string, readonly string[]>>;
  readonly estimatedUsd?: number;
  readonly timeoutSeconds?: number;
}

/** Parallel prompt-cache fork node sharing an immutable context prefix and returning summaries only. */
export interface DagForkNode {
  readonly id: DagNodeId;
  readonly kind: 'fork';
  readonly dependsOn: readonly DagNodeId[];
  readonly branches?: readonly DagForkBranch[];
  readonly branchesFrom?: DagNodeId;
  readonly agent?: string;
  readonly pool?: readonly string[];
  readonly mode?: DagExecutionMode;
  readonly role?: DagAgentRole;
  readonly repo?: string;
  readonly repoCheckout?: boolean;
  readonly mcpServers?: Readonly<Record<string, readonly string[]>>;
  readonly contextPrefix?: string;
  readonly contextFrom?: DagNodeId;
  readonly maxConcurrent: number;
  readonly inheritContextPrefix: true;
  readonly returnSummaryOnly: true;
  readonly allowNestedFork: false;
  readonly inputsFrom?: readonly string[];
  readonly estimatedUsdPerBranch?: number;
  readonly timeoutSeconds?: number;
}

/** Union of all 7 composable DAG node primitives. */
export type DagNode =
  | DagAgentNode
  | DagSubworkflowNode
  | DagForEachNode
  | DagPlanSubdagNode
  | DagForkNode
  | DagGateNode
  | DagEffectNode;

/** Recursive declarative DAG specification. */
export interface DagSpec {
  readonly name: string;
  readonly nodes: readonly DagNode[];
  readonly maxUsdBudget?: number;
  readonly subworkflows?: Readonly<Record<string, DagSpec>>;
}

/** Result of successful topological and policy validation of a `DagSpec`. */
export interface ValidatedDag {
  readonly spec: DagSpec;
  readonly topologicalOrder: readonly DagNodeId[];
  readonly nodeMap: ReadonlyMap<DagNodeId, DagNode>;
  readonly declaredUpperBoundUsd: number;
}

function validateReadOnlyMcpPatternsInline(patterns: readonly string[]): string | undefined {
  for (const raw of patterns) {
    const pattern = raw.trim();
    if (pattern.length === 0) {
      return 'MCP tool pattern must not be empty or whitespace';
    }
    if (pattern === '*' || pattern === '**') {
      return `MCP tool pattern '${pattern}' is too broad; bare wildcards are forbidden`;
    }
    if (UNSAFE_MCP_TOOL_NAME_RE.test(pattern)) {
      return `MCP tool pattern '${pattern}' appears to grant write or exec permissions`;
    }
  }
  return undefined;
}

export const dagNodeIdSchema = z.string().regex(DAG_ID_RE, {
  message: 'DAG identifier must match ^[a-z0-9][a-z0-9_-]{0,63}$',
});

export const dagExecutionModeSchema = z.enum(DAG_EXECUTION_MODES);
export const dagAgentRoleSchema = z.enum(DAG_AGENT_ROLES);
export const dagEffectKindSchema = z.enum(DAG_EFFECT_KINDS);
export const dagGateTypeSchema = z.enum(DAG_GATE_TYPES);

const dagAgentNameSchema = z.string().regex(DAG_AGENT_RE, {
  message: 'Agent name must match ^[A-Za-z0-9._-]{1,64}$',
});

const dagPoolSelectorSchema = z.string().regex(DAG_POOL_RE, {
  message: 'Pool selector must match ^[a-z0-9][a-z0-9._-]{0,63}$',
});

const dagRepoSlugSchema = z.string().regex(DAG_REPO_SLUG_RE, {
  message: 'Repo slug must match owner/repo',
});

const dagActorSchema = z.string().regex(DAG_ACTOR_RE, {
  message: 'Actor identifier contains invalid characters',
});

const nonNegativeFiniteUsdSchema = z.number().finite().min(0).max(100_000);
const timeoutSecondsSchema = z.number().int().min(1).max(86_400);

const dagMcpPatternsSchema = z
  .array(z.string())
  .min(1)
  .max(128)
  .superRefine((patterns, ctx): void => {
    const err = validateReadOnlyMcpPatternsInline(patterns);
    if (err !== undefined) {
      ctx.addIssue({ code: 'custom', message: err });
    }
  });

const dagMcpServersSchema = z.record(
  z.string().regex(MCP_SERVER_NAME_RE, {
    message: 'MCP server name must match ^[A-Za-z0-9._-]{1,64}$',
  }),
  dagMcpPatternsSchema,
);

const dagDependsOnSchema = z.array(dagNodeIdSchema).max(MAX_DAG_NODES).default([]);
const dagInputsFromSchema = z.array(dagNodeIdSchema).min(1).max(32);

const uniqueItemsRefinement = (
  items: readonly string[],
  ctx: z.RefinementCtx,
  label: string,
): void => {
  const seen = new Set<string>();
  for (let idx = 0; idx < items.length; idx += 1) {
    const item = items[idx];
    if (item === undefined) {
      continue;
    }
    const normalized = item.toLowerCase();
    if (seen.has(normalized)) {
      ctx.addIssue({
        code: 'custom',
        path: [idx],
        message: `Duplicate ${label} '${item}'`,
      });
    }
    seen.add(normalized);
  }
};

/** Strict Zod schema for lightweight `SandboxRef` handles persisted across turns. */
export const sandboxRefSchema: z.ZodType<SandboxRef> = z
  .strictObject({
    driver: z.enum(SANDBOX_DRIVERS),
    sandboxId: z.string().trim().min(1).max(256),
    volumeId: z.string().trim().min(1).max(256).optional(),
    snapshotName: z.string().trim().min(1).max(256).optional(),
    workspacePath: z.string().trim().min(1).max(1_024).optional(),
    suspendedAt: z.iso.datetime({ offset: true }).optional(),
    metadata: z
      .record(z.string().trim().min(1).max(128), z.string().max(1_024))
      .superRefine((meta, ctx): void => {
        if (Object.keys(meta).length > 64) {
          ctx.addIssue({
            code: 'custom',
            message: 'SandboxRef metadata must contain at most 64 entries',
          });
        }
      })
      .optional(),
  })
  .transform(
    (parsed): SandboxRef => ({
      driver: parsed.driver,
      sandboxId: parsed.sandboxId,
      ...(parsed.volumeId === undefined ? {} : { volumeId: parsed.volumeId }),
      ...(parsed.snapshotName === undefined ? {} : { snapshotName: parsed.snapshotName }),
      ...(parsed.workspacePath === undefined ? {} : { workspacePath: parsed.workspacePath }),
      ...(parsed.suspendedAt === undefined ? {} : { suspendedAt: parsed.suspendedAt }),
      ...(parsed.metadata === undefined ? {} : { metadata: parsed.metadata }),
    }),
  );

/** Strict Zod schema for monotonic `PolicyCeiling` constraints. */
export const policyCeilingSchema: z.ZodType<PolicyCeiling> = z
  .strictObject({
    remainingUsdBudget: nonNegativeFiniteUsdSchema,
    maxDepth: z.number().int().min(0).max(MAX_DAG_DEPTH),
    allowedModes: z
      .array(dagExecutionModeSchema)
      .min(1)
      .max(DAG_EXECUTION_MODES.length)
      .superRefine((modes, ctx): void => uniqueItemsRefinement(modes, ctx, 'execution mode')),
    allowedEffects: z
      .array(dagEffectKindSchema)
      .max(DAG_EFFECT_KINDS.length)
      .superRefine((effects, ctx): void => uniqueItemsRefinement(effects, ctx, 'effect kind')),
    allowedRepos: z
      .array(dagRepoSlugSchema)
      .max(512)
      .superRefine((repos, ctx): void => uniqueItemsRefinement(repos, ctx, 'repo')),
    actorAllowlist: z
      .array(dagActorSchema)
      .max(512)
      .superRefine((actors, ctx): void => uniqueItemsRefinement(actors, ctx, 'actor')),
  })
  .superRefine((parsed, ctx): void => {
    const allowsPatch = parsed.allowedModes.includes('propose-patch');
    if (!allowsPatch) {
      for (let idx = 0; idx < parsed.allowedEffects.length; idx += 1) {
        const effectKind = parsed.allowedEffects[idx];
        if (effectKind !== undefined && isWriteCapableEffectKind(effectKind)) {
          ctx.addIssue({
            code: 'custom',
            path: ['allowedEffects', idx],
            message: `Write-capable effect '${effectKind}' requires 'propose-patch' in allowedModes`,
          });
        }
      }
    }
  })
  .transform(
    (parsed): PolicyCeiling => ({
      remainingUsdBudget: parsed.remainingUsdBudget,
      maxDepth: parsed.maxDepth,
      allowedModes: parsed.allowedModes,
      allowedEffects: parsed.allowedEffects,
      allowedRepos: parsed.allowedRepos,
      actorAllowlist: parsed.actorAllowlist,
    }),
  );

/** Strict Zod schema for an `ask_user_question` selectable option. */
export const gateQuestionOptionSchema: z.ZodType<GateQuestionOption> = z
  .strictObject({
    id: dagNodeIdSchema,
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

const dagAgentNodeSchema: z.ZodType<DagAgentNode> = z
  .strictObject({
    id: dagNodeIdSchema,
    kind: z.literal('agent'),
    dependsOn: dagDependsOnSchema,
    agent: dagAgentNameSchema,
    pool: z.array(dagPoolSelectorSchema).min(1).max(32),
    mode: dagExecutionModeSchema,
    role: dagAgentRoleSchema.optional(),
    repoCheckout: z.boolean().optional(),
    verify: z.boolean().optional(),
    maxRounds: z.number().int().min(1).max(5).optional(),
    tamperGuard: z.boolean().optional(),
    mcpServers: dagMcpServersSchema.optional(),
    inputsFrom: dagInputsFromSchema.optional(),
    prompt: z.string().trim().min(1).max(32_768).optional(),
    repo: dagRepoSlugSchema.optional(),
    estimatedUsd: nonNegativeFiniteUsdSchema.optional(),
    timeoutSeconds: timeoutSecondsSchema.optional(),
  })
  .superRefine((node, ctx): void => {
    if (node.mode === 'propose-patch' && node.mcpServers !== undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['mcpServers'],
        message: 'mcpServers must not be configured on propose-patch agent nodes',
      });
    }
  })
  .transform(
    (parsed): DagAgentNode => ({
      id: parsed.id,
      kind: 'agent',
      dependsOn: parsed.dependsOn,
      agent: parsed.agent,
      pool: parsed.pool,
      mode: parsed.mode,
      ...(parsed.role === undefined ? {} : { role: parsed.role }),
      ...(parsed.repoCheckout === undefined ? {} : { repoCheckout: parsed.repoCheckout }),
      ...(parsed.verify === undefined ? {} : { verify: parsed.verify }),
      ...(parsed.maxRounds === undefined ? {} : { maxRounds: parsed.maxRounds }),
      ...(parsed.tamperGuard === undefined ? {} : { tamperGuard: parsed.tamperGuard }),
      ...(parsed.mcpServers === undefined ? {} : { mcpServers: parsed.mcpServers }),
      ...(parsed.inputsFrom === undefined ? {} : { inputsFrom: parsed.inputsFrom }),
      ...(parsed.prompt === undefined ? {} : { prompt: parsed.prompt }),
      ...(parsed.repo === undefined ? {} : { repo: parsed.repo }),
      ...(parsed.estimatedUsd === undefined ? {} : { estimatedUsd: parsed.estimatedUsd }),
      ...(parsed.timeoutSeconds === undefined ? {} : { timeoutSeconds: parsed.timeoutSeconds }),
    }),
  );

const dagHumanApprovalGateSchema: z.ZodType<DagHumanApprovalGateNode> = z
  .strictObject({
    id: dagNodeIdSchema,
    kind: z.literal('gate'),
    dependsOn: dagDependsOnSchema,
    gateType: z.literal('human_approval'),
    prompt: z.string().trim().min(1).max(8_192),
    requiredApprovers: z.array(dagActorSchema).min(1).max(64).optional(),
    requireExactSha: z.boolean().optional(),
    inputsFrom: dagInputsFromSchema.optional(),
    timeoutSeconds: timeoutSecondsSchema.optional(),
  })
  .transform(
    (parsed): DagHumanApprovalGateNode => ({
      id: parsed.id,
      kind: 'gate',
      dependsOn: parsed.dependsOn,
      gateType: 'human_approval',
      prompt: parsed.prompt,
      ...(parsed.requiredApprovers === undefined
        ? {}
        : { requiredApprovers: parsed.requiredApprovers }),
      ...(parsed.requireExactSha === undefined ? {} : { requireExactSha: parsed.requireExactSha }),
      ...(parsed.inputsFrom === undefined ? {} : { inputsFrom: parsed.inputsFrom }),
      ...(parsed.timeoutSeconds === undefined ? {} : { timeoutSeconds: parsed.timeoutSeconds }),
    }),
  );

const dagAskUserQuestionGateSchema: z.ZodType<DagAskUserQuestionGateNode> = z
  .strictObject({
    id: dagNodeIdSchema,
    kind: z.literal('gate'),
    dependsOn: dagDependsOnSchema,
    gateType: z.literal('ask_user_question'),
    question: z.string().trim().min(1).max(4_096),
    options: z.array(gateQuestionOptionSchema).min(1).max(MAX_GATE_OPTIONS),
    allowMultiple: z.boolean().optional(),
    inputsFrom: dagInputsFromSchema.optional(),
    timeoutSeconds: timeoutSecondsSchema.optional(),
  })
  .superRefine((gate, ctx): void => {
    const seen = new Set<string>();
    for (let idx = 0; idx < gate.options.length; idx += 1) {
      const opt = gate.options[idx];
      if (opt === undefined) {
        continue;
      }
      if (seen.has(opt.id)) {
        ctx.addIssue({
          code: 'custom',
          path: ['options', idx, 'id'],
          message: `Duplicate option id '${opt.id}' in ask_user_question gate '${gate.id}'`,
        });
      }
      seen.add(opt.id);
    }
  })
  .transform(
    (parsed): DagAskUserQuestionGateNode => ({
      id: parsed.id,
      kind: 'gate',
      dependsOn: parsed.dependsOn,
      gateType: 'ask_user_question',
      question: parsed.question,
      options: parsed.options,
      ...(parsed.allowMultiple === undefined ? {} : { allowMultiple: parsed.allowMultiple }),
      ...(parsed.inputsFrom === undefined ? {} : { inputsFrom: parsed.inputsFrom }),
      ...(parsed.timeoutSeconds === undefined ? {} : { timeoutSeconds: parsed.timeoutSeconds }),
    }),
  );

const dagCiCheckGateSchema: z.ZodType<DagCiCheckGateNode> = z
  .strictObject({
    id: dagNodeIdSchema,
    kind: z.literal('gate'),
    dependsOn: dagDependsOnSchema,
    gateType: z.literal('ci_check'),
    checkName: z.string().trim().min(1).max(256),
    requireSuccess: z.boolean().optional(),
    inputsFrom: dagInputsFromSchema.optional(),
    timeoutSeconds: timeoutSecondsSchema.optional(),
  })
  .transform(
    (parsed): DagCiCheckGateNode => ({
      id: parsed.id,
      kind: 'gate',
      dependsOn: parsed.dependsOn,
      gateType: 'ci_check',
      checkName: parsed.checkName,
      ...(parsed.requireSuccess === undefined ? {} : { requireSuccess: parsed.requireSuccess }),
      ...(parsed.inputsFrom === undefined ? {} : { inputsFrom: parsed.inputsFrom }),
      ...(parsed.timeoutSeconds === undefined ? {} : { timeoutSeconds: parsed.timeoutSeconds }),
    }),
  );

const dagGateNodeSchema: z.ZodType<DagGateNode> = z.union([
  dagHumanApprovalGateSchema,
  dagAskUserQuestionGateSchema,
  dagCiCheckGateSchema,
]);

const dagEffectNodeSchema: z.ZodType<DagEffectNode> = z
  .strictObject({
    id: dagNodeIdSchema,
    kind: z.literal('effect'),
    dependsOn: dagDependsOnSchema,
    effectKind: dagEffectKindSchema,
    inputsFrom: dagInputsFromSchema.optional(),
    repo: dagRepoSlugSchema.optional(),
    channel: z.string().trim().min(1).max(128).optional(),
    draft: z.boolean().optional(),
    requireTamperPass: z.boolean().optional(),
    estimatedUsd: nonNegativeFiniteUsdSchema.optional(),
    timeoutSeconds: timeoutSecondsSchema.optional(),
  })
  .superRefine((effect, ctx): void => {
    if (effect.effectKind === 'slack_post' && effect.channel === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['channel'],
        message: "slack_post effect requires 'channel'",
      });
    }
    if (effect.effectKind === 'git_draft_pr' && effect.draft === false) {
      ctx.addIssue({
        code: 'custom',
        path: ['draft'],
        message: 'git_draft_pr effect must not set draft=false',
      });
    }
    if (
      (effect.effectKind === 'git_draft_pr' || effect.effectKind === 'git_push') &&
      effect.requireTamperPass === false
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['requireTamperPass'],
        message: `${effect.effectKind} effect must not disable patch verification via requireTamperPass=false`,
      });
    }
  })
  .transform(
    (parsed): DagEffectNode => ({
      id: parsed.id,
      kind: 'effect',
      dependsOn: parsed.dependsOn,
      effectKind: parsed.effectKind,
      ...(parsed.inputsFrom === undefined ? {} : { inputsFrom: parsed.inputsFrom }),
      ...(parsed.repo === undefined ? {} : { repo: parsed.repo }),
      ...(parsed.channel === undefined ? {} : { channel: parsed.channel }),
      ...(parsed.draft === undefined ? {} : { draft: parsed.draft }),
      ...(parsed.requireTamperPass === undefined
        ? {}
        : { requireTamperPass: parsed.requireTamperPass }),
      ...(parsed.estimatedUsd === undefined ? {} : { estimatedUsd: parsed.estimatedUsd }),
      ...(parsed.timeoutSeconds === undefined ? {} : { timeoutSeconds: parsed.timeoutSeconds }),
    }),
  );

const dagPlanSubdagNodeSchema: z.ZodType<DagPlanSubdagNode> = z
  .strictObject({
    id: dagNodeIdSchema,
    kind: z.literal('plan_subdag'),
    dependsOn: dagDependsOnSchema,
    agent: dagAgentNameSchema,
    pool: z.array(dagPoolSelectorSchema).min(1).max(32),
    mode: z.literal('read-only').default('read-only'),
    policyCeiling: policyCeilingSchema.optional(),
    maxNodes: z.number().int().min(1).max(MAX_DAG_NODES).optional(),
    prompt: z.string().trim().min(1).max(32_768).optional(),
    repo: dagRepoSlugSchema.optional(),
    repoCheckout: z.boolean().optional(),
    mcpServers: dagMcpServersSchema.optional(),
    inputsFrom: dagInputsFromSchema.optional(),
    estimatedUsd: nonNegativeFiniteUsdSchema.optional(),
    timeoutSeconds: timeoutSecondsSchema.optional(),
  })
  .transform(
    (parsed): DagPlanSubdagNode => ({
      id: parsed.id,
      kind: 'plan_subdag',
      dependsOn: parsed.dependsOn,
      agent: parsed.agent,
      pool: parsed.pool,
      mode: 'read-only',
      ...(parsed.policyCeiling === undefined ? {} : { policyCeiling: parsed.policyCeiling }),
      ...(parsed.maxNodes === undefined ? {} : { maxNodes: parsed.maxNodes }),
      ...(parsed.prompt === undefined ? {} : { prompt: parsed.prompt }),
      ...(parsed.repo === undefined ? {} : { repo: parsed.repo }),
      ...(parsed.repoCheckout === undefined ? {} : { repoCheckout: parsed.repoCheckout }),
      ...(parsed.mcpServers === undefined ? {} : { mcpServers: parsed.mcpServers }),
      ...(parsed.inputsFrom === undefined ? {} : { inputsFrom: parsed.inputsFrom }),
      ...(parsed.estimatedUsd === undefined ? {} : { estimatedUsd: parsed.estimatedUsd }),
      ...(parsed.timeoutSeconds === undefined ? {} : { timeoutSeconds: parsed.timeoutSeconds }),
    }),
  );

/** Strict Zod schema for a static branch inside a `fork` node. */
export const dagForkBranchSchema: z.ZodType<DagForkBranch> = z
  .strictObject({
    id: dagNodeIdSchema,
    prompt: z.string().trim().min(1).max(32_768),
    agent: dagAgentNameSchema.optional(),
    pool: z.array(dagPoolSelectorSchema).min(1).max(32).optional(),
    mode: dagExecutionModeSchema.optional(),
    role: dagAgentRoleSchema.optional(),
    repoCheckout: z.boolean().optional(),
    mcpServers: dagMcpServersSchema.optional(),
    estimatedUsd: nonNegativeFiniteUsdSchema.optional(),
    timeoutSeconds: timeoutSecondsSchema.optional(),
  })
  .superRefine((branch, ctx): void => {
    if (branch.mode === 'propose-patch' && branch.mcpServers !== undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['mcpServers'],
        message: 'mcpServers must not be configured on propose-patch fork branches',
      });
    }
  })
  .transform(
    (parsed): DagForkBranch => ({
      id: parsed.id,
      prompt: parsed.prompt,
      ...(parsed.agent === undefined ? {} : { agent: parsed.agent }),
      ...(parsed.pool === undefined ? {} : { pool: parsed.pool }),
      ...(parsed.mode === undefined ? {} : { mode: parsed.mode }),
      ...(parsed.role === undefined ? {} : { role: parsed.role }),
      ...(parsed.repoCheckout === undefined ? {} : { repoCheckout: parsed.repoCheckout }),
      ...(parsed.mcpServers === undefined ? {} : { mcpServers: parsed.mcpServers }),
      ...(parsed.estimatedUsd === undefined ? {} : { estimatedUsd: parsed.estimatedUsd }),
      ...(parsed.timeoutSeconds === undefined ? {} : { timeoutSeconds: parsed.timeoutSeconds }),
    }),
  );

const dagForkNodeSchema: z.ZodType<DagForkNode> = z
  .strictObject({
    id: dagNodeIdSchema,
    kind: z.literal('fork'),
    dependsOn: dagDependsOnSchema,
    branches: z.array(dagForkBranchSchema).min(1).max(MAX_FORK_BRANCHES).optional(),
    branchesFrom: dagNodeIdSchema.optional(),
    agent: dagAgentNameSchema.optional(),
    pool: z.array(dagPoolSelectorSchema).min(1).max(32).optional(),
    mode: dagExecutionModeSchema.optional(),
    role: dagAgentRoleSchema.optional(),
    repo: dagRepoSlugSchema.optional(),
    repoCheckout: z.boolean().optional(),
    mcpServers: dagMcpServersSchema.optional(),
    contextPrefix: z.string().max(262_144).optional(),
    contextFrom: dagNodeIdSchema.optional(),
    maxConcurrent: z
      .number()
      .int()
      .min(1)
      .max(MAX_FORK_CONCURRENCY)
      .default(DEFAULT_FORK_MAX_CONCURRENT),
    inheritContextPrefix: z.literal(true).default(true),
    returnSummaryOnly: z.literal(true).default(true),
    allowNestedFork: z.literal(false).default(false),
    inputsFrom: dagInputsFromSchema.optional(),
    estimatedUsdPerBranch: nonNegativeFiniteUsdSchema.optional(),
    timeoutSeconds: timeoutSecondsSchema.optional(),
  })
  .superRefine((node, ctx): void => {
    const hasBranches = node.branches !== undefined;
    const hasBranchesFrom = node.branchesFrom !== undefined;
    if (hasBranches === hasBranchesFrom) {
      ctx.addIssue({
        code: 'custom',
        message: `fork node '${node.id}' must specify exactly one of 'branches' or 'branchesFrom'`,
      });
    }
    if (node.mode === 'propose-patch' && node.mcpServers !== undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['mcpServers'],
        message: 'mcpServers must not be configured on propose-patch fork nodes',
      });
    }
    if (node.branchesFrom !== undefined) {
      if (!node.dependsOn.includes(node.branchesFrom)) {
        ctx.addIssue({
          code: 'custom',
          path: ['branchesFrom'],
          message: `fork node '${node.id}' must list branchesFrom '${node.branchesFrom}' in dependsOn`,
        });
      }
      if (node.agent === undefined) {
        ctx.addIssue({
          code: 'custom',
          path: ['agent'],
          message: `fork node '${node.id}' with branchesFrom must specify default 'agent'`,
        });
      }
      if (node.pool === undefined) {
        ctx.addIssue({
          code: 'custom',
          path: ['pool'],
          message: `fork node '${node.id}' with branchesFrom must specify default 'pool'`,
        });
      }
    }
    if (node.contextFrom !== undefined && !node.dependsOn.includes(node.contextFrom)) {
      ctx.addIssue({
        code: 'custom',
        path: ['contextFrom'],
        message: `fork node '${node.id}' must list contextFrom '${node.contextFrom}' in dependsOn`,
      });
    }
    if (node.branches !== undefined) {
      const seenBranchIds = new Set<string>();
      for (let idx = 0; idx < node.branches.length; idx += 1) {
        const branch = node.branches[idx];
        if (branch === undefined) {
          continue;
        }
        if (seenBranchIds.has(branch.id)) {
          ctx.addIssue({
            code: 'custom',
            path: ['branches', idx, 'id'],
            message: `Duplicate branch id '${branch.id}' in fork node '${node.id}'`,
          });
        }
        seenBranchIds.add(branch.id);
        if (branch.agent === undefined && node.agent === undefined) {
          ctx.addIssue({
            code: 'custom',
            path: ['branches', idx, 'agent'],
            message: `fork branch '${branch.id}' must specify 'agent' or inherit it from fork node '${node.id}'`,
          });
        }
        if (branch.pool === undefined && node.pool === undefined) {
          ctx.addIssue({
            code: 'custom',
            path: ['branches', idx, 'pool'],
            message: `fork branch '${branch.id}' must specify 'pool' or inherit it from fork node '${node.id}'`,
          });
        }
      }
    }
  })
  .transform(
    (parsed): DagForkNode => ({
      id: parsed.id,
      kind: 'fork',
      dependsOn: parsed.dependsOn,
      ...(parsed.branches === undefined ? {} : { branches: parsed.branches }),
      ...(parsed.branchesFrom === undefined ? {} : { branchesFrom: parsed.branchesFrom }),
      ...(parsed.agent === undefined ? {} : { agent: parsed.agent }),
      ...(parsed.pool === undefined ? {} : { pool: parsed.pool }),
      ...(parsed.mode === undefined ? {} : { mode: parsed.mode }),
      ...(parsed.role === undefined ? {} : { role: parsed.role }),
      ...(parsed.repo === undefined ? {} : { repo: parsed.repo }),
      ...(parsed.repoCheckout === undefined ? {} : { repoCheckout: parsed.repoCheckout }),
      ...(parsed.mcpServers === undefined ? {} : { mcpServers: parsed.mcpServers }),
      ...(parsed.contextPrefix === undefined ? {} : { contextPrefix: parsed.contextPrefix }),
      ...(parsed.contextFrom === undefined ? {} : { contextFrom: parsed.contextFrom }),
      maxConcurrent: parsed.maxConcurrent,
      inheritContextPrefix: true,
      returnSummaryOnly: true,
      allowNestedFork: false,
      ...(parsed.inputsFrom === undefined ? {} : { inputsFrom: parsed.inputsFrom }),
      ...(parsed.estimatedUsdPerBranch === undefined
        ? {}
        : { estimatedUsdPerBranch: parsed.estimatedUsdPerBranch }),
      ...(parsed.timeoutSeconds === undefined ? {} : { timeoutSeconds: parsed.timeoutSeconds }),
    }),
  );

/** Strict Zod schema for validating any single `DagNode` primitive. */
export const dagNodeSchema: z.ZodType<DagNode> = z.lazy((): z.ZodType<DagNode> => {
  const subworkflowNodeSchema: z.ZodType<DagSubworkflowNode> = z
    .strictObject({
      id: dagNodeIdSchema,
      kind: z.literal('subworkflow'),
      dependsOn: dagDependsOnSchema,
      subworkflowRef: dagNodeIdSchema.optional(),
      dag: dagSpecSchema.optional(),
      policyCeiling: policyCeilingSchema.optional(),
      inputsFrom: dagInputsFromSchema.optional(),
      estimatedUsd: nonNegativeFiniteUsdSchema.optional(),
      timeoutSeconds: timeoutSecondsSchema.optional(),
    })
    .superRefine((node, ctx): void => {
      const hasRef = node.subworkflowRef !== undefined;
      const hasDag = node.dag !== undefined;
      if (hasRef === hasDag) {
        ctx.addIssue({
          code: 'custom',
          message: `subworkflow node '${node.id}' must specify exactly one of 'subworkflowRef' or 'dag'`,
        });
      }
    })
    .transform(
      (parsed): DagSubworkflowNode => ({
        id: parsed.id,
        kind: 'subworkflow',
        dependsOn: parsed.dependsOn,
        ...(parsed.subworkflowRef === undefined ? {} : { subworkflowRef: parsed.subworkflowRef }),
        ...(parsed.dag === undefined ? {} : { dag: parsed.dag }),
        ...(parsed.policyCeiling === undefined ? {} : { policyCeiling: parsed.policyCeiling }),
        ...(parsed.inputsFrom === undefined ? {} : { inputsFrom: parsed.inputsFrom }),
        ...(parsed.estimatedUsd === undefined ? {} : { estimatedUsd: parsed.estimatedUsd }),
        ...(parsed.timeoutSeconds === undefined ? {} : { timeoutSeconds: parsed.timeoutSeconds }),
      }),
    );

  const forEachNodeSchema: z.ZodType<DagForEachNode> = z
    .strictObject({
      id: dagNodeIdSchema,
      kind: z.literal('for_each'),
      dependsOn: dagDependsOnSchema,
      itemsFrom: dagNodeIdSchema,
      maxConcurrency: z.number().int().min(1).max(MAX_FOR_EACH_CONCURRENCY),
      maxItems: z.number().int().min(1).max(MAX_FOR_EACH_ITEMS).optional(),
      itemDag: dagSpecSchema,
      policyCeiling: policyCeilingSchema.optional(),
      estimatedUsdPerItem: nonNegativeFiniteUsdSchema.optional(),
      timeoutSeconds: timeoutSecondsSchema.optional(),
    })
    .superRefine((node, ctx): void => {
      if (!node.dependsOn.includes(node.itemsFrom)) {
        ctx.addIssue({
          code: 'custom',
          path: ['itemsFrom'],
          message: `for_each node '${node.id}' must list itemsFrom '${node.itemsFrom}' in dependsOn`,
        });
      }
    })
    .transform(
      (parsed): DagForEachNode => ({
        id: parsed.id,
        kind: 'for_each',
        dependsOn: parsed.dependsOn,
        itemsFrom: parsed.itemsFrom,
        maxConcurrency: parsed.maxConcurrency,
        ...(parsed.maxItems === undefined ? {} : { maxItems: parsed.maxItems }),
        itemDag: parsed.itemDag,
        ...(parsed.policyCeiling === undefined ? {} : { policyCeiling: parsed.policyCeiling }),
        ...(parsed.estimatedUsdPerItem === undefined
          ? {}
          : { estimatedUsdPerItem: parsed.estimatedUsdPerItem }),
        ...(parsed.timeoutSeconds === undefined ? {} : { timeoutSeconds: parsed.timeoutSeconds }),
      }),
    );

  return z.union([
    dagAgentNodeSchema,
    subworkflowNodeSchema,
    forEachNodeSchema,
    dagPlanSubdagNodeSchema,
    dagForkNodeSchema,
    dagGateNodeSchema,
    dagEffectNodeSchema,
  ]);
});

/** Recursive Zod v4 schema for a complete `DagSpec`. */
export const dagSpecSchema: z.ZodType<DagSpec> = z.lazy((): z.ZodType<DagSpec> =>
  z
    .strictObject({
      name: dagNodeIdSchema,
      nodes: z.array(dagNodeSchema).min(1).max(MAX_DAG_NODES),
      maxUsdBudget: nonNegativeFiniteUsdSchema.optional(),
      subworkflows: z.record(dagNodeIdSchema, dagSpecSchema).optional(),
    })
    .transform(
      (parsed): DagSpec => ({
        name: parsed.name,
        nodes: parsed.nodes,
        ...(parsed.maxUsdBudget === undefined ? {} : { maxUsdBudget: parsed.maxUsdBudget }),
        ...(parsed.subworkflows === undefined ? {} : { subworkflows: parsed.subworkflows }),
      }),
    ),
);

/**
 * Monotonically narrows `parent` to `child`.
 * Throws `PolicyCeilingError` if any dimension attempts to widen budget, depth,
 * allowed execution modes, allowed repositories, or actor allowlist.
 */
export function narrowPolicyCeiling(parent: PolicyCeiling, child: PolicyCeiling): PolicyCeiling {
  const validParent = parsePolicyCeiling(parent, 'parent');
  const validChild = parsePolicyCeiling(child, 'child');

  if (validChild.remainingUsdBudget > validParent.remainingUsdBudget) {
    throw new PolicyCeilingError(
      `Cannot widen remainingUsdBudget from ${validParent.remainingUsdBudget} to ${validChild.remainingUsdBudget}`,
    );
  }
  if (validChild.maxDepth > validParent.maxDepth) {
    throw new PolicyCeilingError(
      `Cannot widen maxDepth from ${validParent.maxDepth} to ${validChild.maxDepth}`,
    );
  }

  const parentModes = new Set<DagExecutionMode>(validParent.allowedModes);
  for (const mode of validChild.allowedModes) {
    if (!parentModes.has(mode)) {
      throw new PolicyCeilingError(
        `Cannot widen allowedModes with '${mode}' (parent allows: ${validParent.allowedModes.join(', ')})`,
      );
    }
  }

  const parentEffects = new Set<DagEffectKind>(validParent.allowedEffects);
  for (const effectKind of validChild.allowedEffects) {
    if (!parentEffects.has(effectKind)) {
      throw new PolicyCeilingError(
        `Cannot widen allowedEffects with '${effectKind}' (parent allows: ${validParent.allowedEffects.length === 0 ? 'none' : validParent.allowedEffects.join(', ')})`,
      );
    }
  }

  const parentRepos = new Set<string>(validParent.allowedRepos.map((repo) => repo.toLowerCase()));
  for (const repo of validChild.allowedRepos) {
    if (!parentRepos.has(repo.toLowerCase())) {
      throw new PolicyCeilingError(
        `Cannot widen allowedRepos with '${repo}'`,
      );
    }
  }

  const parentActors = new Set<string>(
    validParent.actorAllowlist.map((actor) => actor.toLowerCase()),
  );
  for (const actor of validChild.actorAllowlist) {
    if (!parentActors.has(actor.toLowerCase())) {
      throw new PolicyCeilingError(
        `Cannot widen actorAllowlist with '${actor}'`,
      );
    }
  }

  return validChild;
}

/**
 * Computes the narrowed `PolicyCeiling` when descending one recursive DAG level
 * (for `subworkflow`, `for_each`, or `plan_subdag`), deducting `spentUsd` and decrementing `maxDepth`.
 */
export function descendPolicyCeiling(
  parent: PolicyCeiling,
  requestedChild?: PolicyCeiling,
  spentUsd = 0,
): PolicyCeiling {
  const validParent = parsePolicyCeiling(parent, 'parent');
  if (!Number.isFinite(spentUsd) || spentUsd < 0) {
    throw new PolicyCeilingError(`Invalid spentUsd '${spentUsd}'`);
  }
  if (spentUsd > validParent.remainingUsdBudget) {
    throw new PolicyCeilingError(
      `USD budget exceeded: spent ${spentUsd} exceeds remaining ceiling ${validParent.remainingUsdBudget}`,
    );
  }
  if (validParent.maxDepth <= 0) {
    throw new PolicyCeilingError(
      'Maximum DAG recursion depth reached (parent maxDepth is 0)',
    );
  }

  const stepped: PolicyCeiling = {
    remainingUsdBudget: roundUsd(validParent.remainingUsdBudget - spentUsd),
    maxDepth: validParent.maxDepth - 1,
    allowedModes: validParent.allowedModes,
    allowedEffects: validParent.allowedEffects,
    allowedRepos: validParent.allowedRepos,
    actorAllowlist: validParent.actorAllowlist,
  };

  if (requestedChild === undefined) {
    return stepped;
  }
  return narrowPolicyCeiling(stepped, requestedChild);
}

/**
 * Authoritative fail-closed check verifying that `effectKind` (and optional `repo`) is allowed
 * by `ceiling`. Used both during DAG validation (`validateDagSpec`/`validatePlannedSubdag`) and
 * re-checked at the trusted Control Plane effect activity boundary.
 */
export function assertEffectAllowedByPolicyCeiling(
  ceiling: PolicyCeiling,
  effectKind: DagEffectKind,
  context?: {
    readonly nodeId?: string;
    readonly dagName?: string;
    readonly repo?: string;
  },
): void {
  const validCeiling = parsePolicyCeiling(ceiling, 'effect');
  const label =
    context?.nodeId !== undefined && context.dagName !== undefined
      ? `Effect node '${context.nodeId}' in DAG '${context.dagName}'`
      : context?.nodeId !== undefined
        ? `Effect node '${context.nodeId}'`
        : 'Effect';

  if (isWriteCapableEffectKind(effectKind) && !validCeiling.allowedModes.includes('propose-patch')) {
    throw new PolicyCeilingError(
      `${label} uses write-capable effect '${effectKind}' under read-only PolicyCeiling (allowedModes: ${validCeiling.allowedModes.join(', ')})`,
    );
  }

  const allowedEffects = new Set<DagEffectKind>(validCeiling.allowedEffects);
  if (!allowedEffects.has(effectKind)) {
    throw new PolicyCeilingError(
      `${label} uses effect '${effectKind}' outside PolicyCeiling allowedEffects (${validCeiling.allowedEffects.length === 0 ? 'none' : validCeiling.allowedEffects.join(', ')})`,
    );
  }

  if (context?.repo !== undefined) {
    const allowedRepos = new Set<string>(validCeiling.allowedRepos.map((repo) => repo.toLowerCase()));
    if (!allowedRepos.has(context.repo.toLowerCase())) {
      throw new PolicyCeilingError(
        `${label} targets repo '${context.repo}' outside PolicyCeiling allowedRepos`,
      );
    }
  }
}

function roundUsd(value: number): number {
  return Math.round(value * 1_000_000) / 1_000_000;
}

function parsePolicyCeiling(ceiling: PolicyCeiling, label: string): PolicyCeiling {
  const parsed = policyCeilingSchema.safeParse(ceiling);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new PolicyCeilingError(`Invalid ${label} PolicyCeiling: ${detail}`);
  }
  return parsed.data;
}

function parseDagSpec(spec: DagSpec): DagSpec {
  const parsed = dagSpecSchema.safeParse(spec);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new DagValidationError(`Invalid DagSpec: ${detail}`);
  }
  return parsed.data;
}

function mergeSubworkflows(
  inherited: Readonly<Record<string, DagSpec>> | undefined,
  local: Readonly<Record<string, DagSpec>> | undefined,
): ReadonlyMap<string, DagSpec> {
  const merged = new Map<string, DagSpec>();
  if (inherited !== undefined) {
    for (const [name, subSpec] of Object.entries(inherited)) {
      merged.set(name, subSpec);
    }
  }
  if (local !== undefined) {
    for (const [name, subSpec] of Object.entries(local)) {
      merged.set(name, subSpec);
    }
  }
  return merged;
}

function mapToRecord(map: ReadonlyMap<string, DagSpec>): Readonly<Record<string, DagSpec>> {
  const record: Record<string, DagSpec> = {};
  for (const [key, value] of map.entries()) {
    record[key] = value;
  }
  return record;
}

/**
 * Validates DAG structure only (unique node IDs, dependency references, acyclicity via Kahn's
 * topological sort, `inputsFrom` references, and subworkflow references) without requiring a
 * runtime `PolicyCeiling`. Suitable for static `.badmachines/factory.toml` validation.
 */
export function validateDagTopology(
  spec: DagSpec,
  inheritedSubworkflows?: Readonly<Record<string, DagSpec>>,
  activeSubworkflowStack?: ReadonlySet<string>,
  options?: { readonly insideFork?: boolean },
): {
  readonly topologicalOrder: readonly DagNodeId[];
  readonly nodeMap: ReadonlyMap<DagNodeId, DagNode>;
} {
  const insideFork = options?.insideFork === true;
  const nodeMap = new Map<DagNodeId, DagNode>();
  for (const node of spec.nodes) {
    if (nodeMap.has(node.id)) {
      throw new DagValidationError(
        `Duplicate node id '${node.id}' in DAG '${spec.name}'`,
      );
    }
    if (insideFork && node.kind === 'fork') {
      throw new DagValidationError(
        `${FORK_NESTED_ERROR_CODE}: nested fork node '${node.id}' in DAG '${spec.name}' is forbidden inside an active fork`,
      );
    }
    nodeMap.set(node.id, node);
  }

  const inDegree = new Map<DagNodeId, number>();
  const dependents = new Map<DagNodeId, DagNodeId[]>();
  for (const node of spec.nodes) {
    inDegree.set(node.id, 0);
    dependents.set(node.id, []);
  }

  for (const node of spec.nodes) {
    const seenDeps = new Set<string>();
    for (const depId of node.dependsOn) {
      if (depId === node.id) {
        throw new DagValidationError(
          `Node '${node.id}' in DAG '${spec.name}' cannot depend on itself`,
        );
      }
      if (!nodeMap.has(depId)) {
        throw new DagValidationError(
          `Node '${node.id}' in DAG '${spec.name}' references missing dependency '${depId}'`,
        );
      }
      if (seenDeps.has(depId)) {
        throw new DagValidationError(
          `Node '${node.id}' in DAG '${spec.name}' lists duplicate dependency '${depId}'`,
        );
      }
      seenDeps.add(depId);
      inDegree.set(node.id, (inDegree.get(node.id) ?? 0) + 1);
      const list = dependents.get(depId);
      if (list !== undefined) {
        list.push(node.id);
      }
    }

    if (node.kind === 'for_each' && !seenDeps.has(node.itemsFrom)) {
      throw new DagValidationError(
        `for_each node '${node.id}' in DAG '${spec.name}' must include itemsFrom '${node.itemsFrom}' in dependsOn`,
      );
    }
    if (node.kind === 'fork' && node.branchesFrom !== undefined && !seenDeps.has(node.branchesFrom)) {
      throw new DagValidationError(
        `fork node '${node.id}' in DAG '${spec.name}' must include branchesFrom '${node.branchesFrom}' in dependsOn`,
      );
    }
    if (node.kind === 'fork' && node.contextFrom !== undefined && !seenDeps.has(node.contextFrom)) {
      throw new DagValidationError(
        `fork node '${node.id}' in DAG '${spec.name}' must include contextFrom '${node.contextFrom}' in dependsOn`,
      );
    }

    if ('inputsFrom' in node && node.inputsFrom !== undefined) {
      for (const ref of node.inputsFrom) {
        if (!nodeMap.has(ref)) {
          throw new DagValidationError(
            `Node '${node.id}' in DAG '${spec.name}' has inputsFrom referencing unknown node '${ref}'`,
          );
        }
        if (ref === node.id) {
          throw new DagValidationError(
            `Node '${node.id}' in DAG '${spec.name}' cannot read inputsFrom itself`,
          );
        }
      }
    }
  }

  // Kahn's algorithm for cycle detection and deterministic topological order.
  const queue: DagNodeId[] = [];
  for (const node of spec.nodes) {
    if ((inDegree.get(node.id) ?? 0) === 0) {
      queue.push(node.id);
    }
  }

  const topologicalOrder: DagNodeId[] = [];
  while (queue.length > 0) {
    const current = queue.shift();
    if (current === undefined) {
      break;
    }
    topologicalOrder.push(current);
    const nextIds = dependents.get(current) ?? [];
    for (const nextId of nextIds) {
      const updated = (inDegree.get(nextId) ?? 0) - 1;
      inDegree.set(nextId, updated);
      if (updated === 0) {
        queue.push(nextId);
      }
    }
  }

  if (topologicalOrder.length !== spec.nodes.length) {
    const cyclicNodes = spec.nodes
      .filter((node) => (inDegree.get(node.id) ?? 0) > 0)
      .map((node) => node.id);
    throw new DagValidationError(
      `DAG '${spec.name}' contains a dependency cycle involving: ${cyclicNodes.join(', ')}`,
    );
  }

  // Validate inputsFrom nodes are transitive ancestors (no forward or sibling data reads).
  const ancestorsByNode = new Map<DagNodeId, Set<DagNodeId>>();
  for (const nodeId of topologicalOrder) {
    const node = nodeMap.get(nodeId);
    if (node === undefined) {
      continue;
    }
    const ancestors = new Set<DagNodeId>();
    for (const depId of node.dependsOn) {
      ancestors.add(depId);
      const depAncestors = ancestorsByNode.get(depId);
      if (depAncestors !== undefined) {
        for (const anc of depAncestors) {
          ancestors.add(anc);
        }
      }
    }
    ancestorsByNode.set(nodeId, ancestors);

    if ('inputsFrom' in node && node.inputsFrom !== undefined) {
      for (const ref of node.inputsFrom) {
        if (!ancestors.has(ref)) {
          throw new DagValidationError(
            `Node '${node.id}' in DAG '${spec.name}' has inputsFrom '${ref}' which is not an upstream dependency`,
          );
        }
      }
    }
  }

  // Validate nested subworkflows and for_each item DAGs recursively.
  const subworkflowMap = mergeSubworkflows(inheritedSubworkflows, spec.subworkflows);
  const subworkflowRecord = mapToRecord(subworkflowMap);
  const stack = new Set<string>(activeSubworkflowStack);

  for (const node of spec.nodes) {
    if (node.kind === 'subworkflow') {
      if (node.dag !== undefined) {
        validateDagTopology(node.dag, subworkflowRecord, stack, { insideFork });
      } else if (node.subworkflowRef !== undefined) {
        const ref = node.subworkflowRef;
        if (stack.has(ref)) {
          throw new DagValidationError(
            `Recursive subworkflow reference cycle detected at '${ref}' in DAG '${spec.name}'`,
          );
        }
        const target = subworkflowMap.get(ref);
        if (target === undefined) {
          throw new DagValidationError(
            `subworkflow node '${node.id}' in DAG '${spec.name}' references unknown subworkflow '${ref}'`,
          );
        }
        const nextStack = new Set<string>(stack);
        nextStack.add(ref);
        validateDagTopology(target, subworkflowRecord, nextStack, { insideFork });
      }
    } else if (node.kind === 'for_each') {
      validateDagTopology(node.itemDag, subworkflowRecord, stack, { insideFork });
    }
  }

  return { topologicalOrder, nodeMap };
}

function validateDagSpecInternal(
  rawSpec: DagSpec,
  rawCeiling: PolicyCeiling,
  inheritedSubworkflows: Readonly<Record<string, DagSpec>> | undefined,
  activeSubworkflowStack: ReadonlySet<string>,
  insideFork: boolean,
): ValidatedDag {
  const spec = parseDagSpec(rawSpec);
  const ceiling = parsePolicyCeiling(rawCeiling, 'dag');

  const { topologicalOrder, nodeMap } = validateDagTopology(
    spec,
    inheritedSubworkflows,
    activeSubworkflowStack,
    { insideFork },
  );

  if (spec.maxUsdBudget !== undefined && spec.maxUsdBudget > ceiling.remainingUsdBudget) {
    throw new PolicyCeilingError(
      `DAG '${spec.name}' maxUsdBudget (${spec.maxUsdBudget}) exceeds PolicyCeiling remainingUsdBudget (${ceiling.remainingUsdBudget})`,
    );
  }

  const allowedModes = new Set<DagExecutionMode>(ceiling.allowedModes);
  const allowedRepos = new Set<string>(ceiling.allowedRepos.map((repo) => repo.toLowerCase()));
  const allowedActors = new Set<string>(ceiling.actorAllowlist.map((actor) => actor.toLowerCase()));
  const subworkflowMap = mergeSubworkflows(inheritedSubworkflows, spec.subworkflows);
  const subworkflowRecord = mapToRecord(subworkflowMap);

  let declaredUpperBoundUsd = 0;

  for (const node of spec.nodes) {
    if ('repo' in node && node.repo !== undefined && !allowedRepos.has(node.repo.toLowerCase())) {
      throw new PolicyCeilingError(
        `Node '${node.id}' in DAG '${spec.name}' targets repo '${node.repo}' outside PolicyCeiling allowedRepos`,
      );
    }

    switch (node.kind) {
      case 'agent': {
        if (!allowedModes.has(node.mode)) {
          throw new PolicyCeilingError(
            `Agent node '${node.id}' in DAG '${spec.name}' uses mode '${node.mode}' outside PolicyCeiling allowedModes`,
          );
        }
        declaredUpperBoundUsd = roundUsd(declaredUpperBoundUsd + (node.estimatedUsd ?? 0));
        break;
      }
      case 'plan_subdag': {
        if (!allowedModes.has(node.mode)) {
          throw new PolicyCeilingError(
            `plan_subdag node '${node.id}' in DAG '${spec.name}' requires mode '${node.mode}' which is outside PolicyCeiling allowedModes`,
          );
        }
        if (node.policyCeiling !== undefined) {
          narrowPolicyCeiling(ceiling, node.policyCeiling);
        }
        declaredUpperBoundUsd = roundUsd(declaredUpperBoundUsd + (node.estimatedUsd ?? 0));
        break;
      }
      case 'subworkflow': {
        const childCeiling = descendPolicyCeiling(ceiling, node.policyCeiling, 0);
        const childSpec =
          node.dag ??
          (node.subworkflowRef !== undefined ? subworkflowMap.get(node.subworkflowRef) : undefined);
        if (childSpec === undefined) {
          throw new DagValidationError(
            `subworkflow node '${node.id}' in DAG '${spec.name}' has no resolvable child DAG`,
          );
        }
        const nextStack = new Set<string>(activeSubworkflowStack);
        if (node.subworkflowRef !== undefined) {
          nextStack.add(node.subworkflowRef);
        }
        const childValidated = validateDagSpecInternal(
          childSpec,
          childCeiling,
          subworkflowRecord,
          nextStack,
          insideFork,
        );
        const nodeUpperBound = Math.max(
          node.estimatedUsd ?? 0,
          childValidated.declaredUpperBoundUsd,
        );
        declaredUpperBoundUsd = roundUsd(declaredUpperBoundUsd + nodeUpperBound);
        break;
      }
      case 'for_each': {
        const childCeiling = descendPolicyCeiling(ceiling, node.policyCeiling, 0);
        const childValidated = validateDagSpecInternal(
          node.itemDag,
          childCeiling,
          subworkflowRecord,
          activeSubworkflowStack,
          insideFork,
        );
        const itemCountBound = node.maxItems ?? 1;
        const perItemBound = Math.max(
          node.estimatedUsdPerItem ?? 0,
          childValidated.declaredUpperBoundUsd,
        );
        if (node.maxItems !== undefined) {
          declaredUpperBoundUsd = roundUsd(declaredUpperBoundUsd + perItemBound * itemCountBound);
        } else {
          if (perItemBound > ceiling.remainingUsdBudget) {
            throw new PolicyCeilingError(
              `for_each node '${node.id}' per-item cost (${perItemBound}) exceeds remainingUsdBudget (${ceiling.remainingUsdBudget})`,
            );
          }
          declaredUpperBoundUsd = roundUsd(declaredUpperBoundUsd + perItemBound);
        }
        break;
      }
      case 'fork': {
        if (insideFork) {
          throw new DagValidationError(
            `${FORK_NESTED_ERROR_CODE}: nested fork node '${node.id}' in DAG '${spec.name}' is forbidden inside an active fork`,
          );
        }
        const defaultMode: DagExecutionMode = node.mode ?? 'read-only';
        if (!allowedModes.has(defaultMode)) {
          throw new PolicyCeilingError(
            `fork node '${node.id}' in DAG '${spec.name}' uses mode '${defaultMode}' outside PolicyCeiling allowedModes`,
          );
        }
        if (node.branches !== undefined) {
          let forkBound = 0;
          for (const branch of node.branches) {
            const branchMode = branch.mode ?? defaultMode;
            if (!allowedModes.has(branchMode)) {
              throw new PolicyCeilingError(
                `fork branch '${branch.id}' in node '${node.id}' uses mode '${branchMode}' outside PolicyCeiling allowedModes`,
              );
            }
            forkBound = roundUsd(
              forkBound + (branch.estimatedUsd ?? node.estimatedUsdPerBranch ?? 0),
            );
          }
          declaredUpperBoundUsd = roundUsd(declaredUpperBoundUsd + forkBound);
        } else {
          const perBranchBound = node.estimatedUsdPerBranch ?? 0;
          if (perBranchBound > ceiling.remainingUsdBudget) {
            throw new PolicyCeilingError(
              `fork node '${node.id}' per-branch cost (${perBranchBound}) exceeds remainingUsdBudget (${ceiling.remainingUsdBudget})`,
            );
          }
          declaredUpperBoundUsd = roundUsd(declaredUpperBoundUsd + perBranchBound);
        }
        break;
      }
      case 'gate': {
        if (node.gateType === 'human_approval' && node.requiredApprovers !== undefined) {
          for (const approver of node.requiredApprovers) {
            if (!allowedActors.has(approver.toLowerCase())) {
              throw new PolicyCeilingError(
                `human_approval gate '${node.id}' lists approver '${approver}' outside PolicyCeiling actorAllowlist`,
              );
            }
          }
        }
        break;
      }
      case 'effect': {
        assertEffectAllowedByPolicyCeiling(ceiling, node.effectKind, {
          nodeId: node.id,
          dagName: spec.name,
          ...(node.repo === undefined ? {} : { repo: node.repo }),
        });
        declaredUpperBoundUsd = roundUsd(declaredUpperBoundUsd + (node.estimatedUsd ?? 0));
        break;
      }
      default: {
        const exhaustive: never = node;
        throw new DagValidationError(`Unhandled DAG node kind: ${String(exhaustive)}`);
      }
    }
  }

  if (declaredUpperBoundUsd > ceiling.remainingUsdBudget) {
    throw new PolicyCeilingError(
      `DAG '${spec.name}' estimated upper-bound cost (${declaredUpperBoundUsd}) exceeds PolicyCeiling remainingUsdBudget (${ceiling.remainingUsdBudget})`,
    );
  }
  if (spec.maxUsdBudget !== undefined && declaredUpperBoundUsd > spec.maxUsdBudget) {
    throw new PolicyCeilingError(
      `DAG '${spec.name}' estimated upper-bound cost (${declaredUpperBoundUsd}) exceeds declared maxUsdBudget (${spec.maxUsdBudget})`,
    );
  }

  return {
    spec,
    topologicalOrder,
    nodeMap,
    declaredUpperBoundUsd,
  };
}

/**
 * Fully validates a `DagSpec` against a `PolicyCeiling`:
 * schema validity, acyclicity (Kahn's topological sort), node/input/subworkflow references,
 * monotonic depth and policy ceilings, allowlisted modes/repos/actors, and USD budget bounds.
 */
export function validateDagSpec(
  spec: DagSpec,
  ceiling: PolicyCeiling,
  inheritedSubworkflows?: Readonly<Record<string, DagSpec>>,
  options?: { readonly insideFork?: boolean },
): ValidatedDag {
  return validateDagSpecInternal(
    spec,
    ceiling,
    inheritedSubworkflows,
    new Set<string>(),
    options?.insideFork === true,
  );
}

/**
 * Validates a dynamically planned `DagSpec` returned by a `plan_subdag` node against the
 * stepped-down parent `PolicyCeiling` and optional node-count cap.
 */
export function validatePlannedSubdag(input: {
  readonly plannedSpec: DagSpec;
  readonly parentCeiling: PolicyCeiling;
  readonly requestedChildCeiling?: PolicyCeiling;
  readonly spentUsd: number;
  readonly maxNodes?: number;
  readonly inheritedSubworkflows?: Readonly<Record<string, DagSpec>>;
  readonly insideFork?: boolean;
}): { readonly validated: ValidatedDag; readonly childCeiling: PolicyCeiling } {
  const childCeiling = descendPolicyCeiling(
    input.parentCeiling,
    input.requestedChildCeiling,
    input.spentUsd,
  );
  const validated = validateDagSpec(
    input.plannedSpec,
    childCeiling,
    input.inheritedSubworkflows,
    input.insideFork === undefined ? undefined : { insideFork: input.insideFork },
  );
  if (input.maxNodes !== undefined && validated.spec.nodes.length > input.maxNodes) {
    throw new DagValidationError(
      `Planned sub-DAG '${validated.spec.name}' has ${validated.spec.nodes.length} nodes, exceeding maxNodes (${input.maxNodes})`,
    );
  }
  return { validated, childCeiling };
}
