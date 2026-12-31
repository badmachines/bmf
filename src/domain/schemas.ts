/**
 * @fileoverview Strict Zod validation schemas and JSON Schemas for Temporal workflow inputs, GitHub webhooks, and structured LLM outputs.
 */

import { z } from 'zod';

import {
  ISSUE_INTAKE_LANES,
  ISSUE_KINDS,
  ISSUE_PLAN_EXECUTION_MODES,
  ISSUE_PLAN_RISK_LEVELS,
  ISSUE_PRIORITIES,
  ISSUE_ROUTES,
  MEMORY_IMPROVEMENT_TARGETS,
  REVIEW_CONFIDENCES,
  REVIEW_RUNTIMES,
  REVIEW_SEVERITIES,
  type HoldoutContract,
  type ImplementationPlanOutput,
  type IssueClassificationOutput,
  type MemoryLoopSynthesisOutput,
  type PlanExecutionAgentOutput,
  type RecheckOutput,
  type ReviewLensOutput,
  type WarmFixOutput,
} from './types.js';

export const gitShaSchema = z
  .string()
  .trim()
  .regex(/^[0-9a-fA-F]{40}$/, 'must be a 40-character hex commit SHA')
  .transform((value) => value.toLowerCase());

export const repoSlugSchema = z
  .string()
  .trim()
  .regex(/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/, 'must be owner/repo');

export const repoPatternSchema = z
  .string()
  .trim()
  .regex(/^[A-Za-z0-9._-]+\/(?:\*|[A-Za-z0-9._-]+)$/, 'must be owner/repo or owner/*');

export const tenantIdSchema = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$/, 'must match ^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$');

export const reviewRuntimeSchema = z.enum(REVIEW_RUNTIMES);
export const reviewSeveritySchema = z.enum(REVIEW_SEVERITIES);
export const reviewConfidenceSchema = z.enum(REVIEW_CONFIDENCES);
export const prReviewConclusionSchema = z.enum(['success', 'action_required', 'neutral']);
export const prCommentCommandSchema = z.enum(['review', 'break_glass']);

export const MIN_VERIFY_TIMEOUT_MS = 1_000;
export const MAX_VERIFY_TIMEOUT_MS = 1_800_000;
export const DEFAULT_VERIFY_TIMEOUT_MS = 1_200_000;
export const MIN_JOB_TIMEOUT_MS = 1_000;
export const MAX_JOB_TIMEOUT_MS = 3_600_000;
export const DEFAULT_JOB_TIMEOUT_MS = 1_200_000;

export const verifyContractSchema = z.strictObject({
  version: z.literal(1),
  rules: z.array(z.strictObject({
    match: z.array(z.string().trim().min(1).max(256)).min(1).optional(),
    commands: z.array(z.string().trim().min(1).max(2_000)).min(1).max(20),
    timeoutMs: z.number().int().min(MIN_VERIFY_TIMEOUT_MS).max(MAX_VERIFY_TIMEOUT_MS).optional(),
  })).min(1).max(50),
});

export const holdoutCheckSpecSchema = z.strictObject({
  name: z
    .string()
    .trim()
    .min(1)
    .max(128)
    .regex(/^[A-Za-z0-9._: -]+$/, 'must contain only safe ASCII check-name characters'),
  command: z.union([
    z
      .array(
        z.string().min(1).refine((arg) => !arg.includes('\0'), {
          message: 'command arguments must not contain NUL bytes',
        }),
      )
      .min(1)
      .max(64),
    z
      .string()
      .trim()
      .min(1)
      .max(2_000)
      .refine((cmd) => !cmd.includes('\0'), {
        message: 'command must not contain NUL bytes',
      }),
  ]),
  timeoutMs: z.number().int().min(MIN_VERIFY_TIMEOUT_MS).max(MAX_VERIFY_TIMEOUT_MS).optional(),
});

export const holdoutContractSchema: z.ZodType<HoldoutContract> = z
  .strictObject({
    version: z.literal(1),
    checks: z.array(holdoutCheckSpecSchema).min(1).max(25),
  })
  .transform((parsed): HoldoutContract => ({
    version: parsed.version,
    checks: parsed.checks.map((check) => ({
      name: check.name,
      command: check.command,
      ...(check.timeoutMs === undefined ? {} : { timeoutMs: check.timeoutMs }),
    })),
  }));

export const prReviewRequestSchema = z.object({
  tenantId: z.string().min(1).optional(),
  repo: repoSlugSchema,
  prNumber: z.number().int().positive(),
  headSha: gitShaSchema,
  baseSha: gitShaSchema,
  headRef: z.string().trim().min(1).max(255),
  baseRef: z.string().trim().min(1).max(255),
  title: z.string().max(1_000),
  body: z.string().max(64_000),
  author: z.string().trim().min(1).max(128),
  deliveryId: z.string().trim().min(1).max(128),
  triggerEvent: z.enum(['pull_request', 'issue_comment', 'check_run']),
  autofixCommit: z.boolean().optional(),
  command: prCommentCommandSchema.optional(),
  commandAuthor: z.string().trim().min(1).max(128).optional(),
  commandCommentId: z.number().int().positive().optional(),
  labels: z.array(z.string().trim().min(1).max(128)).max(100).optional(),
});

export const gitopsDeployRequestSchema = z.object({
  repo: repoSlugSchema,
  ref: z.string().trim().min(1).max(255),
  headSha: gitShaSchema,
  deliveryId: z.string().trim().min(1).max(128),
  pusher: z.string().trim().min(1).max(128),
});

export const prMergeTrainRequestSchema = z.object({
  tenantId: z.string().min(1).optional(),
  repo: repoSlugSchema,
  prNumber: z.number().int().positive(),
  deliveryId: z.string().trim().min(1).max(128),
  triggerEvent: z.enum(['pull_request', 'status', 'check_suite', 'manual']),
  headSha: gitShaSchema.optional(),
});

export const reviewFindingSchema = z.object({
  severity: reviewSeveritySchema,
  category: z.string().trim().min(1).max(64),
  file: z.string().trim().min(1).max(512),
  line: z.number().int().min(1),
  problem: z.string().trim().min(1).max(2_000),
  consequence: z.string().trim().min(1).max(2_000),
  remedy: z.string().trim().min(1).max(2_000),
  confidence: reviewConfidenceSchema,
});

export const reviewLensFindingSchema = reviewFindingSchema.extend({
  priorFindingRef: z.number().int().min(1).nullable(),
});

export const attributedFindingSchema = reviewFindingSchema.extend({
  id: z.number().int().min(1),
  sources: z.array(reviewRuntimeSchema).min(1),
});

export const changedFileEntrySchema = z.object({
  status: z.enum(['A', 'M', 'D', 'R', 'C', 'T']),
  path: z.string().trim().min(1).max(512),
  previousPath: z.string().trim().min(1).max(512).optional(),
  similarity: z.number().int().min(0).max(100).optional(),
  additions: z.number().int().nonnegative(),
  deletions: z.number().int().nonnegative(),
});

export const prAutofixRequestSchema = z.object({
  tenantId: z.string().min(1).optional(),
  request: prReviewRequestSchema,
  actionable: z.array(attributedFindingSchema).min(1),
  fixer: reviewRuntimeSchema,
  rechecker: reviewRuntimeSchema,
  fixerSessionId: z.string().trim().min(1),
  recheckerSessionId: z.string().trim().min(1).optional(),
  contractSnapshot: z.string().nullable(),
  worktreeDir: z.string().trim().min(1).optional(),
  sessionDir: z.string().trim().min(1).optional(),
  fullDiffPath: z.string().trim().min(1).optional(),
  runRoot: z.string().trim().min(1).optional(),
  baseSha: gitShaSchema.optional(),
  diffStat: z.string().optional(),
  diffText: z.string().optional(),
  diffTruncated: z.boolean().optional(),
  changedFiles: z.array(changedFileEntrySchema).optional(),
  priorFindings: z.array(reviewFindingSchema).optional(),
});

export const reviewLensOutputSchema: z.ZodType<ReviewLensOutput> = z.object({
  summary: z.string().trim().min(1).max(4_000),
  findings: z.array(reviewLensFindingSchema).max(50),
  openQuestions: z.array(z.string().trim().min(1).max(2_000)).max(20),
  checkedScope: z.string().trim().min(1).max(4_000),
});

export const warmFixDispositionSchema = z.object({
  findingId: z.number().int().min(1),
  status: z.enum(['fixed', 'not_fixed', 'false_positive']),
  reason: z.string().trim().min(1).max(4_000),
  files: z.array(z.string().trim().min(1).max(512)).max(100),
});

export const warmFixOutputSchema: z.ZodType<WarmFixOutput> = z.object({
  commitTitle: z.string().trim().min(1).max(120),
  summary: z.string().trim().min(1).max(4_000),
  dispositions: z.array(warmFixDispositionSchema).max(50),
});

export const recheckOutputSchema: z.ZodType<RecheckOutput> = z.object({
  approved: z.boolean(),
  summary: z.string().trim().min(1).max(4_000),
  remainingFindings: z.array(reviewFindingSchema).max(50),
});

/** Shared GitHub pull request object schema used by both webhooks and REST PR lookups. */
export const githubPullRequestObjectSchema = z.object({
  number: z.number().int().positive(),
  state: z.string().min(1),
  draft: z.boolean().optional(),
  title: z.string().default(''),
  body: z.string().nullable().optional(),
  user: z.object({
    login: z.string().min(1),
  }),
  labels: z
    .array(
      z.object({
        name: z.string().min(1),
      }),
    )
    .optional(),
  auto_merge: z
    .object({
      enabled_at: z.string().optional(),
      merge_method: z.string().optional(),
    })
    .nullable()
    .optional(),
  head: z.object({
    sha: gitShaSchema,
    ref: z.string().min(1),
    repo: z
      .object({
        full_name: repoSlugSchema,
      })
      .nullable()
      .optional(),
  }),
  base: z.object({
    sha: gitShaSchema,
    ref: z.string().min(1),
    repo: z
      .object({
        full_name: repoSlugSchema.optional(),
        default_branch: z.string().min(1).optional(),
      })
      .nullable()
      .optional(),
  }),
});

/** GitHub `pull_request` webhook payload subset. */
export const githubPullRequestWebhookSchema = z.object({
  action: z.string().min(1),
  number: z.number().int().positive(),
  repository: z.object({
    full_name: repoSlugSchema,
  }),
  pull_request: githubPullRequestObjectSchema.extend({ merged: z.boolean().optional() }),
  requested_reviewer: z
    .object({
      login: z.string().min(1),
    })
    .nullable()
    .optional(),
  requested_team: z
    .object({
      slug: z.string().min(1),
    })
    .nullable()
    .optional(),
});

/** GitHub `pull_request_review` webhook payload subset. */
export const githubPullRequestReviewWebhookSchema = z.object({
  action: z.string().min(1),
  repository: z.object({
    full_name: repoSlugSchema,
  }),
  pull_request: z.object({
    number: z.number().int().positive(),
    head: z
      .object({
        sha: gitShaSchema,
      })
      .optional(),
  }),
  review: z.object({
    id: z.number().int().positive(),
    state: z.string().trim().min(1),
    body: z.string().nullable().optional(),
    commit_id: gitShaSchema.optional(),
    user: z
      .object({
        login: z.string().trim().min(1),
      })
      .nullable()
      .optional(),
  }),
});

/** GitHub `issue_comment` webhook payload subset (for PR commands and issue intake commands). */
export const githubIssueCommentWebhookSchema = z.object({
  action: z.string().min(1),
  repository: z.object({
    full_name: repoSlugSchema,
  }),
  issue: z.object({
    number: z.number().int().positive(),
    state: z.string().min(1),
    title: z.string().default(''),
    body: z.string().nullable().optional(),
    html_url: z.string().min(1).optional(),
    user: z
      .object({
        login: z.string().min(1),
      })
      .optional(),
    labels: z
      .array(
        z.object({
          name: z.string().min(1),
        }),
      )
      .optional(),
    pull_request: z.object({ url: z.string().min(1) }).optional(),
  }),
  comment: z.object({
    id: z.number().int().positive().optional(),
    body: z.string(),
    author_association: z.string().optional(),
    user: z.object({
      login: z.string().min(1),
    }),
  }),
});

/** GitHub `issues` webhook payload subset (for issue intake triage on `opened` and cancellation on `closed`). */
export const githubIssuesWebhookSchema = z.object({
  action: z.string().min(1),
  repository: z.object({
    full_name: repoSlugSchema,
  }),
  issue: z.object({
    number: z.number().int().positive(),
    state: z.string().min(1),
    title: z.string().default(''),
    body: z.string().nullable().optional(),
    html_url: z.string().min(1).optional(),
    user: z.object({
      login: z.string().min(1),
    }),
    labels: z
      .array(
        z.object({
          name: z.string().min(1),
        }),
      )
      .optional(),
    pull_request: z.object({ url: z.string().min(1) }).optional(),
  }),
});

/** GitHub `push` webhook payload subset (for configured GitOps routes). */
export const githubPushWebhookSchema = z.object({
  ref: z.string().min(1),
  after: gitShaSchema,
  deleted: z.boolean().optional(),
  repository: z.object({
    full_name: repoSlugSchema,
  }),
  pusher: z
    .object({
      name: z.string().min(1),
    })
    .optional(),
});

/** GitHub `status` webhook payload subset (commit status updates such as `ci / code-review-pass`). */
export const githubStatusWebhookSchema = z.object({
  sha: gitShaSchema,
  context: z.string().min(1),
  state: z.enum(['pending', 'success', 'failure', 'error']),
  repository: z.object({
    full_name: repoSlugSchema,
  }),
});

/** GitHub `check_suite` webhook payload subset (CI suite completion wakes/enqueues merge train). */
export const githubCheckSuiteWebhookSchema = z.object({
  action: z.string().min(1),
  repository: z.object({
    full_name: repoSlugSchema,
  }),
  check_suite: z.object({
    head_sha: gitShaSchema,
    status: z.string().min(1).optional(),
    conclusion: z.string().nullable().optional(),
    pull_requests: z
      .array(
        z.object({
          number: z.number().int().positive(),
        }),
      )
      .optional(),
  }),
});

/** GitHub `check_run` webhook payload subset (handles UI Re-run button via `rerequested`). */
export const githubCheckRunWebhookSchema = z.object({
  action: z.string().min(1),
  repository: z.object({
    full_name: repoSlugSchema,
  }),
  sender: z
    .object({
      login: z.string().min(1),
    })
    .optional(),
  check_run: z.object({
    id: z.number().int().positive().optional(),
    name: z.string().min(1),
    head_sha: gitShaSchema,
    status: z.string().min(1).optional(),
    conclusion: z.string().nullable().optional(),
    pull_requests: z
      .array(
        z.object({
          number: z.number().int().positive(),
        }),
      )
      .optional(),
    check_suite: z
      .object({
        head_sha: gitShaSchema.optional(),
        pull_requests: z
          .array(
            z.object({
              number: z.number().int().positive(),
            }),
          )
          .optional(),
      })
      .optional(),
  }),
});

const REVIEW_FINDING_JSON_PROPERTIES = {
  severity: { type: 'string', enum: [...REVIEW_SEVERITIES] },
  category: { type: 'string' },
  file: { type: 'string' },
  line: { type: 'integer', minimum: 1 },
  problem: { type: 'string' },
  consequence: { type: 'string' },
  remedy: { type: 'string' },
  confidence: { type: 'string', enum: [...REVIEW_CONFIDENCES] },
} as const;

const REVIEW_FINDING_JSON_REQUIRED = [
  'severity',
  'category',
  'file',
  'line',
  'problem',
  'consequence',
  'remedy',
  'confidence',
] as const;

/** JSON Schema for an array of review findings, as reported by the cross-model recheck. */
const REVIEW_FINDINGS_JSON_SCHEMA = {
  type: 'array',
  items: {
    type: 'object',
    additionalProperties: false,
    required: REVIEW_FINDING_JSON_REQUIRED,
    properties: REVIEW_FINDING_JSON_PROPERTIES,
  },
} as const;

/** JSON Schema passed to Claude `--json-schema` and Codex `--output-schema` for Turn 1 review. */
export const REVIEW_LENS_JSON_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['summary', 'findings', 'openQuestions', 'checkedScope'],
  properties: {
    summary: { type: 'string' },
    findings: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: [...REVIEW_FINDING_JSON_REQUIRED, 'priorFindingRef'],
        properties: {
          ...REVIEW_FINDING_JSON_PROPERTIES,
          priorFindingRef: { type: ['integer', 'null'], minimum: 1 },
        },
      },
    },
    openQuestions: {
      type: 'array',
      items: { type: 'string' },
    },
    checkedScope: { type: 'string' },
  },
} as const;

/** JSON Schema passed to Claude `--json-schema` and Codex `--output-schema` for Turn 2 warm fix. */
export const WARM_FIX_JSON_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['commitTitle', 'summary', 'dispositions'],
  properties: {
    commitTitle: { type: 'string' },
    summary: { type: 'string' },
    dispositions: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['findingId', 'status', 'reason', 'files'],
        properties: {
          findingId: { type: 'integer', minimum: 1 },
          status: { type: 'string', enum: ['fixed', 'not_fixed', 'false_positive'] },
          reason: { type: 'string' },
          files: { type: 'array', items: { type: 'string' } },
        },
      },
    },
  },
} as const;

/** JSON Schema passed to Claude `--json-schema` and Codex `--output-schema` for Turn 3 cross-model recheck. */
export const RECHECK_JSON_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['approved', 'summary', 'remainingFindings'],
  properties: {
    approved: { type: 'boolean' },
    summary: { type: 'string' },
    remainingFindings: REVIEW_FINDINGS_JSON_SCHEMA,
  },
} as const;

/** Coordinator name schema (`^[a-z][a-z0-9-]{0,47}$`). */
export const coordinatorNameSchema = z
  .string()
  .trim()
  .regex(/^[a-z][a-z0-9-]{0,47}$/, 'must match ^[a-z][a-z0-9-]{0,47}$');

export const issueKindSchema = z.enum(ISSUE_KINDS);
export const issuePrioritySchema = z.enum(ISSUE_PRIORITIES);
export const issueRouteSchema = z.enum(ISSUE_ROUTES);
export const issueIntakeLaneSchema = z.enum(ISSUE_INTAKE_LANES);
export const issueIntakeStatusSchema = issueIntakeLaneSchema;
export const issuePlanExecutionModeSchema = z.enum(ISSUE_PLAN_EXECUTION_MODES);
export const issuePlanRiskLevelSchema = z.enum(ISSUE_PLAN_RISK_LEVELS);
export const planRoutingLaneSchema = z.enum(['one_shot_pr', 'plan_and_approve']);

/** Zod validator for Step 1 fast issue classification output. */
export const issueClassificationOutputSchema: z.ZodType<IssueClassificationOutput> = z.object({
  kind: issueKindSchema,
  priority: issuePrioritySchema,
  route: issueRouteSchema,
  labels: z.array(z.string().trim().min(1).max(64)).max(10),
  affectedAreas: z.array(z.string().trim().min(1).max(128)).max(20),
  summary: z.string().trim().min(1).max(2_000),
  clarifyingQuestions: z.array(z.string().trim().min(1).max(1_000)).max(10),
  rationale: z.string().trim().min(1).max(2_000),
});

/** Zod validator for Step 2 code-grounded implementation plan output. */
export const implementationPlanOutputSchema: z.ZodType<ImplementationPlanOutput> = z
  .object({
    title: z.string().trim().min(1).max(200),
    summary: z.string().trim().min(1).max(4_000),
    executionMode: issuePlanExecutionModeSchema,
    targetCoordinator: z.string().trim().min(1).max(64).nullable(),
    estimatedRisk: issuePlanRiskLevelSchema,
    routingLane: planRoutingLaneSchema.optional(),
    affectedFiles: z.array(z.string().trim().min(1).max(512)).max(100),
    steps: z.array(z.string().trim().min(1).max(2_000)).max(50),
    risks: z.array(z.string().trim().min(1).max(2_000)).max(30),
    acceptanceCriteria: z.array(z.string().trim().min(1).max(2_000)).max(30),
    verificationCommands: z.array(z.string().trim().min(1).max(2_000)).max(30),
  })
  .transform((parsed): ImplementationPlanOutput => ({
    title: parsed.title,
    summary: parsed.summary,
    executionMode: parsed.executionMode,
    targetCoordinator: parsed.targetCoordinator,
    estimatedRisk: parsed.estimatedRisk,
    ...(parsed.routingLane === undefined ? {} : { routingLane: parsed.routingLane }),
    affectedFiles: parsed.affectedFiles,
    steps: parsed.steps,
    risks: parsed.risks,
    acceptanceCriteria: parsed.acceptanceCriteria,
    verificationCommands: parsed.verificationCommands,
  }));

/** JSON Schema passed to Codex `--output-schema` for Step 1 issue classification (omits `maxLength`). */
export const ISSUE_CLASSIFICATION_JSON_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: [
    'kind',
    'priority',
    'route',
    'labels',
    'affectedAreas',
    'summary',
    'clarifyingQuestions',
    'rationale',
  ],
  properties: {
    kind: { type: 'string', enum: [...ISSUE_KINDS] },
    priority: { type: 'string', enum: [...ISSUE_PRIORITIES] },
    route: { type: 'string', enum: [...ISSUE_ROUTES] },
    labels: { type: 'array', items: { type: 'string' } },
    affectedAreas: { type: 'array', items: { type: 'string' } },
    summary: { type: 'string' },
    clarifyingQuestions: { type: 'array', items: { type: 'string' } },
    rationale: { type: 'string' },
  },
} as const;

/** JSON Schema passed to Codex `--output-schema` for Step 2 code-grounded planning (omits `maxLength`). */
export const IMPLEMENTATION_PLAN_JSON_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: [
    'title',
    'summary',
    'executionMode',
    'targetCoordinator',
    'estimatedRisk',
    'affectedFiles',
    'steps',
    'risks',
    'acceptanceCriteria',
    'verificationCommands',
  ],
  properties: {
    title: { type: 'string' },
    summary: { type: 'string' },
    executionMode: { type: 'string', enum: [...ISSUE_PLAN_EXECUTION_MODES] },
    targetCoordinator: { type: ['string', 'null'] },
    estimatedRisk: { type: 'string', enum: [...ISSUE_PLAN_RISK_LEVELS] },
    affectedFiles: { type: 'array', items: { type: 'string' } },
    steps: { type: 'array', items: { type: 'string' } },
    risks: { type: 'array', items: { type: 'string' } },
    acceptanceCriteria: { type: 'array', items: { type: 'string' } },
    verificationCommands: { type: 'array', items: { type: 'string' } },
  },
} as const;

/** Strict validator for normalized `issue_intake` Temporal workflow inputs. */
export const issueIntakeRequestSchema = z
  .object({
    triggerStrength: z.enum(['explicit', 'inferred']).optional(),
    triggerActor: z.string().min(1).optional(),
    tenantId: z.string().min(1).optional(),
    source: z.enum(['github_issue', 'github_comment', 'api_intake']),
    repo: repoSlugSchema.optional(),
    issueNumber: z.number().int().positive().optional(),
    externalId: z.string().trim().min(1).max(128).optional(),
    title: z.string().trim().min(1).max(1_000),
    body: z.string().max(64_000),
    author: z.string().trim().min(1).max(128),
    labels: z.array(z.string().trim().min(1).max(64)).max(50).optional(),
    issueUrl: z.string().trim().url().max(2_000).optional(),
    deliveryId: z.string().trim().min(1).max(128),
    triggerMode: z.enum(['triage', 'plan']).optional(),
    waitForDecision: z.boolean().optional(),
  })
  .superRefine((data, ctx) => {
    if (data.waitForDecision === true && data.issueNumber === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['waitForDecision'],
        message: 'Waiting for a decision requires a GitHub repository and issue number',
      });
    }
    if (data.issueNumber !== undefined && data.repo === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['repo'],
        message: 'repo is required when issueNumber is provided',
      });
    }
    if (
      (data.source === 'github_issue' || data.source === 'github_comment') &&
      (data.repo === undefined || data.issueNumber === undefined)
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['issueNumber'],
        message: 'GitHub issue intake requires both repo and issueNumber',
      });
    }
  });

/** Request schema for Bearer-authenticated `POST /v1/intake` (Linear/ClickUp/Slack or GitHub bridges). */
export const intakeApiRequestSchema = z
  .object({
    repo: repoSlugSchema.optional(),
    issueNumber: z.number().int().positive().optional(),
    externalId: z.string().trim().min(1).max(128).optional(),
    title: z.string().trim().min(1).max(1_000),
    body: z.string().max(64_000).default(''),
    author: z.string().trim().min(1).max(128).default('api'),
    labels: z.array(z.string().trim().min(1).max(64)).max(50).optional(),
    issueUrl: z.string().trim().url().max(2_000).optional(),
    deliveryId: z.string().trim().min(1).max(128).optional(),
    triggerMode: z.enum(['triage', 'plan']).optional(),
    waitForDecision: z.boolean().optional(),
  })
  .superRefine((data, ctx) => {
    if (data.waitForDecision === true && data.issueNumber === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['waitForDecision'],
        message: 'Waiting for a decision requires a GitHub repository and issue number',
      });
    }
    if (data.issueNumber !== undefined && data.repo === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['repo'],
        message: 'repo is required when issueNumber is provided',
      });
    }
  });

export const executePlanRequestSchema = z.object({
  tenantId: z.string().min(1).optional(),
  approvedBaseSha: gitShaSchema.optional(),
  repo: repoSlugSchema,
  issueNumber: z.number().int().positive(),
  issueTitle: z.string().trim().min(1).max(1_000),
  issueBody: z.string().max(64_000),
  issueUrl: z.string().trim().url().max(1_024).optional(),
  defaultBranch: z.string().trim().min(1).max(255).optional(),
  plan: implementationPlanOutputSchema,
  approvedBy: z.string().trim().min(1).max(128),
  intakeWorkflowId: z.string().trim().min(1).max(128).optional(),
  deliveryId: z.string().trim().min(1).max(128),
});

export const planCommitTitleSchema = z.string().trim().min(1).max(120).regex(/^[^\r\n]+$/);

export const planExecutionAgentOutputSchema: z.ZodType<PlanExecutionAgentOutput> = z.object({
  commitTitle: planCommitTitleSchema,
  prTitle: z.string().trim().min(1).max(200),
  summary: z.string().trim().min(1).max(8_000),
  completedSteps: z.array(z.string().trim().min(1).max(2_000)).max(50),
  notes: z.array(z.string().trim().min(1).max(2_000)).max(30),
});

/** JSON Schema passed to Codex `--output-schema` for autonomous plan execution (no `maxLength`). */
export const PLAN_EXECUTION_JSON_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['commitTitle', 'prTitle', 'summary', 'completedSteps', 'notes'],
  properties: {
    commitTitle: { type: 'string' },
    prTitle: { type: 'string' },
    summary: { type: 'string' },
    completedSteps: {
      type: 'array',
      items: { type: 'string' },
    },
    notes: {
      type: 'array',
      items: { type: 'string' },
    },
  },
} as const;

export const memoryImprovementTargetSchema = z.enum(MEMORY_IMPROVEMENT_TARGETS);

export const memoryLoopRecommendationSchema = z.object({
  title: z.string().trim().min(1).max(200),
  target: memoryImprovementTargetSchema,
  category: z.string().trim().min(1).max(64),
  occurrences: z.number().int().min(1).max(10_000),
  targetFiles: z.array(z.string().trim().min(1).max(512)).max(30),
  rationale: z.string().trim().min(1).max(3_000),
  proposedChange: z.string().trim().min(1).max(4_000),
});

/** Zod validator for weekly memory-loop RO Codex synthesis output. */
export const memoryLoopSynthesisSchema: z.ZodType<MemoryLoopSynthesisOutput> = z.object({
  title: z.string().trim().min(1).max(200),
  summary: z.string().trim().min(1).max(4_000),
  recommendations: z.array(memoryLoopRecommendationSchema).max(15),
});

/** JSON Schema passed to Codex `--output-schema` for weekly memory-loop synthesis (omits `maxLength`). */
export const MEMORY_LOOP_SYNTHESIS_JSON_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['title', 'summary', 'recommendations'],
  properties: {
    title: { type: 'string' },
    summary: { type: 'string' },
    recommendations: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: [
          'title',
          'target',
          'category',
          'occurrences',
          'targetFiles',
          'rationale',
          'proposedChange',
        ],
        properties: {
          title: { type: 'string' },
          target: { type: 'string', enum: [...MEMORY_IMPROVEMENT_TARGETS] },
          category: { type: 'string' },
          occurrences: { type: 'integer', minimum: 1 },
          targetFiles: { type: 'array', items: { type: 'string' } },
          rationale: { type: 'string' },
          proposedChange: { type: 'string' },
        },
      },
    },
  },
} as const;

export const memoryLoopRequestSchema = z.object({
  repo: repoSlugSchema,
  weekKey: z
    .string()
    .trim()
    .regex(/^\d{4}-W\d{2}$/, 'must match YYYY-WNN')
    .optional(),
  lookbackDays: z.number().int().positive().max(365).optional(),
  minOccurrences: z.number().int().positive().max(1_000).optional(),
});
