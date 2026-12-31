/**
 * @fileoverview Strict Zod v4 schemas (and Zod-derived domain types) for multi-tenant GitHub
 * installation webhooks, admission ledger enums, and admin policy patches.
 */

import { z } from 'zod';

import { LANE_MODES } from './repo-config.js';
import { repoSlugSchema, tenantIdSchema } from './schemas.js';

export { tenantIdSchema };

export const TENANT_STATUSES = [
  'pending_approval',
  'active',
  'suspended',
  'uninstalled',
] as const;
export const tenantStatusSchema = z.enum(TENANT_STATUSES);
export type TenantStatus = z.infer<typeof tenantStatusSchema>;

export const COMPUTE_MODES = ['managed', 'byoc'] as const;
export const computeModeSchema = z.enum(COMPUTE_MODES);
export type ComputeMode = z.infer<typeof computeModeSchema>;

export const laneModeSchema = z.enum(LANE_MODES);

export const TRIGGER_STRENGTHS = ['explicit', 'inferred'] as const;
export const triggerStrengthSchema = z.enum(TRIGGER_STRENGTHS);
export type TriggerStrength = z.infer<typeof triggerStrengthSchema>;

export const ADMISSION_DECISIONS = ['admitted', 'observed', 'denied'] as const;
export const admissionDecisionSchema = z.enum(ADMISSION_DECISIONS);
export type AdmissionDecision = z.infer<typeof admissionDecisionSchema>;

export const INSTALLATION_WEBHOOK_ACTIONS = [
  'created',
  'deleted',
  'suspend',
  'unsuspend',
  'new_permissions_accepted',
] as const;
export const installationWebhookActionSchema = z.enum(INSTALLATION_WEBHOOK_ACTIONS);
export type InstallationWebhookAction = z.infer<typeof installationWebhookActionSchema>;

export const INSTALLATION_REPOSITORIES_WEBHOOK_ACTIONS = ['added', 'removed'] as const;
export const installationRepositoriesWebhookActionSchema = z.enum(
  INSTALLATION_REPOSITORIES_WEBHOOK_ACTIONS,
);
export type InstallationRepositoriesWebhookAction = z.infer<
  typeof installationRepositoriesWebhookActionSchema
>;

const githubAccountSchema = z.object({
  login: z.string().trim().min(1).max(128),
  type: z.string().trim().min(1).max(64),
});

const githubInstallationRefSchema = z.object({
  id: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  account: githubAccountSchema,
  repository_selection: z.enum(['all', 'selected']).optional(),
});

const githubInstallationRepoRefSchema = z.object({
  full_name: repoSlugSchema,
});

/** GitHub `installation` webhook payload subset (`created | deleted | suspend | unsuspend | new_permissions_accepted`). */
export const githubInstallationWebhookSchema = z
  .object({
    action: installationWebhookActionSchema,
    installation: githubInstallationRefSchema,
    repositories: z.array(githubInstallationRepoRefSchema).max(5_000).optional(),
    sender: z
      .object({
        login: z.string().trim().min(1).max(128),
      })
      .optional(),
  })
  .transform((parsed) => ({
    action: parsed.action,
    installation: {
      id: parsed.installation.id,
      account: {
        login: parsed.installation.account.login,
        type: parsed.installation.account.type,
      },
      ...(parsed.installation.repository_selection === undefined
        ? {}
        : { repositorySelection: parsed.installation.repository_selection }),
    },
    ...(parsed.repositories === undefined
      ? {}
      : {
          repositories: parsed.repositories.map((repo) => ({
            fullName: repo.full_name.toLowerCase(),
          })),
        }),
    ...(parsed.sender === undefined ? {} : { sender: { login: parsed.sender.login } }),
  }));
export type GithubInstallationWebhookPayload = z.infer<typeof githubInstallationWebhookSchema>;

/** GitHub `installation_repositories` webhook payload subset (`added | removed`). */
export const githubInstallationRepositoriesWebhookSchema = z
  .object({
    action: installationRepositoriesWebhookActionSchema,
    installation: githubInstallationRefSchema,
    repositories_added: z.array(githubInstallationRepoRefSchema).max(5_000).default([]),
    repositories_removed: z.array(githubInstallationRepoRefSchema).max(5_000).default([]),
    sender: z
      .object({
        login: z.string().trim().min(1).max(128),
      })
      .optional(),
  })
  .transform((parsed) => ({
    action: parsed.action,
    installation: {
      id: parsed.installation.id,
      account: {
        login: parsed.installation.account.login,
        type: parsed.installation.account.type,
      },
      ...(parsed.installation.repository_selection === undefined
        ? {}
        : { repositorySelection: parsed.installation.repository_selection }),
    },
    repositoriesAdded: parsed.repositories_added.map((repo) => ({
      fullName: repo.full_name.toLowerCase(),
    })),
    repositoriesRemoved: parsed.repositories_removed.map((repo) => ({
      fullName: repo.full_name.toLowerCase(),
    })),
    ...(parsed.sender === undefined ? {} : { sender: { login: parsed.sender.login } }),
  }));
export type GithubInstallationRepositoriesWebhookPayload = z.infer<
  typeof githubInstallationRepositoriesWebhookSchema
>;

/** Strict request validator for admin `POST /v1/tenants` tenant provisioning. */
export const createTenantBodySchema = z.strictObject({
  tenantId: tenantIdSchema.optional(),
  githubInstallationId: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  accountLogin: z.string().trim().min(1).max(128).optional(),
  accountType: z.enum(['Organization', 'User']).default('Organization'),
  status: tenantStatusSchema.default('active'),
  computeMode: computeModeSchema.default('managed'),
  managedPool: z
    .string()
    .trim()
    .min(1)
    .max(64)
    .regex(/^[a-z0-9][a-z0-9._-]{0,63}$/, 'must match ^[a-z0-9][a-z0-9._-]{0,63}$')
    .nullable()
    .optional(),
  maxConcurrency: z.number().int().min(1).max(100).optional(),
  dailyBudgetUsd: z.number().finite().min(0).max(100_000).optional(),
  repositories: z.array(repoSlugSchema).max(5_000).optional(),
});
export type CreateTenantBody = z.infer<typeof createTenantBodySchema>;

/** Strict request validator for admin `PATCH /v1/tenants/:id` policy updates. */
export const tenantPolicyPatchSchema = z
  .strictObject({
    status: tenantStatusSchema.optional(),
    computeMode: computeModeSchema.optional(),
    managedPool: z
      .string()
      .trim()
      .min(1)
      .max(64)
      .regex(/^[a-z0-9][a-z0-9._-]{0,63}$/, 'must match ^[a-z0-9][a-z0-9._-]{0,63}$')
      .nullable()
      .optional(),
    maxConcurrency: z.number().int().min(1).max(100).optional(),
    dailyBudgetUsd: z.number().finite().min(0).max(100_000).optional(),
  })
  .superRefine((data, ctx) => {
    if (
      data.status === undefined &&
      data.computeMode === undefined &&
      data.managedPool === undefined &&
      data.maxConcurrency === undefined &&
      data.dailyBudgetUsd === undefined
    ) {
      ctx.addIssue({
        code: 'custom',
        message: 'at least one tenant policy field must be provided',
      });
    }
  })
  .transform((parsed) => ({
    ...(parsed.status === undefined ? {} : { status: parsed.status }),
    ...(parsed.computeMode === undefined ? {} : { computeMode: parsed.computeMode }),
    ...(parsed.managedPool === undefined ? {} : { managedPool: parsed.managedPool }),
    ...(parsed.maxConcurrency === undefined ? {} : { maxConcurrency: parsed.maxConcurrency }),
    ...(parsed.dailyBudgetUsd === undefined ? {} : { dailyBudgetUsd: parsed.dailyBudgetUsd }),
  }));
export type UpdateTenantPolicyInput = z.infer<typeof tenantPolicyPatchSchema>;
