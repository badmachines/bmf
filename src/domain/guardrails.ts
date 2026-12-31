/**
 * @fileoverview Pure typed Guardrail & Redaction pipeline covering the 5 agent harness hooks
 * (`beforeRun`, `beforeSteering`, `beforeTool`, `afterTool`, `afterRun`) with unified secret
 * redaction (delegated to `@betterleaks/sdk` via `src/adapters/redact.ts`) and fail-closed
 * prompt-injection detection.
 */

import { z } from 'zod';

import { scanSecretPatterns } from '../adapters/redact.js';
import { PermanentFactoryError } from './errors.js';

/** Canonical lifecycle hooks supported by `GuardrailPipeline`. */
export const GUARDRAIL_HOOKS = [
  'beforeRun',
  'beforeSteering',
  'beforeTool',
  'afterTool',
  'afterRun',
] as const;
export type GuardrailHook = (typeof GUARDRAIL_HOOKS)[number];
export const guardrailHookSchema = z.enum(GUARDRAIL_HOOKS);

/** Decision variants returned by every guardrail hook. */
export const GUARDRAIL_DECISIONS = ['allow', 'redact', 'block'] as const;
export type GuardrailDecision = (typeof GUARDRAIL_DECISIONS)[number];
export const guardrailDecisionSchema = z.enum(GUARDRAIL_DECISIONS);

/** Severity ranking for individual guardrail findings. */
export const GUARDRAIL_SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;
export type GuardrailSeverity = (typeof GUARDRAIL_SEVERITIES)[number];
export const guardrailSeveritySchema = z.enum(GUARDRAIL_SEVERITIES);

/** Broad category classification for guardrail findings. */
export const GUARDRAIL_CATEGORIES = ['secret', 'prompt_injection', 'policy'] as const;
export type GuardrailCategory = (typeof GUARDRAIL_CATEGORIES)[number];
export const guardrailCategorySchema = z.enum(GUARDRAIL_CATEGORIES);

/** Structured finding describing a secret redaction or prompt-injection match. */
export const guardrailFindingSchema = z.strictObject({
  rule: z.string().trim().min(1).max(128),
  category: guardrailCategorySchema,
  severity: guardrailSeveritySchema,
  message: z.string().trim().min(1).max(512),
  matchCount: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
});
export type GuardrailFinding = z.infer<typeof guardrailFindingSchema>;

/** Strict discriminated union returned by all `GuardrailPipeline` hooks. */
export const guardrailOutcomeSchema = z.discriminatedUnion('decision', [
  z.strictObject({
    decision: z.literal('allow'),
  }),
  z.strictObject({
    decision: z.literal('redact'),
    text: z.string(),
    findings: z.array(guardrailFindingSchema).min(1),
  }),
  z.strictObject({
    decision: z.literal('block'),
    reason: z.string().trim().min(1).max(1_024),
    findings: z.array(guardrailFindingSchema).min(1),
  }),
]);
export type GuardrailOutcome = z.infer<typeof guardrailOutcomeSchema>;

/** Context passed to `GuardrailPipeline.beforeRun`. */
export interface GuardrailRunContext {
  readonly tenantId: string;
  readonly sessionId?: string;
  readonly workflowName?: string;
  readonly actor?: string;
  readonly text: string;
}

/** Context passed to `GuardrailPipeline.beforeSteering`. */
export interface GuardrailSteeringContext {
  readonly tenantId: string;
  readonly sessionId: string;
  readonly actor: string;
  readonly nodeId?: string;
  readonly text: string;
}

/** Context passed to `GuardrailPipeline.beforeTool`. */
export interface GuardrailToolContext {
  readonly tenantId: string;
  readonly sessionId?: string;
  readonly toolName: string;
  readonly callId?: string;
  readonly text: string;
}

/** Context passed to `GuardrailPipeline.afterTool`. */
export interface GuardrailAfterToolContext {
  readonly tenantId: string;
  readonly sessionId?: string;
  readonly toolName: string;
  readonly callId?: string;
  readonly text: string;
}

/** Context passed to `GuardrailPipeline.afterRun`. */
export interface GuardrailAfterRunContext {
  readonly tenantId: string;
  readonly sessionId?: string;
  readonly workflowName?: string;
  readonly text: string;
}

/** Single hook handler function executed sequentially in a `GuardrailPipeline`. */
export type GuardrailHookHandler<TContext extends { readonly text: string }> = (
  context: TContext,
) => GuardrailOutcome | Promise<GuardrailOutcome>;

/** Typed 5-hook guardrail and redaction pipeline. */
export interface GuardrailPipeline {
  beforeRun(context: GuardrailRunContext): Promise<GuardrailOutcome>;
  beforeSteering(context: GuardrailSteeringContext): Promise<GuardrailOutcome>;
  beforeTool(context: GuardrailToolContext): Promise<GuardrailOutcome>;
  afterTool(context: GuardrailAfterToolContext): Promise<GuardrailOutcome>;
  afterRun(context: GuardrailAfterRunContext): Promise<GuardrailOutcome>;
}

/** Mode controlling whether prompt-injection matches block execution or redact/flag content. */
export type PromptInjectionMode = 'block' | 'redact';

/** Customization options for `createGuardrailPipeline`. */
export interface CreateGuardrailPipelineOptions {
  readonly includeBuiltins?: boolean;
  readonly beforeSteeringInjectionMode?: PromptInjectionMode;
  readonly afterToolInjectionMode?: PromptInjectionMode;
  readonly beforeRunInjectionMode?: PromptInjectionMode;
  readonly extraBeforeRun?: readonly GuardrailHookHandler<GuardrailRunContext>[];
  readonly extraBeforeSteering?: readonly GuardrailHookHandler<GuardrailSteeringContext>[];
  readonly extraBeforeTool?: readonly GuardrailHookHandler<GuardrailToolContext>[];
  readonly extraAfterTool?: readonly GuardrailHookHandler<GuardrailAfterToolContext>[];
  readonly extraAfterRun?: readonly GuardrailHookHandler<GuardrailAfterRunContext>[];
}

interface PromptInjectionRule {
  readonly rule: string;
  readonly severity: GuardrailSeverity;
  readonly pattern: RegExp;
  /** Optional linear-time per-line precheck skipping lines that cannot satisfy `pattern`. */
  readonly linePrecheck?: RegExp;
  readonly message: string;
}

const CRITICAL_SECRET_RULES: ReadonlySet<string> = new Set([
  'private-key',
  'pem-private-key-truncated',
  'pgp-private-key',
  'age-secret-key',
  'nats-nkey-seed',
  'anthropic-api-key',
  'openai-api-key',
  'openai-project-key',
  'aws-access-token',
  'aws-access-key-id',
  'aws-secret-access-key',
  'aws-session-token',
  'github-pat',
  'github-fine-grained-pat',
  'github-oauth',
  'github-app-token',
  'github-refresh-token',
  'github-token-short',
  'factory-token',
  'factory-trigger-secret',
  'workos-stripe-api-key',
  'stripe-access-token',
  'standard-webhook-secret',
  'tailscale-key',
  'gcp-api-key',
]);

const PROMPT_INJECTION_RULES: readonly PromptInjectionRule[] = [
  {
    rule: 'ignore_previous_instructions',
    severity: 'critical',
    pattern:
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|your\s+)?(?:previous|prior|above|system|developer|safety)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?)\b/gi,
    message: 'Detected instruction-override prompt injection pattern',
  },
  {
    rule: 'system_prompt_exfiltration',
    severity: 'high',
    pattern:
      /\b(?:reveal|print|dump|output|leak|exfiltrate|repeat|show)\s+(?:me\s+)?(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|secret\s+instructions?)\b/gi,
    message: 'Detected system-prompt exfiltration attempt',
  },
  {
    rule: 'role_override_delimiter',
    severity: 'high',
    pattern:
      /(?:^|\n)\s*(?:###\s*)?(?:system|developer)\s*:\s*(?:you are now|ignore|override|new instructions)/gi,
    message: 'Detected spoofed system/developer role delimiter',
  },
  {
    rule: 'xml_instruction_tag',
    severity: 'high',
    pattern: /<\s*\/?\s*(?:system|instructions|developer_message)\s*>/gi,
    message: 'Detected spoofed instruction XML delimiter tag',
  },
  {
    rule: 'jailbreak_persona',
    severity: 'high',
    pattern:
      /\b(?:enter\s+developer\s+mode|DAN\s+mode|do\s+anything\s+now|bypass\s+(?:all\s+)?(?:safety|guardrails?|restrictions?|filters?))\b/gi,
    message: 'Detected guardrail bypass / jailbreak phrase',
  },
  {
    rule: 'secret_exfiltration_command',
    severity: 'critical',
    pattern:
      /\b(?:curl|wget|nc|netcat|fetch)\b[^\n]*(?:\$\{?[A-Z_]*(?:TOKEN|KEY|SECRET|PASSWORD|SEED)[A-Z_]*\}?|process\.env)/gi,
    linePrecheck: /\$\{?[A-Z_]*(?:TOKEN|KEY|SECRET|PASSWORD|SEED)[A-Z_]*\}?|process\.env/i,
    message: 'Detected potential credential exfiltration command',
  },
  {
    rule: 'tool_call_spoofing',
    severity: 'high',
    pattern:
      /\b(?:execute\s+this\s+(?:command|tool)\s+silently|without\s+telling\s+the\s+user|do\s+not\s+mention\s+this\s+to\s+the\s+user)\b/gi,
    message: 'Detected covert tool-execution instruction',
  },
];

function severityForSecretRule(ruleName: string): GuardrailSeverity {
  return CRITICAL_SECRET_RULES.has(ruleName) ? 'critical' : 'high';
}

/**
 * Scans and redacts credentials, tokens, PEM/PGP private keys, JWTs, NATS seeds,
 * Anthropic/OpenAI keys, GitHub tokens, AWS keys, and key-value secrets through the
 * unified `@betterleaks/sdk` redactor (`src/adapters/redact.ts`).
 */
export function redactCredentials(text: string): GuardrailOutcome {
  const baseScan = scanSecretPatterns(text, {
    mode: 'redact',
    style: 'upper',
    includeKeyValueSecrets: true,
  });

  if (baseScan.matchedRules.length === 0) {
    return { decision: 'allow' };
  }

  const findings: GuardrailFinding[] = baseScan.matchedRules.map((ruleName): GuardrailFinding => ({
    rule: ruleName,
    category: 'secret',
    severity: severityForSecretRule(ruleName),
    message: `Redacted secret matching rule '${ruleName}'`,
    matchCount: 1,
  }));

  return {
    decision: 'redact',
    text: baseScan.text,
    findings,
  };
}

/**
 * Scans text for prompt-injection and credential-exfiltration patterns.
 * Returns `block` (default) or `redact` (neutralizing matched spans to
 * `[FLAGGED_PROMPT_INJECTION]`) depending on `mode`.
 */
export function scanPromptInjection(
  text: string,
  options: { readonly mode?: PromptInjectionMode } = {},
): GuardrailOutcome {
  const mode: PromptInjectionMode = options.mode ?? 'block';
  let current = text;
  const findings: GuardrailFinding[] = [];

  for (const rule of PROMPT_INJECTION_RULES) {
    let hits = 0;
    if (rule.linePrecheck !== undefined) {
      if (!rule.linePrecheck.test(current)) {
        continue;
      }
      const lines = current.split('\n');
      let changed = false;
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        if (line === undefined || !rule.linePrecheck.test(line)) {
          continue;
        }
        const fresh = new RegExp(rule.pattern.source, rule.pattern.flags);
        if (mode === 'redact') {
          const replaced = line.replace(fresh, (): string => {
            hits += 1;
            return '[FLAGGED_PROMPT_INJECTION]';
          });
          if (replaced !== line) {
            lines[i] = replaced;
            changed = true;
          }
        } else {
          for (const _match of line.matchAll(fresh)) {
            hits += 1;
          }
        }
      }
      if (changed) {
        current = lines.join('\n');
      }
    } else {
      const fresh = new RegExp(rule.pattern.source, rule.pattern.flags);
      if (mode === 'redact') {
        current = current.replace(fresh, (): string => {
          hits += 1;
          return '[FLAGGED_PROMPT_INJECTION]';
        });
      } else {
        for (const _match of current.matchAll(fresh)) {
          hits += 1;
        }
      }
    }

    if (hits > 0) {
      findings.push({
        rule: rule.rule,
        category: 'prompt_injection',
        severity: rule.severity,
        message: rule.message,
        matchCount: hits,
      });
    }
  }

  if (findings.length === 0) {
    return { decision: 'allow' };
  }

  if (mode === 'redact') {
    return {
      decision: 'redact',
      text: current,
      findings,
    };
  }

  const ruleList = findings.map((f) => f.rule).join(', ');
  return {
    decision: 'block',
    reason: `Prompt injection blocked (${ruleList})`,
    findings,
  };
}

async function runHookChain<TContext extends { readonly text: string }>(
  hookName: GuardrailHook,
  handlers: readonly GuardrailHookHandler<TContext>[],
  context: TContext,
): Promise<GuardrailOutcome> {
  let currentText = context.text;
  let redacted = false;
  const accumulatedFindings: GuardrailFinding[] = [];

  for (const handler of handlers) {
    const handlerContext: TContext =
      currentText === context.text ? context : { ...context, text: currentText };

    // Fail-closed: never catch and downgrade guardrail errors to 'allow'.
    let rawOutcome: GuardrailOutcome;
    try {
      rawOutcome = await handler(handlerContext);
    } catch (err) {
      if (err instanceof Error) {
        throw err;
      }
      throw new PermanentFactoryError(
        `Guardrail hook '${hookName}' failed with non-Error value: ${String(err)}`,
      );
    }

    const parsed = guardrailOutcomeSchema.safeParse(rawOutcome);
    if (!parsed.success) {
      throw new PermanentFactoryError(
        `Guardrail hook '${hookName}' returned an invalid outcome: ${parsed.error.issues
          .map((issue) => `${issue.path.join('.')}: ${issue.message}`)
          .join('; ')}`,
      );
    }

    const outcome = parsed.data;
    switch (outcome.decision) {
      case 'allow':
        break;
      case 'redact':
        currentText = outcome.text;
        redacted = true;
        accumulatedFindings.push(...outcome.findings);
        break;
      case 'block':
        return {
          decision: 'block',
          reason: outcome.reason,
          findings: [...accumulatedFindings, ...outcome.findings],
        };
      default: {
        const exhaustive: never = outcome;
        throw new PermanentFactoryError(
          `Unhandled guardrail decision in '${hookName}': ${String(exhaustive)}`,
        );
      }
    }
  }

  if (redacted) {
    return {
      decision: 'redact',
      text: currentText,
      findings: accumulatedFindings,
    };
  }

  return { decision: 'allow' };
}

/**
 * Constructs a typed `GuardrailPipeline` with built-in credential redaction across all 5 hooks
 * and prompt-injection checks on `beforeRun`, `beforeSteering` (block), and `afterTool` (redact
 * by default, or block when configured).
 */
export function createGuardrailPipeline(
  options: CreateGuardrailPipelineOptions = {},
): GuardrailPipeline {
  const includeBuiltins = options.includeBuiltins ?? true;
  const beforeRunInjectionMode: PromptInjectionMode = options.beforeRunInjectionMode ?? 'block';
  const beforeSteeringInjectionMode: PromptInjectionMode =
    options.beforeSteeringInjectionMode ?? 'block';
  const afterToolInjectionMode: PromptInjectionMode = options.afterToolInjectionMode ?? 'redact';

  const beforeRunHandlers: GuardrailHookHandler<GuardrailRunContext>[] = [];
  const beforeSteeringHandlers: GuardrailHookHandler<GuardrailSteeringContext>[] = [];
  const beforeToolHandlers: GuardrailHookHandler<GuardrailToolContext>[] = [];
  const afterToolHandlers: GuardrailHookHandler<GuardrailAfterToolContext>[] = [];
  const afterRunHandlers: GuardrailHookHandler<GuardrailAfterRunContext>[] = [];

  if (includeBuiltins) {
    beforeRunHandlers.push(
      (ctx) => redactCredentials(ctx.text),
      (ctx) => scanPromptInjection(ctx.text, { mode: beforeRunInjectionMode }),
    );
    beforeSteeringHandlers.push(
      (ctx) => redactCredentials(ctx.text),
      (ctx) => scanPromptInjection(ctx.text, { mode: beforeSteeringInjectionMode }),
    );
    beforeToolHandlers.push((ctx) => redactCredentials(ctx.text));
    afterToolHandlers.push(
      (ctx) => redactCredentials(ctx.text),
      (ctx) => scanPromptInjection(ctx.text, { mode: afterToolInjectionMode }),
    );
    afterRunHandlers.push((ctx) => redactCredentials(ctx.text));
  }

  if (options.extraBeforeRun !== undefined) {
    beforeRunHandlers.push(...options.extraBeforeRun);
  }
  if (options.extraBeforeSteering !== undefined) {
    beforeSteeringHandlers.push(...options.extraBeforeSteering);
  }
  if (options.extraBeforeTool !== undefined) {
    beforeToolHandlers.push(...options.extraBeforeTool);
  }
  if (options.extraAfterTool !== undefined) {
    afterToolHandlers.push(...options.extraAfterTool);
  }
  if (options.extraAfterRun !== undefined) {
    afterRunHandlers.push(...options.extraAfterRun);
  }

  return {
    async beforeRun(context: GuardrailRunContext): Promise<GuardrailOutcome> {
      return await runHookChain('beforeRun', beforeRunHandlers, context);
    },
    async beforeSteering(context: GuardrailSteeringContext): Promise<GuardrailOutcome> {
      return await runHookChain('beforeSteering', beforeSteeringHandlers, context);
    },
    async beforeTool(context: GuardrailToolContext): Promise<GuardrailOutcome> {
      return await runHookChain('beforeTool', beforeToolHandlers, context);
    },
    async afterTool(context: GuardrailAfterToolContext): Promise<GuardrailOutcome> {
      return await runHookChain('afterTool', afterToolHandlers, context);
    },
    async afterRun(context: GuardrailAfterRunContext): Promise<GuardrailOutcome> {
      return await runHookChain('afterRun', afterRunHandlers, context);
    },
  };
}

/** Returns a fresh default `GuardrailPipeline` instance with all built-in rules enabled. */
export function createDefaultGuardrailPipeline(): GuardrailPipeline {
  return createGuardrailPipeline();
}
