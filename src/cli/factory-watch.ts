/**
 * @fileoverview Zero-flag, zero-polling PR/CI SSE waiter domain module for `bmf watch`.
 *
 * Auto-detects the current GitHub repository (`git remote get-url origin`), active PR
 * number and head SHA (`gh pr view --json number,headRefOid,title,url,state`), and
 * authenticated Factory tenant (`/v1/auth/me` or credentials), then sleeps directly on
 * `GET /v1/events/stream` SSE frames using `factory-events.ts` reconnect & framing
 * primitives (zero polling loops).
 */

import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { z } from 'zod';

import { GITHUB_EXTRA_ENV_KEYS, parseJsonWithSchema } from '../adapters/gh-common.js';
import {
  buildScrubbedEnv,
  runProcess,
  type RunProcessOptions,
  type RunProcessResult,
} from '../adapters/process.js';
import { PermanentFactoryError } from '../domain/errors.js';
import type { JsonObject } from '../domain/ingest-schemas.js';
import type { ResolveRepoFromGitCwdOptions } from '../lib/memory-sync-discovery.js';
import type { FactoryAuthOptions } from './factory-auth.js';
import {
  consumeEventsStreamLoop,
  DEFAULT_EVENTS_WAIT_TIMEOUT_SECONDS,
  DEFAULT_RECONNECT_BASE_DELAY_MS,
  DEFAULT_RECONNECT_MAX_DELAY_MS,
  EVENTS_WAIT_TIMEOUT_EXIT_CODE,
  MAX_EVENTS_WAIT_TIMEOUT_SECONDS,
  resolveBmfEventsAuth,
  resolveBmfEventsRepo,
  resolveBmfEventsTenantId,
  validateHeadShaFilter,
  validatePrNumberFilter,
  validateSinceSeqFilter,
  type BmfEventsReconnectInfo,
  type BmfEventsStreamFilters,
  type ReceivedFactoryEvent,
} from './factory-events.js';
import { defaultBmfSleepMs } from './factory-platform.js';

/** Canonical Factory PR/CI event types subscribed to by `bmf watch`. */
export const BMF_WATCH_EVENT_TYPES = [
  'github.check_run.completed',
  'github.pr.reviewed',
  'github.pr.synchronized',
  'github.pr.closed',
  'factory.review.findings',
] as const;

/** Supported `--until` stop condition modes for `bmf watch`. */
export const BMF_WATCH_UNTIL_MODES = [
  'settled',
  'event',
  'failure',
  'review',
  'merged',
] as const;

/** Stop condition mode controlling when `bmf watch` exits. */
export type BmfWatchUntilMode = (typeof BMF_WATCH_UNTIL_MODES)[number];

/** Default timeout in seconds (`1800`s = 30 minutes). */
export const DEFAULT_WATCH_TIMEOUT_SECONDS = DEFAULT_EVENTS_WAIT_TIMEOUT_SECONDS;

/** Maximum allowed timeout in seconds (`86400`s = 24 hours). */
export const MAX_WATCH_TIMEOUT_SECONDS = MAX_EVENTS_WAIT_TIMEOUT_SECONDS;

/** Default quiet settle window in seconds after the last passing check in `--until settled` mode. */
export const DEFAULT_WATCH_SETTLE_SECONDS = 10;

/** Maximum allowed quiet settle window in seconds. */
export const MAX_WATCH_SETTLE_SECONDS = 3_600;

/** Exit code emitted when `--timeout` elapses before reaching the stop condition. */
export const WATCH_TIMEOUT_EXIT_CODE = EVENTS_WAIT_TIMEOUT_EXIT_CODE;

/** Standard POSIX exit code for `SIGINT` interruption (128 + 2). */
export const WATCH_SIGINT_EXIT_CODE = 130;

/** Standard POSIX exit code for `SIGTERM` interruption (128 + 15). */
export const WATCH_SIGTERM_EXIT_CODE = 143;

const GH_PR_VIEW_TIMEOUT_MS = 15_000;

const FAILING_CHECK_CONCLUSIONS: ReadonlySet<string> = new Set([
  'failure',
  'timed_out',
  'cancelled',
  'action_required',
  'startup_failure',
]);

const PASSING_CHECK_CONCLUSIONS: ReadonlySet<string> = new Set([
  'success',
  'neutral',
  'skipped',
]);

const ghPrViewSchema = z.object({
  number: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  headRefOid: z
    .string()
    .trim()
    .regex(/^[0-9a-fA-F]{7,40}$/, 'must be a valid git commit SHA'),
  title: z.string().optional(),
  url: z.string().optional(),
  state: z.string().optional(),
});

/** Active Pull Request metadata returned by `gh pr view`. */
export interface WatchPrInfo {
  readonly number: number;
  readonly headRefOid: string;
  readonly title?: string;
  readonly url?: string;
  readonly state?: string;
}

/** Injectable active PR resolver for deterministic unit tests. */
export type WatchPrResolver = (params: {
  readonly cwd: string;
  readonly repo: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly signal?: AbortSignal;
}) => Promise<WatchPrInfo>;

/** Injectable subprocess runner for testing `resolvePrFromGhCli`. */
export type WatchProcessRunner = (options: RunProcessOptions) => Promise<RunProcessResult>;

/** Machine-readable reason explaining why `bmf watch` exited. */
export type BmfWatchStopReason =
  | 'check_passed'
  | 'check_failed'
  | 'checks_settled'
  | 'checks_settled_with_failures'
  | 'pr_approved'
  | 'pr_reviewed'
  | 'changes_requested'
  | 'review_findings'
  | 'review_findings_blocking'
  | 'pr_merged'
  | 'pr_closed'
  | 'pr_closed_unmerged'
  | 'pr_synchronized'
  | 'timeout'
  | 'interrupted';

/** Latest observed status of a single check run on the watched head SHA. */
export interface WatchCheckSummary {
  readonly name: string;
  readonly conclusion: string;
  readonly passed: boolean;
  readonly failed: boolean;
  readonly headSha?: string;
  readonly seq?: number;
  readonly occurredAt?: string;
}

/** Resolved watch target passed to `onResolved` right before opening the SSE stream. */
export interface WatchResolvedTarget {
  readonly serverUrl: string;
  readonly tenantId: string;
  readonly repo: string;
  readonly prNumber: number;
  readonly headSha?: string;
  readonly prTitle?: string;
  readonly prUrl?: string;
  readonly prState?: string;
  readonly until: BmfWatchUntilMode;
}

/** Classified representation of a single watched Factory event. */
export type WatchEventDetails =
  | {
      readonly kind: 'check_run';
      readonly name: string;
      readonly conclusion: string;
      readonly passed: boolean;
      readonly failed: boolean;
      readonly headSha?: string;
    }
  | {
      readonly kind: 'pr_reviewed';
      readonly reviewState: string;
      readonly reviewerLogin: string;
      readonly bodySummary?: string;
      readonly approved: boolean;
      readonly changesRequested: boolean;
    }
  | {
      readonly kind: 'review_findings';
      readonly reviewer: string;
      readonly conclusion: string;
      readonly findingCount: number;
      readonly blockingCount: number;
      readonly summary?: string;
      readonly approved: boolean;
      readonly blocking: boolean;
    }
  | {
      readonly kind: 'pr_synchronized';
      readonly headSha?: string;
      readonly beforeSha?: string;
      readonly actor?: string;
    }
  | {
      readonly kind: 'pr_closed';
      readonly merged: boolean;
      readonly actor?: string;
    }
  | {
      readonly kind: 'other';
      readonly eventType: string;
    };

/** Options controlling `runBmfWatch`. */
export interface BmfWatchOptions extends FactoryAuthOptions {
  readonly tenant?: string;
  readonly repo?: string;
  readonly prNumber?: number;
  readonly headSha?: string;
  readonly until?: BmfWatchUntilMode;
  readonly settleSeconds?: number;
  readonly failFast?: boolean;
  readonly sinceSeq?: number;
  readonly timeoutSeconds?: number;
  readonly token?: string;
  readonly cwd?: string;
  readonly execGit?: ResolveRepoFromGitCwdOptions['execGit'];
  readonly resolvePr?: WatchPrResolver;
  readonly processRunner?: WatchProcessRunner;
  readonly reconnectBaseDelayMs?: number;
  readonly reconnectMaxDelayMs?: number;
  readonly random?: () => number;
  readonly installSignalHandlers?: boolean;
  readonly onResolved?: (target: WatchResolvedTarget) => void;
  readonly onEvent?: (event: ReceivedFactoryEvent, details: WatchEventDetails) => void;
  readonly onReconnect?: (info: BmfEventsReconnectInfo) => void;
}

/** Structured result returned by `runBmfWatch`. */
export interface BmfWatchResult {
  readonly ok: boolean;
  readonly exitCode: number;
  readonly reason: BmfWatchStopReason;
  readonly timedOut: boolean;
  readonly interrupted: boolean;
  readonly until: BmfWatchUntilMode;
  readonly serverUrl: string;
  readonly tenantId: string;
  readonly repo: string;
  readonly prNumber: number;
  readonly headSha?: string;
  readonly prTitle?: string;
  readonly prUrl?: string;
  readonly lastSeq: number | null;
  readonly eventCount: number;
  readonly triggerEvent?: ReceivedFactoryEvent;
  readonly checks: readonly WatchCheckSummary[];
  readonly events: readonly ReceivedFactoryEvent[];
  readonly summary: string;
  readonly timeoutSeconds?: number;
}

function readOptionalString(obj: JsonObject, key: string): string | undefined {
  const value = obj[key];
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function readOptionalNonNegativeInt(obj: JsonObject, key: string): number | undefined {
  const value = obj[key];
  if (typeof value !== 'number') {
    return undefined;
  }
  return Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

function shaMatches(candidate: string, expected: string): boolean {
  const left = candidate.trim().toLowerCase();
  const right = expected.trim().toLowerCase();
  if (left.length === 0 || right.length === 0) {
    return false;
  }
  return left.startsWith(right) || right.startsWith(left);
}

function shortSha(sha: string | undefined): string {
  return sha === undefined ? '' : sha.slice(0, 7);
}

/**
 * Auto-detects the active pull request for the current Git branch via
 * `gh pr view --json number,headRefOid,title,url,state`.
 * Fails fast with an actionable `PermanentFactoryError` when no PR exists.
 */
export async function resolvePrFromGhCli(params: {
  readonly cwd: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly signal?: AbortSignal;
  readonly runner?: WatchProcessRunner;
}): Promise<WatchPrInfo> {
  const sourceEnv = params.env ?? process.env;
  const runner: WatchProcessRunner = params.runner ?? runProcess;
  const env = buildScrubbedEnv(sourceEnv, GITHUB_EXTRA_ENV_KEYS, {
    GIT_TERMINAL_PROMPT: '0',
  });

  let result: RunProcessResult;
  try {
    result = await runner({
      bin: 'gh',
      argv: ['pr', 'view', '--json', 'number,headRefOid,title,url,state'],
      cwd: params.cwd,
      env,
      timeoutMs: GH_PR_VIEW_TIMEOUT_MS,
      ...(params.signal === undefined ? {} : { signal: params.signal }),
    });
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new PermanentFactoryError(
      `Failed to auto-detect active PR via 'gh pr view': ${detail}. Pass '--pr <number>' explicitly or ensure GitHub CLI ('gh') is installed.`,
      { cause: err },
    );
  }

  if (result.exitCode !== 0 || result.exitSignal !== null) {
    const combined = `${result.stderr}\n${result.stdout}`.trim();
    if (/no pull requests found|could not resolve to a pullrequest/i.test(combined)) {
      throw new PermanentFactoryError(
        "No active pull request found for the current branch. Open a PR first (e.g. 'gh pr create') or pass '--pr <number>' explicitly.",
      );
    }
    const detail = combined.length > 0 ? combined.slice(0, 300) : `exit code ${String(result.exitCode)}`;
    throw new PermanentFactoryError(
      `Failed to auto-detect active PR via 'gh pr view': ${detail}. Pass '--pr <number>' explicitly or check 'gh auth status'.`,
    );
  }

  const parsed = parseJsonWithSchema(result.stdout, ghPrViewSchema, 'gh pr view JSON output');
  const title = parsed.title?.trim();
  const url = parsed.url?.trim();
  const state = parsed.state?.trim();

  return {
    number: parsed.number,
    headRefOid: parsed.headRefOid.toLowerCase(),
    ...(title === undefined || title.length === 0 ? {} : { title }),
    ...(url === undefined || url.length === 0 ? {} : { url }),
    ...(state === undefined || state.length === 0 ? {} : { state }),
  };
}

/** Extracts strongly typed PR/CI fields from a received Factory SSE event. */
export function classifyWatchEvent(event: ReceivedFactoryEvent): WatchEventDetails {
  const payload = event.event;

  switch (event.type) {
    case 'github.check_run.completed': {
      const name =
        readOptionalString(payload, 'name') ??
        readOptionalString(payload, 'checkName') ??
        'check';
      const conclusion = (readOptionalString(payload, 'conclusion') ?? 'unknown').toLowerCase();
      const failed = FAILING_CHECK_CONCLUSIONS.has(conclusion);
      const passed = PASSING_CHECK_CONCLUSIONS.has(conclusion);
      return {
        kind: 'check_run',
        name,
        conclusion,
        passed,
        failed,
        ...(event.headSha === undefined ? {} : { headSha: event.headSha }),
      };
    }
    case 'github.pr.reviewed': {
      const reviewState = (readOptionalString(payload, 'reviewState') ?? 'commented').toLowerCase();
      const reviewerLogin = readOptionalString(payload, 'reviewerLogin') ?? 'reviewer';
      const bodySummary = readOptionalString(payload, 'bodySummary');
      return {
        kind: 'pr_reviewed',
        reviewState,
        reviewerLogin,
        ...(bodySummary === undefined ? {} : { bodySummary }),
        approved: reviewState === 'approved',
        changesRequested: reviewState === 'changes_requested',
      };
    }
    case 'factory.review.findings': {
      const reviewer = readOptionalString(payload, 'reviewer') ?? 'factory-review';
      const conclusion = (readOptionalString(payload, 'conclusion') ?? 'commented').toLowerCase();
      const findingCount = readOptionalNonNegativeInt(payload, 'findingCount') ?? 0;
      const blockingCount = readOptionalNonNegativeInt(payload, 'blockingCount') ?? 0;
      const summary = readOptionalString(payload, 'summary');
      const blocking = conclusion === 'changes_requested' || blockingCount > 0;
      const approved = conclusion === 'approved' && !blocking;
      return {
        kind: 'review_findings',
        reviewer,
        conclusion,
        findingCount,
        blockingCount,
        ...(summary === undefined ? {} : { summary }),
        approved,
        blocking,
      };
    }
    case 'github.pr.synchronized': {
      const beforeSha = readOptionalString(payload, 'beforeSha');
      const actor = readOptionalString(payload, 'actor');
      return {
        kind: 'pr_synchronized',
        ...(event.headSha === undefined ? {} : { headSha: event.headSha }),
        ...(beforeSha === undefined ? {} : { beforeSha }),
        ...(actor === undefined ? {} : { actor }),
      };
    }
    case 'github.pr.closed': {
      const merged = payload['merged'] === true;
      const actor = readOptionalString(payload, 'actor');
      return {
        kind: 'pr_closed',
        merged,
        ...(actor === undefined ? {} : { actor }),
      };
    }
    default:
      return {
        kind: 'other',
        eventType: event.type,
      };
  }
}

interface StopDecision {
  readonly exitCode: number;
  readonly reason: BmfWatchStopReason;
  readonly summary: string;
  readonly triggerEvent: ReceivedFactoryEvent;
}

function formatPrRef(repo: string, prNumber: number): string {
  return `${repo}#${prNumber}`;
}

function evaluateEventStopDecision(params: {
  readonly until: BmfWatchUntilMode;
  readonly failFast: boolean;
  readonly repo: string;
  readonly prNumber: number;
  readonly event: ReceivedFactoryEvent;
  readonly details: WatchEventDetails;
  readonly hasPriorFailure: boolean;
  readonly settleMs: number;
}): {
  readonly decision?: StopDecision;
  readonly armSettleTimer?: boolean;
  readonly clearSettleTimer?: boolean;
} {
  const prRef = formatPrRef(params.repo, params.prNumber);
  const { until, failFast, event, details } = params;

  switch (details.kind) {
    case 'check_run': {
      if (until === 'merged' || until === 'review') {
        return {};
      }
      if (until === 'failure') {
        if (details.failed) {
          return {
            decision: {
              exitCode: 1,
              reason: 'check_failed',
              summary: `Check '${details.name}' failed (${details.conclusion}) on ${prRef}`,
              triggerEvent: event,
            },
          };
        }
        return {};
      }
      if (until === 'event') {
        if (details.failed) {
          return {
            decision: {
              exitCode: failFast ? 1 : 0,
              reason: 'check_failed',
              summary: `Check '${details.name}' failed (${details.conclusion}) on ${prRef}`,
              triggerEvent: event,
            },
          };
        }
        return {
          decision: {
            exitCode: 0,
            reason: 'check_passed',
            summary: `Check '${details.name}' completed (${details.conclusion}) on ${prRef}`,
            triggerEvent: event,
          },
        };
      }
      // until === 'settled'
      if (details.failed) {
        if (failFast) {
          return {
            clearSettleTimer: true,
            decision: {
              exitCode: 1,
              reason: 'check_failed',
              summary: `Check '${details.name}' failed (${details.conclusion}) on ${prRef}`,
              triggerEvent: event,
            },
          };
        }
        if (params.settleMs === 0) {
          return {
            decision: {
              exitCode: 1,
              reason: 'checks_settled_with_failures',
              summary: `Check '${details.name}' failed (${details.conclusion}) on ${prRef}`,
              triggerEvent: event,
            },
          };
        }
        return { armSettleTimer: true };
      }
      if (params.settleMs === 0) {
        return {
          decision: {
            exitCode: params.hasPriorFailure ? 1 : 0,
            reason: params.hasPriorFailure ? 'checks_settled_with_failures' : 'checks_settled',
            summary: params.hasPriorFailure
              ? `Checks settled with failure(s) on ${prRef}`
              : `Check '${details.name}' passed (${details.conclusion}) on ${prRef}`,
            triggerEvent: event,
          },
        };
      }
      return { armSettleTimer: true };
    }

    case 'pr_reviewed': {
      if (until === 'merged') {
        return {};
      }
      if (until === 'failure') {
        if (details.changesRequested) {
          return {
            decision: {
              exitCode: 1,
              reason: 'changes_requested',
              summary: `Changes requested by @${details.reviewerLogin} on ${prRef}`,
              triggerEvent: event,
            },
          };
        }
        return {};
      }
      if (until === 'event' || until === 'review') {
        if (details.changesRequested) {
          return {
            decision: {
              exitCode: failFast ? 1 : 0,
              reason: 'changes_requested',
              summary: `Changes requested by @${details.reviewerLogin} on ${prRef}`,
              triggerEvent: event,
            },
          };
        }
        if (details.approved) {
          return {
            decision: {
              exitCode: 0,
              reason: 'pr_approved',
              summary: `PR approved by @${details.reviewerLogin} on ${prRef}`,
              triggerEvent: event,
            },
          };
        }
        return {
          decision: {
            exitCode: 0,
            reason: 'pr_reviewed',
            summary: `PR review (${details.reviewState}) by @${details.reviewerLogin} on ${prRef}`,
            triggerEvent: event,
          },
        };
      }
      // until === 'settled'
      if (details.changesRequested) {
        if (failFast) {
          return {
            clearSettleTimer: true,
            decision: {
              exitCode: 1,
              reason: 'changes_requested',
              summary: `Changes requested by @${details.reviewerLogin} on ${prRef}`,
              triggerEvent: event,
            },
          };
        }
        return {};
      }
      if (details.approved) {
        return {
          clearSettleTimer: true,
          decision: {
            exitCode: params.hasPriorFailure ? 1 : 0,
            reason: params.hasPriorFailure ? 'checks_settled_with_failures' : 'pr_approved',
            summary: params.hasPriorFailure
              ? `PR approved by @${details.reviewerLogin} on ${prRef}, but earlier check(s) failed`
              : `PR approved by @${details.reviewerLogin} on ${prRef}`,
            triggerEvent: event,
          },
        };
      }
      return {};
    }

    case 'review_findings': {
      if (until === 'merged') {
        return {};
      }
      if (until === 'failure') {
        if (details.blocking) {
          return {
            decision: {
              exitCode: 1,
              reason: 'review_findings_blocking',
              summary: `Factory review (${details.reviewer}) reported ${details.blockingCount} blocking finding(s) on ${prRef}`,
              triggerEvent: event,
            },
          };
        }
        return {};
      }
      if (until === 'event' || until === 'review') {
        if (details.blocking) {
          return {
            decision: {
              exitCode: failFast ? 1 : 0,
              reason: 'review_findings_blocking',
              summary: `Factory review (${details.reviewer}) reported ${details.blockingCount} blocking finding(s) on ${prRef}`,
              triggerEvent: event,
            },
          };
        }
        if (details.approved) {
          return {
            decision: {
              exitCode: 0,
              reason: 'pr_approved',
              summary: `Factory review (${details.reviewer}) approved ${prRef}`,
              triggerEvent: event,
            },
          };
        }
        return {
          decision: {
            exitCode: 0,
            reason: 'review_findings',
            summary: `Factory review (${details.reviewer}) posted ${details.findingCount} finding(s) on ${prRef}`,
            triggerEvent: event,
          },
        };
      }
      // until === 'settled'
      if (details.blocking) {
        if (failFast) {
          return {
            clearSettleTimer: true,
            decision: {
              exitCode: 1,
              reason: 'review_findings_blocking',
              summary: `Factory review (${details.reviewer}) reported ${details.blockingCount} blocking finding(s) on ${prRef}`,
              triggerEvent: event,
            },
          };
        }
        return {};
      }
      if (details.approved) {
        return {
          clearSettleTimer: true,
          decision: {
            exitCode: params.hasPriorFailure ? 1 : 0,
            reason: params.hasPriorFailure ? 'checks_settled_with_failures' : 'pr_approved',
            summary: params.hasPriorFailure
              ? `Factory review approved ${prRef}, but earlier check(s) failed`
              : `Factory review (${details.reviewer}) approved ${prRef}`,
            triggerEvent: event,
          },
        };
      }
      return {};
    }

    case 'pr_synchronized': {
      if (until === 'event') {
        const shaLabel = details.headSha === undefined ? '' : ` to ${shortSha(details.headSha)}`;
        return {
          decision: {
            exitCode: 0,
            reason: 'pr_synchronized',
            summary: `PR ${prRef} synchronized${shaLabel}`,
            triggerEvent: event,
          },
        };
      }
      return { clearSettleTimer: true };
    }

    case 'pr_closed': {
      const actorPart = details.actor === undefined ? '' : ` by @${details.actor}`;
      if (details.merged) {
        return {
          clearSettleTimer: true,
          decision: {
            exitCode: 0,
            reason: 'pr_merged',
            summary: `PR ${prRef} merged${actorPart}`,
            triggerEvent: event,
          },
        };
      }
      if (until === 'merged') {
        return {
          clearSettleTimer: true,
          decision: {
            exitCode: 1,
            reason: 'pr_closed_unmerged',
            summary: `PR ${prRef} closed without merging${actorPart}`,
            triggerEvent: event,
          },
        };
      }
      return {
        clearSettleTimer: true,
        decision: {
          exitCode: 0,
          reason: 'pr_closed',
          summary: `PR ${prRef} closed${actorPart}`,
          triggerEvent: event,
        },
      };
    }

    case 'other': {
      if (until === 'event') {
        return {
          decision: {
            exitCode: 0,
            reason: 'check_passed',
            summary: `Received ${details.eventType} on ${prRef}`,
            triggerEvent: event,
          },
        };
      }
      return {};
    }

    default: {
      const unreachable: never = details;
      throw new PermanentFactoryError(`Unhandled watch event kind: ${String(unreachable)}`);
    }
  }
}

/**
 * Watches the current branch's active PR (or an explicit `--repo`/`--pr`/`--sha`) over
 * `GET /v1/events/stream` SSE with zero polling, exiting cleanly on the requested
 * `--until` condition, timeout (`124`), or `SIGINT`/`SIGTERM`.
 */
export async function runBmfWatch(
  options: BmfWatchOptions = {},
): Promise<BmfWatchResult> {
  const until: BmfWatchUntilMode = options.until ?? 'settled';
  const failFast = options.failFast ?? true;

  const timeoutSeconds = options.timeoutSeconds ?? DEFAULT_WATCH_TIMEOUT_SECONDS;
  if (
    !Number.isFinite(timeoutSeconds) ||
    timeoutSeconds < 0 ||
    timeoutSeconds > MAX_WATCH_TIMEOUT_SECONDS
  ) {
    throw new PermanentFactoryError(
      `Invalid '--timeout' value '${String(timeoutSeconds)}': expected number between 0 and ${MAX_WATCH_TIMEOUT_SECONDS}`,
    );
  }

  const settleSeconds = options.settleSeconds ?? DEFAULT_WATCH_SETTLE_SECONDS;
  if (
    !Number.isFinite(settleSeconds) ||
    settleSeconds < 0 ||
    settleSeconds > MAX_WATCH_SETTLE_SECONDS
  ) {
    throw new PermanentFactoryError(
      `Invalid '--settle-seconds' value '${String(settleSeconds)}': expected number between 0 and ${MAX_WATCH_SETTLE_SECONDS}`,
    );
  }

  const explicitPrNumber =
    options.prNumber === undefined ? undefined : validatePrNumberFilter(options.prNumber);
  const explicitHeadSha =
    options.headSha === undefined ? undefined : validateHeadShaFilter(options.headSha);
  const sinceSeq =
    options.sinceSeq === undefined ? undefined : validateSinceSeqFilter(options.sinceSeq);

  const cwd = options.cwd ?? process.cwd();
  const env = options.env ?? process.env;
  const fetchFn: FetchLike = options.fetchFn ?? fetch;

  const repo = await resolveBmfEventsRepo({
    ...(options.repo === undefined ? { currentRepo: true } : { repo: options.repo }),
    cwd,
    ...(options.execGit === undefined ? {} : { execGit: options.execGit }),
  });
  if (repo === undefined) {
    throw new PermanentFactoryError(
      "Unable to determine GitHub repository. Run inside a GitHub clone or pass '--repo owner/repo'.",
    );
  }

  let prNumber: number;
  let activeHeadSha: string | undefined = explicitHeadSha;
  let prTitle: string | undefined;
  let prUrl: string | undefined;
  let prState: string | undefined;

  if (explicitPrNumber !== undefined) {
    prNumber = explicitPrNumber;
  } else {
    const prInfo =
      options.resolvePr !== undefined
        ? await options.resolvePr({
            cwd,
            repo,
            env,
            ...(options.signal === undefined ? {} : { signal: options.signal }),
          })
        : await resolvePrFromGhCli({
            cwd,
            env,
            ...(options.signal === undefined ? {} : { signal: options.signal }),
            ...(options.processRunner === undefined ? {} : { runner: options.processRunner }),
          });
    prNumber = validatePrNumberFilter(prInfo.number);
    activeHeadSha = explicitHeadSha ?? validateHeadShaFilter(prInfo.headRefOid);
    prTitle = prInfo.title;
    prUrl = prInfo.url;
    prState = prInfo.state;
  }

  const auth = await resolveBmfEventsAuth(options);
  const tenantId = await resolveBmfEventsTenantId({
    ...(options.tenant === undefined ? {} : { explicitTenant: options.tenant }),
    repo,
    env,
    serverUrl: auth.serverUrl,
    accessToken: auth.accessToken,
    fetchFn,
    ...(options.signal === undefined ? {} : { signal: options.signal }),
  });

  options.onResolved?.({
    serverUrl: auth.serverUrl,
    tenantId,
    repo,
    prNumber,
    ...(activeHeadSha === undefined ? {} : { headSha: activeHeadSha }),
    ...(prTitle === undefined ? {} : { prTitle }),
    ...(prUrl === undefined ? {} : { prUrl }),
    ...(prState === undefined ? {} : { prState }),
    until,
  });

  // Only pass headSha on the SSE query string when explicitly pinned via --sha;
  // when watching an auto-detected PR lifecycle, keep server filtering at PR scope
  // so github.pr.synchronized (new SHA) and reviews without headSha are never dropped,
  // while filtering stale check runs client-side against activeHeadSha.
  const filters: BmfEventsStreamFilters = {
    tenantId,
    repo,
    prNumber,
    types: BMF_WATCH_EVENT_TYPES,
    ...(sinceSeq === undefined ? {} : { sinceSeq }),
    ...(explicitHeadSha === undefined ? {} : { headSha: explicitHeadSha }),
  };

  const nowMs = options.nowMs ?? ((): number => Date.now());
  const sleepMs = options.sleepMs ?? defaultBmfSleepMs;
  const random = options.random ?? ((): number => Math.random());
  const reconnectBaseDelayMs = Math.max(
    1,
    Math.trunc(options.reconnectBaseDelayMs ?? DEFAULT_RECONNECT_BASE_DELAY_MS),
  );
  const reconnectMaxDelayMs = Math.max(
    reconnectBaseDelayMs,
    Math.trunc(options.reconnectMaxDelayMs ?? DEFAULT_RECONNECT_MAX_DELAY_MS),
  );

  const timeoutController = new AbortController();
  const settleController = new AbortController();
  const shutdownController = new AbortController();

  let timedOutByTimer = false;
  let settledByTimer = false;
  let interruptedSignal: 'SIGINT' | 'SIGTERM' | undefined;

  const timeoutMs = timeoutSeconds > 0 ? Math.max(1, Math.round(timeoutSeconds * 1_000)) : 0;
  const settleMs = settleSeconds > 0 ? Math.max(1, Math.round(settleSeconds * 1_000)) : 0;
  const deadlineMs = timeoutMs > 0 ? nowMs() + timeoutMs : undefined;

  let timeoutTimer: ReturnType<typeof setTimeout> | undefined;
  if (timeoutMs > 0) {
    timeoutTimer = setTimeout((): void => {
      timedOutByTimer = true;
      timeoutController.abort(new Error(`Timed out after ${timeoutSeconds}s`));
    }, timeoutMs);
  }

  let settleTimer: ReturnType<typeof setTimeout> | undefined;
  const clearSettleTimer = (): void => {
    if (settleTimer !== undefined) {
      clearTimeout(settleTimer);
      settleTimer = undefined;
    }
  };
  const armSettleTimer = (): void => {
    clearSettleTimer();
    settleTimer = setTimeout((): void => {
      settledByTimer = true;
      settleController.abort(new Error(`Checks settled after ${settleSeconds}s quiet window`));
    }, settleMs);
  };

  const installSignalHandlers = options.installSignalHandlers ?? true;
  const onSigint = (): void => {
    interruptedSignal = 'SIGINT';
    shutdownController.abort(new Error('Interrupted by SIGINT'));
  };
  const onSigterm = (): void => {
    interruptedSignal = 'SIGTERM';
    shutdownController.abort(new Error('Interrupted by SIGTERM'));
  };
  if (installSignalHandlers) {
    process.on('SIGINT', onSigint);
    process.on('SIGTERM', onSigterm);
  }

  const combinedSignals: AbortSignal[] = [
    timeoutController.signal,
    settleController.signal,
    shutdownController.signal,
  ];
  if (options.signal !== undefined) {
    combinedSignals.push(options.signal);
  }
  const effectiveSignal = AbortSignal.any(combinedSignals);

  const checksByName = new Map<string, WatchCheckSummary>();
  const events: ReceivedFactoryEvent[] = [];
  let negativeReviewSeen = false;
  let stopDecision: StopDecision | undefined;

  const hasCurrentFailure = (): boolean => {
    if (negativeReviewSeen) {
      return true;
    }
    for (const check of checksByName.values()) {
      if (check.failed) {
        return true;
      }
    }
    return false;
  };

  const buildChecksList = (): WatchCheckSummary[] =>
    [...checksByName.values()].toSorted((a, b): number => a.name.localeCompare(b.name));

  try {
    const outcome = await consumeEventsStreamLoop({
      serverUrl: auth.serverUrl,
      accessToken: auth.accessToken,
      filters,
      fetchFn,
      nowMs,
      sleepMs,
      random,
      reconnectBaseDelayMs,
      reconnectMaxDelayMs,
      ...(deadlineMs === undefined ? {} : { deadlineMs }),
      signal: effectiveSignal,
      isTimeoutAborted: (): boolean => timedOutByTimer || timeoutController.signal.aborted,
      ...(options.onReconnect === undefined ? {} : { onReconnect: options.onReconnect }),
      onEvent: async (event): Promise<'continue' | 'stop'> => {
        const details = classifyWatchEvent(event);

        // Ignore check runs belonging to an older commit SHA.
        if (
          details.kind === 'check_run' &&
          activeHeadSha !== undefined &&
          details.headSha !== undefined &&
          !shaMatches(details.headSha, activeHeadSha)
        ) {
          return 'continue';
        }

        events.push(event);

        if (details.kind === 'pr_synchronized') {
          if (details.headSha !== undefined) {
            activeHeadSha = details.headSha.toLowerCase();
          }
          checksByName.clear();
          negativeReviewSeen = false;
        } else if (details.kind === 'check_run') {
          checksByName.set(details.name, {
            name: details.name,
            conclusion: details.conclusion,
            passed: details.passed,
            failed: details.failed,
            ...(details.headSha === undefined ? {} : { headSha: details.headSha }),
            ...(event.seq === undefined ? {} : { seq: event.seq }),
            ...(event.occurredAt === undefined ? {} : { occurredAt: event.occurredAt }),
          });
        } else if (details.kind === 'pr_reviewed' && details.changesRequested) {
          negativeReviewSeen = true;
        } else if (details.kind === 'review_findings' && details.blocking) {
          negativeReviewSeen = true;
        }

        options.onEvent?.(event, details);

        const evaluated = evaluateEventStopDecision({
          until,
          failFast,
          repo,
          prNumber,
          event,
          details,
          hasPriorFailure: hasCurrentFailure(),
          settleMs,
        });

        if (evaluated.clearSettleTimer === true) {
          clearSettleTimer();
        }
        if (evaluated.armSettleTimer === true) {
          armSettleTimer();
        }
        if (evaluated.decision !== undefined) {
          stopDecision = evaluated.decision;
          clearSettleTimer();
          return 'stop';
        }
        return 'continue';
      },
    });

    const checks = buildChecksList();
    const baseResult = {
      until,
      serverUrl: auth.serverUrl,
      tenantId,
      repo,
      prNumber,
      ...(activeHeadSha === undefined ? {} : { headSha: activeHeadSha }),
      ...(prTitle === undefined ? {} : { prTitle }),
      ...(prUrl === undefined ? {} : { prUrl }),
      lastSeq: outcome.lastSeenSeq,
      eventCount: events.length,
      checks,
      events,
    };

    if (stopDecision !== undefined) {
      return {
        ...baseResult,
        ok: stopDecision.exitCode === 0,
        exitCode: stopDecision.exitCode,
        reason: stopDecision.reason,
        timedOut: false,
        interrupted: false,
        triggerEvent: stopDecision.triggerEvent,
        summary: stopDecision.summary,
      };
    }

    if (settledByTimer) {
      const failedCount = checks.filter((c): boolean => c.failed).length;
      const failed = hasCurrentFailure();
      const prRef = formatPrRef(repo, prNumber);
      const summary = failed
        ? `${failedCount > 0 ? `${failedCount} check(s) failed` : 'Review requested changes'} during settle window on ${prRef}`
        : `${checks.length} check(s) settled passing on ${prRef}`;
      return {
        ...baseResult,
        ok: !failed,
        exitCode: failed ? 1 : 0,
        reason: failed ? 'checks_settled_with_failures' : 'checks_settled',
        timedOut: false,
        interrupted: false,
        summary,
      };
    }

    if (outcome.stoppedByTimeout) {
      const prRef = formatPrRef(repo, prNumber);
      return {
        ...baseResult,
        ok: false,
        exitCode: WATCH_TIMEOUT_EXIT_CODE,
        reason: 'timeout',
        timedOut: true,
        interrupted: false,
        timeoutSeconds,
        summary: `Timed out after ${timeoutSeconds}s watching ${prRef} (until=${until}, observed ${events.length} event(s))`,
      };
    }

    const interruptCode =
      interruptedSignal === 'SIGTERM' ? WATCH_SIGTERM_EXIT_CODE : WATCH_SIGINT_EXIT_CODE;
    const prRef = formatPrRef(repo, prNumber);
    return {
      ...baseResult,
      ok: false,
      exitCode: interruptCode,
      reason: 'interrupted',
      timedOut: false,
      interrupted: true,
      summary: `Interrupted while watching ${prRef} (${interruptedSignal ?? 'signal'})`,
    };
  } finally {
    if (timeoutTimer !== undefined) {
      clearTimeout(timeoutTimer);
    }
    clearSettleTimer();
    if (installSignalHandlers) {
      process.off('SIGINT', onSigint);
      process.off('SIGTERM', onSigterm);
    }
  }
}
