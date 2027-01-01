#!/usr/bin/env node
/**
 * @fileoverview Declarative `effect/cli` entrypoint for the `bmf` CLI v2.
 *
 * Clean 10-command surface grouped into Ship (`review`, `push`, `watch`),
 * Plan & Memory (`tasks`, `memory`), and Setup & Ops (`auth`, `connect`,
 * `doctor`, `update`, `platform`).
 */

import fsSync from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import type * as clack from '@clack/prompts';
import { Argument, Command, Flag } from 'effect/cli';

import { isEmbeddedBetterleaksAddonRegistered } from '../adapters/betterleaks-native.js';
import { GithubChangeOpsAdapter } from '../adapters/github-change-ops.js';
import { createGhGraphqlTransport, GithubWorkGraphAdapter } from '../adapters/github-work-graph.js';
import { TRANSCRIPT_FORMATS, type TranscriptFormat } from '../adapters/session-harvester.js';
import {
  extractCliErrorType,
  resolveCliCommandName,
  runWithCliTelemetry,
} from '../observability/cli-telemetry.js';
import { BMF_PACKAGE_VERSION } from '../version.js';
import type { ChangeReviewHostPort } from '../domain/change-ops.js';
import { PermanentFactoryError } from '../domain/errors.js';
import { MEMORY_FACT_KINDS, type MemoryFactKind } from '../domain/memory-schemas.js';
import { MAX_INNER_REVIEW_ROUNDS, type ReviewerAdapter } from '../domain/prepush-review.js';
import type { WorkGraphPort } from '../domain/work-graph.js';
import {
  PLATFORM_OPERATION_STATUSES,
  type PlatformOperationStatus,
} from '../contracts/operations.js';
import {
  parseHttpMcpAgent,
  runMemoryInit,
  type McpInstallerAdapter,
  type MemoryInitClientSelection,
} from '../lib/memory-init.js';
import {
  createBmfUi,
  formatDisplayHost,
  formatEventsListenLine,
  formatProgressFileLabel,
  formatWatchEventLine,
  inferNextBmfCommand,
  renderBmfError,
  renderBrowserAuthCard,
  renderConnectSummary,
  renderDeviceAuthCard,
  renderDoctorCard,
  renderEventsWaitSummary,
  renderIngestPreview,
  renderIngestSummary,
  renderMemoryResetPreview,
  renderMemoryResetSummary,
  renderMemorySearchResults,
  renderPlatformHealthCard,
  renderPlatformOperationDetail,
  renderPlatformOpsTable,
  renderPlatformQueuesCard,
  renderPushSummaryCard,
  renderReviewFindingsCard,
  renderReviewRunCard,
  renderReviewStatusCard,
  renderReviewSubmitCard,
  renderTasksActionCard,
  renderTasksBacklogCard,
  renderTasksCreatedCard,
  renderTasksDispatchCard,
  renderTasksLinkedCard,
  renderTasksReport,
  renderUpdateSummary,
  renderWatchSummary,
  renderWhoamiCard,
  type BmfUi,
} from './bmf-ui.js';
import {
  runReviewFindingsMode,
  type ChangeReviewHostPortResolver,
} from './change-ops-cli.js';
import {
  boundedIntFlag,
  effectFromAsync,
  jsonFlag,
  nonEmptyStringFlag,
  optionToUndefined,
  runEffectCli,
  scrubCliText,
  splitCsvValues,
  strictBoolFlag,
  type CliCommand,
} from './effect-cli-runner.js';
import {
  getFactoryWhoami,
  resolveFactoryServerUrl,
  runFactoryLogin,
  runFactoryLogout,
  type FactoryAuthOptions,
  type FactoryLoginOptions,
} from './factory-auth.js';
import {
  advanceFactoryTask,
  claimFactoryTask,
  dispatchFactoryBacklog,
  listFactoryBacklog,
} from './factory-backlog.js';
import {
  runBmfDoctor,
  type BmfDoctorOptions,
  type DoctorBinaryResolver,
} from './factory-doctor.js';
import {
  DEFAULT_EVENTS_WAIT_COUNT,
  DEFAULT_EXEC_TIMEOUT_SECONDS,
  EVENTS_WAIT_TIMEOUT_EXIT_CODE,
  MAX_EVENTS_WAIT_COUNT,
  MAX_EXEC_TIMEOUT_SECONDS,
  runBmfEventsListen,
  runBmfEventsWait,
  type EventsExecRunner,
  type ReceivedFactoryEvent,
} from './factory-events.js';
import {
  DEFAULT_INGEST_CONCURRENCY,
  runFactoryIngest,
  type FactoryIngestOptions,
  type FactoryIngestPreview,
  type FactoryIngestProgressEvent,
} from './factory-ingest.js';
import {
  runBmfMemoryReset,
  type BmfMemoryResetConfirmationDecision,
  type BmfMemoryResetDryRunReport,
} from './factory-memory.js';
import {
  DEFAULT_PLATFORM_OPS_LIMIT,
  MAX_PLATFORM_OPS_LIMIT,
  runBmfPlatformHealth,
  runBmfPlatformOps,
  runBmfPlatformQueues,
  watchBmfPlatformOperation,
} from './factory-platform.js';
import {
  parseLocalReviewAdapterList,
  REVIEW_RUN_MODES,
  runBmfPush,
  runBmfReviewRun,
  runBmfReviewStatus,
  runBmfReviewSubmit,
  type ReviewProcessRunner,
  type ReviewRunMode,
} from './factory-review.js';
import {
  DEFAULT_UPDATE_REPO,
  runBmfUpdate,
} from './factory-update.js';
import {
  BMF_WATCH_UNTIL_MODES,
  DEFAULT_WATCH_SETTLE_SECONDS,
  DEFAULT_WATCH_TIMEOUT_SECONDS,
  MAX_WATCH_SETTLE_SECONDS,
  MAX_WATCH_TIMEOUT_SECONDS,
  runBmfWatch,
  WATCH_TIMEOUT_EXIT_CODE,
  type BmfWatchUntilMode,
  type WatchEventDetails,
  type WatchPrResolver,
  type WatchResolvedTarget,
} from './factory-watch.js';
import {
  DEFAULT_MEMORY_SEARCH_LIMIT,
  MAX_MEMORY_SEARCH_LIMIT,
  runBmfMemorySearch,
} from './memory-search-cli.js';
import {
  createTasksCommand,
  resolveCliRepoSlug,
  tryFormatWorkGraphError,
  type WorkGraphPortResolver,
} from './work-graph-cli.js';

/** Injectable runtime dependencies for deterministic unit testing of `bmf` CLI commands. */
export interface FactoryCliDeps {
  readonly writeStdout?: (text: string) => void;
  readonly writeStderr?: (text: string) => void;
  readonly isTty?: boolean;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
  readonly platform?: NodeJS.Platform;
  readonly cwd?: string;
  readonly fetchFn?: FactoryAuthOptions['fetchFn'];
  readonly nowMs?: FactoryAuthOptions['nowMs'];
  readonly sleepMs?: FactoryAuthOptions['sleepMs'];
  readonly openBrowser?: FactoryAuthOptions['openBrowser'];
  readonly execGit?: FactoryIngestOptions['execGit'];
  readonly mcpInstaller?: McpInstallerAdapter;
  readonly devicePollIntervalMsOverride?: number;
  readonly pollTimeoutMs?: number;
  readonly pollIntervalMs?: number;
  readonly confirmPrompt?: (message: string) => Promise<boolean>;
  readonly textPrompt?: (message: string, placeholder?: string) => Promise<string | null>;
  readonly processRunner?: ReviewProcessRunner;
  readonly readStdin?: () => Promise<string>;
  readonly reviewAdapters?: readonly ReviewerAdapter[];
  readonly tempDirBase?: string;
  readonly signal?: AbortSignal;
  readonly eventsExecRunner?: EventsExecRunner;
  readonly eventsReconnectBaseDelayMs?: number;
  readonly eventsReconnectMaxDelayMs?: number;
  readonly eventsRandom?: () => number;
  readonly installSignalHandlers?: boolean;
  readonly watchResolvePr?: WatchPrResolver;
  readonly resolveWorkGraphPort?: WorkGraphPortResolver;
  readonly resolveChangeReviewHostPort?: ChangeReviewHostPortResolver;
  readonly resolveBinaryOnPath?: DoctorBinaryResolver;
  readonly doctorTimeoutMs?: number;
  readonly updateExecutablePath?: string;
  readonly updateCurrentVersion?: string;
  readonly updatePlatform?: NodeJS.Platform;
  readonly updateArch?: string;
}

type BmfGroupHelpName = 'auth' | 'memory' | 'platform';

interface BmfHelpEntry {
  readonly name: string;
  readonly description: string;
}

interface BmfGroupHelpSpec {
  readonly name: BmfGroupHelpName;
  readonly description: string;
  readonly subcommands: readonly BmfHelpEntry[];
}

const BMF_GROUP_HELP: Readonly<Record<BmfGroupHelpName, BmfGroupHelpSpec>> = {
  auth: {
    name: 'auth',
    description: 'Sign in, sign out, or check your current session',
    subcommands: [
      { name: 'login', description: 'Sign in to Badmachines Factory' },
      { name: 'logout', description: 'Sign out and remove local credentials' },
      { name: 'status', description: 'Show current signed-in account and server' },
    ],
  },
  memory: {
    name: 'memory',
    description: 'Search memory, ingest local sessions, or reset tenant memory',
    subcommands: [
      { name: 'ingest', description: 'Ingest local coding-agent sessions into Factory memory' },
      { name: 'search', description: 'Search stored facts, checkpoints, and session excerpts' },
      { name: 'reset', description: 'Reset tenant memory with dry-run preview and audit logging' },
    ],
  },
  platform: {
    name: 'platform',
    description: 'Inspect service health, queues, and running operations',
    subcommands: [
      { name: 'health', description: 'Check Factory service health' },
      { name: 'queues', description: 'Inspect active task queue work' },
      { name: 'ops', description: 'List running operations or --watch a single operation ID' },
    ],
  },
};

const BMF_ROOT_HELP_SECTIONS: readonly {
  readonly title: string;
  readonly entries: readonly BmfHelpEntry[];
}[] = [
  {
    title: 'Ship',
    entries: [
      { name: 'review', description: 'Review your current branch (default)' },
      { name: 'review status', description: 'Check if the current branch has a passing review' },
      { name: 'review findings', description: 'Inspect Factory review findings for a pull request' },
      { name: 'review submit', description: 'Submit a pre-computed review receipt for attestation' },
      { name: 'push', description: 'Review if needed and push only when checks pass' },
      { name: 'watch', description: 'Wait for PR checks/reviews or stream events (--listen, --exec)' },
    ],
  },
  {
    title: 'Plan & Memory',
    entries: [
      { name: 'tasks', description: 'List ready tasks (default)' },
      { name: 'tasks list', description: 'List ready, active, blocked, and held tasks' },
      { name: 'tasks new', description: 'Create a new task with optional dependencies and hold gates' },
      { name: 'tasks link', description: 'Link parent, blocker, or hold relationships onto an existing task' },
      ...BMF_GROUP_HELP.memory.subcommands.map((entry): BmfHelpEntry => ({
        name: `memory ${entry.name}`,
        description: entry.description,
      })),
    ],
  },
  {
    title: 'Setup & Ops',
    entries: [
      ...BMF_GROUP_HELP.auth.subcommands.map((entry): BmfHelpEntry => ({
        name: `auth ${entry.name}`,
        description: entry.description,
      })),
      { name: 'connect', description: 'Connect Factory to your local coding agents' },
      { name: 'doctor', description: 'Run full-stack diagnostics across auth, repo, and tools' },
      { name: 'update', description: 'Check for or install a newer version of bmf' },
      ...BMF_GROUP_HELP.platform.subcommands.map((entry): BmfHelpEntry => ({
        name: `platform ${entry.name}`,
        description: entry.description,
      })),
    ],
  },
];

const BMF_ROOT_HELP_OPTIONS: readonly BmfHelpEntry[] = [
  { name: '--help, -h', description: 'Show help for bmf or any subcommand' },
  { name: '--version', description: 'Show CLI version' },
  { name: '--completions', description: 'Print shell completion script (bash, zsh, fish, sh)' },
];

function isBmfGroupHelpName(value: string): value is BmfGroupHelpName {
  return value === 'auth' || value === 'memory' || value === 'platform';
}

function formatHelpEntries(entries: readonly BmfHelpEntry[], minWidth = 0): string[] {
  const width = Math.max(
    minWidth,
    ...entries.map((entry): number => entry.name.length + 4),
  );
  return entries.map((entry): string => `  ${entry.name.padEnd(width)}${entry.description}`);
}

/** Renders the grouped plain-English root `--help` screen for `bmf`. */
export function formatBmfRootHelp(): string {
  const allEntries = [
    ...BMF_ROOT_HELP_SECTIONS.flatMap((section): readonly BmfHelpEntry[] => section.entries),
    ...BMF_ROOT_HELP_OPTIONS,
  ];
  const columnWidth = Math.max(...allEntries.map((entry): number => entry.name.length + 4));

  return [
    'bmf — Badmachines Factory CLI',
    '',
    'Usage:',
    '  bmf <command> [options]',
    '',
    ...BMF_ROOT_HELP_SECTIONS.flatMap((section): string[] => [
      section.title,
      ...formatHelpEntries(section.entries, columnWidth),
      '',
    ]),
    'Options:',
    ...formatHelpEntries(BMF_ROOT_HELP_OPTIONS, columnWidth),
    '',
    'Examples:',
    '  bmf auth login',
    '  bmf connect',
    '  bmf tasks',
    '  bmf memory ingest',
    '  bmf memory search "token refresh"',
    '  bmf review',
    '  bmf push',
    '  bmf watch',
    '',
  ].join('\n');
}

/** Renders clean subcommand help for bare group commands (`auth`, `memory`, `platform`). */
export function formatBmfGroupHelp(group: BmfGroupHelpName): string {
  const spec = BMF_GROUP_HELP[group];
  return [
    `bmf ${spec.name} — ${spec.description}`,
    '',
    'Usage:',
    `  bmf ${spec.name} <subcommand> [options]`,
    '',
    'Subcommands:',
    ...formatHelpEntries(spec.subcommands),
    '',
    `Run 'bmf ${spec.name} <subcommand> --help' for options.`,
    '',
  ].join('\n');
}

function buildBaseAuthOptions(
  deps: FactoryCliDeps,
  url: string | undefined,
  writeStdout: (text: string) => void,
  writeStderr: (text: string) => void,
): FactoryAuthOptions {
  return {
    ...(url === undefined ? {} : { serverUrl: url }),
    ...(deps.env === undefined ? {} : { env: deps.env }),
    ...(deps.homeDir === undefined ? {} : { homeDir: deps.homeDir }),
    ...(deps.platform === undefined ? {} : { platform: deps.platform }),
    ...(deps.fetchFn === undefined ? {} : { fetchFn: deps.fetchFn }),
    ...(deps.nowMs === undefined ? {} : { nowMs: deps.nowMs }),
    ...(deps.sleepMs === undefined ? {} : { sleepMs: deps.sleepMs }),
    ...(deps.openBrowser === undefined ? {} : { openBrowser: deps.openBrowser }),
    ...(deps.devicePollIntervalMsOverride === undefined
      ? {}
      : { devicePollIntervalMsOverride: deps.devicePollIntervalMsOverride }),
    writeStdout,
    writeStderr,
  };
}

function createCommandUi(deps: FactoryCliDeps): BmfUi {
  return createBmfUi({
    ...(deps.writeStdout === undefined ? {} : { writeStdout: deps.writeStdout }),
    ...(deps.isTty === undefined ? {} : { isTty: deps.isTty }),
    ...(deps.env === undefined ? {} : { env: deps.env }),
  });
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function nonNegativeNumberFlag(name: string, max: number): Flag.Flag<number> {
  return Flag.String(name).pipe(
    Flag.mapTryCatch(
      (raw): number => {
        const trimmed = raw.trim();
        if (trimmed.length === 0) {
          throw new Error(`Flag '--${name}' requires a numeric value`);
        }
        const parsed = Number(trimmed);
        if (!Number.isFinite(parsed) || parsed < 0 || parsed > max) {
          throw new Error(`Flag '--${name}' must be a number between 0 and ${max}`);
        }
        return parsed;
      },
      (err): string => (err instanceof Error ? err.message : String(err)),
    ),
  );
}

function positiveNumberFlag(name: string, max: number): Flag.Flag<number> {
  return Flag.String(name).pipe(
    Flag.mapTryCatch(
      (raw): number => {
        const trimmed = raw.trim();
        if (trimmed.length === 0) {
          throw new Error(`Flag '--${name}' requires a positive numeric value`);
        }
        const parsed = Number(trimmed);
        if (!Number.isFinite(parsed) || parsed <= 0 || parsed > max) {
          throw new Error(`Flag '--${name}' must be a number in (0, ${max}]`);
        }
        return parsed;
      },
      (err): string => (err instanceof Error ? err.message : String(err)),
    ),
  );
}

function parseConnectAgentSelection(raw: string | undefined): MemoryInitClientSelection {
  if (raw === undefined) {
    return 'auto';
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'auto' || normalized === 'all') {
    return normalized;
  }
  return parseHttpMcpAgent(normalized);
}

function parseMemoryFactKinds(values: readonly string[]): readonly MemoryFactKind[] {
  const allowed: ReadonlySet<string> = new Set(MEMORY_FACT_KINDS);
  const parsed: MemoryFactKind[] = [];
  for (const raw of splitCsvValues(values)) {
    const normalized = raw.toLowerCase();
    if (!allowed.has(normalized)) {
      throw new PermanentFactoryError(
        `Invalid '--kind' value '${raw}'. Expected one of: ${MEMORY_FACT_KINDS.join(', ')}`,
      );
    }
    const kind = MEMORY_FACT_KINDS.find((entry): boolean => entry === normalized);
    if (kind !== undefined) {
      parsed.push(kind);
    }
  }
  return parsed;
}

const REVIEW_RUN_FLAGS = {
  base: Flag.optional(
    nonEmptyStringFlag('base').pipe(
      Flag.withDescription(
        'Base git ref for merge-base delta (default: auto-detected from origin/HEAD or origin/main)',
      ),
    ),
  ),
  repo: Flag.optional(
    nonEmptyStringFlag('repo').pipe(
      Flag.withDescription('GitHub repository (owner/repo); defaults to origin remote'),
    ),
  ),
  mode: Flag.optional(
    Flag.Literals('mode', REVIEW_RUN_MODES).pipe(
      Flag.withDescription(
        'Review execution mode: server (default) or local',
      ),
    ),
  ),
  adapter: Flag.optional(
    nonEmptyStringFlag('adapter').pipe(
      Flag.withDescription(
        'Comma-separated local reviewer adapters for failover (e.g. nbx-agent,codex)',
      ),
    ),
  ),
  quorum: boundedIntFlag('quorum', 1, 2).pipe(
    Flag.withDefault(1),
    Flag.withDescription('Required local adapter quorum (1 or 2, default: 1)'),
  ),
  model: Flag.optional(
    nonEmptyStringFlag('model').pipe(
      Flag.withDescription('Model identifier override for local or server review'),
    ),
  ),
  round: Flag.optional(
    boundedIntFlag('round', 1, MAX_INNER_REVIEW_ROUNDS).pipe(
      Flag.withDescription(
        `Inner shift-left review round (1-${MAX_INNER_REVIEW_ROUNDS}; auto-detected when a prior action_required receipt exists)`,
      ),
    ),
  ),
  full: strictBoolFlag('full').pipe(
    Flag.withDescription('Force a full PR review instead of a delta Round 2+ review'),
  ),
  previousTreeSha: Flag.optional(
    nonEmptyStringFlag('previous-tree-sha').pipe(
      Flag.withDescription('Prior 40-char git tree SHA required for incremental Round 2+ reviews'),
    ),
  ),
  pr: Flag.optional(
    boundedIntFlag('pr', 1, 10_000_000).pipe(
      Flag.withDescription('Associated pull request number for Round-1->Round-2 review memory staging'),
    ),
  ),
  authorSessionId: Flag.optional(
    nonEmptyStringFlag('author-session-id').pipe(
      Flag.withDescription('Author session ID for non-self-approval receipt provenance'),
    ),
  ),
  shadow: strictBoolFlag('shadow').pipe(
    Flag.withDescription(
      'Review uncommitted + untracked files via temporary-index shadow git write-tree',
    ),
  ),
  allowDirty: strictBoolFlag('allow-dirty').pipe(
    Flag.withDescription('Allow submitting against HEAD^{tree} when uncommitted changes exist'),
  ),
  isShadowRun: strictBoolFlag('is-shadow-run').pipe(
    Flag.withDescription('Mark attestation as a non-gating shadow telemetry run'),
  ),
  submit: Flag.optional(
    Flag.Boolean('submit').pipe(
      Flag.withDescription(
        'Submit local review receipt to Factory (default: auto-submit passing receipts when signed in; pass --no-submit for dry local runs)',
      ),
    ),
  ),
  fresh: strictBoolFlag('fresh').pipe(
    Flag.withDescription('Bypass local and server receipt caches and run a fresh review'),
  ),
  force: strictBoolFlag('force').pipe(
    Flag.withDescription('Bypass server-side cache on --mode server'),
  ),
  tenant: Flag.optional(
    nonEmptyStringFlag('tenant').pipe(
      Flag.withDescription('Explicit Factory tenant ID override'),
    ),
  ),
  token: Flag.optional(
    nonEmptyStringFlag('token').pipe(
      Flag.withDescription('Explicit Bearer token override'),
    ),
  ),
  url: Flag.optional(
    nonEmptyStringFlag('url').pipe(
      Flag.withDescription('Badmachines Factory server URL override'),
    ),
  ),
  json: jsonFlag(),
} as const;

type ReviewRunCliConfig = Command.Command.Config.Infer<typeof REVIEW_RUN_FLAGS>;

/** Builds the complete declarative `effect/cli` command tree for `bmf`. */
export function createFactoryCliCommand(deps: FactoryCliDeps = {}): CliCommand<'bmf'> {
  const writeStdout =
    deps.writeStdout ?? ((text: string): void => {
      process.stdout.write(text);
    });
  const writeStderr =
    deps.writeStderr ?? ((text: string): void => {
      process.stderr.write(text);
    });

  const resolveWorkGraphPort: WorkGraphPortResolver =
    deps.resolveWorkGraphPort ??
    ((provider: string): WorkGraphPort => {
      if (provider === 'github') {
        return new GithubWorkGraphAdapter(
          createGhGraphqlTransport(deps.env === undefined ? {} : { sourceEnv: deps.env }),
        );
      }
      throw new PermanentFactoryError(
        `Unsupported task provider '${provider}' (supported: github)`,
      );
    });

  const resolveChangeHostPort: ChangeReviewHostPortResolver =
    deps.resolveChangeReviewHostPort ??
    ((provider: string): ChangeReviewHostPort => {
      if (provider === 'github') {
        return new GithubChangeOpsAdapter(
          createGhGraphqlTransport(deps.env === undefined ? {} : { sourceEnv: deps.env }),
        );
      }
      throw new PermanentFactoryError(
        `Unsupported review provider '${provider}' (supported: github)`,
      );
    });

  // ── Setup & Ops: auth (login, logout, status) ─────────────────────────────
  const authLoginCommand = Command.make(
    'login',
    {
      device: strictBoolFlag('device').pipe(
        Flag.withDescription('Use device authorization code flow (default)'),
      ),
      browser: strictBoolFlag('browser').pipe(
        Flag.withDescription('Open a local browser callback instead of device code flow'),
      ),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription(
            'Badmachines Factory server URL (default: https://factory.badmachines.ai)',
          ),
        ),
      ),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const ui = createCommandUi(deps);
        const url = optionToUndefined(config.url);
        const host = formatDisplayHost(resolveFactoryServerUrl(url, deps.env));
        ui.intro('bmf auth login');

        let activeSpinner: clack.SpinnerResult | undefined = ui.spinner('dots');
        activeSpinner.start(`Connecting to ${host}`);

        const loginOpts: FactoryLoginOptions = {
          ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
          device: config.device,
          browser: config.browser,
          onDeviceCode: (info): void => {
            activeSpinner?.stop(`Device code ready · ${formatDisplayHost(info.serverUrl)}`);
            activeSpinner = undefined;
            renderDeviceAuthCard(ui, info);
            activeSpinner = ui.spinner('timer');
            activeSpinner.start('Waiting for browser authorization');
          },
          onBrowserAuthUrl: (info): void => {
            activeSpinner?.stop(`Browser sign-in ready · ${formatDisplayHost(info.serverUrl)}`);
            activeSpinner = undefined;
            renderBrowserAuthCard(ui, info);
            activeSpinner = ui.spinner('timer');
            activeSpinner.start('Waiting for browser callback');
          },
          onPollProgress: (event): void => {
            if (event.status === 'slow_down') {
              activeSpinner?.message(
                `Waiting for browser authorization ${ui.colors.dim(`(polling every ${event.intervalSeconds}s)`)}`,
              );
            }
          },
        };

        try {
          const { auth, configPath } = await runFactoryLogin(loginOpts);
          activeSpinner?.stop('Authorized');
          activeSpinner = undefined;
          const identity = auth.email ?? auth.subject ?? auth.clientId;
          ui.outro(
            `${ui.colors.green('Signed in as')} ${ui.colors.bold(identity)} ${ui.colors.dim(`· ${formatDisplayHost(auth.serverUrl)} · ${configPath}`)}`,
          );
          return 0;
        } catch (err: unknown) {
          activeSpinner?.error('Authorization failed');
          activeSpinner = undefined;
          renderBmfError(ui, errorMessage(err), 'Sign-in failed', { next: 'bmf auth login' });
          return 1;
        }
      }),
  ).pipe(Command.withDescription('Sign in to Badmachines Factory'));

  const authLogoutCommand = Command.make(
    'logout',
    {
      json: jsonFlag(),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        if (config.json) {
          const report = await runFactoryLogout(
            buildBaseAuthOptions(deps, undefined, writeStdout, writeStderr),
          );
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          return 0;
        }

        const ui = createCommandUi(deps);
        ui.intro('bmf auth logout');
        const spin = ui.spinner('dots');
        spin.start('Signing out');
        try {
          const report = await runFactoryLogout(
            buildBaseAuthOptions(deps, undefined, writeStdout, writeStderr),
          );
          if (report.loggedOut) {
            spin.stop(report.revoked ? 'Refresh token revoked' : 'Local credentials removed');
            ui.outro(ui.colors.green('Signed out of Badmachines Factory'));
          } else {
            spin.stop('No local credentials found');
            ui.outro('Already signed out');
          }
          return 0;
        } catch (err: unknown) {
          spin.error('Sign-out failed');
          renderBmfError(ui, errorMessage(err), 'Sign-out failed', { next: 'bmf doctor' });
          return 1;
        }
      }),
  ).pipe(Command.withDescription('Sign out and remove local credentials'));

  const authStatusCommand = Command.make(
    'status',
    {
      json: jsonFlag(),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription('Verify credentials against a specific Factory server URL'),
        ),
      ),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        if (config.json) {
          const report = await getFactoryWhoami(
            buildBaseAuthOptions(deps, optionToUndefined(config.url), writeStdout, writeStderr),
          );
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          return 0;
        }

        const ui = createCommandUi(deps);
        ui.intro('bmf auth status');
        const spin = ui.spinner('dots');
        spin.start('Checking session');
        try {
          const report = await getFactoryWhoami(
            buildBaseAuthOptions(deps, optionToUndefined(config.url), writeStdout, writeStderr),
          );
          spin.stop('Authenticated');
          renderWhoamiCard(ui, report);
          ui.outro(formatDisplayHost(report.serverUrl));
          return 0;
        } catch (err: unknown) {
          spin.error('Not authenticated');
          renderBmfError(ui, errorMessage(err), 'Session check failed', {
            next: 'bmf auth login',
          });
          return 1;
        }
      }),
  ).pipe(Command.withDescription('Show current signed-in account and server'));

  const authCommand = Command.make('auth').pipe(
    Command.withDescription('Sign in, sign out, or check your current session'),
    Command.withSubcommands([authLoginCommand, authLogoutCommand, authStatusCommand]),
  );

  // ── Setup & Ops: doctor ───────────────────────────────────────────────────
  const doctorCommand = Command.make(
    'doctor',
    {
      json: jsonFlag(),
      strict: strictBoolFlag('strict').pipe(
        Flag.withDescription('Exit with code 1 if any check reports a warning'),
      ),
      apiUrl: Flag.optional(
        nonEmptyStringFlag('api-url').pipe(
          Flag.withDescription('Factory server URL override'),
        ),
      ),
      tenant: Flag.optional(
        nonEmptyStringFlag('tenant').pipe(
          Flag.withDescription('Explicit Factory tenant ID override'),
        ),
      ),
      repo: Flag.optional(
        nonEmptyStringFlag('repo').pipe(
          Flag.withDescription('GitHub repository override (owner/repo)'),
        ),
      ),
      cwd: Flag.optional(
        nonEmptyStringFlag('cwd').pipe(
          Flag.withDescription('Working directory for repo and review gate checks'),
        ),
      ),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const apiUrl = optionToUndefined(config.apiUrl);
        const tenant = optionToUndefined(config.tenant);
        const repo = optionToUndefined(config.repo);
        const cwd = optionToUndefined(config.cwd) ?? deps.cwd;
        const isInteractiveTty =
          deps.isTty ?? (deps.writeStdout === undefined && process.stdout.isTTY === true);
        const emitJson = config.json || !isInteractiveTty;

        const doctorOpts: BmfDoctorOptions = {
          ...buildBaseAuthOptions(deps, apiUrl, writeStdout, writeStderr),
          ...(apiUrl === undefined ? {} : { apiUrl }),
          ...(tenant === undefined ? {} : { tenant }),
          ...(repo === undefined ? {} : { repo }),
          ...(cwd === undefined ? {} : { cwd }),
          strict: config.strict,
          ...(deps.processRunner === undefined ? {} : { processRunner: deps.processRunner }),
          ...(deps.resolveBinaryOnPath === undefined
            ? {}
            : { resolveBinaryOnPath: deps.resolveBinaryOnPath }),
          ...(deps.doctorTimeoutMs === undefined ? {} : { timeoutMs: deps.doctorTimeoutMs }),
          ...(deps.signal === undefined ? {} : { signal: deps.signal }),
        };

        if (emitJson) {
          const report = await runBmfDoctor(doctorOpts);
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          return report.exitCode;
        }

        const ui = createCommandUi(deps);
        ui.intro('bmf doctor');
        const spin = ui.spinner('dots');
        spin.start('Running full-stack diagnostics');
        try {
          const report = await runBmfDoctor(doctorOpts);
          if (report.counts.fail > 0) {
            spin.error(
              `${report.counts.fail} failed, ${report.counts.warn} warning(s), ${report.counts.pass} passed`,
            );
          } else if (report.counts.warn > 0) {
            spin.stop(`${report.counts.pass} passed, ${report.counts.warn} warning(s)`);
          } else {
            spin.stop(`All ${report.checks.length} checks passed`);
          }
          renderDoctorCard(ui, report);
          if (report.exitCode === 0) {
            const outroText =
              report.counts.warn > 0
                ? ui.colors.yellow(
                    `Ready with ${report.counts.warn} warning(s) · ${report.durationMs}ms`,
                  )
                : ui.colors.green(`Healthy · ${report.durationMs}ms`);
            ui.outro(outroText);
          } else {
            const reason =
              report.counts.fail > 0
                ? `${report.counts.fail} check(s) failed`
                : `${report.counts.warn} warning(s) under --strict`;
            ui.cancel(ui.colors.red(`${reason} · ${report.durationMs}ms`));
          }
          return report.exitCode;
        } catch (err: unknown) {
          spin.error('Diagnostics failed');
          renderBmfError(ui, errorMessage(err), 'Doctor failed', { next: 'bmf auth status' });
          return 1;
        }
      }),
  ).pipe(
    Command.withDescription('Run full-stack diagnostics across auth, repo, and tools'),
  );

  // ── Setup & Ops: connect ──────────────────────────────────────────────────
  const connectCommand = Command.make(
    'connect',
    {
      agent: Flag.optional(
        nonEmptyStringFlag('agent').pipe(
          Flag.withDescription(
            'Target coding agent (e.g. claude-code, codex, cursor, antigravity, auto, all)',
          ),
        ),
      ),
      local: strictBoolFlag('local').pipe(
        Flag.withDescription('Write project-local configuration instead of global user config'),
      ),
      dryRun: strictBoolFlag('dry-run').pipe(
        Flag.withDescription('Preview agent configuration changes without writing files'),
      ),
      json: jsonFlag(),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription('Badmachines Factory server URL override'),
        ),
      ),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        if (config.json) {
          const serverUrl = resolveFactoryServerUrl(optionToUndefined(config.url), deps.env);
          const clientSelection = parseConnectAgentSelection(optionToUndefined(config.agent));
          const report = await runMemoryInit({
            mcpUrl: serverUrl,
            client: clientSelection,
            local: config.local,
            dryRun: config.dryRun,
            ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
            ...(deps.mcpInstaller === undefined ? {} : { installer: deps.mcpInstaller }),
          });
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          return 0;
        }

        const ui = createCommandUi(deps);
        ui.intro(config.dryRun ? 'bmf connect · dry run' : 'bmf connect');
        const spin = ui.spinner('dots');
        spin.start('Configuring coding agents');
        try {
          const serverUrl = resolveFactoryServerUrl(optionToUndefined(config.url), deps.env);
          const clientSelection = parseConnectAgentSelection(optionToUndefined(config.agent));
          const report = await runMemoryInit({
            mcpUrl: serverUrl,
            client: clientSelection,
            local: config.local,
            dryRun: config.dryRun,
            ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
            ...(deps.mcpInstaller === undefined ? {} : { installer: deps.mcpInstaller }),
          });
          spin.stop(
            report.clients.length === 0
              ? 'No agents detected'
              : `Prepared ${report.clients.length} ${report.clients.length === 1 ? 'agent' : 'agents'}`,
          );
          renderConnectSummary(ui, report);
          return 0;
        } catch (err: unknown) {
          spin.error('Setup failed');
          renderBmfError(ui, errorMessage(err), 'Agent setup failed', { next: 'bmf doctor' });
          return 1;
        }
      }),
  ).pipe(Command.withDescription('Connect Factory to your local coding agents'));

  // ── Ship: review (default run + status + findings + submit) ───────────────
  const reviewStatusCommand = Command.make(
    'status',
    {
      base: Flag.optional(
        nonEmptyStringFlag('base').pipe(
          Flag.withDescription(
            'Base git ref for merge-base delta (default: auto-detected from origin/HEAD or origin/main)',
          ),
        ),
      ),
      repo: Flag.optional(
        nonEmptyStringFlag('repo').pipe(
          Flag.withDescription('GitHub repository (owner/repo); defaults to origin remote'),
        ),
      ),
      shadow: strictBoolFlag('shadow').pipe(
        Flag.withDescription('Snapshot uncommitted + untracked files via temporary git index'),
      ),
      local: strictBoolFlag('local').pipe(
        Flag.withDescription(
          'Check local receipt cache offline (zero network calls) instead of querying the server',
        ),
      ),
      adapter: Flag.optional(
        nonEmptyStringFlag('adapter').pipe(
          Flag.withDescription('Require cached local receipt to match this reviewer adapter'),
        ),
      ),
      model: Flag.optional(
        nonEmptyStringFlag('model').pipe(
          Flag.withDescription('Require cached local receipt to match this reviewer model'),
        ),
      ),
      tenant: Flag.optional(
        nonEmptyStringFlag('tenant').pipe(
          Flag.withDescription('Explicit Factory tenant ID override'),
        ),
      ),
      token: Flag.optional(
        nonEmptyStringFlag('token').pipe(
          Flag.withDescription('Explicit Bearer token override'),
        ),
      ),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription('Badmachines Factory server URL override'),
        ),
      ),
      json: jsonFlag(),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const baseRef = optionToUndefined(config.base);
        const repo = optionToUndefined(config.repo);
        const tenant = optionToUndefined(config.tenant);
        const token = optionToUndefined(config.token);
        const url = optionToUndefined(config.url);
        const rawAdapter = optionToUndefined(config.adapter);
        const model = optionToUndefined(config.model);
        let adapter: ReturnType<typeof parseLocalReviewAdapterList>[number] | undefined;
        if (rawAdapter !== undefined) {
          const parsedAdapters = parseLocalReviewAdapterList(rawAdapter);
          if (parsedAdapters.length !== 1) {
            throw new PermanentFactoryError(
              "Flag '--adapter' for 'bmf review status' accepts exactly one adapter name",
            );
          }
          adapter = parsedAdapters[0];
        }
        const statusOpts = {
          ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
          shadow: config.shadow,
          local: config.local,
          ...(adapter === undefined ? {} : { adapter }),
          ...(model === undefined ? {} : { model }),
          ...(baseRef === undefined ? {} : { baseRef }),
          ...(repo === undefined ? {} : { repo }),
          ...(tenant === undefined ? {} : { tenant }),
          ...(token === undefined ? {} : { token }),
          ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
          ...(deps.processRunner === undefined ? {} : { runner: deps.processRunner }),
          ...(deps.tempDirBase === undefined ? {} : { tempDirBase: deps.tempDirBase }),
        };

        if (config.json) {
          const report = await runBmfReviewStatus(statusOpts);
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          if (!(report.attested && report.verdict === 'pass') && config.local) {
            writeStderr('No passing local review receipt found.\nNext: bmf review\n');
          }
          return report.attested && report.verdict === 'pass' ? 0 : 1;
        }

        const ui = createCommandUi(deps);
        const introLabel = config.local
          ? config.shadow
            ? 'bmf review status · local shadow'
            : 'bmf review status · local'
          : config.shadow
            ? 'bmf review status · shadow'
            : 'bmf review status';
        ui.intro(introLabel);
        const spin = ui.spinner('dots');
        spin.start(config.local ? 'Checking local review cache' : 'Checking review status');
        try {
          const report = await runBmfReviewStatus(statusOpts);
          const passed = report.attested && report.verdict === 'pass';
          spin.stop(passed ? 'Passing review found' : 'No passing review');
          renderReviewStatusCard(ui, report);
          if (passed) {
            ui.outro(ui.colors.green(`Ready to push · ${report.treeSha.slice(0, 12)}`));
            return 0;
          }
          ui.cancel(
            ui.colors.yellow(
              report.attested
                ? `Action required (${report.blockingCount ?? 0} blocking finding(s))`
                : 'Not reviewed — Next: bmf review',
            ),
          );
          return 1;
        } catch (err: unknown) {
          spin.error('Status check failed');
          renderBmfError(ui, errorMessage(err), 'Review status check failed', {
            next: config.local ? 'bmf review' : 'bmf doctor',
            ...(token === undefined ? {} : { secrets: [token] }),
          });
          return 1;
        }
      }),
  ).pipe(Command.withDescription('Check if the current branch has a passing review'));

  const reviewFindingsCommand = Command.make(
    'findings',
    {
      prArg: Argument.optional(
        Argument.String('pr').pipe(
          Argument.withDescription('Pull request number or GitHub PR URL'),
        ),
      ),
      pr: Flag.optional(
        nonEmptyStringFlag('pr').pipe(
          Flag.withDescription('Pull request number or URL (alternative to positional argument)'),
        ),
      ),
      repo: Flag.optional(
        nonEmptyStringFlag('repo').pipe(
          Flag.withDescription('GitHub repository (owner/repo); auto-detected from origin remote'),
        ),
      ),
      provider: nonEmptyStringFlag('provider').pipe(
        Flag.withDefault('github'),
        Flag.withDescription('Review host provider (default: github)'),
      ),
      brief: strictBoolFlag('brief').pipe(
        Flag.withDescription('Print a concise fix brief for coding agents'),
      ),
      json: jsonFlag(),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const argPr = optionToUndefined(config.prArg)?.trim();
        const flagPr = optionToUndefined(config.pr);
        if (argPr !== undefined && argPr.length > 0 && flagPr !== undefined) {
          throw new PermanentFactoryError(
            "Pass the PR number/URL either as a positional argument or with '--pr', not both",
          );
        }
        const rawPr = argPr !== undefined && argPr.length > 0 ? argPr : flagPr;
        if (rawPr === undefined) {
          throw new PermanentFactoryError(
            'PR number or URL is required: bmf review findings <pr-or-url>',
          );
        }
        const explicitRepo = optionToUndefined(config.repo);
        const looksLikeUrl = /^https?:\/\//i.test(rawPr);
        const repo =
          explicitRepo !== undefined
            ? explicitRepo
            : looksLikeUrl
              ? undefined
              : await resolveCliRepoSlug(undefined, {
                  ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
                  ...(deps.execGit === undefined ? {} : { execGit: deps.execGit }),
                });

        const ui = !config.json && !config.brief ? createCommandUi(deps) : undefined;
        return runReviewFindingsMode(
          {
            provider: config.provider,
            ...(repo === undefined ? {} : { repo }),
            rawPr,
            brief: config.brief,
            json: config.json,
          },
          {
            writeStdout,
            resolveHostPort: resolveChangeHostPort,
            ...(ui === undefined
              ? {}
              : {
                  renderFindings: (snapshot): void => {
                    ui.intro(`bmf review findings #${snapshot.changeNumber}`);
                    renderReviewFindingsCard(ui, snapshot);
                    ui.outro(
                      snapshot.review === null
                        ? 'No review findings yet'
                        : `${snapshot.review.verdict} · ${snapshot.review.actionableCount} actionable`,
                    );
                  },
                }),
          },
        );
      }),
  ).pipe(Command.withDescription('Inspect Factory review findings for a pull request'));

  const reviewSubmitCommand = Command.make(
    'submit',
    {
      receipt: nonEmptyStringFlag('receipt').pipe(
        Flag.withDescription("Path to review receipt JSON file, or '-' to read from stdin"),
      ),
      base: Flag.optional(
        nonEmptyStringFlag('base').pipe(
          Flag.withDescription(
            'Base git ref for merge-base delta (default: auto-detected from origin/HEAD or origin/main)',
          ),
        ),
      ),
      repo: Flag.optional(
        nonEmptyStringFlag('repo').pipe(
          Flag.withDescription('GitHub repository (owner/repo); defaults to origin remote'),
        ),
      ),
      shadow: strictBoolFlag('shadow').pipe(
        Flag.withDescription('Verify receipt against temporary-index shadow git write-tree'),
      ),
      allowDirty: strictBoolFlag('allow-dirty').pipe(
        Flag.withDescription('Allow submitting a HEAD^{tree} receipt while uncommitted changes exist'),
      ),
      isShadowRun: strictBoolFlag('is-shadow-run').pipe(
        Flag.withDescription('Mark submitted attestation as a non-gating shadow telemetry run'),
      ),
      tenant: Flag.optional(
        nonEmptyStringFlag('tenant').pipe(
          Flag.withDescription('Explicit Factory tenant ID override'),
        ),
      ),
      token: Flag.optional(
        nonEmptyStringFlag('token').pipe(
          Flag.withDescription('Explicit Bearer token override'),
        ),
      ),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription('Badmachines Factory server URL override'),
        ),
      ),
      json: jsonFlag(),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const baseRef = optionToUndefined(config.base);
        const repo = optionToUndefined(config.repo);
        const tenant = optionToUndefined(config.tenant);
        const token = optionToUndefined(config.token);
        const url = optionToUndefined(config.url);
        const submitOpts = {
          ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
          receiptPath: config.receipt,
          shadow: config.shadow,
          allowDirty: config.allowDirty,
          isShadowRun: config.isShadowRun,
          ...(baseRef === undefined ? {} : { baseRef }),
          ...(repo === undefined ? {} : { repo }),
          ...(tenant === undefined ? {} : { tenant }),
          ...(token === undefined ? {} : { token }),
          ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
          ...(deps.processRunner === undefined ? {} : { runner: deps.processRunner }),
          ...(deps.readStdin === undefined ? {} : { readStdin: deps.readStdin }),
          ...(deps.tempDirBase === undefined ? {} : { tempDirBase: deps.tempDirBase }),
        };

        if (config.json) {
          const report = await runBmfReviewSubmit(submitOpts);
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          return 0;
        }

        const ui = createCommandUi(deps);
        ui.intro('bmf review submit');
        const spin = ui.spinner('dots');
        spin.start('Validating and submitting review receipt');
        try {
          const report = await runBmfReviewSubmit(submitOpts);
          spin.stop('Review receipt attested');
          renderReviewSubmitCard(ui, report);
          ui.outro(
            report.verdict === 'pass'
              ? ui.colors.green(`Attested PASS · ${report.cacheKey.slice(0, 16)}`)
              : ui.colors.yellow(`Attested ACTION REQUIRED · ${report.blockingCount} blocking`),
          );
          return 0;
        } catch (err: unknown) {
          spin.error('Receipt submission failed');
          renderBmfError(ui, errorMessage(err), 'Review submit failed', {
            next: 'bmf review',
            ...(token === undefined ? {} : { secrets: [token] }),
          });
          return 1;
        }
      }),
  ).pipe(Command.withDescription('Submit a pre-computed review receipt for attestation'));

  const handleReviewRunAction = (config: ReviewRunCliConfig): ReturnType<typeof effectFromAsync> =>
    effectFromAsync(async (): Promise<number> => {
      const baseRef = optionToUndefined(config.base);
      const repo = optionToUndefined(config.repo);
      const mode: ReviewRunMode | undefined = optionToUndefined(config.mode);
      const adapterRaw = optionToUndefined(config.adapter);
      const adapterNames =
        adapterRaw === undefined ? undefined : parseLocalReviewAdapterList(adapterRaw);
      const model = optionToUndefined(config.model);
      const previousTreeSha = optionToUndefined(config.previousTreeSha);
      const prNumber = optionToUndefined(config.pr);
      const authorSessionId = optionToUndefined(config.authorSessionId);
      const submit = optionToUndefined(config.submit);
      const tenant = optionToUndefined(config.tenant);
      const token = optionToUndefined(config.token);
      const url = optionToUndefined(config.url);
      const quorum: 1 | 2 = config.quorum === 2 ? 2 : 1;

      const round = optionToUndefined(config.round);
      const baseRunOpts = {
        ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
        quorum,
        full: config.full,
        shadow: config.shadow,
        allowDirty: config.allowDirty,
        isShadowRun: config.isShadowRun,
        fresh: config.fresh,
        force: config.force,
        ...(round === undefined ? {} : { round }),
        ...(baseRef === undefined ? {} : { baseRef }),
        ...(mode === undefined ? {} : { mode }),
        ...(submit === undefined ? {} : { submit }),
        ...(repo === undefined ? {} : { repo }),
        ...(adapterNames === undefined ? {} : { adapterNames }),
        ...(model === undefined ? {} : { model }),
        ...(previousTreeSha === undefined ? {} : { previousTreeSha }),
        ...(prNumber === undefined ? {} : { prNumber }),
        ...(authorSessionId === undefined ? {} : { authorSessionId }),
        ...(tenant === undefined ? {} : { tenant }),
        ...(token === undefined ? {} : { token }),
        ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
        ...(deps.processRunner === undefined ? {} : { runner: deps.processRunner }),
        ...(deps.reviewAdapters === undefined ? {} : { adapters: deps.reviewAdapters }),
        ...(deps.tempDirBase === undefined ? {} : { tempDirBase: deps.tempDirBase }),
      };

      if (config.json) {
        const report = await runBmfReviewRun(baseRunOpts);
        writeStdout(`${JSON.stringify(report, null, 2)}\n`);
        return report.verdict === 'pass' ? 0 : 1;
      }

      const ui = createCommandUi(deps);
      ui.intro(mode === undefined ? 'bmf review' : `bmf review · ${mode}`);
      const spin = ui.spinner('timer');
      spin.start(
        mode === 'server'
          ? 'Running review on Badmachines Factory'
          : mode === 'local'
            ? 'Running local reviewer pool'
            : 'Running pre-push review',
      );
      try {
        const report = await runBmfReviewRun({
          ...baseRunOpts,
          onLocalReceiptCacheHit: (info): void => {
            spin.message(info.message);
            ui.log.info(info.message);
          },
        });
        spin.stop(
          report.verdict === 'pass'
            ? 'Review passed'
            : `Action required (${report.blockingCount} blocking)`,
        );
        renderReviewRunCard(ui, report);
        if (report.verdict === 'pass') {
          ui.outro(ui.colors.green(`PASS · ${report.treeSha.slice(0, 12)}`));
          return 0;
        }
        ui.cancel(ui.colors.red(`ACTION REQUIRED · ${report.blockingCount} blocking finding(s)`));
        return 1;
      } catch (err: unknown) {
        spin.error('Review failed');
        renderBmfError(ui, errorMessage(err), 'Review run failed', {
          next: 'bmf doctor',
          ...(token === undefined ? {} : { secrets: [token] }),
        });
        return 1;
      }
    });

  const reviewCommand = Command.make('review', REVIEW_RUN_FLAGS, handleReviewRunAction).pipe(
    Command.withDescription('Review your current branch or inspect PR findings'),
    Command.withSubcommands([reviewStatusCommand, reviewFindingsCommand, reviewSubmitCommand]),
  );

  // ── Ship: push ────────────────────────────────────────────────────────────
  const pushCommand = Command.make(
    'push',
    {
      remote: Flag.optional(
        nonEmptyStringFlag('remote').pipe(
          Flag.withDescription('Git remote name to push to (default: upstream or origin)'),
        ),
      ),
      branch: Flag.optional(
        nonEmptyStringFlag('branch').pipe(
          Flag.withDescription('Branch or refspec to push'),
        ),
      ),
      forceWithLease: strictBoolFlag('force-with-lease').pipe(
        Flag.withDescription('Pass --force-with-lease to git push'),
      ),
      base: Flag.optional(
        nonEmptyStringFlag('base').pipe(
          Flag.withDescription(
            'Base git ref for merge-base delta (default: auto-detected from origin/HEAD or origin/main)',
          ),
        ),
      ),
      fresh: strictBoolFlag('fresh').pipe(
        Flag.withDescription('Bypass cached reviews and run a fresh review before pushing'),
      ),
      repo: Flag.optional(
        nonEmptyStringFlag('repo').pipe(
          Flag.withDescription('GitHub repository (owner/repo); defaults to origin remote'),
        ),
      ),
      tenant: Flag.optional(
        nonEmptyStringFlag('tenant').pipe(
          Flag.withDescription('Explicit Factory tenant ID override'),
        ),
      ),
      token: Flag.optional(
        nonEmptyStringFlag('token').pipe(
          Flag.withDescription('Explicit Bearer token override'),
        ),
      ),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription('Badmachines Factory server URL override'),
        ),
      ),
      json: jsonFlag(),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const remote = optionToUndefined(config.remote);
        const branch = optionToUndefined(config.branch);
        const baseRef = optionToUndefined(config.base);
        const repo = optionToUndefined(config.repo);
        const tenant = optionToUndefined(config.tenant);
        const token = optionToUndefined(config.token);
        const url = optionToUndefined(config.url);

        const basePushOpts = {
          ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
          forceWithLease: config.forceWithLease,
          fresh: config.fresh,
          ...(remote === undefined ? {} : { remote }),
          ...(branch === undefined ? {} : { branch }),
          ...(baseRef === undefined ? {} : { baseRef }),
          ...(repo === undefined ? {} : { repo }),
          ...(tenant === undefined ? {} : { tenant }),
          ...(token === undefined ? {} : { token }),
          ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
          ...(deps.processRunner === undefined ? {} : { runner: deps.processRunner }),
          ...(deps.reviewAdapters === undefined ? {} : { adapters: deps.reviewAdapters }),
          ...(deps.tempDirBase === undefined ? {} : { tempDirBase: deps.tempDirBase }),
        };

        if (config.json) {
          const report = await runBmfPush(basePushOpts);
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          return report.ok ? 0 : 1;
        }

        const ui = createCommandUi(deps);
        ui.intro('bmf push');
        const spin = ui.spinner('timer');
        spin.start('Checking review status');
        try {
          const report = await runBmfPush({
            ...basePushOpts,
            onStatusChecked: (status): void => {
              if (!config.fresh && status.attested && status.verdict === 'pass') {
                spin.message('Passing review found — pushing');
              }
            },
            onReviewStart: (): void => {
              spin.message('No passing review — running review');
            },
            onLocalReceiptCacheHit: (info): void => {
              spin.message(info.message);
              ui.log.info(info.message);
            },
            onPushStart: (argv): void => {
              spin.message(`Running git ${argv.join(' ')}`);
            },
          });

          if (report.pushed) {
            spin.stop(
              report.alreadyAttested ? 'Already reviewed — pushed' : 'Review passed and pushed',
            );
            if (report.review !== undefined) {
              renderReviewRunCard(ui, report.review);
            }
            renderPushSummaryCard(ui, report);
            ui.outro(ui.colors.green(`Pushed · ${report.headSha.slice(0, 12)}`));
            return 0;
          }

          spin.error(`Push aborted (${report.review?.blockingCount ?? 0} blocking finding(s))`);
          if (report.review !== undefined) {
            renderReviewRunCard(ui, report.review);
          }
          renderPushSummaryCard(ui, report);
          ui.cancel(
            ui.colors.red(
              `Push aborted · ${report.review?.blockingCount ?? 0} blocking finding(s) remain`,
            ),
          );
          return 1;
        } catch (err: unknown) {
          spin.error('Push failed');
          renderBmfError(ui, errorMessage(err), 'bmf push failed', {
            next: 'bmf review',
            ...(token === undefined ? {} : { secrets: [token] }),
          });
          return 1;
        }
      }),
  ).pipe(Command.withDescription('Review if needed and push only when checks pass'));

  // ── Ship: watch (PR/CI waiter + folded --listen / --exec streaming) ───────
  const watchCommand = Command.make(
    'watch',
    {
      repo: Flag.optional(
        nonEmptyStringFlag('repo').pipe(
          Flag.withDescription(
            'GitHub repository (owner/repo); auto-detected from origin remote in PR watch mode',
          ),
        ),
      ),
      currentRepo: strictBoolFlag('current-repo').pipe(
        Flag.withDescription("Auto-detect '--repo' from git remote origin for event modes"),
      ),
      tenant: Flag.optional(
        nonEmptyStringFlag('tenant').pipe(
          Flag.withDescription('Target Factory tenant ID (auto-resolved when omitted)'),
        ),
      ),
      pr: Flag.optional(
        boundedIntFlag('pr', 1, Number.MAX_SAFE_INTEGER).pipe(
          Flag.withDescription('Pull request number (auto-detected from active branch when omitted)'),
        ),
      ),
      sha: Flag.optional(
        nonEmptyStringFlag('sha').pipe(
          Flag.withDescription('Commit SHA or prefix (7-40 hex chars)'),
        ),
      ),
      until: Flag.optional(
        Flag.Literals('until', BMF_WATCH_UNTIL_MODES).pipe(
          Flag.withDescription(
            'Stop condition: settled (default in TTY), event (default in non-TTY/--json), failure, review, or merged',
          ),
        ),
      ),
      settleSeconds: nonNegativeNumberFlag('settle-seconds', MAX_WATCH_SETTLE_SECONDS).pipe(
        Flag.withDefault(DEFAULT_WATCH_SETTLE_SECONDS),
        Flag.withDescription(
          `Quiet window in seconds after the last passing check (default: ${DEFAULT_WATCH_SETTLE_SECONDS})`,
        ),
      ),
      noFailFast: strictBoolFlag('no-fail-fast').pipe(
        Flag.withDescription('Keep watching after the first failed check or changes_requested review'),
      ),
      types: Flag.optional(
        nonEmptyStringFlag('types').pipe(
          Flag.withDescription(
            'Comma-separated event types to match or stream (e.g. github.check_run.completed)',
          ),
        ),
      ),
      count: Flag.optional(
        boundedIntFlag('count', 1, MAX_EVENTS_WAIT_COUNT).pipe(
          Flag.withDescription(
            `Wait until N matching events arrive (default: ${DEFAULT_EVENTS_WAIT_COUNT} when --types is set)`,
          ),
        ),
      ),
      sinceSeq: Flag.optional(
        boundedIntFlag('since-seq', 0, Number.MAX_SAFE_INTEGER).pipe(
          Flag.withDescription('Replay persisted events strictly after this sequence number'),
        ),
      ),
      listen: strictBoolFlag('listen').pipe(
        Flag.withDescription('Stream matching events continuously until interrupted'),
      ),
      cursorFile: Flag.optional(
        nonEmptyStringFlag('cursor-file').pipe(
          Flag.withDescription('Persist last processed event seq atomically for safe restarts'),
        ),
      ),
      jsonl: strictBoolFlag('jsonl').pipe(
        Flag.withDescription('Emit one compact JSON event per line in --listen mode'),
      ),
      exec: Flag.optional(
        nonEmptyStringFlag('exec').pipe(
          Flag.withDescription(
            'Stream events and invoke handler sequentially with event JSON on stdin',
          ),
        ),
      ),
      execTimeout: Flag.optional(
        positiveNumberFlag('exec-timeout', MAX_EXEC_TIMEOUT_SECONDS).pipe(
          Flag.withDescription(
            `Per-event '--exec' timeout in seconds (default: ${DEFAULT_EXEC_TIMEOUT_SECONDS})`,
          ),
        ),
      ),
      timeout: nonNegativeNumberFlag('timeout', MAX_WATCH_TIMEOUT_SECONDS).pipe(
        Flag.withDefault(DEFAULT_WATCH_TIMEOUT_SECONDS),
        Flag.withDescription(
          `Timeout in seconds before exiting with code ${WATCH_TIMEOUT_EXIT_CODE} (0 = no timeout, default: ${DEFAULT_WATCH_TIMEOUT_SECONDS})`,
        ),
      ),
      token: Flag.optional(
        nonEmptyStringFlag('token').pipe(
          Flag.withDescription('Explicit Bearer token override'),
        ),
      ),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription('Badmachines Factory server URL override'),
        ),
      ),
      json: jsonFlag(),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const repo = optionToUndefined(config.repo);
        const tenant = optionToUndefined(config.tenant);
        const prNumber = optionToUndefined(config.pr);
        const headSha = optionToUndefined(config.sha);
        const explicitUntil: BmfWatchUntilMode | undefined = optionToUndefined(config.until);
        const types = optionToUndefined(config.types);
        const count = optionToUndefined(config.count);
        const sinceSeq = optionToUndefined(config.sinceSeq);
        const cursorFile = optionToUndefined(config.cursorFile);
        const execCommand = optionToUndefined(config.exec);
        const execTimeout = optionToUndefined(config.execTimeout);
        const token = optionToUndefined(config.token);
        const url = optionToUndefined(config.url);

        const isListenMode = config.listen || execCommand !== undefined;
        const isEventWaitMode = !isListenMode && (types !== undefined || count !== undefined);
        const isInteractiveTty =
          deps.isTty ?? (deps.writeStdout === undefined && process.stdout.isTTY === true);

        if (isListenMode) {
          if (explicitUntil !== undefined || config.noFailFast || count !== undefined) {
            throw new PermanentFactoryError(
              "Streaming mode ('--listen' / '--exec') cannot be combined with '--until', '--no-fail-fast', or '--count'",
            );
          }
          if (execTimeout !== undefined && execCommand === undefined) {
            throw new PermanentFactoryError("Flag '--exec-timeout' requires '--exec'");
          }
          const emitJsonl = config.jsonl || (execCommand === undefined && !isInteractiveTty);
          const ui = !emitJsonl && execCommand === undefined ? createCommandUi(deps) : undefined;
          await runBmfEventsListen({
            ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
            ...(tenant === undefined ? {} : { tenant }),
            ...(repo === undefined ? {} : { repo }),
            currentRepo: config.currentRepo,
            ...(prNumber === undefined ? {} : { prNumber }),
            ...(headSha === undefined ? {} : { headSha }),
            ...(types === undefined ? {} : { types }),
            ...(sinceSeq === undefined ? {} : { sinceSeq }),
            ...(cursorFile === undefined ? {} : { cursorFile }),
            ...(execCommand === undefined ? {} : { execCommand }),
            execTimeoutSeconds: execTimeout ?? DEFAULT_EXEC_TIMEOUT_SECONDS,
            ...(token === undefined ? {} : { token }),
            ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
            ...(deps.execGit === undefined ? {} : { execGit: deps.execGit }),
            ...(deps.signal === undefined ? {} : { signal: deps.signal }),
            ...(deps.eventsExecRunner === undefined ? {} : { execRunner: deps.eventsExecRunner }),
            ...(deps.eventsReconnectBaseDelayMs === undefined
              ? {}
              : { reconnectBaseDelayMs: deps.eventsReconnectBaseDelayMs }),
            ...(deps.eventsReconnectMaxDelayMs === undefined
              ? {}
              : { reconnectMaxDelayMs: deps.eventsReconnectMaxDelayMs }),
            ...(deps.eventsRandom === undefined ? {} : { random: deps.eventsRandom }),
            ...(deps.installSignalHandlers === undefined
              ? {}
              : { installSignalHandlers: deps.installSignalHandlers }),
            onEvent: (event: ReceivedFactoryEvent): void => {
              if (emitJsonl) {
                writeStdout(`${JSON.stringify(event)}\n`);
                return;
              }
              if (ui !== undefined) {
                writeStdout(`${formatEventsListenLine(event, ui.colors)}\n`);
              }
            },
            onExecError: (message: string): void => {
              writeStderr(`[bmf watch] ${scrubCliText(message, [], token === undefined ? [] : [token])}\n`);
            },
            onReconnect: (info): void => {
              const seqNote =
                info.lastSeenSeq === undefined ? '' : ` (Last-Event-ID=${info.lastSeenSeq})`;
              writeStderr(
                `[bmf watch] stream interrupted (${info.reason}); reconnecting in ${info.delayMs}ms${seqNote}\n`,
              );
            },
          });
          return 0;
        }

        if (cursorFile !== undefined || config.jsonl || execTimeout !== undefined) {
          throw new PermanentFactoryError(
            "Flags '--cursor-file', '--jsonl', and '--exec-timeout' require '--listen' (or '--exec')",
          );
        }

        if (isEventWaitMode) {
          if (explicitUntil !== undefined || config.noFailFast) {
            throw new PermanentFactoryError(
              "Event wait flags ('--types' / '--count') cannot be combined with '--until' or '--no-fail-fast'",
            );
          }
          const emitJson = config.json || !isInteractiveTty;
          const expectedCount = count ?? DEFAULT_EVENTS_WAIT_COUNT;
          const baseWaitOpts = {
            ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
            ...(tenant === undefined ? {} : { tenant }),
            ...(repo === undefined ? {} : { repo }),
            currentRepo: config.currentRepo,
            ...(prNumber === undefined ? {} : { prNumber }),
            ...(headSha === undefined ? {} : { headSha }),
            ...(types === undefined ? {} : { types }),
            ...(sinceSeq === undefined ? {} : { sinceSeq }),
            ...(token === undefined ? {} : { token }),
            ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
            ...(deps.execGit === undefined ? {} : { execGit: deps.execGit }),
            ...(deps.signal === undefined ? {} : { signal: deps.signal }),
            ...(deps.eventsReconnectBaseDelayMs === undefined
              ? {}
              : { reconnectBaseDelayMs: deps.eventsReconnectBaseDelayMs }),
            ...(deps.eventsReconnectMaxDelayMs === undefined
              ? {}
              : { reconnectMaxDelayMs: deps.eventsReconnectMaxDelayMs }),
            ...(deps.eventsRandom === undefined ? {} : { random: deps.eventsRandom }),
            timeoutSeconds: config.timeout,
            count: expectedCount,
            onReconnect: (info: {
              readonly attempt: number;
              readonly delayMs: number;
              readonly reason: string;
              readonly lastSeenSeq?: number;
            }): void => {
              const seqNote =
                info.lastSeenSeq === undefined ? '' : ` (Last-Event-ID=${info.lastSeenSeq})`;
              writeStderr(
                `[bmf watch] stream interrupted (${info.reason}); reconnecting in ${info.delayMs}ms${seqNote}\n`,
              );
            },
          };

          if (emitJson) {
            const result = await runBmfEventsWait(baseWaitOpts);
            writeStdout(`${JSON.stringify(result, null, 2)}\n`);
            return result.exitCode;
          }

          const ui = createCommandUi(deps);
          ui.intro('bmf watch');
          const spin = ui.spinner('timer');
          spin.start(
            `Waiting for ${expectedCount} matching ${expectedCount === 1 ? 'event' : 'events'}`,
          );
          try {
            const result = await runBmfEventsWait({
              ...baseWaitOpts,
              onEvent: (event: ReceivedFactoryEvent, receivedCount: number): void => {
                spin.message(
                  `Received ${receivedCount}/${expectedCount} · ${event.type}${event.seq === undefined ? '' : ` #${event.seq}`}`,
                );
              },
            });
            if (result.ok) {
              spin.stop(
                `Received ${result.count} matching ${result.count === 1 ? 'event' : 'events'}`,
              );
              renderEventsWaitSummary(ui, result);
              ui.outro(ui.colors.green(`Ready · ${formatDisplayHost(result.serverUrl)}`));
              return 0;
            }
            spin.error(`Timed out after ${result.timeoutSeconds}s`);
            renderEventsWaitSummary(ui, result);
            ui.cancel(ui.colors.yellow(result.error));
            return EVENTS_WAIT_TIMEOUT_EXIT_CODE;
          } catch (err: unknown) {
            spin.error('Watch failed');
            renderBmfError(ui, errorMessage(err), 'Watch failed', {
              next: 'bmf doctor',
              ...(token === undefined ? {} : { secrets: [token] }),
            });
            return 1;
          }
        }

        if (config.currentRepo) {
          throw new PermanentFactoryError(
            "Flag '--current-repo' is only for '--listen' / '--types' modes (default watch auto-detects repo)",
          );
        }

        const emitJson = config.json || !isInteractiveTty;
        const until: BmfWatchUntilMode = explicitUntil ?? (emitJson ? 'event' : 'settled');

        const baseWatchOpts = {
          ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
          ...(repo === undefined ? {} : { repo }),
          ...(tenant === undefined ? {} : { tenant }),
          ...(prNumber === undefined ? {} : { prNumber }),
          ...(headSha === undefined ? {} : { headSha }),
          until,
          settleSeconds: config.settleSeconds,
          failFast: !config.noFailFast,
          ...(sinceSeq === undefined ? {} : { sinceSeq }),
          timeoutSeconds: config.timeout,
          ...(token === undefined ? {} : { token }),
          ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
          ...(deps.execGit === undefined ? {} : { execGit: deps.execGit }),
          ...(deps.watchResolvePr === undefined ? {} : { resolvePr: deps.watchResolvePr }),
          ...(deps.signal === undefined ? {} : { signal: deps.signal }),
          ...(deps.eventsReconnectBaseDelayMs === undefined
            ? {}
            : { reconnectBaseDelayMs: deps.eventsReconnectBaseDelayMs }),
          ...(deps.eventsReconnectMaxDelayMs === undefined
            ? {}
            : { reconnectMaxDelayMs: deps.eventsReconnectMaxDelayMs }),
          ...(deps.eventsRandom === undefined ? {} : { random: deps.eventsRandom }),
          ...(deps.installSignalHandlers === undefined
            ? {}
            : { installSignalHandlers: deps.installSignalHandlers }),
          onReconnect: (info: {
            readonly attempt: number;
            readonly delayMs: number;
            readonly reason: string;
            readonly lastSeenSeq?: number;
          }): void => {
            const seqNote =
              info.lastSeenSeq === undefined ? '' : ` (Last-Event-ID=${info.lastSeenSeq})`;
            writeStderr(
              `[bmf watch] stream interrupted (${info.reason}); reconnecting in ${info.delayMs}ms${seqNote}\n`,
            );
          },
        };

        if (emitJson) {
          const result = await runBmfWatch(baseWatchOpts);
          writeStdout(`${JSON.stringify(result, null, 2)}\n`);
          return result.exitCode;
        }

        const ui = createCommandUi(deps);
        ui.intro('bmf watch');
        let activeSpinner: clack.SpinnerResult | undefined = ui.spinner('dots');
        activeSpinner.start('Resolving active PR and connecting to Factory');

        try {
          const result = await runBmfWatch({
            ...baseWatchOpts,
            onResolved: (target: WatchResolvedTarget): void => {
              const shaPart = target.headSha === undefined ? '' : ` · ${target.headSha.slice(0, 7)}`;
              activeSpinner?.stop(
                `Watching ${target.repo}#${target.prNumber}${shaPart} · until=${target.until} · ${formatDisplayHost(target.serverUrl)}`,
              );
              activeSpinner = undefined;
            },
            onEvent: (event: ReceivedFactoryEvent, details: WatchEventDetails): void => {
              const line = formatWatchEventLine(event, ui.colors);
              if (
                (details.kind === 'check_run' && details.failed) ||
                (details.kind === 'pr_reviewed' && details.changesRequested) ||
                (details.kind === 'review_findings' && details.blocking)
              ) {
                ui.log.error(line);
                return;
              }
              if (
                (details.kind === 'check_run' && details.passed) ||
                (details.kind === 'pr_reviewed' && details.approved) ||
                (details.kind === 'review_findings' && details.approved) ||
                (details.kind === 'pr_closed' && details.merged)
              ) {
                ui.log.success(line);
                return;
              }
              ui.log.step(line);
            },
          });

          activeSpinner?.stop('Watch complete');
          activeSpinner = undefined;
          renderWatchSummary(ui, result);
          if (result.ok) {
            ui.outro(ui.colors.green(result.summary));
          } else if (result.timedOut || result.interrupted) {
            ui.cancel(ui.colors.yellow(result.summary));
          } else {
            ui.cancel(ui.colors.red(result.summary));
          }
          return result.exitCode;
        } catch (err: unknown) {
          activeSpinner?.error('Watch failed');
          activeSpinner = undefined;
          renderBmfError(ui, errorMessage(err), 'Watch failed', {
            next: 'bmf doctor',
            ...(token === undefined ? {} : { secrets: [token] }),
          });
          return 1;
        }
      }),
  ).pipe(
    Command.withDescription(
      'Wait for PR checks/reviews or stream events (--listen, --exec)',
    ),
  );

  // ── Plan & Memory: tasks (default/list, new, link) ────────────────────────
  const tasksCommand = createTasksCommand({
    writeStdout,
    writeStderr,
    resolvePort: resolveWorkGraphPort,
    ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
    ...(deps.execGit === undefined ? {} : { execGit: deps.execGit }),
    renderTasks: (frontier, rollup): void => {
      const ui = createCommandUi(deps);
      const coveredPrs = new Set(frontier.activeItems.flatMap((item) => item.linkedChangeIds));
      const activeCount =
        frontier.activeItems.length +
        frontier.active.filter((pr): boolean => !coveredPrs.has(pr.id)).length;
      ui.intro('bmf tasks');
      renderTasksReport(ui, frontier, rollup);
      ui.outro(
        `${frontier.ready.length} ready · ${activeCount} active · ${frontier.blocked.length} blocked`,
      );
    },
    renderCreated: (created): void => {
      const ui = createCommandUi(deps);
      ui.intro('bmf tasks new');
      renderTasksCreatedCard(ui, created);
      ui.outro(ui.colors.green(`Created #${created.id}`));
    },
    renderLinked: (linked): void => {
      const ui = createCommandUi(deps);
      ui.intro('bmf tasks link');
      renderTasksLinkedCard(ui, linked);
      ui.outro(ui.colors.green(`Linked #${linked.id}`));
    },
    listBacklog: (input) =>
      listFactoryBacklog({
        ...buildBaseAuthOptions(deps, undefined, writeStdout, writeStderr),
        ...input,
      }),
    dispatchBacklog: (input) =>
      dispatchFactoryBacklog({
        ...buildBaseAuthOptions(deps, undefined, writeStdout, writeStderr),
        ...input,
      }),
    claimTask: (input) =>
      claimFactoryTask({
        ...buildBaseAuthOptions(deps, undefined, writeStdout, writeStderr),
        ...input,
      }),
    advanceTask: (input) =>
      advanceFactoryTask({
        ...buildBaseAuthOptions(deps, undefined, writeStdout, writeStderr),
        ...input,
      }),
    renderBacklog: (report): void => {
      const ui = createCommandUi(deps);
      ui.intro('bmf tasks backlog');
      renderTasksBacklogCard(ui, report);
      ui.outro(`${report.count} ready`);
    },
    renderDispatched: (report): void => {
      const ui = createCommandUi(deps);
      ui.intro('bmf tasks dispatch');
      renderTasksDispatchCard(ui, report);
      ui.outro(ui.colors.green(`Dispatched ${report.session.sessionId}`));
    },
    renderTaskAction: (title, sessionId, payload): void => {
      const ui = createCommandUi(deps);
      ui.intro('bmf tasks');
      renderTasksActionCard(ui, title, sessionId, payload);
      ui.outro(sessionId);
    },
  });

  // ── Plan & Memory: memory (ingest, reset, search) ─────────────────────────
  const memoryIngestCommand = Command.make(
    'ingest',
    {
      tenant: Flag.optional(
        nonEmptyStringFlag('tenant').pipe(
          Flag.withDescription(
            'Target a specific Factory tenant ID when your account belongs to multiple tenants',
          ),
        ),
      ),
      repo: Flag.optional(
        nonEmptyStringFlag('repo').pipe(
          Flag.withDescription(
            'Filter sessions to a repository (owner/repo), or set target repo with --path',
          ),
        ),
      ),
      org: Flag.optional(
        nonEmptyStringFlag('org').pipe(
          Flag.withDescription('Filter sessions to repositories owned by a GitHub organization'),
        ),
      ),
      harness: Flag.optional(
        Flag.Literals('harness', TRANSCRIPT_FORMATS).pipe(
          Flag.withDescription('Filter discovery to a single coding-agent harness'),
        ),
      ),
      filePath: Flag.optional(
        nonEmptyStringFlag('path').pipe(
          Flag.withDescription('Ingest a single explicit local transcript file'),
        ),
      ),
      includeSubagents: strictBoolFlag('include-subagents').pipe(
        Flag.withDescription('Include Claude Code subagent transcripts under subagents/'),
      ),
      includeOrgRepos: strictBoolFlag('include-org-repos').pipe(
        Flag.withDescription(
          'Include transcripts from unregistered repositories owned by your tenant org',
        ),
      ),
      includeHomeSessions: strictBoolFlag('include-home-sessions').pipe(
        Flag.withDescription('Include sessions started from your home directory at tenant scope'),
      ),
      dryRun: strictBoolFlag('dry-run').pipe(
        Flag.withDescription('Discover, attribute, and hash sessions without uploading'),
      ),
      yes: strictBoolFlag('yes').pipe(
        Flag.withAlias('y'),
        Flag.withDescription('Skip interactive preview confirmation and upload immediately'),
      ),
      force: strictBoolFlag('force').pipe(
        Flag.withDescription('Re-upload sessions even when already synced locally'),
      ),
      json: jsonFlag(),
      concurrency: boundedIntFlag('concurrency', 1, 16).pipe(
        Flag.withDefault(DEFAULT_INGEST_CONCURRENCY),
        Flag.withDescription(
          `Maximum concurrent uploads (1-16, default: ${DEFAULT_INGEST_CONCURRENCY})`,
        ),
      ),
      wait: strictBoolFlag('wait').pipe(
        Flag.withDescription('Wait for server-side indexing to finish instead of returning once packs are durably queued'),
      ),
      archiveMode: Flag.optional(
        Flag.Literals('archive-mode', ['parquet', 'jwe_legacy']).pipe(
          Flag.withDescription('Upload mode: parquet (default) or jwe_legacy'),
        ),
      ),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription('Badmachines Factory server URL override'),
        ),
      ),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const tenant = optionToUndefined(config.tenant);
        const repo = optionToUndefined(config.repo);
        const org = optionToUndefined(config.org);
        const harness: TranscriptFormat | undefined = optionToUndefined(config.harness);
        const filePath = optionToUndefined(config.filePath);
        const archiveMode = optionToUndefined(config.archiveMode);
        const url = optionToUndefined(config.url);

        const abortController = new AbortController();
        let interruptedSignal: 'SIGINT' | 'SIGTERM' | undefined;
        let activeSpinner: clack.SpinnerResult | undefined;
        let activeProgress: clack.ProgressResult | undefined;
        const handleInterrupt = (sig: 'SIGINT' | 'SIGTERM'): void => {
          if (interruptedSignal !== undefined) {
            return;
          }
          interruptedSignal = sig;
          abortController.abort();
          activeSpinner?.cancel(`Interrupted (${sig})`);
          activeSpinner = undefined;
          activeProgress?.cancel(`Interrupted (${sig})`);
          activeProgress = undefined;
        };
        const onSigint = (): void => {
          handleInterrupt('SIGINT');
        };
        const onSigterm = (): void => {
          handleInterrupt('SIGTERM');
        };
        process.on('SIGINT', onSigint);
        process.on('SIGTERM', onSigterm);

        const baseIngestOpts: FactoryIngestOptions = {
          ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
          ...(tenant === undefined ? {} : { tenant }),
          ...(repo === undefined ? {} : { repo }),
          ...(org === undefined ? {} : { org }),
          ...(harness === undefined ? {} : { harness }),
          ...(filePath === undefined ? {} : { filePath }),
          includeSubagents: config.includeSubagents,
          includeOrgRepos: config.includeOrgRepos,
          includeHomeSessions: config.includeHomeSessions,
          dryRun: config.dryRun,
          force: config.force,
          concurrency: config.concurrency,
          wait: config.wait,
          signal: abortController.signal,
          ...(archiveMode === undefined ? {} : { archiveMode }),
          ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
          ...(deps.execGit === undefined ? {} : { execGit: deps.execGit }),
          ...(deps.pollTimeoutMs === undefined ? {} : { pollTimeoutMs: deps.pollTimeoutMs }),
          ...(deps.pollIntervalMs === undefined ? {} : { pollIntervalMs: deps.pollIntervalMs }),
        };

        try {
          if (config.json) {
            const report = await runFactoryIngest(baseIngestOpts);
            writeStdout(`${JSON.stringify(report, null, 2)}\n`);
            if (interruptedSignal !== undefined) {
              return interruptedSignal === 'SIGINT' ? 130 : 143;
            }
            return report.ok ? 0 : 1;
          }

          const ui = createCommandUi(deps);
          ui.intro(config.dryRun ? 'bmf memory ingest · dry run' : 'bmf memory ingest');

          const isInteractive =
            deps.isTty ??
            (deps.writeStdout === undefined &&
              process.stdout.isTTY === true &&
              process.stdin.isTTY === true);
          const shouldConfirm =
            !config.json &&
            !config.dryRun &&
            !config.yes &&
            (deps.confirmPrompt !== undefined || isInteractive);

          const confirmUpload = shouldConfirm
            ? async (preview: FactoryIngestPreview): Promise<boolean> => {
                activeSpinner?.stop('Preview ready');
                activeSpinner = undefined;
                renderIngestPreview(ui, preview);
                const host =
                  preview.serverUrl === undefined ? undefined : formatDisplayHost(preview.serverUrl);
                const promptMsg = `Redact, encrypt, and upload ${preview.eligibleCount} ${preview.eligibleCount === 1 ? 'transcript' : 'transcripts'}${host === undefined ? '' : ` to ${host}`}?`;
                return (
                  deps.confirmPrompt ?? ((msg: string): Promise<boolean> => ui.confirm(msg, true))
                )(promptMsg);
              }
            : undefined;

          const onProgress = (event: FactoryIngestProgressEvent): void => {
            if (interruptedSignal !== undefined) {
              return;
            }
            switch (event.stage) {
              case 'filtering_repos': {
                activeSpinner = ui.spinner('dots');
                activeSpinner.start(
                  `Loading registered repos from ${formatDisplayHost(event.serverUrl)}`,
                );
                return;
              }
              case 'repos_resolved': {
                activeSpinner?.stop(
                  `Scoped to ${event.registeredCount} registered ${event.registeredCount === 1 ? 'repo' : 'repos'}`,
                );
                activeSpinner = undefined;
                return;
              }
              case 'discovering': {
                activeSpinner = ui.spinner('dots');
                activeSpinner.start('Discovering local transcripts');
                return;
              }
              case 'discovered': {
                activeSpinner?.stop(
                  `Found ${event.total} local ${event.total === 1 ? 'transcript' : 'transcripts'}`,
                );
                activeSpinner = undefined;
                return;
              }
              case 'processing_start': {
                activeProgress = ui.progress({ max: event.total, indicator: 'timer' });
                activeProgress.start(
                  event.dryRun
                    ? `Scanning & redacting 0/${event.total}`
                    : `Redacting & uploading 0/${event.total}`,
                );
                return;
              }
              case 'status': {
                const suffix =
                  event.filePath === undefined
                    ? event.repo === undefined
                      ? ''
                      : ` · ${event.repo}`
                    : ` · ${formatProgressFileLabel(event.filePath, event.repo)}`;
                activeProgress?.message(`${event.message}${suffix}`);
                return;
              }
              case 'file_done': {
                const label = formatProgressFileLabel(event.filePath, event.repo);
                activeProgress?.advance(1, `${event.completed}/${event.total} · ${label}`);
                if (event.completed >= event.total) {
                  activeProgress?.stop(
                    `Processed ${event.total} ${event.total === 1 ? 'transcript' : 'transcripts'}`,
                  );
                  activeProgress = undefined;
                }
                return;
              }
              default: {
                const unreachable: never = event;
                throw new Error(`Unexpected ingest progress event: ${String(unreachable)}`);
              }
            }
          };

          try {
            const report = await runFactoryIngest({
              ...baseIngestOpts,
              onProgress,
              ...(confirmUpload === undefined ? {} : { confirmUpload }),
            });
            if (interruptedSignal !== undefined) {
              ui.cancel(`Ingest interrupted (${interruptedSignal})`);
              return interruptedSignal === 'SIGINT' ? 130 : 143;
            }
            activeSpinner?.stop('Done');
            activeSpinner = undefined;
            activeProgress?.stop('Done');
            activeProgress = undefined;
            if (report.cancelled === true) {
              ui.cancel('Ingest cancelled — no files uploaded');
              return 0;
            }
            renderIngestSummary(ui, report);
            return report.ok ? 0 : 1;
          } catch (err: unknown) {
            if (interruptedSignal !== undefined) {
              activeSpinner?.cancel(`Interrupted (${interruptedSignal})`);
              activeSpinner = undefined;
              activeProgress?.cancel(`Interrupted (${interruptedSignal})`);
              activeProgress = undefined;
              ui.cancel(`Ingest interrupted (${interruptedSignal})`);
              return interruptedSignal === 'SIGINT' ? 130 : 143;
            }
            activeSpinner?.error('Ingest failed');
            activeSpinner = undefined;
            activeProgress?.error('Ingest failed');
            activeProgress = undefined;
            renderBmfError(ui, errorMessage(err), 'Ingest failed', { next: 'bmf doctor' });
            return 1;
          }
        } finally {
          process.off('SIGINT', onSigint);
          process.off('SIGTERM', onSigterm);
        }
      }),
  ).pipe(Command.withDescription('Ingest local coding-agent sessions into Factory memory'));

  const memorySearchCommand = Command.make(
    'search',
    {
      query: Argument.String('query').pipe(
        Argument.withDescription('Search query text'),
      ),
      repo: Flag.optional(
        nonEmptyStringFlag('repo').pipe(
          Flag.withDescription('Repository (owner/repo); auto-detected from origin remote'),
        ),
      ),
      tenant: Flag.optional(
        nonEmptyStringFlag('tenant').pipe(
          Flag.withDescription('Explicit Factory tenant ID override'),
        ),
      ),
      limit: boundedIntFlag('limit', 1, MAX_MEMORY_SEARCH_LIMIT).pipe(
        Flag.withDefault(DEFAULT_MEMORY_SEARCH_LIMIT),
        Flag.withDescription(
          `Maximum results to return (1-${MAX_MEMORY_SEARCH_LIMIT}, default: ${DEFAULT_MEMORY_SEARCH_LIMIT})`,
        ),
      ),
      kind: Flag.String('kind').pipe(
        Flag.atLeast(0),
        Flag.withDescription(
          `Filter fact kinds (repeatable/CSV: ${MEMORY_FACT_KINDS.join(', ')})`,
        ),
      ),
      files: Flag.String('files').pipe(
        Flag.atLeast(0),
        Flag.withDescription('Filter results touching specific file paths'),
      ),
      symbols: Flag.String('symbols').pipe(
        Flag.atLeast(0),
        Flag.withDescription('Filter results referencing specific symbols'),
      ),
      noTurns: strictBoolFlag('no-turns').pipe(
        Flag.withDescription('Omit transcript and Slack excerpts from results'),
      ),
      token: Flag.optional(
        nonEmptyStringFlag('token').pipe(
          Flag.withDescription('Explicit Bearer token override'),
        ),
      ),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription('Badmachines Factory server URL override'),
        ),
      ),
      json: jsonFlag(),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const repo = optionToUndefined(config.repo);
        const tenantId = optionToUndefined(config.tenant);
        const token = optionToUndefined(config.token);
        const url = optionToUndefined(config.url);
        const kinds = parseMemoryFactKinds(config.kind);
        const files = splitCsvValues(config.files);
        const symbols = splitCsvValues(config.symbols);

        const searchOpts = {
          ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
          query: config.query,
          limit: config.limit,
          includeTurns: !config.noTurns,
          ...(repo === undefined ? {} : { repo }),
          ...(tenantId === undefined ? {} : { tenantId }),
          ...(kinds.length === 0 ? {} : { kinds }),
          ...(files.length === 0 ? {} : { files }),
          ...(symbols.length === 0 ? {} : { symbols }),
          ...(token === undefined ? {} : { token }),
          ...(deps.cwd === undefined ? {} : { cwd: deps.cwd }),
          ...(deps.execGit === undefined ? {} : { execGit: deps.execGit }),
        };

        if (config.json) {
          const report = await runBmfMemorySearch(searchOpts);
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          return 0;
        }

        const ui = createCommandUi(deps);
        ui.intro('bmf memory search');
        const spin = ui.spinner('dots');
        spin.start('Searching memory');
        try {
          const report = await runBmfMemorySearch(searchOpts);
          spin.stop(
            `${report.facts.length} facts · ${report.checkpoints.length} checkpoints · ${report.sourceCards.length} excerpts`,
          );
          renderMemorySearchResults(ui, report);
          ui.outro(report.repo);
          return 0;
        } catch (err: unknown) {
          spin.error('Search failed');
          const msg = errorMessage(err);
          const nextHint = /tenantid/i.test(msg)
            ? 'pass --tenant <tenant-id> or run inside a registered repo'
            : 'bmf auth status';
          renderBmfError(ui, msg, 'Memory search failed', {
            next: nextHint,
            ...(token === undefined ? {} : { secrets: [token] }),
          });
          return 1;
        }
      }),
  ).pipe(Command.withDescription('Search stored facts, checkpoints, and session excerpts'));

  const memoryResetCommand = Command.make(
    'reset',
    {
      tenant: nonEmptyStringFlag('tenant').pipe(
        Flag.withDescription('Target Factory tenant ID to reset'),
      ),
      repo: Flag.optional(
        nonEmptyStringFlag('repo').pipe(
          Flag.withDescription('Optional repository (owner/repo) to narrow reset scope'),
        ),
      ),
      reason: Flag.optional(
        nonEmptyStringFlag('reason').pipe(
          Flag.withDescription('Audit reason (required unless --dry-run)'),
        ),
      ),
      dryRun: strictBoolFlag('dry-run').pipe(
        Flag.withDescription('Preview blast-radius counts without deleting data'),
      ),
      keepObjects: strictBoolFlag('keep-objects').pipe(
        Flag.withDescription('Retain archive objects after deleting catalog rows'),
      ),
      yes: strictBoolFlag('yes').pipe(
        Flag.withAlias('y'),
        Flag.withDescription('Skip interactive confirmation (required for scripts and --json)'),
      ),
      noWait: strictBoolFlag('no-wait').pipe(
        Flag.withDescription('Return immediately when background cleanup starts'),
      ),
      token: Flag.optional(
        nonEmptyStringFlag('token').pipe(
          Flag.withDescription('Explicit Bearer token override'),
        ),
      ),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription('Badmachines Factory server URL override'),
        ),
      ),
      json: jsonFlag(),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const repo = optionToUndefined(config.repo);
        const reason = optionToUndefined(config.reason);
        const token = optionToUndefined(config.token);
        const url = optionToUndefined(config.url);

        const baseResetOpts = {
          ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
          tenantId: config.tenant,
          dryRun: config.dryRun,
          keepObjects: config.keepObjects,
          noWait: config.noWait,
          ...(repo === undefined ? {} : { repo }),
          ...(reason === undefined ? {} : { reason }),
          ...(token === undefined ? {} : { token }),
          ...(deps.pollIntervalMs === undefined ? {} : { pollIntervalMs: deps.pollIntervalMs }),
          ...(deps.pollTimeoutMs === undefined ? {} : { pollTimeoutMs: deps.pollTimeoutMs }),
        };

        if (config.json) {
          if (!config.dryRun && !config.yes) {
            throw new PermanentFactoryError(
              'Refusing destructive memory reset in --json mode without --yes. Re-run with --dry-run to preview or pass --yes to confirm.',
            );
          }
          const report = await runBmfMemoryReset(baseResetOpts);
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          return report.ok ? 0 : 1;
        }

        const ui = createCommandUi(deps);
        ui.intro(config.dryRun ? 'bmf memory reset · dry run' : 'bmf memory reset');

        if (!config.dryRun && reason === undefined) {
          renderBmfError(
            ui,
            "Missing required '--reason' flag (required unless '--dry-run' is set)",
            'Missing reason',
            { next: `bmf memory reset --tenant ${config.tenant} --dry-run` },
          );
          return 1;
        }

        const isInteractive =
          deps.isTty ??
          (deps.writeStdout === undefined &&
            process.stdout.isTTY === true &&
            process.stdin.isTTY === true);

        if (!config.dryRun && !config.yes && deps.textPrompt === undefined && !isInteractive) {
          renderBmfError(
            ui,
            'Refusing destructive memory reset in non-interactive mode without --yes. Re-run with --dry-run to preview or pass --yes to confirm.',
            'Confirmation required',
            { next: `bmf memory reset --tenant ${config.tenant} --dry-run` },
          );
          return 1;
        }

        let activeSpinner: clack.SpinnerResult | undefined = ui.spinner('dots');
        activeSpinner.start(`Computing blast radius for ${config.tenant}`);

        const confirmReset =
          !config.dryRun && !config.yes
            ? async (
                preview: BmfMemoryResetDryRunReport,
              ): Promise<BmfMemoryResetConfirmationDecision> => {
                activeSpinner?.stop('Blast-radius preview ready');
                activeSpinner = undefined;
                renderMemoryResetPreview(ui, preview, { keepObjects: config.keepObjects });
                const targetScope =
                  preview.repo === null
                    ? `all memory for tenant "${preview.tenantId}"`
                    : `memory for ${preview.repo} in tenant "${preview.tenantId}"`;
                const promptMsg = `Type "${preview.tenantId}" to permanently wipe ${targetScope}`;
                const typed =
                  deps.textPrompt !== undefined
                    ? await deps.textPrompt(promptMsg, preview.tenantId)
                    : await ui.text(promptMsg, { placeholder: preview.tenantId });
                if (typed === null) {
                  return {
                    confirmed: false,
                    cancelMessage: 'Memory reset cancelled — no data was deleted',
                  };
                }
                if (typed.trim() !== preview.tenantId) {
                  return {
                    confirmed: false,
                    cancelMessage: `Confirmation mismatch (expected "${preview.tenantId}") — memory reset cancelled, no data was deleted`,
                  };
                }
                return { confirmed: true };
              }
            : undefined;

        try {
          const report = await runBmfMemoryReset({
            ...baseResetOpts,
            ...(confirmReset === undefined ? {} : { confirmReset }),
            onExecuteStart: (): void => {
              activeSpinner?.stop('Blast-radius preview ready');
              activeSpinner = ui.spinner('dots');
              activeSpinner.start(`Resetting memory for ${config.tenant}`);
            },
            onPollStart: (operationId): void => {
              if (activeSpinner === undefined) {
                activeSpinner = ui.spinner('timer');
                activeSpinner.start(`Waiting for async archive cleanup (${operationId})`);
              } else {
                activeSpinner.message(`Waiting for async archive cleanup (${operationId})`);
              }
            },
            onPollUpdate: (operation, polls): void => {
              activeSpinner?.message(
                `Operation ${operation.operationId}: ${operation.status} ${ui.colors.dim(`(poll #${polls})`)}`,
              );
            },
          });

          if (report.dryRun) {
            activeSpinner?.stop('Dry run complete');
            activeSpinner = undefined;
            renderMemoryResetPreview(ui, report, { keepObjects: config.keepObjects });
            ui.outro(
              `Dry run complete — no data deleted (${report.objectCount} archive object(s) in scope)`,
            );
            return 0;
          }

          if (report.cancelled) {
            activeSpinner?.clear();
            activeSpinner = undefined;
            ui.cancel(report.cancelMessage ?? 'Memory reset cancelled — no data was deleted');
            return 0;
          }

          if (report.status === 'running') {
            activeSpinner?.stop('Reset accepted (async cleanup running)');
            activeSpinner = undefined;
            renderMemoryResetSummary(ui, report);
            ui.outro(
              ui.colors.yellow(
                `Async cleanup running · track with bmf platform ops --watch ${report.operationId}`,
              ),
            );
            return 0;
          }

          if (report.ok) {
            activeSpinner?.stop('Memory reset complete');
            activeSpinner = undefined;
            renderMemoryResetSummary(ui, report);
            ui.outro(ui.colors.green(`Reset complete · ${report.tenantId} · ${report.operationId}`));
            return 0;
          }

          activeSpinner?.error(
            report.status === 'failed'
              ? 'Memory reset operation failed'
              : `Memory reset completed with ${report.failedObjectDeletes.length} object delete failure(s)`,
          );
          activeSpinner = undefined;
          renderMemoryResetSummary(ui, report);
          ui.cancel(
            ui.colors.red(
              report.status === 'failed'
                ? `Operation ${report.operationId} failed${report.errorMessage ? `: ${report.errorMessage}` : ''}`
                : `Database reset committed, but ${report.failedObjectDeletes.length} archive object delete(s) failed`,
            ),
          );
          return 1;
        } catch (err: unknown) {
          activeSpinner?.error('Memory reset failed');
          activeSpinner = undefined;
          renderBmfError(ui, errorMessage(err), 'Memory reset failed', {
            next: `bmf platform ops --tenant ${config.tenant}`,
            ...(token === undefined ? {} : { secrets: [token] }),
          });
          return 1;
        }
      }),
  ).pipe(
    Command.withDescription('Reset tenant memory with dry-run preview and audit logging'),
  );

  const memoryCommand = Command.make('memory').pipe(
    Command.withDescription('Search memory, ingest local sessions, or reset tenant memory'),
    Command.withSubcommands([memoryIngestCommand, memoryResetCommand, memorySearchCommand]),
  );

  // ── Setup & Ops: platform (health, queues, ops) ───────────────────────────
  const platformHealthCommand = Command.make(
    'health',
    {
      token: Flag.optional(
        nonEmptyStringFlag('token').pipe(
          Flag.withDescription('Explicit Bearer token override'),
        ),
      ),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription('Badmachines Factory server URL override'),
        ),
      ),
      json: jsonFlag(),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const token = optionToUndefined(config.token);
        const url = optionToUndefined(config.url);
        const healthOpts = {
          ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
          ...(token === undefined ? {} : { token }),
        };

        if (config.json) {
          const report = await runBmfPlatformHealth(healthOpts);
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          return report.ok ? 0 : 1;
        }

        const ui = createCommandUi(deps);
        ui.intro('bmf platform health');
        const spin = ui.spinner('dots');
        spin.start('Checking service health');
        try {
          const report = await runBmfPlatformHealth(healthOpts);
          spin.stop(report.ok ? 'Control plane healthy' : 'Control plane degraded');
          renderPlatformHealthCard(ui, report);
          if (report.ok) {
            ui.outro(ui.colors.green(`Healthy · ${formatDisplayHost(report.serverUrl)}`));
            return 0;
          }
          ui.cancel(ui.colors.red(`Degraded · HTTP ${report.httpStatus}`));
          return 1;
        } catch (err: unknown) {
          spin.error('Platform health check failed');
          renderBmfError(ui, errorMessage(err), 'Platform health check failed', {
            next: 'bmf doctor',
            ...(token === undefined ? {} : { secrets: [token] }),
          });
          return 1;
        }
      }),
  ).pipe(Command.withDescription('Check Factory service health'));

  const platformQueuesCommand = Command.make(
    'queues',
    {
      token: Flag.optional(
        nonEmptyStringFlag('token').pipe(
          Flag.withDescription('Explicit Bearer token override'),
        ),
      ),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription('Badmachines Factory server URL override'),
        ),
      ),
      json: jsonFlag(),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const token = optionToUndefined(config.token);
        const url = optionToUndefined(config.url);
        const queuesOpts = {
          ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
          ...(token === undefined ? {} : { token }),
        };

        if (config.json) {
          const report = await runBmfPlatformQueues(queuesOpts);
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          return 0;
        }

        const ui = createCommandUi(deps);
        ui.intro('bmf platform queues');
        const spin = ui.spinner('dots');
        spin.start('Loading queue status');
        try {
          const report = await runBmfPlatformQueues(queuesOpts);
          spin.stop(`Loaded ${report.taskQueue} (${report.runningCount} running)`);
          renderPlatformQueuesCard(ui, report);
          ui.outro(`${report.namespace} · ${report.taskQueue}`);
          return 0;
        } catch (err: unknown) {
          spin.error('Queue inspection failed');
          renderBmfError(ui, errorMessage(err), 'Platform queues failed', {
            next: 'bmf platform health',
            ...(token === undefined ? {} : { secrets: [token] }),
          });
          return 1;
        }
      }),
  ).pipe(Command.withDescription('Inspect active task queue work'));

  const platformOpsCommand = Command.make(
    'ops',
    {
      tenant: Flag.optional(
        nonEmptyStringFlag('tenant').pipe(
          Flag.withDescription('Filter operations by tenant ID'),
        ),
      ),
      status: Flag.optional(
        Flag.Literals('status', PLATFORM_OPERATION_STATUSES).pipe(
          Flag.withDescription('Filter operations by status (pending, running, completed, failed)'),
        ),
      ),
      limit: Flag.optional(
        boundedIntFlag('limit', 1, MAX_PLATFORM_OPS_LIMIT).pipe(
          Flag.withDescription(
            `Maximum operations to return (1-${MAX_PLATFORM_OPS_LIMIT}, default: ${DEFAULT_PLATFORM_OPS_LIMIT})`,
          ),
        ),
      ),
      watch: Flag.optional(
        nonEmptyStringFlag('watch').pipe(
          Flag.withDescription('Watch a single operation ID until it finishes'),
        ),
      ),
      token: Flag.optional(
        nonEmptyStringFlag('token').pipe(
          Flag.withDescription('Explicit Bearer token override'),
        ),
      ),
      url: Flag.optional(
        nonEmptyStringFlag('url').pipe(
          Flag.withDescription('Badmachines Factory server URL override'),
        ),
      ),
      json: jsonFlag(),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const tenantId = optionToUndefined(config.tenant);
        const status: PlatformOperationStatus | undefined = optionToUndefined(config.status);
        const limit = optionToUndefined(config.limit);
        const watchOperationId = optionToUndefined(config.watch);
        const token = optionToUndefined(config.token);
        const url = optionToUndefined(config.url);
        const baseAuth = {
          ...buildBaseAuthOptions(deps, url, writeStdout, writeStderr),
          ...(token === undefined ? {} : { token }),
        };

        if (watchOperationId !== undefined) {
          if (tenantId !== undefined || status !== undefined || limit !== undefined) {
            const conflictMsg =
              "'--watch' cannot be combined with list filters ('--tenant', '--status', '--limit')";
            if (config.json) {
              throw new PermanentFactoryError(conflictMsg);
            }
            const ui = createCommandUi(deps);
            ui.intro(`bmf platform ops · watch ${watchOperationId}`);
            renderBmfError(ui, conflictMsg, 'Invalid flags', {
              next: `bmf platform ops --watch ${watchOperationId}`,
            });
            return 1;
          }

          const watchOpts = {
            ...baseAuth,
            operationId: watchOperationId,
            ...(deps.pollIntervalMs === undefined ? {} : { pollIntervalMs: deps.pollIntervalMs }),
            ...(deps.pollTimeoutMs === undefined ? {} : { pollTimeoutMs: deps.pollTimeoutMs }),
          };

          if (config.json) {
            const report = await watchBmfPlatformOperation(watchOpts);
            writeStdout(`${JSON.stringify(report, null, 2)}\n`);
            return report.ok ? 0 : 1;
          }

          const ui = createCommandUi(deps);
          ui.intro(`bmf platform ops · watch ${watchOperationId}`);
          const spin = ui.spinner('timer');
          spin.start(`Watching operation ${watchOperationId}`);
          try {
            const report = await watchBmfPlatformOperation({
              ...watchOpts,
              onPollUpdate: (operation, polls): void => {
                spin.message(
                  `Operation ${operation.operationId}: ${operation.status} ${ui.colors.dim(`(poll #${polls})`)}`,
                );
              },
            });
            if (report.ok) {
              spin.stop(`Operation ${report.operation.operationId} completed`);
              renderPlatformOperationDetail(ui, report);
              ui.outro(ui.colors.green(`Completed · ${report.operation.operationId}`));
              return 0;
            }
            spin.error(`Operation ${report.operation.operationId} failed`);
            renderPlatformOperationDetail(ui, report);
            ui.cancel(
              ui.colors.red(
                report.operation.errorMessage === null
                  ? `Operation ${report.operation.operationId} failed`
                  : report.operation.errorMessage,
              ),
            );
            return 1;
          } catch (err: unknown) {
            spin.error('Operation watch failed');
            renderBmfError(ui, errorMessage(err), 'Platform operation watch failed', {
              next: 'bmf platform ops',
              ...(token === undefined ? {} : { secrets: [token] }),
            });
            return 1;
          }
        }

        const listOpts = {
          ...baseAuth,
          ...(tenantId === undefined ? {} : { tenantId }),
          ...(status === undefined ? {} : { status }),
          ...(limit === undefined ? {} : { limit }),
        };

        if (config.json) {
          const report = await runBmfPlatformOps(listOpts);
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          return 0;
        }

        const ui = createCommandUi(deps);
        ui.intro('bmf platform ops');
        const spin = ui.spinner('dots');
        spin.start('Loading operations');
        try {
          const report = await runBmfPlatformOps(listOpts);
          spin.stop(
            `Found ${report.operations.length} ${report.operations.length === 1 ? 'operation' : 'operations'}`,
          );
          renderPlatformOpsTable(ui, report);
          ui.outro(formatDisplayHost(report.serverUrl));
          return 0;
        } catch (err: unknown) {
          spin.error('Failed to list operations');
          renderBmfError(ui, errorMessage(err), 'Platform operations failed', {
            next: 'bmf platform health',
            ...(token === undefined ? {} : { secrets: [token] }),
          });
          return 1;
        }
      }),
  ).pipe(
    Command.withDescription('List running operations or --watch a single operation ID'),
  );

  const platformCommand = Command.make('platform').pipe(
    Command.withDescription('Inspect service health, queues, and running operations'),
    Command.withSubcommands([platformHealthCommand, platformQueuesCommand, platformOpsCommand]),
  );

  // ── Setup & Ops: update ───────────────────────────────────────────────────
  const updateCommand = Command.make(
    'update',
    {
      check: strictBoolFlag('check').pipe(
        Flag.withDescription('Check for updates without modifying your installation'),
      ),
      version: Flag.optional(
        nonEmptyStringFlag('version').pipe(
          Flag.withDescription('Target semver release tag (e.g. v2.37.0)'),
        ),
      ),
      repo: Flag.optional(
        nonEmptyStringFlag('repo').pipe(
          Flag.withDescription(`GitHub repository for releases (default: ${DEFAULT_UPDATE_REPO})`),
        ),
      ),
      json: jsonFlag(),
    },
    (config) =>
      effectFromAsync(async (): Promise<number> => {
        const targetVersion = optionToUndefined(config.version);
        const repo = optionToUndefined(config.repo);
        const updateOpts = {
          checkOnly: config.check,
          ...(targetVersion === undefined ? {} : { targetVersion }),
          ...(repo === undefined ? {} : { repo }),
          ...(deps.env === undefined ? {} : { env: deps.env }),
          ...(deps.fetchFn === undefined ? {} : { fetchFn: deps.fetchFn }),
          ...(deps.processRunner === undefined ? {} : { runner: deps.processRunner }),
          ...(deps.updateExecutablePath === undefined
            ? {}
            : { executablePath: deps.updateExecutablePath }),
          ...(deps.updateCurrentVersion === undefined
            ? {}
            : { currentVersion: deps.updateCurrentVersion }),
          ...(deps.updatePlatform === undefined ? {} : { platform: deps.updatePlatform }),
          ...(deps.updateArch === undefined ? {} : { arch: deps.updateArch }),
        };

        if (config.json) {
          const report = await runBmfUpdate(updateOpts);
          writeStdout(`${JSON.stringify(report, null, 2)}\n`);
          return 0;
        }

        const ui = createCommandUi(deps);
        ui.intro(config.check ? 'bmf update · check' : 'bmf update');
        const spin = ui.spinner('dots');
        spin.start(config.check ? 'Checking latest release' : 'Updating bmf');
        try {
          const report = await runBmfUpdate(updateOpts);
          spin.stop(
            report.updated
              ? `Updated ${report.currentVersion} → ${report.latestVersion}`
              : report.updateAvailable
                ? `Update available: ${report.currentVersion} → ${report.latestVersion}`
                : `${report.currentVersion} is up to date`,
          );
          renderUpdateSummary(ui, report);
          ui.outro(
            report.updated
              ? ui.colors.green(report.message)
              : report.updateAvailable
                ? ui.colors.yellow(report.message)
                : ui.colors.green(report.message),
          );
          return 0;
        } catch (err: unknown) {
          spin.error('Update failed');
          renderBmfError(ui, errorMessage(err), 'Update failed', {
            next: 'bmf update --check',
          });
          return 1;
        }
      }),
  ).pipe(Command.withDescription('Check for or install a newer version of bmf'));

  return Command.make('bmf').pipe(
    Command.withDescription('Badmachines Factory CLI'),
    Command.withSubcommands([
      reviewCommand,
      pushCommand,
      watchCommand,
      tasksCommand,
      memoryCommand,
      authCommand,
      connectCommand,
      doctorCommand,
      updateCommand,
      platformCommand,
    ]),
  );
}

/** Runs the `bmf` CLI against `argv` and returns its numeric process exit code. */
export async function runFactoryCli(
  argv: readonly string[],
  deps: FactoryCliDeps = {},
): Promise<number> {
  const writeStdout =
    deps.writeStdout ?? ((text: string): void => {
      process.stdout.write(text);
    });
  const writeStderr =
    deps.writeStderr ?? ((text: string): void => {
      process.stderr.write(text);
    });

  const isRootHelp =
    argv.length === 0 || (argv.length === 1 && (argv[0] === '--help' || argv[0] === '-h'));
  if (isRootHelp) {
    writeStdout(formatBmfRootHelp());
    return 0;
  }

  const firstArg = argv[0];
  const isGroupHelp =
    firstArg !== undefined &&
    isBmfGroupHelpName(firstArg) &&
    (argv.length === 1 || (argv.length === 2 && (argv[1] === '--help' || argv[1] === '-h')));
  if (isGroupHelp) {
    writeStdout(formatBmfGroupHelp(firstArg));
    return 0;
  }

  const commandName = resolveCliCommandName(argv);
  return runWithCliTelemetry(
    {
      command: commandName,
      env: deps.env ?? process.env,
    },
    async (session): Promise<number> => {
      try {
        const exitCode = await runEffectCli(createFactoryCliCommand(deps), argv, {
          version: BMF_PACKAGE_VERSION,
          writeStdout,
          writeStderr,
          emptyArgsExitCode: 0,
          onDomainError: (err): number | undefined => {
            const handled = tryFormatWorkGraphError(err, argv.includes('--json'), writeStderr);
            if (handled !== undefined) {
              return handled;
            }
            if (!argv.includes('--json')) {
              const scrubbed = scrubCliText(errorMessage(err), argv);
              const nextCommand = inferNextBmfCommand(scrubbed);
              writeStderr(`${scrubbed}\nNext: ${nextCommand}\n`);
              return 1;
            }
            return undefined;
          },
        });
        session.finish(exitCode, exitCode === 0 ? undefined : 'exit_nonzero');
        return exitCode;
      } catch (err: unknown) {
        session.finish(1, extractCliErrorType(err));
        throw err;
      } finally {
        await session.flush();
      }
    },
  );
}

function isDirectEntrypoint(): boolean {
  if (isEmbeddedBetterleaksAddonRegistered()) {
    return false;
  }
  const entry = process.argv[1];
  if (entry === undefined || entry.length === 0) {
    return false;
  }
  try {
    return fsSync.realpathSync(entry) === fsSync.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(entry) === path.resolve(fileURLToPath(import.meta.url));
  }
}

async function runMain(): Promise<void> {
  try {
    process.exitCode = await runFactoryCli(process.argv.slice(2));
  } catch (err: unknown) {
    process.stderr.write(`${scrubCliText(errorMessage(err), process.argv.slice(2))}\n`);
    process.exitCode = 1;
  }
}

if (isDirectEntrypoint()) {
  void runMain();
}
