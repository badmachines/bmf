/**
 * @fileoverview Industry-standard `bmf` CLI presentation layer built on
 * `@clack/prompts` and `picocolors`. Keeps all terminal chrome, spinners,
 * progress bars, and ANSI coloring strictly separated from domain logic and
 * strictly disabled in `--json` mode.
 */

import path from 'node:path';
import { Writable } from 'node:stream';

import * as clack from '@clack/prompts';
import pc from 'picocolors';

import {
  isReviewStale,
  type ChangeReviewSnapshot,
} from '../domain/change-ops.js';
import type { IssueLifecycleSnapshot } from '../domain/lifecycle.js';
import {
  formatQualifiedWorkItemRef,
  formatWorkItemId,
  type CreatedWorkItemResult,
  type LinkedWorkItemResult,
} from '../domain/work-graph.js';
import type {
  FrontierReadyItem,
  WorkGraphFrontierView,
  WorkGraphRollupView,
} from '../projections/work-graph-views.js';
import type { PlatformOperationStatus } from '../contracts/operations.js';
import type { MemoryInitReport } from '../lib/memory-init.js';
import { scrubCliText } from './effect-cli-runner.js';
import type {
  BrowserAuthPromptInfo,
  DeviceAuthPromptInfo,
  FactoryWhoamiReport,
} from './factory-auth.js';
import type { BmfMemorySearchReport } from './memory-search-cli.js';
import type { BmfUpdateReport } from './factory-update.js';
import {
  formatDeferredEmbeddingsSummary,
  formatQueuedBackgroundSummary,
  type FactoryIngestPreview,
  type FactoryIngestReport,
} from './factory-ingest.js';
import type {
  BacklogSessionItem,
  DispatchBacklogReport,
  ListFactoryBacklogReport,
} from './factory-backlog.js';
import type {
  BmfDoctorReport,
  DoctorCheckStatus,
} from './factory-doctor.js';
import type {
  BmfEventsWaitResult,
  ReceivedFactoryEvent,
} from './factory-events.js';
import {
  classifyWatchEvent,
  type BmfWatchResult,
} from './factory-watch.js';
import type {
  BmfMemoryResetDryRunReport,
  BmfMemoryResetExecutionReport,
} from './factory-memory.js';
import type {
  BmfPlatformHealthReport,
  BmfPlatformOperationWatchReport,
  BmfPlatformOpsReport,
  BmfPlatformQueuesReport,
} from './factory-platform.js';
import type {
  BmfPushReport,
  BmfReviewRunReport,
  BmfReviewStatusReport,
  BmfReviewSubmitReport,
} from './factory-review.js';

type Colors = ReturnType<typeof pc.createColors>;

const DEC_SYNC_BEGIN = '\x1b[?2026h';
const DEC_SYNC_END = '\x1b[?2026l';
const SPINNER_DELAY_MS = 140;
const PROGRESS_BAR_SIZE = 20;
const PROGRESS_FILLED_GLYPH = '█';
const PROGRESS_EMPTY_GLYPH = '░';
const PROGRESS_CHROME_COLUMNS = 40;
const SPINNER_CHROME_COLUMNS = 20;

/** Minimal sink interface satisfied by `process.stdout` and unit-test spies. */
export interface SynchronizedTtyTarget {
  write(chunk: string): unknown;
  readonly columns?: number;
  readonly rows?: number;
}

/**
 * Writable TTY adapter that coalesces all synchronous writes from a single
 * `@clack/prompts` redraw tick into one DEC Synchronized Output (Mode 2026)
 * frame, eliminating the blank flash between `erase.down()` and frame text.
 */
export class SynchronizedTtyWritable extends Writable {
  readonly isTTY = true;
  readonly #target: SynchronizedTtyTarget;
  readonly #pending: string[] = [];
  #scheduled = false;

  constructor(target: SynchronizedTtyTarget) {
    super();
    this.#target = target;
  }

  get columns(): number {
    return this.#target.columns ?? 80;
  }

  get rows(): number {
    return this.#target.rows ?? 24;
  }

  flushSync(): void {
    this.#scheduled = false;
    if (this.#pending.length === 0) {
      return;
    }
    const payload = this.#pending.join('');
    this.#pending.length = 0;
    this.#target.write(`${DEC_SYNC_BEGIN}${payload}${DEC_SYNC_END}`);
  }

  override _write(
    chunk: Buffer | string,
    _encoding: BufferEncoding,
    callback: (error?: Error | null) => void,
  ): void {
    this.#pending.push(typeof chunk === 'string' ? chunk : chunk.toString('utf8'));
    if (!this.#scheduled) {
      this.#scheduled = true;
      queueMicrotask((): void => {
        this.flushSync();
      });
    }
    callback();
  }

  override _final(callback: (error?: Error | null) => void): void {
    this.flushSync();
    callback();
  }
}

/** Wraps a TTY target in a `SynchronizedTtyWritable` for flicker-free redraws. */
export function createSynchronizedTtyStream(
  target: SynchronizedTtyTarget,
): SynchronizedTtyWritable {
  return new SynchronizedTtyWritable(target);
}

/** Options controlling `createBmfUi` stream routing and color mode. */
export interface CreateBmfUiOptions {
  readonly writeStdout?: (text: string) => void;
  readonly isTty?: boolean;
  readonly env?: Readonly<Record<string, string | undefined>>;
}

/** Strongly-typed wrapper over `@clack/prompts` bound to a single output sink. */
export interface BmfUi {
  readonly output: Writable;
  readonly isTty: boolean;
  readonly columns: number;
  readonly colors: Colors;
  intro(title: string): void;
  outro(message: string): void;
  cancel(message: string): void;
  note(message: string, title?: string): void;
  confirm(message: string, initialValue?: boolean): Promise<boolean>;
  text(message: string, options?: { readonly placeholder?: string }): Promise<string | null>;
  readonly log: {
    info(message: string): void;
    success(message: string): void;
    step(message: string): void;
    warn(message: string): void;
    error(message: string): void;
  };
  spinner(indicator?: 'dots' | 'timer'): clack.SpinnerResult;
  progress(options: { readonly max: number; readonly indicator?: 'dots' | 'timer' }): clack.ProgressResult;
}

class SinkWritable extends Writable {
  readonly isTTY = false;
  readonly #write: (text: string) => void;

  constructor(write: (text: string) => void) {
    super();
    this.#write = write;
  }

  override _write(
    chunk: Buffer | string,
    _encoding: BufferEncoding,
    callback: (error?: Error | null) => void,
  ): void {
    this.#write(typeof chunk === 'string' ? chunk : chunk.toString('utf8'));
    callback();
  }
}

function shouldEnableColor(
  isTty: boolean,
  env: Readonly<Record<string, string | undefined>>,
): boolean {
  if (!isTty) {
    return false;
  }
  if (env['NO_COLOR'] !== undefined && env['NO_COLOR'].length > 0) {
    return false;
  }
  if (env['TERM'] === 'dumb') {
    return false;
  }
  return true;
}

/** Extracts a concise hostname (plus port when non-default) from a server URL. */
export function formatDisplayHost(serverUrl: string): string {
  try {
    return new URL(serverUrl).host;
  } catch {
    return serverUrl;
  }
}

function formatExpiryDuration(seconds: number): string {
  const clamped = Math.max(0, Math.round(seconds));
  if (clamped < 60) {
    return `${clamped}s`;
  }
  const minutes = Math.floor(clamped / 60);
  const remaining = clamped % 60;
  return remaining === 0 ? `${minutes}m` : `${minutes}m ${remaining}s`;
}

function formatAlignedRows(
  rows: readonly (readonly [string, string])[],
  colors: Colors,
): string {
  const maxLabel = rows.reduce(
    (max, [label]): number => Math.max(max, label.length),
    0,
  );
  return rows
    .map(([label, value]): string => `${colors.dim(label.padEnd(maxLabel))}  ${value}`)
    .join('\n');
}

function formatBytesCompact(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

/** Truncates text to a single terminal line without exceeding `maxWidth` characters. */
export function truncateSingleLine(text: string, maxWidth: number): string {
  const flat = text.replaceAll(/\s+/g, ' ').trim();
  const limit = Math.max(8, Math.floor(maxWidth));
  if (flat.length <= limit) {
    return flat;
  }
  return `${flat.slice(0, limit - 1)}…`;
}

/** Creates a `BmfUi` bound either to the synchronized interactive TTY or a custom test sink. */
export function createBmfUi(options: CreateBmfUiOptions = {}): BmfUi {
  const env = options.env ?? process.env;
  const isTty =
    options.isTty ??
    (options.writeStdout === undefined && process.stdout.isTTY === true);
  const syncStream =
    options.writeStdout === undefined && process.stdout.isTTY === true
      ? createSynchronizedTtyStream(process.stdout)
      : undefined;
  const output: Writable =
    options.writeStdout !== undefined
      ? new SinkWritable(options.writeStdout)
      : (syncStream ?? process.stdout);
  const getColumns = (): number => syncStream?.columns ?? process.stdout.columns ?? 80;
  const flush = (): void => {
    syncStream?.flushSync();
  };
  const colors = pc.createColors(shouldEnableColor(isTty, env));
  const common: clack.CommonOptions = { output };

  const cap = (msg: string | undefined, chromeColumns: number): string | undefined =>
    msg === undefined
      ? undefined
      : truncateSingleLine(msg, Math.max(16, getColumns() - chromeColumns));

  const wrapSpinner = (inner: clack.SpinnerResult, chromeColumns: number): clack.SpinnerResult => ({
    start: (msg?: string): void => {
      inner.start(cap(msg, chromeColumns));
      flush();
    },
    stop: (msg?: string): void => {
      inner.stop(cap(msg, chromeColumns));
      flush();
    },
    cancel: (msg?: string): void => {
      inner.cancel(cap(msg, chromeColumns));
      flush();
    },
    error: (msg?: string): void => {
      inner.error(cap(msg, chromeColumns));
      flush();
    },
    message: (msg?: string): void => {
      inner.message(cap(msg, chromeColumns));
    },
    clear: (): void => {
      inner.clear();
      flush();
    },
    get isCancelled(): boolean {
      return inner.isCancelled;
    },
  });

  return {
    output,
    isTty,
    get columns(): number {
      return getColumns();
    },
    colors,
    intro: (title: string): void => {
      clack.intro(colors.bold(title), common);
      flush();
    },
    outro: (message: string): void => {
      clack.outro(message, common);
      flush();
    },
    cancel: (message: string): void => {
      clack.cancel(message, common);
      flush();
    },
    note: (message: string, title?: string): void => {
      clack.note(message, title, common);
      flush();
    },
    confirm: async (message: string, initialValue = true): Promise<boolean> => {
      flush();
      const answer = await clack.confirm({
        message,
        initialValue,
        output,
      });
      flush();
      return !clack.isCancel(answer) && answer === true;
    },
    text: async (
      message: string,
      textOptions?: { readonly placeholder?: string },
    ): Promise<string | null> => {
      flush();
      const answer = await clack.text({
        message,
        ...(textOptions?.placeholder === undefined ? {} : { placeholder: textOptions.placeholder }),
        output,
      });
      flush();
      if (clack.isCancel(answer)) {
        return null;
      }
      return answer;
    },
    log: {
      info: (message: string): void => {
        clack.log.info(message, common);
        flush();
      },
      success: (message: string): void => {
        clack.log.success(message, common);
        flush();
      },
      step: (message: string): void => {
        clack.log.step(message, common);
        flush();
      },
      warn: (message: string): void => {
        clack.log.warn(message, common);
        flush();
      },
      error: (message: string): void => {
        clack.log.error(message, common);
        flush();
      },
    },
    spinner: (indicator: 'dots' | 'timer' = 'dots'): clack.SpinnerResult =>
      wrapSpinner(
        clack.spinner({ output, indicator, delay: SPINNER_DELAY_MS }),
        SPINNER_CHROME_COLUMNS,
      ),
    progress: (progressOptions: {
      readonly max: number;
      readonly indicator?: 'dots' | 'timer';
    }): clack.ProgressResult => {
      const inner = clack.spinner({
        output,
        indicator: progressOptions.indicator ?? 'dots',
        delay: SPINNER_DELAY_MS,
      });
      const max = Math.max(1, progressOptions.max);
      let current = 0;
      let lastMessage = '';
      const renderBar = (msg: string | undefined): string => {
        const clamped = Math.max(0, Math.min(max, current));
        const filled = Math.floor((clamped / max) * PROGRESS_BAR_SIZE);
        const empty = PROGRESS_BAR_SIZE - filled;
        const filledStr =
          filled > 0 ? colors.magenta(PROGRESS_FILLED_GLYPH.repeat(filled)) : '';
        const emptyStr = colors.dim(PROGRESS_EMPTY_GLYPH.repeat(empty));
        const label = cap(msg, PROGRESS_CHROME_COLUMNS) ?? '';
        return `${filledStr}${emptyStr}${label.length > 0 ? ` ${label}` : ''}`;
      };
      return {
        start: (msg?: string): void => {
          lastMessage = msg ?? '';
          inner.start(renderBar(lastMessage));
          flush();
        },
        stop: (msg?: string): void => {
          inner.stop(cap(msg, PROGRESS_CHROME_COLUMNS));
          flush();
        },
        cancel: (msg?: string): void => {
          inner.cancel(cap(msg, PROGRESS_CHROME_COLUMNS));
          flush();
        },
        error: (msg?: string): void => {
          inner.error(cap(msg, PROGRESS_CHROME_COLUMNS));
          flush();
        },
        advance: (step = 1, msg?: string): void => {
          current = Math.min(max, current + step);
          if (msg !== undefined) {
            lastMessage = msg;
          }
          inner.message(renderBar(lastMessage));
        },
        message: (msg?: string): void => {
          if (msg !== undefined) {
            lastMessage = msg;
          }
          inner.message(renderBar(lastMessage));
        },
        clear: (): void => {
          inner.clear();
          flush();
        },
        get isCancelled(): boolean {
          return inner.isCancelled;
        },
      };
    },
  };
}

/** Renders a clean RFC 8628 device authorization card with zero redundant URLs. */
export function renderDeviceAuthCard(ui: BmfUi, info: DeviceAuthPromptInfo): void {
  const { colors } = ui;
  const host = formatDisplayHost(info.serverUrl);
  const primaryLink = info.verificationUriComplete ?? info.verificationUri;
  const rows: (readonly [string, string])[] = [
    ['Code', colors.bold(colors.cyan(info.userCode))],
    ['Link', colors.cyan(primaryLink)],
  ];
  const body = [
    formatAlignedRows(rows, colors),
    '',
    colors.dim(`Expires in ${formatExpiryDuration(info.expiresInSeconds)} · ${host}`),
  ].join('\n');
  ui.note(body, 'Sign in to Badmachines Factory');
}

/** Renders a clean browser PKCE authorization card. */
export function renderBrowserAuthCard(ui: BmfUi, info: BrowserAuthPromptInfo): void {
  const { colors } = ui;
  const host = formatDisplayHost(info.serverUrl);
  const body = [
    formatAlignedRows([['Link', colors.cyan(info.authorizationUrl)]], colors),
    '',
    colors.dim(`Opening your browser · ${host}`),
  ].join('\n');
  ui.note(body, 'Sign in to Badmachines Factory');
}

/** Renders the authenticated account summary card for `bmf auth status`. */
export function renderWhoamiCard(ui: BmfUi, report: FactoryWhoamiReport): void {
  const { colors } = ui;
  const account = report.email ?? report.subject ?? report.clientId;
  const rows: (readonly [string, string])[] = [
    ['Account', colors.bold(account)],
    ['Server', report.serverUrl],
    ['Auth', colors.dim(report.authorizationServerUrl)],
    ['Client', colors.dim(report.clientId)],
    ...(report.expiresAt === undefined
      ? []
      : [['Expires', colors.dim(report.expiresAt)] as const]),
    ...(report.refreshed
      ? [['Token', colors.green('refreshed')] as const]
      : []),
    ['Config', colors.dim(report.configPath)],
  ];
  ui.note(formatAlignedRows(rows, colors), 'Authenticated session');
}

/** Formats a single transcript filename concisely for single-line progress display. */
export function formatProgressFileLabel(
  filePath: string,
  repo: string | undefined,
  maxChars = 48,
): string {
  const base = path.basename(filePath);
  const raw = repo === undefined ? base : `${repo} · ${base}`;
  return truncateSingleLine(raw, maxChars);
}

/** Renders the fast metadata-only ingest preview card prior to interactive confirmation. */
export function renderIngestPreview(ui: BmfUi, preview: FactoryIngestPreview): void {
  const { colors } = ui;
  const rows: (readonly [string, string])[] = [
    ['Discovered', String(preview.discovered)],
    [
      'Eligible',
      `${colors.cyan(String(preview.eligibleCount))} ${colors.dim(`· ${formatBytesCompact(preview.eligibleRawBytes)}`)}`,
    ],
    ...(preview.previouslySyncedCount > 0
      ? [
          [
            'Already synced',
            `${colors.dim(String(preview.previouslySyncedCount))} ${colors.dim('(unchanged files skipped automatically)')}`,
          ] as const,
        ]
      : []),
    ['Skipped', preview.skippedCount > 0 ? colors.yellow(String(preview.skippedCount)) : colors.dim('0')],
    ['Failed', preview.failedCount > 0 ? colors.red(String(preview.failedCount)) : colors.dim('0')],
  ];

  const sections: string[] = [formatAlignedRows(rows, colors)];

  if (preview.byRepo.length > 0) {
    const repoRows = preview.byRepo
      .slice(0, 12)
      .map(
        (info): readonly [string, string] => [
          info.repo,
          `${info.count} ${info.count === 1 ? 'file' : 'files'} · ${colors.dim(formatBytesCompact(info.rawBytes))}`,
        ],
      );
    if (preview.byRepo.length > 12) {
      repoRows.push([colors.dim(`+${preview.byRepo.length - 12} more`), '']);
    }
    sections.push('', colors.bold('Repositories'), formatAlignedRows(repoRows, colors));
  }

  const skipEntries = Object.entries(preview.skippedByReason).toSorted(
    (a, b): number => b[1] - a[1] || a[0].localeCompare(b[0]),
  );
  if (skipEntries.length > 0) {
    const skipRows = skipEntries.map(
      ([reason, count]): readonly [string, string] => [reason, String(count)],
    );
    sections.push('', colors.bold('Skipped'), formatAlignedRows(skipRows, colors));
  }

  if (preview.unregisteredOrgRepos !== undefined && preview.unregisteredOrgRepos.length > 0) {
    const shown = preview.unregisteredOrgRepos.slice(0, 8).join(', ');
    const extra =
      preview.unregisteredOrgRepos.length > 8
        ? ` (+${preview.unregisteredOrgRepos.length - 8} more)`
        : '';
    sections.push(
      '',
      colors.yellow('Unregistered org repos'),
      `${shown}${extra}`,
      colors.dim('Enable them in Factory tenant settings, grant GitHub App repository access, or pass --include-org-repos to ingest at tenant scope.'),
    );
  }

  const externalSkippedCount = preview.skippedByReason['external_repo'] ?? 0;
  if (externalSkippedCount > 0) {
    const repoCountLabel =
      preview.externalRepoCount !== undefined && preview.externalRepoCount > 0
        ? ` across ${preview.externalRepoCount} external ${preview.externalRepoCount === 1 ? 'repo' : 'repos'}`
        : '';
    sections.push(
      '',
      colors.dim(
        `Org-boundary protection: skipped ${externalSkippedCount} ${externalSkippedCount === 1 ? 'file' : 'files'}${repoCountLabel} outside your Factory tenant.`,
      ),
    );
  }

  const host = preview.serverUrl === undefined ? undefined : formatDisplayHost(preview.serverUrl);
  const title = `Ingest preview${host === undefined ? '' : ` · ${host}`}`;
  ui.note(sections.join('\n'), title);
}

/** Renders the aggregated `bmf memory ingest` summary card and closing status. */
export function renderIngestSummary(ui: BmfUi, report: FactoryIngestReport): void {
  const { colors } = ui;
  const rows: (readonly [string, string])[] = [
    ['Discovered', String(report.discovered)],
    ...(report.dryRun
      ? [['Would upload', colors.cyan(String(report.counts.dryRun))] as const]
      : [
          ['Ingested', report.counts.ingested > 0 ? colors.green(String(report.counts.ingested)) : '0'] as const,
          ['Processing', report.counts.processing > 0 ? colors.yellow(String(report.counts.processing)) : '0'] as const,
        ]),
    ['Unchanged', colors.dim(String(report.counts.unchanged))],
    ['Skipped', report.counts.skipped > 0 ? colors.yellow(String(report.counts.skipped)) : colors.dim('0')],
    ['Failed', report.counts.failed > 0 ? colors.red(String(report.counts.failed)) : colors.dim('0')],
  ];

  if (!report.dryRun && (report.totals.turnsIngested > 0 || report.totals.factsWritten > 0 || report.totals.edgesWritten > 0)) {
    rows.push([
      'Totals',
      `${report.totals.turnsIngested} turns · ${report.totals.factsWritten} facts · ${report.totals.edgesWritten} edges`,
    ]);
  }

  if (!report.dryRun) {
    const deferredSummary = formatDeferredEmbeddingsSummary(report.totals);
    if (deferredSummary !== undefined) {
      rows.push(['Deferred embeddings', colors.yellow(deferredSummary)]);
    }
  }

  const byRepo = new Map<string, { count: number; bytes: number }>();
  const skipReasons = new Map<string, number>();
  const unregisteredOrgRepos = new Set<string>();
  const externalRepos = new Set<string>();
  const failures: Array<{ sessionId: string; filePath: string; error: string }> = [];

  for (const item of report.items) {
    if (
      item.repo !== undefined &&
      (item.status === 'ingested' || item.status === 'dry_run' || item.status === 'processing')
    ) {
      const current = byRepo.get(item.repo) ?? { count: 0, bytes: 0 };
      current.count += 1;
      current.bytes += item.sizeBytes ?? 0;
      byRepo.set(item.repo, current);
    }
    if (item.status === 'skipped') {
      const reason = item.reason ?? 'skipped';
      skipReasons.set(reason, (skipReasons.get(reason) ?? 0) + 1);
      if (reason === 'unregistered_org_repo' && item.repo !== undefined) {
        unregisteredOrgRepos.add(item.repo);
      } else if (reason === 'external_repo' && item.repo !== undefined) {
        externalRepos.add(item.repo);
      }
    }
    if (item.status === 'failed') {
      failures.push({
        sessionId: item.sessionId,
        filePath: item.filePath,
        error: item.error ?? 'unknown error',
      });
    }
  }

  const sections: string[] = [formatAlignedRows(rows, colors)];

  if (!report.dryRun && report.temporalWorkflowIds.length > 0) {
    const preview = report.temporalWorkflowIds.slice(0, 5).join(', ');
    const extra =
      report.temporalWorkflowIds.length > 5
        ? ` (+${report.temporalWorkflowIds.length - 5} more)`
        : '';
    sections.push('', colors.dim(`Workflows: ${preview}${extra}`));
  }

  if (byRepo.size > 0) {
    const repoRows = [...byRepo.entries()]
      .toSorted((a, b): number => b[1].count - a[1].count)
      .slice(0, 12)
      .map(
        ([repo, info]): readonly [string, string] => [
          repo,
          `${info.count} ${info.count === 1 ? 'file' : 'files'} · ${colors.dim(formatBytesCompact(info.bytes))}`,
        ],
      );
    sections.push('', colors.bold('Repositories'), formatAlignedRows(repoRows, colors));
  }

  if (skipReasons.size > 0) {
    const skipRows = [...skipReasons.entries()]
      .toSorted((a, b): number => b[1] - a[1])
      .map(([reason, count]): readonly [string, string] => [reason, String(count)]);
    sections.push('', colors.bold('Skipped'), formatAlignedRows(skipRows, colors));
  }

  if (unregisteredOrgRepos.size > 0) {
    const sortedOrgRepos = [...unregisteredOrgRepos].toSorted();
    const shown = sortedOrgRepos.slice(0, 8).join(', ');
    const extra = sortedOrgRepos.length > 8 ? ` (+${sortedOrgRepos.length - 8} more)` : '';
    sections.push(
      '',
      colors.yellow('Unregistered org repos'),
      `${shown}${extra}`,
      colors.dim('Enable them in Factory tenant settings, grant GitHub App repository access, or pass --include-org-repos to ingest at tenant scope.'),
    );
  }

  const externalSkippedCount = skipReasons.get('external_repo') ?? 0;
  if (externalSkippedCount > 0) {
    const repoCountLabel =
      externalRepos.size > 0
        ? ` across ${externalRepos.size} external ${externalRepos.size === 1 ? 'repo' : 'repos'}`
        : '';
    sections.push(
      '',
      colors.dim(
        `Org-boundary protection: skipped ${externalSkippedCount} ${externalSkippedCount === 1 ? 'file' : 'files'}${repoCountLabel} outside your Factory tenant.`,
      ),
    );
  }

  if (failures.length > 0) {
    const failLines = failures
      .slice(0, 5)
      .map((f): string => `${colors.red('✗')} ${path.basename(f.filePath)}: ${f.error}`);
    if (failures.length > 5) {
      failLines.push(colors.dim(`… +${failures.length - 5} more (run with --json for full list)`));
    }
    sections.push('', colors.bold('Failures'), failLines.join('\n'));
  }

  const host = report.serverUrl === undefined ? undefined : formatDisplayHost(report.serverUrl);
  const title = report.dryRun
    ? `Dry run summary${host === undefined ? '' : ` · ${host}`}`
    : `Ingest summary${host === undefined ? '' : ` · ${host}`}`;
  ui.note(sections.join('\n'), title);

  if (report.ok) {
    if (report.dryRun) {
      ui.outro(
        report.counts.dryRun === 0
          ? 'Nothing new to upload'
          : `Ready to upload ${report.counts.dryRun} transcript(s) — run ${colors.cyan('bmf memory ingest')} to proceed`,
      );
    } else {
      const queuedSummary = formatQueuedBackgroundSummary(report);
      if (queuedSummary !== undefined && report.counts.ingested === 0) {
        ui.outro(colors.green(queuedSummary));
      } else if (queuedSummary !== undefined) {
        ui.outro(colors.green(`Done — ${report.counts.ingested} ingested · ${queuedSummary}`));
      } else {
        ui.outro(colors.green(`Done — ${report.counts.ingested} ingested`));
      }
    }
  } else {
    ui.cancel(colors.red(`Completed with ${report.counts.failed} failure(s)`));
  }
}

/** Renders the `bmf connect` agent setup card and closing status. */
export function renderConnectSummary(ui: BmfUi, report: MemoryInitReport): void {
  const { colors } = ui;
  if (report.clients.length === 0) {
    ui.note(
      [
        'No supported coding agents detected automatically.',
        '',
        formatAlignedRows(
          [
            ['Manual', colors.cyan(`npx add-mcp ${report.mcpUrl} -n ${report.serverName}`)],
            ['Target', colors.dim('bmf connect --agent <claude-code|codex|cursor|antigravity>')],
          ],
          colors,
        ),
      ].join('\n'),
      'MCP setup',
    );
    ui.outro('No agent configs modified');
    return;
  }

  const scopeLabel = report.local ? ' · project-local' : '';
  const rows = report.clients.map((client): readonly [string, string] => {
    const marker = client.action === 'dry-run' ? colors.cyan('○') : colors.green('✓');
    return [`${marker} ${client.displayName}`, colors.dim(client.configPath)];
  });
  const body = [
    formatAlignedRows(
      [
        ['Server', colors.bold(report.serverName)],
        ['URL', colors.cyan(report.mcpUrl)],
      ],
      colors,
    ),
    '',
    formatAlignedRows(rows, colors),
  ].join('\n');
  const title = report.dryRun ? `Dry run${scopeLabel}` : `MCP connected${scopeLabel}`;
  ui.note(body, title);

  const verb = report.dryRun ? 'Would configure' : 'Configured';
  ui.outro(colors.green(`${verb} ${report.clients.length} ${report.clients.length === 1 ? 'agent' : 'agents'}`));
}

/** Options controlling secret scrubbing and actionable recovery guidance in `renderBmfError`. */
export interface RenderBmfErrorOptions {
  readonly next?: string;
  readonly argv?: readonly string[];
  readonly secrets?: readonly string[];
}

const DEFAULT_ERROR_NEXT_RULES: readonly (readonly [RegExp, string])[] = [
  [
    /not authenticated|session expired|refresh token|auth file|sign[- ]in|unauthorized|\b401\b/i,
    'bmf auth login',
  ],
  [
    /cannot detect repository|not inside a git repository|remote 'origin'|not github|invalid '--repo'/i,
    'bmf tasks --repo owner/repo',
  ],
  [/forbidden|\b403\b/i, 'bmf auth status'],
  [/pre-push review|attestation|blocking finding/i, 'bmf review'],
  [/unreachable|econnrefused|enotfound|timed? out|\b503\b/i, 'bmf doctor'],
];

/** Infers a concise `Next:` recovery command when none is explicitly provided. */
export function inferNextBmfCommand(message: string): string {
  for (const [pattern, command] of DEFAULT_ERROR_NEXT_RULES) {
    if (pattern.test(message)) {
      return command;
    }
  }
  return 'bmf doctor';
}

/**
 * Renders a secret-scrubbed domain error cleanly inside the `@clack/prompts` frame
 * with a uniform `Next:` actionable command footer.
 */
export function renderBmfError(
  ui: BmfUi,
  message: string,
  cancelTitle = 'Command failed',
  options: RenderBmfErrorOptions = {},
): void {
  const argv = options.argv ?? [];
  const secrets = options.secrets ?? [];
  const scrubbedMessage = scrubCliText(message, argv, secrets);
  const scrubbedTitle = scrubCliText(cancelTitle, argv, secrets);
  const nextCommand = options.next ?? inferNextBmfCommand(scrubbedMessage);
  const scrubbedNext = scrubCliText(nextCommand, argv, secrets);
  ui.log.error(scrubbedMessage);
  ui.log.info(`${ui.colors.dim('Next:')} ${ui.colors.cyan(scrubbedNext)}`);
  ui.cancel(ui.colors.red(scrubbedTitle));
}

function formatReviewerLabel(
  reviewer: BmfReviewStatusReport['reviewer'],
): string | undefined {
  if (reviewer === undefined) {
    return undefined;
  }
  if (typeof reviewer === 'string') {
    return reviewer;
  }
  return `${reviewer.adapter} · ${reviewer.model} (${reviewer.lens})`;
}

/** Renders the pre-push review attestation status card for `bmf review status`. */
export function renderReviewStatusCard(ui: BmfUi, report: BmfReviewStatusReport): void {
  const { colors } = ui;
  const statusBadge = !report.attested
    ? colors.yellow('NOT ATTESTED')
    : report.verdict === 'pass'
      ? colors.green('ATTESTED · PASS')
      : colors.red('ATTESTED · ACTION REQUIRED');

  const treeLabel = `${report.treeSha.slice(0, 12)}${report.shadow ? colors.dim(' (shadow)') : ''}`;
  const reviewerLabel = formatReviewerLabel(report.reviewer);

  const rows: (readonly [string, string])[] = [
    ['Status', colors.bold(statusBadge)],
    ['Repo', colors.bold(report.repo)],
    ['Gate', report.reviewGateMode],
    ['Tree', `${treeLabel} ${colors.dim(`(base ${report.baseSha.slice(0, 12)})`)}`],
    ['Delta', colors.dim(report.prDeltaDigest.slice(0, 16))],
    ...(report.matchKind === undefined ? [] : [['Match', colors.cyan(report.matchKind)] as const]),
    ...(report.attestationSource === undefined
      ? []
      : [['Source', report.attestationSource] as const]),
    ...(report.blockingCount === undefined
      ? []
      : [
          [
            'Blocking',
            report.blockingCount === 0
              ? colors.green('0')
              : colors.red(String(report.blockingCount)),
          ] as const,
        ]),
    ...(reviewerLabel === undefined ? [] : [['Reviewer', reviewerLabel] as const]),
    ...(report.cacheKey === undefined
      ? []
      : [['Cache Key', colors.dim(report.cacheKey.slice(0, 16))] as const]),
    ...(report.expiresAt === undefined
      ? []
      : [['Expires', colors.dim(report.expiresAt)] as const]),
  ];

  const sections: string[] = [formatAlignedRows(rows, colors)];
  if (report.touchedBarrierPaths.length > 0) {
    const shown = report.touchedBarrierPaths.slice(0, 6).join(', ');
    const extra =
      report.touchedBarrierPaths.length > 6
        ? ` (+${report.touchedBarrierPaths.length - 6} more)`
        : '';
    sections.push(
      '',
      `${colors.yellow('Barrier paths')}  ${shown}${extra}`,
      colors.dim('High-risk barrier files disable cross-base carryover and require an exact-head review attestation.'),
    );
  }

  const host = report.local === true ? 'local cache' : formatDisplayHost(report.serverUrl);
  ui.note(sections.join('\n'), `Pre-push review status · ${host}`);
}

/** Renders the submitted `ReviewReceipt/v1` attestation card for `bmf review submit`. */
export function renderReviewSubmitCard(ui: BmfUi, report: BmfReviewSubmitReport): void {
  const { colors } = ui;
  const verdictBadge =
    report.verdict === 'pass' ? colors.green('PASS') : colors.red('ACTION REQUIRED');
  const sourceLabel = `${report.attestationSource}${report.isShadow ? colors.dim(' · shadow') : ''}`;
  const reviewerLabel = `${report.reviewer.adapter} · ${report.reviewer.model} (${report.reviewer.lens})`;

  const rows: (readonly [string, string])[] = [
    ['Verdict', colors.bold(verdictBadge)],
    ['Repo', colors.bold(report.repo)],
    ['Source', sourceLabel],
    ['Gate', report.reviewGateMode],
    ['Tree', `${report.treeSha.slice(0, 12)} ${colors.dim(`(base ${report.baseSha.slice(0, 12)})`)}`],
    ['Delta', colors.dim(report.prDeltaDigest.slice(0, 16))],
    [
      'Blocking',
      report.blockingCount === 0
        ? colors.green('0')
        : colors.red(String(report.blockingCount)),
    ],
    ['Reviewer', reviewerLabel],
    ['Cache Key', colors.dim(report.cacheKey.slice(0, 16))],
    ['Expires', colors.dim(report.expiresAt)],
  ];

  const sections: string[] = [formatAlignedRows(rows, colors)];
  if (report.touchedBarrierPaths.length > 0) {
    const shown = report.touchedBarrierPaths.slice(0, 6).join(', ');
    const extra =
      report.touchedBarrierPaths.length > 6
        ? ` (+${report.touchedBarrierPaths.length - 6} more)`
        : '';
    sections.push('', `${colors.yellow('Barrier paths')}  ${shown}${extra}`);
  }

  const host = formatDisplayHost(report.serverUrl);
  ui.note(sections.join('\n'), `Review receipt attested · ${host}`);
}

/** Renders the review execution summary card for `bmf review`. */
export function renderReviewRunCard(ui: BmfUi, report: BmfReviewRunReport): void {
  const { colors } = ui;
  const verdictBadge =
    report.verdict === 'pass' ? colors.green('PASS') : colors.red('ACTION REQUIRED');
  const modeLabel = `${report.mode}${report.cached ? colors.dim(' · cached') : ''}`;
  const reviewerLabel = `${report.receipt.reviewer.adapter} · ${report.receipt.reviewer.model} (${report.receipt.reviewer.lens})`;

  const rows: (readonly [string, string])[] = [
    ['Verdict', colors.bold(verdictBadge)],
    ['Mode', modeLabel],
    ['Repo', colors.bold(report.repo)],
    ['Round', String(report.round)],
    [
      'Scope',
      report.reviewScopeMode === 'delta' && report.previousTreeSha !== undefined
        ? `delta ${colors.dim(`(prev ${report.previousTreeSha.slice(0, 12)}, ${String(report.priorFindingsCount ?? 0)} prior finding(s))`)}`
        : report.deltaFallbackDetail !== undefined
          ? `full ${colors.dim(`(${report.deltaFallbackDetail})`)}`
          : 'full',
    ],
    [
      'Tree',
      `${report.treeSha.slice(0, 12)}${report.shadow ? colors.dim(' (shadow)') : ''} ${colors.dim(`(base ${report.baseSha.slice(0, 12)})`)}`,
    ],
    [
      'Findings',
      `${report.blockingCount === 0 ? colors.green('0 blocking') : colors.red(`${report.blockingCount} blocking`)} ${colors.dim(`· ${report.receipt.findings.length} total${report.heldCount > 0 ? ` · ${report.heldCount} held` : ''}`)}`,
    ],
    ['Reviewer', reviewerLabel],
    ...(report.cacheKey === undefined
      ? []
      : [['Cache Key', colors.dim(report.cacheKey.slice(0, 16))] as const]),
    ...(report.submission === undefined
      ? []
      : [['Attested', colors.green(report.submission.attestationSource)] as const]),
  ];

  const sections: string[] = [formatAlignedRows(rows, colors)];
  if (report.attempts.length > 0) {
    const attemptLines = report.attempts.map((attempt): string => {
      const icon = attempt.ok
        ? colors.green('✓')
        : attempt.failoverTriggered === true
          ? colors.yellow('↷')
          : colors.red('✗');
      const note =
        attempt.errorMessage === undefined ? '' : ` · ${truncateSingleLine(attempt.errorMessage, 64)}`;
      return `${icon} ${attempt.adapterId} ${colors.dim(`(${attempt.durationMs}ms)`)}${note}`;
    });
    sections.push('', colors.bold('Adapters'), attemptLines.join('\n'));
  }

  if (report.receipt.findings.length > 0) {
    const topFindings = report.receipt.findings.slice(0, 6).map((finding): string => {
      const sevColor =
        finding.severity === 'blocker' || finding.severity === 'high'
          ? colors.red(finding.severity.toUpperCase())
          : colors.yellow(finding.severity.toUpperCase());
      return `${sevColor} ${finding.file}:${finding.line} — ${truncateSingleLine(finding.problem, 72)}`;
    });
    if (report.receipt.findings.length > 6) {
      topFindings.push(
        colors.dim(`… +${report.receipt.findings.length - 6} more (run with --json for full receipt)`),
      );
    }
    sections.push('', colors.bold('Findings'), topFindings.join('\n'));
  }

  const hostSuffix =
    report.serverUrl === undefined ? '' : ` · ${formatDisplayHost(report.serverUrl)}`;
  ui.note(sections.join('\n'), `Pre-push review run${hostSuffix}`);
}

/** Renders the attested push summary card for `bmf push`. */
export function renderPushSummaryCard(ui: BmfUi, report: BmfPushReport): void {
  const { colors } = ui;
  const statusBadge = report.pushed
    ? report.alreadyAttested
      ? colors.green('PUSHED · FAST PATH')
      : colors.green('REVIEWED & PUSHED')
    : colors.red('PUSH ABORTED');

  const rows: (readonly [string, string])[] = [
    ['Status', colors.bold(statusBadge)],
    ['Repo', colors.bold(report.repo)],
    ['Gate', report.reviewGateMode],
    ['Tree', `${report.treeSha.slice(0, 12)} ${colors.dim(`(base ${report.baseSha.slice(0, 12)})`)}`],
    ...(report.pushArgv === undefined
      ? []
      : [['Command', colors.cyan(`git ${report.pushArgv.join(' ')}`)] as const]),
  ];

  ui.note(formatAlignedRows(rows, colors), 'bmf push');
}

const PRIMARY_MEMORY_RESET_COUNT_ROWS: readonly (readonly [string, string])[] = [
  ['memoryChunks', 'Memory chunks'],
  ['memoryFacts', 'Memory facts'],
  ['memoryEdges', 'Memory edges'],
  ['memoryConversations', 'Conversations'],
  ['archivePacks', 'Archive packs'],
  ['archiveBlobs', 'Archive blobs'],
];

const EXTRA_MEMORY_RESET_COUNT_LABELS: Readonly<Record<string, string>> = {
  memoryTurns: 'Turns',
  memoryCheckpoints: 'Checkpoints',
  memorySourceFiles: 'Source files',
  memorySourceSymbols: 'Source symbols',
  memorySourceErrors: 'Source errors',
  transcriptUploadTickets: 'Upload tickets',
};

function buildMemoryResetCountRows(
  counts: Readonly<Record<string, number>>,
): (readonly [string, string])[] {
  const seenKeys = new Set<string>();
  const rows: (readonly [string, string])[] = [];
  for (const [key, label] of PRIMARY_MEMORY_RESET_COUNT_ROWS) {
    seenKeys.add(key);
    rows.push([label, String(counts[key] ?? 0)]);
  }
  const extraEntries = Object.entries(counts)
    .filter(([key, value]): boolean => !seenKeys.has(key) && value > 0)
    .toSorted(([left], [right]): number => left.localeCompare(right));
  for (const [key, value] of extraEntries) {
    rows.push([EXTRA_MEMORY_RESET_COUNT_LABELS[key] ?? key, String(value)]);
  }
  return rows;
}

function formatOperationStatusBadge(status: PlatformOperationStatus, colors: Colors): string {
  switch (status) {
    case 'completed':
      return colors.green('COMPLETED');
    case 'failed':
      return colors.red('FAILED');
    case 'running':
      return colors.yellow('RUNNING');
    case 'pending':
      return colors.cyan('PENDING');
    default: {
      const unreachable: never = status;
      return String(unreachable);
    }
  }
}

/** Renders the Phase 1 blast-radius preview table for `bmf memory reset`. */
export function renderMemoryResetPreview(
  ui: BmfUi,
  plan: BmfMemoryResetDryRunReport,
  options: { readonly keepObjects?: boolean } = {},
): void {
  const { colors } = ui;
  const scopeLabel =
    plan.repo === null ? colors.yellow('whole tenant') : `repo=${plan.repo}`;
  const objectLabel =
    options.keepObjects === true
      ? `${plan.objectCount} ${colors.dim('(retained via --keep-objects)')}`
      : String(plan.objectCount);

  const rows: (readonly [string, string])[] = [
    ['Tenant', colors.bold(plan.tenantId)],
    ['Scope', scopeLabel],
    ...buildMemoryResetCountRows(plan.wouldDelete),
    ['Archive objects', objectLabel],
    ['Token expires', colors.dim(plan.expiresAt)],
  ];

  ui.note(
    formatAlignedRows(rows, colors),
    `Memory reset blast radius · ${formatDisplayHost(plan.serverUrl)}`,
  );
}

/** Renders the final execution summary card for `bmf memory reset`. */
export function renderMemoryResetSummary(
  ui: BmfUi,
  report: BmfMemoryResetExecutionReport,
): void {
  const { colors } = ui;
  const scopeLabel =
    report.repo === null ? colors.yellow('whole tenant') : `repo=${report.repo}`;
  const objectsSummary =
    report.deletedObjectCount !== undefined
      ? `${report.deletedObjectCount}/${report.collectedObjectKeyCount} deleted${
          report.failedObjectDeletes.length > 0
            ? colors.red(` · ${report.failedObjectDeletes.length} failed`)
            : ''
        }`
      : report.status === 'running'
        ? `${report.collectedObjectKeyCount} queued for async deletion`
        : `${report.collectedObjectKeyCount} collected`;

  const rows: (readonly [string, string])[] = [
    ['Tenant', colors.bold(report.tenantId)],
    ['Scope', scopeLabel],
    ['Status', colors.bold(formatOperationStatusBadge(report.status, colors))],
    ['Operation', colors.dim(report.operationId)],
    ['Audit ID', colors.dim(report.auditId)],
    ...(report.temporalWorkflowId === undefined || report.temporalWorkflowId === null
      ? []
      : [['Workflow', colors.dim(report.temporalWorkflowId)] as const]),
    ...buildMemoryResetCountRows(report.deletedCounts),
    ['Archive objects', objectsSummary],
    ...(report.completedAt === undefined || report.completedAt === null
      ? []
      : [['Completed', colors.dim(report.completedAt)] as const]),
    ...(report.errorMessage === undefined || report.errorMessage === null
      ? []
      : [['Error', colors.red(report.errorMessage)] as const]),
  ];

  const sections: string[] = [formatAlignedRows(rows, colors)];
  if (report.failedObjectDeletes.length > 0) {
    const failedLines = report.failedObjectDeletes
      .slice(0, 5)
      .map((entry): string => `${colors.red('✗')} ${entry.objectKey}: ${entry.error}`);
    if (report.failedObjectDeletes.length > 5) {
      failedLines.push(
        colors.dim(`… +${report.failedObjectDeletes.length - 5} more (run with --json for full list)`),
      );
    }
    sections.push('', colors.bold('Failed object deletes'), failedLines.join('\n'));
  }

  ui.note(sections.join('\n'), `Memory reset · ${formatDisplayHost(report.serverUrl)}`);
}

/** Renders the control-plane diagnostics card for `bmf platform health`. */
export function renderPlatformHealthCard(ui: BmfUi, report: BmfPlatformHealthReport): void {
  const { colors } = ui;
  const statusBadge = report.ok ? colors.green('HEALTHY') : colors.red('DEGRADED');
  const dbLabel = report.dbOk
    ? colors.green('ok')
    : colors.red(report.dbError === undefined ? 'error' : `error · ${report.dbError}`);
  const eventBusMetaParts: string[] = [];
  if (report.listenerConnected !== undefined) {
    eventBusMetaParts.push(`listener=${report.listenerConnected ? 'up' : 'down'}`);
  }
  if (report.connectedWorkerCount !== undefined) {
    eventBusMetaParts.push(`workers=${report.connectedWorkerCount}`);
  }
  const eventBusSuffix =
    eventBusMetaParts.length > 0 ? ` ${colors.dim(`(${eventBusMetaParts.join(', ')})`)}` : '';
  const eventBusLabel = report.eventBusOk
    ? `${colors.green('ok')}${eventBusSuffix}`
    : colors.red(
        report.eventBusError === undefined ? 'error' : `error · ${report.eventBusError}`,
      );
  const temporalLabel = !report.temporalEnabled
    ? colors.dim('disabled')
    : report.temporalOk
      ? `${colors.green('ok')} ${colors.dim(`(${report.temporalNamespace} · ${report.temporalTaskQueue})`)}`
      : colors.red(
          report.temporalError === undefined ? 'error' : `error · ${report.temporalError}`,
        );

  const rows: (readonly [string, string])[] = [
    ['Status', `${colors.bold(statusBadge)} ${colors.dim(`(HTTP ${report.httpStatus})`)}`],
    ['Service', `${report.service} ${colors.dim(`v${report.packageVersion}`)}`],
    ['Mode', report.mode],
    ['Schema', colors.dim(report.factorySchema)],
    ['Database', dbLabel],
    ['Event bus', eventBusLabel],
    ['Temporal', temporalLabel],
    ['GitHub App', report.githubAppAuthMode],
  ];

  ui.note(
    formatAlignedRows(rows, colors),
    `Platform health · ${formatDisplayHost(report.serverUrl)}`,
  );
}

/** Renders the Temporal task queue summary card for `bmf platform queues`. */
export function renderPlatformQueuesCard(ui: BmfUi, report: BmfPlatformQueuesReport): void {
  const { colors } = ui;
  const rows: (readonly [string, string])[] = [
    ['Namespace', colors.bold(report.namespace)],
    ['Task queue', colors.bold(report.taskQueue)],
    [
      'Running',
      report.runningCount > 0
        ? colors.cyan(String(report.runningCount))
        : colors.dim('Idle (0 active workflows)'),
    ],
  ];

  const sections: string[] = [formatAlignedRows(rows, colors)];
  const activeWorkflows = report.workflows.filter(
    (wf): boolean => wf.status.toUpperCase() === 'RUNNING',
  );
  const completedWorkflows = report.workflows.filter(
    (wf): boolean => wf.status.toUpperCase() !== 'RUNNING',
  );

  if (activeWorkflows.length === 0 && completedWorkflows.length === 0) {
    sections.push('', colors.dim('No workflows on this task queue.'));
  } else {
    if (activeWorkflows.length > 0) {
      const activeRows = activeWorkflows.slice(0, 20).map(
        (wf): readonly [string, string] => [
          wf.workflowId,
          `${wf.workflowType} · ${colors.cyan(wf.status)} · ${colors.dim(wf.startedAt)}`,
        ],
      );
      if (activeWorkflows.length > 20) {
        activeRows.push([colors.dim(`+${activeWorkflows.length - 20} more`), '']);
      }
      sections.push('', colors.bold('Active workflows'), formatAlignedRows(activeRows, colors));
    }
    if (completedWorkflows.length > 0) {
      const recentCompleted = completedWorkflows
        .toSorted((a, b) => Date.parse(b.startedAt) - Date.parse(a.startedAt))
        .slice(0, 5);
      const completedRows = recentCompleted.map(
        (wf): readonly [string, string] => [
          wf.workflowId,
          `${wf.workflowType} · ${colors.dim(wf.status)} · ${colors.dim(wf.startedAt)}`,
        ],
      );
      if (completedWorkflows.length > 5) {
        completedRows.push([colors.dim(`+${completedWorkflows.length - 5} earlier`), '']);
      }
      sections.push('', colors.bold('Recent completed'), formatAlignedRows(completedRows, colors));
    }
  }

  ui.note(
    sections.join('\n'),
    `Platform queues · ${formatDisplayHost(report.serverUrl)}`,
  );
}

/** Renders the cross-tenant platform operations list for `bmf platform ops`. */
export function renderPlatformOpsTable(ui: BmfUi, report: BmfPlatformOpsReport): void {
  const { colors } = ui;
  const filterParts: string[] = [];
  if (report.tenantId !== undefined) {
    filterParts.push(`tenant=${report.tenantId}`);
  }
  if (report.status !== undefined) {
    filterParts.push(`status=${report.status}`);
  }
  filterParts.push(`limit=${report.limit}`);

  const sections: string[] = [colors.dim(`Filters: ${filterParts.join(' · ')}`)];
  if (report.operations.length === 0) {
    sections.push('', colors.dim('No platform operations matched.'));
  } else {
    const opRows = report.operations.map((op): readonly [string, string] => {
      const badge = formatOperationStatusBadge(op.status, colors);
      const summary = `${badge} · ${colors.bold(op.kind)} · tenant=${op.tenantId} · ${op.actor} (${op.actorRole}) · ${colors.dim(op.createdAt)}`;
      const errSuffix =
        op.errorMessage !== null
          ? ` · ${colors.red(truncateSingleLine(op.errorMessage, 48))}`
          : '';
      return [op.operationId, `${summary}${errSuffix}`];
    });
    sections.push('', formatAlignedRows(opRows, colors));
  }

  ui.note(
    sections.join('\n'),
    `Platform operations (${report.operations.length}) · ${formatDisplayHost(report.serverUrl)}`,
  );
}

/** Renders a single durable operation detail card for `bmf platform ops --watch`. */
export function renderPlatformOperationDetail(
  ui: BmfUi,
  report: BmfPlatformOperationWatchReport,
): void {
  const { colors } = ui;
  const op = report.operation;
  const rows: (readonly [string, string])[] = [
    ['Operation', colors.bold(op.operationId)],
    ['Status', colors.bold(formatOperationStatusBadge(op.status, colors))],
    ['Kind', op.kind],
    ['Tenant', colors.bold(op.tenantId)],
    ['Actor', `${op.actor} ${colors.dim(`(${op.actorRole})`)}`],
    ['Reason', truncateSingleLine(op.reason, 80)],
    ...(op.temporalWorkflowId === null
      ? []
      : [['Workflow', colors.dim(op.temporalWorkflowId)] as const]),
    ['Created', colors.dim(op.createdAt)],
    ['Updated', colors.dim(op.updatedAt)],
    ...(op.completedAt === null ? [] : [['Completed', colors.dim(op.completedAt)] as const]),
    ...(op.errorMessage === null ? [] : [['Error', colors.red(op.errorMessage)] as const]),
    ['Polls', colors.dim(String(report.polls))],
  ];

  ui.note(
    formatAlignedRows(rows, colors),
    `Platform operation · ${formatDisplayHost(report.serverUrl)}`,
  );
}

/** Formats a single `ReceivedFactoryEvent` as a concise one-line live stream entry for TTY output. */
export function formatEventsListenLine(
  event: ReceivedFactoryEvent,
  colors: Colors,
): string {
  const parts: string[] = [];
  if (event.seq !== undefined) {
    parts.push(colors.dim(`#${event.seq}`));
  }
  parts.push(colors.cyan(colors.bold(event.type)));
  if (event.repo !== undefined) {
    parts.push(event.prNumber !== undefined ? `${event.repo}#${event.prNumber}` : event.repo);
  }
  if (event.headSha !== undefined) {
    parts.push(colors.dim(event.headSha.slice(0, 12)));
  }
  if (event.occurredAt !== undefined) {
    parts.push(colors.dim(event.occurredAt));
  }
  return parts.join('  ');
}

/** Renders a concise human-readable summary card for TTY `bmf watch` event waits. */
export function renderEventsWaitSummary(
  ui: BmfUi,
  result: BmfEventsWaitResult,
): void {
  const { colors } = ui;
  if (!result.ok) {
    const rows: (readonly [string, string])[] = [
      ['Tenant', colors.bold(result.tenantId)],
      ['Timeout', `${result.timeoutSeconds}s`],
      ['Received', `${result.receivedCount}/${result.expectedCount}`],
      ...(result.lastSeq === null
        ? []
        : [['Last seq', colors.dim(String(result.lastSeq))] as const]),
    ];
    ui.note(
      formatAlignedRows(rows, colors),
      `Event wait timed out · ${formatDisplayHost(result.serverUrl)}`,
    );
    return;
  }

  const rows: (readonly [string, string])[] = [
    ['Tenant', colors.bold(result.tenantId)],
    ['Matched', colors.green(String(result.count))],
    ...(result.lastSeq === null
      ? []
      : [['Last seq', colors.dim(String(result.lastSeq))] as const]),
  ];

  const eventLines = result.events
    .slice(0, 10)
    .map((evt): string => formatEventsListenLine(evt, colors));
  if (result.events.length > 10) {
    eventLines.push(colors.dim(`… +${result.events.length - 10} more (use --json for full payload)`));
  }

  const body =
    eventLines.length > 0
      ? [formatAlignedRows(rows, colors), '', ...eventLines].join('\n')
      : formatAlignedRows(rows, colors);
  ui.note(body, `Event received · ${formatDisplayHost(result.serverUrl)}`);
}

function formatDoctorStatusIcon(status: DoctorCheckStatus, colors: Colors): string {
  switch (status) {
    case 'pass':
      return colors.green('✓');
    case 'warn':
      return colors.yellow('!');
    case 'fail':
      return colors.red('✗');
    default: {
      const exhaustive: never = status;
      return String(exhaustive);
    }
  }
}

/** Renders the aligned full-stack diagnostic card and conditional 1-line Fix footer for `bmf doctor`. */
export function renderDoctorCard(ui: BmfUi, report: BmfDoctorReport): void {
  const { colors } = ui;
  const maxLabel = report.checks.reduce(
    (max, check): number => Math.max(max, check.label.length),
    0,
  );

  const checkLines = report.checks.map((check): string => {
    const icon = formatDoctorStatusIcon(check.status, colors);
    const label = colors.bold(check.label.padEnd(maxLabel));
    const timing = colors.dim(`(${check.durationMs}ms)`);
    return `${icon}  ${label}  ${check.summary} ${timing}`;
  });

  const sections: string[] = [checkLines.join('\n')];

  const actionableFixes = report.checks.filter(
    (check): boolean => check.status !== 'pass' && check.fix !== undefined && check.fix.length > 0,
  );
  if (actionableFixes.length > 0) {
    const fixLines = actionableFixes.map((check): string => {
      const icon = formatDoctorStatusIcon(check.status, colors);
      const label = colors.dim(check.label.padEnd(maxLabel));
      const fixCmd = check.fix ?? '';
      return `${icon}  ${label}  ${colors.cyan(fixCmd)}`;
    });
    sections.push('', colors.bold('Fix:'), fixLines.join('\n'));
  }

  const host = formatDisplayHost(report.serverUrl);
  ui.note(sections.join('\n'), `bmf doctor · ${host}`);
}

/** Formats a single watched PR/CI event into a clean live TTY status line. */
export function formatWatchEventLine(
  event: ReceivedFactoryEvent,
  colors: Colors,
): string {
  const details = classifyWatchEvent(event);
  const seqSuffix = event.seq === undefined ? '' : ` ${colors.dim(`#${event.seq}`)}`;
  const shaSuffix =
    event.headSha === undefined ? '' : ` ${colors.dim(event.headSha.slice(0, 7))}`;

  switch (details.kind) {
    case 'check_run': {
      const icon = details.failed
        ? colors.red('✗')
        : details.passed
          ? colors.green('✓')
          : colors.dim('○');
      const conclusionLabel = details.failed
        ? colors.red(details.conclusion)
        : details.passed
          ? colors.green(details.conclusion)
          : colors.dim(details.conclusion);
      return `${icon} ${colors.bold(details.name)} · ${conclusionLabel}${shaSuffix}${seqSuffix}`;
    }
    case 'pr_reviewed': {
      const icon = details.changesRequested
        ? colors.red('✗')
        : details.approved
          ? colors.green('✓')
          : colors.cyan('•');
      const stateLabel = details.changesRequested
        ? colors.red('changes requested')
        : details.approved
          ? colors.green('approved')
          : colors.cyan(details.reviewState);
      const bodyPart =
        details.bodySummary === undefined
          ? ''
          : ` — ${colors.dim(truncateSingleLine(details.bodySummary, 64))}`;
      return `${icon} Review ${stateLabel} by @${details.reviewerLogin}${bodyPart}${seqSuffix}`;
    }
    case 'review_findings': {
      const icon = details.blocking
        ? colors.red('✗')
        : details.approved
          ? colors.green('✓')
          : colors.yellow('•');
      const detailLabel = details.blocking
        ? colors.red(`${details.blockingCount} blocking / ${details.findingCount} finding(s)`)
        : details.approved
          ? colors.green('approved')
          : colors.yellow(`${details.findingCount} finding(s)`);
      return `${icon} Factory review (${details.reviewer}) · ${detailLabel}${seqSuffix}`;
    }
    case 'pr_synchronized': {
      const shaLabel =
        details.headSha === undefined ? 'new commit' : colors.cyan(details.headSha.slice(0, 7));
      const actorPart = details.actor === undefined ? '' : ` by @${details.actor}`;
      return `${colors.cyan('↻')} PR updated to ${shaLabel}${actorPart}${seqSuffix}`;
    }
    case 'pr_closed': {
      const actorPart = details.actor === undefined ? '' : ` by @${details.actor}`;
      if (details.merged) {
        return `${colors.green('✓')} PR merged${actorPart}${seqSuffix}`;
      }
      return `${colors.yellow('○')} PR closed without merge${actorPart}${seqSuffix}`;
    }
    case 'other':
      return formatEventsListenLine(event, colors);
    default: {
      const unreachable: never = details;
      return String(unreachable);
    }
  }
}

/** Renders the closing watch summary card for TTY `bmf watch`. */
export function renderWatchSummary(
  ui: BmfUi,
  result: BmfWatchResult,
): void {
  const { colors } = ui;
  const statusBadge = result.ok
    ? colors.green(result.reason.toUpperCase())
    : result.timedOut
      ? colors.yellow('TIMED OUT')
      : result.interrupted
        ? colors.yellow('INTERRUPTED')
        : colors.red(result.reason.toUpperCase());

  const rows: (readonly [string, string])[] = [
    ['Status', colors.bold(statusBadge)],
    ['PR', colors.bold(`${result.repo}#${result.prNumber}`)],
    ...(result.prTitle === undefined
      ? []
      : [['Title', truncateSingleLine(result.prTitle, 72)] as const]),
    ...(result.headSha === undefined
      ? []
      : [['Head SHA', colors.dim(result.headSha.slice(0, 12))] as const]),
    ['Tenant', colors.dim(result.tenantId)],
    ['Mode', result.until],
    ['Events', String(result.eventCount)],
    ...(result.lastSeq === null
      ? []
      : [['Last seq', colors.dim(String(result.lastSeq))] as const]),
  ];

  const sections: string[] = [formatAlignedRows(rows, colors)];
  if (result.checks.length > 0) {
    const checkLines = result.checks.slice(0, 15).map((check): string => {
      const icon = check.failed
        ? colors.red('✗')
        : check.passed
          ? colors.green('✓')
          : colors.dim('○');
      const conclusionLabel = check.failed
        ? colors.red(check.conclusion)
        : check.passed
          ? colors.green(check.conclusion)
          : colors.dim(check.conclusion);
      return `${icon} ${check.name} · ${conclusionLabel}`;
    });
    if (result.checks.length > 15) {
      checkLines.push(colors.dim(`… +${result.checks.length - 15} more (use --json for full list)`));
    }
    sections.push('', colors.bold('Checks'), checkLines.join('\n'));
  }

  ui.note(
    sections.join('\n'),
    `Watch summary · ${formatDisplayHost(result.serverUrl)}`,
  );
}

function formatTaskLifecycleBadge(lc: IssueLifecycleSnapshot, colors: Colors): string {
  switch (lc.state) {
    case 'ready':
      return colors.green('READY');
    case 'active':
    case 'reviewing':
    case 'investigating':
      return colors.cyan(lc.state.toUpperCase());
    case 'blocked':
    case 'changes_requested':
      return colors.red(lc.state === 'blocked' ? 'BLOCKED' : 'CHANGES');
    case 'awaiting_preflight':
    case 'awaiting_eval':
    case 'awaiting_rollout':
    case 'awaiting_ruling':
      return colors.yellow('WAIT');
    case 'merged':
    case 'verified':
    case 'done':
    case 'decomposed':
      return colors.green(lc.state.toUpperCase());
    case 'open':
      return colors.dim('OPEN');
    default: {
      const unreachable: never = lc.state;
      return colors.dim(String(unreachable));
    }
  }
}

function formatTaskDisjointBadge(item: FrontierReadyItem, colors: Colors): string {
  if (item.disjointStatus === 'disjoint') {
    return colors.green('[disjoint]');
  }
  if (item.disjointStatus === 'paths-unset') {
    return colors.yellow('[paths?]');
  }
  const conflicts = [...new Set([...item.conflictingChanges, ...item.conflictingItems])]
    .map(formatWorkItemId)
    .join(',');
  return colors.red(`[conflict:${conflicts}]`);
}

function formatTaskReadyLine(item: FrontierReadyItem, colors: Colors): string {
  const id = colors.bold(formatWorkItemId(item.id));
  const badge = formatTaskLifecycleBadge(item.lifecycle, colors);
  const disjoint = formatTaskDisjointBadge(item, colors);
  const loose = item.isLoose ? ` ${colors.dim('[loose]')}` : '';
  const blocks = item.blockingCount > 0 ? ` ${colors.dim(`blocks=${item.blockingCount}`)}` : '';
  const next = colors.dim(`→ ${item.lifecycle.nextAction.summary}`);
  return `${id}  ${badge}  ${disjoint}${loose}${blocks}  ${item.title}  ${next}`;
}

/** Renders a styled, scannable `bmf tasks` frontier and optional rollup card. */
export function renderTasksReport(
  ui: BmfUi,
  frontier: WorkGraphFrontierView,
  rollup?: WorkGraphRollupView,
): void {
  const { colors } = ui;
  const projectLabel =
    frontier.scope.projects !== undefined && frontier.scope.projects.length > 0
      ? frontier.scope.projects.join(', ')
      : frontier.scope.project;
  const scope =
    frontier.scope.rootId === undefined
      ? projectLabel
      : frontier.scope.rootId.includes('#')
        ? `${projectLabel} @ ${frontier.scope.rootId}`
        : `${projectLabel}#${frontier.scope.rootId}`;

  const changesById = new Map(frontier.active.map((pr) => [pr.id, pr]));
  const covered = new Set<string>();
  const activeLines: string[] = frontier.activeItems.map((item): string => {
    const prBits = item.linkedChangeIds.flatMap((cid): string[] => {
      covered.add(cid);
      const pr = changesById.get(cid);
      return pr === undefined
        ? []
        : [`PR ${formatWorkItemId(pr.id)} [${pr.status}]`];
    });
    const suffix = prBits.length === 0 ? '' : ` ${colors.dim(`· ${prBits.join(', ')}`)}`;
    return `${colors.bold(formatWorkItemId(item.id))}  ${colors.cyan('ACTIVE')}  ${item.title}${suffix}`;
  });
  for (const pr of frontier.active) {
    if (!covered.has(pr.id)) {
      const reviewNote =
        pr.reviewSummary === undefined ? '' : ` ${colors.dim(`(${pr.reviewSummary})`)}`;
      activeLines.push(
        `${colors.bold(`PR ${formatWorkItemId(pr.id)}`)}  ${colors.cyan(pr.status.toUpperCase())}  ${pr.title}${reviewNote}`,
      );
    }
  }

  const sections: string[] = [
    [
      `${colors.green(String(frontier.ready.length))} ready`,
      `${colors.cyan(String(activeLines.length))} active`,
      `${colors.red(String(frontier.blocked.length))} blocked`,
      `${colors.yellow(String(frontier.holds.length))} held`,
      `${colors.yellow(String(frontier.needsVerification.length))} verify`,
    ].join(colors.dim(' · ')),
  ];

  if (frontier.truncated) {
    sections.push(colors.yellow('! Provider response truncated at page limit'));
  }

  const epicLines =
    rollup !== undefined
      ? rollup.epics.map((ep): string => {
          const indent = '  '.repeat(ep.depth);
          const readyTag = ep.readyToClose ? ` ${colors.green('[READY TO CLOSE]')}` : '';
          return `${indent}${colors.bold(formatWorkItemId(ep.id))}  ${ep.doneLeaves}/${ep.totalLeaves} (${ep.percentComplete}%)  ${colors.dim(`r=${ep.readyLeaves} a=${ep.activeLeaves} b=${ep.blockedLeaves} h=${ep.heldLeaves}`)}  ${ep.title}${readyTag}`;
        })
      : frontier.epics.map((ep): string => {
          const readyTag = ep.readyToClose ? ` ${colors.green('[READY TO CLOSE]')}` : '';
          return `${colors.bold(formatWorkItemId(ep.id))}  ${ep.completed}/${ep.total} (${ep.percentCompleted}%)  ${colors.dim(`[${ep.state}]`)}  ${ep.title}${readyTag}`;
        });
  if (epicLines.length > 0) {
    sections.push('', colors.bold('Epics'), epicLines.join('\n'));
  }

  sections.push(
    '',
    colors.bold(`Ready (${frontier.ready.length})`),
    frontier.ready.length === 0
      ? colors.dim('(none)')
      : frontier.ready.map((item): string => formatTaskReadyLine(item, colors)).join('\n'),
  );

  const readyIds = new Set(frontier.ready.map((item) => item.id));
  const uniqueUnlinked = frontier.unlinked.filter((item) => !readyIds.has(item.id));
  if (uniqueUnlinked.length > 0) {
    sections.push(
      '',
      colors.bold(`Unlinked (${uniqueUnlinked.length})`),
      uniqueUnlinked.map((item): string => formatTaskReadyLine(item, colors)).join('\n'),
    );
  }

  if (activeLines.length > 0) {
    sections.push('', colors.bold(`Active (${activeLines.length})`), activeLines.join('\n'));
  }

  if (frontier.needsVerification.length > 0) {
    sections.push(
      '',
      colors.bold(`Needs verification (${frontier.needsVerification.length})`),
      frontier.needsVerification
        .map((v): string => {
          const reason =
            v.lifecycle.blockingReason === null
              ? ''
              : ` ${colors.dim(`(${v.lifecycle.blockingReason})`)}`;
          return `${colors.bold(formatWorkItemId(v.id))}  ${colors.yellow('VERIFY')}  ${v.title}${reason}`;
        })
        .join('\n'),
    );
  }

  if (frontier.holds.length > 0) {
    sections.push(
      '',
      colors.bold(`On hold (${frontier.holds.length})`),
      frontier.holds
        .map(
          (h): string =>
            `${colors.bold(formatWorkItemId(h.id))}  ${colors.yellow('HOLD')}  ${colors.dim(`[${h.gates.map((g) => g.label).join(',')}]`)}  ${h.title}`,
        )
        .join('\n'),
    );
  }

  if (frontier.blocked.length > 0) {
    sections.push(
      '',
      colors.bold(`Blocked (${frontier.blocked.length})`),
      frontier.blocked
        .map((b): string => {
          const blockers = b.openBlockers
            .map((ref) => formatQualifiedWorkItemRef(ref.id, ref.targetState))
            .join(',');
          return `${colors.bold(formatWorkItemId(b.id))}  ${colors.red('BLOCKED')}  ${colors.dim(`by ${blockers}`)}  ${b.title}`;
        })
        .join('\n'),
    );
  }

  if (rollup !== undefined) {
    if (rollup.criticalPath.length > 0) {
      sections.push(
        '',
        colors.bold('Critical path'),
        rollup.criticalPath
          .map((n): string => `${formatWorkItemId(n.id)} (${truncateSingleLine(n.title, 32)})`)
          .join(colors.dim(' → ')),
      );
    }
    if (rollup.topBottlenecks.length > 0) {
      sections.push(
        '',
        colors.bold('Top bottlenecks'),
        rollup.topBottlenecks
          .slice(0, 10)
          .map(
            (b): string =>
              `${colors.bold(formatWorkItemId(b.id))}  ${colors.dim(`unblocks ${b.transitiveUnblocks} (${b.directUnblocks} direct)`)}  ${b.title}`,
          )
          .join('\n'),
      );
    }
  }

  ui.note(sections.join('\n'), `Tasks · ${scope}`);
}

/** Renders a concise confirmation card after `bmf tasks new`. */
export function renderTasksCreatedCard(ui: BmfUi, created: CreatedWorkItemResult): void {
  const { colors } = ui;
  const rows: (readonly [string, string])[] = [
    ['Task', colors.bold(formatWorkItemId(created.id))],
    ...(created.url === undefined ? [] : [['URL', colors.cyan(created.url)] as const]),
    ...(created.parentId === undefined
      ? []
      : [['Parent', formatWorkItemId(created.parentId)] as const]),
    ...(created.blockedByIds.length === 0
      ? []
      : [['Blocked by', created.blockedByIds.map(formatWorkItemId).join(', ')] as const]),
    ...(created.blocksIds.length === 0
      ? []
      : [['Blocks', created.blocksIds.map(formatWorkItemId).join(', ')] as const]),
    ...(created.labelsApplied.length === 0
      ? []
      : [['Labels', colors.dim(created.labelsApplied.join(', '))] as const]),
    ...(created.fieldsUpdated.length === 0
      ? []
      : [['Fields', colors.dim(created.fieldsUpdated.join(', '))] as const]),
  ];
  ui.note(formatAlignedRows(rows, colors), 'Task created');
}

/** Renders a concise confirmation card after `bmf tasks link`. */
export function renderTasksLinkedCard(ui: BmfUi, linked: LinkedWorkItemResult): void {
  const { colors } = ui;
  const rows: (readonly [string, string])[] = [
    ['Task', colors.bold(formatWorkItemId(linked.id))],
    ...(linked.parentLinked === undefined
      ? []
      : [['Parent', formatWorkItemId(linked.parentLinked)] as const]),
    ...(linked.blockedByLinked.length === 0
      ? []
      : [['Blocked by', linked.blockedByLinked.map(formatWorkItemId).join(', ')] as const]),
    ...(linked.blocksLinked.length === 0
      ? []
      : [['Blocks', linked.blocksLinked.map(formatWorkItemId).join(', ')] as const]),
    ...(linked.labelsApplied.length === 0
      ? []
      : [['Labels', colors.dim(linked.labelsApplied.join(', '))] as const]),
  ];
  ui.note(formatAlignedRows(rows, colors), 'Task updated');
}

/** Renders a styled PR review findings card for `bmf review findings`. */
export function renderReviewFindingsCard(ui: BmfUi, snapshot: ChangeReviewSnapshot): void {
  const { colors } = ui;
  const stale =
    snapshot.review !== null && isReviewStale(snapshot.review.reviewedCommit, snapshot.headSha);
  const verdictBadge =
    snapshot.review === null
      ? colors.dim('NO REVIEW')
      : snapshot.review.verdict === 'PASS'
        ? colors.green('PASS')
        : colors.red('ACTION REQUIRED');

  const rows: (readonly [string, string])[] = [
    ['PR', colors.bold(`${snapshot.repo}#${snapshot.changeNumber}`)],
    ...(snapshot.title === undefined
      ? []
      : [['Title', truncateSingleLine(snapshot.title, 72)] as const]),
    ['State', `${snapshot.state} ${colors.dim(`· head ${snapshot.headSha?.slice(0, 12) ?? 'unknown'}`)}`],
    [
      'Checks',
      `${snapshot.checks.overall} ${colors.dim(`(${snapshot.checks.total} total, ${snapshot.checks.failing} failing, ${snapshot.checks.pending} pending)`)}`,
    ],
    [
      'Review',
      `${colors.bold(verdictBadge)}${stale ? ` ${colors.yellow('STALE')}` : ''}`,
    ],
  ];

  const sections: string[] = [formatAlignedRows(rows, colors)];
  if (snapshot.review !== null) {
    if (snapshot.review.summary.length > 0) {
      sections.push('', snapshot.review.summary);
    }
    if (snapshot.review.findings.length > 0) {
      const findingLines = snapshot.review.findings.map((finding): string => {
        const sev =
          finding.severity === 'BLOCKER' || finding.severity === 'HIGH'
            ? colors.red(finding.severity)
            : colors.yellow(finding.severity);
        const loc = finding.location.length > 0 ? ` ${colors.dim(finding.location)}` : '';
        const remedy =
          finding.remedy === null ? '' : `\n    ${colors.dim('Fix:')} ${finding.remedy}`;
        return `#${finding.id} ${sev}${loc} — ${finding.body}${remedy}`;
      });
      sections.push(
        '',
        colors.bold(`Findings (${snapshot.review.findings.length})`),
        findingLines.join('\n'),
      );
    }
  } else {
    sections.push('', colors.dim('No Factory review comment found on this PR.'));
  }

  ui.note(sections.join('\n'), `Review findings · ${snapshot.repo}#${snapshot.changeNumber}`);
}

/** Renders a compact summary card for `bmf memory search` (no raw JSON dumps). */
export function renderMemorySearchResults(ui: BmfUi, report: BmfMemorySearchReport): void {
  const { colors } = ui;
  const headerRows: (readonly [string, string])[] = [
    ['Query', colors.bold(truncateSingleLine(report.query, 64))],
    ['Repo', report.repo],
    [
      'Results',
      `${report.facts.length} facts · ${report.checkpoints.length} checkpoints · ${report.sourceCards.length} excerpts`,
    ],
  ];
  const sections: string[] = [formatAlignedRows(headerRows, colors)];

  if (report.abstain) {
    sections.push(
      '',
      colors.yellow(
        report.abstainReason === undefined
          ? 'No high-confidence matches found.'
          : `No high-confidence matches: ${report.abstainReason}`,
      ),
    );
  }

  if (report.facts.length > 0) {
    const factLines = report.facts.slice(0, 12).map((fact): string => {
      const text = fact.title ?? fact.statement ?? fact.summary ?? fact.content ?? fact.id;
      const metaParts: string[] = [];
      if (fact.score !== undefined) {
        metaParts.push(fact.score.toFixed(2));
      } else if (fact.confidence !== undefined) {
        metaParts.push(fact.confidence.toFixed(2));
      }
      if (fact.status !== undefined) {
        metaParts.push(fact.status);
      }
      const meta = metaParts.length === 0 ? '' : ` ${colors.dim(`(${metaParts.join(' · ')})`)}`;
      return `${colors.cyan(`[${fact.kind}]`)} ${truncateSingleLine(text, 84)}${meta}`;
    });
    if (report.facts.length > 12) {
      factLines.push(colors.dim(`… +${report.facts.length - 12} more (pass --json for all results)`));
    }
    sections.push('', colors.bold('Facts'), factLines.join('\n'));
  }

  if (report.checkpoints.length > 0) {
    const cpLines = report.checkpoints.slice(0, 5).map((cp): string => {
      const label = cp.summary ?? cp.goal ?? cp.nextStep ?? cp.sessionId ?? cp.id ?? 'checkpoint';
      return `${colors.dim('•')} ${truncateSingleLine(label, 88)}`;
    });
    sections.push('', colors.bold('Checkpoints'), cpLines.join('\n'));
  }

  if (report.sourceCards.length > 0) {
    const cardLines = report.sourceCards.slice(0, 5).map((card): string => {
      return `${colors.dim(`[${card.sourceType}]`)} ${colors.bold(truncateSingleLine(card.title, 36))} — ${truncateSingleLine(card.excerpt, 64)}`;
    });
    sections.push('', colors.bold('Excerpts'), cardLines.join('\n'));
  }

  if (
    !report.abstain &&
    report.facts.length === 0 &&
    report.checkpoints.length === 0 &&
    report.sourceCards.length === 0
  ) {
    sections.push('', colors.dim('No matching memory entries found.'));
  }

  ui.note(sections.join('\n'), `Memory search · ${formatDisplayHost(report.serverUrl)}`);
}

/** Renders a concise summary card for `bmf update`. */
export function renderUpdateSummary(ui: BmfUi, report: BmfUpdateReport): void {
  const { colors } = ui;
  const versionText = report.updateAvailable
    ? `${report.currentVersion} → ${colors.bold(colors.green(report.latestVersion))}`
    : colors.green(`${report.currentVersion} (up to date)`);
  const rows: (readonly [string, string])[] = [
    ['Version', versionText],
    ['Method', report.method],
    ['Target', colors.dim(report.executablePath)],
    ...(report.command === undefined ? [] : [['Command', colors.cyan(report.command)] as const]),
    ...(report.assetName === undefined ? [] : [['Asset', report.assetName] as const]),
    ...(report.sha256 === undefined
      ? []
      : [['SHA-256', colors.dim(report.sha256.slice(0, 16))] as const]),
  ];
  ui.note(formatAlignedRows(rows, colors), `bmf update · ${report.repo}`);
}

/** Renders the unclaimed Factory backlog list for `bmf tasks backlog`. */
export function renderTasksBacklogCard(ui: BmfUi, report: ListFactoryBacklogReport): void {
  const { colors } = ui;
  if (report.sessions.length === 0) {
    ui.note(
      colors.dim('No ready backlog tasks.'),
      `Factory backlog · ${formatDisplayHost(report.serverUrl)}`,
    );
    return;
  }
  const rows = report.sessions.map((item: BacklogSessionItem): readonly [string, string] => {
    const label = item.title ?? `${item.repo} (${item.phase}/${item.stage})`;
    return [
      item.sessionId,
      `${colors.bold(label)} · ${colors.dim(item.repo)} · ${colors.green(item.stage)}`,
    ];
  });
  ui.note(
    formatAlignedRows(rows, colors),
    `Factory backlog (${report.count}) · ${formatDisplayHost(report.serverUrl)}`,
  );
}

/** Renders the dispatched child session card for `bmf tasks dispatch`. */
export function renderTasksDispatchCard(ui: BmfUi, report: DispatchBacklogReport): void {
  const { colors } = ui;
  const rows: (readonly [string, string])[] = [
    ['Backlog ID', colors.dim(report.backlogSessionId)],
    ['Session ID', colors.bold(report.session.sessionId)],
    ['Repo', report.session.repo],
    ['Phase', colors.cyan(report.session.phase)],
    ...(report.session.temporalWorkflowId
      ? [['Workflow', colors.dim(report.session.temporalWorkflowId)] as const]
      : []),
  ];
  ui.note(formatAlignedRows(rows, colors), 'Dispatched to worker');
}

/** Renders a concise confirmation card for `bmf tasks claim` and `bmf tasks advance`. */
export function renderTasksActionCard(
  ui: BmfUi,
  title: string,
  sessionId: string,
  payload: unknown,
): void {
  const { colors } = ui;
  const summary =
    typeof payload === 'object' && payload !== null && !Array.isArray(payload)
      ? JSON.stringify(payload, null, 2).slice(0, 600)
      : String(payload);
  ui.note(`${colors.bold(sessionId)}\n${colors.dim(summary)}`, title);
}
