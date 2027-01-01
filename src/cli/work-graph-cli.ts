/**
 * @fileoverview Stateless local `bmf tasks` CLI (`bmf tasks` / `bmf tasks list`,
 * `bmf tasks new`, `bmf tasks link`) built with `effect/cli`, talking solely to
 * `WorkGraphPort` and pure computed views (`computeFrontierView` / `computeRollupView`).
 */

import { Argument, Command, Flag } from 'effect/cli';

import { PermanentFactoryError } from '../domain/errors.js';
import {
  parseIssueArchetypeStrict,
  type IssueLifecycleSnapshot,
} from '../domain/lifecycle.js';
import { repoSlugSchema } from '../domain/schemas.js';
import {
  formatCanonicalQualifiedId,
  formatQualifiedWorkItemRef,
  formatWorkItemId,
  parseQualifiedWorkItemRef,
  WorkItemPostCreateError,
  type WorkGraphPort,
  type WorkGraphScope,
  type CreatedWorkItemResult,
  type LinkedWorkItemResult,
  type WorkItemEdgesInput,
  type WorkItemId,
} from '../domain/work-graph.js';
import {
  computeFrontierView,
  computeRollupView,
  type FrontierReadyItem,
  type WorkGraphFrontierView,
  type WorkGraphRollupView,
} from '../projections/work-graph-views.js';
import {
  resolveGitCwdRepoDetail,
  type ResolveRepoFromGitCwdOptions,
} from '../lib/memory-sync-discovery.js';
import {
  boundedIntFlag,
  effectFromAsync,
  jsonFlag,
  nonEmptyStringFlag,
  optionToUndefined,
  runEffectCli,
  splitCsvValues,
  strictBoolFlag,
  type CliCommand,
} from './effect-cli-runner.js';
import type {
  DispatchBacklogReport,
  DispatchMode,
  ListFactoryBacklogReport,
} from './factory-backlog.js';

/** Allowed values for `reviewSatisfiedBy` on Factory MCP `task(action='advance')`. */
export const REVIEW_SATISFIED_BY_VALUES = ['native_code_review', 'byo_mcp', 'human'] as const;
export type ReviewSatisfiedBy = (typeof REVIEW_SATISFIED_BY_VALUES)[number];

export type WorkGraphPortResolver = (provider: string) => WorkGraphPort;

/** Options controlling git remote `origin` repository auto-detection for CLI commands. */
export interface ResolveCliRepoOptions {
  readonly cwd?: string;
  readonly execGit?: ResolveRepoFromGitCwdOptions['execGit'];
}

/**
 * Resolves a GitHub `owner/repo` slug from an explicit `--repo` flag or by inspecting
 * `git remote get-url origin`. Fails closed with a clear actionable error when unset
 * outside a GitHub repository.
 */
export async function resolveCliRepoSlug(
  explicitRepo: string | undefined,
  options: ResolveCliRepoOptions = {},
): Promise<string> {
  if (explicitRepo !== undefined) {
    const normalized = explicitRepo.trim().toLowerCase();
    const parsed = repoSlugSchema.safeParse(normalized);
    if (!parsed.success) {
      throw new PermanentFactoryError(
        `Invalid '--repo' value '${explicitRepo}': expected 'owner/repo'`,
      );
    }
    return parsed.data;
  }

  const targetCwd = options.cwd ?? process.cwd();
  const resolution = await resolveGitCwdRepoDetail(
    targetCwd,
    options.execGit === undefined ? {} : { execGit: options.execGit },
  );

  switch (resolution.kind) {
    case 'github':
      return resolution.repo;
    case 'missing_dir':
      throw new PermanentFactoryError(
        `Cannot detect repository: directory '${targetCwd}' does not exist. Pass '--repo owner/repo'.`,
      );
    case 'not_git_repo':
      throw new PermanentFactoryError(
        `Cannot detect repository: '${targetCwd}' is not inside a Git repository. Pass '--repo owner/repo'.`,
      );
    case 'local_git_no_remote':
      throw new PermanentFactoryError(
        "Cannot detect repository: Git remote 'origin' is missing or invalid. Pass '--repo owner/repo'.",
      );
    case 'non_github_remote':
      throw new PermanentFactoryError(
        `Cannot detect repository: remote host '${resolution.host}' is not GitHub. Pass '--repo owner/repo'.`,
      );
    default: {
      const unreachable: never = resolution;
      throw new PermanentFactoryError(`Unexpected git repo resolution: ${String(unreachable)}`);
    }
  }
}

/** I/O and presentation hooks accepted by `createTasksCommand` and `runTasksCli`. */
export interface TasksCliIo extends ResolveCliRepoOptions {
  readonly writeStdout: (text: string) => void;
  readonly writeStderr: (text: string) => void;
  readonly resolvePort: WorkGraphPortResolver;
  readonly renderTasks?: (frontier: WorkGraphFrontierView, rollup?: WorkGraphRollupView) => void;
  readonly renderCreated?: (created: CreatedWorkItemResult) => void;
  readonly renderLinked?: (linked: LinkedWorkItemResult) => void;
  readonly listBacklog?: (input: {
    readonly repo?: string;
    readonly limit?: number;
    readonly tenantId?: string;
  }) => Promise<ListFactoryBacklogReport>;
  readonly dispatchBacklog?: (input: {
    readonly sessionId: string;
    readonly mode: DispatchMode;
    readonly baseBranch?: string;
    readonly tenantId?: string;
  }) => Promise<DispatchBacklogReport>;
  readonly claimTask?: (input: {
    readonly sessionId: string;
    readonly agentId?: string;
    readonly tenantId?: string;
  }) => Promise<unknown>;
  readonly advanceTask?: (input: {
    readonly sessionId: string;
    readonly stage: string;
    readonly agentId: string;
    readonly leaseEpoch: number;
    readonly evidence?: string;
    readonly reviewSatisfiedBy?: ReviewSatisfiedBy;
    readonly tenantId?: string;
  }) => Promise<unknown>;
  readonly renderBacklog?: (report: ListFactoryBacklogReport) => void;
  readonly renderDispatched?: (report: DispatchBacklogReport) => void;
  readonly renderTaskAction?: (title: string, sessionId: string, payload: unknown) => void;
}

const sectionLines = (title: string, rows: readonly string[]): readonly string[] => [
  '',
  title,
  ...(rows.length === 0 ? ['  (none)'] : rows),
];

function normalizeQualifiedEdgeArg(raw: string): WorkItemId {
  const parsed = parseQualifiedWorkItemRef(raw);
  return formatCanonicalQualifiedId(parsed.id, parsed.targetState);
}

function extractEdges(
  repo: string,
  input: {
    readonly parentId?: string;
    readonly blockedBy: readonly string[];
    readonly blocks: readonly string[];
    readonly hold?: string;
  },
): WorkItemEdgesInput {
  if (input.parentId !== undefined && input.parentId.includes('@')) {
    throw new Error(`Flag '--parent' does not accept state qualifiers ('${input.parentId}')`);
  }
  const blockedByIds = splitCsvValues(input.blockedBy).map(normalizeQualifiedEdgeArg);
  const blocksIds = splitCsvValues(input.blocks).map(normalizeQualifiedEdgeArg);
  return {
    project: repo,
    ...(input.parentId === undefined ? {} : { parentId: input.parentId }),
    ...(blockedByIds.length === 0 ? {} : { blockedByIds }),
    ...(blocksIds.length === 0 ? {} : { blocksIds }),
    ...(input.hold === undefined ? {} : { hold: input.hold }),
  };
}

const formatLifecycleBadge = (lc: IssueLifecycleSnapshot): string => `[${lc.archetype}:${lc.state}]`;
const formatNextAction = (lc: IssueLifecycleSnapshot): string => `| next: ${lc.nextAction.summary}`;
const formatMergedPrBadge = (mergedPrs: readonly WorkItemId[] | undefined): string =>
  mergedPrs === undefined || mergedPrs.length === 0
    ? ''
    : ` [merged-prs:${mergedPrs.map(formatWorkItemId).join(',')}]`;

function formatReadyRow(item: FrontierReadyItem): string {
  const badge =
    item.disjointStatus === 'disjoint'
      ? '[disjoint]'
      : item.disjointStatus === 'paths-unset'
        ? '[paths-unset]'
        : `[conflicts: ${[...new Set([...item.conflictingChanges, ...item.conflictingItems])].map(formatWorkItemId).join(',')}]`;
  return `  ${formatWorkItemId(item.id)} ${formatLifecycleBadge(item.lifecycle)} blocks=${item.blockingCount} ${badge}${item.isLoose ? ' [loose]' : ''} ${item.title} ${formatNextAction(item.lifecycle)}`;
}

/** Formats frontier and optional recursive rollup views into a crisp plain-text report. */
export function formatTasksReport(
  frontier: WorkGraphFrontierView,
  rollup?: WorkGraphRollupView,
): string {
  const projectLabel =
    frontier.scope.projects !== undefined && frontier.scope.projects.length > 0
      ? frontier.scope.projects.join(',')
      : frontier.scope.project;
  const scope =
    frontier.scope.rootId === undefined
      ? projectLabel
      : frontier.scope.rootId.includes('#')
        ? `${projectLabel} @ ${frontier.scope.rootId}`
        : `${projectLabel}#${frontier.scope.rootId}`;
  const epicRows =
    rollup !== undefined
      ? rollup.epics.map((ep) => {
          const arch = ep.lifecycle.archetype === 'code' ? '' : ` ${formatLifecycleBadge(ep.lifecycle)}`;
          return `${'  '.repeat(ep.depth + 1)}${formatWorkItemId(ep.id)}${arch} ${ep.doneLeaves}/${ep.totalLeaves} (${ep.percentComplete}%) [ready=${ep.readyLeaves} active=${ep.activeLeaves} blocked=${ep.blockedLeaves} held=${ep.heldLeaves}] ${ep.title}${ep.readyToClose ? ' [READY TO CLOSE]' : ''}`;
        })
      : frontier.epics.map((ep) => {
          const arch = ep.lifecycle.archetype === 'code' ? '' : ` ${formatLifecycleBadge(ep.lifecycle)}`;
          return `  ${formatWorkItemId(ep.id)}${arch} ${ep.completed}/${ep.total} (${ep.percentCompleted}%) [${ep.state}] ${ep.title}${ep.readyToClose ? ' [READY TO CLOSE]' : ''}`;
        });
  const changesById = new Map(frontier.active.map((pr) => [pr.id, pr]));
  const covered = new Set<string>();
  const activeRows: string[] = frontier.activeItems.map((item) => {
    const sigs = item.signals.map((s) => `${s.source}:${s.detail}`).join(', ');
    const prs = item.linkedChangeIds.flatMap((cid) => {
      covered.add(cid);
      const pr = changesById.get(cid);
      return pr === undefined
        ? []
        : [
            `PR ${formatWorkItemId(pr.id)} [${pr.status}]${pr.reviewSummary === undefined ? '' : ` (${pr.reviewSummary})`}`,
          ];
    });
    return `  ${formatWorkItemId(item.id)} ${formatLifecycleBadge(item.lifecycle)} blocks=${item.blockingCount} [${sigs.length === 0 ? 'active' : sigs}]${formatMergedPrBadge(item.mergedPrs)} ${item.title}${prs.length === 0 ? '' : ` | ${prs.join('; ')}`} ${formatNextAction(item.lifecycle)}`;
  });
  for (const pr of frontier.active) {
    if (!covered.has(pr.id)) {
      activeRows.push(
        `  PR ${formatWorkItemId(pr.id)} [${pr.status}] issues=${pr.linkedItemIds.map(formatWorkItemId).join(',')} ${pr.title}${pr.reviewSummary === undefined ? '' : ` | ${pr.reviewSummary}`}`,
      );
    }
  }
  return `${[
    `TASKS (${scope})`,
    ...(frontier.truncated ? ['  [warning] provider response truncated at page limit'] : []),
    ...sectionLines('EPICS', epicRows),
    ...sectionLines(`READY (${frontier.ready.length})`, frontier.ready.map(formatReadyRow)),
    ...sectionLines(`UNLINKED (${frontier.unlinked.length})`, frontier.unlinked.map(formatReadyRow)),
    ...sectionLines(`ACTIVE (${activeRows.length})`, activeRows),
    ...sectionLines(
      `NEEDS VERIFICATION (${frontier.needsVerification.length})`,
      frontier.needsVerification.map(
        (v) =>
          `  ${formatWorkItemId(v.id)} ${formatLifecycleBadge(v.lifecycle)}${formatMergedPrBadge(v.mergedPrs)} ${v.title}${v.lifecycle.blockingReason === null ? '' : ` (reason: ${v.lifecycle.blockingReason})`} ${formatNextAction(v.lifecycle)}`,
      ),
    ),
    ...sectionLines(
      `HOLDS (${frontier.holds.length})`,
      frontier.holds.map(
        (h) =>
          `  ${formatWorkItemId(h.id)} ${formatLifecycleBadge(h.lifecycle)} [${h.gates.map((g) => g.label).join(',')}] ${h.title} ${formatNextAction(h.lifecycle)}`,
      ),
    ),
    ...sectionLines(
      `BLOCKED (${frontier.blocked.length})`,
      frontier.blocked.map(
        (b) =>
          `  ${formatWorkItemId(b.id)}${b.external === true ? ' [external]' : ''} ${formatLifecycleBadge(b.lifecycle)} by=${b.openBlockers.map((ref) => formatQualifiedWorkItemRef(ref.id, ref.targetState)).join(',')} blocks=${b.blockingCount} ${b.title} ${formatNextAction(b.lifecycle)}`,
      ),
    ),
    ...(rollup === undefined
      ? []
      : [
          ...sectionLines(
            'CRITICAL PATH',
            rollup.criticalPath.length === 0
              ? []
              : [
                  `  ${rollup.criticalPath.map((n) => `${formatWorkItemId(n.id)}${n.external === true ? ' [external]' : ''} (${n.title})`).join(' -> ')}`,
                ],
          ),
          ...sectionLines(
            'TOP BOTTLENECKS',
            rollup.topBottlenecks.slice(0, 10).map(
              (b) =>
                `  ${formatWorkItemId(b.id)} unblocks=${b.transitiveUnblocks} (direct=${b.directUnblocks}) ${b.title}`,
            ),
          ),
        ]),
  ].join('\n')}\n`;
}

const formatErr = (err: unknown): string => (err instanceof Error ? err.message : String(err));

/** Formats `WorkItemPostCreateError` as structured JSON stderr when `--json` is active. */
export function tryFormatWorkGraphError(
  err: unknown,
  jsonOutput: boolean,
  writeStderr: (text: string) => void,
): number | undefined {
  if (jsonOutput && err instanceof WorkItemPostCreateError) {
    writeStderr(
      `${JSON.stringify(
        {
          error: err.message,
          createdId: err.createdId,
          ...(err.createdUrl === undefined ? {} : { createdUrl: err.createdUrl }),
        },
        null,
        2,
      )}\n`,
    );
    return 1;
  }
  return undefined;
}

const TASKS_LIST_FLAGS = {
  provider: nonEmptyStringFlag('provider').pipe(
    Flag.withDefault('github'),
    Flag.withDescription('Task tracker provider (default: github)'),
  ),
  repo: Flag.String('repo').pipe(
    Flag.atLeast(0),
    Flag.withDescription(
      'Repository (owner/repo); auto-detected from origin remote when omitted. Repeat or comma-separate for multi-repo views',
    ),
  ),
  epic: nonEmptyStringFlag('epic').pipe(
    Flag.withDescription('Limit tasks to a specific epic issue number'),
    Flag.optional,
  ),
  holdPrefix: nonEmptyStringFlag('hold-prefix').pipe(
    Flag.withDescription('Custom hold label prefix (default: hold:)'),
    Flag.optional,
  ),
  disjoint: strictBoolFlag('disjoint').pipe(
    Flag.withDescription('Show only ready tasks with non-overlapping owned paths'),
  ),
  rollup: strictBoolFlag('rollup').pipe(
    Flag.withDescription('Include epic progress rollup, critical path, and top bottlenecks'),
  ),
  json: jsonFlag(),
} as const;

type TasksListCliConfig = Command.Command.Config.Infer<typeof TASKS_LIST_FLAGS>;

/** Builds the declarative `bmf tasks` command tree (default/`list`, `new`, `link`). */
export function createTasksCommand(io: TasksCliIo): CliCommand<'tasks'> {
  const handleListAction = (parsed: TasksListCliConfig): ReturnType<typeof effectFromAsync> =>
    effectFromAsync(async (): Promise<number> => {
      const explicitRepos = splitCsvValues(parsed.repo);
      const repos =
        explicitRepos.length > 0
          ? explicitRepos
          : [
              await resolveCliRepoSlug(undefined, {
                ...(io.cwd === undefined ? {} : { cwd: io.cwd }),
                ...(io.execGit === undefined ? {} : { execGit: io.execGit }),
              }),
            ];
      const epic = optionToUndefined(parsed.epic);
      const holdPrefix = optionToUndefined(parsed.holdPrefix);
      const scope: WorkGraphScope = {
        project: repos.join(','),
        ...(repos.length > 1 ? { projects: repos } : {}),
        ...(epic === undefined ? {} : { rootId: epic }),
      };
      const snapshot = await io.resolvePort(parsed.provider).fetchSnapshot(scope);
      const frontier = computeFrontierView(snapshot, {
        ...(holdPrefix === undefined ? {} : { holdPrefix }),
        disjointOnly: parsed.disjoint,
      });
      const rollup = parsed.rollup
        ? computeRollupView(snapshot, holdPrefix === undefined ? {} : { holdPrefix })
        : undefined;

      if (parsed.json) {
        io.writeStdout(
          `${JSON.stringify(rollup === undefined ? frontier : { frontier, rollup }, null, 2)}\n`,
        );
        return 0;
      }

      if (io.renderTasks !== undefined) {
        io.renderTasks(frontier, rollup);
        return 0;
      }

      io.writeStdout(formatTasksReport(frontier, rollup));
      return 0;
    });

  const tasksListCommand = Command.make('list', TASKS_LIST_FLAGS, handleListAction).pipe(
    Command.withDescription('List ready, active, blocked, and held tasks'),
  );

  const tasksNewCommand = Command.make(
    'new',
    {
      provider: nonEmptyStringFlag('provider').pipe(
        Flag.withDefault('github'),
        Flag.withDescription('Task tracker provider (default: github)'),
      ),
      repo: nonEmptyStringFlag('repo').pipe(
        Flag.withDescription('Repository (owner/repo); auto-detected from origin remote when omitted'),
        Flag.optional,
      ),
      title: nonEmptyStringFlag('title').pipe(Flag.withDescription('Task title')),
      archetype: nonEmptyStringFlag('archetype').pipe(
        Flag.withDescription('Task type (e.g. code, eval_gated, ops)'),
        Flag.mapTryCatch(parseIssueArchetypeStrict, formatErr),
        Flag.optional,
      ),
      body: nonEmptyStringFlag('body').pipe(
        Flag.withDescription('Task description'),
        Flag.optional,
      ),
      parent: nonEmptyStringFlag('parent').pipe(
        Flag.withDescription('Parent epic issue number'),
        Flag.optional,
      ),
      blockedBy: Flag.String('blocked-by').pipe(
        Flag.atLeast(0),
        Flag.withDescription('Upstream blockers, optionally qualified with @merged or @verified'),
      ),
      blocks: Flag.String('blocks').pipe(
        Flag.atLeast(0),
        Flag.withDescription('Downstream tasks blocked by this task'),
      ),
      paths: Flag.String('paths').pipe(
        Flag.atLeast(0),
        Flag.withDescription('Owned file path globs for parallel scheduling'),
      ),
      done: nonEmptyStringFlag('done').pipe(
        Flag.withDescription('Done criteria recorded in the task description'),
        Flag.optional,
      ),
      verify: nonEmptyStringFlag('verify').pipe(
        Flag.withDescription('Verification command or checklist'),
        Flag.optional,
      ),
      hold: nonEmptyStringFlag('hold').pipe(
        Flag.withDescription('Hold reason applied as a hold:<reason> label'),
        Flag.optional,
      ),
      project: Flag.Int('project').pipe(
        Flag.withDescription('GitHub Project board number'),
        Flag.mapTryCatch(
          (val): number => {
            if (!Number.isInteger(val) || val <= 0) {
              throw new Error("Flag '--project' must be a positive integer");
            }
            return val;
          },
          formatErr,
        ),
        Flag.optional,
      ),
      field: Flag.String('field').pipe(
        Flag.atLeast(0),
        Flag.withDescription('Project board field in KEY=VALUE form (requires --project)'),
      ),
      json: jsonFlag(),
    },
    (parsed) =>
      effectFromAsync(async (): Promise<number> => {
        try {
          const explicitRepo = optionToUndefined(parsed.repo);
          const repo =
            explicitRepo !== undefined
              ? explicitRepo
              : await resolveCliRepoSlug(undefined, {
                  ...(io.cwd === undefined ? {} : { cwd: io.cwd }),
                  ...(io.execGit === undefined ? {} : { execGit: io.execGit }),
                });
          const parentId = optionToUndefined(parsed.parent);
          const hold = optionToUndefined(parsed.hold);
          const archetype = optionToUndefined(parsed.archetype);
          const body = optionToUndefined(parsed.body);
          const doneCondition = optionToUndefined(parsed.done);
          const verification = optionToUndefined(parsed.verify);
          const boardNumber = optionToUndefined(parsed.project);
          const fields: Record<string, string> = {};
          for (const pair of parsed.field) {
            const eq = pair.indexOf('=');
            if (eq <= 0 || eq === pair.length - 1) {
              throw new Error(`Flag '--field' must be KEY=VALUE, got '${pair}'`);
            }
            fields[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
          }
          if (boardNumber === undefined && Object.keys(fields).length > 0) {
            throw new Error("Flag '--field' requires '--project'");
          }
          const ownedPaths = splitCsvValues(parsed.paths);
          const created = await io.resolvePort(parsed.provider).createWorkItem({
            ...extractEdges(repo, {
              ...(parentId === undefined ? {} : { parentId }),
              blockedBy: parsed.blockedBy,
              blocks: parsed.blocks,
              ...(hold === undefined ? {} : { hold }),
            }),
            title: parsed.title,
            ...(archetype === undefined ? {} : { archetype }),
            ...(body === undefined ? {} : { body }),
            ...(ownedPaths.length === 0 ? {} : { ownedPaths }),
            ...(doneCondition === undefined ? {} : { doneCondition }),
            ...(verification === undefined ? {} : { verification }),
            ...(boardNumber === undefined ? {} : { boardNumber }),
            ...(Object.keys(fields).length === 0 ? {} : { fields }),
          });
          if (parsed.json) {
            io.writeStdout(`${JSON.stringify(created, null, 2)}\n`);
          } else if (io.renderCreated !== undefined) {
            io.renderCreated(created);
          } else {
            io.writeStdout(
              `Created ${formatWorkItemId(created.id)}${created.url === undefined ? '' : ` (${created.url})`}\n`,
            );
          }
          return 0;
        } catch (err) {
          const handledCode = tryFormatWorkGraphError(err, parsed.json, io.writeStderr);
          if (handledCode !== undefined) {
            return handledCode;
          }
          throw err;
        }
      }),
  ).pipe(Command.withDescription('Create a new task with optional dependencies and hold gates'));

  const tasksLinkCommand = Command.make(
    'link',
    {
      issueArg: Argument.optional(
        Argument.String('issue').pipe(
          Argument.withDescription('Task ID or issue number to update'),
        ),
      ),
      provider: nonEmptyStringFlag('provider').pipe(
        Flag.withDefault('github'),
        Flag.withDescription('Task tracker provider (default: github)'),
      ),
      repo: nonEmptyStringFlag('repo').pipe(
        Flag.withDescription('Repository (owner/repo); auto-detected from origin remote when omitted'),
        Flag.optional,
      ),
      issue: nonEmptyStringFlag('issue').pipe(
        Flag.withDescription('Task ID or issue number to update (alternative to positional argument)'),
        Flag.optional,
      ),
      parent: nonEmptyStringFlag('parent').pipe(
        Flag.withDescription('Parent epic issue number'),
        Flag.optional,
      ),
      blockedBy: Flag.String('blocked-by').pipe(
        Flag.atLeast(0),
        Flag.withDescription('Upstream blockers, optionally qualified with @merged or @verified'),
      ),
      blocks: Flag.String('blocks').pipe(
        Flag.atLeast(0),
        Flag.withDescription('Downstream tasks blocked by this task'),
      ),
      hold: nonEmptyStringFlag('hold').pipe(
        Flag.withDescription('Hold reason applied as a hold:<reason> label'),
        Flag.optional,
      ),
      json: jsonFlag(),
    },
    (parsed) =>
      effectFromAsync(async (): Promise<void> => {
        const argIssue = optionToUndefined(parsed.issueArg)?.trim();
        const flagIssue = optionToUndefined(parsed.issue);
        if (argIssue !== undefined && argIssue.length > 0 && flagIssue !== undefined) {
          throw new Error("Pass the task number either as a positional argument or with '--issue', not both");
        }
        const targetIssue = (argIssue !== undefined && argIssue.length > 0 ? argIssue : flagIssue);
        if (targetIssue === undefined) {
          throw new Error('Task number is required: bmf tasks link <issue> [--blocked-by ...] [--blocks ...] [--parent ...] [--hold ...]');
        }
        const explicitRepo = optionToUndefined(parsed.repo);
        const repo =
          explicitRepo !== undefined
            ? explicitRepo
            : await resolveCliRepoSlug(undefined, {
                ...(io.cwd === undefined ? {} : { cwd: io.cwd }),
                ...(io.execGit === undefined ? {} : { execGit: io.execGit }),
              });
        const parentId = optionToUndefined(parsed.parent);
        const hold = optionToUndefined(parsed.hold);
        const edges = extractEdges(repo, {
          ...(parentId === undefined ? {} : { parentId }),
          blockedBy: parsed.blockedBy,
          blocks: parsed.blocks,
          ...(hold === undefined ? {} : { hold }),
        });
        if (
          edges.parentId === undefined &&
          edges.blockedByIds === undefined &&
          edges.blocksIds === undefined &&
          edges.hold === undefined
        ) {
          throw new Error(
            "At least one of '--parent', '--blocked-by', '--blocks', or '--hold' is required for bmf tasks link",
          );
        }
        const linked = await io.resolvePort(parsed.provider).linkWorkItem({
          ...edges,
          id: targetIssue,
        });
        if (parsed.json) {
          io.writeStdout(`${JSON.stringify(linked, null, 2)}\n`);
        } else if (io.renderLinked !== undefined) {
          io.renderLinked(linked);
        } else {
          io.writeStdout(`Linked ${formatWorkItemId(linked.id)}\n`);
        }
      }),
  ).pipe(Command.withDescription('Link parent, blocker, or hold relationships onto an existing task'));

  const tasksBacklogCommand = Command.make(
    'backlog',
    {
      repo: nonEmptyStringFlag('repo').pipe(
        Flag.withDescription('Optional repository (owner/repo) filter'),
        Flag.optional,
      ),
      limit: boundedIntFlag('limit', 1, 200).pipe(
        Flag.withDescription('Maximum ready backlog items to fetch (1-200)'),
        Flag.optional,
      ),
      tenant: nonEmptyStringFlag('tenant').pipe(
        Flag.withDescription('Explicit Factory tenant ID override'),
        Flag.optional,
      ),
      json: jsonFlag(),
    },
    (parsed) =>
      effectFromAsync(async (): Promise<void> => {
        if (io.listBacklog === undefined) {
          throw new PermanentFactoryError('Factory backlog command is not configured');
        }
        const repo = optionToUndefined(parsed.repo);
        const limit = optionToUndefined(parsed.limit);
        const tenantId = optionToUndefined(parsed.tenant);
        const report = await io.listBacklog({
          ...(repo === undefined ? {} : { repo }),
          ...(limit === undefined ? {} : { limit }),
          ...(tenantId === undefined ? {} : { tenantId }),
        });
        if (parsed.json) {
          io.writeStdout(`${JSON.stringify(report, null, 2)}\n`);
        } else if (io.renderBacklog !== undefined) {
          io.renderBacklog(report);
        } else {
          io.writeStdout(`${report.count} ready backlog task(s)\n`);
        }
      }),
  ).pipe(Command.withDescription('List unclaimed ready tasks in the Factory backlog'));

  const tasksDispatchCommand = Command.make(
    'dispatch',
    {
      sessionId: Argument.String('session-id').pipe(
        Argument.withDescription('Backlog session ID to dispatch onto a remote worker'),
      ),
      mode: Flag.Literals('mode', ['propose-patch', 'read-only', 'verify-only'] as const).pipe(
        Flag.withDefault('propose-patch' as const),
        Flag.withDescription('Execution mode for dispatched worker turn'),
      ),
      baseBranch: nonEmptyStringFlag('base-branch').pipe(
        Flag.withDescription('Optional base branch override'),
        Flag.optional,
      ),
      tenant: nonEmptyStringFlag('tenant').pipe(
        Flag.withDescription('Explicit Factory tenant ID override'),
        Flag.optional,
      ),
      json: jsonFlag(),
    },
    (parsed) =>
      effectFromAsync(async (): Promise<void> => {
        if (io.dispatchBacklog === undefined) {
          throw new PermanentFactoryError('Factory dispatch command is not configured');
        }
        const baseBranch = optionToUndefined(parsed.baseBranch);
        const tenantId = optionToUndefined(parsed.tenant);
        const report = await io.dispatchBacklog({
          sessionId: parsed.sessionId,
          mode: parsed.mode,
          ...(baseBranch === undefined ? {} : { baseBranch }),
          ...(tenantId === undefined ? {} : { tenantId }),
        });
        if (parsed.json) {
          io.writeStdout(`${JSON.stringify(report, null, 2)}\n`);
        } else if (io.renderDispatched !== undefined) {
          io.renderDispatched(report);
        } else {
          io.writeStdout(`Dispatched ${report.backlogSessionId} -> ${report.session.sessionId}\n`);
        }
      }),
  ).pipe(Command.withDescription('Dispatch an unclaimed backlog session onto a Factory worker'));

  const tasksClaimCommand = Command.make(
    'claim',
    {
      sessionId: Argument.String('session-id').pipe(
        Argument.withDescription('Backlog session ID to claim'),
      ),
      agentId: nonEmptyStringFlag('agent-id').pipe(
        Flag.withDescription('Optional registered agent ID'),
        Flag.optional,
      ),
      tenant: nonEmptyStringFlag('tenant').pipe(
        Flag.withDescription('Explicit Factory tenant ID override'),
        Flag.optional,
      ),
      json: jsonFlag(),
    },
    (parsed) =>
      effectFromAsync(async (): Promise<void> => {
        if (io.claimTask === undefined) {
          throw new PermanentFactoryError('Factory claim command is not configured');
        }
        const agentId = optionToUndefined(parsed.agentId);
        const tenantId = optionToUndefined(parsed.tenant);
        const payload = await io.claimTask({
          sessionId: parsed.sessionId,
          ...(agentId === undefined ? {} : { agentId }),
          ...(tenantId === undefined ? {} : { tenantId }),
        });
        if (parsed.json) {
          io.writeStdout(`${JSON.stringify(payload, null, 2)}\n`);
        } else if (io.renderTaskAction !== undefined) {
          io.renderTaskAction('Claimed task', parsed.sessionId, payload);
        } else {
          io.writeStdout(`Claimed ${parsed.sessionId}\n`);
        }
      }),
  ).pipe(Command.withDescription('Claim a ready backlog session via Factory MCP'));

  const tasksAdvanceCommand = Command.make(
    'advance',
    {
      sessionId: Argument.String('session-id').pipe(
        Argument.withDescription('Claimed session ID to advance'),
      ),
      stage: Argument.String('stage').pipe(
        Argument.withDescription('Target multiplayer task stage'),
      ),
      agentId: nonEmptyStringFlag('agent-id').pipe(
        Flag.withDescription('Claimed agent ID matching the active lease'),
      ),
      leaseEpoch: boundedIntFlag('lease-epoch', 1, 1_000_000).pipe(
        Flag.withDescription('Active positive lease epoch returned by claim'),
      ),
      evidence: nonEmptyStringFlag('evidence').pipe(
        Flag.withDescription('Optional verification evidence summary'),
        Flag.optional,
      ),
      reviewSatisfiedBy: Flag.Literals(
        'review-satisfied-by',
        REVIEW_SATISFIED_BY_VALUES,
      ).pipe(
        Flag.withDescription(
          'How mandatory code-review gate was satisfied when advancing to done (native_code_review, byo_mcp, human)',
        ),
        Flag.optional,
      ),
      tenant: nonEmptyStringFlag('tenant').pipe(
        Flag.withDescription('Explicit Factory tenant ID override'),
        Flag.optional,
      ),
      json: jsonFlag(),
    },
    (parsed) =>
      effectFromAsync(async (): Promise<void> => {
        if (io.advanceTask === undefined) {
          throw new PermanentFactoryError('Factory advance command is not configured');
        }
        const evidence = optionToUndefined(parsed.evidence);
        const reviewSatisfiedBy = optionToUndefined(parsed.reviewSatisfiedBy);
        const tenantId = optionToUndefined(parsed.tenant);
        const payload = await io.advanceTask({
          sessionId: parsed.sessionId,
          stage: parsed.stage,
          agentId: parsed.agentId,
          leaseEpoch: parsed.leaseEpoch,
          ...(evidence === undefined ? {} : { evidence }),
          ...(reviewSatisfiedBy === undefined ? {} : { reviewSatisfiedBy }),
          ...(tenantId === undefined ? {} : { tenantId }),
        });
        if (parsed.json) {
          io.writeStdout(`${JSON.stringify(payload, null, 2)}\n`);
        } else if (io.renderTaskAction !== undefined) {
          io.renderTaskAction(`Advanced task → ${parsed.stage}`, parsed.sessionId, payload);
        } else {
          io.writeStdout(`Advanced ${parsed.sessionId} -> ${parsed.stage}\n`);
        }
      }),
  ).pipe(Command.withDescription('Advance a claimed task stage via Factory MCP'));

  return Command.make('tasks', TASKS_LIST_FLAGS, handleListAction).pipe(
    Command.withDescription('List ready tasks, create new tasks, or link dependencies'),
    Command.withSubcommands([
      tasksListCommand,
      tasksNewCommand,
      tasksLinkCommand,
      tasksBacklogCommand,
      tasksDispatchCommand,
      tasksClaimCommand,
      tasksAdvanceCommand,
    ]),
  );
}

/** Dispatches stateless `bmf tasks` CLI commands via `effect/cli`. */
export async function runTasksCli(
  args: readonly string[],
  io: TasksCliIo,
): Promise<number> {
  return runEffectCli(createTasksCommand(io), args, {
    writeStdout: io.writeStdout,
    writeStderr: io.writeStderr,
    emptyArgsExitCode: 0,
    onDomainError: (err: unknown): number | undefined =>
      tryFormatWorkGraphError(err, args.includes('--json'), io.writeStderr),
  });
}
