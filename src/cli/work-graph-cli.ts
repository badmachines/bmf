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
  effectFromAsync,
  jsonFlag,
  nonEmptyStringFlag,
  optionToUndefined,
  runEffectCli,
  splitCsvValues,
  strictBoolFlag,
  type CliCommand,
} from './effect-cli-runner.js';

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

  return Command.make('tasks', TASKS_LIST_FLAGS, handleListAction).pipe(
    Command.withDescription('List ready tasks, create new tasks, or link dependencies'),
    Command.withSubcommands([tasksListCommand, tasksNewCommand, tasksLinkCommand]),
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
