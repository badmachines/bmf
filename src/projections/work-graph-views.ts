/**
 * @fileoverview Pure computed frontier, lifecycle, transition, and recursive epic-rollup
 * projections over any provider-agnostic `WorkGraphSnapshot` (`computeFrontierView`,
 * `computeRollupView`, `computeSnapshotLifecycles`, and `computeSnapshotTransitions`).
 */

import { PermanentFactoryError } from '../domain/errors.js';
import {
  computeIssueLifecycle, computeLifecycleTransition, DEFAULT_DEPENDENCY_TARGET_STATE,
  toLifecycleSnapshot, type DependencyTargetState, type IssueLifecycle,
  type IssueLifecycleSnapshot, type IssueLifecycleState, type LifecycleBlockerEvidence,
  type LifecycleTransitionEvent,
} from '../domain/lifecycle.js';
import {
  compareWorkItemIds, DEFAULT_HOLD_PREFIX, deriveActiveSignals, extractHoldGates,
  formatWorkItemId, matchesOwnedPathPattern, ownedPathPatternsOverlap, parseOwnedPaths,
  parseQualifiedDependencies, stricterTargetState, type ActiveChange, type HoldGate,
  type WorkGraphScope, type WorkGraphSnapshot, type WorkItem, type WorkItemActiveSignal,
  type WorkItemId, type WorkItemState,
} from '../domain/work-graph.js';

export interface FrontierViewOptions { readonly holdPrefix?: string; readonly disjointOnly?: boolean; }
export interface RollupViewOptions { readonly holdPrefix?: string; }
export interface WorkGraphNodeHeader { readonly id: WorkItemId; readonly title: string; readonly url?: string; }
export type DisjointStatus = 'disjoint' | 'paths-unset' | 'conflict';

export interface FrontierBlockerRef {
  readonly id: WorkItemId; readonly targetState: DependencyTargetState;
  readonly upstreamState?: IssueLifecycleState;
}
export interface FrontierHoldItem extends WorkGraphNodeHeader {
  readonly parentId: WorkItemId | null; readonly isLeaf: boolean; readonly gates: readonly HoldGate[];
  readonly lifecycle: IssueLifecycleSnapshot;
}
export interface FrontierReadyItem extends WorkGraphNodeHeader {
  readonly parentId: WorkItemId | null; readonly blockingCount: number; readonly ownedPaths: readonly string[];
  readonly disjointStatus: DisjointStatus; readonly conflictingChanges: readonly string[];
  readonly conflictingItems: readonly WorkItemId[]; readonly isLoose: boolean;
  readonly mergedPrs?: readonly WorkItemId[]; readonly lifecycle: IssueLifecycleSnapshot;
}
export interface FrontierActiveItem extends WorkGraphNodeHeader {
  readonly parentId: WorkItemId | null; readonly blockingCount: number;
  readonly signals: readonly WorkItemActiveSignal[]; readonly linkedChangeIds: readonly string[];
  readonly mergedPrs?: readonly WorkItemId[]; readonly lifecycle: IssueLifecycleSnapshot;
}
export interface FrontierNeedsVerificationItem extends WorkGraphNodeHeader {
  readonly parentId: WorkItemId | null; readonly mergedPrs: readonly WorkItemId[];
  readonly lifecycle: IssueLifecycleSnapshot;
}
export interface FrontierBlockedItem extends WorkGraphNodeHeader {
  readonly parentId: WorkItemId | null; readonly openBlockedByIds: readonly WorkItemId[];
  readonly openBlockers: readonly FrontierBlockerRef[];
  readonly blockingCount: number; readonly external?: boolean; readonly lifecycle: IssueLifecycleSnapshot;
}
export interface FrontierUnblockerItem extends WorkGraphNodeHeader { readonly blockingCount: number; }
export interface FrontierEpicSummary extends WorkGraphNodeHeader {
  readonly state: WorkItemState; readonly parentId: WorkItemId | null;
  readonly completed: number; readonly total: number; readonly percentCompleted: number; readonly readyToClose: boolean;
  readonly lifecycle: IssueLifecycleSnapshot;
}
export interface WorkGraphFrontierView {
  readonly provider: string; readonly scope: WorkGraphScope; readonly epics: readonly FrontierEpicSummary[];
  readonly ready: readonly FrontierReadyItem[]; readonly unlinked: readonly FrontierReadyItem[];
  readonly active: readonly ActiveChange[]; readonly activeItems: readonly FrontierActiveItem[];
  readonly needsVerification: readonly FrontierNeedsVerificationItem[];
  readonly holds: readonly FrontierHoldItem[]; readonly blocked: readonly FrontierBlockedItem[];
  readonly topUnblockers: readonly FrontierUnblockerItem[]; readonly truncated: boolean;
}
export interface WorkGraphRollupNode extends WorkGraphNodeHeader {
  readonly state: WorkItemState; readonly parentId: WorkItemId | null; readonly depth: number;
  readonly totalLeaves: number; readonly doneLeaves: number; readonly activeLeaves: number;
  readonly readyLeaves: number; readonly blockedLeaves: number; readonly heldLeaves: number;
  readonly percentComplete: number; readonly readyToClose: boolean;
  readonly lifecycle: IssueLifecycleSnapshot;
}
export interface WorkGraphCriticalPathNode extends WorkGraphNodeHeader {
  readonly state: WorkItemState; readonly external?: boolean;
}
export interface WorkGraphBottleneck extends WorkGraphNodeHeader {
  readonly directUnblocks: number; readonly transitiveUnblocks: number;
  readonly isReady: boolean; readonly isHeld: boolean;
}
export interface WorkGraphRollupView {
  readonly provider: string; readonly scope: WorkGraphScope; readonly epics: readonly WorkGraphRollupNode[];
  readonly criticalPath: readonly WorkGraphCriticalPathNode[];
  readonly topBottlenecks: readonly WorkGraphBottleneck[]; readonly truncated: boolean;
}

type LeafBucket = 'done' | 'held' | 'active' | 'blocked' | 'ready';

interface GraphIndex {
  readonly allItems: readonly WorkItem[];
  readonly itemsById: ReadonlyMap<WorkItemId, WorkItem>;
  readonly childrenByParent: ReadonlyMap<WorkItemId, readonly WorkItemId[]>;
  readonly epicIds: ReadonlySet<WorkItemId>;
  readonly holdGatesById: ReadonlyMap<WorkItemId, readonly HoldGate[]>;
  readonly activeSignalsById: ReadonlyMap<WorkItemId, readonly WorkItemActiveSignal[]>;
  readonly linkedChangeIdsByItem: ReadonlyMap<WorkItemId, readonly string[]>;
  readonly lifecycleById: ReadonlyMap<WorkItemId, IssueLifecycle>;
  readonly openBlockersById: ReadonlyMap<WorkItemId, readonly FrontierBlockerRef[]>;
  readonly openBlocksAdj: ReadonlyMap<WorkItemId, readonly WorkItemId[]>;
  readonly leafBucketById: ReadonlyMap<WorkItemId, LeafBucket>;
}

const POST_MERGE_STATES: ReadonlySet<IssueLifecycleState> = new Set([
  'merged', 'awaiting_preflight', 'awaiting_eval', 'awaiting_rollout', 'verified',
]);

const ACTIVE_PRE_MERGE_STATES: ReadonlySet<IssueLifecycleState> = new Set([
  'active', 'reviewing', 'changes_requested', 'investigating',
]);

const byImpact = <T extends { readonly id: WorkItemId; readonly blockingCount: number }>(a: T, b: T): number =>
  b.blockingCount - a.blockingCount || compareWorkItemIds(a.id, b.id);
const byId = <T extends { readonly id: WorkItemId }>(a: T, b: T): number => compareWorkItemIds(a.id, b.id);
const nodeHeader = (item: WorkItem): WorkGraphNodeHeader =>
  ({ id: item.id, title: item.title, ...(item.url === undefined ? {} : { url: item.url }) });
const toSortedMap = (sets: ReadonlyMap<WorkItemId, ReadonlySet<WorkItemId>>): ReadonlyMap<WorkItemId, readonly WorkItemId[]> =>
  new Map([...sets.entries()].map(([k, s]) => [k, [...s].toSorted(compareWorkItemIds)]));

function addEdge(map: Map<WorkItemId, Set<WorkItemId>>, from: WorkItemId, to: WorkItemId): void {
  if (from === to) { return; }
  const set = map.get(from) ?? new Set<WorkItemId>();
  set.add(to);
  map.set(from, set);
}

function recordDepEdge(
  edgesByDownstream: Map<WorkItemId, Map<WorkItemId, DependencyTargetState | undefined>>,
  downstreamId: WorkItemId,
  upstreamId: WorkItemId,
  explicitTarget: DependencyTargetState | undefined,
): void {
  if (downstreamId === upstreamId) { return; }
  const upstreamMap = edgesByDownstream.get(downstreamId) ?? new Map<WorkItemId, DependencyTargetState | undefined>();
  if (!upstreamMap.has(upstreamId)) {
    upstreamMap.set(upstreamId, explicitTarget);
    edgesByDownstream.set(downstreamId, upstreamMap);
    return;
  }
  const existing = upstreamMap.get(upstreamId);
  if (existing === undefined) {
    if (explicitTarget !== undefined) { upstreamMap.set(upstreamId, explicitTarget); }
    return;
  }
  if (explicitTarget !== undefined) {
    upstreamMap.set(upstreamId, stricterTargetState(existing, explicitTarget));
  }
}

function resolveBodyRefId(
  rawId: WorkItemId,
  ownerItemId: WorkItemId,
  primaryRepoKey: string | undefined,
  multiRepo: boolean,
): WorkItemId {
  const hashIdx = rawId.lastIndexOf('#');
  if (hashIdx > 0) {
    const repoKey = rawId.slice(0, hashIdx).toLowerCase();
    const num = rawId.slice(hashIdx + 1);
    return !multiRepo && primaryRepoKey !== undefined && repoKey === primaryRepoKey
      ? num
      : `${repoKey}#${num}`;
  }
  const ownerHash = ownerItemId.lastIndexOf('#');
  if (ownerHash > 0) {
    return `${ownerItemId.slice(0, ownerHash).toLowerCase()}#${rawId}`;
  }
  return rawId;
}

function isTerminalMilestoneOrRoot(item: WorkItem, scope: WorkGraphScope, epicIds: ReadonlySet<WorkItemId>): boolean {
  return epicIds.has(item.id) || (scope.rootId !== undefined && item.id === scope.rootId) || item.labels.some((raw) => {
    const low = raw.trim().toLowerCase();
    return low === 'milestone' || low === 'terminal' || low === 'epic' || low.endsWith(':milestone') || low.endsWith(':terminal');
  });
}

function classifyLeafBucket(lifecycle: IssueLifecycle): LeafBucket {
  if (lifecycle.state === 'done') {
    return 'done';
  }
  if (lifecycle.held) {
    return 'held';
  }
  switch (lifecycle.state) {
    case 'ready': {
      return 'ready';
    }
    case 'open': {
      return lifecycle.unsatisfiedBlockerIds.length > 0 ? 'blocked' : 'ready';
    }
    case 'blocked': {
      return 'blocked';
    }
    case 'merged': {
      return lifecycle.unsatisfiedBlockerIds.length > 0 ? 'blocked' : 'active';
    }
    case 'active':
    case 'reviewing':
    case 'changes_requested':
    case 'investigating':
    case 'decomposed':
    case 'awaiting_preflight':
    case 'awaiting_eval':
    case 'awaiting_rollout':
    case 'verified': {
      return 'active';
    }
    case 'awaiting_ruling': {
      return 'held';
    }
    default: {
      const exhaustive: never = lifecycle.state;
      throw new PermanentFactoryError(`Unsupported lifecycle state: ${String(exhaustive)}`);
    }
  }
}

function buildGraphIndex(snapshot: WorkGraphSnapshot, holdPrefix: string): GraphIndex {
  const multiRepo = (snapshot.scope.projects?.length ?? 0) > 1 || snapshot.scope.project.includes(',');
  const primaryRepoKey = snapshot.scope.project.split(',')[0]?.trim().toLowerCase();
  const itemsById = new Map<WorkItemId, WorkItem>();
  const stateById = new Map<WorkItemId, WorkItemState>();
  const childSets = new Map<WorkItemId, Set<WorkItemId>>();
  for (const item of snapshot.items) {
    itemsById.set(item.id, item);
    stateById.set(item.id, item.state);
    if (item.external === true) { continue; }
    if (item.parentId !== null) { addEdge(childSets, item.parentId, item.id); }
    for (const cid of item.childIds) { addEdge(childSets, item.id, cid); }
  }

  const externalBlockedBy = new Map<WorkItemId, Map<WorkItemId, DependencyTargetState | undefined>>();
  const externalTitles = new Map<WorkItemId, string>();
  for (const item of snapshot.items) {
    for (const ref of [...item.blockedBy, ...item.blocking]) {
      if (!stateById.has(ref.id)) { stateById.set(ref.id, ref.state); }
      if (ref.title !== undefined && !externalTitles.has(ref.id)) { externalTitles.set(ref.id, ref.title); }
    }
    for (const ref of item.blocking) {
      if ((stateById.get(ref.id) ?? ref.state) === 'open' && !itemsById.has(ref.id)) {
        recordDepEdge(externalBlockedBy, ref.id, item.id, ref.targetState);
      }
    }
  }

  const allItems: WorkItem[] = [...snapshot.items];
  for (const [extId, blockers] of externalBlockedBy.entries()) {
    const extItem: WorkItem = {
      id: extId, title: externalTitles.get(extId) ?? formatWorkItemId(extId), state: 'open', body: '', labels: [],
      parentId: null, childIds: [], blocking: [], external: true,
      blockedBy: [...blockers.entries()]
        .toSorted(([a], [b]) => compareWorkItemIds(a, b))
        .map(([bid, targetState]) => ({
          id: bid,
          state: stateById.get(bid) ?? 'open',
          ...(targetState === undefined ? {} : { targetState }),
        })),
    };
    itemsById.set(extId, extItem);
    allItems.push(extItem);
  }

  const childrenByParent = toSortedMap(childSets);
  const epicIds = new Set(
    allItems.filter((i) => i.external !== true && ((i.childSummary?.total ?? 0) > 0 || (childrenByParent.get(i.id)?.length ?? 0) > 0)).map((i) => i.id),
  );

  const linkedChangesMap = new Map<WorkItemId, Set<string>>();
  const changesByItem = new Map<WorkItemId, ActiveChange[]>();
  for (const change of snapshot.activeChanges) {
    for (const itemId of change.linkedItemIds) {
      addEdge(linkedChangesMap, itemId, change.id);
      const list = changesByItem.get(itemId) ?? [];
      list.push(change);
      changesByItem.set(itemId, list);
    }
  }
  const linkedChangeIdsByItem = toSortedMap(linkedChangesMap);

  const holdGatesById = new Map<WorkItemId, readonly HoldGate[]>();
  const activeSignalsById = new Map<WorkItemId, readonly WorkItemActiveSignal[]>();
  const rawDepEdges = new Map<WorkItemId, Map<WorkItemId, DependencyTargetState | undefined>>();

  for (const item of allItems) {
    holdGatesById.set(item.id, item.external === true ? [] : extractHoldGates(item.labels, holdPrefix));
    activeSignalsById.set(item.id, item.external === true ? [] : deriveActiveSignals(item, linkedChangeIdsByItem.get(item.id) ?? []));
    for (const ref of item.blockedBy) {
      recordDepEdge(rawDepEdges, item.id, ref.id, ref.targetState);
    }
    for (const ref of item.blocking) {
      recordDepEdge(rawDepEdges, ref.id, item.id, ref.targetState);
    }
    if (item.body.length > 0) {
      const parsed = parseQualifiedDependencies(item.body);
      for (const qRef of parsed.blockedBy) {
        const upstreamId = resolveBodyRefId(qRef.id, item.id, primaryRepoKey, multiRepo);
        const explicitTarget = qRef.targetState === DEFAULT_DEPENDENCY_TARGET_STATE ? undefined : qRef.targetState;
        if (explicitTarget !== undefined || itemsById.has(upstreamId) || rawDepEdges.get(item.id)?.has(upstreamId) === true) {
          recordDepEdge(rawDepEdges, item.id, upstreamId, explicitTarget);
        }
      }
      for (const qRef of parsed.blocks) {
        const downstreamId = resolveBodyRefId(qRef.id, item.id, primaryRepoKey, multiRepo);
        const explicitTarget = qRef.targetState === DEFAULT_DEPENDENCY_TARGET_STATE ? undefined : qRef.targetState;
        if (explicitTarget !== undefined || itemsById.has(downstreamId) || rawDepEdges.get(downstreamId)?.has(item.id) === true) {
          recordDepEdge(rawDepEdges, downstreamId, item.id, explicitTarget);
        }
      }
    }
  }

  const stubLifecycleCache = new Map<WorkItemId, IssueLifecycle>();
  const getUpstreamLifecycle = (
    upstreamId: WorkItemId,
    currentMap: ReadonlyMap<WorkItemId, IssueLifecycle>,
  ): IssueLifecycle => {
    const existing = currentMap.get(upstreamId);
    if (existing !== undefined) { return existing; }
    const cached = stubLifecycleCache.get(upstreamId);
    if (cached !== undefined) { return cached; }
    const stub = computeIssueLifecycle({
      itemId: upstreamId,
      itemState: stateById.get(upstreamId) ?? 'open',
      holdPrefix,
    });
    stubLifecycleCache.set(upstreamId, stub);
    return stub;
  };

  const lifecycleById = new Map<WorkItemId, IssueLifecycle>();
  const maxPasses = allItems.length + 2;
  for (let pass = 0; pass < maxPasses; pass += 1) {
    let changed = false;
    for (const item of allItems) {
      const upstreamEntries = rawDepEdges.get(item.id);
      const blockers: LifecycleBlockerEvidence[] = upstreamEntries === undefined
        ? []
        : [...upstreamEntries.entries()]
            .toSorted(([a], [b]) => compareWorkItemIds(a, b))
            .map(([upstreamId, explicitTarget]) => {
              const targetState = explicitTarget ?? DEFAULT_DEPENDENCY_TARGET_STATE;
              const upstreamLc = getUpstreamLifecycle(upstreamId, lifecycleById);
              return {
                id: upstreamId,
                satisfied: upstreamLc.satisfies(targetState),
                targetState,
                upstreamState: upstreamLc.state,
              };
            });
      const itemChildren = childrenByParent.get(item.id) ?? item.childIds;
      const next = computeIssueLifecycle({
        itemId: item.id,
        itemState: item.state,
        body: item.body,
        labels: item.labels,
        ...(item.archetype === undefined ? {} : { archetype: item.archetype }),
        holdPrefix,
        holdGates: holdGatesById.get(item.id) ?? [],
        blockers,
        openChanges: changesByItem.get(item.id) ?? [],
        activeSignals: activeSignalsById.get(item.id) ?? [],
        ...(item.active === undefined ? {} : { active: item.active }),
        ...(item.mergedPrs === undefined ? {} : { mergedPrIds: item.mergedPrs }),
        childIds: itemChildren,
        ...(item.childSummary === undefined ? {} : { childTotal: item.childSummary.total }),
        ...(item.receipts === undefined ? {} : { receipts: item.receipts }),
      });
      const prev = lifecycleById.get(item.id);
      if (
        prev === undefined ||
        prev.archetype !== next.archetype ||
        prev.state !== next.state ||
        prev.unsatisfiedBlockerIds.length !== next.unsatisfiedBlockerIds.length
      ) {
        changed = true;
      }
      lifecycleById.set(item.id, next);
    }
    if (!changed) { break; }
  }

  const openBlockersById = new Map<WorkItemId, readonly FrontierBlockerRef[]>();
  const openBlocksSets = new Map<WorkItemId, Set<WorkItemId>>();
  for (const item of allItems) {
    const lc = lifecycleById.get(item.id);
    if (lc === undefined || lc.state === 'done') { continue; }
    const upstreamEntries = rawDepEdges.get(item.id);
    if (upstreamEntries === undefined) { continue; }
    const unsatisfied: FrontierBlockerRef[] = [];
    for (const [upstreamId, explicitTarget] of [...upstreamEntries.entries()].toSorted(([a], [b]) => compareWorkItemIds(a, b))) {
      const targetState = explicitTarget ?? DEFAULT_DEPENDENCY_TARGET_STATE;
      const upstreamLc = getUpstreamLifecycle(upstreamId, lifecycleById);
      if (!upstreamLc.satisfies(targetState)) {
        unsatisfied.push({ id: upstreamId, targetState, upstreamState: upstreamLc.state });
        addEdge(openBlocksSets, upstreamId, item.id);
      }
    }
    if (unsatisfied.length > 0) {
      openBlockersById.set(item.id, unsatisfied);
    }
  }

  const leafBucketById = new Map<WorkItemId, LeafBucket>();
  for (const item of allItems) {
    if (item.external === true || epicIds.has(item.id)) { continue; }
    const lc = lifecycleById.get(item.id);
    if (lc !== undefined) {
      leafBucketById.set(item.id, classifyLeafBucket(lc));
    }
  }

  return {
    allItems, itemsById, childrenByParent, epicIds, holdGatesById, activeSignalsById,
    linkedChangeIdsByItem, lifecycleById, openBlockersById, openBlocksAdj: toSortedMap(openBlocksSets), leafBucketById,
  };
}

/** Computes the derived `IssueLifecycle` map for every work item in a `WorkGraphSnapshot`. */
export function computeSnapshotLifecycles(
  snapshot: WorkGraphSnapshot,
  options: RollupViewOptions = {},
): ReadonlyMap<WorkItemId, IssueLifecycle> {
  return buildGraphIndex(snapshot, options.holdPrefix ?? DEFAULT_HOLD_PREFIX).lifecycleById;
}

/** Computes deterministic `LifecycleTransitionEvent`s between two snapshots (ordered by item ID). */
export function computeSnapshotTransitions(
  previous: WorkGraphSnapshot,
  current: WorkGraphSnapshot,
  options: RollupViewOptions = {},
): readonly LifecycleTransitionEvent[] {
  const prevMap = computeSnapshotLifecycles(previous, options);
  const currMap = computeSnapshotLifecycles(current, options);
  const events: LifecycleTransitionEvent[] = [];
  for (const itemId of [...currMap.keys()].toSorted(compareWorkItemIds)) {
    const curr = currMap.get(itemId);
    if (curr === undefined) { continue; }
    const transition = computeLifecycleTransition(prevMap.get(itemId) ?? null, curr);
    if (transition !== null) {
      events.push(transition);
    }
  }
  return events;
}

/** Computes the frontier view (`epics`, `ready`, `unlinked`, `active`, `activeItems`, `needsVerification`, `holds`, `blocked`, `topUnblockers`). */
export function computeFrontierView(
  snapshot: WorkGraphSnapshot,
  options: FrontierViewOptions = {},
): WorkGraphFrontierView {
  const index = buildGraphIndex(snapshot, options.holdPrefix ?? DEFAULT_HOLD_PREFIX);
  const epics: FrontierEpicSummary[] = [];
  const holds: FrontierHoldItem[] = [];
  const readyCandidates: {
    readonly item: WorkItem; readonly blockingCount: number; readonly ownedPaths: readonly string[];
    readonly lifecycle: IssueLifecycle;
  }[] = [];
  const activeItems: FrontierActiveItem[] = [];
  const needsVerification: FrontierNeedsVerificationItem[] = [];
  const activeOwnedPaths: { readonly id: WorkItemId; readonly ownedPaths: readonly string[] }[] = [];
  const blocked: FrontierBlockedItem[] = [];
  const unblockers: FrontierUnblockerItem[] = [];

  for (const item of index.allItems) {
    const isExternal = item.external === true;
    const isEpic = index.epicIds.has(item.id);
    const lc = index.lifecycleById.get(item.id);
    if (lc === undefined) { continue; }
    const lcSnapshot = toLifecycleSnapshot(lc);
    const blockingCount = index.openBlocksAdj.get(item.id)?.length ?? 0;
    const hdr = nodeHeader(item);
    if (isEpic) {
      const children = index.childrenByParent.get(item.id) ?? [];
      const hasSum = item.childSummary !== undefined && item.childSummary.total > 0;
      const total = hasSum ? item.childSummary.total : children.length;
      const prematurelyClosedCount = children.filter((c) => {
        const child = index.itemsById.get(c);
        const childLc = index.lifecycleById.get(c);
        return child?.state === 'closed' && childLc !== undefined && childLc.state !== 'done';
      }).length;
      const completed = hasSum
        ? Math.max(0, item.childSummary.completed - prematurelyClosedCount)
        : children.filter((c) => index.lifecycleById.get(c)?.state === 'done').length;
      const percentCompleted = hasSum && prematurelyClosedCount === 0
        ? item.childSummary.percentCompleted
        : total === 0 ? 0 : Math.round((completed / total) * 100);
      epics.push({
        ...hdr, state: item.state, parentId: item.parentId, completed, total, percentCompleted,
        readyToClose: lc.state !== 'done' && !lc.held && total > 0 && completed === total,
        lifecycle: lcSnapshot,
      });
    }
    if (lc.state === 'done') { continue; }
    if (isExternal) {
      const openBlockers = index.openBlockersById.get(item.id) ?? [];
      if (openBlockers.length > 0) {
        blocked.push({
          ...hdr, parentId: null, openBlockedByIds: openBlockers.map((b) => b.id), openBlockers,
          blockingCount, external: true, lifecycle: lcSnapshot,
        });
      }
      continue;
    }
    if (blockingCount > 0) { unblockers.push({ ...hdr, blockingCount }); }
    if (lc.held) { holds.push({ ...hdr, parentId: item.parentId, isLeaf: !isEpic, gates: lc.holdGates, lifecycle: lcSnapshot }); }
    if (isEpic) { continue; }

    const linkedChanges = index.linkedChangeIdsByItem.get(item.id) ?? [];
    const signals = index.activeSignalsById.get(item.id) ?? [];
    const mergedPrs = lc.mergedPrIds.toSorted(compareWorkItemIds);

    if (POST_MERGE_STATES.has(lc.state)) {
      needsVerification.push({ ...hdr, parentId: item.parentId, mergedPrs, lifecycle: lcSnapshot });
      continue;
    }
    if (lc.held) { continue; }
    if (ACTIVE_PRE_MERGE_STATES.has(lc.state)) {
      const ownedPaths = item.ownedPaths ?? parseOwnedPaths(item.body);
      if (ownedPaths.length > 0) { activeOwnedPaths.push({ id: item.id, ownedPaths }); }
      activeItems.push({
        ...hdr, parentId: item.parentId, blockingCount, signals, linkedChangeIds: linkedChanges,
        ...(mergedPrs.length === 0 || linkedChanges.length > 0 ? {} : { mergedPrs }),
        lifecycle: lcSnapshot,
      });
      continue;
    }
    if (lc.state === 'blocked' || (lc.state === 'open' && lc.unsatisfiedBlockerIds.length > 0)) {
      const openBlockers = index.openBlockersById.get(item.id) ?? [];
      blocked.push({
        ...hdr, parentId: item.parentId, openBlockedByIds: openBlockers.map((b) => b.id), openBlockers,
        blockingCount, lifecycle: lcSnapshot,
      });
      continue;
    }
    readyCandidates.push({
      item, blockingCount, ownedPaths: item.ownedPaths ?? parseOwnedPaths(item.body), lifecycle: lc,
    });
  }

  const orderedCandidates = readyCandidates.toSorted((a, b) => b.blockingCount - a.blockingCount || compareWorkItemIds(a.item.id, b.item.id));
  const selectedDisjoint: { readonly id: WorkItemId; readonly ownedPaths: readonly string[] }[] = [];
  const readyAll: FrontierReadyItem[] = [];
  for (const cand of orderedCandidates) {
    const hdr = nodeHeader(cand.item);
    const lcSnapshot = toLifecycleSnapshot(cand.lifecycle);
    const isLoose = cand.blockingCount === 0 && !isTerminalMilestoneOrRoot(cand.item, snapshot.scope, index.epicIds);
    if (cand.ownedPaths.length === 0) {
      readyAll.push({
        ...hdr, parentId: cand.item.parentId, blockingCount: cand.blockingCount, ownedPaths: [],
        disjointStatus: 'paths-unset', conflictingChanges: [], conflictingItems: [], isLoose,
        lifecycle: lcSnapshot,
      });
      continue;
    }
    const conflictingChanges = snapshot.activeChanges
      .filter((c) => c.touchedPaths.some((fp) => cand.ownedPaths.some((pat) => matchesOwnedPathPattern(fp, pat))))
      .map((c) => c.id).toSorted(compareWorkItemIds);
    const conflictingItems = [...selectedDisjoint, ...activeOwnedPaths]
      .filter((other) => other.ownedPaths.some((op) => cand.ownedPaths.some((cp) => ownedPathPatternsOverlap(cp, op))))
      .map((other) => other.id).toSorted(compareWorkItemIds);
    const isDisjoint = conflictingChanges.length === 0 && conflictingItems.length === 0;
    if (isDisjoint) { selectedDisjoint.push({ id: cand.item.id, ownedPaths: cand.ownedPaths }); }
    readyAll.push({
      ...hdr, parentId: cand.item.parentId, blockingCount: cand.blockingCount, ownedPaths: cand.ownedPaths,
      disjointStatus: isDisjoint ? 'disjoint' : 'conflict', conflictingChanges, conflictingItems, isLoose,
      lifecycle: lcSnapshot,
    });
  }
  return {
    provider: snapshot.provider, scope: snapshot.scope, epics: epics.toSorted(byId),
    ready: readyAll.filter((i) => options.disjointOnly !== true || i.disjointStatus === 'disjoint'),
    unlinked: readyAll.filter((i) => i.isLoose).toSorted(byId),
    active: snapshot.activeChanges.filter((c) => c.linkedItemIds.some((id) => index.itemsById.has(id))).toSorted(byId),
    activeItems: activeItems.toSorted(byImpact), needsVerification: needsVerification.toSorted(byId),
    holds: holds.toSorted(byId), blocked: blocked.toSorted(byImpact),
    topUnblockers: unblockers.toSorted(byImpact), truncated: snapshot.truncated ?? false,
  };
}

function computeDepth(itemId: WorkItemId, itemsById: ReadonlyMap<WorkItemId, WorkItem>): number {
  let depth = 0;
  let cur = itemsById.get(itemId);
  const seen = new Set<WorkItemId>([itemId]);
  while (cur !== undefined && cur.parentId !== null && !seen.has(cur.parentId)) {
    const parent = itemsById.get(cur.parentId);
    if (parent === undefined) { break; }
    seen.add(parent.id);
    depth += 1;
    cur = parent;
  }
  return depth;
}

function computeTransitiveOpen(startId: WorkItemId, adj: ReadonlyMap<WorkItemId, readonly WorkItemId[]>): number {
  const seen = new Set<WorkItemId>([startId]);
  const queue: WorkItemId[] = [...(adj.get(startId) ?? [])];
  for (let i = 0; i < queue.length; i += 1) {
    const id = queue[i];
    if (id === undefined || seen.has(id)) { continue; }
    seen.add(id);
    for (const next of adj.get(id) ?? []) { if (!seen.has(next)) { queue.push(next); } }
  }
  return seen.size - 1;
}

function computeCriticalPath(index: GraphIndex): readonly WorkGraphCriticalPathNode[] {
  const startIds = [...index.leafBucketById.entries()]
    .filter(([, b]) => b === 'ready' || b === 'active')
    .map(([id]) => id)
    .toSorted(compareWorkItemIds);
  const memo = new Map<WorkItemId, readonly WorkItemId[]>();
  const longestFrom = (
    id: WorkItemId,
    visiting: Set<WorkItemId>,
  ): readonly [readonly WorkItemId[], boolean] => {
    const cached = memo.get(id);
    if (cached !== undefined) {
      return [cached, false] as const;
    }
    visiting.add(id);
    let tail: readonly WorkItemId[] = [];
    let sawCycle = false;
    for (const nextId of index.openBlocksAdj.get(id) ?? []) {
      const next = index.itemsById.get(nextId);
      const nextLc = index.lifecycleById.get(nextId);
      if (next === undefined || nextLc === undefined || nextLc.state === 'done') {
        continue;
      }
      if (visiting.has(nextId)) {
        sawCycle = true;
        continue;
      }
      const [cand, childSawCycle] = longestFrom(nextId, visiting);
      if (childSawCycle) {
        sawCycle = true;
      }
      if (cand.length > tail.length) {
        tail = cand;
      }
    }
    visiting.delete(id);
    const result: readonly WorkItemId[] = [id, ...tail];
    if (!sawCycle) {
      memo.set(id, result);
    }
    return [result, sawCycle] as const;
  };
  let best: readonly WorkItemId[] = [];
  for (const id of startIds) {
    const [chain] = longestFrom(id, new Set<WorkItemId>());
    if (chain.length > best.length) {
      best = chain;
    }
  }
  return best
    .map((id) => index.itemsById.get(id))
    .filter((i): i is WorkItem => i !== undefined)
    .map((i) => ({ ...nodeHeader(i), state: i.state, ...(i.external === true ? { external: true } : {}) }));
}

function orderEpicsPreOrder(epics: readonly WorkGraphRollupNode[]): readonly WorkGraphRollupNode[] {
  const byEpicId = new Map(epics.map((e) => [e.id, e]));
  const childMap = new Map<WorkItemId, WorkGraphRollupNode[]>();
  const roots: WorkGraphRollupNode[] = [];
  for (const ep of epics.toSorted(byId)) {
    if (ep.parentId !== null && byEpicId.has(ep.parentId) && ep.parentId !== ep.id) {
      const list = childMap.get(ep.parentId) ?? [];
      list.push(ep);
      childMap.set(ep.parentId, list);
    } else { roots.push(ep); }
  }
  const ordered: WorkGraphRollupNode[] = [];
  const seen = new Set<WorkItemId>();
  const visit = (node: WorkGraphRollupNode): void => {
    if (seen.has(node.id)) { return; }
    seen.add(node.id);
    ordered.push(node);
    for (const child of childMap.get(node.id) ?? []) { visit(child); }
  };
  for (const ep of [...roots, ...epics.toSorted((a, b) => a.depth - b.depth || byId(a, b))]) { visit(ep); }
  return ordered;
}

/** Computes recursive multi-level epic rollups, critical path, and transitive bottlenecks. */
export function computeRollupView(
  snapshot: WorkGraphSnapshot,
  options: RollupViewOptions = {},
): WorkGraphRollupView {
  const index = buildGraphIndex(snapshot, options.holdPrefix ?? DEFAULT_HOLD_PREFIX);
  const epics: WorkGraphRollupNode[] = index.allItems.flatMap((item) => {
    if (!index.epicIds.has(item.id)) { return []; }
    const itemLc = index.lifecycleById.get(item.id);
    if (itemLc === undefined) { return []; }
    const visited = new Set<WorkItemId>([item.id]);
    const leaves = new Set<WorkItemId>();
    const counts = { done: 0, active: 0, ready: 0, blocked: 0, held: 0 };
    let heldEpics = itemLc.state !== 'done' && itemLc.held ? 1 : 0;
    let unloadedClosed = 0;
    let unloadedOpen = 0;
    const walk = (pid: WorkItemId): void => {
      const pItem = index.itemsById.get(pid);
      let loaded = 0;
      let loadedClosed = 0;
      for (const cid of index.childrenByParent.get(pid) ?? []) {
        const child = index.itemsById.get(cid);
        const childLc = index.lifecycleById.get(cid);
        if (child === undefined || childLc === undefined) { continue; }
        loaded += 1;
        if (child.state === 'closed') { loadedClosed += 1; }
        if (visited.has(cid)) { continue; }
        visited.add(cid);
        if (index.epicIds.has(cid)) {
          if (childLc.state !== 'done' && childLc.held) { heldEpics += 1; }
          walk(cid);
        } else if (!leaves.has(cid)) {
          leaves.add(cid);
          counts[index.leafBucketById.get(cid) ?? 'ready'] += 1;
        }
      }
      if (pItem?.childSummary !== undefined && pItem.childSummary.total > loaded) {
        const extraClosed = Math.max(0, pItem.childSummary.completed - loadedClosed);
        unloadedClosed += extraClosed;
        unloadedOpen += Math.max(0, pItem.childSummary.total - loaded - extraClosed);
      }
    };
    walk(item.id);
    const doneLeaves = counts.done + unloadedClosed;
    const totalLeaves = doneLeaves + counts.active + counts.ready + counts.blocked + counts.held + unloadedOpen;
    const heldLeaves = counts.held + heldEpics;
    return [{
      ...nodeHeader(item), state: item.state, parentId: item.parentId,
      depth: computeDepth(item.id, index.itemsById), totalLeaves, doneLeaves,
      activeLeaves: counts.active, readyLeaves: counts.ready, blockedLeaves: counts.blocked,
      heldLeaves, percentComplete: totalLeaves === 0 ? 0 : Math.round((doneLeaves / totalLeaves) * 100),
      readyToClose: itemLc.state !== 'done' && heldLeaves === 0 && totalLeaves > 0 && doneLeaves === totalLeaves && unloadedOpen === 0,
      lifecycle: toLifecycleSnapshot(itemLc),
    }];
  });
  const topBottlenecks: WorkGraphBottleneck[] = index.allItems.flatMap((item) => {
    const lc = index.lifecycleById.get(item.id);
    if (item.external === true || lc === undefined || lc.state === 'done') { return []; }
    const transitiveUnblocks = computeTransitiveOpen(item.id, index.openBlocksAdj);
    return transitiveUnblocks === 0 ? [] : [{
      ...nodeHeader(item), directUnblocks: index.openBlocksAdj.get(item.id)?.length ?? 0, transitiveUnblocks,
      isReady: index.leafBucketById.get(item.id) === 'ready', isHeld: lc.held,
    }];
  });
  return {
    provider: snapshot.provider,
    scope: snapshot.scope,
    epics: orderEpicsPreOrder(epics),
    criticalPath: computeCriticalPath(index),
    topBottlenecks: topBottlenecks.toSorted(
      (a, b) => b.transitiveUnblocks - a.transitiveUnblocks || b.directUnblocks - a.directUnblocks || byId(a, b),
    ),
    truncated: snapshot.truncated ?? false,
  };
}
