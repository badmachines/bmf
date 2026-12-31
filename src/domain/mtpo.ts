/**
 * @fileoverview Pure, Temporal-bundle-safe domain contracts for `CoAgent MTPO` semantic
 * concurrency control, `nbx quality ground --proposals-json` `FootprintWire` alignment,
 * conflict classification, and deterministic graph-coupled task partitioning (`HardBond >= 100`).
 */

import { z } from 'zod';

import { PermanentFactoryError } from './errors.js';
import type { JsonObject } from './ingest-schemas.js';

export const FOOTPRINT_HARD_BOND_WEIGHT = 100;
export const FOOTPRINT_STRONG_AFFINITY_WEIGHT = 30;
export const FOOTPRINT_SOFT_BOND_WEIGHT = 10;
export const SESSION_FOOTPRINT_METADATA_KEY = '__mtpoFootprint';

export const TASK_FOOTPRINT_INTENTS = ['implementation_edit', 'signature_change', 'refactor', 'test_only', 'read_only'] as const;
export type TaskFootprintIntent = (typeof TASK_FOOTPRINT_INTENTS)[number];
export const taskFootprintIntentSchema = z.enum(TASK_FOOTPRINT_INTENTS);

export const FOOTPRINT_BOND_KINDS = ['hard_bond', 'soft_bond'] as const;
export type FootprintBondKind = (typeof FOOTPRINT_BOND_KINDS)[number];
export const footprintBondKindSchema = z.enum(FOOTPRINT_BOND_KINDS);

export const FOOTPRINT_BOND_REASONS = [
  'write_overlap', 'read_write_hazard', 'signature_caller_hazard', 'reference_write_hazard',
  'shared_mutable_fixture', 'public_contract_write', 'workflow_write',
  'mandatory_prerequisite', 'shared_migration', 'soft_advisory',
] as const;
export type FootprintBondReason = (typeof FOOTPRINT_BOND_REASONS)[number];
export const footprintBondReasonSchema = z.enum(FOOTPRINT_BOND_REASONS);

export const SYMBOL_FOOTPRINT_ASPECTS = ['signature', 'body', 'callers', 'invariants', 'file_hash'] as const;
export type SymbolFootprintAspect = (typeof SYMBOL_FOOTPRINT_ASPECTS)[number];
export const symbolFootprintAspectSchema = z.enum(SYMBOL_FOOTPRINT_ASPECTS);

const idS = z.string().trim().min(1).max(128);
const pathS = z.string().trim().min(1).max(1_024);
const sha40 = z.string().trim().toLowerCase().regex(/^[0-9a-f]{40}$/);
const sha64 = z.string().trim().toLowerCase().regex(/^[0-9a-f]{64}$/);
const isoS = z.iso.datetime({ offset: true });

export const footprintResourceWireSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('file'), path: pathS }),
  z.strictObject({ kind: z.literal('symbol'), path: pathS, symbol_uid: idS, name: z.string().trim().min(1).max(256).optional() }),
  z.strictObject({ kind: z.literal('reference'), path: pathS, target_symbol_uid: idS, relationship: z.string().trim().min(1).max(64), line: z.number().int().nonnegative() }),
  z.strictObject({ kind: z.literal('public_export'), path: pathS, symbol_uid: idS }),
  z.strictObject({ kind: z.literal('workflow'), entry_path: pathS, workflow_uid: idS }),
]);
export type FootprintResourceWire = z.infer<typeof footprintResourceWireSchema>;

export const footprintBondEdgeWireSchema = z.strictObject({
  from_task_id: idS, to_task_id: idS, kind: footprintBondKindSchema,
  weight: z.number().int().nonnegative().max(10_000), reason: footprintBondReasonSchema,
  detail: z.string().trim().min(1).max(1_024).optional(),
});
export type FootprintBondEdgeWire = z.infer<typeof footprintBondEdgeWireSchema>;

export const unknownBoundaryWireSchema = z.strictObject({ code: z.string().trim().min(1).max(128), detail: z.string().trim().min(1).max(1_024) });
export type UnknownBoundaryWire = z.infer<typeof unknownBoundaryWireSchema>;

/** Deterministic semantic footprint DTO matching `nbx quality ground --proposals-json`. */
export const footprintWireSchema = z.strictObject({
  task_id: idS, intent: taskFootprintIntentSchema,
  read_set: z.array(footprintResourceWireSchema).max(2_048),
  write_set: z.array(footprintResourceWireSchema).max(2_048),
  signature_write_set: z.array(footprintResourceWireSchema).max(2_048),
  bond_edges: z.array(footprintBondEdgeWireSchema).max(2_048),
  unknown_boundaries: z.array(unknownBoundaryWireSchema).max(512),
});
export type FootprintWire = z.infer<typeof footprintWireSchema>;

export const invalidatedSymbolDeltaSchema = z.strictObject({
  symbolUid: z.string().trim().min(1).max(256), compactHandle: z.number().int().positive().optional(),
  filePath: pathS, symbolName: z.string().trim().min(1).max(256),
  changedAspects: z.array(symbolFootprintAspectSchema).min(1).max(5),
  deltaSummary: z.string().trim().min(1).max(512), repairDirective: z.string().trim().min(1).max(512),
  causedBySessionId: idS.optional(),
});
export type InvalidatedSymbolDelta = z.infer<typeof invalidatedSymbolDeltaSchema>;

export const pendingSemanticInvalidationSchema = z.strictObject({
  footprintVersion: z.number().int().positive(), leaseEpoch: z.number().int().positive(),
  repoId: z.string().trim().min(1).max(256), conflictDigest: sha64,
  returnViewToken: z.string().trim().min(1).max(8_192), causedBySessionId: idS,
  invalidatedSymbols: z.array(invalidatedSymbolDeltaSchema).min(1).max(256), emittedAt: isoS,
});
export type PendingSemanticInvalidation = z.infer<typeof pendingSemanticInvalidationSchema>;

export const sessionFootprintRecordSchema = z.strictObject({
  sessionId: idS, tenantId: idS, repoId: z.string().trim().min(1).max(256),
  taskId: idS, agentId: idS, leaseEpoch: z.number().int().positive(),
  footprintVersion: z.number().int().positive(), intent: taskFootprintIntentSchema, baseSha: sha40.optional(),
  readSet: z.array(footprintResourceWireSchema).max(2_048), writeSet: z.array(footprintResourceWireSchema).max(2_048),
  signatureWriteSet: z.array(footprintResourceWireSchema).max(2_048),
  bondEdges: z.array(footprintBondEdgeWireSchema).max(2_048), unknownBoundaries: z.array(unknownBoundaryWireSchema).max(512),
  pendingInvalidation: pendingSemanticInvalidationSchema.nullable(),
  acknowledgedFootprintVersion: z.number().int().nonnegative(), acknowledgedConflictDigest: sha64.optional(), updatedAt: isoS,
});
export type SessionFootprintRecord = z.infer<typeof sessionFootprintRecordSchema>;

export interface WriterFootprintSnapshot {
  readonly sessionId: string; readonly taskId?: string; readonly agentId: string; readonly repoId: string;
  readonly leaseEpoch: number; readonly writeSet: readonly FootprintResourceWire[];
  readonly signatureWriteSet: readonly FootprintResourceWire[]; readonly invariantWriteUids?: readonly string[];
  readonly bondEdges?: readonly FootprintBondEdgeWire[];
}

export type SemanticConflictKind = 'disjoint' | 'benign_disjoint' | 'rw_invalidated' | 'ww_overlap';

export interface SemanticConflictClassification {
  readonly classification: SemanticConflictKind; readonly peerSessionId: string;
  readonly peerAgentId: string; readonly peerLeaseEpoch: number; readonly restartRequired: false;
  readonly notifyRequired: boolean; readonly blockWritesUntilAck: boolean;
  readonly filteredBenignFiles: readonly string[]; readonly invalidatedSymbols: readonly InvalidatedSymbolDelta[];
}

export interface TaskPartitionOptions {
  readonly hardBondThreshold?: number; readonly singleAgentTokenBudget?: number;
  readonly estimatedTokensByTaskId?: Readonly<Record<string, number>>;
}

export interface TaskPartitionLane {
  readonly laneId: string; readonly taskIds: readonly string[]; readonly proposals: readonly FootprintWire[];
  readonly internalHardBonds: readonly FootprintBondEdgeWire[]; readonly dependsOnLaneIds: readonly string[];
  readonly unknownBoundaries: readonly UnknownBoundaryWire[];
}

export interface TaskPartitionPlan {
  readonly lanes: readonly TaskPartitionLane[]; readonly cutHardBondCount: number;
  readonly crossLaneSoftBonds: readonly FootprintBondEdgeWire[]; readonly collapsedByBudget: boolean;
}

interface SymInfo { readonly filePath: string; readonly symbolName: string; readonly aspects: Set<SymbolFootprintAspect>; }

const cmpAscii = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const resPath = (r: FootprintResourceWire): string => (r.kind === 'workflow' ? r.entry_path : r.path).trim().replace(/^\.\//, '').replaceAll('\\', '/');
const isHardBond = (e: FootprintBondEdgeWire, threshold: number): boolean => e.kind === 'hard_bond' || e.weight >= threshold;
const edgeKey = (e: FootprintBondEdgeWire): string => `${e.from_task_id}\0${e.to_task_id}\0${e.kind}\0${e.weight}\0${e.reason}\0${e.detail ?? ''}`;

/** Extracts a validated `SessionFootprintRecord` from `sessions.metadata`, or `null`. */
export function extractSessionFootprintFromMetadata(metadata: JsonObject): SessionFootprintRecord | null {
  const raw = metadata[SESSION_FOOTPRINT_METADATA_KEY];
  const parsed = raw === undefined || raw === null ? null : sessionFootprintRecordSchema.safeParse(raw);
  return parsed !== null && parsed.success ? parsed.data : null;
}

function resUid(r: FootprintResourceWire): string | null {
  switch (r.kind) {
    case 'symbol': case 'public_export': return r.symbol_uid;
    case 'reference': return r.target_symbol_uid;
    case 'workflow': return r.workflow_uid;
    case 'file': return null;
    default: { const ex: never = r; throw new PermanentFactoryError(`Unsupported resource: ${String(ex)}`); }
  }
}

function symMap(resources: readonly FootprintResourceWire[], base: readonly SymbolFootprintAspect[]): Map<string, SymInfo> {
  const map = new Map<string, SymInfo>();
  for (const r of resources) {
    const uid = resUid(r);
    if (uid === null) { continue; }
    const cur = map.get(uid);
    const aspects = cur?.aspects ?? new Set<SymbolFootprintAspect>(base);
    for (const a of base) { aspects.add(a); }
    if (r.kind === 'public_export' || r.kind === 'workflow') { aspects.add('invariants'); }
    if (cur === undefined) { map.set(uid, { filePath: resPath(r), symbolName: r.kind === 'symbol' ? (r.name ?? r.symbol_uid) : uid, aspects }); }
  }
  return map;
}

function fileOnlyPaths(resources: readonly FootprintResourceWire[]): Set<string> {
  const withSyms = new Set<string>();
  const files = new Set<string>();
  for (const r of resources) { if (r.kind === 'file') { files.add(resPath(r)); } else { withSyms.add(resPath(r)); } }
  for (const fp of withSyms) { files.delete(fp); }
  return files;
}

function mkResult(
  peer: SessionFootprintRecord, classification: SemanticConflictKind,
  invalidatedSymbols: readonly InvalidatedSymbolDelta[], filteredBenignFiles: readonly string[],
): SemanticConflictClassification {
  const notify = classification === 'rw_invalidated' || classification === 'ww_overlap';
  return {
    classification, peerSessionId: peer.sessionId, peerAgentId: peer.agentId, peerLeaseEpoch: peer.leaseEpoch,
    restartRequired: false, notifyRequired: notify, blockWritesUntilAck: notify, filteredBenignFiles, invalidatedSymbols,
  };
}

/** Classifies a writer mutation against an active peer session using `CoAgent MTPO` semantics. */
export function classifySemanticConflict(writer: WriterFootprintSnapshot, peer: SessionFootprintRecord): SemanticConflictClassification {
  if (writer.sessionId === peer.sessionId || writer.repoId.trim().toLowerCase() !== peer.repoId.trim().toLowerCase()) {
    return mkResult(peer, 'disjoint', [], []);
  }
  const wSig = symMap(writer.signatureWriteSet, ['signature']);
  const wBody = symMap(writer.writeSet, ['body']);
  for (const uid of writer.invariantWriteUids ?? []) {
    const cur = wSig.get(uid);
    if (cur !== undefined) { cur.aspects.add('invariants'); } else {
      const info = wBody.get(uid);
      wSig.set(uid, { filePath: info?.filePath ?? 'unresolved', symbolName: info?.symbolName ?? uid, aspects: new Set<SymbolFootprintAspect>(['invariants']) });
    }
  }
  const pRead = symMap(peer.readSet, ['signature']);
  for (const r of peer.writeSet) {
    if (r.kind === 'reference' && !pRead.has(r.target_symbol_uid)) {
      pRead.set(r.target_symbol_uid, { filePath: resPath(r), symbolName: r.target_symbol_uid, aspects: new Set<SymbolFootprintAspect>(['signature', 'callers']) });
    }
  }
  const pFiles = new Set<string>([...peer.readSet, ...peer.writeSet, ...peer.signatureWriteSet].map(resPath));
  const rw: InvalidatedSymbolDelta[] = [];
  for (const uid of [...wSig.keys()].toSorted(cmpAscii)) {
    const info = wSig.get(uid);
    if (info !== undefined && pRead.has(uid)) {
      const aspects = [...info.aspects].toSorted(cmpAscii);
      rw.push({ symbolUid: uid, filePath: info.filePath, symbolName: info.symbolName, changedAspects: aspects, deltaSummary: `Peer '${writer.sessionId}' modified ${aspects.join('/')} of '${info.symbolName}' (${info.filePath})`, repairDirective: `Re-read '${info.symbolName}' (${info.filePath}), repair dependents, and submit returnViewToken`, causedBySessionId: writer.sessionId });
    }
  }
  for (const fp of [...fileOnlyPaths(writer.signatureWriteSet)].toSorted(cmpAscii)) {
    if (pFiles.has(fp)) {
      rw.push({ symbolUid: `file:${fp}`, filePath: fp, symbolName: fp, changedAspects: ['signature', 'file_hash'], deltaSummary: `Peer '${writer.sessionId}' modified contract file '${fp}'`, repairDirective: `Re-read '${fp}' and acknowledge returnViewToken`, causedBySessionId: writer.sessionId });
    }
  }
  if (rw.length === 0) {
    const wIds = new Set<string>([writer.sessionId, ...(writer.taskId === undefined ? [] : [writer.taskId])]);
    const pIds = new Set<string>([peer.sessionId, peer.taskId]);
    for (const e of [...(writer.bondEdges ?? []), ...peer.bondEdges]) {
      const links = (wIds.has(e.from_task_id) && pIds.has(e.to_task_id)) || (wIds.has(e.to_task_id) && pIds.has(e.from_task_id));
      const isRw = e.reason === 'read_write_hazard' || e.reason === 'signature_caller_hazard' || e.reason === 'public_contract_write' || e.reason === 'workflow_write';
      if (links && isRw && isHardBond(e, FOOTPRINT_HARD_BOND_WEIGHT)) {
        const target = e.detail ?? 'contract';
        rw.push({ symbolUid: `bond:${e.reason}:${target}`, filePath: target, symbolName: e.reason, changedAspects: ['signature', 'invariants'], deltaSummary: `HardBond (${e.reason}) invalidated peer read on '${target}'`, repairDirective: `Reconcile '${target}' and submit returnViewToken`, causedBySessionId: writer.sessionId });
        break;
      }
    }
  }
  if (rw.length > 0) { return mkResult(peer, 'rw_invalidated', rw, []); }

  const pWrite = symMap([...peer.writeSet, ...peer.signatureWriteSet], ['body']);
  const wAll = new Map<string, SymInfo>([...wBody, ...wSig]);
  const ww: InvalidatedSymbolDelta[] = [];
  for (const uid of [...wAll.keys()].toSorted(cmpAscii)) {
    const info = wAll.get(uid);
    if (info !== undefined && pWrite.has(uid)) {
      ww.push({ symbolUid: uid, filePath: info.filePath, symbolName: info.symbolName, changedAspects: [...info.aspects].toSorted(cmpAscii), deltaSummary: `Concurrent write overlap on '${info.symbolName}' (${info.filePath})`, repairDirective: `Rebase '${info.symbolName}' and acknowledge returnViewToken`, causedBySessionId: writer.sessionId });
    }
  }
  const pFileWrites = fileOnlyPaths([...peer.writeSet, ...peer.signatureWriteSet]);
  for (const fp of [...fileOnlyPaths(writer.writeSet)].toSorted(cmpAscii)) {
    if (pFileWrites.has(fp)) {
      ww.push({ symbolUid: `file:${fp}`, filePath: fp, symbolName: fp, changedAspects: ['file_hash'], deltaSummary: `Concurrent write overlap on '${fp}'`, repairDirective: `Rebase '${fp}' and acknowledge returnViewToken`, causedBySessionId: writer.sessionId });
    }
  }
  if (ww.length > 0) { return mkResult(peer, 'ww_overlap', ww, []); }

  const shared = [...new Set<string>([...writer.writeSet, ...writer.signatureWriteSet].map(resPath))].filter((fp) => pFiles.has(fp)).toSorted(cmpAscii);
  return mkResult(peer, shared.length > 0 ? 'benign_disjoint' : 'disjoint', [], shared);
}

function ufFind(parent: number[], idx: number): number {
  let root = idx;
  while (parent[root] !== undefined && parent[root] !== root) { root = parent[root] ?? root; }
  for (let cur = idx; cur !== root; ) { const next = parent[cur]; parent[cur] = root; if (next === undefined) { break; } cur = next; }
  return root;
}

function ufUnion(parent: number[], a: number, b: number): void {
  const ra = ufFind(parent, a);
  const rb = ufFind(parent, b);
  if (ra !== rb) { parent[Math.max(ra, rb)] = Math.min(ra, rb); }
}

function firstOverlap(a: ReadonlySet<string>, b: ReadonlySet<string>): string | undefined {
  for (const k of a) { if (b.has(k)) { return k; } }
  return undefined;
}

function collectPartitionEdges(proposals: readonly FootprintWire[], indexById: ReadonlyMap<string, number>): readonly FootprintBondEdgeWire[] {
  const edgeMap = new Map<string, FootprintBondEdgeWire>();
  const explicitHardPairs = new Set<string>();
  for (const fp of proposals) {
    for (const e of fp.bond_edges) {
      if (e.from_task_id !== e.to_task_id && indexById.has(e.from_task_id) && indexById.has(e.to_task_id)) {
        edgeMap.set(edgeKey(e), e);
        if (isHardBond(e, FOOTPRINT_HARD_BOND_WEIGHT)) {
          const [a, b] = cmpAscii(e.from_task_id, e.to_task_id) <= 0 ? [e.from_task_id, e.to_task_id] : [e.to_task_id, e.from_task_id];
          explicitHardPairs.add(`${a}\0${b}`);
        }
      }
    }
  }
  const sets = proposals.map((p) => ({
    id: p.task_id, w: new Set<string>(symMap([...p.write_set, ...p.signature_write_set], ['body']).keys()),
    s: new Set<string>(symMap(p.signature_write_set, ['signature']).keys()),
    r: new Set<string>(symMap(p.read_set, ['signature']).keys()), f: fileOnlyPaths([...p.write_set, ...p.signature_write_set]),
  }));
  for (let i = 0; i < sets.length; i += 1) {
    const l = sets[i];
    if (l === undefined) { continue; }
    for (let j = i + 1; j < sets.length; j += 1) {
      const r = sets[j];
      if (r === undefined) { continue; }
      const [from, to] = cmpAscii(l.id, r.id) <= 0 ? [l.id, r.id] : [r.id, l.id];
      if (explicitHardPairs.has(`${from}\0${to}`)) { continue; }
      const ww = firstOverlap(l.w, r.w) ?? firstOverlap(l.f, r.f);
      if (ww !== undefined) {
        const e: FootprintBondEdgeWire = { from_task_id: from, to_task_id: to, kind: 'hard_bond', weight: FOOTPRINT_HARD_BOND_WEIGHT, reason: 'write_overlap', detail: ww };
        edgeMap.set(edgeKey(e), e);
        continue;
      }
      const lHit = firstOverlap(l.s, r.r);
      const rHit = lHit === undefined ? firstOverlap(r.s, l.r) : undefined;
      if (lHit !== undefined || rHit !== undefined) {
        const e: FootprintBondEdgeWire = { from_task_id: lHit !== undefined ? l.id : r.id, to_task_id: lHit !== undefined ? r.id : l.id, kind: 'hard_bond', weight: FOOTPRINT_HARD_BOND_WEIGHT, reason: 'signature_caller_hazard', detail: lHit ?? rHit ?? 'signature' };
        edgeMap.set(edgeKey(e), e);
      }
    }
  }
  return [...edgeMap.values()].toSorted((a, b) => cmpAscii(edgeKey(a), edgeKey(b)));
}

function orderLaneTasks(ids: readonly string[], edges: readonly FootprintBondEdgeWire[]): readonly string[] {
  const sorted = [...ids].toSorted(cmpAscii);
  const members = new Set<string>(sorted);
  const prereqs = new Map<string, Set<string>>(sorted.map((id) => [id, new Set<string>()]));
  for (const e of edges) {
    if (e.from_task_id !== e.to_task_id && members.has(e.from_task_id) && members.has(e.to_task_id) && (e.reason === 'mandatory_prerequisite' || e.reason === 'signature_caller_hazard' || e.reason === 'read_write_hazard' || e.reason === 'soft_advisory')) {
      prereqs.get(e.to_task_id)?.add(e.from_task_id);
    }
  }
  const ordered: string[] = [];
  const placed = new Set<string>();
  while (ordered.length < sorted.length) {
    const next = sorted.find((id) => !placed.has(id) && [...(prereqs.get(id) ?? [])].every((d) => placed.has(d))) ?? sorted.find((id) => !placed.has(id));
    if (next === undefined) { break; }
    placed.add(next);
    ordered.push(next);
  }
  return ordered;
}

function wouldCreateLaneCycle(depsByLane: ReadonlyMap<string, ReadonlySet<string>>, fromLane: string, toLane: string): boolean {
  const stack = [fromLane];
  const seen = new Set<string>(stack);
  while (stack.length > 0) {
    const cur = stack.pop();
    if (cur === undefined) { continue; }
    for (const dep of depsByLane.get(cur) ?? []) {
      if (dep === toLane) { return true; }
      if (!seen.has(dep)) { seen.add(dep); stack.push(dep); }
    }
  }
  return false;
}

/** Deterministically partitions `FootprintWire` proposals keeping `HardBond >= 100` in 1 lane and fanning out on `0`-`HardBond` cuts. */
export function partitionProposalsByFootprint(footprints: readonly FootprintWire[], options: TaskPartitionOptions = {}): TaskPartitionPlan {
  const threshold = options.hardBondThreshold ?? FOOTPRINT_HARD_BOND_WEIGHT;
  if (!Number.isInteger(threshold) || threshold < 1) { throw new PermanentFactoryError(`hardBondThreshold must be positive, got ${String(threshold)}`); }
  const validated = footprints.map((fp) => footprintWireSchema.parse(fp));
  const indexById = new Map<string, number>();
  validated.forEach((item, idx) => {
    if (indexById.has(item.task_id)) { throw new PermanentFactoryError(`Duplicate task_id '${item.task_id}' in footprint batch`); }
    indexById.set(item.task_id, idx);
  });
  if (validated.length === 0) { return { lanes: [], cutHardBondCount: 0, crossLaneSoftBonds: [], collapsedByBudget: false }; }

  const allEdges = collectPartitionEdges(validated, indexById);
  const parent = validated.map((item, idx) => (item.task_id.length > 0 ? idx : idx));
  let collapsedByBudget = false;
  if (options.singleAgentTokenBudget !== undefined && options.estimatedTokensByTaskId !== undefined) {
    const tokens = options.estimatedTokensByTaskId;
    const allKnown = validated.every((fp) => { const v = tokens[fp.task_id]; return v !== undefined && Number.isFinite(v) && v >= 0; });
    const total = allKnown ? validated.reduce((s, fp) => s + (tokens[fp.task_id] ?? 0), 0) : Number.POSITIVE_INFINITY;
    if (total <= options.singleAgentTokenBudget) {
      collapsedByBudget = true;
      for (let i = 1; i < validated.length; i += 1) { ufUnion(parent, 0, i); }
    }
  }
  if (!collapsedByBudget) {
    for (const e of allEdges) {
      if (isHardBond(e, threshold)) {
        const f = indexById.get(e.from_task_id);
        const t = indexById.get(e.to_task_id);
        if (f !== undefined && t !== undefined) { ufUnion(parent, f, t); }
      }
    }
  }

  const groups = new Map<number, FootprintWire[]>();
  validated.forEach((item, idx) => { const root = ufFind(parent, idx); const list = groups.get(root); if (list !== undefined) { list.push(item); } else { groups.set(root, [item]); } });
  const components = [...groups.values()]
    .map((group) => {
      const byId = new Map<string, FootprintWire>(group.map((fp) => [fp.task_id, fp]));
      const taskIds = orderLaneTasks(group.map((fp) => fp.task_id), allEdges);
      return { taskIds, proposals: taskIds.map((id) => byId.get(id)).filter((fp): fp is FootprintWire => fp !== undefined) };
    })
    .toSorted((a, b) => cmpAscii(a.taskIds[0] ?? '', b.taskIds[0] ?? ''));

  const laneByTask = new Map<string, string>();
  const internalHard = new Map<string, FootprintBondEdgeWire[]>();
  const depsByLane = new Map<string, Set<string>>();
  components.forEach((comp, idx) => {
    const laneId = `lane-${idx + 1}`;
    internalHard.set(laneId, []);
    depsByLane.set(laneId, new Set<string>());
    for (const id of comp.taskIds) { laneByTask.set(id, laneId); }
  });
  let cutHardBondCount = 0;
  const crossLaneSoftBonds: FootprintBondEdgeWire[] = [];
  for (const e of allEdges) {
    const fromLane = laneByTask.get(e.from_task_id);
    const toLane = laneByTask.get(e.to_task_id);
    if (fromLane === undefined || toLane === undefined) { continue; }
    const hard = isHardBond(e, threshold);
    if (fromLane === toLane) { if (hard) { internalHard.get(fromLane)?.push(e); } continue; }
    if (hard) { cutHardBondCount += 1; continue; }
    crossLaneSoftBonds.push(e);
    if (e.weight >= FOOTPRINT_STRONG_AFFINITY_WEIGHT && !wouldCreateLaneCycle(depsByLane, fromLane, toLane)) { depsByLane.get(toLane)?.add(fromLane); }
  }
  const lanes: TaskPartitionLane[] = components.map((comp, idx) => {
    const laneId = `lane-${idx + 1}`;
    const bMap = new Map<string, UnknownBoundaryWire>();
    for (const fp of comp.proposals) { for (const b of fp.unknown_boundaries) { bMap.set(`${b.code}\0${b.detail}`, b); } }
    return { laneId, taskIds: comp.taskIds, proposals: comp.proposals, internalHardBonds: internalHard.get(laneId) ?? [], dependsOnLaneIds: [...(depsByLane.get(laneId) ?? [])].toSorted(cmpAscii), unknownBoundaries: [...bMap.values()].toSorted((a, b) => cmpAscii(`${a.code}\0${a.detail}`, `${b.code}\0${b.detail}`)) };
  });
  return { lanes, cutHardBondCount, crossLaneSoftBonds, collapsedByBudget };
}
