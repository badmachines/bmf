/**
 * @fileoverview Deterministic bulk local transcript discovery, smart repo attribution,
 * streaming SHA-256 deduplication ledger, and official `@modelcontextprotocol/sdk`
 * Streamable HTTP + signed streaming `PUT` uploader for `bmf ingest`.
 */

import crypto from 'node:crypto';
import type { Dirent } from 'node:fs';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import { finished } from 'node:stream/promises';
import zlib from 'node:zlib';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';
import { createSessionRegistry, type SessionRef } from 'huihua';
import { claudeProvider } from 'huihua/providers/claude';
import { codexProvider } from 'huihua/providers/codex';
import { cursorProvider } from 'huihua/providers/cursor';
import { opencodeProvider } from 'huihua/providers/opencode';
import { z } from 'zod';

import {
  getLastRedactionEngine,
  redactLinesStream,
} from '../adapters/redact.js';
import {
  applyCliTraceparentHeader,
  recordIngestBytesMetric,
  recordIngestFilesMetric,
  recordIngestRedactionEngine,
  withCliChildSpan,
  withCliTraceparent,
} from '../observability/cli-telemetry.js';
import {
  detectTranscriptFormat,
  TRANSCRIPT_FORMATS,
  type TranscriptFormat,
} from '../adapters/session-harvester.js';
import { BMF_PACKAGE_VERSION } from '../version.js';
import {
  encryptUploadPayloadJwe,
  UPLOAD_JWE_CTY_NDJSON_GZIP,
  UPLOAD_JWE_WIRE_CONTENT_TYPE,
  uploadEncryptionPublicJwkSchema,
} from '../lib/upload-e2ee.js';
import { PermanentFactoryError } from '../domain/errors.js';
import { repoSlugSchema } from '../domain/schemas.js';
import { tenantIdSchema } from '../domain/tenant-schemas.js';
import {
  DEFAULT_MAX_SIGNED_UPLOAD_BYTES,
  MAX_INGEST_FILES_BATCH_SIZE,
  MCP_ARCHIVE_PARQUET_EXTENSION_URI,
} from '../contracts/ingest-limits.js';
import {
  classifyGitRemoteUrl,
  discoverDefaultHarnessDirectories,
  resolveGitCwdRepoDetail,
  type GitCwdRepoResolution,
  type ResolveRepoFromGitCwdOptions,
} from '../lib/memory-sync-discovery.js';
import {
  ensureValidFactoryAuth,
  loadFactoryAuthState,
  normalizeFactoryServerUrl,
  type FactoryAuthOptions,
} from './factory-auth.js';
import {
  DEFAULT_PRESIGNED_PUT_TIMEOUT_MS,
  partitionParquetCandidatesByRawBytes,
  pollParquetArchivePackFinalization,
  uploadParquetArchiveBatch,
  validateDirectArchiveUploadUrl,
  type RedactedTranscriptForParquet,
  type UploadParquetArchiveBatchOutcome,
  type ValidateUploadTargetUrlOptions,
} from './factory-ingest-archive.js';

export const MAX_INGEST_FILE_BYTES = DEFAULT_MAX_SIGNED_UPLOAD_BYTES;
export const DEFAULT_INGEST_CONCURRENCY = Math.min(12, Math.max(4, os.availableParallelism()));
export const DEFAULT_INGEST_BATCH_SIZE = 64;
const DEFAULT_MAX_PACK_POLL_CONCURRENCY = 8;
/** Maximum raw on-disk byte budget staged into memory per ingest batch before packing. */
export const DEFAULT_MAX_STAGING_BATCH_RAW_BYTES = 64 * 1024 * 1024;
const HEAD_SCAN_BYTES = 64 * 1024;
const DEFAULT_POLL_TIMEOUT_MS = 120_000;
const INITIAL_POLL_DELAY_MS = 500;
const MAX_POLL_DELAY_MS = 4_000;
const DEFAULT_REPO_FETCH_TIMEOUT_MS = 15_000;
const GIT_SHA_RE = /^[0-9a-f]{40}$/;
const SAFE_ORG_RE = /^[a-z0-9](?:[a-z0-9._-]{0,98}[a-z0-9])?$/;

const NON_REPO_GITHUB_OWNERS: ReadonlySet<string> = new Set([
  'apps',
  'blog',
  'codespaces',
  'collections',
  'customer-stories',
  'enterprise',
  'events',
  'explore',
  'features',
  'issues',
  'login',
  'logout',
  'marketplace',
  'new',
  'notifications',
  'orgs',
  'pricing',
  'pulls',
  'search',
  'security',
  'sessions',
  'settings',
  'signup',
  'site',
  'sponsors',
  'team',
  'topics',
  'trending',
  'users',
]);

const SENSITIVE_EXACT_BASENAMES: ReadonlySet<string> = new Set([
  '.env',
  '.npmrc',
  '.netrc',
  '.pgpass',
  '.pypirc',
  '.vault-token',
  'application_default_credentials.json',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
  'known_hosts',
]);

const SENSITIVE_EXTENSIONS: ReadonlySet<string> = new Set([
  '.pem',
  '.key',
  '.p12',
  '.pfx',
  '.kdbx',
  '.jks',
  '.keystore',
]);

const SENSITIVE_PATH_PATTERNS: readonly RegExp[] = [
  /(?:^|\/)\.aws\/credentials$/i,
  /(?:^|\/)\.aws\/config$/i,
  /(?:^|\/)\.kube\/config$/i,
  /(?:^|\/)\.docker\/config\.json$/i,
  /(?:^|\/)\.gem\/credentials$/i,
  /(?:^|\/)\.ssh\//i,
  /(?:^|\/)badmachines-factory\/auth\.json$/i,
];

const CLAUDE_SUBAGENT_SEGMENT_RE = /(?:^|\/)subagents(?:\/|$)/i;
const CLAUDE_SUBAGENT_FILE_RE = /(?:^|\/)([^/]+)\/subagents(?:\/.*)?\/(agent-[^/]+)\.jsonl$/i;
const ANTIGRAVITY_BRAIN_TRANSCRIPT_RE =
  /(?:^|\/)brain\/([^/]+)\/\.system_generated\/logs\/transcript\.jsonl$/i;
const CURSOR_AGENT_TRANSCRIPTS_RE = /(?:^|\/)agent-transcripts(?:\/|$)/i;
const GEMINI_SESSION_FILE_RE = /^session-.*\.json$/i;
const SLASH_GITHUB_REPO_RE =
  /(?:^|\/)github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?:\/|$)/i;
const CANONICAL_PATH_REPO_RE =
  /\/(?:src|worktrees)\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)(?=[/"'\s\\),;:]|$)/gi;
const GENERIC_GITHUB_REPO_RE =
  /\bgithub\.com[:/]([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?(?=[/"'\s\\),;:]|$)/gi;
const HEAD_CWD_FIELD_RE = /"(?:cwd|workspaceRoot|workspacePath)"\s*:\s*"([^"]+)"/g;

const ingestLedgerEntrySchema = z.object({
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  repo: z.string().min(1),
  harness: z.enum(TRANSCRIPT_FORMATS),
  sizeBytes: z.number().int().nonnegative(),
  byteOffset: z.number().int().nonnegative().optional(),
  mtimeMs: z.number().finite().nonnegative().optional(),
  lastRecordIndex: z.number().int().nonnegative().optional(),
  archivePackId: z.string().min(1).optional(),
  status: z.enum(['ingested', 'skipped', 'processing']),
  temporalWorkflowId: z.string().min(1).optional(),
  conversationId: z.string().min(1).optional(),
  updatedAt: z.string().datetime(),
});

const ingestLedgerFileSchema = z.object({
  version: z.union([z.literal(1), z.literal(2)]),
  entries: z.record(z.string(), ingestLedgerEntrySchema),
});

/** Single persisted entry in `ingest-state.json` v2 keyed by deterministic `sessionId`. */
export type IngestLedgerEntry = z.infer<typeof ingestLedgerEntrySchema>;

/** On-disk mode-`0600` SHA-256 & incremental sync cursor deduplication ledger (`v2`). */
export interface IngestLedgerFile {
  readonly version: 2;
  readonly entries: Record<string, IngestLedgerEntry>;
}

const uploadTargetSchema = z.object({
  url: z.string().min(1),
  method: z.string().optional(),
  headers: z.record(z.string(), z.string()),
  maxBytes: z.number().int().positive().optional(),
  expiresAt: z.string().optional(),
  encryptionKey: uploadEncryptionPublicJwkSchema.optional(),
});

const batchUploadItemReceiptSchema = z.discriminatedUnion('status', [
  z.object({
    index: z.number().int().nonnegative(),
    status: z.literal('upload_required'),
    uploadId: z.string().min(1),
    requestState: z.string().min(1),
    uploadTarget: uploadTargetSchema,
  }),
  z.object({
    index: z.number().int().nonnegative(),
    status: z.literal('failed'),
    error: z.string().min(1),
  }),
]);

const batchUploadRequiredReceiptSchema = z.object({
  status: z.literal('batch_upload_required'),
  repo: z.string().min(1),
  encryptionKey: uploadEncryptionPublicJwkSchema,
  items: z.array(batchUploadItemReceiptSchema),
});

const finalizeReceiptSchema = z.object({
  status: z.enum(['ingested', 'skipped', 'processing', 'failed']),
  uploadId: z.string().optional(),
  temporalWorkflowId: z.string().optional(),
  conversationId: z.string().optional(),
  turnsIngested: z.number().int().nonnegative().optional(),
  factsWritten: z.number().int().nonnegative().optional(),
  edgesWritten: z.number().int().nonnegative().optional(),
  redacted: z.boolean().optional(),
  skippedReason: z.string().optional(),
  error: z.string().optional(),
  pollAgain: z.boolean().optional(),
});

const batchStatusItemSchema = finalizeReceiptSchema.extend({
  index: z.number().int().nonnegative(),
});

const batchStatusReceiptSchema = z.object({
  status: z.literal('batch_status'),
  repo: z.string().min(1),
  pendingCount: z.number().int().nonnegative(),
  items: z.array(batchStatusItemSchema),
});

const putIngestResponseSchema = z.object({
  ok: z.literal(true),
  uploadId: z.string().min(1).optional(),
  temporalWorkflowId: z.string().min(1).optional(),
  conversationId: z.string().min(1).optional(),
  ingested: z.boolean(),
  ingestStatus: z.string().optional(),
  turnsIngested: z.number().int().nonnegative().optional(),
  factsWritten: z.number().int().nonnegative().optional(),
  edgesWritten: z.number().int().nonnegative().optional(),
  redacted: z.boolean().optional(),
  skippedReason: z.string().optional(),
});

/** One locally discovered transcript candidate prior to repo attribution and upload. */
export interface DiscoveredTranscriptFile {
  readonly filePath: string;
  readonly harness: TranscriptFormat;
  readonly sessionId: string;
  readonly mimeType: 'application/x-ndjson' | 'application/json';
  readonly cwd?: string;
  readonly repositoryUrl?: string;
  readonly commitSha?: string;
}

/** Terminal or dry-run outcome for a single discovered transcript. */
export interface IngestFileItemResult {
  readonly filePath: string;
  readonly harness: TranscriptFormat;
  readonly sessionId: string;
  readonly repo?: string;
  readonly sizeBytes?: number;
  readonly sha256?: string;
  readonly byteOffset?: number;
  readonly mtimeMs?: number;
  readonly lastRecordIndex?: number;
  readonly archivePackId?: string;
  readonly status: 'ingested' | 'processing' | 'unchanged' | 'skipped' | 'failed' | 'dry_run';
  readonly reason?: string;
  readonly error?: string;
  readonly temporalWorkflowId?: string;
  readonly conversationId?: string;
  readonly turnsIngested?: number;
  readonly factsWritten?: number;
  readonly edgesWritten?: number;
  readonly chunksPendingEmbedding?: number;
  readonly embeddingsDeferred?: boolean;
  readonly embedError?: string;
  readonly redacted?: boolean;
}

/** Per-repository metadata summary displayed in the interactive ingest preview card. */
export interface FactoryIngestPreviewRepoSummary {
  readonly repo: string;
  readonly count: number;
  readonly rawBytes: number;
  readonly previouslySyncedCount: number;
}

/** Fast metadata-only preview emitted before redaction and upload for interactive confirmation. */
export interface FactoryIngestPreview {
  readonly serverUrl?: string;
  readonly discovered: number;
  readonly eligibleCount: number;
  readonly eligibleRawBytes: number;
  readonly previouslySyncedCount: number;
  readonly estimatedNewCount: number;
  readonly skippedCount: number;
  readonly failedCount: number;
  readonly skippedByReason: Readonly<Record<string, number>>;
  readonly byRepo: readonly FactoryIngestPreviewRepoSummary[];
  readonly unregisteredOrgRepos?: readonly string[];
  readonly externalRepoCount?: number;
}

/** Aggregated report emitted by `runFactoryIngest`. */
export interface FactoryIngestReport {
  readonly ok: boolean;
  readonly cancelled?: boolean;
  readonly serverUrl?: string;
  readonly dryRun: boolean;
  readonly force: boolean;
  readonly discovered: number;
  readonly counts: {
    readonly ingested: number;
    readonly processing: number;
    readonly unchanged: number;
    readonly skipped: number;
    readonly failed: number;
    readonly dryRun: number;
  };
  readonly skippedByReason: Readonly<Record<string, number>>;
  readonly totals: {
    readonly turnsIngested: number;
    readonly factsWritten: number;
    readonly edgesWritten: number;
    readonly chunksPendingEmbedding: number;
    readonly packsEmbeddingsDeferred: number;
  };
  readonly temporalWorkflowIds: readonly string[];
  readonly items: readonly IngestFileItemResult[];
}

/** Structured progress events emitted by `runFactoryIngest` (zero terminal I/O inside domain code). */
export type FactoryIngestProgressEvent =
  | { readonly stage: 'filtering_repos'; readonly serverUrl: string }
  | { readonly stage: 'repos_resolved'; readonly registeredCount: number }
  | { readonly stage: 'discovering' }
  | { readonly stage: 'discovered'; readonly total: number }
  | { readonly stage: 'processing_start'; readonly total: number; readonly dryRun: boolean }
  | {
      readonly stage: 'status';
      readonly completed: number;
      readonly total: number;
      readonly message: string;
      readonly repo?: string;
      readonly filePath?: string;
    }
  | {
      readonly stage: 'file_done';
      readonly completed: number;
      readonly total: number;
      readonly status: IngestFileItemResult['status'];
      readonly repo?: string;
      readonly filePath: string;
    };

/** Options accepted by `runFactoryIngest`. */
export interface FactoryIngestOptions extends FactoryAuthOptions {
  readonly tenant?: string;
  readonly repo?: string;
  readonly org?: string;
  readonly harness?: TranscriptFormat;
  readonly filePath?: string;
  readonly includeSubagents?: boolean;
  readonly includeOrgRepos?: boolean;
  readonly includeHomeSessions?: boolean;
  readonly dryRun?: boolean;
  readonly force?: boolean;
  readonly concurrency?: number;
  readonly batchSize?: number;
  readonly wait?: boolean;
  readonly archiveMode?: 'parquet' | 'jwe_legacy';
  readonly cwd?: string;
  readonly accessTokenOverride?: string;
  readonly execGit?: ResolveRepoFromGitCwdOptions['execGit'];
  readonly pollTimeoutMs?: number;
  readonly pollIntervalMs?: number;
  readonly confirmUpload?: (preview: FactoryIngestPreview) => Promise<boolean>;
  readonly onProgress?: (event: FactoryIngestProgressEvent) => void;
}

/** Diagnostic skip reason when a transcript cannot be attributed to a GitHub `owner/repo`. */
export type UnresolvableRepoReason =
  | 'home_dir_session'
  | 'local_git_no_remote'
  | 'deleted_workspace'
  | 'non_github_remote'
  | 'unresolvable_repo';

/** Detailed attribution outcome returned by `attributeTranscriptRepoDetailed`. */
export type TranscriptRepoAttributionResult =
  | { readonly repo: string }
  | { readonly repo: null; readonly reason: UnresolvableRepoReason };

interface RepoResolverContext {
  readonly homeDir: string;
  readonly knownRepos: readonly { readonly slug: string; readonly encodedPrefix: string }[];
  readonly gitCwdCache: Map<string, Promise<GitCwdRepoResolution>>;
  readonly execGit?: ResolveRepoFromGitCwdOptions['execGit'];
}

function toPosixPath(filePath: string): string {
  return filePath.replaceAll('\\', '/');
}

/** Returns `true` when `filePath` matches a credential store, private key, or secret config path. */
export function isSensitiveTranscriptPath(filePath: string): boolean {
  const posix = toPosixPath(path.resolve(filePath));
  const base = path.posix.basename(posix).toLowerCase();
  if (SENSITIVE_EXACT_BASENAMES.has(base)) {
    return true;
  }
  if (base.startsWith('.env.')) {
    return true;
  }
  const ext = path.posix.extname(base);
  if (SENSITIVE_EXTENSIONS.has(ext)) {
    return true;
  }
  return SENSITIVE_PATH_PATTERNS.some((pattern): boolean => pattern.test(posix));
}

/** Resolves the state directory (`FACTORY_STATE_DIR` -> `XDG_STATE_HOME` -> `~/.local/state/badmachines-factory`). */
export function resolveFactoryStateDir(
  env: Readonly<Record<string, string | undefined>> = process.env,
  homeDir: string = os.homedir(),
): string {
  const override = env['FACTORY_STATE_DIR']?.trim();
  if (override !== undefined && override.length > 0) {
    return path.resolve(override);
  }
  const xdgState = env['XDG_STATE_HOME']?.trim();
  if (xdgState !== undefined && xdgState.length > 0) {
    return path.join(path.resolve(xdgState), 'badmachines-factory');
  }
  return path.join(path.resolve(homeDir), '.local', 'state', 'badmachines-factory');
}

/** Resolves the path to the mode-`0600` SHA-256 ingest ledger (`ingest-state.json`). */
export function resolveIngestStatePath(
  env: Readonly<Record<string, string | undefined>> = process.env,
  homeDir: string = os.homedir(),
): string {
  return path.join(resolveFactoryStateDir(env, homeDir), 'ingest-state.json');
}

function isErrnoCode(err: unknown, code: string): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    err.code === code
  );
}

/** Loads the local SHA-256 & incremental sync cursor ledger (migrating v1 to v2 cleanly on read). */
export async function loadIngestLedger(
  env: Readonly<Record<string, string | undefined>> = process.env,
  homeDir: string = os.homedir(),
): Promise<IngestLedgerFile> {
  const ledgerPath = resolveIngestStatePath(env, homeDir);
  let raw: string;
  try {
    raw = await fs.readFile(ledgerPath, 'utf8');
  } catch (err) {
    if (isErrnoCode(err, 'ENOENT')) {
      return { version: 2, entries: {} };
    }
    throw new PermanentFactoryError(`Failed to read ingest state at ${ledgerPath}`, { cause: err });
  }
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(raw);
  } catch (err) {
    throw new PermanentFactoryError(
      `Corrupted ingest state at ${ledgerPath}: invalid JSON. Repair or remove the file before re-running.`,
      { cause: err },
    );
  }
  const parsed = ingestLedgerFileSchema.safeParse(parsedJson);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new PermanentFactoryError(
      `Invalid ingest state schema at ${ledgerPath}: ${detail}. Repair or remove the file before re-running.`,
    );
  }
  return {
    version: 2,
    entries: { ...parsed.data.entries },
  };
}

/** Atomically persists `ingest-state.json` with mode `0600`. */
export async function saveIngestLedger(
  ledger: IngestLedgerFile,
  env: Readonly<Record<string, string | undefined>> = process.env,
  homeDir: string = os.homedir(),
): Promise<string> {
  const stateDir = resolveFactoryStateDir(env, homeDir);
  const ledgerPath = path.join(stateDir, 'ingest-state.json');
  await fs.mkdir(stateDir, { recursive: true, mode: 0o700 });
  const tempPath = path.join(
    stateDir,
    `.ingest-state.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`,
  );
  await fs.writeFile(tempPath, `${JSON.stringify(ledger, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });
  await fs.chmod(tempPath, 0o600);
  await fs.rename(tempPath, ledgerPath);
  return ledgerPath;
}

/** Derives a stable, schema-safe `<harness>:<id>` session identifier (`<= 128` chars). */
export function buildDeterministicSessionId(
  harness: TranscriptFormat,
  filePath: string,
  preferredId?: string,
): string {
  const posix = toPosixPath(path.resolve(filePath));
  let rawId: string | undefined;

  if (harness === 'antigravity') {
    const brainMatch = ANTIGRAVITY_BRAIN_TRANSCRIPT_RE.exec(posix);
    if (brainMatch?.[1] !== undefined) {
      rawId = brainMatch[1];
    }
  } else if (harness === 'claude-code') {
    const subagentMatch = CLAUDE_SUBAGENT_FILE_RE.exec(posix);
    if (subagentMatch?.[1] !== undefined && subagentMatch[2] !== undefined) {
      rawId = `${subagentMatch[1]}-${subagentMatch[2]}`;
    }
  }

  if (rawId === undefined && preferredId !== undefined) {
    const trimmed = preferredId.trim();
    if (trimmed.length > 0 && !trimmed.startsWith('source:')) {
      rawId = trimmed;
    }
  }

  if (rawId === undefined) {
    const ext = path.posix.extname(posix);
    const stem = path.posix.basename(posix, ext);
    if (stem === 'transcript' || stem === 'session') {
      const parent = path.posix.basename(path.posix.dirname(posix));
      rawId = parent.length > 0 ? `${parent}-${stem}` : stem;
    } else {
      rawId = stem;
    }
  }

  const sanitized = rawId
    .replace(/[^A-Za-z0-9._:-]+/g, '-')
    .replace(/^[-.]+/, '')
    .replace(/[-.]+$/, '');
  const prefix = `${harness}:`;
  const maxBodyLen = 128 - prefix.length;
  const fallbackHash = crypto.createHash('sha256').update(posix, 'utf8').digest('hex').slice(0, 12);

  if (sanitized.length === 0) {
    return `${prefix}${fallbackHash}`;
  }
  if (sanitized.length <= maxBodyLen) {
    return `${prefix}${sanitized}`;
  }
  return `${prefix}${sanitized.slice(0, maxBodyLen - 9)}-${fallbackHash.slice(0, 8)}`;
}

/** Streams a file from disk to compute its SHA-256 hex digest without buffering the full file in RAM. */
export function computeFileSha256Streaming(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fsSync.createReadStream(filePath);
    stream.on('data', (chunk: string | Buffer): void => {
      hash.update(chunk);
    });
    stream.once('error', reject);
    stream.once('end', (): void => {
      resolve(hash.digest('hex'));
    });
  });
}

async function readFileHeadUtf8(filePath: string, maxBytes: number = HEAD_SCAN_BYTES): Promise<string> {
  const handle = await fs.open(filePath, 'r');
  try {
    const buffer = Buffer.allocUnsafe(maxBytes);
    const { bytesRead } = await handle.read(buffer, 0, maxBytes, 0);
    return buffer.subarray(0, bytesRead).toString('utf8');
  } finally {
    await handle.close();
  }
}

function validateRepoCandidate(owner: string, repo: string): string | null {
  const cleanOwner = owner.trim().toLowerCase();
  const cleanRepo = repo
    .trim()
    .replace(/\.+$/, '')
    .replace(/\.git$/i, '')
    .replace(/\.+$/, '')
    .toLowerCase();
  if (
    cleanOwner.length === 0 ||
    cleanRepo.length === 0 ||
    NON_REPO_GITHUB_OWNERS.has(cleanOwner) ||
    cleanOwner.startsWith('.') ||
    cleanRepo.startsWith('.')
  ) {
    return null;
  }
  const slug = `${cleanOwner}/${cleanRepo}`;
  const parsed = repoSlugSchema.safeParse(slug);
  return parsed.success ? parsed.data : null;
}

/** Extracts `owner/repo` from any slash-delimited `github.com/<owner>/<repo>` path (including deleted worktrees). */
export function extractRepoFromPathPattern(rawPath: string): string | null {
  const posix = toPosixPath(rawPath.trim());
  const slashMatch = SLASH_GITHUB_REPO_RE.exec(posix);
  if (slashMatch?.[1] !== undefined && slashMatch[2] !== undefined) {
    return validateRepoCandidate(slashMatch[1], slashMatch[2]);
  }
  return null;
}

/**
 * Extracts `owner/repo` from a Claude Code encoded project directory name such as
 * `-home-dev-src-github-com-<owner>-<repo>` or
 * `-home-dev-worktrees-github-com-<owner>-<repo>-<task>`, using known local repos
 * under `~/src/github.com` first so hyphenated owners/repos resolve unambiguously.
 */
export function extractRepoFromClaudeEncodedDir(
  filePath: string,
  knownRepos: readonly { readonly slug: string; readonly encodedPrefix: string }[] = [],
): string | null {
  const posix = toPosixPath(filePath);
  const segments = posix.split('/');
  for (const segment of segments) {
    const srcMatch = /-src-github-com-(.+)$/i.exec(segment);
    const wtMatch = /-worktrees-github-com-(.+)$/i.exec(segment);
    const genericMatch = srcMatch ?? wtMatch ?? /-github-com-(.+)$/i.exec(segment);
    const remainder = genericMatch?.[1];
    if (remainder === undefined || remainder.length === 0) {
      continue;
    }
    const lowerRemainder = remainder.toLowerCase();
    const isWorktree = wtMatch !== null;

    for (const known of knownRepos) {
      if (lowerRemainder === known.encodedPrefix) {
        return known.slug;
      }
      if (isWorktree && lowerRemainder.startsWith(`${known.encodedPrefix}-`)) {
        return known.slug;
      }
    }

    const parts = remainder.split('-').filter((part): boolean => part.length > 0);
    if (parts.length >= 2 && parts[0] !== undefined && parts[1] !== undefined) {
      const candidate = validateRepoCandidate(parts[0], parts[1]);
      if (candidate !== null) {
        return candidate;
      }
    }
  }
  return null;
}

async function listKnownGithubRepos(
  homeDir: string,
): Promise<readonly { readonly slug: string; readonly encodedPrefix: string }[]> {
  const root = path.join(path.resolve(homeDir), 'src', 'github.com');
  let ownerEntries: Dirent[];
  try {
    ownerEntries = await fs.readdir(root, { withFileTypes: true });
  } catch {
    return [];
  }
  const results: { readonly slug: string; readonly encodedPrefix: string }[] = [];
  for (const ownerEntry of ownerEntries) {
    if (!ownerEntry.isDirectory()) {
      continue;
    }
    const ownerDir = path.join(root, ownerEntry.name);
    let repoEntries: Dirent[];
    try {
      repoEntries = await fs.readdir(ownerDir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const repoEntry of repoEntries) {
      if (!repoEntry.isDirectory()) {
        continue;
      }
      const slug = validateRepoCandidate(ownerEntry.name, repoEntry.name);
      if (slug !== null) {
        const encodedPrefix = `${ownerEntry.name.replaceAll('.', '-')}-${repoEntry.name.replaceAll('.', '-')}`.toLowerCase();
        results.push({ slug, encodedPrefix });
      }
    }
  }
  return results.toSorted((a, b): number => b.encodedPrefix.length - a.encodedPrefix.length);
}

/** Scans the first ~64 KiB of a transcript for canonical repo paths and picks the dominant `owner/repo`. */
export function inferDominantRepoFromTranscriptHead(headText: string): {
  readonly repo: string | null;
  readonly extractedCwds: readonly string[];
} {
  const scores = new Map<string, number>();
  const extractedCwds: string[] = [];

  for (const match of headText.matchAll(HEAD_CWD_FIELD_RE)) {
    const rawCwd = match[1];
    if (rawCwd !== undefined && rawCwd.length > 0 && !extractedCwds.includes(rawCwd)) {
      extractedCwds.push(rawCwd);
    }
  }

  for (const match of headText.matchAll(CANONICAL_PATH_REPO_RE)) {
    if (match[1] !== undefined && match[2] !== undefined) {
      const slug = validateRepoCandidate(match[1], match[2]);
      if (slug !== null) {
        scores.set(slug, (scores.get(slug) ?? 0) + 3);
      }
    }
  }

  for (const match of headText.matchAll(GENERIC_GITHUB_REPO_RE)) {
    if (match[1] !== undefined && match[2] !== undefined) {
      const slug = validateRepoCandidate(match[1], match[2]);
      if (slug !== null) {
        scores.set(slug, (scores.get(slug) ?? 0) + 1);
      }
    }
  }

  let bestSlug: string | null = null;
  let bestScore = 0;
  for (const [slug, score] of scores.entries()) {
    if (score > bestScore || (score === bestScore && bestSlug !== null && slug < bestSlug)) {
      bestSlug = slug;
      bestScore = score;
    }
  }

  return { repo: bestSlug, extractedCwds };
}

function encodeClaudeProjectPathSegment(dirPath: string): string {
  return toPosixPath(path.resolve(dirPath))
    .replaceAll(/[^A-Za-z0-9]+/g, '-')
    .replace(/^-+/, '-')
    .toLowerCase();
}

async function resolveCachedGitCwdDetail(
  cwd: string,
  ctx: RepoResolverContext,
): Promise<GitCwdRepoResolution> {
  const resolved = path.resolve(cwd);
  const existing = ctx.gitCwdCache.get(resolved);
  if (existing !== undefined) {
    return existing;
  }
  const promise = (async (): Promise<GitCwdRepoResolution> => {
    try {
      const stat = await fs.stat(resolved);
      if (!stat.isDirectory()) {
        return { kind: 'missing_dir' };
      }
    } catch {
      return { kind: 'missing_dir' };
    }
    return resolveGitCwdRepoDetail(
      resolved,
      ctx.execGit === undefined ? {} : { execGit: ctx.execGit },
    );
  })();
  ctx.gitCwdCache.set(resolved, promise);
  return promise;
}

/**
 * Resolves `owner/repo` attribution for one discovered transcript following the 4-tier hierarchy
 * and returns a specific skip diagnostic reason when attribution fails.
 */
export async function attributeTranscriptRepoDetailed(params: {
  readonly item: DiscoveredTranscriptFile;
  readonly explicitRepo?: string;
  readonly explicitSinglePath: boolean;
  readonly processCwd: string;
  readonly ctx: RepoResolverContext;
}): Promise<TranscriptRepoAttributionResult> {
  if (params.explicitRepo !== undefined) {
    return { repo: params.explicitRepo };
  }

  let sawNonGithubRemote = false;
  let sawLocalGitNoRemote = false;
  let sawDeletedWorkspace = false;
  let sawHomeDir = false;

  const noteGitCwdResolution = (resolution: GitCwdRepoResolution): void => {
    switch (resolution.kind) {
      case 'non_github_remote':
        sawNonGithubRemote = true;
        break;
      case 'local_git_no_remote':
        sawLocalGitNoRemote = true;
        break;
      case 'missing_dir':
        sawDeletedWorkspace = true;
        break;
      case 'github':
      case 'not_git_repo':
      default:
        break;
    }
  };

  if (params.item.repositoryUrl !== undefined) {
    const classifiedRemote = classifyGitRemoteUrl(params.item.repositoryUrl);
    if (classifiedRemote.kind === 'github') {
      return { repo: classifiedRemote.repo };
    }
    if (classifiedRemote.kind === 'non_github') {
      sawNonGithubRemote = true;
    }
  }

  const normalizedHome = path.resolve(params.ctx.homeDir);
  if (params.item.cwd !== undefined && params.item.cwd.trim().length > 0) {
    const resolvedCwd = path.resolve(params.item.cwd);
    if (resolvedCwd === normalizedHome) {
      sawHomeDir = true;
    } else {
      const fromGit = await resolveCachedGitCwdDetail(resolvedCwd, params.ctx);
      if (fromGit.kind === 'github') {
        return { repo: fromGit.repo };
      }
      noteGitCwdResolution(fromGit);
    }
    const fromCwdPattern = extractRepoFromPathPattern(params.item.cwd);
    if (fromCwdPattern !== null) {
      return { repo: fromCwdPattern };
    }
  }

  const fromFilePattern = extractRepoFromPathPattern(params.item.filePath);
  if (fromFilePattern !== null) {
    return { repo: fromFilePattern };
  }

  // Tier 4a: Stream-read only the first 64 KiB of the transcript to find exact slash-delimited
  // `cwd` fields or canonical `/src/github.com/<owner>/<repo>` paths BEFORE guessing from
  // lossy hyphen-encoded Claude project directory names (which collapse hyphens in owners).
  let headText = '';
  try {
    headText = await readFileHeadUtf8(params.item.filePath, HEAD_SCAN_BYTES);
  } catch {
    headText = '';
  }

  if (headText.length > 0) {
    const headScan = inferDominantRepoFromTranscriptHead(headText);
    for (const candidateCwd of headScan.extractedCwds) {
      const resolvedCandidate = path.resolve(candidateCwd);
      if (resolvedCandidate === normalizedHome) {
        sawHomeDir = true;
      } else {
        const fromGit = await resolveCachedGitCwdDetail(resolvedCandidate, params.ctx);
        if (fromGit.kind === 'github') {
          return { repo: fromGit.repo };
        }
        noteGitCwdResolution(fromGit);
      }
      const fromPattern = extractRepoFromPathPattern(candidateCwd);
      if (fromPattern !== null) {
        return { repo: fromPattern };
      }
    }
    if (headScan.repo !== null) {
      return { repo: headScan.repo };
    }
  }

  const fromClaudeEncoded = extractRepoFromClaudeEncodedDir(
    params.item.filePath,
    params.ctx.knownRepos,
  );
  if (fromClaudeEncoded !== null) {
    return { repo: fromClaudeEncoded };
  }

  const homeEncodedSegment = encodeClaudeProjectPathSegment(normalizedHome);
  const pathSegments = toPosixPath(params.item.filePath).toLowerCase().split('/');
  if (pathSegments.includes(homeEncodedSegment)) {
    sawHomeDir = true;
  }

  if (params.explicitSinglePath) {
    const fromProcessCwd = await resolveCachedGitCwdDetail(params.processCwd, params.ctx);
    if (fromProcessCwd.kind === 'github') {
      return { repo: fromProcessCwd.repo };
    }
    noteGitCwdResolution(fromProcessCwd);
  }

  if (sawNonGithubRemote) {
    return { repo: null, reason: 'non_github_remote' };
  }
  if (sawLocalGitNoRemote) {
    return { repo: null, reason: 'local_git_no_remote' };
  }
  if (sawDeletedWorkspace) {
    return { repo: null, reason: 'deleted_workspace' };
  }
  if (sawHomeDir) {
    return { repo: null, reason: 'home_dir_session' };
  }
  return { repo: null, reason: 'unresolvable_repo' };
}

/**
 * Resolves `owner/repo` attribution for one discovered transcript following the 4-tier hierarchy:
 * 1. Explicit `--repo` override
 * 2. Session `repositoryUrl` / existing Git `cwd` remote
 * 3. Deleted worktree / `github.com/<owner>/<repo>` path pattern & Claude encoded dir
 * 4. First ~64 KiB transcript scan (with `process.cwd()` fallback only for explicit single `--path`)
 */
export async function attributeTranscriptRepo(params: {
  readonly item: DiscoveredTranscriptFile;
  readonly explicitRepo?: string;
  readonly explicitSinglePath: boolean;
  readonly processCwd: string;
  readonly ctx: RepoResolverContext;
}): Promise<string | null> {
  const detailed = await attributeTranscriptRepoDetailed(params);
  return detailed.repo;
}

function mapHuihuaProviderToHarness(provider: string): TranscriptFormat | null {
  switch (provider) {
    case 'claude':
      return 'claude-code';
    case 'codex':
      return 'codex';
    case 'cursor':
      return 'cursor';
    case 'opencode':
      return 'opencode';
    case 'antigravity':
      return 'antigravity';
    default:
      return null;
  }
}

function inferMimeType(filePath: string): 'application/x-ndjson' | 'application/json' {
  return filePath.toLowerCase().endsWith('.json') ? 'application/json' : 'application/x-ndjson';
}

function isSupportedTextTranscriptFile(
  harness: TranscriptFormat,
  filePath: string,
  includeSubagents: boolean,
): boolean {
  const posix = toPosixPath(filePath);
  const base = path.posix.basename(posix);
  const lowerBase = base.toLowerCase();

  if (isSensitiveTranscriptPath(filePath)) {
    return false;
  }

  switch (harness) {
    case 'claude-code':
      if (!lowerBase.endsWith('.jsonl')) {
        return false;
      }
      if (!includeSubagents && CLAUDE_SUBAGENT_SEGMENT_RE.test(posix)) {
        return false;
      }
      return true;
    case 'codex':
      return lowerBase.endsWith('.jsonl');
    case 'antigravity':
      return ANTIGRAVITY_BRAIN_TRANSCRIPT_RE.test(posix);
    case 'cursor':
      return lowerBase.endsWith('.jsonl') && CURSOR_AGENT_TRANSCRIPTS_RE.test(posix);
    case 'gemini-cli':
      return GEMINI_SESSION_FILE_RE.test(base) && /(?:^|\/)chats\//i.test(posix);
    case 'opencode':
      return lowerBase.endsWith('.jsonl') || lowerBase.endsWith('.json');
    default:
      return false;
  }
}

async function walkDirectoryUnlimited(
  rootDir: string,
  onFile: (filePath: string) => void,
): Promise<void> {
  let entries: Dirent[];
  try {
    entries = await fs.readdir(rootDir, { withFileTypes: true });
  } catch {
    return;
  }
  const sorted = entries.toSorted((a, b): number => a.name.localeCompare(b.name));
  for (const entry of sorted) {
    if (entry.isSymbolicLink()) {
      continue;
    }
    const fullPath = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      await walkDirectoryUnlimited(fullPath, onFile);
    } else if (entry.isFile()) {
      onFile(fullPath);
    }
  }
}

function refToDiscoveredTranscript(
  ref: SessionRef,
  includeSubagents: boolean,
): DiscoveredTranscriptFile | null {
  const harness = mapHuihuaProviderToHarness(ref.provider);
  if (harness === null) {
    return null;
  }
  // Only stream text transcript formats (never binary SQLite databases or protobufs).
  if (ref.source.format !== 'jsonl' && ref.source.format !== 'opencode_files') {
    return null;
  }
  const filePath = path.resolve(ref.source.path);
  if (!isSupportedTextTranscriptFile(harness, filePath, includeSubagents)) {
    return null;
  }
  const rawCommit = ref.workspace?.commit?.trim().toLowerCase();
  const commitSha = rawCommit !== undefined && GIT_SHA_RE.test(rawCommit) ? rawCommit : undefined;

  return {
    filePath,
    harness,
    sessionId: buildDeterministicSessionId(harness, filePath, ref.id),
    mimeType: inferMimeType(filePath),
    ...(ref.workspace?.path === undefined ? {} : { cwd: ref.workspace.path }),
    ...(ref.workspace?.repository === undefined ? {} : { repositoryUrl: ref.workspace.repository }),
    ...(commitSha === undefined ? {} : { commitSha }),
  };
}

/**
 * Discovers ALL local session transcripts across all 6 harnesses (`antigravity`, `claude-code`,
 * `codex`, `cursor`, `opencode`, `gemini-cli`) with zero artificial file caps, combining
 * `huihua` header metadata with full recursive directory walking over `discoverDefaultHarnessDirectories`.
 */
export async function discoverAllLocalTranscripts(options: {
  readonly homeDir?: string;
  readonly platform?: NodeJS.Platform;
  readonly harnessFilter?: TranscriptFormat;
  readonly includeSubagents?: boolean;
} = {}): Promise<readonly DiscoveredTranscriptFile[]> {
  const homeDir = path.resolve(options.homeDir ?? os.homedir());
  const platform = options.platform ?? process.platform;
  const includeSubagents = options.includeSubagents ?? false;

  const byPath = new Map<string, DiscoveredTranscriptFile>();

  const huihuaProvidersToScan: string[] = [];
  if (options.harnessFilter === undefined || options.harnessFilter === 'claude-code') {
    huihuaProvidersToScan.push('claude');
  }
  if (options.harnessFilter === undefined || options.harnessFilter === 'codex') {
    huihuaProvidersToScan.push('codex');
  }
  if (options.harnessFilter === undefined || options.harnessFilter === 'cursor') {
    huihuaProvidersToScan.push('cursor');
  }
  if (options.harnessFilter === undefined || options.harnessFilter === 'opencode') {
    huihuaProvidersToScan.push('opencode');
  }

  // Run `huihua` header scan and all recursive harness directory walks concurrently,
  // then merge deterministically with `huihua` metadata taking priority.
  const huihuaScanPromise = (async (): Promise<readonly DiscoveredTranscriptFile[]> => {
    if (huihuaProvidersToScan.length === 0) {
      return [];
    }
    const registry = createSessionRegistry([
      claudeProvider,
      codexProvider,
      cursorProvider,
      opencodeProvider,
    ]);
    const scanResult = await registry.scan({
      homeDir,
      providers: huihuaProvidersToScan,
      headerBytes: 16_384,
    });
    const items: DiscoveredTranscriptFile[] = [];
    for (const ref of scanResult.refs) {
      const item = refToDiscoveredTranscript(ref, includeSubagents);
      if (item !== null) {
        items.push(item);
      }
    }
    return items;
  })();

  const dirWalksPromise = (async (): Promise<readonly (readonly DiscoveredTranscriptFile[])[]> => {
    const harnessDirs = await discoverDefaultHarnessDirectories(homeDir, platform);
    const matchingDirs = harnessDirs.filter(
      (entry): boolean =>
        options.harnessFilter === undefined || entry.harness === options.harnessFilter,
    );
    return Promise.all(
      matchingDirs.map(async (entry): Promise<readonly DiscoveredTranscriptFile[]> => {
        const walked: DiscoveredTranscriptFile[] = [];
        await walkDirectoryUnlimited(entry.dirPath, (foundPath): void => {
          const resolved = path.resolve(foundPath);
          if (!isSupportedTextTranscriptFile(entry.harness, resolved, includeSubagents)) {
            return;
          }
          walked.push({
            filePath: resolved,
            harness: entry.harness,
            sessionId: buildDeterministicSessionId(entry.harness, resolved),
            mimeType: inferMimeType(resolved),
          });
        });
        return walked;
      }),
    );
  })();

  const [huihuaItems, walkedByDir] = await Promise.all([huihuaScanPromise, dirWalksPromise]);

  for (const item of huihuaItems) {
    if (!byPath.has(item.filePath)) {
      byPath.set(item.filePath, item);
    }
  }
  for (const walkedItems of walkedByDir) {
    for (const item of walkedItems) {
      if (!byPath.has(item.filePath)) {
        byPath.set(item.filePath, item);
      }
    }
  }

  return [...byPath.values()].toSorted((a, b): number =>
    a.filePath.localeCompare(b.filePath),
  );
}

async function discoverExplicitSingleFile(
  filePath: string,
  explicitHarness: TranscriptFormat | undefined,
): Promise<DiscoveredTranscriptFile> {
  const resolved = path.resolve(filePath);
  if (isSensitiveTranscriptPath(resolved)) {
    throw new PermanentFactoryError(
      `Refusing to read or upload sensitive file path: ${resolved}`,
    );
  }
  let stat: Awaited<ReturnType<typeof fs.stat>>;
  try {
    stat = await fs.stat(resolved);
  } catch (err) {
    throw new PermanentFactoryError(`Transcript file not accessible: ${resolved}`, { cause: err });
  }
  if (!stat.isFile()) {
    throw new PermanentFactoryError(`Transcript path is not a regular file: ${resolved}`);
  }

  let harness = explicitHarness;
  if (harness === undefined) {
    const posix = toPosixPath(resolved);
    if (ANTIGRAVITY_BRAIN_TRANSCRIPT_RE.test(posix)) {
      harness = 'antigravity';
    } else if (CURSOR_AGENT_TRANSCRIPTS_RE.test(posix)) {
      harness = 'cursor';
    } else if (posix.includes('/.claude/')) {
      harness = 'claude-code';
    } else if (posix.includes('/.codex/')) {
      harness = 'codex';
    } else if (posix.includes('/.gemini/tmp/')) {
      harness = 'gemini-cli';
    } else if (posix.includes('/opencode/')) {
      harness = 'opencode';
    } else {
      const head = await readFileHeadUtf8(resolved, HEAD_SCAN_BYTES);
      harness = detectTranscriptFormat(head, resolved);
    }
  }

  return {
    filePath: resolved,
    harness,
    sessionId: buildDeterministicSessionId(harness, resolved),
    mimeType: inferMimeType(resolved),
  };
}

function extractToolStructuredContent(
  toolResult: Awaited<ReturnType<Client['callTool']>>,
): Record<string, unknown> {
  if ('isError' in toolResult && toolResult.isError === true) {
    const contentText =
      'content' in toolResult && Array.isArray(toolResult.content)
        ? toolResult.content
            .map((block): string =>
              typeof block === 'object' && block !== null && 'text' in block && typeof block.text === 'string'
                ? block.text
                : '',
            )
            .filter((part): boolean => part.length > 0)
            .join('\n')
        : 'MCP tool call returned an error';
    throw new PermanentFactoryError(contentText || 'MCP tool call returned an error');
  }

  if (
    'structuredContent' in toolResult &&
    typeof toolResult.structuredContent === 'object' &&
    toolResult.structuredContent !== null &&
    !Array.isArray(toolResult.structuredContent)
  ) {
    return z.record(z.string(), z.unknown()).parse(toolResult.structuredContent);
  }

  if ('content' in toolResult && Array.isArray(toolResult.content)) {
    for (const block of toolResult.content) {
      if (
        typeof block === 'object' &&
        block !== null &&
        'type' in block &&
        block.type === 'text' &&
        'text' in block &&
        typeof block.text === 'string'
      ) {
        try {
          const parsed: unknown = JSON.parse(block.text);
          if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
            return z.record(z.string(), z.unknown()).parse(parsed);
          }
        } catch {
          // Continue scanning text blocks.
        }
      }
    }
  }

  throw new PermanentFactoryError('MCP memory tool returned no structured content');
}

function defaultSleepMs(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error('Operation aborted'));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, Math.max(0, ms));
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(new Error('Operation aborted'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function runWithBoundedConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<readonly R[]> {
  const results = Array.from<R | undefined>({ length: items.length });
  let nextIndex = 0;
  const workerCount = Math.max(1, Math.min(concurrency, items.length));

  const runners: Promise<void>[] = [];
  for (let w = 0; w < workerCount; w += 1) {
    runners.push(
      (async (): Promise<void> => {
        while (true) {
          const currentIndex = nextIndex;
          nextIndex += 1;
          if (currentIndex >= items.length) {
            return;
          }
          const item = items[currentIndex];
          if (item === undefined) {
            return;
          }
          results[currentIndex] = await worker(item, currentIndex);
        }
      })(),
    );
  }

  await Promise.all(runners);
  return results.filter((entry): entry is R => entry !== undefined);
}

const tenantRepositoryRecordSchema = z.object({
  repo: z.string().min(1),
  enabled: z.boolean(),
});

const tenantRepositoriesResponseSchema = z.object({
  ok: z.literal(true),
  tenantId: z.string().min(1),
  repositories: z.array(tenantRepositoryRecordSchema),
});

const authMeTenantEntrySchema = z.object({
  tenantId: z.string().min(1),
  accountLogin: z.string().min(1).optional(),
  allowedRepos: z.array(z.string()).default([]),
});

const authMeResponseSchema = z.object({
  ok: z.literal(true),
  authenticated: z.boolean(),
  tenantId: z.string().min(1).nullable().optional(),
  allowedRepos: z.array(z.string()).default([]),
  tenants: z.array(authMeTenantEntrySchema).default([]),
});

function matchesAllowedRepoPattern(repoSlug: string, pattern: string): boolean {
  const normalizedPattern = pattern.trim().toLowerCase();
  if (normalizedPattern.length === 0) {
    return false;
  }
  if (normalizedPattern === '*') {
    return true;
  }
  if (normalizedPattern.endsWith('/*')) {
    const ownerPrefix = normalizedPattern.slice(0, -1);
    return repoSlug.startsWith(ownerPrefix);
  }
  return repoSlug === normalizedPattern;
}

function isRepoAllowedByScope(repoSlug: string, allowedPatterns: readonly string[]): boolean {
  if (allowedPatterns.length === 0) {
    return true;
  }
  return allowedPatterns.some((pattern): boolean => matchesAllowedRepoPattern(repoSlug, pattern));
}

/**
 * Validates `uploadTarget.url` returned by MCP upload actions:
 * requires same-origin with `serverUrl` by default, or an explicitly allowlisted HTTPS archive
 * origin validated against `ipaddr.js` non-unicast IP blocking (`isBlockedIpAddress`), with
 * `http://` restricted strictly to loopback dev servers. Fails closed with `PermanentFactoryError`.
 */
export function validateSignedUploadTargetUrl(
  rawUploadUrl: string,
  serverUrl: string,
  options?: ValidateUploadTargetUrlOptions,
): string {
  return validateDirectArchiveUploadUrl(rawUploadUrl, serverUrl, options);
}

/** Resolved per-repo tenant ownership map and org-boundary metadata from `/v1/auth/me`. */
export interface TenantRegisteredScope {
  readonly primaryTenantId?: string;
  readonly registeredRepos: ReadonlySet<string>;
  /** Authoritative owning `tenantId` for every enabled, scope-authorized repository slug. */
  readonly repoTenantBySlug: ReadonlyMap<string, string>;
  /** Registered repositories under the targeted tenant(s) with `enabled: false`. */
  readonly disabledRepos: ReadonlySet<string>;
  /** Owning `tenantId` for disabled repositories under the targeted tenant(s). */
  readonly disabledRepoTenantBySlug: ReadonlyMap<string, string>;
  /** GitHub owner/organization logins (`accountLogin`, lowercased) owned by targeted tenant(s). */
  readonly tenantOrgLogins: ReadonlySet<string>;
  /** Owning `tenantId` for each GitHub owner/organization login (`accountLogin`, lowercased). */
  readonly orgLoginTenantBySlug: ReadonlyMap<string, string>;
}

/**
 * Fetches authorized tenant scope and exact per-repo ownership mapping via
 * `GET /v1/auth/me` -> `GET /v1/tenants/:tenantId/repositories`, respecting per-tenant
 * `allowedRepos` scopes (including `owner/*` wildcards) and optional `--tenant <id>` targeting.
 * Fails closed on unauthenticated responses (`authenticated !== true`), unknown `--tenant`,
 * non-200 HTTP statuses, or invalid schemas.
 */
export async function fetchTenantRegisteredScope(params: {
  readonly serverUrl: string;
  readonly accessToken: string;
  readonly fetchFn: FetchLike;
  readonly tenantId?: string;
  readonly signal?: AbortSignal;
}): Promise<TenantRegisteredScope> {
  const baseUrl = normalizeFactoryServerUrl(params.serverUrl);
  const headers: Record<string, string> = {
    Authorization: `Bearer ${params.accessToken}`,
    accept: 'application/json',
  };
  const timeoutSignal = AbortSignal.timeout(DEFAULT_REPO_FETCH_TIMEOUT_MS);
  const requestSignal =
    params.signal === undefined
      ? timeoutSignal
      : AbortSignal.any([params.signal, timeoutSignal]);

  const meRes = await params.fetchFn(`${baseUrl}/v1/auth/me`, {
    method: 'GET',
    headers: withCliTraceparent(headers),
    redirect: 'error',
    signal: requestSignal,
  });
  if (!meRes.ok) {
    await meRes.body?.cancel();
    throw new PermanentFactoryError(
      `Failed to resolve authenticated tenant from GET /v1/auth/me (HTTP ${meRes.status}). Run 'bmf login' to authenticate.`,
    );
  }

  let meBody: unknown;
  try {
    meBody = await meRes.json();
  } catch (err) {
    throw new PermanentFactoryError(
      'Invalid JSON response from GET /v1/auth/me while resolving registered repositories',
      { cause: err },
    );
  }
  const parsedMe = authMeResponseSchema.safeParse(meBody);
  if (!parsedMe.success) {
    throw new PermanentFactoryError(
      `Invalid schema from GET /v1/auth/me: ${parsedMe.error.issues.map((i) => i.message).join('; ')}`,
    );
  }
  if (!parsedMe.data.authenticated) {
    throw new PermanentFactoryError(
      "Authentication rejected by GET /v1/auth/me (authenticated: false). Run 'bmf login' to re-authenticate.",
    );
  }

  interface AuthorizedTenantTarget {
    readonly tenantId: string;
    readonly accountLogin?: string;
    readonly allowedRepos: readonly string[];
  }

  const tenantTargetsById = new Map<string, AuthorizedTenantTarget>();
  for (const entry of parsedMe.data.tenants) {
    tenantTargetsById.set(entry.tenantId, {
      tenantId: entry.tenantId,
      ...(entry.accountLogin === undefined ? {} : { accountLogin: entry.accountLogin }),
      allowedRepos: entry.allowedRepos,
    });
  }
  if (
    parsedMe.data.tenantId !== undefined &&
    parsedMe.data.tenantId !== null &&
    !tenantTargetsById.has(parsedMe.data.tenantId)
  ) {
    tenantTargetsById.set(parsedMe.data.tenantId, {
      tenantId: parsedMe.data.tenantId,
      allowedRepos: parsedMe.data.allowedRepos,
    });
  }

  let selectedTargets: readonly AuthorizedTenantTarget[] = [...tenantTargetsById.values()];
  let selectedTenantId: string | undefined;
  if (params.tenantId !== undefined) {
    const normalizedRequested = params.tenantId.trim();
    const matched = selectedTargets.find(
      (target) =>
        target.tenantId === normalizedRequested ||
        target.tenantId.toLowerCase() === normalizedRequested.toLowerCase(),
    );
    if (matched === undefined) {
      const available = selectedTargets.map((target) => target.tenantId).join(', ');
      throw new PermanentFactoryError(
        available.length > 0
          ? `Tenant '${normalizedRequested}' is not in your authorized tenants (${available})`
          : `Tenant '${normalizedRequested}' is not authorized for the current account`,
      );
    }
    selectedTargets = [matched];
    selectedTenantId = matched.tenantId;
  }

  const registered = new Set<string>();
  const repoTenantBySlug = new Map<string, string>();
  const disabledRepos = new Set<string>();
  const disabledRepoTenantBySlug = new Map<string, string>();
  const tenantOrgLogins = new Set<string>();
  const orgLoginTenantBySlug = new Map<string, string>();

  for (const target of selectedTargets) {
    const { tenantId, accountLogin, allowedRepos: tenantAllowedRepos } = target;
    if (accountLogin !== undefined && accountLogin.trim().length > 0) {
      const normalizedLogin = accountLogin.trim().toLowerCase();
      tenantOrgLogins.add(normalizedLogin);
      if (!orgLoginTenantBySlug.has(normalizedLogin)) {
        orgLoginTenantBySlug.set(normalizedLogin, tenantId);
      }
    }

    const repoRes = await params.fetchFn(
      `${baseUrl}/v1/tenants/${encodeURIComponent(tenantId)}/repositories`,
      {
        method: 'GET',
        headers: withCliTraceparent(headers),
        redirect: 'error',
        signal: requestSignal,
      },
    );
    if (!repoRes.ok) {
      await repoRes.body?.cancel();
      throw new PermanentFactoryError(
        `Failed to fetch registered repositories for tenant '${tenantId}' (HTTP ${repoRes.status}). Verify tenant permissions or run 'bmf login'.`,
      );
    }

    let repoBody: unknown;
    try {
      repoBody = await repoRes.json();
    } catch (err) {
      throw new PermanentFactoryError(
        `Invalid JSON response from GET /v1/tenants/${tenantId}/repositories`,
        { cause: err },
      );
    }
    const parsedRepos = tenantRepositoriesResponseSchema.safeParse(repoBody);
    if (!parsedRepos.success) {
      throw new PermanentFactoryError(
        `Invalid schema from GET /v1/tenants/${tenantId}/repositories: ${parsedRepos.error.issues.map((i) => i.message).join('; ')}`,
      );
    }

    for (const record of parsedRepos.data.repositories) {
      const slugParsed = repoSlugSchema.safeParse(record.repo.trim().toLowerCase());
      if (!slugParsed.success) {
        continue;
      }
      const slug = slugParsed.data;
      if (accountLogin === undefined) {
        const inferredOwner = slug.split('/')[0];
        if (inferredOwner !== undefined && inferredOwner.length > 0) {
          tenantOrgLogins.add(inferredOwner);
          if (!orgLoginTenantBySlug.has(inferredOwner)) {
            orgLoginTenantBySlug.set(inferredOwner, tenantId);
          }
        }
      }
      if (!record.enabled) {
        disabledRepos.add(slug);
        if (!disabledRepoTenantBySlug.has(slug)) {
          disabledRepoTenantBySlug.set(slug, tenantId);
        }
        continue;
      }
      if (!isRepoAllowedByScope(slug, tenantAllowedRepos)) {
        continue;
      }
      registered.add(slug);
      repoTenantBySlug.set(slug, tenantId);
    }
  }

  const primaryTenantId =
    selectedTenantId ??
    parsedMe.data.tenantId ??
    selectedTargets[0]?.tenantId ??
    undefined;

  return {
    ...(primaryTenantId === undefined ? {} : { primaryTenantId }),
    registeredRepos: registered,
    repoTenantBySlug,
    disabledRepos,
    disabledRepoTenantBySlug,
    tenantOrgLogins,
    orgLoginTenantBySlug,
  };
}

/** Fetches the authenticated tenant's enabled registered repository slugs. */
export async function fetchTenantRegisteredRepositories(params: {
  readonly serverUrl: string;
  readonly accessToken: string;
  readonly fetchFn: FetchLike;
  readonly tenantId?: string;
  readonly signal?: AbortSignal;
}): Promise<ReadonlySet<string>> {
  const scope = await fetchTenantRegisteredScope(params);
  return scope.registeredRepos;
}

/**
 * Partitions ingest candidates by BOTH item count and raw on-disk byte budget BEFORE staging
 * files into memory (always emits at least 1 item per chunk so oversized single files progress).
 */
export function partitionIngestItemsByRawBytes<T extends { readonly rawSizeBytes: number }>(
  items: readonly T[],
  maxItems: number,
  maxRawBytes: number = DEFAULT_MAX_STAGING_BATCH_RAW_BYTES,
): readonly (readonly T[])[] {
  const safeMaxItems = Math.max(1, Math.trunc(maxItems));
  const safeMaxBytes = Math.max(1, Math.trunc(maxRawBytes));
  const batches: T[][] = [];
  let current: T[] = [];
  let currentBytes = 0;

  for (const item of items) {
    if (
      current.length > 0 &&
      (current.length >= safeMaxItems || currentBytes + item.rawSizeBytes > safeMaxBytes)
    ) {
      batches.push(current);
      current = [];
      currentBytes = 0;
    }
    current.push(item);
    currentBytes += item.rawSizeBytes;
    if (current.length >= safeMaxItems || currentBytes >= safeMaxBytes) {
      batches.push(current);
      current = [];
      currentBytes = 0;
    }
  }
  if (current.length > 0) {
    batches.push(current);
  }
  return batches;
}

interface RedactedTranscriptStageResult {
  readonly sha256: string;
  readonly sizeBytes: number;
  readonly compressedSizeBytes?: number;
  readonly tempFilePath?: string;
  readonly redactedText?: string;
  readonly redactedByEdge: true;
}

/**
 * Streams a local transcript file through `stripBase64Images` + `@betterleaks/sdk` streaming
 * `redactLines()` locally on the client BEFORE computing the canonical uncompressed `sha256`
 * and BEFORE any bytes leave the machine. When `persistTempFile` is `true`, simultaneously
 * compresses the redacted UTF-8 stream with gzip (level 6) into a mode-`0600` temp file so
 * legacy server-PUT uploads use ~5-10x less bandwidth with an exact `Content-Length` header.
 */
export async function stageClientRedactedTranscript(
  sourceFilePath: string,
  options: {
    readonly persistTempFile: boolean;
    readonly collectText?: boolean;
    readonly signal?: AbortSignal;
  },
): Promise<RedactedTranscriptStageResult> {
  return withCliChildSpan(
    'bmf.ingest.redact',
    undefined,
    async (): Promise<RedactedTranscriptStageResult> => {
      options.signal?.throwIfAborted();
      const hash = crypto.createHash('sha256');
      let sizeBytes = 0;
      let tempFilePath: string | undefined;
      let gzipStream: zlib.Gzip | undefined;
      let writeStream: fsSync.WriteStream | undefined;
      let writeDone: Promise<void> | undefined;
      const collectedParts: string[] = [];

      if (options.persistTempFile) {
        tempFilePath = path.join(
          os.tmpdir(),
          `factory-redacted-${process.pid}-${crypto.randomBytes(8).toString('hex')}.tmp.gz`,
        );
        gzipStream = zlib.createGzip({ level: 6 });
        writeStream = fsSync.createWriteStream(tempFilePath, { flags: 'wx', mode: 0o600 });
        writeDone = finished(writeStream);
        void writeDone.catch((): void => undefined);
        gzipStream.pipe(writeStream);
        gzipStream.on('error', (err): void => {
          writeStream?.destroy(err);
        });
      }

      const fileStream = fsSync.createReadStream(sourceFilePath);
      const onAbort = (): void => {
        fileStream.on('error', (): void => undefined);
        fileStream.destroy();
      };
      options.signal?.addEventListener('abort', onAbort, { once: true });
      try {
        for await (const redactedLine of redactLinesStream(fileStream, {
          stripImages: true,
          ...(options.signal === undefined ? {} : { signal: options.signal }),
        })) {
          options.signal?.throwIfAborted();
          const chunkBuf = Buffer.from(redactedLine, 'utf8');
          hash.update(chunkBuf);
          sizeBytes += chunkBuf.length;
          if (options.collectText === true) {
            collectedParts.push(redactedLine);
          }
          if (gzipStream !== undefined) {
            if (!gzipStream.write(chunkBuf)) {
              await once(gzipStream, 'drain');
            }
          }
        }
        const activeEngine = getLastRedactionEngine();
        if (activeEngine !== undefined) {
          recordIngestRedactionEngine(activeEngine);
        }
        recordIngestBytesMetric(sizeBytes);
        if (gzipStream !== undefined && writeDone !== undefined && tempFilePath !== undefined) {
          gzipStream.end();
          await writeDone;
          await fs.chmod(tempFilePath, 0o600);
          const stat = await fs.stat(tempFilePath);
          return {
            sha256: hash.digest('hex'),
            sizeBytes,
            compressedSizeBytes: stat.size,
            tempFilePath,
            ...(options.collectText === true ? { redactedText: collectedParts.join('') } : {}),
            redactedByEdge: true,
          };
        }
        return {
          sha256: hash.digest('hex'),
          sizeBytes,
          ...(options.collectText === true ? { redactedText: collectedParts.join('') } : {}),
          redactedByEdge: true,
        };
      } catch (err) {
        fileStream.destroy();
        gzipStream?.destroy();
        writeStream?.destroy();
        if (writeDone !== undefined) {
          await writeDone.catch((): void => undefined);
        }
        if (tempFilePath !== undefined) {
          await fs.unlink(tempFilePath).catch((): void => undefined);
        }
        throw err;
      } finally {
        options.signal?.removeEventListener('abort', onAbort);
      }
    },
  );
}

interface PreparedUploadItem {
  readonly discovered: DiscoveredTranscriptFile;
  readonly repo: string;
  readonly sizeBytes: number;
  readonly compressedSizeBytes: number;
  readonly sha256: string;
  readonly redactedFilePath: string;
}

const MAX_HTTP_429_RETRIES = 4;

/** Parses `Retry-After` seconds (clamped to `[250ms, 60s]`) or computes bounded exponential backoff. */
export function parseRetryAfterMs(response: Response, attempt: number): number {
  const raw = response.headers.get('retry-after')?.trim();
  if (raw !== undefined && raw.length > 0 && /^\d+(?:\.\d+)?$/.test(raw)) {
    const seconds = Number(raw);
    if (Number.isFinite(seconds) && seconds >= 0) {
      return Math.min(60_000, Math.max(250, Math.round(seconds * 1_000)));
    }
  }
  return Math.min(60_000, 500 * 2 ** Math.max(0, attempt));
}

function buildSkippedByReason(items: readonly IngestFileItemResult[]): Record<string, number> {
  const skippedByReason: Record<string, number> = {};
  for (const entry of items) {
    if (entry.status === 'skipped') {
      const reason = entry.reason ?? 'skipped';
      skippedByReason[reason] = (skippedByReason[reason] ?? 0) + 1;
    }
  }
  return skippedByReason;
}

function buildIngestPreview(params: {
  readonly serverUrl?: string;
  readonly discovered: number;
  readonly preflightResults: readonly IngestFileItemResult[];
  readonly eligibleItems: readonly {
    readonly discovered: DiscoveredTranscriptFile;
    readonly displayRepo?: string;
    readonly ledgerRepoKey: string;
    readonly rawSizeBytes: number;
  }[];
  readonly ledger: IngestLedgerFile;
  readonly force: boolean;
}): FactoryIngestPreview {
  let eligibleRawBytes = 0;
  let previouslySyncedCount = 0;
  const repoMap = new Map<string, { count: number; rawBytes: number; previouslySyncedCount: number }>();

  for (const item of params.eligibleItems) {
    eligibleRawBytes += item.rawSizeBytes;
    const ledgerEntry = params.ledger.entries[item.discovered.sessionId];
    const isPreviouslySynced =
      !params.force && ledgerEntry !== undefined && ledgerEntry.repo === item.ledgerRepoKey;
    if (isPreviouslySynced) {
      previouslySyncedCount += 1;
    }
    const bucketLabel = item.displayRepo ?? '(home-dir)';
    const current = repoMap.get(bucketLabel) ?? { count: 0, rawBytes: 0, previouslySyncedCount: 0 };
    current.count += 1;
    current.rawBytes += item.rawSizeBytes;
    if (isPreviouslySynced) {
      current.previouslySyncedCount += 1;
    }
    repoMap.set(bucketLabel, current);
  }

  let skippedCount = 0;
  let failedCount = 0;
  const unregisteredOrgRepoSet = new Set<string>();
  const externalRepoSet = new Set<string>();
  for (const entry of params.preflightResults) {
    if (entry.status === 'skipped') {
      skippedCount += 1;
      if (entry.reason === 'unregistered_org_repo' && entry.repo !== undefined) {
        unregisteredOrgRepoSet.add(entry.repo);
      } else if (entry.reason === 'external_repo' && entry.repo !== undefined) {
        externalRepoSet.add(entry.repo);
      }
    } else if (entry.status === 'failed') {
      failedCount += 1;
    }
  }

  const unregisteredOrgRepos = [...unregisteredOrgRepoSet].toSorted();
  const byRepo: FactoryIngestPreviewRepoSummary[] = [...repoMap.entries()]
    .toSorted((a, b): number => b[1].count - a[1].count || a[0].localeCompare(b[0]))
    .map(([repo, info]): FactoryIngestPreviewRepoSummary => ({
      repo,
      count: info.count,
      rawBytes: info.rawBytes,
      previouslySyncedCount: info.previouslySyncedCount,
    }));

  return {
    ...(params.serverUrl === undefined ? {} : { serverUrl: params.serverUrl }),
    discovered: params.discovered,
    eligibleCount: params.eligibleItems.length,
    eligibleRawBytes,
    previouslySyncedCount,
    estimatedNewCount: Math.max(0, params.eligibleItems.length - previouslySyncedCount),
    skippedCount,
    failedCount,
    skippedByReason: buildSkippedByReason(params.preflightResults),
    byRepo,
    ...(unregisteredOrgRepos.length === 0 ? {} : { unregisteredOrgRepos }),
    ...(externalRepoSet.size === 0 ? {} : { externalRepoCount: externalRepoSet.size }),
  };
}

interface PendingBatchPollItem {
  readonly prepared: PreparedUploadItem;
  readonly requestState: string;
}

type PutUploadOutcome =
  | { readonly kind: 'done'; readonly result: IngestFileItemResult }
  | { readonly kind: 'poll'; readonly pending: PendingBatchPollItem };

async function putEncryptedTranscript(params: {
  readonly serverUrl: string;
  readonly item: PreparedUploadItem;
  readonly uploadTarget: z.infer<typeof uploadTargetSchema>;
  readonly encryptionKey: z.infer<typeof uploadEncryptionPublicJwkSchema>;
  readonly uploadId: string;
  readonly requestState: string;
  readonly wait: boolean;
  readonly fetchFn: FetchLike;
  readonly sleepMs: (ms: number, signal?: AbortSignal) => Promise<void>;
  readonly signal?: AbortSignal;
}): Promise<PutUploadOutcome> {
  const { sha256, redactedFilePath } = params.item;
  const resolvedUploadUrl = validateSignedUploadTargetUrl(params.uploadTarget.url, params.serverUrl);
  const tenantId = params.uploadTarget.headers['X-Factory-Tenant-Id'] ?? '';

  let jweBytes: Buffer;
  try {
    const gzippedBuf = await fs.readFile(redactedFilePath);
    const jwe = await encryptUploadPayloadJwe({
      payload: gzippedBuf,
      publicJwk: params.encryptionKey,
      uploadId: params.uploadId,
      tenantId,
      contentSha256: sha256,
      contentType: UPLOAD_JWE_CTY_NDJSON_GZIP,
    });
    jweBytes = Buffer.from(jwe, 'utf8');
  } finally {
    await fs.unlink(redactedFilePath).catch((): void => undefined);
  }

  const jweHeaders: Record<string, string> = {
    ...params.uploadTarget.headers,
    'Content-Type': UPLOAD_JWE_WIRE_CONTENT_TYPE,
    'Content-Length': String(jweBytes.length),
  };

  let putResponse: Response | undefined;
  for (let attempt = 0; attempt <= MAX_HTTP_429_RETRIES; attempt += 1) {
    const attemptTimeoutSignal = AbortSignal.timeout(DEFAULT_PRESIGNED_PUT_TIMEOUT_MS);
    const attemptSignal =
      params.signal === undefined
        ? attemptTimeoutSignal
        : AbortSignal.any([params.signal, attemptTimeoutSignal]);
    putResponse = await params.fetchFn(resolvedUploadUrl, {
      method: 'PUT',
      headers: jweHeaders,
      body: jweBytes,
      redirect: 'error',
      signal: attemptSignal,
    });
    if (putResponse.status !== 429 || attempt === MAX_HTTP_429_RETRIES) {
      break;
    }
    const waitMs = parseRetryAfterMs(putResponse, attempt);
    await putResponse.body?.cancel();
    await params.sleepMs(waitMs, params.signal);
  }

  if (putResponse === undefined || !putResponse.ok) {
    const errText = putResponse === undefined ? '' : await putResponse.text().catch((): string => '');
    const uploadSig = params.uploadTarget.headers['X-Factory-Upload-Signature'];
    const rawSummary = errText.slice(0, 300);
    const safeSummary =
      uploadSig !== undefined && uploadSig.length > 0
        ? rawSummary.replaceAll(uploadSig, '<redacted>')
        : rawSummary;
    const statusLabel = putResponse === undefined ? 'no response' : `HTTP ${putResponse.status}`;
    return {
      kind: 'done',
      result: {
        filePath: params.item.discovered.filePath,
        harness: params.item.discovered.harness,
        sessionId: params.item.discovered.sessionId,
        repo: params.item.repo,
        sizeBytes: params.item.sizeBytes,
        sha256: params.item.sha256,
        status: 'failed',
        error: `Signed transcript PUT failed (${statusLabel}): ${safeSummary || 'upload rejected'}`,
      },
    };
  }

  if (putResponse.status === 200) {
    let rawJson: unknown;
    try {
      rawJson = await putResponse.json();
    } catch {
      rawJson = undefined;
    }
    const parsedPut = putIngestResponseSchema.safeParse(rawJson);
    if (parsedPut.success) {
      const receipt = parsedPut.data;
      return {
        kind: 'done',
        result: {
          filePath: params.item.discovered.filePath,
          harness: params.item.discovered.harness,
          sessionId: params.item.discovered.sessionId,
          repo: params.item.repo,
          sizeBytes: params.item.sizeBytes,
          sha256: params.item.sha256,
          status: receipt.ingested ? 'ingested' : 'skipped',
          ...(receipt.skippedReason === undefined ? {} : { reason: receipt.skippedReason }),
          ...(receipt.temporalWorkflowId === undefined
            ? {}
            : { temporalWorkflowId: receipt.temporalWorkflowId }),
          ...(receipt.conversationId === undefined
            ? {}
            : { conversationId: receipt.conversationId }),
          ...(receipt.turnsIngested === undefined ? {} : { turnsIngested: receipt.turnsIngested }),
          ...(receipt.factsWritten === undefined ? {} : { factsWritten: receipt.factsWritten }),
          ...(receipt.edgesWritten === undefined ? {} : { edgesWritten: receipt.edgesWritten }),
          ...(receipt.redacted === undefined ? {} : { redacted: receipt.redacted }),
        },
      };
    }
  } else {
    await putResponse.body?.cancel();
  }

  if (!params.wait) {
    return {
      kind: 'done',
      result: {
        filePath: params.item.discovered.filePath,
        harness: params.item.discovered.harness,
        sessionId: params.item.discovered.sessionId,
        repo: params.item.repo,
        sizeBytes: params.item.sizeBytes,
        sha256: params.item.sha256,
        status: 'processing',
      },
    };
  }

  return {
    kind: 'poll',
    pending: {
      prepared: params.item,
      requestState: params.requestState,
    },
  };
}

function buildMcpAuthHeaders(
  token: string,
  targetTenantId: string | undefined,
  baseHeaders?: ConstructorParameters<typeof Headers>[0],
): Headers {
  const headers = new Headers(baseHeaders);
  headers.set('Authorization', `Bearer ${token}`);
  if (
    targetTenantId !== undefined &&
    targetTenantId.length > 0 &&
    !headers.has('X-Factory-Tenant-Id')
  ) {
    headers.set('X-Factory-Tenant-Id', targetTenantId);
  }
  return applyCliTraceparentHeader(headers);
}

function buildItemResultFromFinalize(
  item: PreparedUploadItem,
  receipt: z.infer<typeof finalizeReceiptSchema>,
): IngestFileItemResult {
  return {
    filePath: item.discovered.filePath,
    harness: item.discovered.harness,
    sessionId: item.discovered.sessionId,
    repo: item.repo,
    sizeBytes: item.sizeBytes,
    sha256: item.sha256,
    status: receipt.status,
    ...(receipt.skippedReason === undefined ? {} : { reason: receipt.skippedReason }),
    ...(receipt.error === undefined ? {} : { error: receipt.error }),
    ...(receipt.temporalWorkflowId === undefined
      ? {}
      : { temporalWorkflowId: receipt.temporalWorkflowId }),
    ...(receipt.conversationId === undefined ? {} : { conversationId: receipt.conversationId }),
    ...(receipt.turnsIngested === undefined ? {} : { turnsIngested: receipt.turnsIngested }),
    ...(receipt.factsWritten === undefined ? {} : { factsWritten: receipt.factsWritten }),
    ...(receipt.edgesWritten === undefined ? {} : { edgesWritten: receipt.edgesWritten }),
    ...(receipt.redacted === undefined ? {} : { redacted: receipt.redacted }),
  };
}

/**
 * Discovers, attributes, deduplicates, and uploads local coding-agent transcripts to
 * Badmachines Factory over the official MCP SDK Streamable HTTP client + signed streaming PUT.
 */
export async function runFactoryIngest(
  options: FactoryIngestOptions = {},
): Promise<FactoryIngestReport> {
  const env = options.env ?? process.env;
  const homeDir = path.resolve(options.homeDir ?? os.homedir());
  const platform = options.platform ?? process.platform;
  const fetchFn: FetchLike = options.fetchFn ?? fetch;
  const nowMs = options.nowMs ?? ((): number => Date.now());
  const sleepMs = options.sleepMs ?? defaultSleepMs;
  const dryRun = options.dryRun ?? false;
  const force = options.force ?? false;
  const wait = options.wait ?? false;
  const isAborted = (): boolean => options.signal?.aborted === true;
  const includeOrgRepos = options.includeOrgRepos ?? false;
  const includeHomeSessions = options.includeHomeSessions ?? false;
  const archiveMode = options.archiveMode ?? 'parquet';
  if (archiveMode === 'jwe_legacy' && (includeOrgRepos || includeHomeSessions)) {
    throw new PermanentFactoryError(
      "'--include-org-repos' and '--include-home-sessions' require direct R2 Parquet mode ('--archive-mode parquet')",
    );
  }
  const concurrency = Math.max(
    1,
    Math.min(16, Math.trunc(options.concurrency ?? DEFAULT_INGEST_CONCURRENCY)),
  );
  const batchSize = Math.max(
    1,
    Math.min(MAX_INGEST_FILES_BATCH_SIZE, Math.trunc(options.batchSize ?? DEFAULT_INGEST_BATCH_SIZE)),
  );
  const processCwd = options.cwd ?? process.cwd();

  let explicitTenant: string | undefined;
  if (options.tenant !== undefined) {
    const parsedTenant = tenantIdSchema.safeParse(options.tenant.trim());
    if (!parsedTenant.success) {
      throw new PermanentFactoryError(
        `Invalid '--tenant' value '${options.tenant}': expected a valid Factory tenant ID`,
      );
    }
    explicitTenant = parsedTenant.data;
  }

  let explicitRepo: string | undefined;
  if (options.repo !== undefined) {
    const parsedRepo = repoSlugSchema.safeParse(options.repo.trim().toLowerCase());
    if (!parsedRepo.success) {
      throw new PermanentFactoryError(
        `Invalid '--repo' value '${options.repo}': expected 'owner/repo'`,
      );
    }
    explicitRepo = parsedRepo.data;
  }

  let orgFilter: string | undefined;
  if (options.org !== undefined) {
    const normalizedOrg = options.org.trim().toLowerCase();
    if (!SAFE_ORG_RE.test(normalizedOrg)) {
      throw new PermanentFactoryError(
        `Invalid '--org' value '${options.org}': expected GitHub owner/organization name`,
      );
    }
    orgFilter = normalizedOrg;
  }

  let serverUrl: string | undefined;
  let accessToken: string | undefined;
  if (!dryRun) {
    if (options.accessTokenOverride !== undefined && options.serverUrl !== undefined) {
      serverUrl = normalizeFactoryServerUrl(options.serverUrl);
      accessToken = options.accessTokenOverride;
    } else {
      const validAuth = await ensureValidFactoryAuth({
        ...(options.serverUrl === undefined ? {} : { serverUrl: options.serverUrl }),
        env,
        homeDir,
        platform,
        fetchFn,
        nowMs,
      });
      serverUrl = normalizeFactoryServerUrl(validAuth.auth.serverUrl);
      accessToken = validAuth.auth.accessToken;
    }
  } else if (options.serverUrl !== undefined) {
    serverUrl = normalizeFactoryServerUrl(options.serverUrl);
    if (options.accessTokenOverride !== undefined) {
      accessToken = options.accessTokenOverride;
    } else {
      const stored = await loadFactoryAuthState({ env, homeDir }).catch((): null => null);
      if (stored !== null && normalizeFactoryServerUrl(stored.serverUrl) === serverUrl) {
        const valid = await ensureValidFactoryAuth({
          serverUrl,
          env,
          homeDir,
          platform,
          fetchFn,
          nowMs,
        });
        accessToken = valid.auth.accessToken;
      }
    }
  } else {
    const stored = await loadFactoryAuthState({ env, homeDir }).catch((): null => null);
    if (stored !== null) {
      const valid = await ensureValidFactoryAuth({
        env,
        homeDir,
        platform,
        fetchFn,
        nowMs,
      });
      serverUrl = normalizeFactoryServerUrl(valid.auth.serverUrl);
      accessToken = valid.auth.accessToken;
    }
  }

  let tenantScope: TenantRegisteredScope | undefined;
  if (serverUrl !== undefined && accessToken !== undefined) {
    options.onProgress?.({ stage: 'filtering_repos', serverUrl });
    tenantScope = await fetchTenantRegisteredScope({
      serverUrl,
      accessToken,
      fetchFn,
      ...(explicitTenant === undefined ? {} : { tenantId: explicitTenant }),
      ...(options.signal === undefined ? {} : { signal: options.signal }),
    });
    options.onProgress?.({
      stage: 'repos_resolved',
      registeredCount: tenantScope.registeredRepos.size,
    });
  }

  options.onProgress?.({ stage: 'discovering' });
  const discoveredFiles: readonly DiscoveredTranscriptFile[] = await withCliChildSpan(
    'bmf.ingest.discover',
    undefined,
    async (): Promise<readonly DiscoveredTranscriptFile[]> =>
      options.filePath !== undefined
        ? [await discoverExplicitSingleFile(options.filePath, options.harness)]
        : discoverAllLocalTranscripts({
            homeDir,
            platform,
            ...(options.harness === undefined ? {} : { harnessFilter: options.harness }),
            includeSubagents: options.includeSubagents ?? false,
          }),
  );
  recordIngestFilesMetric('discovered', discoveredFiles.length);
  if (isAborted()) {
    return {
      ok: false,
      cancelled: true,
      ...(serverUrl === undefined ? {} : { serverUrl }),
      dryRun,
      force,
      discovered: discoveredFiles.length,
      counts: { ingested: 0, processing: 0, unchanged: 0, skipped: 0, failed: 0, dryRun: 0 },
      skippedByReason: {},
      totals: {
        turnsIngested: 0,
        factsWritten: 0,
        edgesWritten: 0,
        chunksPendingEmbedding: 0,
        packsEmbeddingsDeferred: 0,
      },
      temporalWorkflowIds: [],
      items: [],
    };
  }
  options.onProgress?.({ stage: 'discovered', total: discoveredFiles.length });

  const ledger = await loadIngestLedger(env, homeDir);
  const knownRepos = await listKnownGithubRepos(homeDir);
  const repoCtx: RepoResolverContext = {
    homeDir,
    knownRepos,
    gitCwdCache: new Map<string, Promise<GitCwdRepoResolution>>(),
    ...(options.execGit === undefined ? {} : { execGit: options.execGit }),
  };

  const preflightResults: IngestFileItemResult[] = [];
  const eligibleItems: Array<{
    readonly discovered: DiscoveredTranscriptFile;
    /** Registered `owner/repo` for repo-scoped uploads; `undefined` for tenant-scoped packs. */
    readonly uploadRepo?: string;
    /** Repo label shown in reports & previews (`undefined` for home-dir sessions). */
    readonly displayRepo?: string;
    /** Original attributed org repo preserved in Parquet metadata for unregistered org repos. */
    readonly attributedRepo?: string;
    readonly tenantScopeKind?: 'unregistered_org_repo' | 'home_dir_session';
    /** Stable key stored in `ingest-state.json` for deduplication & upgrade-on-registration. */
    readonly ledgerRepoKey: string;
    readonly tenantId?: string;
    readonly rawSizeBytes: number;
    readonly mtimeMs: number;
  }> = [];

  // Phase 1: fast metadata-only attribution & repo-allowlist filtering (zero redaction work, zero /tmp files).
  for (const item of discoveredFiles) {
    if (isAborted()) {
      break;
    }
    if (isSensitiveTranscriptPath(item.filePath)) {
      preflightResults.push({
        filePath: item.filePath,
        harness: item.harness,
        sessionId: item.sessionId,
        status: 'skipped',
        reason: 'sensitive_path',
      });
      continue;
    }

    let rawSizeBytes: number;
    let mtimeMs: number;
    try {
      const stat = await fs.stat(item.filePath);
      rawSizeBytes = stat.size;
      mtimeMs = Math.trunc(stat.mtimeMs);
    } catch (err) {
      preflightResults.push({
        filePath: item.filePath,
        harness: item.harness,
        sessionId: item.sessionId,
        status: 'failed',
        error: err instanceof Error ? err.message : String(err),
      });
      continue;
    }

    if (rawSizeBytes === 0) {
      preflightResults.push({
        filePath: item.filePath,
        harness: item.harness,
        sessionId: item.sessionId,
        sizeBytes: 0,
        status: 'skipped',
        reason: 'empty_file',
      });
      continue;
    }

    const attribution = await attributeTranscriptRepoDetailed({
      item,
      ...(options.filePath !== undefined && explicitRepo !== undefined ? { explicitRepo } : {}),
      explicitSinglePath: options.filePath !== undefined,
      processCwd,
      ctx: repoCtx,
    });

    if (attribution.repo === null) {
      if (attribution.reason === 'home_dir_session' && includeHomeSessions) {
        if (explicitRepo !== undefined && options.filePath === undefined) {
          preflightResults.push({
            filePath: item.filePath,
            harness: item.harness,
            sessionId: item.sessionId,
            sizeBytes: rawSizeBytes,
            status: 'skipped',
            reason: 'repo_filtered',
          });
          continue;
        }
        if (orgFilter !== undefined) {
          preflightResults.push({
            filePath: item.filePath,
            harness: item.harness,
            sessionId: item.sessionId,
            sizeBytes: rawSizeBytes,
            status: 'skipped',
            reason: 'repo_filtered_org',
          });
          continue;
        }
        const targetTenantId = explicitTenant ?? tenantScope?.primaryTenantId;
        eligibleItems.push({
          discovered: item,
          tenantScopeKind: 'home_dir_session',
          ledgerRepoKey: '__tenant__:home',
          ...(targetTenantId === undefined ? {} : { tenantId: targetTenantId }),
          rawSizeBytes,
          mtimeMs,
        });
        continue;
      }

      preflightResults.push({
        filePath: item.filePath,
        harness: item.harness,
        sessionId: item.sessionId,
        sizeBytes: rawSizeBytes,
        status: 'skipped',
        reason: attribution.reason,
      });
      continue;
    }

    const repo = attribution.repo;

    if (explicitRepo !== undefined && options.filePath === undefined && repo !== explicitRepo) {
      preflightResults.push({
        filePath: item.filePath,
        harness: item.harness,
        sessionId: item.sessionId,
        repo,
        sizeBytes: rawSizeBytes,
        status: 'skipped',
        reason: 'repo_filtered',
      });
      continue;
    }

    if (orgFilter !== undefined && !repo.startsWith(`${orgFilter}/`)) {
      preflightResults.push({
        filePath: item.filePath,
        harness: item.harness,
        sessionId: item.sessionId,
        repo,
        sizeBytes: rawSizeBytes,
        status: 'skipped',
        reason: 'repo_filtered_org',
      });
      continue;
    }

    if (tenantScope !== undefined && !tenantScope.registeredRepos.has(repo)) {
      const repoOwner = repo.split('/')[0] ?? '';
      const isOrgRepo =
        tenantScope.disabledRepos.has(repo) || tenantScope.tenantOrgLogins.has(repoOwner);
      if (isOrgRepo && includeOrgRepos) {
        const targetTenantId =
          tenantScope.disabledRepoTenantBySlug.get(repo) ??
          tenantScope.orgLoginTenantBySlug.get(repoOwner) ??
          explicitTenant ??
          tenantScope.primaryTenantId;
        eligibleItems.push({
          discovered: item,
          displayRepo: repo,
          attributedRepo: repo,
          tenantScopeKind: 'unregistered_org_repo',
          ledgerRepoKey: `__org__:${repo}`,
          ...(targetTenantId === undefined ? {} : { tenantId: targetTenantId }),
          rawSizeBytes,
          mtimeMs,
        });
        continue;
      }
      // Org-boundary protection: `external_repo` stays strictly blocked even with opt-in flags.
      preflightResults.push({
        filePath: item.filePath,
        harness: item.harness,
        sessionId: item.sessionId,
        repo,
        sizeBytes: rawSizeBytes,
        status: 'skipped',
        reason: isOrgRepo ? 'unregistered_org_repo' : 'external_repo',
      });
      continue;
    }

    const targetTenantId =
      tenantScope?.repoTenantBySlug.get(repo) ?? explicitTenant ?? tenantScope?.primaryTenantId;
    eligibleItems.push({
      discovered: item,
      uploadRepo: repo,
      displayRepo: repo,
      ledgerRepoKey: repo,
      ...(targetTenantId === undefined ? {} : { tenantId: targetTenantId }),
      rawSizeBytes,
      mtimeMs,
    });
  }

  // Interactive preview confirmation gate: runs before MCP connect or any redaction/upload work.
  if (isAborted()) {
    return {
      ok: false,
      cancelled: true,
      ...(serverUrl === undefined ? {} : { serverUrl }),
      dryRun,
      force,
      discovered: discoveredFiles.length,
      counts: { ingested: 0, processing: 0, unchanged: 0, skipped: 0, failed: 0, dryRun: 0 },
      skippedByReason: {},
      totals: {
        turnsIngested: 0,
        factsWritten: 0,
        edgesWritten: 0,
        chunksPendingEmbedding: 0,
        packsEmbeddingsDeferred: 0,
      },
      temporalWorkflowIds: [],
      items: [],
    };
  }
  if (!dryRun && eligibleItems.length > 0 && options.confirmUpload !== undefined) {
    const preview = buildIngestPreview({
      ...(serverUrl === undefined ? {} : { serverUrl }),
      discovered: discoveredFiles.length,
      preflightResults,
      eligibleItems,
      ledger,
      force,
    });
    const approved = await options.confirmUpload(preview);
    if (!approved) {
      let preflightSkipped = 0;
      let preflightFailed = 0;
      for (const entry of preflightResults) {
        if (entry.status === 'skipped') {
          preflightSkipped += 1;
        } else if (entry.status === 'failed') {
          preflightFailed += 1;
        }
      }
      return {
        ok: true,
        cancelled: true,
        ...(serverUrl === undefined ? {} : { serverUrl }),
        dryRun: false,
        force,
        discovered: discoveredFiles.length,
        counts: {
          ingested: 0,
          processing: 0,
          unchanged: 0,
          skipped: preflightSkipped,
          failed: preflightFailed,
          dryRun: 0,
        },
        skippedByReason: buildSkippedByReason(preflightResults),
        totals: {
          turnsIngested: 0,
          factsWritten: 0,
          edgesWritten: 0,
          chunksPendingEmbedding: 0,
          packsEmbeddingsDeferred: 0,
        },
        temporalWorkflowIds: [],
        items: [...preflightResults].toSorted((a, b): number =>
          a.filePath.localeCompare(b.filePath),
        ),
      };
    }
  }

  // Phase 2: dry-run streaming scan OR live batched MCP ticket issuance -> parallel E2EE JWE+gzip PUTs -> batched status polling.
  const processedResults: IngestFileItemResult[] = [];
  if (eligibleItems.length > 0) {
    const mcpClientsByTenantKey = new Map<string, Client>();
    let refreshInFlight: { readonly promise: Promise<string>; readonly forced: boolean } | null = null;
    const canRefreshAuth = options.accessTokenOverride === undefined;
    let ledgerSaveChain: Promise<string | undefined> = Promise.resolve(undefined);

    let getMcpClientForTenant: ((targetTenantId: string | undefined) => Promise<Client>) | undefined;
    if (!dryRun && serverUrl !== undefined && accessToken !== undefined) {
      const boundServerUrl = serverUrl;
      let currentToken: string = accessToken;

      const refreshTokenOnce = async (opts: {
        readonly force: boolean;
        readonly failedToken?: string;
      }): Promise<string> => {
        while (true) {
          if (opts.failedToken !== undefined && currentToken !== opts.failedToken) {
            return currentToken;
          }
          if (refreshInFlight !== null) {
            const active = refreshInFlight;
            const resolved = await active.promise;
            if (!opts.force || active.forced) {
              return resolved;
            }
            continue;
          }
          const inFlight = ensureValidFactoryAuth({
            serverUrl: boundServerUrl,
            env,
            homeDir,
            platform,
            fetchFn,
            nowMs,
            ...(opts.force ? { forceRefresh: true } : {}),
          })
            .then((res): string => {
              currentToken = res.auth.accessToken;
              return currentToken;
            })
            .finally((): void => {
              if (refreshInFlight?.promise === inFlight) {
                refreshInFlight = null;
              }
            });
          refreshInFlight = { promise: inFlight, forced: opts.force };
          return inFlight;
        }
      };

      if (canRefreshAuth) {
        currentToken = await refreshTokenOnce({ force: false });
      }

      const createMcpFetchForTenant = (targetTenantId: string | undefined): FetchLike =>
        async (input, init): Promise<Response> => {
          let authRetried = false;
          for (let attempt = 0; attempt <= MAX_HTTP_429_RETRIES; attempt += 1) {
            const usedToken = canRefreshAuth
              ? await refreshTokenOnce({ force: false })
              : (currentToken ?? '');
            const res = await fetchFn(input, {
              ...init,
              headers: buildMcpAuthHeaders(usedToken, targetTenantId, init?.headers),
            });
            if (res.status === 401 && canRefreshAuth && !authRetried) {
              authRetried = true;
              await res.body?.cancel();
              await refreshTokenOnce({ force: true, failedToken: usedToken });
              attempt -= 1;
              continue;
            }
            if (res.status === 429 && attempt < MAX_HTTP_429_RETRIES) {
              const waitMs = parseRetryAfterMs(res, attempt);
              await res.body?.cancel();
              await sleepMs(waitMs, options.signal);
              continue;
            }
            return res;
          }
          throw new PermanentFactoryError('MCP request exhausted HTTP 429 retries');
        };

      const mcpEndpoint = new URL(`${boundServerUrl}/v1/mcp`);
      getMcpClientForTenant = async (targetTenantId: string | undefined): Promise<Client> => {
        const cacheKey = targetTenantId ?? '';
        const existingClient = mcpClientsByTenantKey.get(cacheKey);
        if (existingClient !== undefined) {
          return existingClient;
        }
        const transport = new StreamableHTTPClientTransport(mcpEndpoint, {
          requestInit: {
            headers: buildMcpAuthHeaders(currentToken, targetTenantId),
          },
          fetch: createMcpFetchForTenant(targetTenantId),
        });
        const client = new Client({
          name: 'badmachines-factory-cli',
          version: BMF_PACKAGE_VERSION,
        });
        await client.connect(transport);
        mcpClientsByTenantKey.set(cacheKey, client);
        return client;
      };
    }

    options.onProgress?.({
      stage: 'processing_start',
      total: eligibleItems.length,
      dryRun,
    });
    let completedItems = 0;

    const emitStatus = (
      message: string,
      meta?: { readonly repo?: string; readonly filePath?: string },
    ): void => {
      options.onProgress?.({
        stage: 'status',
        completed: completedItems,
        total: eligibleItems.length,
        message,
        ...(meta?.repo === undefined ? {} : { repo: meta.repo }),
        ...(meta?.filePath === undefined ? {} : { filePath: meta.filePath }),
      });
    };

    const emitDone = (outcome: IngestFileItemResult): void => {
      completedItems += 1;
      options.onProgress?.({
        stage: 'file_done',
        completed: completedItems,
        total: eligibleItems.length,
        status: outcome.status,
        ...(outcome.repo === undefined ? {} : { repo: outcome.repo }),
        filePath: outcome.filePath,
      });
    };

    const enqueueLedgerSave = async (): Promise<void> => {
      ledgerSaveChain = ledgerSaveChain.then(
        (): Promise<string> => saveIngestLedger(ledger, env, homeDir),
      );
      await ledgerSaveChain;
    };

    const persistSyncedLedgerEntry = async (
      outcome: IngestFileItemResult,
      ledgerRepoKey: string,
    ): Promise<void> => {
      const isPersistable =
        outcome.status === 'ingested' ||
        outcome.status === 'skipped' ||
        (outcome.status === 'processing' && outcome.archivePackId !== undefined);
      if (
        !isPersistable ||
        outcome.sha256 === undefined ||
        outcome.sizeBytes === undefined
      ) {
        return;
      }
      ledger.entries[outcome.sessionId] = {
        sha256: outcome.sha256,
        repo: ledgerRepoKey,
        harness: outcome.harness,
        sizeBytes: outcome.sizeBytes,
        ...(outcome.byteOffset === undefined ? {} : { byteOffset: outcome.byteOffset }),
        ...(outcome.mtimeMs === undefined ? {} : { mtimeMs: outcome.mtimeMs }),
        ...(outcome.lastRecordIndex === undefined
          ? {}
          : { lastRecordIndex: outcome.lastRecordIndex }),
        ...(outcome.archivePackId === undefined ? {} : { archivePackId: outcome.archivePackId }),
        status: outcome.status,
        ...(outcome.temporalWorkflowId === undefined
          ? {}
          : { temporalWorkflowId: outcome.temporalWorkflowId }),
        ...(outcome.conversationId === undefined
          ? {}
          : { conversationId: outcome.conversationId }),
        updatedAt: new Date(nowMs()).toISOString(),
      };
      await enqueueLedgerSave();
    };

    const removeLedgerEntriesForSessions = async (sessionIds: readonly string[]): Promise<void> => {
      let changed = false;
      for (const sessionId of sessionIds) {
        if (sessionId in ledger.entries) {
          delete ledger.entries[sessionId];
          changed = true;
        }
      }
      if (changed) {
        await enqueueLedgerSave();
      }
    };

    interface PendingParquetPackPoll {
      readonly mcpClient: Client;
      readonly tenantId: string;
      readonly uploadRepo?: string;
      readonly requestState: string;
      readonly archivePackId: string;
      readonly items: readonly {
        readonly resultIndex: number;
        readonly baseOutcome: IngestFileItemResult;
        readonly ledgerRepoKey: string;
        readonly isFirstInPack: boolean;
      }[];
    }
    const pendingParquetPackPolls: PendingParquetPackPoll[] = [];

    const persistLedgerCursorUpgrade = async (
      sessionId: string,
      existingEntry: IngestLedgerEntry,
      rawSizeBytes: number,
      mtimeMs: number,
    ): Promise<void> => {
      if (existingEntry.byteOffset === rawSizeBytes && existingEntry.mtimeMs === mtimeMs) {
        return;
      }
      ledger.entries[sessionId] = {
        ...existingEntry,
        byteOffset: rawSizeBytes,
        mtimeMs,
        updatedAt: new Date(nowMs()).toISOString(),
      };
      await enqueueLedgerSave();
    };

    try {
      if (dryRun) {
        const dryRunResults = await runWithBoundedConcurrency(
          eligibleItems,
          concurrency,
          async ({ discovered, displayRepo, ledgerRepoKey }): Promise<IngestFileItemResult | undefined> => {
            if (isAborted()) {
              return undefined;
            }
            let outcome: IngestFileItemResult;
            try {
              emitStatus(`Redacting ${completedItems}/${eligibleItems.length}`, {
                ...(displayRepo === undefined ? {} : { repo: displayRepo }),
                filePath: discovered.filePath,
              });
              const staged = await stageClientRedactedTranscript(discovered.filePath, {
                persistTempFile: false,
                ...(options.signal === undefined ? {} : { signal: options.signal }),
              });
              if (archiveMode === 'jwe_legacy' && staged.sizeBytes > MAX_INGEST_FILE_BYTES) {
                outcome = {
                  filePath: discovered.filePath,
                  harness: discovered.harness,
                  sessionId: discovered.sessionId,
                  ...(displayRepo === undefined ? {} : { repo: displayRepo }),
                  sizeBytes: staged.sizeBytes,
                  status: 'skipped',
                  reason: 'exceeds_25mib_limit',
                };
              } else {
                const existingEntry = ledger.entries[discovered.sessionId];
                if (
                  !force &&
                  existingEntry !== undefined &&
                  existingEntry.sha256 === staged.sha256 &&
                  existingEntry.repo === ledgerRepoKey
                ) {
                  outcome = {
                    filePath: discovered.filePath,
                    harness: discovered.harness,
                    sessionId: discovered.sessionId,
                    ...(displayRepo === undefined ? {} : { repo: displayRepo }),
                    sizeBytes: staged.sizeBytes,
                    sha256: staged.sha256,
                    status: 'unchanged',
                    ...(existingEntry.temporalWorkflowId === undefined
                      ? {}
                      : { temporalWorkflowId: existingEntry.temporalWorkflowId }),
                    ...(existingEntry.conversationId === undefined
                      ? {}
                      : { conversationId: existingEntry.conversationId }),
                  };
                } else {
                  outcome = {
                    filePath: discovered.filePath,
                    harness: discovered.harness,
                    sessionId: discovered.sessionId,
                    ...(displayRepo === undefined ? {} : { repo: displayRepo }),
                    sizeBytes: staged.sizeBytes,
                    sha256: staged.sha256,
                    status: 'dry_run',
                  };
                }
              }
            } catch (err) {
              if (isAborted()) {
                return undefined;
              }
              outcome = {
                filePath: discovered.filePath,
                harness: discovered.harness,
                sessionId: discovered.sessionId,
                ...(displayRepo === undefined ? {} : { repo: displayRepo }),
                status: 'failed',
                error: err instanceof Error ? err.message : String(err),
              };
            }
            emitDone(outcome);
            return outcome;
          },
        );
        processedResults.push(
          ...dryRunResults.filter((entry): entry is IngestFileItemResult => entry !== undefined),
        );
      } else {
        if (getMcpClientForTenant === undefined || serverUrl === undefined) {
          throw new PermanentFactoryError('MCP client failed to initialize for transcript ingest');
        }
        const activeServerUrl = serverUrl;

        const byTenantAndRepo = new Map<
          string,
          {
            readonly tenantId: string | undefined;
            readonly uploadRepo: string | undefined;
            readonly items: Array<{
              readonly discovered: DiscoveredTranscriptFile;
              readonly uploadRepo?: string;
              readonly displayRepo?: string;
              readonly attributedRepo?: string;
              readonly tenantScopeKind?: 'unregistered_org_repo' | 'home_dir_session';
              readonly ledgerRepoKey: string;
              readonly rawSizeBytes: number;
              readonly mtimeMs: number;
            }>;
          }
        >();
        for (const entry of eligibleItems) {
          const groupKey = `${entry.tenantId ?? ''}\0${entry.uploadRepo ?? '__tenant__'}`;
          const existingGroup = byTenantAndRepo.get(groupKey);
          if (existingGroup !== undefined) {
            existingGroup.items.push(entry);
          } else {
            byTenantAndRepo.set(groupKey, {
              tenantId: entry.tenantId,
              uploadRepo: entry.uploadRepo,
              items: [entry],
            });
          }
        }

        for (const {
          tenantId: groupTenantId,
          uploadRepo,
          items: repoItems,
        } of byTenantAndRepo.values()) {
          const activeMcpClient = await getMcpClientForTenant(groupTenantId);
          const serverAdvertisesR2Parquet =
            activeMcpClient.getServerCapabilities()?.extensions?.[
              MCP_ARCHIVE_PARQUET_EXTENSION_URI
            ] !== undefined;
          if (archiveMode === 'parquet' && groupTenantId === undefined) {
            throw new PermanentFactoryError(
              "Direct R2 Parquet mode ('parquet') requires a resolved tenantId",
            );
          }
          if (archiveMode === 'parquet' && !serverAdvertisesR2Parquet) {
            throw new PermanentFactoryError(
              'Server does not advertise direct R2 Parquet archive capability (archive_unconfigured)',
            );
          }
          const stagedChunks = partitionIngestItemsByRawBytes(
            repoItems,
            batchSize,
            DEFAULT_MAX_STAGING_BATCH_RAW_BYTES,
          );
          if (archiveMode === 'parquet' && groupTenantId !== undefined) {
            const packUploadConcurrency = Math.max(1, Math.min(3, concurrency));
            const perChunkStageConcurrency = Math.max(
              2,
              Math.ceil(concurrency / packUploadConcurrency),
            );
            await runWithBoundedConcurrency(
              stagedChunks,
              packUploadConcurrency,
              async (chunk): Promise<void> => {
                if (isAborted()) {
                  return;
                }
                const parquetCandidates: RedactedTranscriptForParquet[] = [];
                const entryByPath = new Map(chunk.map((c) => [c.discovered.filePath, c]));
                let stagedInChunk = 0;
                await runWithBoundedConcurrency(
                  chunk,
                  perChunkStageConcurrency,
                  async ({
                    discovered,
                    displayRepo,
                    attributedRepo,
                    tenantScopeKind,
                    ledgerRepoKey,
                    rawSizeBytes,
                    mtimeMs,
                  }): Promise<void> => {
                    if (isAborted()) {
                      return;
                    }
                    let outcome: IngestFileItemResult | undefined;
                    try {
                      const existingEntry = ledger.entries[discovered.sessionId];
                      if (
                        !force &&
                        existingEntry !== undefined &&
                        existingEntry.repo === ledgerRepoKey &&
                        existingEntry.byteOffset === rawSizeBytes &&
                        existingEntry.mtimeMs === mtimeMs
                      ) {
                        outcome = {
                          filePath: discovered.filePath,
                          harness: discovered.harness,
                          sessionId: discovered.sessionId,
                          ...(displayRepo === undefined ? {} : { repo: displayRepo }),
                          sizeBytes: existingEntry.sizeBytes,
                          sha256: existingEntry.sha256,
                          byteOffset: rawSizeBytes,
                          mtimeMs,
                          ...(existingEntry.lastRecordIndex === undefined
                            ? {}
                            : { lastRecordIndex: existingEntry.lastRecordIndex }),
                          ...(existingEntry.archivePackId === undefined
                            ? {}
                            : { archivePackId: existingEntry.archivePackId }),
                          status: 'unchanged',
                          ...(existingEntry.temporalWorkflowId === undefined
                            ? {}
                            : { temporalWorkflowId: existingEntry.temporalWorkflowId }),
                          ...(existingEntry.conversationId === undefined
                            ? {}
                            : { conversationId: existingEntry.conversationId }),
                        };
                      } else {
                        emitStatus(
                          `Redacting ${completedItems}/${eligibleItems.length} (batch ${stagedInChunk + 1}/${chunk.length})`,
                          {
                            ...(displayRepo === undefined ? {} : { repo: displayRepo }),
                            filePath: discovered.filePath,
                          },
                        );
                        const staged = await stageClientRedactedTranscript(discovered.filePath, {
                          persistTempFile: false,
                          collectText: true,
                          ...(options.signal === undefined ? {} : { signal: options.signal }),
                        });
                        stagedInChunk += 1;
                        if (
                          !force &&
                          existingEntry !== undefined &&
                          existingEntry.sha256 === staged.sha256 &&
                          existingEntry.repo === ledgerRepoKey
                        ) {
                          await persistLedgerCursorUpgrade(
                            discovered.sessionId,
                            existingEntry,
                            rawSizeBytes,
                            mtimeMs,
                          );
                          outcome = {
                            filePath: discovered.filePath,
                            harness: discovered.harness,
                            sessionId: discovered.sessionId,
                            ...(displayRepo === undefined ? {} : { repo: displayRepo }),
                            sizeBytes: staged.sizeBytes,
                            sha256: staged.sha256,
                            byteOffset: rawSizeBytes,
                            mtimeMs,
                            ...(existingEntry.lastRecordIndex === undefined
                              ? {}
                              : { lastRecordIndex: existingEntry.lastRecordIndex }),
                            ...(existingEntry.archivePackId === undefined
                              ? {}
                              : { archivePackId: existingEntry.archivePackId }),
                            status: 'unchanged',
                            ...(existingEntry.temporalWorkflowId === undefined
                              ? {}
                              : { temporalWorkflowId: existingEntry.temporalWorkflowId }),
                            ...(existingEntry.conversationId === undefined
                              ? {}
                              : { conversationId: existingEntry.conversationId }),
                          };
                        } else {
                          parquetCandidates.push({
                            filePath: discovered.filePath,
                            harness: discovered.harness,
                            sessionId: discovered.sessionId,
                            ...(uploadRepo === undefined ? {} : { repo: uploadRepo }),
                            ...(attributedRepo === undefined ? {} : { attributedRepo }),
                            ...(tenantScopeKind === undefined ? {} : { tenantScopeKind }),
                            sha256: staged.sha256,
                            sizeBytes: staged.sizeBytes,
                            mtimeMs,
                            ...(discovered.commitSha === undefined
                              ? {}
                              : { commitSha: discovered.commitSha }),
                            redactedText: staged.redactedText ?? '',
                            redactedByEdge: staged.redactedByEdge,
                          });
                          emitStatus(
                            `Staged ${stagedInChunk}/${chunk.length} (${completedItems}/${eligibleItems.length} done)`,
                            {
                              ...(displayRepo === undefined ? {} : { repo: displayRepo }),
                              filePath: discovered.filePath,
                            },
                          );
                        }
                      }
                    } catch (err) {
                      if (isAborted()) {
                        return;
                      }
                      outcome = {
                        filePath: discovered.filePath,
                        harness: discovered.harness,
                        sessionId: discovered.sessionId,
                        ...(displayRepo === undefined ? {} : { repo: displayRepo }),
                        status: 'failed',
                        error: err instanceof Error ? err.message : String(err),
                      };
                    }
                    if (outcome !== undefined) {
                      processedResults.push(outcome);
                      emitDone(outcome);
                    }
                  },
                );

                if (isAborted() || parquetCandidates.length === 0) {
                  return;
                }

                const subBatches = partitionParquetCandidatesByRawBytes(parquetCandidates);

                for (let batchIdx = 0; batchIdx < subBatches.length; batchIdx += 1) {
                  if (isAborted()) {
                    return;
                  }
                  const subBatch = subBatches[batchIdx];
                  if (subBatch === undefined || subBatch.length === 0) {
                    continue;
                  }
                  emitStatus(
                    `Packing & uploading ${subBatch.length} ${subBatch.length === 1 ? 'file' : 'files'} (${completedItems}/${eligibleItems.length})`,
                    uploadRepo === undefined ? undefined : { repo: uploadRepo },
                  );
                  try {
                    const parquetOutcome = await withCliChildSpan(
                      'bmf.ingest.pack_upload',
                      { 'bmf.ingest.mode': 'parquet' },
                      async (): Promise<UploadParquetArchiveBatchOutcome> =>
                        uploadParquetArchiveBatch({
                          mcpClient: activeMcpClient,
                          serverUrl: activeServerUrl,
                          tenantId: groupTenantId,
                          ...(uploadRepo === undefined ? {} : { repo: uploadRepo }),
                          items: subBatch,
                          wait: false,
                          fetchFn,
                          sleepMs,
                          nowMs,
                          ...(options.pollTimeoutMs === undefined
                            ? {}
                            : { pollTimeoutMs: options.pollTimeoutMs }),
                          ...(options.pollIntervalMs === undefined
                            ? {}
                            : { pollIntervalMs: options.pollIntervalMs }),
                          ...(options.signal === undefined ? {} : { signal: options.signal }),
                        }),
                    );

                    if (parquetOutcome.kind === 'completed') {
                      const willPollLater = wait && parquetOutcome.status === 'processing';
                      const pollItems: {
                        readonly resultIndex: number;
                        readonly baseOutcome: IngestFileItemResult;
                        readonly ledgerRepoKey: string;
                        readonly isFirstInPack: boolean;
                      }[] = [];

                      for (let idx = 0; idx < subBatch.length; idx += 1) {
                        const candidate = subBatch[idx];
                        if (candidate === undefined) {
                          continue;
                        }
                        const metaEntry = entryByPath.get(candidate.filePath);
                        const displayRepo = metaEntry?.displayRepo;
                        const ledgerRepoKey =
                          metaEntry?.ledgerRepoKey ?? uploadRepo ?? '__tenant__:home';
                        const itemTurns =
                          parquetOutcome.itemTurnCountBySessionId.get(candidate.sessionId) ?? 0;
                        const lastRec =
                          parquetOutcome.itemLastRecordIndexBySessionId.get(candidate.sessionId);
                        const rawFileBytes = metaEntry?.rawSizeBytes ?? candidate.sizeBytes;
                        const itemOutcome: IngestFileItemResult = {
                          filePath: candidate.filePath,
                          harness: candidate.harness,
                          sessionId: candidate.sessionId,
                          ...(displayRepo === undefined ? {} : { repo: displayRepo }),
                          sizeBytes: candidate.sizeBytes,
                          sha256: candidate.sha256,
                          byteOffset: rawFileBytes,
                          mtimeMs: candidate.mtimeMs,
                          ...(lastRec === undefined ? {} : { lastRecordIndex: lastRec }),
                          archivePackId: parquetOutcome.archivePackId,
                          status: parquetOutcome.status,
                          ...(parquetOutcome.skippedReason === undefined
                            ? {}
                            : { reason: parquetOutcome.skippedReason }),
                          ...(parquetOutcome.error === undefined
                            ? {}
                            : { error: parquetOutcome.error }),
                          ...(parquetOutcome.temporalWorkflowId === undefined
                            ? {}
                            : { temporalWorkflowId: parquetOutcome.temporalWorkflowId }),
                          ...(idx === 0 && parquetOutcome.conversationId !== undefined
                            ? { conversationId: parquetOutcome.conversationId }
                            : { conversationId: `session:${groupTenantId}:${candidate.sessionId}` }),
                          turnsIngested: itemTurns,
                          ...(idx === 0 && parquetOutcome.factsWritten !== undefined
                            ? { factsWritten: parquetOutcome.factsWritten }
                            : {}),
                          ...(idx === 0 && parquetOutcome.edgesWritten !== undefined
                            ? { edgesWritten: parquetOutcome.edgesWritten }
                            : {}),
                          ...(idx === 0 && parquetOutcome.chunksPendingEmbedding !== undefined
                            ? { chunksPendingEmbedding: parquetOutcome.chunksPendingEmbedding }
                            : {}),
                          ...(parquetOutcome.embeddingsDeferred === undefined
                            ? {}
                            : { embeddingsDeferred: parquetOutcome.embeddingsDeferred }),
                          ...(parquetOutcome.embedError === undefined
                            ? {}
                            : { embedError: parquetOutcome.embedError }),
                          ...(parquetOutcome.redacted === undefined
                            ? {}
                            : { redacted: parquetOutcome.redacted }),
                        };
                        await persistSyncedLedgerEntry(itemOutcome, ledgerRepoKey);
                        const resultIndex = processedResults.length;
                        processedResults.push(itemOutcome);
                        if (willPollLater) {
                          pollItems.push({
                            resultIndex,
                            baseOutcome: itemOutcome,
                            ledgerRepoKey,
                            isFirstInPack: idx === 0,
                          });
                        } else {
                          emitDone(itemOutcome);
                        }
                      }
                      if (willPollLater && pollItems.length > 0) {
                        pendingParquetPackPolls.push({
                          mcpClient: activeMcpClient,
                          tenantId: groupTenantId,
                          ...(uploadRepo === undefined ? {} : { uploadRepo }),
                          requestState: parquetOutcome.requestState,
                          archivePackId: parquetOutcome.archivePackId,
                          items: pollItems,
                        });
                      }
                      continue;
                    }

                    // Server explicitly reported `archive_unconfigured`: fail closed with zero silent downgrade.
                    throw new PermanentFactoryError(
                      'Server does not have R2/S3 archive storage configured (archive_unconfigured)',
                    );
                  } catch (err) {
                    if (isAborted()) {
                      return;
                    }
                    const message = err instanceof Error ? err.message : String(err);
                    for (const candidate of subBatch) {
                      const displayRepo = entryByPath.get(candidate.filePath)?.displayRepo;
                      const failedOutcome: IngestFileItemResult = {
                        filePath: candidate.filePath,
                        harness: candidate.harness,
                        sessionId: candidate.sessionId,
                        ...(displayRepo === undefined ? {} : { repo: displayRepo }),
                        sizeBytes: candidate.sizeBytes,
                        sha256: candidate.sha256,
                        status: 'failed',
                        error: message,
                      };
                      processedResults.push(failedOutcome);
                      emitDone(failedOutcome);
                    }
                  }
                }
              },
            );
            continue;
          }

          for (const chunk of stagedChunks) {
            if (isAborted()) {
              break;
            }

            if (uploadRepo === undefined) {
              throw new PermanentFactoryError(
                "Tenant-scoped transcripts require direct R2 Parquet mode ('--archive-mode parquet')",
              );
            }
            const repo = uploadRepo;
            const toUpload: PreparedUploadItem[] = [];

            // 1. Stage chunk (redact -> sha256 -> gzip) with bounded concurrency.
            await runWithBoundedConcurrency(chunk, concurrency, async ({ discovered }): Promise<void> => {
              let tempFilePath: string | undefined;
              let sha256: string | undefined;
              let sizeBytes: number | undefined;
              let outcome: IngestFileItemResult | undefined;

              try {
                if (isAborted()) {
                  return;
                }
                const staged = await stageClientRedactedTranscript(discovered.filePath, {
                  persistTempFile: true,
                  ...(options.signal === undefined ? {} : { signal: options.signal }),
                });
                tempFilePath = staged.tempFilePath;
                sha256 = staged.sha256;
                sizeBytes = staged.sizeBytes;

                if (sizeBytes > MAX_INGEST_FILE_BYTES) {
                  outcome = {
                    filePath: discovered.filePath,
                    harness: discovered.harness,
                    sessionId: discovered.sessionId,
                    repo,
                    sizeBytes,
                    status: 'skipped',
                    reason: 'exceeds_25mib_limit',
                  };
                } else {
                  const existingEntry = ledger.entries[discovered.sessionId];
                  if (
                    !force &&
                    existingEntry !== undefined &&
                    existingEntry.sha256 === sha256 &&
                    existingEntry.repo === repo
                  ) {
                    outcome = {
                      filePath: discovered.filePath,
                      harness: discovered.harness,
                      sessionId: discovered.sessionId,
                      repo,
                      sizeBytes,
                      sha256,
                      status: 'unchanged',
                      ...(existingEntry.temporalWorkflowId === undefined
                        ? {}
                        : { temporalWorkflowId: existingEntry.temporalWorkflowId }),
                      ...(existingEntry.conversationId === undefined
                        ? {}
                        : { conversationId: existingEntry.conversationId }),
                    };
                  } else if (
                    tempFilePath === undefined ||
                    staged.compressedSizeBytes === undefined
                  ) {
                    throw new PermanentFactoryError(
                      'Client-side redaction failed to produce compressed upload stream',
                    );
                  } else {
                    toUpload.push({
                      discovered,
                      repo,
                      sizeBytes,
                      compressedSizeBytes: staged.compressedSizeBytes,
                      sha256,
                      redactedFilePath: tempFilePath,
                    });
                    tempFilePath = undefined;
                  }
                }
              } catch (err) {
                outcome = {
                  filePath: discovered.filePath,
                  harness: discovered.harness,
                  sessionId: discovered.sessionId,
                  repo,
                  ...(sizeBytes === undefined ? {} : { sizeBytes }),
                  ...(sha256 === undefined ? {} : { sha256 }),
                  status: 'failed',
                  error: err instanceof Error ? err.message : String(err),
                };
              } finally {
                if (tempFilePath !== undefined) {
                  await fs.unlink(tempFilePath).catch((): void => undefined);
                }
              }

              if (outcome !== undefined) {
                processedResults.push(outcome);
                emitDone(outcome);
              }
            });

            if (toUpload.length === 0) {
              continue;
            }

            try {
              // 2. Single MCP batch init RPC issuing up to batchSize tickets + shared X25519 key.
              const initCallResult = await activeMcpClient.callTool({
                name: 'memory',
                arguments: {
                  action: 'ingest_files_batch',
                  repo,
                  items: toUpload.map((prepared) => ({
                    name: path.basename(prepared.discovered.filePath),
                    mimeType: prepared.discovered.mimeType,
                    size: prepared.sizeBytes,
                    sha256: prepared.sha256,
                    harness: prepared.discovered.harness,
                    sessionId: prepared.discovered.sessionId,
                    ...(prepared.discovered.commitSha === undefined
                      ? {}
                      : { baseSha: prepared.discovered.commitSha }),
                  })),
                },
              });
              const initStructured = extractToolStructuredContent(initCallResult);
              const batchParsed = batchUploadRequiredReceiptSchema.safeParse(initStructured);
              if (!batchParsed.success) {
                throw new PermanentFactoryError(
                  `Unexpected ingest_files_batch init response: ${batchParsed.error.issues.map((i) => i.message).join('; ')}`,
                );
              }
              if (batchParsed.data.items.length !== toUpload.length) {
                throw new PermanentFactoryError(
                  `ingest_files_batch init returned ${batchParsed.data.items.length} items for ${toUpload.length} requested files`,
                );
              }

              const uploadQueue: Array<{
                readonly prepared: PreparedUploadItem;
                readonly ticket: Extract<z.infer<typeof batchUploadItemReceiptSchema>, { readonly status: 'upload_required' }>;
              }> = [];

              for (const ticketItem of batchParsed.data.items) {
                const prepared = toUpload[ticketItem.index];
                if (prepared === undefined) {
                  throw new PermanentFactoryError(
                    `ingest_files_batch init returned out-of-range item index ${ticketItem.index}`,
                  );
                }
                if (ticketItem.status === 'failed') {
                  const failedResult: IngestFileItemResult = {
                    filePath: prepared.discovered.filePath,
                    harness: prepared.discovered.harness,
                    sessionId: prepared.discovered.sessionId,
                    repo,
                    sizeBytes: prepared.sizeBytes,
                    sha256: prepared.sha256,
                    status: 'failed',
                    error: ticketItem.error,
                  };
                  processedResults.push(failedResult);
                  emitDone(failedResult);
                } else {
                  uploadQueue.push({ prepared, ticket: ticketItem });
                }
              }

              // 3. Parallel E2EE JWE+gzip PUTs with direct HTTP 200 terminal receipt handling.
              const encryptionKey = batchParsed.data.encryptionKey;
              let pendingPoll: PendingBatchPollItem[] = [];

              await runWithBoundedConcurrency(
                uploadQueue,
                concurrency,
                async ({ prepared, ticket }): Promise<void> => {
                  try {
                    const putOutcome = await putEncryptedTranscript({
                      serverUrl: activeServerUrl,
                      item: prepared,
                      uploadTarget: ticket.uploadTarget,
                      encryptionKey,
                      uploadId: ticket.uploadId,
                      requestState: ticket.requestState,
                      wait,
                      fetchFn,
                      sleepMs,
                      ...(options.signal === undefined ? {} : { signal: options.signal }),
                    });
                    if (putOutcome.kind === 'done') {
                      await persistSyncedLedgerEntry(putOutcome.result, repo);
                      processedResults.push(putOutcome.result);
                      emitDone(putOutcome.result);
                    } else {
                      pendingPoll.push(putOutcome.pending);
                    }
                  } catch (err) {
                    const failedResult: IngestFileItemResult = {
                      filePath: prepared.discovered.filePath,
                      harness: prepared.discovered.harness,
                      sessionId: prepared.discovered.sessionId,
                      repo,
                      sizeBytes: prepared.sizeBytes,
                      sha256: prepared.sha256,
                      status: 'failed',
                      error: err instanceof Error ? err.message : String(err),
                    };
                    processedResults.push(failedResult);
                    emitDone(failedResult);
                  }
                },
              );

              // 4. Single batched status/poll RPC loop for any HTTP 202 pending items.
              if (pendingPoll.length > 0) {
                const deadlineMs = nowMs() + (options.pollTimeoutMs ?? DEFAULT_POLL_TIMEOUT_MS);
                let delayMs = options.pollIntervalMs ?? INITIAL_POLL_DELAY_MS;

                while (pendingPoll.length > 0) {
                  const pollCallResult = await activeMcpClient.callTool({
                    name: 'memory',
                    arguments: {
                      action: 'ingest_files_batch',
                      repo,
                      requestStates: pendingPoll.map((p) => p.requestState),
                    },
                  });
                  const pollStructured = extractToolStructuredContent(pollCallResult);
                  const pollParsed = batchStatusReceiptSchema.safeParse(pollStructured);
                  if (!pollParsed.success) {
                    throw new PermanentFactoryError(
                      `Unexpected ingest_files_batch status response: ${pollParsed.error.issues.map((i) => i.message).join('; ')}`,
                    );
                  }
                  if (pollParsed.data.items.length !== pendingPoll.length) {
                    throw new PermanentFactoryError(
                      `ingest_files_batch status returned ${pollParsed.data.items.length} items for ${pendingPoll.length} pending files`,
                    );
                  }

                  const nextPending: PendingBatchPollItem[] = [];
                  for (const statusItem of pollParsed.data.items) {
                    const entry = pendingPoll[statusItem.index];
                    if (entry === undefined) {
                      throw new PermanentFactoryError(
                        `ingest_files_batch status returned out-of-range item index ${statusItem.index}`,
                      );
                    }
                    if (statusItem.status === 'processing') {
                      nextPending.push(entry);
                    } else {
                      const terminal = buildItemResultFromFinalize(entry.prepared, statusItem);
                      await persistSyncedLedgerEntry(terminal, repo);
                      processedResults.push(terminal);
                      emitDone(terminal);
                    }
                  }

                  pendingPoll = nextPending;
                  if (pendingPoll.length === 0) {
                    break;
                  }
                  const remainingMs = deadlineMs - nowMs();
                  if (remainingMs <= 0) {
                    for (const stillPending of pendingPoll) {
                      const processingResult: IngestFileItemResult = {
                        filePath: stillPending.prepared.discovered.filePath,
                        harness: stillPending.prepared.discovered.harness,
                        sessionId: stillPending.prepared.discovered.sessionId,
                        repo,
                        sizeBytes: stillPending.prepared.sizeBytes,
                        sha256: stillPending.prepared.sha256,
                        status: 'processing',
                      };
                      processedResults.push(processingResult);
                      emitDone(processingResult);
                    }
                    break;
                  }
                  await sleepMs(Math.min(delayMs, remainingMs), options.signal);
                  if (options.pollIntervalMs === undefined) {
                    delayMs = Math.min(MAX_POLL_DELAY_MS, Math.round(delayMs * 1.5));
                  }
                }
              }
            } finally {
              await Promise.all(
                toUpload.map((prepared) =>
                  fs.unlink(prepared.redactedFilePath).catch((): void => undefined),
                ),
              );
            }
          }
        }

        // When `--wait` was passed, poll all still-processing Parquet packs in parallel at the end
        // (bounded concurrency 8) so chunk uploads never block on Temporal indexing.
        if (wait && pendingParquetPackPolls.length > 0 && !isAborted()) {
          let settledPacks = 0;
          emitStatus(
            `Waiting for ${pendingParquetPackPolls.length} ${pendingParquetPackPolls.length === 1 ? 'pack' : 'packs'} to finish indexing`,
          );
          await runWithBoundedConcurrency(
            pendingParquetPackPolls,
            Math.min(DEFAULT_MAX_PACK_POLL_CONCURRENCY, pendingParquetPackPolls.length),
            async (pendingPack): Promise<void> => {
              if (isAborted()) {
                return;
              }
              try {
                const receipt = await pollParquetArchivePackFinalization({
                  mcpClient: pendingPack.mcpClient,
                  ...(pendingPack.uploadRepo === undefined ? {} : { repo: pendingPack.uploadRepo }),
                  requestState: pendingPack.requestState,
                  fallbackPackId: pendingPack.archivePackId,
                  sleepMs,
                  nowMs,
                  ...(options.pollTimeoutMs === undefined
                    ? {}
                    : { pollTimeoutMs: options.pollTimeoutMs }),
                  ...(options.pollIntervalMs === undefined
                    ? {}
                    : { pollIntervalMs: options.pollIntervalMs }),
                  waitBeforeFirstPoll: true,
                  ...(options.signal === undefined ? {} : { signal: options.signal }),
                });

                const failedSessionIds: string[] = [];
                for (const item of pendingPack.items) {
                  const updated: IngestFileItemResult = {
                    ...item.baseOutcome,
                    archivePackId: receipt.archivePackId,
                    status: receipt.status,
                    ...(receipt.skippedReason === undefined
                      ? {}
                      : { reason: receipt.skippedReason }),
                    ...(receipt.error === undefined ? {} : { error: receipt.error }),
                    ...(receipt.temporalWorkflowId === undefined
                      ? {}
                      : { temporalWorkflowId: receipt.temporalWorkflowId }),
                    ...(item.isFirstInPack && receipt.conversationId !== undefined
                      ? { conversationId: receipt.conversationId }
                      : {}),
                    ...(item.isFirstInPack && receipt.factsWritten !== undefined
                      ? { factsWritten: receipt.factsWritten }
                      : {}),
                    ...(item.isFirstInPack && receipt.edgesWritten !== undefined
                      ? { edgesWritten: receipt.edgesWritten }
                      : {}),
                    ...(item.isFirstInPack && receipt.chunksPendingEmbedding !== undefined
                      ? { chunksPendingEmbedding: receipt.chunksPendingEmbedding }
                      : {}),
                    ...(receipt.embeddingsDeferred === undefined
                      ? {}
                      : { embeddingsDeferred: receipt.embeddingsDeferred }),
                    ...(receipt.embedError === undefined
                      ? {}
                      : { embedError: receipt.embedError }),
                    ...(receipt.redacted === undefined ? {} : { redacted: receipt.redacted }),
                  };
                  processedResults[item.resultIndex] = updated;
                  if (updated.status === 'failed') {
                    failedSessionIds.push(updated.sessionId);
                  } else {
                    await persistSyncedLedgerEntry(updated, item.ledgerRepoKey);
                  }
                  emitDone(updated);
                }
                if (failedSessionIds.length > 0) {
                  await removeLedgerEntriesForSessions(failedSessionIds);
                }
              } catch (err) {
                if (isAborted()) {
                  return;
                }
                const message = err instanceof Error ? err.message : String(err);
                for (const item of pendingPack.items) {
                  const failedOutcome: IngestFileItemResult = {
                    ...item.baseOutcome,
                    status: 'failed',
                    error: message,
                  };
                  processedResults[item.resultIndex] = failedOutcome;
                  emitDone(failedOutcome);
                }
              }
              settledPacks += 1;
              emitStatus(
                `Indexed ${settledPacks}/${pendingParquetPackPolls.length} ${pendingParquetPackPolls.length === 1 ? 'pack' : 'packs'}`,
                pendingPack.uploadRepo === undefined ? undefined : { repo: pendingPack.uploadRepo },
              );
            },
          );
        }
      }
    } finally {
      await ledgerSaveChain;
      await Promise.all(
        [...mcpClientsByTenantKey.values()].map((client) =>
          client.close().catch((): void => undefined),
        ),
      );
    }
  }

  const allItems = [...preflightResults, ...processedResults].toSorted((a, b): number =>
    a.filePath.localeCompare(b.filePath),
  );

  let ingested = 0;
  let processing = 0;
  let unchanged = 0;
  let skipped = 0;
  let failed = 0;
  let dryRunCount = 0;
  let turnsIngested = 0;
  let factsWritten = 0;
  let edgesWritten = 0;
  let chunksPendingEmbedding = 0;
  const deferredPackKeys = new Set<string>();
  const workflowIdSet = new Set<string>();
  const skippedByReason: Record<string, number> = {};

  for (const entry of allItems) {
    switch (entry.status) {
      case 'ingested':
        ingested += 1;
        break;
      case 'processing':
        processing += 1;
        break;
      case 'unchanged':
        unchanged += 1;
        break;
      case 'skipped': {
        skipped += 1;
        const reason = entry.reason ?? 'skipped';
        skippedByReason[reason] = (skippedByReason[reason] ?? 0) + 1;
        break;
      }
      case 'failed':
        failed += 1;
        break;
      case 'dry_run':
        dryRunCount += 1;
        break;
      default: {
        const unreachable: never = entry.status;
        throw new PermanentFactoryError(`Unexpected ingest status: ${String(unreachable)}`);
      }
    }
    turnsIngested += entry.turnsIngested ?? 0;
    factsWritten += entry.factsWritten ?? 0;
    edgesWritten += entry.edgesWritten ?? 0;
    chunksPendingEmbedding += entry.chunksPendingEmbedding ?? 0;
    if (entry.embeddingsDeferred === true) {
      deferredPackKeys.add(entry.archivePackId ?? entry.sessionId);
    }
    if (entry.temporalWorkflowId !== undefined) {
      workflowIdSet.add(entry.temporalWorkflowId);
    }
  }

  recordIngestFilesMetric('ingested', ingested);
  recordIngestFilesMetric('processing', processing);
  recordIngestFilesMetric('unchanged', unchanged);
  recordIngestFilesMetric('skipped', skipped);
  recordIngestFilesMetric('failed', failed);

  const cancelled = isAborted();
  return {
    ok: failed === 0 && !cancelled,
    ...(cancelled ? { cancelled: true } : {}),
    ...(serverUrl === undefined ? {} : { serverUrl }),
    dryRun,
    force,
    discovered: discoveredFiles.length,
    counts: {
      ingested,
      processing,
      unchanged,
      skipped,
      failed,
      dryRun: dryRunCount,
    },
    skippedByReason,
    totals: {
      turnsIngested,
      factsWritten,
      edgesWritten,
      chunksPendingEmbedding,
      packsEmbeddingsDeferred: deferredPackKeys.size,
    },
    temporalWorkflowIds: [...workflowIdSet],
    items: allItems,
  };
}

/** Formats deferred embedding backfill telemetry when pending chunks exist. */
export function formatDeferredEmbeddingsSummary(totals: {
  readonly chunksPendingEmbedding: number;
  readonly packsEmbeddingsDeferred: number;
}): string | undefined {
  if (totals.chunksPendingEmbedding <= 0) {
    return undefined;
  }
  const chunkLabel = totals.chunksPendingEmbedding === 1 ? 'chunk' : 'chunks';
  const packSuffix =
    totals.packsEmbeddingsDeferred > 0
      ? ` across ${totals.packsEmbeddingsDeferred} ${totals.packsEmbeddingsDeferred === 1 ? 'pack' : 'packs'}`
      : '';
  return `${totals.chunksPendingEmbedding.toLocaleString('en-US')} ${chunkLabel}${packSuffix} queued for backfill`;
}

/** Formats queued background-indexing summary when packs are still `processing`. */
export function formatQueuedBackgroundSummary(report: {
  readonly counts: { readonly processing: number };
  readonly items: readonly Pick<IngestFileItemResult, 'status' | 'archivePackId'>[];
}): string | undefined {
  if (report.counts.processing <= 0) {
    return undefined;
  }
  const packIds = new Set<string>();
  for (const item of report.items) {
    if (item.status === 'processing' && item.archivePackId !== undefined) {
      packIds.add(item.archivePackId);
    }
  }
  const transcriptLabel = report.counts.processing === 1 ? 'transcript' : 'transcripts';
  const packSuffix =
    packIds.size > 0
      ? ` across ${packIds.size} ${packIds.size === 1 ? 'pack' : 'packs'}`
      : '';
  return `Queued ${report.counts.processing} ${transcriptLabel}${packSuffix} · server indexing in background`;
}

/** Formats `FactoryIngestReport` as a crisp human-readable terminal summary table. */
export function formatFactoryIngestReportHuman(report: FactoryIngestReport): string {
  const modeLabel = report.dryRun ? 'Dry run' : 'Ingest complete';
  const targetSuffix = report.serverUrl === undefined ? '' : ` (${report.serverUrl})`;
  const queuedSummary = report.dryRun ? undefined : formatQueuedBackgroundSummary(report);
  const lines: string[] = [
    `${modeLabel}${targetSuffix} — discovered ${report.discovered} local transcript(s):`,
    ...(report.dryRun
      ? [`  Would upload: ${report.counts.dryRun}`]
      : [
          `  Ingested:     ${report.counts.ingested}`,
          `  Processing:   ${report.counts.processing}`,
        ]),
    `  Unchanged:    ${report.counts.unchanged}`,
    `  Skipped:      ${report.counts.skipped}`,
    `  Failed:       ${report.counts.failed}`,
  ];

  if (queuedSummary !== undefined) {
    lines.push(`  Status:       ${queuedSummary}`);
  }

  if (!report.dryRun) {
    lines.push(
      `  Totals:       ${report.totals.turnsIngested} turns, ${report.totals.factsWritten} facts, ${report.totals.edgesWritten} edges`,
    );
    const deferredSummary = formatDeferredEmbeddingsSummary(report.totals);
    if (deferredSummary !== undefined) {
      lines.push(`  Deferred embeddings: ${deferredSummary}`);
    }
    if (report.temporalWorkflowIds.length > 0) {
      const preview = report.temporalWorkflowIds.slice(0, 10).join(', ');
      const extra =
        report.temporalWorkflowIds.length > 10
          ? ` (+${report.temporalWorkflowIds.length - 10} more)`
          : '';
      lines.push(`  Workflows:    ${preview}${extra}`);
    }
  }

  const byRepo = new Map<string, number>();
  const skipReasons = new Map<string, number>();
  const failures: IngestFileItemResult[] = [];

  for (const item of report.items) {
    if (item.repo !== undefined && (item.status === 'ingested' || item.status === 'dry_run' || item.status === 'processing')) {
      byRepo.set(item.repo, (byRepo.get(item.repo) ?? 0) + 1);
    }
    if (item.status === 'skipped') {
      const reason = item.reason ?? 'skipped';
      skipReasons.set(reason, (skipReasons.get(reason) ?? 0) + 1);
    }
    if (item.status === 'failed') {
      failures.push(item);
    }
  }

  if (byRepo.size > 0) {
    lines.push('  Repos:');
    for (const [repo, count] of [...byRepo.entries()].toSorted((a, b): number => b[1] - a[1])) {
      lines.push(`    ${repo}: ${count}`);
    }
  }

  if (skipReasons.size > 0) {
    lines.push('  Skip reasons:');
    for (const [reason, count] of [...skipReasons.entries()].toSorted((a, b): number => b[1] - a[1])) {
      lines.push(`    ${reason}: ${count}`);
    }
  }

  if (failures.length > 0) {
    lines.push('  Failures:');
    for (const fail of failures.slice(0, 10)) {
      lines.push(`    ${fail.sessionId} (${fail.filePath}): ${fail.error ?? 'unknown error'}`);
    }
    if (failures.length > 10) {
      lines.push(`    ... +${failures.length - 10} more failures (use --json for full list)`);
    }
  }

  lines.push('');
  return lines.join('\n');
}
