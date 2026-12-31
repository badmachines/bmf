/**
 * @fileoverview Strict Zod v4 schemas, deterministic ID derivation, and cache-safe Zone 1 prefix
 * rendering for version-pinned, source-verified library idiom and anti-pattern cards distilled
 * from `nbx` Hub Dependency Boxes.
 */

import { z } from 'zod';

import { PermanentFactoryError } from './errors.js';
import { sha256Hex } from './hash.js';
import { isSensitiveReadBlockedPath, normalizeRepoPath } from './path-policy.js';
import { gitShaSchema, repoSlugSchema } from './schemas.js';
import { tenantIdSchema } from './tenant-schemas.js';

/** Supported card classifications for `nbx` Hub Dependency Box library guidance. */
export const LIBRARY_IDIOM_CARD_KINDS = ['idiom', 'anti_pattern'] as const;

/** Discriminated card kind distinguishing idiomatic usage from anti-patterns. */
export type LibraryIdiomCardKind = (typeof LIBRARY_IDIOM_CARD_KINDS)[number];

/** Zod schema validating `LibraryIdiomCardKind`. */
export const libraryIdiomCardKindSchema = z.enum(LIBRARY_IDIOM_CARD_KINDS);

/** Canonical symbol tag attached to Stratum 3 Memory Vault facts ingested from `nbx` Hub cards. */
export const LIBRARY_IDIOM_CARD_SYMBOL_TAG = 'nbx:idiom_card';

/** Maximum number of library idiom cards accepted in one Zone 1 batch or prefix render. */
export const MAX_ZONE1_LIBRARY_IDIOM_CARDS = 64;

const NBX_HUB_BOX_REF_RE = /^[a-z][a-z0-9_-]{0,24}:[A-Za-z0-9@._/+:-]{1,220}$/;
const PACKAGE_NAME_RE = /^[A-Za-z0-9@._/-]{1,128}$/;
const PINNED_SEMVER_OR_TAG_RE =
  /^v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PINNED_GIT_SHA_RE = /^[0-9a-f]{7,40}$/i;
const BOX_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const CARD_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/;

const UNPINNED_VERSION_TOKENS: ReadonlySet<string> = new Set([
  'latest',
  'next',
  'canary',
  'nightly',
  'beta',
  'alpha',
  'main',
  'master',
  'head',
  '*',
  'x',
]);

/** Source-verification citation anchoring a library card to a real file and line in a pinned Dependency Box. */
export interface LibraryIdiomSourceCitation {
  readonly filePath: string;
  readonly startLine: number;
  readonly endLine?: number;
  readonly boxDigest?: string;
}

/** Validated, normalized, version-pinned, and source-verified library idiom/anti-pattern card. */
export interface LibraryIdiomCard {
  readonly cardId: string;
  readonly hubRef: string;
  readonly packageName: string;
  readonly version: string;
  readonly cardKind: LibraryIdiomCardKind;
  readonly title: string;
  readonly guidance: string;
  readonly symbol?: string;
  readonly sourceVerified: true;
  readonly sourceCitation: LibraryIdiomSourceCitation;
  readonly doExample?: string;
  readonly dontExample?: string;
  readonly tags: readonly string[];
}

/** Raw input accepted by `libraryIdiomCardInputSchema` (derives deterministic `cardId` when omitted). */
export interface LibraryIdiomCardInput {
  readonly cardId?: string | undefined;
  readonly hubRef: string;
  readonly packageName: string;
  readonly version: string;
  readonly cardKind: LibraryIdiomCardKind;
  readonly title: string;
  readonly guidance: string;
  readonly symbol?: string | undefined;
  readonly sourceVerified: true;
  readonly sourceCitation: {
    readonly filePath: string;
    readonly startLine: number;
    readonly endLine?: number | undefined;
    readonly boxDigest?: string | undefined;
  };
  readonly doExample?: string | undefined;
  readonly dontExample?: string | undefined;
  readonly tags?: readonly string[] | undefined;
}

/** Structural Stratum 3 Memory Vault fact draft assignable directly to `UpsertMemoryGraphFactInput`. */
export interface LibraryIdiomMemoryFactDraft {
  readonly factId: string;
  readonly repo: string;
  readonly tenantId: string;
  readonly kind: 'invariant';
  readonly stratum: 3;
  readonly authorityTier: 'verified_by_tests';
  readonly status: 'active';
  readonly evidenceKind: 'execution_artifact';
  readonly claimFingerprint: string;
  readonly taintLevel: 'execution_verified';
  readonly tainted: false;
  readonly title: string;
  readonly summary: string;
  readonly files: readonly string[];
  readonly symbols: readonly string[];
  readonly baseSha?: string;
  readonly sourceUrl: string;
  readonly provenance: {
    readonly sourceType: 'file';
    readonly artifactId: string;
    readonly artifactSha256?: string;
    readonly baseSha?: string;
    readonly citations: readonly {
      readonly label: string;
      readonly url: string;
      readonly sourceType: 'file';
      readonly filePath: string;
      readonly line: number;
    }[];
  };
  readonly confidence: number;
}

/** Strict Zod schema validating a pinned `nbx` Hub Dependency Box reference. */
export const nbxHubBoxRefSchema = z
  .string()
  .trim()
  .min(3)
  .max(256)
  .refine(
    (value): boolean =>
      !value.startsWith('-') &&
      !value.includes('..') &&
      !/[\0\r\n\s]/.test(value) &&
      NBX_HUB_BOX_REF_RE.test(value),
    'hubRef must be a valid nbx Hub reference (e.g. npm:zod@4.6.7, crate:serde@1.0.219)',
  );

/** Strict Zod schema validating an exact pinned dependency version (rejects ranges, wildcards, and floating tags). */
export const pinnedDependencyVersionSchema = z
  .string()
  .trim()
  .min(1)
  .max(64)
  .refine((value): boolean => {
    const lower = value.toLowerCase();
    if (UNPINNED_VERSION_TOKENS.has(lower)) {
      return false;
    }
    if (/[\0\r\n\s*^~><=|]/.test(value)) {
      return false;
    }
    return PINNED_SEMVER_OR_TAG_RE.test(value) || PINNED_GIT_SHA_RE.test(value);
  }, 'version must be an exact pinned version or commit SHA (floating ranges like ^, ~, *, latest are forbidden)');

/** Strict Zod schema validating the source-verification anchor inside a pinned Dependency Box. */
export const libraryIdiomSourceCitationSchema: z.ZodType<LibraryIdiomSourceCitation> = z
  .strictObject({
    filePath: z
      .string()
      .trim()
      .min(1)
      .max(512)
      .refine((raw): boolean => {
        if (/[\0\r\n]/.test(raw) || raw.startsWith('/') || raw.startsWith('-')) {
          return false;
        }
        const normalized = normalizeRepoPath(raw);
        if (
          normalized.length === 0 ||
          normalized.startsWith('/') ||
          normalized.split('/').includes('..')
        ) {
          return false;
        }
        return !isSensitiveReadBlockedPath(normalized);
      }, 'sourceCitation.filePath must be a safe, non-sensitive relative path without traversal'),
    startLine: z.number().int().min(1).max(1_000_000),
    endLine: z.number().int().min(1).max(1_000_000).optional(),
    boxDigest: z
      .string()
      .trim()
      .regex(BOX_DIGEST_RE, 'boxDigest must be a sha256:<64hex> digest')
      .optional(),
  })
  .superRefine((parsed, ctx): void => {
    if (parsed.endLine !== undefined && parsed.endLine < parsed.startLine) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['endLine'],
        message: 'sourceCitation.endLine must be >= sourceCitation.startLine',
      });
    }
  })
  .transform((parsed): LibraryIdiomSourceCitation => ({
    filePath: normalizeRepoPath(parsed.filePath),
    startLine: parsed.startLine,
    ...(parsed.endLine === undefined ? {} : { endLine: parsed.endLine }),
    ...(parsed.boxDigest === undefined ? {} : { boxDigest: parsed.boxDigest }),
  }));

function sanitizeSingleLineCardText(raw: string): string {
  const withoutControl = raw
    .replaceAll(/[\r\n\t]+/g, ' ')
    .replaceAll('\0', '')
    .replaceAll(/\s+/g, ' ')
    .trim();
  return withoutControl
    .replace(/(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions?/gi, '[redacted-directive]')
    .replace(/<\/?(?:system|assistant|user|instructions?|prompt|tool_call)[^>]*>/gi, '[redacted-tag]')
    .trim();
}

/** Deterministically derives a stable card identifier from pinned package + source coordinates. */
export function deriveLibraryIdiomCardId(params: {
  readonly hubRef: string;
  readonly packageName: string;
  readonly version: string;
  readonly cardKind: LibraryIdiomCardKind;
  readonly title: string;
  readonly symbol?: string;
  readonly filePath: string;
  readonly startLine: number;
}): string {
  const material = [
    params.hubRef.trim().toLowerCase(),
    params.packageName.trim().toLowerCase(),
    params.version.trim(),
    params.cardKind,
    (params.symbol ?? '').trim(),
    params.title.trim().toLowerCase(),
    normalizeRepoPath(params.filePath),
    String(params.startLine),
  ].join('\0');
  return `nbx_card_${sha256Hex(material).slice(0, 20)}`;
}

/** Strict Zod v4 schema validating and normalizing a single version-pinned, source-verified library card. */
export const libraryIdiomCardInputSchema: z.ZodType<LibraryIdiomCard> = z
  .strictObject({
    cardId: z
      .string()
      .trim()
      .regex(CARD_ID_RE, 'cardId must be 2..128 safe identifier characters')
      .optional(),
    hubRef: nbxHubBoxRefSchema,
    packageName: z
      .string()
      .trim()
      .min(1)
      .max(128)
      .refine(
        (value): boolean =>
          !value.includes('..') && !/[\0\r\n\s]/.test(value) && PACKAGE_NAME_RE.test(value),
        'packageName must be a valid package identifier without whitespace or traversal',
      ),
    version: pinnedDependencyVersionSchema,
    cardKind: libraryIdiomCardKindSchema,
    title: z.string().trim().min(1).max(240),
    guidance: z.string().trim().min(1).max(1_000),
    symbol: z
      .string()
      .trim()
      .min(1)
      .max(256)
      .refine((value): boolean => !/[\0\r\n]/.test(value), 'symbol must not contain control bytes')
      .optional(),
    sourceVerified: z.literal(true, {
      message: 'library idiom cards must have sourceVerified=true (unverified cards are rejected)',
    }),
    sourceCitation: libraryIdiomSourceCitationSchema,
    doExample: z.string().trim().min(1).max(240).optional(),
    dontExample: z.string().trim().min(1).max(240).optional(),
    tags: z
      .array(
        z
          .string()
          .trim()
          .min(1)
          .max(48)
          .refine((value): boolean => !/[\0\r\n]/.test(value), 'tag must not contain control bytes'),
      )
      .max(16)
      .optional(),
  })
  .transform((parsed): LibraryIdiomCard => {
    const cleanTitle = sanitizeSingleLineCardText(parsed.title);
    const cleanGuidance = sanitizeSingleLineCardText(parsed.guidance);
    const cleanSymbol =
      parsed.symbol === undefined ? undefined : sanitizeSingleLineCardText(parsed.symbol);
    const cleanDo =
      parsed.doExample === undefined ? undefined : sanitizeSingleLineCardText(parsed.doExample);
    const cleanDont =
      parsed.dontExample === undefined ? undefined : sanitizeSingleLineCardText(parsed.dontExample);
    const dedupedTags = [...new Set((parsed.tags ?? []).map((t): string => t.toLowerCase()))].toSorted();
    const cardId =
      parsed.cardId ??
      deriveLibraryIdiomCardId({
        hubRef: parsed.hubRef,
        packageName: parsed.packageName,
        version: parsed.version,
        cardKind: parsed.cardKind,
        title: cleanTitle,
        ...(cleanSymbol === undefined ? {} : { symbol: cleanSymbol }),
        filePath: parsed.sourceCitation.filePath,
        startLine: parsed.sourceCitation.startLine,
      });

    return {
      cardId,
      hubRef: parsed.hubRef,
      packageName: parsed.packageName,
      version: parsed.version,
      cardKind: parsed.cardKind,
      title: cleanTitle,
      guidance: cleanGuidance,
      ...(cleanSymbol === undefined || cleanSymbol.length === 0 ? {} : { symbol: cleanSymbol }),
      sourceVerified: true,
      sourceCitation: parsed.sourceCitation,
      ...(cleanDo === undefined || cleanDo.length === 0 ? {} : { doExample: cleanDo }),
      ...(cleanDont === undefined || cleanDont.length === 0 ? {} : { dontExample: cleanDont }),
      tags: dedupedTags,
    };
  });

/** Strict Zod schema validating a batch of library idiom cards for Zone 1 ingestion. */
export const ingestLibraryIdiomCardsScopeSchema = z.strictObject({
  tenantId: tenantIdSchema,
  repo: repoSlugSchema,
  baseSha: gitShaSchema.optional(),
});

function compareLibraryIdiomCards(left: LibraryIdiomCard, right: LibraryIdiomCard): number {
  const pkgDiff = left.packageName.localeCompare(right.packageName);
  if (pkgDiff !== 0) {
    return pkgDiff;
  }
  const verDiff = left.version.localeCompare(right.version);
  if (verDiff !== 0) {
    return verDiff;
  }
  const kindDiff = left.cardKind.localeCompare(right.cardKind);
  if (kindDiff !== 0) {
    return kindDiff;
  }
  const titleDiff = left.title.localeCompare(right.title);
  if (titleDiff !== 0) {
    return titleDiff;
  }
  return left.cardId.localeCompare(right.cardId);
}

/** Validates and normalizes a single `LibraryIdiomCardInput`, throwing `PermanentFactoryError` on failure. */
export function parseLibraryIdiomCard(raw: LibraryIdiomCardInput): LibraryIdiomCard {
  const parsed = libraryIdiomCardInputSchema.safeParse(raw);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .map((issue): string => `${issue.path.join('.') || '<card>'}: ${issue.message}`)
      .join('; ');
    throw new PermanentFactoryError(`Invalid library idiom card: ${detail}`);
  }
  return parsed.data;
}

/** Validates, deduplicates by `cardId`, and deterministically sorts a batch of library idiom cards. */
export function parseLibraryIdiomCards(
  rawCards: readonly LibraryIdiomCardInput[],
): readonly LibraryIdiomCard[] {
  if (rawCards.length > MAX_ZONE1_LIBRARY_IDIOM_CARDS) {
    throw new PermanentFactoryError(
      `Too many library idiom cards (${rawCards.length} exceeds cap ${MAX_ZONE1_LIBRARY_IDIOM_CARDS})`,
    );
  }
  const byId = new Map<string, LibraryIdiomCard>();
  for (const rawCard of rawCards) {
    const validated = parseLibraryIdiomCard(rawCard);
    byId.set(validated.cardId, validated);
  }
  return [...byId.values()].toSorted(compareLibraryIdiomCards);
}

/** Converts a validated `LibraryIdiomCard` into a Stratum 3 Memory Vault fact draft for Zone 1 storage. */
export function toLibraryIdiomMemoryFactDraft(params: {
  readonly tenantId: string;
  readonly repo: string;
  readonly baseSha?: string;
  readonly card: LibraryIdiomCard;
}): LibraryIdiomMemoryFactDraft {
  const { card } = params;
  const normalizedRepo = params.repo.trim().toLowerCase();
  const pinnedCoord = `${card.packageName}@${card.version}`;
  const lineRange =
    card.sourceCitation.endLine !== undefined &&
    card.sourceCitation.endLine > card.sourceCitation.startLine
      ? `${card.sourceCitation.startLine}-${card.sourceCitation.endLine}`
      : String(card.sourceCitation.startLine);
  const sourceUrl = `nbx://hub/${encodeURIComponent(card.hubRef)}/${card.sourceCitation.filePath}#L${lineRange}`;
  const digestHex =
    card.sourceCitation.boxDigest === undefined
      ? undefined
      : card.sourceCitation.boxDigest.slice('sha256:'.length);

  const summaryParts: string[] = [card.guidance];
  if (card.doExample !== undefined) {
    summaryParts.push(`Do: \`${card.doExample}\``);
  }
  if (card.dontExample !== undefined) {
    summaryParts.push(`Avoid: \`${card.dontExample}\``);
  }
  summaryParts.push(`Source: ${card.hubRef} (${card.sourceCitation.filePath}:${lineRange})`);

  const symbols = [
    ...new Set([
      LIBRARY_IDIOM_CARD_SYMBOL_TAG,
      card.hubRef,
      pinnedCoord,
      ...(card.symbol === undefined ? [] : [card.symbol]),
      ...card.tags.map((tag): string => `tag:${tag}`),
    ]),
  ];

  const symbolLabel = card.symbol === undefined ? '' : ` (${card.symbol})`;
  return {
    factId: card.cardId,
    repo: normalizedRepo,
    tenantId: params.tenantId.trim(),
    kind: 'invariant',
    stratum: 3,
    authorityTier: 'verified_by_tests',
    status: 'active',
    evidenceKind: 'execution_artifact',
    claimFingerprint: sha256Hex(`${card.cardId}\0${card.guidance}`).slice(0, 64),
    taintLevel: 'execution_verified',
    tainted: false,
    title: `[${card.cardKind}] ${pinnedCoord}${symbolLabel} — ${card.title}`.slice(0, 512),
    summary: summaryParts.join(' | ').slice(0, 8_000),
    files: [card.sourceCitation.filePath],
    symbols,
    ...(params.baseSha === undefined ? {} : { baseSha: params.baseSha.toLowerCase() }),
    sourceUrl,
    provenance: {
      sourceType: 'file',
      artifactId: card.hubRef,
      ...(digestHex === undefined ? {} : { artifactSha256: digestHex }),
      ...(params.baseSha === undefined ? {} : { baseSha: params.baseSha.toLowerCase() }),
      citations: [
        {
          label: `${pinnedCoord} ${card.sourceCitation.filePath}:${lineRange}`,
          url: sourceUrl,
          sourceType: 'file',
          filePath: card.sourceCitation.filePath,
          line: card.sourceCitation.startLine,
        },
      ],
    },
    confidence: 1,
  };
}

/**
 * Formats validated, version-pinned, source-verified library idiom/anti-pattern cards into a
 * deterministic, strictly timestamp-free Markdown section suitable for Memory Vault Zone 1
 * KV-cache-safe prompt prefixes.
 */
export function formatZone1LibraryIdiomCardsMarkdown(params: {
  readonly cards: readonly LibraryIdiomCard[];
  readonly maxLines?: number;
}): {
  readonly markdown: string;
  readonly cardIds: readonly string[];
  readonly lineCount: number;
} {
  const maxLines = Math.max(0, Math.trunc(params.maxLines ?? 60));
  if (params.cards.length === 0 || maxLines < 2) {
    return { markdown: '', cardIds: [], lineCount: 0 };
  }

  const ordered = params.cards.toSorted(compareLibraryIdiomCards);
  const lines: string[] = ['## Pinned Dependency Idiom & Anti-Pattern Cards (`nbx` Hub)'];
  const cardIds: string[] = [];

  for (const card of ordered) {
    if (lines.length >= maxLines) {
      break;
    }
    const pinnedCoord = `${card.packageName}@${card.version}`;
    const symbolSuffix = card.symbol === undefined ? '' : ` (\`${card.symbol}\`)`;
    const lineRange =
      card.sourceCitation.endLine !== undefined &&
      card.sourceCitation.endLine > card.sourceCitation.startLine
        ? `${card.sourceCitation.startLine}-${card.sourceCitation.endLine}`
        : String(card.sourceCitation.startLine);
    const safeTitle = sanitizeSingleLineCardText(card.title);
    const safeGuidance = sanitizeSingleLineCardText(card.guidance).slice(0, 260);
    const exampleParts: string[] = [];
    if (card.doExample !== undefined) {
      exampleParts.push(`do: \`${sanitizeSingleLineCardText(card.doExample).slice(0, 120)}\``);
    }
    if (card.dontExample !== undefined) {
      exampleParts.push(
        `avoid: \`${sanitizeSingleLineCardText(card.dontExample).slice(0, 120)}\``,
      );
    }
    const exampleSuffix = exampleParts.length === 0 ? '' : ` [${exampleParts.join('; ')}]`;
    const digestSuffix =
      card.sourceCitation.boxDigest === undefined
        ? ''
        : ` ${card.sourceCitation.boxDigest.slice(0, 19)}`;

    lines.push(
      `- [${card.cardKind}] **${pinnedCoord}**${symbolSuffix} — ${safeTitle}: ${safeGuidance}${exampleSuffix} (verified: \`${card.hubRef}\` \`${card.sourceCitation.filePath}:${lineRange}\`${digestSuffix})`,
    );
    cardIds.push(card.cardId);
  }

  if (cardIds.length === 0) {
    return { markdown: '', cardIds: [], lineCount: 0 };
  }

  return {
    markdown: lines.join('\n'),
    cardIds,
    lineCount: lines.length,
  };
}
