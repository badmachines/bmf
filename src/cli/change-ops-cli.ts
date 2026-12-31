/**
 * @fileoverview Stateless `bmf review findings` handler talking solely to
 * provider-agnostic `ChangeReviewHostPort` and pure domain formatters.
 * (`reap` was retired cleanly — `ws finish` owns local worktree cleanup.)
 */

import {
  formatWorkerFixBrief,
  isReviewStale,
  parseChangeReference,
  type ChangeReviewHostPort,
  type ChangeReviewSnapshot,
} from '../domain/change-ops.js';

export type ChangeReviewHostPortResolver = (provider: string) => ChangeReviewHostPort;

/** I/O hooks accepted by `runReviewFindingsMode`. */
export interface ChangeOpsCliIo {
  readonly writeStdout: (text: string) => void;
  readonly resolveHostPort: ChangeReviewHostPortResolver;
  readonly renderFindings?: (snapshot: ChangeReviewSnapshot) => void;
}

const section = (title: string, rows: readonly string[]): readonly string[] => [
  '',
  title,
  ...(rows.length === 0 ? ['  (none)'] : rows),
];

/** Formats a `ChangeReviewSnapshot` into a concise plain-text report. */
export function formatPrFindingsReport(snapshot: ChangeReviewSnapshot): string {
  const header = [
    `PR #${snapshot.changeNumber} (${snapshot.repo}) [${snapshot.state}] head=${snapshot.headSha?.slice(0, 12) ?? 'unknown'} checks=${snapshot.checks.overall} (${snapshot.checks.total} total, ${snapshot.checks.failing} failing, ${snapshot.checks.pending} pending)`,
    ...(snapshot.title === undefined ? [] : [`Title: ${snapshot.title}`]),
  ];
  if (snapshot.review === null) {
    return `${[...header, 'Review: (no Factory review found)'].join('\n')}\n`;
  }
  const review = snapshot.review;
  const staleSuffix = isReviewStale(review.reviewedCommit, snapshot.headSha) ? ' [STALE]' : '';
  return `${[
    ...header,
    `Review: ${review.verdict} commit=${review.reviewedCommit?.slice(0, 12) ?? 'unknown'}${staleSuffix} actionable=${review.actionableCount}/${review.findings.length}`,
    ...(review.summary.length === 0 ? [] : [`Summary: ${review.summary}`]),
    ...section(
      `FINDINGS (${review.findings.length})`,
      review.findings.map(
        (finding) =>
          `  #${finding.id} [${finding.severity}]${finding.location.length > 0 ? ` \`${finding.location}\`` : ''}${finding.category.length > 0 ? ` (${finding.category})` : ''} — ${finding.body}${finding.remedy === null ? '' : ` | Remedy: ${finding.remedy}`}`,
      ),
    ),
  ].join('\n')}\n`;
}

/** Executes `bmf review findings <PR_NUMBER_OR_URL> [--repo owner/repo] [--brief] [--json]`. */
export async function runReviewFindingsMode(
  opts: {
    readonly provider: string;
    readonly repo?: string;
    readonly rawPr: string;
    readonly brief: boolean;
    readonly json: boolean;
  },
  io: ChangeOpsCliIo,
): Promise<number> {
  const ref = parseChangeReference(opts.rawPr, opts.repo);
  const snapshot = await io.resolveHostPort(opts.provider).fetchChangeReview(
    ref.repo,
    ref.changeNumber,
  );
  const stale =
    snapshot.review !== null && isReviewStale(snapshot.review.reviewedCommit, snapshot.headSha);
  const briefText =
    snapshot.review === null
      ? null
      : formatWorkerFixBrief(snapshot.changeNumber, snapshot.review, snapshot.headSha);

  if (opts.json) {
    io.writeStdout(
      `${JSON.stringify({ ...snapshot, stale, ...(opts.brief ? { brief: briefText } : {}) }, null, 2)}\n`,
    );
    return 0;
  }

  if (opts.brief) {
    io.writeStdout(
      briefText ??
        `PR #${snapshot.changeNumber}: no Factory review found (state=${snapshot.state}, head=${snapshot.headSha?.slice(0, 12) ?? 'unknown'})\n`,
    );
    return 0;
  }

  if (io.renderFindings !== undefined) {
    io.renderFindings(snapshot);
    return 0;
  }

  io.writeStdout(formatPrFindingsReport(snapshot));
  return 0;
}
