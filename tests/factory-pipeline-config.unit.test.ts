/**
 * @fileoverview Unit tests for SuperPlane-inspired declarative pipeline configuration
 * (`[[intakes]]`, `[[stages]]`, `pr_activity_lock`, `review_request`, `[merge_confidence]`)
 * and deterministic evaluators wired into `parseRepoFactoryToml`.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { PermanentFactoryError } from '../src/domain/errors.js';
import {
  evaluatePrActivityLock,
  evaluateStageTransition,
  parsePipelineDurationMs,
  parseRepoFactoryToml,
  selectEligibleReviewer,
  type RepoPrActivityLockConfig,
  type RepoReviewRequestConfig,
  type RepoStageConfig,
} from '../src/domain/repo-config.js';

const HEAD_SHA_A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const HEAD_SHA_B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

const FULL_PIPELINE_TOML = `
preset = "rpi"

[[intakes]]
id = "ci-failure-main"
source = "ci_failure"
enabled = true
branch = "main"
dedupe_by = "workflow_id"
rerun_transient_once = true
mode = "read-only"
target_stage = "backlog"
max_simultaneous_runs = 2

[[intakes]]
id = "github-issues"
source = "github_issues"
labels = ["factory", "ready"]
dedupe_by = "issue_number"
mode = "read-only"
target_stage = "backlog"

[[stages]]
id = "backlog"
name = "Backlog"
auto_advance = true
readiness_gate = "require_actionable"
owner_resolution = ["issue_assignee", "codeowners", "blame_substantive", "subsystem", "workload"]

[[stages]]
id = "implement"
name = "Implement"
auto_advance = true
readiness_gate = "require_human_approval"
max_duration = "2h"

[[stages]]
id = "verify"
name = "Verify"
auto_advance = false
pr_activity_lock = { scope = "head_sha", access = "exclusive", max_attempts = 10 }
review_request = { pool = ["alice", "bob", "carol"], exclude_author = true, fallback = "alice", threshold = "critical" }

[merge_confidence]
enabled_checks = ["risk", "performance", "security", "correctness", "reversibility"]
publish_comment = true
publish_check = false
review_threshold = "high"
`;

describe('parseRepoFactoryToml declarative pipeline extension', () => {
  it('parses valid [[intakes]], [[stages]], and [merge_confidence] alongside preset workflows', () => {
    const parsed = parseRepoFactoryToml(FULL_PIPELINE_TOML);
    assert.equal(parsed.preset, 'rpi');
    assert.equal(parsed.workflows?.length, 3);
    assert.equal(parsed.intakes?.length, 2);
    assert.deepEqual(parsed.intakes?.[0], {
      id: 'ci-failure-main',
      source: 'ci_failure',
      enabled: true,
      branch: 'main',
      dedupe_by: 'workflow_id',
      rerun_transient_once: true,
      mode: 'read-only',
      target_stage: 'backlog',
      max_simultaneous_runs: 2,
    });
    assert.equal(parsed.stages?.length, 3);
    assert.deepEqual(parsed.stages?.[2]?.pr_activity_lock, {
      scope: 'head_sha',
      access: 'exclusive',
      max_attempts: 10,
    });
    assert.deepEqual(parsed.stages?.[2]?.review_request, {
      pool: ['alice', 'bob', 'carol'],
      exclude_author: true,
      fallback: 'alice',
      threshold: 'critical',
    });
    assert.deepEqual(parsed.merge_confidence, {
      enabled_checks: ['risk', 'performance', 'security', 'correctness', 'reversibility'],
      publish_comment: true,
      publish_check: false,
      review_threshold: 'high',
    });
  });

  it('rejects non-read-only intake mode, duplicate IDs, and dangling target_stage', () => {
    assert.throws(
      () =>
        parseRepoFactoryToml(`
[[intakes]]
id = "bad-mode"
source = "ci_failure"
dedupe_by = "workflow_id"
mode = "propose-patch"
target_stage = "backlog"
`),
      PermanentFactoryError,
    );

    assert.throws(
      () =>
        parseRepoFactoryToml(`
[[intakes]]
id = "dup"
source = "ci_failure"
dedupe_by = "workflow_id"
mode = "read-only"
target_stage = "backlog"

[[intakes]]
id = "dup"
source = "sentry_exceptions"
dedupe_by = "alert_fingerprint"
mode = "read-only"
target_stage = "backlog"
`),
      PermanentFactoryError,
    );

    assert.throws(
      () =>
        parseRepoFactoryToml(`
[[stages]]
id = "dup-stage"
auto_advance = true

[[stages]]
id = "dup-stage"
auto_advance = false
`),
      PermanentFactoryError,
    );

    assert.throws(
      () =>
        parseRepoFactoryToml(`
[[intakes]]
id = "ci"
source = "ci_failure"
dedupe_by = "workflow_id"
mode = "read-only"
target_stage = "missing"

[[stages]]
id = "backlog"
auto_advance = true
`),
      PermanentFactoryError,
    );
  });

  it('rejects duplicate owner_resolution/enabled_checks, fallback outside pool, bad bounds, and operator keys', () => {
    assert.throws(
      () =>
        parseRepoFactoryToml(`
[[stages]]
id = "backlog"
auto_advance = true
owner_resolution = ["codeowners", "codeowners"]
`),
      PermanentFactoryError,
    );

    assert.throws(
      () =>
        parseRepoFactoryToml(`
[merge_confidence]
enabled_checks = ["risk", "risk"]
publish_comment = true
publish_check = false
`),
      PermanentFactoryError,
    );

    assert.throws(
      () =>
        parseRepoFactoryToml(`
[[stages]]
id = "verify"
auto_advance = false
review_request = { pool = ["alice", "bob"], exclude_author = true, fallback = "mallory", threshold = "high" }
`),
      PermanentFactoryError,
    );

    assert.throws(
      () =>
        parseRepoFactoryToml(`
[[stages]]
id = "verify"
auto_advance = false
max_duration = "30s"
`),
      PermanentFactoryError,
    );

    assert.throws(
      () =>
        parseRepoFactoryToml(`
[[stages]]
id = "verify"
auto_advance = false
max_duration = "25h"
`),
      PermanentFactoryError,
    );

    assert.throws(
      () =>
        parseRepoFactoryToml(`
[[stages]]
id = "verify"
auto_advance = false
pr_activity_lock = { scope = "head_sha", access = "exclusive", max_attempts = 21 }
`),
      PermanentFactoryError,
    );

    assert.throws(
      () =>
        parseRepoFactoryToml(`
[[intakes]]
id = "evil"
source = "webhook"
dedupe_by = "event_id"
mode = "read-only"
target_stage = "backlog"
secrets = ["nope"]
`),
      PermanentFactoryError,
    );
  });
});

describe('pipeline duration and runtime evaluators', () => {
  it('parses bounded pipeline durations strictly', () => {
    assert.equal(parsePipelineDurationMs('60s'), 60_000);
    assert.equal(parsePipelineDurationMs('15m'), 900_000);
    assert.equal(parsePipelineDurationMs('2h'), 7_200_000);
    assert.equal(parsePipelineDurationMs('24h'), 86_400_000);
    assert.throws(() => parsePipelineDurationMs('59s'), PermanentFactoryError);
    assert.throws(() => parsePipelineDurationMs('25h'), PermanentFactoryError);
    assert.throws(() => parsePipelineDurationMs('0m'), PermanentFactoryError);
    assert.throws(() => parsePipelineDurationMs('2d'), PermanentFactoryError);
  });

  it('evaluates stage transitions with readiness gates, human approval, and auto_advance', () => {
    const stages: readonly RepoStageConfig[] = [
      { id: 'backlog', auto_advance: true, readiness_gate: 'require_actionable' },
      { id: 'implement', auto_advance: true, readiness_gate: 'require_human_approval' },
      { id: 'verify', auto_advance: false },
      { id: 'done', auto_advance: true },
    ];

    assert.deepEqual(
      evaluateStageTransition({
        stages,
        currentStageId: 'backlog',
        readinessPassed: false,
        humanApproved: false,
      }),
      { action: 'hold', reason: 'readiness_required' },
    );
    assert.deepEqual(
      evaluateStageTransition({
        stages,
        currentStageId: 'backlog',
        readinessPassed: true,
        humanApproved: false,
      }),
      { action: 'advance', nextStageId: 'implement' },
    );
    assert.deepEqual(
      evaluateStageTransition({
        stages,
        currentStageId: 'implement',
        readinessPassed: true,
        humanApproved: false,
      }),
      { action: 'hold', reason: 'human_approval_required' },
    );
    assert.deepEqual(
      evaluateStageTransition({
        stages,
        currentStageId: 'implement',
        readinessPassed: true,
        humanApproved: true,
      }),
      { action: 'advance', nextStageId: 'verify' },
    );
    assert.deepEqual(
      evaluateStageTransition({
        stages,
        currentStageId: 'verify',
        readinessPassed: true,
        humanApproved: true,
      }),
      { action: 'hold', reason: 'auto_advance_disabled' },
    );
    assert.deepEqual(
      evaluateStageTransition({
        stages,
        currentStageId: 'done',
        readinessPassed: true,
        humanApproved: true,
      }),
      { action: 'complete' },
    );
    assert.throws(
      () =>
        evaluateStageTransition({
          stages,
          currentStageId: 'unknown',
          readinessPassed: true,
          humanApproved: true,
        }),
      PermanentFactoryError,
    );
  });

  it('enforces revision-bound exclusive PR activity locks and attempt limits', () => {
    const exclusivePolicy: RepoPrActivityLockConfig = {
      scope: 'head_sha',
      access: 'exclusive',
      max_attempts: 3,
    };
    const sharedPolicy: RepoPrActivityLockConfig = {
      scope: 'head_sha',
      access: 'shared',
      max_attempts: 3,
    };

    assert.deepEqual(
      evaluatePrActivityLock({
        policy: exclusivePolicy,
        requestedHeadSha: HEAD_SHA_A,
        attemptCount: 0,
      }),
      { granted: true },
    );
    assert.deepEqual(
      evaluatePrActivityLock({
        policy: exclusivePolicy,
        requestedHeadSha: HEAD_SHA_A,
        attemptCount: 3,
      }),
      { granted: false, reason: 'attempt_limit_reached' },
    );
    assert.deepEqual(
      evaluatePrActivityLock({
        policy: exclusivePolicy,
        requestedHeadSha: HEAD_SHA_A,
        attemptCount: 1,
        activeLock: { headSha: HEAD_SHA_A, holderId: 'run_1', access: 'exclusive' },
      }),
      { granted: false, reason: 'exclusive_lock_held' },
    );
    assert.deepEqual(
      evaluatePrActivityLock({
        policy: exclusivePolicy,
        requestedHeadSha: HEAD_SHA_B,
        attemptCount: 1,
        activeLock: { headSha: HEAD_SHA_A, holderId: 'run_1', access: 'exclusive' },
      }),
      { granted: false, reason: 'stale_revision' },
    );
    assert.deepEqual(
      evaluatePrActivityLock({
        policy: sharedPolicy,
        requestedHeadSha: HEAD_SHA_A.toUpperCase(),
        attemptCount: 1,
        activeLock: { headSha: HEAD_SHA_A, holderId: 'run_1', access: 'shared' },
      }),
      { granted: true },
    );
    assert.throws(
      () =>
        evaluatePrActivityLock({
          policy: exclusivePolicy,
          requestedHeadSha: 'not-a-sha',
          attemptCount: 0,
        }),
      PermanentFactoryError,
    );
  });

  it('selects reviewers strictly within allowlisted pool while excluding PR author', () => {
    const policy: RepoReviewRequestConfig = {
      pool: ['Alice', 'Bob'],
      exclude_author: true,
      fallback: 'Alice',
      threshold: 'critical',
    };

    assert.deepEqual(
      selectEligibleReviewer({
        policy,
        prAuthor: 'alice',
        candidates: ['mallory', 'ALICE', 'bob'],
      }),
      { reviewer: 'Bob', usedFallback: false },
    );
    assert.deepEqual(
      selectEligibleReviewer({
        policy,
        prAuthor: 'bob',
        candidates: ['outsider'],
      }),
      { reviewer: 'Alice', usedFallback: true },
    );
    assert.deepEqual(
      selectEligibleReviewer({
        policy,
        prAuthor: 'alice',
        candidates: ['alice', 'outsider'],
      }),
      { reviewer: null, usedFallback: false },
    );
  });
});
