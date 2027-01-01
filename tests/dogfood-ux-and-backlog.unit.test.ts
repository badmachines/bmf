/**
 * @fileoverview Targeted unit tests for dogfooding UX fixes and backlog CLI helpers:
 * - `runBmfDoctor` transparent OAuth token refresh + 4 MCP clients (including Antigravity primary/legacy & Gemini CLI)
 * - `renderPlatformQueuesCard` idle + capped Recent completed (max 5)
 * - `renderTasksReport` deduplicates Ready items out of Unlinked
 * - `loadLocalReviewTomlDefaults` ignores `[review] mode = "auto"`
 * - `dispatchFactoryBacklog` posts `{ tenantId, mode }` to `POST /v1/sessions/:sessionId/dispatch`
 */

import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import type { FetchLike } from '@modelcontextprotocol/sdk/shared/transport.js';

import {
  createBmfUi,
  renderPlatformQueuesCard,
  renderTasksReport,
} from '../src/cli/bmf-ui.js';
import { saveFactoryAuthState } from '../src/cli/factory-auth.js';
import { advanceFactoryTask, dispatchFactoryBacklog } from '../src/cli/factory-backlog.js';
import { runBmfDoctor } from '../src/cli/factory-doctor.js';
import { loadLocalReviewTomlDefaults } from '../src/cli/factory-review.js';
import { runBmfMemorySearch } from '../src/cli/memory-search-cli.js';
import type { WorkGraphFrontierView } from '../src/projections/work-graph-views.js';

async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'bmf-dogfood-ux-'));
  try {
    return await fn(dir);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

function createCaptureUi(): {
  readonly ui: ReturnType<typeof createBmfUi>;
  readonly getOutput: () => string;
} {
  let out = '';
  const ui = createBmfUi({
    isTty: false,
    env: { NO_COLOR: '1' },
    writeStdout: (text: string): void => {
      out += text;
    },
  });
  return {
    ui,
    getOutput: (): string => out,
  };
}

describe('bmf dogfood UX fixes and backlog CLI', () => {
  it('refreshes expired OAuth tokens transparently in bmf doctor and checks all 4 MCP clients', async () => {
    await withTempDir(async (homeDir) => {
      const serverUrl = 'https://factory.badmachines.ai';
      const nowMs = Date.parse('2027-01-01T10:00:00.000Z');
      await saveFactoryAuthState(
        {
          version: 1,
          serverUrl,
          authorizationServerUrl: 'https://badmachines.authkit.app',
          tokenEndpoint: 'https://badmachines.authkit.app/oauth2/token',
          clientId: 'client_test_1',
          accessToken: 'tok_expired_old',
          refreshToken: 'ref_valid_1',
          tokenType: 'Bearer',
          expiresAt: new Date(nowMs - 60_000).toISOString(),
          updatedAt: new Date(nowMs - 3_600_000).toISOString(),
        },
        { homeDir, env: {} },
      );

      // Register all 4 MCP clients: Claude Code, Codex, Antigravity (primary config path), Gemini CLI
      await fs.writeFile(
        path.join(homeDir, '.claude.json'),
        JSON.stringify({ mcpServers: { 'badmachines-factory': { url: `${serverUrl}/v1/mcp` } } }),
      );
      await fs.mkdir(path.join(homeDir, '.codex'), { recursive: true });
      await fs.writeFile(
        path.join(homeDir, '.codex', 'config.toml'),
        `[mcp_servers.badmachines-factory]\nurl = "${serverUrl}/v1/mcp"\n`,
      );
      await fs.mkdir(path.join(homeDir, '.gemini', 'config'), { recursive: true });
      await fs.writeFile(
        path.join(homeDir, '.gemini', 'config', 'mcp_config.json'),
        JSON.stringify({ mcpServers: { 'badmachines-factory': { url: `${serverUrl}/v1/mcp` } } }),
      );
      await fs.writeFile(
        path.join(homeDir, '.gemini', 'settings.json'),
        JSON.stringify({ mcpServers: { 'badmachines-factory': { url: `${serverUrl}/v1/mcp` } } }),
      );

      let refreshCalls = 0;
      const mockFetch: FetchLike = async (input, init) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.includes('/oauth2/token')) {
          refreshCalls += 1;
          return new Response(
            JSON.stringify({
              access_token: 'tok_refreshed_new',
              refresh_token: 'ref_rotated_2',
              expires_in: 3600,
              token_type: 'Bearer',
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        if (url.endsWith('/v1/auth/me')) {
          const authHeader = new Headers(init?.headers).get('authorization');
          if (authHeader !== 'Bearer tok_refreshed_new') {
            return new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 });
          }
          return new Response(
            JSON.stringify({
              ok: true,
              authenticated: true,
              actor: 'alice',
              email: 'alice@example.com',
              tenantId: 'gh-inst_1001',
              role: 'owner',
              authMethod: 'oauth',
              tenants: [],
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        if (url.endsWith('/healthz')) {
          return new Response(
            JSON.stringify({
              ok: true,
              packageVersion: '2.39.0',
              dbOk: true,
              eventBusOk: true,
              temporalOk: true,
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        return new Response(JSON.stringify({ error: 'not found' }), { status: 404 });
      };

      const report = await runBmfDoctor({
        homeDir,
        cwd: homeDir,
        env: { PATH: '' },
        serverUrl,
        fetchFn: mockFetch,
        nowMs: (): number => nowMs,
      });

      assert.equal(refreshCalls, 1);
      const authCheck = report.checks.find((c) => c.id === 'auth');
      assert.ok(authCheck !== undefined);
      assert.equal(authCheck.status, 'pass');
      assert.equal(authCheck.details.authenticated, true);

      const mcpCheck = report.checks.find((c) => c.id === 'mcp-clients');
      assert.ok(mcpCheck !== undefined);
      assert.equal(mcpCheck.status, 'pass');
      assert.equal(mcpCheck.details.totalChecked, 4);
      assert.equal(mcpCheck.details.registeredCount, 4);
    });
  });

  it('shows Idle and caps Recent completed to 5 rows in renderPlatformQueuesCard', () => {
    const { ui, getOutput } = createCaptureUi();
    renderPlatformQueuesCard(ui, {
      ok: true,
      serverUrl: 'https://factory.badmachines.ai',
      namespace: 'default',
      taskQueue: 'factory-v2',
      runningCount: 0,
      workflows: Array.from({ length: 8 }, (_, idx) => ({
        workflowId: `wf-done-${idx}`,
        workflowType: 'memoryIngestWorkflow',
        taskQueue: 'factory-v2',
        status: 'COMPLETED',
        startedAt: `2027-01-01T0${idx}:00:00.000Z`,
      })),
    });
    const text = getOutput();
    assert.match(text, /Idle \(0 active workflows\)/);
    assert.match(text, /Recent completed/);
    assert.match(text, /\+3 earlier/);
    assert.doesNotMatch(text, /wf-done-0\b/);
    assert.match(text, /wf-done-7\b/);
  });

  it('deduplicates Ready items out of Unlinked in renderTasksReport', () => {
    const readyItem = {
      id: '#195',
      title: 'Memory Vault staging',
      state: 'open' as const,
      parentId: null,
      ownedPaths: [],
      blockingCount: 1,
      disjointStatus: 'disjoint' as const,
      conflictingChanges: [],
      conflictingItems: [],
      isLoose: true,
      lifecycle: {
        archetype: 'code' as const,
        state: 'ready' as const,
        blockingReason: null,
        nextAction: { kind: 'open_pr' as const, summary: 'Start work' },
      },
    };
    const uniqueUnlinkedItem = {
      ...readyItem,
      id: '#200',
      title: 'Separate unlinked task',
    };
    const frontier: WorkGraphFrontierView = {
      provider: 'github',
      scope: { project: 'badmachines/factory' },
      truncated: false,
      epics: [],
      ready: [readyItem],
      unlinked: [readyItem, uniqueUnlinkedItem],
      active: [],
      activeItems: [],
      needsVerification: [],
      holds: [],
      blocked: [],
      topUnblockers: [],
    };
    const { ui, getOutput } = createCaptureUi();
    renderTasksReport(ui, frontier);
    const text = getOutput();
    assert.match(text, /Unlinked \(1\)/);
    assert.match(text, /#200/);
    const matches195 = text.match(/#195/g) ?? [];
    assert.equal(matches195.length, 1);
  });

  it('ignores [review] mode = "auto" in loadLocalReviewTomlDefaults', async () => {
    await withTempDir(async (repoDir) => {
      await fs.mkdir(path.join(repoDir, '.badmachines'), { recursive: true });
      await fs.writeFile(
        path.join(repoDir, '.badmachines', 'factory.toml'),
        '[review]\nmode = "auto"\nmax_rounds = 2\n',
      );
      const defaults = await loadLocalReviewTomlDefaults(repoDir);
      assert.equal(defaults.mode, undefined);
    });
  });

  it('posts tenantId and mode in dispatchFactoryBacklog', async () => {
    const calls: { url: string; method: string; body: string | null }[] = [];
    const mockFetch: FetchLike = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      calls.push({
        url,
        method: init?.method ?? 'GET',
        body: typeof init?.body === 'string' ? init.body : null,
      });
      if (url.endsWith('/v1/auth/me')) {
        return new Response(
          JSON.stringify({
            authenticated: true,
            tenantId: 'gh-inst_1001',
            tenants: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          ok: true,
          backlogSessionId: 'ses_backlog_1',
          session: {
            sessionId: 'ses_child_1',
            tenantId: 'gh-inst_1001',
            repo: 'noodlbox/noodlbox-app',
            phase: 'queued',
            stage: 'claimed',
            temporalWorkflowId: 'wf_1',
          },
        }),
        { status: 201, headers: { 'content-type': 'application/json' } },
      );
    };

    const res = await dispatchFactoryBacklog({
      sessionId: 'ses_backlog_1',
      mode: 'verify-only',
      serverUrl: 'https://factory.badmachines.ai',
      token: 'tok_test_123',
      fetchFn: mockFetch,
    });
    assert.equal(res.backlogSessionId, 'ses_backlog_1');
    assert.equal(res.session.sessionId, 'ses_child_1');
    const postCall = calls.find((c) => c.method === 'POST');
    assert.ok(postCall !== undefined);
    assert.ok(postCall.url.endsWith('/v1/sessions/ses_backlog_1/dispatch'));
    assert.deepEqual(JSON.parse(postCall.body ?? '{}'), {
      tenantId: 'gh-inst_1001',
      mode: 'verify-only',
    });
  });

  it('normalizes nested { fact: { factId, ... }, score } and flat memory search items', async () => {
    const report = await runBmfMemorySearch({
      query: 'Incus',
      repo: 'badmachines/factory',
      serverUrl: 'https://factory.badmachines.ai',
      token: 'tok_test_123',
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            ok: true,
            tenantId: 'badmachines',
            facts: [
              {
                fact: {
                  factId: 'run:abc123',
                  kind: 'pitfall',
                  title: 'Incus instance ID constraint',
                  summary: 'Must match RFC 1123',
                  confidence: 0.8,
                },
                score: 0.038,
              },
              {
                id: 'fact:flat1',
                kind: 'workflow_lesson',
                summary: 'Flat format still supported',
                score: 0.5,
              },
            ],
            checkpoints: [
              {
                checkpoint: {
                  id: 'cp:1',
                  commitSha: 'a'.repeat(40),
                  summary: 'Checkpoint summary',
                },
                score: 0.9,
              },
              {
                id: 'cp:2',
                summary: 'Flat checkpoint',
              },
            ],
            sourceCards: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
    });

    assert.equal(report.tenantId, 'badmachines');
    assert.equal(report.facts.length, 2);
    assert.equal(report.facts[0]?.id, 'run:abc123');
    assert.equal(report.facts[0]?.kind, 'pitfall');
    assert.equal(report.facts[0]?.score, 0.038);
    assert.equal(report.facts[0]?.confidence, 0.8);
    assert.equal(report.facts[1]?.id, 'fact:flat1');
    assert.equal(report.facts[1]?.kind, 'workflow_lesson');
    assert.equal(report.checkpoints.length, 2);
    assert.equal(report.checkpoints[0]?.id, 'cp:1');
    assert.equal(report.checkpoints[1]?.id, 'cp:2');
  });

  it('sends nextStage, agentId, and leaseEpoch in advanceFactoryTask and rejects missing fields', async () => {
    const capturedToolCalls: Array<Record<string, unknown>> = [];
    const mcpFetch: FetchLike = async (_input, init) => {
      const rawBody = typeof init?.body === 'string' ? init.body : '';
      const parsedBody: unknown = rawBody.length > 0 ? JSON.parse(rawBody) : {};
      if (parsedBody !== null && typeof parsedBody === 'object' && 'method' in parsedBody) {
        const method = parsedBody.method;
        const id = 'id' in parsedBody ? parsedBody.id : 1;
        if (method === 'initialize') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id,
              result: {
                protocolVersion: '2025-03-26',
                capabilities: { tools: {} },
                serverInfo: { name: 'factory-test', version: '1.0.0' },
              },
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        if (method === 'notifications/initialized') {
          return new Response(null, { status: 202 });
        }
        if (method === 'tools/call' && 'params' in parsedBody) {
          const params = parsedBody.params;
          if (params !== null && typeof params === 'object' && 'arguments' in params) {
            const args = params.arguments;
            if (args !== null && typeof args === 'object' && !Array.isArray(args)) {
              const record: Record<string, unknown> = {};
              for (const [k, v] of Object.entries(args)) {
                record[k] = v;
              }
              capturedToolCalls.push(record);
            }
          }
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id,
              result: {
                content: [{ type: 'text', text: JSON.stringify({ ok: true, stage: 'in_review' }) }],
              },
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
      }
      return new Response(JSON.stringify({ error: 'unexpected' }), { status: 400 });
    };

    await assert.rejects(
      () =>
        advanceFactoryTask({
          serverUrl: 'https://factory.badmachines.ai',
          token: 'tok_test',
          sessionId: 'sess_1',
          stage: 'in_review',
          agentId: '   ',
          leaseEpoch: 1,
          fetchFn: mcpFetch,
        }),
      /Agent ID is required/,
    );
    await assert.rejects(
      () =>
        advanceFactoryTask({
          serverUrl: 'https://factory.badmachines.ai',
          token: 'tok_test',
          sessionId: 'sess_1',
          stage: 'in_review',
          agentId: 'agent_1',
          leaseEpoch: 0,
          fetchFn: mcpFetch,
        }),
      /Lease epoch must be a positive integer/,
    );

    const res = await advanceFactoryTask({
      serverUrl: 'https://factory.badmachines.ai',
      token: 'tok_test',
      tenantId: 'badmachines',
      sessionId: 'sess_1',
      stage: 'in_review',
      agentId: 'agent_1',
      leaseEpoch: 2,
      evidence: 'unit tests green',
      fetchFn: mcpFetch,
    });
    assert.deepEqual(res, { ok: true, stage: 'in_review' });

    const doneRes = await advanceFactoryTask({
      serverUrl: 'https://factory.badmachines.ai',
      token: 'tok_test',
      tenantId: 'badmachines',
      sessionId: 'sess_1',
      stage: 'done',
      agentId: 'agent_1',
      leaseEpoch: 2,
      evidence: 'codex review passed',
      reviewSatisfiedBy: 'byo_mcp',
      fetchFn: mcpFetch,
    });
    assert.deepEqual(doneRes, { ok: true, stage: 'in_review' });

    assert.deepEqual(capturedToolCalls, [
      {
        action: 'advance',
        sessionId: 'sess_1',
        agentId: 'agent_1',
        leaseEpoch: 2,
        nextStage: 'in_review',
        verificationEvidence: 'unit tests green',
      },
      {
        action: 'advance',
        sessionId: 'sess_1',
        agentId: 'agent_1',
        leaseEpoch: 2,
        nextStage: 'done',
        verificationEvidence: 'codex review passed',
        reviewSatisfiedBy: 'byo_mcp',
      },
    ]);
  });
});
