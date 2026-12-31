/**
 * @fileoverview Zero-DIY MCP client setup & removal backed by `add-mcp@2.8.0`.
 * Supports 28 coding agents (Claude Code, Cursor, Codex, Antigravity, VS Code,
 * Windsurf, OpenCode, Gemini CLI, Zed, etc.) with native JSON/JSONC/TOML/YAML
 * merging, global auto-detection, secret-free OAuth 2.1 defaults, and strict
 * secret redaction in reports.
 */

import fs from 'node:fs/promises';

import {
  agents as addMcpAgents,
  detectGlobalAgents,
  getAgentTypes,
  removeServer,
  upsertServer,
  type AgentType,
  type InstallOptions,
  type InstallResult,
  type McpServerConfig,
  type RemoveServerResult,
} from 'add-mcp';

import { PermanentFactoryError } from '../domain/errors.js';

export const DEFAULT_MEMORY_MCP_BASE_URL = 'https://factory.badmachines.ai';
export const MEMORY_INIT_SERVER_NAME_RE = /^[A-Za-z0-9_-]{1,64}$/;
export const DEFAULT_MEMORY_INIT_SERVER_NAME = 'badmachines-factory';

export const PRIMARY_MCP_AGENTS: readonly AgentType[] = [
  'claude-code',
  'cursor',
  'codex',
  'antigravity',
];

export const POPULAR_MCP_AGENTS: readonly AgentType[] = [
  'claude-code',
  'cursor',
  'codex',
  'antigravity',
  'vscode',
  'windsurf',
  'opencode',
  'gemini-cli',
  'zed',
];

export type MemoryInitClient = AgentType;
export type MemoryInitClientSelection = AgentType | 'auto' | 'all';
export type McpConfigFormat = 'json' | 'yaml' | 'yaml-1.1' | 'toml';

/** Metadata for one supported MCP client agent. */
export interface McpAgentMeta {
  readonly displayName: string;
  readonly configPath: string;
  readonly format: McpConfigFormat;
}

/** Injectable adapter wrapping `add-mcp` for deterministic unit testing. */
export interface McpInstallerAdapter {
  readonly detectGlobalAgents: () => Promise<readonly AgentType[]>;
  readonly getAgentMeta: (agent: AgentType) => McpAgentMeta;
  readonly upsertServer: (
    agent: AgentType,
    serverName: string,
    config: McpServerConfig,
    options?: InstallOptions,
  ) => InstallResult;
  readonly removeServer: (
    agent: AgentType,
    serverName: string,
    options?: InstallOptions,
  ) => RemoveServerResult;
}

/** Returns all `add-mcp` agent IDs that support remote HTTP MCP servers. */
export function getSupportedHttpMcpAgents(): readonly AgentType[] {
  return getAgentTypes().filter((id): boolean =>
    addMcpAgents[id].supportedTransports.includes('http'),
  );
}

/** Type guard verifying that a string names an HTTP-capable `add-mcp` agent. */
export function isSupportedHttpMcpAgent(value: string): value is AgentType {
  const normalized = value.trim().toLowerCase();
  return getSupportedHttpMcpAgents().some((id): boolean => id === normalized);
}

/** Resolves an HTTP-capable `AgentType` from raw CLI input, throwing on unknown values. */
export function parseHttpMcpAgent(value: string): AgentType {
  const normalized = value.trim().toLowerCase();
  const matched = getSupportedHttpMcpAgents().find((id): boolean => id === normalized);
  if (matched === undefined) {
    throw new PermanentFactoryError(
      `Unsupported MCP agent '${value}'. Supported HTTP agents: ${getSupportedHttpMcpAgents().join(', ')}`,
    );
  }
  return matched;
}

/** Creates the default production adapter backed directly by `add-mcp`. */
export function createAddMcpInstaller(): McpInstallerAdapter {
  return {
    detectGlobalAgents: async (): Promise<readonly AgentType[]> => detectGlobalAgents(),
    getAgentMeta: (agent: AgentType): McpAgentMeta => {
      const entry = addMcpAgents[agent];
      return {
        displayName: entry.displayName,
        configPath: entry.configPath,
        format: entry.format,
      };
    },
    upsertServer: (
      agent: AgentType,
      serverName: string,
      config: McpServerConfig,
      options?: InstallOptions,
    ): InstallResult => upsertServer(agent, serverName, config, options),
    removeServer: (
      agent: AgentType,
      serverName: string,
      options?: InstallOptions,
    ): RemoveServerResult => removeServer(agent, serverName, options),
  };
}

/** Detects globally installed coding agents that support HTTP MCP servers. */
export async function detectInstalledMcpAgents(
  installer: McpInstallerAdapter = createAddMcpInstaller(),
): Promise<readonly AgentType[]> {
  const detected = await installer.detectGlobalAgents();
  const supported = new Set<AgentType>(getSupportedHttpMcpAgents());
  return detected.filter((agent): boolean => supported.has(agent));
}

/** Per-client install result returned by `runMemoryInit` (never contains plaintext secrets). */
export interface MemoryInitClientResult {
  readonly client: AgentType;
  readonly displayName: string;
  readonly configPath: string;
  readonly format: McpConfigFormat;
  readonly action: 'wrote' | 'dry-run';
  readonly url: string;
  readonly redactedHeaders?: Readonly<Record<string, string>>;
}

/** Full report emitted by `runMemoryInit`. */
export interface MemoryInitReport {
  readonly ok: true;
  readonly mcpUrl: string;
  readonly serverName: string;
  readonly tenantId?: string;
  readonly dryRun: boolean;
  readonly local: boolean;
  readonly clients: readonly MemoryInitClientResult[];
}

/** Inputs accepted by `runMemoryInit`. */
export interface RunMemoryInitInput {
  readonly mcpUrl?: string;
  readonly token?: string;
  readonly tenantId?: string;
  readonly client?: MemoryInitClientSelection;
  readonly agents?: readonly AgentType[];
  readonly serverName?: string;
  readonly dryRun?: boolean;
  readonly local?: boolean;
  readonly cwd?: string;
  readonly installer?: McpInstallerAdapter;
}

/** Per-client removal result returned by `runMemoryUninstall`. */
export interface MemoryUninstallClientResult {
  readonly client: AgentType;
  readonly displayName: string;
  readonly configPath: string;
  readonly removed: boolean;
}

/** Full report emitted by `runMemoryUninstall`. */
export interface MemoryUninstallReport {
  readonly ok: true;
  readonly serverName: string;
  readonly local: boolean;
  readonly clients: readonly MemoryUninstallClientResult[];
}

/** Inputs accepted by `runMemoryUninstall`. */
export interface RunMemoryUninstallInput {
  readonly client?: MemoryInitClientSelection;
  readonly agents?: readonly AgentType[];
  readonly serverName?: string;
  readonly local?: boolean;
  readonly cwd?: string;
  readonly installer?: McpInstallerAdapter;
}

/** Normalizes a control-plane or MCP URL to `<origin><path>/v1/mcp` (`http:`/`https:` only). */
export function normalizeMemoryMcpUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch (err) {
    throw new PermanentFactoryError(
      `Invalid '--url' value '${rawUrl}': must be a valid http:// or https:// URL`,
      { cause: err },
    );
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new PermanentFactoryError(
      `Invalid '--url' scheme '${parsed.protocol}': only http:// and https:// are allowed`,
    );
  }
  parsed.search = '';
  parsed.hash = '';
  const trimmedPath = parsed.pathname.replace(/\/+$/, '');
  parsed.pathname = trimmedPath.endsWith('/v1/mcp') ? trimmedPath : `${trimmedPath}/v1/mcp`;
  return parsed.toString();
}

function buildInstallOptions(local: boolean, cwd: string | undefined): InstallOptions | undefined {
  if (!local && cwd === undefined) {
    return undefined;
  }
  return {
    ...(local ? { local: true } : {}),
    ...(cwd === undefined ? {} : { cwd }),
  };
}

async function resolveTargetAgents(
  explicitAgents: readonly AgentType[] | undefined,
  selection: MemoryInitClientSelection,
  installer: McpInstallerAdapter,
): Promise<readonly AgentType[]> {
  if (explicitAgents !== undefined) {
    return explicitAgents;
  }
  if (selection === 'all') {
    return PRIMARY_MCP_AGENTS;
  }
  if (selection === 'auto') {
    return detectInstalledMcpAgents(installer);
  }
  return [selection];
}

function buildServerHeaders(
  token: string | undefined,
  tenantId: string | undefined,
): Record<string, string> | undefined {
  const headers: Record<string, string> = {};
  if (token !== undefined && token.trim().length > 0) {
    headers['Authorization'] = `Bearer ${token.trim()}`;
  }
  if (tenantId !== undefined && tenantId.trim().length > 0) {
    headers['X-Factory-Tenant-Id'] = tenantId.trim();
  }
  return Object.keys(headers).length > 0 ? headers : undefined;
}

function buildRedactedHeaders(
  token: string | undefined,
  tenantId: string | undefined,
): Record<string, string> | undefined {
  const headers: Record<string, string> = {};
  if (token !== undefined && token.trim().length > 0) {
    headers['Authorization'] = 'Bearer <redacted>';
  }
  if (tenantId !== undefined && tenantId.trim().length > 0) {
    headers['X-Factory-Tenant-Id'] = tenantId.trim();
  }
  return Object.keys(headers).length > 0 ? headers : undefined;
}

/**
 * Registers the Badmachines Factory HTTP MCP endpoint across selected or detected
 * coding agents using `add-mcp`. Writes by default unless `dryRun` is `true`.
 * Never returns plaintext tokens in the emitted report.
 */
export async function runMemoryInit(input: RunMemoryInitInput = {}): Promise<MemoryInitReport> {
  const installer = input.installer ?? createAddMcpInstaller();
  const mcpUrl = normalizeMemoryMcpUrl(input.mcpUrl ?? DEFAULT_MEMORY_MCP_BASE_URL);
  const serverName = input.serverName ?? DEFAULT_MEMORY_INIT_SERVER_NAME;
  if (!MEMORY_INIT_SERVER_NAME_RE.test(serverName)) {
    throw new PermanentFactoryError(
      `Invalid '--server-name' value '${serverName}' (expected /^[A-Za-z0-9_-]{1,64}$/)`,
    );
  }
  const dryRun = input.dryRun ?? false;
  const local = input.local ?? false;
  const targetAgents = await resolveTargetAgents(input.agents, input.client ?? 'auto', installer);
  const headers = buildServerHeaders(input.token, input.tenantId);
  const redactedHeaders = buildRedactedHeaders(input.token, input.tenantId);
  const serverConfig: McpServerConfig = {
    type: 'http',
    url: mcpUrl,
    ...(headers === undefined ? {} : { headers }),
  };
  const installOptions = buildInstallOptions(local, input.cwd);
  const hasSecretToken = input.token !== undefined && input.token.trim().length > 0;

  const clients: MemoryInitClientResult[] = [];
  for (const agent of targetAgents) {
    const meta = installer.getAgentMeta(agent);
    let resolvedPath = meta.configPath;
    if (!dryRun) {
      const result = installer.upsertServer(agent, serverName, serverConfig, installOptions);
      if (!result.success) {
        throw new PermanentFactoryError(
          `Failed to configure MCP server '${serverName}' for ${meta.displayName}: ${result.error ?? 'unknown error'}`,
        );
      }
      resolvedPath = result.path;
      if (hasSecretToken) {
        await fs.chmod(result.path, 0o600).catch((): void => undefined);
      }
    }
    clients.push({
      client: agent,
      displayName: meta.displayName,
      configPath: resolvedPath,
      format: meta.format,
      action: dryRun ? 'dry-run' : 'wrote',
      url: mcpUrl,
      ...(redactedHeaders === undefined ? {} : { redactedHeaders }),
    });
  }

  return {
    ok: true,
    mcpUrl,
    serverName,
    ...(input.tenantId === undefined ? {} : { tenantId: input.tenantId }),
    dryRun,
    local,
    clients,
  };
}

/** Removes the Badmachines Factory MCP server entry from selected or detected coding agents. */
export async function runMemoryUninstall(
  input: RunMemoryUninstallInput = {},
): Promise<MemoryUninstallReport> {
  const installer = input.installer ?? createAddMcpInstaller();
  const serverName = input.serverName ?? DEFAULT_MEMORY_INIT_SERVER_NAME;
  if (!MEMORY_INIT_SERVER_NAME_RE.test(serverName)) {
    throw new PermanentFactoryError(
      `Invalid '--server-name' value '${serverName}' (expected /^[A-Za-z0-9_-]{1,64}$/)`,
    );
  }
  const local = input.local ?? false;
  const targetAgents = await resolveTargetAgents(input.agents, input.client ?? 'auto', installer);
  const installOptions = buildInstallOptions(local, input.cwd);

  const clients: MemoryUninstallClientResult[] = [];
  for (const agent of targetAgents) {
    const meta = installer.getAgentMeta(agent);
    const result = installer.removeServer(agent, serverName, installOptions);
    if (!result.success) {
      throw new PermanentFactoryError(
        `Failed to remove MCP server '${serverName}' from ${meta.displayName}: ${result.error ?? 'unknown error'}`,
      );
    }
    clients.push({
      client: agent,
      displayName: meta.displayName,
      configPath: result.path,
      removed: result.removed,
    });
  }

  return {
    ok: true,
    serverName,
    local,
    clients,
  };
}

/** Formats a concise human-readable summary of `runMemoryInit` output (zero plaintext secrets). */
export function formatMemoryInitReportHuman(report: MemoryInitReport): string {
  if (report.clients.length === 0) {
    return [
      `No supported coding agents detected automatically.`,
      `Connect manually with: npx add-mcp ${report.mcpUrl} -n ${report.serverName}`,
      `Or specify an agent:   badmachines-worker memory init --client <claude-code|cursor|codex|antigravity|...>`,
      '',
    ].join('\n');
  }
  const scopeLabel = report.local ? ' (project-local)' : '';
  const modeLabel = report.dryRun ? 'Dry run — would configure' : 'Configured';
  const lines: string[] = [
    `${modeLabel} ${report.serverName} (${report.mcpUrl})${scopeLabel}:`,
  ];
  for (const entry of report.clients) {
    const verb = entry.action === 'wrote' ? 'wrote' : 'would write';
    lines.push(`  [${entry.displayName}] ${verb} -> ${entry.configPath} (${entry.format})`);
  }
  lines.push('');
  return lines.join('\n');
}

/** Formats a concise human-readable summary of `runMemoryUninstall` output. */
export function formatMemoryUninstallReportHuman(report: MemoryUninstallReport): string {
  if (report.clients.length === 0) {
    return `No supported coding agents detected for removal.\n`;
  }
  const lines: string[] = [`Removed ${report.serverName}:`];
  for (const entry of report.clients) {
    lines.push(
      `  [${entry.displayName}] ${entry.removed ? 'removed' : 'not present'} -> ${entry.configPath}`,
    );
  }
  lines.push('');
  return lines.join('\n');
}
