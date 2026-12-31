/**
 * @fileoverview Pure read-only MCP tool pattern validator shared by `.badmachines/factory.toml`
 * schema validation.
 */

import { PermanentFactoryError } from '../domain/errors.js';

const TOOL_PATTERN_SAFE_RE = /^[A-Za-z0-9_.*:/-]{1,128}$/;

const READ_ONLY_TOOL_VERBS: ReadonlySet<string> = new Set([
  'get',
  'list',
  'query',
  'search',
  'read',
  'fetch',
  'describe',
  'find',
  'lookup',
  'inspect',
  'show',
  'view',
  'stat',
  'stats',
  'count',
  'head',
  'diff',
  'blame',
  'log',
  'logs',
  'trace',
  'traces',
  'explain',
  'health',
  'info',
  'whoami',
]);

const UNSAFE_WRITE_EXEC_TOOL_TOKENS: ReadonlySet<string> = new Set([
  'delete',
  'create',
  'update',
  'write',
  'put',
  'post',
  'patch',
  'exec',
  'run',
  'execute',
  'remove',
  'destroy',
  'drop',
  'mutate',
  'upsert',
  'modify',
  'send',
  'merge',
  'close',
  'approve',
  'trigger',
  'dispatch',
  'push',
  'commit',
  'set',
  'add',
  'edit',
  'apply',
  'rm',
  'mv',
  'chmod',
  'upload',
  'publish',
  'grant',
  'revoke',
  'bash',
  'shell',
  'eval',
  'resolve',
]);

function tokenizeToolIdentifier(value: string): string[] {
  const tokens: string[] = [];
  for (const part of value.split(/[-_.*:/]+/)) {
    if (part.length === 0) {
      continue;
    }
    const splitCamel = part
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2');
    for (const token of splitCamel.split(' ')) {
      if (token.length > 0) {
        tokens.push(token.toLowerCase());
      }
    }
  }
  return tokens;
}

/**
 * Validates that every MCP tool pattern is non-empty, whitespace-free, not a bare `*`
 * wildcard, contains no mutating/exec tokens across separator or camelCase boundaries,
 * and starts its action segment with an explicitly allowlisted read-only verb.
 */
export function validateReadOnlyMcpToolPatterns(
  patterns: readonly string[],
): readonly string[] {
  if (patterns.length === 0) {
    throw new PermanentFactoryError('MCP server allowedTools must contain at least one pattern');
  }
  const validated: string[] = [];
  for (const rawPattern of patterns) {
    if (/\s/.test(rawPattern) || rawPattern.length === 0) {
      throw new PermanentFactoryError(
        `Invalid read-only MCP tool pattern '${rawPattern}': must be non-empty without whitespace`,
      );
    }
    if (rawPattern === '*' || rawPattern.startsWith('*') || /^[*.:/_-]+$/.test(rawPattern)) {
      throw new PermanentFactoryError(
        `Forbidden wildcard MCP tool pattern '${rawPattern}': bare '*' wildcards are rejected`,
      );
    }
    if (!TOOL_PATTERN_SAFE_RE.test(rawPattern)) {
      throw new PermanentFactoryError(
        `Invalid MCP tool pattern '${rawPattern}': unsupported characters`,
      );
    }
    if (/[A-Za-z0-9]\*/.test(rawPattern)) {
      throw new PermanentFactoryError(
        `Forbidden wildcard MCP tool pattern '${rawPattern}': '*' must follow a separator`,
      );
    }
    const allTokens = tokenizeToolIdentifier(rawPattern);
    const unsafeToken = allTokens.find((token): boolean => UNSAFE_WRITE_EXEC_TOOL_TOKENS.has(token));
    if (unsafeToken !== undefined) {
      throw new PermanentFactoryError(
        `Forbidden write/exec MCP tool pattern '${rawPattern}': contains disallowed token '${unsafeToken}'`,
      );
    }
    const segments = rawPattern.split(/[.:/]/);
    const actionSegment = segments.at(-1) ?? '';
    const actionTokens = tokenizeToolIdentifier(actionSegment);
    const leadVerb = actionTokens[0];
    if (leadVerb === undefined || !READ_ONLY_TOOL_VERBS.has(leadVerb)) {
      throw new PermanentFactoryError(
        `Forbidden non-read-only MCP tool pattern '${rawPattern}': action must start with an allowlisted read-only verb`,
      );
    }
    validated.push(rawPattern);
  }
  return validated;
}
