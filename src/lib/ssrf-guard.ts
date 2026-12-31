/**
 * @fileoverview Minimal IP classification guard rejecting private, loopback,
 * link-local, multicast, reserved, and zone-scoped IP literals.
 */

import net from 'node:net';
import ipaddr from 'ipaddr.js';

/** Returns `true` when `rawIp` is invalid or falls outside the public unicast range. */
export function isBlockedIpAddress(rawIp: string): boolean {
  let normalized = rawIp.trim();
  if (normalized.length === 0) {
    return true;
  }
  if (normalized.startsWith('[') && normalized.endsWith(']')) {
    normalized = normalized.slice(1, -1);
  }
  // Any scoped IPv6 zone identifier (e.g., `fe80::1%eth0`) is link-local/host-local.
  if (normalized.includes('%')) {
    return true;
  }

  const version = net.isIP(normalized);
  if (version === 0) {
    return true;
  }

  try {
    const parsed = ipaddr.process(normalized);
    return parsed.range() !== 'unicast';
  } catch {
    return true;
  }
}
