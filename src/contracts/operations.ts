/**
 * @fileoverview Wire schemas and types for tracked Factory platform operations
 * returned by `/v1/platform/operations` and `/v1/memory/*` APIs.
 */

import { z } from 'zod';

import type { JsonObject } from '../domain/ingest-schemas.js';

/** Allowed lifecycle states for tracked platform operations. */
export const PLATFORM_OPERATION_STATUSES = [
  'pending',
  'running',
  'completed',
  'failed',
] as const;

export type PlatformOperationStatus = (typeof PLATFORM_OPERATION_STATUSES)[number];
export const platformOperationStatusSchema = z.enum(PLATFORM_OPERATION_STATUSES);

/** Durable tracked operation record returned by the Factory control plane. */
export interface PlatformOperationRecord {
  readonly operationId: string;
  readonly tenantId: string;
  readonly kind: string;
  readonly status: PlatformOperationStatus;
  readonly actor: string;
  readonly actorRole: string;
  readonly reason: string;
  readonly scope: JsonObject;
  readonly result: JsonObject;
  readonly errorMessage: string | null;
  readonly temporalWorkflowId: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly completedAt: string | null;
}
