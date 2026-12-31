/**
 * @fileoverview Wire types for Factory control-plane platform status responses.
 */

/** Workflow summary item returned by `/v1/platform/queues`. */
export interface TemporalQueueWorkflowSummary {
  readonly workflowId: string;
  readonly status: string;
  readonly workflowType: string;
  readonly taskQueue: string;
  readonly startedAt: string;
}
