/**
 * @fileoverview Typed error hierarchy separating retryable transient failures, permanent failures,
 * and Temporal workflow control-flow / cancellation errors.
 */

const CONTROL_ERROR_NAMES: ReadonlySet<string> = new Set([
  'CancelledFailure',
  'WorkflowCancelledError',
  'WorkflowExecutionAlreadyStartedError',
  'TerminatedFailure',
]);

const TIMEOUT_ERROR_NAMES: ReadonlySet<string> = new Set([
  'TimeoutFailure',
]);

/** Base error for all Badmachines Factory domain and adapter failures. */
export class FactoryError extends Error {
  readonly retryable: boolean;

  constructor(message: string, options?: { readonly retryable?: boolean; readonly cause?: unknown }) {
    super(message, options?.cause === undefined ? undefined : { cause: options.cause });
    this.name = new.target.name;
    this.retryable = options?.retryable ?? false;
  }
}

/** Configuration validation error raised during boot. */
export class FactoryConfigError extends FactoryError {
  constructor(message: string, options?: { readonly cause?: unknown }) {
    super(message, { retryable: false, ...options });
  }
}

/** Transient infrastructure, network, rate-limit, or SSH error eligible for activity retry. */
export class TransientFactoryError extends FactoryError {
  constructor(message: string, options?: { readonly cause?: unknown }) {
    super(message, { retryable: true, ...options });
  }
}

/** Permanent policy, validation, auth, or non-fast-forward conflict error that must not be retried. */
export class PermanentFactoryError extends FactoryError {
  constructor(message: string, options?: { readonly cause?: unknown }) {
    super(message, { retryable: false, ...options });
  }
}

/** Conflict error raised when an idempotency key is reused with a mismatched request payload. */
export class ConflictFactoryError extends FactoryError {
  constructor(message: string, options?: { readonly cause?: unknown }) {
    super(message, { retryable: false, ...options });
  }
}

/** Not-found error raised when a requested resource or workflow query does not exist. */
export class NotFoundFactoryError extends FactoryError {
  constructor(message: string, options?: { readonly cause?: unknown }) {
    super(message, { retryable: false, ...options });
  }
}

function errorClassName(err: Error): string {
  const ctorName = typeof err.constructor?.name === 'string' ? err.constructor.name : '';
  return ctorName;
}

/**
 * Returns true when `err` is a workflow-level cancellation/control error that must propagate
 * untouched without being swallowed or retried.
 */
export function isWorkflowControlError(err: unknown): boolean {
  if (!(err instanceof Error)) {
    return false;
  }
  return CONTROL_ERROR_NAMES.has(err.name) || CONTROL_ERROR_NAMES.has(errorClassName(err));
}

/** Returns true when `err` is a retryable workflow activity/step attempt timeout error. */
export function isWorkflowTimeoutError(err: unknown): boolean {
  if (!(err instanceof Error)) {
    return false;
  }
  return TIMEOUT_ERROR_NAMES.has(err.name) || TIMEOUT_ERROR_NAMES.has(errorClassName(err));
}

/** Predicate returning true only for explicit transient errors and retryable timeout failures. */
export function isTransientFactoryError(err: unknown): boolean {
  if (isWorkflowControlError(err)) {
    return false;
  }
  if (isWorkflowTimeoutError(err)) {
    return true;
  }
  if (err instanceof FactoryError) {
    return err.retryable;
  }
  return false;
}

/**
 * Returns true when an embedding failure is transient or a timeout/abort eligible for deferral
 * instead of failing the enclosing ingest or reconciliation call.
 */
export function isDeferredEmbeddingFailure(err: unknown): boolean {
  if (isTransientFactoryError(err)) {
    return true;
  }
  if (err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError')) {
    return true;
  }
  return false;
}
