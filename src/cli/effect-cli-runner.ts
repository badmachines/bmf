/**
 * @fileoverview Shared `effect/cli` execution harness and reusable typed flag combinators
 * for all Badmachines Factory binaries (`badmachines-factory`, `badmachines-worker`,
 * and `bmf`).
 */

import * as NodeServices from '@effect/platform-node/NodeServices';
import { Cause, Effect, Exit, Layer, Option } from 'effect';
import { CliError, CliOutput, Command, Flag } from 'effect/cli';

import { redactAuthorizationHeaders } from '../adapters/redact.js';
import { BMF_PACKAGE_VERSION } from '../version.js';

const SENSITIVE_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '--token',
  '--worker-token',
  '--mcp-token',
  '--bifrost-key',
  '--database-url',
  '--embedding-api-key',
  '--distillation-api-key',
]);

const SECRET_TOKEN_PREFIXES: readonly string[] = ['bfwrk_', 'bfmem_', 'bfpair_', 'fm_'];

/**
 * Sentinel error thrown by CLI handlers that have already rendered their output
 * (or intentionally emit no error text, such as `health`) and need a specific exit code.
 */
export class CliSilentExitError extends Error {
  readonly exitCode: number;

  constructor(exitCode: number) {
    super(`CLI exited with code ${exitCode}`);
    this.name = 'CliSilentExitError';
    this.exitCode = exitCode;
  }
}

/** Options controlling `runEffectCli` I/O, formatting, secret scrubbing, and exit handling. */
export interface RunEffectCliOptions {
  readonly version?: string;
  readonly writeStdout: (text: string) => void;
  readonly writeStderr: (text: string) => void;
  readonly emptyArgsExitCode?: 0 | 1;
  readonly colors?: boolean;
  readonly secretsToRedact?: readonly string[];
  readonly formatError?: (err: unknown) => string;
  readonly onDomainError?: (err: unknown) => number | undefined;
}

function defaultFormatError(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function collectSecretsFromArgv(argv: readonly string[]): string[] {
  const secrets: string[] = [];
  let expectSecretValue = false;
  for (const token of argv) {
    if (expectSecretValue) {
      if (token.length >= 4) {
        secrets.push(token);
      }
      expectSecretValue = false;
      continue;
    }
    const eqIndex = token.indexOf('=');
    const flag = eqIndex >= 0 ? token.slice(0, eqIndex) : token;
    const inlineValue = eqIndex >= 0 ? token.slice(eqIndex + 1) : undefined;
    if (SENSITIVE_VALUE_FLAGS.has(flag)) {
      if (inlineValue !== undefined) {
        if (inlineValue.length >= 4) {
          secrets.push(inlineValue);
        }
      } else {
        expectSecretValue = true;
      }
      continue;
    }
    if (SECRET_TOKEN_PREFIXES.some((prefix): boolean => token.startsWith(prefix))) {
      secrets.push(token);
    }
  }
  return secrets;
}

/** Redacts authorization headers, sensitive flag values, and known secret strings from CLI text. */
export function scrubCliText(
  text: string,
  argv: readonly string[],
  extraSecrets: readonly string[] = [],
): string {
  let scrubbed = redactAuthorizationHeaders(text);
  const candidates = [...collectSecretsFromArgv(argv), ...extraSecrets];
  for (const secret of candidates) {
    if (secret.length >= 4) {
      scrubbed = scrubbed.replaceAll(secret, '<redacted>');
    }
  }
  return scrubbed;
}

/** Shared alias for an `effect/cli` command whose handler requires only `Command.Environment` (or `never`). */
export type CliCommand<
  Name extends string = string,
  Input = never,
  ContextInput = unknown,
  E = unknown,
  R = Command.Environment,
> = Command.Command<Name, Input, ContextInput, E, R>;

/** Runs an `effect/cli` command with custom I/O sinks, secret scrubbing, and deterministic exit codes. */
export async function runEffectCli<Name extends string, Input, ContextInput, E>(
  command: Command.Command<Name, Input, ContextInput, E, Command.Environment>,
  argv: readonly string[],
  options: RunEffectCliOptions,
): Promise<number> {
  const formatter = CliOutput.defaultFormatter({ colors: options.colors ?? false });
  const emptyArgsExitCode = options.emptyArgsExitCode ?? 1;

  const presenterLayer = CliOutput.layerPresenter({
    present: (event): Effect.Effect<void> =>
      Effect.sync((): void => {
        switch (event._tag) {
          case 'Help': {
            const text = `${formatter.formatHelpDoc(event.helpDoc)}\n`;
            if (event.reason === 'Requested' || emptyArgsExitCode === 0) {
              options.writeStdout(text);
            } else {
              options.writeStderr(text);
            }
            return;
          }
          case 'Version': {
            options.writeStdout(`${formatter.formatVersion(event.name, event.version)}\n`);
            return;
          }
          case 'InvalidInvocation': {
            const rendered = formatter.formatErrors(event.errors);
            const scrubbed = scrubCliText(rendered, argv, options.secretsToRedact);
            options.writeStderr(`${scrubbed}\n`);
            return;
          }
          default: {
            const unreachable: never = event;
            options.writeStderr(`${String(unreachable)}\n`);
          }
        }
      }),
  });

  const cliLayer = Layer.mergeAll(
    NodeServices.layer,
    CliOutput.layer(formatter),
    presenterLayer,
  );

  const exit = await Effect.runPromiseExit(
    Command.runWith(command, {
      version: options.version ?? BMF_PACKAGE_VERSION,
      renderErrors: true,
    })(argv).pipe(Effect.provide(cliLayer)),
  );

  if (Exit.isSuccess(exit)) {
    return 0;
  }

  const errOpt = Exit.findErrorOption(exit);
  const err: unknown = Option.isSome(errOpt) ? errOpt.value : Cause.squash(exit.cause);

  if (err instanceof CliSilentExitError) {
    return err.exitCode;
  }

  if (CliError.isCliError(err)) {
    if (err._tag === 'ShowHelp' && err.errors.length === 0) {
      return emptyArgsExitCode;
    }
    return 1;
  }

  if (options.onDomainError !== undefined) {
    const handled = options.onDomainError(err);
    if (handled !== undefined) {
      return handled;
    }
  }

  const format = options.formatError ?? defaultFormatError;
  const scrubbed = scrubCliText(format(err), argv, options.secretsToRedact);
  options.writeStderr(`${scrubbed}\n`);
  return 1;
}

/** Converts an Effect `Option<A>` into `A | undefined` for `exactOptionalPropertyTypes` APIs. */
export function optionToUndefined<A>(opt: Option.Option<A>): A | undefined {
  return Option.isSome(opt) ? opt.value : undefined;
}

/** String flag that trims whitespace and rejects empty values. */
export function nonEmptyStringFlag(name: string): Flag.Flag<string> {
  return Flag.String(name).pipe(
    Flag.mapTryCatch(
      (raw): string => {
        const trimmed = raw.trim();
        if (trimmed.length === 0) {
          throw new Error(`Flag '--${name}' requires a non-empty value`);
        }
        return trimmed;
      },
      (err): string => (err instanceof Error ? err.message : String(err)),
    ),
  );
}

/** Boolean flag that defaults to `false` and rejects `--no-<name>`. */
export function strictBoolFlag(name: string): Flag.Flag<boolean> {
  return Flag.Boolean(name).pipe(Flag.withDefault(false), Flag.withoutNegation);
}

/** Standard `--json` flag defaulting to `false`. */
export function jsonFlag(): Flag.Flag<boolean> {
  return strictBoolFlag('json').pipe(Flag.withDescription('Emit machine-readable JSON output'));
}

/** Standard `--format text|json` flag defaulting to `'text'`. */
export function formatFlag(): Flag.Flag<'text' | 'json'> {
  return Flag.Literals('format', ['text', 'json']).pipe(
    Flag.withDefault('text'),
    Flag.withDescription('Output format (text or json)'),
  );
}

/** Integer flag bounded inclusively to `[min, max]`. */
export function boundedIntFlag(name: string, min: number, max: number): Flag.Flag<number> {
  return Flag.Int(name).pipe(
    Flag.mapTryCatch(
      (value): number => {
        if (!Number.isSafeInteger(value) || value < min || value > max) {
          throw new Error(`Flag '--${name}' must be an integer between ${min} and ${max}`);
        }
        return value;
      },
      (err): string => (err instanceof Error ? err.message : String(err)),
    ),
  );
}

/** TCP port flag bounded to `1..65535` (or `0..65535` when `allowZero` is `true`). */
export function portFlag(name: string, allowZero = false): Flag.Flag<number> {
  return boundedIntFlag(name, allowZero ? 0 : 1, 65_535);
}

/** Splits repeated comma-separated flag values into trimmed non-empty entries. */
export function splitCsvValues(values: readonly string[]): readonly string[] {
  return values.flatMap((raw): readonly string[] =>
    raw
      .split(',')
      .map((part): string => part.trim())
      .filter((part): boolean => part.length > 0),
  );
}

/**
 * Wraps an async command handler into an `Effect`, turning any non-zero numeric return
 * value into `CliSilentExitError` without re-printing an error message.
 */
export function effectFromAsync(
  fn: () => Promise<number | void>,
): Effect.Effect<void, unknown> {
  return Effect.tryPromise({
    try: async (): Promise<void> => {
      const code = await fn();
      if (typeof code === 'number' && code !== 0) {
        throw new CliSilentExitError(code);
      }
    },
    catch: (err): unknown => err,
  });
}
