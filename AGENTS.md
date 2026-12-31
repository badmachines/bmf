# badmachines/bmf

Standalone TypeScript CLI client (`@badmachines/bmf`) for Badmachines Factory.

## Architecture

- `src/cli/` — Thin CLI entry points and command modules (`factory-cli.ts` is the `bmf` binary entry point; `bmf-ui.ts` renders terminal UI; `factory-update.ts` handles checksum-verified updates from `badmachines/bmf` releases).
- `src/contracts/` — Client-side Zod wire schemas and constants (`agent-handoff.ts`, `operations.ts`, `platform.ts`, `prepush-review-wire.ts`, `ingest-limits.ts`).
- `src/lib/` — Minimal self-contained client helpers (`cli-review-runner.ts`, `mcp-tool-patterns.ts`, `ssrf-guard.ts`, `repo-slug.ts`, `archive-key-policy.ts`, `upload-e2ee.ts`, `memory-init.ts`, `memory-sync-discovery.ts`).
- `src/adapters/` — Local process runner, secret redaction (`@betterleaks/sdk` + embedded `secret-rules.ts`), session harvester, and GitHub CLI adapters.
- `src/domain/` — Shared pure domain schemas, validation rules, error classes, and path policies.
- `src/projections/` — Pure work-graph frontier and rollup view projections.
- `src/storage/` — Local Zstd/CAS/Parquet packing helpers for transcript archives.
- `src/version.ts` — Single-source `BMF_PACKAGE_VERSION`.

## Security Invariants

- Never commit server runtime code, database/ORM drivers, Temporal workflows, sandbox drivers, internal hostnames, private IPs, or private repository references.
- Zero `any`, zero type assertions (`as`), zero non-null assertions (`!`), zero lint/typecheck suppressions, and zero `console.*` in `src/`.
- Self-update and `install.sh` strictly require HTTPS on allowlisted hosts and fail closed on missing or mismatched SHA-256 checksums.
- Secret redaction runs with the embedded ruleset (or explicit `FACTORY_SECRET_RULES_PATH`) and fails closed if redaction cannot run.

## Checks

```sh
bun install --frozen-lockfile
bun run typecheck
bun run lint
bun run build
bun run test:unit
bun run compile
```
