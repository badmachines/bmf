# bmf

Standalone CLI client for Badmachines Factory: pre-push review, memory search and ingest, GitHub work-graph tasks, live event watching, diagnostics, and checksum-verified self-updates.

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.

## Install

### Shell installer (recommended)

```sh
curl -fsSL https://github.com/badmachines/bmf/releases/latest/download/install.sh | sh
```

Override version or install directory via environment variables:

```sh
BMF_VERSION=v2.37.2 BMF_INSTALL_DIR="$HOME/.local/bin" \
  curl -fsSL https://github.com/badmachines/bmf/releases/latest/download/install.sh | sh
```

The installer downloads `bmf-<os>-<arch>` and `SHA256SUMS` from GitHub Releases over HTTPS (TLS 1.2+ with redirect-downgrade protection), strictly verifies the SHA-256 digest (`sha256sum` or `shasum -a 256`), and installs atomically with mode `0755`.

### Package manager (Node.js >= 24)

```sh
bun add -g @badmachines/bmf
# or
npm install -g @badmachines/bmf
```

## Quick Start

```sh
bmf --version
bmf --help

# Sign in to your Factory control plane (OAuth 2.1 + PKCE)
bmf auth login

# Connect Factory to your local coding agents
bmf connect

# Run full-stack diagnostics across auth, repo, and tools
bmf doctor

# Review your current branch or inspect PR findings/status
bmf review
bmf review --mode server
bmf review status
bmf review findings

# Search memory or ingest local sessions
bmf memory search "token refresh"
bmf memory ingest

# Inspect GitHub work-graph tasks
bmf tasks --repo owner/repo

# Wait for PR checks/reviews or stream live events
bmf watch --listen

# Check for or install CLI updates
bmf update --check
bmf update
```

## Commands

| Group | Command | Description |
| --- | --- | --- |
| Ship | `bmf review` | Review your current branch (default) |
| Ship | `bmf review status` | Check if the current branch has a passing review |
| Ship | `bmf review findings` | Inspect Factory review findings for a pull request |
| Ship | `bmf review submit` | Submit a pre-computed review receipt for attestation |
| Ship | `bmf push` | Review if needed and push only when checks pass |
| Ship | `bmf watch` | Wait for PR checks/reviews or stream events (`--listen`, `--exec`) |
| Plan & Memory | `bmf tasks` | List ready tasks (default) |
| Plan & Memory | `bmf tasks list` | List ready, active, blocked, and held tasks |
| Plan & Memory | `bmf tasks new` | Create a new task with optional dependencies and hold gates |
| Plan & Memory | `bmf tasks link` | Link parent, blocker, or hold relationships onto an existing task |
| Plan & Memory | `bmf memory ingest` | Ingest local coding-agent sessions into Factory memory |
| Plan & Memory | `bmf memory search` | Search stored facts, checkpoints, and session excerpts |
| Plan & Memory | `bmf memory reset` | Reset tenant memory with dry-run preview and audit logging |
| Setup & Ops | `bmf auth login` | Sign in to Badmachines Factory |
| Setup & Ops | `bmf auth logout` | Sign out and remove local credentials |
| Setup & Ops | `bmf auth status` | Show current signed-in account and server |
| Setup & Ops | `bmf connect` | Connect Factory to your local coding agents |
| Setup & Ops | `bmf doctor` | Run full-stack diagnostics across auth, repo, and tools |
| Setup & Ops | `bmf update` | Check for or install a newer version of bmf |
| Setup & Ops | `bmf platform health` | Check Factory service health |
| Setup & Ops | `bmf platform queues` | Inspect active task queue work |
| Setup & Ops | `bmf platform ops` | List running operations or `--watch` a single operation ID |

## Security

- Secret redaction runs locally before transcript ingest using `@betterleaks/sdk` with an embedded ruleset (overrideable via `FACTORY_SECRET_RULES_PATH`), falling back to `gitleaks` CLI when the native addon is unavailable (fail-closed if neither is available).
- Transcript archive uploads support end-to-end JWE encryption (`jose`) and Zstd Parquet packing.
- Standalone binary updates and `install.sh` fail closed on missing or mismatched SHA-256 digests and reject non-HTTPS or untrusted release download hosts.
- Zero server, database, Temporal, or sandbox runtime code is shipped in this repository.

## Development

Requires Bun `1.3.14` and Node.js `>= 24`.

```sh
bun install --frozen-lockfile
bun run typecheck
bun run lint
bun run build
bun run test:unit
bun run compile
```

## License

Dual-licensed under Apache-2.0 or MIT. See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT).
