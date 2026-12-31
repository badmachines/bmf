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
BMF_VERSION=v2.37.0 BMF_INSTALL_DIR="$HOME/.local/bin" \
  curl -fsSL https://github.com/badmachines/bmf/releases/latest/download/install.sh | sh
```

The installer downloads `bmf-<os>-<arch>` and `SHA256SUMS` from GitHub Releases over HTTPS (TLS 1.2+ with redirect-downgrade protection), strictly verifies the SHA-256 digest (`sha256sum` or `shasum -a 256`), and installs atomically with mode `0755`.

### Homebrew

```sh
brew install badmachines/bmf/bmf
```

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
| Ship | `bmf review` | Review your current branch or inspect PR findings and status (`status`, `findings`, `submit`) |
| Ship | `bmf push` | Review if needed and push only when checks pass |
| Ship | `bmf watch` | Wait for PR checks/reviews or stream events (`--listen`, `--exec`) |
| Plan & Memory | `bmf tasks` | List ready tasks, create new tasks, or link dependencies (`list`, `new`, `link`) |
| Plan & Memory | `bmf memory` | Search memory, ingest local sessions, or reset tenant memory (`search`, `ingest`, `reset`) |
| Setup & Ops | `bmf auth` | Sign in, sign out, or check your current session (`login`, `logout`, `status`) |
| Setup & Ops | `bmf connect` | Connect Factory to your local coding agents |
| Setup & Ops | `bmf doctor` | Run full-stack diagnostics across auth, repo, and tools |
| Setup & Ops | `bmf update` | Auto-detect install method and update safely with SHA-256 verification |
| Setup & Ops | `bmf platform` | Inspect service health, queues, and running operations (`health`, `queues`, `ops`) |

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
