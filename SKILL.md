---
name: bmf
description: Use the Badmachines Factory CLI (`bmf`) for authentication, connecting local coding agents, pre-push code review, memory search/ingest/reset, GitHub work-graph tasks, watching PR checks/events, diagnostics, platform ops, and self-updates.
---

# `bmf` — Badmachines Factory CLI

Use `bmf` whenever interacting with a Badmachines Factory control plane or running local pre-push review, memory ingest/search, and work-graph workflows.

## Common Workflows

### 1. Check installation & health

```sh
bmf --version
bmf doctor
bmf update --check
```

### 2. Authenticate & connect local agents

```sh
bmf auth login --url https://factory.badmachines.ai
bmf auth status
bmf auth logout
bmf connect
```

Use `--url` to target a self-hosted or alternate Factory control plane (`https://` required except loopback `http://127.0.0.1` / `localhost` / `[::1]`).

### 3. Pre-push review & push

```sh
# Local BYO review with failover across configured adapters
bmf review

# Server-side review
bmf review --mode server

# Check status, inspect findings, or submit a receipt
bmf review status
bmf review findings --json
bmf review submit --receipt <path-or-stdin>

# Review if needed and push only when checks pass
bmf push
```

### 4. Memory search & ingest

```sh
# Search indexed memory
bmf memory search "<query>" --json

# Ingest local session transcripts (redacted + optionally E2EE Parquet packed)
bmf memory ingest

# Reset tenant memory (dry-run preview first)
bmf memory reset --tenant <tenant-id> --dry-run
```

### 5. Work graph tasks

```sh
bmf tasks --repo owner/repo
bmf tasks list --repo owner/repo --json
bmf tasks new --repo owner/repo --title "<title>"
bmf tasks link <issue> --repo owner/repo --blocked-by <blocker>
```

### 6. Watch events & platform ops

```sh
bmf watch --listen
bmf platform health --json
bmf platform queues --json
bmf platform ops --json
```

## Agent Guardrails

- Prefer `--json` when parsing output programmatically.
- Never print, log, or commit auth tokens returned by or stored for `bmf auth`.
- Do not bypass `bmf update` checksum verification or pass insecure HTTP URLs for remote control planes.
- Keep `bmf review` output directories strictly outside the repository checkout.
