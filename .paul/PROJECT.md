---
description: "AWS services running locally from a single Rust binary, no Docker, no Python runtime"
type: Project
about: "laws"
---

# laws

## What This Is

laws is a lightweight AWS service emulator written in Rust. It emulates 184 AWS services behind real AWS protocols with an embedded real-time dashboard, so you can develop and test against AWS locally.

## Core Value

AWS services running locally from a single Rust binary. No Docker, no Python runtime, no external dependencies.

## Current State

| Attribute | Value |
|-----------|-------|
| Type | Application |
| Version | 1.2.0 |
| Status | Initializing |
| Last Updated | 2026-12-22T14:29:50Z |

## Requirements

### Core Features

- Wire-accurate protocol handling: JSON, Query, REST-JSON, REST-XML, CBOR
- Service breadth: 184 services with real operation semantics, not stubs
- State persistence across restarts via SQLite
- Embedded real-time dashboard (Vue, compiled into the binary)
- Single-binary distribution with zero external runtime

### Validated (Shipped)

None yet.

### Active (In Progress)

In-flight uncommitted work on the working tree:
- `src/protocol/cbor.rs` (new)
- `src/protocol/tags.rs` (new)
- `src/services/account.rs` (new)
- `src/services/s3_policy.rs` (new)
- Edits across `src/config.rs`, `src/error.rs`, `src/main.rs`, `src/persistence.rs`,
  `src/protocol/mod.rs`, and service modules (backup, budgets, cloudtrail, cloudwatch,
  cloudwatch_logs, glue, iam, kms, organizations, s3, sns, sts)

### Planned (Next)

- To be defined during /paul:plan

### Out of Scope

- To be defined during /paul:plan

## Constraints

### Technical Constraints

- No Docker dependency
- No Python runtime dependency
- Must be wire-compatible with real AWS SDKs: request signing, error shapes, and
  protocol framing have to match what the SDKs expect
- Self-contained binary: UI assets embedded, no sidecar process
- SQLite-backed persistence (`rusqlite`, bundled)

### Business Constraints

- To be defined during /paul:plan

## Key Decisions

| Decision | Rationale | Date | Status |
|----------|-----------|------|--------|
| Rust + axum for the server | Single static binary, no runtime; axum gives the routing and extractor model the per-service dispatch needs | 2026-12-22 | decided |
| rusqlite (bundled) for persistence | No external DB process; bundled feature keeps the binary self-contained | 2026-12-22 | decided |
| Vue dashboard embedded via static-serve | Keeps the product a single artifact; `build.rs` rebuilds from `ui/src` when Node is present, prebuilt `ui/dist` committed otherwise | 2026-12-22 | decided |

## Success Metrics

| Metric | Target | Current | Status |
|--------|--------|---------|--------|
| Real AWS SDK/CLI works unmodified against the emulator | Pass | - | Not started |

## Tech Stack / Tools

| Layer | Technology | Notes |
|-------|------------|-------|
| Language | Rust (edition 2021) | |
| HTTP | axum 0.8, tower-http | |
| Serialization | serde, serde_json, quick-xml | Protocol-specific codecs in `src/protocol/` |
| Persistence | rusqlite 0.39 (bundled) | |
| CLI | clap 4 | |
| Dashboard | Vue + Vite | `ui/`, embedded via `static-serve` |
| Build | `build.rs` | Rebuilds UI only inside a git checkout |
| Packaging | Dockerfile | Optional, not required to run |

---
*Created: 2026-12-22T14:29:50Z*
