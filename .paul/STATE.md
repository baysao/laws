---
description: "laws — current position and accumulated context"
type: ProjectState
about: "laws"
---

# Project State

## Project Reference

See: .paul/PROJECT.md (updated 2026-12-22T14:29:50Z)

**Core value:** AWS services running locally from a single Rust binary. No Docker, no Python runtime.
**Current focus:** Phase 1 API parity — 9 of ~34 absent services ported

## Current Position

Milestone: v0.1 Initial Release
Phase: 1 of TBD (API Parity with floci) — In progress
Plan: 01-01 through 01-09 all unified
Status: Phase 1 in progress, 9 of ~34 absent services done; next is planning 01-10
Last activity: 2026-12-23 — 01-09 unified: transcribe at JSON 1.1 parity, 11 ops,
  13 unit tests, 28/28 smoke green, red/green dispatch proof saved (DEBT-007)

Progress:
- Milestone: [██░░░░░░░░] 18%
- Phase 1: [███░░░░░░░] 26% (9 of ~34 services)

## Loop Position

Current loop state:
```
PLAN ──▶ APPLY ──▶ UNIFY
  ✓        ✓        ✓     [01-01 .. 01-09 all unified; nothing in flight]
```

## Accumulated Context

### Decisions

- Rust + axum for the server: single static binary, no runtime.
- rusqlite (bundled) for persistence: no external DB process, binary stays self-contained.
- Vue dashboard embedded via `static-serve`; `build.rs` rebuilds from `ui/src` only inside a
  git checkout, prebuilt `ui/dist` committed otherwise.
- Wire-compatibility with real AWS SDKs is the success bar, not "looks right in curl".
- Phase 1 porting bar is **control-plane parity** with floci: full operation coverage and
  matching shapes, but no real Kafka/PostgreSQL/MongoDB/InfluxDB backing engines. Rejected
  operation-parity-with-runtime because it contradicts the single-binary constraint.
- Phase 1 scope is the **~34 genuinely missing services**, not the 59 a raw directory diff
  suggested. 15 floci services already exist under different laws filenames (mq, amp,
  costexplorer, macie, inspector, documentdb, emr_serverless, eventbridge_scheduler, ...).
- New JSON services integrate as an `else if` arm in the `x-amz-target` chain in
  `src/main.rs`, never as `.merge()`. 01-01 hit this; 01-02 confirmed it.
- Live checks in this repo must send bodies with `curl --data-binary @file`. Git Bash
  `curl -d` delivers an empty body, which looks exactly like a broken handler.

### Deferred Issues

- Deepening `src/services/macie.rs` and `src/services/inspector.rs` to floci's depth —
  deferred to a later phase; Phase 1 only adds absent services.
- **DEBT-001** — tagging facade cannot enumerate other services' live resources.
- **DEBT-002** — BCM Data Exports records an execution but writes no S3 report object.
- **DEBT-006** — WAF rule statements are stored verbatim; capacity is not counted per WCU.
- **DEBT-007** — Transcribe persists jobs/vocabularies where floci keeps them in memory.
- **DEBT-008** — 01-09 files (transcribe.rs, smoke script, red/green logs, PLAN/SUMMARY) uncommitted.

### Blockers/Concerns

- laws has no `tests/` directory. Per-service verification for Phase 1 needs a decision:
  inline `#[cfg(test)]` modules or a new integration harness.
- Per-service unit tests bypass `x-amz-target` routing, so they cannot catch a broken
  dispatch arm. That needs a live request; no harness exists for it yet.
- `resourcegroupstagging` is a cross-service facade; `src/services/mod.rs` may need a new
  resource-enumeration hook before it can be implemented.
- `backup` owns the root `GET|POST /tags/{arn}` (`src/services/backup.rs:120-123`) and axum
  panics when a second router merges the same method+path. Every later path-routed service
  with AWS tag routes has to delegate that GET, as 01-03 does. A shared root tag router is the
  real fix; not planned yet.
- Sibling plans 01-04..01-09 were written concurrently and share hub files
  (`src/services/mod.rs`, `src/main.rs`). Each later plan must still re-read both hub
  files before editing, not trust its own snapshot.

## Session Continuity

Last session: 2026-12-23
Stopped at: Plan 01-09 applied and unified (transcribe, 13 unit tests, smoke 28/28 green)
Next action: Plan 01-10 — `.paul/phases/01-api-parity/01-10-PLAN.md`
Resume file: .paul/phases/01-api-parity/01-09-SUMMARY.md

---
*STATE.md — Updated after every significant action*
