---
description: "laws — current position and accumulated context"
type: ProjectState
about: "laws"
---

# Project State

## Project Reference

See: .paul/PROJECT.md (updated 2026-12-22T14:29:50Z)

**Core value:** AWS services running locally from a single Rust binary. No Docker, no Python runtime.
**Current focus:** Project initialized — ready for planning

## Current Position

Milestone: v0.1 Initial Release
Phase: 1 of TBD (API Parity with floci) — In progress
Plan: 01-04 unified (bcmdataexports); 01-07 applied + SUMMARY written, awaiting UNIFY
Status: 01-07 applied and verified; next is /paul:unify on 01-07
Last activity: 2026-12-23 — 01-07 applied: appintegrations mounted at `/appintegrations`,
  7 unit tests, 108 total pass, 9 live probes green, must-not-break red/green saved

Progress:
- Milestone: [██░░░░░░░░] 16%
- Phase 1: [█░░░░░░░░░] 12% (4 of ~34 services)

## Loop Position

Current loop state:
```
PLAN ──▶ APPLY ──▶ UNIFY
  ✓        ✓        ○     [01-04 and 01-07 applied; 01-07 awaiting UNIFY; 01-03, 01-05, 01-06 pending]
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
- Sibling plans 01-04..01-07 were written concurrently and share hub files
  (`src/services/mod.rs`, `src/main.rs`). 01-04 landed on 2026-12-23; apply 01-03 after it.
  Each later plan must re-read both hub files before editing, not trust its own snapshot.

## Session Continuity

Last session: 2026-12-23
Stopped at: Plan 01-07 applied (appintegrations, 108 tests pass, 9 live probes green)
Next action: Run /paul:unify .paul/phases/01-api-parity/01-07-SUMMARY.md
Resume file: .paul/phases/01-api-parity/01-07-SUMMARY.md

---
*STATE.md — Updated after every significant action*
