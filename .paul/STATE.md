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
Phase: 1 of TBD (API Parity with floci) — Planning
Plan: 01-01 created, awaiting approval
Status: PLAN created, ready for APPLY
Last activity: 2026-12-22 — Created .paul/phases/01-api-parity/01-01-PLAN.md

Progress:
- Milestone: [█░░░░░░░░░] 10%
- Phase 1: [░░░░░░░░░░] 0%

## Loop Position

Current loop state:
```
PLAN ──▶ APPLY ──▶ UNIFY
  ✓        ○        ○     [Plan created, awaiting approval]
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

### Deferred Issues

- Deepening `src/services/macie.rs` and `src/services/inspector.rs` to floci's depth —
  deferred to a later phase; Phase 1 only adds absent services.

### Blockers/Concerns

- laws has no `tests/` directory. Per-service verification for Phase 1 needs a decision:
  inline `#[cfg(test)]` modules or a new integration harness.
- `resourcegroupstagging` is a cross-service facade; `src/services/mod.rs` may need a new
  resource-enumeration hook before it can be implemented.

## Session Continuity

Last session: 2026-12-22
Stopped at: Plan 01-01 created (cognitoidentity, control-plane parity)
Next action: Review and approve plan, then run /paul:apply .paul/phases/01-api-parity/01-01-PLAN.md
Resume file: .paul/phases/01-api-parity/01-01-PLAN.md

---
*STATE.md — Updated after every significant action*
