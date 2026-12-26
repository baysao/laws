---
description: "laws — current position and accumulated context"
type: ProjectState
about: "laws"
---

# Project State

## Project Reference

See: .paul/PROJECT.md (updated 2026-12-22T14:29:50Z)

**Core value:** AWS services running locally from a single Rust binary. No Docker, no Python runtime.
**Current focus:** Phase 1 API parity — 16 of 42 plans unified; 01-42 fixes faults found in them

## Current Position

Milestone: v0.1 Initial Release
Phase: 1 of TBD (API Parity with floci) — In progress
Plan: 01-17 planned, ready to APPLY; then 01-42 (review fixes); then 01-18..01-41
Status: 01-16 unified (ssooidc); every remaining Phase 1 service has a PLAN
Last activity: 2026-12-24 — Reviewed 01-01..01-16 and planned 01-42 to fix the faults found

Progress (counts plans, not services; WAF took two plans):
- Milestone: [████░░░░░░] 38%
- Phase 1: [████░░░░░░] 38% (16 of 42 plans)

## Loop Position

Current loop state:
```
PLAN ──▶ APPLY ──▶ UNIFY
  ✓        ○        ○     [01-17..01-42 planned; 01-16 is the last unified plan]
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
- Literal REST-JSON path services (signer, s3vectors, codeartifact) merge their own axum
  router; S3 path-style keys still reach the dispatch fallback.
- Live checks in this repo must send bodies with `curl --data-binary @file`. Git Bash
  `curl -d` delivers an empty body, which looks exactly like a broken handler.
- `PersistedDashMap` has no deadlock detection: a read guard held across an `insert` on
  the same shard hangs the test binary silently. Always clone the read value out inside a
  `let Some(..) = map(..) else { .. }` before any write. 01-14 lost time to this.
- When a floci operation looks idempotent, read the service class before assuming it
  persists state. 01-14's `StopTelemetryEnrichment` writes nothing for a never-started
  region, so `Get` still 404s; the obvious implementation is wrong.
- Smoke harnesses must not build JSON through PowerShell hashtables. Read-only note kept
  for history: `ConvertTo-Json` re-serializes and `curl -d` mangles quoting; send raw JSON
  bytes instead.

### Deferred Issues

- Deepening `src/services/macie.rs` and `src/services/inspector.rs` to floci's depth —
  deferred to a later phase; Phase 1 only adds absent services.
- **DEBT-001** — tagging facade cannot enumerate other services' live resources.
- **DEBT-002** — BCM Data Exports records an execution but writes no S3 report object.
- **DEBT-006** — WAF rule statements are stored verbatim; capacity is not counted per WCU.
- **DEBT-007** — Transcribe persists jobs/vocabularies where floci keeps them in memory.
- **DEBT-009** — Signer jobs always end Failed; no real signing backend.
- **DEBT-010** — Signer job S3 source/destination not validated against S3 state.
- **DEBT-011** — BCM Pricing Calculator usage prices from the shared mock pricing product.
- **DEBT-012** — EC2 instances never reach `running`, not even after StartInstances (fixed by 01-42).
- **DEBT-013** — Payment Cryptography data plane, key material and real check values (01-24).
- **DEBT-014** — EventBridge v2 stores events but delivers nothing to subscribers (01-38).
- **DEBT-015** — no SQL engine behind the Redshift Data and RDS Data APIs (01-34, 01-35).
- **DEBT-016** — ssooidc `aws_iam=t`, jwt-bearer and token-exchange grants need ssoadmin state (01-18).

### Blockers/Concerns

- 01-07, 01-08 and 01-15 are marked PASS but fail for a real AWS client, and 01-10, 01-12 and
  01-16 take bucket names from S3 (`token`, `device`, `signing-jobs`, ...). 01-42 fixes these.
- laws has no `tests/` directory. Per-service verification for Phase 1 needs a decision:
  inline `#[cfg(test)]` modules or a new integration harness.
- Per-service unit tests bypass `x-amz-target` routing, so they cannot catch a broken
  dispatch arm. That needs a live request; no harness exists for it yet.
- `resourcegroupstagging` is a cross-service facade; `src/services/mod.rs` may need a new
  resource-enumeration hook before it can be implemented.
- `backup` owns root `GET|POST /tags/{arn}` and `oam` owns `PUT|DELETE /tags/{arn}`; signer
  delegates through `signer::{list_tags_for,tag_for_arn,untag_for_arn}` from those handlers.
  A shared root tag router is still the real fix; not planned yet.
- Sibling plans share hub files (`src/services/mod.rs`, `src/main.rs`). Each later plan must
  still re-read both hub files before editing, not trust its own snapshot.

## Session Continuity

Last session: 2026-12-24
Stopped at: 01-42 planned (fixes from the 01-01..01-16 review)
Next action: APPLY 01-17 — signed-route helper, resourcegroups, securityadmin. Then APPLY 01-42.
Resume file: .paul/phases/01-api-parity/01-17-PLAN.md

---
*STATE.md — Updated after every significant action*
