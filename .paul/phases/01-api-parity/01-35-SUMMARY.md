---
phase: 01-api-parity
plan: 35
completed: 2026-12-25
duration: 90min
description: "RDS Data API: all 6 routes, floci's validation order, honest backend error — no engine, no transaction state"
type: Summary
about: "laws"
---

# Phase 1 Plan 35: rdsdata — validation and honest backend errors — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/rds_data.rs` | New module (~375 lines): REST router for the 6 RDS Data paths (`/Execute`, `/ExecuteSql`, `/BeginTransaction`, `/BatchExecute`, `/CommitTransaction`, `/RollbackTransaction`); validators in floci's order; resource resolution against the live `rds.rs` `clusters`/`instances` maps; secret resolution against `secretsmanager.rs`; `LawsError::Service` errors with `x-amzn-errortype` and `x-amzn-query-error` headers; 2 tests |
| `src/services/mod.rs` | `pub mod rds_data;` |
| `src/main.rs` | Router built from the RDS and Secrets Manager state and merged in `build_router` |
| `.paul/runs/smoke_rdsdata.ps1` | Live checks: all 6 routes plus AC-1, AC-2, AC-4 (11 checks) |

No new table. No SQL runs and no transaction state is kept (DEBT-015).

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Missing input | PASS | `request_validation_order`; smoke `Execute missing sql/resourceArn/secretArn` → 400 `BadRequestException` naming the first missing member in floci's order (`sql`, then `resourceArn`, then `secretArn`) |
| AC-2 Unknown resource | PASS | `request_validation_order`; smoke `Execute unknown resource` → 400 with the ARN in the message |
| AC-3 No engine | PASS | `no_execution_path_returns_success` (all 6 routes, valid target); smoke: Execute, BatchExecute and BeginTransaction → 500 `InternalServerErrorException`, no transaction id |
| AC-4 Parameters | PASS | `request_validation_order`; smoke `Execute duplicate parameter` → the duplicate-name message |
| AC-5 Unknown transaction | PASS | commit and rollback → 404 `TransactionNotFoundException`, in the unit test and live |

## Verification

- `cargo build`: zero warnings, zero errors.
- `cargo test rds_data::`: 2 passed, 0 failed.
- Full `cargo test`: 401 passed, 0 failed.
- `.paul/runs/smoke_rdsdata.ps1`: ALL PASS (11 live checks) on a free port, stopping only the pid it started (`.paul/runs/rdsdata-smoke.txt`).
- Must-not-break: `cargo test rds_data::tests::no_execution_path_returns_success` fails on `/Execute` with the planted defect (`01-35-mnb-red.txt`, throwaway worktree with uncommitted `src/` copied in) and passes on the real tree (`01-35-mnb.txt`).
- L-001: bodies go out as `curl --data-binary @file`. L-002: the cluster ARN and secret ARN are read from create responses. L-003: no read guard is held across a write; the module only reads. L-004: persistence read in `RdsDataService.java`: transactions are an in-memory map and nothing else persists, so laws keeps no state. L-005: no probe regexes. L-006: no handler state transition changed.

### UNIFY reconciliation (2026-12-26)

- Plan versus actual: both tasks completed as planned. No acceptance criterion changed.
- Must-not-break: **Pass**, graded from files. `cargo test rds_data::tests::no_execution_path_returns_success` re-run at UNIFY exits 0 and matches `01-35-mnb.txt` (GREEN EXIT 0). `01-35-mnb-red.txt` names the failing test and the `/Execute` assertion and exited 101. The source did not change after the green run. Waivers: `src/services/mod.rs` and `src/main.rs` are both in `files_modified` with a reason.
- **Contamination caveat.** The smoke run and the full test suite ran on a tree that also carried uncommitted work from 01-17..01-34 (`src/main.rs`, `src/services/mod.rs` and 13 other service files are modified). They prove the current tree works, not this plan's commit in isolation.
- Skill audit: the plan names no required skill and `SPECIAL-FLOWS.md` has no phase override for this phase, so there is nothing to audit.
- Debt checks: DEBT-008, DEBT-017 and DEBT-018 each list five or more artifacts and assert only the first in `expect`. Checked rather than assumed: `git ls-files --error-unmatch` exits 1 when any one listed file is untracked, so each row already requires every artifact. Left as they are.
- `.paul/runs/rdsdata-focused.txt` is the earlier run's failed `cargo test` invocation. It is kept only as evidence of why that run stopped; it is not a test result.

## Deviations

- The first smoke run failed in the script, not the service: PowerShell resolved `curl.exe` to `C:\msys64\usr\bin\curl.exe`, an MSYS build that rejects Windows paths and prints `%{http_code}` literally. The script now pins `$env:SystemRoot\System32\curl.exe`. The other `curl`-based smoke scripts will hit the same thing when PATH puts MSYS first.
- **DEBT-018**: this plan's files are uncommitted (`auto_commit` is false), and it was built on the still-uncommitted 01-34 hub files. **UNIFIED is not landed: 10 files from this plan stay uncommitted until the user commits** (`src/services/rds_data.rs`, `src/services/mod.rs`, `src/main.rs`, the PLAN, this SUMMARY, both red/green logs, the smoke script and two run logs).

## Open Risk

Two plans now share uncommitted hub files (`src/services/mod.rs`, `src/main.rs`). A loss or reset of the working tree loses both at once.

## Reflect and RSI

skipped (reflect: none). This is not the last plan of the phase. `learnings` is off, so `.paul/LEARNINGS.md` was not read or written. rules: +0, decisions: +1 (STATE Decisions: RDS Data issues no transaction id; smoke scripts pin the native curl). debt: +1 added (DEBT-018), 0 discharged.

## Debt Boundaries

DEBT-001, 002, 006, 007, 009, 010, 011, 012 untouched (`waiting` on events this plan does not fire). DEBT-015 holds a real engine for this service.
