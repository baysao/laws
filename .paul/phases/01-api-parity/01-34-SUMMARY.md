---
phase: 01-api-parity
plan: 34
completed: 2026-12-24
duration: 105min
description: "Redshift Data API: statements, sessions, metadata — all 14 floci operations, honest FAILED statements, no engine"
type: Summary
about: "laws"
---

# Phase 1 Plan 34: redshiftdata — statements, sessions, metadata — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/redshift_data.rs` | New module (~2,770 lines) owning all 14 `RedshiftData.` JSON actions: ExecuteStatement/BatchExecuteStatement, DescribeStatement, GetStatementResult(+V2), ListStatements, CancelStatement, ListSessions, ListDatabases/Schemas/Tables, DescribeTable, and the deprecated ExecuteSql/BatchExecuteSql; target resolution against live cluster/workgroup/namespace/secret state; sessions with keepAlive, reuse and target-field validation; ClientToken idempotency receipts (8h TTL); a Redshift-dialect port of the upstream SQL parameter scan (multi-statement detection, `:name` placeholder order, referenced/unreferenced batch validation); 15 tests |
| `src/services/mod.rs` | `pub mod redshift_data;` |
| `src/main.rs` | State field, construction, `RedshiftData.` dispatch arm with credential-scope region |
| `.paul/runs/smoke_redshiftdata.ps1` | Live checks: AC-1..AC-5, validation refusals, idempotency, paging, session lifecycle, metadata refusals, deprecated actions |

New tables: `redshift_data_statements`, `redshift_data_receipts`.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Execute | PASS | `execute_returns_ids_and_reports_the_missing_engine`; smoke: id returned, `DescribeStatement` → `"Status":"FAILED"` with `No Redshift engine is available.` |
| AC-2 Validation | PASS | `validation_refusals_store_nothing` (13 cases, exact codes and messages), `unknown_cluster_stores_nothing_for_batches`; smoke repeats them live; no statement stored on any refusal |
| AC-3 Idempotency | PASS | `client_token_replays_the_same_statement`; smoke: same id for a replayed ClientToken |
| AC-4 Results | PASS | `failed_statements_refuse_results_and_cancel`; smoke: `Statement has no result set`, `Statement {id} was not found.`, and the exact `Could not cancel a query that is already in FAILED state with ID: {id}` |
| AC-5 List | PASS | `list_statements_pages_and_filters` (2+1 paging, `MaxResults must not exceed 100.`, status/name filters, junk tokens); smoke walks the same pages |

## Verification

- `cargo build`: zero warnings, zero errors.
- `cargo test redshift_data::`: 15 passed, 0 failed.
- Full `cargo test`: 399 passed, 0 failed (`.paul/runs/full34.txt`).
- `.paul/runs/smoke_redshiftdata.ps1`: ALL PASS (59 live checks) against a live server on port 4643, stopping only the pid it started. Raw UTF-8 bodies (L-001); workgroup ARN, statement, batch and session ids read from live responses, probes written from them (L-002, L-005).
- L-003: no `PersistedDashMap`/DashMap read guard held across a write; values are cloned before writes. L-004: persistence and idempotency read in `RedshiftDataStatementStore.java` and `RedshiftDataIdempotencyStore.java` before porting. L-006: statuses read from the store enum (SUBMITTED/PICKED/STARTED/FINISHED/FAILED/ABORTED) before transitions.
- **Smoke evidence caveat:** the smoke ran on a tree that also carries uncommitted work from 01-17..01-33 (auto_commit is false; every one of those plans closed uncommitted). The suite is green over the merged tree, which is what ships, but this plan's commit is not isolated; the artifact row below (DEBT-017) tracks the landing.

## Must Not Break

Check `cargo test redshift_data::tests::no_statement_is_ever_reported_finished`, exhaustive over the two
operations that create a statement. Red (`01-34-mnb-red.txt`): in the throwaway worktree with the planted
defect (statements stored as FINISHED), the check failed with `left: "FINISHED"`, `right: "FAILED"`, exit 101.
Green (`01-34-mnb.txt`, `green-at: e3cfb53`, `covers: src/services/redshift_data.rs`): 1 passed, exit 0.
Re-run at UNIFY: 1 passed, exit 0 — agrees with the green file. Waivers stand: `src/services/mod.rs` module
declaration only; `src/main.rs` wiring covered by the live smoke script.

## Deviations

- **No SQL engine** (DEBT-015): accepted statements land `FAILED` with `No Redshift engine is available.`;
  the metadata operations answer the same message instead of an empty list that would look like an empty
  database. The chosen difference from floci's pre-store refusal ("Workgroup runtime is not available for
  Data API execution.") lets clients exercise polling and their error paths.
- **Sessions without connections**: floci retires a session when its statement completes if `seconds == 0` *or
  the session never opened a connection*. In laws nothing ever opens a connection, so the literal rule would
  retire every session immediately and make `SessionKeepAliveSeconds` meaningless. laws retires only on
  `seconds == 0` (or 24h expiry); a keepAlive session stays `AVAILABLE` for reuse, and a fire-and-forget
  statement touches no session at all.
- **Batch sub-statements**: only the parent record is stored (no `<batch-id>:<n>` rows), because no SQL ran;
  DescribeStatement therefore omits SubStatements. A batch with a multi-statement entry is accepted — the
  multi-statement rule belongs to ExecuteStatement's single `Sql` only.
- **IAM database user stand-in**: `IAMR:floci`, matching the redshift_serverless GetCredentials stand-in.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
