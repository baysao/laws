---
phase: 01-api-parity
plan: 04
completed: 2026-12-23T02:40:00Z
duration: ~1h
description: "BCM Data Exports added at control-plane parity with floci, wired and smoke-tested live"
type: Summary
about: "laws"
---

# Phase 1 Plan 04: BCM Data Exports — Summary

## Objective

Add `bcmdataexports` with all 7 operations floci implements, dispatched through the central
`x-amz-target` chain, over persisted export/execution/tag stores.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/bcmdataexports.rs` | Service: 7 ops, 3 stores, tag validation, 6 tests | 818 |
| `src/services/mod.rs` | `pub mod bcmdataexports;` | +1 |
| `src/main.rs` | `DispatchState` field, construction, dispatch arm | +5 |
| `.paul/runs/smoke-bcmdataexports.cmd` | Repeatable live matrix | 39 |
| `.paul/runs/bcm-create.json` | CreateExport fixture | 25 |

Operations: `CreateExport`, `GetExport`, `ListExports`, `UpdateExport`, `DeleteExport`,
`GetExecution`, `ListExecutions`. Target prefix
`AWSBillingAndCostManagementDataExports`.

State: `exports`, `executions`, `tags` as `PersistedDashMap`, keyed by export ARN and
`{export_arn, execution_id}`.

## Acceptance Criteria Results

| AC | Description | Status |
|---|---|---|
| AC-1 | Create an export and read it back | PASS |
| AC-2 | Export validation rejects malformed bodies with AWS-shaped errors | PASS |
| AC-3 | Update rewrites the export and preserves its identity | PASS |
| AC-4 | Delete removes the export and its executions | PASS |
| AC-5 | Executions are recorded and readable | PASS |
| AC-6 | Pagination walks the full export set | PASS |
| AC-7 | Unknown ARNs are not found, and the dispatch arm is live | PASS |

## Verification Results

```
cargo test                           -> 77 passed, 0 failed
cargo clippy --all-targets           -> 0 warnings, 0 errors
cargo build                          -> target/debug/laws.exe (44.8 MB)
```

### Live matrix (real server, port 4597, `X-Amz-Target` on every request)

| # | Request | Result |
|---|---|---|
| 1 | `ListExports` on empty store | `{"Exports":[]}` 200 |
| 2 | `CreateExport` (fixture file) | `{"ExportArn":"...export/smoke"}` 200 |
| 3 | `GetExport` | full export, `StatusCode: HEALTHY` 200 |
| 4 | `ListExports` | one entry with `ExportName` 200 |
| 5 | `ListExecutions` | one `DELIVERY_SUCCESS` row 200 |
| 6 | `GetExecution` | `{"Execution":{...},"ExportArn":...}` 200 |
| 7 | `GetExport` unknown ARN | 400 `ResourceNotFoundException` |
| 8 | `CreateExport` `{"Export":{"Name":"bad"}}` | 400 `ValidationException` |
| 9 | `UpdateExport` without `ExportArn` | 400 `ValidationException` |
| 10 | `UpdateExport` with `ExportArn` | 200, `LastUpdatedAt` advanced, bucket changed |
| 11 | `DeleteExport` | 200 |
| 12 | `ListExports` after delete | `{"Exports":[]}` 200 |

Row 1 is the AC-7 evidence: the request reached this service, not the unknown-service
fallback, proving the dispatch arm.

## Deviations

**1. Scope widened from module-only to module plus wiring.**

APPLY started on a narrowed option C (module and tests only). Wiring was added after
"do best assumption". This was correct: 01-02 had already recorded that per-service unit
tests bypass `x-amz-target` routing, so a module without an arm would have satisfied every
test while remaining unreachable by a real SDK call.

**2. `GetExecution` response shape changed during the build.**

First implementation returned `{"Export": ...}`. floci returns
`{"ExportArn": ..., "Execution": ...}`. Corrected before the tests were written, so the
suite asserts the floci shape.

**3. First wiring attempt failed atomically.**

The third edit assumed indentation on the `AWSBudgetServiceGateway` arm that did not match
the file. The batch edit wrote nothing, so the tree stayed clean and the retry after reading
the exact whitespace succeeded. No partial state to clean up.

**4. Live smoke needed a second port and a fresh log.**

Port 4599 and `.smoke.log` were held by an earlier `cargo run` background task, so the
first start attempt exited without binding. Port 4597 and `smoke2.log` worked immediately.
Both the stale task and its orphan `laws.exe` (PID 47264) were killed afterwards.

## Key Decisions

- **Record-only execution emission.** `CreateExport` and `UpdateExport` write one
  `DELIVERY_SUCCESS` execution row instead of producing a real CUR object. A scheduler that
  renders Parquet and writes to the target bucket needs the S3 service's state handle from
  inside this module, which crosses a layer boundary the plan did not open. Deferred as
  DEBT-002.
- **Tag operations fold into the export record.** floci keeps tags on the export entity.
  laws keeps them in a separate map keyed by ARN so `TagResource` can answer with the 200-entry
  limit error without loading the whole export.
- **ARN is the primary key, not the name.** AWS allows a rename through `UpdateExport`, so a
  name-keyed store would have to migrate rows on every update.

## Debt

| ID | Title | State |
|---|---|---|
| DEBT-002 | Emit a real CUR report object into the export's S3 destination on create/update | waiting on `event:s3-write-from-service-layer` |

Counts after this plan: `DEBT  overdue=0  scheduled=0  waiting=2  open=0  done=0  dropped=0`

## Next Phase Readiness

3 of ~34 absent services done. The dispatch-arm pattern is now proven end to end twice
(01-02 tagging, 01-04 bcmdataexports), including the live-request evidence 01-02 asked for.
`.paul/runs/smoke-bcmdataexports.cmd` is the first repeatable live harness in this repo and
the template for the next ones.

Open concern carried forward: sibling plans 01-03 and 01-05..01-07 also edit
`src/services/mod.rs` and `src/main.rs`. Each must rebase onto the current file rather than
assume line numbers.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: no candidate
