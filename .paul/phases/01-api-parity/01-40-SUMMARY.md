---
phase: 01-api-parity
plan: 40
completed: 2026-12-26
description: "Managed Service for Apache Flink (Kinesis Analytics v2) under KinesisAnalytics_20180523.: 15 application, snapshot and tag operations, verified on the build host"
type: Summary
about: "laws"
---

# Phase 1 Plan 40: kinesisanalytics — applications, snapshots, tags — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/kinesis_analytics.rs` | New module (1,437 lines), 15 operations reached through `POST /` with `X-Amz-Target: KinesisAnalytics_20180523.<Op>`. Application: `CreateApplication`, `DescribeApplication`, `ListApplications`, `UpdateApplication`, `StartApplication`, `StopApplication`, `DeleteApplication`, `CreateApplicationPresignedUrl`. Snapshot: `CreateApplicationSnapshot`, `DescribeApplicationSnapshot`, `ListApplicationSnapshots`, `DeleteApplicationSnapshot`. Tags: `TagResource`, `UntagResource`, `ListTagsForResource`. An unknown action is 400 `UnsupportedOperation` "Operation {a} is not supported." |
| `src/services/mod.rs` | One line, `pub mod kinesis_analytics;` |
| `src/main.rs` | One field and one constructor line in `DispatchState`, one `else if` arm on the `KinesisAnalytics_20180523.` target prefix |
| `.paul/runs/smoke_kinesisanalytics.ps1` | Live smoke, run on the build host through `sshq`: 53 checks, AC-1..AC-5 |

State lives in `PersistedDashMap<Value>` tables for applications and snapshots, and a `PersistedDashMap<BTreeMap<String, Option<String>>>` of tags keyed by ARN (this API lists a tag without its `Value` when none was given). No Flink job runs; the v1 SQL API is not included.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 States | PASS | create gives `READY`, start `RUNNING`; a second start is `ResourceInUseException` "Application {n} cannot be started while in state RUNNING; it must be READY" |
| AC-2 Version check | PASS | an application at version 2 updated with version 1 is `ConcurrentModificationException` "Provided CurrentApplicationVersionId 1 does not match the current version 2", and the stored application is unchanged |
| AC-3 Delete guard | PASS | deleting a running application with its stored `CreateTimestamp` is `ResourceInUseException` "Application {n} cannot be deleted while in state RUNNING; stop the application first" |
| AC-4 Delete timestamp | PASS | deleting a stopped application with another `CreateTimestamp` is `InvalidArgumentException` "Provided CreateTimestamp does not match application {n}" |
| AC-5 Snapshots | PASS | two snapshot creates with one name on a running application with code: the second is `ResourceInUseException` "Snapshot already exists: {n}", and one is listed with `SnapshotStatus` `READY` |

All five are unit tests in the module and checks in the smoke.

## Verification

All of it ran on the build host `103.93.92.38` (`/app/laws`, `CARGO_TARGET_DIR=/app/laws-target`, commands through `sshq`). Nothing was built on the dev box. The counts are the orchestrator's own re-run after the worker returned; they match its report.

- `cargo build`: exit 0, **one warning**: `unused dependency tempfile` at `Cargo.toml:35` (DEBT-019, older than this plan). The zero-warnings check is not met (`.paul/runs/kinesisanalytics-build-01-40.txt`).
- `cargo test kinesis_analytics::`: 18 passed, 0 failed, 446 filtered out (`.paul/runs/kinesisanalytics-unit-01-40.txt`).
- Full `cargo test`: 464 passed, 0 failed (`.paul/runs/kinesisanalytics-full-01-40.txt`).
- `.paul/runs/smoke_kinesisanalytics.ps1`: 53 PASS, 0 FAIL, re-run by the orchestrator on the final tree (`.paul/runs/kinesisanalytics-smoke.txt`). It starts the server on a free port without `--persist`, goes through the real router, and stops only the process id it started.
- L-001: every body is a JSON file sent with `curl --data-binary @file`. L-002: every ARN and name comes from a create or describe answer. L-003: each stored value is cloned out before a write; no read guard spans one. L-004: the persistence and idempotency of every operation were read in `KinesisAnalyticsV2Service.java`. L-005: the smoke compares exact status, `__type` and `message`, with no probe regex. L-006: the state machine was read upstream before the handlers were written.

## Must Not Break

**Pass**, at the level `bounded`.

- Sentence: if two deployers can both update from the same version, one change is lost without an error.
- Check: `cargo test kinesis_analytics::tests::stale_version_update_is_refused` (two sequential stale updates, then 8 concurrent updates from one version through `handle_request`, of which exactly one gets 200).
- Red (`01-40-mnb-red.txt`): a `tar` copy of the uncommitted tree in `/tmp/laws-red-0140`, with the version comparison line deleted from `UpdateApplication` (matching lines 1 → 0), built with its own `CARGO_TARGET_DIR=/tmp/laws-red-0140-target`. Exit 101 at `src/services/kinesis_analytics.rs:922`. Both temporary folders are removed afterwards.
- Green (`01-40-mnb.txt`): exit 0 on the real tree after the red run, source sha `c5ebf43b…`. The shared target was never used for the red build.
- Waivers: `src/services/mod.rs` (module declaration only) and `src/main.rs` (one field, one constructor line, one dispatch arm), covered by the live smoke. Both are logged in DECISIONS.md.

## Schedule

One plan, two tasks, run in order: Task 1 (applications and wiring), Task 2 (snapshots, tags, smoke). One background worker wrote the module in a single pass; each task was qualified by the orchestrator on the merged tree. No wave had more than one unit.

## Decisions and Deviations

- `CreateApplicationPresignedUrl` never succeeds: floci returns the application's REST endpoint, which is null without a container, so even a running application gets `ResourceInUseException` "Application {n} is not available for this operation". The plan lists the operation without saying it succeeds; laws answers as floci does.
- `DeleteApplication` checks `CreateTimestamp` before the status, as the Java does, so AC-3's test sends the stored timestamp.
- A snapshot needs a running application with code and snapshots enabled (`InvalidRequestException` otherwise); `DeleteApplicationSnapshot` requires `SnapshotCreationTimestamp`.
- The pagination token is the last name of the page, as in the Java (Limit 1..50), not the offset token of `crate::pagination`.
- Tags are kept in their own table that preserves a missing `Value`, not through `crate::protocol::tags`.
- Two small Java helpers were approximated, not read: `JsonNodes.asText` on a non-string node (treated as absent) and `AwsArnUtils.resourceIfArnFor` (an S3 ARN yields the part after the fifth colon; anything else is the bucket name).
- Hub-file commit held: `commit held: src/main.rs, src/services/mod.rs` (uncommitted lines from plans 01-17..01-39 were already there). The two new files are committed in `22301bc`; the hub lines are DEBT-031.

## Commits

- `22301bc` `feat(services): add kinesisanalytics v2 control plane (01-40)`: `src/services/kinesis_analytics.rs` and `.paul/runs/smoke_kinesisanalytics.ps1`.
- This plan's records (PLAN, SUMMARY, red and green files) are committed at close.

## UNIFY reconciliation (2026-12-26)

- Plan versus actual: two tasks completed as written; AC-1..AC-5 pass with the exact codes and messages in the table above.
- Must-not-break: **Pass** at level `bounded`, graded from the files. The red file shows `RED_EXIT 101` with the planted line's count going from 1 to 0 in the copy; the green file shows `GREEN_EXIT 0` at source sha `c5ebf43b…`, written after the red run on the same tree.
- Judge rounds: not configured (`judge_rounds` unset), none run.
- Waivers: 2 named by the plan, both in `files_modified`; `src/main.rs` gained three lines and `src/services/mod.rs` one. Both are logged in DECISIONS.md.
- Debt: `debt.py --run-checks` at APPLY start reported 0 overdue, 26 waiting, 0 open. This plan added DEBT-031 and discharged nothing: 0 overdue, 27 waiting, 0 open, over the 12-row budget.
- **UNIFIED is not landed.** Commit `22301bc` does not build on its own: it needs the hub lines, which are uncommitted with six earlier plans' work (DEBT-017/018/020/022/028/030/031). The working tree builds and passes; `HEAD` alone does not.
- Contamination caveat: every test and smoke ran on a tree that also carries uncommitted work from 01-17..01-39. They prove the current tree works, not this plan's change in isolation.
- Skill audit: no `SPECIAL-FLOWS.md` and the plan names no required skill, so there is nothing to audit.

## Reflect and RSI

- reflect: skipped (reflect: none; 01-40 is not the phase's last plan)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
- learnings: store off (`learnings: false`)

## Deferred Rows

| Row | What is owed | Owner, trigger |
|---|---|---|
| DEBT-031 | Commit the 01-40 hub lines (`src/main.rs`, `src/services/mod.rs`) with the stacked per-plan commits | owner, `event:first-commit` |
| DEBT-019 | The one `cargo build` warning (`tempfile`); not from this plan | agent, `event:cargo-manifest-edit` |

## Next Phase Readiness

01-41 (dsql) shares `src/main.rs` and `src/services/mod.rs` with this plan; re-read both before editing them. 01-42 and 01-43 follow it.
