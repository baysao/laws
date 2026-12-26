---
phase: 01-api-parity
plan: 39
completed: 2026-12-26
description: "Timestream for InfluxDB control plane under AmazonTimestreamInfluxDB.: 24 operations over instances, clusters, parameter groups, backups and tags, verified on the build host"
type: Summary
about: "laws"
---

# Phase 1 Plan 39: timestreaminfluxdb — instances, clusters, parameter groups, backups, tags — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/timestream_influxdb.rs` | New module (2,633 lines), 24 operations reached through `POST /` with `X-Amz-Target: AmazonTimestreamInfluxDB.<Op>`. Instance: `CreateDbInstance`, `GetDbInstance`, `ListDbInstances`, `UpdateDbInstance`, `RebootDbInstance`, `DeleteDbInstance`. Cluster: `CreateDbCluster`, `GetDbCluster`, `ListDbClusters`, `ListDbInstancesForCluster`, `UpdateDbCluster`, `RebootDbCluster`, `DeleteDbCluster`. Parameter group: `CreateDbParameterGroup`, `GetDbParameterGroup`, `ListDbParameterGroups`. Backup: `CreateDbBackup`, `GetDbBackup`, `ListDbBackups`, `DeleteDbBackup`, `RestoreFromDbBackup`. Tags: `ListTagsForResource`, `TagResource`, `UntagResource`. An unknown operation is 404 `UnknownOperationException` |
| `src/services/mod.rs` | One line, `pub mod timestream_influxdb;` |
| `src/main.rs` | One field and one constructor line in `DispatchState`, one `else if` arm on the `AmazonTimestreamInfluxDB.` target prefix |
| `.paul/runs/smoke_timestreaminfluxdb.ps1` | Live smoke, run on the build host through `sshq`: 63 checks, AC-1..AC-5 |

State lives in `PersistedDashMap<Value>` tables for instances, clusters, parameter groups and backups, plus `timestream_influxdb_tags`, an ARN-keyed `PersistedDashMap<Tags>`. The existing `src/services/timestream.rs` and its target are untouched. The operator password given at create is never written to a response.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Instance states | PASS | create answers `CREATING`; a later get shows `AVAILABLE` (unit test `create_answers_creating_and_a_later_read_shows_available`, smoke "AC-1 a later get shows AVAILABLE") |
| AC-2 Duplicate | PASS, with the name changed | a second create of the same name is `ConflictException` "A DB instance named {name} already exists." The name is `i1-instance`, not `i1`: upstream refuses `i1` with `ValidationException` "name must have length between 3 and 40." (names are 3 to 40 characters), so the AC's literal name cannot exist. The `i1` refusal is asserted on its own (unit test `second_create_of_the_same_name_is_a_conflict`, `validation_messages_follow_the_upstream_text`) |
| AC-3 Cluster member | PASS | update and delete on a member are `ConflictException` "DB instance {id} belongs to DB cluster {clusterId}; nodes can't be removed individually, delete the DB cluster instead." and the instance remains. Reboot on a member is accepted and answers `REBOOTING`, as floci does (unit test `deleting_a_cluster_member_is_refused_and_the_member_remains`, smoke "AC-3 member ...") |
| AC-4 Backup and restore | PASS | a backup answers `IN_PROGRESS`, a later get shows `COMPLETED`; `RestoreFromDbBackup` answers `RESTORING` and a new instance exists with the source's allocated storage, instance type, deployment type, organization and bucket, its own id, and the request's tags (unit test `restore_gives_a_new_instance_with_the_source_settings`, smoke "AC-4 the restored instance has the source settings") |
| AC-5 Password | PASS | the raw bytes of the create, get, list, cluster-member, backup and restore answers do not contain the password; the get carries an `influxAuthParametersSecretArn` (unit test `password_never_appears_in_a_response`, eight "holds no password" smoke checks) |

Also carried from the parity source and asserted: the same conflict form for clusters, parameter groups and backups; update answering `UPDATING_INSTANCE_TYPE` or `UPDATING_DEPLOYMENT_TYPE` and reboot `REBOOTING` while the record stays `AVAILABLE`; cluster update reaching every member; a backup taking the source's secret ARN; tag round trip and the `ServiceQuotaExceededException` limit; name, engine and parameter-group rules with the upstream text; paged and filtered lists.

## Verification

All of it ran on the build host `103.93.92.38` (`/app/laws`, `CARGO_TARGET_DIR=/app/laws-target`, commands through `sshq`; cargo needs `/home/victortran/.cargo/bin` on `PATH` there, because the sshq shell is not a login shell). Nothing was built on the dev box. The counts are the orchestrator's own re-run after the worker returned; the worker's numbers matched.

- `cargo build`: exit 0, **one warning**: `unused dependency tempfile` at `Cargo.toml:35` (DEBT-019, older than this plan; `Cargo.toml` is outside it). No warning names this plan's files (`.paul/runs/timestreaminfluxdb-build-01-39.txt`). The zero-warnings check is not met.
- `cargo test timestream_influxdb::`: 11 passed, 0 failed, 435 filtered out.
- Full `cargo test`: 446 passed, 0 failed (`.paul/runs/timestreaminfluxdb-full-01-39.txt`).
- `.paul/runs/smoke_timestreaminfluxdb.ps1`: 63 PASS, 0 FAIL, `SMOKE PASSED`, re-run by the orchestrator on the final tree (`.paul/runs/timestreaminfluxdb-smoke.txt`). It starts the server on a free port without `--persist`, goes through the real router, and stops only the process id it started.
- L-001: every body is a JSON file sent with `curl --data-binary @file`. L-002: every id and ARN comes from a create or get answer. L-003: each stored value is cloned out before a write; no read guard spans one. L-004: the persistence and idempotency of every operation were read in `TimestreamInfluxDbService.java`. L-005: the smoke compares exact status, `__type` and `message` read from answers, with no probe regex. L-006: the status answers and the cluster-member rules were read upstream before the handlers were written.

## Must Not Break

**Pass**, at the level `bounded`.

- Sentence: if a cluster's instance can be deleted alone, the cluster state no longer matches its members.
- Check: `cargo test timestream_influxdb::tests::cluster_members_follow_their_cluster`.
- Red (`01-39-mnb-red.txt`): a `tar` copy of the uncommitted tree in `/tmp/laws-red-0139`, with the line `require_removable(&instance)?;` deleted from `DeleteDbInstance` (matching lines 1 → 0), built with its own `CARGO_TARGET_DIR=/tmp/laws-red-0139-target`. Exit 101 at `src/services/timestream_influxdb.rs:2376`: `called Result::unwrap_err() on an Ok value` for the member delete. Both temporary folders are removed afterwards.
- Green (`01-39-mnb.txt`): exit 0 on the real tree after the red run, source sha `7379b7c4…`. The shared target was never used for the red build.
- Waivers: `src/services/mod.rs` (module declaration only) and `src/main.rs` (one field, one constructor line, one dispatch arm), covered by the live smoke, which goes through the real router. Both are logged in DECISIONS.md.

## Judge Rounds

Not run: `preferences.judge_rounds` is not set in `.paul/config.md`, which reads as `0`.

## Schedule

One plan, three tasks, run in order: Task 1 (instances, parameter groups, wiring), Task 2 (clusters, backups, restore, tags), Task 3 (smoke). The module was written by one background worker in a single pass, then each task was qualified by the orchestrator on the merged tree. No wave had more than one unit.

## Decisions and Deviations

- AC-2's instance is named `i1-instance`, because upstream refuses a two-character name (see the AC table).
- The pagination token is a numeric offset; anything else is `ValidationException` "Invalid nextToken." Upstream's cursor is opaque.
- Tags are kept in a separate ARN-keyed table, not inside each record.
- `ListDbInstances` returns summaries without `dbClusterId`; `UpdateDbCluster`, `RebootDbCluster` and `DeleteDbCluster` return `dbClusterStatus` only. Both match `TimestreamInfluxDbJsonHandler.java`.
- "Resource {id} must be AVAILABLE to take a backup; it is {s}." is implemented but cannot fire, because every stored record is `AVAILABLE`.
- Hub-file commit held: `commit held: src/main.rs, src/services/mod.rs` (uncommitted lines from plans 01-17..01-38 were already there). The two new files are committed in `86fd106`; the hub lines wait for the stacked-commit split (DEBT-017/018/020/022/028 and DEBT-030).

## Deferred Rows

| Row | What is owed | Owner, trigger |
|---|---|---|
| DEBT-029 | Create the READONLY InfluxDB auth-parameters secret in Secrets Manager state as floci does; laws mints only its ARN | agent, `event:timestreaminfluxdb-auth-secret` |
| DEBT-030 | Commit the 01-39 hub lines (`src/main.rs`, `src/services/mod.rs`) with the stacked per-plan commits | owner, `event:first-commit` |
| DEBT-019 | The one `cargo build` warning (`tempfile`); not from this plan | agent, `event:cargo-manifest-edit` |

## Commits

- `86fd106` `feat(services): add timestreaminfluxdb control plane (01-39)`: `src/services/timestream_influxdb.rs` and `.paul/runs/smoke_timestreaminfluxdb.ps1`.
- Held: the `src/main.rs` and `src/services/mod.rs` lines (DEBT-030).
- This plan's records (PLAN, SUMMARY, red and green files) are committed after UNIFY.

## UNIFY reconciliation (2026-12-26)

- Plan versus actual: three tasks completed as written; AC-1..AC-5 pass with the exact codes and messages in the table above. AC-2 passes with a different instance name than its text (`i1-instance`, because upstream refuses names under 3 characters); that is a change to the AC's fixture, recorded in DECISIONS.md.
- Must-not-break: **Pass** at level `bounded`, graded from the files and a fresh run. The red file shows `RED_EXIT 101` with the planted line's count going from 1 to 0 in the copy; the green file shows `GREEN_EXIT 0` at source sha `7379b7c4…`. At UNIFY the check ran again on the host with the same sha: 1 passed, exit 0. The red copy was removed from the host.
- Judge rounds: not configured (`judge_rounds` unset), none run.
- Waivers: 2 named by the plan (`src/services/mod.rs`, `src/main.rs`), both in `files_modified`; `src/main.rs` gained three lines and `src/services/mod.rs` one. Both are logged in DECISIONS.md.
- Debt: `debt.py --run-checks` at APPLY start reported 0 overdue, 24 waiting, 0 open. This plan added DEBT-029 and DEBT-030 and discharged nothing: 0 overdue, 26 waiting, 0 open, over the 12-row budget.
- Artifact inventory: `src/services/timestream_influxdb.rs` and the smoke script are in `86fd106`. The PLAN, SUMMARY and red/green files are committed at close. The hub lines are DEBT-030. Evidence logs under `.paul/runs/timestreaminfluxdb-*` are untracked, like those of the earlier plans.
- **UNIFIED is not landed.** Commit `86fd106` does not build on its own: it needs the hub lines, which are still uncommitted with five earlier plans' work (DEBT-017/018/020/022/028/030). The working tree builds and passes; `HEAD` alone does not.
- Contamination caveat: every test and smoke ran on a tree that also carries uncommitted work from 01-17..01-38. They prove the current tree works, not this plan's change in isolation.
- Skill audit: no `SPECIAL-FLOWS.md` and the plan names no required skill, so there is nothing to audit.

## Reflect and RSI

- reflect: skipped (reflect: none; 01-39 is not the phase's last plan)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
- learnings: store off (`learnings: false`)

## Next Phase Readiness

01-40 (kinesisanalytics) shares `src/main.rs` and `src/services/mod.rs` with this plan and depends on nothing; re-read both hub files before editing them. Three plans remain after it: 01-41 (dsql), 01-42 and 01-43.
