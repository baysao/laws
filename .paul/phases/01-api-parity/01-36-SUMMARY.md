---
phase: 01-api-parity
plan: 36
completed: 2026-12-26
description: "EMR on EKS: all 25 controller operations plus tags, immediate-mode job runs, signed routing — verified on the build host"
type: Summary
about: "laws"
---

# Phase 1 Plan 36: emrcontainers — virtual clusters, job runs, endpoints, templates, security configurations — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/emr_containers.rs` | New module (2,629 lines): virtual clusters (create, list, describe, update, delete), job runs (start, list, describe, cancel), managed endpoints with session credentials, job templates with parameter substitution, security configurations, and tag / untag / list-tags on `/tags/{arn}`. Request shapes are checked against a table of the upstream model constraints. clientToken records make create calls idempotent. 17 tests |
| `src/protocol/signed_route.rs` | One `Contested` entry: prefix `/_emrcontainers`, `SignedFor("emr-containers")`, owning the `/virtualclusters`, `/jobtemplates`, `/securityconfigurations` and `/tags` roots |
| `src/services/mod.rs` | `pub mod emr_containers;` |
| `src/main.rs` | Router built and merged. The EKS state is now held in `eks_state` and shared with this service |
| `.paul/runs/smoke_emrcontainers.sh` | Live smoke for the build host: 48 checks over EKS, AC-1..AC-5, endpoint, template, security configuration, tags and the signed route |

New tables: `emrcontainers_virtual_clusters`, `emrcontainers_job_runs`, `emrcontainers_endpoints`, `emrcontainers_job_templates`, `emrcontainers_security_configurations`.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Virtual cluster | PASS | `deleted_virtual_cluster_reads_as_terminated`: after delete, describe reads `TERMINATED`; a run on it is refused with 400 `ValidationException` "Virtual cluster state TERMINATED is not valid to create resource JobRun." |
| AC-2 Job run | PASS | `job_run_completes_once_submitted`: `COMPLETED` with `createdAt` and `finishedAt`. A missing EKS cluster gives `FAILED`, stateDetails "Cluster {name} does not exist." |
| AC-3 Cancel | PASS | `cancel_of_a_finished_run_is_refused`: 400 `ValidationException` "Job run {id} is COMPLETED and can't be cancelled." |
| AC-4 Idempotency | PASS | `start_job_run_is_idempotent_by_client_token`: same id and ARN twice, one run listed |
| AC-5 Filters | PASS | `list_job_runs_filters_by_state`: 400 `ValidationException` "Invalid parameter at 'states' failed to satisfy constraint: 'Member must satisfy enum value set: [PENDING, SUBMITTED, RUNNING, FAILED, CANCELLED, CANCEL_PENDING, COMPLETED]'". The plan's text is amended to this (see Deviations) |

## Verification

All of it ran on the build host `103.93.92.38` (`/app/laws`, `CARGO_TARGET_DIR=/app/laws-target`). Nothing was built on the dev box.

- `cargo build`: exit 0, **one warning**: `unused dependency tempfile` (DEBT-019). The zero-warnings check is not met.
- `cargo test emr_containers::`: 17 passed, 0 failed, five runs in a row.
- Full `cargo test`: 418 passed, 0 failed (`.paul/runs/emrcontainers-full-01-36.txt`).
- `.paul/runs/smoke_emrcontainers.sh`: 48 PASS, 0 FAIL, ALL PASS (`.paul/runs/emrcontainers-smoke.txt`). No server process left running.
- Must-not-break: `terminal_job_states_never_change` covers COMPLETED, CANCELLED and FAILED, each through cancel, cancel again, virtual-cluster delete and cancel once more, then compares the whole stored record. Red with the guard dropped fails `(200, "")` vs `(400, "ValidationException")` (`01-36-mnb-red.txt`); green passes (`01-36-mnb.txt`).
- L-001: bodies are raw bytes with `--data-binary @file`. L-002: every id and ARN comes from a create response. L-003: stored values are cloned before a write; no read guard spans one. L-004: persistence and idempotency read in `EmrContainersService.java`. L-005: probes written from real ids. L-006: job states read upstream before any transition was ported.

## Must Not Break

**Pass.** The first qualify run failed it: cancel of a `COMPLETED` run answered 200. The cause was not the service. A red run had been built into the shared target directory, which overwrote the test binary; cargo then ran that defective binary against correct source without relinking. Re-run with the binary rebuilt: five clean passes. A second red run in its own target directory fails as it should, and the main target stays green straight after it.

### UNIFY reconciliation (2026-12-26)

- Plan versus actual: three tasks completed. AC-1..AC-4 as written. AC-5's message differs from the plan's text because the plan's text does not exist upstream; the AC in the plan is amended to the upstream message, and the behaviour was never changed to meet the plan.
- Must-not-break: **Pass**, graded from files and a fresh run. `cargo test emr_containers::tests::terminal_job_states_never_change` on the host at UNIFY exits 0; the source is unchanged since the green run (2,629 lines, guard at `emr_containers.rs:548`). `01-36-mnb-red.txt` names the failing test and the `(200, "")` assertion, exit 101. Waivers: `src/services/mod.rs` and `src/main.rs` are both in `files_modified`. The `main.rs` waiver says "wiring"; one existing line was rewritten to share the EKS state, recorded under Deviations.
- **Contamination caveat.** Every test and smoke ran on a tree that also carries uncommitted work from 01-17..01-35 (13 other service files and both hub files are modified). They prove the current tree works, not this plan's commit in isolation.
- Skill audit: the plan names no required skill and `SPECIAL-FLOWS.md` has no phase override for this phase, so there is nothing to audit.
- Re-derived counts: 17 tests in the module and 418 in the full suite come from the host's `test result` lines, not from a hand count.
- The first verify round reported a failing must-not-break check that was a stale test binary, not a code defect (see Must Not Break). Recorded so a later reader does not reopen it as a bug.

## Deviations

- **AC-5 message.** The plan asked for "Invalid value for states: ...". The upstream service only uses that form for `createdAfter` and `createdBefore`; an unknown state fails the enum check with the message in the table above. The parity source wins, and the AC text in the plan is amended.
- **One existing line rewritten in `main.rs`.** `let eks_router = services::eks::router(Arc::new(services::eks::EksState::new(&_db)));` became two lines holding `eks_state`. Without it a cluster created through the EKS router is invisible to job runs. The plan said to add lines only.
- **Smoke is a bash script**, not the `.ps1` the plan named. Builds and tests now run on the build host, where no PowerShell runs. The plan is amended.
- **Red run is a copy of the tree on the host**, not a git worktree: the host has no `.git`. The copy gets its own `CARGO_TARGET_DIR`. The plan is amended.
- **Shortcuts in the port**, all deliberate: immediate mode only (a run is `COMPLETED` when `StartJobRun` returns); scheduler limits are validated and stored but not enforced; `eksAccessEntryIntegrated` is always false; EKS clusters are looked up by name only; `createdBy` is `arn:aws:iam::{account}:user/{accessKeyId}`, or `user/laws` with no header; when one request breaks several shape constraints, the reported one may differ from upstream's order; `states` and `types` accept comma-separated values (an assumption, not verified upstream); a parametric template member must be a whole `${param}` or a whole literal.
- No clippy or rustfmt was run.

## Deferred Items

| Debt | What is owed |
|---|---|
| DEBT-019 | `Cargo.toml` declares an unused `tempfile` dependency; `Cargo.toml` was off limits here |
| DEBT-020 | This plan's files are uncommitted. **UNIFIED is not landed: 12 files stay uncommitted until the user commits** (`src/services/emr_containers.rs`, `src/protocol/signed_route.rs`, `src/services/mod.rs`, `src/main.rs`, the smoke script, two run logs, the PLAN, this SUMMARY, both red/green logs) |

DEBT-001, 002, 006, 007, 009, 010, 011, 012 untouched (`waiting` on events this plan does not fire).

## Open Risk

Three plans (01-34, 01-35, 01-36) now share uncommitted `src/services/mod.rs` and `src/main.rs`. `src/protocol/signed_route.rs` is itself untracked. A reset of the working tree loses all three at once.

## Reflect and RSI

skipped (reflect: none). This is not the last plan of the phase. `learnings` is off, so `.paul/LEARNINGS.md` was not read or written. rules: +0, decisions: +3 (STATE Decisions: build and test on the build host only; a red run gets its own target directory; EMR on EKS run states). debt: +2 added (DEBT-019, DEBT-020), 0 discharged.

## Next

Run `/paul-unify` for 01-36. Committing 01-34, 01-35 and 01-36 first (DEBT-017, 018, 020) would stop a fourth plan stacking on uncommitted hub files.
