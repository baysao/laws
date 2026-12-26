---
phase: 01-api-parity
plan: 37
completed: 2026-12-26
description: "EventBridge v2 A: CBOR service skeleton, event buses, resource policies and tags over Smithy RPC v2 CBOR — verified on the build host"
type: Summary
about: "laws"
---

# Phase 1 Plan 37: eventbridgev2 A — event buses, resource policies, tags — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/eventbridge_v2.rs` | New module (2,391 lines): the CBOR dispatcher on `/service/AWSEventsV2/operation/{Op}`, the service's own response encoder (tag 1 on timestamp members, namespace plus `Message` on modeled errors), request-shape checks, and 12 operations: `CreateEventBus`, `DescribeEventBus`, `UpdateEventBus`, `DeleteEventBus`, `ListEventBuses`, `PutResourcePolicy`, `GetResourcePolicy`, `ListResourcePolicies`, `DeleteResourcePolicy`, `TagResource`, `UntagResource`, `ListTagsForResource` |
| `src/services/mod.rs` | `pub mod eventbridge_v2;` |
| `src/main.rs` | Router built (state shares the KMS state, read to refuse a bus's key) and merged |
| `.paul/runs/smoke_eventbridgev2_buses.ps1` | Live smoke, run on the build host through `sshq`: 26 checks, AC-1..AC-5 |

New table: `eventbridgev2_buses`, keyed `{region}::{name}`. Stored members starting `_` (`_client_token`, `_create_request`, `_sequence_number`) never leave the service.

Subscribers, event sources and events are 01-38 and are not here. `DeleteEventBus` has nothing to refuse yet; 01-38 adds the in-use check.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Bus lifecycle | PASS | create, describe, update, list and delete over CBOR; `CreationTime`, `LastModifiedTime` and `RetentionWindowStartTime` carry tag 1 on the wire; a describe after delete is 404 `ResourceNotFoundException` "Event bus {arn} does not exist." |
| AC-2 Duplicate | PASS | 409 `ResourceAlreadyExistsException` "Resource already exists" |
| AC-3 Error shape | PASS | `__type` is `com.amazon.nexus.v20250515.exceptions#` plus the code and the text is in `Message`, for every modeled error in the tests and the smoke. An unknown operation is 400 `UnsupportedOperation` in the generic envelope. |
| AC-4 Policies | PASS | put, list, read and delete work with revision checks; a stale or `NO_POLICY` revision is 409 `ConflictException`; `AWS_RAM` is 403 `AccessDeniedException` "Only AWS Resource Access Manager can modify the AWS_RAM resource policy" |
| AC-5 Reserved tags | PASS | `aws:x` is 403 `AccessDeniedException` "Not authorized to set or remove tag keys with the reserved 'aws:' prefix", case-insensitive, and `ListTagsForResource` is unchanged after |

Also carried from the parity source and asserted: `ClientToken` idempotency on create (a repeat returns the first bus, a changed request is 409 `IdempotentParameterMismatchException`), the 50-stored-tag `LimitExceededException`, a bus recreated under a name not answering to the old ARN, cross-account 403 and cross-region 400 on tag calls, and the policy document checks (empty policy, unknown element, missing `Action` / `Resource`, `Allow` with `NotPrincipal`, unknown condition operator, bare account ids kept as root ARNs).

## Verification

All of it ran on the build host `103.93.92.38` (`/app/laws`, `CARGO_TARGET_DIR=/app/laws-target`, commands through `sshq`). Nothing was built on the dev box.

- `cargo build`: exit 0, **one warning**: `unused dependency tempfile` (DEBT-019, older than this plan; `Cargo.toml` is outside it). The zero-warnings check is not met.
- `cargo test eventbridge_v2::`: 5 passed, 0 failed, no warning from this module.
- Full `cargo test`: 423 passed, 0 failed (`.paul/runs/eventbridgev2-full-01-37.txt`).
- `.paul/runs/smoke_eventbridgev2_buses.ps1`: 26 PASS, 0 FAIL, `SMOKE PASSED` (`.paul/runs/eventbridgev2-smoke.txt`). It goes through the real router on a free port and stops only the process it started.
- L-001: each request is CBOR written to a file and sent with `curl --data-binary @file`. L-002: the bus ARN comes from the create answer and the revision id from the put answer; nothing is built by hand. L-003: every stored value is cloned out before a write; no read guard spans one. L-004: bus, policy and tag persistence and the idempotency were read in `EventBridgeV2Service.java`. L-005: the smoke compares exact values read from responses, with no probe regex. L-006: no handler state machine was changed.

## Must Not Break

**Pass**, at the level `bounded`: the five timestamp members and the fifteen modeled error codes this plan writes.

- Check: `cargo test eventbridge_v2::tests::wire_shapes_decode_as_the_sdk_expects`.
- Red (`01-37-mnb-red.txt`): a copy of the tree on the host with its own target directory, tag 1 removed from before each timestamp member. Exit 101, "CreationTime is tagged as a time: left 251, right 193". The copy is removed.
- Green (`01-37-mnb.txt`): exit 0 on the real tree at `e3cfb53`, before and after the red build, with the shared target untouched.
- Waivers: `src/services/mod.rs` (one declaration line) and `src/main.rs` (wiring, checked by the live smoke). Both are logged in DECISIONS.md.

## Schedule

One plan, three tasks, run in order: Task 1 then Task 2 share `eventbridge_v2.rs`, and Task 3 needs both. No wave had more than one unit, so nothing ran in parallel and no hub lines were collected from workers. The two hub files were re-read right before each edit and gained lines only.

## Issues Encountered

- **Five compile rounds.** The first draft of the file's last sections was written badly and rewritten before any build. After that: the rand 0.10 trait import, a tuple destructure, a `?` in a `bool` function, and a test helper that awaited inside a sync closure.
- **A real panic in `parse_arn`.** It indexed the parts of an ARN before checking how many there were, so `not-an-arn` as a `ResourceArn` would have crashed the handler thread. Caught by the shape test; now it answers the validation error.
- **The ARN pattern check rejected real ARNs.** It required every id byte to be a lowercase letter, so the digits in a generated id failed it. Caught by the tests.
- **A spec drift caught by the live smoke.** `ListResourcePolicies` summaries carried a `ResourceArn` that floci does not send. Removed from the service and pinned in a test.
- **Several test defects of my own**, each fixed and not product code: a raw string holding the literal text `arn`, a stale binding left by a blanket rename, a 13-byte window against a 17-byte member name, and reading the policy document off the Put answer, which carries only the identity.

## Deviations

- **Smoke script runs remotely.** The plan names a `.ps1` and the older `.ps1` scripts run a local `laws.exe`. With builds on the build host only, this one writes its smoke body into `.paul/runs/` and runs it on the host. Logged as a decision.
- **Policy text order and violation wording (DEBT-021).** The kept policy document has the right members but sorted keys, where floci keeps statement order. The `TagResource` / `UntagResource` map and list violation messages are worded close to floci's form, not copied from it (its `mapKeys` / `mapValues` wording was not read). Both are in one debt row with a test as the landing condition.
- **Tag answer order.** floci answers `ListTagsForResource` in Java `HashMap` order; laws answers sorted keys. A CBOR map is unordered to the SDK.

## Deferred rows (a view of the store)

- DEBT-021 kept policy text order and tag violation wording — `event:eventbridgev2-policy-text-parity`
- DEBT-022 commit the 01-37 work — `event:first-commit` (owner)

The store held 16 waiting rows over its 12-row budget when this plan started and now holds 18. This plan scheduled none: every agent-owned row waits on an event it does not fire, DEBT-019 needs a `Cargo.toml` edit that the plan's boundaries forbid, and the rest are the owner's commits.

## Commits

`auto_commit` is false, so no commit was made. Modified and new files are left in the working tree for the owner (DEBT-022). Every test and smoke ran on a tree that also carries uncommitted work from 01-17..01-36; they prove the current tree works, not this plan's change in isolation.

## UNIFY reconciliation (2026-12-26)

- Plan versus actual: three tasks completed as written; AC-1..AC-5 pass with the exact codes and messages in the table above.
- Must-not-break: **Pass** at level `bounded`, graded from the files and a fresh run. `cargo test eventbridge_v2::tests::wire_shapes_decode_as_the_sdk_expects` on the host at UNIFY exits 0; the source is unchanged since the green run (sha `a2f6a9ec…` local and host); red file shows `RED_EXIT 101` and names the defect.
- Judge rounds: not configured (`judge_rounds` unset), none run.
- Waivers: 2 (`src/services/mod.rs`, `src/main.rs`), both in `files_modified` and logged in DECISIONS.md.
- Debt: `debt.py --run-checks` reports 0 overdue, 18 waiting, 0 open. Nothing was discharged by this plan; DEBT-021 and DEBT-022 were added at APPLY.
- Contamination caveat: every test and smoke ran on a tree that also carries uncommitted work from 01-17..01-36. They prove the current tree works, not this plan's change in isolation.
- Skill audit: no `SPECIAL-FLOWS.md` and the plan names no required skill, so there is nothing to audit.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)

## Next Phase Readiness

01-38 (subscribers, sources and events) extends this module and shares its two hub files. It should re-read both before editing, and it must add the in-use refusal to `DeleteEventBus` and the subscriber and event-source arms of the tag lookup.
