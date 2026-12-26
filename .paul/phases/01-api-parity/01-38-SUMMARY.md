---
phase: 01-api-parity
plan: 38
completed: 2026-12-26
description: "EventBridge v2 B: subscribers, event sources, PutEvents and PutRawEvents over Smithy RPC v2 CBOR, stored as asked and delivered nowhere — verified on the build host"
type: Summary
about: "laws"
---

# Phase 1 Plan 38: eventbridgev2 B — subscribers, event sources, events — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/eventbridge_v2_events.rs` | New module (4,911 lines), a child of `eventbridge_v2`: 14 operations. Subscribers: `CreateSubscriber`, `DescribeSubscriber`, `ListSubscribers`, `UpdateSubscriber`, `DeleteSubscriber`. Event sources: `CreateEventSource`, `DescribeEventSource`, `ListEventSources`, `UpdateEventSource`, `RotateWebhookCredentials`, `RevokeResource`, `DeleteEventSource`. Events: `PutEvents`, `PutRawEvents`. Plus the request-shape checks of these operations, the filter, target and webhook rules, and retention with the five-minute deduplication window |
| `src/services/eventbridge_v2.rs` | `EventBridgeV2State` gains the subscriber, event-source and retained-event tables, the in-memory deduplication window, the Secrets Manager state and an injectable clock. `DeleteEventBus` gets its in-use guard and moves revoked subscribers to an orphan key. The tag lookup (`find_taggable` / `taggable_not_found`) gains the subscriber and `event-sourcev2` arms and refuses to tag a revoked resource. The dispatcher hands unknown operations to the events module |
| `src/main.rs` | One argument added: the router's state now shares Secrets Manager's state (`dispatch_state.sm.clone()`) |
| `src/services/mod.rs` | Not touched: the module is declared inside `eventbridge_v2.rs` with a `#[path]` attribute, so the hub file gained no line |
| `.paul/runs/smoke_eventbridgev2_events.ps1` | Live smoke, run on the build host through `sshq`: 35 checks, AC-1..AC-5 |

New tables: `eventbridgev2_subscribers` (keyed `{region}::{bus}::{name}`, or `{region}::{bus}@{busId}::{name}` once the bus is deleted), `eventbridgev2_event_sources` (`{region}::{name}`), `eventbridgev2_retained_events` (`{busArn}::{sequenceNumber}`). Stored members starting `_` never leave the service. A webhook source's credential lives in Secrets Manager under `events-webhook!{uuid}`.

**Nothing is delivered.** A subscriber's target, filters, transformer, batch, retry and failure settings are validated and stored as requested, and its state (`RUNNING`, `STOPPED`, revoked) is kept and answered, but no event is ever sent to a target (DEBT-014). Events put to a bus are retained for the bus's retention period and deduplicated, and that is all that happens to them.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Subscriber | PASS | created, described, listed and updated over CBOR; after `RevokeResource` an update is 409 `InvalidStateException` "Subscriber is revoked and cannot be updated" |
| AC-2 Bus delete guard | PASS | with a live subscriber and a live webhook source, `DeleteEventBus` is 409 `ResourceInUseException` "The event bus cannot be deleted because it has subscribers and event sources that are not revoked. Delete or revoke them and retry." and the bus still describes. With only a source left the message is "...because it has one or more event sources..."; with only subscribers, "Event bus {name} still has subscribers; delete them first." A revoked subscriber or source does not hold the bus |
| AC-3 PutEvents | PASS | of three entries with the second lacking `Detail`, the first and third get `EventId`, `SequenceNumber` and `SuccessCode` `PUBLISHED`, the second gets `ErrorCode` `ValidationError` "PutEvents entry requires Detail", and `FailedEntryCount` is 1. A `Detail` that is not a JSON object is `MalformedDetail` "Detail is malformed." |
| AC-4 Deduplication | PASS | one event with a `DeduplicationId`, sent twice inside the window: the second is `DEDUPLICATED` with the first's `EventId` and `SequenceNumber`, and one event is retained (the unit test counts the bus's retained events). The window counts five minutes from the first time and is not extended. `DeduplicationConfiguration` `CONTENT_BASED` hashes the entry instead. The live smoke sees the second answer repeat the first's id |
| AC-5 Webhook source | PASS | `RotateWebhookCredentials` answers `{"SecretArn": ...}` and nothing else; the create, the rotation and a later `DescribeEventSource` carry no secret value. The credential is in Secrets Manager: the value the create gave, then the value a rotation names |

Also carried from the parity source and asserted: `ClientToken` idempotency on subscriber and event-source create (a repeat answers the first resource, a changed request is 409 `IdempotentParameterMismatchException`), the rotation token remembered for eight hours, a revoked subscriber outliving its bus under an orphan key with its description masked, a partner source refused as floci refuses it, an AWS-service source left as `CREATE_FAILED` when its pattern cannot stand alone, `PutRawEvents` per entry, and the subscriber and event-source arms of the tag calls.

## Verification

All of it ran on the build host `103.93.92.38` (`/app/laws`, `CARGO_TARGET_DIR=/app/laws-target`, commands through `sshq`). Nothing was built on the dev box.

- `cargo build`: exit 0, **one warning**: `unused dependency tempfile` (DEBT-019, older than this plan; `Cargo.toml` is outside it). No warning from this plan's code (`.paul/runs/eventbridgev2-events-build-01-38.txt`). The zero-warnings check is not met.
- `cargo test eventbridge_v2_events::`: 12 passed, 0 failed; both EventBridge v2 groups together: 17 passed.
- Full `cargo test`: 435 passed, 0 failed, on the final tree (`.paul/runs/eventbridgev2-events-full-01-38.txt`).
- `.paul/runs/smoke_eventbridgev2_events.ps1`: 35 PASS, 0 FAIL, `SMOKE PASSED`, last run on the final tree (`.paul/runs/eventbridgev2-events-smoke.txt`). It goes through the real router on a free port and stops only the process it started.
- L-001: each request is CBOR written to a file and sent with `curl --data-binary @file`; the one Secrets Manager read is raw JSON bytes sent the same way. L-002: the bus ARN, subscriber ARN, source ARN and secret ARN come from create answers; nothing is built by hand. L-003: every stored value is cloned out before a write; no read guard spans one. L-004: subscriber, event-source, rotation and event persistence and the idempotency were read in `EventBridgeV2Service.java` and `EventBridgeV2EventSources.java`. L-005: the smoke compares exact values read from responses, with no probe regex. L-006: the revoked checks, the `STOPPED` to `RUNNING` resume rule and `CREATE_FAILED` were read upstream before the handlers were written.

## Must Not Break

**Pass**, at the level `bounded`: batches of 1-3 entries with the bad one in each position, with and without deduplication.

- Sentence: if PutEvents reports success for an event it did not store, publishers lose data without knowing.
- Check: `cargo test eventbridge_v2_events::tests::every_accepted_entry_is_retained`.
- Red (`01-38-mnb-red.txt`): a copy of the tree on the host (`rsync`, own `CARGO_TARGET_DIR=/app/laws-target-red`) with a refused entry answered as `PUBLISHED`. Exit 101, "entry 0 of 2: {...EventId..., SuccessCode: PUBLISHED}: left 0, right 1": the id names no retained event. The copy is removed afterwards.
- Green (`01-38-mnb.txt`): exit 0 on the real tree three times: before the red run, after it (source sha `8dfd949c…` both times), and once more on the final tree (sha `7d66326c…`, after two test-only additions). The shared target was never used for the red build.
- Waivers: `src/main.rs` (one argument, checked by the live smoke, which reads a source's credential back through Secrets Manager) and `src/services/mod.rs` (not touched at all). Both are logged in DECISIONS.md.

## Schedule

One plan, three tasks, run in order: Task 1 (subscribers and the bus delete guard), Task 2 (event sources and webhook credentials), Task 3 (events and the smoke). The module was written in one pass and qualified task by task; no wave had more than one unit. `src/main.rs` was re-read right before its edit and gained one line inside the existing constructor call.

## Issues Encountered

- **Several compile rounds.** The first file was written in three parts and a few seams were wrong: a pattern table with doubled backslashes and a missing closing bracket, a shape lookup shadowed by a local name, a `Mutex` in a `Clone` state (now behind an `Arc`), and structure members read as `Map` where a `Value` was needed.
- **Six test failures that were the tests' own.** Each was traced to floci before the test changed: the sequence number is `1` plus 19 digits (20 characters); `UpdateSubscriber` answers the identity without `Description`; a deduplication key is forgotten at exactly five minutes, so "inside the window" is five minutes less one millisecond; a content type outside `application/.*` is a whole-request shape violation, never a per-entry refusal; a rotation without a credential generates one, so the stored value changes; and an all-refused batch retains nothing. No assertion was loosened: each was corrected to what the parity source does, and the product did not change for them.
- **One product defect found by its own test.** `CreateSubscriber` and `UpdateSubscriber` had lost their `CreationTime` and `LastModifiedTime` members in a cleanup edit; the live smoke's tag-1 check caught it and both now answer as the handler does.
- **The 01-37 shape test named a now-supported operation.** `wire_shapes_decode_as_the_sdk_expects` used `ListSubscribers` as its "unknown operation" probe. That operation exists now, so the probe moved to `ReplayEvents`, which neither module answers. The 01-37 property (an unknown operation is 400 `UnsupportedOperation`) is unchanged. The 01-37 smoke script carries the same stale probe and is outside this plan's files (DEBT-027).
- **A seventh test expectation of my own.** The partner-source refusal names the source as `aws.partner/acme/thing`, everything after `event-source/` in its ARN; the first expectation dropped the `aws.partner/` prefix. floci reads the same way, so the expectation was corrected.
- **The first smoke run failed three checks that were the smoke's own**: a tag-1 probe on a response that lacked `CreationTime` (the defect above), an ARN substring written with the wrong separator, and AC-2 run after the subscriber had been revoked, which per floci no longer holds a bus. The smoke now creates a second, live subscriber for AC-2.

## Deviations

- **The module is nested, not declared in the hub.** The plan lists `src/services/mod.rs` for a declaration. Declaring the module inside `eventbridge_v2.rs` lets it read the parent's private helpers without widening their visibility, and leaves the hub file untouched. Its tests still run under `cargo test eventbridge_v2_events::`.
- **`PutRawEvents` reads `Data` as UTF-8 text.** The shared CBOR reader (`src/protocol/cbor.rs`, outside this plan) decodes byte strings only as UTF-8 text, so a `Data` that is not UTF-8 is a whole-request `SerializationException`. JSON and octet-stream entries whose bytes are UTF-8 work (DEBT-023).
- **The raw JSON reader is not strict.** A JSON entry with a duplicate key is accepted where floci refuses it; nesting deeper than the CBOR reader's 64 levels is refused before the entry is read, where floci draws its line at 999 (DEBT-023).
- **Avro and Protobuf entries are refused per entry.** There is no schema registry (a scope limit of this plan), so such an entry is `ValidationError` in its own result instead of being decoded.
- **Only `sqs:sendMessage` has its required members checked.** floci's index of every universal-target action is a vendored file this plan does not carry; the one action it delivers through is checked in full, any other only for its JSON shape and the actions AWS refuses (DEBT-024).
- **A JSONata expression's syntax is not checked.** laws has no JSONata parser; an expression is checked for its `{% %}` delimiters and whitespace only (DEBT-025).
- **An AWS-service source provisions no forwarding rule.** The classic EventBridge service has no managed rule, so the source is stored `ACTIVE` (or `CREATE_FAILED` / `UPDATE_FAILED` for a pattern that cannot stand alone) and nothing forwards service events to its bus (DEBT-026). A partner source is refused exactly as floci refuses it.
- **A secret's KMS key is not kept.** laws' secrets carry no key, so a webhook source's `KmsKeyIdentifier` is validated (region, account, AWS managed key refused) and not passed on.
- **The webhook URL names the local port.** No request is answered there (no inbound webhook endpoint, a scope limit).
- **The request-shape checks are hand-carried.** The input shapes of this module's nine checked operations are embedded as a table and walked by one checker; the wording follows floci's (`Value 'x' at 'path' failed to satisfy constraint: ...`, list of structures and sensitive shapes without the value). Subscribers have no shape check upstream either and get none here.

## Deferred rows (a view of the store)

- DEBT-023 let `PutRawEvents` carry bytes that are not UTF-8 and read JSON strictly — `event:cbor-blobs`
- DEBT-024 carry the universal-target index so every action's required members are checked — `event:eventbridgev2-universal-target-index`
- DEBT-025 parse JSONata expressions before they are accepted — `event:jsonata-parser`
- DEBT-026 provision the forwarding rule of an AWS-service event source — `event:eventbridgev2-managed-rule`
- DEBT-027 move the 01-37 smoke's unknown-operation probe off `ListSubscribers` — `event:eventbridgev2-buses-smoke-refresh`
- DEBT-028 commit the 01-38 work — `event:first-commit` (owner)

The store held 18 waiting rows over its 12-row budget when this plan started and now holds 24. This plan scheduled none: every agent-owned row waits on an event it does not fire (a protocol change, a vendored index, a parser, a managed-rule API, a file outside its scope), and the rest are the owner's commits.

## Commits

`auto_commit` is false, so no commit was made. Modified and new files are left in the working tree for the owner (DEBT-028). Every test and smoke ran on a tree that also carries uncommitted work from 01-17..01-37; they prove the current tree works, not this plan's change in isolation.

## UNIFY reconciliation (2026-12-26)

- Plan versus actual: three tasks completed as written; AC-1..AC-5 pass with the exact codes and messages in the table above.
- Must-not-break: **Pass** at level `bounded`, graded from the files and a fresh run. The green file shows `GREEN_EXIT 0` twice (before and after the red run, same source sha) and the red file shows `RED_EXIT 101` naming the planted defect. The red copy was removed from the host.
- Judge rounds: not configured (`judge_rounds` unset), none run.
- Waivers: 2 named by the plan (`src/services/mod.rs`, `src/main.rs`); the first was not touched, the second gained one argument. Both are logged in DECISIONS.md.
- Debt: `debt.py --run-checks` at APPLY start reported 0 overdue, 18 waiting, 0 open. This plan added DEBT-023..DEBT-028 and discharged nothing.
- Contamination caveat: every test and smoke ran on a tree that also carries uncommitted work from 01-17..01-37. They prove the current tree works, not this plan's change in isolation.
- Skill audit: no `SPECIAL-FLOWS.md` and the plan names no required skill, so there is nothing to audit.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)

## Next Phase Readiness

01-39 (timestreaminfluxdb) shares no file with this plan. 01-38 leaves `eventbridge_v2.rs` as the only entry to the events module: a later plan that needs the service's state adds a field there and reads it from the child.
