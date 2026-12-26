---
phase: 01-api-parity
plan: 28
completed: 2026-12-24
description: "Bedrock AgentCore data plane: invocations and memory events"
type: Summary
about: "laws"
---

# Phase 1 Plan 28: bedrock_agentcore_data — invocations and memory events — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/bedrock_agentcore_data.rs` | New data plane: `InvokeAgentRuntime` canned body + session header echo for raw and percent-encoded ARNs (with a raw-ARN path normalizer middleware), memory event create/list/get/delete with validation, newest-first ordering, event-id cursor paging, payload toggle and per-memory/actor/session isolation; `InvokeHarness` event-stream response with validation, reply echo and chunking; 7 tests |
| `src/services/mod.rs` | `pub mod bedrock_agentcore_data;` |
| `src/main.rs` | `BedrockAgentCoreDataState` (own `bedrock_agentcore_events` table plus shared control state); data router merged into the AgentCore router; raw-invoke rewrite layer added to the wrapped router |
| `.paul/runs/smoke_agentcore_data.ps1` | 98 live checks: encoded and raw runtime invocations with session echo, harness invoke stream frame/CRC decode (echo and empty replies) and validation, event create/list/paging/isolation/get/delete and unknown-memory errors |

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Invoke | PASS | `invoke_returns_canned_body_and_echoes_session_header`, `normalize_invoke_path_encodes_raw_arns`; smoke percent-encoded ARN and raw ARN both → 200 `{"output":"yes"}` and echoed `X-Amzn-Bedrock-AgentCore-Runtime-Session-Id`, omitted header not echoed |
| AC-2 Events | PASS | `events_order_paging_and_payload_toggle`; smoke three events in one session returned newest first, maxResults=2 gives 2 + nextToken = second event id, next page gives 1 with no token, `includePayloads=false` drops payload key entirely |
| AC-3 Isolation | PASS | `events_are_isolated_by_memory_actor_and_session`; smoke s1/a1 lists only its 3, s2/a1 only its 1, a2/s1 only its 1, unknown session empty |
| AC-4 Unknown memory | PASS | `event_validation_and_delete`; smoke `missing-abcdefghij` → 404 `ResourceNotFoundException` "Memory not found: missing-abcdefghij"; malformed id → 400 ValidationException "Invalid memoryId: not a valid memory ID or ARN" |
| AC-5 Delete | PASS | `event_validation_and_delete`; smoke DELETE event → 200 `{"eventId": ...}`, GET after delete → 404 `ResourceNotFoundException` "Unable to find event with id {id}" |

Verification: `cargo test --bin laws bedrock_agentcore_data::` 7 passed; full `cargo test --bin laws`
351 passed, 0 failed (`.paul/runs/full28.txt`); `cargo build` zero warnings. Smoke script: 98 PASS +
`ALL PASS` (`.paul/runs/smoke28.txt`).

## Must Not Break

Check `cargo test --bin laws bedrock_agentcore_data::tests::events_are_isolated_by_memory_actor_and_session`
(one session cannot list another actor's or session's events). Red (`01-28-mnb-red.txt`): in the
throwaway tree `/tmp/laws-red18`, left the actor id out of `event_key_prefix` — FAILED (exit 101)
with `left: [two events] right: [one event]` for `actor1 session1`. Green (`01-28-mnb.txt`): 1
passed.

## Deviations

- Events live in their own persisted table `bedrock_agentcore_events` via
  `BedrockAgentCoreDataState` (control state is shared by reference) instead of a new field in
  `BedrockAgentCoreState`; deleting a memory leaves rows behind, but every event operation checks
  the memory still exists so they are unreachable (floci drops them on the memory-deleted event).
- Raw `/runtimes/{raw ARN}/invocations` paths are percent-encoded by a small normalization
  middleware before routing, then handled by the single-segment `/runtimes/{runtime_id}/invocations`
  route; this avoids a catch-all conflict with the 01-26 runtime routes.
- `InvokeHarness` is mounted as `POST /harnesses/{harness_id}` with only the literal id `invoke`
  accepted, so it merges onto the existing harness path without a static/dynamic route conflict.
- Event payload and branch objects are stored and returned verbatim (floci deserializes into
  typed payload/conversational/content models, which round-trip the same JSON shape).
- `validate-runtime-exists` is false as in floci's default: any runtime ARN is accepted.
- Harness invocation validates the ARN shape but does not resolve the harness (same as floci).
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
