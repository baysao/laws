---
phase: 01-api-parity
plan: 27
completed: 2026-12-24
description: "Bedrock AgentCore control B: harnesses, identity, credential providers, memory, tools, resource policies"
type: Summary
about: "laws"
---

# Phase 1 Plan 27: bedrock_agentcore_identity — control plane B — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/bedrock_agentcore_identity.rs` | New service surface: 15 `/identities/{Operation}` operations (workload identities + API key and OAuth2 credential providers with secrets never stored or returned), harness CRUD/versions/defaults (create/get/update/delete/list/versions), memory CRUD (create/get/update/delete/list), tools (browsers, code interpreters, browser profiles with system resources, validators, client-token create/delete replay), resource policies (`/resourcepolicy/{arn}`), memory/harness tag helpers; 10 tests |
| `src/services/bedrock_agentcore.rs` | State gained `credential_providers`, `harnesses`, `memories`, `tools`, `resource_policies`, `deleted_memory_tokens` tables; tag kinds `Memory`/`Harness` wired to identity helpers; `router` merges the identity router; helpers/fields made `pub(crate)` |
| `src/protocol/signed_route.rs` | AgentCore contested entry now also owns `/identities`, `/memories`, `/harnesses`, `/browsers`, `/code-interpreters`, `/browser-profiles`, `/resourcepolicy` |
| `src/services/mod.rs` | `pub mod bedrock_agentcore_identity;` |
| `.paul/runs/smoke_agentcore_identity.ps1` | 232 live checks: workload identity lifecycle, API key/OAuth2 provider CRUD with secret-hidden assertions, harness defaults/duplicate/patch/versions/delete, memory refused-update immutability and delete replay, system tools, browser/interpreter/profile lifecycles, resource policy put/get/delete, memory/harness tags and foreign ARN |

New tables: `bedrock_agentcore_credential_providers`, `bedrock_agentcore_harnesses`,
`bedrock_agentcore_memories`, `bedrock_agentcore_tools`, `bedrock_agentcore_resource_policies`.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Harness | PASS | `harness_duplicate_conflict_and_patch_adds_version`; smoke duplicate create → 409 `ConflictException` "A harness named h1 already exists.", PATCH → harnessVersion 2 with maxTokens/memory, GET v1 unchanged, versions listed 2 then 1, delete → DELETING |
| AC-2 Secrets stay hidden | PASS | `provider_responses_never_contain_the_secret`; smoke create/get/list/update for API key (`super-secret-api-key-12345`) and OAuth2 (`super-secret-oauth-client-value`) responses hold the secret ARN and never the secret value |
| AC-3 Memory | PASS | `memory_update_validation_leaves_description_unchanged`; smoke update with eventExpiryDuration 400 + description "changed" → 400 `ValidationException` "eventExpiryDuration must be between 3 and 365", subsequent GET still description "original" and expiry 30 |
| AC-4 System tools | PASS | `system_tools_cannot_be_deleted`; smoke DELETE system browser → 400 `ValidationException` "System browser cannot be deleted"; system code interpreter → 400 "System code interpreter cannot be deleted" |
| AC-5 Resource policy | PASS | `resource_policy_put_get_delete`; smoke PUT → 201, GET → 200 policy, DELETE → 204, GET → 404 `ResourceNotFoundException` "Resource policy not found for: {arn}" |

Verification: `cargo test --bin laws bedrock_agentcore_identity::` 10 passed; full `cargo test --bin
laws` 344 passed, 0 failed (`.paul/runs/full27.txt`); `cargo build` zero warnings. Smoke script: 232
PASS + `ALL PASS` (`.paul/runs/smoke27.txt`).

## Must Not Break

Check `cargo test --bin laws bedrock_agentcore_identity::tests::provider_responses_never_contain_the_secret`
(no provider response ever contains the raw apiKey or clientSecret). Red (`01-27-mnb-red.txt`):
in the throwaway tree `/tmp/laws-red18`, stored the raw `apiKey` on the record and returned the
stored record directly from `api_key_get` — FAILED (exit 101) at `!created.to_string().contains(api_secret)`.
Green (`01-27-mnb.txt`): 1 passed.

## Deviations

- Credential providers never store `apiKey`/`clientSecret` at all, matching floci (which validates
  their length only and keeps the secret ARN and JSON key); secret values therefore cannot leak
  through any create/get/list/update response.
- Runtime creation stores a workload identity in `bedrock_agentcore_identities`; the identity API
  lists it exactly like an explicitly created one.
- Harness memory/harness tag kinds are served through the signed AgentCore tag route; memory tag
  updates have no tag-count cap (floci's memory service has none) while harness merges enforce the
  50-tag cap with floci's message.
- Resource policies are stored per ARN string; there is no IAM policy evaluation engine consuming
  them (floci's ResourcePolicyProvider feeds IAM evaluation).
- Tools delete replay records live in the `bedrock_agentcore_tools` table under `delete-replay:`
  keys, matching floci's single-map layout.
- Timestamp formats follow floci per resource type: runtimes/gateways/targets/rules/harnesses ISO,
  memories/workload identities/credential providers epoch seconds.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
