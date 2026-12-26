---
phase: 01-api-parity
plan: 26
completed: 2026-12-24
description: "Bedrock AgentCore control A: runtimes, endpoints, gateways, targets, rules"
type: Summary
about: "laws"
---

# Phase 1 Plan 26: bedrock_agentcore — runtimes, endpoints, gateways, targets, rules — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/bedrock_agentcore.rs` | New service: runtime CRUD + immutable versions + endpoints (DEFAULT at create, version-pinned targets, clientToken replay, delete token ledger), gateway CRUD with READY status and URL, target CRUD, rule CRUD (strict actions/conditions/priority/clientToken validation), ARN-based tagging for runtime/endpoint/gateway with foreign-identity 404; 8 tests |
| `src/protocol/signed_route.rs` | `/_bedrock-agentcore` contested entry (`SignedFor("bedrock-agentcore")`) owning `/runtimes`, `/gateways` and `/tags/{arn}` so AgentCore paths do not collide with S3 buckets |
| `src/services/mod.rs` | `pub mod bedrock_agentcore;` |
| `src/main.rs` | `BedrockAgentCoreState` created from `_db`; router nested at `/_bedrock-agentcore` |
| `.paul/runs/smoke_agentcore_runtimes.ps1` | 101 live checks: both runtime and gateway lifecycles with and without trailing slash, versions/paging, endpoint pinning and delete replay, target/rule lifecycles, rule validation, tag round trips, foreign account/region/partition 404, wrong-service 400 |

New tables: `bedrock_agentcore_runtimes`, `bedrock_agentcore_gateways`,
`bedrock_agentcore_rules`, `bedrock_agentcore_identities` (runtime create stores its auto workload
identity for the 01-27 identity operations).

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Runtime versions | PASS | `bedrock_agentcore::tests::published_runtime_versions_are_immutable`; smoke two updates → versions list has 1, 2, 3 with descriptions v1/v2/v3, old `?version=1` still answers v1, DEFAULT endpoint present |
| AC-2 Endpoints | PASS | `endpoint_lifecycle_and_delete_token`; smoke create (202 short shape), get, update to version 3, list, delete with clientToken → 202, subsequent get → 404 `ResourceNotFoundException` "AgentCore runtime endpoint not found: live", replayed delete → 202 DELETING |
| AC-3 Gateway validation | PASS | `gateway_validation_and_lifecycle`; smoke create without authorizerType → 400 `ValidationException` "authorizerType is required"; missing name/role messages also checked |
| AC-4 Targets and rules | PASS | `targets_and_rules_lifecycle`; smoke target create/update/list/get/delete (list empty after delete); rule create/get/patch/list/delete (list exactly one live record, then empty); rule validation messages checked live |
| AC-5 Foreign ARN | PASS | `tags_round_trip_and_foreign_arns_are_not_found`; smoke GET and POST tags for `arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ghost` → 404 `ResourceNotFoundException` "AgentCore resource not found: {arn}", plus foreign region and partition 404s and wrong-service 400 |

Verification: `cargo test --bin laws bedrock_agentcore::` 8 passed; full `cargo test --bin laws`
334 passed, 0 failed (`.paul/runs/full26.txt`); `cargo build` zero warnings. Smoke script: 101 PASS
+ `ALL PASS` (`.paul/runs/smoke26.txt`).

## Must Not Break

Check `cargo test --bin laws bedrock_agentcore::tests::published_runtime_versions_are_immutable`
(3+ updates keep every published version immutable and pinned endpoints keep their target). Red
(`01-26-mnb-red.txt`): in the throwaway tree `/tmp/laws-red18`, made `update_runtime` overwrite the
last version record in place instead of pushing a new snapshot — FAILED (exit 101) with
`ValidationException: AgentCore runtime has no version 2`. Green (`01-26-mnb.txt`): 1 passed.

## Deviations

- Tag requests signed for `bedrock-agentcore` are moved onto `/_bedrock-agentcore/tags/{*arn}` by
  the signed route and handled inside this service (because backup/oam are outside this plan's
  edited files); strict tag body/tag map validation follows floci's shared TagHandler, success is
  204, list is `{"tags": {...}}`, PUT is 405 `MethodNotAllowedException`. Memory and harness tag
  kinds are deferred to 01-27 with those resources.
- Runtime create also inserts a workload identity record into `bedrock_agentcore_identities` so
  01-27's identity operations can see runtime-created identities; gateways only build the
  workload-identity ARN directly, as floci does.
- Delete-token ledgers are in-memory `Mutex<HashMap>` with the 8 hour TTL (no injected clock).
- Rule timestamps use nanosecond RFC3339 UTC; runtime/gateway/target timestamps use second
  precision ISO-8601 as in floci's controllers.
- Gateway URLs use the commercial host `bedrock-agentcore.{region}.amazonaws.com` (no partitions
  catalog); ARNs use partition `aws`.
- `clientToken` replay for runtime/endpoint create scans the region/endpoint list as floci does;
  targets and rules keys live inside their gateway/rule table as persisted JSON.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
