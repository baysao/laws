---
phase: 01-api-parity
plan: 41
completed: 2026-12-26
description: "Aurora DSQL control plane through the signed route: clusters, client tokens, paging, multi-Region peers, resource policies, VPC endpoint service name, tags; verified on the build host"
type: Summary
about: "laws"
---

# Phase 1 Plan 41: dsql — clusters, policies, multi-region peering, tags — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/dsql.rs` | New module (2,032 lines). Nested under `/_dsql`: `POST /cluster`, `GET /cluster` (`max-results`, `next-token`), `GET`, `POST`, `DELETE /cluster/{identifier}`, `GET`, `POST`, `DELETE /cluster/{identifier}/policy`, `GET /clusters/{identifier}/vpc-endpoint-service-name`, `POST`, `GET`, `DELETE /tags/{arn}` (`tagKeys`). |
| `src/protocol/signed_route.rs` | One `Contested` entry: `/_dsql` for requests signed for `dsql`, owning `/cluster`, `/cluster/...`, `/clusters/.../vpc-endpoint-service-name` and `/tags...`. Plain `/clusters` stays with EKS. |
| `src/services/mod.rs` | One line, `pub mod dsql;` |
| `src/main.rs` | One `DispatchState` field, one constructor line, one router line, one `.nest("/_dsql", ...)` |
| `.paul/runs/smoke_dsql.ps1` | Live smoke, run on the build host through `sshq`: 45 checks, AC-1..AC-5 |

State is one `PersistedDashMap<Value>` of cluster records keyed by region and identifier. Tags and the policy live on the cluster record, as in floci. The region comes from the credential scope of the signature. No PostgreSQL endpoint and no auth tokens (scope limit of the plan).

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Create and poll | PASS | create answers `CREATING` with `deletionProtectionEnabled` true; a later get is `ACTIVE`. Unit `ac1_create_answers_creating_and_a_later_get_active` |
| AC-2 Protection | PASS | delete is 400 `ValidationException` "Can't delete cluster: Deletion protection is enabled. To proceed, disable deletion protection and try again." with `reason` `deletionProtectionEnabled`; after an update it succeeds. Unit `ac2_protected_cluster_refuses_delete_until_protection_is_turned_off` |
| AC-3 Token | PASS | a reused clientToken with other tags is 409 `ConflictException` "Requests using a client token should supply identical request parameters", and one cluster exists. Unit `ac3_client_token_reused_with_other_tags_conflicts` |
| AC-4 Policy version | PASS | put with a wrong `expectedPolicyVersion` is `ConflictException` "Aurora DSQL can't find policy version {v} for resource {id}. ..."; delete is 404 `ResourceNotFoundException` with the same text; the policy is unchanged. Unit `ac4_policy_put_and_delete_check_the_expected_version` |
| AC-5 Paging | PASS | three clusters, `max-results=1`, one deleted between pages: nothing left is skipped or repeated. Unit `ac5_paging_skips_and_repeats_nothing_when_a_cluster_is_deleted` |

All five are unit tests in the module and checks in the smoke.

## Verification

All of it ran on the build host `103.93.92.38` (`/app/laws`, `CARGO_TARGET_DIR=/app/laws-target`, commands through `sshq`). Nothing was built on the dev box. The counts are the orchestrator's own re-run after the worker returned; they match its report. The host copy of `dsql.rs` matched the local one (sha256 prefix `f1977bfc220b57ec`).

- `cargo build`: one warning, `unused dependency tempfile` at `Cargo.toml:35` (DEBT-019, older than this plan). The zero-warnings check is not met.
- `cargo test dsql::`: 18 passed, 0 failed.
- Full `cargo test`: 482 passed, 0 failed.
- `.paul/runs/smoke_dsql.ps1`: 45 PASS, 0 FAIL (`.paul/runs/dsql-smoke.txt`). It starts the server on a free port and stops only the process id it started. The first run had 6 FAIL, all wrong expectations in the script (see Deviations); the module was not changed.
- L-001: every body is a JSON file sent with `curl --data-binary @file`. L-002: every identifier and ARN comes from a create answer. L-003: each stored value is cloned out before a write. L-004: the persistence and idempotency of every operation were read in `DsqlService.java`. L-005: the smoke compares exact status, `__type` and `message`; the only regex is the 26 character id shape. L-006: the state machine was read upstream before the handlers were written.

## Must Not Break

**Pass**, at the level `exhaustive over absent, true and false at create, crossed with update`.

- Sentence: if a protected cluster can be deleted, the safety setting is a lie.
- Check: `cargo test dsql::tests::protected_cluster_cannot_be_deleted`.
- Red (`01-41-mnb-red.txt`): a copy of the uncommitted tree in `/tmp/dsql-red-0141` with `"deletionProtectionEnabled": deletion.unwrap_or(true)` changed to `unwrap_or(false)` (matching lines 1 → 0), built with `CARGO_TARGET_DIR=/app/laws-target-red`. Exit 101 at `src/services/dsql.rs:1558` (`left: false`, `right: true`). The copy is removed afterwards.
- Green (`01-41-mnb.txt`): exit 0 on the real tree after the red run. The shared target was never used for the red build.
- Waivers: `src/services/mod.rs` (module declaration only) and `src/main.rs` (four wiring lines), covered by the live smoke. Logged in DECISIONS.md.

## Schedule

One worker wrote the module, the signed-route entry, the hub lines and the tests (Tasks 1 and 2) in one pass; the orchestrator qualified them on the merged tree, then wrote and ran the smoke (Task 3), the must-not-break runs and the records. No wave had more than one unit.

## Decisions and Deviations

- Errors are raised through a local `Fault` type in `dsql.rs`, not `LawsError::Service`. The body has the same `__type` and `message` members plus DSQL's own (`reason`, `resourceId`, `resourceType`, `fieldList`), and the `x-amzn-errortype` header. Auto-accepted: the wire shape is what the plan's fact is for.
- floci takes `expectedPolicyVersion` for a policy put in the body and for a delete in the query; laws does the same. A get with an expected version and no policy answers "Aurora DSQL can't find the policy for the resource {id}. Verify that the policy exists."
- The page token is base64url of "{creation milliseconds} {identifier}". It is opaque, so its format differs from floci.
- The endpoint suffix is `amazonaws.com`; floci defaults to `localhost.floci.io`.
- A delete removes the record at once and answers `DELETING` (a cluster with a witness region answers `PENDING_DELETE`). floci holds `DELETING` until its data plane finishes.
- The policy is stored as sent. The lockout check fires only on an explicit Deny with no Condition to `*` or the account root ARN, and any Condition on an Allow to everyone counts as restricting; floci uses its IAM evaluator. The AccessDenied text for a malformed ARN omits the caller-specific prefix. Deferred as DEBT-033.

## Deferred

- DEBT-032: the 01-41 hub lines and the `signed_route.rs` entry are uncommitted; `94a7485` does not build alone until they land (event:first-commit).
- DEBT-033: the DSQL policy checks are simpler than floci's IAM evaluator (this plan; later phase).

## Skill Audit

pstack: disabled in config; no plan skills to load. No UI, front-end or data-screen task.

## Commits

- `94a7485` feat(services): add dsql control plane (01-41): `src/services/dsql.rs`, `.paul/runs/smoke_dsql.ps1`, `.paul/runs/dsql-smoke.txt`.
- Held: `src/main.rs`, `src/services/mod.rs`, `src/protocol/signed_route.rs` (stacked on plans 01-17..01-40; DEBT-032).

## Next

Phase 1 is 42 of 43 unified after this plan. Remaining: 01-43 (smoke scripts and record corrections for 01-42), which depends on 01-42 and is ready.
