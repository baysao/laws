---
phase: 01-api-parity
plan: 42
completed: 2026-12-24
description: "Routing, tag and EC2 state fixes for the 01-01..01-16 review faults (code part)"
type: Summary
about: "laws"
---

# Phase 1 Plan 42: routing, tags and EC2 settle — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/protocol/signed_route.rs` | `UnlessSignedFor` rule beside `SignedFor`; entries for signer, controlcatalog and OIDC; direct `/_name` always refused |
| `src/main.rs` | signer, controlcatalog and ssooidc routers nested under `/_signer`, `/_controlcatalog`, `/_sso-oidc`; AppIntegrations merged at the root; `#[cfg(test)] mod router_tests` over a real socket |
| `src/services/appintegrations.rs` | served at the root; `publish`, `list_tags_for`, `tag_for_arn`, `untag_for_arn` hooks |
| `src/services/s3vectors.rs` | shared `/tags/{arn}` hooks; the three invented `/TagResource` routes removed; index ARN lookup by full ARN |
| `src/services/backup.rs`, `src/services/oam.rs` | call the s3vectors and appintegrations tag hooks before their own handling |
| `src/services/ec2.rs` | transitions answer the transitional state and store the settled state; older `pending`/`stopping`/`shutting-down` rows settle; `launch_reaches_running` |

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 S3 keeps its bucket names | PASS | `router_tests::s3_keeps_its_bucket_names`, `router_tests::contested_paths_follow_the_signature` |
| AC-2 moved services still answer | PASS | `protocol::signed_route::tests::internal_prefix_is_closed`, `router_tests::contested_paths_follow_the_signature` |
| AC-3 AppIntegrations at the root | PASS | `router_tests::appintegrations_lives_at_the_root`, `appintegrations::tests::an_event_integration_round_trips` |
| AC-4 tags through `/tags/{arn}` | PASS | `router_tests::appintegrations_tags_use_the_shared_path`, `router_tests::s3vectors_tags_use_the_shared_path`, `router_tests::other_services_keep_their_tag_behaviour` |
| AC-5 EC2 instances settle | PASS | `ec2::tests::state_changes_answer_transitional_and_store_settled`, `ec2::tests::launch_reaches_running`, `ec2::tests::rows_stuck_in_an_older_database_settle` |
| AC-6 EC2 Instance Connect | PASS | `ec2instanceconnect::tests::send_ssh_public_key_succeeds_on_running_instance`, `ec2instanceconnect::tests::send_ssh_public_key_rejects_non_running_instance` |

`cargo build`: zero warnings. `cargo test --bin laws`: 271 passed, 0 failed (`.paul/runs/apply42-tests.txt`).

## Must Not Break

Planted defect: the OIDC rule ignores the credential scope. Red (`01-42-mnb-red.txt`) fails on
`GET /admin signed for Some("s3")`; green (`01-42-mnb.txt`) passes
`router_tests::contested_paths_follow_the_signature` (1 passed). Re-run at UNIFY: 1 passed in
`.paul/runs/apply42-tests.txt`.

## Deviations

- Re-planned on 2026-12-24: the original 4-task plan was over the plan-size limit (task 4 listed 9 files). The
  smoke scripts and record corrections moved to **01-43**. This plan is tasks 1-3 (AC-1..AC-6); the live smoke
  proof and the records are AC-7 and AC-8 of 01-43.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
