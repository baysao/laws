---
phase: 01-api-parity
plan: 20
completed: 2026-12-24
description: "IAM Identity Center admin C: applications, assignments, grants, authentication methods"
type: Summary
about: "laws"
---

# Phase 1 Plan 20: ssoadmin C — applications, assignments, grants, authentication methods — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/sso_applications.rs` | New module: applications, assignment configuration, access scopes, assignments, providers, authentication methods, session configuration, grants, delete cascade; 5 new tests |
| `src/services/sso.rs` | `SsoState.applications` field; `handle_request` delegates application actions; helpers widened to `pub(crate)`; `check_taggable` accepts application ARNs |
| `src/services/mod.rs` | `pub mod sso_applications;` |
| `.paul/runs/smoke_ssoadmin_applications.ps1` | 40 live checks: application lifecycle, config, scope, assignment, method, grant, session, cascade |

New tables: `sso_applications`, `sso_application_assignments`,
`sso_application_access_scopes`, `sso_application_assignment_configurations`,
`sso_application_authentication_methods`, `sso_application_grants`,
`sso_application_session_configurations`, `sso_application_tokens`.
Application tags live in the shared `sso_resource_tags` table.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 application lifecycle | PASS | `sso_applications::tests::application_lifecycle_creates_updates_lists_and_deletes`; smoke `CreateApplication`/`DescribeApplication`/`ListApplications`/`UpdateApplication`/`DeleteApplication` then `Application not found: {arn}` |
| AC-2 assignment configuration | PASS | `sso_applications::tests::assignment_configuration_requires_a_boolean`; smoke `PutApplicationAssignmentConfiguration` with a string → 400 `AssignmentRequired must be a boolean.` |
| AC-3 access scopes | PASS | `sso_applications::tests::access_scopes_validate_targets_and_report_missing_scope`; smoke 11 targets → `AuthorizedTargets must contain between 1 and 10 ARNs.`, missing scope → `ResourceNotFoundException` `Application access scope not found: read:missing` |
| AC-4 grants and methods | PASS | `sso_applications::tests::grants_and_authentication_methods_round_trip`; smoke put/get/list/delete for method and grant, stored document returned unchanged |
| AC-5 cascade | PASS | `sso_applications::tests::delete_application_removes_all_children`; smoke deletes children then `DeleteApplication` and re-lists empty |

Verification: `cargo test --bin laws sso_applications::` 5 passed; full `cargo test --bin laws`
282 passed, 0 failed (`.paul/runs/full20.txt`); `cargo build` zero warnings. Smoke script: 40 PASS
+ `ALL PASS`.

## Must Not Break

Check `cargo test --bin laws sso_applications::tests::delete_application_removes_all_children`
(one application with an assignment, scope, method, grant, assignment configuration and session
configuration; delete; every child store must be empty and a recreated application must start
clean). Red (`01-20-mnb-red.txt`): removed the grant-store loop from `delete_application` in the
throwaway tree `/tmp/laws-red18` — FAILED on `assertion failed: state.applications.grants.is_empty()`,
exit 101. Green (`01-20-mnb.txt`): 1 passed.

## Deviations

- `ListApplicationAuthenticationMethods` and `ListApplicationGrants` ignore `MaxResults`, as
  floci passes `null` to its pager for those two calls; both page at 100.
- `ListApplicationAssignmentsForPrincipal` does not expand group assignments through an identity
  store; laws has no provisioned identity store, so the group set is empty as it is in a fresh
  floci instance.
- UpdateApplication updates the stored application in place; no separate override table.
- The smoke script sends raw UTF-8 JSON bytes through `Invoke-WebRequest`, never `ConvertTo-Json`.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
