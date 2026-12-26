---
phase: 01-api-parity
plan: 19
completed: 2026-12-24
description: "IAM Identity Center admin B: permission sets, policies, provisioning, account assignments"
type: Summary
about: "laws"
---

# Phase 1 Plan 19: ssoadmin B — permission sets, policies, provisioning, assignments — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/sso.rs` | UpdatePermissionSet; managed / customer-managed / inline policy and permissions boundary ops; DeleteAccountAssignment, ListAccountAssignmentsForPrincipal; creation and deletion status describe/list; ProvisionPermissionSet and provisioning status describe/list; ListPermissionSetsProvisionedToAccount, ListAccountsForProvisionedPermissionSet; cascade on DeletePermissionSet; 6 new tests |
| `.paul/runs/smoke_ssoadmin_permissions.ps1` | 44 live checks: create, update, attach, assign, status describe, provision, delete assignment, delete set |

New tables: `sso_assignment_operations`, `sso_assignment_deletion_operations`,
`sso_permission_set_provisionings`, `sso_provisioning_operations`. `PermissionSet` gained
`managed_policies`, `customer_managed_policies`, `inline_policy`, `permissions_boundary`
(all `#[serde(default)]`, so 01-18 rows still load). `ListAccountAssignments` entries now carry
`AccountId`/`PermissionSetArn`/`PrincipalId`/`PrincipalType` as floci returns them.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 permission set lifecycle | PASS | `sso::tests::permission_set_lifecycle_updates_and_describes`; smoke `CreatePermissionSet`/`UpdatePermissionSet`/`DescribePermissionSet`/`DeletePermissionSet` + `Permission set not found: {arn}` |
| AC-2 policies | PASS | `sso::tests::policies_round_trip_and_duplicate_attach_conflicts`; smoke attach/list/detach for managed, customer-managed, inline and boundary; duplicate → `ConflictException` `The managed policy is already attached to the permission set.` |
| AC-3 assignment status | PASS | `sso::tests::assignment_creation_status_reports_success`; smoke `CreateAccountAssignment` → `DescribeAccountAssignmentCreationStatus` `SUCCEEDED` with same principal/account |
| AC-4 status filter | PASS | `sso::tests::status_filter_rejects_done`; smoke `Filter.Status = DONE` → `ValidationException` `Filter.Status is invalid.` |
| AC-5 delete cascade | PASS | `sso::tests::deleting_a_permission_set_removes_assignments_provisionings_and_tags`; smoke `DeletePermissionSet` after assignment |

Verification: `cargo test --bin laws sso::` 17 passed (11 from 01-18 + 6 new); full `cargo test --bin laws`
277 passed, 0 failed (`.paul/runs/full19.txt`); `cargo build` zero warnings. Smoke script: 44 PASS + `ALL PASS`.

## Must Not Break

Check `cargo test --bin laws sso::tests::deleted_assignment_is_gone_from_every_list` (2 sets × 2
accounts × 2 principals, 8 assignments created then deleted, then all four list operations checked
empty). Red (`01-19-mnb-red.txt`): removed the `state.account_assignments.remove(&key);` line in
`delete_account_assignment` in the throwaway worktree `/tmp/laws-red18` — FAILED on
`ListAccountAssignments` still returning the deleted rows, exit 101. Green (`01-19-mnb.txt`): 1 passed.

## Deviations

- Principal is validated by format and type only; floci's `createAccountAssignment` does not consult
  the identity store either, so no lookup was added.
- No IAM role is provisioned (scope limit): `ensure_provisioned` records
  `{ps_arn, account_id, status: LATEST_PERMISSION_SET_PROVISIONED}`; a later policy/description change
  marks the record `LATEST_PERMISSION_SET_NOT_PROVISIONED`; deleting the last assignment drops it.
- The smoke script passes concatenated PowerShell expressions through variables (argument-mode
  `'a' + $x` does not concatenate) and needs `C:\Windows\System32` before `C:\msys64\usr\bin` on PATH.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
