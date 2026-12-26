---
phase: 01-api-parity
plan: 18
completed: 2026-12-24
description: "IAM Identity Center admin A: instances, regions, access-control attributes, trusted token issuers, tags"
type: Summary
about: "laws"
---

# Phase 1 Plan 18: ssoadmin A — instances, regions, attributes, issuers, tags — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/sso.rs` | Instance record, bootstrap instance, ARN builders/parsers, List/Create/Update/Describe/DeleteInstance, AddRegion/RemoveRegion/DescribeRegion/ListRegions, InstanceAccessControlAttributeConfiguration Create/Describe/Update/Delete, TrustedTokenIssuer Create/Describe/List/Update/Delete with ClientToken records, TagResource/UntagResource/ListTagsForResource through `src/protocol/tags.rs`, 11 inline tests |
| `.paul/runs/smoke_ssoadmin_instances.ps1` | 38 live checks: instance, regions, ACA, issuers, idempotency, tags |

State: the two existing tables (`sso_permission_sets`, `sso_account_assignments`) stay; new persisted tables
`sso_instances`, `sso_instance_updates`, `sso_instance_tokens`, `sso_regions`, `sso_access_control`,
`sso_trusted_token_issuers`, `sso_issuer_tokens`, `sso_resource_tags`.

ARN model: instances are `arn:aws:sso:::instance/ssoins-<16>` (bootstrap `ssoins-7223b02a5d9f7c8e`, identity
store `d-9067f2a3c1`, fixed `CreatedDate` 1755000000.0); permission set ARNs are now
`arn:aws:sso:::permissionSet/<instance_id>/ps-<uuid>`, and legacy `{instance_arn}/ps-<uuid>` rows still resolve
(`instance_of_permission_set` accepts both shapes; `instance_arn` on `PermissionSet` is `#[serde(default)]`).

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 bootstrap instance | PASS | `sso::tests::bootstrap_instance_is_listed_and_stable`; smoke ListInstances + instance ARN shape |
| AC-2 instance updates | PASS | `sso::tests::permission_sets_enabled_cannot_be_disabled`; smoke UpdateInstance 400 |
| AC-3 trusted token issuer | PASS | `sso::tests::issuer_update_cannot_change_issuer_url`; smoke UpdateTrustedTokenIssuer 400 |
| AC-4 idempotency | PASS | `sso::tests::issuer_client_token_is_idempotent`; smoke same-ARN replay + IdempotentParameterMismatch |
| AC-5 tags | PASS | `sso::tests::tags_follow_the_change_and_unknown_arns_are_not_found`, `untag_rejects_an_empty_key_list`; smoke tags cycle |

Verification: `cargo test --bin laws sso::` 11 passed; `cargo test --bin laws` 271 passed, 0 failed
(`.paul/runs/apply42-tests.txt`); `cargo build` 0 warnings. Smoke `smoke_ssoadmin_instances.ps1` → 38 PASS,
`ALL PASS`.

## Must Not Break

Check `cargo test --bin laws sso::tests::legacy_permission_set_rows_still_load`. Red (`01-18-mnb-red.txt`,
copy of `.paul/runs/red18-sso.txt`): `Error("missing field `instance_arn`", line: 0, column: 0)`, FAILED, exit 101
— planted defect in a throwaway worktree `/tmp/laws-red18` (`#[serde(default)]` removed from
`PermissionSet.instance_arn`). Green (`01-18-mnb.txt`): 1 passed.

## Deviations

- Smoke script edits (probes) are PowerShell regex probes against BTreeMap-ordered JSON: key order in responses
  is alphabetical (`IsPrimaryRegion` before `RegionName`; `Status` last), so probes use lookaheads.
- The smoke script needs `C:\Windows\System32` before `C:\msys64\usr\bin` on PATH: msys curl mangles
  `-w '\n%{http_code}'` into `n%http_code`.
- Validation is lighter than floci in places: ClaimAttributePath / IdentityStoreAttributePath are length-checked
  only; IssuerUrl is checked for an http(s) prefix; no ADDING/REMOVING in-progress region workflow state.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
