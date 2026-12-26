---
phase: 01-api-parity
plan: 21
completed: 2026-12-24
description: "IAM Identity Center portal: accounts, roles, role credentials, logout"
type: Summary
about: "laws"
---

# Phase 1 Plan 21: ssoportal — accounts, roles, role credentials, logout — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/ssoportal.rs` | New service: GET `/assignment/accounts`, GET `/assignment/roles`, GET `/federation/credentials`, POST `/logout`; bearer token from `x-amz-sso_bearer_token`; 6 new tests |
| `src/services/ssooidc.rs` | `SsoOidcState::access_token_session` (read, revokes expired) and `revoke_access_token`; `/device` approval and `/authorize` record `principal_id`; device-code token exchange carries it into the session |
| `src/services/sso.rs` | `resolve_permission_set` and `duration_seconds` widened to `pub(crate)` |
| `src/services/mod.rs` | `pub mod ssoportal;` |
| `src/main.rs` | `ssooidc_state` and `sso_state` shared with the portal router; portal router merged at root |
| `.paul/runs/smoke_ssoportal.ps1` | 19 live checks: register, device authorization, approval, token, accounts, roles, credentials, 404, 401s, logout |

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 accounts and roles | PASS | `ssoportal::tests::accounts_and_roles_follow_only_the_users_assignments`; smoke `/assignment/accounts` lists the assigned account, `/assignment/roles` lists only its permission set name |
| AC-2 credentials | PASS | `ssoportal::tests::role_credentials_have_the_documented_shapes`; smoke checks `ASIA` + 16, 40-char secret, 200-char token, 13-digit epoch-ms expiration |
| AC-3 unassigned role | PASS | `ssoportal::tests::unassigned_role_is_not_found`; smoke `role_name=Missing` → 404 `ResourceNotFoundException` "The requested account role is not assigned to this user." |
| AC-4 bad token | PASS | `ssoportal::tests::bad_tokens_are_unauthorized`; smoke no header and unknown token → 401 `UnauthorizedException` |
| AC-5 logout | PASS | `ssoportal::tests::logout_revokes_the_token`; smoke `POST /logout` then the same bearer token → 401 |

Verification: `cargo test --bin laws ssoportal::` 6 passed; full `cargo test --bin laws`
288 passed, 0 failed (`.paul/runs/full21.txt`); `cargo build` zero warnings. Smoke script: 19 PASS
+ `ALL PASS`.

## Must Not Break

Check `cargo test --bin laws ssoportal::tests::token_sees_only_its_own_assignments`
(2 users, 2 accounts, 2 permission sets, direct and group assignments). Red
(`01-21-mnb-red.txt`): dropped `assignment.principal_id == principal_id` from the filter in
`portal_assignments_for_user` in the throwaway tree `/tmp/laws-red18` — FAILED with the first
user seeing `Admin` and `ReadOnly` on account `111122223333`, exit 101. Green (`01-21-mnb.txt`):
1 passed.

## Deviations

- `/device` and `/authorize` now record the `principal_id` query parameter on the session. floci
  checks it against a configured local principal; laws has no config key, so any supplied
  principal is recorded (amends 01-16 deviation 3).
- Group assignments are not expanded. laws' identitystore holds users and groups but no
  membership records, so the effective group set is empty, as it is in floci for a user with no
  memberships.
- GetRoleCredentials does not register the session in IAM or STS (scope limit). It requires a
  provisioning record `{permission_set_arn}::{account_id}` (CreateAccountAssignment writes one),
  returning 404 "Provision the permission set before requesting credentials." otherwise, and
  uses the permission set's SessionDuration for the expiration.
- `/assignment/accounts` emits only `accountId`; laws has no organizations directory for
  account names or emails.
- The portal router is merged at root in `build_router` (literal paths do not collide with an
  existing route; the S3 catch-all stays a router fallback), so `signed_route.rs` is unchanged.
- The smoke script sends raw UTF-8 JSON bytes through `Invoke-WebRequest`, never `ConvertTo-Json`.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
