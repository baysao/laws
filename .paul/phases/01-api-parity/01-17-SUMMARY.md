---
phase: 01-api-parity
plan: 17
completed: 2026-12-24
description: "Signed-route helper, Resource Groups, and the /admin and /members paths shared by Macie, GuardDuty and Security Hub"
type: Summary
about: "laws"
---

# Phase 1 Plan 17: signed routes, resourcegroups, securityadmin — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/protocol/signed_route.rs` | `credential_scope`, the `CONTESTED` table (`SignedFor` / `UnlessSignedFor`), the `rewrite` middleware, 6 tests, and a test helper that sends over a real socket |
| `src/services/resourcegroups.rs` | 7 operations, the request shape checks, persisted groups, paged listings, 8 tests |
| `src/services/securityadmin.rs` | `/admin`, `/members` for Macie and Security Hub, 6 tests |
| `src/services/resourcegroupstagging.rs` | `tagged_arns`, used by tag-query groups |
| `src/main.rs`, `src/protocol/mod.rs`, `src/services/mod.rs` | Wiring; the finished router is wrapped so the rewrite runs before routing |
| `.paul/runs/smoke_resourcegroups.ps1` | 34 live checks |

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 scope decides the route | PASS | `s3_requests_pass_through_unchanged`, smoke |
| AC-2 internal prefix is closed | PASS | `internal_prefix_is_closed`, smoke |
| AC-3 group lifecycle | PASS | `group_lifecycle`, smoke |
| AC-4 validation | PASS | `create_refuses_what_the_service_refuses`, smoke |
| AC-5 shared paths | PASS | `scope_picks_the_service`, smoke |

`cargo test --offline --bin laws`: 249 passed, 0 failed. `cargo build`: no warnings. Smoke: 34 of 34.

## Must Not Break

Planted defect: the credential-scope comparison always answers yes. Red (`01-17-mnb-red.txt`): fails on
`POST /groups signed for Some("s3")`. Green (`01-17-mnb.txt`): 1 passed. The defect was planted only in a throwaway
worktree.

## Judge Rounds

Not run: `judge_rounds` is not set in `.paul/config.md`.

## Differences from floci

- floci needs Macie or Security Hub to be enabled before members can be created. laws has no operation that enables
  them, so the check is left out.
- `GroupResources` never succeeds for a capacity reservation: laws' EC2 keeps none, so each valid ARN is reported as
  `ResourceGroupsValidationException`.
- A tag-query group lists only ARNs tagged through the Resource Groups Tagging API (DEBT-001).

## Issues

- Another agent session (jcode) replaced `src/services/resourcegroups.rs` during this APPLY, in spite of the claim.
  The user chose this session's version. The other one was not merged.

## Next

UNIFY 01-17. 01-42 is applied directly after this plan.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)

## UNIFY re-check (2026-12-24T06:12Z)

- `cargo test --bin laws resourcegroups::tests::s3_requests_pass_through_unchanged`: 1 passed, 0 failed (`.paul/runs/unify17-mnb.txt`); agrees with `01-17-mnb.txt`; red file `01-17-mnb-red.txt` fails as specified
- `.paul/runs/smoke_resourcegroups.ps1`: 34 PASS + `SMOKE PASS` on `target/debug/laws.exe`; needs C:\Windows\System32 ahead of C:\msys64\usr\bin on PATH because msys curl mangles the -w http-code format
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed
