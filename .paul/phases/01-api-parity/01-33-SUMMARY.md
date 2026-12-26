---
phase: 01-api-parity
plan: 33
completed: 2026-12-24
description: "Redshift Serverless B: limits, policies, tracks, reservations, endpoints, domains, copies, schedules"
type: Summary
about: "laws"
---

# Phase 1 Plan 33: redshiftserverless — limits, policies, endpoints, domains, copies, schedules — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/redshift_serverless_extras.rs` | New module owning the 35 remaining `RedshiftServerless.*` actions: usage limits (amount required and positive, monthly/log defaults, ARN parent lookup), resource policies (JSON document validation, live-snapshot check, stale-policy eviction), snapshot copy configurations, endpoint access (name pattern, subnet requirement, VPC and owner filters, pagination), custom domain associations (conflict and certificate rules, list pagination), scheduled actions (AWS 6-field cron parser with `?`/`L`/ranges/steps, `at` vs `cron`, start/end window, one-hour minimum spacing, next-run computation), plus tracks, managed workgroups, reservations and offerings; 7 tests |
| `src/services/redshift_serverless.rs` | `handle_request` delegates to `redshift_serverless_extras::dispatch` right after the request-shape check; `get_credentials` resolves `customDomainName` through the extras module; helpers widened to `pub(crate)`; added `handle_request_sync_for_test` |
| `src/services/mod.rs` | `pub mod redshift_serverless_extras;` |
| `.paul/runs/smoke_redshiftserverless_extras.ps1` | 181 live checks: AC-1..AC-5, every extra lifecycle, cron and `at` schedules, resource policy, endpoint/domain owner behaviour, tracks, reservations, snapshot copy, and every floci action name |

New tables: `redshift_serverless_usage_limits`, `redshift_serverless_resource_policies`,
`redshift_serverless_endpoints`, `redshift_serverless_custom_domains`,
`redshift_serverless_snapshot_copies`, `redshift_serverless_scheduled_actions`.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Usage limit | PASS | `usage_limit_shapes_and_defaults`; smoke `CreateUsageLimit` without `amount` → 400 `ValidationException` "amount is required.", then with amount 60 defaults `breachAction` log / `period` monthly; `ModifyUsageLimit` and `DeleteUsageLimit` follow floci's shapes |
| AC-2 Unknown parent | PASS | `unknown_parents_are_not_found`; smoke `CreateUsageLimit`, `CreateEndpointAccess` and `CreateCustomDomainAssociation` against `missing-wg` → each 400 `ResourceNotFoundException` |
| AC-3 Schedule | PASS | `schedules_parse_and_compute_next_runs`; smoke `at(2030-01-01T00:00:00Z)` yields that instant, `cron(0 12 * * ? *)` yields the next 12:00 UTC, `cron(bogus)` → 400 `ValidationException` |
| AC-4 Policy | PASS | `resource_policy_lifecycle`; smoke put → get returns the document, delete → get answers 400 `ResourceNotFoundException` "The resource … has no resource policy." |
| AC-5 Coverage | PASS | `coverage_every_floci_action_is_known`; smoke sends all 58 floci action names through the real router and none answers `UnknownOperationException` |

Verification: `cargo test --bin laws redshift_serverless::` 12 passed; full `cargo test --bin laws` 384
passed, 0 failed (`.paul/runs/full33.txt`); `cargo build` zero warnings. Smoke script: 181 PASS +
`ALL PASS` (`.paul/runs/smoke33.txt`).

## Must Not Break

Check `cargo test --bin laws redshift_serverless_extras::tests::recreated_workgroup_inherits_nothing`.
Red (`01-33-mnb-red.txt`): in the throwaway tree `/tmp/laws-red18`, the endpoint and custom-domain readers
resolved the owning workgroup by name only — FAILED (exit 101) at
`src/services/redshift_serverless_extras.rs:3439` with
`called Result::unwrap_err() on an Ok value: Object {"endpoint": Object {... "workgroupName": String("wg-recreate")}}`,
i.e. the new workgroup inherited the old workgroup's endpoint. Green (`01-33-mnb.txt`): 1 passed.

## Deviations

- No container runtime and no timer thread: scheduled actions and snapshot copy configurations are stored and
  their next invocations computed, but nothing is executed here.
- Snapshot copies validate the destination region (known, different, same partition) and the source namespace
  owner, then store the configuration; no data is copied.
- Endpoint access reports `endpointStatus` ACTIVE immediately and synthesizes ENI and VPC endpoint ids instead of
  creating network interfaces.
- Custom domain association stores the certificate ARN without probing ACM and omits the certificate expiry.
- Resource policy staleness is tracked with a per-snapshot `snapshotInstanceId` added in 01-32's record, so a
  recreated snapshot with the same name never inherits the previous policy (a millisecond timestamp was not
  unique enough).
- The full vendored JSON-shape table is not loaded; the constraints the extra actions need are ported by hand.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
