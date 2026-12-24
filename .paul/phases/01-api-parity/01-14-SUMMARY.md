---
phase: 01-api-parity
plan: 14
completed: 2026-12-24T03:10:00Z
duration: ~45min (service, 10 unit tests, live smoke 7/7)
description: "CloudWatch Observability Admin control-plane parity: StartTelemetryEnrichment, StopTelemetryEnrichment, GetTelemetryEnrichmentStatus with the Resource Explorer managed view ARN"
type: Summary
about: "laws"
---

# Phase 1 Plan 14: CloudWatch Observability Admin — Summary

## Objective

Port the `observabilityadmin` control plane into `src/services/observabilityadmin.rs`:
the three body-less POST operations behind resource tags for telemetry, the per-region
running/stopped state machine, and the `AWSManagedViewForResourceTagsForTelemetry`
Resource Explorer view the first start creates.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/observabilityadmin.rs` | `TelemetryEnrichment` model, `ObservabilityAdminState` (`PersistedDashMap`, table `observabilityadmin_enrichments`), 3 handlers, per-region managed-view ARN derivation, `ResourceNotFoundException` shape, 10 unit tests | ~315 |
| `src/services/mod.rs` | `pub mod observabilityadmin;` (:143) | +1 |
| `src/main.rs` | state construction (:274), `.merge(observabilityadmin_router)` (:572) | +2 |

Routes: `POST /StartTelemetryEnrichment`, `POST /StopTelemetryEnrichment`,
`POST /GetTelemetryEnrichmentStatus`. Literal paths, no `x-amz-target` arm: this service
is REST-JSON like signer, s3vectors, and codeartifact.

## Behaviour reproduced from floci

| Case | Result |
|---|---|
| `Start` first time | 202, `Status: Running`, managed view ARN |
| `Start` while running | 202, same ARN, no state change |
| `Start` after `Stop` | 202, same ARN as the original start |
| `Stop` while running | 202, `Status: Stopped`, ARN omitted, ARN retained in state |
| `Stop` while stopped | 202, `Status: Stopped`, no change |
| `Stop` never started | 202, `Status: Stopped`, **no record written** |
| `Get` never started | 404 `ResourceNotFoundException`, "The resource tags for telemetry feature has not been started in this account and Region." |
| `Get` running | 200, `Running` + ARN |
| `Get` stopped | 200, `Stopped`, no ARN |
| Regions | fully independent |

## Deviations from floci

floci asks its own Resource Explorer service for a generated-UUID view on each first
start. laws derives the ARN locally instead:

`arn:aws:resource-explorer-2:<region>:<account>:view/AWSManagedViewForResourceTagsForTelemetry/<id>`

The id comes from FNV-1a over region and account, so it is stable across restarts without
a cross-service call. Shape matches; the id is deterministic rather than random.

## Verification

- `cargo build` — exit 0, zero warnings.
- `cargo test --bin laws observabilityadmin` — 10 passed, 0 failed.
- `cargo test --bin laws` — 201 passed, 0 failed (no regression to the existing 191).
- Live probe on `target/debug/laws.exe --port 4599`:

```
POST /GetTelemetryEnrichmentStatus   -> 404
POST /StartTelemetryEnrichment      -> 202 {"AwsResourceExplorerManagedViewArn":"arn:aws:resource-explorer-2:us-east-1:000000000000:view/AWSManagedViewForResourceTagsForTelemetry/032214da-2a3c-6a07-0322-14da2a3c6a07","Status":"Running"}
POST /StartTelemetryEnrichment      -> 202 (same ARN)
POST /GetTelemetryEnrichmentStatus  -> 200 Running + same ARN
POST /StopTelemetryEnrichment       -> 202 {"Status":"Stopped"}
POST /GetTelemetryEnrichmentStatus  -> 200 {"Status":"Stopped"}
POST /StopTelemetryEnrichment       -> 202
```

## Bugs hit and fixed

1. **DashMap deadlock.** A read guard held across an `insert` on the same shard hung the
   test binary with no output. Fixed by cloning the read value out inside a
   `let Some(..) = map(..) else { .. }` before any write. Unbounded hang, no panic: the
   worst kind to diagnose.
2. **Stop-on-never-started assumed to persist.** Wrote a record on stop of a never-started
   region, which made `Get` answer 200 `Stopped` where floci answers 404. Read
   `ObservabilityAdminService.java` and matched it: stop only writes when a record exists.
3. **`E0507` on the ARN.** `managed_view_arn` returned by value from a guard; added
   `.clone()`.
4. **Region file lock.** A leftover `laws.exe` from an earlier probe held
   `target/debug/laws.exe` and failed the build. `taskkill /F /IM laws.exe`.

## Acceptance criteria

| AC | Result |
|---|---|
| 1 | Pass — file exists, zero warnings, 3 routes, unrelated paths untouched |
| 2 | Pass — `Start` 202, `Running`, documented ARN shape |
| 3 | Pass — second `Start` returns the same ARN |
| 4 | Pass — `Get` after start 200 `Running` + ARN |
| 5 | Pass — `Start` after `Stop` same ARN |
| 6 | Pass — `Stop` running 202 `Stopped`, no ARN |
| 7 | Pass — `Get` after stop 200 `Stopped`, no ARN |
| 8 | Pass — `Get` before start 404 `ResourceNotFoundException` |
| 9 | Pass — `Stop` before start 202, `Get` still 404 |
| 10 | Pass — regions independent (unit test) |
| 11 | Pass — request body ignored (unit test) |
| 12 | Pass — 10 unit tests cover 2-11 |
| 13 | Pass — live probe 7/7, full suite 201/201 |

## Follow-ups

- Payload size is small enough that nothing was deferred; no debt row opened.
- Remaining Phase 1 services are tracked in `.paul/ROADMAP.md`; 01-15
  (ec2instanceconnect) is already planned.
