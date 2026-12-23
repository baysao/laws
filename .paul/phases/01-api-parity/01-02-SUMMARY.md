---
phase: 01-api-parity
plan: 02
completed: 2026-12-23T07:15:00Z
duration: ~5h (mostly diagnosing a false alarm; see Deviations)
description: "Resource Groups Tagging API added at control-plane parity with floci"
type: Summary
about: "laws"
---

# Phase 1 Plan 02: Resource Groups Tagging API — Summary

## Objective

Add `resourcegroupstagging` with all 5 operations floci implements, dispatched through
the central `x-amz-target` chain, over a tag store persisted like every other service.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/resourcegroupstagging.rs` | Service: 5 ops, ARN-keyed tag store, 6 tests | 384 |
| `src/services/mod.rs` | `pub mod resourcegroupstagging;` | +1 |
| `src/main.rs` | `DispatchState` field, construction, dispatch arm | +11 |

Operations: `GetResources`, `TagResources`, `UntagResources`, `GetTagKeys`,
`GetTagValues`.

State: one `PersistedDashMap<Tags>` on table `tagging_resource_mappings`, keyed by ARN.

## Acceptance Criteria Results

| AC | Description | Status |
|---|---|---|
| AC-1 | Tag then read back through `GetResources` | PASS |
| AC-2 | `UntagResources` removes exactly the named keys | PASS |
| AC-3 | Tag filters and resource-type filters narrow the result | PASS |
| AC-4 | `GetTagKeys` / `GetTagValues` deduplicate | PASS |
| AC-5 | 101-entry `ResourceARNList` is an AWS-shaped 400 | PASS |
| AC-6 | Pagination token walks the full set | PASS |

## Verification Results

```
cargo check                          -> Finished dev profile, 0 errors
cargo test resourcegroupstagging      -> 6 passed, 0 failed
cargo test cognitoidentity            -> 5 passed, 0 failed  (no regression)
```

### Live matrix (real server, port 4606, bodies via `--data-binary @file`)

| # | Request | Result |
|---|---|---|
| 1 | `TagResources` orders `{env:test, team:core}` | `{"FailedResourcesMap":{}}` |
| 2 | `GetResources` | `orders` with both tags |
| 3 | `UntagResources` `["env"]` | `{"FailedResourcesMap":{}}` |
| 4 | `GetResources` | `orders` with `team` only |
| 5 | `GetTagKeys` | `["team"]` |
| 6 | `GetTagValues` key `team` | `["core"]` |
| 7 | `ResourceTypeFilters:["sqs"]`, `ResourcesPerPage:1` | `orders`, empty token |
| 8 | `CloudTrail_20131101.DescribeTrails` | `{"trailList":[]}` |
| 9 | `AWSCognitoIdentityService.ListIdentityPools` | `{"IdentityPools":[]}` |

### Must-not-break

- Red (`01-02-mnb-red.txt`): dispatch arm removed → `GetResources` returns
  `Unknown service or action`
- Green (`01-02-mnb.txt`): arm present → full matrix above passes
- Re-run at UNIFY: `grep -c 'starts_with("ResourceGroupsTaggingAPI")' src/main.rs` → 1;
  both test suites still green

## Deviations

**1. The must-not-break check needed a different planted defect.**

The plan specified broadening the match to `target.contains("ResourceGroups")` and
hoisting the arm. That kept all 6 tests green, because the tests call `dispatch` directly
and never traverse `x-amz-target` routing — exactly the thing the AC is about. Replaced
with "remove the arm entirely", which produces a true red. The plan's own planted-defect
spec was unsound; recorded here so the next plan writes its defect against the routing
path, not the handler.

**2. Roughly four hours were lost to a shell artifact, not a defect.**

Git Bash `curl -d '{...}'` delivered an empty body to the server, so the handler logged
`payload=null` and every write was a no-op. It looked like a persistence or dispatch bug
for several rounds of debugging. `--data-binary @file` against the same binary works.
This is now recorded in STATE.md Decisions so the next live check does not repeat it.

**3. Registration method: dispatch arm, as planned.**

01-01 had already established that JSON services integrate through the `x-amz-target`
chain and that a merged router shadows the catch-all. 01-02 followed that and hit no
routing problem.

## Key Decisions

- **Standalone tag store, no provider enumeration.** `GetResources` returns only ARNs
  written through `TagResources`. floci merges live provider resources
  (`ResourceGroupsTaggingService.visibleEntries`); laws has no cross-service registry and
  inventing one inside a 5-operation plan would have been the wrong order. Deferred as
  DEBT-001.
- **Store key is the ARN alone.** laws runs one region and one account per process, so
  floci's `region::arn` key would be a constant prefix.
- **`FailedResourcesMap` is always `{}`.** No partial-failure path exists without a
  backing service.
- **ARN parsing is local to the service.** There is no shared ARN helper in laws and this
  is its only caller; `split_arn` is 9 lines.

## Debt

| ID | Title | State |
|---|---|---|
| DEBT-001 | Enumerate other services' live resources so `GetResources` sees untagged ones | waiting on `event:cross-service-resource-registry` |

Counts after this plan: `DEBT  overdue=0  scheduled=0  waiting=1  open=0  done=0  dropped=0`

## Next Phase Readiness

Phase 1 continues: 2 of ~34 absent services done. The next wave is the remaining
JSON-protocol services (ssoadmin, resourceexplorer2, resourcegroups, bedrock*,
s3tables, s3vectors, oam, ...), which now have an established pattern — dispatch arm,
`PersistedDashMap` per entity, `crate::protocol::tags` for tag operations, one test per
AC.

Open concern carried forward: per-service unit tests cannot catch a broken dispatch arm.
Every plan that adds an arm needs one live request as evidence.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: no candidate
