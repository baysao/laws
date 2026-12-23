---
description: "Resource Groups Tagging API added at control-plane parity with floci"
type: PlanSummary
about: "laws"
phase: 01-api-parity
plan: 01-02
---

# Summary: 01-02 — Resource Groups Tagging API

## What Was Built

`src/services/resourcegroupstagging.rs` — the tagging facade, all 5 operations floci
implements, at control-plane parity.

### Operations

`GetResources`, `TagResources`, `UntagResources`, `GetTagKeys`, `GetTagValues`

### State

One `PersistedDashMap<Tags>` on table `tagging_resource_mappings`, keyed by ARN, so
`--persist` works like every other service. Verified: the table is created on boot and
a write survives the request boundary.

### Wiring

Registered as an `else if` arm in the central `x-amz-target` dispatch chain
(`src/main.rs:726`), matching `ResourceGroupsTaggingAPI`, plus the `DispatchState` field
and its construction. Not a `.merge()` — 01-01 recorded that a merged router shadows the
catch-all.

## Verification

`cargo check` green. `cargo test resourcegroupstagging` → **6 passed, 0 failed**.
`cargo test cognitoidentity` → **5 passed** (no regression).

### Live matrix (real server, port 4606, bodies sent with `--data-binary @file`)

| # | Request | Result |
|---|---|---|
| 1 | `TagResources` orders `{env:test, team:core}` | `{"FailedResourcesMap":{}}` |
| 2 | `GetResources` | returns `orders` with both tags |
| 3 | `UntagResources` `["env"]` | `{"FailedResourcesMap":{}}` |
| 4 | `GetResources` | returns `orders` with `team` only |
| 5 | `GetTagKeys` | `["team"]` |
| 6 | `GetTagValues` key `team` | `["core"]` |
| 7 | `ResourceTypeFilters:["sqs"]`, `ResourcesPerPage:1` | `orders`, empty token |
| 8 | `CloudTrail_20131101.DescribeTrails` | `{"trailList":[]}` — neighbour intact |
| 9 | `AWSCognitoIdentityService.ListIdentityPools` | `{"IdentityPools":[]}` — neighbour intact |

### Must-not-break

- Red: dispatch arm removed → `GetResources` returns `Unknown service or action`
  (`01-02-mnb-red.txt`)
- Green: arm present → full matrix above passes (`01-02-mnb.txt`)

## AC Results

| AC | Evidence | Result |
|---|---|---|
| AC-1 tag then read back | test `tag_then_get_resources_round_trips`; live steps 1-2 | pass |
| AC-2 untag exact keys | test `untag_removes_only_the_named_keys`; live steps 3-5 | pass |
| AC-3 tag and type filters | test `tag_and_type_filters_narrow_the_list`; live step 7 | pass |
| AC-4 keys/values dedupe | test `tag_keys_and_values_are_deduplicated`; live steps 5-6 | pass |
| AC-5 101-ARN validation | test `over_long_arn_list_is_a_parameter_error` | pass |
| AC-6 pagination walk | test `pagination_token_walks_the_whole_set` | pass |

## Deviations From The Plan

**1. A false alarm cost most of the session: Git Bash `curl -d` mangles the body.**

`curl -d '{"a":1}'` under Git Bash delivered an empty body, so the handler logged
`payload=null` and every write was a no-op. This looked like a dispatch or persistence
defect for several rounds. It is a shell quoting artifact, not a laws bug:
`--data-binary @file` against the same binary round-trips correctly. Any future live
check in this repo must use `--data-binary @file`, never `-d`.

**2. The first planted defect was bad evidence and was redone.**

The plan's planted defect (broaden the match to `target.contains("ResourceGroups")` and
hoist the arm) left all 6 tests green, because the tests call `dispatch` directly and
never traverse the `x-amz-target` routing the AC is about. Replaced with "remove the arm
entirely", which produces a true red (`Unknown service or action`) and is the failure the
must_not_break sentence describes.

## Deferred

**DEBT-001** — `GetResources` does not enumerate live resources held by other services,
so an untagged SQS queue never appears. floci merges provider resources in
`ResourceGroupsTaggingService.visibleEntries`; laws has no cross-service registry.
Status: `waiting` on `event:cross-service-resource-registry`.

## Scope Notes

Single account/region: the store key is the ARN alone. `FailedResourcesMap` is always
`{}` — no partial-failure path exists without a backing service.
`StartReportCreation` / `GetComplianceSummary` / `DescribeReportCreation` are absent in
floci's handler and absent here.

## Next

Phase 1 continues with the next absent service. The JSON-protocol batch (ssoadmin,
resourceexplorer2, resourcegroups, bedrock*, s3tables, s3vectors, oam, ...) is the
cheapest next wave because `resourcegroupstagging` established the dispatch-arm pattern
and the tag-helper convention.
