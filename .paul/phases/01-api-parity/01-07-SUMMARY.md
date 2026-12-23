---
phase: 01-api-parity
plan: 07
completed: 2026-12-23T04:24:00Z
duration: ~25m (verification only; implementation predated this session)
description: "AppIntegrations added at control-plane parity with floci, mounted and proven over live HTTP"
type: Summary
about: "laws"
---

# Phase 1 Plan 07: AppIntegrations — Summary

## Objective

Add `appintegrations` with all 9 routes floci implements — event integrations and data
integrations, both region-scoped — mounted at `/appintegrations` so SDK calls resolve
instead of falling through to the S3 catch-all.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/appintegrations.rs` | Two stores, 9 routes, identifier resolution, 7 AC tests | 680 |
| `src/services/mod.rs` | `pub mod appintegrations;` (alphabetical, line 14) | +1 |
| `src/main.rs` | Router construction (near `:266`) and `.nest("/appintegrations", ...)` (`:552`) | +8 |

Routes: `POST`/`GET /eventIntegrations`, `GET`/`PATCH`/`DELETE /eventIntegrations/{name}`,
`GET /eventIntegrations/{name}/associations`, `POST`/`GET /dataIntegrations`,
`GET`/`PATCH`/`DELETE /dataIntegrations/{identifier}`.

Stores: `appintegrations_event_integrations` keyed `<region>::<name>`,
`appintegrations_data_integrations` keyed `<region>::<id>`, as floci keys them.

Protocol: REST-JSON via `crate::protocol::rest_json`; errors via `LawsError::Service`
(`InvalidRequestException` 400, `DuplicateResourceException` 409,
`ResourceNotFoundException` 404).

## Acceptance Criteria Results

| AC | Description | Status | Evidence |
|---|---|---|---|
| AC-1 | Event integration round-trips, ARN keyed by name | PASS | `an_event_integration_round_trips`; live MNB-1..3 |
| AC-2 | Required members reject, duplicates 409 | PASS | `create_rejects_missing_members_and_duplicates` |
| AC-3 | PATCH touches only Description; delete removes | PASS | `event_update_touches_only_the_description_and_delete_removes_it` |
| AC-4 | Associations `[]` for real, 404 for missing | PASS | `associations_are_empty_for_a_real_integration_and_404_for_a_missing_one`; live MNB-4 |
| AC-5 | Data integration keeps nested configuration | PASS | `a_data_integration_round_trips_with_its_nested_configuration`; live MNB-5,6 |
| AC-6 | Bare id and own ARN resolve; foreign ARN 400 | PASS | `identifiers_accept_a_bare_id_or_the_own_arn_and_reject_a_foreign_one` |
| AC-7 | PATCH partial; delete removes from list | PASS | `data_update_is_partial_and_delete_removes_it` |
| AC-8 | Mounted and reachable over HTTP | PASS | live MNB-1..6 on port 4611 |

## Verification Results

```
cargo check                                   -> Finished, no errors
cargo test appintegrations                    -> 7 passed, 0 failed
cargo test resourcegroupstagging              -> 6 passed, 0 failed
cargo test                                    -> 108 passed, 0 failed
```

### Live matrix (port 4611, bodies via `--data-binary @file`)

| # | Request | Result |
|---|---|---|
| MNB-1 | `POST /appintegrations/eventIntegrations` | 200 `{"EventIntegrationArn":"...event-integration/connect-events"}` |
| MNB-2 | `GET /appintegrations/eventIntegrations/connect-events` | 200 full record with `EventFilter.Source`, `Tags` |
| MNB-3 | `GET /appintegrations/eventIntegrations` | 200 one item, same shape as MNB-2 |
| MNB-4 | `GET /appintegrations/eventIntegrations/nope/associations` | 404 `ResourceNotFoundException` |
| MNB-5 | `POST /appintegrations/dataIntegrations` | 200 full node, uuid `Id`, `data-integration/` ARN |
| MNB-6 | `GET /appintegrations/dataIntegrations` | 200 summary `Arn`, `Name`, `SourceURI` only |
| MNB-7 | `X-Amz-Target: ResourceGroupsTaggingAPI_20170126.GetTagKeys` | 200 |
| MNB-8 | `X-Amz-Target: CloudWatch_20100801.DescribeAlarms` | 200 |
| MNB-9 | `GET /dashboard/` | 200 |

MNB-7..9 are the must-not-break neighbours: the dispatch fallback and the dashboard still
answer with the router mounted.

## Must Not Break

Red and green saved beside the plan: `01-07-mnb-red.txt`, `01-07-mnb.txt`.

- **Planted defect:** removed the `.nest("/appintegrations", appintegrations_router)` line,
  rebuilt, restarted on the same port.
- **Red:** all six appintegration probes fell through to the S3 catch-all —
  `GET` paths returned 404 `NoSuchBucket: appintegrations`, `POST` paths 501
  `NotImplemented: laws does not support multipart uploads`. MNB-7..9 stayed 200, so the
  defect is scoped to this router and does not disturb its neighbours.
- **Green (restored):** all nine probes as tabulated above.
- Red proves the mount is load-bearing; green proves it does not shadow anything else.

## Deviations

**1. The implementation already existed on this branch before the session started.**

`6fcae6a feat(appintegrations): add App Integrations at control-plane parity` on
`night-shift/apply-01-03` carries the whole plan: 680-line module, `mod.rs` line, both
`main.rs` edits. APPLY therefore became verification plus close-out, not implementation.
Nothing was rewritten. This is recorded rather than hidden because the SUMMARY would
otherwise imply the work happened in this session.

**2. The first live server start bound the default port 4566, not 4611.**

`start /b target\debug\laws.exe` without `--port` listened on 4566; the probe got
`000`/connection refused on 4611. Fixed by passing `--port 4611 --host 127.0.0.1`
explicitly for every subsequent start. Same class of mistake 01-04 recorded with a stale
port holding the socket.

**3. The red run left the tree defective until restored explicitly.**

`src/main.rs` was backed up to a temp path, the mount removed, rebuilt, run, then restored
from that backup and rebuilt again with a forced mtime bump so cargo did not reuse the
defective artefact. Both the red and the restored green were re-probed after the rebuild.

**4. `cargo build` after the restore produced an unused-variable warning for
`appintegrations_router` from the defect build's cached state; the forced rebuild cleared
it.** Final state builds clean.

## Key Decisions

- **`data_key` and `event_key` both funnel through one `resolve_identifier`.** An ARN whose
  resource segment is not `<expected-type>/<id>` is rejected 400 before any store lookup, so
  an event-integration ARN pasted into a data-integration path cannot silently 404 or, worse,
  match a data row.
- **The list summary is a narrower projection than the detail node,** matching floci:
  `GET /dataIntegrations` emits only `Arn`, `Name`, `SourceURI`; `GET /dataIntegrations/{id}`
  emits the full record with nested configuration. A caller re-applying a record reads the
  detail route.
- **Duplicate detection for data integrations scans the region prefix for a matching name**
  rather than keeping a name-keyed index, because the primary key is the uuid `Id`; a second
  key would need a migration on every update.

## Debt

No new debt. The debt store was checked at the start of the plan; the four rows it reported
are all closed or waiting on events owned by 01-03/01-06, none by this plan.

Counts after this plan: `DEBT  overdue=0  scheduled=0  waiting=4  open=0  done=3  dropped=0`

## Next Phase Readiness

4 of ~34 absent services done (bcmdataexports 01-04, wafv2 01-05/01-06, appintegrations 01-07).
This is the first plan whose service is a **nested router** mounted by signing name
(`/appintegrations`) rather than an `x-amz-target` dispatch arm, and it is proven twice over:
unit tests and a live mount that demonstrably fails when the nest line is removed.

Open concern carried forward: the remaining plans in this phase still edit the two hub files
(`src/services/mod.rs`, `src/main.rs`). Rebase onto the current file, never assume line
numbers.

## Reflect and RSI

- reflect: skipped (`reflect: none`)
- instruction edits proposed: none
- rsi: no candidate
