---
phase: 01-api-parity
plan: 23
completed: 2026-12-24
description: "Resource Explorer 2: indexes, views, search, setup"
type: Summary
about: "laws"
---

# Phase 1 Plan 23: resourceexplorer2 — indexes, views, search, setup — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/resourceexplorer2.rs` | New service: index, view, default view, tags, Search, ListResources, ListSupportedResourceTypes, managed/service reads, setup create/get/delete; query parser and matcher; 9 new tests |
| `src/services/observabilityadmin.rs` | `MANAGED_VIEW_NAME` and `managed_view_arn` widened to `pub(crate)` |
| `src/services/mod.rs` | `pub mod resourceexplorer2;` |
| `src/protocol/signed_route.rs` | `/_resourceexplorer2` contested prefix (`SignedFor("resource-explorer-2")`) owning all 29 operation paths |
| `src/main.rs` | `resourceexplorer2_state` (with the tagging facade Arc), published, router nested under `/_resourceexplorer2` |
| `src/services/backup.rs`, `src/services/oam.rs` | Root `/tags/{arn}` hooks for `resource-explorer-2` ARNs (GET/POST in backup, DELETE in oam) |
| `.paul/runs/smoke_resourceexplorer2.ps1` | 64 live checks over the real router |

New tables: `resourceexplorer2_indexes`, `resourceexplorer2_views`,
`resourceexplorer2_default_views`, `resourceexplorer2_setup_tasks`.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 index | PASS | `resourceexplorer2::tests::index_lifecycle_and_conflict`; smoke eu-west-1 create → duplicate 409 `An index already exists for region: eu-west-1` → delete → GetIndex 404 |
| AC-2 aggregator | PASS | `resourceexplorer2::tests::aggregator_index_is_unique`; smoke UpdateIndexType on us-west-2 → 409 one-aggregator message (the default region baseline holds the aggregator) |
| AC-3 views | PASS | `resourceexplorer2::tests::view_default_lifecycle`; smoke create/list/get/associate/update/batch/delete then GetDefaultView returns `{}` |
| AC-4 search | PASS | `resourceexplorer2::tests::search_respects_query_and_view_filters`; smoke `service:`, `tag:`, negated filter, ListResources filter-only, single-result paging visits each once, view filter narrows, tag filter rejected on a view without tag data |
| AC-5 search without a view | PASS | `resourceexplorer2::tests::search_without_default_view_is_unauthorized`; smoke Search in ap-south-1 → 401 `UnauthorizedException` with the documented message |

Verification: `cargo test --bin laws resourceexplorer2::` 9 passed; full `cargo test --bin laws`
306 passed, 0 failed (`.paul/runs/full23.txt`); `cargo build` zero warnings. Smoke script: 64 PASS
+ `ALL PASS`.

## Must Not Break

Check `cargo test --bin laws resourceexplorer2::tests::search_respects_query_and_view_filters`
(every filter kind plain and negated, keyword and tag matching, paging, with and without a view
filter). Red (`01-23-mnb-red.txt`): changed `combined` in `search` to use an empty view filter in
the throwaway tree `/tmp/laws-red18` — FAILED on the view-filter assertions. Green
(`01-23-mnb.txt`): 1 passed.

## Deviations

- DEBT-001: Search, ListResources and ListSupportedResourceTypes read only the resources the
  tagging facade holds (`ResourceGroupsTaggingState.mappings`); no new resource registry was
  started. Resource types are inferred from the ARN (`sqs:queue`, `sns:topic`, `s3:bucket`,
  `lambda:function`, `dynamodb:table`, else `service:kind`).
- The default-region baseline (aggregator index + `default-view`) is provisioned lazily on the
  first operation that reads it, not at startup; a CreateIndex in the default region before any
  such read succeeds once.
- `ListManagedViews` / `GetManagedView` return the ARN derived by
  `observabilityadmin::managed_view_arn(region)`; no separate managed-view store is kept.
- Three files beyond the plan's list were touched: `src/protocol/signed_route.rs` (the contested
  entry the plan's facts require), and `src/services/backup.rs` + `src/services/oam.rs` (root
  `/tags/{arn}` hooks for resource-explorer-2 ARNs, the existing shared-tag pattern).
- The setup region pattern is `[a-z-]+-[a-z]+-[0-9]` matched without the regex crate.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
