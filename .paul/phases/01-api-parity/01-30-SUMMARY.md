---
phase: 01-api-parity
plan: 30
completed: 2026-12-24
description: "Marketplace A: Catalog, Discovery, Deployment, Reporting"
type: Summary
about: "laws"
---

# Phase 1 Plan 30: marketplace — Catalog, Discovery, Deployment, Reporting — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/marketplace.rs` | New service: 15 Catalog operations (change sets with atomic apply and idempotency, entities, batch describe, assessments, resource policies, catalog tags) with 422 validation/423 ResourceInUseException; 9 Discovery operations (products, listings, offers, offer sets, offer terms, fulfillment/purchase options, search listings/facets) with 400 validation; Deployment parameters with TTL expiration, idempotent clientToken replay, tags; Reporting buyer dashboard; 8 tests |
| `src/protocol/signed_route.rs` | `/_marketplace` contested entry (`SignedFor("aws-marketplace")`) owning the Catalog operation paths, `/2026-02-05/*`, `/catalogs/*`, `/getBuyerDashboard`, and `/tags/*` |
| `src/services/mod.rs` | `pub mod marketplace;` |
| `src/main.rs` | `MarketplaceState` built from `_db`; router nested at `/_marketplace` |
| `.paul/runs/smoke_marketplace_catalog.ps1` | 121 live checks: StartChangeSet without Catalog (422), full change-set/entity lifecycle, cancel finished (423), assessments, resource policies, shared /TagResource path routing, Discovery search/listings/facets/purchase options, Deployment parameter + /tags, Reporting dashboard validation |

New tables: `marketplace_entities`, `marketplace_change_sets`,
`marketplace_resource_policies`, `marketplace_tags`, `marketplace_assessments`,
`marketplace_deployment_parameters`, `marketplace_deployment_idempotency`.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Change set | PASS | `change_set_lifecycle_and_cancel_rules`; smoke start → 200 cs id/arn, describe → SUCCEEDED with normalized generated entity id/arn, list → summary with EntityIdList, describe entity → ProductTitle/EntityId/EntityArn, batch describe returns details |
| AC-2 Cancel | PASS | `change_set_lifecycle_and_cancel_rules`; smoke PATCH CancelChangeSet on finished change set → 423 `ResourceInUseException` "Change set cannot be cancelled in status SUCCEEDED." |
| AC-3 Validation status | PASS | `change_set_lifecycle_and_cancel_rules`; smoke StartChangeSet without Catalog → 422 `ValidationException` "Catalog is required."; wrong catalog and wrong region also 422 |
| AC-4 Shared paths | PASS | smoke POST /TagResource signed `aws-marketplace` tags the catalog entity and ListTagsForResource shows it; the same path signed `s3vectors` does not touch the catalog entity, while `/tags/{arn}` signed `s3vectors` tags its own vector bucket (see deviation) |
| AC-5 Discovery | PASS | `discovery_search_and_fetch_listings`; smoke creates a second product, searchListings finds both (totalResults 2), every listingId is fetched with getListing, publisher filter narrows to one, searchFacets returns PUBLISHER/CATEGORY values, getProduct/listFulfillmentOptions/listPurchaseOptions/getOffer errors checked |

Verification: `cargo test --bin laws marketplace::` 8 passed; full `cargo test --bin laws` 366 passed,
0 failed (`.paul/runs/full30.txt`); `cargo build` zero warnings. Smoke script: 121 PASS + `ALL PASS`
(`.paul/runs/smoke30.txt`).

## Must Not Break

Check `cargo test --bin laws marketplace::tests::failed_change_set_leaves_entities_unchanged`
(change sets of 1-3 changes with a bad change in each position leave entities untouched and end
FAILED). Red (`01-30-mnb-red.txt`): in the throwaway tree `/tmp/laws-red18`, validation moved into
the live apply loop so earlier valid changes landed — FAILED (exit 101) with `left: ["prod-b",
"prod-existing"] right: ["prod-existing"]`. Green (`01-30-mnb.txt`): 1 passed.

## Deviations

- floci's applyChangeSet has no failure path; laws validates every change first and marks a change
  set `FAILED` (with EndTime) without writing any entity when a change is malformed or unsupported,
  which gives the atomicity invariant its observable failure mode.
- After 01-42, S3 Vectors tags through `/tags/{arn}` (its invented `/TagResource` route was
  removed). AC-4 is therefore verified in smoke as: Catalog `/TagResource` signed `aws-marketplace`
  tags the catalog entity; the same path signed `s3vectors` does not reach Catalog; and S3 Vectors
  tags its own bucket through `/tags/{arn}` signed `s3vectors`.
- Deployment `/tags/{arn}` is served through the signed route (backup/oam are outside this plan's
  files) with the strict tag body checks and 204 success statuses.
- Discovery facet defaults iterate a fixed facet order rather than Java `Set.of` hash order.
- Pricing/fulfillment helpers mirror floci's defaults (FREE/SaaS, local seller strings); the
  dashboard embed URL uses the local QuickSight placeholder host as floci does.
- Deployment clientToken request comparison uses structural JSON value equality; number integer vs
  float formatting can differ from Jackson node equality in pathological cases.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
