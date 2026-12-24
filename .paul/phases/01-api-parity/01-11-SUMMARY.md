---
phase: 01-api-parity
plan: 11
completed: 2026-12-23T13:52:19Z
duration: ~25min (service, pricing helper extraction, 14 unit tests, live smoke 20/20)
description: "BCM Pricing Calculator control-plane parity: 4 JSON 1.0 workload-estimate operations priced from the shared mock pricing product"
type: Summary
about: "laws"
---

# Phase 1 Plan 11: BCM Pricing Calculator — Summary

## Objective

Port BCM Pricing Calculator's workload-estimate control plane into
`src/services/bcmpricingcalculator.rs`: 4 JSON 1.0 operations behind
`X-Amz-Target: AWSBCMPricingCalculator.<Action>`, matching floci's request/response
shapes, validation, clientToken idempotency, and synchronous usage pricing.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/bcmpricingcalculator.rs` | 2 PersistedDashMap stores, 4 ops, estimate/usage nodes, 14 unit tests | 912 |
| `src/services/pricing.rs` | Extracted `pub(crate) fn product_for(service_code) -> Value` (:144) from `get_products` (:180) | +48/-31 |
| `src/services/mod.rs` | `pub mod bcmpricingcalculator;` (:30) | +1 |
| `src/main.rs` | DispatchState field :109, init :460-461, target arm :858-862 | +8 |

Operations: `CreateWorkloadEstimate`, `BatchCreateWorkloadEstimateUsage`,
`GetWorkloadEstimate`, `DeleteWorkloadEstimate`; unknown action → 400
`UnknownOperationException`.

Stores: `bcmpricingcalculator_estimates` (keyed by estimate UUID) and
`bcmpricingcalculator_usages` (keyed `{estimateId}/{key}`).

Pricing: `BatchCreateWorkloadEstimateUsage` resolves each line through
`pricing::product_for` and the existing mock product (`unit: Hrs`, USD rate
`0.0116`, location `US East (N. Virginia)`); `cost = round(amount * 0.0116, 8)` and
the estimate's `totalCost` is `round(sum(costs), 8)`.

## Acceptance Criteria Results

| AC | Description | Status | Evidence |
|---|---|---|---|
| 1 | File exists, build zero warnings, 4 ops dispatch, unknown op → `UnknownOperationException` | PASS | `cargo build` zero warnings; `dispatch_unknown_operation_is_unknown_operation_exception`; smoke `NoSuchOperation 400` |
| 2 | Create returns node shape, 30-day expiry, numeric timestamps | PASS | `create_returns_estimate_shape_and_30_day_expiry`; smoke create 200 |
| 3 | Name/rateType/clientToken validation | PASS | `create_validates_name_rate_type_and_client_token`; smoke 400 x4 |
| 4 | clientToken idempotency and conflict | PASS | `create_is_idempotent_on_client_token_and_conflicts_on_changed_params`; smoke replay 200 / changed 400 ConflictException |
| 5 | Get returns estimate; unknown → `ResourceNotFoundException`; malformed UUID → `ValidationException` | PASS | `get_returns_estimate_and_rejects_unknown_or_malformed_id`; smoke 200/400/400 |
| 6 | Batch valid line pricing, unit, cost, totalCost, rateTimestamp | PASS | `batch_usage_prices_lines_and_recomputes_total`; smoke `cost` 8.468 and `totalCost` 8.468 |
| 7 | `group` optional, `location` from product | PASS | `batch_usage_prices_lines_and_recomputes_total`, `usage_node_omits_group_when_absent` |
| 8 | Batch size/entry validation and partial-success errors | PASS | `batch_validation_rejects_empty_and_oversized_batches`, `malformed_usage_entries_become_bad_request_errors_while_valid_ones_succeed`; smoke `BAD_REQUEST` |
| 9 | Duplicate key → CONFLICT, not stored twice | PASS | `duplicate_key_is_conflict_and_not_stored_twice`; smoke `CONFLICT` |
| 10 | Batch unknown estimate → `ResourceNotFoundException` | PASS | `batch_against_unknown_estimate_is_not_found`; smoke 400 |
| 11 | Delete idempotent, removes usage lines, invalid UUID rejected | PASS | `delete_is_idempotent_and_removes_usage_lines`; smoke delete 200/200/400 |
| 12 | SQLite persistence tables; tags stored with 200 cap, not in node | PASS | `tags_are_stored_with_a_200_entry_cap`; `BcmPricingCalculatorState::new` tables |
| 13 | `pricing::GetProducts` unchanged; full suite green | PASS | `pricing_product_for_exposes_the_shared_mock_rate`; `cargo test` 162 passed |
| 14 | Unit tests + live smoke | PASS | 14 tests; `.paul/runs/smoke_bcmpricingcalculator.ps1` 20 PASS, 0 FAIL |

## Verification Results

```
cargo build                         -> Finished, zero warnings
cargo test bcmpricingcalculator     -> 14 passed, 0 failed
cargo test                          -> 162 passed, 0 failed
smoke_bcmpricingcalculator.ps1      -> 20 PASS, 0 FAIL, SMOKE PASS
```

Live smoke log: `.paul/runs/smoke_bcmpricingcalculator.log` (port 4603).

## Deviations

1. **`pricing.rs` touched to share the mock product.** `get_products` now builds the
   product via `pub(crate) fn product_for(service_code)`; `GetProducts` output is
   unchanged and asserted by `pricing_product_for_exposes_the_shared_mock_rate`.
2. **Error HTTP status is 400 for not-found/conflict**, matching floci
   (`AwsException("ResourceNotFoundException", ..., 400)` and `ConflictException` 400),
   not 404. Invalid UUID → `ValidationException` 400.
3. **Fixed a pre-existing flaky test.** `services::signer::tests::timestamps_are_integer_epoch_seconds`
   asserted `!text.contains('Z')`, which fails whenever the random 10-char profile
   version contains uppercase `Z`. Removed that substring check; the test still asserts
   numeric `createdAt`/`completedAt` and no `T00:` in the JSON.
4. **Usage pricing resolves through laws pricing mock** rather than bundled AWS
   snapshots; recorded as DEBT-011.

## Must Not Break

- `bcmdataexports` arm (`src/main.rs:850-852`) and all existing JSON dispatch arms stay
  ahead in the chain; the new `AWSBCMPricingCalculator` arm is additive. Full 162-test
  suite green.
- `pricing::GetProducts` response shape unchanged; `product_for` test green.
- `src/error.rs` untouched; errors are `LawsError::Service`.

## Deferred Rows

- **DEBT-011** — Price workload estimate usage from bundled AWS Price List snapshots
  instead of the shared mock product. Trigger `event:pricing-real-snapshots`, check
  `text_present` on `src/services/pricing.rs` for `fn price_list_snapshot` (red today).

## Key Decisions

- **`price_type` default `BEFORE_DISCOUNTS`**; other two rate types are preserved on
  the estimate and do not alter the mock calculation, matching floci.
- **Batch errors are per-line `{items, errors}`** rather than a failing 400, so one bad
  usage line does not discard valid siblings; estimate total recomputes from all stored
  usage lines after every batch.
- **Delete accepts any valid UUID idempotently** and removes usage lines with the
  `{estimateId}/` prefix.

## Next Phase Readiness

11 of ~34 absent services now ported. `src/services/mod.rs` and `src/main.rs` changed
again (`mod.rs:30`, `main.rs:109/460/858`); later plans must re-read both hub files.
Remaining candidates: ssoadmin/ssooidc/ssoportal/signin, resourceexplorer2, securityadmin,
controlcatalog, paymentcryptography, bedrockruntime/agentcore/agentcorecontrol, s3tables,
marketplace, rdsdata/redshiftdata/redshiftserverless, emrcontainers, eventbridgev2,
timestreaminfluxdb, ec2instanceconnect, kinesisanalytics/kinesisvideo, dsql.

## Reflect and RSI

- reflect: skipped (`reflect: none`)
- learnings: off (`learnings: false`)
- instruction edits proposed: none
- rsi: no candidate

## Uncommitted

`auto_commit: false`; working tree carries `src/services/bcmpricingcalculator.rs`,
`src/services/pricing.rs`, `src/services/mod.rs`, `src/main.rs`, `src/services/signer.rs`
(test fix), `.paul/DEBT.toml`, `.paul/STATE.md`, `.paul/ROADMAP.md`, `.paul/paul.toml`,
`.paul/ledger.toml`, `.paul/runs/smoke_bcmpricingcalculator.*`, and this SUMMARY.
