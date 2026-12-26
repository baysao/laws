---
phase: 01-api-parity
plan: 31
completed: 2026-12-24
description: "Marketplace B: Agreement, Entitlement, Metering"
type: Summary
about: "laws"
---

# Phase 1 Plan 31: marketplace — Agreement, Entitlement, Metering — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/marketplace_agreement.rs` | New JSON-target service: 25 `AWSMPCommerceService_v20200301.*` Agreement operations (agreement requests with client-token idempotency, accept/describe/search/cancel, terms and entitlements pages, cancellations, payments with charges, billing adjustments, invoice line items, purchase orders), `AWSMPEntitlementService.GetEntitlements`, and 4 `AWSMPMeteringService` operations (MeterUsage, BatchMeterUsage, RegisterUsage, ResolveCustomer); 6 tests |
| `src/services/mod.rs` | `pub mod marketplace_agreement;` |
| `src/main.rs` | `marketplace_state` shared between the 01-30 Catalog router and `MarketplaceAgreementState`; `DispatchState.marketplace_agreement`; target-prefix dispatch with region read from `credential_scope` |
| `.paul/runs/smoke_marketplace_agreement.ps1` | 125 live checks across all three target prefixes (metering dedupe/token/DryRun/allocations/batch, RegisterUsage JWT, ResolveCustomer, entitlement region/filter, full agreement lifecycle, cancellations, payments/charges, billing adjustments) |

New tables: `marketplace_agreements`, `marketplace_agreement_requests`,
`marketplace_cancellation_requests`, `marketplace_payment_requests`,
`marketplace_billing_adjustments`, `marketplace_entitlements`,
`marketplace_metering_records`, `marketplace_metering_client_tokens`,
`marketplace_metering_customers`.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Metering | PASS | `usage_is_recorded_once_per_dimension_and_hour`; smoke MeterUsage same body returns the same `mr-` id, different quantity same timestamp → 400 `DuplicateRequestException` "A metering record already exists for this usage dimension and hour with a different quantity.", different dimension → new record, ClientToken reuse with different request → 400 `IdempotencyConflictException`, DryRun → 400 `DryRunOperation` |
| AC-2 Allocations | PASS | `allocations_and_metering_validations`; smoke allocations 2+2 for quantity 5 → 400 `InvalidUsageAllocationsException` "Allocated usage quantity must equal UsageQuantity.", duplicate tag sets → "Usage allocations must have unique tag sets.", BatchMeterUsage 3 records returns `Success`, `Success`, `DuplicateRecord` with one shared metering id |
| AC-3 Resolve customer | PASS | `resolve_customer_and_register_usage`; smoke missing token → 400 `InvalidTokenException` "RegistrationToken is required.", same token twice returns identical 12-digit account and `arn:aws:license-manager:...:license:l-` arn; RegisterUsage returns unsigned `alg:none` JWT and rotation timestamp, version 0 → `InvalidPublicKeyVersionException` |
| AC-4 Agreement | PASS | `agreement_lifecycle_follows_floci_statuses` and `agreement_payments_charges_and_billing_adjustments`; smoke create (`ar-`, client token replay/conflict) → accept (`agr-`, status ACTIVE, describe hides acceptedTerms/purchaseOrders/agreementEntitlements) → terms/entitlements → SearchAgreements filter/sort validation → Send/Accept cancellation (PENDING_APPROVAL → APPROVED, agreement CANCELLED) → CancelAgreement → payments (APPROVED with `ch-`, REJECTED) → ListAgreementCharges → billing adjustments → invoice line items → UpdatePurchaseOrders; region and not-found errors checked |
| AC-5 Entitlements region | PASS | `entitlements_region_and_filtering`; smoke `us-west-2` → 400 `InvalidParameterException` "AWS Marketplace Entitlement Service is available only in us-east-1, cn-northwest-1, and eusc-de-east-1.", missing ProductCode, mutually exclusive filter keys, MaxResults 26 all 400; `us-east-1` returns `{"Entitlements":[]}` |

Verification: `cargo test --bin laws marketplace_agreement::` 6 passed; full `cargo test --bin laws` 372 passed,
0 failed (`.paul/runs/full31.txt`); `cargo build` zero warnings. Smoke script: 125 PASS + `ALL PASS`
(`.paul/runs/smoke31.txt`).

## Must Not Break

Check `cargo test --bin laws marketplace_agreement::tests::usage_is_recorded_once_per_dimension_and_hour`
(the record key includes product, account, dimension and truncated hour; a repeat in the same hour
returns the same id, a different quantity in that hour is refused, and BatchMeterUsage shares the
rule). Red (`01-31-mnb-red.txt`): in the throwaway tree `/tmp/laws-red18`, the hour was removed from
the MeterUsage key so two hours collided — FAILED (exit 101) at `assert_eq!(unique.len(), 4)` with
`left: 3 right: 4`. Green (`01-31-mnb.txt`): 1 passed.

## Deviations

- RegisterUsage signs an unsigned `{"alg":"none","typ":"JWT"}` header with an empty signature
  segment (the local emulator has no RSA key pair); floci's real-key behaviour is not reproduced.
- Agreement list filters and search mirror floci quirks (PartyType filter matches any agreement;
  filters shorter than an array are ignored on non-array input), and pages default to 50 with
  numeric nextToken strings.
- Stored records are persisted as JSON documents via `PersistedDashMap`; nested collections inside
  one agreement (acceptedTerms, purchaseOrders) live inside the agreement document as floci does.
- `finish`/`validation` error statuses follow floci's 400 for Agreement and Entitlement errors
  (including `ResourceNotFoundException`), not AWS's varied 404/400 codes.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
