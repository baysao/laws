---
phase: 01-api-parity
plan: 12
completed: 2026-12-23T14:05:54Z
duration: ~20min (service, 13 unit tests, live smoke 21/21)
description: "AWS Control Catalog control-plane parity: GetControl and ListControls over a fixed in-code catalog"
type: Summary
about: "laws"
---

# Phase 1 Plan 12: AWS Control Catalog — Summary

## Objective

Port AWS Control Catalog's read-only REST-JSON surface into
`src/services/controlcatalog.rs`: `GetControl` (`POST /get-control`) and
`ListControls` (`POST /list-controls`), with the fixed catalog, filters, pagination,
ARN validation, and response shapes from floci.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/controlcatalog.rs` | 20 fixed controls (6 modern + 14 legacy), 2 POST routes, ARN/filter/pagination validation, 13 unit tests; stateless | 794 |
| `src/services/mod.rs` | `pub mod controlcatalog;` (:58) | +1 |
| `src/main.rs` | `let controlcatalog_router = services::controlcatalog::router();` (:270), `.merge(controlcatalog_router)` (:564) | +2 |

Routes: `POST /get-control` (GetControl), `POST /list-controls` (ListControls).
Literal paths are merged alongside signer; S3 path-style routing stays in the
dispatch fallback.

Catalog: 6 modern controls (`503uicglhjkokaajywfpt6ros` ConfigRule REGIONAL;
`7mo7a2h2ebsq71l8k6uzr96ou`, `7oo9e9bcs8ilm6ekoxu322yb3`, `aqnqv7jjgi2dtl6r1v12xglio`,
`dvhe47fxg5o6lryqrq9g6sxg4`, `eolw7feyvr8b4l2lfhp3bneou` RCP PREVENTIVE GLOBAL) plus
14 legacy SCP/Config entries reachable via GetControl by alias only.

## Acceptance Criteria Results

| AC | Description | Status | Evidence |
|---|---|---|---|
| 1 | File exists, build zero warnings, both routes live, S3 fallback intact | PASS | `cargo build` zero warnings; smoke `PUT/GET /smoke-bucket` 200 + both routes 200 |
| 2 | GetControl modern RCP control shape | PASS | `get_control_returns_modern_preventive_rcp_control`; smoke 200 with Aliases/Implementation |
| 3 | GetControl regional ConfigRule with DeployableRegions | PASS | `get_control_returns_regional_config_rule_with_deployable_regions`; smoke 200 |
| 4 | Legacy alias ARN echoed; unknown 404; malformed/missing/short 400 | PASS | `get_control_accepts_legacy_alias_arn_and_echoes_it`, `get_control_rejects_unknown_malformed_and_missing_arn`; smoke 200/404/400/400 |
| 5 | List returns 6 modern sorted, global ARNs, no RegionConfig/Parameters | PASS | `list_returns_six_modern_controls_sorted_with_global_arns`; smoke count regex |
| 6 | Filters by type, identifier alias, provider; mismatch empty | PASS | `list_filters_by_type_identifier_and_provider`; smoke filter probes |
| 7 | Filter validation errors | PASS | `list_filter_validation` (8 cases); smoke `GovernedProviders:["aws"]` 400 and `Filter:"bad"` 400 |
| 8 | Pagination maxResults/nextToken walk and bad values | PASS | `list_paginates_at_max_results_with_offset_token`, `list_rejects_bad_pagination_parameters`; smoke 200 x3, 400 x2 |
| 9 | Empty body and unknown members accepted | PASS | `list_accepts_empty_body_and_ignores_unknown_members`; smoke `{}` 200 |
| 10 | Invalid JSON body → 400 | PASS | `invalid_json_body_is_rejected` |
| 11 | Unit tests + live smoke + full suite green | PASS | 13 tests; `.paul/runs/smoke_controlcatalog.ps1` 21 PASS, 0 FAIL; `cargo test` 175 passed |

## Verification Results

```
cargo build                      -> Finished, zero warnings
cargo test controlcatalog        -> 13 passed, 0 failed
cargo test                       -> 175 passed, 0 failed
smoke_controlcatalog.ps1         -> 21 PASS, 0 FAIL, SMOKE PASS
```

Live smoke log: `.paul/runs/smoke_controlcatalog.log` (port 4605).

## Deviations

1. **Test expectation corrected during qualify.** An ARN of
   `arn:aws:controlcatalog:::control/x` is exactly 34 chars, so it passes the length
   check and resolves to 404 `ResourceNotFoundException`; the short-ARN validation case
   now uses `arn:aws:controlcatalog:::control/` (33 chars).
2. **No state store.** The catalog is fixed and read-only, so the service is stateless
   (no `PersistedDashMap`, no SQLite tables) and `router()` takes no state.

## Must Not Break

- S3 path-style fallback: smoke `PUT /smoke-bucket` → 200 and `GET /smoke-bucket` → 200
  with `<ListBucketResult` after merging the two literal routes.
- No `DispatchState` fields or `x-amz-target` arms touched; full 175-test suite green.
- `src/error.rs` untouched; errors are `LawsError::Service` with `rest_json::error_response`.

## Deferred Rows

- None added: the whole floci Control Catalog surface is implemented.

## Key Decisions

- **Fixed catalog mirrored as `Vec<ControlDefinition>`** built per request in
  `definitions()`, preserving legacy lookup-by-alias and modern lookup-by-global-id keying
  (including the `AWS-GR_ENCRYPTED_VOLUMES` legacy alias plus `503uic...` modern entry).
- **Global ARNs use `arn:<partition>:controlcatalog:::control/<id>`**; GetControl
  partition comes from the request ARN, ListControls from `partition_for(region())`.
- **List filters require exactly one value** and validate against floci's patterns,
  returning `ValidationException` on empty/multi/invalid arrays.

## Next Phase Readiness

12 of ~34 absent services now ported. Hubs changed at `src/services/mod.rs:58` and
`src/main.rs:270/564`. Remaining candidates: ssoadmin/ssooidc/ssoportal/signin,
resourceexplorer2, securityadmin, paymentcryptography, bedrockruntime/agentcore/
agentcorecontrol, s3tables, marketplace, rdsdata/redshiftdata/redshiftserverless,
emrcontainers, eventbridgev2, timestreaminfluxdb, ec2instanceconnect,
kinesisanalytics/kinesisvideo, dsql.

## Reflect and RSI

- reflect: skipped (`reflect: none`)
- learnings: off (`learnings: false`)
- instruction edits proposed: none
- rsi: no candidate

## Uncommitted

`auto_commit: false`; working tree carries `src/services/controlcatalog.rs`,
`src/services/mod.rs`, `src/main.rs`, `.paul/phases/01-api-parity/01-12-*`,
`.paul/runs/smoke_controlcatalog.*`, `.paul/STATE.md`, `.paul/ROADMAP.md`,
`.paul/paul.toml`, `.paul/ledger.toml`, plus earlier uncommitted 01-10/01-11 files.
