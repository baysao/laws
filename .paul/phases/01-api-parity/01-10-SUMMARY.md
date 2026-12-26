---
phase: 01-api-parity
plan: 10
completed: 2026-12-23T13:32:22Z
duration: ~1h (service implementation, 14 unit tests, live smoke 34/34)
description: "Amazon Signer control-plane parity: 15 literal REST-JSON routes plus shared tag delegation"
type: Summary
about: "laws"
---

# Phase 1 Plan 10: Amazon Signer — Summary

## Objective

Port Amazon Signer's control plane into `src/services/signer.rs` with floci-parity JSON
shapes, epoch-second timestamps, account+region scoping, and literal-path routing that does
not collide with S3 path-style keys.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/signer.rs` | 4 PersistedDashMap stores, 3 fixed platforms, 15 routes, shared tag hooks, 14 unit tests | 2017 |
| `src/services/mod.rs` | `pub mod signer;` (line 4) | +1 |
| `src/main.rs` | state + `publish` + router at :266-268, merge at :558 | +4 |
| `src/services/backup.rs` | root GET `/tags/{arn}` and POST `/tags/{arn}` delegate `:signer:` ARNs (:488, :505) | +12 |
| `src/services/oam.rs` | root DELETE `/tags/{arn}` delegates `:signer:` ARNs (:653) | +3 |

Routes: 15 literal routes from the plan's route table:
`PUT/GET/DELETE /signing-profiles/{name}`, `GET /signing-profiles`,
`PUT /signing-profiles/{name}/revoke`, `POST/GET /signing-profiles/{name}/permissions`,
`DELETE /signing-profiles/{name}/permissions/{statementId}`, `POST/GET /signing-jobs`,
`GET /signing-jobs/{jobId}`, `PUT /signing-jobs/{jobId}/revoke`, `GET /revocations`,
`GET /signing-platforms`, `GET /signing-platforms/{platformId}`.

Stores (keys `<region>::<id>`):
- `signer_profiles` — profiles including tags, revisionId, validity, revocation record.
- `signer_permissions` — per-profile permission list keyed by profile name.
- `signer_jobs` — jobs with source/destination S3 coordinates and revocation state.
- `signer_revocations` — entity ARNs with epoch-second timestamp, read by `/revocations`.

Platforms (fixed, matching `SignerPlatforms.java`):
`AWSLambda-SHA384-ECDSA` (50 MB, revocation true), `Notation-OCI-SHA384-ECDSA`
(500 MB, true), `AWSIoTDeviceManagement-SHA256-ECDSA` (50 MB, false).

## Acceptance Criteria Results

| AC | Description | Status | Evidence |
|---|---|---|---|
| 1 | `signer.rs` exists, 15 routes + tag delegation, build clean | PASS | `cargo build` Finished, zero warnings; router in `signer.rs:169-197` |
| 2 | PutSigningProfile returns arn, profileVersion, profileVersionArn in order | PASS | `PutProfileResponse` serde struct; `put_profile_returns_arn_version_and_version_arn_in_order` checks string offsets |
| 3 | GetSigningProfile returns profile+tags; unknown → ResourceNotFoundException | PASS | unit test + smoke `GET /signing-profiles/absent 404` |
| 4 | ListSigningProfiles paginates at 25; maxResults=26 rejected | PASS | unit test + smoke `?maxResults=26 400` |
| 5 | Profile name validation (`a`, `has space` rejected; `valid_profile` accepted) | PASS | unit test + smoke 400s |
| 6 | Cancel sets Canceled; hidden from default list unless includeCanceled=true | PASS | unit test + smoke list checks |
| 7 | RevokeSigningProfile sets Revoked and records revocation entry | PASS | unit test; smoke `/revocations` contains signing-profiles ARN |
| 8 | Permissions add/list/remove; policySizeBytes == n*128 | PASS | unit test + smoke policySizeBytes 128 then 0 |
| 9 | Permission action outside allowed set → ValidationException | PASS | unit test + smoke 400 |
| 10 | StartSigningJob → {jobId, jobOwner}; Describe status Failed | PASS | unit test + smoke `"status":"Failed"` |
| 11 | ListSigningJobs filters status/platformId/isRevoked and paginates | PASS | unit test; smoke `?status=Failed` |
| 12 | RevokeSignature unknown 404; known sets isRevoked | PASS | unit test; smoke revoke 200 and absent 404 |
| 13 | Platforms set; category=Bogus rejected; partner/target filter | PASS | unit test + smoke |
| 14 | GetSigningPlatform unknown id → ResourceNotFoundException | PASS | unit test + smoke 404 |
| 15 | Timestamps are integer epoch seconds, no T/Z | PASS | unit test scans serialized job node |
| 16 | Tag/List/Untag on profile ARN via shared route; aws: key and 51 tags rejected | PASS | unit test; smoke POST/GET/DELETE `/tags/{arn}` and 400 for aws: key |
| 17 | Account/region isolation: same name in two regions → two records | PASS | unit test stores us-east-1 and eu-west-1 copies (len 2, distinct ARNs) |
| 18 | Unit tests cover criteria 2-17 | PASS | 14 tests in `signer.rs`, `cargo test signer` 14 passed |

## Verification Results

```
cargo build          -> Finished dev profile, no warnings
cargo test signer    -> 14 passed, 0 failed
cargo test           -> 148 passed, 0 failed
smoke_signer.ps1     -> 34 PASS, 0 FAIL, SMOKE PASS
```

Live smoke log: `.paul/runs/smoke_signer.log` (script `.paul/runs/smoke_signer.ps1`, port 4602).
It covers every plan probe plus validation errors, permissions round-trip, revocation entries,
and the shared `/tags/{arn}` route.

## Must Not Break

- **S3 path-style routing:** smoke `PUT /s3-signer-check` → 200 and `GET /s3-signer-check` → 200
  (`<ListBucketResult`), proving the dispatch fallback still serves S3 after the literal signer
  routes are merged.
- **Shared tag block:** `backup.rs` and `oam.rs` still own the root tag routes for existing services;
  signer hooks return `None` for any non-`signer` ARN and are placed before the fallbacks. Full 148-test
  suite green covers existing tag tests.
- **`src/error.rs`:** untouched; Signer uses `LawsError::Service`.

## Deviations

1. **RevokeSignature permits any known job, not only Succeeded.** floci refuses revoking a job
   unless its status is `Succeeded`, but jobs here always end `Failed` (no signing backend), which

   **Correction (01-42, 2026-12-26):** floci's jobs do not always end `Failed`. They default to `Failed`, but `floci.services.signer.mock-signing-jobs=true` yields `Succeeded`, and floci then refuses to revoke any job that is not `Succeeded`. laws has no such opt-in (DEBT-009, note corrected).
   would make criterion 12 (`known job → 200 and isRevoked true`) unreachable. The plan's AC wins;
   the IoT platform's `revocationSupported=false` still rejects revocation with ValidationException.
2. **GetRevocationStatus returns non-empty lists.** floci's implementation always answers an empty
   list; criterion 7 and the smoke probe require the revoked profile/job ARN to appear. The
   revocation map is keyed by ARN per region and returns entities sorted by `(revoked_at, entity)`.
3. **Tag delegation lives in existing root handlers, not `main.rs:1010`.** The shared tag block at
   `main.rs:1010` is Query-protocol dispatch keyed on `Action`, which Signer never uses (its API is
   REST-JSON path-routed). Delegation was added to `backup.rs` (GET/POST `/tags/{*arn}`) and
   `oam.rs` (DELETE `/tags/{*arn}`) through `signer::{list_tags_for,tag_for_arn,untag_for_arn}`.
4. **PutSigningProfile serializes through a struct.** `serde_json::Value` maps sort keys, so the
   three-field response uses `PutProfileResponse` to preserve `arn`, `profileVersion`,
   `profileVersionArn` order.

## Deferred Rows

- **DEBT-009** — Real signing backend so jobs can reach `Succeeded` with a signed object
  (trigger `event:signer-real-signing-backend`, check for `fn sign_artifact`, red today).
- **DEBT-010** — Validate `source.s3` / `destination.s3` against the S3 store rather than storing
  them as supplied (trigger `event:signer-s3-object-validation`, check for `fn s3_object_exists`,
  red today).

## Key Decisions

- **Storage keys are `<region>::<name>` / `<region>::<job_id>`** so the same profile name in two
  regions is two records (AC 17), while account is always `account_id()` and checked on ARN/owner inputs.
- **`scoped_key` matches the floci `region::id` shape** and keeps region isolation testable without
  mutating global identity (`config::region()` is a OnceLock set at startup).
- **`signer::publish` uses a `OnceLock`** the same way OAM publishes its state to backup's root tag
  route, because axum panics on duplicate route registration and only one router can own each method
  of `/tags/{*arn}`.
- **Pagination token is the next offset as a decimal string**, validated in `paginate`; `maxResults`
  outside 1..=25 is a `ValidationException` rather than clamped, matching floci.

## Next Phase Readiness

10 of ~34 absent services now ported (01-01..01-10). Hubs `src/services/mod.rs` and `src/main.rs`
changed again at lines 4 and 266-268/558; the next plan must re-read both before editing.

## Reflect and RSI

- reflect: skipped (`reflect: none`)
- learnings: off (`learnings: false`)
- instruction edits proposed: none
- rsi: no candidate

## Uncommitted

`auto_commit: false`; `src/main.rs`, `src/services/backup.rs`, `src/services/mod.rs`,
`src/services/oam.rs`, `src/services/signer.rs`, `.paul/runs/smoke_signer.*`, `.paul/DEBT.toml`,
`.paul/STATE.md`, `.paul/ledger.toml`, `.paul/paul.toml`, and this SUMMARY are uncommitted in the
working tree.
