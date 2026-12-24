---
phase: 01-api-parity
plan: 13
completed: 2026-12-24T02:36:00Z
duration: ~55min (service, 16 unit tests, live smoke 40/40)
description: "Amazon Kinesis Video Streams control-plane parity: CreateStream, DeleteStream, DescribeStream, ListStreams on literal REST-JSON paths"
type: Summary
about: "laws"
---

# Phase 1 Plan 13: Amazon Kinesis Video Streams — Summary

## Objective

Port the Kinesis Video Streams control plane into `src/services/kinesisvideo.rs`:
`CreateStream`, `DeleteStream`, `DescribeStream`, `ListStreams` on literal paths, with
floci's stream state, ARN shape, version checks, request-shape validation, name-prefix
filtering, cursor pagination, and response fields.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/kinesisvideo.rs` | `KinesisVideoStream` model, `KinesisVideoState` (`PersistedDashMap`, table `kinesisvideo_streams`), 4 handlers, hand-rolled `Pattern` matcher (no `regex` dep), full request-shape validation, 6 modeled error types, base64 `NextToken` cursor, 16 unit tests | 1249 |
| `src/services/mod.rs` | `pub mod kinesisvideo;` (:118) | +1 |
| `src/main.rs` | `let kinesisvideo_router = services::kinesisvideo::router(Arc::new(...))` (:271), `.merge(kinesisvideo_router)` (:568) | +2 |

Routes: `POST /createStream`, `POST /deleteStream`, `POST /describeStream`,
`POST /listStreams`. Literal paths merge alongside the signer and Control Catalog routers;
S3 path-style routing stays in the dispatch fallback.

ARN shape: `arn:<partition>:kinesisvideo:<region>:<account>:stream/<name>/<epochMillis>`,
partition derived from region (`cn-` → `aws-cn`, `us-gov-` → `aws-us-gov`, else `aws`).
`creationTimeMillis = max(now_ms, max_existing + 1)` so delete-then-recreate yields a
distinct ARN and the old ARN stays dead.

## Acceptance Criteria Results

| AC | Description | Status | Evidence |
|---|---|---|---|
| 1 | File exists, build zero warnings, 4 routes live, S3 routing intact | PASS | `cargo build` zero warnings; smoke: 4 routes 200/4xx as modeled, `PUT /smoke-bucket2` 200, `GET /smoke-bucket2` 200 with `<ListBucketResult` |
| 2 | CreateStream ARN form; defaults `ACTIVE`, 20-hex Version, default KmsKeyId, retention 0, numeric CreationTime | PASS | `a_created_stream_reads_back_with_its_defaults`; live `arn:aws:kinesisvideo:us-east-1:000000000000:stream/camera-1/1798079619071`, `Version` `6b4a0f6eac864eb19740`, `CreationTime:1798079619.071` |
| 3 | DeviceName/MediaType/KmsKeyId/DataRetentionInHours/Tags round-trip; device/media omitted when absent | PASS | `optional_members_round_trip`; live `MediaType:"video/h264"` + `DataRetentionInHours:24` present, absent on bare creates |
| 4 | Duplicate name → `ResourceInUseException` 400; same name in another region allowed | PASS | `a_name_is_taken_once_per_region` (region-scoped key); live second create 400 `ResourceInUseException` `The stream camera-1 already exists.` |
| 5 | CreateStream validation: missing/bad name, bad device/media, negative retention, 51 tags, wrong JSON types | PASS | `create_checks_the_modeled_members`, `more_than_fifty_tags_has_its_own_code`, `a_violation_names_the_member_and_the_rule`; live: `has space` 400 `InvalidArgumentException`, `-1` 400, 51 tags 400 `TagsPerResourceExceededLimitException`, `123`/array 400 `SerializationException`, `{}` 400 `must not be null` |
| 6 | Describe by name == by ARN; neither/both → `InvalidArgumentException`; unknown → 404 | PASS | `describe_accepts_one_identifier_and_they_agree`; live bodies byte-equal, both-supplied 400, unknown 404 |
| 7 | Delete removes; describe after → 404; recreate gets new ARN; old ARN → 404 | PASS | `delete_removes_the_stream_and_its_arn_does_not_come_back`; live `describe after delete -> 404`, `recreated ARN differs: True`, `old ARN after recreate -> 404` |
| 8 | Wrong CurrentVersion → `VersionMismatchException` 400; correct → 200 `{}`; unknown ARN → 404 | PASS | `delete_checks_the_version`, `delete_rejects_a_foreign_arn`; live wrong-version 400, correct 200 `{}`, re-delete 404 |
| 9 | ListStreams sorted by name, region-scoped, full StreamInfo shape | PASS | `list_returns_the_region_sorted` (three-stream fixture); live 3 sorted camera-1..camera-3 with all fields |
| 10 | StreamNameCondition prefix filter; unknown operator → `InvalidArgumentException` | PASS | `list_filters_by_name_prefix`; live prefix `pfx-a` → `[pfx-aa,pfx-ab]`, `zzz` → count 0, `EQUALS` → 400 |
| 11 | Pagination page + base64 NextToken, resume, cursor-delete still skips <= cursor, malformed token → 400 | PASS | `list_pages_on_the_last_name_page`, `list_checks_its_cursor_and_limit`; live `MaxResults:2` → 2 + token `cGZ4LWFi`, delete cursor stream then resume → `[pfx-ba]`, `NextToken:"!!!"` → 400 |
| 12 | MaxResults bounds (0, 10001, non-integer) rejected; empty body works | PASS | `list_checks_its_cursor_and_limit`; live `MaxResults:0` → 400 `must have value greater than or equal to 1`, `{}` → 200 |
| 13 | Unit tests cover 2-12; live smoke passes; full `cargo test` green | PASS | 16 kinesisvideo tests, 191 total; live smoke 40 probes, 0 unexpected |

## Verification Results

```
cargo build                                  -> Finished, zero warnings
cargo test --bin laws kinesisvideo           -> 16 passed, 0 failed
cargo test --bin laws                        -> 191 passed, 0 failed
live smoke (port 4599, target\smoke-01-13c.ps1 + probe-filter.ps1, probe-tags.ps1)
                                             -> 40 probes, all modeled responses
server log target\laws-smoke.log             -> 0 ERROR / 0 WARN / 0 panic
```

Live probes confirmed by transcript, not assertion:
- create → 200 ARN; duplicate → 400 `ResourceInUseException`
- 7 invalid creates → 400 with 3 distinct codes
- describe by name and ARN → identical bodies
- 51 tags → 400 `TagsPerResourceExceededLimitException`, 50 tags → 200 (boundary both sides)
- delete wrong version → 400, correct → 200 `{}`, describe after → 404, re-delete → 404
- list: sorted, `MaxResults:2` + resumable token, prefix filter, empty-result prefix, bad operator 400
- recreate after delete → different ARN, old ARN 404

## Deviations

1. **Hand-rolled `Pattern` enum instead of the `regex` crate.** The shape file needs four
   patterns (name chars, media type, tag chars, ARN) and every one is a simple char-class
   scan. A 40-line matcher avoids a new dependency and the compile-time cost, and keeps the
   build dependency-free in the same style as the neighbouring services.
2. **`StreamStorageConfiguration` validated but not persisted.** floci validates it and
   drops it, so parity holds; no debt row until a downstream consumer needs it.
3. **Signed-vs-unsigned comparison bug fixed during implementation.** `Shape::Int` cast
   `i64 as usize`, which wrapped negatives, so `DataRetentionInHours: -1` slipped past the
   `min: 0` floor. Replaced with a generic `compare<T: Ord + Display>` called on `i64`, and
   `bounds()` for strings delegates to it.
4. **`SerializationException` wording differs by failure mode.** A missing `StreamName`
   reports `must not be null`; a non-string reports `must be a string`. AWS reports the
   former as `ValidationException` in some SDK paths. Kept as modeled-by-shape since floci
   drives the parity target.

## Must Not Break

- **S3 path-style fallback:** live `PUT /smoke-bucket2` → 200 and `GET /smoke-bucket2` →
  200 with `<ListBucketResult` after merging the four literal routes.
- **STS form-encoded dispatch:** live `POST /` with `Action=GetCallerIdentity` +
  `Content-Type: application/x-www-form-urlencoded` → 200 `<GetCallerIdentityResponse>`.
- **Unrelated-path isolation:** live `POST /noSuchOperation` → 501, so the new merge adds
  no catch-all that swallows unknown paths.
- No `DispatchState` fields or `x-amz-target` arms touched; the full 191-test suite is green.
- `src/error.rs` untouched; errors are `LawsError::Service` with `rest_json::error_response`.

## Deferred Rows

- None added. Media/playback data planes, signaling channels, stream updates, tagging
  actions, and image-generation operations are outside floci's surface, so outside parity.

## Key Decisions

- **State keys are `<region>::<stream_name>`** via `PersistedDashMap`, matching the
  neighbouring per-region services; the ARN is derived, never the lookup key, so ARN
  staleness is caught by comparing the stored creation time rather than by a second index.
- **Delete accepts `StreamARN` only** (per the shape file's required member), then re-derives
  the name and validates the ARN's creation time against the stored stream, which makes a
  stale ARN a 404 rather than a silent delete of a newer stream with the same name.
- **`NextToken` is base64 of the last returned stream name**, decoded with standard base64
  and re-validated against the `StreamName` pattern. A cursor whose stream was deleted
  still resumes correctly because resumption is `name > cursor`, not an index into a page.
- **Validation runs before any state lookup**, so a malformed request never reaches the
  store and error precedence is deterministic (shape errors outrank not-found).

## Next Phase Readiness

13 of ~34 absent services now ported. Hubs changed at `src/services/mod.rs:118` and
`src/main.rs:271/568`. Remaining candidates: ssoadmin/ssooidc/ssoportal/signin,
resourceexplorer2, securityadmin, paymentcryptography, bedrockruntime/agentcore/
agentcorecontrol, s3tables, marketplace, rdsdata/redshiftdata/redshiftserverless,
emrcontainers, eventbridgev2, timestreaminfluxdb, ec2instanceconnect,
kinesisanalytics, dsql.

## Reflect and RSI

- reflect: skipped (`reflect: none`)
- learnings: off (`learnings: false`)
- instruction edits proposed: none
- rsi: no candidate

## Uncommitted

`auto_commit: false`; working tree carries `src/services/kinesisvideo.rs`,
`src/services/mod.rs`, `src/main.rs`, `.paul/phases/01-api-parity/01-13-*`,
`.paul/STATE.md`, plus earlier uncommitted 01-10/01-11/01-12 files.
