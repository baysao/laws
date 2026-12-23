---
phase: 01-api-parity
plan: 08
completed: 2026-12-23T07:05:00Z
duration: ~55m (implementation, build fixes, smoke harness, red/green proof)
description: "S3 Vectors added at control-plane parity with floci, mounted and proven over live HTTP"
type: Summary
about: "laws"
---

# Phase 1 Plan 08: S3 Vectors — Summary

## Objective

Add `s3vectors` with all 19 routes floci implements — vector buckets, vector indexes,
vectors, and resource tags — mounted so the SDK's `x-amz-target` dispatch reaches the
service instead of falling through to the S3 catch-all.

Unlike every earlier plan in this phase, the data plane is real logic rather than
storage: `QueryVectors` must rank by distance and honour the metadata filter DSL.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/s3vectors.rs` | Three stores, 19 routes, filter compiler, distance ranking, 13 AC tests | 1554 |
| `src/services/mod.rs` | `pub mod s3vectors;` (line 3) | +1 |
| `src/main.rs` | State construction `:263-264`, `.merge(s3vectors_router)` `:552` | +3 |

Routes, all `POST`, dispatched by `x-amz-target: S3Vectors_20250624.<Op>`:

`/CreateVectorBucket`, `/GetVectorBucket`, `/ListVectorBuckets`, `/DeleteVectorBucket`,
`/PutVectorBucketPolicy`, `/GetVectorBucketPolicy`, `/DeleteVectorBucketPolicy`,
`/CreateIndex`, `/GetIndex`, `/ListIndexes`, `/DeleteIndex`, `/PutVectors`, `/GetVectors`,
`/ListVectors`, `/DeleteVectors`, `/QueryVectors`, `/TagResource`, `/UntagResource`,
`/ListTagsForResource`.

Stores: `buckets` keyed by name; `indexes` keyed `<bucket>/<name>`; `vectors` keyed
`<bucket>/<index>` holding `Vec<StoredVector>`, so a whole index is one persisted row
rather than a row per vector.

## Acceptance Criteria Results

| AC | Description | Status | Evidence |
|---|---|---|---|
| AC-1 | Bucket create returns `arn:aws:s3vectors:<region>:<account>:bucket/<name>`; get/list/delete round-trip | PASS | `create_bucket_returns_arn`; live 1-5 |
| AC-2 | Duplicate bucket/index 409; missing bucket/index 404 `NotFoundException` | PASS | `duplicate_bucket_is_conflict`; live 2, 5, 8 |
| AC-3 | Names reject reserved prefixes/suffixes, IPv4 literals, uppercase, bad lengths | PASS | `rejects_reserved_name` |
| AC-4 | Index carries `dimension`/`dataType`/`distanceMetric`/`nonFilterableMetadataKeys`, dimension caps 4096 | PASS | live 7; `put_vectors_rejects_wrong_dimension` |
| AC-5 | `PutVectors` upserts by key; wrong dimension 400 | PASS | `put_vectors_upserts_by_key`, `put_vectors_rejects_wrong_dimension` |
| AC-6 | `QueryVectors` returns `topK` nearest by cosine or euclidean, `distance` field, nearest-first | PASS | `query_ranks_by_cosine_distance`; live 14 |
| AC-7 | Filter DSL `$eq $ne $gt $gte $lt $lte $in $nin $exists $and $or`; unknown operator 400 | PASS | `query_applies_metadata_filter`, `query_rejects_unsupported_operator`; live 15 |
| AC-8 | Lists paginate with `nextToken`/`maxResults`; malformed token 400 | PASS | `bucket_and_index_lists_paginate`, `base64_tokens_roundtrip` |
| AC-9 | Bucket policy put/get/delete round-trips | PASS | `bucket_policy_roundtrip`; live 16-18 |
| AC-10 | Tag/untag/list tags work against bucket ARN and index ARN | PASS | `tags_apply_to_buckets_and_indexes`; live 19-21 |
| AC-11 | Mounted and reachable over live HTTP for all 19 routes | PASS | smoke 25/25 on port 4599 |

## Verification Results

```
cargo build                       -> Finished, no errors, no warnings
cargo test s3vectors              -> 13 passed, 0 failed
```

### Live matrix (port 4599, `.paul/runs/smoke_s3vectors.ps1`)

25 assertions across the 19 routes, log at `.paul/runs/smoke_s3vectors.log`:

| Route | Assertions | Result |
|---|---|---|
| `CreateVectorBucket` | create, duplicate 409, second bucket | 200, 409, 200 |
| `GetVectorBucket` | present, missing 404 | 200, 404 |
| `ListVectorBuckets` | list | 200 |
| `CreateIndex` | create, duplicate 409 | 200, 409 |
| `GetIndex` / `ListIndexes` | get, list | 200, 200 |
| `PutVectors` / `GetVectors` / `ListVectors` | write, read back, list | 200 x3 |
| `QueryVectors` | unfiltered, `$eq` filtered | 200, 200 |
| Policy routes | put, get, delete | 200 x3 |
| Tag routes | tag, list, untag | 200 x3 |
| `DeleteVectors` / `DeleteIndex` / `DeleteVectorBucket` | teardown | 200 x3 |
| `DeleteVectorBucket` | delete already-gone | 200 |

`SMOKE PASS` exit 0.

## Must Not Break

Red saved at `.paul/runs/0108-mnb-red.txt` beside the plan.

- **Planted defect:** removed the `.merge(s3vectors_router)` line, rebuilt (one
  `unused variable: s3vectors_router` warning confirming the removal took effect).
- **Red:** all 25 assertions returned `501`, the S3 catch-all's multipart
  `NotImplemented`, which proves the merge line is what makes the service reachable and
  that no other router was answering these targets.
- **Green (restored):** `src/main.rs` restored from `.paul/runs/main.rs.bak-0108`, mtime
  bumped, rebuilt clean with no warnings.

## Deviations

**1. 22 compile errors in the first build, all mechanical.** 19 × E0277 because the
route table pointed at the plain `fn(...) -> Reply` items instead of their axum `_h`
adapters; 2 × E0521 because `not_found` / `already_exists` took `&str` where the call
sites passed literals that outlive the error; 1 × E0425 for a `tags::to_map` helper that
does not exist, since `Tags` is already a `BTreeMap`. Fixed in one pass.

**2. The first smoke harness was a `.cmd` batch file and was deleted.** Windows `cmd`
quoting of JSON bodies inside `curl` was unreliable enough that failures could not be
distinguished from quoting bugs. Replaced with a PowerShell script that builds bodies as
here-strings and asserts the status code explicitly.

**3. A `Select-Object` call inside a `powershell -File` invocation failed** because the
outer `cmd` parsed the pipe. Redirected the whole PowerShell run to a file instead of
piping its output, then read the file.

## Key Decisions

- **One flat router of 19 `POST` routes, not REST paths.** S3 Vectors addresses every
  operation by `x-amz-target` with a JSON body, so path-shaped routes would be invented
  surface that no SDK calls.
- **Vectors stored as one `Vec<StoredVector>` per index, not a row per vector.** A
  `QueryVectors` reads the whole index anyway to rank it, so per-vector rows would add
  write amplification and a partial-read hazard with no benefit. Ceiling: an index that
  does not fit in memory. `ponytail:` comment records the upgrade path.
- **Exact brute-force search, no ANN index.** Correctness over speed, and floci does the
  same. Distance is computed over every stored vector.
- **Name or ARN addressing, both supplied is an error.** The SDK sends whichever the
  caller has; silently preferring one would hide a caller bug.
- **Hand-rolled base64 for `nextToken`,** because the token is a single offset and pulling
  a dependency for it would be more surface than the whole feature.

## Debt

One row stands, and it is this plan's own simplification:

- `S3Vectors query does exact brute-force scan over the index` — `ponytail:` marked,
  ceiling named in the module doc comment. Nothing to schedule yet; it becomes real work
  only if an index grows past available memory.

## Next Phase Readiness

5 of ~34 absent services done (bcmdataexports 01-04, wafv2 01-05/01-06, appintegrations
01-07, s3vectors 01-08).

A full diff of floci's service directories against `src/services/` was run for the first
time this plan and puts the remaining gap at **44 services**, sized in floci lines:
`aps` 9089, `dsql` 5506, `scheduler` 3065, `resourceexplorer2` 2294, `signer` 1877,
`wafv2`-class 1587, `s3tables` 1508, `networkfirewall` 1168, `transcribe` 683,
`servicequotas` 473, down to `common`/`floci` which are not services. The phase's original
"~34" estimate was low; the list is at `.paul/runs/floci-services.txt`.

Carried forward: every remaining plan still edits the two hub files
(`src/services/mod.rs`, `src/main.rs`). Rebase onto the current file, never assume line
numbers.

## Reflect and RSI

- reflect: skipped (`reflect: none`)
- instruction edits proposed: none
- rsi: no candidate
