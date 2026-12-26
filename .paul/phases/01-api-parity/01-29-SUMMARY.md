---
phase: 01-api-parity
plan: 29
completed: 2026-12-24
description: "S3 Tables: table buckets, namespaces, tables, policies, maintenance, tags"
type: Summary
about: "laws"
---

# Phase 1 Plan 29: s3tables — table buckets, namespaces, tables — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/s3tables.rs` | New service: table bucket CRUD, encryption (default AES256, aws:kms validation, pinning existing tables on change), storage class, metrics, policy, maintenance; namespace CRUD; table CRUD, rename (ARN stable), metadata-location get/update with version token, table encryption/policy/maintenance; Iceberg initial metadata validation and metadataLocation generation; `/tag/{arn}` tagging for buckets and tables with strict tag validation; 7 tests |
| `src/protocol/signed_route.rs` | `/_s3tables` contested entry (`SignedFor("s3tables")`) owning `/buckets`, `/namespaces`, `/tables`, `/get-table`, `/tag` |
| `src/services/mod.rs` | `pub mod s3tables;` |
| `src/main.rs` | `S3TablesState` built from `_db`; router nested at `/_s3tables` |
| `.paul/runs/smoke_s3tables.ps1` | 155 live checks: S3 `/buckets` untouched, bucket lifecycle/encryption/storage-class/metrics/policy/maintenance, namespaces, tables, Iceberg metadata, stale version token, rename, table policy/maintenance/encryption, tags, hierarchy delete conflicts |

New table: `s3tables_buckets` (one persisted document per bucket with nested namespaces and tables).

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Hierarchy | PASS | `hierarchy_delete_conflicts`; smoke delete bucket/namespace before table → 409 `ConflictException` "The table bucket is not empty." / "The namespace is not empty."; cascade after tables deleted |
| AC-2 Rename | PASS | `rename_keeps_arn_and_old_name_is_not_found`; smoke rename → 204, get by table ARN has new name and same ARN, old name get → 404 `NotFoundException` "The table does not exist." |
| AC-3 Version token | PASS | `stale_version_token_is_refused`; smoke stale token update → 409 `ConflictException` "The supplied version token is stale.", GET still shows original metadataLocation and token |
| AC-4 Encryption | PASS | `bucket_default_encryption_change_pins_existing_tables`; smoke after bucket default becomes aws:kms existing table reports AES256 and new table reports aws:kms; delete default reverts bucket to AES256 while pinned tables keep their own |
| AC-5 S3 untouched | PASS | smoke creates a real S3 bucket named `buckets` signed `s3` and lists it (XML `ListBucketResult`) before and after creating an S3 Tables bucket named `smoke-bucket`, while `s3tables` scope lists tableBuckets JSON |

Verification: `cargo test --bin laws s3tables::` 7 passed; full `cargo test --bin laws` 358 passed, 0
failed (`.paul/runs/full29.txt`); `cargo build` zero warnings. Smoke script: 155 PASS + `ALL PASS`
(`.paul/runs/smoke29.txt`).

## Must Not Break

Check `cargo test --bin laws s3tables::tests::stale_version_token_is_refused` (sequential stale
commit refused plus 8 concurrent commits with one winner). Red (`01-29-mnb-red.txt`): in the
throwaway tree `/tmp/laws-red18`, `assert_current_token` was made always Ok — FAILED (exit 101) at
the stale update `unwrap_err` seeing Ok. Green (`01-29-mnb.txt`): 1 passed.

## Deviations

- No S3 warehouse bucket is created and no Iceberg metadata JSON is written to S3 (scope says no
  Iceberg REST catalog/Parquet; plan inference allowed recording `metadataLocation` only). Each
  table gets a virtual `warehouseLocation` `s3://<uuid>--table-s3`, and a table created with an
  Iceberg schema (format-version 2/3) records
  `{warehouse}/metadata/00000-<uuid>.metadata.json`; format 1 records none. Iceberg schema
  validation (fields, primitive types, decimal/fixed, ids, properties, format-version) is ported
  and invalid metadata is refused with "The specified metadata is not valid".
- All service operations serialize on one `Mutex` in `S3TablesState`, which satisfies the
  per-bucket turn concurrency invariant (the 8-writer test confirms exactly one winner).
- Tag key character validation uses Unicode alphabetic/numeric/whitespace plus `_.:/=+@-`; the
  counter/merge semantics and error messages follow floci's S3TablesService.
- Table and bucket storage-class/encryption configuration blobs are stored verbatim from the
  request; no deeper shape validation beyond encryption's sseAlgorithm/kmsKeyArn rules.
- `getTableByArn` and tag lookup index tables by their stored ARN (which ends in a minted UUID).
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
