---
phase: 01-api-parity
plan: 32
completed: 2026-12-24
description: "Redshift Serverless A: namespaces, workgroups, snapshots, restore, credentials, tags"
type: Summary
about: "laws"
---

# Phase 1 Plan 32: redshiftserverless — core control plane — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/redshift_serverless.rs` | New JSON-target service for `RedshiftServerless.*`: namespace CRUD (managed admin password, validation, reserved words, pagination), workgroup CRUD (settings, track change to pendingTrackName, endpoint, pagination), snapshot CRUD/filtering (retention, remaining days, snapshotArn lookup, owner checks), RestoreFromSnapshot, table restore status create/get/list, GetCredentials (duration range, dbName, temporal credential), resource tagging by ARN across namespaces, workgroups and snapshots; 5 tests |
| `src/services/mod.rs` | `pub mod redshift_serverless;` |
| `src/main.rs` | `RedshiftServerlessState` built from `_db`; target-prefix dispatch arm using region from `credential_scope` |
| `.paul/runs/smoke_redshiftserverless_core.ps1` | 186 live checks: namespace/workgroup validation and lifecycle, managed password redaction, settings and pagination checks, credentials 900/899/3600/3601, tags, snapshot lifecycle/filtering/restore, table restore PENDING then SUCCEEDED, delete ordering, region isolation |

New tables: `redshift_serverless_namespaces`, `redshift_serverless_workgroups`,
`redshift_serverless_snapshots`, `redshift_serverless_table_restores`.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Namespace and workgroup | PASS | `namespace_and_workgroup_lifecycle`; smoke `DeleteNamespace` while `wg-smoke` exists → 400 `ConflictException` "The namespace ns-smoke still has a workgroup. Delete the workgroup first.", then both `GetNamespace` and `GetWorkgroup` answer AVAILABLE; after deleting the workgroup both delete with DELETING |
| AC-2 Duplicate | PASS | `namespace_and_workgroup_lifecycle`; smoke creating `wg-smoke` again → 400 `ConflictException` "The workgroup wg-smoke already exists."; a second name in the same namespace → "The namespace ns-smoke already has a workgroup." |
| AC-3 Snapshot and restore | PASS | `snapshot_restore_and_table_restore_statuses`; smoke `RestoreFromSnapshot` into `wg-smoke` returns namespace ns-smoke + snapshotName + ownerAccount; into `missing-wg` → 400 `ResourceNotFoundException` "The workgroup missing-wg was not found." |
| AC-4 Credentials | PASS | `credentials_and_tags`; smoke `GetCredentials` with durationSeconds 900 returns expiration now+900 and nextRefreshTime equal to it; 899 → 400 `ValidationException` "durationSeconds must be between 900 and 3600."; 3600 succeeds, 3601 refused, omitted defaults to 900 |
| AC-5 Secrets | PASS | `admin_password_is_never_returned`; smoke namespace created with adminUserPassword "SuperSecret123!" returns no password or adminUserPassword field from create/get/list/update/workgroup/snapshot/restore/credentials/delete; managed namespace returns adminPasswordSecretArn without password |

Verification: `cargo test --bin laws redshift_serverless::` 5 passed; full `cargo test --bin laws` 377
passed, 0 failed (`.paul/runs/full32.txt`); `cargo build` zero warnings. Smoke script: 186 PASS +
`ALL PASS` (`.paul/runs/smoke32.txt`).

## Must Not Break

Check `cargo test --bin laws redshift_serverless::tests::admin_password_is_never_returned`
(exhaustive over namespace operations plus snapshot and GetCredentials responses, both supplied and
generated passwords). Red (`01-32-mnb-red.txt`): in the throwaway tree `/tmp/laws-red18`,
`namespace_node` returned the stored namespace record directly — FAILED (exit 101) with
`leaked password in {"namespace":{"adminUserPassword":"SuperSecret123!",...`. Green
(`01-32-mnb.txt`): 1 passed.

## Deviations

- No container runtime and no snapshot dumps (CONTEXT.md metadata-only): workgroups report
  `endpoint.address` "localhost" with the configured port, GetCredentials skips the live runtime
  check and returns dbUser "IAMR:floci" with a generated password expiring in durationSeconds.
  Restore from a snapshot restores the admin password into the namespace but does not replay data.
- Managed admin passwords synthesize an `arn:aws:secretsmanager:<region>:<account>:secret:redshift-serverless/<namespaceId>-<6>` ARN and never create a Secrets Manager secret; rotation without a live workgroup cannot be exercised here.
- Table restore has no dump to inspect: source and target database names are checked against the
  namespace dbName, the rest of the names are accepted, the response shows PENDING while the stored
  status is SUCCEEDED with zero progress/total megabytes.
- Custom domains belong to 01-33, so GetCredentials with customDomainName reports domain not found.
  GetCredentials with a workgroup ARN is refused by the request-shape check on workgroupName, as
  floci's shape validation does.
- Request-shape checks port the needed constraints (required, length, pattern, enum, tags); the
  full vendored JSON-shape table is not loaded.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
