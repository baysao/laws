---
phase: 01-api-parity
plan: 24
completed: 2026-12-24
description: "Payment Cryptography control plane (metadata only)"
type: Summary
about: "laws"
---

# Phase 1 Plan 24: payment_cryptography — control plane (metadata only) — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/payment_cryptography.rs` | New service: the 32 `PaymentCryptographyControlPlane.` operations as metadata (keys, aliases, tags, resource policies, replication, MPA teams) plus validated material-refusals; request shape validation; 6 new tests |
| `src/services/mod.rs` | `pub mod payment_cryptography;` |
| `src/main.rs` | `dispatch_handler` arm for `PaymentCryptographyControlPlane` with the SigV4 scope's region; state in `DispatchState` |
| `.paul/runs/smoke_paymentcryptography.ps1` | 49 live checks: key lifecycle, rules, aliases, tags, policy, replication, MPA, material refusals, unknown action |

New tables: `payment_cryptography_keys`, `payment_cryptography_aliases`,
`payment_cryptography_settings`, `payment_cryptography_mpa_teams`.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 key lifecycle | PASS | `payment_cryptography::tests::key_lifecycle_delete_restore_stop_start`; smoke delete → `DELETE_PENDING`/disabled, restore → `CREATE_COMPLETE`/disabled, start → enabled, stop → disabled |
| AC-2 key rules | PASS | `payment_cryptography::tests::key_rules_refuse_bad_algorithm_and_class`; smoke unsupported `AES_512` → 400 `ValidationException` naming `KeyAttributes.KeyAlgorithm`, `AES_256` + `PUBLIC_KEY` → 400 naming the algorithm |
| AC-3 aliases | PASS | `payment_cryptography::tests::alias_lifecycle_and_conflict`; smoke duplicate alias → 400 `ConflictException` "Alias alias/smoke already exists", repoint, delete |
| AC-4 pending deletion | PASS | `payment_cryptography::tests::key_lifecycle_delete_restore_stop_start`; smoke `StartKeyUsage` on a pending-deletion key → 400 `ConflictException` and GetKey still `DELETE_PENDING`/disabled |
| AC-5 no invented material | PASS | `payment_cryptography::tests::material_operations_never_return_bytes`; smoke ExportKey / ImportKey / GetPublicKeyCertificate / GetParametersForImport / GetParametersForExport / GetCertificateSigningRequest → 400 `ValidationException` "this emulator holds no key material", no key block or certificate |

Verification: `cargo test --bin laws payment_cryptography::` 6 passed; full `cargo test --bin laws`
312 passed, 0 failed (`.paul/runs/full24.txt`); `cargo build` zero warnings. Smoke script: 49 PASS
+ `ALL PASS`.

## Must Not Break

Check `cargo test --bin laws payment_cryptography::tests::material_operations_never_return_bytes`
(every material-needing operation refused with ValidationException and no bytes returned). Red
(`01-24-mnb-red.txt`): made `ExportKey` answer `Ok({"WrappedKey":{"KeyMaterial":"",
"WrappedKeyMaterialFormat":"TR31_KEY_BLOCK"}})` in the throwaway tree `/tmp/laws-red18` —
FAILED at the ExportKey refusal on `expect_err` seeing `Ok`, exit 101. Green (`01-24-mnb.txt`):
1 passed.

## Deviations

- Key check values are always `000000` (plan fact: floci computes real CMAC/ANSI X9.24 values);
  the check value algorithm field follows the algorithm (`CMAC` / `ANSI_X9_24` / `HMAC`).
- No key material is generated or stored (DEBT-013). ExportKey, ImportKey,
  GetPublicKeyCertificate, GetParametersForImport/Export and GetCertificateSigningRequest validate
  inputs in floci's order (shape, union form, key lookup/enabled/exportable/check value,
  material type/algorithm, CSR key class) and then answer a `ValidationException` that says this
  emulator holds no key material.
- Request shape validation ports floci's required/enum/bounds/pattern rules with its exact
  `Invalid parameter at '...' failed to satisfy constraint: '...'` wording; material union members
  are checked for their required members only.
- Known-region checks for replication use the region pattern (no partitions catalog in laws).
- MPA team ARNs are pattern-validated only; laws has no MPA service to check them against.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
