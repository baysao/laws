---
description: "laws — current position and accumulated context"
type: ProjectState
about: "laws"
---

# Project State

## Project Reference

See: .paul/PROJECT.md (updated 2026-12-22T14:29:50Z); older snapshot `.paul/handoffs/archive/STATE-full-2026-12-24.md`

**Core value:** AWS services running locally from a single Rust binary. No Docker, no Python runtime.
**Current focus:** Phase 1 API parity — 43 of 43 unified; every Phase 1 plan is done

## Current Position

Milestone: v0.1 Initial Release
Phase: 1 of TBD (API Parity with floci) — In progress
Plan: 01-43 unified; no plan left in Phase 1
Status: Phase 1 complete; reflect pass and the hub-file commit are what remain
Last activity: 2026-12-26T07:55Z — 01-43 unified (smokes for the 01-42 fixes, record corrections, DEBT-012 closed)

Progress (counts plans, not services; WAF took two plans):
- Milestone: [███████▉░░] 79%
- Phase 1: [██████████] 100% (43 of 43 plans unified)

## Loop Position

Current loop state:
```
PLAN ──▶ APPLY ──▶ UNIFY
  ✓        ✓        ✓     [01-43 unified; no plan left]
```

## Accumulated Context

### Decisions

- Rust + axum, rusqlite (bundled), Vue dashboard via static-serve: one binary, no runtime.
- Wire-compatibility with real AWS SDKs is the success bar; Phase 1 bar is control-plane parity with floci.
- New JSON services are an `else if` arm in the `x-amz-target` chain in `src/main.rs`; REST-JSON path services merge their own router; S3 path-style keys reach the dispatch fallback.
- Contested paths route by SigV4 credential scope in `src/protocol/signed_route.rs` (`SignedFor` / `UnlessSignedFor`), rewriting before routing; a direct `/_name` request not signed for that service is 400 XML `InvalidBucketName`.
- Live checks send bodies with `curl --data-binary @file`; `PersistedDashMap` read guards must be cloned out before any write.
- When a floci operation looks idempotent, read the service class before assuming it persists state.
- Build and test on the build host only, never on the dev box (owner, 2026-12-26). mutagen session `laws` mirrors the tree to `103.93.92.38:/app/laws` (excludes `target/`, `.git/`, `ui/node_modules/`); cargo runs there with `CARGO_TARGET_DIR=/app/laws-target`. Remote commands go through `sshq` (alias `103.93.92.38`), never plain `ssh`. In Git Bash prefix `MSYS_NO_PATHCONV=1` for POSIX-looking paths, and write mutagen URLs as `host:/path`.
- A must-not-break red run gets its own `CARGO_TARGET_DIR`. A red build in the shared target overwrites the test binary, and cargo then runs the defective binary against correct source without relinking (01-36 qualify).
- EMR on EKS (01-36): a job run is `COMPLETED` when `StartJobRun` returns; a finished run refuses cancel with 400 `ValidationException`.
- EventBridge v2 (01-37) writes its own CBOR envelope: tag 1 on `CreationTime` and its siblings, the namespace in `__type` and the text in `Message`, because `src/protocol/cbor.rs` was outside that plan. A `.ps1` smoke runs its body on the build host through `sshq`, never a local exe. 01-38 nests its events module inside `eventbridge_v2.rs` (so no hub line) and reads time through an injected clock.
- RDS Data (01-35): no SQL runs and no transaction state is kept. BeginTransaction issues no id, so every commit and rollback is 404. Smoke scripts must pin `$env:SystemRoot\System32\curl.exe`: with MSYS first on PATH, `curl.exe` rejects Windows paths and prints `%{http_code}` literally.
- Redshift Data (01-34): a session survives its statement when keepAlive > 0; laws has no connections, so floci's connection-null retirement rule would retire every session and kill SessionId reuse.
- Timestream for InfluxDB (01-39): names are 3 to 40 characters, so plan fixtures shorter than 3 are refused; a cluster member's update and delete are refused but its reboot is a no-op answering `REBOOTING`, as floci does.
- Aurora DSQL (01-41) is reached through the signed route under `/_dsql`; its expected policy version travels in the body on put and in the query on delete; a cluster created without the member has deletion protection.
- On the build host, cargo is at `/home/victortran/.cargo/bin` and is not on the sshq shell's `PATH`; there is no `rg` there, only `grep`.

### Deferred Issues

- Deepening `src/services/macie.rs` and `src/services/inspector.rs` to floci's depth — later phase.
- **DEBT-001** tagging facade cannot enumerate other services' live resources; tag-query groups see only facade ARNs.
- **DEBT-002** BCM Data Exports writes no S3 report object.
- **DEBT-006** WAF rule statements stored verbatim; no WCU accounting.
- **DEBT-007** Transcribe persists jobs/vocabularies where floci keeps them in memory.
- **DEBT-009** Signer jobs always end Failed.
- **DEBT-010** Signer job S3 source/destination not validated against S3 state.
- **DEBT-011** BCM Pricing Calculator usage prices from the shared mock pricing product.
- **DEBT-013** Payment Cryptography data plane (01-24).
- **DEBT-014** EventBridge v2 delivers nothing (01-38 stores subscribers, sources and events; still nothing is sent).
- **DEBT-015** no SQL engine behind Redshift Data and RDS Data APIs (01-34, 01-35).
- **DEBT-016** ssooidc IAM grants need ssoadmin state (01-18).
- **DEBT-019** `Cargo.toml` declares an unused `tempfile` dependency, so `cargo build` reports one warning.
- **DEBT-021** kept EventBridge v2 policy has sorted keys, not statement order; tag-map violation wording approximate (01-37).
- **DEBT-029** Timestream for InfluxDB mints the READONLY auth-parameters secret ARN but creates no secret (01-39).
- **DEBT-033, 034, 035** DSQL policy checks are simpler than floci's IAM evaluator (01-41); `SendSSHPublicKey` refuses the stock OpenSSH key form (01-43); 20 older smoke scripts still start a local exe (01-43).

### Blockers/Concerns

- Phase 1 is complete: 43 of 43 plans unified. Open parity gaps from the last three plans are DEBT-032 to DEBT-035.
- Eight plans of hub-file work are stacked uncommitted (`src/main.rs`; `src/services/mod.rs`; `src/protocol/signed_route.rs` is still untracked). The debt store holds 30 waiting rows, over its 12-row budget: 01-41 and 01-43 added four (DEBT-032 to DEBT-035).
- No `tests/` directory; per-service tests are inline `#[cfg(test)]` modules and bypass the `x-amz-target` routing arm (live smoke scripts cover that).
- `/tags/{arn}` is split: backup owns GET/POST, oam owns PUT/DELETE; signer, s3vectors and appintegrations hook through them. A shared root tag router is still the real fix.
- Sibling plans share hub files (`src/services/mod.rs`, `src/main.rs`); re-read both before editing.

## Session Continuity

Last session: 2026-12-26T08:15Z
Stopped at: hungry run ended with Phase 1 at 43 of 43; stacked src/ work in 28c7230, records pushed
Next action: everything is committed and pushed; Phase 1 is closed at 43 of 43. 22 waiting debt rows remain for later; DEBT-035 (20 local-exe smokes) and DEBT-034 (SendSSHPublicKey refuses stock OpenSSH keys) are the practical ones
Resume file: .paul/phases/01-api-parity/01-43-SUMMARY.md
Resume context:
- 01-43: five host-run smokes pass (110/36/29/30/36), mnb red 1 / green 0, DEBT-012 done, DEBT-034 and DEBT-035 opened
- DEBT-027 still live: buses smoke fails its ListSubscribers probe since 01-38

---
*STATE.md — Updated after every significant action*
