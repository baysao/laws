# Decisions

<!-- One entry per decision, newest last. Never edit a decided entry: supersede it
with a new entry that names the old id. -->

## D-001: Rust + axum for the server
- **Date:** 2026-12-22  **Plan:** init  **Status:** decided
- **Decision:** Build the emulator on Rust with axum 0.8 and tokio.
- **Why:** Produces one static binary with no runtime to install, which is the product's
  core promise. axum's routing and extractors fit per-service request dispatch. Rejected:
  Go (easier concurrency but no equally clean single-binary story with the XML/JSON mix),
  Node (violates the no-runtime constraint).

## D-002: rusqlite with the bundled feature for persistence
- **Date:** 2026-12-22  **Plan:** init  **Status:** decided
- **Decision:** Persist state in SQLite through rusqlite built with `bundled`.
- **Why:** No external database process and no system libsqlite dependency, so state
  survives restarts without breaking single-binary distribution.

## D-003: Dashboard embedded in the binary
- **Date:** 2026-12-22  **Plan:** init  **Status:** decided
- **Decision:** Serve the Vue dashboard through `static-serve` from assets compiled into
  the binary; `build.rs` rebuilds from `ui/src` only inside a git checkout, and a prebuilt
  `ui/dist` is committed for non-git builds.
- **Why:** Keeps the deliverable a single artifact. Condition the rebuild on a git checkout
  so a source tarball build does not fail for lack of Node.

- **Date:** 2026-12-26  **Plan:** 01-35  **Status:** decided
- **Decision:** RDS Data issues no transaction id: with no engine, BeginTransaction answers 500, so every
  commit and rollback is 404 `TransactionNotFoundException`. Smoke scripts pin the native curl
  (`$env:SystemRoot\System32\curl.exe`) instead of `curl.exe`.
- **Why:** A returned id that never opened a transaction would make a rollback report success for work
  that was never begun. On PATH with MSYS first, `curl.exe` is an MSYS build that rejects Windows paths
  and prints `%{http_code}` literally, so a smoke run fails before it reaches the service.

- **Date:** 2026-12-26  **Plan:** 01-36  **Status:** decided
- **Decision:** Build and test laws on the build host only, never on the dev box. A must-not-break red run uses its
  own `CARGO_TARGET_DIR`.
- **Why:** The owner moved the build off the dev box (mutagen session `laws` to `103.93.92.38:/app/laws`, cargo with
  `CARGO_TARGET_DIR=/app/laws-target`, remote commands through `sshq`). A red build in the shared target directory
  overwrote the test binary; cargo then ran the defective binary against correct source without relinking, and the
  01-36 qualify round reported a must-not-break failure that was not in the code.

- **Date:** 2026-12-26  **Plan:** 01-36  **Status:** decided
- **Decision:** An EMR on EKS job run is `COMPLETED` when `StartJobRun` returns (immediate mode, no engine), and a
  run in a finished state refuses cancel with 400 `ValidationException`.
- **Why:** pipelines poll job runs. A finished run that can change state again breaks every poller waiting on it.


- **Date:** 2026-12-26  **Plan:** 01-37  **Status:** decided
- **Decision:** Waiver for `src/services/mod.rs` in 01-37: module declaration only.
- **Why:** measured. The file gained one line, `pub mod eventbridge_v2;`, and nothing else. A declaration has no behaviour to check.

- **Date:** 2026-12-26  **Plan:** 01-37  **Status:** decided
- **Decision:** Waiver for `src/main.rs` in 01-37: wiring only, covered by the live smoke script.
- **Why:** measured. The file gained the router's construction and one `.merge(eventbridge_v2_router)`. The smoke script goes through that router on a running server, so the wiring is checked where it is used.

- **Date:** 2026-12-26  **Plan:** 01-37  **Status:** decided
- **Decision:** EventBridge v2 writes its own CBOR response envelope: timestamp members get tag 1 by name, and modeled errors carry the namespace in `__type` with the text in `Message`.
- **Why:** The shared CBOR helpers tag only members ending in `Timestamp` and write errors as `message` under a bare code. This service's timestamps are `CreationTime` and its siblings, and its SDK rejects the generic envelope. `src/protocol/cbor.rs` was outside the plan's files, so the service encodes its own answers. A second service needing the same envelope should move the logic into the protocol module.

- **Date:** 2026-12-26  **Plan:** 01-37  **Status:** decided
- **Decision:** A PowerShell smoke script runs its smoke on the build host through `sshq`, not a local `laws.exe`.
- **Why:** The older `.ps1` smoke scripts start `target\debug\laws.exe` on the dev box, which no longer exists now that builds happen on the build host only. The script writes its smoke body into `.paul/runs/` (mirrored by mutagen), runs it on the host against a free port, and removes it afterwards.

- **Date:** 2026-12-26  **Plan:** 01-38  **Status:** decided
- **Decision:** Waiver for `src/services/mod.rs` in 01-38: not touched. The events module is declared inside `src/services/eventbridge_v2.rs` with a `#[path]` attribute.
- **Why:** measured. The hub file gained no line. A child module reads the parent's private helpers (the error encoder, the ARN lookups, the tag rules) without any of them being made `pub(crate)`. The plan named the file for a declaration; nesting it is the smaller change.

- **Date:** 2026-12-26  **Plan:** 01-38  **Status:** decided
- **Decision:** Waiver for `src/main.rs` in 01-38: wiring only, one argument, covered by the live smoke script.
- **Why:** measured. `EventBridgeV2State::new` gained a third argument, `dispatch_state.sm.clone()`, so a webhook event source's credential lives in the same Secrets Manager state the `secretsmanager` router reads. The smoke script reads the credential back through that router on a running server, so the wiring is checked where it is used.

- **Date:** 2026-12-26  **Plan:** 01-38  **Status:** decided
- **Decision:** A subscriber's, an event source's and an event's state is stored as requested; nothing is delivered to a target.
- **Why:** floci's delivery engine is 1,298 lines with retries, ordering and many target types, and DEBT-014 already holds it. Publishers can be tested against real validation, retention and deduplication without it.

- **Date:** 2026-12-26  **Plan:** 01-39  **Status:** decided
- **Decision:** Waivers for `src/services/mod.rs` (module declaration only) and `src/main.rs` (one `DispatchState` field, one constructor line, one `else if` arm on the `AmazonTimestreamInfluxDB.` prefix) in 01-39.
- **Why:** measured. The smoke script starts the server on the build host and reaches all 24 operations through the real router, so the wiring is checked where it is used.

- **Date:** 2026-12-26  **Plan:** 01-39  **Status:** decided
- **Decision:** AC-2's duplicate instance is named `i1-instance`, and a cluster member's reboot is accepted as a no-op.
- **Why:** the parity source wins over the plan. `TimestreamInfluxDbValidation.java` refuses names shorter than 3 characters ("name must have length between 3 and 40."), so `i1` cannot be created; floci refuses update and delete on a member but answers a reboot with `REBOOTING`.

- **Date:** 2026-12-26  **Plan:** 01-40  **Status:** decided
- **Decision:** Waivers for `src/services/mod.rs` (module declaration only) and `src/main.rs` (one `DispatchState` field, one constructor line, one `else if` arm on the `KinesisAnalytics_20180523.` prefix) in 01-40.
- **Why:** measured. The smoke script starts the server on the build host and reaches all 15 operations through the real router, so the wiring is checked where it is used.

- **Date:** 2026-12-26  **Plan:** 01-40  **Status:** decided
- **Decision:** `CreateApplicationPresignedUrl` always answers `ResourceInUseException`, and Kinesis Analytics keeps its own name-cursor pagination and a tag table that preserves a missing `Value`.
- **Why:** the parity source wins. `KinesisAnalyticsV2Service.java` returns the application's REST endpoint, which is null in mock mode, and pages by the last name of the page; the shared offset token and `crate::protocol::tags` would change both answers.

- **Date:** 2026-12-26  **Plan:** 01-41  **Status:** decided
- **Decision:** Waivers for `src/services/mod.rs` (module declaration only) and `src/main.rs` (one `DispatchState` field, one constructor line, one router line, one `.nest("/_dsql", ...)`) in 01-41.
- **Why:** measured. The smoke script starts the server on the build host and reaches every operation through the real router and the signed route, so the wiring is checked where it is used.

- **Date:** 2026-12-26  **Plan:** 01-41  **Status:** decided
- **Decision:** DSQL raises its errors through a local `Fault` type instead of `LawsError::Service`.
- **Why:** the parity source wins over the plan's wording. DSQL answers carry members the shared error has no place for (`reason`, `resourceId`, `resourceType`, `fieldList`); the `__type` and `message` members and the status codes are the same on the wire.

- **Date:** 2026-12-26  **Plan:** 01-43  **Status:** decided
- **Decision:** Waiver for the `.paul/runs/smoke_*.ps1` edits in 01-43; and the five scripts were converted from a local exe to the host-run shape, one more than the plan lists.
- **Why:** the scripts are their own proof: all five were run live on the build host. `smoke_resourcegroups.ps1` (plan 01-17) had to change too, because a local exe can no longer be started on the dev box and the plan requires that script to keep passing.

- **Date:** 2026-12-26  **Plan:** 01-43  **Status:** decided
- **Decision:** AC-6 is accepted for the key encoding the server takes (modulus and exponent with a leading zero byte), and the refusal of the stock OpenSSH form is recorded as DEBT-034.
- **Why:** `src/` is out of bounds for this plan (the code fixes are 01-42). An `ssh-keygen` line is refused by `positive_odd_big` at `src/services/ec2instanceconnect.rs:376`; fixing it is a code change with its own test.
