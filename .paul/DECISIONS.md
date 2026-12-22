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
