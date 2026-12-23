---
phase: 01-api-parity
plan: 03
completed: 2026-12-23T03:47:00Z
duration: ~2h
description: "OAM service: sinks, links, tags at control-plane parity with floci"
type: Summary
about: "laws"
---

# Phase 1 Plan 03: OAM (CloudWatch Observability Access Manager) — Summary

## Objective

Add `oam` with the 14 operations floci implements (sink and link lifecycles, sink
policy, attached-link listing) plus tag routes, merged at the root so the AWS SDK
reaches it on the endpoint host.

## What Was Built

| File | Purpose | Lines |
|------|---------|-------|
| `src/services/oam.rs` | `OamState`, 14 handlers, tag handlers, `router`, 8 tests | ~900 |
| `src/services/backup.rs` | `list_tags` delegates OAM ARNs; root tag routes widened to catch-all | +8 / -6 |
| `src/services/mod.rs` | `pub mod oam;` | +1 |
| `src/main.rs` | Builds `oam_state`, publishes it, merges `oam_router` | +4 |

## Acceptance Criteria

| AC | Status | Evidence |
|----|--------|----------|
| AC-1 sink create + ARN-only read back | PASS | `oam.rs` test `ac1_...`; gate probe 1 returns `arn:aws:oam:...:sink/<uuid>` |
| AC-2 one sink per region, AWS-shaped conflict | PASS | `ac2_...` |
| AC-3 link against a sink, label resolution | PASS | `ac3_...` |
| AC-4 link quotas and validation | PASS | `ac4_...` |
| AC-5 update and delete a link | PASS | `ac5_...` |
| AC-6 sink policy round-trip, unparseable rejected | PASS | `ac6_...` |
| AC-7 tag routes for sinks and links, existing only | PASS | gate probe 5 returns `{"Tags":{"env":"probe"}}` for a slash-bearing ARN; backup's own vault tags still answer (probe 4) |
| AC-8 404s and pagination | PASS | `ac8_...` |

## Gates

- `cargo check --offline` — clean.
- `cargo test --offline` — 108 passed, 0 failed.
- `.paul/phases/01-api-parity/01-03-mnb.sh` — 5/5 probes PASS, `RESULT: PASS`
  (output in `01-03-mnb.txt`).

## Deviations

1. **Inline format-arg bug.** `format!("source-{account_id()}")` cannot call a function
   from an inline argument; rewritten with a positional argument.
2. **Root tag routes widened.** `GET /tags/{arn}` lives in `backup`. Axum decodes the
   path before matching, so an OAM ARN's `%2F` still split the segment and fell through
   to S3's `/{bucket}/{key}` route (404 `NoSuchBucket`). Both routers now register
   `/tags/{*arn}` and `/untag/{*arn}`; the handlers need no change because the captured
   value arrives already decoded. This is the only change to an existing service.
3. **Gate script built first.** The first script used `cargo run` inside the readiness
   window and the probes raced a cold rebuild, all reporting `000`. It now runs
   `cargo build --offline` and then `./target/debug/laws`, and fails loudly when the
   port never binds.

## Debt

- DEBT-003 closed: the probe script exists at
  `.paul/phases/01-api-parity/01-03-mnb.sh` and its `check.path` now points there.
