---
phase: 01-api-parity
plan: 09
completed: 2026-12-23T11:49:00Z
duration: ~1h (already-built service verified, live smoke, red/green proof)
description: "Amazon Transcribe control-plane parity: 11 JSON 1.1 operations verified end to end"
type: Summary
about: "laws"
---

# Phase 1 Plan 09: Amazon Transcribe — Summary

## Objective

Bring `transcribe` to floci parity: 11 JSON 1.1 control-plane operations behind
`X-Amz-Target: Transcribe.<Action>`, no audio work.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/transcribe.rs` | Two `PersistedDashMap` stores, 11 operations, tag validation, 13 unit tests | 838 |
| `src/services/mod.rs` | `pub mod transcribe;` (line 184) | +1 |
| `src/main.rs` | field `:66`, init `:409`, dispatch arm `:726-727` | +4 |

Operations: `StartTranscriptionJob`, `GetTranscriptionJob`, `ListTranscriptionJobs`,
`DeleteTranscriptionJob`, `CreateVocabulary`, `GetVocabulary`, `ListVocabularies`,
`DeleteVocabulary`, `TagResource`, `UntagResource`, `ListTagsForResource`.

The file already existed on disk at plan start. Steps 1-3 were an audit plus a build
check, not new code; the work this plan actually did was verifying behavior against the
acceptance criteria (unit tests, live smoke) and proving the wire-up with a red/green
defect.

Stores: `jobs` and `vocabularies`, both `PersistedDashMap`, keys `<region>/<name>`.

## Acceptance Criteria Results

| AC | Description | Status | Evidence |
|---|---|---|---|
| 1 | `cargo build` clean, zero new warnings | PASS | `Finished dev profile` after restore, no warnings |
| 2 | Registered in `src/services/mod.rs` | PASS | `pub mod transcribe;` line 184 |
| 3 | `TranscribeState` wired: field, init, dispatch branch | PASS | `src/main.rs` :66, :409, :726 |
| 4 | All 11 actions return 200 with documented shape | PASS | smoke 28/28; 13 unit tests |
| 5 | Unknown `Transcribe.<X>` -> 400 `UnknownOperationException` | PASS | smoke assertion 28 (`NoSuchOperation 400`) |
| 6 | `StartTranscriptionJob` missing name -> 400 | PASS | `missing_media_uri_is_rejected`; smoke 2 |
| 7 | Duplicate job name -> 400 `ConflictException` | PASS | `duplicate_job_name_conflicts` |
| 8 | `GetTranscriptionJob` missing -> 400 `NotFoundException` | PASS | smoke 6 |
| 9 | `DeleteTranscriptionJob` missing -> 400 `BadRequestException` | PASS | smoke 26 |
| 10 | `ListTranscriptionJobs` paginates, no overlap | PASS | `pagination_walks_without_overlap`, `last_page_has_no_token`; smoke 7-9 |
| 11 | `ListVocabularies` `NameContains` filter | PASS | `name_contains_filters_and_sorts`; smoke 15-16 |
| 12 | Tag round trip tag/list/untag | PASS | `tag_round_trip_on_job`; smoke 17-23 |
| 13 | `aws:` tag key -> 400 | PASS | `reserved_tag_prefix_is_rejected`; smoke 19 |
| 14 | `ListTagsForResource` unknown ARN -> 400 `NotFoundException` | PASS | `unknown_arn_is_not_found`; smoke 22 |
| 15 | Unit tests: filter, pagination, tag merge, validation, defaults, duplicate | PASS | 13 tests, `cargo test transcribe` green |
| 16 | Live smoke 25 assertions across all routes | PASS | 28 assertions in `.paul/runs/smoke_transcribe.ps1`, `SMOKE PASS` |

## Verification Results

```
cargo build           -> Finished, no errors, no warnings
cargo test transcribe -> 13 passed, 0 failed
smoke_transcribe.ps1  -> 28 PASS, SMOKE PASS
```

### Live matrix (port 4601)

Logs at `.paul/runs/01-09-mnb-green.txt`:

| Route | Assertions | Result |
|---|---|---|
| `StartTranscriptionJob` | create, missing name 400, second create, duplicate name 400 | 200, 400, 200, 400 |
| `GetTranscriptionJob` | present, missing 400 | 200, 400 |
| `ListTranscriptionJobs` | list, page with token, filtered | 200 x3 |
| `CreateVocabulary` | create, invalid 400, second | 200, 400, 200 |
| `GetVocabulary` | present, missing 400 | 200, 400 |
| `ListVocabularies` | list, filtered | 200, 200 |
| `TagResource` / `ListTagsForResource` / `UntagResource` | tag, list, invalid key 400, re-tag, list, unknown ARN 400, untag | 200, 200, 400, 200, 200, 400, 200 |
| `DeleteTranscriptionJob` / `DeleteVocabulary` | delete, delete missing 400 | 200, 200, 400, 400 |
| Unknown operation | `Transcribe.NoSuchOperation` | 400 |

## Must Not Break

- **Planted defect:** removed the `target.starts_with("Transcribe.")` dispatch arm
  (`src/main.rs:726-727`), backed up first to `.paul/runs/01-09-main.rs.bak`
  (SHA256 `660a9c7bba2e386bab97d01ad49100ac0aa4900cb865f4bccc950e7030fd1316`).
- **Red:** every assertion 404, 28 failures, `SMOKE FAIL 28`. Log
  `.paul/runs/01-09-mnb-red.txt`.
- **Green (restored):** main.rs restored from backup, hash matched, mtime bumped so cargo
  would actually recompile, rebuilt, 28 PASS, `SMOKE PASS`. Log
  `.paul/runs/01-09-mnb-green.txt`.

Two deviations from the plan's expected red: the fall-through is `404 Unknown service or
action`, not 501 (that 501 belongs to the S3 catch-all in the router; the dispatch chain
in `main.rs` falls out to a 404), and the script has 28 assertions, not 25.

Also note the restore trap: `copy /y` preserved the backup's older mtime, so the first
`cargo build` reported "Finished in 0.85s" without recompiling and would have left the
defect binary in place. Bumping the mtime forced the rebuild. Never treat a fast cargo
finish after a restore as proof of a green build.

## Deviations

**1. The service pre-existed this plan.** `src/services/transcribe.rs` was already on
disk and wired when the plan started. Steps 1-3 became audit and verification, and the
real added value was the live proof and the red/green wire-up check.

**2. Persistence differs from floci.** floci keeps Transcribe jobs and vocabularies in
memory only; laws persists both in `PersistedDashMap`. Invisible to the API surface,
recorded as DEBT-007.

## Key Decisions

- **Keep and extend the existing `transcribe.rs`.** Rewriting a working service to
  satisfy a plan's "write the file" wording would have been churn.
- **Red/green proof in place with a hash-verified backup.** The backup hash was checked
  before the edit and after the restore, so the tree cannot have drifted.
- **Debt row instead of changing persistence.** Matching floci here would mean dropping
  persistence for one service, which contradicts the repo idiom; the API is the same
  either way.

## Debt

Two rows added (creation check verified red for both):

- `DEBT-007` — Transcribe persists jobs/vocabularies where floci keeps them in memory.
  Check: `text_absent` on `use crate::persistence::PersistedDashMap;` in
  `src/services/transcribe.rs`; red today, green when persistence is aligned.
- `DEBT-008` — Commit the 01-09 work: source, smoke script, red/green logs, PLAN and
  SUMMARY. Trigger `event:first-commit`, check red today, owner action.

## Next Phase Readiness

9 services now at parity (bcmdataexports, wafv2, appintegrations, s3vectors, transcribe
and the earlier foundation plans). Remaining gap from `.paul/runs/floci-services.txt` is
unchanged for the big ones: `aps`, `dsql`, `scheduler`, `resourceexplorer2`, `signer`,
`s3tables`, `networkfirewall`, `servicequotas`.

Carried forward: every remaining plan still edits the two hub files
(`src/services/mod.rs`, `src/main.rs`). Rebase onto the current file, never assume line
numbers.

## Reflect and RSI

- reflect: skipped (`reflect: none`)
- learnings: off (`learnings: false`)
- instruction edits proposed: none
- rsi: no candidate

## Uncommitted

UNIFIED ≠ landed. `src/main.rs`, `src/services/mod.rs`, `.paul/*` and the 01-08/01-09
artifacts are not committed (`auto_commit: false`). Tracked as DEBT-008.
