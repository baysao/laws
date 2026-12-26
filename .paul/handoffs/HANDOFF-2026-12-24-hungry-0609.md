# HANDOFF — hungry run 0609 (2026-12-24), refreshed 2026-12-26 pass 8

## Current state — 2026-12-26T03:55Z, after unify 01-37

- Unified (38 of 43): 01-01..01-37, 01-42. Not applied: 01-38..01-41, 01-43 (all planned, deps met).
- `.paul/HUNGRY.md` pass 8 · `.paul/hungry-log.jsonl` · claim `apply-01-38` held.
- `.paul/STATE.md` Next action = APPLY 01-38; resume file `.paul/phases/01-api-parity/01-38-PLAN.md`.
- Gates last seen (build host): full `cargo test` 423 passed (`.paul/runs/eventbridgev2-full-01-37.txt`); 01-37 smoke 26 PASS.

## Next

01-38 (eventbridgev2 B) -> 01-39 -> 01-40 -> 01-41 -> 01-43 -> close phase 1 -> ship (ask tier).

## Build-host rules (owner, 2026-12-26)

- Never build or test on the dev box. mutagen session `laws` mirrors the tree to `103.93.92.38:/app/laws` (no `.git`, no `target/`); allow ~8 s after an edit.
- Remote command: `export MSYS_NO_PATHCONV=1; sshq --timeout 590s 103.93.92.38 'export PATH=$HOME/.cargo/bin:$PATH; cd /app/laws && CARGO_TARGET_DIR=/app/laws-target cargo test <filter>'`. Default sshq timeout is 30 s; `--timeout` is the fix, not nohup.
- Red run: `rsync -a --exclude .git --exclude .paul/runs /app/laws/ /app/laws-red-src/`, plant there, `CARGO_TARGET_DIR=/app/laws-target-red`, then `rm -rf /app/laws-red-src`. Never in the working tree or the shared target.
- Smoke: `.ps1` runs its body on the host through sshq; model is `.paul/runs/smoke_eventbridgev2_buses.ps1`.

## Gotchas learned in 01-37

- `serde_json` here is BTreeMap (no preserve_order): keys serialise sorted.
- Tests: `axum::body::to_bytes` needs a runtime; the 01-37 test helper builds a `new_current_thread` runtime per call and tests are plain `#[test]`.
- `rand` 0.10: `use rand::RngExt;` for `random_range`.
- Python heredoc edits: write the file only after every `assert a in s` passes; a non-raw Python string turns `\xc1` into a real character.
- EventBridge v2 writes its own CBOR envelope (tag 1 on `CreationTime` and siblings; namespace in `__type`, text in `Message`); helpers are in `src/services/eventbridge_v2.rs`.
- `src/main.rs` and `src/services/mod.rs` are CRLF with other plans' uncommitted edits: re-read before editing, add lines only.

## Uncommitted files

- `auto_commit: false`. Four plans of hub-file work stacked uncommitted (DEBT-017, 018, 020, 022). Push and deploy are ask tier (no standing go).

## Open questions

- none

## Update log

- pass 7 03:50Z: unify-01-37 (38 of 43); mnb re-run ok.
- pass 8 03:55Z: apply-01-38 claimed, handed to a fresh worker.
- pass 8 04:58Z: apply-01-38 applied + unified and re-verified (39 of 43); DEBT-027 confirmed live: buses smoke re-run fails its ListSubscribers probe.
