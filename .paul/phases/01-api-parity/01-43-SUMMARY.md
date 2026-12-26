---
phase: 01-api-parity
plan: 43
completed: 2026-12-26
description: "The 01-42 fixes proven live by five host-run smoke scripts; dated corrections in the 01-10, 01-15 and 01-16 summaries and two debt notes; DEBT-012 closed"
type: Summary
about: "laws"
---

# Phase 1 Plan 43: smoke scripts and record corrections for 01-42 — Summary

## What Was Built

| File | Purpose |
|---|---|
| `.paul/runs/smoke_parity_fixes.ps1` | New live smoke for AC-1..AC-6 of 01-42: 110 checks |
| `.paul/runs/smoke_signer.ps1` | Converted to the host-run shape; sends the SigV4 header signed for `signer`: 36 checks |
| `.paul/runs/smoke_controlcatalog.ps1` | Converted; sends the header signed for `controlcatalog`: 29 checks |
| `.paul/runs/smoke_s3vectors.ps1` | Converted; tags through `/tags/{arn}` instead of the invented `/TagResource` routes: 30 checks |
| `.paul/runs/smoke_resourcegroups.ps1` | Plan 01-17's script, converted so it can still be run: 36 checks |
| `01-10-SUMMARY.md`, `01-15-SUMMARY.md`, `01-16-SUMMARY.md` | A dated "Correction (01-42)" note beside each wrong claim; original text kept |
| `.paul/DEBT.toml` | DEBT-009 and DEBT-012 notes corrected; DEBT-012 done; DEBT-034 and DEBT-035 opened |

All five scripts use the shape of `smoke_dsql.ps1`: the `.ps1` writes a Python body, runs it on the build host through `sshq`, and the body starts the server on a free port, sends bodies as files with `curl --data-binary @file`, and stops only the process it started. The old four started `target\debug\laws.exe` on the dev box, which the build-host rule now forbids. The signature is not verified; the credential scope of the `Authorization` header names the service.

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-7 Records match the code | PASS | No summary claims an S3 fallback or that `StartInstances` reached `running` without a dated correction beside it. `debt.py --run-checks`: `OK done DEBT-012` |
| AC-8 The four smoke scripts pass live | PASS | `smoke_parity_fixes.ps1` 110 PASS 0 FAIL, `smoke_signer.ps1` 36, `smoke_controlcatalog.ps1` 29, `smoke_s3vectors.ps1` 30, all 0 FAIL. 01-17's `smoke_resourcegroups.ps1` 36 PASS 0 FAIL |

AC-1..AC-6 of 01-42, each asserted on exact status, code and message in `smoke_parity_fixes.ps1`:
- AC-1: the nine S3 buckets are created signed for `s3` and listed; unsigned `PUT /token` is 200.
- AC-2: Signer and Control Catalog answer signed for their own scope, OIDC answers unsigned; `/_signer/signing-jobs` unsigned or signed for `s3`, and direct `/_sso-oidc/...`, are 400 XML `InvalidBucketName`.
- AC-3: event and data integration CRUD at the root paths; a deleted one is 404 `ResourceNotFoundException` "Event integration {name} does not exist." and "Data integration {id} does not exist.".
- AC-4: tags on `/tags/{arn}` for a vector bucket, a vector index and an event integration; an unknown S3 Vectors ARN is 404 `NotFoundException`; Backup, OAM and Signer ARNs as before.
- AC-5: `running`, `stopped`, `running`, `terminated`; starting again is 400 `IncorrectInstanceState` "The instance '{id}' is not in a state from which it can be started.".
- AC-6: 200 `Success` true, then 400 `EC2InstanceStateInvalidException` "Instance {id} is not in a valid state for this operation: stopped". Proven for one key encoding only: see Deviations.

## Verification

All of it ran on the build host `103.93.92.38`, through `sshq`. Nothing was built or run on the dev box. The counts are the orchestrator's own re-run after the worker returned; they match its report. `pgrep` showed no `laws` server afterwards.

- Smoke bodies are raw JSON bytes; every ARN and id is read from a create response (the S3 Vectors bucket ARN was hard-coded before).
- `debt.py --run-checks`: 0 overdue, 30 waiting, 5 done. DEBT-012's check (`fn launch_reaches_running` in `src/services/ec2.rs`) passes and AC-5 proves it live.

## Must Not Break

**Pass**, sampled: one script, inspected for the process it stops.

- Sentence: if a smoke script talks to a server it did not start, or leaves one running, live checks report on the wrong process and the result means nothing.
- Check (`.paul/runs/_mnb_check_0143.sh`, removed after the run): the script binds a free port (`port = s.getsockname()[1]`), stops its own server (`server.terminate()`), never kills every `laws` process, and names no fixed port.
- Red (`01-43-mnb-red.txt`): a copy of the script in `/tmp` with the free-port bind replaced by `port = 45999` and the stop replaced by `pkill -f laws-target/debug/laws`. `free_port=0 kill_every=1`, `CHECK FAIL`, exit 1. The copy was inspected, not run, and is removed.
- Green (`01-43-mnb.txt`): `free_port=1 own_stop=2 kill_every=0 fixed_port=0`, `CHECK PASS`, exit 0, before and after the red run.
- Waiver: `.paul/runs/smoke_*.ps1` edits, covered by running the scripts live. Logged in DECISIONS.md.

## Schedule

One worker converted the four scripts and wrote the new one (Task 1); the orchestrator wrote the record corrections (Task 2) in parallel, then re-ran the five scripts, the must-not-break runs and the close-out. No wave had more than one unit.

## Decisions and Deviations

- **One script more than the plan lists.** `smoke_resourcegroups.ps1` (01-17) was in the same local-exe style and the plan requires it to keep passing, so it was converted too.
- **AC-6 is proven for the encoding the server accepts, not for a stock `ssh-keygen` line.** `positive_odd_big` at `src/services/ec2instanceconnect.rs:376` rejects a modulus whose first byte has the top bit set. An OpenSSH `ssh-rsa` blob carries the modulus without a sign byte, so about half of real 2048-bit keys get 400 `InvalidArgsException` "Malformed SSH public key.". The smoke sends the key with a leading zero byte. `src/` is out of bounds here, so the parser is DEBT-034.
- **Twenty older smoke scripts still start a local exe** (`grep -l Start-Process .paul/runs/smoke_*.ps1` counts 20 of 30). They cannot be run on the dev box any more. The plan's scope limit rules out converting them here: DEBT-035.
- `/_signer/...` and `/_controlcatalog/...` signed for their own service are served (200), per `decide()` in `src/protocol/signed_route.rs`; the smoke asserts the 400 only for unsigned and `s3`-signed requests.
- Unsigned `POST /TagResource` and `POST /ListTagsForResource` are now 501 `NotImplemented`, S3's answer to an unknown POST on a bucket path.

## Deferred

- DEBT-034: `SendSSHPublicKey` refuses the stock OpenSSH key form.
- DEBT-035: 20 older smoke scripts still start a local exe.
- DEBT-009 stays open; only its note was corrected, as the plan says.

## Skill Audit

pstack: disabled in config; no plan skills to load. Reflect and rsi: none (`preferences.reflect: none`). No UI, front-end or data-screen task.

## Next

Phase 1 is 43 of 43 unified after this plan. What is left in the phase is not a plan: 30 waiting debt rows, eight plans of hub lines still uncommitted (DEBT-030, 031, 032 and the stacked rows). No reflect pass: `preferences.reflect` is `none`.
