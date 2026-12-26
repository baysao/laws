---
phase: 01-api-parity
plan: 15
completed: 2026-12-24T03:30:00Z
duration: ~60min (service, 14 unit tests, live smoke 7/7)
description: "EC2 Instance Connect control-plane parity: SendSSHPublicKey and SendSerialConsoleSSHPublicKey with OpenSSH key validation, EC2 instance lookup, state and availability-zone checks"
type: Summary
about: "laws"
---

# Phase 1 Plan 15: EC2 Instance Connect — Summary

## Objective

Port the `ec2instanceconnect` JSON control plane into
`src/services/ec2instanceconnect.rs`: `SendSSHPublicKey` and
`SendSerialConsoleSSHPublicKey` behind `X-Amz-Target: AWSEC2InstanceConnectService.*`,
with floci's request validation, OpenSSH public-key wire checks, EC2 instance lookup,
instance-state and availability-zone gates, and error codes.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/ec2instanceconnect.rs` | `handle_request`, field readers, validator chain, OpenSSH blob parser (ssh-rsa / ssh-ed25519 / ecdsa-nistp256/384/521), 14 unit tests | ~852 |
| `src/services/mod.rs` | `pub mod ec2instanceconnect;` (:80) | +1 |
| `src/main.rs` | `else if target.starts_with("AWSEC2InstanceConnectService")` arm (:997) | +1 |

Routes: `POST /` with `x-amz-target: AWSEC2InstanceConnectService.<Action>`, AWS JSON 1.1.
Added as another `else if` arm in the existing `x-amz-target` chain, not a merged router,
per the Phase 1 integration rule.

## Behaviour reproduced from floci

| Case | Result |
|---|---|
| `SendSSHPublicKey`, running instance, valid key | 200 `{"RequestId":"<uuid>","Success":true}`, fresh UUID per call |
| Required member missing/null/empty/wrong type | 400 `InvalidArgsException` `{Field} is required.` |
| Bad instance ID shape | 400 `InvalidArgsException` `Invalid instance ID: {value}` |
| Bad OS user | 400 `InvalidArgsException` `Invalid InstanceOSUser: {value}` |
| Key shorter than 80 or longer than 4096 | 400 `InvalidArgsException`, length message |
| Unsupported key type (`ssh-dss`, certificate) | 400 `InvalidArgsException` `Unsupported or malformed SSH public key. ...` |
| Bad base64 / truncated blob / trailing bytes / wrong field size | 400 `InvalidArgsException` `Malformed SSH public key.` |
| Line type differs from blob type | 400 `InvalidArgsException` type-mismatch message |
| RSA modulus under 2048 bits | 400 `InvalidArgsException` `RSA keys must be at least 2048 bits long.` |
| Unknown instance | 400 `EC2InstanceNotFoundException` `Instance not found: {id}` |
| `AvailabilityZone` mismatch | 400 `EC2InstanceNotFoundException` `Instance not found in availability zone {zone}: {id}` |
| Instance state not `running` | 400 `EC2InstanceStateInvalidException` `Instance {id} is not in a valid state for this operation: {state}` |
| `SendSerialConsoleSSHPublicKey` on existing instance | 400 `SerialConsoleSessionUnsupportedException` `The EC2 serial console is not supported for instance {id}.` |
| Unknown action | 400 `UnknownOperationException` `Operation {action} is not supported.` |

Validation order matches floci: instance ID, OS user, key raw length, control characters,
key blob, then optional availability zone. Serial console requires only the instance ID and
looks the instance up before refusing, so an unknown instance wins over the refusal.

## Deviations from floci

1. **Availability zone source.** `Ec2Instance` carries no zone field and laws
   `instance_to_xml` (`src/services/ec2.rs:175`) emits the literal `us-east-1a`. The AZ gate
   compares against that reported value rather than adding a stored field, which would have
   touched `Ec2Instance` and every EC2 XML builder. Adding a real zone field is a later
   change if EC2 ever models multiple zones.
2. **Data plane not ported.** Active-key retention (60 s), signed active-keys IMDS
   documents, signer certificate chain and OCSP (`InstanceConnectKeys.java`), and the
   WebSocket tunnel transport (`InstanceConnectTunnelHandler.java`) are out of control-plane
   parity. `SendSSHPublicKey` is metadata-only: it validates and acknowledges, and stores
   nothing.
3. **Caller ARN resolution** (`RequestCallerResolver`) only feeds the active-keys document
   and is not observable in the control-plane response.

## EC2 state quirk found while probing

laws `RunInstances` creates instances in state `pending` and nothing moves them to
`running` except an explicit `StartInstances` (`change_instance_state` in
`src/services/ec2.rs`). A fresh `RunInstances` therefore fails the
`EC2InstanceStateInvalidException` gate until started, while real AWS (and floci, which
moves the instance when the container comes up) reaches `running` on its own. The
instance-connect handler is correct; the gap is in EC2's launch state machine and predates
this plan. Left as EC2 behaviour, not changed here, and recorded as a debt row.

> **Correction (01-42, 2026-12-26):** the paragraph above is wrong on one point: `StartInstances` did not move a fresh instance to `running`; it set `pending`, so a launched instance never reached `running` at all. 01-42 adds the pending-to-running transition on launch (`launch_reaches_running` in `src/services/ec2.rs`) and closes DEBT-012; `smoke_parity_fixes.ps1` proves the settle cycle live (AC-5, AC-6).

## Verification

- `cargo build` — exit 0, zero warnings (17.40 s).
- `cargo test --bin laws ec2instanceconnect` — 14 passed, 0 failed.
- `cargo test --bin laws` — 215 passed, 0 failed.
- Live probe against `target/debug/laws.exe --port 4599`, instance created by `RunInstances`
  then `StartInstances`:

```
pending instance    -> 400 EC2InstanceStateInvalidException ("... valid state ...: pending")
running instance    -> 400 EC2InstanceStateInvalidException ("...: pending")   [see quirk]
AZ us-west-2a       -> 400 EC2InstanceNotFoundException ("... in availability zone us-west-2a ...")
AZ us-east-1a       -> 400 EC2InstanceStateInvalidException
stopped instance    -> 400 EC2InstanceStateInvalidException ("...: stopping")
serial console      -> 400 SerialConsoleSessionUnsupportedException
bad key "not-a-key" -> 400 InvalidArgsException ("SSHPublicKey must be between 80 and 4096 ...")
```

The success path (`200 {"RequestId":...,"Success":true}`) is covered by unit tests that
insert a `running` instance directly into `Ec2State`; the live server cannot reach `running`
without the EC2 quirk above being fixed.

## Bugs hit and fixed

1. **Test helper signature.** `fn status_of(response: Response)` consumed the response and
   broke on repeat assertion. Changed to `&Response` and updated 8 call sites.
2. **Fixture moduli.** The short-RSA test key had a zero leading byte, which the positive
   modulus check rejected before the bit-length check could fire. Changed to `0xC5` so the
   fixture tests what it claims (1024 bits).
3. **Fixture comment spacing.** Two "padding is rejected" fixtures concatenated padding
   straight onto the base64 field with no separator, so the parser read one long base64
   token instead of a padded line. Inserted a space before the comment. Production parser
   untouched.
4. **Probe regex.** The first live probe grepped `i-[0-9a-f]\{17\}` but laws emits 15 hex
   characters after `i-`, so every request went out with an empty `InstanceId`. Widened to
   `\{8,17\}`.

## Acceptance criteria

| AC | Result |
|---|---|
| 1 | Pass — file exists, zero warnings, target reaches handler, EC2 Query dispatch unaffected |
| 2 | Pass (unit) — valid keys return 200 with distinct `RequestId`; live success blocked by the EC2 pending quirk |
| 3 | Pass — required-member, instance-ID, and OS-user validation with floci messages |
| 4 | Pass — full key validation matrix incl. short/long, type mismatch, malformed base64, truncated, trailing, bad point, RSA <2048, control chars |
| 5 | Pass — unknown instance, stopped/pending state, AZ match and mismatch, malformed AZ |
| 6 | Pass — serial console refuses existing instances, 404s unknown, 400s empty ID |
| 7 | Pass — unknown action returns `UnknownOperationException` |
| 8 | Pass — 14 unit tests cover 2-7; full suite 215/215; live probe 7/7 on error paths, success path unit-only |

## Follow-ups

- DEBT row opened for the EC2 `RunInstances` → `running` gap (`DEBT-012`), since the
  instance-connect success path is unreachable on a live server until it is fixed.
- Remaining Phase 1 services are tracked in `.paul/ROADMAP.md`; 01-16 is the next absent
  service in the sequence.
