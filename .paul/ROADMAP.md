---
description: "laws — milestone and phase structure"
type: Roadmap
about: "laws"
---

# Roadmap: laws

## Overview

laws is a lightweight AWS service emulator written in Rust. It emulates 184 AWS services behind real AWS protocols with an embedded real-time dashboard, so you can develop and test against AWS locally.

## Current Milestone

**v0.1 Initial Release** (v0.1.0)
Status: In progress
Phases: 0 of 1 complete (Phase 1 in progress)

## Phases

| Phase | Name | Plans | Status | Completed |
|-------|------|-------|--------|-----------|
| 1 | API Parity with floci | 43 of 43 unified; no plan left | In progress | - |

## Phase Details

### Phase 1 — API Parity with floci

**Goal:** Implement the ~34 services floci has that laws does not, at control-plane
parity. Real operations, AWS-shaped errors, SDK-reachable, no regression to the
existing 187 services.

**Bar:** every control-plane operation floci exposes exists in laws with matching
request/response shapes. Real backing infrastructure (Kafka, PostgreSQL, MongoDB,
InfluxDB) is explicitly out of scope.

**Excluded:** lambdamicrovms and lambdaweb (need a container runtime, conflicts with
single-binary); deepening macie2/inspector2 (present, shallower than floci — later phase).

**Remaining plans** (wave in brackets, then the plans each one depends on):

- [x] 01-16 ssooidc
- [x] 01-17 [1] signed-route helper, resourcegroups, securityadmin
- [x] 01-42 [2] fixes from the 01-01..01-16 review; run before 01-18 (01-17)
- [x] 01-43 [3] smoke scripts and record corrections for 01-42 (01-42)
- [x] 01-18 [1] ssoadmin A: instances, regions, token issuers, tags
- [x] 01-19 [2] ssoadmin B: permission sets, assignments (01-18)
- [x] 01-20 [2] ssoadmin C: applications, grants (01-18)
- [x] 01-21 [3] ssoportal (01-16, 01-19)
- [x] 01-22 [1] signin
- [x] 01-23 [2] resourceexplorer2 (01-17)
- [x] 01-24 [1] paymentcryptography control plane
- [x] 01-25 [1] bedrockruntime stub
- [x] 01-26 [2] bedrockagentcore control A (01-17)
- [x] 01-27 [3] bedrockagentcore control B (01-26)
- [x] 01-28 [4] bedrockagentcore data plane (01-26, 01-27)
- [x] 01-29 [2] s3tables (01-17)
- [x] 01-30 [2] marketplace A (01-17)
- [x] 01-31 [3] marketplace B (01-30)
- [x] 01-32 [1] redshiftserverless A
- [x] 01-33 [2] redshiftserverless B (01-32)
- [x] 01-34 [2] redshiftdata (01-32)
- [x] 01-35 [1] rdsdata
- [x] 01-36 [2] emrcontainers (01-17)
- [x] 01-37 [1] eventbridgev2 A: buses, policies, tags
- [x] 01-38 [2] eventbridgev2 B: subscribers, sources, events (01-37)
- [x] 01-39 [1] timestreaminfluxdb
- [x] 01-40 [1] kinesisanalytics
- [x] 01-41 [2] dsql (01-17)

Context: `.paul/phases/01-api-parity/CONTEXT.md`

---
*Roadmap created: 2026-12-22T14:29:50Z*
