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
| 1 | API Parity with floci | 9 unified, 01-10 next | In progress | - |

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

Context: `.paul/phases/01-api-parity/CONTEXT.md`

---
*Roadmap created: 2026-12-22T14:29:50Z*
