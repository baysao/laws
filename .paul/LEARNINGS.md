# Learnings

<!--
Rules (paul-unify enforces these; keep them in this header):
- One row per lesson. Before adding a row, look for one with the same cause:
  a hit on it bumps `hits`, it is not a new row.
- `hits` counts independent occasions. A restatement of the same evidence by a
  later reflect pass is not a new occasion and does not bump it.
- status: candidate | validated | rejected
  candidate -> validated only at hits >= 3, or on a passing check, an explicit
  user confirmation, or a reviewer confirmation (rsi: a passing experiment).
  Never on reflection alone.
- applies-to: the loop stage where the rule acts: plan | apply | verify | unify | research.
  paul-plan turns every candidate into a Verification check at that stage
  (research rows only on research plans) and every validated row into a plan Fact.
- Ceiling: at most 30 active rows; archive the oldest below "## Archive".
- Expiry: prune a validated row not hit in 5 plans (move it to the archive).
- Experiments: a candidate that needs a before-and-after test gets an rsi run;
  its record lives at `.paul/experiments/<id>.md`.
-->

| id | status | rule | applies-to | hits | last-hit | evidence |
|----|--------|------|------------|------|----------|----------|
| L-001 | candidate | Build smoke JSON as a raw string and post it with `Invoke-WebRequest -Body ([Text.Encoding]::UTF8.GetBytes($json))` or `curl --data-binary @file`. PowerShell `ConvertTo-Json` plus `curl -d` mangles quoting and yields false 400 `SerializationException`. | verify | 1 | 01-13 | 01-13: four false 400s before switching to raw-string posting; all 40 probes clean after |
| L-002 | candidate | Read the created resource identifier (e.g. `StreamARN`) out of the create response before later probes; never reconstruct it from memory or a template. | verify | 1 | 01-13 | 01-13: delete probes failed with empty ARN until the ARN was captured from the create body |
| L-003 | candidate | Never hold a `PersistedDashMap` read guard across an `insert` on the same table. Clone the value out inside a `let Some(..) = map(..) else { .. }` and drop the guard before writing; otherwise the test binary hangs silently with no panic. | apply | 1 | 01-14 | 01-14: `StartTelemetryEnrichment` test hung indefinitely until the read was scoped and cloned |
| L-004 | candidate | Before implementing an operation that looks idempotent, read the floci service class for whether it persists state at all. `StopTelemetryEnrichment` on a never-started region writes nothing, so `Get` must still 404. | plan | 1 | 01-14 | 01-14: `stopping_never_started_is_stopped_and_not_found_after` failed; code changed to match `ObservabilityAdminService.java` |
| L-005 | candidate | Read the real identifier shape out of a create response before writing a probe regex. laws EC2 instance IDs are `i-` plus 15 hex characters, so a `\{17\}` grep silently produced an empty ID and the probe reported handler errors that did not exist. | verify | 1 | 01-15 | 01-15: first live probe sent an empty `InstanceId` for every case; widened to `\{8,17\}` and all cases behaved |
| L-006 | candidate | When a live probe cannot reach a success path, check whether an upstream service's own state machine blocks it before changing the handler under test. laws `RunInstances` leaves instances `pending` (only `StartInstances` sets `running`), so `ec2instanceconnect` success needs `StartInstances` first; the gap belongs to EC2, not the new service. | verify | 1 | 01-15 | 01-15: running-state probes returned `EC2InstanceStateInvalidException: pending`; recorded as DEBT-012 instead of touching the new handler |

## Archive

| id | status | rule | applies-to | hits | last-hit | evidence |
|----|--------|------|------------|------|----------|----------|
