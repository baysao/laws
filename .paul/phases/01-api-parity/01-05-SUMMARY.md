---
phase: 01-api-parity
plan: 05
completed: 2026-12-23T03:55:00Z
duration: ~2h
description: "WAFv2 rebuilt to floci depth: four resource families, scoped stores, lock tokens, live-verified"
type: Summary
about: "laws"
---

# Phase 1 Plan 05: WAFv2 — Summary

## Objective

Replace the flat three-field WAFv2 model with the 20 operations floci implements: four
resource families (web ACL, IP set, regex pattern set, rule group) plus `CheckCapacity` and
the three tag operations, over scope-keyed persisted stores.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/waf.rs` | 24 dispatch arms, 5 stores, lock tokens, CIDR/tag validation, 9 tests | 2095 |
| `.paul/runs/smoke-waf.sh` | 57 live assertions, AC-1..AC-8 plus unknown-action | 96 |

Operations: `Create`/`Get`/`Update`/`Delete`/`List` across the four families, plus
`CheckCapacity`, `TagResource`, `UntagResource`, `ListTagsForResource`. Unknown action answers
`WAFInvalidOperationException` 400 rather than the previous `LawsError::InvalidRequest`.

State: `web_acls`, `ip_sets`, `regex_pattern_sets`, `rule_groups`, `tags` as
`PersistedDashMap`. Keys are `<home_region>::<Scope>:<id>`, so `CLOUDFRONT` resources land in
`us-east-1` and never appear in a `REGIONAL` list even when the names collide. ARNs follow
`arn:aws:wafv2:<home_region>:<account>:<regional|global>/<kind>/<name>/<id>`.

## Acceptance Criteria Results

| AC | Description | Status |
|---|---|---|
| AC-1 | A web ACL round-trips every field it was created with | PASS |
| AC-2 | Scope is validated and separates the two namespaces | PASS |
| AC-3 | Lock tokens guard every update | PASS |
| AC-4 | IP set addresses are CIDR-validated against their version | PASS |
| AC-5 | Regex pattern sets and rule groups follow the same lifecycle | PASS |
| AC-6 | Deleting an unassociated web ACL succeeds | PASS |
| AC-7 | CheckCapacity returns a number, duplicate names are refused | PASS |
| AC-8 | Tags work on all four kinds and enforce the WAF contract | PASS |

AC-6 pins the no-association path deliberately: the association guard belongs to 01-06 with
the store it reads (DEBT-005).

## Verification Results

```
cargo check                          -> clean
cargo clippy --all-targets           -> 0 warnings
cargo test                           -> 108 passed, 0 failed
cargo test waf::                     -> 16 passed, 0 failed
grep -c AWSWAF_20190729 waf.rs       -> 1
```

### Live matrix (real server, port 4609, `X-Amz-Target` on every request)

`.paul/runs/smoke-waf.sh` against a freshly started `target/debug/laws.exe`:

```
TOTAL pass=57 fail=0
```

Coverage per AC: round-trip and description update (AC-1), regional vs cloudfront namespace
separation including a shared name (AC-2), stale-token 400 and token rotation (AC-3),
`10.0.0.0/33`, IPv6-in-IPv4-set and version mismatch all 400 (AC-4), regex set and rule group
lifecycle with label namespace and rules echoed (AC-5), delete then
`WAFNonexistentItemException` (AC-6), numeric capacity, duplicate rule group 400 (AC-7),
tags on all four kinds, untag, 129-char key, 50-tag limit, ghost ARN (AC-8).

### must_not_break (cross-service, live on 4609)

| Request | Result |
|---|---|
| `AWSWAF_20190729.ListWebACLs` | `{"WebACLs":[]}` 200 |
| `ResourceGroupsTaggingAPI_20170126.GetTagKeys` | `{"PaginationToken":"","TagKeys":[]}` 200 |
| `CloudWatch_20100801.DescribeAlarms` | `DescribeAlarmsResponse` XML 200 |

## Deviations

**1. A real defect in the tag store, found only by the live run.**

`create_*` wrote create-time tags under the resource ARN, while `tag_resource`,
`untag_resource` and `list_tags_for_resource` all keyed through `locate()`. Unit tests passed
because each test created its own tags through `TagResource`. The live script caught it:
`CreateWebACL` accepted `Tags` and `ListTagsForResource` returned `{}`. All four paths now key
by ARN uniformly, and `create_time_tags_are_readable_by_arn` pins it.

The unit test for the four-kind loop then failed for the opposite reason: `acl_body` carries
`{"env":"prod"}` and the loop asserted exact key equality. Fixed by asserting the tag under
test is present and untagging whatever the list actually holds.

**2. Two smoke-script bugs, both wrong assumptions about the API, not about laws.**

`ResourceARN` is spelled with a capital ARN in the WAFv2 JSON protocol, and
`GetRegexPatternSet` returns `RegularExpressionList` as a list of `{"RegexString": ...}`
objects. A third assertion was dropped entirely: `Get*` does not return tags, so "get returns
tags" was never a real requirement. The cloudfront-separation assertion counted the name twice
because both scopes legitimately hold `prod-acl`; it now counts `"Name":"prod-acl"` within the
`REGIONAL` list only.

**3. Detached server launches do not survive between tool calls.**

`start /B` exits and the child dies with the shell, so three probe rounds hit connection
refused (curl exit 7) before the server was started as a tracked background task. Only then
did the cross-service probes answer. The smoke harness needs a live server held by a
long-running task, not a detached launch.

## Key Decisions

- **Scope keyed into the store, not stored alongside it.** `<home_region>::<Scope>:<id>` makes
  the list filter a prefix scan and makes the two namespaces structurally unable to leak into
  each other. The plan's planted-defect red run validated exactly this: keying by `id` alone
  merges REGIONAL and CLOUDFRONT resources.
- **Local `WafError` instead of `LawsError::Service`.** The plan's boundary forbids touching
  `src/error.rs`, so the WAF error envelope with its `Field`/`Parameter`/`Reason` extended data
  lives in `waf.rs` and converts at the dispatch edge.
- **`Limit` outside 1..=100 is refused, not clamped.** A caller that asks for 500 and silently
  receives 100 believes it read the whole set.
- **Rules stored and returned verbatim.** No statement parsing, no traffic matching; capacity is
  a computed estimate (DEBT-006).

## Debt

| ID | Title | State |
|---|---|---|
| DEBT-004 | Add the 15 WAFv2 association, logging and permission-policy operations | waiting on `event:waf-association-store` |
| DEBT-005 | Refuse DeleteWebACL while the ACL is still associated | waiting on `event:waf-association-store` |
| DEBT-006 | Parse WAF rule statements and count WCU the way AWS does | waiting on `event:waf-rule-evaluation` |

Counts after this plan: `DEBT  overdue=0  scheduled=0  waiting=6  open=0  done=0  dropped=0`

## Next Phase Readiness

The WAF module is at floci depth for everything 01-05 claimed, with the first harness in this
repo that covers a whole service end to end (57 assertions, one file, rerunnable). 01-06 can
add the association store and the guard to a working delete instead of debugging both at once.

Open concern carried forward: 01-06 and 01-07 also edit `src/main.rs`, and this plan confirmed
again that detached server launches are unreliable for live gates. Hold the server in a
tracked background task.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: no candidate
