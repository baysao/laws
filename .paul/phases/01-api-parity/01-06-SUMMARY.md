# 01-06 SUMMARY: WAFv2 association, logging and permission-policy parity

Closed 2026-12-23. Branch `night-shift/01-06`, feature commit `4784055`, merge `4608370` on `main`.

## What landed

`src/services/waf.rs` only, +555/-2, one file.

Three persisted stores on `WafState`:

- `associations` keyed by **resource ARN** (`table waf_associations`), holding `{resource_arn, web_acl_arn}`
- `logging_configs` keyed by resource ARN (`table waf_logging_configs`), holding the whole configuration document
- `permission_policies` mapping a rule-group ARN to its policy string (`table waf_permission_policies`)

Eleven operations:

| Group | Operations |
|---|---|
| Associations | `AssociateWebACL`, `DisassociateWebACL`, `GetWebACLForResource`, `ListResourcesForWebACL` |
| Logging | `PutLoggingConfiguration`, `GetLoggingConfiguration`, `DeleteLoggingConfiguration`, `ListLoggingConfigurations` |
| Permission policy | `PutPermissionPolicy`, `GetPermissionPolicy`, `DeletePermissionPolicy` |

Plus the `DeleteWebACL` guard deferred by 01-05: an ACL with a live association is refused with
`WAFAssociatedItemException` 400.

## Acceptance criteria

| AC | Evidence |
|---|---|
| AC-1 association resolves back | `ac1_an_associated_web_acl_resolves_back` |
| AC-2 second association replaces the first | `ac2_a_second_association_replaces_the_first` (store keyed by resource ARN) |
| AC-3 disassociation idempotent, unknown ACL lists empty | `ac3_disassociation_is_idempotent_and_unknown_acls_list_empty` |
| AC-4 deleting an associated ACL is refused | `ac4_deleting_an_associated_web_acl_is_refused` |
| AC-5 logging round-trips and is scoped | `ac5_a_logging_configuration_round_trips_and_is_scoped` |
| AC-6 permission policy attaches to rule groups only | `ac6_a_permission_policy_attaches_to_a_rule_group_only` |
| AC-7 logging listing paginates, `Limit 0` rejected | `ac7_the_logging_listing_paginates` |
| AC-8 all 35 operations dispatchable | live on port 4611, below |

## Verification run

```
cargo test waf       16 passed  (9 from 01-05 + 7 new)
cargo test          108 passed, 0 failed
git show --stat 4784055   1 file changed, 555 insertions(+), 2 deletions(-)
```

Live AC-8 evidence, port 4611:

```
AssociateWebACL                -> {}                                    200
GetWebACLForResource           -> {"WebACL":{...}}                      200
ListResourcesForWebACL         -> {"ResourceArns":[...lb/1]}            200
DeleteWebACL (while associated)-> WAFAssociatedItemException           400
AssociateWebACL (ghost ARN)    -> WAFNonexistentItemException          400
GetPermissionPolicy (no policy)-> WAFNonexistentItemException          400
NotARealOperation              -> WAFInvalidOperationException         400
```

## Deliberate simplifications

- No rule evaluation or request filtering: `Rules`, `Statements`, `CaptchaConfig`, `ChallengeConfig` are stored and returned verbatim.
- No real log delivery: a logging configuration is a stored document. Nothing reaches Firehose, S3, or CloudWatch Logs.
- No cross-account rule-group sharing: a permission policy is stored and returned, never enforced.
- No CloudFront partition refusal: laws runs the commercial partition, where `CLOUDFRONT` maps to `us-east-1`.

## Deferred / not in this plan

- `01-04-PLAN.md` still has no SUMMARY alongside 01-05 and 01-06.
- 01-05 closure artifacts (`01-05-SUMMARY.md`, three debt rows, `.paul/runs/smoke-waf.sh`) sit on
  `night-shift/apply-01-03` (`43d82cd`), not on `main`.
- `probe-ask` from the night-shift run log remains an open ask-tier item (email send), never executed.

## Next

No `01-08-PLAN.md` exists; plan files under `01-api-parity` end at 01-07. Phase 01 stops here
pending the owner's choice of the next service or the next phase.
