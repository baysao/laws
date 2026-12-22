---
description: "Cognito Identity service added at control-plane parity with floci"
type: PlanSummary
about: "laws"
phase: 01-api-parity
plan: 01-01
---

# Summary: 01-01 — Cognito Identity

## What Was Built

`src/services/cognitoidentity.rs` — the Cognito Identity service, 14 operations,
matching floci's surface at control-plane parity.

### Operations

`CreateIdentityPool`, `UpdateIdentityPool`, `DescribeIdentityPool`,
`DeleteIdentityPool`, `ListIdentityPools`, `GetId`,
`GetOpenIdTokenForDeveloperIdentity`, `GetIdentityPoolRoles`,
`SetIdentityPoolRoles`, `GetPrincipalTagAttributeMap`,
`SetPrincipalTagAttributeMap`, `TagResource`, `UntagResource`,
`ListTagsForResource`

### State

Five `PersistedDashMap` tables, so `--persist` works like every other service:

| Table | Holds |
|---|---|
| `cognito_identity_pools` | Identity pools |
| `cognito_identity_pool_tags` | Tags by pool ARN |
| `cognito_identity_roles` | Roles and role mappings by pool id |
| `cognito_identity_principals` | Principal tag attribute maps by pool id |
| `cognito_identities` | Vended identities |

## Verification

`justrust test cognitoidentity` → **5 passed, 0 failed** in 53.8s.

| AC | Test | Result |
|---|---|---|
| AC-1 | `create_then_describe_returns_the_same_pool` | pass |
| AC-2 | `same_logins_vend_the_same_identity`, `different_pools_do_not_share_an_identity` | pass |
| AC-3 | `tags_round_trip` | pass |
| AC-4 | `unknown_pool_is_a_not_found_error` | pass |

## Deviations From The Plan

**1. Registration is a dispatch arm, not a merged router.**

The plan said to add `.merge(cognitoidentity_router)`. That was wrong: JSON-protocol
services in this repo integrate through the central `x-amz-target` dispatch chain in
`src/main.rs`, not through router merges. A merged `POST /` router would have shadowed
the catch-all. Implemented as a `DispatchState` field plus an `else if` arm instead.
No behavioural difference; one fewer failure mode.

**2. The wire prefix was researched, not assumed.**

`AWSCognitoIdentityService`, confirmed from three places in floci:
`docs/services/cognitoidentity.md:3`, `docs/services/index.md:46`,
`src/main/java/io/floci/aws/core/common/ResolvedServiceCatalog.java:860`.
Also `src/main/resources/aws/rpcv2-cbor-shapes.json:11` maps it to the signing name
`cognito-identity`.

**3. `ListIdentityPools` was rewritten after a compile failure.**

First attempt returned `Vec<&str>` borrowed from `DashMap` refs that die at closure
end — `error[E0515]: cannot return value referencing function parameter 'entry'`
at `src/services/cognitoidentity.rs:258`. Rewritten to collect owned
`(name, id)` pairs, sort, then `skip(start).take(max)`.

## Files Changed

| File | Change |
|---|---|
| `src/services/cognitoidentity.rs` | New, ~430 lines |
| `src/services/mod.rs` | `pub mod cognitoidentity;` at line 48 |
| `src/main.rs` | `DispatchState` field, construction, dispatch arm on `AWSCognitoIdentityService` |

## Decisions Made

- Identity ids are namespaced UUIDs (v5-style over SHA-256 of pool id + sorted logins),
  so repeated `GetId` calls converge. Distinct pools never collide because the pool id
  is in the seed.
- `GetId` with no `Logins` and `AllowUnauthenticatedIdentities` false returns
  `NotAuthorizedException` (400), matching AWS.
- OpenID tokens are unsigned JWTs (`{"alg":"none"}`) — a shaped token, not a verifiable
  one. No STS credential vending, per the plan's scope limits.
- `ListIdentityPools` pagination is a numeric offset carried in `NextToken`;
  `MaxResults` clamps to 1..=60.

## Deferred

- `GetCredentialsForIdentity` — floci does not implement it in this handler, and this
  plan matches floci's surface. Lands when credential vending is in scope.
- CBOR (rpcv2) request path for `cognito-identity`, though floci's shape file maps it and
  laws has `src/protocol/cbor.rs`.
- Real OpenID token validation and signing, real STS calls.

## What This Unblocks

Any local app using Amplify, the mobile SDKs, or unauthenticated IAM roles can now get
through `GetId` → identity, instead of failing with an unknown-service error.

---
*Completed: 2026-12-23*
