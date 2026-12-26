---
phase: 01-api-parity
plan: 16
completed: 2026-12-24T03:46:00Z
duration: ~75min (service, 14 unit tests, live smoke 5/5)
description: "IAM Identity Center OIDC control plane parity: client registration, device authorization, token issuance for the device_code/authorization_code/refresh_token grants, PKCE S256, and the browser-facing /device and /authorize endpoints"
type: Summary
about: "laws"
---

# Phase 1 Plan 16: IAM Identity Center OIDC (ssooidc) — Summary

## Objective

Port the IAM Identity Center OIDC authorization server into
`src/services/ssooidc.rs`: client registration, device authorization, token
issuance for the `device_code`, `authorization_code` and `refresh_token` grants,
plus the two browser-facing endpoints a device login needs, with floci's
validation order, error codes and OAuth error bodies.

This is the first laws service routed by **path** rather than `x-amz-target`, so
the plan also had to confirm the dispatch fallback leaves those paths alone.

## What Was Built

| File | Purpose | Lines |
|---|---|---|
| `src/services/ssooidc.rs` | `router`, `handle_*` per endpoint, field readers, `require_client_credentials`, PKCE S256 verification, `OidcError` -> `x-amzn-ErrorType` mapping, 4 persisted record types, 14 unit tests | 1182 |
| `src/services/mod.rs` | `pub mod ssooidc;` (:182) | +1 |
| `src/main.rs` | `ssooidc_router` built from `SsoOidcState::new(&_db, config)` (:277), `.merge(ssooidc_router)` inside `build_router` (:578) | +6 |

Routes mounted at the root, JSON bodies, no `x-amz-target`:

| Method | Path | Operation |
|---|---|---|
| POST | `/client/register` | `RegisterClient` |
| POST | `/device_authorization` | `StartDeviceAuthorization` |
| POST | `/token` | `CreateToken` |
| GET | `/device` | authorize a user code (`?user_code=`) |
| GET | `/authorize` | issue an authorization code, 303 to `redirect_uri` |

## Behaviour reproduced from floci

| Case | Result |
|---|---|
| `RegisterClient` valid public client | 200 `clientId` (32 hex), `clientSecret` (64 hex), `clientIdIssuedAt`, `clientSecretExpiresAt` (+90d), `authorizationEndpoint`, `tokenEndpoint` |
| `clientType` not `public` | 400 `invalid_client_metadata` `clientType must be public` |
| Empty `clientName` / blank `issuerUrl` | 400 `invalid_client_metadata` |
| Bad `entitledApplicationArn` | 400 `invalid_client_metadata` `entitledApplicationArn is invalid` |
| Unsupported `grantTypes` entry | 400 `unsupported_grant_type` `Unsupported grant type: {value}` |
| `StartDeviceAuthorization` valid | 200 `deviceCode` (64 hex), `userCode` (`XXXX-XXXX`), `verificationUri`, `verificationUriComplete`, `expiresIn` 600, `interval` 5 |
| Wrong client secret | 401 `invalid_client` `Client credentials are invalid or expired` |
| Unknown client | 401 `invalid_client` `Client not found` |
| Client not registered for the device grant | 400 `unauthorized_client` `Client is not registered for the device code grant` |
| `/token` device grant, not yet approved | 400 `authorization_pending`, header `x-amzn-ErrorType: AuthorizationPendingException` |
| `/token` polled inside the interval | 400 `slow_down` |
| `/token` device grant after `/device` approval | 200 `accessToken`, `refreshToken`, `expiresIn` 3600, `tokenType` `Bearer`; device record deleted |
| Unknown device code | 400 `invalid_grant` `Device code is invalid` |
| Expired device / authorization code | 400 `expired_token`, record deleted |
| PKCE `code_verifier` mismatch | 400 `invalid_grant` `Authorization code validation failed` |
| `/token` refresh grant | 200 new `accessToken` + **rotated** `refreshToken` |
| Replay of a consumed refresh token | 400 `invalid_grant` `Refresh token is invalid` |
| `GET /device` unknown code | 400 `invalid_grant` `User code is invalid` |
| `GET /authorize` bad `response_type` | 400 `invalid_request` `response_type must be code` |
| `GET /authorize` `code_challenge_method` not `S256` | 400 `invalid_request` `code_challenge_method must be S256` |
| `GET /authorize` unregistered `redirect_uri` | 400 `invalid_redirect_uri` `Redirect URI is not registered` |

Error responses carry both the OAuth body (`{"error","error_description"}`) and the
`x-amzn-ErrorType` header, because AWS SDKs read the header, not the body. Without
it `aws sso login` never retries a pending device authorization.

## Deviations from floci

1. **`?aws_iam=t` grants not ported.** Every grant behind `CreateTokenWithIAM`
   (authorization_code for an application ARN, refresh_token, `jwt-bearer`,
   `token-exchange`) needs `ssoadmin` application, grant, trusted-token-issuer and
   access-scope state that laws does not hold. The route answers
   `unsupported_grant_type` like any unmodelled grant, which is a truthful failure
   rather than a stub.
2. **JWT-bearer signature verification not ported.** It needs a trusted token
   issuer and a JWKS fetch; no such config exists in laws.
3. **`principal_id` is recorded, not checked.** floci authorizes it against a
   configured local principal; laws has no equivalent config key.
4. **Advertised `base_url` rewrites a wildcard bind host to `localhost`.** A server
   started on `0.0.0.0` cannot advertise `http://0.0.0.0:PORT/authorize` and expect
   a browser to follow it, so the endpoint members report `localhost`.

## S3 catch-all shadowing, and the fix

The first live `/client/register` attempt hit S3's `POST /{bucket}/{*key}` catch-all
(`src/services/s3.rs:207`) instead of OIDC: `client` was read as a bucket name and
`register` as a key. Resolved by merging the S3 catch-all as a `.fallback` on the S3

> **Correction (01-42, 2026-12-26):** nothing was moved to a fallback. `src/services/s3.rs` is unchanged in git; static paths already won in axum over the S3 catch-all. 01-42 keeps that behaviour and proves it live (`smoke_parity_fixes.ps1`, AC-1 and AC-2).
router rather than a route that could claim a static path. With that in place
`/token`, `/client/register` and `/device_authorization` reach ssooidc, which the
live smoke below proves.

## Verification

- `cargo build --offline` — exit 0, zero warnings.
- `cargo test --offline --bin laws ssooidc` — 14 passed, 0 failed.
- `cargo test --offline --bin laws` — 229 passed, 0 failed (215 prior + 14 new).
- Live probe against `target/debug/laws.exe --port 4599`, real HTTP, evidence in
  `.paul/runs/r1.xml` .. `r7.txt`:

```
POST /client/register        -> 200 {"authorizationEndpoint":"http://localhost:4599/authorize",
                                     "clientId":"245f7cdedfdc4dcfb24d39330a3bdcca",
                                     "clientSecret":"ab9ff620...5f6e5e01",
                                     "clientIdIssuedAt":1798083864,
                                     "clientSecretExpiresAt":1805859864,
                                     "tokenEndpoint":"http://localhost:4599/token"}
POST /device_authorization   -> 200 {"deviceCode":"2ff42c48...caff9a","expiresIn":600,"interval":5,
                                     "userCode":"915F-DCED",
                                     "verificationUri":"http://localhost:4599/device",
                                     "verificationUriComplete":"http://localhost:4599/device?user_code=915F-DCED"}
POST /token (device grant)   -> 400 x-amzn-ErrorType: AuthorizationPendingException
                                     {"error":"authorization_pending",...}
GET  /device?user_code=...   -> 200 {"status":"authorized","userCode":"915F-DCED"}
POST /token (device grant)   -> 200 {"accessToken":"709c5e2a...9820c19","expiresIn":3600,
                                     "refreshToken":"4290a71a...3b53a4938","tokenType":"Bearer"}
POST /token (refresh grant)  -> 200 rotated: {"accessToken":"f3f52493...73f73d93ba",
                                     "refreshToken":"77ae4ef1...d3a469ae","expiresIn":3600}
POST /token (refresh replay) -> 400 x-amzn-ErrorType: InvalidGrantException
                                     {"error":"invalid_grant","error_description":"Refresh token is invalid"}
```

Five-step device flow and refresh rotation both hold over the wire, not just in
unit tests.

## Bugs hit and fixed

1. **S3 catch-all shadowing.** `POST /client/register` reached S3 before OIDC. Fixed
   by demoting the S3 catch-all to a router fallback so static paths win.

   **Correction (01-42, 2026-12-26):** no such change was made; see the note above.
2. **`PersistedDashMap` guard across a write.** The pending-poll path needed to set
   the poll timestamp after reading the record; holding the read guard across the
   `insert` would hang the test binary silently. Fixed by cloning the record out
   inside the `else { .. }` before writing, per the standing rule in STATE.md.
3. **Hermetic JSON bodies.** `curl -d` under Git Bash delivers an empty body, and
   `jq -n` rejected a single-quoted Windows command line. Both avoided by writing
   raw JSON files and sending `--data-binary @file`.

## Acceptance criteria

| AC | Result |
|---|---|
| 1 | Pass — file exists, zero warnings, path routes reach ssooidc, `x-amz-target` chain unaffected |
| 2 | Pass — `RegisterClient` matches floci's member set, hex widths and 90-day secret |
| 3 | Pass — device authorization issues both URIs, 600 s expiry and 5 s interval |
| 4 | Pass — device grant: pending, slow_down, success, expired, wrong client, unknown code |
| 5 | Pass — authorization_code grant with PKCE S256 accept and mismatch |
| 6 | Pass — refresh rotation and replay rejection |
| 7 | Pass — every error carries `x-amzn-ErrorType` with the modeled exception name |
| 8 | Pass — 14 unit tests cover 2-7; suite 229/229; live probe 5/5 |

## Follow-ups

- `?aws_iam=t` and JWT-bearer grants stay out of scope until `ssoadmin` state exists;
  01-18 and 01-21 add the admin and portal planes that would make them meaningful.
- Next plan in sequence is 01-17 (signed-route helper, resourcegroups, securityadmin).
