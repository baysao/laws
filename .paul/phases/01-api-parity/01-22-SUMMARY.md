---
phase: 01-api-parity
plan: 22
completed: 2026-12-24
description: "AWS Sign-In: authorize, consent, confirmation and token"
type: Summary
about: "laws"
---

# Phase 1 Plan 22: signin — authorize, consent, confirmation and token — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/services/signin.rs` | New service: GET `/v1/authorize`, GET|POST `/_laws/signin/consent`, GET `/v1/sessions/confirmation`, POST `/v1/token` (JSON or form); in-memory pending/code/refresh state with an injected clock; PKCE S256, refresh rotation and replay; HTML consent/confirmation/error pages; 9 new tests |
| `src/services/mod.rs` | `pub mod signin;` |
| `src/main.rs` | `signin_router` built from `SigninState::system(account_id)` and merged at root |
| `.paul/runs/smoke_signin.ps1` | 22 live checks: authorize 302, consent page, continue, code exchange, wrong verifier burn, cancel redirect, S256/long-state/foreign-redirect refusals, form refresh, confirmation page, unsupported grant |

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 happy path | PASS | `signin::tests::authorize_consent_and_exchange_returns_tokens`; smoke authorize → consent → token returns `expiresIn` 900, `ASIA` key, idToken |
| AC-2 PKCE | PASS | `signin::tests::wrong_verifier_uses_up_the_code`; smoke wrong verifier → 400 `INVALID_REQUEST` with `X-Amzn-ErrorType: ValidationException`, then the right verifier → 400 again |
| AC-3 deny | PASS | `signin::tests::denied_consent_redirects_with_access_denied`; smoke cancel → 302 `?error=access_denied&state=deny-state` with no code |
| AC-4 request validation | PASS | `signin::tests::invalid_authorize_requests_do_not_redirect`; smoke method `S256`, 129-char state, foreign redirect each 400 `invalid_request` with no Location |
| AC-5 expiry | PASS | `signin::tests::expired_code_is_refused`; code older than 300 s → 401 `AccessDeniedException` `AUTHCODE_EXPIRED`; past the tombstone → 400 validation |

Verification: `cargo test --bin laws signin::` 9 passed; full `cargo test --bin laws`
297 passed, 0 failed (`.paul/runs/full22.txt`); `cargo build` zero warnings. Smoke script: 22 PASS
+ `ALL PASS`.

## Must Not Break

Check `cargo test --bin laws signin::tests::code_is_single_use_and_bound_to_verifier`
(wrong client, redirect, verifier and replay, each alone on a fresh code). Red
(`01-22-mnb-red.txt`): removed the `!matches_pkce(...)` clause from `exchange_code` in the
throwaway tree `/tmp/laws-red18` — FAILED on the wrong-verifier `is_err()` assertion, exit 101.
Green (`01-22-mnb.txt`): 1 passed.

## Deviations

- Issued credentials follow the floci shape and are not registered with IAM or STS (scope limit).
- The consent path is `/_laws/signin/consent` (plan inference). The pages are self-contained
  (no `/_floci/signin/*` assets) and use a CSP with `style-src 'unsafe-inline'` for the inline
  stylesheet; every interpolated value is HTML-escaped.
- Cross-device redirect validation covers the commercial partition only:
  `{region}.signin.aws.amazon.com` with the `aws` region regex.
- The smoke script uses .NET `HttpWebRequest` with redirects disabled to read the 302 Location
  headers; bodies are raw UTF-8 bytes, never `ConvertTo-Json`.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
