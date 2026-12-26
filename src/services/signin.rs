//! AWS Sign-In OAuth authorization-code flow with PKCE, used by `aws login`.
//!
//! State lives in memory only. The consent path is `/_laws/signin/consent`; the
//! service endpoints and the cross-device confirmation page keep their AWS paths.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use rand::RngExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SAME_DEVICE_CLIENT: &str = "arn:aws:signin:::devtools/same-device";
const CROSS_DEVICE_CLIENT: &str = "arn:aws:signin:::devtools/cross-device";
const CONSENT_PATH: &str = "/_laws/signin/consent";
const CONFIRMATION_PATH: &str = "/v1/sessions/confirmation";
const ACCESS_TOKEN_TTL_SECONDS: i64 = 900;
const AUTHORIZATION_CODE_TTL_SECONDS: i64 = 300;
const REFRESH_TOKEN_TTL_SECONDS: i64 = 12 * 60 * 60;
const EXPIRED_TOKEN_TOMBSTONE_TTL_SECONDS: i64 = ACCESS_TOKEN_TTL_SECONDS;
const MAX_AUTHORIZATION_CODE_LENGTH: usize = 512;
const MAX_REDIRECT_URI_LENGTH: usize = 2048;
const MAX_RESOURCE_LENGTH: usize = 2048;
const MAX_REFRESH_TOKEN_LENGTH: usize = 2048;
const MAX_STATE_LENGTH: usize = 128;

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct PendingAuthorization {
    client_id: String,
    code_challenge: String,
    redirect_uri: String,
    resource: Option<String>,
    state: String,
    account_id: String,
    expires_at: i64,
}

#[derive(Clone)]
struct AuthorizationCodeRecord {
    client_id: String,
    code_challenge: String,
    redirect_uri: String,
    resource: Option<String>,
    account_id: String,
    expires_at: i64,
    expired_tombstone_until: Option<i64>,
}

#[derive(Clone)]
enum RefreshGrantRecord {
    Active {
        client_id: String,
        resource: Option<String>,
        account_id: String,
        expires_at: i64,
        replay: Option<(TokenResult, i64)>,
    },
    Expired {
        retained_until: i64,
    },
}

#[derive(Clone, Debug)]
struct TokenResult {
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    expires_in: i64,
    refresh_token: String,
    id_token: Option<String>,
}

#[derive(Default)]
struct SigninStore {
    pending: HashMap<String, PendingAuthorization>,
    codes: HashMap<String, AuthorizationCodeRecord>,
    refresh: HashMap<String, RefreshGrantRecord>,
}

pub struct SigninState {
    account_id: String,
    clock: Box<dyn Fn() -> i64 + Send + Sync>,
    store: Mutex<SigninStore>,
}

impl SigninState {
    pub fn new(
        account_id: impl Into<String>,
        clock: impl Fn() -> i64 + Send + Sync + 'static,
    ) -> Self {
        Self {
            account_id: account_id.into(),
            clock: Box::new(clock),
            store: Mutex::new(SigninStore::default()),
        }
    }

    pub fn system(account_id: impl Into<String>) -> Self {
        Self::new(account_id, || chrono::Utc::now().timestamp())
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
struct SigninError {
    error: String,
    message: String,
}

impl SigninError {
    fn new(error: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error: error.into(),
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum TokenKind {
    Validation,
    CodeExpired,
    RefreshExpired,
    UnsupportedGrant,
}

impl TokenKind {
    fn status(&self) -> u16 {
        match self {
            Self::Validation => 400,
            Self::CodeExpired | Self::RefreshExpired => 401,
            Self::UnsupportedGrant => 400,
        }
    }

    fn header_type(&self) -> Option<&'static str> {
        match self {
            Self::Validation => Some("ValidationException"),
            Self::CodeExpired | Self::RefreshExpired => Some("AccessDeniedException"),
            Self::UnsupportedGrant => None,
        }
    }

    fn body(&self) -> Value {
        match self {
            Self::Validation => json!({
                "error": "INVALID_REQUEST",
                "message": "The request is missing a required parameter, includes an invalid parameter value, or is otherwise malformed.",
            }),
            Self::CodeExpired => json!({
                "error": "AUTHCODE_EXPIRED",
                "message": "The authorization code is invalid or expired",
            }),
            Self::RefreshExpired => json!({
                "error": "TOKEN_EXPIRED",
                "message": "The refresh token is invalid or expired",
            }),
            Self::UnsupportedGrant => json!({
                "error": "unsupported_grant_type",
                "error_description": "The authorization grant type is not supported by the authorization server.",
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct TokenError(TokenKind);

enum ExchangeFailure {
    Signin(SigninError),
    Token(TokenKind),
}

// ---------------------------------------------------------------------------
// Authorization flow
// ---------------------------------------------------------------------------

impl SigninState {
    fn begin_authorization(
        &self,
        client_id: Option<&str>,
        code_challenge: Option<&str>,
        code_challenge_method: Option<&str>,
        redirect_uri: Option<&str>,
        response_type: Option<&str>,
        scope: Option<&str>,
        state: Option<&str>,
        resource: Option<&str>,
        request_origin: Option<&str>,
    ) -> Result<String, SigninError> {
        validate_client(client_id)?;
        if code_challenge_method != Some("SHA-256") {
            return Err(SigninError::new(
                "invalid_request",
                "code_challenge_method must be SHA-256",
            ));
        }
        if !is_valid_pkce_value(code_challenge) {
            return Err(SigninError::new(
                "invalid_request",
                "code_challenge must be 43-128 characters using the AWS PKCE alphabet",
            ));
        }
        if response_type != Some("code") || scope != Some("openid") {
            return Err(SigninError::new(
                "invalid_request",
                "response_type=code and scope=openid are required",
            ));
        }
        validate_redirect_uri(
            client_id.unwrap_or(""),
            redirect_uri,
            request_origin,
        )?;
        let state = match state {
            Some(value)
                if !value.is_empty() && value.chars().count() <= MAX_STATE_LENGTH =>
            {
                value
            }
            _ => {
                return Err(SigninError::new(
                    "invalid_request",
                    "state must be 1-128 characters",
                ))
            }
        };
        validate_optional_resource(resource)?;

        let now = self.now();
        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        store.pending.retain(|_, request| request.expires_at > now);
        let request_id = random_token(24);
        let pending = PendingAuthorization {
            client_id: client_id.unwrap_or("").to_owned(),
            code_challenge: code_challenge.unwrap_or("").to_owned(),
            redirect_uri: redirect_uri.unwrap_or("").to_owned(),
            resource: resource.map(str::to_owned),
            state: state.to_owned(),
            account_id: self.account_id.clone(),
            expires_at: now + AUTHORIZATION_CODE_TTL_SECONDS,
        };
        store.pending.insert(request_id.clone(), pending);
        Ok(request_id)
    }

    fn pending_authorization(
        &self,
        request_id: Option<&str>,
    ) -> Result<PendingAuthorization, SigninError> {
        let now = self.now();
        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let Some(request_id) = request_id.filter(|id| !id.trim().is_empty()) else {
            return Err(SigninError::new("invalid_request", "request_id is required"));
        };
        let Some(request) = store.pending.get(request_id).cloned() else {
            return Err(SigninError::new(
                "invalid_request",
                "The authorization request is invalid or expired",
            ));
        };
        if request.expires_at <= now {
            store.pending.remove(request_id);
            return Err(SigninError::new(
                "invalid_request",
                "The authorization request is invalid or expired",
            ));
        }
        Ok(request)
    }

    fn complete_authorization(&self, request_id: Option<&str>) -> Result<String, SigninError> {
        let now = self.now();
        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let request = consume_authorization_request(&mut store, request_id, now)?;
        cleanup_expired_authorization_codes(&mut store, now);
        let code = random_token(32);
        let redirect_uri = request.redirect_uri.clone();
        store.codes.insert(
            code.clone(),
            AuthorizationCodeRecord {
                client_id: request.client_id,
                code_challenge: request.code_challenge,
                redirect_uri: request.redirect_uri,
                resource: request.resource,
                account_id: request.account_id,
                expires_at: now + AUTHORIZATION_CODE_TTL_SECONDS,
                expired_tombstone_until: None,
            },
        );
        Ok(append_query(
            &redirect_uri,
            &[("code", code.as_str()), ("state", request.state.as_str())],
        ))
    }

    fn deny_authorization(&self, request_id: Option<&str>) -> Result<String, SigninError> {
        let now = self.now();
        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let request = consume_authorization_request(&mut store, request_id, now)?;
        Ok(append_query(
            &request.redirect_uri,
            &[("error", "access_denied"), ("state", request.state.as_str())],
        ))
    }

    // -----------------------------------------------------------------------
    // Token exchange
    // -----------------------------------------------------------------------

    fn exchange(
        &self,
        client_id: Option<&str>,
        grant_type: Option<&str>,
        code: Option<&str>,
        redirect_uri: Option<&str>,
        code_verifier: Option<&str>,
        refresh_token: Option<&str>,
        resource: Option<&str>,
    ) -> Result<TokenResult, TokenError> {
        let grant_type = grant_type.unwrap_or("");
        if grant_type != "authorization_code" && grant_type != "refresh_token" {
            return Err(TokenError(TokenKind::UnsupportedGrant));
        }
        let now = self.now();
        let outcome: Result<TokenResult, ExchangeFailure> = (|| {
            validate_client(client_id).map_err(ExchangeFailure::Signin)?;
            validate_optional_resource(resource).map_err(ExchangeFailure::Signin)?;
            if grant_type == "authorization_code" {
                self.exchange_code(client_id, code, redirect_uri, code_verifier, resource, now)
            } else {
                self.refresh(client_id, refresh_token, now)
            }
        })();
        outcome.map_err(|failure| match failure {
            ExchangeFailure::Token(kind) => TokenError(kind),
            ExchangeFailure::Signin(_) => TokenError(TokenKind::Validation),
        })
    }

    fn exchange_code(
        &self,
        client_id: Option<&str>,
        code: Option<&str>,
        redirect_uri: Option<&str>,
        code_verifier: Option<&str>,
        resource: Option<&str>,
        now: i64,
    ) -> Result<TokenResult, ExchangeFailure> {
        let code = match code {
            Some(value)
                if !value.is_empty()
                    && value.chars().count() <= MAX_AUTHORIZATION_CODE_LENGTH =>
            {
                value
            }
            _ => {
                return Err(ExchangeFailure::Signin(SigninError::new(
                    "invalid_request",
                    "code must be 1-512 characters",
                )))
            }
        };
        let redirect_uri = match redirect_uri {
            Some(value)
                if !value.is_empty()
                    && value.chars().count() <= MAX_REDIRECT_URI_LENGTH =>
            {
                value
            }
            _ => {
                return Err(ExchangeFailure::Signin(SigninError::new(
                    "invalid_request",
                    "redirect_uri must be 1-2048 characters",
                )))
            }
        };
        if !is_valid_pkce_value(code_verifier) {
            return Err(ExchangeFailure::Signin(SigninError::new(
                "invalid_request",
                "code_verifier must be 43-128 characters using the AWS PKCE alphabet",
            )));
        }
        let authorization = {
            let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
            claim_authorization_code(&mut store, code, now)?
        };
        if client_id != Some(authorization.client_id.as_str())
            || redirect_uri != authorization.redirect_uri
            || !matches_pkce(&authorization.code_challenge, code_verifier.unwrap_or(""))
        {
            return Err(ExchangeFailure::Signin(SigninError::new(
                "invalid_grant",
                "The authorization code is invalid or expired",
            )));
        }
        let effective_resource = resource.or(authorization.resource.as_deref());
        Ok(self.issue_tokens(
            client_id.unwrap_or(""),
            effective_resource,
            &authorization.account_id,
            true,
            now,
        ))
    }

    fn issue_tokens(
        &self,
        client_id: &str,
        resource: Option<&str>,
        account_id: &str,
        include_id_token: bool,
        now: i64,
    ) -> TokenResult {
        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        cleanup_expired_refresh_grants(&mut store, now, None);
        let refresh_token = store_refresh_grant(
            &mut store,
            client_id,
            resource,
            account_id,
            now + REFRESH_TOKEN_TTL_SECONDS,
        );
        issue_access_token(
            client_id,
            include_id_token,
            &refresh_token,
            account_id,
            now,
        )
    }

    fn refresh(
        &self,
        client_id: Option<&str>,
        refresh_token: Option<&str>,
        now: i64,
    ) -> Result<TokenResult, ExchangeFailure> {
        let refresh_token = match refresh_token {
            Some(value)
                if !value.is_empty()
                    && value.chars().count() <= MAX_REFRESH_TOKEN_LENGTH =>
            {
                value
            }
            _ => {
                return Err(ExchangeFailure::Signin(SigninError::new(
                    "invalid_request",
                    "refresh_token must be 1-2048 characters",
                )))
            }
        };
        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let current = store.refresh.get(refresh_token).cloned();
        let identity_matches = match &current {
            Some(RefreshGrantRecord::Active {
                client_id: existing,
                ..
            }) => client_id == Some(existing.as_str()),
            _ => false,
        };
        cleanup_expired_refresh_grants(
            &mut store,
            now,
            if identity_matches {
                Some(refresh_token)
            } else {
                None
            },
        );

        let Some(grant) = current else {
            return Err(ExchangeFailure::Signin(SigninError::new(
                "invalid_grant",
                "The refresh token is invalid or expired",
            )));
        };
        if let RefreshGrantRecord::Expired { retained_until } = &grant {
            if *retained_until > now {
                return Err(ExchangeFailure::Token(TokenKind::RefreshExpired));
            }
            store.refresh.remove(refresh_token);
            return Err(ExchangeFailure::Signin(SigninError::new(
                "invalid_grant",
                "The refresh token is invalid or expired",
            )));
        }
        if !identity_matches {
            return Err(ExchangeFailure::Signin(SigninError::new(
                "invalid_grant",
                "The refresh token is invalid or expired",
            )));
        }

        let (grant_client_id, grant_resource, grant_account_id, grant_expires_at) = match &grant {
            RefreshGrantRecord::Active {
                client_id,
                resource,
                account_id,
                expires_at,
                ..
            } => (client_id.clone(), resource.clone(), account_id.clone(), *expires_at),
            RefreshGrantRecord::Expired { .. } => unreachable!(),
        };
        if grant_expires_at <= now {
            let retained_until = grant_expires_at + EXPIRED_TOKEN_TOMBSTONE_TTL_SECONDS;
            if retained_until > now {
                store.refresh.insert(
                    refresh_token.to_owned(),
                    RefreshGrantRecord::Expired { retained_until },
                );
                return Err(ExchangeFailure::Token(TokenKind::RefreshExpired));
            }
            store.refresh.remove(refresh_token);
            return Err(ExchangeFailure::Token(TokenKind::Validation));
        }
        if let RefreshGrantRecord::Active {
            replay: Some((result, replay_expires_at)),
            ..
        } = &grant
        {
            if *replay_expires_at > now {
                return Ok(TokenResult {
                    expires_in: remaining_seconds(now, *replay_expires_at),
                    ..result.clone()
                });
            }
            store.refresh.remove(refresh_token);
            return Err(ExchangeFailure::Signin(SigninError::new(
                "invalid_grant",
                "The refresh token is invalid or expired",
            )));
        }

        let access_token_expires_at = now + ACCESS_TOKEN_TTL_SECONDS;
        let successor = store_refresh_grant(
            &mut store,
            &grant_client_id,
            grant_resource.as_deref(),
            &grant_account_id,
            grant_expires_at,
        );
        let result = issue_access_token(
            &grant_client_id,
            false,
            &successor,
            &grant_account_id,
            now,
        );
        store.refresh.insert(
            refresh_token.to_owned(),
            RefreshGrantRecord::Active {
                client_id: grant_client_id,
                resource: grant_resource,
                account_id: grant_account_id,
                expires_at: grant_expires_at,
                replay: Some((result.clone(), access_token_expires_at)),
            },
        );
        Ok(result)
    }
}

fn consume_authorization_request(
    store: &mut SigninStore,
    request_id: Option<&str>,
    now: i64,
) -> Result<PendingAuthorization, SigninError> {
    let Some(request_id) = request_id.filter(|id| !id.trim().is_empty()) else {
        return Err(SigninError::new("invalid_request", "request_id is required"));
    };
    match store.pending.remove(request_id) {
        Some(request) if request.expires_at > now => Ok(request),
        _ => Err(SigninError::new(
            "invalid_request",
            "The authorization request is invalid or expired",
        )),
    }
}

fn claim_authorization_code(
    store: &mut SigninStore,
    code: &str,
    now: i64,
) -> Result<AuthorizationCodeRecord, ExchangeFailure> {
    let Some(authorization) = store.codes.get(code).cloned() else {
        return Err(ExchangeFailure::Signin(SigninError::new(
            "invalid_grant",
            "The authorization code is invalid or expired",
        )));
    };
    if let Some(tombstone_until) = authorization.expired_tombstone_until {
        if tombstone_until > now {
            return Err(ExchangeFailure::Token(TokenKind::CodeExpired));
        }
        store.codes.remove(code);
        return Err(ExchangeFailure::Signin(SigninError::new(
            "invalid_grant",
            "The authorization code is invalid or expired",
        )));
    }
    if authorization.expires_at <= now {
        let tombstone_until = authorization.expires_at + EXPIRED_TOKEN_TOMBSTONE_TTL_SECONDS;
        if tombstone_until > now {
            store.codes.insert(
                code.to_owned(),
                AuthorizationCodeRecord {
                    expired_tombstone_until: Some(tombstone_until),
                    ..authorization
                },
            );
            return Err(ExchangeFailure::Token(TokenKind::CodeExpired));
        }
        store.codes.remove(code);
        return Err(ExchangeFailure::Token(TokenKind::Validation));
    }
    store.codes.remove(code);
    Ok(authorization)
}

fn cleanup_expired_authorization_codes(store: &mut SigninStore, now: i64) {
    let keys: Vec<String> = store.codes.keys().cloned().collect();
    for code in keys {
        let Some(record) = store.codes.get(&code).cloned() else {
            continue;
        };
        if let Some(tombstone_until) = record.expired_tombstone_until {
            if tombstone_until <= now {
                store.codes.remove(&code);
            }
            continue;
        }
        if record.expires_at <= now {
            let tombstone_until = record.expires_at + EXPIRED_TOKEN_TOMBSTONE_TTL_SECONDS;
            if tombstone_until > now {
                store.codes.insert(
                    code,
                    AuthorizationCodeRecord {
                        expired_tombstone_until: Some(tombstone_until),
                        ..record
                    },
                );
            } else {
                store.codes.remove(&code);
            }
        }
    }
}

fn cleanup_expired_refresh_grants(
    store: &mut SigninStore,
    now: i64,
    refresh_token_in_use: Option<&str>,
) {
    let keys: Vec<String> = store.refresh.keys().cloned().collect();
    for token in keys {
        if Some(token.as_str()) == refresh_token_in_use {
            continue;
        }
        let Some(grant) = store.refresh.get(&token).cloned() else {
            continue;
        };
        match grant {
            RefreshGrantRecord::Expired { retained_until } => {
                if retained_until <= now {
                    store.refresh.remove(&token);
                }
            }
            RefreshGrantRecord::Active {
                expires_at, replay, ..
            } => {
                let retention = replay
                    .as_ref()
                    .map(|(_, replay_expires_at)| expires_at.min(*replay_expires_at))
                    .unwrap_or(expires_at);
                if retention <= now {
                    if expires_at <= now {
                        let retained_until =
                            expires_at + EXPIRED_TOKEN_TOMBSTONE_TTL_SECONDS;
                        if retained_until > now {
                            store.refresh.insert(
                                token,
                                RefreshGrantRecord::Expired { retained_until },
                            );
                            continue;
                        }
                    }
                    store.refresh.remove(&token);
                }
            }
        }
    }
}

fn store_refresh_grant(
    store: &mut SigninStore,
    client_id: &str,
    resource: Option<&str>,
    account_id: &str,
    expires_at: i64,
) -> String {
    loop {
        let token = random_token(48);
        if !store.refresh.contains_key(&token) {
            store.refresh.insert(
                token.clone(),
                RefreshGrantRecord::Active {
                    client_id: client_id.to_owned(),
                    resource: resource.map(str::to_owned),
                    account_id: account_id.to_owned(),
                    expires_at,
                    replay: None,
                },
            );
            return token;
        }
    }
}

fn issue_access_token(
    client_id: &str,
    include_id_token: bool,
    refresh_token: &str,
    account_id: &str,
    issued_at: i64,
) -> TokenResult {
    let access_key_id = format!("ASIA{}", random_alphanumeric(16));
    let secret_access_key = random_alphanumeric(40);
    let session_token = random_alphanumeric(200);
    let principal_arn = format!("arn:aws:iam::{account_id}:root");
    let id_token =
        include_id_token.then(|| id_token(&principal_arn, account_id, client_id, issued_at));
    TokenResult {
        access_key_id,
        secret_access_key,
        session_token,
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        refresh_token: refresh_token.to_owned(),
        id_token,
    }
}

fn id_token(principal_arn: &str, account_id: &str, client_id: &str, issued_at: i64) -> String {
    let encode = |value: &Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_string(value).unwrap_or_default())
    };
    let header = encode(&json!({ "alg": "none", "typ": "JWT" }));
    let payload = encode(&json!({
        "iss": "https://signin.amazonaws.com",
        "sub": principal_arn,
        "aud": client_id,
        "aws_account_id": account_id,
        "iat": issued_at,
        "exp": issued_at + REFRESH_TOKEN_TTL_SECONDS,
    }));
    format!("{header}.{payload}.")
}

fn remaining_seconds(now: i64, expires_at: i64) -> i64 {
    (expires_at - now).clamp(1, ACCESS_TOKEN_TTL_SECONDS)
}

fn verification_code(code: Option<&str>, state: Option<&str>) -> Result<String, SigninError> {
    let code = match code {
        Some(value)
            if !value.is_empty()
                && value.chars().count() <= MAX_AUTHORIZATION_CODE_LENGTH =>
        {
            value
        }
        _ => {
            return Err(SigninError::new(
                "invalid_request",
                "The confirmation request is invalid",
            ))
        }
    };
    let state = match state {
        Some(value)
            if !value.is_empty() && value.chars().count() <= MAX_STATE_LENGTH =>
        {
            value
        }
        _ => {
            return Err(SigninError::new(
                "invalid_request",
                "The confirmation request is invalid",
            ))
        }
    };
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("state", state)
        .append_pair("code", code)
        .finish();
    Ok(base64::engine::general_purpose::STANDARD.encode(query.as_bytes()))
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

fn validate_client(client_id: Option<&str>) -> Result<(), SigninError> {
    match client_id {
        Some(SAME_DEVICE_CLIENT) | Some(CROSS_DEVICE_CLIENT) => Ok(()),
        _ => Err(SigninError::new(
            "invalid_client",
            "Unsupported AWS Sign-In client",
        )),
    }
}

fn is_valid_pkce_value(value: Option<&str>) -> bool {
    match value {
        Some(value) => {
            (43..=128).contains(&value.len())
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._~-".contains(c))
        }
        None => false,
    }
}

fn validate_optional_resource(resource: Option<&str>) -> Result<(), SigninError> {
    if let Some(resource) = resource {
        if resource.is_empty() || resource.chars().count() > MAX_RESOURCE_LENGTH {
            return Err(SigninError::new(
                "invalid_request",
                "resource must be 1-2048 characters when provided",
            ));
        }
    }
    Ok(())
}

struct ParsedUri<'a> {
    scheme: &'a str,
    host: Option<&'a str>,
    port: Option<u16>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
    userinfo: bool,
}

fn parse_uri(raw: &str) -> Option<ParsedUri<'_>> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return None;
    }
    let authority_end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let remainder = &rest[authority_end..];
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((_, host_port)) => (true, host_port),
        None => (false, authority),
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        let end = stripped.find(']')?;
        let host = &host_port[..end + 2];
        let after = &host_port[end + 2..];
        match after.strip_prefix(':') {
            Some(port_text) => (Some(host), Some(parse_port(port_text)?)),
            None if after.is_empty() => (Some(host), None),
            None => return None,
        }
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port_text)) => (
                if host.is_empty() { None } else { Some(host) },
                Some(parse_port(port_text)?),
            ),
            None => (
                if host_port.is_empty() {
                    None
                } else {
                    Some(host_port)
                },
                None,
            ),
        }
    };
    let (without_fragment, fragment) = match remainder.split_once('#') {
        Some((before, fragment)) => (before, Some(fragment)),
        None => (remainder, None),
    };
    let (path, query) = match without_fragment.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (without_fragment, None),
    };
    Some(ParsedUri {
        scheme,
        host,
        port,
        path,
        query,
        fragment,
        userinfo,
    })
}

fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() || !text.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok()
}

fn validate_redirect_uri(
    client_id: &str,
    redirect_uri: Option<&str>,
    request_origin: Option<&str>,
) -> Result<(), SigninError> {
    let Some(redirect_uri) = redirect_uri else {
        return Err(SigninError::new(
            "invalid_request",
            "redirect_uri must be 1-2048 characters",
        ));
    };
    if redirect_uri.is_empty() || redirect_uri.chars().count() > MAX_REDIRECT_URI_LENGTH {
        return Err(SigninError::new(
            "invalid_request",
            "redirect_uri must be 1-2048 characters",
        ));
    }
    let Some(uri) = parse_uri(redirect_uri) else {
        return Err(SigninError::new("invalid_request", "redirect_uri is invalid"));
    };
    let valid = if client_id == SAME_DEVICE_CLIENT {
        is_same_device_redirect(&uri)
    } else {
        is_cross_device_redirect(&uri) || is_own_confirmation_redirect(&uri, request_origin)
    };
    if !valid {
        return Err(SigninError::new(
            "invalid_request",
            "redirect_uri is invalid for the AWS Sign-In client",
        ));
    }
    Ok(())
}

fn is_same_device_redirect(uri: &ParsedUri<'_>) -> bool {
    uri.scheme.eq_ignore_ascii_case("http")
        && uri.host == Some("127.0.0.1")
        && uri.port.is_some_and(|port| port >= 1)
        && uri.path == "/oauth/callback"
        && uri.query.is_none()
        && uri.fragment.is_none()
        && !uri.userinfo
}

fn is_cross_device_redirect(uri: &ParsedUri<'_>) -> bool {
    uri.scheme.eq_ignore_ascii_case("https")
        && uri.port.is_none()
        && uri.path == CONFIRMATION_PATH
        && uri.query.is_none()
        && uri.fragment.is_none()
        && !uri.userinfo
        && uri.host.is_some_and(is_signin_host)
}

fn is_signin_host(host: &str) -> bool {
    let Some((region, rest)) = host.split_once('.') else {
        return false;
    };
    rest == "signin.aws.amazon.com" && is_commercial_region(region)
}

fn is_commercial_region(region: &str) -> bool {
    let mut parts = region.split('-');
    let Some(prefix) = parts.next() else {
        return false;
    };
    if !matches!(
        prefix,
        "us" | "eu" | "ap" | "sa" | "ca" | "me" | "af" | "il" | "mx"
    ) {
        return false;
    }
    let Some(middle) = parts.next() else {
        return false;
    };
    let Some(last) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    !middle.is_empty()
        && middle
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !last.is_empty()
        && last.chars().all(|c| c.is_ascii_digit())
}

fn effective_port(uri: &ParsedUri<'_>) -> u16 {
    uri.port.unwrap_or(if uri.scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    })
}

fn is_own_confirmation_redirect(uri: &ParsedUri<'_>, request_origin: Option<&str>) -> bool {
    let Some(origin) = request_origin.and_then(parse_uri) else {
        return false;
    };
    let (Some(uri_host), Some(origin_host)) = (uri.host, origin.host) else {
        return false;
    };
    uri.scheme.eq_ignore_ascii_case(origin.scheme)
        && uri_host.eq_ignore_ascii_case(origin_host)
        && effective_port(uri) == effective_port(&origin)
        && uri.path == CONFIRMATION_PATH
        && uri.query.is_none()
        && uri.fragment.is_none()
        && !uri.userinfo
}

fn matches_pkce(challenge: &str, verifier: &str) -> bool {
    let calculated = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    calculated.as_bytes() == challenge.as_bytes()
}

fn random_token(bytes: usize) -> String {
    let mut rng = rand::rng();
    let raw: Vec<u8> = (0..bytes).map(|_| rng.random_range(0..=255u8)).collect();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

fn random_alphanumeric(length: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::rng();
    (0..length)
        .map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())] as char)
        .collect()
}

fn url_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn append_query(redirect_uri: &str, pairs: &[(&str, &str)]) -> String {
    let mut result = String::from(redirect_uri);
    result.push(if redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    });
    for (index, (key, value)) in pairs.iter().enumerate() {
        if index > 0 {
            result.push('&');
        }
        result.push_str(&url_encode(key));
        result.push('=');
        result.push_str(&url_encode(value));
    }
    result
}

// ---------------------------------------------------------------------------
// HTTP layer
// ---------------------------------------------------------------------------

pub fn router(state: Arc<SigninState>) -> axum::Router {
    axum::Router::new()
        .route("/v1/authorize", axum::routing::get(authorize))
        .route(
            CONSENT_PATH,
            axum::routing::get(consent_page).post(consent_form),
        )
        .route(CONFIRMATION_PATH, axum::routing::get(confirmation_page))
        .route("/v1/token", axum::routing::post(token))
        .with_state(state)
}

async fn authorize(
    State(state): State<Arc<SigninState>>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let origin = request_origin(&headers);
    let result = state.begin_authorization(
        param(&params, "client_id"),
        param(&params, "code_challenge"),
        param(&params, "code_challenge_method"),
        param(&params, "redirect_uri"),
        param(&params, "response_type"),
        param(&params, "scope"),
        param(&params, "state"),
        param(&params, "resource"),
        origin.as_deref(),
    );
    match result {
        Ok(request_id) => {
            let query = form_urlencoded::Serializer::new(String::new())
                .append_pair("request_id", &request_id)
                .finish();
            redirect(&format!("{CONSENT_PATH}?{query}"))
        }
        Err(error) => json_answer(
            StatusCode::BAD_REQUEST,
            json!({ "error": error.error, "message": error.message }),
        ),
    }
}

async fn consent_page(
    State(state): State<Arc<SigninState>>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    match state.pending_authorization(param(&params, "request_id")) {
        Ok(request) => {
            let request_id = param(&params, "request_id").unwrap_or("");
            html_answer(StatusCode::OK, consent_html(&request.account_id, request_id))
        }
        Err(error) => html_error_page(&error.message),
    }
}

async fn consent_form(State(state): State<Arc<SigninState>>, body: Bytes) -> Response {
    let mut values: HashMap<String, String> = HashMap::new();
    for (key, value) in form_urlencoded::parse(&body) {
        values.insert(key.into_owned(), value.into_owned());
    }
    let action = values.get("action").map(String::as_str);
    if action != Some("continue") && action != Some("cancel") {
        return html_error_page("action must be continue or cancel");
    }
    let request_id = values.get("request_id").map(String::as_str);
    let outcome = if action == Some("cancel") {
        state.deny_authorization(request_id)
    } else {
        state.complete_authorization(request_id)
    };
    match outcome {
        Ok(location) => redirect(&location),
        Err(error) => html_error_page(&error.message),
    }
}

async fn confirmation_page(Query(params): Query<HashMap<String, String>>) -> Response {
    if params.contains_key("error") {
        return html_error_page(
            "The sign-in request was cancelled. Run aws login again to retry.",
        );
    }
    match verification_code(param(&params, "code"), param(&params, "state")) {
        Ok(code) => html_answer(StatusCode::OK, confirmation_html(&code)),
        Err(error) => html_error_page(&error.message),
    }
}

async fn token(
    State(state): State<Arc<SigninState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let Some(values) = parse_token_body(&body, content_type) else {
        return token_error_response(&TokenError(TokenKind::UnsupportedGrant));
    };
    let result = state.exchange(
        first_value(&values, &["clientId", "client_id"]),
        first_value(&values, &["grantType", "grant_type"]),
        values.get("code").map(String::as_str),
        first_value(&values, &["redirectUri", "redirect_uri"]),
        first_value(&values, &["codeVerifier", "code_verifier"]),
        first_value(&values, &["refreshToken", "refresh_token"]),
        values.get("resource").map(String::as_str),
    );
    match result {
        Ok(token) => json_answer(StatusCode::OK, token_body(&token)),
        Err(error) => token_error_response(&error),
    }
}

fn param<'a>(params: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    params.get(key).map(String::as_str)
}

fn request_origin(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .filter(|host| !host.is_empty())
        .map(|host| format!("http://{host}"))
}

fn first_value<'a>(values: &'a HashMap<String, String>, names: &[&str]) -> Option<&'a str> {
    for name in names {
        if let Some(value) = values.get(*name) {
            return Some(value.as_str());
        }
    }
    None
}

fn parse_token_body(body: &[u8], content_type: &str) -> Option<HashMap<String, String>> {
    let mut values = HashMap::new();
    if content_type.starts_with("application/x-www-form-urlencoded") {
        if body.is_empty() {
            return Some(values);
        }
        let text = std::str::from_utf8(body).ok()?;
        if text.trim().is_empty() {
            return Some(values);
        }
        for (key, value) in form_urlencoded::parse(body) {
            values.insert(key.into_owned(), value.into_owned());
        }
        return Some(values);
    }
    let text = std::str::from_utf8(body).ok()?;
    if text.is_empty() {
        return None;
    }
    let mut root: Value = serde_json::from_str(text).ok()?;
    if let Some(token_input) = root.get("tokenInput") {
        root = token_input.clone();
    }
    if let Some(object) = root.as_object() {
        for (key, value) in object {
            let text = match value {
                Value::String(value) => Some(value.clone()),
                Value::Number(value) => Some(value.to_string()),
                Value::Bool(value) => Some(value.to_string()),
                Value::Null => Some(String::new()),
                _ => None,
            };
            if let Some(text) = text {
                values.insert(key.clone(), text);
            }
        }
    }
    Some(values)
}

fn token_body(token: &TokenResult) -> Value {
    let mut body = json!({
        "accessToken": {
            "accessKeyId": token.access_key_id,
            "secretAccessKey": token.secret_access_key,
            "sessionToken": token.session_token,
        },
        "tokenType": "aws_sigv4",
        "expiresIn": token.expires_in,
        "refreshToken": token.refresh_token,
    });
    if let Some(id_token) = &token.id_token {
        body["idToken"] = json!(id_token);
    }
    body
}

fn token_error_response(error: &TokenError) -> Response {
    let kind = &error.0;
    let status = StatusCode::from_u16(kind.status()).unwrap_or(StatusCode::BAD_REQUEST);
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(kind_header) = kind.header_type() {
        builder = builder.header("X-Amzn-ErrorType", kind_header);
    }
    builder
        .body(axum::body::Body::from(
            serde_json::to_string(&kind.body()).unwrap_or_default(),
        ))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn json_answer(status: StatusCode, body: Value) -> Response {
    (status, axum::Json(body)).into_response()
}

fn redirect(location: &str) -> Response {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn html_answer(status: StatusCode, page: String) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("Referrer-Policy", "no-referrer")
        .header("X-Content-Type-Options", "nosniff")
        .header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        )
        .body(axum::body::Body::from(page))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const PAGE_STYLE: &str = "
    body { font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 2rem; color: #1f2933; background: #f5f7fa; }
    main { max-width: 32rem; margin: 0 auto; background: #ffffff; border: 1px solid #d9e2ec; border-radius: 8px; padding: 2rem; }
    h1 { margin-top: 0; font-size: 1.5rem; }
    .account, .verification-code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .verification-code { font-size: 1.25rem; word-break: break-all; padding: 1rem; background: #f0f4f8; border-radius: 6px; }
    .actions { display: flex; gap: 0.75rem; margin-top: 1.5rem; }
    button { min-height: 44px; padding: 0 1.25rem; border-radius: 6px; border: 1px solid #9fb3c8; background: #ffffff; color: #1f2933; font-size: 1rem; cursor: pointer; }
    button[value=\"continue\"] { background: #1f4e79; border-color: #1f4e79; color: #ffffff; }
    a { color: #1f4e79; }
";

fn consent_html(account_id: &str, request_id: &str) -> String {
    let account_id = escape_html(account_id);
    let request_id = escape_html(request_id);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>laws local sign-in</title>
  <style>{PAGE_STYLE}</style>
</head>
<body>
  <main>
    <h1>Sign in to laws</h1>
    <p>This local emulator is requesting temporary AWS credentials for account
      <span class="account">{account_id}</span>.</p>
    <p>No credentials leave this machine. Continuing creates a short-lived local session
      for the AWS CLI.</p>
    <form method="post" action="{CONSENT_PATH}">
      <input type="hidden" name="request_id" value="{request_id}">
      <div class="actions">
        <button type="submit" name="action" value="cancel">Cancel</button>
        <button type="submit" name="action" value="continue">Continue</button>
      </div>
    </form>
  </main>
</body>
</html>
"#
    )
}

fn confirmation_html(verification_code: &str) -> String {
    let verification_code = escape_html(verification_code);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>laws local sign-in</title>
  <style>{PAGE_STYLE}</style>
</head>
<body>
  <main>
    <h1>Verification code</h1>
    <p>Copy this code and paste it into the AWS CLI to finish signing in.</p>
    <p class="verification-code">{verification_code}</p>
  </main>
</body>
</html>
"#
    )
}

fn html_error_page(message: &str) -> Response {
    let message = escape_html(message);
    let page = format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>laws sign-in request error</title>
  <style>{PAGE_STYLE}</style>
</head>
<body>
  <main>
    <h1>laws sign-in request error</h1>
    <p>{message}</p>
    <p><a href="/">Return to laws</a></p>
  </main>
</body>
</html>
"#
    );
    html_answer(StatusCode::BAD_REQUEST, page)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    const REDIRECT: &str = "http://127.0.0.1:8400/oauth/callback";
    const CROSS_REDIRECT: &str =
        "https://us-east-1.signin.aws.amazon.com/v1/sessions/confirmation";

    fn fresh() -> (Arc<SigninState>, Arc<AtomicI64>) {
        let now = Arc::new(AtomicI64::new(1_800_000_000));
        let clock = now.clone();
        let state = Arc::new(SigninState::new("000000000000", move || {
            clock.load(Ordering::SeqCst)
        }));
        (state, now)
    }

    fn verifier() -> String {
        format!("verifier-{}", "a".repeat(34))
    }

    fn challenge(verifier: &str) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(verifier.as_bytes()))
    }

    fn begin_with(
        state: &SigninState,
        client: &str,
        redirect: &str,
        state_value: &str,
        origin: Option<&str>,
    ) -> Result<String, SigninError> {
        let verifier = verifier();
        state.begin_authorization(
            Some(client),
            Some(&challenge(&verifier)),
            Some("SHA-256"),
            Some(redirect),
            Some("code"),
            Some("openid"),
            Some(state_value),
            None,
            origin,
        )
    }

    fn query_param(location: &str, name: &str) -> Option<String> {
        let query = location.split_once('?').map(|(_, query)| query)?;
        form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    }

    fn issue_code(state: &SigninState) -> (String, String) {
        let verifier = verifier();
        let request_id =
            begin_with(state, SAME_DEVICE_CLIENT, REDIRECT, "state-1", None).expect("request");
        let location = state
            .complete_authorization(Some(&request_id))
            .expect("redirect");
        let code = query_param(&location, "code").expect("code in redirect");
        (code, verifier)
    }

    fn exchange_code(
        state: &SigninState,
        client: &str,
        code: &str,
        redirect: &str,
        verifier: &str,
    ) -> Result<TokenResult, TokenError> {
        state.exchange(
            Some(client),
            Some("authorization_code"),
            Some(code),
            Some(redirect),
            Some(verifier),
            None,
            None,
        )
    }

    #[test]
    fn authorize_consent_and_exchange_returns_tokens() {
        let (state, _) = fresh();
        let verifier = verifier();
        let request_id = state
            .begin_authorization(
                Some(SAME_DEVICE_CLIENT),
                Some(&challenge(&verifier)),
                Some("SHA-256"),
                Some(REDIRECT),
                Some("code"),
                Some("openid"),
                Some("state-1"),
                None,
                None,
            )
            .unwrap();
        let pending = state.pending_authorization(Some(&request_id)).unwrap();
        assert_eq!(pending.account_id, "000000000000");
        assert_eq!(pending.state, "state-1");

        let location = state.complete_authorization(Some(&request_id)).unwrap();
        assert!(location.starts_with(&format!("{REDIRECT}?")), "{location}");
        let code = query_param(&location, "code").unwrap();
        assert!(!code.is_empty());
        assert_eq!(query_param(&location, "state").as_deref(), Some("state-1"));

        let result = exchange_code(&state, SAME_DEVICE_CLIENT, &code, REDIRECT, &verifier)
            .expect("exchange");
        assert_eq!(result.expires_in, 900);
        assert_eq!(result.access_key_id.len(), 20);
        assert!(result.access_key_id.starts_with("ASIA"));
        assert!(result.access_key_id[4..]
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
        assert_eq!(result.secret_access_key.len(), 40);
        assert!(result.secret_access_key
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
        assert_eq!(result.session_token.len(), 200);
        assert!(!result.refresh_token.is_empty());
        assert!(result.refresh_token.len() <= MAX_REFRESH_TOKEN_LENGTH);
        let id_token = result.id_token.clone().expect("id token");
        let parts: Vec<&str> = id_token.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert!(parts[2].is_empty());
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .expect("payload base64url");
        let payload: Value = serde_json::from_slice(&payload).expect("payload json");
        assert_eq!(payload["aws_account_id"], "000000000000");
        assert_eq!(payload["aud"], SAME_DEVICE_CLIENT);
        assert_eq!(payload["sub"], "arn:aws:iam::000000000000:root");
        let body = token_body(&result);
        assert_eq!(body["tokenType"], "aws_sigv4");
        assert_eq!(body["expiresIn"], 900);
    }

    #[test]
    fn wrong_verifier_uses_up_the_code() {
        let (state, _) = fresh();
        let (code, right_verifier) = issue_code(&state);
        let wrong_verifier = "b".repeat(43);
        let first = exchange_code(&state, SAME_DEVICE_CLIENT, &code, REDIRECT, &wrong_verifier)
            .expect_err("wrong verifier must fail");
        assert_eq!(first, TokenError(TokenKind::Validation));
        assert_eq!(first.0.status(), 400);
        assert_eq!(first.0.header_type(), Some("ValidationException"));
        assert_eq!(first.0.body()["error"], "INVALID_REQUEST");

        let second = exchange_code(&state, SAME_DEVICE_CLIENT, &code, REDIRECT, &right_verifier)
            .expect_err("the first attempt consumed the code");
        assert_eq!(second.0, TokenKind::Validation);
    }

    #[test]
    fn denied_consent_redirects_with_access_denied() {
        let (state, _) = fresh();
        let request_id =
            begin_with(&state, SAME_DEVICE_CLIENT, REDIRECT, "state-7", None).unwrap();
        let location = state.deny_authorization(Some(&request_id)).unwrap();
        assert!(location.starts_with(&format!("{REDIRECT}?")), "{location}");
        assert_eq!(
            query_param(&location, "error").as_deref(),
            Some("access_denied")
        );
        assert_eq!(query_param(&location, "state").as_deref(), Some("state-7"));
        assert!(query_param(&location, "code").is_none());

        let after = state
            .complete_authorization(Some(&request_id))
            .expect_err("denied request is consumed");
        assert_eq!(after.error, "invalid_request");
        assert_eq!(after.message, "The authorization request is invalid or expired");
    }

    #[test]
    fn invalid_authorize_requests_do_not_redirect() {
        let (state, _) = fresh();
        let verifier = verifier();
        let challenge = challenge(&verifier);

        let bad_method = state
            .begin_authorization(
                Some(SAME_DEVICE_CLIENT),
                Some(&challenge),
                Some("S256"),
                Some(REDIRECT),
                Some("code"),
                Some("openid"),
                Some("state-1"),
                None,
                None,
            )
            .expect_err("S256 is not SHA-256");
        assert_eq!(bad_method.error, "invalid_request");
        assert_eq!(bad_method.message, "code_challenge_method must be SHA-256");

        let long_state = "a".repeat(129);
        let bad_state = state
            .begin_authorization(
                Some(SAME_DEVICE_CLIENT),
                Some(&challenge),
                Some("SHA-256"),
                Some(REDIRECT),
                Some("code"),
                Some("openid"),
                Some(&long_state),
                None,
                None,
            )
            .expect_err("129-character state");
        assert_eq!(bad_state.error, "invalid_request");
        assert_eq!(bad_state.message, "state must be 1-128 characters");

        let foreign = "https://evil.example.com/callback";
        let bad_redirect = state
            .begin_authorization(
                Some(SAME_DEVICE_CLIENT),
                Some(&challenge),
                Some("SHA-256"),
                Some(foreign),
                Some("code"),
                Some("openid"),
                Some("state-1"),
                None,
                None,
            )
            .expect_err("foreign redirect");
        assert_eq!(bad_redirect.error, "invalid_request");
        assert_eq!(
            bad_redirect.message,
            "redirect_uri is invalid for the AWS Sign-In client"
        );

        let bad_type = state
            .begin_authorization(
                Some(SAME_DEVICE_CLIENT),
                Some(&challenge),
                Some("SHA-256"),
                Some(REDIRECT),
                Some("token"),
                Some("openid"),
                Some("state-1"),
                None,
                None,
            )
            .expect_err("response_type must be code");
        assert_eq!(bad_type.error, "invalid_request");
        assert_eq!(
            bad_type.message,
            "response_type=code and scope=openid are required"
        );

        let bad_client = state
            .begin_authorization(
                Some("unknown-client"),
                Some(&challenge),
                Some("SHA-256"),
                Some(REDIRECT),
                Some("code"),
                Some("openid"),
                Some("state-1"),
                None,
                None,
            )
            .expect_err("unknown client");
        assert_eq!(bad_client.error, "invalid_client");
        assert_eq!(bad_client.message, "Unsupported AWS Sign-In client");

        assert!(state.store.lock().unwrap().pending.is_empty());

        // A cross-device redirect on the AWS Sign-In host is accepted.
        assert!(begin_with(
            &state,
            CROSS_DEVICE_CLIENT,
            CROSS_REDIRECT,
            "state-2",
            None
        )
        .is_ok());
        // So is the emulator's own confirmation page for the request origin.
        assert!(begin_with(
            &state,
            CROSS_DEVICE_CLIENT,
            "http://127.0.0.1:4623/v1/sessions/confirmation",
            "state-3",
            Some("http://127.0.0.1:4623")
        )
        .is_ok());
        // The same-device client refuses the cross-device redirect.
        assert_eq!(
            begin_with(&state, SAME_DEVICE_CLIENT, CROSS_REDIRECT, "state-4", None)
                .expect_err("same-device client")
                .message,
            "redirect_uri is invalid for the AWS Sign-In client"
        );
    }

    #[test]
    fn expired_code_is_refused() {
        let (state, clock) = fresh();
        let (code, verifier) = issue_code(&state);
        clock.fetch_add(301, Ordering::SeqCst);
        let result = exchange_code(&state, SAME_DEVICE_CLIENT, &code, REDIRECT, &verifier)
            .expect_err("expired code");
        assert_eq!(result.0, TokenKind::CodeExpired);
        assert_eq!(result.0.status(), 401);
        assert_eq!(result.0.header_type(), Some("AccessDeniedException"));
        assert_eq!(result.0.body()["error"], "AUTHCODE_EXPIRED");
        assert_eq!(
            result.0.body()["message"],
            "The authorization code is invalid or expired"
        );

        // Past the expired tombstone the code is wholly unknown again.
        clock.fetch_add(899, Ordering::SeqCst);
        let gone = exchange_code(&state, SAME_DEVICE_CLIENT, &code, REDIRECT, &verifier)
            .expect_err("tombstone expired");
        assert_eq!(gone.0, TokenKind::Validation);
    }

    #[test]
    fn code_is_single_use_and_bound_to_verifier() {
        let (state, _) = fresh();

        // Wrong client, everything else right: fails and consumes the code.
        let (code, verifier) = issue_code(&state);
        assert!(exchange_code(&state, CROSS_DEVICE_CLIENT, &code, REDIRECT, &verifier).is_err());
        assert_eq!(
            exchange_code(&state, SAME_DEVICE_CLIENT, &code, REDIRECT, &verifier)
                .expect_err("claimed by the wrong-client attempt")
                .0,
            TokenKind::Validation
        );

        // Wrong redirect, everything else right: fails and consumes the code.
        let (code, verifier) = issue_code(&state);
        let wrong_redirect = "http://127.0.0.1:9999/oauth/callback";
        assert!(exchange_code(
            &state,
            SAME_DEVICE_CLIENT,
            &code,
            wrong_redirect,
            &verifier
        )
        .is_err());
        assert_eq!(
            exchange_code(&state, SAME_DEVICE_CLIENT, &code, REDIRECT, &verifier)
                .expect_err("claimed by the wrong-redirect attempt")
                .0,
            TokenKind::Validation
        );

        // Wrong verifier, everything else right: fails and consumes the code.
        let (code, verifier) = issue_code(&state);
        let wrong_verifier = "c".repeat(43);
        assert!(exchange_code(
            &state,
            SAME_DEVICE_CLIENT,
            &code,
            REDIRECT,
            &wrong_verifier
        )
        .is_err());
        assert!(exchange_code(&state, SAME_DEVICE_CLIENT, &code, REDIRECT, &verifier).is_err());

        // Replay of a redeemed code fails.
        let (code, verifier) = issue_code(&state);
        assert!(exchange_code(&state, SAME_DEVICE_CLIENT, &code, REDIRECT, &verifier).is_ok());
        let replay = exchange_code(&state, SAME_DEVICE_CLIENT, &code, REDIRECT, &verifier)
            .expect_err("replay");
        assert_eq!(replay.0, TokenKind::Validation);
    }

    #[test]
    fn refresh_rotates_and_replays() {
        let (state, clock) = fresh();
        let (code, verifier) = issue_code(&state);
        let first = exchange_code(&state, SAME_DEVICE_CLIENT, &code, REDIRECT, &verifier).unwrap();
        let origin = clock.load(Ordering::SeqCst);

        clock.fetch_add(10, Ordering::SeqCst);
        let rotated = state
            .exchange(
                Some(SAME_DEVICE_CLIENT),
                Some("refresh_token"),
                None,
                None,
                None,
                Some(&first.refresh_token),
                None,
            )
            .expect("refresh");
        assert_eq!(rotated.expires_in, 900);
        assert_ne!(rotated.refresh_token, first.refresh_token);
        assert_ne!(rotated.access_key_id, first.access_key_id);
        assert!(rotated.id_token.is_none());

        // Replaying the old refresh token inside the access token lifetime
        // returns the same credentials with the remaining lifetime.
        clock.fetch_add(10, Ordering::SeqCst);
        let replay = state
            .exchange(
                Some(SAME_DEVICE_CLIENT),
                Some("refresh_token"),
                None,
                None,
                None,
                Some(&first.refresh_token),
                None,
            )
            .expect("replay");
        assert_eq!(replay.access_key_id, rotated.access_key_id);
        assert_eq!(replay.refresh_token, rotated.refresh_token);
        assert_eq!(replay.expires_in, 890);

        // The rotated token keeps working.
        let next = state
            .exchange(
                Some(SAME_DEVICE_CLIENT),
                Some("refresh_token"),
                None,
                None,
                None,
                Some(&rotated.refresh_token),
                None,
            )
            .expect("rotated token");
        assert_eq!(next.expires_in, 900);
        assert_ne!(next.refresh_token, rotated.refresh_token);

        // Past the replay window the old refresh token is refused.
        clock.fetch_add(901, Ordering::SeqCst);
        assert_eq!(
            state
                .exchange(
                    Some(SAME_DEVICE_CLIENT),
                    Some("refresh_token"),
                    None,
                    None,
                    None,
                    Some(&first.refresh_token),
                    None,
                )
                .expect_err("replay window ended")
                .0,
            TokenKind::Validation
        );

        // A different client cannot use the refresh token.
        assert_eq!(
            state
                .exchange(
                    Some(CROSS_DEVICE_CLIENT),
                    Some("refresh_token"),
                    None,
                    None,
                    None,
                    Some(&next.refresh_token),
                    None,
                )
                .expect_err("wrong client")
                .0,
            TokenKind::Validation
        );

        // Shortly after expiry the token reports TOKEN_EXPIRED.
        clock.store(
            origin + REFRESH_TOKEN_TTL_SECONDS + 10,
            Ordering::SeqCst,
        );
        let expired = state
            .exchange(
                Some(SAME_DEVICE_CLIENT),
                Some("refresh_token"),
                None,
                None,
                None,
                Some(&next.refresh_token),
                None,
            )
            .expect_err("expired refresh token");
        assert_eq!(expired.0, TokenKind::RefreshExpired);
        assert_eq!(expired.0.status(), 401);
        assert_eq!(expired.0.header_type(), Some("AccessDeniedException"));
        assert_eq!(expired.0.body()["error"], "TOKEN_EXPIRED");

        // Unsupported grant is an OAuth error without the modeled header.
        let unsupported = state
            .exchange(
                Some(SAME_DEVICE_CLIENT),
                Some("password"),
                None,
                None,
                None,
                None,
                None,
            )
            .expect_err("unsupported grant");
        assert_eq!(unsupported.0, TokenKind::UnsupportedGrant);
        assert_eq!(unsupported.0.header_type(), None);
        assert_eq!(unsupported.0.body()["error"], "unsupported_grant_type");
    }

    #[test]
    fn token_body_parsing_accepts_json_form_and_token_input() {
        let json_values = parse_token_body(
            br#"{"clientId":"a","grantType":"authorization_code","code":"c"}"#,
            "application/json",
        )
        .expect("json");
        assert_eq!(json_values.get("clientId").map(String::as_str), Some("a"));
        assert_eq!(
            json_values.get("grantType").map(String::as_str),
            Some("authorization_code")
        );

        let wrapped = parse_token_body(
            br#"{"tokenInput":{"client_id":"a","code":"c","n":5,"flag":true}}"#,
            "application/json",
        )
        .expect("tokenInput");
        assert_eq!(wrapped.get("client_id").map(String::as_str), Some("a"));
        assert_eq!(wrapped.get("n").map(String::as_str), Some("5"));
        assert_eq!(wrapped.get("flag").map(String::as_str), Some("true"));

        let form = parse_token_body(b"client_id=a&grant_type=refresh_token&refresh_token=r", "application/x-www-form-urlencoded; charset=utf-8")
            .expect("form");
        assert_eq!(form.get("client_id").map(String::as_str), Some("a"));
        assert_eq!(
            form.get("grant_type").map(String::as_str),
            Some("refresh_token")
        );

        assert!(parse_token_body(b"", "application/json").is_none());
        assert!(parse_token_body(b"not json", "application/json").is_none());
        assert!(parse_token_body(b"", "application/x-www-form-urlencoded").is_some());
    }

    #[test]
    fn confirmation_encodes_the_code_and_pages_escape_values() {
        let encoded = verification_code(Some("the-code"), Some("the state")).expect("code");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("base64");
        assert_eq!(String::from_utf8(decoded).unwrap(), "state=the+state&code=the-code");
        assert_eq!(
            verification_code(Some(""), Some("state")).unwrap_err().message,
            "The confirmation request is invalid"
        );

        assert_eq!(escape_html("<a href='x'>&\"</a>"), "&lt;a href=&#39;x&#39;&gt;&amp;&quot;&lt;/a&gt;");
        let consent = consent_html("000000000000", "<script>");
        assert!(consent.contains("&lt;script&gt;"));
        assert!(!consent.contains("<script>"));
        let page = confirmation_html("<code>");
        assert!(page.contains("&lt;code&gt;"));
        assert!(!page.contains("<code>"));
        let response = html_error_page("<bad>");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}
