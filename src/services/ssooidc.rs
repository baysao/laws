//! IAM Identity Center OIDC authorization server.
//!
//! Routed by path rather than `x-amz-target`: the AWS CLI registers a client,
//! starts a device authorization, polls `/token`, and opens `/device`, so these
//! endpoints must answer at the paths the registration response advertises.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use chrono::Utc;
use http::{header, HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::persistence::PersistedDashMap;

const CLIENT_SECRET_LIFETIME_SECONDS: i64 = 90 * 24 * 3600;
const DEVICE_CODE_LIFETIME_SECONDS: i64 = 600;
const DEVICE_POLL_INTERVAL_SECONDS: i64 = 5;
const AUTHORIZATION_CODE_LIFETIME_SECONDS: i64 = 600;
const ACCESS_TOKEN_LIFETIME_SECONDS: i64 = 3600;
const REFRESH_TOKEN_LIFETIME_SECONDS: i64 = 30 * 24 * 3600;

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RegisteredClient {
    pub client_id: String,
    pub client_secret: String,
    pub client_id_issued_at: i64,
    pub client_secret_expires_at: i64,
    #[serde(default)]
    pub client_name: String,
    #[serde(default)]
    pub client_type: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub issuer_url: String,
    #[serde(default)]
    pub entitled_application_arn: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub client_id: String,
    pub start_url: String,
    pub expires_at: i64,
    pub interval: i64,
    pub authorized: bool,
    pub last_poll_at: i64,
    /// The principal recorded when the device code was approved. Rows stored
    /// before this field existed default to empty.
    #[serde(default)]
    pub principal_id: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AuthorizationCode {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub expires_at: i64,
    pub principal_id: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TokenSession {
    pub access_token: String,
    pub refresh_token: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub access_expires_at: i64,
    pub refresh_expires_at: i64,
    pub principal_id: String,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

pub struct SsoOidcState {
    pub clients: PersistedDashMap<RegisteredClient>,
    pub device_authorizations: PersistedDashMap<DeviceAuthorization>,
    pub authorization_codes: PersistedDashMap<AuthorizationCode>,
    /// Holds two entries per session: `access:{token}` and `refresh:{token}`.
    pub token_sessions: PersistedDashMap<TokenSession>,
    base_url: String,
}

impl SsoOidcState {
    pub fn new(
        db: &Option<Arc<crate::persistence::SqliteStore>>,
        host: &str,
        port: u16,
    ) -> Self {
        // A wildcard bind address is not reachable from the client that talks to
        // this server, so advertise the loopback host instead.
        let host = match host {
            "0.0.0.0" | "::" | "[::]" | "" => "localhost",
            other => other,
        };
        Self {
            clients: PersistedDashMap::new("ssooidc_clients", db),
            device_authorizations: PersistedDashMap::new("ssooidc_device_authorizations", db),
            authorization_codes: PersistedDashMap::new("ssooidc_authorization_codes", db),
            token_sessions: PersistedDashMap::new("ssooidc_token_sessions", db),
            base_url: format!("http://{host}:{port}"),
        }
    }

    fn authorize_endpoint(&self) -> String {
        format!("{}/authorize", self.base_url)
    }

    fn token_endpoint(&self) -> String {
        format!("{}/token", self.base_url)
    }

    fn device_endpoint(&self) -> String {
        format!("{}/device", self.base_url)
    }

    /// The session behind a live access token, or `None` when the token is
    /// unknown or expired. An expired session is revoked before answering.
    pub fn access_token_session(&self, access_token: &str) -> Option<TokenSession> {
        let session = self
            .token_sessions
            .get(&format!("access:{access_token}"))
            .map(|entry| entry.value().clone())?;
        if session.access_expires_at <= now() {
            revoke_session(self, &session);
            return None;
        }
        Some(session)
    }

    /// Revokes an access token and its refresh token. False when the token is unknown.
    pub fn revoke_access_token(&self, access_token: &str) -> bool {
        let Some(session) = self
            .token_sessions
            .get(&format!("access:{access_token}"))
            .map(|entry| entry.value().clone())
        else {
            return false;
        };
        revoke_session(self, &session);
        true
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// An OAuth error response. AWS SDKs read the `error` member, but the CLI's
/// polling loop keys off `x-amzn-ErrorType`, so both must carry the code.
#[derive(Debug)]
pub struct OidcError {
    code: &'static str,
    status: StatusCode,
    description: String,
}

impl OidcError {
    fn new(code: &'static str, status: StatusCode, description: impl Into<String>) -> Self {
        Self {
            code,
            status,
            description: description.into(),
        }
    }

    fn invalid_request(description: impl Into<String>) -> Self {
        Self::new("invalid_request", StatusCode::BAD_REQUEST, description)
    }

    fn invalid_grant(description: impl Into<String>) -> Self {
        Self::new("invalid_grant", StatusCode::BAD_REQUEST, description)
    }

    fn invalid_client(description: impl Into<String>, status: StatusCode) -> Self {
        Self::new("invalid_client", status, description)
    }

    fn invalid_client_metadata(description: impl Into<String>) -> Self {
        Self::new(
            "invalid_client_metadata",
            StatusCode::BAD_REQUEST,
            description,
        )
    }

    fn invalid_scope(description: impl Into<String>) -> Self {
        Self::new("invalid_scope", StatusCode::BAD_REQUEST, description)
    }

    fn invalid_redirect_uri(description: impl Into<String>) -> Self {
        Self::new(
            "invalid_redirect_uri",
            StatusCode::BAD_REQUEST,
            description,
        )
    }

    fn unauthorized_client(description: impl Into<String>) -> Self {
        Self::new(
            "unauthorized_client",
            StatusCode::BAD_REQUEST,
            description,
        )
    }

    fn unsupported_grant_type(description: impl Into<String>) -> Self {
        Self::new(
            "unsupported_grant_type",
            StatusCode::BAD_REQUEST,
            description,
        )
    }

    fn expired_token(description: impl Into<String>) -> Self {
        Self::new("expired_token", StatusCode::BAD_REQUEST, description)
    }

    fn authorization_pending(description: impl Into<String>) -> Self {
        Self::new(
            "authorization_pending",
            StatusCode::BAD_REQUEST,
            description,
        )
    }

    fn slow_down(description: impl Into<String>) -> Self {
        Self::new("slow_down", StatusCode::BAD_REQUEST, description)
    }
}

/// `authorization_pending` becomes `AuthorizationPendingException`.
fn exception_name(code: &str) -> String {
    if code == "server_error" {
        return "InternalServerException".to_string();
    }
    let mut name = String::new();
    for part in code.split('_') {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            name.extend(first.to_uppercase());
            name.push_str(chars.as_str());
        }
    }
    name.push_str("Exception");
    name
}

impl IntoResponse for OidcError {
    fn into_response(self) -> Response {
        let body = json!({
            "error": self.code,
            "error_description": self.description,
        });
        let mut response = (self.status, axum::Json(body)).into_response();
        if let Ok(value) = HeaderValue::from_str(&exception_name(self.code)) {
            response.headers_mut().insert("x-amzn-ErrorType", value);
        }
        response
    }
}

type OidcResult = Result<Response, OidcError>;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<SsoOidcState>) -> axum::Router {
    axum::Router::new()
        .route("/client/register", axum::routing::post(register_client))
        .route(
            "/device_authorization",
            axum::routing::post(start_device_authorization),
        )
        .route("/token", axum::routing::post(create_token))
        .route("/device", axum::routing::get(device_authorize))
        .route("/authorize", axum::routing::get(authorize))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn json_response(body: Value) -> Response {
    (StatusCode::OK, axum::Json(body)).into_response()
}

/// A UUID without dashes: 32 lower-case hex characters.
fn hex32() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn hex64() -> String {
    format!("{}{}", hex32(), hex32())
}

fn user_code() -> String {
    let raw = hex32().to_uppercase();
    format!("{}-{}", &raw[0..4], &raw[4..8])
}

fn now() -> i64 {
    Utc::now().timestamp()
}

/// Parses a request body as JSON, tolerating a missing content type.
fn parse_body(bytes: &[u8]) -> Result<Value, OidcError> {
    if bytes.is_empty() {
        return Ok(Value::Object(Default::default()));
    }
    serde_json::from_slice(bytes)
        .map_err(|e| OidcError::invalid_request(format!("Malformed JSON body: {e}")))
}

fn required_string(body: &Value, field: &str) -> Result<String, OidcError> {
    match body.get(field) {
        None | Some(Value::Null) => Err(OidcError::invalid_request(format!(
            "{field} is required"
        ))),
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(OidcError::invalid_request(format!(
            "{field} must be a string"
        ))),
    }
}

fn optional_string(body: &Value, field: &str) -> Result<Option<String>, OidcError> {
    match body.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(OidcError::invalid_request(format!(
            "{field} must be a string"
        ))),
    }
}

fn optional_string_list(body: &Value, field: &str) -> Result<Vec<String>, OidcError> {
    match body.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::String(value) => Ok(value.clone()),
                _ => Err(OidcError::invalid_request(format!(
                    "{field} must contain strings"
                ))),
            })
            .collect(),
        Some(_) => Err(OidcError::invalid_request(format!(
            "{field} must be an array"
        ))),
    }
}

/// `arn:{partition}:sso::{account}:application/{instance}/{application}`
fn entitled_application_arn_is_valid(arn: &str) -> bool {
    let mut parts = arn.splitn(6, ':');
    let matches = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    );
    let (Some("arn"), Some(partition), Some("sso"), Some(""), Some(account)) = matches else {
        return false;
    };
    if partition.is_empty() || account.len() != 12 || !account.chars().all(|c| c.is_ascii_digit())
    {
        return false;
    }
    let Some(resource) = parts.next() else {
        return false;
    };
    let Some((instance, application)) = resource
        .strip_prefix("application/")
        .and_then(|rest| rest.split_once('/'))
    else {
        return false;
    };
    let instance_ok = instance
        .strip_prefix("ins-")
        .or_else(|| instance.strip_prefix("ssoins-"))
        .map(|rest| {
            rest.len() == 16
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        })
        .unwrap_or(false);
    let application_ok = application
        .strip_prefix("apl-")
        .map(|rest| rest.len() == 16 && rest.chars().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or(false);
    instance_ok && application_ok
}

fn supported_grant(grant: &str) -> bool {
    matches!(
        grant,
        "authorization_code" | DEVICE_GRANT | "refresh_token"
    )
}

/// Resolves a client and checks its secret, mirroring the CLI's assumptions:
/// a missing id is a caller mistake (400), a wrong secret is an auth failure
/// (401).
fn require_client_credentials(
    state: &SsoOidcState,
    client_id: &str,
    client_secret: &str,
) -> Result<RegisteredClient, OidcError> {
    if client_id.is_empty() {
        return Err(OidcError::invalid_client(
            "clientId is required",
            StatusCode::BAD_REQUEST,
        ));
    }
    let Some(client) = state.clients.get(client_id) else {
        return Err(OidcError::invalid_client(
            "Client not found",
            StatusCode::UNAUTHORIZED,
        ));
    };
    let client = client.clone();
    if client.client_secret != client_secret
        || (client.client_secret_expires_at != 0 && client.client_secret_expires_at <= now())
    {
        return Err(OidcError::invalid_client(
            "Client credentials are invalid or expired",
            StatusCode::UNAUTHORIZED,
        ));
    }
    Ok(client)
}

/// An explicit grant-type list is a restriction; an empty one means the client
/// did not narrow anything.
fn client_allows_grant(client: &RegisteredClient, grant: &str) -> bool {
    client.grant_types.is_empty() || client.grant_types.iter().any(|g| g == grant)
}

fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    let digest = Sha256::digest(verifier.as_bytes());
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    encoded == challenge
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Issues an access/refresh pair and stores both lookup keys.
fn issue_tokens(
    state: &SsoOidcState,
    client_id: &str,
    scopes: Vec<String>,
    principal_id: &str,
    with_refresh: bool,
) -> Value {
    let issued_at = now();
    let access_token = hex64();
    let refresh_token = if with_refresh { hex64() } else { String::new() };
    let session = TokenSession {
        access_token: access_token.clone(),
        refresh_token: refresh_token.clone(),
        client_id: client_id.to_string(),
        scopes,
        access_expires_at: issued_at + ACCESS_TOKEN_LIFETIME_SECONDS,
        refresh_expires_at: issued_at + REFRESH_TOKEN_LIFETIME_SECONDS,
        principal_id: principal_id.to_string(),
    };
    state
        .token_sessions
        .insert(format!("access:{access_token}"), session.clone());
    if with_refresh {
        state
            .token_sessions
            .insert(format!("refresh:{refresh_token}"), session);
    }

    let mut body = json!({
        "accessToken": access_token,
        "expiresIn": ACCESS_TOKEN_LIFETIME_SECONDS,
        "tokenType": "Bearer",
    });
    if with_refresh {
        body["refreshToken"] = json!(refresh_token);
    }
    body
}

fn revoke_session(state: &SsoOidcState, session: &TokenSession) {
    state
        .token_sessions
        .remove(&format!("access:{}", session.access_token));
    if !session.refresh_token.is_empty() {
        state
            .token_sessions
            .remove(&format!("refresh:{}", session.refresh_token));
    }
}

// ---------------------------------------------------------------------------
// POST /client/register
// ---------------------------------------------------------------------------

async fn register_client(
    State(state): State<Arc<SsoOidcState>>,
    body: axum::body::Bytes,
) -> OidcResult {
    let body = parse_body(&body)?;

    let client_name = required_string(&body, "clientName")?;
    if client_name.is_empty() {
        return Err(OidcError::invalid_client_metadata(
            "clientName must not be empty",
        ));
    }
    let client_type = required_string(&body, "clientType")?;
    if client_type != "public" {
        return Err(OidcError::invalid_client_metadata(
            "clientType must be public",
        ));
    }

    let scopes = optional_string_list(&body, "scopes")?;
    if scopes.iter().any(|s| s.is_empty()) {
        return Err(OidcError::invalid_scope(
            "scopes must contain non-empty strings",
        ));
    }
    let redirect_uris = optional_string_list(&body, "redirectUris")?;
    if redirect_uris.iter().any(|u| u.is_empty()) {
        return Err(OidcError::invalid_redirect_uri(
            "redirectUris must contain non-empty strings",
        ));
    }
    let grant_types = optional_string_list(&body, "grantTypes")?;
    for grant in &grant_types {
        if !supported_grant(grant) {
            return Err(OidcError::unsupported_grant_type(format!(
                "Unsupported grant type: {grant}"
            )));
        }
    }
    let issuer_url = optional_string(&body, "issuerUrl")?.unwrap_or_default();
    if body.get("issuerUrl").is_some() && issuer_url.is_empty() {
        return Err(OidcError::invalid_client_metadata(
            "issuerUrl must not be empty",
        ));
    }
    let entitled_application_arn =
        optional_string(&body, "entitledApplicationArn")?.unwrap_or_default();
    if !entitled_application_arn.is_empty()
        && !entitled_application_arn_is_valid(&entitled_application_arn)
    {
        return Err(OidcError::invalid_client_metadata(
            "entitledApplicationArn is invalid",
        ));
    }

    let issued_at = now();
    let client = RegisteredClient {
        client_id: hex32(),
        client_secret: hex64(),
        client_id_issued_at: issued_at,
        client_secret_expires_at: issued_at + CLIENT_SECRET_LIFETIME_SECONDS,
        client_name,
        client_type,
        scopes,
        redirect_uris,
        grant_types,
        issuer_url,
        entitled_application_arn,
    };

    let response = json!({
        "clientId": client.client_id,
        "clientSecret": client.client_secret,
        "clientIdIssuedAt": client.client_id_issued_at,
        "clientSecretExpiresAt": client.client_secret_expires_at,
        "authorizationEndpoint": state.authorize_endpoint(),
        "tokenEndpoint": state.token_endpoint(),
    });

    state.clients.insert(client.client_id.clone(), client);
    Ok(json_response(response))
}

// ---------------------------------------------------------------------------
// POST /device_authorization
// ---------------------------------------------------------------------------

async fn start_device_authorization(
    State(state): State<Arc<SsoOidcState>>,
    body: axum::body::Bytes,
) -> OidcResult {
    let body = parse_body(&body)?;

    let client_id = required_string(&body, "clientId")?;
    let client_secret = required_string(&body, "clientSecret")?;
    let start_url = required_string(&body, "startUrl")?;
    if start_url.is_empty() {
        return Err(OidcError::invalid_request("startUrl must not be empty"));
    }

    let client = require_client_credentials(&state, &client_id, &client_secret)?;
    if client.client_type != "public" {
        return Err(OidcError::unauthorized_client(
            "Client is not a public client",
        ));
    }
    if !client_allows_grant(&client, DEVICE_GRANT) {
        return Err(OidcError::unauthorized_client(
            "Client is not registered for the device code grant",
        ));
    }

    let authorization = DeviceAuthorization {
        device_code: hex64(),
        user_code: user_code(),
        client_id: client.client_id.clone(),
        start_url,
        expires_at: now() + DEVICE_CODE_LIFETIME_SECONDS,
        interval: DEVICE_POLL_INTERVAL_SECONDS,
        authorized: false,
        last_poll_at: 0,
        principal_id: String::new(),
    };

    let response = json!({
        "deviceCode": authorization.device_code,
        "userCode": authorization.user_code,
        "verificationUri": state.device_endpoint(),
        "verificationUriComplete": format!(
            "{}?user_code={}",
            state.device_endpoint(),
            percent_encode(&authorization.user_code)
        ),
        "expiresIn": DEVICE_CODE_LIFETIME_SECONDS,
        "interval": DEVICE_POLL_INTERVAL_SECONDS,
    });

    state
        .device_authorizations
        .insert(authorization.device_code.clone(), authorization);
    Ok(json_response(response))
}

// ---------------------------------------------------------------------------
// POST /token
// ---------------------------------------------------------------------------

async fn create_token(State(state): State<Arc<SsoOidcState>>, body: axum::body::Bytes) -> OidcResult {
    let body = parse_body(&body)?;

    let client_id = required_string(&body, "clientId")?;
    let client_secret = required_string(&body, "clientSecret")?;
    let grant_type = required_string(&body, "grantType")?;

    let client = require_client_credentials(&state, &client_id, &client_secret)?;

    if !supported_grant(&grant_type) {
        return Err(OidcError::unsupported_grant_type(format!(
            "Unsupported grant type: {grant_type}"
        )));
    }
    if !client_allows_grant(&client, &grant_type) {
        return Err(OidcError::unauthorized_client(
            "Client is not registered for this grant type",
        ));
    }

    match grant_type.as_str() {
        DEVICE_GRANT => token_from_device_code(&state, &client, &body),
        "authorization_code" => token_from_authorization_code(&state, &client, &body),
        "refresh_token" => token_from_refresh_token(&state, &client, &body),
        _ => Err(OidcError::unsupported_grant_type(format!(
            "Unsupported grant type: {grant_type}"
        ))),
    }
}

fn token_from_device_code(
    state: &SsoOidcState,
    client: &RegisteredClient,
    body: &Value,
) -> OidcResult {
    let device_code = required_string(body, "deviceCode")?;

    let Some(entry) = state.device_authorizations.get(&device_code) else {
        return Err(OidcError::invalid_grant("Device code is invalid"));
    };
    let mut authorization = entry.clone();
    drop(entry);

    if authorization.client_id != client.client_id {
        return Err(OidcError::invalid_grant(
            "Device code belongs to another client",
        ));
    }

    let current = now();
    if authorization.expires_at <= current {
        state.device_authorizations.remove(&device_code);
        return Err(OidcError::expired_token("Device code has expired"));
    }

    if authorization.authorized {
        state.device_authorizations.remove(&device_code);
        let tokens = issue_tokens(
            state,
            &client.client_id,
            client.scopes.clone(),
            &authorization.principal_id,
            true,
        );
        return Ok(json_response(tokens));
    }

    // Record the poll before answering, so an immediate retry trips `slow_down`
    // the way the CLI's backoff expects.
    let first_poll = authorization.last_poll_at == 0;
    let too_soon =
        !first_poll && current - authorization.last_poll_at < authorization.interval;
    authorization.last_poll_at = current;
    state
        .device_authorizations
        .insert(device_code.clone(), authorization);

    if too_soon {
        return Err(OidcError::slow_down("Token polling is too frequent"));
    }
    Err(OidcError::authorization_pending(
        "Device authorization is pending",
    ))
}

fn token_from_authorization_code(
    state: &SsoOidcState,
    client: &RegisteredClient,
    body: &Value,
) -> OidcResult {
    let code = required_string(body, "code")?;
    let code_verifier = required_string(body, "codeVerifier")?;
    let redirect_uri = required_string(body, "redirectUri")?;

    let Some(entry) = state.authorization_codes.get(&code) else {
        return Err(OidcError::invalid_grant("Authorization code is invalid"));
    };
    let authorization = entry.clone();
    drop(entry);

    if authorization.expires_at <= now() {
        state.authorization_codes.remove(&code);
        return Err(OidcError::expired_token("Authorization code has expired"));
    }

    if authorization.client_id != client.client_id
        || authorization.redirect_uri != redirect_uri
        || !pkce_matches(&code_verifier, &authorization.code_challenge)
    {
        return Err(OidcError::invalid_grant(
            "Authorization code validation failed",
        ));
    }

    state.authorization_codes.remove(&code);
    let tokens = issue_tokens(
        state,
        &client.client_id,
        client.scopes.clone(),
        &authorization.principal_id,
        true,
    );
    Ok(json_response(tokens))
}

fn token_from_refresh_token(
    state: &SsoOidcState,
    client: &RegisteredClient,
    body: &Value,
) -> OidcResult {
    let refresh_token = required_string(body, "refreshToken")?;

    let Some(entry) = state.token_sessions.get(&format!("refresh:{refresh_token}")) else {
        return Err(OidcError::invalid_grant("Refresh token is invalid"));
    };
    let session = entry.clone();
    drop(entry);

    if session.client_id != client.client_id {
        return Err(OidcError::invalid_grant(
            "Refresh token belongs to another client",
        ));
    }

    if session.refresh_expires_at <= now() {
        revoke_session(state, &session);
        return Err(OidcError::expired_token("Refresh token has expired"));
    }

    revoke_session(state, &session);
    let tokens = issue_tokens(
        state,
        &client.client_id,
        session.scopes,
        &session.principal_id,
        true,
    );
    Ok(json_response(tokens))
}

// ---------------------------------------------------------------------------
// GET /device
// ---------------------------------------------------------------------------

async fn device_authorize(
    State(state): State<Arc<SsoOidcState>>,
    Query(params): Query<HashMap<String, String>>,
) -> OidcResult {
    let Some(user_code) = params.get("user_code") else {
        return Err(OidcError::invalid_request("user_code is required"));
    };
    if user_code.is_empty() {
        return Err(OidcError::invalid_request("user_code is required"));
    }

    let device_code = state
        .device_authorizations
        .iter()
        .find(|entry| entry.value().user_code.eq_ignore_ascii_case(user_code))
        .map(|entry| entry.key().clone());

    let Some(device_code) = device_code else {
        return Err(OidcError::invalid_grant("User code is invalid"));
    };
    let Some(entry) = state.device_authorizations.get(&device_code) else {
        return Err(OidcError::invalid_grant("User code is invalid"));
    };
    let expires_at = entry.value().expires_at;
    let authorized_code = entry.value().user_code.clone();
    drop(entry);

    if expires_at <= now() {
        state.device_authorizations.remove(&device_code);
        return Err(OidcError::expired_token("Device code has expired"));
    }

    if let Some(mut entry) = state.device_authorizations.get_mut(&device_code) {
        entry.authorized = true;
        entry.principal_id = params.get("principal_id").cloned().unwrap_or_default();
    }

    Ok(json_response(json!({
        "status": "authorized",
        "userCode": authorized_code,
    })))
}

// ---------------------------------------------------------------------------
// GET /authorize
// ---------------------------------------------------------------------------

async fn authorize(
    State(state): State<Arc<SsoOidcState>>,
    Query(params): Query<HashMap<String, String>>,
) -> OidcResult {
    let response_type = params
        .get("response_type")
        .cloned()
        .unwrap_or_else(|| "code".to_string());
    if response_type != "code" {
        return Err(OidcError::invalid_request("response_type must be code"));
    }

    let code_challenge_method = params
        .get("code_challenge_method")
        .cloned()
        .unwrap_or_else(|| "S256".to_string());
    if code_challenge_method != "S256" {
        return Err(OidcError::invalid_request(
            "code_challenge_method must be S256",
        ));
    }

    let client_id = params.get("client_id").cloned().unwrap_or_default();
    let client_secret = params.get("client_secret").cloned().unwrap_or_default();
    let client = require_client_credentials(&state, &client_id, &client_secret)?;

    let redirect_uri = params.get("redirect_uri").cloned().unwrap_or_default();
    if redirect_uri.is_empty() {
        return Err(OidcError::invalid_redirect_uri("redirect_uri is required"));
    }
    if !client.redirect_uris.is_empty() && !client.redirect_uris.contains(&redirect_uri) {
        return Err(OidcError::invalid_redirect_uri(
            "Redirect URI is not registered",
        ));
    }

    let code_challenge = params.get("code_challenge").cloned().unwrap_or_default();
    if code_challenge.is_empty() {
        return Err(OidcError::invalid_request("code_challenge is required"));
    }

    let authorization = AuthorizationCode {
        code: hex64(),
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.clone(),
        code_challenge,
        expires_at: now() + AUTHORIZATION_CODE_LIFETIME_SECONDS,
        principal_id: params.get("principal_id").cloned().unwrap_or_default(),
    };
    let code = authorization.code.clone();
    state.authorization_codes.insert(code.clone(), authorization);

    let separator = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut location = format!("{redirect_uri}{separator}code={}", percent_encode(&code));
    if let Some(state_param) = params.get("state") {
        location.push_str(&format!("&state={}", percent_encode(state_param)));
    }

    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, location)
        .body(axum::body::Body::empty())
        .map_err(|e| OidcError::new("server_error", StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> SsoOidcState {
        SsoOidcState::new(&None, "0.0.0.0", 4566)
    }

    fn register(state: &SsoOidcState) -> RegisteredClient {
        let client = RegisteredClient {
            client_id: hex32(),
            client_secret: hex64(),
            client_id_issued_at: now(),
            client_secret_expires_at: now() + CLIENT_SECRET_LIFETIME_SECONDS,
            client_name: "test".into(),
            client_type: "public".into(),
            scopes: vec!["sso:account:access".into()],
            redirect_uris: vec!["http://127.0.0.1/callback".into()],
            grant_types: vec![DEVICE_GRANT.into(), "refresh_token".into()],
            issuer_url: String::new(),
            entitled_application_arn: String::new(),
        };
        state.clients.insert(client.client_id.clone(), client.clone());
        client
    }

    fn issue_device_code(state: &SsoOidcState, client: &RegisteredClient) -> String {
        let authorization = DeviceAuthorization {
            device_code: hex64(),
            user_code: user_code(),
            client_id: client.client_id.clone(),
            start_url: "https://example.awsapps.com/start".into(),
            expires_at: now() + DEVICE_CODE_LIFETIME_SECONDS,
            interval: DEVICE_POLL_INTERVAL_SECONDS,
            authorized: false,
            last_poll_at: 0,
            principal_id: String::new(),
        };
        let code = authorization.device_code.clone();
        state
            .device_authorizations
            .insert(code.clone(), authorization);
        code
    }

    #[test]
    fn base_url_advertises_loopback_for_wildcard_bind() {
        assert_eq!(state().token_endpoint(), "http://localhost:4566/token");
        let bound = SsoOidcState::new(&None, "127.0.0.1", 8080);
        assert_eq!(bound.authorize_endpoint(), "http://127.0.0.1:8080/authorize");
    }

    #[test]
    fn exception_names_follow_the_aws_convention() {
        assert_eq!(exception_name("authorization_pending"), "AuthorizationPendingException");
        assert_eq!(exception_name("slow_down"), "SlowDownException");
        assert_eq!(exception_name("invalid_client"), "InvalidClientException");
        assert_eq!(exception_name("server_error"), "InternalServerException");
    }

    #[test]
    fn entitled_application_arn_needs_the_documented_shape() {
        assert!(entitled_application_arn_is_valid(
            "arn:aws:sso::000000000000:application/ssoins-1234abcd5678ef90/apl-1234567890abcdef"
        ));
        assert!(!entitled_application_arn_is_valid("arn:aws:sso::000000000000:application/x/y"));
        assert!(!entitled_application_arn_is_valid(""));
    }

    #[test]
    fn pkce_uses_unpadded_base64url_sha256() {
        // RFC 7636 appendix B vector.
        assert!(pkce_matches(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!pkce_matches("wrong", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    }

    #[test]
    fn credentials_fail_after_the_secret_expires() {
        let state = state();
        let mut client = register(&state);
        client.client_secret_expires_at = now() - 1;
        state.clients.insert(client.client_id.clone(), client.clone());
        let error = require_client_credentials(&state, &client.client_id, &client.client_secret)
            .expect_err("expired secret must be rejected");
        assert_eq!(error.code, "invalid_client");
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn unknown_client_is_rejected_before_the_secret_is_compared() {
        let state = state();
        let error = require_client_credentials(&state, "missing", "secret")
            .expect_err("unknown client must be rejected");
        assert_eq!(error.code, "invalid_client");
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);

        let error = require_client_credentials(&state, "", "secret")
            .expect_err("blank client id must be rejected");
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn device_polling_reports_pending_then_slow_down() {
        let state = state();
        let client = register(&state);
        let device_code = issue_device_code(&state, &client);
        let body = json!({ "deviceCode": device_code });

        let first = token_from_device_code(&state, &client, &body)
            .expect_err("an unapproved device code must not issue tokens");
        assert_eq!(first.code, "authorization_pending");
        let pending = token_from_device_code(&state, &client, &body)
            .expect_err("second poll inside the interval must slow down");
        assert_eq!(pending.code, "slow_down");
    }

    #[test]
    fn device_code_expiry_removes_the_record() {
        let state = state();
        let client = register(&state);
        let device_code = issue_device_code(&state, &client);
        if let Some(mut entry) = state.device_authorizations.get_mut(&device_code) {
            entry.expires_at = now() - 1;
        }
        let error = token_from_device_code(&state, &client, &json!({ "deviceCode": device_code }))
            .expect_err("expired code must fail");
        assert_eq!(error.code, "expired_token");
        assert!(state.device_authorizations.get(&device_code).is_none());
    }

    #[test]
    fn device_code_belongs_to_one_client() {
        let state = state();
        let owner = register(&state);
        let other = register(&state);
        let device_code = issue_device_code(&state, &owner);
        let error = token_from_device_code(&state, &other, &json!({ "deviceCode": device_code }))
            .expect_err("another client's code must be rejected");
        assert_eq!(error.code, "invalid_grant");
    }

    #[test]
    fn refresh_rotation_revokes_the_previous_pair() {
        let state = state();
        let client = register(&state);
        let issued = issue_tokens(&state, &client.client_id, vec![], "", true);
        let refresh = issued["refreshToken"].as_str().unwrap().to_string();
        let previous_access = issued["accessToken"].as_str().unwrap().to_string();

        let rotated = token_from_refresh_token(&state, &client, &json!({ "refreshToken": refresh }))
            .expect("rotation must succeed");
        assert_eq!(rotated.status(), StatusCode::OK);

        assert!(state
            .token_sessions
            .get(&format!("refresh:{refresh}"))
            .is_none());
        assert!(state
            .token_sessions
            .get(&format!("access:{previous_access}"))
            .is_none());

        let replay = token_from_refresh_token(&state, &client, &json!({ "refreshToken": refresh }))
            .expect_err("a used refresh token must not rotate again");
        assert_eq!(replay.code, "invalid_grant");
    }

    #[test]
    fn authorization_code_rejects_a_pkce_mismatch_and_keeps_the_code() {
        let state = state();
        let client = register(&state);
        let code = hex64();
        state.authorization_codes.insert(
            code.clone(),
            AuthorizationCode {
                code: code.clone(),
                client_id: client.client_id.clone(),
                redirect_uri: "http://127.0.0.1/callback".into(),
                code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
                expires_at: now() + AUTHORIZATION_CODE_LIFETIME_SECONDS,
                principal_id: String::new(),
            },
        );

        let error = token_from_authorization_code(
            &state,
            &client,
            &json!({
                "code": code,
                "codeVerifier": "wrong",
                "redirectUri": "http://127.0.0.1/callback",
            }),
        )
        .expect_err("mismatched verifier must fail");
        assert_eq!(error.code, "invalid_grant");
        assert!(state.authorization_codes.contains_key(&code));
    }

    #[test]
    fn authorization_code_success_consumes_the_code() {
        let state = state();
        let client = register(&state);
        let code = hex64();
        state.authorization_codes.insert(
            code.clone(),
            AuthorizationCode {
                code: code.clone(),
                client_id: client.client_id.clone(),
                redirect_uri: "http://127.0.0.1/callback".into(),
                code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
                expires_at: now() + AUTHORIZATION_CODE_LIFETIME_SECONDS,
                principal_id: String::new(),
            },
        );

        token_from_authorization_code(
            &state,
            &client,
            &json!({
                "code": code,
                "codeVerifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                "redirectUri": "http://127.0.0.1/callback",
            }),
        )
        .expect("valid verifier must issue tokens");
        assert!(!state.authorization_codes.contains_key(&code));
    }

    #[test]
    fn explicit_grant_types_restrict_the_client() {
        let state = state();
        let mut client = register(&state);
        client.grant_types = vec!["authorization_code".into()];
        assert!(!client_allows_grant(&client, DEVICE_GRANT));
        assert!(client_allows_grant(&client, "authorization_code"));

        client.grant_types.clear();
        assert!(client_allows_grant(&client, DEVICE_GRANT));
    }

    #[test]
    fn redirect_encoding_escapes_the_code_and_state() {
        assert_eq!(percent_encode("a b/c"), "a%20b%2Fc");
        assert_eq!(percent_encode("abc-123_x.y~z"), "abc-123_x.y~z");
    }
}
