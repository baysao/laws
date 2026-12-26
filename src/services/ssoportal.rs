//! IAM Identity Center portal endpoints: accounts, roles, role credentials and logout.
//!
//! Requests carry an OIDC access token in `x-amz-sso_bearer_token`; the token's
//! session names the principal whose account assignments are resolved.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde_json::json;

use crate::error::LawsError;

use super::sso::{self, AccountAssignment, SsoState};
use super::ssooidc::{SsoOidcState, TokenSession};

const BEARER_HEADER: &str = "x-amz-sso_bearer_token";
const UPPER_ALPHANUMERIC: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const SECRET_CHARACTERS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// ---------------------------------------------------------------------------
// State and router
// ---------------------------------------------------------------------------

pub struct SsoPortalState {
    oidc: Arc<SsoOidcState>,
    sso: Arc<SsoState>,
}

impl SsoPortalState {
    pub fn new(oidc: Arc<SsoOidcState>, sso: Arc<SsoState>) -> Self {
        Self { oidc, sso }
    }
}

pub fn router(state: Arc<SsoPortalState>) -> axum::Router {
    axum::Router::new()
        .route("/logout", axum::routing::post(logout))
        .route(
            "/federation/credentials",
            axum::routing::get(role_credentials),
        )
        .route("/assignment/roles", axum::routing::get(list_roles))
        .route("/assignment/accounts", axum::routing::get(list_accounts))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn logout(State(state): State<Arc<SsoPortalState>>, headers: HeaderMap) -> Response {
    match logout_inner(&state, bearer_token(&headers)) {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn role_credentials(
    State(state): State<Arc<SsoPortalState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    match credentials_inner(&state, bearer_token(&headers), &params) {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn list_roles(
    State(state): State<Arc<SsoPortalState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    match list_roles_inner(&state, bearer_token(&headers), &params) {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn list_accounts(
    State(state): State<Arc<SsoPortalState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    match list_accounts_inner(&state, bearer_token(&headers), &params) {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(BEARER_HEADER)
        .and_then(|value| value.to_str().ok())
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn logout_inner(state: &SsoPortalState, token: Option<&str>) -> Result<Response, LawsError> {
    require_portal_session(state, token)?;
    if let Some(token) = token {
        state.oidc.revoke_access_token(token);
    }
    Ok(StatusCode::OK.into_response())
}

fn list_accounts_inner(
    state: &SsoPortalState,
    token: Option<&str>,
    params: &HashMap<String, String>,
) -> Result<Response, LawsError> {
    let session = require_portal_session(state, token)?;
    let assignments = portal_assignments_for_user(state, &session.principal_id)?;
    let mut accounts: Vec<String> = Vec::new();
    for assignment in &assignments {
        if !accounts.contains(&assignment.target_id) {
            accounts.push(assignment.target_id.clone());
        }
    }
    accounts.sort();
    let (start, limit) = page_params(params)?;
    let (page, next_token) = page_items(accounts, start, limit);
    let nodes: Vec<serde_json::Value> = page
        .iter()
        .map(|account_id| json!({ "accountId": account_id }))
        .collect();
    let mut body = json!({ "accountList": nodes });
    if let Some(next_token) = next_token {
        body["nextToken"] = json!(next_token);
    }
    Ok(json_response(body))
}

fn list_roles_inner(
    state: &SsoPortalState,
    token: Option<&str>,
    params: &HashMap<String, String>,
) -> Result<Response, LawsError> {
    let session = require_portal_session(state, token)?;
    let account_id = query_account_id(params)?;
    let assignments = portal_assignments_for_user(state, &session.principal_id)?;
    let mut seen: HashSet<String> = HashSet::new();
    let mut roles: Vec<(String, String)> = Vec::new();
    for assignment in &assignments {
        if assignment.target_id != account_id {
            continue;
        }
        if !seen.insert(assignment.permission_set_arn.clone()) {
            continue;
        }
        let permission_set = sso::resolve_permission_set(&state.sso, &assignment.permission_set_arn)?;
        roles.push((permission_set.name, assignment.target_id.clone()));
    }
    roles.sort();
    let (start, limit) = page_params(params)?;
    let (page, next_token) = page_items(roles, start, limit);
    let nodes: Vec<serde_json::Value> = page
        .iter()
        .map(|(role_name, account_id)| json!({ "accountId": account_id, "roleName": role_name }))
        .collect();
    let mut body = json!({ "roleList": nodes });
    if let Some(next_token) = next_token {
        body["nextToken"] = json!(next_token);
    }
    Ok(json_response(body))
}

fn credentials_inner(
    state: &SsoPortalState,
    token: Option<&str>,
    params: &HashMap<String, String>,
) -> Result<Response, LawsError> {
    let session = require_portal_session(state, token)?;
    let account_id = query_account_id(params)?;
    let role_name = params.get("role_name").map(String::as_str).unwrap_or("");
    if role_name.trim().is_empty() {
        return Err(invalid_request("roleName is required."));
    }

    let assignments = portal_assignments_for_user(state, &session.principal_id)?;
    let mut matched: Option<(String, sso::PermissionSet)> = None;
    for assignment in &assignments {
        if assignment.target_id != account_id {
            continue;
        }
        let permission_set = sso::resolve_permission_set(&state.sso, &assignment.permission_set_arn)?;
        if permission_set.name == role_name {
            matched = Some((assignment.permission_set_arn.clone(), permission_set));
            break;
        }
    }
    let Some((permission_set_arn, permission_set)) = matched else {
        return Err(role_not_found());
    };
    if !state
        .sso
        .permission_set_provisionings
        .contains_key(&format!("{permission_set_arn}::{account_id}"))
    {
        return Err(not_found(
            "Provision the permission set before requesting credentials.",
        ));
    }

    let duration = sso::duration_seconds(&permission_set.session_duration).unwrap_or(3600);
    let expiration = chrono::Utc::now().timestamp_millis() + duration * 1000;
    let access_key_id = format!("ASIA{}", random_string(UPPER_ALPHANUMERIC, 16));
    let secret_access_key = random_string(SECRET_CHARACTERS, 40);
    let session_token = random_string(SECRET_CHARACTERS, 200);
    Ok(json_response(json!({
        "roleCredentials": {
            "accessKeyId": access_key_id,
            "expiration": expiration,
            "secretAccessKey": secret_access_key,
            "sessionToken": session_token,
        }
    })))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn json_response(body: serde_json::Value) -> Response {
    axum::Json(body).into_response()
}

fn invalid_request(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "InvalidRequestException",
        status: 400,
        message: message.into(),
    }
}

fn unauthorized(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "UnauthorizedException",
        status: 401,
        message: message.into(),
    }
}

fn not_found(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status: 404,
        message: message.into(),
    }
}

fn role_not_found() -> LawsError {
    not_found("The requested account role is not assigned to this user.")
}

fn require_portal_session(
    state: &SsoPortalState,
    token: Option<&str>,
) -> Result<TokenSession, LawsError> {
    let Some(token) = token.filter(|value| !value.trim().is_empty()) else {
        return Err(unauthorized("The access token is missing or invalid."));
    };
    let Some(session) = state.oidc.access_token_session(token) else {
        return Err(unauthorized(
            "The access token is missing, invalid, or expired.",
        ));
    };
    if session.principal_id.trim().is_empty() {
        return Err(unauthorized(
            "The access token is not associated with an authenticated user.",
        ));
    }
    Ok(session)
}

/// Direct USER assignments for the principal. Group assignments need
/// identity-store memberships, which laws does not model.
fn portal_assignments_for_user(
    state: &SsoPortalState,
    principal_id: &str,
) -> Result<Vec<AccountAssignment>, LawsError> {
    sso::validate_principal_id(principal_id)?;
    let mut assignments: Vec<AccountAssignment> = state
        .sso
        .account_assignments
        .iter()
        .map(|entry| entry.value().clone())
        .filter(|assignment| assignment.target_type == "AWS_ACCOUNT")
        .filter(|assignment| {
            assignment.principal_type == "USER" && assignment.principal_id == principal_id
        })
        .collect();
    assignments.sort_by(|a, b| {
        a.target_id
            .cmp(&b.target_id)
            .then_with(|| a.permission_set_arn.cmp(&b.permission_set_arn))
            .then_with(|| a.principal_type.cmp(&b.principal_type))
            .then_with(|| a.principal_id.cmp(&b.principal_id))
    });
    Ok(assignments)
}

fn query_account_id(params: &HashMap<String, String>) -> Result<&str, LawsError> {
    match params.get("account_id") {
        Some(value) if value.len() == 12 && value.chars().all(|c| c.is_ascii_digit()) => Ok(value),
        _ => Err(invalid_request(
            "accountId must be a 12-digit AWS account identifier.",
        )),
    }
}

fn page_params(params: &HashMap<String, String>) -> Result<(usize, usize), LawsError> {
    let max = match params.get("max_result") {
        None => None,
        Some(raw) if raw.trim().is_empty() => None,
        Some(raw) => Some(
            raw.parse::<i32>()
                .map_err(|_| invalid_request("maxResults must be an integer."))?,
        ),
    };
    let limit = match max {
        None => 100,
        Some(value) if value < 1 || value > 100 => {
            return Err(invalid_request("maxResults must be between 1 and 100"))
        }
        Some(value) => value as usize,
    };
    let start = match params.get("next_token") {
        None => 0,
        Some(raw) if raw.is_empty() => 0,
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| invalid_request("Invalid nextToken."))?,
    };
    Ok((start, limit))
}

fn page_items<T>(items: Vec<T>, start: usize, limit: usize) -> (Vec<T>, Option<String>) {
    let total = items.len();
    let start = start.min(total);
    let end = (start + limit).min(total);
    let page = items.into_iter().skip(start).take(end - start).collect();
    let next_token = if end < total {
        Some(end.to_string())
    } else {
        None
    };
    (page, next_token)
}

fn random_string(characters: &str, length: usize) -> String {
    use rand::RngExt;
    let characters: Vec<char> = characters.chars().collect();
    let mut rng = rand::rng();
    (0..length)
        .map(|_| characters[rng.random_range(0..characters.len())])
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::sso::handle_request as sso_call;
    use serde_json::Value;

    const USER_ONE: &str = "8c1f2b7e-0000-0000-0000-000000000001";
    const USER_TWO: &str = "8c1f2b7e-0000-0000-0000-000000000002";
    const GROUP: &str = "8c1f2b7e-0000-0000-0000-000000000003";
    const ACCOUNT_ONE: &str = "111122223333";
    const ACCOUNT_TWO: &str = "444455556666";

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    fn fresh() -> Arc<SsoPortalState> {
        let sso = Arc::new(SsoState::new(&None));
        let oidc = Arc::new(SsoOidcState::new(&None, "127.0.0.1", 4566));
        Arc::new(SsoPortalState::new(oidc, sso))
    }

    async fn sso_request(state: &SsoPortalState, action: &str, payload: Value) -> (u16, Value) {
        let response = sso_call(&state.sso, &format!("SWBExternalService.{action}"), &payload).await;
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn instance_arn(state: &SsoPortalState) -> String {
        state
            .sso
            .instances
            .iter()
            .next()
            .map(|entry| entry.value().instance_arn.clone())
            .expect("bootstrap instance")
    }

    async fn permission_set(state: &SsoPortalState, name: &str) -> String {
        let (status, created) = sso_request(
            state,
            "CreatePermissionSet",
            json!({ "InstanceArn": instance_arn(state), "Name": name }),
        )
        .await;
        assert_eq!(status, 200, "CreatePermissionSet: {created}");
        created["PermissionSet"]["PermissionSetArn"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn assign(
        state: &SsoPortalState,
        permission_set_arn: &str,
        principal_id: &str,
        principal_type: &str,
        account_id: &str,
    ) {
        let (status, created) = sso_request(
            state,
            "CreateAccountAssignment",
            json!({
                "InstanceArn": instance_arn(state),
                "PermissionSetArn": permission_set_arn,
                "PrincipalId": principal_id,
                "PrincipalType": principal_type,
                "TargetId": account_id,
                "TargetType": "AWS_ACCOUNT",
            }),
        )
        .await;
        assert_eq!(status, 200, "CreateAccountAssignment: {created}");
    }

    fn token_for(state: &SsoPortalState, principal_id: &str, expires_in: i64) -> String {
        let token = format!("token-{}", uuid::Uuid::new_v4());
        let refresh = format!("refresh-{}", uuid::Uuid::new_v4());
        let session = TokenSession {
            access_token: token.clone(),
            refresh_token: refresh.clone(),
            client_id: "client".to_owned(),
            scopes: Vec::new(),
            access_expires_at: now() + expires_in,
            refresh_expires_at: now() + expires_in,
            principal_id: principal_id.to_owned(),
        };
        state
            .oidc
            .token_sessions
            .insert(format!("access:{token}"), session.clone());
        state
            .oidc
            .token_sessions
            .insert(format!("refresh:{refresh}"), session);
        token
    }

    async fn answer(result: Result<Response, LawsError>) -> (u16, Value) {
        let response = match result {
            Ok(response) => response,
            Err(error) => error.into_response(),
        };
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[tokio::test]
    async fn accounts_and_roles_follow_only_the_users_assignments() {
        let state = fresh();
        let admin = permission_set(&state, "Admin").await;
        let read_only = permission_set(&state, "ReadOnly").await;
        assign(&state, &admin, USER_ONE, "USER", ACCOUNT_ONE).await;
        assign(&state, &read_only, USER_ONE, "USER", ACCOUNT_TWO).await;
        assign(&state, &read_only, USER_TWO, "USER", ACCOUNT_ONE).await;

        let token = token_for(&state, USER_ONE, 3600);
        let (status, accounts) = answer(list_accounts_inner(&state, Some(&token), &params(&[]))).await;
        assert_eq!(status, 200, "{accounts}");
        assert_eq!(
            accounts["accountList"],
            json!([{ "accountId": ACCOUNT_ONE }, { "accountId": ACCOUNT_TWO }])
        );

        let (status, roles) = answer(list_roles_inner(
            &state,
            Some(&token),
            &params(&[("account_id", ACCOUNT_ONE)]),
        ))
        .await;
        assert_eq!(status, 200, "{roles}");
        assert_eq!(
            roles["roleList"],
            json!([{ "accountId": ACCOUNT_ONE, "roleName": "Admin" }])
        );
        let (_, roles) = answer(list_roles_inner(
            &state,
            Some(&token),
            &params(&[("account_id", ACCOUNT_TWO)]),
        ))
        .await;
        assert_eq!(
            roles["roleList"],
            json!([{ "accountId": ACCOUNT_TWO, "roleName": "ReadOnly" }])
        );
    }

    #[tokio::test]
    async fn role_credentials_have_the_documented_shapes() {
        let state = fresh();
        let admin = permission_set(&state, "Admin").await;
        assign(&state, &admin, USER_ONE, "USER", ACCOUNT_ONE).await;
        let token = token_for(&state, USER_ONE, 3600);

        let before = chrono::Utc::now().timestamp_millis();
        let (status, body) = answer(credentials_inner(
            &state,
            Some(&token),
            &params(&[("account_id", ACCOUNT_ONE), ("role_name", "Admin")]),
        ))
        .await;
        assert_eq!(status, 200, "{body}");
        let after = chrono::Utc::now().timestamp_millis();
        let credentials = &body["roleCredentials"];

        let access_key_id = credentials["accessKeyId"].as_str().unwrap();
        assert_eq!(access_key_id.len(), 20);
        assert!(access_key_id.starts_with("ASIA"));
        assert!(access_key_id[4..]
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));

        let secret = credentials["secretAccessKey"].as_str().unwrap();
        assert_eq!(secret.len(), 40);
        assert!(secret
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/'));

        let session_token = credentials["sessionToken"].as_str().unwrap();
        assert_eq!(session_token.len(), 200);
        assert!(session_token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/'));

        let expiration = credentials["expiration"].as_i64().unwrap();
        assert!(
            expiration >= before + 3600 * 1000 - 5 && expiration <= after + 3600 * 1000 + 5,
            "expiration {expiration} not within an hour of {before}..{after}"
        );
    }

    #[tokio::test]
    async fn unassigned_role_is_not_found() {
        let state = fresh();
        let admin = permission_set(&state, "Admin").await;
        assign(&state, &admin, USER_ONE, "USER", ACCOUNT_ONE).await;
        let token = token_for(&state, USER_ONE, 3600);

        let (status, body) = answer(credentials_inner(
            &state,
            Some(&token),
            &params(&[("account_id", ACCOUNT_ONE), ("role_name", "Missing")]),
        ))
        .await;
        assert_eq!(status, 404, "{body}");
        assert_eq!(body["__type"], json!("ResourceNotFoundException"));
        assert_eq!(
            body["message"],
            json!("The requested account role is not assigned to this user.")
        );

        let (status, body) = answer(credentials_inner(
            &state,
            Some(&token),
            &params(&[("account_id", "bad"), ("role_name", "Admin")]),
        ))
        .await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["__type"], json!("InvalidRequestException"));
        assert_eq!(
            body["message"],
            json!("accountId must be a 12-digit AWS account identifier.")
        );

        let (status, body) = answer(credentials_inner(
            &state,
            Some(&token),
            &params(&[("account_id", ACCOUNT_ONE)]),
        ))
        .await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["__type"], json!("InvalidRequestException"));
        assert_eq!(body["message"], json!("roleName is required."));
    }

    #[tokio::test]
    async fn bad_tokens_are_unauthorized() {
        let state = fresh();
        let (status, body) = answer(list_accounts_inner(&state, None, &params(&[]))).await;
        assert_eq!(status, 401, "{body}");
        assert_eq!(body["__type"], json!("UnauthorizedException"));
        assert_eq!(
            body["message"],
            json!("The access token is missing or invalid.")
        );

        let (status, body) = answer(list_accounts_inner(&state, Some("unknown"), &params(&[]))).await;
        assert_eq!(status, 401, "{body}");
        assert_eq!(body["__type"], json!("UnauthorizedException"));
        assert_eq!(
            body["message"],
            json!("The access token is missing, invalid, or expired.")
        );

        let expired = token_for(&state, USER_ONE, -10);
        let (status, body) = answer(list_accounts_inner(&state, Some(&expired), &params(&[]))).await;
        assert_eq!(status, 401, "{body}");
        assert_eq!(
            body["message"],
            json!("The access token is missing, invalid, or expired.")
        );
        assert!(!state
            .oidc
            .token_sessions
            .contains_key(&format!("access:{expired}")));

        let anonymous = token_for(&state, "", 3600);
        let (status, body) =
            answer(list_accounts_inner(&state, Some(&anonymous), &params(&[]))).await;
        assert_eq!(status, 401, "{body}");
        assert_eq!(
            body["message"],
            json!("The access token is not associated with an authenticated user.")
        );
    }

    #[tokio::test]
    async fn logout_revokes_the_token() {
        let state = fresh();
        let token = token_for(&state, USER_ONE, 3600);
        let (status, _) = answer(logout_inner(&state, Some(&token))).await;
        assert_eq!(status, 200);

        let (status, body) = answer(list_accounts_inner(&state, Some(&token), &params(&[]))).await;
        assert_eq!(status, 401, "{body}");
        assert_eq!(body["__type"], json!("UnauthorizedException"));
        assert!(state
            .oidc
            .token_sessions
            .iter()
            .all(|entry| entry.value().access_token != token));
    }

    #[tokio::test]
    async fn token_sees_only_its_own_assignments() {
        let state = fresh();
        let admin = permission_set(&state, "Admin").await;
        let read_only = permission_set(&state, "ReadOnly").await;
        assign(&state, &admin, USER_ONE, "USER", ACCOUNT_ONE).await;
        assign(&state, &read_only, USER_ONE, "USER", ACCOUNT_TWO).await;
        assign(&state, &read_only, USER_TWO, "USER", ACCOUNT_ONE).await;
        assign(&state, &admin, USER_TWO, "USER", ACCOUNT_TWO).await;
        assign(&state, &admin, GROUP, "GROUP", ACCOUNT_TWO).await;
        assign(&state, &read_only, GROUP, "GROUP", ACCOUNT_ONE).await;

        let one = token_for(&state, USER_ONE, 3600);
        let (status, accounts) = answer(list_accounts_inner(&state, Some(&one), &params(&[]))).await;
        assert_eq!(status, 200, "{accounts}");
        assert_eq!(
            accounts["accountList"],
            json!([{ "accountId": ACCOUNT_ONE }, { "accountId": ACCOUNT_TWO }])
        );
        let (_, first_roles) = answer(list_roles_inner(
            &state,
            Some(&one),
            &params(&[("account_id", ACCOUNT_ONE)]),
        ))
        .await;
        assert_eq!(
            first_roles["roleList"],
            json!([{ "accountId": ACCOUNT_ONE, "roleName": "Admin" }])
        );
        let (_, second_roles) = answer(list_roles_inner(
            &state,
            Some(&one),
            &params(&[("account_id", ACCOUNT_TWO)]),
        ))
        .await;
        assert_eq!(
            second_roles["roleList"],
            json!([{ "accountId": ACCOUNT_TWO, "roleName": "ReadOnly" }])
        );

        // Roles held by the other user or a group alone are not reachable.
        let (status, denied) = answer(credentials_inner(
            &state,
            Some(&one),
            &params(&[("account_id", ACCOUNT_TWO), ("role_name", "Admin")]),
        ))
        .await;
        assert_eq!(status, 404, "{denied}");
        let (status, denied) = answer(credentials_inner(
            &state,
            Some(&one),
            &params(&[("account_id", ACCOUNT_ONE), ("role_name", "ReadOnly")]),
        ))
        .await;
        assert_eq!(status, 404, "{denied}");

        let two = token_for(&state, USER_TWO, 3600);
        let (_, first_roles) = answer(list_roles_inner(
            &state,
            Some(&two),
            &params(&[("account_id", ACCOUNT_ONE)]),
        ))
        .await;
        assert_eq!(
            first_roles["roleList"],
            json!([{ "accountId": ACCOUNT_ONE, "roleName": "ReadOnly" }])
        );
        let (_, second_roles) = answer(list_roles_inner(
            &state,
            Some(&two),
            &params(&[("account_id", ACCOUNT_TWO)]),
        ))
        .await;
        assert_eq!(
            second_roles["roleList"],
            json!([{ "accountId": ACCOUNT_TWO, "roleName": "Admin" }])
        );

        let (status, own) = answer(credentials_inner(
            &state,
            Some(&one),
            &params(&[("account_id", ACCOUNT_ONE), ("role_name", "Admin")]),
        ))
        .await;
        assert_eq!(status, 200, "{own}");
    }
}
