//! Cognito Identity. Identity pools, identities, roles and tags are stored. No
//! temporary AWS credentials are minted and no OpenID token is verifiable.

use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde_json::{json, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::PersistedDashMap;
use crate::protocol::tags::{self, Tags};

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub struct IdentityPool {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub allow_unauthenticated: bool,
    #[serde(default)]
    pub developer_provider_name: String,
    #[serde(default)]
    pub supported_login_providers: Value,
    #[serde(default)]
    pub open_id_connect_provider_arns: Value,
    #[serde(default)]
    pub cognito_identity_providers: Value,
    #[serde(default)]
    pub saml_provider_arns: Value,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub struct IdentityPoolRoles {
    #[serde(default)]
    pub roles: Value,
    #[serde(default)]
    pub role_mappings: Value,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub struct PrincipalTagMap {
    #[serde(default)]
    pub principal_tags: Value,
    #[serde(default)]
    pub use_defaults: bool,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Identity {
    pub identity_id: String,
    pub pool_id: String,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct CognitoIdentityState {
    pub pools: PersistedDashMap<IdentityPool>,
    pub pool_tags: PersistedDashMap<Tags>,
    pub roles: PersistedDashMap<IdentityPoolRoles>,
    pub principals: PersistedDashMap<PrincipalTagMap>,
    pub identities: PersistedDashMap<Identity>,
}

impl CognitoIdentityState {
    pub fn new(db: &Option<Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            pools: PersistedDashMap::new("cognito_identity_pools", db),
            pool_tags: PersistedDashMap::new("cognito_identity_pool_tags", db),
            roles: PersistedDashMap::new("cognito_identity_roles", db),
            principals: PersistedDashMap::new("cognito_identity_principals", db),
            identities: PersistedDashMap::new("cognito_identities", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Request handler
// ---------------------------------------------------------------------------

pub async fn handle_request(
    state: &CognitoIdentityState,
    target: &str,
    payload: &Value,
) -> Response {
    let action = target.rsplit('.').next().unwrap_or(target);
    match dispatch(state, action, payload) {
        Ok(body) => (
            StatusCode::OK,
            [("Content-Type", "application/x-amz-json-1.1")],
            body.to_string(),
        )
            .into_response(),
        Err(e) => e
            .named(
                ("ResourceNotFoundException", 400),
                ("ResourceConflictException", 400),
            )
            .into_response(),
    }
}

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn dispatch(
    state: &CognitoIdentityState,
    action: &str,
    payload: &Value,
) -> Result<Value, LawsError> {
    let _turn = crate::persistence::take_turn(&TURN);
    match action {
        "CreateIdentityPool" => create_pool(state, payload),
        "UpdateIdentityPool" => update_pool(state, payload),
        "DescribeIdentityPool" => {
            let pool = find_pool(state, payload)?;
            Ok(pool_to_json(state, &pool))
        }
        "DeleteIdentityPool" => {
            let pool = find_pool(state, payload)?;
            state.pools.remove(&pool.id);
            state.pool_tags.remove(&pool.id);
            state.roles.remove(&pool.id);
            state
                .identities
                .retain(|_, identity| identity.pool_id != pool.id);
            Ok(json!({}))
        }
        "ListIdentityPools" => list_pools(state, payload),
        "GetId" => get_id(state, payload),
        "GetOpenIdTokenForDeveloperIdentity" => open_id_token(state, payload),
        "GetIdentityPoolRoles" => {
            let pool = find_pool(state, payload)?;
            let roles = state.roles.get(&pool.id).map(|r| r.value().clone()).unwrap_or_default();
            Ok(roles_to_json(&roles))
        }
        "SetIdentityPoolRoles" => set_roles(state, payload),
        "GetPrincipalTagAttributeMap" => {
            let pool = find_pool(state, payload)?;
            let t = state
                .principals
                .get(&pool.id)
                .map(|p| p.value().clone())
                .unwrap_or_default();
            Ok(json!({
                "IdentityPoolId": pool.id,
                "IdentityProviderName": string(payload, "IdentityProviderName"),
                "PrincipalTags": t.principal_tags,
                "UseDefaults": t.use_defaults,
            }))
        }
        "SetPrincipalTagAttributeMap" => set_principal_tags(state, payload),
        "TagResource" => {
            let arn = require_string(payload, "ResourceArn")?;
            let new = tags::from_map(&payload["Tags"]);
            tags::add(&state.pool_tags, &arn, new);
            Ok(json!({}))
        }
        "UntagResource" => {
            let arn = require_string(payload, "ResourceArn")?;
            let keys = tags::names(&payload["TagKeys"]);
            tags::remove(&state.pool_tags, &arn, &keys);
            Ok(json!({}))
        }
        "ListTagsForResource" => {
            let arn = require_string(payload, "ResourceArn")?;
            Ok(json!({ "Tags": tags::to_list(&tags::get(&state.pool_tags, &arn)) }))
        }
        other => Err(LawsError::InvalidRequest(format!(
            "Unknown action: {other}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn create_pool(state: &CognitoIdentityState, payload: &Value) -> Result<Value, LawsError> {
    let name = require_string(payload, "IdentityPoolName")?;
    if state.pools.iter().any(|p| p.name == name) {
        return Err(LawsError::AlreadyExists(format!(
            "Identity pool '{name}' already exists."
        )));
    }

    let pool = IdentityPool {
        id: format!("{}:{}", region(), uuid::Uuid::new_v4()),
        name,
        allow_unauthenticated: payload["AllowUnauthenticatedIdentities"]
            .as_bool()
            .unwrap_or(false),
        developer_provider_name: string(payload, "DeveloperProviderName"),
        supported_login_providers: payload["SupportedLoginProviders"].clone(),
        open_id_connect_provider_arns: payload["OpenIdConnectProviderARNs"].clone(),
        cognito_identity_providers: payload["CognitoIdentityProviders"].clone(),
        saml_provider_arns: payload["SamlProviderARNs"].clone(),
    };

    let inline = tags::from_map(&payload["IdentityPoolTags"]);
    if !inline.is_empty() {
        tags::add(&state.pool_tags, &arn(&pool.id), inline);
    }

    state.pools.insert(pool.id.clone(), pool.clone());
    Ok(pool_to_json(state, &pool))
}

fn update_pool(state: &CognitoIdentityState, payload: &Value) -> Result<Value, LawsError> {
    let existing = find_pool(state, payload)?;
    let mut pool = existing.clone();

    if let Some(name) = payload["IdentityPoolName"].as_str() {
        pool.name = name.to_string();
    }
    if let Some(allow) = payload["AllowUnauthenticatedIdentities"].as_bool() {
        pool.allow_unauthenticated = allow;
    }
    if payload.get("DeveloperProviderName").is_some() {
        pool.developer_provider_name = string(payload, "DeveloperProviderName");
    }
    for (field, target) in [
        ("SupportedLoginProviders", &mut pool.supported_login_providers),
        (
            "OpenIdConnectProviderARNs",
            &mut pool.open_id_connect_provider_arns,
        ),
        ("CognitoIdentityProviders", &mut pool.cognito_identity_providers),
        ("SamlProviderARNs", &mut pool.saml_provider_arns),
    ] {
        if payload.get(field).is_some() {
            *target = payload[field].clone();
        }
    }

    if payload.get("IdentityPoolTags").is_some() {
        let resource = arn(&pool.id);
        let mut merged = tags::get(&state.pool_tags, &resource);
        merged.extend(tags::from_map(&payload["IdentityPoolTags"]));
        state.pool_tags.insert(resource, merged);
    }

    state.pools.insert(pool.id.clone(), pool.clone());
    Ok(pool_to_json(state, &pool))
}

fn list_pools(state: &CognitoIdentityState, payload: &Value) -> Result<Value, LawsError> {
    let mut pools: Vec<(String, String)> = state
        .pools
        .iter()
        .map(|entry| (entry.name.clone(), entry.id.clone()))
        .collect();
    pools.sort_unstable();

    let max = payload["MaxResults"].as_i64().unwrap_or(60).clamp(1, 60) as usize;
    let start = payload["NextToken"]
        .as_str()
        .and_then(|t| t.parse::<usize>().ok())
        .unwrap_or(0);

    let page: Vec<Value> = pools
        .iter()
        .skip(start)
        .take(max)
        .map(|(name, id)| {
            json!({
                "IdentityPoolId": id,
                "IdentityPoolName": name,
            })
        })
        .collect();

    let mut body = json!({ "IdentityPools": page });
    if start + max < pools.len() {
        body["NextToken"] = json!((start + max).to_string());
    }
    Ok(body)
}

fn get_id(state: &CognitoIdentityState, payload: &Value) -> Result<Value, LawsError> {
    let pool = find_pool(state, payload)?;

    let logins = payload["Logins"]
        .as_object()
        .map(|map| {
            let mut entries: Vec<(String, String)> = map
                .iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                .collect();
            entries.sort();
            entries
        })
        .unwrap_or_default();

    if logins.is_empty() && !pool.allow_unauthenticated {
        return Err(LawsError::Service {
            code: "NotAuthorizedException",
            status: 400,
            message: "AllowUnauthenticatedIdentities is not enabled for this identity pool."
                .to_string(),
        });
    }

    // Same pool plus the same set of logins always vends the same identity.
    let mut seed = pool.id.clone();
    for (provider, token) in &logins {
        seed.push('\u{1}');
        seed.push_str(provider);
        seed.push('\u{1}');
        seed.push_str(token);
    }

    let identity_id = format!("{}:{}", region(), stable_uuid(&seed));
    state.identities.insert(
        identity_id.clone(),
        Identity {
            identity_id: identity_id.clone(),
            pool_id: pool.id.clone(),
        },
    );
    Ok(json!({ "IdentityId": identity_id }))
}

fn open_id_token(state: &CognitoIdentityState, payload: &Value) -> Result<Value, LawsError> {
    let pool = find_pool(state, payload)?;
    let provider = require_string(payload, "Logins")?;
    let id = get_id(state, payload)?;
    let identity_id = id["IdentityId"].as_str().unwrap_or_default().to_string();

    let claims = json!({
        "iss": "https://cognito-identity.amazonaws.com",
        "sub": identity_id,
        "aud": pool.id,
        "iat": chrono::Utc::now().timestamp(),
        "exp": chrono::Utc::now().timestamp() + 600,
        "provider": provider,
    });
    Ok(json!({
        "IdentityId": identity_id,
        "Token": base64_token(&claims),
    }))
}

fn set_roles(state: &CognitoIdentityState, payload: &Value) -> Result<Value, LawsError> {
    let pool = find_pool(state, payload)?;
    let roles = IdentityPoolRoles {
        roles: payload["Roles"].clone(),
        role_mappings: payload["RoleMappings"].clone(),
    };
    state.roles.insert(pool.id, roles);
    Ok(json!({}))
}

fn set_principal_tags(
    state: &CognitoIdentityState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let pool = find_pool(state, payload)?;
    let map = PrincipalTagMap {
        principal_tags: payload["PrincipalTags"].clone(),
        use_defaults: payload["UseDefaults"].as_bool().unwrap_or(false),
    };
    state.principals.insert(pool.id.clone(), map.clone());
    Ok(json!({
        "IdentityPoolId": pool.id,
        "IdentityProviderName": string(payload, "IdentityProviderName"),
        "PrincipalTags": map.principal_tags,
        "UseDefaults": map.use_defaults,
    }))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn find_pool(state: &CognitoIdentityState, payload: &Value) -> Result<IdentityPool, LawsError> {
    let id = require_string(payload, "IdentityPoolId")?;
    state
        .pools
        .get(&id)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| {
            LawsError::NotFound(format!("Identity pool '{id}' not found."))
        })
}

fn pool_to_json(state: &CognitoIdentityState, pool: &IdentityPool) -> Value {
    json!({
        "IdentityPoolId": pool.id,
        "IdentityPoolName": pool.name,
        "AllowUnauthenticatedIdentities": pool.allow_unauthenticated,
        "DeveloperProviderName": pool.developer_provider_name,
        "SupportedLoginProviders": pool.supported_login_providers,
        "OpenIdConnectProviderARNs": pool.open_id_connect_provider_arns,
        "CognitoIdentityProviders": pool.cognito_identity_providers,
        "SamlProviderARNs": pool.saml_provider_arns,
        "IdentityPoolTags": tags::to_list(&tags::get(&state.pool_tags, &arn(&pool.id))),
        "IdentityPoolArn": arn(&pool.id),
    })
}

fn roles_to_json(roles: &IdentityPoolRoles) -> Value {
    json!({
        "Roles": roles.roles,
        "RoleMappings": roles.role_mappings,
    })
}

fn arn(pool_id: &str) -> String {
    format!(
        "arn:aws:cognito-identity:{}:{}:identitypool/{}",
        region(),
        account_id(),
        pool_id
    )
}

fn string(payload: &Value, key: &str) -> String {
    payload[key].as_str().unwrap_or_default().to_string()
}

fn require_string(payload: &Value, key: &str) -> Result<String, LawsError> {
    match payload[key].as_str() {
        Some(value) if !value.is_empty() => Ok(value.to_string()),
        _ => Err(LawsError::InvalidRequest(format!(
            "{key} is required."
        ))),
    }
}

/// A name-based UUID so the same input always maps to the same identity.
fn stable_uuid(seed: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(seed.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes).to_string()
}

fn base64_token(claims: &Value) -> String {
    use base64::Engine;
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = engine.encode(r#"{"alg":"none","typ":"JWT"}"#);
    let body = engine.encode(claims.to_string());
    format!("{header}.{body}.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> CognitoIdentityState {
        CognitoIdentityState::default()
    }

    fn create(state: &CognitoIdentityState, name: &str) -> Value {
        dispatch(
            state,
            "CreateIdentityPool",
            &json!({
                "IdentityPoolName": name,
                "AllowUnauthenticatedIdentities": true,
            }),
        )
        .unwrap()
    }

    #[test]
    fn create_then_describe_returns_the_same_pool() {
        let state = state();
        let created = create(&state, "test-pool");
        let id = created["IdentityPoolId"].as_str().unwrap().to_string();
        assert!(created["IdentityPoolId"].as_str().unwrap().starts_with(&format!("{}:", region())));

        let described = dispatch(
            &state,
            "DescribeIdentityPool",
            &json!({ "IdentityPoolId": id }),
        )
        .unwrap();
        assert_eq!(described["IdentityPoolId"], created["IdentityPoolId"]);
        assert_eq!(described["IdentityPoolName"], "test-pool");
    }

    #[test]
    fn same_logins_vend_the_same_identity() {
        let state = state();
        let pool = create(&state, "pool-a");
        let id = pool["IdentityPoolId"].as_str().unwrap();

        let request = json!({
            "IdentityPoolId": id,
            "Logins": { "graph.facebook.com": "token-1" },
        });
        let first = dispatch(&state, "GetId", &request).unwrap();
        let second = dispatch(&state, "GetId", &request).unwrap();
        assert_eq!(first["IdentityId"], second["IdentityId"]);

        let anonymous = dispatch(&state, "GetId", &json!({ "IdentityPoolId": id })).unwrap();
        assert!(anonymous["IdentityId"].as_str().is_some_and(|v| !v.is_empty()));
    }

    #[test]
    fn different_pools_do_not_share_an_identity() {
        let state = state();
        let a = create(&state, "pool-a");
        let b = create(&state, "pool-b");
        let logins = json!({ "graph.facebook.com": "token-1" });

        let from_a = dispatch(
            &state,
            "GetId",
            &json!({ "IdentityPoolId": a["IdentityPoolId"], "Logins": logins }),
        )
        .unwrap();
        let from_b = dispatch(
            &state,
            "GetId",
            &json!({ "IdentityPoolId": b["IdentityPoolId"], "Logins": logins }),
        )
        .unwrap();
        assert_ne!(from_a["IdentityId"], from_b["IdentityId"]);
    }

    #[test]
    fn tags_round_trip() {
        let state = state();
        let pool = create(&state, "tagged");
        let id = pool["IdentityPoolId"].as_str().unwrap().to_string();
        let resource = arn(&id);

        dispatch(
            &state,
            "TagResource",
            &json!({ "ResourceArn": resource, "Tags": { "env": "test" } }),
        )
        .unwrap();

        let listed = dispatch(
            &state,
            "ListTagsForResource",
            &json!({ "ResourceArn": resource }),
        )
        .unwrap();
        assert_eq!(listed["Tags"], json!([{ "Key": "env", "Value": "test" }]));

        dispatch(
            &state,
            "UntagResource",
            &json!({ "ResourceArn": resource, "TagKeys": ["env"] }),
        )
        .unwrap();
        let after = dispatch(
            &state,
            "ListTagsForResource",
            &json!({ "ResourceArn": resource }),
        )
        .unwrap();
        assert_eq!(after["Tags"], json!([]));
    }

    #[test]
    fn unknown_pool_is_a_not_found_error() {
        let state = state();
        let err = dispatch(
            &state,
            "DescribeIdentityPool",
            &json!({ "IdentityPoolId": "us-east-1:doesnotexist" }),
        )
        .unwrap_err();
        let named = err.named(
            ("ResourceNotFoundException", 400),
            ("ResourceConflictException", 400),
        );
        assert_eq!(named.error_code(), "ResourceNotFoundException");
        assert_eq!(crate::protocol::status_for_error(&named).as_u16(), 400);
    }
}
