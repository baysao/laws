//! Bedrock AgentCore control B: identity, credential providers, harnesses,
//! memories, tools (browsers, code interpreters, browser profiles) and
//! resource policies.
//!
//! Consumes the state, ARN helpers and tag route from plan 01-26.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Uri};
use axum::response::Response;
use axum::routing::{get, post, put};
use serde_json::{json, Map, Value};

use super::bedrock_agentcore::{
    arn_resource, can_convert_to_int, conflict, finish, finish_response, ledger_contains,
    ledger_record, not_found, now_epoch_secs, now_iso_nanos, paginate, parse_body,
    parse_max_results, partition_ok, random_alphanumeric, request_region, scalar_text,
    service_error, string_map, text_field, validate_tag_fields, validation,
    workload_identity_arn, BedrockAgentCoreState,
};

const MAX_TAGS: usize = 50;
const HARNESS_MEMBER_ORDER: &[&str] = &[
    "model",
    "systemPrompt",
    "tools",
    "skills",
    "allowedTools",
    "truncation",
    "environment",
    "environmentArtifact",
    "environmentVariables",
    "authorizerConfiguration",
    "memory",
    "maxIterations",
    "maxTokens",
    "timeoutSeconds",
];
const HARNESS_PLAIN_MEMBERS: &[&str] = &[
    "model",
    "systemPrompt",
    "tools",
    "skills",
    "allowedTools",
    "truncation",
    "environmentVariables",
    "maxIterations",
    "maxTokens",
    "timeoutSeconds",
];
const HARNESS_OPTIONAL_MEMBERS: &[&str] = &[
    "environmentArtifact",
    "authorizerConfiguration",
    "memory",
];

const OAUTH_VENDORS: &[&str] = &[
    "GoogleOauth2",
    "GithubOauth2",
    "SlackOauth2",
    "SalesforceOauth2",
    "MicrosoftOauth2",
    "CustomOauth2",
    "AtlassianOauth2",
    "LinkedinOauth2",
    "XOauth2",
    "OktaOauth2",
    "OneLoginOauth2",
    "PingOneOauth2",
    "FacebookOauth2",
    "YandexOauth2",
    "RedditOauth2",
    "ZoomOauth2",
    "TwitchOauth2",
    "SpotifyOauth2",
    "DropboxOauth2",
    "NotionOauth2",
    "HubspotOauth2",
    "CyberArkOauth2",
    "FusionAuthOauth2",
    "Auth0Oauth2",
    "CognitoOauth2",
];

type App = State<Arc<BedrockAgentCoreState>>;
type OpResult = Result<(u16, Value), LawsError>;

use crate::error::LawsError;
use crate::protocol::rest_json;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<BedrockAgentCoreState>) -> axum::Router {
    axum::Router::new()
        .route("/identities/{operation}", post(identity_op_h))
        .route("/identities/{operation}/", post(identity_op_h))
        .route("/memories/create", post(memory_create_h))
        .route("/memories/create/", post(memory_create_h))
        .route("/memories", post(memory_list_h))
        .route("/memories/", post(memory_list_h))
        .route("/memories/{memory_id}/details", get(memory_get_h))
        .route("/memories/{memory_id}/details/", get(memory_get_h))
        .route("/memories/{memory_id}/update", put(memory_update_h))
        .route("/memories/{memory_id}/update/", put(memory_update_h))
        .route("/memories/{memory_id}/delete", axum::routing::delete(memory_delete_h))
        .route("/memories/{memory_id}/delete/", axum::routing::delete(memory_delete_h))
        .route("/harnesses", post(harness_create_h).get(harness_list_h))
        .route("/harnesses/", post(harness_create_h).get(harness_list_h))
        .route(
            "/harnesses/{harness_id}",
            get(harness_get_h)
                .patch(harness_update_h)
                .delete(harness_delete_h),
        )
        .route(
            "/harnesses/{harness_id}/",
            get(harness_get_h)
                .patch(harness_update_h)
                .delete(harness_delete_h),
        )
        .route("/harnesses/{harness_id}/versions", get(harness_versions_h))
        .route("/harnesses/{harness_id}/versions/", get(harness_versions_h))
        .route("/browsers", put(browser_create_h).post(browser_list_h))
        .route("/browsers/", put(browser_create_h).post(browser_list_h))
        .route("/browsers/{browser_id}", get(browser_get_h).delete(browser_delete_h))
        .route("/browsers/{browser_id}/", get(browser_get_h).delete(browser_delete_h))
        .route(
            "/code-interpreters",
            put(interpreter_create_h).post(interpreter_list_h),
        )
        .route(
            "/code-interpreters/",
            put(interpreter_create_h).post(interpreter_list_h),
        )
        .route(
            "/code-interpreters/{interpreter_id}",
            get(interpreter_get_h).delete(interpreter_delete_h),
        )
        .route(
            "/code-interpreters/{interpreter_id}/",
            get(interpreter_get_h).delete(interpreter_delete_h),
        )
        .route("/browser-profiles", put(profile_create_h).post(profile_list_h))
        .route("/browser-profiles/", put(profile_create_h).post(profile_list_h))
        .route(
            "/browser-profiles/{profile_id}",
            get(profile_get_h).delete(profile_delete_h),
        )
        .route(
            "/browser-profiles/{profile_id}/",
            get(profile_get_h).delete(profile_delete_h),
        )
        .route(
            "/resourcepolicy/{*arn}",
            get(policy_get_h).put(policy_put_h).delete(policy_delete_h),
        )
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn require_object(request: &Value) -> Result<(), LawsError> {
    if request.is_object() {
        Ok(())
    } else {
        Err(validation("request body must be a JSON object"))
    }
}

fn require_object_capital(request: &Value) -> Result<(), LawsError> {
    if request.is_object() {
        Ok(())
    } else {
        Err(validation("Request body must be a JSON object"))
    }
}

fn strip_fields(value: &Value, fields: &[&str]) -> Value {
    let mut copy = value.clone();
    if let Some(map) = copy.as_object_mut() {
        for field in fields {
            map.remove(*field);
        }
    }
    copy
}

fn copy_text(source: &Value, target: &mut Map<String, Value>, field: &str) {
    if let Some(value) = source.get(field).filter(|value| !value.is_null()) {
        target.insert(field.to_owned(), value.clone());
    }
}

fn finish_op(result: OpResult) -> Response {
    match result {
        Ok((204, _)) => rest_json::no_content(),
        other => finish(other),
    }
}

fn stored_value(state: &BedrockAgentCoreState, map: &str, key: &str) -> Option<Value> {
    let map = match map {
        "identities" => &state.identities,
        "credential_providers" => &state.credential_providers,
        "harnesses" => &state.harnesses,
        "memories" => &state.memories,
        "tools" => &state.tools,
        "resource_policies" => &state.resource_policies,
        _ => return None,
    };
    map.get(key).map(|entry| entry.value().clone())
}

fn scan_values(
    state: &BedrockAgentCoreState,
    map: &str,
    prefix: &str,
) -> Vec<Value> {
    let mut out = Vec::new();
    match map {
        "identities" => {
            for entry in state.identities.iter() {
                if entry.key().starts_with(prefix) {
                    out.push(entry.value().clone());
                }
            }
        }
        "credential_providers" => {
            for entry in state.credential_providers.iter() {
                if entry.key().starts_with(prefix) {
                    out.push(entry.value().clone());
                }
            }
        }
        "harnesses" => {
            for entry in state.harnesses.iter() {
                if entry.key().starts_with(prefix) {
                    out.push(entry.value().clone());
                }
            }
        }
        "memories" => {
            for entry in state.memories.iter() {
                if entry.key().starts_with(prefix) {
                    out.push(entry.value().clone());
                }
            }
        }
        "tools" => {
            for entry in state.tools.iter() {
                if entry.key().starts_with(prefix) {
                    out.push(entry.value().clone());
                }
            }
        }
        _ => {}
    }
    out
}

fn map_text(map: &Map<String, Value>, field: &str) -> Option<String> {
    map.get(field)
        .filter(|value| !value.is_null())
        .map(scalar_text)
}

fn string_list(value: Option<&Value>) -> Option<Vec<String>> {
    let Value::Array(items) = value? else {
        return None;
    };
    Some(items.iter().map(scalar_text).collect())
}

// ---------------------------------------------------------------------------
// Workload identities
// ---------------------------------------------------------------------------

fn workload_name_ok(name: &str) -> bool {
    let length = name.chars().count();
    (3..=255).contains(&length)
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '-'))
}

fn identity_node(identity: &Value, full: bool) -> Value {
    let mut map = Map::new();
    map.insert(
        "name".into(),
        identity.get("name").cloned().unwrap_or(Value::Null),
    );
    map.insert(
        "workloadIdentityArn".into(),
        identity
            .get("workloadIdentityArn")
            .cloned()
            .unwrap_or(Value::Null),
    );
    let urls = identity
        .get("allowedResourceOauth2ReturnUrls")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    map.insert("allowedResourceOauth2ReturnUrls".into(), Value::Array(urls));
    if full {
        if let Some(value) = identity.get("createdTime") {
            map.insert("createdTime".into(), value.clone());
        }
        if let Some(value) = identity.get("lastUpdatedTime") {
            map.insert("lastUpdatedTime".into(), value.clone());
        }
    }
    Value::Object(map)
}

fn identity_storage_key(region: &str, name: &str) -> String {
    format!("identity:{region}:{name}")
}

fn identity_create(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    let Some(name) = text_field(request, "name").filter(|name| workload_name_ok(name)) else {
        return Err(validation("name must match [A-Za-z0-9_.-]{3,255}"));
    };
    let key = identity_storage_key(region, &name);
    if state.identities.contains_key(&key) {
        return Err(conflict(format!(
            "Workload identity already exists: {name}"
        )));
    }
    let urls: Vec<Value> = match request.get("allowedResourceOauth2ReturnUrls") {
        Some(Value::Array(items)) => items.iter().map(|item| json!(scalar_text(item))).collect(),
        _ => Vec::new(),
    };
    let now = now_epoch_secs();
    let arn = workload_identity_arn(region, &name);
    let identity = json!({
        "name": name,
        "workloadIdentityArn": arn,
        "allowedResourceOauth2ReturnUrls": urls,
        "createdTime": now,
        "lastUpdatedTime": now,
        "accountId": crate::config::account_id()
    });
    state.identities.insert(key, identity.clone());
    Ok((201, identity_node(&identity, false)))
}

fn identity_get(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    let name = text_field(request, "name").unwrap_or_else(|| "null".to_owned());
    let key = identity_storage_key(region, &name);
    let Some(identity) = stored_value(state, "identities", &key) else {
        return Err(not_found(format!(
            "Workload identity not found: {name}"
        )));
    };
    Ok((200, identity_node(&identity, true)))
}

fn identity_update(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    let name = text_field(request, "name").unwrap_or_else(|| "null".to_owned());
    let key = identity_storage_key(region, &name);
    let Some(mut identity) = stored_value(state, "identities", &key) else {
        return Err(not_found(format!(
            "Workload identity not found: {name}"
        )));
    };
    if let Some(Value::Array(items)) = request
        .get("allowedResourceOauth2ReturnUrls")
        .filter(|value| !value.is_null())
    {
        if let Some(map) = identity.as_object_mut() {
            map.insert(
                "allowedResourceOauth2ReturnUrls".into(),
                Value::Array(items.iter().map(|item| json!(scalar_text(item))).collect()),
            );
        }
    }
    if let Some(map) = identity.as_object_mut() {
        map.insert("lastUpdatedTime".into(), json!(now_epoch_secs()));
    }
    state.identities.insert(key, identity.clone());
    Ok((200, identity_node(&identity, true)))
}

fn identity_delete(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    let name = text_field(request, "name").unwrap_or_else(|| "null".to_owned());
    let key = identity_storage_key(region, &name);
    if stored_value(state, "identities", &key).is_none() {
        return Err(not_found(format!(
            "Workload identity not found: {name}"
        )));
    }
    state.identities.remove(&key);
    Ok((204, Value::Null))
}

fn identity_list(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    let max_results = request
        .get("maxResults")
        .filter(|value| !value.is_null())
        .map(|value| can_convert_to_int(value).unwrap_or(0));
    let next_token = text_field(request, "nextToken");
    let prefix = format!("identity:{region}:");
    let all = scan_values(state, "identities", &prefix);
    let (page, next) = paginate(
        all,
        |identity| identity.get("name").map(scalar_text).unwrap_or_default(),
        max_results,
        next_token.as_deref(),
        20,
        20,
    )?;
    let mut body = Map::new();
    body.insert(
        "workloadIdentities".into(),
        Value::Array(
            page.iter()
                .map(|identity| {
                    json!({
                        "name": identity.get("name").cloned().unwrap_or(Value::Null),
                        "workloadIdentityArn": identity.get("workloadIdentityArn").cloned().unwrap_or(Value::Null)
                    })
                })
                .collect(),
        ),
    );
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

// ---------------------------------------------------------------------------
// Credential providers
// ---------------------------------------------------------------------------

fn provider_name(request: &Value) -> Result<String, LawsError> {
    match text_field(request, "name") {
        Some(name)
            if !name.is_empty()
                && name.chars().count() <= 128
                && name
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_')) =>
        {
            Ok(name)
        }
        _ => Err(validation(
            "name must match [a-zA-Z0-9\\-_]+ and be 1-128 characters",
        )),
    }
}

fn provider_key(kind: &str, region: &str, name: &str) -> String {
    format!("credential-provider:{kind}:{region}:{name}")
}

fn provider_prefix(kind: &str, region: &str) -> String {
    format!("credential-provider:{kind}:{region}:")
}

fn acps_arn(region: &str, type_path: &str, name: &str) -> String {
    format!(
        "arn:aws:acps:{region}:{}:token-vault/default/{type_path}/{name}",
        crate::config::account_id()
    )
}

fn managed_api_key_secret_arn(region: &str, name: &str) -> String {
    format!(
        "arn:aws:secretsmanager:{region}:{}:secret:agentcore-{name}",
        crate::config::account_id()
    )
}

fn managed_oauth_secret_arn(region: &str, name: &str) -> String {
    format!(
        "arn:aws:secretsmanager:{region}:{}:secret:agentcore-oauth2-{name}",
        crate::config::account_id()
    )
}

fn api_key_create(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    require_object(request)?;
    let name = provider_name(request)?;
    let key = provider_key("apikey", region, &name);
    if state.credential_providers.contains_key(&key) {
        return Err(conflict(format!(
            "API key credential provider already exists: {name}"
        )));
    }
    let source = text_field(request, "apiKeySecretSource").unwrap_or_else(|| "MANAGED".to_owned());
    if source != "MANAGED" && source != "EXTERNAL" {
        return Err(validation("apiKeySecretSource must be MANAGED or EXTERNAL"));
    }
    if let Some(api_key) = text_field(request, "apiKey") {
        if api_key.chars().count() > 65536 {
            return Err(validation("apiKey exceeds maximum length of 65536"));
        }
    }
    let mut secret_id = String::new();
    let mut json_key = String::new();
    if source == "EXTERNAL" {
        let some_config_error =
            || validation("apiKeySecretConfig with secretId and jsonKey is required for EXTERNAL source");
        let Some(config) = request.get("apiKeySecretConfig").and_then(Value::as_object) else {
            return Err(some_config_error());
        };
        let Some(sid) = config.get("secretId").filter(|value| !value.is_null()) else {
            return Err(some_config_error());
        };
        let Some(jkey) = config.get("jsonKey").filter(|value| !value.is_null()) else {
            return Err(some_config_error());
        };
        secret_id = scalar_text(sid);
        json_key = scalar_text(jkey);
        if secret_id.is_empty() || secret_id.chars().count() > 2048 {
            return Err(validation("secretId must be between 1 and 2048 characters"));
        }
        if json_key.is_empty() || json_key.chars().count() > 128 {
            return Err(validation("jsonKey must be between 1 and 128 characters"));
        }
    }
    validate_tag_fields(request.get("tags"))?;
    let now = now_epoch_secs();
    let mut item = Map::new();
    item.insert("name".into(), json!(name));
    item.insert(
        "credentialProviderArn".into(),
        json!(acps_arn(region, "apikeycredentialprovider", &name)),
    );
    item.insert("apiKeySecretSource".into(), json!(source));
    let secret_arn = if source == "EXTERNAL" {
        secret_id
    } else {
        managed_api_key_secret_arn(region, &name)
    };
    let json_key_value = if source == "EXTERNAL" {
        json_key
    } else {
        "apiKey".to_owned()
    };
    item.insert("apiKeySecretArn".into(), json!({"secretArn": secret_arn}));
    item.insert("apiKeySecretJsonKey".into(), json!(json_key_value));
    item.insert("createdTime".into(), json!(now));
    item.insert("lastUpdatedTime".into(), json!(now));
    if let Some(tags) = request.get("tags") {
        item.insert("tags".into(), tags.clone());
    }
    let value = Value::Object(item);
    state.credential_providers.insert(key, value.clone());
    Ok((
        201,
        strip_fields(&value, &["createdTime", "lastUpdatedTime", "tags"]),
    ))
}

fn api_key_get(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    let name = provider_name(request)?;
    let key = provider_key("apikey", region, &name);
    let Some(item) = stored_value(state, "credential_providers", &key) else {
        return Err(not_found(format!(
            "API key credential provider not found: {name}"
        )));
    };
    Ok((200, strip_fields(&item, &["tags"])))
}

fn api_key_list(
    state: &BedrockAgentCoreState,
    region: &str,
    request: &Value,
) -> OpResult {
    require_object(request)?;
    let max_results = request
        .get("maxResults")
        .filter(|value| !value.is_null())
        .map(|value| can_convert_to_int(value).unwrap_or(0));
    let next_token = text_field(request, "nextToken");
    let all = scan_values(
        state,
        "credential_providers",
        &provider_prefix("apikey", region),
    );
    let (page, next) = paginate(
        all,
        |item| item.get("name").map(scalar_text).unwrap_or_default(),
        max_results,
        next_token.as_deref(),
        100,
        100,
    )?;
    let providers: Vec<Value> = page
        .iter()
        .map(|item| {
            json!({
                "name": item.get("name").map(scalar_text).unwrap_or_default(),
                "credentialProviderArn": item.get("credentialProviderArn").map(scalar_text).unwrap_or_default(),
                "createdTime": item.get("createdTime").and_then(Value::as_i64).unwrap_or(0),
                "lastUpdatedTime": item.get("lastUpdatedTime").and_then(Value::as_i64).unwrap_or(0)
            })
        })
        .collect();
    let mut body = Map::new();
    body.insert("credentialProviders".into(), Value::Array(providers));
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

fn api_key_update(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    require_object(request)?;
    let name = provider_name(request)?;
    let key = provider_key("apikey", region, &name);
    let Some(mut item) = stored_value(state, "credential_providers", &key) else {
        return Err(not_found(format!(
            "API key credential provider not found: {name}"
        )));
    };
    if let Some(api_key) = text_field(request, "apiKey") {
        if api_key.chars().count() > 65536 {
            return Err(validation("apiKey exceeds maximum length of 65536"));
        }
    }
    let mut source = text_field(request, "apiKeySecretSource");
    if let Some(provided) = &source {
        if provided != "MANAGED" && provided != "EXTERNAL" {
            return Err(validation("apiKeySecretSource must be MANAGED or EXTERNAL"));
        }
        if let Some(map) = item.as_object_mut() {
            map.insert("apiKeySecretSource".into(), json!(provided));
        }
    } else {
        source = Some(
            item.get("apiKeySecretSource")
                .filter(|value| !value.is_null())
                .map(scalar_text)
                .unwrap_or_else(|| "MANAGED".to_owned()),
        );
    }
    let source = source.unwrap_or_else(|| "MANAGED".to_owned());
    let secret_config = request.get("apiKeySecretConfig");
    if source == "EXTERNAL" {
        let valid = secret_config
            .and_then(Value::as_object)
            .is_some_and(|config| {
                config.get("secretId").is_some_and(|value| !value.is_null())
                    && config.get("jsonKey").is_some_and(|value| !value.is_null())
            });
        if !valid {
            return Err(validation(
                "apiKeySecretConfig with secretId and jsonKey is required for EXTERNAL source",
            ));
        }
    }
    if let Some(config) = secret_config.and_then(Value::as_object) {
        let secret_id = config
            .get("secretId")
            .map(scalar_text)
            .unwrap_or_default();
        let json_key = config.get("jsonKey").map(scalar_text).unwrap_or_default();
        if secret_id.is_empty() || secret_id.chars().count() > 2048 {
            return Err(validation("secretId must be between 1 and 2048 characters"));
        }
        if json_key.is_empty() || json_key.chars().count() > 128 {
            return Err(validation("jsonKey must be between 1 and 128 characters"));
        }
        if let Some(map) = item.as_object_mut() {
            map.insert("apiKeySecretArn".into(), json!({"secretArn": secret_id}));
            map.insert("apiKeySecretJsonKey".into(), json!(json_key));
        }
    } else if source == "MANAGED" {
        if let Some(map) = item.as_object_mut() {
            map.insert(
                "apiKeySecretArn".into(),
                json!({"secretArn": managed_api_key_secret_arn(region, &name)}),
            );
            map.insert("apiKeySecretJsonKey".into(), json!("apiKey"));
        }
    }
    if let Some(map) = item.as_object_mut() {
        map.insert("lastUpdatedTime".into(), json!(now_epoch_secs()));
    }
    state.credential_providers.insert(key, item.clone());
    Ok((200, strip_fields(&item, &["tags"])))
}

fn api_key_delete(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    require_object(request)?;
    let name = provider_name(request)?;
    let key = provider_key("apikey", region, &name);
    if stored_value(state, "credential_providers", &key).is_none() {
        return Err(not_found(format!(
            "API key credential provider not found: {name}"
        )));
    }
    state.credential_providers.remove(&key);
    Ok((204, Value::Null))
}

fn validate_oauth_vendor(vendor: &str) -> Result<(), LawsError> {
    if !OAUTH_VENDORS.contains(&vendor) {
        return Err(validation("credentialProviderVendor is invalid"));
    }
    Ok(())
}

fn expected_oauth_config_key(vendor: &str) -> &'static str {
    match vendor {
        "GoogleOauth2" => "googleOauth2ProviderConfig",
        "GithubOauth2" => "githubOauth2ProviderConfig",
        "SlackOauth2" => "slackOauth2ProviderConfig",
        "SalesforceOauth2" => "salesforceOauth2ProviderConfig",
        "MicrosoftOauth2" => "microsoftOauth2ProviderConfig",
        "CustomOauth2" => "customOauth2ProviderConfig",
        "AtlassianOauth2" => "atlassianOauth2ProviderConfig",
        "LinkedinOauth2" => "linkedinOauth2ProviderConfig",
        _ => "includedOauth2ProviderConfig",
    }
}

fn validate_secret_reference(
    secret_config: Option<&Value>,
    field_name: &str,
) -> Result<(), LawsError> {
    let valid = secret_config.and_then(Value::as_object).is_some_and(|config| {
        config.get("secretId").is_some_and(|value| !value.is_null())
            && config.get("jsonKey").is_some_and(|value| !value.is_null())
    });
    if !valid {
        return Err(validation(format!(
            "{field_name} with secretId and jsonKey is required"
        )));
    }
    let config = secret_config.and_then(Value::as_object).unwrap();
    let secret_id = config
        .get("secretId")
        .map(scalar_text)
        .unwrap_or_default();
    let json_key = config.get("jsonKey").map(scalar_text).unwrap_or_default();
    if secret_id.is_empty() || secret_id.chars().count() > 2048 {
        return Err(validation("secretId must be between 1 and 2048 characters"));
    }
    if json_key.is_empty() || json_key.chars().count() > 128 {
        return Err(validation("jsonKey must be between 1 and 128 characters"));
    }
    Ok(())
}

fn validate_oauth_provider_config(
    vendor: &str,
    config: &Map<String, Value>,
) -> Result<(), LawsError> {
    if vendor == "CustomOauth2" {
        let Some(discovery) = config.get("oauthDiscovery").and_then(Value::as_object) else {
            return Err(validation(
                "custom OAuth2 configuration requires exactly one oauthDiscovery member",
            ));
        };
        if discovery.len() != 1 {
            return Err(validation(
                "custom OAuth2 configuration requires exactly one oauthDiscovery member",
            ));
        }
        if let Some(discovery_url) = discovery.get("discoveryUrl") {
            let text = scalar_text(discovery_url);
            let valid = ["openid-configuration", "oauth-authorization-server"]
                .iter()
                .any(|suffix| {
                    let ending = format!("/.well-known/{suffix}");
                    text.ends_with(&ending) && text.len() > ending.len()
                });
            if !valid {
                return Err(validation("oauthDiscovery.discoveryUrl is invalid"));
            }
        } else if let Some(metadata) = discovery.get("authorizationServerMetadata") {
            let valid = metadata.as_object().is_some_and(|metadata| {
                metadata.get("issuer").is_some_and(|value| !value.is_null())
                    && metadata
                        .get("authorizationEndpoint")
                        .is_some_and(|value| !value.is_null())
                    && metadata
                        .get("tokenEndpoint")
                        .is_some_and(|value| !value.is_null())
            });
            if !valid {
                return Err(validation(
                    "authorizationServerMetadata requires issuer, authorizationEndpoint, and tokenEndpoint",
                ));
            }
        } else {
            return Err(validation("oauthDiscovery union member is invalid"));
        }
    } else {
        let client_id = map_text(config, "clientId");
        match client_id {
            Some(client_id)
                if !client_id.is_empty() && client_id.chars().count() <= 256 => {}
            _ => {
                return Err(validation(
                    "clientId must be between 1 and 256 characters",
                ))
            }
        }
    }
    if let Some(client_id) = map_text(config, "clientId") {
        if client_id.chars().count() > 256 {
            return Err(validation("clientId must not exceed 256 characters"));
        }
    }
    Ok(())
}

fn synthetic_oauth_discovery(vendor: &str) -> Value {
    let slug = vendor.replace("Oauth2", "").to_lowercase();
    json!({
        "authorizationServerMetadata": {
            "issuer": format!("https://{slug}.oauth.local"),
            "authorizationEndpoint": format!("https://{slug}.oauth.local/authorize"),
            "tokenEndpoint": format!("https://{slug}.oauth.local/token")
        }
    })
}

fn oauth_output_config(vendor: &str, config: &Map<String, Value>) -> Value {
    let mut output = Map::new();
    if let Some(client_id) = config.get("clientId").filter(|value| !value.is_null()) {
        output.insert("clientId".into(), json!(scalar_text(client_id)));
    }
    if vendor == "CustomOauth2" {
        if let Some(discovery) = config.get("oauthDiscovery") {
            output.insert("oauthDiscovery".into(), discovery.clone());
        }
        for field in [
            "clientAuthenticationMethod",
            "onBehalfOfTokenExchangeConfig",
            "privateEndpoint",
            "privateEndpointOverrides",
            "privateKeyJwtConfig",
        ] {
            if let Some(value) = config.get(field) {
                output.insert(field.into(), value.clone());
            }
        }
    } else {
        output.insert(
            "oauthDiscovery".into(),
            synthetic_oauth_discovery(vendor),
        );
    }
    Value::Object(output)
}

fn oauth_create(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    require_object(request)?;
    let name = provider_name(request)?;
    let key = provider_key("oauth2", region, &name);
    if state.credential_providers.contains_key(&key) {
        return Err(conflict(format!(
            "OAuth2 credential provider already exists: {name}"
        )));
    }
    let vendor = text_field(request, "credentialProviderVendor").unwrap_or_default();
    validate_oauth_vendor(&vendor)?;
    let config_input = request
        .get("oauth2ProviderConfigInput")
        .and_then(Value::as_object)
        .filter(|input| input.len() == 1);
    let Some(input) = config_input else {
        return Err(validation(
            "oauth2ProviderConfigInput must contain exactly one provider configuration",
        ));
    };
    let (input_key, input_value) = input.iter().next().unwrap();
    if input_key != expected_oauth_config_key(&vendor) {
        return Err(validation(
            "oauth2ProviderConfigInput does not match credentialProviderVendor",
        ));
    }
    let Some(config_map) = input_value.as_object() else {
        return Err(validation("OAuth2 provider configuration must be an object"));
    };
    let config = config_map.clone();
    validate_oauth_provider_config(&vendor, &config)?;
    let source =
        map_text(&config, "clientSecretSource").unwrap_or_else(|| "MANAGED".to_owned());
    if source != "MANAGED" && source != "EXTERNAL" {
        return Err(validation("clientSecretSource must be MANAGED or EXTERNAL"));
    }
    let secret_config = config.get("clientSecretConfig");
    if source == "EXTERNAL" {
        validate_secret_reference(secret_config, "clientSecretConfig")?;
    }
    if let Some(client_secret) = map_text(&config, "clientSecret") {
        if client_secret.chars().count() > 2048 {
            return Err(validation("clientSecret exceeds maximum length of 2048"));
        }
    }
    validate_tag_fields(request.get("tags"))?;
    let now = now_epoch_secs();
    let mut item = Map::new();
    item.insert("name".into(), json!(name));
    item.insert(
        "credentialProviderArn".into(),
        json!(acps_arn(region, "oauth2credentialprovider", &name)),
    );
    item.insert("credentialProviderVendor".into(), json!(vendor));
    item.insert(
        "callbackUrl".into(),
        json!(format!(
            "https://bedrock-agentcore.{region}.amazonaws.com/oauth2/callback"
        )),
    );
    item.insert("clientSecretSource".into(), json!(source));
    if source == "EXTERNAL" {
        let config = secret_config.and_then(Value::as_object).unwrap();
        item.insert(
            "clientSecretArn".into(),
            json!({"secretArn": config.get("secretId").map(scalar_text).unwrap_or_default()}),
        );
        item.insert(
            "clientSecretJsonKey".into(),
            json!(config.get("jsonKey").map(scalar_text).unwrap_or_default()),
        );
    } else {
        item.insert(
            "clientSecretArn".into(),
            json!({"secretArn": managed_oauth_secret_arn(region, &name)}),
        );
        item.insert("clientSecretJsonKey".into(), json!("clientSecret"));
    }
    let mut output = Map::new();
    output.insert(
        input_key.clone(),
        oauth_output_config(&vendor, &config),
    );
    item.insert("oauth2ProviderConfigOutput".into(), Value::Object(output));
    item.insert("status".into(), json!("READY"));
    item.insert("createdTime".into(), json!(now));
    item.insert("lastUpdatedTime".into(), json!(now));
    if let Some(tags) = request.get("tags") {
        item.insert("tags".into(), tags.clone());
    }
    let value = Value::Object(item);
    state.credential_providers.insert(key, value.clone());
    Ok((
        201,
        strip_fields(
            &value,
            &["createdTime", "lastUpdatedTime", "credentialProviderVendor", "tags"],
        ),
    ))
}

fn oauth_get(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    let name = provider_name(request)?;
    let key = provider_key("oauth2", region, &name);
    let Some(item) = stored_value(state, "credential_providers", &key) else {
        return Err(not_found(format!(
            "OAuth2 credential provider not found: {name}"
        )));
    };
    Ok((200, strip_fields(&item, &["tags"])))
}

fn oauth_list(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    require_object(request)?;
    let max_results = request
        .get("maxResults")
        .filter(|value| !value.is_null())
        .map(|value| can_convert_to_int(value).unwrap_or(0));
    let next_token = text_field(request, "nextToken");
    let all = scan_values(
        state,
        "credential_providers",
        &provider_prefix("oauth2", region),
    );
    let (page, next) = paginate(
        all,
        |item| item.get("name").map(scalar_text).unwrap_or_default(),
        max_results,
        next_token.as_deref(),
        20,
        20,
    )?;
    let providers: Vec<Value> = page
        .iter()
        .map(|item| {
            json!({
                "name": item.get("name").map(scalar_text).unwrap_or_default(),
                "credentialProviderArn": item.get("credentialProviderArn").map(scalar_text).unwrap_or_default(),
                "credentialProviderVendor": item.get("credentialProviderVendor").map(scalar_text).unwrap_or_default(),
                "createdTime": item.get("createdTime").and_then(Value::as_i64).unwrap_or(0),
                "lastUpdatedTime": item.get("lastUpdatedTime").and_then(Value::as_i64).unwrap_or(0)
            })
        })
        .collect();
    let mut body = Map::new();
    body.insert("credentialProviders".into(), Value::Array(providers));
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

fn oauth_update(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    require_object(request)?;
    let name = provider_name(request)?;
    let key = provider_key("oauth2", region, &name);
    let Some(mut item) = stored_value(state, "credential_providers", &key) else {
        return Err(not_found(format!(
            "OAuth2 credential provider not found: {name}"
        )));
    };
    let vendor = text_field(request, "credentialProviderVendor").unwrap_or_default();
    validate_oauth_vendor(&vendor)?;
    let config_input = request
        .get("oauth2ProviderConfigInput")
        .and_then(Value::as_object)
        .filter(|input| input.len() == 1);
    let Some(input) = config_input else {
        return Err(validation(
            "oauth2ProviderConfigInput must contain exactly one provider configuration",
        ));
    };
    let (input_key, input_value) = input.iter().next().unwrap();
    let Some(config_map) = input_value.as_object() else {
        return Err(validation(
            "oauth2ProviderConfigInput does not match credentialProviderVendor",
        ));
    };
    if input_key != expected_oauth_config_key(&vendor) {
        return Err(validation(
            "oauth2ProviderConfigInput does not match credentialProviderVendor",
        ));
    }
    let config = config_map.clone();
    validate_oauth_provider_config(&vendor, &config)?;
    let source = map_text(&config, "clientSecretSource").unwrap_or_else(|| {
        item.get("clientSecretSource")
            .filter(|value| !value.is_null())
            .map(scalar_text)
            .unwrap_or_else(|| "MANAGED".to_owned())
    });
    if source != "MANAGED" && source != "EXTERNAL" {
        return Err(validation("clientSecretSource must be MANAGED or EXTERNAL"));
    }
    let secret_config = config.get("clientSecretConfig");
    if source == "EXTERNAL" {
        validate_secret_reference(secret_config, "clientSecretConfig")?;
    }
    if let Some(client_secret) = map_text(&config, "clientSecret") {
        if client_secret.chars().count() > 2048 {
            return Err(validation("clientSecret exceeds maximum length of 2048"));
        }
    }
    if let Some(map) = item.as_object_mut() {
        map.insert("credentialProviderVendor".into(), json!(vendor));
        map.insert("clientSecretSource".into(), json!(source));
        if source == "EXTERNAL" {
            let config = secret_config.and_then(Value::as_object).unwrap();
            map.insert(
                "clientSecretArn".into(),
                json!({"secretArn": config.get("secretId").map(scalar_text).unwrap_or_default()}),
            );
            map.insert(
                "clientSecretJsonKey".into(),
                json!(config.get("jsonKey").map(scalar_text).unwrap_or_default()),
            );
        } else {
            map.insert(
                "clientSecretArn".into(),
                json!({"secretArn": managed_oauth_secret_arn(region, &name)}),
            );
            map.insert("clientSecretJsonKey".into(), json!("clientSecret"));
        }
        let mut output = Map::new();
        output.insert(input_key.clone(), oauth_output_config(&vendor, &config));
        map.insert("oauth2ProviderConfigOutput".into(), Value::Object(output));
        map.insert("status".into(), json!("READY"));
        map.insert("lastUpdatedTime".into(), json!(now_epoch_secs()));
    }
    state.credential_providers.insert(key, item.clone());
    Ok((200, strip_fields(&item, &["tags"])))
}

fn oauth_delete(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    require_object(request)?;
    let name = provider_name(request)?;
    let key = provider_key("oauth2", region, &name);
    if stored_value(state, "credential_providers", &key).is_none() {
        return Err(not_found(format!(
            "OAuth2 credential provider not found: {name}"
        )));
    }
    state.credential_providers.remove(&key);
    Ok((204, Value::Null))
}

// ---------------------------------------------------------------------------
// Harnesses
// ---------------------------------------------------------------------------

fn harness_now() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

fn harness_key(region: &str, id: &str) -> String {
    format!("harness:{region}:{id}")
}

fn harness_prefix(region: &str) -> String {
    format!("harness:{region}:")
}

fn harness_arn(harness: &Value, region: &str) -> String {
    format!(
        "arn:aws:bedrock-agentcore:{region}:{}:harness/{}",
        crate::config::account_id(),
        harness.get("harnessId").map(scalar_text).unwrap_or_default()
    )
}

fn harness_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    let length = name.chars().count();
    (1..=40).contains(&length)
        && chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn iam_role_arn_ok(arn: &str, allow_empty_account: bool) -> bool {
    let Some(parts) = super::bedrock_agentcore::parse_arn(arn) else {
        return false;
    };
    if parts.service != "iam" || !partition_ok(&parts.partition) {
        return false;
    }
    if !parts.region.is_empty() {
        return false;
    }
    if !(parts.account.is_empty() && allow_empty_account
        || (parts.account.len() == 12
            && parts.account.chars().all(|character| character.is_ascii_digit())))
    {
        return false;
    }
    parts
        .resource
        .strip_prefix("role/")
        .is_some_and(|rest| !rest.is_empty())
}

fn require_role_arn(role_arn: Option<String>) -> Result<String, LawsError> {
    match role_arn {
        Some(arn) if iam_role_arn_ok(&arn, true) => Ok(arn),
        _ => Err(validation("executionRoleArn must be the ARN of an IAM role")),
    }
}

fn json_as_int_default(node: Option<&Value>, default: i32) -> i32 {
    node.and_then(can_convert_to_int).unwrap_or(default)
}

fn runtime_environment(
    harness_name: &str,
    existing: Option<&Value>,
    requested: Option<&Value>,
    region: &str,
) -> Value {
    let runtime_name = format!("harness_{harness_name}");
    let runtime_id = existing
        .and_then(|value| value.get("agentRuntimeId"))
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .unwrap_or_else(|| {
            format!(
                "{runtime_name}-{}",
                random_alphanumeric(10)
            )
        });
    let requested_lifecycle = requested.and_then(|value| value.get("lifecycleConfiguration"));
    let idle = json_as_int_default(
        requested_lifecycle.and_then(|value| value.get("idleRuntimeSessionTimeout")),
        900,
    );
    let lifetime = json_as_int_default(
        requested_lifecycle.and_then(|value| value.get("maxLifetime")),
        28800,
    );
    let network = requested
        .and_then(|value| value.get("networkConfiguration"))
        .filter(|value| value.is_object())
        .cloned()
        .unwrap_or_else(|| json!({"networkMode": "PUBLIC"}));
    let mut runtime = Map::new();
    runtime.insert(
        "agentRuntimeArn".into(),
        json!(format!(
            "arn:aws:bedrock-agentcore:{region}:{}:runtime/{runtime_id}",
            crate::config::account_id()
        )),
    );
    runtime.insert("agentRuntimeName".into(), json!(runtime_name));
    runtime.insert("agentRuntimeId".into(), json!(runtime_id));
    runtime.insert(
        "lifecycleConfiguration".into(),
        json!({
            "idleRuntimeSessionTimeout": idle,
            "maxLifetime": lifetime
        }),
    );
    runtime.insert("networkConfiguration".into(), network);
    if let Some(filesystems) = requested
        .and_then(|value| value.get("filesystemConfigurations"))
        .filter(|value| value.is_array())
    {
        runtime.insert("filesystemConfigurations".into(), filesystems.clone());
    }
    json!({"agentCoreRuntimeEnvironment": Value::Object(runtime)})
}

fn with_harness_defaults(mut configuration: Map<String, Value>) -> Value {
    if let Some(model) = configuration.get_mut("model").and_then(Value::as_object_mut) {
        if let Some(bedrock) = model
            .get_mut("bedrockModelConfig")
            .and_then(Value::as_object_mut)
        {
            if !bedrock
                .get("apiFormat")
                .is_some_and(|value| !value.is_null())
            {
                bedrock.insert("apiFormat".into(), json!("converse_stream"));
            }
        }
    }
    for list in ["systemPrompt", "tools", "skills", "allowedTools"] {
        if !configuration
            .get(list)
            .is_some_and(|value| !value.is_null())
        {
            configuration.insert(list.into(), json!([]));
        }
    }
    if !configuration
        .get("truncation")
        .is_some_and(|value| !value.is_null())
    {
        configuration.insert(
            "truncation".into(),
            json!({
                "strategy": "sliding_window",
                "config": {"slidingWindow": {"messagesCount": 150}}
            }),
        );
    }
    if !configuration
        .get("environmentVariables")
        .is_some_and(|value| !value.is_null())
    {
        configuration.insert("environmentVariables".into(), json!({}));
    }
    let mut ordered = Map::new();
    for member in HARNESS_MEMBER_ORDER {
        if let Some(value) = configuration.get(*member).filter(|value| !value.is_null()) {
            ordered.insert((*member).to_owned(), value.clone());
        }
    }
    Value::Object(ordered)
}

fn harness_versions(harness: &Value) -> Vec<Value> {
    harness
        .get("versions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn harness_current(harness: &Value) -> Value {
    harness_versions(harness)
        .last()
        .cloned()
        .unwrap_or(Value::Null)
}

fn harness_find(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
) -> Result<Value, LawsError> {
    stored_value(state, "harnesses", &harness_key(region, id))
        .ok_or_else(|| not_found(format!("Agent with name {id} not found.")))
}

fn harness_wrapped(harness: &Value, version: &Value, region: &str) -> Value {
    let mut node = Map::new();
    node.insert(
        "harnessId".into(),
        harness.get("harnessId").cloned().unwrap_or(Value::Null),
    );
    node.insert(
        "harnessName".into(),
        harness
            .get("harnessName")
            .cloned()
            .unwrap_or(Value::Null),
    );
    node.insert("arn".into(), json!(harness_arn(harness, region)));
    node.insert(
        "status".into(),
        harness.get("status").cloned().unwrap_or(Value::Null),
    );
    node.insert(
        "harnessVersion".into(),
        version.get("version").cloned().unwrap_or(Value::Null),
    );
    node.insert(
        "executionRoleArn".into(),
        version
            .get("executionRoleArn")
            .cloned()
            .unwrap_or(Value::Null),
    );
    node.insert(
        "createdAt".into(),
        harness.get("createdAt").cloned().unwrap_or(Value::Null),
    );
    node.insert(
        "updatedAt".into(),
        version.get("createdAt").cloned().unwrap_or(Value::Null),
    );
    if let Some(configuration) = version.get("configuration").and_then(Value::as_object) {
        for member in HARNESS_MEMBER_ORDER {
            if let Some(value) = configuration
                .get(*member)
                .filter(|value| !value.is_null())
            {
                node.insert((*member).to_owned(), value.clone());
            }
        }
    }
    json!({"harness": Value::Object(node)})
}

fn harness_create(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    require_object_capital(request)?;
    let client_token = text_field(request, "clientToken");
    if let Some(token) = &client_token {
        if let Some(replay) = scan_values(state, "harnesses", &harness_prefix(region))
            .into_iter()
            .find(|harness| {
                harness
                    .get("clientToken")
                    .filter(|value| !value.is_null())
                    .map(scalar_text)
                    .as_deref()
                    == Some(token.as_str())
            })
        {
            let version = harness_current(&replay);
            return Ok((201, harness_wrapped(&replay, &version, region)));
        }
    }
    let Some(name) = text_field(request, "harnessName").filter(|name| harness_name_ok(name))
    else {
        return Err(validation(
            "harnessName must start with a letter and contain up to 40 letters, digits and underscores",
        ));
    };
    let role_arn = require_role_arn(text_field(request, "executionRoleArn"))?;
    let tags = string_map(request.get("tags")).unwrap_or_default();
    if tags.len() > MAX_TAGS {
        return Err(validation(format!(
            "A harness can have at most {MAX_TAGS} tags."
        )));
    }
    let taken = scan_values(state, "harnesses", &harness_prefix(region))
        .iter()
        .any(|harness| harness.get("harnessName").map(scalar_text).as_deref() == Some(name.as_str()));
    if taken {
        return Err(conflict(format!(
            "A harness named {name} already exists."
        )));
    }
    let mut configuration = Map::new();
    for member in HARNESS_PLAIN_MEMBERS
        .iter()
        .chain(HARNESS_OPTIONAL_MEMBERS.iter())
    {
        if let Some(value) = request
            .get(*member)
            .filter(|value| !value.is_null())
        {
            configuration.insert((*member).to_owned(), value.clone());
        }
    }
    let environment_requested = request
        .get("environment")
        .and_then(|value| value.get("agentCoreRuntimeEnvironment"));
    configuration.insert(
        "environment".into(),
        runtime_environment(&name, None, environment_requested, region),
    );
    let now = harness_now();
    let harness_id = format!("{name}-{}", random_alphanumeric(10));
    let version = json!({
        "version": "1",
        "createdAt": now,
        "executionRoleArn": role_arn,
        "configuration": with_harness_defaults(configuration)
    });
    let harness = json!({
        "harnessId": harness_id,
        "harnessName": name,
        "status": "READY",
        "createdAt": now,
        "updatedAt": now,
        "clientToken": client_token,
        "tags": tags,
        "versions": [version]
    });
    state
        .harnesses
        .insert(harness_key(region, &harness_id), harness.clone());
    Ok((201, harness_wrapped(&harness, &version, region)))
}

fn harness_get(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    version: Option<&str>,
) -> OpResult {
    let harness = harness_find(state, region, id)?;
    let chosen = match version {
        None => harness_current(&harness),
        Some(wanted) => harness_versions(&harness)
            .into_iter()
            .find(|candidate| candidate.get("version").map(scalar_text).as_deref() == Some(wanted))
            .ok_or_else(|| {
                not_found(format!("Version {wanted} not found for harness {id}"))
            })?,
    };
    Ok((200, harness_wrapped(&harness, &chosen, region)))
}

fn harness_list(
    state: &BedrockAgentCoreState,
    region: &str,
    max_results: Option<i32>,
    next_token: Option<&str>,
) -> OpResult {
    let all = scan_values(state, "harnesses", &harness_prefix(region));
    let (page, next) = paginate(
        all,
        |harness| {
            harness
                .get("harnessId")
                .map(scalar_text)
                .unwrap_or_default()
        },
        max_results,
        next_token,
        100,
        100,
    )?;
    let harnesses: Vec<Value> = page
        .iter()
        .map(|harness| {
            let current = harness_current(harness);
            json!({
                "harnessId": harness.get("harnessId").cloned().unwrap_or(Value::Null),
                "harnessName": harness.get("harnessName").cloned().unwrap_or(Value::Null),
                "arn": harness_arn(harness, region),
                "status": harness.get("status").cloned().unwrap_or(Value::Null),
                "createdAt": harness.get("createdAt").cloned().unwrap_or(Value::Null),
                "updatedAt": harness.get("updatedAt").cloned().unwrap_or(Value::Null),
                "harnessVersion": current.get("version").cloned().unwrap_or(Value::Null)
            })
        })
        .collect();
    let mut body = Map::new();
    body.insert("harnesses".into(), Value::Array(harnesses));
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

fn harness_update(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    request: &Value,
) -> OpResult {
    require_object_capital(request)?;
    let mut harness = harness_find(state, region, id)?;
    let current = harness_current(&harness);
    let current_config = current
        .get("configuration")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let role_arn = if let Some(value) = request
        .get("executionRoleArn")
        .filter(|value| !value.is_null())
    {
        require_role_arn(Some(scalar_text(value)))?
    } else {
        current
            .get("executionRoleArn")
            .map(scalar_text)
            .unwrap_or_default()
    };
    let next = current
        .get("version")
        .map(scalar_text)
        .and_then(|version| version.parse::<i32>().ok())
        .unwrap_or(1)
        + 1;
    let mut configuration = current_config.clone();
    for member in HARNESS_PLAIN_MEMBERS {
        if let Some(value) = request
            .get(*member)
            .filter(|value| !value.is_null())
        {
            configuration.insert((*member).to_owned(), value.clone());
        }
    }
    for member in HARNESS_OPTIONAL_MEMBERS {
        let Some(wrapper) = request
            .get(*member)
            .filter(|value| !value.is_null())
        else {
            continue;
        };
        match wrapper.get("optionalValue").filter(|value| !value.is_null()) {
            Some(value) => {
                configuration.insert((*member).to_owned(), value.clone());
            }
            None => {
                configuration.remove(*member);
            }
        }
    }
    let harness_name = harness.get("harnessName").map(scalar_text).unwrap_or_default();
    let environment_requested = request
        .get("environment")
        .and_then(|value| value.get("agentCoreRuntimeEnvironment"));
    if environment_requested.is_some_and(|value| value.is_object()) {
        let existing = configuration
            .get("environment")
            .and_then(|value| value.get("agentCoreRuntimeEnvironment"));
        configuration.insert(
            "environment".into(),
            runtime_environment(&harness_name, existing, environment_requested, region),
        );
    }
    let now = harness_now();
    let version = json!({
        "version": next.to_string(),
        "createdAt": now,
        "executionRoleArn": role_arn,
        "configuration": with_harness_defaults(configuration)
    });
    if let Some(versions) = harness.get_mut("versions").and_then(Value::as_array_mut) {
        versions.push(version.clone());
    }
    if let Some(map) = harness.as_object_mut() {
        map.insert("updatedAt".into(), json!(now));
    }
    state
        .harnesses
        .insert(harness_key(region, id), harness.clone());
    Ok((200, harness_wrapped(&harness, &version, region)))
}

fn harness_delete(state: &BedrockAgentCoreState, region: &str, id: &str) -> OpResult {
    let mut harness = harness_find(state, region, id)?;
    state.harnesses.remove(&harness_key(region, id));
    if let Some(map) = harness.as_object_mut() {
        map.insert("status".into(), json!("DELETING"));
    }
    let current = harness_current(&harness);
    Ok((200, harness_wrapped(&harness, &current, region)))
}

fn harness_list_versions(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    max_results: Option<i32>,
    next_token: Option<&str>,
) -> OpResult {
    let harness = harness_find(state, region, id)?;
    let all = harness_versions(&harness);
    let (page, next) = paginate(
        all,
        |version| {
            let number = version
                .get("version")
                .map(scalar_text)
                .and_then(|value| value.parse::<i32>().ok())
                .unwrap_or(0);
            format!("{:05}", 99999 - number)
        },
        max_results,
        next_token,
        100,
        100,
    )?;
    let versions: Vec<Value> = page
        .iter()
        .map(|version| {
            json!({
                "harnessId": harness.get("harnessId").cloned().unwrap_or(Value::Null),
                "harnessName": harness.get("harnessName").cloned().unwrap_or(Value::Null),
                "arn": harness_arn(&harness, region),
                "harnessVersion": version.get("version").cloned().unwrap_or(Value::Null),
                "status": harness.get("status").cloned().unwrap_or(Value::Null),
                "createdAt": version.get("createdAt").cloned().unwrap_or(Value::Null),
                "updatedAt": version.get("createdAt").cloned().unwrap_or(Value::Null)
            })
        })
        .collect();
    let mut body = Map::new();
    body.insert("harnessVersions".into(), Value::Array(versions));
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

fn tags_map_from_value(value: Option<&Value>) -> HashMap<String, String> {
    value
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .map(|(key, value)| (key.clone(), scalar_text(value)))
                .collect()
        })
        .unwrap_or_default()
}

fn harness_by_arn(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
) -> Result<Value, LawsError> {
    let Some(resource) = arn_resource(arn) else {
        return Err(validation(format!("Unsupported resource ARN: {arn}")));
    };
    if !resource.starts_with("harness/") {
        return Err(validation(format!("Unsupported resource ARN: {arn}")));
    }
    harness_find(state, region, &resource["harness/".len()..])
}

pub(crate) fn harness_tags(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
) -> Result<HashMap<String, String>, LawsError> {
    let harness = harness_by_arn(state, region, arn)?;
    Ok(tags_map_from_value(harness.get("tags")))
}

pub(crate) fn tag_harness_for_arn(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
    tags: HashMap<String, String>,
) -> Result<(), LawsError> {
    let mut harness = harness_by_arn(state, region, arn)?;
    let mut merged = tags_map_from_value(harness.get("tags"));
    merged.extend(tags);
    if merged.len() > MAX_TAGS {
        return Err(validation(format!(
            "A harness can have at most {MAX_TAGS} tags."
        )));
    }
    if let Some(map) = harness.as_object_mut() {
        map.insert("tags".into(), json!(merged));
    }
    let id = harness.get("harnessId").map(scalar_text).unwrap_or_default();
    state
        .harnesses
        .insert(harness_key(region, &id), harness);
    Ok(())
}

pub(crate) fn untag_harness_for_arn(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
    keys: &[String],
) -> Result<(), LawsError> {
    let mut harness = harness_by_arn(state, region, arn)?;
    let mut held = tags_map_from_value(harness.get("tags"));
    for key in keys {
        held.remove(key);
    }
    if let Some(map) = harness.as_object_mut() {
        map.insert("tags".into(), json!(held));
    }
    let id = harness.get("harnessId").map(scalar_text).unwrap_or_default();
    state
        .harnesses
        .insert(harness_key(region, &id), harness);
    Ok(())
}

// ---------------------------------------------------------------------------
// Memories
// ---------------------------------------------------------------------------

fn memory_key(region: &str, id: &str) -> String {
    format!("memory:{region}:{id}")
}

fn memory_prefix(region: &str) -> String {
    format!("memory:{region}:")
}

fn memory_arn(memory_id: &str, region: &str) -> String {
    format!(
        "arn:aws:bedrock-agentcore:{region}:{}:memory/{memory_id}",
        crate::config::account_id()
    )
}

fn memory_sanitize(name: &str) -> String {
    let mut sanitized: String = name
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || *character == '_')
        .collect();
    if sanitized.is_empty() || !sanitized.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
        sanitized = format!("m{sanitized}");
    }
    if sanitized.chars().count() > 60 {
        sanitized = sanitized.chars().take(60).collect();
    }
    sanitized
}

fn memory_find(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
) -> Result<Value, LawsError> {
    stored_value(state, "memories", &memory_key(region, id))
        .ok_or_else(|| not_found(format!("Memory not found: {id}")))
}

fn memory_wrapped(memory: &Value, region: &str) -> Value {
    let memory_id = memory.get("memoryId").map(scalar_text).unwrap_or_default();
    let mut node = Map::new();
    node.insert("arn".into(), json!(memory_arn(&memory_id, region)));
    node.insert("id".into(), json!(memory_id));
    node.insert(
        "name".into(),
        memory.get("name").cloned().unwrap_or(Value::Null),
    );
    node.insert(
        "status".into(),
        memory.get("status").cloned().unwrap_or(Value::Null),
    );
    if let Some(description) = memory.get("description").filter(|value| !value.is_null()) {
        node.insert("description".into(), description.clone());
    }
    if let Some(expiry) = memory
        .get("eventExpiryDuration")
        .filter(|value| !value.is_null())
    {
        node.insert("eventExpiryDuration".into(), expiry.clone());
    }
    if let Some(key) = memory.get("encryptionKeyArn").filter(|value| !value.is_null()) {
        node.insert("encryptionKeyArn".into(), key.clone());
    }
    if let Some(role) = memory
        .get("memoryExecutionRoleArn")
        .filter(|value| !value.is_null())
    {
        node.insert("memoryExecutionRoleArn".into(), role.clone());
    }
    node.insert(
        "createdAt".into(),
        memory.get("createdAt").cloned().unwrap_or(Value::Null),
    );
    node.insert(
        "updatedAt".into(),
        memory.get("updatedAt").cloned().unwrap_or(Value::Null),
    );
    json!({"memory": Value::Object(node)})
}

fn memory_validate_expiry(expiry: i32) -> Result<(), LawsError> {
    if !(3..=365).contains(&expiry) {
        return Err(validation("eventExpiryDuration must be between 3 and 365"));
    }
    Ok(())
}

fn memory_create(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    let client_token = text_field(request, "clientToken");
    if let Some(token) = &client_token {
        if let Some(replay) = scan_values(state, "memories", &memory_prefix(region))
            .into_iter()
            .find(|memory| {
                memory
                    .get("clientToken")
                    .filter(|value| !value.is_null())
                    .map(scalar_text)
                    .as_deref()
                    == Some(token.as_str())
            })
        {
            return Ok((202, memory_wrapped(&replay, region)));
        }
    }
    let Some(name) = text_field(request, "name").filter(|value| !value.trim().is_empty()) else {
        return Err(validation("name is required"));
    };
    let expiry = request
        .get("eventExpiryDuration")
        .filter(|value| !value.is_null())
        .map(|value| can_convert_to_int(value).unwrap_or(0));
    let Some(expiry) = expiry else {
        return Err(validation("eventExpiryDuration is required"));
    };
    memory_validate_expiry(expiry)?;
    let now = now_epoch_secs();
    let memory_id = format!("{}-{}", memory_sanitize(&name), random_alphanumeric(10));
    let tags = string_map(request.get("tags")).unwrap_or_default();
    let mut memory = Map::new();
    memory.insert("memoryId".into(), json!(memory_id));
    memory.insert("name".into(), json!(name));
    memory.insert("status".into(), json!("ACTIVE"));
    if let Some(description) = text_field(request, "description") {
        memory.insert("description".into(), json!(description));
    }
    memory.insert("eventExpiryDuration".into(), json!(expiry));
    if let Some(key) = text_field(request, "encryptionKeyArn") {
        memory.insert("encryptionKeyArn".into(), json!(key));
    }
    if let Some(role) = text_field(request, "memoryExecutionRoleArn") {
        memory.insert("memoryExecutionRoleArn".into(), json!(role));
    }
    memory.insert("createdAt".into(), json!(now));
    memory.insert("updatedAt".into(), json!(now));
    memory.insert(
        "accountId".into(),
        json!(crate::config::account_id()),
    );
    memory.insert("clientToken".into(), json!(client_token));
    memory.insert("tags".into(), json!(tags));
    let value = Value::Object(memory);
    state
        .memories
        .insert(memory_key(region, &memory_id), value.clone());
    Ok((202, memory_wrapped(&value, region)))
}

fn memory_get(state: &BedrockAgentCoreState, region: &str, id: &str) -> OpResult {
    let memory = memory_find(state, region, id)?;
    Ok((200, memory_wrapped(&memory, region)))
}

fn memory_update(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    request: &Value,
) -> OpResult {
    let expiry = request
        .get("eventExpiryDuration")
        .filter(|value| !value.is_null())
        .map(|value| can_convert_to_int(value).unwrap_or(0));
    if let Some(expiry) = expiry {
        memory_validate_expiry(expiry)?;
    }
    let mut memory = memory_find(state, region, id)?;
    if let Some(description) = text_field(request, "description") {
        if let Some(map) = memory.as_object_mut() {
            map.insert("description".into(), json!(description));
        }
    }
    if let Some(expiry) = expiry {
        if let Some(map) = memory.as_object_mut() {
            map.insert("eventExpiryDuration".into(), json!(expiry));
        }
    }
    if let Some(role) = text_field(request, "memoryExecutionRoleArn") {
        if let Some(map) = memory.as_object_mut() {
            map.insert("memoryExecutionRoleArn".into(), json!(role));
        }
    }
    if let Some(map) = memory.as_object_mut() {
        map.insert("updatedAt".into(), json!(now_epoch_secs()));
    }
    state
        .memories
        .insert(memory_key(region, id), memory.clone());
    Ok((202, memory_wrapped(&memory, region)))
}

fn memory_delete(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    client_token: Option<&str>,
) -> OpResult {
    let Some(mut memory) = stored_value(state, "memories", &memory_key(region, id)) else {
        if let Some(token) = client_token {
            if ledger_contains(&state.deleted_memory_tokens, &format!("{region} {token}")) {
                return Ok((
                    202,
                    json!({"memoryId": id, "status": "DELETING"}),
                ));
            }
        }
        return Err(not_found(format!("Memory not found: {id}")));
    };
    state.memories.remove(&memory_key(region, id));
    if let Some(token) = client_token {
        ledger_record(&state.deleted_memory_tokens, format!("{region} {token}"));
    }
    if let Some(map) = memory.as_object_mut() {
        map.insert("status".into(), json!("DELETING"));
    }
    Ok((
        202,
        json!({"memoryId": id, "status": "DELETING"}),
    ))
}

fn memory_list(
    state: &BedrockAgentCoreState,
    region: &str,
    max_results: Option<i32>,
    next_token: Option<&str>,
) -> OpResult {
    let all = scan_values(state, "memories", &memory_prefix(region));
    let (page, next) = paginate(
        all,
        |memory| {
            memory
                .get("memoryId")
                .map(scalar_text)
                .unwrap_or_default()
        },
        max_results,
        next_token,
        100,
        100,
    )?;
    let memories: Vec<Value> = page
        .iter()
        .map(|memory| {
            let memory_id = memory.get("memoryId").map(scalar_text).unwrap_or_default();
            json!({
                "arn": memory_arn(&memory_id, region),
                "id": memory_id,
                "status": memory.get("status").cloned().unwrap_or(Value::Null),
                "createdAt": memory.get("createdAt").cloned().unwrap_or(Value::Null),
                "updatedAt": memory.get("updatedAt").cloned().unwrap_or(Value::Null)
            })
        })
        .collect();
    let mut body = Map::new();
    body.insert("memories".into(), Value::Array(memories));
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

fn memory_by_arn(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
) -> Result<Value, LawsError> {
    let Some(resource) = arn_resource(arn) else {
        return Err(validation(format!("Unsupported resource ARN: {arn}")));
    };
    if !resource.starts_with("memory/") {
        return Err(validation(format!("Unsupported resource ARN: {arn}")));
    }
    memory_find(state, region, &resource["memory/".len()..])
}

pub(crate) fn memory_tags(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
) -> Result<HashMap<String, String>, LawsError> {
    let memory = memory_by_arn(state, region, arn)?;
    Ok(tags_map_from_value(memory.get("tags")))
}

pub(crate) fn tag_memory_for_arn(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
    tags: HashMap<String, String>,
) -> Result<(), LawsError> {
    let mut memory = memory_by_arn(state, region, arn)?;
    let mut held = tags_map_from_value(memory.get("tags"));
    held.extend(tags);
    if let Some(map) = memory.as_object_mut() {
        map.insert("tags".into(), json!(held));
    }
    let id = memory.get("memoryId").map(scalar_text).unwrap_or_default();
    state.memories.insert(memory_key(region, &id), memory);
    Ok(())
}

pub(crate) fn untag_memory_for_arn(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
    keys: &[String],
) -> Result<(), LawsError> {
    let mut memory = memory_by_arn(state, region, arn)?;
    let mut held = tags_map_from_value(memory.get("tags"));
    for key in keys {
        held.remove(key);
    }
    if let Some(map) = memory.as_object_mut() {
        map.insert("tags".into(), json!(held));
    }
    let id = memory.get("memoryId").map(scalar_text).unwrap_or_default();
    state.memories.insert(memory_key(region, &id), memory);
    Ok(())
}

// ---------------------------------------------------------------------------
// Tools: browsers, code interpreters, browser profiles
// ---------------------------------------------------------------------------

fn tool_id_ok(id: &str) -> bool {
    if id.len() < 12 {
        return false;
    }
    let split = id.len() - 11;
    let (prefix, suffix) = id.split_at(split);
    if !suffix.starts_with('-')
        || !suffix[1..]
            .chars()
            .all(|character| character.is_ascii_alphanumeric())
    {
        return false;
    }
    let mut chars = prefix.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    let length = prefix.chars().count();
    (1..=48).contains(&length)
        && chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn tool_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    let length = name.chars().count();
    (1..=48).contains(&length)
        && chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn tool_client_token_ok(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 33 || bytes.len() > 256 {
        return false;
    }
    let is_alnum = |byte: u8| byte.is_ascii_alphanumeric();
    is_alnum(bytes[0])
        && is_alnum(bytes[bytes.len() - 1])
        && bytes.iter().all(|byte| is_alnum(*byte) || *byte == b'-')
}

fn tools_prefix(family: &str, region: &str) -> String {
    format!("{family}:{region}:")
}

fn tools_key(family: &str, region: &str, id: &str) -> String {
    format!("{family}:{region}:{id}")
}

fn tools_items(state: &BedrockAgentCoreState, family: &str, region: &str) -> Vec<Value> {
    scan_values(state, "tools", &tools_prefix(family, region))
}

fn tools_find_by(
    state: &BedrockAgentCoreState,
    family: &str,
    region: &str,
    matches: impl Fn(&Value) -> bool,
) -> Option<Value> {
    tools_items(state, family, region)
        .into_iter()
        .find(|item| matches(item))
}

fn system_browser(region: &str) -> Value {
    json!({
        "browserId": "aws.browser.v1",
        "browserArn": format!("arn:aws:bedrock-agentcore:{region}:{}:browser/aws.browser.v1", crate::config::account_id()),
        "name": "aws.browser.v1",
        "status": "READY",
        "createdAt": "1970-01-01T00:00:00Z",
        "lastUpdatedAt": "1970-01-01T00:00:00Z",
        "networkConfiguration": {"networkMode": "PUBLIC"}
    })
}

fn system_code_interpreter(region: &str) -> Value {
    json!({
        "codeInterpreterId": "aws.codeinterpreter.v1",
        "codeInterpreterArn": format!("arn:aws:bedrock-agentcore:{region}:aws:code-interpreter/aws.codeinterpreter.v1"),
        "name": "aws.codeinterpreter.v1",
        "status": "READY",
        "createdAt": "1970-01-01T00:00:00Z",
        "lastUpdatedAt": "1970-01-01T00:00:00Z",
        "networkConfiguration": {"networkMode": "SANDBOX"}
    })
}

fn validate_description(description: Option<&Value>) -> Result<(), LawsError> {
    let Some(description) = description.filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let valid = description.as_str().is_some_and(|text| {
        let length = text.chars().count();
        (1..=4096).contains(&length)
    });
    if !valid {
        return Err(validation(
            "description must be between 1 and 4096 characters",
        ));
    }
    Ok(())
}

fn validate_array(
    value: Option<&Value>,
    field: &str,
    min: usize,
    max: usize,
) -> Result<(), LawsError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let Some(items) = value.as_array() else {
        return Err(validation(format!(
            "{field} must contain between {min} and {max} items"
        )));
    };
    if items.len() < min || items.len() > max {
        return Err(validation(format!(
            "{field} must contain between {min} and {max} items"
        )));
    }
    Ok(())
}

fn validate_vpc_ids(
    value: Option<&Value>,
    field: &str,
    prefix: &str,
) -> Result<(), LawsError> {
    let Some(Value::Array(items)) = value else {
        return Err(validation(format!(
            "{field} must contain between 1 and 16 items"
        )));
    };
    if items.is_empty() || items.len() > 16 {
        return Err(validation(format!(
            "{field} must contain between 1 and 16 items"
        )));
    }
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(validation(format!("{field} contains an invalid identifier")));
        };
        let Some(rest) = text.strip_prefix(prefix) else {
            return Err(validation(format!("{field} contains an invalid identifier")));
        };
        if !(8..=17).contains(&rest.len())
            || !rest.chars().all(|character| character.is_ascii_alphanumeric())
        {
            return Err(validation(format!("{field} contains an invalid identifier")));
        }
    }
    Ok(())
}

fn validate_network_configuration(
    network: &Map<String, Value>,
    code_interpreter: bool,
) -> Result<(), LawsError> {
    let mode = match network.get("networkMode") {
        Some(Value::String(mode)) if !mode.trim().is_empty() => mode.clone(),
        _ => return Err(validation("networkConfiguration.networkMode is required")),
    };
    let valid = if code_interpreter {
        matches!(mode.as_str(), "PUBLIC" | "SANDBOX" | "VPC")
    } else {
        matches!(mode.as_str(), "PUBLIC" | "VPC")
    };
    if !valid {
        return Err(validation(if code_interpreter {
            "networkMode must be PUBLIC, SANDBOX, or VPC"
        } else {
            "networkMode must be PUBLIC or VPC"
        }));
    }
    let vpc_config = network.get("vpcConfig");
    if mode == "VPC" && !vpc_config.is_some_and(Value::is_object) {
        return Err(validation("vpcConfig is required when networkMode is VPC"));
    }
    let Some(vpc_config) = vpc_config else {
        return Ok(());
    };
    if vpc_config.is_null() {
        return Ok(());
    }
    let Some(vpc) = vpc_config.as_object() else {
        return Err(validation("vpcConfig must be an object"));
    };
    validate_vpc_ids(vpc.get("securityGroups"), "securityGroups", "sg-")?;
    validate_vpc_ids(vpc.get("subnets"), "subnets", "subnet-")?;
    Ok(())
}

fn validate_common_create_fields(
    request: &Value,
    browser: bool,
) -> Result<(), LawsError> {
    validate_description(request.get("description"))?;
    validate_tag_fields(request.get("tags"))?;
    if let Some(role) = request
        .get("executionRoleArn")
        .filter(|value| !value.is_null())
    {
        let Some(role_text) = role.as_str() else {
            return Err(validation("executionRoleArn must be a string"));
        };
        if role_text.is_empty()
            || role_text.chars().count() > 2048
            || !iam_role_arn_ok(role_text, true)
        {
            return Err(validation("executionRoleArn is invalid"));
        }
    }
    validate_array(request.get("certificates"), "certificates", 1, 200)?;
    validate_array(
        request.get("filesystemConfigurations"),
        "filesystemConfigurations",
        0,
        10,
    )?;
    if browser {
        validate_array(
            request.get("enterprisePolicies"),
            "enterprisePolicies",
            0,
            100,
        )?;
    }
    Ok(())
}

fn tool_required_name(request: &Value) -> Result<String, LawsError> {
    let Some(name) = text_field(request, "name").filter(|value| !value.trim().is_empty()) else {
        return Err(validation("name is required"));
    };
    if !tool_name_ok(&name) {
        return Err(validation(
            "name must match [a-zA-Z][a-zA-Z0-9_]{0,47}",
        ));
    }
    Ok(name)
}

fn tool_check_client_token(
    state: &BedrockAgentCoreState,
    family: &str,
    region: &str,
    request: &Value,
) -> Result<Option<Value>, LawsError> {
    let Some(token) = text_field(request, "clientToken") else {
        return Ok(None);
    };
    if !tool_client_token_ok(&token) {
        return Err(validation(
            "clientToken does not satisfy length or pattern constraints",
        ));
    }
    Ok(tools_find_by(state, family, region, |item| {
        item.get("clientToken")
            .filter(|value| !value.is_null())
            .map(scalar_text)
            .as_deref()
            == Some(token.as_str())
    }))
}

fn browser_create(state: &BedrockAgentCoreState, region: &str, request: &Value) -> OpResult {
    require_object(request)?;
    let name = tool_required_name(request)?;
    let Some(network) = request.get("networkConfiguration").and_then(Value::as_object) else {
        return Err(validation("networkConfiguration is required"));
    };
    validate_network_configuration(network, false)?;
    validate_common_create_fields(request, true)?;
    if let Some(existing) = tool_check_client_token(state, "browser", region, request)? {
        return Ok((202, browser_create_response(&existing)));
    }
    let taken = tools_find_by(state, "browser", region, |item| {
        item.get("name").map(scalar_text).as_deref() == Some(name.as_str())
    });
    if taken.is_some() {
        return Err(conflict(format!("Browser already exists: {name}")));
    }
    let id = format!("{name}-{}", random_alphanumeric(10));
    let now = now_iso_nanos();
    let mut browser = request.clone();
    if let Some(map) = browser.as_object_mut() {
        map.insert("browserId".into(), json!(id));
        map.insert(
            "browserArn".into(),
            json!(format!(
                "arn:aws:bedrock-agentcore:{region}:{}:browser-custom/{id}",
                crate::config::account_id()
            )),
        );
        map.insert("status".into(), json!("READY"));
        map.insert("createdAt".into(), json!(now));
        map.insert("lastUpdatedAt".into(), json!(now));
    }
    state.tools.insert(tools_key("browser", region, &id), browser.clone());
    Ok((202, browser_create_response(&browser)))
}

fn browser_create_response(browser: &Value) -> Value {
    let mut map = Map::new();
    for field in ["browserArn", "browserId", "createdAt", "status"] {
        copy_text(browser, &mut map, field);
    }
    Value::Object(map)
}

fn browser_get_raw(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
) -> Result<Value, LawsError> {
    if id == "aws.browser.v1" {
        return Ok(system_browser(region));
    }
    if !tool_id_ok(id) {
        return Err(validation("browserId does not satisfy the required pattern"));
    }
    stored_value(state, "tools", &tools_key("browser", region, id))
        .ok_or_else(|| not_found(format!("Browser not found: {id}")))
}

fn code_interpreter_create(
    state: &BedrockAgentCoreState,
    region: &str,
    request: &Value,
) -> OpResult {
    require_object(request)?;
    let name = tool_required_name(request)?;
    let Some(network) = request.get("networkConfiguration").and_then(Value::as_object) else {
        return Err(validation("networkConfiguration is required"));
    };
    validate_network_configuration(network, true)?;
    validate_common_create_fields(request, false)?;
    if let Some(existing) =
        tool_check_client_token(state, "code-interpreter", region, request)?
    {
        return Ok((202, interpreter_create_response(&existing)));
    }
    let taken = tools_find_by(state, "code-interpreter", region, |item| {
        item.get("name").map(scalar_text).as_deref() == Some(name.as_str())
    });
    if taken.is_some() {
        return Err(conflict(format!(
            "Code interpreter already exists: {name}"
        )));
    }
    let id = format!("{name}-{}", random_alphanumeric(10));
    let now = now_iso_nanos();
    let mut interpreter = request.clone();
    if let Some(map) = interpreter.as_object_mut() {
        map.insert("codeInterpreterId".into(), json!(id));
        map.insert(
            "codeInterpreterArn".into(),
            json!(format!(
                "arn:aws:bedrock-agentcore:{region}:{}:code-interpreter-custom/{id}",
                crate::config::account_id()
            )),
        );
        map.insert("status".into(), json!("READY"));
        map.insert("createdAt".into(), json!(now));
        map.insert("lastUpdatedAt".into(), json!(now));
    }
    state.tools.insert(
        tools_key("code-interpreter", region, &id),
        interpreter.clone(),
    );
    Ok((202, interpreter_create_response(&interpreter)))
}

fn interpreter_create_response(interpreter: &Value) -> Value {
    let mut map = Map::new();
    for field in [
        "codeInterpreterArn",
        "codeInterpreterId",
        "createdAt",
        "status",
    ] {
        copy_text(interpreter, &mut map, field);
    }
    Value::Object(map)
}

fn code_interpreter_get_raw(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
) -> Result<Value, LawsError> {
    if id == "aws.codeinterpreter.v1" {
        return Ok(system_code_interpreter(region));
    }
    if !tool_id_ok(id) {
        return Err(validation(
            "codeInterpreterId does not satisfy the required pattern",
        ));
    }
    stored_value(
        state,
        "tools",
        &tools_key("code-interpreter", region, id),
    )
    .ok_or_else(|| not_found(format!("Code interpreter not found: {id}")))
}

fn browser_profile_create(
    state: &BedrockAgentCoreState,
    region: &str,
    request: &Value,
) -> OpResult {
    require_object(request)?;
    let name = tool_required_name(request)?;
    validate_description(request.get("description"))?;
    validate_tag_fields(request.get("tags"))?;
    if let Some(existing) =
        tool_check_client_token(state, "browser-profile", region, request)?
    {
        return Ok((200, profile_create_response(&existing)));
    }
    let taken = tools_find_by(state, "browser-profile", region, |item| {
        item.get("name").map(scalar_text).as_deref() == Some(name.as_str())
    });
    if taken.is_some() {
        return Err(conflict(format!(
            "Browser profile already exists: {name}"
        )));
    }
    let id = format!("{name}-{}", random_alphanumeric(10));
    let now = now_iso_nanos();
    let mut profile = request.clone();
    if let Some(map) = profile.as_object_mut() {
        map.insert("profileId".into(), json!(id));
        map.insert(
            "profileArn".into(),
            json!(format!(
                "arn:aws:bedrock-agentcore:{region}:{}:browser-profile/{id}",
                crate::config::account_id()
            )),
        );
        map.insert("status".into(), json!("READY"));
        map.insert("createdAt".into(), json!(now));
        map.insert("lastUpdatedAt".into(), json!(now));
    }
    state.tools.insert(
        tools_key("browser-profile", region, &id),
        profile.clone(),
    );
    Ok((200, profile_create_response(&profile)))
}

fn profile_create_response(profile: &Value) -> Value {
    let mut map = Map::new();
    for field in ["createdAt", "profileArn", "profileId", "status"] {
        copy_text(profile, &mut map, field);
    }
    Value::Object(map)
}

fn browser_profile_get_raw(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
) -> Result<Value, LawsError> {
    if !tool_id_ok(id) {
        return Err(validation(
            "profileId does not satisfy the required pattern",
        ));
    }
    stored_value(state, "tools", &tools_key("browser-profile", region, id))
        .ok_or_else(|| not_found(format!("Browser profile not found: {id}")))
}

fn delete_replay_key(
    family: &str,
    region: &str,
    id: &str,
    token: &str,
) -> String {
    format!(
        "delete-replay:{family}:{}:{region}:{id}:{token}",
        crate::config::account_id()
    )
}

fn tool_delete_token(client_token: Option<&str>) -> Result<Option<String>, LawsError> {
    let Some(token) = client_token.filter(|value| !value.trim().is_empty()) else {
        return Ok(None);
    };
    if !tool_client_token_ok(token) {
        return Err(validation(
            "clientToken does not satisfy length or pattern constraints",
        ));
    }
    Ok(Some(token.to_owned()))
}

fn browser_delete(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    client_token: Option<&str>,
) -> OpResult {
    if id == "aws.browser.v1" {
        return Err(validation("System browser cannot be deleted"));
    }
    let Some(token) = tool_delete_token(client_token)? else {
        return browser_delete_now(state, region, id, None);
    };
    let replay_key = delete_replay_key("browser", region, id, &token);
    if let Some(replay) = stored_value(state, "tools", &replay_key) {
        return Ok((202, browser_delete_response(&replay)));
    }
    browser_delete_now(state, region, id, Some(&replay_key))
}

fn browser_delete_now(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    replay_key: Option<&str>,
) -> OpResult {
    let browser = browser_get_raw(state, region, id)?;
    state.tools.remove(&tools_key("browser", region, id));
    let mut deleted = browser;
    if let Some(map) = deleted.as_object_mut() {
        map.insert("status".into(), json!("DELETING"));
        map.insert("lastUpdatedAt".into(), json!(now_iso_nanos()));
    }
    if let Some(replay_key) = replay_key {
        state.tools.insert(replay_key.to_owned(), deleted.clone());
    }
    Ok((202, browser_delete_response(&deleted)))
}

fn browser_delete_response(browser: &Value) -> Value {
    let mut map = Map::new();
    for field in ["browserId", "lastUpdatedAt", "status"] {
        copy_text(browser, &mut map, field);
    }
    Value::Object(map)
}

fn code_interpreter_delete(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    client_token: Option<&str>,
) -> OpResult {
    if id == "aws.codeinterpreter.v1" {
        return Err(validation("System code interpreter cannot be deleted"));
    }
    let Some(token) = tool_delete_token(client_token)? else {
        return code_interpreter_delete_now(state, region, id, None);
    };
    let replay_key = delete_replay_key("code-interpreter", region, id, &token);
    if let Some(replay) = stored_value(state, "tools", &replay_key) {
        return Ok((202, interpreter_delete_response(&replay)));
    }
    code_interpreter_delete_now(state, region, id, Some(&replay_key))
}

fn code_interpreter_delete_now(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    replay_key: Option<&str>,
) -> OpResult {
    let interpreter = code_interpreter_get_raw(state, region, id)?;
    state
        .tools
        .remove(&tools_key("code-interpreter", region, id));
    let mut deleted = interpreter;
    if let Some(map) = deleted.as_object_mut() {
        map.insert("status".into(), json!("DELETING"));
        map.insert("lastUpdatedAt".into(), json!(now_iso_nanos()));
    }
    if let Some(replay_key) = replay_key {
        state.tools.insert(replay_key.to_owned(), deleted.clone());
    }
    Ok((202, interpreter_delete_response(&deleted)))
}

fn interpreter_delete_response(interpreter: &Value) -> Value {
    let mut map = Map::new();
    for field in ["codeInterpreterId", "lastUpdatedAt", "status"] {
        copy_text(interpreter, &mut map, field);
    }
    Value::Object(map)
}

fn browser_profile_delete(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    client_token: Option<&str>,
) -> OpResult {
    let Some(token) = tool_delete_token(client_token)? else {
        return browser_profile_delete_now(state, region, id, None);
    };
    let replay_key = delete_replay_key("browser-profile", region, id, &token);
    if let Some(replay) = stored_value(state, "tools", &replay_key) {
        return Ok((200, profile_delete_response(&replay)));
    }
    browser_profile_delete_now(state, region, id, Some(&replay_key))
}

fn browser_profile_delete_now(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    replay_key: Option<&str>,
) -> OpResult {
    let profile = browser_profile_get_raw(state, region, id)?;
    state
        .tools
        .remove(&tools_key("browser-profile", region, id));
    let mut deleted = profile;
    if let Some(map) = deleted.as_object_mut() {
        map.insert("status".into(), json!("DELETING"));
        map.insert("lastUpdatedAt".into(), json!(now_iso_nanos()));
    }
    if let Some(replay_key) = replay_key {
        state.tools.insert(replay_key.to_owned(), deleted.clone());
    }
    Ok((200, profile_delete_response(&deleted)))
}

fn profile_delete_response(profile: &Value) -> Value {
    let mut map = Map::new();
    for field in [
        "lastSavedAt",
        "lastUpdatedAt",
        "profileArn",
        "profileId",
        "status",
    ] {
        copy_text(profile, &mut map, field);
    }
    Value::Object(map)
}

fn tool_strip_for_get(value: &Value) -> Value {
    strip_fields(value, &["clientToken", "tags"])
}

fn browser_list(
    state: &BedrockAgentCoreState,
    region: &str,
    max_results: Option<i32>,
    next_token: Option<&str>,
    type_filter: Option<&str>,
) -> OpResult {
    let type_filter = type_filter.filter(|value| !value.trim().is_empty());
    if let Some(kind) = type_filter {
        if kind != "SYSTEM" && kind != "CUSTOM" {
            return Err(validation("type must be SYSTEM or CUSTOM"));
        }
    }
    let include_system = type_filter.is_none() || type_filter == Some("SYSTEM");
    let include_custom = type_filter.is_none() || type_filter == Some("CUSTOM");
    let mut all = Vec::new();
    if include_system {
        all.push(system_browser(region));
    }
    if include_custom {
        all.extend(tools_items(state, "browser", region));
    }
    let (page, next) = paginate(
        all,
        |item| item.get("browserId").map(scalar_text).unwrap_or_default(),
        max_results,
        next_token,
        100,
        100,
    )?;
    let summaries: Vec<Value> = page
        .iter()
        .map(|browser| {
            let mut summary = Map::new();
            for field in [
                "browserArn",
                "browserId",
                "createdAt",
                "description",
                "lastUpdatedAt",
                "name",
                "status",
            ] {
                copy_text(browser, &mut summary, field);
            }
            Value::Object(summary)
        })
        .collect();
    let mut body = Map::new();
    body.insert("browserSummaries".into(), Value::Array(summaries));
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

fn code_interpreter_list(
    state: &BedrockAgentCoreState,
    region: &str,
    max_results: Option<i32>,
    next_token: Option<&str>,
    type_filter: Option<&str>,
) -> OpResult {
    let type_filter = type_filter.filter(|value| !value.trim().is_empty());
    if let Some(kind) = type_filter {
        if kind != "SYSTEM" && kind != "CUSTOM" {
            return Err(validation("type must be SYSTEM or CUSTOM"));
        }
    }
    let include_system = type_filter.is_none() || type_filter == Some("SYSTEM");
    let include_custom = type_filter.is_none() || type_filter == Some("CUSTOM");
    let mut all = Vec::new();
    if include_system {
        all.push(system_code_interpreter(region));
    }
    if include_custom {
        all.extend(tools_items(state, "code-interpreter", region));
    }
    let (page, next) = paginate(
        all,
        |item| {
            item.get("codeInterpreterId")
                .map(scalar_text)
                .unwrap_or_default()
        },
        max_results,
        next_token,
        100,
        100,
    )?;
    let summaries: Vec<Value> = page
        .iter()
        .map(|interpreter| {
            let mut summary = Map::new();
            for field in [
                "codeInterpreterArn",
                "codeInterpreterId",
                "createdAt",
                "description",
                "lastUpdatedAt",
                "name",
                "status",
            ] {
                copy_text(interpreter, &mut summary, field);
            }
            Value::Object(summary)
        })
        .collect();
    let mut body = Map::new();
    body.insert("codeInterpreterSummaries".into(), Value::Array(summaries));
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

fn browser_profile_list(
    state: &BedrockAgentCoreState,
    region: &str,
    max_results: Option<i32>,
    next_token: Option<&str>,
    name_filter: Option<&str>,
) -> Result<(u16, Value), LawsError> {
    let name_filter = name_filter.filter(|value| !value.trim().is_empty());
    if let Some(name) = name_filter {
        if !tool_name_ok(name) {
            return Err(validation(
                "name must match [a-zA-Z][a-zA-Z0-9_]{0,47}",
            ));
        }
    }
    let all: Vec<Value> = tools_items(state, "browser-profile", region)
        .into_iter()
        .filter(|profile| match name_filter {
            None => true,
            Some(name) => profile.get("name").map(scalar_text).as_deref() == Some(name),
        })
        .collect();
    let (page, next) = paginate(
        all,
        |item| item.get("profileId").map(scalar_text).unwrap_or_default(),
        max_results,
        next_token,
        100,
        100,
    )?;
    let summaries: Vec<Value> = page
        .iter()
        .map(|profile| {
            let mut summary = Map::new();
            for field in [
                "createdAt",
                "description",
                "lastSavedAt",
                "lastSavedBrowserId",
                "lastSavedBrowserSessionId",
                "lastUpdatedAt",
                "name",
                "profileArn",
                "profileId",
                "status",
            ] {
                copy_text(profile, &mut summary, field);
            }
            Value::Object(summary)
        })
        .collect();
    let mut body = Map::new();
    body.insert("profileSummaries".into(), Value::Array(summaries));
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

// ---------------------------------------------------------------------------
// Resource policies
// ---------------------------------------------------------------------------

fn validate_resource_arn(resource_arn: &str) -> Result<(), LawsError> {
    let length = resource_arn.chars().count();
    if !(20..=1011).contains(&length) {
        return Err(validation(
            "resourceArn must be between 20 and 1011 characters",
        ));
    }
    Ok(())
}

fn policy_get(state: &BedrockAgentCoreState, resource_arn: &str) -> OpResult {
    validate_resource_arn(resource_arn)?;
    let Some(value) = stored_value(state, "resource_policies", resource_arn) else {
        return Err(not_found(format!(
            "Resource policy not found for: {resource_arn}"
        )));
    };
    let policy = value.as_str().unwrap_or_default().to_owned();
    Ok((200, json!({"policy": policy})))
}

fn policy_put(
    state: &BedrockAgentCoreState,
    resource_arn: &str,
    request: &Value,
) -> OpResult {
    let valid = request
        .as_object()
        .is_some_and(|map| map.get("policy").is_some_and(|value| !value.is_null()));
    if !valid {
        return Err(validation("policy is required"));
    }
    let policy = request.get("policy").map(scalar_text).unwrap_or_default();
    validate_resource_arn(resource_arn)?;
    let length = policy.chars().count();
    if !(1..=20480).contains(&length) {
        return Err(validation("policy must be between 1 and 20480 characters"));
    }
    state.resource_policies.insert(
        resource_arn.to_owned(),
        Value::String(policy.clone()),
    );
    Ok((201, json!({"policy": policy})))
}

fn policy_delete(state: &BedrockAgentCoreState, resource_arn: &str) -> OpResult {
    validate_resource_arn(resource_arn)?;
    if stored_value(state, "resource_policies", resource_arn).is_none() {
        return Err(not_found(format!(
            "Resource policy not found for: {resource_arn}"
        )));
    }
    state.resource_policies.remove(resource_arn);
    Ok((204, Value::Null))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn identity_op_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(operation): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    let request = match parse_body(&body) {
        Ok(request) => request,
        Err(error) => return finish_response(Err(error)),
    };
    let result = match operation.as_str() {
        "CreateWorkloadIdentity" => identity_create(&state, &region, &request),
        "GetWorkloadIdentity" => identity_get(&state, &region, &request),
        "UpdateWorkloadIdentity" => identity_update(&state, &region, &request),
        "DeleteWorkloadIdentity" => identity_delete(&state, &region, &request),
        "ListWorkloadIdentities" => identity_list(&state, &region, &request),
        "CreateApiKeyCredentialProvider" => api_key_create(&state, &region, &request),
        "GetApiKeyCredentialProvider" => api_key_get(&state, &region, &request),
        "ListApiKeyCredentialProviders" => api_key_list(&state, &region, &request),
        "UpdateApiKeyCredentialProvider" => api_key_update(&state, &region, &request),
        "DeleteApiKeyCredentialProvider" => api_key_delete(&state, &region, &request),
        "CreateOauth2CredentialProvider" => oauth_create(&state, &region, &request),
        "GetOauth2CredentialProvider" => oauth_get(&state, &region, &request),
        "ListOauth2CredentialProviders" => oauth_list(&state, &region, &request),
        "UpdateOauth2CredentialProvider" => oauth_update(&state, &region, &request),
        "DeleteOauth2CredentialProvider" => oauth_delete(&state, &region, &request),
        other => Err(service_error(
            "UnknownOperationException",
            404,
            format!("Operation {other} is not supported."),
        )),
    };
    finish_op(result)
}

async fn memory_create_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish_op(memory_create(&state, &region, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn memory_list_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = parse_max_results(params.get("maxResults")).and_then(|max_results| {
        memory_list(
            &state,
            &region,
            max_results,
            params.get("nextToken").map(String::as_str),
        )
    });
    finish_op(result)
}

async fn memory_get_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(memory_id): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish_op(memory_get(&state, &region, &memory_id))
}

async fn memory_update_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(memory_id): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish_op(memory_update(&state, &region, &memory_id, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn memory_delete_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(memory_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish_op(memory_delete(
        &state,
        &region,
        &memory_id,
        params.get("clientToken").map(String::as_str),
    ))
}

async fn harness_create_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish_op(harness_create(&state, &region, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn harness_list_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = parse_max_results(params.get("maxResults")).and_then(|max_results| {
        harness_list(
            &state,
            &region,
            max_results,
            params.get("nextToken").map(String::as_str),
        )
    });
    finish_op(result)
}

async fn harness_get_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(harness_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish_op(harness_get(
        &state,
        &region,
        &harness_id,
        params.get("harnessVersion").map(String::as_str),
    ))
}

async fn harness_update_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(harness_id): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish_op(harness_update(&state, &region, &harness_id, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn harness_delete_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(harness_id): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish_op(harness_delete(&state, &region, &harness_id))
}

async fn harness_versions_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(harness_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = parse_max_results(params.get("maxResults")).and_then(|max_results| {
        harness_list_versions(
            &state,
            &region,
            &harness_id,
            max_results,
            params.get("nextToken").map(String::as_str),
        )
    });
    finish_op(result)
}

async fn browser_create_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish_op(browser_create(&state, &region, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn browser_list_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = parse_max_results(params.get("maxResults")).and_then(|max_results| {
        browser_list(
            &state,
            &region,
            max_results,
            params.get("nextToken").map(String::as_str),
            params.get("type").map(String::as_str),
        )
    });
    finish_op(result)
}

async fn browser_get_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(browser_id): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish_op(
        browser_get_raw(&state, &region, &browser_id)
            .map(|browser| (200, tool_strip_for_get(&browser))),
    )
}

async fn browser_delete_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(browser_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish_op(browser_delete(
        &state,
        &region,
        &browser_id,
        params.get("clientToken").map(String::as_str),
    ))
}

async fn interpreter_create_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish_op(code_interpreter_create(&state, &region, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn interpreter_list_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = parse_max_results(params.get("maxResults")).and_then(|max_results| {
        code_interpreter_list(
            &state,
            &region,
            max_results,
            params.get("nextToken").map(String::as_str),
            params.get("type").map(String::as_str),
        )
    });
    finish_op(result)
}

async fn interpreter_get_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(interpreter_id): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish_op(
        code_interpreter_get_raw(&state, &region, &interpreter_id)
            .map(|interpreter| (200, tool_strip_for_get(&interpreter))),
    )
}

async fn interpreter_delete_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(interpreter_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish_op(code_interpreter_delete(
        &state,
        &region,
        &interpreter_id,
        params.get("clientToken").map(String::as_str),
    ))
}

async fn profile_create_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish_op(browser_profile_create(&state, &region, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn profile_list_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    let request = match parse_body(&body) {
        Ok(request) => request,
        Err(error) => return finish_response(Err(error)),
    };
    if require_object(&request).is_err() {
        return finish_response(Err(validation("request body must be a JSON object")));
    }
    let name = request
        .get("name")
        .filter(|value| !value.is_null())
        .map(scalar_text);
    let result = parse_max_results(params.get("maxResults")).and_then(|max_results| {
        browser_profile_list(
            &state,
            &region,
            max_results,
            params.get("nextToken").map(String::as_str),
            name.as_deref(),
        )
    });
    finish_op(result)
}

async fn profile_get_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(profile_id): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish_op(
        browser_profile_get_raw(&state, &region, &profile_id)
            .map(|profile| (200, tool_strip_for_get(&profile))),
    )
}

async fn profile_delete_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(profile_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish_op(browser_profile_delete(
        &state,
        &region,
        &profile_id,
        params.get("clientToken").map(String::as_str),
    ))
}

async fn policy_get_h(
    State(state): App,
    Path(arn): Path<String>,
) -> Response {
    finish_op(policy_get(&state, &arn))
}

async fn policy_put_h(
    State(state): App,
    Path(arn): Path<String>,
    body: Bytes,
) -> Response {
    let request = match parse_body(&body) {
        Ok(request) => request,
        Err(error) => return finish_response(Err(error)),
    };
    finish_op(policy_put(&state, &arn, &request))
}

async fn policy_delete_h(
    State(state): App,
    Path(arn): Path<String>,
) -> Response {
    finish_op(policy_delete(&state, &arn))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::bedrock_agentcore::{
        create_runtime as create_runtime_op, validate_tag_map,
    };

    fn fresh() -> BedrockAgentCoreState {
        BedrockAgentCoreState::new(&None)
    }

    fn error_message(error: LawsError) -> String {
        match error {
            LawsError::Service { message, .. } => message,
            other => other.to_string(),
        }
    }

    fn error_code(error: &LawsError) -> (&str, u16) {
        match error {
            LawsError::Service { code, status, .. } => (code, *status),
            _ => ("", 0),
        }
    }

    fn runtime_request() -> Value {
        json!({
            "agentRuntimeName": "agent",
            "agentRuntimeArtifact": {"containerConfiguration": {"containerUri": "repo/agent:latest"}},
            "networkConfiguration": {"networkMode": "PUBLIC"},
            "roleArn": "arn:aws:iam::000000000000:role/agentcore"
        })
    }

    fn harness_request(name: &str) -> Value {
        json!({
            "harnessName": name,
            "executionRoleArn": "arn:aws:iam::000000000000:role/agentcore",
            "model": {"bedrockModelConfig": {"modelId": "anthropic.claude-3-sonnet"}}
        })
    }

    fn memory_request(name: &str, expiry: i32, description: &str) -> Value {
        json!({
            "name": name,
            "eventExpiryDuration": expiry,
            "description": description
        })
    }

    #[test]
    fn provider_responses_never_contain_the_secret() {
        let state = fresh();
        let api_secret = "api-secret-value-12345";
        let client_secret = "client-secret-value-98765";
        let request = json!({
            "name": "key_provider",
            "apiKey": api_secret,
            "apiKeySecretSource": "MANAGED",
            "tags": {"env": "dev"}
        });
        let (status, created) = api_key_create(&state, "us-east-1", &request).unwrap();
        assert_eq!(status, 201);
        assert!(!created.to_string().contains(api_secret));
        assert!(created["apiKeySecretArn"]["secretArn"]
            .as_str()
            .unwrap()
            .contains("agentcore-key_provider"));
        let created_arn = created["credentialProviderArn"].as_str().unwrap().to_owned();
        assert!(created_arn.contains(":acps:us-east-1:000000000000:token-vault/default/apikeycredentialprovider/key_provider"));
        let get_request = json!({"name": "key_provider"});
        let (_, got) = api_key_get(&state, "us-east-1", &get_request).unwrap();
        assert!(!got.to_string().contains(api_secret));
        assert!(got.get("createdTime").is_some());
        let (_, listed) = api_key_list(&state, "us-east-1", &json!({})).unwrap();
        assert!(!listed.to_string().contains(api_secret));
        assert_eq!(listed["credentialProviders"][0]["name"], "key_provider");
        let update_request = json!({"name": "key_provider", "apiKey": "another-secret-value"});
        let (_, updated) = api_key_update(&state, "us-east-1", &update_request).unwrap();
        assert!(!updated.to_string().contains("another-secret-value"));
        assert!(!updated.to_string().contains(api_secret));

        let oauth_config = json!({
            "googleOauth2ProviderConfig": {
                "clientId": "client-id-1",
                "clientSecret": client_secret
            }
        });
        let request = json!({
            "name": "oauth_provider",
            "credentialProviderVendor": "GoogleOauth2",
            "oauth2ProviderConfigInput": oauth_config,
            "tags": {"env": "dev"}
        });
        let (status, created) = oauth_create(&state, "us-east-1", &request).unwrap();
        assert_eq!(status, 201);
        assert!(!created.to_string().contains(client_secret));
        assert_eq!(
            created["clientSecretArn"]["secretArn"],
            "arn:aws:secretsmanager:us-east-1:000000000000:secret:agentcore-oauth2-oauth_provider"
        );
        assert!(created.get("credentialProviderVendor").is_none());
        assert!(created.get("createdTime").is_none());
        let (_, got) = oauth_get(&state, "us-east-1", &json!({"name": "oauth_provider"})).unwrap();
        assert!(!got.to_string().contains(client_secret));
        assert_eq!(got["oauth2ProviderConfigOutput"]["googleOauth2ProviderConfig"]["oauthDiscovery"]["authorizationServerMetadata"]["issuer"], "https://google.oauth.local");
        let (_, listed) = oauth_list(&state, "us-east-1", &json!({})).unwrap();
        assert!(!listed.to_string().contains(client_secret));
        assert_eq!(listed["credentialProviders"][0]["credentialProviderVendor"], "GoogleOauth2");
        let update_request = json!({
            "name": "oauth_provider",
            "credentialProviderVendor": "GoogleOauth2",
            "oauth2ProviderConfigInput": {"googleOauth2ProviderConfig": {"clientId": "client-id-2", "clientSecret": "new-secret-value"}}
        });
        let (_, updated) = oauth_update(&state, "us-east-1", &update_request).unwrap();
        assert!(!updated.to_string().contains("new-secret-value"));
        assert!(!updated.to_string().contains(client_secret));
        assert_eq!(updated["oauth2ProviderConfigOutput"]["googleOauth2ProviderConfig"]["clientId"], "client-id-2");

        // External secret references keep the secret ARN and key, never the value.
        let external = json!({
            "name": "external_key",
            "apiKeySecretSource": "EXTERNAL",
            "apiKeySecretConfig": {"secretId": "arn:aws:secretsmanager:us-east-1:000000000000:secret:ext", "jsonKey": "token"},
            "apiKey": "raw-external-secret"
        });
        let (_, created) = api_key_create(&state, "us-east-1", &external).unwrap();
        assert!(!created.to_string().contains("raw-external-secret"));
        assert_eq!(created["apiKeySecretArn"]["secretArn"], "arn:aws:secretsmanager:us-east-1:000000000000:secret:ext");
        assert_eq!(created["apiKeySecretJsonKey"], "token");
    }

    #[test]
    fn provider_validation_and_lifecycle() {
        let state = fresh();
        let error = api_key_create(&state, "us-east-1", &json!({"name": "bad name"})).unwrap_err();
        assert_eq!(error_code(&error), ("ValidationException", 400));
        assert_eq!(
            error_message(error),
            "name must match [a-zA-Z0-9\\-_]+ and be 1-128 characters"
        );
        let error = api_key_create(&state, "us-east-1", &json!({"name": "key", "apiKeySecretSource": "OTHER"})).unwrap_err();
        assert_eq!(error_message(error), "apiKeySecretSource must be MANAGED or EXTERNAL");
        let error = api_key_create(&state, "us-east-1", &json!({"name": "key", "apiKeySecretSource": "EXTERNAL"})).unwrap_err();
        assert_eq!(
            error_message(error),
            "apiKeySecretConfig with secretId and jsonKey is required for EXTERNAL source"
        );
        let error = api_key_create(
            &state,
            "us-east-1",
            &json!({"name": "key", "tags": {"k": 1}}),
        )
        .unwrap_err();
        assert_eq!(error_message(error), "tag value must be a string");
        api_key_create(&state, "us-east-1", &json!({"name": "key"})).unwrap();
        let error = api_key_create(&state, "us-east-1", &json!({"name": "key"})).unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 409));
        assert_eq!(
            error_message(error),
            "API key credential provider already exists: key"
        );
        let error = api_key_get(&state, "us-east-1", &json!({"name": "missing"})).unwrap_err();
        assert_eq!(
            error_message(error),
            "API key credential provider not found: missing"
        );
        let (status, _) = api_key_delete(&state, "us-east-1", &json!({"name": "key"})).unwrap();
        assert_eq!(status, 204);

        let error = oauth_create(
            &state,
            "us-east-1",
            &json!({"name": "oauth", "credentialProviderVendor": "UnknownOauth2"}),
        )
        .unwrap_err();
        assert_eq!(error_message(error), "credentialProviderVendor is invalid");
        let error = oauth_create(
            &state,
            "us-east-1",
            &json!({"name": "oauth", "credentialProviderVendor": "GithubOauth2", "oauth2ProviderConfigInput": {"googleOauth2ProviderConfig": {"clientId": "x"}}}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "oauth2ProviderConfigInput does not match credentialProviderVendor"
        );
        let error = oauth_create(
            &state,
            "us-east-1",
            &json!({"name": "oauth", "credentialProviderVendor": "GithubOauth2", "oauth2ProviderConfigInput": {"githubOauth2ProviderConfig": {}}}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "clientId must be between 1 and 256 characters"
        );
        let (status, _) = oauth_create(
            &state,
            "us-east-1",
            &json!({"name": "oauth", "credentialProviderVendor": "CustomOauth2", "oauth2ProviderConfigInput": {"customOauth2ProviderConfig": {"oauthDiscovery": {"discoveryUrl": "https://example.com/.well-known/openid-configuration"}}}}),
        )
        .unwrap();
        assert_eq!(status, 201);
    }

    #[test]
    fn workload_identity_lifecycle() {
        let state = fresh();
        let error = identity_create(&state, "us-east-1", &json!({"name": "ab"})).unwrap_err();
        assert_eq!(error_message(error), "name must match [A-Za-z0-9_.-]{3,255}");
        let (status, created) = identity_create(
            &state,
            "us-east-1",
            &json!({"name": "identity_one", "allowedResourceOauth2ReturnUrls": ["https://example.com/cb"]}),
        )
        .unwrap();
        assert_eq!(status, 201);
        assert_eq!(created["workloadIdentityArn"], "arn:aws:bedrock-agentcore:us-east-1:000000000000:workload-identity-directory/default/workload-identity/identity_one");
        assert_eq!(created["allowedResourceOauth2ReturnUrls"], json!(["https://example.com/cb"]));
        assert!(created.get("createdTime").is_none());
        let error = identity_create(&state, "us-east-1", &json!({"name": "identity_one"})).unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 409));
        assert_eq!(error_message(error), "Workload identity already exists: identity_one");
        let (_, got) = identity_get(&state, "us-east-1", &json!({"name": "identity_one"})).unwrap();
        assert!(got["createdTime"].as_i64().unwrap() > 0);
        let (_, updated) = identity_update(
            &state,
            "us-east-1",
            &json!({"name": "identity_one", "allowedResourceOauth2ReturnUrls": ["https://new/cb"]}),
        )
        .unwrap();
        assert_eq!(updated["allowedResourceOauth2ReturnUrls"], json!(["https://new/cb"]));
        let (_, listed) = identity_list(&state, "us-east-1", &json!({})).unwrap();
        assert_eq!(listed["workloadIdentities"].as_array().unwrap().len(), 1);
        let (status, _) = identity_delete(&state, "us-east-1", &json!({"name": "identity_one"})).unwrap();
        assert_eq!(status, 204);
        let error = identity_get(&state, "us-east-1", &json!({"name": "identity_one"})).unwrap_err();
        assert_eq!(error_message(error), "Workload identity not found: identity_one");

        // Runtime creation stores a workload identity visible through the identity API.
        create_runtime_op(&state, "us-east-1", &runtime_request()).unwrap();
        let (_, identities) = identity_list(&state, "us-east-1", &json!({})).unwrap();
        assert_eq!(identities["workloadIdentities"].as_array().unwrap().len(), 1);
        let name = identities["workloadIdentities"][0]["name"].as_str().unwrap().to_owned();
        let (_, fetched) = identity_get(&state, "us-east-1", &json!({"name": name})).unwrap();
        assert!(fetched["workloadIdentityArn"].as_str().unwrap().ends_with(&name));
    }

    #[test]
    fn harness_duplicate_conflict_and_patch_adds_version() {
        let state = fresh();
        let error = harness_create(&state, "us-east-1", &json!({"harnessName": "h1", "executionRoleArn": "bad"})).unwrap_err();
        assert_eq!(error_message(error), "executionRoleArn must be the ARN of an IAM role");
        let error = harness_create(&state, "us-east-1", &json!({"harnessName": "1bad", "executionRoleArn": "arn:aws:iam::000000000000:role/x"})).unwrap_err();
        assert_eq!(error_message(error), "harnessName must start with a letter and contain up to 40 letters, digits and underscores");

        let (status, created) = harness_create(&state, "us-east-1", &harness_request("h1")).unwrap();
        assert_eq!(status, 201);
        let harness_id = created["harness"]["harnessId"].as_str().unwrap().to_owned();
        assert_eq!(created["harness"]["harnessName"], "h1");
        assert_eq!(created["harness"]["status"], "READY");
        assert_eq!(created["harness"]["harnessVersion"], "1");
        assert_eq!(created["harness"]["model"]["bedrockModelConfig"]["apiFormat"], "converse_stream");
        assert_eq!(created["harness"]["systemPrompt"], json!([]));
        assert_eq!(created["harness"]["truncation"]["strategy"], "sliding_window");
        assert_eq!(created["harness"]["truncation"]["config"]["slidingWindow"]["messagesCount"], 150);
        assert_eq!(created["harness"]["environment"]["agentCoreRuntimeEnvironment"]["agentRuntimeName"], "harness_h1");
        assert_eq!(created["harness"]["environment"]["agentCoreRuntimeEnvironment"]["lifecycleConfiguration"]["idleRuntimeSessionTimeout"], 900);
        assert_eq!(created["harness"]["environment"]["agentCoreRuntimeEnvironment"]["lifecycleConfiguration"]["maxLifetime"], 28800);
        assert_eq!(created["harness"]["environment"]["agentCoreRuntimeEnvironment"]["networkConfiguration"]["networkMode"], "PUBLIC");

        let error = harness_create(&state, "us-east-1", &harness_request("h1")).unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 409));
        assert_eq!(error_message(error), "A harness named h1 already exists.");

        let (status, patched) = harness_update(
            &state,
            "us-east-1",
            &harness_id,
            &json!({
                "maxTokens": 512,
                "memory": {"optionalValue": {"arn": "arn:aws:bedrock-agentcore:us-east-1:000000000000:memory/m1"}},
                "environment": {"agentCoreRuntimeEnvironment": {"lifecycleConfiguration": {"idleRuntimeSessionTimeout": 300}}}
            }),
        )
        .unwrap();
        assert_eq!(status, 200);
        let harness = &patched["harness"];
        assert_eq!(harness["harnessVersion"], "2");
        assert_eq!(harness["maxTokens"], 512);
        assert_eq!(harness["memory"]["arn"], "arn:aws:bedrock-agentcore:us-east-1:000000000000:memory/m1");
        assert_eq!(harness["environment"]["agentCoreRuntimeEnvironment"]["lifecycleConfiguration"]["idleRuntimeSessionTimeout"], 300);
        // The runtime id is kept across updates.
        let runtime_id_v1 = created["harness"]["environment"]["agentCoreRuntimeEnvironment"]["agentRuntimeId"].as_str().unwrap();
        assert_eq!(harness["environment"]["agentCoreRuntimeEnvironment"]["agentRuntimeId"], runtime_id_v1);
        assert_eq!(harness["environment"]["agentCoreRuntimeEnvironment"]["lifecycleConfiguration"]["maxLifetime"], 28800);
        // Clearing through an empty optionalValue wrapper removes the member.
        let (_, cleared) = harness_update(
            &state,
            "us-east-1",
            &harness_id,
            &json!({"memory": {"optionalValue": null}}),
        )
        .unwrap();
        assert_eq!(cleared["harness"]["harnessVersion"], "3");
        assert!(cleared["harness"].get("memory").is_none());

        let (_, fetched_v1) = harness_get(&state, "us-east-1", &harness_id, Some("1")).unwrap();
        assert_eq!(fetched_v1["harness"]["harnessVersion"], "1");
        assert!(fetched_v1["harness"].get("maxTokens").is_none());
        let error = harness_get(&state, "us-east-1", &harness_id, Some("9")).unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(error_message(error), format!("Version 9 not found for harness {harness_id}"));
        let error = harness_get(&state, "us-east-1", "missing", None).unwrap_err();
        assert_eq!(error_message(error), "Agent with name missing not found.");

        let (_, listed) = harness_list(&state, "us-east-1", None, None).unwrap();
        assert_eq!(listed["harnesses"].as_array().unwrap().len(), 1);
        assert_eq!(listed["harnesses"][0]["harnessVersion"], "3");
        let (_, versions) = harness_list_versions(&state, "us-east-1", &harness_id, None, None).unwrap();
        let numbers: Vec<&str> = versions["harnessVersions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["harnessVersion"].as_str().unwrap())
            .collect();
        assert_eq!(numbers, vec!["3", "2", "1"]);

        let (_, deleted) = harness_delete(&state, "us-east-1", &harness_id).unwrap();
        assert_eq!(deleted["harness"]["status"], "DELETING");
        let error = harness_get(&state, "us-east-1", &harness_id, None).unwrap_err();
        assert_eq!(error_message(error), format!("Agent with name {harness_id} not found."));
    }

    #[test]
    fn harness_create_client_token_replay_and_validation() {
        let state = fresh();
        let mut request = harness_request("h2");
        request["clientToken"] = json!("harness-client-token-1");
        let (_, first) = harness_create(&state, "us-east-1", &request).unwrap();
        let (_, replay) = harness_create(&state, "us-east-1", &request).unwrap();
        assert_eq!(first["harness"]["harnessId"], replay["harness"]["harnessId"]);
        let mut too_many_tags = harness_request("h3");
        let mut tags = Map::new();
        for index in 0..51 {
            tags.insert(format!("k{index}"), json!("v"));
        }
        too_many_tags["tags"] = Value::Object(tags);
        let error = harness_create(&state, "us-east-1", &too_many_tags).unwrap_err();
        assert_eq!(error_message(error), "A harness can have at most 50 tags.");
        let array_body = json!([1, 2]);
        let error = harness_create(&state, "us-east-1", &array_body).unwrap_err();
        assert!(error_message(error).contains("Request body must be a JSON object"));
    }

    #[test]
    fn memory_update_validation_leaves_description_unchanged() {
        let state = fresh();
        let (status, created) = memory_create(
            &state,
            "us-east-1",
            &memory_request("My Memory!", 30, "original"),
        )
        .unwrap();
        assert_eq!(status, 202);
        let memory = &created["memory"];
        let memory_id = memory["id"].as_str().unwrap().to_owned();
        assert!(memory_id.starts_with("MyMemory-"));
        assert_eq!(memory["status"], "ACTIVE");
        assert_eq!(memory["description"], "original");
        assert_eq!(memory["eventExpiryDuration"], 30);
        assert_eq!(memory["arn"], format!("arn:aws:bedrock-agentcore:us-east-1:000000000000:memory/{memory_id}"));
        assert!(memory["createdAt"].as_i64().unwrap() > 0);

        let error = memory_update(
            &state,
            "us-east-1",
            &memory_id,
            &json!({"eventExpiryDuration": 400, "description": "changed"}),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ValidationException", 400));
        assert_eq!(error_message(error), "eventExpiryDuration must be between 3 and 365");
        let (_, unchanged) = memory_get(&state, "us-east-1", &memory_id).unwrap();
        assert_eq!(unchanged["memory"]["description"], "original");
        assert_eq!(unchanged["memory"]["eventExpiryDuration"], 30);

        // A valid update changes the fields.
        let (_, updated) = memory_update(
            &state,
            "us-east-1",
            &memory_id,
            &json!({"eventExpiryDuration": 90, "description": "updated"}),
        )
        .unwrap();
        assert_eq!(updated["memory"]["eventExpiryDuration"], 90);
        assert_eq!(updated["memory"]["description"], "updated");

        let error = memory_create(&state, "us-east-1", &json!({"name": "m", "eventExpiryDuration": 2})).unwrap_err();
        assert_eq!(error_message(error), "eventExpiryDuration must be between 3 and 365");
        let error = memory_create(&state, "us-east-1", &json!({"name": "m"})).unwrap_err();
        assert_eq!(error_message(error), "eventExpiryDuration is required");
        let error = memory_create(&state, "us-east-1", &json!({"eventExpiryDuration": 30})).unwrap_err();
        assert_eq!(error_message(error), "name is required");

        // Delete token replay and listing.
        let (_, listed) = memory_list(&state, "us-east-1", None, None).unwrap();
        assert_eq!(listed["memories"].as_array().unwrap().len(), 1);
        let (status, deleted) = memory_delete(&state, "us-east-1", &memory_id, Some("mem-del-token")).unwrap();
        assert_eq!(status, 202);
        assert_eq!(deleted["status"], "DELETING");
        let (status, replay) = memory_delete(&state, "us-east-1", &memory_id, Some("mem-del-token")).unwrap();
        assert_eq!(status, 202);
        assert_eq!(replay["memoryId"], memory_id);
        let error = memory_get(&state, "us-east-1", &memory_id).unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(error_message(error), format!("Memory not found: {memory_id}"));
    }

    #[test]
    fn system_tools_cannot_be_deleted() {
        let state = fresh();
        let error = browser_delete(&state, "us-east-1", "aws.browser.v1", None).unwrap_err();
        assert_eq!(error_code(&error), ("ValidationException", 400));
        assert_eq!(error_message(error), "System browser cannot be deleted");
        let error = code_interpreter_delete(&state, "us-east-1", "aws.codeinterpreter.v1", None).unwrap_err();
        assert_eq!(error_code(&error), ("ValidationException", 400));
        assert_eq!(error_message(error), "System code interpreter cannot be deleted");

        let system_browser_value = browser_get_raw(&state, "us-east-1", "aws.browser.v1").unwrap();
        assert_eq!(system_browser_value["networkConfiguration"]["networkMode"], "PUBLIC");
        assert_eq!(system_browser_value["browserArn"], "arn:aws:bedrock-agentcore:us-east-1:000000000000:browser/aws.browser.v1");
        let system_interpreter = code_interpreter_get_raw(&state, "us-east-1", "aws.codeinterpreter.v1").unwrap();
        assert_eq!(system_interpreter["networkConfiguration"]["networkMode"], "SANDBOX");
        assert_eq!(system_interpreter["codeInterpreterArn"], "arn:aws:bedrock-agentcore:us-east-1:aws:code-interpreter/aws.codeinterpreter.v1");
    }

    #[test]
    fn tools_lifecycle_and_validation() {
        let state = fresh();
        let browser_request = json!({
            "name": "my_browser",
            "description": "browser one",
            "networkConfiguration": {"networkMode": "PUBLIC"},
            "tags": {"env": "dev"}
        });
        let (status, created) = browser_create(&state, "us-east-1", &browser_request).unwrap();
        assert_eq!(status, 202);
        let browser_id = created["browserId"].as_str().unwrap().to_owned();
        assert_eq!(created["browserArn"], format!("arn:aws:bedrock-agentcore:us-east-1:000000000000:browser-custom/{browser_id}"));
        assert_eq!(created["status"], "READY");
        assert!(created["createdAt"].as_str().unwrap().contains('T'));
        let error = browser_create(&state, "us-east-1", &browser_request).unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 409));
        assert_eq!(error_message(error), "Browser already exists: my_browser");
        let fetched = browser_get_raw(&state, "us-east-1", &browser_id).unwrap();
        assert!(fetched.get("clientToken").is_none());
        let error = browser_get_raw(&state, "us-east-1", "bad").unwrap_err();
        assert_eq!(error_message(error), "browserId does not satisfy the required pattern");
        let (_, listed) = browser_list(&state, "us-east-1", None, None, None).unwrap();
        let ids: Vec<&str> = listed["browserSummaries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["browserId"].as_str().unwrap())
            .collect();
        assert!(ids.contains(&"aws.browser.v1"));
        assert!(ids.contains(&browser_id.as_str()));
        let (_, system_only) = browser_list(&state, "us-east-1", None, None, Some("SYSTEM")).unwrap();
        assert_eq!(system_only["browserSummaries"].as_array().unwrap().len(), 1);

        // Validation messages.
        let error = browser_create(&state, "us-east-1", &json!({"name": "b", "networkConfiguration": {"networkMode": "SANDBOX"}})).unwrap_err();
        assert_eq!(error_message(error), "networkMode must be PUBLIC or VPC");
        let error = browser_create(&state, "us-east-1", &json!({"name": "b", "networkConfiguration": {"networkMode": "VPC"}})).unwrap_err();
        assert_eq!(error_message(error), "vpcConfig is required when networkMode is VPC");
        let error = browser_create(&state, "us-east-1", &json!({"name": "b", "networkConfiguration": {"networkMode": "VPC", "vpcConfig": {"securityGroups": [], "subnets": ["subnet-12345678"]}}})).unwrap_err();
        assert_eq!(error_message(error), "securityGroups must contain between 1 and 16 items");
        let error = browser_create(&state, "us-east-1", &json!({"name": "b", "networkConfiguration": {"networkMode": "PUBLIC"}, "executionRoleArn": "bad"})).unwrap_err();
        assert_eq!(error_message(error), "executionRoleArn is invalid");
        let error = browser_create(&state, "us-east-1", &json!({"name": "b", "networkConfiguration": {"networkMode": "PUBLIC"}, "certificates": []})).unwrap_err();
        assert_eq!(error_message(error), "certificates must contain between 1 and 200 items");
        let error = browser_create(&state, "us-east-1", &json!({"name": "b", "networkConfiguration": {"networkMode": "PUBLIC"}, "description": ""})).unwrap_err();
        assert_eq!(error_message(error), "description must be between 1 and 4096 characters");

        // Code interpreter and browser profile.
        let (status, interpreter) = code_interpreter_create(
            &state,
            "us-east-1",
            &json!({"name": "ci_one", "networkConfiguration": {"networkMode": "SANDBOX"}}),
        )
        .unwrap();
        assert_eq!(status, 202);
        let interpreter_id = interpreter["codeInterpreterId"].as_str().unwrap().to_owned();
        assert_eq!(interpreter["codeInterpreterArn"], format!("arn:aws:bedrock-agentcore:us-east-1:000000000000:code-interpreter-custom/{interpreter_id}"));
        let error = code_interpreter_create(
            &state,
            "us-east-1",
            &json!({"name": "ci_two", "networkConfiguration": {"networkMode": "PRIVATE"}}),
        )
        .unwrap_err();
        assert_eq!(error_message(error), "networkMode must be PUBLIC, SANDBOX, or VPC");

        let (status, profile) = browser_profile_create(
            &state,
            "us-east-1",
            &json!({"name": "profile_one", "description": "profile", "tags": {"env": "dev"}}),
        )
        .unwrap();
        assert_eq!(status, 200);
        let profile_id = profile["profileId"].as_str().unwrap().to_owned();
        assert_eq!(profile["profileArn"], format!("arn:aws:bedrock-agentcore:us-east-1:000000000000:browser-profile/{profile_id}"));
        let error = browser_profile_create(
            &state,
            "us-east-1",
            &json!({"name": "profile_one"}),
        )
        .unwrap_err();
        assert_eq!(error_message(error), "Browser profile already exists: profile_one");
        let (_, profiles) = browser_profile_list(&state, "us-east-1", None, None, Some("profile_one")).unwrap();
        assert_eq!(profiles["profileSummaries"].as_array().unwrap().len(), 1);
        let (_, profiles_none) = browser_profile_list(&state, "us-east-1", None, None, Some("other_name")).unwrap();
        assert!(profiles_none["profileSummaries"].as_array().unwrap().is_empty());

        // Deletes with client token replay (token must be at least 33 chars and alphanumeric/dashes).
        let token = "a-token-that-is-long-enough-for-the-pattern-123456";
        let (status, deleted) = browser_delete(&state, "us-east-1", &browser_id, Some(token)).unwrap();
        assert_eq!(status, 202);
        assert_eq!(deleted["status"], "DELETING");
        let (status, replay) = browser_delete(&state, "us-east-1", &browser_id, Some(token)).unwrap();
        assert_eq!(status, 202);
        assert_eq!(replay["browserId"], browser_id);
        let error = browser_delete(&state, "us-east-1", &browser_id, Some("short")).unwrap_err();
        assert_eq!(error_message(error), "clientToken does not satisfy length or pattern constraints");
        let (_, deleted_interpreter) = code_interpreter_delete(&state, "us-east-1", &interpreter_id, None).unwrap();
        assert_eq!(deleted_interpreter["status"], "DELETING");
        let (_, deleted_profile) = browser_profile_delete(&state, "us-east-1", &profile_id, None).unwrap();
        assert_eq!(deleted_profile["status"], "DELETING");
        assert_eq!(deleted_profile["profileId"], profile_id);
    }

    #[test]
    fn resource_policy_put_get_delete() {
        let state = fresh();
        let runtime = create_runtime_op(&state, "us-east-1", &runtime_request())
            .unwrap()
            .1;
        let arn = runtime["agentRuntimeArn"].as_str().unwrap().to_owned();
        let policy = r#"{"Version":"2012-10-17","Statement":[]}"#;
        let (status, put) = policy_put(&state, &arn, &json!({"policy": policy})).unwrap();
        assert_eq!(status, 201);
        assert_eq!(put["policy"], policy);
        let (status, got) = policy_get(&state, &arn).unwrap();
        assert_eq!(status, 200);
        assert_eq!(got["policy"], policy);
        let error = policy_put(&state, &arn, &json!({})).unwrap_err();
        assert_eq!(error_code(&error), ("ValidationException", 400));
        assert_eq!(error_message(error), "policy is required");
        let error = policy_put(&state, &arn, &json!({"policy": ""})).unwrap_err();
        assert_eq!(error_message(error), "policy must be between 1 and 20480 characters");
        let (status, _) = policy_delete(&state, &arn).unwrap();
        assert_eq!(status, 204);
        let error = policy_get(&state, &arn).unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(error_message(error), format!("Resource policy not found for: {arn}"));
        let error = policy_get(&state, "short").unwrap_err();
        assert_eq!(error_message(error), "resourceArn must be between 20 and 1011 characters");
    }

    #[test]
    fn memory_and_harness_tags_round_trip() {
        let state = fresh();
        let (_, created) = memory_create(&state, "us-east-1", &memory_request("tagged", 30, "d")).unwrap();
        let memory_id = created["memory"]["id"].as_str().unwrap().to_owned();
        let memory_arn_value = format!("arn:aws:bedrock-agentcore:us-east-1:000000000000:memory/{memory_id}");
        tag_memory_for_arn(
            &state,
            "us-east-1",
            &memory_arn_value,
            [("env".to_owned(), "dev".to_owned())].into_iter().collect(),
        )
        .unwrap();
        let tags = memory_tags(&state, "us-east-1", &memory_arn_value).unwrap();
        assert_eq!(tags.get("env").map(String::as_str), Some("dev"));
        untag_memory_for_arn(&state, "us-east-1", &memory_arn_value, &["env".to_owned()]).unwrap();
        assert!(memory_tags(&state, "us-east-1", &memory_arn_value).unwrap().is_empty());

        let (_, harness) = harness_create(&state, "us-east-1", &harness_request("ht")).unwrap();
        let harness_id = harness["harness"]["harnessId"].as_str().unwrap().to_owned();
        let harness_arn_value = format!("arn:aws:bedrock-agentcore:us-east-1:000000000000:harness/{harness_id}");
        tag_harness_for_arn(
            &state,
            "us-east-1",
            &harness_arn_value,
            [("team".to_owned(), "core".to_owned())].into_iter().collect(),
        )
        .unwrap();
        let tags = harness_tags(&state, "us-east-1", &harness_arn_value).unwrap();
        assert_eq!(tags.get("team").map(String::as_str), Some("core"));
        untag_harness_for_arn(&state, "us-east-1", &harness_arn_value, &["team".to_owned()]).unwrap();
        assert!(harness_tags(&state, "us-east-1", &harness_arn_value).unwrap().is_empty());
        let error = memory_tags(&state, "us-east-1", "arn:aws:bedrock-agentcore:us-east-1:000000000000:gateway/x").unwrap_err();
        assert!(error_message(error).starts_with("Unsupported resource ARN:"));

        // validate_tag_map is reachable for harness tag cap edge.
        assert!(validate_tag_map(&HashMap::new()).is_ok());
    }
}
