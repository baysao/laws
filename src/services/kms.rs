use crate::persistence::PersistedDashMap;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use std::sync::Arc;

use base64::Engine;

use crate::config::{account_id, region};
use crate::error::LawsError;

// ---------------------------------------------------------------------------
// Domain types
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct KmsKey {
    pub key_id: String,
    pub arn: String,
    pub description: String,
    pub key_usage: String,
    pub key_spec: String,
    pub key_state: String,
    pub creation_date: f64,
    pub enabled: bool,
    #[serde(default)]
    pub policy: String,
    /// `{TagKey, TagValue}` pairs, as KMS sends them.
    #[serde(default)]
    pub tags: Vec<serde_json::Value>,
    #[serde(default)]
    pub rotation_enabled: bool,
    #[serde(default)]
    pub rotation_days: Option<u64>,
    #[serde(default)]
    pub deletion_date: Option<f64>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct KmsAlias {
    pub alias_name: String,
    pub alias_arn: String,
    pub target_key_id: String,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

pub struct KmsState {
    pub keys: Arc<PersistedDashMap<KmsKey>>,
    pub aliases: Arc<PersistedDashMap<KmsAlias>>,
}

impl KmsState {
    pub fn new(db: &Option<std::sync::Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            keys: std::sync::Arc::new(PersistedDashMap::new("kms_keys", db)),
            aliases: std::sync::Arc::new(PersistedDashMap::new("kms_aliases", db)),
        }
    }
}

impl Default for KmsState {
    fn default() -> Self {
        Self {
            keys: Arc::new(PersistedDashMap::default()),
            aliases: Arc::new(PersistedDashMap::default()),
        }
    }
}

// ---------------------------------------------------------------------------
// Request handler
// ---------------------------------------------------------------------------

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn handle_request(
    state: &KmsState,
    target: &str,
    payload: &serde_json::Value,
) -> Response {
    let _turn = TURN.lock().await;
    let action = target.strip_prefix("TrentService.").unwrap_or(target);

    let result = match action {
        "CreateKey" => create_key(state, payload).await,
        "DescribeKey" => describe_key(state, payload).await,
        "ListKeys" => list_keys(state).await,
        "EnableKey" => enable_key(state, payload).await,
        "DisableKey" => disable_key(state, payload).await,
        "ScheduleKeyDeletion" => schedule_key_deletion(state, payload).await,
        "Encrypt" => encrypt(state, payload).await,
        "Decrypt" => decrypt(state, payload).await,
        "GenerateDataKey" => generate_data_key(state, payload).await,
        "CreateAlias" => create_alias(state, payload).await,
        "ListAliases" => list_aliases(state, payload).await,
        "DeleteAlias" => delete_alias(state, payload),
        "UpdateAlias" => update_alias(state, payload),
        "CancelKeyDeletion" => cancel_key_deletion(state, payload),
        "UpdateKeyDescription" => update_key_description(state, payload),
        "EnableKeyRotation" => set_rotation(state, payload, true),
        "DisableKeyRotation" => set_rotation(state, payload, false),
        "GetKeyRotationStatus" => get_key_rotation_status(state, payload),
        "PutKeyPolicy" => put_key_policy(state, payload),
        "GetKeyPolicy" => get_key_policy(state, payload),
        "ListKeyPolicies" => key_param(state, payload).map(|_| {
            json_response(serde_json::json!({ "PolicyNames": ["default"], "Truncated": false }))
        }),
        "TagResource" => tag_resource(state, payload),
        "UntagResource" => untag_resource(state, payload),
        "ListResourceTags" => key_param(state, payload)
            .map(|key| json_response(serde_json::json!({ "Tags": key.tags, "Truncated": false }))),
        _ => Err(LawsError::InvalidRequest(format!(
            "Unknown action: {}",
            action
        ))),
    };

    match result {
        Ok(resp) => resp,
        Err(e) => e
            .named(("NotFoundException", 400), ("AlreadyExistsException", 400))
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn json_response(body: serde_json::Value) -> Response {
    (
        StatusCode::OK,
        [("Content-Type", "application/x-amz-json-1.1")],
        serde_json::to_string(&body).unwrap_or_default(),
    )
        .into_response()
}

fn make_arn(key_id: &str) -> String {
    format!("arn:aws:kms:{}:{}:key/{}", region(), account_id(), key_id)
}

/// Resolve a KeyId parameter which may be a raw key ID, an ARN, or an alias name.
fn resolve_key(state: &KmsState, key_id_input: &str) -> Result<KmsKey, LawsError> {
    // Direct key ID lookup
    if let Some(key) = state.keys.get(key_id_input) {
        return Ok(key.clone());
    }

    // ARN lookup
    for entry in state.keys.iter() {
        if entry.value().arn == key_id_input {
            return Ok(entry.value().clone());
        }
    }

    // Alias lookup, by name or ARN
    let alias_name = match key_id_input.split_once(":alias/") {
        Some((_, name)) => format!("alias/{name}"),
        None => key_id_input.to_string(),
    };
    if let Some(alias) = state.aliases.get(&alias_name) {
        if let Some(key) = state.keys.get(&alias.target_key_id) {
            return Ok(key.clone());
        }
    }

    Err(LawsError::NotFound(format!(
        "Key '{}' not found",
        key_id_input
    )))
}

fn key_param(state: &KmsState, payload: &serde_json::Value) -> Result<KmsKey, LawsError> {
    let id = payload["KeyId"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("KeyId is required".to_string()))?;
    resolve_key(state, id)
}

/// Saves a changed key. Editing it in place would skip the persisted copy.
fn save_key(state: &KmsState, key: KmsKey) -> Response {
    state.keys.insert(key.key_id.clone(), key);
    json_response(serde_json::json!({}))
}

/// A key waiting for deletion accepts almost no changes.
fn check_usable(key: &KmsKey) -> Result<(), LawsError> {
    if key.key_state == "PendingDeletion" {
        return Err(LawsError::Service {
            code: "KMSInvalidStateException",
            status: 400,
            message: format!("{} is pending deletion.", key.arn),
        });
    }
    Ok(())
}

/// The policy KMS gives a key that was created without one.
fn default_policy() -> String {
    serde_json::json!({
        "Version": "2012-10-17",
        "Id": "key-default-1",
        "Statement": [{
            "Sid": "Enable IAM User Permissions",
            "Effect": "Allow",
            "Principal": { "AWS": format!("arn:aws:iam::{}:root", account_id()) },
            "Action": "kms:*",
            "Resource": "*"
        }]
    })
    .to_string()
}

fn check_policy(policy: &str) -> Result<String, LawsError> {
    match serde_json::from_str::<serde_json::Value>(policy) {
        Ok(serde_json::Value::Object(_)) => Ok(policy.to_string()),
        _ => Err(LawsError::Service {
            code: "MalformedPolicyDocumentException",
            status: 400,
            message: "The key policy is not a JSON object.".to_string(),
        }),
    }
}

fn metadata(key: &KmsKey) -> serde_json::Value {
    let mut metadata = serde_json::json!({
        "KeyId": key.key_id,
        "Arn": key.arn,
        "AWSAccountId": account_id(),
        "Description": key.description,
        "KeyUsage": key.key_usage,
        "KeySpec": key.key_spec,
        "CustomerMasterKeySpec": key.key_spec,
        "KeyState": key.key_state,
        "CreationDate": key.creation_date,
        "Enabled": key.enabled,
        "KeyManager": "CUSTOMER",
        "Origin": "AWS_KMS",
        "MultiRegion": false,
    });
    if let Some(date) = key.deletion_date {
        metadata["DeletionDate"] = date.into();
    }
    metadata
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

async fn create_key(state: &KmsState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let description = payload["Description"].as_str().unwrap_or("").to_string();
    let key_usage = payload["KeyUsage"]
        .as_str()
        .unwrap_or("ENCRYPT_DECRYPT")
        .to_string();
    let key_spec = payload["KeySpec"]
        .as_str()
        .unwrap_or("SYMMETRIC_DEFAULT")
        .to_string();

    let key_id = uuid::Uuid::new_v4().to_string();
    let arn = make_arn(&key_id);
    let now = chrono::Utc::now().timestamp() as f64;

    let policy = match payload["Policy"].as_str() {
        Some(policy) => check_policy(policy)?,
        None => default_policy(),
    };
    let key = KmsKey {
        key_id: key_id.clone(),
        arn,
        description,
        key_usage,
        key_spec,
        key_state: "Enabled".to_string(),
        creation_date: now,
        enabled: true,
        policy,
        tags: payload["Tags"].as_array().cloned().unwrap_or_default(),
        rotation_enabled: false,
        rotation_days: None,
        deletion_date: None,
    };
    let body = serde_json::json!({ "KeyMetadata": metadata(&key) });
    state.keys.insert(key_id, key);
    Ok(json_response(body))
}

async fn describe_key(
    state: &KmsState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let key = key_param(state, payload)?;
    Ok(json_response(
        serde_json::json!({ "KeyMetadata": metadata(&key) }),
    ))
}

async fn list_keys(state: &KmsState) -> Result<Response, LawsError> {
    let keys: Vec<serde_json::Value> = state
        .keys
        .iter()
        .map(|entry| {
            let key = entry.value();
            serde_json::json!({
                "KeyId": key.key_id,
                "KeyArn": key.arn,
            })
        })
        .collect();

    Ok(json_response(serde_json::json!({
        "Keys": keys,
        "Truncated": false,
    })))
}

async fn enable_key(state: &KmsState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let mut key = key_param(state, payload)?;
    check_usable(&key)?;
    key.key_state = "Enabled".to_string();
    key.enabled = true;
    Ok(save_key(state, key))
}

async fn disable_key(state: &KmsState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let mut key = key_param(state, payload)?;
    check_usable(&key)?;
    key.key_state = "Disabled".to_string();
    key.enabled = false;
    Ok(save_key(state, key))
}

async fn schedule_key_deletion(
    state: &KmsState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let days = payload["PendingWindowInDays"].as_u64().unwrap_or(30);
    if !(7..=30).contains(&days) {
        return Err(LawsError::Service {
            code: "ValidationException",
            status: 400,
            message: "PendingWindowInDays must be between 7 and 30.".to_string(),
        });
    }
    let mut key = key_param(state, payload)?;
    check_usable(&key)?;
    let deletion_date = chrono::Utc::now().timestamp() as f64 + (days as f64 * 86400.0);
    key.key_state = "PendingDeletion".to_string();
    key.enabled = false;
    key.deletion_date = Some(deletion_date);
    let body = serde_json::json!({
        "KeyId": key.arn,
        "KeyState": "PendingDeletion",
        "DeletionDate": deletion_date,
        "PendingWindowInDays": days,
    });
    save_key(state, key);
    Ok(json_response(body))
}

/// KMS leaves the key disabled after its deletion is cancelled.
fn cancel_key_deletion(
    state: &KmsState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let mut key = key_param(state, payload)?;
    if key.key_state != "PendingDeletion" {
        return Err(LawsError::Service {
            code: "KMSInvalidStateException",
            status: 400,
            message: format!("{} is not pending deletion.", key.arn),
        });
    }
    key.key_state = "Disabled".to_string();
    key.deletion_date = None;
    let body = serde_json::json!({ "KeyId": key.arn });
    save_key(state, key);
    Ok(json_response(body))
}

fn update_key_description(
    state: &KmsState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let mut key = key_param(state, payload)?;
    check_usable(&key)?;
    key.description = payload["Description"].as_str().unwrap_or("").to_string();
    Ok(save_key(state, key))
}

fn set_rotation(
    state: &KmsState,
    payload: &serde_json::Value,
    on: bool,
) -> Result<Response, LawsError> {
    let mut key = key_param(state, payload)?;
    check_usable(&key)?;
    key.rotation_enabled = on;
    if on {
        key.rotation_days = payload["RotationPeriodInDays"]
            .as_u64()
            .or(key.rotation_days)
            .or(Some(365));
    }
    Ok(save_key(state, key))
}

fn get_key_rotation_status(
    state: &KmsState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let key = key_param(state, payload)?;
    let mut body = serde_json::json!({
        "KeyId": key.arn,
        "KeyRotationEnabled": key.rotation_enabled,
    });
    if let (true, Some(days)) = (key.rotation_enabled, key.rotation_days) {
        body["RotationPeriodInDays"] = days.into();
    }
    Ok(json_response(body))
}

fn put_key_policy(state: &KmsState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let mut key = key_param(state, payload)?;
    check_usable(&key)?;
    let policy = payload["Policy"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("Policy is required".to_string()))?;
    key.policy = check_policy(policy)?;
    Ok(save_key(state, key))
}

fn get_key_policy(state: &KmsState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let key = key_param(state, payload)?;
    Ok(json_response(serde_json::json!({
        "Policy": key.policy,
        "PolicyName": "default",
    })))
}

fn tag_resource(state: &KmsState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let mut key = key_param(state, payload)?;
    check_usable(&key)?;
    let new = payload["Tags"].as_array().cloned().unwrap_or_default();
    key.tags
        .retain(|t| !new.iter().any(|n| n["TagKey"] == t["TagKey"]));
    key.tags.extend(new);
    Ok(save_key(state, key))
}

fn untag_resource(state: &KmsState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let mut key = key_param(state, payload)?;
    check_usable(&key)?;
    let names = payload["TagKeys"].as_array().cloned().unwrap_or_default();
    key.tags.retain(|t| !names.contains(&t["TagKey"]));
    Ok(save_key(state, key))
}

async fn encrypt(state: &KmsState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let key_id_input = payload["KeyId"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("KeyId is required".to_string()))?;
    let plaintext = payload["Plaintext"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("Plaintext is required".to_string()))?;

    let key = resolve_key(state, key_id_input)?;

    let combined = format!("ENCRYPTED:{}:{}", key.key_id, plaintext);
    let ciphertext_blob = base64::engine::general_purpose::STANDARD.encode(combined.as_bytes());

    Ok(json_response(serde_json::json!({
        "CiphertextBlob": ciphertext_blob,
        "KeyId": key.key_id,
        "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
    })))
}

async fn decrypt(state: &KmsState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let ciphertext_blob = payload["CiphertextBlob"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("CiphertextBlob is required".to_string()))?;

    let decoded = base64::engine::general_purpose::STANDARD
        .decode(ciphertext_blob)
        .map_err(|e| LawsError::InvalidRequest(format!("Invalid base64: {}", e)))?;

    let decoded_str = String::from_utf8(decoded)
        .map_err(|e| LawsError::InvalidRequest(format!("Invalid UTF-8: {}", e)))?;

    // Expected format: ENCRYPTED:{key_id}:{original_plaintext}
    let parts: Vec<&str> = decoded_str.splitn(3, ':').collect();
    if parts.len() != 3 || parts[0] != "ENCRYPTED" {
        return Err(LawsError::InvalidRequest(
            "Invalid ciphertext format".to_string(),
        ));
    }

    let key_id = parts[1];
    let original_plaintext = parts[2];

    // Verify key exists
    let _key = resolve_key(state, key_id)?;

    Ok(json_response(serde_json::json!({
        "Plaintext": original_plaintext,
        "KeyId": key_id,
        "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
    })))
}

async fn generate_data_key(
    state: &KmsState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let key_id_input = payload["KeyId"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("KeyId is required".to_string()))?;
    let key_spec = payload["KeySpec"].as_str().unwrap_or("AES_256");

    let key = resolve_key(state, key_id_input)?;

    let num_bytes: usize = match key_spec {
        "AES_128" => 16,
        "AES_256" => 32,
        _ => {
            return Err(LawsError::InvalidRequest(format!(
                "Unsupported KeySpec: {}",
                key_spec
            )))
        }
    };

    use rand::Rng;
    let mut plaintext_bytes = vec![0u8; num_bytes];
    rand::rng().fill_bytes(&mut plaintext_bytes);

    let plaintext_b64 = base64::engine::general_purpose::STANDARD.encode(&plaintext_bytes);

    // Mock ciphertext: just the encrypted version of the plaintext
    let combined = format!("ENCRYPTED:{}:{}", key.key_id, plaintext_b64);
    let ciphertext_b64 = base64::engine::general_purpose::STANDARD.encode(combined.as_bytes());

    Ok(json_response(serde_json::json!({
        "CiphertextBlob": ciphertext_b64,
        "Plaintext": plaintext_b64,
        "KeyId": key.key_id,
    })))
}

async fn create_alias(
    state: &KmsState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let alias_name = payload["AliasName"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("AliasName is required".to_string()))?;
    let target_key_id = payload["TargetKeyId"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("TargetKeyId is required".to_string()))?;

    let key = resolve_key(state, target_key_id)?;
    if state.aliases.contains_key(alias_name) {
        return Err(LawsError::AlreadyExists(format!(
            "An alias with the name {alias_name} already exists"
        )));
    }

    let alias_arn = format!("arn:aws:kms:{}:{}:{}", region(), account_id(), alias_name);

    let alias = KmsAlias {
        alias_name: alias_name.to_string(),
        alias_arn,
        target_key_id: key.key_id,
    };

    state.aliases.insert(alias_name.to_string(), alias);

    Ok(json_response(serde_json::json!({})))
}

fn alias_param(state: &KmsState, payload: &serde_json::Value) -> Result<KmsAlias, LawsError> {
    let name = payload["AliasName"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("AliasName is required".to_string()))?;
    state
        .aliases
        .get(name)
        .map(|a| a.value().clone())
        .ok_or_else(|| LawsError::NotFound(format!("Alias {name} is not found.")))
}

fn delete_alias(state: &KmsState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let alias = alias_param(state, payload)?;
    state.aliases.remove(&alias.alias_name);
    Ok(json_response(serde_json::json!({})))
}

fn update_alias(state: &KmsState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let mut alias = alias_param(state, payload)?;
    let target = payload["TargetKeyId"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("TargetKeyId is required".to_string()))?;
    alias.target_key_id = resolve_key(state, target)?.key_id;
    state.aliases.insert(alias.alias_name.clone(), alias);
    Ok(json_response(serde_json::json!({})))
}

async fn list_aliases(
    state: &KmsState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let only = match payload["KeyId"].as_str() {
        Some(id) => Some(resolve_key(state, id)?.key_id),
        None => None,
    };
    let aliases: Vec<serde_json::Value> = state
        .aliases
        .iter()
        .filter(|entry| {
            only.as_ref()
                .is_none_or(|id| &entry.value().target_key_id == id)
        })
        .map(|entry| {
            let alias = entry.value();
            serde_json::json!({
                "AliasName": alias.alias_name,
                "AliasArn": alias.alias_arn,
                "TargetKeyId": alias.target_key_id,
            })
        })
        .collect();

    Ok(json_response(serde_json::json!({
        "Aliases": aliases,
        "Truncated": false,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn new_key(state: &KmsState) -> String {
        wait(create_key(state, &json!({}))).unwrap();
        let id = state.keys.iter().next().unwrap().key().clone();
        id
    }

    fn wait<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn rotation_and_policy_are_kept() {
        let state = KmsState::default();
        let id = new_key(&state);
        assert!(state.keys.get(&id).unwrap().policy.contains("kms:*"));
        set_rotation(&state, &json!({ "KeyId": id }), true).unwrap();
        put_key_policy(&state, &json!({ "KeyId": id, "Policy": "{\"a\":1}" })).unwrap();
        let key = state.keys.get(&id).unwrap().value().clone();
        assert!(key.rotation_enabled);
        assert_eq!(key.rotation_days, Some(365));
        assert_eq!(key.policy, "{\"a\":1}");
    }

    #[test]
    fn a_key_pending_deletion_refuses_changes_until_cancelled() {
        let state = KmsState::default();
        let id = new_key(&state);
        let payload = json!({ "KeyId": id, "PendingWindowInDays": 7 });
        wait(schedule_key_deletion(&state, &payload)).unwrap();
        let error = set_rotation(&state, &payload, true).unwrap_err();
        assert_eq!(error.error_code(), "KMSInvalidStateException");
        cancel_key_deletion(&state, &payload).unwrap();
        assert_eq!(state.keys.get(&id).unwrap().key_state, "Disabled");
    }
}
