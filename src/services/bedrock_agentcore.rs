//! Amazon Bedrock AgentCore control plane (part A): runtimes, versions,
//! endpoints, gateways, targets, rules and ARN-based tagging.
//!
//! Metadata registry only: no container runs and no gateway traffic is proxied.
//! Requests signed for `bedrock-agentcore` are moved onto `/_bedrock-agentcore`
//! by `signed_route`, so the root paths do not collide with S3 bucket names.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use axum::routing::{get, post, put};
use base64::Engine;
use serde_json::{json, Map, Value};

use crate::config::account_id;
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::rest_json;
use crate::protocol::signed_route::credential_scope;

const ARN_SERVICE: &str = "bedrock-agentcore";
const STATUS_READY: &str = "READY";
const STATUS_DELETING: &str = "DELETING";
const DEFAULT_ENDPOINT: &str = "DEFAULT";
const MAX_TAGS: usize = 50;
const MAX_PAGE: usize = 100;
const GATEWAY_MAX_PAGE: usize = 1000;
const TOKEN_TTL: Duration = Duration::from_secs(8 * 3600);

const NETWORK_MODES: &[&str] = &["PUBLIC", "VPC"];
const SERVER_PROTOCOLS: &[&str] = &["MCP", "HTTP", "A2A", "AGUI"];
const ALPHANUMERIC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const LOWER_ALPHANUMERIC: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub(crate) struct AgentRuntimeVersion {
    pub(crate) version: String,
    pub(crate) created_at: String,
    #[serde(default)]
    pub(crate) role_arn: Option<String>,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) agent_runtime_artifact: Option<Value>,
    #[serde(default)]
    pub(crate) network_configuration: Option<Value>,
    #[serde(default)]
    pub(crate) authorizer_configuration: Option<Value>,
    #[serde(default)]
    pub(crate) protocol_configuration: Option<Value>,
    #[serde(default)]
    pub(crate) environment_variables: Option<HashMap<String, String>>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub(crate) struct AgentRuntimeEndpoint {
    pub(crate) name: String,
    pub(crate) uuid: String,
    pub(crate) target_version: String,
    #[serde(default)]
    pub(crate) live_version: Option<String>,
    pub(crate) status: String,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) client_token: Option<String>,
    pub(crate) created_at: String,
    pub(crate) last_updated_at: String,
    #[serde(default)]
    pub(crate) tags: HashMap<String, String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub(crate) struct AgentRuntime {
    pub(crate) agent_runtime_id: String,
    pub(crate) agent_runtime_name: String,
    #[serde(default)]
    pub(crate) uuid: String,
    #[serde(default)]
    pub(crate) role_arn: String,
    #[serde(default)]
    pub(crate) description: Option<String>,
    pub(crate) status: String,
    pub(crate) latest_version: i32,
    pub(crate) created_at: String,
    pub(crate) last_updated_at: String,
    #[serde(default)]
    pub(crate) account_id: String,
    #[serde(default)]
    pub(crate) agent_runtime_artifact: Option<Value>,
    #[serde(default)]
    pub(crate) network_configuration: Option<Value>,
    #[serde(default)]
    pub(crate) authorizer_configuration: Option<Value>,
    #[serde(default)]
    pub(crate) protocol_configuration: Option<Value>,
    #[serde(default)]
    pub(crate) environment_variables: HashMap<String, String>,
    #[serde(default)]
    pub(crate) client_token: Option<String>,
    #[serde(default)]
    pub(crate) workload_identity_arn: Option<String>,
    #[serde(default)]
    pub(crate) versions: Vec<AgentRuntimeVersion>,
    #[serde(default)]
    pub(crate) endpoints: Vec<AgentRuntimeEndpoint>,
    #[serde(default)]
    pub(crate) tags: HashMap<String, String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub(crate) struct GatewayTarget {
    pub(crate) target_id: String,
    #[serde(default)]
    pub(crate) name: Option<String>,
    pub(crate) status: String,
    #[serde(default)]
    pub(crate) target_configuration: Option<Value>,
    #[serde(default)]
    pub(crate) description: Option<String>,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub(crate) struct Gateway {
    pub(crate) gateway_id: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) role_arn: String,
    pub(crate) authorizer_type: String,
    pub(crate) protocol_type: String,
    pub(crate) status: String,
    #[serde(default)]
    pub(crate) description: Option<String>,
    pub(crate) gateway_url: String,
    pub(crate) workload_identity_arn: String,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
    #[serde(default)]
    pub(crate) account_id: String,
    #[serde(default)]
    pub(crate) tags: HashMap<String, String>,
    #[serde(default)]
    pub(crate) targets: Vec<GatewayTarget>,
}

pub(crate) struct BedrockAgentCoreState {
    pub(crate) runtimes: PersistedDashMap<AgentRuntime>,
    pub(crate) gateways: PersistedDashMap<Gateway>,
    pub(crate) rules: PersistedDashMap<Value>,
    pub(crate) identities: PersistedDashMap<Value>,
    pub(crate) credential_providers: PersistedDashMap<Value>,
    pub(crate) harnesses: PersistedDashMap<Value>,
    pub(crate) memories: PersistedDashMap<Value>,
    pub(crate) tools: PersistedDashMap<Value>,
    pub(crate) resource_policies: PersistedDashMap<Value>,
    pub(crate) deleted_runtime_tokens: Mutex<HashMap<String, Instant>>,
    pub(crate) deleted_endpoint_tokens: Mutex<HashMap<String, Instant>>,
    pub(crate) deleted_memory_tokens: Mutex<HashMap<String, Instant>>,
}

impl BedrockAgentCoreState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            runtimes: PersistedDashMap::new("bedrock_agentcore_runtimes", db),
            gateways: PersistedDashMap::new("bedrock_agentcore_gateways", db),
            rules: PersistedDashMap::new("bedrock_agentcore_rules", db),
            identities: PersistedDashMap::new("bedrock_agentcore_identities", db),
            credential_providers: PersistedDashMap::new("bedrock_agentcore_credential_providers", db),
            harnesses: PersistedDashMap::new("bedrock_agentcore_harnesses", db),
            memories: PersistedDashMap::new("bedrock_agentcore_memories", db),
            tools: PersistedDashMap::new("bedrock_agentcore_tools", db),
            resource_policies: PersistedDashMap::new("bedrock_agentcore_resource_policies", db),
            deleted_runtime_tokens: Mutex::new(HashMap::new()),
            deleted_endpoint_tokens: Mutex::new(HashMap::new()),
            deleted_memory_tokens: Mutex::new(HashMap::new()),
        }
    }
}

type App = State<Arc<BedrockAgentCoreState>>;
type OpReply = Result<(u16, Value), LawsError>;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<BedrockAgentCoreState>) -> axum::Router {
    let base = axum::Router::new()
        .route("/runtimes", put(create_runtime_h).post(list_runtimes_h))
        .route("/runtimes/", put(create_runtime_h).post(list_runtimes_h))
        .route(
            "/runtimes/{runtime_id}",
            get(get_runtime_h)
                .put(update_runtime_h)
                .delete(delete_runtime_h),
        )
        .route(
            "/runtimes/{runtime_id}/",
            get(get_runtime_h)
                .put(update_runtime_h)
                .delete(delete_runtime_h),
        )
        .route(
            "/runtimes/{runtime_id}/versions",
            post(list_runtime_versions_h),
        )
        .route(
            "/runtimes/{runtime_id}/versions/",
            post(list_runtime_versions_h),
        )
        .route(
            "/runtimes/{runtime_id}/runtime-endpoints",
            put(create_endpoint_h).post(list_endpoints_h),
        )
        .route(
            "/runtimes/{runtime_id}/runtime-endpoints/",
            put(create_endpoint_h).post(list_endpoints_h),
        )
        .route(
            "/runtimes/{runtime_id}/runtime-endpoints/{endpoint_name}",
            get(get_endpoint_h)
                .put(update_endpoint_h)
                .delete(delete_endpoint_h),
        )
        .route(
            "/runtimes/{runtime_id}/runtime-endpoints/{endpoint_name}/",
            get(get_endpoint_h)
                .put(update_endpoint_h)
                .delete(delete_endpoint_h),
        )
        .route("/gateways", post(create_gateway_h).get(list_gateways_h))
        .route("/gateways/", post(create_gateway_h).get(list_gateways_h))
        .route(
            "/gateways/{gateway_id}",
            get(get_gateway_h)
                .put(update_gateway_h)
                .delete(delete_gateway_h),
        )
        .route(
            "/gateways/{gateway_id}/",
            get(get_gateway_h)
                .put(update_gateway_h)
                .delete(delete_gateway_h),
        )
        .route(
            "/gateways/{gateway_id}/targets",
            post(create_target_h).get(list_targets_h),
        )
        .route(
            "/gateways/{gateway_id}/targets/",
            post(create_target_h).get(list_targets_h),
        )
        .route(
            "/gateways/{gateway_id}/targets/{target_id}",
            get(get_target_h)
                .put(update_target_h)
                .delete(delete_target_h),
        )
        .route(
            "/gateways/{gateway_id}/targets/{target_id}/",
            get(get_target_h)
                .put(update_target_h)
                .delete(delete_target_h),
        )
        .route(
            "/gateways/{gateway_id}/rules",
            post(create_rule_h).get(list_rules_h),
        )
        .route(
            "/gateways/{gateway_id}/rules/",
            post(create_rule_h).get(list_rules_h),
        )
        .route(
            "/gateways/{gateway_id}/rules/{rule_id}",
            get(get_rule_h).patch(update_rule_h).delete(delete_rule_h),
        )
        .route(
            "/gateways/{gateway_id}/rules/{rule_id}/",
            get(get_rule_h).patch(update_rule_h).delete(delete_rule_h),
        )
        .route(
            "/tags/{*arn}",
            get(list_tags_h)
                .post(tag_resource_h)
                .delete(untag_resource_h)
                .put(put_tag_not_allowed_h),
        )
        .with_state(state.clone());
    base.merge(crate::services::bedrock_agentcore_identity::router(state))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub(crate) fn service_error(code: &'static str, status: u16, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status,
        message: message.into(),
    }
}

pub(crate) fn validation(message: impl Into<String>) -> LawsError {
    service_error("ValidationException", 400, message)
}

pub(crate) fn not_found(message: impl Into<String>) -> LawsError {
    service_error("ResourceNotFoundException", 404, message)
}

pub(crate) fn conflict(message: impl Into<String>) -> LawsError {
    service_error("ConflictException", 409, message)
}

pub(crate) fn request_region(headers: &HeaderMap, uri: &Uri) -> String {
    credential_scope(headers, uri.query())
        .map(|scope| scope.region)
        .filter(|region| !region.is_empty())
        .unwrap_or_else(|| crate::config::region().to_owned())
}

pub(crate) fn parse_body(raw: &[u8]) -> Result<Value, LawsError> {
    if raw.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok(Value::Object(Map::new()));
    }
    serde_json::from_slice(raw).map_err(|error| validation(error.to_string()))
}

pub(crate) fn finish(result: OpReply) -> Response {
    match result {
        Ok((status, body)) => rest_json::json_response(
            StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            body,
        ),
        Err(error) => rest_json::error_response(&error),
    }
}

pub(crate) fn finish_response(result: Result<Response, LawsError>) -> Response {
    result.unwrap_or_else(|error| rest_json::error_response(&error))
}

pub(crate) fn now_iso_seconds() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

pub(crate) fn now_iso_nanos() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

pub(crate) fn now_epoch_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

fn random_from(alphabet: &[u8], length: usize) -> String {
    let uuid = uuid::Uuid::new_v4();
    let bytes = uuid.as_bytes();
    (0..length)
        .map(|index| alphabet[bytes[index % bytes.len()] as usize % alphabet.len()] as char)
        .collect()
}

pub(crate) fn random_alphanumeric(length: usize) -> String {
    random_from(ALPHANUMERIC, length)
}

pub(crate) fn scalar_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        _ => String::new(),
    }
}

pub(crate) fn text_field(request: &Value, field: &str) -> Option<String> {
    match request.get(field) {
        Some(value) if !value.is_null() => Some(scalar_text(value)),
        _ => None,
    }
}

pub(crate) fn obj_field(request: &Value, field: &str) -> Option<Value> {
    match request.get(field) {
        Some(value) if !value.is_null() => Some(value.clone()),
        _ => None,
    }
}

pub(crate) fn string_map(node: Option<&Value>) -> Option<HashMap<String, String>> {
    let map = node?.as_object()?;
    Some(
        map.iter()
            .map(|(key, value)| (key.clone(), scalar_text(value)))
            .collect(),
    )
}

fn encode_token(cursor: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cursor.as_bytes())
}

fn decode_token(token: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(token))
        .ok()?;
    String::from_utf8(bytes).ok()
}

pub(crate) fn parse_max_results(value: Option<&String>) -> Result<Option<i32>, LawsError> {
    match value {
        None => Ok(None),
        Some(text) if text.trim().is_empty() => Ok(None),
        Some(text) => text
            .parse::<i32>()
            .map(Some)
            .map_err(|_| validation("maxResults must be an integer.")),
    }
}

pub(crate) fn paginate<T>(
    all: Vec<T>,
    cursor_of: impl Fn(&T) -> String,
    max_results: Option<i32>,
    next_token: Option<&str>,
    default_page: usize,
    max_limit: usize,
) -> Result<(Vec<T>, Option<String>), LawsError> {
    let limit = match max_results {
        Some(value) => {
            if value < 1 || value as usize > max_limit {
                return Err(validation(format!(
                    "maxResults must be between 1 and {max_limit}"
                )));
            }
            value as usize
        }
        None => default_page,
    };
    let after: Option<String> = match next_token {
        None | Some("") => None,
        Some(token) => Some(
            decode_token(token).ok_or_else(|| validation("Invalid nextToken."))?,
        ),
    };
    let mut sorted = all;
    sorted.sort_by_key(|item| cursor_of(item));
    let start = match &after {
        None => 0,
        Some(cursor) => sorted
            .iter()
            .position(|item| cursor_of(item) > *cursor)
            .unwrap_or(sorted.len()),
    };
    let total = sorted.len();
    let remaining = total.saturating_sub(start);
    let page: Vec<T> = sorted.into_iter().skip(start).take(limit).collect();
    let next = if limit < remaining && !page.is_empty() {
        Some(encode_token(&cursor_of(page.last().unwrap())))
    } else {
        None
    };
    Ok((page, next))
}

pub(crate) fn ledger_contains(ledger: &Mutex<HashMap<String, Instant>>, key: &str) -> bool {
    let mut guard = ledger.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(at) = guard.get(key).copied() {
        if at.elapsed() > TOKEN_TTL {
            guard.remove(key);
            return false;
        }
        return true;
    }
    false
}

pub(crate) fn ledger_record(ledger: &Mutex<HashMap<String, Instant>>, key: String) {
    let mut guard = ledger.lock().unwrap_or_else(|error| error.into_inner());
    guard.retain(|_, at| at.elapsed() <= TOKEN_TTL);
    if !guard.contains_key(&key) {
        guard.insert(key, Instant::now());
    }
}

fn runtime_key(region: &str, id: &str) -> String {
    format!("runtime:{region}:{id}")
}

fn gateway_key(region: &str, id: &str) -> String {
    format!("gateway:{region}:{id}")
}

fn identity_key(region: &str, name: &str) -> String {
    format!("identity:{region}:{name}")
}

fn rule_key(region: &str, gateway_id: &str, rule_id: &str) -> String {
    format!("gateway-rule:{region}:{gateway_id}:{rule_id}")
}

fn runtime_arn(runtime: &AgentRuntime, region: &str) -> String {
    format!(
        "arn:aws:{ARN_SERVICE}:{region}:{}:runtime/{}",
        account_id(),
        runtime.agent_runtime_id
    )
}

fn endpoint_arn(runtime_id: &str, endpoint_name: &str, region: &str) -> String {
    format!(
        "arn:aws:{ARN_SERVICE}:{region}:{}:runtime/{runtime_id}/runtime-endpoint/{endpoint_name}",
        account_id()
    )
}

fn gateway_arn(gateway: &Gateway, region: &str) -> String {
    format!(
        "arn:aws:{ARN_SERVICE}:{region}:{}:gateway/{}",
        account_id(),
        gateway.gateway_id
    )
}

pub(crate) fn workload_identity_arn(region: &str, name: &str) -> String {
    format!(
        "arn:aws:{ARN_SERVICE}:{region}:{}:workload-identity-directory/default/workload-identity/{name}",
        account_id()
    )
}

pub(crate) fn runtime_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    let length = name.chars().count();
    length >= 1
        && length <= 48
        && chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn target_name_ok(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    let mut index = 0usize;
    let mut units = 0usize;
    while index < chars.len() {
        if !chars[index].is_ascii_alphanumeric() {
            return false;
        }
        index += 1;
        units += 1;
        if index < chars.len() && chars[index] == '-' {
            index += 1;
        }
    }
    (1..=100).contains(&units)
}

fn split_name_ok(value: &str) -> bool {
    let chars: Vec<char> = value.chars().collect();
    let length = chars.len();
    if length == 0 || length > 64 || !chars[0].is_ascii_alphanumeric() {
        return false;
    }
    if length == 1 {
        return true;
    }
    chars[length - 1].is_ascii_alphanumeric()
        && chars[1..length - 1]
            .iter()
            .all(|character| character.is_ascii_alphanumeric() || *character == '-')
}

fn uuid_lower_ok(value: &str) -> bool {
    if value.len() != 36 {
        return false;
    }
    for (index, character) in value.chars().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if character != '-' {
                    return false;
                }
            }
            _ => {
                if !(character.is_ascii_digit() || ('a'..='f').contains(&character)) {
                    return false;
                }
            }
        }
    }
    true
}

fn match_path_ok(path: &str) -> bool {
    if path.len() > 512 || !path.starts_with('/') || !path.ends_with("/*") {
        return false;
    }
    let middle = &path[1..path.len() - 2];
    !middle.is_empty()
        && middle
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.'))
}

pub(crate) fn partition_ok(partition: &str) -> bool {
    let Some(rest) = partition.strip_prefix("aws") else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let Some(rest) = rest.strip_prefix('-') else {
        return false;
    };
    let groups: Vec<&str> = rest.split('-').collect();
    groups.len() <= 3
        && groups.iter().all(|group| {
            !group.is_empty()
                && group.len() <= 5
                && group.chars().all(|character| character.is_ascii_lowercase())
        })
}

fn bundle_arn_ok(arn: &str) -> bool {
    let mut parts = arn.splitn(6, ':');
    if parts.next() != Some("arn") {
        return false;
    }
    let Some(partition) = parts.next() else {
        return false;
    };
    if !partition_ok(partition) || parts.next() != Some("bedrock-agentcore") {
        return false;
    }
    let Some(region) = parts.next() else {
        return false;
    };
    if region.is_empty()
        || !region
            .chars()
            .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-')
    {
        return false;
    }
    let Some(account) = parts.next() else {
        return false;
    };
    if account.len() != 12 || !account.chars().all(|character| character.is_ascii_digit()) {
        return false;
    }
    let Some(resource) = parts.next() else {
        return false;
    };
    let Some(tail) = resource.strip_prefix("configuration-bundle/") else {
        return false;
    };
    if tail.len() < 12 {
        return false;
    }
    let split_at = tail.len() - 11;
    let (prefix, suffix) = tail.split_at(split_at);
    if !suffix.starts_with('-')
        || !suffix[1..]
            .chars()
            .all(|character| character.is_ascii_alphanumeric())
    {
        return false;
    }
    let prefix_length = prefix.chars().count();
    if !(1..=100).contains(&prefix_length) {
        return false;
    }
    let mut prefix_chars = prefix.chars();
    match prefix_chars.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    prefix_chars.all(|character| {
        character.is_ascii_alphanumeric() || character == '-' || character == '_'
    })
}

fn iam_principal_arn_ok(arn: &str) -> bool {
    if arn.len() > 2048 {
        return false;
    }
    let mut parts = arn.splitn(6, ':');
    if parts.next() != Some("arn") {
        return false;
    }
    let Some(partition) = parts.next() else {
        return false;
    };
    if !partition_ok(partition) {
        return false;
    }
    let Some(service) = parts.next() else {
        return false;
    };
    let Some(region) = parts.next() else {
        return false;
    };
    if !region.is_empty() {
        return false;
    }
    let Some(account) = parts.next() else {
        return false;
    };
    if !(account == "*"
        || (account.len() == 12 && account.chars().all(|character| character.is_ascii_digit())))
    {
        return false;
    }
    let Some(resource) = parts.next() else {
        return false;
    };
    let rest = if service == "iam" {
        resource
            .strip_prefix("user/")
            .or_else(|| resource.strip_prefix("role/"))
    } else if service == "sts" {
        resource.strip_prefix("assumed-role/")
    } else {
        None
    };
    match rest {
        Some(rest) => {
            !rest.is_empty()
                && rest.chars().all(|character| {
                    character.is_ascii_alphanumeric()
                        || matches!(
                            character,
                            '_' | '+' | '=' | ',' | '.' | '@' | '*' | '?' | '/' | '-'
                        )
                })
        }
        None => false,
    }
}

fn tag_char_ok(character: char) -> bool {
    character.is_ascii_alphanumeric()
        || matches!(character, ' ' | '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r')
        || matches!(character, '.' | '_' | ':' | '/' | '=' | '+' | '@' | '-')
}

fn tag_key_violation(key: &str) -> Option<String> {
    let length = key.chars().count();
    if (1..=128).contains(&length) && key.chars().all(tag_char_ok) {
        return None;
    }
    Some(
        "Value at 'tags' failed to satisfy constraint: Map keys must satisfy constraint: [Member must have length less than or equal to 128, Member must have length greater than or equal to 1, Member must satisfy regular expression pattern: [a-zA-Z0-9\\s._:/=+@-]*]"
            .to_owned(),
    )
}

fn tag_value_violation(value: &str) -> Option<String> {
    if value.chars().count() <= 256 && value.chars().all(tag_char_ok) {
        return None;
    }
    Some(
        "Value at 'tags' failed to satisfy constraint: Map value must satisfy constraint: [Member must have length less than or equal to 256, Member must satisfy regular expression pattern: [a-zA-Z0-9\\s._:/=+@-]*]"
            .to_owned(),
    )
}

fn validate_tag_count(size: usize) -> Result<(), LawsError> {
    if size > MAX_TAGS {
        return Err(validation(
            "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member must have length less than or equal to 50",
        ));
    }
    Ok(())
}

pub(crate) fn validate_tag_fields(tags: Option<&Value>) -> Result<(), LawsError> {
    let Some(tags) = tags.filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let Some(map) = tags.as_object() else {
        return Err(validation("tags must be an object with at most 50 entries"));
    };
    validate_tag_count(map.len())?;
    for (key, raw_value) in map {
        if let Some(violation) = tag_key_violation(key) {
            return Err(validation(format!("1 validation error detected: {violation}")));
        }
        let Value::String(value) = raw_value else {
            return Err(validation("tag value must be a string"));
        };
        if let Some(violation) = tag_value_violation(value) {
            return Err(validation(format!("1 validation error detected: {violation}")));
        }
    }
    Ok(())
}

pub(crate) fn validate_tag_map(tags: &HashMap<String, String>) -> Result<(), LawsError> {
    validate_tag_count(tags.len())?;
    for (key, value) in tags {
        if let Some(violation) = tag_key_violation(key) {
            return Err(validation(format!("1 validation error detected: {violation}")));
        }
        if let Some(violation) = tag_value_violation(value) {
            return Err(validation(format!("1 validation error detected: {violation}")));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ARN helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct ArnParts {
    pub(crate) partition: String,
    pub(crate) service: String,
    pub(crate) region: String,
    pub(crate) account: String,
    pub(crate) resource: String,
}

pub(crate) fn parse_arn(arn: &str) -> Option<ArnParts> {
    if !arn.starts_with("arn:") {
        return None;
    }
    let mut parts = arn.splitn(6, ':');
    if parts.next()? != "arn" {
        return None;
    }
    let partition = parts.next()?.to_owned();
    let service = parts.next()?.to_owned();
    let region = parts.next()?.to_owned();
    let account = parts.next()?.to_owned();
    let resource = parts.next()?.to_owned();
    Some(ArnParts {
        partition,
        service,
        region,
        account,
        resource,
    })
}

fn partition_for_region(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "aws-cn"
    } else if region.starts_with("us-gov-") {
        "aws-us-gov"
    } else if region.starts_with("us-iso-") {
        "aws-iso"
    } else {
        "aws"
    }
}

/// The resource of an ARN without a colon qualifier, or None when not an ARN.
pub(crate) fn arn_resource(arn: &str) -> Option<String> {
    let parts = parse_arn(arn)?;
    let resource = parts.resource;
    let qualifier = resource.find(':');
    Some(match qualifier {
        Some(at) => resource[..at].to_owned(),
        None => resource,
    })
}

/// Refuses an ARN of another partition, region or account than the caller's.
pub(crate) fn require_local(region: &str, arn: &str) -> Result<(), LawsError> {
    let Some(parts) = parse_arn(arn) else {
        return Err(not_found(format!("AgentCore resource not found: {arn}")));
    };
    if partition_for_region(region) != parts.partition
        || region != parts.region
        || account_id() != parts.account
    {
        return Err(not_found(format!("AgentCore resource not found: {arn}")));
    }
    Ok(())
}

/// Rejects an ARN that is not a bedrock-agentcore ARN, as the shared tag
/// dispatcher does before it picks a handler.
fn require_agentcore_arn(arn: &str) -> Result<ArnParts, LawsError> {
    match parse_arn(arn) {
        Some(parts) if parts.service == ARN_SERVICE => Ok(parts),
        _ => Err(service_error(
            "BadRequestException",
            400,
            format!("Invalid resource ARN: {arn}"),
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResourceKind {
    Runtime,
    Endpoint,
    Gateway,
    Memory,
    Harness,
}

fn tag_kind(region: &str, arn: &str) -> Result<ResourceKind, LawsError> {
    require_agentcore_arn(arn)?;
    let Some(resource) = arn_resource(arn) else {
        return Err(validation(format!(
            "Tagging is not supported for this AgentCore resource: {arn}"
        )));
    };
    require_local(region, arn)?;
    if resource.starts_with("gateway/") {
        return Ok(ResourceKind::Gateway);
    }
    if resource.starts_with("runtime/") {
        return Ok(if resource.contains("/runtime-endpoint/") {
            ResourceKind::Endpoint
        } else {
            ResourceKind::Runtime
        });
    }
    if resource.starts_with("memory/") {
        return Ok(ResourceKind::Memory);
    }
    if resource.starts_with("harness/") {
        return Ok(ResourceKind::Harness);
    }
    Err(validation(format!(
        "Tagging is not supported for this AgentCore resource: {arn}"
    )))
}

// ---------------------------------------------------------------------------
// Runtime operations
// ---------------------------------------------------------------------------

fn runtime_snapshot(version: String, runtime: &AgentRuntime, now: &str) -> AgentRuntimeVersion {
    AgentRuntimeVersion {
        version,
        created_at: now.to_owned(),
        role_arn: Some(runtime.role_arn.clone()),
        description: runtime.description.clone(),
        agent_runtime_artifact: runtime.agent_runtime_artifact.clone(),
        network_configuration: runtime.network_configuration.clone(),
        authorizer_configuration: runtime.authorizer_configuration.clone(),
        protocol_configuration: runtime.protocol_configuration.clone(),
        environment_variables: Some(runtime.environment_variables.clone()),
    }
}

fn new_endpoint(
    name: &str,
    version: &str,
    description: Option<String>,
    client_token: Option<String>,
    tags: HashMap<String, String>,
    now: &str,
) -> AgentRuntimeEndpoint {
    AgentRuntimeEndpoint {
        name: name.to_owned(),
        uuid: uuid::Uuid::new_v4().to_string(),
        target_version: version.to_owned(),
        live_version: Some(version.to_owned()),
        status: STATUS_READY.to_owned(),
        description,
        client_token,
        created_at: now.to_owned(),
        last_updated_at: now.to_owned(),
        tags,
    }
}

fn require_enum(value: Option<&Value>, member: &str, allowed: &[&str]) -> Result<(), LawsError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Err(validation(format!("{member} is required")));
    };
    let text = scalar_text(value);
    if !value.is_string() || !allowed.contains(&text.as_str()) {
        return Err(validation(format!(
            "1 validation error detected: Value '{text}' at '{member}' failed to satisfy constraint: Member must satisfy enum value set: [{}]",
            allowed.join(", ")
        )));
    }
    Ok(())
}

fn validate_configuration(network: &Value, protocol: Option<&Value>) -> Result<(), LawsError> {
    require_enum(
        network.get("networkMode"),
        "networkConfiguration.networkMode",
        NETWORK_MODES,
    )?;
    if let Some(protocol) = protocol.filter(|value| !value.is_null()) {
        require_enum(
            protocol.get("serverProtocol"),
            "protocolConfiguration.serverProtocol",
            SERVER_PROTOCOLS,
        )?;
    }
    Ok(())
}

fn find_runtime(state: &BedrockAgentCoreState, region: &str, id: &str) -> Option<AgentRuntime> {
    state
        .runtimes
        .get(&runtime_key(region, id))
        .map(|entry| entry.value().clone())
}

fn get_runtime_or_404(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
) -> Result<AgentRuntime, LawsError> {
    find_runtime(state, region, id)
        .ok_or_else(|| not_found(format!("AgentCore runtime not found: {id}")))
}

fn runtimes_in_region(state: &BedrockAgentCoreState, region: &str) -> Vec<AgentRuntime> {
    let prefix = format!("runtime:{region}:");
    state
        .runtimes
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect()
}

fn runtime_created_body(runtime: &AgentRuntime, region: &str) -> Value {
    let mut map = Map::new();
    map.insert("agentRuntimeArn".into(), json!(runtime_arn(runtime, region)));
    map.insert("agentRuntimeId".into(), json!(runtime.agent_runtime_id));
    map.insert(
        "agentRuntimeVersion".into(),
        json!(runtime.latest_version.to_string()),
    );
    map.insert("createdAt".into(), json!(runtime.created_at));
    map.insert("status".into(), json!(runtime.status));
    if let Some(identity) = &runtime.workload_identity_arn {
        map.insert(
            "workloadIdentityDetails".into(),
            json!({"workloadIdentityArn": identity}),
        );
    }
    Value::Object(map)
}

pub(crate) fn create_runtime(
    state: &BedrockAgentCoreState,
    region: &str,
    request: &Value,
) -> OpReply {
    let client_token = text_field(request, "clientToken");
    if let Some(token) = &client_token {
        let replay = runtimes_in_region(state, region)
            .into_iter()
            .find(|runtime| runtime.client_token.as_deref() == Some(token.as_str()));
        if let Some(runtime) = replay {
            return Ok((202, runtime_created_body(&runtime, region)));
        }
    }
    let Some(name) = text_field(request, "agentRuntimeName").filter(|name| runtime_name_ok(name))
    else {
        return Err(validation(
            "agentRuntimeName must match [a-zA-Z][a-zA-Z0-9_]{0,47}",
        ));
    };
    let Some(artifact) = obj_field(request, "agentRuntimeArtifact") else {
        return Err(validation("agentRuntimeArtifact is required"));
    };
    let Some(network) = obj_field(request, "networkConfiguration") else {
        return Err(validation("networkConfiguration is required"));
    };
    let Some(role_arn) = text_field(request, "roleArn").filter(|value| !value.trim().is_empty())
    else {
        return Err(validation("roleArn is required"));
    };
    let protocol = obj_field(request, "protocolConfiguration");
    validate_configuration(&network, protocol.as_ref())?;

    let now = now_iso_seconds();
    let id = format!("{name}-{}", random_alphanumeric(10));
    let workload_name = format!("{name}-{}", random_alphanumeric(10));
    let workload_arn = workload_identity_arn(region, &workload_name);
    let description = text_field(request, "description");
    let environment_variables = string_map(request.get("environmentVariables")).unwrap_or_default();
    let tags = string_map(request.get("tags")).unwrap_or_default();
    let mut runtime = AgentRuntime {
        agent_runtime_id: id.clone(),
        agent_runtime_name: name,
        uuid: uuid::Uuid::new_v4().to_string(),
        role_arn,
        description,
        status: STATUS_READY.to_owned(),
        latest_version: 1,
        created_at: now.clone(),
        last_updated_at: now.clone(),
        account_id: account_id().to_owned(),
        agent_runtime_artifact: Some(artifact),
        network_configuration: Some(network),
        authorizer_configuration: obj_field(request, "authorizerConfiguration"),
        protocol_configuration: protocol,
        environment_variables,
        client_token,
        workload_identity_arn: Some(workload_arn.clone()),
        versions: Vec::new(),
        endpoints: Vec::new(),
        tags,
    };
    runtime
        .versions
        .push(runtime_snapshot("1".to_owned(), &runtime, &now));
    runtime.endpoints.push(new_endpoint(
        DEFAULT_ENDPOINT,
        "1",
        None,
        None,
        HashMap::new(),
        &now,
    ));

    let identity = json!({
        "name": workload_name,
        "workloadIdentityArn": workload_arn,
        "allowedResourceOauth2ReturnUrls": [],
        "createdTime": now_epoch_secs(),
        "lastUpdatedTime": now_epoch_secs(),
        "accountId": account_id()
    });
    state
        .identities
        .insert(identity_key(region, &workload_name), identity);
    state.runtimes.insert(runtime_key(region, &id), runtime.clone());
    Ok((202, runtime_created_body(&runtime, region)))
}

fn resolve_version<'a>(
    runtime: &'a AgentRuntime,
    version: Option<&str>,
) -> Result<&'a AgentRuntimeVersion, LawsError> {
    let wanted = version
        .map(str::to_owned)
        .unwrap_or_else(|| runtime.latest_version.to_string());
    runtime
        .versions
        .iter()
        .find(|candidate| candidate.version == wanted)
        .ok_or_else(|| {
            not_found(format!("AgentCore runtime version not found: {wanted}"))
        })
}

fn runtime_detail(runtime: &AgentRuntime, snapshot: &AgentRuntimeVersion, region: &str) -> Value {
    let mut map = Map::new();
    map.insert("agentRuntimeArn".into(), json!(runtime_arn(runtime, region)));
    map.insert("agentRuntimeId".into(), json!(runtime.agent_runtime_id));
    map.insert("agentRuntimeName".into(), json!(runtime.agent_runtime_name));
    map.insert("agentRuntimeVersion".into(), json!(snapshot.version));
    if let Some(artifact) = &snapshot.agent_runtime_artifact {
        map.insert("agentRuntimeArtifact".into(), artifact.clone());
    }
    if let Some(network) = &snapshot.network_configuration {
        map.insert("networkConfiguration".into(), network.clone());
    }
    if let Some(authorizer) = &snapshot.authorizer_configuration {
        map.insert("authorizerConfiguration".into(), authorizer.clone());
    }
    if let Some(protocol) = &snapshot.protocol_configuration {
        map.insert("protocolConfiguration".into(), protocol.clone());
    }
    if let Some(role) = &snapshot.role_arn {
        map.insert("roleArn".into(), json!(role));
    }
    if let Some(description) = &snapshot.description {
        map.insert("description".into(), json!(description));
    }
    if let Some(environment) = &snapshot.environment_variables {
        if !environment.is_empty() {
            map.insert("environmentVariables".into(), json!(environment));
        }
    }
    map.insert("createdAt".into(), json!(runtime.created_at));
    map.insert("lastUpdatedAt".into(), json!(runtime.last_updated_at));
    map.insert("status".into(), json!(runtime.status));
    if let Some(identity) = &runtime.workload_identity_arn {
        map.insert(
            "workloadIdentityDetails".into(),
            json!({"workloadIdentityArn": identity}),
        );
    }
    Value::Object(map)
}

fn runtime_summary(runtime: &AgentRuntime, region: &str) -> Value {
    let mut map = Map::new();
    map.insert("agentRuntimeArn".into(), json!(runtime_arn(runtime, region)));
    map.insert("agentRuntimeId".into(), json!(runtime.agent_runtime_id));
    map.insert("agentRuntimeName".into(), json!(runtime.agent_runtime_name));
    map.insert(
        "agentRuntimeVersion".into(),
        json!(runtime.latest_version.to_string()),
    );
    if let Some(description) = &runtime.description {
        map.insert("description".into(), json!(description));
    }
    map.insert("lastUpdatedAt".into(), json!(runtime.last_updated_at));
    map.insert("status".into(), json!(runtime.status));
    Value::Object(map)
}

fn version_summary(runtime: &AgentRuntime, snapshot: &AgentRuntimeVersion, region: &str) -> Value {
    let mut map = Map::new();
    map.insert("agentRuntimeArn".into(), json!(runtime_arn(runtime, region)));
    map.insert("agentRuntimeId".into(), json!(runtime.agent_runtime_id));
    map.insert("agentRuntimeName".into(), json!(runtime.agent_runtime_name));
    map.insert("agentRuntimeVersion".into(), json!(snapshot.version));
    if let Some(description) = &snapshot.description {
        map.insert("description".into(), json!(description));
    }
    map.insert("lastUpdatedAt".into(), json!(snapshot.created_at));
    map.insert("status".into(), json!(runtime.status));
    Value::Object(map)
}

fn get_runtime(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    version: Option<&str>,
) -> OpReply {
    let runtime = get_runtime_or_404(state, region, id)?;
    let snapshot = resolve_version(&runtime, version)?;
    Ok((200, runtime_detail(&runtime, snapshot, region)))
}

fn update_runtime(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    request: &Value,
) -> OpReply {
    let Some(artifact) = obj_field(request, "agentRuntimeArtifact") else {
        return Err(validation("agentRuntimeArtifact is required"));
    };
    let Some(network) = obj_field(request, "networkConfiguration") else {
        return Err(validation("networkConfiguration is required"));
    };
    let Some(role_arn) = text_field(request, "roleArn").filter(|value| !value.trim().is_empty())
    else {
        return Err(validation("roleArn is required"));
    };
    let protocol = obj_field(request, "protocolConfiguration");
    validate_configuration(&network, protocol.as_ref())?;

    let mut runtime = get_runtime_or_404(state, region, id)?;
    let now = now_iso_seconds();
    let new_version = runtime.latest_version + 1;
    runtime.latest_version = new_version;
    runtime.role_arn = role_arn;
    runtime.description = text_field(request, "description");
    runtime.agent_runtime_artifact = Some(artifact);
    runtime.network_configuration = Some(network);
    runtime.authorizer_configuration = obj_field(request, "authorizerConfiguration");
    runtime.protocol_configuration = protocol;
    runtime.environment_variables =
        string_map(request.get("environmentVariables")).unwrap_or_default();
    runtime.last_updated_at = now.clone();
    let snapshot = runtime_snapshot(new_version.to_string(), &runtime, &now);
    runtime.versions.push(snapshot);
    state
        .runtimes
        .insert(runtime_key(region, id), runtime.clone());
    Ok((202, runtime_created_body(&runtime, region)))
}

fn list_runtimes(
    state: &BedrockAgentCoreState,
    region: &str,
    max_results: Option<i32>,
    next_token: Option<&str>,
) -> OpReply {
    let all = runtimes_in_region(state, region);
    let (page, next) = paginate(
        all,
        |runtime| runtime.agent_runtime_id.clone(),
        max_results,
        next_token,
        MAX_PAGE,
        MAX_PAGE,
    )?;
    let mut body = Map::new();
    body.insert(
        "agentRuntimes".into(),
        Value::Array(
            page.iter()
                .map(|runtime| runtime_summary(runtime, region))
                .collect(),
        ),
    );
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

fn list_runtime_versions(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    max_results: Option<i32>,
    next_token: Option<&str>,
) -> OpReply {
    let runtime = get_runtime_or_404(state, region, id)?;
    let all = runtime.versions.clone();
    let (page, next) = paginate(
        all,
        |snapshot| format!("{:05}", snapshot.version.parse::<i32>().unwrap_or(0)),
        max_results,
        next_token,
        MAX_PAGE,
        MAX_PAGE,
    )?;
    let mut body = Map::new();
    body.insert(
        "agentRuntimes".into(),
        Value::Array(
            page.iter()
                .map(|snapshot| version_summary(&runtime, snapshot, region))
                .collect(),
        ),
    );
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

fn delete_runtime(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    client_token: Option<&str>,
) -> OpReply {
    let Some(mut runtime) = find_runtime(state, region, id) else {
        if let Some(token) = client_token {
            if ledger_contains(
                &state.deleted_runtime_tokens,
                &format!("{region} {token}"),
            ) {
                return Ok((
                    202,
                    json!({"agentRuntimeId": id, "status": STATUS_DELETING}),
                ));
            }
        }
        return Err(not_found(format!("AgentCore runtime not found: {id}")));
    };
    state.runtimes.remove(&runtime_key(region, id));
    if let Some(token) = client_token {
        ledger_record(
            &state.deleted_runtime_tokens,
            format!("{region} {token}"),
        );
    }
    runtime.status = STATUS_DELETING.to_owned();
    Ok((
        202,
        json!({"agentRuntimeId": runtime.agent_runtime_id, "status": runtime.status}),
    ))
}

// ---------------------------------------------------------------------------
// Endpoint operations
// ---------------------------------------------------------------------------

fn require_published_version(runtime: &AgentRuntime, version: &str) -> Result<(), LawsError> {
    if runtime
        .versions
        .iter()
        .any(|candidate| candidate.version == version)
    {
        return Ok(());
    }
    Err(validation(format!(
        "AgentCore runtime has no version {version}"
    )))
}

fn find_endpoint<'a>(
    runtime: &'a AgentRuntime,
    name: &str,
) -> Option<&'a AgentRuntimeEndpoint> {
    runtime
        .endpoints
        .iter()
        .find(|endpoint| endpoint.name == name)
}

fn endpoint_response(
    runtime: &AgentRuntime,
    endpoint: &AgentRuntimeEndpoint,
    region: &str,
    full: bool,
) -> Value {
    let mut map = Map::new();
    map.insert("agentRuntimeArn".into(), json!(runtime_arn(runtime, region)));
    map.insert(
        "agentRuntimeEndpointArn".into(),
        json!(endpoint_arn(&runtime.agent_runtime_id, &endpoint.name, region)),
    );
    map.insert("agentRuntimeId".into(), json!(runtime.agent_runtime_id));
    map.insert("endpointName".into(), json!(endpoint.name));
    map.insert("status".into(), json!(endpoint.status));
    map.insert("targetVersion".into(), json!(endpoint.target_version));
    map.insert("createdAt".into(), json!(endpoint.created_at));
    if full {
        map.insert("id".into(), json!(endpoint.uuid));
        map.insert("name".into(), json!(endpoint.name));
        if let Some(live) = &endpoint.live_version {
            map.insert("liveVersion".into(), json!(live));
        }
        if let Some(description) = &endpoint.description {
            map.insert("description".into(), json!(description));
        }
        map.insert("lastUpdatedAt".into(), json!(endpoint.last_updated_at));
    }
    Value::Object(map)
}

fn create_endpoint(
    state: &BedrockAgentCoreState,
    region: &str,
    runtime_id: &str,
    request: &Value,
) -> OpReply {
    validate_tag_fields(request.get("tags"))?;
    let tags = string_map(request.get("tags")).unwrap_or_default();
    let mut runtime = get_runtime_or_404(state, region, runtime_id)?;
    let client_token = text_field(request, "clientToken");
    if let Some(token) = &client_token {
        if let Some(replay) = runtime
            .endpoints
            .iter()
            .find(|endpoint| endpoint.client_token.as_deref() == Some(token.as_str()))
        {
            return Ok((202, endpoint_response(&runtime, replay, region, false)));
        }
    }
    let Some(name) = text_field(request, "name").filter(|name| runtime_name_ok(name)) else {
        return Err(validation(
            "endpoint name must match [a-zA-Z][a-zA-Z0-9_]{0,47}",
        ));
    };
    if find_endpoint(&runtime, &name).is_some() {
        return Err(conflict(format!(
            "AgentCore runtime endpoint already exists: {name}"
        )));
    }
    let version = text_field(request, "agentRuntimeVersion")
        .unwrap_or_else(|| runtime.latest_version.to_string());
    require_published_version(&runtime, &version)?;
    let now = now_iso_seconds();
    let endpoint = new_endpoint(
        &name,
        &version,
        text_field(request, "description"),
        client_token,
        tags,
        &now,
    );
    runtime.endpoints.push(endpoint.clone());
    state
        .runtimes
        .insert(runtime_key(region, runtime_id), runtime.clone());
    Ok((202, endpoint_response(&runtime, &endpoint, region, false)))
}

fn get_endpoint(
    state: &BedrockAgentCoreState,
    region: &str,
    runtime_id: &str,
    name: &str,
) -> OpReply {
    let runtime = get_runtime_or_404(state, region, runtime_id)?;
    let endpoint = find_endpoint(&runtime, name).ok_or_else(|| {
        not_found(format!("AgentCore runtime endpoint not found: {name}"))
    })?;
    Ok((200, endpoint_response(&runtime, endpoint, region, true)))
}

fn update_endpoint(
    state: &BedrockAgentCoreState,
    region: &str,
    runtime_id: &str,
    name: &str,
    request: &Value,
) -> OpReply {
    let mut runtime = get_runtime_or_404(state, region, runtime_id)?;
    let version = text_field(request, "agentRuntimeVersion");
    let description = text_field(request, "description");
    if let Some(version) = &version {
        require_published_version(&runtime, version)?;
    }
    let endpoint = runtime
        .endpoints
        .iter_mut()
        .find(|endpoint| endpoint.name == name)
        .ok_or_else(|| {
            not_found(format!("AgentCore runtime endpoint not found: {name}"))
        })?;
    if let Some(version) = version {
        endpoint.target_version = version.clone();
        endpoint.live_version = Some(version);
    }
    if let Some(description) = description {
        endpoint.description = Some(description);
    }
    endpoint.last_updated_at = now_iso_seconds();
    let snapshot = endpoint.clone();
    state
        .runtimes
        .insert(runtime_key(region, runtime_id), runtime.clone());
    Ok((202, endpoint_response(&runtime, &snapshot, region, true)))
}

fn delete_endpoint(
    state: &BedrockAgentCoreState,
    region: &str,
    runtime_id: &str,
    name: &str,
    client_token: Option<&str>,
) -> OpReply {
    let mut runtime = get_runtime_or_404(state, region, runtime_id)?;
    let Some(index) = runtime
        .endpoints
        .iter()
        .position(|endpoint| endpoint.name == name)
    else {
        if let Some(token) = client_token {
            if ledger_contains(
                &state.deleted_endpoint_tokens,
                &format!("{region} {token}"),
            ) {
                return Ok((
                    202,
                    json!({
                        "agentRuntimeId": runtime_id,
                        "endpointName": name,
                        "status": STATUS_DELETING
                    }),
                ));
            }
        }
        return Err(not_found(format!(
            "AgentCore runtime endpoint not found: {name}"
        )));
    };
    let mut endpoint = runtime.endpoints.remove(index);
    if let Some(token) = client_token {
        ledger_record(
            &state.deleted_endpoint_tokens,
            format!("{region} {token}"),
        );
    }
    endpoint.status = STATUS_DELETING.to_owned();
    state
        .runtimes
        .insert(runtime_key(region, runtime_id), runtime.clone());
    Ok((
        202,
        json!({
            "agentRuntimeId": runtime_id,
            "endpointName": endpoint.name,
            "status": endpoint.status
        }),
    ))
}

fn list_endpoints(
    state: &BedrockAgentCoreState,
    region: &str,
    runtime_id: &str,
    max_results: Option<i32>,
    next_token: Option<&str>,
) -> OpReply {
    let runtime = get_runtime_or_404(state, region, runtime_id)?;
    let all = runtime.endpoints.clone();
    let (page, next) = paginate(
        all,
        |endpoint| endpoint.name.clone(),
        max_results,
        next_token,
        MAX_PAGE,
        MAX_PAGE,
    )?;
    let mut body = Map::new();
    body.insert(
        "runtimeEndpoints".into(),
        Value::Array(
            page.iter()
                .map(|endpoint| endpoint_response(&runtime, endpoint, region, true))
                .collect(),
        ),
    );
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

// ---------------------------------------------------------------------------
// Gateway and target operations
// ---------------------------------------------------------------------------

fn sanitize_gateway_name(name: &str) -> String {
    let mut sanitized: String = name
        .to_lowercase()
        .chars()
        .filter(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
        .collect();
    if sanitized.is_empty() {
        sanitized = "gw".to_owned();
    }
    if sanitized.len() > 40 {
        sanitized.truncate(40);
    }
    sanitized
}

fn find_gateway(state: &BedrockAgentCoreState, region: &str, id: &str) -> Option<Gateway> {
    state
        .gateways
        .get(&gateway_key(region, id))
        .map(|entry| entry.value().clone())
}

fn get_gateway_or_404(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
) -> Result<Gateway, LawsError> {
    find_gateway(state, region, id)
        .ok_or_else(|| not_found(format!("Gateway not found: {id}")))
}

fn gateways_in_region(state: &BedrockAgentCoreState, region: &str) -> Vec<Gateway> {
    let prefix = format!("gateway:{region}:");
    state
        .gateways
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect()
}

fn gateway_node(gateway: &Gateway, region: &str, full: bool) -> Value {
    let mut map = Map::new();
    map.insert("gatewayArn".into(), json!(gateway_arn(gateway, region)));
    map.insert("gatewayId".into(), json!(gateway.gateway_id));
    map.insert("gatewayUrl".into(), json!(gateway.gateway_url));
    map.insert("status".into(), json!(gateway.status));
    map.insert("statusReasons".into(), json!([]));
    if full {
        map.insert("name".into(), json!(gateway.name));
        map.insert("roleArn".into(), json!(gateway.role_arn));
        map.insert("authorizerType".into(), json!(gateway.authorizer_type));
        map.insert("protocolType".into(), json!(gateway.protocol_type));
        if let Some(description) = &gateway.description {
            map.insert("description".into(), json!(description));
        }
        map.insert("createdAt".into(), json!(gateway.created_at));
        map.insert("updatedAt".into(), json!(gateway.updated_at));
    }
    Value::Object(map)
}

fn target_node(gateway: &Gateway, target: &GatewayTarget, region: &str, full: bool) -> Value {
    let mut map = Map::new();
    map.insert("targetId".into(), json!(target.target_id));
    map.insert("gatewayArn".into(), json!(gateway_arn(gateway, region)));
    map.insert("status".into(), json!(target.status));
    map.insert("protocolType".into(), json!("MCP"));
    map.insert("statusReasons".into(), json!([]));
    if full {
        if let Some(name) = &target.name {
            map.insert("name".into(), json!(name));
        }
        if let Some(configuration) = &target.target_configuration {
            map.insert("targetConfiguration".into(), configuration.clone());
        }
        if let Some(description) = &target.description {
            map.insert("description".into(), json!(description));
        }
        map.insert("createdAt".into(), json!(target.created_at));
        map.insert("updatedAt".into(), json!(target.updated_at));
    }
    Value::Object(map)
}

fn create_gateway(
    state: &BedrockAgentCoreState,
    region: &str,
    request: &Value,
) -> OpReply {
    let Some(name) = text_field(request, "name").filter(|value| !value.trim().is_empty()) else {
        return Err(validation("name is required"));
    };
    let Some(authorizer_type) =
        text_field(request, "authorizerType").filter(|value| !value.trim().is_empty())
    else {
        return Err(validation("authorizerType is required"));
    };
    let Some(role_arn) = text_field(request, "roleArn").filter(|value| !value.trim().is_empty())
    else {
        return Err(validation("roleArn is required"));
    };
    let now = now_iso_seconds();
    let id = format!(
        "{}-{}",
        sanitize_gateway_name(&name),
        random_from(LOWER_ALPHANUMERIC, 10)
    );
    let gateway = Gateway {
        gateway_id: id.clone(),
        name,
        role_arn,
        authorizer_type,
        protocol_type: "MCP".to_owned(),
        status: STATUS_READY.to_owned(),
        description: text_field(request, "description"),
        gateway_url: format!(
            "https://{id}.gateway.{ARN_SERVICE}.{region}.amazonaws.com"
        ),
        workload_identity_arn: workload_identity_arn(region, &id),
        created_at: now.clone(),
        updated_at: now,
        account_id: account_id().to_owned(),
        tags: string_map(request.get("tags")).unwrap_or_default(),
        targets: Vec::new(),
    };
    state.gateways.insert(gateway_key(region, &id), gateway.clone());
    let mut body = gateway_node(&gateway, region, false);
    if let Some(map) = body.as_object_mut() {
        map.insert(
            "workloadIdentityDetails".into(),
            json!({"workloadIdentityArn": gateway.workload_identity_arn}),
        );
    }
    Ok((202, body))
}

fn update_gateway(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
    request: &Value,
) -> OpReply {
    let mut gateway = get_gateway_or_404(state, region, id)?;
    if let Some(name) = text_field(request, "name") {
        gateway.name = name;
    }
    if let Some(authorizer_type) = text_field(request, "authorizerType") {
        gateway.authorizer_type = authorizer_type;
    }
    if let Some(role_arn) = text_field(request, "roleArn") {
        gateway.role_arn = role_arn;
    }
    if let Some(description) = text_field(request, "description") {
        gateway.description = Some(description);
    }
    gateway.updated_at = now_iso_seconds();
    state
        .gateways
        .insert(gateway_key(region, id), gateway.clone());
    Ok((202, gateway_node(&gateway, region, false)))
}

fn delete_gateway(
    state: &BedrockAgentCoreState,
    region: &str,
    id: &str,
) -> OpReply {
    let mut gateway = get_gateway_or_404(state, region, id)?;
    state.gateways.remove(&gateway_key(region, id));
    gateway.status = STATUS_DELETING.to_owned();
    Ok((
        202,
        json!({
            "gatewayId": gateway.gateway_id,
            "status": gateway.status,
            "statusReasons": []
        }),
    ))
}

fn list_gateways(
    state: &BedrockAgentCoreState,
    region: &str,
    max_results: Option<i32>,
    next_token: Option<&str>,
) -> OpReply {
    let all = gateways_in_region(state, region);
    let (page, next) = paginate(
        all,
        |gateway| gateway.gateway_id.clone(),
        max_results,
        next_token,
        MAX_PAGE,
        GATEWAY_MAX_PAGE,
    )?;
    let items: Vec<Value> = page
        .iter()
        .map(|gateway| {
            json!({
                "gatewayId": gateway.gateway_id,
                "name": gateway.name,
                "status": gateway.status,
                "authorizerType": gateway.authorizer_type,
                "protocolType": gateway.protocol_type,
                "createdAt": gateway.created_at,
                "updatedAt": gateway.updated_at
            })
        })
        .collect();
    let mut body = Map::new();
    body.insert("items".into(), Value::Array(items));
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

fn create_target(
    state: &BedrockAgentCoreState,
    region: &str,
    gateway_id: &str,
    request: &Value,
) -> OpReply {
    let Some(configuration) = obj_field(request, "targetConfiguration") else {
        return Err(validation("targetConfiguration is required"));
    };
    let mut gateway = get_gateway_or_404(state, region, gateway_id)?;
    let now = now_iso_seconds();
    let target = GatewayTarget {
        target_id: random_alphanumeric(10),
        name: text_field(request, "name"),
        status: STATUS_READY.to_owned(),
        target_configuration: Some(configuration),
        description: text_field(request, "description"),
        created_at: now.clone(),
        updated_at: now,
    };
    gateway.targets.push(target.clone());
    state
        .gateways
        .insert(gateway_key(region, gateway_id), gateway.clone());
    Ok((202, target_node(&gateway, &target, region, false)))
}

fn get_target(
    state: &BedrockAgentCoreState,
    region: &str,
    gateway_id: &str,
    target_id: &str,
) -> OpReply {
    let gateway = get_gateway_or_404(state, region, gateway_id)?;
    let target = gateway
        .targets
        .iter()
        .find(|target| target.target_id == target_id)
        .ok_or_else(|| not_found(format!("Gateway target not found: {target_id}")))?;
    Ok((200, target_node(&gateway, target, region, true)))
}

fn update_target(
    state: &BedrockAgentCoreState,
    region: &str,
    gateway_id: &str,
    target_id: &str,
    request: &Value,
) -> OpReply {
    let mut gateway = get_gateway_or_404(state, region, gateway_id)?;
    let target_configuration = obj_field(request, "targetConfiguration");
    let description = text_field(request, "description");
    let target = gateway
        .targets
        .iter_mut()
        .find(|target| target.target_id == target_id)
        .ok_or_else(|| not_found(format!("Gateway target not found: {target_id}")))?;
    if let Some(configuration) = target_configuration {
        target.target_configuration = Some(configuration);
    }
    if let Some(description) = description {
        target.description = Some(description);
    }
    target.updated_at = now_iso_seconds();
    let snapshot = target.clone();
    state
        .gateways
        .insert(gateway_key(region, gateway_id), gateway.clone());
    Ok((202, target_node(&gateway, &snapshot, region, true)))
}

fn delete_target(
    state: &BedrockAgentCoreState,
    region: &str,
    gateway_id: &str,
    target_id: &str,
) -> OpReply {
    let mut gateway = get_gateway_or_404(state, region, gateway_id)?;
    let Some(index) = gateway
        .targets
        .iter()
        .position(|target| target.target_id == target_id)
    else {
        return Err(not_found(format!("Gateway target not found: {target_id}")));
    };
    let mut target = gateway.targets.remove(index);
    target.status = STATUS_DELETING.to_owned();
    state
        .gateways
        .insert(gateway_key(region, gateway_id), gateway.clone());
    Ok((
        202,
        json!({
            "targetId": target.target_id,
            "gatewayArn": gateway_arn(&gateway, region),
            "status": target.status,
            "statusReasons": []
        }),
    ))
}

fn list_targets(
    state: &BedrockAgentCoreState,
    region: &str,
    gateway_id: &str,
    max_results: Option<i32>,
    next_token: Option<&str>,
) -> OpReply {
    let gateway = get_gateway_or_404(state, region, gateway_id)?;
    let all = gateway.targets.clone();
    let (page, next) = paginate(
        all,
        |target| target.target_id.clone(),
        max_results,
        next_token,
        MAX_PAGE,
        GATEWAY_MAX_PAGE,
    )?;
    let items: Vec<Value> = page
        .iter()
        .map(|target| {
            let mut map = Map::new();
            map.insert("targetId".into(), json!(target.target_id));
            if let Some(name) = &target.name {
                map.insert("name".into(), json!(name));
            }
            map.insert("status".into(), json!(target.status));
            map.insert("createdAt".into(), json!(target.created_at));
            map.insert("updatedAt".into(), json!(target.updated_at));
            Value::Object(map)
        })
        .collect();
    let mut body = Map::new();
    body.insert("items".into(), Value::Array(items));
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

// ---------------------------------------------------------------------------
// Gateway rule operations
// ---------------------------------------------------------------------------

fn rules_in_gateway(
    state: &BedrockAgentCoreState,
    region: &str,
    gateway_id: &str,
) -> Vec<Value> {
    let prefix = format!("gateway-rule:{region}:{gateway_id}:");
    state
        .rules
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect()
}

fn rule_response(rule: &Value, remove_updated_at: bool) -> Value {
    let mut copy = rule.clone();
    if let Some(map) = copy.as_object_mut() {
        map.remove("clientToken");
        if remove_updated_at {
            map.remove("updatedAt");
        }
    }
    copy
}

pub(crate) fn can_convert_to_int(value: &Value) -> Option<i32> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .filter(|number| *number >= i32::MIN as i64 && *number <= i32::MAX as i64)
            .map(|number| number as i32),
        _ => None,
    }
}

fn required_text(
    node: Option<&Value>,
    field: &str,
    display_name: &str,
) -> Result<String, LawsError> {
    let value = node.and_then(|node| node.get(field));
    match value {
        Some(Value::String(text)) if !text.is_empty() => Ok(text.clone()),
        _ => Err(validation(format!("{display_name} is required"))),
    }
}

fn required_int(
    node: Option<&Value>,
    field: &str,
    display_name: &str,
) -> Result<i32, LawsError> {
    let value = node.and_then(|node| node.get(field));
    match value.and_then(can_convert_to_int) {
        Some(number) => Ok(number),
        None => Err(validation(format!("{display_name} is required"))),
    }
}

fn validate_target_traffic_split(split: Option<&Value>) -> Result<(), LawsError> {
    let Some(Value::Array(entries)) = split else {
        return Err(validation(
            "weightedRoute.trafficSplit must contain exactly 2 items",
        ));
    };
    if entries.len() != 2 {
        return Err(validation(
            "weightedRoute.trafficSplit must contain exactly 2 items",
        ));
    }
    for entry in entries {
        let name = required_text(Some(entry), "name", "trafficSplit.name")?;
        let target_name = required_text(Some(entry), "targetName", "trafficSplit.targetName")?;
        if !split_name_ok(&name) {
            return Err(validation("trafficSplit.name is invalid"));
        }
        if !target_name_ok(&target_name) {
            return Err(validation("trafficSplit.targetName is invalid"));
        }
        let weight = required_int(Some(entry), "weight", "trafficSplit.weight")?;
        if !(1..=99).contains(&weight) {
            return Err(validation(
                "trafficSplit.weight must be between 1 and 99",
            ));
        }
    }
    Ok(())
}

fn validate_bundle_reference(reference: Option<&Value>, field: &str) -> Result<(), LawsError> {
    let Some(reference) = reference.filter(|value| value.is_object()) else {
        return Err(validation(format!("{field} is required")));
    };
    let arn = required_text(Some(reference), "bundleArn", &format!("{field}.bundleArn"))?;
    let version = required_text(
        Some(reference),
        "bundleVersion",
        &format!("{field}.bundleVersion"),
    )?;
    if !bundle_arn_ok(&arn) {
        return Err(validation(format!("{field}.bundleArn is invalid")));
    }
    if !uuid_lower_ok(&version) {
        return Err(validation(format!("{field}.bundleVersion is invalid")));
    }
    Ok(())
}

fn validate_configuration_bundle_action(action: Option<&Value>) -> Result<(), LawsError> {
    let Some(action) = action.filter(|value| value.is_object()) else {
        return Err(validation(
            "configurationBundle must contain exactly one union member",
        ));
    };
    let object = action.as_object().unwrap();
    if object.len() != 1 {
        return Err(validation(
            "configurationBundle must contain exactly one union member",
        ));
    }
    if object.contains_key("staticOverride") {
        return validate_bundle_reference(action.get("staticOverride"), "staticOverride");
    }
    if object.contains_key("weightedOverride") {
        let split = action
            .get("weightedOverride")
            .and_then(|value| value.get("trafficSplit"));
        let Some(Value::Array(entries)) = split else {
            return Err(validation(
                "weightedOverride.trafficSplit must contain exactly 2 items",
            ));
        };
        if entries.len() != 2 {
            return Err(validation(
                "weightedOverride.trafficSplit must contain exactly 2 items",
            ));
        }
        let mut total = 0i32;
        for entry in entries {
            let name = required_text(Some(entry), "name", "trafficSplit.name")?;
            if !split_name_ok(&name) {
                return Err(validation("trafficSplit.name is invalid"));
            }
            let weight = required_int(Some(entry), "weight", "trafficSplit.weight")?;
            if !(1..=99).contains(&weight) {
                return Err(validation(
                    "trafficSplit.weight must be between 1 and 99",
                ));
            }
            validate_bundle_reference(
                entry.get("configurationBundle"),
                "trafficSplit.configurationBundle",
            )?;
            total += weight;
        }
        if total != 100 {
            return Err(validation("trafficSplit weights must sum to 100"));
        }
        return Ok(());
    }
    Err(validation("configurationBundle union member is invalid"))
}

fn validate_route_to_target(route: Option<&Value>) -> Result<(), LawsError> {
    let Some(route) = route.filter(|value| value.is_object()) else {
        return Err(validation(
            "routeToTarget must contain exactly one union member",
        ));
    };
    let object = route.as_object().unwrap();
    if object.len() != 1 {
        return Err(validation(
            "routeToTarget must contain exactly one union member",
        ));
    }
    if object.contains_key("staticRoute") {
        let target_name = required_text(
            route.get("staticRoute"),
            "targetName",
            "staticRoute.targetName",
        )?;
        if !target_name_ok(&target_name) {
            return Err(validation("staticRoute.targetName is invalid"));
        }
        return Ok(());
    }
    if object.contains_key("weightedRoute") {
        let split = route
            .get("weightedRoute")
            .and_then(|value| value.get("trafficSplit"));
        return validate_target_traffic_split(split);
    }
    Err(validation("routeToTarget union member is invalid"))
}

fn validate_actions(actions: &[Value]) -> Result<(), LawsError> {
    for action in actions {
        let Some(object) = action.as_object() else {
            return Err(validation("each action must contain exactly one union member"));
        };
        if object.len() != 1 {
            return Err(validation("each action must contain exactly one union member"));
        }
        if object.contains_key("routeToTarget") {
            validate_route_to_target(action.get("routeToTarget"))?;
        } else if object.contains_key("configurationBundle") {
            validate_configuration_bundle_action(action.get("configurationBundle"))?;
        } else {
            return Err(validation("action union member is invalid"));
        }
    }
    Ok(())
}

fn validate_principals(match_principals: Option<&Value>) -> Result<(), LawsError> {
    let any_of = match_principals.and_then(|value| value.get("anyOf"));
    let Some(Value::Array(entries)) = any_of else {
        return Err(validation(
            "matchPrincipals.anyOf must contain between 1 and 100 items",
        ));
    };
    if entries.is_empty() || entries.len() > 100 {
        return Err(validation(
            "matchPrincipals.anyOf must contain between 1 and 100 items",
        ));
    }
    for entry in entries {
        let Some(object) = entry.as_object() else {
            return Err(validation("principal entry must contain iamPrincipal"));
        };
        if object.len() != 1 || !object.contains_key("iamPrincipal") {
            return Err(validation("principal entry must contain iamPrincipal"));
        }
        let principal = entry.get("iamPrincipal");
        let arn = required_text(principal, "arn", "iamPrincipal.arn")?;
        if !iam_principal_arn_ok(&arn) {
            return Err(validation("iamPrincipal.arn is invalid"));
        }
        if let Some(operator) = principal
            .and_then(|value| value.get("operator"))
            .filter(|value| !value.is_null())
        {
            let operator = scalar_text(operator);
            if operator != "StringEquals" && operator != "StringLike" {
                return Err(validation("iamPrincipal.operator is invalid"));
            }
        }
    }
    Ok(())
}

fn validate_conditions(conditions: &[Value]) -> Result<(), LawsError> {
    for condition in conditions {
        let Some(object) = condition.as_object() else {
            return Err(validation(
                "each condition must contain exactly one union member",
            ));
        };
        if object.len() != 1 {
            return Err(validation(
                "each condition must contain exactly one union member",
            ));
        }
        if object.contains_key("matchPaths") {
            let any_of = condition
                .get("matchPaths")
                .and_then(|value| value.get("anyOf"));
            let Some(Value::Array(paths)) = any_of else {
                return Err(validation(
                    "matchPaths.anyOf must contain between 1 and 10 items",
                ));
            };
            if paths.is_empty() || paths.len() > 10 {
                return Err(validation(
                    "matchPaths.anyOf must contain between 1 and 10 items",
                ));
            }
            for path in paths {
                match path.as_str() {
                    Some(path) if match_path_ok(path) => {}
                    _ => {
                        return Err(validation(
                            "matchPaths.anyOf contains an invalid path",
                        ))
                    }
                }
            }
        } else if object.contains_key("matchPrincipals") {
            validate_principals(condition.get("matchPrincipals"))?;
        } else {
            return Err(validation("condition union member is invalid"));
        }
    }
    Ok(())
}

fn client_token_ok(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 33 || bytes.len() > 256 {
        return false;
    }
    let is_alnum = |byte: u8| byte.is_ascii_alphanumeric();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes.iter().all(|byte| is_alnum(*byte) || *byte == b'-')
}

fn validate_rule_actions_field(request: &Value) -> Result<(), LawsError> {
    let actions = request.get("actions");
    let Some(Value::Array(items)) = actions.filter(|value| value.is_array()) else {
        return Err(validation("actions must contain between 1 and 2 items"));
    };
    if items.is_empty() || items.len() > 2 {
        return Err(validation("actions must contain between 1 and 2 items"));
    }
    validate_actions(items)
}

fn create_rule(
    state: &BedrockAgentCoreState,
    region: &str,
    gateway_id: &str,
    request: &Value,
) -> OpReply {
    if !request.is_object() {
        return Err(validation("request body must be a JSON object"));
    }
    let gateway = get_gateway_or_404(state, region, gateway_id)?;
    let client_token = request
        .get("clientToken")
        .filter(|value| !value.is_null())
        .map(scalar_text);
    if let Some(token) = &client_token {
        if !client_token_ok(token) {
            return Err(validation(
                "clientToken does not satisfy length or pattern constraints",
            ));
        }
        if let Some(existing) = rules_in_gateway(state, region, gateway_id)
            .into_iter()
            .find(|rule| {
                rule.get("clientToken")
                    .filter(|value| !value.is_null())
                    .map(scalar_text)
                    .as_deref()
                    == Some(token.as_str())
            })
        {
            return Ok((202, rule_response(&existing, true)));
        }
    }
    validate_rule_actions_field(request)?;
    let priority_value = request.get("priority");
    let Some(priority) = priority_value
        .filter(|value| !value.is_null())
        .and_then(can_convert_to_int)
    else {
        return Err(validation("priority is required"));
    };
    if !(1..=1_000_000).contains(&priority) {
        return Err(validation("priority must be between 1 and 1000000"));
    }
    if let Some(conditions) = request.get("conditions") {
        let Value::Array(items) = conditions else {
            return Err(validation("conditions must contain at most 2 items"));
        };
        if items.len() > 2 {
            return Err(validation("conditions must contain at most 2 items"));
        }
        validate_conditions(items)?;
    }
    let rule_id = uuid::Uuid::new_v4().to_string();
    let now = now_iso_nanos();
    let mut rule = request.clone();
    if let Some(map) = rule.as_object_mut() {
        map.insert("ruleId".into(), json!(rule_id));
        map.insert("gatewayArn".into(), json!(gateway_arn(&gateway, region)));
        map.insert("status".into(), json!("ACTIVE"));
        map.insert("createdAt".into(), json!(now));
        map.insert("updatedAt".into(), json!(now));
    }
    state
        .rules
        .insert(rule_key(region, gateway_id, &rule_id), rule.clone());
    Ok((202, rule_response(&rule, true)))
}

fn get_rule_value(
    state: &BedrockAgentCoreState,
    region: &str,
    gateway_id: &str,
    rule_id: &str,
) -> Result<Value, LawsError> {
    get_gateway_or_404(state, region, gateway_id)?;
    if !uuid_lower_ok(rule_id) {
        return Err(validation(
            "ruleId does not satisfy the required UUID pattern",
        ));
    }
    state
        .rules
        .get(&rule_key(region, gateway_id, rule_id))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("Gateway rule not found: {rule_id}")))
}

fn get_rule(
    state: &BedrockAgentCoreState,
    region: &str,
    gateway_id: &str,
    rule_id: &str,
) -> OpReply {
    let rule = get_rule_value(state, region, gateway_id, rule_id)?;
    Ok((200, rule_response(&rule, false)))
}

fn list_rules(
    state: &BedrockAgentCoreState,
    region: &str,
    gateway_id: &str,
    max_results: Option<i32>,
    next_token: Option<&str>,
) -> OpReply {
    get_gateway_or_404(state, region, gateway_id)?;
    let all = rules_in_gateway(state, region, gateway_id);
    let (page, next) = paginate(
        all,
        |rule| {
            rule.get("ruleId")
                .map(scalar_text)
                .unwrap_or_default()
        },
        max_results,
        next_token,
        MAX_PAGE,
        MAX_PAGE,
    )?;
    let rules: Vec<Value> = page.iter().map(|rule| rule_response(rule, false)).collect();
    let mut body = Map::new();
    body.insert("gatewayRules".into(), Value::Array(rules));
    if let Some(token) = next {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

fn update_rule(
    state: &BedrockAgentCoreState,
    region: &str,
    gateway_id: &str,
    rule_id: &str,
    request: &Value,
) -> OpReply {
    if !request.is_object() {
        return Err(validation("request body must be a JSON object"));
    }
    let mut rule = get_rule_value(state, region, gateway_id, rule_id)?;
    if let Some(actions) = request.get("actions") {
        let Value::Array(items) = actions else {
            return Err(validation("actions must contain between 1 and 2 items"));
        };
        if items.is_empty() || items.len() > 2 {
            return Err(validation("actions must contain between 1 and 2 items"));
        }
        validate_actions(items)?;
        if let Some(map) = rule.as_object_mut() {
            map.insert("actions".into(), actions.clone());
        }
    }
    if let Some(conditions) = request.get("conditions") {
        let Value::Array(items) = conditions else {
            return Err(validation("conditions must contain at most 2 items"));
        };
        if items.len() > 2 {
            return Err(validation("conditions must contain at most 2 items"));
        }
        validate_conditions(items)?;
        if let Some(map) = rule.as_object_mut() {
            map.insert("conditions".into(), conditions.clone());
        }
    }
    if let Some(description) = request.get("description").filter(|value| !value.is_null()) {
        let description = scalar_text(description);
        let length = description.chars().count();
        if !(1..=256).contains(&length) {
            return Err(validation("description must be between 1 and 256 characters"));
        }
        if let Some(map) = rule.as_object_mut() {
            map.insert("description".into(), json!(description));
        }
    }
    if let Some(priority_value) = request.get("priority") {
        let parsed = if priority_value.is_null() {
            None
        } else {
            can_convert_to_int(priority_value)
        };
        let Some(priority) = parsed else {
            return Err(validation("priority must be an integer"));
        };
        if !(1..=1_000_000).contains(&priority) {
            return Err(validation("priority must be between 1 and 1000000"));
        }
        if let Some(map) = rule.as_object_mut() {
            map.insert("priority".into(), json!(priority));
        }
    }
    if let Some(map) = rule.as_object_mut() {
        map.insert("status".into(), json!("ACTIVE"));
        map.insert("updatedAt".into(), json!(now_iso_nanos()));
    }
    state
        .rules
        .insert(rule_key(region, gateway_id, rule_id), rule.clone());
    Ok((202, rule_response(&rule, false)))
}

fn delete_rule(
    state: &BedrockAgentCoreState,
    region: &str,
    gateway_id: &str,
    rule_id: &str,
) -> OpReply {
    get_rule_value(state, region, gateway_id, rule_id)?;
    state.rules.remove(&rule_key(region, gateway_id, rule_id));
    Ok((
        202,
        json!({"ruleId": rule_id, "status": STATUS_DELETING}),
    ))
}

// ---------------------------------------------------------------------------
// Tagging operations
// ---------------------------------------------------------------------------

fn runtime_tags(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
) -> Result<HashMap<String, String>, LawsError> {
    let Some(resource) = arn_resource(arn) else {
        return Err(validation(format!("Unsupported resource ARN: {arn}")));
    };
    if !resource.starts_with("runtime/") {
        return Err(validation(format!("Unsupported resource ARN: {arn}")));
    }
    let id = &resource["runtime/".len()..];
    let runtime = runtimes_in_region(state, region)
        .into_iter()
        .find(|runtime| runtime.agent_runtime_id == id)
        .ok_or_else(|| not_found(format!("AgentCore resource not found: {arn}")))?;
    Ok(runtime.tags)
}

fn gateway_tags(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
) -> Result<HashMap<String, String>, LawsError> {
    let Some(resource) = arn_resource(arn) else {
        return Err(validation(format!("Unsupported resource ARN: {arn}")));
    };
    if !resource.starts_with("gateway/") {
        return Err(validation(format!("Unsupported resource ARN: {arn}")));
    }
    let id = &resource["gateway/".len()..];
    let gateway = find_gateway(state, region, id)
        .ok_or_else(|| not_found(format!("Gateway not found: {id}")))?;
    Ok(gateway.tags)
}

fn endpoint_location(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
) -> Result<(AgentRuntime, AgentRuntimeEndpoint), LawsError> {
    let Some(resource) = arn_resource(arn) else {
        return Err(not_found(format!("AgentCore resource not found: {arn}")));
    };
    if let Some(uuid) = resource.strip_prefix("agentEndpoint/") {
        for runtime in runtimes_in_region(state, region) {
            if let Some(endpoint) = runtime
                .endpoints
                .iter()
                .find(|endpoint| endpoint.uuid == uuid)
            {
                return Ok((runtime.clone(), endpoint.clone()));
            }
        }
        return Err(not_found(format!("AgentCore resource not found: {arn}")));
    }
    let parts: Vec<&str> = resource.split('/').collect();
    if parts.len() != 4 || parts[0] != "runtime" || parts[2] != "runtime-endpoint" {
        return Err(not_found(format!("AgentCore resource not found: {arn}")));
    }
    let runtime = find_runtime(state, region, parts[1])
        .ok_or_else(|| not_found(format!("AgentCore resource not found: {arn}")))?;
    let endpoint = runtime
        .endpoints
        .iter()
        .find(|endpoint| endpoint.name == parts[3])
        .cloned()
        .ok_or_else(|| not_found(format!("AgentCore resource not found: {arn}")))?;
    Ok((runtime, endpoint))
}

fn endpoint_tags(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
) -> Result<HashMap<String, String>, LawsError> {
    Ok(endpoint_location(state, region, arn)?.1.tags)
}

fn update_runtime_tags(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
    change: impl FnOnce(&mut HashMap<String, String>),
) -> Result<(), LawsError> {
    let Some(resource) = arn_resource(arn) else {
        return Err(validation(format!("Unsupported resource ARN: {arn}")));
    };
    if !resource.starts_with("runtime/") {
        return Err(validation(format!("Unsupported resource ARN: {arn}")));
    }
    let id = resource["runtime/".len()..].to_owned();
    let mut runtime = runtimes_in_region(state, region)
        .into_iter()
        .find(|runtime| runtime.agent_runtime_id == id)
        .ok_or_else(|| not_found(format!("AgentCore resource not found: {arn}")))?;
    change(&mut runtime.tags);
    state.runtimes.insert(runtime_key(region, &id), runtime);
    Ok(())
}

fn update_gateway_tags(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
    change: impl FnOnce(&mut HashMap<String, String>),
) -> Result<(), LawsError> {
    let Some(resource) = arn_resource(arn) else {
        return Err(validation(format!("Unsupported resource ARN: {arn}")));
    };
    if !resource.starts_with("gateway/") {
        return Err(validation(format!("Unsupported resource ARN: {arn}")));
    }
    let id = resource["gateway/".len()..].to_owned();
    let mut gateway = find_gateway(state, region, &id)
        .ok_or_else(|| not_found(format!("Gateway not found: {id}")))?;
    change(&mut gateway.tags);
    state.gateways.insert(gateway_key(region, &id), gateway);
    Ok(())
}

fn update_endpoint_tags(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
    change: impl FnOnce(&mut HashMap<String, String>),
) -> Result<(), LawsError> {
    let (located_runtime, located_endpoint) = endpoint_location(state, region, arn)?;
    let runtime_id = located_runtime.agent_runtime_id.clone();
    let mut runtime = get_runtime_or_404(state, region, &runtime_id)?;
    let endpoint = runtime
        .endpoints
        .iter_mut()
        .find(|endpoint| endpoint.uuid == located_endpoint.uuid)
        .ok_or_else(|| not_found(format!("AgentCore resource not found: {arn}")))?;
    change(&mut endpoint.tags);
    state
        .runtimes
        .insert(runtime_key(region, &runtime_id), runtime);
    Ok(())
}

fn list_tags(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
) -> OpReply {
    let kind = tag_kind(region, arn)?;
    let tags = match kind {
        ResourceKind::Gateway => gateway_tags(state, region, arn)?,
        ResourceKind::Runtime => runtime_tags(state, region, arn)?,
        ResourceKind::Endpoint => endpoint_tags(state, region, arn)?,
        ResourceKind::Memory => {
            crate::services::bedrock_agentcore_identity::memory_tags(state, region, arn)?
        }
        ResourceKind::Harness => {
            crate::services::bedrock_agentcore_identity::harness_tags(state, region, arn)?
        }
    };
    Ok((200, json!({"tags": tags})))
}

fn parse_tag_request_body(raw: &[u8]) -> Result<Value, LawsError> {
    if raw.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok(Value::Object(Map::new()));
    }
    serde_json::from_slice(raw).map_err(|error| validation(error.to_string()))
}

fn parse_tag_body_strict(body: &Value) -> Result<HashMap<String, String>, LawsError> {
    let Some(map) = body.as_object() else {
        return Err(validation(
            "1 validation error detected: Request payload must be a JSON object",
        ));
    };
    let tags_node = map.get("tags");
    let Some(tags_node) = tags_node.filter(|value| !value.is_null()) else {
        return Err(validation(
            "1 validation error detected: Value null at 'tags' failed to satisfy constraint: Member must not be null",
        ));
    };
    let Some(tag_map) = tags_node.as_object() else {
        return Err(validation(
            "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member must be a map",
        ));
    };
    let mut tags = HashMap::new();
    for (key, value) in tag_map {
        let Value::String(text) = value else {
            return Err(validation(
                "1 validation error detected: Tag values at 'tags' must be strings",
            ));
        };
        tags.insert(key.clone(), text.clone());
    }
    Ok(tags)
}

fn tag_resource(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
    raw_body: &[u8],
) -> Result<Response, LawsError> {
    require_agentcore_arn(arn)?;
    let body = parse_tag_request_body(raw_body)?;
    let tags = parse_tag_body_strict(&body)?;
    let kind = tag_kind(region, arn)?;
    validate_tag_map(&tags)?;
    match kind {
        ResourceKind::Gateway => update_gateway_tags(state, region, arn, |held| {
            held.extend(tags);
        })?,
        ResourceKind::Runtime => update_runtime_tags(state, region, arn, |held| {
            held.extend(tags);
        })?,
        ResourceKind::Endpoint => update_endpoint_tags(state, region, arn, |held| {
            held.extend(tags);
        })?,
        ResourceKind::Memory => {
            crate::services::bedrock_agentcore_identity::tag_memory_for_arn(state, region, arn, tags)?
        }
        ResourceKind::Harness => {
            crate::services::bedrock_agentcore_identity::tag_harness_for_arn(state, region, arn, tags)?
        }
    }
    Ok(rest_json::no_content())
}

fn untag_resource(
    state: &BedrockAgentCoreState,
    region: &str,
    arn: &str,
    keys: &[String],
) -> Result<Response, LawsError> {
    let kind = tag_kind(region, arn)?;
    match kind {
        ResourceKind::Gateway => update_gateway_tags(state, region, arn, |held| {
            for key in keys {
                held.remove(key);
            }
        })?,
        ResourceKind::Runtime => update_runtime_tags(state, region, arn, |held| {
            for key in keys {
                held.remove(key);
            }
        })?,
        ResourceKind::Endpoint => update_endpoint_tags(state, region, arn, |held| {
            for key in keys {
                held.remove(key);
            }
        })?,
        ResourceKind::Memory => {
            crate::services::bedrock_agentcore_identity::untag_memory_for_arn(state, region, arn, keys)?
        }
        ResourceKind::Harness => {
            crate::services::bedrock_agentcore_identity::untag_harness_for_arn(state, region, arn, keys)?
        }
    }
    Ok(rest_json::no_content())
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn create_runtime_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish(create_runtime(&state, &region, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn list_runtimes_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = parse_max_results(params.get("maxResults")).and_then(|max_results| {
        list_runtimes(
            &state,
            &region,
            max_results,
            params.get("nextToken").map(String::as_str),
        )
    });
    finish(result)
}

async fn get_runtime_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(runtime_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_runtime(
        &state,
        &region,
        &runtime_id,
        params.get("version").map(String::as_str),
    ))
}

async fn update_runtime_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(runtime_id): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish(update_runtime(&state, &region, &runtime_id, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn list_runtime_versions_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(runtime_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = parse_max_results(params.get("maxResults")).and_then(|max_results| {
        list_runtime_versions(
            &state,
            &region,
            &runtime_id,
            max_results,
            params.get("nextToken").map(String::as_str),
        )
    });
    finish(result)
}

async fn delete_runtime_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(runtime_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_runtime(
        &state,
        &region,
        &runtime_id,
        params.get("clientToken").map(String::as_str),
    ))
}

async fn create_endpoint_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(runtime_id): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish(create_endpoint(&state, &region, &runtime_id, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn get_endpoint_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((runtime_id, endpoint_name)): Path<(String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_endpoint(&state, &region, &runtime_id, &endpoint_name))
}

async fn update_endpoint_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((runtime_id, endpoint_name)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish(update_endpoint(
            &state,
            &region,
            &runtime_id,
            &endpoint_name,
            &request,
        )),
        Err(error) => finish_response(Err(error)),
    }
}

async fn delete_endpoint_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((runtime_id, endpoint_name)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_endpoint(
        &state,
        &region,
        &runtime_id,
        &endpoint_name,
        params.get("clientToken").map(String::as_str),
    ))
}

async fn list_endpoints_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(runtime_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = parse_max_results(params.get("maxResults")).and_then(|max_results| {
        list_endpoints(
            &state,
            &region,
            &runtime_id,
            max_results,
            params.get("nextToken").map(String::as_str),
        )
    });
    finish(result)
}

async fn create_gateway_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish(create_gateway(&state, &region, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn list_gateways_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = parse_max_results(params.get("maxResults")).and_then(|max_results| {
        list_gateways(
            &state,
            &region,
            max_results,
            params.get("nextToken").map(String::as_str),
        )
    });
    finish(result)
}

async fn get_gateway_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(gateway_id): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = get_gateway_or_404(&state, &region, &gateway_id)
        .map(|gateway| (200, gateway_node(&gateway, &region, true)));
    finish(result)
}

async fn update_gateway_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(gateway_id): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish(update_gateway(&state, &region, &gateway_id, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn delete_gateway_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(gateway_id): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_gateway(&state, &region, &gateway_id))
}

async fn create_target_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(gateway_id): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish(create_target(&state, &region, &gateway_id, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn get_target_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((gateway_id, target_id)): Path<(String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_target(&state, &region, &gateway_id, &target_id))
}

async fn update_target_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((gateway_id, target_id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish(update_target(
            &state,
            &region,
            &gateway_id,
            &target_id,
            &request,
        )),
        Err(error) => finish_response(Err(error)),
    }
}

async fn delete_target_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((gateway_id, target_id)): Path<(String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_target(&state, &region, &gateway_id, &target_id))
}

async fn list_targets_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(gateway_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = parse_max_results(params.get("maxResults")).and_then(|max_results| {
        list_targets(
            &state,
            &region,
            &gateway_id,
            max_results,
            params.get("nextToken").map(String::as_str),
        )
    });
    finish(result)
}

async fn create_rule_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(gateway_id): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish(create_rule(&state, &region, &gateway_id, &request)),
        Err(error) => finish_response(Err(error)),
    }
}

async fn get_rule_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((gateway_id, rule_id)): Path<(String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_rule(&state, &region, &gateway_id, &rule_id))
}

async fn list_rules_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(gateway_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = parse_max_results(params.get("maxResults")).and_then(|max_results| {
        list_rules(
            &state,
            &region,
            &gateway_id,
            max_results,
            params.get("nextToken").map(String::as_str),
        )
    });
    finish(result)
}

async fn update_rule_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((gateway_id, rule_id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_body(&body) {
        Ok(request) => finish(update_rule(
            &state,
            &region,
            &gateway_id,
            &rule_id,
            &request,
        )),
        Err(error) => finish_response(Err(error)),
    }
}

async fn delete_rule_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((gateway_id, rule_id)): Path<(String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_rule(&state, &region, &gateway_id, &rule_id))
}

async fn list_tags_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(list_tags(&state, &region, &arn))
}

async fn tag_resource_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    finish_response(tag_resource(&state, &region, &arn, &body))
}

async fn untag_resource_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let keys: Vec<String> = query
        .into_iter()
        .filter(|(name, _)| name == "tagKeys")
        .map(|(_, value)| value)
        .collect();
    finish_response(untag_resource(&state, &region, &arn, &keys))
}

async fn put_tag_not_allowed_h(Path(_arn): Path<String>) -> Response {
    rest_json::error_response(&service_error(
        "MethodNotAllowedException",
        405,
        "PUT is not supported for bedrock-agentcore tag resources; use POST.",
    ))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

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

    fn runtime_request(name: &str, description: &str) -> Value {
        json!({
            "agentRuntimeName": name,
            "agentRuntimeArtifact": {"containerConfiguration": {"containerUri": "123456789012.dkr.ecr.us-east-1.amazonaws.com/agent:latest"}},
            "networkConfiguration": {"networkMode": "PUBLIC"},
            "roleArn": "arn:aws:iam::000000000000:role/agentcore",
            "description": description
        })
    }

    fn create_runtime_for_test(state: &BedrockAgentCoreState, name: &str) -> AgentRuntime {
        let (_, body) = create_runtime(state, "us-east-1", &runtime_request(name, "v1")).unwrap();
        let id = body["agentRuntimeId"].as_str().unwrap().to_owned();
        find_runtime(state, "us-east-1", &id).unwrap()
    }

    #[test]
    fn published_runtime_versions_are_immutable() {
        let state = fresh();
        let runtime = create_runtime_for_test(&state, "agent");
        let runtime_id = runtime.agent_runtime_id.clone();
        // Pin an endpoint to version 1 before any update.
        let (_, endpoint_v1) = create_endpoint(
            &state,
            "us-east-1",
            &runtime_id,
            &json!({"name": "pinned_v1", "agentRuntimeVersion": "1"}),
        )
        .unwrap();
        assert_eq!(endpoint_v1["targetVersion"], "1");

        for version in [2, 3, 4] {
            let (status, body) = update_runtime(
                &state,
                "us-east-1",
                &runtime_id,
                &runtime_request("agent", &format!("v{version}")),
            )
            .unwrap();
            assert_eq!(status, 202);
            assert_eq!(body["agentRuntimeVersion"], version.to_string());
        }
        // Pin endpoints to versions 2 and 3 as they are published.
        for version in [2, 3] {
            let (_, endpoint) = create_endpoint(
                &state,
                "us-east-1",
                &runtime_id,
                &json!({"name": format!("pinned_v{version}"), "agentRuntimeVersion": version.to_string()}),
            )
            .unwrap();
            assert_eq!(endpoint["targetVersion"], version.to_string());
        }

        let (_, list) = list_runtime_versions(&state, "us-east-1", &runtime_id, None, None).unwrap();
        let versions: Vec<String> = list["agentRuntimes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["agentRuntimeVersion"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(versions, vec!["1", "2", "3", "4"]);
        let descriptions: Vec<String> = list["agentRuntimes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["description"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(descriptions, vec!["v1", "v2", "v3", "v4"]);

        // Every pinned endpoint still targets the version it was created with.
        for version in 1..=3 {
            let (_, endpoint) = get_endpoint(
                &state,
                "us-east-1",
                &runtime_id,
                &format!("pinned_v{version}"),
            )
            .unwrap();
            assert_eq!(endpoint["targetVersion"], version.to_string());
            assert_eq!(endpoint["liveVersion"], version.to_string());
            assert_eq!(endpoint["status"], "READY");
        }

        // Earlier versions still answer their original snapshot.
        let (_, old) = get_runtime(&state, "us-east-1", &runtime_id, Some("1")).unwrap();
        assert_eq!(old["agentRuntimeVersion"], "1");
        assert_eq!(old["description"], "v1");
        let (_, latest) = get_runtime(&state, "us-east-1", &runtime_id, None).unwrap();
        assert_eq!(latest["agentRuntimeVersion"], "4");
        assert_eq!(latest["description"], "v4");

        // A runtime always has its DEFAULT endpoint.
        let (_, defaults) = list_endpoints(&state, "us-east-1", &runtime_id, None, None).unwrap();
        assert!(defaults["runtimeEndpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|endpoint| endpoint["endpointName"] == "DEFAULT"));
    }

    #[test]
    fn runtime_validation_matches_floci() {
        let state = fresh();
        let mut request = runtime_request("agent", "desc");
        request.as_object_mut().unwrap().remove("roleArn");
        let error = create_runtime(&state, "us-east-1", &request).unwrap_err();
        assert_eq!(error_code(&error), ("ValidationException", 400));
        assert_eq!(error_message(error), "roleArn is required");

        let mut request = runtime_request("agent", "desc");
        request.as_object_mut().unwrap().remove("agentRuntimeArtifact");
        assert_eq!(
            error_message(create_runtime(&state, "us-east-1", &request).unwrap_err()),
            "agentRuntimeArtifact is required"
        );

        let mut request = runtime_request("a", "desc");
        request["networkConfiguration"] = json!({"networkMode": "LOCAL"});
        assert_eq!(
            error_message(create_runtime(&state, "us-east-1", &request).unwrap_err()),
            "1 validation error detected: Value 'LOCAL' at 'networkConfiguration.networkMode' failed to satisfy constraint: Member must satisfy enum value set: [PUBLIC, VPC]"
        );

        let mut request = runtime_request("agent", "desc");
        request["protocolConfiguration"] = json!({"serverProtocol": "GRPC"});
        assert_eq!(
            error_message(create_runtime(&state, "us-east-1", &request).unwrap_err()),
            "1 validation error detected: Value 'GRPC' at 'protocolConfiguration.serverProtocol' failed to satisfy constraint: Member must satisfy enum value set: [MCP, HTTP, A2A, AGUI]"
        );

        let request = runtime_request("1bad", "desc");
        assert_eq!(
            error_message(create_runtime(&state, "us-east-1", &request).unwrap_err()),
            "agentRuntimeName must match [a-zA-Z][a-zA-Z0-9_]{0,47}"
        );

        let request = runtime_request("agent", "desc");
        let (_, body) = create_runtime(&state, "us-east-1", &request).unwrap();
        let id = body["agentRuntimeId"].as_str().unwrap().to_owned();
        let error = get_runtime(&state, "us-east-1", "missing", None).unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(error_message(error), "AgentCore runtime not found: missing");
        let error = get_runtime(&state, "us-east-1", &id, Some("9")).unwrap_err();
        assert_eq!(
            error_message(error),
            "AgentCore runtime version not found: 9"
        );
    }

    #[test]
    fn endpoint_lifecycle_and_delete_token() {
        let state = fresh();
        let runtime = create_runtime_for_test(&state, "agent");
        let id = runtime.agent_runtime_id.clone();

        let (status, created) = create_endpoint(
            &state,
            "us-east-1",
            &id,
            &json!({"name": "live", "description": "first", "clientToken": "token-1"}),
        )
        .unwrap();
        assert_eq!(status, 202);
        assert_eq!(created["endpointName"], "live");
        assert_eq!(created["targetVersion"], "1");
        assert_eq!(created["status"], "READY");
        assert!(created.get("id").is_none());

        // Same client token returns the same endpoint and does not conflict.
        let (_, replay) = create_endpoint(
            &state,
            "us-east-1",
            &id,
            &json!({"name": "live", "clientToken": "token-1"}),
        )
        .unwrap();
        assert_eq!(replay["endpointName"], "live");

        let error = create_endpoint(
            &state,
            "us-east-1",
            &id,
            &json!({"name": "live", "clientToken": "token-2"}),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 409));
        assert_eq!(
            error_message(error),
            "AgentCore runtime endpoint already exists: live"
        );

        let error = create_endpoint(
            &state,
            "us-east-1",
            &id,
            &json!({"name": "9bad"}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "endpoint name must match [a-zA-Z][a-zA-Z0-9_]{0,47}"
        );

        let error = create_endpoint(
            &state,
            "us-east-1",
            &id,
            &json!({"name": "other", "agentRuntimeVersion": "5"}),
        )
        .unwrap_err();
        assert_eq!(error_message(error), "AgentCore runtime has no version 5");

        let (status, updated) = update_endpoint(
            &state,
            "us-east-1",
            &id,
            "live",
            &json!({"description": "second"}),
        )
        .unwrap();
        assert_eq!(status, 202);
        assert_eq!(updated["description"], "second");
        assert_eq!(updated["liveVersion"], "1");

        let (status, deleted) = delete_endpoint(
            &state,
            "us-east-1",
            &id,
            "live",
            Some("delete-token"),
        )
        .unwrap();
        assert_eq!(status, 202);
        assert_eq!(deleted["status"], "DELETING");

        let (_, remaining) = list_endpoints(&state, "us-east-1", &id, None, None).unwrap();
        let names: Vec<&str> = remaining["runtimeEndpoints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|endpoint| endpoint["endpointName"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["DEFAULT"]);

        let error = get_endpoint(&state, "us-east-1", &id, "live").unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(
            error_message(error),
            "AgentCore runtime endpoint not found: live"
        );

        // Replayed delete with the same token answers DELETING instead of 404.
        let (status, replay) = delete_endpoint(
            &state,
            "us-east-1",
            &id,
            "live",
            Some("delete-token"),
        )
        .unwrap();
        assert_eq!(status, 202);
        assert_eq!(replay["status"], "DELETING");
    }

    #[test]
    fn gateway_validation_and_lifecycle() {
        let state = fresh();
        let error = create_gateway(&state, "us-east-1", &json!({"name": "gw", "roleArn": "arn"})).unwrap_err();
        assert_eq!(error_code(&error), ("ValidationException", 400));
        assert_eq!(error_message(error), "authorizerType is required");

        assert_eq!(
            error_message(create_gateway(&state, "us-east-1", &json!({"authorizerType": "AWS_IAM", "roleArn": "arn"})).unwrap_err()),
            "name is required"
        );
        assert_eq!(
            error_message(create_gateway(&state, "us-east-1", &json!({"name": "gw", "authorizerType": "AWS_IAM"})).unwrap_err()),
            "roleArn is required"
        );

        let mut request = json!({
            "name": "Orders Gateway",
            "authorizerType": "AWS_IAM",
            "roleArn": "arn:aws:iam::000000000000:role/agentcore",
            "description": "first",
            "tags": {"env": "dev"}
        });
        let (status, created) = create_gateway(&state, "us-east-1", &request).unwrap();
        assert_eq!(status, 202);
        assert_eq!(created["status"], "READY");
        assert_eq!(created["statusReasons"], json!([]));
        assert!(created["gatewayUrl"].as_str().unwrap().starts_with("https://ordersgateway-"));
        let gateway_id = created["gatewayId"].as_str().unwrap().to_owned();

        let (_, fetched) = get_gateway_or_404(&state, "us-east-1", &gateway_id)
            .map(|gateway| (200, gateway_node(&gateway, "us-east-1", true)))
            .unwrap();
        assert_eq!(fetched["name"], "Orders Gateway");
        assert_eq!(fetched["protocolType"], "MCP");
        assert_eq!(fetched["description"], "first");

        request["description"] = json!("second");
        let (status, updated) = update_gateway(&state, "us-east-1", &gateway_id, &request).unwrap();
        assert_eq!(status, 202);
        assert_eq!(updated["status"], "READY");
        assert!(updated.get("name").is_none());

        let (_, list) = list_gateways(&state, "us-east-1", None, None).unwrap();
        assert_eq!(list["items"].as_array().unwrap().len(), 1);
        assert_eq!(list["items"][0]["name"], "Orders Gateway");

        let (status, deleted) = delete_gateway(&state, "us-east-1", &gateway_id).unwrap();
        assert_eq!(status, 202);
        assert_eq!(deleted["status"], "DELETING");
        let error = get_gateway_or_404(&state, "us-east-1", &gateway_id).unwrap_err();
        assert_eq!(error_message(error), format!("Gateway not found: {gateway_id}"));
    }

    #[test]
    fn targets_and_rules_lifecycle() {
        let state = fresh();
        let (_, gateway) = create_gateway(
            &state,
            "us-east-1",
            &json!({"name": "gw", "authorizerType": "AWS_IAM", "roleArn": "arn"}),
        )
        .unwrap();
        let gateway_id = gateway["gatewayId"].as_str().unwrap().to_owned();

        let error = create_target(&state, "us-east-1", &gateway_id, &json!({"name": "t"})).unwrap_err();
        assert_eq!(error_message(error), "targetConfiguration is required");

        let (status, target) = create_target(
            &state,
            "us-east-1",
            &gateway_id,
            &json!({"name": "orders", "targetConfiguration": {"mcp": {"lambda": {"lambdaArn": "arn:aws:lambda:us-east-1:000000000000:function:f"}}}}),
        )
        .unwrap();
        assert_eq!(status, 202);
        assert_eq!(target["status"], "READY");
        assert_eq!(target["protocolType"], "MCP");
        let target_id = target["targetId"].as_str().unwrap().to_owned();

        let (status, updated) = update_target(
            &state,
            "us-east-1",
            &gateway_id,
            &target_id,
            &json!({"description": "updated"}),
        )
        .unwrap();
        assert_eq!(status, 202);
        assert_eq!(updated["description"], "updated");
        assert_eq!(updated["name"], "orders");

        let (_, targets) = list_targets(&state, "us-east-1", &gateway_id, None, None).unwrap();
        assert_eq!(targets["items"].as_array().unwrap().len(), 1);
        assert_eq!(targets["items"][0]["targetId"], target_id);

        let (status, deleted) = delete_target(&state, "us-east-1", &gateway_id, &target_id).unwrap();
        assert_eq!(status, 202);
        assert_eq!(deleted["status"], "DELETING");
        let (_, targets) = list_targets(&state, "us-east-1", &gateway_id, None, None).unwrap();
        assert!(targets["items"].as_array().unwrap().is_empty());

        let rule_request = json!({
            "priority": 10,
            "description": "route orders",
            "actions": [{"routeToTarget": {"staticRoute": {"targetName": "orders-target"}}}],
            "conditions": [{"matchPaths": {"anyOf": ["/orders/*"]}}]
        });
        let (status, rule) = create_rule(&state, "us-east-1", &gateway_id, &rule_request).unwrap();
        assert_eq!(status, 202);
        assert_eq!(rule["status"], "ACTIVE");
        assert!(rule.get("updatedAt").is_none());
        let rule_id = rule["ruleId"].as_str().unwrap().to_owned();

        let (_, fetched) = get_rule(&state, "us-east-1", &gateway_id, &rule_id).unwrap();
        assert_eq!(fetched["priority"], 10);
        assert_eq!(fetched["description"], "route orders");

        let (status, updated) = update_rule(
            &state,
            "us-east-1",
            &gateway_id,
            &rule_id,
            &json!({"priority": 20, "description": "new"}),
        )
        .unwrap();
        assert_eq!(status, 202);
        assert_eq!(updated["priority"], 20);
        assert_eq!(updated["description"], "new");

        let (_, listed) = list_rules(&state, "us-east-1", &gateway_id, None, None).unwrap();
        assert_eq!(listed["gatewayRules"].as_array().unwrap().len(), 1);

        let (status, deleted) = delete_rule(&state, "us-east-1", &gateway_id, &rule_id).unwrap();
        assert_eq!(status, 202);
        assert_eq!(deleted["status"], "DELETING");
        let (_, listed) = list_rules(&state, "us-east-1", &gateway_id, None, None).unwrap();
        assert!(listed["gatewayRules"].as_array().unwrap().is_empty());

        // Rule validation messages.
        assert_eq!(
            error_message(create_rule(&state, "us-east-1", &gateway_id, &json!({"actions": [], "priority": 1})).unwrap_err()),
            "actions must contain between 1 and 2 items"
        );
        assert_eq!(
            error_message(create_rule(&state, "us-east-1", &gateway_id, &json!({"actions": [{"routeToTarget": {"staticRoute": {"targetName": "ok"}}}], "priority": 0})).unwrap_err()),
            "priority must be between 1 and 1000000"
        );
        let error = get_rule(&state, "us-east-1", &gateway_id, "not-a-uuid").unwrap_err();
        assert_eq!(
            error_message(error),
            "ruleId does not satisfy the required UUID pattern"
        );
    }

    #[test]
    fn pagination_uses_base64url_cursor_tokens() {
        let state = fresh();
        for name in ["alpha", "beta", "gamma"] {
            create_runtime(&state, "us-east-1", &runtime_request(name, "d")).unwrap();
        }
        let (_, first) = list_runtimes(&state, "us-east-1", Some(2), None).unwrap();
        assert_eq!(first["agentRuntimes"].as_array().unwrap().len(), 2);
        let token = first["nextToken"].as_str().unwrap().to_owned();
        let (_, second) = list_runtimes(&state, "us-east-1", Some(2), Some(&token)).unwrap();
        assert_eq!(second["agentRuntimes"].as_array().unwrap().len(), 1);
        assert!(second.get("nextToken").is_none());

        let error = list_runtimes(&state, "us-east-1", Some(0), None).unwrap_err();
        assert_eq!(error_message(error), "maxResults must be between 1 and 100");
        let error = list_runtimes(&state, "us-east-1", None, Some("!!!")).unwrap_err();
        assert_eq!(error_message(error), "Invalid nextToken.");
    }

    #[test]
    fn tags_round_trip_and_foreign_arns_are_not_found() {
        let state = fresh();
        let runtime = create_runtime_for_test(&state, "agent");
        let runtime_id = runtime.agent_runtime_id.clone();
        let runtime_arn_value = runtime_arn(&runtime, "us-east-1");
        let (_, endpoint) = create_endpoint(
            &state,
            "us-east-1",
            &runtime_id,
            &json!({"name": "live", "tags": {"team": "core"}}),
        )
        .unwrap();
        let endpoint_arn_value = endpoint["agentRuntimeEndpointArn"].as_str().unwrap().to_owned();
        let (_, gateway) = create_gateway(
            &state,
            "us-east-1",
            &json!({"name": "gw", "authorizerType": "AWS_IAM", "roleArn": "arn"}),
        )
        .unwrap();
        let gateway_id = gateway["gatewayId"].as_str().unwrap().to_owned();
        let gateway_arn_value = format!(
            "arn:aws:bedrock-agentcore:us-east-1:000000000000:gateway/{gateway_id}"
        );

        let response = tag_resource(
            &state,
            "us-east-1",
            &runtime_arn_value,
            br#"{"tags":{"env":"dev","owner":"me"}}"#,
        )
        .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let (_, listed) = list_tags(&state, "us-east-1", &runtime_arn_value).unwrap();
        assert_eq!(listed["tags"]["env"], "dev");
        assert_eq!(listed["tags"]["owner"], "me");

        let response = tag_resource(
            &state,
            "us-east-1",
            &endpoint_arn_value,
            br#"{"tags":{"env":"endpoint"}}"#,
        )
        .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let (_, listed) = list_tags(&state, "us-east-1", &endpoint_arn_value).unwrap();
        assert_eq!(listed["tags"]["team"], "core");
        assert_eq!(listed["tags"]["env"], "endpoint");

        let response = untag_resource(
            &state,
            "us-east-1",
            &runtime_arn_value,
            &["env".to_owned()],
        )
        .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let (_, listed) = list_tags(&state, "us-east-1", &runtime_arn_value).unwrap();
        assert!(listed["tags"].get("env").is_none());
        assert_eq!(listed["tags"]["owner"], "me");

        let response = tag_resource(
            &state,
            "us-east-1",
            &gateway_arn_value,
            br#"{"tags":{"env":"gw"}}"#,
        )
        .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let (_, listed) = list_tags(&state, "us-east-1", &gateway_arn_value).unwrap();
        assert_eq!(listed["tags"]["env"], "gw");

        // A foreign account ARN is 404 and never says whether it exists.
        let foreign = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/missing";
        let error = list_tags(&state, "us-east-1", foreign).unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(
            error_message(error),
            format!("AgentCore resource not found: {foreign}")
        );
        let response = tag_resource(
            &state,
            "us-east-1",
            foreign,
            br#"{"tags":{"env":"dev"}}"#,
        );
        let error = response.err().unwrap();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(
            error_message(error),
            format!("AgentCore resource not found: {foreign}")
        );

        // Local ARN of a missing runtime: foreign check passes, lookup 404s.
        let missing = "arn:aws:bedrock-agentcore:us-east-1:000000000000:runtime/unknown";
        let error = list_tags(&state, "us-east-1", missing).unwrap_err();
        assert_eq!(
            error_message(error),
            format!("AgentCore resource not found: {missing}")
        );
    }

    #[test]
    fn tag_request_validation_matches_the_strict_dispatcher() {
        let state = fresh();
        let runtime = create_runtime_for_test(&state, "agent");
        let arn = runtime_arn(&runtime, "us-east-1");

        let error = tag_resource(&state, "us-east-1", &arn, b"{}").err().unwrap();
        assert_eq!(
            error_message(error),
            "1 validation error detected: Value null at 'tags' failed to satisfy constraint: Member must not be null"
        );
        let error = tag_resource(&state, "us-east-1", &arn, b"{\"tags\":{\"k\":1}}").err().unwrap();
        assert_eq!(
            error_message(error),
            "1 validation error detected: Tag values at 'tags' must be strings"
        );
        let bad_key = format!("{{\"tags\":{{\"{}\":\"v\"}}}}", "k".repeat(129));
        let error = tag_resource(&state, "us-east-1", &arn, bad_key.as_bytes()).err().unwrap();
        assert!(error_message(error).starts_with("1 validation error detected: Value at 'tags' failed to satisfy constraint: Map keys must satisfy constraint:"));
        let error = tag_resource(&state, "us-east-1", &arn, b"{\"tags\":{\"k\":\"bad value!\"}}").err().unwrap();
        assert!(error_message(error).starts_with("1 validation error detected: Value at 'tags' failed to satisfy constraint: Map value must satisfy constraint:"));

        let error = tag_resource(
            &state,
            "us-east-1",
            "arn:aws:bedrock-agentcore:us-east-1:000000000000:configuration-bundle/x",
            b"{\"tags\":{\"k\":\"v\"}}",
        )
        .err()
        .unwrap();
        assert_eq!(
            error_message(error),
            "Tagging is not supported for this AgentCore resource: arn:aws:bedrock-agentcore:us-east-1:000000000000:configuration-bundle/x"
        );
    }
}
