//! Bedrock AgentCore data plane: InvokeAgentRuntime, InvokeHarness and memory events.
//!
//! No agent or model runs: the runtime answers a canned JSON body, harness invocation streams a
//! fixed event sequence that echoes the caller's last user message, and events are kept in the
//! local event table.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{json, Map, Value};

use super::bedrock_agentcore::{
    can_convert_to_int, finish, finish_response, not_found, parse_body, request_region,
    scalar_text, service_error, text_field, validation, BedrockAgentCoreState,
};
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::event_stream;
use crate::protocol::rest_json;

const CANNED_INVOKE_RESPONSE: &str = "{\"output\":\"yes\"}";
const SESSION_HEADER: &str = "x-amzn-bedrock-agentcore-runtime-session-id";
const DEFAULT_MAX_RESULTS: i32 = 20;
const MAX_RESULTS_LIMIT: i32 = 100;
const MAX_PAYLOAD_ITEMS: usize = 100;
const HARNESS_ECHO_PREFIX: &str = "You said: ";
const HARNESS_EMPTY_REPLY: &str = "No user message was supplied.";
const HARNESS_CHUNK_SIZE: usize = 24;

pub struct BedrockAgentCoreDataState {
    pub(crate) control: Arc<BedrockAgentCoreState>,
    pub(crate) events: PersistedDashMap<Value>,
}

impl BedrockAgentCoreDataState {
    pub fn new(db: &Option<Arc<SqliteStore>>, control: Arc<BedrockAgentCoreState>) -> Self {
        Self {
            control,
            events: PersistedDashMap::new("bedrock_agentcore_events", db),
        }
    }
}

type App = State<Arc<BedrockAgentCoreDataState>>;
type OpResult = Result<(u16, Value), LawsError>;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<BedrockAgentCoreDataState>) -> axum::Router {
    axum::Router::new()
        .route("/runtimes/{runtime_id}/invocations", post(invoke_runtime_h))
        .route("/runtimes/{runtime_id}/invocations/", post(invoke_runtime_h))
        .route("/memories/{memory_id}/events", post(create_event_h))
        .route("/memories/{memory_id}/events/", post(create_event_h))
        .route(
            "/memories/{memory_id}/actor/{actor_id}/sessions/{session_id}",
            post(list_events_h),
        )
        .route(
            "/memories/{memory_id}/actor/{actor_id}/sessions/{session_id}/",
            post(list_events_h),
        )
        .route(
            "/memories/{memory_id}/actor/{actor_id}/sessions/{session_id}/events/{event_id}",
            axum::routing::get(get_event_h).delete(delete_event_h),
        )
        .route(
            "/memories/{memory_id}/actor/{actor_id}/sessions/{session_id}/events/{event_id}/",
            axum::routing::get(get_event_h).delete(delete_event_h),
        )
        // Existing control routes already own GET/PATCH/DELETE on /harnesses/{id};
        // POST on that path is only InvokeHarness at the literal id "invoke".
        .route("/harnesses/{harness_id}", post(invoke_harness_h))
        .route("/harnesses/{harness_id}/", post(invoke_harness_h))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Raw invocation ARN normalization
// ---------------------------------------------------------------------------

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Rewrites `/runtimes/{raw ARN with slashes}/invocations` so the ARN is one path segment.
pub fn normalize_invoke_path(path: &str) -> Option<String> {
    let suffix = "/invocations";
    if !path.ends_with(suffix) {
        return None;
    }
    let marker = "/runtimes/";
    let start = path.find(marker)?;
    let remainder = &path[start + marker.len()..path.len() - suffix.len()];
    if !remainder.starts_with("arn:") {
        return None;
    }
    let prefix = &path[..start];
    Some(format!(
        "{prefix}/runtimes/{}/invocations",
        percent_encode_component(remainder)
    ))
}

/// Middleware feeding raw ARNs to the single-segment invoke route.
pub async fn rewrite_raw_invoke(
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = request.uri().path().to_owned();
    if let Some(normalized) = normalize_invoke_path(&path) {
        let query = request
            .uri()
            .query()
            .map(|query| format!("?{query}"))
            .unwrap_or_default();
        let mut parts = request.uri().clone().into_parts();
        if let Ok(path_and_query) = format!("{normalized}{query}").parse() {
            parts.path_and_query = Some(path_and_query);
            if let Ok(uri) = Uri::from_parts(parts) {
                *request.uri_mut() = uri;
            }
        }
    }
    next.run(request).await
}

// ---------------------------------------------------------------------------
// InvokeAgentRuntime
// ---------------------------------------------------------------------------

fn invoke_runtime_core(session_id: Option<&str>) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(session_id) = session_id {
        builder = builder.header(SESSION_HEADER, session_id);
    }
    builder
        .body(Body::from(CANNED_INVOKE_RESPONSE))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn invoke_runtime_h(
    Path(_runtime_arn): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session_id = headers
        .get(SESSION_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    invoke_runtime_core(session_id.as_deref())
}

// ---------------------------------------------------------------------------
// Memory events
// ---------------------------------------------------------------------------

fn memory_id_ok(memory_id: &str) -> bool {
    let chars: Vec<char> = memory_id.chars().collect();
    if chars.len() < 12 {
        return false;
    }
    let boundary = chars.len() - 11;
    chars[boundary] == '-'
        && chars[boundary + 1..]
            .iter()
            .all(|character| character.is_ascii_alphanumeric())
        && boundary >= 1
}

fn require_memory(
    state: &BedrockAgentCoreDataState,
    region: &str,
    memory_id: &str,
) -> Result<(), LawsError> {
    if !memory_id_ok(memory_id) {
        return Err(validation(
            "Invalid memoryId: not a valid memory ID or ARN",
        ));
    }
    let key = format!("memory:{region}:{memory_id}");
    if !state.control.memories.contains_key(&key) {
        return Err(not_found(format!("Memory not found: {memory_id}")));
    }
    Ok(())
}

fn event_key_prefix(memory_id: &str, actor_id: &str, session_id: &str) -> String {
    format!("{memory_id}::{actor_id}::{session_id}::")
}

fn event_key(memory_id: &str, actor_id: &str, session_id: &str, event_id: &str) -> String {
    format!("{}{event_id}", event_key_prefix(memory_id, actor_id, session_id))
}

fn next_event_id(event_timestamp_seconds: f64) -> String {
    let millis = (event_timestamp_seconds * 1000.0).round() as i64;
    let uuid = uuid::Uuid::new_v4();
    let suffix: String = uuid.as_bytes()[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{millis:019}#{suffix}")
}

fn create_event_core(
    state: &BedrockAgentCoreDataState,
    region: &str,
    memory_id: &str,
    request: &Value,
) -> OpResult {
    require_memory(state, region, memory_id)?;
    let Some(actor_id) = text_field(request, "actorId").filter(|value| !value.trim().is_empty())
    else {
        return Err(validation("actorId is required"));
    };
    let timestamp = match request.get("eventTimestamp").filter(|value| !value.is_null()) {
        Some(value) => value
            .as_f64()
            .or_else(|| value.as_str().and_then(|text| text.parse::<f64>().ok())),
        None => None,
    };
    let Some(timestamp) = timestamp else {
        return Err(validation("eventTimestamp is required"));
    };
    let payload: Vec<Value> = match request.get("payload") {
        Some(Value::Array(items)) => items.clone(),
        Some(Value::Null) | None => return Err(validation("payload is required")),
        Some(_) => return Err(validation("payload must be a list")),
    };
    if payload.len() > MAX_PAYLOAD_ITEMS {
        return Err(validation(format!(
            "payload must have at most {MAX_PAYLOAD_ITEMS} items"
        )));
    }
    let session_id = text_field(request, "sessionId")
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let event_id = next_event_id(timestamp);
    let branch = request
        .get("branch")
        .filter(|value| !value.is_null())
        .cloned()
        .unwrap_or_else(|| json!({"name": "main"}));
    let event = json!({
        "memoryId": memory_id,
        "actorId": actor_id,
        "sessionId": session_id,
        "eventId": event_id,
        "eventTimestamp": timestamp,
        "payload": payload,
        "branch": branch
    });
    let key = event_key(memory_id, &actor_id, &session_id, &event_id);
    state.events.insert(key, event.clone());
    Ok((201, json!({"event": event})))
}

fn parse_event_max_results(request: &Value) -> Result<i32, LawsError> {
    let Some(value) = request.get("maxResults").filter(|value| !value.is_null()) else {
        return Ok(DEFAULT_MAX_RESULTS);
    };
    let number = can_convert_to_int(value)
        .or_else(|| value.as_str().and_then(|text| text.parse::<i32>().ok()));
    let Some(number) = number else {
        return Err(validation("maxResults must be an integer"));
    };
    if number < 1 {
        return Err(validation(format!(
            "1 validation error detected: Value '{number}' at 'maxResults' failed to satisfy constraint: Member must have value greater than or equal to 1"
        )));
    }
    if number > MAX_RESULTS_LIMIT {
        return Err(validation(format!(
            "1 validation error detected: Value '{number}' at 'maxResults' failed to satisfy constraint: Member must have value less than or equal to {MAX_RESULTS_LIMIT}"
        )));
    }
    Ok(number)
}

fn list_events_core(
    state: &BedrockAgentCoreDataState,
    region: &str,
    memory_id: &str,
    actor_id: &str,
    session_id: &str,
    request: &Value,
) -> OpResult {
    require_memory(state, region, memory_id)?;
    let limit = parse_event_max_results(request)?;
    let include_payloads = request
        .get("includePayloads")
        .filter(|value| !value.is_null())
        .and_then(|value| match value {
            Value::Bool(flag) => Some(*flag),
            Value::String(text) => match text.to_ascii_lowercase().as_str() {
                "false" => Some(false),
                "true" => Some(true),
                _ => None,
            },
            _ => None,
        });
    let next_token = text_field(request, "nextToken").filter(|value| !value.trim().is_empty());

    let prefix = event_key_prefix(memory_id, actor_id, session_id);
    let mut events: Vec<Value> = state
        .events
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect();
    events.sort_by(|left, right| {
        let left_id = left.get("eventId").map(scalar_text).unwrap_or_default();
        let right_id = right.get("eventId").map(scalar_text).unwrap_or_default();
        right_id.cmp(&left_id)
    });
    if let Some(token) = next_token.as_deref() {
        let Some(resume_at) = events
            .iter()
            .position(|event| event.get("eventId").map(scalar_text).as_deref() == Some(token))
        else {
            return Err(validation("nextToken is not valid"));
        };
        events = events[resume_at + 1..].to_vec();
    }
    let more = events.len() > limit as usize;
    let mut page: Vec<Value> = if more {
        events[..limit as usize].to_vec()
    } else {
        events
    };
    let token = if more && !page.is_empty() {
        page.last()
            .and_then(|event| event.get("eventId"))
            .map(scalar_text)
    } else {
        None
    };
    if include_payloads == Some(false) {
        page = page
            .into_iter()
            .map(|event| {
                let mut copy = event;
                if let Some(map) = copy.as_object_mut() {
                    map.remove("payload");
                }
                copy
            })
            .collect();
    }
    let mut body = Map::new();
    body.insert("events".into(), Value::Array(page));
    if let Some(token) = token {
        body.insert("nextToken".into(), json!(token));
    }
    Ok((200, Value::Object(body)))
}

fn get_event_core(
    state: &BedrockAgentCoreDataState,
    region: &str,
    memory_id: &str,
    actor_id: &str,
    session_id: &str,
    event_id: &str,
) -> OpResult {
    require_memory(state, region, memory_id)?;
    let key = event_key(memory_id, actor_id, session_id, event_id);
    let Some(event) = state.events.get(&key).map(|entry| entry.value().clone()) else {
        return Err(not_found(format!("Unable to find event with id {event_id}")));
    };
    Ok((200, json!({"event": event})))
}

fn delete_event_core(
    state: &BedrockAgentCoreDataState,
    region: &str,
    memory_id: &str,
    actor_id: &str,
    session_id: &str,
    event_id: &str,
) -> OpResult {
    require_memory(state, region, memory_id)?;
    let key = event_key(memory_id, actor_id, session_id, event_id);
    if !state.events.contains_key(&key) {
        return Err(not_found(format!("Unable to find event with id {event_id}")));
    }
    state.events.remove(&key);
    Ok((200, json!({"eventId": event_id})))
}

// ---------------------------------------------------------------------------
// InvokeHarness
// ---------------------------------------------------------------------------

fn harness_arn_ok(arn: &str) -> bool {
    let mut parts = arn.splitn(6, ':');
    if parts.next() != Some("arn") {
        return false;
    }
    let Some(partition) = parts.next() else {
        return false;
    };
    if partition.contains(':') {
        return false;
    }
    if parts.next() != Some("bedrock-agentcore") {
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
    let Some(rest) = resource.strip_prefix("harness/") else {
        return false;
    };
    if rest.len() < 12 {
        return false;
    }
    let split_at = rest.len() - 11;
    let (prefix, suffix) = rest.split_at(split_at);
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
    (1..=40).contains(&length)
        && chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn runtime_session_id_ok(session_id: &str) -> bool {
    let bytes = session_id.as_bytes();
    (33..=100).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn harness_last_user_text(messages: &[Value]) -> String {
    for message in messages.iter().rev() {
        let role = message
            .get("role")
            .filter(|value| !value.is_null())
            .map(scalar_text)
            .unwrap_or_default();
        if !role.eq_ignore_ascii_case("user") {
            continue;
        }
        let mut text = String::new();
        let blocks: Vec<&Value> = match message.get("content") {
            Some(Value::Array(items)) => items.iter().collect(),
            Some(Value::Object(map)) => map.values().collect(),
            _ => Vec::new(),
        };
        for block in blocks {
            let Some(block_text) = block
                .get("text")
                .filter(|value| !value.is_null())
                .map(scalar_text)
            else {
                continue;
            };
            if !block_text.is_empty() {
                text.push_str(&block_text);
            }
        }
        return text;
    }
    String::new()
}

fn harness_reply(messages: &[Value]) -> String {
    let last = harness_last_user_text(messages);
    if last.trim().is_empty() {
        HARNESS_EMPTY_REPLY.to_owned()
    } else {
        format!("{HARNESS_ECHO_PREFIX}{last}")
    }
}

fn event_frame(event_type: &str, payload: &Value) -> Vec<u8> {
    let payload = serde_json::to_vec(payload).unwrap_or_default();
    event_stream::encode(
        &[
            (":message-type", "event"),
            (":event-type", event_type),
            (":content-type", "application/json"),
        ],
        &payload,
    )
}

pub(crate) fn harness_invoke_frames(reply: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&event_frame(
        "messageStart",
        &json!({"role": "assistant"}),
    ));
    out.extend_from_slice(&event_frame(
        "contentBlockStart",
        &json!({"contentBlockIndex": 0}),
    ));
    let chunks: Vec<String> = {
        let chars: Vec<char> = reply.chars().collect();
        let chunks: Vec<String> = chars
            .chunks(HARNESS_CHUNK_SIZE)
            .map(|chunk| chunk.iter().collect())
            .collect();
        if chunks.is_empty() {
            vec![String::new()]
        } else {
            chunks
        }
    };
    for chunk in chunks {
        out.extend_from_slice(&event_frame(
            "contentBlockDelta",
            &json!({"contentBlockIndex": 0, "delta": {"text": chunk}}),
        ));
    }
    out.extend_from_slice(&event_frame(
        "contentBlockStop",
        &json!({"contentBlockIndex": 0}),
    ));
    out.extend_from_slice(&event_frame(
        "messageStop",
        &json!({"stopReason": "end_turn"}),
    ));
    let output_tokens = std::cmp::max(1, (reply.chars().count() / 4) as i64);
    out.extend_from_slice(&event_frame(
        "metadata",
        &json!({
            "usage": {
                "inputTokens": output_tokens,
                "outputTokens": output_tokens,
                "totalTokens": output_tokens * 2
            },
            "metrics": {"latencyMs": 1}
        }),
    ));
    out
}

fn harness_invoke_core(
    harness_arn: Option<&str>,
    runtime_session_id: Option<&str>,
    raw_body: &[u8],
) -> Result<Response, LawsError> {
    let request: Value = if raw_body.iter().all(|byte| byte.is_ascii_whitespace()) {
        Value::Object(Map::new())
    } else {
        match serde_json::from_slice::<Value>(raw_body) {
            Ok(value) if value.is_object() => value,
            Ok(_) => Value::Object(Map::new()),
            Err(_) => {
                return Err(validation("Request body is not valid JSON"));
            }
        }
    };
    match harness_arn {
        Some(arn) if !arn.trim().is_empty() => {
            if !harness_arn_ok(arn) {
                return Err(validation("Invalid harness ARN format."));
            }
        }
        _ => return Err(validation("harnessArn is required")),
    }
    let Some(session_id) = runtime_session_id.filter(|value| !value.trim().is_empty()) else {
        return Err(validation("runtimeSessionId is required"));
    };
    if !runtime_session_id_ok(session_id) {
        return Err(validation(
            "runtimeSessionId must be 33 to 100 characters and match [a-zA-Z0-9][a-zA-Z0-9-_]*",
        ));
    }
    let Some(messages) = request.get("messages").and_then(Value::as_array) else {
        return Err(validation("messages is required"));
    };
    let reply = harness_reply(messages);
    let frames = harness_invoke_frames(&reply);
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/vnd.amazon.eventstream")
        .header(SESSION_HEADER, session_id);
    let _ = &mut builder;
    Ok(builder
        .body(Body::from(frames))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn create_event_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(memory_id): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    let request = match parse_body(&body) {
        Ok(request) => request,
        Err(error) => return finish_response(Err(error)),
    };
    finish(create_event_core(&state, &region, &memory_id, &request))
}

async fn list_events_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((memory_id, actor_id, session_id)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    let request = match parse_body(&body) {
        Ok(request) => request,
        Err(error) => return finish_response(Err(error)),
    };
    finish(list_events_core(
        &state,
        &region,
        &memory_id,
        &actor_id,
        &session_id,
        &request,
    ))
}

async fn get_event_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((memory_id, actor_id, session_id, event_id)): Path<(String, String, String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_event_core(
        &state,
        &region,
        &memory_id,
        &actor_id,
        &session_id,
        &event_id,
    ))
}

async fn delete_event_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((memory_id, actor_id, session_id, event_id)): Path<(String, String, String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_event_core(
        &state,
        &region,
        &memory_id,
        &actor_id,
        &session_id,
        &event_id,
    ))
}

async fn invoke_harness_h(
    State(_state): App,
    Path(harness_id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if harness_id != "invoke" {
        return rest_json::error_response(&service_error(
            "UnknownOperationException",
            404,
            format!("Operation POST /harnesses/{harness_id} is not supported."),
        ));
    }
    let harness_arn = params.get("harnessArn").map(String::as_str);
    let session_id = headers
        .get(SESSION_HEADER)
        .and_then(|value| value.to_str().ok());
    match harness_invoke_core(harness_arn, session_id, &body) {
        Ok(response) => response,
        Err(error) => rest_json::error_response(&error),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::event_stream::test_decoder;
    use axum::response::IntoResponse;

    fn fresh() -> BedrockAgentCoreDataState {
        BedrockAgentCoreDataState::new(&None, Arc::new(BedrockAgentCoreState::new(&None)))
    }

    fn add_memory(state: &BedrockAgentCoreDataState, region: &str, memory_id: &str) {
        state.control.memories.insert(
            format!("memory:{region}:{memory_id}"),
            json!({
                "memoryId": memory_id,
                "name": memory_id,
                "status": "ACTIVE",
                "eventExpiryDuration": 30,
                "createdAt": 1700000000,
                "updatedAt": 1700000000
            }),
        );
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

    fn event_request(actor: &str, session: &str, timestamp: f64, text: &str) -> Value {
        json!({
            "actorId": actor,
            "sessionId": session,
            "eventTimestamp": timestamp,
            "payload": [{"conversational": {"content": {"text": text}, "role": "USER"}}]
        })
    }

    #[test]
    fn events_are_isolated_by_memory_actor_and_session() {
        let state = fresh();
        let region = "us-east-1";
        let mem_one = "memoryone-aaaaaaaaaa";
        let mem_two = "memorytwo-bbbbbbbbbb";
        add_memory(&state, region, mem_one);
        add_memory(&state, region, mem_two);

        let mut ids: HashMap<(&str, &str, &str), Vec<String>> = HashMap::new();
        let cases = [
            (mem_one, "actor1", "session1", 1700000001.0, "one"),
            (mem_one, "actor1", "session2", 1700000002.0, "two"),
            (mem_one, "actor2", "session1", 1700000003.0, "three"),
            (mem_two, "actor1", "session1", 1700000004.0, "four"),
        ];
        for (memory, actor, session, timestamp, text) in cases {
            let (status, body) = create_event_core(
                &state,
                region,
                memory,
                &event_request(actor, session, timestamp, text),
            )
            .unwrap();
            assert_eq!(status, 201);
            let event_id = body["event"]["eventId"].as_str().unwrap().to_owned();
            ids.entry((memory, actor, session)).or_default().push(event_id);
        }

        for ((memory, actor, session), expected) in &ids {
            let (status, body) =
                list_events_core(&state, region, memory, actor, session, &json!({})).unwrap();
            assert_eq!(status, 200);
            let listed: Vec<String> = body["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|event| event["eventId"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(&listed, expected, "memory={memory} actor={actor} session={session}");
            for id in expected {
                assert!(listed.contains(id));
            }
        }

        // An event of mem_one/actor1/session1 cannot be read through another identity.
        let (_, created) = create_event_core(
            &state,
            region,
            mem_one,
            &event_request("actor1", "session1", 1700000005.0, "five"),
        )
        .unwrap();
        let event_id = created["event"]["eventId"].as_str().unwrap().to_owned();
        let error = get_event_core(&state, region, mem_one, "actor2", "session1", &event_id)
            .unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(
            error_message(error),
            format!("Unable to find event with id {event_id}")
        );
        let error = list_events_core(&state, region, mem_one, "actor1", "session2", &json!({}))
            .unwrap()
            .1["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["eventId"].as_str() == Some(event_id.as_str()));
        assert!(!error);
    }

    #[test]
    fn events_order_paging_and_payload_toggle() {
        let state = fresh();
        let region = "us-east-1";
        let memory_id = "ordered-cccccccccc";
        add_memory(&state, region, memory_id);
        let mut event_ids = Vec::new();
        for (index, timestamp) in [1700000000.5, 1700000001.5, 1700000002.5].iter().enumerate() {
            let (_, body) = create_event_core(
                &state,
                region,
                memory_id,
                &event_request("actor", "session", *timestamp, &format!("msg {index}")),
            )
            .unwrap();
            assert_eq!(body["event"]["branch"]["name"], "main");
            event_ids.push(body["event"]["eventId"].as_str().unwrap().to_owned());
        }
        assert!(event_ids.iter().all(|id| {
            id.len() == 28
                && id.as_bytes()[19] == b'#'
                && id[20..].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        }));

        let (_, first) = list_events_core(
            &state,
            region,
            memory_id,
            "actor",
            "session",
            &json!({"maxResults": 2}),
        )
        .unwrap();
        let first_ids: Vec<&str> = first["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["eventId"].as_str().unwrap())
            .collect();
        assert_eq!(first_ids, vec![event_ids[2].as_str(), event_ids[1].as_str()]);
        assert_eq!(first["nextToken"], event_ids[1]);

        let (_, second) = list_events_core(
            &state,
            region,
            memory_id,
            "actor",
            "session",
            &json!({"maxResults": 2, "nextToken": first["nextToken"]}),
        )
        .unwrap();
        let second_ids: Vec<&str> = second["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["eventId"].as_str().unwrap())
            .collect();
        assert_eq!(second_ids, vec![event_ids[0].as_str()]);
        assert!(second.get("nextToken").is_none());

        let error = list_events_core(
            &state,
            region,
            memory_id,
            "actor",
            "session",
            &json!({"nextToken": "nope"}),
        )
        .unwrap_err();
        assert_eq!(error_message(error), "nextToken is not valid");

        let (_, no_payload) = list_events_core(
            &state,
            region,
            memory_id,
            "actor",
            "session",
            &json!({"includePayloads": false}),
        )
        .unwrap();
        assert!(no_payload["events"][0].get("payload").is_none());
        assert_eq!(no_payload["events"].as_array().unwrap().len(), 3);

        let error = list_events_core(
            &state,
            region,
            memory_id,
            "actor",
            "session",
            &json!({"maxResults": 0}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "1 validation error detected: Value '0' at 'maxResults' failed to satisfy constraint: Member must have value greater than or equal to 1"
        );
        let error = list_events_core(
            &state,
            region,
            memory_id,
            "actor",
            "session",
            &json!({"maxResults": 101}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "1 validation error detected: Value '101' at 'maxResults' failed to satisfy constraint: Member must have value less than or equal to 100"
        );
    }

    #[test]
    fn event_validation_and_delete() {
        let state = fresh();
        let region = "us-east-1";
        let memory_id = "valid-1234567890";
        add_memory(&state, region, memory_id);

        let error = create_event_core(
            &state,
            region,
            "valid-123456789",
            &event_request("a", "s", 1700000000.0, "x"),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ValidationException", 400));
        assert_eq!(
            error_message(error),
            "Invalid memoryId: not a valid memory ID or ARN"
        );
        let error = create_event_core(
            &state,
            region,
            "missing-abcdefghij",
            &event_request("a", "s", 1700000000.0, "x"),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(error_message(error), "Memory not found: missing-abcdefghij");

        let error = create_event_core(&state, region, memory_id, &json!({"sessionId": "s"})).unwrap_err();
        assert_eq!(error_message(error), "actorId is required");
        let error = create_event_core(&state, region, memory_id, &json!({"actorId": "a"})).unwrap_err();
        assert_eq!(error_message(error), "eventTimestamp is required");
        let error = create_event_core(
            &state,
            region,
            memory_id,
            &json!({"actorId": "a", "eventTimestamp": 1700000000.0}),
        )
        .unwrap_err();
        assert_eq!(error_message(error), "payload is required");
        let payload_101: Vec<Value> = (0..101).map(|_| json!({})).collect();
        let error = create_event_core(
            &state,
            region,
            memory_id,
            &json!({"actorId": "a", "eventTimestamp": 1700000000.0, "payload": payload_101}),
        )
        .unwrap_err();
        assert_eq!(error_message(error), "payload must have at most 100 items");

        let (_, created) = create_event_core(
            &state,
            region,
            memory_id,
            &json!({"actorId": "a", "eventTimestamp": 1700000000.0, "payload": []}),
        )
        .unwrap();
        let event_id = created["event"]["eventId"].as_str().unwrap().to_owned();
        let session_id = created["event"]["sessionId"].as_str().unwrap().to_owned();
        assert_eq!(session_id.len(), 36);
        let (status, fetched) =
            get_event_core(&state, region, memory_id, "a", &session_id, &event_id).unwrap();
        assert_eq!(status, 200);
        assert_eq!(fetched["event"]["payload"], json!([]));
        let (status, deleted) =
            delete_event_core(&state, region, memory_id, "a", &session_id, &event_id).unwrap();
        assert_eq!(status, 200);
        assert_eq!(deleted["eventId"], event_id);
        let error = get_event_core(&state, region, memory_id, "a", &session_id, &event_id)
            .unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(
            error_message(error),
            format!("Unable to find event with id {event_id}")
        );
    }

    #[tokio::test]
    async fn invoke_returns_canned_body_and_echoes_session_header() {
        let response = invoke_runtime_core(Some("session-1234"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(SESSION_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some("session-1234")
        );
        let body = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], CANNED_INVOKE_RESPONSE.as_bytes());

        let response = invoke_runtime_core(None);
        assert!(response.headers().get(SESSION_HEADER).is_none());
    }

    #[test]
    fn normalize_invoke_path_encodes_raw_arns() {
        let raw = "/runtimes/arn:aws:bedrock-agentcore:us-east-1:000000000000:runtime/agent-abc/invocations";
        let normalized = normalize_invoke_path(raw).unwrap();
        assert_eq!(
            normalized,
            "/runtimes/arn%3Aaws%3Abedrock-agentcore%3Aus-east-1%3A000000000000%3Aruntime%2Fagent-abc/invocations"
        );
        assert_eq!(
            normalize_invoke_path(&format!("/_bedrock-agentcore{raw}")),
            Some(format!("/_bedrock-agentcore{normalized}"))
        );
        assert!(normalize_invoke_path("/runtimes/arn%3Aaws%3Abedrock-agentcore%3Aus-east-1%3A000000000000%3Aruntime%2Fagent-abc/invocations").is_none());
        assert!(normalize_invoke_path("/runtimes/agent/versions").is_none());
    }

    #[tokio::test]
    async fn harness_invoke_streams_the_echoed_reply() {
        let session = "session-0123456789012345678901234567890123456789";
        let arn = "arn:aws:bedrock-agentcore:us-east-1:000000000000:harness/hsmoke-aaaaaaaaaa";
        let body = json!({
            "messages": [
                {"role": "assistant", "content": [{"text": "ignored"}]},
                {"role": "user", "content": [{"text": "hello "}, {"text": "world"}]}
            ]
        });
        let response = harness_invoke_core(
            Some(arn),
            Some(session),
            serde_json::to_string(&body).unwrap().as_bytes(),
        )
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/vnd.amazon.eventstream")
        );
        assert_eq!(
            response
                .headers()
                .get(SESSION_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(session)
        );
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let frames = test_decoder::decode(&bytes);
        let types: Vec<String> = frames
            .iter()
            .map(|frame| {
                frame
                    .headers
                    .iter()
                    .find(|(name, _)| name == ":event-type")
                    .map(|(_, value)| value.clone())
                    .unwrap_or_default()
            })
            .collect();
        assert_eq!(types[0], "messageStart");
        assert_eq!(types[1], "contentBlockStart");
        assert_eq!(types.last().unwrap(), "metadata");
        assert!(types.contains(&"contentBlockDelta".to_owned()));
        let mut text = String::new();
        for (frame, event_type) in frames.iter().zip(types.iter()) {
            if event_type == "contentBlockDelta" {
                let delta: Value = serde_json::from_slice(&frame.payload).unwrap();
                text.push_str(delta["delta"]["text"].as_str().unwrap());
            }
        }
        assert_eq!(text, "You said: hello world");
        let metadata: Value = serde_json::from_slice(&frames.last().unwrap().payload).unwrap();
        let tokens = ("You said: hello world".len() / 4) as i64;
        assert_eq!(metadata["usage"]["inputTokens"], tokens);
        assert_eq!(metadata["usage"]["outputTokens"], tokens);
        assert_eq!(metadata["usage"]["totalTokens"], tokens * 2);
        assert_eq!(metadata["metrics"]["latencyMs"], 1);

        // Empty messages answer the empty reply.
        let empty = harness_invoke_core(
            Some(arn),
            Some(session),
            br#"{"messages":[]}"#,
        )
        .unwrap();
        let bytes = axum::body::to_bytes(empty.into_body(), usize::MAX).await.unwrap();
        let frames = test_decoder::decode(&bytes);
        let mut text = String::new();
        for frame in &frames {
            let event_type = frame
                .headers
                .iter()
                .find(|(name, _)| name == ":event-type")
                .map(|(_, value)| value.as_str())
                .unwrap_or("");
            if event_type == "contentBlockDelta" {
                let delta: Value = serde_json::from_slice(&frame.payload).unwrap();
                text.push_str(delta["delta"]["text"].as_str().unwrap());
            }
        }
        assert_eq!(text, HARNESS_EMPTY_REPLY);
    }

    #[test]
    fn harness_invoke_validates_request_before_streaming() {
        let arn = "arn:aws:bedrock-agentcore:us-east-1:000000000000:harness/hsmoke-aaaaaaaaaa";
        let session = "session-0123456789012345678901234567890123456789";
        let error = harness_invoke_core(None, Some(session), b"{}").err().unwrap();
        assert_eq!(error_code(&error), ("ValidationException", 400));
        assert_eq!(error_message(error), "harnessArn is required");
        let error = harness_invoke_core(Some("arn:aws:s3:::bucket"), Some(session), b"{}").err().unwrap();
        assert_eq!(error_message(error), "Invalid harness ARN format.");
        let error = harness_invoke_core(Some(arn), None, b"{}").err().unwrap();
        assert_eq!(error_message(error), "runtimeSessionId is required");
        let error = harness_invoke_core(Some(arn), Some("short"), b"{}").err().unwrap();
        assert_eq!(
            error_message(error),
            "runtimeSessionId must be 33 to 100 characters and match [a-zA-Z0-9][a-zA-Z0-9-_]*"
        );
        let error = harness_invoke_core(Some(arn), Some(session), b"{}").err().unwrap();
        assert_eq!(error_message(error), "messages is required");
        let error = harness_invoke_core(Some(arn), Some(session), b"{not json").err().unwrap();
        assert_eq!(error_message(error), "Request body is not valid JSON");
        let _ = error_code(&validation("x"));
        let _ = IntoResponse::into_response(StatusCode::OK);
    }
}
