//! Bedrock Runtime stub backend: Converse, ConverseStream, InvokeModel,
//! InvokeModelWithResponseStream, CountTokens and ApplyGuardrail.

use axum::body::{Body, Bytes};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine;
use http::{header, HeaderMap, StatusCode, Uri};
use serde_json::{json, Value};

use crate::error::LawsError;
use crate::protocol::event_stream;
use crate::protocol::rest_json;
use crate::protocol::signed_route::credential_scope;

const INPUT_TOKENS: i64 = 10;
const OUTPUT_TOKENS: i64 = 12;
const LATENCY_MS: i64 = 1;
const MALFORMED_REQUEST: &str = "The provided request is not valid";
const EVENT_STREAM_CONTENT_TYPE: &str = "application/vnd.amazon.eventstream";
const MISSING_GUARDRAIL: &str =
    "The guardrail identifier or version provided in the request does not exist.";
const INCORRECT_FORMAT: &str = "Guardrail was enabled but input is in incorrect format.";
const NOT_VALID: &str = "The provided request is not valid";
const INPUT_FAILS: &str = "The input fails to satisfy the constraints specified by Amazon Bedrock.";
const VERSION_PATTERN: &str = "(([1-9][0-9]{0,7})|(DRAFT)|(ENFORCED))";

fn service_error(code: &'static str, status: u16, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status,
        message: message.into(),
    }
}

fn validation(message: impl Into<String>) -> LawsError {
    service_error("ValidationException", 400, message)
}

fn unsupported(message: impl Into<String>) -> LawsError {
    service_error("UnsupportedOperationException", 501, message)
}

fn unknown_operation(message: impl Into<String>) -> LawsError {
    service_error("UnknownOperationException", 404, message)
}

pub fn router() -> axum::Router {
    axum::Router::new()
        .route("/model/{*rest}", post(model_handler))
        .route("/guardrail/{*rest}", post(guardrail_handler))
}

async fn model_handler(uri: Uri, body: Bytes) -> Response {
    let path = uri.path();
    let rest = path.strip_prefix("/model/").unwrap_or(path);
    let Some((model_raw, operation)) = rest.rsplit_once('/') else {
        return rest_json::error_response(&unknown_operation("Unknown operation"));
    };
    let model_id = percent_decode(model_raw);
    let response = match operation {
        "converse" => handle_converse(&model_id, &body),
        "converse-stream" => handle_converse_stream(&model_id, &body),
        "invoke" => handle_invoke(&model_id, &body),
        "invoke-with-response-stream" => handle_invoke_with_response_stream(&model_id, &body),
        "count-tokens" => handle_count_tokens(&model_id, &body),
        _ => Err(unknown_operation(format!(
            "Operation {operation} is not supported."
        ))),
    };
    response.unwrap_or_else(|error| rest_json::error_response(&error))
}

async fn guardrail_handler(uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let path = uri.path();
    let rest = path.strip_prefix("/guardrail/").unwrap_or(path);
    let Some(before_apply) = rest.strip_suffix("/apply") else {
        return rest_json::error_response(&unknown_operation("Unknown operation"));
    };
    let Some((identifier_raw, version_raw)) = before_apply.rsplit_once("/version/") else {
        return rest_json::error_response(&unknown_operation("Unknown operation"));
    };
    let identifier = percent_decode(identifier_raw);
    let version = percent_decode(version_raw);
    let region = credential_scope(&headers, uri.query())
        .map(|scope| scope.region)
        .filter(|region| !region.is_empty())
        .unwrap_or_else(|| crate::config::region().to_owned());
    let response = handle_apply_guardrail(&region, &identifier, &version, &body);
    response.unwrap_or_else(|error| rest_json::error_response(&error))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                out.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_request_body(raw: &[u8]) -> Result<Value, LawsError> {
    if raw.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    let value: Value = serde_json::from_slice(raw)
        .map_err(|error| validation(format!("Malformed request body: {error}")))?;
    if !value.is_object() {
        return Err(validation(
            "Malformed request body: expected a JSON object",
        ));
    }
    Ok(value)
}

fn require_messages(value: &Value) -> Result<&[Value], LawsError> {
    match value.get("messages") {
        Some(Value::Array(items)) if !items.is_empty() => Ok(items),
        _ => Err(validation(
            "messages is required and must be a non-empty array.",
        )),
    }
}

fn stub_text(model_id: &str) -> String {
    format!("laws stub response for model={model_id}")
}

fn converse_response_body(model_id: &str) -> Value {
    json!({
        "output": {
            "message": {
                "role": "assistant",
                "content": [{"text": stub_text(model_id)}]
            }
        },
        "stopReason": "end_turn",
        "usage": {
            "inputTokens": INPUT_TOKENS,
            "outputTokens": OUTPUT_TOKENS,
            "totalTokens": INPUT_TOKENS + OUTPUT_TOKENS
        },
        "metrics": {"latencyMs": LATENCY_MS}
    })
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

fn event_stream_response(bytes: Vec<u8>) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, EVENT_STREAM_CONTENT_TYPE)
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub(crate) fn converse_stream_bytes(model_id: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&event_frame("messageStart", &json!({"role": "assistant"})));
    for fragment in ["laws stub response", " for model=", model_id] {
        out.extend_from_slice(&event_frame(
            "contentBlockDelta",
            &json!({"contentBlockIndex": 0, "delta": {"text": fragment}}),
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
    out.extend_from_slice(&event_frame(
        "metadata",
        &json!({
            "usage": {
                "inputTokens": INPUT_TOKENS,
                "outputTokens": OUTPUT_TOKENS,
                "totalTokens": INPUT_TOKENS + OUTPUT_TOKENS
            },
            "metrics": {"latencyMs": LATENCY_MS}
        }),
    ));
    out
}

pub(crate) fn handle_converse(model_id: &str, raw: &[u8]) -> Result<Response, LawsError> {
    if model_id.trim().is_empty() {
        return Err(validation("modelId is required."));
    }
    let request = parse_request_body(raw)?;
    require_messages(&request)?;
    validate_tool_request(&request)?;
    Ok(rest_json::ok(converse_response_body(model_id)))
}

pub(crate) fn handle_converse_stream(model_id: &str, raw: &[u8]) -> Result<Response, LawsError> {
    if model_id.trim().is_empty() {
        return Err(validation("modelId is required."));
    }
    let request = parse_request_body(raw)?;
    require_messages(&request)?;
    validate_tool_request(&request)?;
    Ok(event_stream_response(converse_stream_bytes(model_id)))
}

fn invoke_model_payload(model_id: &str) -> Value {
    let lower = model_id.to_ascii_lowercase();
    if lower.starts_with("anthropic.") || lower.contains(".anthropic.") {
        json!({
            "id": "msg_stub",
            "type": "message",
            "role": "assistant",
            "content": [{"type": "text", "text": "laws stub response"}],
            "model": model_id,
            "stop_reason": "end_turn",
            "usage": {
                "input_tokens": INPUT_TOKENS,
                "output_tokens": OUTPUT_TOKENS
            }
        })
    } else {
        json!({"outputs": [{"text": "laws stub response"}]})
    }
}

pub(crate) fn handle_invoke(model_id: &str, _raw: &[u8]) -> Result<Response, LawsError> {
    if model_id.trim().is_empty() {
        return Err(validation("modelId is required."));
    }
    let payload = invoke_model_payload(model_id);
    let body = serde_json::to_vec(&payload).unwrap_or_default();
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            "x-amzn-bedrock-input-token-count",
            INPUT_TOKENS.to_string(),
        )
        .header(
            "x-amzn-bedrock-output-token-count",
            OUTPUT_TOKENS.to_string(),
        )
        .header("x-amzn-bedrock-cache-read-input-token-count", "0")
        .header("x-amzn-bedrock-cache-write-input-token-count", "0")
        .header("x-amzn-bedrock-invocation-latency", LATENCY_MS.to_string())
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()))
}

pub(crate) fn handle_invoke_with_response_stream(
    model_id: &str,
    _raw: &[u8],
) -> Result<Response, LawsError> {
    if model_id.trim().is_empty() {
        return Err(validation("modelId is required."));
    }
    Err(unsupported(
        "InvokeModelWithResponseStream is not supported by laws yet. Use InvokeModel or Converse instead.",
    ))
}

pub(crate) fn handle_count_tokens(model_id: &str, raw: &[u8]) -> Result<Response, LawsError> {
    if model_id.trim().is_empty() {
        return Err(validation("modelId is required."));
    }
    let request = parse_request_body(raw)?;
    let input = match request.get("input") {
        Some(Value::Object(map)) => map,
        _ => return Err(validation("input is required and must be an object.")),
    };
    let converse = input.get("converse").filter(|value| !value.is_null());
    let invoke = input.get("invokeModel").filter(|value| !value.is_null());
    let tokens = match (converse, invoke) {
        (Some(converse), None) => count_converse_tokens(converse)?,
        (None, Some(invoke)) => count_invoke_model_tokens(invoke)?,
        _ => {
            return Err(validation(
                "input must specify exactly one of converse or invokeModel.",
            ))
        }
    };
    Ok(rest_json::ok(json!({"inputTokens": tokens})))
}

fn count_converse_tokens(converse: &Value) -> Result<i64, LawsError> {
    if !converse.is_object() {
        return Err(validation("input.converse must be an object."));
    }
    let messages = require_messages(converse)?;
    let mut tokens: i64 = 0;
    if let Some(blocks) = converse.get("system").and_then(Value::as_array) {
        for block in blocks {
            tokens += count_content_block(block);
        }
    }
    for message in messages {
        if !message.is_object() {
            continue;
        }
        tokens += 3;
        if let Some(role) = message.get("role").filter(|value| !value.is_null()) {
            tokens += estimate_text_tokens(role.as_str().unwrap_or(""));
        }
        if let Some(blocks) = message.get("content").and_then(Value::as_array) {
            for block in blocks {
                tokens += count_content_block(block);
            }
        }
    }
    if let Some(tool_config) = converse
        .get("toolConfig")
        .filter(|value| value.is_object())
    {
        tokens += count_json_tokens(tool_config);
    }
    if let Some(extra) = converse
        .get("additionalModelRequestFields")
        .and_then(Value::as_object)
    {
        if !extra.is_empty() {
            tokens += count_json_tokens(&Value::Object(extra.clone()));
        }
    }
    Ok(std::cmp::max(1, tokens))
}

fn count_invoke_model_tokens(invoke: &Value) -> Result<i64, LawsError> {
    if !invoke.is_object() {
        return Err(validation("input.invokeModel must be an object."));
    }
    let Some(encoded) = invoke
        .get("body")
        .and_then(Value::as_str)
        .filter(|body| !body.trim().is_empty())
    else {
        return Err(validation(
            "input.invokeModel.body is required and must be a non-empty base64 string.",
        ));
    };
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| validation("input.invokeModel.body must be valid base64."))?;
    if decoded.is_empty() {
        return Err(validation("input.invokeModel.body must not be empty."));
    }
    let tokens = match serde_json::from_slice::<Value>(&decoded) {
        Ok(parsed) => std::cmp::max(1, count_invoke_model_json(&parsed)),
        Err(_) => std::cmp::max(
            1,
            estimate_text_tokens(&String::from_utf8_lossy(&decoded)),
        ),
    };
    Ok(tokens)
}

fn count_invoke_model_json(payload: &Value) -> i64 {
    let Some(object) = payload.as_object() else {
        return count_json_tokens(payload);
    };
    let mut tokens: i64 = 0;
    if let Some(system) = object.get("system").filter(|value| !value.is_null()) {
        if let Some(text) = system.as_str() {
            tokens += estimate_text_tokens(text);
        } else if let Some(blocks) = system.as_array() {
            for block in blocks {
                tokens += count_content_block(block);
            }
        }
    }
    if let Some(messages) = object.get("messages").and_then(Value::as_array) {
        for message in messages {
            tokens += 3;
            if let Some(content) = message.get("content") {
                if let Some(text) = content.as_str() {
                    tokens += estimate_text_tokens(text);
                } else if let Some(blocks) = content.as_array() {
                    for block in blocks {
                        tokens += count_content_block(block);
                    }
                }
            }
        }
    }
    for key in ["prompt", "inputText"] {
        if let Some(text) = object.get(key).and_then(Value::as_str) {
            tokens += estimate_text_tokens(text);
        }
    }
    if let Some(tools) = object.get("tools").filter(|value| value.is_array()) {
        tokens += count_json_tokens(tools);
    }
    if tokens == 0 {
        count_json_tokens(payload)
    } else {
        tokens
    }
}

fn count_content_block(block: &Value) -> i64 {
    if block.is_null() {
        return 0;
    }
    if let Some(text) = block.as_str() {
        return estimate_text_tokens(text);
    }
    if !block.is_object() {
        return count_json_tokens(block);
    }
    if let Some(text) = block.get("text").filter(|value| !value.is_null()) {
        return estimate_text_tokens(text.as_str().unwrap_or(""));
    }
    if block
        .get("guardContent")
        .filter(|value| !value.is_null())
        .is_some()
    {
        if let Some(text) = block
            .pointer("/guardContent/text/text")
            .and_then(Value::as_str)
        {
            return estimate_text_tokens(text);
        }
    }
    if block
        .get("reasoningContent")
        .filter(|value| !value.is_null())
        .is_some()
    {
        if let Some(text) = block
            .pointer("/reasoningContent/reasoningText/text")
            .and_then(Value::as_str)
        {
            return estimate_text_tokens(text);
        }
    }
    for media in ["image", "document", "video"] {
        if let Some(bytes) = block
            .get(media)
            .filter(|value| !value.is_null())
            .and_then(|media_block| media_block.pointer("/source/bytes"))
        {
            return estimate_media_tokens(Some(bytes));
        }
    }
    count_json_tokens(block)
}

fn estimate_media_tokens(bytes: Option<&Value>) -> i64 {
    let Some(encoded) = bytes.and_then(Value::as_str) else {
        return 1;
    };
    let approximate_bytes = (encoded.len() as i64 * 3) / 4;
    std::cmp::max(1, (approximate_bytes + 749) / 750)
}

fn count_json_tokens(node: &Value) -> i64 {
    match node {
        Value::Null => 0,
        Value::String(text) => estimate_text_tokens(text),
        Value::Number(_) | Value::Bool(_) => 1,
        Value::Array(items) => items.iter().map(count_json_tokens).sum(),
        Value::Object(map) => map
            .iter()
            .map(|(key, value)| estimate_text_tokens(key) + count_json_tokens(value))
            .sum(),
    }
}

fn estimate_text_tokens(text: &str) -> i64 {
    if text.is_empty() {
        return 0;
    }
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return 1;
    }
    let bytes = trimmed.len() as i64;
    std::cmp::max(1, (bytes + 3) / 4)
}

fn contains_tool_blocks(message: &Value) -> bool {
    content_blocks(message).iter().any(|block| {
        block.get("toolUse").is_some() || block.get("toolResult").is_some()
    })
}

fn content_blocks(message: &Value) -> Vec<&Value> {
    message
        .get("content")
        .and_then(Value::as_array)
        .map(|blocks| blocks.iter().collect())
        .unwrap_or_default()
}

fn tool_ids(message: &Value, block_type: &str) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for block in content_blocks(message) {
        let Some(payload) = block.get(block_type).filter(|value| value.is_object()) else {
            continue;
        };
        let id = match payload.get("toolUseId") {
            None => String::new(),
            Some(Value::String(id)) => id.clone(),
            Some(_) => String::new(),
        };
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

fn validate_tool_request(request: &Value) -> Result<(), LawsError> {
    let Some(config) = request.get("toolConfig").and_then(Value::as_object) else {
        if let Some(Value::Array(messages)) = request.get("messages") {
            if messages.iter().any(contains_tool_blocks) {
                return Err(validation(
                    "The toolConfig field must be defined when using toolUse and toolResult content blocks.",
                ));
            }
        }
        return Ok(());
    };
    let positions = validate_tools(config.get("tools"))?;
    validate_tool_choice(config.get("toolChoice"), &positions)?;
    validate_history(request.get("messages"))?;
    Ok(())
}

fn validate_tools(tools: Option<&Value>) -> Result<Vec<(String, usize)>, LawsError> {
    let Some(items) = tools.and_then(Value::as_array) else {
        return Err(validation(MALFORMED_REQUEST));
    };
    if items.is_empty() {
        return Err(validation(MALFORMED_REQUEST));
    }
    let mut positions: Vec<(String, usize)> = Vec::new();
    for (index, tool) in items.iter().enumerate() {
        let position = index + 1;
        let Some(spec) = tool.get("toolSpec").filter(|value| value.is_object()) else {
            continue;
        };
        let name = match spec.get("name") {
            None => String::new(),
            Some(Value::String(name)) => name.clone(),
            Some(_) => return Err(validation(MALFORMED_REQUEST)),
        };
        validate_tool_name(&name, position)?;
        if let Some((_, first)) = positions.iter().find(|(existing, _)| existing == &name) {
            return Err(validation(format!(
                "The tool {name} is already defined at toolConfig.tools.{first}."
            )));
        }
        positions.push((name, position));
    }
    Ok(positions)
}

fn validate_tool_name(name: &str, position: usize) -> Result<(), LawsError> {
    let path = format!("toolConfig.tools.{position}.member.toolSpec.name");
    if let Some(violation) = length_out_of_range(name, &path, 1, 64) {
        return Err(validation(format!("1 validation error detected: {violation}")));
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        return Err(validation(format!(
            "1 validation error detected: Value '{name}' at '{path}' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_-]+"
        )));
    }
    Ok(())
}

fn length_out_of_range(value: &str, path: &str, min: usize, max: usize) -> Option<String> {
    let length = value.chars().count();
    if length < min {
        return Some(format!(
            "Value '{value}' at '{path}' failed to satisfy constraint: Member must have length greater than or equal to {min}"
        ));
    }
    if length > max {
        return Some(format!(
            "Value '{value}' at '{path}' failed to satisfy constraint: Member must have length less than or equal to {max}"
        ));
    }
    None
}

fn validate_tool_choice(
    choice: Option<&Value>,
    positions: &[(String, usize)],
) -> Result<(), LawsError> {
    let Some(choice) = choice.filter(|value| value.is_object()) else {
        return Ok(());
    };
    let Some(tool) = choice.get("tool") else {
        return Ok(());
    };
    let name = match tool.get("name") {
        Some(Value::String(name)) => name,
        _ => return Err(validation(MALFORMED_REQUEST)),
    };
    if positions.iter().any(|(defined, _)| defined == name) {
        return Ok(());
    }
    Err(validation(format!(
        "The tool {name} at toolConfig.toolChoice.name is not defined in tools."
    )))
}

fn validate_history(messages: Option<&Value>) -> Result<(), LawsError> {
    let Some(items) = messages.and_then(Value::as_array) else {
        return Ok(());
    };
    for index in 0..items.len() {
        let expected: Vec<String> = if index == 0 {
            Vec::new()
        } else {
            tool_ids(&items[index - 1], "toolUse")
        };
        let found = tool_ids(&items[index], "toolResult");
        let missing: Vec<String> = expected
            .iter()
            .filter(|id| !found.contains(id))
            .cloned()
            .collect();
        if missing.is_empty() {
            continue;
        }
        let extra: Vec<String> = found
            .iter()
            .filter(|id| !expected.contains(id))
            .cloned()
            .collect();
        let mut message = format!(
            "Expected toolResult blocks at messages.{index}.content for the following Ids: {}",
            missing.join(", ")
        );
        if !extra.is_empty() {
            message.push_str(&format!(", but found: {}", extra.join(", ")));
        }
        return Err(validation(message));
    }
    Ok(())
}

fn smithy_violations(violations: &[String]) -> String {
    if violations.len() == 1 {
        format!("1 validation error detected: {}", violations[0])
    } else {
        format!(
            "{} validation errors detected: {}",
            violations.len(),
            violations.join("; ")
        )
    }
}

fn looks_like_arn(identifier: &str) -> bool {
    identifier.starts_with("arn:")
}

fn arn_region(identifier: &str) -> Option<&str> {
    let mut parts = identifier.splitn(6, ':');
    if parts.next()? != "arn" {
        return None;
    }
    let _partition = parts.next()?;
    let _service = parts.next()?;
    let region = parts.next()?;
    let _account = parts.next()?;
    let _resource = parts.next()?;
    Some(region)
}

fn guardrail_id_shape(identifier: &str) -> bool {
    identifier.len() == 12
        && identifier
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

fn version_like(version: &str) -> bool {
    (!version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit()))
        || version == "DRAFT"
        || version == "ENFORCED"
}

fn version_shape(version: &str) -> bool {
    (version.starts_with(|ch: char| ('1'..='9').contains(&ch))
        && version.bytes().all(|byte| byte.is_ascii_digit()))
        || version == "DRAFT"
        || version == "ENFORCED"
}

fn check_guardrail_path(region: &str, identifier: &str, version: &str) -> Result<(), LawsError> {
    let misshapen = if looks_like_arn(identifier) {
        arn_region(identifier).is_some_and(|named| named != region)
    } else {
        !guardrail_id_shape(identifier)
    };
    if misshapen {
        return Err(validation(INCORRECT_FORMAT));
    }
    if !version_like(version) {
        return Err(validation(NOT_VALID));
    }
    Ok(())
}

fn is_valid_base64(value: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(value).ok()
}

fn check_guardrail_request(
    request: &Value,
    version: &str,
) -> Result<(), LawsError> {
    let object = request.as_object();
    let mut violations: Vec<String> = Vec::new();

    let source = object.and_then(|map| map.get("source")).filter(|value| !value.is_null());
    match source {
        None => violations.push(
            "Value null at 'source' failed to satisfy constraint: Member must not be null"
                .to_owned(),
        ),
        Some(Value::String(value)) => {
            if value != "INPUT" && value != "OUTPUT" {
                violations.push(format!(
                    "Value '{value}' at 'source' failed to satisfy constraint: Member must satisfy enum value set: [INPUT, OUTPUT]"
                ));
            }
        }
        Some(_) => {
            return Err(validation(
                "Invalid parameter at 'source' failed to satisfy constraint: 'Member must be a string'",
            ));
        }
    }

    let content = object
        .and_then(|map| map.get("content"))
        .filter(|value| !value.is_null());
    match content {
        None => violations.push(
            "Value null at 'content' failed to satisfy constraint: Member must not be null"
                .to_owned(),
        ),
        Some(Value::Array(blocks)) => {
            for (index, block) in blocks.iter().enumerate() {
                let position = index + 1;
                let Some(block) = block.as_object() else {
                    return Err(validation(
                        "Invalid parameter at 'content[]' failed to satisfy constraint: 'Member must be a structure'",
                    ));
                };
                let has_text = block.get("text").is_some_and(|value| !value.is_null());
                let has_image = block.get("image").is_some_and(|value| !value.is_null());
                if (has_text as usize + has_image as usize) != 1 {
                    return Err(validation(INPUT_FAILS));
                }
                if has_text {
                    check_text_block(block.get("text"), position, &mut violations)?;
                } else {
                    check_image_block(block.get("image"), position, &mut violations)?;
                }
            }
        }
        Some(_) => {
            return Err(validation(
                "Invalid parameter at 'content' failed to satisfy constraint: 'Member must be a list'",
            ));
        }
    }

    if let Some(scope) = object
        .and_then(|map| map.get("outputScope"))
        .filter(|value| !value.is_null())
    {
        match scope {
            Value::String(value) => {
                if value != "INTERVENTIONS" && value != "FULL" {
                    violations.push(format!(
                        "Value '{value}' at 'outputScope' failed to satisfy constraint: Member must satisfy enum value set: [INTERVENTIONS, FULL]"
                    ));
                }
            }
            _ => {
                return Err(validation(
                    "Invalid parameter at 'outputScope' failed to satisfy constraint: 'Member must be a string'",
                ));
            }
        }
    }

    if !version_shape(version) {
        violations.insert(
            0,
            format!(
                "Value '{version}' at 'guardrailVersion' failed to satisfy constraint: Member must satisfy regular expression pattern: {VERSION_PATTERN}"
            ),
        );
    }

    if !violations.is_empty() {
        return Err(validation(smithy_violations(&violations)));
    }
    Ok(())
}

fn check_text_block(
    text_block: Option<&Value>,
    position: usize,
    violations: &mut Vec<String>,
) -> Result<(), LawsError> {
    let Some(text_block) = text_block.and_then(Value::as_object) else {
        return Err(validation(format!(
            "Invalid parameter at 'content[{position}]' failed to satisfy constraint: 'Member must be a structure'"
        )));
    };
    let base = format!("content.{position}.member.text");
    match text_block.get("text").filter(|value| !value.is_null()) {
        None => violations.push(format!(
            "Value null at '{base}.text' failed to satisfy constraint: Member must not be null"
        )),
        Some(Value::String(_)) => {}
        Some(_) => {
            return Err(validation(format!(
                "Invalid parameter at '{base}.text' failed to satisfy constraint: 'Member must be a string'"
            )));
        }
    }
    if let Some(qualifiers) = text_block
        .get("qualifiers")
        .filter(|value| !value.is_null())
    {
        let Some(items) = qualifiers.as_array() else {
            return Err(validation(format!(
                "Invalid parameter at '{base}.qualifiers' failed to satisfy constraint: 'Member must be a list'"
            )));
        };
        for (index, qualifier) in items.iter().enumerate() {
            match qualifier.as_str() {
                Some("grounding_source") | Some("query") | Some("guard_content") => {}
                Some(value) => violations.push(format!(
                    "Value '{value}' at '{base}.qualifiers.{}' failed to satisfy constraint: Member must satisfy enum value set: [grounding_source, query, guard_content]",
                    index + 1
                )),
                None => {
                    return Err(validation(format!(
                        "Invalid parameter at '{base}.qualifiers' failed to satisfy constraint: 'Member must be a string'"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn check_image_block(
    image_block: Option<&Value>,
    position: usize,
    violations: &mut Vec<String>,
) -> Result<(), LawsError> {
    let Some(image_block) = image_block.and_then(Value::as_object) else {
        return Err(validation(format!(
            "Invalid parameter at 'content[{position}]' failed to satisfy constraint: 'Member must be a structure'"
        )));
    };
    let base = format!("content.{position}.member.image");
    match image_block.get("format").filter(|value| !value.is_null()) {
        None => violations.push(format!(
            "Value null at '{base}.format' failed to satisfy constraint: Member must not be null"
        )),
        Some(Value::String(value)) => {
            if value != "png" && value != "jpeg" {
                violations.push(format!(
                    "Value '{value}' at '{base}.format' failed to satisfy constraint: Member must satisfy enum value set: [png, jpeg]"
                ));
            }
        }
        Some(_) => {
            return Err(validation(format!(
                "Invalid parameter at '{base}.format' failed to satisfy constraint: 'Member must be a string'"
            )));
        }
    }
    let source = image_block.get("source").filter(|value| !value.is_null());
    let Some(source) = source.and_then(Value::as_object) else {
        if source.is_none() {
            violations.push(format!(
                "Value null at '{base}.source' failed to satisfy constraint: Member must not be null"
            ));
            return Ok(());
        }
        return Err(validation(format!(
            "Invalid parameter at '{base}.source' failed to satisfy constraint: 'Member must be a structure'"
        )));
    };
    let bytes_path = format!("{base}.source.bytes");
    match source.get("bytes").filter(|value| !value.is_null()) {
        None => violations.push(format!(
            "Value null at '{bytes_path}' failed to satisfy constraint: Member must not be null"
        )),
        Some(Value::String(encoded)) => {
            if let Some(decoded) = is_valid_base64(encoded) {
                if decoded.len() < 1 {
                    violations.push(format!(
                        "Value at '{bytes_path}' failed to satisfy constraint: Member must have length greater than or equal to 1"
                    ));
                }
            } else {
                return Err(validation(format!(
                    "Invalid parameter at 'content[].member.image.source.bytes' failed to satisfy constraint: 'Member must be a blob'"
                )));
            }
        }
        Some(_) => {
            return Err(validation(format!(
                "Invalid parameter at '{bytes_path}' failed to satisfy constraint: 'Member must be a string'"
            )));
        }
    }
    Ok(())
}

pub(crate) fn handle_apply_guardrail(
    region: &str,
    identifier: &str,
    version: &str,
    raw: &[u8],
) -> Result<Response, LawsError> {
    let request = parse_request_body(raw)?;
    check_guardrail_path(region, identifier, version)?;
    check_guardrail_request(&request, version)?;
    // laws configures no guardrails, so every well-formed ApplyGuardrail names one that does not exist.
    Err(validation(MISSING_GUARDRAIL))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::event_stream::test_decoder;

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

    #[test]
    fn converse_returns_the_stub_text_and_usage() {
        let response = handle_converse(
            "anthropic.claude-3-sonnet-20240229-v1:0",
            br#"{"messages":[{"role":"user","content":[{"text":"hi"}]}]}"#,
        );
        assert!(response.is_ok());

        let body = converse_response_body("anthropic.claude-3-sonnet-20240229-v1:0");
        assert_eq!(
            body["output"]["message"]["content"][0]["text"],
            "laws stub response for model=anthropic.claude-3-sonnet-20240229-v1:0"
        );
        assert_eq!(body["output"]["message"]["role"], "assistant");
        assert_eq!(body["stopReason"], "end_turn");
        assert_eq!(body["usage"]["inputTokens"], 10);
        assert_eq!(body["usage"]["outputTokens"], 12);
        assert_eq!(body["usage"]["totalTokens"], 22);
        assert_eq!(body["metrics"]["latencyMs"], 1);
    }

    #[test]
    fn converse_validates_model_messages_and_body() {
        let missing_model = handle_converse("  ", b"{}").err().unwrap();
        assert_eq!(error_code(&missing_model), ("ValidationException", 400));
        assert_eq!(error_message(missing_model), "modelId is required.");

        let no_messages = handle_converse("m", b"{}").err().unwrap();
        assert_eq!(
            error_message(no_messages),
            "messages is required and must be a non-empty array."
        );

        let empty_messages = handle_converse("m", br#"{"messages":[]}"#).err().unwrap();
        assert_eq!(
            error_message(empty_messages),
            "messages is required and must be a non-empty array."
        );

        let malformed = handle_converse("m", b"{not json").err().unwrap();
        assert!(error_message(malformed).starts_with("Malformed request body:"));
    }

    #[test]
    fn converse_enforces_tool_config_and_history() {
        let tool_use_without_config = handle_converse(
            "m",
            br#"{"messages":[{"role":"user","content":[{"toolUse":{"toolUseId":"t1"}}]}]}"#,
        )
        .err()
        .unwrap();
        assert_eq!(
            error_message(tool_use_without_config),
            "The toolConfig field must be defined when using toolUse and toolResult content blocks."
        );

        let duplicate_tools = handle_converse(
            "m",
            br#"{"messages":[{"role":"user","content":[{"text":"hi"}]}],"toolConfig":{"tools":[{"toolSpec":{"name":"lookup"}},{"toolSpec":{"name":"lookup"}}]}}"#,
        )
        .err()
        .unwrap();
        assert_eq!(
            error_message(duplicate_tools),
            "The tool lookup is already defined at toolConfig.tools.1."
        );

        let bad_name = handle_converse(
            "m",
            br#"{"messages":[{"role":"user","content":[{"text":"hi"}]}],"toolConfig":{"tools":[{"toolSpec":{"name":"bad name"}}]}}"#,
        )
        .err()
        .unwrap();
        assert_eq!(
            error_message(bad_name),
            "1 validation error detected: Value 'bad name' at 'toolConfig.tools.1.member.toolSpec.name' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_-]+"
        );

        let empty_tools = handle_converse(
            "m",
            br#"{"messages":[{"role":"user","content":[{"text":"hi"}]}],"toolConfig":{"tools":[]}}"#,
        )
        .err()
        .unwrap();
        assert_eq!(error_message(empty_tools), "The provided request is not valid");

        let choice_missing_tool = handle_converse(
            "m",
            br#"{"messages":[{"role":"user","content":[{"text":"hi"}]}],"toolConfig":{"tools":[{"toolSpec":{"name":"lookup"}}],"toolChoice":{"tool":{"name":"other"}}}}"#,
        )
        .err()
        .unwrap();
        assert_eq!(
            error_message(choice_missing_tool),
            "The tool other at toolConfig.toolChoice.name is not defined in tools."
        );

        let history_mismatch = handle_converse(
            "m",
            br#"{"messages":[{"role":"user","content":[{"toolUse":{"toolUseId":"a"}},{"toolUse":{"toolUseId":"b"}}]},{"role":"user","content":[{"toolResult":{"toolUseId":"a"}},{"toolResult":{"toolUseId":"z"}}]}],"toolConfig":{"tools":[{"toolSpec":{"name":"lookup"}}]}}"#,
        )
        .err()
        .unwrap();
        assert_eq!(
            error_message(history_mismatch),
            "Expected toolResult blocks at messages.1.content for the following Ids: b, but found: z"
        );
    }

    #[test]
    fn converse_stream_frames_decode_with_valid_crcs() {
        let model_id = "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet";
        let bytes = converse_stream_bytes(model_id);
        let frames = test_decoder::decode(&bytes);
        let event_types: Vec<&str> = frames
            .iter()
            .map(|frame| {
                frame
                    .headers
                    .iter()
                    .find(|(name, _)| name == ":event-type")
                    .map(|(_, value)| value.as_str())
                    .unwrap_or("")
            })
            .collect();
        assert_eq!(
            event_types,
            vec![
                "messageStart",
                "contentBlockDelta",
                "contentBlockDelta",
                "contentBlockDelta",
                "contentBlockStop",
                "messageStop",
                "metadata"
            ]
        );
        for frame in &frames {
            assert!(frame
                .headers
                .iter()
                .any(|(name, value)| name == ":message-type" && value == "event"));
            assert!(frame
                .headers
                .iter()
                .any(|(name, value)| name == ":content-type" && value == "application/json"));
        }
        let start: Value = serde_json::from_slice(&frames[0].payload).unwrap();
        assert_eq!(start["role"], "assistant");
        let mut text = String::new();
        for frame in &frames[1..4] {
            let delta: Value = serde_json::from_slice(&frame.payload).unwrap();
            assert_eq!(delta["contentBlockIndex"], 0);
            text.push_str(delta["delta"]["text"].as_str().unwrap());
        }
        assert_eq!(
            text,
            "laws stub response for model=arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet"
        );
        let stop: Value = serde_json::from_slice(&frames[4].payload).unwrap();
        assert_eq!(stop["contentBlockIndex"], 0);
        let message_stop: Value = serde_json::from_slice(&frames[5].payload).unwrap();
        assert_eq!(message_stop["stopReason"], "end_turn");
        let metadata: Value = serde_json::from_slice(&frames[6].payload).unwrap();
        assert_eq!(metadata["usage"]["inputTokens"], 10);
        assert_eq!(metadata["usage"]["outputTokens"], 12);
        assert_eq!(metadata["usage"]["totalTokens"], 22);
        assert_eq!(metadata["metrics"]["latencyMs"], 1);
    }

    #[test]
    fn converse_stream_validates_like_converse() {
        let error = handle_converse_stream("m", b"{}").err().unwrap();
        assert_eq!(
            error_message(error),
            "messages is required and must be a non-empty array."
        );
        let response = handle_converse_stream(
            "m",
            br#"{"messages":[{"role":"user","content":[{"text":"hi"}]}]}"#,
        );
        assert!(response.is_ok());
    }

    #[test]
    fn invoke_model_shapes_depend_on_model_family() {
        assert!(handle_invoke("anthropic.claude-3", b"{}").is_ok());
        assert!(handle_invoke("meta.llama3", b"{}").is_ok());

        let anthropic = invoke_model_payload("us.anthropic.claude-3");
        assert_eq!(anthropic["id"], "msg_stub");
        assert_eq!(anthropic["type"], "message");
        assert_eq!(anthropic["role"], "assistant");
        assert_eq!(anthropic["content"][0]["type"], "text");
        assert_eq!(anthropic["content"][0]["text"], "laws stub response");
        assert_eq!(anthropic["model"], "us.anthropic.claude-3");
        assert_eq!(anthropic["stop_reason"], "end_turn");
        assert_eq!(anthropic["usage"]["input_tokens"], 10);
        assert_eq!(anthropic["usage"]["output_tokens"], 12);

        let generic = invoke_model_payload("meta.llama3");
        assert_eq!(generic["outputs"][0]["text"], "laws stub response");

        let error = handle_invoke("  ", b"{}").err().unwrap();
        assert_eq!(error_message(error), "modelId is required.");
    }

    #[test]
    fn invoke_with_response_stream_is_unsupported() {
        let error = handle_invoke_with_response_stream("anthropic.claude-3", b"{}").err().unwrap();
        assert_eq!(&error_code(&error), &("UnsupportedOperationException", 501));
        assert_eq!(
            error_message(error),
            "InvokeModelWithResponseStream is not supported by laws yet. Use InvokeModel or Converse instead."
        );
    }

    #[test]
    fn count_tokens_estimates_converse_and_invoke_model() {
        let converse = json!({
            "messages": [
                {"role": "user", "content": [{"text": "hello world"}]}
            ]
        });
        // 3 message overhead + 1 for "user" + 3 for "hello world".
        assert_eq!(count_converse_tokens(&converse).unwrap(), 7);

        let with_media = json!({
            "messages": [
                {"role": "user", "content": [{"image": {"source": {"bytes": "aGVsbG8="}}}]}
            ]
        });
        let media_tokens = estimate_media_tokens(Some(&json!("aGVsbG8=")));
        assert_eq!(media_tokens, 1);
        assert_eq!(count_converse_tokens(&with_media).unwrap(), 3 + 1 + 1);

        let encoded = base64::engine::general_purpose::STANDARD.encode(
            br#"{"messages":[{"role":"user","content":"hi"}]}"#,
        );
        let invoke_request = json!({"input": {"invokeModel": {"body": encoded}}});
        let body = serde_json::to_vec(&invoke_request).unwrap();
        let response = handle_count_tokens("m", &body);
        assert!(response.is_ok());
        // 3 overhead + 1 for "hi" = 4.
        let invoke_value: Value = serde_json::from_slice(&body).unwrap();
        let tokens = count_invoke_model_tokens(&invoke_value["input"]["invokeModel"]).unwrap();
        assert_eq!(tokens, 4);
    }

    #[test]
    fn count_tokens_validates_its_input_union() {
        let no_input = handle_count_tokens("m", b"{}").err().unwrap();
        assert_eq!(
            error_message(no_input),
            "input is required and must be an object."
        );

        let both = handle_count_tokens(
            "m",
            br#"{"input":{"converse":{},"invokeModel":{}}}"#,
        )
        .err()
        .unwrap();
        assert_eq!(
            error_message(both),
            "input must specify exactly one of converse or invokeModel."
        );

        let bad_converse = handle_count_tokens("m", br#"{"input":{"converse":"x"}}"#).err().unwrap();
        assert_eq!(
            error_message(bad_converse),
            "input.converse must be an object."
        );

        let bad_invoke = handle_count_tokens("m", br#"{"input":{"invokeModel":"x"}}"#).err().unwrap();
        assert_eq!(
            error_message(bad_invoke),
            "input.invokeModel must be an object."
        );

        let no_body = handle_count_tokens("m", br#"{"input":{"invokeModel":{}}}"#).err().unwrap();
        assert_eq!(
            error_message(no_body),
            "input.invokeModel.body is required and must be a non-empty base64 string."
        );

        let invalid_base64 =
            handle_count_tokens("m", br#"{"input":{"invokeModel":{"body":"%%%"}}}"#).err().unwrap();
        assert_eq!(
            error_message(invalid_base64),
            "input.invokeModel.body must be valid base64."
        );

        let empty_body = handle_count_tokens("m", br#"{"input":{"invokeModel":{"body":"===="}}}"#).err().unwrap();
        assert_eq!(
            error_message(empty_body),
            "input.invokeModel.body must be valid base64."
        );
    }

    #[test]
    fn apply_guardrail_checks_path_body_then_reports_missing_guardrail() {
        let valid_body = br#"{"source":"INPUT","content":[{"text":{"text":"hi"}}]}"#;

        let missing = handle_apply_guardrail("us-east-1", "abcd1234efgh", "DRAFT", valid_body)
            .err()
            .unwrap();
        assert_eq!(error_code(&missing), ("ValidationException", 400));
        assert_eq!(error_message(missing), MISSING_GUARDRAIL);

        let bad_identifier = handle_apply_guardrail("us-east-1", "BAD", "DRAFT", valid_body)
            .err()
            .unwrap();
        assert_eq!(error_message(bad_identifier), INCORRECT_FORMAT);

        let wrong_region_arn = handle_apply_guardrail(
            "us-east-1",
            "arn:aws:bedrock:us-west-2:123456789012:guardrail/abcd1234efgh",
            "DRAFT",
            valid_body,
        )
        .err()
        .unwrap();
        assert_eq!(error_message(wrong_region_arn), INCORRECT_FORMAT);

        let same_region_arn = handle_apply_guardrail(
            "us-east-1",
            "arn:aws:bedrock:us-east-1:123456789012:guardrail/abcd1234efgh",
            "DRAFT",
            valid_body,
        )
        .err()
        .unwrap();
        assert_eq!(error_message(same_region_arn), MISSING_GUARDRAIL);

        let bad_version = handle_apply_guardrail("us-east-1", "abcd1234efgh", "x", valid_body)
            .err()
            .unwrap();
        assert_eq!(error_message(bad_version), NOT_VALID);

        let zero_version = handle_apply_guardrail("us-east-1", "abcd1234efgh", "0", valid_body)
            .err()
            .unwrap();
        assert_eq!(
            error_message(zero_version),
            "1 validation error detected: Value '0' at 'guardrailVersion' failed to satisfy constraint: Member must satisfy regular expression pattern: (([1-9][0-9]{0,7})|(DRAFT)|(ENFORCED))"
        );

        let no_body = handle_apply_guardrail("us-east-1", "abcd1234efgh", "DRAFT", b"")
            .err()
            .unwrap();
        let message = error_message(no_body);
        assert!(message.starts_with("2 validation errors detected: "));
        assert!(message.contains("Value null at 'source'"));
        assert!(message.contains("Value null at 'content'"));

        let bad_source = handle_apply_guardrail(
            "us-east-1",
            "abcd1234efgh",
            "DRAFT",
            br#"{"source":"BOTH","content":[{"text":{"text":"hi"}}]}"#,
        )
        .err()
        .unwrap();
        assert_eq!(
            error_message(bad_source),
            "1 validation error detected: Value 'BOTH' at 'source' failed to satisfy constraint: Member must satisfy enum value set: [INPUT, OUTPUT]"
        );

        let bad_union = handle_apply_guardrail(
            "us-east-1",
            "abcd1234efgh",
            "DRAFT",
            br#"{"source":"INPUT","content":[{"text":{"text":"hi"},"image":{"format":"png","source":{"bytes":"aGk="}}}]}"#,
        )
        .err()
        .unwrap();
        assert_eq!(error_message(bad_union), INPUT_FAILS);
    }
}
