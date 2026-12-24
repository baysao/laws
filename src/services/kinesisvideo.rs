//! Amazon Kinesis Video Streams: the REST-JSON stream control plane.
//!
//! Four operations on literal paths (`/createStream`, `/deleteStream`,
//! `/describeStream`, `/listStreams`), matching the emulator this repo chases.
//! Media, signaling, update and tagging operations are not part of that control
//! plane. Requests are checked against the vendored request shapes before they
//! reach the service, so a caller sees the same error codes and wording AWS does.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use axum::routing::post;
use base64::Engine;
use serde_json::{json, Map, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::rest_json;

const STATUS_ACTIVE: &str = "ACTIVE";
const DEFAULT_LIST_RESULTS: usize = 10000;
const DEFAULT_KMS_ALIAS: &str = "alias/aws/kinesisvideo";
const MAX_TAGS: usize = 50;

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct KinesisVideoStream {
    pub stream_name: String,
    pub stream_arn: String,
    pub device_name: Option<String>,
    pub media_type: Option<String>,
    pub kms_key_id: String,
    pub version: String,
    pub status: String,
    pub creation_time_millis: i64,
    pub data_retention_in_hours: i64,
    pub tags: BTreeMap<String, String>,
}

#[derive(Default)]
pub struct KinesisVideoState {
    pub streams: PersistedDashMap<KinesisVideoStream>,
    /// The last creation time handed out, so a stream deleted and recreated
    /// within one millisecond does not come back under its old ARN.
    last_creation_millis: Mutex<i64>,
}

impl KinesisVideoState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            streams: PersistedDashMap::new("kinesisvideo_streams", db),
            last_creation_millis: Mutex::new(0),
        }
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<KinesisVideoState>) -> axum::Router {
    axum::Router::new()
        .route("/createStream", post(create_stream_h))
        .route("/deleteStream", post(delete_stream_h))
        .route("/describeStream", post(describe_stream_h))
        .route("/listStreams", post(list_streams_h))
        .with_state(state)
}

async fn create_stream_h(State(state): State<Arc<KinesisVideoState>>, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| create_stream(&state, region(), &body)))
}

async fn delete_stream_h(State(state): State<Arc<KinesisVideoState>>, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| delete_stream(&state, region(), &body)))
}

async fn describe_stream_h(State(state): State<Arc<KinesisVideoState>>, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| describe_stream(&state, region(), &body)))
}

async fn list_streams_h(State(state): State<Arc<KinesisVideoState>>, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| list_streams(&state, region(), &body)))
}

fn reply(result: Result<Response, LawsError>) -> Response {
    result.unwrap_or_else(|err| rest_json::error_response(&err))
}

// ---------------------------------------------------------------------------
// Request shapes
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Shape {
    Str {
        min: Option<usize>,
        max: Option<usize>,
        pattern: Pattern,
    },
    Int {
        min: Option<i64>,
        max: Option<i64>,
    },
    Map {
        min: Option<usize>,
        max: Option<usize>,
        key: &'static str,
        value: &'static str,
    },
    Struct {
        required: &'static [&'static str],
        members: &'static [(&'static str, &'static str)],
    },
}

/// The patterns the vendored model declares, hand-written so the crate needs no
/// regex engine for eight fixed expressions.
#[derive(Clone, Copy, PartialEq)]
enum Pattern {
    None,
    Name,
    MediaType,
    NonEmpty,
    TagKey,
    Arn,
    Version,
    Token,
}

impl Pattern {
    fn text(self) -> &'static str {
        match self {
            Pattern::None => "",
            Pattern::Name => "[a-zA-Z0-9_.-]+",
            Pattern::MediaType => {
                r"[\w\-.+]+/[\w\-.+]+(,[\w\-.+]+/[\w\-.+]+)*"
            }
            Pattern::NonEmpty => ".+",
            Pattern::TagKey => r"^([\p{L}\p{Z}\p{N}_.:/=+\-@]*)$",
            Pattern::Arn => {
                r"arn:[a-z\d-]+:kinesisvideo:[a-z0-9-]+:[0-9]+:[a-z]+/[a-zA-Z0-9_.-]+/[0-9]+"
            }
            Pattern::Version => "[a-zA-Z0-9]+",
            Pattern::Token => "[a-zA-Z0-9+/=]*",
        }
    }

    fn matches(self, text: &str) -> bool {
        match self {
            Pattern::None => true,
            Pattern::Name => !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')),
            Pattern::MediaType => media_type(text),
            Pattern::NonEmpty => !text.chars().next().is_none(),
            Pattern::TagKey => tag_text(text),
            Pattern::Arn => stream_arn_shape(text),
            Pattern::Version => !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric()),
            Pattern::Token => text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')),
        }
    }
}

fn media_type(text: &str) -> bool {
    let part = |value: &str| {
        !value.is_empty()
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+'))
    };
    text.split(',').all(|entry| match entry.split_once('/') {
        Some((kind, sub)) => part(kind) && part(sub),
        None => false,
    })
}

fn tag_text(text: &str) -> bool {
    text.chars()
        .all(|c| c.is_alphanumeric() || c.is_whitespace() || matches!(c, '_' | '.' | ':' | '/' | '=' | '+' | '-' | '@'))
}

/// `arn:<partition>:kinesisvideo:<region>:<account>:stream/<name>/<millis>`.
fn stream_arn_shape(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("arn:") else {
        return false;
    };
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() != 5 {
        return false;
    }
    let partition = parts[0];
    let resource = parts[4];
    if partition.is_empty()
        || !partition
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        || parts[1] != "kinesisvideo"
        || parts[2].is_empty()
        || !parts[2]
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        || parts[3].is_empty()
        || !parts[3].chars().all(|c| c.is_ascii_digit())
    {
        return false;
    }
    let segments: Vec<&str> = resource.split('/').collect();
    segments.len() == 3
        && !segments[0].is_empty()
        && segments[0].chars().all(|c| c.is_ascii_lowercase())
        && !segments[1].is_empty()
        && segments[1]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        && segments[2].chars().all(|c| c.is_ascii_digit())
}

fn input_shape(operation: &str) -> Option<&'static str> {
    match operation {
        "CreateStream" => Some("CreateStreamInput"),
        "DeleteStream" => Some("DeleteStreamInput"),
        "DescribeStream" => Some("DescribeStreamInput"),
        "ListStreams" => Some("ListStreamsInput"),
        _ => None,
    }
}

fn shape(name: &str) -> Option<Shape> {
    let text = |min: usize, max: usize, pattern: Pattern| {
        Shape::Str {
            min: Some(min),
            max: Some(max),
            pattern,
        }
    };
    Some(match name {
        "CreateStreamInput" => Shape::Struct {
            required: &["StreamName"],
            members: &[
                ("DeviceName", "DeviceName"),
                ("StreamName", "StreamName"),
                ("MediaType", "MediaType"),
                ("KmsKeyId", "KmsKeyId"),
                ("DataRetentionInHours", "DataRetentionInHours"),
                ("Tags", "ResourceTags"),
                ("StreamStorageConfiguration", "StreamStorageConfiguration"),
            ],
        },
        "DeleteStreamInput" => Shape::Struct {
            required: &["StreamARN"],
            members: &[("StreamARN", "ResourceARN"), ("CurrentVersion", "Version")],
        },
        "DescribeStreamInput" => Shape::Struct {
            required: &[],
            members: &[("StreamName", "StreamName"), ("StreamARN", "ResourceARN")],
        },
        "ListStreamsInput" => Shape::Struct {
            required: &[],
            members: &[
                ("MaxResults", "ListStreamsInputLimit"),
                ("NextToken", "NextToken"),
                ("StreamNameCondition", "StreamNameCondition"),
            ],
        },
        "StreamNameCondition" => Shape::Struct {
            required: &[],
            members: &[
                ("ComparisonOperator", "ComparisonOperator"),
                ("ComparisonValue", "StreamName"),
            ],
        },
        "StreamStorageConfiguration" => Shape::Struct {
            required: &["DefaultStorageTier"],
            members: &[("DefaultStorageTier", "DefaultStorageTier")],
        },
        "ComparisonOperator" => text(1, usize::MAX, Pattern::None),
        "DefaultStorageTier" => text(1, usize::MAX, Pattern::None),
        "StreamName" => text(1, 256, Pattern::Name),
        "DeviceName" => text(1, 128, Pattern::Name),
        "MediaType" => text(1, 128, Pattern::MediaType),
        "KmsKeyId" => text(1, 2048, Pattern::NonEmpty),
        "NextToken" => text(0, 1024, Pattern::Token),
        "ResourceARN" => text(1, 1024, Pattern::Arn),
        "Version" => text(1, 64, Pattern::Version),
        "TagKey" => text(1, 128, Pattern::TagKey),
        "TagValue" => text(0, 256, Pattern::TagKey),
        "DataRetentionInHours" => Shape::Int {
            min: Some(0),
            max: None,
        },
        "ListStreamsInputLimit" => Shape::Int {
            min: Some(1),
            max: Some(10000),
        },
        "ResourceTags" => Shape::Map {
            min: Some(1),
            max: Some(MAX_TAGS as usize),
            key: "TagKey",
            value: "TagValue",
        },
        _ => return None,
    })
}

const COMPARISON_OPERATORS: [&str; 1] = ["BEGINS_WITH"];
const STORAGE_TIERS: [&str; 2] = ["HOT", "WARM"];

/// Checks a request against its input shape. Unknown members are ignored, as
/// AWS ignores them.
fn check(operation: &str, request: &Value) -> Result<(), LawsError> {
    let Some(input) = input_shape(operation) else {
        return Ok(());
    };
    check_value(input, request, operation)
}

fn check_value(shape_name: &str, value: &Value, path: &str) -> Result<(), LawsError> {
    let Some(shape) = shape(shape_name) else {
        return Ok(());
    };
    match shape {
        Shape::Str { min, max, pattern } => {
            let Some(text) = value.as_str() else {
                return Err(wrong_type(path, "string"));
            };
            bounds(path, Measure::Length, min, max, text.chars().count())?;
            if !pattern.matches(text) {
                return Err(invalid(
                    path,
                    &format!("must satisfy regular expression '{}'", pattern.text()),
                ));
            }
            if let Some(values) = enum_values(shape_name) {
                if !values.contains(&text) {
                    return Err(invalid(path, &format!("Member must satisfy enum value set: {values:?}")));
                }
            }
            Ok(())
        }
        Shape::Int { min, max } => {
            let Some(number) = value.as_i64().filter(|_| value.is_i64() || value.is_u64()) else {
                return Err(wrong_type(path, "integer"));
            };
            // Compare signed: a negative input must fail a zero floor instead of wrapping.
            compare(
                path,
                Measure::Value,
                min.map(|v| v as i64),
                max.map(|v| v as i64),
                number,
            )
        }
        Shape::Map {
            min,
            max,
            key,
            value: entry,
        } => {
            let Some(object) = value.as_object() else {
                return Err(wrong_type(path, "map"));
            };
            if path.ends_with(".Tags") {
                if let Some(max) = max {
                    if object.len() > max {
                        return Err(LawsError::Service {
                            code: "TagsPerResourceExceededLimitException",
                            status: 400,
                            message: format!("A stream can have at most {max} tags."),
                        });
                    }
                }
            }
            bounds(path, Measure::Length, min, max, object.len())?;
            for (name, item) in object {
                check_value(key, &Value::String(name.clone()), &format!("{path}.key"))?;
                check_value(entry, item, &format!("{path}.{name}"))?;
            }
            Ok(())
        }
        Shape::Struct { required, members } => {
            let Some(object) = value.as_object() else {
                return Err(wrong_type(path, "structure"));
            };
            for name in required {
                if object.get(*name).is_none_or(Value::is_null) {
                    return Err(invalid(
                        &format!("{path}.{name}"),
                        "Member must not be null",
                    ));
                }
            }
            for (name, member_shape) in members {
                match object.get(*name) {
                    Some(item) if !item.is_null() => {
                        check_value(member_shape, item, &format!("{path}.{name}"))?;
                    }
                    _ => {}
                }
            }
            Ok(())
        }
    }
}

fn enum_values(shape_name: &str) -> Option<&'static [&'static str]> {
    match shape_name {
        "ComparisonOperator" => Some(&COMPARISON_OPERATORS),
        "DefaultStorageTier" => Some(&STORAGE_TIERS),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Measure {
    Length,
    Value,
}

fn bounds(
    path: &str,
    measure: Measure,
    min: Option<usize>,
    max: Option<usize>,
    size: usize,
) -> Result<(), LawsError> {
    compare(path, measure, min, max, size)
}

fn compare<T: Ord + std::fmt::Display>(
    path: &str,
    measure: Measure,
    min: Option<T>,
    max: Option<T>,
    size: T,
) -> Result<(), LawsError> {
    let word = match measure {
        Measure::Length => "length",
        Measure::Value => "value",
    };
    if let Some(min) = min {
        if size < min {
            return Err(invalid(
                path,
                &format!("Member must have {word} greater than or equal to {min}"),
            ));
        }
    }
    if let Some(max) = max {
        if size > max {
            return Err(invalid(
                path,
                &format!("Member must have {word} less than or equal to {max}"),
            ));
        }
    }
    Ok(())
}

/// The member name a violation is reported under, as the shared checker words it:
/// everything after the operation name.
fn member_of(path: &str) -> String {
    match path.find('.') {
        Some(dot) => path[dot + 1..].replace("[]", ""),
        None => String::new(),
    }
}

fn invalid(path: &str, rule: &str) -> LawsError {
    LawsError::Service {
        code: "InvalidArgumentException",
        status: 400,
        message: format!(
            "Invalid parameter at '{}' failed to satisfy constraint: '{rule}'",
            member_of(path)
        ),
    }
}

fn wrong_type(path: &str, kind: &str) -> LawsError {
    LawsError::Service {
        code: "SerializationException",
        status: 400,
        message: format!("{} must be a {kind}.", member_of(path)),
    }
}

fn invalid_argument(message: &str) -> LawsError {
    LawsError::Service {
        code: "InvalidArgumentException",
        status: 400,
        message: message.to_string(),
    }
}

fn not_found() -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status: 404,
        message: "The requested stream is not found or not active.".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn create_stream(
    state: &KinesisVideoState,
    region: &str,
    body: &Value,
) -> Result<Response, LawsError> {
    check("CreateStream", body)?;
    let stream_name = text(body, "StreamName").unwrap_or_default();
    let key = stream_key(region, &stream_name);
    if state.streams.contains_key(&key) {
        return Err(LawsError::Service {
            code: "ResourceInUseException",
            status: 400,
            message: format!("The stream {stream_name} already exists."),
        });
    }

    let creation_time_millis = next_creation_millis(state);
    let partition = partition_for(region);
    let stream_arn = format!(
        "arn:{partition}:kinesisvideo:{region}:{}:stream/{stream_name}/{creation_time_millis}",
        account_id()
    );
    let kms_key_id = text(body, "KmsKeyId").unwrap_or_else(|| {
        format!(
            "arn:{partition}:kms:{region}:{}:{DEFAULT_KMS_ALIAS}",
            account_id()
        )
    });
    let stream = KinesisVideoStream {
        stream_name,
        stream_arn: stream_arn.clone(),
        device_name: text(body, "DeviceName"),
        media_type: text(body, "MediaType"),
        kms_key_id,
        version: new_version(),
        status: STATUS_ACTIVE.to_string(),
        creation_time_millis,
        data_retention_in_hours: body
            .get("DataRetentionInHours")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        tags: tags_of(body),
    };
    state.streams.insert(key, stream);

    Ok(rest_json::ok(json!({ "StreamARN": stream_arn })))
}

fn delete_stream(
    state: &KinesisVideoState,
    region: &str,
    body: &Value,
) -> Result<Response, LawsError> {
    check("DeleteStream", body)?;
    let stream_arn = text(body, "StreamARN").unwrap_or_default();
    let current_version = text(body, "CurrentVersion");

    let name = stream_name_of(&stream_arn).ok_or_else(|| invalid_argument("StreamARN is invalid."))?;
    let key = stream_key(region, name);
    let stored = state
        .streams
        .get(&key)
        .filter(|stream| stream.stream_arn == stream_arn)
        .map(|stream| stream.version.clone())
        .ok_or_else(not_found)?;
    if let Some(version) = current_version {
        if version != stored {
            return Err(LawsError::Service {
                code: "VersionMismatchException",
                status: 400,
                message: "The provided stream version does not match the existing stream version."
                    .to_string(),
            });
        }
    }
    state.streams.remove(&key);
    Ok(rest_json::ok(json!({})))
}

fn describe_stream(
    state: &KinesisVideoState,
    region: &str,
    body: &Value,
) -> Result<Response, LawsError> {
    check("DescribeStream", body)?;
    let name = text(body, "StreamName");
    let arn = text(body, "StreamARN");
    if name.is_some() == arn.is_some() {
        return Err(invalid_argument(
            "One of StreamName or StreamARN must be provided, but not both.",
        ));
    }

    let stream = match (name, arn) {
        (Some(name), _) => state
            .streams
            .get(&stream_key(region, &name))
            .map(|stream| stream.clone())
            .ok_or_else(not_found)?,
        (None, Some(arn)) => {
            let name = stream_name_of(&arn).ok_or_else(|| invalid_argument("StreamARN is invalid."))?;
            state
                .streams
                .get(&stream_key(region, name))
                .filter(|stream| stream.stream_arn == arn)
                .map(|stream| stream.clone())
                .ok_or_else(not_found)?
        }
        (None, None) => unreachable!("one of the two identifiers is present"),
    };

    Ok(rest_json::ok(json!({ "StreamInfo": stream_info(&stream) })))
}

fn list_streams(
    state: &KinesisVideoState,
    region: &str,
    body: &Value,
) -> Result<Response, LawsError> {
    check("ListStreams", body)?;
    let limit = body
        .get("MaxResults")
        .and_then(Value::as_i64)
        .map_or(DEFAULT_LIST_RESULTS, |value| value as usize);
    let prefix = body
        .get("StreamNameCondition")
        .and_then(|condition| condition.get("ComparisonValue"))
        .and_then(Value::as_str);
    let after = decode_cursor(body.get("NextToken").and_then(Value::as_str))?;

    let region_prefix = format!("{region}::");
    let mut streams: Vec<KinesisVideoStream> = state
        .streams
        .iter()
        .filter(|entry| entry.key().starts_with(&region_prefix))
        .map(|entry| entry.value().clone())
        .filter(|stream| prefix.is_none_or(|prefix| stream.stream_name.starts_with(prefix)))
        .filter(|stream| after.as_ref().is_none_or(|after| stream.stream_name > *after))
        .collect();
    streams.sort_by(|left, right| left.stream_name.cmp(&right.stream_name));

    let mut response = Map::new();
    let page: &[KinesisVideoStream] = if streams.len() <= limit {
        &streams
    } else {
        &streams[..limit]
    };
    response.insert(
        "StreamInfoList".to_string(),
        Value::Array(page.iter().map(stream_info).collect()),
    );
    if streams.len() > limit {
        if let Some(last) = page.last() {
            response.insert(
                "NextToken".to_string(),
                Value::String(encode_cursor(&last.stream_name)),
            );
        }
    }
    Ok(rest_json::ok(Value::Object(response)))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn parse(body: &Bytes) -> Result<Value, LawsError> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    let parsed: Value = serde_json::from_slice(body).map_err(|_| serialization())?;
    if !parsed.is_object() {
        return Err(serialization());
    }
    Ok(parsed)
}

fn serialization() -> LawsError {
    LawsError::Service {
        code: "SerializationException",
        status: 400,
        message: "The request could not be parsed as valid JSON.".to_string(),
    }
}

fn text(body: &Value, field: &str) -> Option<String> {
    body.get(field)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn tags_of(body: &Value) -> BTreeMap<String, String> {
    body.get("Tags")
        .and_then(Value::as_object)
        .map(|object| {
            object
                .iter()
                .filter_map(|(name, value)| value.as_str().map(|v| (name.clone(), v.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn stream_key(region: &str, stream_name: &str) -> String {
    format!("{region}::{stream_name}")
}

fn next_creation_millis(state: &KinesisVideoState) -> i64 {
    let mut last = state
        .last_creation_millis
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let now = chrono::Utc::now().timestamp_millis();
    let next = now.max(*last + 1);
    *last = next;
    next
}

fn new_version() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..20].to_string()
}

fn partition_for(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "aws-cn"
    } else if region.starts_with("us-gov-") {
        "aws-us-gov"
    } else if region.starts_with("us-isob-") {
        "aws-iso-b"
    } else if region.starts_with("us-iso-") {
        "aws-iso"
    } else {
        "aws"
    }
}

/// The stream name a `stream/<name>/<millis>` resource carries; empty for any
/// other resource, so a stale ARN cannot name a live stream.
fn stream_name_of(stream_arn: &str) -> Option<&str> {
    let rest = stream_arn.strip_prefix("arn:")?;
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() != 5 || parts[1] != "kinesisvideo" {
        return None;
    }
    let segments: Vec<&str> = parts[4].split('/').collect();
    if segments.len() != 3
        || segments[0] != "stream"
        || segments[2].is_empty()
        || !segments[2].chars().all(|c| c.is_ascii_digit())
        || !Pattern::Name.matches(segments[1])
    {
        return None;
    }
    Some(segments[1])
}

fn stream_info(stream: &KinesisVideoStream) -> Value {
    let mut info = Map::new();
    if let Some(device_name) = &stream.device_name {
        info.insert("DeviceName".to_string(), json!(device_name));
    }
    info.insert("StreamName".to_string(), json!(stream.stream_name));
    info.insert("StreamARN".to_string(), json!(stream.stream_arn));
    if let Some(media_type) = &stream.media_type {
        info.insert("MediaType".to_string(), json!(media_type));
    }
    info.insert("KmsKeyId".to_string(), json!(stream.kms_key_id));
    info.insert("Version".to_string(), json!(stream.version));
    info.insert("Status".to_string(), json!(stream.status));
    info.insert(
        "CreationTime".to_string(),
        json!(stream.creation_time_millis as f64 / 1000.0),
    );
    info.insert(
        "DataRetentionInHours".to_string(),
        json!(stream.data_retention_in_hours),
    );
    Value::Object(info)
}

/// The token names the last stream of the previous page, not its position, so a
/// stream created or deleted between two pages does not shift the next page past
/// a stream that was never returned.
fn decode_cursor(token: Option<&str>) -> Result<Option<String>, LawsError> {
    let Some(token) = token.filter(|token| !token.is_empty()) else {
        return Ok(None);
    };
    let invalid = || invalid_argument("The NextToken provided is not valid.");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(token)
        .map_err(|_| invalid())?;
    let name = String::from_utf8(decoded).map_err(|_| invalid())?;
    if !Pattern::Name.matches(&name) {
        return Err(invalid());
    }
    Ok(Some(name))
}

fn encode_cursor(stream_name: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(stream_name.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGION: &str = "us-east-1";

    fn state() -> KinesisVideoState {
        KinesisVideoState::default()
    }

    fn code<T>(result: Result<T, LawsError>) -> String {
        match result {
            Ok(_) => "OK".to_string(),
            Err(err) => err.error_code().to_string(),
        }
    }

    fn body(response: Response) -> Value {
        let bytes = futures_body(response);
        serde_json::from_slice(&bytes).expect("a JSON body")
    }

    fn body_of(result: Result<Response, LawsError>) -> Value {
        body(result.expect("a successful response"))
    }

    fn futures_body(response: Response) -> Vec<u8> {
        use http_body_util::BodyExt;
        let collected = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(response.into_body().collect())
            .expect("a body");
        collected.to_bytes().to_vec()
    }

    fn create(state: &KinesisVideoState, value: Value) -> Result<Response, LawsError> {
        create_stream(state, REGION, &parse_body(value))
    }

    fn describe(state: &KinesisVideoState, value: Value) -> Result<Response, LawsError> {
        describe_stream(state, REGION, &parse_body(value))
    }

    fn list(state: &KinesisVideoState, value: Value) -> Result<Response, LawsError> {
        list_streams(state, REGION, &parse_body(value))
    }

    fn delete(state: &KinesisVideoState, value: Value) -> Result<Response, LawsError> {
        delete_stream(state, REGION, &parse_body(value))
    }

    fn parse_body(value: Value) -> Value {
        parse(&Bytes::from(serde_json::to_vec(&value).unwrap())).expect("a valid body")
    }

    fn arn_of(state: &KinesisVideoState, value: Value) -> String {
        body(create(state, value).expect("a created stream"))["StreamARN"]
            .as_str()
            .expect("an ARN")
            .to_string()
    }

    #[test]
    fn a_created_stream_reads_back_with_its_defaults() {
        let state = state();
        let arn = arn_of(&state, json!({ "StreamName": "camera-1" }));
        let parts: Vec<&str> = arn.split(':').collect();
        assert_eq!(parts[0], "arn");
        assert_eq!(parts[2], "kinesisvideo");
        assert_eq!(parts[3], REGION);
        assert_eq!(parts[4], "000000000000");
        let resource: Vec<&str> = parts[5].split('/').collect();
        assert_eq!(resource[0], "stream");
        assert_eq!(resource[1], "camera-1");
        assert_eq!(resource[2].len(), 13);
        assert!(resource[2].chars().all(|c| c.is_ascii_digit()));

        let info = body_of(describe(&state, json!({ "StreamName": "camera-1" })))["StreamInfo"].clone();
        assert_eq!(info["StreamARN"], json!(arn));
        assert_eq!(info["Status"], json!("ACTIVE"));
        assert_eq!(info["Version"].as_str().unwrap().len(), 20);
        assert!(info["Version"]
            .as_str()
            .unwrap()
            .chars()
            .all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            info["KmsKeyId"],
            json!(format!("arn:aws:kms:{REGION}:000000000000:alias/aws/kinesisvideo"))
        );
        assert_eq!(info["DataRetentionInHours"], json!(0));
        assert!(info["CreationTime"].as_f64().unwrap() > 0.0);
        assert!(info.get("DeviceName").is_none());
        assert!(info.get("MediaType").is_none());
    }

    #[test]
    fn optional_members_round_trip() {
        let state = state();
        arn_of(
            &state,
            json!({
                "StreamName": "camera-1",
                "DeviceName": "front-door",
                "MediaType": "video/h264",
                "KmsKeyId": "alias/mine",
                "DataRetentionInHours": 24,
                "Tags": { "env": "test" },
                "StreamStorageConfiguration": { "DefaultStorageTier": "WARM" }
            }),
        );
        let info = body_of(describe(&state, json!({ "StreamName": "camera-1" })))["StreamInfo"].clone();
        assert_eq!(info["DeviceName"], json!("front-door"));
        assert_eq!(info["MediaType"], json!("video/h264"));
        assert_eq!(info["KmsKeyId"], json!("alias/mine"));
        assert_eq!(info["DataRetentionInHours"], json!(24));
        assert!(info.get("Tags").is_none(), "tags are stored, not returned");
    }

    #[test]
    fn a_name_is_taken_once_per_region() {
        let state = state();
        create(&state, json!({ "StreamName": "camera-1" })).expect("created");
        assert_eq!(
            code(create(&state, json!({ "StreamName": "camera-1" }))),
            "ResourceInUseException"
        );
        create_stream(&state, "eu-west-1", &parse_body(json!({ "StreamName": "camera-1" })))
            .expect("another region");
    }

    #[test]
    fn create_checks_the_modeled_members() {
        let state = state();
        assert_eq!(code(create(&state, json!({}))), "InvalidArgumentException");
        assert_eq!(
            code(create(&state, json!({ "StreamName": "has space" }))),
            "InvalidArgumentException"
        );
        assert_eq!(
            code(create(&state, json!({ "StreamName": "n".repeat(257) }))),
            "InvalidArgumentException"
        );
        assert_eq!(
            code(create(&state, json!({ "StreamName": "n", "DeviceName": "bad name" }))),
            "InvalidArgumentException"
        );
        assert_eq!(
            code(create(&state, json!({ "StreamName": "n", "MediaType": "nope" }))),
            "InvalidArgumentException"
        );
        assert_eq!(
            code(create(&state, json!({ "StreamName": "n", "DataRetentionInHours": -1 }))),
            "InvalidArgumentException"
        );
        assert_eq!(
            code(create(&state, json!({ "StreamName": 123 }))),
            "SerializationException"
        );
        assert_eq!(
            code(create(&state, json!({ "StreamName": "n", "DataRetentionInHours": "24" }))),
            "SerializationException"
        );
        assert_eq!(
            code(create(&state, json!({ "StreamName": "n", "Tags": [] }))),
            "SerializationException"
        );
        assert_eq!(
            code(create(
                &state,
                json!({ "StreamName": "n", "StreamStorageConfiguration": {} })
            )),
            "InvalidArgumentException"
        );
        assert_eq!(
            code(create(
                &state,
                json!({
                    "StreamName": "n",
                    "StreamStorageConfiguration": { "DefaultStorageTier": "COLD" }
                })
            )),
            "InvalidArgumentException"
        );
    }

    #[test]
    fn more_than_fifty_tags_has_its_own_code() {
        let state = state();
        let tags: Map<String, Value> = (0..51)
            .map(|index| (format!("k{index}"), json!("v")))
            .collect();
        assert_eq!(
            code(create(&state, json!({ "StreamName": "n", "Tags": tags }))),
            "TagsPerResourceExceededLimitException"
        );
    }

    #[test]
    fn a_violation_names_the_member_and_the_rule() {
        let err = create(&state(), json!({ "StreamName": "has space" })).err().unwrap();
        assert_eq!(
            err.to_string(),
            "Invalid parameter at 'StreamName' failed to satisfy constraint: \
             'must satisfy regular expression '[a-zA-Z0-9_.-]+''"
        );
        let err = create(&state(), json!({ "StreamName": 1 })).err().unwrap();
        assert_eq!(err.to_string(), "StreamName must be a string.");
        let err = create(&state(), json!({})).err().unwrap();
        assert_eq!(
            err.to_string(),
            "Invalid parameter at 'StreamName' failed to satisfy constraint: \
             'Member must not be null'"
        );
    }

    #[test]
    fn describe_accepts_one_identifier_and_they_agree() {
        let state = state();
        let arn = arn_of(&state, json!({ "StreamName": "camera-1" }));
        let by_name = body_of(describe(&state, json!({ "StreamName": "camera-1" })));
        let by_arn = body_of(describe(&state, json!({ "StreamARN": arn })));
        assert_eq!(by_name, by_arn);

        assert_eq!(
            code(describe(&state, json!({}))),
            "InvalidArgumentException"
        );
        assert_eq!(
            code(describe(&state, json!({ "StreamName": "camera-1", "StreamARN": arn }))),
            "InvalidArgumentException"
        );
        assert_eq!(
            code(describe(&state, json!({ "StreamName": "absent" }))),
            "ResourceNotFoundException"
        );
        assert_eq!(
            code(describe(&state, json!({
                "StreamARN": format!("arn:aws:kinesisvideo:{REGION}:000000000000:stream/absent/1")
            }))),
            "ResourceNotFoundException"
        );
    }

    #[test]
    fn delete_removes_the_stream_and_its_arn_does_not_come_back() {
        let state = state();
        let arn = arn_of(&state, json!({ "StreamName": "camera-1" }));
        body(delete(&state, json!({ "StreamARN": arn.clone() })).expect("deleted"));
        assert_eq!(
            code(describe(&state, json!({ "StreamName": "camera-1" }))),
            "ResourceNotFoundException"
        );
        assert_eq!(
            code(delete(&state, json!({ "StreamARN": arn.clone() }))),
            "ResourceNotFoundException"
        );

        let recreated = arn_of(&state, json!({ "StreamName": "camera-1" }));
        assert_ne!(recreated, arn);
        assert_eq!(
            code(describe(&state, json!({ "StreamARN": arn }))),
            "ResourceNotFoundException"
        );
        describe(&state, json!({ "StreamARN": recreated })).expect("the new stream");
    }

    #[test]
    fn delete_checks_the_version() {
        let state = state();
        let arn = arn_of(&state, json!({ "StreamName": "camera-1" }));
        let version = body_of(describe(&state, json!({ "StreamARN": arn.clone() })))["StreamInfo"]["Version"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            code(delete(&state, json!({ "StreamARN": arn.clone(), "CurrentVersion": "wrong" }))),
            "VersionMismatchException"
        );
        body(delete(&state, json!({ "StreamARN": arn, "CurrentVersion": version })).expect("deleted"));
        assert_eq!(state.streams.len(), 0);
    }

    #[test]
    fn delete_rejects_a_foreign_arn() {
        let state = state();
        arn_of(&state, json!({ "StreamName": "camera-1" }));
        assert_eq!(
            code(delete(&state, json!({
                "StreamARN": "arn:aws:kinesisvideo:us-east-1:000000000000:channel/camera-1/1"
            }))),
            "InvalidArgumentException"
        );
        assert_eq!(code(delete(&state, json!({}))), "InvalidArgumentException");
    }

    fn three_streams(state: &KinesisVideoState) {
        for name in ["camera-1", "camera-2", "camera-3"] {
            arn_of(state, json!({ "StreamName": name }));
        }
    }

    #[test]
    fn list_returns_the_region_sorted() {
        let state = state();
        three_streams(&state);
        arn_of(&state, json!({ "StreamName": "other" }));
        create_stream(&state, "eu-west-1", &parse_body(json!({ "StreamName": "camera-0" })))
            .expect("another region");

        let response = body_of(list(&state, json!({})));
        let names: Vec<&str> = response["StreamInfoList"]
            .as_array()
            .unwrap()
            .iter()
            .map(|info| info["StreamName"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["camera-1", "camera-2", "camera-3", "other"]);
        assert!(response.get("NextToken").is_none());
        let first = &response["StreamInfoList"][0];
        for field in [
            "StreamName",
            "StreamARN",
            "KmsKeyId",
            "Version",
            "Status",
            "CreationTime",
            "DataRetentionInHours",
        ] {
            assert!(first.get(field).is_some(), "{field} is part of StreamInfo");
        }
    }

    #[test]
    fn list_filters_by_name_prefix() {
        let state = state();
        three_streams(&state);
        let response = body_of(list(
            &state,
            json!({
                "StreamNameCondition": {
                    "ComparisonOperator": "BEGINS_WITH",
                    "ComparisonValue": "camera-2"
                }
            }),
        ));
        assert_eq!(response["StreamInfoList"].as_array().unwrap().len(), 1);
        assert_eq!(
            code(list(
                &state,
                json!({ "StreamNameCondition": { "ComparisonOperator": "ENDS_WITH" } })
            )),
            "InvalidArgumentException"
        );
    }

    #[test]
    fn list_pages_on_the_last_name_page() {
        let state = state();
        three_streams(&state);
        let first = body_of(list(&state, json!({ "MaxResults": 2 })));
        assert_eq!(first["StreamInfoList"].as_array().unwrap().len(), 2);
        let token = first["NextToken"].as_str().unwrap().to_string();

        let second = body_of(list(&state, json!({ "MaxResults": 2, "NextToken": token.clone() })));
        assert_eq!(second["StreamInfoList"].as_array().unwrap().len(), 1);
        assert_eq!(second["StreamInfoList"][0]["StreamName"], json!("camera-3"));
        assert!(second.get("NextToken").is_none());

        // A stream created before the cursor is not returned again.
        arn_of(&state, json!({ "StreamName": "camera-0" }));
        let resumed = body_of(list(&state, json!({ "NextToken": token })));
        assert_eq!(resumed["StreamInfoList"][0]["StreamName"], json!("camera-3"));

        // Deleting the cursor stream still resumes after its name.
        let cursor = body_of(list(&state, json!({ "MaxResults": 2 })))["NextToken"]
            .as_str()
            .unwrap()
            .to_string();
        let arn = body_of(describe(&state, json!({ "StreamName": "camera-2" })))["StreamInfo"]["StreamARN"]
            .as_str()
            .unwrap()
            .to_string();
        delete(&state, json!({ "StreamARN": arn })).expect("deleted");
        let resumed = body_of(list(&state, json!({ "NextToken": cursor })));
        let names: Vec<&str> = resumed["StreamInfoList"]
            .as_array()
            .unwrap()
            .iter()
            .map(|info| info["StreamName"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["camera-3"]);
    }

    #[test]
    fn list_checks_its_cursor_and_limit() {
        let state = state();
        three_streams(&state);
        assert_eq!(
            code(list(&state, json!({ "MaxResults": 0 }))),
            "InvalidArgumentException"
        );
        assert_eq!(
            code(list(&state, json!({ "MaxResults": 10001 }))),
            "InvalidArgumentException"
        );
        assert_eq!(
            code(list(&state, json!({ "MaxResults": "2" }))),
            "SerializationException"
        );
        assert_eq!(
            code(list(&state, json!({ "NextToken": "!!!" }))),
            "InvalidArgumentException"
        );
        let not_a_name = base64::engine::general_purpose::STANDARD.encode(b"has space");
        assert_eq!(
            code(list(&state, json!({ "NextToken": not_a_name }))),
            "InvalidArgumentException"
        );
    }

    #[test]
    fn a_body_that_is_not_a_json_object_is_a_serialization_error() {
        assert_eq!(
            code(parse(&Bytes::from_static(b"[1,2]"))),
            "SerializationException"
        );
        assert_eq!(
            code(parse(&Bytes::from_static(b"{"))),
            "SerializationException"
        );
        assert_eq!(parse(&Bytes::new()).unwrap(), json!({}));
    }

    #[test]
    fn an_arn_of_a_deleted_stream_cannot_read_a_newer_one() {
        let state = state();
        let arn = arn_of(&state, json!({ "StreamName": "camera-1" }));
        body(delete(&state, json!({ "StreamARN": arn.clone() })).expect("deleted"));
        arn_of(&state, json!({ "StreamName": "camera-1" }));
        assert_eq!(
            code(describe(&state, json!({ "StreamARN": arn }))),
            "ResourceNotFoundException"
        );
    }
}
