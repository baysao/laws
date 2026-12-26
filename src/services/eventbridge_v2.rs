//! EventBridge V2 (`eventsv2`): event buses, resource policies and tags, over
//! Smithy RPC v2 CBOR on `/service/AWSEventsV2/operation/{Op}`.
//!
//! The service's error shapes travel as `__type` holding the full namespace
//! and the text in `Message`, and its timestamps are members whose name does
//! not end in `Timestamp`, so this module writes both itself instead of using
//! the shared CBOR response helpers. Members whose name starts with `_` are
//! laws' own and never leave the service.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use rand::RngExt;
use serde_json::{json, Map, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::cbor;
use crate::services::kms::KmsState;
use crate::services::secretsmanager::SecretsManagerState;

#[path = "eventbridge_v2_events.rs"]
mod eventbridge_v2_events;

const ERROR_NAMESPACE: &str = "com.amazon.nexus.v20250515.exceptions#";

/// The modeled error shapes, each with the one member `Message`.
const MODELED_ERRORS: &[&str] = &[
    "AccessDeniedException",
    "ConcurrentModificationException",
    "ConflictException",
    "IdempotentParameterMismatchException",
    "InternalException",
    "InvalidInputException",
    "InvalidStateException",
    "LimitExceededException",
    "PolicyLengthExceededException",
    "PublicPolicyException",
    "ResourceAlreadyExistsException",
    "ResourceInUseException",
    "ResourceNotFoundException",
    "SchemaRegistryUnavailableException",
    "ThrottlingException",
];

/// Response members the model types as timestamps.
const TIMESTAMP_MEMBERS: &[&str] = &[
    "CreationTime",
    "LastModifiedTime",
    "RetentionWindowStartTime",
    "StartingPoint",
    "EndPoint",
];

const MAX_TAGS: usize = 200;
const MAX_STORED_TAGS: usize = 50;

const DEFAULT_POLICY: &str = "default";
const AWS_RAM_POLICY: &str = "AWS_RAM";
const NO_POLICY: &str = "NO_POLICY";

const POLICY_CONFLICT: &str = "The resource policy revision does not match ExpectedRevisionId, or the event bus \
     was recreated since that revision was read. Re-read the policy and re-evaluate before retrying. A recent \
     policy change can take up to a minute to be reflected on all endpoints, so a read taken immediately after \
     one may still return the earlier revision.";

// ---------------------------------------------------------------------------
// Domain
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct Bus {
    pub name: String,
    pub arn: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub kms_key_identifier: Option<String>,
    #[serde(default)]
    pub retention_period_in_days: Option<i64>,
    pub state: String,
    /// Epoch milliseconds.
    pub creation_time: i64,
    /// Epoch milliseconds.
    pub last_modified_time: i64,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub _client_token: Option<String>,
    /// The create request without its client token, which a retry must repeat.
    #[serde(default)]
    pub _create_request: Option<String>,
    #[serde(default)]
    pub _sequence_number: i64,
    #[serde(default)]
    pub policy_document: Option<String>,
    #[serde(default)]
    pub policy_revision_id: Option<String>,
}

#[derive(Clone)]
pub struct EventBridgeV2State {
    /// Buses by "{region}::{name}".
    pub buses: Arc<PersistedDashMap<Bus>>,
    /// Read to refuse a bus's KMS key; `None` skips that check.
    pub kms: Option<Arc<KmsState>>,
    /// Subscribers by "{region}::{bus}::{name}", or under an orphan key once the bus is deleted.
    pub subscribers: Arc<PersistedDashMap<eventbridge_v2_events::Subscriber>>,
    /// Event sources by "{region}::{name}".
    pub sources: Arc<PersistedDashMap<eventbridge_v2_events::EventSource>>,
    /// The events each bus retains, by "{busArn}::{sequenceNumber}".
    pub retained: Arc<PersistedDashMap<eventbridge_v2_events::RetainedEvent>>,
    /// The deduplication key each bus saw in the last five minutes; in memory only.
    dedup: Arc<Mutex<BTreeMap<String, Vec<eventbridge_v2_events::Seen>>>>,
    /// The secret of each webhook event source lives here.
    pub secrets: Arc<SecretsManagerState>,
    /// Milliseconds since the epoch; tests inject their own.
    pub clock: eventbridge_v2_events::Clock,
}

impl EventBridgeV2State {
    pub fn new(
        db: &Option<Arc<SqliteStore>>,
        kms: Option<Arc<KmsState>>,
        secrets: Arc<SecretsManagerState>,
    ) -> Self {
        Self {
            buses: Arc::new(PersistedDashMap::new("eventbridgev2_buses", db)),
            kms,
            subscribers: Arc::new(PersistedDashMap::new("eventbridgev2_subscribers", db)),
            sources: Arc::new(PersistedDashMap::new("eventbridgev2_event_sources", db)),
            retained: Arc::new(PersistedDashMap::new("eventbridgev2_retained_events", db)),
            dedup: Arc::new(Mutex::new(BTreeMap::new())),
            secrets,
            clock: Arc::new(|| chrono::Utc::now().timestamp_millis()),
        }
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<EventBridgeV2State>) -> Router {
    Router::new()
        .route(
            "/service/AWSEventsV2/operation/{action}",
            post(handle_cbor),
        )
        .with_state(state)
}

async fn handle_cbor(
    State(state): State<Arc<EventBridgeV2State>>,
    Path(action): Path<String>,
    body: Bytes,
) -> Response {
    handle_request(&state, &action, &body)
}

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn handle_request(state: &EventBridgeV2State, action: &str, body: &[u8]) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    match cbor::decode(body).and_then(|request| operation(state, action, &request)) {
        Ok(out) => wire_response(StatusCode::OK, &out),
        Err(e) => error_response(&e),
    }
}

fn wire_response(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [
            ("content-type", "application/cbor"),
            ("smithy-protocol", "rpc-v2-cbor"),
        ],
        encode_wire(body),
    )
        .into_response()
}

fn error_response(err: &LawsError) -> Response {
    let (code, message) = match err {
        LawsError::Service { code, message, .. } => (*code, Some(message.clone())),
        other => (other.error_code(), Some(other.to_string())),
    };
    let mut body = Map::new();
    if MODELED_ERRORS.contains(&code) {
        body.insert("__type".into(), json!(format!("{ERROR_NAMESPACE}{code}")));
        if let Some(message) = message.filter(|message| !message.is_empty()) {
            body.insert("Message".into(), Value::String(message));
        }
    } else {
        body.insert("__type".into(), json!(code));
        if let Some(message) = message.filter(|message| !message.is_empty()) {
            body.insert("message".into(), Value::String(message));
        }
    }
    wire_response(crate::protocol::status_for_error(err), &Value::Object(body))
}

/// Encodes a response, writing every timestamp member as a CBOR time (tag 1).
fn encode_wire(value: &Value) -> Vec<u8> {
    fn head(out: &mut Vec<u8>, major: u8, n: usize) {
        let major = major << 5;
        if n < 24 {
            out.push(major | n as u8);
        } else if n <= u8::MAX as usize {
            out.extend([major | 24, n as u8]);
        } else if n <= u16::MAX as usize {
            out.push(major | 25);
            out.extend((n as u16).to_be_bytes());
        } else {
            out.push(major | 26);
            out.extend((n as u32).to_be_bytes());
        }
    }
    fn write(out: &mut Vec<u8>, value: &Value) {
        match value {
            Value::Array(items) => {
                head(out, 4, items.len());
                for item in items {
                    write(out, item);
                }
            }
            Value::Object(map) => {
                head(out, 5, map.len());
                for (key, item) in map {
                    out.extend(cbor::encode(&Value::String(key.clone())));
                    if TIMESTAMP_MEMBERS.contains(&key.as_str()) && item.is_number() {
                        out.push(0xc1);
                    }
                    write(out, item);
                }
            }
            _ => out.extend(cbor::encode(value)),
        }
    }
    let mut out = Vec::new();
    write(&mut out, value);
    out
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

pub fn operation(
    state: &EventBridgeV2State,
    action: &str,
    request: &Value,
) -> Result<Value, LawsError> {
    match action {
        "CreateEventBus" => create_event_bus(state, request).map(|bus| bus_shape(&bus)),
        "DescribeEventBus" => describe_event_bus(state, request),
        "DeleteEventBus" => delete_event_bus(state, request).map(|()| json!({})),
        "ListEventBuses" => list_event_buses(state, request),
        "UpdateEventBus" => update_event_bus(state, request),
        "TagResource" => tag_resource(state, request).map(|()| json!({})),
        "UntagResource" => untag_resource(state, request).map(|()| json!({})),
        "ListTagsForResource" => list_tags_for_resource(state, request),
        "PutResourcePolicy" => put_resource_policy(state, request).map(|p| policy_identity(&p)),
        "GetResourcePolicy" => get_resource_policy(state, request).map(|p| {
            json!({
                "ResourceArn": p.resource_arn,
                "PolicyDocument": p.policy_document,
                "PolicyName": p.policy_name,
                "RevisionId": p.revision_id,
            })
        }),
        "ListResourcePolicies" => list_resource_policies(state, request).map(|list| {
            json!({ "PolicySummaries": list.iter().map(policy_summary).collect::<Vec<_>>() })
        }),
        "DeleteResourcePolicy" => delete_resource_policy(state, request).map(|removed| match removed {
            Some(revision) => json!({ "RevisionId": revision }),
            None => json!({}),
        }),
        // Subscribers, event sources and events, or `UnsupportedOperation` for anything else.
        other => eventbridge_v2_events::operation(state, other, request),
    }
}

// ---------------------------------------------------------------------------
// Event buses
// ---------------------------------------------------------------------------

fn create_event_bus(state: &EventBridgeV2State, request: &Value) -> Result<Bus, LawsError> {
    let name = require_name(request)?;
    let description = optional_description(request)?;
    let kms_key_identifier = optional_kms_key_identifier(request)?;
    let retention_period_in_days = optional_retention_period_in_days(request)?;
    let tags = read_tags(&request["Tags"])?;
    let client_token = optional_client_token(request)?;
    let create_request = without_client_token(request);
    refuse_reserved_tag_keys(tags.keys().map(String::as_str))?;
    require_bus_key(state, kms_key_identifier.as_deref())?;

    let in_region = buses_in_region(state);
    // AWS answers the tag limit, not the mismatch, for a token an earlier create used for another name.
    if let Some(token) = &client_token {
        if in_region
            .iter()
            .any(|bus| bus._client_token.as_deref() == Some(token.as_str()) && bus.name != name)
        {
            require_stored_tag_limit(tags.len())?;
        }
    }
    if let Some(token) = &client_token {
        if let Some(bus) = in_region
            .iter()
            .find(|bus| bus._client_token.as_deref() == Some(token.as_str()))
        {
            if bus._create_request.as_deref() != Some(create_request.as_str()) {
                return Err(invalid_input(&format!(
                    "ClientToken {token} was used with a different request."
                ))
                .with_code("IdempotentParameterMismatchException")
                .with_status(409));
            }
            return Ok(bus.clone());
        }
    }
    let key = storage_key(name);
    if state.buses.get(&key).is_some() {
        return Err(invalid_input("Resource already exists")
            .with_code("ResourceAlreadyExistsException")
            .with_status(409));
    }
    require_stored_tag_limit(tags.len())?;

    let now = now_millis();
    let bus = Bus {
        name: name.to_string(),
        arn: format!(
            "arn:aws:events:{}:{}:event-busv2/{}/{}",
            region(),
            account_id(),
            name,
            new_id()
        ),
        description,
        kms_key_identifier,
        retention_period_in_days,
        state: "ACTIVE".into(),
        creation_time: now,
        last_modified_time: now,
        tags,
        _client_token: client_token,
        _create_request: Some(create_request),
        _sequence_number: 0,
        policy_document: None,
        policy_revision_id: None,
    };
    state.buses.insert(key.to_string(), bus.clone());
    Ok(bus)
}

fn describe_event_bus(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    let bus = require_event_bus(state, require_text(request, "EventBusArn")?)?;
    let mut response = bus_shape(&bus);
    response["LastModifiedTime"] = epoch_seconds(bus.last_modified_time);
    Ok(response)
}

fn update_event_bus(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    check_shapes("UpdateEventBus", request)?;
    let event_bus_arn = text(request, "EventBusArn")?.unwrap_or_default();
    check_own_bus(&event_bus_arn)?;
    let bus = require_bus_by_name(state, &event_bus_arn)?;
    let description = text(request, "Description")?;
    let encryption = match request.get("EncryptionConfiguration") {
        None | Some(Value::Null) => None,
        Some(Value::Object(encryption)) => Some(encryption.clone()),
        Some(_) => return Err(invalid_input("EncryptionConfiguration must be a structure.")),
    };
    let kms_key_identifier = match &encryption {
        Some(encryption) => {
            let encryption = Value::Object(encryption.clone());
            text(&encryption, "KmsKeyIdentifier")?.map(str::to_string)
        }
        None => None,
    };
    let retention = request
        .get("StorageConfiguration")
        .and_then(|s| s.get("RetentionPeriodInDays"));
    require_bus_key(state, kms_key_identifier.as_deref())?;

    let mut changed = bus.clone();
    let mut modified = false;
    if let Some(description) = description {
        if description != bus.description.clone().unwrap_or_default() {
            changed.description = Some(description.to_string());
            modified = true;
        }
    }
    if let Some(key) = kms_key_identifier {
        if key != bus.kms_key_identifier.clone().unwrap_or_default() {
            changed.kms_key_identifier = (!key.is_empty()).then(|| key.clone());
            modified = true;
        }
    }
    if let Some(days) = retention.filter(|d| !d.is_null()) {
        let days = days.as_i64().unwrap_or_default();
        if days != bus.retention_period_in_days.unwrap_or(1) {
            changed.retention_period_in_days = Some(days);
            modified = true;
        }
    }
    let bus = if modified {
        changed.last_modified_time = now_millis();
        state.buses.insert(storage_key(&bus.name), changed.clone());
        changed
    } else {
        bus
    };

    let mut response = json!({ "EventBusArn": bus.arn, "Name": bus.name });
    if let Some(description) = bus.description.clone().filter(|d| !d.is_empty()) {
        response["Description"] = Value::String(description);
    }
    match &encryption {
        Some(encryption) if !encryption.is_empty() => {
            response["EncryptionConfiguration"] =
                json!({ "KmsKeyIdentifier": encryption["KmsKeyIdentifier"] });
        }
        _ => {
            if let Some(key) = bus.kms_key_identifier.clone().filter(|k| !k.is_empty()) {
                response["EncryptionConfiguration"] = json!({ "KmsKeyIdentifier": key });
            }
        }
    }
    set_storage_configuration(&mut response, &bus);
    response["State"] = Value::String(bus.state.clone());
    response["LastModifiedTime"] = epoch_seconds(bus.last_modified_time);
    Ok(response)
}

fn delete_event_bus(state: &EventBridgeV2State, request: &Value) -> Result<(), LawsError> {
    let bus = require_event_bus(state, require_text(request, "EventBusArn")?)?;
    eventbridge_v2_events::bus_delete_guard(state, &bus)?;
    eventbridge_v2_events::orphan_subscribers(state, &bus);
    state.buses.remove(&storage_key(&bus.name));
    eventbridge_v2_events::forget_bus(state, &bus.arn);
    Ok(())
}

fn list_event_buses(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    let name_prefix = optional_name_prefix(request)?;
    let account = text(request, "EventBusAccountId")?;
    if let Some(account) = account {
        if !(account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit())) {
            return Err(invalid_input("EventBusAccountId must be 12 digits."));
        }
    }
    let mut listed = if account.is_some_and(|a| a != account_id()) {
        Vec::new()
    } else {
        buses_in_region(state)
    };
    listed.retain(|bus| name_prefix.is_none_or(|p| bus.name.starts_with(p)));
    listed.sort_by(|a, b| a.name.cmp(&b.name));

    let limit = max_results(request)?;
    let next_token = next_token(request)?;
    let (page, page_token) = paginate(&listed, limit, next_token.as_deref(), "event-busv2")?;

    let buses: Vec<Value> = page
        .iter()
        .map(|bus| {
            let mut summary = json!({ "Name": bus.name, "EventBusArn": bus.arn });
            if let Some(description) = &bus.description {
                summary["Description"] = Value::String(description.clone());
            }
            summary["CreationTime"] = epoch_seconds(bus.creation_time);
            summary["LastModifiedTime"] = epoch_seconds(bus.last_modified_time);
            summary["State"] = Value::String(bus.state.clone());
            summary["EventBusAccountId"] = json!(arn_account(&bus.arn).unwrap_or_default());
            summary
        })
        .collect();
    let mut response = json!({ "EventBuses": buses });
    if let Some(token) = page_token {
        response["NextToken"] = Value::String(token);
    }
    Ok(response)
}

/// The members `CreateEventBus` and `DescribeEventBus` both answer with.
fn bus_shape(bus: &Bus) -> Value {
    let mut response = json!({ "EventBusArn": bus.arn, "Name": bus.name });
    if let Some(description) = &bus.description {
        response["Description"] = Value::String(description.clone());
    }
    if let Some(key) = &bus.kms_key_identifier {
        response["EncryptionConfiguration"] = json!({ "KmsKeyIdentifier": key });
    }
    set_storage_configuration(&mut response, bus);
    response["State"] = Value::String(bus.state.clone());
    response["CreationTime"] = epoch_seconds(bus.creation_time);
    response
}

fn set_storage_configuration(response: &mut Value, bus: &Bus) {
    // The retention window opens at the later of the bus's creation and one retention period ago.
    let days = bus.retention_period_in_days.unwrap_or(1).max(1);
    let cutoff = now_millis() - days * 86_400_000;
    response["StorageConfiguration"] = json!({
        "RetentionPeriodInDays": days,
        "RetentionWindowStartTime": epoch_seconds(bus.creation_time.max(cutoff)),
    });
}

// ---------------------------------------------------------------------------
// Resource policies
// ---------------------------------------------------------------------------

struct BusPolicy {
    resource_arn: String,
    policy_name: String,
    policy_document: Option<String>,
    revision_id: Option<String>,
}

/// What `ListResourcePolicies` says of a policy: its name and revision, no ARN.
fn policy_summary(policy: &BusPolicy) -> Value {
    json!({ "PolicyName": policy.policy_name, "RevisionId": policy.revision_id })
}

fn policy_identity(policy: &BusPolicy) -> Value {
    json!({
        "ResourceArn": policy.resource_arn,
        "PolicyName": policy.policy_name,
        "RevisionId": policy.revision_id,
    })
}

fn put_resource_policy(state: &EventBridgeV2State, request: &Value) -> Result<BusPolicy, LawsError> {
    check_shapes("PutResourcePolicy", request)?;
    let policy_name = policy_name(request)?;
    require_modifiable_policy(&policy_name)?;
    let bus = require_policy_bus(state, request)?;
    let kept = keep_policy_document(text(request, "PolicyDocument")?.unwrap_or_default())?;
    let expected = text(request, "ExpectedRevisionId")?;
    let mismatch = match expected.as_deref() {
        Some(NO_POLICY) => bus.policy_document.is_some(),
        _ => !matches_revision(expected.as_deref(), &bus),
    };
    if mismatch {
        return Err(policy_conflict());
    }
    let mut changed = bus.clone();
    changed.policy_document = Some(kept);
    changed.policy_revision_id = Some(uuid::Uuid::new_v4().to_string());
    state.buses.insert(storage_key(&bus.name), changed.clone());
    Ok(BusPolicy {
        resource_arn: bus.arn,
        policy_name: DEFAULT_POLICY.into(),
        policy_document: changed.policy_document,
        revision_id: changed.policy_revision_id,
    })
}

fn get_resource_policy(
    state: &EventBridgeV2State,
    request: &Value,
) -> Result<BusPolicy, LawsError> {
    check_shapes("GetResourcePolicy", request)?;
    let policy_name = policy_name(request)?;
    let bus = require_policy_bus(state, request)?;
    if policy_name == AWS_RAM_POLICY || bus.policy_document.is_none() {
        return Err(invalid_input(&format!(
            "No '{policy_name}' resource policy is attached to this event bus"
        ))
        .with_code("ResourceNotFoundException")
        .with_status(404));
    }
    Ok(BusPolicy {
        resource_arn: bus.arn,
        policy_name: DEFAULT_POLICY.into(),
        policy_document: bus.policy_document,
        revision_id: bus.policy_revision_id,
    })
}

fn list_resource_policies(
    state: &EventBridgeV2State,
    request: &Value,
) -> Result<Vec<BusPolicy>, LawsError> {
    check_shapes("ListResourcePolicies", request)?;
    policy_name(request)?;
    let bus = require_policy_bus(state, request)?;
    Ok(match bus.policy_document {
        Some(policy_document) => vec![BusPolicy {
            resource_arn: bus.arn,
            policy_name: DEFAULT_POLICY.into(),
            policy_document: Some(policy_document),
            revision_id: bus.policy_revision_id,
        }],
        None => Vec::new(),
    })
}

fn delete_resource_policy(
    state: &EventBridgeV2State,
    request: &Value,
) -> Result<Option<String>, LawsError> {
    check_shapes("DeleteResourcePolicy", request)?;
    let policy_name = policy_name(request)?;
    require_modifiable_policy(&policy_name)?;
    let expected = text(request, "ExpectedRevisionId")?;
    if expected.as_deref() == Some(NO_POLICY) {
        return Err(invalid_input(
            "ExpectedRevisionId NO_POLICY is not valid on a request that removes the resource policy. Omit \
             ExpectedRevisionId, or supply the policy's current revision ID.",
        ));
    }
    let arn = text(request, "ResourceArn")?.unwrap_or_default();
    if expected.is_none() && find_event_bus(state, &arn).is_none() {
        return Ok(None);
    }
    let bus = require_policy_bus(state, request)?;
    if !matches_revision(expected.as_deref(), &bus) {
        return Err(policy_conflict());
    }
    if bus.policy_document.is_none() {
        return Ok(None);
    }
    let mut changed = bus.clone();
    changed.policy_document = None;
    changed.policy_revision_id = None;
    state.buses.insert(storage_key(&bus.name), changed);
    Ok(bus.policy_revision_id)
}

fn policy_name(request: &Value) -> Result<String, LawsError> {
    let name = text(request, "PolicyName")?;
    Ok(match name {
        None => DEFAULT_POLICY.to_string(),
        Some(name) if name == DEFAULT_POLICY || name == AWS_RAM_POLICY => name.to_string(),
        Some(other) => {
            return Err(invalid_input(&format!(
                "PolicyName '{other}' is not a valid resource policy name. Valid values are 'default' and \
                 'AWS_RAM'."
            )))
        }
    })
}

fn require_modifiable_policy(policy_name: &str) -> Result<(), LawsError> {
    if policy_name == AWS_RAM_POLICY {
        return Err(invalid_input(
            "Only AWS Resource Access Manager can modify the AWS_RAM resource policy",
        )
        .with_code("AccessDeniedException")
        .with_status(403));
    }
    Ok(())
}

fn require_policy_bus(state: &EventBridgeV2State, request: &Value) -> Result<Bus, LawsError> {
    let arn = text(request, "ResourceArn")?.unwrap_or_default();
    find_event_bus(state, &arn).ok_or_else(|| match bus_name(&arn) {
        Some(name) => not_found(&format!("Event bus not found: {name}")),
        None => not_found(&arn),
    })
}

fn matches_revision(expected: Option<&str>, bus: &Bus) -> bool {
    expected.is_none()
        || (bus.policy_document.is_some() && expected == bus.policy_revision_id.as_deref())
}

fn policy_conflict() -> LawsError {
    invalid_input(POLICY_CONFLICT)
        .with_code("ConflictException")
        .with_status(409)
}

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

fn tag_resource(state: &EventBridgeV2State, request: &Value) -> Result<(), LawsError> {
    check_shapes("TagResource", request)?;
    let tags = &request["Tags"];
    let keys: Vec<String> = tags
        .as_object()
        .map(|tags| tags.keys().cloned().collect())
        .unwrap_or_default();
    let resource = find_taggable(state, request, &keys, "tagged")?;
    if tags.as_object().is_some_and(|tags| tags.len() > MAX_TAGS) {
        return Err(invalid_input(&format!(
            "Value '{}' at 'addedTags' failed to satisfy constraint: Member must have length less than or \
             equal to {MAX_TAGS}",
            hash_ordered_map_text(tags)
        )));
    }
    let mut merged = resource.tags();
    if let Some(tags) = tags.as_object() {
        for (key, value) in tags {
            merged.insert(key.clone(), value.as_str().unwrap_or_default().to_string());
        }
    }
    require_stored_tag_limit(merged.len())?;
    resource.store_tags(state, merged);
    Ok(())
}

fn untag_resource(state: &EventBridgeV2State, request: &Value) -> Result<(), LawsError> {
    check_shapes("UntagResource", request)?;
    let keys = string_list(&request["TagKeys"]);
    let resource = find_taggable(state, request, &keys, "untagged")?;
    if keys.len() > MAX_TAGS {
        return Err(invalid_input(&format!(
            "Value '{:?}' at 'removedTagKeys' failed to satisfy constraint: Member must have length less \
             than or equal to {MAX_TAGS}",
            keys
        )));
    }
    let mut remaining = resource.tags();
    for key in &keys {
        remaining.remove(key);
    }
    resource.store_tags(state, remaining);
    Ok(())
}

fn list_tags_for_resource(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    check_shapes("ListTagsForResource", request)?;
    let resource = find_taggable(state, request, &[], "")?;
    let tags: Map<String, Value> = resource
        .tags()
        .iter()
        .map(|(key, value)| (key.clone(), Value::String(value.clone())))
        .collect();
    Ok(json!({ "Tags": tags }))
}

/// The bus, subscriber or event source an exact ARN names, which a tag call reads and writes.
enum Taggable {
    Bus(Bus),
    Subscriber(Box<eventbridge_v2_events::Subscriber>),
    Source(Box<eventbridge_v2_events::EventSource>),
}

impl Taggable {
    fn tags(&self) -> BTreeMap<String, String> {
        match self {
            Self::Bus(bus) => bus.tags.clone(),
            Self::Subscriber(subscriber) => subscriber.tags.clone(),
            Self::Source(source) => source.tags.clone(),
        }
    }

    fn revoked(&self) -> bool {
        match self {
            Self::Subscriber(subscriber) => subscriber._revoked,
            Self::Source(source) => source._revoked,
            Self::Bus(_) => false,
        }
    }

    /// Tags change in place: the resource keeps its `LastModifiedTime`.
    fn store_tags(&self, state: &EventBridgeV2State, tags: BTreeMap<String, String>) {
        match self {
            Self::Bus(bus) => {
                if let Some(mut stored) = state
                    .buses
                    .get(&storage_key(&bus.name))
                    .map(|stored| stored.value().clone())
                {
                    stored.tags = tags;
                    state.buses.insert(storage_key(&bus.name), stored);
                }
            }
            Self::Subscriber(subscriber) => {
                eventbridge_v2_events::store_subscriber_tags(state, subscriber, tags)
            }
            Self::Source(source) => eventbridge_v2_events::store_source_tags(state, source, tags),
        }
    }
}

/// The resource `ResourceArn` names, after the tag-key checks every tag call makes.
/// `revoked_verb` is empty for a read, which a revoked resource allows.
fn find_taggable(
    state: &EventBridgeV2State,
    request: &Value,
    keys: &[String],
    revoked_verb: &str,
) -> Result<Taggable, LawsError> {
    let arn = request["ResourceArn"].as_str().unwrap_or_default();
    require_endpoint_region(arn, "ResourceArn")?;
    refuse_reserved_tag_keys(keys.iter().map(String::as_str))?;
    require_own_account(arn)?;
    let resource = taggable(state, arn).ok_or_else(|| taggable_not_found(state, arn))?;
    if resource.revoked() && !revoked_verb.is_empty() {
        return Err(invalid_input(&format!("Resource is revoked and cannot be {revoked_verb}"))
            .with_code("InvalidStateException")
            .with_status(409));
    }
    Ok(resource)
}

/// The bus, subscriber or event source the exact ARN names, in the Region the ARN names.
fn taggable(state: &EventBridgeV2State, arn: &str) -> Option<Taggable> {
    match resource_kind(arn)? {
        "event-busv2" => find_event_bus(state, arn).map(Taggable::Bus),
        "subscriber" => eventbridge_v2_events::find_subscriber(state, arn)
            .map(|subscriber| Taggable::Subscriber(Box::new(subscriber))),
        "event-sourcev2" => eventbridge_v2_events::lookup_source(state, arn)
            .map(|source| Taggable::Source(Box::new(source))),
        _ => None,
    }
}

fn taggable_not_found(state: &EventBridgeV2State, arn: &str) -> LawsError {
    match resource_kind(arn) {
        Some("event-busv2") => match bus_name(arn) {
            Some(name) if state.buses.get(&storage_key(name)).is_some() => {
                not_found(&format!("Event bus not found: {name}"))
            }
            _ => not_found("Resource does not exist"),
        },
        Some("subscriber") => not_found(&format!("Subscriber not found: {arn}")),
        _ => not_found(&format!("EventSource not found: {arn}")),
    }
}

fn refuse_reserved_tag_keys<'a>(keys: impl IntoIterator<Item = &'a str>) -> Result<(), LawsError> {
    if keys
        .into_iter()
        .any(|key| key.to_ascii_lowercase().starts_with("aws:"))
    {
        return Err(invalid_input(
            "Not authorized to set or remove tag keys with the reserved 'aws:' prefix",
        )
        .with_code("AccessDeniedException")
        .with_status(403));
    }
    Ok(())
}

fn require_stored_tag_limit(count: usize) -> Result<(), LawsError> {
    if count > MAX_STORED_TAGS {
        return Err(invalid_input("The maximum number of tags for this resource was exceeded.")
            .with_code("LimitExceededException")
            .with_status(400));
    }
    Ok(())
}

/// The keys and values of a map as Java's `HashMap.toString()` writes them.
fn hash_ordered_map_text(tags: &Value) -> String {
    let mut pairs: Vec<(String, String)> = tags
        .as_object()
        .map(|tags| {
            tags.iter()
                .map(|(key, value)| {
                    (
                        key.clone(),
                        value.as_str().unwrap_or("null").to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    pairs.sort_by_key(|(key, _)| java_hash(key));
    format!(
        "{{{}}}",
        pairs
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// `String.hashCode()` of a key, the bucket order of a small `HashMap`.
fn java_hash(text: &str) -> i32 {
    text.chars()
        .fold(0i32, |hash, c| hash.wrapping_mul(31).wrapping_add(c as i32))
}

fn string_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Policy documents
// ---------------------------------------------------------------------------

const EMPTY_POLICY: &str = "PolicyDocument must not be the empty policy \"{}\". Use DeleteResourcePolicy to \
     remove the resource policy.";
const INVALID_POLICY: &str = "The resource policy is invalid";

const STATEMENT_ELEMENTS: &[&str] = &[
    "Sid",
    "Effect",
    "Principal",
    "NotPrincipal",
    "Action",
    "NotAction",
    "Resource",
    "NotResource",
    "Condition",
];

/// Reads a policy document and keeps the parts AWS stores: the modeled
/// elements, in their canonical spelling, each statement's principals sorted.
fn keep_policy_document(document: &str) -> Result<String, LawsError> {
    let root: Value = serde_json::from_str(document).map_err(|_| invalid_policy())?;
    let Some(root) = root.as_object() else {
        return Err(invalid_policy());
    };
    if root.is_empty() {
        return Err(invalid_input(EMPTY_POLICY));
    }
    if root.keys().any(|key| !matches!(key.as_str(), "Version" | "Id" | "Statement")) {
        return Err(invalid_policy());
    }
    let version = match root.get("Version") {
        None => None,
        Some(Value::String(version)) if is_known_version(version) => Some(version.clone()),
        Some(_) => return Err(invalid_policy()),
    };
    let Some(statements) = root.get("Statement") else {
        return Err(invalid_policy());
    };
    let kept: Vec<Value> = match statements {
        Value::Object(_) => vec![keep_statement(statements)?],
        Value::Array(items) if !items.is_empty() => items
            .iter()
            .map(keep_statement)
            .collect::<Result<_, _>>()?,
        _ => return Err(invalid_policy()),
    };
    for statement in &kept {
        let fields = statement
            .as_object()
            .expect("a kept statement is an object");
        if !fields.contains_key("Action") && !fields.contains_key("NotAction") {
            return Err(invalid_input("Missing required field Action"));
        }
        if !fields.contains_key("Resource") && !fields.contains_key("NotResource") {
            return Err(invalid_input("Missing required field Resource"));
        }
        if fields.get("Effect").and_then(Value::as_str) == Some("Allow")
            && fields.contains_key("NotPrincipal")
        {
            return Err(invalid_input("Allow with NotPrincipal is not allowed."));
        }
    }
    let mut document = Map::new();
    document.insert(
        "Version".into(),
        json!(version.unwrap_or_else(|| "2008-10-17".to_string())),
    );
    if let Some(id) = root.get("Id") {
        document.insert("Id".into(), id.clone());
    }
    document.insert("Statement".into(), Value::Array(kept));
    Ok(Value::Object(document).to_string())
}

fn is_known_version(version: &str) -> bool {
    matches!(version, "2012-10-17" | "2008-10-17")
}

fn keep_statement(statement: &Value) -> Result<Value, LawsError> {
    let Some(fields) = statement.as_object() else {
        return Err(invalid_policy());
    };
    if fields
        .keys()
        .any(|key| !STATEMENT_ELEMENTS.contains(&key.as_str()))
    {
        return Err(invalid_policy());
    }
    for (positive, negated) in [
        ("Principal", "NotPrincipal"),
        ("Action", "NotAction"),
        ("Resource", "NotResource"),
    ] {
        if fields.contains_key(positive) && fields.contains_key(negated) {
            return Err(invalid_policy());
        }
    }
    if !fields.contains_key("Effect")
        || (!fields.contains_key("Principal") && !fields.contains_key("NotPrincipal"))
    {
        return Err(invalid_policy());
    }
    let mut kept = Map::new();
    for name in STATEMENT_ELEMENTS {
        let Some(value) = fields.get(*name) else {
            continue;
        };
        let value = match *name {
            "Sid" => {
                if !value.is_string() {
                    return Err(invalid_policy());
                }
                value.clone()
            }
            "Effect" => match value.as_str().map(str::to_ascii_lowercase).as_deref() {
                Some("allow") => json!("Allow"),
                Some("deny") => json!("Deny"),
                _ => return Err(invalid_policy()),
            },
            "Principal" | "NotPrincipal" => keep_principal(value)?,
            "Action" | "NotAction" | "Resource" | "NotResource" => keep_strings(value)?,
            _ => keep_condition(value)?,
        };
        kept.insert((*name).to_string(), value);
    }
    Ok(Value::Object(kept))
}

fn keep_principal(value: &Value) -> Result<Value, LawsError> {
    match value {
        Value::String(text) if text == "*" => Ok(value.clone()),
        Value::String(_) => Err(invalid_policy()),
        Value::Object(types) if !types.is_empty() => {
            let mut sorted = BTreeMap::new();
            for (kind, values) in types {
                sorted.insert(kind.clone(), keep_principal_values(kind, values)?);
            }
            Ok(Value::Object(sorted.into_iter().collect()))
        }
        _ => Err(invalid_policy()),
    }
}

fn keep_principal_values(kind: &str, value: &Value) -> Result<Value, LawsError> {
    let mut values = Vec::new();
    match value {
        Value::String(text) => values.push(text.clone()),
        Value::Array(items) if !items.is_empty() => {
            for item in items {
                let Some(text) = item.as_str() else {
                    return Err(invalid_policy());
                };
                values.push(text.to_string());
            }
        }
        _ => return Err(invalid_policy()),
    }
    let mut distinct: Vec<String> = values
        .into_iter()
        .map(|text| account_as_root(kind, &text))
        .collect();
    distinct.sort();
    distinct.dedup();
    Ok(one_or_many(distinct))
}

/// A bare account id in an `AWS` principal is that account's root ARN.
fn account_as_root(kind: &str, principal: &str) -> String {
    if kind == "AWS" && principal.len() == 12 && principal.bytes().all(|b| b.is_ascii_digit()) {
        format!("arn:aws:iam::{principal}:root")
    } else {
        principal.to_string()
    }
}

fn keep_strings(value: &Value) -> Result<Value, LawsError> {
    match value {
        Value::String(_) => Ok(value.clone()),
        Value::Array(items) if !items.is_empty() => {
            if items.iter().any(|item| !item.is_string()) {
                return Err(invalid_policy());
            }
            Ok(one_or_many(
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect(),
            ))
        }
        _ => Err(invalid_policy()),
    }
}

fn keep_condition(value: &Value) -> Result<Value, LawsError> {
    let Some(operators) = value.as_object() else {
        return Err(invalid_policy());
    };
    let mut kept = Vec::new();
    for (operator, keys) in operators {
        if !known_condition_operator(operator) || !keys.is_object() {
            return Err(invalid_policy());
        }
        let mut kept_keys = Map::new();
        for (key, values) in keys.as_object().expect("checked above") {
            kept_keys.insert(key.clone(), keep_condition_values(values)?);
        }
        kept.push((operator.clone(), Value::Object(kept_keys)));
    }
    // A Java HashMap iterates by its buckets, which the kept document follows.
    kept.sort_by_key(|(operator, _)| java_hash(operator));
    Ok(Value::Object(kept.into_iter().collect()))
}

fn keep_condition_values(value: &Value) -> Result<Value, LawsError> {
    match value {
        Value::Array(items) if items.is_empty() => Err(invalid_policy()),
        Value::Array(items) => Ok(one_or_many(
            items
                .iter()
                .map(scalar_text)
                .collect::<Result<_, _>>()?,
        )),
        other => Ok(Value::String(scalar_text(other)?)),
    }
}

fn scalar_text(value: &Value) -> Result<String, LawsError> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Number(n) => Ok(n.to_string()),
        _ => Err(invalid_policy()),
    }
}

fn known_condition_operator(operator: &str) -> bool {
    let rest = operator
        .strip_prefix("ForAllValues:")
        .or_else(|| operator.strip_prefix("ForAnyValue:"))
        .unwrap_or(operator);
    let rest = rest.strip_suffix("IfExists").unwrap_or(rest);
    matches!(
        rest,
        "StringEquals"
            | "StringNotEquals"
            | "StringEqualsIgnoreCase"
            | "StringNotEqualsIgnoreCase"
            | "StringLike"
            | "StringNotLike"
            | "ArnEquals"
            | "ArnLike"
            | "ArnNotEquals"
            | "ArnNotLike"
            | "Bool"
            | "NumericEquals"
            | "NumericNotEquals"
            | "NumericLessThan"
            | "NumericLessThanEquals"
            | "NumericGreaterThan"
            | "NumericGreaterThanEquals"
            | "DateEquals"
            | "DateNotEquals"
            | "DateLessThan"
            | "DateLessThanEquals"
            | "DateGreaterThan"
            | "DateGreaterThanEquals"
            | "IpAddress"
            | "NotIpAddress"
            | "Null"
            | "BinaryEquals"
    )
}

fn one_or_many(values: Vec<String>) -> Value {
    match values.len() {
        1 => Value::String(values.into_iter().next().expect("one value")),
        _ => Value::Array(values.into_iter().map(Value::String).collect()),
    }
}

fn invalid_policy() -> LawsError {
    invalid_input(INVALID_POLICY)
}

// ---------------------------------------------------------------------------
// Request shapes
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Shape {
    /// `{ RetentionPeriodInDays }`.
    Retention,
    RetentionDays,
    /// 0..512 characters with no control characters or line separators.
    Description,
    /// `{ KmsKeyIdentifier }`.
    KmsKey,
    KmsKeyText,
    /// An `event-busv2` bus ARN.
    BusArn,
    /// A bus, subscriber or event source ARN.
    TaggableArn,
    PolicyDocument,
    PolicyName,
    RevisionId,
    MaxResults,
    NextToken,
    TagMap,
    TagKeyList,
    TagKey,
    TagValue,
}

const BUS_ARN_PATTERN: &str = r"arn:aws(-[a-z0-9]+)*:events:[a-z][a-z0-9]*(-[a-z0-9]+)*:([0-9]{12}):event-busv2\/[A-Za-z0-9][\.\-_A-Za-z0-9]{0,255}\/[a-z0-9]{25}";
const TAGGABLE_ARN_PATTERN: &str = r"arn:aws(-[a-z0-9]+)*:events:[a-z][a-z0-9]*(-[a-z0-9]+)*:([0-9]{12}):(event-busv2|subscriber|event-sourcev2\/(aws\.service|aws\.partner|webhook))\/[A-Za-z0-9][\.\-_A-Za-z0-9]{0,255}\/[a-z0-9]{25}";
const POLICY_NAME_PATTERN: &str = "[A-Za-z0-9_]+";
const KMS_KEY_PATTERN: &str = r"[a-zA-Z0-9_\-/:]*";
const DESCRIPTION_PATTERN: &str = r"[^\u0000-\u001F\u007F-\u009F\u2028\u2029]*(?![\s\S]).*";
const TAG_KEY_PATTERN: &str = r"\S([\s\S]*\S)?(?![\s\S]).*";
const TAG_VALUE_PATTERN: &str = r"(\S([\s\S]*\S)?)?(?![\s\S]).*";

/// A `SerializationException`, which AWS sends with no message member.
fn serialization() -> LawsError {
    LawsError::Service {
        code: "SerializationException",
        status: 400,
        message: String::new(),
    }
}

/// Checks the members of a modeled request against the constraints AWS
/// publishes, and answers the first ten violations together as one
/// `InvalidInputException`. A member of the wrong JSON type is answered at once.
fn check_shapes(operation: &str, request: &Value) -> Result<(), LawsError> {
    let members: &[(&str, Shape)] = match operation {
        "UpdateEventBus" => &[
            ("StorageConfiguration", Shape::Retention),
            ("Description", Shape::Description),
            ("EncryptionConfiguration", Shape::KmsKey),
            ("EventBusArn", Shape::BusArn),
        ],
        "PutResourcePolicy" => &[
            ("PolicyDocument", Shape::PolicyDocument),
            ("PolicyName", Shape::PolicyName),
            ("ExpectedRevisionId", Shape::RevisionId),
            ("ResourceArn", Shape::BusArn),
        ],
        "GetResourcePolicy" => &[
            ("PolicyName", Shape::PolicyName),
            ("ResourceArn", Shape::BusArn),
        ],
        "ListResourcePolicies" => &[
            ("MaxResults", Shape::MaxResults),
            ("NextToken", Shape::NextToken),
            ("ResourceArn", Shape::BusArn),
        ],
        "DeleteResourcePolicy" => &[
            ("PolicyName", Shape::PolicyName),
            ("ExpectedRevisionId", Shape::RevisionId),
            ("ResourceArn", Shape::BusArn),
        ],
        "TagResource" => &[
            ("ResourceArn", Shape::TaggableArn),
            ("Tags", Shape::TagMap),
        ],
        "UntagResource" => &[
            ("TagKeys", Shape::TagKeyList),
            ("ResourceArn", Shape::TaggableArn),
        ],
        "ListTagsForResource" => &[("ResourceArn", Shape::TaggableArn)],
        _ => return Ok(()),
    };
    let request = request.as_object().cloned().unwrap_or_default();
    let mut violations = Vec::new();
    for (name, shape) in members {
        let path = member_path(name);
        match request.get(*name).filter(|value| !value.is_null()) {
            None => {
                if is_required(operation, name) {
                    violations.push(format!(
                        "Value null at '{path}' failed to satisfy constraint: Member must not be null"
                    ));
                }
            }
            Some(value) => collect_value(*shape, value, &path, &mut violations)?,
        }
    }
    if violations.is_empty() {
        return Ok(());
    }
    violations.truncate(10);
    let count = match violations.len() {
        1 => "1 validation error detected".to_string(),
        n => format!("{n} validation errors detected"),
    };
    Err(invalid_input(&format!("{count}: {}", violations.join("; "))))
}

fn is_required(operation: &str, member: &str) -> bool {
    matches!(
        (operation, member),
        ("UpdateEventBus", "EventBusArn")
            | ("PutResourcePolicy", "ResourceArn")
            | ("PutResourcePolicy", "PolicyDocument")
            | ("GetResourcePolicy", "ResourceArn")
            | ("ListResourcePolicies", "ResourceArn")
            | ("DeleteResourcePolicy", "ResourceArn")
            | ("TagResource", "ResourceArn")
            | ("TagResource", "Tags")
            | ("UntagResource", "TagKeys")
            | ("UntagResource", "ResourceArn")
            | ("ListTagsForResource", "ResourceArn")
    )
}

/// A member's name with its first letter lower-cased, as AWS words its path.
fn member_path(member: &str) -> String {
    let mut path = member.to_string();
    if let Some(first) = path.get_mut(0..1) {
        first.make_ascii_lowercase();
    }
    path
}

fn quoted(text: &str, path: &str, rule: &str) -> String {
    format!("Value '{text}' at '{path}' failed to satisfy constraint: {rule}")
}

fn collect_value(
    shape: Shape,
    value: &Value,
    path: &str,
    violations: &mut Vec<String>,
) -> Result<(), LawsError> {
    match shape {
        Shape::Retention => {
            let Some(fields) = value.as_object() else {
                return Err(serialization());
            };
            if let Some(days) = fields.get("RetentionPeriodInDays").filter(|d| !d.is_null()) {
                collect_value(
                    Shape::RetentionDays,
                    days,
                    &format!("{path}.retentionPeriodInDays"),
                    violations,
                )?;
            }
        }
        Shape::KmsKey => {
            let Some(fields) = value.as_object() else {
                return Err(serialization());
            };
            if let Some(key) = fields.get("KmsKeyIdentifier").filter(|k| !k.is_null()) {
                collect_value(
                    Shape::KmsKeyText,
                    key,
                    &format!("{path}.kmsKeyIdentifier"),
                    violations,
                )?;
            }
        }
        Shape::RetentionDays => check_integer(value, 1, 365, path, violations)?,
        Shape::KmsKeyText => check_string(value, 0, 2048, KMS_KEY_PATTERN, is_kms_key_identifier, path, violations)?,
        Shape::Description => {
            check_string(value, 0, 512, DESCRIPTION_PATTERN, has_no_controls, path, violations)?
        }
        Shape::BusArn => check_string(value, 1, 1011, BUS_ARN_PATTERN, is_bus_arn, path, violations)?,
        Shape::TaggableArn => {
            check_string(value, 1, 1011, TAGGABLE_ARN_PATTERN, is_taggable_arn, path, violations)?
        }
        Shape::PolicyDocument => check_string(value, 1, 389_120, "", always, path, violations)?,
        Shape::RevisionId => check_string(value, 1, 256, "", always, path, violations)?,
        Shape::NextToken => check_string(value, 1, 4096, "", always, path, violations)?,
        Shape::PolicyName => {
            check_string(value, 1, 128, POLICY_NAME_PATTERN, is_policy_name, path, violations)?
        }
        Shape::MaxResults => check_integer(value, 1, 100, path, violations)?,
        Shape::TagMap => {
            let Some(tags) = value.as_object() else {
                return Err(serialization());
            };
            let text = hash_ordered_map_text(value);
            if tags.is_empty() {
                violations.push(format!(
                    "Value at '{path}' failed to satisfy constraint: Member must have length greater than \
                     or equal to 1"
                ));
            }
            let broken_keys = tags
                .keys()
                .any(|key| !is_tag_key(key) || key.chars().count() > 128);
            let broken_values = tags
                .values()
                .any(|tag| !tag.is_string() || !is_tag_value(tag.as_str().unwrap_or_default()));
            if broken_keys {
                violations.push(quoted(
                    &text,
                    path,
                    &format!("Member must satisfy regular expression '{TAG_KEY_PATTERN}'"),
                ));
            }
            if broken_values {
                violations.push(quoted(
                    &text,
                    path,
                    &format!(
                        "Member must satisfy regular expression '{TAG_VALUE_PATTERN}' and Member must not be null"
                    ),
                ));
            }
        }
        Shape::TagKeyList => {
            let Some(keys) = value.as_array() else {
                return Err(serialization());
            };
            let text = format!(
                "[{}]",
                keys.iter()
                    .map(|key| key.as_str().map_or_else(|| "null".to_string(), String::from))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if keys.is_empty() {
                violations.push(format!(
                    "Value at '{path}' failed to satisfy constraint: Member must have length greater than \
                     or equal to 1"
                ));
            }
            if keys.iter().any(|key| {
                key.as_str().is_none_or(|key| !is_tag_key(key) || key.chars().count() > 128)
            }) {
                violations.push(quoted(
                    &text,
                    path,
                    &format!(
                        "Member must satisfy constraint: Member must satisfy regular expression \
                         '{TAG_KEY_PATTERN}' and Member must not be null"
                    ),
                ));
            }
        }
        Shape::TagKey | Shape::TagValue => {}
    }
    Ok(())
}

/// A string's length and pattern, worded as a Smithy validation error.
#[allow(clippy::too_many_arguments)]
fn check_string(
    value: &Value,
    min: usize,
    max: usize,
    pattern: &str,
    accepts: fn(&str) -> bool,
    path: &str,
    violations: &mut Vec<String>,
) -> Result<(), LawsError> {
    let Some(text) = value.as_str() else {
        return Err(serialization());
    };
    let length = text.chars().count();
    if length < min {
        violations.push(quoted(
            text,
            path,
            &format!("Member must have length greater than or equal to {min}"),
        ));
    } else if length > max {
        violations.push(quoted(
            text,
            path,
            &format!("Member must have length less than or equal to {max}"),
        ));
    }
    if !accepts(text) {
        violations.push(quoted(
            text,
            path,
            &format!("Member must satisfy regular expression '{pattern}'"),
        ));
    }
    Ok(())
}

fn check_integer(
    value: &Value,
    min: i64,
    max: i64,
    path: &str,
    violations: &mut Vec<String>,
) -> Result<(), LawsError> {
    let number = value.as_i64().ok_or_else(serialization)?;
    if number < min {
        violations.push(quoted(
            &number.to_string(),
            path,
            &format!("Member must have value greater than or equal to {min}"),
        ));
    } else if number > max {
        violations.push(quoted(
            &number.to_string(),
            path,
            &format!("Member must have value less than or equal to {max}"),
        ));
    }
    Ok(())
}

fn always(_: &str) -> bool {
    true
}

// ---------------------------------------------------------------------------
// Request validation
// ---------------------------------------------------------------------------

fn invalid_input(message: &str) -> LawsError {
    LawsError::Service {
        code: "InvalidInputException",
        status: 400,
        message: message.to_string(),
    }
}

fn not_found(message: &str) -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status: 404,
        message: message.to_string(),
    }
}

fn access_denied(message: &str) -> LawsError {
    LawsError::Service {
        code: "AccessDeniedException",
        status: 403,
        message: message.to_string(),
    }
}

/// Names a service error with another modeled code or status.
trait WithServiceError {
    fn with_code(self, code: &'static str) -> Self;
    fn with_status(self, status: u16) -> Self;
}

impl WithServiceError for LawsError {
    fn with_code(self, code: &'static str) -> Self {
        match self {
            LawsError::Service { message, status, .. } => LawsError::Service {
                code,
                status,
                message,
            },
            other => other,
        }
    }

    fn with_status(self, status: u16) -> Self {
        match self {
            LawsError::Service { code, message, .. } => LawsError::Service {
                code,
                status,
                message,
            },
            other => other,
        }
    }
}

/// An optional string member; a member of another JSON type is refused.
fn text<'a>(request: &'a Value, field: &str) -> Result<Option<&'a str>, LawsError> {
    match request.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(invalid_input(&format!("{field} must be a string."))),
    }
}

fn require_text<'a>(request: &'a Value, field: &str) -> Result<&'a str, LawsError> {
    match text(request, field)? {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(invalid_input(&format!("{field} is required."))),
    }
}

fn optional_structure<'a>(
    request: &'a Value,
    field: &str,
) -> Result<Option<&'a Map<String, Value>>, LawsError> {
    match request.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(fields)) => Ok(Some(fields)),
        Some(_) => Err(invalid_input(&format!("{field} must be a structure."))),
    }
}

fn require_name(request: &Value) -> Result<&str, LawsError> {
    match text(request, "Name")? {
        None => Err(invalid_input("Name is required.")),
        Some(name) if is_valid_name(name) => Ok(name),
        Some(_) => Err(invalid_input(NAME_RULE)),
    }
}

fn optional_name_prefix(request: &Value) -> Result<Option<&str>, LawsError> {
    match text(request, "NamePrefix")? {
        None => Ok(None),
        Some(prefix) if is_valid_name(prefix) => Ok(Some(prefix)),
        Some(_) => Err(invalid_input(&NAME_RULE.replacen("Name must", "NamePrefix must", 1))),
    }
}

const NAME_RULE: &str = "Name must be 1-256 characters, start with a letter or digit, and contain only letters, \
     digits, '.', '-' and '_'.";

fn is_valid_name(name: &str) -> bool {
    (1..=256).contains(&name.len())
        && name.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
}

fn optional_description(request: &Value) -> Result<Option<String>, LawsError> {
    match text(request, "Description")? {
        None => Ok(None),
        Some(description) if has_no_controls(description) && description.chars().count() <= 512 => {
            Ok(Some(description.to_string()))
        }
        Some(_) => Err(invalid_input(
            "Description must be at most 512 characters with no control characters or line separators.",
        )),
    }
}

fn has_no_controls(text: &str) -> bool {
    !text.chars().any(|c| {
        matches!(c as u32, 0x00..=0x1F | 0x7F..=0x9F | 0x2028 | 0x2029)
    })
}

fn optional_kms_key_identifier(request: &Value) -> Result<Option<String>, LawsError> {
    let Some(encryption) = optional_structure(request, "EncryptionConfiguration")? else {
        return Ok(None);
    };
    let encryption = Value::Object(encryption.clone());
    let key = text(&encryption, "KmsKeyIdentifier")?;
    match key {
        None => Ok(None),
        Some(key) if is_kms_key_identifier(key) && key.chars().count() <= 2048 => Ok(Some(key.to_string())),
        Some(_) => Err(invalid_input(
            "EncryptionConfiguration.KmsKeyIdentifier is not a valid KMS key identifier.",
        )),
    }
}

fn is_kms_key_identifier(key: &str) -> bool {
    key.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-/:".contains(&b))
}

fn optional_retention_period_in_days(request: &Value) -> Result<Option<i64>, LawsError> {
    let Some(storage) = optional_structure(request, "StorageConfiguration")? else {
        return Ok(None);
    };
    match storage.get("RetentionPeriodInDays") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(days)) if matches!(days.as_i64(), Some(1..=365)) => Ok(days.as_i64()),
        Some(_) => Err(invalid_input(
            "StorageConfiguration.RetentionPeriodInDays must be between 1 and 365.",
        )),
    }
}

fn optional_client_token(request: &Value) -> Result<Option<String>, LawsError> {
    match text(request, "ClientToken")? {
        None => Ok(None),
        Some(token)
            if (1..=64).contains(&token.len())
                && token.bytes().all(|b| (0x21..=0x7E).contains(&b)) =>
        {
            Ok(Some(token.to_string()))
        }
        Some(_) => Err(invalid_input("ClientToken must be 1-64 printable ASCII characters.")),
    }
}

fn max_results(request: &Value) -> Result<usize, LawsError> {
    match request.get("MaxResults") {
        None | Some(Value::Null) => Ok(MAX_LIST_RESULTS),
        Some(value) => match value.as_i64() {
            Some(1..=100) => Ok(value.as_i64().unwrap_or_default() as usize),
            Some(_) => Err(invalid_input("MaxResults must be between 1 and 100.")),
            None => Err(invalid_input("MaxResults must be an integer.")),
        },
    }
}

fn next_token(request: &Value) -> Result<Option<String>, LawsError> {
    match text(request, "NextToken")? {
        None => Ok(None),
        Some(token) if (1..=4096).contains(&token.len()) => Ok(Some(token.to_string())),
        Some(_) => Err(invalid_input("NextToken must be 1-4096 characters.")),
    }
}

const MAX_LIST_RESULTS: usize = 100;

/// One page of the Region's buses in name order. A token is the last name of
/// the page before it, under a namespace another list cannot mint.
fn paginate(
    sorted: &[Bus],
    limit: usize,
    after: Option<&str>,
    namespace: &str,
) -> Result<(Vec<Bus>, Option<String>), LawsError> {
    use base64::Engine;
    let prefix = format!("{namespace}:");
    let after = match after {
        None => None,
        Some(token) => Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(token)
                .ok()
                .and_then(|decoded| String::from_utf8(decoded).ok())
                .filter(|decoded| decoded.starts_with(&prefix))
                .map(|decoded| decoded[prefix.len()..].to_string())
                .ok_or_else(|| invalid_input("NextToken is not valid."))?,
        ),
    };
    let start = match &after {
        None => 0,
        Some(after) => sorted.partition_point(|bus| bus.name.as_str() <= after.as_str()),
    };
    let end = (start + limit).min(sorted.len());
    let page = &sorted[start..end];
    let token = (end < sorted.len() && !page.is_empty()).then(|| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!("{prefix}{}", page[page.len() - 1].name))
    });
    Ok((page.to_vec(), token))
}

fn read_tags(node: &Value) -> Result<BTreeMap<String, String>, LawsError> {
    let mut tags = BTreeMap::new();
    match node {
        Value::Null => Ok(tags),
        Value::Object(entries) => {
            if entries.len() > MAX_TAGS {
                return Err(invalid_input(&format!(
                    "Tags may hold at most {MAX_TAGS} tags."
                )));
            }
            for (key, value) in entries {
                let Some(value) = value.as_str() else {
                    return Err(tag_value_error(key));
                };
                if !is_tag_key(key) {
                    return Err(invalid_input(&format!(
                        "Tag key {key} must be 1-128 characters and not start or end with whitespace."
                    )));
                }
                if !is_tag_value(value) {
                    return Err(tag_value_error(key));
                }
                tags.insert(key.clone(), value.to_string());
            }
            Ok(tags)
        }
        _ => Err(invalid_input("Tags must be a map of tag keys to values.")),
    }
}

fn tag_value_error(key: &str) -> LawsError {
    invalid_input(&format!(
        "Tag value for {key} must be at most 256 characters and not start or end with whitespace."
    ))
}

/// 1..128 characters, not starting or ending with ASCII whitespace.
fn is_tag_key(key: &str) -> bool {
    is_tag_value(key) && !key.is_empty() && key.chars().count() <= 128
}

fn is_tag_value(value: &str) -> bool {
    value.chars().count() <= 256
        && value.chars().next().is_none_or(|c| !is_java_space(c))
        && value.chars().next_back().is_none_or(|c| !is_java_space(c))
}

fn is_java_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | '\u{1C}'..='\u{1F}')
}

fn is_policy_name(name: &str) -> bool {
    (1..=128).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The request without its `ClientToken`, every object's fields in name order,
/// so a retry that sends the same values in another order compares equal.
fn without_client_token(request: &Value) -> String {
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(fields) => {
                let mut names: Vec<&String> = fields.keys().collect();
                names.sort();
                Value::Object(
                    names
                        .into_iter()
                        .map(|name| (name.clone(), sorted(&fields[name])))
                        .collect(),
                )
            }
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    let mut copy = request.as_object().cloned().unwrap_or_default();
    copy.remove("ClientToken");
    sorted(&Value::Object(copy)).to_string()
}

// ---------------------------------------------------------------------------
// ARNs and lookups
// ---------------------------------------------------------------------------

/// The six colon-separated parts of an ARN, or `None` for any other value.
fn parse_arn(value: &str) -> Option<[&str; 6]> {
    let parts: Vec<&str> = value.splitn(6, ':').collect();
    if parts.len() != 6 || parts[0] != "arn" {
        return None;
    }
    let [arn, partition, service, region, account, resource] = parts[..] else {
        return None;
    };
    Some([arn, partition, service, region, account, resource])
}

fn arn_service(value: &str) -> Option<&str> {
    let parts = parse_arn(value)?;
    (parts[2] == "events").then_some(parts[2])
}

fn arn_account(value: &str) -> Option<&str> {
    parse_arn(value).map(|parts| parts[4])
}

fn arn_resource(value: &str) -> Option<&str> {
    parse_arn(value).map(|parts| parts[5])
}

/// The bus name an `event-busv2/<name>/<id>` ARN gives; `None` for any other value.
fn bus_name(event_bus_arn: &str) -> Option<&str> {
    let resource = arn_resource(event_bus_arn)?;
    let mut parts = resource.split('/');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("event-busv2"), Some(name), Some(_), None) => Some(name),
        _ => None,
    }
}

/// The resource kind an events ARN names, which decides what a tag call may find.
fn resource_kind(arn: &str) -> Option<&str> {
    arn_resource(arn)?.split('/').next()
}

fn storage_key(name: &str) -> String {
    format!("{}::{name}", region())
}

fn buses_in_region(state: &EventBridgeV2State) -> Vec<Bus> {
    let prefix = format!("{}::", region());
    state
        .buses
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect()
}

/// The bus the exact ARN names, in the Region the ARN names.
fn find_event_bus(state: &EventBridgeV2State, event_bus_arn: &str) -> Option<Bus> {
    let name = bus_name(event_bus_arn)?;
    let arn_region = parse_arn(event_bus_arn)?[3];
    state
        .buses
        .get(&format!("{arn_region}::{name}"))
        .map(|bus| bus.value().clone())
        .filter(|bus| bus.arn == event_bus_arn)
}

fn require_event_bus(state: &EventBridgeV2State, event_bus_arn: &str) -> Result<Bus, LawsError> {
    find_event_bus(state, event_bus_arn)
        .ok_or_else(|| not_found(&format!("Event bus {event_bus_arn} does not exist.")))
}

/// The bus whose name an ARN gives, which must then be that bus and not an older one.
fn require_bus_by_name(state: &EventBridgeV2State, event_bus_arn: &str) -> Result<Bus, LawsError> {
    let name = bus_name(event_bus_arn).ok_or_else(|| not_found("Resource does not exist"))?;
    let bus = state
        .buses
        .get(&storage_key(name))
        .map(|bus| bus.value().clone())
        .ok_or_else(|| not_found("Resource does not exist"))?;
    if bus.arn != event_bus_arn {
        return Err(not_found(&format!("Event bus not found: {name}")));
    }
    Ok(bus)
}

fn check_own_bus(event_bus_arn: &str) -> Result<(), LawsError> {
    match parse_arn(event_bus_arn) {
        Some([_, "aws", _, arn_region, _, _]) if arn_region == region() => {}
        _ => {
            return Err(invalid_input(
                "The region or partition in EventBusArn does not match this endpoint",
            ))
        }
    }
    match arn_account(event_bus_arn) {
        Some(account) if account == account_id() => Ok(()),
        _ => Err(access_denied("Access denied.")),
    }
}

fn require_endpoint_region(arn: &str, member: &str) -> Result<(), LawsError> {
    match parse_arn(arn) {
        Some([_, "aws", _, arn_region, _, _]) if arn_region == region() => Ok(()),
        _ => Err(invalid_input(&format!(
            "The region or partition in {member} does not match this endpoint"
        ))),
    }
}

fn require_own_account(arn: &str) -> Result<(), LawsError> {
    match arn_account(arn) {
        Some(account) if !account.is_empty() && account != account_id() => Err(access_denied("Access denied.")),
        _ => Ok(()),
    }
}

fn is_bus_arn(value: &str) -> bool {
    is_events_arn(value, &["event-busv2"])
}

fn is_taggable_arn(value: &str) -> bool {
    is_events_arn(
        value,
        &["event-busv2", "subscriber", "event-sourcev2/aws.service", "event-sourcev2/aws.partner", "event-sourcev2/webhook"],
    )
}

/// An `events` ARN in the partition whose resource is `{kind}/{name}/{id}` for one of `kinds`.
fn is_events_arn(value: &str, kinds: &[&str]) -> bool {
    let Some([_, partition, service, arn_region, account, resource]) = parse_arn(value) else {
        return false;
    };
    if !is_partition(partition) || service != "events" || !is_region(arn_region) || account.len() != 12 {
        return false;
    }
    if !account.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some((path, id)) = resource.rsplit_once('/') else {
        return false;
    };
    let Some((kind, name)) = path.rsplit_once('/') else {
        return false;
    };
    kinds.contains(&kind)
        && is_valid_name(name)
        && id.len() == 25
        && id.bytes().all(|b| b.is_ascii_alphanumeric() && !b.is_ascii_uppercase())
}

fn is_partition(partition: &str) -> bool {
    partition == "aws"
        || partition
            .strip_prefix("aws-")
            .is_some_and(|rest| !rest.is_empty() && rest.split('-').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())))
}

fn is_region(value: &str) -> bool {
    let mut parts = value.split('-');
    matches!(parts.next(), Some(first) if !first.is_empty() && first.bytes().all(|b| b.is_ascii_lowercase()))
        && parts.all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}

/// A bus's KMS key must exist, be the caller's, and not be an AWS managed key.
fn require_bus_key(state: &EventBridgeV2State, key_identifier: Option<&str>) -> Result<(), LawsError> {
    let Some(key_identifier) = key_identifier.filter(|key| !key.is_empty()) else {
        return Ok(());
    };
    if let Some([_, _, "kms", key_region, key_account, _]) = parse_arn(key_identifier) {
        if key_region == region() && key_account != account_id() {
            return Err(access_denied(
                "KMS_ACCESS_DENIED: The caller is not authorized to use the event bus's KMS key.",
            ));
        }
    }
    let Some(kms) = &state.kms else {
        return Ok(());
    };
    let key = kms.keys.iter().find(|entry| {
        entry.value().key_id == key_identifier || entry.value().arn == key_identifier
    }).map(|entry| entry.value().clone()).or_else(|| {
        let alias = match key_identifier.split_once(":alias/") {
            Some((_, name)) => format!("alias/{name}"),
            None => key_identifier.to_string(),
        };
        kms.aliases
            .get(&alias)
            .and_then(|alias| kms.keys.get(&alias.target_key_id).map(|key| key.value().clone()))
    });
    let key = key.ok_or_else(|| access_denied(
        "KMS_KEY_NOT_FOUND: The event bus's KMS key does not exist.",
    ))?;
    if key.key_id.starts_with("aws/") || key.arn.contains(":key/aws/") {
        return Err(access_denied(
            "KMS_ACCESS_DENIED: The caller is not authorized to use the event bus's KMS key.",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Seconds since the epoch, with the milliseconds AWS keeps when there are any.
fn epoch_seconds(millis: i64) -> Value {
    match millis % 1000 {
        0 => json!(millis / 1000),
        _ => serde_json::Number::from_f64(millis as f64 / 1000.0)
            .map(Value::Number)
            .unwrap_or(Value::Null),
    }
}

/// 25 characters of `[a-z0-9]`, the id in a resource ARN.
fn new_id() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..25)
        .map(|_| ALPHABET[rand::rng().random_range(0..ALPHABET.len())] as char)
        .collect()
}

impl Default for EventBridgeV2State {
    fn default() -> Self {
        Self {
            buses: Arc::new(PersistedDashMap::default()),
            kms: None,
            subscribers: Arc::new(PersistedDashMap::default()),
            sources: Arc::new(PersistedDashMap::default()),
            retained: Arc::new(PersistedDashMap::default()),
            dedup: Arc::new(Mutex::new(BTreeMap::new())),
            secrets: Arc::new(SecretsManagerState::default()),
            clock: Arc::new(|| chrono::Utc::now().timestamp_millis()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sends one CBOR request through the real entry point and decodes the answer.
    fn call(state: &EventBridgeV2State, action: &str, request: &Value) -> (u16, Value, Vec<u8>) {
        let response = handle_request(state, action, &cbor::encode(request));
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        assert_eq!(headers["smithy-protocol"], "rpc-v2-cbor");
        let bytes = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(axum::body::to_bytes(response.into_body(), usize::MAX))
            .unwrap()
            .to_vec();
        let body = cbor::decode(&bytes).unwrap();
        (status, body, bytes)
    }

    fn ok(state: &EventBridgeV2State, action: &str, request: &Value) -> Value {
        let (status, body, _) = call(state, action, request);
        assert_eq!(status, 200, "{action}: {body}");
        body
    }

    /// The modeled error an answer carries: its namespaced `__type` and `Message`.
    fn fault(answer: (u16, Value, Vec<u8>)) -> (u16, String, String) {
        let (status, body, _) = answer;
        let kind = body["__type"].as_str().unwrap_or_default();
        (
            status,
            kind.rsplit('#').next().unwrap_or_default().to_string(),
            body["Message"].as_str().unwrap_or_default().to_string(),
        )
    }

    fn create(state: &EventBridgeV2State, name: &str) -> String {
        ok(state, "CreateEventBus", &json!({ "Name": name }))["EventBusArn"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn wire_shapes_decode_as_the_sdk_expects() {
        let state = EventBridgeV2State::default();
        let (status, bus, raw) = call(
            &state,
            "CreateEventBus",
            &json!({ "Name": "orders", "Description": "d",
                     "StorageConfiguration": { "RetentionPeriodInDays": 7 } }),
        );
        assert_eq!(status, 200);
        let arn = bus["EventBusArn"].as_str().unwrap().to_string();
        assert_eq!(
            arn,
            format!("arn:aws:events:us-east-1:000000000000:event-busv2/orders/{}", &arn[arn.rfind('/').unwrap() + 1..])
        );
        assert_eq!(bus["State"], "ACTIVE");
        assert_eq!(bus["StorageConfiguration"]["RetentionPeriodInDays"], 7);

        // Every timestamp member is a CBOR time: tag 1 in front of the value.
        let times = [
            ("CreationTime", &bus["CreationTime"]),
            (
                "RetentionWindowStartTime",
                &bus["StorageConfiguration"]["RetentionWindowStartTime"],
            ),
        ];
        for (member, value) in times {
            let at = raw
                .windows(member.len())
                .position(|window| window == member.as_bytes())
                .expect("the member is on the wire");
            assert_eq!(raw[at + member.len()], 0xc1, "{member} is tagged as a time");
            assert!(value.is_number(), "{member} decodes as a number");
        }
        let created = bus["CreationTime"].as_f64().or_else(|| bus["CreationTime"].as_i64().map(|v| v as f64));
        assert!(created.unwrap() > 1_700_000_000.0);

        // A described bus adds LastModifiedTime, tagged the same way.
        let (_, described, raw) = call(&state, "DescribeEventBus", &json!({ "EventBusArn": arn }));
        assert_eq!(described["EventBusArn"], arn);
        let member = b"LastModifiedTime";
        let at = raw.windows(member.len()).position(|window| window == member).unwrap();
        assert_eq!(raw[at + member.len()], 0xc1);

        // Errors carry the full namespace and their text in Message.
        let (status, kind, message) = fault(call(
            &state,
            "DescribeEventBus",
            &json!({ "EventBusArn": "arn:aws:events:us-east-1:000000000000:event-busv2/orders/aaaaaaaaaaaaaaaaaaaaaaaaa" }),
        ));
        assert_eq!(status, 404);
        assert_eq!(kind, "ResourceNotFoundException");
        assert_eq!(
            message,
            "Event bus arn:aws:events:us-east-1:000000000000:event-busv2/orders/aaaaaaaaaaaaaaaaaaaaaaaaa does not exist."
        );
        // An operation neither this module nor the events module answers.
        let (status, kind, _) = fault(call(&state, "ReplayEvents", &json!({})));
        assert_eq!((status, kind.as_str()), (400, "UnsupportedOperation"));

        // A bus created with a ClientToken answers a retry with the same bus.
        let retry = json!({ "Name": "retry", "ClientToken": "tok-1", "Tags": { "Team": "pay" } });
        let first = ok(&state, "CreateEventBus", &retry);
        let again = ok(&state, "CreateEventBus", &json!({ "Tags": { "Team": "pay" }, "ClientToken": "tok-1", "Name": "retry" }));
        assert_eq!(first["EventBusArn"], again["EventBusArn"]);
        let (status, kind, message) = fault(call(
            &state,
            "CreateEventBus",
            &json!({ "Name": "retry", "ClientToken": "tok-1", "Description": "changed" }),
        ));
        assert_eq!((status, kind.as_str()), (409, "IdempotentParameterMismatchException"));
        assert_eq!(message, "ClientToken tok-1 was used with a different request.");
    }

    #[test]
    fn bus_lifecycle_lists_updates_and_deletes() {
        let state = EventBridgeV2State::default();
        let a = create(&state, "a-bus");
        create(&state, "b-bus");
        let (status, kind, message) = fault(call(&state, "CreateEventBus", &json!({ "Name": "a-bus" })));
        assert_eq!((status, kind.as_str(), message.as_str()), (409, "ResourceAlreadyExistsException", "Resource already exists"));

        let page = ok(&state, "ListEventBuses", &json!({ "MaxResults": 1 }));
        assert_eq!(page["EventBuses"][0]["Name"], "a-bus");
        assert_eq!(page["EventBuses"][0]["EventBusAccountId"], "000000000000");
        let token = page["NextToken"].as_str().unwrap().to_string();
        let next = ok(&state, "ListEventBuses", &json!({ "MaxResults": 1, "NextToken": token }));
        assert_eq!(next["EventBuses"][0]["Name"], "b-bus");
        assert!(next["NextToken"].is_null());
        let (_, kind, message) = fault(call(&state, "ListEventBuses", &json!({ "NextToken": "bm90LWEtdG9rZW4" })));
        assert_eq!((kind.as_str(), message.as_str()), ("InvalidInputException", "NextToken is not valid."));
        let (_, _kind, message) = fault(call(&state, "ListEventBuses", &json!({ "MaxResults": 101 })));
        assert_eq!(message, "MaxResults must be between 1 and 100.");
        let (_, _kind, message) = fault(call(&state, "ListEventBuses", &json!({ "NamePrefix": "-nope" })));
        assert_eq!(message, "NamePrefix must be 1-256 characters, start with a letter or digit, and contain only letters, digits, '.', '-' and '_'.");
        let (_, kind, _) = fault(call(&state, "CreateEventBus", &json!({ "Name": "x", "ClientToken": "has space" })));
        assert_eq!(kind, "InvalidInputException");
        let only = ok(&state, "ListEventBuses", &json!({ "NamePrefix": "b-" }));
        assert_eq!(only["EventBuses"].as_array().unwrap().len(), 1);
        let none = ok(&state, "ListEventBuses", &json!({ "EventBusAccountId": "111111111111" }));
        assert_eq!(none["EventBuses"], json!([]));

        // An update that changes nothing keeps LastModifiedTime; one that changes echoes the request.
        let before = ok(&state, "DescribeEventBus", &json!({ "EventBusArn": a }))["LastModifiedTime"].clone();
        let same = ok(&state, "UpdateEventBus", &json!({ "EventBusArn": a }));
        assert_eq!(same["LastModifiedTime"], before);
        let changed = ok(
            &state,
            "UpdateEventBus",
            &json!({ "EventBusArn": a, "Description": "new", "StorageConfiguration": { "RetentionPeriodInDays": 30 } }),
        );
        assert_eq!(changed["Description"], "new");
        assert_eq!(changed["StorageConfiguration"]["RetentionPeriodInDays"], 30);
        let stored = ok(&state, "DescribeEventBus", &json!({ "EventBusArn": a }));
        assert_eq!(stored["Description"], "new");
        assert_eq!(stored["StorageConfiguration"]["RetentionPeriodInDays"], 30);

        ok(&state, "DeleteEventBus", &json!({ "EventBusArn": a }));
        let (status, kind, _) = fault(call(&state, "DescribeEventBus", &json!({ "EventBusArn": a })));
        assert_eq!((status, kind.as_str()), (404, "ResourceNotFoundException"));
        // A new bus of the same name does not answer to the old ARN.
        let fresh = create(&state, "a-bus");
        assert_ne!(fresh, a);
        let (status, kind, message) = fault(call(&state, "UpdateEventBus", &json!({ "EventBusArn": a })));
        assert_eq!((status, kind.as_str()), (404, "ResourceNotFoundException"));
        assert_eq!(message, format!("Event bus not found: a-bus"));
        let (_, kind, message) = fault(call(
            &state,
            "UpdateEventBus",
            &json!({ "EventBusArn": "arn:aws:events:eu-west-1:000000000000:event-busv2/a-bus/aaaaaaaaaaaaaaaaaaaaaaaaa" }),
        ));
        assert_eq!((kind.as_str(), message.as_str()), ("InvalidInputException", "The region or partition in EventBusArn does not match this endpoint"));
    }

    #[test]
    fn resource_policies_follow_their_revisions() {
        let state = EventBridgeV2State::default();
        let arn = create(&state, "policies");
        let resource = json!({ "ResourceArn": arn });

        assert_eq!(ok(&state, "ListResourcePolicies", &resource)["PolicySummaries"], json!([]));
        let (status, kind, message) = fault(call(&state, "GetResourcePolicy", &resource));
        assert_eq!((status, kind.as_str(), message.as_str()), (404, "ResourceNotFoundException", "No 'default' resource policy is attached to this event bus"));

        let document = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "allow",
                "Principal": { "AWS": ["111111111111", "222222222222", "arn:aws:iam::333333333333:root"] },
                "Action": "events:PutEvents",
                "Resource": arn,
            }],
        })
        .to_string();
        let put = ok(
            &state,
            "PutResourcePolicy",
            &json!({ "ResourceArn": arn, "PolicyDocument": document, "ExpectedRevisionId": "NO_POLICY" }),
        );
        let revision = put["RevisionId"].as_str().unwrap().to_string();
        assert_eq!(put["PolicyName"], "default");
        assert_eq!(put["ResourceArn"], arn);
        // Put answers the identity only; the kept document is read back.
        let got = ok(&state, "GetResourcePolicy", &resource);
        let kept: Value = serde_json::from_str(got["PolicyDocument"].as_str().unwrap()).unwrap();
        assert_eq!(kept["Statement"][0]["Effect"], "Allow");
        assert_eq!(
            kept["Statement"][0]["Principal"]["AWS"],
            json!(["arn:aws:iam::111111111111:root", "arn:aws:iam::222222222222:root", "arn:aws:iam::333333333333:root"])
        );
        assert_eq!(kept["Statement"][0]["Resource"], arn);

        let got = ok(&state, "GetResourcePolicy", &resource);
        assert_eq!(got["RevisionId"], revision);
        assert_eq!(got["PolicyDocument"].as_str().unwrap(), kept.to_string());
        assert_eq!(got["PolicyName"], "default");
        let list = ok(&state, "ListResourcePolicies", &resource);
        assert_eq!(list["PolicySummaries"][0]["RevisionId"], revision);
        assert_eq!(
            list["PolicySummaries"][0],
            json!({ "PolicyName": "default", "RevisionId": revision })
        );

        // A stale revision is a conflict, with or without a policy in place.
        let (_, kind, _) = fault(call(
            &state,
            "PutResourcePolicy",
            &json!({ "ResourceArn": arn, "PolicyDocument": document, "ExpectedRevisionId": "stale" }),
        ));
        assert_eq!(kind, "ConflictException");
        let (_, kind, _) = fault(call(
            &state,
            "PutResourcePolicy",
            &json!({ "ResourceArn": arn, "PolicyDocument": document, "ExpectedRevisionId": "NO_POLICY" }),
        ));
        assert_eq!(kind, "ConflictException");

        // AWS_RAM is read as missing and never written.
        let (status, kind, message) = fault(call(
            &state,
            "PutResourcePolicy",
            &json!({ "ResourceArn": arn, "PolicyDocument": document, "PolicyName": "AWS_RAM" }),
        ));
        assert_eq!((status, kind.as_str(), message.as_str()), (403, "AccessDeniedException", "Only AWS Resource Access Manager can modify the AWS_RAM resource policy"));
        let (status, kind, _) = fault(call(&state, "GetResourcePolicy", &json!({ "ResourceArn": arn, "PolicyName": "AWS_RAM" })));
        assert_eq!((status, kind.as_str()), (404, "ResourceNotFoundException"));
        let (_, kind, message) = fault(call(&state, "PutResourcePolicy", &json!({ "ResourceArn": arn, "PolicyDocument": document, "PolicyName": "other" })));
        assert_eq!((kind.as_str(), message.as_str()), ("InvalidInputException", "PolicyName 'other' is not a valid resource policy name. Valid values are 'default' and 'AWS_RAM'."));

        let removed = ok(&state, "DeleteResourcePolicy", &json!({ "ResourceArn": arn, "ExpectedRevisionId": revision }));
        assert_eq!(removed["RevisionId"], revision);
        assert_eq!(ok(&state, "ListResourcePolicies", &resource)["PolicySummaries"], json!([]));
        let again = ok(&state, "DeleteResourcePolicy", &resource);
        assert_eq!(again, json!({}));
        let (_, kind, message) = fault(call(&state, "DeleteResourcePolicy", &json!({ "ResourceArn": arn, "ExpectedRevisionId": "NO_POLICY" })));
        assert_eq!((kind.as_str(), message.as_str()), ("InvalidInputException", "ExpectedRevisionId NO_POLICY is not valid on a request that removes the resource policy. Omit ExpectedRevisionId, or supply the policy's current revision ID."));
        let missing = format!("arn:aws:events:us-east-1:000000000000:event-busv2/gone/{}", "a".repeat(25));
        assert_eq!(ok(&state, "DeleteResourcePolicy", &json!({ "ResourceArn": missing })), json!({}));
        let (status, kind, message) = fault(call(&state, "PutResourcePolicy", &json!({ "ResourceArn": missing, "PolicyDocument": document })));
        assert_eq!((status, kind.as_str(), message.as_str()), (404, "ResourceNotFoundException", "Event bus not found: gone"));

        // Policy documents are checked before they are kept.
        let refuse = |document: &str| {
            let (_, kind, message) = fault(call(&state, "PutResourcePolicy", &json!({ "ResourceArn": arn, "PolicyDocument": document })));
            (kind, message)
        };
        assert_eq!(refuse("{}").1, "PolicyDocument must not be the empty policy \"{}\". Use DeleteResourcePolicy to remove the resource policy.");
        for invalid in [
            "not json",
            "[]",
            r#"{"Version":"2012-10-17"}"#,
            r#"{"Version":"1999-01-01","Statement":[]}"#,
            r#"{"Version":"2012-10-17","Extra":1,"Statement":[{"Effect":"Allow","Principal":"*","Action":"a","Resource":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"a","Resource":"*","NotResource":"*"}]}"#,
            r#"{"Statement":[{"Effect":"maybe","Principal":"*","Action":"a","Resource":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":{"Service":[]},"Action":"a","Resource":"*"}]}"#,
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"a","Resource":"*","Condition":{"NotAnOperator":{"k":"v"}}}]}"#,
        ] {
            let (kind, message) = refuse(invalid);
            assert_eq!((kind.as_str(), message.as_str()), ("InvalidInputException", "The resource policy is invalid"), "{invalid}");
        }
        assert_eq!(refuse(r#"{"Statement":[{"Effect":"Allow","Principal":"*","Resource":"*"}]}"#).1, "Missing required field Action");
        assert_eq!(refuse(r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"a"}]}"#).1, "Missing required field Resource");
        assert_eq!(refuse(r#"{"Statement":[{"Effect":"Allow","NotPrincipal":"*","Action":"a","Resource":"*"}]}"#).1, "Allow with NotPrincipal is not allowed.");
        ok(&state, "PutResourcePolicy", &json!({
            "ResourceArn": arn,
            "PolicyDocument": r#"{"Id":"bus","Statement":{"Condition":{"IpAddress":{"aws:SourceIp":["10.0.0.0/8","192.168.0.0/16"]}},"Effect":"Deny","NotAction":["b","a"],"NotResource":"r","NotPrincipal":{"Service":["events.amazonaws.com"]}}}"#,
        }));
        let kept = ok(&state, "GetResourcePolicy", &resource);
        let document: Value = serde_json::from_str(kept["PolicyDocument"].as_str().unwrap()).unwrap();
        assert_eq!(document["Version"], "2008-10-17");
        assert_eq!(document["Id"], "bus");
        let statement = &document["Statement"][0];
        assert_eq!(statement["NotAction"], json!(["b", "a"]));
        assert_eq!(statement["Condition"]["IpAddress"]["aws:SourceIp"], json!(["10.0.0.0/8", "192.168.0.0/16"]));
        assert_eq!(statement["NotPrincipal"]["Service"], "events.amazonaws.com");
    }

    #[test]
    fn tags_refuse_reserved_keys_and_keep_their_limits() {
        let state = EventBridgeV2State::default();
        let arn = create(&state, "tagged");
        let resource = json!({ "ResourceArn": arn });

        // A reserved key is refused and changes nothing.
        let (status, kind, message) = fault(call(
            &state,
            "TagResource",
            &json!({ "ResourceArn": arn, "Tags": { "aws:x": "v", "Team": "pay" } }),
        ));
        assert_eq!((status, kind.as_str(), message.as_str()), (403, "AccessDeniedException", "Not authorized to set or remove tag keys with the reserved 'aws:' prefix"));
        assert_eq!(ok(&state, "ListTagsForResource", &resource)["Tags"], json!({}));
        let (status, kind, _) = fault(call(&state, "CreateEventBus", &json!({ "Name": "reserved", "Tags": { "AWS:owned": "y" } })));
        assert_eq!((status, kind.as_str()), (403, "AccessDeniedException"));
        assert!(state.buses.get(&storage_key("reserved")).is_none());

        ok(&state, "TagResource", &json!({ "ResourceArn": arn, "Tags": { "Team": "pay", "Cost": "x" } }));
        ok(&state, "TagResource", &json!({ "ResourceArn": arn, "Tags": { "Team": "billing" } }));
        let tags = ok(&state, "ListTagsForResource", &resource);
        assert_eq!(tags["Tags"], json!({ "Cost": "x", "Team": "billing" }));
        ok(&state, "UntagResource", &json!({ "ResourceArn": arn, "TagKeys": ["Cost", "absent"] }));
        assert_eq!(ok(&state, "ListTagsForResource", &resource)["Tags"], json!({ "Team": "billing" }));
        let (status, kind, _) = fault(call(&state, "UntagResource", &json!({ "ResourceArn": arn, "TagKeys": ["aws:x"] })));
        assert_eq!((status, kind.as_str()), (403, "AccessDeniedException"));
        assert_eq!(ok(&state, "ListTagsForResource", &resource)["Tags"], json!({ "Team": "billing" }));

        // Tags created with the bus count toward the stored limit.
        let many: serde_json::Map<String, Value> = (0..51)
            .map(|n| (format!("k{n:02}"), Value::String("v".into())))
            .collect();
        let (status, kind, message) = fault(call(&state, "CreateEventBus", &json!({ "Name": "many", "Tags": many })));
        assert_eq!((status, kind.as_str(), message.as_str()), (400, "LimitExceededException", "The maximum number of tags for this resource was exceeded."));
        // The bus keeps one tag of its own, so 49 more fill it.
        let full: serde_json::Map<String, Value> = (0..49)
            .map(|n| (format!("k{n:02}"), Value::String("v".into())))
            .collect();
        ok(&state, "TagResource", &json!({ "ResourceArn": arn, "Tags": full }));
        let (status, kind, _) = fault(call(&state, "TagResource", &json!({ "ResourceArn": arn, "Tags": { "over": "v" } })));
        assert_eq!((status, kind.as_str()), (400, "LimitExceededException"));
        let (_, kind, message) = fault(call(&state, "CreateEventBus", &json!({ "Name": "padded", "Tags": { " key": "v" } })));
        assert_eq!((kind.as_str(), message.as_str()), ("InvalidInputException", "Tag key  key must be 1-128 characters and not start or end with whitespace."));
        let (_, _kind, message) = fault(call(&state, "CreateEventBus", &json!({ "Name": "padded", "Tags": { "k": "v " } })));
        assert_eq!(message, "Tag value for k must be at most 256 characters and not start or end with whitespace.");

        // Another account, another Region, an unknown id and another resource kind.
        let other = |account: &str, name: &str| {
            format!("arn:aws:events:us-east-1:{account}:event-busv2/{name}/aaaaaaaaaaaaaaaaaaaaaaaaa")
        };
        let (status, kind, _) = fault(call(&state, "ListTagsForResource", &json!({ "ResourceArn": other("111111111111", "tagged") })));
        assert_eq!((status, kind.as_str()), (403, "AccessDeniedException"));
        let (_, kind, message) = fault(call(
            &state,
            "ListTagsForResource",
            &json!({ "ResourceArn": "arn:aws:events:eu-west-1:000000000000:event-busv2/tagged/aaaaaaaaaaaaaaaaaaaaaaaaa" }),
        ));
        assert_eq!((kind.as_str(), message.as_str()), ("InvalidInputException", "The region or partition in ResourceArn does not match this endpoint"));
        let (_, kind, message) = fault(call(&state, "ListTagsForResource", &json!({ "ResourceArn": other("000000000000", "tagged") })));
        assert_eq!((kind.as_str(), message.as_str()), ("ResourceNotFoundException", "Event bus not found: tagged"));
        let (_, kind, message) = fault(call(&state, "ListTagsForResource", &json!({ "ResourceArn": other("000000000000", "nope") })));
        assert_eq!((kind.as_str(), message.as_str()), ("ResourceNotFoundException", "Resource does not exist"));
        let subscriber = "arn:aws:events:us-east-1:000000000000:subscriber/tagged/aaaaaaaaaaaaaaaaaaaaaaaaa";
        let (status, kind, message) = fault(call(&state, "TagResource", &json!({ "ResourceArn": subscriber, "Tags": { "k": "v" } })));
        assert_eq!((status, kind.as_str(), message.as_str()), (404, "ResourceNotFoundException", format!("Subscriber not found: {subscriber}").as_str()));
    }

    #[test]
    fn request_shapes_are_checked_before_the_service_reads_them() {
        let state = EventBridgeV2State::default();
        let arn = create(&state, "shapes");

        let (status, kind, message) = fault(call(&state, "TagResource", &json!({ "ResourceArn": arn })));
        assert_eq!((status, kind.as_str(), message.as_str()), (400, "InvalidInputException", "1 validation error detected: Value null at 'tags' failed to satisfy constraint: Member must not be null"));
        let (_, _kind, message) = fault(call(&state, "UntagResource", &json!({ "ResourceArn": arn, "TagKeys": [] })));
        assert_eq!(message, "1 validation error detected: Value at 'tagKeys' failed to satisfy constraint: Member must have length greater than or equal to 1");
        let (_, _kind, message) = fault(call(&state, "GetResourcePolicy", &json!({ "ResourceArn": "not-an-arn" })));
        assert_eq!(message, format!("1 validation error detected: Value 'not-an-arn' at 'resourceArn' failed to satisfy constraint: Member must satisfy regular expression '{BUS_ARN_PATTERN}'"));
        let (_, _kind, message) = fault(call(&state, "ListResourcePolicies", &json!({ "ResourceArn": arn, "MaxResults": 0 })));
        assert_eq!(message, "1 validation error detected: Value '0' at 'maxResults' failed to satisfy constraint: Member must have value greater than or equal to 1");
        let (_, kind, message) = fault(call(
            &state,
            "UpdateEventBus",
            &json!({ "EventBusArn": arn, "StorageConfiguration": { "RetentionPeriodInDays": 400 }, "Description": "line\nbreak" }),
        ));
        assert_eq!(kind, "InvalidInputException");
        assert_eq!(
            message,
            format!(
                "2 validation errors detected: Value '400' at 'storageConfiguration.retentionPeriodInDays' failed to satisfy constraint: Member must have value less than or equal to 365; \
                 Value '{}' at 'description' failed to satisfy constraint: Member must satisfy regular expression '{DESCRIPTION_PATTERN}'",
                "line\nbreak"
            )
        );

        // A member of the wrong JSON type is a SerializationException with no message member.
        let (status, body, _) = call(&state, "PutResourcePolicy", &json!({ "ResourceArn": arn, "PolicyDocument": 5 }));
        assert_eq!(status, 400);
        assert_eq!(body, json!({ "__type": "SerializationException" }));
        let (_, body, _) = call(&state, "ListResourcePolicies", &json!({ "ResourceArn": arn, "MaxResults": "ten" }));
        assert_eq!(body["__type"], "SerializationException");
    }
}
