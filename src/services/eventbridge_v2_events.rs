//! EventBridge V2: subscribers, event sources and events (`PutEvents`,
//! `PutRawEvents`).
//!
//! A child of `eventbridge_v2`, so it reads the bus records, the error
//! encoder and the tag helpers there. A subscriber's settings and state, an
//! event source with its secret, and the events a bus retains are stored as
//! asked. Nothing is delivered to a target (DEBT-014), no webhook is
//! received, and there is no schema registry.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::*;
use crate::services::secretsmanager::Secret;

const RUNNING: &str = "RUNNING";
const STOPPED: &str = "STOPPED";
const ACTIVE: &str = "ACTIVE";
const CREATE_FAILED: &str = "CREATE_FAILED";
const UPDATE_FAILED: &str = "UPDATE_FAILED";
const PUT_EVENTS_CONTENT_TYPE: &str = "application/eventbridge+json";
const WEBHOOK: &str = "WebhookEventsConfiguration";
const AWS_SERVICE: &str = "AwsServiceEventsConfiguration";
const PARTNER: &str = "PartnerEventsConfiguration";
const WEBHOOK_TYPE: &str = "WEBHOOK_EVENTS";
const AWS_SERVICE_TYPE: &str = "AWS_SERVICE_EVENTS";
const STATIC_TOKEN: &str = "StaticTokenAuthConfiguration";
const BASIC: &str = "BasicHttpAuthConfiguration";
const HMAC: &str = "HmacAuthConfiguration";
const KMS_KEY_IDENTIFIER: &str = "KmsKeyIdentifier";
const PARAMETER_BLOCKS: &[&str] = &[
    "LambdaParameters",
    "SqsParameters",
    "SnsParameters",
    "EventBusV2Parameters",
    "UniversalTargetParameters",
];
const UPDATABLE_SETTINGS: &[&str] = &[
    "Description",
    "State",
    "FilterConfiguration",
    "BatchConfiguration",
    "Transformer",
    "RetryPolicy",
    "OnFailureConfiguration",
    "LogConfiguration",
];
const AUTH_MEMBERS: &[&str] = &[STATIC_TOKEN, BASIC, HMAC];
const SECRET_MEMBERS: &[&str] = &["SecretValue", "Username", "Password"];
const MIN_HMAC_SECRET_BYTES: usize = 16;
const MAX_HMAC_SECRET_BYTES: usize = 512;
const MAX_BUS_METADATA_ENTRIES: usize = 100;
const MAX_FILTERS: usize = 50;
const MAX_PATTERN_BYTES: usize = 4096;
const MAX_OR_COMBINATIONS: i64 = 1000;
const MAX_TOTAL_BYTES: i64 = 1_048_576;
const MAX_UNIVERSAL_INPUT: usize = 262_144;
/// Five minutes, counted from the first time a key was seen.
const DEDUP_WINDOW_MILLIS: i64 = 5 * 60 * 1000;
const ROTATION_TOKEN_MEMORY_MILLIS: i64 = 8 * 3_600_000;
const GENERATED_SECRET_BYTES: usize = 32;
const OWNING_SERVICE: &str = "events-webhook";
const WEBHOOK_HOST_LABELS: &str = "c01.events-webhook.";
const TOKEN_NAMESPACE: &str = "event-sourcev2";
const ROTATION_MEMBERS: &[(&str, &str)] = &[
    (STATIC_TOKEN, "StaticTokenSecretValue"),
    (BASIC, "BasicHttpPassword"),
    (HMAC, "HmacSecretValue"),
];
const BLOCKED_READS: &[&str] = &[
    "dynamodb:query",
    "dynamodb:scan",
    "dynamodb:batchGetItem",
    "dynamodb:transactGetItems",
    "sqs:receiveMessage",
    "cloudtrail:lookupEvents",
    "cloudformation:validateTemplate",
    "servicecatalog:searchProducts",
    "bedrockruntime:invokeModel",
];

const REFUSED_COMMON_HEADERS: &[&str] = &[
    "host",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "connection",
    "transfer-encoding",
    "cookie",
    "via",
    "upgrade",
    "te",
    "keep-alive",
    "forwarded",
    "proxy-authorization",
    "trailer",
    "proxy-connection",
    "max-forwards",
];
const REFUSED_AUTH_HEADERS: &[&str] = &["content-length", "set-cookie"];
const REFUSED_METADATA_HEADERS: &[&str] = &["authorization"];

const QUEUE_ARN_PATTERN: &str = "arn:aws(-[a-z0-9]+)*:sqs:[a-z][a-z0-9]*(-[a-z0-9]+)*:[0-9]{12}:([A-Za-z0-9_-]{1,80}|\
     [A-Za-z0-9_-]{1,75}\\.fifo)(?![\\s\\S]).*";
const ROLE_ARN_PATTERN: &str = "arn:aws(-[a-z0-9]+)*:iam::\\d{12}:role\\/[\\w+=,.@/-]+";
const SOURCE_KINDS: &[&str] = &[
    "event-sourcev2/aws.service",
    "event-sourcev2/aws.partner",
    "event-sourcev2/webhook",
];

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// Milliseconds since the epoch; tests inject their own.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Subscriber {
    pub name: String,
    pub arn: String,
    pub event_bus_arn: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    pub starting_position: String,
    pub state: String,
    #[serde(default)]
    pub point_in_time_configuration: Option<Value>,
    pub invoke_configuration: Value,
    #[serde(default)]
    pub filter_configuration: Option<Value>,
    #[serde(default)]
    pub transformer: Option<Value>,
    #[serde(default)]
    pub batch_configuration: Option<Value>,
    #[serde(default)]
    pub retry_policy: Option<Value>,
    #[serde(default)]
    pub on_failure_configuration: Option<Value>,
    #[serde(default)]
    pub log_configuration: Option<Value>,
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
    pub _revoked: bool,
    /// Where a stopped subscriber resumes, as a sequence number.
    #[serde(default)]
    pub _resume_sequence_number: Option<String>,
    #[serde(default)]
    pub _replay_pending: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RotationRequest {
    pub request_hash: String,
    /// Epoch milliseconds.
    pub rotated_at: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EventSource {
    pub name: String,
    pub arn: String,
    pub event_bus_arn: String,
    #[serde(default)]
    pub description: Option<String>,
    /// The configuration a describe returns, without any secret.
    pub configuration: Value,
    pub state: String,
    /// Epoch milliseconds.
    pub creation_time: i64,
    /// Epoch milliseconds.
    pub last_modified_time: i64,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub _client_token: Option<String>,
    /// The hash of the create request without its client token: the request carries credentials.
    #[serde(default)]
    pub _create_request_hash: Option<String>,
    #[serde(default)]
    pub _webhook_host_id: Option<String>,
    #[serde(default)]
    pub _webhook_token: Option<String>,
    #[serde(default)]
    pub secret_arn: Option<String>,
    #[serde(default)]
    pub _revoked: bool,
    #[serde(default)]
    pub _rotation_requests: BTreeMap<String, RotationRequest>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RetainedEvent {
    pub event_bus_arn: String,
    pub sequence_number: String,
    /// Epoch milliseconds.
    pub ingestion_time: i64,
    pub data: Value,
    pub metadata: Value,
    pub system_metadata: Value,
    #[serde(default)]
    pub raw_data: Option<String>,
}

/// The ids an accepted entry gets, which are also its deduplication key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EventIds {
    pub event_group_id: String,
    pub deduplication_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub event_id: String,
    pub sequence_number: String,
}

/// What one entry is answered as: published, a repeat inside the window, or refused.
enum Outcome {
    Published(Published),
    Deduplicated(Published),
    Refused(&'static str, String),
}

/// An entry ready to publish, with the event it becomes, or its refusal.
#[derive(Clone)]
enum Draft {
    Ready { ids: EventIds, event: RetainedEvent },
    Refused(&'static str, String),
}

/// A key the deduplication window saw, with what it published and when.
#[derive(Clone)]
pub(super) struct Seen {
    pub(super) ids: EventIds,
    pub(super) at: i64,
    pub(super) published: Published,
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
        "CreateSubscriber" => create_subscriber(state, request).map(|subscriber| {
            let mut response = subscriber_identity(&subscriber);
            response["CreationTime"] = epoch_seconds(subscriber.creation_time);
            response
        }),
        "DescribeSubscriber" => describe_subscriber(state, request),
        "ListSubscribers" => list_subscribers(state, request),
        "UpdateSubscriber" => update_subscriber(state, request),
        "DeleteSubscriber" => delete_subscriber(state, request).map(|()| json!({})),
        "CreateEventSource" => create_event_source(state, request),
        "DescribeEventSource" => describe_event_source(state, request),
        "ListEventSources" => list_event_sources(state, request),
        "UpdateEventSource" => update_event_source(state, request),
        "RotateWebhookCredentials" => rotate_webhook_credentials(state, request),
        "RevokeResource" => revoke_resource(state, request),
        "DeleteEventSource" => delete_event_source(state, request).map(|()| json!({})),
        "PutEvents" => put_events(state, request),
        "PutRawEvents" => put_raw_events(state, request),
        other => Err(invalid_input(&format!("Operation {other} is not supported."))
            .with_code("UnsupportedOperation")),
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

fn conflict(message: &str) -> LawsError {
    invalid_input(message)
        .with_code("InvalidStateException")
        .with_status(409)
}

fn in_use(message: &str) -> LawsError {
    invalid_input(message)
        .with_code("ResourceInUseException")
        .with_status(409)
}

fn already_exists() -> LawsError {
    invalid_input("Resource already exists")
        .with_code("ResourceAlreadyExistsException")
        .with_status(409)
}

fn idempotent_mismatch(token: &str) -> LawsError {
    invalid_input(&format!("ClientToken {token} was used with a different request."))
        .with_code("IdempotentParameterMismatchException")
        .with_status(409)
}

const SOURCE_MISMATCH: &str = "ClientToken was used by a previous request with different parameters";

fn source_mismatch() -> LawsError {
    invalid_input(SOURCE_MISMATCH)
        .with_code("IdempotentParameterMismatchException")
        .with_status(409)
}

fn source_not_found(arn: &str) -> LawsError {
    not_found(&format!("EventSource not found: {arn}"))
}

fn bus_missing() -> LawsError {
    not_found("Resource does not exist")
}

fn bus_not_found(name: &str) -> LawsError {
    not_found(&format!("Event bus not found: {name}"))
}

fn provisioning_failed() -> LawsError {
    invalid_input("EventSource forwarding could not be provisioned: InvalidEventPatternException")
}

// ---------------------------------------------------------------------------
// Bus delete guard
// ---------------------------------------------------------------------------

/// Refuses a bus that still has a subscriber or an event source that is not revoked.
pub fn bus_delete_guard(state: &EventBridgeV2State, bus: &Bus) -> Result<(), LawsError> {
    let has_subscribers = subscribers_of(state, bus).iter().any(|s| !s._revoked);
    if has_sources_on(state, &bus.arn) {
        return Err(in_use(&format!(
            "The event bus cannot be deleted because it has {} that are not revoked. Delete or revoke \
             them and retry.",
            if has_subscribers {
                "subscribers and event sources"
            } else {
                "one or more event sources"
            }
        )));
    }
    if has_subscribers {
        return Err(in_use(&format!(
            "Event bus {} still has subscribers; delete them first.",
            bus.name
        )));
    }
    Ok(())
}

/// Moves a deleted bus's revoked subscribers under a key a new bus of the same name cannot reach.
pub fn orphan_subscribers(state: &EventBridgeV2State, bus: &Bus) {
    for subscriber in subscribers_of(state, bus) {
        // Written before the old entry goes, so a stop between the two writes loses nothing.
        state.subscribers.insert(orphan_key(&subscriber), subscriber.clone());
        state
            .subscribers
            .remove(&subscriber_key(&bus.name, &subscriber.name));
    }
}

/// Drops the retained events and the deduplication keys of a deleted bus.
pub fn forget_bus(state: &EventBridgeV2State, bus_arn: &str) {
    let prefix = format!("{bus_arn}::");
    let keys: Vec<String> = state
        .retained
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.key().to_string())
        .collect();
    for key in keys {
        state.retained.remove(&key);
    }
    if let Ok(mut seen) = state.dedup.lock() {
        seen.remove(bus_arn);
    }
}

// ---------------------------------------------------------------------------
// Subscribers
// ---------------------------------------------------------------------------

fn create_subscriber(state: &EventBridgeV2State, request: &Value) -> Result<Subscriber, LawsError> {
    let name = require_name(request)?;
    let event_bus_arn = require_text(request, "EventBusArn")?;
    let tags = read_tags(&request["Tags"])?;
    let client_token = optional_client_token(request)?;
    refuse_reserved_tag_keys(tags.keys().map(String::as_str))?;
    let filter_configuration = structure_value(request, "FilterConfiguration")?;
    require_point_type(request)?;
    let create_request = without_client_token(request);

    // AWS answers the tag limit, not the mismatch, for a token an earlier create used for another name.
    let in_region = if client_token.is_some() {
        subscribers_in_region(state)
    } else {
        Vec::new()
    };
    if let Some(token) = &client_token {
        if in_region
            .iter()
            .any(|s| s._client_token.as_deref() == Some(token.as_str()) && s.name != name)
        {
            require_stored_tag_limit(tags.len())?;
        }
        if let Some(found) = in_region
            .iter()
            .find(|s| s._client_token.as_deref() == Some(token.as_str()))
        {
            if found._create_request.as_deref() != Some(create_request.as_str()) {
                return Err(idempotent_mismatch(token));
            }
            return Ok(found.clone());
        }
    }

    let bus = require_event_bus(state, event_bus_arn)?;
    let key = subscriber_key(&bus.name, name);
    if state.subscribers.get(&key).is_some() {
        return Err(already_exists());
    }

    let now = now(state);
    let mut subscriber = Subscriber {
        name: name.to_string(),
        arn: format!(
            "arn:aws:events:{}:{}:subscriber/{}/{}",
            region(),
            account_id(),
            name,
            new_id()
        ),
        event_bus_arn: bus.arn.clone(),
        description: None,
        kind: optional_enum(request, "Type", &["FIFO", "UNORDERED"], Some("UNORDERED"))?,
        starting_position: optional_enum(
            request,
            "StartingPosition",
            &["LATEST", "POINT_IN_TIME"],
            Some("LATEST"),
        )?,
        state: String::new(),
        point_in_time_configuration: normalized_point_in_time(optional_structure(
            request,
            "PointInTimeConfiguration",
        )?)?,
        invoke_configuration: Value::Null,
        filter_configuration: None,
        transformer: None,
        batch_configuration: None,
        retry_policy: None,
        on_failure_configuration: None,
        log_configuration: None,
        creation_time: now,
        last_modified_time: now,
        tags: BTreeMap::new(),
        _client_token: client_token,
        _create_request: Some(create_request),
        _revoked: false,
        _resume_sequence_number: None,
        _replay_pending: false,
    };
    apply_settings(&mut subscriber, request, filter_configuration.clone())?;
    require_filters(filter_configuration.as_ref())?;
    require_point_in_time(state, request, &subscriber, &bus)?;
    require_stored_tag_limit(tags.len())?;
    require_deliverable(&subscriber)?;

    if subscriber.state != RUNNING {
        subscriber._resume_sequence_number = Some(following_sequence_number(&bus));
        subscriber._replay_pending = subscriber.starting_position == "POINT_IN_TIME";
    }
    state.subscribers.insert(key, subscriber.clone());
    Ok(subscriber)
}

/// The members `CreateSubscriber`, `UpdateSubscriber` and `DescribeSubscriber` all answer with.
fn subscriber_identity(subscriber: &Subscriber) -> Value {
    let mut response = json!({
        "SubscriberArn": subscriber.arn,
        "Name": subscriber.name,
        "EventBusArn": subscriber.event_bus_arn,
        "Type": subscriber.kind,
        "StartingPosition": subscriber.starting_position,
        "State": subscriber.state,
    });
    if let Some(configuration) = &subscriber.point_in_time_configuration {
        response["PointInTimeConfiguration"] = configuration.clone();
    }
    response
}

fn describe_subscriber(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    let subscriber = require_subscriber(state, require_text(request, "SubscriberArn")?)?;
    let mut response = subscriber_identity(&subscriber);
    let bus_exists = find_event_bus(state, &subscriber.event_bus_arn).is_some();
    if bus_exists {
        response["InvokeConfiguration"] = subscriber.invoke_configuration.clone();
    }
    if let Some(description) = &subscriber.description {
        response["Description"] = Value::String(if bus_exists {
            description.clone()
        } else {
            "*** Not accessible: event bus deleted ***".to_string()
        });
    }
    if bus_exists {
        for (field, value) in [
            ("FilterConfiguration", &subscriber.filter_configuration),
            ("BatchConfiguration", &subscriber.batch_configuration),
            ("Transformer", &subscriber.transformer),
            ("RetryPolicy", &subscriber.retry_policy),
            ("OnFailureConfiguration", &subscriber.on_failure_configuration),
            ("LogConfiguration", &subscriber.log_configuration),
        ] {
            if let Some(value) = value {
                response[field] = value.clone();
            }
        }
    }
    if subscriber._revoked {
        response["Revoked"] = Value::Bool(true);
    }
    response["CreationTime"] = epoch_seconds(subscriber.creation_time);
    response["LastModifiedTime"] = epoch_seconds(subscriber.last_modified_time);
    Ok(response)
}

fn list_subscribers(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    let name_prefix = optional_name_prefix(request)?;
    let bus = match text(request, "EventBusArn")? {
        Some(arn) => Some(require_event_bus(state, arn)?),
        None => None,
    };
    let mut listed = match &bus {
        Some(bus) => subscribers_of(state, bus),
        None => subscribers_in_region(state),
    };
    listed.retain(|s| name_prefix.is_none_or(|p| s.name.starts_with(p)));
    // A revoked subscriber of a deleted bus can share both names with one on the new bus of that name.
    listed.sort_by(|a, b| subscriber_cursor(a).cmp(&subscriber_cursor(b)));

    let (page, token) = paginate_by(
        &listed,
        subscriber_cursor,
        max_results(request)?,
        next_token(request)?.as_deref(),
        "subscriber",
    )?;
    let subscribers: Vec<Value> = page
        .iter()
        .map(|s| {
            let mut summary = json!({
                "SubscriberArn": s.arn,
                "Name": s.name,
                "EventBusArn": s.event_bus_arn,
                "TargetArn": as_text(&s.invoke_configuration["TargetArn"]),
                "Type": s.kind,
                "State": s.state,
                "CreationTime": epoch_seconds(s.creation_time),
                "LastModifiedTime": epoch_seconds(s.last_modified_time),
                "SubscriberAccountId": arn_account(&s.arn).unwrap_or_default(),
            });
            if s._revoked {
                summary["Revoked"] = Value::Bool(true);
            }
            summary
        })
        .collect();
    let mut response = json!({ "Subscribers": subscribers });
    if let Some(token) = token {
        response["NextToken"] = Value::String(token);
    }
    Ok(response)
}

fn update_subscriber(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    let resume_position = text(request, "ResumePosition")?;
    if let Some(position) = resume_position {
        if !matches!(position, "LAST_PROCESSED" | "LATEST") {
            return Err(invalid_input(
                "The value at 'resumePosition' failed to satisfy constraint: Member must satisfy enum \
                 value set: [LAST_PROCESSED, LATEST]",
            ));
        }
    }
    let subscriber = require_subscriber(state, require_text(request, "SubscriberArn")?)?;
    let invoke_configuration = optional_structure(request, "InvokeConfiguration")?;
    if invoke_configuration.is_some_and(|c| c.contains_key("TargetArn")) {
        return Err(invalid_input("InvokeConfiguration.TargetArn cannot be updated."));
    }

    // The stored settings in the shape of the request that set them, for the update to overlay.
    let mut settings = Map::new();
    if let Some(description) = &subscriber.description {
        settings.insert("Description".into(), Value::String(description.clone()));
    }
    settings.insert("InvokeConfiguration".into(), subscriber.invoke_configuration.clone());
    settings.insert("FilterConfiguration".into(), optional(&subscriber.filter_configuration));
    settings.insert("Transformer".into(), optional(&subscriber.transformer));
    settings.insert("BatchConfiguration".into(), optional(&subscriber.batch_configuration));
    settings.insert("RetryPolicy".into(), optional(&subscriber.retry_policy));
    settings.insert(
        "OnFailureConfiguration".into(),
        optional(&subscriber.on_failure_configuration),
    );
    settings.insert("LogConfiguration".into(), optional(&subscriber.log_configuration));
    settings.insert("State".into(), Value::String(subscriber.state.clone()));
    settings.insert("Tags".into(), tags_value(&subscriber.tags));
    for field in UPDATABLE_SETTINGS {
        if let Some(value) = request.get(*field).filter(|v| !v.is_null()) {
            settings.insert((*field).to_string(), value.clone());
        }
    }
    if let Some(invoke) = invoke_configuration {
        // The target stays the subscriber's own.
        let mut invoke = invoke.clone();
        invoke.insert(
            "TargetArn".into(),
            subscriber.invoke_configuration["TargetArn"].clone(),
        );
        settings.insert("InvokeConfiguration".into(), Value::Object(invoke));
    }
    let subscriber = change_settings(state, &subscriber, &Value::Object(settings), resume_position)?;
    let mut response = subscriber_identity(&subscriber);
    response["LastModifiedTime"] = epoch_seconds(subscriber.last_modified_time);
    Ok(response)
}

fn delete_subscriber(state: &EventBridgeV2State, request: &Value) -> Result<(), LawsError> {
    let subscriber = require_subscriber(state, require_text(request, "SubscriberArn")?)?;
    state.subscribers.remove(&key_of(state, &subscriber));
    Ok(())
}

/// Stores a new record with `subscriber`'s identity and `settings`, so a refused change changes nothing.
fn change_settings(
    state: &EventBridgeV2State,
    subscriber: &Subscriber,
    settings: &Value,
    resume_position: Option<&str>,
) -> Result<Subscriber, LawsError> {
    let filter_configuration = structure_value(settings, "FilterConfiguration")?;
    let mut changed = subscriber.clone();
    apply_settings(&mut changed, settings, filter_configuration.clone())?;
    require_filters(filter_configuration.as_ref())?;
    if subscriber._revoked {
        return Err(conflict("Subscriber is revoked and cannot be updated"));
    }
    let stopped = subscriber.state != RUNNING;
    let resuming = stopped && changed.state == RUNNING;
    if resume_position.is_some() && !resuming {
        return Err(invalid_input(
            "ResumePosition may only be provided on an UpdateSubscriber call that transitions State from \
             STOPPED to RUNNING",
        ));
    }
    if resume_position == Some("LATEST") && subscriber._replay_pending {
        return Err(invalid_input(&format!(
            "ResumePosition LATEST is not allowed while the subscriber is still catching up to the latest \
             events. Use LAST_PROCESSED to resume delivery{}",
            if has_end_point(subscriber) {
                "."
            } else {
                ", or use LATEST once the subscriber has caught up."
            }
        )));
    }
    require_deliverable(&changed)?;
    if !stopped && changed.state != RUNNING {
        changed._resume_sequence_number =
            Some(following_sequence_number(&require_event_bus(state, &subscriber.event_bus_arn)?));
    }
    if resuming {
        // The bus must still exist for the subscriber to resume on.
        require_event_bus(state, &subscriber.event_bus_arn)?;
        changed._resume_sequence_number = None;
        changed._replay_pending = false;
    }
    changed.last_modified_time = now(state);
    store_subscriber(state, subscriber, changed.clone());
    Ok(changed)
}

/// Reads the settings `request` gives: target, filters, transformer, delivery settings, state and tags.
fn apply_settings(
    subscriber: &mut Subscriber,
    request: &Value,
    filter_configuration: Option<Value>,
) -> Result<(), LawsError> {
    subscriber.description = optional_description(request)?;
    subscriber.invoke_configuration = invoke_configuration(request, &subscriber.event_bus_arn)?;
    subscriber.filter_configuration = filter_configuration;
    let target = target_type_of(&subscriber.invoke_configuration)?;
    subscriber.transformer = transformer(request, target)?;
    let batch_configuration = bounded_integers(
        request,
        "BatchConfiguration",
        &[("MaxBatchSize", 1, 500), ("MaxBatchWindowInSeconds", 0, 300)],
    )?;
    if let Some(batch) = &batch_configuration {
        if Some(batch) != subscriber.batch_configuration.as_ref() {
            require_target_max_batch_size(target, batch.get("MaxBatchSize"))?;
        }
    }
    if target == TargetType::Universal {
        require_universal_batch(&batch_configuration)?;
        require_invocation_timeout(string_member(
            &subscriber.invoke_configuration["UniversalTargetParameters"],
            "InvocationTimeoutSeconds",
        ))?;
    }
    subscriber.batch_configuration = batch_configuration;
    let retry_policy = bounded_integers(
        request,
        "RetryPolicy",
        &[("MaxRetryAttempts", 0, 185), ("MaxEventAgeInSeconds", 60, 86_400)],
    )?;
    if let Some(retry) = &retry_policy {
        optional_enum(retry, "RetryStrategy", &["ALL"], None)?;
    }
    subscriber.retry_policy = retry_policy;
    if target == TargetType::ClassicBus {
        require_subscriber_account(&as_text(&subscriber.invoke_configuration["TargetArn"]))?;
    }
    subscriber.on_failure_configuration = on_failure_configuration(request)?;
    let log_configuration = optional_structure(request, "LogConfiguration")?.map(|log| Value::Object(log.clone()));
    if let Some(log) = &log_configuration {
        optional_enum(log, "Level", &["OFF", "ERROR", "INFO"], None)?;
        optional_enum(log, "IncludePayload", &["FULL", "ON_ERROR_ONLY"], None)?;
    }
    subscriber.log_configuration = log_configuration;
    subscriber.state = optional_enum(request, "State", &[RUNNING, STOPPED], Some(RUNNING))?;
    subscriber.tags = read_tags(&request["Tags"])?;
    Ok(())
}

fn require_deliverable(subscriber: &Subscriber) -> Result<(), LawsError> {
    let target_arn = as_text(&subscriber.invoke_configuration["TargetArn"]);
    if target_type_of(&subscriber.invoke_configuration)? == TargetType::Universal
        && !is_sqs_send_message(&target_arn)
    {
        return Err(invalid_input(&format!(
            "Floci delivers EventBridge V2 events to a universal target only through \
             aws-sdk:sqs:sendMessage; {target_arn} is not one."
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Target and invoke configuration
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TargetType {
    Queue,
    Topic,
    Function,
    Bus,
    ClassicBus,
    Universal,
}

impl TargetType {
    fn parameters_block(self) -> Option<&'static str> {
        match self {
            Self::Queue => Some("SqsParameters"),
            Self::Topic => Some("SnsParameters"),
            Self::Function => Some("LambdaParameters"),
            Self::Bus => Some("EventBusV2Parameters"),
            Self::ClassicBus => None,
            Self::Universal => Some("UniversalTargetParameters"),
        }
    }

    fn max_batch_size(self) -> i64 {
        match self {
            Self::Queue | Self::Topic | Self::ClassicBus => 10,
            Self::Function | Self::Bus => 100,
            Self::Universal => 500,
        }
    }

    fn of(parts: &[&str; 6]) -> Option<Self> {
        let resource = parts[5];
        let kind = resource.split('/').next().unwrap_or_default();
        match parts[2] {
            "sqs" => Some(Self::Queue),
            "sns" => Some(Self::Topic),
            "lambda" => Some(Self::Function),
            "events" if kind == "event-busv2" => Some(Self::Bus),
            "events" if kind == "event-bus" => Some(Self::ClassicBus),
            "events" if is_universal_target(parts) => Some(Self::Universal),
            _ => None,
        }
    }
}

fn is_universal_target(parts: &[&str; 6]) -> bool {
    parts[5].starts_with("aws-sdk:")
}

fn is_universal_candidate(parts: &[&str; 6]) -> bool {
    parts[2] == "events" && parts[5].starts_with("aws-sdk")
}

fn is_sqs_send_message(target_arn: &str) -> bool {
    target_arn == "arn:aws:events:::aws-sdk:sqs:sendMessage"
}

/// The target `InvokeConfiguration.TargetArn` names; the message is floci's, whose delivery floci scopes.
fn target_type_of(invoke_configuration: &Value) -> Result<TargetType, LawsError> {
    let target_arn = as_text(&invoke_configuration["TargetArn"]);
    let parts = parse_arn(&target_arn).ok_or_else(|| invalid_input("InvokeConfiguration.TargetArn must be an ARN."))?;
    if is_universal_candidate(&parts) {
        universal_action(&parts)?;
    }
    TargetType::of(&parts).ok_or_else(|| {
        invalid_input(&format!(
            "Floci delivers EventBridge V2 events only to Amazon SQS queues, Amazon SNS topics, AWS Lambda \
             functions, EventBridge V2 event buses, EventBridge event buses and the universal target \
             aws-sdk:sqs:sendMessage; {target_arn} is not one."
        ))
    })
}

/// The service and action of a universal target, or the refusal for the part of the ARN that is wrong.
fn universal_action(parts: &[&str; 6]) -> Result<(String, String), LawsError> {
    let unsupported = || {
        invalid_input("InvokeConfiguration.TargetArn: TargetArn is not a supported subscriber target")
    };
    let resource = parts[5];
    if !parts[3].is_empty() || !parts[4].is_empty() || !resource.starts_with("aws-sdk:") {
        return Err(unsupported());
    }
    let rest = &resource["aws-sdk:".len()..];
    let Some((service, name)) = rest.split_once(':') else {
        return Err(unsupported());
    };
    if name.is_empty() {
        return Err(unsupported());
    }
    if service.is_empty() {
        return Err(invalid_input(
            "InvokeConfiguration.TargetArn: TargetArn is not a valid ARN",
        ));
    }
    if !service
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(invalid_input(&format!(
            "USI TargetArn service component must be lowercase alphanumeric with hyphens, got: {service}"
        )));
    }
    let mut chars = name.bytes();
    let camel = matches!(chars.next(), Some(b) if b.is_ascii_alphabetic())
        && chars.all(|b| b.is_ascii_alphanumeric());
    if !camel {
        return Err(invalid_input(&format!(
            "USI TargetArn apiAction component must be alphanumeric camelCase, got: {name}"
        )));
    }
    Ok((service.to_string(), name.to_string()))
}

/// The target and its parameters, as floci refuses them.
fn invoke_configuration(request: &Value, own_bus_arn: &str) -> Result<Value, LawsError> {
    let configuration = optional_structure(request, "InvokeConfiguration")?
        .ok_or_else(|| invalid_input("InvokeConfiguration is required."))?;
    let configuration = Value::Object(configuration.clone());
    if let Some(universal) = optional_structure(&configuration, "UniversalTargetParameters")? {
        require_input_shape(string_member(&Value::Object(universal.clone()), "Input"))?;
    }
    let role_arn = require_text(&configuration, "RoleArn")?;
    if role_arn.len() > 1600 || !is_role_arn(role_arn) {
        return Err(invalid_input(
            "InvokeConfiguration.RoleArn must be the ARN of an IAM role.",
        ));
    }
    let target_arn = require_text(&configuration, "TargetArn")?;
    let parts = parse_arn(target_arn)
        .ok_or_else(|| invalid_input("InvokeConfiguration.TargetArn must be an ARN."))?;
    let universal = if is_universal_candidate(&parts) {
        Some(universal_action(&parts)?)
    } else {
        None
    };
    let target = TargetType::of(&parts).ok_or_else(|| {
        invalid_input(&format!(
            "Floci delivers EventBridge V2 events only to Amazon SQS queues, Amazon SNS topics, AWS Lambda \
             functions, EventBridge V2 event buses, EventBridge event buses and the universal target \
             aws-sdk:sqs:sendMessage; {target_arn} is not one."
        ))
    })?;
    let resource = parts[5];
    let resource_form = |form: &str| {
        invalid_input(&format!(
            "InvokeConfiguration.TargetArn: TargetArn resource must be of the form {form}"
        ))
    };
    match target {
        TargetType::Function => {
            let name = resource.strip_prefix("function:").unwrap_or_default();
            let mut segments = name.split(':');
            let form = matches!((segments.next(), segments.next(), segments.next()),
                (Some(n), None, None) | (Some(n), Some(_), None) if !n.is_empty());
            if !form {
                return Err(resource_form("function:{name}[:{qualifier}]"));
            }
        }
        TargetType::Bus => {
            let mut segments = resource.split('/');
            if !matches!((segments.next(), segments.next(), segments.next(), segments.next()),
                (Some("event-busv2"), Some(n), Some(_), None) if !n.is_empty())
            {
                return Err(resource_form("event-busv2/{name}/{id}"));
            }
        }
        TargetType::Queue | TargetType::Topic => {
            if resource.contains(':') || resource.contains('/') {
                return Err(resource_form(if target == TargetType::Topic {
                    "{topicName}"
                } else {
                    "{queueName}"
                }));
            }
        }
        TargetType::ClassicBus => {
            let name = resource.strip_prefix("event-bus/").unwrap_or_default();
            if name.is_empty() || name.contains('/') {
                return Err(resource_form("event-bus/{name}"));
            }
        }
        TargetType::Universal => {}
    }
    if parts[1] != "aws" {
        return Err(invalid_input(&format!(
            "InvokeConfiguration.TargetArn: TargetArn must be in partition {}",
            parts[1]
        )));
    }
    if target != TargetType::Bus && target != TargetType::Universal && parts[3] != region() {
        return Err(invalid_input(&format!(
            "InvokeConfiguration.TargetArn: TargetArn must be in region {}",
            region()
        )));
    }
    if target != TargetType::Universal && target != TargetType::ClassicBus {
        require_subscriber_account(target_arn)?;
    }
    let expected_block = target.parameters_block();
    for block in PARAMETER_BLOCKS {
        let present = configuration
            .get(*block)
            .is_some_and(|value| !value.is_null());
        if present && expected_block != Some(*block) {
            return Err(invalid_input(&format!(
                "{block} is not supported for target {target_arn}. Expected {}",
                expected_block.unwrap_or("no target parameters")
            )));
        }
    }
    if target == TargetType::Bus && target_arn == own_bus_arn {
        return Err(invalid_input(
            "InvokeConfiguration.TargetArn must not reference the subscriber's own event bus",
        ));
    }
    let parameters = expected_block.and_then(|block| configuration.get(block).filter(|v| !v.is_null()));
    match target {
        TargetType::Bus => require_bus_parameters(parameters)?,
        TargetType::Universal => {
            require_universal_parameters(parameters, universal.unwrap_or_default())?;
        }
        TargetType::Function => require_lambda_parameters(parameters)?,
        TargetType::Queue => require_message_parameters(
            parameters,
            "SqsParameters",
            &["MessageGroupId", "MessageDeduplicationId", "DelaySeconds"],
            &["MessageAttributes", "MessageSystemAttributes"],
        )?,
        TargetType::Topic => require_message_parameters(
            parameters,
            "SnsParameters",
            &["MessageGroupId", "MessageDeduplicationId", "MessageStructure", "Subject"],
            &["MessageAttributes"],
        )?,
        TargetType::ClassicBus => {}
    }
    Ok(configuration)
}

fn require_subscriber_account(target_arn: &str) -> Result<(), LawsError> {
    if let Some([_, _, _, _, account, _]) = parse_arn(target_arn) {
        if account != account_id() {
            return Err(invalid_input(&format!(
                "Target resource account ({account}) must match the subscriber account ({})",
                account_id()
            )));
        }
    }
    Ok(())
}

fn require_bus_parameters(parameters: Option<&Value>) -> Result<(), LawsError> {
    let Some(parameters) = parameters else {
        return Ok(());
    };
    let mut violations = Vec::new();
    let metadata = parameters["Metadata"].as_object();
    if metadata.is_some_and(|m| m.len() > MAX_BUS_METADATA_ENTRIES) {
        violations.push(format!(
            "Value at 'invokeConfiguration.eventBusV2Parameters.metadata' failed to satisfy constraint: Member \
             must have length less than or equal to {MAX_BUS_METADATA_ENTRIES}"
        ));
    }
    if let Some(deduplication) = parameters.get("DeduplicationConfiguration").filter(|d| !d.is_null()) {
        let path = "invokeConfiguration.eventBusV2Parameters.deduplicationConfiguration.deduplicationType";
        match string_member(deduplication, "DeduplicationType") {
            None => violations.push(format!(
                "Value null at '{path}' failed to satisfy constraint: Member must not be null"
            )),
            Some(kind) if kind != "CONTENT_BASED" => violations.push(format!(
                "The value at '{path}' failed to satisfy constraint: Member must satisfy enum value set: \
                 [CONTENT_BASED]"
            )),
            Some(_) => {}
        }
    }
    if !violations.is_empty() {
        let count = match violations.len() {
            1 => "1 validation error detected".to_string(),
            n => format!("{n} validation errors detected"),
        };
        return Err(invalid_input(&format!("{count}: {}", violations.join("; "))));
    }
    if let Some(metadata) = metadata {
        for (key, value) in metadata {
            require_trimmed_expression(key)?;
            require_trimmed_expression(&as_text(value))?;
        }
    }
    if let Some(system) = parameters.get("SystemMetadata").filter(|s| !s.is_null()) {
        for name in ["DeduplicationId", "EventGroupId"] {
            if let Some(value) = string_member(system, name) {
                require_trimmed_expression(value)?;
            }
        }
    }
    Ok(())
}

fn require_lambda_parameters(parameters: Option<&Value>) -> Result<(), LawsError> {
    let Some(parameters) = parameters else {
        return Ok(());
    };
    if let Some(invocation_type) = string_member(parameters, "InvocationType") {
        if !matches!(invocation_type, "REQUEST_RESPONSE" | "EVENT") {
            return Err(invalid_input(
                "The value at 'invokeConfiguration.lambdaParameters.invocationType' failed to satisfy \
                 constraint: Member must satisfy enum value set: [REQUEST_RESPONSE, EVENT]",
            ));
        }
    }
    require_invocation_timeout(string_member(parameters, "InvocationTimeoutSeconds"))?;
    for name in ["Qualifier", "DurableExecutionName", "TenantId"] {
        if let Some(value) = string_member(parameters, name) {
            require_valid_expression(value, &format!("LambdaParameters.{name}"))?;
        }
    }
    Ok(())
}

fn require_message_parameters(
    parameters: Option<&Value>,
    block_name: &str,
    names: &[&str],
    attribute_maps: &[&str],
) -> Result<(), LawsError> {
    let Some(parameters) = parameters else {
        return Ok(());
    };
    for name in names {
        if let Some(value) = string_member(parameters, name) {
            require_valid_expression(value, &format!("{block_name}.{name}"))?;
        }
    }
    for block in attribute_maps {
        let Some(attributes) = optional_structure(parameters, block)? else {
            continue;
        };
        for (name, attribute) in attributes {
            require_valid_expression(name, &format!("{block_name}.{block} key"))?;
            if let Some(value) = attribute.get("StringValue").and_then(Value::as_str) {
                require_valid_expression(value, &format!("{block_name}.{block}.{name}.StringValue"))?;
            }
            if let Some(value) = attribute.get("BinaryValue").and_then(Value::as_str) {
                if is_expression(value.trim()) {
                    return Err(invalid_input(&format!(
                        "{block_name}.{block}.{name}.BinaryValue must be a literal value, not a JSONata \
                         expression: Nexus forwards BinaryValue without evaluating it, so an expression would \
                         reach the target as its own text."
                    )));
                }
            }
        }
    }
    Ok(())
}

fn require_universal_parameters(
    parameters: Option<&Value>,
    action: (String, String),
) -> Result<(), LawsError> {
    let Some(parameters) = parameters else {
        return Err(invalid_input(
            "UniversalTargetParameters is required when TargetArn is a USI target",
        ));
    };
    require_universal_input(action, string_member(parameters, "Input"))
}

/// The constraints of `Input`, which is sensitive and so leaves its value out of the message.
fn require_input_shape(input: Option<&str>) -> Result<(), LawsError> {
    let path = "invokeConfiguration.universalTargetParameters.input";
    match input {
        None => Err(invalid_input(&format!(
            "Value at '{path}' failed to satisfy constraint: Member must not be null"
        ))),
        Some(input) if input.is_empty() => Err(invalid_input(&format!(
            "Value at '{path}' failed to satisfy constraint: Member must have length greater than or equal to 1"
        ))),
        Some(input) if input.chars().count() > MAX_UNIVERSAL_INPUT => Err(invalid_input(&format!(
            "Value at '{path}' failed to satisfy constraint: Member must have length less than or equal to \
             {MAX_UNIVERSAL_INPUT}"
        ))),
        Some(_) => Ok(()),
    }
}

/// The members `sqs:sendMessage` takes, the only universal action floci delivers through.
fn required_universal_members(action: &(String, String)) -> Option<Vec<&'static str>> {
    match (action.0.as_str(), action.1.as_str()) {
        ("sqs", "sendMessage") => Some(vec!["QueueUrl"]),
        _ => None,
    }
}

/// What AWS checks of the action and the `Input` once the block and the ARN are accepted.
fn require_universal_input(action: (String, String), input: Option<&str>) -> Result<(), LawsError> {
    let input = input.unwrap_or_default();
    // The vendored index of every SDK action is not carried here (DEBT-024): the one action floci
    // delivers through is checked for its required members, any other only for its shape.
    if let Some(required) = required_universal_members(&action) {
        if is_expression(input.trim()) {
            require_expression(input)?;
        } else {
            let json: Option<Value> = serde_json::from_str(input).ok();
            let Some(json) = json else {
                return Err(invalid_input(
                    "UniversalTargetParameters.Input must be valid JSON when no JSONata expressions are present",
                ));
            };
            let mut missing: Vec<&str> = required
                .iter()
                .copied()
                .filter(|member| {
                    !json.as_object().is_some_and(|fields| fields.get(*member).is_some_and(|v| !v.is_null()))
                })
                .collect();
            missing.sort_unstable();
            if !missing.is_empty() {
                return Err(invalid_input(&format!(
                    "UniversalTargetParameters.Input is missing required field(s): {}",
                    missing.join(", ")
                )));
            }
        }
    }
    let (service, name) = action;
    if service == "eventbridge" && (name == "putEvents" || name == "putPartnerEvents") {
        return Err(invalid_input(&format!(
            "aws-sdk:eventbridge:{name} API is not supported"
        )));
    }
    if service == "eventbridgev2" && (name == "putEvents" || name == "putRawEvents") {
        return Err(invalid_input(&format!(
            "The api eventbridgev2:{name} is not yet available as a USI target"
        )));
    }
    if name.starts_with("get") || name.starts_with("list") || name.starts_with("describe") {
        return Err(invalid_input(&format!("{name} API is not supported")));
    }
    let call = format!("{service}:{name}");
    if BLOCKED_READS.contains(&call.as_str()) {
        return Err(invalid_input(&format!("{name} API is not supported")));
    }
    Ok(())
}

fn transformer(request: &Value, target: TargetType) -> Result<Option<Value>, LawsError> {
    let Some(transformer) = optional_structure(request, "Transformer")? else {
        return Ok(None);
    };
    let transformer = Value::Object(transformer.clone());
    let kind = optional_enum(&transformer, "Type", &["RAW", "WITH_METADATA", "JSONATA"], None)?;
    let configuration = optional_structure(&transformer, "JsonataConfiguration")?;
    if let Some(configuration) = configuration {
        require_expression_shape(&Value::Object(configuration.clone()))?;
    }
    if target == TargetType::Universal {
        return Err(invalid_input(
            "Transformer can't be set for a Universal target. Specify input transformation in \
             UniversalTargetParameters.Input instead. JSONata expressions are supported using {% ... %} syntax.",
        ));
    }
    if kind.is_empty() {
        return Err(invalid_input("Transformer.Type is required when Transformer is provided"));
    }
    if kind == "JSONATA" && configuration.is_none() {
        return Err(invalid_input(
            "JsonataConfiguration is required when Transformer.Type is JSONATA",
        ));
    }
    if kind != "JSONATA" && configuration.is_some() {
        return Err(invalid_input(&format!(
            "JsonataConfiguration must not be provided when Transformer.Type is {kind}"
        )));
    }
    Ok(Some(transformer))
}

/// The constraints of `Expression`, whose value is sensitive and so left out of the message.
fn require_expression_shape(configuration: &Value) -> Result<(), LawsError> {
    let path = "transformer.jsonataConfiguration.expression";
    let Some(expression) = string_member(configuration, "Expression") else {
        return Err(invalid_input(&format!(
            "Value null at '{path}' failed to satisfy constraint: Member must not be null"
        )));
    };
    let mut violations = Vec::new();
    // `{%` ... `%}` with any text between, 1..8192 characters.
    if !(expression.starts_with("{%") && expression.ends_with("%}") && expression.len() >= 4) {
        violations.push(format!(
            "Value at '{path}' failed to satisfy constraint: Member must satisfy regular expression pattern: \
             {{%[\\s\\S]+?%}}(?![\\s\\S]).*"
        ));
    }
    if expression.chars().count() > 8192 {
        violations.push(format!(
            "Value at '{path}' failed to satisfy constraint: Member must have length less than or equal to 8192"
        ));
    }
    if !violations.is_empty() {
        let count = match violations.len() {
            1 => "1 validation error detected".to_string(),
            n => format!("{n} validation errors detected"),
        };
        return Err(invalid_input(&format!("{count}: {}", violations.join("; "))));
    }
    Ok(())
}

fn bounded_integers(
    request: &Value,
    field: &str,
    bounds: &[(&str, i64, i64)],
) -> Result<Option<Value>, LawsError> {
    let Some(structure) = optional_structure(request, field)? else {
        return Ok(None);
    };
    for (member, low, high) in bounds {
        if let Some(value) = structure.get(*member).filter(|v| !v.is_null()) {
            let inside = value
                .as_i64()
                .is_some_and(|n| n >= i64::from(i32::MIN) && n <= i64::from(i32::MAX) && n >= *low && n <= *high);
            if !inside {
                return Err(invalid_input(&format!(
                    "{field}.{member} must be between {low} and {high}."
                )));
            }
        }
    }
    Ok(Some(Value::Object(structure.clone())))
}

fn require_target_max_batch_size(target: TargetType, max_batch_size: Option<&Value>) -> Result<(), LawsError> {
    let Some(value) = max_batch_size.filter(|v| !v.is_null()) else {
        return Ok(());
    };
    let limit = target.max_batch_size();
    if value.as_i64().unwrap_or_default() > limit {
        return Err(invalid_input(&format!(
            "BatchConfiguration.MaxBatchSize must be between 1 and {limit} for this target"
        )));
    }
    Ok(())
}

fn require_universal_batch(batch: &Option<Value>) -> Result<(), LawsError> {
    let complete = batch.as_ref().is_some_and(|b| {
        b.get("MaxBatchSize").is_some_and(|v| !v.is_null())
            && b.get("MaxBatchWindowInSeconds").is_some_and(|v| !v.is_null())
    });
    if !complete {
        return Err(invalid_input(
            "BatchConfiguration must be provided with valid MaxBatchSize and MaxBatchWindow values for USI \
             targets",
        ));
    }
    Ok(())
}

fn on_failure_configuration(request: &Value) -> Result<Option<Value>, LawsError> {
    let Some(configuration) = optional_structure(request, "OnFailureConfiguration")? else {
        return Ok(None);
    };
    let configuration = Value::Object(configuration.clone());
    if let Some(arn) = string_member(&configuration, "Arn") {
        if !is_queue_arn(arn) {
            return Err(invalid_input(&format!(
                "Value '{arn}' at 'onFailureConfiguration.arn' failed to satisfy constraint: Member must \
                 satisfy regular expression '{QUEUE_ARN_PATTERN}'"
            )));
        }
        let parts = parse_arn(arn).unwrap_or([""; 6]);
        if parts[1] != "aws" {
            return Err(invalid_input(&format!(
                "OnFailureConfiguration.Arn partition '{}' must match the caller's partition 'aws'",
                parts[1]
            )));
        }
        check_queue_scope(arn)?;
    }
    Ok(Some(configuration))
}

fn check_queue_scope(queue_arn: &str) -> Result<(), LawsError> {
    let parts = parse_arn(queue_arn).ok_or_else(|| invalid_input("OnFailureConfiguration.Arn must be an ARN."))?;
    if parts[3] != region() {
        return Err(invalid_input(&format!(
            "OnFailureConfiguration.Arn region '{}' must match the caller's region '{}'",
            parts[3],
            region()
        )));
    }
    if parts[4] != account_id() {
        return Err(invalid_input(&format!(
            "OnFailureConfiguration.Arn account '{}' must match the caller's account '{}'",
            parts[4],
            account_id()
        )));
    }
    Ok(())
}

/// True when `arn` names an SQS queue by a plain queue name.
fn is_queue_arn(arn: &str) -> bool {
    let Some([_, partition, service, queue_region, account, resource]) = parse_arn(arn) else {
        return false;
    };
    let name_ok = |name: &str| {
        (1..=80).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            && (name.len() <= 75 || !name.ends_with(".fifo"))
    };
    let queue_name = resource.rsplit('/').next().unwrap_or_default();
    is_partition(partition)
        && service == "sqs"
        && !queue_region.is_empty()
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && match queue_name.strip_suffix(".fifo") {
            Some(name) => name_ok(name) && !name.is_empty() && name.len() <= 75,
            None => name_ok(queue_name),
        }
}

fn is_role_arn(arn: &str) -> bool {
    let Some([_, partition, service, role_region, account, resource]) = parse_arn(arn) else {
        return false;
    };
    let Some(path) = resource.strip_prefix("role/") else {
        return false;
    };
    is_partition(partition)
        && service == "iam"
        && role_region.is_empty()
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && !path.is_empty()
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_=+,.@/-".contains(&b))
}

// ---------------------------------------------------------------------------
// Point in time
// ---------------------------------------------------------------------------

fn has_end_point(subscriber: &Subscriber) -> bool {
    subscriber.starting_position == "POINT_IN_TIME"
        && subscriber
            .point_in_time_configuration
            .as_ref()
            .is_some_and(|c| c.get("EndPoint").is_some_and(|v| !v.is_null()))
}

fn require_point_type(request: &Value) -> Result<(), LawsError> {
    let Some(configuration) = optional_structure(request, "PointInTimeConfiguration")? else {
        return Ok(());
    };
    let path = "pointInTimeConfiguration.pointType";
    let configuration = Value::Object(configuration.clone());
    let Some(point_type) = string_member(&configuration, "PointType") else {
        if configuration.get("PointType").is_some_and(|v| v.is_string()) {
            return Err(serialization());
        }
        return Err(invalid_input(&format!(
            "Value null at '{path}' failed to satisfy constraint: Member must not be null"
        )));
    };
    // AWS lists TIMESTAMP first, unlike botocore's model.
    if !matches!(point_type, "TIMESTAMP" | "HORIZON") {
        return Err(invalid_input(&format!(
            "The value at '{path}' failed to satisfy constraint: Member must satisfy enum value set: \
             [TIMESTAMP, HORIZON]"
        )));
    }
    Ok(())
}

fn require_point_in_time(
    state: &EventBridgeV2State,
    request: &Value,
    subscriber: &Subscriber,
    bus: &Bus,
) -> Result<(), LawsError> {
    let starting_position = subscriber.starting_position.as_str();
    if starting_position == "POINT_IN_TIME" && subscriber.point_in_time_configuration.is_none() {
        return Err(invalid_input(
            "PointInTimeConfiguration is required when StartingPosition is POINT_IN_TIME",
        ));
    }
    let Some(configuration) = subscriber.point_in_time_configuration.as_ref().and_then(Value::as_object) else {
        return Ok(());
    };
    if starting_position == "LATEST" {
        return Err(invalid_input(
            if request.get("StartingPosition").is_some_and(|v| !v.is_null()) {
                "PointInTimeConfiguration must not be provided when StartingPosition is LATEST"
            } else {
                "PointInTimeConfiguration must not be provided when StartingPosition is absent"
            },
        ));
    }
    let point_type = as_text(configuration.get("PointType").unwrap_or(&Value::Null));
    let start = epoch_seconds_field(configuration, "StartingPoint")?;
    let end = epoch_seconds_field(configuration, "EndPoint")?;
    if point_type == "TIMESTAMP" && start.is_none_or(|s| s <= 0) {
        return Err(invalid_input(
            "PointInTimeConfiguration.StartingPoint is required and must be > 0 when PointType is TIMESTAMP",
        ));
    }
    if point_type == "HORIZON" && start.is_some() {
        return Err(invalid_input(
            "PointInTimeConfiguration.StartingPoint must not be provided when PointType is HORIZON",
        ));
    }
    let now = now(state);
    let window_start = retention_window_start(state, bus);
    if start.is_some_and(|s| s > now) {
        return Err(invalid_input(
            "PointInTimeConfiguration.StartingPoint must not be in the future",
        ));
    }
    if start.is_some_and(|s| end.is_none() && s > now - 5 * 60_000) {
        return Err(invalid_input(
            "PointInTimeConfiguration.StartingPoint must be at least 5 minutes in the past",
        ));
    }
    if let Some(start) = start.filter(|s| s / 1000 < window_start / 1000) {
        return Err(invalid_input(&format!(
            "PointInTimeConfiguration.StartingPoint ({}) falls outside the bus's retention window",
            instant_text(start)
        )));
    }
    if end.is_some_and(|e| e > now) {
        return Err(invalid_input("PointInTimeConfiguration.EndPoint must not be in the future"));
    }
    if let Some(end) = end.filter(|e| e / 1000 < window_start / 1000) {
        return Err(invalid_input(&format!(
            "PointInTimeConfiguration.EndPoint ({}) falls outside the bus's retention window",
            instant_text(end)
        )));
    }
    if let (Some(start), Some(end)) = (start, end) {
        if end <= start {
            return Err(invalid_input(
                "PointInTimeConfiguration.EndPoint must be greater than StartingPoint",
            ));
        }
    }
    Ok(())
}

/// A copy of the configuration with its points as epoch seconds, the form a response encodes as timestamps.
fn normalized_point_in_time(configuration: Option<&Map<String, Value>>) -> Result<Option<Value>, LawsError> {
    let Some(configuration) = configuration else {
        return Ok(None);
    };
    let mut normalized = configuration.clone();
    for member in ["StartingPoint", "EndPoint"] {
        if let Some(point) = epoch_seconds_field(configuration, member)? {
            normalized.insert(member.to_string(), epoch_seconds(point));
        }
    }
    Ok(Some(Value::Object(normalized)))
}

/// A numeric epoch-second member as milliseconds; a member of another type is refused.
fn epoch_seconds_field(configuration: &Map<String, Value>, member: &str) -> Result<Option<i64>, LawsError> {
    match configuration.get(member) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number.as_f64().map(|seconds| (seconds * 1000.0).round() as i64).map(Some).ok_or_else(|| invalid_input(&format!("{member} is outside the timestamp range."))),
        Some(_) => Err(invalid_input(&format!("{member} must be a timestamp."))),
    }
}

// ---------------------------------------------------------------------------
// Subscriber filters
// ---------------------------------------------------------------------------

fn validate_filters(configuration: &Value) -> Result<(), LawsError> {
    let invalid = |message: &str| invalid_input(message);
    if !configuration.is_object() {
        return Err(invalid("FilterConfiguration must be a structure."));
    }
    if let Some(language) = configuration.get("Language").filter(|l| !l.is_null()) {
        if language.as_str() != Some("EVENT_BRIDGE_PATTERN") {
            return Err(invalid("FilterConfiguration.Language must be EVENT_BRIDGE_PATTERN."));
        }
    }
    let filters = configuration.get("Filters").and_then(Value::as_array);
    let Some(filters) = filters.filter(|f| !f.is_empty() && f.len() <= MAX_FILTERS) else {
        return Err(invalid(&format!(
            "FilterConfiguration.Filters must hold 1 to {MAX_FILTERS} filters."
        )));
    };
    let mut scopes = Vec::new();
    let mut bytes = 0usize;
    for filter in filters {
        let scope = filter.get("Scope").and_then(Value::as_str);
        let Some(scope) = scope.filter(|s| matches!(*s, "DATA" | "METADATA" | "SYSTEM_METADATA")) else {
            return Err(invalid("Filter Scope must be DATA, METADATA or SYSTEM_METADATA."));
        };
        if scopes.contains(&scope) {
            return Err(invalid(&format!(
                "FilterConfiguration may hold at most one filter for the scope {scope}."
            )));
        }
        scopes.push(scope);
        let Some(pattern_text) = filter.get("Pattern").and_then(Value::as_str) else {
            return Err(invalid("Filter Pattern must be a non-empty event pattern."));
        };
        if pattern_text.trim().is_empty() {
            return Err(invalid("Filter Pattern must be a non-empty event pattern."));
        }
        bytes += pattern_text.len();
        let pattern: Value = serde_json::from_str(pattern_text)
            .map_err(|_| invalid("Filter pattern is not valid JSON."))?;
        if !pattern.is_object() {
            return Err(invalid(&format!(
                "Filter pattern for the scope {scope} must be a JSON object."
            )));
        }
        check_matchers(pattern.as_object().unwrap_or(&Map::new()))?;
        if scope == "METADATA" && !exact_values_only(pattern.as_object().unwrap_or(&Map::new())) {
            return Err(invalid(
                "A METADATA filter pattern must give each key a list of exact values.",
            ));
        }
        if or_combinations(&pattern) > MAX_OR_COMBINATIONS {
            return Err(invalid(&format!(
                "Filter pattern produces more than {MAX_OR_COMBINATIONS} combinations."
            )));
        }
    }
    if bytes > MAX_PATTERN_BYTES {
        return Err(invalid(&format!(
            "FilterConfiguration patterns may total at most {MAX_PATTERN_BYTES} bytes."
        )));
    }
    Ok(())
}

const WILDCARD_MESSAGE: &str = "Filter pattern must not contain wildcard matchers (wildcard, anything-but wildcard)";

fn check_matchers(pattern: &Map<String, Value>) -> Result<(), LawsError> {
    let invalid = |message: String| invalid_input(&message);
    for (field, value) in pattern {
        let or = field == "$or";
        if or && !(value.is_array() && value.as_array().is_some_and(|v| v.len() >= 2)) {
            return Err(invalid("Filter pattern $or must be a list of at least two patterns.".into()));
        }
        if let Some(nested) = value.as_object() {
            check_matchers(nested)?;
        } else if let Some(values) = value.as_array() {
            if values.is_empty() {
                return Err(invalid(format!("Filter pattern field {field} must contain at least one value.")));
            }
            for element in values {
                if or && element.is_object() {
                    check_matchers(element.as_object().unwrap_or(&Map::new()))?;
                } else if or {
                    return Err(invalid("Filter pattern $or must be a list of patterns.".into()));
                } else if let Some(matcher) = element.as_object() {
                    check_matcher(matcher)?;
                } else if element.is_array() {
                    return Err(invalid(format!(
                        "Filter pattern field {field} must list values and matchers, not lists."
                    )));
                }
            }
        } else {
            return Err(invalid(format!(
                "Filter pattern field {field} must be a list of values or a nested pattern."
            )));
        }
    }
    Ok(())
}

const NUMERIC_OPERATORS: &[&str] = &["=", ">", ">=", "<", "<="];

fn check_matcher(matcher: &Map<String, Value>) -> Result<(), LawsError> {
    let anything_but = matcher.get("anything-but");
    if matcher.contains_key("wildcard") || anything_but.is_some_and(|a| a.get("wildcard").is_some()) {
        return Err(invalid_input(WILDCARD_MESSAGE));
    }
    let operator = if matcher.len() == 1 {
        matcher.keys().next().map(String::as_str).unwrap_or_default()
    } else {
        ""
    };
    let operand = matcher.get(operator);
    let ignoring_case =
        |value: &Value| value.as_object().is_some_and(|o| o.len() == 1 && o.get("equals-ignore-case").is_some_and(Value::is_string));
    let all_values = |values: &[Value]| values.iter().all(|v| !v.is_array() && !v.is_object());
    let numeric = |operand: &Value| {
        operand.as_array().is_some_and(|conditions| {
            !conditions.is_empty()
                && conditions.len() % 2 == 0
                && conditions.chunks(2).all(|pair| {
                    pair[0].as_str().is_some_and(|o| NUMERIC_OPERATORS.contains(&o)) && pair[1].is_number()
                })
        })
    };
    let supported = match operator {
        "exists" => operand.is_some_and(Value::is_boolean),
        "prefix" | "suffix" => operand.is_some_and(|o| o.is_string() || ignoring_case(o)),
        "equals-ignore-case" => operand.is_some_and(Value::is_string),
        "numeric" => operand.is_some_and(numeric),
        "anything-but" => operand.is_some_and(|o| {
            !o.is_array() && !o.is_object()
                || o.as_array().is_some_and(|a| !a.is_empty() && all_values(a))
                || o.as_object().is_some_and(|object| {
                    object.len() == 1
                        && (object.get("prefix").is_some_and(Value::is_string)
                            || object.get("suffix").is_some_and(Value::is_string)
                            || object.get("equals-ignore-case").is_some_and(Value::is_string)
                            || object
                                .get("equals-ignore-case")
                                .and_then(Value::as_array)
                                .is_some_and(|a| !a.is_empty() && all_values(a)))
                })
        }),
        _ => false,
    };
    if !supported {
        return Err(invalid_input(&format!(
            "Floci does not evaluate the filter matcher {matcher:?}; it supports exact values, prefix, suffix, \
             equals-ignore-case, anything-but, numeric, exists and $or."
        )));
    }
    Ok(())
}

fn exact_values_only(pattern: &Map<String, Value>) -> bool {
    pattern.values().all(|values| {
        values
            .as_array()
            .is_some_and(|list| !list.is_empty() && list.iter().all(Value::is_string))
    })
}

/// The number of patterns the `$or` lists expand to; counting stops at the limit.
fn or_combinations(node: &Value) -> i64 {
    let Some(fields) = node.as_object() else {
        return 1;
    };
    let mut combinations = 1i64;
    for (field, value) in fields {
        let mut field_combinations = 0i64;
        if field == "$or" {
            if let Some(branches) = value.as_array() {
                for branch in branches {
                    field_combinations = field_combinations.saturating_add(or_combinations(branch));
                    if field_combinations > MAX_OR_COMBINATIONS {
                        return field_combinations;
                    }
                }
            }
        } else {
            field_combinations = or_combinations(value);
        }
        combinations = combinations.saturating_mul(field_combinations.max(1));
        if combinations > MAX_OR_COMBINATIONS {
            return combinations;
        }
    }
    combinations
}

fn require_filters(configuration: Option<&Value>) -> Result<(), LawsError> {
    match configuration {
        Some(configuration) => validate_filters(configuration),
        None => Ok(()),
    }
}


// ---------------------------------------------------------------------------
// Lookups and keys
// ---------------------------------------------------------------------------

fn now(state: &EventBridgeV2State) -> i64 {
    (state.clock)()
}

fn subscriber_key(bus_name: &str, name: &str) -> String {
    format!("{}::{bus_name}::{name}", region())
}

/// A revoked subscriber outlives its bus under a key a new bus of the same name cannot reach.
fn orphan_key(subscriber: &Subscriber) -> String {
    let arn = &subscriber.event_bus_arn;
    let bus_id = arn.rsplit('/').next().unwrap_or_default();
    format!(
        "{}::{}@{bus_id}::{}",
        region(),
        bus_name(arn).unwrap_or_default(),
        subscriber.name
    )
}

/// Where a subscriber is stored: under its bus's name while the bus exists, and under its bus's id after.
fn key_of(state: &EventBridgeV2State, subscriber: &Subscriber) -> String {
    match find_event_bus(state, &subscriber.event_bus_arn) {
        Some(bus) => subscriber_key(&bus.name, &subscriber.name),
        None => orphan_key(subscriber),
    }
}

/// Tags change in place: the subscriber keeps its `LastModifiedTime`.
pub(super) fn store_subscriber_tags(state: &EventBridgeV2State, subscriber: &Subscriber, tags: BTreeMap<String, String>) {
    let mut stored = subscriber.clone();
    stored.tags = tags;
    store_subscriber(state, subscriber, stored);
}

/// Tags change in place: the event source keeps its `LastModifiedTime`.
pub(super) fn store_source_tags(state: &EventBridgeV2State, source: &EventSource, tags: BTreeMap<String, String>) {
    let mut stored = source.clone();
    stored.tags = tags;
    store_source(state, stored);
}

fn store_subscriber(state: &EventBridgeV2State, before: &Subscriber, changed: Subscriber) {
    let key = key_of(state, before);
    state.subscribers.insert(key, changed);
}

pub(super) fn subscribers_in_region(state: &EventBridgeV2State) -> Vec<Subscriber> {
    let prefix = format!("{}::", region());
    state
        .subscribers
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect()
}

pub fn subscribers_of(state: &EventBridgeV2State, bus: &Bus) -> Vec<Subscriber> {
    let prefix = format!("{}::{}::", region(), bus.name);
    state
        .subscribers
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .filter(|subscriber| subscriber.event_bus_arn == bus.arn)
        .collect()
}

fn subscriber_cursor(subscriber: &Subscriber) -> String {
    format!(
        "{}::{}::{}",
        bus_name(&subscriber.event_bus_arn).unwrap_or_default(),
        subscriber.name,
        subscriber.arn
    )
}

pub(super) fn find_subscriber(state: &EventBridgeV2State, subscriber_arn: &str) -> Option<Subscriber> {
    subscribers_in_region(state)
        .into_iter()
        .find(|subscriber| subscriber.arn == subscriber_arn)
}

fn require_subscriber(state: &EventBridgeV2State, subscriber_arn: &str) -> Result<Subscriber, LawsError> {
    find_subscriber(state, subscriber_arn)
        .ok_or_else(|| not_found(&format!("Subscriber {subscriber_arn} does not exist.")))
}

fn sources_in_region(state: &EventBridgeV2State) -> Vec<EventSource> {
    let prefix = format!("{}::", region());
    state
        .sources
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect()
}

/// The source whose exact ARN is given, in the Region the ARN names.
pub(super) fn lookup_source(state: &EventBridgeV2State, arn: &str) -> Option<EventSource> {
    let parts: Vec<&str> = arn_resource(arn)?.split('/').collect();
    if parts.len() != 4 || parts[0] != "event-sourcev2" {
        return None;
    }
    let arn_region = parse_arn(arn)?[3];
    state
        .sources
        .get(&format!("{arn_region}::{}", parts[2]))
        .map(|source| source.value().clone())
        .filter(|source| source.arn == arn)
}

fn require_source(state: &EventBridgeV2State, arn: &str) -> Result<EventSource, LawsError> {
    lookup_source(state, arn).ok_or_else(|| source_not_found(arn))
}

fn store_source(state: &EventBridgeV2State, source: EventSource) {
    state.sources.insert(storage_key(&source.name), source);
}

fn source_id(source: &EventSource) -> String {
    source.arn[source.arn.len().saturating_sub(25)..].to_string()
}

/// Whether a bus still has an event source that takes events.
pub fn has_sources_on(state: &EventBridgeV2State, bus_arn: &str) -> bool {
    sources_in_region(state).into_iter().any(|source| {
        source.event_bus_arn == bus_arn && !source._revoked && source.state != CREATE_FAILED
    })
}

fn is_aws_service(source: &EventSource) -> bool {
    source.configuration.get(AWS_SERVICE).is_some_and(|v| !v.is_null())
}

/// The bus an ARN names by its name, which must then be that bus and not an older one.
fn require_bus(state: &EventBridgeV2State, event_bus_arn: &str) -> Result<Bus, LawsError> {
    let name = bus_name(event_bus_arn).ok_or_else(bus_missing)?;
    let bus = state
        .buses
        .get(&storage_key(name))
        .map(|bus| bus.value().clone())
        .ok_or_else(bus_missing)?;
    if bus.arn != event_bus_arn {
        return Err(bus_not_found(name));
    }
    Ok(bus)
}

/// Refuses an ARN of another Region, partition or account.
fn check_source_arn(arn: &str, member: &str) -> Result<(), LawsError> {
    require_endpoint_region(arn, member)?;
    require_own_account(arn)
}

/// Refuses a key ARN of another Region, then of another account. Any other identifier passes.
fn require_key_arn_of_caller(key_identifier: Option<&str>) -> Result<(), LawsError> {
    let Some(key_arn) = key_identifier.filter(|k| k.starts_with("arn:")) else {
        return Ok(());
    };
    let Some([_, _, _, key_region, key_account, _]) = parse_arn(key_arn) else {
        // Too few fields to hold a Region, so the key lookup refuses it.
        return Ok(());
    };
    if key_region != region() {
        return Err(invalid_input(&format!(
            "{WEBHOOK}.{KMS_KEY_IDENTIFIER} region '{key_region}' must match the caller's region '{}'",
            region()
        )));
    }
    if !key_account.is_empty() && key_account != account_id() {
        return Err(invalid_input(&format!(
            "{WEBHOOK}.{KMS_KEY_IDENTIFIER} account '{key_account}' must match the caller's account '{}'",
            account_id()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Revoke
// ---------------------------------------------------------------------------

fn revoke_resource(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    check_event_shapes("RevokeResource", request)?;
    let arn = request["Arn"].as_str().unwrap_or_default();
    check_source_arn(arn, "Arn")?;
    if resource_kind(arn) == Some("subscriber") {
        revoke_subscriber(state, arn)?;
    } else {
        revoke_source(state, arn)?;
    }
    Ok(json!({ "Arn": arn }))
}

fn revoke_subscriber(state: &EventBridgeV2State, subscriber_arn: &str) -> Result<(), LawsError> {
    let Some(subscriber) = find_subscriber(state, subscriber_arn) else {
        return Err(access_denied("Access denied."));
    };
    if subscriber._revoked {
        return Ok(());
    }
    let mut revoked = subscriber.clone();
    revoked._revoked = true;
    revoked.last_modified_time = now(state);
    store_subscriber(state, &subscriber, revoked);
    Ok(())
}

fn revoke_source(state: &EventBridgeV2State, arn: &str) -> Result<(), LawsError> {
    // A webhook source that does not exist is answered as access denied, any other type as not found.
    let webhook = arn_resource(arn).is_some_and(|r| r.split('/').nth(1) == Some("webhook"));
    let Some(source) = lookup_source(state, arn) else {
        return Err(if webhook {
            access_denied("Access denied.")
        } else {
            source_not_found(arn)
        });
    };
    if source._revoked {
        return Ok(());
    }
    let mut revoked = source.clone();
    revoked._revoked = true;
    revoked.last_modified_time = now(state);
    store_source(state, revoked);
    Ok(())
}

// ---------------------------------------------------------------------------
// Event sources
// ---------------------------------------------------------------------------

fn create_event_source(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    check_event_shapes("CreateEventSource", request)?;
    let name = request["Name"].as_str().unwrap_or_default();
    let event_bus_arn = request["EventBusArn"].as_str().unwrap_or_default();
    let configuration = &request["Configuration"];
    let webhook_request = &configuration[WEBHOOK];
    let role_arn = string_member(webhook_request, "RoleArn");

    require_endpoint_region(event_bus_arn, "EventBusArn")?;
    if let Some(role_arn) = role_arn {
        require_own_account(role_arn)?;
    }
    let tags = plain_tags(&request["Tags"]);
    refuse_reserved_tag_keys(tags.keys().map(String::as_str))?;
    require_own_account(event_bus_arn)?;
    let key_identifier = key_identifier_of(webhook_request);
    require_key_arn_of_caller(key_identifier.as_deref())?;
    let Some(client_token) = request["ClientToken"].as_str() else {
        return Err(invalid_input("ClientToken is required"));
    };
    let (variant, variant_value) = only_variant(configuration)?;

    if variant == PARTNER {
        check_partner_source(&variant_value)?;
        require_bus(state, event_bus_arn)?;
        return Err(partner_source_missing(&variant_value));
    }
    if variant == AWS_SERVICE {
        return create_service_source(state, request, client_token, &variant_value, tags);
    }
    let webhook = validate_webhook(&variant_value)?;

    // The request carries credentials, so only its hash is kept.
    let request_hash = sha256_hex(without_client_token(request).as_bytes());
    require_bus(state, event_bus_arn)?;
    let key_arn = match &key_identifier {
        Some(identifier) => state.kms.as_ref().and_then(|kms| find_kms_key(kms, identifier)),
        None => None,
    };
    if let Some(found) = retried_source(state, client_token, &request_hash)? {
        return Ok(source_created(&found));
    }
    let key = storage_key(name);
    if state.sources.get(&key).is_some() {
        return Err(already_exists());
    }
    if let (Some(identifier), Some(key_arn)) = (&key_identifier, &key_arn) {
        refuse_aws_managed_key(identifier, key_arn)?;
    }
    require_stored_tag_limit(tags.len())?;

    let now = now(state);
    let echoed = webhook_echo(&webhook);
    // Create's Describe leaves out an empty KmsKeyIdentifier, update's echoes it.
    let echoed = if key_identifier.is_none() {
        strip_member(&echoed, WEBHOOK, KMS_KEY_IDENTIFIER)
    } else {
        echoed
    };
    let host_id = new_host_id();
    let source = EventSource {
        name: name.to_string(),
        arn: source_arn("webhook", name),
        event_bus_arn: event_bus_arn.to_string(),
        description: request["Description"].as_str().map(String::from),
        configuration: echoed,
        state: ACTIVE.to_string(),
        creation_time: now,
        last_modified_time: now,
        tags,
        _client_token: Some(client_token.to_string()),
        _create_request_hash: Some(request_hash),
        _webhook_host_id: Some(host_id.clone()),
        _webhook_token: Some(new_webhook_token(&host_id)),
        secret_arn: Some(create_secret(state, &webhook)),
        _revoked: false,
        _rotation_requests: BTreeMap::new(),
    };
    store_source(state, source.clone());
    Ok(source_created(&source))
}

/// Creates a source of AWS service events. A pattern the forwarding rule cannot use still leaves the
/// source behind, as `CREATE_FAILED`.
fn create_service_source(
    state: &EventBridgeV2State,
    request: &Value,
    client_token: &str,
    service: &Value,
    tags: BTreeMap<String, String>,
) -> Result<Value, LawsError> {
    let event_bus_arn = request["EventBusArn"].as_str().unwrap_or_default();
    check_service_source(service)?;
    let request_hash = sha256_hex(without_client_token(request).as_bytes());
    if let Some(found) = retried_source(state, client_token, &request_hash)? {
        if found.state == CREATE_FAILED {
            return Err(provisioning_failed());
        }
        return Ok(source_created(&found));
    }
    require_bus(state, event_bus_arn)?;
    let name = request["Name"].as_str().unwrap_or_default();
    let key = storage_key(name);
    if state.sources.get(&key).is_some() {
        return Err(already_exists());
    }
    require_stored_tag_limit(tags.len())?;

    let now = now(state);
    let provisioned = pattern_is_usable(service);
    let source = EventSource {
        name: name.to_string(),
        arn: source_arn("aws.service", name),
        event_bus_arn: event_bus_arn.to_string(),
        description: request["Description"].as_str().map(String::from),
        configuration: service_echo(service),
        state: if provisioned { ACTIVE } else { CREATE_FAILED }.to_string(),
        creation_time: now,
        last_modified_time: now,
        tags,
        _client_token: Some(client_token.to_string()),
        _create_request_hash: Some(request_hash),
        _webhook_host_id: None,
        _webhook_token: None,
        secret_arn: None,
        _revoked: false,
        _rotation_requests: BTreeMap::new(),
    };
    store_source(state, source.clone());
    if !provisioned {
        return Err(provisioning_failed());
    }
    Ok(source_created(&source))
}

fn source_arn(kind: &str, name: &str) -> String {
    format!(
        "arn:aws:events:{}:{}:event-sourcev2/{kind}/{name}/{}",
        region(),
        account_id(),
        new_id()
    )
}

/// The resource an earlier create made with the same `ClientToken`.
fn retried_source(
    state: &EventBridgeV2State,
    client_token: &str,
    request_hash: &str,
) -> Result<Option<EventSource>, LawsError> {
    let Some(found) = sources_in_region(state)
        .into_iter()
        .find(|source| source._client_token.as_deref() == Some(client_token))
    else {
        return Ok(None);
    };
    if found._create_request_hash.as_deref() != Some(request_hash) {
        return Err(source_mismatch());
    }
    Ok(Some(found))
}

/// The members `CreateEventSource` and `UpdateEventSource` both answer with.
fn source_identity(source: &EventSource) -> Value {
    json!({
        "EventSourceArn": source.arn,
        "Name": source.name,
        "EventBusArn": source.event_bus_arn,
        "State": source.state,
    })
}

fn source_created(source: &EventSource) -> Value {
    let mut response = source_identity(source);
    put_source_details(&mut response, source);
    response["CreationTime"] = epoch_seconds(source.creation_time);
    response
}

fn put_source_details(response: &mut Value, source: &EventSource) {
    if !is_aws_service(source) {
        response["EventSourceDetails"] = json!({
            "WebhookDetails": {
                "WebhookUrl": webhook_url(source),
                "SecretArn": source.secret_arn,
            },
        });
    }
}

fn describe_event_source(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    check_event_shapes("DescribeEventSource", request)?;
    let arn = request["EventSourceArn"].as_str().unwrap_or_default();
    check_source_arn(arn, "EventSourceArn")?;
    let source = require_source(state, arn)?;
    if source.state == CREATE_FAILED && find_event_bus(state, &source.event_bus_arn).is_none() {
        return Err(bus_missing());
    }
    let mut response = json!({
        "EventSourceArn": source.arn,
        "Name": source.name,
        "EventBusArn": source.event_bus_arn,
        "State": source.state,
    });
    if find_event_bus(state, &source.event_bus_arn).is_some() {
        response["Configuration"] = source.configuration.clone();
    }
    if let Some(description) = &source.description {
        response["Description"] = Value::String(description.clone());
    }
    if source._revoked {
        response["Revoked"] = Value::Bool(true);
    }
    put_source_details(&mut response, &source);
    response["CreationTime"] = epoch_seconds(source.creation_time);
    response["LastModifiedTime"] = epoch_seconds(source.last_modified_time);
    Ok(response)
}

fn description_or(request: &Value, kept: Option<String>) -> Result<Option<String>, LawsError> {
    match request.get("Description") {
        None | Some(Value::Null) => Ok(kept),
        Some(Value::String(description)) => Ok(Some(description.clone())),
        Some(_) => Err(serialization()),
    }
}

fn update_event_source(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    check_event_shapes("UpdateEventSource", request)?;
    let arn = request["EventSourceArn"].as_str().unwrap_or_default();
    check_source_arn(arn, "EventSourceArn")?;
    let configuration = request.get("Configuration").filter(|c| !c.is_null());
    if let Some(role_arn) = configuration.and_then(|c| string_member(&c[WEBHOOK], "RoleArn")) {
        require_own_account(role_arn)?;
    }
    let source = require_source(state, arn)?;
    if is_aws_service(&source) {
        return update_service_source(state, request, &source, configuration);
    }
    let webhook = match configuration {
        Some(configuration) => Some(validate_webhook_update(
            configuration,
            auth_type(&source.configuration[WEBHOOK]).as_deref(),
        )?),
        None => None,
    };
    require_not_revoked(&source, "EventSource is revoked and cannot be updated")?;

    let new_key = webhook.as_ref().and_then(|w| key_identifier_of(w));
    if let (Some(identifier), Some(key_arn)) = (
        &new_key,
        new_key
            .as_deref()
            .and_then(|identifier| state.kms.as_ref().and_then(|kms| find_kms_key(kms, identifier))),
    ) {
        refuse_aws_managed_key(identifier, &key_arn)?;
    }
    // laws' secrets carry no KMS key, so a changed key identifier changes nothing in Secrets Manager.

    let mut changed = source.clone();
    changed.description = description_or(request, source.description.clone())?;
    if let Some(webhook) = webhook {
        changed.configuration = webhook_echo(&webhook);
    }
    changed.last_modified_time = now(state);
    store_source(state, changed.clone());
    Ok(source_updated(&changed))
}

/// Replaces the description and the whole configuration of a source of AWS service events.
fn update_service_source(
    state: &EventBridgeV2State,
    request: &Value,
    source: &EventSource,
    configuration: Option<&Value>,
) -> Result<Value, LawsError> {
    let mut service = None;
    if let Some(configuration) = configuration {
        let (variant, variant_value) = only_variant(configuration)?;
        if variant != AWS_SERVICE {
            return Err(variant_immutable(AWS_SERVICE_TYPE));
        }
        check_service_source(&variant_value)?;
        service = Some(variant_value);
    }
    require_not_revoked(source, "EventSource is revoked and cannot be updated")?;
    require_bus(state, &source.event_bus_arn)?;

    let mut changed = source.clone();
    changed.description = description_or(request, source.description.clone())?;
    changed.last_modified_time = now(state);
    let mut provisioned = true;
    if let Some(service) = service {
        changed.configuration = service_echo(&service);
        provisioned = pattern_is_usable(&service);
        changed.state = if provisioned { ACTIVE } else { UPDATE_FAILED }.to_string();
    }
    store_source(state, changed.clone());
    if !provisioned {
        return Err(provisioning_failed());
    }
    Ok(source_updated(&changed))
}

fn source_updated(source: &EventSource) -> Value {
    let mut response = source_identity(source);
    response["LastModifiedTime"] = epoch_seconds(source.last_modified_time);
    response
}

fn rotate_webhook_credentials(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    check_event_shapes("RotateWebhookCredentials", request)?;
    let arn = request["EventSourceArn"].as_str().unwrap_or_default();
    check_source_arn(arn, "EventSourceArn")?;
    let Some(client_token) = request["ClientToken"].as_str() else {
        return Err(invalid_input("ClientToken is required"));
    };
    let credential = request.get("Credential").filter(|c| !c.is_null());
    let given = match credential {
        Some(credential) => Some(credential_member(credential)?),
        None => None,
    };
    let source = require_source(state, arn)?;
    let webhook = &source.configuration[WEBHOOK];
    let auth_type = auth_type(webhook).unwrap_or_default();
    let member = ROTATION_MEMBERS
        .iter()
        .find(|(name, _)| *name == auth_type)
        .map(|(_, member)| *member);
    if let (Some(given), Some(expected)) = (&given, member) {
        if *given != expected {
            return Err(invalid_input(&format!(
                "Credential must set {expected}, because the authentication type of this EventSource is \
                 {auth_type}"
            )));
        }
    }
    let mut value = match given {
        Some(given) => credential.and_then(|c| c[given].as_str()).map(String::from),
        None => None,
    };
    if auth_type == HMAC {
        if let Some(secret) = &value {
            value = Some(rotated_hmac_secret(secret, &webhook["AuthConfiguration"][HMAC])?);
        }
    }

    let request_hash = sha256_hex(without_client_token(request).as_bytes());
    let now = now(state);
    if let Some(seen) = source._rotation_requests.get(client_token) {
        if now < seen.rotated_at + ROTATION_TOKEN_MEMORY_MILLIS {
            if seen.request_hash != request_hash {
                return Err(source_mismatch());
            }
            return Ok(json!({ "SecretArn": source.secret_arn }));
        }
    }
    require_not_revoked(&source, "EventSource is revoked and its credentials cannot be rotated")?;
    let secret_arn = source.secret_arn.clone().unwrap_or_default();
    let Some(current) = find_secret(state, &secret_arn) else {
        return Err(conflict(
            "The secret of the EventSource is scheduled for deletion or has been deleted",
        ));
    };
    let replacement = if auth_type == BASIC {
        basic_secret(
            &username_of(&current.secret_string)?,
            &value.clone().unwrap_or_else(generated_secret),
        )
    } else {
        value.clone().unwrap_or_else(generated_secret)
    };
    if replacement != current.secret_string {
        set_secret_value(state, &secret_arn, &replacement);
    }
    let mut changed = source.clone();
    changed
        ._rotation_requests
        .retain(|_, entry| now < entry.rotated_at + ROTATION_TOKEN_MEMORY_MILLIS);
    changed._rotation_requests.insert(
        client_token.to_string(),
        RotationRequest {
            request_hash,
            rotated_at: now,
        },
    );
    store_source(state, changed.clone());
    Ok(json!({ "SecretArn": changed.secret_arn }))
}

/// The one member of `Credential` that is set.
fn credential_member(credential: &Value) -> Result<&'static str, LawsError> {
    let set: Vec<&str> = ROTATION_MEMBERS
        .iter()
        .filter(|(_, member)| credential.get(*member).is_some_and(|v| !v.is_null()))
        .map(|(_, member)| *member)
        .collect();
    if set.len() != 1 {
        return Err(invalid_input(
            "Credential must set exactly one of StaticTokenSecretValue, BasicHttpPassword or HmacSecretValue",
        ));
    }
    Ok(set[0])
}

fn delete_event_source(state: &EventBridgeV2State, request: &Value) -> Result<(), LawsError> {
    check_event_shapes("DeleteEventSource", request)?;
    let arn = request["EventSourceArn"].as_str().unwrap_or_default();
    check_source_arn(arn, "EventSourceArn")?;
    let source = require_source(state, arn)?;
    // A source of AWS service events would lose its forwarding rule here; laws provisions none.
    if let Some(secret) = source
        .secret_arn
        .as_deref()
        .and_then(|secret_arn| find_secret(state, secret_arn))
    {
        state.secrets.secrets.remove(&secret.name);
    }
    state.sources.remove(&storage_key(&source.name));
    Ok(())
}

fn list_event_sources(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    check_event_shapes("ListEventSources", request)?;
    let event_bus_arn = request["EventBusArn"].as_str();
    let name_prefix = request["NamePrefix"].as_str();
    let next_token = request["NextToken"].as_str();
    if let Some(arn) = event_bus_arn {
        require_endpoint_region(arn, "EventBusArn")?;
    }
    let namespace = token_namespace(event_bus_arn, name_prefix);
    if let Some(token) = next_token {
        if !token.starts_with(&format!("{namespace}:")) {
            return Err(invalid_input("Invalid nextToken"));
        }
    }
    if let Some(arn) = event_bus_arn {
        if parse_arn(arn).is_some_and(|parts| parts[4] != account_id()) {
            return Err(bus_missing());
        }
        require_bus(state, arn)?;
    }
    let mut listed: Vec<EventSource> = sources_in_region(state)
        .into_iter()
        .filter(|source| event_bus_arn.is_none_or(|arn| arn == source.event_bus_arn))
        .filter(|source| name_prefix.is_none_or(|prefix| source.name.starts_with(prefix)))
        .collect();
    listed.sort_by(|a, b| source_id(a).cmp(&source_id(b)));

    let (page, token) = paginate_by(&listed, source_id, max_results(request)?, next_token, &namespace)?;
    let sources: Vec<Value> = page
        .iter()
        .map(|source| {
            let mut summary = json!({
                "EventSourceArn": source.arn,
                "Name": source.name,
                "EventBusArn": source.event_bus_arn,
                "Type": if is_aws_service(source) { AWS_SERVICE_TYPE } else { WEBHOOK_TYPE },
                "State": source.state,
                "CreationTime": epoch_seconds(source.creation_time),
                "LastModifiedTime": epoch_seconds(source.last_modified_time),
                "EventSourceAccountId": arn_account(&source.arn).unwrap_or_default(),
            });
            if source._revoked {
                summary["Revoked"] = Value::Bool(true);
            }
            summary
        })
        .collect();
    let mut response = json!({ "EventSources": sources });
    if let Some(token) = token {
        response["NextToken"] = Value::String(token);
    }
    Ok(response)
}

fn token_namespace(event_bus_arn: Option<&str>, name_prefix: Option<&str>) -> String {
    let filters = format!(
        "{}\n{}\n{}",
        region(),
        event_bus_arn.map_or_else(|| "-".to_string(), |arn| format!("+{arn}")),
        name_prefix.map_or_else(|| "-".to_string(), |prefix| format!("+{prefix}")),
    );
    format!("{TOKEN_NAMESPACE}-{}", sha256_hex(filters.as_bytes()))
}

/// The URL a source receives its events at. Nothing answers a request there.
fn webhook_url(source: &EventSource) -> String {
    let arn_region = parse_arn(&source.arn).map(|parts| parts[3]).unwrap_or_default();
    let port = <crate::config::Config as clap::Parser>::try_parse()
        .map(|config| config.port.to_string())
        .unwrap_or_else(|_| "4566".to_string());
    format!(
        "http://{}.{WEBHOOK_HOST_LABELS}{arn_region}.127.0.0.1:{port}/{}/",
        source._webhook_host_id.as_deref().unwrap_or_default(),
        source._webhook_token.as_deref().unwrap_or_default(),
    )
}

fn require_not_revoked(source: &EventSource, message: &str) -> Result<(), LawsError> {
    if source._revoked {
        return Err(conflict(message));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Webhook configuration
// ---------------------------------------------------------------------------

const AUTH_PATH: &str = "WebhookEventsConfiguration.AuthConfiguration";
const METADATA_PATH: &str = "WebhookEventsConfiguration.MetadataHttpHeaders";

/// The one configuration variant a `Configuration` sets.
fn only_variant(configuration: &Value) -> Result<(String, Value), LawsError> {
    let members: Vec<(&String, &Value)> = configuration
        .as_object()
        .map(|fields| fields.iter().filter(|(_, value)| !value.is_null()).collect())
        .unwrap_or_default();
    if members.len() != 1 {
        return Err(invalid_input("Exactly one Configuration sub-field must be provided"));
    }
    Ok((members[0].0.clone(), members[0].1.clone()))
}

fn variant_immutable(event_source_type: &str) -> LawsError {
    invalid_input(&format!(
        "EventSource type is immutable: the configuration variant must remain {event_source_type}"
    ))
}

/// The `KmsKeyIdentifier` of a webhook configuration, absent or empty being none.
fn key_identifier_of(webhook: &Value) -> Option<String> {
    string_member(webhook, KMS_KEY_IDENTIFIER)
        .filter(|identifier| !identifier.is_empty())
        .map(String::from)
}

fn auth_type(webhook: &Value) -> Option<String> {
    present_auth_members(&webhook["AuthConfiguration"])
        .first()
        .map(|member| member.to_string())
}

fn present_auth_members(auth: &Value) -> Vec<&'static str> {
    AUTH_MEMBERS
        .iter()
        .copied()
        .filter(|member| auth.get(*member).is_some_and(|value| !value.is_null()))
        .collect()
}

/// The request rules of a webhook configuration that AWS checks after its model's constraints.
fn validate_webhook(webhook: &Value) -> Result<Value, LawsError> {
    let auth = &webhook["AuthConfiguration"];
    let present = present_auth_members(auth);
    if present.len() != 1 {
        return Err(invalid_input(&format!(
            "{AUTH_PATH} must set exactly one of StaticTokenAuthConfiguration, BasicHttpAuthConfiguration or \
             HmacAuthConfiguration"
        )));
    }
    let member = present[0];
    let auth_header_member = match member {
        BASIC => {
            validate_basic(&auth[BASIC])?;
            None
        }
        STATIC_TOKEN => {
            refuse_auth_header(
                STATIC_TOKEN,
                "TokenHttpHeader",
                string_member(&auth[STATIC_TOKEN], "TokenHttpHeader"),
            )?;
            Some("TokenHttpHeader")
        }
        _ => {
            validate_hmac(&auth[HMAC])?;
            Some("SignatureHttpHeader")
        }
    };
    let headers = webhook.get("MetadataHttpHeaders");
    match auth_header_member {
        None => validate_metadata_headers(headers, None, "")?,
        Some(header_member) => validate_metadata_headers(
            headers,
            string_member(&auth[member], header_member),
            &format!("{member}.{header_member}"),
        )?,
    }
    Ok(webhook.clone())
}

/// An update's configuration, checked against the authentication type the source was created with.
fn validate_webhook_update(
    configuration: &Value,
    stored_auth_type: Option<&str>,
) -> Result<Value, LawsError> {
    let (variant, webhook) = only_variant(configuration)?;
    if variant != WEBHOOK {
        return Err(variant_immutable(WEBHOOK_TYPE));
    }
    let auth = &webhook["AuthConfiguration"];
    for member in AUTH_MEMBERS {
        for secret in SECRET_MEMBERS {
            if auth[*member].get(*secret).is_some_and(|value| !value.is_null()) {
                return Err(invalid_input(
                    "UpdateEventSource does not accept SecretValue, Username or Password; webhook \
                     credentials change only through RotateWebhookCredentials",
                ));
            }
        }
    }
    let present = present_auth_members(auth);
    if present.len() == 1 && Some(present[0]) != stored_auth_type {
        return Err(invalid_input(
            "The webhook authentication type can't be changed after the EventSource is created",
        ));
    }
    require_key_arn_of_caller(key_identifier_of(&webhook).as_deref())?;
    validate_webhook(&webhook)
}

fn validate_basic(basic: &Value) -> Result<(), LawsError> {
    let username = basic.get("Username").is_some_and(|v| !v.is_null());
    let password = basic.get("Password").is_some_and(|v| !v.is_null());
    if username != password {
        return Err(invalid_input(&format!(
            "{AUTH_PATH}.BasicHttpAuthConfiguration must set both Username and Password, or neither. Supplying \
             only one is not valid; omit both to have EventBridge generate the credential."
        )));
    }
    Ok(())
}

fn hmac_invalid(reason: &str) -> LawsError {
    invalid_input(&format!("{AUTH_PATH}.HmacAuthConfiguration is invalid: {reason}"))
}

fn validate_hmac(hmac: &Value) -> Result<(), LawsError> {
    let secret = hmac_secret_value(hmac);
    let base64 = is_base64(hmac);
    let mut secret_bytes = 0usize;
    if let Some(secret) = &secret {
        match hmac_secret_bytes(secret, base64) {
            Ok(bytes) => secret_bytes = bytes,
            Err(()) => {
                return Err(invalid_input(&format!(
                    "{AUTH_PATH}.HmacAuthConfiguration.SecretValue must be standard Base64 when SecretEncoding \
                     is BASE64"
                )))
            }
        }
    }
    let signature = string_member(hmac, "SignatureHttpHeader");
    let timestamp = string_member(hmac, "TimestampHttpHeader");
    let message_id = string_member(hmac, "MessageIdHttpHeader");
    let composition = string_member(hmac, "SignedMessageComposition").unwrap_or_default();
    let signs_timestamp = matches!(composition, "TIMESTAMP_DOT_BODY" | "MESSAGE_ID_DOT_TIMESTAMP_DOT_BODY");

    if secret.is_some() && secret_bytes < MIN_HMAC_SECRET_BYTES {
        return Err(hmac_invalid("SecretValue must be at least 16 bytes (for BASE64, after decoding)"));
    }
    if secret.is_some() && secret_bytes > MAX_HMAC_SECRET_BYTES {
        return Err(hmac_invalid("SecretValue must be at most 512 bytes (for BASE64, after decoding)"));
    }
    if hmac.get("TimestampToleranceInSeconds").is_some_and(|v| !v.is_null()) && timestamp.is_none() {
        return Err(hmac_invalid("TimestampToleranceInSeconds requires TimestampHttpHeader to be set"));
    }
    if timestamp.is_some() && !signs_timestamp {
        return Err(hmac_invalid(
            "TimestampHttpHeader and TimestampToleranceInSeconds require a SignedMessageComposition that signs \
             the timestamp (TIMESTAMP_DOT_BODY or MESSAGE_ID_DOT_TIMESTAMP_DOT_BODY)",
        ));
    }
    if signs_timestamp && timestamp.is_none() {
        return Err(hmac_invalid(&format!("{composition} requires TimestampHttpHeader to be set")));
    }
    if composition == "MESSAGE_ID_DOT_TIMESTAMP_DOT_BODY" && message_id.is_none() {
        return Err(hmac_invalid(
            "MESSAGE_ID_DOT_TIMESTAMP_DOT_BODY requires MessageIdHttpHeader to be set",
        ));
    }
    if let (Some(signature), Some(timestamp)) = (signature, timestamp) {
        if signature.eq_ignore_ascii_case(timestamp) {
            let set = |member: &str| hmac.get(member).is_some_and(|v| !v.is_null());
            if !set("Delimiter") {
                return Err(hmac_invalid(
                    "Delimiter is required when SignatureHttpHeader and TimestampHttpHeader are the same",
                ));
            }
            if !set("SignaturePrefix") || !set("TimestampPrefix") {
                return Err(hmac_invalid(
                    "SignaturePrefix and TimestampPrefix are both required when SignatureHttpHeader and \
                     TimestampHttpHeader are the same",
                ));
            }
        }
    }
    refuse_auth_header(HMAC, "SignatureHttpHeader", signature)?;
    refuse_auth_header(HMAC, "TimestampHttpHeader", timestamp)?;
    refuse_auth_header(HMAC, "MessageIdHttpHeader", message_id)
}

fn refuse_auth_header(configuration: &str, member: &str, header: Option<&str>) -> Result<(), LawsError> {
    if let Some(header) = header {
        let lower = header.to_ascii_lowercase();
        if REFUSED_COMMON_HEADERS.contains(&lower.as_str()) || REFUSED_AUTH_HEADERS.contains(&lower.as_str()) {
            return Err(invalid_input(&format!(
                "{AUTH_PATH}.{configuration}.{member} can't be the header {header}: it is not allowed. Header \
                 names are case-insensitive."
            )));
        }
    }
    Ok(())
}

fn validate_metadata_headers(
    headers: Option<&Value>,
    auth_header: Option<&str>,
    auth_header_member: &str,
) -> Result<(), LawsError> {
    let Some(headers) = headers.and_then(Value::as_array) else {
        return Ok(());
    };
    let mut seen: Vec<String> = Vec::new();
    for node in headers {
        let header = as_text(node);
        let key = header.to_ascii_lowercase();
        if REFUSED_COMMON_HEADERS.contains(&key.as_str())
            || REFUSED_METADATA_HEADERS.contains(&key.as_str())
        {
            return Err(invalid_input(&format!(
                "{METADATA_PATH} can't include the header {header}: it is not allowed"
            )));
        }
        if auth_header.is_some_and(|auth| auth.eq_ignore_ascii_case(&header)) {
            return Err(invalid_input(&format!(
                "{METADATA_PATH} can't include the header {header} because it is {auth_header_member}"
            )));
        }
        if seen.contains(&key) {
            return Err(invalid_input(&format!(
                "{METADATA_PATH} lists the header {header} more than once. Header names are case-insensitive."
            )));
        }
        seen.push(key);
    }
    Ok(())
}

/// The `SecretValue` of an HMAC configuration as stored: a `whsec_` prefix on a Base64 secret is removed.
fn hmac_secret_value(hmac: &Value) -> Option<String> {
    let value = hmac.get("SecretValue")?.as_str()?;
    Some(stored_hmac_secret(value, is_base64(hmac)))
}

fn is_base64(hmac: &Value) -> bool {
    string_member(hmac, "SecretEncoding") == Some("BASE64")
}

fn stored_hmac_secret(value: &str, base64: bool) -> String {
    match base64 && value.starts_with("whsec_") {
        true => value["whsec_".len()..].to_string(),
        false => value.to_string(),
    }
}

fn hmac_secret_bytes(stored: &str, base64: bool) -> Result<usize, ()> {
    if base64 {
        base64::engine::general_purpose::STANDARD
            .decode(stored)
            .map(|bytes| bytes.len())
            .map_err(|_| ())
    } else {
        Ok(stored.len())
    }
}

/// The HMAC secret a rotation stores for `value`, judged against the source's configuration.
fn rotated_hmac_secret(value: &str, hmac: &Value) -> Result<String, LawsError> {
    let base64 = is_base64(hmac);
    let stored = stored_hmac_secret(value, base64);
    let bytes = hmac_secret_bytes(&stored, base64).map_err(|_| {
        invalid_input(
            "Credential.HmacSecretValue must be standard Base64 when the SecretEncoding of the EventSource is \
             BASE64",
        )
    })?;
    if !(MIN_HMAC_SECRET_BYTES..=MAX_HMAC_SECRET_BYTES).contains(&bytes) {
        return Err(invalid_input(
            "Credential.HmacSecretValue cannot be used with the authentication settings of this EventSource",
        ));
    }
    Ok(stored)
}

/// The `Configuration` a describe returns: modeled members only, no secret, no null member.
fn webhook_echo(webhook: &Value) -> Value {
    let mut copy = modeled("WebhookEventsSourceConfiguration", webhook);
    if let Some(auth) = copy.get_mut("AuthConfiguration").and_then(Value::as_object_mut) {
        for member in AUTH_MEMBERS {
            if let Some(configuration) = auth.get_mut(*member).and_then(Value::as_object_mut) {
                for secret in SECRET_MEMBERS {
                    configuration.remove(*secret);
                }
            }
        }
    }
    drop_nulls(&mut copy);
    json!({ WEBHOOK: copy })
}

fn service_echo(variant: &Value) -> Value {
    let mut copy = modeled("AwsServiceEventsSourceConfiguration", variant);
    drop_nulls(&mut copy);
    json!({ AWS_SERVICE: copy })
}

fn drop_nulls(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            fields.retain(|_, value| !value.is_null());
            fields.values_mut().for_each(drop_nulls);
        }
        Value::Array(items) => items.iter_mut().for_each(drop_nulls),
        _ => {}
    }
}

fn strip_member(configuration: &Value, member: &str, nested: &str) -> Value {
    let mut copy = configuration.clone();
    if let Some(fields) = copy.get_mut(member).and_then(Value::as_object_mut) {
        fields.remove(nested);
    }
    copy
}

// ---------------------------------------------------------------------------
// AWS service and partner sources
// ---------------------------------------------------------------------------

const RESERVED_PATTERN_KEYS: &[&str] = &["source", "account", "region"];

fn check_pattern(variant: &Value, refuse_reserved_keys: bool) -> Result<(), LawsError> {
    let Some(text) = string_member(variant, "Pattern").filter(|t| !t.is_empty()) else {
        return Ok(());
    };
    let pattern: Value = serde_json::from_str(text).map_err(|_| invalid_input("Pattern is not valid JSON"))?;
    if !pattern.is_object() {
        return Err(invalid_input("Pattern must be a JSON object"));
    }
    if refuse_reserved_keys {
        for key in RESERVED_PATTERN_KEYS {
            if pattern.get(*key).is_some() {
                return Err(invalid_input(&format!(
                    "Pattern must not set the key '{key}'; the forwarding rule sets it from the requested \
                     AwsService and the source account and region"
                )));
            }
        }
    }
    Ok(())
}

/// Checks that the dead-letter queue lives in the caller's Region and account and is a standard queue.
fn check_on_failure(variant: &Value) -> Result<(), LawsError> {
    let Some(arn) = string_member(&variant["OnFailureConfiguration"], "Arn") else {
        return Ok(());
    };
    check_queue_scope(arn)?;
    if arn.ends_with(".fifo") {
        return Err(invalid_input(
            "OnFailureConfiguration.Arn must name a standard SQS queue: FIFO queues are not supported as \
             EventSource dead-letter queues",
        ));
    }
    Ok(())
}

fn check_partner_source(partner: &Value) -> Result<(), LawsError> {
    check_pattern(partner, false)?;
    check_on_failure(partner)?;
    let arn = partner_arn(partner);
    let arn_region = parse_arn(&arn).map(|parts| parts[3]).unwrap_or_default();
    if arn_region != region() {
        return Err(invalid_input(&format!(
            "PartnerEventSourceArn region '{arn_region}' must match the caller's region '{}'",
            region()
        )));
    }
    Ok(())
}

fn check_service_source(service: &Value) -> Result<(), LawsError> {
    check_pattern(service, true)?;
    check_on_failure(service)
}

fn partner_arn(partner: &Value) -> String {
    string_member(partner, "PartnerEventSourceArn").unwrap_or_default().to_string()
}

fn partner_source_missing(partner: &Value) -> LawsError {
    let arn = partner_arn(partner);
    let name = arn_resource(&arn)
        .and_then(|resource| resource.strip_prefix("event-source/"))
        .unwrap_or_default();
    invalid_input(&format!(
        "The partner event source {name} could not be described: Event source {name} does not exist."
    ))
}

/// Whether the source's own pattern can stand as an event pattern on its own: it names at least one
/// member, and every member is an array or an object.
fn pattern_is_usable(service: &Value) -> bool {
    let Some(text) = string_member(service, "Pattern").filter(|t| !t.is_empty()) else {
        return true;
    };
    serde_json::from_str::<Value>(text)
        .map(|pattern| {
            pattern.as_object().is_some_and(|fields| {
                !fields.is_empty()
                    && fields.values().all(|member| match member {
                        Value::Object(_) => members_are_filters(member),
                        Value::Array(_) => true,
                        _ => false,
                    })
            })
        })
        .unwrap_or(false)
}

fn members_are_filters(pattern: &Value) -> bool {
    pattern.as_object().is_some_and(|fields| {
        fields.values().all(|member| match member {
            Value::Object(_) => members_are_filters(member),
            Value::Array(_) => true,
            _ => false,
        })
    })
}

// ---------------------------------------------------------------------------
// Secrets and keys
// ---------------------------------------------------------------------------

fn find_secret(state: &EventBridgeV2State, secret_arn: &str) -> Option<Secret> {
    state
        .secrets
        .secrets
        .list()
        .into_iter()
        .find(|(_, secret)| secret.arn == secret_arn || secret.name == secret_arn)
        .map(|(_, secret)| secret)
}

fn set_secret_value(state: &EventBridgeV2State, secret_arn: &str, value: &str) {
    if let Some(mut secret) = find_secret(state, secret_arn) {
        secret.secret_string = value.to_string();
        secret.version_id = uuid::Uuid::new_v4().to_string();
        secret.last_changed_date = chrono::Utc::now().timestamp() as f64;
        state.secrets.secrets.insert(secret.name.clone(), secret);
    }
}

fn basic_secret(username: &str, password: &str) -> String {
    json!({ "username": username, "password": password }).to_string()
}

fn username_of(basic_secret: &str) -> Result<String, LawsError> {
    serde_json::from_str::<Value>(basic_secret)
        .ok()
        .and_then(|value| value.get("username").and_then(Value::as_str).map(String::from))
        .ok_or_else(|| LawsError::Internal("The secret of a Basic webhook event source is not JSON".to_string()))
}

fn generated_secret() -> String {
    base64::engine::general_purpose::STANDARD.encode(random_bytes(GENERATED_SECRET_BYTES))
}

/// Creates the secret that holds a webhook source's credential, and returns its ARN.
fn create_secret(state: &EventBridgeV2State, webhook: &Value) -> String {
    let auth = &webhook["AuthConfiguration"];
    let secret_string = match auth_type(webhook).as_deref() {
        Some(BASIC) => {
            let member = |name: &str| {
                string_member(&auth[BASIC], name)
                    .map(String::from)
                    .unwrap_or_else(generated_secret)
            };
            basic_secret(&member("Username"), &member("Password"))
        }
        Some(HMAC) => hmac_secret_value(&auth[HMAC]).unwrap_or_else(generated_secret),
        _ => string_member(&auth[STATIC_TOKEN], "SecretValue")
            .map(String::from)
            .unwrap_or_else(generated_secret),
    };
    let name = format!("events-webhook!{}", uuid::Uuid::new_v4());
    let arn = format!(
        "arn:aws:secretsmanager:{}:{}:secret:{name}",
        state.secrets.region, state.secrets.account_id
    );
    let stamp = chrono::Utc::now().timestamp() as f64;
    state.secrets.secrets.insert(
        name.clone(),
        Secret {
            name,
            arn: arn.clone(),
            secret_string,
            version_id: uuid::Uuid::new_v4().to_string(),
            created_date: stamp,
            last_changed_date: stamp,
            description: None,
        },
    );
    arn
}

/// The KMS key ARN an identifier names, by key id, ARN or alias.
fn find_kms_key(kms: &KmsState, key_identifier: &str) -> Option<String> {
    kms.keys
        .iter()
        .find(|entry| entry.value().key_id == key_identifier || entry.value().arn == key_identifier)
        .map(|entry| entry.value().arn.clone())
        .or_else(|| {
            let alias = match key_identifier.split_once(":alias/") {
                Some((_, name)) => format!("alias/{name}"),
                None => key_identifier.to_string(),
            };
            kms.aliases
                .get(&alias)
                .and_then(|alias| kms.keys.get(&alias.target_key_id).map(|key| key.value().arn.clone()))
        })
}

fn refuse_aws_managed_key(key_identifier: &str, key_arn: &str) -> Result<(), LawsError> {
    if !key_arn.contains(":key/aws/") {
        return Ok(());
    }
    let alias = key_identifier.starts_with("alias/") || key_identifier.contains(":alias/");
    let shown = if !alias {
        key_arn.to_string()
    } else if key_identifier.starts_with("arn:") {
        key_identifier.to_string()
    } else {
        format!("arn:aws:kms:{}:{}:{}", region(), account_id(), key_identifier)
    };
    Err(invalid_input(&format!(
        "The KMS key {shown} can't be used for a webhook EventSource because it is an AWS managed key. Supply a \
         customer managed key, or omit KmsKeyIdentifier to use the AWS managed key aws/secretsmanager"
    )))
}

// ---------------------------------------------------------------------------
// Webhook URL tokens
// ---------------------------------------------------------------------------

fn random_bytes(count: usize) -> Vec<u8> {
    (0..count).map(|_| rand::rng().random_range(0..256) as u8).collect()
}

/// 38 characters: `a` then 37 of `[a-z2-7]`.
fn new_host_id() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut id = String::from("a");
    while id.len() < 38 {
        id.push(ALPHABET[rand::rng().random_range(0..ALPHABET.len())] as char);
    }
    id
}

/// `k1` then 32 random bytes and the first 16 bytes of the SHA-256 of the host id and those bytes.
fn new_webhook_token(host_id: &str) -> String {
    let payload = random_bytes(32);
    let mut token = payload.clone();
    token.extend_from_slice(&token_check(host_id, &payload));
    format!(
        "k1{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token)
    )
}

fn token_check(host_id: &str, payload: &[u8]) -> [u8; 16] {
    let mut digest = Sha256::new();
    digest.update(host_id.as_bytes());
    digest.update(payload);
    let hash = digest.finalize();
    let mut check = [0u8; 16];
    check.copy_from_slice(&hash[..16]);
    check
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// Whether `DeduplicationConfiguration` asks for `CONTENT_BASED`.
fn content_based_deduplication(request: &Value) -> bool {
    request.get("DeduplicationConfiguration").is_some_and(|d| !d.is_null())
}

/// The ids an entry gets: its deduplication id and the group it belongs to.
fn ids_of(entry: &Value, content_based: bool, content_hash: impl FnOnce() -> String) -> EventIds {
    let system = &entry["SystemMetadata"];
    let deduplication_id = if content_based {
        content_hash()
    } else {
        system
            .get("DeduplicationId")
            .filter(|v| !v.is_null())
            .map(as_text)
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string())
    };
    let event_group_id = system
        .get("EventGroupId")
        .filter(|v| !v.is_null())
        .map(as_text)
        .unwrap_or_else(|| deduplication_id.clone());
    EventIds {
        event_group_id,
        deduplication_id,
    }
}

/// The event of a `PutEvents` entry, in the EventBridge envelope.
fn envelope(bus_arn: &str, entry: &Value, time: Option<i64>, detail: Value, ids: &EventIds, ingested: i64) -> RetainedEvent {
    let parts = parse_arn(bus_arn).unwrap_or([""; 6]);
    let event_id = uuid::Uuid::new_v4().to_string();
    let data = json!({
        "version": "0",
        "id": event_id,
        "detail-type": as_text(&entry["DetailType"]),
        "source": as_text(&entry["Source"]),
        "account": parts[4],
        "time": instant_text(time.unwrap_or(ingested)),
        "region": parts[3],
        "resources": entry["Resources"].as_array().cloned().unwrap_or_default(),
        "detail": detail,
    });
    let system = json!({
        "EventGroupId": ids.event_group_id,
        "DeduplicationId": ids.deduplication_id,
        "ContentType": PUT_EVENTS_CONTENT_TYPE,
        "aws:IngestionTime": ingestion_time_text(ingested),
        "aws:Source": as_text(&entry["Source"]),
        "aws:DetailType": as_text(&entry["DetailType"]),
        "aws:EventId": event_id,
        "aws:SequenceNumber": "",
        "aws:DeliveryType": "LIVE",
    });
    RetainedEvent {
        event_bus_arn: bus_arn.to_string(),
        sequence_number: String::new(),
        ingestion_time: ingested,
        data,
        metadata: json!({}),
        system_metadata: system,
        raw_data: None,
    }
}

/// The entry's detail as a JSON object, or `None` when it is not one.
fn detail(entry: &Value) -> Option<Value> {
    match serde_json::from_str::<Value>(&as_text(&entry["Detail"])) {
        Ok(detail) if detail.is_object() => Some(detail),
        _ => None,
    }
}

/// The hash of the entry's Source, DetailType, Detail as sent and Resources. Time is left out.
fn put_events_content_hash(entry: &Value) -> String {
    let mut encoded = ContentHash::default();
    encoded.text(&as_text(&entry["Source"]));
    encoded.text(&as_text(&entry["DetailType"]));
    encoded.text(&as_text(&entry["Detail"]));
    match entry.get("Resources").filter(|r| !r.is_null()) {
        None => encoded.count(-1),
        Some(resources) => {
            encoded.count(resources.as_array().map(Vec::len).unwrap_or_default() as i32);
            if let Some(resources) = resources.as_array() {
                for resource in resources {
                    encoded.text(&as_text(resource));
                }
            }
        }
    };
    encoded.sha256_hex()
}

/// Each part with its length, so no two inputs share an encoding.
#[derive(Default)]
struct ContentHash(Vec<u8>);

impl ContentHash {
    fn bytes(&mut self, value: &[u8]) {
        self.count(value.len() as i32);
        self.0.extend_from_slice(value);
    }

    /// An absent value has the length -1, so it differs from every string.
    fn text(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    fn count(&mut self, value: i32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn sha256_hex(self) -> String {
        sha256_hex(&self.0)
    }
}

/// Publishes each draft to the bus and retains what it accepted. An entry that was refused is
/// answered as that entry's result and fails nothing else; a batch where every entry is refused
/// never reaches the bus.
fn publish(state: &EventBridgeV2State, bus_arn: &str, drafts: Vec<Draft>) -> Result<Value, LawsError> {
    if drafts.iter().all(|draft| matches!(draft, Draft::Refused(..))) {
        let results: Vec<Outcome> = drafts.iter().map(refused_outcome).collect();
        return Ok(put_events_response(results));
    }
    let mut bus = require_event_bus(state, bus_arn)?;
    let mut results = Vec::with_capacity(drafts.len());
    let mut published_in_call: Vec<Seen> = Vec::new();
    let mut block = 0i64;
    for draft in &drafts {
        let Draft::Ready { ids, event } = draft else {
            results.push(refused_outcome(draft));
            continue;
        };
        let first = published_in_call
            .iter()
            .find(|seen| seen.ids == *ids)
            .map(|seen| seen.published.clone())
            .or_else(|| dedup_seen(state, &bus.arn, ids));
        if let Some(first) = first {
            results.push(Outcome::Deduplicated(first));
            continue;
        }
        if published_in_call.is_empty() {
            block = following_sequence_block(&bus);
        }
        let sequence_number = sequence_number_of(block + published_in_call.len() as i64);
        let mut event = event.clone();
        event.sequence_number = sequence_number.clone();
        event.system_metadata["aws:SequenceNumber"] = Value::String(sequence_number.clone());
        let published = Published {
            event_id: as_text(&event.system_metadata["aws:EventId"]),
            sequence_number,
        };
        // Retained before it is answered as published: a success is only ever reported for a stored event.
        retain(state, &bus, &event);
        published_in_call.push(Seen {
            ids: ids.clone(),
            at: now(state),
            published: published.clone(),
        });
        results.push(Outcome::Published(published));
    }
    if !published_in_call.is_empty() {
        bus._sequence_number = block;
        state.buses.insert(storage_key(&bus.name), bus.clone());
        record_dedup(state, &bus.arn, published_in_call);
    }
    Ok(put_events_response(results))
}

/// What a refused draft is answered as; nothing was stored for it.
fn refused_outcome(draft: &Draft) -> Outcome {
    let Draft::Refused(code, message) = draft else {
        unreachable!("a ready draft is published before it is answered");
    };
    Outcome::Refused(*code, message.clone())
}

fn put_events_response(results: Vec<Outcome>) -> Value {
    let mut entries = Vec::with_capacity(results.len());
    let mut failed = 0;
    for result in results {
        let entry = match &result {
            Outcome::Published(published) | Outcome::Deduplicated(published) => json!({
                "EventId": published.event_id,
                "SequenceNumber": published.sequence_number,
                "SuccessCode": if matches!(result, Outcome::Published(_)) { "PUBLISHED" } else { "DEDUPLICATED" },
            }),
            Outcome::Refused(code, message) => {
                failed += 1;
                json!({ "ErrorCode": code, "ErrorMessage": message })
            }
        };
        entries.push(entry);
    }
    json!({ "Entries": entries, "FailedEntryCount": failed })
}

fn put_events(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    let entries = request["Entries"].as_array().cloned().unwrap_or_default();
    for entry in &entries {
        if entry.is_object() && entry.get("Time").is_some_and(|t| !t.is_null() && !t.is_number()) {
            return Err(serialization());
        }
    }
    check_event_shapes("PutEvents", request)?;
    let event_bus_arn = text(request, "EventBusArn")?.unwrap_or_default();
    check_own_bus(event_bus_arn)?;
    let mut times = Vec::with_capacity(entries.len());
    for entry in &entries {
        times.push(epoch_seconds_field_value(entry, "Time")?);
    }
    let content_based = content_based_deduplication(request);
    let mut drafts = Vec::with_capacity(entries.len());
    for (entry, time) in entries.iter().zip(times) {
        if entry.get("Detail").is_none_or(|d| d.is_null()) {
            drafts.push(Draft::Refused("ValidationError", "PutEvents entry requires Detail".to_string()));
            continue;
        }
        let Some(detail) = detail(entry) else {
            drafts.push(Draft::Refused("MalformedDetail", "Detail is malformed.".to_string()));
            continue;
        };
        let ids = ids_of(entry, content_based, || put_events_content_hash(entry));
        let ingested = now(state);
        drafts.push(Draft::Ready {
            event: envelope(event_bus_arn, entry, time, detail, &ids, ingested),
            ids,
        });
    }
    publish(state, event_bus_arn, drafts)
}

fn epoch_seconds_field_value(node: &Value, field: &str) -> Result<Option<i64>, LawsError> {
    match node.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_f64()
            .filter(|seconds| seconds.is_finite() && (seconds * 1000.0).abs() < 9.22e18)
            .map(|seconds| (seconds * 1000.0).round() as i64)
            .map(Some)
            .ok_or_else(|| invalid_input(&format!("{field} is outside the timestamp range."))),
        Some(_) => Err(invalid_input(&format!("{field} must be a timestamp."))),
    }
}

const RAW_JSON: &str = "application/json";
const RAW_OCTET_STREAM: &str = "application/octet-stream";
const RAW_AVRO: &str = "application/avro";
const RAW_PROTOBUF: &str = "application/protobuf";

/// An entry read as far as it is accepted: its refusal, or its data and the text a `RAW` delivery passes on.
struct RawRead {
    refusal: Option<String>,
    data: Value,
    raw_data: Option<String>,
    /// What the total counts for its data; -1 for a refused entry.
    size: i64,
}

impl RawRead {
    fn refused(message: &str) -> Self {
        Self {
            refusal: Some(message.to_string()),
            data: Value::Null,
            raw_data: None,
            size: -1,
        }
    }
}

fn unsupported_content_type(content_type: &str) -> String {
    format!(
        "Unsupported contentType: {content_type}. Supported types: {RAW_JSON}, {RAW_AVRO}, {RAW_PROTOBUF}, \
         {RAW_OCTET_STREAM}."
    )
}

/// Reads one `PutRawEvents` entry by its content type.
fn read_raw(entry: &Value) -> RawRead {
    let content_type = as_text(&entry["SystemMetadata"]["ContentType"]);
    // `Data` reaches here as the UTF-8 text of its bytes: the shared CBOR reader has no blobs.
    let data = entry["Data"].as_str().unwrap_or_default();
    let bytes = data.as_bytes();
    match content_type.as_str() {
        RAW_JSON => read_raw_json(bytes),
        RAW_OCTET_STREAM => RawRead {
            refusal: None,
            data: if bytes.is_empty() {
                Value::Null
            } else {
                Value::String(base64::engine::general_purpose::STANDARD.encode(bytes))
            },
            raw_data: Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
            size: bytes.len() as i64,
        },
        RAW_AVRO | RAW_PROTOBUF => RawRead::refused(&format!(
            "{content_type} needs a schema registry, and this endpoint has none"
        )),
        _ => RawRead::refused(&unsupported_content_type(&content_type)),
    }
}

fn read_raw_json(bytes: &[u8]) -> RawRead {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return RawRead::refused("Payload must not begin with a UTF-8 BOM (byte order mark)");
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(value) => RawRead {
            refusal: None,
            data: value,
            raw_data: Some(String::from_utf8_lossy(bytes).into_owned()),
            size: bytes.len() as i64,
        },
        Err(_) => RawRead::refused(&format!("Data is not valid JSON but contentType is {RAW_JSON}")),
    }
}

/// The metadata of an entry as text, in name order.
fn raw_metadata(entry: &Value) -> Option<BTreeMap<String, String>> {
    match entry.get("Metadata") {
        None | Some(Value::Null) => None,
        Some(Value::Object(metadata)) => Some(
            metadata
                .iter()
                .map(|(key, value)| (key.clone(), as_text(value)))
                .collect(),
        ),
        Some(_) => None,
    }
}

fn raw_metadata_size(metadata: Option<&BTreeMap<String, String>>) -> i64 {
    metadata
        .map(|fields| {
            fields
                .iter()
                .map(|(key, value)| (key.len() + value.len()) as i64)
                .sum()
        })
        .unwrap_or_default()
}

/// The hash of the data bytes and the metadata. Absent metadata differs from empty metadata.
fn raw_content_hash(entry: &Value) -> String {
    let mut encoded = ContentHash::default();
    encoded.bytes(entry["Data"].as_str().unwrap_or_default().as_bytes());
    match raw_metadata(entry) {
        None => encoded.count(-1),
        Some(metadata) => {
            encoded.count(metadata.len() as i32);
            for (key, value) in &metadata {
                encoded.text(key);
                encoded.text(value);
            }
        }
    }
    encoded.sha256_hex()
}

fn require_total_size(total: i64) -> Result<(), LawsError> {
    if total > MAX_TOTAL_BYTES {
        return Err(invalid_input("Total size of the entries in the request is over the limit."));
    }
    Ok(())
}

fn put_raw_events(state: &EventBridgeV2State, request: &Value) -> Result<Value, LawsError> {
    check_event_shapes("PutRawEvents", request)?;
    let event_bus_arn = text(request, "EventBusArn")?.unwrap_or_default();
    check_own_bus(event_bus_arn)?;
    let entries = request["Entries"].as_array().cloned().unwrap_or_default();
    let raw_size: i64 = entries
        .iter()
        .map(|entry| entry["Data"].as_str().map_or(0, |d| d.len()) as i64 + raw_metadata_size(raw_metadata(entry).as_ref()))
        .sum();
    require_total_size(raw_size)?;
    let reads: Vec<RawRead> = entries
        .iter()
        .map(read_raw)
        .collect();
    let mut total_size = 0i64;
    for read in &reads {
        if read.size >= 0 {
            total_size += read.size;
        }
    }
    require_total_size(total_size)?;
    let content_based = content_based_deduplication(request);
    let mut drafts = Vec::with_capacity(entries.len());
    for (entry, read) in entries.iter().zip(reads) {
        if let Some(refusal) = read.refusal {
            drafts.push(Draft::Refused("ValidationError", refusal));
            continue;
        }
        let ids = ids_of(entry, content_based, || raw_content_hash(entry));
        let ingested = now(state);
        let event_id = uuid::Uuid::new_v4().to_string();
        let system = json!({
            "EventGroupId": ids.event_group_id,
            "DeduplicationId": ids.deduplication_id,
            "ContentType": as_text(&entry["SystemMetadata"]["ContentType"]),
            "aws:IngestionTime": ingestion_time_text(ingested),
            "aws:EventId": event_id,
            "aws:SequenceNumber": "",
            "aws:DeliveryType": "LIVE",
        });
        let event = RetainedEvent {
            event_bus_arn: event_bus_arn.to_string(),
            sequence_number: String::new(),
            ingestion_time: ingested,
            data: read.data,
            metadata: raw_metadata(entry)
                .map(|fields| Value::Object(fields.into_iter().map(|(k, v)| (k, Value::String(v))).collect()))
                .unwrap_or_else(|| json!({})),
            system_metadata: system,
            raw_data: read.raw_data,
        };
        drafts.push(Draft::Ready { ids, event });
    }
    publish(state, event_bus_arn, drafts)
}

// ---------------------------------------------------------------------------
// Retention and deduplication
// ---------------------------------------------------------------------------

fn retention_window_start(state: &EventBridgeV2State, bus: &Bus) -> i64 {
    bus.creation_time
        .max(now(state) - bus.retention_period_in_days.unwrap_or(1) * 86_400_000)
}

/// The bus's sequence numbers: AWS starts a new bus at 3000 and moves it by 1000 per publish.
fn following_sequence_block(bus: &Bus) -> i64 {
    (bus._sequence_number + 1000).max(3000)
}

fn following_sequence_number(bus: &Bus) -> String {
    sequence_number_of(following_sequence_block(bus))
}

fn sequence_number_of(counter: i64) -> String {
    format!("1{counter:019}")
}

fn retain(state: &EventBridgeV2State, bus: &Bus, event: &RetainedEvent) {
    state
        .retained
        .insert(format!("{}::{}", bus.arn, event.sequence_number), event.clone());
    expire_retained(state, bus);
}

/// Drops the bus's events ingested before its retention window opened.
fn expire_retained(state: &EventBridgeV2State, bus: &Bus) {
    let cutoff = now(state) - bus.retention_period_in_days.unwrap_or(1).max(1) * 86_400_000;
    let prefix = format!("{}::", bus.arn);
    let stale: Vec<String> = state
        .retained
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix) && entry.value().ingestion_time < cutoff)
        .map(|entry| entry.key().to_string())
        .collect();
    for key in stale {
        state.retained.remove(&key);
    }
}

/// The result recorded for these ids on the bus within the window, if any.
fn dedup_seen(state: &EventBridgeV2State, bus_arn: &str, ids: &EventIds) -> Option<Published> {
    let mut seen = state.dedup.lock().ok()?;
    let oldest = now(state) - DEDUP_WINDOW_MILLIS;
    let entries = seen.get_mut(bus_arn)?;
    // The keys are in the order they were first seen, so the old ones are at the head.
    let stale = entries.iter().take_while(|entry| entry.at <= oldest).count();
    entries.drain(..stale);
    entries
        .iter()
        .find(|entry| entry.ids == *ids)
        .map(|entry| entry.published.clone())
}

fn record_dedup(state: &EventBridgeV2State, bus_arn: &str, entries: Vec<Seen>) {
    if let Ok(mut seen) = state.dedup.lock() {
        seen.entry(bus_arn.to_string()).or_default().extend(entries);
    }
}

// ---------------------------------------------------------------------------
// Request shapes
// ---------------------------------------------------------------------------

/// The input shapes of this module's operations, as AWS's model gives them. A structure's members are
/// listed in the model's order, and a pattern is named so its check can be found.
const SHAPES_JSON: &str = r#"{
  "operations": {
    "CreateEventSource": "CreateEventSourceRequest",
    "DeleteEventSource": "DeleteEventSourceRequest",
    "DescribeEventSource": "DescribeEventSourceRequest",
    "ListEventSources": "ListEventSourcesRequest",
    "PutEvents": "PutEventsRequest",
    "PutRawEvents": "PutRawEventsRequest",
    "RevokeResource": "RevokeResourceRequest",
    "RotateWebhookCredentials": "RotateWebhookCredentialsRequest",
    "UpdateEventSource": "UpdateEventSourceRequest"
  },
  "shapes": {
    "CreateEventSourceRequest": {"type":"structure","required":["Name","EventBusArn","Configuration"],"members":[["Configuration","EventSourceConfiguration"],["ClientToken","ClientToken"],["Name","EventSourceName"],["Description","Description"],["EventBusArn","EventBusArn"],["Tags","TagMap"]]},
    "DeleteEventSourceRequest": {"type":"structure","required":["EventSourceArn"],"members":[["EventSourceArn","EventSourceArn"]]},
    "DescribeEventSourceRequest": {"type":"structure","required":["EventSourceArn"],"members":[["EventSourceArn","EventSourceArn"]]},
    "ListEventSourcesRequest": {"type":"structure","members":[["MaxResults","MaxResults"],["NextToken","NextToken"],["NamePrefix","EventSourceName"],["EventBusArn","EventBusArn"]]},
    "PutEventsRequest": {"type":"structure","required":["EventBusArn","Entries"],"members":[["Entries","PutEventsRequestEntryList"],["DeduplicationConfiguration","DeduplicationConfiguration"],["EventBusArn","EventBusArn"]]},
    "PutRawEventsRequest": {"type":"structure","required":["EventBusArn","Entries"],"members":[["Entries","PutRawEventsRequestEntryList"],["SchemaRegistryConfiguration","SchemaRegistryConfiguration"],["DeduplicationConfiguration","DeduplicationConfiguration"],["EventBusArn","EventBusArn"]]},
    "RevokeResourceRequest": {"type":"structure","required":["Arn"],"members":[["Arn","RevocableResourceArn"]]},
    "RotateWebhookCredentialsRequest": {"type":"structure","required":["EventSourceArn"],"members":[["Credential","WebhookCredential"],["EventSourceArn","WebhookEventSourceArn"],["ClientToken","ClientToken"]]},
    "UpdateEventSourceRequest": {"type":"structure","required":["EventSourceArn"],"members":[["Configuration","EventSourceConfiguration"],["EventSourceArn","EventSourceArn"],["Description","Description"]]},
    "AwsServiceEventsSourceConfiguration": {"type":"structure","required":["AwsService"],"members":[["Pattern","AwsServiceEventsSourceConfigurationPatternString"],["OnFailureConfiguration","OnFailureConfiguration"],["AwsService","AwsServiceSource"]]},
    "AwsServiceEventsSourceConfigurationPatternString": {"type":"string","min":0,"max":3753,"sensitive":true},
    "AwsServiceSource": {"type":"string","min":1,"max":256,"pattern":"AwsServiceSource"},
    "ClientToken": {"type":"string","min":1,"max":64,"pattern":"ClientToken"},
    "ConfluentPublicRegistryConfiguration": {"type":"structure","required":["ConnectionArn"],"members":[["ConnectionArn","ConnectionArn"]]},
    "ConnectionArn": {"type":"string","min":1,"max":1600,"pattern":"ConnectionArn"},
    "ContentType": {"type":"string","min":1,"max":256,"pattern":"ContentType"},
    "DeadLetterQueueArn": {"type":"string","min":1,"max":1600,"pattern":"DeadLetterQueueArn"},
    "DeduplicationConfiguration": {"type":"structure","required":["DeduplicationType"],"members":[["DeduplicationType","DeduplicationType"]]},
    "DeduplicationType": {"type":"string","enum":["CONTENT_BASED"]},
    "Description": {"type":"string","min":0,"max":512,"pattern":"Description"},
    "EventBusArn": {"type":"string","min":1,"max":1011,"pattern":"EventBusArn"},
    "EventData": {"type":"blob","sensitive":true},
    "EventDeduplicationId": {"type":"string","min":1,"max":128,"pattern":"EventDeduplicationId"},
    "EventDetail": {"type":"string","sensitive":true},
    "EventGroupId": {"type":"string","min":1,"max":128},
    "EventMetadataKey": {"type":"string","min":1,"max":128,"pattern":"EventMetadataKey"},
    "EventMetadataMap": {"type":"map","min":0,"max":100,"key":"EventMetadataKey","value":"EventMetadataValue"},
    "EventMetadataValue": {"type":"string","min":1},
    "EventResource": {"type":"string","min":0,"max":2048},
    "EventSourceArn": {"type":"string","min":1,"max":1011,"pattern":"EventSourceArn"},
    "EventSourceConfiguration": {"type":"structure","members":[["AwsServiceEventsConfiguration","AwsServiceEventsSourceConfiguration"],["WebhookEventsConfiguration","WebhookEventsSourceConfiguration"],["PartnerEventsConfiguration","PartnerEventsSourceConfiguration"]]},
    "EventSourceName": {"type":"string","min":1,"max":256,"pattern":"EventSourceName"},
    "KmsKeyIdentifier": {"type":"string","min":0,"max":2048,"pattern":"KmsKeyIdentifier"},
    "LogConfiguration": {"type":"structure","members":[["Level","LogLevel"],["IncludePayload","IncludePayload"]]},
    "LogLevel": {"type":"string","enum":["ERROR","INFO","OFF"]},
    "MaxResults": {"type":"integer","min":1,"max":100},
    "NextToken": {"type":"string","min":1,"max":4096},
    "OnFailureConfiguration": {"type":"structure","members":[["Arn","DeadLetterQueueArn"]]},
    "PartnerEventSourceArn": {"type":"string","min":1,"max":1600,"pattern":"PartnerEventSourceArn"},
    "PartnerEventsSourceConfiguration": {"type":"structure","required":["PartnerEventSourceArn"],"members":[["PartnerBusKmsKeyIdentifier","KmsKeyIdentifier"],["Pattern","PartnerEventsSourceConfigurationPatternString"],["PartnerEventSourceArn","PartnerEventSourceArn"],["OnFailureConfiguration","OnFailureConfiguration"]]},
    "PartnerEventsSourceConfigurationPatternString": {"type":"string","min":0,"max":3753,"sensitive":true},
    "PutEventsRequestEntry": {"type":"structure","required":["Source","DetailType"],"members":[["DetailType","DetailType"],["Resources","PutEventsResourceList"],["Detail","EventDetail"],["Source","Source"],["SystemMetadata","PutEventsSystemMetadata"]]},
    "PutEventsRequestEntryList": {"type":"list","min":1,"max":100,"member":"PutEventsRequestEntry"},
    "PutEventsResourceList": {"type":"list","min":0,"max":100,"member":"EventResource"},
    "PutEventsSystemMetadata": {"type":"structure","members":[["EventGroupId","EventGroupId"],["DeduplicationId","EventDeduplicationId"]]},
    "PutRawEventsRequestEntry": {"type":"structure","required":["Data","SystemMetadata"],"members":[["Metadata","EventMetadataMap"],["Data","EventData"],["SystemMetadata","PutRawEventsSystemMetadata"]]},
    "PutRawEventsRequestEntryList": {"type":"list","min":1,"max":100,"member":"PutRawEventsRequestEntry"},
    "PutRawEventsSystemMetadata": {"type":"structure","required":["ContentType"],"members":[["EventGroupId","EventGroupId"],["DeduplicationId","EventDeduplicationId"],["ContentType","ContentType"]]},
    "RevocableResourceArn": {"type":"string","min":1,"max":1011,"pattern":"RevocableResourceArn"},
    "RoleArn": {"type":"string","min":1,"max":1600,"pattern":"RoleArn"},
    "SchemaRegistryConfiguration": {"type":"structure","required":["RegistryUri"],"members":[["ConfluentPublicRegistryConfiguration","ConfluentPublicRegistryConfiguration"],["RegistryUri","SchemaRegistryUri"]]},
    "SchemaRegistryUri": {"type":"string","min":1,"max":2048,"pattern":"SchemaRegistryUri"},
    "Source": {"type":"string","min":1,"max":256},
    "DetailType": {"type":"string","min":1,"max":128},
    "TagKey": {"type":"string","min":1,"max":128,"pattern":"TagKey"},
    "TagMap": {"type":"map","min":0,"max":200,"key":"TagKey","value":"TagValue"},
    "TagValue": {"type":"string","min":0,"max":256,"pattern":"TagValue"},
    "WebhookAuthConfiguration": {"type":"structure","members":[["StaticTokenAuthConfiguration","WebhookStaticTokenAuthConfiguration"],["HmacAuthConfiguration","WebhookHmacAuthConfiguration"],["BasicHttpAuthConfiguration","WebhookBasicHttpAuthConfiguration"]]},
    "WebhookBasicHttpAuthConfiguration": {"type":"structure","members":[["Password","WebhookSecretValue"],["Username","WebhookUsername"]]},
    "WebhookCredential": {"type":"structure","members":[["StaticTokenSecretValue","WebhookSecretValue"],["BasicHttpPassword","WebhookSecretValue"],["HmacSecretValue","WebhookSecretValue"]]},
    "WebhookDeduplicationConfiguration": {"type":"structure","required":["DeduplicationType"],"members":[["DeduplicationType","WebhookDeduplicationType"]]},
    "WebhookDeduplicationType": {"type":"string","enum":["CONTENT_BASED"]},
    "WebhookDelimiter": {"type":"string","min":1,"max":64,"pattern":"Printable"},
    "WebhookEventSourceArn": {"type":"string","min":1,"max":1011,"pattern":"WebhookEventSourceArn"},
    "WebhookEventsSourceConfiguration": {"type":"structure","required":["AuthConfiguration","RoleArn"],"members":[["DeduplicationConfiguration","WebhookDeduplicationConfiguration"],["KmsKeyIdentifier","KmsKeyIdentifier"],["RoleArn","RoleArn"],["LogConfiguration","LogConfiguration"],["MetadataHttpHeaders","WebhookMetadataHttpHeaderList"],["AuthConfiguration","WebhookAuthConfiguration"]]},
    "WebhookHeaderName": {"type":"string","min":1,"max":512,"pattern":"Token"},
    "WebhookHmacAlgorithm": {"type":"string","enum":["SHA1","SHA256"]},
    "WebhookHmacAuthConfiguration": {"type":"structure","required":["Algorithm","Encoding","SignatureHttpHeader","SignedMessageComposition"],"members":[["SecretEncoding","WebhookSecretEncoding"],["TimestampPrefix","WebhookTimestampPrefix"],["MessageIdHttpHeader","WebhookHeaderName"],["SecretValue","WebhookSecretValue"],["SignaturePrefix","WebhookSignaturePrefix"],["Delimiter","WebhookDelimiter"],["SignedMessageComposition","WebhookSignedMessageComposition"],["TimestampToleranceInSeconds","WebhookTimestampToleranceInSeconds"],["SignatureHttpHeader","WebhookHeaderName"],["Encoding","WebhookHmacEncoding"],["TimestampHttpHeader","WebhookHeaderName"],["Algorithm","WebhookHmacAlgorithm"]]},
    "WebhookHmacEncoding": {"type":"string","enum":["BASE64","HEX"]},
    "WebhookMetadataHttpHeaderList": {"type":"list","min":0,"max":20,"member":"WebhookMetadataHttpHeaderName"},
    "WebhookMetadataHttpHeaderName": {"type":"string","min":1,"max":128,"pattern":"Token"},
    "WebhookSecretEncoding": {"type":"string","enum":["RAW","BASE64"]},
    "WebhookSecretValue": {"type":"string","min":6,"max":512,"sensitive":true},
    "WebhookSignaturePrefix": {"type":"string","min":1,"max":64,"pattern":"Printable"},
    "WebhookSignedMessageComposition": {"type":"string","enum":["TIMESTAMP_DOT_BODY","BODY","MESSAGE_ID_DOT_TIMESTAMP_DOT_BODY"]},
    "WebhookStaticTokenAuthConfiguration": {"type":"structure","required":["TokenHttpHeader"],"members":[["SecretValue","WebhookSecretValue"],["TokenHttpHeader","WebhookHeaderName"]]},
    "WebhookTimestampPrefix": {"type":"string","min":1,"max":64,"pattern":"Printable"},
    "WebhookTimestampToleranceInSeconds": {"type":"integer","min":1,"max":900},
    "WebhookUsername": {"type":"string","min":1,"max":512,"pattern":"WebhookUsername"},
    "Note": {"type":"string"}
  }
}"#;

/// The request-shape checks, answering the first ten violations together as one `InvalidInputException`.
fn check_event_shapes(operation: &str, request: &Value) -> Result<(), LawsError> {
    let model = shape_model();
    let Some(input) = model["operations"].get(operation).and_then(Value::as_str) else {
        return Ok(());
    };
    let mut violations = Vec::new();
    collect_shape(input, request, "", &mut violations)?;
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

fn shape_model() -> &'static Value {
    static MODEL: OnceLock<Value> = OnceLock::new();
    MODEL.get_or_init(|| serde_json::from_str(SHAPES_JSON).expect("the EventBridge V2 request shapes parse"))
}

fn shape_of(name: &str) -> &'static Value {
    let model = shape_model();
    static NULL: Value = Value::Null;
    model["shapes"].get(name).unwrap_or(&NULL)
}

fn collect_shape(
    shape_name: &str,
    value: &Value,
    path: &str,
    out: &mut Vec<String>,
) -> Result<(), LawsError> {
    let shape = shape_of(shape_name);
    let kind = shape["type"].as_str().unwrap_or_default();
    if kind.is_empty() {
        return Ok(());
    }
    let valid = match kind {
        "structure" | "map" => value.is_object(),
        "list" => value.is_array(),
        "string" | "blob" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" | "long" => value
            .as_i64()
            .is_some_and(|n| kind == "long" || (i32::MIN as i64..=i32::MAX as i64).contains(&n)),
        _ => true,
    };
    if !valid {
        return Err(serialization());
    }
    let quoted = |rule: String| {
        // A list of structures and a sensitive shape are named without their value.
        let list_of_structures = kind == "list"
            && shape_of(shape["member"].as_str().unwrap_or_default())["type"] == "structure";
        if shape["sensitive"].as_bool().unwrap_or(false) || list_of_structures {
            format!("Value at '{path}' failed to satisfy constraint: {rule}")
        } else {
            format!("Value '{}' at '{path}' failed to satisfy constraint: {rule}", shown(value))
        }
    };
    let (measure, size) = match kind {
        "string" => ("length", value.as_str().map_or(0, |s| s.chars().count()) as i64),
        "blob" => ("length", value.as_str().map_or(0, |s| s.len()) as i64),
        "integer" | "long" => ("value", value.as_i64().unwrap_or_default()),
        _ => (
            "length",
            value
                .as_array()
                .map(Vec::len)
                .or_else(|| value.as_object().map(Map::len))
                .map(|n| n as i64)
                .unwrap_or_default(),
        ),
    };
    let min = shape["min"].as_i64().filter(|min| size < *min);
    let max = shape["max"].as_i64().filter(|max| size > *max);
    if let Some(min) = min {
        out.push(quoted(format!("Member must have {measure} greater than or equal to {min}")));
    }
    if let Some(max) = max {
        out.push(quoted(format!("Member must have {measure} less than or equal to {max}")));
    }
    if let Some(pattern) = shape["pattern"].as_str().filter(|pattern| !pattern_holds(pattern, value)) {
        out.push(quoted(format!(
            "Member must satisfy regular expression pattern: {}",
            PATTERN_TEXTS.iter().find(|(name, _)| *name == pattern).map(|(_, text)| *text).unwrap_or(pattern)
        )));
    }
    if let Some(choices) = shape["enum"].as_array() {
        let known = choices.iter().any(|choice| choice == value);
        if !known {
            out.push(format!(
                "The value at '{path}' failed to satisfy constraint: Member must satisfy enum value set: [{}]",
                choices
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    match kind {
        "structure" => {
            if let Some(required) = shape["required"].as_array() {
                for member in required.iter().filter_map(Value::as_str) {
                    if value.get(member).is_none_or(|v| v.is_null()) {
                        let member_path = child_path(path, member);
                        let member_sensitive = shape["members"]
                            .as_array()
                            .and_then(|members| members.iter().find(|m| m[0] == member))
                            .and_then(|m| m[1].as_str())
                            .is_some_and(|member_shape| shape_of(member_shape)["sensitive"].as_bool().unwrap_or(false));
                        out.push(if member_sensitive {
                            format!("Value at '{member_path}' failed to satisfy constraint: Member must not be null")
                        } else {
                            format!(
                                "Value null at '{member_path}' failed to satisfy constraint: Member must not be null"
                            )
                        });
                    }
                }
            }
            let members: Vec<(&String, &Value)> = value
                .as_object()
                .map(|fields| fields.iter().collect())
                .unwrap_or_default();
            for (field, field_value) in members {
                let member_shape = shape["members"]
                    .as_array()
                    .and_then(|members| members.iter().find(|m| m[0] == *field))
                    .and_then(|m| m[1].as_str());
                if let (Some(member_shape), false) = (member_shape, field_value.is_null()) {
                    collect_shape(member_shape, field_value, &child_path(path, field), out)?;
                }
                        }
        }
        "list" => {
            for (index, item) in value.as_array().into_iter().flatten().enumerate() {
                collect_shape(shape["member"].as_str().unwrap_or_default(), item, &format!("{}{}", joined(path), index + 1), out)?;
            }
        }
        "map" => {
            let Some(fields) = value.as_object() else {
                return Ok(());
            };
            for (key, item) in fields {
                collect_shape(shape["key"].as_str().unwrap_or_default(), &Value::String(key.clone()), &format!("{}key", joined(path)), out)?;
                collect_shape(shape["value"].as_str().unwrap_or_default(), item, &format!("{}{key}", joined(path)), out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// A value as AWS quotes it in a violation: a string as its own text, anything else as JSON.
fn shown(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// A copy of `value` that keeps only the members `shape_name` declares.
fn modeled(shape_name: &str, value: &Value) -> Value {
    let shape = shape_of(shape_name);
    match shape["type"].as_str().unwrap_or_default() {
        "structure" => {
            let mut copy = Map::new();
            for (field, field_value) in value.as_object().into_iter().flatten() {
                let member_shape = shape["members"]
                    .as_array()
                    .and_then(|members| members.iter().find(|m| m[0] == *field))
                    .and_then(|m| m[1].as_str());
                if let Some(member_shape) = member_shape {
                    if !field_value.is_null() {
                        copy.insert(field.clone(), modeled(member_shape, field_value));
                    } else {
                        copy.insert(field.clone(), Value::Null);
                    }
                }
            }
            Value::Object(copy)
        }
        "list" => Value::Array(
            value
                .as_array()
                .into_iter()
                .flatten()
                .map(|item| modeled(shape["member"].as_str().unwrap_or_default(), item))
                .collect(),
        ),
        _ => value.clone(),
    }
}

fn joined(path: &str) -> String {
    if path.is_empty() { String::new() } else { format!("{path}.") }
}

/// A member's path under `path`: the names joined with a dot, each with its first letter lower-cased.
fn child_path(path: &str, member: &str) -> String {
    format!("{}{}", joined(path), lower_first(member))
}

fn lower_first(text: &str) -> String {
    let mut text = text.to_string();
    if let Some(first) = text.get_mut(0..1) {
        first.make_ascii_lowercase();
    }
    text
}

/// The model's pattern text for each check, as AWS prints it.
const PATTERN_TEXTS: &[(&str, &str)] = &[
    ("AwsServiceSource", r"aws\.[a-z0-9\-]+"),
    ("ClientToken", r"[\u0021-\u007E]+"),
    ("ConnectionArn", r"arn:aws(-[a-z0-9]+)*:events:[a-z0-9-]+:\d{12}:connection/.+"),
    ("ContentType", r"application/.*"),
    ("Description", r"[^\u0000-\u001F\u007F-\u009F\u2028\u2029]*(?![\s\S]).*"),
    ("RevocableResourceArn", r"arn:aws(-[a-z0-9]+)*:events:[a-z][a-z0-9]*(-[a-z0-9]+)*:([0-9]{12}):(subscriber|event-sourcev2\/(aws\.service|aws\.partner|webhook))\/[A-Za-z0-9][\.\-_A-Za-z0-9]{0,255}\/[a-z0-9]{25}"),
    ("EventBusArn", r"arn:aws(-[a-z0-9]+)*:events:[a-z][a-z0-9]*(-[a-z0-9]+)*:([0-9]{12}):event-busv2\/[A-Za-z0-9][\.\-_A-Za-z0-9]{0,255}\/[a-z0-9]{25}"),
    ("WebhookUsername", r"[^:\s]+"),
    ("EventSourceName", r"(?!aws\.)[A-Za-z0-9][\.\-_A-Za-z0-9]*"),
    ("TagKey", r"\S([\s\S]*\S)?(?![\s\S]).*"),
    ("TagValue", r"(\S([\s\S]*\S)?)?(?![\s\S]).*"),
    ("DeadLetterQueueArn", r"arn:aws(-[a-z0-9]+)*:sqs:[a-z][a-z0-9]*(-[a-z0-9]+)*:[0-9]{12}:([A-Za-z0-9_-]{1,80}|[A-Za-z0-9_-]{1,75}\.fifo)(?![\s\S]).*"),
    ("EventDeduplicationId", r"[\s\S]*[^\u0009-\u000D\u001C-\u0020\u1680\u2000-\u2006\u2008-\u200A\u2028\u2029\u205F\u3000][\s\S]*"),
    ("EventMetadataKey", r"[^/]+"),
    ("EventSourceArn", r"arn:aws(-[a-z0-9]+)*:events:[a-z][a-z0-9]*(-[a-z0-9]+)*:([0-9]{12}):event-sourcev2\/(aws\.service|aws\.partner|webhook)\/[A-Za-z0-9][\.\-_A-Za-z0-9]{0,255}\/[a-z0-9]{25}"),
    ("KmsKeyIdentifier", r"[a-zA-Z0-9_\-/:]*"),
    ("PartnerEventSourceArn", r"arn:aws(-[a-z0-9]+)*:events:[a-z][a-z0-9]*(-[a-z0-9]+)*:([0-9]{12})?:event-source\/aws\.partner(\/[\.\-_A-Za-z0-9]+){2,}"),
    ("RoleArn", r"arn:aws(-[a-z0-9]+)*:iam::\d{12}:role\/[\w+=,.@/-]+"),
    ("SchemaRegistryUri", r"(arn:[a-z0-9-]+:glue:[a-z0-9-]+:[0-9]{12}:registry/[-_$#A-Za-z0-9]{1,255}|https://((([A-Za-z0-9]+-)*[A-Za-z0-9]+)\.)*([A-Za-z]([A-Za-z0-9-]*[A-Za-z0-9])?)(:[0-9]{1,5})?)(?![\s\S]).*"),
    ("WebhookEventSourceArn", r"arn:aws(-[a-z0-9]+)*:events:[a-z][a-z0-9]*(-[a-z0-9]+)*:([0-9]{12}):event-sourcev2\/webhook\/[A-Za-z0-9][\.\-_A-Za-z0-9]{0,255}\/[a-z0-9]{25}"),
];

/// Whether a string holds the pattern its shape names.
fn pattern_holds(name: &str, value: &Value) -> bool {
    let text = value.as_str().unwrap_or_default();
    match name {
        "AwsServiceSource" => text
            .strip_prefix("aws.")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')),
        "ClientToken" => !text.is_empty() && text.bytes().all(|b| (0x21..=0x7E).contains(&b)),
        "ConnectionArn" => match parse_arn(text) {
            Some([_, p, "events", r, a, resource]) => {
                is_partition(p) && !r.is_empty() && a.len() == 12 && a.bytes().all(|b| b.is_ascii_digit()) && resource.starts_with("connection/")
            }
            _ => false,
        },
        "ContentType" => text.starts_with("application/") && !text.contains(['\n', '\r']),
        "Description" => has_no_controls(text),
        "EventBusArn" => is_bus_arn(text),
        "EventDeduplicationId" => text.chars().any(|c| !matches!(c, '\u{09}'..='\u{0D}' | '\u{1C}'..='\u{20}' | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{205F}' | '\u{3000}')),
        "EventMetadataKey" => !text.contains('/'),
        "EventSourceArn" | "WebhookEventSourceArn" | "RevocableResourceArn" => is_events_arn(
            text,
            match name {
                "EventSourceArn" => SOURCE_KINDS,
                "WebhookEventSourceArn" => &["event-sourcev2/webhook"],
                _ => &["subscriber", "event-sourcev2/aws.service", "event-sourcev2/aws.partner", "event-sourcev2/webhook"],
            },
        ),
        "EventSourceName" => is_valid_name(text) && !text.starts_with("aws."),
        "KmsKeyIdentifier" => is_kms_key_identifier(text),
        "PartnerEventSourceArn" => match parse_arn(text) {
            Some([_, p, "events", r, a, resource]) => {
                is_partition(p) && is_region(r) && (a.is_empty() || a.len() == 12 && a.bytes().all(|b| b.is_ascii_digit()))
                    && resource.starts_with("event-source/aws.partner/")
                    && resource.matches('/').count() >= 3
            }
            _ => false,
        },
        "RoleArn" => is_role_arn(text),
        "SchemaRegistryUri" => text.starts_with("arn:") && text.contains(":glue:") || text.starts_with("https://"),
        "TagKey" => is_tag_key(text),
        "TagValue" => is_tag_value(text),
        "DeadLetterQueueArn" => is_queue_arn(text),
        "Printable" => !text.is_empty() && text.bytes().all(|b| (0x20..=0x7E).contains(&b)),
        "Token" => !text.is_empty() && text.bytes().all(|b| b"!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".contains(&b)),
        "WebhookUsername" => !text.is_empty() && !text.contains(':') && !text.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r')),
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// A string member that is set; any other member is not.
fn string_member<'a>(value: &'a Value, field: &str) -> Option<&'a str> {
    value.get(field).and_then(Value::as_str)
}

fn as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "null".to_string(),
        Value::Number(number) => number.to_string(),
        Value::Bool(boolean) => boolean.to_string(),
        _ => String::new(),
    }
}

fn plain_tags(node: &Value) -> BTreeMap<String, String> {
    node.as_object()
        .map(|tags| {
            tags.iter()
                .map(|(key, value)| (key.clone(), match value {
                    Value::String(text) => text.clone(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                }))
                .collect()
        })
        .unwrap_or_default()
}

fn optional(value: &Option<Value>) -> Value {
    value.clone().unwrap_or(Value::Null)
}

fn tags_value(tags: &BTreeMap<String, String>) -> Value {
    Value::Object(
        tags.iter()
            .map(|(key, value)| (key.clone(), Value::String(value.clone())))
            .collect(),
    )
}

fn optional_enum(value: &Value, field: &str, choices: &[&str], default: Option<&str>) -> Result<String, LawsError> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(default.unwrap_or("").to_string()),
        Some(Value::String(text)) if choices.contains(&text.as_str()) => Ok(text.clone()),
        Some(Value::String(_)) => Err(invalid_input(&format!(
            "The value at '{}' failed to satisfy constraint: Member must satisfy enum value set: [{}]",
            lower_first(field),
            choices.join(", ")
        ))),
        Some(_) => Err(serialization()),
    }
}

/// An optional structure member as its own value; a member of another JSON type is refused.
fn structure_value(request: &Value, field: &str) -> Result<Option<Value>, LawsError> {
    Ok(optional_structure(request, field)?.map(|fields| Value::Object(fields.clone())))
}

fn is_expression(value: &str) -> bool {
    value.len() >= 4 && value.starts_with("{%") && value.ends_with("%}")
}

fn require_expression(value: &str) -> Result<(), LawsError> {
    require_trimmed_expression(value)
}

/// A value that is meant as an expression but not one AWS accepts. A literal and an absent value pass.
fn require_valid_expression(value: &str, name: &str) -> Result<(), LawsError> {
    let stripped = value.trim();
    if !is_expression(stripped) {
        return Ok(());
    }
    // laws has no JSONata parser (DEBT-025), so an expression's syntax is not checked here.
    if stripped != value {
        return Err(invalid_input(&format!(
            "{name} is not a valid JSONata expression. It must be wrapped in {{% %}} delimiters with no \
             surrounding whitespace and parse as JSONata."
        )));
    }
    Ok(())
}

fn require_trimmed_expression(value: &str) -> Result<(), LawsError> {
    if !is_expression(value.trim()) {
        return Ok(());
    }
    let leading = value.trim_start().len() != value.len();
    let trailing = value.trim_end().len() != value.len();
    let message = match (leading, trailing) {
        (true, true) => "Expression must start with '{%' and end with '%}' with no leading or trailing spaces",
        (true, false) => "Expression must start with '{%' with no leading spaces",
        (false, true) => "Expression must end with '%}' with no trailing spaces",
        (false, false) => return Ok(()),
    };
    Err(invalid_input(message))
}

fn require_invocation_timeout(timeout: Option<&str>) -> Result<(), LawsError> {
    let Some(timeout) = timeout else {
        return Ok(());
    };
    if is_expression(timeout.trim()) {
        return require_expression(timeout);
    }
    match timeout.trim().parse::<i64>() {
        Ok(seconds) if (1..=30).contains(&seconds) => Ok(()),
        _ => Err(invalid_input(
            "InvocationTimeoutSeconds must be a valid integer or a JSONata expression",
        )),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// An instant to the second, as Java's `Instant.toString` writes it.
fn instant_text(millis: i64) -> String {
    chrono::DateTime::from_timestamp_millis(millis)
        .map(|at| at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

fn ingestion_time_text(millis: i64) -> String {
    chrono::DateTime::from_timestamp_millis(millis)
        .map(|at| at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
        .unwrap_or_default()
}

/// One page of `sorted` in its own order, as the request's `MaxResults` and `NextToken` ask.
fn paginate_by<T: Clone>(
    sorted: &[T],
    cursor_of: impl Fn(&T) -> String,
    limit: usize,
    after: Option<&str>,
    namespace: &str,
) -> Result<(Vec<T>, Option<String>), LawsError> {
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
    let mut cursors: Vec<(String, T)> = sorted
        .iter()
        .map(|item| (cursor_of(item), item.clone()))
        .collect();
    cursors.retain(|(cursor, _)| after.as_ref().is_none_or(|after| cursor.as_str() > after.as_str()));
    let end = limit.min(cursors.len());
    let page: Vec<T> = cursors[..end].iter().map(|(_, item)| item.clone()).collect();
    let token = (end < cursors.len() && end > 0).then(|| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!("{prefix}{}", cursors[end - 1].0))
    });
    Ok((page, token))
}


// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;

    fn state_with_clock(millis: i64) -> (EventBridgeV2State, Arc<AtomicI64>) {
        let clock = Arc::new(AtomicI64::new(millis));
        let state = EventBridgeV2State {
            clock: {
                let shared = clock.clone();
                Arc::new(move || shared.load(Ordering::SeqCst))
            },
            ..EventBridgeV2State::default()
        };
        (state, clock)
    }

    /// Sends one CBOR request through the real entry point and decodes the answer.
    fn call(state: &EventBridgeV2State, action: &str, request: &Value) -> (u16, Value, Vec<u8>) {
        let response = handle_request(state, action, &cbor::encode(request));
        let status = response.status().as_u16();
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

    /// The modeled error an answer carries: its code and message.
    fn fault(answer: (u16, Value, Vec<u8>)) -> (u16, String, String) {
        let (status, body, _) = answer;
        let kind = body["__type"].as_str().unwrap_or_default();
        (
            status,
            kind.rsplit('#').next().unwrap_or_default().to_string(),
            body["Message"].as_str().unwrap_or_default().to_string(),
        )
    }

    fn create_bus(state: &EventBridgeV2State, name: &str) -> String {
        ok(state, "CreateEventBus", &json!({ "Name": name }))["EventBusArn"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn invoke() -> Value {
        json!({
            "RoleArn": "arn:aws:iam::000000000000:role/subscriber",
            "TargetArn": "arn:aws:sqs:us-east-1:000000000000:orders",
        })
    }

    fn create_subscriber(state: &EventBridgeV2State, bus: &str, name: &str) -> String {
        ok(
            state,
            "CreateSubscriber",
            &json!({ "Name": name, "EventBusArn": bus, "InvokeConfiguration": invoke() }),
        )["SubscriberArn"]
        .as_str()
        .unwrap()
        .to_string()
    }

    fn webhook_configuration() -> Value {
        json!({
            "WebhookEventsConfiguration": {
                "RoleArn": "arn:aws:iam::000000000000:role/webhook",
                "AuthConfiguration": {
                    "StaticTokenAuthConfiguration": { "TokenHttpHeader": "X-Sig", "SecretValue": "s3cret-value" }
                },
                "MetadataHttpHeaders": ["X-Tenant"]
            }
        })
    }

    fn create_webhook_source(state: &EventBridgeV2State, bus: &str, name: &str) -> Value {
        ok(
            state,
            "CreateEventSource",
            &json!({
                "Name": name,
                "EventBusArn": bus,
                "ClientToken": format!("token-{name}"),
                "Configuration": webhook_configuration()
            }),
        )
    }

    fn entry(source: &str) -> Value {
        json!({ "Source": source, "DetailType": "test", "Detail": "{\"n\":1}" })
    }

    fn retained(state: &EventBridgeV2State, bus_arn: &str) -> Vec<RetainedEvent> {
        let prefix = format!("{bus_arn}::");
        let mut events: Vec<RetainedEvent> = state
            .retained
            .iter()
            .filter(|kept| kept.key().starts_with(&prefix))
            .map(|kept| kept.value().clone())
            .collect();
        events.sort_by(|a, b| a.sequence_number.cmp(&b.sequence_number));
        events
    }

    #[test]
    fn a_revoked_subscriber_refuses_an_update() {
        let (state, _) = state_with_clock(1_700_000_000_000);
        let bus = create_bus(&state, "bus-ac1");
        let subscriber = create_subscriber(&state, &bus, "sub-ac1");

        let described = ok(&state, "DescribeSubscriber", &json!({ "SubscriberArn": subscriber }));
        assert_eq!(described["State"], "RUNNING");
        assert_eq!(described["Type"], "UNORDERED");
        assert_eq!(described["StartingPosition"], "LATEST");
        assert!(described.get("Revoked").is_none());
        assert_eq!(described["InvokeConfiguration"]["TargetArn"], invoke()["TargetArn"]);

        let updated = ok(
            &state,
            "UpdateSubscriber",
            &json!({ "SubscriberArn": subscriber, "Description": "changed" }),
        );
        // The update answers the identity only; a describe carries the new description.
        assert!(updated.get("Description").is_none());
        let described = ok(&state, "DescribeSubscriber", &json!({ "SubscriberArn": subscriber }));
        assert_eq!(described["Description"], "changed");

        let revoked = ok(&state, "RevokeResource", &json!({ "Arn": subscriber }));
        assert_eq!(revoked, json!({ "Arn": subscriber }));
        let described = ok(&state, "DescribeSubscriber", &json!({ "SubscriberArn": subscriber }));
        assert_eq!(described["Revoked"], true);
        assert_eq!(
            fault(call(
                &state,
                "UpdateSubscriber",
                &json!({ "SubscriberArn": subscriber, "Description": "again" })
            )),
            (409, "InvalidStateException".into(), "Subscriber is revoked and cannot be updated".into())
        );
        assert_eq!(
            fault(call(
                &state,
                "TagResource",
                &json!({ "ResourceArn": subscriber, "Tags": { "Team": "x" } })
            )),
            (409, "InvalidStateException".into(), "Resource is revoked and cannot be tagged".into())
        );
    }

    #[test]
    fn a_bus_with_live_children_refuses_its_delete() {
        let (state, _) = state_with_clock(1_700_000_000_000);
        let bus = create_bus(&state, "bus-ac2");
        let subscriber = create_subscriber(&state, &bus, "sub-ac2");
        let source = create_webhook_source(&state, &bus, "hook-ac2");
        let source_arn = source["EventSourceArn"].as_str().unwrap().to_string();

        assert_eq!(
            fault(call(&state, "DeleteEventBus", &json!({ "EventBusArn": bus }))),
            (
                409,
                "ResourceInUseException".into(),
                "The event bus cannot be deleted because it has subscribers and event sources that are not \
                 revoked. Delete or revoke them and retry."
                    .to_string()
            )
        );
        ok(&state, "DescribeEventBus", &json!({ "EventBusArn": bus }));

        // With the subscriber gone the source alone still holds the bus, with the other message.
        ok(&state, "DeleteSubscriber", &json!({ "SubscriberArn": subscriber }));
        let (status, code, message) = fault(call(&state, "DeleteEventBus", &json!({ "EventBusArn": bus })));
        assert_eq!((status, code.as_str()), (409, "ResourceInUseException"));
        assert_eq!(
            message,
            "The event bus cannot be deleted because it has one or more event sources that are not revoked. \
             Delete or revoke them and retry."
        );

        // A revoked source no longer holds the bus.
        ok(&state, "RevokeResource", &json!({ "Arn": source_arn }));
        ok(&state, "DeleteEventBus", &json!({ "EventBusArn": bus }));
        assert_eq!(
            fault(call(&state, "DescribeEventBus", &json!({ "EventBusArn": bus }))).1,
            "ResourceNotFoundException"
        );
    }

    #[test]
    fn subscribers_alone_hold_their_bus() {
        let (state, _) = state_with_clock(1_700_000_000_000);
        let bus = create_bus(&state, "bus-held");
        create_subscriber(&state, &bus, "sub-held");
        assert_eq!(
            fault(call(&state, "DeleteEventBus", &json!({ "EventBusArn": bus }))),
            (
                409,
                "ResourceInUseException".into(),
                "Event bus bus-held still has subscribers; delete them first.".to_string()
            )
        );
    }

    #[test]
    fn a_revoked_subscriber_outlives_its_bus() {
        let (state, _) = state_with_clock(1_700_000_000_000);
        let bus = create_bus(&state, "bus-orphan");
        let subscriber = create_subscriber(&state, &bus, "sub-orphan");
        ok(
            &state,
            "UpdateSubscriber",
            &json!({ "SubscriberArn": subscriber, "Description": "hidden" }),
        );
        ok(&state, "RevokeResource", &json!({ "Arn": subscriber }));
        ok(&state, "DeleteEventBus", &json!({ "EventBusArn": bus }));

        let described = ok(&state, "DescribeSubscriber", &json!({ "SubscriberArn": subscriber }));
        assert_eq!(described["Description"], "*** Not accessible: event bus deleted ***");
        assert!(described.get("InvokeConfiguration").is_none());
        assert_eq!(described["Revoked"], true);

        // A new bus of the same name does not reach the old subscriber, and takes the name again.
        let new_bus = create_bus(&state, "bus-orphan");
        create_subscriber(&state, &new_bus, "sub-orphan");
        let listed = ok(&state, "ListSubscribers", &json!({ "EventBusArn": new_bus }));
        assert_eq!(listed["Subscribers"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn subscriber_targets_and_filters_are_checked() {
        let (state, _) = state_with_clock(1_700_000_000_000);
        let bus = create_bus(&state, "bus-rules");
        let request = |extra: Value| {
            let mut request = json!({ "Name": "sub-rules", "EventBusArn": bus });
            for (key, value) in extra.as_object().unwrap() {
                request[key] = value.clone();
            }
            request
        };
        assert_eq!(
            fault(call(&state, "CreateSubscriber", &request(json!({})))).2,
            "InvokeConfiguration is required."
        );
        let mut foreign = invoke();
        foreign["TargetArn"] = json!("arn:aws:sqs:us-east-1:111111111111:orders");
        assert_eq!(
            fault(call(&state, "CreateSubscriber", &request(json!({ "InvokeConfiguration": foreign })))).2,
            "Target resource account (111111111111) must match the subscriber account (000000000000)"
        );
        assert_eq!(
            fault(call(
                &state,
                "CreateSubscriber",
                &request(json!({
                    "InvokeConfiguration": invoke(),
                    "FilterConfiguration": { "Filters": [
                        { "Scope": "DATA", "Pattern": "{\"source\": [\"a\", {\"wildcard\": \"*\"}]}" }
                    ]}
                }))
            ))
            .2,
            "Filter pattern must not contain wildcard matchers (wildcard, anything-but wildcard)"
        );
        assert_eq!(
            fault(call(
                &state,
                "CreateSubscriber",
                &request(json!({
                    "InvokeConfiguration": invoke(),
                    "FilterConfiguration": { "Filters": [] }
                }))
            ))
            .2,
            "FilterConfiguration.Filters must hold 1 to 50 filters."
        );
        let made = ok(
            &state,
            "CreateSubscriber",
            &request(json!({
                "InvokeConfiguration": invoke(),
                "FilterConfiguration": { "Filters": [ { "Scope": "DATA", "Pattern": "{\"source\": [\"a\"]}" } ] },
                "BatchConfiguration": { "MaxBatchSize": 5, "MaxBatchWindowInSeconds": 1 }
            })),
        );
        assert_eq!(made["State"], "RUNNING");
        assert!(made["CreationTime"].is_number());
        assert_eq!(
            fault(call(
                &state,
                "CreateSubscriber",
                &request(json!({ "InvokeConfiguration": invoke() }))
            ))
            .1,
            "ResourceAlreadyExistsException"
        );
        assert_eq!(
            fault(call(
                &state,
                "UpdateSubscriber",
                &json!({ "SubscriberArn": made["SubscriberArn"], "BatchConfiguration": { "MaxBatchSize": 50 } })
            ))
            .2,
            "BatchConfiguration.MaxBatchSize must be between 1 and 10 for this target"
        );
    }

    #[test]
    fn put_events_answers_each_entry_on_its_own() {
        let (state, _) = state_with_clock(1_700_000_000_000);
        let bus = create_bus(&state, "bus-ac3");
        let answer = ok(
            &state,
            "PutEvents",
            &json!({ "EventBusArn": bus, "Entries": [
                entry("one"),
                { "Source": "two", "DetailType": "test" },
                { "Source": "three", "DetailType": "test", "Detail": "not json" },
                entry("four")
            ]}),
        );
        let entries = answer["Entries"].as_array().unwrap();
        assert_eq!(answer["FailedEntryCount"], 2);
        assert_eq!(entries[0]["SuccessCode"], "PUBLISHED");
        assert_eq!(entries[0]["SequenceNumber"], "10000000000000003000");
        assert!(!entries[0]["EventId"].as_str().unwrap().is_empty());
        assert_eq!(entries[1]["ErrorCode"], "ValidationError");
        assert_eq!(entries[1]["ErrorMessage"], "PutEvents entry requires Detail");
        assert!(entries[1].get("EventId").is_none());
        assert_eq!(entries[2]["ErrorCode"], "MalformedDetail");
        assert_eq!(entries[2]["ErrorMessage"], "Detail is malformed.");
        assert_eq!(entries[3]["SequenceNumber"], "10000000000000003001");

        let again = ok(
            &state,
            "PutEvents",
            &json!({ "EventBusArn": bus, "Entries": [entry("later")] }),
        );
        assert_eq!(again["Entries"][0]["SequenceNumber"], "10000000000000004000");

        let events = retained(&state, &bus);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].data["source"], "one");
        assert_eq!(events[0].data["detail"]["n"], 1);
        assert_eq!(events[0].data["region"], "us-east-1");
        assert_eq!(events[0].data["account"], "000000000000");
        assert_eq!(events[0].system_metadata["ContentType"], "application/eventbridge+json");
        assert_eq!(events[0].data["id"], events[0].system_metadata["aws:EventId"]);

        // A batch where every entry is refused never reaches the bus, known or not.
        let unknown = "arn:aws:events:us-east-1:000000000000:event-busv2/none/aaaaaaaaaaaaaaaaaaaaaaaaa";
        let refused = ok(
            &state,
            "PutEvents",
            &json!({ "EventBusArn": unknown, "Entries": [{ "Source": "x", "DetailType": "t" }] }),
        );
        assert_eq!(refused["FailedEntryCount"], 1);
        assert_eq!(
            fault(call(
                &state,
                "PutEvents",
                &json!({ "EventBusArn": unknown, "Entries": [entry("x")] })
            ))
            .1,
            "ResourceNotFoundException"
        );
    }

    #[test]
    fn a_repeated_deduplication_id_is_published_once_inside_the_window() {
        let (state, clock) = state_with_clock(1_700_000_000_000);
        let bus = create_bus(&state, "bus-ac4");
        let send = |id: &str| {
            let mut item = entry("same");
            item["SystemMetadata"] = json!({ "DeduplicationId": id });
            ok(&state, "PutEvents", &json!({ "EventBusArn": bus, "Entries": [item] }))
        };
        let first = send("dedup-1");
        let again = send("dedup-1");
        assert_eq!(first["Entries"][0]["SuccessCode"], "PUBLISHED");
        assert_eq!(again["Entries"][0]["SuccessCode"], "DEDUPLICATED");
        assert_eq!(again["Entries"][0]["EventId"], first["Entries"][0]["EventId"]);
        assert_eq!(retained(&state, &bus).len(), 1);

        // Counted from the first time, and not extended by the repeat: a key seen at T is forgotten at T + 5 min.
        clock.store(1_700_000_000_000 + 5 * 60_000 - 1, Ordering::SeqCst);
        let inside = send("dedup-1");
        assert_eq!(inside["Entries"][0]["SuccessCode"], "DEDUPLICATED");
        clock.store(1_700_000_000_000 + 5 * 60_000, Ordering::SeqCst);
        let later = send("dedup-1");
        assert_eq!(later["Entries"][0]["SuccessCode"], "PUBLISHED");
        assert_ne!(later["Entries"][0]["EventId"], first["Entries"][0]["EventId"]);
        assert_eq!(retained(&state, &bus).len(), 2);

        // CONTENT_BASED hashes the entry; Time is left out of the hash.
        let content_based = |detail: &str, time: i64| {
            let mut item = entry("same");
            item["Detail"] = json!(detail);
            item["Time"] = json!(time);
            ok(
                &state,
                "PutEvents",
                &json!({ "EventBusArn": bus, "DeduplicationConfiguration": { "DeduplicationType": "CONTENT_BASED" },
                          "Entries": [item] }),
            )
        };
        let content = content_based("{\"k\":2}", 1);
        assert_eq!(content["Entries"][0]["SuccessCode"], "PUBLISHED");
        let repeated = content_based("{\"k\":2}", 2);
        assert_eq!(repeated["Entries"][0]["SuccessCode"], "DEDUPLICATED");
        assert_eq!(retained(&state, &bus).len(), 3);

        assert_eq!(
            fault(call(&state, "PutEvents", &json!({ "EventBusArn": bus, "Entries": [] }))).2,
            "1 validation error detected: Value at 'entries' failed to satisfy constraint: Member must have \
             length greater than or equal to 1"
        );
    }

    /// Must-not-break: PutEvents never reports success for an event it did not store.
    #[test]
    fn every_accepted_entry_is_retained() {
        let bad = json!({ "Source": "bad", "DetailType": "test" });
        for with_deduplication in [false, true] {
            for len in 1..=3 {
                for bad_at in 0..len {
                    let (state, _) = state_with_clock(1_700_000_000_000);
                    let bus = create_bus(&state, &format!("bus-mnb-{with_deduplication}-{len}-{bad_at}"));
                    let mut entries = Vec::new();
                    for index in 0..len {
                        let mut item = if index == bad_at {
                            bad.clone()
                        } else {
                            entry(&format!("entry-{index}"))
                        };
                        if with_deduplication {
                            // One key for the whole batch, so later good entries repeat the first.
                            item["SystemMetadata"] = json!({ "DeduplicationId": "one-key" });
                        }
                        entries.push(item);
                    }
                    let answer = ok(
                        &state,
                        "PutEvents",
                        &json!({ "EventBusArn": bus, "Entries": entries }),
                    );
                    let results = answer["Entries"].as_array().unwrap();
                    assert_eq!(results.len(), len);
                    let events = retained(&state, &bus);
                    let mut stored = 0;
                    let mut failed = 0;
                    for (index, result) in results.iter().enumerate() {
                        match result.get("ErrorCode") {
                            Some(_) => {
                                failed += 1;
                                assert!(result.get("EventId").is_none(), "{result}");
                            }
                            None => {
                                stored += 1;
                                let event_id = result["EventId"].as_str().unwrap();
                                let matches: Vec<&RetainedEvent> = events
                                    .iter()
                                    .filter(|event| {
                                        event.system_metadata["aws:EventId"] == event_id
                                            && event.system_metadata["aws:SequenceNumber"]
                                                == result["SequenceNumber"]
                                    })
                                    .collect();
                                assert_eq!(matches.len(), 1, "entry {index} of {len}: {result}");
                            }
                        }
                    }
                    assert_eq!(answer["FailedEntryCount"], 1, "entry {bad_at} of {len}");
                    assert_eq!(failed, 1);
                    // With one key the batch keeps its first good entry; an all-refused batch keeps nothing.
                    let expected = if failed == len {
                        0
                    } else if with_deduplication {
                        1
                    } else {
                        len - 1
                    };
                    assert_eq!(events.len(), expected);
                    assert_eq!(stored, len - 1);
                }
            }
        }
    }

    #[test]
    fn rotating_webhook_credentials_exposes_only_the_secret_arn() {
        let (state, clock) = state_with_clock(1_700_000_000_000);
        let bus = create_bus(&state, "bus-ac5");
        let created = create_webhook_source(&state, &bus, "hook-ac5");
        let arn = created["EventSourceArn"].as_str().unwrap().to_string();
        let secret_arn = created["EventSourceDetails"]["WebhookDetails"]["SecretArn"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(secret_arn.starts_with("arn:aws:secretsmanager:us-east-1:000000000000:secret:events-webhook!"));
        let webhook_url = created["EventSourceDetails"]["WebhookDetails"]["WebhookUrl"].as_str().unwrap();
        assert!(webhook_url.contains(".c01.events-webhook.us-east-1."), "{webhook_url}");
        // The create stored the credential the request gave, in Secrets Manager only.
        let created_value = find_secret(&state, &secret_arn).expect("the source's secret").secret_string;
        assert_eq!(created_value, "s3cret-value");

        let rotated = ok(
            &state,
            "RotateWebhookCredentials",
            &json!({ "EventSourceArn": arn, "ClientToken": "rotate-1" }),
        );
        assert_eq!(rotated, json!({ "SecretArn": secret_arn }));
        assert!(!created.to_string().contains("s3cret-value"));
        assert!(!rotated.to_string().contains("s3cret-value"));

        let described = ok(&state, "DescribeEventSource", &json!({ "EventSourceArn": arn }));
        let auth = &described["Configuration"][WEBHOOK]["AuthConfiguration"][STATIC_TOKEN];
        assert_eq!(auth["TokenHttpHeader"], "X-Sig");
        assert!(auth.get("SecretValue").is_none());
        assert!(!described.to_string().contains("s3cret-value"));

        // The rotation answered with a generated value in place of the one the create stored.
        let after = find_secret(&state, &secret_arn).expect("the source's secret").secret_string;
        assert_ne!(created_value, after, "a rotation without a credential generates one");

        // The same token with a different request is refused; a new token rotates what it is given.
        assert_eq!(
            fault(call(
                &state,
                "RotateWebhookCredentials",
                &json!({ "EventSourceArn": arn, "ClientToken": "rotate-1",
                          "Credential": { "StaticTokenSecretValue": "newvalue123" } })
            ))
            .1,
            "IdempotentParameterMismatchException"
        );
        let given = ok(
            &state,
            "RotateWebhookCredentials",
            &json!({ "EventSourceArn": arn, "ClientToken": "rotate-2",
                      "Credential": { "StaticTokenSecretValue": "newvalue123" } }),
        );
        assert_eq!(given, json!({ "SecretArn": secret_arn }));
        assert_eq!(find_secret(&state, &secret_arn).unwrap().secret_string, "newvalue123");
        // Nine hours on, the first token is forgotten and rotates again, to a generated value.
        clock.store(1_700_000_000_000 + 9 * 3_600_000, Ordering::SeqCst);
        ok(
            &state,
            "RotateWebhookCredentials",
            &json!({ "EventSourceArn": arn, "ClientToken": "rotate-1" }),
        );
        assert_ne!(find_secret(&state, &secret_arn).unwrap().secret_string, "newvalue123");
    }

    #[test]
    fn event_sources_keep_their_rules() {
        let (state, _) = state_with_clock(1_700_000_000_000);
        let bus = create_bus(&state, "bus-sources");
        let request = json!({ "Name": "hook-rules", "EventBusArn": bus, "ClientToken": "hook-rules",
                              "Configuration": webhook_configuration() });
        let hook = ok(&state, "CreateEventSource", &request);
        assert_eq!(hook["State"], "ACTIVE");
        let retried = ok(&state, "CreateEventSource", &request);
        assert_eq!(retried["EventSourceArn"], hook["EventSourceArn"]);
        let mut changed = request.clone();
        changed["Description"] = json!("changed");
        assert_eq!(
            fault(call(&state, "CreateEventSource", &changed)).1,
            "IdempotentParameterMismatchException"
        );

        let mut missing_token = request.clone();
        missing_token["Name"] = json!("hook-no-token");
        missing_token["ClientToken"] = Value::Null;
        assert_eq!(fault(call(&state, "CreateEventSource", &missing_token)).2, "ClientToken is required");
        let mut two = request.clone();
        two["Name"] = json!("hook-two");
        two["ClientToken"] = json!("hook-two");
        two["Configuration"]["PartnerEventsConfiguration"] =
            json!({ "PartnerEventSourceArn": "arn:aws:events:us-east-1:000000000000:event-source/aws.partner/acme/thing" });
        assert_eq!(
            fault(call(&state, "CreateEventSource", &two)).2,
            "Exactly one Configuration sub-field must be provided"
        );

        // A partner source is refused with the name AWS reports missing.
        let mut partner = request.clone();
        partner["Name"] = json!("hook-partner");
        partner["ClientToken"] = json!("hook-partner");
        partner["Configuration"] = json!({ "PartnerEventsConfiguration": {
            "PartnerEventSourceArn": "arn:aws:events:us-east-1:000000000000:event-source/aws.partner/acme/thing" } });
        assert_eq!(
            fault(call(&state, "CreateEventSource", &partner)).2,
            "The partner event source aws.partner/acme/thing could not be described: Event source aws.partner/acme/thing does not exist."
        );

        let service = ok(
            &state,
            "CreateEventSource",
            &json!({
                "Name": "svc-ok", "EventBusArn": bus, "ClientToken": "svc-ok",
                "Configuration": { "AwsServiceEventsConfiguration": { "AwsService": "aws.ec2" } }
            }),
        );
        assert_eq!(service["State"], "ACTIVE");
        assert!(service.get("EventSourceDetails").is_none());
        assert_eq!(
            fault(call(
                &state,
                "CreateEventSource",
                &json!({
                    "Name": "svc-bad", "EventBusArn": bus, "ClientToken": "svc-bad",
                    "Configuration": { "AwsServiceEventsConfiguration": {
                        "AwsService": "aws.ec2", "Pattern": "{\"source\": [\"aws.ec2\"]}" } }
                })
            ))
            .2,
            "Pattern must not set the key 'source'; the forwarding rule sets it from the requested AwsService \
             and the source account and region"
        );
        assert_eq!(
            fault(call(
                &state,
                "CreateEventSource",
                &json!({
                    "Name": "svc-failed", "EventBusArn": bus, "ClientToken": "svc-failed",
                    "Configuration": { "AwsServiceEventsConfiguration": { "AwsService": "aws.ec2", "Pattern": "{}" } }
                })
            ))
            .2,
            "EventSource forwarding could not be provisioned: InvalidEventPatternException"
        );
        let listed = ok(&state, "ListEventSources", &json!({ "EventBusArn": bus }));
        let sources = listed["EventSources"].as_array().unwrap();
        assert_eq!(sources.len(), 3);
        assert_eq!(sources.iter().filter(|s| s["Type"] == "AWS_SERVICE_EVENTS").count(), 2);
        assert_eq!(sources.iter().filter(|s| s["State"] == "CREATE_FAILED").count(), 1);

        // An update cannot change a credential, and the tags of a source are its own.
        let arn = hook["EventSourceArn"].as_str().unwrap();
        assert_eq!(
            fault(call(
                &state,
                "UpdateEventSource",
                &json!({ "EventSourceArn": arn, "Configuration": webhook_configuration() })
            ))
            .2,
            "UpdateEventSource does not accept SecretValue, Username or Password; webhook credentials change \
             only through RotateWebhookCredentials"
        );
        ok(&state, "TagResource", &json!({ "ResourceArn": arn, "Tags": { "Team": "sources" } }));
        assert_eq!(
            ok(&state, "ListTagsForResource", &json!({ "ResourceArn": arn })),
            json!({ "Tags": { "Team": "sources" } })
        );
        let subscriber = create_subscriber(&state, &bus, "sub-sources");
        ok(
            &state,
            "TagResource",
            &json!({ "ResourceArn": subscriber, "Tags": { "Team": "subscribers" } }),
        );
        assert_eq!(
            ok(&state, "ListTagsForResource", &json!({ "ResourceArn": subscriber })),
            json!({ "Tags": { "Team": "subscribers" } })
        );
        assert_eq!(
            ok(&state, "ListTagsForResource", &json!({ "ResourceArn": bus })),
            json!({ "Tags": {} })
        );
        ok(&state, "UntagResource", &json!({ "ResourceArn": subscriber, "TagKeys": ["Team"] }));
        assert_eq!(
            ok(&state, "ListTagsForResource", &json!({ "ResourceArn": subscriber })),
            json!({ "Tags": {} })
        );
        let missing = format!("{}aaaaa", &arn[..arn.len() - 5]);
        assert_eq!(
            fault(call(&state, "ListTagsForResource", &json!({ "ResourceArn": missing }))).2,
            format!("EventSource not found: {missing}")
        );
        let missing_subscriber = format!("{}aaaaa", &subscriber[..subscriber.len() - 5]);
        assert_eq!(
            fault(call(&state, "ListTagsForResource", &json!({ "ResourceArn": missing_subscriber }))).2,
            format!("Subscriber not found: {missing_subscriber}")
        );

        ok(&state, "RevokeResource", &json!({ "Arn": arn }));
        assert_eq!(
            fault(call(
                &state,
                "RotateWebhookCredentials",
                &json!({ "EventSourceArn": arn, "ClientToken": "late" })
            ))
            .2,
            "EventSource is revoked and its credentials cannot be rotated"
        );
        ok(&state, "DeleteEventSource", &json!({ "EventSourceArn": service["EventSourceArn"] }));
        assert_eq!(
            fault(call(
                &state,
                "DescribeEventSource",
                &json!({ "EventSourceArn": service["EventSourceArn"] })
            ))
            .1,
            "ResourceNotFoundException"
        );
    }

    #[test]
    fn put_raw_events_reads_json_and_bytes() {
        let (state, _) = state_with_clock(1_700_000_000_000);
        let bus = create_bus(&state, "bus-raw");
        let answer = ok(
            &state,
            "PutRawEvents",
            &json!({ "EventBusArn": bus, "Entries": [
                { "Data": "{\"k\":1}", "Metadata": { "Tenant": "acme" },
                  "SystemMetadata": { "ContentType": "application/json", "DeduplicationId": "raw-1" } },
                { "Data": "plain text", "SystemMetadata": { "ContentType": "application/octet-stream" } },
                { "Data": "{\"k\":1}", "SystemMetadata": { "ContentType": "application/avro" } },
                { "Data": "{not json", "SystemMetadata": { "ContentType": "application/json" } }
            ]}),
        );
        let entries = answer["Entries"].as_array().unwrap();
        assert_eq!(answer["FailedEntryCount"], 2);
        assert_eq!(entries[0]["SuccessCode"], "PUBLISHED");
        assert_eq!(entries[1]["SuccessCode"], "PUBLISHED");
        assert_eq!(entries[2]["ErrorCode"], "ValidationError");
        assert_eq!(
            entries[3]["ErrorMessage"],
            "Data is not valid JSON but contentType is application/json"
        );
        // A content type outside `application/.*` is a shape violation, refused before any entry is read.
        assert_eq!(
            fault(call(
                &state,
                "PutRawEvents",
                &json!({ "EventBusArn": bus, "Entries": [
                    { "Data": "{}", "SystemMetadata": { "ContentType": "text/plain" } }] })
            ))
            .2,
            "1 validation error detected: Value 'text/plain' at 'entries.1.systemMetadata.contentType' failed to \
             satisfy constraint: Member must satisfy regular expression pattern: application/.*"
        );
        let events = retained(&state, &bus);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].data["k"], 1);
        assert_eq!(events[0].metadata["Tenant"], "acme");
        assert_eq!(events[1].system_metadata["ContentType"], "application/octet-stream");
        assert_eq!(events[1].raw_data.as_deref(), Some("cGxhaW4gdGV4dA=="));
    }

    #[test]
    fn unknown_operations_are_still_unsupported() {
        let (state, _) = state_with_clock(1_700_000_000_000);
        let (status, body, _) = call(&state, "ReplayEvents", &json!({}));
        assert_eq!(status, 400);
        assert_eq!(body["__type"], "UnsupportedOperation");
        assert_eq!(body["message"], "Operation ReplayEvents is not supported.");
    }
}
