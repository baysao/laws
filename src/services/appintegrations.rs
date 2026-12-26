//! AWS AppIntegrations: event integrations and data integrations.
//!
//! Both are control-plane records only. Nothing reads a `SourceURI`, nothing
//! schedules a sync, and no EventBridge rule is created for a bus.

use std::sync::{Arc, OnceLock};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::{json, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::rest_json;
use crate::protocol::tags::{self, Tags};

const EVENT_TYPE: &str = "event-integration";
const DATA_TYPE: &str = "data-integration";

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct EventIntegration {
    pub name: String,
    pub description: Option<String>,
    pub arn: String,
    pub event_bridge_bus: String,
    pub event_filter_source: String,
    pub tags: Tags,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct DataIntegration {
    pub id: String,
    pub arn: String,
    pub name: String,
    pub description: Option<String>,
    pub kms_key: String,
    pub source_uri: Option<String>,
    pub schedule_configuration: Value,
    pub file_configuration: Value,
    pub object_configuration: Value,
    pub tags: Tags,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct AppIntegrationsState {
    pub event_integrations: PersistedDashMap<EventIntegration>,
    pub data_integrations: PersistedDashMap<DataIntegration>,
}

impl AppIntegrationsState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            event_integrations: PersistedDashMap::new("appintegrations_event_integrations", db),
            data_integrations: PersistedDashMap::new("appintegrations_data_integrations", db),
        }
    }
}

type App = State<Arc<AppIntegrationsState>>;
type Reply = Result<Value, LawsError>;

// The root `/tags/{arn}` routes belong to backup (GET/POST) and oam (PUT/DELETE).
static SHARED: OnceLock<Arc<AppIntegrationsState>> = OnceLock::new();

pub fn publish(state: &Arc<AppIntegrationsState>) {
    let _ = SHARED.set(state.clone());
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<AppIntegrationsState>) -> axum::Router {
    axum::Router::new()
        .route(
            "/eventIntegrations",
            post(create_event_integration).get(list_event_integrations),
        )
        .route(
            "/eventIntegrations/{name}",
            get(get_event_integration)
                .patch(update_event_integration)
                .delete(delete_event_integration),
        )
        .route(
            "/eventIntegrations/{name}/associations",
            get(list_associations),
        )
        .route(
            "/dataIntegrations",
            post(create_data_integration).get(list_data_integrations),
        )
        .route(
            "/dataIntegrations/{identifier}",
            get(get_data_integration)
                .patch(update_data_integration)
                .delete(delete_data_integration),
        )
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn reply(result: Reply) -> Response {
    match result {
        Ok(body) => rest_json::ok(body),
        Err(e) => rest_json::error_response(&e),
    }
}

fn invalid(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "InvalidRequestException",
        status: 400,
        message: message.into(),
    }
}

fn duplicate(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "DuplicateResourceException",
        status: 409,
        message: message.into(),
    }
}

fn missing(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status: 404,
        message: message.into(),
    }
}

fn parse(body: &[u8]) -> Result<Value, LawsError> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(json!({}));
    }
    serde_json::from_slice(body)
        .map_err(|e| invalid(format!("Unable to parse request body: {e}")))
}

/// Reads an optional string member. Absent and `null` both mean "not sent".
fn text(body: &Value, field: &str) -> Option<String> {
    match &body[field] {
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

fn require(body: &Value, field: &str) -> Result<String, LawsError> {
    text(body, field)
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| invalid(format!("{field} is required")))
}

fn key(identifier: &str) -> String {
    format!("{}::{identifier}", region())
}

fn arn(resource_type: &str, id: &str) -> String {
    format!(
        "arn:aws:app-integrations:{}:{}:{resource_type}/{id}",
        region(),
        account_id()
    )
}

/// Accepts the bare identifier or the resource's own ARN, and rejects an ARN of
/// another AppIntegrations resource type instead of resolving it in this store.
fn resolve_identifier(identifier: &str, expected: &str) -> Result<String, LawsError> {
    if identifier.trim().is_empty() {
        return Err(invalid("Identifier is required"));
    }
    if !identifier.starts_with("arn:") {
        return Ok(identifier.to_string());
    }
    let resource = identifier
        .splitn(6, ':')
        .nth(5)
        .ok_or_else(|| invalid(format!("Invalid ARN: {identifier}")))?;
    match resource.split_once('/') {
        Some((kind, rest)) if key_matches(kind, rest, expected) => Ok(rest.to_string()),
        _ => Err(invalid(format!("Invalid ARN: {identifier}"))),
    }
}

fn key_matches(kind: &str, rest: &str, expected: &str) -> bool {
    kind == expected && !rest.is_empty()
}

fn event_key(identifier: &str) -> Result<String, LawsError> {
    Ok(key(&resolve_identifier(identifier, EVENT_TYPE)?))
}

fn data_key(identifier: &str) -> Result<String, LawsError> {
    Ok(key(&resolve_identifier(identifier, DATA_TYPE)?))
}

// ---------------------------------------------------------------------------
// Core: event integrations
// ---------------------------------------------------------------------------

fn create_event(state: &AppIntegrationsState, body: &Value) -> Reply {
    let name = require(body, "Name")?;
    let bus = require(body, "EventBridgeBus")?;
    let source = text(&body["EventFilter"], "Source")
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| invalid("EventFilter.Source is required"))?;

    let key = key(&name);
    if state.event_integrations.contains_key(&key) {
        return Err(duplicate(format!(
            "An event integration named {name} already exists."
        )));
    }

    let integration = EventIntegration {
        arn: arn(EVENT_TYPE, &name),
        name,
        description: text(body, "Description"),
        event_bridge_bus: bus,
        event_filter_source: source,
        tags: tags::from_map(&body["Tags"]),
    };
    let out = json!({ "EventIntegrationArn": integration.arn });
    state.event_integrations.insert(key, integration);
    Ok(out)
}

fn event_node(integration: &EventIntegration) -> Value {
    let mut node = json!({
        "Name": integration.name,
        "EventIntegrationArn": integration.arn,
        "EventBridgeBus": integration.event_bridge_bus,
        "EventFilter": { "Source": integration.event_filter_source },
        "Tags": integration.tags,
    });
    if let Some(description) = &integration.description {
        node["Description"] = json!(description);
    }
    node
}

fn stored_event(state: &AppIntegrationsState, identifier: &str) -> Result<EventIntegration, LawsError> {
    let key = event_key(identifier)?;
    state
        .event_integrations
        .get(&key)
        .map(|e| e.value().clone())
        .ok_or_else(|| missing(format!("Event integration {identifier} does not exist.")))
}

fn get_event(state: &AppIntegrationsState, identifier: &str) -> Reply {
    stored_event(state, identifier).map(|e| event_node(&e))
}

fn list_events(state: &AppIntegrationsState) -> Reply {
    let prefix = key("");
    let list: Vec<Value> = state
        .event_integrations
        .iter()
        .filter(|e| e.key().starts_with(&prefix))
        .map(|e| event_node(e.value()))
        .collect();
    Ok(json!({ "EventIntegrations": list }))
}

/// Only `Description` is updatable. A member the caller did not send keeps its
/// stored value, so a description change never clears the bus or the filter.
fn update_event(state: &AppIntegrationsState, identifier: &str, body: &Value) -> Reply {
    let mut integration = stored_event(state, identifier)?;
    if let Some(description) = text(body, "Description") {
        integration.description = Some(description);
    }
    state
        .event_integrations
        .insert(key(&integration.name), integration);
    Ok(json!({}))
}

fn delete_event(state: &AppIntegrationsState, identifier: &str) -> Reply {
    let integration = stored_event(state, identifier)?;
    state.event_integrations.remove(&key(&integration.name));
    Ok(json!({}))
}

fn associations(state: &AppIntegrationsState, identifier: &str) -> Reply {
    stored_event(state, identifier)?;
    Ok(json!({ "EventIntegrationAssociations": [] }))
}

// ---------------------------------------------------------------------------
// Core: data integrations
// ---------------------------------------------------------------------------

fn create_data(state: &AppIntegrationsState, body: &Value) -> Reply {
    let name = require(body, "Name")?;
    let kms_key = require(body, "KmsKey")?;
    let prefix = key("");
    let taken = state
        .data_integrations
        .iter()
        .any(|e| e.key().starts_with(&prefix) && e.value().name == name);
    if taken {
        return Err(duplicate(format!(
            "A data integration named {name} already exists."
        )));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let integration = DataIntegration {
        arn: arn(DATA_TYPE, &id),
        id: id.clone(),
        name,
        description: text(body, "Description"),
        kms_key,
        source_uri: text(body, "SourceURI"),
        schedule_configuration: body["ScheduleConfig"].clone(),
        file_configuration: body["FileConfiguration"].clone(),
        object_configuration: body["ObjectConfiguration"].clone(),
        tags: tags::from_map(&body["Tags"]),
    };
    let mut out = data_node(&integration);
    if let Some(token) = text(body, "ClientToken") {
        out["ClientToken"] = json!(token);
    }
    state.data_integrations.insert(key(&id), integration);
    Ok(out)
}

fn present(node: &mut Value, field: &str, value: &Value) {
    if !value.is_null() {
        node[field] = value.clone();
    }
}

fn data_node(integration: &DataIntegration) -> Value {
    let mut node = json!({
        "Arn": integration.arn,
        "Id": integration.id,
        "Name": integration.name,
        "KmsKey": integration.kms_key,
        "Tags": integration.tags,
    });
    for (field, value) in [
        ("Description", integration.description.clone().map(Value::from)),
        ("SourceURI", integration.source_uri.clone().map(Value::from)),
        ("ScheduleConfiguration", Some(integration.schedule_configuration.clone())),
        ("FileConfiguration", Some(integration.file_configuration.clone())),
        ("ObjectConfiguration", Some(integration.object_configuration.clone())),
    ]
    .into_iter()
    {
        if let Some(value) = value {
            present(&mut node, field, &value);
        }
    }
    node
}

fn stored_data(
    state: &AppIntegrationsState,
    identifier: &str,
) -> Result<DataIntegration, LawsError> {
    let key = data_key(identifier)?;
    state
        .data_integrations
        .get(&key)
        .map(|d| d.value().clone())
        .ok_or_else(|| missing(format!("Data integration {identifier} does not exist.")))
}

fn get_data(state: &AppIntegrationsState, identifier: &str) -> Reply {
    stored_data(state, identifier).map(|d| data_node(&d))
}

fn list_data(state: &AppIntegrationsState) -> Reply {
    let prefix = key("");
    let list: Vec<Value> = state
        .data_integrations
        .iter()
        .filter(|d| d.key().starts_with(&prefix))
        .map(|d| {
            let d = d.value();
            let mut summary = json!({ "Arn": d.arn, "Name": d.name });
            if let Some(uri) = &d.source_uri {
                summary["SourceURI"] = json!(uri);
            }
            summary
        })
        .collect();
    Ok(json!({ "DataIntegrations": list }))
}

fn update_data(state: &AppIntegrationsState, identifier: &str, body: &Value) -> Reply {
    let mut integration = stored_data(state, identifier)?;
    if let Some(name) = text(body, "Name") {
        integration.name = name;
    }
    if let Some(description) = text(body, "Description") {
        integration.description = Some(description);
    }
    state
        .data_integrations
        .insert(key(&integration.id), integration);
    Ok(json!({}))
}

fn delete_data(state: &AppIntegrationsState, identifier: &str) -> Reply {
    let integration = stored_data(state, identifier)?;
    state.data_integrations.remove(&key(&integration.id));
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Tags, by the integration's stored ARN
// ---------------------------------------------------------------------------

/// Changes the tags of the integration `arn` names, and returns them.
fn edit_tags(
    state: &AppIntegrationsState,
    arn: &str,
    edit: impl FnOnce(&mut Tags),
) -> Result<Tags, LawsError> {
    let event = state
        .event_integrations
        .iter()
        .find(|e| e.value().arn == arn)
        .map(|e| e.value().clone());
    if let Some(mut event) = event {
        edit(&mut event.tags);
        let tags = event.tags.clone();
        state.event_integrations.insert(key(&event.name), event);
        return Ok(tags);
    }
    let data = state
        .data_integrations
        .iter()
        .find(|d| d.value().arn == arn)
        .map(|d| d.value().clone());
    let mut data = data.ok_or_else(|| missing(format!("Resource {arn} does not exist.")))?;
    edit(&mut data.tags);
    let tags = data.tags.clone();
    state.data_integrations.insert(key(&data.id), data);
    Ok(tags)
}

/// The published state, when `arn` is an AppIntegrations ARN.
fn shared_for(arn: &str) -> Option<&'static Arc<AppIntegrationsState>> {
    (arn.split(':').nth(2) == Some("app-integrations"))
        .then(|| SHARED.get())
        .flatten()
}

/// Entry point for the root `GET /tags/{arn}` handler in `backup`.
pub fn list_tags_for(arn: &str) -> Option<Response> {
    let state = shared_for(arn)?;
    Some(reply(
        edit_tags(state, arn, |_| ()).map(|tags| json!({ "tags": tags })),
    ))
}

/// Entry point for the root `POST /tags/{arn}` handler in `backup`.
pub fn tag_for_arn(arn: &str, body: &[u8]) -> Option<Response> {
    let state = shared_for(arn)?;
    Some(reply(parse(body).and_then(|body| {
        edit_tags(state, arn, |tags| tags.extend(tags::from_map(&body["tags"])))?;
        Ok(json!({}))
    })))
}

/// Entry point for the root `DELETE /tags/{arn}` handler in `oam`.
pub fn untag_for_arn(arn: &str, keys: &[String]) -> Option<Response> {
    let state = shared_for(arn)?;
    Some(reply(
        edit_tags(state, arn, |tags| tags.retain(|key, _| !keys.contains(key)))
            .map(|_| json!({})),
    ))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn create_event_integration(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| create_event(&state, &body)))
}

async fn get_event_integration(State(state): App, Path(identifier): Path<String>) -> Response {
    reply(get_event(&state, &identifier))
}

async fn update_event_integration(
    State(state): App,
    Path(identifier): Path<String>,
    body: Bytes,
) -> Response {
    reply(parse(&body).and_then(|body| update_event(&state, &identifier, &body)))
}

async fn delete_event_integration(State(state): App, Path(identifier): Path<String>) -> Response {
    reply(delete_event(&state, &identifier))
}

async fn list_event_integrations(State(state): App) -> Response {
    reply(list_events(&state))
}

async fn list_associations(State(state): App, Path(identifier): Path<String>) -> Response {
    reply(associations(&state, &identifier))
}

async fn create_data_integration(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| create_data(&state, &body)))
}

async fn get_data_integration(State(state): App, Path(identifier): Path<String>) -> Response {
    reply(get_data(&state, &identifier))
}

async fn update_data_integration(
    State(state): App,
    Path(identifier): Path<String>,
    body: Bytes,
) -> Response {
    reply(parse(&body).and_then(|body| update_data(&state, &identifier, &body)))
}

async fn delete_data_integration(State(state): App, Path(identifier): Path<String>) -> Response {
    reply(delete_data(&state, &identifier))
}

async fn list_data_integrations(State(state): App) -> Response {
    reply(list_data(&state))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> AppIntegrationsState {
        AppIntegrationsState::default()
    }

    fn code(err: &LawsError) -> &str {
        err.error_code()
    }

    fn event(state: &AppIntegrationsState, body: Value) -> Value {
        create_event(state, &body).unwrap()
    }

    fn sample_event() -> Value {
        json!({
            "Name": "connect-events",
            "Description": "d",
            "EventBridgeBus": "default",
            "EventFilter": { "Source": "aws.connect" },
            "Tags": { "env": "test" },
        })
    }

    fn sample_data() -> Value {
        json!({
            "Name": "sync",
            "KmsKey": "arn:aws:kms:us-east-1:000000000000:key/1",
            "SourceURI": "s3://bucket/prefix",
            "ScheduleConfig": { "FirstExecutionFrom": "2026-01-01T00:00:00Z", "Object": "*" },
            "FileConfiguration": { "Folders": ["/a"] },
            "ObjectConfiguration": {},
            "Tags": { "env": "test" },
        })
    }

    // AC-1
    #[test]
    fn an_event_integration_round_trips() {
        let state = state();
        let created = event(&state, sample_event());
        assert_eq!(
            created["EventIntegrationArn"],
            "arn:aws:app-integrations:us-east-1:000000000000:event-integration/connect-events"
        );

        let got = get_event(&state, "connect-events").unwrap();
        assert_eq!(got["Name"], "connect-events");
        assert_eq!(got["Description"], "d");
        assert_eq!(got["EventBridgeBus"], "default");
        assert_eq!(got["EventFilter"]["Source"], "aws.connect");
        assert_eq!(got["Tags"], json!({ "env": "test" }));

        let list = list_events(&state).unwrap();
        let items = list["EventIntegrations"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0], got);
    }

    // AC-2
    #[test]
    fn create_rejects_missing_members_and_duplicates() {
        let state = state();

        let mut missing_name = sample_event();
        missing_name.as_object_mut().unwrap().remove("Name");
        assert_eq!(code(&create_event(&state, &missing_name).unwrap_err()), "InvalidRequestException");

        let mut missing_bus = sample_event();
        missing_bus.as_object_mut().unwrap().remove("EventBridgeBus");
        assert_eq!(code(&create_event(&state, &missing_bus).unwrap_err()), "InvalidRequestException");

        let mut missing_source = sample_event();
        missing_source["EventFilter"] = json!({});
        assert_eq!(code(&create_event(&state, &missing_source).unwrap_err()), "InvalidRequestException");

        event(&state, sample_event());
        let err = create_event(&state, &sample_event()).unwrap_err();
        assert_eq!(code(&err), "DuplicateResourceException");
        assert_eq!(crate::protocol::status_for_error(&err).as_u16(), 409);
    }

    // AC-3
    #[test]
    fn event_update_touches_only_the_description_and_delete_removes_it() {
        let state = state();
        event(&state, sample_event());

        let out = update_event(&state, "connect-events", &json!({ "Description": "second" })).unwrap();
        assert_eq!(out, json!({}));

        let got = get_event(&state, "connect-events").unwrap();
        assert_eq!(got["Description"], "second");
        assert_eq!(got["EventFilter"]["Source"], "aws.connect");
        assert_eq!(got["EventBridgeBus"], "default");

        assert_eq!(delete_event(&state, "connect-events").unwrap(), json!({}));
        assert_eq!(code(&get_event(&state, "connect-events").unwrap_err()), "ResourceNotFoundException");
    }

    // AC-4
    #[test]
    fn associations_are_empty_for_a_real_integration_and_404_for_a_missing_one() {
        let state = state();
        event(&state, sample_event());

        let out = associations(&state, "connect-events").unwrap();
        assert_eq!(out, json!({ "EventIntegrationAssociations": [] }));

        let err = associations(&state, "nope").unwrap_err();
        assert_eq!(code(&err), "ResourceNotFoundException");
        assert_eq!(crate::protocol::status_for_error(&err).as_u16(), 404);
    }

    // AC-5
    #[test]
    fn a_data_integration_round_trips_with_its_nested_configuration() {
        let state = state();
        let created = create_data(&state, &sample_data()).unwrap();
        let id = created["Id"].as_str().unwrap().to_string();
        assert_eq!(
            created["Arn"],
            format!("arn:aws:app-integrations:us-east-1:000000000000:data-integration/{id}")
        );
        assert_eq!(created["KmsKey"], "arn:aws:kms:us-east-1:000000000000:key/1");
        assert_eq!(created["SourceURI"], "s3://bucket/prefix");

        let got = get_data(&state, &id).unwrap();
        assert_eq!(
            got["ScheduleConfiguration"],
            json!({ "FirstExecutionFrom": "2026-01-01T00:00:00Z", "Object": "*" })
        );
        assert_eq!(got["FileConfiguration"], json!({ "Folders": ["/a"] }));
        assert_eq!(got["ObjectConfiguration"], json!({}));
        assert_eq!(got["Tags"], json!({ "env": "test" }));

        let list = list_data(&state).unwrap();
        let items = list["DataIntegrations"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0],
            json!({
                "Arn": created["Arn"],
                "Name": "sync",
                "SourceURI": "s3://bucket/prefix",
            })
        );

        let mut no_key = sample_data();
        no_key.as_object_mut().unwrap().remove("KmsKey");
        assert_eq!(code(&create_data(&state, &no_key).unwrap_err()), "InvalidRequestException");

        let mut other_name = sample_data();
        other_name["Name"] = json!("sync");
        let err = create_data(&state, &other_name).unwrap_err();
        assert_eq!(code(&err), "DuplicateResourceException");
        assert_eq!(crate::protocol::status_for_error(&err).as_u16(), 409);
    }

    // AC-6
    #[test]
    fn identifiers_accept_a_bare_id_or_the_own_arn_and_reject_a_foreign_one() {
        let state = state();
        let data = create_data(&state, &sample_data()).unwrap();
        let id = data["Id"].as_str().unwrap().to_string();
        let own_arn = data["Arn"].as_str().unwrap().to_string();
        let event_arn = event(&state, sample_event())["EventIntegrationArn"]
            .as_str()
            .unwrap()
            .to_string();

        assert_eq!(get_data(&state, &id).unwrap(), get_data(&state, &own_arn).unwrap());
        assert_eq!(code(&get_data(&state, &event_arn).unwrap_err()), "InvalidRequestException");
        assert_eq!(code(&get_data(&state, "does-not-exist").unwrap_err()), "ResourceNotFoundException");
    }

    // AC-7
    #[test]
    fn data_update_is_partial_and_delete_removes_it() {
        let state = state();
        let data = create_data(&state, &sample_data()).unwrap();
        let id = data["Id"].as_str().unwrap().to_string();

        let out = update_data(&state, &id, &json!({ "Description": "updated" })).unwrap();
        assert_eq!(out, json!({}));

        let got = get_data(&state, &id).unwrap();
        assert_eq!(got["Description"], "updated");
        assert_eq!(got["Name"], "sync");
        assert_eq!(got["KmsKey"], "arn:aws:kms:us-east-1:000000000000:key/1");
        assert_eq!(got["SourceURI"], "s3://bucket/prefix");

        assert_eq!(delete_data(&state, &id).unwrap(), json!({}));
        assert_eq!(code(&get_data(&state, &id).unwrap_err()), "ResourceNotFoundException");
        assert!(list_data(&state).unwrap()["DataIntegrations"].as_array().unwrap().is_empty());
    }
}
