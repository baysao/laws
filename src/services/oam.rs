//! CloudWatch Observability Access Manager: sinks and links that share
//! CloudWatch, X-Ray and Application Signals data across accounts.
//!
//! Control plane only: nothing is shared and no sink policy is enforced, but
//! a policy is validated and stored, and a sink with links cannot be deleted.

use std::sync::{Arc, OnceLock};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::routing::{post, put};
use serde_json::{json, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::pagination::PageRequest;
use crate::persistence::PersistedDashMap;
use crate::protocol::rest_json;
use crate::protocol::tags::{self, Tags};

const RESOURCE_TYPES: [&str; 7] = [
    "AWS::CloudWatch::Metric",
    "AWS::Logs::LogGroup",
    "AWS::XRay::Trace",
    "AWS::ApplicationInsights::Application",
    "AWS::InternetMonitor::Monitor",
    "AWS::ApplicationSignals::Service",
    "AWS::ApplicationSignals::ServiceLevelObjective",
];

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Sink {
    pub arn: String,
    pub id: String,
    pub name: String,
    pub region: String,
    pub owner_account_id: String,
    pub policy: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Link {
    pub arn: String,
    pub id: String,
    pub label: String,
    pub label_template: String,
    pub sink_arn: String,
    pub region: String,
    pub source_account_id: String,
    pub resource_types: Vec<String>,
    pub link_configuration: Value,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct OamState {
    pub sinks: PersistedDashMap<Sink>,
    pub links: PersistedDashMap<Link>,
    /// Tags by ARN. Sink and link bodies read this store too.
    pub tags: PersistedDashMap<Tags>,
}

impl OamState {
    pub fn new(db: &Option<Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            sinks: PersistedDashMap::new("oam_sinks", db),
            links: PersistedDashMap::new("oam_links", db),
            tags: PersistedDashMap::new("oam_tags", db),
        }
    }
}

type App = State<Arc<OamState>>;
type Reply = Result<Value, LawsError>;

// The root `GET /tags/{arn}` belongs to `backup`; this publishes the store so
// that handler can answer for OAM ARNs.
static SHARED: OnceLock<Arc<OamState>> = OnceLock::new();

pub fn publish(state: &Arc<OamState>) {
    let _ = SHARED.set(state.clone());
}

/// `None` when the ARN belongs to another service. Otherwise the tags on the
/// sink or link, or a 404 when OAM holds no such resource.
pub fn tags_for(state: &OamState, arn: &str) -> Option<Result<Tags, LawsError>> {
    if !arn.contains(":oam:") {
        return None;
    }
    if !state.sinks.contains_key(arn) && !state.links.contains_key(arn) {
        return Some(Err(not_found("Resource", arn)));
    }
    Some(Ok(tags::get(&state.tags, arn)))
}

/// Entry point for the root `GET /tags/{arn}` handler in `backup`.
pub fn list_tags_for(arn: &str) -> Option<Result<Tags, LawsError>> {
    tags_for(SHARED.get()?, arn)
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Merged at the root: SDKs post to `/CreateSink` on the endpoint host.
/// `GET /tags/{arn}` is deliberately absent; `backup` owns that route.
pub fn router(state: Arc<OamState>) -> axum::Router {
    let router = axum::Router::new()
        .route("/CreateSink", post(handle_create_sink))
        .route("/GetSink", post(handle_get_sink))
        .route("/ListSinks", post(handle_list_sinks))
        .route("/PutSinkPolicy", post(handle_put_sink_policy))
        .route("/GetSinkPolicy", post(handle_get_sink_policy))
        .route("/DeleteSink", post(handle_delete_sink))
        .route("/CreateLink", post(handle_create_link))
        .route("/GetLink", post(handle_get_link))
        .route("/ListLinks", post(handle_list_links))
        .route("/ListAttachedLinks", post(handle_list_attached_links))
        .route("/UpdateLink", post(handle_update_link))
        .route("/DeleteLink", post(handle_delete_link));
    // Catch-all: OAM ARNs carry a slash (`...:sink/<id>`).
    router
        .route("/tags/{*arn}", put(tag_resource).delete(untag_resource))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn reply(result: Reply) -> Response {
    match result {
        Ok(Value::Null) => rest_json::no_content(),
        Ok(body) => rest_json::ok(body),
        Err(e) => rest_json::error_response(&e),
    }
}

fn parse(body: &[u8]) -> Reply {
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body)
        .map_err(|e| LawsError::InvalidRequest(format!("Malformed JSON: {e}")))
}

fn invalid(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "InvalidParameterException",
        status: 400,
        message: message.into(),
    }
}

fn missing(field: &str) -> LawsError {
    LawsError::Service {
        code: "MissingRequiredParameterException",
        status: 400,
        message: format!("Missing required parameter: {field}"),
    }
}

fn not_found(kind: &str, id: &str) -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status: 404,
        message: format!("{kind} {id} not found."),
    }
}

fn conflict(message: &str) -> LawsError {
    LawsError::Service {
        code: "ConflictException",
        status: 409,
        message: message.to_string(),
    }
}

fn arn(kind: &str, id: &str) -> String {
    format!(
        "arn:aws:oam:{}:{}:{kind}/{id}",
        region(),
        account_id()
    )
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// The account an ARN names, or `None` when the value is not an ARN.
fn arn_account(value: &str) -> Option<&str> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() < 6 || parts[0] != "arn" || parts[2].is_empty() || parts[4].is_empty() {
        return None;
    }
    Some(parts[4])
}

fn required<'a>(body: &'a Value, field: &str) -> Result<&'a str, LawsError> {
    body[field]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| missing(field))
}

fn include_tags(body: &Value) -> bool {
    body["IncludeTags"].as_bool() != Some(false)
}

/// `MaxResults` is rejected outside its range, never clamped. Must run before
/// pagination, which maps `0` to the default.
fn max_results(body: &Value, default: usize, max: usize) -> Result<usize, LawsError> {
    let Some(value) = body.get("MaxResults").filter(|v| !v.is_null()) else {
        return Ok(default);
    };
    let parsed = match value {
        Value::Number(n) => n.as_u64().map(|n| n as usize),
        Value::String(s) => s.parse().ok(),
        _ => None,
    };
    match parsed {
        Some(n) if (1..=max).contains(&n) => Ok(n),
        _ => Err(invalid(format!(
            "MaxResults must be between 1 and {max}."
        ))),
    }
}

fn page(items: Vec<Value>, body: &Value, limit: usize) -> Value {
    let start = body["NextToken"]
        .as_str()
        .and_then(|t| t.parse::<usize>().ok())
        .unwrap_or(0);
    let request = PageRequest {
        start,
        limit: Some(limit),
    };
    let page = request.apply(items, limit);
    let mut out = json!({ "Items": page.items });
    if let Some(token) = page.next_token {
        out["NextToken"] = json!(token);
    }
    out
}

fn validate_tags(tags: &Tags) -> Result<(), LawsError> {
    if tags.len() > 50 {
        return Err(LawsError::Service {
            code: "TooManyTagsException",
            status: 400,
            message: "A resource can have no more than 50 tags.".into(),
        });
    }
    for (key, value) in tags {
        if key.is_empty() || key.len() > 128 || value.len() > 256 {
            return Err(LawsError::Service {
                code: "ValidationException",
                status: 400,
                message: "Tag key or value is invalid.".into(),
            });
        }
    }
    Ok(())
}

fn validate_resource_types(types: &[String]) -> Result<(), LawsError> {
    if types.is_empty()
        || types.len() > 50
        || types.iter().any(|t| !RESOURCE_TYPES.contains(&t.as_str()))
    {
        return Err(invalid("ResourceTypes contains an unsupported value."));
    }
    Ok(())
}

fn resolve_label(template: &str, account: &str) -> String {
    template
        .replace("$AccountName", account)
        .replace("$AccountEmailNoDomain", account)
        .replace("$AccountEmail", account)
}

fn read_resource_types(body: &Value) -> Result<Vec<String>, LawsError> {
    let list = body["ResourceTypes"]
        .as_array()
        .ok_or_else(|| missing("ResourceTypes"))?;
    Ok(list
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect())
}

fn sink_body(state: &OamState, sink: &Sink, include_tags: bool) -> Value {
    let mut out = json!({ "Arn": sink.arn, "Id": sink.id, "Name": sink.name });
    if include_tags {
        out["Tags"] = json!(tags::get(&state.tags, &sink.arn));
    }
    out
}

fn link_summary(link: &Link) -> Value {
    json!({
        "Arn": link.arn,
        "Id": link.id,
        "Label": link.label,
        "ResourceTypes": link.resource_types,
        "SinkArn": link.sink_arn,
    })
}

fn link_body(state: &OamState, link: &Link, include_tags: bool) -> Value {
    let mut out = link_summary(link);
    out["LabelTemplate"] = json!(link.label_template);
    if link.link_configuration.as_object().is_some_and(|m| !m.is_empty()) {
        out["LinkConfiguration"] = link.link_configuration.clone();
    }
    if include_tags {
        out["Tags"] = json!(tags::get(&state.tags, &link.arn));
    }
    out
}

fn owned_sink(state: &OamState, identifier: &str) -> Result<Sink, LawsError> {
    state
        .sinks
        .get(identifier)
        .map(|s| s.value().clone())
        .ok_or_else(|| not_found("Sink", identifier))
}

/// `GetSink`, `GetSinkPolicy` and `CreateLink` refuse a bare id: only an ARN
/// names a sink across accounts.
fn sink_by_arn(state: &OamState, identifier: &str) -> Result<Sink, LawsError> {
    if arn_account(identifier).is_none() {
        return Err(invalid("SinkIdentifier must be a sink ARN."));
    }
    owned_sink(state, identifier)
}

fn link_by_arn(state: &OamState, identifier: &str) -> Result<Link, LawsError> {
    state
        .links
        .get(identifier)
        .map(|l| l.value().clone())
        .ok_or_else(|| not_found("Link", identifier))
}

fn region_links(state: &OamState) -> Vec<Link> {
    let mut links: Vec<Link> = state
        .links
        .iter()
        .filter(|l| l.region == region())
        .map(|l| l.value().clone())
        .collect();
    links.sort_by(|a, b| a.arn.cmp(&b.arn));
    links
}

// ---------------------------------------------------------------------------
// Sinks
// ---------------------------------------------------------------------------

fn create_sink(state: &OamState, body: &Value) -> Reply {
    let name = required(body, "Name")?;
    if name.len() > 255
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(invalid("Name is invalid."));
    }
    let new = tags::from_map(&body["Tags"]);
    validate_tags(&new)?;
    let exists = state.sinks.iter().any(|s| s.region == region());
    if exists {
        return Err(conflict("A sink already exists in this Region."));
    }
    let id = new_id();
    let sink = Sink {
        arn: arn("sink", &id),
        id,
        name: name.to_string(),
        region: region().to_string(),
        owner_account_id: account_id().to_string(),
        policy: None,
    };
    tags::add(&state.tags, &sink.arn, new);
    let out = sink_body(state, &sink, true);
    state.sinks.insert(sink.arn.clone(), sink);
    Ok(out)
}

fn get_sink(state: &OamState, body: &Value) -> Reply {
    let sink = sink_by_arn(state, required(body, "Identifier")?)?;
    Ok(sink_body(state, &sink, include_tags(body)))
}

fn list_sinks(state: &OamState, body: &Value) -> Reply {
    let limit = max_results(body, 100, 100)?;
    let mut sinks: Vec<Sink> = state
        .sinks
        .iter()
        .filter(|s| s.region == region())
        .map(|s| s.value().clone())
        .collect();
    sinks.sort_by(|a, b| a.arn.cmp(&b.arn));
    let items = sinks
        .iter()
        .map(|s| json!({ "Arn": s.arn, "Id": s.id, "Name": s.name }))
        .collect();
    Ok(page(items, body, limit))
}

fn put_sink_policy(state: &OamState, body: &Value) -> Reply {
    let identifier = required(body, "SinkIdentifier")?;
    let policy = required(body, "Policy")?;
    let valid = serde_json::from_str::<Value>(policy)
        .ok()
        .is_some_and(|doc| doc.is_object() && doc.get("Statement").is_some());
    if !valid {
        return Err(invalid("Policy must be valid IAM policy JSON."));
    }
    let mut sink = sink_by_arn(state, identifier)?;
    sink.policy = Some(policy.to_string());
    state.sinks.insert(sink.arn.clone(), sink.clone());
    Ok(json!({
        "Policy": policy,
        "SinkArn": sink.arn,
        "SinkId": sink.id,
    }))
}

fn get_sink_policy(state: &OamState, body: &Value) -> Reply {
    let sink = sink_by_arn(state, required(body, "SinkIdentifier")?)?;
    let mut out = json!({ "SinkArn": sink.arn, "SinkId": sink.id });
    if let Some(policy) = sink.policy {
        out["Policy"] = json!(policy);
    }
    Ok(out)
}

fn delete_sink(state: &OamState, body: &Value) -> Reply {
    let identifier = required(body, "Identifier")?;
    let sink = owned_sink(state, identifier)?;
    if state.links.iter().any(|l| l.sink_arn == sink.arn) {
        return Err(conflict("The sink still has attached links."));
    }
    state.sinks.remove(&sink.arn);
    state.tags.remove(&sink.arn);
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------------

fn create_link(state: &OamState, body: &Value) -> Reply {
    let sink_identifier = required(body, "SinkIdentifier")?;
    let template = required(body, "LabelTemplate")?;
    if template.len() > 64 {
        return Err(invalid("LabelTemplate must be between 1 and 64 characters."));
    }
    let resource_types = read_resource_types(body)?;
    validate_resource_types(&resource_types)?;
    let new = tags::from_map(&body["Tags"]);
    validate_tags(&new)?;
    if region_links(state).len() >= 5 {
        return Err(LawsError::Service {
            code: "ServiceQuotaExceededException",
            status: 429,
            message: "A source account can have at most five links.".into(),
        });
    }
    let sink = sink_by_arn(state, sink_identifier)?;
    if state.links.iter().any(|l| l.sink_arn == sink.arn) {
        return Err(conflict("A link to this sink already exists."));
    }
    let id = new_id();
    let link = Link {
        arn: arn("link", &id),
        id,
        label: resolve_label(template, account_id()),
        label_template: template.to_string(),
        sink_arn: sink.arn,
        region: region().to_string(),
        source_account_id: account_id().to_string(),
        resource_types,
        link_configuration: body["LinkConfiguration"].clone(),
    };
    tags::add(&state.tags, &link.arn, new);
    let out = link_body(state, &link, true);
    state.links.insert(link.arn.clone(), link);
    Ok(out)
}

fn get_link(state: &OamState, body: &Value) -> Reply {
    let link = link_by_arn(state, required(body, "Identifier")?)?;
    Ok(link_body(state, &link, include_tags(body)))
}

fn list_links(state: &OamState, body: &Value) -> Reply {
    let limit = max_results(body, 5, 5)?;
    let items = region_links(state).iter().map(link_summary).collect();
    Ok(page(items, body, limit))
}

fn attached_links(state: &OamState, sink_arn: &str) -> Vec<Link> {
    let mut links: Vec<Link> = state
        .links
        .iter()
        .filter(|l| l.sink_arn == sink_arn)
        .map(|l| l.value().clone())
        .collect();
    links.sort_by(|a, b| a.arn.cmp(&b.arn));
    links
}

fn list_attached_links(state: &OamState, body: &Value) -> Reply {
    let limit = max_results(body, 100, 1000)?;
    let sink = owned_sink(state, required(body, "SinkIdentifier")?)?;
    let items = attached_links(state, &sink.arn)
        .iter()
        .map(|l| {
            json!({
                "Label": l.label,
                "LinkArn": l.arn,
                "ResourceTypes": l.resource_types,
            })
        })
        .collect();
    Ok(page(items, body, limit))
}

fn update_link(state: &OamState, body: &Value) -> Reply {
    let identifier = required(body, "Identifier")?;
    let resource_types = read_resource_types(body)?;
    validate_resource_types(&resource_types)?;
    let mut link = link_by_arn(state, identifier)?;
    link.resource_types = resource_types;
    if !body["LinkConfiguration"].is_null() {
        link.link_configuration = body["LinkConfiguration"].clone();
    }
    state.links.insert(link.arn.clone(), link.clone());
    Ok(link_body(state, &link, include_tags(body)))
}

fn delete_link(state: &OamState, body: &Value) -> Reply {
    let link = link_by_arn(state, required(body, "Identifier")?)?;
    state.links.remove(&link.arn);
    state.tags.remove(&link.arn);
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

async fn handle_create_sink(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| create_sink(&state, &body)))
}

async fn handle_get_sink(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| get_sink(&state, &body)))
}

async fn handle_list_sinks(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| list_sinks(&state, &body)))
}

async fn handle_put_sink_policy(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| put_sink_policy(&state, &body)))
}

async fn handle_get_sink_policy(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| get_sink_policy(&state, &body)))
}

async fn handle_delete_sink(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| delete_sink(&state, &body)))
}

async fn handle_create_link(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| create_link(&state, &body)))
}

async fn handle_get_link(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| get_link(&state, &body)))
}

async fn handle_list_links(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| list_links(&state, &body)))
}

async fn handle_list_attached_links(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| list_attached_links(&state, &body)))
}

async fn handle_update_link(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| update_link(&state, &body)))
}

async fn handle_delete_link(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| delete_link(&state, &body)))
}

fn check_resource(state: &OamState, arn: &str) -> Result<(), LawsError> {
    if state.sinks.contains_key(arn) || state.links.contains_key(arn) {
        Ok(())
    } else {
        Err(not_found("Resource", arn))
    }
}

fn tag_resource_inner(state: &OamState, arn: &str, body: &Value) -> Reply {
    check_resource(state, arn)?;
    let new = tags::from_map(&body["Tags"]);
    let mut merged = tags::get(&state.tags, arn);
    merged.extend(new);
    validate_tags(&merged)?;
    state.tags.insert(arn.to_string(), merged);
    Ok(json!({}))
}

fn untag_resource_inner(state: &OamState, arn: &str, keys: &[String]) -> Reply {
    check_resource(state, arn)?;
    tags::remove(&state.tags, arn, keys);
    Ok(json!({}))
}

async fn tag_resource(State(state): App, Path(arn): Path<String>, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| tag_resource_inner(&state, &arn, &body)))
}

async fn untag_resource(
    State(state): App,
    Path(arn): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    let keys: Vec<String> = query
        .into_iter()
        .filter(|(name, _)| name == "tagKeys")
        .map(|(_, value)| value)
        .collect();
    if let Some(response) = crate::services::s3vectors::untag_for_arn(&arn, &keys)
        .or_else(|| crate::services::appintegrations::untag_for_arn(&arn, &keys))
    {
        return response;
    }
    if let Some(result) = crate::services::signer::untag_for_arn(&arn, &keys) {
        return reply(result);
    }
    if let Some(result) = crate::services::resourceexplorer2::untag_for_arn(&arn, &keys) {
        return reply(result);
    }
    reply(untag_resource_inner(&state, &arn, &keys))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn created(body: Value) -> (OamState, Value) {
        let state = OamState::default();
        let sink = create_sink(&state, &body).unwrap();
        (state, sink)
    }

    fn link_body_for(sink_arn: &str) -> Value {
        json!({
            "SinkIdentifier": sink_arn,
            "LabelTemplate": "source-$AccountName",
            "ResourceTypes": ["AWS::CloudWatch::Metric"],
        })
    }

    /// Stores a link directly: the handlers keep one link per sink, so the
    /// pagination and quota cases need links a client could not create.
    fn plant_link(state: &OamState, sink_arn: &str, n: usize) {
        let id = new_id();
        let link = Link {
            arn: arn("link", &format!("{n:04}-{id}")),
            id,
            label: format!("source-{n}"),
            label_template: "source-$AccountName".into(),
            sink_arn: sink_arn.to_string(),
            region: region().to_string(),
            source_account_id: account_id().to_string(),
            resource_types: vec!["AWS::CloudWatch::Metric".into()],
            link_configuration: json!({}),
        };
        state.links.insert(link.arn.clone(), link);
    }

    #[test]
    fn a_sink_round_trips_and_a_bare_id_is_refused() {
        let (state, sink) = created(json!({
            "Name": "shared-sink",
            "Tags": { "env": "test" },
        }));
        assert!(sink["Arn"].as_str().unwrap().starts_with("arn:aws:oam:"));
        assert!(sink["Arn"].as_str().unwrap().contains(":sink/"));
        assert_eq!(sink["Id"], sink["Arn"].as_str().unwrap().rsplit('/').next().unwrap());

        let sink_arn = sink["Arn"].as_str().unwrap().to_string();
        let got = get_sink(&state, &json!({ "Identifier": sink_arn })).unwrap();
        assert_eq!(got["Name"], "shared-sink");
        assert_eq!(got["Tags"]["env"], "test");

        let error = get_sink(&state, &json!({ "Identifier": sink["Id"] })).unwrap_err();
        assert_eq!(error.error_code(), "InvalidParameterException");

        let listed = list_sinks(&state, &json!({})).unwrap();
        assert_eq!(listed["Items"].as_array().unwrap().len(), 1);
        assert!(listed["Items"][0].get("Tags").is_none());
    }

    #[test]
    fn one_sink_per_region_and_a_populated_sink_cannot_be_deleted() {
        let (state, sink) = created(json!({ "Name": "first" }));
        let error = create_sink(&state, &json!({ "Name": "second" })).unwrap_err();
        assert_eq!(error.error_code(), "ConflictException");
        assert_eq!(crate::protocol::status_for_error(&error).as_u16(), 409);

        let bad_name = create_sink(&OamState::default(), &json!({ "Name": "not valid!" }))
            .unwrap_err();
        assert_eq!(bad_name.error_code(), "InvalidParameterException");

        let sink_arn = sink["Arn"].as_str().unwrap().to_string();
        create_link(&state, &link_body_for(&sink_arn)).unwrap();
        let error = delete_sink(&state, &json!({ "Identifier": sink_arn })).unwrap_err();
        assert_eq!(error.error_code(), "ConflictException");
        assert_eq!(crate::protocol::status_for_error(&error).as_u16(), 409);
    }

    #[test]
    fn a_link_resolves_its_label_and_appears_under_its_sink() {
        let (state, sink) = created(json!({ "Name": "shared" }));
        let sink_arn = sink["Arn"].as_str().unwrap().to_string();
        let link = create_link(&state, &link_body_for(&sink_arn)).unwrap();
        assert!(link["Arn"].as_str().unwrap().contains(":link/"));
        assert_eq!(link["SinkArn"], sink_arn);
        assert_eq!(link["Label"], format!("source-{}", account_id()));
        assert_eq!(link["LabelTemplate"], "source-$AccountName");

        let link_arn = link["Arn"].as_str().unwrap().to_string();
        let got = get_link(&state, &json!({ "Identifier": link_arn })).unwrap();
        assert_eq!(got["Label"], link["Label"]);
        assert_eq!(got["LabelTemplate"], "source-$AccountName");

        let attached = list_attached_links(&state, &json!({ "SinkIdentifier": sink_arn })).unwrap();
        let items = attached["Items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["LinkArn"], link["Arn"]);
        assert_eq!(items[0]["Label"], link["Label"]);
        assert_eq!(items[0]["ResourceTypes"][0], "AWS::CloudWatch::Metric");
    }

    #[test]
    fn the_link_quota_and_its_validation_rules_hold() {
        let (state, sink) = created(json!({ "Name": "shared" }));
        let sink_arn = sink["Arn"].as_str().unwrap().to_string();
        for n in 0..5 {
            plant_link(&state, &sink_arn, n);
        }
        let error = create_link(&state, &link_body_for(&sink_arn)).unwrap_err();
        assert_eq!(error.error_code(), "ServiceQuotaExceededException");
        assert_eq!(crate::protocol::status_for_error(&error).as_u16(), 429);

        let unsupported = json!({
            "SinkIdentifier": sink_arn,
            "LabelTemplate": "x",
            "ResourceTypes": ["AWS::S3::Bucket"],
        });
        assert_eq!(
            create_link(&state, &unsupported).unwrap_err().error_code(),
            "InvalidParameterException"
        );

        let no_template = json!({
            "SinkIdentifier": sink_arn,
            "ResourceTypes": ["AWS::CloudWatch::Metric"],
        });
        assert_eq!(
            create_link(&state, &no_template).unwrap_err().error_code(),
            "MissingRequiredParameterException"
        );

        let fresh = OamState::default();
        let other = create_sink(&fresh, &json!({ "Name": "other" })).unwrap();
        let other_arn = other["Arn"].as_str().unwrap();
        create_link(&fresh, &link_body_for(other_arn)).unwrap();
        let duplicate = create_link(&fresh, &link_body_for(other_arn)).unwrap_err();
        assert_eq!(duplicate.error_code(), "ConflictException");
    }

    #[test]
    fn a_link_can_be_updated_and_deleted() {
        let (state, sink) = created(json!({ "Name": "shared" }));
        let sink_arn = sink["Arn"].as_str().unwrap().to_string();
        let link = create_link(&state, &link_body_for(&sink_arn)).unwrap();
        let link_arn = link["Arn"].as_str().unwrap().to_string();

        let updated = update_link(
            &state,
            &json!({ "Identifier": link_arn, "ResourceTypes": ["AWS::Logs::LogGroup"] }),
        )
        .unwrap();
        assert_eq!(updated["ResourceTypes"][0], "AWS::Logs::LogGroup");
        assert_eq!(
            get_link(&state, &json!({ "Identifier": link_arn })).unwrap()["ResourceTypes"][0],
            "AWS::Logs::LogGroup"
        );

        delete_link(&state, &json!({ "Identifier": link_arn })).unwrap();
        assert_eq!(
            get_link(&state, &json!({ "Identifier": link_arn }))
                .unwrap_err()
                .error_code(),
            "ResourceNotFoundException"
        );
        let attached = list_attached_links(&state, &json!({ "SinkIdentifier": sink_arn })).unwrap();
        assert!(attached["Items"].as_array().unwrap().is_empty());
    }

    #[test]
    fn a_sink_policy_round_trips_and_bad_documents_are_refused() {
        let (state, sink) = created(json!({ "Name": "shared" }));
        let sink_arn = sink["Arn"].as_str().unwrap().to_string();
        let document = r#"{"Version":"2012-10-17","Statement":[]}"#;

        let none = get_sink_policy(&state, &json!({ "SinkIdentifier": sink_arn })).unwrap();
        assert!(none.get("Policy").is_none());
        assert_eq!(none["SinkArn"], sink_arn);
        assert_eq!(none["SinkId"], sink["Id"]);

        let put = put_sink_policy(
            &state,
            &json!({ "SinkIdentifier": sink_arn, "Policy": document }),
        )
        .unwrap();
        assert_eq!(put["Policy"], document);
        assert_eq!(put["SinkId"], sink["Id"]);
        assert_eq!(
            get_sink_policy(&state, &json!({ "SinkIdentifier": sink_arn })).unwrap()["Policy"],
            document
        );

        for bad in ["not-json", r#"{"Version":"2012-10-17"}"#] {
            let error = put_sink_policy(
                &state,
                &json!({ "SinkIdentifier": sink_arn, "Policy": bad }),
            )
            .unwrap_err();
            assert_eq!(error.error_code(), "InvalidParameterException");
        }
    }

    #[test]
    fn tag_routes_serve_sinks_and_links_and_reject_unknown_arns() {
        let (state, sink) = created(json!({ "Name": "shared" }));
        let sink_arn = sink["Arn"].as_str().unwrap().to_string();
        let link = create_link(&state, &link_body_for(&sink_arn)).unwrap();
        let link_arn = link["Arn"].as_str().unwrap().to_string();

        tag_resource_inner(&state, &sink_arn, &json!({ "Tags": { "team": "core" } })).unwrap();
        tag_resource_inner(&state, &link_arn, &json!({ "Tags": { "team": "core" } })).unwrap();
        assert_eq!(
            tags_for(&state, &sink_arn).unwrap().unwrap()["team"],
            "core"
        );
        assert_eq!(
            tags_for(&state, &link_arn).unwrap().unwrap()["team"],
            "core"
        );
        assert!(tags_for(&state, "arn:aws:s3:::bucket").is_none());

        untag_resource_inner(&state, &sink_arn, &["team".to_string()]).unwrap();
        assert_eq!(tags_for(&state, &sink_arn).unwrap().unwrap(), Tags::new());

        tag_resource_inner(&state, &sink_arn, &json!({ "Tags": { "team": "core" } })).unwrap();
        let got = get_sink(&state, &json!({ "Identifier": sink_arn, "IncludeTags": true })).unwrap();
        assert_eq!(got["Tags"]["team"], "core");

        let missing = format!("{}:sink/missing", sink_arn.rsplit_once(':').unwrap().0);
        assert_eq!(
            tag_resource_inner(&state, &missing, &json!({ "Tags": { "a": "b" } }))
                .unwrap_err()
                .error_code(),
            "ResourceNotFoundException"
        );
    }

    #[test]
    fn unknown_identifiers_are_404_and_pagination_walks_the_set() {
        let (state, sink) = created(json!({ "Name": "shared" }));
        let sink_arn = sink["Arn"].as_str().unwrap().to_string();
        for n in 0..6 {
            plant_link(&state, &sink_arn, n);
        }

        let first = list_links(&state, &json!({})).unwrap();
        assert_eq!(first["Items"].as_array().unwrap().len(), 5);
        let token = first["NextToken"].as_str().unwrap().to_string();
        let second = list_links(&state, &json!({ "NextToken": token })).unwrap();
        assert_eq!(second["Items"].as_array().unwrap().len(), 1);
        assert!(second.get("NextToken").is_none());

        let missing = "arn:aws:oam:us-east-1:000000000000:link/does-not-exist";
        let error = get_link(&state, &json!({ "Identifier": missing })).unwrap_err();
        assert_eq!(error.error_code(), "ResourceNotFoundException");
        assert_eq!(crate::protocol::status_for_error(&error).as_u16(), 404);

        let error = list_attached_links(
            &state,
            &json!({ "SinkIdentifier": sink_arn, "MaxResults": 0 }),
        )
        .unwrap_err();
        assert_eq!(error.error_code(), "InvalidParameterException");
    }
}
