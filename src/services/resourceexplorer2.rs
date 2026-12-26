//! Resource Explorer 2: indexes, views, search and setup.
//!
//! Every operation is `POST /{OperationName}` signed for `resource-explorer-2`
//! and reaches the handlers through the signed-route table under `/_resourceexplorer2`.
//! Search and ListResources read the resources the tagging facade holds
//! (DEBT-001: laws cannot enumerate every service's resources).

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, OnceLock};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Uri};
use axum::response::Response;
use axum::routing::post;
use serde_json::{json, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::rest_json;
use crate::protocol::signed_route::credential_scope;
use crate::protocol::tags::{self, Tags};
use crate::services::resourcegroupstagging::ResourceGroupsTaggingState;

const DEFAULT_VIEW_NAME: &str = "default-view";
const MAX_RESOURCE_RESULTS: usize = 1000;
const MAX_RESULTS_RESOURCES: usize = 1000;
const MAX_RESULTS_INDEXES: usize = 100;
const MAX_RESULTS_VIEWS: usize = 50;
const MAX_RESULTS_MEMBER_INDEXES: usize = 10;
const MAX_AGGREGATOR_REGIONS: usize = 1;
const TRUSTED_SERVICE: &str = "telemetry-enablement.observabilityadmin.amazonaws.com";
const SUPPORTS_TAGS: &str = "tags";
const APPLICATION_TAG: &str = "awsApplication";

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Index {
    pub arn: String,
    pub region: String,
    #[serde(rename = "type")]
    pub index_type: String,
    pub state: String,
    #[serde(default)]
    pub tags: Tags,
    pub created_at: String,
    pub last_updated_at: String,
    #[serde(default)]
    pub replicating_from: Vec<String>,
    #[serde(default)]
    pub replicating_to: Vec<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct View {
    pub view_arn: String,
    #[serde(default)]
    pub view_name: Option<String>,
    pub owner: String,
    pub scope: String,
    #[serde(default)]
    pub filter_string: Option<String>,
    #[serde(default)]
    pub included_properties: Option<Vec<String>>,
    #[serde(default)]
    pub tags: Tags,
    pub last_updated_at: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct SetupTask {
    pub task_id: String,
    pub regions: Vec<RegionOutcome>,
    pub created_at: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct RegionOutcome {
    pub region: String,
    #[serde(default)]
    pub index: Option<SetupOutcome>,
    #[serde(default)]
    pub view: Option<SetupOutcome>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct SetupOutcome {
    pub status: String,
    #[serde(default)]
    pub arn: Option<String>,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
}

impl SetupOutcome {
    fn succeeded(arn: Option<String>) -> Self {
        Self {
            status: "SUCCEEDED".to_owned(),
            arn,
            error_code: None,
            error_message: None,
        }
    }

    fn failed(error: &LawsError) -> Self {
        Self {
            status: "FAILED".to_owned(),
            arn: None,
            error_code: Some(error.error_code().to_owned()),
            error_message: Some(error.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

pub struct ResourceExplorer2State {
    pub indexes: PersistedDashMap<Index>,
    pub views: PersistedDashMap<View>,
    pub default_views: PersistedDashMap<String>,
    pub setup_tasks: PersistedDashMap<SetupTask>,
    pub tagging: Arc<ResourceGroupsTaggingState>,
}

impl ResourceExplorer2State {
    pub fn new(
        db: &Option<Arc<SqliteStore>>,
        tagging: Arc<ResourceGroupsTaggingState>,
    ) -> Self {
        Self {
            indexes: PersistedDashMap::new("resourceexplorer2_indexes", db),
            views: PersistedDashMap::new("resourceexplorer2_views", db),
            default_views: PersistedDashMap::new("resourceexplorer2_default_views", db),
            setup_tasks: PersistedDashMap::new("resourceexplorer2_setup_tasks", db),
            tagging,
        }
    }
}

// Root `/tags/{arn}` is served by `backup` (GET, POST) and `oam` (DELETE).
static SHARED: OnceLock<Arc<ResourceExplorer2State>> = OnceLock::new();

pub fn publish(state: &Arc<ResourceExplorer2State>) {
    let _ = SHARED.set(state.clone());
}

// ---------------------------------------------------------------------------
// Errors and small helpers
// ---------------------------------------------------------------------------

fn validation(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ValidationException",
        status: 400,
        message: message.into(),
    }
}

fn conflict(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ConflictException",
        status: 409,
        message: message.into(),
    }
}

fn not_found(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status: 404,
        message: message.into(),
    }
}

fn unauthorized(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "UnauthorizedException",
        status: 401,
        message: message.into(),
    }
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Null => "null".to_owned(),
        _ => String::new(),
    }
}

/// `JsonNodes.asText(node, null)`: None for a missing or null member.
fn opt_text(body: &Value, field: &str) -> Option<String> {
    match body.get(field) {
        None | Some(Value::Null) => None,
        Some(value) => Some(as_text(value)),
    }
}

fn parse_body(body: &Bytes) -> Result<Value, LawsError> {
    if body.trim_ascii().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body).map_err(|_| {
        LawsError::Service {
            code: "ValidationException",
            status: 400,
            message: "The request body is not valid JSON.".to_owned(),
        }
    })
}

fn string_array(body: &Value, field: &str) -> Vec<String> {
    body.get(field)
        .and_then(Value::as_array)
        .map(|items| items.iter().map(as_text).collect())
        .unwrap_or_default()
}

fn parse_tags(body: &Value) -> Tags {
    let mut result = Tags::new();
    if let Some(object) = body.get("Tags").and_then(Value::as_object) {
        for (key, value) in object {
            result.insert(key.clone(), as_text(value));
        }
    }
    result
}

fn validated_max_results(body: &Value, max: usize) -> Result<Option<usize>, LawsError> {
    let Some(value) = body.get("MaxResults") else {
        return Ok(None);
    };
    let number = value.as_i64().unwrap_or(0);
    if number < 1 || number > max as i64 {
        return Err(validation(format!("MaxResults must be between 1 and {max}")));
    }
    Ok(Some(number as usize))
}

fn arn_region(arn: &str) -> &str {
    arn.split(':').nth(3).unwrap_or("")
}

fn index_node(index: &Index) -> Value {
    json!({
        "Arn": index.arn,
        "Region": index.region,
        "Type": index.index_type,
    })
}

fn build_view_node(view: &View) -> Value {
    let mut node = serde_json::Map::new();
    node.insert("ViewArn".to_owned(), json!(view.view_arn));
    if let Some(name) = &view.view_name {
        node.insert("ViewName".to_owned(), json!(name));
    }
    node.insert("Owner".to_owned(), json!(view.owner));
    node.insert("Scope".to_owned(), json!(view.scope));
    node.insert("LastUpdatedAt".to_owned(), json!(view.last_updated_at));
    node.insert(
        "Filters".to_owned(),
        json!({
            "FilterString": view.filter_string.clone().unwrap_or_default(),
        }),
    );
    if let Some(properties) = &view.included_properties {
        let items: Vec<Value> = properties
            .iter()
            .map(|name| json!({ "Name": name }))
            .collect();
        node.insert("IncludedProperties".to_owned(), json!(items));
    }
    Value::Object(node)
}

impl View {
    fn includes_tags(&self) -> bool {
        self.included_properties
            .as_ref()
            .is_some_and(|properties| properties.iter().any(|name| name == SUPPORTS_TAGS))
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

type App = State<Arc<ResourceExplorer2State>>;

pub fn router(state: Arc<ResourceExplorer2State>) -> axum::Router {
    axum::Router::new()
        .route("/ListResources", post(list_resources_h))
        .route("/Search", post(search_h))
        .route("/ListSupportedResourceTypes", post(list_supported_h))
        .route("/CreateIndex", post(create_index_h))
        .route("/GetIndex", post(get_index_h))
        .route("/DeleteIndex", post(delete_index_h))
        .route("/ListIndexes", post(list_indexes_h))
        .route("/UpdateIndexType", post(update_index_type_h))
        .route("/CreateView", post(create_view_h))
        .route("/GetView", post(get_view_h))
        .route("/DeleteView", post(delete_view_h))
        .route("/UpdateView", post(update_view_h))
        .route("/ListViews", post(list_views_h))
        .route("/BatchGetView", post(batch_get_view_h))
        .route("/AssociateDefaultView", post(associate_default_view_h))
        .route("/DisassociateDefaultView", post(disassociate_default_view_h))
        .route("/GetDefaultView", post(get_default_view_h))
        .route(
            "/GetAccountLevelServiceConfiguration",
            post(get_account_level_service_configuration_h),
        )
        .route("/ListIndexesForMembers", post(list_indexes_for_members_h))
        .route("/ListManagedViews", post(list_managed_views_h))
        .route("/GetManagedView", post(get_managed_view_h))
        .route("/ListServiceViews", post(list_service_views_h))
        .route("/GetServiceView", post(get_service_view_h))
        .route("/ListServiceIndexes", post(list_service_indexes_h))
        .route("/GetServiceIndex", post(get_service_index_h))
        .route(
            "/ListStreamingAccessForServices",
            post(list_streaming_access_for_services_h),
        )
        .route(
            "/CreateResourceExplorerSetup",
            post(create_resource_explorer_setup_h),
        )
        .route(
            "/DeleteResourceExplorerSetup",
            post(delete_resource_explorer_setup_h),
        )
        .route(
            "/GetResourceExplorerSetup",
            post(get_resource_explorer_setup_h),
        )
        .with_state(state)
}

fn request_region(headers: &HeaderMap, uri: &Uri) -> String {
    credential_scope(headers, uri.query())
        .map(|scope| {
            if scope.region.is_empty() {
                region().to_owned()
            } else {
                scope.region
            }
        })
        .unwrap_or_else(|| region().to_owned())
}

fn reply(result: Result<Value, LawsError>) -> Response {
    match result {
        Ok(body) => rest_json::ok(body),
        Err(error) => rest_json::error_response(&error),
    }
}

async fn list_resources_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region_name = request_region(&headers, &uri);
    reply(parse_body(&body).and_then(|body| list_resources_op(&state, &region_name, &body)))
}

async fn search_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region_name = request_region(&headers, &uri);
    reply(parse_body(&body).and_then(|body| search_op(&state, &region_name, &body)))
}

async fn list_supported_h(State(state): State<Arc<ResourceExplorer2State>>, body: Bytes) -> Response {
    reply(parse_body(&body).and_then(|body| list_supported_resource_types_op(&state, &body)))
}

async fn create_index_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region_name = request_region(&headers, &uri);
    reply(parse_body(&body).and_then(|body| create_index_op(&state, &region_name, &body)))
}

async fn get_index_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let region_name = request_region(&headers, &uri);
    reply(get_index_op(&state, &region_name))
}

async fn delete_index_h(State(state): State<Arc<ResourceExplorer2State>>, body: Bytes) -> Response {
    reply(parse_body(&body).and_then(|body| delete_index_op(&state, &body)))
}

async fn list_indexes_h(State(state): State<Arc<ResourceExplorer2State>>, body: Bytes) -> Response {
    reply(parse_body(&body).and_then(|body| list_indexes_op(&state, &body)))
}

async fn update_index_type_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    body: Bytes,
) -> Response {
    reply(parse_body(&body).and_then(|body| update_index_type_op(&state, &body)))
}

async fn create_view_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region_name = request_region(&headers, &uri);
    reply(parse_body(&body).and_then(|body| create_view_op(&state, &region_name, &body)))
}

async fn get_view_h(State(state): State<Arc<ResourceExplorer2State>>, body: Bytes) -> Response {
    reply(parse_body(&body).and_then(|body| get_view_op(&state, &body)))
}

async fn delete_view_h(State(state): State<Arc<ResourceExplorer2State>>, body: Bytes) -> Response {
    reply(parse_body(&body).and_then(|body| delete_view_op(&state, &body)))
}

async fn update_view_h(State(state): State<Arc<ResourceExplorer2State>>, body: Bytes) -> Response {
    reply(parse_body(&body).and_then(|body| update_view_op(&state, &body)))
}

async fn list_views_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region_name = request_region(&headers, &uri);
    reply(parse_body(&body).and_then(|body| list_views_op(&state, &region_name, &body)))
}

async fn batch_get_view_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    body: Bytes,
) -> Response {
    reply(parse_body(&body).and_then(|body| batch_get_view_op(&state, &body)))
}

async fn associate_default_view_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region_name = request_region(&headers, &uri);
    reply(parse_body(&body).and_then(|body| associate_default_view_op(&state, &region_name, &body)))
}

async fn disassociate_default_view_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let region_name = request_region(&headers, &uri);
    reply(disassociate_default_view_op(&state, &region_name))
}

async fn get_default_view_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let region_name = request_region(&headers, &uri);
    reply(get_default_view_op(&state, &region_name))
}

async fn get_account_level_service_configuration_h(
    State(_state): State<Arc<ResourceExplorer2State>>,
) -> Response {
    reply(get_account_level_service_configuration_op())
}

async fn list_indexes_for_members_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    body: Bytes,
) -> Response {
    reply(parse_body(&body).and_then(|body| list_indexes_for_members_op(&state, &body)))
}

async fn list_managed_views_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region_name = request_region(&headers, &uri);
    reply(parse_body(&body).and_then(|body| list_managed_views_op(&state, &region_name, &body)))
}

async fn get_managed_view_h(
    State(_state): State<Arc<ResourceExplorer2State>>,
    body: Bytes,
) -> Response {
    reply(parse_body(&body).and_then(|body| get_managed_view_op(&body)))
}

async fn list_service_views_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    body: Bytes,
) -> Response {
    reply(parse_body(&body).and_then(|body| list_service_views_op(&state, &body)))
}

async fn get_service_view_h(
    State(_state): State<Arc<ResourceExplorer2State>>,
    body: Bytes,
) -> Response {
    reply(parse_body(&body).and_then(|body| get_service_view_op(&body)))
}

async fn list_service_indexes_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    body: Bytes,
) -> Response {
    reply(parse_body(&body).and_then(|body| list_service_indexes_op(&state, &body)))
}

async fn get_service_index_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let region_name = request_region(&headers, &uri);
    reply(get_service_index_op(&state, &region_name))
}

async fn list_streaming_access_for_services_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    body: Bytes,
) -> Response {
    reply(parse_body(&body).and_then(|body| list_streaming_access_for_services_op(&state, &body)))
}

async fn create_resource_explorer_setup_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    body: Bytes,
) -> Response {
    reply(parse_body(&body).and_then(|body| create_resource_explorer_setup_op(&state, &body)))
}

async fn delete_resource_explorer_setup_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    body: Bytes,
) -> Response {
    reply(parse_body(&body).and_then(|body| delete_resource_explorer_setup_op(&state, &body)))
}

async fn get_resource_explorer_setup_h(
    State(state): State<Arc<ResourceExplorer2State>>,
    body: Bytes,
) -> Response {
    reply(parse_body(&body).and_then(|body| get_resource_explorer_setup_op(&state, &body)))
}

// ---------------------------------------------------------------------------
// Pagination and baseline
// ---------------------------------------------------------------------------

fn decode_next_token(token: Option<&str>) -> Result<usize, LawsError> {
    let Some(token) = token else {
        return Ok(0);
    };
    let invalid = || validation("NextToken is invalid or has expired.");
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        token,
    )
    .map_err(|_| invalid())?;
    let text = String::from_utf8(decoded).map_err(|_| invalid())?;
    text.parse::<usize>().map_err(|_| invalid())
}

fn encode_next_token(offset: usize) -> String {
    base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        offset.to_string().as_bytes(),
    )
}

fn paginate<T>(
    all: Vec<T>,
    max_results: Option<usize>,
    next_token: Option<&str>,
    default_max: usize,
) -> Result<(Vec<T>, Option<String>), LawsError> {
    let effective_max = match max_results {
        Some(value) if value > 0 => value,
        _ => default_max,
    };
    let offset = decode_next_token(next_token)?.min(all.len());
    let end = (offset + effective_max).min(all.len());
    let next = if end < all.len() {
        Some(encode_next_token(end))
    } else {
        None
    };
    let page = all.into_iter().skip(offset).take(end - offset).collect();
    Ok((page, next))
}

fn default_region_indexed(state: &ResourceExplorer2State, default_region: &str) -> bool {
    state
        .indexes
        .iter()
        .any(|entry| entry.value().region == default_region && entry.value().state != "DELETED")
}

/// Creates the default region's active aggregator index and default view once,
/// as floci does, so GetIndex/GetDefaultView/Search have a baseline to read.
fn ensure_default_region_provisioned(state: &ResourceExplorer2State) {
    let default_region = region();
    if default_region_indexed(state, default_region) {
        return;
    }
    let account = account_id();
    let timestamp = now_rfc3339();
    let index_arn = format!(
        "arn:aws:resource-explorer-2:{default_region}:{account}:index/{}",
        uuid::Uuid::new_v4()
    );
    let index = Index {
        arn: index_arn.clone(),
        region: default_region.to_owned(),
        index_type: "AGGREGATOR".to_owned(),
        state: "ACTIVE".to_owned(),
        tags: Tags::new(),
        created_at: timestamp.clone(),
        last_updated_at: timestamp.clone(),
        replicating_from: Vec::new(),
        replicating_to: Vec::new(),
    };
    state.indexes.insert(index_arn, index);

    let view_arn = format!(
        "arn:aws:resource-explorer-2:{default_region}:{account}:view/{DEFAULT_VIEW_NAME}/{}",
        uuid::Uuid::new_v4()
    );
    let view = View {
        view_arn: view_arn.clone(),
        view_name: Some(DEFAULT_VIEW_NAME.to_owned()),
        owner: account.to_owned(),
        scope: format!("arn:aws:iam::{account}:root"),
        filter_string: None,
        included_properties: Some(vec![SUPPORTS_TAGS.to_owned()]),
        tags: Tags::new(),
        last_updated_at: timestamp,
    };
    state.views.insert(view_arn.clone(), view);
    state
        .default_views
        .insert(default_region.to_owned(), view_arn);
}

fn active_index(state: &ResourceExplorer2State, region_name: &str) -> Option<Index> {
    state
        .indexes
        .iter()
        .find(|entry| entry.value().region == region_name && entry.value().state != "DELETED")
        .map(|entry| entry.value().clone())
}

fn active_indexes(
    state: &ResourceExplorer2State,
    type_filter: Option<&str>,
    regions: Option<&[String]>,
) -> Vec<Index> {
    let mut indexes: Vec<Index> = state
        .indexes
        .iter()
        .map(|entry| entry.value().clone())
        .filter(|index| index.state != "DELETED")
        .filter(|index| {
            type_filter.is_none_or(|wanted| index.index_type.eq_ignore_ascii_case(wanted))
        })
        .filter(|index| {
            regions.is_none_or(|list| {
                list.is_empty() || list.iter().any(|r| r.eq_ignore_ascii_case(&index.region))
            })
        })
        .collect();
    indexes.sort_by(|a, b| a.arn.cmp(&b.arn));
    indexes
}

// ---------------------------------------------------------------------------
// Indexes
// ---------------------------------------------------------------------------

fn create_index(
    state: &ResourceExplorer2State,
    region_name: &str,
    tags: Tags,
) -> Result<Index, LawsError> {
    if active_index(state, region_name).is_some() {
        return Err(conflict(format!(
            "An index already exists for region: {region_name}"
        )));
    }
    let timestamp = now_rfc3339();
    let index = Index {
        arn: format!(
            "arn:aws:resource-explorer-2:{region_name}:{}:index/{}",
            account_id(),
            uuid::Uuid::new_v4()
        ),
        region: region_name.to_owned(),
        index_type: "LOCAL".to_owned(),
        state: "ACTIVE".to_owned(),
        tags,
        created_at: timestamp.clone(),
        last_updated_at: timestamp,
        replicating_from: Vec::new(),
        replicating_to: Vec::new(),
    };
    state.indexes.insert(index.arn.clone(), index.clone());
    Ok(index)
}

fn create_index_op(
    state: &ResourceExplorer2State,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let index = create_index(state, region_name, parse_tags(body))?;
    Ok(json!({
        "Arn": index.arn,
        "CreatedAt": index.created_at,
        "State": "CREATING",
    }))
}

fn get_index_op(state: &ResourceExplorer2State, region_name: &str) -> Result<Value, LawsError> {
    ensure_default_region_provisioned(state);
    let index = active_index(state, region_name)
        .ok_or_else(|| not_found(format!("No index found for region: {region_name}")))?;
    Ok(json!({
        "Arn": index.arn,
        "CreatedAt": index.created_at,
        "LastUpdatedAt": index.last_updated_at,
        "ReplicatingFrom": index.replicating_from,
        "ReplicatingTo": index.replicating_to,
        "State": index.state,
        "Tags": index.tags,
        "Type": index.index_type,
    }))
}

fn delete_index(state: &ResourceExplorer2State, arn: &str) -> Result<Index, LawsError> {
    let Some(current) = state.indexes.get(arn).map(|entry| entry.value().clone()) else {
        return Err(not_found(format!("Index not found: {arn}")));
    };
    let mut deleted = current;
    deleted.state = "DELETED".to_owned();
    deleted.last_updated_at = now_rfc3339();
    state.indexes.insert(arn.to_owned(), deleted.clone());

    let has_other_indexes = state
        .indexes
        .iter()
        .any(|entry| entry.value().arn != arn && entry.value().state != "DELETED");
    if !has_other_indexes {
        let view_arns: Vec<String> = state
            .views
            .iter()
            .map(|entry| entry.value().view_arn.clone())
            .collect();
        for view_arn in view_arns {
            state.views.remove(&view_arn);
        }
        state.default_views.clear();
    }
    Ok(deleted)
}

fn delete_index_op(state: &ResourceExplorer2State, body: &Value) -> Result<Value, LawsError> {
    let Some(arn) = opt_text(body, "Arn") else {
        return Err(validation("Arn is required"));
    };
    let deleted = delete_index(state, &arn)?;
    Ok(json!({
        "Arn": deleted.arn,
        "LastUpdatedAt": deleted.last_updated_at,
        "State": deleted.state,
    }))
}

fn list_indexes_op(state: &ResourceExplorer2State, body: &Value) -> Result<Value, LawsError> {
    ensure_default_region_provisioned(state);
    let type_filter = opt_text(body, "Type");
    let regions = string_array(body, "Regions");
    let max_results = validated_max_results(body, MAX_RESULTS_INDEXES)?;
    let next_token = opt_text(body, "NextToken");
    let all = active_indexes(state, type_filter.as_deref(), Some(&regions));
    let (page, next) = paginate(all, max_results, next_token.as_deref(), 100)?;
    let mut response = json!({
        "Indexes": page.iter().map(index_node).collect::<Vec<_>>(),
    });
    if let Some(next) = next {
        response["NextToken"] = json!(next);
    }
    Ok(response)
}

fn update_index_type(
    state: &ResourceExplorer2State,
    index_arn: &str,
    index_type: &str,
) -> Result<Index, LawsError> {
    let Some(current) = state.indexes.get(index_arn).map(|entry| entry.value().clone()) else {
        return Err(not_found(format!("Index not found: {index_arn}")));
    };
    if index_type == "AGGREGATOR" {
        let aggregator_exists = state.indexes.iter().any(|entry| {
            let index = entry.value();
            index.arn != index_arn && index.index_type == "AGGREGATOR" && index.state != "DELETED"
        });
        if aggregator_exists {
            return Err(conflict(
                "You already have an AGGREGATOR index in a different AWS Region. Only one aggregator index is allowed per account.",
            ));
        }
    }
    let mut updated = current;
    updated.index_type = index_type.to_owned();
    updated.last_updated_at = now_rfc3339();
    state
        .indexes
        .insert(updated.arn.clone(), updated.clone());
    Ok(updated)
}

fn update_index_type_op(
    state: &ResourceExplorer2State,
    body: &Value,
) -> Result<Value, LawsError> {
    let Some(arn) = opt_text(body, "Arn") else {
        return Err(validation("Arn is required"));
    };
    if body.get("Type").is_none() {
        return Err(validation("Type is required"));
    }
    let type_text = as_text(&body["Type"]);
    if type_text != "LOCAL" && type_text != "AGGREGATOR" {
        return Err(validation(format!("Invalid index type: {type_text}")));
    }
    let updated = update_index_type(state, &arn, &type_text)?;
    Ok(json!({
        "Arn": updated.arn,
        "LastUpdatedAt": updated.last_updated_at,
        "State": updated.state,
        "Type": updated.index_type,
    }))
}

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------

fn valid_view_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn validate_included_properties(properties: Option<&Vec<String>>) -> Result<(), LawsError> {
    if let Some(properties) = properties {
        for name in properties {
            if name != SUPPORTS_TAGS {
                return Err(validation(format!(
                    "Invalid included property name: {name}. The only valid value is 'tags'."
                )));
            }
        }
    }
    Ok(())
}

fn filter_string(body: &Value) -> Option<String> {
    let filters = body.get("Filters")?;
    if !filters.is_object() {
        return None;
    }
    filters.get("FilterString").map(as_text)
}

fn parse_included_properties(body: &Value) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(items) = body.get("IncludedProperties").and_then(Value::as_array) {
        for item in items {
            let name = match item.get("Name") {
                Some(value) => as_text(value),
                None => String::new(),
            };
            names.push(name);
        }
    }
    names
}

fn create_view(
    state: &ResourceExplorer2State,
    region_name: &str,
    view_name: Option<&str>,
    scope: Option<&str>,
    filters: Option<String>,
    included_properties: Option<Vec<String>>,
    tags: Tags,
) -> Result<View, LawsError> {
    let name_for_error = view_name.unwrap_or("null");
    let Some(view_name) = view_name.filter(|name| valid_view_name(name)) else {
        return Err(validation(format!(
            "View name must match [a-zA-Z0-9-] and be 1-64 characters: {name_for_error}"
        )));
    };
    validate_included_properties(included_properties.as_ref())?;
    let name_taken = state.views.iter().any(|entry| {
        let view = entry.value();
        view.view_name.as_deref() == Some(view_name) && arn_region(&view.view_arn) == region_name
    });
    if name_taken {
        return Err(conflict(format!(
            "A view with the name {view_name} already exists in this AWS Region."
        )));
    }
    let account = account_id();
    let view_arn = format!(
        "arn:aws:resource-explorer-2:{region_name}:{account}:view/{view_name}/{}",
        uuid::Uuid::new_v4()
    );
    let view = View {
        view_arn,
        view_name: Some(view_name.to_owned()),
        owner: account.to_owned(),
        scope: scope
            .map(str::to_owned)
            .unwrap_or_else(|| format!("arn:aws:iam::{account}:root")),
        filter_string: filters,
        included_properties,
        tags,
        last_updated_at: now_rfc3339(),
    };
    state
        .views
        .insert(view.view_arn.clone(), view.clone());
    Ok(view)
}

fn create_view_op(
    state: &ResourceExplorer2State,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let view = create_view(
        state,
        region_name,
        opt_text(body, "ViewName").as_deref(),
        opt_text(body, "Scope").as_deref(),
        filter_string(body),
        Some(parse_included_properties(body)),
        parse_tags(body),
    )?;
    Ok(json!({ "View": build_view_node(&view) }))
}

fn require_view_arn(body: &Value, field: &str) -> Result<String, LawsError> {
    opt_text(body, field).ok_or_else(|| validation(format!("{field} is required")))
}

fn get_view(state: &ResourceExplorer2State, view_arn: &str) -> Result<View, LawsError> {
    state
        .views
        .get(view_arn)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("View not found: {view_arn}")))
}

fn get_view_op(state: &ResourceExplorer2State, body: &Value) -> Result<Value, LawsError> {
    let view_arn = require_view_arn(body, "ViewArn")?;
    let view = get_view(state, &view_arn)?;
    Ok(json!({
        "View": build_view_node(&view),
        "Tags": view.tags,
    }))
}

fn delete_view(state: &ResourceExplorer2State, view_arn: &str) -> Result<(), LawsError> {
    if !state.views.contains_key(view_arn) {
        return Err(not_found(format!("View not found: {view_arn}")));
    }
    state.views.remove(view_arn);
    let regions: Vec<String> = state
        .default_views
        .iter()
        .filter(|entry| entry.value() == view_arn)
        .map(|entry| entry.key().clone())
        .collect();
    for region_name in regions {
        state.default_views.remove(&region_name);
    }
    Ok(())
}

fn delete_view_op(state: &ResourceExplorer2State, body: &Value) -> Result<Value, LawsError> {
    let view_arn = require_view_arn(body, "ViewArn")?;
    delete_view(state, &view_arn)?;
    Ok(json!({ "ViewArn": view_arn }))
}

fn update_view_op(state: &ResourceExplorer2State, body: &Value) -> Result<Value, LawsError> {
    let view_arn = require_view_arn(body, "ViewArn")?;
    let included_properties = Some(parse_included_properties(body));
    validate_included_properties(included_properties.as_ref())?;
    let current = get_view(state, &view_arn)?;
    let updated = View {
        filter_string: filter_string(body),
        included_properties,
        last_updated_at: now_rfc3339(),
        ..current
    };
    state
        .views
        .insert(view_arn, updated.clone());
    Ok(json!({ "View": build_view_node(&updated) }))
}

fn list_views_op(
    state: &ResourceExplorer2State,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    ensure_default_region_provisioned(state);
    let max_results = validated_max_results(body, MAX_RESULTS_VIEWS)?;
    let next_token = opt_text(body, "NextToken");
    let mut all: Vec<String> = state
        .views
        .iter()
        .filter(|entry| arn_region(&entry.value().view_arn) == region_name)
        .map(|entry| entry.value().view_arn.clone())
        .collect();
    all.sort();
    let (page, next) = paginate(all, max_results, next_token.as_deref(), 100)?;
    let mut response = json!({ "Views": page });
    if let Some(next) = next {
        response["NextToken"] = json!(next);
    }
    Ok(response)
}

fn batch_get_view_op(state: &ResourceExplorer2State, body: &Value) -> Result<Value, LawsError> {
    let view_arns = string_array(body, "ViewArns");
    let mut views = Vec::new();
    let mut errors = Vec::new();
    for arn in view_arns {
        match state.views.get(&arn).map(|entry| entry.value().clone()) {
            Some(view) => views.push(build_view_node(&view)),
            None => errors.push(json!({
                "ErrorMessage": format!("View not found: {arn}"),
                "ViewArn": arn,
            })),
        }
    }
    Ok(json!({ "Views": views, "Errors": errors }))
}

fn associate_default_view_op(
    state: &ResourceExplorer2State,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let view_arn = require_view_arn(body, "ViewArn")?;
    let view = get_view(state, &view_arn)?;
    let view_region = arn_region(&view.view_arn).to_owned();
    if view_region != region_name {
        return Err(validation(format!(
            "View {view_arn} is in region {view_region} and cannot be the default view for region {region_name}."
        )));
    }
    state
        .default_views
        .insert(region_name.to_owned(), view_arn.clone());
    Ok(json!({ "ViewArn": view_arn }))
}

fn disassociate_default_view_op(
    state: &ResourceExplorer2State,
    region_name: &str,
) -> Result<Value, LawsError> {
    state.default_views.remove(region_name);
    Ok(json!({}))
}

fn get_default_view_op(
    state: &ResourceExplorer2State,
    region_name: &str,
) -> Result<Value, LawsError> {
    ensure_default_region_provisioned(state);
    match state.default_views.get(region_name).map(|e| e.value().clone()) {
        Some(arn) => Ok(json!({ "ViewArn": arn })),
        None => Ok(json!({})),
    }
}

// ---------------------------------------------------------------------------
// Query parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterAttribute {
    AccountId,
    Application,
    Id,
    Region,
    ResourceType,
    ResourceTypeSupports,
    Service,
    Tag,
    TagKey,
    TagValue,
}

impl FilterAttribute {
    fn from_prefix(prefix: &str) -> Option<Self> {
        match prefix.to_ascii_lowercase().as_str() {
            "accountid" => Some(Self::AccountId),
            "application" => Some(Self::Application),
            "id" => Some(Self::Id),
            "region" => Some(Self::Region),
            "resourcetype" => Some(Self::ResourceType),
            "resourcetype.supports" => Some(Self::ResourceTypeSupports),
            "service" => Some(Self::Service),
            "tag" => Some(Self::Tag),
            "tag.key" => Some(Self::TagKey),
            "tag.value" => Some(Self::TagValue),
            _ => None,
        }
    }

    fn uses_tag_data(&self) -> bool {
        matches!(self, Self::Tag | Self::TagKey | Self::TagValue | Self::Application)
    }
}

#[derive(Debug, Clone)]
struct Keyword {
    value: String,
    negated: bool,
}

#[derive(Debug, Clone)]
struct FilterValue {
    value: String,
    prefix_match: bool,
}

#[derive(Debug, Clone)]
struct Filter {
    attribute: FilterAttribute,
    values: Vec<FilterValue>,
    negated: bool,
}

#[derive(Debug, Clone)]
struct ParsedQuery {
    keywords: Vec<Keyword>,
    filters: Vec<Filter>,
}

impl ParsedQuery {
    fn empty() -> Self {
        Self {
            keywords: Vec::new(),
            filters: Vec::new(),
        }
    }
}

fn combine_queries(view_filter: &ParsedQuery, request_filter: &ParsedQuery) -> ParsedQuery {
    let mut keywords = view_filter.keywords.clone();
    keywords.extend(request_filter.keywords.clone());
    let mut filters = view_filter.filters.clone();
    filters.extend(request_filter.filters.clone());
    ParsedQuery { keywords, filters }
}

fn uses_tag_data(query: &ParsedQuery) -> bool {
    query.filters.iter().any(|filter| filter.attribute.uses_tag_data())
}

fn parse_query(input: &str) -> ParsedQuery {
    if input.trim().is_empty() {
        return ParsedQuery::empty();
    }
    classify_tokens(tokenize_query(input))
}

fn parse_filter_only(input: &str) -> Result<ParsedQuery, LawsError> {
    let query = parse_query(input);
    if !query.keywords.is_empty() {
        return Err(validation(
            "ListResources FilterString does not support free-form text. Use only filter prefixes (e.g., service:ec2, region:us-east-1).",
        ));
    }
    Ok(query)
}

fn tokenize_query(input: &str) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut had_content = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            current.push(c);
            current.push(chars[i + 1]);
            i += 2;
            had_content = true;
            continue;
        }
        if c == '"' {
            in_quotes = !in_quotes;
            had_content = true;
            i += 1;
            continue;
        }
        if !in_quotes && c.is_whitespace() {
            if had_content {
                tokens.push(std::mem::take(&mut current));
                had_content = false;
            }
            i += 1;
            continue;
        }
        if in_quotes && "*\"-:=\\,".contains(c) {
            current.push('\\');
        }
        current.push(c);
        had_content = true;
        i += 1;
    }
    if had_content {
        tokens.push(current);
    }
    tokens
}

fn classify_tokens(tokens: Vec<String>) -> ParsedQuery {
    let mut keywords = Vec::new();
    let mut filters = Vec::new();
    for token in tokens {
        let mut negated = false;
        let mut working: &str = &token;
        if let Some(rest) = working.strip_prefix('-') {
            negated = true;
            working = rest;
        }
        let colon = index_of_unescaped(working, ':');
        let attribute = colon.and_then(|colon| {
            FilterAttribute::from_prefix(&unescape(&working[..colon]))
        });
        match (attribute, colon) {
            (Some(attribute), Some(colon)) => {
                let values = parse_filter_values(&working[colon + 1..]);
                filters.push(Filter {
                    attribute,
                    values,
                    negated,
                });
            }
            _ => keywords.push(Keyword {
                value: to_keyword_value(working),
                negated,
            }),
        }
    }
    ParsedQuery { keywords, filters }
}

fn to_keyword_value(raw: &str) -> String {
    let stripped = if ends_with_unescaped(raw, '*') {
        &raw[..raw.len() - 1]
    } else {
        raw
    };
    unescape(stripped)
}

fn parse_filter_values(value_portion: &str) -> Vec<FilterValue> {
    split_unescaped(value_portion, ',')
        .iter()
        .map(|raw| {
            if ends_with_unescaped(raw, '*') {
                FilterValue {
                    value: unescape(&raw[..raw.len() - 1]),
                    prefix_match: true,
                }
            } else {
                FilterValue {
                    value: unescape(raw),
                    prefix_match: false,
                }
            }
        })
        .collect()
}

fn index_of_unescaped(value: &str, target: char) -> Option<usize> {
    let mut chars = value.char_indices();
    while let Some((index, c)) = chars.next() {
        if c == '\\' {
            chars.next();
            continue;
        }
        if c == target {
            return Some(index);
        }
    }
    None
}

fn split_unescaped(value: &str, separator: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            current.push(c);
            if let Some(next) = chars.next() {
                current.push(next);
            }
            continue;
        }
        if c == separator {
            parts.push(std::mem::take(&mut current));
            continue;
        }
        current.push(c);
    }
    parts.push(current);
    parts
}

fn ends_with_unescaped(value: &str, target: char) -> bool {
    let Some(rest) = value.strip_suffix(target) else {
        return false;
    };
    let backslashes = rest.chars().rev().take_while(|c| *c == '\\').count();
    backslashes % 2 == 0
}

fn unescape(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
                continue;
            }
            out.push(c);
            continue;
        }
        out.push(c);
    }
    out
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

struct ExplorerResource {
    arn: String,
    resource_type: String,
    service: String,
    region: String,
    owning_account_id: String,
    last_reported_at: String,
    tags: Tags,
}

fn resource_type_for(service: &str, kind: &str) -> String {
    match service {
        "sqs" => "sqs:queue".to_owned(),
        "sns" => "sns:topic".to_owned(),
        "s3" => "s3:bucket".to_owned(),
        "lambda" => "lambda:function".to_owned(),
        "dynamodb" => "dynamodb:table".to_owned(),
        "" => String::new(),
        _ if kind.is_empty() => format!("{service}:"),
        _ => format!("{service}:{kind}"),
    }
}

fn explorer_resources(state: &ResourceExplorer2State, now: &str) -> Vec<ExplorerResource> {
    let mut resources: Vec<ExplorerResource> = state
        .tagging
        .mappings
        .iter()
        .filter_map(|entry| {
            let arn = entry.key().clone();
            let parts: Vec<&str> = arn.splitn(6, ':').collect();
            if parts.len() != 6 || parts[2].is_empty() {
                return None;
            }
            let resource = parts[5].trim_start_matches('/');
            let kind = resource.split(['/', ':']).next().unwrap_or_default();
            let service = parts[2];
            let resource_type = resource_type_for(service, kind);
            let service = service.to_owned();
            let region_name = parts[3].to_owned();
            let owning_account_id = parts[4].to_owned();
            Some(ExplorerResource {
                arn,
                resource_type,
                service,
                region: region_name,
                owning_account_id,
                last_reported_at: now.to_owned(),
                tags: entry.value().clone(),
            })
        })
        .collect();
    resources.sort_by(|a, b| a.arn.cmp(&b.arn));
    resources
}

fn resource_matches(
    resource: &ExplorerResource,
    query: &ParsedQuery,
    taggable_types: &HashSet<String>,
) -> bool {
    for filter in &query.filters {
        let mut any_value_matches = filter
            .values
            .iter()
            .any(|value| matches_value(resource, filter.attribute, value, taggable_types));
        if filter.negated {
            any_value_matches = !any_value_matches;
        }
        if !any_value_matches {
            return false;
        }
    }
    matches_keywords(resource, &query.keywords)
}

fn matches_keywords(resource: &ExplorerResource, keywords: &[Keyword]) -> bool {
    let mut saw_positive = false;
    let mut any_positive_matched = false;
    for keyword in keywords {
        let matched = matches_keyword(resource, &keyword.value);
        if keyword.negated {
            if matched {
                return false;
            }
            continue;
        }
        saw_positive = true;
        any_positive_matched = any_positive_matched || matched;
    }
    !saw_positive || any_positive_matched
}

fn matches_value(
    resource: &ExplorerResource,
    attribute: FilterAttribute,
    filter_value: &FilterValue,
    taggable_types: &HashSet<String>,
) -> bool {
    match attribute {
        FilterAttribute::Region => compare_string(&resource.region, filter_value),
        FilterAttribute::Service => compare_string(&resource.service, filter_value),
        FilterAttribute::ResourceType => compare_string(&resource.resource_type, filter_value),
        FilterAttribute::AccountId => compare_string(&resource.owning_account_id, filter_value),
        FilterAttribute::Id => compare_string(&resource.arn, filter_value),
        FilterAttribute::Application => matches_application(resource, filter_value),
        FilterAttribute::Tag => matches_tag(resource, filter_value),
        FilterAttribute::TagKey => matches_tag_key(resource, filter_value),
        FilterAttribute::TagValue => matches_tag_value(resource, filter_value),
        FilterAttribute::ResourceTypeSupports => {
            filter_value.value.eq_ignore_ascii_case(SUPPORTS_TAGS)
                && taggable_types.contains(&resource.resource_type)
        }
    }
}

fn compare_string(actual: &str, filter: &FilterValue) -> bool {
    if actual.is_empty() {
        return false;
    }
    let actual = actual.to_ascii_lowercase();
    let filter_lower = filter.value.to_ascii_lowercase();
    if filter.prefix_match {
        actual.starts_with(&filter_lower)
    } else {
        actual == filter_lower
    }
}

fn matches_tag(resource: &ExplorerResource, filter_value: &FilterValue) -> bool {
    let value = &filter_value.value;
    if value.eq_ignore_ascii_case("all") {
        return !resource.tags.is_empty();
    }
    if value.eq_ignore_ascii_case("none") {
        return resource.tags.is_empty();
    }
    let Some((tag_key, tag_value)) = value.split_once('=') else {
        return false;
    };
    resource.tags.iter().any(|(key, val)| {
        key.eq_ignore_ascii_case(tag_key) && val.eq_ignore_ascii_case(tag_value)
    })
}

fn matches_tag_key(resource: &ExplorerResource, filter_value: &FilterValue) -> bool {
    resource
        .tags
        .keys()
        .any(|key| compare_tag_string(key, filter_value))
}

fn matches_tag_value(resource: &ExplorerResource, filter_value: &FilterValue) -> bool {
    resource
        .tags
        .values()
        .any(|value| compare_tag_string(value, filter_value))
}

fn compare_tag_string(actual: &str, filter: &FilterValue) -> bool {
    let actual = actual.to_ascii_lowercase();
    let filter_lower = filter.value.to_ascii_lowercase();
    if filter.prefix_match {
        actual.starts_with(&filter_lower)
    } else {
        actual == filter_lower
    }
}

fn matches_application(resource: &ExplorerResource, filter_value: &FilterValue) -> bool {
    let Some(app_tag) = resource.tags.get(APPLICATION_TAG) else {
        return false;
    };
    compare_string(app_tag, filter_value)
        || application_name_of(app_tag).is_some_and(|name| compare_string(name, filter_value))
}

fn application_name_of(application_arn: &str) -> Option<&str> {
    let (_, remainder) = application_arn.split_once("group/")?;
    Some(match remainder.split_once('/') {
        Some((name, _)) => name,
        None => remainder,
    })
}

fn matches_keyword(resource: &ExplorerResource, keyword: &str) -> bool {
    let lower = keyword.to_lowercase();
    let contains = |actual: &str| actual.to_lowercase().contains(&lower);
    if contains(&resource.arn)
        || contains(&resource.resource_type)
        || contains(&resource.service)
        || contains(&resource.region)
    {
        return true;
    }
    resource
        .tags
        .iter()
        .any(|(key, value)| contains(key) || contains(value))
}

// ---------------------------------------------------------------------------
// Search and ListResources
// ---------------------------------------------------------------------------

fn resolve_view(
    state: &ResourceExplorer2State,
    view_arn: Option<&str>,
    region_name: &str,
) -> Result<View, LawsError> {
    ensure_default_region_provisioned(state);
    let arn = match view_arn {
        Some(arn) => Some(arn.to_owned()),
        None => state
            .default_views
            .get(region_name)
            .map(|entry| entry.value().clone()),
    };
    let Some(arn) = arn else {
        return Err(unauthorized(format!(
            "No default view is configured for region {region_name} and no view was specified."
        )));
    };
    get_view(state, &arn)
}

fn reject_tag_filter_without_tag_data(query: &ParsedQuery, view: &View) -> Result<(), LawsError> {
    if !uses_tag_data(query) || view.includes_tags() {
        return Ok(());
    }
    Err(validation(format!(
        "The view {} does not include tag data, so the query cannot filter on tags. Add an IncludedProperty named 'tags' to the view.",
        view.view_arn
    )))
}

struct ResourcePage {
    page: Vec<ExplorerResource>,
    end: usize,
    total: usize,
    uncapped_total: usize,
}

fn page_bounds(
    size: usize,
    max_results: Option<usize>,
    next_token: Option<&str>,
    hard_cap: usize,
) -> Result<(usize, usize, usize), LawsError> {
    let total = size.min(hard_cap);
    let effective_max = match max_results {
        Some(value) if value > 0 => value,
        _ => 100,
    };
    let start = decode_next_token(next_token)?.min(total);
    let end = (start + effective_max).min(total);
    Ok((start, end, total))
}

fn paginate_resources(
    state: &ResourceExplorer2State,
    combined: &ParsedQuery,
    max_results: Option<usize>,
    next_token: Option<&str>,
    result_cap: usize,
) -> Result<ResourcePage, LawsError> {
    let all = explorer_resources(state, &now_rfc3339());
    let taggable_types: HashSet<String> = all
        .iter()
        .filter(|resource| !resource.resource_type.is_empty())
        .map(|resource| resource.resource_type.clone())
        .collect();
    let filtered: Vec<ExplorerResource> = all
        .into_iter()
        .filter(|resource| resource_matches(resource, combined, &taggable_types))
        .collect();
    let uncapped_total = filtered.len();
    let (start, end, total) = page_bounds(filtered.len(), max_results, next_token, result_cap)?;
    let page = filtered
        .into_iter()
        .skip(start)
        .take(end - start)
        .collect();
    Ok(ResourcePage {
        page,
        end,
        total,
        uncapped_total,
    })
}

fn build_resource_node(resource: &ExplorerResource, include_tags: bool) -> Value {
    let mut node = serde_json::Map::new();
    node.insert("Arn".to_owned(), json!(resource.arn));
    node.insert(
        "LastReportedAt".to_owned(),
        json!(resource.last_reported_at),
    );
    node.insert(
        "OwningAccountId".to_owned(),
        json!(resource.owning_account_id),
    );
    node.insert("Region".to_owned(), json!(resource.region));
    node.insert("ResourceType".to_owned(), json!(resource.resource_type));
    node.insert("Service".to_owned(), json!(resource.service));

    let mut properties = Vec::new();
    if include_tags && !resource.tags.is_empty() {
        let data: Vec<Value> = resource
            .tags
            .iter()
            .map(|(key, value)| json!({ "Key": key, "Value": value }))
            .collect();
        properties.push(json!({
            "Data": data,
            "LastReportedAt": resource.last_reported_at,
            "Name": "tags",
        }));
    }
    node.insert("Properties".to_owned(), json!(properties));
    Value::Object(node)
}

fn search(
    state: &ResourceExplorer2State,
    query_string: &str,
    max_results: Option<usize>,
    next_token: Option<&str>,
    view_arn: Option<&str>,
    region_name: &str,
) -> Result<Value, LawsError> {
    let view = resolve_view(state, view_arn, region_name)?;
    let request_filter = if !query_string.trim().is_empty() {
        parse_query(query_string)
    } else {
        ParsedQuery::empty()
    };
    let view_filter = match view.filter_string.as_deref() {
        Some(filter) => parse_query(filter),
        None => ParsedQuery::empty(),
    };
    let combined = combine_queries(&view_filter, &request_filter);
    reject_tag_filter_without_tag_data(&combined, &view)?;
    let page = paginate_resources(state, &combined, max_results, next_token, MAX_RESOURCE_RESULTS)?;

    let resources: Vec<Value> = page
        .page
        .iter()
        .map(|resource| build_resource_node(resource, view.includes_tags()))
        .collect();
    let mut response = json!({
        "Resources": resources,
        "Count": {
            "TotalResources": page.total,
            "Complete": page.uncapped_total <= MAX_RESOURCE_RESULTS,
        },
    });
    if page.end < page.total {
        response["NextToken"] = json!(encode_next_token(page.end));
    }
    response["ViewArn"] = json!(view.view_arn);
    Ok(response)
}

fn search_op(
    state: &ResourceExplorer2State,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    if body.get("QueryString").is_none() {
        return Err(validation("QueryString is required"));
    }
    let query_string = opt_text(body, "QueryString").unwrap_or_default();
    let max_results = validated_max_results(body, MAX_RESULTS_RESOURCES)?;
    let next_token = opt_text(body, "NextToken");
    let view_arn = opt_text(body, "ViewArn");
    search(
        state,
        &query_string,
        max_results,
        next_token.as_deref(),
        view_arn.as_deref(),
        region_name,
    )
}

fn list_resources_op(
    state: &ResourceExplorer2State,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let filter_string = filter_string(body);
    let max_results = validated_max_results(body, MAX_RESULTS_RESOURCES)?;
    let next_token = opt_text(body, "NextToken");
    let view_arn = opt_text(body, "ViewArn");
    let view = resolve_view(state, view_arn.as_deref(), region_name)?;
    let request_filter = match filter_string.as_deref() {
        Some(filter) if !filter.trim().is_empty() => parse_filter_only(filter)?,
        _ => ParsedQuery::empty(),
    };
    let view_filter = match view.filter_string.as_deref() {
        Some(filter) => parse_filter_only(filter)?,
        None => ParsedQuery::empty(),
    };
    let combined = combine_queries(&view_filter, &request_filter);
    reject_tag_filter_without_tag_data(&combined, &view)?;
    let page = paginate_resources(state, &combined, max_results, next_token.as_deref(), usize::MAX)?;

    let resources: Vec<Value> = page
        .page
        .iter()
        .map(|resource| build_resource_node(resource, view.includes_tags()))
        .collect();
    let mut response = json!({ "Resources": resources });
    let emit_token = max_results != Some(MAX_RESOURCE_RESULTS) && page.end < page.total;
    if emit_token {
        response["NextToken"] = json!(encode_next_token(page.end));
    }
    response["ViewArn"] = json!(view.view_arn);
    Ok(response)
}

fn list_supported_resource_types_op(
    state: &ResourceExplorer2State,
    body: &Value,
) -> Result<Value, LawsError> {
    let max_results = validated_max_results(body, MAX_RESULTS_RESOURCES)?;
    let next_token = opt_text(body, "NextToken");
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for resource in explorer_resources(state, &now_rfc3339()) {
        if !resource.resource_type.is_empty() && !seen.contains_key(&resource.resource_type) {
            seen.insert(resource.resource_type.clone(), resource.service.clone());
        }
    }
    let all: Vec<(String, String)> = seen.into_iter().collect();
    let (page, next) = paginate(all, max_results, next_token.as_deref(), 100)?;
    let nodes: Vec<Value> = page
        .iter()
        .map(|(resource_type, service)| {
            json!({ "ResourceType": resource_type, "Service": service })
        })
        .collect();
    let mut response = json!({ "ResourceTypes": nodes });
    if let Some(next) = next {
        response["NextToken"] = json!(next);
    }
    Ok(response)
}

// ---------------------------------------------------------------------------
// Managed, service-owned, and organization reads
// ---------------------------------------------------------------------------

fn list_managed_views_op(
    _state: &ResourceExplorer2State,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let max_results = validated_max_results(body, MAX_RESULTS_VIEWS)?;
    let next_token = opt_text(body, "NextToken");
    let service_principal = opt_text(body, "ServicePrincipal");
    let include = service_principal
        .as_deref()
        .is_none_or(|principal| principal == TRUSTED_SERVICE);
    let all: Vec<String> = if include {
        vec![crate::services::observabilityadmin::managed_view_arn(region_name)]
    } else {
        Vec::new()
    };
    let (page, next) = paginate(all, max_results, next_token.as_deref(), 50)?;
    let mut response = json!({ "ManagedViews": page });
    if let Some(next) = next {
        response["NextToken"] = json!(next);
    }
    Ok(response)
}

fn get_managed_view_op(body: &Value) -> Result<Value, LawsError> {
    let managed_view_arn = require_view_arn(body, "ManagedViewArn")
        .map_err(|_| validation("ManagedViewArn is required"))?;
    let view_region = arn_region(&managed_view_arn);
    if managed_view_arn != crate::services::observabilityadmin::managed_view_arn(view_region) {
        return Err(not_found(format!(
            "Managed view not found: {managed_view_arn}"
        )));
    }
    let account = account_id();
    let node = json!({
        "ManagedViewArn": managed_view_arn,
        "ManagedViewName": crate::services::observabilityadmin::MANAGED_VIEW_NAME,
        "TrustedService": TRUSTED_SERVICE,
        "LastUpdatedAt": now_rfc3339(),
        "Owner": account,
        "Scope": format!("arn:aws:iam::{account}:root"),
        "IncludedProperties": [{ "Name": SUPPORTS_TAGS }],
    });
    Ok(json!({ "ManagedView": node }))
}

fn empty_list_op(
    field: &str,
    max_results: Option<usize>,
    next_token: Option<&str>,
    default_max: usize,
) -> Result<Value, LawsError> {
    let (_, next) = paginate(Vec::<String>::new(), max_results, next_token, default_max)?;
    let mut response = json!({ field: [] });
    if let Some(next) = next {
        response["NextToken"] = json!(next);
    }
    Ok(response)
}

fn list_service_views_op(
    _state: &ResourceExplorer2State,
    body: &Value,
) -> Result<Value, LawsError> {
    let max_results = validated_max_results(body, MAX_RESULTS_VIEWS)?;
    let next_token = opt_text(body, "NextToken");
    empty_list_op("ServiceViews", max_results, next_token.as_deref(), 50)
}

fn get_service_view_op(body: &Value) -> Result<Value, LawsError> {
    let arn = require_view_arn(body, "ServiceViewArn")?;
    Err(not_found(format!("Service view not found: {arn}")))
}

fn list_streaming_access_for_services_op(
    _state: &ResourceExplorer2State,
    body: &Value,
) -> Result<Value, LawsError> {
    let max_results = validated_max_results(body, MAX_RESULTS_VIEWS)?;
    let next_token = opt_text(body, "NextToken");
    empty_list_op(
        "StreamingAccessForServices",
        max_results,
        next_token.as_deref(),
        50,
    )
}

fn get_service_index_op(
    state: &ResourceExplorer2State,
    region_name: &str,
) -> Result<Value, LawsError> {
    ensure_default_region_provisioned(state);
    let index = active_index(state, region_name)
        .ok_or_else(|| not_found(format!("No index found for region: {region_name}")))?;
    Ok(json!({ "Arn": index.arn, "Type": index.index_type }))
}

fn list_service_indexes_op(
    state: &ResourceExplorer2State,
    body: &Value,
) -> Result<Value, LawsError> {
    ensure_default_region_provisioned(state);
    let regions = string_array(body, "Regions");
    let max_results = validated_max_results(body, MAX_RESULTS_INDEXES)?;
    let next_token = opt_text(body, "NextToken");
    let all = active_indexes(state, None, Some(&regions));
    let (page, next) = paginate(all, max_results, next_token.as_deref(), 100)?;
    let mut response = json!({
        "Indexes": page.iter().map(index_node).collect::<Vec<_>>(),
    });
    if let Some(next) = next {
        response["NextToken"] = json!(next);
    }
    Ok(response)
}

fn list_indexes_for_members_op(
    state: &ResourceExplorer2State,
    body: &Value,
) -> Result<Value, LawsError> {
    let account_ids = string_array(body, "AccountIdList");
    if account_ids.is_empty() {
        return Err(validation("AccountIdList is required"));
    }
    ensure_default_region_provisioned(state);
    let account = account_id();
    let max_results = validated_max_results(body, MAX_RESULTS_MEMBER_INDEXES)?;
    let next_token = opt_text(body, "NextToken");
    let owned = if account_ids.iter().any(|id| id == account) {
        active_indexes(state, None, None)
    } else {
        Vec::new()
    };
    let (page, next) = paginate(owned, max_results, next_token.as_deref(), 10)?;
    let nodes: Vec<Value> = page
        .iter()
        .map(|index| {
            let mut node = index_node(index);
            node["AccountId"] = json!(account);
            node
        })
        .collect();
    let mut response = json!({ "Indexes": nodes });
    if let Some(next) = next {
        response["NextToken"] = json!(next);
    }
    Ok(response)
}

fn get_account_level_service_configuration_op() -> Result<Value, LawsError> {
    Ok(json!({
        "OrgConfiguration": { "AWSServiceAccessStatus": "DISABLED" },
    }))
}

// ---------------------------------------------------------------------------
// Multi-region setup
// ---------------------------------------------------------------------------

fn valid_setup_region(region_name: &str) -> bool {
    let Some((before, digit)) = region_name.rsplit_once('-') else {
        return false;
    };
    if digit.len() != 1 || !digit.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let Some((prefix, letters)) = before.rsplit_once('-') else {
        return false;
    };
    !letters.is_empty()
        && letters.chars().all(|c| c.is_ascii_lowercase())
        && !prefix.is_empty()
        && prefix.chars().all(|c| c.is_ascii_lowercase() || c == '-')
}

fn validate_setup_regions(regions: &[String], field: &str) -> Result<(), LawsError> {
    for region_name in regions {
        if !valid_setup_region(region_name) {
            return Err(validation(format!(
                "{field} contains an invalid AWS Region: {region_name}"
            )));
        }
    }
    Ok(())
}

fn record_task(state: &ResourceExplorer2State, outcomes: Vec<RegionOutcome>) -> String {
    let task_id = uuid::Uuid::new_v4().to_string();
    state.setup_tasks.insert(
        task_id.clone(),
        SetupTask {
            task_id: task_id.clone(),
            regions: outcomes,
            created_at: now_rfc3339(),
        },
    );
    task_id
}

fn set_up_region(state: &ResourceExplorer2State, region_name: &str, view_name: &str, aggregator: bool) -> RegionOutcome {
    let index_result = (|| -> Result<Index, LawsError> {
        let mut index = match active_index(state, region_name) {
            Some(index) => index,
            None => create_index(state, region_name, Tags::new())?,
        };
        if aggregator && index.index_type != "AGGREGATOR" {
            index = update_index_type(state, &index.arn, "AGGREGATOR")?;
        }
        Ok(index)
    })();
    let index = match index_result {
        Ok(index) => index,
        Err(error) => {
            return RegionOutcome {
                region: region_name.to_owned(),
                index: Some(SetupOutcome::failed(&error)),
                view: None,
            }
        }
    };
    let index_outcome = SetupOutcome::succeeded(Some(index.arn));

    let view_outcome = match create_view(
        state,
        region_name,
        Some(view_name),
        None,
        None,
        Some(vec![SUPPORTS_TAGS.to_owned()]),
        Tags::new(),
    ) {
        Ok(view) => {
            let has_default = state.default_views.contains_key(region_name);
            if !has_default {
                state
                    .default_views
                    .insert(region_name.to_owned(), view.view_arn.clone());
            }
            SetupOutcome::succeeded(Some(view.view_arn))
        }
        Err(error) => SetupOutcome::failed(&error),
    };
    RegionOutcome {
        region: region_name.to_owned(),
        index: Some(index_outcome),
        view: Some(view_outcome),
    }
}

fn create_resource_explorer_setup_op(
    state: &ResourceExplorer2State,
    body: &Value,
) -> Result<Value, LawsError> {
    let region_list = string_array(body, "RegionList");
    if region_list.is_empty() {
        return Err(validation("RegionList must contain at least one Region."));
    }
    validate_setup_regions(&region_list, "RegionList")?;
    let aggregators = string_array(body, "AggregatorRegions");
    if aggregators.len() > MAX_AGGREGATOR_REGIONS {
        return Err(validation(format!(
            "AggregatorRegions accepts at most {MAX_AGGREGATOR_REGIONS} Region."
        )));
    }
    validate_setup_regions(&aggregators, "AggregatorRegions")?;
    for aggregator in &aggregators {
        if !region_list.contains(aggregator) {
            return Err(validation(format!(
                "AggregatorRegions entry {aggregator} must also appear in RegionList."
            )));
        }
    }
    let view_name = opt_text(body, "ViewName");
    let name_for_error = view_name.clone().unwrap_or_else(|| "null".to_owned());
    let Some(view_name) = view_name.filter(|name| valid_view_name(name)) else {
        return Err(validation(format!(
            "View name must match [a-zA-Z0-9-] and be 1-64 characters: {name_for_error}"
        )));
    };
    let outcomes: Vec<RegionOutcome> = region_list
        .iter()
        .map(|region_name| {
            set_up_region(
                state,
                region_name,
                &view_name,
                aggregators.iter().any(|a| a == region_name),
            )
        })
        .collect();
    Ok(json!({ "TaskId": record_task(state, outcomes) }))
}

fn tear_down_region(state: &ResourceExplorer2State, region_name: &str) -> RegionOutcome {
    let views: Vec<String> = state
        .views
        .iter()
        .filter(|entry| arn_region(&entry.value().view_arn) == region_name)
        .map(|entry| entry.value().view_arn.clone())
        .collect();
    for view_arn in views {
        let _ = delete_view(state, &view_arn);
    }
    let view_outcome = SetupOutcome::succeeded(None);
    let Some(index) = active_index(state, region_name) else {
        return RegionOutcome {
            region: region_name.to_owned(),
            index: Some(SetupOutcome {
                status: "FAILED".to_owned(),
                arn: None,
                error_code: Some("ResourceNotFoundException".to_owned()),
                error_message: Some(format!("No index found for region: {region_name}")),
            }),
            view: Some(view_outcome),
        };
    };
    let index_outcome = match delete_index(state, &index.arn) {
        Ok(_) => SetupOutcome::succeeded(Some(index.arn)),
        Err(error) => SetupOutcome::failed(&error),
    };
    RegionOutcome {
        region: region_name.to_owned(),
        index: Some(index_outcome),
        view: Some(view_outcome),
    }
}

fn delete_resource_explorer_setup_op(
    state: &ResourceExplorer2State,
    body: &Value,
) -> Result<Value, LawsError> {
    let delete_in_all_regions = match body.get("DeleteInAllRegions") {
        None => None,
        Some(Value::Null) => None,
        Some(value) => Some(match value {
            Value::Bool(flag) => *flag,
            Value::String(text) => text.trim() == "true",
            Value::Number(number) => number.as_i64().is_some_and(|n| n != 0),
            _ => false,
        }),
    };
    let all_regions = delete_in_all_regions == Some(true);
    let region_list = string_array(body, "RegionList");
    let has_region_list = !region_list.is_empty();
    if all_regions && has_region_list {
        return Err(validation(
            "RegionList must not be provided when DeleteInAllRegions is true.",
        ));
    }
    if !all_regions && !has_region_list {
        return Err(validation(
            "Provide either RegionList or DeleteInAllRegions.",
        ));
    }
    let regions: Vec<String> = if all_regions {
        let mut seen = HashSet::new();
        active_indexes(state, None, None)
            .into_iter()
            .map(|index| index.region)
            .filter(|region_name| seen.insert(region_name.clone()))
            .collect()
    } else {
        validate_setup_regions(&region_list, "RegionList")?;
        region_list
    };
    let outcomes: Vec<RegionOutcome> = regions
        .iter()
        .map(|region_name| tear_down_region(state, region_name))
        .collect();
    Ok(json!({ "TaskId": record_task(state, outcomes) }))
}

fn stored_index_node(state: &ResourceExplorer2State, arn: Option<&str>) -> Option<Value> {
    let arn = arn?;
    state.indexes.get(arn).map(|entry| index_node(entry.value()))
}

fn stored_view_node(state: &ResourceExplorer2State, arn: Option<&str>) -> Option<Value> {
    let arn = arn?;
    state.views.get(arn).map(|entry| build_view_node(entry.value()))
}

fn setup_status_node(outcome: &SetupOutcome, resource_field: &str, resource: Option<Value>) -> Value {
    let mut node = serde_json::Map::new();
    node.insert("Status".to_owned(), json!(outcome.status));
    if let Some(resource) = resource {
        node.insert(resource_field.to_owned(), resource);
    }
    if let Some(code) = &outcome.error_code {
        node.insert(
            "ErrorDetails".to_owned(),
            json!({
                "Code": code,
                "Message": outcome.error_message,
            }),
        );
    }
    Value::Object(node)
}

fn get_resource_explorer_setup_op(
    state: &ResourceExplorer2State,
    body: &Value,
) -> Result<Value, LawsError> {
    let Some(task_id) = opt_text(body, "TaskId") else {
        return Err(validation("TaskId is required"));
    };
    let Some(task) = state.setup_tasks.get(&task_id).map(|entry| entry.value().clone()) else {
        return Err(not_found(format!("Setup task not found: {task_id}")));
    };
    let max_results = validated_max_results(body, MAX_RESULTS_INDEXES)?;
    let next_token = opt_text(body, "NextToken");
    let (page, next) = paginate(task.regions, max_results, next_token.as_deref(), 100)?;
    let nodes: Vec<Value> = page
        .iter()
        .map(|outcome| {
            let mut node = serde_json::Map::new();
            node.insert("Region".to_owned(), json!(outcome.region));
            if let Some(index) = &outcome.index {
                let resource = stored_index_node(state, index.arn.as_deref());
                node.insert(
                    "Index".to_owned(),
                    setup_status_node(index, "Index", resource),
                );
            }
            if let Some(view) = &outcome.view {
                let resource = stored_view_node(state, view.arn.as_deref());
                node.insert(
                    "View".to_owned(),
                    setup_status_node(view, "View", resource),
                );
            }
            Value::Object(node)
        })
        .collect();
    let mut response = json!({ "Regions": nodes });
    if let Some(next) = next {
        response["NextToken"] = json!(next);
    }
    Ok(response)
}

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

fn list_tags(state: &ResourceExplorer2State, arn: &str) -> Result<Tags, LawsError> {
    if let Some(view) = state.views.get(arn) {
        return Ok(view.value().tags.clone());
    }
    if let Some(index) = state.indexes.get(arn) {
        return Ok(index.value().tags.clone());
    }
    Err(not_found(format!("Resource not found: {arn}")))
}

fn tag_resource(state: &ResourceExplorer2State, arn: &str, incoming: Tags) -> Result<(), LawsError> {
    if state.views.contains_key(arn) {
        let mut view = state
            .views
            .get(arn)
            .map(|entry| entry.value().clone())
            .expect("checked present");
        view.tags.extend(incoming);
        state.views.insert(arn.to_owned(), view);
        return Ok(());
    }
    if state.indexes.contains_key(arn) {
        let mut index = state
            .indexes
            .get(arn)
            .map(|entry| entry.value().clone())
            .expect("checked present");
        index.tags.extend(incoming);
        state.indexes.insert(arn.to_owned(), index);
        return Ok(());
    }
    Err(not_found(format!("Resource not found: {arn}")))
}

fn untag_resource(
    state: &ResourceExplorer2State,
    arn: &str,
    keys: &[String],
) -> Result<(), LawsError> {
    if state.views.contains_key(arn) {
        let mut view = state
            .views
            .get(arn)
            .map(|entry| entry.value().clone())
            .expect("checked present");
        view.tags.retain(|key, _| !keys.contains(key));
        state.views.insert(arn.to_owned(), view);
        return Ok(());
    }
    if state.indexes.contains_key(arn) {
        let mut index = state
            .indexes
            .get(arn)
            .map(|entry| entry.value().clone())
            .expect("checked present");
        index.tags.retain(|key, _| !keys.contains(key));
        state.indexes.insert(arn.to_owned(), index);
        return Ok(());
    }
    Err(not_found(format!("Resource not found: {arn}")))
}

fn is_resource_explorer_arn(arn: &str) -> bool {
    arn.split(':').nth(2) == Some("resource-explorer-2")
}

/// Entry point for the root `GET /tags/{arn}` handler in `backup`.
pub fn list_tags_for(arn: &str) -> Option<Result<Value, LawsError>> {
    if !is_resource_explorer_arn(arn) {
        return None;
    }
    let state = SHARED.get()?;
    Some(list_tags(state, arn).map(|tags| json!({ "tags": tags })))
}

/// Entry point for the root `POST /tags/{arn}` handler in `backup`.
pub fn tag_for_arn(arn: &str, body: &Value) -> Option<Result<Value, LawsError>> {
    if !is_resource_explorer_arn(arn) {
        return None;
    }
    let state = SHARED.get()?;
    let incoming = body
        .get("tags")
        .filter(|value| !value.is_null())
        .map(tags::from_map)
        .unwrap_or_default();
    Some(tag_resource(state, arn, incoming).map(|_| json!({})))
}

/// Entry point for the root `DELETE /tags/{arn}` handler in `oam`.
pub fn untag_for_arn(arn: &str, keys: &[String]) -> Option<Result<Value, LawsError>> {
    if !is_resource_explorer_arn(arn) {
        return None;
    }
    let state = SHARED.get()?;
    Some(untag_resource(state, arn, keys).map(|_| json!({})))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> ResourceExplorer2State {
        ResourceExplorer2State::new(&None, Arc::new(ResourceGroupsTaggingState::default()))
    }

    fn tag_mapping(state: &ResourceExplorer2State, arn: &str, pairs: &[(&str, &str)]) {
        let mut map = Tags::new();
        for (key, value) in pairs {
            map.insert((*key).to_owned(), (*value).to_owned());
        }
        state.tagging.mappings.insert(arn.to_owned(), map);
    }

    fn error_code(error: &LawsError) -> &str {
        error.error_code()
    }

    fn arns(body: &Value) -> Vec<String> {
        body["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["Arn"].as_str().unwrap().to_owned())
            .collect()
    }

    fn create_view_with_defaults(
        state: &ResourceExplorer2State,
        region_name: &str,
        name: &str,
        filter: Option<&str>,
        with_tags: bool,
    ) -> String {
        let included = if with_tags {
            Some(vec!["tags".to_owned()])
        } else {
            Some(Vec::new())
        };
        create_view(
            state,
            region_name,
            Some(name),
            None,
            filter.map(str::to_owned),
            included,
            Tags::new(),
        )
        .unwrap()
        .view_arn
    }

    #[test]
    fn index_lifecycle_and_conflict() {
        let state = fresh();
        let created = create_index_op(&state, "eu-west-1", &json!({})).unwrap();
        let arn = created["Arn"].as_str().unwrap().to_owned();
        assert!(arn.starts_with("arn:aws:resource-explorer-2:eu-west-1:"));
        assert_eq!(created["State"], "CREATING");

        let duplicate = create_index_op(&state, "eu-west-1", &json!({})).unwrap_err();
        assert_eq!(error_code(&duplicate), "ConflictException");
        assert_eq!(
            duplicate.to_string(),
            "An index already exists for region: eu-west-1"
        );

        let described = get_index_op(&state, "eu-west-1").unwrap();
        assert_eq!(described["Arn"], json!(arn));
        assert_eq!(described["Type"], "LOCAL");
        assert_eq!(described["State"], "ACTIVE");

        let deleted = delete_index_op(&state, &json!({ "Arn": arn })).unwrap();
        assert_eq!(deleted["State"], "DELETED");
        let missing = get_index_op(&state, "eu-west-1").unwrap_err();
        assert_eq!(error_code(&missing), "ResourceNotFoundException");
        assert_eq!(missing.to_string(), "No index found for region: eu-west-1");
    }

    #[test]
    fn aggregator_index_is_unique() {
        let state = fresh();
        let first = create_index_op(&state, "eu-west-1", &json!({})).unwrap()["Arn"]
            .as_str()
            .unwrap()
            .to_owned();
        let second = create_index_op(&state, "us-west-2", &json!({})).unwrap()["Arn"]
            .as_str()
            .unwrap()
            .to_owned();
        let updated = update_index_type_op(
            &state,
            &json!({ "Arn": first, "Type": "AGGREGATOR" }),
        )
        .unwrap();
        assert_eq!(updated["Type"], "AGGREGATOR");

        let refused = update_index_type_op(
            &state,
            &json!({ "Arn": second, "Type": "AGGREGATOR" }),
        )
        .unwrap_err();
        assert_eq!(error_code(&refused), "ConflictException");
        assert_eq!(
            refused.to_string(),
            "You already have an AGGREGATOR index in a different AWS Region. Only one aggregator index is allowed per account."
        );
        // The refused index keeps its type.
        let unchanged = get_index_op(&state, "us-west-2").unwrap();
        assert_eq!(unchanged["Type"], "LOCAL");
    }

    #[test]
    fn view_default_lifecycle() {
        let state = fresh();
        create_index_op(&state, "eu-west-1", &json!({})).unwrap();
        let created = create_view_op(
            &state,
            "eu-west-1",
            &json!({
                "ViewName": "smoke-view",
                "IncludedProperties": [{ "Name": "tags" }],
            }),
        )
        .unwrap();
        let view_arn = created["View"]["ViewArn"].as_str().unwrap().to_owned();
        assert_eq!(created["View"]["ViewName"], "smoke-view");
        assert_eq!(get_default_view_op(&state, "eu-west-1").unwrap().get("ViewArn"), None);

        associate_default_view_op(&state, "eu-west-1", &json!({ "ViewArn": view_arn })).unwrap();
        assert_eq!(
            get_default_view_op(&state, "eu-west-1").unwrap()["ViewArn"],
            json!(view_arn)
        );

        let updated = update_view_op(
            &state,
            &json!({
                "ViewArn": view_arn,
                "Filters": { "FilterString": "service:ec2" },
                "IncludedProperties": [{ "Name": "tags" }],
            }),
        )
        .unwrap();
        assert_eq!(updated["View"]["Filters"]["FilterString"], "service:ec2");

        let listed = list_views_op(&state, "eu-west-1", &json!({})).unwrap();
        assert_eq!(listed["Views"], json!([view_arn]));
        let batch = batch_get_view_op(
            &state,
            &json!({ "ViewArns": [view_arn, "arn:aws:resource-explorer-2:eu-west-1:000000000000:view/missing/1"] }),
        )
        .unwrap();
        assert_eq!(batch["Views"].as_array().unwrap().len(), 1);
        assert_eq!(batch["Errors"].as_array().unwrap().len(), 1);

        let duplicate = create_view_op(
            &state,
            "eu-west-1",
            &json!({ "ViewName": "smoke-view", "IncludedProperties": [] }),
        )
        .unwrap_err();
        assert_eq!(error_code(&duplicate), "ConflictException");
        assert_eq!(
            duplicate.to_string(),
            "A view with the name smoke-view already exists in this AWS Region."
        );

        delete_view_op(&state, &json!({ "ViewArn": view_arn })).unwrap();
        assert_eq!(get_default_view_op(&state, "eu-west-1").unwrap().get("ViewArn"), None);
        let missing = get_view_op(&state, &json!({ "ViewArn": view_arn })).unwrap_err();
        assert_eq!(error_code(&missing), "ResourceNotFoundException");
        assert_eq!(missing.to_string(), format!("View not found: {view_arn}"));
    }

    #[test]
    fn search_without_default_view_is_unauthorized() {
        let state = fresh();
        let refused = search_op(&state, "ap-south-1", &json!({ "QueryString": "service:sqs" }))
            .unwrap_err();
        assert_eq!(error_code(&refused), "UnauthorizedException");
        assert_eq!(
            refused.to_string(),
            "No default view is configured for region ap-south-1 and no view was specified."
        );
        let list_refused = list_resources_op(&state, "ap-south-1", &json!({})).unwrap_err();
        assert_eq!(error_code(&list_refused), "UnauthorizedException");
    }

    fn search_arns(state: &ResourceExplorer2State, query: &str, view_arn: Option<&str>) -> Vec<String> {
        let mut body = json!({ "QueryString": query });
        if let Some(view_arn) = view_arn {
            body["ViewArn"] = json!(view_arn);
        }
        arns(&search_op(state, region(), &body).unwrap())
    }

    #[test]
    fn search_respects_query_and_view_filters() {
        let state = fresh();
        let queue = "arn:aws:sqs:us-east-1:000000000000:orders";
        let topic = "arn:aws:sns:us-east-1:000000000000:alerts";
        let instance = "arn:aws:ec2:us-east-1:000000000000:instance/i-123";
        let app = "arn:aws:resource-groups:us-east-1:000000000000:group/MyApp/abcdef";
        tag_mapping(&state, queue, &[("env", "prod"), ("team", "payments")]);
        tag_mapping(&state, topic, &[("env", "dev"), ("team", "alerts")]);
        tag_mapping(&state, instance, &[("env", "prod"), ("team", "payments")]);
        tag_mapping(
            &state,
            app,
            &[("awsApplication", "arn:aws:resource-groups:us-east-1:000000000000:group/MyApp/abcdef")],
        );

        // Every filter kind, plain and negated.
        assert_eq!(search_arns(&state, "service:sqs", None), vec![queue]);
        assert_eq!(search_arns(&state, "service:sqs,sns", None), vec![topic, queue]);
        assert_eq!(search_arns(&state, "-service:sqs", None).len(), 3);
        assert_eq!(search_arns(&state, "region:us-west-2", None).len(), 0);
        assert_eq!(search_arns(&state, "-region:us-west-2", None).len(), 4);
        assert_eq!(search_arns(&state, "resourcetype:ec2:instance", None), vec![instance]);
        assert_eq!(search_arns(&state, "resourcetype:sqs:queue", None), vec![queue]);
        assert_eq!(search_arns(&state, "resourcetype.supports:tags", None).len(), 4);
        assert_eq!(search_arns(&state, "resourcetype.supports:none", None).len(), 0);
        assert_eq!(search_arns(&state, "accountid:000000000000", None).len(), 4);
        assert_eq!(search_arns(&state, "accountid:999999999999", None).len(), 0);
        assert_eq!(search_arns(&state, &format!("id:{queue}"), None), vec![queue]);
        assert_eq!(search_arns(&state, "id:arn:aws:sqs*", None), vec![queue]);
        assert_eq!(
            search_arns(&state, "tag:env=prod", None),
            vec![instance, queue]
        );
        assert_eq!(search_arns(&state, "-tag:env=prod", None), vec![app, topic]);
        assert_eq!(search_arns(&state, "tag:all", None).len(), 4);
        assert_eq!(search_arns(&state, "tag:env=missing", None).len(), 0);
        assert_eq!(search_arns(&state, "tag.key:team", None).len(), 3);
        assert_eq!(search_arns(&state, "tag.key:env -tag:env=dev", None), vec![instance, queue]);
        assert_eq!(search_arns(&state, "tag.value:pay*", None), vec![instance, queue]);
        assert_eq!(search_arns(&state, "application:MyApp", None), vec![app]);
        assert_eq!(search_arns(&state, "application:Other", None).len(), 0);
        assert_eq!(search_arns(&state, "keyword:orders", None).len(), 0);
        assert_eq!(search_arns(&state, "alerts", None), vec![topic]);
        assert_eq!(search_arns(&state, "-alerts", None).len(), 3);
        assert_eq!(search_arns(&state, "orders alerts", None), vec![topic, queue]);
        assert_eq!(search_arns(&state, "tag:all -service:sqs", None).len(), 3);

        // With a view filter: the view narrows to sqs, and a conflicting
        // request query returns nothing.
        let sqs_view = create_view_with_defaults(&state, region(), "sqs-only", Some("service:sqs"), true);
        assert_eq!(search_arns(&state, "", Some(&sqs_view)), vec![queue]);
        assert_eq!(search_arns(&state, "service:sns", Some(&sqs_view)).len(), 0);
        assert_eq!(search_arns(&state, "-service:sqs", Some(&sqs_view)).len(), 0);
        assert_eq!(search_arns(&state, "tag:env=prod", Some(&sqs_view)), vec![queue]);

        // The default view sees everything with tags included.
        let default_result = search_op(&state, region(), &json!({ "QueryString": "service:sqs" })).unwrap();
        assert_eq!(default_result["Count"]["TotalResources"], 1);
        assert_eq!(default_result["Count"]["Complete"], true);
        assert_eq!(default_result["Resources"][0]["Properties"][0]["Name"], "tags");

        // Paging visits each match once, sorted by ARN.
        let first = search_op(
            &state,
            region(),
            &json!({ "QueryString": "tag:env=prod", "MaxResults": 1 }),
        )
        .unwrap();
        assert_eq!(first["Resources"].as_array().unwrap().len(), 1);
        let token = first["NextToken"].as_str().unwrap().to_owned();
        let second = search_op(
            &state,
            region(),
            &json!({ "QueryString": "tag:env=prod", "MaxResults": 1, "NextToken": token }),
        )
        .unwrap();
        assert_eq!(second["Resources"].as_array().unwrap().len(), 1);
        assert_eq!(second.get("NextToken"), None);
        let mut seen = arns(&first);
        seen.extend(arns(&second));
        assert_eq!(seen, vec![instance.to_owned(), queue.to_owned()]);

        // A view without tag data rejects tag filters.
        let plain_view = create_view_with_defaults(&state, region(), "no-tags", None, false);
        let refused = search_op(
            &state,
            region(),
            &json!({ "QueryString": "tag:env=prod", "ViewArn": plain_view }),
        )
        .unwrap_err();
        assert_eq!(error_code(&refused), "ValidationException");
        assert!(refused.to_string().contains("does not include tag data"));

        // ListResources accepts only filter prefixes.
        let keyword_only = list_resources_op(
            &state,
            region(),
            &json!({ "Filters": { "FilterString": "free text" } }),
        )
        .unwrap_err();
        assert_eq!(error_code(&keyword_only), "ValidationException");
        let listed = list_resources_op(
            &state,
            region(),
            &json!({ "Filters": { "FilterString": "service:sqs" } }),
        )
        .unwrap();
        assert_eq!(arns(&listed), vec![queue]);
    }

    #[test]
    fn query_parser_handles_wildcards_quotes_escapes_and_negation() {
        let parsed = parse_query("service:ec2,ecs -region:us-west-2 tag.key:comma\\,literal \"my -key\" -tag:env=prod");
        assert_eq!(parsed.filters.len(), 4);
        assert_eq!(parsed.filters[0].attribute, FilterAttribute::Service);
        assert_eq!(parsed.filters[0].values.len(), 2);
        assert_eq!(parsed.filters[0].values[0].value, "ec2");
        assert!(!parsed.filters[0].negated);
        assert!(parsed.filters[1].negated);
        assert_eq!(parsed.filters[1].attribute, FilterAttribute::Region);
        assert_eq!(parsed.filters[2].attribute, FilterAttribute::TagKey);
        assert_eq!(parsed.filters[2].values[0].value, "comma,literal");

        assert_eq!(parsed.filters[3].attribute, FilterAttribute::Tag);
        assert_eq!(parsed.filters[3].values[0].value, "env=prod");
        assert!(parsed.filters[3].negated);

        assert_eq!(parsed.keywords.len(), 1);
        assert_eq!(parsed.keywords[0].value, "my -key");
        assert!(!parsed.keywords[0].negated);

        let wildcard = parse_query("region:us-east-*");
        assert!(wildcard.filters[0].values[0].prefix_match);
        assert_eq!(wildcard.filters[0].values[0].value, "us-east-");

        let escaped_star = parse_query("tag.value:a\\*");
        assert!(!escaped_star.filters[0].values[0].prefix_match);
        assert_eq!(escaped_star.filters[0].values[0].value, "a*");

        assert!(parse_query("   ").filters.is_empty());
        assert!(parse_filter_only("service:ec2").is_ok());
        assert!(parse_filter_only("service:ec2 free").is_err());
    }

    #[test]
    fn tags_round_trip_on_indexes_and_views() {
        let state = fresh();
        let index_arn = create_index_op(&state, "eu-west-1", &json!({ "Tags": { "env": "test" } }))
            .unwrap()["Arn"]
            .as_str()
            .unwrap()
            .to_owned();
        let view_arn = create_view_with_defaults(&state, "eu-west-1", "tagged", None, true);
        let mut incoming = Tags::new();
        incoming.insert("team".to_owned(), "core".to_owned());
        tag_resource(&state, &view_arn, incoming.clone()).unwrap();
        assert_eq!(list_tags(&state, &view_arn).unwrap().get("team").map(String::as_str), Some("core"));
        assert_eq!(
            get_view_op(&state, &json!({ "ViewArn": view_arn })).unwrap()["Tags"]["team"],
            "core"
        );
        assert_eq!(list_tags(&state, &index_arn).unwrap()["env"], "test");
        assert_eq!(get_index_op(&state, "eu-west-1").unwrap()["Tags"]["env"], "test");

        untag_resource(&state, &view_arn, &["team".to_owned()]).unwrap();
        assert!(list_tags(&state, &view_arn).unwrap().is_empty());

        let missing = list_tags(&state, "arn:aws:resource-explorer-2:eu-west-1:000000000000:index/absent")
            .unwrap_err();
        assert_eq!(error_code(&missing), "ResourceNotFoundException");
        assert_eq!(
            missing.to_string(),
            "Resource not found: arn:aws:resource-explorer-2:eu-west-1:000000000000:index/absent"
        );
    }

    #[test]
    fn setup_creates_and_deletes_regions() {
        let state = fresh();
        let created = create_resource_explorer_setup_op(
            &state,
            &json!({
                "RegionList": ["eu-west-1", "us-west-2"],
                "ViewName": "setup-view",
                "AggregatorRegions": ["eu-west-1"],
            }),
        )
        .unwrap();
        let task_id = created["TaskId"].as_str().unwrap().to_owned();
        let described = get_resource_explorer_setup_op(
            &state,
            &json!({ "TaskId": task_id }),
        )
        .unwrap();
        let regions = described["Regions"].as_array().unwrap();
        assert_eq!(regions.len(), 2);
        assert_eq!(regions[0]["Region"], "eu-west-1");
        assert_eq!(regions[0]["Index"]["Status"], "SUCCEEDED");
        assert_eq!(regions[0]["Index"]["Index"]["Type"], "AGGREGATOR");
        assert_eq!(regions[0]["View"]["Status"], "SUCCEEDED");
        assert_eq!(regions[1]["Index"]["Index"]["Type"], "LOCAL");

        let deleted = delete_resource_explorer_setup_op(
            &state,
            &json!({ "DeleteInAllRegions": true }),
        )
        .unwrap();
        let delete_task = deleted["TaskId"].as_str().unwrap().to_owned();
        let outcome = get_resource_explorer_setup_op(
            &state,
            &json!({ "TaskId": delete_task }),
        )
        .unwrap();
        let regions = outcome["Regions"].as_array().unwrap();
        assert_eq!(regions.len(), 2);
        for entry in regions {
            assert_eq!(entry["Index"]["Status"], "SUCCEEDED");
            assert_eq!(entry["View"]["Status"], "SUCCEEDED");
            assert_eq!(entry["View"].get("View"), None);
        }
        assert_eq!(get_index_op(&state, "eu-west-1").unwrap_err().error_code(), "ResourceNotFoundException");

        let empty = create_resource_explorer_setup_op(&state, &json!({})).unwrap_err();
        assert_eq!(empty.to_string(), "RegionList must contain at least one Region.");
        let two_aggregators = create_resource_explorer_setup_op(
            &state,
            &json!({
                "RegionList": ["eu-west-1", "us-west-2"],
                "ViewName": "setup-view",
                "AggregatorRegions": ["eu-west-1", "us-west-2"],
            }),
        )
        .unwrap_err();
        assert_eq!(two_aggregators.to_string(), "AggregatorRegions accepts at most 1 Region.");
        let outside = create_resource_explorer_setup_op(
            &state,
            &json!({
                "RegionList": ["eu-west-1"],
                "ViewName": "setup-view",
                "AggregatorRegions": ["us-west-2"],
            }),
        )
        .unwrap_err();
        assert_eq!(
            outside.to_string(),
            "AggregatorRegions entry us-west-2 must also appear in RegionList."
        );
    }

    #[test]
    fn managed_and_service_reads() {
        let state = fresh();
        let managed = list_managed_views_op(&state, "us-east-1", &json!({})).unwrap();
        let managed_arn = managed["ManagedViews"][0].as_str().unwrap().to_owned();
        assert_eq!(
            managed_arn,
            crate::services::observabilityadmin::managed_view_arn("us-east-1")
        );
        let filtered = list_managed_views_op(
            &state,
            "us-east-1",
            &json!({ "ServicePrincipal": "other.amazonaws.com" }),
        )
        .unwrap();
        assert!(filtered["ManagedViews"].as_array().unwrap().is_empty());

        let view = get_managed_view_op(&json!({ "ManagedViewArn": managed_arn })).unwrap();
        assert_eq!(
            view["ManagedView"]["ManagedViewName"],
            crate::services::observabilityadmin::MANAGED_VIEW_NAME
        );
        assert_eq!(
            view["ManagedView"]["TrustedService"],
            "telemetry-enablement.observabilityadmin.amazonaws.com"
        );
        let missing = get_managed_view_op(&json!({
            "ManagedViewArn": "arn:aws:resource-explorer-2:us-east-1:000000000000:managed-view/other/1"
        }))
        .unwrap_err();
        assert_eq!(missing.error_code(), "ResourceNotFoundException");

        assert!(list_service_views_op(&state, &json!({})).unwrap()["ServiceViews"].as_array().unwrap().is_empty());
        assert_eq!(
            get_service_view_op(&json!({ "ServiceViewArn": "arn:x" })).unwrap_err().to_string(),
            "Service view not found: arn:x"
        );
        assert!(list_streaming_access_for_services_op(&state, &json!({}))
            .unwrap()["StreamingAccessForServices"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(
            get_account_level_service_configuration_op().unwrap()["OrgConfiguration"]["AWSServiceAccessStatus"],
            "DISABLED"
        );

        let index_arn = create_index_op(&state, "eu-west-1", &json!({})).unwrap()["Arn"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(get_service_index_op(&state, "eu-west-1").unwrap()["Arn"], index_arn);
        let service_indexes = list_service_indexes_op(&state, &json!({ "Regions": ["eu-west-1"] })).unwrap();
        assert_eq!(service_indexes["Indexes"].as_array().unwrap().len(), 1);

        let members = list_indexes_for_members_op(
            &state,
            &json!({ "AccountIdList": ["000000000000"] }),
        )
        .unwrap();
        assert!(members["Indexes"].as_array().unwrap().iter().any(|index| {
            index["Arn"] == index_arn && index["AccountId"] == "000000000000"
        }));
        let other_members = list_indexes_for_members_op(
            &state,
            &json!({ "AccountIdList": ["999999999999"] }),
        )
        .unwrap();
        assert!(other_members["Indexes"].as_array().unwrap().is_empty());
        assert_eq!(
            list_indexes_for_members_op(&state, &json!({})).unwrap_err().to_string(),
            "AccountIdList is required"
        );
    }
}
