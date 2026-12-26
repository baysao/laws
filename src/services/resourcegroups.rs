//! AWS Resource Groups: groups of capacity reservations, and groups defined by
//! a tag query.
//!
//! The paths (`/groups`, `/get-group`, ...) are also valid S3 bucket names, so
//! `protocol::signed_route` moves only requests signed for `resource-groups`
//! onto the internal prefix these routes live under.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::response::Response;
use axum::routing::post;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::{take_turn, PersistedDashMap, SqliteStore};
use crate::protocol::rest_json;
use crate::protocol::tags::{self, Tags};
use crate::services::resourcegroupstagging::{self, ResourceGroupsTaggingState};

const RESERVATION: &str = "AWS::EC2::CapacityReservation";
const POOL: &str = "AWS::EC2::CapacityReservationPool";
const GENERIC: &str = "AWS::ResourceGroups::Generic";
const ALL_SUPPORTED: &str = "AWS::AllSupported";

const MAX_PAGES: usize = 256;
const PAGE_IDLE: Duration = Duration::from_secs(15 * 60);

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct ResourceGroup {
    pub name: String,
    pub arn: String,
    pub description: Option<String>,
    pub tags: Tags,
    /// The tag query text. `None` for a capacity reservation pool.
    pub query: Option<String>,
    pub members: Vec<String>,
    /// Tells a group from an earlier one of the same name.
    pub generation: String,
}

/// The rest of a ListGroupResources listing, held for its next token.
struct Page {
    token: String,
    generation: String,
    filtered: bool,
    remaining: Vec<String>,
    last_read: Instant,
}

#[derive(Default)]
pub struct ResourceGroupsState {
    groups: PersistedDashMap<ResourceGroup>,
    tagging: Arc<ResourceGroupsTaggingState>,
    turn: Mutex<()>,
    pages: Mutex<Vec<Page>>,
}

impl ResourceGroupsState {
    pub fn new(db: &Option<Arc<SqliteStore>>, tagging: Arc<ResourceGroupsTaggingState>) -> Self {
        Self {
            groups: PersistedDashMap::new("resourcegroups_groups", db),
            tagging,
            ..Self::default()
        }
    }
}

type App = State<Arc<ResourceGroupsState>>;
type Reply = Result<Value, LawsError>;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<ResourceGroupsState>) -> axum::Router {
    let routes = axum::Router::new()
        .route("/groups", post(create_group_h))
        .route("/groups-list", post(list_groups_h))
        .route("/get-group", post(get_group_h))
        .route("/get-group-query", post(get_group_query_h))
        .route("/delete-group", post(delete_group_h))
        .route("/group-resources", post(group_resources_h))
        .route("/list-group-resources", post(list_group_resources_h))
        .with_state(state);
    axum::Router::new().nest("/_resource-groups", routes)
}

async fn create_group_h(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|request| create_group(&state, &request)))
}

async fn list_groups_h(
    State(state): App,
    Query(query): Query<Vec<(String, String)>>,
    body: Bytes,
) -> Response {
    let param = |name: &str| {
        let found = query.iter().find(|(key, _)| key == name);
        found.map(|(_, value)| value.as_str())
    };
    reply(
        parse(&body).and_then(|request| {
            list_groups(&state, &request, param("maxResults"), param("nextToken"))
        }),
    )
}

async fn get_group_h(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|request| get_group(&state, &request)))
}

async fn get_group_query_h(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|request| get_group_query(&state, &request)))
}

async fn delete_group_h(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|request| delete_group(&state, &request)))
}

async fn group_resources_h(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|request| group_resources(&state, &request)))
}

async fn list_group_resources_h(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|request| list_group_resources(&state, &request)))
}

fn reply(result: Reply) -> Response {
    match result {
        Ok(body) => rest_json::ok(body),
        Err(error) => rest_json::error_response(&error),
    }
}

fn parse(body: &Bytes) -> Reply {
    if body.trim_ascii().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body).map_err(|_| bad("The request must contain a JSON object."))
}

fn bad(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "BadRequestException",
        status: 400,
        message: message.into(),
    }
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn create_group(state: &ResourceGroupsState, request: &Value) -> Reply {
    check("CreateGroup", &CREATE_GROUP, request)?;
    let name = text(request, "Name")?;
    valid_name(name)?;
    if name.to_ascii_lowercase().starts_with("aws") {
        return Err(bad("Group names beginning with AWS are reserved."));
    }
    let queried = !request["ResourceQuery"].is_null();
    if queried && !request["Configuration"].is_null() {
        return Err(bad(
            "A resource group can contain either a Configuration or a ResourceQuery, but not both.",
        ));
    }
    let query = if queried {
        Some(resource_query(&request["ResourceQuery"])?)
    } else {
        check_configuration(&request["Configuration"])?;
        None
    };
    if ["Criticality", "Owner", "DisplayName"]
        .iter()
        .any(|field| !request[*field].is_null())
    {
        return Err(bad("Unsupported parameter for this operation"));
    }
    if request["Tags"].as_object().is_some_and(|t| t.len() > 50) {
        return Err(bad("Tags must be an object containing at most 50 entries."));
    }

    let _turn = take_turn(&state.turn);
    let key = key(name);
    if state.groups.contains_key(&key) {
        return Err(bad("A resource group with this name already exists."));
    }
    let group = ResourceGroup {
        name: name.to_string(),
        arn: arn(name),
        description: request["Description"].as_str().map(String::from),
        tags: tags::from_map(&request["Tags"]),
        query,
        members: Vec::new(),
        generation: uuid::Uuid::new_v4().to_string(),
    };
    state.groups.insert(key, group.clone());

    let mut response = json!({ "Group": metadata(&group), "Tags": group.tags });
    match &group.query {
        Some(query) => response["ResourceQuery"] = query_json(query),
        None => {
            response["GroupConfiguration"] = json!({
                "Configuration": [
                    { "Type": POOL },
                    { "Type": GENERIC, "Parameters": [
                        { "Name": "allowed-resource-types", "Values": [RESERVATION] }
                    ]},
                ],
                "Status": "UPDATE_COMPLETE",
            })
        }
    }
    Ok(response)
}

fn get_group(state: &ResourceGroupsState, request: &Value) -> Reply {
    check("GetGroup", &SELECT_GROUP, request)?;
    Ok(json!({ "Group": metadata(&selected(state, request)?) }))
}

fn get_group_query(state: &ResourceGroupsState, request: &Value) -> Reply {
    check("GetGroupQuery", &SELECT_GROUP, request)?;
    let group = selected(state, request)?;
    let query = group
        .query
        .as_deref()
        .ok_or_else(|| bad("The group is not defined by a resource query."))?;
    Ok(json!({
        "GroupQuery": { "GroupName": group.name, "ResourceQuery": query_json(query) }
    }))
}

fn delete_group(state: &ResourceGroupsState, request: &Value) -> Reply {
    check("DeleteGroup", &SELECT_GROUP, request)?;
    let _turn = take_turn(&state.turn);
    let group = selected(state, request)?;
    state.groups.remove(&key(&group.name));
    Ok(json!({ "Group": metadata(&group) }))
}

/// `max_results` and `next_token` are query-string members. The token names the
/// last group of the page before, so it stays valid while groups come and go.
fn list_groups(
    state: &ResourceGroupsState,
    request: &Value,
    max_results: Option<&str>,
    next_token: Option<&str>,
) -> Reply {
    check("ListGroups", &LIST_GROUPS, request)?;
    let limit = match max_results {
        None => 50,
        Some(value) => value
            .parse()
            .ok()
            .filter(|n| (1..=50).contains(n))
            .ok_or_else(|| bad("MaxResults must be between 1 and 50."))?,
    };
    let filters = request["Filters"].as_array().map_or(&[][..], Vec::as_slice);
    // The token carries the filters it was issued for, so other filters are
    // refused instead of answered from the middle of a different listing.
    let mut hasher = DefaultHasher::new();
    json!(filters).to_string().hash(&mut hasher);
    let scope = format!("{:x}/", hasher.finish());
    let after = match next_token.filter(|token| !token.is_empty()) {
        None => None,
        Some(token) => Some(group_after(token, &scope)?),
    };

    let mut matching = Vec::new();
    for entry in state.groups.iter() {
        let group = entry.value();
        if after.as_ref().is_none_or(|after| group.name > *after) && matches(group, filters)? {
            matching.push(group.clone());
        }
    }
    matching.sort_by(|a, b| a.name.cmp(&b.name));
    let more = matching.len() > limit;
    matching.truncate(limit);

    let identifiers: Vec<Value> = matching
        .iter()
        .map(|group| {
            let mut identifier = json!({ "GroupName": group.name, "GroupArn": group.arn });
            if let Some(description) = &group.description {
                identifier["Description"] = json!(description);
            }
            identifier
        })
        .collect();
    let mut response = json!({
        "GroupIdentifiers": identifiers,
        "Groups": matching.iter().map(metadata).collect::<Vec<_>>(),
    });
    if let Some(last) = matching.last().filter(|_| more) {
        response["NextToken"] = json!(STANDARD.encode(format!("{scope}{}", last.name)));
    }
    Ok(response)
}

fn group_after(token: &str, scope: &str) -> Result<String, LawsError> {
    let position = STANDARD
        .decode(token)
        .map_err(|_| bad("NextToken must be a base64 token."))?;
    String::from_utf8(position)
        .ok()
        .and_then(|position| position.strip_prefix(scope).map(String::from))
        .filter(|name| is_name(name, 300))
        .ok_or_else(|| bad("NextToken does not match this listing and its filters."))
}

fn matches(group: &ResourceGroup, filters: &[Value]) -> Result<bool, LawsError> {
    for filter in filters {
        let values = tags::names(&filter["Values"]);
        let has = |wanted: &str| values.iter().any(|value| value == wanted);
        let matched = match (filter["Name"].as_str(), &group.query) {
            (Some("resource-type"), Some(query)) => {
                parse_query(query)?.resource_types.iter().any(|t| has(t))
            }
            (Some("configuration-type"), None) => has(POOL) || has(GENERIC),
            // No stored group has an owner, a display name or a criticality.
            _ => false,
        };
        if !matched {
            return Ok(false);
        }
    }
    Ok(true)
}

fn group_resources(state: &ResourceGroupsState, request: &Value) -> Reply {
    check("GroupResources", &GROUP_RESOURCES, request)?;
    let _turn = take_turn(&state.turn);
    let mut group = selected(state, request)?;
    if group.query.is_some() {
        return Err(bad(
            "Resources cannot be added to a group that is defined by a resource query.",
        ));
    }
    let mut requested = tags::names(&request["ResourceArns"]);
    if requested.iter().any(|arn| arn.len() > 2048) {
        return Err(bad("ResourceArns must contain valid resource ARNs."));
    }
    let mut seen = std::collections::HashSet::new();
    requested.retain(|arn| seen.insert(arn.clone()));

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for arn in requested {
        match reservation_failure(&arn) {
            None => succeeded.push(arn),
            Some(code) => failed.push(json!({
                "ResourceArn": arn,
                "ErrorCode": code,
                "ErrorMessage": "The reservation identity or state does not allow membership.",
            })),
        }
    }
    for arn in &succeeded {
        if !group.members.contains(arn) {
            group.members.push(arn.clone());
        }
    }
    state.groups.insert(key(&group.name), group);
    Ok(json!({ "Succeeded": succeeded, "Failed": failed, "Pending": [] }))
}

/// Why `arn` cannot join a group, or `None` when it can.
fn reservation_failure(arn: &str) -> Option<&'static str> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let &[_, partition, service, arn_region, _, resource] = parts.as_slice() else {
        return Some("ResourceArnValidationException");
    };
    if partition != "aws" || service != "ec2" || !resource.starts_with("capacity-reservation/") {
        return Some("ResourceArnValidationException");
    }
    if arn_region != region() {
        return Some("ValidationException");
    }
    // laws' EC2 keeps no capacity reservations, so none can be found active.
    Some("ResourceGroupsValidationException")
}

fn list_group_resources(state: &ResourceGroupsState, request: &Value) -> Reply {
    check("ListGroupResources", &LIST_GROUP_RESOURCES, request)?;
    let group = selected(state, request)?;
    let filters = request["Filters"].as_array().map_or(&[][..], Vec::as_slice);
    let members = match &group.query {
        Some(query) => {
            if !filters.is_empty() {
                return Err(bad(
                    "Filters are not supported for a group that is defined by a resource query.",
                ));
            }
            // Only ARNs tagged through the Resource Groups Tagging API are seen:
            // tags set in a service's own create call are not indexed (DEBT-001).
            resourcegroupstagging::tagged_arns(&state.tagging, &parse_query(query)?.tag_filters)
        }
        None => {
            check_resource_filter(filters)?;
            group.members.clone()
        }
    };
    let limit = request["MaxResults"].as_u64().unwrap_or(50) as usize;
    let filtered = !filters.is_empty();

    let mut pages = state.pages.lock().unwrap_or_else(|e| e.into_inner());
    pages.retain(|page| page.last_read.elapsed() < PAGE_IDLE);
    let mut listed = match request["NextToken"].as_str() {
        None => members,
        Some(token) => {
            let page = pages
                .iter()
                .position(|page| {
                    page.token == token
                        && page.generation == group.generation
                        && page.filtered == filtered
                })
                .ok_or_else(|| {
                    bad("NextToken does not match this group and filter, or has expired.")
                })?;
            // Kept for a retry, as the most recently read page.
            let mut page = pages.remove(page);
            page.last_read = Instant::now();
            let mut remaining = page.remaining.clone();
            pages.push(page);
            remaining.retain(|arn| members.contains(arn));
            remaining
        }
    };
    let remaining = listed.split_off(limit.min(listed.len()));

    let identifiers: Vec<Value> = listed
        .iter()
        .map(|arn| match group.query {
            Some(_) => json!({ "ResourceArn": arn }),
            None => json!({ "ResourceArn": arn, "ResourceType": RESERVATION }),
        })
        .collect();
    let resources: Vec<Value> = identifiers
        .iter()
        .map(|identifier| json!({ "Identifier": identifier }))
        .collect();
    let mut response = json!({ "ResourceIdentifiers": identifiers, "Resources": resources });
    if !remaining.is_empty() {
        if pages.len() >= MAX_PAGES {
            pages.remove(0);
        }
        let token = STANDARD.encode(uuid::Uuid::new_v4().to_string());
        response["NextToken"] = json!(token);
        pages.push(Page {
            token,
            generation: group.generation,
            filtered,
            remaining,
            last_read: Instant::now(),
        });
    }
    Ok(response)
}

fn check_resource_filter(filters: &[Value]) -> Result<(), LawsError> {
    match filters {
        [] => Ok(()),
        [filter] => {
            let values = tags::names(&filter["Values"]);
            if values.iter().any(|value| value != RESERVATION) {
                return Err(bad(
                    "The resource type is not allowed by the group configuration.",
                ));
            }
            Ok(())
        }
        _ => Err(bad("Only one resource-type filter is supported.")),
    }
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

fn key(name: &str) -> String {
    format!("{}::{name}", region())
}

fn arn(name: &str) -> String {
    format!(
        "arn:aws:resource-groups:{}:{}:group/{name}",
        region(),
        account_id()
    )
}

fn metadata(group: &ResourceGroup) -> Value {
    let mut result = json!({ "GroupArn": group.arn, "Name": group.name });
    if let Some(description) = &group.description {
        result["Description"] = json!(description);
    }
    result
}

fn query_json(query: &str) -> Value {
    json!({ "Type": "TAG_FILTERS_1_0", "Query": query })
}

/// The group that `Group` (a name or an ARN) or `GroupName` names.
fn selected(state: &ResourceGroupsState, request: &Value) -> Result<ResourceGroup, LawsError> {
    let by_group = !request["Group"].is_null();
    if by_group && !request["GroupName"].is_null() {
        return Err(bad("Specify Group or GroupName, not both."));
    }
    let given = text(request, if by_group { "Group" } else { "GroupName" })?;
    let name = if given.starts_with("arn:") {
        given
            .strip_prefix(arn("").as_str())
            .ok_or_else(|| bad("The group ARN must belong to the calling account and region."))?
    } else {
        given
    };
    valid_name(name)?;
    let found = state.groups.get(&key(name)).map(|g| g.value().clone());
    found.ok_or_else(|| LawsError::Service {
        code: "NotFoundException",
        status: 404,
        message: "The resource group was not found.".to_string(),
    })
}

fn valid_name(name: &str) -> Result<(), LawsError> {
    if is_name(name, 300) {
        Ok(())
    } else {
        Err(bad("Invalid resource group name."))
    }
}

fn check_configuration(configuration: &Value) -> Result<(), LawsError> {
    let items = configuration
        .as_array()
        .filter(|items| items.len() == 2)
        .ok_or_else(|| bad("A capacity reservation pool Configuration is required."))?;
    if items[0]["Type"] == items[1]["Type"] {
        return Err(bad("Configuration types must be distinct."));
    }
    for item in items {
        let parameters = item["Parameters"].as_array().map_or(&[][..], Vec::as_slice);
        match (item["Type"].as_str(), parameters) {
            (Some(POOL), []) => {}
            (Some(POOL), _) => {
                return Err(bad(
                    "CapacityReservationPool does not accept these parameters.",
                ))
            }
            (Some(GENERIC), [parameter]) => {
                if parameter["Name"] != "allowed-resource-types"
                    || parameter["Values"] != json!([RESERVATION])
                {
                    return Err(bad("Only CapacityReservation resources are supported."));
                }
            }
            (Some(GENERIC), _) => {
                return Err(bad("The allowed-resource-types parameter is required."))
            }
            _ => {
                return Err(bad(
                    "Only capacity reservation pool configurations are supported.",
                ))
            }
        }
    }
    Ok(())
}

/// Checks a `ResourceQuery` and returns its query text.
fn resource_query(query: &Value) -> Result<String, LawsError> {
    if query["Type"] != "TAG_FILTERS_1_0" {
        return Err(bad("Only TAG_FILTERS_1_0 resource queries are supported."));
    }
    let query = text(query, "Query")?;
    if parse_query(query)?.resource_types != [ALL_SUPPORTED] {
        return Err(bad(
            "Only the AWS::AllSupported resource type filter is supported.",
        ));
    }
    Ok(query.to_string())
}

struct TagQuery {
    resource_types: Vec<String>,
    tag_filters: Vec<(String, Vec<String>)>,
}

fn parse_query(query: &str) -> Result<TagQuery, LawsError> {
    let root: Value =
        serde_json::from_str(query).map_err(|_| bad("Query must be a JSON object."))?;
    require_object(&root)?;
    let mut resource_types = strings(&root, "ResourceTypeFilters")?;
    if resource_types.is_empty() {
        resource_types.push(ALL_SUPPORTED.to_string());
    }
    let filters = match &root["TagFilters"] {
        Value::Null => &[][..],
        Value::Array(filters) => filters,
        _ => return Err(bad("TagFilters must be a list.")),
    };
    let mut tag_filters = Vec::new();
    for filter in filters {
        require_object(filter)?;
        tag_filters.push((text(filter, "Key")?.to_string(), strings(filter, "Values")?));
    }
    Ok(TagQuery {
        resource_types,
        tag_filters,
    })
}

fn require_object(value: &Value) -> Result<(), LawsError> {
    if value.is_object() {
        Ok(())
    } else {
        Err(bad("A JSON object is required."))
    }
}

fn strings(object: &Value, field: &str) -> Result<Vec<String>, LawsError> {
    let error = || bad(format!("{field} must be a list of strings."));
    match &object[field] {
        Value::Null => Ok(Vec::new()),
        Value::Array(values) => values
            .iter()
            .map(|value| value.as_str().map(String::from).ok_or_else(error))
            .collect(),
        _ => Err(error()),
    }
}

fn text<'a>(object: &'a Value, field: &str) -> Result<&'a str, LawsError> {
    object[field]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| bad(format!("{field} must be a string.")))
}

// ---------------------------------------------------------------------------
// Request shapes
// ---------------------------------------------------------------------------

/// The part of the service's request model that these operations need.
enum Shape {
    /// Length bounds in characters, and the pattern.
    Text(usize, usize, fn(&str) -> bool),
    OneOf(&'static [&'static str]),
    Integer(i64, i64),
    List(usize, usize, &'static Shape),
    Map(&'static Shape, &'static Shape),
    /// Members, and whether each is required.
    Struct(&'static [(&'static str, bool, &'static Shape)]),
}

use Shape::{Integer, List, Map, OneOf, Struct, Text};

const UNBOUNDED: usize = usize::MAX;
const MAX_RESULTS: Shape = Integer(1, 50);
const NEXT_TOKEN: Shape = Text(0, 8192, |s| {
    let body = s.trim_end_matches('=');
    s.len() - body.len() <= 2
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/".contains(&b))
});
const TAG_TEXT: fn(&str) -> bool = |s| {
    s.chars()
        .all(|c| c == ' ' || c.is_alphanumeric() || "_.:/=+-@".contains(c))
};
const GROUP_NAME: Shape = Text(1, 300, is_group_name);
const GROUP_STRING: Shape = Text(1, 1600, |s| is_group_name(s) || is_group_arn(s));

const CREATE_GROUP: Shape = Struct(&[
    ("Name", true, &Text(1, 300, |s| is_name(s, UNBOUNDED))),
    (
        "Description",
        false,
        &Text(0, 1024, |s| {
            s.bytes().all(|b| is_space(b) || is_name_byte(b))
        }),
    ),
    (
        "ResourceQuery",
        false,
        &Struct(&[
            (
                "Type",
                true,
                &OneOf(&["TAG_FILTERS_1_0", "CLOUDFORMATION_STACK_1_0"]),
            ),
            ("Query", true, &Text(0, 4096, |_| true)),
        ]),
    ),
    (
        "Tags",
        false,
        &Map(&Text(1, 128, TAG_TEXT), &Text(0, 256, TAG_TEXT)),
    ),
    (
        "Configuration",
        false,
        &List(
            0,
            2,
            &Struct(&[
                ("Type", true, &Text(0, 40, is_type)),
                (
                    "Parameters",
                    false,
                    &List(
                        0,
                        UNBOUNDED,
                        &Struct(&[
                            (
                                "Name",
                                true,
                                &Text(1, 80, |s| {
                                    s.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
                                }),
                            ),
                            (
                                "Values",
                                false,
                                &List(
                                    0,
                                    UNBOUNDED,
                                    &Text(1, 256, |s| {
                                        s.bytes().all(|b| {
                                            b.is_ascii_alphanumeric() || b":/._-".contains(&b)
                                        })
                                    }),
                                ),
                            ),
                        ]),
                    ),
                ),
            ]),
        ),
    ),
    ("Criticality", false, &Integer(1, 10)),
    ("Owner", false, &Text(0, 300, TAG_TEXT)),
    ("DisplayName", false, &Text(0, 300, TAG_TEXT)),
]);

const SELECT_GROUP: Shape = Struct(&[
    ("GroupName", false, &GROUP_NAME),
    ("Group", false, &GROUP_STRING),
]);

const LIST_GROUPS: Shape = Struct(&[
    (
        "Filters",
        false,
        &List(
            0,
            UNBOUNDED,
            &Struct(&[
                (
                    "Name",
                    true,
                    &OneOf(&[
                        "resource-type",
                        "configuration-type",
                        "owner",
                        "display-name",
                        "criticality",
                    ]),
                ),
                (
                    "Values",
                    true,
                    &List(
                        1,
                        5,
                        &Text(1, 300, |s| {
                            s == ALL_SUPPORTED
                                || is_type(s)
                                || s.chars().all(|c| {
                                    c.is_alphabetic() || c.is_ascii_whitespace() || is_name_char(c)
                                })
                        }),
                    ),
                ),
            ]),
        ),
    ),
    ("MaxResults", false, &MAX_RESULTS),
    ("NextToken", false, &NEXT_TOKEN),
]);

const GROUP_RESOURCES: Shape = Struct(&[
    ("Group", true, &GROUP_STRING),
    (
        "ResourceArns",
        true,
        &List(1, 10, &Text(0, UNBOUNDED, is_resource_arn)),
    ),
]);

const LIST_GROUP_RESOURCES: Shape = Struct(&[
    ("GroupName", false, &GROUP_NAME),
    ("Group", false, &GROUP_STRING),
    (
        "Filters",
        false,
        &List(
            0,
            UNBOUNDED,
            &Struct(&[
                ("Name", true, &OneOf(&["resource-type"])),
                ("Values", true, &List(1, 5, &Text(1, 128, is_type))),
            ]),
        ),
    ),
    ("MaxResults", false, &MAX_RESULTS),
    ("NextToken", false, &NEXT_TOKEN),
]);

fn check(path: &str, shape: &Shape, value: &Value) -> Result<(), LawsError> {
    let wrong_type = |name: &str| bad(format!("{path} must be a {name}."));
    let within = |inside: bool| {
        if inside {
            Ok(())
        } else {
            Err(bad(format!("{path} is outside the modeled bounds.")))
        }
    };
    match shape {
        Text(min, max, pattern) => {
            let text = value.as_str().ok_or_else(|| wrong_type("string"))?;
            within((*min..=*max).contains(&text.chars().count()))?;
            if !pattern(text) {
                return Err(bad(format!("{path} does not match the modeled pattern.")));
            }
        }
        OneOf(choices) => {
            let text = value.as_str().ok_or_else(|| wrong_type("string"))?;
            if !choices.contains(&text) {
                return Err(bad(format!("{path} is not a modeled value.")));
            }
        }
        Integer(min, max) => {
            let number = value.as_i64().ok_or_else(|| wrong_type("integer"))?;
            within((*min..=*max).contains(&number))?;
        }
        List(min, max, member) => {
            let items = value.as_array().ok_or_else(|| wrong_type("list"))?;
            within((*min..=*max).contains(&items.len()))?;
            for item in items {
                check(&format!("{path}[]"), member, item)?;
            }
        }
        Map(key_shape, value_shape) => {
            let entries = value.as_object().ok_or_else(|| wrong_type("map"))?;
            for (key, value) in entries {
                check(&format!("{path}.key"), key_shape, &json!(key))?;
                check(&format!("{path}.{key}"), value_shape, value)?;
            }
        }
        Struct(members) => {
            let fields = value.as_object().ok_or_else(|| wrong_type("structure"))?;
            let given = |name: &str| fields.get(name).filter(|value| !value.is_null());
            for (name, required, _) in *members {
                if *required && given(name).is_none() {
                    return Err(bad(format!("{path}.{name} is required.")));
                }
            }
            for (name, _, member) in *members {
                if let Some(value) = given(name) {
                    check(&format!("{path}.{name}"), member, value)?;
                }
            }
        }
    }
    Ok(())
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_.-".contains(&b)
}

fn is_name_char(c: char) -> bool {
    u8::try_from(c).is_ok_and(is_name_byte)
}

/// Java's `\s`, which unlike Rust's ASCII whitespace includes a vertical tab.
fn is_space(b: u8) -> bool {
    b.is_ascii_whitespace() || b == 0x0b
}

fn is_name(name: &str, max: usize) -> bool {
    (1..=max).contains(&name.len()) && name.bytes().all(is_name_byte)
}

/// A name, or the `name/id` form of an application's group.
fn is_group_name(name: &str) -> bool {
    match name.split_once('/') {
        None => is_name(name, 300),
        Some((name, id)) => {
            is_name(name, 150)
                && id.len() == 26
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        }
    }
}

fn is_group_arn(arn: &str) -> bool {
    arn_parts(arn).is_some_and(|[service, region, account, resource]| {
        service == "resource-groups"
            && !region.is_empty()
            && !account.is_empty()
            && resource.strip_prefix("group/").is_some_and(is_group_name)
    })
}

fn is_resource_arn(arn: &str) -> bool {
    arn_parts(arn).is_some_and(|[service, _, _, resource]| {
        !resource.is_empty()
            && service
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// The service, region, account and resource of a well-formed ARN. The region
/// and the account may be empty.
fn arn_parts(arn: &str) -> Option<[&str; 4]> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let &["arn", partition, service, region, account, resource] = parts.as_slice() else {
        return None;
    };
    let word = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase());
    let partition_ok = partition.strip_prefix("aws").is_some_and(|rest| {
        rest.is_empty() || rest.starts_with('-') && rest[1..].split('-').all(word)
    });
    let region_parts: Vec<&str> = region.split('-').collect();
    let region_ok = region.is_empty()
        || matches!(region_parts.as_slice(), [first, middle @ .., last]
            if first.len() == 2 && word(first)
                && !middle.is_empty() && middle.iter().all(|part| word(part))
                && last.len() == 1 && last.as_bytes()[0].is_ascii_digit());
    let account_ok =
        account.is_empty() || account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit());
    (partition_ok && region_ok && account_ok).then_some([service, region, account, resource])
}

/// `AWS::Service::Type`
fn is_type(name: &str) -> bool {
    let word = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric());
    matches!(name.split("::").collect::<Vec<_>>().as_slice(),
        ["AWS", service, kind] if word(service) && word(kind))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::signed_route;

    fn pool() -> Value {
        json!([
            { "Type": POOL },
            { "Type": GENERIC, "Parameters": [
                { "Name": "allowed-resource-types", "Values": [RESERVATION] }
            ]},
        ])
    }

    fn tag_query(filters: Value) -> Value {
        json!({
            "Type": "TAG_FILTERS_1_0",
            "Query": json!({ "ResourceTypeFilters": [ALL_SUPPORTED], "TagFilters": filters })
                .to_string(),
        })
    }

    fn state_with(names: &[&str]) -> ResourceGroupsState {
        let state = ResourceGroupsState::default();
        for name in names {
            create_group(&state, &json!({ "Name": name, "Configuration": pool() })).unwrap();
        }
        state
    }

    #[track_caller]
    fn refused(result: Reply, code: &str, message: &str) {
        let error = result.unwrap_err();
        assert_eq!(
            (error.error_code(), error.to_string().as_str()),
            (code, message)
        );
    }

    #[track_caller]
    fn refused_400(result: Reply, message: &str) {
        refused(result, "BadRequestException", message);
    }

    /// Every contested path crossed with every kind of signing scope, through
    /// the same wrapping `build_router` uses.
    #[tokio::test]
    async fn s3_requests_pass_through_unchanged() {
        let paths = [
            ("POST", "/groups", "resource-groups"),
            ("POST", "/groups-list", "resource-groups"),
            ("POST", "/get-group", "resource-groups"),
            ("POST", "/get-group-query", "resource-groups"),
            ("POST", "/delete-group", "resource-groups"),
            ("POST", "/group-resources", "resource-groups"),
            ("POST", "/list-group-resources", "resource-groups"),
            ("GET", "/admin", "macie2"),
            ("GET", "/members", "securityhub"),
            ("POST", "/members", "macie2"),
        ];
        for (method, path, own) in paths {
            for service in [Some(own), Some("s3"), Some("ec2"), None] {
                let echo = axum::Router::new()
                    .fallback(|uri: axum::http::Uri| async move { uri.to_string() });
                let app = axum::Router::new()
                    .fallback_service(echo)
                    .layer(axum::middleware::from_fn(signed_route::rewrite));
                let sent = format!("{path}?x=%2Fa");
                let (_, seen) = signed_route::send(app, method, &sent, service, "").await;
                // The shared security paths are also called unsigned, so there
                // only S3's own scope keeps the path.
                let moved =
                    service == Some(own) || own != "resource-groups" && service != Some("s3");
                if moved {
                    assert!(seen.starts_with("/_") && seen.ends_with(&sent), "{seen}");
                } else {
                    assert_eq!(seen, sent, "{method} {path} signed for {service:?}");
                }
            }
        }
    }

    #[test]
    fn group_lifecycle() {
        let state = ResourceGroupsState::default();
        let created = create_group(
            &state,
            &json!({
                "Name": "g1", "Description": "one", "Configuration": pool(),
                "Tags": { "env": "dev" },
            }),
        )
        .unwrap();
        let expected = format!(
            "arn:aws:resource-groups:{}:{}:group/g1",
            region(),
            account_id()
        );
        assert_eq!(created["Group"]["GroupArn"], expected);
        assert_eq!(created["Tags"], json!({ "env": "dev" }));
        assert_eq!(created["GroupConfiguration"]["Status"], "UPDATE_COMPLETE");

        let by_arn = get_group(&state, &json!({ "Group": expected })).unwrap();
        assert_eq!(by_arn["Group"], created["Group"]);
        let listed = list_groups(&state, &json!({}), None, None).unwrap();
        assert_eq!(listed["Groups"], json!([created["Group"]]));
        assert_eq!(listed["GroupIdentifiers"][0]["GroupName"], "g1");

        let by_name = json!({ "GroupName": "g1" });
        assert_eq!(
            delete_group(&state, &by_name).unwrap()["Group"],
            created["Group"]
        );
        refused(
            get_group(&state, &by_name),
            "NotFoundException",
            "The resource group was not found.",
        );
    }

    #[test]
    fn create_refuses_what_the_service_refuses() {
        let state = state_with(&["g1"]);
        let create = |body: Value| create_group(&state, &body);
        refused_400(
            create(json!({ "Name": "g1", "Configuration": pool() })),
            "A resource group with this name already exists.",
        );
        refused_400(
            create(json!({ "Name": "AWS-x", "Configuration": pool() })),
            "Group names beginning with AWS are reserved.",
        );
        refused_400(
            create(json!({
                "Name": "g2", "Configuration": pool(), "ResourceQuery": tag_query(json!([])),
            })),
            "A resource group can contain either a Configuration or a ResourceQuery, but not both.",
        );
        refused_400(
            create(json!({ "Name": "g2" })),
            "A capacity reservation pool Configuration is required.",
        );
        refused_400(
            create(json!({ "Configuration": pool() })),
            "CreateGroup.Name is required.",
        );
        refused_400(
            create(json!({ "Name": "a b", "Configuration": pool() })),
            "CreateGroup.Name does not match the modeled pattern.",
        );
        refused_400(
            create(json!({ "Name": "g2", "Configuration": pool(), "Owner": "me" })),
            "Unsupported parameter for this operation",
        );
        refused_400(
            create(json!({
                "Name": "g2",
                "ResourceQuery": { "Type": "TAG_FILTERS_1_0", "Query": "nope" },
            })),
            "Query must be a JSON object.",
        );
        assert_eq!(state.groups.len(), 1);
    }

    #[test]
    fn selector_must_name_one_group_of_this_account() {
        let state = state_with(&["g1"]);
        refused_400(
            get_group(&state, &json!({ "Group": "g1", "GroupName": "g1" })),
            "Specify Group or GroupName, not both.",
        );
        refused_400(get_group(&state, &json!({})), "GroupName must be a string.");
        refused_400(
            get_group(
                &state,
                &json!({ "Group": "arn:aws:resource-groups:us-east-1:999999999999:group/g1" }),
            ),
            "The group ARN must belong to the calling account and region.",
        );
    }

    #[test]
    fn group_pages_follow_their_filters() {
        let state = state_with(&["c", "a", "b"]);
        let filters = json!({ "Filters": [{ "Name": "configuration-type", "Values": [POOL] }] });
        let first = list_groups(&state, &filters, Some("2"), None).unwrap();
        assert_eq!(first["Groups"][1]["Name"], "b");
        let token = first["NextToken"].as_str().unwrap();

        let second = list_groups(&state, &filters, Some("2"), Some(token)).unwrap();
        assert_eq!(second["Groups"][0]["Name"], "c");
        assert!(second.get("NextToken").is_none());

        refused_400(
            list_groups(&state, &json!({}), None, Some(token)),
            "NextToken does not match this listing and its filters.",
        );
        refused_400(
            list_groups(&state, &json!({}), None, Some("***")),
            "NextToken must be a base64 token.",
        );
        for bad_limit in ["0", "51", "x", ""] {
            refused_400(
                list_groups(&state, &json!({}), Some(bad_limit), None),
                "MaxResults must be between 1 and 50.",
            );
        }
    }

    #[test]
    fn resources_fail_one_by_one() {
        let state = state_with(&["g1"]);
        let arn = |region: &str, resource: &str| {
            format!("arn:aws:ec2:{region}:{}:{resource}", account_id())
        };
        let added = group_resources(
            &state,
            &json!({ "Group": "g1", "ResourceArns": [
                arn(region(), "instance/i-1"),
                arn("eu-north-1", "capacity-reservation/cr-0123456789abcdef0"),
                arn(region(), "capacity-reservation/cr-0123456789abcdef0"),
            ]}),
        )
        .unwrap();
        assert_eq!(added["Succeeded"], json!([]));
        let codes: Vec<&str> = added["Failed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|failure| failure["ErrorCode"].as_str().unwrap())
            .collect();
        assert_eq!(
            codes,
            [
                "ResourceArnValidationException",
                "ValidationException",
                "ResourceGroupsValidationException",
            ]
        );
        refused_400(
            group_resources(&state, &json!({ "Group": "g1", "ResourceArns": [] })),
            "GroupResources.ResourceArns is outside the modeled bounds.",
        );
    }

    #[test]
    fn tag_query_group_lists_tagged_resources_in_pages() {
        let state = ResourceGroupsState::default();
        let arns: Vec<String> = (1..=3).map(|n| format!("arn:aws:s3:::b{n}")).collect();
        for arn in &arns {
            tags::add(
                &state.tagging.mappings,
                arn,
                tags::from_map(&json!({ "env": "dev" })),
            );
        }
        tags::add(
            &state.tagging.mappings,
            "arn:aws:s3:::other",
            tags::from_map(&json!({ "env": "prod" })),
        );
        let query = tag_query(json!([{ "Key": "env", "Values": ["dev"] }]));
        create_group(&state, &json!({ "Name": "q", "ResourceQuery": query })).unwrap();
        assert_eq!(
            get_group_query(&state, &json!({ "Group": "q" })).unwrap()["GroupQuery"]
                ["ResourceQuery"],
            query
        );

        let list = |body: Value| list_group_resources(&state, &body);
        let first = list(json!({ "Group": "q", "MaxResults": 2 })).unwrap();
        assert_eq!(
            first["ResourceIdentifiers"],
            json!([{ "ResourceArn": arns[0] }, { "ResourceArn": arns[1] }])
        );
        let token = &first["NextToken"];
        // The same token answers a retry.
        for _ in 0..2 {
            let second =
                list(json!({ "Group": "q", "MaxResults": 2, "NextToken": token })).unwrap();
            assert_eq!(second["Resources"][0]["Identifier"]["ResourceArn"], arns[2]);
            assert!(second.get("NextToken").is_none());
        }
        refused_400(
            list(json!({ "Group": "q", "NextToken": "AAAA" })),
            "NextToken does not match this group and filter, or has expired.",
        );
        refused_400(
            group_resources(&state, &json!({ "Group": "q", "ResourceArns": [arns[0]] })),
            "Resources cannot be added to a group that is defined by a resource query.",
        );
    }

    #[test]
    fn filter_must_fit_the_group() {
        let state = state_with(&["g1"]);
        let list = |values: Value| {
            list_group_resources(
                &state,
                &json!({ "Group": "g1", "Filters": [{ "Name": "resource-type", "Values": values }] }),
            )
        };
        assert_eq!(list(json!([RESERVATION])).unwrap()["Resources"], json!([]));
        refused_400(
            list(json!(["AWS::EC2::Instance"])),
            "The resource type is not allowed by the group configuration.",
        );
    }
}
