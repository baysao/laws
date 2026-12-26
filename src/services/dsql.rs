//! Aurora DSQL control plane (plan 01-41): clusters, their resource policies,
//! multi-Region peering and tags. No PostgreSQL endpoint and no auth tokens.
//!
//! There is no database engine behind a cluster. A single-Region create answers
//! `CREATING` and is stored `ACTIVE`; a cluster with a witness Region waits in
//! `PENDING_SETUP` until every cluster of its group names every other. A delete
//! answers `DELETING` (or `PENDING_DELETE` with a witness Region) and removes the
//! cluster at once.
//!
//! `eks` owns `/clusters/{name}` and backup and oam own `/tags/{arn}`, so these
//! routes live under an internal prefix and `protocol::signed_route` moves only
//! requests signed for `dsql` onto it.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::config::{account_id, region};
use crate::persistence::{take_turn, PersistedDashMap, SqliteStore};
use crate::protocol::signed_route;
use crate::protocol::tags::Tags;

const MAX_RESULTS: usize = 100;
const MAX_POLICY_LENGTH: usize = 20480;
/// Domain under which cluster endpoints are named, `<id>.dsql.<region>.<suffix>`.
const ENDPOINT_SUFFIX: &str = "amazonaws.com";
const CREATING: &str = "CREATING";
const ACTIVE: &str = "ACTIVE";
const UPDATING: &str = "UPDATING";
const DELETING: &str = "DELETING";
const PENDING_SETUP: &str = "PENDING_SETUP";
const PENDING_DELETE: &str = "PENDING_DELETE";
const PUT_POLICY: &str = "dsql:PutClusterPolicy";
const DELETE_POLICY: &str = "dsql:DeleteClusterPolicy";
const INVALID_PAGE_TOKEN: &str = "Invalid pagination token. Request a new token and try again.";
const LOCKOUT: &str = "The new policy would result in the calling principal being unable to further \
                       update and delete this cluster's policy. Set the 'bypassPolicyLockoutSafetyCheck' \
                       parameter to 'true' to confirm this intent.";
const POLICY_UNREADABLE: &str = "Aurora DSQL can't process the request because the policy that you \
                                 specified isn't valid. Provide the policy in a valid format and try again.";
const POLICY_INVALID: &str = "Invalid input for 'policy'. Aurora DSQL can't apply the policy because \
                              the policy document isn't valid. Make sure your policy includes all \
                              required elements (Version, Statement, Principal, Action, and Resource) \
                              in valid JSON format and try again.";
const SERVICE_PRINCIPAL: &str = "Aurora DSQL can't process the request because the policy contains \
                                 an invalid service principal. Verify the service principal and try again.";
const POLICY_PUBLIC: &str = "Aurora DSQL can't apply the policy because it grants public access. \
                             Modify the policy to restrict access and try again.";
const DOCUMENT_ELEMENTS: [&str; 3] = ["Version", "Id", "Statement"];
const STATEMENT_ELEMENTS: [&str; 9] = [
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
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub struct DsqlState {
    /// Clusters keyed by `"{region}::{identifier}"`; each holds its tags and policy.
    pub(crate) clusters: PersistedDashMap<Value>,
    turn: Mutex<()>,
}

impl DsqlState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            clusters: PersistedDashMap::new("dsql_clusters", db),
            turn: Mutex::new(()),
        }
    }
}

/// An error with the code, status and message the real service uses, plus the
/// members some DSQL errors carry (`reason`, `resourceId`, `fieldList`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub code: &'static str,
    pub status: u16,
    pub message: String,
    pub extra: Map<String, Value>,
}

impl Fault {
    fn new(code: &'static str, status: u16, message: impl Into<String>) -> Self {
        Self {
            code,
            status,
            message: message.into(),
            extra: Map::new(),
        }
    }

    fn with(mut self, name: &str, value: Value) -> Self {
        self.extra.insert(name.to_string(), value);
        self
    }
}

impl IntoResponse for Fault {
    fn into_response(self) -> Response {
        let mut body = json!({
            "__type": self.code,
            "message": self.message,
        });
        if let Some(object) = body.as_object_mut() {
            object.extend(self.extra);
        }
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::BAD_REQUEST);
        (
            status,
            [
                ("content-type", "application/json"),
                ("x-amzn-errortype", self.code),
            ],
            serde_json::to_string(&body).unwrap_or_default(),
        )
            .into_response()
    }
}

type R<T> = Result<T, Fault>;
type Reply = Result<Value, Fault>;

fn validation(message: impl Into<String>) -> Fault {
    Fault::new("ValidationException", 400, message)
}

fn conflict(message: impl Into<String>) -> Fault {
    Fault::new("ConflictException", 409, message)
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

type App = State<Arc<DsqlState>>;

/// The routes, under their internal prefix: `signed_route` moves requests
/// signed for `dsql` onto it. `GET /clusters` is not among them; EKS owns it.
pub fn router(state: Arc<DsqlState>) -> axum::Router {
    axum::Router::new()
        .route("/cluster", post(create_h).get(list_h))
        .route(
            "/cluster/{identifier}",
            get(get_h).post(update_h).delete(delete_h),
        )
        .route(
            "/cluster/{identifier}/policy",
            get(get_policy_h)
                .post(put_policy_h)
                .delete(delete_policy_h),
        )
        .route(
            "/clusters/{identifier}/vpc-endpoint-service-name",
            get(vpc_endpoint_h),
        )
        .route(
            "/tags/{*arn}",
            get(list_tags_h).post(tag_h).delete(untag_h),
        )
        .with_state(state)
}

/// The region of a signed request; the emulated region when the scope names none.
fn region_of(headers: &HeaderMap, uri: &Uri) -> String {
    signed_route::credential_scope(headers, uri.query())
        .filter(|scope| !scope.region.is_empty())
        .map(|scope| scope.region)
        .unwrap_or_else(|| region().to_string())
}

fn param<'a>(query: &'a [(String, String)], name: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn parse(body: &Bytes) -> Reply {
    if body.trim_ascii().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body)
        .map_err(|_| validation("The request body is not valid JSON."))
}

fn reply(result: Reply) -> Response {
    match result {
        Ok(body) => crate::protocol::rest_json::ok(body),
        Err(fault) => fault.into_response(),
    }
}

async fn create_h(State(state): App, headers: HeaderMap, uri: Uri, body: Bytes) -> Response {
    let _turn = take_turn(&state.turn);
    reply(parse(&body)
        .and_then(|request| create_cluster(&state, &request, &region_of(&headers, &uri))))
}

async fn list_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    reply(list_clusters(
        &state,
        &region_of(&headers, &uri),
        param(&query, "max-results"),
        param(&query, "next-token"),
    ))
}

async fn get_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(identifier): Path<String>,
) -> Response {
    reply(get_cluster(&state, &region_of(&headers, &uri), &identifier).map(|c| cluster_response(&c)))
}

async fn update_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(identifier): Path<String>,
    body: Bytes,
) -> Response {
    let _turn = take_turn(&state.turn);
    let region = region_of(&headers, &uri);
    reply(parse(&body).and_then(|request| update_cluster(&state, &request, &region, &identifier)))
}

async fn delete_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(identifier): Path<String>,
) -> Response {
    let _turn = take_turn(&state.turn);
    reply(delete_cluster(&state, &region_of(&headers, &uri), &identifier))
}

async fn vpc_endpoint_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(identifier): Path<String>,
) -> Response {
    let region = region_of(&headers, &uri);
    reply(get_cluster(&state, &region, &identifier).map(|_| {
        let suffix = regional_service_suffix(&region);
        json!({
            "serviceName": format!("com.amazonaws.{region}.dsql-{suffix}"),
            "clusterVpcEndpoint": format!("{identifier}.dsql-{suffix}.{region}.{ENDPOINT_SUFFIX}"),
        })
    }))
}

async fn put_policy_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(identifier): Path<String>,
    body: Bytes,
) -> Response {
    let _turn = take_turn(&state.turn);
    let region = region_of(&headers, &uri);
    reply(parse(&body).and_then(|request| put_cluster_policy(&state, &request, &region, &identifier)))
}

async fn get_policy_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(identifier): Path<String>,
) -> Response {
    reply(get_cluster_policy(&state, &region_of(&headers, &uri), &identifier))
}

async fn delete_policy_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(identifier): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    let _turn = take_turn(&state.turn);
    reply(delete_cluster_policy(
        &state,
        &region_of(&headers, &uri),
        &identifier,
        param(&query, "expected-policy-version"),
    ))
}

async fn list_tags_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = region_of(&headers, &uri);
    reply(cluster_for_arn(&state, &region, &arn, "ListTagsForResource")
        .map(|cluster| json!({ "tags": tags_of(&cluster) })))
}

async fn tag_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    body: Bytes,
) -> Response {
    let _turn = take_turn(&state.turn);
    let region = region_of(&headers, &uri);
    reply(parse(&body).and_then(|request| {
        let tags = match request.get("tags") {
            None | Some(Value::Null) => Tags::new(),
            Some(value) if value.is_object() => string_map(value),
            Some(_) => return Err(validation("Tags must be a map of string values.")),
        };
        tag_resource(&state, &region, &arn, &tags)
    }))
}

async fn untag_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    let _turn = take_turn(&state.turn);
    let region = region_of(&headers, &uri);
    let keys: Vec<String> = query
        .iter()
        .filter(|(key, _)| key == "tagKeys")
        .map(|(_, value)| value.clone())
        .collect();
    reply(untag_resource(&state, &region, &arn, &keys))
}

// ---------------------------------------------------------------------------
// Identifiers
// ---------------------------------------------------------------------------

/// A cluster id: a UUID written as 26 characters of lowercase base32.
fn new_id() -> String {
    let uuid = uuid::Uuid::new_v4();
    encode_id(uuid.as_bytes())
}

fn encode_id(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(26);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for byte in bytes {
        buffer = (buffer << 8) | *byte as u32;
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    out
}

/// The 16 bytes a cluster id names, or none when a character is outside the
/// alphabet or when its last character sets bits beyond the 128 of a UUID.
fn decode_id(id: &str) -> Option<[u8; 16]> {
    if id.len() != 26 {
        return None;
    }
    let mut bits: Vec<u8> = Vec::with_capacity(130);
    for character in id.bytes() {
        let value = ALPHABET.iter().position(|entry| *entry == character)? as u8;
        for shift in (0..5).rev() {
            bits.push((value >> shift) & 1);
        }
    }
    if bits[128..].iter().any(|bit| *bit == 1) {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        for bit in &bits[index * 8..index * 8 + 8] {
            *byte = (*byte << 1) | bit;
        }
    }
    Some(bytes)
}

fn require_identifier(identifier: &str) -> R<()> {
    let well_formed = identifier.len() == 26
        && identifier
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !well_formed {
        return Err(validation(
            "1 validation error detected: Value at 'identifier' failed to satisfy constraint: \
             Member must satisfy regular expression pattern: [a-z0-9]{26}",
        ));
    }
    if decode_id(identifier).is_none() {
        return Err(validation(format!(
            "Invalid input 'identifier: {identifier}'. The cluster identifier format is invalid. \
             Provide a valid cluster identifier and try again."
        )));
    }
    Ok(())
}

fn partition(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "aws-cn"
    } else if region.starts_with("us-gov-") {
        "aws-us-gov"
    } else {
        "aws"
    }
}

fn cluster_arn(region: &str, identifier: &str) -> String {
    format!(
        "arn:{}:dsql:{region}:{}:cluster/{identifier}",
        partition(region),
        account_id()
    )
}

fn caller_root_arn(region: &str) -> String {
    format!("arn:{}:iam::{}:root", partition(region), account_id())
}

/// The identifier and Region of a cluster ARN in the caller's account.
fn cluster_id_of_arn(arn: &str) -> Option<(String, String)> {
    let mut parts = arn.splitn(6, ':');
    let _scheme = parts.next()?;
    let part = parts.next()?;
    let service = parts.next()?;
    let arn_region = parts.next()?;
    let account = parts.next()?;
    let resource = parts.next()?;
    let identifier = resource.strip_prefix("cluster/")?;
    let own = service == "dsql" && account == account_id() && part == partition(arn_region);
    (own && decode_id(identifier).is_some()).then(|| (identifier.to_string(), arn_region.to_string()))
}

fn key(region: &str, identifier: &str) -> String {
    format!("{region}::{identifier}")
}

/// The four characters after `dsql-` in a Region's VPC endpoint service name,
/// the same for every cluster of the Region.
fn regional_service_suffix(region: &str) -> String {
    let digest = Sha256::digest(region.as_bytes());
    (0..4)
        .map(|i| ALPHABET[(digest[i] & 31) as usize] as char)
        .collect()
}

// ---------------------------------------------------------------------------
// Request members and record readers
// ---------------------------------------------------------------------------

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

/// Epoch seconds on the wire, as a double.
fn epoch_secs(millis: i64) -> Value {
    json!(millis as f64 / 1000.0)
}

/// A member of a JSON object; a JSON null reads as absent.
fn member<'a>(value: &'a Value, field: &str) -> Option<&'a Value> {
    value.get(field).filter(|v| !v.is_null())
}

fn text<'a>(value: &'a Value, field: &str) -> Option<&'a str> {
    member(value, field).and_then(Value::as_str)
}

fn gs<'a>(record: &'a Value, field: &str) -> &'a str {
    record[field].as_str().unwrap_or("")
}

fn gs_millis(record: &Value, field: &str) -> i64 {
    record[field].as_i64().unwrap_or_default()
}

/// `deletionProtectionEnabled` as DSQL reads it: a boolean, or text that is
/// false only when it spells false in any case. Null leaves it out.
fn deletion_protection(request: &Value) -> R<Option<bool>> {
    match request.get("deletionProtectionEnabled") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(Value::String(value)) if value.is_empty() => Err(Fault::new(
            "SerializationException",
            400,
            "Unexpected token received from parser",
        )),
        Some(Value::String(value)) => Ok(Some(!value.eq_ignore_ascii_case("false"))),
        Some(Value::Number(_)) => Err(Fault::new(
            "SerializationException",
            400,
            "NUMBER_VALUE cannot be converted to Boolean",
        )),
        Some(value) => Err(Fault::new(
            "SerializationException",
            400,
            if value.is_object() {
                "Start of structure or map found where not expected"
            } else {
                ""
            },
        )),
    }
}

/// `{"key": "value"}`; a non-string scalar is spelled out and a null is empty.
fn string_map(value: &Value) -> Tags {
    value
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, value)| {
            (
                key.clone(),
                match value {
                    Value::String(text) => text.clone(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                },
            )
        })
        .collect()
}

fn tags_of(cluster: &Value) -> Tags {
    string_map(&cluster["tags"])
}

fn blank_to_null(value: Option<&str>) -> Option<String> {
    value
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}

/// A customer-managed key, or none for AWS's own: blank or the reserved name.
fn customer_key(value: Option<&str>) -> Option<String> {
    match value {
        Some("AWS_OWNED_KMS_KEY") => None,
        other => blank_to_null(other),
    }
}

fn multi_region<'a>(request: &'a Value) -> Option<&'a Value> {
    member(request, "multiRegionProperties").filter(|v| v.is_object())
}

fn witness_of(request: &Value) -> Option<String> {
    blank_to_null(multi_region(request).and_then(|m| text(m, "witnessRegion")))
}

fn spelled(item: &Value) -> String {
    match item {
        Value::String(text) => text.clone(),
        Value::Null => "null".to_string(),
        other => other.to_string(),
    }
}

fn linked_list(request: &Value) -> Option<Vec<String>> {
    multi_region(request)
        .and_then(|m| member(m, "clusters"))
        .and_then(Value::as_array)
        .map(|list| list.iter().map(spelled).collect())
}

fn witness(cluster: &Value) -> Option<String> {
    member(cluster, "witnessRegion").and_then(Value::as_str).map(str::to_string)
}

fn linked_of(cluster: &Value) -> Option<Vec<String>> {
    member(cluster, "linkedClusterArns")
        .and_then(Value::as_array)
        .map(|list| list.iter().map(spelled).collect())
}

fn protected(cluster: &Value) -> bool {
    // The stored member is always a bool; a record without it was made protected.
    cluster["deletionProtectionEnabled"].as_bool().unwrap_or(true)
}

/// A multi-Region cluster's clusters as DSQL lists them: its peers as given,
/// then itself. A single-Region cluster has none.
fn linked_clusters(arn: &str, witness: Option<&str>, peers: Option<&[String]>) -> Option<Vec<String>> {
    let mut linked: Vec<String> = Vec::new();
    for peer in peers.into_iter().flatten() {
        if peer != arn && !linked.contains(peer) {
            linked.push(peer.clone());
        }
    }
    if witness.is_none() && linked.is_empty() {
        return None;
    }
    linked.push(arn.to_string());
    Some(linked)
}

fn policy_constraint(constraint: &str) -> Fault {
    validation(format!(
        "1 validation error detected: Value at 'policy' failed to satisfy constraint: {constraint}"
    ))
}

// ---------------------------------------------------------------------------
// Clusters
// ---------------------------------------------------------------------------

fn not_found(region: &str, identifier: &str) -> Fault {
    Fault::new(
        "ResourceNotFoundException",
        404,
        format!(
            "The resource with ARN {} doesn't exist. Verify the ARN and try again.",
            cluster_arn(region, identifier)
        ),
    )
    .with("resourceId", json!(identifier))
    .with("resourceType", json!("cluster"))
}

/// The stored cluster `identifier` names in `region`.
fn load(state: &DsqlState, region: &str, identifier: &str) -> R<Value> {
    require_identifier(identifier)?;
    state
        .clusters
        .get(&key(region, identifier))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(region, identifier))
}

fn store(state: &DsqlState, cluster: &Value) {
    state
        .clusters
        .insert(key(gs(cluster, "region"), gs(cluster, "identifier")), cluster.clone());
}

/// Every cluster of `region`, cloned, oldest first and then by identifier.
fn clusters_in(state: &DsqlState, region: &str) -> Vec<Value> {
    let prefix = format!("{region}::");
    let mut all: Vec<Value> = state
        .clusters
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect();
    all.sort_by(|a, b| {
        gs_millis(a, "creationTime")
            .cmp(&gs_millis(b, "creationTime"))
            .then_with(|| gs(a, "identifier").cmp(gs(b, "identifier")))
    });
    all
}

/// The cluster an ARN in the caller's account names, in whatever Region it is.
fn cluster_of_arn(state: &DsqlState, arn: &str) -> Option<Value> {
    let (identifier, arn_region) = cluster_id_of_arn(arn)?;
    state
        .clusters
        .get(&key(&arn_region, &identifier))
        .map(|entry| entry.value().clone())
}

/// What a create asked for, which a later create with the same client token
/// must repeat.
#[allow(clippy::too_many_arguments)]
fn client_request(
    deletion: Option<bool>,
    kms: Option<&str>,
    tags: Option<&Tags>,
    witness: Option<&str>,
    linked: Option<&[String]>,
    policy: Option<&str>,
) -> String {
    json!([deletion, kms, tags, witness, linked, policy]).to_string()
}

pub fn create_cluster(state: &DsqlState, request: &Value, region: &str) -> Reply {
    let deletion = deletion_protection(request)?;
    let kms = text(request, "kmsEncryptionKey");
    let tags = member(request, "tags").map(string_map);
    let client_token = text(request, "clientToken").map(str::to_string);
    let witness = witness_of(request);
    let linked = linked_list(request);
    let policy = text(request, "policy");
    if let Some(policy) = policy {
        require_policy_length(policy)?;
    }
    let asked = client_request(
        deletion,
        kms,
        tags.as_ref(),
        witness.as_deref(),
        linked.as_deref(),
        policy,
    );

    if let Some(token) = &client_token {
        for earlier in clusters_in(state, region) {
            if gs(&earlier, "clientToken") == token {
                // The same token with other parameters is a conflict, not the earlier cluster.
                if gs(&earlier, "clientRequest") != asked {
                    return Err(conflict(
                        "Requests using a client token should supply identical request parameters",
                    ));
                }
                return Ok(create_response(&earlier));
            }
        }
    }

    let identifier = new_id();
    let arn = cluster_arn(region, &identifier);
    let bypass = request["bypassPolicyLockoutSafetyCheck"].as_bool().unwrap_or(false);
    let kept_policy = match policy {
        None => None,
        Some(policy) => Some(checked_policy(policy, &arn, region, bypass)?),
    };
    let witness_region = witness.as_deref();
    let mut cluster = json!({
        "identifier": identifier,
        "arn": arn,
        "region": region,
        "creationTime": now_millis(),
        // A cluster created without the member has deletion protection.
        "deletionProtectionEnabled": deletion.unwrap_or(true),
        "kmsEncryptionKey": customer_key(kms),
        "tags": tags.unwrap_or_default(),
        "endpoint": format!("{identifier}.dsql.{region}.{ENDPOINT_SUFFIX}"),
        "clientToken": client_token,
        "clientRequest": client_token.as_ref().map(|_| asked),
        "witnessRegion": witness,
        "linkedClusterArns": linked_clusters(&arn, witness_region, linked.as_deref()),
        // A multi-Region cluster waits for its peers; nothing here makes a single-Region one wait.
        "status": if witness_region.is_some() { PENDING_SETUP } else { ACTIVE },
        "policy": Value::Null,
        "policyVersion": Value::Null,
    });
    if let Some(kept) = kept_policy {
        // A policy's version is when it was set, in epoch milliseconds.
        cluster["policy"] = json!(kept);
        cluster["policyVersion"] = json!(gs_millis(&cluster, "creationTime"));
    }
    store(state, &cluster);
    Ok(create_response(&cluster))
}

fn summary(cluster: &Value) -> Value {
    json!({
        "identifier": gs(cluster, "identifier"),
        "arn": gs(cluster, "arn"),
        "status": gs(cluster, "status"),
        "creationTime": epoch_secs(gs_millis(cluster, "creationTime")),
    })
}

fn put_multi_region(response: &mut Value, cluster: &Value) {
    let witness = witness(cluster);
    let linked = linked_of(cluster);
    if witness.is_none() && linked.is_none() {
        return;
    }
    let mut multi = Map::new();
    if let Some(witness) = witness {
        multi.insert("witnessRegion".into(), json!(witness));
    }
    if let Some(linked) = linked {
        multi.insert("clusters".into(), json!(linked));
    }
    response["multiRegionProperties"] = Value::Object(multi);
}

fn encryption_details(cluster: &Value) -> Value {
    let kms = member(cluster, "kmsEncryptionKey").and_then(Value::as_str);
    let mut details = Map::new();
    match kms {
        Some(arn) => {
            details.insert("encryptionType".into(), json!("CUSTOMER_MANAGED_KMS_KEY"));
            details.insert("kmsKeyArn".into(), json!(arn));
        }
        None => {
            details.insert("encryptionType".into(), json!("AWS_OWNED_KMS_KEY"));
        }
    }
    details.insert("encryptionStatus".into(), json!("ENABLED"));
    Value::Object(details)
}

/// The answer reports the cluster being created, and a multi-Region one
/// waiting for its peers.
fn create_response(cluster: &Value) -> Value {
    let mut response = summary(cluster);
    response["status"] = json!(if witness(cluster).is_some() {
        PENDING_SETUP
    } else {
        CREATING
    });
    put_multi_region(&mut response, cluster);
    response["encryptionDetails"] = encryption_details(cluster);
    response["deletionProtectionEnabled"] = json!(protected(cluster));
    response["endpoint"] = json!(gs(cluster, "endpoint"));
    response
}

fn cluster_response(cluster: &Value) -> Value {
    let mut response = summary(cluster);
    response["deletionProtectionEnabled"] = json!(protected(cluster));
    put_multi_region(&mut response, cluster);
    let tags = tags_of(cluster);
    if !tags.is_empty() {
        response["tags"] = json!(tags);
    }
    response["encryptionDetails"] = encryption_details(cluster);
    response["endpoint"] = json!(gs(cluster, "endpoint"));
    response
}

pub fn get_cluster(state: &DsqlState, region: &str, identifier: &str) -> R<Value> {
    load(state, region, identifier)
}

pub fn list_clusters(
    state: &DsqlState,
    region: &str,
    max_results: Option<&str>,
    next_token: Option<&str>,
) -> Reply {
    let max_results = max_results.and_then(|value| value.parse::<usize>().ok());
    if let Some(size) = max_results {
        if size < 1 || size > MAX_RESULTS {
            // Unlike other model checks, this one does not quote the value.
            return Err(validation(format!(
                "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: \
                 Member must have value {}",
                if size < 1 {
                    "greater than or equal to 1"
                } else {
                    "less than or equal to 100"
                }
            )));
        }
    }
    let all = clusters_in(state, region);
    let mut start = 0;
    if let Some(token) = next_token.filter(|t| !t.trim().is_empty()) {
        // The token holds the sort position of the next page's first cluster, so a
        // page carries on from there even when that cluster is gone.
        let (at, id) = token_position(token)?;
        start = all.len();
        for (index, cluster) in all.iter().enumerate() {
            let time = gs_millis(cluster, "creationTime").cmp(&at);
            if time == std::cmp::Ordering::Greater
                || (time == std::cmp::Ordering::Equal && gs(cluster, "identifier") >= id.as_str())
            {
                start = index;
                break;
            }
        }
    }
    let size = max_results.unwrap_or(MAX_RESULTS);
    let end = all.len().min(start + size);
    let clusters: Vec<Value> = all[start..end]
        .iter()
        .map(|c| json!({ "identifier": gs(c, "identifier"), "arn": gs(c, "arn") }))
        .collect();
    let mut response = json!({ "clusters": clusters });
    if end < all.len() {
        response["nextToken"] = json!(page_token(&all[end]));
    }
    Ok(response)
}

/// Base64 URL of the sort position of a cluster: its creation time and identifier.
fn page_token(cluster: &Value) -> String {
    URL_SAFE_NO_PAD.encode(format!(
        "{} {}",
        gs_millis(cluster, "creationTime"),
        gs(cluster, "identifier")
    ))
}

fn token_position(token: &str) -> R<(i64, String)> {
    let parsed = URL_SAFE_NO_PAD
        .decode(token)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| {
            let (at, id) = text.split_once(' ')?;
            Some((at.parse::<i64>().ok()?, id.to_string()))
        });
    parsed.ok_or_else(|| {
        validation(INVALID_PAGE_TOKEN)
            .with("reason", json!("fieldValidationFailed"))
            .with(
                "fieldList",
                json!([{ "name": "next-token", "message": INVALID_PAGE_TOKEN }]),
            )
    })
}

pub fn update_cluster(state: &DsqlState, request: &Value, region: &str, identifier: &str) -> Reply {
    // A member left null keeps its value.
    let deletion = deletion_protection(request)?;
    let kms = text(request, "kmsEncryptionKey");
    let witness_text = multi_region(request).and_then(|m| text(m, "witnessRegion"));
    let linked = linked_list(request);
    let mut cluster = load(state, region, identifier)?;
    if let Some(deletion) = deletion {
        cluster["deletionProtectionEnabled"] = json!(deletion);
    }
    if let Some(kms) = kms {
        cluster["kmsEncryptionKey"] = json!(customer_key(Some(kms)));
    }
    if let Some(witness_text) = witness_text {
        cluster["witnessRegion"] = json!(blank_to_null(Some(witness_text)));
    }
    if linked.is_some() {
        cluster["linkedClusterArns"] = json!(linked_clusters(
            gs(&cluster, "arn"),
            witness(&cluster).as_deref(),
            linked.as_deref()
        ));
    }
    store(state, &cluster);
    complete_peering(state, &cluster);

    // The answer reports the update in progress.
    let mut response = summary(&cluster);
    response["status"] = json!(UPDATING);
    Ok(response)
}

/// Brings out of `PENDING_SETUP` every cluster of `cluster`'s group once each
/// names every other, has a witness Region, and is at least two.
fn complete_peering(state: &DsqlState, cluster: &Value) {
    let Some(linked) = linked_of(cluster) else {
        return;
    };
    // Cloned first: no read guard is alive when a member is written back.
    let mut group: Vec<Value> = Vec::with_capacity(linked.len());
    for arn in &linked {
        let Some(member) = cluster_of_arn(state, arn) else {
            return;
        };
        group.push(member);
    }
    let names: BTreeSet<String> = linked.iter().cloned().collect();
    let complete = group.len() >= 2
        && group.iter().all(|member| {
            witness(member).is_some()
                && linked_of(member).is_some_and(|list| list.into_iter().collect::<BTreeSet<_>>() == names)
        });
    if !complete {
        return;
    }
    for mut member in group {
        if gs(&member, "status") == PENDING_SETUP {
            member["status"] = json!(ACTIVE);
            store(state, &member);
        }
    }
}

pub fn delete_cluster(state: &DsqlState, region: &str, identifier: &str) -> Reply {
    let cluster = load(state, region, identifier)?;
    if protected(&cluster) {
        return Err(validation(
            "Can't delete cluster: Deletion protection is enabled. To proceed, disable deletion \
             protection and try again.",
        )
        .with("reason", json!("deletionProtectionEnabled")));
    }
    // A multi-Region cluster's deletion first waits on its peers.
    let mut response = summary(&cluster);
    response["status"] = json!(if witness(&cluster).is_some() {
        PENDING_DELETE
    } else {
        DELETING
    });
    // No engine stands behind the cluster, so it is gone once the answer is built.
    state.clusters.remove(&key(region, identifier));
    Ok(response)
}

// ---------------------------------------------------------------------------
// Resource policy
// ---------------------------------------------------------------------------

fn require_policy_length(policy: &str) -> R<()> {
    if policy.is_empty() {
        return Err(policy_constraint("Member must have length greater than or equal to 1"));
    }
    if policy.chars().count() > MAX_POLICY_LENGTH {
        return Err(policy_constraint(&format!(
            "Member must have length less than or equal to {MAX_POLICY_LENGTH}"
        )));
    }
    Ok(())
}

fn policy_version_message(identifier: &str, version: &str) -> String {
    format!(
        "Aurora DSQL can't find policy version {version} for resource {identifier}. Verify that \
         the policy exists and that the version is correct."
    )
}

fn policy_fault(message: String) -> Fault {
    Fault::new("ResourceNotFoundException", 404, message)
}

fn policy_not_found(identifier: &str) -> Fault {
    Fault::new(
        "ResourceNotFoundException",
        404,
        format!(
            "Aurora DSQL can't find the policy for the resource {identifier}. Verify that the \
             policy exists."
        ),
    )
    .with("resourceId", json!(identifier))
    .with("resourceType", json!("policy"))
}

fn policy_version_not_found(identifier: &str, version: &str) -> Fault {
    policy_fault(policy_version_message(identifier, version))
        .with("resourceId", json!(identifier))
        .with("resourceType", json!("policy"))
}

/// When the policy is set, in epoch milliseconds, after the version it replaces.
fn next_policy_version(cluster: &Value) -> i64 {
    let earlier = member(cluster, "policyVersion")
        .and_then(Value::as_str)
        .and_then(|version| version.parse::<i64>().ok());
    match earlier {
        Some(earlier) => now_millis().max(earlier + 1),
        None => now_millis(),
    }
}

pub fn put_cluster_policy(state: &DsqlState, request: &Value, region: &str, identifier: &str) -> Reply {
    require_identifier(identifier)?;
    let policy = text(request, "policy").ok_or_else(|| policy_constraint("Member must not be null"))?;
    require_policy_length(policy)?;
    let bypass = request["bypassPolicyLockoutSafetyCheck"].as_bool().unwrap_or(false);
    let mut cluster = load(state, region, identifier)?;
    let kept = checked_policy(policy, gs(&cluster, "arn"), region, bypass)?;
    if let Some(expected) = text(request, "expectedPolicyVersion") {
        // With no policy any expected version is not found; with one, another version conflicts.
        if member(&cluster, "policy").is_none() {
            return Err(policy_version_not_found(identifier, expected));
        }
        if text(&cluster, "policyVersion") != Some(expected) {
            return Err(conflict(policy_version_message(identifier, expected))
                .with("resourceId", json!(identifier))
                .with("resourceType", json!("cluster")));
        }
    }
    let version = next_policy_version(&cluster).to_string();
    cluster["policy"] = json!(kept);
    cluster["policyVersion"] = json!(version);
    store(state, &cluster);
    Ok(json!({ "policyVersion": version }))
}

pub fn get_cluster_policy(state: &DsqlState, region: &str, identifier: &str) -> Reply {
    let cluster = load(state, region, identifier)?;
    let Some(policy) = member(&cluster, "policy").and_then(Value::as_str) else {
        return Err(policy_not_found(identifier));
    };
    Ok(json!({ "policy": policy, "policyVersion": gs(&cluster, "policyVersion") }))
}

/// Answers the version of the policy deleted.
pub fn delete_cluster_policy(
    state: &DsqlState,
    region: &str,
    identifier: &str,
    expected: Option<&str>,
) -> Reply {
    let mut cluster = load(state, region, identifier)?;
    if member(&cluster, "policy").is_none() {
        return Err(policy_not_found(identifier));
    }
    if let Some(expected) = expected {
        if text(&cluster, "policyVersion") != Some(expected) {
            return Err(policy_version_not_found(identifier, expected));
        }
    }
    let version = gs(&cluster, "policyVersion").to_string();
    cluster["policy"] = Value::Null;
    cluster["policyVersion"] = Value::Null;
    store(state, &cluster);
    Ok(json!({ "policyVersion": version }))
}

/// One statement of a policy, reduced to what the checks read.
struct CheckedStatement {
    effect: &'static str,
    /// Grants or denies to everyone.
    everyone: bool,
    /// Names the caller, the account's root, among its principals.
    to_caller: bool,
    actions: Vec<String>,
    condition: Option<Value>,
}

/// The policy once it has passed every check DSQL makes: a document of
/// statements each naming a principal and a resource, that grants no public
/// access and does not lock the caller out of the policy.
fn checked_policy(policy: &str, _cluster_arn: &str, region: &str, bypass: bool) -> R<String> {
    let document: Value = serde_json::from_str(policy).map_err(|_| validation(POLICY_UNREADABLE))?;
    let document = document
        .as_object()
        .filter(|object| object.keys().all(|k| DOCUMENT_ELEMENTS.contains(&k.as_str())))
        .ok_or_else(|| validation(POLICY_INVALID))?;
    if let Some(version) = document.get("Version") {
        if !matches!(version.as_str(), Some("2012-10-17" | "2008-10-17")) {
            return Err(validation(POLICY_INVALID));
        }
    }
    let statements: Vec<Value> = match document.get("Statement") {
        Some(statement @ Value::Object(_)) => vec![statement.clone()],
        Some(Value::Array(list)) if !list.is_empty() => list.clone(),
        _ => return Err(validation(POLICY_INVALID)),
    };
    let root = caller_root_arn(region);
    let mut checked = Vec::with_capacity(statements.len());
    for statement in &statements {
        checked.push(checked_statement(statement, &root)?);
    }
    // A statement with any condition is taken to restrict an Allow to everyone.
    if checked
        .iter()
        .any(|s| s.effect == "Allow" && s.everyone && s.condition.is_none())
    {
        return Err(validation(POLICY_PUBLIC));
    }
    let denies = |action: &str| {
        checked.iter().any(|s| {
            s.effect == "Deny"
                && s.to_caller
                && s.actions.iter().any(|pattern| action_matches(pattern, action))
                && s.condition.is_none()
        })
    };
    if !bypass && denies(PUT_POLICY) && denies(DELETE_POLICY) {
        // Refused only when the caller could neither replace nor delete the policy.
        return Err(validation(LOCKOUT));
    }
    // Kept in the form the caller sent.
    Ok(policy.to_string())
}

/// Whether an IAM principal ARN has DSQL's shape: an account's root, a role or
/// a user, or a role session.
fn known_principal(arn: &str) -> bool {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    match parts.as_slice() {
        [_, _, "sts", "", account, rest] => {
            account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit()) && rest.starts_with("assumed-role/")
        }
        [_, _, "iam", "", account, rest] => {
            account.len() == 12
                && account.bytes().all(|b| b.is_ascii_digit())
                && (*rest == "root"
                    || rest.strip_prefix("role/").is_some_and(|name| !name.is_empty())
                    || rest.strip_prefix("user/").is_some_and(|name| !name.is_empty()))
        }
        _ => false,
    }
}

/// A value, or a non-empty list of values, as text.
fn texts(node: &Value) -> R<Vec<String>> {
    match node {
        Value::Null => Ok(Vec::new()),
        Value::String(_) | Value::Bool(_) | Value::Number(_) => Ok(vec![spelled(node)]),
        Value::Array(list) if !list.is_empty() => list
            .iter()
            .map(|item| match item {
                Value::String(_) | Value::Bool(_) | Value::Number(_) => Ok(spelled(item)),
                _ => Err(validation(POLICY_INVALID)),
            })
            .collect(),
        _ => Err(validation(POLICY_INVALID)),
    }
}

fn checked_statement(statement: &Value, root: &str) -> R<CheckedStatement> {
    let object = statement
        .as_object()
        .filter(|object| object.keys().all(|k| STATEMENT_ELEMENTS.contains(&k.as_str())))
        .ok_or_else(|| validation(POLICY_INVALID))?;
    let effect = match object.get("Effect").and_then(Value::as_str) {
        Some("Allow") => "Allow",
        Some("Deny") => "Deny",
        _ => return Err(validation(POLICY_INVALID)),
    };
    if object.contains_key("NotPrincipal")
        || !object.contains_key("Principal")
        || object.contains_key("NotResource")
        || !object.contains_key("Resource")
    {
        return Err(validation(POLICY_UNREADABLE));
    }
    let principal = &object["Principal"];
    let (everyone, principals): (bool, Vec<String>) = match principal {
        Value::String(value) if value == "*" => (true, Vec::new()),
        Value::Object(map) if !map.is_empty() => {
            if let Some(service) = map.get("Service") {
                let public = texts(service)?.iter().any(|text| text == "*");
                return Err(validation(if public { POLICY_INVALID } else { SERVICE_PRINCIPAL }));
            }
            let mut principals = Vec::new();
            for (kind, value) in map {
                match kind.as_str() {
                    "AWS" => principals = texts(value)?,
                    "Federated" => {
                        texts(value)?;
                    }
                    _ => return Err(validation(POLICY_INVALID)),
                }
            }
            let everyone = principals.iter().any(|arn| arn == "*");
            (everyone, principals)
        }
        _ => return Err(validation(POLICY_INVALID)),
    };
    // An account id alone is its root ARN.
    for arn in &principals {
        let account = arn.len() == 12 && arn.bytes().all(|b| b.is_ascii_digit());
        if arn != "*" && !account && !known_principal(arn) {
            return Err(validation(POLICY_INVALID));
        }
    }
    let actions = texts(object.get("Action").unwrap_or(&Value::Null))?;
    texts(object.get("NotAction").unwrap_or(&Value::Null))?;
    texts(object.get("Resource").unwrap_or(&Value::Null))?;
    texts(object.get("NotResource").unwrap_or(&Value::Null))?;
    let condition = object.get("Condition").filter(|c| !c.is_null()).cloned();
    if let Some(condition) = &condition {
        let operators = condition.as_object().ok_or_else(|| validation(POLICY_INVALID))?;
        for keys in operators.values() {
            let keys = keys.as_object().ok_or_else(|| validation(POLICY_INVALID))?;
            for items in keys.values() {
                texts(items)?;
            }
        }
    }
    let to_caller = everyone || principals.iter().any(|arn| arn == root);
    Ok(CheckedStatement {
        effect,
        everyone,
        to_caller,
        actions,
        condition,
    })
}

fn action_matches(pattern: &str, action: &str) -> bool {
    pattern == "*" || pattern == "dsql:*" || pattern.eq_ignore_ascii_case(action)
}

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

/// The cluster a tag call names, refused as DSQL refuses a bad ARN.
fn cluster_for_arn(state: &DsqlState, region: &str, arn: &str, action: &str) -> R<Value> {
    let Some((identifier, arn_region)) = cluster_id_of_arn(arn) else {
        return Err(Fault::new(
            "AccessDeniedException",
            403,
            format!(
                "Invalid input for 'resourceArn'. The cluster ARN that you specified isn't valid. \
                 Provide the cluster ARN in the format \
                 'arn:partition:dsql:region:account-id:cluster/cluster-id' and try again. \
                 User is not authorized to perform: dsql:{action} on resource: *"
            ),
        ));
    };
    if arn_region != region {
        return Err(Fault::new(
            "BadRequestException",
            400,
            format!("Invalid input resource arn: expected region {region}"),
        ));
    }
    state
        .clusters
        .get(&key(&arn_region, &identifier))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| Fault::new("NotFoundException", 404, "Resource was not found"))
}

fn tag_resource(state: &DsqlState, region: &str, arn: &str, tags: &Tags) -> Reply {
    let mut cluster = cluster_for_arn(state, region, arn, "TagResource")?;
    let mut merged = tags_of(&cluster);
    merged.extend(tags.iter().map(|(k, v)| (k.clone(), v.clone())));
    cluster["tags"] = json!(merged);
    store(state, &cluster);
    Ok(json!({}))
}

fn untag_resource(state: &DsqlState, region: &str, arn: &str, keys: &[String]) -> Reply {
    let mut cluster = cluster_for_arn(state, region, arn, "UntagResource")?;
    let mut remaining = tags_of(&cluster);
    remaining.retain(|tag, _| !keys.contains(tag));
    cluster["tags"] = json!(remaining);
    store(state, &cluster);
    Ok(json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::tags;

    const PROTECTED_MESSAGE: &str = "Can't delete cluster: Deletion protection is enabled. To \
                                     proceed, disable deletion protection and try again.";

    fn state() -> Arc<DsqlState> {
        Arc::new(DsqlState::new(&None))
    }

    fn create(state: &DsqlState, request: &Value) -> Value {
        create_cluster(state, request, "us-east-1").unwrap()
    }

    fn unprotected(state: &DsqlState, tags: Value) -> String {
        let mut request = json!({ "deletionProtectionEnabled": false });
        request["tags"] = tags;
        identifier(&create(state, &request))
    }

    fn identifier(response: &Value) -> String {
        response["identifier"].as_str().unwrap().to_string()
    }

    fn listed(state: &DsqlState, max: Option<&str>, token: Option<&str>) -> Vec<String> {
        list_clusters(state, "us-east-1", max, token).unwrap()["clusters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["identifier"].as_str().unwrap().to_string())
            .collect()
    }

    fn fresh_state() -> Arc<DsqlState> {
        state()
    }

    /// A policy granting the account root every DSQL action.
    fn grant_policy() -> String {
        json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "root",
                "Effect": "Allow",
                "Principal": { "AWS": [account_id()] },
                "Action": "dsql:*",
                "Resource": "*"
            }]
        })
        .to_string()
    }

    fn put(state: &DsqlState, id: &str, policy: Option<&str>, expected: Option<&str>) -> R<Value> {
        let mut request = json!({});
        if let Some(policy) = policy {
            request["policy"] = json!(policy);
        }
        if let Some(expected) = expected {
            request["expectedPolicyVersion"] = json!(expected);
        }
        put_cluster_policy(state, &request, "us-east-1", id)
    }

    fn version_message(id: &str, version: &str) -> String {
        format!(
            "Aurora DSQL can't find policy version {version} for resource {id}. Verify that the \
             policy exists and that the version is correct."
        )
    }

    #[test]
    fn cluster_ids_round_trip_and_refuse_the_wrong_shape() {
        // The UUID 00000000-0000-0000-0000-000000000001, as measured on DSQL.
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaae";
        let decoded = decode_id(id).unwrap();
        assert_eq!(decoded[15], 1);
        assert_eq!(encode_id(&decoded), id);
        let made = identifier(&create(&state(), &json!({})));
        assert_eq!(made.len(), 26);
        assert_eq!(decode_id(&made).map(|bytes| encode_id(&bytes)).as_deref(), Some(made.as_str()));
        // The last character leaves two zero bits, so 'b' names no UUID.
        assert!(decode_id("aaaaaaaaaaaaaaaaaaaaaaaaab").is_none());
        assert!(decode_id("AAAAAAAAAAAAAAAAAAAAAAAAAA").is_none());

        let short = get_cluster(&state(), "us-east-1", "short").unwrap_err();
        assert_eq!((short.status, short.code), (400, "ValidationException"));
        assert_eq!(
            short.message,
            "1 validation error detected: Value at 'identifier' failed to satisfy constraint: \
             Member must satisfy regular expression pattern: [a-z0-9]{26}"
        );
        let unset = get_cluster(&state(), "us-east-1", "aaaaaaaaaaaaaaaaaaaaaaaaab").unwrap_err();
        assert_eq!(unset.code, "ValidationException");
        assert_eq!(
            unset.message,
            "Invalid input 'identifier: aaaaaaaaaaaaaaaaaaaaaaaaab'. The cluster identifier format \
             is invalid. Provide a valid cluster identifier and try again."
        );
        let absent = get_cluster(&state(), "us-east-1", id).unwrap_err();
        assert_eq!((absent.status, absent.code), (404, "ResourceNotFoundException"));
        assert_eq!(
            absent.message,
            format!(
                "The resource with ARN arn:aws:dsql:us-east-1:{}:cluster/{id} doesn't exist. \
                 Verify the ARN and try again.",
                account_id()
            )
        );
        assert_eq!(absent.extra["resourceType"], "cluster");
    }

    /// AC-1: the create answer and a later get.
    #[test]
    fn ac1_create_answers_creating_and_a_later_get_active() {
        let state = state();
        let made = create(&state, &json!({ "tags": { "env": "dev" } }));
        assert_eq!(made["status"], "CREATING");
        assert_eq!(made["deletionProtectionEnabled"], true);
        assert_eq!(
            made["arn"],
            format!("arn:aws:dsql:us-east-1:{}:cluster/{}", account_id(), identifier(&made))
        );
        assert_eq!(made["endpoint"], format!("{}.dsql.us-east-1.{}", identifier(&made), ENDPOINT_SUFFIX));
        assert_eq!(made["encryptionDetails"]["encryptionType"], "AWS_OWNED_KMS_KEY");
        assert_eq!(made["encryptionDetails"]["encryptionStatus"], "ENABLED");
        assert!(made.get("multiRegionProperties").is_none());

        let got = get_cluster(&state, "us-east-1", &identifier(&made)).unwrap();
        assert_eq!(got["status"], "ACTIVE");
        assert_eq!(got["deletionProtectionEnabled"], true);
        let response = cluster_response(&got);
        assert_eq!(response["tags"], json!({ "env": "dev" }));
        assert_eq!(response["identifier"], made["identifier"]);

        let key: &str = "arn:aws:kms:us-east-1:000000000000:key/12345678-1234-1234-1234-123456789012";
        let custom = create(&state, &json!({ "kmsEncryptionKey": key }));
        assert_eq!(custom["encryptionDetails"]["encryptionType"], "CUSTOMER_MANAGED_KMS_KEY");
        assert_eq!(custom["encryptionDetails"]["kmsKeyArn"], key);
        let reserved = create(&state, &json!({ "kmsEncryptionKey": "AWS_OWNED_KMS_KEY" }));
        assert_eq!(reserved["encryptionDetails"]["encryptionType"], "AWS_OWNED_KMS_KEY");
    }

    /// AC-2: a cluster with default settings.
    #[test]
    fn ac2_protected_cluster_refuses_delete_until_protection_is_turned_off() {
        let state = state();
        let made = create(&state, &json!({}));
        let id = identifier(&made);
        let refused = delete_cluster(&state, "us-east-1", &id).unwrap_err();
        assert_eq!((refused.status, refused.code), (400, "ValidationException"));
        assert_eq!(refused.message, PROTECTED_MESSAGE);
        assert_eq!(refused.extra, json!({ "reason": "deletionProtectionEnabled" }).as_object().unwrap().clone());
        // Still there, still protected.
        assert_eq!(get_cluster(&state, "us-east-1", &id).unwrap()["status"], "ACTIVE");

        let updated = update_cluster(&state, &json!({ "deletionProtectionEnabled": false }), "us-east-1", &id).unwrap();
        assert_eq!(updated["status"], "UPDATING");
        assert_eq!(updated["identifier"], id);
        assert_eq!(
            get_cluster(&state, "us-east-1", &id).unwrap()["deletionProtectionEnabled"],
            false
        );

        let gone = delete_cluster(&state, "us-east-1", &id).unwrap();
        assert_eq!(gone["status"], "DELETING");
        assert_eq!(gone["identifier"], id);
        let absent = get_cluster(&state, "us-east-1", &id).unwrap_err();
        assert_eq!(absent.code, "ResourceNotFoundException");
        assert_eq!(
            absent.message,
            format!(
                "The resource with ARN {} doesn't exist. Verify the ARN and try again.",
                made["arn"].as_str().unwrap()
            )
        );
        assert!(listed(&state, None, None).is_empty());
    }

    /// The plan's must-not-break check: protection as set at create, crossed
    /// with every update of it.
    #[test]
    fn protected_cluster_cannot_be_deleted() {
        for (create_member, created_protected) in [
            (None, true),
            (Some(json!(true)), true),
            (Some(json!(false)), false),
        ] {
            for (update_member, expect_protected) in [
                (None, created_protected),
                (Some(json!(true)), true),
                (Some(json!(false)), false),
            ] {
                let state = state();
                let mut request = json!({});
                if let Some(member) = create_member.clone() {
                    request["deletionProtectionEnabled"] = member;
                }
                let id = identifier(&create(&state, &request));
                if let Some(member) = update_member.clone() {
                    let mut update = json!({});
                    update["deletionProtectionEnabled"] = member;
                    update_cluster(&state, &update, "us-east-1", &id).unwrap();
                }
                let stored = get_cluster(&state, "us-east-1", &id).unwrap()["deletionProtectionEnabled"]
                    .as_bool()
                    .unwrap();
                assert_eq!(stored, expect_protected);

                let outcome = delete_cluster(&state, "us-east-1", &id);
                let case = format!("create {create_member:?}, update {update_member:?}");
                if expect_protected {
                    let refused = outcome.unwrap_err();
                    assert_eq!((refused.status, refused.code), (400, "ValidationException"), "{case}");
                    assert_eq!(refused.message, PROTECTED_MESSAGE, "{case}");
                    assert_eq!(refused.extra["reason"], "deletionProtectionEnabled", "{case}");
                    assert!(state.clusters.get(&key("us-east-1", &id)).is_some(), "{case}");
                } else {
                    assert_eq!(outcome.unwrap()["status"], "DELETING", "{case}");
                    assert!(state.clusters.get(&key("us-east-1", &id)).is_none(), "{case}");
                }
            }
        }
    }

    #[test]
    fn deletion_protection_reads_text_as_dsql_does() {
        let yes = create(&state(), &json!({ "deletionProtectionEnabled": "TRUE" }));
        assert_eq!(yes["deletionProtectionEnabled"], true);
        let no = create(&state(), &json!({ "deletionProtectionEnabled": "FALSE" }));
        assert_eq!(no["deletionProtectionEnabled"], false);
        for (value, message) in [
            (json!(""), "Unexpected token received from parser"),
            (json!(1), "NUMBER_VALUE cannot be converted to Boolean"),
            (json!({ "a": 1 }), "Start of structure or map found where not expected"),
        ] {
            let mut request = json!({});
            request["deletionProtectionEnabled"] = value.clone();
            let err = create_cluster(&state(), &request, "us-east-1").unwrap_err();
            assert_eq!((err.status, err.code), (400, "SerializationException"), "{value}");
            assert_eq!(err.message, message, "{value}");
        }
    }

    /// AC-3: a client token.
    #[test]
    fn ac3_client_token_reused_with_other_tags_conflicts() {
        let state = state();
        let first = create(&state, &json!({ "clientToken": "token-1", "tags": { "env": "dev" } }));
        let err = create_cluster(
            &state,
            &json!({ "clientToken": "token-1", "tags": { "env": "prod" } }),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!((err.status, err.code), (409, "ConflictException"));
        assert_eq!(err.message, "Requests using a client token should supply identical request parameters");
        assert!(err.extra.is_empty());

        let again = create(&state, &json!({ "tags": { "env": "dev" }, "clientToken": "token-1" }));
        assert_eq!(identifier(&again), identifier(&first));
        assert_eq!(again["status"], "CREATING");
        let other = create(&state, &json!({ "clientToken": "token-2", "tags": { "env": "prod" } }));
        assert_ne!(identifier(&other), identifier(&first));
        assert_eq!(listed(&state, None, None).len(), 2);
    }

    #[test]
    fn client_token_is_bound_to_every_create_parameter() {
        let state = fresh_state();
        let base = json!({ "clientToken": "t", "deletionProtectionEnabled": false, "kmsEncryptionKey": "k", "policy": grant_policy() });
        create(&state, &base);
        for changed in [
            json!({ "deletionProtectionEnabled": true }),
            json!({ "kmsEncryptionKey": "other" }),
            json!({ "policy": null }),
            json!({ "multiRegionProperties": { "witnessRegion": "eu-west-1" } }),
        ] {
            let mut request = base.clone();
            for (name, value) in changed.as_object().unwrap() {
                request[name] = value.clone();
            }
            let err = create_cluster(&state, &request, "us-east-1").unwrap_err();
            assert_eq!(err.code, "ConflictException", "{changed}");
        }
        // The same token in another Region is a new cluster.
        assert_eq!(listed(&state, None, None).len(), 1);
        create_cluster(&state, &base, "eu-west-1").unwrap();
        create_cluster(&state, &base, "eu-west-1").unwrap();
        assert_eq!(listed(&state, None, None).len(), 1);
        assert_eq!(list_clusters(&state, "eu-west-1", None, None).unwrap()["clusters"].as_array().unwrap().len(), 1);
    }

    /// AC-5: three clusters, one deleted between pages.
    #[test]
    fn ac5_paging_skips_and_repeats_nothing_when_a_cluster_is_deleted() {
        let state = state();
        let base = now_millis() - 10_000;
        let created = |seconds_ago: i64| {
            let id = unprotected(&state, json!({}));
            let stored = key("us-east-1", &id);
            let mut record = state.clusters.get(&stored).unwrap().value().clone();
            record["creationTime"] = json!(base - seconds_ago * 1000);
            state.clusters.insert(stored, record);
            id
        };
        let a = created(30);
        let b = created(20);
        let c = created(10);
        assert_eq!(listed(&state, None, None), [a.clone(), b.clone(), c.clone()]);

        let first = list_clusters(&state, "us-east-1", Some("1"), None).unwrap();
        assert_eq!(first["clusters"][0]["identifier"], json!(a));
        let token = first["nextToken"].as_str().unwrap().to_string();
        assert!(first.get("multiRegionProperties").is_none());

        delete_cluster(&state, "us-east-1", &b).unwrap();
        let second = list_clusters(&state, "us-east-1", Some("1"), Some(&token)).unwrap();
        assert_eq!(second["clusters"].as_array().unwrap().len(), 1);
        assert_eq!(second["clusters"][0]["identifier"], c.as_str());
        assert!(second.get("nextToken").is_none(), "only {c} remained after {b} was deleted");

        // The last page's token still ends the listing after its first cluster goes too.
        delete_cluster(&state, "us-east-1", &c).unwrap();
        let last = list_clusters(&state, "us-east-1", Some("1"), Some(&token)).unwrap();
        assert_eq!(last["clusters"], json!([]));
    }

    #[test]
    fn list_refuses_a_bad_page_size_and_token() {
        for (size, bound) in [("0", "greater than or equal to 1"), ("101", "less than or equal to 100")] {
            let err = list_clusters(&state(), "us-east-1", Some(size), None).unwrap_err();
            assert_eq!(err.code, "ValidationException");
            assert_eq!(
                err.message,
                format!(
                    "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: \
                     Member must have value {bound}"
                )
            );
        }
        let err = list_clusters(&state(), "us-east-1", None, Some("not-a-token")).unwrap_err();
        assert_eq!((err.status, err.code), (400, "ValidationException"));
        assert_eq!(err.message, INVALID_PAGE_TOKEN);
        assert_eq!(err.extra["reason"], "fieldValidationFailed");
        assert_eq!(err.extra["fieldList"], json!([{ "name": "next-token", "message": INVALID_PAGE_TOKEN }]));
        // A blank token is the first page.
        assert!(list_clusters(&state(), "us-east-1", None, Some(" ")).unwrap().get("nextToken").is_none());
    }

    #[test]
    fn multi_region_cluster_waits_for_its_peers() {
        let state = state();
        // The peer comes first, so the witness cluster can name it.
        let peer = create_cluster(&state, &json!({ "deletionProtectionEnabled": false }), "us-west-2").unwrap();
        let peer_id = identifier(&peer);
        let peer_arn = peer["arn"].as_str().unwrap().to_string();
        let peer_stored = get_cluster(&state, "us-west-2", &peer_id).unwrap();
        assert_eq!(peer_stored["status"], "ACTIVE");
        assert!(peer_stored.get("multiRegionProperties").is_none());

        let group = json!({ "witnessRegion": "us-west-2", "clusters": [peer_arn] });
        let first = create(
            &state,
            &json!({ "deletionProtectionEnabled": false, "multiRegionProperties": group }),
        );
        let first_id = identifier(&first);
        let first_arn = first["arn"].as_str().unwrap().to_string();
        assert_eq!(first["status"], "PENDING_SETUP");
        assert_eq!(
            first["multiRegionProperties"],
            json!({ "witnessRegion": "us-west-2", "clusters": [peer_arn, first_arn] })
        );
        assert_eq!(get_cluster(&state, "us-east-1", &first_id).unwrap()["status"], "PENDING_SETUP");

        // The peer lists the witness cluster, but names no witness Region.
        update_cluster(&state, &json!({ "multiRegionProperties": { "clusters": [first_arn] } }), "us-west-2", &peer_id).unwrap();
        assert_eq!(
            cluster_response(&get_cluster(&state, "us-west-2", &peer_id).unwrap())["multiRegionProperties"],
            json!({ "clusters": [first_arn, peer_arn] })
        );
        assert_eq!(get_cluster(&state, "us-east-1", &first_id).unwrap()["status"], "PENDING_SETUP");

        // The last peer names the others and its witness Region: every member comes out together.
        let complete = json!({ "multiRegionProperties": { "witnessRegion": "us-west-2", "clusters": [first_arn] } });
        assert_eq!(update_cluster(&state, &complete, "us-west-2", &peer_id).unwrap()["status"], "UPDATING");
        let first_stored = cluster_response(&get_cluster(&state, "us-east-1", &first_id).unwrap());
        assert_eq!(first_stored["status"], "ACTIVE");
        assert_eq!(first_stored["multiRegionProperties"], json!({ "witnessRegion": "us-west-2", "clusters": [peer_arn, first_arn] }));
        let peer_view = cluster_response(&get_cluster(&state, "us-west-2", &peer_id).unwrap());
        assert_eq!(peer_view["status"], "ACTIVE");
        assert_eq!(peer_view["multiRegionProperties"], json!({ "witnessRegion": "us-west-2", "clusters": [first_arn, peer_arn] }));
        assert_eq!(update_cluster(&state, &json!({}), "us-east-1", &first_id).unwrap()["status"], "UPDATING");
        assert_eq!(get_cluster(&state, "us-east-1", &first_id).unwrap()["status"], "ACTIVE");

        // A multi-Region cluster's deletion first waits on its peers.
        let gone = delete_cluster(&state, "us-east-1", &first_id).unwrap();
        assert_eq!(gone["status"], "PENDING_DELETE");
        // The peer left behind does not name a cluster that is gone.
        update_cluster(&state, &json!({}), "us-west-2", &peer_id).unwrap();
        assert_eq!(get_cluster(&state, "us-west-2", &peer_id).unwrap()["status"], "ACTIVE");
    }

    /// AC-4: a policy at version V.
    #[test]
    fn ac4_policy_put_and_delete_check_the_expected_version() {
        let state = state();
        let id = identifier(&create(&state, &json!({})));

        let none = put(&state, &id, Some(&grant_policy()), Some("1")).unwrap_err();
        assert_eq!((none.status, none.code), (404, "ResourceNotFoundException"));
        assert_eq!(none.message, version_message(&id, "1"));
        assert_eq!(none.extra, json!({ "resourceId": id, "resourceType": "policy" }).as_object().unwrap().clone());

        let version = put(&state, &id, Some(&grant_policy()), None).unwrap()["policyVersion"]
            .as_str()
            .unwrap()
            .to_string();
        let millis: i64 = version.parse().unwrap();
        assert!((now_millis() - millis).abs() < 3_600_000, "the version is epoch milliseconds");

        let wrong = (millis + 7).to_string();
        let put_wrong = put(&state, &id, Some(&grant_policy()), Some(wrong.as_str())).unwrap_err();
        assert_eq!((put_wrong.status, put_wrong.code), (409, "ConflictException"));
        assert_eq!(put_wrong.message, version_message(&id, &wrong));
        assert_eq!(put_wrong.extra, json!({ "resourceId": id, "resourceType": "cluster" }).as_object().unwrap().clone());
        let del_wrong = delete_cluster_policy(&state, "us-east-1", &id, Some(wrong.as_str())).unwrap_err();
        assert_eq!((del_wrong.status, del_wrong.code), (404, "ResourceNotFoundException"));
        assert_eq!(del_wrong.message, version_message(&id, &wrong));
        assert_eq!(del_wrong.extra["resourceType"], "policy");

        // The policy is unchanged.
        let kept = get_cluster_policy(&state, "us-east-1", &id).unwrap();
        assert_eq!(kept, json!({ "policy": grant_policy(), "policyVersion": version }));

        let next = put(&state, &id, Some(&grant_policy()), Some(&version)).unwrap()["policyVersion"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(next.parse::<i64>().unwrap() >= millis + 1);
        let deleted = delete_cluster_policy(&state, "us-east-1", &id, None).unwrap();
        assert_eq!(deleted, json!({ "policyVersion": next }));
        let gone = get_cluster_policy(&state, "us-east-1", &id).unwrap_err();
        assert_eq!((gone.status, gone.code), (404, "ResourceNotFoundException"));
        assert_eq!(
            gone.message,
            format!(
                "Aurora DSQL can't find the policy for the resource {id}. Verify that the policy exists."
            )
        );
        assert_eq!(delete_cluster_policy(&state, "us-east-1", &id, None).unwrap_err().code, "ResourceNotFoundException");
    }

    #[test]
    fn policy_at_create_is_kept_with_the_create_time_as_its_version() {
        let state = state();
        let made = create(&state, &json!({ "policy": grant_policy() }));
        let id = identifier(&made);
        assert!(made.get("policy").is_none());
        let stored = state.clusters.get(&key("us-east-1", &id)).unwrap().value().clone();
        assert_eq!(stored["policyVersion"], stored["creationTime"]);
        assert_eq!(
            get_cluster_policy(&state, "us-east-1", &id).unwrap()["policy"],
            grant_policy()
        );
    }

    #[test]
    fn policy_checks_its_length_and_shape() {
        let state = state();
        let id = identifier(&create(&state, &json!({})));
        let prefix = "1 validation error detected: Value at 'policy' failed to satisfy constraint: ";
        let long = "x".repeat(20481);
        for (policy, constraint) in [
            (None, "Member must not be null"),
            (Some(""), "Member must have length greater than or equal to 1"),
            (Some(long.as_str()), "Member must have length less than or equal to 20480"),
        ] {
            let err = put(&state, &id, policy, None).unwrap_err();
            assert_eq!(err.code, "ValidationException");
            assert_eq!(err.message, format!("{prefix}{constraint}"));
        }
        let state = fresh_state();
        let id = identifier(&create(&state, &json!({})));
        let at_limit = json!({ "Version": "2012-10-17", "Statement": [{ "Sid": "s".repeat(20200), "Effect": "Allow", "Principal": { "AWS": [account_id()] }, "Action": "dsql:*", "Resource": "*" }] }).to_string();
        assert!(at_limit.len() <= 20480, "{}", at_limit.len());
        put(&state, &id, Some(&at_limit), None).unwrap();
        // Each case is the `Statement` member of a document.
        let invalid = |statements: &str| {
            let document = format!(r#"{{"Statement":{statements}}}"#);
            let err = put(&state, &id, Some(&document), None).unwrap_err();
            assert_eq!(err.code, "ValidationException", "{statements}");
            err.message
        };
        assert_eq!(put(&state, &id, Some("{"), None).unwrap_err().message, POLICY_UNREADABLE);
        assert_eq!(put(&state, &id, Some("[]"), None).unwrap_err().message, POLICY_INVALID);
        assert_eq!(invalid("[]"), POLICY_INVALID);
        assert_eq!(invalid("[1]"), POLICY_INVALID);
        assert_eq!(invalid(r#"[{"Effect":"Allow","Principal":"*","Action":"dsql:*","Resource":"*"}]"#), POLICY_PUBLIC);
        assert_eq!(put(&state, &id, Some(r#"{"Statement":[],"Extra":1}"#), None).unwrap_err().message, POLICY_INVALID);
        assert_eq!(invalid(r#"[{"Sid":"s","Effect":"allow","Principal":{"AWS":"000000000000"},"Action":"dsql:*","Resource":"*"}]"#), POLICY_INVALID);
        assert_eq!(invalid(r#"[{"Effect":"Allow","Principal":{"AWS":"000000000000"},"Action":"dsql:*"}]"#), POLICY_UNREADABLE);
        assert_eq!(invalid(r#"[{"Effect":"Allow","Principal":{"AWS":"000000000000"},"Action":"dsql:*","Resource":"*","NotPrincipal":"*"}]"#), POLICY_UNREADABLE);
        assert_eq!(put(&state, &id, Some(r#"{"Version":"2020-01-01","Statement":[{"Effect":"Allow","Principal":{"AWS":["000000000000"]},"Action":"dsql:*","Resource":"*"}]}"#), None).unwrap_err().message, POLICY_INVALID);
        assert_eq!(invalid(r#"[{"Effect":"Allow","Principal":"nobody","Action":"dsql:*","Resource":"*"}]"#), POLICY_INVALID);
        assert_eq!(invalid(r#"[{"Effect":"Allow","Principal":{},"Action":"dsql:*","Resource":"*"}]"#), POLICY_INVALID);
        assert_eq!(invalid(r#"[{"Effect":"Allow","Principal":{"Service":"*"},"Action":"dsql:*","Resource":"*"}]"#), POLICY_INVALID);
        assert_eq!(invalid(r#"[{"Effect":"Allow","Principal":{"Service":"dsql.amazonaws.com"},"Action":"dsql:*","Resource":"*"}]"#), SERVICE_PRINCIPAL);
        assert_eq!(invalid(r#"[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123:root"},"Action":"dsql:*","Resource":"*"}]"#), POLICY_INVALID);
        put(&state, &id, Some(r#"{"Statement":[{"Effect":"Allow","Principal":{"Federated":"x"},"Action":"dsql:*","Resource":"*"}]}"#), None).unwrap();
        assert_eq!(invalid(r#"[{"Effect":"Allow","Principal":{"AWS":"000000000000"},"Action":"dsql:*","Resource":"*","Condition":{"StringEquals":"x"}}]"#), POLICY_INVALID);
        // A grant to everyone that a condition restricts is not public.
        put(&state, &id, Some(r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"dsql:*","Resource":"*","Condition":{"StringEquals":{"dsql:clusterArn":"arn:aws:dsql:us-east-1:000000000000:cluster/aaaaaaaaaaaaaaaaaaaaaaaaae"}}}]}"#), None).unwrap();
        put(&state, &id, Some(r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"dsql:*","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}]}"#), None).unwrap();
        assert_eq!(invalid(r#"[{"Effect":"Allow","Principal":{"AWS":["*","000000000000"]},"Action":"dsql:*","Resource":"*"}]"#), POLICY_PUBLIC);
    }

    #[test]
    fn policy_cannot_lock_the_caller_out_unless_bypassed() {
        let state = state();
        let id = identifier(&create(&state, &json!({})));
        let lockout = |statements: Value| {
            json!({ "Version": "2012-10-17", "Statement": statements }).to_string()
        };
        let deny_put = json!({ "Effect": "Deny", "Principal": "*", "Action": "dsql:PutClusterPolicy", "Resource": "*" });
        let deny_delete = json!({ "Effect": "Deny", "Principal": { "AWS": "arn:aws:iam::012345678901:root" }, "Action": "dsql:DeleteClusterPolicy", "Resource": "*" });
        let deny_root = |action: &str| {
            json!({ "Effect": "Deny", "Principal": { "AWS": caller_root_arn("us-east-1") }, "Action": action, "Resource": "*" })
        };

        // Denying only one of the two leaves the caller a way out.
        put(&state, &id, Some(&lockout(json!([deny_put]))), None).unwrap();
        // Another account's root is not the caller.
        put(&state, &id, Some(&lockout(json!([deny_put, deny_delete]))), None).unwrap();
        let both = lockout(json!([deny_put, deny_root("dsql:DeleteClusterPolicy")]));
        let err = put(&state, &id, Some(&both), None).unwrap_err();
        assert_eq!((err.status, err.code), (400, "ValidationException"));
        assert_eq!(err.message, LOCKOUT);
        assert!(err.extra.is_empty());
        let mut bypassed = json!({ "policy": both, "bypassPolicyLockoutSafetyCheck": true });
        let version = put_cluster_policy(&state, &bypassed, "us-east-1", &id).unwrap()["policyVersion"].clone();
        bypassed["bypassPolicyLockoutSafetyCheck"] = json!(false);
        bypassed["expectedPolicyVersion"] = version;
        let err = put_cluster_policy(&state, &bypassed, "us-east-1", &id).unwrap_err();
        assert_eq!(err.message, LOCKOUT);

        // A lockout at create is refused too, with a wildcard on both actions.
        let fresh = fresh_state();
        let wildcard = lockout(json!([{ "Effect": "Deny", "Principal": "*", "Action": "dsql:*", "Resource": "*" }]));
        let mut request = json!({ "policy": wildcard });
        let err = create_cluster(&fresh, &request, "us-east-1").unwrap_err();
        assert_eq!(err.message, LOCKOUT);
        request["bypassPolicyLockoutSafetyCheck"] = json!(true);
        create_cluster(&fresh, &request, "us-east-1").unwrap();
    }

    #[test]
    fn vpc_endpoint_service_name_follows_the_region() {
        let state = state();
        let id = identifier(&create(&state, &json!({})));
        let suffix = regional_service_suffix("us-east-1");
        assert_eq!(suffix.len(), 4);
        assert!(suffix.bytes().all(|b| ALPHABET.contains(&b)));
        assert_eq!(regional_service_suffix("us-east-1"), suffix);
        assert_ne!(regional_service_suffix("eu-west-1"), suffix);
        assert_eq!(
            get_cluster(&state, "us-east-1", &id).unwrap()["endpoint"],
            format!("{id}.dsql.us-east-1.{ENDPOINT_SUFFIX}")
        );
    }

    #[test]
    fn tags_follow_the_cluster_arn() {
        let state = state();
        let arn = create(&state, &json!({ "tags": { "env": "dev" } }))["arn"].as_str().unwrap().to_string();
        let listed = cluster_for_arn(&state, "us-east-1", &arn, "ListTagsForResource").unwrap();
        assert_eq!(json!({ "tags": tags_of(&listed) }), json!({ "tags": { "env": "dev" } }));

        tag_resource(&state, "us-east-1", &arn, &tags::from_map(&json!({ "team": "a b", "env": "prod" }))).unwrap();
        let stored = cluster_for_arn(&state, "us-east-1", &arn, "ListTagsForResource").unwrap();
        assert_eq!(stored["tags"], json!({ "env": "prod", "team": "a b" }));
        untag_resource(&state, "us-east-1", &arn, &["team".to_string(), "absent".to_string()]).unwrap();
        let stored = cluster_for_arn(&state, "us-east-1", &arn, "ListTagsForResource").unwrap();
        assert_eq!(stored["tags"], json!({ "env": "prod" }));
        // Tags sit on the cluster, so a get shows them.
        let got = get_cluster(&state, "us-east-1", identifier_of_arn(&arn).as_str()).unwrap();
        assert_eq!(cluster_response(&got)["tags"], json!({ "env": "prod" }));

        let malformed = cluster_for_arn(&state, "us-east-1", "arn:aws:s3:::bucket", "TagResource").unwrap_err();
        assert_eq!((malformed.status, malformed.code), (403, "AccessDeniedException"));
        assert_eq!(
            malformed.message,
            "Invalid input for 'resourceArn'. The cluster ARN that you specified isn't valid. \
             Provide the cluster ARN in the format \
             'arn:partition:dsql:region:account-id:cluster/cluster-id' and try again. \
             User is not authorized to perform: dsql:TagResource on resource: *"
        );
        let elsewhere = cluster_for_arn(&state, "eu-west-1", &arn, "TagResource").unwrap_err();
        assert_eq!((elsewhere.status, elsewhere.code), (400, "BadRequestException"));
        assert_eq!(elsewhere.message, "Invalid input resource arn: expected region eu-west-1");
        let other_account = arn.replace(account_id(), "111111111111");
        assert_eq!(cluster_for_arn(&state, "us-east-1", &other_account, "TagResource").unwrap_err().code, "AccessDeniedException");
        let no_cluster = format!("arn:aws:dsql:us-east-1:{}:cluster/aaaaaaaaaaaaaaaaaaaaaaaaae", account_id());
        let missing = cluster_for_arn(&state, "us-east-1", &no_cluster, "ListTagsForResource").unwrap_err();
        assert_eq!((missing.status, missing.code), (404, "NotFoundException"));
        assert_eq!(missing.message, "Resource was not found");
    }

    fn identifier_of_arn(arn: &str) -> String {
        cluster_id_of_arn(arn).unwrap().0
    }

    /// The routes through the signature switch, as `main.rs` mounts them.
    #[tokio::test]
    async fn dsql_routes_follow_the_signature() {
        let state = state();
        let routes = axum::Router::new()
            .fallback_service(axum::Router::new().nest("/_dsql", router(state.clone())))
            .layer(axum::middleware::from_fn(signed_route::rewrite));
        let made = send(&routes, "POST", "/cluster", Some("dsql"), r#"{"deletionProtectionEnabled":false}"#).await;
        assert_eq!(made.0, 200, "{}", made.1);
        let id = serde_json::from_str::<Value>(&made.1).unwrap()["identifier"]
            .as_str()
            .unwrap()
            .to_string();

        let got = send(&routes, "GET", &format!("/cluster/{id}"), Some("dsql"), "").await;
        assert_eq!(got.0, 200);
        assert_eq!(serde_json::from_str::<Value>(&got.1).unwrap()["status"], "ACTIVE");
        let listed = send(&routes, "GET", "/cluster?max-results=1", Some("dsql"), "").await;
        assert_eq!(serde_json::from_str::<Value>(&listed.1).unwrap()["clusters"].as_array().unwrap().len(), 1);

        let policy = send(&routes, "POST", &format!("/cluster/{id}/policy"), Some("dsql"), &format!(r#"{{"policy":{}}}"#, serde_json::to_string(&grant_policy()).unwrap())).await;
        assert_eq!(policy.0, 200, "{}", policy.1);
        let vpc = send(&routes, "GET", &format!("/clusters/{id}/vpc-endpoint-service-name"), Some("dsql"), "").await;
        assert_eq!(vpc.0, 200, "{}", vpc.1);
        let service = serde_json::from_str::<Value>(&vpc.1).unwrap()["serviceName"].as_str().unwrap().to_string();
        assert_eq!(service, format!("com.amazonaws.us-east-1.dsql-{}", regional_service_suffix("us-east-1")));

        let arn = format!("arn:aws:dsql:us-east-1:{}:cluster/{id}", account_id());
        let path = format!("/tags/{}", arn.replace(':', "%3A"));
        assert_eq!(send(&routes, "POST", &path, Some("dsql"), r#"{"tags":{"env":"dev"}}"#).await.0, 200);
        let tags = send(&routes, "GET", &path, Some("dsql"), "").await;
        assert_eq!(serde_json::from_str::<Value>(&tags.1).unwrap(), json!({ "tags": { "env": "dev" } }));
        let deleted = send(&routes, "DELETE", &format!("/cluster/{id}"), Some("dsql"), "").await;
        assert_eq!(deleted.0, 200);

        // Only the dsql signature reaches these paths; the prefix itself is closed.
        for scope in [Some("eks"), Some("s3"), None] {
            let (status, body) = send(&routes, "POST", "/cluster", scope, "{}").await;
            assert_eq!(status, 404, "{scope:?}: {body}");
        }
        let refused = send(&routes, "GET", "/_dsql/cluster", Some("s3"), "").await;
        assert_eq!((refused.0, refused.1.contains("InvalidBucketName")), (400, true));
        let own = send(&routes, "GET", "/_dsql/cluster", Some("dsql"), "").await;
        assert_eq!(own.0, 200);
    }

    async fn send(
        app: &axum::Router,
        method: &str,
        path: &str,
        scope: Option<&str>,
        body: &str,
    ) -> (u16, String) {
        signed_route::send(app.clone(), method, path, scope, body).await
    }

    #[test]
    fn the_error_body_carries_the_code_and_its_members() {
        let response = validation("Protected.")
            .with("reason", json!("deletionProtectionEnabled"))
            .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers().get("x-amzn-errortype").unwrap(),
            "ValidationException"
        );
        let conflict = conflict("Clash.").into_response();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
    }
}
