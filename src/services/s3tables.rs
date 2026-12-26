//! Amazon S3 Tables control plane: table buckets, namespaces, tables, policies,
//! maintenance, metrics and tags.
//!
//! Requests signed for `s3tables` are moved onto `/_s3tables` by `signed_route`
//! so the public paths do not collide with S3 bucket names. Metadata only: no
//! Iceberg REST catalog and no S3 files are written.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use serde_json::{json, Map, Value};

use crate::config::account_id;
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::rest_json;
use crate::protocol::signed_route::credential_scope;

const BUCKET_PREFIX: &str = "bucket/";
const TABLE_INFIX: &str = "/table/";
const NAMESPACE_INFIX: &str = "/namespace/";
const SSE_AES256: &str = "AES256";
const SSE_KMS: &str = "aws:kms";
const MAX_TAGS: usize = 50;
const TAG_KEY_MAX: usize = 128;
const TAG_VALUE_MAX: usize = 256;
const RESERVED_TAG_PREFIX: &str = "aws:";
const INVALID_METADATA: &str = "The specified metadata is not valid";
const DEFAULT_FORMAT_VERSION: i32 = 2;

pub struct S3TablesState {
    pub(crate) buckets: PersistedDashMap<Value>,
    pub(crate) turn: Mutex<()>,
}

impl S3TablesState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            buckets: PersistedDashMap::new("s3tables_buckets", db),
            turn: Mutex::new(()),
        }
    }
}

type App = State<Arc<S3TablesState>>;
type OpResult = Result<(u16, Value), LawsError>;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

fn bad_request(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "BadRequestException",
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
        code: "NotFoundException",
        status: 404,
        message: message.into(),
    }
}

fn smithy_bad_request(violations: &[String]) -> LawsError {
    let message = if violations.len() == 1 {
        format!("1 validation error detected: {}", violations[0])
    } else {
        format!(
            "{} validation errors detected: {}",
            violations.len(),
            violations.join("; ")
        )
    };
    bad_request(message)
}

fn now_iso() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.9fZ")
        .to_string()
}

fn new_uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<S3TablesState>) -> axum::Router {
    axum::Router::new()
        .route("/buckets", put(create_bucket_h).get(list_buckets_h))
        .route("/buckets/{arn}", get(get_bucket_h).delete(delete_bucket_h))
        .route(
            "/buckets/{arn}/encryption",
            get(get_bucket_encryption_h)
                .put(put_bucket_encryption_h)
                .delete(delete_bucket_encryption_h),
        )
        .route("/buckets/{arn}/storage-class", get(get_storage_class_h))
        .route(
            "/buckets/{arn}/metrics",
            put(put_metrics_h).get(get_metrics_h).delete(delete_metrics_h),
        )
        .route(
            "/buckets/{arn}/policy",
            put(put_bucket_policy_h)
                .get(get_bucket_policy_h)
                .delete(delete_bucket_policy_h),
        )
        .route(
            "/buckets/{arn}/maintenance/{kind}",
            put(put_bucket_maintenance_h),
        )
        .route("/buckets/{arn}/maintenance", get(get_bucket_maintenance_h))
        .route(
            "/namespaces/{arn}",
            put(create_namespace_h).get(list_namespaces_h),
        )
        .route(
            "/namespaces/{arn}/{namespace}",
            get(get_namespace_h).delete(delete_namespace_h),
        )
        .route("/tables/{arn}", get(list_tables_h))
        .route("/tables/{arn}/{namespace}", put(create_table_h))
        .route(
            "/tables/{arn}/{namespace}/{name}",
            axum::routing::delete(delete_table_h),
        )
        .route(
            "/tables/{arn}/{namespace}/{name}/rename",
            put(rename_table_h),
        )
        .route(
            "/tables/{arn}/{namespace}/{name}/metadata-location",
            get(get_metadata_location_h).put(update_metadata_location_h),
        )
        .route(
            "/tables/{arn}/{namespace}/{name}/encryption",
            get(get_table_encryption_h),
        )
        .route(
            "/tables/{arn}/{namespace}/{name}/policy",
            put(put_table_policy_h)
                .get(get_table_policy_h)
                .delete(delete_table_policy_h),
        )
        .route(
            "/tables/{arn}/{namespace}/{name}/maintenance/{kind}",
            put(put_table_maintenance_h),
        )
        .route(
            "/tables/{arn}/{namespace}/{name}/maintenance",
            get(get_table_maintenance_h),
        )
        .route("/get-table", get(get_table_query_h))
        .route(
            "/tag/{*arn}",
            get(list_tags_h)
                .post(tag_resource_h)
                .delete(untag_resource_h),
        )
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn request_region(headers: &HeaderMap, uri: &Uri) -> String {
    credential_scope(headers, uri.query())
        .map(|scope| scope.region)
        .filter(|region| !region.is_empty())
        .unwrap_or_else(|| crate::config::region().to_owned())
}

fn parse_body(raw: &[u8]) -> Result<Value, LawsError> {
    if raw.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok(Value::Object(Map::new()));
    }
    serde_json::from_slice(raw).map_err(|error| bad_request(error.to_string()))
}

fn parse_object(raw: &[u8]) -> Result<Value, LawsError> {
    let value = parse_body(raw)?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(bad_request("Malformed request body: expected a JSON object"))
    }
}

fn finish(result: OpResult) -> Response {
    match result {
        Ok((204, _)) => rest_json::no_content(),
        Ok((200, Value::Null)) => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Ok((status, body)) => rest_json::json_response(
            StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            body,
        ),
        Err(error) => rest_json::error_response(&error),
    }
}

fn scalar_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        _ => String::new(),
    }
}

fn text_field(request: &Value, field: &str) -> Option<String> {
    match request.get(field) {
        Some(value) if !value.is_null() => Some(scalar_text(value)),
        _ => None,
    }
}

fn storage_key(region: &str, name: &str) -> String {
    format!("{region}::{name}")
}

fn bucket_arn(region: &str, name: &str) -> String {
    format!(
        "arn:aws:s3tables:{region}:{}:{BUCKET_PREFIX}{name}",
        account_id()
    )
}

fn bucket_representation(bucket: &Value) -> Value {
    let mut map = Map::new();
    for field in ["arn", "name", "createdAt", "ownerAccountId", "tableBucketId"] {
        if let Some(value) = bucket.get(field) {
            map.insert(field.into(), value.clone());
        }
    }
    for field in ["encryptionConfiguration", "storageClassConfiguration"] {
        if let Some(value) = bucket.get(field).filter(|value| !value.is_null()) {
            map.insert(field.into(), value.clone());
        }
    }
    Value::Object(map)
}

fn namespace_representation(bucket_arn_value: &str, namespace: &Value) -> Value {
    let name = namespace.get("name").cloned().unwrap_or(Value::Null);
    let mut map = Map::new();
    map.insert("namespace".into(), json!([name]));
    map.insert("tableBucketARN".into(), json!(bucket_arn_value));
    if let Some(created) = namespace.get("createdAt") {
        map.insert("createdAt".into(), created.clone());
    }
    Value::Object(map)
}

fn namespace_summary(bucket_arn_value: &str, namespace: &Value) -> Value {
    let mut map = match namespace_representation(bucket_arn_value, namespace) {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    for field in ["ownerAccountId", "namespaceId", "tableBucketId"] {
        if let Some(value) = namespace.get(field) {
            map.insert(field.into(), value.clone());
        }
    }
    if let Some(owner) = namespace.get("ownerAccountId") {
        map.insert("createdBy".into(), owner.clone());
    }
    Value::Object(map)
}

fn table_representation(table: &Value) -> Value {
    let mut map = Map::new();
    map.insert(
        "name".into(),
        table.get("name").cloned().unwrap_or(Value::Null),
    );
    map.insert("type".into(), json!("customer"));
    map.insert(
        "tableARN".into(),
        table.get("arn").cloned().unwrap_or(Value::Null),
    );
    let namespace = table.get("namespace").cloned().unwrap_or(Value::Null);
    map.insert("namespace".into(), json!([namespace]));
    map.insert(
        "versionToken".into(),
        table.get("versionToken").cloned().unwrap_or(Value::Null),
    );
    for field in ["metadataLocation", "warehouseLocation"] {
        if let Some(value) = table.get(field).filter(|value| !value.is_null()) {
            map.insert(field.into(), value.clone());
        }
    }
    for (source, target) in [
        ("createdAt", "createdAt"),
        ("ownerAccountId", "createdBy"),
        ("modifiedAt", "modifiedAt"),
        ("ownerAccountId", "modifiedBy"),
        ("ownerAccountId", "ownerAccountId"),
        ("format", "format"),
        ("namespaceId", "namespaceId"),
        ("tableBucketId", "tableBucketId"),
    ] {
        if let Some(value) = table.get(source) {
            map.insert(target.into(), value.clone());
        }
    }
    Value::Object(map)
}

fn metadata_location_representation(table: &Value) -> Value {
    let mut map = Map::new();
    for field in ["metadataLocation", "vendor", "warehouseLocation"] {
        if field == "vendor" {
            continue;
        }
        if let Some(value) = table.get(field).filter(|value| !value.is_null()) {
            map.insert(field.into(), value.clone());
        }
    }
    map.insert(
        "versionToken".into(),
        table.get("versionToken").cloned().unwrap_or(Value::Null),
    );
    Value::Object(map)
}

// ---------------------------------------------------------------------------
// Bucket lookup and storage
// ---------------------------------------------------------------------------

fn bucket_name_from_arn(arn: &str) -> Option<String> {
    if !arn.starts_with("arn:") {
        return None;
    }
    let marker = format!(":{BUCKET_PREFIX}");
    let index = arn.find(&marker)?;
    Some(arn[index + marker.len()..].to_owned())
}

fn lookup_bucket(
    state: &S3TablesState,
    region: &str,
    arn: &str,
) -> Result<(String, Value), LawsError> {
    let Some(name) = bucket_name_from_arn(arn) else {
        return Err(not_found("The table bucket does not exist."));
    };
    let key = storage_key(region, &name);
    let Some(bucket) = state.buckets.get(&key).map(|entry| entry.value().clone()) else {
        return Err(not_found("The table bucket does not exist."));
    };
    if bucket.get("arn").and_then(Value::as_str) != Some(arn) {
        return Err(not_found("The table bucket does not exist."));
    }
    Ok((name, bucket))
}

fn save_bucket(state: &S3TablesState, region: &str, name: &str, bucket: &Value) {
    state
        .buckets
        .insert(storage_key(region, name), bucket.clone());
}

fn buckets_in_region(state: &S3TablesState, region: &str) -> Vec<Value> {
    let prefix = format!("{region}::");
    state
        .buckets
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect()
}

// ---------------------------------------------------------------------------
// Tag validation
// ---------------------------------------------------------------------------

fn tag_key_length_valid(key: &str) -> bool {
    let length = key.chars().count();
    (1..=TAG_KEY_MAX).contains(&length)
}

fn tag_key_chars_valid(key: &str) -> bool {
    key.chars().all(|character| {
        character.is_alphabetic()
            || character.is_numeric()
            || character.is_whitespace()
            || matches!(character, '_' | '.' | ':' | '/' | '=' | '+' | '@' | '-')
    })
}

fn validate_tags(tags: &[(String, Option<String>)]) -> Result<(), LawsError> {
    let mut violations: Vec<String> = Vec::new();
    if tags.iter().any(|(key, _)| !tag_key_length_valid(key)) {
        violations.push(
            "Value at 'tags' failed to satisfy constraint: Map keys must satisfy constraint: [Member must have length less than or equal to 128, Member must have length greater than or equal to 1]"
                .to_owned(),
        );
    }
    if tags.iter().any(|(_, value)| {
        value
            .as_deref()
            .is_none_or(|text| text.chars().count() > TAG_VALUE_MAX)
    }) {
        violations.push(
            "Value at 'tags' failed to satisfy constraint: Map value must satisfy constraint: [Member must have length less than or equal to 256]"
                .to_owned(),
        );
    }
    if !violations.is_empty() {
        return Err(smithy_bad_request(&violations));
    }
    for (key, _) in tags {
        if !tag_key_chars_valid(key) {
            return Err(bad_request(
                "The provided tags are invalid. Tag key can only contain alphanumeric characters, spaces, and _.:/=+@-",
            ));
        }
        if key.starts_with(RESERVED_TAG_PREFIX) {
            return Err(bad_request(format!(
                "Tags beginning with '{RESERVED_TAG_PREFIX}' are reserved for system use."
            )));
        }
    }
    Ok(())
}

fn require_tag_count(count: usize) -> Result<(), LawsError> {
    if count > MAX_TAGS {
        return Err(bad_request(format!(
            "The provided tags are invalid. Number of user tags must not exceed {MAX_TAGS}"
        )));
    }
    Ok(())
}

/// The controller's tags(request.get("tags")): null unless an object; values
/// other than strings become null.
fn request_tags(request: &Value) -> Option<Vec<(String, Option<String>)>> {
    let map = request.get("tags")?.as_object()?;
    Some(
        map.iter()
            .map(|(key, value)| {
                (
                    key.clone(),
                    value.as_str().map(str::to_owned),
                )
            })
            .collect(),
    )
}

fn validate_create_tags(tags: Option<&Vec<(String, Option<String>)>>) -> Result<(), LawsError> {
    if let Some(tags) = tags {
        validate_tags(tags)?;
        require_tag_count(tags.len())?;
    }
    Ok(())
}

fn tags_map(tags: Option<&Vec<(String, Option<String>)>>) -> Map<String, Value> {
    let mut map = Map::new();
    if let Some(tags) = tags {
        for (key, value) in tags {
            map.insert(
                key.clone(),
                match value {
                    Some(text) => json!(text),
                    None => Value::Null,
                },
            );
        }
    }
    map
}

fn stored_tags(node: &Value) -> Vec<(String, String)> {
    node.get("tags")
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .map(|(key, value)| (key.clone(), scalar_text(value)))
                .collect()
        })
        .unwrap_or_default()
}

fn tags_object_map(node: &Value) -> Map<String, Value> {
    node.get("tags")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Namespace and table lookup on a bucket value
// ---------------------------------------------------------------------------

fn get_namespace<'a>(bucket: &'a Value, name: &str) -> Result<&'a Value, LawsError> {
    bucket
        .get("namespaces")
        .and_then(|namespaces| namespaces.get(name))
        .ok_or_else(|| not_found("The namespace does not exist."))
}

fn get_table<'a>(namespace: &'a Value, name: &str) -> Result<&'a Value, LawsError> {
    namespace
        .get("tables")
        .and_then(|tables| tables.get(name))
        .ok_or_else(|| not_found("The table does not exist."))
}

fn find_table_by_arn<'a>(bucket: &'a Value, table_arn: &str) -> Option<&'a Value> {
    let namespaces = bucket.get("namespaces")?.as_object()?;
    for namespace in namespaces.values() {
        if let Some(tables) = namespace.get("tables").and_then(Value::as_object) {
            for table in tables.values() {
                if table.get("arn").and_then(Value::as_str) == Some(table_arn) {
                    return Some(table);
                }
            }
        }
    }
    None
}

fn find_table_location(bucket: &Value, table_arn: &str) -> Option<(String, String)> {
    let namespaces = bucket.get("namespaces")?.as_object()?;
    for (namespace_name, namespace) in namespaces {
        if let Some(tables) = namespace.get("tables").and_then(Value::as_object) {
            for (table_name, table) in tables {
                if table.get("arn").and_then(Value::as_str) == Some(table_arn) {
                    return Some((namespace_name.clone(), table_name.clone()));
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Bucket operations
// ---------------------------------------------------------------------------

fn bucket_name_valid(name: &str) -> bool {
    let chars: Vec<char> = name.chars().collect();
    let length = chars.len();
    if !(3..=63).contains(&length) {
        return false;
    }
    chars[0].is_ascii_lowercase_or_digit()
        && chars[length - 1].is_ascii_lowercase_or_digit()
        && chars
            .iter()
            .all(|character| character.is_ascii_lowercase_or_digit() || *character == '-')
}

trait LowerDigit {
    fn is_ascii_lowercase_or_digit(&self) -> bool;
}

impl LowerDigit for char {
    fn is_ascii_lowercase_or_digit(&self) -> bool {
        self.is_ascii_lowercase() || self.is_ascii_digit()
    }
}

fn validate_encryption(configuration: Option<&Value>) -> Result<(), LawsError> {
    let Some(Value::Object(configuration)) = configuration else {
        return Err(bad_request("encryptionConfiguration is required."));
    };
    let algorithm = configuration.get("sseAlgorithm");
    let algorithm_text = algorithm.and_then(Value::as_str);
    if algorithm_text != Some(SSE_AES256) && algorithm_text != Some(SSE_KMS) {
        return Err(bad_request("sseAlgorithm must be AES256 or aws:kms."));
    }
    if algorithm_text == Some(SSE_KMS) {
        let key_arn = configuration
            .get("kmsKeyArn")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty());
        if key_arn.is_none() {
            return Err(bad_request(
                "kmsKeyArn is required when sseAlgorithm is aws:kms.",
            ));
        }
    }
    Ok(())
}

fn bucket_encryption(bucket: &Value) -> Value {
    match bucket.get("encryptionConfiguration").filter(|value| !value.is_null()) {
        Some(value) => value.clone(),
        None => json!({"sseAlgorithm": SSE_AES256}),
    }
}

fn create_bucket(
    state: &S3TablesState,
    region: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let name = text_field(request, "name").unwrap_or_default();
    if !bucket_name_valid(&name) {
        return Err(bad_request(
            "Table bucket names must be 3-63 lowercase letters, numbers, or hyphens.",
        ));
    }
    let tags = request_tags(request);
    validate_create_tags(tags.as_ref())?;
    let key = storage_key(region, &name);
    let arn = bucket_arn(region, &name);
    if let Some(existing) = state.buckets.get(&key).map(|entry| entry.value().clone()) {
        if existing.get("arn").and_then(Value::as_str) == Some(arn.as_str()) {
            return Err(conflict(format!(
                "The table bucket {name} already exists."
            )));
        }
    }
    let mut bucket = Map::new();
    bucket.insert("name".into(), json!(name));
    bucket.insert("arn".into(), json!(arn));
    bucket.insert("createdAt".into(), json!(now_iso()));
    bucket.insert("ownerAccountId".into(), json!(account_id()));
    bucket.insert("tableBucketId".into(), json!(new_uuid()));
    bucket.insert(
        "encryptionConfiguration".into(),
        request
            .get("encryptionConfiguration")
            .cloned()
            .unwrap_or(Value::Null),
    );
    bucket.insert(
        "storageClassConfiguration".into(),
        request
            .get("storageClassConfiguration")
            .cloned()
            .unwrap_or(Value::Null),
    );
    bucket.insert("tags".into(), Value::Object(tags_map(tags.as_ref())));
    bucket.insert("resourcePolicy".into(), Value::Null);
    bucket.insert("metricsConfigurationEnabled".into(), json!(false));
    bucket.insert("maintenanceConfigurations".into(), json!({}));
    bucket.insert("namespaces".into(), json!({}));
    let bucket = Value::Object(bucket);
    state.buckets.insert(key, bucket);
    Ok((200, json!({"arn": arn})))
}

fn list_buckets(
    state: &S3TablesState,
    region: &str,
    prefix: Option<&str>,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let mut buckets: Vec<Value> = buckets_in_region(state, region)
        .into_iter()
        .filter(|bucket| match prefix {
            None => true,
            Some(prefix) => bucket
                .get("name")
                .map(scalar_text)
                .is_some_and(|name| name.starts_with(prefix)),
        })
        .collect();
    buckets.sort_by_key(|bucket| bucket.get("name").map(scalar_text).unwrap_or_default());
    Ok((
        200,
        json!({"tableBuckets": buckets.iter().map(bucket_representation).collect::<Vec<_>>()}),
    ))
}

fn get_bucket(state: &S3TablesState, region: &str, arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, arn)?;
    Ok((200, bucket_representation(&bucket)))
}

fn delete_bucket(state: &S3TablesState, region: &str, arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (name, bucket) = lookup_bucket(state, region, arn)?;
    let empty = bucket
        .get("namespaces")
        .and_then(Value::as_object)
        .is_none_or(|namespaces| namespaces.is_empty());
    if !empty {
        return Err(conflict("The table bucket is not empty."));
    }
    state.buckets.remove(&storage_key(region, &name));
    Ok((204, Value::Null))
}

fn get_bucket_encryption(state: &S3TablesState, region: &str, arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, arn)?;
    Ok((200, json!({"encryptionConfiguration": bucket_encryption(&bucket)})))
}

fn set_bucket_encryption(
    state: &S3TablesState,
    region: &str,
    arn: &str,
    configuration: Option<&Value>,
) -> Result<(), LawsError> {
    let (name, mut bucket) = lookup_bucket(state, region, arn)?;
    let inherited = bucket_encryption(&bucket);
    if let Some(namespaces) = bucket
        .get_mut("namespaces")
        .and_then(Value::as_object_mut)
    {
        for namespace in namespaces.values_mut() {
            if let Some(tables) = namespace.get_mut("tables").and_then(Value::as_object_mut) {
                for table in tables.values_mut() {
                    if table
                        .get("encryptionConfiguration")
                        .is_none_or(Value::is_null)
                    {
                        if let Some(map) = table.as_object_mut() {
                            map.insert(
                                "encryptionConfiguration".into(),
                                inherited.clone(),
                            );
                        }
                    }
                }
            }
        }
    }
    if let Some(map) = bucket.as_object_mut() {
        map.insert(
            "encryptionConfiguration".into(),
            configuration.cloned().unwrap_or(Value::Null),
        );
    }
    save_bucket(state, region, &name, &bucket);
    Ok(())
}

fn put_bucket_encryption(
    state: &S3TablesState,
    region: &str,
    arn: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let configuration = request.get("encryptionConfiguration");
    validate_encryption(configuration)?;
    set_bucket_encryption(state, region, arn, configuration)?;
    Ok((200, Value::Null))
}

fn delete_bucket_encryption(state: &S3TablesState, region: &str, arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    set_bucket_encryption(state, region, arn, None)?;
    Ok((204, Value::Null))
}

fn get_storage_class(state: &S3TablesState, region: &str, arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, arn)?;
    let configuration = bucket
        .get("storageClassConfiguration")
        .filter(|value| !value.is_null())
        .cloned()
        .unwrap_or_else(|| json!({"storageClass": "STANDARD"}));
    Ok((200, json!({"storageClassConfiguration": configuration})))
}

fn set_metrics(
    state: &S3TablesState,
    region: &str,
    arn: &str,
    enabled: bool,
) -> Result<(), LawsError> {
    let (name, mut bucket) = lookup_bucket(state, region, arn)?;
    if let Some(map) = bucket.as_object_mut() {
        map.insert("metricsConfigurationEnabled".into(), json!(enabled));
    }
    save_bucket(state, region, &name, &bucket);
    Ok(())
}

fn put_metrics(state: &S3TablesState, region: &str, arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    set_metrics(state, region, arn, true)?;
    Ok((204, Value::Null))
}

fn get_metrics(state: &S3TablesState, region: &str, arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, arn)?;
    if !bucket
        .get("metricsConfigurationEnabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(not_found("No such metric configuration exists"));
    }
    Ok((
        200,
        json!({"tableBucketARN": bucket.get("arn").cloned().unwrap_or(Value::Null), "id": "EntireBucket"}),
    ))
}

fn delete_metrics(state: &S3TablesState, region: &str, arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    set_metrics(state, region, arn, false)?;
    Ok((204, Value::Null))
}

fn put_bucket_policy(
    state: &S3TablesState,
    region: &str,
    arn: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let Some(policy) = request.get("resourcePolicy").and_then(Value::as_str) else {
        return Err(bad_request("resourcePolicy is required."));
    };
    let (name, mut bucket) = lookup_bucket(state, region, arn)?;
    if let Some(map) = bucket.as_object_mut() {
        map.insert("resourcePolicy".into(), json!(policy));
    }
    save_bucket(state, region, &name, &bucket);
    Ok((200, Value::Null))
}

fn get_bucket_policy(state: &S3TablesState, region: &str, arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, arn)?;
    let Some(policy) = bucket.get("resourcePolicy").filter(|value| !value.is_null()) else {
        return Err(not_found("The table bucket policy does not exist."));
    };
    Ok((200, json!({"resourcePolicy": policy})))
}

fn delete_bucket_policy(state: &S3TablesState, region: &str, arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (name, mut bucket) = lookup_bucket(state, region, arn)?;
    if bucket
        .get("resourcePolicy")
        .is_none_or(Value::is_null)
    {
        return Err(not_found("The table bucket policy does not exist."));
    }
    if let Some(map) = bucket.as_object_mut() {
        map.insert("resourcePolicy".into(), Value::Null);
    }
    save_bucket(state, region, &name, &bucket);
    Ok((204, Value::Null))
}

fn put_bucket_maintenance(
    state: &S3TablesState,
    region: &str,
    arn: &str,
    kind: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    if kind.trim().is_empty() {
        return Err(bad_request(
            "Maintenance configuration type is required.",
        ));
    }
    let (name, mut bucket) = lookup_bucket(state, region, arn)?;
    let value = request.get("value").cloned().unwrap_or(Value::Null);
    if let Some(map) = bucket.as_object_mut() {
        let maintenance = map
            .entry("maintenanceConfigurations".to_owned())
            .or_insert_with(|| json!({}));
        if let Some(maintenance) = maintenance.as_object_mut() {
            maintenance.insert(kind.to_owned(), value);
        }
    }
    save_bucket(state, region, &name, &bucket);
    Ok((200, Value::Null))
}

fn get_bucket_maintenance(state: &S3TablesState, region: &str, arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, arn)?;
    let configuration = bucket
        .get("maintenanceConfigurations")
        .cloned()
        .unwrap_or_else(|| json!({}));
    Ok((
        200,
        json!({"tableBucketARN": bucket.get("arn").cloned().unwrap_or(Value::Null), "configuration": configuration}),
    ))
}

// ---------------------------------------------------------------------------
// Namespaces
// ---------------------------------------------------------------------------

fn namespace_name(namespace: Option<&Value>) -> Result<String, LawsError> {
    let names: Vec<String> = match namespace {
        Some(Value::Array(items)) => items.iter().map(scalar_text).collect(),
        _ => Vec::new(),
    };
    if names.len() != 1 {
        return Err(bad_request("namespace must contain exactly one name."));
    }
    let name = &names[0];
    if name.trim().is_empty() {
        return Err(bad_request("Namespace name is required."));
    }
    Ok(name.clone())
}

fn create_namespace(
    state: &S3TablesState,
    region: &str,
    arn: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let name = namespace_name(request.get("namespace"))?;
    let (bucket_name, mut bucket) = lookup_bucket(state, region, arn)?;
    let exists = bucket
        .get("namespaces")
        .and_then(|namespaces| namespaces.get(&name))
        .is_some();
    if exists {
        return Err(conflict("The namespace already exists."));
    }
    let bucket_id = bucket
        .get("tableBucketId")
        .cloned()
        .unwrap_or(Value::Null);
    let namespace = json!({
        "name": name,
        "namespaceId": new_uuid(),
        "tableBucketId": bucket_id,
        "ownerAccountId": account_id(),
        "createdAt": now_iso(),
        "tables": {}
    });
    if let Some(map) = bucket.as_object_mut() {
        match map.get_mut("namespaces") {
            Some(Value::Object(namespaces)) => {
                namespaces.insert(name.clone(), namespace.clone());
            }
            _ => {
                map.insert("namespaces".into(), json!({}));
                if let Some(Value::Object(namespaces)) = map.get_mut("namespaces") {
                    namespaces.insert(name.clone(), namespace.clone());
                }
            }
        }
    }
    save_bucket(state, region, &bucket_name, &bucket);
    let response = namespace_representation(
        bucket.get("arn").and_then(Value::as_str).unwrap_or(arn),
        &namespace,
    );
    Ok((200, response))
}

fn list_namespaces(
    state: &S3TablesState,
    region: &str,
    arn: &str,
    prefix: Option<&str>,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, arn)?;
    let bucket_arn_value = bucket.get("arn").and_then(Value::as_str).unwrap_or(arn);
    let mut namespaces: Vec<Value> = bucket
        .get("namespaces")
        .and_then(Value::as_object)
        .map(|map| map.values().cloned().collect())
        .unwrap_or_default();
    namespaces.retain(|namespace| match prefix {
        None => true,
        Some(prefix) => namespace
            .get("name")
            .map(scalar_text)
            .is_some_and(|name| name.starts_with(prefix)),
    });
    namespaces.sort_by_key(|namespace| namespace.get("name").map(scalar_text).unwrap_or_default());
    Ok((
        200,
        json!({"namespaces": namespaces.iter().map(|namespace| namespace_summary(bucket_arn_value, namespace)).collect::<Vec<_>>()}),
    ))
}

fn get_namespace_op(
    state: &S3TablesState,
    region: &str,
    arn: &str,
    namespace_name_value: &str,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, arn)?;
    let namespace = get_namespace(&bucket, namespace_name_value)?;
    let bucket_arn_value = bucket.get("arn").and_then(Value::as_str).unwrap_or(arn);
    Ok((200, namespace_summary(bucket_arn_value, namespace)))
}

fn delete_namespace(
    state: &S3TablesState,
    region: &str,
    arn: &str,
    namespace_name_value: &str,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (bucket_name, mut bucket) = lookup_bucket(state, region, arn)?;
    let namespace = get_namespace(&bucket, namespace_name_value)?;
    let has_tables = namespace
        .get("tables")
        .and_then(Value::as_object)
        .is_some_and(|tables| !tables.is_empty());
    if has_tables {
        return Err(conflict("The namespace is not empty."));
    }
    if let Some(namespaces) = bucket
        .get_mut("namespaces")
        .and_then(Value::as_object_mut)
    {
        namespaces.remove(namespace_name_value);
    }
    save_bucket(state, region, &bucket_name, &bucket);
    Ok((204, Value::Null))
}

// ---------------------------------------------------------------------------
// Iceberg metadata validation
// ---------------------------------------------------------------------------

fn find_metadata_location(value: &Value) -> Option<String> {
    let Value::Object(map) = value else {
        return None;
    };
    if let Some(Value::String(direct)) = map.get("metadataLocation") {
        return Some(direct.clone());
    }
    for child in map.values() {
        if let Some(nested) = find_metadata_location(child) {
            return Some(nested);
        }
    }
    None
}

fn iceberg_to_write(metadata: &Value) -> Option<Value> {
    let iceberg = metadata.get("iceberg")?.as_object()?;
    if iceberg.contains_key("schema")
        || (iceberg.contains_key("properties") && !iceberg.contains_key("schemaV2"))
    {
        Some(Value::Object(iceberg.clone()))
    } else {
        None
    }
}

fn iceberg_invalid() -> LawsError {
    bad_request(INVALID_METADATA)
}

fn iceberg_primitive_ok(iceberg_type: &str, format_version: i32) -> bool {
    let lowered = iceberg_type.trim().to_ascii_lowercase();
    const PRIMITIVES: &[&str] = &[
        "boolean", "int", "long", "float", "double", "date", "time", "timestamp", "timestamptz",
        "string", "uuid", "binary",
    ];
    const V3_PRIMITIVES: &[&str] = &[
        "timestamp_ns",
        "timestamptz_ns",
        "variant",
        "unknown",
        "geometry",
        "geography",
    ];
    if PRIMITIVES.contains(&lowered.as_str())
        || (format_version >= 3 && V3_PRIMITIVES.contains(&lowered.as_str()))
    {
        return true;
    }
    if let Some(inner) = lowered
        .strip_prefix("decimal(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        let Some((precision, scale)) = inner.split_once(',') else {
            return false;
        };
        let precision = precision.trim();
        let scale = scale.trim();
        if precision.is_empty()
            || scale.is_empty()
            || precision.len() > 9
            || scale.len() > 9
            || !precision.chars().all(|c| c.is_ascii_digit())
            || !scale.chars().all(|c| c.is_ascii_digit())
        {
            return false;
        }
        let Ok(precision) = precision.parse::<u32>() else {
            return false;
        };
        let Ok(scale) = scale.parse::<u32>() else {
            return false;
        };
        return (1..=38).contains(&precision) && scale <= precision;
    }
    if let Some(inner) = lowered
        .strip_prefix("fixed[")
        .and_then(|rest| rest.strip_suffix(']'))
    {
        let inner = inner.trim();
        return !inner.is_empty()
            && inner.len() <= 9
            && inner.chars().all(|c| c.is_ascii_digit())
            && inner.parse::<u32>().is_ok_and(|length| length >= 1);
    }
    false
}

fn validate_iceberg_metadata(iceberg: &Value) -> Result<i32, LawsError> {
    let map = iceberg.as_object().ok_or_else(iceberg_invalid)?;
    let mut properties: HashMap<String, String> = HashMap::new();
    if let Some(given) = map.get("properties").filter(|value| !value.is_null()) {
        let Some(given) = given.as_object() else {
            return Err(iceberg_invalid());
        };
        for (key, value) in given {
            let Some(text) = value.as_str() else {
                return Err(iceberg_invalid());
            };
            properties.insert(key.clone(), text.to_owned());
        }
    }
    let format_version = match properties.get("format-version") {
        None => DEFAULT_FORMAT_VERSION,
        Some(value) => match value.trim() {
            "1" => 1,
            "2" => 2,
            "3" => 3,
            _ => return Err(iceberg_invalid()),
        },
    };
    let Some(schema) = map.get("schema").and_then(Value::as_object) else {
        return Err(iceberg_invalid());
    };
    let Some(fields) = schema.get("fields").and_then(Value::as_array) else {
        return Err(iceberg_invalid());
    };
    let mut ids: Vec<i64> = Vec::new();
    let mut given_ids = 0usize;
    for field in fields {
        if let Some(raw_id) = field.get("id").filter(|value| !value.is_null()) {
            let Some(id) = raw_id.as_i64() else {
                return Err(iceberg_invalid());
            };
            if ids.contains(&id) {
                return Err(iceberg_invalid());
            }
            ids.push(id);
            given_ids += 1;
        }
    }
    if given_ids != 0 && given_ids != fields.len() {
        return Err(iceberg_invalid());
    }
    let mut names: Vec<String> = Vec::new();
    for field in fields {
        let Some(field) = field.as_object() else {
            return Err(iceberg_invalid());
        };
        let Some(name) = field.get("name").and_then(Value::as_str) else {
            return Err(iceberg_invalid());
        };
        if name.trim().is_empty() || names.iter().any(|existing| existing == name) {
            return Err(iceberg_invalid());
        }
        names.push(name.to_owned());
        let Some(iceberg_type) = field.get("type").and_then(Value::as_str) else {
            return Err(iceberg_invalid());
        };
        let required = match field.get("required") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => return Err(iceberg_invalid()),
        };
        if !iceberg_primitive_ok(iceberg_type, format_version) {
            return Err(iceberg_invalid());
        }
        let lowered = iceberg_type.trim().to_ascii_lowercase();
        if required && lowered == "unknown" {
            return Err(iceberg_invalid());
        }
    }
    Ok(format_version)
}

fn write_initial_metadata(warehouse: &str, iceberg: &Value) -> Result<Option<String>, LawsError> {
    let format_version = validate_iceberg_metadata(iceberg)?;
    if format_version == 1 {
        return Ok(None);
    }
    let location = warehouse.trim_end_matches('/');
    Ok(Some(format!(
        "{location}/metadata/00000-{}.metadata.json",
        uuid::Uuid::new_v4()
    )))
}

fn create_warehouse() -> String {
    format!("s3://{}--table-s3", uuid::Uuid::new_v4())
}

// ---------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------

fn require_name(value: Option<&str>, message: &str) -> Result<(), LawsError> {
    match value {
        Some(name) if !name.trim().is_empty() => Ok(()),
        _ => Err(bad_request(message)),
    }
}

fn table_encryption(bucket: &Value, table: &Value) -> Value {
    match table.get("encryptionConfiguration").filter(|value| !value.is_null()) {
        Some(value) => value.clone(),
        None => bucket_encryption(bucket),
    }
}

fn create_table(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_name_value: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let name = text_field(request, "name");
    require_name(name.as_deref(), "Table name is required.")?;
    let name = name.unwrap();
    let format = text_field(request, "format").unwrap_or_default();
    if format != "ICEBERG" {
        return Err(bad_request("format must be ICEBERG."));
    }
    let tags = request_tags(request);
    validate_create_tags(tags.as_ref())?;
    let (bucket_name, mut bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    let namespace = get_namespace(&bucket, namespace_name_value)?;
    let namespace_id = namespace
        .get("namespaceId")
        .cloned()
        .unwrap_or(Value::Null);
    let duplicate = namespace
        .get("tables")
        .and_then(|tables| tables.get(&name))
        .is_some();
    if duplicate {
        return Err(conflict("The table already exists."));
    }
    let bucket_arn_value = bucket
        .get("arn")
        .and_then(Value::as_str)
        .unwrap_or(bucket_arn_value)
        .to_owned();
    let table_arn = format!("{bucket_arn_value}{TABLE_INFIX}{}", uuid::Uuid::new_v4());
    let metadata = request.get("metadata").cloned().unwrap_or(Value::Null);
    let metadata_location = find_metadata_location(&metadata);
    let now = now_iso();
    let warehouse = create_warehouse();
    let version_token = new_uuid();
    let mut table = Map::new();
    table.insert("name".into(), json!(name));
    table.insert("arn".into(), json!(table_arn));
    table.insert("namespace".into(), json!(namespace_name_value));
    table.insert("namespaceId".into(), namespace_id);
    table.insert(
        "tableBucketId".into(),
        bucket
            .get("tableBucketId")
            .cloned()
            .unwrap_or(Value::Null),
    );
    table.insert("format".into(), json!(format));
    table.insert("versionToken".into(), json!(version_token));
    table.insert(
        "metadataLocation".into(),
        metadata_location
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    table.insert("warehouseLocation".into(), json!(warehouse));
    table.insert("createdAt".into(), json!(now));
    table.insert("modifiedAt".into(), json!(now));
    table.insert("ownerAccountId".into(), json!(account_id()));
    table.insert("metadata".into(), metadata.clone());
    table.insert(
        "encryptionConfiguration".into(),
        request
            .get("encryptionConfiguration")
            .cloned()
            .unwrap_or(Value::Null),
    );
    table.insert(
        "storageClassConfiguration".into(),
        request
            .get("storageClassConfiguration")
            .cloned()
            .unwrap_or(Value::Null),
    );
    table.insert("tags".into(), Value::Object(tags_map(tags.as_ref())));
    table.insert("resourcePolicy".into(), Value::Null);
    table.insert("maintenanceConfigurations".into(), json!({}));
    if let Some(iceberg) = iceberg_to_write(&metadata) {
        let location = write_initial_metadata(&warehouse, &iceberg)?;
        table.insert(
            "metadataLocation".into(),
            location.map(Value::String).unwrap_or(Value::Null),
        );
    }
    let table = Value::Object(table);
    if let Some(map) = bucket.as_object_mut() {
        let namespace = map
            .get_mut("namespaces")
            .and_then(Value::as_object_mut)
            .and_then(|namespaces| namespaces.get_mut(namespace_name_value))
            .and_then(Value::as_object_mut);
        if let Some(namespace) = namespace {
            match namespace.get_mut("tables") {
                Some(Value::Object(tables)) => {
                    tables.insert(name.clone(), table.clone());
                }
                _ => {
                    namespace.insert("tables".into(), json!({}));
                    if let Some(Value::Object(tables)) = namespace.get_mut("tables") {
                        tables.insert(name.clone(), table.clone());
                    }
                }
            }
        }
    }
    save_bucket(state, region, &bucket_name, &bucket);
    Ok((
        200,
        json!({
            "tableARN": table.get("arn").cloned().unwrap_or(Value::Null),
            "versionToken": table.get("versionToken").cloned().unwrap_or(Value::Null)
        }),
    ))
}

fn get_table_op(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_name_value: &str,
    name: &str,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    let namespace = get_namespace(&bucket, namespace_name_value)?;
    let table = get_table(namespace, name)?;
    Ok((200, table_representation(table)))
}

fn get_table_by_arn(state: &S3TablesState, region: &str, table_arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let Some(infix) = table_arn.rfind(TABLE_INFIX) else {
        return Err(not_found("The table does not exist."));
    };
    let (_, bucket) = lookup_bucket(state, region, &table_arn[..infix])?;
    let table = find_table_by_arn(&bucket, table_arn)
        .ok_or_else(|| not_found("The table does not exist."))?;
    Ok((200, table_representation(table)))
}

fn list_tables(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_filter: Option<&str>,
    prefix: Option<&str>,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    let mut tables: Vec<Value> = match namespace_filter {
        None => bucket
            .get("namespaces")
            .and_then(Value::as_object)
            .map(|namespaces| {
                namespaces
                    .values()
                    .flat_map(|namespace| {
                        namespace
                            .get("tables")
                            .and_then(Value::as_object)
                            .map(|tables| tables.values().cloned().collect::<Vec<_>>())
                            .unwrap_or_default()
                    })
                    .collect()
            })
            .unwrap_or_default(),
        Some(namespace_name_value) => get_namespace(&bucket, namespace_name_value)?
            .get("tables")
            .and_then(Value::as_object)
            .map(|tables| tables.values().cloned().collect())
            .unwrap_or_default(),
    };
    tables.retain(|table| match prefix {
        None => true,
        Some(prefix) => table
            .get("name")
            .map(scalar_text)
            .is_some_and(|name| name.starts_with(prefix)),
    });
    tables.sort_by_key(|table| table.get("name").map(scalar_text).unwrap_or_default());
    Ok((
        200,
        json!({"tables": tables.iter().map(table_representation).collect::<Vec<_>>()}),
    ))
}

fn delete_table(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_name_value: &str,
    name: &str,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (bucket_name, mut bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    let namespace = get_namespace(&bucket, namespace_name_value)?;
    get_table(namespace, name)?;
    if let Some(tables) = bucket
        .get_mut("namespaces")
        .and_then(Value::as_object_mut)
        .and_then(|namespaces| namespaces.get_mut(namespace_name_value))
        .and_then(Value::as_object_mut)
        .and_then(|namespace| namespace.get_mut("tables"))
        .and_then(Value::as_object_mut)
    {
        tables.remove(name);
    }
    save_bucket(state, region, &bucket_name, &bucket);
    Ok((204, Value::Null))
}

fn assert_current_token(table: &Value, supplied_token: Option<&str>) -> Result<(), LawsError> {
    if let Some(supplied) = supplied_token {
        let current = table
            .get("versionToken")
            .map(scalar_text)
            .unwrap_or_default();
        if supplied != current {
            return Err(conflict("The supplied version token is stale."));
        }
    }
    Ok(())
}

fn touch_table(table: &mut Value) {
    if let Some(map) = table.as_object_mut() {
        map.insert("versionToken".into(), json!(new_uuid()));
        map.insert("modifiedAt".into(), json!(now_iso()));
    }
}

fn rename_table(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_name_value: &str,
    name: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (bucket_name, mut bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    let table = {
        let namespace = get_namespace(&bucket, namespace_name_value)?;
        get_table(namespace, name)?.clone()
    };
    let supplied_token = text_field(request, "versionToken");
    assert_current_token(&table, supplied_token.as_deref())?;
    let target_namespace = text_field(request, "newNamespaceName")
        .unwrap_or_else(|| namespace_name_value.to_owned());
    let target_name = text_field(request, "newName").unwrap_or_else(|| name.to_owned());
    require_name(Some(target_name.as_str()), "newName is required.")?;
    let target_ns = get_namespace(&bucket, &target_namespace)?.clone();
    if (namespace_name_value != target_namespace || name != target_name)
        && target_ns
            .get("tables")
            .and_then(|tables| tables.get(&target_name))
            .is_some()
    {
        return Err(conflict("The target table already exists."));
    }
    let target_namespace_id = target_ns
        .get("namespaceId")
        .cloned()
        .unwrap_or(Value::Null);
    let mut moved = table;
    if let Some(map) = moved.as_object_mut() {
        map.insert("namespace".into(), json!(target_namespace));
        map.insert("namespaceId".into(), target_namespace_id);
        map.insert("name".into(), json!(target_name));
    }
    touch_table(&mut moved);
    if let Some(namespaces) = bucket
        .get_mut("namespaces")
        .and_then(Value::as_object_mut)
    {
        if let Some(source) = namespaces
            .get_mut(namespace_name_value)
            .and_then(Value::as_object_mut)
            .and_then(|namespace| namespace.get_mut("tables"))
            .and_then(Value::as_object_mut)
        {
            source.remove(name);
        }
        if let Some(target) = namespaces.get_mut(&target_namespace) {
            if let Some(map) = target.as_object_mut() {
                match map.get_mut("tables") {
                    Some(Value::Object(tables)) => {
                        tables.insert(target_name.clone(), moved.clone());
                    }
                    _ => {
                        map.insert("tables".into(), json!({}));
                        if let Some(Value::Object(tables)) = map.get_mut("tables") {
                            tables.insert(target_name.clone(), moved.clone());
                        }
                    }
                }
            }
        }
    }
    save_bucket(state, region, &bucket_name, &bucket);
    Ok((204, Value::Null))
}

fn get_metadata_location(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_name_value: &str,
    name: &str,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    let namespace = get_namespace(&bucket, namespace_name_value)?;
    let table = get_table(namespace, name)?;
    Ok((200, metadata_location_representation(table)))
}

fn update_metadata_location(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_name_value: &str,
    name: &str,
    metadata_location: Option<&str>,
    version_token: Option<&str>,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (metadata_location, version_token) = match (
        metadata_location.filter(|value| !value.trim().is_empty()),
        version_token.filter(|value| !value.trim().is_empty()),
    ) {
        (Some(location), Some(token)) => (location, token),
        _ => {
            return Err(bad_request(
                "metadataLocation and versionToken are required.",
            ))
        }
    };
    let (bucket_name, mut bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    let table = {
        let namespace = get_namespace(&bucket, namespace_name_value)?;
        get_table(namespace, name)?.clone()
    };
    assert_current_token(&table, Some(version_token))?;
    let mut updated = table;
    if let Some(map) = updated.as_object_mut() {
        map.insert("metadataLocation".into(), json!(metadata_location));
    }
    touch_table(&mut updated);
    if let Some(tables) = bucket
        .get_mut("namespaces")
        .and_then(Value::as_object_mut)
        .and_then(|namespaces| namespaces.get_mut(namespace_name_value))
        .and_then(Value::as_object_mut)
        .and_then(|namespace| namespace.get_mut("tables"))
        .and_then(Value::as_object_mut)
    {
        tables.insert(name.to_owned(), updated.clone());
    }
    save_bucket(state, region, &bucket_name, &bucket);
    let mut response = match metadata_location_representation(&updated) {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    response.insert(
        "name".into(),
        updated.get("name").cloned().unwrap_or(Value::Null),
    );
    response.insert(
        "namespace".into(),
        json!([updated.get("namespace").cloned().unwrap_or(Value::Null)]),
    );
    response.insert(
        "tableARN".into(),
        updated.get("arn").cloned().unwrap_or(Value::Null),
    );
    Ok((200, Value::Object(response)))
}

fn get_table_encryption(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_name_value: &str,
    name: &str,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    let namespace = get_namespace(&bucket, namespace_name_value)?;
    let table = get_table(namespace, name)?;
    Ok((
        200,
        json!({"encryptionConfiguration": table_encryption(&bucket, table)}),
    ))
}

fn put_table_policy(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_name_value: &str,
    name: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let Some(policy) = request.get("resourcePolicy").and_then(Value::as_str) else {
        return Err(bad_request("resourcePolicy is required."));
    };
    let (bucket_name, mut bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    let namespace = get_namespace(&bucket, namespace_name_value)?;
    get_table(namespace, name)?;
    if let Some(table) = bucket
        .get_mut("namespaces")
        .and_then(Value::as_object_mut)
        .and_then(|namespaces| namespaces.get_mut(namespace_name_value))
        .and_then(Value::as_object_mut)
        .and_then(|namespace| namespace.get_mut("tables"))
        .and_then(Value::as_object_mut)
        .and_then(|tables| tables.get_mut(name))
        .and_then(Value::as_object_mut)
    {
        table.insert("resourcePolicy".into(), json!(policy));
    }
    save_bucket(state, region, &bucket_name, &bucket);
    Ok((200, Value::Null))
}

fn get_table_policy(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_name_value: &str,
    name: &str,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    let namespace = get_namespace(&bucket, namespace_name_value)?;
    let table = get_table(namespace, name)?;
    let Some(policy) = table.get("resourcePolicy").filter(|value| !value.is_null()) else {
        return Err(not_found("The table policy does not exist."));
    };
    Ok((200, json!({"resourcePolicy": policy})))
}

fn delete_table_policy(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_name_value: &str,
    name: &str,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (bucket_name, mut bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    {
        let namespace = get_namespace(&bucket, namespace_name_value)?;
        let table = get_table(namespace, name)?;
        if table.get("resourcePolicy").is_none_or(Value::is_null) {
            return Err(not_found("The table policy does not exist."));
        }
    }
    if let Some(table) = bucket
        .get_mut("namespaces")
        .and_then(Value::as_object_mut)
        .and_then(|namespaces| namespaces.get_mut(namespace_name_value))
        .and_then(Value::as_object_mut)
        .and_then(|namespace| namespace.get_mut("tables"))
        .and_then(Value::as_object_mut)
        .and_then(|tables| tables.get_mut(name))
        .and_then(Value::as_object_mut)
    {
        table.insert("resourcePolicy".into(), Value::Null);
    }
    save_bucket(state, region, &bucket_name, &bucket);
    Ok((204, Value::Null))
}

fn put_table_maintenance(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_name_value: &str,
    name: &str,
    kind: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    if kind.trim().is_empty() {
        return Err(bad_request(
            "Maintenance configuration type is required.",
        ));
    }
    let (bucket_name, mut bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    let value = request.get("value").cloned().unwrap_or(Value::Null);
    {
        let namespace = get_namespace(&bucket, namespace_name_value)?;
        get_table(namespace, name)?;
    }
    if let Some(table) = bucket
        .get_mut("namespaces")
        .and_then(Value::as_object_mut)
        .and_then(|namespaces| namespaces.get_mut(namespace_name_value))
        .and_then(Value::as_object_mut)
        .and_then(|namespace| namespace.get_mut("tables"))
        .and_then(Value::as_object_mut)
        .and_then(|tables| tables.get_mut(name))
        .and_then(Value::as_object_mut)
    {
        let maintenance = table
            .entry("maintenanceConfigurations".to_owned())
            .or_insert_with(|| json!({}));
        if let Some(maintenance) = maintenance.as_object_mut() {
            maintenance.insert(kind.to_owned(), value);
        }
    }
    save_bucket(state, region, &bucket_name, &bucket);
    Ok((200, Value::Null))
}

fn get_table_maintenance(
    state: &S3TablesState,
    region: &str,
    bucket_arn_value: &str,
    namespace_name_value: &str,
    name: &str,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket) = lookup_bucket(state, region, bucket_arn_value)?;
    let namespace = get_namespace(&bucket, namespace_name_value)?;
    let table = get_table(namespace, name)?;
    let configuration = table
        .get("maintenanceConfigurations")
        .cloned()
        .unwrap_or_else(|| json!({}));
    Ok((
        200,
        json!({
            "tableARN": table.get("arn").cloned().unwrap_or(Value::Null),
            "configuration": configuration
        }),
    ))
}

// ---------------------------------------------------------------------------
// Tagging
// ---------------------------------------------------------------------------

fn tagged_bucket(
    state: &S3TablesState,
    region: &str,
    resource_arn: &str,
) -> Result<(String, Value, bool), LawsError> {
    let infix = resource_arn.rfind(TABLE_INFIX);
    let (bucket_arn_value, is_table) = match infix {
        Some(index) => (&resource_arn[..index], true),
        None => (resource_arn, false),
    };
    match lookup_bucket(state, region, bucket_arn_value) {
        Ok((name, bucket)) => Ok((name, bucket, is_table)),
        Err(_) => Err(not_found(if is_table {
            "The specified table does not exist."
        } else {
            "The specified bucket does not exist."
        })),
    }
}

fn table_location_in_bucket(bucket: &Value, arn: &str) -> Option<(String, String)> {
    find_table_location(bucket, arn)
}

fn replace_bucket_or_table_tags(
    bucket: &mut Value,
    resource_arn: &str,
    is_table: bool,
    new_tags: Map<String, Value>,
) -> Result<(), LawsError> {
    if !is_table || bucket.get("arn").and_then(Value::as_str) == Some(resource_arn) {
        if let Some(map) = bucket.as_object_mut() {
            map.insert("tags".into(), Value::Object(new_tags));
        }
        return Ok(());
    }
    let Some((namespace_name, table_name)) = table_location_in_bucket(bucket, resource_arn) else {
        return Err(not_found("The specified table does not exist."));
    };
    if let Some(table) = bucket
        .get_mut("namespaces")
        .and_then(Value::as_object_mut)
        .and_then(|namespaces| namespaces.get_mut(&namespace_name))
        .and_then(Value::as_object_mut)
        .and_then(|namespace| namespace.get_mut("tables"))
        .and_then(Value::as_object_mut)
        .and_then(|tables| tables.get_mut(&table_name))
        .and_then(Value::as_object_mut)
    {
        table.insert("tags".into(), Value::Object(new_tags));
    }
    Ok(())
}

fn list_tags(state: &S3TablesState, region: &str, arn: &str) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let (_, bucket, is_table) = tagged_bucket(state, region, arn)?;
    let node = if is_table && bucket.get("arn").and_then(Value::as_str) != Some(arn) {
        find_table_by_arn(&bucket, arn)
            .ok_or_else(|| not_found("The specified table does not exist."))?
    } else {
        &bucket
    };
    let mut tags = Map::new();
    for (key, value) in stored_tags(node) {
        tags.insert(key, json!(value));
    }
    Ok((200, json!({"tags": tags})))
}

fn tag_resource(
    state: &S3TablesState,
    region: &str,
    arn: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let Some(tags) = request_tags(request) else {
        return Err(smithy_bad_request(&[
            "Value at 'tags' failed to satisfy constraint: Member must not be null".to_owned(),
        ]));
    };
    validate_tags(&tags)?;
    let (bucket_name, mut bucket, is_table) = tagged_bucket(state, region, arn)?;
    let node = if is_table && bucket.get("arn").and_then(Value::as_str) != Some(arn) {
        find_table_by_arn(&bucket, arn)
            .ok_or_else(|| not_found("The specified table does not exist."))?
    } else {
        &bucket
    };
    let mut merged = tags_object_map(node);
    for (key, value) in &tags {
        merged.insert(
            key.clone(),
            value.clone().map(Value::String).unwrap_or(Value::Null),
        );
    }
    require_tag_count(merged.len())?;
    replace_bucket_or_table_tags(&mut bucket, arn, is_table, merged)?;
    save_bucket(state, region, &bucket_name, &bucket);
    Ok((200, json!({})))
}

fn untag_resource(
    state: &S3TablesState,
    region: &str,
    arn: &str,
    keys: &[String],
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    if keys.is_empty() {
        return Err(smithy_bad_request(&[
            "Value at 'tagKeys' failed to satisfy constraint: Member must not be null".to_owned(),
        ]));
    }
    if keys.iter().any(|key| !tag_key_length_valid(key)) {
        return Err(smithy_bad_request(&[
            "Value at 'tagKeys' failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than or equal to 128, Member must have length greater than or equal to 1]"
                .to_owned(),
        ]));
    }
    let (bucket_name, mut bucket, is_table) = tagged_bucket(state, region, arn)?;
    let node = if is_table && bucket.get("arn").and_then(Value::as_str) != Some(arn) {
        find_table_by_arn(&bucket, arn)
            .ok_or_else(|| not_found("The specified table does not exist."))?
    } else {
        &bucket
    };
    let mut remaining = tags_object_map(node);
    for key in keys {
        remaining.remove(key);
    }
    replace_bucket_or_table_tags(&mut bucket, arn, is_table, remaining)?;
    save_bucket(state, region, &bucket_name, &bucket);
    Ok((204, Value::Null))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn create_bucket_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_object(&body) {
        Ok(request) => finish(create_bucket(&state, &region, &request)),
        Err(error) => finish(Err(error)),
    }
}

async fn list_buckets_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(list_buckets(
        &state,
        &region,
        params.get("prefix").map(String::as_str),
    ))
}

async fn get_bucket_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_bucket(&state, &region, &arn))
}

async fn delete_bucket_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_bucket(&state, &region, &arn))
}

async fn get_bucket_encryption_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_bucket_encryption(&state, &region, &arn))
}

async fn put_bucket_encryption_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_object(&body) {
        Ok(request) => finish(put_bucket_encryption(&state, &region, &arn, &request)),
        Err(error) => finish(Err(error)),
    }
}

async fn delete_bucket_encryption_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_bucket_encryption(&state, &region, &arn))
}

async fn get_storage_class_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_storage_class(&state, &region, &arn))
}

async fn put_metrics_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(put_metrics(&state, &region, &arn))
}

async fn get_metrics_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_metrics(&state, &region, &arn))
}

async fn delete_metrics_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_metrics(&state, &region, &arn))
}

async fn put_bucket_policy_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_object(&body) {
        Ok(request) => finish(put_bucket_policy(&state, &region, &arn, &request)),
        Err(error) => finish(Err(error)),
    }
}

async fn get_bucket_policy_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_bucket_policy(&state, &region, &arn))
}

async fn delete_bucket_policy_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_bucket_policy(&state, &region, &arn))
}

async fn put_bucket_maintenance_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, kind)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_object(&body) {
        Ok(request) => finish(put_bucket_maintenance(
            &state, &region, &arn, &kind, &request,
        )),
        Err(error) => finish(Err(error)),
    }
}

async fn get_bucket_maintenance_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_bucket_maintenance(&state, &region, &arn))
}

async fn create_namespace_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_object(&body) {
        Ok(request) => finish(create_namespace(&state, &region, &arn, &request)),
        Err(error) => finish(Err(error)),
    }
}

async fn list_namespaces_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(list_namespaces(
        &state,
        &region,
        &arn,
        params.get("prefix").map(String::as_str),
    ))
}

async fn get_namespace_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace)): Path<(String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_namespace_op(&state, &region, &arn, &namespace))
}

async fn delete_namespace_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace)): Path<(String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_namespace(&state, &region, &arn, &namespace))
}

async fn create_table_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_object(&body) {
        Ok(request) => finish(create_table(&state, &region, &arn, &namespace, &request)),
        Err(error) => finish(Err(error)),
    }
}

async fn get_table_query_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let result = match params.get("tableArn") {
        Some(table_arn) => get_table_by_arn(&state, &region, table_arn),
        None => {
            let bucket_arn_value = params.get("tableBucketARN").cloned().unwrap_or_default();
            let namespace = params.get("namespace").cloned().unwrap_or_default();
            let name = params.get("name").cloned().unwrap_or_default();
            get_table_op(&state, &region, &bucket_arn_value, &namespace, &name)
        }
    };
    finish(result)
}

async fn list_tables_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(list_tables(
        &state,
        &region,
        &arn,
        params.get("namespace").map(String::as_str),
        params.get("prefix").map(String::as_str),
    ))
}

async fn delete_table_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace, name)): Path<(String, String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_table(&state, &region, &arn, &namespace, &name))
}

async fn rename_table_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace, name)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_object(&body) {
        Ok(request) => finish(rename_table(
            &state,
            &region,
            &arn,
            &namespace,
            &name,
            &request,
        )),
        Err(error) => finish(Err(error)),
    }
}

async fn get_metadata_location_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace, name)): Path<(String, String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_metadata_location(&state, &region, &arn, &namespace, &name))
}

async fn update_metadata_location_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace, name)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_object(&body) {
        Ok(request) => {
            let metadata_location = text_field(&request, "metadataLocation");
            let version_token = text_field(&request, "versionToken");
            finish(update_metadata_location(
                &state,
                &region,
                &arn,
                &namespace,
                &name,
                metadata_location.as_deref(),
                version_token.as_deref(),
            ))
        }
        Err(error) => finish(Err(error)),
    }
}

async fn get_table_encryption_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace, name)): Path<(String, String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_table_encryption(&state, &region, &arn, &namespace, &name))
}

async fn put_table_policy_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace, name)): Path<(String, String, String)>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_object(&body) {
        Ok(request) => finish(put_table_policy(
            &state, &region, &arn, &namespace, &name, &request,
        )),
        Err(error) => finish(Err(error)),
    }
}

async fn get_table_policy_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace, name)): Path<(String, String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_table_policy(&state, &region, &arn, &namespace, &name))
}

async fn delete_table_policy_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace, name)): Path<(String, String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_table_policy(&state, &region, &arn, &namespace, &name))
}

async fn put_table_maintenance_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace, name, kind)): Path<(String, String, String, String)>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_object(&body) {
        Ok(request) => finish(put_table_maintenance(
            &state, &region, &arn, &namespace, &name, &kind, &request,
        )),
        Err(error) => finish(Err(error)),
    }
}

async fn get_table_maintenance_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((arn, namespace, name)): Path<(String, String, String)>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_table_maintenance(&state, &region, &arn, &namespace, &name))
}

async fn list_tags_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(list_tags(&state, &region, &arn))
}

async fn tag_resource_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    match parse_object(&body) {
        Ok(request) => finish(tag_resource(&state, &region, &arn, &request)),
        Err(error) => finish(Err(error)),
    }
}

async fn untag_resource_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let keys: Vec<String> = query
        .into_iter()
        .filter(|(key, _)| key == "tagKeys")
        .map(|(_, value)| value)
        .collect();
    finish(untag_resource(&state, &region, &arn, &keys))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Arc<S3TablesState> {
        Arc::new(S3TablesState::new(&None))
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

    fn create_bucket_for(state: &S3TablesState, name: &str) -> String {
        let (_, body) = create_bucket(
            state,
            "us-east-1",
            &json!({"name": name, "tags": {"env": "dev"}}),
        )
        .unwrap();
        body["arn"].as_str().unwrap().to_owned()
    }

    fn create_namespace_for(state: &S3TablesState, bucket_arn: &str, name: &str) {
        create_namespace(state, "us-east-1", bucket_arn, &json!({"namespace": [name]})).unwrap();
    }

    fn create_table_for(
        state: &S3TablesState,
        bucket_arn: &str,
        namespace: &str,
        name: &str,
    ) -> (String, String) {
        let (_, body) = create_table(
            state,
            "us-east-1",
            bucket_arn,
            namespace,
            &json!({"name": name, "format": "ICEBERG", "tags": {"env": "dev"}}),
        )
        .unwrap();
        (
            body["tableARN"].as_str().unwrap().to_owned(),
            body["versionToken"].as_str().unwrap().to_owned(),
        )
    }

    #[test]
    fn stale_version_token_is_refused() {
        let state = fresh();
        let bucket_arn = create_bucket_for(&state, "tables-bucket");
        create_namespace_for(&state, &bucket_arn, "ns");
        let (_, token) = create_table_for(&state, &bucket_arn, "ns", "t1");

        let (status, updated) = update_metadata_location(
            &state,
            "us-east-1",
            &bucket_arn,
            "ns",
            "t1",
            Some("s3://wh/metadata/00001.json"),
            Some(&token),
        )
        .unwrap();
        assert_eq!(status, 200);
        let new_token = updated["versionToken"].as_str().unwrap().to_owned();
        assert_ne!(new_token, token);
        assert_eq!(updated["metadataLocation"], "s3://wh/metadata/00001.json");

        let error = update_metadata_location(
            &state,
            "us-east-1",
            &bucket_arn,
            "ns",
            "t1",
            Some("s3://wh/metadata/00002.json"),
            Some(&token),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 409));
        assert_eq!(error_message(error), "The supplied version token is stale.");
        let (_, got) = get_metadata_location(&state, "us-east-1", &bucket_arn, "ns", "t1").unwrap();
        assert_eq!(got["metadataLocation"], "s3://wh/metadata/00001.json");
        assert_eq!(got["versionToken"], new_token.as_str());

        // Eight concurrent commits from the same version token: exactly one wins.
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for index in 0..8 {
            let state = state.clone();
            let barrier = barrier.clone();
            let bucket_arn = bucket_arn.clone();
            let token = new_token.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let location = format!("s3://wh/metadata/0001{index}.json");
                let result = update_metadata_location(
                    &state,
                    "us-east-1",
                    &bucket_arn,
                    "ns",
                    "t1",
                    Some(&location),
                    Some(&token),
                );
                (index, location, result)
            }));
        }
        let mut winners = Vec::new();
        let mut conflicts = 0;
        for handle in handles {
            let (_, location, result) = handle.join().unwrap();
            match result {
                Ok(_) => winners.push(location),
                Err(error) => {
                    assert_eq!(error_code(&error), ("ConflictException", 409));
                    conflicts += 1;
                }
            }
        }
        assert_eq!(winners.len(), 1, "winners: {winners:?}");
        assert_eq!(conflicts, 7);
        let (_, final_state) =
            get_metadata_location(&state, "us-east-1", &bucket_arn, "ns", "t1").unwrap();
        assert_eq!(final_state["metadataLocation"], winners[0].as_str());
    }

    #[test]
    fn hierarchy_delete_conflicts() {
        let state = fresh();
        let bucket_arn = create_bucket_for(&state, "hier-bucket");
        create_namespace_for(&state, &bucket_arn, "ns");
        create_table_for(&state, &bucket_arn, "ns", "t1");

        let error = delete_bucket(&state, "us-east-1", &bucket_arn).unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 409));
        assert_eq!(error_message(error), "The table bucket is not empty.");
        let error = delete_namespace(&state, "us-east-1", &bucket_arn, "ns").unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 409));
        assert_eq!(error_message(error), "The namespace is not empty.");

        delete_table(&state, "us-east-1", &bucket_arn, "ns", "t1").unwrap();
        let (status, _) = delete_namespace(&state, "us-east-1", &bucket_arn, "ns").unwrap();
        assert_eq!(status, 204);
        let (status, _) = delete_bucket(&state, "us-east-1", &bucket_arn).unwrap();
        assert_eq!(status, 204);
        let error = get_bucket(&state, "us-east-1", &bucket_arn).unwrap_err();
        assert_eq!(error_code(&error), ("NotFoundException", 404));
        assert_eq!(error_message(error), "The table bucket does not exist.");
    }

    #[test]
    fn rename_keeps_arn_and_old_name_is_not_found() {
        let state = fresh();
        let bucket_arn = create_bucket_for(&state, "rename-bucket");
        create_namespace_for(&state, &bucket_arn, "ns");
        let (table_arn, _) = create_table_for(&state, &bucket_arn, "ns", "old_name");
        rename_table(
            &state,
            "us-east-1",
            &bucket_arn,
            "ns",
            "old_name",
            &json!({"newName": "new_name"}),
        )
        .unwrap();
        let (_, fetched) = get_table_op(&state, "us-east-1", &bucket_arn, "ns", "new_name").unwrap();
        assert_eq!(fetched["tableARN"], table_arn.as_str());
        assert_eq!(fetched["name"], "new_name");
        assert_eq!(fetched["namespace"], json!(["ns"]));
        let error = get_table_op(&state, "us-east-1", &bucket_arn, "ns", "old_name").unwrap_err();
        assert_eq!(error_code(&error), ("NotFoundException", 404));
        assert_eq!(error_message(error), "The table does not exist.");
        let (_, by_arn) = get_table_by_arn(&state, "us-east-1", &table_arn).unwrap();
        assert_eq!(by_arn["name"], "new_name");
        let error = rename_table(
            &state,
            "us-east-1",
            &bucket_arn,
            "ns",
            "new_name",
            &json!({"newName": "other", "versionToken": "stale"}),
        )
        .unwrap_err();
        assert_eq!(error_message(error), "The supplied version token is stale.");
    }

    #[test]
    fn bucket_default_encryption_change_pins_existing_tables() {
        let state = fresh();
        let bucket_arn = create_bucket_for(&state, "enc-bucket");
        create_namespace_for(&state, &bucket_arn, "ns");
        create_table_for(&state, &bucket_arn, "ns", "existing");
        let (_, before) =
            get_table_encryption(&state, "us-east-1", &bucket_arn, "ns", "existing").unwrap();
        assert_eq!(before["encryptionConfiguration"], json!({"sseAlgorithm": "AES256"}));

        put_bucket_encryption(
            &state,
            "us-east-1",
            &bucket_arn,
            &json!({"encryptionConfiguration": {"sseAlgorithm": "aws:kms", "kmsKeyArn": "arn:aws:kms:us-east-1:000000000000:key/abc"}}),
        )
        .unwrap();
        let (_, after) =
            get_table_encryption(&state, "us-east-1", &bucket_arn, "ns", "existing").unwrap();
        assert_eq!(after["encryptionConfiguration"], json!({"sseAlgorithm": "AES256"}));
        create_table_for(&state, &bucket_arn, "ns", "new_table");
        let (_, new_encryption) =
            get_table_encryption(&state, "us-east-1", &bucket_arn, "ns", "new_table").unwrap();
        assert_eq!(
            new_encryption["encryptionConfiguration"],
            json!({"sseAlgorithm": "aws:kms", "kmsKeyArn": "arn:aws:kms:us-east-1:000000000000:key/abc"})
        );
        let error = put_bucket_encryption(
            &state,
            "us-east-1",
            &bucket_arn,
            &json!({"encryptionConfiguration": {"sseAlgorithm": "bad"}}),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("BadRequestException", 400));
        assert_eq!(error_message(error), "sseAlgorithm must be AES256 or aws:kms.");
        let error = put_bucket_encryption(
            &state,
            "us-east-1",
            &bucket_arn,
            &json!({"encryptionConfiguration": {"sseAlgorithm": "aws:kms"}}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "kmsKeyArn is required when sseAlgorithm is aws:kms."
        );
    }

    #[test]
    fn namespace_and_table_validation_messages() {
        let state = fresh();
        let error = create_bucket(&state, "us-east-1", &json!({"name": "No"})).unwrap_err();
        assert_eq!(
            error_message(error),
            "Table bucket names must be 3-63 lowercase letters, numbers, or hyphens."
        );
        let bucket_arn = create_bucket_for(&state, "valid-bucket");
        let error = create_bucket(&state, "us-east-1", &json!({"name": "valid-bucket"})).unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 409));
        assert_eq!(
            error_message(error),
            "The table bucket valid-bucket already exists."
        );
        let error = create_namespace(&state, "us-east-1", &bucket_arn, &json!({"namespace": []})).unwrap_err();
        assert_eq!(error_message(error), "namespace must contain exactly one name.");
        create_namespace_for(&state, &bucket_arn, "ns");
        let error = create_namespace(&state, "us-east-1", &bucket_arn, &json!({"namespace": ["ns"]})).unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 409));
        assert_eq!(error_message(error), "The namespace already exists.");
        let error = create_table(&state, "us-east-1", &bucket_arn, "ns", &json!({"name": "t", "format": "DELTA"})).unwrap_err();
        assert_eq!(error_message(error), "format must be ICEBERG.");
        let error = create_table(&state, "us-east-1", &bucket_arn, "missing", &json!({"name": "t", "format": "ICEBERG"})).unwrap_err();
        assert_eq!(error_message(error), "The namespace does not exist.");
        create_table_for(&state, &bucket_arn, "ns", "t");
        let error = create_table(&state, "us-east-1", &bucket_arn, "ns", &json!({"name": "t", "format": "ICEBERG"})).unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 409));
        assert_eq!(error_message(error), "The table already exists.");
    }

    #[test]
    fn iceberg_metadata_validation_and_location() {
        let state = fresh();
        let bucket_arn = create_bucket_for(&state, "ice-bucket");
        create_namespace_for(&state, &bucket_arn, "ns");
        let (_, body) = create_table(
            &state,
            "us-east-1",
            &bucket_arn,
            "ns",
            &json!({
                "name": "with_schema",
                "format": "ICEBERG",
                "metadata": {"iceberg": {"schema": {"fields": [{"name": "id", "type": "int", "required": true}]}, "properties": {"format-version": "2"}}}
            }),
        )
        .unwrap();
        let table_arn = body["tableARN"].as_str().unwrap();
        let (_, fetched) = get_table_by_arn(&state, "us-east-1", table_arn).unwrap();
        let location = fetched["metadataLocation"].as_str().unwrap();
        assert!(location.starts_with("s3://") && location.ends_with(".metadata.json"));

        let error = create_table(
            &state,
            "us-east-1",
            &bucket_arn,
            "ns",
            &json!({"name": "bad", "format": "ICEBERG", "metadata": {"iceberg": {"schema": {"fields": [{"name": "id", "type": "varchar"}]}}}}),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("BadRequestException", 400));
        assert_eq!(error_message(error), "The specified metadata is not valid");
        // A rename keeps the ARN and version token changes; metadata location stays.
        let token = body["versionToken"].as_str().unwrap();
        update_metadata_location(
            &state,
            "us-east-1",
            &bucket_arn,
            "ns",
            "with_schema",
            Some("s3://wh/metadata/new.json"),
            Some(token),
        )
        .unwrap();
        let error = update_metadata_location(
            &state,
            "us-east-1",
            &bucket_arn,
            "ns",
            "with_schema",
            Some(""),
            Some(token),
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "metadataLocation and versionToken are required."
        );
    }

    #[test]
    fn bucket_metrics_policy_maintenance_and_tags() {
        let state = fresh();
        let bucket_arn = create_bucket_for(&state, "ops-bucket");
        let error = get_metrics(&state, "us-east-1", &bucket_arn).unwrap_err();
        assert_eq!(error_message(error), "No such metric configuration exists");
        put_metrics(&state, "us-east-1", &bucket_arn).unwrap();
        let (_, metrics) = get_metrics(&state, "us-east-1", &bucket_arn).unwrap();
        assert_eq!(metrics["id"], "EntireBucket");
        assert_eq!(metrics["tableBucketARN"], bucket_arn.as_str());
        delete_metrics(&state, "us-east-1", &bucket_arn).unwrap();
        assert!(!bucket_returns_metrics(&state, &bucket_arn));

        put_bucket_policy(&state, "us-east-1", &bucket_arn, &json!({"resourcePolicy": "policy"}))
            .unwrap();
        let (_, policy) = get_bucket_policy(&state, "us-east-1", &bucket_arn).unwrap();
        assert_eq!(policy["resourcePolicy"], "policy");
        let error = put_bucket_policy(&state, "us-east-1", &bucket_arn, &json!({})).unwrap_err();
        assert_eq!(error_message(error), "resourcePolicy is required.");
        delete_bucket_policy(&state, "us-east-1", &bucket_arn).unwrap();
        let error = get_bucket_policy(&state, "us-east-1", &bucket_arn).unwrap_err();
        assert_eq!(error_code(&error), ("NotFoundException", 404));
        assert_eq!(
            error_message(error),
            "The table bucket policy does not exist."
        );

        put_bucket_maintenance(
            &state,
            "us-east-1",
            &bucket_arn,
            "compaction",
            &json!({"value": {"status": "enabled"}}),
        )
        .unwrap();
        let (_, maintenance) = get_bucket_maintenance(&state, "us-east-1", &bucket_arn).unwrap();
        assert_eq!(
            maintenance["configuration"]["compaction"]["status"],
            "enabled"
        );
        assert_eq!(maintenance["tableBucketARN"], bucket_arn.as_str());

        let (_, listed) = list_tags(&state, "us-east-1", &bucket_arn).unwrap();
        assert_eq!(listed["tags"]["env"], "dev");
        tag_resource(
            &state,
            "us-east-1",
            &bucket_arn,
            &json!({"tags": {"team": "core"}}),
        )
        .unwrap();
        let (_, listed) = list_tags(&state, "us-east-1", &bucket_arn).unwrap();
        assert_eq!(listed["tags"]["team"], "core");
        untag_resource(&state, "us-east-1", &bucket_arn, &["env".to_owned()]).unwrap();
        let (_, listed) = list_tags(&state, "us-east-1", &bucket_arn).unwrap();
        assert!(listed["tags"].get("env").is_none());
        assert_eq!(listed["tags"]["team"], "core");

        let error = tag_resource(&state, "us-east-1", &bucket_arn, &json!({})).unwrap_err();
        assert_eq!(
            error_message(error),
            "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member must not be null"
        );
        let error = tag_resource(
            &state,
            "us-east-1",
            &bucket_arn,
            &json!({"tags": {"aws:reserved": "x"}}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "Tags beginning with 'aws:' are reserved for system use."
        );
        let error = untag_resource(&state, "us-east-1", &bucket_arn, &[]).unwrap_err();
        assert_eq!(
            error_message(error),
            "1 validation error detected: Value at 'tagKeys' failed to satisfy constraint: Member must not be null"
        );
        let missing = "arn:aws:s3tables:us-east-1:000000000000:bucket/missing";
        let error = list_tags(&state, "us-east-1", missing).unwrap_err();
        assert_eq!(error_code(&error), ("NotFoundException", 404));
        assert_eq!(error_message(error), "The specified bucket does not exist.");

        // Table tags use the same route and keep the version token.
        create_namespace_for(&state, &bucket_arn, "ns");
        let (table_arn, token) = create_table_for(&state, &bucket_arn, "ns", "t1");
        tag_resource(
            &state,
            "us-east-1",
            &table_arn,
            &json!({"tags": {"table": "tag"}}),
        )
        .unwrap();
        let (_, listed) = list_tags(&state, "us-east-1", &table_arn).unwrap();
        assert_eq!(listed["tags"]["table"], "tag");
        let (_, table) = get_table_by_arn(&state, "us-east-1", &table_arn).unwrap();
        assert_eq!(table["versionToken"], token.as_str());
        let missing_table = format!("{bucket_arn}{TABLE_INFIX}missing");
        let error = list_tags(&state, "us-east-1", &missing_table).unwrap_err();
        assert_eq!(error_code(&error), ("NotFoundException", 404));
        assert_eq!(error_message(error), "The specified table does not exist.");
        let error = create_bucket(&state, "us-east-1", &json!({"name": "tag-bucket", "tags": {"aws:bad": "x"}})).unwrap_err();
        assert_eq!(
            error_message(error),
            "Tags beginning with 'aws:' are reserved for system use."
        );
        let error = create_bucket(&state, "us-east-1", &json!({"name": "tag-bucket", "tags": {"bad!": "x"}})).unwrap_err();
        assert_eq!(
            error_message(error),
            "The provided tags are invalid. Tag key can only contain alphanumeric characters, spaces, and _.:/=+@-"
        );
        let mut too_many = Map::new();
        for index in 0..51 {
            too_many.insert(format!("k{index}"), json!("v"));
        }
        let error = create_bucket(
            &state,
            "us-east-1",
            &json!({"name": "tag-bucket", "tags": Value::Object(too_many)}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "The provided tags are invalid. Number of user tags must not exceed 50"
        );
    }

    fn bucket_returns_metrics(state: &S3TablesState, arn: &str) -> bool {
        get_metrics(state, "us-east-1", arn).is_ok()
    }
}
