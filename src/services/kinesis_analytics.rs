//! Managed Service for Apache Flink control plane, Kinesis Analytics v2 (plan 01-40).
//!
//! Metadata only, as floci's mock mode: no Flink cluster is started. A created
//! application is `READY`, a start makes it `RUNNING` at once, a stop returns it to
//! `READY`, and a snapshot is `READY` when it is created. Because no cluster exists,
//! a running application has no REST endpoint, so `CreateApplicationPresignedUrl`
//! answers the same `ResourceInUseException` floci does in mock mode.
//!
//! Every change runs under one turn (`turn`), so an update reads and writes one
//! version of an application at a time: of two updates sent from one version only the
//! first is applied and the other gets `ConcurrentModificationException`.
//! Everything is addressable under `KinesisAnalytics_20180523.<Action>`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::response::IntoResponse;
use serde_json::{json, Map, Value};

use crate::config::account_id;
use crate::error::LawsError;
use crate::persistence::{take_turn, PersistedDashMap, SqliteStore};

const ARN_SERVICE: &str = "kinesisanalytics";
const APPLICATION_RESOURCE: &str = "application/";
const TARGET_PREFIX: &str = "KinesisAnalytics_20180523.";
const MAX_USER_TAGS: usize = 50;
const MIN_SESSION_EXPIRATION_SECONDS: i64 = 1800;
const MAX_SESSION_EXPIRATION_SECONDS: i64 = 43200;
const DEFAULT_PAGE: usize = 50;
const MAX_PAGE: usize = 50;
const READY: &str = "READY";
const STARTING: &str = "STARTING";
const RUNNING: &str = "RUNNING";

/// The runtime environments floci can back with a Flink image.
const RUNTIMES: [&str; 8] = [
    "FLINK-2_3",
    "FLINK-2_2",
    "FLINK-2_1",
    "FLINK-2_0",
    "FLINK-1_20",
    "FLINK-1_19",
    "FLINK-1_18",
    "FLINK-1_15",
];

/// A tag value: `None` is a tag whose `Value` was absent, which is listed without a `Value`.
type TagMap = BTreeMap<String, Option<String>>;

pub struct KinesisAnalyticsState {
    /// Applications keyed by `"{region}/{name}"`.
    pub(crate) applications: PersistedDashMap<Value>,
    /// Snapshots keyed by `"{region}/{application}/{snapshot}"`.
    pub(crate) snapshots: PersistedDashMap<Value>,
    /// Tags by application ARN.
    pub(crate) tags: PersistedDashMap<TagMap>,
    turn: Mutex<()>,
}

impl KinesisAnalyticsState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            applications: PersistedDashMap::new("kinesis_analytics_applications", db),
            snapshots: PersistedDashMap::new("kinesis_analytics_snapshots", db),
            tags: PersistedDashMap::new("kinesis_analytics_tags", db),
            turn: Mutex::new(()),
        }
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub async fn handle_request(
    state: &KinesisAnalyticsState,
    target: &str,
    payload: &Value,
    region: &str,
) -> axum::response::Response {
    let action = target.strip_prefix(TARGET_PREFIX).unwrap_or(target);
    let empty = Map::new();
    let request = if payload.is_object() {
        payload
    } else {
        &Value::Object(empty)
    };
    let reads = matches!(
        action,
        "DescribeApplication" | "ListApplications" | "ListTagsForResource" | "DescribeApplicationSnapshot"
            | "ListApplicationSnapshots"
    );
    let result = if reads {
        dispatch(state, action, request, region)
    } else {
        // One change at a time, as the Java service's storage lock and synchronized tag calls do.
        let _turn = take_turn(&state.turn);
        dispatch(state, action, request, region)
    };
    match result {
        Ok(response) => crate::protocol::rest_json::ok(response),
        Err(error) => error.into_response(),
    }
}

type R<T> = Result<T, LawsError>;

fn dispatch(state: &KinesisAnalyticsState, action: &str, request: &Value, region: &str) -> R<Value> {
    match action {
        "CreateApplication" => create_application(state, request, region).map(|a| application_detail_response(&a)),
        "CreateApplicationPresignedUrl" => create_application_presigned_url(state, request, region),
        "DescribeApplication" => describe_application(state, request, region).map(|a| application_detail_response(&a)),
        "ListApplications" => list_applications(state, request, region),
        "StartApplication" => start_application(state, request, region).map(|_| json!({})),
        "StopApplication" => stop_application(state, request, region).map(|_| json!({})),
        "UpdateApplication" => update_application(state, request, region).map(|a| application_detail_response(&a)),
        "DeleteApplication" => delete_application(state, request, region).map(|_| json!({})),
        "TagResource" => tag_resource(state, request, region).map(|_| json!({})),
        "UntagResource" => untag_resource(state, request, region).map(|_| json!({})),
        "ListTagsForResource" => list_tags_for_resource(state, request, region),
        "CreateApplicationSnapshot" => create_application_snapshot(state, request, region).map(|_| json!({})),
        "DescribeApplicationSnapshot" => describe_application_snapshot(state, request, region)
            .map(|s| json!({ "SnapshotDetails": snapshot_detail(&s) })),
        "ListApplicationSnapshots" => list_application_snapshots(state, request, region),
        "DeleteApplicationSnapshot" => delete_application_snapshot(state, request, region).map(|_| json!({})),
        _ => Err(service_error(
            "UnsupportedOperation",
            format!("Operation {action} is not supported."),
        )),
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

fn service_error(code: &'static str, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status: 400,
        message: message.into(),
    }
}

fn invalid(message: impl Into<String>) -> LawsError {
    service_error("InvalidArgumentException", message)
}

fn invalid_request(message: impl Into<String>) -> LawsError {
    service_error("InvalidRequestException", message)
}

fn in_use(message: impl Into<String>) -> LawsError {
    service_error("ResourceInUseException", message)
}

fn not_found(message: impl Into<String>) -> LawsError {
    service_error("ResourceNotFoundException", message)
}

// ---------------------------------------------------------------------------
// Record helpers
// ---------------------------------------------------------------------------

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

/// Whole seconds of an epoch-millisecond value, rounding down as `Instant.getEpochSecond` does.
fn secs(millis: i64) -> i64 {
    millis.div_euclid(1000)
}

/// Epoch seconds on the wire, as floci's `EpochSeconds` writes them.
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

fn nonblank<'a>(value: &'a Value, field: &str) -> Option<&'a str> {
    text(value, field).filter(|s| !s.is_empty())
}

fn gs<'a>(record: &'a Value, field: &str) -> &'a str {
    record[field].as_str().unwrap_or_default()
}

fn gi(record: &Value, field: &str) -> i64 {
    record[field].as_i64().unwrap_or_default()
}

fn gb(record: &Value, field: &str) -> bool {
    record[field].as_bool().unwrap_or(false)
}

fn app_key(region: &str, name: &str) -> String {
    format!("{region}/{name}")
}

fn snapshot_key(region: &str, application: &str, snapshot: &str) -> String {
    format!("{region}/{application}/{snapshot}")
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

fn app_arn(region: &str, name: &str) -> String {
    format!("arn:{}:{ARN_SERVICE}:{region}:{}:{APPLICATION_RESOURCE}{name}", partition(region), account_id())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// The stored application named in a request; `null` names none, as a missing node does in Java.
fn require_app(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<Value> {
    let name = text(request, "ApplicationName").unwrap_or("");
    state
        .applications
        .get(&app_key(region, name))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("Application not found: {name}")))
}

/// The bucket of an S3 bucket ARN; anything else is taken as a bucket name.
fn bucket_from_arn(bucket: Option<&str>) -> Option<String> {
    let bucket = bucket?;
    let mut parts = bucket.splitn(6, ':');
    let _ = parts.next();
    let _ = parts.next();
    let service = parts.next();
    let _ = parts.next();
    let _ = parts.next();
    match (service, parts.next()) {
        (Some("s3"), Some(resource)) if bucket.starts_with("arn:") && !resource.is_empty() => Some(resource.to_string()),
        _ => Some(bucket.to_string()),
    }
}

/// `Tags` is a list of `{Key, Value}` on this API, not a string map.
fn parse_tags(list: Option<&Value>) -> TagMap {
    let mut tags = TagMap::new();
    for tag in list.and_then(Value::as_array).into_iter().flatten() {
        if let Some(key) = text(tag, "Key") {
            tags.insert(key.to_string(), text(tag, "Value").map(str::to_string));
        }
    }
    tags
}

fn tags_array(tags: &TagMap) -> Value {
    Value::Array(
        tags.iter()
            .map(|(key, value)| match value {
                Some(value) => json!({ "Key": key, "Value": value }),
                None => json!({ "Key": key }),
            })
            .collect(),
    )
}

/// `ApplicationConfiguration.EnvironmentProperties.PropertyGroups`, keyed by `PropertyGroupId`.
fn parse_property_groups(list: Option<&Value>) -> BTreeMap<String, BTreeMap<String, Option<String>>> {
    let mut groups = BTreeMap::new();
    for group in list.and_then(Value::as_array).into_iter().flatten() {
        let Some(id) = text(group, "PropertyGroupId") else {
            continue;
        };
        let properties = member(group, "PropertyMap")
            .and_then(Value::as_object)
            .map(|map| {
                map.iter()
                    .map(|(key, value)| (key.clone(), value.as_str().map(str::to_string)))
                    .collect()
            })
            .unwrap_or_default();
        groups.insert(id.to_string(), properties);
    }
    groups
}

fn has_code(app: &Value) -> bool {
    nonblank(app, "codeS3Bucket").is_some() && nonblank(app, "codeS3Key").is_some()
}

// ---------------------------------------------------------------------------
// Response shapes
// ---------------------------------------------------------------------------

fn application_detail_response(app: &Value) -> Value {
    json!({ "ApplicationDetail": application_detail(app) })
}

fn application_detail(app: &Value) -> Value {
    let mut detail = json!({
        "ApplicationARN": gs(app, "arn"),
        "ApplicationName": gs(app, "applicationName"),
        "RuntimeEnvironment": gs(app, "runtimeEnvironment"),
        "ApplicationStatus": gs(app, "status"),
        "ApplicationVersionId": gi(app, "versionId"),
    });
    let object = detail.as_object_mut().expect("object");
    if let Some(description) = nonblank(app, "applicationDescription") {
        object.insert("ApplicationDescription".into(), json!(description));
    }
    if let Some(role) = nonblank(app, "serviceExecutionRole") {
        object.insert("ServiceExecutionRole".into(), json!(role));
    }
    if let Some(mode) = nonblank(app, "applicationMode") {
        object.insert("ApplicationMode".into(), json!(mode));
    }
    let created = gi(app, "createTimestamp");
    if created != 0 {
        object.insert("CreateTimestamp".into(), epoch_secs(created));
    }
    let updated = gi(app, "lastUpdateTimestamp");
    if updated != 0 {
        object.insert("LastUpdateTimestamp".into(), epoch_secs(updated));
    }
    if has_code(app) {
        object.insert("ApplicationConfigurationDescription".into(), application_configuration(app));
    }
    detail
}

fn application_configuration(app: &Value) -> Value {
    let mut code = json!({
        "CodeContentType": "ZIPFILE",
        "CodeContentDescription": {
            "S3ApplicationCodeLocationDescription": {
                "BucketARN": format!("arn:{}:s3:::{}:{}", partition(gs(app, "region")), account_id(), gs(app, "codeS3Bucket")),
                "FileKey": gs(app, "codeS3Key"),
            }
        }
    });
    if let Some(version) = nonblank(app, "codeS3ObjectVersion") {
        code["CodeContentDescription"]["S3ApplicationCodeLocationDescription"]["ObjectVersion"] = json!(version);
    }
    let parallelism = gi(app, "parallelism");
    let mut config = json!({
        "ApplicationCodeConfigurationDescription": code,
        "FlinkApplicationConfigurationDescription": {
            "ParallelismConfigurationDescription": {
                "Parallelism": parallelism,
                "CurrentParallelism": parallelism,
            }
        },
        "ApplicationSnapshotConfigurationDescription": {
            "SnapshotsEnabled": gb(app, "snapshotsEnabled"),
        }
    });
    let groups: Vec<Value> = app["environmentProperties"]
        .as_object()
        .map(|groups| {
            groups
                .iter()
                .map(|(id, properties)| json!({ "PropertyGroupId": id, "PropertyMap": properties }))
                .collect()
        })
        .unwrap_or_default();
    if !groups.is_empty() {
        config["EnvironmentPropertyDescriptions"] = json!({ "PropertyGroupDescriptions": groups });
    }
    config
}

fn application_summary(app: &Value) -> Value {
    let mut summary = json!({
        "ApplicationName": gs(app, "applicationName"),
        "ApplicationARN": gs(app, "arn"),
        "ApplicationStatus": gs(app, "status"),
        "ApplicationVersionId": gi(app, "versionId"),
        "RuntimeEnvironment": gs(app, "runtimeEnvironment"),
    });
    if let Some(mode) = nonblank(app, "applicationMode") {
        summary["ApplicationMode"] = json!(mode);
    }
    summary
}

fn snapshot_detail(snapshot: &Value) -> Value {
    let mut detail = json!({
        "SnapshotName": gs(snapshot, "snapshotName"),
        "SnapshotStatus": gs(snapshot, "status"),
        "ApplicationVersionId": gi(snapshot, "versionId"),
    });
    let created = gi(snapshot, "creationTimestamp");
    if created != 0 {
        detail["SnapshotCreationTimestamp"] = epoch_secs(created);
    }
    if let Some(runtime) = nonblank(snapshot, "runtimeEnvironment") {
        detail["RuntimeEnvironment"] = json!(runtime);
    }
    detail
}

// ---------------------------------------------------------------------------
// Applications
// ---------------------------------------------------------------------------

fn create_application(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<Value> {
    let name = text(request, "ApplicationName").unwrap_or("");
    if name.is_empty() {
        return Err(invalid("ApplicationName is required"));
    }
    if !valid_name(name) {
        return Err(invalid(format!(
            "ApplicationName '{name}' does not match the required pattern [a-zA-Z0-9_.-]{{1,128}}"
        )));
    }
    let runtime = text(request, "RuntimeEnvironment").unwrap_or("");
    if runtime.is_empty() {
        return Err(invalid("RuntimeEnvironment is required"));
    }
    if !RUNTIMES.contains(&runtime) {
        return Err(invalid(format!(
            "Unsupported RuntimeEnvironment: {runtime}. Supported: [{}]",
            RUNTIMES.join(", ")
        )));
    }
    if nonblank(request, "ServiceExecutionRole").is_none() {
        return Err(invalid("ServiceExecutionRole is required"));
    }
    if state.applications.contains_key(&app_key(region, name)) {
        return Err(in_use(format!("Application already exists: {name}")));
    }
    let tags = parse_tags(member(request, "Tags"));
    if tags.len() > MAX_USER_TAGS {
        return Err(service_error(
            "TooManyTagsException",
            format!("The maximum number of user-defined application tags is {MAX_USER_TAGS}"),
        ));
    }

    let config = member(request, "ApplicationConfiguration");
    let s3 = config
        .and_then(|c| member(c, "ApplicationCodeConfiguration"))
        .and_then(|c| member(c, "CodeContent"))
        .and_then(|c| member(c, "S3ContentLocation"));
    let parallelism = config
        .and_then(|c| member(c, "FlinkApplicationConfiguration"))
        .and_then(|c| member(c, "ParallelismConfiguration"))
        .and_then(|c| member(c, "Parallelism"))
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let now = now_millis();
    let arn = app_arn(region, name);
    let app = json!({
        "applicationName": name,
        "arn": arn,
        "region": region,
        "runtimeEnvironment": runtime,
        "serviceExecutionRole": gs(request, "ServiceExecutionRole"),
        "applicationMode": nonblank(request, "ApplicationMode").unwrap_or("STREAMING"),
        "applicationDescription": text(request, "ApplicationDescription"),
        "status": READY,
        "versionId": 1,
        "createTimestamp": now,
        "lastUpdateTimestamp": now,
        "codeS3Bucket": bucket_from_arn(s3.and_then(|s| text(s, "BucketARN"))),
        "codeS3Key": s3.and_then(|s| text(s, "FileKey")),
        "codeS3ObjectVersion": s3.and_then(|s| text(s, "ObjectVersion")),
        "parallelism": parallelism.max(1),
        "snapshotsEnabled": config
            .and_then(|c| member(c, "ApplicationSnapshotConfiguration"))
            .map(|c| member(c, "SnapshotsEnabled").map_or(false, |v| v.as_bool().unwrap_or(false)))
            .unwrap_or(true),
        "environmentProperties": parse_property_groups(
            config.and_then(|c| member(c, "EnvironmentProperties")).and_then(|e| member(e, "PropertyGroups")),
        ),
    });
    state.applications.insert(app_key(region, name), app.clone());
    if !tags.is_empty() {
        state.tags.insert(arn, tags);
    }
    Ok(app)
}

fn describe_application(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<Value> {
    require_app(state, request, region)
}

/// Lists the applications of one region by name, as the Java pager sorts them.
fn apps_of(state: &KinesisAnalyticsState, region: &str) -> Vec<Value> {
    let prefix = format!("{region}/");
    let mut records: Vec<(String, Value)> = state
        .applications
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| (entry.key().clone(), entry.value().clone()))
        .collect();
    records.sort_by(|a, b| a.0.cmp(&b.0));
    records.into_iter().map(|(_, record)| record).collect()
}

fn list_applications(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<Value> {
    let next_token = token_member(request, "InvalidRequestException")?;
    if next_token.as_deref().is_some_and(|token| !valid_name(token)) {
        return Err(invalid_request("Invalid NextToken."));
    }
    let page = paginate(
        apps_of(state, region).into_iter().map(|a| (gs(&a, "applicationName").to_string(), a)).collect(),
        check_page(limit_member(request, "InvalidRequestException")?, &next_token, 128, "InvalidRequestException")?,
        next_token,
    );
    let mut response = json!({ "ApplicationSummaries": page.items.iter().map(|(_, a)| application_summary(a)).collect::<Vec<_>>() });
    if let Some(token) = page.next_token {
        response["NextToken"] = json!(token);
    }
    Ok(response)
}

fn start_application(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<Value> {
    let mut app = require_app(state, request, region)?;
    let name = gs(&app, "applicationName").to_string();
    let status = gs(&app, "status");
    if status != READY {
        return Err(in_use(format!(
            "Application {name} cannot be started while in state {status}; it must be READY"
        )));
    }
    // Mock mode: no backing cluster, so the application comes up immediately.
    app["status"] = json!(RUNNING);
    app["lastUpdateTimestamp"] = json!(now_millis());
    state.applications.insert(app_key(region, &name), app.clone());
    Ok(app)
}

fn stop_application(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<Value> {
    let mut app = require_app(state, request, region)?;
    let name = gs(&app, "applicationName").to_string();
    let status = gs(&app, "status");
    if status != RUNNING && status != STARTING {
        return Err(in_use(format!(
            "Application {name} cannot be stopped while in state {status}; it must be RUNNING or STARTING"
        )));
    }
    // Stopping is synchronous, so the application returns to READY directly.
    app["status"] = json!(READY);
    app["lastUpdateTimestamp"] = json!(now_millis());
    state.applications.insert(app_key(region, &name), app.clone());
    Ok(app)
}

fn update_application(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<Value> {
    let mut app = require_app(state, request, region)?;
    // AWS requires CurrentApplicationVersionId and refuses a stale value: the update is applied to
    // one version only, so two updates from the same version cannot both land.
    let Some(current) = member(request, "CurrentApplicationVersionId").and_then(Value::as_i64) else {
        return Err(invalid("CurrentApplicationVersionId is required"));
    };
    let version = gi(&app, "versionId");
    if current != version { return Err(service_error("ConcurrentModificationException", format!("Provided CurrentApplicationVersionId {current} does not match the current version {version}"))); }
    if let Some(role) = nonblank(request, "ServiceExecutionRoleUpdate") {
        app["serviceExecutionRole"] = json!(role);
    }
    let update = member(request, "ApplicationConfigurationUpdate");
    let s3 = update
        .and_then(|u| member(u, "ApplicationCodeConfigurationUpdate"))
        .and_then(|u| member(u, "CodeContentUpdate"))
        .and_then(|u| member(u, "S3ContentLocationUpdate"));
    let bucket = bucket_from_arn(s3.and_then(|s| text(s, "BucketARNUpdate")));
    let key = s3.and_then(|s| text(s, "FileKeyUpdate"));
    let code_changed = bucket.as_deref().is_some_and(|b| !b.is_empty()) && key.is_some_and(|k| !k.is_empty());
    if code_changed {
        app["codeS3Bucket"] = json!(bucket);
        app["codeS3Key"] = json!(key);
        app["codeS3ObjectVersion"] = json!(s3.and_then(|s| text(s, "ObjectVersionUpdate")));
    }
    let parallelism = update
        .and_then(|u| member(u, "FlinkApplicationConfigurationUpdate"))
        .and_then(|u| member(u, "ParallelismConfigurationUpdate"))
        .and_then(|u| member(u, "ParallelismUpdate"))
        .and_then(Value::as_i64);
    if let Some(parallelism) = parallelism.filter(|p| *p > 0) {
        app["parallelism"] = json!(parallelism);
    }
    let snapshots_enabled = update
        .and_then(|u| member(u, "ApplicationSnapshotConfigurationUpdate"))
        .and_then(|u| member(u, "SnapshotsEnabledUpdate"))
        .and_then(Value::as_bool);
    if let Some(enabled) = snapshots_enabled {
        app["snapshotsEnabled"] = json!(enabled);
    }
    app["versionId"] = json!(version + 1);
    app["lastUpdateTimestamp"] = json!(now_millis());
    state.applications.insert(app_key(region, gs(&app, "applicationName")), app.clone());
    Ok(app)
}

/// Epoch seconds on the wire (possibly fractional) read as epoch milliseconds, rounded.
fn wire_timestamp(request: &Value, field: &str) -> Option<i64> {
    member(request, field)
        .and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
        .map(|secs| (secs * 1000.0).round() as i64)
}

fn delete_application(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<()> {
    let app = require_app(state, request, region)?;
    let name = gs(&app, "applicationName");
    // The wire value is epoch seconds, so the timestamp is compared at second granularity.
    let Some(create) = wire_timestamp(request, "CreateTimestamp") else {
        return Err(invalid("CreateTimestamp is required"));
    };
    if secs(gi(&app, "createTimestamp")) != secs(create) {
        return Err(invalid(format!("Provided CreateTimestamp does not match application {name}")));
    }
    let status = gs(&app, "status");
    if status != READY {
        return Err(in_use(format!(
            "Application {name} cannot be deleted while in state {status}; stop the application first"
        )));
    }
    state.applications.remove(&app_key(region, name));
    // Snapshots live inside the application, and its tags go with it.
    let prefix = format!("{region}/{name}/");
    let stale: Vec<String> = state
        .snapshots
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.key().clone())
        .collect();
    for key in stale {
        state.snapshots.remove(&key);
    }
    state.tags.remove(gs(&app, "arn"));
    Ok(())
}

fn create_application_presigned_url(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<Value> {
    let app = require_app(state, request, region)?;
    let name = gs(&app, "applicationName");
    let url_type = text(request, "UrlType").unwrap_or("");
    if url_type != "FLINK_DASHBOARD_URL" {
        return Err(invalid(format!(
            "Unsupported UrlType: {url_type}; only FLINK_DASHBOARD_URL is supported"
        )));
    }
    let expiration = member(request, "SessionExpirationDurationInSeconds").and_then(Value::as_i64);
    if expiration.is_some_and(|e| !(MIN_SESSION_EXPIRATION_SECONDS..=MAX_SESSION_EXPIRATION_SECONDS).contains(&e)) {
        return Err(invalid(format!(
            "SessionExpirationDurationInSeconds must be between {MIN_SESSION_EXPIRATION_SECONDS} and {MAX_SESSION_EXPIRATION_SECONDS}"
        )));
    }
    // Without a cluster the application has no REST endpoint, so even a RUNNING one is not
    // available for this operation, as in floci's mock mode.
    Err(in_use(format!("Application {name} is not available for this operation")))
}

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

/// The application a tag operation names by ARN.
fn find_by_arn(state: &KinesisAnalyticsState, request: &Value) -> R<Value> {
    let arn = text(request, "ResourceARN").unwrap_or("");
    if arn.is_empty() {
        return Err(invalid("ResourceARN is required"));
    }
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let bad = || invalid(format!("Invalid resource ARN: {arn}"));
    let [_, _, service, arn_region, arn_account, resource] = parts[..] else {
        return Err(bad());
    };
    if arn_parts_invalid(service, resource) {
        return Err(bad());
    }
    if arn_account != account_id() {
        return Err(not_found(format!("No application found for ARN: {arn}")));
    }
    let name = &resource[APPLICATION_RESOURCE.len()..];
    let region = if arn_region.is_empty() { crate::config::region() } else { arn_region };
    let key = app_key(region, name);
    state
        .applications
        .get(&key)
        .filter(|entry| entry.value()["arn"] == arn)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("No application found for ARN: {arn}")))
}

/// An ARN is well formed for this service when it names `kinesisanalytics` and one application alone.
fn arn_parts_invalid(service: &str, resource: &str) -> bool {
    service != ARN_SERVICE
        || !resource.starts_with(APPLICATION_RESOURCE)
        || resource.len() == APPLICATION_RESOURCE.len()
        || resource[APPLICATION_RESOURCE.len()..].contains('/')
}

fn list_tags_for_resource(state: &KinesisAnalyticsState, request: &Value, _region: &str) -> R<Value> {
    find_by_arn(state, request)?;
    let arn = text(request, "ResourceARN").unwrap_or("");
    let tags = state.tags.get(arn).map(|t| t.value().clone()).unwrap_or_default();
    Ok(json!({ "Tags": tags_array(&tags) }))
}

fn tag_resource(state: &KinesisAnalyticsState, request: &Value, _region: &str) -> R<()> {
    let app = find_by_arn(state, request)?;
    let arn = gs(&app, "arn").to_string();
    let mut merged = state.tags.get(&arn).map(|t| t.value().clone()).unwrap_or_default();
    merged.extend(parse_tags(member(request, "Tags")));
    if merged.len() > MAX_USER_TAGS {
        return Err(service_error(
            "TooManyTagsException",
            format!("The maximum number of user-defined application tags is {MAX_USER_TAGS}"),
        ));
    }
    state.tags.insert(arn, merged);
    Ok(())
}

fn untag_resource(state: &KinesisAnalyticsState, request: &Value, _region: &str) -> R<()> {
    let app = find_by_arn(state, request)?;
    let arn = gs(&app, "arn").to_string();
    let mut remaining = state.tags.get(&arn).map(|t| t.value().clone()).unwrap_or_default();
    let keys = request["TagKeys"].as_array().cloned().unwrap_or_default();
    for key in keys.iter().filter_map(Value::as_str) {
        remaining.remove(key);
    }
    state.tags.insert(arn, remaining);
    Ok(())
}

// ---------------------------------------------------------------------------
// Snapshots
// ---------------------------------------------------------------------------

fn create_application_snapshot(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<Value> {
    let app = require_app(state, request, region)?;
    let application = gs(&app, "applicationName");
    let snapshot_name = text(request, "SnapshotName").unwrap_or("");
    if snapshot_name.is_empty() {
        return Err(invalid("SnapshotName is required"));
    }
    if gs(&app, "status") != RUNNING || !has_code(&app) {
        return Err(invalid_request(format!(
            "Application {application} must be RUNNING with a deployed job to create a snapshot"
        )));
    }
    if !gb(&app, "snapshotsEnabled") {
        return Err(invalid_request(format!(
            "Snapshots are not enabled for application {application}"
        )));
    }
    let key = snapshot_key(region, application, snapshot_name);
    if state.snapshots.contains_key(&key) {
        return Err(in_use(format!("Snapshot already exists: {snapshot_name}")));
    }
    // Mock mode: the snapshot is READY at once.
    let snapshot = json!({
        "snapshotName": snapshot_name,
        "status": READY,
        "versionId": gi(&app, "versionId"),
        "creationTimestamp": now_millis(),
        "runtimeEnvironment": gs(&app, "runtimeEnvironment"),
    });
    state.snapshots.insert(key, snapshot.clone());
    Ok(snapshot)
}

fn require_snapshot(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<Value> {
    require_app(state, request, region)?;
    let snapshot_name = text(request, "SnapshotName").unwrap_or("");
    state
        .snapshots
        .get(&snapshot_key(region, text(request, "ApplicationName").unwrap_or(""), snapshot_name))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("Snapshot not found: {snapshot_name}")))
}

fn describe_application_snapshot(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<Value> {
    require_snapshot(state, request, region)
}

fn list_application_snapshots(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<Value> {
    require_app(state, request, region)?;
    let next_token = token_member(request, "InvalidArgumentException")?;
    let limit = check_page(limit_member(request, "InvalidArgumentException")?, &next_token, 512, "InvalidArgumentException")?;
    let prefix = format!("{region}/{}/", text(request, "ApplicationName").unwrap_or(""));
    let mut items: Vec<(String, Value)> = state
        .snapshots
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| (gs(entry.value(), "snapshotName").to_string(), entry.value().clone()))
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    let page = paginate(items, limit, next_token);
    let mut response = json!({ "SnapshotSummaries": page.items.iter().map(|(_, s)| snapshot_detail(s)).collect::<Vec<_>>() });
    if let Some(token) = page.next_token {
        response["NextToken"] = json!(token);
    }
    Ok(response)
}

fn delete_application_snapshot(state: &KinesisAnalyticsState, request: &Value, region: &str) -> R<()> {
    let snapshot = require_snapshot(state, request, region)?;
    let snapshot_name = gs(&snapshot, "snapshotName");
    let Some(create) = wire_timestamp(request, "SnapshotCreationTimestamp") else {
        return Err(invalid(format!(
            "Provided SnapshotCreationTimestamp does not match snapshot {snapshot_name}"
        )));
    };
    if secs(gi(&snapshot, "creationTimestamp")) != secs(create) {
        return Err(invalid(format!(
            "Provided SnapshotCreationTimestamp does not match snapshot {snapshot_name}"
        )));
    }
    if gs(&snapshot, "status") == "CREATING" {
        return Err(in_use(format!(
            "Snapshot {snapshot_name} cannot be deleted while still being created"
        )));
    }
    state
        .snapshots
        .remove(&snapshot_key(region, text(request, "ApplicationName").unwrap_or(""), snapshot_name));
    Ok(())
}

// ---------------------------------------------------------------------------
// Pagination (floci's `Pagination.paginateUnencoded`: a page of at most 50 items after a name)
// ---------------------------------------------------------------------------

struct Page {
    items: Vec<(String, Value)>,
    next_token: Option<String>,
}

/// The `Limit` member as an integer; anything else is refused before its range is looked at.
fn limit_member(request: &Value, code: &'static str) -> R<Option<i64>> {
    match member(request, "Limit") {
        None => Ok(None),
        Some(limit) => limit.as_i64().map(Some).ok_or_else(|| service_error(code, "Limit must be an integer.")),
    }
}

/// The `NextToken` member as a string; its bounds are checked by `check_page`.
fn token_member(request: &Value, code: &'static str) -> R<Option<String>> {
    match member(request, "NextToken") {
        None => Ok(None),
        Some(token) => token
            .as_str()
            .map(|t| t.to_string())
            .map(Some)
            .ok_or_else(|| service_error(code, "NextToken must be a string.")),
    }
}

/// The page size to use, after the page size (1 to 50) and the token (1 to `max_len` characters) are checked.
fn check_page(limit: Option<i64>, token: &Option<String>, max_len: usize, code: &'static str) -> R<usize> {
    if limit.is_some_and(|n| !(1..=MAX_PAGE as i64).contains(&n)) {
        return Err(service_error(code, format!("Page size must be between 1 and {MAX_PAGE}.")));
    }
    if token.as_deref().is_some_and(|t| t.is_empty() || t.chars().count() > max_len) {
        return Err(service_error(
            code,
            format!("Pagination token must be between 1 and {max_len} characters."),
        ));
    }
    Ok(limit.map_or(DEFAULT_PAGE, |n| n as usize))
}

/// `items` sorted by name; a token names the last item of the previous page.
fn paginate(items: Vec<(String, Value)>, limit: usize, after: Option<String>) -> Page {
    let mut sorted = items;
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let start = after
        .as_deref()
        .map(|after| sorted.partition_point(|(name, _)| name.as_str() <= after))
        .unwrap_or(0);
    let end = (start + limit).min(sorted.len());
    let next_token = (end < sorted.len() && end > start).then(|| sorted[end - 1].0.clone());
    Page { items: sorted[start..end].to_vec(), next_token }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const REGION: &str = "us-east-1";
    const ROLE: &str = "arn:aws:iam::000000000000:role/flink";

    fn fresh() -> KinesisAnalyticsState {
        KinesisAnalyticsState::new(&None)
    }

    fn call(state: &KinesisAnalyticsState, action: &str, request: Value) -> R<Value> {
        dispatch(state, action, &request, REGION)
    }

    fn ok(state: &KinesisAnalyticsState, action: &str, request: Value) -> Value {
        call(state, action, request).unwrap_or_else(|e| panic!("{action}: {e:?}"))
    }

    fn fault(state: &KinesisAnalyticsState, action: &str, request: Value) -> (String, String, u16) {
        match call(state, action, request) {
            Ok(value) => panic!("{action} succeeded with {value}"),
            Err(LawsError::Service { code, status, message }) => (code.to_string(), message, status),
            Err(other) => panic!("{action}: {other}"),
        }
    }

    /// The operation fails with exactly this code, message and status 400.
    fn expect_fault(state: &KinesisAnalyticsState, action: &str, request: Value, code: &str, message: &str) {
        assert_eq!(
            fault(state, action, request),
            (code.to_string(), message.to_string(), 400),
            "{action}"
        );
    }

    fn create_request(name: &str, code: bool) -> Value {
        let mut request = json!({
            "ApplicationName": name,
            "RuntimeEnvironment": "FLINK-1_20",
            "ServiceExecutionRole": ROLE,
            "ApplicationConfiguration": {
                "FlinkApplicationConfiguration": {"ParallelismConfiguration": {"Parallelism": 2}},
                "EnvironmentProperties": {"PropertyGroups": [
                    {"PropertyGroupId": "kafka", "PropertyMap": {"topic": "orders", "region": "us-east-1"}}]},
            },
        });
        if code {
            request["ApplicationConfiguration"]["ApplicationCodeConfiguration"] = json!({
                "CodeContent": {"S3ContentLocation": {
                    "BucketARN": "arn:aws:s3:::flink-jars", "FileKey": "job.jar", "ObjectVersion": "v1"}}
            });
        }
        request
    }

    fn detail_of(app: &Value) -> Value {
        app["ApplicationDetail"].clone()
    }

    fn create(state: &KinesisAnalyticsState, name: &str, code: bool) -> Value {
        detail_of(&ok(state, "CreateApplication", create_request(name, code)))
    }

    fn describe(state: &KinesisAnalyticsState, name: &str) -> Value {
        ok(state, "DescribeApplication", json!({ "ApplicationName": name }))["ApplicationDetail"].clone()
    }

    fn named(name: &str) -> Value {
        json!({ "ApplicationName": name })
    }

    fn snapshot_request(application: &str, snapshot: &str) -> Value {
        json!({ "ApplicationName": application, "SnapshotName": snapshot })
    }

    fn update_request(name: &str, version: i64, role: &str) -> Value {
        json!({ "ApplicationName": name, "CurrentApplicationVersionId": version, "ServiceExecutionRoleUpdate": role })
    }

    fn names(page: &Value, member: &str) -> Vec<String> {
        page[member].as_array().unwrap().iter().map(|i| i["SnapshotName"].as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn create_describe_and_list_follow_the_wire_shape() {
        let state = fresh();
        let app = create(&state, "orders", true);
        assert_eq!(app["ApplicationStatus"], "READY");
        assert_eq!(app["ApplicationVersionId"], 1);
        assert_eq!(app["ApplicationMode"], "STREAMING");
        assert_eq!(app["ServiceExecutionRole"], ROLE);
        assert_eq!(app["ApplicationARN"], "arn:aws:kinesisanalytics:us-east-1:000000000000:application/orders");
        let created = app["CreateTimestamp"].as_f64().unwrap();
        assert!(created > 1_600_000_000.0);
        let config = &app["ApplicationConfigurationDescription"];
        assert_eq!(config["ApplicationCodeConfigurationDescription"]["CodeContentType"], "ZIPFILE");
        let location = &config["ApplicationCodeConfigurationDescription"]["CodeContentDescription"]
            ["S3ApplicationCodeLocationDescription"];
        assert_eq!(location["BucketARN"], "arn:aws:s3:::000000000000:flink-jars");
        assert_eq!(location["FileKey"], "job.jar");
        assert_eq!(location["ObjectVersion"], "v1");
        assert_eq!(config["FlinkApplicationConfigurationDescription"]["ParallelismConfigurationDescription"],
            json!({ "Parallelism": 2, "CurrentParallelism": 2 }));
        assert_eq!(config["EnvironmentPropertyDescriptions"]["PropertyGroupDescriptions"],
            json!([{ "PropertyGroupId": "kafka", "PropertyMap": {"topic": "orders", "region": "us-east-1"} }]));
        assert_eq!(config["ApplicationSnapshotConfigurationDescription"]["SnapshotsEnabled"], true);
        assert_eq!(describe(&state, "orders"), app, "a describe shows what the create answered");

        // Without code there is no configuration description; the mode, when sent, is kept.
        let bare = ok(&state, "CreateApplication", json!({
            "ApplicationName": "bare", "RuntimeEnvironment": "FLINK-1_19", "ServiceExecutionRole": ROLE,
            "ApplicationMode": "INTERACTIVE", "ApplicationDescription": "notebook",
            "ApplicationConfiguration": {"ApplicationSnapshotConfiguration": {"SnapshotsEnabled": false}}}));
        let bare = detail_of(&bare);
        assert!(bare.get("ApplicationConfigurationDescription").is_none());
        assert_eq!(bare["ApplicationMode"], "INTERACTIVE");
        assert_eq!(bare["ApplicationDescription"], "notebook");

        let list = ok(&state, "ListApplications", json!({}));
        assert_eq!(list["ApplicationSummaries"].as_array().unwrap().len(), 2);
        assert_eq!(list["ApplicationSummaries"][0]["ApplicationName"], "bare");
        assert!(list.get("NextToken").is_none());
    }

    #[test]
    fn create_refuses_a_bad_request() {
        let state = fresh();
        expect_fault(&state, "CreateApplication", json!({}), "InvalidArgumentException", "ApplicationName is required");
        expect_fault(&state, "CreateApplication", json!({ "ApplicationName": "bad name" }), "InvalidArgumentException",
            "ApplicationName 'bad name' does not match the required pattern [a-zA-Z0-9_.-]{1,128}");
        expect_fault(&state, "CreateApplication", json!({ "ApplicationName": "a" }), "InvalidArgumentException",
            "RuntimeEnvironment is required");
        expect_fault(&state, "CreateApplication", json!({ "ApplicationName": "a", "RuntimeEnvironment": "SQL-1_0" }),
            "InvalidArgumentException",
            "Unsupported RuntimeEnvironment: SQL-1_0. Supported: [FLINK-2_3, FLINK-2_2, FLINK-2_1, FLINK-2_0, FLINK-1_20, FLINK-1_19, FLINK-1_18, FLINK-1_15]");
        expect_fault(&state, "CreateApplication", json!({ "ApplicationName": "a", "RuntimeEnvironment": "FLINK-1_20" }),
            "InvalidArgumentException", "ServiceExecutionRole is required");
        let fifty_one: Vec<Value> = (0..51).map(|n| json!({ "Key": format!("k{n}"), "Value": "v" })).collect();
        expect_fault(&state, "CreateApplication", json!({
            "ApplicationName": "a", "RuntimeEnvironment": "FLINK-1_20", "ServiceExecutionRole": ROLE, "Tags": fifty_one }),
            "TooManyTagsException", "The maximum number of user-defined application tags is 50");
        assert!(ok(&state, "ListApplications", json!({}))["ApplicationSummaries"].as_array().unwrap().is_empty());
    }

    #[test]
    fn duplicate_create_and_missing_application() {
        let state = fresh();
        expect_fault(&state, "DescribeApplication", named("nope"), "ResourceNotFoundException",
            "Application not found: nope");
        expect_fault(&state, "StartApplication", named("nope"), "ResourceNotFoundException",
            "Application not found: nope");
        expect_fault(&state, "DeleteApplication", json!({ "ApplicationName": "nope", "CreateTimestamp": 1.0 }),
            "ResourceNotFoundException", "Application not found: nope");
        create(&state, "orders", false);
        expect_fault(&state, "CreateApplication", create_request("orders", false), "ResourceInUseException",
            "Application already exists: orders");
        let list = ok(&state, "ListApplications", json!({}));
        assert_eq!(list["ApplicationSummaries"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn start_twice_is_refused_and_names_the_state() {
        let state = fresh();
        let created = create(&state, "orders", false);
        assert_eq!(ok(&state, "StartApplication", named("orders")), json!({}));
        let running = describe(&state, "orders");
        assert_eq!(running["ApplicationStatus"], "RUNNING");
        assert_eq!(running["ApplicationVersionId"], 1, "a start does not bump the version");
        assert!(running["LastUpdateTimestamp"].as_f64().unwrap() >= created["CreateTimestamp"].as_f64().unwrap());
        // AC-1: the second start names the state.
        expect_fault(&state, "StartApplication", named("orders"), "ResourceInUseException",
            "Application orders cannot be started while in state RUNNING; it must be READY");
        assert_eq!(describe(&state, "orders"), running, "the refused start changed nothing");

        assert_eq!(ok(&state, "StopApplication", named("orders")), json!({}));
        assert_eq!(describe(&state, "orders")["ApplicationStatus"], "READY");
        expect_fault(&state, "StopApplication", named("orders"), "ResourceInUseException",
            "Application orders cannot be stopped while in state READY; it must be RUNNING or STARTING");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stale_version_update_is_refused() {
        let state = Arc::new(fresh());
        create(&state, "orders", false);

        // Sequential: two updates from version 1; the second is stale.
        let first = detail_of(&ok(&state, "UpdateApplication", update_request("orders", 1, "role-2")));
        assert_eq!(first["ApplicationVersionId"], 2);
        assert_eq!(first["ServiceExecutionRole"], "role-2");
        expect_fault(&state, "UpdateApplication", update_request("orders", 1, "role-3"), "ConcurrentModificationException",
            "Provided CurrentApplicationVersionId 1 does not match the current version 2");
        let after = describe(&state, "orders");
        assert_eq!(after["ServiceExecutionRole"], "role-2");
        assert_eq!(after["ApplicationVersionId"], 2);
        assert_eq!(after["LastUpdateTimestamp"], first["LastUpdateTimestamp"]);
        assert_eq!(ok(&state, "UpdateApplication", update_request("orders", 2, "role-3"))["ApplicationDetail"]["ApplicationVersionId"], 3);

        // Concurrent: eight updates sent from version 3 through the entry point, of which exactly one lands.
        let mut tasks = Vec::new();
        for n in 0..8 {
            let state = Arc::clone(&state);
            tasks.push(tokio::spawn(async move {
                let request = update_request("orders", 3, &format!("role-c{n}"));
                let response = handle_request(&state, "KinesisAnalytics_20180523.UpdateApplication", &request, REGION).await;
                response.status().as_u16()
            }));
        }
        let statuses: Vec<u16> = futures_statuses(tasks).await;
        assert_eq!(statuses.iter().filter(|s| **s == 200).count(), 1, "one update wins: {statuses:?}");
        assert_eq!(statuses.iter().filter(|s| **s == 400).count(), 7, "seven are refused: {statuses:?}");
        let final_app = describe(&state, "orders");
        assert_eq!(final_app["ApplicationVersionId"], 4, "the version moves by exactly one");
        assert!(final_app["ServiceExecutionRole"].as_str().unwrap().starts_with("role-c"), "{final_app}");
    }

    /// Joins the spawned update tasks and returns their HTTP statuses.
    async fn futures_statuses(tasks: Vec<tokio::task::JoinHandle<u16>>) -> Vec<u16> {
        let mut statuses = Vec::new();
        for task in tasks {
            statuses.push(task.await.expect("task"));
        }
        statuses
    }

    #[test]
    fn update_requires_the_version_id_and_applies_the_configuration() {
        let state = fresh();
        create(&state, "orders", true);
        expect_fault(&state, "UpdateApplication", json!({ "ApplicationName": "orders" }), "InvalidArgumentException",
            "CurrentApplicationVersionId is required");
        expect_fault(&state, "UpdateApplication", json!({ "ApplicationName": "orders", "CurrentApplicationVersionId": 1.5 }),
            "InvalidArgumentException", "CurrentApplicationVersionId is required");
        // The application is looked up before the version is checked.
        expect_fault(&state, "UpdateApplication", update_request("nope", 1, "r"), "ResourceNotFoundException",
            "Application not found: nope");

        let updated = detail_of(&ok(&state, "UpdateApplication", json!({
            "ApplicationName": "orders", "CurrentApplicationVersionId": 1,
            "ApplicationConfigurationUpdate": {
                "ApplicationCodeConfigurationUpdate": {"CodeContentUpdate": {"S3ContentLocationUpdate": {
                    "BucketARNUpdate": "arn:aws:s3:::other-jars", "FileKeyUpdate": "job-2.jar"}}},
                "FlinkApplicationConfigurationUpdate": {"ParallelismConfigurationUpdate": {"ParallelismUpdate": 8}},
                "ApplicationSnapshotConfigurationUpdate": {"SnapshotsEnabledUpdate": false},
            }})));
        assert_eq!(updated["ApplicationVersionId"], 2);
        let location = &updated["ApplicationConfigurationDescription"]["ApplicationCodeConfigurationDescription"]
            ["CodeContentDescription"]["S3ApplicationCodeLocationDescription"];
        assert_eq!(location["BucketARN"], "arn:aws:s3:::000000000000:other-jars");
        assert_eq!(location["FileKey"], "job-2.jar");
        assert!(location.get("ObjectVersion").is_none(), "a new location without a version clears the old one");
        assert_eq!(updated["ApplicationConfigurationDescription"]["FlinkApplicationConfigurationDescription"]
            ["ParallelismConfigurationDescription"]["Parallelism"], 8);
        assert_eq!(updated["ApplicationConfigurationDescription"]["ApplicationSnapshotConfigurationDescription"]
            ["SnapshotsEnabled"], false);
        assert_eq!(describe(&state, "orders"), updated);

        // A bucket without a key is not a code change; a non-positive parallelism is ignored.
        let same_code = detail_of(&ok(&state, "UpdateApplication", json!({
            "ApplicationName": "orders", "CurrentApplicationVersionId": 2,
            "ApplicationConfigurationUpdate": {
                "ApplicationCodeConfigurationUpdate": {"CodeContentUpdate": {"S3ContentLocationUpdate": {"BucketARNUpdate": "third"}}},
                "FlinkApplicationConfigurationUpdate": {"ParallelismConfigurationUpdate": {"ParallelismUpdate": 0}},
            }})));
        assert_eq!(same_code["ApplicationConfigurationDescription"]["ApplicationCodeConfigurationDescription"]
            ["CodeContentDescription"]["S3ApplicationCodeLocationDescription"]["FileKey"], "job-2.jar");
        assert_eq!(same_code["ApplicationConfigurationDescription"]["FlinkApplicationConfigurationDescription"]
            ["ParallelismConfigurationDescription"]["Parallelism"], 8);
        assert_eq!(same_code["ApplicationVersionId"], 3);
    }

    #[test]
    fn delete_guards_status_then_timestamp() {
        let state = fresh();
        let created = create(&state, "orders", false);
        let created_at = created["CreateTimestamp"].as_f64().unwrap();
        ok(&state, "StartApplication", named("orders"));
        // AC-3: a running application cannot be deleted, even with its own CreateTimestamp.
        expect_fault(&state, "DeleteApplication", json!({ "ApplicationName": "orders", "CreateTimestamp": created_at }),
            "ResourceInUseException",
            "Application orders cannot be deleted while in state RUNNING; stop the application first");
        ok(&state, "StopApplication", named("orders"));
        // The timestamp is checked before the status: a wrong one names the timestamp.
        ok(&state, "StartApplication", named("orders"));
        expect_fault(&state, "DeleteApplication", json!({ "ApplicationName": "orders", "CreateTimestamp": 1.0 }),
            "InvalidArgumentException", "Provided CreateTimestamp does not match application orders");
        ok(&state, "StopApplication", named("orders"));
        // AC-4: stopped, but the delete sends another CreateTimestamp.
        expect_fault(&state, "DeleteApplication", json!({ "ApplicationName": "orders", "CreateTimestamp": 1.0 }),
            "InvalidArgumentException", "Provided CreateTimestamp does not match application orders");
        expect_fault(&state, "DeleteApplication", named("orders"), "InvalidArgumentException", "CreateTimestamp is required");
        assert_eq!(describe(&state, "orders")["ApplicationStatus"], "READY", "the refused deletes changed nothing");

        // The stored value is compared at second granularity, so the fractional value on the wire passes.
        assert_eq!(ok(&state, "DeleteApplication", json!({ "ApplicationName": "orders", "CreateTimestamp": created_at })), json!({}));
        expect_fault(&state, "DescribeApplication", named("orders"), "ResourceNotFoundException",
            "Application not found: orders");
        assert!(ok(&state, "ListApplications", json!({}))["ApplicationSummaries"].as_array().unwrap().is_empty());
        expect_fault(&state, "DeleteApplication", json!({ "ApplicationName": "orders", "CreateTimestamp": created_at }),
            "ResourceNotFoundException", "Application not found: orders");
    }

    #[test]
    fn snapshot_twice_keeps_one() {
        let state = fresh();
        create(&state, "jobs", true);
        ok(&state, "StartApplication", named("jobs"));
        assert_eq!(ok(&state, "CreateApplicationSnapshot", snapshot_request("jobs", "boot")), json!({}));
        // AC-5: the duplicate is refused and one snapshot is listed.
        expect_fault(&state, "CreateApplicationSnapshot", snapshot_request("jobs", "boot"), "ResourceInUseException",
            "Snapshot already exists: boot");
        let list = ok(&state, "ListApplicationSnapshots", named("jobs"));
        assert_eq!(names(&list, "SnapshotSummaries"), ["boot"]);
        assert_eq!(list["SnapshotSummaries"][0]["SnapshotStatus"], "READY");
        assert!(list.get("NextToken").is_none());

        let described = ok(&state, "DescribeApplicationSnapshot", snapshot_request("jobs", "boot"))["SnapshotDetails"].clone();
        assert_eq!(described["SnapshotName"], "boot");
        assert_eq!(described["SnapshotStatus"], "READY");
        assert_eq!(described["ApplicationVersionId"], 1);
        assert_eq!(described["RuntimeEnvironment"], "FLINK-1_20");
        let created_at = described["SnapshotCreationTimestamp"].as_f64().unwrap();
        assert!(created_at > 1_600_000_000.0);

        // The delete needs the snapshot's own creation time.
        expect_fault(&state, "DeleteApplicationSnapshot", snapshot_request("jobs", "boot"), "InvalidArgumentException",
            "Provided SnapshotCreationTimestamp does not match snapshot boot");
        expect_fault(&state, "DeleteApplicationSnapshot", json!({ "ApplicationName": "jobs", "SnapshotName": "boot", "SnapshotCreationTimestamp": 1.0 }),
            "InvalidArgumentException", "Provided SnapshotCreationTimestamp does not match snapshot boot");
        assert_eq!(ok(&state, "DeleteApplicationSnapshot", json!({
            "ApplicationName": "jobs", "SnapshotName": "boot", "SnapshotCreationTimestamp": created_at })), json!({}));
        expect_fault(&state, "DescribeApplicationSnapshot", snapshot_request("jobs", "boot"), "ResourceNotFoundException",
            "Snapshot not found: boot");
        assert_eq!(names(&ok(&state, "ListApplicationSnapshots", named("jobs")), "SnapshotSummaries"), Vec::<String>::new());
        expect_fault(&state, "DescribeApplicationSnapshot", snapshot_request("jobs", "boot"), "ResourceNotFoundException",
            "Snapshot not found: boot");
    }

    #[test]
    fn snapshot_needs_a_running_application_with_code() {
        let state = fresh();
        create(&state, "jobs", true);
        expect_fault(&state, "CreateApplicationSnapshot", snapshot_request("jobs", "s"), "InvalidRequestException",
            "Application jobs must be RUNNING with a deployed job to create a snapshot");
        expect_fault(&state, "CreateApplicationSnapshot", snapshot_request("nope", "s"), "ResourceNotFoundException",
            "Application not found: nope");
        ok(&state, "StartApplication", named("jobs"));
        expect_fault(&state, "CreateApplicationSnapshot", json!({ "ApplicationName": "jobs" }), "InvalidArgumentException",
            "SnapshotName is required");
        create(&state, "bare", false);
        ok(&state, "StartApplication", named("bare"));
        expect_fault(&state, "CreateApplicationSnapshot", snapshot_request("bare", "s"), "InvalidRequestException",
            "Application bare must be RUNNING with a deployed job to create a snapshot");
        ok(&state, "UpdateApplication", json!({ "ApplicationName": "jobs", "CurrentApplicationVersionId": 1,
            "ApplicationConfigurationUpdate": {"ApplicationSnapshotConfigurationUpdate": {"SnapshotsEnabledUpdate": false}} }));
        expect_fault(&state, "CreateApplicationSnapshot", snapshot_request("jobs", "s"), "InvalidRequestException",
            "Snapshots are not enabled for application jobs");
        expect_fault(&state, "ListApplicationSnapshots", named("nope"), "ResourceNotFoundException",
            "Application not found: nope");
    }

    #[test]
    fn snapshot_list_pages_by_name() {
        let state = fresh();
        create(&state, "jobs", true);
        ok(&state, "StartApplication", named("jobs"));
        for name in ["c-third", "a-first", "b-second"] {
            ok(&state, "CreateApplicationSnapshot", snapshot_request("jobs", name));
        }
        let first = ok(&state, "ListApplicationSnapshots", json!({ "ApplicationName": "jobs", "Limit": 2 }));
        assert_eq!(names(&first, "SnapshotSummaries"), ["a-first", "b-second"]);
        let token = first["NextToken"].as_str().unwrap().to_string();
        assert_eq!(token, "b-second", "the token is the last name of the page");
        let rest = ok(&state, "ListApplicationSnapshots", json!({ "ApplicationName": "jobs", "Limit": 2, "NextToken": token }));
        assert_eq!(names(&rest, "SnapshotSummaries"), ["c-third"]);
        assert!(rest.get("NextToken").is_none());

        for (request, message) in [
            (json!({ "Limit": 0 }), "Page size must be between 1 and 50."),
            (json!({ "Limit": 51 }), "Page size must be between 1 and 50."),
            (json!({ "Limit": "2" }), "Limit must be an integer."),
            (json!({ "NextToken": "" }), "Pagination token must be between 1 and 512 characters."),
            (json!({ "NextToken": 5 }), "NextToken must be a string."),
        ] {
            let mut request = request;
            request["ApplicationName"] = json!("jobs");
            expect_fault(&state, "ListApplicationSnapshots", request, "InvalidArgumentException", message);
        }
    }

    #[test]
    fn application_list_pages_by_name() {
        let state = fresh();
        for name in ["c", "a", "b"] {
            create(&state, name, false);
        }
        let first = ok(&state, "ListApplications", json!({ "Limit": 2 }));
        let listed: Vec<&str> = first["ApplicationSummaries"].as_array().unwrap().iter()
            .map(|s| s["ApplicationName"].as_str().unwrap()).collect();
        assert_eq!(listed, ["a", "b"]);
        let rest = ok(&state, "ListApplications", json!({ "Limit": 2, "NextToken": first["NextToken"].as_str().unwrap() }));
        assert_eq!(rest["ApplicationSummaries"][0]["ApplicationName"], "c");
        assert!(rest.get("NextToken").is_none());
        expect_fault(&state, "ListApplications", json!({ "Limit": 0 }), "InvalidRequestException",
            "Page size must be between 1 and 50.");
        // A token is first checked against the name pattern, which a well-formed one (at most 128
        // characters) can never fail on length; so an empty or foreign token names the pattern.
        expect_fault(&state, "ListApplications", json!({ "NextToken": "" }), "InvalidRequestException",
            "Invalid NextToken.");
        expect_fault(&state, "ListApplications", json!({ "NextToken": "not a name" }), "InvalidRequestException",
            "Invalid NextToken.");
    }

    #[test]
    fn presigned_url_is_unavailable_without_a_cluster() {
        let state = fresh();
        create(&state, "orders", false);
        expect_fault(&state, "CreateApplicationPresignedUrl", json!({ "ApplicationName": "orders", "UrlType": "OTHER" }),
            "InvalidArgumentException", "Unsupported UrlType: OTHER; only FLINK_DASHBOARD_URL is supported");
        let too_short = json!({ "ApplicationName": "orders", "UrlType": "FLINK_DASHBOARD_URL", "SessionExpirationDurationInSeconds": 1799 });
        expect_fault(&state, "CreateApplicationPresignedUrl", too_short, "InvalidArgumentException",
            "SessionExpirationDurationInSeconds must be between 1800 and 43200");
        let running = json!({ "ApplicationName": "orders", "UrlType": "FLINK_DASHBOARD_URL", "SessionExpirationDurationInSeconds": 3600 });
        expect_fault(&state, "CreateApplicationPresignedUrl", running.clone(), "ResourceInUseException",
            "Application orders is not available for this operation");
        ok(&state, "StartApplication", named("orders"));
        expect_fault(&state, "CreateApplicationPresignedUrl", running, "ResourceInUseException",
            "Application orders is not available for this operation");
        expect_fault(&state, "CreateApplicationPresignedUrl", json!({ "ApplicationName": "nope", "UrlType": "FLINK_DASHBOARD_URL" }),
            "ResourceNotFoundException", "Application not found: nope");
    }

    #[test]
    fn tags_follow_the_application_arn() {
        let state = fresh();
        let arn = create(&state, "orders", false)["ApplicationARN"].as_str().unwrap().to_string();
        let by_arn = || json!({ "ResourceARN": arn });
        assert_eq!(ok(&state, "ListTagsForResource", by_arn()), json!({ "Tags": [] }));
        assert_eq!(ok(&state, "TagResource", json!({ "ResourceARN": arn, "Tags": [
            { "Key": "team", "Value": "flink" }, { "Key": "bare" }] })), json!({}));
        assert_eq!(ok(&state, "ListTagsForResource", by_arn()), json!({ "Tags": [{ "Key": "bare" }, { "Key": "team", "Value": "flink" }] }));
        // A tag call does not move the version or the update time.
        assert_eq!(describe(&state, "orders")["ApplicationVersionId"], 1);
        assert_eq!(ok(&state, "TagResource", json!({ "ResourceARN": arn, "Tags": [{ "Key": "team", "Value": "flink-2" }] })), json!({}));
        assert_eq!(ok(&state, "UntagResource", json!({ "ResourceARN": arn, "TagKeys": ["team", "absent"] })), json!({}));
        assert_eq!(ok(&state, "ListTagsForResource", by_arn()), json!({ "Tags": [{ "Key": "bare" }] }));

        // Tags on create are stored, and more than 50 is refused on both paths.
        let tagged = ok(&state, "CreateApplication", json!({ "ApplicationName": "tagged", "RuntimeEnvironment": "FLINK-1_20",
            "ServiceExecutionRole": ROLE, "Tags": [{ "Key": "origin", "Value": "create" }] }));
        let tagged_arn = tagged["ApplicationDetail"]["ApplicationARN"].as_str().unwrap().to_string();
        assert_eq!(ok(&state, "ListTagsForResource", json!({ "ResourceARN": tagged_arn })), json!({ "Tags": [{ "Key": "origin", "Value": "create" }] }));
        let many: Vec<Value> = (0..49).map(|n| json!({ "Key": format!("k{n}"), "Value": "v" })).collect();
        ok(&state, "TagResource", json!({ "ResourceARN": arn, "Tags": many }));
        expect_fault(&state, "TagResource", json!({ "ResourceARN": arn, "Tags": [{ "Key": "over", "Value": "v" }] }),
            "TooManyTagsException", "The maximum number of user-defined application tags is 50");
        assert_eq!(ok(&state, "ListTagsForResource", by_arn())["Tags"].as_array().unwrap().len(), 50);

        // The tags go with the application.
        let created_at = describe(&state, "tagged")["CreateTimestamp"].as_f64().unwrap();
        ok(&state, "DeleteApplication", json!({ "ApplicationName": "tagged", "CreateTimestamp": created_at }));
        expect_fault(&state, "ListTagsForResource", json!({ "ResourceARN": tagged_arn }), "ResourceNotFoundException",
            "No application found for ARN: arn:aws:kinesisanalytics:us-east-1:000000000000:application/tagged");
    }

    #[test]
    fn tags_refuse_a_bad_arn() {
        let state = fresh();
        create(&state, "orders", false);
        for arn in ["", "orders", "arn:aws:s3:::bucket", "arn:aws:kinesisanalytics:us-east-1:000000000000:application/",
            "arn:aws:kinesisanalytics:us-east-1:000000000000:application/orders/extra",
            "arn:aws:kinesisanalytics:us-east-1:000000000000:snapshot/x"] {
            let message = if arn.is_empty() { "ResourceARN is required".to_string() } else { format!("Invalid resource ARN: {arn}") };
            expect_fault(&state, "ListTagsForResource", json!({ "ResourceARN": arn }), "InvalidArgumentException", &message);
        }
        let foreign = "arn:aws:kinesisanalytics:us-east-1:111111111111:application/orders";
        expect_fault(&state, "TagResource", json!({ "ResourceARN": foreign, "Tags": [{ "Key": "k", "Value": "v" }] }),
            "ResourceNotFoundException", "No application found for ARN: arn:aws:kinesisanalytics:us-east-1:111111111111:application/orders");
        let missing = "arn:aws:kinesisanalytics:us-east-1:000000000000:application/nope";
        expect_fault(&state, "UntagResource", json!({ "ResourceARN": missing, "TagKeys": ["k"] }), "ResourceNotFoundException",
            "No application found for ARN: arn:aws:kinesisanalytics:us-east-1:000000000000:application/nope");
    }

    #[test]
    fn deleting_an_application_drops_its_snapshots() {
        let state = fresh();
        let app = create(&state, "jobs", true);
        ok(&state, "StartApplication", named("jobs"));
        ok(&state, "CreateApplicationSnapshot", snapshot_request("jobs", "boot"));
        ok(&state, "StopApplication", named("jobs"));
        ok(&state, "DeleteApplication", json!({ "ApplicationName": "jobs", "CreateTimestamp": app["CreateTimestamp"].as_f64().unwrap() }));
        // A new application of the same name starts with no snapshot and no tag.
        create(&state, "jobs", true);
        ok(&state, "StartApplication", named("jobs"));
        assert!(ok(&state, "ListApplicationSnapshots", named("jobs"))["SnapshotSummaries"].as_array().unwrap().is_empty());
    }

    #[test]
    fn unknown_operation_is_unsupported() {
        let state = fresh();
        expect_fault(&state, "AddApplicationInput", json!({}), "UnsupportedOperation",
            "Operation AddApplicationInput is not supported.");
    }

    #[tokio::test]
    async fn entry_point_strips_the_target_prefix() {
        let state = fresh();
        let request = create_request("orders", false);
        let response = handle_request(&state, "KinesisAnalytics_20180523.CreateApplication", &request, REGION).await;
        assert_eq!(response.status().as_u16(), 200);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let app = &serde_json::from_slice::<Value>(&body).unwrap()["ApplicationDetail"];
        assert_eq!(app["ApplicationName"], "orders");
        assert_eq!(app["ApplicationStatus"], "READY");

        let response = handle_request(&state, "KinesisAnalytics_20180523.AddApplicationInput", &Value::Null, REGION).await;
        assert_eq!(response.status().as_u16(), 400);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let error = serde_json::from_slice::<Value>(&body).unwrap();
        assert_eq!(error["__type"], "UnsupportedOperation");
        assert_eq!(error["message"], "Operation AddApplicationInput is not supported.");
    }

    #[test]
    fn records_survive_a_store_and_stay_in_their_region() {
        let state = fresh();
        create(&state, "orders", false);
        ok(&state, "UpdateApplication", update_request("orders", 1, "role-2"));
        let listed = call(&state, "ListApplications", json!({})).unwrap();
        assert_eq!(listed["ApplicationSummaries"].as_array().unwrap().len(), 1);
        let elsewhere = dispatch(&state, "ListApplications", &json!({}), "eu-west-1").unwrap();
        assert!(elsewhere["ApplicationSummaries"].as_array().unwrap().is_empty());
        let moved = dispatch(&state, "DescribeApplication", &named("orders"), "eu-west-1").unwrap_err();
        assert!(matches!(moved, LawsError::Service { ref code, .. } if *code == "ResourceNotFoundException"));
    }
}
