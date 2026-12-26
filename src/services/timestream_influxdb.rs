//! Timestream for InfluxDB control plane (plan 01-39): DB instances, DB clusters,
//! parameter groups, backups, restore and tags.
//!
//! Metadata only: no InfluxDB process is started, so every resource stores `AVAILABLE`
//! (what floci does when its container mode is off) and its endpoint does not answer.
//! A mutating operation answers with the status the real service reports while it works
//! (`CREATING`, `UPDATING`, `REBOOTING`, `DELETING`, `IN_PROGRESS`); a later read shows
//! the stored state. The operator password never enters a record: only a Secrets Manager
//! secret ARN is kept. Everything is addressable under `AmazonTimestreamInfluxDB.<Action>`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::response::IntoResponse;
use serde_json::{json, Map, Value};

use crate::error::LawsError;
use crate::pagination::PageRequest;
use crate::persistence::{take_turn, PersistedDashMap, SqliteStore};
use crate::protocol::tags::{self, Tags};

const ARN_SERVICE: &str = "timestream-influxdb";
const ENGINE_V2: &str = "INFLUXDB_V2";
const ENGINE_V3_CORE: &str = "INFLUXDB_V3_CORE";
const ENGINE_V3_ENTERPRISE: &str = "INFLUXDB_V3_ENTERPRISE";
const DB_INSTANCE: &str = "DB_INSTANCE";
const DB_CLUSTER: &str = "DB_CLUSTER";
const DB_PARAMETER_GROUP: &str = "DB_PARAMETER_GROUP";
const DB_BACKUP: &str = "DB_BACKUP";
const AVAILABLE: &str = "AVAILABLE";
const LOCAL_ENDPOINT: &str = "localhost";
const V2_PORT: i64 = 8086;
const V3_PORT: i64 = 8181;
const MAX_TAGS: usize = 200;
const MAX_PAGE: usize = 100;
const TARGET_PREFIX: &str = "AmazonTimestreamInfluxDB.";

const INSTANCE_TYPES: &[&str] = &[
    "db.influx.medium",
    "db.influx.large",
    "db.influx.xlarge",
    "db.influx.2xlarge",
    "db.influx.4xlarge",
    "db.influx.8xlarge",
    "db.influx.12xlarge",
    "db.influx.16xlarge",
    "db.influx.24xlarge",
];
const STORAGE_TYPES: &[&str] = &["InfluxIOIncludedT1", "InfluxIOIncludedT2", "InfluxIOIncludedT3"];
const INSTANCE_DEPLOYMENT_TYPES: &[&str] = &["SINGLE_AZ", "WITH_MULTIAZ_STANDBY"];
const CLUSTER_DEPLOYMENT_TYPES: &[&str] = &["MULTI_NODE_READ_REPLICAS"];
const RESOURCE_DEPLOYMENT_TYPES: &[&str] =
    &["SINGLE_AZ", "WITH_MULTIAZ_STANDBY", "MULTI_NODE_READ_REPLICAS"];
const NETWORK_TYPES: &[&str] = &["IPV4", "DUAL"];
const FAILOVER_MODES: &[&str] = &["AUTOMATIC", "NO_FAILOVER"];
const RESTORE_MODES: &[&str] = &["NEW_RESOURCE", "REPLACE_EXISTING"];
const AUTOMATED_BACKUP_TYPES: &[&str] =
    &["HOURLY", "DAILY", "WEEKLY", "MONTHLY", "CUSTOM_SCHEDULE", "CONTINUOUS"];
const DURATION_TYPES: &[&str] = &["hours", "minutes", "seconds", "milliseconds", "days"];
const RESERVED_PORTS: &[i64] = &[
    2375, 2376, 7788, 7789, 7790, 7791, 7792, 7793, 7794, 7795, 7796, 7797, 7798, 7799, 8090, 51678,
    51679, 51680,
];
const ENGINE_PARAMETER_KEYS: &[&str] = &["InfluxDBv2", "InfluxDBv3Core", "InfluxDBv3Enterprise"];
const REPLACE_EXISTING_REJECTED_MEMBERS: &[&str] = &[
    "vpcSubnetIds",
    "vpcSecurityGroupIds",
    "publiclyAccessible",
    "logDeliveryConfiguration",
    "maintenanceSchedule",
    "tags",
    "port",
    "networkType",
    "deploymentType",
    "dbBackupConfigurations",
    "kmsKeyId",
];
const V2_NUMERIC_RANGES: &[(&str, i64, i64)] = &[
    ("queryConcurrency", 0, 256),
    ("queryQueueSize", 0, 256),
    ("sessionLength", 1, 2880),
    ("storageMaxConcurrentCompactions", 0, 64),
    ("storageSeriesFileMaxConcurrentSnapshotCompactions", 0, 64),
    ("storageWalMaxConcurrentWrites", 0, 256),
    ("influxqlMaxSelectBuckets", 0, 1_000_000_000_000),
    ("influxqlMaxSelectPoint", 0, 1_000_000_000_000),
    ("influxqlMaxSelectSeries", 0, 1_000_000_000_000),
    ("queryInitialMemoryBytes", 0, 1_000_000_000_000),
    ("queryMaxMemoryBytes", 0, 1_000_000_000_000),
    ("queryMemoryBytes", 0, 1_000_000_000_000),
    ("storageCacheMaxMemorySize", 0, 1_000_000_000_000),
    ("storageCacheSnapshotMemorySize", 0, 1_000_000_000_000),
    ("storageCompactThroughputBurst", 0, 1_000_000_000_000),
    ("storageMaxIndexLogFileSize", 0, 1_000_000_000_000),
    ("storageSeriesIdSetCacheSize", 0, 1_000_000_000_000),
];
const PARAMETER_ENUMS: &[(&str, &[&str])] = &[
    ("logLevel", &["debug", "info", "error"]),
    ("tracingType", &["log", "jaeger", "disabled"]),
    ("logFormat", &["full"]),
    ("dataFusionRuntimeType", &["multi-thread", "multi-thread-alt"]),
];
const RESOURCE_TYPES: [&str; 4] = ["db-instance", "db-cluster", "db-parameter-group", "db-backup"];

pub struct TimestreamInfluxDbState {
    pub(crate) instances: PersistedDashMap<Value>,
    pub(crate) clusters: PersistedDashMap<Value>,
    pub(crate) parameter_groups: PersistedDashMap<Value>,
    pub(crate) backups: PersistedDashMap<Value>,
    /// Tags by resource ARN.
    pub(crate) tags: PersistedDashMap<Tags>,
    turn: Mutex<()>,
}

impl TimestreamInfluxDbState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            instances: PersistedDashMap::new("timestream_influxdb_instances", db),
            clusters: PersistedDashMap::new("timestream_influxdb_clusters", db),
            parameter_groups: PersistedDashMap::new("timestream_influxdb_parameter_groups", db),
            backups: PersistedDashMap::new("timestream_influxdb_backups", db),
            tags: PersistedDashMap::new("timestream_influxdb_tags", db),
            turn: Mutex::new(()),
        }
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub async fn handle_request(
    state: &TimestreamInfluxDbState,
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
    let result = match action {
        "GetDbInstance" | "ListDbInstances" | "GetDbCluster" | "ListDbClusters"
        | "ListDbInstancesForCluster" | "GetDbParameterGroup" | "ListDbParameterGroups"
        | "GetDbBackup" | "ListDbBackups" | "ListTagsForResource" => dispatch(state, action, request, region),
        _ => {
            // One change at a time, as the Java service's synchronized methods run.
            let _turn = take_turn(&state.turn);
            dispatch(state, action, request, region)
        }
    };
    match result {
        Ok(response) => crate::protocol::rest_json::ok(response),
        Err(error) => error.into_response(),
    }
}

type R<T> = Result<T, LawsError>;

fn dispatch(state: &TimestreamInfluxDbState, action: &str, request: &Value, region: &str) -> R<Value> {
    let status_of = |result: R<(Value, String)>| result.map(|(_, status)| status_only(&status));
    match action {
        "CreateDbInstance" => create_db_instance(state, request, region)
            .map(|(i, s)| instance_node(&i, Some(&s))),
        "GetDbInstance" => get_db_instance(state, request, region).map(|i| instance_node(&i, None)),
        "ListDbInstances" => list_db_instances(state, request, region),
        "UpdateDbInstance" => update_db_instance(state, request, region)
            .map(|(i, s)| instance_node(&i, Some(&s))),
        "RebootDbInstance" => reboot_db_instance(state, request, region)
            .map(|(i, s)| instance_node(&i, Some(&s))),
        "DeleteDbInstance" => delete_db_instance(state, request, region)
            .map(|(i, s)| instance_node(&i, Some(&s))),
        "CreateDbCluster" => create_db_cluster(state, request, region)
            .map(|(c, s)| cluster_status(&c, &s)),
        "GetDbCluster" => get_db_cluster(state, request, region).map(|c| cluster_node(&c)),
        "ListDbClusters" => list_db_clusters(state, request, region),
        "ListDbInstancesForCluster" => list_db_instances_for_cluster(state, request, region),
        "UpdateDbCluster" => status_of(update_db_cluster(state, request, region)),
        "RebootDbCluster" => status_of(reboot_db_cluster(state, request, region)),
        "DeleteDbCluster" => status_of(delete_db_cluster(state, request, region)),
        "CreateDbParameterGroup" => create_db_parameter_group(state, request, region).map(|g| parameter_group_node(&g)),
        "GetDbParameterGroup" => get_db_parameter_group(state, request, region).map(|g| parameter_group_node(&g)),
        "ListDbParameterGroups" => list_db_parameter_groups(state, request, region),
        "CreateDbBackup" => create_db_backup(state, request, region).map(|(b, s)| backup_node(&b, Some(&s))),
        "GetDbBackup" => get_db_backup(state, request, region).map(|b| backup_node(&b, None)),
        "ListDbBackups" => list_db_backups(state, request, region),
        "DeleteDbBackup" => delete_db_backup(state, request, region).map(|(b, s)| backup_node(&b, Some(&s))),
        "RestoreFromDbBackup" => restore_from_db_backup(state, request, region),
        "ListTagsForResource" => list_tags_for_resource(state, request),
        "TagResource" => tag_resource(state, request),
        "UntagResource" => untag_resource(state, request),
        _ => Err(LawsError::Service {
            code: "UnknownOperationException",
            status: 404,
            message: format!("Unknown operation: {TARGET_PREFIX}{action}"),
        }),
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

fn service_error(code: &'static str, status: u16, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status,
        message: message.into(),
    }
}

fn validation(message: impl Into<String>) -> LawsError {
    service_error("ValidationException", 400, message)
}

/// `resource_type` is the type the Java error carries as a field; laws errors hold a code and a message only.
fn not_found(resource_type: &str, resource_id: &str) -> LawsError {
    let _ = resource_type;
    service_error(
        "ResourceNotFoundException",
        400,
        format!("The requested resource {resource_id} was not found or does not exist."),
    )
}

fn conflict(message: impl Into<String>) -> LawsError {
    service_error("ConflictException", 400, message)
}

fn quota_exceeded(message: impl Into<String>) -> LawsError {
    service_error("ServiceQuotaExceededException", 400, message)
}

// ---------------------------------------------------------------------------
// Validation (messages follow TimestreamInfluxDbValidation)
// ---------------------------------------------------------------------------

/// A member of a JSON object; a JSON null reads as absent.
fn member<'a>(value: &'a Value, field: &str) -> Option<&'a Value> {
    value.get(field).filter(|v| !v.is_null())
}

fn optional_string(
    value: &Value,
    field: &str,
    min: usize,
    max: usize,
    pattern: fn(&str) -> bool,
) -> R<Option<String>> {
    let Some(node) = member(value, field) else {
        return Ok(None);
    };
    let Some(text) = node.as_str() else {
        return Err(validation(format!("{field} must be a string.")));
    };
    if text.len() < min || text.len() > max {
        return Err(validation(format!("{field} must have length between {min} and {max}.")));
    }
    if !pattern(text) {
        return Err(validation(format!("{field} does not match the required pattern.")));
    }
    Ok(Some(text.to_string()))
}

fn required_string(
    value: &Value,
    field: &str,
    min: usize,
    max: usize,
    pattern: fn(&str) -> bool,
) -> R<String> {
    optional_string(value, field, min, max, pattern)?
        .ok_or_else(|| validation(format!("{field} is required.")))
}

fn optional_enum(value: &Value, field: &str, allowed: &[&str]) -> R<Option<String>> {
    let text = optional_string(value, field, 0, usize::MAX, any)?;
    if let Some(text) = &text {
        if !allowed.contains(&text.as_str()) {
            return Err(validation(format!("{field} must be one of [{}].", allowed.join(", "))));
        }
    }
    Ok(text)
}

fn required_enum(value: &Value, field: &str, allowed: &[&str]) -> R<String> {
    optional_enum(value, field, allowed)?.ok_or_else(|| validation(format!("{field} is required.")))
}

fn optional_int(value: &Value, field: &str, min: i64, max: i64) -> R<Option<i64>> {
    let Some(node) = member(value, field) else {
        return Ok(None);
    };
    match node.as_i64() {
        Some(number) if number >= min && number <= max => Ok(Some(number)),
        _ => Err(validation(format!(
            "{field} must be an integer between {min} and {max}."
        ))),
    }
}

fn required_int(value: &Value, field: &str, min: i64, max: i64) -> R<i64> {
    optional_int(value, field, min, max)?.ok_or_else(|| validation(format!("{field} is required.")))
}

fn optional_boolean(value: &Value, field: &str) -> R<Option<bool>> {
    let Some(node) = member(value, field) else {
        return Ok(None);
    };
    node.as_bool()
        .map(Some)
        .ok_or_else(|| validation(format!("{field} must be a boolean.")))
}

fn optional_object<'a>(value: &'a Value, field: &str) -> R<Option<&'a Value>> {
    match member(value, field) {
        None => Ok(None),
        Some(node) if node.is_object() => Ok(Some(node)),
        Some(_) => Err(validation(format!("{field} must be an object."))),
    }
}

fn port(value: &Value) -> R<Option<i64>> {
    let port = optional_int(value, "port", 1024, 65535)?;
    if port.is_some_and(|p| RESERVED_PORTS.contains(&p)) {
        return Err(validation(
            "port can't be 2375-2376, 7788-7799, 8090, or 51678-51680.",
        ));
    }
    Ok(port)
}

fn password(value: &Value, required: bool) -> R<Option<String>> {
    if required {
        required_string(value, "password", 8, 64, alphanumeric).map(Some)
    } else {
        optional_string(value, "password", 8, 64, alphanumeric)
    }
}

fn storage_for_type(storage_type: &str, allocated_storage: Option<i64>) -> R<()> {
    if allocated_storage.is_some_and(|gib| gib < 400) && storage_type != "InfluxIOIncludedT1" {
        return Err(validation(format!(
            "{storage_type} requires at least 400 GiB of allocatedStorage."
        )));
    }
    Ok(())
}

fn string_list(
    value: &Value,
    field: &str,
    required: bool,
    min: usize,
    max: usize,
    pattern: Option<fn(&str) -> bool>,
) -> R<Option<Vec<String>>> {
    let Some(node) = member(value, field) else {
        if required {
            return Err(validation(format!("{field} is required.")));
        }
        return Ok(None);
    };
    let Some(items) = node.as_array() else {
        return Err(validation(format!(
            "{field} must contain between {min} and {max} items."
        )));
    };
    if items.len() < min || items.len() > max {
        return Err(validation(format!(
            "{field} must contain between {min} and {max} items."
        )));
    }
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        let text = item
            .as_str()
            .ok_or_else(|| validation(format!("{field} contains an invalid value.")))?;
        if text.len() > 64 || pattern.is_some_and(|check| !check(text)) {
            return Err(validation(format!("{field} contains an invalid value.")));
        }
        values.push(text.to_string());
    }
    Ok(Some(values))
}

/// Reads `{"key": "value"}` with the service's own rules.
fn request_tags(value: &Value, field: &str, required: bool) -> R<Tags> {
    let Some(node) = member(value, field) else {
        if required {
            return Err(validation(format!("{field} is required.")));
        }
        return Ok(Tags::new());
    };
    let between = || validation(format!("{field} must contain between 1 and 200 entries."));
    let Some(entries) = node.as_object() else {
        return Err(between());
    };
    if entries.is_empty() || entries.len() > MAX_TAGS {
        return Err(between());
    }
    let mut tags = Tags::new();
    for (key, item) in entries {
        let text = item
            .as_str()
            .ok_or_else(|| validation(format!("{field} contains an invalid tag.")))?;
        if key.is_empty() || key.len() > 128 || text.len() > 256 {
            return Err(validation(format!("{field} contains an invalid tag.")));
        }
        tags.insert(key.clone(), text.to_string());
    }
    Ok(tags)
}

fn tag_keys(value: &Value) -> R<Vec<String>> {
    let keys = string_list(value, "tagKeys", true, 1, MAX_TAGS, None)?.unwrap_or_default();
    for key in &keys {
        if key.is_empty() || key.len() > 128 {
            return Err(validation("tagKeys contains an invalid key."));
        }
    }
    Ok(keys)
}

fn log_delivery_configuration(value: &Value) -> R<Option<Value>> {
    let Some(node) = optional_object(value, "logDeliveryConfiguration")? else {
        return Ok(None);
    };
    let s3 = member(node, "s3Configuration").filter(|s| s.is_object());
    let Some(s3) = s3 else {
        return Err(validation("logDeliveryConfiguration.s3Configuration is required."));
    };
    required_string(s3, "bucketName", 3, 63, s3_bucket)?;
    if optional_boolean(s3, "enabled")?.is_none() {
        return Err(validation(
            "logDeliveryConfiguration.s3Configuration.enabled is required.",
        ));
    }
    Ok(Some(node.clone()))
}

fn maintenance_schedule(value: &Value) -> R<Option<Value>> {
    let Some(node) = optional_object(value, "maintenanceSchedule")? else {
        return Ok(None);
    };
    required_string(node, "timezone", 1, 64, timezone)?;
    // The upstream window pattern has an empty alternative, so every string matches.
    required_string(node, "preferredMaintenanceWindow", 0, 19, any)?;
    Ok(Some(node.clone()))
}

fn db_backup_configurations(value: &Value) -> R<Option<Value>> {
    let Some(node) = member(value, "dbBackupConfigurations") else {
        return Ok(None);
    };
    let between = || validation("dbBackupConfigurations must contain between 1 and 4 items.");
    let Some(items) = node.as_array() else {
        return Err(between());
    };
    if items.is_empty() || items.len() > 4 {
        return Err(between());
    }
    for configuration in items {
        if !configuration.is_object() {
            return Err(validation("dbBackupConfigurations contains an invalid item."));
        }
        let kind = required_enum(configuration, "type", AUTOMATED_BACKUP_TYPES)?;
        required_int(configuration, "retentionDays", 1, 365)?;
        if optional_boolean(configuration, "enabled")?.is_none() {
            return Err(validation("dbBackupConfigurations.enabled is required."));
        }
        let schedule = optional_string(configuration, "customSchedule", 9, 256, cron)?;
        if kind == "CUSTOM_SCHEDULE" && schedule.is_none() {
            return Err(validation(
                "customSchedule is required when type is CUSTOM_SCHEDULE.",
            ));
        }
    }
    Ok(Some(node.clone()))
}

/// The engine a parameter set is for.
fn parameters(parameters: Option<&Value>) -> R<&'static str> {
    let Some(node) = parameters else {
        return Ok(ENGINE_V2);
    };
    let Some(entries) = node.as_object().filter(|e| e.len() <= 1) else {
        return Err(validation("parameters must specify exactly one engine parameter set."));
    };
    let Some((engine_key, values)) = entries.iter().next() else {
        return Ok(ENGINE_V2);
    };
    if !ENGINE_PARAMETER_KEYS.contains(&engine_key.as_str()) || !values.is_object() {
        return Err(validation(format!(
            "parameters contains an unsupported engine parameter set: {engine_key}."
        )));
    }
    validate_parameter_values(values)?;
    Ok(match engine_key.as_str() {
        "InfluxDBv3Core" => ENGINE_V3_CORE,
        "InfluxDBv3Enterprise" => {
            required_int(values, "ingestQueryInstances", 1, 4)?;
            required_int(values, "queryOnlyInstances", 0, 10)?;
            if optional_boolean(values, "dedicatedCompactor")?.is_none() {
                return Err(validation(
                    "dedicatedCompactor is required for InfluxDBv3Enterprise parameters.",
                ));
            }
            ENGINE_V3_ENTERPRISE
        }
        _ => {
            for (key, min, max) in V2_NUMERIC_RANGES {
                optional_int(values, key, *min, *max)?;
            }
            ENGINE_V2
        }
    })
}

fn validate_parameter_values(values: &Value) -> R<()> {
    let Some(entries) = values.as_object() else {
        return Ok(());
    };
    for (key, value) in entries {
        if let Some((_, allowed)) = PARAMETER_ENUMS.iter().find(|(name, _)| name == key) {
            optional_enum(values, key, allowed)?;
        }
        if let Some(duration) = value.as_object().filter(|d| d.contains_key("durationType")) {
            let duration = Value::Object(duration.clone());
            required_enum(&duration, "durationType", DURATION_TYPES)?;
            match duration.get("value").and_then(Value::as_i64) {
                Some(amount) if amount >= 0 => {}
                _ => return Err(validation(format!("{key}.value must be a non-negative integer."))),
            }
        }
    }
    Ok(())
}

// Patterns, each a full match like Java's `Matcher.matches()`.

fn any(_: &str) -> bool {
    true
}

fn alphanumeric(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn lower_alnum(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// `[a-zA-Z][a-zA-Z0-9]*(-[a-zA-Z0-9]+)*`
fn resource_name(text: &str) -> bool {
    let mut parts = text.split('-');
    let head = parts.next().unwrap_or_default();
    if head.is_empty() || !head.as_bytes()[0].is_ascii_alphabetic() || !alphanumeric(head) {
        return false;
    }
    parts.all(|part| alphanumeric(part))
}

fn subnet_id(text: &str) -> bool {
    text.strip_prefix("subnet-").is_some_and(lower_alnum)
}

fn security_group_id(text: &str) -> bool {
    text.strip_prefix("sg-").is_some_and(lower_alnum)
}

/// `[0-9a-z]+[0-9a-z.\-]*[0-9a-z]+`
fn s3_bucket(text: &str) -> bool {
    let bytes = text.as_bytes();
    let inner = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-';
    bytes.len() >= 3
        && bytes.first().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.last().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.iter().all(|b| inner(*b))
}

/// `[^_"][^"]*`: the first character is neither an underscore nor a quote, the rest hold no quote.
fn bucket(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|c| c != '_' && c != '"')
        && chars.all(|c| c != '"')
}

fn kms_key_id(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'_' | b'-'))
}

/// `(UTC|[A-Za-z_]+/[A-Za-z0-9_]+(/[A-Za-z0-9_]+)?)`
fn timezone(text: &str) -> bool {
    if text == "UTC" {
        return true;
    }
    let zone = |part: &str| {
        let mut chars = part.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let mut parts = text.split('/');
    let first = parts.next().unwrap_or_default();
    let second = parts.next().unwrap_or_default();
    let third = parts.next();
    if !zone(first) || second.is_empty() || !zone(second) {
        return false;
    }
    match third {
        None => true,
        Some(t) => !t.is_empty() && zone(t) && parts.next().is_none(),
    }
}

/// `cron\(\S+ \S+ \S+ \S+ \S+ \S+\)`
fn cron(text: &str) -> bool {
    text.strip_prefix("cron(")
        .and_then(|rest| rest.strip_suffix(')'))
        .is_some_and(|body| {
            let mut fields = body.split(' ');
            (0..6).all(|_| fields.next().is_some_and(|f| !f.is_empty()))
                && fields.next().is_none()
        })
}

/// `aws(?:-[a-z]{1,5}){0,3}`
fn partition(text: &str) -> bool {
    let mut rest = text.strip_prefix("aws");
    for _ in 0..3 {
        match rest.and_then(|r| r.strip_prefix('-')) {
            None => break,
            Some(after_dash) => {
                let letters: String = after_dash.chars().take_while(char::is_ascii_lowercase).collect();
                if letters.is_empty() || letters.len() > 5 {
                    return false;
                }
                rest = Some(&after_dash[letters.len()..]);
            }
        }
    }
    rest == Some("")
}

// ---------------------------------------------------------------------------
// Storage helpers
// ---------------------------------------------------------------------------

fn key(region: &str, id: &str) -> String {
    format!("{region}:{id}")
}

fn build_arn(region: &str, resource_type: &str, id: &str) -> String {
    format!(
        "arn:aws:{ARN_SERVICE}:{region}:{}:{resource_type}/{id}",
        crate::config::account_id()
    )
}

/// The id Timestream for InfluxDB mints: the first ten hex digits of a UUID.
fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..10].to_string()
}

fn now_seconds() -> f64 {
    let now = chrono::Utc::now();
    now.timestamp() as f64 + now.timestamp_subsec_nanos() as f64 / 1_000_000_000.0
}

/// The `index`-th zone of a Region, counting from 1: `us-east-1b` for 2.
fn availability_zone(region: &str, index: usize) -> String {
    format!("{region}{}", (b'a' + index as u8 - 1) as char)
}

fn auth_secret_arn(region: &str, id: &str) -> String {
    format!(
        "arn:aws:secretsmanager:{region}:{}:secret:READONLY-InfluxDB-auth-parameters-{id}",
        crate::config::account_id()
    )
}

/// One record read out of a table; the read guard is gone when this returns.
fn load(map: &PersistedDashMap<Value>, storage_key: &str) -> Option<Value> {
    map.get(storage_key).map(|record| record.value().clone())
}

/// Every record of one Region, cloned out in key order, so no guard reaches the caller.
fn scan(map: &PersistedDashMap<Value>, region: &str) -> Vec<Value> {
    let prefix = format!("{region}:");
    let mut records: Vec<(String, Value)> = map
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| (entry.key().clone(), entry.value().clone()))
        .collect();
    records.sort_by(|a, b| a.0.cmp(&b.0));
    records.into_iter().map(|(_, record)| record).collect()
}

fn strings(values: &[String]) -> Value {
    json!(values)
}

fn page(items: Vec<Value>, request: &Value) -> R<Value> {
    optional_int(request, "maxResults", 1, MAX_PAGE as i64)?;
    let next_token = optional_string(request, "nextToken", 1, i32::MAX as usize, any)?;
    if next_token.is_some_and(|t| t.parse::<usize>().is_err()) {
        return Err(validation("Invalid nextToken."));
    }
    let result = PageRequest::from_json(request, &["maxResults"], &["nextToken"]).apply(items, MAX_PAGE);
    let mut out = json!({ "items": result.items });
    if let Some(token) = result.next_token {
        out["nextToken"] = Value::String(token);
    }
    Ok(out)
}

// Record field readers. A JSON null reads as absent, as it does in the Java models.

fn g<'a>(record: &'a Value, field: &str) -> Option<&'a Value> {
    member(record, field)
}

fn gs<'a>(record: &'a Value, field: &str) -> Option<&'a str> {
    g(record, field).and_then(Value::as_str)
}

fn gi(record: &Value, field: &str) -> Option<i64> {
    g(record, field).and_then(Value::as_i64)
}

fn gb(record: &Value, field: &str) -> Option<bool> {
    g(record, field).and_then(Value::as_bool)
}

fn gl(record: &Value, field: &str) -> Vec<String> {
    g(record, field)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// `setIfPresent`: a `None` leaves the record as it is.
fn set(record: &mut Value, field: &str, value: Option<Value>) {
    if let Some(value) = value {
        record[field] = value;
    }
}

fn set_string(record: &mut Value, field: &str, value: Option<String>) {
    set(record, field, value.map(Value::String));
}

/// Copies `fields` from one record to another, a JSON null clearing the target.
fn copy_fields(from: &Value, to: &mut Value, fields: &[&str]) {
    for field in fields {
        match g(from, field) {
            Some(value) => to[*field] = value.clone(),
            None => to[*field] = Value::Null,
        }
    }
}

// ---------------------------------------------------------------------------
// Response nodes
// ---------------------------------------------------------------------------

/// A JSON object built in a fixed field order; absent values leave no member.
#[derive(Default)]
struct Node(Map<String, Value>);

impl Node {
    fn s(mut self, field: &str, value: Option<&str>) -> Self {
        if let Some(value) = value {
            self.0.insert(field.to_string(), Value::String(value.to_string()));
        }
        self
    }

    fn i(mut self, field: &str, value: Option<i64>) -> Self {
        if let Some(value) = value {
            self.0.insert(field.to_string(), Value::from(value));
        }
        self
    }

    fn b(mut self, field: &str, value: Option<bool>) -> Self {
        if let Some(value) = value {
            self.0.insert(field.to_string(), Value::Bool(value));
        }
        self
    }

    /// A stored JSON fragment; a JSON null is left out too.
    fn j(self, field: &str, value: Option<&Value>) -> Self {
        self.raw(field, value.cloned().filter(|v| !v.is_null()))
    }

    fn raw(mut self, field: &str, value: Option<Value>) -> Self {
        if let Some(value) = value {
            self.0.insert(field.to_string(), value);
        }
        self
    }

    fn l(self, field: &str, values: &[String]) -> Self {
        if values.is_empty() {
            self
        } else {
            self.raw(field, Some(json!(values)))
        }
    }

    fn into_value(self) -> Value {
        Value::Object(self.0)
    }
}

fn instance_summary(instance: &Value) -> Node {
    Node::default()
        .raw("id", g(instance, "id").cloned())
        .raw("name", g(instance, "name").cloned())
        .raw("arn", g(instance, "arn").cloned())
        .raw("status", g(instance, "status").cloned())
        .s("endpoint", gs(instance, "endpoint"))
        .i("port", gi(instance, "port"))
        .s("networkType", gs(instance, "networkType"))
        .s("dbInstanceType", gs(instance, "dbInstanceType"))
        .s("dbStorageType", gs(instance, "dbStorageType"))
        .i("allocatedStorage", gi(instance, "allocatedStorage"))
        .s("deploymentType", gs(instance, "deploymentType"))
}

/// `reported` is the status the caller is told while an operation runs; a read passes none.
fn instance_node(instance: &Value, reported: Option<&str>) -> Value {
    let status = reported.or_else(|| gs(instance, "status")).unwrap_or_default();
    let node = instance_summary(instance)
        .raw("status", Some(json!(status)))
        .l("vpcSubnetIds", &gl(instance, "vpcSubnetIds"))
        .b("publiclyAccessible", gb(instance, "publiclyAccessible"))
        .l("vpcSecurityGroupIds", &gl(instance, "vpcSecurityGroupIds"))
        .s("dbParameterGroupIdentifier", gs(instance, "dbParameterGroupIdentifier"))
        .s("availabilityZone", gs(instance, "availabilityZone"))
        .s("secondaryAvailabilityZone", gs(instance, "secondaryAvailabilityZone"))
        .j("logDeliveryConfiguration", g(instance, "logDeliveryConfiguration"));
    let node = if status != "CREATING" {
        node.s(
            "influxAuthParametersSecretArn",
            gs(instance, "influxAuthParametersSecretArn"),
        )
    } else {
        node
    };
    let node = node.s("dbClusterId", gs(instance, "dbClusterId"));
    let node = if gs(instance, "dbClusterId").is_some() {
        node.l("instanceModes", &gl(instance, "instanceModes"))
    } else {
        node
    };
    node.s("instanceMode", gs(instance, "instanceMode"))
        .j("maintenanceSchedule", g(instance, "maintenanceSchedule"))
        .j("dbBackupConfigurations", g(instance, "dbBackupConfigurations"))
        .s("kmsKeyId", gs(instance, "kmsKeyId"))
        .into_value()
}

fn cluster_member_summary(instance: &Value) -> Value {
    instance_summary(instance)
        .s("instanceMode", gs(instance, "instanceMode"))
        .l("instanceModes", &gl(instance, "instanceModes"))
        .into_value()
}

fn cluster_status(cluster: &Value, reported: &str) -> Value {
    json!({ "dbClusterId": cluster["id"], "dbClusterStatus": reported })
}

fn status_only(reported: &str) -> Value {
    json!({ "dbClusterStatus": reported })
}

fn cluster_summary(cluster: &Value) -> Node {
    Node::default()
        .raw("id", g(cluster, "id").cloned())
        .raw("name", g(cluster, "name").cloned())
        .raw("arn", g(cluster, "arn").cloned())
        .raw("status", g(cluster, "status").cloned())
        .s("endpoint", gs(cluster, "endpoint"))
        .s("readerEndpoint", gs(cluster, "readerEndpoint"))
        .i("port", gi(cluster, "port"))
        .s("deploymentType", gs(cluster, "deploymentType"))
        .s("dbInstanceType", gs(cluster, "dbInstanceType"))
        .s("networkType", gs(cluster, "networkType"))
        .s("dbStorageType", gs(cluster, "dbStorageType"))
        .i("allocatedStorage", gi(cluster, "allocatedStorage"))
        .s("engineType", gs(cluster, "engineType"))
}

fn cluster_node(cluster: &Value) -> Value {
    let status = gs(cluster, "status").unwrap_or_default();
    let node = cluster_summary(cluster)
        .b("publiclyAccessible", gb(cluster, "publiclyAccessible"))
        .s("dbParameterGroupIdentifier", gs(cluster, "dbParameterGroupIdentifier"))
        .j("logDeliveryConfiguration", g(cluster, "logDeliveryConfiguration"))
        .j("maintenanceSchedule", g(cluster, "maintenanceSchedule"));
    let node = if status != "CREATING" {
        node.s(
            "influxAuthParametersSecretArn",
            gs(cluster, "influxAuthParametersSecretArn"),
        )
    } else {
        node
    };
    node.l("vpcSubnetIds", &gl(cluster, "vpcSubnetIds"))
        .l("vpcSecurityGroupIds", &gl(cluster, "vpcSecurityGroupIds"))
        .s("failoverMode", gs(cluster, "failoverMode"))
        .j("clusterConfiguration", g(cluster, "clusterConfiguration"))
        .j("dbBackupConfigurations", g(cluster, "dbBackupConfigurations"))
        .s("kmsKeyId", gs(cluster, "kmsKeyId"))
        .into_value()
}

fn parameter_group_summary(group: &Value) -> Node {
    Node::default()
        .raw("id", g(group, "id").cloned())
        .raw("name", g(group, "name").cloned())
        .raw("arn", g(group, "arn").cloned())
        .s("description", gs(group, "description"))
}

fn parameter_group_node(group: &Value) -> Value {
    parameter_group_summary(group)
        .j("parameters", g(group, "parameters"))
        .into_value()
}

fn backup_summary(backup: &Value) -> Node {
    Node::default()
        .raw("id", g(backup, "id").cloned())
        .s("name", gs(backup, "name"))
        .raw("arn", g(backup, "arn").cloned())
        .raw("status", g(backup, "status").cloned())
        .raw("createdAt", g(backup, "createdAt").cloned())
        .s("expiresAfter", gs(backup, "expiresAfter"))
        .s("dbResourceId", gs(backup, "dbResourceId"))
        .s("type", gs(backup, "type"))
        .s("engineType", gs(backup, "engineType"))
        .s("deploymentType", gs(backup, "deploymentType"))
        .s("kmsKeyId", gs(backup, "kmsKeyId"))
}

fn backup_node(backup: &Value, reported: Option<&str>) -> Value {
    let node = match reported {
        Some(reported) => backup_summary(backup).raw("status", Some(json!(reported))),
        None => backup_summary(backup),
    };
    node.j("clusterConfiguration", g(backup, "clusterConfiguration"))
        .s("dbParameterGroupId", gs(backup, "dbParameterGroupId"))
        .s("dbInstanceType", gs(backup, "dbInstanceType"))
        .j("logDeliveryConfiguration", g(backup, "logDeliveryConfiguration"))
        .s("failoverMode", gs(backup, "failoverMode"))
        .s("dbStorageType", gs(backup, "dbStorageType"))
        .i("allocatedStorage", gi(backup, "allocatedStorage"))
        .l("vpcSubnetIds", &gl(backup, "vpcSubnetIds"))
        .l("vpcSecurityGroupIds", &gl(backup, "vpcSecurityGroupIds"))
        .b("publiclyAccessible", gb(backup, "publiclyAccessible"))
        .i("port", gi(backup, "port"))
        .s("networkType", gs(backup, "networkType"))
        .s(
            "influxAuthParametersSecretArn",
            gs(backup, "influxAuthParametersSecretArn"),
        )
        .j("maintenanceSchedule", g(backup, "maintenanceSchedule"))
        .into_value()
}

fn restore_node(id: &str, resource_type: &str, engine_type: &str, deployment_type: Option<&str>) -> Value {
    Node::default()
        .raw("restoredDbResourceId", Some(json!(id)))
        .raw("restoreStatus", Some(json!("RESTORING")))
        .raw("resourceType", Some(json!(resource_type)))
        .raw("engineType", Some(json!(engine_type)))
        .s("deploymentType", deployment_type)
        .into_value()
}

// ---------------------------------------------------------------------------
// Lookups
// ---------------------------------------------------------------------------

fn instance_identifier(request: &Value) -> R<String> {
    required_string(request, "identifier", 3, 64, alphanumeric)
}

fn cluster_identifier(request: &Value) -> R<String> {
    required_string(request, "dbClusterId", 3, 64, alphanumeric)
}

fn backup_identifier(request: &Value, field: &str) -> R<String> {
    required_string(request, field, 3, 64, alphanumeric)
}

fn require_instance(state: &TimestreamInfluxDbState, region: &str, id: &str) -> R<Value> {
    load(&state.instances, &key(region, id)).ok_or_else(|| not_found(DB_INSTANCE, id))
}

fn require_cluster(state: &TimestreamInfluxDbState, region: &str, id: &str) -> R<Value> {
    load(&state.clusters, &key(region, id)).ok_or_else(|| not_found(DB_CLUSTER, id))
}

fn require_parameter_group(state: &TimestreamInfluxDbState, region: &str, id: &str) -> R<Value> {
    load(&state.parameter_groups, &key(region, id))
        .ok_or_else(|| not_found(DB_PARAMETER_GROUP, id))
}

fn require_backup(state: &TimestreamInfluxDbState, region: &str, id: &str) -> R<Value> {
    load(&state.backups, &key(region, id)).ok_or_else(|| not_found(DB_BACKUP, id))
}

/// The members of a cluster in the Region, by name.
fn cluster_members(state: &TimestreamInfluxDbState, region: &str, cluster_id: &str) -> Vec<Value> {
    let mut members: Vec<Value> = scan(&state.instances, region)
        .into_iter()
        .filter(|instance| gs(instance, "dbClusterId") == Some(cluster_id))
        .collect();
    members.sort_by(|a, b| gs(a, "name").cmp(&gs(b, "name")));
    members
}

fn require_standalone(instance: &Value) -> R<()> {
    if let Some(cluster_id) = gs(instance, "dbClusterId") {
        return Err(conflict(format!(
            "DB instance {} belongs to DB cluster {cluster_id}; update the DB cluster instead.",
            id_of(instance)
        )));
    }
    Ok(())
}

/// A cluster's node cannot go on its own: the cluster would no longer match its members.
fn require_removable(instance: &Value) -> R<()> {
    if let Some(cluster_id) = gs(instance, "dbClusterId") {
        return Err(conflict(format!(
            "DB instance {} belongs to DB cluster {cluster_id}; nodes can't be removed individually, delete the DB cluster instead.",
            id_of(instance)
        )));
    }
    Ok(())
}

fn id_of(record: &Value) -> &str {
    record["id"].as_str().unwrap_or_default()
}

fn arn_of(record: &Value) -> &str {
    gs(record, "arn").unwrap_or_default()
}

fn require_v2_group(group: Option<&Value>) -> R<()> {
    if group.is_some_and(|g| gs(g, "engineType") != Some(ENGINE_V2)) {
        return Err(validation(
            "DB instances support only InfluxDB v2 parameter groups; use CreateDbCluster for InfluxDB 3.",
        ));
    }
    Ok(())
}

fn require_unique_instance_name(state: &TimestreamInfluxDbState, region: &str, name: &str) -> R<()> {
    let existing = scan(&state.instances, region).into_iter().find(|instance| {
        gs(instance, "dbClusterId").is_none() && gs(instance, "name") == Some(name)
    });
    match existing {
        Some(_) => Err(conflict(format!(
            "A DB instance named {name} already exists."
        ))),
        None => Ok(()),
    }
}

fn require_unique_cluster_name(state: &TimestreamInfluxDbState, region: &str, name: &str) -> R<()> {
    let existing = scan(&state.clusters, region)
        .into_iter()
        .find(|cluster| gs(cluster, "name") == Some(name));
    match existing {
        Some(_) => Err(conflict(format!(
            "A DB cluster named {name} already exists."
        ))),
        None => Ok(()),
    }
}

/// `arn:<partition>:timestream-influxdb:<region>:<12 digits>:<type>/<id>` -> (region, type, id).
fn parse_arn(arn: &str) -> Option<(String, &'static str, String)> {
    let mut parts = arn.splitn(6, ':');
    let head = parts.next()?;
    let partition_name = parts.next()?;
    let service = parts.next()?;
    let region = parts.next()?;
    let account = parts.next()?;
    let resource = parts.next()?;
    if head != "arn"
        || !partition(partition_name)
        || service != ARN_SERVICE
        || region.is_empty()
        || !region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || account.len() != 12
        || !account.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let (kind, id) = resource.split_once('/')?;
    let resource_type = RESOURCE_TYPES.iter().copied().find(|t| *t == kind)?;
    if !(3..=64).contains(&id.len()) || !alphanumeric(id) {
        return None;
    }
    Some((region.to_string(), resource_type, id.to_string()))
}

fn resource_type_for(arn_type: &str) -> &'static str {
    match arn_type {
        "db-instance" => DB_INSTANCE,
        "db-cluster" => DB_CLUSTER,
        "db-parameter-group" => DB_PARAMETER_GROUP,
        _ => DB_BACKUP,
    }
}

/// The record whose ARN is `arn`, looked up in the Region the ARN names.
fn find_by_arn(state: &TimestreamInfluxDbState, arn: &str) -> Option<(&'static str, Value)> {
    let (region, resource_type, id) = parse_arn(arn)?;
    let map = match resource_type {
        "db-instance" => &state.instances,
        "db-cluster" => &state.clusters,
        "db-parameter-group" => &state.parameter_groups,
        _ => &state.backups,
    };
    let record = load(map, &key(&region, &id)).filter(|record| gs(record, "arn") == Some(arn))?;
    Some((resource_type, record))
}

/// The ARN a tag operation names, checked the way `parseArn` does: a malformed ARN is a
/// validation error, and one that names no resource of this account is not found.
fn require_arn(state: &TimestreamInfluxDbState, request: &Value) -> R<String> {
    let arn = required_string(request, "resourceArn", 1, 1011, any)?;
    let Some((_, resource_type, id)) = parse_arn(&arn) else {
        return Err(validation(
            "resourceArn is not a valid Timestream for InfluxDB ARN.",
        ));
    };
    let owned = arn
        .splitn(6, ':')
        .nth(4)
        .is_some_and(|account| account == crate::config::account_id());
    let found = owned
        .then(|| find_by_arn(state, &arn))
        .flatten()
        .filter(|(kind, _)| *kind == resource_type);
    match found {
        Some(_) => Ok(arn),
        None => Err(not_found(resource_type_for(resource_type), &id)),
    }
}

// ---------------------------------------------------------------------------
// DB instances
// ---------------------------------------------------------------------------

fn create_db_instance(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<(Value, String)> {
    let name = required_string(request, "name", 3, 40, resource_name)?;
    let username = optional_string(request, "username", 1, 64, any)?;
    let secret = password(request, true)?;
    let organization = optional_string(request, "organization", 1, 64, any)?;
    let _bucket = optional_string(request, "bucket", 2, 64, bucket)?;
    let instance_type = required_enum(request, "dbInstanceType", INSTANCE_TYPES)?;
    let subnets = string_list(request, "vpcSubnetIds", true, 1, 6, Some(subnet_id))?.unwrap_or_default();
    let security_groups =
        string_list(request, "vpcSecurityGroupIds", true, 1, 5, Some(security_group_id))?
            .unwrap_or_default();
    let publicly_accessible = optional_boolean(request, "publiclyAccessible")?;
    let storage_type = optional_enum(request, "dbStorageType", STORAGE_TYPES)?
        .unwrap_or_else(|| "InfluxIOIncludedT1".to_string());
    let allocated_storage = required_int(request, "allocatedStorage", 20, 15360)?;
    storage_for_type(&storage_type, Some(allocated_storage))?;
    let parameter_group_id =
        optional_string(request, "dbParameterGroupIdentifier", 3, 64, alphanumeric)?;
    let deployment_type = optional_enum(request, "deploymentType", INSTANCE_DEPLOYMENT_TYPES)?
        .unwrap_or_else(|| "SINGLE_AZ".to_string());
    let log_delivery = log_delivery_configuration(request)?;
    let maintenance = maintenance_schedule(request)?;
    let tags = request_tags(request, "tags", false)?;
    let instance_port = port(request)?.unwrap_or(V2_PORT);
    let network_type = optional_enum(request, "networkType", NETWORK_TYPES)?
        .unwrap_or_else(|| "IPV4".to_string());
    let backup_configurations = db_backup_configurations(request)?;
    let kms_key_id = optional_string(request, "kmsKeyId", 1, 2048, kms_key_id)?;

    let group = match &parameter_group_id {
        Some(id) => Some(require_parameter_group(state, region, id)?),
        None => None,
    };
    require_v2_group(group.as_ref())?;
    require_unique_instance_name(state, region, &name)?;

    // The credentials go into the auth secret alone; the record keeps its ARN.
    let _ = (username, organization, secret);
    let id = new_id();
    let instance = json!({
        "id": id,
        "name": name,
        "arn": build_arn(region, "db-instance", &id),
        "region": region,
        "status": AVAILABLE,
        "endpoint": LOCAL_ENDPOINT,
        "port": instance_port,
        "networkType": network_type,
        "dbInstanceType": instance_type,
        "dbStorageType": storage_type,
        "allocatedStorage": allocated_storage,
        "deploymentType": deployment_type,
        "vpcSubnetIds": strings(&subnets),
        "vpcSecurityGroupIds": strings(&security_groups),
        "publiclyAccessible": publicly_accessible.unwrap_or(false),
        "dbParameterGroupIdentifier": parameter_group_id,
        "availabilityZone": availability_zone(region, 1),
        "secondaryAvailabilityZone": (deployment_type == "WITH_MULTIAZ_STANDBY")
            .then(|| availability_zone(region, 2)),
        "logDeliveryConfiguration": log_delivery,
        "influxAuthParametersSecretArn": auth_secret_arn(region, &id),
        "maintenanceSchedule": maintenance,
        "dbBackupConfigurations": backup_configurations,
        "kmsKeyId": kms_key_id,
        "engineType": ENGINE_V2,
    });
    state.instances.insert(key(region, &id), instance.clone());
    if !tags.is_empty() {
        state.tags.insert(arn_of(&instance).to_string(), tags);
    }
    Ok((instance, "CREATING".to_string()))
}

fn get_db_instance(state: &TimestreamInfluxDbState, request: &Value, region: &str) -> R<Value> {
    require_instance(state, region, &instance_identifier(request)?)
}

fn list_db_instances(state: &TimestreamInfluxDbState, request: &Value, region: &str) -> R<Value> {
    let items = scan(&state.instances, region)
        .into_iter()
        .map(|instance| instance_summary(&instance).into_value())
        .collect();
    page(items, request)
}

fn update_db_instance(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<(Value, String)> {
    let mut instance = require_instance(state, region, &instance_identifier(request)?)?;
    let log_delivery = log_delivery_configuration(request)?;
    let parameter_group_id =
        optional_string(request, "dbParameterGroupIdentifier", 3, 64, alphanumeric)?;
    let instance_port = port(request)?;
    let instance_type = optional_enum(request, "dbInstanceType", INSTANCE_TYPES)?;
    let deployment_type = optional_enum(request, "deploymentType", INSTANCE_DEPLOYMENT_TYPES)?;
    let storage_type = optional_enum(request, "dbStorageType", STORAGE_TYPES)?;
    let allocated_storage = optional_int(request, "allocatedStorage", 20, 15360)?;
    let maintenance = maintenance_schedule(request)?;
    let backup_configurations = db_backup_configurations(request)?;

    require_standalone(&instance)?;
    let group = match &parameter_group_id {
        Some(id) => Some(require_parameter_group(state, region, id)?),
        None => None,
    };
    require_v2_group(group.as_ref())?;
    storage_for_type(
        storage_type
            .as_deref()
            .or_else(|| gs(&instance, "dbStorageType"))
            .unwrap_or_default(),
        Some(
            allocated_storage
                .or_else(|| gi(&instance, "allocatedStorage"))
                .unwrap_or_default(),
        ),
    )?;

    let current_type = gs(&instance, "dbInstanceType").unwrap_or_default().to_string();
    let current_deployment = gs(&instance, "deploymentType").unwrap_or_default().to_string();
    let status = match (&instance_type, &deployment_type) {
        (Some(t), _) if t != &current_type => "UPDATING_INSTANCE_TYPE",
        (_, Some(d)) if d != &current_deployment => "UPDATING_DEPLOYMENT_TYPE",
        _ => "UPDATING",
    };

    set(&mut instance, "logDeliveryConfiguration", log_delivery);
    set_string(&mut instance, "dbParameterGroupIdentifier", parameter_group_id);
    set(&mut instance, "port", instance_port.map(Value::from));
    set_string(&mut instance, "dbInstanceType", instance_type);
    set_string(&mut instance, "dbStorageType", storage_type);
    set(&mut instance, "allocatedStorage", allocated_storage.map(Value::from));
    set(&mut instance, "maintenanceSchedule", maintenance);
    set(&mut instance, "dbBackupConfigurations", backup_configurations);
    if let Some(deployment_type) = deployment_type {
        let secondary = (deployment_type == "WITH_MULTIAZ_STANDBY").then(|| availability_zone(region, 2));
        instance["deploymentType"] = Value::String(deployment_type);
        instance["secondaryAvailabilityZone"] = json!(secondary);
    }
    // No data plane to recreate: the new settings hold at once.
    instance["status"] = json!(AVAILABLE);
    state
        .instances
        .insert(key(region, id_of(&instance)), instance.clone());
    Ok((instance, status.to_string()))
}

fn reboot_db_instance(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<(Value, String)> {
    let instance = require_instance(state, region, &instance_identifier(request)?)?;
    // Nothing to restart: the stored status stays, and the caller is told REBOOTING.
    Ok((instance, "REBOOTING".to_string()))
}

fn delete_db_instance(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<(Value, String)> {
    let instance = require_instance(state, region, &instance_identifier(request)?)?;
    optional_boolean(request, "retainAutomatedBackups")?;
    require_removable(&instance)?;
    state.instances.remove(&key(region, id_of(&instance)));
    state.tags.remove(arn_of(&instance));
    Ok((instance, "DELETING".to_string()))
}

// ---------------------------------------------------------------------------
// DB clusters
// ---------------------------------------------------------------------------

fn create_db_cluster(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<(Value, String)> {
    let name = required_string(request, "name", 3, 40, resource_name)?;
    let username = optional_string(request, "username", 1, 64, any)?;
    let secret = password(request, false)?;
    let organization = optional_string(request, "organization", 1, 64, any)?;
    let _bucket = optional_string(request, "bucket", 2, 64, bucket)?;
    let cluster_port = port(request)?;
    let parameter_group_id =
        optional_string(request, "dbParameterGroupIdentifier", 3, 64, alphanumeric)?;
    let instance_type = required_enum(request, "dbInstanceType", INSTANCE_TYPES)?;
    let storage_type = optional_enum(request, "dbStorageType", STORAGE_TYPES)?;
    let allocated_storage = optional_int(request, "allocatedStorage", 20, 15360)?;
    let network_type = optional_enum(request, "networkType", NETWORK_TYPES)?
        .unwrap_or_else(|| "IPV4".to_string());
    let publicly_accessible = optional_boolean(request, "publiclyAccessible")?;
    let subnets = string_list(request, "vpcSubnetIds", true, 1, 6, Some(subnet_id))?.unwrap_or_default();
    let security_groups =
        string_list(request, "vpcSecurityGroupIds", true, 1, 5, Some(security_group_id))?
            .unwrap_or_default();
    let deployment_type = optional_enum(request, "deploymentType", CLUSTER_DEPLOYMENT_TYPES)?;
    let failover_mode = optional_enum(request, "failoverMode", FAILOVER_MODES)?
        .unwrap_or_else(|| "AUTOMATIC".to_string());
    let log_delivery = log_delivery_configuration(request)?;
    let maintenance = maintenance_schedule(request)?;
    let backup_configurations = db_backup_configurations(request)?;
    let kms_key_id = optional_string(request, "kmsKeyId", 1, 2048, kms_key_id)?;
    let tags = request_tags(request, "tags", false)?;
    if let Some(storage_type) = &storage_type {
        storage_for_type(storage_type, allocated_storage)?;
    }

    let group = match &parameter_group_id {
        Some(id) => Some(require_parameter_group(state, region, id)?),
        None => None,
    };
    let engine_type = group
        .as_ref()
        .and_then(|g| gs(g, "engineType"))
        .unwrap_or(ENGINE_V2)
        .to_string();
    require_unique_cluster_name(state, region, &name)?;

    // The credentials, when given, go into the auth secret alone; the record keeps its ARN.
    let _ = (username, organization);
    let id = new_id();
    let is_v2 = engine_type == ENGINE_V2;
    let cluster = json!({
        "id": id,
        "name": name,
        "arn": build_arn(region, "db-cluster", &id),
        "region": region,
        "status": AVAILABLE,
        "endpoint": LOCAL_ENDPOINT,
        "readerEndpoint": LOCAL_ENDPOINT,
        "port": cluster_port.unwrap_or(if is_v2 { V2_PORT } else { V3_PORT }),
        "engineType": engine_type,
        "dbParameterGroupIdentifier": parameter_group_id,
        "dbInstanceType": instance_type,
        "dbStorageType": storage_type.or_else(|| is_v2.then(|| "InfluxIOIncludedT1".to_string())),
        "allocatedStorage": allocated_storage,
        "networkType": network_type,
        "publiclyAccessible": publicly_accessible.unwrap_or(false),
        "deploymentType": deployment_type.or_else(|| {
            is_v2.then(|| "MULTI_NODE_READ_REPLICAS".to_string())
        }),
        "failoverMode": failover_mode,
        "logDeliveryConfiguration": log_delivery,
        "maintenanceSchedule": maintenance,
        "influxAuthParametersSecretArn": secret.map(|_| auth_secret_arn(region, &id)),
        "vpcSubnetIds": strings(&subnets),
        "vpcSecurityGroupIds": strings(&security_groups),
        "dbBackupConfigurations": backup_configurations,
        "kmsKeyId": kms_key_id,
    });
    let mut cluster = cluster;
    if engine_type == ENGINE_V3_ENTERPRISE {
        let enterprise = group
            .as_ref()
            .and_then(|group| g(group, "parameters"))
            .and_then(|p| p.get("InfluxDBv3Enterprise"))
            .map(|value| value.clone())
            .unwrap_or(Value::Null);
        cluster["clusterConfiguration"] = cluster_configuration(&enterprise);
    }
    let members = build_members(&cluster, group.as_ref());
    state.clusters.insert(key(region, &id), cluster.clone());
    for member in &members {
        state
            .instances
            .insert(key(region, id_of(member)), member.clone());
    }
    if !tags.is_empty() {
        state.tags.insert(arn_of(&cluster).to_string(), tags);
    }
    Ok((cluster, "CREATING".to_string()))
}

/// The layout an InfluxDB 3 Enterprise cluster is built from, read off its parameter group.
fn cluster_configuration(enterprise: &Value) -> Value {
    let count = |field: &str| enterprise.get(field).and_then(Value::as_i64).unwrap_or(0);
    json!({
        "ingestQueryInstances": count("ingestQueryInstances"),
        "queryOnlyInstances": count("queryOnlyInstances"),
        "dedicatedCompactor": enterprise.get("dedicatedCompactor").and_then(Value::as_bool).unwrap_or(false),
    })
}

/// The nodes a cluster is created with, after the engine it runs.
fn build_members(cluster: &Value, group: Option<&Value>) -> Vec<Value> {
    let region = gs(cluster, "region").unwrap_or_default();
    let modes: Vec<Vec<&str>> = match gs(cluster, "engineType") {
        Some(ENGINE_V3_CORE) => vec![vec!["INGEST", "QUERY", "COMPACT", "PROCESS"]],
        Some(ENGINE_V3_ENTERPRISE) => {
            let configuration = g(cluster, "clusterConfiguration").cloned().unwrap_or(Value::Null);
            let count = |field: &str| configuration.get(field).and_then(Value::as_i64).unwrap_or(0);
            let ingest_query = configuration
                .get("ingestQueryInstances")
                .and_then(Value::as_i64)
                .unwrap_or(1);
            let query_only = count("queryOnlyInstances");
            let dedicated_compactor = configuration
                .get("dedicatedCompactor")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut modes: Vec<Vec<&str>> = Vec::new();
            for i in 0..ingest_query {
                modes.push(if i == 0 && !dedicated_compactor {
                    vec!["INGEST", "QUERY", "COMPACT"]
                } else {
                    vec!["INGEST", "QUERY"]
                });
            }
            for _ in 0..query_only {
                modes.push(vec!["QUERY"]);
            }
            if dedicated_compactor {
                modes.push(vec!["COMPACT"]);
            }
            modes
        }
        _ => vec![vec!["PRIMARY"], vec!["REPLICA"]],
    };
    // A node is named after its cluster, cut to 36 characters, and its position.
    let base_name: String = gs(cluster, "name").unwrap_or_default().chars().take(36).collect();
    modes
        .into_iter()
        .enumerate()
        .map(|(index, mode)| {
            let id = new_id();
            json!({
                "id": id,
                "name": format!("{base_name}-{}", index + 1),
                "arn": build_arn(region, "db-instance", &id),
                "region": region,
                "status": cluster["status"],
                "endpoint": cluster["endpoint"],
                "port": cluster["port"],
                "networkType": cluster["networkType"],
                "dbInstanceType": cluster["dbInstanceType"],
                "dbStorageType": cluster["dbStorageType"],
                "allocatedStorage": cluster["allocatedStorage"],
                "vpcSubnetIds": cluster["vpcSubnetIds"],
                "vpcSecurityGroupIds": cluster["vpcSecurityGroupIds"],
                "publiclyAccessible": cluster["publiclyAccessible"],
                "dbParameterGroupIdentifier": group.map(|g| g["id"].clone()).unwrap_or(Value::Null),
                "availabilityZone": availability_zone(region, index % 3 + 1),
                "logDeliveryConfiguration": cluster["logDeliveryConfiguration"],
                "maintenanceSchedule": cluster["maintenanceSchedule"],
                "influxAuthParametersSecretArn": cluster["influxAuthParametersSecretArn"],
                "kmsKeyId": cluster["kmsKeyId"],
                "engineType": cluster["engineType"],
                "dbClusterId": cluster["id"],
                "instanceModes": mode,
                "instanceMode": mode[0],
            })
        })
        .collect()
}

fn get_db_cluster(state: &TimestreamInfluxDbState, request: &Value, region: &str) -> R<Value> {
    require_cluster(state, region, &cluster_identifier(request)?)
}

fn list_db_clusters(state: &TimestreamInfluxDbState, request: &Value, region: &str) -> R<Value> {
    let items = scan(&state.clusters, region)
        .into_iter()
        .map(|cluster| cluster_summary(&cluster).into_value())
        .collect();
    page(items, request)
}

fn list_db_instances_for_cluster(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<Value> {
    let cluster = require_cluster(state, region, &cluster_identifier(request)?)?;
    let items = cluster_members(state, region, id_of(&cluster))
        .into_iter()
        .map(|member| cluster_member_summary(&member))
        .collect();
    page(items, request)
}

fn update_db_cluster(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<(Value, String)> {
    let mut cluster = require_cluster(state, region, &cluster_identifier(request)?)?;
    let log_delivery = log_delivery_configuration(request)?;
    let parameter_group_id =
        optional_string(request, "dbParameterGroupIdentifier", 3, 64, alphanumeric)?;
    let cluster_port = port(request)?;
    let instance_type = optional_enum(request, "dbInstanceType", INSTANCE_TYPES)?;
    let failover_mode = optional_enum(request, "failoverMode", FAILOVER_MODES)?;
    let maintenance = maintenance_schedule(request)?;
    let backup_configurations = db_backup_configurations(request)?;

    let group = match &parameter_group_id {
        Some(id) => Some(require_parameter_group(state, region, id)?),
        None => None,
    };
    if let Some(group) = &group {
        let group_engine = gs(group, "engineType").unwrap_or_default();
        let cluster_engine = gs(&cluster, "engineType").unwrap_or_default();
        if group_engine != cluster_engine {
            return Err(validation(format!(
                "The DB parameter group engine {group_engine} does not match the DB cluster engine {cluster_engine}."
            )));
        }
    }
    let current_type = gs(&cluster, "dbInstanceType").unwrap_or_default().to_string();
    let status = match &instance_type {
        Some(t) if t != &current_type => "UPDATING_INSTANCE_TYPE",
        _ => "UPDATING",
    };

    set(&mut cluster, "logDeliveryConfiguration", log_delivery.clone());
    set_string(&mut cluster, "dbParameterGroupIdentifier", parameter_group_id.clone());
    set(&mut cluster, "port", cluster_port.map(Value::from));
    set_string(&mut cluster, "dbInstanceType", instance_type.clone());
    set_string(&mut cluster, "failoverMode", failover_mode);
    set(&mut cluster, "maintenanceSchedule", maintenance.clone());
    set(&mut cluster, "dbBackupConfigurations", backup_configurations);
    // No data plane to recreate: the new settings hold at once, for the cluster and every node.
    cluster["status"] = json!(AVAILABLE);
    let cluster_id = id_of(&cluster).to_string();
    state.clusters.insert(key(region, &cluster_id), cluster.clone());
    for mut member in cluster_members(state, region, &cluster_id) {
        set(&mut member, "logDeliveryConfiguration", log_delivery.clone());
        set_string(&mut member, "dbParameterGroupIdentifier", parameter_group_id.clone());
        set(&mut member, "port", cluster_port.map(Value::from));
        set_string(&mut member, "dbInstanceType", instance_type.clone());
        set(&mut member, "maintenanceSchedule", maintenance.clone());
        member["status"] = json!(AVAILABLE);
        state
            .instances
            .insert(key(region, id_of(&member)), member);
    }
    Ok((cluster, status.to_string()))
}

fn reboot_db_cluster(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<(Value, String)> {
    let cluster = require_cluster(state, region, &cluster_identifier(request)?)?;
    let instance_ids = string_list(request, "instanceIds", false, 0, 3, Some(alphanumeric))?;
    if let Some(instance_ids) = instance_ids {
        let member_ids: Vec<String> = cluster_members(state, region, id_of(&cluster))
            .iter()
            .map(|member| id_of(member).to_string())
            .collect();
        // The first named node that is not a member names the error.
        if let Some(stray) = instance_ids.iter().find(|id| !member_ids.contains(id)) {
            return Err(not_found(DB_INSTANCE, stray));
        }
    }
    // Nothing to restart: the stored status stays, and the caller is told REBOOTING.
    Ok((cluster, "REBOOTING".to_string()))
}

fn delete_db_cluster(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<(Value, String)> {
    let cluster = require_cluster(state, region, &cluster_identifier(request)?)?;
    optional_boolean(request, "retainAutomatedBackups")?;
    let cluster_id = id_of(&cluster).to_string();
    for member in cluster_members(state, region, &cluster_id) {
        state.instances.remove(&key(region, id_of(&member)));
    }
    state.clusters.remove(&key(region, &cluster_id));
    state.tags.remove(arn_of(&cluster));
    Ok((cluster, "DELETING".to_string()))
}

// ---------------------------------------------------------------------------
// Parameter groups
// ---------------------------------------------------------------------------

fn create_db_parameter_group(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<Value> {
    let name = required_string(request, "name", 3, 64, resource_name)?;
    let description = optional_string(request, "description", 0, 500, any)?;
    let input = member(request, "parameters").cloned();
    let engine_type = parameters(input.as_ref())?.to_string();
    let tags = request_tags(request, "tags", false)?;
    let existing = scan(&state.parameter_groups, region)
        .into_iter()
        .find(|group| gs(group, "name") == Some(name.as_str()));
    if existing.is_some() {
        return Err(conflict(format!(
            "A DB parameter group named {name} already exists."
        )));
    }

    let id = new_id();
    let group = json!({
        "id": id,
        "name": name,
        "arn": build_arn(region, "db-parameter-group", &id),
        "region": region,
        "description": description,
        "parameters": input,
        "engineType": engine_type,
    });
    state.parameter_groups.insert(key(region, &id), group.clone());
    if !tags.is_empty() {
        state.tags.insert(arn_of(&group).to_string(), tags);
    }
    Ok(group)
}

fn get_db_parameter_group(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<Value> {
    let identifier = required_string(request, "identifier", 3, 64, alphanumeric)?;
    require_parameter_group(state, region, &identifier)
}

fn list_db_parameter_groups(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<Value> {
    let items = scan(&state.parameter_groups, region)
        .into_iter()
        .map(|group| parameter_group_summary(&group).into_value())
        .collect();
    page(items, request)
}

// ---------------------------------------------------------------------------
// Backups
// ---------------------------------------------------------------------------

const SNAPSHOT_FIELDS: &[&str] = &[
    "engineType",
    "deploymentType",
    "kmsKeyId",
    "dbParameterGroupIdentifier",
    "dbInstanceType",
    "logDeliveryConfiguration",
    "dbStorageType",
    "allocatedStorage",
    "vpcSubnetIds",
    "vpcSecurityGroupIds",
    "publiclyAccessible",
    "port",
    "networkType",
    "influxAuthParametersSecretArn",
    "maintenanceSchedule",
    "dbBackupConfigurations",
];
const CLUSTER_SNAPSHOT_FIELDS: &[&str] = &["failoverMode", "clusterConfiguration"];

fn create_db_backup(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<(Value, String)> {
    let name = required_string(request, "name", 3, 40, resource_name)?;
    let resource_id = required_string(request, "dbResourceId", 3, 64, alphanumeric)?;
    let retention_days = optional_int(request, "retentionDays", 1, 3650)?;
    let tags = request_tags(request, "tags", false)?;
    let existing = scan(&state.backups, region)
        .into_iter()
        .find(|backup| gs(backup, "name") == Some(name.as_str()));
    if existing.is_some() {
        return Err(conflict(format!("A backup named {name} already exists.")));
    }

    // A DB instance is tried first; anything else must be a DB cluster.
    let (resource_type, source) = match load(&state.instances, &key(region, &resource_id)) {
        Some(source) => (DB_INSTANCE, source),
        None => match require_cluster(state, region, &resource_id) {
            Ok(source) => (DB_CLUSTER, source),
            Err(_) => return Err(not_found(DB_INSTANCE, &resource_id)),
        },
    };
    let resource_status = gs(&source, "status").unwrap_or_default();
    if resource_status != AVAILABLE {
        return Err(conflict(format!(
            "Resource {resource_id} must be AVAILABLE to take a backup; it is {resource_status}."
        )));
    }

    let id = new_id();
    let mut backup = json!({
        "id": id,
        "name": name,
        "arn": build_arn(region, "db-backup", &id),
        "region": region,
        "createdAt": now_seconds(),
        "type": "ON_DEMAND",
        "dbResourceId": resource_id,
        "resourceType": resource_type,
        // No data plane: nothing is captured, so the backup is complete at once.
        "status": "COMPLETED",
    });
    copy_fields(&source, &mut backup, SNAPSHOT_FIELDS);
    if resource_type == DB_CLUSTER {
        copy_fields(&source, &mut backup, CLUSTER_SNAPSHOT_FIELDS);
    }
    // A backup names the parameter group under its own field.
    backup["dbParameterGroupId"] = backup["dbParameterGroupIdentifier"].clone();
    if let Some(retention_days) = retention_days {
        let expires = chrono::Utc::now().date_naive() + chrono::Days::new(retention_days as u64);
        backup["expiresAfter"] = json!(expires.to_string());
    }
    state.backups.insert(key(region, &id), backup.clone());
    if !tags.is_empty() {
        state.tags.insert(arn_of(&backup).to_string(), tags);
    }
    Ok((backup, "IN_PROGRESS".to_string()))
}

fn get_db_backup(state: &TimestreamInfluxDbState, request: &Value, region: &str) -> R<Value> {
    require_backup(state, region, &backup_identifier(request, "identifier")?)
}

fn list_db_backups(state: &TimestreamInfluxDbState, request: &Value, region: &str) -> R<Value> {
    let resource_id = optional_string(request, "dbResourceId", 3, 64, alphanumeric)?;
    let items = scan(&state.backups, region)
        .into_iter()
        .filter(|backup| {
            resource_id
                .as_deref()
                .is_none_or(|id| gs(backup, "dbResourceId") == Some(id))
        })
        .map(|backup| backup_summary(&backup).into_value())
        .collect();
    page(items, request)
}

fn delete_db_backup(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<(Value, String)> {
    let backup = require_backup(state, region, &backup_identifier(request, "identifier")?)?;
    state.backups.remove(&key(region, id_of(&backup)));
    state.tags.remove(arn_of(&backup));
    Ok((backup, "DELETING".to_string()))
}

// ---------------------------------------------------------------------------
// Restore
// ---------------------------------------------------------------------------

/// A setting of a restore comes from the request, else from the backup.
fn pick(request_value: Option<Value>, backup: &Value, field: &str) -> Option<Value> {
    request_value.or_else(|| g(backup, field).cloned())
}

fn pick_bool(request_value: Option<bool>, backup: &Value, field: &str) -> Option<bool> {
    request_value.or_else(|| gb(backup, field))
}

fn restore_from_db_backup(
    state: &TimestreamInfluxDbState,
    request: &Value,
    region: &str,
) -> R<Value> {
    let name = required_string(request, "name", 3, 40, resource_name)?;
    let backup = require_backup(state, region, &backup_identifier(request, "dbBackupId")?)?;
    if let Some(restore_to_time) = member(request, "restoreToTime") {
        if !restore_to_time.is_number() && !restore_to_time.is_string() {
            return Err(validation("restoreToTime must be a timestamp."));
        }
        return Err(validation(
            "restoreToTime requests a point-in-time restore, which is only available for continuous backups and is not supported.",
        ));
    }
    let restore_mode = optional_enum(request, "restoreMode", RESTORE_MODES)?
        .unwrap_or_else(|| "NEW_RESOURCE".to_string());
    let subnets = string_list(request, "vpcSubnetIds", false, 1, 6, Some(subnet_id))?;
    let security_groups =
        string_list(request, "vpcSecurityGroupIds", false, 1, 5, Some(security_group_id))?;
    let publicly_accessible = optional_boolean(request, "publiclyAccessible")?;
    let log_delivery = log_delivery_configuration(request)?;
    let maintenance = maintenance_schedule(request)?;
    let tags = request_tags(request, "tags", false)?;
    let restore_port = port(request)?;
    let network_type = optional_enum(request, "networkType", NETWORK_TYPES)?;
    let deployment_type = optional_enum(request, "deploymentType", RESOURCE_DEPLOYMENT_TYPES)?;
    let backup_configurations = db_backup_configurations(request)?;
    let kms_key_id = optional_string(request, "kmsKeyId", 1, 2048, kms_key_id)?;

    let backup_id = id_of(&backup).to_string();
    if gs(&backup, "status") != Some("COMPLETED") {
        return Err(conflict(format!("Backup {backup_id} is not COMPLETED.")));
    }
    let resource_type = gs(&backup, "resourceType").unwrap_or_default().to_string();
    let cluster_backup = resource_type == DB_CLUSTER;
    let effective_deployment = deployment_type
        .clone()
        .or_else(|| gs(&backup, "deploymentType").map(String::from));
    if deployment_type.is_some()
        && cluster_backup != (deployment_type.as_deref() == Some("MULTI_NODE_READ_REPLICAS"))
    {
        return Err(validation(format!(
            "deploymentType {} is not valid for a {resource_type} backup.",
            deployment_type.unwrap_or_default()
        )));
    }

    if restore_mode == "REPLACE_EXISTING" {
        for rejected in REPLACE_EXISTING_REJECTED_MEMBERS {
            if member(request, rejected).is_some() {
                return Err(validation(format!(
                    "{rejected} can't be supplied when restoreMode is REPLACE_EXISTING: restoring into an existing resource makes no configuration changes."
                )));
            }
        }
        return replace_existing(state, region, &backup, &name, cluster_backup);
    }

    // Each setting comes from the request, else from the backup.

    if cluster_backup {
        require_unique_cluster_name(state, region, &name)?;
        let id = new_id();
        let mut cluster = json!({
            "id": id,
            "name": name,
            "arn": build_arn(region, "db-cluster", &id),
            "region": region,
            "engineType": backup["engineType"],
            "deploymentType": effective_deployment,
            "dbInstanceType": backup["dbInstanceType"],
            "dbStorageType": backup["dbStorageType"],
            "allocatedStorage": backup["allocatedStorage"],
            "dbParameterGroupIdentifier": backup["dbParameterGroupId"],
            "failoverMode": backup["failoverMode"],
            "clusterConfiguration": backup["clusterConfiguration"],
            "influxAuthParametersSecretArn": backup["influxAuthParametersSecretArn"],
            // No data to restore: the cluster is available at once.
            "status": AVAILABLE,
            "endpoint": LOCAL_ENDPOINT,
            "readerEndpoint": LOCAL_ENDPOINT,
            "kmsKeyId": kms_key_id.or_else(|| gs(&backup, "kmsKeyId").map(String::from)),
        });
        set(&mut cluster, "port", pick(restore_port.map(Value::from), &backup, "port"));
        set_string(&mut cluster, "networkType", pick_text(network_type.map(Value::String), &backup, "networkType"));
        set(&mut cluster, "publiclyAccessible", pick_bool(publicly_accessible, &backup, "publiclyAccessible").map(Value::Bool));
        set(&mut cluster, "vpcSubnetIds", pick(subnets.map(|v| strings(&v)), &backup, "vpcSubnetIds"));
        set(&mut cluster, "vpcSecurityGroupIds", pick(security_groups.map(|v| strings(&v)), &backup, "vpcSecurityGroupIds"));
        set(&mut cluster, "logDeliveryConfiguration", pick(log_delivery, &backup, "logDeliveryConfiguration"));
        set(&mut cluster, "maintenanceSchedule", pick(maintenance.clone(), &backup, "maintenanceSchedule"));
        set(&mut cluster, "dbBackupConfigurations", pick(backup_configurations, &backup, "dbBackupConfigurations"));
        let members = build_members(&cluster, parameter_group(state, region, &backup).as_ref());
        state.clusters.insert(key(region, &id), cluster.clone());
        for member in &members {
            state.instances.insert(key(region, id_of(member)), member.clone());
        }
        if !tags.is_empty() {
            state.tags.insert(arn_of(&cluster).to_string(), tags);
        }
        return Ok(restore_node(
            &id,
            DB_CLUSTER,
            gs(&cluster, "engineType").unwrap_or_default(),
            gs(&cluster, "deploymentType"),
        ));
    }

    require_unique_instance_name(state, region, &name)?;
    let id = new_id();
    let mut instance = json!({
        "id": id,
        "name": name,
        "arn": build_arn(region, "db-instance", &id),
        "region": region,
        "engineType": backup["engineType"],
        "deploymentType": effective_deployment,
        "dbInstanceType": backup["dbInstanceType"],
        "dbStorageType": backup["dbStorageType"],
        "allocatedStorage": backup["allocatedStorage"],
        "dbParameterGroupIdentifier": backup["dbParameterGroupId"],
        "influxAuthParametersSecretArn": backup["influxAuthParametersSecretArn"],
        "availabilityZone": availability_zone(region, 1),
        // No data to restore: the instance is available at once.
        "status": AVAILABLE,
        "endpoint": LOCAL_ENDPOINT,
        "kmsKeyId": kms_key_id.or_else(|| gs(&backup, "kmsKeyId").map(String::from)),
    });
    set(&mut instance, "port", pick(restore_port.map(Value::from), &backup, "port"));
    set_string(&mut instance, "networkType", pick_text(network_type.map(Value::String), &backup, "networkType"));
    set(&mut instance, "publiclyAccessible", pick_bool(publicly_accessible, &backup, "publiclyAccessible").map(Value::Bool));
    set(&mut instance, "vpcSubnetIds", pick(subnets.map(|v| strings(&v)), &backup, "vpcSubnetIds"));
    set(&mut instance, "vpcSecurityGroupIds", pick(security_groups.map(|v| strings(&v)), &backup, "vpcSecurityGroupIds"));
    set(&mut instance, "logDeliveryConfiguration", pick(log_delivery, &backup, "logDeliveryConfiguration"));
    set(&mut instance, "maintenanceSchedule", pick(maintenance, &backup, "maintenanceSchedule"));
    set(&mut instance, "dbBackupConfigurations", pick(backup_configurations, &backup, "dbBackupConfigurations"));
    if effective_deployment.as_deref() == Some("WITH_MULTIAZ_STANDBY") {
        instance["secondaryAvailabilityZone"] = json!(availability_zone(region, 2));
    }
    state.instances.insert(key(region, &id), instance.clone());
    if !tags.is_empty() {
        state.tags.insert(arn_of(&instance).to_string(), tags);
    }
    Ok(restore_node(
        &id,
        DB_INSTANCE,
        gs(&instance, "engineType").unwrap_or_default(),
        gs(&instance, "deploymentType"),
    ))
}

/// A string setting of a restore: the request's, else the backup's.
fn pick_text(request_value: Option<Value>, backup: &Value, field: &str) -> Option<String> {
    request_value
        .and_then(|v| v.as_str().map(String::from))
        .or_else(|| gs(backup, field).map(String::from))
}

/// The parameter group a backup names, when it still exists.
fn parameter_group(state: &TimestreamInfluxDbState, region: &str, backup: &Value) -> Option<Value> {
    let group_id = gs(backup, "dbParameterGroupId")?;
    load(&state.parameter_groups, &key(region, group_id))
}

/// Restoring over the resource a backup was taken from: the configuration stays, only the
/// id of the existing resource is answered.
fn replace_existing(
    state: &TimestreamInfluxDbState,
    region: &str,
    backup: &Value,
    name: &str,
    cluster_backup: bool,
) -> R<Value> {
    let source_id = gs(backup, "dbResourceId").unwrap_or_default().to_string();
    let existing = if cluster_backup {
        require_cluster(state, region, &source_id)?
    } else {
        require_instance(state, region, &source_id)?
    };
    if gs(&existing, "name") != Some(name) {
        return Err(validation(
            "name must match the existing resource name when restoreMode is REPLACE_EXISTING.",
        ));
    }
    Ok(restore_node(
        id_of(&existing),
        if cluster_backup { DB_CLUSTER } else { DB_INSTANCE },
        gs(&existing, "engineType").unwrap_or_default(),
        gs(&existing, "deploymentType"),
    ))
}

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

fn tags_object(tags: &Tags) -> Value {
    let mut out = Map::new();
    for (key, value) in tags {
        out.insert(key.clone(), Value::String(value.clone()));
    }
    Value::Object(out)
}

fn list_tags_for_resource(state: &TimestreamInfluxDbState, request: &Value) -> R<Value> {
    let arn = require_arn(state, request)?;
    Ok(json!({ "tags": tags_object(&tags::get(&state.tags, &arn)) }))
}

fn tag_resource(state: &TimestreamInfluxDbState, request: &Value) -> R<Value> {
    let arn = require_arn(state, request)?;
    let added = request_tags(request, "tags", true)?;
    let existing = tags::get(&state.tags, &arn);
    let merged: BTreeMap<String, String> = existing.into_iter().chain(added).collect();
    if merged.len() > MAX_TAGS {
        return Err(quota_exceeded(format!(
            "A resource can have at most {MAX_TAGS} tags."
        )));
    }
    state.tags.insert(arn, Tags::from_iter(merged));
    Ok(json!({}))
}

fn untag_resource(state: &TimestreamInfluxDbState, request: &Value) -> R<Value> {
    let arn = require_arn(state, request)?;
    let keys = tag_keys(request)?;
    tags::remove(&state.tags, &arn, &keys);
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const REGION: &str = "us-east-1";
    const PASSWORD: &str = "SecretPass123";
    const SUBNETS: [&str; 2] = ["subnet-0aaaaaaaaaaa0aaaa", "subnet-0bbbbbbbbbbb0bbbb"];
    const GROUPS: [&str; 1] = ["sg-0ccccccccccc0cccc"];

    fn fresh() -> TimestreamInfluxDbState {
        TimestreamInfluxDbState::new(&None)
    }

    fn call(state: &TimestreamInfluxDbState, action: &str, request: Value) -> R<Value> {
        dispatch(state, action, &request, REGION)
    }

    fn ok(state: &TimestreamInfluxDbState, action: &str, request: Value) -> Value {
        call(state, action, request).expect(action)
    }

    fn error_code(error: &LawsError) -> (&str, u16) {
        match error {
            LawsError::Service { code, status, .. } => (code, *status),
            _ => ("", 0),
        }
    }

    fn error_message(error: LawsError) -> String {
        match error {
            LawsError::Service { message, .. } => message,
            other => other.to_string(),
        }
    }

    fn instance_request(name: &str) -> Value {
        json!({
            "name": name,
            "password": PASSWORD,
            "username": "operator",
            "organization": "smoke-org",
            "bucket": "metrics",
            "dbInstanceType": "db.influx.large",
            "vpcSubnetIds": SUBNETS,
            "vpcSecurityGroupIds": GROUPS,
            "allocatedStorage": 400,
            "dbStorageType": "InfluxIOIncludedT2",
            "deploymentType": "WITH_MULTIAZ_STANDBY",
            "port": 8186,
            "publiclyAccessible": true,
            "tags": { "team": "metrics" }
        })
    }

    fn create_instance(state: &TimestreamInfluxDbState, name: &str) -> Value {
        ok(state, "CreateDbInstance", instance_request(name))
    }

    fn id_of_response(response: &Value) -> String {
        response["id"].as_str().expect("id").to_string()
    }

    fn cluster_request(name: &str) -> Value {
        json!({
            "name": name,
            "dbInstanceType": "db.influx.medium",
            "vpcSubnetIds": SUBNETS,
            "vpcSecurityGroupIds": GROUPS,
            "allocatedStorage": 20
        })
    }

    fn create_cluster(state: &TimestreamInfluxDbState, name: &str) -> String {
        ok(state, "CreateDbCluster", cluster_request(name))["dbClusterId"]
            .as_str()
            .expect("dbClusterId")
            .to_string()
    }

    fn member_ids(state: &TimestreamInfluxDbState, cluster_id: &str) -> Vec<String> {
        ok(
            state,
            "ListDbInstancesForCluster",
            json!({ "dbClusterId": cluster_id }),
        )["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|m| m["id"].as_str().expect("member id").to_string())
        .collect()
    }

    fn list_ids(state: &TimestreamInfluxDbState, action: &str) -> Vec<String> {
        ok(state, action, json!({}))["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|item| item["id"].as_str().expect("id").to_string())
            .collect()
    }

    #[test]
    fn create_answers_creating_and_a_later_read_shows_available() {
        let state = fresh();
        let created = create_instance(&state, "ac-one");
        assert_eq!(created["status"], "CREATING");
        // The secret ARN is not part of a CREATING answer.
        assert!(created.get("influxAuthParametersSecretArn").is_none());
        assert_eq!(created["endpoint"], "localhost");
        assert_eq!(created["port"], 8186);
        assert_eq!(created["availabilityZone"], "us-east-1a");
        assert_eq!(created["secondaryAvailabilityZone"], "us-east-1b");
        assert!(created["arn"].as_str().unwrap().starts_with("arn:aws:timestream-influxdb:us-east-1:000000000000:db-instance/"));

        let read = ok(
            &state,
            "GetDbInstance",
            json!({ "identifier": id_of_response(&created) }),
        );
        assert_eq!(read["status"], "AVAILABLE");
        assert_eq!(read["id"], created["id"]);
        assert!(read["influxAuthParametersSecretArn"]
            .as_str()
            .unwrap()
            .starts_with("arn:aws:secretsmanager:us-east-1:000000000000:secret:READONLY-InfluxDB-auth-parameters-"));
        assert!(read.get("password").is_none());
    }

    #[test]
    fn second_create_of_the_same_name_is_a_conflict() {
        let state = fresh();
        // Upstream takes names of 3 to 40 characters, so `i1` itself never becomes an instance.
        let error = call(&state, "CreateDbInstance", instance_request("i1")).unwrap_err();
        assert_eq!(error_code(&error), ("ValidationException", 400));
        assert_eq!(error_message(error), "name must have length between 3 and 40.");
        create_instance(&state, "i1-instance");
        let error = call(&state, "CreateDbInstance", instance_request("i1-instance")).unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 400));
        assert_eq!(
            error_message(error),
            "A DB instance named i1-instance already exists."
        );
        assert_eq!(list_ids(&state, "ListDbInstances").len(), 1);
    }

    #[test]
    fn deleting_a_cluster_member_is_refused_and_the_member_remains() {
        let state = fresh();
        let cluster_id = create_cluster(&state, "c-one");
        let members = member_ids(&state, &cluster_id);
        assert_eq!(members.len(), 2);
        let error = call(
            &state,
            "DeleteDbInstance",
            json!({ "identifier": members[0] }),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 400));
        assert_eq!(
            error_message(error),
            format!(
                "DB instance {} belongs to DB cluster {cluster_id}; nodes can't be removed individually, delete the DB cluster instead.",
                members[0]
            )
        );
        assert_eq!(
            ok(&state, "GetDbInstance", json!({ "identifier": members[0] }))["status"],
            "AVAILABLE"
        );
        assert_eq!(member_ids(&state, &cluster_id), members);
    }

    #[test]
    fn restore_gives_a_new_instance_with_the_source_settings() {
        let state = fresh();
        let source = create_instance(&state, "ac-four");
        let source_id = id_of_response(&source);
        let backup = ok(
            &state,
            "CreateDbBackup",
            json!({ "name": "ac-four-b1", "dbResourceId": source_id, "retentionDays": 7 }),
        );
        assert_eq!(backup["status"], "IN_PROGRESS");
        let backup_id = id_of_response(&backup);
        let read = ok(&state, "GetDbBackup", json!({ "identifier": backup_id }));
        assert_eq!(read["status"], "COMPLETED");
        assert_eq!(read["type"], "ON_DEMAND");
        assert_eq!(read["dbResourceId"], source_id);
        assert!(read["expiresAfter"].as_str().is_some_and(|d| d.len() == 10));

        let restored = ok(
            &state,
            "RestoreFromDbBackup",
            json!({ "name": "ac-four-restored", "dbBackupId": backup_id }),
        );
        assert_eq!(restored["restoreStatus"], "RESTORING");
        assert_eq!(restored["resourceType"], "DB_INSTANCE");
        let restored_id = restored["restoredDbResourceId"].as_str().expect("restored id").to_string();
        assert_ne!(restored_id, source_id);

        let read = ok(&state, "GetDbInstance", json!({ "identifier": restored_id }));
        assert_eq!(read["name"], "ac-four-restored");
        assert_eq!(read["status"], "AVAILABLE");
        for field in [
            "dbInstanceType",
            "dbStorageType",
            "allocatedStorage",
            "deploymentType",
            "port",
            "networkType",
            "publiclyAccessible",
            "vpcSubnetIds",
            "vpcSecurityGroupIds",
        ] {
            assert_eq!(read[field], ok(&state, "GetDbInstance", json!({ "identifier": source_id }))[field], "{field}");
        }
        // The tags of a restore are the request's own; none were given.
        assert!(read.get("tags").is_none());
    }

    #[test]
    fn password_never_appears_in_a_response() {
        let state = fresh();
        let instance = create_instance(&state, "ac-five");
        let instance_id = id_of_response(&instance);
        let cluster_id = ok(
            &state,
            "CreateDbCluster",
            json!({ "name": "c-five", "password": PASSWORD, "dbInstanceType": "db.influx.medium",
                    "vpcSubnetIds": SUBNETS, "vpcSecurityGroupIds": GROUPS }),
        )["dbClusterId"]
        .as_str()
        .expect("dbClusterId")
        .to_string();
        let backup = ok(
            &state,
            "CreateDbBackup",
            json!({ "name": "ac-five-b1", "dbResourceId": instance_id }),
        );
        let responses = [
            ok(&state, "GetDbInstance", json!({ "identifier": instance_id })),
            ok(&state, "ListDbInstances", json!({})),
            ok(&state, "ListDbInstancesForCluster", json!({ "dbClusterId": cluster_id })),
            ok(&state, "GetDbCluster", json!({ "dbClusterId": cluster_id })),
            ok(&state, "GetDbBackup", json!({ "identifier": id_of_response(&backup) })),
            ok(&state, "ListDbBackups", json!({})),
            backup.clone(),
            instance.clone(),
        ];
        for response in &responses {
            assert!(!response.to_string().contains(PASSWORD), "{response}");
        }
        // The stored records hold it nowhere either.
        for record in scan(&state.instances, REGION)
            .into_iter()
            .chain(scan(&state.clusters, REGION))
            .chain(scan(&state.backups, REGION))
        {
            assert!(!record.to_string().contains(PASSWORD), "{record}");
        }
    }

    #[test]
    fn cluster_members_follow_their_cluster() {
        let state = fresh();
        let cluster_id = create_cluster(&state, "mn-one");
        let members = member_ids(&state, &cluster_id);
        assert_eq!(members.len(), 2);
        let member = &members[0];

        // An update on a node alone is refused.
        let error = call(
            &state,
            "UpdateDbInstance",
            json!({ "identifier": member, "dbInstanceType": "db.influx.2xlarge" }),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 400));
        assert_eq!(
            error_message(error),
            format!(
                "DB instance {member} belongs to DB cluster {cluster_id}; update the DB cluster instead."
            )
        );
        // A reboot of a node is accepted (it reboots with its cluster) and changes nothing stored.
        let rebooted = ok(&state, "RebootDbInstance", json!({ "identifier": member }));
        assert_eq!(rebooted["status"], "REBOOTING");
        // A delete on a node alone is refused.
        let error = call(&state, "DeleteDbInstance", json!({ "identifier": member })).unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 400));
        assert!(error_message(error).starts_with(&format!("DB instance {member} belongs to DB cluster {cluster_id}")));
        assert_eq!(member_ids(&state, &cluster_id), members);
        for id in &members {
            assert_eq!(ok(&state, "GetDbInstance", json!({ "identifier": id }))["status"], "AVAILABLE");
        }
        // An update on the cluster reaches every node.
        let updated = ok(
            &state,
            "UpdateDbCluster",
            json!({ "dbClusterId": cluster_id, "dbInstanceType": "db.influx.2xlarge" }),
        );
        assert_eq!(updated, json!({ "dbClusterStatus": "UPDATING_INSTANCE_TYPE" }));
        for id in &members {
            assert_eq!(
                ok(&state, "GetDbInstance", json!({ "identifier": id }))["dbInstanceType"],
                "db.influx.2xlarge"
            );
        }
        // A delete on the cluster removes the nodes with it.
        let deleted = ok(&state, "DeleteDbCluster", json!({ "dbClusterId": cluster_id }));
        assert_eq!(deleted, json!({ "dbClusterStatus": "DELETING" }));
        assert_eq!(member_ids_after_delete(&state, &members), vec![false, false]);
        assert!(list_ids(&state, "ListDbClusters").is_empty());
    }

    fn member_ids_after_delete(state: &TimestreamInfluxDbState, members: &[String]) -> Vec<bool> {
        members
            .iter()
            .map(|id| call(state, "GetDbInstance", json!({ "identifier": id })).is_ok())
            .collect()
    }

    #[test]
    fn tags_round_trip_and_the_limit() {
        let state = fresh();
        let instance = create_instance(&state, "tag-one");
        let arn = instance["arn"].as_str().expect("arn").to_string();
        assert_eq!(
            ok(&state, "ListTagsForResource", json!({ "resourceArn": arn })),
            json!({ "tags": { "team": "metrics" } })
        );
        // 200 is the most a resource can carry; one is already there.
        let many: Value = (0..200)
            .map(|n| (format!("k{n:03}"), "v"))
            .map(|(k, v)| (k, Value::String(v.to_string())))
            .collect();
        let error = call(
            &state,
            "TagResource",
            json!({ "resourceArn": arn, "tags": many }),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ServiceQuotaExceededException", 400));
        assert_eq!(error_message(error), "A resource can have at most 200 tags.");

        assert_eq!(
            ok(&state, "TagResource", json!({ "resourceArn": arn, "tags": { "owner": "metrics-team" } })),
            json!({})
        );
        let tags = ok(&state, "ListTagsForResource", json!({ "resourceArn": arn }));
        assert_eq!(tags["tags"]["owner"], "metrics-team");
        assert_eq!(tags["tags"]["team"], "metrics");
        assert_eq!(
            ok(&state, "UntagResource", json!({ "resourceArn": arn, "tagKeys": ["owner", "absent"] })),
            json!({})
        );
        assert_eq!(
            ok(&state, "ListTagsForResource", json!({ "resourceArn": arn })),
            json!({ "tags": { "team": "metrics" } })
        );
        // A delete takes the tags with it.
        ok(&state, "DeleteDbInstance", json!({ "identifier": id_of_response(&instance) }));
        let error = call(&state, "ListTagsForResource", json!({ "resourceArn": arn })).unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 400));
        assert_eq!(
            error_message(error),
            format!("The requested resource {} was not found or does not exist.", id_of_response(&instance))
        );
    }

    #[test]
    fn parameter_groups_create_get_list_and_engine_rules() {
        let state = fresh();
        let group = ok(
            &state,
            "CreateDbParameterGroup",
            json!({ "name": "pg-one", "description": "v2 defaults",
                    "parameters": { "InfluxDBv2": { "logLevel": "info", "queryConcurrency": 16 } } }),
        );
        // The engine is not part of the answer; it shows in which resources take the group.
        assert!(group.get("engineType").is_none());
        assert_eq!(group["parameters"]["InfluxDBv2"]["queryConcurrency"], 16);
        let read = ok(&state, "GetDbParameterGroup", json!({ "identifier": group["id"] }));
        assert_eq!(read["description"], "v2 defaults");
        let listed = ok(&state, "ListDbParameterGroups", json!({}));
        assert_eq!(listed["items"].as_array().unwrap().len(), 1);
        assert!(listed["items"][0].get("parameters").is_none());

        let error = call(&state, "CreateDbParameterGroup", json!({ "name": "pg-one" })).unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 400));
        assert_eq!(error_message(error), "A DB parameter group named pg-one already exists.");

        // An instance takes a v2 group, and refuses a v3 one.
        let v3 = ok(
            &state,
            "CreateDbParameterGroup",
            json!({ "name": "pg-v3", "parameters": { "InfluxDBv3Core": {} } }),
        );
        let error = call(
            &state,
            "CreateDbInstance",
            instance_request("pg-inst").tap(|r| r["dbParameterGroupIdentifier"] = v3["id"].clone()),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ValidationException", 400));
        assert_eq!(
            error_message(error),
            "DB instances support only InfluxDB v2 parameter groups; use CreateDbCluster for InfluxDB 3."
        );
        let mut request = instance_request("pg-inst");
        request["dbParameterGroupIdentifier"] = group["id"].clone();
        let instance = ok(&state, "CreateDbInstance", request);
        assert_eq!(instance["dbParameterGroupIdentifier"], group["id"]);

        // A cluster on v3 core has one node with four modes.
        let cluster = ok(
            &state,
            "CreateDbCluster",
            cluster_request("c-v3").tap(|r| r["dbParameterGroupIdentifier"] = v3["id"].clone()),
        );
        let members = ok(
            &state,
            "ListDbInstancesForCluster",
            json!({ "dbClusterId": cluster["dbClusterId"] }),
        )["items"]
        .as_array()
        .cloned()
        .unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0]["instanceModes"], json!(["INGEST", "QUERY", "COMPACT", "PROCESS"]));
        assert_eq!(members[0]["instanceMode"], "INGEST");
        assert_eq!(members[0]["port"], 8181);
    }

    trait Tap {
        fn tap(self, change: impl FnOnce(&mut Value)) -> Self;
    }

    impl Tap for Value {
        fn tap(self, change: impl FnOnce(&mut Value)) -> Self {
            let mut value = self;
            change(&mut value);
            value
        }
    }

    #[test]
    fn update_and_reboot_report_the_working_status_and_store_available() {
        let state = fresh();
        let instance = create_instance(&state, "up-one");
        let id = id_of_response(&instance);
        let same = ok(&state, "UpdateDbInstance", json!({ "identifier": id, "port": 8187 }));
        assert_eq!(same["status"], "UPDATING");
        let resized = ok(
            &state,
            "UpdateDbInstance",
            json!({ "identifier": id, "dbInstanceType": "db.influx.2xlarge" }),
        );
        assert_eq!(resized["status"], "UPDATING_INSTANCE_TYPE");
        let redeployed = ok(
            &state,
            "UpdateDbInstance",
            json!({ "identifier": id, "deploymentType": "SINGLE_AZ" }),
        );
        assert_eq!(redeployed["status"], "UPDATING_DEPLOYMENT_TYPE");
        assert!(redeployed.get("secondaryAvailabilityZone").is_none());
        let read = ok(&state, "GetDbInstance", json!({ "identifier": id }));
        assert_eq!(read["status"], "AVAILABLE");
        assert_eq!(read["port"], 8187);
        assert_eq!(read["dbInstanceType"], "db.influx.2xlarge");
        assert_eq!(
            ok(&state, "RebootDbInstance", json!({ "identifier": id }))["status"],
            "REBOOTING"
        );
        assert_eq!(ok(&state, "GetDbInstance", json!({ "identifier": id }))["status"], "AVAILABLE");
        let deleted = ok(&state, "DeleteDbInstance", json!({ "identifier": id }));
        assert_eq!(deleted["status"], "DELETING");
        let error = call(&state, "GetDbInstance", json!({ "identifier": id })).unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 400));
        assert_eq!(
            error_message(error),
            format!("The requested resource {id} was not found or does not exist.")
        );
    }

    #[test]
    fn validation_messages_follow_the_upstream_text() {
        let state = fresh();
        let cases: [(&str, Value, &str, &str); 9] = [
            ("CreateDbInstance", json!({}), "ValidationException", "name is required."),
            ("CreateDbInstance", json!({ "name": "1bad" }), "ValidationException", "name does not match the required pattern."),
            ("CreateDbInstance", json!({ "name": "ok-name", "password": "short" }), "ValidationException", "password must have length between 8 and 64."),
            ("CreateDbInstance", json!({ "name": "ok-name", "password": PASSWORD, "dbInstanceType": "db.tiny" }),
                "ValidationException", "dbInstanceType must be one of [db.influx.medium, db.influx.large, db.influx.xlarge, db.influx.2xlarge, db.influx.4xlarge, db.influx.8xlarge, db.influx.12xlarge, db.influx.16xlarge, db.influx.24xlarge]."),
            ("CreateDbInstance", json!({ "name": "ok-name", "password": PASSWORD, "dbInstanceType": "db.influx.medium", "vpcSubnetIds": SUBNETS, "vpcSecurityGroupIds": GROUPS, "allocatedStorage": 20, "port": 8090 }),
                "ValidationException", "port can't be 2375-2376, 7788-7799, 8090, or 51678-51680."),
            ("CreateDbInstance", json!({ "name": "ok-name", "password": PASSWORD, "dbInstanceType": "db.influx.medium", "vpcSubnetIds": SUBNETS, "vpcSecurityGroupIds": GROUPS, "port": 8086, "dbStorageType": "InfluxIOIncludedT2", "allocatedStorage": 20 }),
                "ValidationException", "InfluxIOIncludedT2 requires at least 400 GiB of allocatedStorage."),
            ("CreateDbInstance", json!({ "name": "ok-name", "password": PASSWORD, "dbInstanceType": "db.influx.medium", "port": 8086, "allocatedStorage": 20, "dbParameterGroupIdentifier": "missing0000", "vpcSubnetIds": SUBNETS, "vpcSecurityGroupIds": GROUPS }),
                "ResourceNotFoundException", "The requested resource missing0000 was not found or does not exist."),
            ("TagResource", json!({ "resourceArn": "arn:aws:s3:::x" }), "ValidationException", "resourceArn is not a valid Timestream for InfluxDB ARN."),
            ("RestoreFromDbBackup", json!({ "name": "any-name" }), "ValidationException", "dbBackupId is required."),
        ];
        for (action, request, code, message) in cases {
            let error = call(&state, action, request).unwrap_err();
            assert_eq!(error_code(&error), (code, 400), "{action}");
            assert_eq!(error_message(error), message, "{action}");
        }
        let error = call(&state, "ListDbInstances", json!({ "maxResults": 0 })).unwrap_err();
        assert_eq!(error_message(error), "maxResults must be an integer between 1 and 100.");
        let error = call(&state, "Nope", json!({})).unwrap_err();
        assert_eq!(error_code(&error), ("UnknownOperationException", 404));
        assert_eq!(error_message(error), "Unknown operation: AmazonTimestreamInfluxDB.Nope");
    }

    #[test]
    fn lists_page_and_filter() {
        let state = fresh();
        for name in ["l-one", "l-two", "l-three"] {
            create_instance(&state, name);
        }
        let all = ok(&state, "ListDbInstances", json!({ "maxResults": 2 }));
        assert_eq!(all["items"].as_array().unwrap().len(), 2);
        let token = all["nextToken"].as_str().expect("nextToken").to_string();
        let rest = ok(&state, "ListDbInstances", json!({ "maxResults": 2, "nextToken": token }));
        assert_eq!(rest["items"].as_array().unwrap().len(), 1);
        assert!(rest.get("nextToken").is_none());
        let error = call(&state, "ListDbInstances", json!({ "nextToken": "not-a-token" })).unwrap_err();
        assert_eq!(error_code(&error), ("ValidationException", 400));
        assert_eq!(error_message(error), "Invalid nextToken.");
        // A list answers with summaries only.
        assert!(all["items"][0].get("availabilityZone").is_none());

        // Backups list on their own, and narrow to the resource they were taken from.
        let first = all["items"][0]["id"].as_str().expect("id").to_string();
        let second_id = rest["items"][0]["id"].as_str().expect("id").to_string();
        ok(&state, "CreateDbBackup", json!({ "name": "l-b1", "dbResourceId": first }));
        ok(&state, "CreateDbBackup", json!({ "name": "l-b2", "dbResourceId": second_id }));
        let every = ok(&state, "ListDbBackups", json!({}));
        assert_eq!(every["items"].as_array().unwrap().len(), 2);
        let mine = ok(&state, "ListDbBackups", json!({ "dbResourceId": first }));
        assert_eq!(mine["items"].as_array().unwrap().len(), 1);
        assert_eq!(mine["items"][0]["name"], "l-b1");
    }
}
