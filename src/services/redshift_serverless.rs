//! Redshift Serverless control plane, core (01-32): namespaces, workgroups, snapshots,
//! restore, table restore statuses, credentials and tags.
//!
//! Metadata only: no container runtime and no snapshot data dumps are started or written.
//! Everything is addressable under `RedshiftServerless.<Action>`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};

const DEFAULT_DB_NAME: &str = "dev";
const AWS_OWNED_KMS_KEY: &str = "AWS_OWNED_KMS_KEY";
const DEFAULT_BASE_CAPACITY: i64 = 128;
const DEFAULT_PORT: i64 = 5439;
const DEFAULT_TRACK_NAME: &str = "current";
const DEFAULT_IP_ADDRESS_TYPE: &str = "ipv4";
const DEFAULT_ADMIN_USERNAME: &str = "admin";
const DEFAULT_CREDENTIAL_DURATION: i64 = 900;
const MIN_CREDENTIAL_DURATION: i64 = 900;
const MAX_CREDENTIAL_DURATION: i64 = 3600;
const MAX_RETENTION_DAYS: i64 = 3653;
const PAGE_SIZE: i64 = 100;
const TABLE_RESTORE_TOKEN_NAMESPACE: &str = "redshift-serverless-table-restore";
const LOG_EXPORTS: &[&str] = &["useractivitylog", "userlog", "connectionlog"];
const TRACK_NAMES: &[&str] = &["current", "trailing"];
const IP_ADDRESS_TYPES: &[&str] = &["ipv4", "dualstack"];
const PERFORMANCE_TARGET_STATUSES: &[&str] = &["ENABLED", "DISABLED"];
const PASSWORD_ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

const RESERVED_WORDS: &[&str] = &[
    "aes128", "aes256", "all", "allowoverwrite", "analyse", "analyze", "and", "any", "array",
    "as", "asc", "authorization", "az64", "backup", "between", "binary", "blanksasnull",
    "both", "bytedict", "bzip2", "case", "cast", "check", "collate", "column", "constraint",
    "create", "credentials", "cross", "current_date", "current_time", "current_timestamp",
    "current_user", "current_user_id", "default", "deferrable", "deflate", "defrag", "delta",
    "delta32k", "desc", "disable", "distinct", "do", "else", "emptyasnull", "enable", "encode",
    "encrypt", "encryption", "end", "except", "explicit", "false", "for", "foreign", "freeze",
    "from", "full", "globaldict256", "globaldict64k", "grant", "group", "gzip", "having",
    "identity", "ignore", "ilike", "in", "initially", "inner", "intersect", "interval", "into",
    "is", "isnull", "join", "leading", "left", "like", "limit", "localtime", "localtimestamp",
    "lun", "luns", "lzo", "lzop", "minus", "mostly16", "mostly32", "mostly8", "natural", "new",
    "not", "notnull", "null", "nulls", "off", "offline", "offset", "oid", "old", "on", "only",
    "open", "or", "order", "outer", "overlaps", "parallel", "partition", "percent",
    "permissions", "pivot", "placing", "primary", "raw", "readratio", "recover", "references",
    "rejectlog", "resort", "respect", "restore", "right", "select", "session_user", "similar",
    "snapshot", "some", "sysdate", "system", "table", "tag", "tdes", "text255", "text32k",
    "then", "timestamp", "to", "top", "trailing", "true", "truncatecolumns", "union", "unique",
    "unnest", "unpivot", "user", "using", "verbose", "wallet", "when", "where", "with",
    "without",
];

pub struct RedshiftServerlessState {
    pub(crate) namespaces: PersistedDashMap<Value>,
    pub(crate) workgroups: PersistedDashMap<Value>,
    pub(crate) snapshots: PersistedDashMap<Value>,
    pub(crate) table_restores: PersistedDashMap<Value>,
    pub(crate) extras: Arc<super::redshift_serverless_extras::RedshiftServerlessExtrasState>,
    pub(crate) turn: Mutex<()>,
}

impl RedshiftServerlessState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            namespaces: PersistedDashMap::new("redshift_serverless_namespaces", db),
            workgroups: PersistedDashMap::new("redshift_serverless_workgroups", db),
            snapshots: PersistedDashMap::new("redshift_serverless_snapshots", db),
            table_restores: PersistedDashMap::new("redshift_serverless_table_restores", db),
            extras: Arc::new(super::redshift_serverless_extras::RedshiftServerlessExtrasState::new(db)),
            turn: Mutex::new(()),
        }
    }
}

// ---------------------------------------------------------------------------
// Errors, parsing and helpers
// ---------------------------------------------------------------------------

pub(crate) fn service_error(code: &'static str, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status: 400,
        message: message.into(),
    }
}

pub(crate) fn validation(message: impl Into<String>) -> LawsError {
    service_error("ValidationException", message)
}

pub(crate) fn not_found(message: impl Into<String>) -> LawsError {
    service_error("ResourceNotFoundException", message)
}

pub(crate) fn conflict(message: impl Into<String>) -> LawsError {
    service_error("ConflictException", message)
}

pub(crate) fn invalid_pagination(message: impl Into<String>) -> LawsError {
    service_error("InvalidPaginationException", message)
}

pub(crate) fn region_key(region: &str, name: &str) -> String {
    format!("{region}::{name}")
}

pub(crate) fn iso_millis(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn epoch_seconds(value: DateTime<Utc>) -> f64 {
    value.timestamp_millis() as f64 / 1000.0
}

fn random_password() -> String {
    loop {
        let candidate: String = (0..32)
            .map(|_| {
                let index = (Uuid::new_v4().as_bytes()[0] as usize) % PASSWORD_ALPHABET.len();
                PASSWORD_ALPHABET.as_bytes()[index] as char
            })
            .collect();
        let has_upper = candidate.chars().any(|c| c.is_ascii_uppercase());
        let has_lower = candidate.chars().any(|c| c.is_ascii_lowercase());
        let has_digit = candidate.chars().any(|c| c.is_ascii_digit());
        if has_upper && has_lower && has_digit {
            return candidate;
        }
    }
}

pub(crate) fn text(request: &Value, field: &str) -> Result<Option<String>, LawsError> {
    match request.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(validation(format!("{field} must be a string."))),
    }
}

pub(crate) fn integer(request: &Value, field: &str) -> Result<Option<i64>, LawsError> {
    match request.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => {
            let value = if let Some(value) = number.as_i64() {
                value
            } else if let Some(value) = number.as_u64() {
                if value > i64::MAX as u64 {
                    return Err(validation(format!("{field} must be an integer.")));
                }
                value as i64
            } else {
                return Err(validation(format!("{field} must be an integer.")));
            };
            if value < i32::MIN as i64 || value > i32::MAX as i64 {
                return Err(validation(format!("{field} must be an integer.")));
            }
            Ok(Some(value))
        }
        Some(_) => Err(validation(format!("{field} must be an integer."))),
    }
}

pub(crate) fn boolean(request: &Value, field: &str) -> Result<Option<bool>, LawsError> {
    match request.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => Err(validation(format!("{field} must be a boolean."))),
    }
}

pub(crate) fn string_list(request: &Value, field: &str) -> Result<Option<Vec<String>>, LawsError> {
    match request.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                match item {
                    Value::String(value) => out.push(value.clone()),
                    _ => return Err(validation(format!("{field} must contain only strings."))),
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(validation(format!("{field} must be an array of strings."))),
    }
}

pub(crate) fn tag_map(request: &Value, field: &str) -> Result<Option<Map<String, Value>>, LawsError> {
    match request.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut tags = Map::new();
            for item in items {
                let Some(object) = item.as_object() else {
                    return Err(validation(format!(
                        "{field} must contain only tag objects."
                    )));
                };
                if let Some(key) = object.get("key").and_then(Value::as_str) {
                    let value = object
                        .get("value")
                        .and_then(Value::as_str)
                        .map(|value| json!(value))
                        .unwrap_or(Value::Null);
                    tags.insert(key.to_owned(), value);
                }
            }
            Ok(Some(tags))
        }
        Some(_) => Err(validation(format!("{field} must be an array of tags."))),
    }
}

fn record_tags(record: &Value) -> Map<String, Value> {
    record
        .get("tags")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

fn set_tags(record: &mut Value, tags: Map<String, Value>) {
    if let Some(map) = record.as_object_mut() {
        map.insert("tags".into(), Value::Object(tags));
    }
}

// ---------------------------------------------------------------------------
// Request shape checks
// ---------------------------------------------------------------------------

struct StringRule {
    field: &'static str,
    path: &'static str,
    min: Option<usize>,
    max: Option<usize>,
    pattern: Option<&'static str>,
    allowed: Option<&'static [&'static str]>,
}

fn pattern_matches(pattern: &str, value: &str) -> bool {
    match pattern {
        "[a-z0-9-]+" => {
            !value.is_empty()
                && value
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        }
        "(ipv4|dualstack)" => value == "ipv4" || value == "dualstack",
        "[a-zA-Z0-9_]+" => {
            !value.is_empty()
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        ".*(\\d{12}).*" => value
            .as_bytes()
            .windows(12)
            .any(|window| window.iter().all(|b| b.is_ascii_digit())),
        _ => true,
    }
}

fn check_string(rule: &StringRule, value: &Value) -> Result<(), LawsError> {
    let Some(text) = value.as_str() else {
        return Ok(());
    };
    let length = text.chars().count();
    if let Some(min) = rule.min {
        if length < min {
            return Err(validation(format!(
                "{} must have length at least {min}.",
                rule.path
            )));
        }
    }
    if let Some(max) = rule.max {
        if length > max {
            return Err(validation(format!(
                "{} must have length at most {max}.",
                rule.path
            )));
        }
    }
    if let Some(allowed) = rule.allowed {
        if !allowed.contains(&text) {
            return Err(validation(format!(
                "{} must be one of [{}].",
                rule.path,
                allowed.join(", ")
            )));
        }
    }
    if let Some(pattern) = rule.pattern {
        if !pattern_matches(pattern, text) {
            return Err(validation(format!(
                "{} must match the pattern {pattern}.",
                rule.path
            )));
        }
    }
    Ok(())
}

fn check_string_rule(request: &Value, rule: StringRule) -> Result<(), LawsError> {
    if let Some(value) = request.get(rule.field).filter(|value| !value.is_null()) {
        check_string(&rule, value)?;
    }
    Ok(())
}

fn check_list_rule(
    request: &Value,
    field: &str,
    path: &str,
    min: Option<usize>,
    max: Option<usize>,
) -> Result<(), LawsError> {
    let Some(value) = request.get(field).filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let Some(items) = value.as_array() else {
        return Ok(());
    };
    if let Some(min) = min {
        if items.len() < min {
            return Err(validation(format!(
                "{path} must have size at least {min}."
            )));
        }
    }
    if let Some(max) = max {
        if items.len() > max {
            return Err(validation(format!(
                "{path} must have size at most {max}."
            )));
        }
    }
    Ok(())
}

fn check_tags_shape(request: &Value) -> Result<(), LawsError> {
    let Some(value) = request.get("tags").filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let Some(items) = value.as_array() else {
        return Ok(());
    };
    if items.len() > 200 {
        return Err(validation("tags must have size at most 200."));
    }
    for (index, item) in items.iter().enumerate() {
        let Some(object) = item.as_object() else {
            continue;
        };
        for (field, max) in [("key", 128usize), ("value", 256usize)] {
            match object.get(field) {
                None | Some(Value::Null) => {
                    return Err(validation(format!(
                        "tags[{index}].{field} is required."
                    )))
                }
                Some(Value::String(text)) => {
                    let length = text.chars().count();
                    if field == "key" && length < 1 {
                        return Err(validation(format!(
                            "tags[{index}].key must have length at least 1."
                        )));
                    }
                    if length > max {
                        return Err(validation(format!(
                            "tags[{index}].{field} must have length at most {max}."
                        )));
                    }
                }
                Some(_) => {}
            }
        }
    }
    Ok(())
}

fn check_performance_target_shape(request: &Value) -> Result<(), LawsError> {
    let Some(value) = request
        .get("pricePerformanceTarget")
        .filter(|value| !value.is_null())
    else {
        return Ok(());
    };
    let Some(object) = value.as_object() else {
        return Ok(());
    };
    for rule in [
        StringRule {
            field: "status",
            path: "pricePerformanceTarget.status",
            min: None,
            max: None,
            pattern: None,
            allowed: Some(PERFORMANCE_TARGET_STATUSES),
        },
    ] {
        if let Some(member) = object.get(rule.field).filter(|value| !value.is_null()) {
            check_string(&rule, member)?;
        }
    }
    if let Some(Value::Number(number)) = object.get("level").filter(|value| !value.is_null()) {
        if let Some(level) = number.as_i64() {
            if level < 1 {
                return Err(validation(
                    "pricePerformanceTarget.level must have value at least 1.",
                ));
            }
            if level > 100 {
                return Err(validation(
                    "pricePerformanceTarget.level must have value at most 100.",
                ));
            }
        }
    }
    Ok(())
}

fn check_workgroup_fields(request: &Value, create: bool) -> Result<(), LawsError> {
    check_string_rule(
        request,
        StringRule {
            field: "workgroupName",
            path: "workgroupName",
            min: Some(3),
            max: Some(64),
            pattern: Some("[a-z0-9-]+"),
            allowed: None,
        },
    )?;
    if create {
        check_string_rule(
            request,
            StringRule {
                field: "namespaceName",
                path: "namespaceName",
                min: Some(3),
                max: Some(64),
                pattern: Some("[a-z0-9-]+"),
                allowed: None,
            },
        )?;
    }
    check_string_rule(
        request,
        StringRule {
            field: "ipAddressType",
            path: "ipAddressType",
            min: None,
            max: None,
            pattern: Some("(ipv4|dualstack)"),
            allowed: None,
        },
    )?;
    check_string_rule(
        request,
        StringRule {
            field: "trackName",
            path: "trackName",
            min: Some(1),
            max: Some(256),
            pattern: Some("[a-zA-Z0-9_]+"),
            allowed: None,
        },
    )?;
    check_tags_shape(request)?;
    check_performance_target_shape(request)?;
    Ok(())
}

fn shape_check(action: &str, request: &Value) -> Result<(), LawsError> {
    let require = |fields: &[&str]| -> Result<(), LawsError> {
        for field in fields {
            if request.get(*field).map_or(true, Value::is_null) {
                return Err(validation(format!("{field} is required.")));
            }
        }
        Ok(())
    };
    match action {
        "CreateNamespace" => {
            require(&["namespaceName"])?;
            check_string_rule(
                request,
                StringRule {
                    field: "namespaceName",
                    path: "namespaceName",
                    min: Some(3),
                    max: Some(64),
                    pattern: Some("[a-z0-9-]+"),
                    allowed: None,
                },
            )?;
            check_string_rule(
                request,
                StringRule {
                    field: "redshiftIdcApplicationArn",
                    path: "redshiftIdcApplicationArn",
                    min: Some(1),
                    max: Some(1024),
                    pattern: None,
                    allowed: None,
                },
            )?;
            check_list_rule(request, "logExports", "logExports", Some(0), Some(16))?;
            if let Some(Value::Array(items)) = request.get("logExports").filter(|v| !v.is_null()) {
                for (index, item) in items.iter().enumerate() {
                    if let Some(text) = item.as_str() {
                        if !LOG_EXPORTS.contains(&text) {
                            return Err(validation(format!(
                                "logExports[{index}] must be one of [{}].",
                                LOG_EXPORTS.join(", ")
                            )));
                        }
                    }
                }
            }
            check_tags_shape(request)?;
        }
        "UpdateNamespace" => {
            require(&["namespaceName"])?;
            check_string_rule(
                request,
                StringRule {
                    field: "namespaceName",
                    path: "namespaceName",
                    min: Some(3),
                    max: Some(64),
                    pattern: Some("[a-z0-9-]+"),
                    allowed: None,
                },
            )?;
            check_list_rule(request, "logExports", "logExports", Some(0), Some(16))?;
            if let Some(Value::Array(items)) = request.get("logExports").filter(|v| !v.is_null()) {
                for (index, item) in items.iter().enumerate() {
                    if let Some(text) = item.as_str() {
                        if !LOG_EXPORTS.contains(&text) {
                            return Err(validation(format!(
                                "logExports[{index}] must be one of [{}].",
                                LOG_EXPORTS.join(", ")
                            )));
                        }
                    }
                }
            }
            check_string_rule(
                request,
                StringRule {
                    field: "logDestinationType",
                    path: "logDestinationType",
                    min: None,
                    max: None,
                    pattern: None,
                    allowed: Some(&["s3table", "cloudwatch"]),
                },
            )?;
            check_string_rule(
                request,
                StringRule {
                    field: "s3TableAction",
                    path: "s3TableAction",
                    min: None,
                    max: None,
                    pattern: None,
                    allowed: Some(&["Enable", "Disable"]),
                },
            )?;
            check_string_rule(
                request,
                StringRule {
                    field: "s3TableGranularity",
                    path: "s3TableGranularity",
                    min: None,
                    max: None,
                    pattern: None,
                    allowed: Some(&["namespace", "account"]),
                },
            )?;
            check_list_rule(
                request,
                "s3TableNames",
                "s3TableNames",
                Some(0),
                Some(256),
            )?;
        }
        "DeleteNamespace" | "GetNamespace" => {
            require(&["namespaceName"])?;
            check_string_rule(
                request,
                StringRule {
                    field: "namespaceName",
                    path: "namespaceName",
                    min: Some(3),
                    max: Some(64),
                    pattern: Some("[a-z0-9-]+"),
                    allowed: None,
                },
            )?;
        }
        "CreateWorkgroup" => {
            require(&["workgroupName", "namespaceName"])?;
            check_workgroup_fields(request, true)?;
        }
        "UpdateWorkgroup" => {
            require(&["workgroupName"])?;
            check_workgroup_fields(request, false)?;
        }
        "GetWorkgroup" | "DeleteWorkgroup" => {
            require(&["workgroupName"])?;
            check_workgroup_fields(request, false)?;
        }
        "CreateSnapshot" => {
            require(&["namespaceName", "snapshotName"])?;
            check_tags_shape(request)?;
        }
        "UpdateSnapshot" | "DeleteSnapshot" => {
            require(&["snapshotName"])?;
        }
        "RestoreFromSnapshot" => {
            require(&["namespaceName", "workgroupName"])?;
            check_string_rule(
                request,
                StringRule {
                    field: "namespaceName",
                    path: "namespaceName",
                    min: Some(3),
                    max: Some(64),
                    pattern: Some("[a-z0-9-]+"),
                    allowed: None,
                },
            )?;
            check_string_rule(
                request,
                StringRule {
                    field: "workgroupName",
                    path: "workgroupName",
                    min: Some(3),
                    max: Some(64),
                    pattern: Some("[a-z0-9-]+"),
                    allowed: None,
                },
            )?;
        }
        "RestoreTableFromSnapshot" => {
            require(&[
                "namespaceName",
                "workgroupName",
                "snapshotName",
                "sourceDatabaseName",
                "sourceTableName",
                "newTableName",
            ])?;
        }
        "GetTableRestoreStatus" => {
            require(&["tableRestoreRequestId"])?;
        }
        "ListTableRestoreStatus" => {
            check_string_rule(
                request,
                StringRule {
                    field: "nextToken",
                    path: "nextToken",
                    min: Some(8),
                    max: Some(1024),
                    pattern: None,
                    allowed: None,
                },
            )?;
        }
        "GetCredentials" => {
            if let Some(value) = request.get("workgroupName").filter(|v| !v.is_null()) {
                check_string(&StringRule {
                    field: "workgroupName",
                    path: "workgroupName",
                    min: Some(3),
                    max: Some(64),
                    pattern: Some("[a-z0-9-]+"),
                    allowed: None,
                }, value)?;
            }
            if let Some(value) = request.get("customDomainName").filter(|v| !v.is_null()) {
                check_string(&StringRule {
                    field: "customDomainName",
                    path: "customDomainName",
                    min: Some(1),
                    max: Some(253),
                    pattern: None,
                    allowed: None,
                }, value)?;
            }
        }
        "ListWorkgroups" => {
            check_string_rule(
                request,
                StringRule {
                    field: "ownerAccount",
                    path: "ownerAccount",
                    min: Some(1),
                    max: Some(12),
                    pattern: Some(".*(\\d{12}).*"),
                    allowed: None,
                },
            )?;
        }
        "ListTagsForResource" => {
            require(&["resourceArn"])?;
            check_string_rule(
                request,
                StringRule {
                    field: "resourceArn",
                    path: "resourceArn",
                    min: Some(1),
                    max: Some(1011),
                    pattern: None,
                    allowed: None,
                },
            )?;
        }
        "TagResource" => {
            require(&["resourceArn", "tags"])?;
            check_string_rule(
                request,
                StringRule {
                    field: "resourceArn",
                    path: "resourceArn",
                    min: Some(1),
                    max: Some(1011),
                    pattern: None,
                    allowed: None,
                },
            )?;
            check_tags_shape(request)?;
        }
        "UntagResource" => {
            require(&["resourceArn", "tagKeys"])?;
            check_string_rule(
                request,
                StringRule {
                    field: "resourceArn",
                    path: "resourceArn",
                    min: Some(1),
                    max: Some(1011),
                    pattern: None,
                    allowed: None,
                },
            )?;
            check_list_rule(request, "tagKeys", "tagKeys", Some(0), Some(200))?;
        }
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

fn validate_namespace_name(name: Option<&str>) -> Result<String, LawsError> {
    let Some(name) = name else {
        return Err(validation(
            "namespaceName must be 3-64 characters of lowercase letters, numbers, and hyphens.",
        ));
    };
    let length = name.chars().count();
    if !(3..=64).contains(&length)
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(validation(
            "namespaceName must be 3-64 characters of lowercase letters, numbers, and hyphens.",
        ));
    }
    if RESERVED_WORDS.contains(&name) {
        return Err(validation(
            "namespaceName must not be an Amazon Redshift reserved word.",
        ));
    }
    Ok(name.to_owned())
}

pub(crate) fn validate_workgroup_name(name: Option<&str>) -> Result<String, LawsError> {
    let Some(name) = name else {
        return Err(validation(
            "workgroupName must be 3-64 characters of lowercase letters, numbers, and hyphens.",
        ));
    };
    let length = name.chars().count();
    if !(3..=64).contains(&length)
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(validation(
            "workgroupName must be 3-64 characters of lowercase letters, numbers, and hyphens.",
        ));
    }
    Ok(name.to_owned())
}

pub(crate) fn validate_snapshot_name(name: Option<&str>) -> Result<String, LawsError> {
    let Some(name) = name else {
        return Err(validation("snapshotName is required."));
    };
    if name.trim().is_empty() {
        return Err(validation("snapshotName is required."));
    }
    let length = name.chars().count();
    if !(3..=255).contains(&length)
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(validation(
            "snapshotName must be 3-255 characters of lowercase letters, numbers, and hyphens.",
        ));
    }
    Ok(name.to_owned())
}

fn validate_db_name(db_name: Option<String>) -> Result<String, LawsError> {
    let Some(db_name) = db_name.filter(|value| !value.trim().is_empty()) else {
        return Ok(DEFAULT_DB_NAME.to_owned());
    };
    let mut chars = db_name.chars();
    let starts_letter = chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic());
    let rest_ok = db_name.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '.' | '@' | '-')
    });
    if db_name.chars().count() > 127 || !starts_letter || !rest_ok {
        return Err(validation(
            "dbName must start with a letter and be at most 127 characters.",
        ));
    }
    Ok(db_name)
}

fn validate_log_exports(log_exports: Option<Vec<String>>) -> Result<Vec<String>, LawsError> {
    let values = log_exports.unwrap_or_default();
    for value in &values {
        if !LOG_EXPORTS.contains(&value.as_str()) {
            return Err(validation(
                "logExports must contain only useractivitylog, userlog, and connectionlog.",
            ));
        }
    }
    Ok(values)
}

fn validate_managed_password(
    manage: Option<bool>,
    password: Option<&String>,
    secret_key: Option<&String>,
) -> Result<(), LawsError> {
    if manage == Some(true) && password.is_some() {
        return Err(validation(
            "adminUserPassword cannot be supplied when manageAdminPassword is true.",
        ));
    }
    if let Some(secret_key) = secret_key {
        if manage != Some(true) {
            return Err(validation(
                "adminPasswordSecretKmsKeyId requires manageAdminPassword to be true.",
            ));
        }
        if secret_key.trim().is_empty() {
            return Err(validation("adminPasswordSecretKmsKeyId is required."));
        }
    }
    Ok(())
}

fn validate_retention_period(retention: Option<i64>) -> Result<Option<i64>, LawsError> {
    match retention {
        None | Some(-1) => Ok(None),
        Some(value) if (1..=MAX_RETENTION_DAYS).contains(&value) => Ok(Some(value)),
        Some(_) => Err(validation(format!(
            "retentionPeriod must be -1 (indefinite) or between 1 and {MAX_RETENTION_DAYS}."
        ))),
    }
}

fn blank_to_none(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

fn admin_user_of(record: &Value) -> String {
    record
        .get("adminUsername")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(DEFAULT_ADMIN_USERNAME)
        .to_owned()
}

fn iso_now() -> DateTime<Utc> {
    Utc::now()
}

// ---------------------------------------------------------------------------
// Pagination
// ---------------------------------------------------------------------------

pub(crate) fn parse_page_size(max_results: Option<i64>) -> Result<usize, LawsError> {
    match max_results {
        Some(value) if !(1..=PAGE_SIZE).contains(&value) => Err(validation(
            "maxResults must be between 1 and 100",
        )),
        Some(value) => Ok(value as usize),
        None => Ok(PAGE_SIZE as usize),
    }
}

fn decode_token(
    token: Option<&str>,
    prefix: &str,
    err: impl FnOnce() -> LawsError,
) -> Result<Option<String>, LawsError> {
    let Some(token) = token.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let Some(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
    else {
        return Err(err());
    };
    if !decoded.starts_with(prefix) {
        return Err(err());
    }
    Ok(Some(decoded[prefix.len()..].to_owned()))
}

pub(crate) fn paginate(
    mut items: Vec<Value>,
    cursor_field: &str,
    max_results: Option<i64>,
    next_token: Option<&str>,
    namespace: &str,
    error_code: &'static str,
    invalid_message: &'static str,
) -> Result<(Vec<Value>, Option<String>), LawsError> {
    let limit = parse_page_size(max_results)?;
    let prefix = if namespace.is_empty() {
        String::new()
    } else {
        format!("{namespace}:")
    };
    let after = decode_token(next_token, &prefix, || {
        service_error(error_code, invalid_message)
    })?;
    items.sort_by(|left, right| {
        let left_cursor = left.get(cursor_field).and_then(Value::as_str).unwrap_or("");
        let right_cursor = right
            .get(cursor_field)
            .and_then(Value::as_str)
            .unwrap_or("");
        left_cursor.cmp(right_cursor)
    });
    let start = match &after {
        Some(after) => {
            let mut start = items.len();
            for (index, item) in items.iter().enumerate() {
                let cursor = item.get(cursor_field).and_then(Value::as_str).unwrap_or("");
                if cursor > after.as_str() {
                    start = index;
                    break;
                }
            }
            start
        }
        None => 0,
    };
    let end = std::cmp::min(items.len(), start + limit);
    let page = items[start..end].to_vec();
    let next = if limit < items.len() - start && !page.is_empty() {
        let last_cursor = page
            .last()
            .and_then(|item| item.get(cursor_field))
            .and_then(Value::as_str)
            .unwrap_or("");
        Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(format!("{prefix}{last_cursor}").as_bytes()),
        )
    } else {
        None
    };
    Ok((page, next))
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

pub async fn handle_request(
    state: &RedshiftServerlessState,
    target: &str,
    payload: &Value,
    region: &str,
) -> axum::response::Response {
    let action = target.strip_prefix("RedshiftServerless.").unwrap_or(target);
    let empty = Value::Object(Map::new());
    let request = if payload.is_object() { payload } else { &empty };
    if let Err(error) = shape_check(action, request) {
        return error.into_response();
    }
    if let Some(result) = super::redshift_serverless_extras::dispatch(state, action, request, region) {
        return match result {
            Ok(response) => crate::protocol::rest_json::ok(response),
            Err(error) => error.into_response(),
        };
    }
    let result = match action {
        "CreateNamespace" => create_namespace(state, request, region),
        "GetNamespace" => get_namespace(state, request, region),
        "ListNamespaces" => list_namespaces(state, request, region),
        "UpdateNamespace" => update_namespace(state, request, region),
        "DeleteNamespace" => delete_namespace(state, request, region),
        "CreateWorkgroup" => create_workgroup(state, request, region),
        "GetWorkgroup" => get_workgroup(state, request, region),
        "ListWorkgroups" => list_workgroups(state, request, region),
        "UpdateWorkgroup" => update_workgroup(state, request, region),
        "DeleteWorkgroup" => delete_workgroup(state, request, region),
        "CreateSnapshot" => create_snapshot(state, request, region),
        "GetSnapshot" => get_snapshot(state, request, region),
        "ListSnapshots" => list_snapshots(state, request, region),
        "UpdateSnapshot" => update_snapshot(state, request, region),
        "DeleteSnapshot" => delete_snapshot(state, request, region),
        "RestoreFromSnapshot" => restore_from_snapshot(state, request, region),
        "RestoreTableFromSnapshot" => restore_table_from_snapshot(state, request, region),
        "GetTableRestoreStatus" => get_table_restore_status(state, request, region),
        "ListTableRestoreStatus" => list_table_restore_status(state, request, region),
        "GetCredentials" => get_credentials(state, request, region),
        "ListTagsForResource" => list_tags_for_resource(state, request, region),
        "TagResource" => tag_resource(state, request, region),
        "UntagResource" => untag_resource(state, request, region),
        other => Err(service_error(
            "UnknownOperationException",
            format!("Operation {other} is not supported."),
        )),
    };
    match result {
        Ok(response) => crate::protocol::rest_json::ok(response),
        Err(error) => error.into_response(),
    }
}

use axum::response::IntoResponse;

// ---------------------------------------------------------------------------
// Namespaces
// ---------------------------------------------------------------------------

pub(crate) fn build_arn(region: &str, resource: &str) -> String {
    format!(
        "arn:aws:redshift-serverless:{region}:{}:{resource}",
        crate::config::account_id()
    )
}

fn namespace_node(record: &Value) -> Value {
    let mut node = Map::new();
    for field in [
        "namespaceName",
        "namespaceId",
        "namespaceArn",
        "dbName",
        "kmsKeyId",
        "status",
        "adminPasswordSecretArn",
        "adminPasswordSecretKmsKeyId",
        "adminUsername",
        "defaultIamRoleArn",
        "creationDate",
    ] {
        if let Some(value) = record.get(field).filter(|value| !value.is_null()) {
            node.insert(field.into(), value.clone());
        }
    }
    node.insert(
        "iamRoles".into(),
        record
            .get("iamRoles")
            .cloned()
            .unwrap_or_else(|| json!([])),
    );
    node.insert(
        "logExports".into(),
        record
            .get("logExports")
            .cloned()
            .unwrap_or_else(|| json!([])),
    );
    Value::Object(node)
}

fn namespace_response(record: &Value) -> Value {
    json!({"namespace": namespace_node(record)})
}

fn require_namespace(
    state: &RedshiftServerlessState,
    name: &str,
    region: &str,
) -> Result<Value, LawsError> {
    let key = region_key(region, name);
    let Some(record) = state.namespaces.get(&key).map(|entry| entry.value().clone()) else {
        return Err(not_found(format!("The namespace {name} was not found.")));
    };
    Ok(record)
}

fn create_namespace(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let admin_username = text(request, "adminUsername")?;
    let admin_user_password = text(request, "adminUserPassword")?;
    let secret_key = text(request, "adminPasswordSecretKmsKeyId")?;
    let manage = boolean(request, "manageAdminPassword")?;
    validate_managed_password(manage, admin_user_password.as_ref(), secret_key.as_ref())?;
    let namespace_name = validate_namespace_name(text(request, "namespaceName")?.as_deref())?;
    let key = region_key(region, &namespace_name);
    if state.namespaces.contains_key(&key) {
        return Err(conflict(format!(
            "The namespace {namespace_name} already exists."
        )));
    }
    let namespace_id = Uuid::new_v4().to_string();
    let db_name = validate_db_name(text(request, "dbName")?)?;
    let log_exports = validate_log_exports(string_list(request, "logExports")?)?;
    let kms_key_id = text(request, "kmsKeyId")?
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| AWS_OWNED_KMS_KEY.to_owned());
    let mut record = Map::new();
    record.insert("namespaceName".into(), json!(namespace_name));
    record.insert("namespaceId".into(), json!(namespace_id));
    record.insert(
        "namespaceArn".into(),
        json!(build_arn(region, &format!("namespace/{namespace_id}"))),
    );
    if let Some(value) = admin_username {
        record.insert("adminUsername".into(), json!(value));
    }
    if let Some(password) = blank_to_none(admin_user_password) {
        record.insert("adminUserPassword".into(), json!(password));
    }
    record.insert("dbName".into(), json!(db_name));
    record.insert("kmsKeyId".into(), json!(kms_key_id));
    if let Some(value) = text(request, "defaultIamRoleArn")? {
        record.insert("defaultIamRoleArn".into(), json!(value));
    }
    record.insert(
        "iamRoles".into(),
        json!(string_list(request, "iamRoles")?.unwrap_or_default()),
    );
    record.insert("logExports".into(), json!(log_exports));
    record.insert("status".into(), json!("AVAILABLE"));
    record.insert("creationDate".into(), json!(iso_millis(iso_now())));
    let tags = tag_map(request, "tags")?;
    record.insert(
        "tags".into(),
        Value::Object(tags.unwrap_or_default()),
    );
    if manage == Some(true) {
        record.insert("adminUsername".into(), json!(DEFAULT_ADMIN_USERNAME));
        record.insert("adminUserPassword".into(), json!(random_password()));
        let secret_arn = format!(
            "arn:aws:secretsmanager:{region}:{}:secret:redshift-serverless/{namespace_id}-{}",
            crate::config::account_id(),
            &Uuid::new_v4().simple().to_string()[..6]
        );
        record.insert("adminPasswordSecretArn".into(), json!(secret_arn));
        if let Some(secret_key) = secret_key {
            record.insert("adminPasswordSecretKmsKeyId".into(), json!(secret_key));
        }
    }
    let record = Value::Object(record);
    state.namespaces.insert(key, record.clone());
    Ok(namespace_response(&record))
}

fn get_namespace(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let name = validate_namespace_name(text(request, "namespaceName")?.as_deref())?;
    let record = require_namespace(state, &name, region)?;
    Ok(namespace_response(&record))
}

fn list_namespaces(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let max_results = integer(request, "maxResults")?;
    let next_token = text(request, "nextToken")?;
    let prefix = format!("{region}::");
    let all: Vec<Value> = state
        .namespaces
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| namespace_node(entry.value()))
        .collect();
    let (page, token) = paginate(
        all,
        "namespaceName",
        max_results,
        next_token.as_deref(),
        "",
        "ValidationException",
        "Invalid nextToken.",
    )?;
    let mut response = Map::new();
    response.insert("namespaces".into(), Value::Array(page));
    if let Some(token) = token {
        response.insert("nextToken".into(), json!(token));
    }
    Ok(Value::Object(response))
}

fn find_workgroup_of_namespace(
    state: &RedshiftServerlessState,
    namespace_name: &str,
    region: &str,
) -> Option<Value> {
    let prefix = format!("{region}::");
    state
        .workgroups
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .find(|record| {
            record.get("namespaceName").and_then(Value::as_str) == Some(namespace_name)
        })
}

fn apply_namespace_update(
    state: &RedshiftServerlessState,
    namespace_name: &str,
    admin_username: Option<String>,
    admin_user_password: Option<String>,
    kms_key_id: Option<String>,
    default_iam_role_arn: Option<Option<String>>,
    iam_roles: Option<Vec<String>>,
    log_exports: Option<Vec<String>>,
    manage_admin_password: Option<bool>,
    admin_password_secret_kms_key_id: Option<String>,
    region: &str,
    reset_omitted: bool,
    force_managed_rotation: bool,
) -> Result<Value, LawsError> {
    let key = region_key(region, namespace_name);
    let current = require_namespace(state, namespace_name, region)?;
    let mut updated = current.as_object().cloned().unwrap_or_default();
    if let Some(value) = admin_username {
        updated.insert("adminUsername".into(), json!(value));
    }
    if let Some(value) = kms_key_id.filter(|value| !value.trim().is_empty()) {
        updated.insert("kmsKeyId".into(), json!(value));
    } else if reset_omitted {
        updated.insert("kmsKeyId".into(), json!(AWS_OWNED_KMS_KEY));
    }
    if let Some(role) = default_iam_role_arn {
        if let Some(role) = role {
            updated.insert("defaultIamRoleArn".into(), json!(role));
        } else {
            updated.remove("defaultIamRoleArn");
        }
    }
    if let Some(roles) = iam_roles {
        updated.insert("iamRoles".into(), json!(roles));
    }
    if let Some(exports) = log_exports {
        updated.insert("logExports".into(), json!(validate_log_exports(Some(exports))?));
    }
    let was_managed = current
        .get("adminPasswordSecretArn")
        .is_some_and(|value| !value.is_null());
    let managed = manage_admin_password.unwrap_or(was_managed);
    if managed && admin_user_password.is_some() {
        return Err(validation(
            "adminUserPassword cannot be supplied while admin credentials are managed.",
        ));
    }
    if !managed && was_managed && blank_to_none(admin_user_password.clone()).is_none() {
        return Err(validation(
            "adminUserPassword is required when disabling managed admin credentials.",
        ));
    }
    if managed {
        let admin_user = updated
            .get("adminUsername")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .unwrap_or(DEFAULT_ADMIN_USERNAME)
            .to_owned();
        updated.insert("adminUsername".into(), json!(admin_user));
        if !was_managed || force_managed_rotation {
            updated.insert("adminUserPassword".into(), json!(random_password()));
        }
        if let Some(secret_key) = admin_password_secret_kms_key_id {
            updated.insert("adminPasswordSecretKmsKeyId".into(), json!(secret_key));
        }
        if !was_managed {
            let namespace_id = updated
                .get("namespaceId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let secret_arn = format!(
                "arn:aws:secretsmanager:{region}:{}:secret:redshift-serverless/{namespace_id}-{}",
                crate::config::account_id(),
                &Uuid::new_v4().simple().to_string()[..6]
            );
            updated.insert("adminPasswordSecretArn".into(), json!(secret_arn));
        }
    } else if let Some(password) = blank_to_none(admin_user_password) {
        updated.insert("adminUserPassword".into(), json!(password));
    }
    if !managed {
        updated.remove("adminPasswordSecretArn");
        updated.remove("adminPasswordSecretKmsKeyId");
    }
    let updated = Value::Object(updated);
    state.namespaces.insert(key, updated.clone());
    Ok(updated)
}

fn update_namespace(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let admin_username = text(request, "adminUsername")?;
    let admin_user_password = text(request, "adminUserPassword")?;
    let secret_key = text(request, "adminPasswordSecretKmsKeyId")?;
    let manage = boolean(request, "manageAdminPassword")?;
    validate_managed_password(manage, admin_user_password.as_ref(), secret_key.as_ref())?;
    let name = validate_namespace_name(text(request, "namespaceName")?.as_deref())?;
    require_namespace(state, &name, region)?;
    let kms_key_id = text(request, "kmsKeyId")?;
    let default_iam_role_arn = text(request, "defaultIamRoleArn")?;
    let iam_roles = string_list(request, "iamRoles")?;
    let log_exports = match string_list(request, "logExports")? {
        Some(values) => Some(validate_log_exports(Some(values))?),
        None => None,
    };
    let updated = apply_namespace_update(
        state,
        &name,
        admin_username,
        admin_user_password,
        kms_key_id,
        default_iam_role_arn.map(Some),
        iam_roles,
        log_exports,
        manage,
        secret_key,
        region,
        false,
        false,
    )?;
    Ok(namespace_response(&updated))
}

fn delete_namespace(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let name = validate_namespace_name(text(request, "namespaceName")?.as_deref())?;
    let current = require_namespace(state, &name, region)?;
    if find_workgroup_of_namespace(state, &name, region).is_some() {
        return Err(conflict(format!(
            "The namespace {name} still has a workgroup. Delete the workgroup first."
        )));
    }
    let _ = state.namespaces.remove(&region_key(region, &name));
    let mut deleted = current.as_object().cloned().unwrap_or_default();
    deleted.insert("status".into(), json!("DELETING"));
    Ok(namespace_response(&Value::Object(deleted)))
}

// ---------------------------------------------------------------------------
// Workgroups
// ---------------------------------------------------------------------------

struct WorkgroupSettings {
    base_capacity: Option<i64>,
    max_capacity: Option<i64>,
    enhanced_vpc_routing: Option<bool>,
    publicly_accessible: Option<bool>,
    extra_compute_for_automatic_optimization: Option<bool>,
    config_parameters: Option<Vec<Value>>,
    security_group_ids: Option<Vec<String>>,
    subnet_ids: Option<Vec<String>>,
    port: Option<i64>,
    price_performance_target: Option<Value>,
    ip_address_type: Option<String>,
    track_name: Option<String>,
}

fn parse_config_parameters(request: &Value) -> Result<Option<Vec<Value>>, LawsError> {
    match request.get("configParameters") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                if item.as_object().is_none() {
                    return Err(validation(
                        "configParameters must contain only parameter objects.",
                    ));
                }
                let key = text(item, "parameterKey")?;
                let value = text(item, "parameterValue")?;
                let mut entry = Map::new();
                if let Some(key) = key {
                    entry.insert("parameterKey".into(), json!(key));
                }
                if let Some(value) = value {
                    entry.insert("parameterValue".into(), json!(value));
                }
                out.push(Value::Object(entry));
            }
            Ok(Some(out))
        }
        Some(_) => Err(validation(
            "configParameters must be an array of parameters.",
        )),
    }
}

fn parse_price_performance_target(request: &Value) -> Result<Option<Value>, LawsError> {
    match request.get("pricePerformanceTarget") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(_)) => {
            let target = request.get("pricePerformanceTarget").unwrap();
            let status = text(target, "status")?;
            let level = integer(target, "level")?;
            let mut node = Map::new();
            if let Some(status) = status {
                node.insert("status".into(), json!(status));
            }
            if let Some(level) = level {
                node.insert("level".into(), json!(level));
            }
            Ok(Some(Value::Object(node)))
        }
        Some(_) => Err(validation("pricePerformanceTarget must be an object.")),
    }
}

fn parse_workgroup_settings(request: &Value) -> Result<WorkgroupSettings, LawsError> {
    Ok(WorkgroupSettings {
        base_capacity: integer(request, "baseCapacity")?,
        max_capacity: integer(request, "maxCapacity")?,
        enhanced_vpc_routing: boolean(request, "enhancedVpcRouting")?,
        publicly_accessible: boolean(request, "publiclyAccessible")?,
        extra_compute_for_automatic_optimization: boolean(
            request,
            "extraComputeForAutomaticOptimization",
        )?,
        config_parameters: parse_config_parameters(request)?,
        security_group_ids: string_list(request, "securityGroupIds")?,
        subnet_ids: string_list(request, "subnetIds")?,
        port: integer(request, "port")?,
        price_performance_target: parse_price_performance_target(request)?,
        ip_address_type: text(request, "ipAddressType")?,
        track_name: text(request, "trackName")?,
    })
}

fn is_allowed_port(port: i64) -> bool {
    (5431..=5455).contains(&port) || (8191..=8215).contains(&port)
}

fn validate_settings(settings: &WorkgroupSettings) -> Result<(), LawsError> {
    for (value, field) in [
        (settings.base_capacity, "baseCapacity"),
        (settings.max_capacity, "maxCapacity"),
    ] {
        if let Some(value) = value {
            if value < 1 {
                return Err(validation(format!(
                    "{field} must be a positive integer."
                )));
            }
        }
    }
    if let Some(port) = settings.port {
        if !is_allowed_port(port) {
            return Err(validation(
                "port must be in the range 5431-5455 or 8191-8215.",
            ));
        }
    }
    if let Some(ip_type) = &settings.ip_address_type {
        if !IP_ADDRESS_TYPES.contains(&ip_type.as_str()) {
            return Err(validation("ipAddressType must be ipv4 or dualstack."));
        }
    }
    if let Some(track) = &settings.track_name {
        if !TRACK_NAMES.contains(&track.as_str()) {
            return Err(validation(format!(
                "trackName must be one of [{}].",
                TRACK_NAMES.join(", ")
            )));
        }
    }
    if let Some(target) = &settings.price_performance_target {
        if let Some(status) = target.get("status").and_then(Value::as_str) {
            if !PERFORMANCE_TARGET_STATUSES.contains(&status) {
                return Err(validation(
                    "pricePerformanceTarget.status must be ENABLED or DISABLED.",
                ));
            }
        }
        if let Some(level) = target.get("level").and_then(Value::as_i64) {
            if !(1..=100).contains(&level) {
                return Err(validation(
                    "pricePerformanceTarget.level must be between 1 and 100.",
                ));
            }
        }
    }
    if let Some(parameters) = &settings.config_parameters {
        for parameter in parameters {
            let missing = parameter
                .get("parameterKey")
                .and_then(Value::as_str)
                .map_or(true, |key| key.trim().is_empty());
            if missing {
                return Err(validation(
                    "configParameters entries require a parameterKey.",
                ));
            }
        }
    }
    Ok(())
}

fn workgroup_node(record: &Value) -> Value {
    let mut node = Map::new();
    for field in [
        "workgroupName",
        "workgroupId",
        "workgroupArn",
        "namespaceName",
        "status",
        "baseCapacity",
        "maxCapacity",
        "enhancedVpcRouting",
        "publiclyAccessible",
        "extraComputeForAutomaticOptimization",
        "port",
        "ipAddressType",
        "trackName",
        "pendingTrackName",
        "creationDate",
    ] {
        if let Some(value) = record.get(field).filter(|value| !value.is_null()) {
            node.insert(field.into(), value.clone());
        }
    }
    node.insert(
        "configParameters".into(),
        record
            .get("configParameters")
            .cloned()
            .unwrap_or_else(|| json!([])),
    );
    node.insert(
        "securityGroupIds".into(),
        record
            .get("securityGroupIds")
            .cloned()
            .unwrap_or_else(|| json!([])),
    );
    node.insert(
        "subnetIds".into(),
        record
            .get("subnetIds")
            .cloned()
            .unwrap_or_else(|| json!([])),
    );
    if let Some(target) = record.get("pricePerformanceTarget").filter(|v| !v.is_null()) {
        let mut target_node = Map::new();
        if let Some(status) = target.get("status") {
            target_node.insert("status".into(), status.clone());
        }
        if let Some(level) = target.get("level").filter(|v| !v.is_null()) {
            target_node.insert("level".into(), level.clone());
        }
        node.insert("pricePerformanceTarget".into(), Value::Object(target_node));
    }
    if let Some(endpoint) = record.get("endpoint").filter(|v| !v.is_null()) {
        let mut endpoint_node = Map::new();
        if let Some(address) = endpoint.get("address") {
            endpoint_node.insert("address".into(), address.clone());
        }
        if let Some(port) = endpoint.get("port") {
            endpoint_node.insert("port".into(), port.clone());
        }
        node.insert("endpoint".into(), Value::Object(endpoint_node));
    }
    Value::Object(node)
}

fn workgroup_response(record: &Value) -> Value {
    json!({"workgroup": workgroup_node(record)})
}

fn require_workgroup(
    state: &RedshiftServerlessState,
    name: &str,
    region: &str,
) -> Result<Value, LawsError> {
    let key = region_key(region, name);
    let Some(record) = state.workgroups.get(&key).map(|entry| entry.value().clone()) else {
        return Err(not_found(format!("The workgroup {name} was not found.")));
    };
    Ok(record)
}

fn create_workgroup(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let workgroup_name = validate_workgroup_name(text(request, "workgroupName")?.as_deref())?;
    let settings = parse_workgroup_settings(request)?;
    validate_settings(&settings)?;
    let namespace_name = validate_namespace_name(text(request, "namespaceName")?.as_deref())?;
    require_namespace(state, &namespace_name, region)?;
    let key = region_key(region, &workgroup_name);
    if state.workgroups.contains_key(&key) {
        return Err(conflict(format!(
            "The workgroup {workgroup_name} already exists."
        )));
    }
    if find_workgroup_of_namespace(state, &namespace_name, region).is_some() {
        return Err(conflict(format!(
            "The namespace {namespace_name} already has a workgroup."
        )));
    }
    let workgroup_id = Uuid::new_v4().to_string();
    let port = settings.port.unwrap_or(DEFAULT_PORT);
    let mut record = Map::new();
    record.insert("workgroupName".into(), json!(workgroup_name));
    record.insert("workgroupId".into(), json!(workgroup_id));
    record.insert(
        "workgroupArn".into(),
        json!(build_arn(region, &format!("workgroup/{workgroup_id}"))),
    );
    record.insert("namespaceName".into(), json!(namespace_name));
    record.insert(
        "baseCapacity".into(),
        json!(settings.base_capacity.unwrap_or(DEFAULT_BASE_CAPACITY)),
    );
    if let Some(value) = settings.max_capacity {
        record.insert("maxCapacity".into(), json!(value));
    }
    record.insert(
        "enhancedVpcRouting".into(),
        json!(settings.enhanced_vpc_routing.unwrap_or(false)),
    );
    record.insert(
        "publiclyAccessible".into(),
        json!(settings.publicly_accessible.unwrap_or(false)),
    );
    record.insert(
        "extraComputeForAutomaticOptimization".into(),
        json!(settings.extra_compute_for_automatic_optimization.unwrap_or(false)),
    );
    record.insert(
        "configParameters".into(),
        Value::Array(settings.config_parameters.unwrap_or_default()),
    );
    record.insert(
        "securityGroupIds".into(),
        json!(settings.security_group_ids.unwrap_or_default()),
    );
    record.insert(
        "subnetIds".into(),
        json!(settings.subnet_ids.unwrap_or_default()),
    );
    record.insert("port".into(), json!(port));
    record.insert(
        "ipAddressType".into(),
        json!(settings
            .ip_address_type
            .unwrap_or_else(|| DEFAULT_IP_ADDRESS_TYPE.to_owned())),
    );
    record.insert(
        "trackName".into(),
        json!(settings
            .track_name
            .unwrap_or_else(|| DEFAULT_TRACK_NAME.to_owned())),
    );
    record.insert(
        "pricePerformanceTarget".into(),
        settings
            .price_performance_target
            .unwrap_or_else(|| json!({"status": "DISABLED"})),
    );
    record.insert("status".into(), json!("AVAILABLE"));
    record.insert("creationDate".into(), json!(iso_millis(iso_now())));
    record.insert("endpoint".into(), json!({"address": "localhost", "port": port}));
    record.insert(
        "tags".into(),
        Value::Object(tag_map(request, "tags")?.unwrap_or_default()),
    );
    if let Some(mut namespace) = state
        .namespaces
        .get(&region_key(region, &namespace_name))
        .map(|entry| entry.value().clone())
    {
        if namespace
            .get("adminUserPassword")
            .map_or(true, Value::is_null)
        {
            if let Some(map) = namespace.as_object_mut() {
                map.insert("adminUserPassword".into(), json!(random_password()));
            }
            state
                .namespaces
                .insert(region_key(region, &namespace_name), namespace);
        }
    }
    let record = Value::Object(record);
    state.workgroups.insert(key, record.clone());
    Ok(workgroup_response(&record))
}

fn get_workgroup(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let name = validate_workgroup_name(text(request, "workgroupName")?.as_deref())?;
    let record = require_workgroup(state, &name, region)?;
    Ok(workgroup_response(&record))
}

fn list_workgroups(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let max_results = integer(request, "maxResults")?;
    let next_token = text(request, "nextToken")?;
    let prefix = format!("{region}::");
    let all: Vec<Value> = state
        .workgroups
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| workgroup_node(entry.value()))
        .collect();
    let (page, token) = paginate(
        all,
        "workgroupName",
        max_results,
        next_token.as_deref(),
        "",
        "ValidationException",
        "Invalid nextToken.",
    )?;
    let mut response = Map::new();
    response.insert("workgroups".into(), Value::Array(page));
    if let Some(token) = token {
        response.insert("nextToken".into(), json!(token));
    }
    Ok(Value::Object(response))
}

fn update_workgroup(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let workgroup_name = validate_workgroup_name(text(request, "workgroupName")?.as_deref())?;
    let settings = parse_workgroup_settings(request)?;
    validate_settings(&settings)?;
    let current = require_workgroup(state, &workgroup_name, region)?;
    let mut updated = current.as_object().cloned().unwrap_or_default();
    if let Some(value) = settings.base_capacity {
        updated.insert("baseCapacity".into(), json!(value));
    }
    if let Some(value) = settings.max_capacity {
        updated.insert("maxCapacity".into(), json!(value));
    }
    if let Some(value) = settings.enhanced_vpc_routing {
        updated.insert("enhancedVpcRouting".into(), json!(value));
    }
    if let Some(value) = settings.publicly_accessible {
        updated.insert("publiclyAccessible".into(), json!(value));
    }
    if let Some(value) = settings.extra_compute_for_automatic_optimization {
        updated.insert("extraComputeForAutomaticOptimization".into(), json!(value));
    }
    if let Some(value) = settings.config_parameters {
        updated.insert("configParameters".into(), Value::Array(value));
    }
    if let Some(value) = settings.security_group_ids {
        updated.insert("securityGroupIds".into(), json!(value));
    }
    if let Some(value) = settings.subnet_ids {
        updated.insert("subnetIds".into(), json!(value));
    }
    if let Some(value) = settings.port {
        updated.insert("port".into(), json!(value));
    }
    if let Some(value) = settings.ip_address_type {
        updated.insert("ipAddressType".into(), json!(value));
    }
    if let Some(value) = settings.price_performance_target {
        updated.insert("pricePerformanceTarget".into(), value);
    }
    if let Some(track) = settings.track_name {
        let current_track = current
            .get("trackName")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_TRACK_NAME);
        if track == current_track {
            updated.remove("pendingTrackName");
        } else {
            updated.insert("pendingTrackName".into(), json!(track));
        }
    }
    let updated = Value::Object(updated);
    state
        .workgroups
        .insert(region_key(region, &workgroup_name), updated.clone());
    Ok(workgroup_response(&updated))
}

fn delete_workgroup(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let name = validate_workgroup_name(text(request, "workgroupName")?.as_deref())?;
    let current = require_workgroup(state, &name, region)?;
    let _ = state.workgroups.remove(&region_key(region, &name));
    let mut deleted = current.as_object().cloned().unwrap_or_default();
    deleted.insert("status".into(), json!("DELETING"));
    Ok(workgroup_response(&Value::Object(deleted)))
}

// ---------------------------------------------------------------------------
// Snapshots
// ---------------------------------------------------------------------------

fn snapshot_node(record: &Value, now: DateTime<Utc>) -> Value {
    let mut node = Map::new();
    for field in [
        "snapshotName",
        "snapshotArn",
        "namespaceName",
        "namespaceArn",
        "ownerAccount",
        "status",
        "adminUsername",
        "kmsKeyId",
    ] {
        if let Some(value) = record.get(field).filter(|value| !value.is_null()) {
            node.insert(field.into(), value.clone());
        }
    }
    if let Some(retention) = record.get("retentionPeriod").and_then(Value::as_i64) {
        node.insert("snapshotRetentionPeriod".into(), json!(retention));
        let created = record
            .get("snapshotCreateEpochMillis")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let elapsed_days = (now.timestamp_millis() - created) / 86_400_000;
        node.insert(
            "snapshotRemainingDays".into(),
            json!(std::cmp::max(0, retention - elapsed_days)),
        );
    }
    if let Some(created) = record.get("snapshotCreateTime").filter(|v| !v.is_null()) {
        node.insert("snapshotCreateTime".into(), created.clone());
    }
    Value::Object(node)
}

fn snapshot_response(record: &Value) -> Value {
    json!({"snapshot": snapshot_node(record, iso_now())})
}

fn require_snapshot(
    state: &RedshiftServerlessState,
    name: Option<&str>,
    region: &str,
) -> Result<Value, LawsError> {
    let name = validate_snapshot_name(name)?;
    let key = region_key(region, &name);
    let Some(record) = state.snapshots.get(&key).map(|entry| entry.value().clone()) else {
        return Err(not_found(format!("The snapshot {name} was not found.")));
    };
    Ok(record)
}

pub(crate) fn snapshot_name_from_arn(arn: &str, region: &str, owner: Option<&str>, member: &str) -> Result<String, LawsError> {
    let account = owner
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.to_owned())
        .unwrap_or_else(|| crate::config::account_id().to_owned());
    let prefix = format!("arn:aws:redshift-serverless:{region}:{account}:snapshot/");
    if !arn.starts_with(&prefix) || arn.len() == prefix.len() {
        return Err(validation(format!(
            "{member} does not identify a snapshot in this account and Region."
        )));
    }
    Ok(arn[prefix.len()..].to_owned())
}

fn snapshot_name_of(
    request: &Value,
    region: &str,
    owner: Option<&str>,
) -> Result<Option<String>, LawsError> {
    let name = text(request, "snapshotName")?;
    let arn = text(request, "snapshotArn")?;
    if name.is_some() && arn.is_some() {
        return Err(validation(
            "snapshotName and snapshotArn cannot both be specified.",
        ));
    }
    match arn {
        None => Ok(name),
        Some(arn) => Ok(Some(snapshot_name_from_arn(
            &arn, region, owner, "snapshotArn",
        )?)),
    }
}

fn create_snapshot(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let snapshot_name = validate_snapshot_name(text(request, "snapshotName")?.as_deref())?;
    let retention = validate_retention_period(integer(request, "retentionPeriod")?)?;
    let namespace_name = validate_namespace_name(text(request, "namespaceName")?.as_deref())?;
    let namespace = require_namespace(state, &namespace_name, region)?;
    let key = region_key(region, &snapshot_name);
    if state.snapshots.contains_key(&key) {
        return Err(conflict(format!(
            "The snapshot {snapshot_name} already exists."
        )));
    }
    let now = iso_now();
    let mut record = Map::new();
    record.insert("snapshotName".into(), json!(snapshot_name));
    record.insert("namespaceName".into(), json!(namespace_name));
    record.insert(
        "namespaceArn".into(),
        json!(namespace
            .get("namespaceArn")
            .cloned()
            .unwrap_or(Value::Null)),
    );
    let account = crate::config::account_id();
    record.insert("region".into(), json!(region));
    record.insert("accountId".into(), json!(account));
    record.insert("ownerAccount".into(), json!(account));
    record.insert(
        "snapshotArn".into(),
        json!(build_arn(region, &format!("snapshot/{snapshot_name}"))),
    );
    record.insert("status".into(), json!("AVAILABLE"));
    record.insert("snapshotCreateTime".into(), json!(iso_millis(now)));
    record.insert(
        "snapshotCreateEpochMillis".into(),
        json!(now.timestamp_millis()),
    );
    // Recreating a name must not inherit the previous snapshot's resource policy.
    record.insert(
        "snapshotInstanceId".into(),
        json!(uuid::Uuid::new_v4().to_string()),
    );
    record.insert("adminUsername".into(), json!(admin_user_of(&namespace)));
    if let Some(password) = namespace
        .get("adminUserPassword")
        .filter(|value| !value.is_null())
    {
        record.insert("adminUserPassword".into(), password.clone());
    }
    if let Some(kms) = namespace.get("kmsKeyId").filter(|value| !value.is_null()) {
        record.insert("kmsKeyId".into(), kms.clone());
    }
    if let Some(retention) = retention {
        record.insert("retentionPeriod".into(), json!(retention));
    }
    record.insert(
        "tags".into(),
        Value::Object(tag_map(request, "tags")?.unwrap_or_default()),
    );
    let record = Value::Object(record);
    state.snapshots.insert(key, record.clone());
    Ok(snapshot_response(&record))
}

fn get_snapshot(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let owner = text(request, "ownerAccount")?;
    let local_account = crate::config::account_id().to_owned();
    let other_account = owner
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .is_some_and(|value| value != local_account);
    let name = snapshot_name_of(
        request,
        region,
        if other_account { owner.as_deref() } else { None },
    )?;
    let record = require_snapshot(state, name.as_deref(), region)?;
    if other_account
        && record.get("ownerAccount").and_then(Value::as_str) != owner.as_deref()
    {
        let name = name.unwrap_or_default();
        return Err(not_found(format!("The snapshot {name} was not found.")));
    }
    Ok(snapshot_response(&record))
}

fn timestamp_field(request: &Value, field: &str) -> Result<Option<i64>, LawsError> {
    let Some(value) = request.get(field).filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let Some(number) = value.as_f64() else {
        return Err(validation(format!("{field} must be a timestamp.")));
    };
    let millis = number * 1000.0;
    if !millis.is_finite() || millis < i64::MIN as f64 || millis >= 9_223_372_036_854_775_808.0 {
        return Err(validation(format!(
            "{field} is outside the timestamp range."
        )));
    }
    Ok(Some(millis.round() as i64))
}

fn list_snapshots(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let max_results = integer(request, "maxResults")?;
    let next_token = text(request, "nextToken")?;
    let namespace_name = text(request, "namespaceName")?;
    let namespace_arn = text(request, "namespaceArn")?;
    let owner_account = text(request, "ownerAccount")?;
    let start_time = timestamp_field(request, "startTime")?;
    let end_time = timestamp_field(request, "endTime")?;
    let prefix = format!("{region}::");
    let now = iso_now();
    let all: Vec<Value> = state
        .snapshots
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .filter(|entry| {
            let snapshot = entry.value();
            let name = snapshot.get("namespaceName").and_then(Value::as_str);
            if namespace_name
                .as_deref()
                .filter(|value| !value.is_empty())
                .is_some_and(|wanted| name != Some(wanted))
            {
                return false;
            }
            let arn = snapshot.get("namespaceArn").and_then(Value::as_str);
            if namespace_arn
                .as_deref()
                .filter(|value| !value.is_empty())
                .is_some_and(|wanted| arn != Some(wanted))
            {
                return false;
            }
            let snapshot_owner = snapshot.get("ownerAccount").and_then(Value::as_str);
            if owner_account
                .as_deref()
                .filter(|value| !value.is_empty())
                .is_some_and(|wanted| snapshot_owner != Some(wanted))
            {
                return false;
            }
            let created = snapshot
                .get("snapshotCreateEpochMillis")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if start_time.is_some_and(|start| created < start) {
                return false;
            }
            if end_time.is_some_and(|end| created > end) {
                return false;
            }
            true
        })
        .map(|entry| snapshot_node(entry.value(), now))
        .collect();
    let (page, token) = paginate(
        all,
        "snapshotName",
        max_results,
        next_token.as_deref(),
        "",
        "ValidationException",
        "Invalid nextToken.",
    )?;
    let mut response = Map::new();
    response.insert("snapshots".into(), Value::Array(page));
    if let Some(token) = token {
        response.insert("nextToken".into(), json!(token));
    }
    Ok(Value::Object(response))
}

fn require_available_snapshot(record: &Value) -> Result<(), LawsError> {
    if record.get("status").and_then(Value::as_str) != Some("AVAILABLE") {
        let name = record
            .get("snapshotName")
            .and_then(Value::as_str)
            .unwrap_or_default();
        return Err(conflict(format!(
            "The snapshot {name} is not available."
        )));
    }
    Ok(())
}

fn update_snapshot(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let name = validate_snapshot_name(text(request, "snapshotName")?.as_deref())?;
    let retention = integer(request, "retentionPeriod")?;
    let current = require_snapshot(state, Some(&name), region)?;
    require_available_snapshot(&current)?;
    let mut updated = current.as_object().cloned().unwrap_or_default();
    if let Some(retention) = retention {
        match validate_retention_period(Some(retention))? {
            Some(days) => {
                updated.insert("retentionPeriod".into(), json!(days));
            }
            None => {
                updated.remove("retentionPeriod");
            }
        }
        let updated = Value::Object(updated);
        state.snapshots.insert(region_key(region, &name), updated.clone());
        return Ok(snapshot_response(&updated));
    }
    Ok(snapshot_response(&current))
}

fn delete_snapshot(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let name = validate_snapshot_name(text(request, "snapshotName")?.as_deref())?;
    let deleted = require_snapshot(state, Some(&name), region)?;
    require_available_snapshot(&deleted)?;
    let _ = state.snapshots.remove(&region_key(region, &name));
    Ok(snapshot_response(&deleted))
}

fn restore_from_snapshot(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let manage = boolean(request, "manageAdminPassword")?;
    let secret_key = text(request, "adminPasswordSecretKmsKeyId")?;
    validate_managed_password(manage, None, secret_key.as_ref())?;
    let namespace_name = validate_namespace_name(text(request, "namespaceName")?.as_deref())?;
    let owner = text(request, "ownerAccount")?;
    let local_account = crate::config::account_id().to_owned();
    let shared = owner
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .is_some_and(|value| value != local_account);
    let snapshot_name = snapshot_name_of(
        request,
        region,
        if shared { owner.as_deref() } else { None },
    )?;
    let snapshot = require_snapshot(state, snapshot_name.as_deref(), region)?;
    require_available_snapshot(&snapshot)?;
    if let Some(owner) = owner.as_deref().filter(|value| !value.is_empty()) {
        if snapshot.get("ownerAccount").and_then(Value::as_str) != Some(owner) {
            let name = snapshot_name.unwrap_or_default();
            return Err(not_found(format!("The snapshot {name} was not found.")));
        }
    }
    let workgroup_name = validate_workgroup_name(text(request, "workgroupName")?.as_deref())?;
    let workgroup = require_workgroup(state, &workgroup_name, region)?;
    if workgroup.get("namespaceName").and_then(Value::as_str) != Some(namespace_name.as_str()) {
        return Err(validation(format!(
            "The workgroup {workgroup_name} does not belong to the namespace {namespace_name}."
        )));
    }
    require_namespace(state, &namespace_name, region)?;
    if manage == Some(true) {
        apply_namespace_update(
            state,
            &namespace_name,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(true),
            secret_key,
            region,
            false,
            true,
        )?;
    } else if let Some(password) = snapshot
        .get("adminUserPassword")
        .and_then(Value::as_str)
    {
        let admin_username = snapshot
            .get("adminUsername")
            .and_then(Value::as_str)
            .map(|value| value.to_owned());
        apply_namespace_update(
            state,
            &namespace_name,
            admin_username,
            Some(password.to_owned()),
            None,
            None,
            None,
            None,
            None,
            None,
            region,
            false,
            false,
        )?;
    } else {
        if let Some(mut namespace) =
            state.namespaces.get(&region_key(region, &namespace_name)).map(|entry| entry.value().clone())
        {
            if let Some(map) = namespace.as_object_mut() {
                map.insert("status".into(), json!("AVAILABLE"));
            }
            state
                .namespaces
                .insert(region_key(region, &namespace_name), namespace);
        }
    }
    let namespace = require_namespace(state, &namespace_name, region)?;
    Ok(json!({
        "namespace": namespace_node(&namespace),
        "ownerAccount": snapshot.get("ownerAccount").cloned().unwrap_or(Value::Null),
        "snapshotName": snapshot.get("snapshotName").cloned().unwrap_or(Value::Null)
    }))
}

// ---------------------------------------------------------------------------
// Table restore statuses
// ---------------------------------------------------------------------------

fn table_restore_node(record: &Value) -> Value {
    let mut node = Map::new();
    for field in [
        "message",
        "namespaceName",
        "newTableName",
        "snapshotName",
        "sourceDatabaseName",
        "sourceSchemaName",
        "sourceTableName",
        "status",
        "tableRestoreRequestId",
        "targetDatabaseName",
        "targetSchemaName",
        "workgroupName",
    ] {
        if let Some(value) = record.get(field).filter(|value| !value.is_null()) {
            node.insert(field.into(), value.clone());
        }
    }
    if let Some(progress) = record.get("progressInMegaBytes").filter(|v| !v.is_null()) {
        node.insert("progressInMegaBytes".into(), progress.clone());
    }
    if let Some(total) = record.get("totalDataInMegaBytes").filter(|v| !v.is_null()) {
        node.insert("totalDataInMegaBytes".into(), total.clone());
    }
    if let Some(millis) = record.get("requestTimeMillis").and_then(Value::as_i64) {
        node.insert("requestTime".into(), json!(millis as f64 / 1000.0));
    }
    Value::Object(node)
}

pub(crate) fn require_text_field(
    request: &Value,
    field: &str,
) -> Result<String, LawsError> {
    let Some(value) = text(request, field)? else {
        return Err(validation(format!("{field} is required.")));
    };
    if value.trim().is_empty() {
        return Err(validation(format!("{field} is required.")));
    }
    Ok(value)
}

fn restore_table_from_snapshot(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let namespace_name = require_text_field(request, "namespaceName")?;
    let workgroup_name = require_text_field(request, "workgroupName")?;
    let snapshot_name = require_text_field(request, "snapshotName")?;
    let source_database = require_text_field(request, "sourceDatabaseName")?;
    let source_schema = blank_to_none(text(request, "sourceSchemaName")?)
        .unwrap_or_else(|| "public".to_owned());
    let source_table = require_text_field(request, "sourceTableName")?;
    let target_database = blank_to_none(text(request, "targetDatabaseName")?)
        .unwrap_or_else(|| source_database.clone());
    let target_schema = blank_to_none(text(request, "targetSchemaName")?)
        .unwrap_or_else(|| source_schema.clone());
    let new_table = require_text_field(request, "newTableName")?;
    let case_sensitive = boolean(request, "activateCaseSensitiveIdentifier")?.unwrap_or(false);
    let snapshot = require_snapshot(state, Some(&snapshot_name), region)?;
    require_available_snapshot(&snapshot)?;
    if snapshot.get("namespaceName").and_then(Value::as_str) != Some(namespace_name.as_str()) {
        return Err(not_found(format!(
            "The snapshot {snapshot_name} was not found."
        )));
    }
    let namespace = require_namespace(state, &namespace_name, region)?;
    let workgroup = require_workgroup(state, &workgroup_name, region)?;
    if workgroup.get("namespaceName").and_then(Value::as_str) != Some(namespace_name.as_str()) {
        return Err(validation(format!(
            "The workgroup {workgroup_name} does not belong to the namespace {namespace_name}."
        )));
    }
    let fold = |value: &str| {
        if case_sensitive {
            value.to_owned()
        } else {
            value.to_lowercase()
        }
    };
    let db_name = namespace
        .get("dbName")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_DB_NAME);
    if fold(&source_database) != fold(db_name) {
        return Err(validation(format!(
            "The database {source_database} does not exist in the snapshot."
        )));
    }
    if fold(&target_database) != fold(db_name) {
        return Err(validation(format!(
            "The database {target_database} does not exist."
        )));
    }
    let request_id = Uuid::new_v4().to_string();
    let now = iso_now();
    let record = json!({
        "tableRestoreRequestId": request_id,
        "namespaceName": namespace_name,
        "workgroupName": workgroup_name,
        "snapshotName": snapshot_name,
        "sourceDatabaseName": source_database,
        "sourceSchemaName": source_schema,
        "sourceTableName": source_table,
        "targetDatabaseName": target_database,
        "targetSchemaName": target_schema,
        "newTableName": new_table,
        "requestTimeMillis": now.timestamp_millis(),
        "totalDataInMegaBytes": 0,
        "progressInMegaBytes": 0,
        "status": "SUCCEEDED"
    });
    state
        .table_restores
        .insert(region_key(region, &request_id), record.clone());
    let mut accepted = table_restore_node(&record);
    if let Some(map) = accepted.as_object_mut() {
        map.insert("status".into(), json!("PENDING"));
    }
    Ok(json!({"tableRestoreStatus": accepted}))
}

fn get_table_restore_status(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let id = require_text_field(request, "tableRestoreRequestId")?;
    let key = region_key(region, &id);
    let Some(record) = state
        .table_restores
        .get(&key)
        .map(|entry| entry.value().clone())
    else {
        return Err(not_found(format!(
            "The table restore request {id} was not found."
        )));
    };
    let workgroup = record
        .get("workgroupName")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if state
        .workgroups
        .get(&region_key(region, workgroup))
        .is_none()
    {
        return Err(not_found(format!(
            "The table restore request {id} was not found."
        )));
    }
    Ok(json!({"tableRestoreStatus": table_restore_node(&record)}))
}

fn list_table_restore_status(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let max_results = integer(request, "maxResults")?;
    let next_token = text(request, "nextToken")?;
    let namespace_name = text(request, "namespaceName")?;
    let workgroup_name = text(request, "workgroupName")?;
    let prefix = format!("{region}::");
    let mut all: Vec<Value> = state
        .table_restores
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .filter(|entry| {
            let record = entry.value();
            let namespace = record.get("namespaceName").and_then(Value::as_str);
            if namespace_name.as_deref().is_some_and(|wanted| namespace != Some(wanted)) {
                return false;
            }
            let workgroup = record.get("workgroupName").and_then(Value::as_str);
            if workgroup_name.as_deref().is_some_and(|wanted| workgroup != Some(wanted)) {
                return false;
            }
            let workgroup = workgroup.unwrap_or_default();
            state.workgroups.get(&region_key(region, workgroup)).is_some()
        })
        .map(|entry| entry.value().clone())
        .collect();
    all.sort_by(|left, right| {
        let left_time = left.get("requestTimeMillis").and_then(Value::as_i64).unwrap_or(0);
        let right_time = right.get("requestTimeMillis").and_then(Value::as_i64).unwrap_or(0);
        left_time.cmp(&right_time).then_with(|| {
            let left_id = left.get("tableRestoreRequestId").and_then(Value::as_str).unwrap_or("");
            let right_id = right.get("tableRestoreRequestId").and_then(Value::as_str).unwrap_or("");
            left_id.cmp(right_id)
        })
    });
    let nodes: Vec<Value> = all.iter().map(table_restore_node).collect();
    let (page, token) = paginate(
        nodes,
        "tableRestoreRequestId",
        max_results,
        next_token.as_deref(),
        TABLE_RESTORE_TOKEN_NAMESPACE,
        "InvalidPaginationException",
        "Invalid nextToken.",
    )?;
    let mut response = Map::new();
    response.insert("tableRestoreStatuses".into(), Value::Array(page));
    if let Some(token) = token {
        response.insert("nextToken".into(), json!(token));
    }
    Ok(Value::Object(response))
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

fn resolve_workgroup(
    state: &RedshiftServerlessState,
    name_or_arn: Option<&str>,
    region: &str,
) -> Result<Value, LawsError> {
    let Some(value) = name_or_arn else {
        return Err(validation("workgroupName is required."));
    };
    if value.trim().is_empty() {
        return Err(validation("workgroupName is required."));
    }
    let prefix = format!("{region}::");
    if value.starts_with("arn:") {
        let found = state
            .workgroups
            .iter()
            .filter(|entry| entry.key().starts_with(&prefix))
            .map(|entry| entry.value().clone())
            .find(|record| record.get("workgroupArn").and_then(Value::as_str) == Some(value));
        return found.ok_or_else(|| not_found(format!("The workgroup {value} was not found.")));
    }
    let name = validate_workgroup_name(Some(value))?;
    require_workgroup(state, &name, region)
}

fn get_credentials(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let workgroup_name = text(request, "workgroupName")?;
    let custom_domain = text(request, "customDomainName")?;
    if workgroup_name.is_some() && custom_domain.is_some() {
        return Err(validation(
            "workgroupName and customDomainName cannot both be specified.",
        ));
    }
    if workgroup_name.is_none() && custom_domain.is_none() {
        return Err(validation(
            "The custom domain name or the workgroup name must be included in the request.",
        ));
    }
    let resolved_workgroup_name = if let Some(domain) = custom_domain {
        match super::redshift_serverless_extras::find_custom_domain_workgroup(state, &domain, region) {
            Some(name) => Some(name),
            None => {
                return Err(not_found(format!(
                    "The custom domain {domain} was not found."
                )))
            }
        }
    } else {
        workgroup_name
    };
    let workgroup = resolve_workgroup(state, resolved_workgroup_name.as_deref(), region)?;
    let namespace_name = workgroup
        .get("namespaceName")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let namespace = require_namespace(state, namespace_name, region)?;
    let db_name = namespace
        .get("dbName")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_DB_NAME);
    if let Some(requested) = text(request, "dbName")? {
        if requested != db_name {
            return Err(validation(format!(
                "dbName must be {db_name}, the only database in this workgroup."
            )));
        }
    }
    let duration = integer(request, "durationSeconds")?.unwrap_or(DEFAULT_CREDENTIAL_DURATION);
    if !(MIN_CREDENTIAL_DURATION..=MAX_CREDENTIAL_DURATION).contains(&duration) {
        return Err(validation(
            "durationSeconds must be between 900 and 3600.",
        ));
    }
    let expires_at = Utc::now().timestamp() + duration;
    Ok(json!({
        "dbUser": "IAMR:floci",
        "dbPassword": random_password(),
        "expiration": expires_at,
        "nextRefreshTime": expires_at
    }))
}

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

fn require_resource_arn(value: Option<&str>) -> Result<String, LawsError> {
    let Some(value) = value else {
        return Err(validation("resourceArn is required."));
    };
    if value.trim().is_empty() {
        return Err(validation("resourceArn is required."));
    }
    Ok(value.to_owned())
}

fn find_by_arn(
    state: &RedshiftServerlessState,
    arn: &str,
    region: &str,
) -> Option<(MapKind, String, Value)> {
    let prefix = format!("{region}::");
    for (kind, map, field) in [
        (MapKind::Namespace, &state.namespaces, "namespaceArn"),
        (MapKind::Workgroup, &state.workgroups, "workgroupArn"),
        (MapKind::Snapshot, &state.snapshots, "snapshotArn"),
    ] {
        for entry in map.iter() {
            if !entry.key().starts_with(&prefix) {
                continue;
            }
            if entry.value().get(field).and_then(Value::as_str) == Some(arn) {
                return Some((kind, entry.key().clone(), entry.value().clone()));
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
enum MapKind {
    Namespace,
    Workgroup,
    Snapshot,
}

fn tags_node(tags: Map<String, Value>) -> Value {
    let mut ordered: BTreeMap<String, Value> = BTreeMap::new();
    for (key, value) in tags {
        ordered.insert(key, value);
    }
    Value::Array(
        ordered
            .into_iter()
            .map(|(key, value)| json!({"key": key, "value": value}))
            .collect(),
    )
}

fn list_tags_for_resource(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let arn = require_resource_arn(text(request, "resourceArn")?.as_deref())?;
    let Some((_, _, record)) = find_by_arn(state, &arn, region) else {
        return Err(not_found(format!("The resource {arn} was not found.")));
    };
    Ok(json!({"tags": tags_node(record_tags(&record))}))
}

fn retag(
    state: &RedshiftServerlessState,
    arn: &str,
    region: &str,
    change: impl FnOnce(&mut Map<String, Value>),
) -> Result<Map<String, Value>, LawsError> {
    let Some((kind, key, record)) = find_by_arn(state, arn, region) else {
        return Err(not_found(format!("The resource {arn} was not found.")));
    };
    let mut tags = record_tags(&record);
    change(&mut tags);
    let mut updated = record;
    set_tags(&mut updated, tags.clone());
    match kind {
        MapKind::Namespace => state.namespaces.insert(key, updated),
        MapKind::Workgroup => state.workgroups.insert(key, updated),
        MapKind::Snapshot => state.snapshots.insert(key, updated),
    };
    Ok(tags)
}

fn tag_resource(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let arn = require_resource_arn(text(request, "resourceArn")?.as_deref())?;
    let tags = tag_map(request, "tags")?.unwrap_or_default();
    retag(state, &arn, region, |existing| {
        for (key, value) in tags {
            existing.insert(key, value);
        }
    })?;
    Ok(json!({}))
}

fn untag_resource(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let arn = require_resource_arn(text(request, "resourceArn")?.as_deref())?;
    if find_by_arn(state, &arn, region).is_none() {
        return Err(not_found(format!("The resource {arn} was not found.")));
    }
    let Some(keys) = string_list(request, "tagKeys")? else {
        return Err(validation("tagKeys is required."));
    };
    retag(state, &arn, region, |existing| {
        for key in keys {
            existing.remove(&key);
        }
    })?;
    Ok(json!({}))
}


#[cfg(test)]
pub(crate) fn handle_request_sync_for_test(
    state: &RedshiftServerlessState,
    action: &str,
    request: Value,
) -> Value {
    let region = "us-east-1";
    let result = match action {
        "CreateNamespace" => create_namespace(state, &request, region),
        "CreateWorkgroup" => create_workgroup(state, &request, region),
        "CreateSnapshot" => create_snapshot(state, &request, region),
        "DeleteSnapshot" => delete_snapshot(state, &request, region),
        "DeleteWorkgroup" => delete_workgroup(state, &request, region),
        "GetCredentials" => get_credentials(state, &request, region),
        _ => Err(validation("unknown action")),
    };
    result.unwrap()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> RedshiftServerlessState {
        RedshiftServerlessState::new(&None)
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

    fn created_namespace(state: &RedshiftServerlessState, name: &str) -> Value {
        call_action(state, "CreateNamespace", json!({
            "namespaceName": name,
            "adminUsername": "smokeadmin",
            "adminUserPassword": "SuperSecret123!",
            "dbName": "dev"
        }))
    }

    fn call_action(
        state: &RedshiftServerlessState,
        action: &str,
        request: Value,
    ) -> Value {
        let region = "us-east-1";
        let result = match action {
            "CreateNamespace" => create_namespace(state, &request, region),
            "GetNamespace" => get_namespace(state, &request, region),
            "ListNamespaces" => list_namespaces(state, &request, region),
            "UpdateNamespace" => update_namespace(state, &request, region),
            "DeleteNamespace" => delete_namespace(state, &request, region),
            "CreateWorkgroup" => create_workgroup(state, &request, region),
            "GetWorkgroup" => get_workgroup(state, &request, region),
            "ListWorkgroups" => list_workgroups(state, &request, region),
            "UpdateWorkgroup" => update_workgroup(state, &request, region),
            "DeleteWorkgroup" => delete_workgroup(state, &request, region),
            "CreateSnapshot" => create_snapshot(state, &request, region),
            "GetSnapshot" => get_snapshot(state, &request, region),
            "ListSnapshots" => list_snapshots(state, &request, region),
            "UpdateSnapshot" => update_snapshot(state, &request, region),
            "DeleteSnapshot" => delete_snapshot(state, &request, region),
            "RestoreFromSnapshot" => restore_from_snapshot(state, &request, region),
            "RestoreTableFromSnapshot" => restore_table_from_snapshot(state, &request, region),
            "GetTableRestoreStatus" => get_table_restore_status(state, &request, region),
            "ListTableRestoreStatus" => list_table_restore_status(state, &request, region),
            "GetCredentials" => get_credentials(state, &request, region),
            "ListTagsForResource" => list_tags_for_resource(state, &request, region),
            "TagResource" => tag_resource(state, &request, region),
            "UntagResource" => untag_resource(state, &request, region),
            _ => Err(validation("unknown action")),
        };
        result.unwrap()
    }

    #[test]
    fn namespace_and_workgroup_lifecycle() {
        let state = fresh();
        let created = created_namespace(&state, "ns-one");
        assert_eq!(created["namespace"]["status"], "AVAILABLE");
        assert_eq!(created["namespace"]["dbName"], "dev");
        assert_eq!(created["namespace"]["kmsKeyId"], AWS_OWNED_KMS_KEY);
        assert!(created["namespace"]["namespaceArn"]
            .as_str()
            .unwrap()
            .starts_with("arn:aws:redshift-serverless:us-east-1:"));
        assert!(created["namespace"].get("adminUserPassword").is_none());

        let workgroup = call_action(
            &state,
            "CreateWorkgroup",
            json!({"workgroupName": "wg-one", "namespaceName": "ns-one"}),
        );
        assert_eq!(workgroup["workgroup"]["status"], "AVAILABLE");
        assert_eq!(workgroup["workgroup"]["baseCapacity"], 128);
        assert_eq!(workgroup["workgroup"]["port"], 5439);
        assert_eq!(workgroup["workgroup"]["trackName"], "current");
        assert_eq!(workgroup["workgroup"]["ipAddressType"], "ipv4");
        assert_eq!(workgroup["workgroup"]["pricePerformanceTarget"]["status"], "DISABLED");
        assert!(workgroup["workgroup"]["endpoint"]["address"].is_string());

        // AC-2: duplicate workgroup name.
        let duplicate = create_workgroup(
            &state,
            &json!({"workgroupName": "wg-one", "namespaceName": "ns-one"}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(error_code(&duplicate), ("ConflictException", 400));
        assert_eq!(
            error_message(duplicate),
            "The workgroup wg-one already exists."
        );

        // AC-1: namespace with workgroup cannot be deleted.
        let conflict_error = delete_namespace(
            &state,
            &json!({"namespaceName": "ns-one"}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(error_code(&conflict_error), ("ConflictException", 400));
        assert_eq!(
            error_message(conflict_error),
            "The namespace ns-one still has a workgroup. Delete the workgroup first."
        );
        let still_there = call_action(&state, "GetNamespace", json!({"namespaceName": "ns-one"}));
        assert_eq!(still_there["namespace"]["status"], "AVAILABLE");
        let still_workgroup =
            call_action(&state, "GetWorkgroup", json!({"workgroupName": "wg-one"}));
        assert_eq!(still_workgroup["workgroup"]["status"], "AVAILABLE");

        // Deleting the workgroup first lets the namespace go.
        let deleted_wg =
            call_action(&state, "DeleteWorkgroup", json!({"workgroupName": "wg-one"}));
        assert_eq!(deleted_wg["workgroup"]["status"], "DELETING");
        let deleted_ns =
            call_action(&state, "DeleteNamespace", json!({"namespaceName": "ns-one"}));
        assert_eq!(deleted_ns["namespace"]["status"], "DELETING");
    }

    #[test]
    fn update_rules_and_pagination() {
        let state = fresh();
        created_namespace(&state, "ns-pa");
        created_namespace(&state, "ns-pb");
        created_namespace(&state, "ns-pc");
        let page = call_action(&state, "ListNamespaces", json!({"maxResults": 2}));
        assert_eq!(page["namespaces"].as_array().unwrap().len(), 2);
        let token = page["nextToken"].as_str().unwrap().to_owned();
        let next = call_action(
            &state,
            "ListNamespaces",
            json!({"maxResults": 2, "nextToken": token}),
        );
        assert_eq!(next["namespaces"].as_array().unwrap().len(), 1);
        assert!(next.get("nextToken").is_none());
        let bad = list_namespaces(&state, &json!({"maxResults": 0}), "us-east-1").unwrap_err();
        assert_eq!(error_code(&bad), ("ValidationException", 400));
        assert_eq!(error_message(bad), "maxResults must be between 1 and 100");
        let bad_token =
            list_namespaces(&state, &json!({"nextToken": "bogus"}), "us-east-1").unwrap_err();
        assert_eq!(error_message(bad_token), "Invalid nextToken.");

        let updated = call_action(
            &state,
            "UpdateNamespace",
            json!({
                "namespaceName": "ns-pa",
                "adminUsername": "bob",
                "defaultIamRoleArn": "arn:aws:iam::1:role/r",
                "iamRoles": ["arn:aws:iam::1:role/a"],
                "logExports": ["userlog"]
            }),
        );
        assert_eq!(updated["namespace"]["adminUsername"], "bob");
        assert_eq!(updated["namespace"]["logExports"], json!(["userlog"]));
        let bad_role = update_namespace(
            &state,
            &json!({"namespaceName": "ns-pa", "logExports": ["bogus"]}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(
            error_message(bad_role),
            "logExports must contain only useractivitylog, userlog, and connectionlog."
        );

        let managed = call_action(
            &state,
            "CreateNamespace",
            json!({"namespaceName": "ns-managed", "manageAdminPassword": true}),
        );
        assert_eq!(managed["namespace"]["adminUsername"], "admin");
        let secret_arn = managed["namespace"]["adminPasswordSecretArn"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(secret_arn.starts_with("arn:aws:secretsmanager:us-east-1:"));
        let blocked = update_namespace(
            &state,
            &json!({"namespaceName": "ns-managed", "adminUserPassword": "newpass"}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(
            error_message(blocked),
            "adminUserPassword cannot be supplied while admin credentials are managed."
        );
        let disabled = update_namespace(
            &state,
            &json!({"namespaceName": "ns-managed", "manageAdminPassword": false}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(
            error_message(disabled),
            "adminUserPassword is required when disabling managed admin credentials."
        );
        let ok = call_action(
            &state,
            "UpdateNamespace",
            json!({"namespaceName": "ns-managed", "manageAdminPassword": false, "adminUserPassword": "plainpass123"}),
        );
        assert!(ok["namespace"].get("adminPasswordSecretArn").is_none());

        let wg = call_action(
            &state,
            "CreateWorkgroup",
            json!({
                "workgroupName": "wg-pa",
                "namespaceName": "ns-pa",
                "baseCapacity": 256,
                "port": 5440,
                "trackName": "current",
                "pricePerformanceTarget": {"status": "ENABLED", "level": 4}
            }),
        );
        assert_eq!(wg["workgroup"]["baseCapacity"], 256);
        let updated_wg = call_action(
            &state,
            "UpdateWorkgroup",
            json!({"workgroupName": "wg-pa", "trackName": "trailing"}),
        );
        assert_eq!(updated_wg["workgroup"]["trackName"], "current");
        assert_eq!(updated_wg["workgroup"]["pendingTrackName"], "trailing");
        let bad_port = update_workgroup(
            &state,
            &json!({"workgroupName": "wg-pa", "port": 1}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(
            error_message(bad_port),
            "port must be in the range 5431-5455 or 8191-8215."
        );
    }

    #[test]
    fn snapshot_restore_and_table_restore_statuses() {
        let state = fresh();
        created_namespace(&state, "ns-snap");
        call_action(
            &state,
            "CreateWorkgroup",
            json!({"workgroupName": "wg-snap", "namespaceName": "ns-snap"}),
        );
        let snapshot = call_action(
            &state,
            "CreateSnapshot",
            json!({"snapshotName": "snap-one", "namespaceName": "ns-snap", "retentionPeriod": 10}),
        );
        assert_eq!(snapshot["snapshot"]["status"], "AVAILABLE");
        assert_eq!(snapshot["snapshot"]["snapshotRetentionPeriod"], 10);
        assert_eq!(snapshot["snapshot"]["snapshotRemainingDays"], 10);
        assert!(snapshot["snapshot"].get("adminUserPassword").is_none());

        let restored = call_action(
            &state,
            "RestoreFromSnapshot",
            json!({"namespaceName": "ns-snap", "workgroupName": "wg-snap", "snapshotName": "snap-one"}),
        );
        assert_eq!(restored["namespace"]["namespaceName"], "ns-snap");
        assert_eq!(restored["snapshotName"], "snap-one");
        assert_eq!(restored["ownerAccount"], "000000000000");
        let missing = restore_from_snapshot(
            &state,
            &json!({"namespaceName": "ns-snap", "workgroupName": "missing", "snapshotName": "snap-one"}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(error_code(&missing), ("ResourceNotFoundException", 400));
        assert_eq!(
            error_message(missing),
            "The workgroup missing was not found."
        );

        let updated = call_action(
            &state,
            "UpdateSnapshot",
            json!({"snapshotName": "snap-one", "retentionPeriod": -1}),
        );
        assert!(updated["snapshot"].get("snapshotRetentionPeriod").is_none());
        let table = call_action(
            &state,
            "RestoreTableFromSnapshot",
            json!({
                "namespaceName": "ns-snap",
                "workgroupName": "wg-snap",
                "snapshotName": "snap-one",
                "sourceDatabaseName": "dev",
                "sourceTableName": "orders",
                "newTableName": "orders_copy"
            }),
        );
        assert_eq!(table["tableRestoreStatus"]["status"], "PENDING");
        let table_id = table["tableRestoreStatus"]["tableRestoreRequestId"]
            .as_str()
            .unwrap()
            .to_owned();
        let status = call_action(
            &state,
            "GetTableRestoreStatus",
            json!({"tableRestoreRequestId": table_id}),
        );
        assert_eq!(status["tableRestoreStatus"]["status"], "SUCCEEDED");
        assert_eq!(
            status["tableRestoreStatus"]["targetDatabaseName"],
            "dev"
        );
        let listed = call_action(&state, "ListTableRestoreStatus", json!({}));
        assert_eq!(
            listed["tableRestoreStatuses"].as_array().unwrap().len(),
            1
        );

        call_action(
            &state,
            "DeleteSnapshot",
            json!({"snapshotName": "snap-one"}),
        );
        let gone = get_snapshot(&state, &json!({"snapshotName": "snap-one"}), "us-east-1").unwrap_err();
        assert_eq!(error_message(gone), "The snapshot snap-one was not found.");
    }

    #[test]
    fn credentials_and_tags() {
        let state = fresh();
        let ns = created_namespace(&state, "ns-cred");
        let ns_arn = ns["namespace"]["namespaceArn"].as_str().unwrap().to_owned();
        let wg = call_action(
            &state,
            "CreateWorkgroup",
            json!({"workgroupName": "wg-cred", "namespaceName": "ns-cred"}),
        );
        let wg_arn = wg["workgroup"]["workgroupArn"].as_str().unwrap().to_owned();
        let before = Utc::now().timestamp();
        let cred = call_action(
            &state,
            "GetCredentials",
            json!({"workgroupName": "wg-cred", "durationSeconds": 900}),
        );
        let expires = cred["expiration"].as_i64().unwrap();
        assert!((before + 900..=before + 905).contains(&expires), "expires={expires}");
        assert_eq!(cred["expiration"], cred["nextRefreshTime"]);
        assert_eq!(cred["dbUser"], "IAMR:floci");
        assert!(!cred["dbPassword"].as_str().unwrap().is_empty());
        let bad = get_credentials(
            &state,
            &json!({"workgroupName": "wg-cred", "durationSeconds": 899}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(error_code(&bad), ("ValidationException", 400));
        assert_eq!(
            error_message(bad),
            "durationSeconds must be between 900 and 3600."
        );
        let bad_db = get_credentials(
            &state,
            &json!({"workgroupName": "wg-cred", "dbName": "other"}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(
            error_message(bad_db),
            "dbName must be dev, the only database in this workgroup."
        );
        let both = get_credentials(
            &state,
            &json!({"workgroupName": "wg-cred", "customDomainName": "a.example.com"}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(
            error_message(both),
            "workgroupName and customDomainName cannot both be specified."
        );
        let neither = get_credentials(&state, &json!({}), "us-east-1").unwrap_err();
        assert_eq!(
            error_message(neither),
            "The custom domain name or the workgroup name must be included in the request."
        );

        call_action(
            &state,
            "TagResource",
            json!({"resourceArn": ns_arn, "tags": [{"key": "env", "value": "dev"}]}),
        );
        call_action(
            &state,
            "TagResource",
            json!({"resourceArn": wg_arn, "tags": [{"key": "env", "value": "stag"}]}),
        );
        let tags = call_action(&state, "ListTagsForResource", json!({"resourceArn": ns_arn}));
        assert_eq!(tags["tags"], json!([{"key": "env", "value": "dev"}]));
        let wg_tags = call_action(&state, "ListTagsForResource", json!({"resourceArn": wg_arn}));
        assert_eq!(wg_tags["tags"], json!([{"key": "env", "value": "stag"}]));
        call_action(
            &state,
            "UntagResource",
            json!({"resourceArn": ns_arn, "tagKeys": ["env"]}),
        );
        let empty = call_action(&state, "ListTagsForResource", json!({"resourceArn": ns_arn}));
        assert_eq!(empty["tags"], json!([]));
        let missing = list_tags_for_resource(
            &state,
            &json!({"resourceArn": "arn:aws:redshift-serverless:us-east-1:000000000000:namespace/nope"}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(error_code(&missing), ("ResourceNotFoundException", 400));
    }

    #[test]
    fn admin_password_is_never_returned() {
        let state = fresh();
        let password = "SuperSecret123!";
        let responses = vec![
            call_action(
                &state,
                "CreateNamespace",
                json!({"namespaceName": "ns-secret", "adminUserPassword": password}),
            ),
            call_action(&state, "GetNamespace", json!({"namespaceName": "ns-secret"})),
            call_action(&state, "ListNamespaces", json!({})),
            call_action(
                &state,
                "UpdateNamespace",
                json!({"namespaceName": "ns-secret", "adminUsername": "renamed"}),
            ),
            call_action(
                &state,
                "CreateWorkgroup",
                json!({"workgroupName": "wg-secret", "namespaceName": "ns-secret"}),
            ),
            call_action(
                &state,
                "CreateSnapshot",
                json!({"snapshotName": "snap-secret", "namespaceName": "ns-secret"}),
            ),
            call_action(
                &state,
                "GetSnapshot",
                json!({"snapshotName": "snap-secret"}),
            ),
            call_action(&state, "ListSnapshots", json!({})),
            call_action(
                &state,
                "GetCredentials",
                json!({"workgroupName": "wg-secret"}),
            ),
            call_action(
                &state,
                "DeleteSnapshot",
                json!({"snapshotName": "snap-secret"}),
            ),
            call_action(
                &state,
                "DeleteWorkgroup",
                json!({"workgroupName": "wg-secret"}),
            ),
            call_action(&state, "DeleteNamespace", json!({"namespaceName": "ns-secret"})),
        ];
        for response in &responses {
            let text = serde_json::to_string(response).unwrap();
            assert!(!text.contains(password), "leaked password in {text}");
            assert!(!text.contains("adminUserPassword"), "leaked field in {text}");
        }
        // Managed password generation is also never returned.
        let managed = call_action(
            &state,
            "CreateNamespace",
            json!({"namespaceName": "ns-managed-secret", "manageAdminPassword": true}),
        );
        let stored = state
            .namespaces
            .get("us-east-1::ns-managed-secret")
            .unwrap()
            .value()
            .clone();
        let generated = stored["adminUserPassword"].as_str().unwrap().to_owned();
        let text = serde_json::to_string(&managed).unwrap();
        assert!(!text.contains(&generated));
        assert!(!text.contains("adminUserPassword"));
        let list = call_action(&state, "ListNamespaces", json!({}));
        assert!(!serde_json::to_string(&list).unwrap().contains(&generated));
    }
}
