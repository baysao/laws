//! Redshift Serverless extras (01-33): usage limits, resource policies, tracks, reservations,
//! endpoint access, custom domains, snapshot copy configurations and scheduled actions.
//!
//! Metadata only: schedules and copies are stored and computed, never fired.

use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;

use chrono::{DateTime, Datelike, NaiveDate, Timelike, Utc, Weekday};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::redshift_serverless::{
    build_arn, conflict, integer, iso_millis, not_found, paginate, region_key,
    snapshot_name_from_arn, string_list, text, validate_snapshot_name, validation,
    RedshiftServerlessState,
};
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};

const TRACK_NAMES: &[&str] = &["current", "trailing"];
const USAGE_TYPES: &[&str] = &["serverless-compute", "cross-region-datasharing"];
const PERIODS: &[&str] = &["daily", "weekly", "monthly"];
const BREACH_ACTIONS: &[&str] = &["log", "emit-metric", "deactivate"];
const DEFAULT_PERIOD: &str = "monthly";
const DEFAULT_BREACH_ACTION: &str = "log";
const MAX_RETENTION_DAYS: i64 = 3653;
const MAX_CRON_YEAR: i32 = 2199;
const MIN_CRON_SPACING_MILLIS: i64 = 3_600_000;
const SPACING_HORIZON_MILLIS: i64 = 400 * 86_400_000;

const EXTRA_ACTIONS: &[&str] = &[
    "PutResourcePolicy",
    "GetResourcePolicy",
    "DeleteResourcePolicy",
    "GetTrack",
    "ListTracks",
    "ListManagedWorkgroups",
    "ListReservations",
    "ListReservationOfferings",
    "GetReservation",
    "GetReservationOffering",
    "CreateReservation",
    "CreateEndpointAccess",
    "GetEndpointAccess",
    "ListEndpointAccess",
    "UpdateEndpointAccess",
    "DeleteEndpointAccess",
    "CreateCustomDomainAssociation",
    "GetCustomDomainAssociation",
    "ListCustomDomainAssociations",
    "UpdateCustomDomainAssociation",
    "DeleteCustomDomainAssociation",
    "CreateSnapshotCopyConfiguration",
    "ListSnapshotCopyConfigurations",
    "UpdateSnapshotCopyConfiguration",
    "DeleteSnapshotCopyConfiguration",
    "CreateScheduledAction",
    "GetScheduledAction",
    "ListScheduledActions",
    "UpdateScheduledAction",
    "DeleteScheduledAction",
    "CreateUsageLimit",
    "GetUsageLimit",
    "ListUsageLimits",
    "UpdateUsageLimit",
    "DeleteUsageLimit",
];

pub(crate) const FLOCI_HANDLER_ACTIONS: &[&str] = &[
    "CreateCustomDomainAssociation",
    "CreateEndpointAccess",
    "CreateNamespace",
    "CreateReservation",
    "CreateScheduledAction",
    "CreateSnapshot",
    "CreateSnapshotCopyConfiguration",
    "CreateUsageLimit",
    "CreateWorkgroup",
    "DeleteCustomDomainAssociation",
    "DeleteEndpointAccess",
    "DeleteNamespace",
    "DeleteResourcePolicy",
    "DeleteScheduledAction",
    "DeleteSnapshot",
    "DeleteSnapshotCopyConfiguration",
    "DeleteUsageLimit",
    "DeleteWorkgroup",
    "GetCredentials",
    "GetCustomDomainAssociation",
    "GetEndpointAccess",
    "GetNamespace",
    "GetReservation",
    "GetReservationOffering",
    "GetResourcePolicy",
    "GetScheduledAction",
    "GetSnapshot",
    "GetTableRestoreStatus",
    "GetTrack",
    "GetUsageLimit",
    "GetWorkgroup",
    "ListCustomDomainAssociations",
    "ListEndpointAccess",
    "ListManagedWorkgroups",
    "ListNamespaces",
    "ListReservationOfferings",
    "ListReservations",
    "ListScheduledActions",
    "ListSnapshotCopyConfigurations",
    "ListSnapshots",
    "ListTableRestoreStatus",
    "ListTagsForResource",
    "ListTracks",
    "ListUsageLimits",
    "ListWorkgroups",
    "PutResourcePolicy",
    "RestoreFromSnapshot",
    "RestoreTableFromSnapshot",
    "TagResource",
    "UntagResource",
    "UpdateCustomDomainAssociation",
    "UpdateEndpointAccess",
    "UpdateNamespace",
    "UpdateScheduledAction",
    "UpdateSnapshot",
    "UpdateSnapshotCopyConfiguration",
    "UpdateUsageLimit",
    "UpdateWorkgroup",
];

pub struct RedshiftServerlessExtrasState {
    pub(crate) usage_limits: PersistedDashMap<Value>,
    pub(crate) resource_policies: PersistedDashMap<Value>,
    pub(crate) endpoints: PersistedDashMap<Value>,
    pub(crate) custom_domains: PersistedDashMap<Value>,
    pub(crate) snapshot_copies: PersistedDashMap<Value>,
    pub(crate) scheduled_actions: PersistedDashMap<Value>,
    pub(crate) turn: Mutex<()>,
}

impl RedshiftServerlessExtrasState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            usage_limits: PersistedDashMap::new("redshift_serverless_usage_limits", db),
            resource_policies: PersistedDashMap::new("redshift_serverless_resource_policies", db),
            endpoints: PersistedDashMap::new("redshift_serverless_endpoints", db),
            custom_domains: PersistedDashMap::new("redshift_serverless_custom_domains", db),
            snapshot_copies: PersistedDashMap::new("redshift_serverless_snapshot_copies", db),
            scheduled_actions: PersistedDashMap::new("redshift_serverless_scheduled_actions", db),
            turn: Mutex::new(()),
        }
    }
}

use std::sync::Arc;

// ---------------------------------------------------------------------------
// Lookup helpers
// ---------------------------------------------------------------------------

fn find_namespace(state: &RedshiftServerlessState, name: &str, region: &str) -> Option<Value> {
    let key = region_key(region, name);
    state
        .namespaces
        .get(&key)
        .map(|entry| entry.value().clone())
}

fn find_workgroup(state: &RedshiftServerlessState, name: &str, region: &str) -> Option<Value> {
    let key = region_key(region, name);
    state
        .workgroups
        .get(&key)
        .map(|entry| entry.value().clone())
}

fn workgroup_id(record: &Value) -> Option<String> {
    record
        .get("workgroupId")
        .and_then(Value::as_str)
        .map(|value| value.to_owned())
}

fn namespace_id(record: &Value) -> Option<String> {
    record
        .get("namespaceId")
        .and_then(Value::as_str)
        .map(|value| value.to_owned())
}

fn field_str(record: &Value, field: &str) -> Option<String> {
    record
        .get(field)
        .filter(|value| !value.is_null())
        .and_then(Value::as_str)
        .map(|value| value.to_owned())
}

fn field_i64(record: &Value, field: &str) -> Option<i64> {
    record.get(field).and_then(Value::as_i64)
}

fn hex(length: usize) -> String {
    let raw = Uuid::new_v4().simple().to_string();
    raw[..length.min(raw.len())].to_owned()
}

fn require_namespace(
    state: &RedshiftServerlessState,
    name: &str,
    region: &str,
) -> Result<Value, LawsError> {
    find_namespace(state, name, region)
        .ok_or_else(|| not_found(format!("The namespace {name} was not found.")))
}

fn require_text_value(
    value: Option<String>,
    field: &str,
) -> Result<String, LawsError> {
    let Some(value) = value else {
        return Err(validation(format!("{field} is required.")));
    };
    if value.trim().is_empty() {
        return Err(validation(format!("{field} is required.")));
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// Request shape checks
// ---------------------------------------------------------------------------

fn shape_require(request: &Value, fields: &[&str]) -> Result<(), LawsError> {
    for field in fields {
        if request.get(*field).map_or(true, Value::is_null) {
            return Err(validation(format!("{field} is required.")));
        }
    }
    Ok(())
}

fn shape_string(
    request: &Value,
    field: &str,
    min: Option<usize>,
    max: Option<usize>,
    allowed: Option<&[&str]>,
) -> Result<(), LawsError> {
    let Some(value) = request.get(field).filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let Some(text) = value.as_str() else {
        return Ok(());
    };
    let length = text.chars().count();
    if let Some(min) = min {
        if length < min {
            return Err(validation(format!(
                "{field} must have length at least {min}."
            )));
        }
    }
    if let Some(max) = max {
        if length > max {
            return Err(validation(format!(
                "{field} must have length at most {max}."
            )));
        }
    }
    if let Some(allowed) = allowed {
        if !allowed.contains(&text) {
            return Err(validation(format!(
                "{field} must be one of [{}].",
                allowed.join(", ")
            )));
        }
    }
    Ok(())
}

fn lowercase_digits_hyphen(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn shape_rule_name(request: &Value, field: &str) -> Result<(), LawsError> {
    let Some(value) = request.get(field).filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let Some(text) = value.as_str() else {
        return Ok(());
    };
    let length = text.chars().count();
    if text == "?" || !lowercase_digits_hyphen(text) || !(1..=255).contains(&length) {
        // Pattern/length failures for names are reported by the operation for namespace,
        // workgroup and snapshot names; this keeps shape checks aligned with floci.
    }
    Ok(())
}

fn valid_domain_name(value: &str) -> bool {
    let length = value.chars().count();
    if length < 1 || length > 253 {
        return false;
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        let len = label.chars().count();
        if len < 1 || len > 63 {
            return false;
        }
        let first = label.chars().next().unwrap_or('-');
        let last = label.chars().last().unwrap_or('-');
        first.is_ascii_alphanumeric()
            && last.is_ascii_alphanumeric()
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

fn shape_tags(path: &str, tags: Option<&Value>) -> Result<(), LawsError> {
    let Some(tags) = tags.filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let Some(items) = tags.as_array() else {
        return Ok(());
    };
    if items.len() > 200 {
        return Err(validation(format!("{path} must have size at most 200.")));
    }
    for (index, item) in items.iter().enumerate() {
        let Some(object) = item.as_object() else {
            continue;
        };
        for (field, max) in [("key", 128usize), ("value", 256usize)] {
            match object.get(field) {
                None | Some(Value::Null) => {
                    return Err(validation(format!(
                        "{path}[{index}].{field} is required."
                    )))
                }
                Some(Value::String(text)) => {
                    let length = text.chars().count();
                    if field == "key" && length < 1 {
                        return Err(validation(format!(
                            "{path}[{index}].key must have length at least 1."
                        )));
                    }
                    if length > max {
                        return Err(validation(format!(
                            "{path}[{index}].{field} must have length at most {max}."
                        )));
                    }
                }
                Some(_) => {}
            }
        }
    }
    Ok(())
}

fn shape_next_token(request: &Value) -> Result<(), LawsError> {
    shape_string(
        request,
        "nextToken",
        Some(8),
        Some(1024),
        None,
    )
}

fn shape_namespace_name(request: &Value) -> Result<(), LawsError> {
    shape_string(request, "namespaceName", Some(3), Some(64), None)
}

fn shape_scheduled_action_name(request: &Value) -> Result<(), LawsError> {
    shape_string(
        request,
        "scheduledActionName",
        Some(3),
        Some(60),
        None,
    )
}

fn shape_domain_fields(request: &Value) -> Result<(), LawsError> {
    shape_string(request, "workgroupName", Some(3), Some(64), None)?;
    if let Some(value) = request
        .get("customDomainName")
        .filter(|value| !value.is_null())
    {
        if let Some(text) = value.as_str() {
            if !valid_domain_name(text) {
                return Err(validation(
                    "customDomainName must match the pattern (((?!-)[A-Za-z0-9-]{0,62}[A-Za-z0-9])\\.)+((?!-)[A-Za-z0-9-]{1,62}[A-Za-z0-9])",
                ));
            }
        }
    }
    if let Some(value) = request
        .get("customDomainCertificateArn")
        .filter(|value| !value.is_null())
    {
        if let Some(text) = value.as_str() {
            let length = text.chars().count();
            if !(20..=2048).contains(&length) || !text.contains(":acm:") {
                return Err(validation(
                    "customDomainCertificateArn must match the pattern .*arn:[\\w+=/,.@-]+:acm:[\\w+=/,.@-]*:[0-9]+:[\\w+=,.@-]+(/[\\w+=/,.@-]+)*.*",
                ));
            }
        }
    }
    Ok(())
}

fn shape_check(action: &str, request: &Value) -> Result<(), LawsError> {
    match action {
        "PutResourcePolicy" => {
            shape_require(request, &["resourceArn", "policy"])?;
        }
        "GetResourcePolicy" | "DeleteResourcePolicy" => {
            shape_require(request, &["resourceArn"])?;
        }
        "GetTrack" => {
            shape_require(request, &["trackName"])?;
            shape_string(request, "trackName", Some(1), Some(256), None)?;
        }
        "ListTracks" | "ListReservations" | "ListReservationOfferings"
        | "ListScheduledActions" | "ListUsageLimits" => {
            shape_next_token(request)?;
            if action == "ListScheduledActions" || action == "ListUsageLimits" {
                shape_namespace_name(request)?;
            }
            if action == "ListUsageLimits" {
                shape_string(
                    request,
                    "usageType",
                    None,
                    None,
                    Some(USAGE_TYPES),
                )?;
            }
        }
        "ListManagedWorkgroups" => {
            shape_next_token(request)?;
            if let Some(value) = request.get("sourceArn").filter(|value| !value.is_null()) {
                if let Some(text) = value.as_str() {
                    if !text.starts_with("arn:") || !text.contains(":glue:") {
                        return Err(validation(
                            "sourceArn must match the pattern arn:aws[a-z-]*:glue:[a-z0-9-]+:\\d+:(database|catalog)[a-z0-9-:]*(?:/[A-Za-z0-9-_]{1,255})*",
                        ));
                    }
                }
            }
        }
        "GetReservation" => {
            shape_require(request, &["reservationId"])?;
            shape_string(request, "reservationId", Some(1), Some(64), None)?;
        }
        "GetReservationOffering" => {
            shape_require(request, &["offeringId"])?;
            shape_string(request, "offeringId", Some(1), Some(64), None)?;
        }
        "CreateReservation" => {
            shape_require(request, &["capacity", "offeringId"])?;
            shape_string(request, "offeringId", Some(1), Some(64), None)?;
        }
        "CreateEndpointAccess" => {
            shape_require(request, &["endpointName", "subnetIds", "workgroupName"])?;
            shape_string(request, "ownerAccount", Some(1), Some(12), None)?;
            if let Some(value) = request.get("ownerAccount").filter(|v| !v.is_null()) {
                if let Some(text) = value.as_str() {
                    if !has_twelve_digits(text) {
                        return Err(validation(
                            "ownerAccount must match the pattern .*(\\d{12}).*",
                        ));
                    }
                }
            }
        }
        "GetEndpointAccess" | "UpdateEndpointAccess" | "DeleteEndpointAccess" => {
            shape_require(request, &["endpointName"])?;
        }
        "ListEndpointAccess" => {
            shape_string(request, "ownerAccount", Some(1), Some(12), None)?;
            if let Some(value) = request.get("ownerAccount").filter(|v| !v.is_null()) {
                if let Some(text) = value.as_str() {
                    if !has_twelve_digits(text) {
                        return Err(validation(
                            "ownerAccount must match the pattern .*(\\d{12}).*",
                        ));
                    }
                }
            }
        }
        "CreateCustomDomainAssociation" | "UpdateCustomDomainAssociation" => {
            shape_require(
                request,
                &["workgroupName", "customDomainName", "customDomainCertificateArn"],
            )?;
            shape_domain_fields(request)?;
        }
        "GetCustomDomainAssociation" | "DeleteCustomDomainAssociation" => {
            shape_require(request, &["workgroupName", "customDomainName"])?;
            shape_domain_fields(request)?;
        }
        "ListCustomDomainAssociations" => {
            shape_next_token(request)?;
            shape_domain_fields(request)?;
        }
        "CreateSnapshotCopyConfiguration" => {
            shape_require(request, &["namespaceName", "destinationRegion"])?;
            shape_namespace_name(request)?;
        }
        "ListSnapshotCopyConfigurations" => {
            shape_namespace_name(request)?;
            shape_next_token(request)?;
        }
        "UpdateSnapshotCopyConfiguration" | "DeleteSnapshotCopyConfiguration" => {
            shape_require(request, &["snapshotCopyConfigurationId"])?;
        }
        "CreateScheduledAction" => {
            shape_require(
                request,
                &["scheduledActionName", "targetAction", "schedule", "roleArn", "namespaceName"],
            )?;
            shape_scheduled_action_name(request)?;
            shape_namespace_name(request)?;
            shape_scheduled_payload(request)?;
        }
        "GetScheduledAction" | "DeleteScheduledAction" => {
            shape_require(request, &["scheduledActionName"])?;
            shape_scheduled_action_name(request)?;
        }
        "UpdateScheduledAction" => {
            shape_require(request, &["scheduledActionName"])?;
            shape_scheduled_action_name(request)?;
            shape_scheduled_payload(request)?;
        }
        "CreateUsageLimit" => {
            shape_require(request, &["resourceArn", "usageType", "amount"])?;
            shape_string(
                request,
                "usageType",
                None,
                None,
                Some(USAGE_TYPES),
            )?;
            shape_string(request, "period", None, None, Some(PERIODS))?;
            shape_string(request, "breachAction", None, None, Some(BREACH_ACTIONS))?;
        }
        "GetUsageLimit" | "UpdateUsageLimit" | "DeleteUsageLimit" => {
            shape_require(request, &["usageLimitId"])?;
        }
        _ => {}
    }
    Ok(())
}

fn has_twelve_digits(value: &str) -> bool {
    value
        .as_bytes()
        .windows(12)
        .any(|window| window.iter().all(|b| b.is_ascii_digit()))
}

fn shape_scheduled_payload(request: &Value) -> Result<(), LawsError> {
    if let Some(value) = request.get("targetAction").filter(|v| !v.is_null()) {
        if let Some(target) = value.as_object() {
            if let Some(snapshot) = target.get("createSnapshot").filter(|v| !v.is_null()) {
                if let Some(snapshot) = snapshot.as_object() {
                    for field in ["namespaceName", "snapshotNamePrefix"] {
                        if snapshot.get(field).map_or(true, Value::is_null) {
                            return Err(validation(format!(
                                "targetAction.createSnapshot.{field} is required."
                            )));
                        }
                    }
                    shape_tags(
                        "targetAction.createSnapshot.tags",
                        snapshot.get("tags"),
                    )?;
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

pub(crate) fn dispatch(
    state: &RedshiftServerlessState,
    action: &str,
    request: &Value,
    region: &str,
) -> Option<Result<Value, LawsError>> {
    if !EXTRA_ACTIONS.contains(&action) {
        return None;
    }
    Some(dispatch_inner(state, action, request, region))
}

fn dispatch_inner(
    state: &RedshiftServerlessState,
    action: &str,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    if let Err(error) = shape_check(action, request) {
        return Err(error);
    }
    let _ = shape_rule_name(request, "scheduledActionName");
    match action {
        "PutResourcePolicy" => put_resource_policy(state, request, region),
        "GetResourcePolicy" => get_resource_policy(state, request, region),
        "DeleteResourcePolicy" => delete_resource_policy(state, request, region),
        "GetTrack" => get_track(request),
        "ListTracks" => list_tracks(request),
        "ListManagedWorkgroups" => list_without_items(request, "managedWorkgroups"),
        "ListReservations" => list_without_items(request, "reservationsList"),
        "ListReservationOfferings" => list_without_items(request, "reservationOfferingsList"),
        "GetReservation" => Err(not_found(format!(
            "The reservation {} was not found.",
            text(request, "reservationId")?.unwrap_or_default()
        ))),
        "GetReservationOffering" => Err(not_found(format!(
            "The reservation offering {} was not found.",
            text(request, "offeringId")?.unwrap_or_default()
        ))),
        "CreateReservation" => {
            integer(request, "capacity")?;
            text(request, "clientToken")?;
            Err(not_found(format!(
                "The reservation offering {} was not found.",
                text(request, "offeringId")?.unwrap_or_default()
            )))
        }
        "CreateEndpointAccess" => create_endpoint_access(state, request, region),
        "GetEndpointAccess" => get_endpoint_access(state, request, region),
        "ListEndpointAccess" => list_endpoint_access(state, request, region),
        "UpdateEndpointAccess" => update_endpoint_access(state, request, region),
        "DeleteEndpointAccess" => delete_endpoint_access(state, request, region),
        "CreateCustomDomainAssociation" => create_custom_domain(state, request, region),
        "GetCustomDomainAssociation" => get_custom_domain(state, request, region),
        "ListCustomDomainAssociations" => list_custom_domains(state, request, region),
        "UpdateCustomDomainAssociation" => update_custom_domain(state, request, region),
        "DeleteCustomDomainAssociation" => delete_custom_domain(state, request, region),
        "CreateSnapshotCopyConfiguration" => create_snapshot_copy(state, request, region),
        "ListSnapshotCopyConfigurations" => list_snapshot_copies(state, request, region),
        "UpdateSnapshotCopyConfiguration" => update_snapshot_copy(state, request, region),
        "DeleteSnapshotCopyConfiguration" => delete_snapshot_copy(state, request, region),
        "CreateScheduledAction" => create_scheduled_action(state, request, region),
        "GetScheduledAction" => get_scheduled_action(state, request, region),
        "ListScheduledActions" => list_scheduled_actions(state, request, region),
        "UpdateScheduledAction" => update_scheduled_action(state, request, region),
        "DeleteScheduledAction" => delete_scheduled_action(state, request, region),
        "CreateUsageLimit" => create_usage_limit(state, request, region),
        "GetUsageLimit" => get_usage_limit(state, request, region),
        "ListUsageLimits" => list_usage_limits(state, request, region),
        "UpdateUsageLimit" => update_usage_limit(state, request, region),
        "DeleteUsageLimit" => delete_usage_limit(state, request, region),
        other => Err(super::redshift_serverless::service_error(
            "UnknownOperationException",
            format!("Operation {other} is not supported."),
        )),
    }
}

// ---------------------------------------------------------------------------
// Usage limits
// ---------------------------------------------------------------------------

fn workgroup_by_arn(
    state: &RedshiftServerlessState,
    arn: &str,
    region: &str,
) -> Option<Value> {
    let prefix = format!("{region}::");
    state
        .workgroups
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .find(|record| record.get("workgroupArn").and_then(Value::as_str) == Some(arn))
}

fn one_of(value: &str, allowed: &[&str], field: &str) -> Result<(), LawsError> {
    if allowed.contains(&value) {
        return Ok(());
    }
    let mut sorted: Vec<&str> = allowed.to_vec();
    sorted.sort_unstable();
    Err(validation(format!(
        "{field} must be one of [{}].",
        sorted.join(", ")
    )))
}

fn require_positive_amount(amount: i64) -> Result<(), LawsError> {
    if amount < 1 {
        return Err(validation("amount must be a positive number."));
    }
    Ok(())
}

fn usage_limit_node(record: &Value) -> Value {
    let mut node = Map::new();
    for field in [
        "usageLimitId",
        "usageLimitArn",
        "resourceArn",
        "usageType",
        "amount",
        "period",
        "breachAction",
    ] {
        if let Some(value) = record.get(field).filter(|value| !value.is_null()) {
            node.insert(field.into(), value.clone());
        }
    }
    Value::Object(node)
}

fn require_usage_limit(
    state: &RedshiftServerlessState,
    id: Option<String>,
    region: &str,
) -> Result<Value, LawsError> {
    let id = require_text_value(id, "usageLimitId")?;
    let key = region_key(region, &id);
    let Some(record) = state
        .extras
        .usage_limits
        .get(&key)
        .map(|entry| entry.value().clone())
    else {
        return Err(not_found(format!(
            "The usage limit {id} was not found."
        )));
    };
    let resource_arn = field_str(&record, "resourceArn").unwrap_or_default();
    if workgroup_by_arn(state, &resource_arn, region).is_none() {
        let _ = state.extras.usage_limits.remove(&key);
        return Err(not_found(format!(
            "The usage limit {id} was not found."
        )));
    }
    Ok(record)
}

fn live_usage_limits(state: &RedshiftServerlessState, region: &str) -> Vec<Value> {
    let prefix = format!("{region}::");
    let workgroups: HashSet<String> = state
        .workgroups
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .filter_map(|entry| field_str(entry.value(), "workgroupArn"))
        .collect();
    let mut live = Vec::new();
    for entry in state.extras.usage_limits.iter() {
        if !entry.key().starts_with(&prefix) {
            continue;
        }
        let record = entry.value().clone();
        let arn = field_str(&record, "resourceArn").unwrap_or_default();
        if workgroups.contains(&arn) {
            live.push(record);
        } else {
            let _ = state.extras.usage_limits.remove(entry.key());
        }
    }
    live
}

fn create_usage_limit(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let resource_arn = require_text_value(text(request, "resourceArn")?, "resourceArn")?;
    let usage_type = require_text_value(text(request, "usageType")?, "usageType")?;
    one_of(&usage_type, USAGE_TYPES, "usageType")?;
    let Some(amount) = integer(request, "amount")? else {
        return Err(validation("amount is required."));
    };
    require_positive_amount(amount)?;
    let period = match text(request, "period")? {
        None => DEFAULT_PERIOD.to_owned(),
        Some(value) => {
            one_of(&value, PERIODS, "period")?;
            value
        }
    };
    let breach_action = match text(request, "breachAction")? {
        None => DEFAULT_BREACH_ACTION.to_owned(),
        Some(value) => {
            one_of(&value, BREACH_ACTIONS, "breachAction")?;
            value
        }
    };
    if workgroup_by_arn(state, &resource_arn, region).is_none() {
        return Err(not_found(format!(
            "The resource {resource_arn} was not found."
        )));
    }
    let id = Uuid::new_v4().to_string();
    let record = json!({
        "usageLimitId": id,
        "usageLimitArn": build_arn(region, &format!("usagelimit/{id}")),
        "resourceArn": resource_arn,
        "usageType": usage_type,
        "amount": amount,
        "period": period,
        "breachAction": breach_action
    });
    state
        .extras
        .usage_limits
        .insert(region_key(region, &id), record.clone());
    Ok(json!({"usageLimit": usage_limit_node(&record)}))
}

fn get_usage_limit(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let record = require_usage_limit(state, text(request, "usageLimitId")?, region)?;
    Ok(json!({"usageLimit": usage_limit_node(&record)}))
}

fn list_usage_limits(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let resource_arn = text(request, "resourceArn")?;
    let usage_type = text(request, "usageType")?;
    if let Some(usage_type) = &usage_type {
        one_of(usage_type, USAGE_TYPES, "usageType")?;
    }
    let max_results = integer(request, "maxResults")?;
    let next_token = text(request, "nextToken")?;
    let nodes: Vec<Value> = live_usage_limits(state, region)
        .into_iter()
        .filter(|record| {
            resource_arn
                .as_deref()
                .map_or(true, |wanted| field_str(record, "resourceArn").as_deref() == Some(wanted))
        })
        .filter(|record| {
            usage_type
                .as_deref()
                .map_or(true, |wanted| field_str(record, "usageType").as_deref() == Some(wanted))
        })
        .map(|record| usage_limit_node(&record))
        .collect();
    let (page, token) = paginate(
        nodes,
        "usageLimitId",
        max_results,
        next_token.as_deref(),
        "",
        "InvalidPaginationException",
        "Invalid nextToken.",
    )?;
    let mut response = Map::new();
    response.insert("usageLimits".into(), Value::Array(page));
    if let Some(token) = token {
        response.insert("nextToken".into(), json!(token));
    }
    Ok(Value::Object(response))
}

fn update_usage_limit(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let id = require_text_value(text(request, "usageLimitId")?, "usageLimitId")?;
    let current = require_usage_limit(state, Some(id.clone()), region)?;
    let amount = integer(request, "amount")?;
    if let Some(amount) = amount {
        require_positive_amount(amount)?;
    }
    let breach_action = text(request, "breachAction")?;
    if let Some(breach_action) = &breach_action {
        one_of(breach_action, BREACH_ACTIONS, "breachAction")?;
    }
    let mut updated = current.as_object().cloned().unwrap_or_default();
    if let Some(amount) = amount {
        updated.insert("amount".into(), json!(amount));
    }
    if let Some(breach_action) = breach_action {
        updated.insert("breachAction".into(), json!(breach_action));
    }
    let updated = Value::Object(updated);
    state
        .extras
        .usage_limits
        .insert(region_key(region, &id), updated.clone());
    Ok(json!({"usageLimit": usage_limit_node(&updated)}))
}

fn delete_usage_limit(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let id = require_text_value(text(request, "usageLimitId")?, "usageLimitId")?;
    let existing = require_usage_limit(state, Some(id.clone()), region)?;
    let _ = state.extras.usage_limits.remove(&region_key(region, &id));
    Ok(json!({"usageLimit": usage_limit_node(&existing)}))
}

// ---------------------------------------------------------------------------
// Resource policies
// ---------------------------------------------------------------------------

fn policy_response(policy: &str, resource_arn: &str) -> Value {
    json!({"resourcePolicy": {"policy": policy, "resourceArn": resource_arn}})
}

fn require_json_object(policy: Option<String>) -> Result<String, LawsError> {
    let Some(policy) = policy else {
        return Err(validation("policy must be a JSON policy document."));
    };
    match serde_json::from_str::<Value>(&policy) {
        Ok(Value::Object(_)) => Ok(policy),
        _ => Err(validation("policy must be a JSON policy document.")),
    }
}

fn put_resource_policy(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let policy = require_json_object(text(request, "policy")?)?;
    let resource_arn = text(request, "resourceArn")?.unwrap_or_default();
    let name = snapshot_name_from_arn(&resource_arn, region, None, "resourceArn")?;
    let Some(snapshot) = state
        .snapshots
        .get(&region_key(region, &name))
        .map(|entry| entry.value().clone())
    else {
        return Err(not_found(format!(
            "The resource {resource_arn} was not found."
        )));
    };
    if snapshot.get("status").and_then(Value::as_str) != Some("AVAILABLE") {
        return Err(conflict("The snapshot is not available."));
    }
    let stored = json!({
        "resourceArn": resource_arn,
        "policy": policy,
        "snapshotInstanceId": snapshot.get("snapshotInstanceId").cloned().unwrap_or(Value::Null)
    });
    state
        .extras
        .resource_policies
        .insert(region_key(region, &resource_arn), stored);
    Ok(policy_response(&policy, &resource_arn))
}

fn same_snapshot_policy(
    state: &RedshiftServerlessState,
    stored: &Value,
    region: &str,
) -> bool {
    let arn = field_str(stored, "resourceArn").unwrap_or_default();
    let Ok(name) = snapshot_name_from_arn(&arn, region, None, "resourceArn") else {
        return false;
    };
    let Some(snapshot) = state
        .snapshots
        .get(&region_key(region, &name))
        .map(|entry| entry.value().clone())
    else {
        return false;
    };
    snapshot.get("snapshotInstanceId").and_then(Value::as_str)
        == stored.get("snapshotInstanceId").and_then(Value::as_str)
}

fn require_resource_policy(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<(String, Value), LawsError> {
    let resource_arn = text(request, "resourceArn")?.unwrap_or_default();
    snapshot_name_from_arn(&resource_arn, region, None, "resourceArn")?;
    let key = region_key(region, &resource_arn);
    let stored = state
        .extras
        .resource_policies
        .get(&key)
        .map(|entry| entry.value().clone());
    if let Some(stored) = stored {
        if same_snapshot_policy(state, &stored, region) {
            return Ok((resource_arn, stored));
        }
        let _ = state.extras.resource_policies.remove(&key);
    }
    Err(not_found(format!(
        "The resource {resource_arn} has no resource policy."
    )))
}

fn get_resource_policy(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let (resource_arn, stored) = require_resource_policy(state, request, region)?;
    let policy = field_str(&stored, "policy").unwrap_or_default();
    Ok(policy_response(&policy, &resource_arn))
}

fn delete_resource_policy(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let (resource_arn, _) = require_resource_policy(state, request, region)?;
    let _ = state
        .extras
        .resource_policies
        .remove(&region_key(region, &resource_arn));
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Tracks, managed workgroups and reservations
// ---------------------------------------------------------------------------

fn track_node(name: &str) -> Value {
    json!({"trackName": name, "updateTargets": []})
}

fn get_track(request: &Value) -> Result<Value, LawsError> {
    let name = text(request, "trackName")?.unwrap_or_default();
    if !TRACK_NAMES.contains(&name.as_str()) {
        return Err(not_found(format!("The track {name} was not found.")));
    }
    Ok(json!({"track": track_node(&name)}))
}

fn list_tracks(request: &Value) -> Result<Value, LawsError> {
    let max_results = integer(request, "maxResults")?;
    let next_token = text(request, "nextToken")?;
    let nodes: Vec<Value> = TRACK_NAMES.iter().map(|name| track_node(name)).collect();
    let (page, token) = paginate(
        nodes,
        "trackName",
        max_results,
        next_token.as_deref(),
        "",
        "ValidationException",
        "Invalid nextToken.",
    )?;
    let mut response = Map::new();
    response.insert("tracks".into(), Value::Array(page));
    if let Some(token) = token {
        response.insert("nextToken".into(), json!(token));
    }
    Ok(Value::Object(response))
}

fn list_without_items(request: &Value, list_name: &str) -> Result<Value, LawsError> {
    let max_results = integer(request, "maxResults")?;
    let next_token = text(request, "nextToken")?;
    paginate(
        Vec::new(),
        "name",
        max_results,
        next_token.as_deref(),
        "",
        "ValidationException",
        "Invalid nextToken.",
    )?;
    Ok(json!({list_name: []}))
}

// ---------------------------------------------------------------------------
// Endpoint access
// ---------------------------------------------------------------------------

fn endpoint_name_ok(name: &str) -> bool {
    let length = name.chars().count();
    if !(1..=30).contains(&length)
        || name.contains("--")
        || name.ends_with('-')
    {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn workgroup_connection(workgroup: &Value) -> (Option<String>, Option<i64>) {
    let endpoint = workgroup.get("endpoint").filter(|v| v.is_object());
    let address = endpoint
        .and_then(|node| node.get("address"))
        .and_then(Value::as_str)
        .map(|value| value.to_owned());
    let port = endpoint
        .and_then(|node| node.get("port"))
        .and_then(Value::as_i64)
        .or_else(|| field_i64(workgroup, "port"));
    (address, port)
}

/// The live workgroup an endpoint belongs to, or None when the workgroup is gone or recreated.
fn endpoint_workgroup(
    state: &RedshiftServerlessState,
    endpoint: &Value,
    region: &str,
) -> Option<Value> {
    let name = field_str(endpoint, "workgroupName")?;
    let workgroup = find_workgroup(state, &name, region)?;
    let owner = field_str(endpoint, "ownerId");
    if owner.is_some() && workgroup_id(&workgroup) == owner {
        Some(workgroup)
    } else {
        None
    }
}

fn endpoint_node(record: &Value, connection: Option<&Value>, status_override: Option<&str>) -> Value {
    let (address, port) = connection
        .map(workgroup_connection)
        .unwrap_or((None, None));
    let mut node = Map::new();
    if address.is_some() || record.get("address").is_some_and(|v| !v.is_null()) {
        node.insert(
            "address".into(),
            json!(address.unwrap_or_else(|| field_str(record, "address").unwrap_or_default())),
        );
    }
    for field in ["endpointArn", "endpointName"] {
        if let Some(value) = record.get(field).filter(|value| !value.is_null()) {
            node.insert(field.into(), value.clone());
        }
    }
    if let Some(create_time) = record.get("createTime").filter(|value| !value.is_null()) {
        node.insert("endpointCreateTime".into(), create_time.clone());
    }
    node.insert(
        "endpointStatus".into(),
        json!(status_override
            .map(str::to_owned)
            .or_else(|| field_str(record, "status"))
            .unwrap_or_else(|| "ACTIVE".to_owned())),
    );
    let port_value = port
        .or_else(|| field_i64(record, "port"))
        .unwrap_or(0);
    node.insert("port".into(), json!(port_value));
    let subnet_ids = record
        .get("subnetIds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let network_interfaces = record
        .get("networkInterfaceIds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut interfaces = Vec::new();
    for (index, subnet) in subnet_ids.iter().enumerate() {
        let nic = network_interfaces
            .get(index)
            .and_then(Value::as_str)
            .unwrap_or_default();
        interfaces.push(json!({"networkInterfaceId": nic, "subnetId": subnet}));
    }
    node.insert("subnetIds".into(), Value::Array(subnet_ids));
    node.insert(
        "vpcEndpoint".into(),
        json!({
            "vpcEndpointId": record.get("vpcEndpointId").cloned().unwrap_or(Value::Null),
            "networkInterfaces": interfaces
        }),
    );
    let groups: Vec<Value> = record
        .get("vpcSecurityGroupIds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|group| json!({"vpcSecurityGroupId": group, "status": "active"}))
        .collect();
    node.insert("vpcSecurityGroups".into(), Value::Array(groups));
    if let Some(workgroup_name) = record.get("workgroupName") {
        node.insert("workgroupName".into(), workgroup_name.clone());
    }
    Value::Object(node)
}

fn find_endpoint(
    state: &RedshiftServerlessState,
    name: &str,
    region: &str,
) -> Option<(Value, Value)> {
    let key = region_key(region, name);
    let record = state
        .extras
        .endpoints
        .get(&key)
        .map(|entry| entry.value().clone())?;
    match endpoint_workgroup(state, &record, region) {
        Some(workgroup) => Some((record, workgroup)),
        None => {
            let _ = state.extras.endpoints.remove(&key);
            None
        }
    }
}

fn live_endpoints(
    state: &RedshiftServerlessState,
    region: &str,
) -> Vec<(Value, Value)> {
    let prefix = format!("{region}::");
    let mut entries: Vec<(String, Value)> = state
        .extras
        .endpoints
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| (entry.key().clone(), entry.value().clone()))
        .collect();
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    let mut live = Vec::new();
    for (key, record) in entries {
        match endpoint_workgroup(state, &record, region) {
            Some(workgroup) => live.push((record, workgroup)),
            None => {
                let _ = state.extras.endpoints.remove(&key);
            }
        }
    }
    live
}

fn create_endpoint_access(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let endpoint_name = text(request, "endpointName")?.unwrap_or_default();
    if !endpoint_name_ok(&endpoint_name) {
        return Err(validation(
            "endpointName must be 1 to 30 letters, digits or hyphens, start with a letter, and contain no consecutive or trailing hyphens.",
        ));
    }
    let workgroup_name = text(request, "workgroupName")?.unwrap_or_default();
    if workgroup_name.trim().is_empty() {
        return Err(validation("workgroupName must not be blank."));
    }
    let subnet_ids = string_list(request, "subnetIds")?.unwrap_or_default();
    if subnet_ids.is_empty() {
        return Err(validation("subnetIds must not be empty."));
    }
    let vpc_security_group_ids = string_list(request, "vpcSecurityGroupIds")?.unwrap_or_default();
    let owner_account = text(request, "ownerAccount")?;
    let local_account = crate::config::account_id();
    let workgroup = find_workgroup(state, &workgroup_name, region)
        .filter(|_| {
            owner_account
                .as_deref()
                .map_or(true, |owner| owner == local_account)
        })
        .ok_or_else(|| not_found(format!("The workgroup {workgroup_name} was not found.")))?;
    if live_endpoints(state, region)
        .iter()
        .any(|(record, _)| field_str(record, "endpointName").as_deref() == Some(endpoint_name.as_str()))
    {
        return Err(conflict(format!(
            "The endpoint {endpoint_name} already exists."
        )));
    }
    let network_interface_ids: Vec<String> =
        subnet_ids.iter().map(|_| format!("eni-{}", hex(17))).collect();
    let (address, port) = workgroup_connection(&workgroup);
    let record = json!({
        "endpointName": endpoint_name,
        "endpointArn": build_arn(region, &format!("managedvpcendpoint/{}", Uuid::new_v4())),
        "workgroupName": workgroup_name,
        "ownerId": workgroup_id(&workgroup),
        "status": "ACTIVE",
        "createTime": iso_millis(Utc::now()),
        "address": address,
        "port": port,
        "subnetIds": subnet_ids,
        "networkInterfaceIds": network_interface_ids,
        "vpcSecurityGroupIds": vpc_security_group_ids,
        "vpcEndpointId": format!("vpce-{}", hex(17))
    });
    state
        .extras
        .endpoints
        .insert(region_key(region, &endpoint_name), record.clone());
    Ok(json!({"endpoint": endpoint_node(&record, Some(&workgroup), None)}))
}

fn get_endpoint_access(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let endpoint_name = text(request, "endpointName")?.unwrap_or_default();
    let Some((record, workgroup)) = find_endpoint(state, &endpoint_name, region) else {
        return Err(not_found(format!(
            "The endpoint {endpoint_name} was not found."
        )));
    };
    Ok(json!({"endpoint": endpoint_node(&record, Some(&workgroup), None)}))
}

fn list_endpoint_access(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let workgroup_name = text(request, "workgroupName")?;
    let vpc_id = text(request, "vpcId")?;
    let owner_account = text(request, "ownerAccount")?;
    let max_results = integer(request, "maxResults")?;
    let next_token = text(request, "nextToken")?;
    let wrong_vpc = vpc_id.as_deref().is_some_and(|value| !value.trim().is_empty());
    let local_account = crate::config::account_id();
    let wrong_owner = owner_account
        .as_deref()
        .is_some_and(|owner| owner != local_account);
    let nodes: Vec<Value> = if wrong_vpc || wrong_owner {
        Vec::new()
    } else {
        live_endpoints(state, region)
            .into_iter()
            .filter(|(record, _)| {
                workgroup_name.as_deref().map_or(true, |wanted| {
                    field_str(record, "workgroupName").as_deref() == Some(wanted)
                })
            })
            .map(|(record, workgroup)| endpoint_node(&record, Some(&workgroup), None))
            .collect()
    };
    let (page, token) = paginate(
        nodes,
        "endpointName",
        max_results,
        next_token.as_deref(),
        "endpoint-access",
        "ValidationException",
        "Invalid nextToken.",
    )?;
    let mut response = Map::new();
    response.insert("endpoints".into(), Value::Array(page));
    if let Some(token) = token {
        response.insert("nextToken".into(), json!(token));
    }
    Ok(Value::Object(response))
}

fn update_endpoint_access(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let endpoint_name = text(request, "endpointName")?.unwrap_or_default();
    let Some((mut record, workgroup)) = find_endpoint(state, &endpoint_name, region) else {
        return Err(not_found(format!(
            "The endpoint {endpoint_name} was not found."
        )));
    };
    if let Some(groups) = string_list(request, "vpcSecurityGroupIds")? {
        if let Some(map) = record.as_object_mut() {
            map.insert("vpcSecurityGroupIds".into(), json!(groups));
        }
        state
            .extras
            .endpoints
            .insert(region_key(region, &endpoint_name), record.clone());
    }
    Ok(json!({"endpoint": endpoint_node(&record, Some(&workgroup), None)}))
}

fn delete_endpoint_access(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let endpoint_name = text(request, "endpointName")?.unwrap_or_default();
    let Some((record, workgroup)) = find_endpoint(state, &endpoint_name, region) else {
        return Err(not_found(format!(
            "The endpoint {endpoint_name} was not found."
        )));
    };
    let _ = state.extras.endpoints.remove(&region_key(region, &endpoint_name));
    Ok(json!({
        "endpoint": endpoint_node(&record, Some(&workgroup), Some("DELETING"))
    }))
}

// ---------------------------------------------------------------------------
// Custom domains
// ---------------------------------------------------------------------------

fn domain_key(region: &str, workgroup: &str, domain: &str) -> String {
    format!("{region}::{workgroup}::{domain}")
}

fn custom_domain_workgroup(
    state: &RedshiftServerlessState,
    record: &Value,
    region: &str,
) -> Option<Value> {
    let name = field_str(record, "workgroupName")?;
    let workgroup = find_workgroup(state, &name, region)?;
    let owner = field_str(record, "ownerId");
    if owner.is_some() && workgroup_id(&workgroup) == owner {
        Some(workgroup)
    } else {
        None
    }
}

fn custom_domain_node(record: &Value) -> Value {
    let mut node = Map::new();
    for field in ["customDomainCertificateArn", "customDomainName", "workgroupName"] {
        if let Some(value) = record.get(field).filter(|value| !value.is_null()) {
            node.insert(field.into(), value.clone());
        }
    }
    Value::Object(node)
}

fn find_custom_domain(
    state: &RedshiftServerlessState,
    workgroup_name: &str,
    domain: &str,
    region: &str,
) -> Option<Value> {
    let key = domain_key(region, workgroup_name, domain);
    let record = state
        .extras
        .custom_domains
        .get(&key)
        .map(|entry| entry.value().clone())?;
    match custom_domain_workgroup(state, &record, region) {
        Some(_) => Some(record),
        None => {
            let _ = state.extras.custom_domains.remove(&key);
            None
        }
    }
}

fn live_custom_domains(state: &RedshiftServerlessState, region: &str) -> Vec<Value> {
    let prefix = format!("{region}::");
    let entries: Vec<(String, Value)> = state
        .extras
        .custom_domains
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| (entry.key().clone(), entry.value().clone()))
        .collect();
    let mut live = Vec::new();
    for (key, record) in entries {
        if custom_domain_workgroup(state, &record, region).is_some() {
            live.push(record);
        } else {
            let _ = state.extras.custom_domains.remove(&key);
        }
    }
    live
}

fn create_custom_domain(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let workgroup_name = text(request, "workgroupName")?.unwrap_or_default();
    let domain = text(request, "customDomainName")?.unwrap_or_default();
    let certificate = text(request, "customDomainCertificateArn")?.unwrap_or_default();
    let workgroup = find_workgroup(state, &workgroup_name, region)
        .ok_or_else(|| not_found(format!("The workgroup {workgroup_name} was not found.")))?;
    let live = live_custom_domains(state, region);
    if let Some(existing) = live
        .iter()
        .find(|record| field_str(record, "workgroupName").as_deref() == Some(workgroup_name.as_str()))
    {
        if field_str(existing, "customDomainName").as_deref() == Some(domain.as_str()) {
            return Err(conflict(format!(
                "The custom domain {domain} is already associated with the workgroup {workgroup_name}."
            )));
        }
        return Err(conflict(format!(
            "The workgroup {workgroup_name} already has a custom domain associated with it."
        )));
    }
    if let Some(existing) = live
        .iter()
        .find(|record| field_str(record, "customDomainName").as_deref() == Some(domain.as_str()))
    {
        let other = field_str(existing, "workgroupName").unwrap_or_default();
        return Err(conflict(format!(
            "The custom domain {domain} is already associated with the workgroup {other}."
        )));
    }
    let record = json!({
        "workgroupName": workgroup_name,
        "ownerId": workgroup_id(&workgroup),
        "customDomainName": domain,
        "customDomainCertificateArn": certificate
    });
    state.extras.custom_domains.insert(
        domain_key(region, &workgroup_name, &domain),
        record.clone(),
    );
    Ok(custom_domain_node(&record))
}

fn require_custom_domain(
    state: &RedshiftServerlessState,
    workgroup_name: &str,
    domain: &str,
    region: &str,
) -> Result<Value, LawsError> {
    find_custom_domain(state, workgroup_name, domain, region).ok_or_else(|| {
        not_found(format!(
            "The custom domain {domain} is not associated with the workgroup {workgroup_name}."
        ))
    })
}

fn get_custom_domain(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let workgroup_name = text(request, "workgroupName")?.unwrap_or_default();
    let domain = text(request, "customDomainName")?.unwrap_or_default();
    let record = require_custom_domain(state, &workgroup_name, &domain, region)?;
    Ok(custom_domain_node(&record))
}

fn list_custom_domains(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let domain_filter = text(request, "customDomainName")?;
    let cert_filter = text(request, "customDomainCertificateArn")?;
    let max_results = integer(request, "maxResults")?;
    let next_token = text(request, "nextToken")?;
    let mut wrappers: Vec<Value> = live_custom_domains(state, region)
        .into_iter()
        .filter(|record| {
            domain_filter.as_deref().map_or(true, |wanted| {
                field_str(record, "customDomainName").as_deref() == Some(wanted)
            })
        })
        .filter(|record| {
            cert_filter.as_deref().map_or(true, |wanted| {
                field_str(record, "customDomainCertificateArn").as_deref() == Some(wanted)
            })
        })
        .map(|record| {
            let workgroup = field_str(&record, "workgroupName").unwrap_or_default();
            let domain = field_str(&record, "customDomainName").unwrap_or_default();
            json!({
                "cursor": format!("{workgroup}|{domain}"),
                "node": custom_domain_node(&record)
            })
        })
        .collect();
    wrappers.sort_by(|left, right| {
        field_str(left, "cursor")
            .cmp(&field_str(right, "cursor"))
    });
    let (page, token) = paginate(
        wrappers,
        "cursor",
        max_results,
        next_token.as_deref(),
        "custom-domain",
        "ValidationException",
        "Invalid nextToken.",
    )?;
    let nodes: Vec<Value> = page
        .into_iter()
        .filter_map(|wrapper| wrapper.get("node").cloned())
        .collect();
    let mut response = Map::new();
    response.insert("associations".into(), Value::Array(nodes));
    if let Some(token) = token {
        response.insert("nextToken".into(), json!(token));
    }
    Ok(Value::Object(response))
}

fn update_custom_domain(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let workgroup_name = text(request, "workgroupName")?.unwrap_or_default();
    let domain = text(request, "customDomainName")?.unwrap_or_default();
    let certificate = text(request, "customDomainCertificateArn")?.unwrap_or_default();
    let mut record = require_custom_domain(state, &workgroup_name, &domain, region)?;
    if let Some(map) = record.as_object_mut() {
        map.insert("customDomainCertificateArn".into(), json!(certificate));
    }
    state.extras.custom_domains.insert(
        domain_key(region, &workgroup_name, &domain),
        record.clone(),
    );
    Ok(custom_domain_node(&record))
}

fn delete_custom_domain(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let workgroup_name = text(request, "workgroupName")?.unwrap_or_default();
    let domain = text(request, "customDomainName")?.unwrap_or_default();
    require_custom_domain(state, &workgroup_name, &domain, region)?;
    let _ = state
        .extras
        .custom_domains
        .remove(&domain_key(region, &workgroup_name, &domain));
    Ok(json!({}))
}

pub(crate) fn find_custom_domain_workgroup(
    state: &RedshiftServerlessState,
    domain: &str,
    region: &str,
) -> Option<String> {
    live_custom_domains(state, region)
        .into_iter()
        .find(|record| field_str(record, "customDomainName").as_deref() == Some(domain))
        .and_then(|record| field_str(&record, "workgroupName"))
}

// ---------------------------------------------------------------------------
// Snapshot copy configurations
// ---------------------------------------------------------------------------

fn known_region(region: &str) -> bool {
    const REGIONS: &[&str] = &[
        "af-south-1",
        "ap-east-1",
        "ap-northeast-1",
        "ap-northeast-2",
        "ap-northeast-3",
        "ap-south-1",
        "ap-south-2",
        "ap-southeast-1",
        "ap-southeast-2",
        "ap-southeast-3",
        "ap-southeast-4",
        "ap-southeast-5",
        "ap-southeast-6",
        "ap-southeast-7",
        "ca-central-1",
        "ca-west-1",
        "cn-north-1",
        "cn-northwest-1",
        "eu-central-1",
        "eu-central-2",
        "eu-north-1",
        "eu-south-1",
        "eu-south-2",
        "eu-west-1",
        "eu-west-2",
        "eu-west-3",
        "eusc-de-east-1",
        "il-central-1",
        "me-central-1",
        "me-south-1",
        "mx-central-1",
        "sa-east-1",
        "us-east-1",
        "us-east-2",
        "us-gov-east-1",
        "us-gov-west-1",
        "us-iso-east-1",
        "us-iso-west-1",
        "us-isob-east-1",
        "us-isof-south-1",
        "us-west-1",
        "us-west-2",
    ];
    REGIONS.contains(&region)
}

fn partition_for_region(region: &str) -> &'static str {
    if region.starts_with("us-gov-") {
        "aws-us-gov"
    } else if region.starts_with("cn-") {
        "aws-cn"
    } else if region.starts_with("us-isob-") {
        "aws-iso-b"
    } else if region.starts_with("us-iso-") {
        "aws-iso"
    } else if region.starts_with("us-isof-") {
        "aws-iso-f"
    } else if region.starts_with("eusc-") {
        "aws-eusc"
    } else {
        "aws"
    }
}

fn snapshot_copy_node(record: &Value) -> Value {
    let mut node = Map::new();
    for field in [
        "destinationKmsKeyId",
        "destinationRegion",
        "namespaceName",
        "snapshotCopyConfigurationArn",
        "snapshotCopyConfigurationId",
        "snapshotRetentionPeriod",
    ] {
        if let Some(value) = record.get(field).filter(|value| !value.is_null()) {
            node.insert(field.into(), value.clone());
        }
    }
    Value::Object(node)
}

fn copy_on_live_namespace(
    state: &RedshiftServerlessState,
    record: &Value,
    region: &str,
) -> bool {
    let Some(name) = field_str(record, "namespaceName") else {
        return false;
    };
    find_namespace(state, &name, region)
        .and_then(|namespace| namespace_id(&namespace))
        .is_some_and(|id| Some(id) == field_str(record, "ownerId"))
}

fn require_snapshot_copy(
    state: &RedshiftServerlessState,
    id: Option<String>,
    region: &str,
) -> Result<Value, LawsError> {
    let id = require_text_value(id, "snapshotCopyConfigurationId")?;
    let key = region_key(region, &id);
    let Some(record) = state
        .extras
        .snapshot_copies
        .get(&key)
        .map(|entry| entry.value().clone())
    else {
        return Err(not_found(format!(
            "The snapshot copy configuration {id} was not found."
        )));
    };
    if !copy_on_live_namespace(state, &record, region) {
        let _ = state.extras.snapshot_copies.remove(&key);
        return Err(not_found(format!(
            "The snapshot copy configuration {id} was not found."
        )));
    }
    Ok(record)
}

fn live_snapshot_copies(state: &RedshiftServerlessState, region: &str) -> Vec<Value> {
    let prefix = format!("{region}::");
    let entries: Vec<(String, Value)> = state
        .extras
        .snapshot_copies
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| (entry.key().clone(), entry.value().clone()))
        .collect();
    let mut live = Vec::new();
    for (key, record) in entries {
        if copy_on_live_namespace(state, &record, region) {
            live.push(record);
        } else {
            let _ = state.extras.snapshot_copies.remove(&key);
        }
    }
    live
}

fn validate_copy_retention(retention: Option<i64>) -> Result<(), LawsError> {
    if let Some(value) = retention {
        if value != -1 && !(1..=MAX_RETENTION_DAYS).contains(&value) {
            return Err(validation(format!(
                "snapshotRetentionPeriod must be -1 (indefinite) or between 1 and {MAX_RETENTION_DAYS}."
            )));
        }
    }
    Ok(())
}

fn create_snapshot_copy(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let namespace_name = text(request, "namespaceName")?.unwrap_or_default();
    let destination = text(request, "destinationRegion")?.unwrap_or_default();
    if !lowercase_digits_hyphen(&destination) {
        return Err(validation(
            "destinationRegion must be lower-case letters, digits and hyphens.",
        ));
    }
    if destination == region {
        return Err(validation(
            "destinationRegion must differ from the namespace's Region.",
        ));
    }
    if !known_region(&destination) {
        return Err(validation(format!(
            "destinationRegion {destination} is not a known Region."
        )));
    }
    if partition_for_region(&destination) != partition_for_region(region) {
        return Err(validation(
            "destinationRegion must be in the same partition as the namespace's Region.",
        ));
    }
    let retention = integer(request, "snapshotRetentionPeriod")?;
    validate_copy_retention(retention)?;
    let namespace = require_namespace(state, &namespace_name, region)?;
    if live_snapshot_copies(state, region)
        .iter()
        .any(|record| field_str(record, "namespaceName").as_deref() == Some(namespace_name.as_str()))
    {
        return Err(conflict(format!(
            "The namespace {namespace_name} already has a snapshot copy configuration."
        )));
    }
    let id = Uuid::new_v4().to_string();
    let mut record = Map::new();
    record.insert("snapshotCopyConfigurationId".into(), json!(id));
    record.insert(
        "snapshotCopyConfigurationArn".into(),
        json!(build_arn(
            region,
            &format!("snapshotcopyconfiguration/{id}")
        )),
    );
    record.insert("namespaceName".into(), json!(namespace_name));
    record.insert("ownerId".into(), json!(namespace_id(&namespace)));
    record.insert("destinationRegion".into(), json!(destination));
    if let Some(kms) = text(request, "destinationKmsKeyId")? {
        record.insert("destinationKmsKeyId".into(), json!(kms));
    }
    if let Some(retention) = retention {
        record.insert("snapshotRetentionPeriod".into(), json!(retention));
    }
    record.insert("createdAt".into(), json!(iso_millis(Utc::now())));
    let record = Value::Object(record);
    state
        .extras
        .snapshot_copies
        .insert(region_key(region, &id), record.clone());
    Ok(json!({"snapshotCopyConfiguration": snapshot_copy_node(&record)}))
}

fn list_snapshot_copies(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let namespace_filter = text(request, "namespaceName")?;
    let max_results = integer(request, "maxResults")?;
    let next_token = text(request, "nextToken")?;
    let nodes: Vec<Value> = live_snapshot_copies(state, region)
        .into_iter()
        .filter(|record| {
            namespace_filter.as_deref().map_or(true, |wanted| {
                field_str(record, "namespaceName").as_deref() == Some(wanted)
            })
        })
        .map(|record| snapshot_copy_node(&record))
        .collect();
    let (page, token) = paginate(
        nodes,
        "snapshotCopyConfigurationId",
        max_results,
        next_token.as_deref(),
        "snapshot-copy",
        "InvalidPaginationException",
        "Invalid nextToken.",
    )?;
    let mut response = Map::new();
    response
        .insert("snapshotCopyConfigurations".into(), Value::Array(page));
    if let Some(token) = token {
        response.insert("nextToken".into(), json!(token));
    }
    Ok(Value::Object(response))
}

fn update_snapshot_copy(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let id = text(request, "snapshotCopyConfigurationId")?;
    let mut record = require_snapshot_copy(state, id.clone(), region)?;
    let retention = integer(request, "snapshotRetentionPeriod")?;
    if let Some(retention) = retention {
        validate_copy_retention(Some(retention))?;
        if let Some(map) = record.as_object_mut() {
            map.insert("snapshotRetentionPeriod".into(), json!(retention));
        }
        state.extras.snapshot_copies.insert(
            region_key(region, &id.unwrap_or_default()),
            record.clone(),
        );
    }
    Ok(json!({"snapshotCopyConfiguration": snapshot_copy_node(&record)}))
}

fn delete_snapshot_copy(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let id = require_text_value(text(request, "snapshotCopyConfigurationId")?, "snapshotCopyConfigurationId")?;
    let existing = require_snapshot_copy(state, Some(id.clone()), region)?;
    let _ = state
        .extras
        .snapshot_copies
        .remove(&region_key(region, &id));
    Ok(json!({"snapshotCopyConfiguration": snapshot_copy_node(&existing)}))
}

// ---------------------------------------------------------------------------
// Cron schedule parsing
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct CronSpec {
    minutes: [bool; 60],
    hours: [bool; 24],
    months: [bool; 13],
    years: Option<HashSet<u32>>,
    dom_set: [bool; 32],
    dom_question: bool,
    dom_last: bool,
    dow_set: [bool; 8],
    dow_question: bool,
}

fn parse_value(token: &str, names: &[(&str, u32)]) -> Result<u32, String> {
    if let Ok(value) = token.parse::<u32>() {
        return Ok(value);
    }
    let upper = token.to_ascii_uppercase();
    names
        .iter()
        .find(|(name, _)| *name == upper)
        .map(|(_, value)| *value)
        .ok_or_else(|| format!("invalid value {token}"))
}

fn parse_field_values(
    field: &str,
    min: u32,
    max: u32,
    names: &[(&str, u32)],
) -> Result<Vec<u32>, String> {
    let mut values = Vec::new();
    for part in field.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("empty field".to_owned());
        }
        let (base, step) = if let Some((left, right)) = part.split_once('/') {
            let step: u32 = right
                .parse()
                .map_err(|_| format!("invalid step {right}"))?;
            if step == 0 {
                return Err("step must be positive".to_owned());
            }
            (left, Some(step))
        } else {
            (part, None)
        };
        let (start, end) = if base == "*" {
            (min, max)
        } else if let Some((left, right)) = base.split_once('-') {
            let start = parse_value(left, names)?;
            let end = parse_value(right, names)?;
            if start > end {
                return Err(format!("invalid range {base}"));
            }
            (start, end)
        } else {
            let value = parse_value(base, names)?;
            if value < min || value > max {
                return Err(format!("value {value} out of range"));
            }
            (value, if step.is_some() { max } else { value })
        };
        if start < min || end > max {
            return Err(format!("value out of range in {part}"));
        }
        let step = step.unwrap_or(1) as usize;
        let mut current = start;
        while current <= end {
            values.push(current);
            current += step as u32;
        }
    }
    Ok(values)
}

const MONTH_NAMES: &[(&str, u32)] = &[
    ("JAN", 1),
    ("FEB", 2),
    ("MAR", 3),
    ("APR", 4),
    ("MAY", 5),
    ("JUN", 6),
    ("JUL", 7),
    ("AUG", 8),
    ("SEP", 9),
    ("OCT", 10),
    ("NOV", 11),
    ("DEC", 12),
];
const DOW_NAMES: &[(&str, u32)] = &[
    ("SUN", 1),
    ("MON", 2),
    ("TUE", 3),
    ("WED", 4),
    ("THU", 5),
    ("FRI", 6),
    ("SAT", 7),
];

fn invalid_cron(detail: impl std::fmt::Display) -> LawsError {
    validation(format!("The cron schedule is invalid: {detail}"))
}

fn parse_cron(expression: &str) -> Result<CronSpec, LawsError> {
    let mut body = expression.trim();
    if let Some(rest) = body.strip_prefix("cron") {
        body = rest.trim();
    }
    if body.starts_with('(') && body.ends_with(')') {
        body = body[1..body.len() - 1].trim();
    }
    let fields: Vec<&str> = body.split_whitespace().collect();
    if fields.len() != 6 {
        return Err(validation("The cron schedule needs six fields."));
    }
    if (fields[2] == "?") == (fields[4] == "?") {
        return Err(validation(
            "Use ? in exactly one of day-of-month and day-of-week.",
        ));
    }
    let minutes = parse_field_values(fields[0], 0, 59, &[]).map_err(invalid_cron)?;
    let hours = parse_field_values(fields[1], 0, 23, &[]).map_err(invalid_cron)?;
    let months = parse_field_values(fields[3], 1, 12, MONTH_NAMES).map_err(invalid_cron)?;
    let years_raw = parse_field_values(fields[5], 1970, MAX_CRON_YEAR as u32, &[])
        .or_else(|_| {
            if fields[5] == "*" {
                Ok((1970..=MAX_CRON_YEAR as u32).collect())
            } else {
                Err(invalid_cron("invalid year field"))
            }
        })
        .map_err(invalid_cron)?;
    let years = if fields[5].trim() == "*" {
        None
    } else {
        Some(years_raw.into_iter().collect::<HashSet<u32>>())
    };
    let (dom_set, dom_question, dom_last) = if fields[2] == "?" {
        ([false; 32], true, false)
    } else if fields[2].trim() == "L" {
        ([false; 32], false, true)
    } else {
        if fields[2].contains('L') || fields[2].contains('W') || fields[2].contains('#') {
            return Err(invalid_cron("unsupported day-of-month token"));
        }
        let values = parse_field_values(fields[2], 1, 31, &[]).map_err(invalid_cron)?;
        let mut set = [false; 32];
        for value in values {
            set[value as usize] = true;
        }
        (set, false, false)
    };
    let (dow_set, dow_question) = if fields[4] == "?" {
        ([false; 8], true)
    } else {
        if fields[4].contains('L') || fields[4].contains('W') || fields[4].contains('#') {
            return Err(invalid_cron("unsupported day-of-week token"));
        }
        let values = parse_field_values(fields[4], 1, 7, DOW_NAMES).map_err(invalid_cron)?;
        let mut set = [false; 8];
        for value in values {
            set[value as usize] = true;
        }
        (set, false)
    };
    let mut minute_set = [false; 60];
    for value in minutes {
        minute_set[value as usize] = true;
    }
    let mut hour_set = [false; 24];
    for value in hours {
        hour_set[value as usize] = true;
    }
    let mut month_set = [false; 13];
    for value in months {
        month_set[value as usize] = true;
    }
    Ok(CronSpec {
        minutes: minute_set,
        hours: hour_set,
        months: month_set,
        years,
        dom_set,
        dom_question,
        dom_last,
        dow_set,
        dow_question,
    })
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
    }
}

fn day_matches(spec: &CronSpec, dt: DateTime<Utc>) -> bool {
    let dom_match = if spec.dom_question {
        true
    } else if spec.dom_last {
        dt.day() == days_in_month(dt.year(), dt.month())
    } else {
        spec.dom_set.get(dt.day() as usize).copied().unwrap_or(false)
    };
    let aws_dow = match dt.weekday() {
        Weekday::Sun => 1,
        Weekday::Mon => 2,
        Weekday::Tue => 3,
        Weekday::Wed => 4,
        Weekday::Thu => 5,
        Weekday::Fri => 6,
        Weekday::Sat => 7,
    };
    let dow_match = if spec.dow_question {
        true
    } else {
        spec.dow_set.get(aws_dow).copied().unwrap_or(false)
    };
    if spec.dom_question {
        dow_match
    } else if spec.dow_question {
        dom_match
    } else {
        dom_match || dow_match
    }
}

fn next_cron_after(spec: &CronSpec, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let mut candidate = (after.timestamp() / 60 + 1) * 60;
    for _ in 0..200_000 {
        let dt = DateTime::<Utc>::from_timestamp(candidate, 0)?;
        let year = dt.year();
        if year > MAX_CRON_YEAR {
            return None;
        }
        if let Some(years) = &spec.years {
            if !years.contains(&(year as u32)) {
                let next_year = years
                    .iter()
                    .filter(|value| **value > year as u32)
                    .min()
                    .copied()?;
                let date = NaiveDate::from_ymd_opt(next_year as i32, 1, 1)?
                    .and_hms_opt(0, 0, 0)?;
                candidate = date.and_utc().timestamp();
                continue;
            }
        }
        if !spec.months.get(dt.month() as usize).copied().unwrap_or(false) {
            let (next_year, next_month) = if dt.month() == 12 {
                (year + 1, 1)
            } else {
                (year, dt.month() + 1)
            };
            if next_year > MAX_CRON_YEAR {
                return None;
            }
            let date = NaiveDate::from_ymd_opt(next_year, next_month, 1)?
                .and_hms_opt(0, 0, 0)?;
            candidate = date.and_utc().timestamp();
            continue;
        }
        if !day_matches(spec, dt) {
            candidate = candidate - (candidate % 86_400) + 86_400;
            continue;
        }
        if !spec.hours.get(dt.hour() as usize).copied().unwrap_or(false) {
            candidate = (candidate / 3600 + 1) * 3600;
            continue;
        }
        if !spec.minutes.get(dt.minute() as usize).copied().unwrap_or(false) {
            let next_minute = (dt.minute() + 1..60).find(|minute| {
                spec.minutes
                    .get(*minute as usize)
                    .copied()
                    .unwrap_or(false)
            });
            if let Some(next_minute) = next_minute {
                candidate = candidate - i64::from(dt.minute()) * 60 + i64::from(next_minute) * 60;
            } else {
                candidate = (candidate / 3600 + 1) * 3600;
            }
            continue;
        }
        return Some(dt);
    }
    None
}

fn validate_cron_schedule(expression: &str) -> Result<(), LawsError> {
    let spec = parse_cron(expression)?;
    let epoch = DateTime::<Utc>::from_timestamp(0, 0)
        .ok_or_else(|| validation("The cron schedule is invalid."))?;
    let Some(first) = next_cron_after(&spec, epoch) else {
        return Ok(());
    };
    let mut cursor = first.timestamp_millis() - 1000;
    let limit = cursor + SPACING_HORIZON_MILLIS;
    let mut previous: Option<DateTime<Utc>> = None;
    for _ in 0..1000 {
        let Some(current_after) = DateTime::<Utc>::from_timestamp_millis(cursor) else {
            return Ok(());
        };
        let Some(next) = next_cron_after(&spec, current_after) else {
            return Ok(());
        };
        if next.timestamp_millis() > limit {
            return Ok(());
        }
        if let Some(previous) = previous {
            if next.timestamp_millis() - previous.timestamp_millis() < MIN_CRON_SPACING_MILLIS {
                return Err(validation(
                    "The cron schedule must be at least one hour apart.",
                ));
            }
        }
        previous = Some(next);
        cursor = next.timestamp_millis();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Scheduled actions
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct ParsedAction {
    name: String,
    namespace_name: String,
    role_arn: Option<String>,
    description: Option<String>,
    enabled: Option<bool>,
    start_millis: Option<i64>,
    end_millis: Option<i64>,
    schedule_specified: bool,
    schedule_at_millis: Option<i64>,
    schedule_cron: Option<String>,
    target_specified: bool,
    target_namespace: Option<String>,
    snapshot_name_prefix: Option<String>,
    retention: Option<i64>,
    snapshot_tags: Option<BTreeMap<String, String>>,
}

fn parse_epoch_from(node: &Value, field: &str) -> Result<Option<i64>, LawsError> {
    let Some(value) = node.get(field).filter(|value| !value.is_null()) else {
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

fn object_field(request: &Value, field: &str) -> Result<Option<Value>, LawsError> {
    match request.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) if value.is_object() => Ok(Some(value.clone())),
        Some(_) => Err(validation(format!("{field} must be an object."))),
    }
}

fn parse_action_tags(tags: Option<&Value>) -> Result<Option<BTreeMap<String, String>>, LawsError> {
    let Some(tags) = tags.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let Some(items) = tags.as_array() else {
        return Err(validation("tags must be an array of tags."));
    };
    let mut parsed = BTreeMap::new();
    for tag in items {
        let Some(object) = tag.as_object() else {
            return Err(validation("tags must contain only tag objects."));
        };
        let key = object.get("key").and_then(Value::as_str);
        let value = object.get("value").and_then(Value::as_str);
        let (Some(key), Some(value)) = (key, value) else {
            return Err(validation(
                "every tag needs a string key and a string value.",
            ));
        };
        parsed.insert(key.to_owned(), value.to_owned());
    }
    Ok(Some(parsed))
}

fn parse_scheduled_action(request: &Value) -> Result<ParsedAction, LawsError> {
    let mut action = ParsedAction {
        name: text(request, "scheduledActionName")?.unwrap_or_default(),
        namespace_name: text(request, "namespaceName")?.unwrap_or_default(),
        role_arn: text(request, "roleArn")?,
        description: text(request, "scheduledActionDescription")?,
        enabled: boolean_flag(request, "enabled")?,
        start_millis: parse_epoch_from(request, "startTime")?,
        end_millis: parse_epoch_from(request, "endTime")?,
        ..ParsedAction::default()
    };
    if let Some(schedule) = object_field(request, "schedule")? {
        action.schedule_specified = true;
        action.schedule_at_millis = parse_epoch_from(&schedule, "at")?;
        action.schedule_cron = text(&schedule, "cron")?;
    }
    if let Some(target) = object_field(request, "targetAction")? {
        let snapshot = object_field(&target, "createSnapshot")?;
        let Some(snapshot) = snapshot else {
            return Err(validation("targetAction must set createSnapshot."));
        };
        action.target_specified = true;
        action.target_namespace = text(&snapshot, "namespaceName")?;
        action.snapshot_name_prefix = text(&snapshot, "snapshotNamePrefix")?;
        action.retention = integer(&snapshot, "retentionPeriod")?;
        action.snapshot_tags = parse_action_tags(snapshot.get("tags"))?;
    }
    Ok(action)
}

fn boolean_flag(request: &Value, field: &str) -> Result<Option<bool>, LawsError> {
    match request.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => Err(validation(format!("{field} must be a boolean."))),
    }
}

fn snapshot_name_for_prefix(prefix: &str, scheduled_millis: i64) -> String {
    let suffix = format!(
        "-{}",
        DateTime::<Utc>::from_timestamp_millis(scheduled_millis)
            .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).unwrap())
            .format("%Y-%m-%d-%H-%M-%S")
    );
    let mut base = prefix.to_lowercase();
    let max_length = 255usize;
    if base.chars().count() + suffix.chars().count() > max_length {
        let keep = max_length - suffix.chars().count();
        base = base.chars().take(keep).collect();
    }
    format!("{base}{suffix}")
}

fn validate_schedule(action: &ParsedAction) -> Result<(), LawsError> {
    let has_at = action.schedule_at_millis.is_some();
    let has_cron = action
        .schedule_cron
        .as_deref()
        .is_some_and(|cron| !cron.trim().is_empty());
    if has_at == has_cron {
        return Err(validation("schedule must set exactly one of at and cron."));
    }
    if let Some(cron) = &action.schedule_cron {
        if !cron.trim().is_empty() {
            validate_cron_schedule(cron)?;
        }
    }
    Ok(())
}

fn validate_target(
    state: &RedshiftServerlessState,
    action: &ParsedAction,
    region: &str,
) -> Result<(), LawsError> {
    let Some(target_namespace) = &action.target_namespace else {
        return Err(validation("targetAction must set createSnapshot."));
    };
    require_namespace(state, target_namespace, region)?;
    if let Some(prefix) = &action.snapshot_name_prefix {
        let name = snapshot_name_for_prefix(prefix, 0);
        validate_snapshot_name(Some(&name))?;
    }
    if let Some(retention) = action.retention {
        if retention != -1 && !(1..=MAX_RETENTION_DAYS).contains(&retention) {
            return Err(validation(format!(
                "targetAction.createSnapshot.retentionPeriod must be -1 (indefinite) or between 1 and {MAX_RETENTION_DAYS}."
            )));
        }
    }
    Ok(())
}

fn validate_window(
    start_millis: Option<i64>,
    end_millis: Option<i64>,
) -> Result<(), LawsError> {
    if let (Some(start), Some(end)) = (start_millis, end_millis) {
        if end <= start {
            return Err(validation("endTime must be after startTime."));
        }
    }
    Ok(())
}

fn scheduled_action_live(
    state: &RedshiftServerlessState,
    action: &Value,
    region: &str,
) -> bool {
    let Some(namespace_name) = field_str(action, "namespaceName") else {
        return false;
    };
    find_namespace(state, &namespace_name, region)
        .and_then(|namespace| namespace_id(&namespace))
        .is_some_and(|id| Some(id) == field_str(action, "ownerId"))
}

fn require_scheduled_action(
    state: &RedshiftServerlessState,
    name: Option<String>,
    region: &str,
) -> Result<Value, LawsError> {
    let name = require_text_value(name, "scheduledActionName")?;
    let key = region_key(region, &name);
    let Some(record) = state
        .extras
        .scheduled_actions
        .get(&key)
        .map(|entry| entry.value().clone())
    else {
        return Err(not_found(format!(
            "The scheduled action {name} was not found."
        )));
    };
    if !scheduled_action_live(state, &record, region) {
        let _ = state.extras.scheduled_actions.remove(&key);
        return Err(not_found(format!(
            "The scheduled action {name} was not found."
        )));
    }
    Ok(record)
}

fn live_scheduled_actions(state: &RedshiftServerlessState, region: &str) -> Vec<Value> {
    let prefix = format!("{region}::");
    let entries: Vec<(String, Value)> = state
        .extras
        .scheduled_actions
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| (entry.key().clone(), entry.value().clone()))
        .collect();
    let mut live = Vec::new();
    for (key, record) in entries {
        if scheduled_action_live(state, &record, region) {
            live.push(record);
        } else {
            let _ = state.extras.scheduled_actions.remove(&key);
        }
    }
    live
}

fn epoch_seconds(millis: i64) -> f64 {
    millis as f64 / 1000.0
}

fn in_window(time_millis: i64, start: Option<i64>, end: Option<i64>) -> bool {
    start.map_or(true, |value| time_millis >= value)
        && end.map_or(true, |value| time_millis <= value)
}

fn next_invocation(record: &Value, now_millis: i64) -> Option<i64> {
    let enabled = record
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if !enabled {
        return None;
    }
    let start = field_i64(record, "startTimeMillis");
    let end = field_i64(record, "endTimeMillis");
    let candidate = if let Some(at) = field_i64(record, "scheduleAtMillis") {
        if at > now_millis {
            Some(at)
        } else {
            None
        }
    } else {
        let cron = field_str(record, "scheduleCron")?;
        let spec = parse_cron(&cron).ok()?;
        let search_from = match start {
            Some(start) if start > now_millis => start - 1,
            _ => now_millis,
        };
        let after = DateTime::<Utc>::from_timestamp_millis(search_from)?;
        next_cron_after(&spec, after).map(|value| value.timestamp_millis())
    }?;
    if in_window(candidate, start, end) {
        Some(candidate)
    } else {
        None
    }
}

fn scheduled_action_node(record: &Value) -> Value {
    let now_millis = Utc::now().timestamp_millis();
    let mut node = Map::new();
    if let Some(end) = field_i64(record, "endTimeMillis") {
        node.insert("endTime".into(), json!(epoch_seconds(end)));
    }
    node.insert(
        "namespaceName".into(),
        record.get("namespaceName").cloned().unwrap_or(Value::Null),
    );
    let invocations: Vec<Value> = next_invocation(record, now_millis)
        .map(|value| vec![json!(epoch_seconds(value))])
        .unwrap_or_default();
    node.insert("nextInvocations".into(), Value::Array(invocations));
    node.insert(
        "roleArn".into(),
        record.get("roleArn").cloned().unwrap_or(Value::Null),
    );
    let mut schedule = Map::new();
    if let Some(at) = field_i64(record, "scheduleAtMillis") {
        schedule.insert("at".into(), json!(epoch_seconds(at)));
    } else {
        schedule.insert(
            "cron".into(),
            record.get("scheduleCron").cloned().unwrap_or(Value::Null),
        );
    }
    node.insert("schedule".into(), Value::Object(schedule));
    if let Some(description) = record.get("scheduledActionDescription").filter(|v| !v.is_null()) {
        node.insert("scheduledActionDescription".into(), description.clone());
    }
    for field in ["scheduledActionName", "scheduledActionUuid"] {
        if let Some(value) = record.get(field).filter(|v| !v.is_null()) {
            node.insert(field.into(), value.clone());
        }
    }
    if let Some(start) = field_i64(record, "startTimeMillis") {
        node.insert("startTime".into(), json!(epoch_seconds(start)));
    }
    let enabled = record
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    node.insert(
        "state".into(),
        json!(if enabled { "ACTIVE" } else { "DISABLED" }),
    );
    let mut create_snapshot = Map::new();
    create_snapshot.insert(
        "namespaceName".into(),
        record
            .get("targetNamespaceName")
            .cloned()
            .unwrap_or(Value::Null),
    );
    if let Some(retention) = field_i64(record, "retentionPeriod") {
        create_snapshot.insert("retentionPeriod".into(), json!(retention));
    }
    create_snapshot.insert(
        "snapshotNamePrefix".into(),
        record
            .get("snapshotNamePrefix")
            .cloned()
            .unwrap_or(Value::Null),
    );
    if let Some(Value::Object(tags)) = record.get("snapshotTags") {
        let list: Vec<Value> = tags
            .iter()
            .map(|(key, value)| json!({"key": key, "value": value}))
            .collect();
        create_snapshot.insert("tags".into(), Value::Array(list));
    }
    node.insert(
        "targetAction".into(),
        json!({"createSnapshot": Value::Object(create_snapshot)}),
    );
    Value::Object(node)
}

fn create_scheduled_action(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let action = parse_scheduled_action(request)?;
    let namespace = require_namespace(state, &action.namespace_name, region)?;
    validate_schedule(&action)?;
    validate_target(state, &action, region)?;
    validate_window(action.start_millis, action.end_millis)?;
    if live_scheduled_actions(state, region)
        .iter()
        .any(|record| field_str(record, "scheduledActionName").as_deref() == Some(action.name.as_str()))
    {
        return Err(conflict(format!(
            "The scheduled action {} already exists.",
            action.name
        )));
    }
    let mut record = Map::new();
    record.insert("scheduledActionName".into(), json!(action.name));
    record.insert("namespaceName".into(), json!(action.namespace_name));
    record.insert("roleArn".into(), json!(action.role_arn));
    if let Some(description) = action.description {
        record.insert("scheduledActionDescription".into(), json!(description));
    }
    record.insert(
        "enabled".into(),
        json!(action.enabled.unwrap_or(true)),
    );
    if let Some(start) = action.start_millis {
        record.insert("startTimeMillis".into(), json!(start));
    }
    if let Some(end) = action.end_millis {
        record.insert("endTimeMillis".into(), json!(end));
    }
    if let Some(at) = action.schedule_at_millis {
        record.insert("scheduleAtMillis".into(), json!(at));
    }
    if let Some(cron) = &action.schedule_cron {
        record.insert("scheduleCron".into(), json!(cron));
    }
    record.insert(
        "targetNamespaceName".into(),
        json!(action.target_namespace),
    );
    record.insert(
        "snapshotNamePrefix".into(),
        json!(action.snapshot_name_prefix),
    );
    if let Some(retention) = action.retention {
        record.insert("retentionPeriod".into(), json!(retention));
    }
    if let Some(tags) = &action.snapshot_tags {
        let object: Map<String, Value> = tags
            .iter()
            .map(|(key, value)| (key.clone(), json!(value)))
            .collect();
        record.insert("snapshotTags".into(), Value::Object(object));
    }
    record.insert("ownerId".into(), json!(namespace_id(&namespace)));
    record.insert(
        "scheduledActionUuid".into(),
        json!(Uuid::new_v4().to_string()),
    );
    let record = Value::Object(record);
    state.extras.scheduled_actions.insert(
        region_key(region, &action.name),
        record.clone(),
    );
    Ok(json!({"scheduledAction": scheduled_action_node(&record)}))
}

fn get_scheduled_action(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let record = require_scheduled_action(state, text(request, "scheduledActionName")?, region)?;
    Ok(json!({"scheduledAction": scheduled_action_node(&record)}))
}

fn list_scheduled_actions(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let namespace_filter = text(request, "namespaceName")?;
    let max_results = integer(request, "maxResults")?;
    let next_token = text(request, "nextToken")?;
    let mut wrappers: Vec<Value> = live_scheduled_actions(state, region)
        .into_iter()
        .filter(|record| {
            namespace_filter.as_deref().map_or(true, |wanted| {
                field_str(record, "namespaceName").as_deref() == Some(wanted)
            })
        })
        .map(|record| {
            let name = field_str(&record, "scheduledActionName").unwrap_or_default();
            let namespace = field_str(&record, "namespaceName").unwrap_or_default();
            json!({
                "cursor": name,
                "item": {"namespaceName": namespace, "scheduledActionName": field_str(&record, "scheduledActionName").unwrap_or_default()}
            })
        })
        .collect();
    wrappers.sort_by(|left, right| field_str(left, "cursor").cmp(&field_str(right, "cursor")));
    let (page, token) = paginate(
        wrappers,
        "cursor",
        max_results,
        next_token.as_deref(),
        "scheduled-action",
        "InvalidPaginationException",
        "Invalid nextToken.",
    )?;
    let items: Vec<Value> = page
        .into_iter()
        .filter_map(|wrapper| wrapper.get("item").cloned())
        .collect();
    let mut response = Map::new();
    response.insert("scheduledActions".into(), Value::Array(items));
    if let Some(token) = token {
        response.insert("nextToken".into(), json!(token));
    }
    Ok(Value::Object(response))
}

fn update_scheduled_action(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let changes = parse_scheduled_action(request)?;
    let current = require_scheduled_action(state, Some(changes.name.clone()), region)?;
    let mut updated = current.as_object().cloned().unwrap_or_default();
    if let Some(role) = changes.role_arn.clone() {
        updated.insert("roleArn".into(), json!(role));
    }
    if let Some(description) = changes.description.clone() {
        updated.insert("scheduledActionDescription".into(), json!(description));
    }
    if let Some(enabled) = changes.enabled {
        updated.insert("enabled".into(), json!(enabled));
    }
    if let Some(start) = changes.start_millis {
        updated.insert("startTimeMillis".into(), json!(start));
    }
    if let Some(end) = changes.end_millis {
        updated.insert("endTimeMillis".into(), json!(end));
    }
    if changes.schedule_specified {
        validate_schedule(&changes)?;
        updated.remove("scheduleAtMillis");
        updated.remove("scheduleCron");
        if let Some(at) = changes.schedule_at_millis {
            updated.insert("scheduleAtMillis".into(), json!(at));
        }
        if let Some(cron) = &changes.schedule_cron {
            updated.insert("scheduleCron".into(), json!(cron));
        }
    }
    let changes_target = changes.target_specified
        || changes.target_namespace.is_some()
        || changes.snapshot_name_prefix.is_some()
        || changes.retention.is_some()
        || changes.snapshot_tags.is_some();
    if changes_target {
        validate_target(state, &changes, region)?;
        updated.insert(
            "targetNamespaceName".into(),
            json!(changes.target_namespace),
        );
        updated.insert(
            "snapshotNamePrefix".into(),
            json!(changes.snapshot_name_prefix),
        );
        match changes.retention {
            Some(retention) => {
                updated.insert("retentionPeriod".into(), json!(retention));
            }
            None => {
                updated.remove("retentionPeriod");
            }
        }
        match &changes.snapshot_tags {
            Some(tags) => {
                let object: Map<String, Value> = tags
                    .iter()
                    .map(|(key, value)| (key.clone(), json!(value)))
                    .collect();
                updated.insert("snapshotTags".into(), Value::Object(object));
            }
            None => {
                updated.remove("snapshotTags");
            }
        }
    }
    let start = updated.get("startTimeMillis").and_then(Value::as_i64);
    let end = updated.get("endTimeMillis").and_then(Value::as_i64);
    validate_window(start, end)?;
    let updated = Value::Object(updated);
    state.extras.scheduled_actions.insert(
        region_key(region, &changes.name),
        updated.clone(),
    );
    Ok(json!({"scheduledAction": scheduled_action_node(&updated)}))
}

fn delete_scheduled_action(
    state: &RedshiftServerlessState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state
        .extras
        .turn
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let name = require_text_value(text(request, "scheduledActionName")?, "scheduledActionName")?;
    let existing = require_scheduled_action(state, Some(name.clone()), region)?;
    let _ = state
        .extras
        .scheduled_actions
        .remove(&region_key(region, &name));
    Ok(json!({"scheduledAction": scheduled_action_node(&existing)}))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> RedshiftServerlessState {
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

    fn create_namespace(state: &RedshiftServerlessState, name: &str) -> Value {
        super::super::redshift_serverless::handle_request_sync_for_test(state, "CreateNamespace", json!({
            "namespaceName": name,
            "adminUserPassword": "SuperSecret123!"
        }))
    }

    fn create_workgroup(state: &RedshiftServerlessState, name: &str, namespace: &str) -> Value {
        super::super::redshift_serverless::handle_request_sync_for_test(state, "CreateWorkgroup", json!({
            "workgroupName": name,
            "namespaceName": namespace
        }))
    }

    fn run(state: &RedshiftServerlessState, action: &str, request: Value) -> Result<Value, LawsError> {
        dispatch_inner(state, action, &request, "us-east-1")
    }

    #[test]
    fn usage_limit_shapes_and_defaults() {
        let state = state();
        create_namespace(&state, "ns-lim");
        let workgroup = create_workgroup(&state, "wg-lim", "ns-lim");
        let arn = workgroup["workgroup"]["workgroupArn"].as_str().unwrap().to_owned();

        // AC-1: amount missing is rejected with the shape's message.
        let missing = run(
            &state,
            "CreateUsageLimit",
            json!({"resourceArn": arn, "usageType": "serverless-compute"}),
        )
        .unwrap_err();
        assert_eq!(error_code(&missing), ("ValidationException", 400));
        assert_eq!(error_message(missing), "amount is required.");

        let created = run(
            &state,
            "CreateUsageLimit",
            json!({"resourceArn": arn, "usageType": "serverless-compute", "amount": 100}),
        )
        .unwrap();
        let limit = &created["usageLimit"];
        assert_eq!(limit["period"], "monthly");
        assert_eq!(limit["breachAction"], "log");
        assert_eq!(limit["usageType"], "serverless-compute");
        assert_eq!(limit["amount"], 100);
        assert!(limit["usageLimitArn"]
            .as_str()
            .unwrap()
            .starts_with("arn:aws:redshift-serverless:us-east-1:"));
        let id = limit["usageLimitId"].as_str().unwrap().to_owned();
        let listed = run(&state, "ListUsageLimits", json!({"resourceArn": arn})).unwrap();
        assert_eq!(listed["usageLimits"].as_array().unwrap().len(), 1);
        let updated = run(
            &state,
            "UpdateUsageLimit",
            json!({"usageLimitId": id, "amount": 250, "breachAction": "deactivate"}),
        )
        .unwrap();
        assert_eq!(updated["usageLimit"]["amount"], 250);
        assert_eq!(updated["usageLimit"]["breachAction"], "deactivate");
        let negative = run(
            &state,
            "UpdateUsageLimit",
            json!({"usageLimitId": id, "amount": 0}),
        )
        .unwrap_err();
        assert_eq!(error_message(negative), "amount must be a positive number.");
        let bad_usage = run(
            &state,
            "CreateUsageLimit",
            json!({"resourceArn": arn, "usageType": "bogus", "amount": 1}),
        )
        .unwrap_err();
        assert_eq!(error_code(&bad_usage), ("ValidationException", 400));
        let deleted = run(&state, "DeleteUsageLimit", json!({"usageLimitId": id})).unwrap();
        assert_eq!(deleted["usageLimit"]["usageLimitId"], id.as_str());
        let gone = run(&state, "GetUsageLimit", json!({"usageLimitId": id})).unwrap_err();
        assert_eq!(error_code(&gone), ("ResourceNotFoundException", 400));
        assert_eq!(
            error_message(gone),
            format!("The usage limit {id} was not found.")
        );
    }

    #[test]
    fn unknown_parents_are_not_found() {
        let state = state();
        create_namespace(&state, "ns-parent");
        // AC-2: usage limit, endpoint and custom domain with a missing parent workgroup.
        let limit = run(
            &state,
            "CreateUsageLimit",
            json!({"resourceArn": "arn:aws:redshift-serverless:us-east-1:000000000000:workgroup/missing", "usageType": "serverless-compute", "amount": 5}),
        )
        .unwrap_err();
        assert_eq!(error_code(&limit), ("ResourceNotFoundException", 400));
        assert_eq!(
            error_message(limit),
            "The resource arn:aws:redshift-serverless:us-east-1:000000000000:workgroup/missing was not found."
        );
        let endpoint = run(
            &state,
            "CreateEndpointAccess",
            json!({"endpointName": "ep-missing", "subnetIds": ["subnet-1"], "workgroupName": "missing"}),
        )
        .unwrap_err();
        assert_eq!(error_code(&endpoint), ("ResourceNotFoundException", 400));
        assert_eq!(
            error_message(endpoint),
            "The workgroup missing was not found."
        );
        let domain = run(
            &state,
            "CreateCustomDomainAssociation",
            json!({"workgroupName": "missing", "customDomainName": "db.example.com", "customDomainCertificateArn": "arn:aws:acm:us-east-1:000000000000:certificate/abc"}),
        )
        .unwrap_err();
        assert_eq!(error_code(&domain), ("ResourceNotFoundException", 400));
        assert_eq!(
            error_message(domain),
            "The workgroup missing was not found."
        );
        let track = run(&state, "GetTrack", json!({"trackName": "nope"})).unwrap_err();
        assert_eq!(error_code(&track), ("ResourceNotFoundException", 400));
        assert_eq!(error_message(track), "The track nope was not found.");
        let reservation = run(&state, "GetReservation", json!({"reservationId": "r-1"})).unwrap_err();
        assert_eq!(
            error_message(reservation),
            "The reservation r-1 was not found."
        );
        let offering = run(
            &state,
            "CreateReservation",
            json!({"capacity": 1, "offeringId": "o-1"}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(offering),
            "The reservation offering o-1 was not found."
        );
    }

    #[test]
    fn schedules_parse_and_compute_next_runs() {
        let state = state();
        create_namespace(&state, "ns-sched");
        let now = Utc::now().timestamp();
        let at = now + 7200;
        let at_action = run(
            &state,
            "CreateScheduledAction",
            json!({
                "scheduledActionName": "at-action",
                "namespaceName": "ns-sched",
                "roleArn": "arn:aws:iam::000000000000:role/sched",
                "schedule": {"at": at as f64},
                "targetAction": {"createSnapshot": {"namespaceName": "ns-sched", "snapshotNamePrefix": "auto"}}
            }),
        )
        .unwrap();
        let invocations = at_action["scheduledAction"]["nextInvocations"].as_array().unwrap();
        assert_eq!(invocations.len(), 1);
        assert_eq!(invocations[0].as_f64().unwrap(), at as f64);
        assert_eq!(at_action["scheduledAction"]["state"], "ACTIVE");
        assert_eq!(at_action["scheduledAction"]["schedule"]["at"].as_f64().unwrap(), at as f64);

        let cron_action = run(
            &state,
            "CreateScheduledAction",
            json!({
                "scheduledActionName": "cron-action",
                "namespaceName": "ns-sched",
                "roleArn": "arn:aws:iam::000000000000:role/sched",
                "schedule": {"cron": "cron(0 12 * * ? *)"},
                "targetAction": {"createSnapshot": {"namespaceName": "ns-sched", "snapshotNamePrefix": "auto"}}
            }),
        )
        .unwrap();
        let node = &cron_action["scheduledAction"];
        let next = node["nextInvocations"].as_array().unwrap();
        assert_eq!(next.len(), 1);
        let seconds = next[0].as_f64().unwrap() as i64;
        assert!(seconds > now);
        assert_eq!(seconds % 86_400, 12 * 3600);
        assert_eq!(node["schedule"]["cron"], "cron(0 12 * * ? *)");

        for bad in [
            json!({"cron": "cron(not a cron)"}),
            json!({"cron": "cron(* * * * ? *)"}),
            json!({"at": (now + 60) as f64, "cron": "cron(0 12 * * ? *)"}),
            json!({}),
        ] {
            let error = run(
                &state,
                "CreateScheduledAction",
                json!({
                    "scheduledActionName": "bad-action",
                    "namespaceName": "ns-sched",
                    "roleArn": "arn:aws:iam::000000000000:role/sched",
                    "schedule": bad,
                    "targetAction": {"createSnapshot": {"namespaceName": "ns-sched", "snapshotNamePrefix": "auto"}}
                }),
            )
            .unwrap_err();
            assert_eq!(error_code(&error), ("ValidationException", 400));
        }
        let listed = run(&state, "ListScheduledActions", json!({"namespaceName": "ns-sched"})).unwrap();
        assert_eq!(listed["scheduledActions"].as_array().unwrap().len(), 2);
        let disabled = run(
            &state,
            "UpdateScheduledAction",
            json!({"scheduledActionName": "at-action", "enabled": false}),
        )
        .unwrap();
        assert_eq!(disabled["scheduledAction"]["state"], "DISABLED");
        assert!(disabled["scheduledAction"]["nextInvocations"]
            .as_array()
            .unwrap()
            .is_empty());
        let bad_window = run(
            &state,
            "UpdateScheduledAction",
            json!({"scheduledActionName": "at-action", "startTime": (now + 100) as f64, "endTime": (now + 50) as f64}),
        )
        .unwrap_err();
        assert_eq!(error_message(bad_window), "endTime must be after startTime.");
        let deleted = run(
            &state,
            "DeleteScheduledAction",
            json!({"scheduledActionName": "at-action"}),
        )
        .unwrap();
        assert_eq!(
            deleted["scheduledAction"]["scheduledActionName"],
            "at-action"
        );
        let gone = run(
            &state,
            "GetScheduledAction",
            json!({"scheduledActionName": "at-action"}),
        )
        .unwrap_err();
        assert_eq!(error_message(gone), "The scheduled action at-action was not found.");
    }

    #[test]
    fn resource_policy_lifecycle() {
        let state = state();
        create_namespace(&state, "ns-pol");
        let snapshot = super::super::redshift_serverless::handle_request_sync_for_test(
            &state,
            "CreateSnapshot",
            json!({"namespaceName": "ns-pol", "snapshotName": "snap-pol"}),
        );
        let arn = snapshot["snapshot"]["snapshotArn"].as_str().unwrap().to_owned();
        let policy_doc = r#"{"Version":"2012-10-17","Statement":[]}"#;
        let put = run(
            &state,
            "PutResourcePolicy",
            json!({"resourceArn": arn, "policy": policy_doc}),
        )
        .unwrap();
        assert_eq!(put["resourcePolicy"]["policy"], policy_doc);
        assert_eq!(put["resourcePolicy"]["resourceArn"], arn.as_str());
        let got = run(&state, "GetResourcePolicy", json!({"resourceArn": arn})).unwrap();
        assert_eq!(got["resourcePolicy"]["policy"], policy_doc);
        let invalid = run(
            &state,
            "PutResourcePolicy",
            json!({"resourceArn": arn, "policy": "not json"}),
        )
        .unwrap_err();
        assert_eq!(error_code(&invalid), ("ValidationException", 400));
        assert_eq!(error_message(invalid), "policy must be a JSON policy document.");
        run(&state, "DeleteResourcePolicy", json!({"resourceArn": arn})).unwrap();
        let gone = run(&state, "GetResourcePolicy", json!({"resourceArn": arn})).unwrap_err();
        assert_eq!(error_code(&gone), ("ResourceNotFoundException", 400));
        assert_eq!(
            error_message(gone),
            format!("The resource {arn} has no resource policy.")
        );
        // A snapshot recreated under the same name never inherits the old policy.
        super::super::redshift_serverless::handle_request_sync_for_test(
            &state,
            "DeleteSnapshot",
            json!({"snapshotName": "snap-pol"}),
        );
        let snapshot2 = super::super::redshift_serverless::handle_request_sync_for_test(
            &state,
            "CreateSnapshot",
            json!({"namespaceName": "ns-pol", "snapshotName": "snap-pol"}),
        );
        let arn2 = snapshot2["snapshot"]["snapshotArn"].as_str().unwrap().to_owned();
        run(
            &state,
            "PutResourcePolicy",
            json!({"resourceArn": arn2, "policy": policy_doc}),
        )
        .unwrap();
        super::super::redshift_serverless::handle_request_sync_for_test(
            &state,
            "DeleteSnapshot",
            json!({"snapshotName": "snap-pol"}),
        );
        super::super::redshift_serverless::handle_request_sync_for_test(
            &state,
            "CreateSnapshot",
            json!({"namespaceName": "ns-pol", "snapshotName": "snap-pol"}),
        );
        let stale = run(&state, "GetResourcePolicy", json!({"resourceArn": arn2})).unwrap_err();
        assert_eq!(error_code(&stale), ("ResourceNotFoundException", 400));
    }

    #[test]
    fn endpoints_domains_copies_and_tracks() {
        let state = state();
        create_namespace(&state, "ns-ext");
        create_workgroup(&state, "wg-ext", "ns-ext");
        let endpoint = run(
            &state,
            "CreateEndpointAccess",
            json!({"endpointName": "ep-one", "workgroupName": "wg-ext", "subnetIds": ["subnet-1", "subnet-2"], "vpcSecurityGroupIds": ["sg-1"]}),
        )
        .unwrap();
        let ep = &endpoint["endpoint"];
        assert_eq!(ep["endpointStatus"], "ACTIVE");
        assert_eq!(ep["workgroupName"], "wg-ext");
        assert_eq!(ep["vpcSecurityGroups"], json!([{"vpcSecurityGroupId": "sg-1", "status": "active"}]));
        assert_eq!(ep["vpcEndpoint"]["networkInterfaces"].as_array().unwrap().len(), 2);
        assert!(ep["vpcEndpoint"]["vpcEndpointId"].as_str().unwrap().starts_with("vpce-"));
        let updated = run(
            &state,
            "UpdateEndpointAccess",
            json!({"endpointName": "ep-one", "vpcSecurityGroupIds": ["sg-2"]}),
        )
        .unwrap();
        assert_eq!(updated["endpoint"]["vpcSecurityGroups"][0]["vpcSecurityGroupId"], "sg-2");
        let listed = run(&state, "ListEndpointAccess", json!({"workgroupName": "wg-ext"})).unwrap();
        assert_eq!(listed["endpoints"].as_array().unwrap().len(), 1);
        let wrong_vpc = run(&state, "ListEndpointAccess", json!({"vpcId": "vpc-1"})).unwrap();
        assert_eq!(wrong_vpc["endpoints"].as_array().unwrap().len(), 0);
        let bad_name = run(
            &state,
            "CreateEndpointAccess",
            json!({"endpointName": "bad--name", "workgroupName": "wg-ext", "subnetIds": ["subnet-1"]}),
        )
        .unwrap_err();
        assert_eq!(error_code(&bad_name), ("ValidationException", 400));

        let domain = run(
            &state,
            "CreateCustomDomainAssociation",
            json!({"workgroupName": "wg-ext", "customDomainName": "db.example.com", "customDomainCertificateArn": "arn:aws:acm:us-east-1:000000000000:certificate/abc"}),
        )
        .unwrap();
        assert_eq!(domain["customDomainName"], "db.example.com");
        assert_eq!(domain["workgroupName"], "wg-ext");
        assert!(domain.get("customDomainCertificateExpiryTime").is_none());
        let dup_domain = run(
            &state,
            "CreateCustomDomainAssociation",
            json!({"workgroupName": "wg-ext", "customDomainName": "other.example.com", "customDomainCertificateArn": "arn:aws:acm:us-east-1:000000000000:certificate/abc"}),
        )
        .unwrap_err();
        assert_eq!(error_code(&dup_domain), ("ConflictException", 400));
        let listed_domains =
            run(&state, "ListCustomDomainAssociations", json!({"customDomainName": "db.example.com"})).unwrap();
        assert_eq!(listed_domains["associations"].as_array().unwrap().len(), 1);
        let cred = super::super::redshift_serverless::handle_request_sync_for_test(
            &state,
            "GetCredentials",
            json!({"customDomainName": "db.example.com"}),
        );
        assert_eq!(cred["dbUser"], "IAMR:floci");
        let updated_domain = run(
            &state,
            "UpdateCustomDomainAssociation",
            json!({"workgroupName": "wg-ext", "customDomainName": "db.example.com", "customDomainCertificateArn": "arn:aws:acm:us-east-1:000000000000:certificate/def"}),
        )
        .unwrap();
        assert_eq!(updated_domain["customDomainCertificateArn"], "arn:aws:acm:us-east-1:000000000000:certificate/def");

        let copy = run(
            &state,
            "CreateSnapshotCopyConfiguration",
            json!({"namespaceName": "ns-ext", "destinationRegion": "us-west-2", "snapshotRetentionPeriod": 7}),
        )
        .unwrap();
        let config = &copy["snapshotCopyConfiguration"];
        assert_eq!(config["destinationRegion"], "us-west-2");
        assert_eq!(config["snapshotRetentionPeriod"], 7);
        let copy_id = config["snapshotCopyConfigurationId"].as_str().unwrap().to_owned();
        let same_region = run(
            &state,
            "CreateSnapshotCopyConfiguration",
            json!({"namespaceName": "ns-ext", "destinationRegion": "us-east-1"}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(same_region),
            "destinationRegion must differ from the namespace's Region."
        );
        let bad_region = run(
            &state,
            "CreateSnapshotCopyConfiguration",
            json!({"namespaceName": "ns-ext", "destinationRegion": "moon-1"}),
        )
        .unwrap_err();
        assert_eq!(error_message(bad_region), "destinationRegion moon-1 is not a known Region.");
        let copies = run(&state, "ListSnapshotCopyConfigurations", json!({"namespaceName": "ns-ext"})).unwrap();
        assert_eq!(copies["snapshotCopyConfigurations"].as_array().unwrap().len(), 1);
        let updated_copy = run(
            &state,
            "UpdateSnapshotCopyConfiguration",
            json!({"snapshotCopyConfigurationId": copy_id, "snapshotRetentionPeriod": 14}),
        )
        .unwrap();
        assert_eq!(updated_copy["snapshotCopyConfiguration"]["snapshotRetentionPeriod"], 14);
        let deleted_copy = run(
            &state,
            "DeleteSnapshotCopyConfiguration",
            json!({"snapshotCopyConfigurationId": copy_id}),
        )
        .unwrap();
        assert_eq!(deleted_copy["snapshotCopyConfiguration"]["snapshotCopyConfigurationId"], copy_id.as_str());

        let tracks = run(&state, "ListTracks", json!({})).unwrap();
        assert_eq!(tracks["tracks"].as_array().unwrap().len(), 2);
        let track = run(&state, "GetTrack", json!({"trackName": "current"})).unwrap();
        assert_eq!(track["track"]["trackName"], "current");
        let managed = run(&state, "ListManagedWorkgroups", json!({})).unwrap();
        assert_eq!(managed["managedWorkgroups"], json!([]));
        let reservations = run(&state, "ListReservations", json!({})).unwrap();
        assert_eq!(reservations["reservationsList"], json!([]));
        let offerings = run(&state, "ListReservationOfferings", json!({})).unwrap();
        assert_eq!(offerings["reservationOfferingsList"], json!([]));
        let offering = run(&state, "GetReservationOffering", json!({"offeringId": "o-2"})).unwrap_err();
        assert_eq!(error_message(offering), "The reservation offering o-2 was not found.");
    }

    #[test]
    fn recreated_workgroup_inherits_nothing() {
        let state = state();
        create_namespace(&state, "ns-recreate");
        create_workgroup(&state, "wg-recreate", "ns-recreate");
        run(
            &state,
            "CreateEndpointAccess",
            json!({"endpointName": "ep-recreate", "workgroupName": "wg-recreate", "subnetIds": ["subnet-1"]}),
        )
        .unwrap();
        run(
            &state,
            "CreateCustomDomainAssociation",
            json!({"workgroupName": "wg-recreate", "customDomainName": "db.recreate.com", "customDomainCertificateArn": "arn:aws:acm:us-east-1:000000000000:certificate/abc"}),
        )
        .unwrap();
        super::super::redshift_serverless::handle_request_sync_for_test(
            &state,
            "DeleteWorkgroup",
            json!({"workgroupName": "wg-recreate"}),
        );
        create_workgroup(&state, "wg-recreate", "ns-recreate");
        // AC-2/owner-id: same name, new workgroup id must not inherit endpoints or domains.
        let endpoint = run(&state, "GetEndpointAccess", json!({"endpointName": "ep-recreate"})).unwrap_err();
        assert_eq!(error_code(&endpoint), ("ResourceNotFoundException", 400));
        assert_eq!(error_message(endpoint), "The endpoint ep-recreate was not found.");
        let domain = run(
            &state,
            "GetCustomDomainAssociation",
            json!({"workgroupName": "wg-recreate", "customDomainName": "db.recreate.com"}),
        )
        .unwrap_err();
        assert_eq!(error_code(&domain), ("ResourceNotFoundException", 400));
        assert_eq!(
            error_message(domain),
            "The custom domain db.recreate.com is not associated with the workgroup wg-recreate."
        );
        let endpoints = run(&state, "ListEndpointAccess", json!({})).unwrap();
        assert_eq!(endpoints["endpoints"], json!([]));
        let domains = run(&state, "ListCustomDomainAssociations", json!({})).unwrap();
        assert_eq!(domains["associations"], json!([]));
    }

    #[tokio::test]
    async fn coverage_every_floci_action_is_known() {
        let state = state();
        for action in FLOCI_HANDLER_ACTIONS {
            let target = format!("RedshiftServerless.{action}");
            let response = super::super::redshift_serverless::handle_request(
                &state,
                &target,
                &json!({}),
                "us-east-1",
            )
            .await;
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                !text.contains("UnknownOperationException"),
                "action {action} fell through to unknown: {text}"
            );
        }
    }
}
