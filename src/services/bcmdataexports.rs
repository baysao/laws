//! BCM Data Exports control plane: export CRUD plus the execution records
//! `ListExecutions`/`GetExecution` read.
//!
//! Emission is a record, not an object: `CreateExport` writes one
//! `DELIVERY_SUCCESS` execution row and no S3 file (DEBT-002).

use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::pagination::paginate_json;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::tags::{self, Tags};

const MAX_PAGE_SIZE: usize = 300;
const MAX_TAGS: usize = 200;

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct DataQuery {
    pub query_statement: String,
    #[serde(default)]
    pub table_configurations: Value,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct S3OutputConfigurations {
    pub compression: Option<String>,
    pub format: Option<String>,
    pub output_type: Option<String>,
    pub overwrite: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct S3Destination {
    pub s3_bucket: String,
    pub s3_prefix: String,
    pub s3_region: String,
    pub s3_output_configurations: Option<S3OutputConfigurations>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct DestinationConfiguration {
    pub s3_destination: S3Destination,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct RefreshCadence {
    pub frequency: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Export {
    pub arn: String,
    pub name: String,
    pub description: Option<String>,
    pub data_query: DataQuery,
    pub destination_configurations: DestinationConfiguration,
    pub refresh_cadence: RefreshCadence,
    pub created_at: u64,
    pub last_updated_at: u64,
    pub status: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Execution {
    pub id: String,
    pub export_arn: String,
    pub status: String,
    pub created_by: String,
    pub created_at: u64,
    pub completed_at: u64,
    pub status_reason: Option<String>,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct BcmDataExportsState {
    pub exports: PersistedDashMap<Export>,
    pub executions: PersistedDashMap<Execution>,
    pub tags: PersistedDashMap<Tags>,
}

impl BcmDataExportsState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            exports: PersistedDashMap::new("bcm_exports", db),
            executions: PersistedDashMap::new("bcm_executions", db),
            tags: PersistedDashMap::new("bcm_tags", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub async fn handle_request(
    state: &BcmDataExportsState,
    target: &str,
    payload: &Value,
) -> Response {
    let action = target.rsplit('.').next().unwrap_or(target);
    match dispatch(state, action, payload) {
        Ok(body) => (
            StatusCode::OK,
            [("Content-Type", "application/x-amz-json-1.1")],
            body.to_string(),
        )
            .into_response(),
        Err(e) => e
            .named(
                ("ResourceNotFoundException", 400),
                ("ValidationException", 400),
            )
            .into_response(),
    }
}

fn dispatch(state: &BcmDataExportsState, action: &str, payload: &Value) -> Result<Value, LawsError> {
    match action {
        "CreateExport" => create_export(state, payload),
        "GetExport" => get_export(state, payload),
        "ListExports" => list_exports(state, payload),
        "UpdateExport" => update_export(state, payload),
        "DeleteExport" => delete_export(state, payload),
        "ListExecutions" => list_executions(state, payload),
        "GetExecution" => get_execution(state, payload),
        other => Err(LawsError::Service {
            code: "UnknownOperationException",
            status: 400,
            message: format!("Unknown operation: AWSBillingAndCostManagementDataExports.{other}"),
        }),
    }
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn create_export(state: &BcmDataExportsState, payload: &Value) -> Result<Value, LawsError> {
    let incoming = parse_export(payload)?;
    let new_tags = tags::from_list(&payload["ResourceTags"]);
    validate_tags(&new_tags)?;

    if find_by_name(state, &incoming.name).is_some() {
        return Err(invalid(format!(
            "An export with the name {} already exists.",
            incoming.name
        )));
    }

    let arn = format!(
        "arn:aws:bcm-data-exports:{}:{}:export/{}",
        region(),
        account_id(),
        incoming.name
    );
    let now = epoch_secs();
    state.exports.insert(
        arn.clone(),
        Export {
            arn: arn.clone(),
            name: incoming.name,
            description: incoming.description,
            data_query: incoming.data_query,
            destination_configurations: incoming.destination_configurations,
            refresh_cadence: incoming.refresh_cadence,
            created_at: now,
            last_updated_at: now,
            status: "HEALTHY".to_string(),
        },
    );
    if !new_tags.is_empty() {
        tags::add(&state.tags, &arn, new_tags);
    }

    // floci emits synchronously on create; laws records the delivery only.
    let execution = Execution {
        id: uuid::Uuid::new_v4().to_string(),
        export_arn: arn.clone(),
        status: "DELIVERY_SUCCESS".to_string(),
        created_by: "USER".to_string(),
        created_at: now,
        completed_at: now,
        status_reason: None,
    };
    state
        .executions
        .insert(execution_key(&arn, &execution.id), execution);

    Ok(json!({ "ExportArn": arn }))
}

fn get_export(state: &BcmDataExportsState, payload: &Value) -> Result<Value, LawsError> {
    let export = require_export(state, &payload["ExportArn"])?;
    Ok(json!({ "Export": export_json(&export) }))
}

fn list_exports(state: &BcmDataExportsState, payload: &Value) -> Result<Value, LawsError> {
    check_page_size(payload)?;
    let mut exports: Vec<Export> = state
        .exports
        .iter()
        .map(|entry| entry.value().clone())
        .collect();
    exports.sort_by(|a, b| a.arn.cmp(&b.arn));

    let page = paginate_json(
        payload,
        exports,
        &["MaxResults"],
        &["NextToken"],
        MAX_PAGE_SIZE,
    );
    let mut body = json!({
        "Exports": page
            .items
            .iter()
            .map(|e| {
                json!({
                    "ExportArn": e.arn,
                    "ExportName": e.name,
                    "ExportStatus": { "StatusCode": e.status },
                })
            })
            .collect::<Vec<_>>(),
    });
    if let Some(token) = page.next_token {
        body["NextToken"] = json!(token);
    }
    Ok(body)
}

fn update_export(state: &BcmDataExportsState, payload: &Value) -> Result<Value, LawsError> {
    let arn = require_arn(&payload["ExportArn"])?;
    let incoming = parse_export(payload)?;
    let existing = require_export(state, &Value::String(arn.clone()))?;
    validate_tags(&tags::from_list(&payload["ResourceTags"]))?;

    state.exports.insert(
        arn.clone(),
        Export {
            arn: arn.clone(),
            name: incoming.name,
            description: incoming.description,
            data_query: incoming.data_query,
            destination_configurations: incoming.destination_configurations,
            refresh_cadence: incoming.refresh_cadence,
            created_at: existing.created_at,
            last_updated_at: epoch_secs(),
            status: existing.status,
        },
    );
    if payload["ResourceTags"].is_array() {
        tags::add(&state.tags, &arn, tags::from_list(&payload["ResourceTags"]));
    }
    Ok(json!({ "ExportArn": arn }))
}

fn delete_export(state: &BcmDataExportsState, payload: &Value) -> Result<Value, LawsError> {
    let arn = require_arn(&payload["ExportArn"])?;
    state.exports.remove(&arn);
    let stale: Vec<String> = state
        .executions
        .iter()
        .filter(|entry| entry.value().export_arn == arn)
        .map(|entry| entry.key().clone())
        .collect();
    for key in stale {
        state.executions.remove(&key);
    }
    state.tags.remove(&arn);
    Ok(json!({ "ExportArn": arn }))
}

fn list_executions(state: &BcmDataExportsState, payload: &Value) -> Result<Value, LawsError> {
    let arn = require_arn(&payload["ExportArn"])?;
    require_export(state, &Value::String(arn.clone()))?;
    check_page_size(payload)?;

    let mut executions: Vec<Execution> = state
        .executions
        .iter()
        .filter(|entry| entry.value().export_arn == arn)
        .map(|entry| entry.value().clone())
        .collect();
    executions.sort_by(|a, b| a.id.cmp(&b.id));

    let page = paginate_json(
        payload,
        executions,
        &["MaxResults"],
        &["NextToken"],
        MAX_PAGE_SIZE,
    );
    let mut body = json!({
        "Executions": page.items.iter().map(execution_json).collect::<Vec<_>>(),
    });
    if let Some(token) = page.next_token {
        body["NextToken"] = json!(token);
    }
    Ok(body)
}

fn get_execution(state: &BcmDataExportsState, payload: &Value) -> Result<Value, LawsError> {
    let arn = require_arn(&payload["ExportArn"])?;
    let id = payload["ExecutionId"].as_str().unwrap_or_default();
    if id.is_empty() {
        return Err(invalid(
            "Value at 'ExecutionId' failed to satisfy constraint: Member must not be null.",
        ));
    }
    let execution = state
        .executions
        .get(&execution_key(&arn, id))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| LawsError::Service {
            code: "ResourceNotFoundException",
            status: 400,
            message: format!("Execution {id} not found."),
        })?;
    Ok(json!({ "ExportArn": arn, "Execution": execution_json(&execution) }))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn invalid(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ValidationException",
        status: 400,
        message: message.into(),
    }
}

fn not_found(arn: &str) -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status: 400,
        message: format!("Export {arn} not found."),
    }
}

fn require_arn(value: &Value) -> Result<String, LawsError> {
    match value.as_str() {
        Some(arn) if !arn.is_empty() => Ok(arn.to_string()),
        _ => Err(invalid(
            "Value at 'ExportArn' failed to satisfy constraint: Member must not be null.",
        )),
    }
}

fn require_export(state: &BcmDataExportsState, arn: &Value) -> Result<Export, LawsError> {
    let arn = require_arn(arn)?;
    state
        .exports
        .get(&arn)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(&arn))
}

fn find_by_name(state: &BcmDataExportsState, name: &str) -> Option<Export> {
    state
        .exports
        .iter()
        .find(|entry| entry.value().name == name)
        .map(|entry| entry.value().clone())
}

fn execution_key(arn: &str, id: &str) -> String {
    format!("{arn}::{id}")
}

fn epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// A page size outside `1..=300` is rejected, never clamped.
fn check_page_size(payload: &Value) -> Result<(), LawsError> {
    match &payload["MaxResults"] {
        Value::Null => Ok(()),
        Value::Number(n) => match n.as_u64() {
            Some(v) if (1..=MAX_PAGE_SIZE as u64).contains(&v) => Ok(()),
            _ => Err(invalid(format!(
                "MaxResults must be between 1 and {MAX_PAGE_SIZE}."
            ))),
        },
        _ => Err(invalid("MaxResults must be a number.")),
    }
}

fn validate_tags(tags: &Tags) -> Result<(), LawsError> {
    if tags.len() > MAX_TAGS {
        return Err(invalid(format!("An export may have at most {MAX_TAGS} tags.")));
    }
    for (key, value) in tags {
        if key.is_empty() || key.len() > 128 {
            return Err(invalid("Tag key must be 1 to 128 characters long."));
        }
        if value.len() > 256 {
            return Err(invalid("Tag value must be at most 256 characters long."));
        }
    }
    Ok(())
}

fn parse_export(payload: &Value) -> Result<Export, LawsError> {
    let source = &payload["Export"];
    if !source.is_object() || source.as_object().is_some_and(|m| m.is_empty()) {
        return Err(invalid("Export is required."));
    }

    let name = source["Name"].as_str().unwrap_or_default().to_string();
    if name.is_empty() {
        return Err(invalid(
            "Value at 'Export.Name' failed to satisfy constraint: Member must not be null.",
        ));
    }
    if name.len() > 128 {
        return Err(invalid("Export.Name must be at most 128 characters long."));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(invalid(
            "Export.Name may only contain alphanumeric characters, hyphens, and underscores.",
        ));
    }

    let query_statement = source["DataQuery"]["QueryStatement"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if query_statement.is_empty() {
        return Err(invalid("Export.DataQuery.QueryStatement is required."));
    }

    let s3 = &source["DestinationConfigurations"]["S3Destination"];
    if !s3.is_object() {
        return Err(invalid(
            "Export.DestinationConfigurations.S3Destination is required.",
        ));
    }
    let s3_bucket = s3["S3Bucket"].as_str().unwrap_or_default().to_string();
    if s3_bucket.is_empty() {
        return Err(invalid(
            "Value at 'S3Destination.S3Bucket' failed to satisfy constraint: Member must not be null.",
        ));
    }
    let s3_region = s3["S3Region"].as_str().unwrap_or_default().to_string();
    if s3_region.is_empty() {
        return Err(invalid(
            "Value at 'S3Destination.S3Region' failed to satisfy constraint: Member must not be null.",
        ));
    }

    let frequency = source["RefreshCadence"]["Frequency"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if frequency != "SYNCHRONOUS" {
        return Err(invalid(
            "RefreshCadence.Frequency must be one of [SYNCHRONOUS].",
        ));
    }

    Ok(Export {
        arn: String::new(),
        name,
        description: source["Description"].as_str().map(String::from),
        data_query: DataQuery {
            query_statement,
            table_configurations: source["DataQuery"]["TableConfigurations"].clone(),
        },
        destination_configurations: DestinationConfiguration {
            s3_destination: S3Destination {
                s3_bucket,
                s3_prefix: s3["S3Prefix"].as_str().unwrap_or_default().to_string(),
                s3_region,
                s3_output_configurations: parse_output_configurations(&s3["S3OutputConfigurations"])?,
            },
        },
        refresh_cadence: RefreshCadence { frequency },
        created_at: 0,
        last_updated_at: 0,
        status: String::new(),
    })
}

fn parse_output_configurations(
    source: &Value,
) -> Result<Option<S3OutputConfigurations>, LawsError> {
    if !source.is_object() || source.as_object().is_some_and(|m| m.is_empty()) {
        return Ok(None);
    }
    let field = |name: &str, allowed: &[&str]| -> Result<Option<String>, LawsError> {
        let value = match source[name].as_str() {
            Some(v) => v.to_string(),
            None => return Ok(None),
        };
        if !allowed.contains(&value.as_str()) {
            return Err(invalid(format!(
                "S3OutputConfigurations.{name} must be one of [{}].",
                allowed.join(", ")
            )));
        }
        Ok(Some(value))
    };

    Ok(Some(S3OutputConfigurations {
        compression: field("Compression", &["PARQUET"])?,
        format: field("Format", &["PARQUET"])?,
        output_type: field("OutputType", &["CUSTOM"])?,
        overwrite: field("Overwrite", &["CREATE_NEW_REPORT", "OVERWRITE_REPORT"])?,
    }))
}

fn export_json(export: &Export) -> Value {
    let s3 = &export.destination_configurations.s3_destination;
    let mut s3_json = json!({
        "S3Bucket": s3.s3_bucket,
        "S3Prefix": s3.s3_prefix,
        "S3Region": s3.s3_region,
    });
    if let Some(out) = &s3.s3_output_configurations {
        let mut fields = Map::new();
        for (name, value) in [
            ("Compression", &out.compression),
            ("Format", &out.format),
            ("OutputType", &out.output_type),
            ("Overwrite", &out.overwrite),
        ] {
            if let Some(value) = value {
                fields.insert(name.to_string(), json!(value));
            }
        }
        s3_json["S3OutputConfigurations"] = Value::Object(fields);
    }

    let mut body = json!({
        "ExportArn": export.arn,
        "Name": export.name,
        "DataQuery": { "QueryStatement": export.data_query.query_statement },
        "DestinationConfigurations": { "S3Destination": s3_json },
        "RefreshCadence": { "Frequency": export.refresh_cadence.frequency },
        "ExportStatus": {
            "StatusCode": export.status,
            "CreatedAt": export.created_at,
            "LastUpdatedAt": export.last_updated_at,
        },
    });
    if let Some(description) = &export.description {
        body["Description"] = json!(description);
    }
    if export.data_query.table_configurations.is_object() {
        body["DataQuery"]["TableConfigurations"] = export.data_query.table_configurations.clone();
    }
    body
}

fn execution_json(execution: &Execution) -> Value {
    let mut status = json!({
        "StatusCode": execution.status,
        "CreatedBy": execution.created_by,
        "CreatedAt": execution.created_at,
    });
    if execution.completed_at > 0 {
        status["CompletedAt"] = json!(execution.completed_at);
    }
    if let Some(reason) = &execution.status_reason {
        status["StatusReason"] = json!(reason);
    }
    json!({
        "ExecutionId": execution.id,
        "ExportArn": execution.export_arn,
        "ExecutionStatus": status,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> BcmDataExportsState {
        BcmDataExportsState::new(&None)
    }

    fn body(name: &str) -> Value {
        json!({
            "Export": {
                "Name": name,
                "DataQuery": { "QueryStatement": "SELECT * FROM COST_AND_USAGE_REPORT" },
                "DestinationConfigurations": {
                    "S3Destination": { "S3Bucket": "reports", "S3Region": "us-east-1" }
                },
                "RefreshCadence": { "Frequency": "SYNCHRONOUS" }
            },
            "ResourceTags": [{ "Key": "env", "Value": "test" }]
        })
    }

    fn create(state: &BcmDataExportsState, payload: &Value) -> String {
        dispatch(state, "CreateExport", payload).unwrap()["ExportArn"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn arn(name: &str) -> Value {
        json!(format!("arn:aws:bcm-data-exports:us-east-1:000000000000:export/{name}"))
    }

    fn error_code(state: &BcmDataExportsState, action: &str, payload: &Value) -> String {
        let err = dispatch(state, action, payload).unwrap_err();
        assert_eq!(crate::protocol::status_for_error(&err).as_u16(), 400);
        err.error_code().to_string()
    }

    #[test]
    fn create_is_keyed_by_name_and_reads_back() {
        let state = state();
        let created = create(&state, &body("daily-cur"));
        assert_eq!(created, arn("daily-cur").as_str().unwrap());

        let fetched = dispatch(&state, "GetExport", &json!({ "ExportArn": created })).unwrap();
        let export = &fetched["Export"];
        assert_eq!(export["Name"], "daily-cur");
        assert_eq!(export["ExportStatus"]["StatusCode"], "HEALTHY");
        assert!(export["ExportStatus"]["CreatedAt"].as_u64().unwrap() > 0);
        assert!(export["ExportStatus"]["LastUpdatedAt"].as_u64().unwrap() > 0);
        assert_eq!(
            export["DataQuery"]["QueryStatement"],
            "SELECT * FROM COST_AND_USAGE_REPORT"
        );

        let listed = dispatch(&state, "ListExports", &json!({})).unwrap();
        assert_eq!(listed["Exports"].as_array().unwrap().len(), 1);

        assert_eq!(
            error_code(&state, "CreateExport", &body("daily-cur")),
            "ValidationException"
        );
    }

    #[test]
    fn malformed_exports_are_validation_errors() {
        let state = state();
        let long = "n".repeat(129);
        let mut no_query = body("no-query");
        no_query["Export"]["DataQuery"] = json!({});
        let mut no_bucket = body("no-bucket");
        no_bucket["Export"]["DestinationConfigurations"]["S3Destination"]
            .as_object_mut()
            .unwrap()
            .remove("S3Bucket");
        let mut bad_frequency = body("bad-frequency");
        bad_frequency["Export"]["RefreshCadence"]["Frequency"] = json!("EVERY_HOUR");
        let mut bad_format = body("bad-format");
        bad_format["Export"]["DestinationConfigurations"]["S3Destination"]
            ["S3OutputConfigurations"] = json!({ "Format": "CSV" });

        for payload in [
            body("has space"),
            body(&long),
            no_query,
            no_bucket,
            bad_frequency,
            bad_format,
        ] {
            assert_eq!(
                error_code(&state, "CreateExport", &payload),
                "ValidationException",
                "payload: {payload}"
            );
        }
    }

    #[test]
    fn update_keeps_identity_created_at_and_tags() {
        let state = state();
        let created = create(&state, &body("daily-cur"));
        let before = dispatch(&state, "GetExport", &json!({ "ExportArn": created })).unwrap();
        let created_at = before["Export"]["ExportStatus"]["CreatedAt"].clone();
        let tag_arn = created.clone();

        let mut update = body("daily-cur");
        update["Export"]["Description"] = json!("first");
        dispatch(&state, "UpdateExport", &json!({ "ExportArn": created, "Export": update["Export"] }))
            .unwrap();
        let mut second = body("daily-cur");
        second["Export"]["Description"] = json!("second");
        dispatch(
            &state,
            "UpdateExport",
            &json!({ "ExportArn": created, "Export": second["Export"] }),
        )
        .unwrap();

        let after = dispatch(&state, "GetExport", &json!({ "ExportArn": created })).unwrap();
        assert_eq!(after["Export"]["Description"], "second");
        assert_eq!(after["Export"]["ExportArn"], created);
        assert_eq!(after["Export"]["ExportStatus"]["CreatedAt"], created_at);
        assert!(
            after["Export"]["ExportStatus"]["LastUpdatedAt"].as_u64().unwrap()
                >= created_at.as_u64().unwrap()
        );
        assert_eq!(
            state.tags.get(&tag_arn).unwrap().value().get("env"),
            Some(&"test".to_string())
        );
    }

    #[test]
    fn delete_removes_the_export_and_its_executions() {
        let state = state();
        let created = create(&state, &body("daily-cur"));
        let executions = dispatch(&state, "ListExecutions", &json!({ "ExportArn": created })).unwrap();
        assert_eq!(executions["Executions"].as_array().unwrap().len(), 1);

        dispatch(&state, "DeleteExport", &json!({ "ExportArn": created })).unwrap();

        assert_eq!(
            error_code(&state, "GetExport", &json!({ "ExportArn": created })),
            "ResourceNotFoundException"
        );
        assert_eq!(
            error_code(&state, "ListExecutions", &json!({ "ExportArn": created })),
            "ResourceNotFoundException"
        );
        let listed = dispatch(&state, "ListExports", &json!({})).unwrap();
        assert!(listed["Exports"].as_array().unwrap().is_empty());
    }

    #[test]
    fn executions_are_recorded_and_readable() {
        let state = state();
        let created = create(&state, &body("daily-cur"));
        let other = create(&state, &body("other"));

        let listed = dispatch(&state, "ListExecutions", &json!({ "ExportArn": created })).unwrap();
        let items = listed["Executions"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        let execution_id = items[0]["ExecutionId"].as_str().unwrap().to_string();
        assert!(!execution_id.is_empty());
        assert_eq!(items[0]["ExportArn"], created);
        assert_eq!(items[0]["ExecutionStatus"]["StatusCode"], "DELIVERY_SUCCESS");
        assert_eq!(items[0]["ExecutionStatus"]["CreatedBy"], "USER");

        let fetched = dispatch(
            &state,
            "GetExecution",
            &json!({ "ExportArn": created, "ExecutionId": execution_id }),
        )
        .unwrap();
        assert_eq!(fetched["ExportArn"], created);
        assert_eq!(fetched["Execution"]["ExecutionId"], execution_id.as_str());
        assert_eq!(fetched["Execution"]["ExportArn"], created);

        let others = dispatch(&state, "ListExecutions", &json!({ "ExportArn": other })).unwrap();
        assert_eq!(others["Executions"].as_array().unwrap().len(), 1);

        assert_eq!(
            error_code(
                &state,
                "GetExecution",
                &json!({ "ExportArn": created, "ExecutionId": "never-created" })
            ),
            "ResourceNotFoundException"
        );
    }

    #[test]
    fn pagination_walks_the_set_and_rejects_zero() {
        let state = state();
        for name in ["a", "b", "c"] {
            create(&state, &body(name));
        }

        let first = dispatch(&state, "ListExports", &json!({ "MaxResults": 2 })).unwrap();
        assert_eq!(first["Exports"].as_array().unwrap().len(), 2);
        let token = first["NextToken"].as_str().unwrap().to_string();

        let second = dispatch(
            &state,
            "ListExports",
            &json!({ "MaxResults": 2, "NextToken": token }),
        )
        .unwrap();
        assert_eq!(second["Exports"].as_array().unwrap().len(), 1);
        assert!(second["NextToken"].is_null());

        assert_eq!(
            error_code(&state, "ListExports", &json!({ "MaxResults": 0 })),
            "ValidationException"
        );
    }
}
