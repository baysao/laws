//! Redshift Data API (JSON 1.1, target `RedshiftData.`): statements, sessions
//! and schema metadata.
//!
//! laws has no SQL engine: every accepted statement is stored `FAILED` with an
//! error naming the missing engine (DEBT-015), so clients exercise polling and
//! their error paths without a statement that never ran being reported
//! `FINISHED`. The schema metadata operations answer the same honest error
//! instead of an empty list that would look like an empty database.
//!
//! Targets resolve against the live state of the real services: clusters from
//! `redshift.rs`, workgroups and namespaces from `redshift_serverless.rs`, and
//! database credentials from `secretsmanager.rs`.

use std::sync::{Arc, Mutex};

use axum::response::{IntoResponse, Response};
use base64::Engine;
use chrono::Utc;
use http::StatusCode;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::config::account_id;
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::services::redshift::{RedshiftCluster, RedshiftState};
use crate::services::redshift_serverless::{not_found, region_key, validation, RedshiftServerlessState};
use crate::services::secretsmanager::SecretsManagerState;

const TARGET_PREFIX: &str = "RedshiftData.";
/// `fin` short for finished-page size: GetStatementResult pages 1000 rows.
const RESULT_PAGE_SIZE: usize = 1000;
const LIST_PAGE_DEFAULT: usize = 100;
const LIST_PAGE_MAX: usize = 100;
const SESSION_MAX_AGE_SECS: i64 = 24 * 3600;
const SESSION_LIMIT_PER_TARGET: usize = 500;
const RECEIPT_TTL_SECS: i64 = 8 * 3600;
/// The honest answer to "run this SQL" in an emulator with no engine.
const NO_ENGINE: &str = "No Redshift engine is available.";
/// laws resolves the database user of a request without IAM state, the same
/// stand-in the upstream emulator uses when it has no resolver.
const IAM_DB_USER: &str = "IAMR:floci";

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct StoredParameter {
    pub name: String,
    pub value: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct StoredStatement {
    pub id: String,
    pub sql: String,
    pub sqls: Vec<String>,
    pub batch: bool,
    pub statement_name: Option<String>,
    pub cluster_identifier: Option<String>,
    pub workgroup_name: Option<String>,
    pub database: String,
    pub db_user: Option<String>,
    pub db_groups: Vec<String>,
    pub session_id: Option<String>,
    pub result_format: String,
    pub status: String,
    pub error: Option<String>,
    pub created_at: i64,
    pub created_millis: i64,
    pub updated_at: i64,
    pub duration_nanos: i64,
    pub has_result_set: bool,
    pub result_rows: i64,
    pub result_size: i64,
    pub query_parameters: Option<Vec<StoredParameter>>,
    pub account_id: String,
    pub region: String,
    pub resource_arn: String,
    pub with_event: bool,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Receipt {
    pub accepted_at: i64,
    pub expires_at: i64,
    pub response: Value,
    pub session_owner: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct StoredSession {
    pub id: String,
    pub account_id: String,
    pub region: String,
    pub target_arn: String,
    pub cluster: Option<String>,
    pub workgroup: Option<String>,
    pub database: String,
    pub db_user: String,
    /// The target fields the creating request carried; a session reuse must
    /// name the same target (WorkgroupName may name the target ARN instead).
    pub parameters: Value,
    pub created_at: i64,
    pub created_millis: i64,
    pub updated_at: i64,
    pub keep_alive: i64,
    pub idle_until: Option<i64>,
    pub status: String,
    pub statement_id: Option<String>,
}

/// Terminal statuses close a statement: cancel refuses them (AC-4).
fn is_terminal(status: &str) -> bool {
    matches!(status, "FINISHED" | "FAILED" | "ABORTED")
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// Statements and receipts persist; sessions are runtime state, like the
/// upstream emulator's in-memory store.
#[derive(Default)]
pub struct RedshiftDataState {
    pub statements: PersistedDashMap<StoredStatement>,
    pub receipts: PersistedDashMap<Receipt>,
    pub sessions: dashmap::DashMap<String, StoredSession>,
    pub session_history: dashmap::DashMap<String, StoredSession>,
    /// Serializes the check-then-write an idempotent submit needs.
    pub turn: Mutex<()>,
}

impl RedshiftDataState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            statements: PersistedDashMap::new("redshift_data_statements", db),
            receipts: PersistedDashMap::new("redshift_data_receipts", db),
            sessions: dashmap::DashMap::new(),
            session_history: dashmap::DashMap::new(),
            turn: Mutex::new(()),
        }
    }
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn handle_request(
    state: &RedshiftDataState,
    clusters: &RedshiftState,
    serverless: &RedshiftServerlessState,
    secrets: &SecretsManagerState,
    target: &str,
    payload: &Value,
    region: &str,
) -> Response {
    let action = target.strip_prefix(TARGET_PREFIX).unwrap_or(target);

    let result = match action {
        "ExecuteStatement" => {
            execute_statement(state, clusters, serverless, secrets, payload, region, false)
        }
        "BatchExecuteStatement" => {
            execute_statement(state, clusters, serverless, secrets, payload, region, true)
        }
        "DescribeStatement" => describe_statement(state, payload, region),
        "GetStatementResult" => get_statement_result(state, payload, region, false),
        "GetStatementResultV2" => get_statement_result(state, payload, region, true),
        "ListStatements" => list_statements(state, payload, region),
        "ListSessions" => list_sessions(state, payload, region),
        "CancelStatement" => cancel_statement(state, payload, region),
        "ListDatabases" => metadata_refused(clusters, serverless, secrets, payload, region),
        "ListSchemas" => metadata_refused(clusters, serverless, secrets, payload, region),
        "ListTables" => metadata_refused(clusters, serverless, secrets, payload, region),
        "DescribeTable" => describe_table_refused(clusters, serverless, secrets, payload, region),
        "ExecuteSql" | "BatchExecuteSql" => Err(service_error(
            "ValidationException",
            format!("{action} is a deprecated operation and is not supported."),
        )),
        other => Err(service_error(
            "ValidationException",
            format!("Operation {other} is not supported by the Floci Redshift Data API."),
        )),
    };

    match result {
        Ok(body) => json_response(body),
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Statement helpers
// ---------------------------------------------------------------------------

fn json_response(body: Value) -> Response {
    (
        StatusCode::OK,
        [("Content-Type", "application/x-amz-json-1.1")],
        serde_json::to_string(&body).unwrap_or_default(),
    )
        .into_response()
}

fn service_error(code: &'static str, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status: 400,
        message: message.into(),
    }
}

fn now_secs() -> i64 {
    Utc::now().timestamp()
}

fn now_millis() -> i64 {
    Utc::now().timestamp_millis()
}

fn iso_of(millis: i64) -> String {
    chrono::DateTime::from_timestamp_millis(millis)
        .unwrap_or_else(Utc::now)
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// The request text a field carries: JSON null reads as `"null"`, absent as
/// nothing, everything else as its string form, like the upstream mapper.
fn as_text(node: Option<&Value>) -> String {
    match node {
        None => String::new(),
        Some(Value::Null) => "null".to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(_) | Value::Object(_)) => String::new(),
    }
}

fn text_or_none<'a>(payload: &'a Value, field: &str) -> Option<&'a str> {
    match payload.get(field) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => None,
    }
}

fn required_text(payload: &Value, field: &str) -> Result<String, LawsError> {
    match text_or_none(payload, field) {
        Some(value) if !value.trim().is_empty() => Ok(value.to_string()),
        _ => Err(service_error(
            "ValidationException",
            format!("{field} is required."),
        )),
    }
}

fn has_text(payload: &Value, field: &str) -> bool {
    text_or_none(payload, field)
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false)
}

fn client_token(payload: &Value) -> Result<Option<String>, LawsError> {
    match payload.get("ClientToken") {
        None => Ok(None),
        Some(Value::String(token)) if !token.is_empty() && token.chars().count() <= 64 => {
            Ok(Some(token.clone()))
        }
        Some(_) => Err(service_error(
            "ValidationException",
            "ClientToken must be a string between 1 and 64 characters",
        )),
    }
}

fn wait_seconds(payload: &Value) -> Result<i64, LawsError> {
    match payload.get("WaitTimeSeconds") {
        None => Ok(0),
        Some(value) => match value.as_i64() {
            Some(seconds) if (1..=30).contains(&seconds) => Ok(seconds),
            _ => Err(service_error(
                "ValidationException",
                "WaitTimeSeconds must be an integer between 1 and 30",
            )),
        },
    }
}

const SESSION_ID_PATTERN: fn(&str) -> bool = |id| {
    let (base, suffix) = match id.split_once(':') {
        Some((base, digits)) => (base, Some(digits)),
        None => (id, None),
    };
    if let Some(digits) = suffix {
        if digits.len() > 2 || !digits.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    let parts: Vec<&str> = base.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8usize, 4, 4, 4, 12])
            .all(|(part, length)| {
                part.len() == length
                    && part.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            })
};

fn sessions_validate(payload: &Value) -> Result<(), LawsError> {
    if let Some(value) = payload.get("SessionKeepAliveSeconds") {
        let valid = value.as_i64().map(|n| (0..=86400).contains(&n)).unwrap_or(false);
        if !valid {
            return Err(service_error(
                "ValidationException",
                "SessionKeepAliveSeconds must be an integer between 0 and 86400",
            ));
        }
    }
    if let Some(value) = payload.get("SessionId") {
        let id = value.as_str().unwrap_or("");
        if !SESSION_ID_PATTERN(id) {
            return Err(service_error(
                "ValidationException",
                "SessionId must be a valid session identifier",
            ));
        }
    }
    Ok(())
}

/// Java's `String.hashCode`, which names the synthetic Redshift process id.
fn java_hash(text: &str) -> i64 {
    let mut hash: i32 = 0;
    for unit in text.encode_utf16() {
        hash = hash
            .wrapping_mul(31)
            .wrapping_add(unit as i32);
    }
    (hash & 0x7fff_ffff) as i64
}

fn encode_token(offset: usize) -> String {
    base64::engine::general_purpose::STANDARD.encode(offset.to_string())
}

fn decode_token(token: Option<&str>) -> Result<usize, LawsError> {
    let Some(token) = token else {
        return Ok(0);
    };
    if token.trim().is_empty() {
        return Ok(0);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(token)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|text| text.parse::<i64>().ok())
        .ok_or_else(|| service_error("ValidationException", "NextToken is not valid."))?;
    if decoded < 0 {
        return Err(service_error("ValidationException", "NextToken is not valid."));
    }
    Ok(decoded as usize)
}

fn max_results(request: &Value, default: usize, max: usize, message: &str) -> Result<usize, LawsError> {
    match request.get("MaxResults") {
        None => Ok(default),
        Some(Value::Number(n)) => {
            let value = n.as_i64().unwrap_or(0);
            if value <= 0 {
                Ok(default)
            } else if value as u64 > max as u64 {
                Err(service_error("ValidationException", message))
            } else {
                Ok(value as usize)
            }
        }
        Some(Value::String(s)) => match s.parse::<i64>() {
            Ok(value) if value <= 0 => Ok(default),
            Ok(value) if value as u64 > max as u64 => Err(service_error("ValidationException", message)),
            Ok(value) => Ok(value as usize),
            Err(_) => Ok(default),
        },
        Some(_) => Ok(default),
    }
}

// ---------------------------------------------------------------------------
// ExecuteStatement / BatchExecuteStatement
// ---------------------------------------------------------------------------

fn execute_statement(
    state: &RedshiftDataState,
    clusters: &RedshiftState,
    serverless: &RedshiftServerlessState,
    secrets: &SecretsManagerState,
    payload: &Value,
    region: &str,
    batch: bool,
) -> Result<Value, LawsError> {
    let token = client_token(payload)?;
    let _wait = wait_seconds(payload)?;
    sessions_validate(payload)?;
    let operation = if batch { "BatchExecuteStatement" } else { "ExecuteStatement" };

    // A client token naming a session replays before any other validation.
    if let Some(token) = &token {
        if payload.get("SessionId").is_some() {
            if let Some(receipt) =
                find_receipt(state, &receipt_key(account_id(), region, operation, token))
            {
                return replay(state, receipt, region);
            }
        }
    }

    let prepared = if batch {
        prepare_batch(state, payload, region, clusters, serverless, secrets)?
    } else {
        prepare_statement(state, payload, region, clusters, serverless, secrets)?
    };

    let _turn = state.turn.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(token) = &token {
        let key = receipt_key(account_id(), region, operation, token);
        if let Some(receipt) = find_receipt(state, &key) {
            drop(_turn);
            return replay(state, receipt, region);
        }
    }
    submit(state, prepared, region, operation, token)
}

struct Prepared {
    statement: StoredStatement,
    session: Option<StoredSession>,
    keep_alive: i64,
    retained: bool,
}

fn prepare_statement(
    state: &RedshiftDataState,
    payload: &Value,
    region: &str,
    clusters: &RedshiftState,
    serverless: &RedshiftServerlessState,
    secrets: &SecretsManagerState,
) -> Result<Prepared, LawsError> {
    let sql = required_text(payload, "Sql")?;
    if sql::is_multi_statement(&sql) {
        return Err(service_error(
            "ValidationException",
            "A single Sql statement is required; use BatchExecuteStatement for multiple.",
        ));
    }
    let parameters = parse_parameters(payload, "Parameters")?;
    let target = resolve_target(payload, region, clusters, serverless, secrets, Some(state))?;
    let keep_alive = effective_keep_alive(payload, &target);
    let sqls = vec![sql.clone()];
    let (statement, session) = new_statement(state, payload, &sql, sqls, false, &target, region, parameters, keep_alive)?;
    Ok(Prepared {
        statement,
        session,
        keep_alive,
        retained: payload.get("SessionId").is_some() || keep_alive_seconds(payload) > 0,
    })
}

fn prepare_batch(
    state: &RedshiftDataState,
    payload: &Value,
    region: &str,
    clusters: &RedshiftState,
    serverless: &RedshiftServerlessState,
    secrets: &SecretsManagerState,
) -> Result<Prepared, LawsError> {
    let sqls: Vec<String> = match payload.get("Sqls") {
        Some(Value::Array(items)) if !items.is_empty() => {
            items.iter().map(|item| as_text(Some(item))).collect()
        }
        _ => {
            return Err(service_error(
                "ValidationException",
                "Sqls must be a non-empty array of SQL statements.",
            ))
        }
    };
    let parameters = parse_batch_parameters(payload, &sqls)?;
    let target = resolve_target(payload, region, clusters, serverless, secrets, Some(state))?;
    let keep_alive = effective_keep_alive(payload, &target);
    let joined = sqls.join("; ");
    let (statement, session) = new_statement(state, payload, &joined, sqls, true, &target, region, parameters, keep_alive)?;
    Ok(Prepared {
        statement,
        session,
        keep_alive,
        retained: payload.get("SessionId").is_some() || keep_alive_seconds(payload) > 0,
    })
}

fn keep_alive_seconds(payload: &Value) -> i64 {
    payload
        .get("SessionKeepAliveSeconds")
        .and_then(Value::as_i64)
        .unwrap_or(0)
}

/// What the session is worth when this statement ends: the request's
/// keepAlive when it carries one, else what the reused session already runs
/// with (a create has no session, so 0).
fn effective_keep_alive(payload: &Value, target: &Target) -> i64 {
    match payload.get("SessionKeepAliveSeconds") {
        Some(value) => value.as_i64().unwrap_or(0),
        None => target
            .session
            .as_ref()
            .map(|session| session.keep_alive)
            .unwrap_or(0),
    }
}

#[allow(clippy::too_many_arguments)]
fn new_statement(
    state: &RedshiftDataState,
    payload: &Value,
    sql: &str,
    sqls: Vec<String>,
    batch: bool,
    target: &Target,
    region: &str,
    parameters: Vec<StoredParameter>,
    keep_alive: i64,
) -> Result<(StoredStatement, Option<StoredSession>), LawsError> {
    let now = now_secs();
    let millis = now_millis();
    let statement = StoredStatement {
        id: Uuid::new_v4().to_string(),
        sql: sql.to_string(),
        sqls,
        batch,
        statement_name: text_or_none(payload, "StatementName").map(str::to_string),
        cluster_identifier: target.cluster_identifier.clone(),
        workgroup_name: target.workgroup_name.clone(),
        database: target.database.clone(),
        db_user: Some(target.db_user.clone()),
        db_groups: Vec::new(),
        session_id: None,
        result_format: text_or_none(payload, "ResultFormat").unwrap_or("JSON").to_string(),
        status: "SUBMITTED".to_string(),
        error: None,
        created_at: now,
        created_millis: millis,
        updated_at: now,
        duration_nanos: 0,
        has_result_set: false,
        result_rows: 0,
        result_size: 0,
        query_parameters: if parameters.is_empty() { None } else { Some(parameters) },
        account_id: arn_account_id(&target.arn),
        region: region.to_string(),
        resource_arn: target.arn.clone(),
        with_event: payload.get("WithEvent").and_then(Value::as_bool).unwrap_or(false),
    };
    let session = reserve_session(state, payload, region, target, keep_alive)?;
    Ok((statement, session))
}

fn submit(
    state: &RedshiftDataState,
    prepared: Prepared,
    region: &str,
    operation: &str,
    token: Option<String>,
) -> Result<Value, LawsError> {
    let mut statement = prepared.statement;
    if let Some(session) = &prepared.session {
        statement.session_id = Some(session.id.clone());
    }
    let response = execute_response(&statement);

    // No engine: the accepted statement lands FAILED. It is stored before the
    // response returns so DescribeStatement already reports the terminal state.
    statement.status = "FAILED".to_string();
    statement.error = Some(NO_ENGINE.to_string());
    statement.updated_at = now_secs();
    let now = now_secs();
    if let Some(token) = token {
        let key = receipt_key(account_id(), region, operation, &token);
        state.receipts.insert(
            key,
            Receipt {
                accepted_at: now,
                expires_at: now + RECEIPT_TTL_SECS,
                response: response.clone(),
                session_owner: prepared.retained.then(|| session_caller().to_string()),
            },
        );
    }
    state.statements.insert(statement.id.clone(), statement);
    if let Some(session) = prepared.session {
        release_session(state, session, prepared.keep_alive);
    }
    Ok(response)
}

/// A replay answers with the statement's current record when it still exists,
/// else with the response the receipt stored.
fn replay(state: &RedshiftDataState, receipt: Receipt, _region: &str) -> Result<Value, LawsError> {
    if let Some(owner) = &receipt.session_owner {
        if owner != session_caller() {
            return Err(not_found("Session was not found"));
        }
    }
    let id = receipt
        .response
        .get("Id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    match state.statements.get(&id).map(|entry| entry.value().clone()) {
        Some(current) => Ok(execute_response(&current)),
        None => Ok(receipt.response),
    }
}

fn receipt_key(account: &str, region: &str, operation: &str, token: &str) -> String {
    let encoder = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!(
        "{account} {}.{}.{}",
        encoder.encode(region.as_bytes()),
        encoder.encode(operation.as_bytes()),
        encoder.encode(token.as_bytes())
    )
}

fn find_receipt(state: &RedshiftDataState, key: &str) -> Option<Receipt> {
    let receipt = state.receipts.get(key).map(|entry| entry.value().clone())?;
    if now_secs() >= receipt.expires_at {
        return None;
    }
    Some(receipt)
}

// ---------------------------------------------------------------------------
// Statement responses
// ---------------------------------------------------------------------------

fn execute_response(stored: &StoredStatement) -> Value {
    let mut response = Map::new();
    response.insert("Id".into(), json!(stored.id));
    if let Some(cluster) = &stored.cluster_identifier {
        response.insert("ClusterIdentifier".into(), json!(cluster));
    } else if stored.workgroup_name.is_none() {
        response.insert("ClusterIdentifier".into(), Value::Null);
    }
    response.insert("CreatedAt".into(), json!(stored.created_at));
    response.insert("Database".into(), json!(stored.database));
    if let Some(user) = &stored.db_user {
        response.insert("DbUser".into(), json!(user));
    }
    response.insert("DbGroups".into(), json!(stored.db_groups));
    match &stored.workgroup_name {
        Some(workgroup) => response.insert("WorkgroupName".into(), json!(workgroup)),
        None => response.insert("WorkgroupName".into(), Value::Null),
    };
    response.insert("HasResultSet".into(), json!(stored.has_result_set));
    match &stored.session_id {
        Some(session) => response.insert("SessionId".into(), json!(session)),
        None => response.insert("SessionId".into(), Value::Null),
    };
    Value::Object(response)
}

fn describe_response(stored: &StoredStatement) -> Value {
    let stable_id = java_hash(&stored.id);
    let mut response = Map::new();
    if let Some(session) = &stored.session_id {
        response.insert("SessionId".into(), json!(session));
    }
    response.insert("Id".into(), json!(stored.id));
    response.insert("Status".into(), json!(stored.status));
    response.insert("CreatedAt".into(), json!(stored.created_at));
    response.insert("UpdatedAt".into(), json!(stored.updated_at));
    response.insert("Duration".into(), json!(stored.duration_nanos));
    if let Some(error) = &stored.error {
        response.insert("Error".into(), json!(error));
    }
    response.insert("QueryString".into(), json!(stored.sql));
    if let Some(parameters) = &stored.query_parameters {
        response.insert("QueryParameters".into(), query_parameters_json(parameters));
    }
    response.insert("RedshiftPid".into(), json!(stable_id));
    response.insert("RedshiftQueryId".into(), json!(stable_id));
    response.insert("ResultRows".into(), json!(stored.result_rows));
    response.insert("ResultSize".into(), json!(stored.result_size));
    response.insert("HasResultSet".into(), json!(stored.has_result_set));
    if let Some(cluster) = &stored.cluster_identifier {
        response.insert("ClusterIdentifier".into(), json!(cluster));
    }
    response.insert("Database".into(), json!(stored.database));
    if let Some(user) = &stored.db_user {
        response.insert("DbUser".into(), json!(user));
    }
    match &stored.workgroup_name {
        Some(workgroup) => response.insert("WorkgroupName".into(), json!(workgroup)),
        None => response.insert("WorkgroupName".into(), Value::Null),
    };
    response.insert("ResultFormat".into(), json!(stored.result_format));
    Value::Object(response)
}

fn query_parameters_json(parameters: &[StoredParameter]) -> Value {
    Value::Array(
        parameters
            .iter()
            .map(|parameter| match &parameter.value {
                Some(value) => json!({"name": parameter.name, "value": value}),
                None => json!({"name": parameter.name, "value": null}),
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------
// DescribeStatement
// ---------------------------------------------------------------------------

fn get_statement(state: &RedshiftDataState, id: &str, region: &str) -> Option<StoredStatement> {
    let stored = state.statements.get(id).map(|entry| entry.value().clone())?;
    // A batch sub-statement belongs to its parent, whose region is its own.
    let parent_id = id.split(':').next().unwrap_or(id);
    let parent = if parent_id == id {
        stored.clone()
    } else {
        state.statements.get(parent_id).map(|entry| entry.value().clone())?
    };
    (parent.region == region).then_some(stored)
}

fn require_statement(state: &RedshiftDataState, payload: &Value, region: &str) -> Result<StoredStatement, LawsError> {
    let id = required_text(payload, "Id")?;
    get_statement(state, &id, region).ok_or_else(|| {
        not_found(format!("Statement {id} was not found."))
    })
}

fn describe_statement(state: &RedshiftDataState, payload: &Value, region: &str) -> Result<Value, LawsError> {
    let stored = require_statement(state, payload, region)?;
    Ok(describe_response(&stored))
}

// ---------------------------------------------------------------------------
// GetStatementResult / GetStatementResultV2
// ---------------------------------------------------------------------------

fn result_bearing(state: &RedshiftDataState, payload: &Value, region: &str) -> Result<StoredStatement, LawsError> {
    let stored = require_statement(state, payload, region)?;
    if stored.id.contains(':') {
        let parent_id = stored.id.split(':').next().unwrap_or_default().to_string();
        let parent = get_statement(state, &parent_id, region);
        match parent {
            Some(parent) if parent.status == "FINISHED" => {}
            _ => {
                return Err(service_error(
                    "ValidationException",
                    "Statement has no result set",
                ))
            }
        }
    }
    if stored.status != "FINISHED" || !stored.has_result_set {
        return Err(service_error("ValidationException", "Statement has no result set"));
    }
    Ok(stored)
}

fn get_statement_result(
    state: &RedshiftDataState,
    payload: &Value,
    region: &str,
    v2: bool,
) -> Result<Value, LawsError> {
    let stored = result_bearing(state, payload, region)?;
    let offset = decode_token(text_or_none(payload, "NextToken"))?;
    let rows: Vec<Value> = Vec::new();
    let end = (offset + RESULT_PAGE_SIZE).min(rows.len());
    let mut response = Map::new();
    response.insert("ColumnMetadata".into(), Value::Null);
    response.insert("Records".into(), json!(rows[offset..end]));
    if v2 {
        response.insert(
            "ResultFormat".into(),
            json!(if stored.result_format.eq_ignore_ascii_case("CSV") { "CSV" } else { "JSON" }),
        );
    }
    response.insert("TotalNumRows".into(), json!(rows.len() as i64));
    if end < rows.len() {
        response.insert("NextToken".into(), json!(encode_token(end)));
    }
    Ok(Value::Object(response))
}

// ---------------------------------------------------------------------------
// ListStatements
// ---------------------------------------------------------------------------

fn list_statements(state: &RedshiftDataState, payload: &Value, region: &str) -> Result<Value, LawsError> {
    let name_filter = text_or_none(payload, "StatementName");
    let status_filter = text_or_none(payload, "Status");
    let max_results = max_results(
        payload,
        LIST_PAGE_DEFAULT,
        LIST_PAGE_MAX,
        "MaxResults must not exceed 100.",
    )?;
    let offset = decode_token(text_or_none(payload, "NextToken"))?;

    let mut all: Vec<StoredStatement> = state
        .statements
        .iter()
        .filter(|entry| !entry.key().contains(':'))
        .filter(|entry| entry.value().region == region)
        .filter(|entry| {
            name_filter
                .map(|name| entry.value().statement_name.as_deref() == Some(name))
                .unwrap_or(true)
        })
        .filter(|entry| {
            status_filter
                .map(|status| status.eq_ignore_ascii_case(&entry.value().status))
                .unwrap_or(true)
        })
        .map(|entry| entry.value().clone())
        .collect();
    all.sort_by(|left, right| {
        (right.created_millis, &right.id).cmp(&(left.created_millis, &left.id))
    });

    let end = (offset + max_results).min(all.len());
    let mut statements = Vec::new();
    for stored in &all[offset..end] {
        statements.push(list_item(stored));
    }
    let mut response = Map::new();
    response.insert("Statements".into(), json!(statements));
    if end < all.len() {
        response.insert("NextToken".into(), json!(encode_token(end)));
    }
    Ok(Value::Object(response))
}

fn list_item(stored: &StoredStatement) -> Value {
    let mut node = Map::new();
    node.insert("Id".into(), json!(stored.id));
    if let Some(session) = &stored.session_id {
        node.insert("SessionId".into(), json!(session));
    }
    node.insert("QueryString".into(), json!(stored.sql));
    node.insert("QueryStrings".into(), json!(stored.sqls));
    node.insert("Status".into(), json!(stored.status));
    node.insert("CreatedAt".into(), json!(stored.created_at));
    node.insert("UpdatedAt".into(), json!(stored.updated_at));
    if let Some(name) = &stored.statement_name {
        node.insert("StatementName".into(), json!(name));
    }
    node.insert("IsBatchStatement".into(), json!(stored.batch));
    if let Some(parameters) = &stored.query_parameters {
        node.insert("QueryParameters".into(), query_parameters_json(parameters));
    }
    node.insert("ResultRows".into(), json!(stored.result_rows));
    node.insert("ResultSize".into(), json!(stored.result_size));
    node.insert("Duration".into(), json!(stored.duration_nanos));
    Value::Object(node)
}

// ---------------------------------------------------------------------------
// CancelStatement
// ---------------------------------------------------------------------------

fn cancel_statement(state: &RedshiftDataState, payload: &Value, region: &str) -> Result<Value, LawsError> {
    let stored = require_statement(state, payload, region)?;
    if is_terminal(&stored.status) {
        return Err(service_error(
            "ValidationException",
            format!(
                "Could not cancel a query that is already in {} state with ID: {}",
                stored.status, stored.id
            ),
        ));
    }
    Ok(json!({"Status": stored.status}))
}

// ---------------------------------------------------------------------------
// Target resolution
// ---------------------------------------------------------------------------

/// The database target a request names, as far as laws can resolve it: the
/// record the caller means and the user the statement runs as. A request
/// naming an open session carries that session in `session`.
pub(crate) struct Target {
    pub arn: String,
    pub database: String,
    pub db_user: String,
    pub cluster_identifier: Option<String>,
    pub workgroup_name: Option<String>,
    pub session: Option<StoredSession>,
}

fn resolve_target(
    payload: &Value,
    region: &str,
    clusters: &RedshiftState,
    serverless: &RedshiftServerlessState,
    secrets: &SecretsManagerState,
    sessions: Option<&RedshiftDataState>,
) -> Result<Target, LawsError> {
    let database = required_text(payload, "Database")?;
    if let Some(state) = sessions {
        if has_text(payload, "SessionId") {
            let id = required_text(payload, "SessionId")?;
            let session = open_session(state, region, &id)?;
            for field in ["ClusterIdentifier", "WorkgroupName", "Database", "DbUser", "SecretArn"] {
                let Some(requested) = payload.get(field) else {
                    continue;
                };
                let stored = session
                    .parameters
                    .get(field)
                    .cloned()
                    .unwrap_or(Value::Null);
                let matches = stored == *requested
                    || (field == "WorkgroupName"
                        && requested.as_str() == Some(session.target_arn.as_str()));
                if !matches {
                    return Err(service_error(
                        "ValidationException",
                        format!("{field} does not match the session"),
                    ));
                }
            }
            return Ok(Target {
                arn: session.target_arn.clone(),
                database: session.database.clone(),
                db_user: session.db_user.clone(),
                cluster_identifier: session.cluster.clone(),
                workgroup_name: session.workgroup.clone(),
                session: Some(session),
            });
        }
    }
    if has_text(payload, "WorkgroupName") {
        return resolve_workgroup(payload, region, &database, serverless, secrets);
    }
    if has_text(payload, "SecretArn") {
        return resolve_via_secret(payload, region, &database, clusters, secrets);
    }
    resolve_cluster(payload, region, &database, clusters)
}

fn resolve_workgroup(
    payload: &Value,
    region: &str,
    database: &str,
    serverless: &RedshiftServerlessState,
    secrets: &SecretsManagerState,
) -> Result<Target, LawsError> {
    let name_or_arn = required_text(payload, "WorkgroupName")?;
    if has_text(payload, "ClusterIdentifier") {
        return Err(service_error(
            "ValidationException",
            "ClusterIdentifier and WorkgroupName cannot both be specified.",
        ));
    }
    let record = find_workgroup(serverless, &name_or_arn, region)?;
    let workgroup_name = record
        .get("workgroupName")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let arn = record
        .get("workgroupArn")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let namespace_name = record
        .get("namespaceName")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let namespace = find_namespace(serverless, &namespace_name, region)?;
    let db_name = namespace
        .get("dbName")
        .and_then(Value::as_str)
        .unwrap_or("dev")
        .to_string();
    if database != db_name {
        return Err(service_error(
            "ValidationException",
            format!(
                "Database {database} does not exist in workgroup {workgroup_name}; the only database is {db_name}."
            ),
        ));
    }
    let admin_secret_arn = namespace
        .get("adminPasswordSecretArn")
        .and_then(Value::as_str)
        .map(str::to_string);
    if has_text(payload, "SecretArn") {
        let secret_arn = text_or_none(payload, "SecretArn").unwrap_or_default();
        validate_secret_region(secret_arn, region)?;
        let (username, _) = secret_credentials(secrets, secret_arn, region)?;
        let admin_username = namespace
            .get("adminUsername")
            .and_then(Value::as_str)
            .unwrap_or("admin")
            .to_string();
        let user = if is_managed_admin_secret(secrets, secret_arn, admin_secret_arn.as_deref()) {
            admin_username
        } else {
            username
        };
        return Ok(Target {
            arn,
            database: database.to_string(),
            db_user: user,
            cluster_identifier: None,
            workgroup_name: Some(workgroup_name),
            session: None,
        });
    }
    Ok(Target {
        arn,
        database: database.to_string(),
        db_user: IAM_DB_USER.to_string(),
        cluster_identifier: None,
        workgroup_name: Some(workgroup_name),
        session: None,
    })
}

fn resolve_via_secret(
    payload: &Value,
    region: &str,
    database: &str,
    clusters: &RedshiftState,
    secrets: &SecretsManagerState,
) -> Result<Target, LawsError> {
    let secret_arn = text_or_none(payload, "SecretArn").unwrap_or_default();
    validate_secret_region(secret_arn, region)?;
    let cluster_id = required_text(payload, "ClusterIdentifier")?;
    let cluster = find_cluster(clusters, &cluster_id)?;
    let (username, _) = secret_credentials(secrets, secret_arn, region)?;
    Ok(Target {
        arn: cluster.arn.clone(),
        database: database.to_string(),
        db_user: username,
        cluster_identifier: Some(cluster.cluster_identifier.clone()),
        workgroup_name: None,
        session: None,
    })
}

fn resolve_cluster(
    payload: &Value,
    _region: &str,
    database: &str,
    clusters: &RedshiftState,
) -> Result<Target, LawsError> {
    let cluster_id = required_text(payload, "ClusterIdentifier")?;
    let cluster = find_cluster(clusters, &cluster_id)?;
    if has_text(payload, "DbUser") {
        let user = text_or_none(payload, "DbUser").unwrap_or_default();
        if user == cluster.master_username {
            return Ok(Target {
                arn: cluster.arn.clone(),
                database: database.to_string(),
                db_user: user.to_string(),
                cluster_identifier: Some(cluster.cluster_identifier.clone()),
                workgroup_name: None,
                session: None,
            });
        }
        return Err(service_error(
            "ValidationException",
            format!("DbUser {user} has no active credentials; call GetClusterCredentials first."),
        ));
    }
    Ok(Target {
        arn: cluster.arn.clone(),
        database: database.to_string(),
        db_user: IAM_DB_USER.to_string(),
        cluster_identifier: Some(cluster.cluster_identifier.clone()),
        workgroup_name: None,
        session: None,
    })
}

fn find_cluster(clusters: &RedshiftState, cluster_id: &str) -> Result<RedshiftCluster, LawsError> {
    clusters
        .clusters
        .get(cluster_id)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| validation(format!("Cluster {cluster_id} was not found.")))
}

fn find_workgroup(
    serverless: &RedshiftServerlessState,
    name_or_arn: &str,
    region: &str,
) -> Result<Value, LawsError> {
    if !name_or_arn.starts_with("arn:") {
        validate_workgroup_name(name_or_arn)?;
    }
    let prefix = region_key(region, "");
    for entry in serverless.workgroups.iter() {
        if !entry.key().starts_with(&prefix) {
            continue;
        }
        let record = entry.value();
        let name = record.get("workgroupName").and_then(Value::as_str).unwrap_or("");
        let arn = record.get("workgroupArn").and_then(Value::as_str).unwrap_or("");
        if name == name_or_arn || arn == name_or_arn {
            return Ok(record.clone());
        }
    }
    Err(not_found(format!(
        "The workgroup {name_or_arn} was not found."
    )))
}

fn validate_workgroup_name(name: &str) -> Result<(), LawsError> {
    let valid = (3..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if valid {
        Ok(())
    } else {
        Err(validation(
            "workgroupName must be 3-64 characters of lowercase letters, numbers, and hyphens.",
        ))
    }
}

fn find_namespace(
    serverless: &RedshiftServerlessState,
    name: &str,
    region: &str,
) -> Result<Value, LawsError> {
    serverless
        .namespaces
        .get(&region_key(region, name))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("The namespace {name} was not found.")))
}

fn validate_secret_region(secret_arn: &str, region: &str) -> Result<(), LawsError> {
    match parse_arn(secret_arn) {
        Some(arn) => {
            if !region.is_empty() && arn.region != region {
                return Err(validation("SecretArn is outside the request region."));
            }
            Ok(())
        }
        None => Err(validation(format!("SecretArn is not a valid ARN: {secret_arn}"))),
    }
}

struct ParsedArn {
    region: String,
    account_id: String,
}

fn parse_arn(arn: &str) -> Option<ParsedArn> {
    let parts: Vec<&str> = arn.split(':').collect();
    if parts.len() < 6 || parts[0] != "arn" {
        return None;
    }
    Some(ParsedArn {
        region: parts[3].to_string(),
        account_id: parts[4].to_string(),
    })
}

fn arn_account_id(arn: &str) -> String {
    parse_arn(arn)
        .map(|parsed| parsed.account_id)
        .unwrap_or_else(|| account_id().to_string())
}

fn secret_credentials(
    secrets: &SecretsManagerState,
    secret_arn: &str,
    _region: &str,
) -> Result<(String, String), LawsError> {
    let secret = secrets
        .secrets
        .list_values()
        .into_iter()
        .find(|secret| secret.arn == secret_arn)
        .ok_or_else(|| {
            validation(format!(
                "SecretArn does not resolve to a local secret: {secret_arn}"
            ))
        })?;
    let parsed: Value = serde_json::from_str(&secret.secret_string).unwrap_or(Value::Null);
    let username = parsed
        .get("username")
        .or_else(|| parsed.get("user"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let password = parsed
        .get("password")
        .and_then(Value::as_str)
        .map(str::to_string);
    match (username, password) {
        (Some(username), Some(password)) => Ok((username, password)),
        _ => Err(validation(format!(
            "Secret {secret_arn} does not contain username and password fields."
        ))),
    }
}

fn is_managed_admin_secret(
    secrets: &SecretsManagerState,
    secret_arn: &str,
    managed_secret_arn: Option<&str>,
) -> bool {
    let Some(managed) = managed_secret_arn else {
        return false;
    };
    if managed == secret_arn {
        return true;
    }
    secrets
        .secrets
        .list_values()
        .iter()
        .any(|secret| secret.arn == secret_arn && secret.arn == managed)
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

fn session_caller() -> &'static str {
    "anonymous"
}

fn session_expired(session: &StoredSession) -> bool {
    let now = now_secs();
    now >= session.created_at + SESSION_MAX_AGE_SECS
        || session
            .idle_until
            .map(|idle| now >= idle)
            .unwrap_or(false)
}

/// The owner's open session by id, moving expired ones to history first.
fn open_session(state: &RedshiftDataState, region: &str, id: &str) -> Result<StoredSession, LawsError> {
    sweep_sessions(state, region);
    let session = state.sessions.get(id).map(|entry| entry.value().clone());
    match session {
        Some(session) if session.region == region && !session_expired(&session) => Ok(session),
        Some(session) => {
            retire_session(state, session);
            Err(not_found("Session was not found or is no longer available"))
        }
        None => Err(not_found("Session was not found or is no longer available")),
    }
}

fn sweep_sessions(state: &RedshiftDataState, _region: &str) {
    let now = now_secs();
    let expired: Vec<StoredSession> = state
        .sessions
        .iter()
        .filter(|entry| now >= entry.value().created_at + SESSION_MAX_AGE_SECS)
        .map(|entry| entry.value().clone())
        .collect();
    for session in expired {
        retire_session(state, session);
    }
    state
        .session_history
        .retain(|_, session| now < session.created_at + SESSION_MAX_AGE_SECS);
}

fn retire_session(state: &RedshiftDataState, mut session: StoredSession) {
    if state.sessions.remove(&session.id).is_none() {
        return;
    }
    session.status = "CLOSED".to_string();
    session.updated_at = now_secs();
    session.statement_id = None;
    state.session_history.insert(session.id.clone(), session);
}

fn reserve_session(
    state: &RedshiftDataState,
    payload: &Value,
    region: &str,
    target: &Target,
    keep_alive: i64,
) -> Result<Option<StoredSession>, LawsError> {
    if let Some(session) = &target.session {
        // resolve_target validated this session's target fields already.
        return Ok(Some(session.clone()));
    }
    if keep_alive == 0 {
        return Ok(None);
    }
    sweep_sessions(state, region);
    let same_target = state
        .sessions
        .iter()
        .filter(|entry| entry.value().target_arn == target.arn)
        .count();
    if same_target >= SESSION_LIMIT_PER_TARGET {
        return Err(service_error(
            "ActiveSessionsExceededException",
            "Too many active sessions for this resource",
        ));
    }
    let parameters: Map<String, Value> = ["ClusterIdentifier", "WorkgroupName", "Database", "DbUser", "SecretArn"]
        .iter()
        .filter_map(|field| payload.get(*field).map(|value| (field.to_string(), value.clone())))
        .collect();
    let millis = now_millis();
    let session = StoredSession {
        id: Uuid::new_v4().to_string(),
        account_id: account_id().to_string(),
        region: region.to_string(),
        target_arn: target.arn.clone(),
        cluster: target.cluster_identifier.clone(),
        workgroup: target.workgroup_name.clone(),
        database: target.database.clone(),
        db_user: target.db_user.clone(),
        parameters: Value::Object(parameters),
        created_at: now_secs(),
        created_millis: millis,
        updated_at: now_secs(),
        keep_alive,
        idle_until: None,
        status: "AVAILABLE".to_string(),
        statement_id: None,
    };
    state.sessions.insert(session.id.clone(), session.clone());
    Ok(Some(session))
}

/// What the statement leaves behind: a keepAlive session stays open for reuse,
/// a fire-and-forget one goes to the CLOSED history listings can still show.
fn release_session(state: &RedshiftDataState, mut session: StoredSession, keep_alive: i64) {
    session.keep_alive = keep_alive;
    session.updated_at = now_secs();
    if keep_alive == 0 {
        retire_session(state, session);
        return;
    }
    session.idle_until = Some(now_secs() + keep_alive);
    session.statement_id = None;
    state.sessions.insert(session.id.clone(), session);
}

// ---------------------------------------------------------------------------
// ListSessions
// ---------------------------------------------------------------------------

fn list_sessions(state: &RedshiftDataState, payload: &Value, region: &str) -> Result<Value, LawsError> {
    sessions_validate(payload)?;
    let id = text_or_none(payload, "SessionId").map(str::to_string);
    let cluster = text_or_none(payload, "ClusterIdentifier").map(str::to_string);
    let workgroup = text_or_none(payload, "WorkgroupName").map(str::to_string);
    let database = text_or_none(payload, "Database").map(str::to_string);
    let status = text_or_none(payload, "Status").map(str::to_string);
    if id.is_some() && (cluster.is_some() || workgroup.is_some() || database.is_some() || status.is_some()) {
        return Err(service_error(
            "ValidationException",
            "SessionId cannot be combined with Status, ClusterIdentifier, WorkgroupName or Database.",
        ));
    }
    if cluster.is_some() && workgroup.is_some() {
        return Err(service_error(
            "ValidationException",
            "ClusterIdentifier and WorkgroupName cannot both be specified.",
        ));
    }
    if let Some(cluster) = &cluster {
        if !valid_cluster_name(cluster) {
            return Err(service_error("ValidationException", "ClusterIdentifier is not valid."));
        }
    }
    if let Some(workgroup) = &workgroup {
        if !valid_workgroup(workgroup) {
            return Err(service_error("ValidationException", "WorkgroupName is not valid."));
        }
    }
    if let Some(status) = &status {
        if !matches!(status.as_str(), "AVAILABLE" | "BUSY" | "CLOSED") {
            return Err(service_error(
                "ValidationException",
                "Status must be AVAILABLE, BUSY or CLOSED.",
            ));
        }
    }
    if let Some(role_level) = payload.get("RoleLevel") {
        if !role_level.is_boolean() {
            return Err(service_error("ValidationException", "RoleLevel must be a boolean."));
        }
    }
    let role_level = payload.get("RoleLevel").and_then(Value::as_bool).unwrap_or(false);
    let maximum = parse_int(payload, "MaxResults")?;
    if let Some(maximum) = maximum {
        if !(0..=100).contains(&maximum) {
            return Err(service_error(
                "ValidationException",
                "MaxResults must be between 0 and 100.",
            ));
        }
    }
    let limit = maximum.filter(|value| *value > 0).unwrap_or(100) as usize;

    let token = text_or_none(payload, "NextToken").map(str::to_string);
    if let Some(token) = &token {
        if token.is_empty() || token.len() > 8192 {
            return Err(service_error("ValidationException", "NextToken is not valid."));
        }
    }

    sweep_sessions(state, region);
    let mut matches: Vec<StoredSession> = state
        .sessions
        .iter()
        .chain(state.session_history.iter())
        .filter(|entry| entry.value().region == region)
        .map(|entry| entry.value().clone())
        .filter(|session| {
            id.as_deref()
                .map(|id| id == session.id)
                .unwrap_or(true)
        })
        .filter(|session| {
            id.is_some()
                || match &status {
                    None => session.status != "CLOSED",
                    Some(status) => &session.status == status,
                }
        })
        .filter(|session| {
            cluster
                .as_deref()
                .map(|cluster| session.cluster.as_deref() == Some(cluster))
                .unwrap_or(true)
        })
        .filter(|session| {
            workgroup
                .as_deref()
                .map(|workgroup| {
                    session.workgroup.as_deref() == Some(workgroup)
                        || workgroup == session.target_arn
                })
                .unwrap_or(true)
        })
        .filter(|session| {
            database
                .as_deref()
                .map(|database| session.database == database)
                .unwrap_or(true)
        })
        .collect();
    if id.is_some() && matches.is_empty() {
        return Err(not_found("Session was not found."));
    }
    matches.sort_by(|left, right| left.cursor().cmp(&right.cursor()));

    let scope = json!([
        account_id(),
        region,
        session_caller(),
        role_level,
        id, cluster, workgroup, database, status,
    ]);
    let namespace = format!(
        "redshift-data-sessions-{}",
        hex::encode(Sha256::digest(scope.to_string().as_bytes()))
    );
    let page = paginate_sessions(matches, limit, token.as_deref(), &namespace)?;

    let mut response = Map::new();
    response.insert(
        "Sessions".into(),
        json!(page.items.iter().map(session_item).collect::<Vec<Value>>()),
    );
    if let Some(token) = page.next_token {
        response.insert("NextToken".into(), json!(token));
    }
    Ok(Value::Object(response))
}

struct SessionPage {
    items: Vec<StoredSession>,
    next_token: Option<String>,
}

impl StoredSession {
    fn cursor(&self) -> String {
        format!("{}/{}", iso_of(self.created_millis), self.id)
    }
}

fn paginate_sessions(
    items: Vec<StoredSession>,
    limit: usize,
    token: Option<&str>,
    namespace: &str,
) -> Result<SessionPage, LawsError> {
    let prefix = format!("{namespace}:");
    let after = match token {
        None => None,
        Some(token) => {
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(token.as_bytes())
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .ok_or_else(|| service_error("ValidationException", "NextToken is not valid."))?;
            if !decoded.starts_with(&prefix) {
                return Err(service_error("ValidationException", "NextToken is not valid."));
            }
            Some(decoded[prefix.len()..].to_string())
        }
    };
    let total = items.len();
    let mut start = 0;
    if let Some(after) = &after {
        while start < total && items[start].cursor() <= *after {
            start += 1;
        }
    }
    let page: Vec<StoredSession> = items
        .iter()
        .skip(start)
        .take(limit)
        .cloned()
        .collect();
    let next_token = if limit < total - start && !page.is_empty() {
        let last_cursor = page
            .last()
            .map(StoredSession::cursor)
            .unwrap_or_default();
        Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            format!("{prefix}{last_cursor}").as_bytes(),
        ))
    } else {
        None
    };
    Ok(SessionPage { items: page, next_token })
}

fn session_item(session: &StoredSession) -> Value {
    let ttl = if session.status == "CLOSED" {
        session.updated_at
    } else {
        (session.created_at + SESSION_MAX_AGE_SECS).min(
            session
                .idle_until
                .unwrap_or(session.created_at + SESSION_MAX_AGE_SECS),
        )
    };
    let mut node = Map::new();
    node.insert("SessionId".into(), json!(session.id));
    node.insert("Status".into(), json!(session.status));
    node.insert("CreatedAt".into(), json!(session.created_at));
    node.insert("UpdatedAt".into(), json!(session.updated_at));
    node.insert("SessionTtl".into(), json!(ttl));
    node.insert("SessionAliveSeconds".into(), json!(session.keep_alive));
    node.insert("Database".into(), json!(session.database));
    node.insert("DbUser".into(), json!(session.db_user));
    if let Some(cluster) = &session.cluster {
        node.insert("ClusterIdentifier".into(), json!(cluster));
    } else {
        node.insert("WorkgroupName".into(), json!(session.workgroup.clone().unwrap_or_default()));
    }
    Value::Object(node)
}

fn parse_int(payload: &Value, field: &str) -> Result<Option<i64>, LawsError> {
    match payload.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => Ok(n.as_i64()),
        Some(_) => Err(service_error(
            "ValidationException",
            format!("{field} must be an integer."),
        )),
    }
}

/// A cluster identifier starts with a lowercase letter; hyphen-separated
/// segments hold lowercase letters and digits, with no trailing hyphen.
fn valid_cluster_name(value: &str) -> bool {
    if value.is_empty() || value.len() > 63 {
        return false;
    }
    value
        .split('-')
        .enumerate()
        .all(|(index, segment)| {
            let mut chars = segment.chars();
            let starts = if index == 0 {
                chars.next().map(|c| c.is_ascii_lowercase()).unwrap_or(false)
            } else {
                chars.next().is_some()
            };
            starts && segment.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

fn valid_workgroup(value: &str) -> bool {
    if (3..=63).contains(&value.len())
        && value.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return true;
    }
    if value.len() > 128 || !value.starts_with("arn:") {
        return false;
    }
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 6
        || parts[2] != "redshift-serverless"
        || parts[3].is_empty()
        || parts[4].len() != 12
        || !parts[4].chars().all(|c| c.is_ascii_digit())
    {
        return false;
    }
    let Some(name) = parts[5].strip_prefix("workgroup/") else {
        return false;
    };
    is_uuid_shape(name) || valid_workgroup_resource(name)
}

fn is_uuid_shape(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8usize, 4, 4, 4, 12])
            .all(|(part, length)| {
                part.len() == length
                    && part.chars().all(|c| c.is_ascii_hexdigit())
            })
}

/// A workgroup ARN may name its namespace and workgroup instead of a UUID:
/// `workgroup/{namespace}/{workgroup}`, each a 1-63 char lowercase identifier.
fn valid_workgroup_resource(value: &str) -> bool {
    let parts: Vec<&str> = value.split('/').collect();
    parts.len() == 2
        && parts.iter().all(|part| {
            (1..=63).contains(&part.len())
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

// ---------------------------------------------------------------------------
// Schema metadata: the engine these need does not exist in laws
// ---------------------------------------------------------------------------

fn metadata_refused(
    clusters: &RedshiftState,
    serverless: &RedshiftServerlessState,
    secrets: &SecretsManagerState,
    payload: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    // The target must be real first, so an unknown cluster or workgroup is the
    // error the caller sees, not the engine message.
    resolve_target(payload, region, clusters, serverless, secrets, None)?;
    Err(service_error("ValidationException", NO_ENGINE))
}

fn describe_table_refused(
    clusters: &RedshiftState,
    serverless: &RedshiftServerlessState,
    secrets: &SecretsManagerState,
    payload: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    resolve_target(payload, region, clusters, serverless, secrets, None)?;
    // Table names a specific table, not a pattern; the requirement is checked
    // before the engine answer, like the upstream resolver does.
    required_text(payload, "Table")?;
    Err(service_error("ValidationException", NO_ENGINE))
}

// ---------------------------------------------------------------------------
// SQL statement scanning (Redshift dialect of the upstream parser)
// ---------------------------------------------------------------------------

mod sql {
    /// The parameter names `:name` placeholders appear in, in order of
    /// occurrence, skipping literals, identifiers, comments, `::` casts and
    /// dollar-quoted strings, so a colon inside any of those stays put.
    pub fn parameter_order(sql: &str) -> Vec<String> {
        let chars: Vec<char> = sql.chars().collect();
        let len = chars.len();
        let mut order = Vec::new();
        let mut i = 0;
        let mut nesting: Vec<bool> = Vec::new();
        let mut after_operand = false;
        let mut subscript_start = false;
        while i < len {
            let c = chars[i];
            if is_line_comment(&chars, i) {
                i = line_comment_end(&chars, i);
                continue;
            }
            if c == '/' && i + 1 < len && chars[i + 1] == '*' {
                i = skip_block_comment(&chars, i);
                continue;
            }
            if c == '\'' || c == '"' {
                i = skip_quoted(&chars, i, c);
                after_operand = true;
                subscript_start = false;
                continue;
            }
            if c == '$' {
                let consumed = skip_dollar_quoted(&chars, i);
                if consumed > i {
                    i = consumed;
                    after_operand = true;
                    subscript_start = false;
                    continue;
                }
                i += 1;
                continue;
            }
            if is_name_part(c) {
                let mut j = i + 1;
                while j < len && is_name_part(chars[j]) {
                    j += 1;
                }
                let word: String = chars[i..j].iter().collect();
                after_operand = !is_non_operand_word(&word);
                subscript_start = false;
                i = j;
                continue;
            }
            if c == '[' {
                nesting.push(after_operand);
                subscript_start = after_operand;
                after_operand = false;
                i += 1;
                continue;
            }
            if c == '(' {
                nesting.push(false);
                after_operand = false;
                subscript_start = false;
                i += 1;
                continue;
            }
            if c == ']' || c == ')' {
                if !nesting.is_empty() {
                    nesting.pop();
                }
                after_operand = true;
                subscript_start = false;
                i += 1;
                continue;
            }
            if c == ':' {
                if i + 1 < len && chars[i + 1] == ':' {
                    i += 2;
                    after_operand = false;
                    subscript_start = false;
                    continue;
                }
                if i + 1 < len && is_name_start(chars[i + 1]) {
                    let slice_bound = chars[i + 1].is_ascii_digit()
                        && nesting.last() == Some(&true)
                        && (after_operand || subscript_start);
                    if !slice_bound {
                        let mut j = i + 1;
                        while j < len && is_name_part(chars[j]) {
                            j += 1;
                        }
                        order.push(chars[i + 1..j].iter().collect());
                        i = j;
                        after_operand = true;
                        subscript_start = false;
                        continue;
                    }
                }
            }
            if !c.is_whitespace() {
                after_operand = false;
                subscript_start = false;
            }
            i += 1;
        }
        order
    }

    /// Whether the SQL holds more than one statement: a `;` followed by
    /// anything but whitespace, with the same literal/comment skipping as
    /// [`parameter_order`]. Trailing `;` characters are permitted.
    pub fn is_multi_statement(sql: &str) -> bool {
        let chars: Vec<char> = sql.chars().collect();
        let len = chars.len();
        let mut i = 0;
        let mut saw_semicolon = false;
        while i < len {
            let c = chars[i];
            if is_line_comment(&chars, i) {
                i = line_comment_end(&chars, i);
                continue;
            }
            if c == '/' && i + 1 < len && chars[i + 1] == '*' {
                i = skip_block_comment(&chars, i);
                continue;
            }
            if c == '\'' || c == '"' {
                i = skip_quoted(&chars, i, c);
                continue;
            }
            if c == '$' {
                let consumed = skip_dollar_quoted(&chars, i);
                if consumed > i {
                    i = consumed;
                    continue;
                }
            }
            if c == ';' {
                saw_semicolon = true;
            } else if saw_semicolon && !c.is_whitespace() {
                return true;
            }
            i += 1;
        }
        false
    }

    fn is_line_comment(chars: &[char], start: usize) -> bool {
        chars[start] == '-'
            && start + 1 < chars.len()
            && chars[start + 1] == '-'
    }

    fn line_comment_end(chars: &[char], start: usize) -> usize {
        chars[start..]
            .iter()
            .position(|c| *c == '\n')
            .map(|offset| start + offset)
            .unwrap_or(chars.len())
    }

    fn skip_block_comment(chars: &[char], start: usize) -> usize {
        let len = chars.len();
        let mut depth = 1;
        let mut i = start + 2;
        while i + 1 < len {
            if chars[i] == '/' && chars[i + 1] == '*' {
                depth += 1;
                i += 2;
            } else if chars[i] == '*' && chars[i + 1] == '/' {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return i;
                }
            } else {
                i += 1;
            }
        }
        len
    }

    fn skip_quoted(chars: &[char], start: usize, quote: char) -> usize {
        let len = chars.len();
        let escapable = quote == '\'' && is_escape_string_start(chars, start);
        let mut i = start + 1;
        while i < len {
            let c = chars[i];
            if escapable && c == '\\' && i + 1 < len {
                i += 2;
                continue;
            }
            if c == quote {
                if i + 1 < len && chars[i + 1] == quote {
                    i += 2;
                    continue;
                }
                return i + 1;
            }
            i += 1;
        }
        len
    }

    fn is_escape_string_start(chars: &[char], quote_pos: usize) -> bool {
        if quote_pos == 0 {
            return false;
        }
        let prefix = chars[quote_pos - 1];
        if prefix != 'e' && prefix != 'E' {
            return false;
        }
        quote_pos - 1 == 0 || !is_name_part(chars[quote_pos - 2])
    }

    fn skip_dollar_quoted(chars: &[char], start: usize) -> usize {
        let len = chars.len();
        let mut tag_end = start + 1;
        while tag_end < len && is_name_part(chars[tag_end]) {
            tag_end += 1;
        }
        if tag_end >= len || chars[tag_end] != '$' {
            return start;
        }
        let tag: String = chars[start..=tag_end].iter().collect();
        let rest: String = chars[tag_end + 1..].iter().collect();
        match rest.find(&tag) {
            Some(offset) => tag_end + 1 + offset + tag.chars().count(),
            None => len,
        }
    }

    fn is_name_start(c: char) -> bool {
        c.is_alphabetic() || c == '_' || c.is_ascii_digit()
    }

    fn is_name_part(c: char) -> bool {
        c.is_alphanumeric() || c == '_'
    }

    fn is_non_operand_word(word: &str) -> bool {
        matches!(
            word.to_ascii_uppercase().as_str(),
            "ARRAY" | "AND" | "OR" | "NOT" | "IN" | "IS" | "LIKE" | "ILIKE" | "BETWEEN" | "WHEN"
                | "THEN" | "ELSE" | "CASE" | "ANY" | "ALL" | "SOME" | "DISTINCT"
        )
    }
}

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

fn parse_parameters(payload: &Value, field: &str) -> Result<Vec<StoredParameter>, LawsError> {
    match payload.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut parameters = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for item in items {
                if !item.is_object() || item.get("name").map_or(true, Value::is_null) {
                    return Err(service_error(
                        "ValidationException",
                        "Each parameter must be an object with a name.",
                    ));
                }
                let name = as_text(item.get("name"));
                let value = match item.get("value") {
                    None | Some(Value::Null) => None,
                    Some(_) => Some(as_text(item.get("value"))),
                };
                if !seen.insert(name.clone()) {
                    return Err(service_error(
                        "ValidationException",
                        format!("Duplicate parameter name :{name}."),
                    ));
                }
                parameters.push(StoredParameter { name, value });
            }
            Ok(parameters)
        }
        Some(_) => Err(service_error(
            "ValidationException",
            format!("{field} must be an array of {{name, value}} objects."),
        )),
    }
}

fn parse_batch_parameters(payload: &Value, sqls: &[String]) -> Result<Vec<StoredParameter>, LawsError> {
    if let Some(supplied) = payload.get("Parameters") {
        if !supplied.is_null() {
            let items = match supplied {
                Value::Array(items) if !items.is_empty() => items,
                _ => {
                    return Err(service_error(
                        "ValidationException",
                        "Parameters must be a non-empty array of {name, value} objects.",
                    ))
                }
            };
            for item in items {
                let name = item.get("name").and_then(Value::as_str);
                let value = item.get("value").and_then(Value::as_str);
                let valid_name = name
                    .map(|name| !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(false);
                if !valid_name || value.map(|value| value.is_empty()).unwrap_or(true) {
                    return Err(service_error(
                        "ValidationException",
                        "Each parameter must have a name matching [0-9a-zA-Z_]+ and a non-empty string value.",
                    ));
                }
            }
        }
    }
    let parameters = parse_parameters(payload, "Parameters")?;
    let mut referenced: Vec<String> = Vec::new();
    for sql in sqls {
        for name in sql::parameter_order(sql) {
            if !referenced.contains(&name) {
                referenced.push(name);
            }
        }
    }
    for name in &referenced {
        if !parameters.iter().any(|p| &p.name == name) {
            return Err(service_error(
                "ValidationException",
                format!("SQL references parameter :{name} but no matching value was supplied."),
            ));
        }
    }
    for parameter in &parameters {
        if !referenced.contains(&parameter.name) {
            return Err(service_error(
                "ValidationException",
                format!(
                    "Parameter :{} is not referenced by any SQL statement in the batch.",
                    parameter.name
                ),
            ));
        }
    }
    Ok(parameters)
}


// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rig() -> (RedshiftDataState, RedshiftState, RedshiftServerlessState, SecretsManagerState) {
        (
            RedshiftDataState::default(),
            RedshiftState::new(&None),
            RedshiftServerlessState::new(&None),
            SecretsManagerState::default(),
        )
    }

    fn seed_workgroup(serverless: &RedshiftServerlessState, name: &str, db: &str) -> String {
        let arn = format!(
            "arn:aws:redshift-serverless:us-east-1:000000000000:workgroup/{}",
            Uuid::new_v4()
        );
        serverless.namespaces.insert(
            region_key("us-east-1", "ns"),
            json!({
                "namespaceName": "ns",
                "dbName": db,
                "adminUsername": "admin",
                "adminPasswordSecretArn": "arn:aws:secretsmanager:us-east-1:000000000000:secret:ns-admin-abc",
                "status": "AVAILABLE",
            }),
        );
        serverless.workgroups.insert(
            region_key("us-east-1", name),
            json!({
                "workgroupName": name,
                "workgroupArn": arn,
                "namespaceName": "ns",
                "status": "AVAILABLE",
                "port": 5439,
                "endpoint": {"address": "localhost", "port": 5439},
            }),
        );
        arn
    }

    fn seed_cluster(clusters: &RedshiftState, id: &str) {
        clusters.clusters.insert(
            id.to_string(),
            RedshiftCluster {
                cluster_identifier: id.to_string(),
                node_type: "ra3.xlplus".to_string(),
                number_of_nodes: 2,
                db_name: "dev".to_string(),
                master_username: "admin".to_string(),
                status: "available".to_string(),
                arn: format!("arn:aws:redshift:us-east-1:000000000000:cluster:{id}"),
                endpoint: format!("{id}.000000000000.us-east-1.redshift.amazonaws.com"),
            },
        );
    }

    fn seed_secret(secrets: &SecretsManagerState, name: &str) -> String {
        let arn = format!("arn:aws:secretsmanager:us-east-1:000000000000:secret:{name}");
        secrets.secrets.insert(
            name.to_string(),
            crate::services::secretsmanager::Secret {
                name: name.to_string(),
                arn: arn.clone(),
                secret_string: json!({"username": "secretuser", "password": "secretpass"}).to_string(),
                version_id: "v1".to_string(),
                created_date: 1.0,
                last_changed_date: 1.0,
                description: None,
            },
        );
        arn
    }

    fn stored_status(state: &RedshiftDataState, id: &str) -> String {
        state
            .statements
            .get(id)
            .map(|entry| entry.value().status.clone())
            .expect("statement stored")
    }

    fn error_of<T>(result: Result<T, LawsError>) -> (String, String) {
        match result {
            Ok(_) => panic!("expected an error"),
            Err(err) => (err.error_code().to_string(), err.to_string()),
        }
    }

    #[test]
    fn no_statement_is_ever_reported_finished() {
        let (state, clusters, serverless, secrets) = rig();
        seed_workgroup(&serverless, "wg-fin", "dev");

        let single = execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-fin", "Sql": "SELECT 1"}),
            "us-east-1", false,
        )
        .expect("single accepted");
        let batch = execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-fin", "Sqls": ["SELECT 1", "SELECT 2"]}),
            "us-east-1", true,
        )
        .expect("batch accepted");

        let single_id = single["Id"].as_str().expect("Id").to_string();
        let batch_id = batch["Id"].as_str().expect("Id").to_string();
        assert_eq!(stored_status(&state, &single_id), "FAILED");
        assert_eq!(stored_status(&state, &batch_id), "FAILED");

        for id in [&single_id, &batch_id] {
            let described = describe_statement(&state, &json!({"Id": id}), "us-east-1").expect("described");
            assert_eq!(described["Status"], "FAILED");
            assert!(described["Status"].as_str() != Some("FINISHED"));
            assert_eq!(described["HasResultSet"], false);
            assert!(described["Error"].as_str().unwrap_or_default().contains("engine"));
        }
        let listed = list_statements(&state, &json!({"MaxResults": 100}), "us-east-1").expect("listed");
        for item in listed["Statements"].as_array().expect("statements") {
            assert_ne!(item["Status"], "FINISHED");
        }
    }

    #[test]
    fn execute_returns_ids_and_reports_the_missing_engine() {
        let (state, clusters, serverless, secrets) = rig();
        seed_workgroup(&serverless, "wg-exec", "dev");

        let response = execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-exec", "Sql": "SELECT 1", "StatementName": "s1"}),
            "us-east-1", false,
        )
        .expect("accepted");
        assert_eq!(response["WorkgroupName"], "wg-exec");
        assert_eq!(response["ClusterIdentifier"], Value::Null);
        assert_eq!(response["HasResultSet"], false);
        assert_eq!(response["SessionId"], Value::Null);
        assert_eq!(response["Database"], "dev");
        assert!(response["DbGroups"].is_array());

        let id = response["Id"].as_str().expect("Id");
        assert_eq!(id.len(), 36);
        let described = describe_statement(&state, &json!({"Id": id}), "us-east-1").expect("described");
        assert_eq!(described["Status"], "FAILED");
        assert!(described["Error"].as_str().unwrap_or_default().contains("engine"));
        assert_eq!(described["RedshiftPid"], described["RedshiftQueryId"]);
        assert!(described["RedshiftPid"].as_i64().unwrap() > 0);
        assert_eq!(described["QueryString"], "SELECT 1");
        assert_eq!(described["Duration"], 0);
    }

    #[test]
    fn validation_refusals_store_nothing() {
        let (state, clusters, serverless, secrets) = rig();
        seed_workgroup(&serverless, "wg-val", "dev");
        seed_cluster(&clusters, "c1");

        let cases: Vec<(Value, &str, String)> = vec![
            (
                json!({"Sql": "SELECT 1"}),
                "ValidationException",
                "Database is required.".to_string(),
            ),
            (
                json!({"Database": "dev", "ClusterIdentifier": "nope", "Sql": "SELECT 1"}),
                "ValidationException",
                "Cluster nope was not found.".to_string(),
            ),
            (
                json!({"Database": "dev", "WorkgroupName": "wg-val", "Sql": "SELECT 1; SELECT 2"}),
                "ValidationException",
                "A single Sql statement is required; use BatchExecuteStatement for multiple.".to_string(),
            ),
            (
                json!({"Database": "dev", "WorkgroupName": "wg-val", "Sql": "SELECT 1", "WaitTimeSeconds": 31}),
                "ValidationException",
                "WaitTimeSeconds must be an integer between 1 and 30".to_string(),
            ),
            (
                json!({"Database": "dev", "WorkgroupName": "wg-val", "Sql": "SELECT 1", "WaitTimeSeconds": 0}),
                "ValidationException",
                "WaitTimeSeconds must be an integer between 1 and 30".to_string(),
            ),
            (
                json!({"Database": "dev", "WorkgroupName": "wg-val", "Sql": "SELECT 1", "ClientToken": ""}),
                "ValidationException",
                "ClientToken must be a string between 1 and 64 characters".to_string(),
            ),
            (
                json!({"Database": "dev", "WorkgroupName": "wg-val", "Sql": "SELECT 1", "SessionId": "BAD-ID"}),
                "ValidationException",
                "SessionId must be a valid session identifier".to_string(),
            ),
            (
                json!({"Database": "dev", "WorkgroupName": "wg-val", "Sql": "SELECT 1", "SessionKeepAliveSeconds": 86401}),
                "ValidationException",
                "SessionKeepAliveSeconds must be an integer between 0 and 86400".to_string(),
            ),
            (
                json!({"Database": "dev", "WorkgroupName": "wg-val", "ClusterIdentifier": "c1", "Sql": "SELECT 1"}),
                "ValidationException",
                "ClusterIdentifier and WorkgroupName cannot both be specified.".to_string(),
            ),
            (
                json!({"Database": "other", "WorkgroupName": "wg-val", "Sql": "SELECT 1"}),
                "ValidationException",
                "Database other does not exist in workgroup wg-val; the only database is dev.".to_string(),
            ),
            (
                json!({"Database": "dev", "WorkgroupName": "Bad_Name", "Sql": "SELECT 1"}),
                "ValidationException",
                "workgroupName must be 3-64 characters of lowercase letters, numbers, and hyphens.".to_string(),
            ),
            (
                json!({"Database": "dev", "WorkgroupName": "missing-wg", "Sql": "SELECT 1"}),
                "ResourceNotFoundException",
                "The workgroup missing-wg was not found.".to_string(),
            ),
        ];
        for (body, want_code, message) in cases {
            let outcome = execute_statement(
                &state, &clusters, &serverless, &secrets, &body, "us-east-1", false,
            );
            let (code, text) = match outcome {
                Ok(accepted) => panic!("expected an error for case {message}, got {accepted}"),
                Err(err) => (err.error_code().to_string(), err.to_string()),
            };
            assert_eq!(code, want_code, "case {message}");
            assert!(text.contains(&message), "want '{message}' in '{text}'");
        }
        // The batch refusal goes through the batch path.
        let outcome = execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-val", "Sqls": []}),
            "us-east-1", true,
        );
        let (code, text) = match outcome {
            Ok(accepted) => panic!("expected a batch refusal, got {accepted}"),
            Err(err) => (err.error_code().to_string(), err.to_string()),
        };
        assert_eq!(code, "ValidationException");
        assert!(text.contains("Sqls must be a non-empty array of SQL statements."), "{text}");
        // A batch may hold multi-statement entries; the multi-statement rule
        // belongs to ExecuteStatement's single Sql only.
        let batch = execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-val", "Sqls": ["SELECT 1; SELECT 2"]}),
            "us-east-1", true,
        )
        .expect("batch accepted");
        let batch_id = batch["Id"].as_str().expect("Id").to_string();
        assert_eq!(stored_status(&state, &batch_id), "FAILED");
        let listed = list_statements(&state, &json!({}), "us-east-1").expect("listed");
        let batch_item = listed["Statements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["Id"] == batch_id)
            .expect("batch listed");
        assert_eq!(batch_item["IsBatchStatement"], true);
        assert_eq!(batch_item["QueryStrings"].as_array().unwrap().len(), 1);
        assert_eq!(state.statements.len(), 1, "only the batch parent is stored");
    }

    #[test]
    fn unknown_cluster_stores_nothing_for_batches() {
        let (state, clusters, serverless, secrets) = rig();
        seed_workgroup(&serverless, "wg-batch", "dev");
        let (code, text) = error_of(execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "ClusterIdentifier": "ghost", "Sqls": ["SELECT 1"]}),
            "us-east-1", true,
        ));
        assert_eq!(code, "ValidationException");
        assert!(text.contains("Cluster ghost was not found."), "{text}");
        assert!(state.statements.is_empty());
    }

    #[test]
    fn client_token_replays_the_same_statement() {
        let (state, clusters, serverless, secrets) = rig();
        seed_workgroup(&serverless, "wg-idem", "dev");
        let body = json!({
            "Database": "dev", "WorkgroupName": "wg-idem",
            "Sql": "SELECT 1", "ClientToken": "tok-1",
        });
        let first = execute_statement(&state, &clusters, &serverless, &secrets, &body, "us-east-1", false)
            .expect("first accepted");
        let second = execute_statement(&state, &clusters, &serverless, &secrets, &body, "us-east-1", false)
            .expect("second accepted");
        assert_eq!(first["Id"], second["Id"]);
        assert_eq!(state.statements.len(), 1, "one statement, one receipt");
        assert_eq!(state.receipts.len(), 1);

        // A retained statement records the session owner on its receipt.
        let with_session = json!({
            "Database": "dev", "WorkgroupName": "wg-idem",
            "Sql": "SELECT 2", "ClientToken": "tok-2", "SessionKeepAliveSeconds": 30,
        });
        execute_statement(&state, &clusters, &serverless, &secrets, &with_session, "us-east-1", false)
            .expect("accepted");
        assert!(state
            .receipts
            .iter()
            .any(|entry| entry.value().session_owner.as_deref() == Some(session_caller())));
        assert!(state
            .receipts
            .iter()
            .any(|entry| entry.value().session_owner.is_none()));
    }

    #[test]
    fn failed_statements_refuse_results_and_cancel() {
        let (state, clusters, serverless, secrets) = rig();
        seed_workgroup(&serverless, "wg-res", "dev");
        let response = execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-res", "Sql": "SELECT 1"}),
            "us-east-1", false,
        )
        .expect("accepted");
        let id = response["Id"].as_str().expect("Id").to_string();

        let (code, text) = error_of(get_statement_result(&state, &json!({"Id": id}), "us-east-1", false));
        assert_eq!(code, "ValidationException");
        assert_eq!(text, "Statement has no result set");

        let (code, text) = error_of(get_statement_result(&state, &json!({"Id": "ghost"}), "us-east-1", false));
        assert_eq!(code, "ResourceNotFoundException");
        assert_eq!(text, "Statement ghost was not found.");

        let (code, text) = error_of(cancel_statement(&state, &json!({"Id": id}), "us-east-1"));
        assert_eq!(code, "ValidationException");
        assert_eq!(
            text,
            format!("Could not cancel a query that is already in FAILED state with ID: {id}")
        );
    }

    #[test]
    fn list_statements_pages_and_filters() {
        let (state, clusters, serverless, secrets) = rig();
        seed_workgroup(&serverless, "wg-list", "dev");
        for n in 0..3 {
            execute_statement(
                &state, &clusters, &serverless, &secrets,
                &json!({"Database": "dev", "WorkgroupName": "wg-list", "Sql": format!("SELECT {n}"), "StatementName": format!("s{n}")}),
                "us-east-1", false,
            )
            .expect("accepted");
        }

        let first = list_statements(&state, &json!({"MaxResults": 2}), "us-east-1").expect("listed");
        assert_eq!(first["Statements"].as_array().unwrap().len(), 2);
        let token = first["NextToken"].as_str().expect("NextToken").to_string();
        let second = list_statements(
            &state,
            &json!({"MaxResults": 2, "NextToken": token}),
            "us-east-1",
        )
        .expect("listed");
        assert_eq!(second["Statements"].as_array().unwrap().len(), 1);
        assert!(second["NextToken"].is_null());

        let (code, text) = error_of(list_statements(&state, &json!({"MaxResults": 101}), "us-east-1"));
        assert_eq!(code, "ValidationException");
        assert_eq!(text, "MaxResults must not exceed 100.");

        // 0 falls back to the default of 100 rather than an empty page.
        let all = list_statements(&state, &json!({"MaxResults": 0}), "us-east-1").expect("listed");
        assert_eq!(all["Statements"].as_array().unwrap().len(), 3);

        let failed = list_statements(&state, &json!({"Status": "FAILED"}), "us-east-1").expect("listed");
        assert_eq!(failed["Statements"].as_array().unwrap().len(), 3);
        let none = list_statements(&state, &json!({"Status": "SUBMITTED"}), "us-east-1").expect("listed");
        assert!(none["Statements"].as_array().unwrap().is_empty());

        let named = list_statements(&state, &json!({"StatementName": "s1"}), "us-east-1").expect("listed");
        let items = named["Statements"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["IsBatchStatement"], false);
        assert_eq!(items[0]["QueryStrings"].as_array().unwrap().len(), 1);

        // An offset past the end is empty but valid; junk tokens are refused.
        let past = list_statements(&state, &json!({"NextToken": encode_token(3)}), "us-east-1").expect("listed");
        assert!(past["Statements"].as_array().unwrap().is_empty());
        let (code, _) = error_of(list_statements(&state, &json!({"NextToken": "@@@@"}), "us-east-1"));
        assert_eq!(code, "ValidationException");
    }

    #[test]
    fn sessions_keep_and_reuse() {
        let (state, clusters, serverless, secrets) = rig();
        seed_workgroup(&serverless, "wg-sess", "dev");

        let response = execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-sess", "Sql": "SELECT 1", "SessionKeepAliveSeconds": 60}),
            "us-east-1", false,
        )
        .expect("accepted");
        let session_id = response["SessionId"].as_str().expect("SessionId").to_string();
        assert!(SESSION_ID_PATTERN(&session_id));

        let listed = list_sessions(&state, &json!({}), "us-east-1").expect("listed");
        let items = listed["Sessions"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["SessionId"], response["SessionId"]);
        assert_eq!(items[0]["Status"], "AVAILABLE");
        assert_eq!(items[0]["WorkgroupName"], "wg-sess");
        assert_eq!(items[0]["Database"], "dev");

        // The session is reused: same id, matching target fields.
        let reused = execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "SessionId": session_id, "Sql": "SELECT 2"}),
            "us-east-1", false,
        )
        .expect("reused");
        assert_eq!(reused["SessionId"].as_str(), Some(session_id.as_str()));

        let (code, text) = error_of(execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "SessionId": session_id, "WorkgroupName": "wg-other", "Sql": "SELECT 3"}),
            "us-east-1", false,
        ));
        assert_eq!(code, "ValidationException");
        assert!(text.contains("WorkgroupName does not match the session"), "{text}");

        let (_, text) = error_of(execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "SessionId": "11111111-2222-3333-4444-555555555555", "Sql": "SELECT 3"}),
            "us-east-1", false,
        ));
        assert!(text.contains("Session was not found or is no longer available"), "{text}");

        // Status filter and the closed history.
        let only = list_sessions(&state, &json!({"Status": "AVAILABLE"}), "us-east-1").expect("listed");
        assert_eq!(only["Sessions"].as_array().unwrap().len(), 1);
        let closed = list_sessions(&state, &json!({"Status": "CLOSED"}), "us-east-1").expect("listed");
        assert!(closed["Sessions"].as_array().unwrap().is_empty());

        let (code, text) = error_of(list_sessions(&state, &json!({"Status": "RUNNING"}), "us-east-1"));
        assert_eq!(code, "ValidationException");
        assert!(text.contains("Status must be AVAILABLE, BUSY or CLOSED."), "{text}");

        let (code, text) = error_of(list_sessions(
            &state,
            &json!({"SessionId": session_id, "Status": "AVAILABLE"}),
            "us-east-1",
        ));
        assert_eq!(code, "ValidationException");
        assert!(text.contains("SessionId cannot be combined"), "{text}");

        // A fire-and-forget statement touches no session at all; a reuse with
        // keepAlive 0 is what retires the kept session into the CLOSED history.
        execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-sess", "Sql": "SELECT 4"}),
            "us-east-1", false,
        )
        .expect("accepted");
        let available = list_sessions(&state, &json!({}), "us-east-1").expect("listed");
        assert_eq!(available["Sessions"].as_array().unwrap().len(), 1);
        execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "SessionId": session_id, "Sql": "SELECT 5", "SessionKeepAliveSeconds": 0}),
            "us-east-1", false,
        )
        .expect("accepted");
        let available = list_sessions(&state, &json!({}), "us-east-1").expect("listed");
        assert!(available["Sessions"].as_array().unwrap().is_empty());
        let closed = list_sessions(&state, &json!({"Status": "CLOSED"}), "us-east-1").expect("listed");
        assert_eq!(closed["Sessions"].as_array().unwrap().len(), 1);
        assert_eq!(closed["Sessions"][0]["Status"], "CLOSED");
        assert_eq!(closed["Sessions"][0]["SessionId"], session_id);
    }

    #[test]
    fn metadata_operations_refuse_after_resolving_the_target() {
        let (state, clusters, serverless, secrets) = rig();
        seed_workgroup(&serverless, "wg-meta", "dev");
        seed_cluster(&clusters, "c1");

        let (code, text) = error_of(metadata_refused(
            &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-meta"}),
            "us-east-1",
        ));
        assert_eq!(code, "ValidationException");
        assert!(text.contains("engine"), "{text}");

        // An unknown cluster is the error, not the engine answer.
        let (_, text) = error_of(metadata_refused(
            &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "ClusterIdentifier": "nope"}),
            "us-east-1",
        ));
        assert!(text.contains("Cluster nope was not found."), "{text}");

        // DescribeTable wants its Table before the engine answer.
        let (_, text) = error_of(describe_table_refused(
            &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-meta"}),
            "us-east-1",
        ));
        assert_eq!(text, "Table is required.");
        let (_, text) = error_of(describe_table_refused(
            &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "ClusterIdentifier": "c1", "Table": "orders"}),
            "us-east-1",
        ));
        assert!(text.contains("engine"), "{text}");
        let _ = &state;
    }

    #[test]
    fn cluster_targets_accept_the_master_and_refuse_unknown_users() {
        let (state, clusters, serverless, secrets) = rig();
        seed_cluster(&clusters, "c1");

        let master = execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "ClusterIdentifier": "c1", "DbUser": "admin", "Sql": "SELECT 1"}),
            "us-east-1", false,
        )
        .expect("accepted");
        assert_eq!(master["ClusterIdentifier"], "c1");
        assert!(master["WorkgroupName"].is_null());
        assert_eq!(master["Database"], "dev");

        let iam = execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "ClusterIdentifier": "c1", "Sql": "SELECT 1"}),
            "us-east-1", false,
        )
        .expect("accepted");
        assert_eq!(iam["DbUser"], IAM_DB_USER);

        let (code, text) = error_of(execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "ClusterIdentifier": "c1", "DbUser": "bob", "Sql": "SELECT 1"}),
            "us-east-1", false,
        ));
        assert_eq!(code, "ValidationException");
        assert_eq!(
            text,
            "DbUser bob has no active credentials; call GetClusterCredentials first."
        );
    }

    #[test]
    fn workgroup_targets_accept_a_local_secret() {
        let (state, clusters, serverless, secrets) = rig();
        seed_workgroup(&serverless, "wg-sec", "dev");
        let secret_arn = seed_secret(&secrets, "wg-sec-secret");

        let response = execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-sec", "SecretArn": secret_arn, "Sql": "SELECT 1"}),
            "us-east-1", false,
        )
        .expect("accepted");
        assert_eq!(response["DbUser"], "secretuser");

        let (_, text) = error_of(execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-sec", "SecretArn": "arn:aws:secretsmanager:us-east-1:000000000000:secret:ghost", "Sql": "SELECT 1"}),
            "us-east-1", false,
        ));
        assert!(text.contains("SecretArn does not resolve to a local secret"), "{text}");

        let (_, text) = error_of(execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-sec", "SecretArn": "arn:aws:secretsmanager:us-west-2:000000000000:secret:wg-sec-secret", "Sql": "SELECT 1"}),
            "us-east-1", false,
        ));
        assert!(text.contains("SecretArn is outside the request region"), "{text}");

        let (_, text) = error_of(execute_statement(
            &state, &clusters, &serverless, &secrets,
            &json!({"Database": "dev", "WorkgroupName": "wg-sec", "SecretArn": "not-an-arn", "Sql": "SELECT 1"}),
            "us-east-1", false,
        ));
        assert!(text.contains("SecretArn is not a valid ARN"), "{text}");
    }

    #[test]
    fn deprecated_and_unknown_actions_error() {
        let (code, text) = error_of(Err::<Value, LawsError>(service_error(
            "ValidationException",
            "ExecuteSql is a deprecated operation and is not supported.",
        )));
        assert_eq!(code, "ValidationException");
        assert_eq!(text, "ExecuteSql is a deprecated operation and is not supported.");
    }

    #[test]
    fn sql_parsing_skips_literals_and_comments() {
        assert!(!sql::is_multi_statement("SELECT 1"));
        assert!(sql::is_multi_statement("SELECT 1; SELECT 2"));
        assert!(!sql::is_multi_statement("SELECT 1;"));
        assert!(!sql::is_multi_statement("SELECT ';'"));
        assert!(!sql::is_multi_statement("-- not a break;\nSELECT 1"));
        assert!(!sql::is_multi_statement("/* still one ; */ SELECT 1"));
        assert!(sql::is_multi_statement("SELECT ';' ; SELECT 2"));
        assert!(!sql::is_multi_statement("SELECT $tag$; $tag$"));

        let order = sql::parameter_order(
            "SELECT * FROM t WHERE a = :a AND b = :b, c = 'x:y', d = E'\\:z', e::int, f = :a",
        );
        assert_eq!(order, vec!["a".to_string(), "b".to_string(), "a".to_string()]);
        assert!(sql::parameter_order("SELECT 'a:b'").is_empty());
        assert_eq!(sql::parameter_order("SELECT :1"), vec!["1".to_string()]);
    }

    #[test]
    fn batch_parameters_must_match_the_sql_references() {
        let (code, text) = error_of(parse_batch_parameters(
            &json!({"Parameters": [{"name": "limit", "value": "5"}]}),
            &["SELECT * FROM t LIMIT :bound".to_string()],
        ));
        assert_eq!(code, "ValidationException");
        assert_eq!(text, "SQL references parameter :bound but no matching value was supplied.");

        let (code, text) = error_of(parse_batch_parameters(
            &json!({"Parameters": [{"name": "bound", "value": "5"}, {"name": "extra", "value": "x"}]}),
            &["SELECT * FROM t LIMIT :bound".to_string()],
        ));
        assert_eq!(code, "ValidationException");
        assert_eq!(
            text,
            "Parameter :extra is not referenced by any SQL statement in the batch."
        );

        let (code, text) = error_of(parse_batch_parameters(
            &json!({"Parameters": [{"name": "bad name", "value": "5"}]}),
            &["SELECT 1".to_string()],
        ));
        assert_eq!(code, "ValidationException");
        assert!(text.contains("Each parameter must have a name matching"), "{text}");

        let (code, text) = error_of(parse_batch_parameters(
            &json!({"Parameters": []}),
            &["SELECT 1".to_string()],
        ));
        assert_eq!(code, "ValidationException");
        assert!(text.contains("Parameters must be a non-empty array"), "{text}");

        let ok = parse_batch_parameters(
            &json!({"Parameters": [{"name": "bound", "value": "5"}]}),
            &["SELECT :bound".to_string(), "SELECT :bound".to_string()],
        )
        .expect("parameters accepted");
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].name, "bound");
    }

    #[test]
    fn list_sessions_pagination_walks_every_session() {
        let (state, clusters, serverless, secrets) = rig();
        seed_workgroup(&serverless, "wg-page", "dev");
        for _ in 0..3 {
            execute_statement(
                &state, &clusters, &serverless, &secrets,
                &json!({"Database": "dev", "WorkgroupName": "wg-page", "Sql": "SELECT 1", "SessionKeepAliveSeconds": 60}),
                "us-east-1", false,
            )
            .expect("accepted");
        }
        let mut token: Option<String> = None;
        let mut seen = 0;
        loop {
            let mut body = json!({"MaxResults": 2});
            if let Some(token) = &token {
                body["NextToken"] = json!(token);
            }
            let page = list_sessions(&state, &body, "us-east-1").expect("listed");
            seen += page["Sessions"].as_array().unwrap().len();
            match page["NextToken"].as_str() {
                Some(next) => token = Some(next.to_string()),
                None => break,
            }
        }
        assert_eq!(seen, 3);

        let (code, text) = error_of(list_sessions(&state, &json!({"MaxResults": 101}), "us-east-1"));
        assert_eq!(code, "ValidationException");
        assert_eq!(text, "MaxResults must be between 0 and 100.");

        let (code, text) = error_of(list_sessions(&state, &json!({"NextToken": "not-a-token"}), "us-east-1"));
        assert_eq!(code, "ValidationException");
        assert!(text.contains("NextToken is not valid"), "{text}");

        let (_, text) = error_of(list_sessions(
            &state,
            &json!({"SessionId": "11111111-2222-3333-4444-555555555555"}),
            "us-east-1",
        ));
        assert_eq!(text, "Session was not found.");
    }
}
