use crate::persistence::PersistedDashMap;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde_json::{json, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const NOT_FOUND: (&str, u16) = ("EntityNotFoundException", 400);
const EXISTS: (&str, u16) = ("AlreadyExistsException", 400);

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct GlueDatabase {
    pub name: String,
    pub catalog_id: String,
    pub create_time: String,
    /// The `DatabaseInput` as sent: description, location, parameters.
    #[serde(default)]
    pub input: Value,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct GlueTable {
    pub name: String,
    pub database_name: String,
    pub storage_descriptor: Value,
    pub create_time: String,
    /// The `TableInput` as sent. Iceberg keeps its metadata pointer in `Parameters`.
    #[serde(default)]
    pub input: Value,
    #[serde(default)]
    pub update_time: String,
    /// Goes up by one on every update; Iceberg commits check it.
    #[serde(default)]
    pub version: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct GlueCrawler {
    pub name: String,
    pub role: String,
    pub database_name: String,
    pub targets: Value,
    pub state: String,
    pub arn: String,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct GlueState {
    pub databases: PersistedDashMap<GlueDatabase>,
    pub tables: PersistedDashMap<GlueTable>,
    pub crawlers: PersistedDashMap<GlueCrawler>,
    /// Resource ARN to its tags.
    pub tags: PersistedDashMap<Value>,
    /// Held while a table is checked and written, so two commits cannot both win.
    commits: std::sync::Mutex<()>,
}

impl GlueState {
    pub fn new(db: &Option<std::sync::Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            databases: PersistedDashMap::new("glue_databases", db),
            tables: PersistedDashMap::new("glue_tables", db),
            crawlers: PersistedDashMap::new("glue_crawlers", db),
            tags: PersistedDashMap::new("glue_tags", db),
            commits: std::sync::Mutex::default(),
        }
    }
}

// ---------------------------------------------------------------------------
// Request handler
// ---------------------------------------------------------------------------

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn handle_request(
    state: &GlueState,
    target: &str,
    payload: &serde_json::Value,
) -> Response {
    let _turn = TURN.lock().await;
    let action = target.strip_prefix("AWSGlue.").unwrap_or(target);

    let result = match action {
        "CreateDatabase" => create_database(state, payload).await,
        "DeleteDatabase" => delete_database(state, payload).await,
        "GetDatabase" => get_database(state, payload).await,
        "GetDatabases" => get_databases(state).await,
        "CreateTable" => create_table(state, payload).await,
        "DeleteTable" => delete_table(state, payload).await,
        "GetTable" => get_table(state, payload).await,
        "GetTables" => get_tables(state, payload).await,
        "UpdateTable" => update_table(state, payload),
        "UpdateDatabase" => update_database(state, payload),
        "GetTags" => get_tags(state, payload),
        "TagResource" => tag_resource(state, payload),
        "UntagResource" => untag_resource(state, payload),
        "CreateCrawler" => create_crawler(state, payload).await,
        "StartCrawler" => start_crawler(state, payload).await,
        "GetCrawler" => get_crawler(state, payload).await,
        "GetCrawlers" => get_crawlers(state).await,
        _ => Err(LawsError::InvalidRequest(format!(
            "Unknown action: {}",
            action
        ))),
    };

    match result {
        Ok(resp) => resp,
        Err(e) => e.named(NOT_FOUND, EXISTS).into_response(),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn json_response(body: Value) -> Response {
    (
        StatusCode::OK,
        [("Content-Type", "application/x-amz-json-1.1")],
        serde_json::to_string(&body).unwrap_or_default(),
    )
        .into_response()
}

/// Glue sends times as seconds since 1970.
fn epoch(time: &str) -> f64 {
    chrono::DateTime::parse_from_rfc3339(time)
        .map(|t| t.timestamp_millis() as f64 / 1000.0)
        .unwrap_or_default()
}

/// The stored input without nulls, plus the fields Glue adds.
fn described(input: &Value, added: Value) -> Value {
    let mut body = input.as_object().cloned().unwrap_or_default();
    if let Value::Object(added) = added {
        body.extend(added);
    }
    body.retain(|_, value| !value.is_null());
    Value::Object(body)
}

fn database_json(db: &GlueDatabase) -> Value {
    described(
        &db.input,
        json!({
            "Name": db.name,
            "CatalogId": db.catalog_id,
            "CreateTime": epoch(&db.create_time),
        }),
    )
}

fn table_json(t: &GlueTable) -> Value {
    let updated = if t.update_time.is_empty() {
        &t.create_time
    } else {
        &t.update_time
    };
    described(
        &t.input,
        json!({
            "Name": t.name,
            "DatabaseName": t.database_name,
            "CatalogId": account_id(),
            "StorageDescriptor": t.storage_descriptor,
            "CreateTime": epoch(&t.create_time),
            "UpdateTime": epoch(updated),
            "VersionId": t.version.to_string(),
            "IsRegisteredWithLakeFormation": false,
        }),
    )
}

fn required<'a>(payload: &'a Value, name: &str) -> Result<&'a str, LawsError> {
    payload[name]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest(format!("{name} is required")))
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// Replaces a table's definition. With `VersionId`, only if nobody changed it since.
fn update_table(state: &GlueState, payload: &Value) -> Result<Response, LawsError> {
    let database = required(payload, "DatabaseName")?;
    let input = &payload["TableInput"];
    let name = required(input, "Name")?;
    let key = format!("{database}:{name}");

    let _commit = state.commits.lock().unwrap_or_else(|e| e.into_inner());
    let mut table = state
        .tables
        .get(&key)
        .map(|t| t.value().clone())
        .ok_or_else(|| LawsError::NotFound(format!("Table not found: {name}")))?;
    if let Some(expected) = payload["VersionId"].as_str() {
        if expected != table.version.to_string() {
            return Err(LawsError::Service {
                code: "ConcurrentModificationException",
                status: 400,
                message: format!("Update table failed due to concurrent modifications: {name}"),
            });
        }
    }
    table.storage_descriptor = input["StorageDescriptor"].clone();
    table.input = input.clone();
    table.update_time = chrono::Utc::now().to_rfc3339();
    table.version += 1;
    state.tables.insert(key, table);
    Ok(json_response(json!({})))
}

fn update_database(state: &GlueState, payload: &Value) -> Result<Response, LawsError> {
    let name = required(payload, "Name")?;
    let mut db = state
        .databases
        .get(name)
        .map(|d| d.value().clone())
        .ok_or_else(|| LawsError::NotFound(format!("Database not found: {name}")))?;
    db.input = payload["DatabaseInput"].clone();
    state.databases.insert(name.to_string(), db);
    Ok(json_response(json!({})))
}

fn tags_of(state: &GlueState, arn: &str) -> serde_json::Map<String, Value> {
    state
        .tags
        .get(arn)
        .and_then(|t| t.value().as_object().cloned())
        .unwrap_or_default()
}

fn get_tags(state: &GlueState, payload: &Value) -> Result<Response, LawsError> {
    let arn = required(payload, "ResourceArn")?;
    Ok(json_response(json!({ "Tags": tags_of(state, arn) })))
}

fn tag_resource(state: &GlueState, payload: &Value) -> Result<Response, LawsError> {
    let arn = required(payload, "ResourceArn")?;
    let mut tags = tags_of(state, arn);
    tags.extend(
        payload["TagsToAdd"]
            .as_object()
            .cloned()
            .unwrap_or_default(),
    );
    state.tags.insert(arn.to_string(), Value::Object(tags));
    Ok(json_response(json!({})))
}

fn untag_resource(state: &GlueState, payload: &Value) -> Result<Response, LawsError> {
    let arn = required(payload, "ResourceArn")?;
    let mut tags = tags_of(state, arn);
    for key in payload["TagsToRemove"].as_array().into_iter().flatten() {
        tags.remove(key.as_str().unwrap_or_default());
    }
    state.tags.insert(arn.to_string(), Value::Object(tags));
    Ok(json_response(json!({})))
}

async fn create_database(
    state: &GlueState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let db_input = &payload["DatabaseInput"];
    let name = db_input["Name"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("DatabaseInput.Name is required".to_string()))?
        .to_string();

    if state.databases.contains_key(&name) {
        return Err(LawsError::AlreadyExists(format!(
            "Database already exists: {}",
            name
        )));
    }

    let now = chrono::Utc::now().to_rfc3339();

    let db = GlueDatabase {
        name: name.clone(),
        catalog_id: account_id().to_string(),
        create_time: now,
        input: db_input.clone(),
    };
    if payload["Tags"].is_object() {
        let arn = format!("arn:aws:glue:{}:{}:database/{name}", region(), account_id());
        state.tags.insert(arn, payload["Tags"].clone());
    }

    state.databases.insert(name, db);

    Ok(json_response(json!({})))
}

async fn delete_database(
    state: &GlueState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let name = payload["Name"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("Name is required".to_string()))?;

    state
        .databases
        .remove(name)
        .ok_or_else(|| LawsError::NotFound(format!("Database not found: {}", name)))?;

    // Remove associated tables
    state.tables.retain(|_, t| t.database_name != name);

    Ok(json_response(json!({})))
}

async fn get_database(
    state: &GlueState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let name = payload["Name"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("Name is required".to_string()))?;

    let db = state
        .databases
        .get(name)
        .ok_or_else(|| LawsError::NotFound(format!("Database not found: {}", name)))?;

    Ok(json_response(
        json!({ "Database": database_json(db.value()) }),
    ))
}

async fn get_databases(state: &GlueState) -> Result<Response, LawsError> {
    let databases: Vec<Value> = state
        .databases
        .iter()
        .map(|entry| database_json(entry.value()))
        .collect();

    Ok(json_response(json!({
        "DatabaseList": databases,
    })))
}

async fn create_table(
    state: &GlueState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let database_name = payload["DatabaseName"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("DatabaseName is required".to_string()))?
        .to_string();

    if !state.databases.contains_key(&database_name) {
        return Err(LawsError::NotFound(format!(
            "Database not found: {}",
            database_name
        )));
    }

    let table_input = &payload["TableInput"];
    let name = table_input["Name"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("TableInput.Name is required".to_string()))?
        .to_string();

    let key = format!("{}:{}", database_name, name);
    let _commit = state.commits.lock().unwrap_or_else(|e| e.into_inner());
    if state.tables.contains_key(&key) {
        return Err(LawsError::AlreadyExists(format!(
            "Table already exists: {}",
            name
        )));
    }

    let storage_descriptor = table_input["StorageDescriptor"].clone();
    let now = chrono::Utc::now().to_rfc3339();

    let table = GlueTable {
        name: name.clone(),
        database_name: database_name.clone(),
        storage_descriptor,
        update_time: now.clone(),
        create_time: now,
        input: table_input.clone(),
        version: 0,
    };

    state.tables.insert(key, table);

    Ok(json_response(json!({})))
}

async fn delete_table(
    state: &GlueState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let database_name = payload["DatabaseName"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("DatabaseName is required".to_string()))?;
    let name = payload["Name"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("Name is required".to_string()))?;

    let key = format!("{}:{}", database_name, name);
    state
        .tables
        .remove(&key)
        .ok_or_else(|| LawsError::NotFound(format!("Table not found: {}", name)))?;

    Ok(json_response(json!({})))
}

async fn get_table(state: &GlueState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let database_name = payload["DatabaseName"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("DatabaseName is required".to_string()))?;
    let name = payload["Name"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("Name is required".to_string()))?;

    let key = format!("{}:{}", database_name, name);
    let table = state
        .tables
        .get(&key)
        .ok_or_else(|| LawsError::NotFound(format!("Table not found: {}", name)))?;

    Ok(json_response(json!({ "Table": table_json(table.value()) })))
}

async fn get_tables(state: &GlueState, payload: &serde_json::Value) -> Result<Response, LawsError> {
    let database_name = payload["DatabaseName"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("DatabaseName is required".to_string()))?;

    let tables: Vec<Value> = state
        .tables
        .iter()
        .filter(|entry| entry.value().database_name == database_name)
        .map(|entry| table_json(entry.value()))
        .collect();

    Ok(json_response(json!({
        "TableList": tables,
    })))
}

async fn create_crawler(
    state: &GlueState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let name = payload["Name"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("Name is required".to_string()))?
        .to_string();

    if state.crawlers.contains_key(&name) {
        return Err(LawsError::AlreadyExists(format!(
            "Crawler already exists: {}",
            name
        )));
    }

    let role = payload["Role"].as_str().unwrap_or("").to_string();
    let database_name = payload["DatabaseName"].as_str().unwrap_or("").to_string();
    let targets = payload["Targets"].clone();
    let arn = format!(
        "arn:aws:glue:{}:{}:crawler/{}",
        region(),
        account_id(),
        name
    );

    let crawler = GlueCrawler {
        name: name.clone(),
        role,
        database_name,
        targets,
        state: "READY".to_string(),
        arn,
    };

    state.crawlers.insert(name, crawler);

    Ok(json_response(json!({})))
}

async fn start_crawler(
    state: &GlueState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let name = payload["Name"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("Name is required".to_string()))?;

    let mut crawler = state
        .crawlers
        .get_mut(name)
        .ok_or_else(|| LawsError::NotFound(format!("Crawler not found: {}", name)))?;

    crawler.state = "RUNNING".to_string();

    Ok(json_response(json!({})))
}

async fn get_crawler(
    state: &GlueState,
    payload: &serde_json::Value,
) -> Result<Response, LawsError> {
    let name = payload["Name"]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest("Name is required".to_string()))?;

    let crawler = state
        .crawlers
        .get(name)
        .ok_or_else(|| LawsError::NotFound(format!("Crawler not found: {}", name)))?;

    Ok(json_response(json!({
        "Crawler": {
            "Name": crawler.name,
            "Role": crawler.role,
            "DatabaseName": crawler.database_name,
            "Targets": crawler.targets,
            "State": crawler.state,
            "CrawlerArn": crawler.arn,
        }
    })))
}

async fn get_crawlers(state: &GlueState) -> Result<Response, LawsError> {
    let crawlers: Vec<Value> = state
        .crawlers
        .iter()
        .map(|entry| {
            let c = entry.value();
            json!({
                "Name": c.name,
                "Role": c.role,
                "DatabaseName": c.database_name,
                "Targets": c.targets,
                "State": c.state,
                "CrawlerArn": c.arn,
            })
        })
        .collect();

    Ok(json_response(json!({
        "Crawlers": crawlers,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_commit_against_an_old_version_is_refused() {
        let state = GlueState::default();
        create_database(&state, &json!({ "DatabaseInput": { "Name": "bronze" } }))
            .await
            .unwrap();
        let commit = |location: &str| {
            json!({
                "DatabaseName": "bronze",
                "VersionId": "0",
                "TableInput": { "Name": "flights", "Parameters": { "metadata_location": location } },
            })
        };
        create_table(&state, &commit("v0")).await.unwrap();
        update_table(&state, &commit("v1")).unwrap();
        let error = update_table(&state, &commit("v2")).unwrap_err();
        assert_eq!(error.error_code(), "ConcurrentModificationException");

        let table = table_json(state.tables.get("bronze:flights").unwrap().value());
        assert_eq!(table["Parameters"]["metadata_location"], "v1");
        assert_eq!(table["VersionId"], "1");
        assert!(table["CreateTime"].is_number());
        assert!(table.get("StorageDescriptor").is_none());
    }
}
