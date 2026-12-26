//! AWS Backup settings: vaults, plans, selections and global settings.
//!
//! No backup job runs, so vaults stay empty. A vault lock is stored, and a
//! compliance lock cannot be changed after its grace period.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::routing::{get, post, put};
use serde_json::{json, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::PersistedDashMap;
use crate::protocol::rest_json;
use crate::protocol::tags::{self, Tags};

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct BackupVault {
    pub name: String,
    pub arn: String,
    /// Seconds since 1970, as in all AWS Backup dates.
    pub creation_date: f64,
    pub kms_key_arn: Option<String>,
    pub policy: Option<String>,
    pub lock: Option<VaultLock>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct VaultLock {
    pub min_days: Option<i64>,
    pub max_days: Option<i64>,
    /// From this time on the lock is permanent. `None` is governance mode.
    pub lock_date: Option<f64>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct BackupPlan {
    pub plan_id: String,
    pub arn: String,
    pub version: String,
    pub creation_date: f64,
    /// The plan as it was sent, with an ID in each rule.
    pub plan: Value,
    pub selections: Vec<Value>,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct BackupState {
    pub vaults: PersistedDashMap<BackupVault>,
    pub plans: PersistedDashMap<BackupPlan>,
    /// Tags by ARN.
    pub tags: PersistedDashMap<Tags>,
    pub global: PersistedDashMap<Value>,
}

impl BackupState {
    pub fn new(db: &Option<Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            vaults: PersistedDashMap::new("backup_vaults_v2", db),
            plans: PersistedDashMap::new("backup_plans_v2", db),
            tags: PersistedDashMap::new("backup_tags", db),
            global: PersistedDashMap::new("backup_global", db),
        }
    }
}

type App = State<Arc<BackupState>>;
type Reply = Result<Value, LawsError>;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// SDKs send some paths with a slash at the end, and axum tells them apart.
pub fn router(state: Arc<BackupState>) -> axum::Router {
    let mut router = axum::Router::new()
        .route(
            "/backup-vaults/{name}/access-policy",
            put(put_policy).get(get_policy).delete(delete_policy),
        )
        .route(
            "/backup-vaults/{name}/vault-lock",
            put(put_lock).delete(delete_lock),
        )
        .route(
            "/backup/plans/{id}/selections/{selection}",
            get(get_selection).delete(delete_selection),
        )
        .route("/global-settings", put(put_global).get(get_global));
    for end in ["", "/"] {
        router = router
            .route(
                &format!("/backup-vaults/{{name}}{end}"),
                put(create_vault).get(describe_vault).delete(delete_vault),
            )
            .route(&format!("/backup-vaults{end}"), get(list_vaults))
            .route(
                &format!("/backup/plans{end}"),
                put(create_plan).get(list_plans),
            )
            .route(
                &format!("/backup/plans/{{id}}{end}"),
                get(get_plan).post(update_plan).delete(delete_plan),
            )
            .route(
                &format!("/backup/plans/{{id}}/selections{end}"),
                put(create_selection).get(list_selections),
            );
    }
    // Catch-all: ARNs carry a slash (`...:backup-vault:name`, `...:sink/uuid`).
    router
        .route("/tags/{*arn}", get(list_tags).post(add_tags))
        .route("/untag/{*arn}", post(remove_tags))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn reply(result: Reply) -> Response {
    match result {
        Ok(Value::Null) => rest_json::no_content(),
        Ok(body) => rest_json::ok(body),
        Err(e) => rest_json::error_response(&e.named(
            ("ResourceNotFoundException", 400),
            ("AlreadyExistsException", 400),
        )),
    }
}

fn parse(body: &[u8]) -> Reply {
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body)
        .map_err(|e| LawsError::InvalidRequest(format!("Malformed JSON: {e}")))
}

fn now() -> f64 {
    chrono::Utc::now().timestamp_millis() as f64 / 1000.0
}

fn arn(kind: &str, name: &str) -> String {
    format!("arn:aws:backup:{}:{}:{kind}:{name}", region(), account_id())
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

impl BackupState {
    fn vault(&self, name: &str) -> Result<BackupVault, LawsError> {
        self.vaults
            .get(name)
            .map(|v| v.value().clone())
            .ok_or_else(|| LawsError::NotFound(format!("Backup vault {name} does not exist")))
    }

    fn plan(&self, id: &str) -> Result<BackupPlan, LawsError> {
        self.plans
            .get(id)
            .map(|p| p.value().clone())
            .ok_or_else(|| LawsError::NotFound(format!("Backup plan {id} does not exist")))
    }
}

fn vault_to_json(v: &BackupVault) -> Value {
    let mut out = json!({
        "BackupVaultName": v.name,
        "BackupVaultArn": v.arn,
        "CreationDate": v.creation_date,
        "NumberOfRecoveryPoints": 0,
        "Locked": v.lock.is_some(),
    });
    if let Some(key) = &v.kms_key_arn {
        out["EncryptionKeyArn"] = json!(key);
    }
    if let Some(lock) = &v.lock {
        for (name, value) in [
            ("MinRetentionDays", json!(lock.min_days)),
            ("MaxRetentionDays", json!(lock.max_days)),
            ("LockDate", json!(lock.lock_date)),
        ] {
            if !value.is_null() {
                out[name] = value;
            }
        }
    }
    out
}

fn plan_summary(p: &BackupPlan) -> Value {
    json!({
        "BackupPlanId": p.plan_id,
        "BackupPlanArn": p.arn,
        "BackupPlanName": p.plan["BackupPlanName"],
        "CreationDate": p.creation_date,
        "VersionId": p.version,
    })
}

/// Checks a plan and gives every rule an ID.
fn read_plan(state: &BackupState, body: &Value) -> Reply {
    let mut plan = body["BackupPlan"].clone();
    if !plan["BackupPlanName"].is_string() {
        return Err(LawsError::InvalidRequest("Missing BackupPlanName".into()));
    }
    for rule in plan["Rules"].as_array_mut().into_iter().flatten() {
        state.vault(rule["TargetBackupVaultName"].as_str().unwrap_or_default())?;
        rule["RuleId"] = json!(new_id());
    }
    Ok(plan)
}

// ---------------------------------------------------------------------------
// Vaults
// ---------------------------------------------------------------------------

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

async fn create_vault(State(state): App, Path(name): Path<String>, body: Bytes) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(parse(&body).and_then(|body| {
        if state.vaults.contains_key(&name) {
            return Err(LawsError::AlreadyExists(format!(
                "Backup vault with the same name already exists: {name}"
            )));
        }
        let vault = BackupVault {
            arn: arn("backup-vault", &name),
            name: name.clone(),
            creation_date: now(),
            kms_key_arn: body["EncryptionKeyArn"].as_str().map(String::from),
            policy: None,
            lock: None,
        };
        let out = vault_to_json(&vault);
        let new = tags::from_map(&body["BackupVaultTags"]);
        tags::add(&state.tags, &vault.arn, new);
        state.vaults.insert(name, vault);
        Ok(out)
    }))
}

async fn describe_vault(State(state): App, Path(name): Path<String>) -> Response {
    reply(state.vault(&name).map(|v| vault_to_json(&v)))
}

async fn list_vaults(State(state): App) -> Response {
    let vaults: Vec<Value> = state.vaults.iter().map(|v| vault_to_json(&v)).collect();
    reply(Ok(json!({ "BackupVaultList": vaults })))
}

async fn delete_vault(State(state): App, Path(name): Path<String>) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(state.vault(&name).map(|vault| {
        state.vaults.remove(&name);
        state.tags.remove(&vault.arn);
        Value::Null
    }))
}

async fn put_policy(State(state): App, Path(name): Path<String>, body: Bytes) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(parse(&body).and_then(|body| {
        let mut vault = state.vault(&name)?;
        vault.policy = body["Policy"].as_str().map(String::from);
        state.vaults.insert(name, vault);
        Ok(Value::Null)
    }))
}

async fn get_policy(State(state): App, Path(name): Path<String>) -> Response {
    reply(state.vault(&name).and_then(|vault| {
        let policy = vault
            .policy
            .ok_or_else(|| LawsError::NotFound(format!("Backup vault {name} has no policy")))?;
        Ok(json!({
            "BackupVaultName": vault.name,
            "BackupVaultArn": vault.arn,
            "Policy": policy,
        }))
    }))
}

async fn delete_policy(State(state): App, Path(name): Path<String>) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(state.vault(&name).map(|mut vault| {
        vault.policy = None;
        state.vaults.insert(name, vault);
        Value::Null
    }))
}

/// A compliance lock is permanent once its date has passed.
fn check_lock(vault: &BackupVault) -> Result<(), LawsError> {
    let date = vault.lock.as_ref().and_then(|lock| lock.lock_date);
    if date.is_some_and(|date| date <= now()) {
        return Err(LawsError::InvalidRequest(format!(
            "Backup vault {} is locked and cannot be changed",
            vault.name
        )));
    }
    Ok(())
}

async fn put_lock(State(state): App, Path(name): Path<String>, body: Bytes) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(parse(&body).and_then(|body| {
        let mut vault = state.vault(&name)?;
        check_lock(&vault)?;
        let grace = body["ChangeableForDays"].as_i64();
        if grace.is_some_and(|days| days < 3) {
            return Err(LawsError::InvalidRequest(
                "ChangeableForDays must be at least 3".into(),
            ));
        }
        vault.lock = Some(VaultLock {
            min_days: body["MinRetentionDays"].as_i64(),
            max_days: body["MaxRetentionDays"].as_i64(),
            lock_date: grace.map(|days| now() + days as f64 * 86_400.0),
        });
        state.vaults.insert(name, vault);
        Ok(Value::Null)
    }))
}

async fn delete_lock(State(state): App, Path(name): Path<String>) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(state.vault(&name).and_then(|mut vault| {
        check_lock(&vault)?;
        vault.lock = None;
        state.vaults.insert(name, vault);
        Ok(Value::Null)
    }))
}

// ---------------------------------------------------------------------------
// Plans and selections
// ---------------------------------------------------------------------------

async fn create_plan(State(state): App, body: Bytes) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(parse(&body).and_then(|body| {
        let id = new_id();
        let plan = BackupPlan {
            arn: arn("backup-plan", &id),
            plan_id: id.clone(),
            version: new_id(),
            creation_date: now(),
            plan: read_plan(&state, &body)?,
            selections: Vec::new(),
        };
        let out = plan_summary(&plan);
        let new = tags::from_map(&body["BackupPlanTags"]);
        tags::add(&state.tags, &plan.arn, new);
        state.plans.insert(id, plan);
        Ok(out)
    }))
}

async fn get_plan(State(state): App, Path(id): Path<String>) -> Response {
    reply(state.plan(&id).map(|plan| {
        let mut out = plan_summary(&plan);
        out["BackupPlan"] = plan.plan;
        out
    }))
}

async fn update_plan(State(state): App, Path(id): Path<String>, body: Bytes) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(parse(&body).and_then(|body| {
        let mut plan = state.plan(&id)?;
        plan.plan = read_plan(&state, &body)?;
        plan.version = new_id();
        let out = plan_summary(&plan);
        state.plans.insert(id, plan);
        Ok(out)
    }))
}

async fn list_plans(State(state): App) -> Response {
    let plans: Vec<Value> = state.plans.iter().map(|p| plan_summary(&p)).collect();
    reply(Ok(json!({ "BackupPlansList": plans })))
}

async fn delete_plan(State(state): App, Path(id): Path<String>) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(state.plan(&id).and_then(|plan| {
        if !plan.selections.is_empty() {
            return Err(LawsError::InvalidRequest(
                "Related backup plan selections must be deleted prior to backup plan deletion"
                    .into(),
            ));
        }
        state.plans.remove(&id);
        state.tags.remove(&plan.arn);
        Ok(plan_summary(&plan))
    }))
}

async fn create_selection(State(state): App, Path(id): Path<String>, body: Bytes) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(parse(&body).and_then(|body| {
        let mut plan = state.plan(&id)?;
        let selection = json!({
            "SelectionId": new_id(),
            "BackupPlanId": id,
            "CreationDate": now(),
            "BackupSelection": body["BackupSelection"],
        });
        plan.selections.push(selection.clone());
        state.plans.insert(id, plan);
        Ok(selection)
    }))
}

async fn list_selections(State(state): App, Path(id): Path<String>) -> Response {
    reply(state.plan(&id).map(|plan| {
        let list: Vec<Value> = plan
            .selections
            .iter()
            .map(|s| {
                json!({
                    "SelectionId": s["SelectionId"],
                    "BackupPlanId": id,
                    "CreationDate": s["CreationDate"],
                    "SelectionName": s["BackupSelection"]["SelectionName"],
                    "IamRoleArn": s["BackupSelection"]["IamRoleArn"],
                })
            })
            .collect();
        json!({ "BackupSelectionsList": list })
    }))
}

fn missing_selection(id: &str) -> LawsError {
    LawsError::NotFound(format!("Backup selection {id} does not exist"))
}

async fn get_selection(
    State(state): App,
    Path((id, selection)): Path<(String, String)>,
) -> Response {
    reply(state.plan(&id).and_then(|plan| {
        plan.selections
            .into_iter()
            .find(|s| s["SelectionId"] == selection.as_str())
            .ok_or_else(|| missing_selection(&selection))
    }))
}

async fn delete_selection(
    State(state): App,
    Path((id, selection)): Path<(String, String)>,
) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(state.plan(&id).and_then(|mut plan| {
        let before = plan.selections.len();
        plan.selections
            .retain(|s| s["SelectionId"] != selection.as_str());
        if plan.selections.len() == before {
            return Err(missing_selection(&selection));
        }
        state.plans.insert(id, plan);
        Ok(Value::Null)
    }))
}

// ---------------------------------------------------------------------------
// Tags and global settings
// ---------------------------------------------------------------------------

async fn list_tags(State(state): App, Path(arn): Path<String>) -> Response {
    if let Some(response) = crate::services::s3vectors::list_tags_for(&arn)
        .or_else(|| crate::services::appintegrations::list_tags_for(&arn))
    {
        return response;
    }
    if let Some(result) = crate::services::signer::list_tags_for(&arn) {
        return reply(result);
    }
    if let Some(result) = crate::services::resourceexplorer2::list_tags_for(&arn) {
        return reply(result);
    }
    if let Some(result) =
        crate::services::oam::list_tags_for(&arn).map(|r| r.map(|tags| json!({ "Tags": tags })))
    {
        return reply(result);
    }
    reply(Ok(json!({ "Tags": tags::get(&state.tags, &arn) })))
}

async fn add_tags(State(state): App, Path(arn): Path<String>, body: Bytes) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    if let Some(response) = crate::services::s3vectors::tag_for_arn(&arn, &body)
        .or_else(|| crate::services::appintegrations::tag_for_arn(&arn, &body))
    {
        return response;
    }
    let body = match parse(&body) {
        Ok(body) => body,
        Err(err) => return reply(Err(err)),
    };
    if let Some(result) = crate::services::signer::tag_for_arn(&arn, &body) {
        return reply(result);
    }
    if let Some(result) = crate::services::resourceexplorer2::tag_for_arn(&arn, &body) {
        return reply(result);
    }
    reply(Ok({
        tags::add(&state.tags, &arn, tags::from_map(&body["Tags"]));
        Value::Null
    }))
}

async fn remove_tags(State(state): App, Path(arn): Path<String>, body: Bytes) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(parse(&body).map(|body| {
        tags::remove(&state.tags, &arn, &tags::names(&body["TagKeyList"]));
        Value::Null
    }))
}

async fn put_global(State(state): App, body: Bytes) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    reply(parse(&body).map(|body| {
        state.global.insert(
            "default".to_string(),
            json!({ "GlobalSettings": body["GlobalSettings"], "LastUpdateTime": now() }),
        );
        Value::Null
    }))
}

async fn get_global(State(state): App) -> Response {
    let saved = state.global.get("default").map(|g| g.value().clone());
    reply(Ok(saved.unwrap_or_else(
        || json!({ "GlobalSettings": { "isCrossAccountBackupEnabled": "false" } }),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_passed_compliance_date_makes_a_lock_permanent() {
        let vault = |lock_date| BackupVault {
            name: "v".to_string(),
            arn: String::new(),
            creation_date: 0.0,
            kms_key_arn: None,
            policy: None,
            lock: Some(VaultLock {
                min_days: Some(35),
                max_days: Some(35),
                lock_date,
            }),
        };
        assert!(check_lock(&vault(None)).is_ok());
        assert!(check_lock(&vault(Some(now() + 60.0))).is_ok());
        assert!(check_lock(&vault(Some(now() - 60.0))).is_err());
    }

    #[test]
    fn a_plan_needs_an_existing_vault() {
        let state = BackupState::default();
        let plan = json!({"BackupPlan": {"BackupPlanName": "p",
                          "Rules": [{"RuleName": "r", "TargetBackupVaultName": "missing"}]}});
        assert!(read_plan(&state, &plan).is_err());
    }
}
