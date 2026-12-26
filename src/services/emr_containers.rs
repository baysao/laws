//! EMR on EKS (`emr-containers`): virtual clusters, job runs, managed endpoints,
//! job templates and security configurations, as control-plane records.
//!
//! Requests signed for `emr-containers` are moved onto `/_emrcontainers` by
//! `signed_route`, because `/virtualclusters`, `/jobtemplates` and
//! `/securityconfigurations` are valid S3 bucket names and tags use `/tags/{arn}`.
//!
//! In the immediate runner mode a job run follows the job run states without
//! running anything: it completes as soon as it is submitted, or fails as AWS
//! documents when laws' EKS has no cluster of the virtual cluster's name. Every
//! resource is stored as the JSON AWS answers for it, under its ARN; members
//! whose name starts with `_` are laws' own and never leave the service.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::Uri;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use base64::Engine;
use chrono::{DateTime, Utc};
use rand::Rng;
use serde_json::{json, Map, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::rest_json;
use crate::protocol::signed_route::credential_scope;
use crate::services::eks::EksState;

const PREFIX: &str = "/_emrcontainers";
const SERVICE: &str = "emr-containers";

const VIRTUAL_CLUSTERS: &str = "/virtualclusters/";
const JOB_RUNS: &str = "/jobruns/";
const ENDPOINTS: &str = "/endpoints/";
const JOB_TEMPLATES: &str = "/jobtemplates/";
const SECURITY_CONFIGURATIONS: &str = "/securityconfigurations/";

const VIRTUAL_CLUSTER_ID_LENGTH: usize = 25;
const JOB_RUN_ID_LENGTH: usize = 19;
const ENDPOINT_ID_LENGTH: usize = 13;

const MAX_TAGS: usize = 50;
const DEFAULT_PAGE_SIZE: i64 = 50;
const MAX_SESSION_SECONDS: i64 = 12 * 60 * 60;
const DEFAULT_SESSION_SECONDS: i64 = 15 * 60;

const RUNNING: &str = "RUNNING";
const TERMINATED: &str = "TERMINATED";
const COMPLETED: &str = "COMPLETED";
const CANCELLED: &str = "CANCELLED";
const FAILED: &str = "FAILED";
const CANCEL_PENDING: &str = "CANCEL_PENDING";
const ACTIVE: &str = "ACTIVE";
const TERMINATING: &str = "TERMINATING";
/// A run in one of these states is finished; nothing moves it again.
const FINISHED_JOB_RUN_STATES: [&str; 3] = [COMPLETED, CANCELLED, FAILED];
const FINISHED_ENDPOINT_STATES: [&str; 2] = [TERMINATED, "TERMINATED_WITH_ERRORS"];

const INVALID_MAX_ATTEMPTS: &str =
    "Retry policy configuration's parameter value of maxAttempts is invalid";
const ID_ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

// ── State ──────────────────────────────────────────────────────────────────────

pub struct EmrContainersState {
    /// The EKS clusters a job run checks; the store the EKS router writes.
    pub eks: Arc<EksState>,
    virtual_clusters: PersistedDashMap<Value>,
    job_runs: PersistedDashMap<Value>,
    endpoints: PersistedDashMap<Value>,
    job_templates: PersistedDashMap<Value>,
    security_configurations: PersistedDashMap<Value>,
}

impl EmrContainersState {
    pub fn new(db: &Option<Arc<SqliteStore>>, eks: Arc<EksState>) -> Self {
        Self {
            eks,
            virtual_clusters: PersistedDashMap::new("emrcontainers_virtual_clusters", db),
            job_runs: PersistedDashMap::new("emrcontainers_job_runs", db),
            endpoints: PersistedDashMap::new("emrcontainers_endpoints", db),
            job_templates: PersistedDashMap::new("emrcontainers_job_templates", db),
            security_configurations: PersistedDashMap::new(
                "emrcontainers_security_configurations",
                db,
            ),
        }
    }
}

// ── Router ─────────────────────────────────────────────────────────────────────

pub fn router(state: Arc<EmrContainersState>) -> axum::Router {
    let routes = axum::Router::new()
        .route("/virtualclusters", any(handle))
        .route("/virtualclusters/{virtualClusterId}", any(handle))
        .route("/virtualclusters/{virtualClusterId}/jobruns", any(handle))
        .route("/virtualclusters/{virtualClusterId}/jobruns/{jobRunId}", any(handle))
        .route("/virtualclusters/{virtualClusterId}/endpoints", any(handle))
        .route("/virtualclusters/{virtualClusterId}/endpoints/{endpointId}", any(handle))
        .route(
            "/virtualclusters/{virtualClusterId}/endpoints/{endpointId}/credentials",
            any(handle),
        )
        .route("/jobtemplates", any(handle))
        .route("/jobtemplates/{templateId}", any(handle))
        .route("/securityconfigurations", any(handle))
        .route("/securityconfigurations/{securityConfigurationId}", any(handle))
        // A client may send the ARN percent-encoded or raw; the wildcard takes both.
        .route("/tags/{*arn}", any(handle))
        .with_state(state);
    axum::Router::new().nest(PREFIX, routes)
}

async fn handle(
    State(state): State<Arc<EmrContainersState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let request_region = credential_scope(&headers, uri.query())
        .map(|scope| scope.region)
        .filter(|request_region| !request_region.is_empty())
        .unwrap_or_else(|| region().to_owned());
    let path = percent_decode(uri.path());
    let path = path.strip_prefix(PREFIX).unwrap_or(&path).to_owned();
    let query: Vec<(String, String)> = uri
        .query()
        .map(|query| {
            form_urlencoded::parse(query.as_bytes())
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect()
        })
        .unwrap_or_default();
    let result = parse_body(&body).and_then(|body| {
        dispatch(
            &state,
            &request_region,
            &caller_arn(&headers),
            method.as_str(),
            &path,
            &query,
            &body,
        )
    });
    match result {
        Ok(Reply::Json(body)) => rest_json::ok(body),
        Ok(Reply::Empty) => StatusCode::OK.into_response(),
        Err(error) => rest_json::error_response(&error),
    }
}

enum Reply {
    Json(Value),
    Empty,
}

fn parse_body(body: &[u8]) -> Result<Value, LawsError> {
    if std::str::from_utf8(body).is_ok_and(|text| text.trim().is_empty()) {
        return Ok(Value::Object(Map::new()));
    }
    let parsed: Value = serde_json::from_slice(body)
        .map_err(|_| invalid("The request body is not valid JSON."))?;
    if !parsed.is_object() {
        return Err(invalid("The request body must be a JSON object."));
    }
    Ok(parsed)
}

/// The ARN of the identity the request's access key id stands for.
fn caller_arn(headers: &HeaderMap) -> String {
    let key = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once("Credential="))
        .and_then(|(_, rest)| rest.split([',', ' ']).next())
        .and_then(|credential| credential.split('/').next())
        .filter(|key| !key.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| "laws".to_owned());
    format!("arn:aws:iam::{}:user/{key}", account_id())
}

/// A path as the client wrote it, with its percent-escapes read.
fn percent_decode(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&path[index + 1..index + 3], 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ── Dispatch ───────────────────────────────────────────────────────────────────

type OpResult = Result<Reply, LawsError>;

fn dispatch(
    state: &EmrContainersState,
    request_region: &str,
    caller: &str,
    method: &str,
    path: &str,
    query: &[(String, String)],
    body: &Value,
) -> OpResult {
    let mut ctx = Context {
        state,
        region: request_region.to_owned(),
        caller: caller.to_owned(),
    };
    // An ARN holds slashes of its own, so the tags path is read before any split.
    if let Some(arn) = path.strip_prefix("/tags/") {
        return match method {
            "GET" => ctx.list_tags(arn).map(Reply::Json),
            "POST" => ctx.tag_resource(arn, body).map(|()| Reply::Empty),
            "DELETE" => ctx.untag_resource(arn, query).map(|()| Reply::Empty),
            _ => Err(LawsError::NotFound(format!("{method} {path} is not supported."))),
        };
    }
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    let json = |value: Result<Value, LawsError>| value.map(Reply::Json);
    match (method, segments.as_slice()) {
        ("POST", ["virtualclusters"]) => json(ctx.create_virtual_cluster(body)),
        ("GET", ["virtualclusters"]) => json(ctx.list_virtual_clusters(query)),
        ("GET", ["virtualclusters", id]) => json(ctx.describe_virtual_cluster(id)),
        ("PATCH", ["virtualclusters", id]) => json(ctx.update_virtual_cluster(id, body)),
        ("DELETE", ["virtualclusters", id]) => json(ctx.delete_virtual_cluster(id)),
        ("POST", ["virtualclusters", id, "jobruns"]) => json(ctx.start_job_run(id, body)),
        ("GET", ["virtualclusters", id, "jobruns"]) => json(ctx.list_job_runs(id, query)),
        ("GET", ["virtualclusters", cluster, "jobruns", id]) => json(ctx.describe_job_run(cluster, id)),
        ("DELETE", ["virtualclusters", cluster, "jobruns", id]) => json(ctx.cancel_job_run(cluster, id)),
        ("POST", ["virtualclusters", id, "endpoints"]) => json(ctx.create_managed_endpoint(id, body)),
        ("GET", ["virtualclusters", id, "endpoints"]) => json(ctx.list_managed_endpoints(id, query)),
        ("GET", ["virtualclusters", cluster, "endpoints", id]) => {
            json(ctx.describe_managed_endpoint(cluster, id))
        }
        ("DELETE", ["virtualclusters", cluster, "endpoints", id]) => {
            json(ctx.delete_managed_endpoint(cluster, id))
        }
        ("POST", ["virtualclusters", cluster, "endpoints", id, "credentials"]) => json(
            ctx.get_managed_endpoint_session_credentials(cluster, id, body),
        ),
        ("POST", ["jobtemplates"]) => json(ctx.create_job_template(body)),
        ("GET", ["jobtemplates"]) => json(ctx.list_job_templates(query)),
        ("GET", ["jobtemplates", id]) => json(ctx.describe_job_template(id)),
        ("DELETE", ["jobtemplates", id]) => json(ctx.delete_job_template(id)),
        ("POST", ["securityconfigurations"]) => json(ctx.create_security_configuration(body)),
        ("GET", ["securityconfigurations"]) => json(ctx.list_security_configurations(query)),
        ("GET", ["securityconfigurations", id]) => json(ctx.describe_security_configuration(id)),
        ("DELETE", ["securityconfigurations", id]) => json(ctx.delete_security_configuration(id)),
        _ => Err(LawsError::NotFound(format!("{method} {path} is not supported."))),
    }
}

// ── Virtual clusters ───────────────────────────────────────────────────────────

struct Context<'a> {
    state: &'a EmrContainersState,
    region: String,
    caller: String,
}

impl Context<'_> {
    fn create_virtual_cluster(&mut self, request: &Value) -> Result<Value, LawsError> {
        check("CreateVirtualCluster", request)?;
        let client_token = request["clientToken"].as_str().unwrap_or_default();
        let prefix = self.arn(VIRTUAL_CLUSTERS);
        if let Some(existing) = self.by_client_token(&self.state.virtual_clusters, &prefix, client_token)? {
            return Ok(pick(&existing, &["id", "name", "arn"]));
        }
        if let Some(id) = text(&request["securityConfigurationId"]) {
            let key = self.arn(&format!("{SECURITY_CONFIGURATIONS}{id}"));
            if self.get(&self.state.security_configurations, &key)?.is_none() {
                return Err(not_found(format!("Security configuration {id} doesn't exist.")));
            }
        }
        let id = new_id(VIRTUAL_CLUSTER_ID_LENGTH);
        let arn = self.arn(&format!("{VIRTUAL_CLUSTERS}{id}"));
        let mut cluster = Map::new();
        set(&mut cluster, "id", json!(id));
        set(&mut cluster, "name", request["name"].clone());
        set(&mut cluster, "arn", json!(arn));
        set(&mut cluster, "state", json!(RUNNING));
        set(&mut cluster, "containerProvider", request["containerProvider"].clone());
        set(&mut cluster, "createdAt", json!(timestamp(Utc::now())));
        set(&mut cluster, "tags", json!(tags_of(&request["tags"])));
        copy(request, &mut cluster, &["securityConfigurationId", "sessionEnabled", "schedulerConfiguration"]);
        // Whether EKS gave the cluster's authenticationMode an access entry mode: laws' EKS
        // cluster record has none, so a virtual cluster is never access entry integrated.
        cluster.insert("_eksAccessEntryIntegrated".into(), json!(false));
        self.put(&self.state.virtual_clusters, &arn, Value::Object(cluster.clone()))?;
        Ok(pick(&Value::Object(cluster), &["id", "name", "arn"]))
    }

    fn describe_virtual_cluster(&mut self, id: &str) -> Result<Value, LawsError> {
        check("DescribeVirtualCluster", &json!({ "id": id }))?;
        let key = self.arn(&format!("{VIRTUAL_CLUSTERS}{id}"));
        let cluster = self
            .get(&self.state.virtual_clusters, &key)?
            .ok_or_else(|| not_found(virtual_cluster_missing(id)))?;
        Ok(json!({ "virtualCluster": self.with_scheduler_status(cluster) }))
    }

    fn list_virtual_clusters(&mut self, query: &[(String, String)]) -> Result<Value, LawsError> {
        let list = ListQuery::parse(query)?;
        let container_provider_id = first(query, "containerProviderId");
        let container_provider_type = first(query, "containerProviderType");
        let eks_access_entry_integrated = match first(query, "eksAccessEntryIntegrated") {
            Some(value) if !value.trim().is_empty() => match value.to_ascii_lowercase().as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => {
                    return Err(invalid("eksAccessEntryIntegrated must be true or false."));
                }
            },
            _ => None,
        };
        let mut shape = list.shape();
        if let Some(value) = &container_provider_id {
            shape["containerProviderId"] = json!(value);
        }
        if let Some(value) = &container_provider_type {
            shape["containerProviderType"] = json!(value);
        }
        if let Some(value) = eks_access_entry_integrated {
            shape["eksAccessEntryIntegrated"] = json!(value);
        }
        check("ListVirtualClusters", &shape)?;
        let prefix = self.arn(VIRTUAL_CLUSTERS);
        let matching: Vec<Value> = self
            .scan(&self.state.virtual_clusters, &prefix)?
            .into_iter()
            .filter(|cluster| list.matches(cluster))
            .filter(|cluster| {
                container_provider_id
                    .as_deref()
                    .is_none_or(|wanted| cluster["containerProvider"]["id"].as_str() == Some(wanted))
            })
            .filter(|cluster| {
                container_provider_type
                    .as_deref()
                    .is_none_or(|wanted| cluster["containerProvider"]["type"].as_str() == Some(wanted))
            })
            .filter(|cluster| {
                eks_access_entry_integrated
                    .is_none_or(|wanted| cluster["_eksAccessEntryIntegrated"].as_bool() == Some(wanted))
            })
            .map(|cluster| self.with_scheduler_status(cluster))
            .collect();
        page(matching, &list, "virtualClusters")
    }

    fn delete_virtual_cluster(&mut self, id: &str) -> Result<Value, LawsError> {
        check("DeleteVirtualCluster", &json!({ "id": id }))?;
        let key = self.arn(&format!("{VIRTUAL_CLUSTERS}{id}"));
        let cluster = self
            .get(&self.state.virtual_clusters, &key)?
            .ok_or_else(|| invalid(virtual_cluster_missing(id)))?;
        if cluster["state"].as_str() != Some(TERMINATED) {
            let mut terminated = cluster.clone();
            // AWS: "When a virtual cluster is terminated, tags are cleaned and no longer accessible."
            terminated["state"] = json!(TERMINATED);
            terminated["tags"] = json!({});
            self.put(&self.state.virtual_clusters, &key, terminated)?;
        }
        Ok(json!({ "id": id }))
    }

    fn update_virtual_cluster(&mut self, id: &str, request: &Value) -> Result<Value, LawsError> {
        let mut shape = request.clone();
        shape["id"] = json!(id);
        check("UpdateVirtualCluster", &shape)?;
        let key = self.arn(&format!("{VIRTUAL_CLUSTERS}{id}"));
        let cluster = self
            .get(&self.state.virtual_clusters, &key)?
            .ok_or_else(|| not_found(virtual_cluster_missing(id)))?;
        require_state(&cluster, RUNNING, "VirtualCluster", "update")?;
        let mut updated = cluster.clone();
        match request.get("schedulerConfiguration") {
            Some(scheduler) if !scheduler.is_null() => {
                // An empty object clears the limits; leaving the member out keeps them.
                if scheduler.as_object().is_some_and(Map::is_empty) {
                    updated.as_object_mut().map(|object| object.remove("schedulerConfiguration"));
                } else {
                    updated["schedulerConfiguration"] = scheduler.clone();
                }
            }
            _ => {}
        }
        self.put(&self.state.virtual_clusters, &key, updated.clone())?;
        Ok(json!({ "virtualCluster": self.with_scheduler_status(updated) }))
    }

    /// The cluster with its `schedulerStatus` where it declares scheduler limits.
    fn with_scheduler_status(&self, cluster: Value) -> Value {
        match cluster.get("schedulerConfiguration") {
            Some(scheduler) if scheduler.as_object().is_some_and(|object| !object.is_empty()) => {}
            _ => return view(&cluster),
        }
        let mut with_status = cluster;
        // A run here completes at once, so none is ever queued or running.
        with_status["schedulerStatus"] = json!({
            "currentInQueueJobRuns": 0,
            "currentConcurrentJobRuns": 0,
        });
        view(&with_status)
    }

    // ── Job runs ───────────────────────────────────────────────────────────────

    fn start_job_run(&mut self, virtual_cluster_id: &str, request: &Value) -> Result<Value, LawsError> {
        let mut shape = request.clone();
        shape["virtualClusterId"] = json!(virtual_cluster_id);
        check("StartJobRun", &shape)?;
        let cluster = self.virtual_cluster(virtual_cluster_id).ok_or_else(|| not_found(virtual_cluster_missing(virtual_cluster_id)))?;
        require_state(&cluster, RUNNING, "JobRun", "create")?;
        let cluster_arn = cluster["arn"].as_str().unwrap_or_default().to_owned();
        let client_token = request["clientToken"].as_str().unwrap_or_default();
        let runs_prefix = format!("{cluster_arn}{JOB_RUNS}");
        if let Some(existing) = self
            .scan(&self.state.job_runs, &runs_prefix)?
            .into_iter()
            .find(|run| run["clientToken"].as_str() == Some(client_token))
        {
            return Ok(pick(&existing, &["id", "name", "arn", "virtualClusterId"]));
        }

        let empty = Value::Object(Map::new());
        let template = match text(&request["jobTemplateId"]) {
            Some(template_id) => self.job_template_data(&template_id, &request["jobTemplateParameters"])?,
            None => empty,
        };
        let mut missing = Vec::new();
        for member in ["executionRoleArn", "releaseLabel", "jobDriver"] {
            if !present(&request[member]) && !present(&template[member]) {
                missing.push(format!(
                    "Value null at '{member}' failed to satisfy constraint: Member must not be null"
                ));
            }
        }
        if !missing.is_empty() {
            return Err(invalid(SmithyValidationErrors::message(&missing)));
        }
        // A template's configurationOverrides follow its parametric model, whose monitoring
        // destinations need not name their log group or log URI.
        if !present(&request["configurationOverrides"]) && present(&template["configurationOverrides"]) {
            check_shape("ConfigurationOverrides", &template["configurationOverrides"])?;
        }

        let id = new_id(JOB_RUN_ID_LENGTH);
        let arn = format!("{runs_prefix}{id}");
        let now = Utc::now();
        let mut run = Map::new();
        set(&mut run, "id", json!(id));
        copy(request, &mut run, &["name"]);
        set(&mut run, "virtualClusterId", json!(virtual_cluster_id));
        set(&mut run, "arn", json!(arn));
        set(&mut run, "clientToken", json!(client_token));
        for member in ["executionRoleArn", "releaseLabel", "configurationOverrides", "jobDriver"] {
            let value = if present(&request[member]) { &request[member] } else { &template[member] };
            if present(value) {
                set(&mut run, member, value.clone());
            }
        }
        set(&mut run, "createdAt", json!(timestamp(now)));
        set(&mut run, "createdBy", json!(self.caller));
        run.insert("_sparkApplicationId".into(), json!(spark_application_id()));
        let mut tags = tags_of(&template["jobTags"]);
        tags.extend(tags_of(&request["tags"]));
        if tags.len() > MAX_TAGS {
            return Err(too_many_tags());
        }
        set(&mut run, "tags", json!(tags));
        // maxAttempts of 1 means no retries, and the policy is then not visible in the job.
        if present(&request["retryPolicyConfiguration"]) {
            let max_attempts = &request["retryPolicyConfiguration"]["maxAttempts"];
            let attempts = max_attempts.as_i64().filter(|value| *value <= i32::MAX as i64);
            if attempts.is_none_or(|value| value < 1) {
                return Err(invalid(INVALID_MAX_ATTEMPTS));
            }
            if attempts.is_some_and(|value| value > 1) {
                set(&mut run, "retryPolicyConfiguration", request["retryPolicyConfiguration"].clone());
                set(&mut run, "retryPolicyExecution", json!({ "currentAttemptCount": 1 }));
            }
        }

        let eks_cluster = cluster["containerProvider"]["id"].as_str().unwrap_or_default();
        let mut run = Value::Object(run);
        if !self.state.eks.clusters.contains_key(eks_cluster) {
            // AWS's "Common errors when running jobs": a job run on a cluster EKS does not have.
            finish(&mut run, FAILED, now);
            run["stateDetails"] = json!(format!("Cluster {eks_cluster} does not exist."));
            run["failureReason"] = json!("CLUSTER_UNAVAILABLE");
        } else {
            // Immediate mode: the run walks its states and completes once submitted.
            finish(&mut run, COMPLETED, now);
        }
        self.put(&self.state.job_runs, &arn, run.clone())?;
        Ok(pick(&run, &["id", "name", "arn", "virtualClusterId"]))
    }

    fn describe_job_run(&mut self, virtual_cluster_id: &str, id: &str) -> Result<Value, LawsError> {
        check("DescribeJobRun", &json!({ "id": id, "virtualClusterId": virtual_cluster_id }))?;
        let run = self.job_run(virtual_cluster_id, id).ok_or_else(|| not_found(job_run_missing(id)))?;
        Ok(json!({ "jobRun": view(&run) }))
    }

    fn list_job_runs(&mut self, virtual_cluster_id: &str, query: &[(String, String)]) -> Result<Value, LawsError> {
        let list = ListQuery::parse(query)?;
        let name = first(query, "name");
        let mut shape = list.shape();
        shape["virtualClusterId"] = json!(virtual_cluster_id);
        if let Some(value) = &name {
            shape["name"] = json!(value);
        }
        check("ListJobRuns", &shape)?;
        let prefix = self.arn(&format!("{VIRTUAL_CLUSTERS}{virtual_cluster_id}{JOB_RUNS}"));
        let matching: Vec<Value> = self
            .scan(&self.state.job_runs, &prefix)?
            .into_iter()
            .filter(|run| list.matches(run))
            .filter(|run| name.as_deref().is_none_or(|wanted| run["name"].as_str() == Some(wanted)))
            .collect();
        page(matching, &list, "jobRuns")
    }

    fn cancel_job_run(&mut self, virtual_cluster_id: &str, id: &str) -> Result<Value, LawsError> {
        check("CancelJobRun", &json!({ "id": id, "virtualClusterId": virtual_cluster_id }))?;
        let run = self.job_run(virtual_cluster_id, id).ok_or_else(|| invalid(job_run_missing(id)))?;
        let state = run["state"].as_str().unwrap_or_default().to_owned();
        if FINISHED_JOB_RUN_STATES.contains(&state.as_str()) {
            return Err(invalid(format!("Job run {id} is {state} and can't be cancelled.")));
        }
        let key = run["arn"].as_str().unwrap_or_default().to_owned();
        let mut cancelled = run;
        if state != CANCEL_PENDING {
            finish(&mut cancelled, CANCELLED, Utc::now());
            self.put(&self.state.job_runs, &key, cancelled)?;
        }
        Ok(json!({ "id": id, "virtualClusterId": virtual_cluster_id }))
    }

    // ── Job templates ──────────────────────────────────────────────────────────

    fn create_job_template(&mut self, request: &Value) -> Result<Value, LawsError> {
        check("CreateJobTemplate", request)?;
        let client_token = request["clientToken"].as_str().unwrap_or_default();
        let prefix = self.arn(JOB_TEMPLATES);
        if let Some(existing) = self.by_client_token(&self.state.job_templates, &prefix, client_token)? {
            return Ok(pick(&existing, &["id", "name", "arn", "createdAt"]));
        }
        let id = new_id(JOB_RUN_ID_LENGTH);
        let arn = self.arn(&format!("{JOB_TEMPLATES}{id}"));
        let mut template = Map::new();
        set(&mut template, "name", request["name"].clone());
        set(&mut template, "id", json!(id));
        set(&mut template, "arn", json!(arn));
        set(&mut template, "createdAt", json!(timestamp(Utc::now())));
        set(&mut template, "createdBy", json!(self.caller));
        set(&mut template, "tags", json!(tags_of(&request["tags"])));
        set(&mut template, "jobTemplateData", request["jobTemplateData"].clone());
        copy(request, &mut template, &["kmsKeyArn"]);
        template.insert("_clientToken".into(), json!(client_token));
        let template = Value::Object(template);
        self.put(&self.state.job_templates, &arn, template.clone())?;
        Ok(pick(&template, &["id", "name", "arn", "createdAt"]))
    }

    fn describe_job_template(&mut self, id: &str) -> Result<Value, LawsError> {
        check("DescribeJobTemplate", &json!({ "id": id }))?;
        let key = self.arn(&format!("{JOB_TEMPLATES}{id}"));
        let template = self
            .get(&self.state.job_templates, &key)?
            .ok_or_else(|| not_found(job_template_missing(id)))?;
        Ok(json!({ "jobTemplate": view(&template) }))
    }

    fn list_job_templates(&mut self, query: &[(String, String)]) -> Result<Value, LawsError> {
        let list = ListQuery::parse(query)?;
        check("ListJobTemplates", &list.shape())?;
        let prefix = self.arn(JOB_TEMPLATES);
        let matching: Vec<Value> = self
            .scan(&self.state.job_templates, &prefix)?
            .into_iter()
            .filter(|template| list.matches(template))
            .collect();
        page(matching, &list, "templates")
    }

    fn delete_job_template(&mut self, id: &str) -> Result<Value, LawsError> {
        check("DeleteJobTemplate", &json!({ "id": id }))?;
        let key = self.arn(&format!("{JOB_TEMPLATES}{id}"));
        if self.get(&self.state.job_templates, &key)?.is_none() {
            return Err(invalid(job_template_missing(id)));
        }
        self.state.job_templates.remove(&key);
        Ok(json!({ "id": id }))
    }

    /// The template's job data with every `${name}` replaced by the parameter's value in
    /// `parameters`, or else its default.
    fn job_template_data(&self, template_id: &str, parameters: &Value) -> Result<Value, LawsError> {
        let key = self.arn(&format!("{JOB_TEMPLATES}{template_id}"));
        let template = self
            .get(&self.state.job_templates, &key)?
            .ok_or_else(|| not_found(job_template_missing(template_id)))?;
        let mut data = template["jobTemplateData"].clone();
        let declared = data.as_object_mut().and_then(|object| object.remove("parameterConfiguration"));
        let mut values = BTreeMap::new();
        if let Some(declared) = declared {
            for (name, parameter) in declared.as_object().into_iter().flatten() {
                let given = parameters.get(name).filter(|value| !value.is_null());
                let value = given.map(as_text).or_else(|| {
                    parameter["defaultValue"].as_str().map(str::to_owned)
                });
                let Some(value) = value else {
                    return Err(invalid(format!("Job template parameter {name} requires a value.")));
                };
                if parameter["type"].as_str() == Some("NUMBER") && !is_number(&value) {
                    return Err(invalid(format!("Job template parameter {name} must be a number.")));
                }
                values.insert(name.clone(), value);
            }
        }
        Ok(substitute(&data, &values))
    }

    // ── Managed endpoints ──────────────────────────────────────────────────────

    fn create_managed_endpoint(&mut self, virtual_cluster_id: &str, request: &Value) -> Result<Value, LawsError> {
        let mut shape = request.clone();
        shape["virtualClusterId"] = json!(virtual_cluster_id);
        check("CreateManagedEndpoint", &shape)?;
        let cluster = self.virtual_cluster(virtual_cluster_id).ok_or_else(|| not_found(virtual_cluster_missing(virtual_cluster_id)))?;
        require_state(&cluster, RUNNING, "Endpoint", "create")?;
        let prefix = format!("{}{}", cluster["arn"].as_str().unwrap_or_default(), ENDPOINTS);
        let client_token = request["clientToken"].as_str().unwrap_or_default();
        if let Some(existing) = self.by_client_token(&self.state.endpoints, &prefix, client_token)? {
            return Ok(pick(&existing, &["id", "name", "arn", "virtualClusterId"]));
        }
        let id = new_id(ENDPOINT_ID_LENGTH);
        let arn = format!("{prefix}{id}");
        let mut endpoint = Map::new();
        set(&mut endpoint, "id", json!(id));
        set(&mut endpoint, "name", request["name"].clone());
        set(&mut endpoint, "arn", json!(arn));
        set(&mut endpoint, "virtualClusterId", json!(virtual_cluster_id));
        set(&mut endpoint, "type", request["type"].clone());
        // No gateway runs in laws, so the endpoint is ACTIVE at once.
        set(&mut endpoint, "state", json!(ACTIVE));
        set(&mut endpoint, "releaseLabel", request["releaseLabel"].clone());
        set(&mut endpoint, "executionRoleArn", request["executionRoleArn"].clone());
        copy(request, &mut endpoint, &["certificateArn", "configurationOverrides"]);
        set(&mut endpoint, "createdAt", json!(timestamp(Utc::now())));
        set(&mut endpoint, "tags", json!(tags_of(&request["tags"])));
        endpoint.insert("_clientToken".into(), json!(client_token));
        let endpoint = Value::Object(endpoint);
        self.put(&self.state.endpoints, &arn, endpoint.clone())?;
        Ok(pick(&endpoint, &["id", "name", "arn", "virtualClusterId"]))
    }

    fn describe_managed_endpoint(&mut self, virtual_cluster_id: &str, id: &str) -> Result<Value, LawsError> {
        check("DescribeManagedEndpoint", &json!({ "id": id, "virtualClusterId": virtual_cluster_id }))?;
        let key = self.arn(&format!("{VIRTUAL_CLUSTERS}{virtual_cluster_id}{ENDPOINTS}{id}"));
        let endpoint = self
            .get(&self.state.endpoints, &key)?
            .ok_or_else(|| not_found(endpoint_missing(id)))?;
        Ok(json!({ "endpoint": view(&endpoint) }))
    }

    fn list_managed_endpoints(&mut self, virtual_cluster_id: &str, query: &[(String, String)]) -> Result<Value, LawsError> {
        let list = ListQuery::parse(query)?;
        let types = values(query, "types");
        let mut shape = list.shape();
        shape["virtualClusterId"] = json!(virtual_cluster_id);
        if !types.is_empty() {
            shape["types"] = json!(types);
        }
        check("ListManagedEndpoints", &shape)?;
        let prefix = self.arn(&format!("{VIRTUAL_CLUSTERS}{virtual_cluster_id}{ENDPOINTS}"));
        let matching: Vec<Value> = self
            .scan(&self.state.endpoints, &prefix)?
            .into_iter()
            .filter(|endpoint| list.matches(endpoint))
            .filter(|endpoint| {
                types.is_empty() || types.iter().any(|kind| endpoint["type"].as_str() == Some(kind))
            })
            .collect();
        page(matching, &list, "endpoints")
    }

    fn delete_managed_endpoint(&mut self, virtual_cluster_id: &str, id: &str) -> Result<Value, LawsError> {
        check("DeleteManagedEndpoint", &json!({ "id": id, "virtualClusterId": virtual_cluster_id }))?;
        let key = self.arn(&format!("{VIRTUAL_CLUSTERS}{virtual_cluster_id}{ENDPOINTS}{id}"));
        let endpoint = self
            .get(&self.state.endpoints, &key)?
            .ok_or_else(|| invalid(endpoint_missing(id)))?;
        let state = endpoint["state"].as_str().unwrap_or_default();
        if !FINISHED_ENDPOINT_STATES.contains(&state) && state != TERMINATING {
            // No gateway runs, so TERMINATING would last no time: the endpoint is TERMINATED.
            let mut terminated = endpoint;
            terminated["state"] = json!(TERMINATED);
            terminated.as_object_mut().map(|object| object.remove("serverUrl"));
            self.put(&self.state.endpoints, &key, terminated)?;
        }
        Ok(json!({ "id": id, "virtualClusterId": virtual_cluster_id }))
    }

    fn get_managed_endpoint_session_credentials(
        &mut self,
        virtual_cluster_id: &str,
        endpoint_id: &str,
        request: &Value,
    ) -> Result<Value, LawsError> {
        let mut shape = request.clone();
        shape["virtualClusterIdentifier"] = json!(virtual_cluster_id);
        shape["endpointIdentifier"] = json!(endpoint_id);
        check("GetManagedEndpointSessionCredentials", &shape)?;
        let key = self.arn(&format!("{VIRTUAL_CLUSTERS}{virtual_cluster_id}{ENDPOINTS}{endpoint_id}"));
        let endpoint = self
            .get(&self.state.endpoints, &key)?
            .ok_or_else(|| not_found(endpoint_missing(endpoint_id)))?;
        let state = endpoint["state"].as_str().unwrap_or_default();
        if state != ACTIVE {
            return Err(invalid(format!(
                "Endpoint {endpoint_id} is {state} and can't issue session credentials."
            )));
        }
        // TOKEN is the only credential type, and the default.
        let credential_type = request["credentialType"].as_str().unwrap_or_default();
        if credential_type != "TOKEN" {
            return Err(invalid(format!("Credential type {credential_type} is not supported.")));
        }
        // "The default duration is 15 minutes and the maximum is 12 hours."
        let seconds = request["durationInSeconds"].as_i64().unwrap_or(DEFAULT_SESSION_SECONDS);
        if !(1..=MAX_SESSION_SECONDS).contains(&seconds) {
            return Err(invalid(format!(
                "durationInSeconds must be between 1 and {MAX_SESSION_SECONDS}."
            )));
        }
        let token = session_token();
        let credentials = json!({ "token": token });
        Ok(json!({
            "id": new_id(JOB_RUN_ID_LENGTH),
            "credentials": credentials,
            "endpointCredentials": credentials,
            "expiresAt": timestamp(Utc::now() + chrono::Duration::seconds(seconds)),
        }))
    }

    // ── Security configurations ────────────────────────────────────────────────

    fn create_security_configuration(&mut self, request: &Value) -> Result<Value, LawsError> {
        check("CreateSecurityConfiguration", request)?;
        let client_token = request["clientToken"].as_str().unwrap_or_default();
        let prefix = self.arn(SECURITY_CONFIGURATIONS);
        if let Some(existing) =
            self.by_client_token(&self.state.security_configurations, &prefix, client_token)?
        {
            return Ok(pick(&existing, &["id", "name", "arn"]));
        }
        let id = new_id(JOB_RUN_ID_LENGTH);
        let arn = self.arn(&format!("{SECURITY_CONFIGURATIONS}{id}"));
        let mut configuration = Map::new();
        set(&mut configuration, "id", json!(id));
        set(&mut configuration, "name", request["name"].clone());
        set(&mut configuration, "arn", json!(arn));
        set(&mut configuration, "createdAt", json!(timestamp(Utc::now())));
        set(&mut configuration, "createdBy", json!(self.caller));
        set(&mut configuration, "securityConfigurationData", request["securityConfigurationData"].clone());
        set(&mut configuration, "tags", json!(tags_of(&request["tags"])));
        configuration.insert("_clientToken".into(), json!(client_token));
        let configuration = Value::Object(configuration);
        self.put(&self.state.security_configurations, &arn, configuration.clone())?;
        Ok(pick(&configuration, &["id", "name", "arn"]))
    }

    fn describe_security_configuration(&mut self, id: &str) -> Result<Value, LawsError> {
        check("DescribeSecurityConfiguration", &json!({ "id": id }))?;
        let key = self.arn(&format!("{SECURITY_CONFIGURATIONS}{id}"));
        let configuration = self
            .get(&self.state.security_configurations, &key)?
            .ok_or_else(|| not_found(security_configuration_missing(id)))?;
        Ok(json!({ "securityConfiguration": view(&configuration) }))
    }

    fn list_security_configurations(&mut self, query: &[(String, String)]) -> Result<Value, LawsError> {
        let list = ListQuery::parse(query)?;
        check("ListSecurityConfigurations", &list.shape())?;
        let prefix = self.arn(SECURITY_CONFIGURATIONS);
        let matching: Vec<Value> = self
            .scan(&self.state.security_configurations, &prefix)?
            .into_iter()
            .filter(|configuration| list.matches(configuration))
            .collect();
        page(matching, &list, "securityConfigurations")
    }

    fn delete_security_configuration(&mut self, id: &str) -> Result<Value, LawsError> {
        check("DeleteSecurityConfiguration", &json!({ "id": id }))?;
        let key = self.arn(&format!("{SECURITY_CONFIGURATIONS}{id}"));
        if self.get(&self.state.security_configurations, &key)?.is_none() {
            return Err(invalid(security_configuration_missing(id)));
        }
        self.state.security_configurations.remove(&key);
        Ok(json!({ "id": id }))
    }

    // ── Tags ───────────────────────────────────────────────────────────────────

    fn list_tags(&mut self, resource_arn: &str) -> Result<Value, LawsError> {
        check("ListTagsForResource", &json!({ "resourceArn": resource_arn }))?;
        let (_, resource, _) = self.taggable(resource_arn)?;
        Ok(json!({ "tags": tags_of(&resource["tags"]) }))
    }

    fn tag_resource(&mut self, resource_arn: &str, body: &Value) -> Result<(), LawsError> {
        // Strict payload validation, as the model's TagMap declares strings.
        let tags = &body["tags"];
        if tags.is_null() {
            return Err(invalid(SmithyValidationErrors::message(&[
                "Value null at 'tags' failed to satisfy constraint: Member must not be null".to_owned(),
            ])));
        }
        let Some(new_tags) = tags.as_object() else {
            return Err(invalid(SmithyValidationErrors::message(&[
                "Value at 'tags' failed to satisfy constraint: Member must be a map".to_owned(),
            ])));
        };
        let mut merged = BTreeMap::new();
        for (key, value) in new_tags {
            let Some(value) = value.as_str() else {
                return Err(invalid(SmithyValidationErrors::message(&[
                    "Tag values at 'tags' must be strings".to_owned(),
                ])));
            };
            merged.insert(key.clone(), value.to_owned());
        }
        check("TagResource", &json!({ "resourceArn": resource_arn, "tags": merged }))?;
        let (store, resource, active) = self.taggable(resource_arn)?;
        if !active {
            return Err(invalid(format!(
                "Resource {resource_arn} is {} and can't be tagged.",
                resource["state"].as_str().unwrap_or_default()
            )));
        }
        let mut updated = resource;
        let mut all = tags_of(&updated["tags"]);
        all.extend(merged);
        if all.len() > MAX_TAGS {
            return Err(too_many_tags());
        }
        updated["tags"] = json!(all);
        self.put(store, resource_arn, updated)
    }

    fn untag_resource(&mut self, resource_arn: &str, query: &[(String, String)]) -> Result<(), LawsError> {
        let tag_keys = values(query, "tagKeys");
        if tag_keys.is_empty() {
            return Err(invalid(SmithyValidationErrors::message(&[
                "Value null at 'tagKeys' failed to satisfy constraint: Member must not be null".to_owned(),
            ])));
        }
        check("UntagResource", &json!({ "resourceArn": resource_arn, "tagKeys": tag_keys }))?;
        let (store, resource, active) = self.taggable(resource_arn)?;
        if !active {
            return Err(invalid(format!(
                "Resource {resource_arn} is {} and can't be tagged.",
                resource["state"].as_str().unwrap_or_default()
            )));
        }
        let mut updated = resource;
        let mut remaining = tags_of(&updated["tags"]);
        for key in &tag_keys {
            remaining.remove(key);
        }
        updated["tags"] = json!(remaining);
        self.put(store, resource_arn, updated)
    }

    /// A resource TagResource can name, as the model's ARN pattern limits it to: a virtual
    /// cluster, or one of its job runs or managed endpoints. Answers its store, its record
    /// and whether it is in an active state.
    #[allow(clippy::type_complexity)]
    fn taggable(
        &self,
        resource_arn: &str,
    ) -> Result<(&PersistedDashMap<Value>, Value, bool), LawsError> {
        // A resource is the request's Region's, as every other operation finds it.
        let parts: Vec<&str> = resource_arn.splitn(6, ':').collect();
        let [_, _, service, arn_region, _, resource] = parts.as_slice() else {
            return Err(invalid(format!("Invalid resourceArn: {resource_arn}")));
        };
        if *service != SERVICE {
            return Err(invalid(format!("Invalid resourceArn: {resource_arn}")));
        }
        if *arn_region != self.region {
            return Err(resource_missing(resource_arn));
        }
        let Some(path) = resource.strip_prefix(VIRTUAL_CLUSTERS) else {
            return Err(resource_missing(resource_arn));
        };
        let id = |id: &str| !id.is_empty() && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let (cluster, nested) = match path.split_once('/') {
            Some((cluster, nested)) => (cluster, Some(nested)),
            None => (path, None),
        };
        if !id(cluster) {
            return Err(resource_missing(resource_arn));
        }
        let missing = || resource_missing(resource_arn);
        let Some(nested) = nested else {
            let cluster = self
                .get(&self.state.virtual_clusters, resource_arn)?
                .ok_or_else(missing)?;
            let active = cluster["state"].as_str() != Some(TERMINATED);
            return Ok((&self.state.virtual_clusters, cluster, active));
        };
        // `/virtualclusters/{cluster}/jobruns/{id}` or `/virtualclusters/{cluster}/endpoints/{id}`.
        let Some((kind, inner)) = nested.split_once('/') else {
            return Err(missing());
        };
        if !id(inner) {
            return Err(missing());
        }
        match kind {
            "jobruns" => {
                let run = self.get(&self.state.job_runs, resource_arn)?.ok_or_else(missing)?;
                let active = !run["state"].as_str().is_some_and(|state| FINISHED_JOB_RUN_STATES.contains(&state));
                Ok((&self.state.job_runs, run, active))
            }
            "endpoints" => {
                let endpoint = self.get(&self.state.endpoints, resource_arn)?.ok_or_else(missing)?;
                let active = !endpoint["state"]
                    .as_str()
                    .is_some_and(|state| FINISHED_ENDPOINT_STATES.contains(&state));
                Ok((&self.state.endpoints, endpoint, active))
            }
            _ => Err(missing()),
        }
    }

    // ── Lookups ────────────────────────────────────────────────────────────────

    fn arn(&self, resource: &str) -> String {
        format!("arn:aws:{SERVICE}:{}:{}:{resource}", self.region, account_id())
    }

    /// A stored record read in place; the clone leaves no read guard alive.
    fn get(&self, store: &PersistedDashMap<Value>, key: &str) -> Result<Option<Value>, LawsError> {
        Ok(store.get(key).map(|entry| entry.value().clone()))
    }

    fn put(&self, store: &PersistedDashMap<Value>, key: &str, value: Value) -> Result<(), LawsError> {
        store.insert(key.to_owned(), value);
        Ok(())
    }

    /// Every record whose key starts with `prefix`, ordered by key.
    fn scan(&self, store: &PersistedDashMap<Value>, prefix: &str) -> Result<Vec<Value>, LawsError> {
        let mut found: Vec<(String, Value)> = store
            .iter()
            .filter(|entry| entry.key().starts_with(prefix))
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect();
        found.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(found.into_iter().map(|(_, value)| value).collect())
    }

    fn by_client_token(
        &self,
        store: &PersistedDashMap<Value>,
        prefix: &str,
        client_token: &str,
    ) -> Result<Option<Value>, LawsError> {
        Ok(self
            .scan(store, prefix)?
            .into_iter()
            .find(|resource| resource["_clientToken"].as_str() == Some(client_token)))
    }

    fn virtual_cluster(&self, id: &str) -> Option<Value> {
        self.get(&self.state.virtual_clusters, &self.arn(&format!("{VIRTUAL_CLUSTERS}{id}")))
            .ok()
            .flatten()
    }

    fn job_run(&self, virtual_cluster_id: &str, id: &str) -> Option<Value> {
        self.get(
            &self.state.job_runs,
            &self.arn(&format!("{VIRTUAL_CLUSTERS}{virtual_cluster_id}{JOB_RUNS}{id}")),
        )
        .ok()
        .flatten()
    }
}

// ── Paging and filtering ───────────────────────────────────────────────────────

/// The query members every List operation shares, parsed from the query string.
struct ListQuery {
    created_after: Option<DateTime<Utc>>,
    created_before: Option<DateTime<Utc>>,
    states: Option<Vec<String>>,
    max_results: Option<i32>,
    next_token: Option<String>,
}

impl ListQuery {
    fn parse(query: &[(String, String)]) -> Result<Self, LawsError> {
        Ok(Self {
            created_after: instant("createdAfter", first(query, "createdAfter").as_deref())?,
            created_before: instant("createdBefore", first(query, "createdBefore").as_deref())?,
            states: Some(values(query, "states")).filter(|states| !states.is_empty()),
            max_results: match first(query, "maxResults") {
                Some(value) if !value.trim().is_empty() => Some(
                    value
                        .parse::<i32>()
                        .map_err(|_| invalid("maxResults must be an integer."))?,
                ),
                _ => None,
            },
            next_token: first(query, "nextToken"),
        })
    }

    /// The members the request shapes check, as the request carries them.
    fn shape(&self) -> Value {
        let mut shape = json!({});
        if let Some(states) = &self.states {
            shape["states"] = json!(states);
        }
        if let Some(max_results) = self.max_results {
            shape["maxResults"] = json!(max_results);
        }
        if let Some(next_token) = &self.next_token {
            shape["nextToken"] = json!(next_token);
        }
        shape
    }

    fn matches(&self, resource: &Value) -> bool {
        let created_at = resource["createdAt"]
            .as_str()
            .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
            .map(|at| at.with_timezone(&Utc));
        created_at.is_some_and(|created_at| {
            self.created_after.is_none_or(|after| created_at >= after)
                && self.created_before.is_none_or(|before| created_at <= before)
                && self
                    .states
                    .as_ref()
                    .is_none_or(|states| states.iter().any(|state| resource["state"] == state.as_str()))
        })
    }
}

fn instant(member: &str, value: Option<&str>) -> Result<Option<DateTime<Utc>>, LawsError> {
    let Some(value) = value.filter(|value| !value.trim().is_empty()) else {
        return Ok(None);
    };
    if let Ok(at) = DateTime::parse_from_rfc3339(value) {
        return Ok(Some(at.with_timezone(&Utc)));
    }
    // A number reads as epoch seconds.
    match value
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|seconds| seconds.is_finite())
        .and_then(|seconds| DateTime::from_timestamp_millis((seconds * 1000.0).trunc() as i64))
    {
        Some(at) => Ok(Some(at)),
        None => Err(invalid(format!("Invalid value for {member}: {value}"))),
    }
}

fn page(resources: Vec<Value>, query: &ListQuery, member: &str) -> Result<Value, LawsError> {
    if query.max_results.is_some_and(|max| max < 1) {
        return Err(invalid("maxResults must be at least 1."));
    }
    let limit = query.max_results.unwrap_or(DEFAULT_PAGE_SIZE as i32) as usize;
    let mut sorted = resources;
    sorted.sort_by(|left, right| id_of(left).cmp(&id_of(right)));
    let after = match &query.next_token {
        None => None,
        Some(token) if token.is_empty() => None,
        Some(token) => {
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(token)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .filter(|text| text.starts_with(':'))
                .map(|text| text[1..].to_owned());
            Some(decoded.ok_or_else(|| invalid("Invalid nextToken."))?)
        }
    };
    let start = match &after {
        None => 0,
        Some(after) => sorted.iter().position(|r| id_of(r).as_str() > after.as_str()).unwrap_or(sorted.len()),
    };
    let end = (start + limit).min(sorted.len());
    let items: Vec<Value> = sorted[start..end].iter().map(view).collect();
    let mut response = Map::new();
    response.insert(member.to_owned(), Value::Array(items));
    // A token names the last item of the page; there is none once the list is exhausted.
    if end < sorted.len() && end > start {
        let cursor = format!(":{}", id_of(&sorted[end - 1]));
        response.insert(
            "nextToken".to_owned(),
            json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cursor)),
        );
    }
    Ok(Value::Object(response))
}

fn id_of(resource: &Value) -> String {
    resource["id"].as_str().unwrap_or_default().to_owned()
}

struct SmithyValidationErrors;

impl SmithyValidationErrors {
    fn message(violations: &[String]) -> String {
        let count = if violations.len() == 1 {
            "1 validation error detected: ".to_owned()
        } else {
            format!("{} validation errors detected: ", violations.len())
        };
        count + &violations.join("; ")
    }
}

// ── Job templates in a job run ─────────────────────────────────────────────────

/// Replaces every `${name}` in a string by its value; a placeholder no parameter
/// declares stays.
fn substitute(node: &Value, values: &BTreeMap<String, String>) -> Value {
    match node {
        Value::String(text) => Value::String(substitute_text(text, values)),
        Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(key, value)| (key.clone(), substitute(value, values)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(|item| substitute(item, values)).collect()),
        other => other.clone(),
    }
}

/// `\$\{([.\-_#A-Za-z0-9]+)}`: the name may hold letters, digits and `. - _ #`.
fn substitute_text(text: &str, values: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let placeholder = rest
            .find('}')
            .map(|end| end + 1)
            .map(|end| &rest[..end])
            .filter(|placeholder| {
                let name = &placeholder[2..placeholder.len() - 1];
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '#'))
            });
        match placeholder {
            Some(placeholder) => {
                let name = &placeholder[2..placeholder.len() - 1];
                out.push_str(values.get(name).map(String::as_str).unwrap_or(placeholder));
                rest = &rest[placeholder.len()..];
            }
            None => {
                out.push_str("${");
                rest = &rest[2..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// `-?\d+(\.\d+)?`
fn is_number(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let mut parts = digits.splitn(2, '.');
    let whole = parts.next().unwrap_or_default();
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    match parts.next() {
        None => digits(whole),
        Some(fraction) => digits(whole) && digits(fraction),
    }
}

// ── Request shapes ─────────────────────────────────────────────────────────────

const SHAPES: &str = r##"{"operations":{"CancelJobRun":"CancelJobRunRequest","CreateJobTemplate":"CreateJobTemplateRequest","CreateManagedEndpoint":"CreateManagedEndpointRequest","CreateSecurityConfiguration":"CreateSecurityConfigurationRequest","CreateVirtualCluster":"CreateVirtualClusterRequest","DeleteJobTemplate":"DeleteJobTemplateRequest","DeleteManagedEndpoint":"DeleteManagedEndpointRequest","DeleteSecurityConfiguration":"DeleteSecurityConfigurationRequest","DeleteVirtualCluster":"DeleteVirtualClusterRequest","DescribeJobRun":"DescribeJobRunRequest","DescribeJobTemplate":"DescribeJobTemplateRequest","DescribeManagedEndpoint":"DescribeManagedEndpointRequest","DescribeSecurityConfiguration":"DescribeSecurityConfigurationRequest","DescribeVirtualCluster":"DescribeVirtualClusterRequest","GetManagedEndpointSessionCredentials":"GetManagedEndpointSessionCredentialsRequest","ListJobRuns":"ListJobRunsRequest","ListJobTemplates":"ListJobTemplatesRequest","ListManagedEndpoints":"ListManagedEndpointsRequest","ListSecurityConfigurations":"ListSecurityConfigurationsRequest","ListTagsForResource":"ListTagsForResourceRequest","ListVirtualClusters":"ListVirtualClustersRequest","StartJobRun":"StartJobRunRequest","TagResource":"TagResourceRequest","UntagResource":"UntagResourceRequest","UpdateVirtualCluster":"UpdateVirtualClusterRequest"},"shapes":{"ACMCertArn":{"type":"string","min":44,"max":2048,"pattern":"^arn:(aws[a-zA-Z0-9-]*):acm:.+:(\\d{12}):certificate/.+$"},"AllowAWSToRetainLogs":{"type":"string","enum":["ENABLED","DISABLED"]},"AuthenticationConfiguration":{"type":"structure","members":{"identityCenterConfiguration":"IdentityCenterConfiguration","iamConfiguration":"IAMConfiguration"}},"AuthorizationConfiguration":{"type":"structure","members":{"lakeFormationConfiguration":"LakeFormationConfiguration","encryptionConfiguration":"EncryptionConfiguration"}},"Boolean":{"type":"boolean"},"CancelJobRunRequest":{"type":"structure","required":["id","virtualClusterId"],"members":{"id":"ResourceIdString","virtualClusterId":"ResourceIdString"}},"CertificateProviderType":{"type":"string","enum":["PEM"]},"ClientToken":{"type":"string","min":1,"max":64,"pattern":".*\\S.*"},"CloudWatchMonitoringConfiguration":{"type":"structure","required":["logGroupName"],"members":{"logGroupName":"LogGroupName","logStreamNamePrefix":"String256"}},"ClusterId":{"type":"string","min":1,"max":100,"pattern":"^[0-9A-Za-z][A-Za-z0-9\\-_]*"},"Configuration":{"type":"structure","required":["classification"],"members":{"classification":"String1024","properties":"SensitivePropertiesMap","configurations":"ConfigurationList"}},"ConfigurationList":{"type":"list","max":100,"member":"Configuration"},"ConfigurationOverrides":{"type":"structure","members":{"applicationConfiguration":"ConfigurationList","monitoringConfiguration":"MonitoringConfiguration"}},"ContainerInfo":{"type":"structure","members":{"eksInfo":"EksInfo"}},"ContainerLogRotationConfiguration":{"type":"structure","required":["rotationSize","maxFilesToKeep"],"members":{"rotationSize":"RotationSize","maxFilesToKeep":"MaxFilesToKeep"}},"ContainerProvider":{"type":"structure","required":["type","id"],"members":{"type":"ContainerProviderType","id":"ClusterId","info":"ContainerInfo"}},"ContainerProviderType":{"type":"string","enum":["EKS"]},"CreateJobTemplateRequest":{"type":"structure","required":["name","clientToken","jobTemplateData"],"members":{"name":"ResourceNameString","clientToken":"ClientToken","jobTemplateData":"JobTemplateData","tags":"TagMap","kmsKeyArn":"KmsKeyArn"}},"CreateManagedEndpointRequest":{"type":"structure","required":["name","virtualClusterId","type","releaseLabel","executionRoleArn","clientToken"],"members":{"name":"ResourceNameString","virtualClusterId":"ResourceIdString","type":"EndpointType","releaseLabel":"ReleaseLabel","executionRoleArn":"IAMRoleArn","certificateArn":"ACMCertArn","configurationOverrides":"ConfigurationOverrides","clientToken":"ClientToken","tags":"TagMap","sessionIdleTimeoutInMinutes":"SessionIdleTimeoutInMinutes"}},"CreateSecurityConfigurationRequest":{"type":"structure","required":["clientToken","name","securityConfigurationData"],"members":{"clientToken":"ClientToken","name":"ResourceNameString","containerProvider":"ContainerProvider","securityConfigurationData":"SecurityConfigurationData","tags":"TagMap"}},"CreateVirtualClusterRequest":{"type":"structure","required":["name","containerProvider","clientToken"],"members":{"name":"ResourceNameString","containerProvider":"ContainerProvider","clientToken":"ClientToken","tags":"TagMap","securityConfigurationId":"ResourceIdString","sessionEnabled":"Boolean","schedulerConfiguration":"SchedulerConfiguration"}},"CredentialType":{"type":"string","min":1,"max":64,"pattern":"^.*\\S.*$"},"Date":{"type":"timestamp"},"DeleteJobTemplateRequest":{"type":"structure","required":["id"],"members":{"id":"ResourceIdString"}},"DeleteManagedEndpointRequest":{"type":"structure","required":["id","virtualClusterId"],"members":{"id":"ResourceIdString","virtualClusterId":"ResourceIdString"}},"DeleteSecurityConfigurationRequest":{"type":"structure","required":["id"],"members":{"id":"ResourceIdString"}},"DeleteVirtualClusterRequest":{"type":"structure","required":["id"],"members":{"id":"ResourceIdString"}},"DescribeJobRunRequest":{"type":"structure","required":["id","virtualClusterId"],"members":{"id":"ResourceIdString","virtualClusterId":"ResourceIdString"}},"DescribeJobTemplateRequest":{"type":"structure","required":["id"],"members":{"id":"ResourceIdString"}},"DescribeManagedEndpointRequest":{"type":"structure","required":["id","virtualClusterId"],"members":{"id":"ResourceIdString","virtualClusterId":"ResourceIdString"}},"DescribeSecurityConfigurationRequest":{"type":"structure","required":["id"],"members":{"id":"ResourceIdString"}},"DescribeVirtualClusterRequest":{"type":"structure","required":["id"],"members":{"id":"ResourceIdString"}},"EksInfo":{"type":"structure","members":{"namespace":"KubernetesNamespace","nodeLabel":"NodeLabelString"}},"EmrIdentityCenterApplicationARN":{"type":"string","pattern":"^arn:(aws[a-zA-Z0-9-]*):sso:::application/ssoins-[0-9a-zA-Z/\\\\-_]+/apl-[0-9a-zA-Z/\\\\-_]+"},"EncryptionConfiguration":{"type":"structure","members":{"inTransitEncryptionConfiguration":"InTransitEncryptionConfiguration"}},"EndpointState":{"type":"string","enum":["CREATING","ACTIVE","TERMINATING","TERMINATED","TERMINATED_WITH_ERRORS"]},"EndpointStates":{"type":"list","max":10,"member":"EndpointState"},"EndpointType":{"type":"string","min":1,"max":64,"pattern":".*\\S.*"},"EndpointTypes":{"type":"list","max":10,"member":"EndpointType"},"EntryPointArgument":{"type":"string","min":1,"max":10280,"pattern":".*\\S.*"},"EntryPointArguments":{"type":"list","member":"EntryPointArgument"},"EntryPointPath":{"type":"string","min":1,"max":256,"pattern":".*\\S.*"},"GetManagedEndpointSessionCredentialsRequest":{"type":"structure","required":["executionRoleArn","credentialType","endpointIdentifier","virtualClusterIdentifier"],"members":{"endpointIdentifier":"String2048","virtualClusterIdentifier":"String2048","executionRoleArn":"IAMRoleArn","credentialType":"CredentialType","durationInSeconds":"JavaInteger","logContext":"LogContext","clientToken":"ClientToken"}},"IAMConfiguration":{"type":"structure","members":{"systemRole":"IAMRoleArn"}},"IAMRoleArn":{"type":"string","min":20,"max":2048,"pattern":"^arn:(aws[a-zA-Z0-9-]*):iam::(\\d{12})?:(role((\\u002F)|(\\u002F[\\u0021-\\u007F]+\\u002F))[\\w+=,.@-]+)$"},"IdentityCenterConfiguration":{"type":"structure","members":{"enableIdentityCenter":"Boolean","identityCenterApplicationAssignmentRequired":"Boolean","identityCenterInstanceARN":"IdentityCenterInstanceARN","emrIdentityCenterApplicationARN":"EmrIdentityCenterApplicationARN"}},"IdentityCenterInstanceARN":{"type":"string","min":10,"max":1224,"pattern":"^arn:(aws[a-zA-Z0-9-]*):sso:::instance/ssoins-[0-9a-zA-Z/\\\\-_]+"},"InQueueJobLimitInteger":{"type":"integer","min":1,"max":1000},"InTransitEncryptionConfiguration":{"type":"structure","members":{"tlsCertificateConfiguration":"TLSCertificateConfiguration"}},"JavaInteger":{"type":"integer"},"JobDriver":{"type":"structure","members":{"sparkSubmitJobDriver":"SparkSubmitJobDriver","sparkSqlJobDriver":"SparkSqlJobDriver"}},"JobLimitInteger":{"type":"integer","min":1,"max":1000},"JobRunState":{"type":"string","enum":["PENDING","SUBMITTED","RUNNING","FAILED","CANCELLED","CANCEL_PENDING","COMPLETED"]},"JobRunStates":{"type":"list","max":10,"member":"JobRunState"},"JobTemplateData":{"type":"structure","required":["executionRoleArn","releaseLabel","jobDriver"],"members":{"executionRoleArn":"ParametricIAMRoleArn","releaseLabel":"ParametricReleaseLabel","configurationOverrides":"ParametricConfigurationOverrides","jobDriver":"JobDriver","parameterConfiguration":"TemplateParameterConfigurationMap","jobTags":"TagMap"}},"KmsKeyArn":{"type":"string","min":3,"max":2048,"pattern":"^(arn:(aws[a-zA-Z0-9-]*):kms:.+:(\\d{12})?:key\\/[(0-9a-zA-Z)-?]+|\\$\\{[a-zA-Z]\\w*\\})$"},"KubernetesNamespace":{"type":"string","min":1,"max":63,"pattern":"[a-z0-9]([-a-z0-9]*[a-z0-9])?"},"LakeFormationConfiguration":{"type":"structure","members":{"authorizedSessionTagValue":"SessionTagValue","secureNamespaceInfo":"SecureNamespaceInfo","queryEngineRoleArn":"IAMRoleArn"}},"ListJobRunsRequest":{"type":"structure","required":["virtualClusterId"],"members":{"virtualClusterId":"ResourceIdString","createdBefore":"Date","createdAfter":"Date","name":"ResourceNameString","states":"JobRunStates","maxResults":"JavaInteger","nextToken":"NextToken"}},"ListJobTemplatesRequest":{"type":"structure","members":{"createdAfter":"Date","createdBefore":"Date","maxResults":"JavaInteger","nextToken":"NextToken"}},"ListManagedEndpointsRequest":{"type":"structure","required":["virtualClusterId"],"members":{"virtualClusterId":"ResourceIdString","createdBefore":"Date","createdAfter":"Date","types":"EndpointTypes","states":"EndpointStates","maxResults":"JavaInteger","nextToken":"NextToken"}},"ListSecurityConfigurationsRequest":{"type":"structure","members":{"createdAfter":"Date","createdBefore":"Date","maxResults":"JavaInteger","nextToken":"NextToken"}},"ListTagsForResourceRequest":{"type":"structure","required":["resourceArn"],"members":{"resourceArn":"RsiArn"}},"ListVirtualClustersRequest":{"type":"structure","members":{"containerProviderId":"String1024","containerProviderType":"ContainerProviderType","createdAfter":"Date","createdBefore":"Date","states":"VirtualClusterStates","maxResults":"JavaInteger","nextToken":"NextToken","eksAccessEntryIntegrated":"Boolean"}},"LogContext":{"type":"string","min":3,"max":63,"pattern":"^((?!.*-s3alias)(?!xn--.*)[a-z0-9][-a-z0-9.]*)?[a-z0-9]$"},"LogGroupName":{"type":"string","min":1,"max":512,"pattern":"[\\.\\-_/#A-Za-z0-9]+"},"ManagedLogs":{"type":"structure","members":{"allowAWSToRetainLogs":"AllowAWSToRetainLogs","encryptionKeyArn":"KmsKeyArn"}},"MaxFilesToKeep":{"type":"integer","min":1,"max":50},"MonitoringConfiguration":{"type":"structure","members":{"managedLogs":"ManagedLogs","persistentAppUI":"PersistentAppUI","cloudWatchMonitoringConfiguration":"CloudWatchMonitoringConfiguration","s3MonitoringConfiguration":"S3MonitoringConfiguration","containerLogRotationConfiguration":"ContainerLogRotationConfiguration"}},"NextToken":{"type":"string","min":1,"max":1024,"pattern":".*\\S.*"},"NodeLabelString":{"type":"string","min":1,"max":64,"pattern":"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"},"ParametricCloudWatchMonitoringConfiguration":{"type":"structure","members":{"logGroupName":"TemplateParameter","logStreamNamePrefix":"String256"}},"ParametricConfigurationOverrides":{"type":"structure","members":{"applicationConfiguration":"ConfigurationList","monitoringConfiguration":"ParametricMonitoringConfiguration"}},"ParametricIAMRoleArn":{"type":"string","min":4,"max":2048,"pattern":"(^arn:(aws[a-zA-Z0-9-]*):iam::(\\d{12})?:(role((\\u002F)|(\\u002F[\\u0021-\\u007F]+\\u002F))[\\w+=,.@-]+)$)|([\\.\\-_\\#A-Za-z0-9\\$\\{\\}]+)"},"ParametricMonitoringConfiguration":{"type":"structure","members":{"persistentAppUI":"TemplateParameter","cloudWatchMonitoringConfiguration":"ParametricCloudWatchMonitoringConfiguration","s3MonitoringConfiguration":"ParametricS3MonitoringConfiguration"}},"ParametricReleaseLabel":{"type":"string","min":1,"max":64,"pattern":"([\\.\\-_/A-Za-z0-9]+|\\$\\{[a-zA-Z]\\w*\\})"},"ParametricS3MonitoringConfiguration":{"type":"structure","members":{"logUri":"UriString"}},"PersistentAppUI":{"type":"string","enum":["ENABLED","DISABLED"]},"ReleaseLabel":{"type":"string","min":1,"max":64,"pattern":"[\\.\\-_/A-Za-z0-9]+"},"ResourceIdString":{"type":"string","min":1,"max":64,"pattern":"[0-9a-z]+"},"ResourceNameString":{"type":"string","min":1,"max":64,"pattern":"[\\.\\-_/#A-Za-z0-9]+"},"RetryPolicyConfiguration":{"type":"structure","required":["maxAttempts"],"members":{"maxAttempts":"JavaInteger"}},"RotationSize":{"type":"string","min":3,"max":12,"pattern":"^\\d+(\\.\\d+)?[KMG][Bb]?$"},"RsiArn":{"type":"string","min":60,"max":500,"pattern":"^arn:(aws[a-zA-Z0-9-]*):emr-containers:.+:(\\d{12}):/virtualclusters/.+$"},"S3MonitoringConfiguration":{"type":"structure","required":["logUri"],"members":{"logUri":"UriString","encryptionKeyArn":"KmsKeyArn"}},"SchedulerConfiguration":{"type":"structure","members":{"maxInQueueJobRuns":"InQueueJobLimitInteger","maxConcurrentJobRuns":"JobLimitInteger"}},"SecretsManagerArn":{"type":"string","min":3,"max":2048,"pattern":"^arn:(aws[a-zA-Z0-9-]*):secretsmanager:.+:(\\d{12}):secret:[0-9a-zA-Z/_+=.@-]+$"},"SecureNamespaceInfo":{"type":"structure","members":{"clusterId":"ClusterId","namespace":"KubernetesNamespace"}},"SecurityConfigurationData":{"type":"structure","members":{"authorizationConfiguration":"AuthorizationConfiguration","authenticationConfiguration":"AuthenticationConfiguration"}},"SensitivePropertiesMap":{"type":"map","max":100,"key":"String1024","value":"String1024"},"SessionIdleTimeoutInMinutes":{"type":"integer"},"SessionTagValue":{"type":"string","min":1,"max":512,"pattern":"[\\.\\-_/#A-Za-z0-9 ]+"},"SparkSqlJobDriver":{"type":"structure","members":{"entryPoint":"EntryPointPath","sparkSqlParameters":"SparkSqlParameters"}},"SparkSqlParameters":{"type":"string","min":1,"max":102400,"pattern":".*\\S.*"},"SparkSubmitJobDriver":{"type":"structure","required":["entryPoint"],"members":{"entryPoint":"EntryPointPath","entryPointArguments":"EntryPointArguments","sparkSubmitParameters":"SparkSubmitParameters"}},"SparkSubmitParameters":{"type":"string","min":1,"max":102400,"pattern":".*\\S.*"},"StartJobRunRequest":{"type":"structure","required":["virtualClusterId","clientToken"],"members":{"name":"ResourceNameString","virtualClusterId":"ResourceIdString","clientToken":"ClientToken","executionRoleArn":"IAMRoleArn","releaseLabel":"ReleaseLabel","jobDriver":"JobDriver","configurationOverrides":"ConfigurationOverrides","tags":"TagMap","jobTemplateId":"ResourceIdString","jobTemplateParameters":"TemplateParameterInputMap","retryPolicyConfiguration":"RetryPolicyConfiguration"}},"String1024":{"type":"string","min":1,"max":1024,"pattern":".*\\S.*"},"String128":{"type":"string","min":1,"max":128,"pattern":".*\\S.*"},"String2048":{"type":"string","min":1,"max":2048,"pattern":".*\\S.*"},"String256":{"type":"string","min":1,"max":256,"pattern":".*\\S.*"},"StringEmpty256":{"type":"string","min":0,"max":256,"pattern":".*\\S.*"},"TLSCertificateConfiguration":{"type":"structure","members":{"certificateProviderType":"CertificateProviderType","publicCertificateSecretArn":"SecretsManagerArn","privateCertificateSecretArn":"SecretsManagerArn"}},"TagKeyList":{"type":"list","min":0,"max":50,"member":"String128"},"TagMap":{"type":"map","min":0,"max":50,"key":"String128","value":"StringEmpty256"},"TagResourceRequest":{"type":"structure","required":["resourceArn","tags"],"members":{"resourceArn":"RsiArn","tags":"TagMap"}},"TemplateParameter":{"type":"string","min":1,"max":512,"pattern":"[\\.\\-_/#A-Za-z0-9\\$\\{\\}]+"},"TemplateParameterConfiguration":{"type":"structure","members":{"type":"TemplateParameterDataType","defaultValue":"String1024"}},"TemplateParameterConfigurationMap":{"type":"map","max":100,"key":"TemplateParameterName","value":"TemplateParameterConfiguration"},"TemplateParameterDataType":{"type":"string","enum":["NUMBER","STRING"]},"TemplateParameterInputMap":{"type":"map","max":100,"key":"TemplateParameterName","value":"String1024"},"TemplateParameterName":{"type":"string","min":1,"max":512,"pattern":"[\\.\\-_\\#A-Za-z0-9]+"},"UntagResourceRequest":{"type":"structure","required":["resourceArn","tagKeys"],"members":{"resourceArn":"RsiArn","tagKeys":"TagKeyList"}},"UpdateVirtualClusterRequest":{"type":"structure","required":["id","clientToken"],"members":{"id":"ResourceIdString","schedulerConfiguration":"SchedulerConfiguration","clientToken":"ClientToken"}},"UriString":{"type":"string","min":1,"max":10280,"pattern":"[\\u0020-\\uD7FF\\uE000-\\uFFFD\\uD800\\uDBFF-\\uDC00\\uDFFF\\r\\n\\t]*"},"VirtualClusterState":{"type":"string","enum":["RUNNING","TERMINATING","TERMINATED","ARRESTED","SUBMITTED","BOOTSTRAPPING","TERMINATED_WITH_ERRORS"]},"VirtualClusterStates":{"type":"list","max":10,"member":"VirtualClusterState"}}}"##;

/// The vendored request shapes of every operation, read once.
fn model() -> &'static Value {
    static MODEL: OnceLock<Value> = OnceLock::new();
    MODEL.get_or_init(|| serde_json::from_str(SHAPES).expect("EMR on EKS request shapes"))
}

/// Checks `request`, the body of `operation`, against the operation's input shape.
fn check(operation: &str, request: &Value) -> Result<(), LawsError> {
    let input = model()["operations"][operation].as_str().unwrap_or_default();
    check_value(input, request, operation)
}

/// Checks one modeled value without treating it as a whole request.
fn check_shape(shape: &str, value: &Value) -> Result<(), LawsError> {
    check_value(shape, value, shape)
}

/// "Invalid parameter at 'member' failed to satisfy constraint: 'rule'", the
/// member named by its path after the first dot.
fn invalid_parameter(path: &str, rule: impl std::fmt::Display) -> LawsError {
    let member = path
        .split_once('.')
        .map(|(_, member)| member)
        .unwrap_or(path)
        .replace("[]", "");
    invalid(format!(
        "Invalid parameter at '{member}' failed to satisfy constraint: '{rule}'"
    ))
}

fn check_value(name: &str, value: &Value, path: &str) -> Result<(), LawsError> {
    let shape = &model()["shapes"][name];
    let kind = shape["type"].as_str().unwrap_or_default();
    let fits = match kind {
        "structure" | "map" => value.is_object(),
        "list" => value.as_array().is_some(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.as_i64().is_some_and(|number| number <= i32::MAX as i64),
        "long" => value.is_i64(),
        "float" | "double" => value.is_number(),
        _ => false,
    };
    if !fits {
        return Err(invalid_parameter(path, format!("Member must be a {kind}")));
    }
    let size = match kind {
        "string" => value.as_str().unwrap_or_default().chars().count() as i64,
        "integer" | "long" => value.as_i64().unwrap_or_default(),
        _ => (match value {
            Value::Array(items) => items.len(),
            Value::Object(object) => object.len(),
            _ => 0,
        }) as i64,
    };
    let bound = |edge: &str| shape.get(edge).and_then(Value::as_i64);
    let measure = if matches!(kind, "integer" | "long" | "float" | "double") {
        "value"
    } else {
        "length"
    };
    if bound("min").is_some_and(|min| size < min) {
        return Err(invalid_parameter(
            path,
            format!("Member must have {measure} greater than or equal to {}", bound("min").unwrap_or_default()),
        ));
    }
    if bound("max").is_some_and(|max| size > max) {
        return Err(invalid_parameter(
            path,
            format!("Member must have {measure} less than or equal to {}", bound("max").unwrap_or_default()),
        ));
    }
    let text = as_text(value);
    if let Some(pattern) = shape.get("pattern").and_then(Value::as_str) {
        if !pattern_ok(pattern, &text) {
            return Err(invalid_parameter(
                path,
                format!(
                    "must satisfy regular expression '{}'",
                    shape["quotedPattern"].as_str().unwrap_or(pattern)
                ),
            ));
        }
    }
    if let Some(choices) = shape.get("enum").and_then(Value::as_array) {
        if !choices.iter().any(|choice| choice.as_str() == Some(text.as_str())) {
            let listed = choices.iter().map(|choice| as_text(choice)).collect::<Vec<_>>().join(", ");
            return Err(invalid_parameter(path, format!("Member must satisfy enum value set: [{listed}]")));
        }
    }
    match kind {
        "structure" => {
            for required in shape["required"].as_array().into_iter().flatten() {
                let required = required.as_str().unwrap_or_default();
                if !present(&value[required]) {
                    return Err(invalid_parameter(&format!("{path}.{required}"), "Member must not be null"));
                }
            }
            for (field, member) in value.as_object().into_iter().flatten() {
                if let Some(member_shape) = shape["members"][field].as_str() {
                    if !member.is_null() {
                        check_value(member_shape, member, &format!("{path}.{field}"))?;
                    }
                }
            }
        }
        "list" => {
            let item_shape = shape["member"].as_str().unwrap_or_default();
            for item in value.as_array().into_iter().flatten() {
                check_value(item_shape, item, &format!("{path}[]"))?;
            }
        }
        "map" => {
            let key_shape = shape["key"].as_str().unwrap_or_default();
            let value_shape = shape["value"].as_str().unwrap_or_default();
            for (key, member) in value.as_object().into_iter().flatten() {
                check_value(key_shape, &Value::String(key.clone()), &format!("{path}.key"))?;
                check_value(value_shape, member, &format!("{path}.{key}"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Whether `text` matches `pattern` whole, as Java's `Pattern.matches` reads the
/// patterns the model declares. The few forms it uses are read by hand: no regex
/// crate is in the build.
fn pattern_ok(pattern: &str, text: &str) -> bool {
    if pattern.contains(r"\S") {
        // `.*\S.*`: some non-space character, and no line terminator.
        return text.chars().any(|c| !c.is_ascii_whitespace()) && !text.chars().any(is_line_terminator);
    }
    if let Some((left, right)) = top_level_alternatives(pattern) {
        return pattern_ok(&left, text) || pattern_ok(&right, text);
    }
    if pattern.trim_start_matches('^').starts_with("arn:") {
        return arn_pattern(pattern, text);
    }
    let trimmed = pattern.trim_start_matches('^').trim_end_matches('$');
    let body = unwrap(trimmed);
    // An alternative wrapped in parentheses is a pattern of its own.
    if body != trimmed {
        return pattern_ok(&body, text);
    }
    if let Some((left, right)) = top_level_alternatives(&body) {
        return pattern_ok(&left, text) || pattern_ok(&right, text);
    }
    if body.starts_with(r"\$\{") {
        return template_parameter(text);
    }
    if body.starts_with('[') {
        let (head, tail) = body.split_once(']').map(|(head, tail)| (&body[..head.len() + 1], tail)).unwrap_or((&body, ""));
        match tail.chars().next() {
            // A class on its own: `[...]+` or `[...]*`.
            None | Some('+') | Some('*') => {
                return !(tail == "+" && text.is_empty()) && text.chars().all(|c| in_class(head, c));
            }
            // `[0-9A-Za-z][A-Za-z0-9\-]*`: an EKS cluster id.
            Some('[') => {
                let mut chars = text.chars();
                return chars.next().is_some_and(|c| in_class(head, c))
                    && chars.all(|c| in_class(&tail[..tail.find(']').map_or(tail.len(), |end| end + 1)], c));
            }
            // `[a-z0-9]([-a-z0-9]*[a-z0-9])?`: a Kubernetes namespace.
            Some('(') => {
                let inner = &tail[1..tail.len() - 3];
                let inner = inner.strip_suffix('*').unwrap_or(inner);
                let chars: Vec<char> = text.chars().collect();
                let edge = |c: char| in_class(head, c);
                return chars.first().is_some_and(|c| edge(*c))
                    && chars.last().is_some_and(|c| edge(*c))
                    && (chars.len() < 2 || chars[1..chars.len() - 1].iter().all(|c| in_class(inner, *c)));
            }
            _ => return false,
        }
    }
    if body.contains("-s3alias") {
        // A log bucket name: no `-s3alias`, no `xn--` prefix, letter or digit at both ends.
        let chars: Vec<char> = text.chars().collect();
        let edge = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
        chars.first().is_some_and(|c| edge(*c))
            && chars.last().is_some_and(|c| edge(*c))
            && !text.contains("-s3alias")
            && !text.starts_with("xn--")
            && chars.iter().all(|c| edge(*c) || *c == '.' || *c == '-')
    } else if body.starts_with(r"\d+") {
        // `\d+(\.\d+)?[KMG][Bb]?`
        let Some(unit) = text.find(['K', 'M', 'G']) else {
            return false;
        };
        let (number, unit) = text.split_at(unit);
        let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        let number_ok = match number.split_once('.') {
            None => digits(number),
            Some((whole, fraction)) => digits(whole) && digits(fraction),
        };
        number_ok && matches!(unit, "K" | "M" | "G" | "Kb" | "Mb" | "Gb" | "KB" | "MB" | "GB")
    } else {
        false
    }
}

/// Splits `a|b` at the first `|` outside every parenthesis and character class.
fn top_level_alternatives(pattern: &str) -> Option<(String, String)> {
    let bytes = pattern.as_bytes();
    let mut index = 0;
    let mut depth = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 1,
            b'[' => {
                // A class may hold parentheses and bars of its own.
                while index < bytes.len() && bytes[index] != b']' {
                    index += 1;
                }
            }
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b'|' if depth == 0 => {
                return Some((pattern[..index].to_owned(), pattern[index + 1..].to_owned()));
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// The pattern without a pair of parentheses that wraps all of it.
fn unwrap(body: &str) -> String {
    if body.starts_with('(') && body.ends_with(')') {
        let mut depth = 0usize;
        for (index, c) in body.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 && index + 1 != body.len() {
                        return body.to_owned();
                    }
                }
                _ => {}
            }
        }
        if depth == 0 {
            return body[1..body.len() - 1].to_owned();
        }
    }
    body.to_owned()
}

fn is_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// `\$\{[a-zA-Z]\w*\}`
fn template_parameter(text: &str) -> bool {
    text.strip_prefix("${")
        .and_then(|inner| inner.strip_suffix('}'))
        .is_some_and(|name| {
            let mut chars = name.chars();
            chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// Whether `c` is in the character class `class` writes, `[a-zA-Z0-9\-_\#...]`.
fn in_class(class: &str, c: char) -> bool {
    let inner = class.strip_prefix('[').and_then(|class| class.strip_suffix(']')).unwrap_or(class);
    let chars: Vec<char> = inner.chars().collect();
    // One member of the class: an escaped character or a `\uXXXX` code unit.
    let atom = |from: usize| -> (char, usize) {
        if chars[from] == '\\' {
            if chars.get(from + 1) == Some(&'u') {
                let code = chars[from + 2..from + 6].iter().collect::<String>();
                return (char::from_u32(u32::from_str_radix(&code, 16).unwrap_or(0)).unwrap_or('\0'), from + 6);
            }
            (chars[from + 1], from + 2)
        } else {
            (chars[from], from + 1)
        }
    };
    let mut index = 0;
    while index < chars.len() {
        let (low, next) = atom(index);
        index = next;
        if low != '-' && chars.get(index) == Some(&'-') && chars.get(index + 1).is_some_and(|end| *end != ']') {
            let (high, next) = atom(index + 1);
            index = next;
            if low <= c && c <= high {
                return true;
            }
        } else if c == low {
            return true;
        }
    }
    false
}

fn word_run(text: &str) -> bool {
    // `[\w+=,.@-]+`
    !text.is_empty()
        && text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '=' | ',' | '.' | '@' | '-'))
}

fn twelve_digits(text: &str) -> bool {
    text.len() == 12 && text.bytes().all(|b| b.is_ascii_digit())
}

/// `arn:` followed by the partition, and the rest after its colon.
fn arn_head(text: &str) -> Option<(&str, &str)> {
    let (partition, rest) = text.strip_prefix("arn:")?.split_once(':')?;
    let tail = partition.strip_prefix("aws")?;
    tail.chars().all(|c| c.is_ascii_alphanumeric() || c == '-').then_some((partition, rest))
}

/// The ARN patterns the model declares, one per service they name.
fn arn_pattern(pattern: &str, text: &str) -> bool {
    let Some((_, rest)) = arn_head(text) else {
        return false;
    };
    if pattern.contains(":iam::") {
        let Some(after) = rest.strip_prefix("iam::") else {
            return false;
        };
        let Some((account, path)) = after.split_once(':') else {
            return false;
        };
        if !(account.is_empty() || twelve_digits(account)) {
            return false;
        }
        let Some(path) = path.strip_prefix("role") else {
            return false;
        };
        let Some(path) = path.strip_prefix('/') else {
            return false;
        };
        return match path.find('/') {
            // `role/NAME` ...
            None => word_run(path),
            // ... or `role/PATH WITH A SLASH/NAME`.
            Some(index) => {
                let folder = &path[..index];
                !folder.is_empty()
                    && folder.chars().all(|c| ('\u{21}'..='\u{7f}').contains(&c))
                    && word_run(&path[index + 1..])
            }
        };
    }
    // Every other ARN ends in `:<12 digits>:<fixed><.+>`, after a region `.+`.
    let (service, fixed) = if rest.starts_with("kms:") {
        ("kms", ":key/")
    } else if rest.starts_with("acm:") {
        ("acm", ":certificate/")
    } else if rest.starts_with("emr-containers:") {
        ("emr-containers", ":/virtualclusters/")
    } else if rest.starts_with("secretsmanager:") {
        ("secretsmanager", ":secret:")
    } else if rest.starts_with("sso:::") {
        return sso_arn(pattern, &rest["sso:::".len()..]);
    } else {
        return false;
    };
    let after = &rest[service.len() + 1..];
    let mut found = false;
    for index in 0..after.len() {
        if !after[index..].starts_with(fixed) {
            continue;
        }
        // The twelve digits are optional before a KMS key.
        let digits_optional = service == "kms";
        let left = &after[..index];
        let account_ok = if left.len() >= 13 && twelve_digits(&left[left.len() - 12..]) {
            // `REGION:ACCOUNT`: the region is not empty and ends at a colon.
            left[..left.len() - 12].ends_with(':') && !left[..left.len() - 13].is_empty()
        } else {
            digits_optional && left.ends_with(':') && left.len() > 1
        };
        if !account_ok {
            continue;
        }
        let tail = &after[index + fixed.len()..];
        let tail_ok = tail.chars().all(|c| !is_line_terminator(c)) && match service {
            "kms" => !tail.is_empty() && tail.chars().all(|c| in_class("[(0-9a-zA-Z)-?]", c)),
            "secretsmanager" => !tail.is_empty() && tail.chars().all(|c| in_class("[0-9a-zA-Z/_+=.@-]", c)),
            _ => !tail.is_empty(),
        };
        found |= tail_ok;
        if found {
            break;
        }
    }
    found
}

/// `ssoins-...` and `apl-...` ids of the SSO ARNs.
fn sso_arn(pattern: &str, after: &str) -> bool {
    let id = |text: &str| !text.is_empty() && text.chars().all(|c| in_class("[0-9a-zA-Z/\\\\-_]", c));
    if pattern.contains("instance/") {
        return after
            .strip_prefix("instance/ssoins-")
            .is_some_and(id);
    }
    let Some((instance, application)) = after.split_once("/apl-") else {
        return false;
    };
    instance.strip_prefix("application/ssoins-").is_some_and(id) && id(application)
}

// ── JSON helpers ───────────────────────────────────────────────────────────────

/// The resource as AWS answers it: without laws' own members.
fn view(resource: &Value) -> Value {
    let mut copy = resource.clone();
    copy.as_object_mut()
        .map(|object| object.retain(|name, _| !name.starts_with('_')));
    copy
}

fn pick(resource: &Value, members: &[&str]) -> Value {
    let mut picked = Map::new();
    copy(resource, &mut picked, members);
    Value::Object(picked)
}

fn copy(from: &Value, to: &mut Map<String, Value>, members: &[&str]) {
    for member in members {
        if let Some(value) = from.get(member).filter(|value| !value.is_null()) {
            to.insert((*member).to_owned(), value.clone());
        }
    }
}

/// Sets a member, leaving it out where the request has no value for it.
fn set(to: &mut Map<String, Value>, member: &str, value: Value) {
    if !value.is_null() {
        to.insert(member.to_owned(), value);
    }
}

fn tags_of(tags: &Value) -> BTreeMap<String, String> {
    tags.as_object()
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| Some((key.clone(), as_text(value))))
        .collect()
}

/// Has the member a value other than null.
fn present(value: &Value) -> bool {
    !value.is_null()
}

fn text(value: &Value) -> Option<String> {
    value.as_str().filter(|value| !value.is_empty()).map(str::to_owned)
}

fn as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "null".to_owned(),
        other => other.to_string(),
    }
}

/// Ends a job run: its state and the time it finished.
fn finish(run: &mut Value, state: &str, at: DateTime<Utc>) {
    run["state"] = json!(state);
    run["finishedAt"] = json!(timestamp(at));
}

/// AWS's "Common errors when running jobs": "Virtual cluster state {state} is not
/// valid to create resource JobRun."
fn require_state(cluster: &Value, state: &str, resource: &str, action: &str) -> Result<(), LawsError> {
    let current = cluster["state"].as_str().unwrap_or_default();
    if current != state {
        return Err(invalid(format!(
            "Virtual cluster state {current} is not valid to {action} resource {resource}."
        )));
    }
    Ok(())
}

/// An id of `length` lowercase letters and digits, as the model's `[0-9a-z]+` allows.
fn new_id(length: usize) -> String {
    (0..length)
        .map(|_| {
            let mut pick = [0u8; 1];
            rand::rng().fill_bytes(&mut pick);
            ID_ALPHABET[pick[0] as usize % ID_ALPHABET.len()] as char
        })
        .collect()
}

/// An id of the form a Spark application on Kubernetes gets: `spark-` and 32 hex digits.
fn spark_application_id() -> String {
    format!("spark-{}", uuid::Uuid::new_v4().simple())
}

fn session_token() -> String {
    let mut bytes = [0u8; 48];
    rand::rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// An instant as `Instant.toString` writes it, to the second.
fn timestamp(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn first<'a>(query: &'a [(String, String)], name: &str) -> Option<String> {
    query.iter().find(|(key, _)| key == name).map(|(_, value)| value.clone())
}

/// Every value of a repeated query member, a comma inside one read as a separator too.
fn values(query: &[(String, String)], name: &str) -> Vec<String> {
    query
        .iter()
        .filter(|(key, _)| key == name)
        .flat_map(|(_, value)| value.split(','))
        .map(str::to_owned)
        .collect()
}

// ── Errors ─────────────────────────────────────────────────────────────────────

fn error(code: &'static str, status: u16, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status,
        message: message.into(),
    }
}

fn invalid(message: impl Into<String>) -> LawsError {
    error("ValidationException", 400, message)
}

fn not_found(message: impl Into<String>) -> LawsError {
    error("ResourceNotFoundException", 400, message)
}

fn virtual_cluster_missing(id: &str) -> String {
    // AWS's "Common errors when running jobs" for StartJobRun.
    format!("Virtual cluster {id} doesn't exist.")
}

fn job_run_missing(id: &str) -> String {
    format!("Job run {id} doesn't exist.")
}

fn endpoint_missing(id: &str) -> String {
    format!("Endpoint {id} doesn't exist.")
}

fn job_template_missing(id: &str) -> String {
    format!("Job template {id} doesn't exist.")
}

fn security_configuration_missing(id: &str) -> String {
    format!("Security configuration {id} doesn't exist.")
}

fn resource_missing(resource_arn: &str) -> LawsError {
    not_found(format!("Resource {resource_arn} doesn't exist."))
}

fn too_many_tags() -> LawsError {
    // The development guide's tag restrictions: "Maximum number of tags per resource – 50".
    invalid(format!("A resource can have at most {MAX_TAGS} tags."))
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::signed_route;
    use crate::services::eks::EksCluster;

    const ROLE: &str = "arn:aws:iam::000000000000:role/EMRContainersRole";

    fn eks() -> Arc<EksState> {
        let state = Arc::new(EksState::default());
        state.clusters.insert(
            "lab".to_owned(),
            EksCluster {
                name: "lab".to_owned(),
                arn: "arn:aws:eks:us-east-1:000000000000:cluster/lab".to_owned(),
                role_arn: String::new(),
                status: "ACTIVE".to_owned(),
                endpoint: String::new(),
                created_at: String::new(),
                kubernetes_version: "1.29".to_owned(),
            },
        );
        state
    }

    fn state() -> Arc<EmrContainersState> {
        Arc::new(EmrContainersState::new(&None, eks()))
    }

    /// One request through the real router and the signed-route rewrite, signed for
    /// `emr-containers` in us-east-1.
    async fn call(state: &Arc<EmrContainersState>, method: &str, uri: &str, body: &str) -> (u16, Value) {
        let app = axum::Router::new()
            .fallback_service(router(state.clone()))
            .layer(axum::middleware::from_fn(signed_route::rewrite));
        let (status, text) = signed_route::send(app, method, uri, Some("emr-containers"), body).await;
        let value = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        (status, value)
    }

    async fn ok(state: &Arc<EmrContainersState>, method: &str, uri: &str, body: &str) -> Value {
        let (status, value) = call(state, method, uri, body).await;
        assert_eq!(status, 200, "{method} {uri}: {value}");
        value
    }

    /// The error of a refused request: its status, `__type` and message.
    async fn refused(state: &Arc<EmrContainersState>, method: &str, uri: &str, body: &str) -> (u16, String, String) {
        let (status, value) = call(state, method, uri, body).await;
        (
            status,
            value["__type"].as_str().unwrap_or_default().to_owned(),
            value["message"].as_str().unwrap_or_default().to_owned(),
        )
    }

    async fn cluster(state: &Arc<EmrContainersState>, name: &str, eks_cluster: &str) -> (String, String) {
        let made = ok(
            state,
            "POST",
            "/virtualclusters",
            &json!({
                "name": name,
                "containerProvider": { "id": eks_cluster, "type": "EKS" },
                "clientToken": format!("token-{name}"),
                "tags": { "team": "data" },
            })
            .to_string(),
        )
        .await;
        (made["id"].as_str().unwrap().to_owned(), made["arn"].as_str().unwrap().to_owned())
    }

    async fn run(state: &Arc<EmrContainersState>, cluster_id: &str, name: &str, token: &str) -> Value {
        ok(
            state,
            "POST",
            &format!("/virtualclusters/{cluster_id}/jobruns"),
            &json!({
                "name": name,
                "virtualClusterId": cluster_id,
                "executionRoleArn": ROLE,
                "releaseLabel": "emr-7.1.0",
                "jobDriver": { "sparkSubmitJobDriver": { "entryPoint": "s3://bucket/main.py" } },
                "clientToken": token,
            })
            .to_string(),
        )
        .await
    }

    fn stored(table: &PersistedDashMap<Value>, key: &str) -> Value {
        table.get(key).map(|entry| entry.value().clone()).unwrap_or(Value::Null)
    }

    /// AC-1: a deleted virtual cluster stays readable as TERMINATED.
    #[tokio::test]
    async fn deleted_virtual_cluster_reads_as_terminated() {
        let state = state();
        let (id, arn) = cluster(&state, "vc-1", "lab").await;
        let described = ok(&state, "GET", &format!("/virtualclusters/{id}"), "").await;
        assert_eq!(described["virtualCluster"]["state"], "RUNNING");
        assert_eq!(described["virtualCluster"]["tags"], json!({ "team": "data" }));
        assert_eq!(described["virtualCluster"]["arn"], arn);

        let deleted = ok(&state, "DELETE", &format!("/virtualclusters/{id}"), "").await;
        assert_eq!(deleted, json!({ "id": id }));
        let described = ok(&state, "GET", &format!("/virtualclusters/{id}"), "").await;
        assert_eq!(described["virtualCluster"]["state"], "TERMINATED");
        // "When a virtual cluster is terminated, tags are cleaned and no longer accessible."
        assert_eq!(described["virtualCluster"]["tags"], json!({}));

        let listed = ok(&state, "GET", "/virtualclusters?states=RUNNING", "").await;
        assert_eq!(listed["virtualClusters"], json!([]));
        let listed = ok(&state, "GET", "/virtualclusters?states=TERMINATED", "").await;
        assert_eq!(listed["virtualClusters"][0]["id"], id);

        // A second delete is accepted and changes nothing; a run on it is refused.
        ok(&state, "DELETE", &format!("/virtualclusters/{id}"), "").await;
        let (status, code, message) = refused(
            &state,
            "POST",
            &format!("/virtualclusters/{id}/jobruns"),
            &json!({ "virtualClusterId": id, "clientToken": "late", "executionRoleArn": ROLE,
                     "releaseLabel": "emr-7.1.0", "jobDriver": {} })
                .to_string(),
        )
        .await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(
            message,
            format!("Virtual cluster state TERMINATED is not valid to create resource JobRun.")
        );

        let (status, code, message) = refused(&state, "GET", "/virtualclusters/00000000000000000000000000", "").await;
        assert_eq!((status, code.as_str()), (400, "ResourceNotFoundException"));
        assert_eq!(message, "Virtual cluster 00000000000000000000000000 doesn't exist.");
    }

    /// AC-2: a run completes once submitted, with created and finished times.
    #[tokio::test]
    async fn job_run_completes_once_submitted() {
        let state = state();
        let (id, _) = cluster(&state, "vc-2", "lab").await;
        let started = run(&state, &id, "etl", "token-2").await;
        let run_id = started["id"].as_str().unwrap().to_owned();
        assert_eq!(started["virtualClusterId"], id);
        assert_eq!(started["arn"].as_str().unwrap(), format!("arn:aws:emr-containers:us-east-1:000000000000:/virtualclusters/{id}/jobruns/{run_id}"));
        for _ in 0..3 {
            let described = ok(&state, "GET", &format!("/virtualclusters/{id}/jobruns/{run_id}"), "").await;
            let job_run = &described["jobRun"];
            assert_eq!(job_run["state"], "COMPLETED");
            assert!(job_run["failureReason"].is_null());
            let created = DateTime::parse_from_rfc3339(job_run["createdAt"].as_str().unwrap()).unwrap();
            let finished = DateTime::parse_from_rfc3339(job_run["finishedAt"].as_str().unwrap()).unwrap();
            assert!(finished >= created);
            assert_eq!(job_run["executionRoleArn"], ROLE);
            assert_eq!(job_run["clientToken"], "token-2");
            // laws' own members never leave the service.
            assert!(job_run.get("_sparkApplicationId").is_none());
        }
        let listed = ok(&state, "GET", &format!("/virtualclusters/{id}/jobruns"), "").await;
        assert_eq!(listed["jobRuns"][0]["state"], "COMPLETED");

        let (status, code, message) =
            refused(&state, "GET", &format!("/virtualclusters/{id}/jobruns/0000000000000000000"), "").await;
        assert_eq!((status, code.as_str()), (400, "ResourceNotFoundException"));
        assert_eq!(message, "Job run 0000000000000000000 doesn't exist.");
    }

    /// A missing EKS cluster fails the run with AWS's stateDetails, not the request.
    #[tokio::test]
    async fn missing_eks_cluster_fails_the_run() {
        let state = state();
        let (id, _) = cluster(&state, "vc-gone", "no-such-cluster").await;
        let started = run(&state, &id, "etl", "token-gone").await;
        let run_id = started["id"].as_str().unwrap().to_owned();
        assert_eq!(started["state"], json!(null));
        let described = ok(&state, "GET", &format!("/virtualclusters/{id}/jobruns/{run_id}"), "").await;
        let job_run = &described["jobRun"];
        assert_eq!(job_run["state"], "FAILED");
        assert_eq!(job_run["stateDetails"], "Cluster no-such-cluster does not exist.");
        assert_eq!(job_run["failureReason"], "CLUSTER_UNAVAILABLE");
        assert!(job_run["finishedAt"].is_string());
    }

    /// AC-3: cancelling a finished run is a ValidationException naming it and its state.
    #[tokio::test]
    async fn cancel_of_a_finished_run_is_refused() {
        let state = state();
        let (id, _) = cluster(&state, "vc-3", "lab").await;
        let started = run(&state, &id, "etl", "token-3").await;
        let run_id = started["id"].as_str().unwrap().to_owned();
        let (status, code, message) =
            refused(&state, "DELETE", &format!("/virtualclusters/{id}/jobruns/{run_id}"), "").await;
        assert_eq!(status, 400);
        assert_eq!(code, "ValidationException");
        assert_eq!(message, format!("Job run {run_id} is COMPLETED and can't be cancelled."));

        let (status, code, message) =
            refused(&state, "DELETE", &format!("/virtualclusters/{id}/jobruns/0000000000000000000"), "").await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(message, "Job run 0000000000000000000 doesn't exist.");
    }

    /// AC-4: the same clientToken gives the same run, and one run is listed.
    #[tokio::test]
    async fn start_job_run_is_idempotent_by_client_token() {
        let state = state();
        let (id, _) = cluster(&state, "vc-4", "lab").await;
        let (cluster_id, token) = (id.clone(), "same-token");
        let first = run(&state, &cluster_id, "etl", token).await;
        let second = run(&state, &cluster_id, "etl", token).await;
        assert_eq!(first["id"], second["id"]);
        assert_eq!(first["arn"], second["arn"]);
        let listed = ok(&state, "GET", &format!("/virtualclusters/{id}/jobruns"), "").await;
        assert_eq!(listed["jobRuns"].as_array().unwrap().len(), 1);
        let third = run(&state, &cluster_id, "etl", "another-token").await;
        assert_ne!(third["id"], first["id"]);
        // The same token on another virtual cluster is another run.
        let (other, _) = cluster(&state, "vc-4b", "lab").await;
        let elsewhere = run(&state, &other, "etl", token).await;
        assert_ne!(elsewhere["id"], first["id"]);
    }

    /// AC-5: a known state filters, an unknown one is refused with the enum it breaks.
    #[tokio::test]
    async fn list_job_runs_filters_by_state() {
        let state = state();
        let (id, _) = cluster(&state, "vc-5", "lab").await;
        let done = run(&state, &id, "done", "token-5a").await;
        let (gone, _) = cluster(&state, "vc-5b", "no-such-cluster").await;
        let failed = run(&state, &gone, "failed", "token-5b").await;
        assert_eq!(done["id"].as_str().unwrap().len(), JOB_RUN_ID_LENGTH);

        let listed = ok(&state, "GET", &format!("/virtualclusters/{gone}/jobruns?states=COMPLETED"), "").await;
        assert_eq!(listed["jobRuns"], json!([]));
        let listed = ok(&state, "GET", &format!("/virtualclusters/{gone}/jobruns?states=FAILED"), "").await;
        assert_eq!(listed["jobRuns"][0]["id"], failed["id"]);

        let (status, code, message) =
            refused(&state, "GET", &format!("/virtualclusters/{id}/jobruns?states=BOGUS"), "").await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(
            message,
            "Invalid parameter at 'states' failed to satisfy constraint: 'Member must satisfy enum value set: \
             [PENDING, SUBMITTED, RUNNING, FAILED, CANCELLED, CANCEL_PENDING, COMPLETED]'"
        );
    }

    /// The request shapes: each refusal names the member and the rule it broke.
    #[tokio::test]
    async fn request_shapes_are_checked() {
        let state = state();
        let cases = [
            ("POST", "/virtualclusters", json!({ "containerProvider": { "type": "EKS", "id": "lab" }, "clientToken": "t" }),
             "Invalid parameter at 'name' failed to satisfy constraint: 'Member must not be null'"),
            ("POST", "/virtualclusters", json!({ "name": "vc", "containerProvider": { "type": "EKS", "id": "my cluster" }, "clientToken": "t" }),
             "Invalid parameter at 'containerProvider.id' failed to satisfy constraint: 'must satisfy regular expression '^[0-9A-Za-z][A-Za-z0-9\\-_]*''"),
            ("POST", "/virtualclusters", json!({ "name": "vc", "containerProvider": { "type": "ECS", "id": "lab" }, "clientToken": "t" }),
             "Invalid parameter at 'containerProvider.type' failed to satisfy constraint: 'Member must satisfy enum value set: [EKS]'"),
            ("POST", "/virtualclusters", json!({ "name": "vc", "containerProvider": { "type": "EKS", "id": "lab" }, "clientToken": "   " }),
             "Invalid parameter at 'clientToken' failed to satisfy constraint: 'must satisfy regular expression '.*\\S.*''"),
            ("POST", "/virtualclusters", json!({ "name": "vc", "containerProvider": { "type": "EKS", "id": "lab" }, "clientToken": "t", "tags": { "k": 1 } }),
             "Invalid parameter at 'tags.k' failed to satisfy constraint: 'Member must be a string'"),
            ("GET", "/virtualclusters?maxResults=x", json!(null),
             "maxResults must be an integer."),
            ("GET", "/virtualclusters?maxResults=0", json!(null),
             "maxResults must be at least 1."),
            ("GET", "/virtualclusters?eksAccessEntryIntegrated=maybe", json!(null),
             "eksAccessEntryIntegrated must be true or false."),
            ("GET", "/virtualclusters?createdAfter=yesterday", json!(null),
             "Invalid value for createdAfter: yesterday"),
            ("GET", "/virtualclusters?nextToken=***", json!(null),
             "Invalid nextToken."),
        ];
        for (method, uri, body, message) in cases {
            // A GET sends no body.
            let body = if body.is_null() { String::new() } else { body.to_string() };
            let (status, code, got) = refused(&state, method, uri, &body).await;
            assert_eq!((status, code.as_str()), (400, "ValidationException"), "{uri}");
            assert_eq!(got, message, "{uri}");
        }
        // Malformed JSON is refused before any shape is read.
        let (status, code, message) = refused(&state, "POST", "/virtualclusters", "{").await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(message, "The request body is not valid JSON.");
        let (_, code, message) = refused(&state, "POST", "/virtualclusters", "[1]").await;
        assert_eq!(code, "ValidationException");
        assert_eq!(message, "The request body must be a JSON object.");
    }

    /// The patterns the model declares, as Java's `matches` reads them.
    #[test]
    fn model_patterns() {
        let non_space = r".*\S.*";
        for (pattern, text, expected) in [
            (non_space, "abc", true),
            (non_space, " ", false),
            (non_space, "a\nb", false),
            ("[0-9a-z]+", "00ab", true),
            ("[0-9a-z]+", "00AB", false),
            ("^[0-9A-Za-z][A-Za-z0-9\\-_]*", "my-Cluster9", true),
            ("^[0-9A-Za-z][A-Za-z0-9\\-_]*", "-cluster", false),
            ("[a-z0-9]([-a-z0-9]*[a-z0-9])?", "emr-data", true),
            ("[a-z0-9]([-a-z0-9]*[a-z0-9])?", "-emr", false),
            ("[a-z0-9]([-a-z0-9]*[a-z0-9])?", "a", true),
            (r"^arn:(aws[a-zA-Z0-9-]*):iam::(\d{12})?:(role((\u002F)|(\u002F[\u0021-\u007F]+\/))[\w+=,.@-]+)$",
             "arn:aws:iam::000000000000:role/EMRContainers", true),
            (r"^arn:(aws[a-zA-Z0-9-]*):iam::(\d{12})?:(role((\u002F)|(\u002F[\u0021-\u007F]+\/))[\w+=,.@-]+)$",
             "arn:aws:iam::000000000000:role/team/EMR Containers", false),
            (r"^arn:(aws[a-zA-Z0-9-]*):iam::(\d{12})?:(role((\u002F)|(\u002F[\u0021-\u007F]+\/))[\w+=,.@-]+)$",
             "arn:aws:iam::000000000000:user/EMRContainers", false),
            (r"^((?!.*-s3alias)(?!xn--.*)[a-z0-9][-a-z0-9.]*)?[a-z0-9]$", "my.logs-bucket", true),
            (r"^((?!.*-s3alias)(?!xn--.*)[a-z0-9][-a-z0-9.]*)?[a-z0-9]$", "logs-s3alias", false),
            (r"^((?!.*-s3alias)(?!xn--.*)[a-z0-9][-a-z0-9.]*)?[a-z0-9]$", "bucket.", false),
            (r"^\d+(\.\d+)?[KMG][Bb]?$", "2.5GB", true),
            (r"^\d+(\.\d+)?[KMG][Bb]?$", "2G", true),
            (r"^\d+(\.\d+)?[KMG][Bb]?$", "2T", false),
            ("^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$", "kube-1", true),
            ("[\\.\\-_/A-Za-z0-9]+|\\$\\{[a-zA-Z]\\w*\\}", "${role}", true),
            (r"(^arn:(aws[a-zA-Z0-9-]*):iam::(\d{12})?:(role((\u002F)|(\u002F[\u0021-\u007F]+\/))[\w+=,.@-]+)$)|([.\-_\#A-Za-z0-9\$\{\}]+)",
             "arn:aws:iam::000000000000:role/EMRContainers", true),
            (r"(^arn:(aws[a-zA-Z0-9-]*):iam::(\d{12})?:(role((\u002F)|(\u002F[\u0021-\u007F]+\/))[\w+=,.@-]+)$)|([.\-_\#A-Za-z0-9\$\{\}]+)",
             "${iamRole}", true),
            (r"(^arn:(aws[a-zA-Z0-9-]*):iam::(\d{12})?:(role((\u002F)|(\u002F[\u0021-\u007F]+\/))[\w+=,.@-]+)$)|([.\-_\#A-Za-z0-9\$\{\}]+)",
             "arn:aws:iam::000000000000:role/${name}", false),
            ("[\\.\\-_/A-Za-z0-9]+|\\$\\{[a-zA-Z]\\w*\\}", "emr-7.1.0", true),
            ("[\\.\\-_/A-Za-z0-9]+|\\$\\{[a-zA-Z]\\w*\\}", "emr 7", false),
            ("^(arn:(aws[a-zA-Z0-9-]*):kms:.+:(\\d{12})?:key\\/[(0-9a-zA-Z)-?]+|\\$\\{[a-zA-Z]\\w*\\})$",
             "arn:aws:kms:us-east-1:000000000000:key/1234abcd-12ab-34cd-56ef-1234567890ab", true),
            ("^(arn:(aws[a-zA-Z0-9-]*):kms:.+:(\\d{12})?:key\\/[(0-9a-zA-Z)-?]+|\\$\\{[a-zA-Z]\\w*\\})$",
             "arn:aws:kms:us-east-1:000000000000:alias/key", false),
            ("^arn:(aws[a-zA-Z0-9-]*):emr-containers:.+:(\\d{12}):/virtualclusters/.+$",
             "arn:aws:emr-containers:us-east-1:000000000000:/virtualclusters/00ab", true),
            ("^arn:(aws[a-zA-Z0-9-]*):emr-containers:.+:(\\d{12}):/virtualclusters/.+$",
             "arn:aws:emr-containers:us-east-1:000000000000:/jobtemplates/00ab", false),
            ("^arn:(aws[a-zA-Z0-9-]*):acm:.+:(\\d{12}):certificate/.+$",
             "arn:aws:acm:us-east-1:000000000000:certificate/abc", true),
            ("^arn:(aws[a-zA-Z0-9-]*):secretsmanager:.+:(\\d{12}):secret:[0-9a-zA-Z/_+=.@-]+$",
             "arn:aws:secretsmanager:us-east-1:000000000000:secret:redis-AbCd", true),
            ("^arn:(aws[a-zA-Z0-9-]*):sso:::instance/ssoins-[0-9a-zA-Z/\\\\-_]+",
             "arn:aws:sso:::instance/ssoins-0123456789abcdef", true),
            ("^arn:(aws[a-zA-Z0-9-]*):sso:::application/ssoins-[0-9a-zA-Z/\\\\-_]+/apl-[0-9a-zA-Z/\\\\-_]+",
             "arn:aws:sso:::application/ssoins-0123456789abcdef/apl-0123456789abcdef", true),
            ("[\\u0020-\\uD7FF\\uE000-\\uFFFD\\uD800\\uDBFF-\\uDC00\\uDFFF\\r\\n\\t]*", "s3://bucket a", true),
            ("[\\.\\-_\\#A-Za-z0-9]+", "spark.executor.instances", true),
        ] {
            assert_eq!(pattern_ok(pattern, text), expected, "{pattern} against {text}");
        }
    }

    /// Paging: a page is a slice by id, and the token names where the next starts.
    #[tokio::test]
    async fn lists_are_paged_by_id() {
        let state = state();
        for index in 0..3 {
            cluster(&state, &format!("vc-page-{index}"), "lab").await;
        }
        let first = ok(&state, "GET", "/jobtemplates?maxResults=1", "").await;
        assert_eq!(first["templates"], json!([]));
        let first = ok(&state, "GET", "/virtualclusters?maxResults=2", "").await;
        assert_eq!(first["virtualClusters"].as_array().unwrap().len(), 2);
        let token = first["nextToken"].as_str().unwrap().to_owned();
        let second = ok(&state, "GET", &format!("/virtualclusters?maxResults=2&nextToken={token}"), "").await;
        let second_items = second["virtualClusters"].as_array().unwrap();
        assert_eq!(second_items.len(), 1);
        assert!(second.get("nextToken").is_none());
        assert_ne!(first["virtualClusters"][0]["id"], second_items[0]["id"]);
        let (_, code, message) =
            refused(&state, "GET", "/virtualclusters?nextToken=bm90LWEtdG9rZW4", "").await;
        assert_eq!((code.as_str(), message.as_str()), ("ValidationException", "Invalid nextToken."));
    }

    /// Must not break: a finished job run never changes state, whatever is done to it
    /// or to its virtual cluster.
    #[tokio::test]
    async fn terminal_job_states_never_change() {
        for state_name in FINISHED_JOB_RUN_STATES {
            let state = state();
            let (cluster_id, cluster_arn) = cluster(&state, "vc-final", "lab").await;
            let started = run(&state, &cluster_id, "final", "token-final").await;
            let run_id = started["id"].as_str().unwrap().to_owned();
            let run_arn = format!("{cluster_arn}{JOB_RUNS}{run_id}");
            // A run reaches FAILED on a missing EKS cluster; the record is set to the state under test.
            let mut stored_run = stored(&state.job_runs, &run_arn);
            assert_eq!(stored_run["state"], COMPLETED);
            stored_run["state"] = json!(state_name);
            state.job_runs.insert(run_arn.clone(), stored_run.clone());

            let (status, code, message) =
                refused(&state, "DELETE", &format!("/virtualclusters/{cluster_id}/jobruns/{run_id}"), "").await;
            assert_eq!((status, code.as_str()), (400, "ValidationException"), "{state_name}");
            assert_eq!(
                message,
                format!("Job run {run_id} is {state_name} and can't be cancelled."),
                "{state_name}"
            );
            let described = ok(&state, "GET", &format!("/virtualclusters/{cluster_id}/jobruns/{run_id}"), "").await;
            assert_eq!(described["jobRun"]["state"], state_name, "{state_name}");

            // Cancelling again, then deleting the virtual cluster and cancelling once more.
            let again = refused(&state, "DELETE", &format!("/virtualclusters/{cluster_id}/jobruns/{run_id}"), "").await;
            assert_eq!(again.0, 400, "{state_name}");
            ok(&state, "DELETE", &format!("/virtualclusters/{cluster_id}"), "").await;
            let (status, code, _) =
                refused(&state, "DELETE", &format!("/virtualclusters/{cluster_id}/jobruns/{run_id}"), "").await;
            assert_eq!((status, code.as_str()), (400, "ValidationException"), "{state_name}");
            let listed = ok(&state, "GET", &format!("/virtualclusters/{cluster_id}/jobruns"), "").await;
            assert_eq!(listed["jobRuns"][0]["state"], state_name, "{state_name}");
            // The whole record is as it was, state, times and all.
            assert_eq!(stored(&state.job_runs, &run_arn), stored_run, "{state_name}");
        }
    }

    /// A run not yet finished is cancelled by the same call.
    #[tokio::test]
    async fn cancel_of_an_unfinished_run_cancels_it() {
        let state = state();
        let (cluster_id, cluster_arn) = cluster(&state, "vc-cancel", "lab").await;
        let started = run(&state, &cluster_id, "pending", "token-pending").await;
        let run_id = started["id"].as_str().unwrap().to_owned();
        let run_arn = format!("{cluster_arn}{JOB_RUNS}{run_id}");
        let mut pending = stored(&state.job_runs, &run_arn);
        pending["state"] = json!("CANCEL_PENDING");
        state.job_runs.insert(run_arn.clone(), pending.clone());
        let cancelled = ok(&state, "DELETE", &format!("/virtualclusters/{cluster_id}/jobruns/{run_id}"), "").await;
        assert_eq!(cancelled, json!({ "id": run_id, "virtualClusterId": cluster_id }));
        // CANCEL_PENDING stays until the driver stops, which it has not here.
        assert_eq!(stored(&state.job_runs, &run_arn), pending);

        let mut submitted = stored(&state.job_runs, &run_arn);
        submitted["state"] = json!("SUBMITTED");
        state.job_runs.insert(run_arn.clone(), submitted);
        ok(&state, "DELETE", &format!("/virtualclusters/{cluster_id}/jobruns/{run_id}"), "").await;
        let after = stored(&state.job_runs, &run_arn);
        assert_eq!(after["state"], "CANCELLED");
        assert!(after["finishedAt"].is_string());
    }

    /// Templates: a lifecycle, and a run made from a template with its parameters substituted.
    #[tokio::test]
    async fn job_template_lifecycle_and_substitution() {
        let state = state();
        let request = json!({
            "name": "etl-template",
            "clientToken": "template-token",
            "kmsKeyArn": "arn:aws:kms:us-east-1:000000000000:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "tags": { "team": "data" },
            "jobTemplateData": {
                "executionRoleArn": "${iamRole}",
                "releaseLabel": "${label}",
                "jobDriver": { "sparkSubmitJobDriver": {
                    "entryPoint": "s3://bucket/main.py",
                    "entryPointArguments": ["--date", "${runDate}", "--keep ${notDeclared}", "plain"] } },
                "parameterConfiguration": {
                    "iamRole": { "type": "STRING", "defaultValue": "arn:aws:iam::000000000000:role/default" },
                    "label": { "type": "STRING", "defaultValue": "emr-7.1.0" },
                    "runDate": { "type": "STRING" },
                    "attempts": { "type": "NUMBER", "defaultValue": "3" },
                },
                "jobTags": { "from": "template" },
            },
        });
        let made = ok(&state, "POST", "/jobtemplates", &request.to_string()).await;
        let template_id = made["id"].as_str().unwrap().to_owned();
        let template_arn = made["arn"].as_str().unwrap().to_owned();
        assert_eq!(template_arn, format!("arn:aws:emr-containers:us-east-1:000000000000:/jobtemplates/{template_id}"));
        // Idempotent by clientToken.
        let again = ok(&state, "POST", "/jobtemplates", &request.to_string()).await;
        assert_eq!(again["id"], template_id);
        let described = ok(&state, "GET", &format!("/jobtemplates/{template_id}"), "").await;
        assert_eq!(described["jobTemplate"]["name"], "etl-template");
        assert_eq!(described["jobTemplate"]["parameterConfiguration"], json!(null));
        assert_eq!(described["jobTemplate"]["jobTemplateData"]["parameterConfiguration"]["attempts"]["type"], "NUMBER");
        assert!(described["jobTemplate"].get("_clientToken").is_none());
        let listed = ok(&state, "GET", "/jobtemplates", "").await;
        assert_eq!(listed["templates"][0]["id"], template_id);

        let (cluster_id, _) = cluster(&state, "vc-template", "lab").await;
        let start = |parameters: Value| {
            json!({
                "virtualClusterId": cluster_id, "clientToken": "from-template",
                "jobTemplateId": template_id, "jobTemplateParameters": parameters,
                "tags": { "team": "platform" },
            })
            .to_string()
        };
        let (status, code, message) =
            refused(&state, "POST", &format!("/virtualclusters/{cluster_id}/jobruns"), &start(json!({ "label": "emr-7.2.0" }))).await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(message, "Job template parameter runDate requires a value.");
        let (_, code, message) =
            refused(&state, "POST", &format!("/virtualclusters/{cluster_id}/jobruns"), &start(json!({ "runDate": "2026-01-01", "attempts": "three" }))).await;
        assert_eq!((code.as_str(), message.as_str()), ("ValidationException", "Job template parameter attempts must be a number."));
        let (_, code, message) = refused(
            &state,
            "POST",
            &format!("/virtualclusters/{cluster_id}/jobruns"),
            &json!({ "virtualClusterId": cluster_id, "clientToken": "no-template", "jobTemplateId": "0000000000000000000" }).to_string(),
        ).await;
        assert_eq!((code.as_str(), message.as_str()), ("ResourceNotFoundException", "Job template 0000000000000000000 doesn't exist."));

        let started = ok(
            &state,
            "POST",
            &format!("/virtualclusters/{cluster_id}/jobruns"),
            &start(json!({ "runDate": "2026-01-01", "attempts": "2", "iamRole": "arn:aws:iam::000000000000:role/EMRContainersRole" })),
        )
        .await;
        let run_id = started["id"].as_str().unwrap().to_owned();
        let described = ok(&state, "GET", &format!("/virtualclusters/{cluster_id}/jobruns/{run_id}"), "").await;
        let job_run = &described["jobRun"];
        assert_eq!(job_run["executionRoleArn"], ROLE);
        assert_eq!(job_run["releaseLabel"], "emr-7.1.0");
        assert_eq!(job_run["jobDriver"]["sparkSubmitJobDriver"]["entryPointArguments"], json!(["--date", "2026-01-01", "--keep ${notDeclared}", "plain"]));
        // Template jobTags first, the request's own over them.
        assert_eq!(job_run["tags"], json!({ "from": "template", "team": "platform" }));
        assert_eq!(job_run["state"], "COMPLETED");

        let deleted = ok(&state, "DELETE", &format!("/jobtemplates/{template_id}"), "").await;
        assert_eq!(deleted, json!({ "id": template_id }));
        let (status, code, message) = refused(&state, "DELETE", &format!("/jobtemplates/{template_id}"), "").await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(message, format!("Job template {template_id} doesn't exist."));
        let (status, code, _) = refused(&state, "GET", &format!("/jobtemplates/{template_id}"), "").await;
        assert_eq!((status, code.as_str()), (400, "ResourceNotFoundException"));
    }

    /// A StartJobRun that names neither a role, a label nor a driver, directly or
    /// through its template, is refused in Smithy's words.
    #[tokio::test]
    async fn start_job_run_requires_the_template_members() {
        let state = state();
        let (cluster_id, _) = cluster(&state, "vc-bare", "lab").await;
        let (_, code, message) = refused(
            &state,
            "POST",
            &format!("/virtualclusters/{cluster_id}/jobruns"),
            &json!({ "virtualClusterId": cluster_id, "clientToken": "bare" }).to_string(),
        )
        .await;
        assert_eq!(code, "ValidationException");
        assert_eq!(
            message,
            "3 validation errors detected: Value null at 'executionRoleArn' failed to satisfy constraint: \
             Member must not be null; Value null at 'releaseLabel' failed to satisfy constraint: Member must \
             not be null; Value null at 'jobDriver' failed to satisfy constraint: Member must not be null"
        );
        let (_, code, message) = refused(
            &state,
            "POST",
            &format!("/virtualclusters/{cluster_id}/jobruns"),
            &json!({ "virtualClusterId": cluster_id, "clientToken": "retries",
                     "executionRoleArn": ROLE, "releaseLabel": "emr-7.1.0", "jobDriver": {},
                     "retryPolicyConfiguration": { "maxAttempts": 0 } })
                .to_string(),
        )
        .await;
        assert_eq!((code.as_str(), message.as_str()), ("ValidationException", INVALID_MAX_ATTEMPTS));
    }

    /// Managed endpoints: a lifecycle with session credentials.
    #[tokio::test]
    async fn managed_endpoint_lifecycle() {
        let state = state();
        let (cluster_id, _) = cluster(&state, "vc-endpoint", "lab").await;
        let request = json!({
            "name": "jupyter",
            "virtualClusterId": cluster_id, "clientToken": "endpoint-token", "type": "JUPYTER_KERNEL",
            "releaseLabel": "emr-7.1.0", "executionRoleArn": ROLE,
            "configurationOverrides": { "monitoringConfiguration": {
                "s3MonitoringConfiguration": { "logUri": "s3://my.logs-bucket/logs/" } } },
            "tags": { "team": "data" },
        });
        let made = ok(&state, "POST", &format!("/virtualclusters/{cluster_id}/endpoints"), &request.to_string()).await;
        let endpoint_id = made["id"].as_str().unwrap().to_owned();
        assert_eq!(endpoint_id.len(), ENDPOINT_ID_LENGTH);
        assert_eq!(made["arn"].as_str().unwrap(), format!("arn:aws:emr-containers:us-east-1:000000000000:/virtualclusters/{cluster_id}/endpoints/{endpoint_id}"));
        // Active at once: no gateway runs.
        let described = ok(&state, "GET", &format!("/virtualclusters/{cluster_id}/endpoints/{endpoint_id}"), "").await;
        assert_eq!(described["endpoint"]["state"], "ACTIVE");
        assert_eq!(described["endpoint"]["type"], "JUPYTER_KERNEL");
        let again = ok(&state, "POST", &format!("/virtualclusters/{cluster_id}/endpoints"), &request.to_string()).await;
        assert_eq!(again["id"], endpoint_id);
        let listed = ok(&state, "GET", &format!("/virtualclusters/{cluster_id}/endpoints?types=JUPYTER_KERNEL"), "").await;
        assert_eq!(listed["endpoints"][0]["id"], endpoint_id);
        let listed = ok(&state, "GET", &format!("/virtualclusters/{cluster_id}/endpoints?types=OTHER"), "").await;
        assert_eq!(listed["endpoints"], json!([]));

        let credentials = |overrides: Value| {
            let mut request = json!({
                "virtualClusterIdentifier": cluster_id, "endpointIdentifier": endpoint_id,
                "executionRoleArn": ROLE, "credentialType": "TOKEN" });
            if let Some(overrides) = overrides.as_object() {
                request.as_object_mut().unwrap().extend(overrides.clone());
            }
            request.to_string()
        };
        let issued = ok(
            &state,
            "POST",
            &format!("/virtualclusters/{cluster_id}/endpoints/{endpoint_id}/credentials"),
            &credentials(json!({ "durationInSeconds": 900 })),
        )
        .await;
        assert_eq!(issued["id"].as_str().unwrap().len(), JOB_RUN_ID_LENGTH);
        assert_eq!(issued["credentials"], issued["endpointCredentials"]);
        assert!(!issued["credentials"]["token"].as_str().unwrap().is_empty());
        assert!(issued["expiresAt"].as_str().unwrap().ends_with('Z'));
        let (_, code, message) = refused(
            &state,
            "POST",
            &format!("/virtualclusters/{cluster_id}/endpoints/{endpoint_id}/credentials"),
            &credentials(json!({ "credentialType": "CERTIFICATE" })),
        )
        .await;
        assert_eq!((code.as_str(), message.as_str()), ("ValidationException", "Credential type CERTIFICATE is not supported."));
        let (_, code, message) = refused(
            &state,
            "POST",
            &format!("/virtualclusters/{cluster_id}/endpoints/{endpoint_id}/credentials"),
            &credentials(json!({ "durationInSeconds": 43201 })),
        )
        .await;
        assert_eq!((code.as_str(), message.as_str()), ("ValidationException", "durationInSeconds must be between 1 and 43200."));

        let deleted = ok(&state, "DELETE", &format!("/virtualclusters/{cluster_id}/endpoints/{endpoint_id}"), "").await;
        assert_eq!(deleted, json!({ "id": endpoint_id, "virtualClusterId": cluster_id }));
        let described = ok(&state, "GET", &format!("/virtualclusters/{cluster_id}/endpoints/{endpoint_id}"), "").await;
        assert_eq!(described["endpoint"]["state"], "TERMINATED");
        ok(&state, "DELETE", &format!("/virtualclusters/{cluster_id}/endpoints/{endpoint_id}"), "").await;
        let (status, code, message) = refused(
            &state,
            "POST",
            &format!("/virtualclusters/{cluster_id}/endpoints/{endpoint_id}/credentials"),
            &credentials(json!(null)),
        )
        .await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(message, format!("Endpoint {endpoint_id} is TERMINATED and can't issue session credentials."));
        let (status, code, message) =
            refused(&state, "DELETE", &format!("/virtualclusters/{cluster_id}/endpoints/0000000000000"), "").await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(message, "Endpoint 0000000000000 doesn't exist.");
    }

    /// Security configurations: a lifecycle, and the check a virtual cluster makes on one.
    #[tokio::test]
    async fn security_configuration_lifecycle() {
        let state = state();
        let request = json!({
            "name": "kerberos", "clientToken": "security-token",
            "containerProvider": { "type": "EKS", "id": "lab" },
            "securityConfigurationData": {
                "authorizationConfiguration": { "lakeFormationConfiguration": { "instanceProfile": "laboratory" } } },
            "tags": { "team": "data" },
        });
        let made = ok(&state, "POST", "/securityconfigurations", &request.to_string()).await;
        let id = made["id"].as_str().unwrap().to_owned();
        assert_eq!(made["arn"].as_str().unwrap(), format!("arn:aws:emr-containers:us-east-1:000000000000:/securityconfigurations/{id}"));
        let again = ok(&state, "POST", "/securityconfigurations", &request.to_string()).await;
        assert_eq!(again["id"], id);
        let described = ok(&state, "GET", &format!("/securityconfigurations/{id}"), "").await;
        assert_eq!(described["securityConfiguration"]["name"], "kerberos");
        assert_eq!(
            described["securityConfiguration"]["securityConfigurationData"]["authorizationConfiguration"]
                ["lakeFormationConfiguration"]["instanceProfile"],
            "laboratory"
        );
        let listed = ok(&state, "GET", "/securityconfigurations", "").await;
        assert_eq!(listed["securityConfigurations"][0]["id"], id);

        cluster(&state, "vc-secured", "lab").await;
        ok(
            &state,
            "POST",
            "/securityconfigurations",
            &json!({ "name": "late", "clientToken": "late-token",
                     "securityConfigurationData": { "authenticationConfiguration": { "iamConfiguration": {} } } })
                .to_string(),
        )
        .await;
        // A virtual cluster names a security configuration that exists.
        let made = ok(
            &state,
            "POST",
            "/virtualclusters",
            &json!({ "name": "vc-secured-2", "clientToken": "vc-secured-2",
                     "containerProvider": { "type": "EKS", "id": "lab" }, "securityConfigurationId": id,
                     "sessionEnabled": true, "tags": { "a": "1" } })
                .to_string(),
        )
        .await;
        assert_eq!(made["name"], "vc-secured-2");
        let (status, code, message) = refused(
            &state,
            "POST",
            "/virtualclusters",
            &json!({ "name": "vc-secured-3", "clientToken": "vc-secured-3",
                     "containerProvider": { "type": "EKS", "id": "lab" }, "securityConfigurationId": "0000000000000000000" })
                .to_string(),
        )
        .await;
        assert_eq!((status, code.as_str()), (400, "ResourceNotFoundException"));
        assert_eq!(message, "Security configuration 0000000000000000000 doesn't exist.");

        let deleted = ok(&state, "DELETE", &format!("/securityconfigurations/{id}"), "").await;
        assert_eq!(deleted, json!({ "id": id }));
        let (status, code, message) = refused(&state, "DELETE", &format!("/securityconfigurations/{id}"), "").await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(message, format!("Security configuration {id} doesn't exist."));
    }

    /// Tags on `/tags/{arn}`: listed, added, removed, and refused on an inactive resource.
    #[tokio::test]
    async fn tags_lifecycle() {
        let state = state();
        let (cluster_id, cluster_arn) = cluster(&state, "vc-tags", "lab").await;
        let run_made = run(&state, &cluster_id, "tagged", "token-tags").await;
        let run_arn = run_made["arn"].as_str().unwrap().to_owned();
        // A client sends the ARN percent-encoded.
        let encoded = |arn: &str| arn.replace(':', "%3A").replace('/', "%2F");

        let listed = ok(&state, "GET", &format!("/tags/{}", encoded(&cluster_arn)), "").await;
        assert_eq!(listed, json!({ "tags": { "team": "data" } }));
        let (status, body) = call(
            &state,
            "POST",
            &format!("/tags/{cluster_arn}"),
            r#"{"tags":{"owner":"platform","team":"ml"}}"#,
        )
        .await;
        assert_eq!((status, body), (200, Value::Null));
        let listed = ok(&state, "GET", &format!("/tags/{cluster_arn}"), "").await;
        assert_eq!(listed, json!({ "tags": { "owner": "platform", "team": "ml" } }));
        // The record itself carries them.
        let described = ok(&state, "GET", &format!("/virtualclusters/{cluster_id}"), "").await;
        assert_eq!(described["virtualCluster"]["tags"]["owner"], "platform");

        let (status, body) = call(&state, "DELETE", &format!("/tags/{cluster_arn}?tagKeys=team"), "").await;
        assert_eq!((status, body), (200, Value::Null));
        let listed = ok(&state, "GET", &format!("/tags/{cluster_arn}"), "").await;
        assert_eq!(listed, json!({ "tags": { "owner": "platform" } }));

        // A finished job run can be read but not tagged.
        let listed = ok(&state, "GET", &format!("/tags/{}", encoded(&run_arn)), "").await;
        assert_eq!(listed, json!({ "tags": {} }));
        let (status, code, message) = refused(
            &state,
            "POST",
            &format!("/tags/{run_arn}"),
            r#"{"tags":{"a":"b"}}"#,
        )
        .await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(message, format!("Resource {run_arn} is COMPLETED and can't be tagged."));

        // Strict payloads.
        let (status, code, message) = refused(&state, "POST", &format!("/tags/{cluster_arn}"), "{}").await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(message, "1 validation error detected: Value null at 'tags' failed to satisfy constraint: Member must not be null");
        let (_, code, message) = refused(&state, "POST", &format!("/tags/{cluster_arn}"), r#"{"tags":[["k","v"]]}"#).await;
        assert_eq!((code.as_str(), message.as_str()), ("ValidationException", "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member must be a map"));
        let (_, code, message) = refused(&state, "POST", &format!("/tags/{cluster_arn}"), r#"{"tags":{"k":1}}"#).await;
        assert_eq!((code.as_str(), message.as_str()), ("ValidationException", "1 validation error detected: Tag values at 'tags' must be strings"));
        let (_, code, message) = refused(&state, "DELETE", &format!("/tags/{cluster_arn}"), "").await;
        assert_eq!((code.as_str(), message.as_str()), ("ValidationException", "1 validation error detected: Value null at 'tagKeys' failed to satisfy constraint: Member must not be null"));

        // An ARN of another region, or naming nothing, is not found.
        let elsewhere = cluster_arn.replace("us-east-1", "eu-west-1");
        let (status, code, message) = refused(&state, "GET", &format!("/tags/{elsewhere}"), "").await;
        assert_eq!((status, code.as_str()), (400, "ResourceNotFoundException"));
        assert_eq!(message, format!("Resource {elsewhere} doesn't exist."));
        let nothing = format!("arn:aws:emr-containers:us-east-1:000000000000:/virtualclusters/00000000000000000000000000");
        let (status, code, message) = refused(&state, "GET", &format!("/tags/{nothing}"), "").await;
        assert_eq!((status, code.as_str()), (400, "ResourceNotFoundException"));
        assert_eq!(message, format!("Resource {nothing} doesn't exist."));

        // A deleted virtual cluster has no tags left and takes none.
        ok(&state, "DELETE", &format!("/virtualclusters/{cluster_id}"), "").await;
        let listed = ok(&state, "GET", &format!("/tags/{cluster_arn}"), "").await;
        assert_eq!(listed, json!({ "tags": {} }));
        let (status, code, message) = refused(&state, "POST", &format!("/tags/{cluster_arn}"), r#"{"tags":{"a":"b"}}"#).await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(message, format!("Resource {cluster_arn} is TERMINATED and can't be tagged."));
    }

    /// The scheduler limits a virtual cluster declares are kept, replaced and cleared.
    #[tokio::test]
    async fn update_virtual_cluster_scheduler_configuration() {
        let state = state();
        let (id, _) = cluster(&state, "vc-scheduler", "lab").await;
        let updated = ok(
            &state,
            "PATCH",
            &format!("/virtualclusters/{id}"),
            &json!({ "clientToken": "scheduler-1", "schedulerConfiguration": { "maxConcurrentJobRuns": 5, "maxInQueueJobRuns": 10 } })
                .to_string(),
        )
        .await;
        assert_eq!(updated["virtualCluster"]["schedulerConfiguration"]["maxConcurrentJobRuns"], 5);
        assert_eq!(updated["virtualCluster"]["schedulerStatus"], json!({ "currentInQueueJobRuns": 0, "currentConcurrentJobRuns": 0 }));
        // Leaving the member out keeps the limits.
        let updated = ok(&state, "PATCH", &format!("/virtualclusters/{id}"), r#"{"clientToken":"scheduler-2"}"#).await;
        assert_eq!(updated["virtualCluster"]["schedulerConfiguration"]["maxInQueueJobRuns"], 10);
        // An empty object clears them.
        let updated = ok(
            &state,
            "PATCH",
            &format!("/virtualclusters/{id}"),
            r#"{"clientToken":"scheduler-3","schedulerConfiguration":{}}"#,
        )
        .await;
        assert!(updated["virtualCluster"].get("schedulerConfiguration").is_none());
        assert!(updated["virtualCluster"].get("schedulerStatus").is_none());
        let (status, code, message) = refused(
            &state,
            "PATCH",
            &format!("/virtualclusters/{id}"),
            &json!({ "clientToken": "scheduler-4", "schedulerConfiguration": { "maxConcurrentJobRuns": 1001 } }).to_string(),
        )
        .await;
        assert_eq!((status, code.as_str()), (400, "ValidationException"));
        assert_eq!(
            message,
            "Invalid parameter at 'schedulerConfiguration.maxConcurrentJobRuns' failed to satisfy constraint: \
             'Member must have value less than or equal to 1000'"
        );
    }
}
