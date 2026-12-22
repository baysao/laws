//! CloudTrail settings. Trails are stored, but no events are recorded or
//! delivered, and the bucket and key policies are not checked.

use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde_json::{json, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::PersistedDashMap;
use crate::protocol::tags::{self, Tags};

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Trail {
    pub name: String,
    pub arn: String,
    pub s3_bucket_name: String,
    pub is_multi_region: bool,
    pub is_logging: bool,
    pub home_region: String,
    /// The other settings, under the names that `DescribeTrails` uses.
    #[serde(default)]
    pub settings: Value,
    /// `EventSelectors` or `AdvancedEventSelectors`, as they were sent.
    #[serde(default)]
    pub selectors: Value,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct CloudTrailState {
    pub trails: PersistedDashMap<Trail>,
    /// Tags by trail ARN.
    pub tags: PersistedDashMap<Tags>,
}

impl CloudTrailState {
    pub fn new(db: &Option<Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            trails: PersistedDashMap::new("cloudtrail_trails", db),
            tags: PersistedDashMap::new("cloudtrail_tags", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Request handler
// ---------------------------------------------------------------------------

pub async fn handle_request(state: &CloudTrailState, target: &str, payload: &Value) -> Response {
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
                ("TrailNotFoundException", 400),
                ("TrailAlreadyExistsException", 400),
            )
            .into_response(),
    }
}

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn dispatch(state: &CloudTrailState, action: &str, payload: &Value) -> Result<Value, LawsError> {
    let _turn = crate::persistence::take_turn(&TURN);
    match action {
        "CreateTrail" => create_trail(state, payload),
        "UpdateTrail" => update_trail(state, payload),
        "DeleteTrail" => {
            let trail = find(state, payload, "Name")?;
            state.trails.remove(&trail.name);
            state.tags.remove(&trail.arn);
            Ok(json!({}))
        }
        "DescribeTrails" => describe_trails(state, payload),
        "GetTrail" => {
            let trail = find(state, payload, "Name")?;
            Ok(json!({ "Trail": trail_to_json(&trail) }))
        }
        "ListTrails" => {
            let trails: Vec<Value> = state
                .trails
                .iter()
                .map(|e| json!({ "Name": e.name, "TrailARN": e.arn, "HomeRegion": e.home_region }))
                .collect();
            Ok(json!({ "Trails": trails }))
        }
        "GetTrailStatus" => {
            let trail = find(state, payload, "Name")?;
            Ok(json!({ "IsLogging": trail.is_logging }))
        }
        "StartLogging" => set_logging(state, payload, true),
        "StopLogging" => set_logging(state, payload, false),
        "PutEventSelectors" => put_event_selectors(state, payload),
        "GetEventSelectors" => {
            let trail = find(state, payload, "TrailName")?;
            Ok(selectors_json(&trail))
        }
        "GetInsightSelectors" => {
            find(state, payload, "TrailName")?;
            Err(LawsError::Service {
                code: "InsightNotEnabledException",
                status: 400,
                message: "Insights is not enabled on this trail".to_string(),
            })
        }
        "AddTags" => {
            let id = text(payload, "ResourceId")?;
            tags::add(&state.tags, id, tags::from_list(&payload["TagsList"]));
            Ok(json!({}))
        }
        "RemoveTags" => {
            let keys: Vec<String> = tags::from_list(&payload["TagsList"]).into_keys().collect();
            tags::remove(&state.tags, text(payload, "ResourceId")?, &keys);
            Ok(json!({}))
        }
        "ListTags" => {
            let list: Vec<Value> = tags::names(&payload["ResourceIdList"])
                .iter()
                .map(|id| {
                    let tags = tags::to_list(&tags::get(&state.tags, id));
                    json!({ "ResourceId": id, "TagsList": tags })
                })
                .collect();
            Ok(json!({ "ResourceTagList": list }))
        }
        "LookupEvents" => Ok(json!({ "Events": [] })),
        _ => Err(LawsError::InvalidRequest(format!(
            "Unknown action: {action}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn text<'a>(payload: &'a Value, name: &str) -> Result<&'a str, LawsError> {
    payload[name]
        .as_str()
        .ok_or_else(|| LawsError::InvalidRequest(format!("{name} is required")))
}

/// Finds a trail by the name or the ARN in `field`.
fn find(state: &CloudTrailState, payload: &Value, field: &str) -> Result<Trail, LawsError> {
    let id = text(payload, field)?;
    let name = id.rsplit('/').next().unwrap_or(id);
    state
        .trails
        .get(name)
        .map(|t| t.value().clone())
        .filter(|t| id == name || t.arn == id)
        .ok_or_else(|| LawsError::NotFound(format!("Unknown trail: {id}")))
}

fn trail_to_json(t: &Trail) -> Value {
    let mut out = json!({
        "Name": t.name,
        "TrailARN": t.arn,
        "S3BucketName": t.s3_bucket_name,
        "IsMultiRegionTrail": t.is_multi_region,
        "HomeRegion": t.home_region,
        "HasCustomEventSelectors": !t.selectors.is_null(),
        "HasInsightSelectors": false,
        "IncludeGlobalServiceEvents": true,
        "IsOrganizationTrail": false,
        "LogFileValidationEnabled": false,
    });
    for (key, value) in t.settings.as_object().into_iter().flatten() {
        out[key] = value.clone();
    }
    out
}

/// Copies the settings in a request into the trail.
fn apply(trail: &mut Trail, payload: &Value) {
    if let Some(bucket) = payload["S3BucketName"].as_str() {
        trail.s3_bucket_name = bucket.to_string();
    }
    if let Some(on) = payload["IsMultiRegionTrail"].as_bool() {
        trail.is_multi_region = on;
    }
    if !trail.settings.is_object() {
        trail.settings = json!({});
    }
    for (sent, shown) in [
        ("S3KeyPrefix", "S3KeyPrefix"),
        ("SnsTopicName", "SnsTopicName"),
        ("IncludeGlobalServiceEvents", "IncludeGlobalServiceEvents"),
        ("EnableLogFileValidation", "LogFileValidationEnabled"),
        ("CloudWatchLogsLogGroupArn", "CloudWatchLogsLogGroupArn"),
        ("CloudWatchLogsRoleArn", "CloudWatchLogsRoleArn"),
        ("KmsKeyId", "KmsKeyId"),
        ("IsOrganizationTrail", "IsOrganizationTrail"),
    ] {
        if !payload[sent].is_null() {
            trail.settings[shown] = payload[sent].clone();
        }
    }
}

fn selectors_json(trail: &Trail) -> Value {
    let mut out = json!({ "TrailARN": trail.arn });
    if trail.selectors.is_null() {
        // Every new trail records management events
        out["EventSelectors"] = json!([{
            "ReadWriteType": "All",
            "IncludeManagementEvents": true,
            "DataResources": [],
            "ExcludeManagementEventSources": [],
        }]);
    }
    for (key, value) in trail.selectors.as_object().into_iter().flatten() {
        out[key] = value.clone();
    }
    out
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn create_trail(state: &CloudTrailState, payload: &Value) -> Result<Value, LawsError> {
    let name = text(payload, "Name")?.to_string();
    text(payload, "S3BucketName")?;
    if state.trails.contains_key(&name) {
        return Err(LawsError::AlreadyExists(format!(
            "Trail {name} already exists"
        )));
    }

    let mut trail = Trail {
        arn: format!(
            "arn:aws:cloudtrail:{}:{}:trail/{name}",
            region(),
            account_id()
        ),
        name: name.clone(),
        s3_bucket_name: String::new(),
        is_multi_region: false,
        is_logging: false,
        home_region: region().to_string(),
        settings: json!({}),
        selectors: Value::Null,
    };
    apply(&mut trail, payload);

    let body = trail_to_json(&trail);
    tags::add(
        &state.tags,
        &trail.arn,
        tags::from_list(&payload["TagsList"]),
    );
    state.trails.insert(name, trail);
    Ok(body)
}

fn update_trail(state: &CloudTrailState, payload: &Value) -> Result<Value, LawsError> {
    let mut trail = find(state, payload, "Name")?;
    apply(&mut trail, payload);
    let body = trail_to_json(&trail);
    state.trails.insert(trail.name.clone(), trail);
    Ok(body)
}

fn describe_trails(state: &CloudTrailState, payload: &Value) -> Result<Value, LawsError> {
    let wanted = tags::names(&payload["trailNameList"]);
    let list: Vec<Value> = state
        .trails
        .iter()
        .filter(|t| wanted.is_empty() || wanted.contains(&t.name) || wanted.contains(&t.arn))
        .map(|t| trail_to_json(t.value()))
        .collect();
    Ok(json!({ "trailList": list }))
}

fn set_logging(state: &CloudTrailState, payload: &Value, on: bool) -> Result<Value, LawsError> {
    let mut trail = find(state, payload, "Name")?;
    trail.is_logging = on;
    state.trails.insert(trail.name.clone(), trail);
    Ok(json!({}))
}

fn put_event_selectors(state: &CloudTrailState, payload: &Value) -> Result<Value, LawsError> {
    let mut trail = find(state, payload, "TrailName")?;
    let kind = ["AdvancedEventSelectors", "EventSelectors"]
        .into_iter()
        .find(|kind| payload[kind].as_array().is_some_and(|s| !s.is_empty()))
        .ok_or_else(|| LawsError::Service {
            code: "InvalidEventSelectorsException",
            status: 400,
            message: "Send EventSelectors or AdvancedEventSelectors".to_string(),
        })?;
    trail.selectors = json!({ kind: payload[kind] });
    let body = selectors_json(&trail);
    state.trails.insert(trail.name.clone(), trail);
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trail_keeps_its_settings_and_is_found_by_name_or_arn() {
        let state = CloudTrailState::default();
        let made = dispatch(
            &state,
            "CreateTrail",
            &json!({"Name": "t", "S3BucketName": "b", "EnableLogFileValidation": true,
                    "IsOrganizationTrail": true, "TagsList": [{"Key": "k", "Value": "v"}]}),
        )
        .unwrap();
        let arn = made["TrailARN"].clone();
        dispatch(&state, "StartLogging", &json!({"Name": arn})).unwrap();
        let status = dispatch(&state, "GetTrailStatus", &json!({"Name": "t"})).unwrap();
        assert_eq!(status["IsLogging"], true);

        let found = dispatch(&state, "DescribeTrails", &json!({"trailNameList": [arn]})).unwrap();
        assert_eq!(found["trailList"][0]["LogFileValidationEnabled"], true);
        assert_eq!(found["trailList"][0]["IsOrganizationTrail"], true);
        let tags = dispatch(&state, "ListTags", &json!({"ResourceIdList": [arn]})).unwrap();
        assert_eq!(tags["ResourceTagList"][0]["TagsList"][0]["Value"], "v");
        assert!(dispatch(&state, "GetTrail", &json!({"Name": "other"})).is_err());
    }
}
