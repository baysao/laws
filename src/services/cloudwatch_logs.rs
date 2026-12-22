//! CloudWatch Logs.
//!
//! Not supported: filter patterns in searches, which are refused, and deleting
//! events after the retention period. Metric filters are stored but produce no
//! metrics.

use crate::persistence::PersistedDashMap;
use axum::{
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::protocol::tags::{self, Tags};

/// The most events in one answer.
const MAX_EVENTS: usize = 10_000;

/// The retention periods that AWS accepts, in days.
const RETENTION_DAYS: [i64; 23] = [
    1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922,
    3288, 3653, 0,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEvent {
    pub timestamp: i64,
    pub message: String,
    #[serde(rename = "ingestionTime")]
    pub ingestion_time: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogStream {
    pub name: String,
    pub events: Vec<LogEvent>,
    #[serde(rename = "creationTime")]
    pub creation_time: i64,
    #[serde(rename = "firstEventTimestamp")]
    pub first_event_timestamp: Option<i64>,
    #[serde(rename = "lastEventTimestamp")]
    pub last_event_timestamp: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogGroup {
    pub name: String,
    pub streams: HashMap<String, LogStream>,
    #[serde(rename = "creationTime")]
    pub creation_time: i64,
    /// Without the `:*` that some answers add.
    pub arn: String,
    #[serde(default)]
    pub retention_days: Option<i64>,
    #[serde(default)]
    pub kms_key_id: Option<String>,
    #[serde(default)]
    pub class: Option<String>,
    /// Metric filters by name.
    #[serde(default)]
    pub filters: BTreeMap<String, Value>,
}

#[derive(Default)]
pub struct CloudWatchLogsState {
    pub log_groups: Arc<PersistedDashMap<LogGroup>>,
    /// Tags by log group ARN.
    pub tags: PersistedDashMap<Tags>,
}

impl CloudWatchLogsState {
    pub fn new(db: &Option<std::sync::Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            log_groups: std::sync::Arc::new(PersistedDashMap::new(
                "cloudwatch_logs_log_groups",
                db,
            )),
            tags: PersistedDashMap::new("cloudwatch_logs_tags", db),
        }
    }

    /// Changes the settings of a log group and saves them.
    fn change(&self, name: &str, change: impl FnOnce(&mut LogGroup)) -> Result<(), LawsError> {
        let mut group = self
            .log_groups
            .get(name)
            .map(|g| g.value().clone())
            .ok_or_else(|| no_group(name))?;
        change(&mut group);
        self.log_groups.insert(name.to_string(), group);
        Ok(())
    }
}

pub fn router(state: Arc<CloudWatchLogsState>) -> Router {
    Router::new()
        .route("/", post(handle_action))
        .with_state(state)
}

pub async fn handle_request(
    state: &CloudWatchLogsState,
    target: &str,
    payload: &Value,
) -> Response {
    let action = target.strip_prefix("Logs_20140328.").unwrap_or(target);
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
                ("ResourceAlreadyExistsException", 400),
            )
            .into_response(),
    }
}

async fn handle_action(
    State(state): State<Arc<CloudWatchLogsState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let target = headers
        .get("X-Amz-Target")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let payload: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    handle_request(&state, target, &payload).await
}

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn dispatch(
    state: &CloudWatchLogsState,
    action: &str,
    payload: &Value,
) -> Result<Value, LawsError> {
    let _turn = crate::persistence::take_turn(&TURN);
    match action {
        "CreateLogGroup" => create_log_group(state, payload),
        "DeleteLogGroup" => {
            let name = text(payload, "logGroupName")?;
            let (_, group) = state
                .log_groups
                .remove(name)
                .ok_or_else(|| no_group(name))?;
            state.tags.remove(&group.arn);
            Ok(json!({}))
        }
        "DescribeLogGroups" => Ok(describe_log_groups(state, payload)),
        "PutRetentionPolicy" => {
            let days = payload["retentionInDays"].as_i64().unwrap_or_default();
            if days == 0 || !RETENTION_DAYS.contains(&days) {
                return Err(invalid(format!("Invalid retentionInDays: {days}")));
            }
            let name = text(payload, "logGroupName")?;
            state.change(name, |g| g.retention_days = Some(days))?;
            Ok(json!({}))
        }
        "DeleteRetentionPolicy" => {
            let name = text(payload, "logGroupName")?;
            state.change(name, |g| g.retention_days = None)?;
            Ok(json!({}))
        }
        "AssociateKmsKey" => {
            let key = text(payload, "kmsKeyId")?.to_string();
            let name = text(payload, "logGroupName")?;
            state.change(name, |g| g.kms_key_id = Some(key))?;
            Ok(json!({}))
        }
        "DisassociateKmsKey" => {
            let name = text(payload, "logGroupName")?;
            state.change(name, |g| g.kms_key_id = None)?;
            Ok(json!({}))
        }
        "PutMetricFilter" => put_metric_filter(state, payload),
        "DescribeMetricFilters" => describe_metric_filters(state, payload),
        "DeleteMetricFilter" => {
            let filter = text(payload, "filterName")?;
            let name = text(payload, "logGroupName")?;
            let mut found = false;
            state.change(name, |g| found = g.filters.remove(filter).is_some())?;
            if !found {
                return Err(LawsError::NotFound(format!(
                    "Metric filter '{filter}' not found"
                )));
            }
            Ok(json!({}))
        }
        "TagResource" => {
            let arn = text(payload, "resourceArn")?;
            tags::add(&state.tags, arn, tags::from_map(&payload["tags"]));
            Ok(json!({}))
        }
        "UntagResource" => {
            let keys = tags::names(&payload["tagKeys"]);
            tags::remove(&state.tags, text(payload, "resourceArn")?, &keys);
            Ok(json!({}))
        }
        "ListTagsForResource" => {
            let arn = text(payload, "resourceArn")?;
            Ok(json!({ "tags": tags::get(&state.tags, arn) }))
        }
        "CreateLogStream" => create_log_stream(state, payload),
        "DeleteLogStream" => {
            let name = text(payload, "logGroupName")?;
            let stream = text(payload, "logStreamName")?;
            let mut found = false;
            state.change(name, |g| found = g.streams.remove(stream).is_some())?;
            if !found {
                return Err(no_stream(stream));
            }
            Ok(json!({}))
        }
        "DescribeLogStreams" => describe_log_streams(state, payload),
        "PutLogEvents" => put_log_events(state, payload),
        "GetLogEvents" => get_log_events(state, payload),
        "FilterLogEvents" => filter_log_events(state, payload),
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
        .ok_or_else(|| invalid(format!("{name} is required")))
}

fn invalid(message: String) -> LawsError {
    LawsError::Service {
        code: "InvalidParameterException",
        status: 400,
        message,
    }
}

fn no_group(name: &str) -> LawsError {
    LawsError::NotFound(format!("Log group '{name}' not found"))
}

fn no_stream(name: &str) -> LawsError {
    LawsError::NotFound(format!("Log stream '{name}' not found"))
}

/// The log group that a request names, by name or by ARN.
fn group_name(payload: &Value) -> Result<&str, LawsError> {
    if let Some(name) = payload["logGroupName"].as_str() {
        return Ok(name);
    }
    let id = text(payload, "logGroupIdentifier")?;
    let name = id.split_once(":log-group:").map_or(id, |(_, name)| name);
    Ok(name.trim_end_matches(":*"))
}

/// Tokens are the position of the next item, after an optional direction.
fn position(payload: &Value) -> Result<Option<usize>, LawsError> {
    payload["nextToken"]
        .as_str()
        .map(|token| {
            let number = token.rsplit('/').next().unwrap_or(token);
            number
                .parse()
                .map_err(|_| invalid("The specified nextToken is invalid.".to_string()))
        })
        .transpose()
}

fn limit(payload: &Value) -> usize {
    payload["limit"]
        .as_u64()
        .map_or(MAX_EVENTS, |n| (n as usize).clamp(1, MAX_EVENTS))
}

// ---------------------------------------------------------------------------
// Log groups
// ---------------------------------------------------------------------------

fn create_log_group(state: &CloudWatchLogsState, payload: &Value) -> Result<Value, LawsError> {
    let name = text(payload, "logGroupName")?;
    if state.log_groups.contains_key(name) {
        return Err(LawsError::AlreadyExists(format!(
            "Log group '{name}' already exists"
        )));
    }

    let group = LogGroup {
        name: name.to_string(),
        streams: HashMap::new(),
        creation_time: chrono::Utc::now().timestamp_millis(),
        arn: format!(
            "arn:aws:logs:{}:{}:log-group:{name}",
            region(),
            account_id()
        ),
        retention_days: None,
        kms_key_id: payload["kmsKeyId"].as_str().map(String::from),
        class: payload["logGroupClass"].as_str().map(String::from),
        filters: BTreeMap::new(),
    };
    tags::add(&state.tags, &group.arn, tags::from_map(&payload["tags"]));
    state.log_groups.insert(name.to_string(), group);
    Ok(json!({}))
}

fn describe_log_groups(state: &CloudWatchLogsState, payload: &Value) -> Value {
    let prefix = payload["logGroupNamePrefix"].as_str().unwrap_or_default();
    let pattern = payload["logGroupNamePattern"].as_str().unwrap_or_default();
    let mut groups: Vec<LogGroup> = state
        .log_groups
        .iter()
        .filter(|g| g.name.starts_with(prefix) && g.name.contains(pattern))
        .map(|g| g.value().clone())
        .collect();
    groups.sort_by(|a, b| a.name.cmp(&b.name));

    let groups: Vec<Value> = groups
        .iter()
        .map(|g| {
            let mut out = json!({
                "logGroupName": g.name,
                "creationTime": g.creation_time,
                "arn": format!("{}:*", g.arn),
                "logGroupArn": g.arn,
                "storedBytes": 0,
                "metricFilterCount": g.filters.len(),
                "logGroupClass": g.class.as_deref().unwrap_or("STANDARD"),
            });
            if let Some(days) = g.retention_days {
                out["retentionInDays"] = json!(days);
            }
            if let Some(key) = &g.kms_key_id {
                out["kmsKeyId"] = json!(key);
            }
            out
        })
        .collect();
    json!({ "logGroups": groups })
}

fn put_metric_filter(state: &CloudWatchLogsState, payload: &Value) -> Result<Value, LawsError> {
    let group = text(payload, "logGroupName")?;
    let name = text(payload, "filterName")?;
    let filter = json!({
        "filterName": name,
        "logGroupName": group,
        "filterPattern": payload["filterPattern"].as_str().unwrap_or_default(),
        "metricTransformations": payload["metricTransformations"],
        "creationTime": chrono::Utc::now().timestamp_millis(),
    });
    state.change(group, |g| {
        g.filters.insert(name.to_string(), filter);
    })?;
    Ok(json!({}))
}

fn describe_metric_filters(
    state: &CloudWatchLogsState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let prefix = payload["filterNamePrefix"].as_str().unwrap_or_default();
    let wanted = payload["logGroupName"].as_str();
    if let Some(name) = wanted.filter(|name| !state.log_groups.contains_key(name)) {
        return Err(no_group(name));
    }
    let mut filters = Vec::new();
    for group in state.log_groups.iter() {
        if wanted.is_none_or(|name| name == group.name) {
            let matching = group.filters.iter().filter(|(n, _)| n.starts_with(prefix));
            filters.extend(matching.map(|(_, f)| f.clone()));
        }
    }
    Ok(json!({ "metricFilters": filters }))
}

// ---------------------------------------------------------------------------
// Log streams and events
// ---------------------------------------------------------------------------

fn create_log_stream(state: &CloudWatchLogsState, payload: &Value) -> Result<Value, LawsError> {
    let group = text(payload, "logGroupName")?;
    let name = text(payload, "logStreamName")?;
    let stream = LogStream {
        name: name.to_string(),
        events: Vec::new(),
        creation_time: chrono::Utc::now().timestamp_millis(),
        first_event_timestamp: None,
        last_event_timestamp: None,
    };
    let mut exists = false;
    state.change(group, |g| {
        exists = g.streams.contains_key(name);
        g.streams.entry(name.to_string()).or_insert(stream);
    })?;
    if exists {
        return Err(LawsError::AlreadyExists(format!(
            "Log stream '{name}' already exists"
        )));
    }
    Ok(json!({}))
}

fn describe_log_streams(state: &CloudWatchLogsState, payload: &Value) -> Result<Value, LawsError> {
    let name = group_name(payload)?;
    let prefix = payload["logStreamNamePrefix"].as_str().unwrap_or_default();
    let group = state.log_groups.get(name).ok_or_else(|| no_group(name))?;

    let mut streams: Vec<&LogStream> = group
        .streams
        .values()
        .filter(|s| s.name.starts_with(prefix))
        .collect();
    streams.sort_by(|a, b| a.name.cmp(&b.name));
    let streams: Vec<Value> = streams
        .iter()
        .map(|s| {
            let mut out = json!({
                "logStreamName": s.name,
                "creationTime": s.creation_time,
                "arn": format!("{}:log-stream:{}", group.arn, s.name),
                "storedBytes": 0,
            });
            if let Some(time) = s.first_event_timestamp {
                out["firstEventTimestamp"] = json!(time);
            }
            if let Some(time) = s.last_event_timestamp {
                out["lastEventTimestamp"] = json!(time);
            }
            out
        })
        .collect();
    Ok(json!({ "logStreams": streams }))
}

fn put_log_events(state: &CloudWatchLogsState, payload: &Value) -> Result<Value, LawsError> {
    let group_name = text(payload, "logGroupName")?;
    let stream_name = text(payload, "logStreamName")?;
    let events = payload["logEvents"]
        .as_array()
        .ok_or_else(|| invalid("logEvents is required".to_string()))?;

    let mut group = state
        .log_groups
        .get_mut(group_name)
        .ok_or_else(|| no_group(group_name))?;
    let stream = group
        .streams
        .get_mut(stream_name)
        .ok_or_else(|| no_stream(stream_name))?;

    let now = chrono::Utc::now().timestamp_millis();
    for event in events {
        let timestamp = event["timestamp"].as_i64().unwrap_or(now);
        let first = stream.first_event_timestamp.unwrap_or(timestamp);
        let last = stream.last_event_timestamp.unwrap_or(timestamp);
        stream.first_event_timestamp = Some(first.min(timestamp));
        stream.last_event_timestamp = Some(last.max(timestamp));
        stream.events.push(LogEvent {
            timestamp,
            message: event["message"].as_str().unwrap_or("").to_string(),
            ingestion_time: now,
        });
    }
    Ok(json!({ "nextSequenceToken": uuid::Uuid::new_v4().to_string() }))
}

/// Reads one stream. The end time is not included.
fn get_log_events(state: &CloudWatchLogsState, payload: &Value) -> Result<Value, LawsError> {
    let name = group_name(payload)?;
    let stream_name = text(payload, "logStreamName")?;
    let group = state.log_groups.get(name).ok_or_else(|| no_group(name))?;
    let stream = group
        .streams
        .get(stream_name)
        .ok_or_else(|| no_stream(stream_name))?;

    let start = payload["startTime"].as_i64().unwrap_or(i64::MIN);
    let end = payload["endTime"].as_i64().unwrap_or(i64::MAX);
    let mut events: Vec<&LogEvent> = stream
        .events
        .iter()
        .filter(|e| (start..end).contains(&e.timestamp))
        .collect();
    events.sort_by_key(|e| e.timestamp);

    let size = limit(payload);
    let backward = payload["nextToken"]
        .as_str()
        .is_some_and(|t| t.starts_with("b/"));
    let from_head = payload["startFromHead"].as_bool().unwrap_or(false);
    let (from, to) = match position(payload)?.map(|at| at.min(events.len())) {
        Some(at) if backward => (at.saturating_sub(size), at),
        Some(at) => (at, (at + size).min(events.len())),
        None if from_head => (0, size.min(events.len())),
        None => (events.len().saturating_sub(size), events.len()),
    };
    let page: Vec<Value> = events[from..to]
        .iter()
        .map(|e| {
            json!({
                "timestamp": e.timestamp,
                "message": e.message,
                "ingestionTime": e.ingestion_time,
            })
        })
        .collect();
    // At the end, AWS returns the token that was sent, and readers stop there
    Ok(json!({
        "events": page,
        "nextForwardToken": format!("f/{to}"),
        "nextBackwardToken": format!("b/{from}"),
    }))
}

/// Searches all streams of a group. The end time is included.
fn filter_log_events(state: &CloudWatchLogsState, payload: &Value) -> Result<Value, LawsError> {
    let name = group_name(payload)?;
    if payload["filterPattern"]
        .as_str()
        .is_some_and(|p| !p.trim().is_empty())
    {
        return Err(invalid(
            "laws does not support filterPattern in FilterLogEvents".to_string(),
        ));
    }
    let wanted = tags::names(&payload["logStreamNames"]);
    let prefix = payload["logStreamNamePrefix"].as_str().unwrap_or_default();
    let start = payload["startTime"].as_i64().unwrap_or(i64::MIN);
    let end = payload["endTime"].as_i64().unwrap_or(i64::MAX);

    let group = state.log_groups.get(name).ok_or_else(|| no_group(name))?;
    let mut events: Vec<(i64, &str, usize, &LogEvent)> = Vec::new();
    for stream in group.streams.values() {
        if !stream.name.starts_with(prefix) || !(wanted.is_empty() || wanted.contains(&stream.name))
        {
            continue;
        }
        for (index, event) in stream.events.iter().enumerate() {
            if (start..=end).contains(&event.timestamp) {
                events.push((event.timestamp, &stream.name, index, event));
            }
        }
    }
    events.sort_by_key(|(time, stream, index, _)| (*time, *stream, *index));

    let from = position(payload)?.unwrap_or(0).min(events.len());
    let to = (from + limit(payload)).min(events.len());
    let page: Vec<Value> = events[from..to]
        .iter()
        .map(|(time, stream, index, event)| {
            json!({
                "eventId": format!("{stream}/{index}"),
                "logStreamName": stream,
                "timestamp": time,
                "message": event.message,
                "ingestionTime": event.ingestion_time,
            })
        })
        .collect();
    let mut out = json!({ "events": page, "searchedLogStreams": [] });
    if to < events.len() {
        out["nextToken"] = json!(to.to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(state: &CloudWatchLogsState, action: &str, payload: Value) -> Value {
        dispatch(state, action, &payload).unwrap_or_else(|e| panic!("{action}: {e}"))
    }

    fn state_with_events(count: i64) -> CloudWatchLogsState {
        let state = CloudWatchLogsState::default();
        call(&state, "CreateLogGroup", json!({"logGroupName": "g"}));
        let id = json!({"logGroupName": "g", "logStreamName": "s"});
        call(&state, "CreateLogStream", id.clone());
        let events: Vec<Value> = (0..count)
            .map(|n| json!({"timestamp": n, "message": n.to_string()}))
            .collect();
        let mut put = id;
        put["logEvents"] = json!(events);
        call(&state, "PutLogEvents", put);
        state
    }

    #[test]
    fn a_search_includes_both_ends_and_continues_in_pages() {
        let state = state_with_events(10);
        let mut ask = json!({"logGroupName": "g", "startTime": 2, "endTime": 6, "limit": 3});
        let first = call(&state, "FilterLogEvents", ask.clone());
        assert_eq!(first["events"][0]["message"], "2");
        ask["nextToken"] = first["nextToken"].clone();
        let second = call(&state, "FilterLogEvents", ask);
        assert_eq!(second["events"].as_array().unwrap().len(), 2);
        assert_eq!(second["events"][1]["message"], "6");
        assert!(second["nextToken"].is_null());
    }

    #[test]
    fn reading_forward_ends_with_the_same_token() {
        let state = state_with_events(3);
        let mut ask = json!({"logGroupName": "g", "logStreamName": "s", "startFromHead": true});
        let first = call(&state, "GetLogEvents", ask.clone());
        assert_eq!(first["events"].as_array().unwrap().len(), 3);
        ask["nextToken"] = first["nextForwardToken"].clone();
        let second = call(&state, "GetLogEvents", ask);
        assert!(second["events"].as_array().unwrap().is_empty());
        assert_eq!(second["nextForwardToken"], first["nextForwardToken"]);
    }

    #[test]
    fn retention_accepts_only_the_periods_of_aws() {
        let state = state_with_events(0);
        let set = |days: i64| {
            let payload = json!({"logGroupName": "g", "retentionInDays": days});
            dispatch(&state, "PutRetentionPolicy", &payload)
        };
        assert!(set(2).is_err());
        assert!(set(90).is_ok());
        let groups = call(&state, "DescribeLogGroups", json!({}));
        assert_eq!(groups["logGroups"][0]["retentionInDays"], 90);
    }
}
