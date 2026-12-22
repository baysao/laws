use crate::persistence::PersistedDashMap;
use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Uri};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Map, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::protocol::cbor;
use crate::protocol::query::{parse_query_request, xml_error_response, xml_response};
use crate::protocol::tags::{self, Tags};

// ---------------------------------------------------------------------------
// Domain types
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct MetricDataPoint {
    pub metric_name: String,
    pub namespace: String,
    pub value: f64,
    pub unit: String,
    pub timestamp: String,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct CloudWatchState {
    /// Keyed by "{namespace}/{metric_name}"
    pub metrics: Arc<PersistedDashMap<Vec<MetricDataPoint>>>,
    /// Alarms by name, under the member names that `DescribeAlarms` uses.
    pub alarms: Arc<PersistedDashMap<Value>>,
    /// Tags by alarm ARN.
    pub tags: Arc<PersistedDashMap<Tags>>,
}

impl Default for CloudWatchState {
    fn default() -> Self {
        Self {
            metrics: Arc::new(PersistedDashMap::default()),
            alarms: Arc::new(PersistedDashMap::default()),
            tags: Arc::new(PersistedDashMap::default()),
        }
    }
}

impl CloudWatchState {
    pub fn new(db: &Option<std::sync::Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            metrics: Arc::new(PersistedDashMap::new("cloudwatch_metrics", db)),
            alarms: Arc::new(PersistedDashMap::new("cloudwatch_alarms_v2", db)),
            tags: Arc::new(PersistedDashMap::new("cloudwatch_tags", db)),
        }
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<CloudWatchState>) -> Router {
    Router::new()
        .route("/", post(handle_cloudwatch))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn metric_key(namespace: &str, metric_name: &str) -> String {
    format!("{namespace}/{metric_name}")
}

fn alarm_arn(alarm_name: &str) -> String {
    format!(
        "arn:aws:cloudwatch:{}:{}:alarm:{alarm_name}",
        region(),
        account_id()
    )
}

fn collect_indexed_params(params: &HashMap<String, String>, prefix: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut n = 1;
    loop {
        let key = format!("{prefix}.{n}");
        match params.get(&key) {
            Some(v) => {
                values.push(v.clone());
                n += 1;
            }
            None => break,
        }
    }
    values
}

/// Serves the same alarm operations to SDKs that use Smithy RPC v2 CBOR.
pub fn cbor_router(state: Arc<CloudWatchState>) -> Router {
    Router::new()
        .route(
            "/service/GraniteServiceVersion20100801/operation/{action}",
            post(handle_cbor),
        )
        .with_state(state)
}

async fn handle_cbor(
    State(state): State<Arc<CloudWatchState>>,
    Path(action): Path<String>,
    body: Bytes,
) -> Response {
    match cbor::decode(&body).and_then(|body| alarm_operation(&state, &action, &body)) {
        Ok(out) => cbor::ok(&out),
        Err(e) => cbor::error_response(&e),
    }
}

// ---------------------------------------------------------------------------
// Dispatch handler
// ---------------------------------------------------------------------------

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn handle_request(
    state: &CloudWatchState,
    headers: &HeaderMap,
    body: &Bytes,
    uri: &Uri,
) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    let req = match parse_query_request(uri, headers, body) {
        Ok(r) => r,
        Err(e) => return xml_error_response(&e),
    };

    let result = match req.action.as_str() {
        "PutMetricData" => put_metric_data(state, &req.params),
        "ListMetrics" => list_metrics(state, &req.params),
        "GetMetricData" => get_metric_data(state, &req.params),
        action => alarm_operation(state, action, &alarm_request(&req.params))
            .map(|out| xml_response(action, &members_xml(&out))),
    };

    match result {
        Ok(resp) => resp,
        Err(e) => xml_error_response(&e),
    }
}

async fn handle_cloudwatch(
    State(state): State<Arc<CloudWatchState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_request(&state, &headers, &body, &uri)
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn put_metric_data(
    state: &CloudWatchState,
    params: &HashMap<String, String>,
) -> Result<Response, LawsError> {
    let namespace = params
        .get("Namespace")
        .ok_or_else(|| LawsError::InvalidRequest("Missing Namespace".into()))?
        .clone();

    // Collect metric data members (MetricData.member.N.*)
    let mut n = 1;
    loop {
        let prefix = format!("MetricData.member.{n}");
        let metric_name_key = format!("{prefix}.MetricName");
        let metric_name = match params.get(&metric_name_key) {
            Some(v) => v.clone(),
            None => break,
        };

        let value: f64 = params
            .get(&format!("{prefix}.Value"))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0.0);

        let unit = params
            .get(&format!("{prefix}.Unit"))
            .cloned()
            .unwrap_or_else(|| "None".to_string());

        let timestamp = params
            .get(&format!("{prefix}.Timestamp"))
            .cloned()
            .unwrap_or_else(|| Utc::now().to_rfc3339());

        let data_point = MetricDataPoint {
            metric_name: metric_name.clone(),
            namespace: namespace.clone(),
            value,
            unit,
            timestamp,
        };

        let key = metric_key(&namespace, &metric_name);
        state.metrics.entry(key).or_default().push(data_point);

        n += 1;
    }

    Ok(xml_response("PutMetricData", ""))
}

fn list_metrics(
    state: &CloudWatchState,
    params: &HashMap<String, String>,
) -> Result<Response, LawsError> {
    let namespace_filter = params.get("Namespace");

    let mut members_xml = String::new();
    for entry in state.metrics.iter() {
        let points = entry.value();
        if let Some(first) = points.first() {
            if let Some(ns_filter) = namespace_filter {
                if &first.namespace != ns_filter {
                    continue;
                }
            }
            members_xml.push_str(&format!(
                r#"<member>
  <Namespace>{}</Namespace>
  <MetricName>{}</MetricName>
  <Dimensions></Dimensions>
</member>
"#,
                quick_xml::escape::escape(&first.namespace),
                quick_xml::escape::escape(&first.metric_name),
            ));
        }
    }

    let inner = format!("<Metrics>{members_xml}</Metrics>");
    Ok(xml_response("ListMetrics", &inner))
}

fn get_metric_data(
    state: &CloudWatchState,
    _params: &HashMap<String, String>,
) -> Result<Response, LawsError> {
    let mut members_xml = String::new();
    for entry in state.metrics.iter() {
        let points = entry.value();
        if let Some(first) = points.first() {
            let mut values_xml = String::new();
            let mut timestamps_xml = String::new();
            for pt in points.iter() {
                values_xml.push_str(&format!("<member>{}</member>", pt.value));
                timestamps_xml.push_str(&format!(
                    "<member>{}</member>",
                    quick_xml::escape::escape(&pt.timestamp)
                ));
            }

            members_xml.push_str(&format!(
                r#"<member>
  <Id>{}</Id>
  <Label>{}</Label>
  <Values>{values_xml}</Values>
  <Timestamps>{timestamps_xml}</Timestamps>
</member>
"#,
                quick_xml::escape::escape(&first.metric_name),
                quick_xml::escape::escape(&first.metric_name),
            ));
        }
    }

    let inner = format!("<MetricDataResults>{members_xml}</MetricDataResults>");
    Ok(xml_response("GetMetricData", &inner))
}

// ---------------------------------------------------------------------------
// Alarms: stored and shown, but never evaluated
// ---------------------------------------------------------------------------

fn text<'a>(request: &'a Value, name: &str) -> Result<&'a str, LawsError> {
    request[name].as_str().ok_or_else(|| LawsError::Service {
        code: "MissingParameter",
        status: 400,
        message: format!("The parameter {name} is required"),
    })
}

fn alarm_operation(
    state: &CloudWatchState,
    action: &str,
    request: &Value,
) -> Result<Value, LawsError> {
    match action {
        "PutMetricAlarm" => put_metric_alarm(state, request),
        "DescribeAlarms" => Ok(describe_alarms(state, request)),
        "DeleteAlarms" => {
            for name in tags::names(&request["AlarmNames"]) {
                state.alarms.remove(&name);
                state.tags.remove(&alarm_arn(&name));
            }
            Ok(json!({}))
        }
        "ListTagsForResource" => {
            let found = tags::get(&state.tags, text(request, "ResourceARN")?);
            Ok(json!({ "Tags": tags::to_list(&found) }))
        }
        "TagResource" => {
            let new = tags::from_list(&request["Tags"]);
            tags::add(&state.tags, text(request, "ResourceARN")?, new);
            Ok(json!({}))
        }
        "UntagResource" => {
            let keys = tags::names(&request["TagKeys"]);
            tags::remove(&state.tags, text(request, "ResourceARN")?, &keys);
            Ok(json!({}))
        }
        _ => Err(LawsError::Service {
            code: "UnknownOperationException",
            status: 400,
            message: format!("laws does not support {action} here"),
        }),
    }
}

fn put_metric_alarm(state: &CloudWatchState, request: &Value) -> Result<Value, LawsError> {
    let name = text(request, "AlarmName")?;
    for required in ["ComparisonOperator", "EvaluationPeriods"] {
        if request[required].is_null() {
            text(request, required)?;
        }
    }
    let arn = alarm_arn(name);
    let now = Utc::now().timestamp();

    let mut alarm = json!({
        "ActionsEnabled": true,
        "OKActions": [],
        "AlarmActions": [],
        "InsufficientDataActions": [],
        "Dimensions": [],
        "StateValue": "INSUFFICIENT_DATA",
        "StateReason": "Unchecked: Initial alarm creation",
        "StateUpdatedTimestamp": now,
    });
    let old = state.alarms.get(name).map(|a| a.value().clone());
    if let Some(old) = &old {
        for member in ["StateValue", "StateReason", "StateUpdatedTimestamp"] {
            alarm[member] = old[member].clone();
        }
    }
    for (member, value) in request.as_object().into_iter().flatten() {
        if member != "Tags" && !value.is_null() {
            alarm[member] = value.clone();
        }
    }
    alarm["AlarmArn"] = json!(arn);
    alarm["AlarmConfigurationUpdatedTimestamp"] = json!(now);

    // Tags in a request count only for a new alarm
    if old.is_none() {
        tags::add(&state.tags, &arn, tags::from_list(&request["Tags"]));
    }
    state.alarms.insert(name.to_string(), alarm);
    Ok(json!({}))
}

fn describe_alarms(state: &CloudWatchState, request: &Value) -> Value {
    let names = tags::names(&request["AlarmNames"]);
    let prefix = request["AlarmNamePrefix"].as_str().unwrap_or_default();
    let wanted_state = request["StateValue"].as_str();
    let mut found: Vec<(String, Value)> = state
        .alarms
        .iter()
        .map(|a| (a.key().clone(), a.value().clone()))
        .filter(|(name, alarm)| {
            (names.is_empty() || names.contains(name))
                && name.starts_with(prefix)
                && wanted_state.is_none_or(|s| alarm["StateValue"] == s)
        })
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0));
    let alarms: Vec<Value> = found.into_iter().map(|(_, alarm)| alarm).collect();
    json!({ "MetricAlarms": alarms, "CompositeAlarms": [] })
}

/// Turns the flat parameters of an AWS Query request into the same JSON that a
/// CBOR request gives.
fn alarm_request(params: &HashMap<String, String>) -> Value {
    let mut out = Map::new();
    for (name, value) in params.iter().filter(|(name, _)| !name.contains('.')) {
        let value = match name.as_str() {
            "Threshold" | "Period" | "EvaluationPeriods" | "DatapointsToAlarm" => value
                .parse::<i64>()
                .map(Value::from)
                .or_else(|_| value.parse::<f64>().map(Value::from))
                .unwrap_or(Value::Null),
            "ActionsEnabled" => Value::Bool(value == "true"),
            _ => Value::String(value.clone()),
        };
        out.insert(name.clone(), value);
    }
    for list in [
        "AlarmNames",
        "AlarmActions",
        "OKActions",
        "InsufficientDataActions",
        "TagKeys",
    ] {
        let items = collect_indexed_params(params, &format!("{list}.member"));
        if !items.is_empty() {
            out.insert(list.to_string(), json!(items));
        }
    }
    out.insert(
        "Tags".to_string(),
        tags::to_list(&tags::from_params(params)),
    );
    let dimensions: Vec<Value> = (1..)
        .map_while(|n| {
            let name = params.get(&format!("Dimensions.member.{n}.Name"))?;
            let value = params.get(&format!("Dimensions.member.{n}.Value"))?;
            Some(json!({ "Name": name, "Value": value }))
        })
        .collect();
    out.insert("Dimensions".to_string(), json!(dimensions));
    Value::Object(out)
}

/// Writes the members of a JSON object as the XML of an AWS Query answer.
fn members_xml(value: &Value) -> String {
    let mut out = String::new();
    for (name, value) in value.as_object().into_iter().flatten() {
        let content = match value {
            Value::Object(_) => members_xml(value),
            Value::Array(items) => items
                .iter()
                .map(|item| match item {
                    Value::Object(_) => format!("<member>{}</member>", members_xml(item)),
                    _ => format!("<member>{}</member>", plain_xml(item)),
                })
                .collect(),
            Value::Number(n) if name.ends_with("Timestamp") => {
                DateTime::from_timestamp(n.as_i64().unwrap_or_default(), 0)
                    .unwrap_or_default()
                    .to_rfc3339_opts(SecondsFormat::Secs, true)
            }
            _ => plain_xml(value),
        };
        out.push_str(&format!("<{name}>{content}</{name}>"));
    }
    out
}

fn plain_xml(value: &Value) -> String {
    let text = value
        .as_str()
        .map_or_else(|| value.to_string(), String::from);
    quick_xml::escape::escape(text.as_str()).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alarm_arn_format() {
        let arn = alarm_arn("cpu-high");
        assert_eq!(
            arn,
            "arn:aws:cloudwatch:us-east-1:000000000000:alarm:cpu-high"
        );
    }

    #[test]
    fn metric_key_format() {
        let key = metric_key("AWS/EC2", "CPUUtilization");
        assert_eq!(key, "AWS/EC2/CPUUtilization");
    }

    #[test]
    fn both_protocols_read_the_same_alarm() {
        let state = CloudWatchState::default();
        let sent = json!({"AlarmName": "a", "Threshold": 1.0, "EvaluationPeriods": 1,
                          "ComparisonOperator": "GreaterThanOrEqualToThreshold",
                          "AlarmActions": ["arn:x"], "TreatMissingData": "breaching",
                          "Tags": [{"Key": "k", "Value": "v"}]});
        alarm_operation(&state, "PutMetricAlarm", &sent).unwrap();

        let ask = HashMap::from([("AlarmNames.member.1".to_string(), "a".to_string())]);
        let found = alarm_operation(&state, "DescribeAlarms", &alarm_request(&ask)).unwrap();
        assert_eq!(found["MetricAlarms"][0]["TreatMissingData"], "breaching");
        assert!(found["MetricAlarms"][0]["Tags"].is_null());
        let xml = members_xml(&found);
        assert!(xml.contains("<AlarmActions><member>arn:x</member></AlarmActions>"));

        let tags = json!({"ResourceARN": alarm_arn("a")});
        let tags = alarm_operation(&state, "ListTagsForResource", &tags).unwrap();
        assert_eq!(tags["Tags"][0]["Value"], "v");
        let other = json!({"AlarmNames": ["b"]});
        assert_eq!(describe_alarms(&state, &other)["MetricAlarms"], json!([]));
    }
}
