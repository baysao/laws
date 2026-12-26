//! Resource Groups Tagging API. Tags are stored against ARNs; nothing enumerates
//! the resources other services hold, so only ARNs written through TagResources
//! are listed back.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde_json::{json, Value};

use crate::error::LawsError;
use crate::pagination::paginate_json;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::tags::{self, Tags};

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct ResourceGroupsTaggingState {
    pub mappings: PersistedDashMap<Tags>,
}

impl ResourceGroupsTaggingState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            mappings: PersistedDashMap::new("tagging_resource_mappings", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub async fn handle_request(
    state: &ResourceGroupsTaggingState,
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
                ("InternalServiceException", 500),
                ("ResourceAlreadyExistsException", 400),
            )
            .into_response(),
    }
}

fn dispatch(
    state: &ResourceGroupsTaggingState,
    action: &str,
    payload: &Value,
) -> Result<Value, LawsError> {
    match action {
        "GetResources" => get_resources(state, payload),
        "TagResources" => tag_resources(state, payload),
        "UntagResources" => untag_resources(state, payload),
        "GetTagKeys" => get_tag_keys(state, payload),
        "GetTagValues" => get_tag_values(state, payload),
        other => Err(LawsError::Service {
            code: "InvalidParameterException",
            status: 400,
            message: format!("Operation {other} is not supported."),
        }),
    }
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn get_resources(state: &ResourceGroupsTaggingState, payload: &Value) -> Result<Value, LawsError> {
    let arn_list = string_list(&payload["ResourceARNList"]);
    if payload.get("ResourceARNList").is_some() && !(1..=100).contains(&arn_list.len()) {
        return Err(LawsError::Service {
            code: "InvalidParameterException",
            status: 400,
            message: "ResourceARNList must contain between 1 and 100 ARNs.".to_string(),
        });
    }

    let tag_filters: Vec<(String, Vec<String>)> = payload["TagFilters"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| {
            (
                f["Key"].as_str().unwrap_or_default().to_string(),
                string_list(&f["Values"]),
            )
        })
        .collect();
    let type_filters = string_list(&payload["ResourceTypeFilters"]);

    // Sorted, because pagination walks the list by offset.
    let mut arns: Vec<String> = state.mappings.iter().map(|m| m.key().clone()).collect();
    arns.sort();

    let listed: Vec<(String, Tags)> = arns
        .into_iter()
        .filter(|arn| arn_list.is_empty() || arn_list.contains(arn))
        .filter_map(|arn| state.mappings.get(&arn).map(|m| (arn, m.value().clone())))
        .filter(|(_, tags)| matches_tag_filters(tags, &tag_filters))
        .filter(|(arn, _)| matches_type_filters(arn, &type_filters))
        .collect();

    let page = paginate_json(
        payload,
        listed,
        &["ResourcesPerPage"],
        &["PaginationToken"],
        100,
    );
    let mapping_list: Vec<Value> = page
        .items
        .iter()
        .map(|(arn, tags)| json!({ "ResourceARN": arn, "Tags": tags::to_list(tags) }))
        .collect();

    Ok(json!({
        "ResourceTagMappingList": mapping_list,
        "PaginationToken": page.next_token.unwrap_or_default(),
    }))
}

fn tag_resources(state: &ResourceGroupsTaggingState, payload: &Value) -> Result<Value, LawsError> {
    let arns = string_list(&payload["ResourceARNList"]);
    let new = tags::from_map(&payload["Tags"]);
    for arn in arns {
        tags::add(&state.mappings, &arn, new.clone());
    }
    Ok(json!({ "FailedResourcesMap": {} }))
}

fn untag_resources(state: &ResourceGroupsTaggingState, payload: &Value) -> Result<Value, LawsError> {
    let arns = string_list(&payload["ResourceARNList"]);
    let keys = string_list(&payload["TagKeys"]);
    for arn in arns {
        tags::remove(&state.mappings, &arn, &keys);
    }
    Ok(json!({ "FailedResourcesMap": {} }))
}

fn get_tag_keys(state: &ResourceGroupsTaggingState, payload: &Value) -> Result<Value, LawsError> {
    let keys: BTreeSet<String> = state
        .mappings
        .iter()
        .flat_map(|m| m.value().keys().cloned().collect::<Vec<_>>())
        .collect();
    let page = paginate_json(
        payload,
        keys.into_iter().collect(),
        &["MaxResults"],
        &["PaginationToken"],
        100,
    );
    Ok(json!({
        "TagKeys": page.items,
        "PaginationToken": page.next_token.unwrap_or_default(),
    }))
}

fn get_tag_values(state: &ResourceGroupsTaggingState, payload: &Value) -> Result<Value, LawsError> {
    let key = payload["Key"].as_str().unwrap_or_default().to_string();
    let values: BTreeSet<String> = state
        .mappings
        .iter()
        .filter_map(|m| m.value().get(&key).cloned())
        .collect();
    let page = paginate_json(
        payload,
        values.into_iter().collect(),
        &["MaxResults"],
        &["PaginationToken"],
        100,
    );
    Ok(json!({
        "TagValues": page.items,
        "PaginationToken": page.next_token.unwrap_or_default(),
    }))
}

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

/// The ARNs whose tags pass every filter, in order.
pub fn tagged_arns(
    state: &ResourceGroupsTaggingState,
    filters: &[(String, Vec<String>)],
) -> Vec<String> {
    let mut arns: Vec<String> = state
        .mappings
        .iter()
        .filter(|mapping| matches_tag_filters(mapping.value(), filters))
        .map(|mapping| mapping.key().clone())
        .collect();
    arns.sort();
    arns
}

fn matches_tag_filters(tags: &Tags, filters: &[(String, Vec<String>)]) -> bool {
    filters.iter().all(|(key, values)| {
        tags.get(key)
            .is_some_and(|value| values.is_empty() || values.contains(value))
    })
}

/// `service[:resourceType]`, e.g. `sqs` or `ec2:instance`.
fn matches_type_filters(arn: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let Some((service, resource_type)) = split_arn(arn) else {
        return false;
    };
    filters.iter().any(|filter| {
        let (want_service, want_type) = match filter.split_once(':') {
            Some((service, ty)) => (service, Some(ty)),
            None => (filter.as_str(), None),
        };
        want_service.eq_ignore_ascii_case(service)
            && want_type.is_none_or(|ty| ty.eq_ignore_ascii_case(&resource_type))
    })
}

/// The ARN's service field and its resource's leading type segment.
fn split_arn(arn: &str) -> Option<(&str, String)> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    if parts.len() != 6 {
        return None;
    }
    let resource = parts[5].trim_start_matches('/');
    let ty = resource.split(['/', ':']).next().unwrap_or_default();
    Some((parts[2], ty.to_string()))
}

fn string_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> ResourceGroupsTaggingState {
        ResourceGroupsTaggingState::default()
    }

    fn tag(state: &ResourceGroupsTaggingState, arn: &str, pairs: Value) {
        dispatch(
            state,
            "TagResources",
            &json!({ "ResourceARNList": [arn], "Tags": pairs }),
        )
        .unwrap();
    }

    fn resources(state: &ResourceGroupsTaggingState, request: Value) -> Vec<String> {
        let out = dispatch(state, "GetResources", &request).unwrap();
        out["ResourceTagMappingList"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["ResourceARN"].as_str().unwrap().to_string())
            .collect()
    }

    const QUEUE: &str = "arn:aws:sqs:us-east-1:000000000000:orders";
    const TOPIC: &str = "arn:aws:sns:us-east-1:000000000000:alerts";


    #[test]
    fn tag_then_get_resources_round_trips() {
        let state = state();
        tag(&state, QUEUE, json!({ "env": "test" }));

        let out = dispatch(&state, "GetResources", &json!({})).unwrap();
        assert_eq!(out["FailedResourcesMap"], Value::Null);
        let list = out["ResourceTagMappingList"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["ResourceARN"], QUEUE);
        assert_eq!(list[0]["Tags"], json!([{ "Key": "env", "Value": "test" }]));

        assert!(resources(&state, json!({ "ResourceARNList": [TOPIC] })).is_empty());
    }

    #[test]
    fn untag_removes_only_the_named_keys() {
        let state = state();
        tag(&state, QUEUE, json!({ "env": "test", "team": "core" }));

        let out = dispatch(
            &state,
            "UntagResources",
            &json!({ "ResourceARNList": [QUEUE], "TagKeys": ["env"] }),
        )
        .unwrap();
        assert_eq!(out["FailedResourcesMap"], json!({}));

        let mapping = dispatch(&state, "GetResources", &json!({})).unwrap();
        assert_eq!(
            mapping["ResourceTagMappingList"][0]["Tags"],
            json!([{ "Key": "team", "Value": "core" }])
        );

        let keys = dispatch(&state, "GetTagKeys", &json!({})).unwrap();
        assert_eq!(keys["TagKeys"], json!(["team"]));
    }

    #[test]
    fn tag_and_type_filters_narrow_the_list() {
        let state = state();
        tag(&state, QUEUE, json!({ "env": "prod" }));
        tag(&state, TOPIC, json!({ "env": "dev" }));

        let by_tag = resources(&state, json!({ "TagFilters": [{ "Key": "env", "Values": ["prod"] }] }));
        assert_eq!(by_tag, vec![QUEUE.to_string()]);

        let by_type = resources(&state, json!({ "ResourceTypeFilters": ["sqs"] }));
        assert_eq!(by_type, vec![QUEUE.to_string()]);

        let both = resources(
            &state,
            json!({
                "TagFilters": [{ "Key": "env", "Values": ["prod"] }],
                "ResourceTypeFilters": ["sns"],
            }),
        );
        assert!(both.is_empty());
    }

    #[test]
    fn tag_keys_and_values_are_deduplicated() {
        let state = state();
        tag(&state, QUEUE, json!({ "env": "test", "team": "core" }));
        tag(&state, TOPIC, json!({ "env": "prod" }));

        let keys = dispatch(&state, "GetTagKeys", &json!({})).unwrap();
        assert_eq!(keys["TagKeys"], json!(["env", "team"]));

        let values = dispatch(&state, "GetTagValues", &json!({ "Key": "env" })).unwrap();
        assert_eq!(values["TagValues"], json!(["prod", "test"]));
    }

    #[test]
    fn over_long_arn_list_is_a_parameter_error() {
        let state = state();
        let arns: Vec<String> = (0..101).map(|n| format!("arn:aws:sqs:us-east-1:0:q{n}")).collect();
        let err = dispatch(&state, "GetResources", &json!({ "ResourceARNList": arns })).unwrap_err();
        assert_eq!(err.error_code(), "InvalidParameterException");
        assert_eq!(
            crate::protocol::status_for_error(&err).as_u16(),
            400
        );
    }

    #[test]
    fn pagination_token_walks_the_whole_set() {
        let state = state();
        for n in 0..3 {
            tag(&state, &format!("arn:aws:sqs:us-east-1:0:q{n}"), json!({ "n": "1" }));
        }

        let first = dispatch(&state, "GetResources", &json!({ "ResourcesPerPage": 2 })).unwrap();
        assert_eq!(first["ResourceTagMappingList"].as_array().unwrap().len(), 2);
        let token = first["PaginationToken"].as_str().unwrap().to_string();
        assert!(!token.is_empty());

        let second = dispatch(
            &state,
            "GetResources",
            &json!({ "ResourcesPerPage": 2, "PaginationToken": token }),
        )
        .unwrap();
        assert_eq!(second["ResourceTagMappingList"].as_array().unwrap().len(), 1);
        assert_eq!(second["PaginationToken"], "");
    }
}
