//! Resource tags, shared by the services that keep them by resource name or ARN.

use std::collections::{BTreeMap, HashMap};

use serde_json::{json, Value};

use crate::persistence::PersistedDashMap;

pub type Tags = BTreeMap<String, String>;

/// Reads `[{"Key": .., "Value": ..}]`. Anything else has no tags.
pub fn from_list(list: &Value) -> Tags {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|tag| {
            let value = tag["Value"].as_str().unwrap_or_default();
            Some((tag["Key"].as_str()?.to_string(), value.to_string()))
        })
        .collect()
}

pub fn to_list(tags: &Tags) -> Value {
    tags.iter()
        .map(|(key, value)| json!({ "Key": key, "Value": value }))
        .collect()
}

/// Reads `{"key": "value"}`.
pub fn from_map(map: &Value) -> Tags {
    map.as_object()
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_string())))
        .collect()
}

/// Reads `Tags.member.N.Key` and `.Value` from an AWS Query request.
pub fn from_params(params: &HashMap<String, String>) -> Tags {
    (1..)
        .map_while(|n| {
            let key = params.get(&format!("Tags.member.{n}.Key"))?;
            let value = params.get(&format!("Tags.member.{n}.Value"));
            Some((key.clone(), value.cloned().unwrap_or_default()))
        })
        .collect()
}

pub fn names(list: &Value) -> Vec<String> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

pub fn get(store: &PersistedDashMap<Tags>, resource: &str) -> Tags {
    store
        .get(resource)
        .map(|t| t.value().clone())
        .unwrap_or_default()
}

pub fn add(store: &PersistedDashMap<Tags>, resource: &str, new: Tags) {
    let mut tags = get(store, resource);
    tags.extend(new);
    store.insert(resource.to_string(), tags);
}

pub fn remove(store: &PersistedDashMap<Tags>, resource: &str, keys: &[String]) {
    let mut tags = get(store, resource);
    tags.retain(|key, _| !keys.contains(key));
    store.insert(resource.to_string(), tags);
}
