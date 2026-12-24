//! AWS BCM Pricing Calculator: workload estimates and their usage lines.
//!
//! Pricing is synchronous against the laws `pricing` service's single mock
//! product: each usage line resolves to its unit and USD rate, the cost is
//! amount * rate, and the estimate total is the sum of its usage lines.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde_json::{json, Map, Value};

use crate::config::account_id;
use crate::error::LawsError;
use crate::persistence::PersistedDashMap;

const RATE_TYPES: [&str; 3] = [
    "BEFORE_DISCOUNTS",
    "AFTER_DISCOUNTS",
    "AFTER_DISCOUNTS_AND_COMMITMENTS",
];
const MAX_TAGS: usize = 200;
const MAX_USAGE_ENTRIES: usize = 25;

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct WorkloadEstimate {
    pub id: String,
    pub name: String,
    pub owner_account_id: String,
    pub rate_type: String,
    pub status: String,
    pub total_cost: f64,
    pub cost_currency: String,
    pub created_at: f64,
    pub expires_at: f64,
    pub rate_timestamp: f64,
    pub client_token: Option<String>,
    pub tags: BTreeMap<String, String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct WorkloadEstimateUsage {
    pub id: String,
    pub workload_estimate_id: String,
    pub key: String,
    pub service_code: String,
    pub usage_type: String,
    pub operation: String,
    pub usage_account_id: String,
    pub group: Option<String>,
    pub amount: f64,
    pub unit: String,
    pub cost: f64,
    pub currency: String,
    pub status: String,
    pub location: Option<String>,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct BcmPricingCalculatorState {
    pub estimates: PersistedDashMap<WorkloadEstimate>,
    pub usages: PersistedDashMap<WorkloadEstimateUsage>,
}

impl BcmPricingCalculatorState {
    pub fn new(db: &Option<Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            estimates: PersistedDashMap::new("bcmpricingcalculator_estimates", db),
            usages: PersistedDashMap::new("bcmpricingcalculator_usages", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn handle_request(
    state: &BcmPricingCalculatorState,
    target: &str,
    payload: &Value,
) -> Response {
    let action = target
        .strip_prefix("AWSBCMPricingCalculator.")
        .unwrap_or(target);

    let result = match action {
        "CreateWorkloadEstimate" => create_workload_estimate(state, payload),
        "BatchCreateWorkloadEstimateUsage" => batch_create_workload_estimate_usage(state, payload),
        "GetWorkloadEstimate" => get_workload_estimate(state, payload),
        "DeleteWorkloadEstimate" => delete_workload_estimate(state, payload),
        other => Err(LawsError::Service {
            code: "UnknownOperationException",
            status: 400,
            message: format!("Unknown operation: AWSBCMPricingCalculator.{other}"),
        }),
    };

    match result {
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

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn validation(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ValidationException",
        status: 400,
        message: message.into(),
    }
}

fn not_found(id: &str) -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status: 400,
        message: format!("Workload estimate {id} was not found."),
    }
}

fn conflict(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ConflictException",
        status: 400,
        message: message.into(),
    }
}

fn now_epoch() -> f64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    duration.as_secs() as f64 + duration.subsec_nanos() as f64 / 1_000_000_000.0
}

fn round_money(value: f64) -> f64 {
    (value * 100_000_000.0).round() / 100_000_000.0
}

fn text<'a>(value: &'a Value, field: &str) -> Option<&'a str> {
    value.get(field).and_then(Value::as_str)
}

fn optional_text(value: &Value, field: &str) -> Option<String> {
    value.get(field).and_then(Value::as_str).map(String::from)
}

fn string_map(value: Option<&Value>) -> BTreeMap<String, String> {
    let Some(Value::Object(map)) = value else {
        return BTreeMap::new();
    };
    map.iter()
        .map(|(key, value)| {
            let text = match value {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                other => other.to_string(),
            };
            (key.clone(), text)
        })
        .collect()
}

fn validate_name(name: &str) -> Result<(), LawsError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(validation("name is invalid."));
    }
    Ok(())
}

fn validate_token(token: Option<&str>) -> Result<(), LawsError> {
    if let Some(token) = token {
        let valid = !token.is_empty()
            && token.len() <= 64
            && token.chars().all(|c| ('!'..='~').contains(&c));
        if !valid {
            return Err(validation("clientToken is invalid."));
        }
    }
    Ok(())
}

fn validate_id(id: Option<&str>) -> Result<String, LawsError> {
    let Some(id) = id else {
        return Err(validation("identifier is invalid."));
    };
    let bytes = id.as_bytes();
    let valid = bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
            }
        });
    if !valid {
        return Err(validation("identifier is invalid."));
    }
    Ok(id.to_string())
}

fn estimate_node(estimate: &WorkloadEstimate) -> Value {
    json!({
        "id": estimate.id,
        "name": estimate.name,
        "createdAt": estimate.created_at,
        "expiresAt": estimate.expires_at,
        "rateType": estimate.rate_type,
        "rateTimestamp": estimate.rate_timestamp,
        "status": estimate.status,
        "totalCost": estimate.total_cost,
        "costCurrency": estimate.cost_currency,
    })
}

fn usage_node(usage: &WorkloadEstimateUsage) -> Value {
    let mut node = json!({
        "serviceCode": usage.service_code,
        "usageType": usage.usage_type,
        "operation": usage.operation,
        "id": usage.id,
        "usageAccountId": usage.usage_account_id,
        "quantity": {
            "unit": usage.unit,
            "amount": usage.amount,
        },
        "cost": usage.cost,
        "currency": usage.currency,
        "status": usage.status,
        "key": usage.key,
    });
    if let Some(location) = &usage.location {
        node["location"] = json!(location);
    }
    if let Some(group) = &usage.group {
        node["group"] = json!(group);
    }
    node
}

fn estimate_key(estimate_id: &str, key: &str) -> String {
    format!("{estimate_id}/{key}")
}

fn load_estimate(
    state: &BcmPricingCalculatorState,
    id: Option<&str>,
) -> Result<WorkloadEstimate, LawsError> {
    let id = validate_id(id)?;
    state
        .estimates
        .get(&id)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(&id))
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn create_workload_estimate(
    state: &BcmPricingCalculatorState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let name = text(payload, "name").ok_or_else(|| validation("name is required."))?;
    validate_name(name)?;
    let client_token = optional_text(payload, "clientToken");
    validate_token(client_token.as_deref())?;
    let requested_rate = text(payload, "rateType").unwrap_or("");
    let rate_type = if requested_rate.trim().is_empty() {
        "BEFORE_DISCOUNTS"
    } else {
        requested_rate
    };
    if !RATE_TYPES.contains(&rate_type) {
        return Err(validation("rateType is invalid."));
    }
    let tags = string_map(payload.get("tags"));
    if tags.len() > MAX_TAGS {
        return Err(validation("tags exceeds the maximum size of 200."));
    }

    if let Some(token) = client_token.as_deref() {
        let replay = state
            .estimates
            .iter()
            .find(|entry| entry.value().client_token.as_deref() == Some(token))
            .map(|entry| entry.value().clone());
        if let Some(replay) = replay {
            if replay.name != name || replay.rate_type != rate_type {
                return Err(conflict(
                    "The idempotency token was reused with different parameters.",
                ));
            }
            return Ok(estimate_node(&replay));
        }
    }

    let now = now_epoch();
    let estimate = WorkloadEstimate {
        id: uuid::Uuid::new_v4().to_string(),
        name: name.to_string(),
        owner_account_id: account_id().to_string(),
        rate_type: rate_type.to_string(),
        status: "VALID".to_string(),
        total_cost: 0.0,
        cost_currency: "USD".to_string(),
        created_at: now,
        expires_at: now + 30.0 * 86_400.0,
        rate_timestamp: now,
        client_token,
        tags,
    };
    state
        .estimates
        .insert(estimate.id.clone(), estimate.clone());
    Ok(estimate_node(&estimate))
}

fn get_workload_estimate(
    state: &BcmPricingCalculatorState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let estimate = load_estimate(state, text(payload, "identifier"))?;
    Ok(estimate_node(&estimate))
}

fn delete_workload_estimate(
    state: &BcmPricingCalculatorState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let id = validate_id(text(payload, "identifier"))?;
    state.estimates.remove(&id);
    let prefix = format!("{id}/");
    let keys: Vec<String> = state
        .usages
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.key().clone())
        .collect();
    for key in keys {
        state.usages.remove(&key);
    }
    Ok(json!({}))
}

struct UsageInput {
    service_code: String,
    usage_type: String,
    operation: String,
    key: String,
    usage_account_id: String,
    group: Option<String>,
    amount: f64,
}

struct UsageError {
    key: Option<String>,
    error_code: String,
    error_message: String,
}

struct PriceMatch {
    rate: f64,
    unit: String,
    location: Option<String>,
}

fn parse_usage(value: &Value) -> UsageInput {
    let amount = value
        .get("amount")
        .and_then(Value::as_f64)
        .unwrap_or(f64::NAN);
    UsageInput {
        service_code: text(value, "serviceCode").unwrap_or("").to_string(),
        usage_type: text(value, "usageType").unwrap_or("").to_string(),
        operation: text(value, "operation").unwrap_or("").to_string(),
        key: text(value, "key").unwrap_or("").to_string(),
        usage_account_id: text(value, "usageAccountId").unwrap_or("").to_string(),
        group: optional_text(value, "group"),
        amount,
    }
}

fn validate_usage(input: &UsageInput, has_required: bool) -> Result<(), LawsError> {
    if !has_required {
        return Err(validation("usage entry is missing a required field."));
    }
    if input.key.len() > 10 || !input.key.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(validation("key is invalid."));
    }
    let account_ok = input.usage_account_id.len() == 12
        && input.usage_account_id.chars().all(|c| c.is_ascii_digit());
    if !account_ok {
        return Err(validation("usageAccountId is invalid."));
    }
    if !input.amount.is_finite() || input.amount < 0.0 {
        return Err(validation("amount is invalid."));
    }
    Ok(())
}

fn resolve_price(input: &UsageInput) -> Result<PriceMatch, LawsError> {
    let product = crate::services::pricing::product_for(&input.service_code);
    let location = product["product"]["attributes"]["location"]
        .as_str()
        .map(String::from);
    let Some(term) = product["terms"]["OnDemand"].as_object().and_then(|m| m.values().next())
    else {
        return Err(validation(
            "Pricing data is unavailable for the supplied usage.",
        ));
    };
    let Some(dimension) = term["priceDimensions"]
        .as_object()
        .and_then(|m| m.values().next())
    else {
        return Err(validation(
            "Pricing data is unavailable for the supplied usage.",
        ));
    };
    let Some(rate) = dimension["pricePerUnit"]["USD"]
        .as_str()
        .and_then(|value| value.parse::<f64>().ok())
    else {
        return Err(validation(
            "Pricing data is unavailable for the supplied usage.",
        ));
    };
    Ok(PriceMatch {
        rate,
        unit: dimension["unit"].as_str().unwrap_or("Usage").to_string(),
        location,
    })
}

fn batch_create_workload_estimate_usage(
    state: &BcmPricingCalculatorState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let estimate_id = validate_id(text(payload, "workloadEstimateId"))?;
    let mut estimate = state
        .estimates
        .get(&estimate_id)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(&estimate_id))?;
    let client_token = optional_text(payload, "clientToken");
    validate_token(client_token.as_deref())?;
    let entries = payload
        .get("usage")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if entries.is_empty() || entries.len() > MAX_USAGE_ENTRIES {
        return Err(validation("usage must contain between 1 and 25 entries."));
    }

    let mut items = Vec::new();
    let mut errors = Vec::new();

    for entry in entries {
        let input = parse_usage(entry);
        let key_present = text(entry, "key").is_some();
        let has_required = entry.is_object()
            && key_present
            && text(entry, "serviceCode").is_some()
            && text(entry, "usageType").is_some()
            && text(entry, "operation").is_some()
            && text(entry, "usageAccountId").is_some();
        if let Err(error) = validate_usage(&input, has_required) {
            errors.push(UsageError {
                key: if key_present {
                    Some(input.key.clone())
                } else {
                    None
                },
                error_code: "BAD_REQUEST".to_string(),
                error_message: error.to_string(),
            });
            continue;
        }
        let storage_key = estimate_key(&estimate_id, &input.key);
        if state.usages.contains_key(&storage_key) {
            errors.push(UsageError {
                key: Some(input.key.clone()),
                error_code: "CONFLICT".to_string(),
                error_message: "A usage entry with this key already exists.".to_string(),
            });
            continue;
        }
        let price = match resolve_price(&input) {
            Ok(price) => price,
            Err(error) => {
                errors.push(UsageError {
                    key: Some(input.key.clone()),
                    error_code: "BAD_REQUEST".to_string(),
                    error_message: error.to_string(),
                });
                continue;
            }
        };
        let usage = WorkloadEstimateUsage {
            id: uuid::Uuid::new_v4().to_string(),
            workload_estimate_id: estimate_id.clone(),
            key: input.key.clone(),
            service_code: input.service_code.clone(),
            usage_type: input.usage_type.clone(),
            operation: input.operation.clone(),
            usage_account_id: input.usage_account_id.clone(),
            group: input.group.clone(),
            amount: input.amount,
            unit: price.unit,
            cost: round_money(input.amount * price.rate),
            currency: "USD".to_string(),
            status: "VALID".to_string(),
            location: price.location,
        };
        state.usages.insert(storage_key, usage.clone());
        items.push(usage);
    }

    // Recompute the estimate from every stored usage line, including ones
    // created by earlier batches.
    let prefix = format!("{estimate_id}/");
    let total: f64 = state
        .usages
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().cost)
        .sum();
    estimate.total_cost = round_money(total);
    estimate.status = "VALID".to_string();
    estimate.rate_timestamp = now_epoch();
    state.estimates.insert(estimate_id, estimate);

    let error_nodes: Vec<Value> = errors
        .iter()
        .map(|error| {
            let mut node = Map::new();
            if let Some(key) = &error.key {
                node.insert("key".to_string(), json!(key));
            }
            node.insert("errorCode".to_string(), json!(error.error_code));
            node.insert("errorMessage".to_string(), json!(error.error_message));
            Value::Object(node)
        })
        .collect();

    Ok(json!({
        "items": items.iter().map(usage_node).collect::<Vec<_>>(),
        "errors": error_nodes,
    }))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> BcmPricingCalculatorState {
        BcmPricingCalculatorState::new(&None)
    }

    fn create(state: &BcmPricingCalculatorState, body: Value) -> Value {
        create_workload_estimate(state, &body).unwrap()
    }

    fn uuid() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    fn usage_entry(key: &str, amount: f64) -> Value {
        json!({
            "serviceCode": "AmazonEC2",
            "usageType": "BoxUsage:t3.micro",
            "operation": "",
            "key": key,
            "usageAccountId": "000000000000",
            "amount": amount,
        })
    }

    fn batch(
        state: &BcmPricingCalculatorState,
        estimate_id: &str,
        usage: Vec<Value>,
    ) -> Result<Value, LawsError> {
        batch_create_workload_estimate_usage(
            state,
            &json!({
                "workloadEstimateId": estimate_id,
                "usage": usage,
            }),
        )
    }

    #[test]
    fn create_returns_estimate_shape_and_30_day_expiry() {
        let state = state();
        let out = create(&state, json!({"name": "demo"}));
        assert_eq!(out["name"], "demo");
        assert_eq!(out["rateType"], "BEFORE_DISCOUNTS");
        assert_eq!(out["status"], "VALID");
        assert_eq!(out["totalCost"], 0.0);
        assert_eq!(out["costCurrency"], "USD");
        assert!(out["createdAt"].is_number());
        assert!(out["expiresAt"].is_number());
        assert!(out["rateTimestamp"].is_number());
        let created = out["createdAt"].as_f64().unwrap();
        let expires = out["expiresAt"].as_f64().unwrap();
        assert!((expires - created - 30.0 * 86_400.0).abs() < 1.0);
        let id = out["id"].as_str().unwrap();
        assert_eq!(id.len(), 36);
        assert!(out.get("tags").is_none());
    }

    #[test]
    fn create_validates_name_rate_type_and_client_token() {
        let state = state();
        for body in [
            json!({}),
            json!({"name": "bad name"}),
            json!({"name": "a".repeat(65)}),
            json!({"name": "bad/name"}),
        ] {
            let err = create_workload_estimate(&state, &body).unwrap_err();
            assert_eq!(err.error_code(), "ValidationException");
        }
        let err =
            create_workload_estimate(&state, &json!({"name": "ok", "rateType": "SOMETIMES"}))
                .unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");
        for token in ["has space", ""] {
            let err = create_workload_estimate(
                &state,
                &json!({"name": "ok", "clientToken": token}),
            )
            .unwrap_err();
            assert_eq!(err.error_code(), "ValidationException");
        }
        let err = create_workload_estimate(
            &state,
            &json!({"name": "ok", "clientToken": "x".repeat(65)}),
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");
    }

    #[test]
    fn create_is_idempotent_on_client_token_and_conflicts_on_changed_params() {
        let state = state();
        let first = create(
            &state,
            json!({"name": "demo", "clientToken": "tok-1"}),
        );
        let replay = create(
            &state,
            json!({"name": "demo", "clientToken": "tok-1"}),
        );
        assert_eq!(first["id"], replay["id"]);
        let err = create_workload_estimate(
            &state,
            &json!({"name": "other", "clientToken": "tok-1"}),
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "ConflictException");
        let err = create_workload_estimate(
            &state,
            &json!({"name": "demo", "clientToken": "tok-1", "rateType": "AFTER_DISCOUNTS"}),
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "ConflictException");
        assert_eq!(state.estimates.len(), 1);
    }

    #[test]
    fn get_returns_estimate_and_rejects_unknown_or_malformed_id() {
        let state = state();
        let created = create(&state, json!({"name": "demo"}));
        let id = created["id"].as_str().unwrap();
        let fetched = get_workload_estimate(&state, &json!({"identifier": id})).unwrap();
        assert_eq!(fetched["id"], id);
        let err = get_workload_estimate(&state, &json!({"identifier": uuid()})).unwrap_err();
        assert_eq!(err.error_code(), "ResourceNotFoundException");
        let err = get_workload_estimate(&state, &json!({"identifier": "not-a-uuid"})).unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");
    }

    #[test]
    fn batch_usage_prices_lines_and_recomputes_total() {
        let state = state();
        let estimate = create(&state, json!({"name": "demo"}));
        let id = estimate["id"].as_str().unwrap();
        let out = batch(
            &state,
            id,
            vec![json!({
                "serviceCode": "AmazonEC2",
                "usageType": "BoxUsage:t3.micro",
                "operation": "",
                "key": "ec2a",
                "usageAccountId": "000000000000",
                "amount": 730,
                "group": "compute",
            })],
        )
        .unwrap();
        assert_eq!(out["errors"].as_array().unwrap().len(), 0);
        let item = &out["items"][0];
        assert_eq!(item["key"], "ec2a");
        assert_eq!(item["serviceCode"], "AmazonEC2");
        assert_eq!(item["usageType"], "BoxUsage:t3.micro");
        assert_eq!(item["operation"], "");
        assert_eq!(item["usageAccountId"], "000000000000");
        assert_eq!(item["group"], "compute");
        assert_eq!(item["quantity"]["unit"], "Hrs");
        assert_eq!(item["quantity"]["amount"], 730.0);
        assert_eq!(item["cost"], 8.468);
        assert_eq!(item["currency"], "USD");
        assert_eq!(item["status"], "VALID");
        assert!(item["location"].is_string());
        assert_eq!(item["id"].as_str().unwrap().len(), 36);

        let fetched = get_workload_estimate(&state, &json!({"identifier": id})).unwrap();
        assert_eq!(fetched["totalCost"], 8.468);
        assert!(fetched["rateTimestamp"].as_f64().unwrap() >= fetched["createdAt"].as_f64().unwrap());
    }

    #[test]
    fn usage_node_omits_group_when_absent() {
        let state = state();
        let estimate = create(&state, json!({"name": "demo"}));
        let id = estimate["id"].as_str().unwrap();
        let out = batch(&state, id, vec![usage_entry("k1", 1.0)]).unwrap();
        assert!(out["items"][0].get("group").is_none());
    }

    #[test]
    fn batch_validation_rejects_empty_and_oversized_batches() {
        let state = state();
        let estimate = create(&state, json!({"name": "demo"}));
        let id = estimate["id"].as_str().unwrap();
        let err = batch(&state, id, vec![]).unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");
        let many: Vec<Value> = (0..26).map(|n| usage_entry(&format!("k{n}"), 1.0)).collect();
        let err = batch(&state, id, many).unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");
    }

    #[test]
    fn malformed_usage_entries_become_bad_request_errors_while_valid_ones_succeed() {
        let state = state();
        let estimate = create(&state, json!({"name": "demo"}));
        let id = estimate["id"].as_str().unwrap();
        let out = batch(
            &state,
            id,
            vec![
                usage_entry("good1", 1.0),
                json!({"serviceCode": "AmazonEC2", "usageType": "u", "key": "k2", "usageAccountId": "000000000000", "amount": 1.0}),
                usage_entry("toolongkey123", 1.0),
                json!({"serviceCode": "AmazonEC2", "usageType": "u", "operation": "", "key": "bada", "usageAccountId": "12345", "amount": 1.0}),
                json!({"serviceCode": "AmazonEC2", "usageType": "u", "operation": "", "key": "neg1", "usageAccountId": "000000000000", "amount": -2.0}),
                json!({"serviceCode": "AmazonEC2", "usageType": "u", "operation": "", "key": "bad!k", "usageAccountId": "000000000000", "amount": 1.0}),
            ],
        )
        .unwrap();
        assert_eq!(out["items"].as_array().unwrap().len(), 1);
        assert_eq!(out["items"][0]["key"], "good1");
        let errors = out["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 5);
        assert!(errors.iter().all(|e| e["errorCode"] == "BAD_REQUEST"));
        let fetched = get_workload_estimate(&state, &json!({"identifier": id})).unwrap();
        assert_eq!(fetched["totalCost"], 0.0116);
    }

    #[test]
    fn duplicate_key_is_conflict_and_not_stored_twice() {
        let state = state();
        let estimate = create(&state, json!({"name": "demo"}));
        let id = estimate["id"].as_str().unwrap();
        batch(&state, id, vec![usage_entry("ec2a", 1.0)]).unwrap();
        let out = batch(&state, id, vec![usage_entry("ec2a", 2.0)]).unwrap();
        assert_eq!(out["items"].as_array().unwrap().len(), 0);
        let errors = out["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["errorCode"], "CONFLICT");
        assert_eq!(errors[0]["key"], "ec2a");
        assert_eq!(state.usages.len(), 1);
    }

    #[test]
    fn batch_against_unknown_estimate_is_not_found() {
        let state = state();
        let err = batch(&state, &uuid(), vec![usage_entry("k1", 1.0)]).unwrap_err();
        assert_eq!(err.error_code(), "ResourceNotFoundException");
    }

    #[test]
    fn delete_is_idempotent_and_removes_usage_lines() {
        let state = state();
        let estimate = create(&state, json!({"name": "demo"}));
        let id = estimate["id"].as_str().unwrap();
        batch(&state, id, vec![usage_entry("k1", 1.0)]).unwrap();
        assert_eq!(state.usages.len(), 1);
        delete_workload_estimate(&state, &json!({"identifier": id})).unwrap();
        assert_eq!(state.estimates.len(), 0);
        assert_eq!(state.usages.len(), 0);
        // Idempotent delete of an absent valid UUID still succeeds.
        delete_workload_estimate(&state, &json!({"identifier": &uuid()})).unwrap();
        let err = delete_workload_estimate(&state, &json!({"identifier": "nope"})).unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");
    }

    #[test]
    fn tags_are_stored_with_a_200_entry_cap() {
        let state = state();
        let many: Map<String, Value> = (0..201)
            .map(|n| (format!("k{n}"), json!("v")))
            .collect();
        let err = create_workload_estimate(
            &state,
            &json!({"name": "demo", "tags": Value::Object(many)}),
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");

        let hundred: Map<String, Value> = (0..200)
            .map(|n| (format!("k{n}"), json!(n)))
            .collect();
        let out = create(
            &state,
            json!({"name": "demo", "tags": Value::Object(hundred)}),
        );
        let stored = state
            .estimates
            .get(out["id"].as_str().unwrap())
            .unwrap()
            .value()
            .clone();
        assert_eq!(stored.tags.len(), 200);
        assert_eq!(stored.tags["k0"], "0");
    }

    #[test]
    fn dispatch_unknown_operation_is_unknown_operation_exception() {
        let state = state();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let response = runtime.block_on(handle_request(
            &state,
            "AWSBCMPricingCalculator.NoSuchOperation",
            &json!({}),
        ));
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let payload = runtime.block_on(async move {
            axum::body::to_bytes(response.into_body(), 4096).await.unwrap()
        });
        assert!(String::from_utf8_lossy(&payload).contains("UnknownOperationException"));
    }

    #[test]
    fn pricing_product_for_exposes_the_shared_mock_rate() {
        let product = crate::services::pricing::product_for("AmazonEC2");
        assert_eq!(product["product"]["attributes"]["servicecode"], "AmazonEC2");
        let term = product["terms"]["OnDemand"].as_object().unwrap();
        let dimension = term
            .values()
            .next()
            .unwrap()["priceDimensions"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap();
        assert_eq!(dimension["unit"], "Hrs");
        assert_eq!(dimension["pricePerUnit"]["USD"], "0.0116");
    }
}
