//! AWS Marketplace (part B): Agreement, Entitlement and Metering JSON targets.
//!
//! Targets:
//! - `AWSMPCommerceService_v20200301.<Action>` (25 operations)
//! - `AWSMPEntitlementService.GetEntitlements`
//! - `AWSMPMeteringService.{BatchMeterUsage,MeterUsage,RegisterUsage,ResolveCustomer}`
//!
//! Consumes the catalog entities from the 01-30 `MarketplaceState`.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use chrono::{DateTime, Datelike, Timelike, Utc};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::marketplace::MarketplaceState;
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};

const COMPACT_REGIONS: &[&str] = &[
    "us-east-1",
    "us-iso-east-1",
    "us-isob-east-1",
    "us-isof-south-1",
    "eusc-de-east-1",
];
const ENTITLEMENT_REGIONS: &[&str] = &["us-east-1", "cn-northwest-1", "eusc-de-east-1"];
const CATALOG: &str = "AWSMarketplace";

pub struct MarketplaceAgreementState {
    pub(crate) catalog: Arc<MarketplaceState>,
    pub(crate) agreements: PersistedDashMap<Value>,
    pub(crate) agreement_requests: PersistedDashMap<Value>,
    pub(crate) cancellation_requests: PersistedDashMap<Value>,
    pub(crate) payment_requests: PersistedDashMap<Value>,
    pub(crate) billing_adjustments: PersistedDashMap<Value>,
    pub(crate) entitlements: PersistedDashMap<Value>,
    pub(crate) meter_records: PersistedDashMap<Value>,
    pub(crate) metering_client_tokens: PersistedDashMap<Value>,
    pub(crate) customer_mappings: PersistedDashMap<Value>,
    pub(crate) clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
    pub(crate) turn: Mutex<()>,
}

impl MarketplaceAgreementState {
    pub fn new(
        db: &Option<Arc<SqliteStore>>,
        catalog: Arc<MarketplaceState>,
    ) -> Self {
        Self::with_clock(db, catalog, || Utc::now())
    }

    pub fn with_clock(
        db: &Option<Arc<SqliteStore>>,
        catalog: Arc<MarketplaceState>,
        clock: impl Fn() -> DateTime<Utc> + Send + Sync + 'static,
    ) -> Self {
        Self {
            catalog,
            agreements: PersistedDashMap::new("marketplace_agreements", db),
            agreement_requests: PersistedDashMap::new("marketplace_agreement_requests", db),
            cancellation_requests: PersistedDashMap::new(
                "marketplace_cancellation_requests",
                db,
            ),
            payment_requests: PersistedDashMap::new("marketplace_payment_requests", db),
            billing_adjustments: PersistedDashMap::new("marketplace_billing_adjustments", db),
            entitlements: PersistedDashMap::new("marketplace_entitlements", db),
            meter_records: PersistedDashMap::new("marketplace_metering_records", db),
            metering_client_tokens: PersistedDashMap::new(
                "marketplace_metering_client_tokens",
                db,
            ),
            customer_mappings: PersistedDashMap::new("marketplace_metering_customers", db),
            clock: Arc::new(clock),
            turn: Mutex::new(()),
        }
    }

    fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    fn now_epoch(&self) -> f64 {
        self.now().timestamp_millis() as f64 / 1000.0
    }
}

// ---------------------------------------------------------------------------
// Errors and helpers
// ---------------------------------------------------------------------------

fn service_error(code: &'static str, status: u16, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status,
        message: message.into(),
    }
}

fn validation(message: impl Into<String>) -> LawsError {
    service_error("ValidationException", 400, message)
}

fn agreement_not_found(kind: &str, id: &str) -> LawsError {
    service_error(
        "ResourceNotFoundException",
        400,
        format!("{kind} {id} does not exist."),
    )
}

fn invalid_parameter(message: impl Into<String>) -> LawsError {
    service_error("InvalidParameterException", 400, message)
}

fn metering_error(code: &'static str, message: impl Into<String>) -> LawsError {
    service_error(code, 400, message)
}

fn compact_id(length: usize) -> String {
    let value = uuid::Uuid::new_v4().simple().to_string();
    value[..length].to_owned()
}

fn scalar_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Null => "null".to_owned(),
        _ => String::new(),
    }
}

fn opt_scalar(value: Option<&Value>) -> Option<String> {
    value
        .filter(|value| !value.is_null())
        .map(scalar_text)
}

fn number_f64(value: Option<&Value>) -> Option<f64> {
    value.and_then(|value| value.as_f64())
}

fn required_text(request: &Value, field: &str) -> Result<String, LawsError> {
    match request.get(field) {
        Some(Value::String(text)) if !text.trim().is_empty() => Ok(text.clone()),
        _ => Err(validation(format!("{field} is required."))),
    }
}

fn optional_text(request: &Value, field: &str) -> Option<String> {
    match request.get(field) {
        Some(Value::String(text)) if !text.trim().is_empty() => Some(text.clone()),
        _ => None,
    }
}

fn require_array<'a>(request: &'a Value, field: &str, required: bool) -> Result<Vec<Value>, LawsError> {
    match request.get(field) {
        None | Some(Value::Null) => {
            if required {
                Err(validation(format!("{field} is required.")))
            } else {
                Ok(Vec::new())
            }
        }
        Some(Value::Array(items)) => Ok(items.clone()),
        Some(_) => Err(validation(format!("{field} must be an array."))),
    }
}

fn json_response_10(body: Value) -> Response {
    (
        StatusCode::OK,
        [("Content-Type", "application/x-amz-json-1.0")],
        serde_json::to_string(&body).unwrap_or_default(),
    )
        .into_response()
}

fn json_response_11(body: Value) -> Response {
    (
        StatusCode::OK,
        [("Content-Type", "application/x-amz-json-1.1")],
        serde_json::to_string(&body).unwrap_or_default(),
    )
        .into_response()
}

fn stored_object(
    map: &PersistedDashMap<Value>,
    id: Option<&str>,
    kind: &str,
) -> Result<Value, LawsError> {
    let Some(id) = id.filter(|value| !value.trim().is_empty()) else {
        return Err(validation(format!("{kind} identifier is required.")));
    };
    let Some(node) = map.get(id).map(|entry| entry.value().clone()) else {
        return Err(agreement_not_found(kind, id));
    };
    if !node.is_object() {
        return Err(service_error(
            "InternalServerException",
            500,
            format!("Stored {kind} is invalid."),
        ));
    }
    Ok(node)
}

// ---------------------------------------------------------------------------
// Request dispatch
// ---------------------------------------------------------------------------

pub async fn handle_request(
    state: &MarketplaceAgreementState,
    target: &str,
    payload: &Value,
    region: &str,
) -> Response {
    let empty = Value::Object(Map::new());
    let body = if payload.is_object() { payload } else { &empty };
    if let Some(action) = target.strip_prefix("AWSMPMeteringService.") {
        return match handle_metering(state, action, body, region) {
            Ok(response) => json_response_10(response),
            Err(error) => error.into_response(),
        };
    }
    if target == "AWSMPEntitlementService.GetEntitlements" {
        return match get_entitlements(state, body, region) {
            Ok(response) => json_response_11(response),
            Err(error) => error.into_response(),
        };
    }
    let Some(action) = target.strip_prefix("AWSMPCommerceService_v20200301.") else {
        return service_error(
            "UnknownOperationException",
            400,
            format!("Operation {target} is not supported."),
        )
        .into_response();
    };
    match handle_agreement(state, action, body, region) {
        Ok(response) => json_response_10(response),
        Err(error) => error.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Agreement
// ---------------------------------------------------------------------------

fn validate_agreement_region(region: &str) -> Result<(), LawsError> {
    if COMPACT_REGIONS.contains(&region) {
        Ok(())
    } else {
        Err(validation(
            "AWS Marketplace Agreement API is available only in us-east-1, us-iso-east-1, us-isob-east-1, us-isof-south-1, and eusc-de-east-1.",
        ))
    }
}

fn handle_agreement(
    state: &MarketplaceAgreementState,
    action: &str,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    validate_agreement_region(region)?;
    match action {
        "AcceptAgreementCancellationRequest" => accept_cancellation(state, request),
        "AcceptAgreementPaymentRequest" => transition_payment(state, request, "APPROVED", None),
        "AcceptAgreementRequest" => accept_agreement_request(state, request),
        "BatchCreateBillingAdjustmentRequest" => batch_create_billing_adjustments(state, request),
        "CancelAgreement" => cancel_agreement(state, request),
        "CancelAgreementCancellationRequest" => {
            let reason = required_text(request, "cancellationReason")?;
            transition_cancellation(state, request, "CANCELLED", Some(reason))
        }
        "CancelAgreementPaymentRequest" => transition_payment(state, request, "CANCELLED", None),
        "CreateAgreementRequest" => create_agreement_request(state, request),
        "DescribeAgreement" => describe_agreement(state, request),
        "GetAgreementCancellationRequest" => get_cancellation(state, request),
        "GetAgreementEntitlements" => get_agreement_entitlements(state, request),
        "GetAgreementPaymentRequest" => get_payment(state, request),
        "GetAgreementTerms" => get_agreement_terms(state, request),
        "GetBillingAdjustmentRequest" => get_billing_adjustment(state, request),
        "ListAgreementCancellationRequests" => list_cancellations(state, request),
        "ListAgreementCharges" => list_agreement_charges(state, request),
        "ListAgreementInvoiceLineItems" => list_invoice_line_items(state, request),
        "ListAgreementPaymentRequests" => list_payments(state, request),
        "ListBillingAdjustmentRequests" => list_billing_adjustments(state, request),
        "RejectAgreementCancellationRequest" => {
            let reason = required_text(request, "rejectionReason")?;
            transition_cancellation(state, request, "REJECTED", Some(reason))
        }
        "RejectAgreementPaymentRequest" => transition_payment(state, request, "REJECTED", None),
        "SearchAgreements" => search_agreements(state, request),
        "SendAgreementCancellationRequest" => send_cancellation(state, request),
        "SendAgreementPaymentRequest" => send_payment(state, request),
        "UpdatePurchaseOrders" => update_purchase_orders(state, request),
        other => Err(service_error(
            "UnknownOperationException",
            400,
            format!("Operation {other} is not supported."),
        )),
    }
}

fn require_agreement(state: &MarketplaceAgreementState, id: Option<&str>) -> Result<Value, LawsError> {
    stored_object(&state.agreements, id, "Agreement")
}

fn proposal_id_ok(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("at-").or_else(|| value.strip_prefix("ap-")) else {
        return false;
    };
    !rest.is_empty()
        && rest
            .chars()
            .all(|character| character.is_ascii_alphanumeric())
}

fn client_token_ok(value: &str) -> bool {
    let length = value.chars().count();
    (1..=64).contains(&length)
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
}

fn create_agreement_request_response(record: &Value) -> Value {
    json!({
        "agreementRequestId": record.get("agreementRequestId").cloned().unwrap_or(Value::Null),
        "chargeSummary": {
            "currencyCode": "USD",
            "newAgreementValue": "0",
            "expectedCharges": [],
            "itemizedCharges": []
        }
    })
}

fn create_agreement_request(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let intent = required_text(request, "intent")?;
    if intent != "NEW" && intent != "AMEND" && intent != "REPLACE" {
        return Err(validation("intent must be NEW, AMEND, or REPLACE."));
    }
    let terms = require_array(request, "requestedTerms", true)?;
    if terms.is_empty() || terms.len() > 30 {
        return Err(validation(
            "requestedTerms must contain between 1 and 30 terms.",
        ));
    }
    let source = optional_text(request, "sourceAgreementIdentifier");
    let proposal = optional_text(request, "agreementProposalIdentifier");
    if intent == "NEW" && source.is_some() {
        return Err(validation(
            "sourceAgreementIdentifier must not be provided for NEW intent.",
        ));
    }
    if intent != "NEW" && source.is_none() {
        return Err(validation(
            "sourceAgreementIdentifier is required for AMEND and REPLACE intents.",
        ));
    }
    if intent != "AMEND" && proposal.is_none() {
        return Err(validation(
            "agreementProposalIdentifier is required for NEW and REPLACE intents.",
        ));
    }
    if let Some(proposal) = &proposal {
        if !proposal_id_ok(proposal) {
            return Err(validation("agreementProposalIdentifier is invalid."));
        }
    }
    if let Some(source) = &source {
        require_agreement(state, Some(source))?;
    }
    let token = optional_text(request, "clientToken");
    if let Some(token) = &token {
        if !client_token_ok(token) {
            return Err(validation("clientToken is invalid."));
        }
        for entry in state.agreement_requests.iter() {
            let existing = entry.value();
            if existing.get("clientToken").map(scalar_text).as_deref() != Some(token.as_str()) {
                continue;
            }
            let matches = existing
                .get("_idempotencyRequest")
                .is_some_and(|stored| stored == request);
            if !matches {
                return Err(validation(
                    "clientToken was already used with different parameters.",
                ));
            }
            return Ok(create_agreement_request_response(existing));
        }
    }
    let id = format!("ar-{}", compact_id(20));
    let mut record = Map::new();
    record.insert("agreementRequestId".into(), json!(id));
    record.insert("intent".into(), json!(intent));
    record.insert("requestedTerms".into(), Value::Array(terms));
    if let Some(source) = &source {
        record.insert("sourceAgreementIdentifier".into(), json!(source));
    }
    if let Some(proposal) = &proposal {
        record.insert("agreementProposalIdentifier".into(), json!(proposal));
    }
    if let Some(token) = &token {
        record.insert("clientToken".into(), json!(token));
        record.insert("_idempotencyRequest".into(), request.clone());
    }
    record.insert("createdAt".into(), json!(state.now_epoch()));
    record.insert("status".into(), json!("PENDING"));
    let record = Value::Object(record);
    state.agreement_requests.insert(id, record.clone());
    Ok(create_agreement_request_response(&record))
}

fn proposal_summary(state: &MarketplaceAgreementState, agreement_request: &Value) -> Value {
    let proposal_identifier = agreement_request
        .get("agreementProposalIdentifier")
        .filter(|value| !value.is_null())
        .map(scalar_text);
    let Some(proposal_identifier) = proposal_identifier else {
        return json!({"resources": []});
    };
    for entry in state.catalog.entities.iter() {
        let entity = entry.value();
        let entity_type = entity.get("EntityType").map(scalar_text).unwrap_or_default();
        if !entity_type.starts_with("Offer") {
            continue;
        }
        let Some(details) = entity.get("DetailsDocument") else {
            continue;
        };
        let proposal_id = opt_scalar(details.get("AgreementProposalId"));
        let proposal_identifier_camel = opt_scalar(details.get("AgreementProposalIdentifier"));
        if proposal_id.as_deref() != Some(proposal_identifier.as_str())
            && proposal_identifier_camel.as_deref() != Some(proposal_identifier.as_str())
        {
            continue;
        }
        let offer_id = opt_scalar(entity.get("EntityId"));
        let offer_set_id = opt_scalar(details.get("OfferSetId"));
        let product_id = opt_scalar(details.get("ProductId"));
        let product_type = details
            .get("ProductType")
            .filter(|value| !value.is_null())
            .map(scalar_text)
            .unwrap_or_else(|| "SaaSProduct".to_owned());
        let mut proposal = Map::new();
        if let Some(offer_id) = offer_id {
            proposal.insert("offerId".into(), json!(offer_id));
        }
        if let Some(offer_set_id) = offer_set_id {
            proposal.insert("offerSetId".into(), json!(offer_set_id));
        }
        let resources: Vec<Value> = match product_id {
            Some(product_id) => vec![json!({"id": product_id, "type": product_type})],
            None => Vec::new(),
        };
        proposal.insert("resources".into(), Value::Array(resources));
        return Value::Object(proposal);
    }
    json!({"resources": []})
}

fn accept_agreement_request(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let request_id = required_text(request, "agreementRequestId")?;
    let mut agreement_request =
        stored_object(&state.agreement_requests, Some(&request_id), "Agreement request")?;
    if agreement_request.get("status").map(scalar_text).as_deref() == Some("ACCEPTED") {
        return Ok(json!({
            "agreementId": agreement_request.get("agreementId").cloned().unwrap_or(Value::Null)
        }));
    }
    let source = opt_scalar(agreement_request.get("sourceAgreementIdentifier"));
    let intent = agreement_request
        .get("intent")
        .map(scalar_text)
        .unwrap_or_default();
    let id = if intent == "AMEND" && source.is_some() {
        source.clone().unwrap()
    } else {
        format!("agr-{}", compact_id(20))
    };
    let mut agreement = match &source {
        Some(source) => state
            .agreements
            .get(source)
            .filter(|entry| entry.value().is_object())
            .map(|entry| entry.value().clone())
            .unwrap_or_else(|| Value::Object(Map::new())),
        None => Value::Object(Map::new()),
    };
    let now = state.now_epoch();
    let account = crate::config::account_id();
    let proposal = proposal_summary(state, &agreement_request);
    let accepted_terms = agreement_request
        .get("requestedTerms")
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));
    if let Some(map) = agreement.as_object_mut() {
        map.insert("agreementId".into(), json!(id));
        let initial = map
            .get("initialAgreementId")
            .filter(|value| !value.is_null())
            .cloned()
            .unwrap_or_else(|| json!(id));
        map.insert("initialAgreementId".into(), initial);
        map.insert("agreementType".into(), json!("PurchaseAgreement"));
        map.insert("status".into(), json!("ACTIVE"));
        map.insert("acceptanceTime".into(), json!(now));
        map.insert("startTime".into(), json!(now));
        map.insert("lastUpdateTime".into(), json!(now));
        map.insert("endTime".into(), json!(now + 31_536_000.0));
        map.insert("acceptor".into(), json!({"accountId": account}));
        map.insert("proposer".into(), json!({"accountId": account}));
        map.insert("proposalSummary".into(), proposal);
        map.insert("acceptedTerms".into(), accepted_terms);
        if let Some(purchase_orders) = request
            .get("purchaseOrders")
            .filter(|value| !value.is_null())
        {
            map.insert("purchaseOrders".into(), purchase_orders.clone());
        }
    }
    state.agreements.insert(id.clone(), agreement);
    if intent == "REPLACE" {
        if let Some(source) = &source {
            let mut old = require_agreement(state, Some(source))?;
            if let Some(map) = old.as_object_mut() {
                map.insert("status".into(), json!("REPLACED"));
                map.insert("lastUpdateTime".into(), json!(now));
            }
            state.agreements.insert(source.clone(), old);
        }
    }
    if let Some(map) = agreement_request.as_object_mut() {
        map.insert("status".into(), json!("ACCEPTED"));
        map.insert("agreementId".into(), json!(id));
    }
    state
        .agreement_requests
        .insert(request_id, agreement_request);
    Ok(json!({"agreementId": id}))
}

fn describe_agreement(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let id = required_text(request, "agreementId")?;
    let mut agreement = require_agreement(state, Some(&id))?;
    if let Some(map) = agreement.as_object_mut() {
        map.remove("acceptedTerms");
        map.remove("purchaseOrders");
        map.remove("agreementEntitlements");
    }
    Ok(agreement)
}

fn cancel_agreement(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let id = required_text(request, "agreementId")?;
    let mut agreement = require_agreement(state, Some(&id))?;
    let now = state.now_epoch();
    if let Some(map) = agreement.as_object_mut() {
        map.insert("status".into(), json!("CANCELLED"));
        map.insert("endTime".into(), json!(now));
        map.insert("lastUpdateTime".into(), json!(now));
    }
    state.agreements.insert(id, agreement);
    Ok(json!({}))
}

fn agreement_page(
    field: &str,
    values: &[Value],
    request: &Value,
    default_size: usize,
) -> Result<Value, LawsError> {
    let size = match request.get("maxResults") {
        Some(value) if value.is_i64() || value.is_u64() => {
            value.as_i64().unwrap_or(default_size as i64) as usize
        }
        _ => default_size,
    };
    if size < 1 || size > 50 {
        return Err(validation("maxResults must be between 1 and 50."));
    }
    let offset = page_token(request.get("nextToken").and_then(Value::as_str))?;
    if offset > values.len() {
        return Err(validation("nextToken is invalid."));
    }
    let end = std::cmp::min(values.len(), offset + size);
    let mut out = Map::new();
    out.insert(field.into(), Value::Array(values[offset..end].to_vec()));
    if end < values.len() {
        out.insert("nextToken".into(), json!(end.to_string()));
    }
    Ok(Value::Object(out))
}

fn page_token(token: Option<&str>) -> Result<usize, LawsError> {
    let Some(token) = token.filter(|value| !value.trim().is_empty()) else {
        return Ok(0);
    };
    match token.parse::<i64>() {
        Ok(offset) if offset >= 0 => Ok(offset as usize),
        _ => Err(validation("nextToken is invalid.")),
    }
}

fn get_agreement_terms(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let id = required_text(request, "agreementId")?;
    let agreement = require_agreement(state, Some(&id))?;
    let values: Vec<Value> = agreement
        .get("acceptedTerms")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    agreement_page("acceptedTerms", &values, request, 50)
}

fn get_agreement_entitlements(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let id = required_text(request, "agreementId")?;
    let agreement = require_agreement(state, Some(&id))?;
    let values: Vec<Value> = agreement
        .get("agreementEntitlements")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    agreement_page("agreementEntitlements", &values, request, 50)
}

fn filter_value(filters: Option<&Value>, name: &str) -> Option<String> {
    let Some(Value::Array(items)) = filters else {
        return None;
    };
    for filter in items {
        if filter.get("name").map(scalar_text).as_deref() == Some(name) {
            let values = filter.get("values").and_then(Value::as_array);
            return values
                .filter(|values| !values.is_empty())
                .map(|values| scalar_text(&values[0]));
        }
    }
    None
}

fn has_filter(filters: Option<&Value>, name: &str) -> bool {
    filter_value(filters, name).is_some()
}

fn timestamp_filter(value: &str) -> Result<f64, LawsError> {
    if let Ok(number) = value.parse::<f64>() {
        return Ok(number);
    }
    if let Ok(instant) = DateTime::parse_from_rfc3339(value) {
        return Ok(instant.timestamp_millis() as f64 / 1000.0);
    }
    Err(validation("Time filters must be valid timestamps."))
}

fn resource_matches(agreement: &Value, resource_id: Option<&str>, resource_type: Option<&str>) -> bool {
    let Some(Value::Array(resources)) = agreement
        .get("proposalSummary")
        .and_then(|summary| summary.get("resources"))
    else {
        return false;
    };
    resources.iter().any(|resource| {
        let id_matches = resource_id.is_none_or(|wanted| {
            resource.get("id").map(scalar_text).as_deref() == Some(wanted)
        });
        let type_matches = resource_type.is_none_or(|wanted| {
            resource.get("type").map(scalar_text).as_deref() == Some(wanted)
        });
        id_matches && type_matches
    })
}

fn license_matches(agreement: &Value, wanted: &str) -> bool {
    for field in ["entitlements", "agreementEntitlements"] {
        if let Some(Value::Array(values)) = agreement.get(field) {
            if values.iter().any(|value| {
                value.get("licenseArn").map(scalar_text).as_deref() == Some(wanted)
            }) {
                return true;
            }
        }
    }
    false
}

fn matches_agreement_filter(
    agreement: &Value,
    name: &str,
    wanted: &str,
) -> Result<bool, LawsError> {
    let text_of = |field: &str| {
        agreement
            .get(field)
            .filter(|value| !value.is_null())
            .map(scalar_text)
            .unwrap_or_default()
    };
    let number_of = |field: &str| number_f64(agreement.get(field)).unwrap_or(0.0);
    Ok(match name {
        "AgreementType" => wanted == text_of("agreementType"),
        "Status" => wanted == text_of("status"),
        "AcceptorAccountId" => {
            wanted
                == agreement
                    .get("acceptor")
                    .and_then(|acceptor| acceptor.get("accountId"))
                    .map(scalar_text)
                    .unwrap_or_default()
        }
        "OfferId" => {
            wanted
                == agreement
                    .get("proposalSummary")
                    .and_then(|summary| summary.get("offerId"))
                    .map(scalar_text)
                    .unwrap_or_default()
        }
        "OfferSetId" => {
            wanted
                == agreement
                    .get("proposalSummary")
                    .and_then(|summary| summary.get("offerSetId"))
                    .map(scalar_text)
                    .unwrap_or_default()
        }
        "ResourceIdentifier" => resource_matches(agreement, Some(wanted), None),
        "ResourceType" => resource_matches(agreement, None, Some(wanted)),
        "PartyType" => wanted == "Acceptor" || wanted == "Proposer",
        "BeforeEndTime" => number_of("endTime") < timestamp_filter(wanted)?,
        "AfterEndTime" => number_of("endTime") > timestamp_filter(wanted)?,
        "BeforeStartTime" => number_of("startTime") < timestamp_filter(wanted)?,
        "AfterStartTime" => number_of("startTime") > timestamp_filter(wanted)?,
        "BeforeLastUpdateTime" => number_of("lastUpdateTime") < timestamp_filter(wanted)?,
        "AfterLastUpdateTime" => number_of("lastUpdateTime") > timestamp_filter(wanted)?,
        "EndTimeBehaviorType" => wanted == text_of("endTimeBehaviorType"),
        "EndTimeBehaviorReasonCode" => wanted == text_of("endTimeBehaviorReasonCode"),
        "InitialAgreementId" => wanted == text_of("initialAgreementId"),
        "LicenseArn" => license_matches(agreement, wanted),
        _ => false,
    })
}

fn matches_agreement_filters(
    agreement: &Value,
    filters: Option<&Value>,
) -> Result<bool, LawsError> {
    let Some(Value::Array(items)) = filters else {
        return Ok(true);
    };
    if items.len() > 10 {
        return Err(validation("filters can contain at most 10 entries."));
    }
    for filter in items {
        let name = required_text(filter, "name")?;
        let Some(values) = filter
            .get("values")
            .and_then(Value::as_array)
            .filter(|values| !values.is_empty())
        else {
            return Err(validation("Filter values must be a non-empty array."));
        };
        let mut any = false;
        for value in values {
            if matches_agreement_filter(agreement, &name, &scalar_text(value))? {
                any = true;
                break;
            }
        }
        if !any {
            return Ok(false);
        }
    }
    Ok(true)
}

fn agreement_summary(agreement: &Value) -> Value {
    let mut out = Map::new();
    for field in [
        "agreementId",
        "agreementType",
        "acceptanceTime",
        "startTime",
        "endTime",
        "lastUpdateTime",
        "initialAgreementId",
        "status",
    ] {
        if let Some(value) = agreement.get(field) {
            out.insert(field.into(), value.clone());
        }
    }
    for field in ["acceptor", "proposer", "proposalSummary", "entitlements"] {
        if let Some(value) = agreement.get(field) {
            out.insert(field.into(), value.clone());
        }
    }
    Value::Object(out)
}

fn search_agreements(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let filters = request.get("filters");
    if !has_filter(filters, "AgreementType") {
        return Err(validation("AgreementType is required for SearchAgreements."));
    }
    let mut found = Vec::new();
    for entry in state.agreements.iter() {
        let agreement = entry.value();
        if matches_agreement_filters(agreement, filters)? {
            found.push(agreement_summary(agreement));
        }
    }
    let sort = request.get("sort");
    let sort_by = sort
        .and_then(|value| value.get("sortBy"))
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .unwrap_or_else(|| "EndTime".to_owned());
    let sort_order = sort
        .and_then(|value| value.get("sortOrder"))
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .unwrap_or_else(|| "DESCENDING".to_owned());
    if sort_by != "EndTime" && sort_by != "StartTime" && sort_by != "LastUpdateTime" {
        return Err(validation("Unsupported SearchAgreements sortBy value."));
    }
    let party_type = filter_value(filters, "PartyType");
    if (sort_by == "StartTime" || sort_by == "LastUpdateTime")
        && party_type.as_deref() != Some("Proposer")
    {
        return Err(validation(format!(
            "{sort_by} sorting requires PartyType=Proposer."
        )));
    }
    if sort_order != "ASCENDING" && sort_order != "DESCENDING" {
        return Err(validation("sortOrder must be ASCENDING or DESCENDING."));
    }
    let field = match sort_by.as_str() {
        "StartTime" => "startTime",
        "LastUpdateTime" => "lastUpdateTime",
        _ => "endTime",
    };
    found.sort_by(|left, right| {
        let left_value = number_f64(left.get(field)).unwrap_or(0.0);
        let right_value = number_f64(right.get(field)).unwrap_or(0.0);
        left_value
            .partial_cmp(&right_value)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    if sort_order == "DESCENDING" {
        found.reverse();
    }
    agreement_page("agreementViewSummaries", &found, request, 50)
}

// ---------------------------------------------------------------------------
// Cancellation requests
// ---------------------------------------------------------------------------

fn send_cancellation(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let agreement_id = required_text(request, "agreementId")?;
    let agreement = require_agreement(state, Some(&agreement_id))?;
    let id = format!("acr-{}", compact_id(20));
    let now = state.now_epoch();
    let mut record = Map::new();
    record.insert("agreementCancellationRequestId".into(), json!(id));
    record.insert("agreementId".into(), json!(agreement_id));
    record.insert(
        "agreementType".into(),
        json!(agreement
            .get("agreementType")
            .filter(|value| !value.is_null())
            .map(scalar_text)
            .unwrap_or_else(|| "PurchaseAgreement".to_owned())),
    );
    record.insert("catalog".into(), json!(CATALOG));
    record.insert("reasonCode".into(), json!(required_text(request, "reasonCode")?));
    record.insert("status".into(), json!("PENDING_APPROVAL"));
    record.insert("createdAt".into(), json!(now));
    record.insert("updatedAt".into(), json!(now));
    if let Some(description) = request
        .get("description")
        .filter(|value| !value.is_null())
    {
        record.insert("description".into(), json!(scalar_text(description)));
    }
    let record = Value::Object(record);
    state.cancellation_requests.insert(id, record.clone());
    Ok(record)
}

fn get_cancellation(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let agreement_id = required_text(request, "agreementId")?;
    let id = required_text(request, "agreementCancellationRequestId")?;
    let record = stored_object(
        &state.cancellation_requests,
        Some(&id),
        "Agreement cancellation request",
    )?;
    if record.get("agreementId").map(scalar_text).as_deref() != Some(agreement_id.as_str()) {
        return Err(agreement_not_found("Agreement cancellation request", &id));
    }
    Ok(record)
}

fn accept_cancellation(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let record = transition_cancellation(state, request, "APPROVED", None)?;
    let agreement_id = record.get("agreementId").map(scalar_text).unwrap_or_default();
    let mut agreement = require_agreement(state, Some(&agreement_id))?;
    let now = state.now_epoch();
    if let Some(map) = agreement.as_object_mut() {
        map.insert("status".into(), json!("CANCELLED"));
        map.insert("endTime".into(), json!(now));
        map.insert("lastUpdateTime".into(), json!(now));
    }
    state.agreements.insert(agreement_id, agreement);
    Ok(record)
}

fn transition_cancellation(
    state: &MarketplaceAgreementState,
    request: &Value,
    status: &str,
    status_message: Option<String>,
) -> Result<Value, LawsError> {
    let mut record = get_cancellation(state, request)?;
    if let Some(map) = record.as_object_mut() {
        map.insert("status".into(), json!(status));
        map.insert("updatedAt".into(), json!(state.now_epoch()));
        if let Some(message) = status_message {
            map.insert("statusMessage".into(), json!(message));
        }
    }
    let id = record
        .get("agreementCancellationRequestId")
        .map(scalar_text)
        .unwrap_or_default();
    state.cancellation_requests.insert(id, record.clone());
    Ok(record)
}

fn optional_equals(record: &Value, request: &Value, field: &str) -> bool {
    let Some(value) = request.get(field).filter(|value| !value.is_null()) else {
        return true;
    };
    let wanted = scalar_text(value);
    let actual = record
        .get(field)
        .filter(|value| !value.is_null())
        .map(scalar_text);
    actual.as_deref() == Some(wanted.as_str())
}

fn matches_list_request(
    record: &Value,
    request: &Value,
    has_party_type: bool,
) -> Result<bool, LawsError> {
    if has_party_type {
        let party_type = required_text(request, "partyType")?;
        if party_type != "Acceptor" && party_type != "Proposer" {
            return Err(validation("partyType must be Acceptor or Proposer."));
        }
    }
    Ok(optional_equals(record, request, "agreementId")
        && optional_equals(record, request, "agreementType")
        && optional_equals(record, request, "catalog")
        && optional_equals(record, request, "status"))
}

fn matches_created_window(record: &Value, request: &Value) -> bool {
    let created_at = number_f64(record.get("createdAt")).unwrap_or(0.0);
    if let Some(created_after) = request
        .get("createdAfter")
        .filter(|value| !value.is_null())
    {
        if created_at <= number_f64(Some(created_after)).unwrap_or(0.0) {
            return false;
        }
    }
    if let Some(created_before) = request
        .get("createdBefore")
        .filter(|value| !value.is_null())
    {
        if created_at >= number_f64(Some(created_before)).unwrap_or(0.0) {
            return false;
        }
    }
    true
}

fn list_cancellations(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    required_text(request, "partyType")?;
    let mut list: Vec<Value> = Vec::new();
    for entry in state.cancellation_requests.iter() {
        let record = entry.value();
        if matches_list_request(record, request, true)? {
            list.push(record.clone());
        }
    }
    list.sort_by(|left, right| {
        let left_created = number_f64(left.get("createdAt")).unwrap_or(0.0);
        let right_created = number_f64(right.get("createdAt")).unwrap_or(0.0);
        right_created
            .partial_cmp(&left_created)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    agreement_page("items", &list, request, 50)
}

// ---------------------------------------------------------------------------
// Payment requests
// ---------------------------------------------------------------------------

fn send_payment(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let agreement_id = required_text(request, "agreementId")?;
    let agreement = require_agreement(state, Some(&agreement_id))?;
    required_text(request, "termId")?;
    let id = format!("pr-{}", compact_id(20));
    let now = state.now_epoch();
    let mut record = Map::new();
    record.insert("paymentRequestId".into(), json!(id));
    record.insert("agreementId".into(), json!(agreement_id));
    record.insert(
        "agreementType".into(),
        json!(agreement
            .get("agreementType")
            .filter(|value| !value.is_null())
            .map(scalar_text)
            .unwrap_or_else(|| "PurchaseAgreement".to_owned())),
    );
    record.insert("catalog".into(), json!(CATALOG));
    record.insert("status".into(), json!("PENDING_APPROVAL"));
    record.insert("name".into(), json!(required_text(request, "name")?));
    record.insert(
        "chargeAmount".into(),
        json!(required_text(request, "chargeAmount")?),
    );
    record.insert(
        "currencyCode".into(),
        json!(request
            .get("currencyCode")
            .filter(|value| !value.is_null())
            .map(scalar_text)
            .unwrap_or_else(|| "USD".to_owned())),
    );
    record.insert("createdAt".into(), json!(now));
    record.insert("updatedAt".into(), json!(now));
    if let Some(description) = request
        .get("description")
        .filter(|value| !value.is_null())
    {
        record.insert("description".into(), json!(scalar_text(description)));
    }
    let record = Value::Object(record);
    state.payment_requests.insert(id, record.clone());
    Ok(record)
}

fn get_payment(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let agreement_id = required_text(request, "agreementId")?;
    let id = required_text(request, "paymentRequestId")?;
    let record = stored_object(
        &state.payment_requests,
        Some(&id),
        "Agreement payment request",
    )?;
    if record.get("agreementId").map(scalar_text).as_deref() != Some(agreement_id.as_str()) {
        return Err(agreement_not_found("Agreement payment request", &id));
    }
    Ok(record)
}

fn transition_payment(
    state: &MarketplaceAgreementState,
    request: &Value,
    status: &str,
    message: Option<String>,
) -> Result<Value, LawsError> {
    let mut record = get_payment(state, request)?;
    let now = state.now_epoch();
    if let Some(map) = record.as_object_mut() {
        map.insert("status".into(), json!(status));
        map.insert("updatedAt".into(), json!(now));
        if status == "APPROVED"
            && !map
                .get("chargeId")
                .is_some_and(|value| !value.is_null())
        {
            map.insert("chargeId".into(), json!(format!("ch-{}", compact_id(20))));
        }
        if let Some(message) = message {
            map.insert("statusMessage".into(), json!(message));
        }
    }
    let id = record
        .get("paymentRequestId")
        .map(scalar_text)
        .unwrap_or_default();
    state.payment_requests.insert(id, record.clone());
    Ok(record)
}

fn list_payments(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    required_text(request, "partyType")?;
    let mut list: Vec<Value> = Vec::new();
    for entry in state.payment_requests.iter() {
        let record = entry.value();
        if matches_list_request(record, request, true)? {
            list.push(record.clone());
        }
    }
    list.sort_by(|left, right| {
        let left_created = number_f64(left.get("createdAt")).unwrap_or(0.0);
        let right_created = number_f64(right.get("createdAt")).unwrap_or(0.0);
        right_created
            .partial_cmp(&left_created)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    agreement_page("items", &list, request, 50)
}

// ---------------------------------------------------------------------------
// Billing adjustments
// ---------------------------------------------------------------------------

fn batch_create_billing_adjustments(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let entries = require_array(request, "billingAdjustmentRequestEntries", true)?;
    if entries.is_empty() || entries.len() > 25 {
        return Err(validation(
            "billingAdjustmentRequestEntries must contain between 1 and 25 entries.",
        ));
    }
    let mut items = Vec::new();
    for entry in &entries {
        let agreement_id = required_text(entry, "agreementId")?;
        let agreement = require_agreement(state, Some(&agreement_id))?;
        let id = format!("ba-{}", compact_id(20));
        let now = state.now_epoch();
        let mut record = Map::new();
        record.insert("billingAdjustmentRequestId".into(), json!(id));
        record.insert("agreementId".into(), json!(agreement_id));
        record.insert(
            "agreementType".into(),
            json!(agreement
                .get("agreementType")
                .filter(|value| !value.is_null())
                .map(scalar_text)
                .unwrap_or_else(|| "PurchaseAgreement".to_owned())),
        );
        record.insert("catalog".into(), json!(CATALOG));
        record.insert("status".into(), json!("PENDING"));
        record.insert(
            "adjustmentReasonCode".into(),
            json!(entry
                .get("adjustmentReasonCode")
                .filter(|value| !value.is_null())
                .map(scalar_text)
                .unwrap_or_else(|| "OTHER".to_owned())),
        );
        record.insert(
            "adjustmentAmount".into(),
            json!(entry
                .get("adjustmentAmount")
                .filter(|value| !value.is_null())
                .map(scalar_text)
                .unwrap_or_else(|| "0".to_owned())),
        );
        record.insert(
            "currencyCode".into(),
            json!(entry
                .get("currencyCode")
                .filter(|value| !value.is_null())
                .map(scalar_text)
                .unwrap_or_else(|| "USD".to_owned())),
        );
        record.insert("createdAt".into(), json!(now));
        record.insert("updatedAt".into(), json!(now));
        if let Some(description) = entry.get("description") {
            record.insert("description".into(), description.clone());
        }
        if let Some(invoice) = entry
            .get("originalInvoiceId")
            .filter(|value| !value.is_null())
        {
            record.insert("originalInvoiceId".into(), invoice.clone());
        }
        let record = Value::Object(record);
        state
            .billing_adjustments
            .insert(id, record.clone());
        items.push(record);
    }
    Ok(json!({"items": items, "errors": []}))
}

fn get_billing_adjustment(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let agreement_id = required_text(request, "agreementId")?;
    let id = required_text(request, "billingAdjustmentRequestId")?;
    let record = stored_object(
        &state.billing_adjustments,
        Some(&id),
        "Billing adjustment request",
    )?;
    if record.get("agreementId").map(scalar_text).as_deref() != Some(agreement_id.as_str()) {
        return Err(agreement_not_found("Billing adjustment request", &id));
    }
    Ok(record)
}

fn list_billing_adjustments(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let mut list: Vec<Value> = Vec::new();
    for entry in state.billing_adjustments.iter() {
        let record = entry.value();
        if !matches_list_request(record, request, false)? {
            continue;
        }
        if !matches_created_window(record, request) {
            continue;
        }
        list.push(record.clone());
    }
    list.sort_by(|left, right| {
        let left_created = number_f64(left.get("createdAt")).unwrap_or(0.0);
        let right_created = number_f64(right.get("createdAt")).unwrap_or(0.0);
        right_created
            .partial_cmp(&left_created)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    agreement_page("items", &list, request, 50)
}

fn list_agreement_charges(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let mut list = Vec::new();
    for entry in state.payment_requests.iter() {
        let payment = entry.value();
        if payment.get("status").map(scalar_text).as_deref() != Some("APPROVED") {
            continue;
        }
        if !matches_list_request(payment, request, false)? {
            continue;
        }
        let time = number_f64(payment.get("updatedAt"))
            .or_else(|| number_f64(payment.get("createdAt")))
            .unwrap_or(0.0);
        list.push(json!({
            "id": payment.get("chargeId").filter(|value| !value.is_null()).map(scalar_text).unwrap_or_else(|| format!("ch-{}", compact_id(20))),
            "revision": 1,
            "agreementId": payment.get("agreementId").map(scalar_text).unwrap_or_default(),
            "agreementType": payment.get("agreementType").filter(|value| !value.is_null()).map(scalar_text).unwrap_or_else(|| "PurchaseAgreement".to_owned()),
            "amount": payment.get("chargeAmount").map(scalar_text).unwrap_or_default(),
            "currencyCode": payment.get("currencyCode").filter(|value| !value.is_null()).map(scalar_text).unwrap_or_else(|| "USD".to_owned()),
            "time": time
        }));
    }
    agreement_page("items", &list, request, 50)
}

fn list_invoice_line_items(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let agreement_id = required_text(request, "agreementId")?;
    require_agreement(state, Some(&agreement_id))?;
    required_text(request, "groupBy")?;
    agreement_page("agreementInvoiceLineItemGroupSummaries", &[], request, 50)
}

fn update_purchase_orders(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let purchase_orders = require_array(request, "purchaseOrders", true)?;
    for purchase_order in purchase_orders {
        let agreement_id = required_text(&purchase_order, "agreementId")?;
        let mut agreement = require_agreement(state, Some(&agreement_id))?;
        if let Some(map) = agreement.as_object_mut() {
            let orders = map
                .entry("purchaseOrders".to_owned())
                .or_insert_with(|| json!([]));
            if !orders.is_array() {
                *orders = json!([]);
            }
            if let Value::Array(items) = orders {
                items.push(purchase_order.clone());
            }
            map.insert("lastUpdateTime".into(), json!(state.now_epoch()));
        }
        state.agreements.insert(agreement_id, agreement);
    }
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Metering
// ---------------------------------------------------------------------------

fn handle_metering(
    state: &MarketplaceAgreementState,
    action: &str,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    match action {
        "BatchMeterUsage" => batch_meter_usage(state, request, region),
        "MeterUsage" => meter_usage(state, request, region),
        "RegisterUsage" => register_usage(state, request),
        "ResolveCustomer" => resolve_customer(state, request, region),
        other => Err(service_error(
            "UnknownOperationException",
            400,
            format!("Operation {other} is not supported."),
        )),
    }
}

fn product_code_ok(value: &str) -> bool {
    let length = value.chars().count();
    (1..=255).contains(&length)
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '-' | '/' | '=' | ':' | '_' | '.' | '@')
        })
}

fn metering_product_code(
    request: &Value,
    required: bool,
) -> Result<Option<String>, LawsError> {
    let value = match request.get("ProductCode") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => {
            return Err(metering_error(
                "InvalidUsageDimensionException",
                "ProductCode must be a string.",
            ))
        }
    };
    match value {
        None if required => Err(metering_error(
            "InvalidProductCodeException",
            "ProductCode is required.",
        )),
        None => Ok(None),
        Some(value) if !product_code_ok(&value) => Err(metering_error(
            "InvalidProductCodeException",
            "ProductCode is invalid.",
        )),
        Some(value) => Ok(Some(value)),
    }
}

fn metering_integer(
    node: &Value,
    field: &str,
    min: i64,
    max: i64,
    fallback: Option<i64>,
) -> Result<i64, LawsError> {
    match node.get(field) {
        None | Some(Value::Null) => match fallback {
            Some(value) => Ok(value),
            None => Err(validation(format!("{field} is required."))),
        },
        Some(Value::Number(number)) => {
            if !(number.is_i64() || number.is_u64()) {
                return Err(validation(format!("{field} must be an integer.")));
            }
            let Some(value) = number.as_i64() else {
                return Err(validation(format!("{field} is out of range.")));
            };
            if value < min || value > max {
                return Err(validation(format!("{field} is out of range.")));
            }
            Ok(value)
        }
        Some(_) => Err(validation(format!("{field} must be an integer."))),
    }
}

fn metering_timestamp(
    state: &MarketplaceAgreementState,
    node: &Value,
    field: &str,
    max_age_hours: i64,
) -> Result<DateTime<Utc>, LawsError> {
    let Some(Value::Number(number)) = node.get(field) else {
        return Err(metering_error(
            "TimestampOutOfBoundsException",
            format!("{field} is required."),
        ));
    };
    let Some(seconds) = number.as_f64() else {
        return Err(metering_error(
            "TimestampOutOfBoundsException",
            format!("{field} is required."),
        ));
    };
    let millis = (seconds * 1000.0).round() as i64;
    let Some(instant) = DateTime::<Utc>::from_timestamp_millis(millis) else {
        return Err(metering_error(
            "TimestampOutOfBoundsException",
            "Timestamp is outside the accepted metering window.",
        ));
    };
    let now = state.now();
    if instant < now - chrono::Duration::hours(max_age_hours)
        || instant > now + chrono::Duration::minutes(5)
    {
        return Err(metering_error(
            "TimestampOutOfBoundsException",
            "Timestamp is outside the accepted metering window.",
        ));
    }
    if max_age_hours == 24 {
        if now.day() == 1 && now.hour() >= 6 && instant.month() != now.month() {
            return Err(metering_error(
                "TimestampOutOfBoundsException",
                "Previous-month usage is closed after 06:00 UTC on the first day of the month.",
            ));
        }
    }
    Ok(instant)
}

fn hour_key(instant: DateTime<Utc>) -> String {
    let truncated = instant.timestamp() / 3600 * 3600;
    DateTime::<Utc>::from_timestamp(truncated, 0)
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

fn metering_text(
    node: &Value,
    field: &str,
    min: usize,
    max: usize,
) -> Result<String, LawsError> {
    match node.get(field) {
        None | Some(Value::Null) => Err(metering_error(
            "InvalidUsageDimensionException",
            format!("{field} is required or out of range."),
        )),
        Some(Value::String(text)) => {
            let length = text.chars().count();
            if length < min || length > max {
                Err(metering_error(
                    "InvalidUsageDimensionException",
                    format!("{field} is required or out of range."),
                ))
            } else {
                Ok(text.clone())
            }
        }
        Some(_) => Err(metering_error(
            "InvalidUsageDimensionException",
            format!("{field} must be a string."),
        )),
    }
}

fn optional_validation_text(node: &Value, field: &str) -> Result<Option<String>, LawsError> {
    match node.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(validation(format!("{field} must be a string."))),
    }
}

fn optional_metering_text(
    node: &Value,
    field: &str,
    error_code: &'static str,
) -> Result<Option<String>, LawsError> {
    match node.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if !text.trim().is_empty() => Ok(Some(text.clone())),
        Some(_) => Err(metering_error(
            error_code,
            format!("{field} must be a non-empty string."),
        )),
    }
}

fn tag_text(node: &Value, field: &str, min: usize, max: usize) -> Result<String, LawsError> {
    match node.get(field) {
        Some(Value::String(text)) => {
            let length = text.chars().count();
            if length < min || length > max {
                Err(metering_error("InvalidTagException", format!("{field} is invalid.")))
            } else {
                Ok(text.clone())
            }
        }
        _ => Err(metering_error("InvalidTagException", format!("{field} is invalid."))),
    }
}

fn validate_allocations(
    allocations: Option<&Value>,
    quantity: i64,
) -> Result<(), LawsError> {
    let Some(allocations) = allocations.filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let Some(items) = allocations
        .as_array()
        .filter(|items| !items.is_empty() && items.len() <= 2500)
    else {
        return Err(metering_error(
            "InvalidUsageAllocationsException",
            "UsageAllocations must contain between 1 and 2500 items.",
        ));
    };
    let mut sum: i64 = 0;
    let mut tag_sets: HashSet<String> = HashSet::new();
    for allocation in items {
        let allocated = metering_integer(
            allocation,
            "AllocatedUsageQuantity",
            0,
            i32::MAX as i64,
            None,
        )?;
        sum += allocated;
        if let Some(tags) = allocation.get("Tags") {
            let Some(tags) = tags.as_array().filter(|tags| tags.len() <= 5) else {
                return Err(metering_error(
                    "InvalidTagException",
                    "Each usage allocation supports at most 5 tags.",
                ));
            };
            let mut canonical = Vec::new();
            for tag in tags {
                let key = tag_text(tag, "Key", 1, 100)?;
                let value = tag_text(tag, "Value", 1, 256)?;
                canonical.push(format!("{key}={value}"));
            }
            canonical.sort();
            let signature = canonical.join("&");
            if !tag_sets.insert(signature) {
                return Err(metering_error(
                    "InvalidUsageAllocationsException",
                    "Usage allocations must have unique tag sets.",
                ));
            }
        }
    }
    if sum != quantity {
        return Err(metering_error(
            "InvalidUsageAllocationsException",
            "Allocated usage quantity must equal UsageQuantity.",
        ));
    }
    Ok(())
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::String(text)) => text.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn meter_usage(
    state: &MarketplaceAgreementState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let product_code = metering_product_code(request, true)?.unwrap();
    let timestamp = metering_timestamp(state, request, "Timestamp", 6)?;
    let dimension = metering_text(request, "UsageDimension", 1, 255)?;
    let quantity = metering_integer(request, "UsageQuantity", 0, i32::MAX as i64, Some(0))?;
    validate_allocations(request.get("UsageAllocations"), quantity)?;
    if truthy(request.get("DryRun")) {
        return Err(metering_error(
            "DryRunOperation",
            "Request would have succeeded, but DryRun flag is set.",
        ));
    }
    let client_token = optional_validation_text(request, "ClientToken")?;
    if let Some(token) = &client_token {
        if token.chars().count() > 64 {
            return Err(validation("ClientToken must be at most 64 characters."));
        }
        let prior_key = format!("{region}/meter/{token}");
        if let Some(prior) = state
            .metering_client_tokens
            .get(&prior_key)
            .map(|entry| entry.value().clone())
        {
            let matches = prior.get("request").is_some_and(|stored| stored == request);
            if !matches {
                return Err(metering_error(
                    "IdempotencyConflictException",
                    "ClientToken is being used for multiple requests.",
                ));
            }
            return Ok(json!({
                "MeteringRecordId": prior.get("recordId").cloned().unwrap_or(Value::Null)
            }));
        }
    }
    let hour = hour_key(timestamp);
    let key = format!(
        "{region}/meter/{}/{}/{}/{hour}",
        product_code,
        crate::config::account_id(),
        dimension
    );
    if let Some(prior) = state.meter_records.get(&key).map(|entry| entry.value().clone()) {
        let prior_quantity = number_f64(prior.get("quantity")).unwrap_or(0.0) as i64;
        if prior_quantity != quantity {
            return Err(metering_error(
                "DuplicateRequestException",
                "A metering record already exists for this usage dimension and hour with a different quantity.",
            ));
        }
        return Ok(json!({
            "MeteringRecordId": prior.get("recordId").cloned().unwrap_or(Value::Null)
        }));
    }
    let record_id = format!("mr-{}", compact_id(24));
    let stored = json!({
        "recordId": record_id,
        "quantity": quantity,
        "request": request
    });
    state.meter_records.insert(key, stored);
    if let Some(token) = client_token {
        let token_record = json!({"recordId": record_id, "request": request});
        state
            .metering_client_tokens
            .insert(format!("{region}/meter/{token}"), token_record);
    }
    Ok(json!({"MeteringRecordId": record_id}))
}

fn batch_meter_usage(
    state: &MarketplaceAgreementState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let Some(records) = request
        .get("UsageRecords")
        .and_then(Value::as_array)
        .filter(|records| records.len() <= 25)
    else {
        return Err(validation(
            "UsageRecords must be an array with at most 25 records.",
        ));
    };
    let request_product = metering_product_code(request, false)?;
    let mut results = Vec::new();
    for record in records {
        let timestamp = metering_timestamp(state, record, "Timestamp", 24)?;
        let dimension = metering_text(record, "Dimension", 1, 255)?;
        let quantity = metering_integer(record, "Quantity", 0, i32::MAX as i64, Some(0))?;
        validate_allocations(record.get("UsageAllocations"), quantity)?;
        let customer_account = optional_metering_text(
            record,
            "CustomerAWSAccountId",
            "InvalidCustomerIdentifierException",
        )?;
        let customer_id = optional_metering_text(
            record,
            "CustomerIdentifier",
            "InvalidCustomerIdentifierException",
        )?;
        let license_arn = optional_metering_text(record, "LicenseArn", "InvalidLicenseException")?;
        let has_customer = customer_account
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
            || customer_id
                .as_deref()
                .is_some_and(|value| !value.trim().is_empty());
        if !has_customer {
            return Err(metering_error(
                "InvalidCustomerIdentifierException",
                "A usage record requires CustomerAWSAccountId or CustomerIdentifier.",
            ));
        }
        if request_product.is_none() && license_arn.is_none() {
            return Err(metering_error(
                "InvalidLicenseException",
                "LicenseArn is required when ProductCode is not supplied.",
            ));
        }
        let product_identity = license_arn.clone().or_else(|| request_product.clone()).unwrap();
        let customer_identity = customer_account.or(customer_id).unwrap();
        let composite = format!(
            "{product_identity}|{customer_identity}|{dimension}|{}",
            hour_key(timestamp)
        );
        let digest = Sha256::digest(composite.as_bytes());
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let key = format!("{region}/batch/{hex}");
        let mut status = "Success";
        let record_id;
        if let Some(prior) = state.meter_records.get(&key).map(|entry| entry.value().clone()) {
            record_id = prior.get("recordId").map(scalar_text).unwrap_or_default();
            let prior_quantity = number_f64(prior.get("quantity")).unwrap_or(0.0) as i64;
            if prior_quantity != quantity {
                status = "DuplicateRecord";
            }
        } else {
            record_id = format!("mr-{}", compact_id(24));
            let stored = json!({
                "recordId": record_id,
                "quantity": quantity,
                "request": record
            });
            state.meter_records.insert(key, stored);
        }
        results.push(json!({
            "UsageRecord": record,
            "MeteringRecordId": record_id,
            "Status": status
        }));
    }
    Ok(json!({"Results": results, "UnprocessedRecords": []}))
}

fn register_usage(
    state: &MarketplaceAgreementState,
    request: &Value,
) -> Result<Value, LawsError> {
    let product_code = metering_product_code(request, true)?.unwrap();
    let version = match request.get("PublicKeyVersion") {
        Some(Value::Number(number)) if number.is_i64() || number.is_u64() => {
            number.as_i64().unwrap_or(0)
        }
        _ => 0,
    };
    if version < 1 {
        return Err(metering_error(
            "InvalidPublicKeyVersionException",
            "PublicKeyVersion must be at least 1.",
        ));
    }
    let nonce = optional_validation_text(request, "Nonce")?;
    if let Some(nonce) = &nonce {
        if nonce.chars().count() > 255 {
            return Err(validation("Nonce must be at most 255 characters."));
        }
    }
    let header = json!({"alg": "none", "typ": "JWT"});
    let mut payload = Map::new();
    payload.insert("ProductCode".into(), json!(product_code));
    payload.insert("PublicKeyVersion".into(), json!(version));
    if let Some(nonce) = nonce {
        payload.insert("Nonce".into(), json!(nonce));
    }
    let encoded_header = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&header).unwrap_or_default());
    let encoded_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&Value::Object(payload)).unwrap_or_default());
    let signature = format!("{encoded_header}.{encoded_payload}.");
    Ok(json!({
        "Signature": signature,
        "PublicKeyRotationTimestamp": state.now_epoch()
    }))
}

fn local_product_code(state: &MarketplaceAgreementState) -> String {
    for entry in state.catalog.entities.iter() {
        let entity = entry.value();
        let entity_type = entity.get("EntityType").map(scalar_text).unwrap_or_default();
        if !entity_type.contains("Product") {
            continue;
        }
        if let Some(details) = entity.get("DetailsDocument") {
            if let Some(code) = details.get("ProductCode").filter(|value| !value.is_null()) {
                return scalar_text(code);
            }
        }
        return entity
            .get("EntityId")
            .map(scalar_text)
            .unwrap_or_default();
    }
    "local-product".to_owned()
}

fn resolve_customer(
    state: &MarketplaceAgreementState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    let Some(token) = request
        .get("RegistrationToken")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        return Err(metering_error(
            "InvalidTokenException",
            "RegistrationToken is required.",
        ));
    };
    let key = format!("{region}/{token}");
    if let Some(existing) = state
        .customer_mappings
        .get(&key)
        .map(|entry| entry.value().clone())
    {
        return Ok(existing);
    }
    let hash = Sha256::digest(token.as_bytes());
    let mut number: u64 = 0;
    for byte in &hash[..6] {
        number = (number << 8) | u64::from(*byte);
    }
    let customer_account = format!("{:012}", number % 1_000_000_000_000);
    let product_code = local_product_code(state);
    let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    let license_id = &hex[..24];
    let license_arn = format!(
        "arn:aws:license-manager:{region}:{customer_account}:license:l-{license_id}"
    );
    let response = json!({
        "ProductCode": product_code,
        "CustomerAWSAccountId": customer_account,
        "LicenseArn": license_arn
    });
    state.customer_mappings.insert(key, response.clone());
    Ok(response)
}

// ---------------------------------------------------------------------------
// Entitlements
// ---------------------------------------------------------------------------

fn validate_entitlement_region(region: &str) -> Result<(), LawsError> {
    if region.trim().is_empty() || ENTITLEMENT_REGIONS.contains(&region) {
        Ok(())
    } else {
        Err(invalid_parameter(
            "AWS Marketplace Entitlement Service is available only in us-east-1, cn-northwest-1, and eusc-de-east-1.",
        ))
    }
}

fn validate_entitlement_filter(filter: Option<&Value>) -> Result<(), LawsError> {
    let Some(filter) = filter.filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let Some(map) = filter.as_object() else {
        return Err(invalid_parameter("Filter must be an object."));
    };
    if map.contains_key("CUSTOMER_IDENTIFIER") && map.contains_key("CUSTOMER_AWS_ACCOUNT_ID") {
        return Err(invalid_parameter(
            "CustomerIdentifier and CustomerAWSAccountId are mutually exclusive.",
        ));
    }
    for (key, values) in map {
        if !matches!(
            key.as_str(),
            "CUSTOMER_IDENTIFIER" | "DIMENSION" | "CUSTOMER_AWS_ACCOUNT_ID" | "LICENSE_ARN"
        ) {
            return Err(invalid_parameter(format!("Unsupported filter key: {key}")));
        }
        let Some(items) = values.as_array().filter(|items| !items.is_empty()) else {
            return Err(invalid_parameter(format!(
                "Filter values for {key} must be a non-empty list."
            )));
        };
        for item in items {
            let valid = item
                .as_str()
                .is_some_and(|text| !text.trim().is_empty());
            if !valid {
                return Err(invalid_parameter(format!(
                    "Filter values for {key} must be non-empty strings."
                )));
            }
        }
    }
    Ok(())
}

fn entitlement_text(record: &Value, field: &str) -> Option<String> {
    record
        .get(field)
        .filter(|value| !value.is_null())
        .map(scalar_text)
}

fn entitlement_matches_filter(record: &Value, filter: Option<&Value>) -> Result<bool, LawsError> {
    let Some(Value::Object(map)) = filter.filter(|value| !value.is_null()) else {
        return Ok(true);
    };
    for (key, values) in map {
        let actual = match key.as_str() {
            "CUSTOMER_IDENTIFIER" => entitlement_text(record, "CustomerIdentifier"),
            "CUSTOMER_AWS_ACCOUNT_ID" => entitlement_text(record, "CustomerAWSAccountId"),
            "DIMENSION" => entitlement_text(record, "Dimension"),
            "LICENSE_ARN" => entitlement_text(record, "LicenseArn"),
            other => return Err(invalid_parameter(format!("Unsupported filter key: {other}"))),
        };
        let matched = values.as_array().is_some_and(|items| {
            items.iter().any(|wanted| {
                scalar_text(wanted) == actual.as_deref().unwrap_or("\u{0}")
            })
        });
        if !matched {
            return Ok(false);
        }
    }
    Ok(true)
}

fn get_entitlements(
    state: &MarketplaceAgreementState,
    request: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_entitlement_region(region)?;
    let product_code = match request.get("ProductCode") {
        Some(Value::String(text)) => text.clone(),
        _ => return Err(invalid_parameter("ProductCode is required.")),
    };
    let length = product_code.chars().count();
    if length < 1 || length > 255 {
        return Err(invalid_parameter(
            "ProductCode must be between 1 and 255 characters.",
        ));
    }
    let filter = request.get("Filter");
    validate_entitlement_filter(filter)?;
    let max_results = if request.get("MaxResults").is_some() {
        let value = request.get("MaxResults").unwrap();
        match value {
            Value::Number(number) if number.is_i64() || number.is_u64() => {
                let Some(int) = number.as_i64() else {
                    return Err(invalid_parameter(
                        "MaxResults must be an integer between 1 and 25.",
                    ));
                };
                if !(1..=25).contains(&int) {
                    return Err(invalid_parameter("MaxResults must be between 1 and 25."));
                }
                int as usize
            }
            _ => {
                return Err(invalid_parameter(
                    "MaxResults must be an integer between 1 and 25.",
                ))
            }
        }
    } else {
        25
    };
    let offset = page_token(request.get("NextToken").and_then(Value::as_str))
        .map_err(|_| invalid_parameter("NextToken is invalid."))?;
    let prefix = format!("{product_code}/");
    let mut matches: Vec<(String, Value)> = Vec::new();
    for entry in state.entitlements.iter() {
        if !entry.key().starts_with(&prefix) {
            continue;
        }
        let raw = entry.value().clone();
        if !entitlement_matches_filter(&raw, filter)? {
            continue;
        }
        let sort_key = format!(
            "{}|{}|{}|{}",
            entitlement_text(&raw, "CustomerAWSAccountId").unwrap_or_default(),
            entitlement_text(&raw, "CustomerIdentifier").unwrap_or_default(),
            entitlement_text(&raw, "Dimension").unwrap_or_default(),
            entitlement_text(&raw, "LicenseArn").unwrap_or_default()
        );
        matches.push((sort_key, raw));
    }
    matches.sort_by(|left, right| left.0.cmp(&right.0));
    if offset > matches.len() {
        return Err(invalid_parameter("NextToken is invalid."));
    }
    let end = std::cmp::min(matches.len(), offset + max_results);
    let mut out = Map::new();
    out.insert(
        "Entitlements".into(),
        Value::Array(matches[offset..end].iter().map(|pair| pair.1.clone()).collect()),
    );
    if end < matches.len() {
        out.insert("NextToken".into(), json!(end.to_string()));
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::marketplace::MarketplaceState;

    fn fixed_clock() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-06-15T12:30:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn fresh() -> Arc<MarketplaceAgreementState> {
        let catalog = Arc::new(MarketplaceState::new(&None));
        Arc::new(MarketplaceAgreementState::with_clock(&None, catalog, fixed_clock))
    }

    fn error_message(error: LawsError) -> String {
        match error {
            LawsError::Service { message, .. } => message,
            other => other.to_string(),
        }
    }

    fn error_code(error: &LawsError) -> (&str, u16) {
        match error {
            LawsError::Service { code, status, .. } => (code, *status),
            _ => ("", 0),
        }
    }

    fn ts(seconds_from_now: f64) -> f64 {
        fixed_clock().timestamp_millis() as f64 / 1000.0 + seconds_from_now
    }

    #[test]
    fn usage_is_recorded_once_per_dimension_and_hour() {
        let state = fresh();
        let base = ts(-600.0);
        let request = |product: &str, dimension: &str, quantity: i64, timestamp: f64| {
            json!({
                "ProductCode": product,
                "Timestamp": timestamp,
                "UsageDimension": dimension,
                "UsageQuantity": quantity
            })
        };
        let hour_one = base;
        let hour_two = base - 3600.0;
        let record = |product: &str, dimension: &str, quantity: i64, timestamp: f64| {
            let response = meter_usage(
                &state,
                &request(product, dimension, quantity, timestamp),
                "us-east-1",
            )
            .unwrap();
            response["MeteringRecordId"].as_str().unwrap().to_owned()
        };
        let a_x_h1 = record("prod-a", "dim-x", 5, hour_one);
        let a_x_h2 = record("prod-a", "dim-x", 5, hour_two);
        let a_y_h1 = record("prod-a", "dim-y", 5, hour_one);
        let b_x_h1 = record("prod-b", "dim-x", 5, hour_one);
        let mut unique = vec![
            a_x_h1.clone(),
            a_x_h2.clone(),
            a_y_h1.clone(),
            b_x_h1.clone(),
        ];
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), 4, "distinct product/dimension/hour records");

        // A repeat at another minute of the same hour returns the same record.
        let repeat = record("prod-a", "dim-x", 5, hour_one + 120.0);
        assert_eq!(repeat, a_x_h1);
        // Different quantity in the same dimension and hour is refused.
        let error =
            meter_usage(&state, &request("prod-a", "dim-x", 6, hour_one), "us-east-1")
                .unwrap_err();
        assert_eq!(error_code(&error), ("DuplicateRequestException", 400));
        assert_eq!(
            error_message(error),
            "A metering record already exists for this usage dimension and hour with a different quantity."
        );

        // BatchMeterUsage uses the same dedupe rule for its composite key.
        let record_body = |quantity: i64, timestamp: f64| {
            json!({
                "CustomerAWSAccountId": "123456789012",
                "Timestamp": timestamp,
                "Dimension": "requests",
                "Quantity": quantity
            })
        };
        let batch = batch_meter_usage(
            &state,
            &json!({
                "ProductCode": "prod-batch",
                "UsageRecords": [
                    record_body(10, hour_one),
                    record_body(10, hour_one),
                    record_body(11, hour_one)
                ]
            }),
            "us-east-1",
        )
        .unwrap();
        let results = batch["Results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0]["Status"], "Success");
        assert_eq!(results[1]["Status"], "Success");
        assert_eq!(results[2]["Status"], "DuplicateRecord");
        let first_id = results[0]["MeteringRecordId"].as_str().unwrap();
        assert_eq!(results[1]["MeteringRecordId"], first_id);
        assert_eq!(results[2]["MeteringRecordId"], first_id);
        let other_hour = batch_meter_usage(
            &state,
            &json!({
                "ProductCode": "prod-batch",
                "UsageRecords": [record_body(10, hour_two)]
            }),
            "us-east-1",
        )
        .unwrap();
        let other_id = other_hour["Results"][0]["MeteringRecordId"]
            .as_str()
            .unwrap();
        assert_ne!(other_id, first_id);
    }

    #[test]
    fn allocations_and_metering_validations() {
        let state = fresh();
        let now = ts(-600.0);
        let request = |allocations: Value, quantity: i64| {
            json!({
                "ProductCode": "prod-a",
                "Timestamp": now,
                "UsageDimension": "requests",
                "UsageQuantity": quantity,
                "UsageAllocations": allocations
            })
        };
        let error = meter_usage(
            &state,
            &request(
                json!([{"AllocatedUsageQuantity": 2}, {"AllocatedUsageQuantity": 2}]),
                5,
            ),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("InvalidUsageAllocationsException", 400));
        assert_eq!(
            error_message(error),
            "Allocated usage quantity must equal UsageQuantity."
        );
        let ok = meter_usage(
            &state,
            &request(
                json!([
                    {"AllocatedUsageQuantity": 2, "Tags": [{"Key": "a", "Value": "1"}]},
                    {"AllocatedUsageQuantity": 3, "Tags": [{"Key": "b", "Value": "2"}]}
                ]),
                5,
            ),
            "us-east-1",
        );
        assert!(ok.is_ok());
        let error = meter_usage(
            &state,
            &request(
                json!([
                    {"AllocatedUsageQuantity": 2, "Tags": [{"Key": "a", "Value": "1"}]},
                    {"AllocatedUsageQuantity": 3, "Tags": [{"Key": "a", "Value": "1"}]}
                ]),
                5,
            ),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "Usage allocations must have unique tag sets."
        );

        let dry_run = json!({
            "ProductCode": "prod-a",
            "Timestamp": now,
            "UsageDimension": "requests",
            "UsageQuantity": 1,
            "DryRun": true
        });
        let error = meter_usage(&state, &dry_run, "us-east-1").unwrap_err();
        assert_eq!(error_code(&error), ("DryRunOperation", 400));
        assert_eq!(
            error_message(error),
            "Request would have succeeded, but DryRun flag is set."
        );

        let token_request = json!({
            "ProductCode": "prod-a",
            "Timestamp": now,
            "UsageDimension": "tokens",
            "UsageQuantity": 1,
            "ClientToken": "token-1"
        });
        let first = meter_usage(&state, &token_request, "us-east-1").unwrap();
        let mut different = token_request.clone();
        different["UsageQuantity"] = json!(2);
        let error = meter_usage(&state, &different, "us-east-1").unwrap_err();
        assert_eq!(error_code(&error), ("IdempotencyConflictException", 400));
        assert_eq!(
            error_message(error),
            "ClientToken is being used for multiple requests."
        );
        assert_eq!(
            first["MeteringRecordId"],
            meter_usage(&state, &token_request, "us-east-1").unwrap()["MeteringRecordId"]
        );

        let bad_timestamp = json!({
            "ProductCode": "prod-a",
            "Timestamp": ts(-8.0 * 3600.0),
            "UsageDimension": "late",
            "UsageQuantity": 1
        });
        let error = meter_usage(&state, &bad_timestamp, "us-east-1").unwrap_err();
        assert_eq!(error_code(&error), ("TimestampOutOfBoundsException", 400));
        assert_eq!(
            error_message(error),
            "Timestamp is outside the accepted metering window."
        );
    }

    #[test]
    fn resolve_customer_and_register_usage() {
        let state = fresh();
        let error = resolve_customer(&state, &json!({}), "us-east-1").unwrap_err();
        assert_eq!(error_code(&error), ("InvalidTokenException", 400));
        assert_eq!(error_message(error), "RegistrationToken is required.");
        let first = resolve_customer(
            &state,
            &json!({"RegistrationToken": "new-token"}),
            "us-east-1",
        )
        .unwrap();
        let second = resolve_customer(
            &state,
            &json!({"RegistrationToken": "new-token"}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(first["ProductCode"], "local-product");
        let account = first["CustomerAWSAccountId"].as_str().unwrap();
        assert_eq!(account.len(), 12);
        assert!(account.chars().all(|character| character.is_ascii_digit()));
        assert!(first["LicenseArn"]
            .as_str()
            .unwrap()
            .starts_with(&format!("arn:aws:license-manager:us-east-1:{account}:license:l-")));

        let usage = register_usage(
            &state,
            &json!({"ProductCode": "prod-a", "PublicKeyVersion": 2, "Nonce": "abc"}),
        )
        .unwrap();
        let signature = usage["Signature"].as_str().unwrap();
        let parts: Vec<&str> = signature.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[2], "");
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[0])
            .unwrap();
        let header: Value = serde_json::from_slice(&header).unwrap();
        assert_eq!(header["alg"], "none");
        assert_eq!(header["typ"], "JWT");
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .unwrap();
        let payload: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(payload["ProductCode"], "prod-a");
        assert_eq!(payload["PublicKeyVersion"], 2);
        assert_eq!(payload["Nonce"], "abc");
        assert!(usage.get("PublicKeyRotationTimestamp").is_some());
        let error = register_usage(
            &state,
            &json!({"ProductCode": "prod-a", "PublicKeyVersion": 0}),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("InvalidPublicKeyVersionException", 400));
        assert_eq!(error_message(error), "PublicKeyVersion must be at least 1.");
    }

    #[test]
    fn entitlements_region_and_filtering() {
        let state = fresh();
        let error = get_entitlements(
            &state,
            &json!({"ProductCode": "prod-a"}),
            "us-west-2",
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("InvalidParameterException", 400));
        assert_eq!(
            error_message(error),
            "AWS Marketplace Entitlement Service is available only in us-east-1, cn-northwest-1, and eusc-de-east-1."
        );
        let error = get_entitlements(&state, &json!({}), "us-east-1").unwrap_err();
        assert_eq!(error_message(error), "ProductCode is required.");
        let error = get_entitlements(
            &state,
            &json!({"ProductCode": "prod-a", "Filter": {"CUSTOMER_IDENTIFIER": ["a"], "CUSTOMER_AWS_ACCOUNT_ID": ["b"]}}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "CustomerIdentifier and CustomerAWSAccountId are mutually exclusive."
        );
        state.entitlements.insert(
            "prod-a/e1".into(),
            json!({"ProductCode": "prod-a", "Dimension": "requests", "CustomerIdentifier": "c1", "CustomerAWSAccountId": "111111111111", "LicenseArn": "arn:1", "Value": {"IntegerValue": 5}, "ExpirationDate": 1900000000.0}),
        );
        state.entitlements.insert(
            "prod-a/e2".into(),
            json!({"ProductCode": "prod-a", "Dimension": "tokens", "CustomerIdentifier": "c2", "CustomerAWSAccountId": "222222222222", "LicenseArn": "arn:2", "Value": {"IntegerValue": 10}}),
        );
        let all =
            get_entitlements(&state, &json!({"ProductCode": "prod-a"}), "us-east-1").unwrap();
        assert_eq!(all["Entitlements"].as_array().unwrap().len(), 2);
        let filtered = get_entitlements(
            &state,
            &json!({"ProductCode": "prod-a", "Filter": {"DIMENSION": ["tokens"]}}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(filtered["Entitlements"].as_array().unwrap().len(), 1);
        assert_eq!(filtered["Entitlements"][0]["Dimension"], "tokens");
        let paged = get_entitlements(
            &state,
            &json!({"ProductCode": "prod-a", "MaxResults": 1}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(paged["Entitlements"].as_array().unwrap().len(), 1);
        assert_eq!(paged["NextToken"], "1");
    }

    #[test]
    fn agreement_lifecycle_follows_floci_statuses() {
        let state = fresh();
        let request = json!({
            "intent": "NEW",
            "agreementProposalIdentifier": "ap-test1",
            "requestedTerms": [{"termId": "term-1"}],
            "clientToken": "agree-token-1"
        });
        let created =
            handle_agreement(&state, "CreateAgreementRequest", &request, "us-east-1").unwrap();
        let request_id = created["agreementRequestId"].as_str().unwrap().to_owned();
        assert!(request_id.starts_with("ar-"));
        assert_eq!(created["chargeSummary"]["currencyCode"], "USD");
        assert_eq!(created["chargeSummary"]["newAgreementValue"], "0");
        let replay =
            handle_agreement(&state, "CreateAgreementRequest", &request, "us-east-1").unwrap();
        assert_eq!(replay["agreementRequestId"], request_id.as_str());
        let mut different = request.clone();
        different["requestedTerms"] = json!([{"termId": "term-2"}]);
        let error =
            handle_agreement(&state, "CreateAgreementRequest", &different, "us-east-1").unwrap_err();
        assert_eq!(
            error_message(error),
            "clientToken was already used with different parameters."
        );

        let accepted = handle_agreement(
            &state,
            "AcceptAgreementRequest",
            &json!({"agreementRequestId": request_id, "purchaseOrders": [{"purchaseOrderId": "po-1"}]}),
            "us-east-1",
        )
        .unwrap();
        let agreement_id = accepted["agreementId"].as_str().unwrap().to_owned();
        assert!(agreement_id.starts_with("agr-"));
        let described = handle_agreement(
            &state,
            "DescribeAgreement",
            &json!({"agreementId": agreement_id}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(described["status"], "ACTIVE");
        assert_eq!(described["agreementType"], "PurchaseAgreement");
        assert_eq!(described["initialAgreementId"], agreement_id.as_str());
        assert_eq!(described["acceptor"]["accountId"], "000000000000");
        assert_eq!(described["proposer"]["accountId"], "000000000000");
        assert!(described.get("acceptedTerms").is_none());
        assert!(described.get("purchaseOrders").is_none());
        assert_eq!(described["proposalSummary"]["resources"], json!([]));
        let terms = handle_agreement(
            &state,
            "GetAgreementTerms",
            &json!({"agreementId": agreement_id}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(terms["acceptedTerms"][0]["termId"], "term-1");
        let entitlements = handle_agreement(
            &state,
            "GetAgreementEntitlements",
            &json!({"agreementId": agreement_id}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(entitlements["agreementEntitlements"], json!([]));

        let search = handle_agreement(
            &state,
            "SearchAgreements",
            &json!({"filters": [{"name": "AgreementType", "values": ["PurchaseAgreement"]}]}),
            "us-east-1",
        )
        .unwrap();
        let summaries = search["agreementViewSummaries"].as_array().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0]["agreementId"], agreement_id.as_str());
        let error = handle_agreement(&state, "SearchAgreements", &json!({}), "us-east-1")
            .unwrap_err();
        assert_eq!(
            error_message(error),
            "AgreementType is required for SearchAgreements."
        );
        let error = handle_agreement(
            &state,
            "SearchAgreements",
            &json!({"filters": [{"name": "AgreementType", "values": ["PurchaseAgreement"]}], "sort": {"sortBy": "StartTime"}}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(error_message(error), "StartTime sorting requires PartyType=Proposer.");

        handle_agreement(
            &state,
            "CancelAgreement",
            &json!({"agreementId": agreement_id}),
            "us-east-1",
        )
        .unwrap();
        let cancelled = handle_agreement(
            &state,
            "DescribeAgreement",
            &json!({"agreementId": agreement_id}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(cancelled["status"], "CANCELLED");

        // New agreement for cancellation request flow.
        let request2 = handle_agreement(
            &state,
            "CreateAgreementRequest",
            &json!({"intent": "NEW", "agreementProposalIdentifier": "ap-two", "requestedTerms": [{"termId": "t2"}]}),
            "us-east-1",
        )
        .unwrap();
        let accepted2 = handle_agreement(
            &state,
            "AcceptAgreementRequest",
            &json!({"agreementRequestId": request2["agreementRequestId"]}),
            "us-east-1",
        )
        .unwrap();
        let agreement2 = accepted2["agreementId"].as_str().unwrap().to_owned();
        let cancellation = handle_agreement(
            &state,
            "SendAgreementCancellationRequest",
            &json!({"agreementId": agreement2, "reasonCode": "UNUSED", "description": "no longer needed"}),
            "us-east-1",
        )
        .unwrap();
        let cancellation_id = cancellation["agreementCancellationRequestId"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(cancellation["status"], "PENDING_APPROVAL");
        assert_eq!(cancellation["catalog"], "AWSMarketplace");
        let got_cancellation = handle_agreement(
            &state,
            "GetAgreementCancellationRequest",
            &json!({"agreementId": agreement2, "agreementCancellationRequestId": cancellation_id}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(got_cancellation["reasonCode"], "UNUSED");
        let listed = handle_agreement(
            &state,
            "ListAgreementCancellationRequests",
            &json!({"partyType": "Proposer"}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(listed["items"].as_array().unwrap().len(), 1);
        let approved = handle_agreement(
            &state,
            "AcceptAgreementCancellationRequest",
            &json!({"agreementId": agreement2, "agreementCancellationRequestId": cancellation_id}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(approved["status"], "APPROVED");
        let agreement2_described = handle_agreement(
            &state,
            "DescribeAgreement",
            &json!({"agreementId": agreement2}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(agreement2_described["status"], "CANCELLED");
    }

    #[test]
    fn agreement_payments_charges_and_billing_adjustments() {
        let state = fresh();
        let created_request = handle_agreement(
            &state,
            "CreateAgreementRequest",
            &json!({"intent": "NEW", "agreementProposalIdentifier": "ap-pay", "requestedTerms": [{"termId": "t1"}]}),
            "us-east-1",
        )
        .unwrap();
        let agreement_id = handle_agreement(
            &state,
            "AcceptAgreementRequest",
            &json!({"agreementRequestId": created_request["agreementRequestId"]}),
            "us-east-1",
        )
        .unwrap()["agreementId"]
            .as_str()
            .unwrap()
            .to_owned();

        let payment = handle_agreement(
            &state,
            "SendAgreementPaymentRequest",
            &json!({"agreementId": agreement_id, "termId": "t1", "name": "Invoice 1", "chargeAmount": "100", "currencyCode": "USD"}),
            "us-east-1",
        )
        .unwrap();
        let payment_id = payment["paymentRequestId"].as_str().unwrap().to_owned();
        assert!(payment_id.starts_with("pr-"));
        assert_eq!(payment["status"], "PENDING_APPROVAL");
        let approved = handle_agreement(
            &state,
            "AcceptAgreementPaymentRequest",
            &json!({"agreementId": agreement_id, "paymentRequestId": payment_id}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(approved["status"], "APPROVED");
        let charge_id = approved["chargeId"].as_str().unwrap().to_owned();
        assert!(charge_id.starts_with("ch-"));
        let listed = handle_agreement(
            &state,
            "ListAgreementPaymentRequests",
            &json!({"partyType": "Acceptor", "agreementId": agreement_id}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(listed["items"].as_array().unwrap().len(), 1);
        let charges = handle_agreement(
            &state,
            "ListAgreementCharges",
            &json!({"agreementId": agreement_id}),
            "us-east-1",
        )
        .unwrap();
        let charges = charges["items"].as_array().unwrap();
        assert_eq!(charges.len(), 1);
        assert_eq!(charges[0]["id"], charge_id.as_str());
        assert_eq!(charges[0]["amount"], "100");
        assert_eq!(charges[0]["revision"], 1);

        // Rejected payment request.
        let second_payment = handle_agreement(
            &state,
            "SendAgreementPaymentRequest",
            &json!({"agreementId": agreement_id, "termId": "t1", "name": "Invoice 2", "chargeAmount": "50"}),
            "us-east-1",
        )
        .unwrap();
        let rejected = handle_agreement(
            &state,
            "RejectAgreementPaymentRequest",
            &json!({"agreementId": agreement_id, "paymentRequestId": second_payment["paymentRequestId"]}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(rejected["status"], "REJECTED");

        let adjustments = handle_agreement(
            &state,
            "BatchCreateBillingAdjustmentRequest",
            &json!({"billingAdjustmentRequestEntries": [{"agreementId": agreement_id, "adjustmentReasonCode": "GOODWILL", "adjustmentAmount": "5", "currencyCode": "USD", "description": "credit"}]}),
            "us-east-1",
        )
        .unwrap();
        let items = adjustments["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["status"], "PENDING");
        assert_eq!(adjustments["errors"], json!([]));
        let adjustment_id = items[0]["billingAdjustmentRequestId"].as_str().unwrap().to_owned();
        let got = handle_agreement(
            &state,
            "GetBillingAdjustmentRequest",
            &json!({"agreementId": agreement_id, "billingAdjustmentRequestId": adjustment_id}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(got["adjustmentAmount"], "5");
        let listed_adjustments = handle_agreement(
            &state,
            "ListBillingAdjustmentRequests",
            &json!({"agreementId": agreement_id}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(listed_adjustments["items"].as_array().unwrap().len(), 1);
        let error = handle_agreement(
            &state,
            "GetBillingAdjustmentRequest",
            &json!({"agreementId": "other", "billingAdjustmentRequestId": adjustment_id}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 400));
        assert_eq!(
            error_message(error),
            format!("Billing adjustment request {adjustment_id} does not exist.")
        );

        let invoice = handle_agreement(
            &state,
            "ListAgreementInvoiceLineItems",
            &json!({"agreementId": agreement_id, "groupBy": "INVOICE_ID"}),
            "us-east-1",
        )
        .unwrap();
        assert_eq!(invoice["agreementInvoiceLineItemGroupSummaries"], json!([]));
        handle_agreement(
            &state,
            "UpdatePurchaseOrders",
            &json!({"purchaseOrders": [{"agreementId": agreement_id, "purchaseOrderId": "po-9"}]}),
            "us-east-1",
        )
        .unwrap();
        let error = handle_agreement(
            &state,
            "DescribeAgreement",
            &json!({"agreementId": "missing"}),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(error_message(error), "Agreement missing does not exist.");
        let error = handle_agreement(
            &state,
            "DescribeAgreement",
            &json!({"agreementId": agreement_id}),
            "us-west-2",
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "AWS Marketplace Agreement API is available only in us-east-1, us-iso-east-1, us-isob-east-1, us-isof-south-1, and eusc-de-east-1."
        );
    }
}
