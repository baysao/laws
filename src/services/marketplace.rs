//! AWS Marketplace (part A): Catalog, Discovery, Deployment, Reporting.
//!
//! Requests signed for `aws-marketplace` are moved onto `/_marketplace` by
//! `signed_route` so the Catalog operations (including TagResource and friends
//! shared with S3 Vectors) and the `/tags/{arn}` deployment tags route to this
//! service. Metadata only: change sets are applied synchronously on first read.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use axum::routing::{get, patch, post};
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};

use crate::config::account_id;
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::rest_json;
use crate::protocol::signed_route::credential_scope;

const CATALOG_REGION: &str = "us-east-1";
const CATALOG_NAME: &str = "AWSMarketplace";
const MAX_TAGS: usize = 50;

const SUPPORTED_CHANGE_TYPES: &[&str] = &[
    "AddDeliveryOptions", "AddDimension", "AddDimensions", "AddInstanceTypes", "AddRegions",
    "AddRepositories", "AddRevisions", "AllowProductProcurement", "AssociateAudience",
    "AssociateOffers", "AssociateSolution", "CreateBrandingSettings", "CreateExperience",
    "CreateOffer", "CreateOfferSet", "CreateOfferUsingResaleAuthorization", "CreateProcurementPolicy",
    "CreateProduct", "CreateReplacementOffer", "CreateReplacementOfferUsingResaleAuthorization",
    "CreateResaleAuthorization", "CreateSolution", "DenyProductProcurement", "DisassociateAudience",
    "DisassociateOffers", "DisassociateSolution", "ReleaseOffer", "ReleaseOfferSet", "ReleaseProduct",
    "ReleaseResaleAuthorization", "ReleaseSolution", "RestrictDeliveryOptions", "RestrictDimension",
    "RestrictExperience", "RestrictInstanceTypes", "RestrictRegions", "RestrictResaleAuthorization",
    "ReviveExperience", "UpdateAvailability", "UpdateBrandingSettings", "UpdateBuyerEngagementOptions",
    "UpdateBuyerTargetingTerms", "UpdateBuyerValidityTerms", "UpdateCustomerVerificationTerms",
    "UpdateDeliveryOptions", "UpdateDeliveryOptionsVisibility", "UpdateDimension", "UpdateExperience",
    "UpdateFutureRegionSupport", "UpdateInformation", "UpdateLegalTerms", "UpdateMarkup",
    "UpdatePaymentScheduleTerms", "UpdatePricingTerms", "UpdateProcurementPolicy", "UpdateRelatedProducts",
    "UpdateRenewalTerms", "UpdateSupportTerms", "UpdateTargeting", "UpdateValidityTerms", "UpdateVisibility",
];

const FACET_TYPES: &[&str] = &[
    "AVERAGE_CUSTOMER_RATING",
    "CATEGORY",
    "PUBLISHER",
    "FULFILLMENT_OPTION_TYPE",
    "PRICING_MODEL",
    "PRICING_UNIT",
    "DEPLOYED_ON_AWS",
    "NUMBER_OF_PRODUCTS",
];

const SEARCH_FILTER_TYPES: &[&str] = &[
    "MIN_AVERAGE_CUSTOMER_RATING",
    "MAX_AVERAGE_CUSTOMER_RATING",
    "CATEGORY",
    "PUBLISHER",
    "FULFILLMENT_OPTION_TYPE",
    "PRICING_MODEL",
    "PRICING_UNIT",
    "DEPLOYED_ON_AWS",
    "NUMBER_OF_PRODUCTS",
];

pub struct MarketplaceState {
    pub(crate) entities: PersistedDashMap<Value>,
    pub(crate) change_sets: PersistedDashMap<Value>,
    pub(crate) resource_policies: PersistedDashMap<Value>,
    pub(crate) tags: PersistedDashMap<Value>,
    pub(crate) assessments: PersistedDashMap<Value>,
    pub(crate) deployment_parameters: PersistedDashMap<Value>,
    pub(crate) deployment_idempotency: PersistedDashMap<Value>,
    pub(crate) turn: Mutex<()>,
}

impl MarketplaceState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            entities: PersistedDashMap::new("marketplace_entities", db),
            change_sets: PersistedDashMap::new("marketplace_change_sets", db),
            resource_policies: PersistedDashMap::new("marketplace_resource_policies", db),
            tags: PersistedDashMap::new("marketplace_tags", db),
            assessments: PersistedDashMap::new("marketplace_assessments", db),
            deployment_parameters: PersistedDashMap::new("marketplace_deployment_parameters", db),
            deployment_idempotency: PersistedDashMap::new(
                "marketplace_deployment_idempotency",
                db,
            ),
            turn: Mutex::new(()),
        }
    }
}

type App = State<Arc<MarketplaceState>>;
type OpResult = Result<(u16, Value), LawsError>;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<MarketplaceState>) -> axum::Router {
    axum::Router::new()
        .route("/BatchDescribeEntities", post(batch_describe_entities_h))
        .route("/CancelChangeSet", patch(cancel_change_set_h))
        .route("/DeleteResourcePolicy", axum::routing::delete(delete_resource_policy_h))
        .route("/DescribeAssessment", post(describe_assessment_h))
        .route("/DescribeChangeSet", get(describe_change_set_h))
        .route("/DescribeEntity", get(describe_entity_h))
        .route("/GetResourcePolicy", get(get_resource_policy_h))
        .route("/ListAssessments", post(list_assessments_h))
        .route("/ListChangeSets", post(list_change_sets_h))
        .route("/ListEntities", post(list_entities_h))
        .route("/ListTagsForResource", post(list_tags_for_resource_h))
        .route("/PutResourcePolicy", post(put_resource_policy_h))
        .route("/StartChangeSet", post(start_change_set_h))
        .route("/TagResource", post(tag_resource_h))
        .route("/UntagResource", post(untag_resource_h))
        .route("/2026-02-05/{operation}", post(discovery_op_h))
        .route(
            "/catalogs/{catalog}/products/{product_id}/deployment-parameters",
            post(put_deployment_parameter_h),
        )
        .route(
            "/tags/{*arn}",
            get(deployment_tags_list_h)
                .post(deployment_tag_h)
                .delete(deployment_untag_h),
        )
        .route("/getBuyerDashboard", post(buyer_dashboard_h))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Common helpers
// ---------------------------------------------------------------------------

fn service_error(code: &'static str, status: u16, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status,
        message: message.into(),
    }
}

fn catalog_validation(message: impl Into<String>) -> LawsError {
    service_error("ValidationException", 422, message)
}

fn discovery_validation(message: impl Into<String>) -> LawsError {
    service_error("ValidationException", 400, message)
}

fn deployment_validation(message: impl Into<String>) -> LawsError {
    service_error("ValidationException", 400, message)
}

fn reporting_bad_request(message: impl Into<String>) -> LawsError {
    service_error("BadRequestException", 400, message)
}

fn marketplace_not_found(kind: &str, id: &str) -> LawsError {
    service_error(
        "ResourceNotFoundException",
        404,
        format!("{kind} {id} was not found."),
    )
}

fn request_region(headers: &HeaderMap, uri: &Uri) -> String {
    credential_scope(headers, uri.query())
        .map(|scope| scope.region)
        .filter(|region| !region.is_empty())
        .unwrap_or_else(|| CATALOG_REGION.to_owned())
}

fn parse_body(raw: &[u8], error: fn(String) -> LawsError) -> Result<Value, LawsError> {
    if raw.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok(Value::Object(Map::new()));
    }
    let parsed: Value = serde_json::from_slice(raw)
        .map_err(|_| error("Request body is not valid JSON.".to_owned()))?;
    if !parsed.is_object() {
        return Err(error("Request body must be a JSON object.".to_owned()));
    }
    Ok(parsed)
}

fn finish(result: OpResult) -> Response {
    match result {
        Ok((204, _)) => rest_json::no_content(),
        Ok((status, body)) => rest_json::json_response(
            StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            body,
        ),
        Err(error) => rest_json::error_response(&error),
    }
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

fn field_text(request: &Value, field: &str) -> Option<String> {
    opt_scalar(request.get(field))
}

fn required_text(
    request: &Value,
    field: &str,
    error: fn(String) -> LawsError,
) -> Result<String, LawsError> {
    match request.get(field) {
        Some(Value::String(text)) if !text.trim().is_empty() => Ok(text.clone()),
        _ => Err(error(format!("{field} is required."))),
    }
}

fn require_array<'a>(
    request: &'a Value,
    field: &str,
    error: fn(String) -> LawsError,
) -> Result<&'a Vec<Value>, LawsError> {
    match request.get(field) {
        Some(Value::Array(items)) => Ok(items),
        _ => Err(error(format!("{field} is required and must be an array."))),
    }
}

fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

fn now_instant() -> DateTime<Utc> {
    chrono::Utc::now()
}

fn compact_id(length: usize) -> String {
    let value = uuid::Uuid::new_v4().simple().to_string();
    value[..length].to_owned()
}

fn parse_instant(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|value| value.with_timezone(&Utc))
}

fn json_int_default(value: Option<&Value>, default: i64) -> i64 {
    match value {
        Some(Value::Number(number)) => number.as_i64().unwrap_or(default),
        _ => default,
    }
}

fn is_int_node(value: &Value) -> bool {
    value.is_i64() || value.is_u64()
}

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

fn validate_catalog_region(region: &str) -> Result<(), LawsError> {
    if region == CATALOG_REGION {
        Ok(())
    } else {
        Err(catalog_validation(
            "AWS Marketplace Catalog API is available only in us-east-1.",
        ))
    }
}

fn require_catalog(catalog: Option<&str>) -> Result<(), LawsError> {
    match catalog {
        None | Some("") => Err(catalog_validation("Catalog is required.")),
        Some(value) if value.trim().is_empty() => Err(catalog_validation("Catalog is required.")),
        Some(value) if value != CATALOG_NAME => {
            Err(catalog_validation("Catalog must be AWSMarketplace."))
        }
        _ => Ok(()),
    }
}

fn base_entity_type(entity_type: &str) -> String {
    match entity_type.find('@') {
        Some(index) => entity_type[..index].to_owned(),
        None => entity_type.to_owned(),
    }
}

fn id_for_type(entity_type: &str) -> String {
    let prefix = if entity_type.to_lowercase().contains("offer") {
        "offer-"
    } else {
        "prod-"
    };
    format!("{prefix}{}", compact_id(16))
}

fn arn(region: &str, resource: &str) -> String {
    format!(
        "arn:aws:aws-marketplace:{region}:{}:{resource}",
        account_id()
    )
}

fn change_set_key(id: &str) -> String {
    id.to_owned()
}

fn get_change_set(
    state: &MarketplaceState,
    id: Option<&str>,
) -> Result<Value, LawsError> {
    let Some(id) = id.filter(|value| !value.trim().is_empty()) else {
        return Err(catalog_validation("ChangeSetId is required."));
    };
    let Some(node) = state
        .change_sets
        .get(id)
        .map(|entry| entry.value().clone())
    else {
        return Err(marketplace_not_found("Change set", id));
    };
    if !node.is_object() {
        return Err(service_error(
            "InternalServiceException",
            500,
            "Stored change set is invalid.",
        ));
    }
    Ok(node)
}

fn ensure_stored_region(change_set: &Value, region: &str) -> Result<(), LawsError> {
    let stored = change_set
        .get("_Region")
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .unwrap_or_else(|| CATALOG_REGION.to_owned());
    if stored != region {
        return Err(marketplace_not_found(
            "Change set",
            &change_set
                .get("ChangeSetId")
                .map(scalar_text)
                .unwrap_or_default(),
        ));
    }
    Ok(())
}

fn ids_body(change_set: &Value) -> Value {
    json!({
        "ChangeSetId": change_set.get("ChangeSetId").cloned().unwrap_or(Value::Null),
        "ChangeSetArn": change_set.get("ChangeSetArn").cloned().unwrap_or(Value::Null)
    })
}

fn public_change_set(change_set: &Value) -> Value {
    let mut copy = change_set.clone();
    if let Some(map) = copy.as_object_mut() {
        map.remove("ClientRequestToken");
        map.remove("_IdempotencyRequest");
        map.remove("_Region");
    }
    copy
}

fn apply_validation_ok(change: &Value) -> bool {
    let Some(map) = change.as_object() else {
        return false;
    };
    let Some(change_type) = map.get("ChangeType").and_then(Value::as_str) else {
        return false;
    };
    if !SUPPORTED_CHANGE_TYPES.contains(&change_type) {
        return false;
    }
    let Some(entity) = map.get("Entity").and_then(Value::as_object) else {
        return false;
    };
    let type_ok = entity
        .get("Type")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty());
    let identifier_ok = entity
        .get("Identifier")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty());
    type_ok && identifier_ok
}

/// Applies a change set as a unit: every change is validated first, and a
/// change set with an invalid change ends FAILED with no entity written.
fn apply_change_set(state: &MarketplaceState, change_set: &mut Value) {
    if let Some(map) = change_set.as_object_mut() {
        map.insert("Status".into(), json!("APPLYING"));
    }
    let region = change_set
        .get("_Region")
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .unwrap_or_else(|| CATALOG_REGION.to_owned());
    let intent = change_set
        .get("Intent")
        .map(scalar_text)
        .unwrap_or_else(|| "APPLY".to_owned());
    let changes: Vec<Value> = change_set
        .get("ChangeSet")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if intent != "VALIDATE" {
        if !changes.iter().all(apply_validation_ok) {
            if let Some(map) = change_set.as_object_mut() {
                map.insert("Status".into(), json!("FAILED"));
                map.insert("EndTime".into(), json!(now_iso()));
            }
            return;
        }
        for change in &changes {
            let change_type = change
                .get("ChangeType")
                .map(scalar_text)
                .unwrap_or_default();
            let entity_ref = change.get("Entity").cloned().unwrap_or(Value::Null);
            let entity_type = entity_ref.get("Type").map(scalar_text).unwrap_or_default();
            let id = entity_ref
                .get("Identifier")
                .map(scalar_text)
                .unwrap_or_default();
            if change_type.to_lowercase().starts_with("delete") {
                state.entities.remove(&id);
                continue;
            }
            let mut entity = match state
                .entities
                .get(&id)
                .filter(|entry| entry.value().is_object())
                .map(|entry| entry.value().clone())
            {
                Some(existing) => existing,
                None => Value::Object(Map::new()),
            };
            if let Some(map) = entity.as_object_mut() {
                map.insert("EntityType".into(), json!(entity_type));
                map.insert("EntityIdentifier".into(), json!(id));
                map.insert("EntityId".into(), json!(id));
                map.insert(
                    "EntityArn".into(),
                    json!(arn(
                        &region,
                        &format!(
                            "AWSMarketplace/{}/{}",
                            base_entity_type(&entity_type),
                            id
                        )
                    )),
                );
                map.insert("LastModifiedDate".into(), json!(now_iso()));
                if let Some(details) = change
                    .get("DetailsDocument")
                    .filter(|value| !value.is_null())
                {
                    map.insert("DetailsDocument".into(), details.clone());
                }
                if let Some(legacy) = change.get("Details").filter(|value| !value.is_null()) {
                    let legacy_text = scalar_text(legacy);
                    map.insert("Details".into(), json!(legacy_text));
                    if !map.contains_key("DetailsDocument") {
                        if let Ok(parsed) = serde_json::from_str::<Value>(&legacy_text) {
                            map.insert("DetailsDocument".into(), parsed);
                        }
                    }
                }
            }
            state.entities.insert(id, entity);
        }
    }
    if let Some(map) = change_set.as_object_mut() {
        map.insert("Status".into(), json!("SUCCEEDED"));
        map.insert("EndTime".into(), json!(now_iso()));
    }
}

fn complete_pending(state: &MarketplaceState) {
    let keys: Vec<String> = state
        .change_sets
        .iter()
        .map(|entry| entry.key().clone())
        .collect();
    for key in keys {
        let Some(mut cs) = state
            .change_sets
            .get(&key)
            .map(|entry| entry.value().clone())
        else {
            continue;
        };
        if !cs.is_object() {
            continue;
        }
        let region = cs
            .get("_Region")
            .filter(|value| !value.is_null())
            .map(scalar_text)
            .unwrap_or_else(|| CATALOG_REGION.to_owned());
        let status = cs.get("Status").map(scalar_text).unwrap_or_default();
        if region == CATALOG_REGION && status == "PREPARING" {
            apply_change_set(state, &mut cs);
            state.change_sets.insert(key, cs);
        }
    }
}

fn start_change_set(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    let catalog = field_text(request, "Catalog");
    require_catalog(catalog.as_deref())?;
    let changes = require_array(request, "ChangeSet", catalog_validation)?;
    if changes.is_empty() || changes.len() > 20 {
        return Err(catalog_validation(
            "ChangeSet must contain between 1 and 20 changes.",
        ));
    }
    let token = match request.get("ClientRequestToken") {
        Some(Value::String(text)) if !text.trim().is_empty() => Some(text.clone()),
        _ => None,
    };
    if let Some(token) = &token {
        let valid = (1..=64).contains(&token.chars().count())
            && token
                .bytes()
                .all(|byte| (0x21..=0x7E).contains(&byte));
        if !valid {
            return Err(catalog_validation(
                "ClientRequestToken must contain 1 to 64 visible ASCII characters.",
            ));
        }
    }
    let name = match request.get("ChangeSetName") {
        Some(Value::String(text)) if !text.trim().is_empty() => Some(text.clone()),
        _ => None,
    };
    if let Some(name) = &name {
        let length = name.chars().count();
        let valid = (1..=100).contains(&length)
            && name.chars().all(|character| {
                character.is_alphanumeric()
                    || character.is_whitespace()
                    || matches!(character, '_' | '+' | '=' | '.' | ':' | '@' | '-')
            });
        if !valid {
            return Err(catalog_validation("ChangeSetName is invalid."));
        }
    }
    let intent = request
        .get("Intent")
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .unwrap_or_else(|| "APPLY".to_owned());
    if intent != "APPLY" && intent != "VALIDATE" {
        return Err(catalog_validation("Intent must be APPLY or VALIDATE."));
    }
    if let Some(token) = &token {
        let existing: Vec<Value> = state
            .change_sets
            .iter()
            .map(|entry| entry.value().clone())
            .collect();
        for change_set in existing {
            let stored_token = change_set
                .get("ClientRequestToken")
                .filter(|value| !value.is_null())
                .map(scalar_text);
            if stored_token.as_deref() != Some(token.as_str()) {
                continue;
            }
            let matches = change_set
                .get("_IdempotencyRequest")
                .is_some_and(|stored| stored == request);
            if !matches {
                return Err(catalog_validation(
                    "ClientRequestToken was already used with different parameters.",
                ));
            }
            return Ok((200, ids_body(&change_set)));
        }
    }
    let normalized = normalize_changes(changes, region)?;
    validate_no_duplicate_changes(&normalized)?;
    let id = format!("cs-{}", compact_id(16));
    let change_set_arn = arn(region, &format!("AWSMarketplace/ChangeSet/{id}"));
    let mut change_set = Map::new();
    change_set.insert("ChangeSetId".into(), json!(id));
    change_set.insert("ChangeSetArn".into(), json!(change_set_arn));
    if let Some(name) = &name {
        change_set.insert("ChangeSetName".into(), json!(name));
    }
    change_set.insert("Intent".into(), json!(intent));
    change_set.insert("StartTime".into(), json!(now_iso()));
    change_set.insert("Status".into(), json!("PREPARING"));
    change_set.insert("_Region".into(), json!(region));
    change_set.insert("ChangeSet".into(), Value::Array(normalized));
    if let Some(token) = &token {
        change_set.insert("ClientRequestToken".into(), json!(token));
        change_set.insert("_IdempotencyRequest".into(), request.clone());
    }
    let change_set = Value::Object(change_set);
    state
        .change_sets
        .insert(change_set_key(&id), change_set.clone());
    if let Some(Value::Array(change_set_tags)) = request.get("ChangeSetTags") {
        state
            .tags
            .insert(change_set_arn, Value::Array(change_set_tags.clone()));
    }
    Ok((200, ids_body(&change_set)))
}

fn normalize_changes(changes: &[Value], region: &str) -> Result<Vec<Value>, LawsError> {
    let mut out = Vec::new();
    for raw in changes {
        let Some(map) = raw.as_object() else {
            return Err(catalog_validation(
                "Each ChangeSet entry must be an object.",
            ));
        };
        let mut change = map.clone();
        let change_type = required_text(raw, "ChangeType", catalog_validation)?;
        if !SUPPORTED_CHANGE_TYPES.contains(&change_type.as_str()) {
            return Err(catalog_validation(format!(
                "Unsupported ChangeType: {change_type}."
            )));
        }
        let Some(entity) = change.get("Entity").filter(|value| value.is_object()).cloned() else {
            return Err(catalog_validation("Each change requires Entity."));
        };
        let mut entity_map = entity.as_object().cloned().unwrap_or_default();
        let entity_type = required_text(&Value::Object(entity_map.clone()), "Type", catalog_validation)?;
        let identifier = match entity_map.get("Identifier") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) if !text.trim().is_empty() && text != "@1" => {
                Some(text.clone())
            }
            Some(Value::String(text)) if text == "@1" => None,
            Some(_) => None,
        };
        let identifier = match identifier {
            Some(identifier) => identifier,
            None => {
                let generated = id_for_type(&entity_type);
                entity_map.insert("Identifier".into(), json!(generated));
                generated
            }
        };
        change.insert("Entity".into(), Value::Object(entity_map));
        change.insert(
            "EntityArn".into(),
            json!(arn(
                region,
                &format!(
                    "AWSMarketplace/{}/{}",
                    base_entity_type(&entity_type),
                    identifier
                )
            )),
        );
        out.push(Value::Object(change));
    }
    Ok(out)
}

fn validate_no_duplicate_changes(changes: &[Value]) -> Result<(), LawsError> {
    let mut seen: HashSet<String> = HashSet::new();
    for change in changes {
        let key = format!(
            "{}|{}",
            change.get("ChangeType").map(scalar_text).unwrap_or_default(),
            change
                .get("Entity")
                .and_then(|entity| entity.get("Identifier"))
                .map(scalar_text)
                .unwrap_or_default()
        );
        if !seen.insert(key) {
            return Err(catalog_validation(
                "A change set cannot contain the same change type for the same entity more than once.",
            ));
        }
    }
    Ok(())
}

fn cancel_change_set(
    state: &MarketplaceState,
    catalog: Option<&str>,
    id: Option<&str>,
    region: &str,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    require_catalog(catalog)?;
    let mut change_set = get_change_set(state, id)?;
    ensure_stored_region(&change_set, region)?;
    let status = change_set.get("Status").map(scalar_text).unwrap_or_default();
    if status != "PREPARING" && status != "APPLYING" {
        return Err(service_error(
            "ResourceInUseException",
            423,
            format!("Change set cannot be cancelled in status {status}."),
        ));
    }
    if let Some(map) = change_set.as_object_mut() {
        map.insert("Status".into(), json!("CANCELLED"));
        map.insert("EndTime".into(), json!(now_iso()));
    }
    let change_set_id = change_set
        .get("ChangeSetId")
        .map(scalar_text)
        .unwrap_or_default();
    state
        .change_sets
        .insert(change_set_key(&change_set_id), change_set.clone());
    Ok((200, ids_body(&change_set)))
}

fn describe_change_set(
    state: &MarketplaceState,
    catalog: Option<&str>,
    id: Option<&str>,
    region: &str,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    require_catalog(catalog)?;
    let mut change_set = get_change_set(state, id)?;
    ensure_stored_region(&change_set, region)?;
    if change_set.get("Status").map(scalar_text).as_deref() == Some("PREPARING") {
        apply_change_set(state, &mut change_set);
        let change_set_id = change_set
            .get("ChangeSetId")
            .map(scalar_text)
            .unwrap_or_default();
        state
            .change_sets
            .insert(change_set_key(&change_set_id), change_set.clone());
    }
    Ok((200, public_change_set(&change_set)))
}

fn base_entity_type_ref(value: &Value) -> String {
    base_entity_type(&value.get("EntityType").map(scalar_text).unwrap_or_default())
}

fn change_summary(change_set: &Value) -> Value {
    let mut out = Map::new();
    for field in [
        "ChangeSetId",
        "ChangeSetArn",
        "ChangeSetName",
        "StartTime",
        "EndTime",
        "Status",
    ] {
        if let Some(value) = change_set.get(field) {
            out.insert(field.into(), value.clone());
        }
    }
    let mut ids: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    if let Some(Value::Array(changes)) = change_set.get("ChangeSet") {
        for change in changes {
            let id = change
                .get("Entity")
                .and_then(|entity| entity.get("Identifier"))
                .map(scalar_text)
                .unwrap_or_default();
            if seen.insert(id.clone()) {
                ids.push(json!(id));
            }
        }
    }
    out.insert("EntityIdList".into(), Value::Array(ids));
    Value::Object(out)
}

fn contains_string(values: &[Value], expected: &str) -> bool {
    values
        .iter()
        .any(|value| value.is_string() && value.as_str() == Some(expected))
}

fn compare_time(actual: Option<&str>, values: &[Value], before: bool) -> Result<bool, LawsError> {
    let Some(actual) = actual else {
        return Ok(false);
    };
    let Some(actual) = parse_instant(actual) else {
        return Ok(false);
    };
    for value in values {
        let Some(text) = value.as_str() else {
            return Err(catalog_validation(
                "Time filters must use ISO-8601 timestamps.",
            ));
        };
        let Some(boundary) = parse_instant(text) else {
            return Err(catalog_validation(
                "Time filters must use ISO-8601 timestamps.",
            ));
        };
        if if before {
            actual < boundary
        } else {
            actual > boundary
        } {
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_filter_list(filters: &Value) -> Result<&Vec<Value>, LawsError> {
    match filters {
        Value::Array(items) if !items.is_empty() && items.len() <= 8 => Ok(items),
        _ => Err(catalog_validation(
            "FilterList must contain between 1 and 8 filters.",
        )),
    }
}

fn matches_change_set_filters(
    change_set: &Value,
    filters: Option<&Value>,
) -> Result<bool, LawsError> {
    let Some(filters) = filters.filter(|value| !value.is_null()) else {
        return Ok(true);
    };
    let items = validate_filter_list(filters)?;
    for filter in items {
        let name = required_text(filter, "Name", catalog_validation)?;
        let values = require_array(filter, "ValueList", catalog_validation)?;
        if values.is_empty() || values.len() > 10 {
            return Err(catalog_validation(
                "Filter ValueList must contain between 1 and 10 values.",
            ));
        }
        let matched = match name.as_str() {
            "ChangeSetName" => contains_string(
                values,
                &change_set
                    .get("ChangeSetName")
                    .map(scalar_text)
                    .unwrap_or_default(),
            ),
            "Status" => contains_string(
                values,
                &change_set.get("Status").map(scalar_text).unwrap_or_default(),
            ),
            "EntityId" => change_set
                .get("ChangeSet")
                .and_then(Value::as_array)
                .is_some_and(|changes| {
                    changes.iter().any(|change| {
                        contains_string(
                            values,
                            &change
                                .get("Entity")
                                .and_then(|entity| entity.get("Identifier"))
                                .map(scalar_text)
                                .unwrap_or_default(),
                        )
                    })
                }),
            "BeforeStartTime" => compare_time(
                change_set.get("StartTime").and_then(Value::as_str),
                values,
                true,
            )?,
            "AfterStartTime" => compare_time(
                change_set.get("StartTime").and_then(Value::as_str),
                values,
                false,
            )?,
            "BeforeEndTime" => compare_time(
                change_set.get("EndTime").and_then(Value::as_str),
                values,
                true,
            )?,
            "AfterEndTime" => compare_time(
                change_set.get("EndTime").and_then(Value::as_str),
                values,
                false,
            )?,
            "Scope" => !contains_string(values, "SharedWithMe"),
            _ => {
                return Err(catalog_validation(format!(
                    "Unsupported ListChangeSets filter: {name}."
                )))
            }
        };
        if !matched {
            return Ok(false);
        }
    }
    Ok(true)
}

fn validate_sort_order(sort: Option<&Value>) -> Result<(), LawsError> {
    let Some(sort) = sort.filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let order = sort.get("SortOrder").filter(|value| !value.is_null());
    if let Some(order) = order {
        let text = scalar_text(order);
        if text != "ASCENDING" && text != "DESCENDING" {
            return Err(catalog_validation(
                "SortOrder must be ASCENDING or DESCENDING.",
            ));
        }
    }
    Ok(())
}

fn sort_change_sets(values: &mut [Value], sort: Option<&Value>) -> Result<(), LawsError> {
    let sort_by = sort
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .get("SortBy")
                .filter(|inner| !inner.is_null())
                .map(scalar_text)
                .unwrap_or_else(|| "StartTime".to_owned())
        })
        .unwrap_or_else(|| "StartTime".to_owned());
    if sort_by != "StartTime" && sort_by != "EndTime" {
        return Err(catalog_validation(
            "ListChangeSets SortBy must be StartTime or EndTime.",
        ));
    }
    let ascending = sort
        .filter(|value| !value.is_null())
        .and_then(|value| value.get("SortOrder"))
        .is_some_and(|value| scalar_text(value) == "ASCENDING");
    validate_sort_order(sort)?;
    values.sort_by_key(|value| {
        value
            .get(&sort_by)
            .filter(|inner| !inner.is_null())
            .map(scalar_text)
            .unwrap_or_default()
    });
    if !ascending {
        values.reverse();
    }
    Ok(())
}

fn sort_entities(values: &mut [Value], sort: Option<&Value>) -> Result<(), LawsError> {
    let sort_by = sort
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .get("SortBy")
                .filter(|inner| !inner.is_null())
                .map(scalar_text)
                .unwrap_or_else(|| "LastModifiedDate".to_owned())
        })
        .unwrap_or_else(|| "LastModifiedDate".to_owned());
    if sort_by != "LastModifiedDate" && sort_by != "EntityId" {
        return Err(catalog_validation(
            "ListEntities SortBy must be LastModifiedDate or EntityId.",
        ));
    }
    let ascending = sort
        .filter(|value| !value.is_null())
        .and_then(|value| value.get("SortOrder"))
        .is_some_and(|value| scalar_text(value) == "ASCENDING");
    validate_sort_order(sort)?;
    values.sort_by_key(|value| {
        value
            .get(&sort_by)
            .filter(|inner| !inner.is_null())
            .map(scalar_text)
            .unwrap_or_default()
    });
    if !ascending {
        values.reverse();
    }
    Ok(())
}

fn decode_page_token(token: Option<&str>) -> Result<usize, LawsError> {
    let Some(token) = token.filter(|value| !value.trim().is_empty()) else {
        return Ok(0);
    };
    match token.parse::<i64>() {
        Ok(offset) if offset >= 0 => Ok(offset as usize),
        _ => Err(catalog_validation("NextToken is invalid.")),
    }
}

fn catalog_page(
    name: &str,
    values: &[Value],
    request: &Value,
    default_size: usize,
    min: usize,
    max: usize,
) -> Result<Value, LawsError> {
    let size = match request.get("MaxResults") {
        Some(value) if is_int_node(value) => {
            value.as_i64().unwrap_or(default_size as i64) as usize
        }
        _ => default_size,
    };
    if size < min || size > max {
        return Err(catalog_validation("MaxResults is out of range."));
    }
    let offset = decode_page_token(request.get("NextToken").and_then(Value::as_str))?;
    if offset > values.len() {
        return Err(catalog_validation("NextToken is invalid."));
    }
    let end = std::cmp::min(values.len(), offset + size);
    let mut out = Map::new();
    out.insert(name.into(), Value::Array(values[offset..end].to_vec()));
    if end < values.len() {
        out.insert("NextToken".into(), json!(end.to_string()));
    }
    Ok(Value::Object(out))
}

fn list_change_sets(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    let catalog = field_text(request, "Catalog");
    require_catalog(catalog.as_deref())?;
    complete_pending(state);
    let mut all: Vec<Value> = state
        .change_sets
        .iter()
        .map(|entry| entry.value().clone())
        .filter(|value| {
            value
                .get("_Region")
                .filter(|region_value| !region_value.is_null())
                .map(scalar_text)
                .unwrap_or_else(|| CATALOG_REGION.to_owned())
                == region
        })
        .collect();
    let filter_list = request.get("FilterList");
    let mut filtered = Vec::new();
    for change_set in all.into_iter() {
        if matches_change_set_filters(&change_set, filter_list)? {
            filtered.push(change_set);
        }
    }
    all = filtered;
    sort_change_sets(&mut all, request.get("Sort"))?;
    let summaries: Vec<Value> = all.iter().map(change_summary).collect();
    let page = catalog_page("ChangeSetSummaryList", &summaries, request, 20, 1, 20)?;
    Ok((200, page))
}

fn describe_entity(
    state: &MarketplaceState,
    catalog: Option<&str>,
    id: Option<&str>,
    region: &str,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    require_catalog(catalog)?;
    complete_pending(state);
    let Some(id) = id.filter(|value| !value.trim().is_empty()) else {
        return Err(marketplace_not_found("Entity", "null"));
    };
    let Some(entity) = state
        .entities
        .get(id)
        .map(|entry| entry.value().clone())
    else {
        return Err(marketplace_not_found("Entity", id));
    };
    Ok((200, entity))
}

fn entity_name(entity: &Value) -> String {
    if let Some(details) = entity
        .get("DetailsDocument")
        .filter(|value| value.is_object())
    {
        for field in ["ProductTitle", "OfferName", "OfferSetName", "Name", "Title"] {
            if let Some(value) = details.get(field).filter(|value| !value.is_null()) {
                let text = scalar_text(value);
                if !text.trim().is_empty() {
                    return text;
                }
            }
        }
    }
    entity
        .get("EntityIdentifier")
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .unwrap_or_default()
}

fn entity_summary(entity: &Value) -> Value {
    let entity_type = base_entity_type_ref(entity);
    json!({
        "Name": entity_name(entity),
        "EntityType": entity_type,
        "EntityId": entity.get("EntityId").map(scalar_text).unwrap_or_default(),
        "EntityArn": entity.get("EntityArn").map(scalar_text).unwrap_or_default(),
        "LastModifiedDate": entity.get("LastModifiedDate").map(scalar_text).unwrap_or_default()
    })
}

fn requests_shared_scope(filters: Option<&Value>) -> bool {
    let Some(Value::Array(items)) = filters else {
        return false;
    };
    for filter in items {
        if filter.get("Name").map(scalar_text).as_deref() == Some("Scope") {
            if let Some(Value::Array(values)) = filter.get("ValueList") {
                if values.iter().any(|value| scalar_text(value) == "SharedWithMe") {
                    return true;
                }
            }
        }
    }
    false
}

fn matches_entity_filters(entity: &Value, filters: Option<&Value>) -> Result<bool, LawsError> {
    let Some(filters) = filters.filter(|value| !value.is_null()) else {
        return Ok(true);
    };
    let items = validate_filter_list(filters)?;
    for filter in items {
        let name = required_text(filter, "Name", catalog_validation)?;
        let values = require_array(filter, "ValueList", catalog_validation)?;
        if values.is_empty() || values.len() > 10 {
            return Err(catalog_validation(
                "Filter ValueList must contain between 1 and 10 values.",
            ));
        }
        if name == "Scope" {
            if contains_string(values, "SharedWithMe") {
                return Ok(false);
            }
            continue;
        }
        if name != "EntityId" {
            return Err(catalog_validation(format!(
                "Unsupported ListEntities filter: {name}."
            )));
        }
        if !contains_string(
            values,
            &entity.get("EntityId").map(scalar_text).unwrap_or_default(),
        ) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn list_entities(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    let catalog = field_text(request, "Catalog");
    require_catalog(catalog.as_deref())?;
    let entity_type = required_text(request, "EntityType", catalog_validation)?;
    let ownership = request
        .get("OwnershipType")
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .unwrap_or_else(|| "SELF".to_owned());
    if ownership != "SELF" && ownership != "SHARED" {
        return Err(catalog_validation("OwnershipType must be SELF or SHARED."));
    }
    complete_pending(state);
    if ownership == "SHARED" || requests_shared_scope(request.get("FilterList")) {
        let page = catalog_page("EntitySummaryList", &[], request, 20, 1, 50)?;
        return Ok((200, page));
    }
    if request
        .get("EntityTypeFilters")
        .is_some_and(|value| !value.is_null())
    {
        return Err(catalog_validation(
            "EntityTypeFilters are not supported by this local catalog implementation.",
        ));
    }
    if request
        .get("EntityTypeSort")
        .is_some_and(|value| !value.is_null())
    {
        return Err(catalog_validation(
            "EntityTypeSort is not supported by this local catalog implementation.",
        ));
    }
    let filter_list = request.get("FilterList");
    let mut list: Vec<Value> = Vec::new();
    for entity in state.entities.iter().map(|entry| entry.value().clone()) {
        if base_entity_type_ref(&entity) != entity_type {
            continue;
        }
        if !matches_entity_filters(&entity, filter_list)? {
            continue;
        }
        list.push(entity);
    }
    sort_entities(&mut list, request.get("Sort"))?;
    let summaries: Vec<Value> = list.iter().map(entity_summary).collect();
    let page = catalog_page("EntitySummaryList", &summaries, request, 20, 1, 50)?;
    Ok((200, page))
}

fn batch_describe_entities(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    let inputs = require_array(request, "EntityRequestList", catalog_validation)?;
    if inputs.is_empty() || inputs.len() > 20 {
        return Err(catalog_validation(
            "EntityRequestList must contain between 1 and 20 items.",
        ));
    }
    complete_pending(state);
    let mut details = Map::new();
    let mut errors = Map::new();
    for input in inputs {
        let catalog = required_text(input, "Catalog", catalog_validation)?;
        let id = required_text(input, "EntityId", catalog_validation)?;
        if catalog != CATALOG_NAME {
            errors.insert(
                id,
                json!({"ErrorCode": "ValidationException", "ErrorMessage": "Catalog must be AWSMarketplace."}),
            );
            continue;
        }
        match state.entities.get(&id).map(|entry| entry.value().clone()) {
            Some(entity) if entity.is_object() => {
                details.insert(id, entity);
            }
            _ => {
                errors.insert(
                    id,
                    json!({"ErrorCode": "ResourceNotFoundException", "ErrorMessage": "Entity not found."}),
                );
            }
        }
    }
    Ok((
        200,
        json!({"EntityDetails": Value::Object(details), "Errors": Value::Object(errors)}),
    ))
}

fn ensure_resource(state: &MarketplaceState, resource_arn: &str) -> Result<(), LawsError> {
    let entity_exists = state.entities.iter().any(|entry| {
        entry
            .value()
            .get("EntityArn")
            .map(scalar_text)
            .as_deref()
            == Some(resource_arn)
    });
    if entity_exists {
        return Ok(());
    }
    let change_set_exists = state.change_sets.iter().any(|entry| {
        entry
            .value()
            .get("ChangeSetArn")
            .map(scalar_text)
            .as_deref()
            == Some(resource_arn)
    });
    if change_set_exists {
        return Ok(());
    }
    Err(marketplace_not_found("Resource", resource_arn))
}

fn catalog_list_tags(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    let resource_arn = required_text(request, "ResourceArn", catalog_validation)?;
    ensure_resource(state, &resource_arn)?;
    let tags = state
        .tags
        .get(&resource_arn)
        .map(|entry| entry.value().clone())
        .unwrap_or_else(|| Value::Array(Vec::new()));
    Ok((
        200,
        json!({"ResourceArn": resource_arn, "Tags": tags}),
    ))
}

fn tags_map_of(value: &Value) -> Map<String, Value> {
    let mut merged = Map::new();
    if let Some(items) = value.as_array() {
        for tag in items {
            let key = tag
                .get("Key")
                .filter(|inner| !inner.is_null())
                .map(scalar_text)
                .unwrap_or_default();
            let value = tag
                .get("Value")
                .filter(|inner| !inner.is_null())
                .map(scalar_text)
                .unwrap_or_default();
            merged.insert(key, json!(value));
        }
    }
    merged
}

fn catalog_tag_resource(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    let resource_arn = required_text(request, "ResourceArn", catalog_validation)?;
    ensure_resource(state, &resource_arn)?;
    let incoming = require_array(request, "Tags", catalog_validation)?;
    let existing = state
        .tags
        .get(&resource_arn)
        .map(|entry| entry.value().clone())
        .unwrap_or_else(|| Value::Array(Vec::new()));
    let mut merged = tags_map_of(&existing);
    for tag in incoming {
        let key = required_text(tag, "Key", catalog_validation)?;
        let value = required_text(tag, "Value", catalog_validation)?;
        merged.insert(key, json!(value));
    }
    if merged.len() > MAX_TAGS {
        return Err(catalog_validation("A resource can have at most 50 tags."));
    }
    let out: Vec<Value> = merged
        .into_iter()
        .map(|(key, value)| json!({"Key": key, "Value": value}))
        .collect();
    state
        .tags
        .insert(resource_arn, Value::Array(out));
    Ok((200, json!({})))
}

fn catalog_untag_resource(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    let resource_arn = required_text(request, "ResourceArn", catalog_validation)?;
    ensure_resource(state, &resource_arn)?;
    let keys = require_array(request, "TagKeys", catalog_validation)?;
    let remove: HashSet<String> = keys.iter().map(scalar_text).collect();
    let existing = state
        .tags
        .get(&resource_arn)
        .map(|entry| entry.value().clone())
        .unwrap_or_else(|| Value::Array(Vec::new()));
    let remaining: Vec<Value> = existing
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|tag| {
            let key = tag
                .get("Key")
                .filter(|inner| !inner.is_null())
                .map(scalar_text)
                .unwrap_or_default();
            !remove.contains(&key)
        })
        .collect();
    state
        .tags
        .insert(resource_arn, Value::Array(remaining));
    Ok((200, json!({})))
}

fn put_resource_policy(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    let resource_arn = required_text(request, "ResourceArn", catalog_validation)?;
    ensure_resource(state, &resource_arn)?;
    let policy = required_text(request, "Policy", catalog_validation)?;
    if serde_json::from_str::<Value>(&policy).is_err() {
        return Err(catalog_validation("Policy must be valid JSON."));
    }
    state
        .resource_policies
        .insert(resource_arn, Value::String(policy));
    Ok((200, json!({})))
}

fn get_resource_policy(
    state: &MarketplaceState,
    region: &str,
    resource_arn: Option<&str>,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    let Some(resource_arn) = resource_arn.filter(|value| !value.trim().is_empty()) else {
        return Err(catalog_validation("ResourceArn is required."));
    };
    ensure_resource(state, resource_arn)?;
    let Some(policy) = state
        .resource_policies
        .get(resource_arn)
        .map(|entry| entry.value().clone())
    else {
        return Err(marketplace_not_found("Resource policy", resource_arn));
    };
    Ok((200, json!({"Policy": policy})))
}

fn delete_resource_policy(
    state: &MarketplaceState,
    region: &str,
    resource_arn: Option<&str>,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    let Some(resource_arn) = resource_arn.filter(|value| !value.trim().is_empty()) else {
        return Err(catalog_validation("ResourceArn is required."));
    };
    ensure_resource(state, resource_arn)?;
    if state.resource_policies.get(resource_arn).is_none() {
        return Err(marketplace_not_found("Resource policy", resource_arn));
    }
    state.resource_policies.remove(resource_arn);
    Ok((200, json!({})))
}

fn assessment_summary(assessment: &Value) -> Value {
    let mut out = Map::new();
    for field in [
        "AssessmentArn",
        "AssessmentId",
        "FrameworkId",
        "AssessmentResult",
        "CreatedAt",
        "ExpiresAt",
    ] {
        if let Some(value) = assessment.get(field) {
            out.insert(field.into(), value.clone());
        }
    }
    Value::Object(out)
}

fn list_assessments(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    let catalog = field_text(request, "Catalog");
    require_catalog(catalog.as_deref())?;
    let mut list: Vec<Value> = state
        .assessments
        .iter()
        .map(|entry| entry.value().clone())
        .collect();
    let framework_id = match request.get("FrameworkId") {
        Some(Value::String(text)) if !text.trim().is_empty() => Some(text.clone()),
        Some(Value::Null) | None => None,
        Some(_) => None,
    };
    if let Some(framework_id) = framework_id {
        list.retain(|value| {
            value.get("FrameworkId").map(scalar_text).as_deref() == Some(framework_id.as_str())
        });
    }
    if let Some(target) = request
        .get("AssessmentTargetFilter")
        .filter(|value| !value.is_null())
    {
        let Some(target) = target.as_object() else {
            return Err(catalog_validation("AssessmentTargetFilter must be an object."));
        };
        let entity_id = target
            .get("EntityId")
            .filter(|value| !value.is_null())
            .map(scalar_text);
        let change_set_id = target
            .get("ChangeSetId")
            .filter(|value| !value.is_null())
            .map(scalar_text);
        if entity_id.is_some() && change_set_id.is_some() {
            return Err(catalog_validation(
                "AssessmentTargetFilter can specify only one target.",
            ));
        }
        if let Some(entity_id) = entity_id {
            list.retain(|value| {
                value.get("EntityId").map(scalar_text).as_deref() == Some(entity_id.as_str())
            });
        }
        if let Some(change_set_id) = change_set_id {
            list.retain(|value| {
                value.get("ChangeSetId").map(scalar_text).as_deref()
                    == Some(change_set_id.as_str())
            });
        }
    }
    if let Some(filters) = request
        .get("FrameworkFilters")
        .filter(|value| !value.is_null())
    {
        if !filters.is_object() || filters.as_object().map(|map| map.len()) != Some(1) {
            return Err(catalog_validation(
                "FrameworkFilters must contain exactly one framework filter.",
            ));
        }
    }
    list.sort_by(|left, right| {
        let left_created = left.get("CreatedAt").map(scalar_text).unwrap_or_default();
        let right_created = right.get("CreatedAt").map(scalar_text).unwrap_or_default();
        right_created.cmp(&left_created)
    });
    let summaries: Vec<Value> = list.iter().map(assessment_summary).collect();
    let page = catalog_page("AssessmentSummaryList", &summaries, request, 20, 1, 100)?;
    Ok((200, page))
}

fn describe_assessment(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_catalog_region(region)?;
    let catalog = field_text(request, "Catalog");
    require_catalog(catalog.as_deref())?;
    let id = required_text(request, "AssessmentIdentifier", catalog_validation)?;
    let mut assessment = state
        .assessments
        .get(&id)
        .map(|entry| entry.value().clone());
    if assessment.is_none() && id.contains('/') {
        let suffix = id.rsplit('/').next().unwrap_or("");
        assessment = state
            .assessments
            .get(suffix)
            .map(|entry| entry.value().clone());
    }
    let Some(mut assessment) = assessment else {
        return Err(marketplace_not_found("Assessment", &id));
    };
    if let Some(controls) = assessment
        .get("ControlEvaluations")
        .and_then(Value::as_array)
        .cloned()
    {
        let paged = catalog_page("ControlEvaluations", &controls, request, 20, 1, 100)?;
        if let Some(map) = assessment.as_object_mut() {
            if let Some(paged_map) = paged.as_object() {
                if let Some(values) = paged_map.get("ControlEvaluations") {
                    map.insert("ControlEvaluations".into(), values.clone());
                }
                if let Some(token) = paged_map.get("NextToken") {
                    map.insert("NextToken".into(), token.clone());
                } else {
                    map.remove("NextToken");
                }
            }
        }
    }
    Ok((200, assessment))
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

fn validate_discovery_region(region: &str) -> Result<(), LawsError> {
    if matches!(region, "us-east-1" | "us-west-2" | "eu-west-1") {
        Ok(())
    } else {
        Err(discovery_validation(
            "Marketplace Discovery is available only in us-east-1, us-west-2, and eu-west-1.",
        ))
    }
}

fn details_map(entity: &Value) -> Map<String, Value> {
    entity
        .get("DetailsDocument")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

fn discovery_title(entity: &Value) -> String {
    if let Some(details) = entity.get("DetailsDocument") {
        for field in ["ProductTitle", "Name", "Title", "OfferName", "OfferSetName"] {
            if let Some(value) = details.get(field).filter(|value| !value.is_null()) {
                let text = scalar_text(value);
                if !text.trim().is_empty() {
                    return text;
                }
            }
        }
    }
    entity
        .get("EntityIdentifier")
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .or_else(|| {
            entity
                .get("EntityId")
                .filter(|value| !value.is_null())
                .map(scalar_text)
        })
        .unwrap_or_default()
}

fn details_string(details: &Map<String, Value>, field: &str, fallback: &str) -> String {
    match details.get(field).filter(|value| !value.is_null()) {
        Some(value) => {
            let text = scalar_text(value);
            if text.trim().is_empty() {
                fallback.to_owned()
            } else {
                text
            }
        }
        None => fallback.to_owned(),
    }
}

fn seller(details: &Map<String, Value>) -> Value {
    let manufacturer = details_string(details, "Manufacturer", "Local seller");
    let name = details_string(details, "SellerName", &manufacturer);
    json!({
        "sellerProfileId": details_string(details, "SellerProfileId", "seller-local"),
        "displayName": name
    })
}

fn product_info(entity: &Value) -> Value {
    let details = details_map(entity);
    json!({
        "productId": entity.get("EntityId").map(scalar_text).unwrap_or_default(),
        "productName": discovery_title(entity),
        "manufacturer": seller(&details)
    })
}

fn offer_info(entity: &Value) -> Value {
    let details = details_map(entity);
    json!({
        "offerId": entity.get("EntityId").map(scalar_text).unwrap_or_default(),
        "offerName": discovery_title(entity),
        "sellerOfRecord": seller(&details)
    })
}

fn product_association(entity: &Value) -> Value {
    json!({"product": product_info(entity)})
}

fn fulfillment_summaries(details: &Map<String, Value>) -> Value {
    if let Some(Value::Array(items)) = details.get("FulfillmentOptionSummaries") {
        return Value::Array(items.clone());
    }
    let fulfillment_type = details_string(details, "FulfillmentType", "SAAS");
    let display = if details.contains_key("FulfillmentType") {
        scalar_text(details.get("FulfillmentType").unwrap())
    } else {
        "SaaS".to_owned()
    };
    json!([{"fulfillmentOptionType": fulfillment_type, "displayName": display}])
}

fn categories(details: &Map<String, Value>) -> Value {
    let mut out = Vec::new();
    if let Some(Value::Array(items)) = details.get("Categories") {
        for value in items {
            if value.is_object() {
                out.push(value.clone());
            } else {
                let text = scalar_text(value);
                out.push(json!({"categoryId": text, "displayName": text}));
            }
        }
    }
    Value::Array(out)
}

fn pricing_models(details: &Map<String, Value>) -> Value {
    if let Some(Value::Array(items)) = details.get("PricingModels") {
        return Value::Array(items.clone());
    }
    let pricing_model = details_string(details, "PricingModel", "FREE");
    let display = if details.contains_key("PricingModel") {
        scalar_text(details.get("PricingModel").unwrap())
    } else {
        "Free".to_owned()
    };
    json!([{"pricingModelType": pricing_model, "displayName": display}])
}

fn pricing_units(details: &Map<String, Value>) -> Value {
    match details.get("PricingUnits") {
        Some(Value::Array(items)) => Value::Array(items.clone()),
        _ => Value::Array(Vec::new()),
    }
}

fn pricing_model(details: &Map<String, Value>) -> Value {
    match details.get("PricingModel") {
        Some(value) if value.is_object() => value.clone(),
        Some(value) => {
            let text = if value.is_string() {
                scalar_text(value)
            } else {
                "FREE".to_owned()
            };
            json!({"pricingModelType": text, "displayName": text})
        }
        None => json!({"pricingModelType": "FREE", "displayName": "FREE"}),
    }
}

fn string_array(value: Option<&Value>) -> Value {
    match value {
        Some(Value::Array(items)) => Value::Array(items.clone()),
        _ => Value::Array(Vec::new()),
    }
}

fn discovery_id(
    request: &Value,
    field: &str,
) -> Result<String, LawsError> {
    let value = request
        .get(field)
        .filter(|value| !value.is_null())
        .map(scalar_text);
    let valid = value.as_deref().is_some_and(|text| {
        !text.trim().is_empty()
            && text.chars().count() <= 255
            && text
                .chars()
                .all(|character| character.is_alphanumeric() || character == '_' || character == '-')
    });
    if !valid {
        return Err(discovery_validation(format!(
            "{field} is required and must match [\\w-]+."
        )));
    }
    Ok(value.unwrap())
}

fn find_entity(
    state: &MarketplaceState,
    id: &str,
    kind: &str,
) -> Result<Value, LawsError> {
    for entry in state.entities.iter() {
        let entity = entry.value().clone();
        let entity_type = entity.get("EntityType").map(scalar_text).unwrap_or_default();
        let matches = match kind {
            "Product" => entity_type.contains("Product") && !entity_type.contains("Offer"),
            "OfferSet" => entity_type.contains("OfferSet"),
            "Offer" => entity_type.contains("Offer") && !entity_type.contains("OfferSet"),
            _ => false,
        };
        if matches
            && entity.get("EntityId").map(scalar_text).as_deref() == Some(id)
        {
            return Ok(entity);
        }
    }
    Err(marketplace_not_found(kind, id))
}

fn discovery_product(entity: &Value) -> Value {
    let details = details_map(entity);
    let product_id = entity.get("EntityId").map(scalar_text).unwrap_or_default();
    let short_description = details_string(&details, "ShortDescription", "Local AWS Marketplace product");
    let long_description = details_string(&details, "LongDescription", &short_description);
    json!({
        "productId": product_id,
        "catalog": CATALOG_NAME,
        "productName": discovery_title(entity),
        "manufacturer": seller(&details),
        "deployedOnAws": details_string(&details, "DeployedOnAws", "DEPLOYED"),
        "shortDescription": short_description,
        "longDescription": long_description,
        "logoThumbnailUrl": details_string(&details, "LogoUrl", &format!("https://example.invalid/marketplace/{product_id}.png")),
        "fulfillmentOptionSummaries": fulfillment_summaries(&details),
        "categories": categories(&details),
        "highlights": string_array(details.get("Highlights")),
        "promotionalMedia": [],
        "resources": [],
        "sellerEngagements": []
    })
}

fn discovery_page(
    field: &str,
    values: &[Value],
    request: &Value,
    default_size: usize,
    max_allowed: usize,
) -> Result<Value, LawsError> {
    let size = match request.get("maxResults") {
        Some(value) if is_int_node(value) => {
            value.as_i64().unwrap_or(default_size as i64) as usize
        }
        _ => default_size,
    };
    if size < 1 || size > max_allowed {
        return Err(discovery_validation(format!(
            "maxResults must be between 1 and {max_allowed}."
        )));
    }
    let offset = discovery_token(request.get("nextToken").and_then(Value::as_str))?;
    if offset > values.len() {
        return Err(discovery_validation("nextToken is invalid."));
    }
    let end = std::cmp::min(values.len(), offset + size);
    let mut out = Map::new();
    out.insert(field.into(), Value::Array(values[offset..end].to_vec()));
    if end < values.len() {
        out.insert("nextToken".into(), json!(end.to_string()));
    }
    Ok(Value::Object(out))
}

fn discovery_token(token: Option<&str>) -> Result<usize, LawsError> {
    let Some(token) = token.filter(|value| !value.trim().is_empty()) else {
        return Ok(0);
    };
    match token.parse::<i64>() {
        Ok(offset) if offset >= 0 => Ok(offset as usize),
        _ => Err(discovery_validation("nextToken is invalid.")),
    }
}

fn discovery_get_product(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    validate_discovery_region(region)?;
    let id = discovery_id(request, "productId")?;
    let entity = find_entity(state, &id, "Product")?;
    Ok((200, discovery_product(&entity)))
}

fn discovery_get_listing(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    validate_discovery_region(region)?;
    let id = discovery_id(request, "listingId")?;
    let entity = find_entity(state, &id, "Product")?;
    let details = details_map(&entity);
    let title = discovery_title(&entity);
    let short_description =
        details_string(&details, "ShortDescription", "Local AWS Marketplace listing");
    let long_description = details_string(&details, "LongDescription", &short_description);
    let logo = details_string(
        &details,
        "LogoUrl",
        &format!("https://example.invalid/marketplace/{id}.png"),
    );
    let mut out = Map::new();
    out.insert("listingId".into(), json!(id));
    out.insert("listingName".into(), json!(title));
    out.insert("catalog".into(), json!(CATALOG_NAME));
    out.insert("shortDescription".into(), json!(short_description));
    out.insert("longDescription".into(), json!(long_description));
    out.insert("logoThumbnailUrl".into(), json!(logo));
    out.insert("publisher".into(), seller(&details));
    out.insert("associatedEntities".into(), json!([product_association(&entity)]));
    out.insert("badges".into(), json!([]));
    out.insert("categories".into(), categories(&details));
    out.insert(
        "fulfillmentOptionSummaries".into(),
        fulfillment_summaries(&details),
    );
    out.insert("highlights".into(), string_array(details.get("Highlights")));
    out.insert("pricingModels".into(), pricing_models(&details));
    out.insert("pricingUnits".into(), pricing_units(&details));
    out.insert("promotionalMedia".into(), json!([]));
    out.insert("resources".into(), json!([]));
    out.insert("sellerEngagements".into(), json!([]));
    out.insert("useCases".into(), json!([]));
    out.insert(
        "reviewSummary".into(),
        json!({"reviewSourceSummaries": []}),
    );
    Ok((200, Value::Object(out)))
}

fn offer_associations(
    state: &MarketplaceState,
    details: &Map<String, Value>,
    region: &str,
) -> Result<Value, LawsError> {
    let _ = region;
    let mut out = Vec::new();
    if let Some(pid) = details.get("ProductId").filter(|value| !value.is_null()) {
        let pid = scalar_text(pid);
        let product = find_entity(state, &pid, "Product")?;
        out.push(json!({"product": product_info(&product)}));
    }
    Ok(Value::Array(out))
}

fn offer_set_associations(
    state: &MarketplaceState,
    details: &Map<String, Value>,
    region: &str,
) -> Result<Value, LawsError> {
    let _ = region;
    let mut out = Vec::new();
    if let Some(Value::Array(pairs)) = details.get("Offers") {
        for pair in pairs {
            let product_id = pair
                .get("ProductId")
                .filter(|value| !value.is_null())
                .map(scalar_text);
            let offer_id = pair
                .get("OfferId")
                .filter(|value| !value.is_null())
                .map(scalar_text);
            if let (Some(product_id), Some(offer_id)) = (product_id, offer_id) {
                let product = find_entity(state, &product_id, "Product")?;
                let offer = find_entity(state, &offer_id, "Offer")?;
                out.push(json!({"product": product_info(&product), "offer": offer_info(&offer)}));
            }
        }
    }
    Ok(Value::Array(out))
}

fn discovery_get_offer(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    validate_discovery_region(region)?;
    let id = discovery_id(request, "offerId")?;
    let entity = find_entity(state, &id, "Offer")?;
    let details = details_map(&entity);
    let associations = offer_associations(state, &details, region)?;
    let mut out = Map::new();
    out.insert("offerId".into(), json!(id));
    out.insert("catalog".into(), json!(CATALOG_NAME));
    out.insert("offerName".into(), json!(discovery_title(&entity)));
    out.insert(
        "agreementProposalId".into(),
        json!(details_string(&details, "AgreementProposalId", &id)),
    );
    out.insert("sellerOfRecord".into(), seller(&details));
    out.insert("associatedEntities".into(), associations);
    out.insert("pricingModel".into(), pricing_model(&details));
    out.insert("badges".into(), json!([]));
    Ok((200, Value::Object(out)))
}

fn discovery_get_offer_set(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    validate_discovery_region(region)?;
    let id = discovery_id(request, "offerSetId")?;
    let entity = find_entity(state, &id, "OfferSet")?;
    let details = details_map(&entity);
    let associations = offer_set_associations(state, &details, region)?;
    let mut out = Map::new();
    out.insert("offerSetId".into(), json!(id));
    out.insert("catalog".into(), json!(CATALOG_NAME));
    out.insert("offerSetName".into(), json!(discovery_title(&entity)));
    out.insert("sellerOfRecord".into(), seller(&details));
    out.insert("badges".into(), json!([]));
    out.insert("associatedEntities".into(), associations);
    Ok((200, Value::Object(out)))
}

fn discovery_get_offer_terms(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    validate_discovery_region(region)?;
    let id = discovery_id(request, "offerId")?;
    let offer = find_entity(state, &id, "Offer")?;
    let details = details_map(&offer);
    let terms = match details.get("OfferTerms") {
        Some(value) => value.clone(),
        None => details.get("Terms").cloned().unwrap_or(Value::Null),
    };
    let values: Vec<Value> = match terms {
        Value::Array(items) => items,
        _ => Vec::new(),
    };
    let page = discovery_page("offerTerms", &values, request, 25, 25)?;
    Ok((200, page))
}

fn discovery_list_fulfillment_options(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    validate_discovery_region(region)?;
    let id = discovery_id(request, "productId")?;
    let entity = find_entity(state, &id, "Product")?;
    let details = details_map(&entity);
    let mut options = Vec::new();
    if details_string(&details, "FulfillmentType", "SAAS") == "SAAS" {
        let mut value = Map::new();
        value.insert(
            "fulfillmentOptionId".into(),
            json!(format!("fo-{}", entity.get("EntityId").map(scalar_text).unwrap_or_default())),
        );
        value.insert("fulfillmentOptionType".into(), json!("SAAS"));
        value.insert("fulfillmentOptionDisplayName".into(), json!("SaaS"));
        if let Some(url) = details.get("FulfillmentUrl").filter(|value| !value.is_null()) {
            value.insert("fulfillmentUrl".into(), json!(scalar_text(url)));
        }
        if let Some(instructions) = details
            .get("UsageInstructions")
            .filter(|value| !value.is_null())
        {
            value.insert("usageInstructions".into(), json!(scalar_text(instructions)));
        }
        options.push(json!({"saasFulfillmentOption": Value::Object(value)}));
    }
    let page = discovery_page("fulfillmentOptions", &options, request, 50, 50)?;
    Ok((200, page))
}

fn has_purchase_filter(filters: Option<&Value>, name: &str) -> bool {
    let Some(Value::Array(items)) = filters else {
        return false;
    };
    items
        .iter()
        .any(|filter| filter.get("filterType").map(scalar_text).as_deref() == Some(name))
}

fn valid_filter_value(value: &str, max: usize) -> bool {
    let length = value.chars().count();
    (1..=max).contains(&length)
        && value
            .chars()
            .all(|character| character.is_alphanumeric() || character == '_' || character == '-')
}

fn matches_purchase(
    entity: &Value,
    filters: Option<&Value>,
) -> Result<bool, LawsError> {
    let Some(filters) = filters else {
        return Ok(true);
    };
    let Value::Array(items) = filters else {
        return Ok(true);
    };
    let details = details_map(entity);
    let offer_set = entity
        .get("EntityType")
        .map(scalar_text)
        .unwrap_or_default()
        .contains("OfferSet");
    for filter in items {
        let filter_type = filter.get("filterType").map(scalar_text).unwrap_or_default();
        let values = filter
            .get("filterValues")
            .and_then(Value::as_array)
            .cloned();
        let Some(values) = values.filter(|values| !values.is_empty() && values.len() <= 10) else {
            return Err(discovery_validation(
                "Purchase option filterValues must contain between 1 and 10 values.",
            ));
        };
        for value in &values {
            let Some(text) = value.as_str() else {
                return Err(discovery_validation(
                    "Purchase option filterValues entries must match [\\w-]+ and be 1 to 255 characters.",
                ));
            };
            if !valid_filter_value(text, 255) {
                return Err(discovery_validation(
                    "Purchase option filterValues entries must match [\\w-]+ and be 1 to 255 characters.",
                ));
            }
        }
        let actual = match filter_type.as_str() {
            "PRODUCT_ID" => details
                .get("ProductId")
                .filter(|value| !value.is_null())
                .map(scalar_text)
                .unwrap_or_default(),
            "SELLER_OF_RECORD_PROFILE_ID" => seller(&details)
                .get("sellerProfileId")
                .map(scalar_text)
                .unwrap_or_default(),
            "PURCHASE_OPTION_TYPE" => {
                if offer_set { "OFFERSET" } else { "OFFER" }.to_owned()
            }
            "VISIBILITY_SCOPE" => details_string(&details, "VisibilityScope", "PUBLIC"),
            "AVAILABILITY_STATUS" => {
                details_string(&details, "AvailabilityStatus", "AVAILABLE")
            }
            other => {
                return Err(discovery_validation(format!(
                    "Unsupported purchase option filter: {other}."
                )))
            }
        };
        if !values.iter().any(|value| scalar_text(value) == actual) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn purchase_summary(
    state: &MarketplaceState,
    entity: &Value,
    region: &str,
) -> Result<Value, LawsError> {
    let details = details_map(entity);
    let is_offer_set = entity
        .get("EntityType")
        .map(scalar_text)
        .unwrap_or_default()
        .contains("OfferSet");
    let mut out = Map::new();
    out.insert(
        "purchaseOptionId".into(),
        json!(entity.get("EntityId").map(scalar_text).unwrap_or_default()),
    );
    out.insert("catalog".into(), json!(CATALOG_NAME));
    out.insert(
        "purchaseOptionType".into(),
        json!(if is_offer_set { "OFFERSET" } else { "OFFER" }),
    );
    out.insert("purchaseOptionName".into(), json!(discovery_title(entity)));
    out.insert("sellerOfRecord".into(), seller(&details));
    out.insert("badges".into(), json!([]));
    let mut associations: Vec<Value> = Vec::new();
    if is_offer_set {
        if let Value::Array(items) = offer_set_associations(state, &details, region)? {
            associations.extend(items);
        }
    } else if let Some(product_id) = details.get("ProductId").filter(|value| !value.is_null()) {
        let product_id = scalar_text(product_id);
        let product = find_entity(state, &product_id, "Product")?;
        associations.push(json!({
            "product": product_info(&product),
            "offer": offer_info(entity)
        }));
    }
    out.insert("associatedEntities".into(), Value::Array(associations));
    Ok(Value::Object(out))
}

fn discovery_list_purchase_options(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    validate_discovery_region(region)?;
    let filters = request.get("filters");
    if let Some(filters) = filters {
        let valid = filters
            .as_array()
            .is_some_and(|items| !items.is_empty() && items.len() <= 10);
        if !valid {
            return Err(discovery_validation(
                "filters must contain between 1 and 10 values.",
            ));
        }
    }
    if !has_purchase_filter(filters, "PRODUCT_ID")
        && !has_purchase_filter(filters, "VISIBILITY_SCOPE")
    {
        return Err(discovery_validation(
            "At least one PRODUCT_ID or VISIBILITY_SCOPE filter is required.",
        ));
    }
    let mut out = Vec::new();
    for entity in state.entities.iter().map(|entry| entry.value().clone()) {
        let entity_type = entity.get("EntityType").map(scalar_text).unwrap_or_default();
        let is_offer = entity_type.contains("Offer") && !entity_type.contains("OfferSet");
        let is_offer_set = entity_type.contains("OfferSet");
        if (is_offer || is_offer_set) && matches_purchase(&entity, filters)? {
            out.push(purchase_summary(state, &entity, region)?);
        }
    }
    let page = discovery_page("purchaseOptions", &out, request, 50, 100)?;
    Ok((200, page))
}

fn validate_search_request(request: &Value) -> Result<(), LawsError> {
    if let Some(search_text) = request
        .get("searchText")
        .filter(|value| !value.is_null())
        .map(scalar_text)
    {
        let length = search_text.chars().count();
        if search_text.trim().is_empty() || length > 512 {
            return Err(discovery_validation(
                "searchText must contain between 1 and 512 characters.",
            ));
        }
    }
    if let Some(sort_by) = request
        .get("sortBy")
        .filter(|value| !value.is_null())
        .map(scalar_text)
    {
        if sort_by != "RELEVANCE" && sort_by != "AVERAGE_CUSTOMER_RATING" {
            return Err(discovery_validation("Unsupported sortBy value."));
        }
    }
    if let Some(sort_order) = request
        .get("sortOrder")
        .filter(|value| !value.is_null())
        .map(scalar_text)
    {
        if sort_order != "ASCENDING" && sort_order != "DESCENDING" {
            return Err(discovery_validation("Unsupported sortOrder value."));
        }
    }
    if let Some(filters) = request.get("filters") {
        let items = filters
            .as_array()
            .filter(|items| !items.is_empty() && items.len() <= 30)
            .ok_or_else(|| {
                discovery_validation("filters must contain between 1 and 30 values.")
            })?;
        for filter in items {
            let filter_type = filter.get("filterType").map(scalar_text).unwrap_or_default();
            if !SEARCH_FILTER_TYPES.contains(&filter_type.as_str()) {
                return Err(discovery_validation(format!(
                    "Unsupported search filter: {filter_type}"
                )));
            }
            let values = filter
                .get("filterValues")
                .and_then(Value::as_array)
                .filter(|values| !values.is_empty() && values.len() <= 30);
            let Some(values) = values else {
                return Err(discovery_validation(
                    "filterValues must contain between 1 and 30 values.",
                ));
            };
            for value in values {
                let Some(text) = value.as_str() else {
                    return Err(discovery_validation(
                        "filterValues entries must match [\\w\\-.]+ and be 1 to 128 characters.",
                    ));
                };
                let length = text.chars().count();
                let valid = (1..=128).contains(&length)
                    && text.chars().all(|character| {
                        character.is_alphanumeric()
                            || matches!(character, '_' | '-' | '.')
                    });
                if !valid {
                    return Err(discovery_validation(
                        "filterValues entries must match [\\w\\-.]+ and be 1 to 128 characters.",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn rating_value(value: &Value) -> Result<f64, LawsError> {
    let text = scalar_text(value);
    let rating = text.parse::<f64>().map_err(|_| {
        discovery_validation("Customer rating filters must be between 0.0 and 5.0.")
    })?;
    if !(0.0..=5.0).contains(&rating) || rating.is_nan() {
        return Err(discovery_validation(
            "Customer rating filters must be between 0.0 and 5.0.",
        ));
    }
    Ok(rating)
}

fn average_rating(listing: &Value) -> f64 {
    let sources = listing
        .get("reviewSummary")
        .and_then(|value| value.get("reviewSourceSummaries"))
        .and_then(Value::as_array);
    let Some(sources) = sources.filter(|sources| !sources.is_empty()) else {
        return 0.0;
    };
    let text = sources[0]
        .get("averageRating")
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .unwrap_or_else(|| "0".to_owned());
    text.parse::<f64>().unwrap_or(0.0)
}

fn matches_search(
    summary: &Value,
    details: &Map<String, Value>,
    filters: Option<&Value>,
) -> Result<bool, LawsError> {
    let Some(Value::Array(items)) = filters else {
        return Ok(true);
    };
    for filter in items {
        let filter_type = filter.get("filterType").map(scalar_text).unwrap_or_default();
        let values: Vec<Value> = filter
            .get("filterValues")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut ok = false;
        if filter_type == "MIN_AVERAGE_CUSTOMER_RATING"
            || filter_type == "MAX_AVERAGE_CUSTOMER_RATING"
        {
            if values.len() != 1 {
                return Err(discovery_validation(
                    "Rating filters accept exactly one value.",
                ));
            }
            let wanted = rating_value(&values[0])?;
            let actual = average_rating(summary);
            ok = if filter_type == "MIN_AVERAGE_CUSTOMER_RATING" {
                actual >= wanted
            } else {
                actual <= wanted
            };
        } else {
            for value in &values {
                let wanted = scalar_text(value);
                match filter_type.as_str() {
                    "CATEGORY" => {
                        if let Some(Value::Array(categories)) = summary.get("categories") {
                            for category in categories {
                                ok |= wanted
                                    == category
                                        .get("categoryId")
                                        .map(scalar_text)
                                        .unwrap_or_default();
                            }
                        }
                    }
                    "PUBLISHER" => {
                        ok |= wanted
                            == summary
                                .get("publisher")
                                .and_then(|publisher| publisher.get("displayName"))
                                .map(scalar_text)
                                .unwrap_or_default();
                    }
                    "PRICING_MODEL" => {
                        if let Some(Value::Array(models)) = summary.get("pricingModels") {
                            for model in models {
                                ok |= wanted
                                    == model
                                        .get("pricingModelType")
                                        .map(scalar_text)
                                        .unwrap_or_default();
                            }
                        }
                    }
                    "PRICING_UNIT" => {
                        if let Some(Value::Array(units)) = summary.get("pricingUnits") {
                            for unit in units {
                                ok |= wanted
                                    == unit
                                        .get("pricingUnitType")
                                        .map(scalar_text)
                                        .unwrap_or_default();
                            }
                        }
                    }
                    "FULFILLMENT_OPTION_TYPE" => {
                        if let Some(Value::Array(options)) =
                            summary.get("fulfillmentOptionSummaries")
                        {
                            for option in options {
                                ok |= wanted
                                    == option
                                        .get("fulfillmentOptionType")
                                        .map(scalar_text)
                                        .unwrap_or_default();
                            }
                        }
                    }
                    "DEPLOYED_ON_AWS" => {
                        ok |= wanted == details_string(details, "DeployedOnAws", "DEPLOYED");
                    }
                    "NUMBER_OF_PRODUCTS" => {
                        ok |= wanted == details_string(details, "NumberOfProducts", "1");
                    }
                    _ => {}
                }
            }
        }
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

fn listing_summary(entity: &Value) -> Value {
    let product = discovery_product(entity);
    let details = details_map(entity);
    let mut out = Map::new();
    out.insert(
        "listingId".into(),
        product.get("productId").cloned().unwrap_or(Value::Null),
    );
    out.insert(
        "listingName".into(),
        product
            .get("productName")
            .cloned()
            .unwrap_or(Value::Null),
    );
    out.insert(
        "publisher".into(),
        product
            .get("manufacturer")
            .cloned()
            .unwrap_or(Value::Null),
    );
    out.insert(
        "fulfillmentOptionSummaries".into(),
        product
            .get("fulfillmentOptionSummaries")
            .cloned()
            .unwrap_or(Value::Null),
    );
    out.insert("catalog".into(), json!(CATALOG_NAME));
    out.insert(
        "shortDescription".into(),
        product
            .get("shortDescription")
            .cloned()
            .unwrap_or(Value::Null),
    );
    out.insert(
        "logoThumbnailUrl".into(),
        product
            .get("logoThumbnailUrl")
            .cloned()
            .unwrap_or(Value::Null),
    );
    out.insert(
        "categories".into(),
        product.get("categories").cloned().unwrap_or(Value::Null),
    );
    out.insert("badges".into(), json!([]));
    let mut review = Map::new();
    let mut sources = Vec::new();
    if let Some(rating) = details
        .get("AverageCustomerRating")
        .filter(|value| !value.is_null())
    {
        sources.push(json!({
            "sourceName": "AWS Marketplace",
            "sourceId": "AWS_MARKETPLACE",
            "averageRating": scalar_text(rating),
            "totalReviews": json_int_default(details.get("TotalReviews"), 0)
        }));
    }
    review.insert("reviewSourceSummaries".into(), Value::Array(sources));
    out.insert("reviewSummary".into(), Value::Object(review));
    out.insert("pricingModels".into(), pricing_models(&details));
    out.insert("pricingUnits".into(), pricing_units(&details));
    out.insert(
        "associatedEntities".into(),
        json!([product_association(entity)]),
    );
    Value::Object(out)
}

fn matching_listings(
    state: &MarketplaceState,
    request: &Value,
    region: &str,
) -> Result<Vec<Value>, LawsError> {
    let _ = region;
    let text = request
        .get("searchText")
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .unwrap_or_default()
        .to_lowercase();
    let mut list = Vec::new();
    for entity in state.entities.iter().map(|entry| entry.value().clone()) {
        let entity_type = entity.get("EntityType").map(scalar_text).unwrap_or_default();
        if !(entity_type.contains("Product") && !entity_type.contains("Offer")) {
            continue;
        }
        let mut summary = listing_summary(&entity);
        let details = details_map(&entity);
        if !text.trim().is_empty()
            && !summary.to_string().to_lowercase().contains(&text)
        {
            continue;
        }
        if !matches_search(&summary, &details, request.get("filters"))? {
            continue;
        }
        if let Some(map) = summary.as_object_mut() {
            map.insert(
                "_deployedOnAws".into(),
                json!(details_string(&details, "DeployedOnAws", "DEPLOYED")),
            );
            map.insert(
                "_numberOfProducts".into(),
                json!(json_int_default(details.get("NumberOfProducts"), 1)),
            );
        }
        list.push(summary);
    }
    let sort_by = request
        .get("sortBy")
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .unwrap_or_else(|| "RELEVANCE".to_owned());
    if sort_by == "AVERAGE_CUSTOMER_RATING" {
        list.sort_by(|left, right| {
            average_rating(left)
                .partial_cmp(&average_rating(right))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    } else {
        list.sort_by_key(|summary| {
            summary
                .get("listingName")
                .map(scalar_text)
                .unwrap_or_default()
        });
    }
    let default_order = if sort_by == "AVERAGE_CUSTOMER_RATING" {
        "DESCENDING"
    } else {
        "ASCENDING"
    };
    let sort_order = request
        .get("sortOrder")
        .filter(|value| !value.is_null())
        .map(scalar_text)
        .unwrap_or_else(|| default_order.to_owned());
    if sort_order == "DESCENDING" {
        list.reverse();
    }
    Ok(list)
}

fn discovery_search_listings(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    validate_discovery_region(region)?;
    validate_search_request(request)?;
    let list = matching_listings(state, request, region)?;
    let public: Vec<Value> = list
        .iter()
        .map(|listing| {
            let mut copy = listing.clone();
            if let Some(map) = copy.as_object_mut() {
                map.remove("_deployedOnAws");
                map.remove("_numberOfProducts");
            }
            copy
        })
        .collect();
    let mut response = discovery_page("listingSummaries", &public, request, 20, 100)?;
    if let Some(map) = response.as_object_mut() {
        map.insert("totalResults".into(), json!(list.len()));
    }
    Ok((200, response))
}

fn facet_values(facet_type: &str, listings: &[Value]) -> Vec<Value> {
    let mut counts: Vec<(String, i64)> = Vec::new();
    let mut add = |key: String| {
        if let Some((_, count)) = counts.iter_mut().find(|(existing, _)| *existing == key) {
            *count += 1;
        } else {
            counts.push((key, 1));
        }
    };
    for listing in listings {
        match facet_type {
            "PUBLISHER" => add(
                listing
                    .get("publisher")
                    .and_then(|value| value.get("displayName"))
                    .map(scalar_text)
                    .unwrap_or_else(|| "Local seller".to_owned()),
            ),
            "CATEGORY" => {
                if let Some(Value::Array(items)) = listing.get("categories") {
                    for item in items {
                        add(item.get("categoryId").map(scalar_text).unwrap_or_default());
                    }
                }
            }
            "FULFILLMENT_OPTION_TYPE" => {
                if let Some(Value::Array(items)) = listing.get("fulfillmentOptionSummaries") {
                    for item in items {
                        add(
                            item.get("fulfillmentOptionType")
                                .map(scalar_text)
                                .unwrap_or_default(),
                        );
                    }
                }
            }
            "PRICING_MODEL" => {
                if let Some(Value::Array(items)) = listing.get("pricingModels") {
                    for item in items {
                        add(
                            item.get("pricingModelType")
                                .map(scalar_text)
                                .unwrap_or_default(),
                        );
                    }
                }
            }
            "PRICING_UNIT" => {
                if let Some(Value::Array(items)) = listing.get("pricingUnits") {
                    for item in items {
                        add(
                            item.get("pricingUnitType")
                                .map(scalar_text)
                                .unwrap_or_default(),
                        );
                    }
                }
            }
            "DEPLOYED_ON_AWS" => add(
                listing
                    .get("_deployedOnAws")
                    .filter(|value| !value.is_null())
                    .map(scalar_text)
                    .unwrap_or_else(|| "DEPLOYED".to_owned()),
            ),
            "NUMBER_OF_PRODUCTS" => add(
                listing
                    .get("_numberOfProducts")
                    .filter(|value| !value.is_null())
                    .map(scalar_text)
                    .unwrap_or_else(|| "1".to_owned()),
            ),
            _ => {}
        }
    }
    counts
        .into_iter()
        .map(|(value, count)| json!({"value": value, "displayName": value, "count": count}))
        .collect()
}

fn discovery_search_facets(
    state: &MarketplaceState,
    region: &str,
    request: &Value,
) -> OpResult {
    validate_discovery_region(region)?;
    validate_search_request(request)?;
    let found = matching_listings(state, request, region)?;
    let mut requested: Vec<String> = Vec::new();
    if let Some(types) = request.get("facetTypes") {
        let Some(items) = types
            .as_array()
            .filter(|items| items.len() <= 30)
        else {
            return Err(discovery_validation(
                "facetTypes must contain at most 30 values.",
            ));
        };
        for item in items {
            let facet_type = scalar_text(item);
            if !FACET_TYPES.contains(&facet_type.as_str()) {
                return Err(discovery_validation(format!(
                    "Unsupported facet type: {facet_type}"
                )));
            }
            if !requested.contains(&facet_type) {
                requested.push(facet_type);
            }
        }
    }
    if requested.is_empty() {
        requested = FACET_TYPES.iter().map(|value| (*value).to_owned()).collect();
    }
    let mut all_facets: Vec<(String, Value)> = Vec::new();
    for facet_type in &requested {
        for value in facet_values(facet_type, &found) {
            all_facets.push((facet_type.clone(), value));
        }
    }
    let offset = discovery_token(request.get("nextToken").and_then(Value::as_str))?;
    if offset > all_facets.len() {
        return Err(discovery_validation("nextToken is invalid."));
    }
    let end = std::cmp::min(all_facets.len(), offset + 100);
    let mut facet_map = Map::new();
    for (facet_type, value) in &all_facets[offset..end] {
        let entry = facet_map
            .entry(facet_type.clone())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(values) = entry {
            values.push(value.clone());
        }
    }
    let mut out = Map::new();
    out.insert("totalResults".into(), json!(found.len()));
    out.insert("listingFacets".into(), Value::Object(facet_map));
    if end < all_facets.len() {
        out.insert("nextToken".into(), json!(end.to_string()));
    }
    Ok((200, Value::Object(out)))
}

// ---------------------------------------------------------------------------
// Deployment
// ---------------------------------------------------------------------------

fn validate_deployment_region(region: &str) -> Result<(), LawsError> {
    if region.is_empty() || region == CATALOG_REGION {
        Ok(())
    } else {
        Err(deployment_validation(
            "AWS Marketplace Deployment Service is available only in us-east-1.",
        ))
    }
}

fn full_chars_ok(value: &str, min: usize, max: usize, allowed: impl Fn(char) -> bool) -> bool {
    let length = value.chars().count();
    (min..=max).contains(&length) && value.chars().all(allowed)
}

fn deployment_require_text(
    node: &Value,
    field: &str,
    min: usize,
    max: usize,
) -> Result<String, LawsError> {
    let Some(value) = node.get(field).filter(|value| !value.is_null()) else {
        return Err(deployment_validation(format!("{field} is required.")));
    };
    let Some(text) = value.as_str() else {
        return Err(deployment_validation(format!(
            "{field} must be a non-empty string."
        )));
    };
    if text.trim().is_empty() {
        return Err(deployment_validation(format!(
            "{field} must be a non-empty string."
        )));
    }
    let length = text.chars().count();
    if length < min || length > max {
        return Err(deployment_validation(format!(
            "{field} must be between {min} and {max} characters."
        )));
    }
    Ok(text.to_owned())
}

fn deployment_optional_text(
    node: &Value,
    field: &str,
) -> Result<Option<String>, LawsError> {
    let Some(value) = node.get(field).filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let Some(text) = value.as_str() else {
        return Err(deployment_validation(format!(
            "{field} must be a non-empty string."
        )));
    };
    if text.trim().is_empty() {
        return Err(deployment_validation(format!(
            "{field} must be a non-empty string."
        )));
    }
    Ok(Some(text.to_owned()))
}

fn deployment_parse_expiration(value: Option<&Value>) -> Result<Option<DateTime<Utc>>, LawsError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    if let Some(number) = value.as_f64() {
        let millis = (number * 1000.0).round() as i64;
        return DateTime::<Utc>::from_timestamp_millis(millis)
            .map(Some)
            .ok_or_else(|| deployment_validation("expirationDate must be a valid timestamp."));
    }
    if let Some(text) = value.as_str() {
        return parse_instant(text)
            .map(Some)
            .ok_or_else(|| deployment_validation("expirationDate must be a valid timestamp."));
    }
    Err(deployment_validation("expirationDate must be a valid timestamp."))
}

fn deployment_parse_tags(value: Option<&Value>) -> Result<Vec<(String, String)>, LawsError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(map) = value.as_object() else {
        return Err(deployment_validation("tags must be an object."));
    };
    if map.len() > MAX_TAGS {
        return Err(deployment_validation("tags can contain at most 50 entries."));
    }
    let mut out = Vec::new();
    for (key, raw_value) in map {
        let key_ok = full_chars_ok(key, 1, 128, |character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '/' | '_' | '+' | '=' | '.' | ':' | '@' | '-')
        });
        if !key_ok {
            return Err(deployment_validation(
                "Tag key contains unsupported characters or length.",
            ));
        }
        let Some(text) = raw_value.as_str() else {
            return Err(deployment_validation(
                "Tag value contains unsupported characters or length.",
            ));
        };
        let value_ok = full_chars_ok(text, 1, 256, |character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '/' | '_' | '+' | '=' | '.' | ':' | '@' | '-')
        });
        if !value_ok {
            return Err(deployment_validation(
                "Tag value contains unsupported characters or length.",
            ));
        }
        out.push((key.clone(), text.to_owned()));
    }
    Ok(out)
}

fn deployment_tags_object(tags: &[(String, String)]) -> Value {
    let mut map = Map::new();
    for (key, value) in tags {
        map.insert(key.clone(), json!(value));
    }
    Value::Object(map)
}

fn deployment_response(record: &Value) -> Value {
    json!({
        "agreementId": record.get("agreementId").cloned().unwrap_or(Value::Null),
        "deploymentParameterId": record.get("deploymentParameterId").cloned().unwrap_or(Value::Null),
        "resourceArn": record.get("resourceArn").cloned().unwrap_or(Value::Null),
        "tags": record.get("tags").cloned().unwrap_or_else(|| json!({}))
    })
}

fn is_expired(record: &Value) -> bool {
    let Some(expiration) = record
        .get("expirationDate")
        .filter(|value| !value.is_null())
        .map(scalar_text)
    else {
        return false;
    };
    parse_instant(&expiration).is_some_and(|instant| instant < now_instant())
}

fn put_deployment_parameter(
    state: &MarketplaceState,
    region: &str,
    catalog: &str,
    product_id: &str,
    account: &str,
    request: &Value,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_deployment_region(region)?;
    if catalog != CATALOG_NAME {
        return Err(deployment_validation("catalog must be AWSMarketplace."));
    }
    if !full_chars_ok(product_id, 1, 64, |character| {
        character.is_ascii_alphanumeric() || matches!(character, '_' | '/' | '-')
    }) {
        return Err(deployment_validation(
            "productId must match [A-Za-z0-9_/-]+ and be at most 64 characters.",
        ));
    }
    let agreement_id = deployment_require_text(request, "agreementId", 1, 64)?;
    if !full_chars_ok(&agreement_id, 1, 64, |character| {
        character.is_ascii_alphanumeric() || matches!(character, '_' | '/' | '-')
    }) {
        return Err(deployment_validation(
            "agreementId contains unsupported characters.",
        ));
    }
    let Some(input) = request
        .get("deploymentParameter")
        .filter(|value| value.is_object())
    else {
        return Err(deployment_validation("deploymentParameter is required."));
    };
    let name = deployment_require_text(input, "name", 1, 400)?;
    if !full_chars_ok(&name, 1, 400, |character| {
        character.is_ascii_alphanumeric()
            || matches!(character, '/' | '_' | '+' | '=' | '.' | '@' | '-')
    }) {
        return Err(deployment_validation(
            "deploymentParameter.name contains unsupported characters.",
        ));
    }
    let secret = deployment_require_text(input, "secretString", 1, 15000)?;
    let client_token = deployment_optional_text(request, "clientToken")?;
    if let Some(token) = &client_token {
        let valid = full_chars_ok(token, 32, 64, |character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '/' | '_' | '+' | '=' | '.' | ':' | '@' | '-')
        });
        if !valid {
            return Err(deployment_validation(
                "clientToken must be 32 to 64 characters and match the AWS Marketplace token pattern.",
            ));
        }
    }
    let expiration = deployment_parse_expiration(request.get("expirationDate"))?;
    let requested_tags = deployment_parse_tags(request.get("tags"))?;
    let logical_key = format!("{catalog}/{product_id}/{agreement_id}/{name}");
    if let Some(token) = &client_token {
        if let Some(replay) = state
            .deployment_idempotency
            .get(token)
            .map(|entry| entry.value().clone())
        {
            let replay_key = replay.get("logicalKey").map(scalar_text).unwrap_or_default();
            let same_request = replay.get("request").is_some_and(|stored| stored == request);
            if replay_key != logical_key || !same_request {
                return Err(service_error(
                    "ConflictException",
                    409,
                    "clientToken was already used with different request parameters.",
                ));
            }
            let current = state
                .deployment_parameters
                .get(&logical_key)
                .filter(|entry| entry.value().is_object())
                .map(|entry| entry.value().clone());
            let replay_id = replay
                .get("response")
                .and_then(|response| response.get("deploymentParameterId"))
                .map(scalar_text)
                .unwrap_or_default();
            if let Some(current) = &current {
                if !is_expired(current)
                    && current
                        .get("deploymentParameterId")
                        .map(scalar_text)
                        .as_deref()
                        == Some(replay_id.as_str())
                {
                    let response = replay.get("response").cloned().unwrap_or(Value::Null);
                    return Ok((200, response));
                }
                if is_expired(current) {
                    state.deployment_parameters.remove(&logical_key);
                }
            }
            state.deployment_idempotency.remove(token);
        }
    }
    let existing = state
        .deployment_parameters
        .get(&logical_key)
        .filter(|entry| entry.value().is_object())
        .map(|entry| entry.value().clone())
        .filter(|record| !is_expired(record));
    if existing.is_none() && state.deployment_parameters.contains_key(&logical_key) {
        state.deployment_parameters.remove(&logical_key);
    }
    let create = existing.is_none();
    let mut record = existing.unwrap_or_else(|| Value::Object(Map::new()));
    let id = if create {
        format!("dp-{}", compact_id(20))
    } else {
        record.get("deploymentParameterId").map(scalar_text).unwrap_or_default()
    };
    let resource_arn = if create {
        format!(
            "arn:aws:aws-marketplace:{region}:{account}:DeploymentParameter:catalogs/{catalog}/products/{product_id}/{id}"
        )
    } else {
        record.get("resourceArn").map(scalar_text).unwrap_or_default()
    };
    let now = now_iso();
    if let Some(map) = record.as_object_mut() {
        map.insert("catalog".into(), json!(catalog));
        map.insert("productId".into(), json!(product_id));
        map.insert("agreementId".into(), json!(agreement_id));
        map.insert("deploymentParameterId".into(), json!(id));
        map.insert("resourceArn".into(), json!(resource_arn));
        map.insert("name".into(), json!(name));
        map.insert("secretString".into(), json!(secret));
        map.insert("updatedAt".into(), json!(now));
        match &expiration {
            Some(instant) => {
                map.insert(
                    "expirationDate".into(),
                    json!(instant.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)),
                );
            }
            None => {
                map.remove("expirationDate");
            }
        }
        if create {
            map.insert("tags".into(), deployment_tags_object(&requested_tags));
            map.insert("createdAt".into(), json!(now));
        }
    }
    state
        .deployment_parameters
        .insert(logical_key.clone(), record.clone());
    let output = deployment_response(&record);
    if let Some(token) = client_token {
        let replay = json!({
            "logicalKey": logical_key,
            "request": request,
            "response": output
        });
        state.deployment_idempotency.insert(token, replay);
    }
    Ok((200, output))
}

fn require_deployment_by_arn(
    state: &MarketplaceState,
    resource_arn: &str,
) -> Result<Value, LawsError> {
    if resource_arn.trim().is_empty() {
        return Err(deployment_validation("resourceArn is required."));
    }
    for entry in state.deployment_parameters.iter() {
        let value = entry.value();
        if value.get("resourceArn").map(scalar_text).as_deref() == Some(resource_arn) {
            let record = value.clone();
            if is_expired(&record) {
                return Err(deployment_not_found(resource_arn));
            }
            return Ok(record);
        }
    }
    Err(deployment_not_found(resource_arn))
}

fn deployment_not_found(resource_arn: &str) -> LawsError {
    service_error(
        "ResourceNotFoundException",
        404,
        format!("Deployment parameter {resource_arn} was not found."),
    )
}

fn deployment_tags_map(record: &Value) -> Vec<(String, String)> {
    record
        .get("tags")
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .map(|(key, value)| (key.clone(), scalar_text(value)))
                .collect()
        })
        .unwrap_or_default()
}

fn deployment_list_tags(
    state: &MarketplaceState,
    region: &str,
    arn: &str,
) -> OpResult {
    validate_deployment_region(region)?;
    let record = require_deployment_by_arn(state, arn)?;
    let tags = record.get("tags").cloned().unwrap_or_else(|| json!({}));
    Ok((200, json!({"tags": tags})))
}

fn deployment_tag(
    state: &MarketplaceState,
    region: &str,
    arn: &str,
    incoming: Vec<(String, String)>,
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_deployment_region(region)?;
    let mut record = require_deployment_by_arn(state, arn)?;
    let mut merged = deployment_tags_map(&record);
    for (key, value) in incoming {
        if let Some(entry) = merged.iter_mut().find(|(existing, _)| *existing == key) {
            entry.1 = value;
        } else {
            merged.push((key, value));
        }
    }
    if merged.len() > MAX_TAGS {
        return Err(deployment_validation(
            "A deployment parameter can have at most 50 tags.",
        ));
    }
    if let Some(map) = record.as_object_mut() {
        map.insert("tags".into(), deployment_tags_object(&merged));
        map.insert("updatedAt".into(), json!(now_iso()));
    }
    save_deployment_record(state, &record);
    Ok((204, Value::Null))
}

fn deployment_untag(
    state: &MarketplaceState,
    region: &str,
    arn: &str,
    tag_keys: &[String],
) -> OpResult {
    let _turn = state.turn.lock().unwrap_or_else(|error| error.into_inner());
    validate_deployment_region(region)?;
    let mut record = require_deployment_by_arn(state, arn)?;
    if tag_keys.is_empty() {
        return Err(deployment_validation("tagKeys is required."));
    }
    for key in tag_keys {
        if key.trim().is_empty() {
            return Err(deployment_validation(
                "tagKeys entries must be non-empty strings.",
            ));
        }
    }
    let mut existing = deployment_tags_map(&record);
    existing.retain(|(key, _)| !tag_keys.contains(key));
    if let Some(map) = record.as_object_mut() {
        map.insert("tags".into(), deployment_tags_object(&existing));
        map.insert("updatedAt".into(), json!(now_iso()));
    }
    save_deployment_record(state, &record);
    Ok((204, Value::Null))
}

fn save_deployment_record(state: &MarketplaceState, record: &Value) {
    let key = format!(
        "{}/{}/{}/{}",
        record.get("catalog").map(scalar_text).unwrap_or_default(),
        record.get("productId").map(scalar_text).unwrap_or_default(),
        record.get("agreementId").map(scalar_text).unwrap_or_default(),
        record.get("name").map(scalar_text).unwrap_or_default()
    );
    state.deployment_parameters.insert(key, record.clone());
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

fn url_encode_dashboard(name: &str) -> String {
    let mut out = String::new();
    for byte in name.bytes() {
        let keep = byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'*');
        if keep {
            out.push(byte as char);
        } else if byte == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn reporting_dashboard_ok(dashboard: &str) -> bool {
    let parts: Vec<&str> = dashboard.splitn(6, ':').collect();
    if parts.len() != 6 || parts[0] != "arn" {
        return false;
    }
    let partition_ok = {
        let partition = parts[1];
        if !partition.starts_with("aws") {
            false
        } else {
            let rest = &partition[3..];
            if rest.is_empty() {
                true
            } else if let Some(groups) = rest.strip_prefix('-') {
                let groups: Vec<&str> = groups.split('-').collect();
                groups.len() <= 3
                    && groups.iter().all(|group| {
                        !group.is_empty()
                            && group.len() <= 5
                            && group.chars().all(|character| character.is_ascii_lowercase())
                    })
            } else {
                false
            }
        }
    };
    if !partition_ok || parts[2] != "aws-marketplace" || !parts[3].is_empty() {
        return false;
    }
    if parts[4].len() != 12 || !parts[4].chars().all(|character| character.is_ascii_digit()) {
        return false;
    }
    matches!(
        parts[5],
        "AWSMarketplace/ReportingData/Agreement_V1/Dashboard/AgreementSummary_V1"
            | "AWSMarketplace/ReportingData/BillingEvent_V1/Dashboard/CostAnalysis_V1"
    )
}

fn reporting_domain_ok(domain: &str) -> bool {
    for prefix in ["https://localhost", "http://localhost"] {
        if let Some(rest) = domain.strip_prefix(prefix) {
            if rest.is_empty() {
                return true;
            }
            if let Some(port) = rest.strip_prefix(':') {
                return (1..=5).contains(&port.len())
                    && port.chars().all(|character| character.is_ascii_digit());
            }
            return false;
        }
    }
    let Some(rest) = domain.strip_prefix("https://") else {
        return false;
    };
    let Some(dot) = rest.find('.') else {
        return false;
    };
    let prefix = &rest[..dot];
    if prefix.is_empty()
        || !prefix.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '.' | '*' | '_' | '-')
        })
    {
        return false;
    }
    let after = &rest[dot + 1..];
    let chars: Vec<char> = after.chars().collect();
    if chars.len() < 2 {
        return false;
    }
    if !chars[0].is_ascii_alphabetic() {
        return false;
    }
    if !chars.iter().all(|character| {
        character.is_ascii_alphanumeric()
            || matches!(character, '&' | '?' | '/' | '_' | '=' | '-')
    }) {
        return false;
    }
    let last = chars[chars.len() - 1];
    last.is_ascii_alphanumeric() || last == '*' || last == '/'
}

fn buyer_dashboard(request: &Value, account: &str) -> OpResult {
    let Some(dashboard) = request
        .get("dashboardIdentifier")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
    else {
        return Err(reporting_bad_request("dashboardIdentifier is required."));
    };
    if !reporting_dashboard_ok(dashboard) {
        return Err(reporting_bad_request(
            "dashboardIdentifier must be a supported AWS Marketplace procurement insights dashboard ARN.",
        ));
    }
    let Some(domains) = request
        .get("embeddingDomains")
        .and_then(Value::as_array)
        .filter(|domains| (1..=2).contains(&domains.len()))
        .cloned()
    else {
        return Err(reporting_bad_request(
            "embeddingDomains must contain one or two domains.",
        ));
    };
    for domain in &domains {
        let Some(text) = domain.as_str() else {
            return Err(reporting_bad_request(
                "embeddingDomains contains an invalid domain.",
            ));
        };
        if text.chars().count() > 2000 || !reporting_domain_ok(text) {
            return Err(reporting_bad_request(
                "embeddingDomains contains an invalid domain.",
            ));
        }
    }
    let token = uuid::Uuid::new_v4().simple().to_string();
    let dashboard_name = dashboard.rsplit('/').next().unwrap_or(dashboard);
    let embed_url = format!(
        "https://us-east-1.quicksight.aws.amazon.com/sn/embed/share/accounts/{account}/dashboards/{}?code={token}",
        url_encode_dashboard(dashboard_name)
    );
    Ok((
        200,
        json!({
            "dashboardIdentifier": dashboard,
            "embedUrl": embed_url,
            "embeddingDomains": domains
        }),
    ))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

macro_rules! body_post {
    ($name:ident, $action:ident) => {
        async fn $name(
            State(state): App,
            headers: HeaderMap,
            uri: Uri,
            body: Bytes,
        ) -> Response {
            let region = request_region(&headers, &uri);
            let request = match parse_body(&body, catalog_validation) {
                Ok(request) => request,
                Err(error) => return finish(Err(error)),
            };
            finish($action(&state, &region, &request))
        }
    };
}

body_post!(batch_describe_entities_h, batch_describe_entities);
body_post!(describe_assessment_h, describe_assessment);
body_post!(list_assessments_h, list_assessments);
body_post!(list_change_sets_h, list_change_sets);
body_post!(list_entities_h, list_entities);
body_post!(list_tags_for_resource_h, catalog_list_tags);
body_post!(put_resource_policy_h, put_resource_policy);
body_post!(start_change_set_h, start_change_set);
body_post!(tag_resource_h, catalog_tag_resource);
body_post!(untag_resource_h, catalog_untag_resource);

async fn cancel_change_set_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(cancel_change_set(
        &state,
        params.get("catalog").map(String::as_str),
        params.get("changeSetId").map(String::as_str),
        &region,
    ))
}

async fn describe_change_set_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(describe_change_set(
        &state,
        params.get("catalog").map(String::as_str),
        params.get("changeSetId").map(String::as_str),
        &region,
    ))
}

async fn describe_entity_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(describe_entity(
        &state,
        params.get("catalog").map(String::as_str),
        params.get("entityId").map(String::as_str),
        &region,
    ))
}

async fn get_resource_policy_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(get_resource_policy(
        &state,
        &region,
        params.get("resourceArn").map(String::as_str),
    ))
}

async fn delete_resource_policy_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(delete_resource_policy(
        &state,
        &region,
        params.get("resourceArn").map(String::as_str),
    ))
}

async fn discovery_op_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(operation): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    let request = match parse_body(&body, discovery_validation) {
        Ok(request) => request,
        Err(error) => return finish(Err(error)),
    };
    let result = match operation.as_str() {
        "getListing" => discovery_get_listing(&state, &region, &request),
        "getOffer" => discovery_get_offer(&state, &region, &request),
        "getOfferSet" => discovery_get_offer_set(&state, &region, &request),
        "getOfferTerms" => discovery_get_offer_terms(&state, &region, &request),
        "getProduct" => discovery_get_product(&state, &region, &request),
        "listFulfillmentOptions" => discovery_list_fulfillment_options(&state, &region, &request),
        "listPurchaseOptions" => discovery_list_purchase_options(&state, &region, &request),
        "searchFacets" => discovery_search_facets(&state, &region, &request),
        "searchListings" => discovery_search_listings(&state, &region, &request),
        other => Err(service_error(
            "UnknownOperationException",
            404,
            format!("Operation {other} is not supported."),
        )),
    };
    finish(result)
}

async fn put_deployment_parameter_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path((catalog, product_id)): Path<(String, String)>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    let request = match parse_body(&body, deployment_validation) {
        Ok(request) => request,
        Err(error) => return finish(Err(error)),
    };
    finish(put_deployment_parameter(
        &state,
        &region,
        &catalog,
        &product_id,
        account_id(),
        &request,
    ))
}

async fn deployment_tags_list_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
) -> Response {
    let region = request_region(&headers, &uri);
    finish(deployment_list_tags(&state, &region, &arn))
}

fn parse_strict_deployment_tags(body: &Value) -> Result<Vec<(String, String)>, LawsError> {
    let Some(map) = body.as_object() else {
        return Err(deployment_validation(
            "1 validation error detected: Request payload must be a JSON object",
        ));
    };
    let Some(tags) = map.get("tags").filter(|value| !value.is_null()) else {
        return Err(deployment_validation(
            "1 validation error detected: Value null at 'tags' failed to satisfy constraint: Member must not be null",
        ));
    };
    let Some(tags) = tags.as_object() else {
        return Err(deployment_validation(
            "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member must be a map",
        ));
    };
    let mut out = Vec::new();
    for (key, value) in tags {
        let Some(text) = value.as_str() else {
            return Err(deployment_validation(
                "1 validation error detected: Tag values at 'tags' must be strings",
            ));
        };
        out.push((key.clone(), text.to_owned()));
    }
    Ok(out)
}

async fn deployment_tag_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    body: Bytes,
) -> Response {
    let region = request_region(&headers, &uri);
    let request = if body.iter().all(|byte| byte.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(value) => value,
            Err(error) => return finish(Err(deployment_validation(error.to_string()))),
        }
    };
    let tags = match parse_strict_deployment_tags(&request) {
        Ok(tags) => tags,
        Err(error) => return finish(Err(error)),
    };
    finish(deployment_tag(&state, &region, &arn, tags))
}

async fn deployment_untag_h(
    State(state): App,
    headers: HeaderMap,
    uri: Uri,
    Path(arn): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    let region = request_region(&headers, &uri);
    let keys: Vec<String> = query
        .into_iter()
        .filter(|(key, _)| key == "tagKeys")
        .map(|(_, value)| value)
        .collect();
    if keys.is_empty() {
        return finish(Err(deployment_validation(
            "1 validation error detected: Value null at 'tagKeys' failed to satisfy constraint: Member must not be null",
        )));
    }
    finish(deployment_untag(&state, &region, &arn, &keys))
}

async fn buyer_dashboard_h(
    State(_state): App,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Response {
    let _ = request_region(&headers, &uri);
    let request = match parse_body(&body, reporting_bad_request) {
        Ok(request) => request,
        Err(error) => return finish(Err(error)),
    };
    finish(buyer_dashboard(&request, account_id()))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Arc<MarketplaceState> {
        Arc::new(MarketplaceState::new(&None))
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

    fn start_product_change_set(
        state: &MarketplaceState,
        name: &str,
        extra_details: Value,
    ) -> (String, String) {
        let request = json!({
            "Catalog": "AWSMarketplace",
            "ChangeSetName": name,
            "ChangeSet": [{
                "ChangeType": "CreateProduct",
                "Entity": {"Type": "DataProduct", "Identifier": "@1"},
                "DetailsDocument": extra_details
            }]
        });
        let (_, body) = start_change_set(state, "us-east-1", &request).unwrap();
        let id = body["ChangeSetId"].as_str().unwrap().to_owned();
        let described =
            describe_change_set(state, Some("AWSMarketplace"), Some(&id), "us-east-1").unwrap();
        let entity_id = described.1["ChangeSet"][0]["Entity"]["Identifier"]
            .as_str()
            .unwrap()
            .to_owned();
        (id, entity_id)
    }

    #[test]
    fn failed_change_set_leaves_entities_unchanged() {
        let state = fresh();
        // Seed an entity that must survive every failed change set.
        state.entities.insert(
            "prod-existing".into(),
            json!({
                "EntityType": "DataProduct",
                "EntityIdentifier": "prod-existing",
                "EntityId": "prod-existing",
                "EntityArn": "arn:aws:aws-marketplace:us-east-1:000000000000:AWSMarketplace/DataProduct/prod-existing",
                "LastModifiedDate": "2026-01-01T00:00:00Z"
            }),
        );
        let valid_change = |id: &str| {
            json!({
                "ChangeType": "CreateProduct",
                "EntityArn": format!("arn:aws:aws-marketplace:us-east-1:000000000000:AWSMarketplace/DataProduct/{id}"),
                "Entity": {"Type": "DataProduct", "Identifier": id},
                "DetailsDocument": {"ProductTitle": format!("Product {id}")}
            })
        };
        let bad_change = |id: &str| {
            json!({
                "ChangeType": "NotARealChange",
                "Entity": {"Type": "DataProduct", "Identifier": id},
                "DetailsDocument": {"ProductTitle": "Should not exist"}
            })
        };
        // Change sets of 1-3 changes with the bad one in each position.
        let cases: Vec<(Vec<Value>, &str)> = vec![
            (vec![bad_change("prod-a")], "cs-case-one"),
            (vec![valid_change("prod-b"), bad_change("prod-c")], "cs-case-two"),
            (
                vec![
                    valid_change("prod-d"),
                    bad_change("prod-e"),
                    valid_change("prod-f"),
                ],
                "cs-case-three",
            ),
            (
                vec![
                    valid_change("prod-g"),
                    valid_change("prod-h"),
                    bad_change("prod-i"),
                ],
                "cs-case-four",
            ),
        ];
        for (changes, id) in cases {
            let change_set = json!({
                "ChangeSetId": id,
                "ChangeSetArn": format!("arn:aws:aws-marketplace:us-east-1:000000000000:AWSMarketplace/ChangeSet/{id}"),
                "Intent": "APPLY",
                "StartTime": "2026-01-01T00:00:00Z",
                "Status": "PREPARING",
                "_Region": "us-east-1",
                "ChangeSet": changes
            });
            state.change_sets.insert(id.into(), change_set);
            let (_, described) =
                describe_change_set(&state, Some("AWSMarketplace"), Some(id), "us-east-1").unwrap();
            assert_eq!(described["Status"], "FAILED", "case {id}");
            let keys: Vec<String> = state
                .entities
                .iter()
                .map(|entry| entry.key().clone())
                .collect();
            assert_eq!(keys, vec!["prod-existing".to_owned()], "case {id} leaked entities");
            assert!(state.entities.get("prod-existing").is_some());
        }
    }

    #[test]
    fn change_set_lifecycle_and_cancel_rules() {
        let state = fresh();
        let (id, entity_id) = start_product_change_set(
            &state,
            "first",
            json!({"ProductTitle": "Smoke Product", "ShortDescription": "smoke"}),
        );
        assert!(id.starts_with("cs-"));
        assert!(entity_id.starts_with("prod-"));
        let (_, entity) =
            describe_entity(&state, Some("AWSMarketplace"), Some(&entity_id), "us-east-1")
                .unwrap();
        assert_eq!(entity["EntityType"], "DataProduct");
        assert_eq!(entity["EntityId"], entity_id.as_str());
        assert_eq!(entity["DetailsDocument"]["ProductTitle"], "Smoke Product");

        let (_, listed) = list_change_sets(
            &state,
            "us-east-1",
            &json!({"Catalog": "AWSMarketplace"}),
        )
        .unwrap();
        assert_eq!(listed["ChangeSetSummaryList"].as_array().unwrap().len(), 1);
        assert_eq!(listed["ChangeSetSummaryList"][0]["ChangeSetId"], id.as_str());
        assert_eq!(
            listed["ChangeSetSummaryList"][0]["EntityIdList"],
            json!([entity_id])
        );

        let error = cancel_change_set(
            &state,
            Some("AWSMarketplace"),
            Some(&id),
            "us-east-1",
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ResourceInUseException", 423));
        assert_eq!(
            error_message(error),
            "Change set cannot be cancelled in status SUCCEEDED."
        );

        // Missing catalog is a 422 ValidationException; wrong catalog too.
        let error = start_change_set(
            &state,
            "us-east-1",
            &json!({"ChangeSet": [{"ChangeType": "CreateProduct", "Entity": {"Type": "DataProduct"}}]}),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ValidationException", 422));
        assert_eq!(error_message(error), "Catalog is required.");
        let error = start_change_set(
            &state,
            "us-east-1",
            &json!({"Catalog": "Other", "ChangeSet": []}),
        )
        .unwrap_err();
        assert_eq!(error_message(error), "Catalog must be AWSMarketplace.");
        let error = start_change_set(
            &state,
            "us-west-2",
            &json!({"Catalog": "AWSMarketplace", "ChangeSet": [{"ChangeType": "CreateProduct", "Entity": {"Type": "DataProduct"}}]}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "AWS Marketplace Catalog API is available only in us-east-1."
        );

        // Idempotency: same token and payload returns ids; different payload conflicts.
        let request = json!({
            "Catalog": "AWSMarketplace",
            "ClientRequestToken": "token-1",
            "ChangeSet": [{"ChangeType": "CreateProduct", "Entity": {"Type": "DataProduct", "Identifier": "prod-tok"}}]
        });
        let (_, first) = start_change_set(&state, "us-east-1", &request).unwrap();
        let (_, second) = start_change_set(&state, "us-east-1", &request).unwrap();
        assert_eq!(first, second);
        let mut different = request.clone();
        different["ChangeSetName"] = json!("other");
        let error = start_change_set(&state, "us-east-1", &different).unwrap_err();
        assert_eq!(
            error_message(error),
            "ClientRequestToken was already used with different parameters."
        );
    }

    #[test]
    fn catalog_entities_batch_filters_and_tags() {
        let state = fresh();
        let (_, entity_a) = start_product_change_set(
            &state,
            "a",
            json!({"ProductTitle": "Alpha", "ShortDescription": "first product"}),
        );
        let (_, entity_b) = start_product_change_set(
            &state,
            "b",
            json!({"ProductTitle": "Beta", "ShortDescription": "second product"}),
        );
        let (_, entities) = list_entities(
            &state,
            "us-east-1",
            &json!({"Catalog": "AWSMarketplace", "EntityType": "DataProduct"}),
        )
        .unwrap();
        let mut names: Vec<&str> = entities["EntitySummaryList"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["Name"].as_str().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, vec!["Alpha", "Beta"]);
        let (_, shared) = list_entities(
            &state,
            "us-east-1",
            &json!({"Catalog": "AWSMarketplace", "EntityType": "DataProduct", "OwnershipType": "SHARED"}),
        )
        .unwrap();
        assert!(shared["EntitySummaryList"].as_array().unwrap().is_empty());
        let (_, batch) = batch_describe_entities(
            &state,
            "us-east-1",
            &json!({"EntityRequestList": [
                {"Catalog": "AWSMarketplace", "EntityId": entity_a},
                {"Catalog": "AWSMarketplace", "EntityId": "missing"}
            ]}),
        )
        .unwrap();
        assert_eq!(batch["EntityDetails"][&entity_a]["EntityId"], entity_a.as_str());
        assert_eq!(
            batch["Errors"]["missing"]["ErrorCode"],
            "ResourceNotFoundException"
        );

        let arn_a = format!(
            "arn:aws:aws-marketplace:us-east-1:000000000000:AWSMarketplace/DataProduct/{entity_a}"
        );
        let (_, listed) = catalog_list_tags(
            &state,
            "us-east-1",
            &json!({"ResourceArn": arn_a}),
        )
        .unwrap();
        assert_eq!(listed["Tags"], json!([]));
        catalog_tag_resource(
            &state,
            "us-east-1",
            &json!({"ResourceArn": arn_a, "Tags": [{"Key": "env", "Value": "dev"}]}),
        )
        .unwrap();
        let (_, listed) = catalog_list_tags(
            &state,
            "us-east-1",
            &json!({"ResourceArn": arn_a}),
        )
        .unwrap();
        assert_eq!(listed["Tags"], json!([{"Key": "env", "Value": "dev"}]));
        catalog_untag_resource(
            &state,
            "us-east-1",
            &json!({"ResourceArn": arn_a, "TagKeys": ["env"]}),
        )
        .unwrap();
        let (_, listed) = catalog_list_tags(
            &state,
            "us-east-1",
            &json!({"ResourceArn": arn_a}),
        )
        .unwrap();
        assert_eq!(listed["Tags"], json!([]));
        let error = catalog_list_tags(
            &state,
            "us-east-1",
            &json!({"ResourceArn": "arn:missing"}),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(error_message(error), "Resource arn:missing was not found.");

        let (_, entity_barn) = policy_resource_arn(&entity_b);
        let _ = entity_barn;
    }

    fn policy_resource_arn(entity_id: &str) -> ((), String) {
        (
            (),
            format!(
                "arn:aws:aws-marketplace:us-east-1:000000000000:AWSMarketplace/DataProduct/{entity_id}"
            ),
        )
    }

    #[test]
    fn resource_policies_round_trip() {
        let state = fresh();
        let (_, entity_id) = start_product_change_set(&state, "policy", json!({"ProductTitle": "P"}));
        let (_, arn) = policy_resource_arn(&entity_id);
        put_resource_policy(
            &state,
            "us-east-1",
            &json!({"ResourceArn": arn, "Policy": "{\"Statement\":[]}"}),
        )
        .unwrap();
        let (_, got) = get_resource_policy(&state, "us-east-1", Some(&arn)).unwrap();
        assert_eq!(got["Policy"], "{\"Statement\":[]}");
        let error = put_resource_policy(
            &state,
            "us-east-1",
            &json!({"ResourceArn": arn, "Policy": "not json"}),
        )
        .unwrap_err();
        assert_eq!(error_message(error), "Policy must be valid JSON.");
        delete_resource_policy(&state, "us-east-1", Some(&arn)).unwrap();
        let error = get_resource_policy(&state, "us-east-1", Some(&arn)).unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(
            error_message(error),
            format!("Resource policy {arn} was not found.")
        );
        let error = get_resource_policy(&state, "us-east-1", None).unwrap_err();
        assert_eq!(error_message(error), "ResourceArn is required.");
    }

    #[test]
    fn discovery_search_and_fetch_listings() {
        let state = fresh();
        let (_, product_a) = start_product_change_set(
            &state,
            "alpha",
            json!({
                "ProductTitle": "Alpha Analytics",
                "SellerName": "Acme",
                "ShortDescription": "Analytics platform",
                "Categories": ["Analytics"],
                "PricingModel": "USAGE",
                "AverageCustomerRating": "4.5",
                "TotalReviews": 10,
                "DeployedOnAws": "DEPLOYED",
                "NumberOfProducts": 2
            }),
        );
        let (_, product_b) = start_product_change_set(
            &state,
            "beta",
            json!({
                "ProductTitle": "Beta Compute",
                "SellerName": "Globex",
                "ShortDescription": "Compute platform",
                "Categories": ["Compute"],
                "PricingModel": "CONTRACT"
            }),
        );
        let (_, search) = discovery_search_listings(
            &state,
            "us-east-1",
            &json!({"searchText": "platform"}),
        )
        .unwrap();
        let summaries = search["listingSummaries"].as_array().unwrap();
        assert_eq!(summaries.len(), 2);
        assert_eq!(search["totalResults"], 2);
        for summary in summaries {
            let listing_id = summary["listingId"].as_str().unwrap();
            let (_, listing) = discovery_get_listing(
                &state,
                "us-east-1",
                &json!({"listingId": listing_id}),
            )
            .unwrap();
            assert_eq!(listing["listingId"], listing_id);
            assert_eq!(listing["catalog"], "AWSMarketplace");
        }
        let (_, filtered) = discovery_search_listings(
            &state,
            "us-east-1",
            &json!({"filters": [{"filterType": "PUBLISHER", "filterValues": ["Acme"]}]}),
        )
        .unwrap();
        let filtered_ids: Vec<&str> = filtered["listingSummaries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["listingId"].as_str().unwrap())
            .collect();
        assert_eq!(filtered_ids, vec![product_a.as_str()]);
        let (_, facets) = discovery_search_facets(
            &state,
            "us-east-1",
            &json!({"facetTypes": ["PUBLISHER"]}),
        )
        .unwrap();
        assert_eq!(facets["totalResults"], 2);
        assert_eq!(
            facets["listingFacets"]["PUBLISHER"].as_array().unwrap().len(),
            2
        );
        let (_, product) = discovery_get_product(
            &state,
            "us-east-1",
            &json!({"productId": product_b}),
        )
        .unwrap();
        assert_eq!(product["productName"], "Beta Compute");
        assert_eq!(product["manufacturer"]["displayName"], "Globex");
        let error = discovery_get_listing(
            &state,
            "us-east-1",
            &json!({"listingId": "prod-missing"}),
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(
            error_message(error),
            "Product prod-missing was not found."
        );
        let error = discovery_search_listings(
            &state,
            "ap-south-1",
            &json!({}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "Marketplace Discovery is available only in us-east-1, us-west-2, and eu-west-1."
        );
    }

    #[test]
    fn discovery_offer_offerset_and_purchase_options() {
        let state = fresh();
        let (_, product_id) = start_product_change_set(
            &state,
            "prod",
            json!({"ProductTitle": "Platform", "SellerName": "Acme"}),
        );
        // Seed an offer and an offer set referencing the product.
        state.entities.insert(
            "offer-1".into(),
            json!({
                "EntityType": "OfferEntity",
                "EntityIdentifier": "offer-1",
                "EntityId": "offer-1",
                "EntityArn": "arn:aws:aws-marketplace:us-east-1:000000000000:AWSMarketplace/OfferEntity/offer-1",
                "DetailsDocument": {
                    "OfferName": "Starter",
                    "SellerName": "Acme",
                    "ProductId": product_id,
                    "OfferTerms": [{"type": "usage-based-pricing"}, {"type": "support"}]
                }
            }),
        );
        state.entities.insert(
            "offerset-1".into(),
            json!({
                "EntityType": "OfferSetEntity",
                "EntityIdentifier": "offerset-1",
                "EntityId": "offerset-1",
                "EntityArn": "arn:aws:aws-marketplace:us-east-1:000000000000:AWSMarketplace/OfferSetEntity/offerset-1",
                "DetailsDocument": {
                    "OfferSetName": "Bundle",
                    "SellerName": "Acme",
                    "Offers": [{"ProductId": product_id, "OfferId": "offer-1"}]
                }
            }),
        );
        let (_, offer) =
            discovery_get_offer(&state, "us-east-1", &json!({"offerId": "offer-1"})).unwrap();
        assert_eq!(offer["offerName"], "Starter");
        assert_eq!(offer["associatedEntities"][0]["product"]["productId"], product_id.as_str());
        let (_, offer_set) = discovery_get_offer_set(
            &state,
            "us-east-1",
            &json!({"offerSetId": "offerset-1"}),
        )
        .unwrap();
        assert_eq!(offer_set["offerSetName"], "Bundle");
        assert_eq!(
            offer_set["associatedEntities"][0]["offer"]["offerId"],
            "offer-1"
        );
        let (_, terms) =
            discovery_get_offer_terms(&state, "us-east-1", &json!({"offerId": "offer-1"})).unwrap();
        assert_eq!(terms["offerTerms"].as_array().unwrap().len(), 2);
        let (_, options) = discovery_list_fulfillment_options(
            &state,
            "us-east-1",
            &json!({"productId": product_id}),
        )
        .unwrap();
        assert_eq!(
            options["fulfillmentOptions"][0]["saasFulfillmentOption"]["fulfillmentOptionType"],
            "SAAS"
        );
        let (_, purchase) = discovery_list_purchase_options(
            &state,
            "us-east-1",
            &json!({"filters": [{"filterType": "PRODUCT_ID", "filterValues": [product_id]}]}),
        )
        .unwrap();
        assert_eq!(purchase["purchaseOptions"].as_array().unwrap().len(), 1);
        assert_eq!(purchase["purchaseOptions"][0]["purchaseOptionType"], "OFFER");
        let error = discovery_list_purchase_options(
            &state,
            "us-east-1",
            &json!({"filters": []}),
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "filters must contain between 1 and 10 values."
        );
    }

    #[test]
    fn deployment_parameter_lifecycle_and_tags() {
        let state = fresh();
        let request = json!({
            "agreementId": "agreement-1",
            "deploymentParameter": {"name": "param-one", "secretString": "super-secret"},
            "clientToken": "client-token-012345678901234567890123456789",
            "tags": {"env": "dev"}
        });
        let (status, created) = put_deployment_parameter(
            &state,
            "us-east-1",
            "AWSMarketplace",
            "prod-1",
            "000000000000",
            &request,
        )
        .unwrap();
        assert_eq!(status, 200);
        let id = created["deploymentParameterId"].as_str().unwrap().to_owned();
        assert!(id.starts_with("dp-"));
        assert_eq!(created["agreementId"], "agreement-1");
        assert_eq!(created["tags"]["env"], "dev");
        let resource_arn = created["resourceArn"].as_str().unwrap().to_owned();
        assert!(resource_arn.contains("DeploymentParameter:catalogs/AWSMarketplace/products/prod-1/"));

        // Idempotent replay returns the same record; different request conflicts.
        let (_, replay) = put_deployment_parameter(
            &state,
            "us-east-1",
            "AWSMarketplace",
            "prod-1",
            "000000000000",
            &request,
        )
        .unwrap();
        assert_eq!(replay["deploymentParameterId"], id.as_str());
        let mut different = request.clone();
        different["deploymentParameter"]["emoji"] = json!("x");
        let error = put_deployment_parameter(
            &state,
            "us-east-1",
            "AWSMarketplace",
            "prod-1",
            "000000000000",
            &different,
        )
        .unwrap_err();
        assert_eq!(error_code(&error), ("ConflictException", 409));
        assert_eq!(
            error_message(error),
            "clientToken was already used with different request parameters."
        );

        let (_, listed) =
            deployment_list_tags(&state, "us-east-1", &resource_arn).unwrap();
        assert_eq!(listed["tags"]["env"], "dev");
        deployment_tag(
            &state,
            "us-east-1",
            &resource_arn,
            vec![("team".to_owned(), "core".to_owned())],
        )
        .unwrap();
        let (_, listed) =
            deployment_list_tags(&state, "us-east-1", &resource_arn).unwrap();
        assert_eq!(listed["tags"]["team"], "core");
        deployment_untag(
            &state,
            "us-east-1",
            &resource_arn,
            &["env".to_owned()],
        )
        .unwrap();
        let (_, listed) =
            deployment_list_tags(&state, "us-east-1", &resource_arn).unwrap();
        assert!(listed["tags"].get("env").is_none());
        assert_eq!(listed["tags"]["team"], "core");

        let error = put_deployment_parameter(
            &state,
            "us-east-1",
            "OtherCatalog",
            "prod-1",
            "000000000000",
            &request,
        )
        .unwrap_err();
        assert_eq!(error_message(error), "catalog must be AWSMarketplace.");
        let error = put_deployment_parameter(
            &state,
            "us-east-1",
            "AWSMarketplace",
            "bad product",
            "000000000000",
            &request,
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "productId must match [A-Za-z0-9_/-]+ and be at most 64 characters."
        );
        let error = put_deployment_parameter(
            &state,
            "us-east-1",
            "AWSMarketplace",
            "prod-1",
            "000000000000",
            &json!({"agreementId": "a", "deploymentParameter": {"name": "n"}}),
        )
        .unwrap_err();
        assert_eq!(error_message(error), "secretString is required.");
        let error = deployment_list_tags(&state, "us-east-1", "arn:missing").unwrap_err();
        assert_eq!(error_code(&error), ("ResourceNotFoundException", 404));
        assert_eq!(
            error_message(error),
            "Deployment parameter arn:missing was not found."
        );
    }

    #[test]
    fn buyer_dashboard_shapes_and_validation() {
        let (status, body) = buyer_dashboard(
            &json!({
                "dashboardIdentifier": "arn:aws:aws-marketplace::000000000000:AWSMarketplace/ReportingData/Agreement_V1/Dashboard/AgreementSummary_V1",
                "embeddingDomains": ["https://example.com"]
            }),
            "000000000000",
        )
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            body["embedUrl"]
                .as_str()
                .unwrap()
                .starts_with("https://us-east-1.quicksight.aws.amazon.com/sn/embed/share/accounts/000000000000/dashboards/AgreementSummary_V1?code="),
            true
        );
        assert_eq!(body["embeddingDomains"], json!(["https://example.com"]));
        let error = buyer_dashboard(&json!({}), "000000000000").unwrap_err();
        assert_eq!(error_code(&error), ("BadRequestException", 400));
        assert_eq!(error_message(error), "dashboardIdentifier is required.");
        let error = buyer_dashboard(
            &json!({"dashboardIdentifier": "arn:bad", "embeddingDomains": ["https://example.com"]}),
            "000000000000",
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "dashboardIdentifier must be a supported AWS Marketplace procurement insights dashboard ARN."
        );
        let error = buyer_dashboard(
            &json!({"dashboardIdentifier": "arn:aws:aws-marketplace::000000000000:AWSMarketplace/ReportingData/Agreement_V1/Dashboard/AgreementSummary_V1", "embeddingDomains": []}),
            "000000000000",
        )
        .unwrap_err();
        assert_eq!(
            error_message(error),
            "embeddingDomains must contain one or two domains."
        );
        let error = buyer_dashboard(
            &json!({"dashboardIdentifier": "arn:aws:aws-marketplace::000000000000:AWSMarketplace/ReportingData/Agreement_V1/Dashboard/AgreementSummary_V1", "embeddingDomains": ["http://example.com"]}),
            "000000000000",
        )
        .unwrap_err();
        assert_eq!(error_message(error), "embeddingDomains contains an invalid domain.");
        let (_, local) = buyer_dashboard(
            &json!({
                "dashboardIdentifier": "arn:aws:aws-marketplace::000000000000:AWSMarketplace/ReportingData/BillingEvent_V1/Dashboard/CostAnalysis_V1",
                "embeddingDomains": ["http://localhost:3000"]
            }),
            "000000000000",
        )
        .unwrap();
        assert_eq!(local["embeddingDomains"], json!(["http://localhost:3000"]));
    }
}
