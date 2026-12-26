//! AWS Signer: signing profiles, their cross-account permissions, and the
//! signing jobs started against them.
//!
//! Control plane only, like the emulator this repo is chasing: a job records
//! the source and destination it names and ends `Failed`, because nothing here
//! produces a cryptographic signature. Nothing that was not signed is reported
//! as signed.
//!
//! Signer's routes are literal (`/signing-profiles`, `/signing-jobs`,
//! `/signing-platforms`, `/revocations`). They are merged as explicit routes;
//! the S3 path-style bucket catch-all lives in the dispatch fallback and so
//! never shadows them.

use std::sync::{Arc, OnceLock};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use serde_json::{json, Map, Value};

use crate::config::{account_id, region};
use crate::error::LawsError;
use crate::persistence::PersistedDashMap;
use crate::protocol::rest_json;
use crate::protocol::tags::{self, Tags};

const MAX_TAGS: usize = 50;
const MAX_PERMISSIONS: usize = 20;
const MAX_PAGE_SIZE: usize = 25;

const PROFILE_PERMISSION_ACTIONS: [&str; 4] = [
    "signer:StartSigningJob",
    "signer:SignPayload",
    "signer:GetSigningProfile",
    "signer:RevokeSignature",
];

const PROFILE_STATUSES: [&str; 3] = ["Active", "Canceled", "Revoked"];
const JOB_STATUSES: [&str; 3] = ["InProgress", "Failed", "Succeeded"];
const CATEGORIES: [&str; 3] = ["AWSIoT", "AWSLambda", "Notation-OCI"];
const VALIDITY_TYPES: [&str; 3] = ["DAYS", "MONTHS", "YEARS"];

fn max_validity(kind: &str) -> i64 {
    match kind {
        "DAYS" => 4105,
        "MONTHS" => 135,
        "YEARS" => 11,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct SigningProfile {
    pub profile_name: String,
    pub arn: String,
    pub platform_id: String,
    pub platform_display_name: String,
    pub profile_version: String,
    pub profile_version_arn: String,
    pub status: String,
    pub revision_id: String,
    pub signing_material_certificate_arn: Option<String>,
    pub signature_validity_period_type: Option<String>,
    pub signature_validity_period_value: Option<i64>,
    pub overrides: Option<Value>,
    pub signing_parameters: Map<String, Value>,
    pub tags: Tags,
    pub status_reason: Option<String>,
    pub revocation_effective_from: Option<i64>,
    pub revoked_at: Option<i64>,
    pub revoked_by: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct ProfilePermission {
    pub action: String,
    pub principal: String,
    pub statement_id: String,
    pub profile_version: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct SigningJob {
    pub job_id: String,
    pub job_arn: String,
    pub client_request_token: String,
    pub profile_name: String,
    pub profile_version: String,
    pub platform_id: String,
    pub platform_display_name: String,
    pub created_at: i64,
    pub completed_at: i64,
    pub requested_by: String,
    pub job_owner: String,
    pub job_invoker: String,
    pub source_bucket: String,
    pub source_key: String,
    pub source_version: String,
    pub destination_bucket: String,
    pub destination_prefix: Option<String>,
    pub signed_object_bucket: Option<String>,
    pub signed_object_key: Option<String>,
    pub signature_expires_at: Option<i64>,
    pub status: String,
    pub status_reason: Option<String>,
    pub is_revoked: bool,
    pub revocation_reason: Option<String>,
    pub revoked_at: Option<i64>,
    pub revoked_by: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct RevocationEntry {
    pub entity: String,
    pub revoked_at: i64,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct SignerState {
    pub profiles: PersistedDashMap<SigningProfile>,
    pub permissions: PersistedDashMap<Vec<ProfilePermission>>,
    pub jobs: PersistedDashMap<SigningJob>,
    pub revocations: PersistedDashMap<RevocationEntry>,
}

impl SignerState {
    pub fn new(db: &Option<Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            profiles: PersistedDashMap::new("signer_profiles", db),
            permissions: PersistedDashMap::new("signer_permissions", db),
            jobs: PersistedDashMap::new("signer_jobs", db),
            revocations: PersistedDashMap::new("signer_revocations", db),
        }
    }
}

type App = State<Arc<SignerState>>;
type Reply = Result<Value, LawsError>;

// The root `/tags/{arn}` routes belong to backup (GET/POST) and oam (PUT/DELETE).
// Signer publishes its state so those handlers can resolve `:signer:` ARNs.
static SHARED: OnceLock<Arc<SignerState>> = OnceLock::new();

pub fn publish(state: &Arc<SignerState>) {
    let _ = SHARED.set(state.clone());
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<SignerState>) -> axum::Router {
    axum::Router::new()
        .route(
            "/signing-profiles/{profile_name}",
            put(put_profile_h)
                .get(get_profile_h)
                .delete(cancel_profile_h),
        )
        .route("/signing-profiles", get(list_profiles_h))
        .route(
            "/signing-profiles/{profile_name}/revoke",
            put(revoke_profile_h),
        )
        .route(
            "/signing-profiles/{profile_name}/permissions",
            post(add_permission_h).get(list_permissions_h),
        )
        .route(
            "/signing-profiles/{profile_name}/permissions/{statement_id}",
            delete(remove_permission_h),
        )
        .route("/signing-jobs", post(start_job_h).get(list_jobs_h))
        .route("/signing-jobs/{job_id}", get(describe_job_h))
        .route("/signing-jobs/{job_id}/revoke", put(revoke_signature_h))
        .route("/revocations", get(revocations_h))
        .route("/signing-platforms", get(list_platforms_h))
        .route("/signing-platforms/{platform_id}", get(get_platform_h))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn scoped_key(region: &str, id: &str) -> String {
    format!("{region}::{id}")
}

fn profile_arn(region: &str, name: &str) -> String {
    format!(
        "arn:aws:signer:{region}:{}:signing-profiles/{name}",
        account_id()
    )
}

fn job_arn(region: &str, job_id: &str) -> String {
    format!(
        "arn:aws:signer:{region}:{}:signing-jobs/{job_id}",
        account_id()
    )
}

fn validation(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ValidationException",
        status: 400,
        message: message.into(),
    }
}

fn not_found(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status: 404,
        message: message.into(),
    }
}

fn conflict(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ConflictException",
        status: 409,
        message: message.into(),
    }
}

fn parse(body: &Bytes) -> Result<Value, LawsError> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body).map_err(|_| validation("The request body is not valid JSON."))
}

fn empty_ok() -> Response {
    http::StatusCode::OK.into_response()
}

fn reply(result: Reply) -> Response {
    match result {
        Ok(body) => rest_json::ok(body),
        Err(err) => rest_json::error_response(&err),
    }
}

fn new_revision_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn new_profile_version() -> String {
    const ALPHANUMERIC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    (0..10)
        .map(|_| ALPHANUMERIC[rand::random_range(0..ALPHANUMERIC.len())] as char)
        .collect()
}

fn param<'a>(query: &'a [(String, String)], name: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn params(query: &[(String, String)], name: &str) -> Vec<String> {
    query
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
        .collect()
}

fn parse_bool(name: &str, value: &str) -> Result<bool, LawsError> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(validation(format!(
            "{name} must be true or false, got {value}."
        ))),
    }
}

fn validate_profile_name(name: &str) -> Result<(), LawsError> {
    let valid = (2..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_');
    if valid {
        Ok(())
    } else {
        Err(validation(format!(
            "profileName must be 2 to 64 characters from [0-9a-zA-Z_], got {name}."
        )))
    }
}

fn validate_statement_id(statement_id: &str) -> Result<(), LawsError> {
    let valid = (1..=64).contains(&statement_id.len())
        && statement_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if valid {
        Ok(())
    } else {
        Err(validation(format!(
            "statementId must be 1 to 64 characters from [a-zA-Z0-9_-], got {statement_id}."
        )))
    }
}

fn is_certificate_arn(arn: &str) -> bool {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    parts.len() == 6
        && parts[0] == "arn"
        && !parts[1].is_empty()
        && parts[2] == "acm"
        && !parts[3].is_empty()
        && parts[4].chars().all(|c| c.is_ascii_digit())
        && !parts[4].is_empty()
        && parts[5]
            .strip_prefix("certificate/")
            .is_some_and(|name| !name.is_empty())
}

fn require_object<'a>(value: &'a Value, name: &str) -> Result<&'a Map<String, Value>, LawsError> {
    value
        .as_object()
        .ok_or_else(|| validation(format!("{name} must be a JSON object.")))
}

fn optional_text(value: &Value, name: &str) -> Result<Option<String>, LawsError> {
    match value.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if !text.is_empty() => Ok(Some(text.clone())),
        Some(Value::String(_)) => Err(validation(format!("{name} must not be empty."))),
        Some(_) => Err(validation(format!("{name} must be a string."))),
    }
}

fn required_text(value: &Value, name: &str) -> Result<String, LawsError> {
    optional_text(value, name)?.ok_or_else(|| validation(format!("{name} is required.")))
}

fn required_timestamp(value: &Value, name: &str) -> Result<i64, LawsError> {
    match value.get(name) {
        None | Some(Value::Null) => Err(validation(format!("{name} is required."))),
        Some(Value::Number(number)) => number
            .as_i64()
            .ok_or_else(|| validation(format!("{name} must be epoch seconds."))),
        Some(Value::String(text)) => chrono::DateTime::parse_from_rfc3339(text)
            .map(|time| time.timestamp())
            .map_err(|_| validation(format!("{name} must be an ISO 8601 timestamp, got {text}."))),
        Some(_) => Err(validation(format!(
            "{name} must be an ISO 8601 timestamp or epoch seconds."
        ))),
    }
}

fn owner_account(member: &str, owner: Option<&str>) -> Result<String, LawsError> {
    match owner {
        None | Some("") => Ok(account_id().to_string()),
        Some(owner) => {
            if owner.len() == 12 && owner.chars().all(|c| c.is_ascii_digit()) {
                Ok(owner.to_string())
            } else {
                Err(validation(format!(
                    "{member} must be a 12-digit account ID, got {owner}."
                )))
            }
        }
    }
}

fn validate_tags(tags: &Tags) -> Result<(), LawsError> {
    if tags.len() > MAX_TAGS {
        return Err(validation(format!(
            "A signing profile supports at most {MAX_TAGS} tags."
        )));
    }
    for (key, value) in tags {
        let valid_key = !key.is_empty()
            && key.len() <= 128
            && !key.to_ascii_lowercase().starts_with("aws:")
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-=._:/".contains(c));
        if !valid_key {
            return Err(validation(format!(
                "Tag key {key} must be 1 to 128 characters and must not use the aws: prefix."
            )));
        }
        if value.len() > 256 {
            return Err(validation(format!(
                "Tag value for {key} must be at most 256 characters."
            )));
        }
    }
    Ok(())
}

fn optional_tags(request: &Value) -> Result<Tags, LawsError> {
    let Some(value) = request.get("tags").filter(|v| !v.is_null()) else {
        return Ok(Tags::new());
    };
    require_object(value, "tags")?;
    let found = tags::from_map(value);
    validate_tags(&found)?;
    Ok(found)
}

fn optional_string_map(request: &Value, name: &str) -> Result<Map<String, Value>, LawsError> {
    let Some(value) = request.get(name).filter(|v| !v.is_null()) else {
        return Ok(Map::new());
    };
    let object = require_object(value, name)?;
    if object.values().any(|v| !v.is_string()) {
        return Err(validation(format!("{name} values must be strings.")));
    }
    Ok(object.clone())
}

/// `{arn, profileVersion, profileVersionArn}` in the order the Signer model
/// declares; `serde_json::Value` sorts keys, so this goes out as a struct.
#[derive(serde::Serialize)]
struct PutProfileResponse<'a> {
    arn: &'a str,
    #[serde(rename = "profileVersion")]
    profile_version: &'a str,
    #[serde(rename = "profileVersionArn")]
    profile_version_arn: &'a str,
}

fn put_profile_response(profile: &SigningProfile) -> String {
    serde_json::to_string(&PutProfileResponse {
        arn: &profile.arn,
        profile_version: &profile.profile_version,
        profile_version_arn: &profile.profile_version_arn,
    })
    .unwrap_or_else(|_| "{}".into())
}

fn ordered_json(text: String) -> Response {
    (
        http::StatusCode::OK,
        [("content-type", "application/json")],
        text,
    )
        .into_response()
}

fn paginate<T: Clone>(
    items: &[T],
    max_results: Option<usize>,
    next_token: Option<&str>,
) -> Result<(Vec<T>, Option<String>), LawsError> {
    let start = match next_token {
        Some(token) if !token.is_empty() => token
            .parse::<usize>()
            .map_err(|_| validation("The next token is not valid."))?,
        _ => 0,
    };
    let max = match max_results {
        Some(n) if (1..=MAX_PAGE_SIZE).contains(&n) => n,
        Some(n) => {
            return Err(validation(format!(
                "maxResults must be between 1 and {MAX_PAGE_SIZE}, got {n}."
            )))
        }
        None => MAX_PAGE_SIZE,
    };
    let end = (start + max).min(items.len());
    let page = if start >= items.len() {
        Vec::new()
    } else {
        items[start..end].to_vec()
    };
    let token = if end < items.len() {
        Some(end.to_string())
    } else {
        None
    };
    Ok((page, token))
}

// ---------------------------------------------------------------------------
// Signing platforms. Fixed for an API version; the SDK never sends the list,
// so a profile names one of these ids and the service answers its description.
// ---------------------------------------------------------------------------

struct Platform {
    platform_id: &'static str,
    display_name: &'static str,
    partner: &'static str,
    target: &'static str,
    category: &'static str,
    hash_algorithms: &'static [&'static str],
    default_hash: &'static str,
    encryption_algorithms: &'static [&'static str],
    default_encryption: &'static str,
    image_formats: &'static [&'static str],
    default_image_format: &'static str,
    max_size_mb: i64,
    revocation_supported: bool,
}

const PLATFORMS: [Platform; 3] = [
    Platform {
        platform_id: "AWSLambda-SHA384-ECDSA",
        display_name: "AWS Lambda",
        partner: "AWS",
        target: "Lambda",
        category: "AWSLambda",
        hash_algorithms: &["SHA-256", "SHA-384"],
        default_hash: "SHA-384",
        encryption_algorithms: &["ECDSA"],
        default_encryption: "ECDSA",
        image_formats: &["JSON"],
        default_image_format: "JSON",
        max_size_mb: 50,
        revocation_supported: true,
    },
    Platform {
        platform_id: "Notation-OCI-SHA384-ECDSA",
        display_name: "Notation OCI",
        partner: "AWS",
        target: "OCI",
        category: "Notation-OCI",
        hash_algorithms: &["SHA-384"],
        default_hash: "SHA-384",
        encryption_algorithms: &["ECDSA"],
        default_encryption: "ECDSA",
        image_formats: &["JSON"],
        default_image_format: "JSON",
        max_size_mb: 500,
        revocation_supported: true,
    },
    Platform {
        platform_id: "AWSIoTDeviceManagement-SHA256-ECDSA",
        display_name: "AWS IoT Device Management SHA256 ECDSA",
        partner: "AWS",
        target: "IoT",
        category: "AWSIoT",
        hash_algorithms: &["SHA-256"],
        default_hash: "SHA-256",
        encryption_algorithms: &["ECDSA"],
        default_encryption: "ECDSA",
        image_formats: &["JSONEmbedded", "JSONDetached"],
        default_image_format: "JSONEmbedded",
        max_size_mb: 50,
        revocation_supported: false,
    },
];

fn find_platform(platform_id: &str) -> Option<&'static Platform> {
    PLATFORMS
        .iter()
        .find(|platform| platform.platform_id == platform_id)
}

fn require_platform(platform_id: &str) -> Result<&'static Platform, LawsError> {
    find_platform(platform_id).ok_or_else(|| {
        validation(format!(
            "Signing platform {platform_id} is not a platform Floci serves."
        ))
    })
}

fn platform_node(platform: &Platform) -> Value {
    json!({
        "platformId": platform.platform_id,
        "displayName": platform.display_name,
        "partner": platform.partner,
        "target": platform.target,
        "category": platform.category,
        "signingConfiguration": {
            "encryptionAlgorithmOptions": {
                "allowedValues": platform.encryption_algorithms,
                "defaultValue": platform.default_encryption,
            },
            "hashAlgorithmOptions": {
                "allowedValues": platform.hash_algorithms,
                "defaultValue": platform.default_hash,
            },
        },
        "signingImageFormat": {
            "supportedFormats": platform.image_formats,
            "defaultFormat": platform.default_image_format,
        },
        "maxSizeInMB": platform.max_size_mb,
        "revocationSupported": platform.revocation_supported,
    })
}

// ---------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------

fn profile_node(profile: &SigningProfile, detail: bool) -> Value {
    let mut node = json!({
        "profileName": profile.profile_name,
        "profileVersion": profile.profile_version,
        "profileVersionArn": profile.profile_version_arn,
        "arn": profile.arn,
        "platformId": profile.platform_id,
        "platformDisplayName": profile.platform_display_name,
        "status": profile.status,
        "signingParameters": profile.signing_parameters,
        "tags": profile.tags,
    });
    if let Some(certificate) = &profile.signing_material_certificate_arn {
        node["signingMaterial"] = json!({ "certificateArn": certificate });
    }
    if let Some(kind) = &profile.signature_validity_period_type {
        node["signatureValidityPeriod"] = json!({
            "type": kind,
            "value": profile.signature_validity_period_value.unwrap_or(0),
        });
    }
    if let Some(overrides) = &profile.overrides {
        node["overrides"] = overrides.clone();
    }
    if detail {
        if let Some(reason) = &profile.status_reason {
            node["statusReason"] = json!(reason);
        }
        if profile.revoked_at.is_some() {
            node["revocationRecord"] = json!({
                "revocationEffectiveFrom": profile.revocation_effective_from,
                "revokedAt": profile.revoked_at,
                "revokedBy": profile.revoked_by,
            });
        }
    }
    node
}

fn load_profile(state: &SignerState, region: &str, name: &str) -> Result<SigningProfile, LawsError> {
    state
        .profiles
        .get(&scoped_key(region, name))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("Signing profile {name} does not exist.")))
}

fn load_profile_for_owner(
    state: &SignerState,
    region: &str,
    name: &str,
    owner: Option<&str>,
) -> Result<SigningProfile, LawsError> {
    let owner = owner_account("profileOwner", owner)?;
    if owner != account_id() {
        return Err(not_found(format!(
            "Signing profile {name} does not exist in account {owner}."
        )));
    }
    load_profile(state, region, name)
}

fn optional_certificate_arn(request: &Value) -> Result<Option<String>, LawsError> {
    let Some(material) = request.get("signingMaterial").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    require_object(material, "signingMaterial")?;
    let certificate = required_text(material, "certificateArn")?;
    if !is_certificate_arn(&certificate) {
        return Err(validation(format!(
            "signingMaterial.certificateArn must be an ACM certificate ARN, got {certificate}."
        )));
    }
    Ok(Some(certificate))
}

fn optional_validity_period(request: &Value) -> Result<Option<(String, i64)>, LawsError> {
    let Some(period) = request.get("signatureValidityPeriod").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    require_object(period, "signatureValidityPeriod")?;
    let kind = required_text(period, "type")?;
    if !VALIDITY_TYPES.contains(&kind.as_str()) {
        return Err(validation(format!(
            "signatureValidityPeriod.type must be one of {VALIDITY_TYPES:?}, got {kind}."
        )));
    }
    let Some(value) = period.get("value").and_then(Value::as_i64) else {
        return Err(validation("signatureValidityPeriod.value must be an integer."));
    };
    let maximum = max_validity(&kind);
    if value < 1 || value > maximum {
        return Err(validation(format!(
            "signatureValidityPeriod.value must be between 1 and {maximum} for {kind}, got {value}."
        )));
    }
    Ok(Some((kind, value)))
}

fn optional_overrides(request: &Value, platform: &Platform) -> Result<Option<Value>, LawsError> {
    let Some(overrides) = request.get("overrides").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    require_object(overrides, "overrides")?;
    if let Some(configuration) = overrides
        .get("signingConfiguration")
        .filter(|v| !v.is_null())
    {
        require_object(configuration, "overrides.signingConfiguration")?;
        if let Some(hash) = optional_text(configuration, "hashAlgorithm")? {
            if !platform.hash_algorithms.contains(&hash.as_str()) {
                return Err(validation(format!(
                    "hashAlgorithm {hash} is not accepted by platform {}, which allows {:?}.",
                    platform.platform_id, platform.hash_algorithms
                )));
            }
        }
        if let Some(encryption) = optional_text(configuration, "encryptionAlgorithm")? {
            if !platform.encryption_algorithms.contains(&encryption.as_str()) {
                return Err(validation(format!(
                    "encryptionAlgorithm {encryption} is not accepted by platform {}, which allows {:?}.",
                    platform.platform_id, platform.encryption_algorithms
                )));
            }
        }
    }
    if let Some(image_format) = optional_text(overrides, "signingImageFormat")? {
        if !platform.image_formats.contains(&image_format.as_str()) {
            return Err(validation(format!(
                "signingImageFormat {image_format} is not accepted by platform {}, which allows {:?}.",
                platform.platform_id, platform.image_formats
            )));
        }
    }
    Ok(Some(overrides.clone()))
}

fn put_signing_profile(
    state: &SignerState,
    region: &str,
    profile_name: &str,
    request: &Value,
) -> Result<SigningProfile, LawsError> {
    validate_profile_name(profile_name)?;
    require_object(request, "Request payload")?;
    let platform = require_platform(&required_text(request, "platformId")?)?;
    let certificate_arn = optional_certificate_arn(request)?;
    let validity = optional_validity_period(request)?;
    let overrides = optional_overrides(request, platform)?;
    let signing_parameters = optional_string_map(request, "signingParameters")?;
    let requested_tags = optional_tags(request)?;

    let key = scoped_key(region, profile_name);
    let existing = state.profiles.get(&key).map(|entry| entry.value().clone());
    let mut profile = match existing {
        Some(mut profile) => {
            if !requested_tags.is_empty() {
                profile.tags = requested_tags;
            }
            profile
        }
        None => SigningProfile {
            profile_name: profile_name.to_string(),
            arn: String::new(),
            platform_id: String::new(),
            platform_display_name: String::new(),
            profile_version: String::new(),
            profile_version_arn: String::new(),
            status: "Active".to_string(),
            revision_id: new_revision_id(),
            signing_material_certificate_arn: None,
            signature_validity_period_type: None,
            signature_validity_period_value: None,
            overrides: None,
            signing_parameters: Map::new(),
            tags: requested_tags,
            status_reason: None,
            revocation_effective_from: None,
            revoked_at: None,
            revoked_by: None,
        },
    };

    let arn = profile_arn(region, profile_name);
    let version = new_profile_version();
    profile.arn = arn.clone();
    profile.platform_id = platform.platform_id.to_string();
    profile.platform_display_name = platform.display_name.to_string();
    profile.profile_version_arn = format!("{arn}/{version}");
    profile.profile_version = version;
    if let Some(certificate) = certificate_arn {
        profile.signing_material_certificate_arn = Some(certificate);
    }
    if let Some((kind, value)) = validity {
        profile.signature_validity_period_type = Some(kind);
        profile.signature_validity_period_value = Some(value);
    }
    if let Some(overrides) = overrides {
        profile.overrides = Some(overrides);
    }
    if !signing_parameters.is_empty() {
        profile.signing_parameters = signing_parameters;
    }
    profile.status = "Active".to_string();
    profile.status_reason = None;
    profile.revocation_effective_from = None;
    profile.revoked_at = None;
    profile.revoked_by = None;
    state.profiles.insert(key, profile.clone());
    Ok(profile)
}

fn get_signing_profile(
    state: &SignerState,
    region: &str,
    profile_name: &str,
    profile_owner: Option<&str>,
) -> Result<SigningProfile, LawsError> {
    validate_profile_name(profile_name)?;
    load_profile_for_owner(state, region, profile_name, profile_owner)
}

fn sorted_profiles(state: &SignerState, region: &str) -> Vec<SigningProfile> {
    let prefix = format!("{region}::");
    let mut profiles: Vec<SigningProfile> = state
        .profiles
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect();
    profiles.sort_by(|left, right| left.profile_name.cmp(&right.profile_name));
    profiles
}

fn list_signing_profiles(
    state: &SignerState,
    region: &str,
    query: &[(String, String)],
) -> Result<Value, LawsError> {
    let platform_filter = param(query, "platformId");
    let statuses = params(query, "statuses");
    for status in &statuses {
        if !PROFILE_STATUSES.contains(&status.as_str()) {
            return Err(validation(format!(
                "status {status} is not one of {PROFILE_STATUSES:?}."
            )));
        }
    }
    let include_canceled = match param(query, "includeCanceled") {
        Some(value) => parse_bool("includeCanceled", value)?,
        None => false,
    };
    let max_results = match param(query, "maxResults") {
        Some(value) => Some(
            value
                .parse::<usize>()
                .map_err(|_| validation("maxResults must be an integer."))?,
        ),
        None => None,
    };
    let next_token = param(query, "nextToken");

    let matching: Vec<SigningProfile> = sorted_profiles(state, region)
        .into_iter()
        .filter(|profile| {
            if let Some(platform) = platform_filter {
                if profile.platform_id != platform {
                    return false;
                }
            }
            if !statuses.is_empty() && !statuses.contains(&profile.status) {
                return false;
            }
            if profile.status == "Canceled"
                && !include_canceled
                && !statuses.iter().any(|status| status == "Canceled")
            {
                return false;
            }
            true
        })
        .collect();
    let (page, token) = paginate(&matching, max_results, next_token)?;
    let mut response = json!({
        "profiles": page.iter().map(|profile| profile_node(profile, false)).collect::<Vec<_>>(),
    });
    if let Some(token) = token {
        response["nextToken"] = json!(token);
    }
    Ok(response)
}

fn cancel_signing_profile(state: &SignerState, region: &str, name: &str) -> Result<(), LawsError> {
    validate_profile_name(name)?;
    let key = scoped_key(region, name);
    let mut profile = load_profile(state, region, name)?;
    if profile.status == "Revoked" {
        return Err(conflict(format!(
            "Signing profile {name} is revoked and cannot be canceled."
        )));
    }
    if profile.status == "Canceled" {
        return Ok(());
    }
    profile.status = "Canceled".to_string();
    state.profiles.insert(key, profile);
    Ok(())
}

fn revoke_signing_profile(
    state: &SignerState,
    region: &str,
    name: &str,
    request: &Value,
) -> Result<(), LawsError> {
    validate_profile_name(name)?;
    require_object(request, "Request payload")?;
    let mut profile = load_profile(state, region, name)?;
    let profile_version = required_text(request, "profileVersion")?;
    let reason = required_text(request, "reason")?;
    let effective_time = required_timestamp(request, "effectiveTime")?;
    let version_shape = profile_version.len() == 10
        && profile_version.chars().all(|c| c.is_ascii_alphanumeric());
    if !version_shape || profile_version != profile.profile_version {
        return Err(validation(format!(
            "profileVersion {profile_version} is not the profile's current version."
        )));
    }
    if profile.status == "Revoked" {
        return Err(conflict(format!(
            "Signing profile {name} is already revoked."
        )));
    }
    let now = now();
    profile.status = "Revoked".to_string();
    profile.status_reason = Some(reason);
    profile.revocation_effective_from = Some(effective_time);
    profile.revoked_at = Some(now);
    profile.revoked_by = Some(account_id().to_string());
    state.profiles.insert(scoped_key(region, name), profile.clone());
    state.revocations.insert(
        scoped_key(region, &profile.arn),
        RevocationEntry {
            entity: profile.arn,
            revoked_at: now,
        },
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Profile permissions
// ---------------------------------------------------------------------------

fn permissions_of(state: &SignerState, region: &str, name: &str) -> Vec<ProfilePermission> {
    state
        .permissions
        .get(&scoped_key(region, name))
        .map(|entry| entry.value().clone())
        .unwrap_or_default()
}

fn add_profile_permission(
    state: &SignerState,
    region: &str,
    name: &str,
    request: &Value,
) -> Result<String, LawsError> {
    validate_profile_name(name)?;
    require_object(request, "Request payload")?;
    let key = scoped_key(region, name);
    let mut profile = load_profile(state, region, name)?;
    let action = required_text(request, "action")?;
    if !PROFILE_PERMISSION_ACTIONS.contains(&action.as_str()) {
        return Err(validation(format!(
            "action {action} is not one of {PROFILE_PERMISSION_ACTIONS:?}."
        )));
    }
    let principal = required_text(request, "principal")?;
    let statement_id = required_text(request, "statementId")?;
    validate_statement_id(&statement_id)?;
    if let Some(revision) = optional_text(request, "revisionId")? {
        if revision != profile.revision_id {
            return Err(conflict(format!(
                "revisionId {revision} is not the profile's current revision."
            )));
        }
    }
    if let Some(version) = optional_text(request, "profileVersion")? {
        if version != profile.profile_version {
            return Err(validation(format!(
                "profileVersion {version} is not the profile's current version."
            )));
        }
    }
    let mut permissions = permissions_of(state, region, name);
    if permissions
        .iter()
        .any(|permission| permission.statement_id == statement_id)
    {
        return Err(conflict(format!(
            "A permission with statementId {statement_id} already exists."
        )));
    }
    if permissions.len() >= MAX_PERMISSIONS {
        return Err(validation(format!(
            "A signing profile supports at most {MAX_PERMISSIONS} permissions."
        )));
    }
    permissions.push(ProfilePermission {
        action,
        principal,
        statement_id,
        profile_version: profile.profile_version.clone(),
    });
    profile.revision_id = new_revision_id();
    state.permissions.insert(key.clone(), permissions);
    state.profiles.insert(key, profile.clone());
    Ok(profile.revision_id)
}

fn list_profile_permissions(
    state: &SignerState,
    region: &str,
    name: &str,
) -> Result<Value, LawsError> {
    validate_profile_name(name)?;
    let profile = load_profile(state, region, name)?;
    let permissions = permissions_of(state, region, name);
    Ok(json!({
        "revisionId": profile.revision_id,
        "policySizeBytes": permissions.len() * 128,
        "permissions": permissions.iter().map(|permission| json!({
            "action": permission.action,
            "principal": permission.principal,
            "statementId": permission.statement_id,
            "profileVersion": permission.profile_version,
        })).collect::<Vec<_>>(),
    }))
}

fn remove_profile_permission(
    state: &SignerState,
    region: &str,
    name: &str,
    statement_id: &str,
    revision_id: Option<&str>,
) -> Result<String, LawsError> {
    validate_profile_name(name)?;
    let key = scoped_key(region, name);
    let mut profile = load_profile(state, region, name)?;
    let Some(revision_id) = revision_id.filter(|value| !value.trim().is_empty()) else {
        return Err(validation("revisionId is required."));
    };
    if revision_id != profile.revision_id {
        return Err(conflict(format!(
            "revisionId {revision_id} is not the profile's current revision."
        )));
    }
    let mut permissions = permissions_of(state, region, name);
    let before = permissions.len();
    permissions.retain(|permission| permission.statement_id != statement_id);
    if permissions.len() == before {
        return Err(not_found(format!(
            "Permission {statement_id} does not exist on profile {name}."
        )));
    }
    profile.revision_id = new_revision_id();
    state.permissions.insert(key.clone(), permissions);
    state.profiles.insert(key, profile.clone());
    Ok(profile.revision_id)
}

// ---------------------------------------------------------------------------
// Signing jobs
// ---------------------------------------------------------------------------

fn job_node(job: &SigningJob, detail: bool) -> Value {
    let mut node = json!({
        "jobId": job.job_id,
        "jobArn": job.job_arn,
        "source": {
            "s3": {
                "bucketName": job.source_bucket,
                "key": job.source_key,
                "version": job.source_version,
            }
        },
        "profileName": job.profile_name,
        "profileVersion": job.profile_version,
        "platformId": job.platform_id,
        "platformDisplayName": job.platform_display_name,
        "status": job.status,
        "isRevoked": job.is_revoked,
        "createdAt": job.created_at,
        "jobOwner": job.job_owner,
        "jobInvoker": job.job_invoker,
    });
    if let (Some(bucket), Some(key)) = (&job.signed_object_bucket, &job.signed_object_key) {
        node["signedObject"] = json!({ "s3": { "bucketName": bucket, "key": key } });
    }
    if let Some(expires) = job.signature_expires_at {
        node["signatureExpiresAt"] = json!(expires);
    }
    if detail {
        node["completedAt"] = json!(job.completed_at);
        if let Some(reason) = &job.status_reason {
            node["statusReason"] = json!(reason);
        }
        node["requestedBy"] = json!(job.requested_by);
        if job.is_revoked {
            node["revocationRecord"] = json!({
                "reason": job.revocation_reason,
                "revokedAt": job.revoked_at,
                "revokedBy": job.revoked_by,
            });
        }
    }
    node
}

fn load_job(state: &SignerState, region: &str, job_id: &str) -> Result<SigningJob, LawsError> {
    state
        .jobs
        .get(&scoped_key(region, job_id))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("Signing job {job_id} does not exist.")))
}

fn sorted_jobs(state: &SignerState, region: &str) -> Vec<SigningJob> {
    let prefix = format!("{region}::");
    let mut jobs: Vec<SigningJob> = state
        .jobs
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect();
    jobs.sort_by(|left, right| {
        left.created_at
            .cmp(&right.created_at)
            .then_with(|| left.job_id.cmp(&right.job_id))
    });
    jobs
}

fn signed_object_key(prefix: Option<&str>, source_key: &str) -> String {
    match prefix {
        Some(prefix) if !prefix.is_empty() => format!("{prefix}{source_key}"),
        _ => source_key.to_string(),
    }
}

fn start_signing_job(
    state: &SignerState,
    region: &str,
    request: &Value,
) -> Result<SigningJob, LawsError> {
    require_object(request, "Request payload")?;
    let profile_name = required_text(request, "profileName")?;
    validate_profile_name(&profile_name)?;
    let client_request_token = required_text(request, "clientRequestToken")?;
    let owner = owner_account("profileOwner", optional_text(request, "profileOwner")?.as_deref())?;

    for job in sorted_jobs(state, region) {
        if job.client_request_token == client_request_token {
            return Ok(job);
        }
    }
    if owner != account_id() {
        return Err(not_found(format!(
            "Signing profile {profile_name} does not exist in account {owner}."
        )));
    }
    let profile = load_profile(state, region, &profile_name)?;
    if profile.status != "Active" {
        return Err(validation(format!(
            "Signing profile {profile_name} is {} and cannot start a signing job.",
            profile.status
        )));
    }
    let source = require_object(
        request.get("source").unwrap_or(&Value::Null),
        "source",
    )?;
    let source_s3 = require_object(source.get("s3").unwrap_or(&Value::Null), "source.s3")?;
    let source_bucket = required_text(&Value::Object(source_s3.clone()), "bucketName")?;
    let source_key = required_text(&Value::Object(source_s3.clone()), "key")?;
    let source_version = required_text(&Value::Object(source_s3.clone()), "version")?;
    let destination = require_object(
        request.get("destination").unwrap_or(&Value::Null),
        "destination",
    )?;
    let destination_s3 = require_object(
        destination.get("s3").unwrap_or(&Value::Null),
        "destination.s3",
    )?;
    let destination_value = Value::Object(destination_s3.clone());
    let destination_bucket = required_text(&destination_value, "bucketName")?;
    let destination_prefix = optional_text(&destination_value, "prefix")?;

    let job_id = uuid::Uuid::new_v4().to_string();
    let created = now();
    let status_reason = format!(
        "Floci does not sign artifacts: no signed object was written to s3://{destination_bucket}/{}.",
        signed_object_key(destination_prefix.as_deref(), &source_key)
    );
    let job = SigningJob {
        job_id: job_id.clone(),
        job_arn: job_arn(region, &job_id),
        client_request_token,
        profile_name: profile.profile_name.clone(),
        profile_version: profile.profile_version.clone(),
        platform_id: profile.platform_id.clone(),
        platform_display_name: profile.platform_display_name.clone(),
        created_at: created,
        completed_at: created,
        requested_by: account_id().to_string(),
        job_owner: account_id().to_string(),
        job_invoker: account_id().to_string(),
        source_bucket,
        source_key,
        source_version,
        destination_bucket,
        destination_prefix,
        signed_object_bucket: None,
        signed_object_key: None,
        signature_expires_at: None,
        status: "Failed".to_string(),
        status_reason: Some(status_reason),
        is_revoked: false,
        revocation_reason: None,
        revoked_at: None,
        revoked_by: None,
    };
    state.jobs.insert(scoped_key(region, &job_id), job.clone());
    Ok(job)
}

fn list_signing_jobs(
    state: &SignerState,
    region: &str,
    query: &[(String, String)],
) -> Result<Value, LawsError> {
    let status_filter = param(query, "status");
    if let Some(status) = status_filter {
        if !JOB_STATUSES.contains(&status) {
            return Err(validation(format!(
                "status {status} is not one of {JOB_STATUSES:?}."
            )));
        }
    }
    let platform_filter = param(query, "platformId");
    let revoked_filter = match param(query, "isRevoked") {
        Some(value) => Some(parse_bool("isRevoked", value)?),
        None => None,
    };
    let max_results = match param(query, "maxResults") {
        Some(value) => Some(
            value
                .parse::<usize>()
                .map_err(|_| validation("maxResults must be an integer."))?,
        ),
        None => None,
    };
    let next_token = param(query, "nextToken");
    let matching: Vec<SigningJob> = sorted_jobs(state, region)
        .into_iter()
        .filter(|job| {
            if let Some(status) = status_filter {
                if job.status != status {
                    return false;
                }
            }
            if let Some(platform) = platform_filter {
                if job.platform_id != platform {
                    return false;
                }
            }
            if let Some(revoked) = revoked_filter {
                if job.is_revoked != revoked {
                    return false;
                }
            }
            true
        })
        .collect();
    let (page, token) = paginate(&matching, max_results, next_token)?;
    let mut response = json!({
        "jobs": page.iter().map(|job| job_node(job, false)).collect::<Vec<_>>(),
    });
    if let Some(token) = token {
        response["nextToken"] = json!(token);
    }
    Ok(response)
}

fn revoke_signature(
    state: &SignerState,
    region: &str,
    job_id: &str,
    request: &Value,
) -> Result<(), LawsError> {
    require_object(request, "Request payload")?;
    let owner = owner_account("jobOwner", optional_text(request, "jobOwner")?.as_deref())?;
    if owner != account_id() {
        return Err(not_found(format!(
            "Signing job {job_id} does not exist in account {owner}."
        )));
    }
    let key = scoped_key(region, job_id);
    let mut job = load_job(state, region, job_id)?;
    let reason = required_text(request, "reason")?;
    let platform = find_platform(&job.platform_id).ok_or_else(|| {
        validation(format!(
            "Signing platform {} is not a platform Floci serves.",
            job.platform_id
        ))
    })?;
    if !platform.revocation_supported {
        return Err(validation(format!(
            "Signing platform {} does not support revocation.",
            platform.platform_id
        )));
    }
    if job.is_revoked {
        return Err(conflict(format!(
            "Signing job {job_id} is already revoked."
        )));
    }
    let now = now();
    job.is_revoked = true;
    job.revocation_reason = Some(reason);
    job.revoked_at = Some(now);
    job.revoked_by = Some(account_id().to_string());
    state.jobs.insert(key, job.clone());
    state.revocations.insert(
        scoped_key(region, &job.job_arn),
        RevocationEntry {
            entity: job.job_arn,
            revoked_at: now,
        },
    );
    Ok(())
}

fn revocation_status(state: &SignerState, region: &str) -> Value {
    let prefix = format!("{region}::");
    let mut entities: Vec<RevocationEntry> = state
        .revocations
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect();
    entities.sort_by(|left, right| {
        left.revoked_at
            .cmp(&right.revoked_at)
            .then_with(|| left.entity.cmp(&right.entity))
    });
    json!({
        "revokedEntities": entities.into_iter().map(|entry| entry.entity).collect::<Vec<_>>(),
    })
}

// ---------------------------------------------------------------------------
// Platforms
// ---------------------------------------------------------------------------

fn list_platforms(query: &[(String, String)]) -> Result<Value, LawsError> {
    let category = param(query, "category");
    if let Some(category) = category {
        if !CATEGORIES.contains(&category) {
            return Err(validation(format!(
                "category {category} is not one of {CATEGORIES:?}."
            )));
        }
    }
    let partner = param(query, "partner");
    let target = param(query, "target");
    let entries: Vec<Value> = PLATFORMS
        .iter()
        .filter(|platform| category.is_none_or(|category| platform.category == category))
        .filter(|platform| partner.is_none_or(|partner| platform.partner == partner))
        .filter(|platform| target.is_none_or(|target| platform.target == target))
        .map(platform_node)
        .collect();
    Ok(json!({ "platforms": entries }))
}

fn get_platform(platform_id: &str) -> Result<Value, LawsError> {
    find_platform(platform_id)
        .map(platform_node)
        .ok_or_else(|| not_found(format!("Signing platform {platform_id} does not exist.")))
}

// ---------------------------------------------------------------------------
// Tags. The shared root `/tags/{arn}` handlers delegate `:signer:` ARNs here.
// ---------------------------------------------------------------------------

fn signer_arn(arn: &str) -> bool {
    let mut parts = arn.splitn(4, ':');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some("arn"), Some(_), Some("signer"))
    )
}

fn load_profile_from_arn(
    state: &SignerState,
    region: &str,
    arn: &str,
) -> Result<SigningProfile, LawsError> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    if parts.len() != 6 || parts[0] != "arn" || parts[2] != "signer" || parts[1].is_empty() {
        return Err(validation(format!(
            "The ARN {arn} is not a signing profile ARN."
        )));
    }
    if parts[3] != region || parts[4] != account_id() {
        return Err(not_found(format!(
            "No signing profile matches the ARN {arn} in {region}."
        )));
    }
    let resource = parts[5].trim_start_matches('/');
    let Some(name) = resource.strip_prefix("signing-profiles/") else {
        return Err(validation(format!(
            "The ARN {arn} does not identify a signing profile."
        )));
    };
    load_profile(state, region, name)
}

fn list_tags_at(state: &SignerState, region: &str, arn: &str) -> Result<Tags, LawsError> {
    Ok(load_profile_from_arn(state, region, arn)?.tags)
}

fn tag_resource_at(
    state: &SignerState,
    region: &str,
    arn: &str,
    incoming: Tags,
) -> Result<Value, LawsError> {
    validate_tags(&incoming)?;
    let mut profile = load_profile_from_arn(state, region, arn)?;
    let mut merged = profile.tags.clone();
    merged.extend(incoming);
    if merged.len() > MAX_TAGS {
        return Err(validation(format!(
            "A signing profile supports at most {MAX_TAGS} tags."
        )));
    }
    profile.tags = merged;
    state
        .profiles
        .insert(scoped_key(region, &profile.profile_name), profile);
    Ok(json!({}))
}

fn untag_resource_at(
    state: &SignerState,
    region: &str,
    arn: &str,
    keys: &[String],
) -> Result<Value, LawsError> {
    let mut profile = load_profile_from_arn(state, region, arn)?;
    profile.tags.retain(|key, _| !keys.contains(key));
    state
        .profiles
        .insert(scoped_key(region, &profile.profile_name), profile);
    Ok(json!({}))
}

/// Entry point for the root `GET /tags/{arn}` handler in `backup`.
pub fn list_tags_for(arn: &str) -> Option<Reply> {
    if !signer_arn(arn) {
        return None;
    }
    let state = SHARED.get()?;
    Some(list_tags_at(state, region(), arn).map(|tags| json!({ "tags": tags })))
}

/// Entry point for the root `POST /tags/{arn}` handler in `backup`.
pub fn tag_for_arn(arn: &str, body: &Value) -> Option<Reply> {
    if !signer_arn(arn) {
        return None;
    }
    let state = SHARED.get()?;
    let incoming = body
        .get("tags")
        .filter(|value| !value.is_null())
        .map(|value| tags::from_map(value))
        .unwrap_or_default();
    Some(tag_resource_at(state, region(), arn, incoming))
}

/// Entry point for the root `DELETE /tags/{arn}` handler in `oam`.
pub fn untag_for_arn(arn: &str, keys: &[String]) -> Option<Reply> {
    if !signer_arn(arn) {
        return None;
    }
    let state = SHARED.get()?;
    Some(untag_resource_at(state, region(), arn, keys))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn put_profile_h(State(state): App, Path(profile_name): Path<String>, body: Bytes) -> Response {
    match parse(&body).and_then(|body| put_signing_profile(&state, region(), &profile_name, &body))
    {
        Ok(profile) => ordered_json(put_profile_response(&profile)),
        Err(err) => rest_json::error_response(&err),
    }
}

async fn get_profile_h(
    State(state): App,
    Path(profile_name): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    reply(
        get_signing_profile(
            &state,
            region(),
            &profile_name,
            param(&query, "profileOwner"),
        )
        .map(|profile| profile_node(&profile, true)),
    )
}

async fn list_profiles_h(
    State(state): App,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    reply(list_signing_profiles(&state, region(), &query))
}

async fn cancel_profile_h(State(state): App, Path(profile_name): Path<String>) -> Response {
    match cancel_signing_profile(&state, region(), &profile_name) {
        Ok(()) => empty_ok(),
        Err(err) => rest_json::error_response(&err),
    }
}

async fn revoke_profile_h(
    State(state): App,
    Path(profile_name): Path<String>,
    body: Bytes,
) -> Response {
    match parse(&body).and_then(|body| revoke_signing_profile(&state, region(), &profile_name, &body))
    {
        Ok(()) => empty_ok(),
        Err(err) => rest_json::error_response(&err),
    }
}

async fn add_permission_h(
    State(state): App,
    Path(profile_name): Path<String>,
    body: Bytes,
) -> Response {
    reply(
        parse(&body)
            .and_then(|body| add_profile_permission(&state, region(), &profile_name, &body))
            .map(|revision_id| json!({ "revisionId": revision_id })),
    )
}

async fn list_permissions_h(State(state): App, Path(profile_name): Path<String>) -> Response {
    reply(list_profile_permissions(&state, region(), &profile_name))
}

async fn remove_permission_h(
    State(state): App,
    Path((profile_name, statement_id)): Path<(String, String)>,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    reply(
        remove_profile_permission(
            &state,
            region(),
            &profile_name,
            &statement_id,
            param(&query, "revisionId"),
        )
        .map(|revision_id| json!({ "revisionId": revision_id })),
    )
}

async fn start_job_h(State(state): App, body: Bytes) -> Response {
    reply(parse(&body).and_then(|body| {
        start_signing_job(&state, region(), &body)
            .map(|job| json!({ "jobId": job.job_id, "jobOwner": job.job_owner }))
    }))
}

async fn list_jobs_h(
    State(state): App,
    Query(query): Query<Vec<(String, String)>>,
) -> Response {
    reply(list_signing_jobs(&state, region(), &query))
}

async fn describe_job_h(State(state): App, Path(job_id): Path<String>) -> Response {
    reply(load_job(&state, region(), &job_id).map(|job| job_node(&job, true)))
}

async fn revoke_signature_h(
    State(state): App,
    Path(job_id): Path<String>,
    body: Bytes,
) -> Response {
    match parse(&body).and_then(|body| revoke_signature(&state, region(), &job_id, &body)) {
        Ok(()) => empty_ok(),
        Err(err) => rest_json::error_response(&err),
    }
}

async fn revocations_h(State(state): App) -> Response {
    reply(Ok(revocation_status(&state, region())))
}

async fn list_platforms_h(Query(query): Query<Vec<(String, String)>>) -> Response {
    reply(list_platforms(&query))
}

async fn get_platform_h(Path(platform_id): Path<String>) -> Response {
    reply(get_platform(&platform_id))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Arc<SignerState> {
        Arc::new(SignerState::new(&None))
    }

    fn profile_body() -> Value {
        json!({ "platformId": "AWSLambda-SHA384-ECDSA" })
    }

    fn put(state: &SignerState, name: &str) -> SigningProfile {
        put_signing_profile(state, region(), name, &profile_body()).unwrap()
    }

    fn job_request(profile: &str, token: &str) -> Value {
        json!({
            "profileName": profile,
            "clientRequestToken": token,
            "source": { "s3": { "bucketName": "src", "key": "a.zip", "version": "1" } },
            "destination": { "s3": { "bucketName": "dst", "prefix": "signed/" } },
        })
    }

    fn err_code(err: LawsError) -> String {
        err.error_code().to_string()
    }

    #[test]
    fn put_profile_returns_arn_version_and_version_arn_in_order() {
        let state = state();
        let profile = put(&state, "demo");
        let text = put_profile_response(&profile);
        let arn_at = text.find("\"arn\"").unwrap();
        let version_at = text.find("\"profileVersion\"").unwrap();
        let version_arn_at = text.find("\"profileVersionArn\"").unwrap();
        assert!(arn_at < version_at);
        assert!(version_at < version_arn_at);
        assert!(profile.arn.starts_with("arn:aws:signer:"));
        assert!(profile.arn.ends_with(":signing-profiles/demo"));
        assert_eq!(profile.profile_version.len(), 10);
        assert_eq!(
            profile.profile_version_arn,
            format!("{}/{}", profile.arn, profile.profile_version)
        );
    }

    #[test]
    fn get_profile_returns_profile_and_tags_and_rejects_unknown_name() {
        let state = state();
        put_signing_profile(
            &state,
            region(),
            "demo",
            &json!({ "platformId": "AWSLambda-SHA384-ECDSA", "tags": { "env": "dev" } }),
        )
        .unwrap();
        let profile = get_signing_profile(&state, region(), "demo", None).unwrap();
        let node = profile_node(&profile, true);
        assert_eq!(node["tags"]["env"], "dev");
        assert!(node.get("statusReason").is_none());
        let err = get_signing_profile(&state, region(), "missing", None).unwrap_err();
        assert_eq!(err_code(err), "ResourceNotFoundException");
    }

    #[test]
    fn list_profiles_paginates_at_25_and_rejects_oversized_max_results() {
        let state = state();
        for n in 0..27 {
            put(&state, &format!("profile_{n:02}"));
        }
        let first = list_signing_profiles(
            &state,
            region(),
            &[("maxResults".into(), "25".into())],
        )
        .unwrap();
        assert_eq!(first["profiles"].as_array().unwrap().len(), 25);
        let token = first["nextToken"].as_str().unwrap().to_string();
        let second = list_signing_profiles(
            &state,
            region(),
            &[("nextToken".into(), token)],
        )
        .unwrap();
        assert_eq!(second["profiles"].as_array().unwrap().len(), 2);
        assert!(second.get("nextToken").is_none());
        let err = list_signing_profiles(
            &state,
            region(),
            &[("maxResults".into(), "26".into())],
        )
        .unwrap_err();
        assert_eq!(err_code(err), "ValidationException");
    }

    #[test]
    fn profile_name_validation() {
        let state = state();
        for name in ["a", "has space"] {
            let err = put_signing_profile(&state, region(), name, &profile_body()).unwrap_err();
            assert_eq!(err_code(err), "ValidationException");
        }
        assert!(put_signing_profile(&state, region(), "valid_profile", &profile_body()).is_ok());
    }

    #[test]
    fn cancel_sets_canceled_and_list_hides_it_unless_requested() {
        let state = state();
        put(&state, "demo");
        cancel_signing_profile(&state, region(), "demo").unwrap();
        let profile = get_signing_profile(&state, region(), "demo", None).unwrap();
        assert_eq!(profile.status, "Canceled");
        let listed = list_signing_profiles(&state, region(), &[]).unwrap();
        assert_eq!(listed["profiles"].as_array().unwrap().len(), 0);
        let listed = list_signing_profiles(
            &state,
            region(),
            &[("includeCanceled".into(), "true".into())],
        )
        .unwrap();
        assert_eq!(listed["profiles"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn revoke_profile_marks_revoked_and_records_revocation_entry() {
        let state = state();
        let profile = put(&state, "demo");
        revoke_signing_profile(
            &state,
            region(),
            "demo",
            &json!({
                "profileVersion": profile.profile_version,
                "reason": "key compromise",
                "effectiveTime": 1_700_000_000,
            }),
        )
        .unwrap();
        let profile = get_signing_profile(&state, region(), "demo", None).unwrap();
        assert_eq!(profile.status, "Revoked");
        assert_eq!(profile.status_reason.as_deref(), Some("key compromise"));
        let status = revocation_status(&state, region());
        let entities = status["revokedEntities"].as_array().unwrap();
        assert_eq!(entities.len(), 1);
        assert_eq!(entities[0].as_str().unwrap(), profile.arn);
    }

    #[test]
    fn permissions_add_list_remove_and_reject_unknown_action() {
        let state = state();
        put(&state, "demo");
        let revision = add_profile_permission(
            &state,
            region(),
            "demo",
            &json!({
                "action": "signer:GetSigningProfile",
                "principal": "123456789012",
                "statementId": "allow-read",
            }),
        )
        .unwrap();
        let listed = list_profile_permissions(&state, region(), "demo").unwrap();
        assert_eq!(listed["revisionId"], json!(revision));
        assert_eq!(listed["policySizeBytes"], json!(128));
        assert_eq!(listed["permissions"][0]["statementId"], "allow-read");

        let err = add_profile_permission(
            &state,
            region(),
            "demo",
            &json!({
                "action": "signer:NotAnAction",
                "principal": "123456789012",
                "statementId": "bad",
            }),
        )
        .unwrap_err();
        assert_eq!(err_code(err), "ValidationException");

        let new_revision =
            remove_profile_permission(&state, region(), "demo", "allow-read", Some(&revision))
                .unwrap();
        assert_ne!(new_revision, revision);
        let listed = list_profile_permissions(&state, region(), "demo").unwrap();
        assert_eq!(listed["permissions"].as_array().unwrap().len(), 0);
        assert_eq!(listed["policySizeBytes"], json!(0));
    }

    #[test]
    fn start_job_returns_ids_and_describe_reports_failed() {
        let state = state();
        put(&state, "demo");
        let job = start_signing_job(&state, region(), &job_request("demo", "token-1")).unwrap();
        assert_eq!(job.job_owner, account_id());
        let described = load_job(&state, region(), &job.job_id).unwrap();
        assert_eq!(described.status, "Failed");
        assert!(described.status_reason.as_deref().unwrap().contains("s3://dst/signed/a.zip"));
        // Same client token returns the same job.
        let again = start_signing_job(&state, region(), &job_request("demo", "token-1")).unwrap();
        assert_eq!(again.job_id, job.job_id);
    }

    #[test]
    fn list_jobs_filters_and_paginates() {
        let state = state();
        put(&state, "demo");
        put_signing_profile(
            &state,
            region(),
            "iot",
            &json!({ "platformId": "AWSIoTDeviceManagement-SHA256-ECDSA" }),
        )
        .unwrap();
        for n in 0..27 {
            let profile = if n == 0 { "iot" } else { "demo" };
            start_signing_job(
                &state,
                region(),
                &job_request(profile, &format!("token-{n}")),
            )
            .unwrap();
        }
        let all = list_signing_jobs(&state, region(), &[("maxResults".into(), "25".into())])
            .unwrap();
        assert_eq!(all["jobs"].as_array().unwrap().len(), 25);
        assert!(all.get("nextToken").is_some());
        let by_status = list_signing_jobs(
            &state,
            region(),
            &[("status".into(), "Succeeded".into())],
        )
        .unwrap();
        assert_eq!(by_status["jobs"].as_array().unwrap().len(), 0);
        let by_platform = list_signing_jobs(
            &state,
            region(),
            &[("platformId".into(), "AWSIoTDeviceManagement-SHA256-ECDSA".into())],
        )
        .unwrap();
        assert_eq!(by_platform["jobs"].as_array().unwrap().len(), 1);
        let by_revoked = list_signing_jobs(
            &state,
            region(),
            &[("isRevoked".into(), "true".into())],
        )
        .unwrap();
        assert_eq!(by_revoked["jobs"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn revoke_signature_rejects_unknown_and_marks_known_job_revoked() {
        let state = state();
        put(&state, "demo");
        let err = revoke_signature(
            &state,
            region(),
            "missing-job",
            &json!({ "reason": "compromised" }),
        )
        .unwrap_err();
        assert_eq!(err_code(err), "ResourceNotFoundException");

        let job = start_signing_job(&state, region(), &job_request("demo", "token-1")).unwrap();
        revoke_signature(
            &state,
            region(),
            &job.job_id,
            &json!({ "reason": "compromised" }),
        )
        .unwrap();
        let described = load_job(&state, region(), &job.job_id).unwrap();
        assert!(described.is_revoked);
        assert_eq!(described.revocation_reason.as_deref(), Some("compromised"));
    }

    #[test]
    fn platforms_list_filters_and_rejects_unknown_category() {
        let all = list_platforms(&[]).unwrap();
        assert_eq!(all["platforms"].as_array().unwrap().len(), 3);
        let err = list_platforms(&[("category".into(), "Bogus".into())]).unwrap_err();
        assert_eq!(err_code(err), "ValidationException");
        let lambda =
            list_platforms(&[("category".into(), "AWSLambda".into())]).unwrap();
        assert_eq!(lambda["platforms"].as_array().unwrap().len(), 1);
        let partner = list_platforms(&[("partner".into(), "NotAWS".into())]).unwrap();
        assert_eq!(partner["platforms"].as_array().unwrap().len(), 0);
        let target = list_platforms(&[("target".into(), "OCI".into())]).unwrap();
        assert_eq!(target["platforms"].as_array().unwrap().len(), 1);
        assert_eq!(
            target["platforms"][0]["platformId"],
            "Notation-OCI-SHA384-ECDSA"
        );
        assert!(get_platform("missing").is_err());
        assert!(get_platform("AWSLambda-SHA384-ECDSA").is_ok());
    }

    #[test]
    fn timestamps_are_integer_epoch_seconds() {
        let state = state();
        let profile = put(&state, "demo");
        let job = start_signing_job(&state, region(), &job_request("demo", "token-1")).unwrap();
        revoke_signing_profile(
            &state,
            region(),
            "demo",
            &json!({
                "profileVersion": profile.profile_version,
                "reason": "lost key",
                "effectiveTime": 1_700_000_000,
            }),
        )
        .unwrap();
        let profile = get_signing_profile(&state, region(), "demo", None).unwrap();
        assert!(profile.revoked_at.unwrap() > 0);
        assert!(profile.revocation_effective_from.unwrap() == 1_700_000_000);
        let node = job_node(&job, true);
        assert!(node["createdAt"].is_i64());
        assert!(node["completedAt"].is_i64());
        let text = serde_json::to_string(&node).unwrap();
        assert!(!text.contains("T00:"));
        assert!(node["createdAt"].as_i64().is_some());
        assert!(node["completedAt"].as_i64().is_some());
    }

    #[test]
    fn tags_through_shared_route_validate_and_roundtrip() {
        // The hooks keep the first published state, so share the router tests' one.
        std::sync::LazyLock::force(&crate::router_tests::SHARED);
        let state = SHARED.get().unwrap().clone();
        let profile = put(&state, "tagged_by_hook");
        let arn = profile.arn.clone();

        let tagged = tag_for_arn(&arn, &json!({ "tags": { "team": "platform" } }))
            .unwrap()
            .unwrap();
        assert_eq!(tagged, json!({}));
        let listed = list_tags_for(&arn).unwrap().unwrap();
        assert_eq!(listed["tags"]["team"], "platform");

        let err = tag_for_arn(&arn, &json!({ "tags": { "aws:reserved": "1" } }))
            .unwrap()
            .unwrap_err();
        assert_eq!(err_code(err), "ValidationException");

        let many: Map<String, Value> = (0..51)
            .map(|n| (format!("k{n}"), json!("v")))
            .collect();
        let err = tag_for_arn(&arn, &json!({ "tags": many })).unwrap().unwrap_err();
        assert_eq!(err_code(err), "ValidationException");

        untag_for_arn(&arn, &["team".to_string()]).unwrap().unwrap();
        let listed = list_tags_for(&arn).unwrap().unwrap();
        assert_eq!(listed["tags"].as_object().unwrap().len(), 0);
        assert!(list_tags_for("arn:aws:lambda:us-east-1:000000000000:function:f").is_none());
    }

    #[test]
    fn same_profile_name_in_two_regions_is_two_records() {
        let state = state();
        put_signing_profile(&state, "us-east-1", "shared_name", &profile_body()).unwrap();
        put_signing_profile(&state, "eu-west-1", "shared_name", &profile_body()).unwrap();
        assert_eq!(state.profiles.len(), 2);
        let east = get_signing_profile(&state, "us-east-1", "shared_name", None).unwrap();
        let west = get_signing_profile(&state, "eu-west-1", "shared_name", None).unwrap();
        assert!(east.arn.contains("us-east-1"));
        assert!(west.arn.contains("eu-west-1"));
        assert_eq!(list_signing_profiles(&state, "us-east-1", &[]).unwrap()["profiles"]
            .as_array()
            .unwrap()
            .len(), 1);
    }
}
