//! AWS Signer: signing profiles, their cross-account permissions, and the
//! signing jobs started against them.
//!
//! Control plane only, like the emulator this repo is chasing: a job records
//! the source and destination it names and ends `Failed`, because nothing here
//! produces a cryptographic signature. Nothing that was not signed is reported
//! as signed.
//!
//! Signer's routes are literal (`/signing-profiles`, `/signing-jobs`,
//! `/signing-platforms`, `/revocations`) so they must be merged as explicit
//! routes; the S3 path-style bucket catch-all lives in the dispatch fallback and
//! therefore never shadows them.

use std::sync::Arc;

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

const PROFILE_RESOURCE: &str = "/signing-profiles/";
const JOB_RESOURCE: &str = "/signing-jobs/";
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
    pub profile_version: Option<String>,
    pub revision_id: String,
    /// When the grant was made, for `GetRevocationStatus` ordering only.
    pub added_at: i64,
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

/// A signature the service cannot match, which is every signature Signer here
/// reports. Kept as its own record so revocation answers stay inspectable.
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
        .route("/signing-profiles/{profile_name}/revoke", put(revoke_profile_h))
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
        "arn:aws:signer:{region}:{}:{PROFILE_RESOURCE}{name}",
        account_id()
    )
}

fn job_arn(region: &str, job_id: &str) -> String {
    format!(
        "arn:aws:signer:{region}:{}:{JOB_RESOURCE}{job_id}",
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

/// `{}` with the field order kept: `serde_json::Value` maps sort keys, and the
/// Signer model reads the members it names regardless.
fn ordered<T: serde::Serialize>(value: &T) -> Response {
    (
        http::StatusCode::OK,
        [("content-type", "application/json")],
        serde_json::to_string(value).unwrap_or_else(|_| "{}".into()),
    )
        .into_response()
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

fn profile_name_is_valid(name: &str) -> bool {
    name.len() >= 2
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn validate_profile_name(name: &str) -> Result<(), LawsError> {
    if profile_name_is_valid(name) {
        Ok(())
    } else {
        Err(validation(format!(
            "profileName must be 2 to 64 characters from [0-9a-zA-Z_], got {name}."
        )))
    }
}

fn is_certificate_arn(arn: &str) -> bool {
    // arn:<partition>:acm:<region>:<account>:certificate/<rest>
    let mut parts = arn.splitn(6, ':');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("arn"), Some(p), Some("acm"), Some(r))
            if !p.is_empty() && !r.is_empty()
    ) && {
        let account = parts.next().unwrap_or("");
        let resource = parts.next().unwrap_or("");
        account.chars().all(|c| c.is_ascii_digit())
            && !account.is_empty()
            && resource.starts_with("certificate/")
            && resource.len() > "certificate/".len()
    }
}

fn require_object<'a>(value: &'a Value, name: &str) -> Result<&'a Map<String, Value>, LawsError> {
    value
        .as_object()
        .ok_or_else(|| validation(format!("{name} must be a JSON object.")))
}

fn required_text(value: &Value, name: &str) -> Result<String, LawsError> {
    optional_text(value, name)?.ok_or_else(|| validation(format!("{name} is required.")))
}

fn optional_text(value: &Value, name: &str) -> Result<Option<String>, LawsError> {
    match value.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if !text.is_empty() => Ok(Some(text.clone())),
        Some(Value::String(_)) => Err(validation(format!("{name} must not be empty."))),
        Some(_) => Err(validation(format!("{name} must be a string."))),
    }
}

fn required_timestamp(value: &Value, name: &str) -> Result<i64, LawsError> {
    match value.get(name) {
        None | Some(Value::Null) => Err(validation(format!("{name} is required."))),
        Some(Value::Number(number)) => number
            .as_i64()
            .ok_or_else(|| validation(format!("{name} must be epoch seconds."))),
        Some(Value::String(text)) => chrono::DateTime::parse_from_rfc3339(text)
            .map(|time| time.timestamp())
            .map_err(|_| {
                validation(format!(
                    "{name} must be an ISO 8601 timestamp, got {text}."
                ))
            }),
        Some(_) => Err(validation(format!(
            "{name} must be an ISO 8601 timestamp or epoch seconds."
        ))),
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
    default_validity_months: i64,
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
        default_validity_months: 135,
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
        default_validity_months: 135,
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
        default_validity_months: 0,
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
// Profile reads and writes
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

fn load_profile_from_arn(
    state: &SignerState,
    region: &str,
    arn: &str,
) -> Result<SigningProfile, LawsError> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let (Some("arn"), Some(_partition), Some("signer"), Some(arn_region), Some(arn_account), Some(resource)) =
        parts.as_slice().split_first().map(|_| {
            (
                parts.first().copied(),
                parts.get(1).copied(),
                parts.get(2).copied(),
                parts.get(3).copied(),
                parts.get(4).copied(),
                parts.get(5).copied(),
            )
        })
    else {
        return Err(validation(format!(
            "The ARN {arn} is not a signing profile ARN."
        )));
    };
    let _ = (parts, resource);
    Ok(())
}
