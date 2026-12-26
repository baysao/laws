//! Payment Cryptography control plane (metadata only).
//!
//! Target `PaymentCryptographyControlPlane.`. Keys, aliases, tags, resource
//! policies, replication settings and MPA team associations are persisted as
//! metadata. The emulator holds no key material, so export, import, certificate
//! and CSR operations validate their inputs and then answer a ValidationException
//! that says so (DEBT-013: the data plane and key material stay out of scope).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use base64::Engine;
use http::StatusCode;
use serde_json::{json, Value};

use crate::config::account_id;
use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::tags::Tags;

const SERVICE: &str = "payment-cryptography";
const ORIGIN_SERVICE: &str = "AWS_PAYMENT_CRYPTOGRAPHY";
const SYMMETRIC_CLASS: &str = "SYMMETRIC_KEY";
const ASYMMETRIC_CLASS: &str = "ASYMMETRIC_KEY_PAIR";
const PUBLIC_KEY_CLASS: &str = "PUBLIC_KEY";
const DEFAULT_PAGE_SIZE: usize = 50;
const MAX_RESULTS: usize = 100;
const DEFAULT_REGIONS_KEY: &str = "default-replication-regions";
const NO_MATERIAL: &str = "this emulator holds no key material";

const MODES_OF_USE: [&str; 9] = [
    "Encrypt",
    "Decrypt",
    "Wrap",
    "Unwrap",
    "Generate",
    "Sign",
    "Verify",
    "DeriveKey",
    "NoRestrictions",
];

const ASYMMETRIC_USAGES: [&str; 4] = [
    "TR31_D1_ASYMMETRIC_KEY_FOR_DATA_ENCRYPTION",
    "TR31_K2_TR34_ASYMMETRIC_KEY",
    "TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT",
    "TR31_S0_ASYMMETRIC_KEY_FOR_DIGITAL_SIGNATURE",
];

const HMAC_USAGE: &str = "TR31_M7_HMAC_KEY";

const ALLOWED_KEY_USAGES: [&str; 24] = [
    "TR31_B0_BASE_DERIVATION_KEY",
    "TR31_C0_CARD_VERIFICATION_KEY",
    "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
    "TR31_E0_EMV_MKEY_APP_CRYPTOGRAMS",
    "TR31_E1_EMV_MKEY_CONFIDENTIALITY",
    "TR31_E2_EMV_MKEY_INTEGRITY",
    "TR31_E4_EMV_MKEY_DYNAMIC_NUMBERS",
    "TR31_E5_EMV_MKEY_CARD_PERSONALIZATION",
    "TR31_E6_EMV_MKEY_OTHER",
    "TR31_K0_KEY_ENCRYPTION_KEY",
    "TR31_K1_KEY_BLOCK_PROTECTION_KEY",
    "TR31_M1_ISO_9797_1_MAC_KEY",
    "TR31_M3_ISO_9797_3_MAC_KEY",
    "TR31_M6_ISO_9797_5_CMAC_KEY",
    "TR31_P0_PIN_ENCRYPTION_KEY",
    "TR31_V1_IBM3624_PIN_VERIFICATION_KEY",
    "TR31_V2_VISA_PIN_VERIFICATION_KEY",
    "TR31_D1_ASYMMETRIC_KEY_FOR_DATA_ENCRYPTION",
    "TR31_K2_TR34_ASYMMETRIC_KEY",
    "TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT",
    "TR31_S0_ASYMMETRIC_KEY_FOR_DIGITAL_SIGNATURE",
    "TR31_M7_HMAC_KEY",
    // The model's enum also carries these two, which the service's own list omits.
    "TR31_M0_ISO_16609_MAC_KEY",
    "TR31_11_ZKA_MASTER_KEY",
];

const KEY_ALGORITHM_ENUM: [&str; 15] = [
    "TDES_2KEY",
    "TDES_3KEY",
    "AES_128",
    "AES_192",
    "AES_256",
    "HMAC_SHA256",
    "HMAC_SHA384",
    "HMAC_SHA512",
    "HMAC_SHA224",
    "RSA_2048",
    "RSA_3072",
    "RSA_4096",
    "ECC_NIST_P256",
    "ECC_NIST_P384",
    "ECC_NIST_P521",
];

/// The service's own algorithm list, in declaration order.
const ALGORITHMS: [&str; 15] = [
    "TDES_2KEY",
    "TDES_3KEY",
    "AES_128",
    "AES_192",
    "AES_256",
    "HMAC_SHA224",
    "HMAC_SHA256",
    "HMAC_SHA384",
    "HMAC_SHA512",
    "ECC_NIST_P256",
    "ECC_NIST_P384",
    "ECC_NIST_P521",
    "RSA_2048",
    "RSA_3072",
    "RSA_4096",
];

const KEY_CLASS_ENUM: [&str; 4] = [
    "SYMMETRIC_KEY",
    "ASYMMETRIC_KEY_PAIR",
    "PRIVATE_KEY",
    "PUBLIC_KEY",
];

const KEY_USAGE_ENUM: [&str; 25] = [
    "TR31_B0_BASE_DERIVATION_KEY",
    "TR31_C0_CARD_VERIFICATION_KEY",
    "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
    "TR31_D1_ASYMMETRIC_KEY_FOR_DATA_ENCRYPTION",
    "TR31_E0_EMV_MKEY_APP_CRYPTOGRAMS",
    "TR31_E1_EMV_MKEY_CONFIDENTIALITY",
    "TR31_E2_EMV_MKEY_INTEGRITY",
    "TR31_E4_EMV_MKEY_DYNAMIC_NUMBERS",
    "TR31_E5_EMV_MKEY_CARD_PERSONALIZATION",
    "TR31_E6_EMV_MKEY_OTHER",
    "TR31_K0_KEY_ENCRYPTION_KEY",
    "TR31_K1_KEY_BLOCK_PROTECTION_KEY",
    "TR31_K3_ASYMMETRIC_KEY_FOR_KEY_AGREEMENT",
    "TR31_M0_ISO_16609_MAC_KEY",
    "TR31_M3_ISO_9797_3_MAC_KEY",
    "TR31_M1_ISO_9797_1_MAC_KEY",
    "TR31_M6_ISO_9797_5_CMAC_KEY",
    "TR31_M7_HMAC_KEY",
    "TR31_P0_PIN_ENCRYPTION_KEY",
    "TR31_P1_PIN_GENERATION_KEY",
    "TR31_S0_ASYMMETRIC_KEY_FOR_DIGITAL_SIGNATURE",
    "TR31_V1_IBM3624_PIN_VERIFICATION_KEY",
    "TR31_V2_VISA_PIN_VERIFICATION_KEY",
    "TR31_K2_TR34_ASYMMETRIC_KEY",
    "TR31_11_ZKA_MASTER_KEY",
];

const DERIVE_KEY_USAGE_ENUM: [&str; 19] = [
    "TR31_B0_BASE_DERIVATION_KEY",
    "TR31_C0_CARD_VERIFICATION_KEY",
    "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
    "TR31_E0_EMV_MKEY_APP_CRYPTOGRAMS",
    "TR31_E1_EMV_MKEY_CONFIDENTIALITY",
    "TR31_E2_EMV_MKEY_INTEGRITY",
    "TR31_E4_EMV_MKEY_DYNAMIC_NUMBERS",
    "TR31_E5_EMV_MKEY_CARD_PERSONALIZATION",
    "TR31_E6_EMV_MKEY_OTHER",
    "TR31_K0_KEY_ENCRYPTION_KEY",
    "TR31_K1_KEY_BLOCK_PROTECTION_KEY",
    "TR31_M3_ISO_9797_3_MAC_KEY",
    "TR31_M1_ISO_9797_1_MAC_KEY",
    "TR31_M6_ISO_9797_5_CMAC_KEY",
    "TR31_M7_HMAC_KEY",
    "TR31_P0_PIN_ENCRYPTION_KEY",
    "TR31_P1_PIN_GENERATION_KEY",
    "TR31_V1_IBM3624_PIN_VERIFICATION_KEY",
    "TR31_V2_VISA_PIN_VERIFICATION_KEY",
];

const KEY_STATE_ENUM: [&str; 4] = [
    "CREATE_IN_PROGRESS",
    "CREATE_COMPLETE",
    "DELETE_PENDING",
    "DELETE_COMPLETE",
];

const KEY_CHECK_VALUE_ALGORITHM_ENUM: [&str; 4] = ["CMAC", "ANSI_X9_24", "HMAC", "SHA_1"];
const KEY_MATERIAL_TYPE_ENUM: [&str; 5] = [
    "TR34_KEY_BLOCK",
    "TR31_KEY_BLOCK",
    "ROOT_PUBLIC_KEY_CERTIFICATE",
    "TRUSTED_PUBLIC_KEY_CERTIFICATE",
    "KEY_CRYPTOGRAM",
];
const SIGNING_ALGORITHM_ENUM: [&str; 4] = ["SHA224", "SHA256", "SHA384", "SHA512"];
const MPA_OPERATION_ENUM: [&str; 1] = ["IMPORT_ROOT_PUBLIC_KEY_CERTIFICATE"];

const EXPORT_UNION: [&str; 5] = [
    "Tr31KeyBlock",
    "Tr34KeyBlock",
    "KeyCryptogram",
    "DiffieHellmanTr31KeyBlock",
    "As2805KeyCryptogram",
];
const EXPORT_FORMS: [&str; 5] = [
    "Tr31KeyBlock",
    "KeyCryptogram",
    "Tr34KeyBlock",
    "DiffieHellmanTr31KeyBlock",
    "As2805KeyCryptogram",
];
const IMPORT_UNION: [&str; 7] = [
    "RootCertificatePublicKey",
    "TrustedCertificatePublicKey",
    "Tr31KeyBlock",
    "Tr34KeyBlock",
    "KeyCryptogram",
    "DiffieHellmanTr31KeyBlock",
    "As2805KeyCryptogram",
];
const IMPORT_FORMS: [&str; 7] = [
    "Tr31KeyBlock",
    "KeyCryptogram",
    "Tr34KeyBlock",
    "RootCertificatePublicKey",
    "TrustedCertificatePublicKey",
    "DiffieHellmanTr31KeyBlock",
    "As2805KeyCryptogram",
];

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct KeyRecord {
    pub key_id: String,
    pub arn: String,
    pub region: String,
    pub key_algorithm: String,
    pub key_class: String,
    pub key_usage: String,
    #[serde(default)]
    pub derive_key_usage: String,
    #[serde(default)]
    pub key_modes_of_use: BTreeMap<String, bool>,
    #[serde(default = "default_origin")]
    pub key_origin: String,
    pub key_check_value: String,
    pub key_check_value_algorithm: String,
    pub key_state: String,
    pub exportable: bool,
    pub enabled: bool,
    pub create_timestamp: i64,
    pub usage_start_timestamp: i64,
    #[serde(default)]
    pub usage_stop_timestamp: i64,
    #[serde(default)]
    pub delete_pending_timestamp: i64,
    #[serde(default)]
    pub delete_timestamp: i64,
    #[serde(default)]
    pub tags: Tags,
    #[serde(default)]
    pub resource_policy: Option<String>,
    #[serde(default)]
    pub primary_region: Option<String>,
    #[serde(default)]
    pub replication_regions: Vec<String>,
    #[serde(default)]
    pub multi_region_key_type: Option<String>,
    #[serde(default)]
    pub using_default_replication_regions: bool,
}

fn default_origin() -> String {
    ORIGIN_SERVICE.to_owned()
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct AliasRecord {
    pub alias_name: String,
    pub region: String,
    #[serde(default)]
    pub key_arn: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct MpaTeamAssociation {
    pub action: String,
    pub region: String,
    pub mpa_team_arn: String,
    pub association_state: String,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

pub struct PaymentCryptographyState {
    pub keys: PersistedDashMap<KeyRecord>,
    pub aliases: PersistedDashMap<AliasRecord>,
    pub settings: PersistedDashMap<Vec<String>>,
    pub mpa_teams: PersistedDashMap<MpaTeamAssociation>,
}

impl PaymentCryptographyState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            keys: PersistedDashMap::new("payment_cryptography_keys", db),
            aliases: PersistedDashMap::new("payment_cryptography_aliases", db),
            settings: PersistedDashMap::new("payment_cryptography_settings", db),
            mpa_teams: PersistedDashMap::new("payment_cryptography_mpa_teams", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Errors and helpers
// ---------------------------------------------------------------------------

fn validation(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ValidationException",
        status: 400,
        message: message.into(),
    }
}

fn conflict(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ConflictException",
        status: 400,
        message: message.into(),
    }
}

fn not_found(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status: 400,
        message: message.into(),
    }
}

fn public_policy() -> LawsError {
    LawsError::Service {
        code: "PublicPolicyException",
        status: 400,
        message: "The resource policy grants public access to the key".to_owned(),
    }
}

fn unknown_operation(action: &str) -> LawsError {
    LawsError::Service {
        code: "UnknownOperationException",
        status: 400,
        message: format!("Operation {action} is not supported."),
    }
}

fn json_response(body: Value) -> Response {
    (
        StatusCode::OK,
        [("Content-Type", "application/x-amz-json-1.1")],
        serde_json::to_string(&body).unwrap_or_default(),
    )
        .into_response()
}

fn now_seconds() -> i64 {
    chrono::Utc::now().timestamp()
}

fn as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Null => "null".to_owned(),
        _ => String::new(),
    }
}

fn opt_text(body: &Value, field: &str) -> Option<String> {
    match body.get(field) {
        None | Some(Value::Null) => None,
        Some(value) => Some(as_text(value)),
    }
}

fn has_non_null(body: &Value, field: &str) -> bool {
    body.get(field).is_some_and(|value| !value.is_null())
}

fn as_bool(value: Option<&Value>, default: bool) -> bool {
    match value {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::String(text)) => match text.trim() {
            "true" => true,
            "false" => false,
            _ => default,
        },
        Some(Value::Number(number)) => number.as_i64().is_some_and(|n| n != 0),
        _ => default,
    }
}

fn strings_of(body: &Value, field: &str) -> Vec<String> {
    body.get(field)
        .and_then(Value::as_array)
        .map(|items| items.iter().map(as_text).collect())
        .unwrap_or_default()
}

fn key_not_found(identifier: &str, status: u16) -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status,
        message: format!("Key not found: {identifier}"),
    }
}

fn alias_not_found(name: &str) -> LawsError {
    not_found(format!("Alias {name} is not found"))
}

// ---------------------------------------------------------------------------
// Algorithms
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Algorithm {
    Tdes2Key,
    Tdes3Key,
    Aes128,
    Aes192,
    Aes256,
    HmacSha224,
    HmacSha256,
    HmacSha384,
    HmacSha512,
    EccNistP256,
    EccNistP384,
    EccNistP521,
    Rsa2048,
    Rsa3072,
    Rsa4096,
}

impl Algorithm {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "TDES_2KEY" => Self::Tdes2Key,
            "TDES_3KEY" => Self::Tdes3Key,
            "AES_128" => Self::Aes128,
            "AES_192" => Self::Aes192,
            "AES_256" => Self::Aes256,
            "HMAC_SHA224" => Self::HmacSha224,
            "HMAC_SHA256" => Self::HmacSha256,
            "HMAC_SHA384" => Self::HmacSha384,
            "HMAC_SHA512" => Self::HmacSha512,
            "ECC_NIST_P256" => Self::EccNistP256,
            "ECC_NIST_P384" => Self::EccNistP384,
            "ECC_NIST_P521" => Self::EccNistP521,
            "RSA_2048" => Self::Rsa2048,
            "RSA_3072" => Self::Rsa3072,
            "RSA_4096" => Self::Rsa4096,
            _ => return None,
        })
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Tdes2Key => "TDES_2KEY",
            Self::Tdes3Key => "TDES_3KEY",
            Self::Aes128 => "AES_128",
            Self::Aes192 => "AES_192",
            Self::Aes256 => "AES_256",
            Self::HmacSha224 => "HMAC_SHA224",
            Self::HmacSha256 => "HMAC_SHA256",
            Self::HmacSha384 => "HMAC_SHA384",
            Self::HmacSha512 => "HMAC_SHA512",
            Self::EccNistP256 => "ECC_NIST_P256",
            Self::EccNistP384 => "ECC_NIST_P384",
            Self::EccNistP521 => "ECC_NIST_P521",
            Self::Rsa2048 => "RSA_2048",
            Self::Rsa3072 => "RSA_3072",
            Self::Rsa4096 => "RSA_4096",
        }
    }

    fn symmetric(&self) -> bool {
        !matches!(
            self,
            Self::EccNistP256
                | Self::EccNistP384
                | Self::EccNistP521
                | Self::Rsa2048
                | Self::Rsa3072
                | Self::Rsa4096
        )
    }

    fn hmac(&self) -> bool {
        matches!(
            self,
            Self::HmacSha224 | Self::HmacSha256 | Self::HmacSha384 | Self::HmacSha512
        )
    }

    fn aes(&self) -> bool {
        matches!(self, Self::Aes128 | Self::Aes192 | Self::Aes256)
    }

    fn check_value_algorithm(&self) -> &'static str {
        if self.hmac() {
            "HMAC"
        } else if self.aes() {
            "CMAC"
        } else {
            "ANSI_X9_24"
        }
    }

    fn allowed_of(usage: &str) -> Vec<&'static str> {
        if ASYMMETRIC_USAGES.contains(&usage) {
            vec![
                "RSA_2048",
                "RSA_3072",
                "RSA_4096",
                "ECC_NIST_P256",
                "ECC_NIST_P384",
                "ECC_NIST_P521",
            ]
        } else if usage == "TR31_M1_ISO_9797_1_MAC_KEY"
            || usage == "TR31_M3_ISO_9797_3_MAC_KEY"
            || usage == "TR31_M0_ISO_16609_MAC_KEY"
        {
            vec!["TDES_2KEY", "TDES_3KEY"]
        } else if usage == HMAC_USAGE {
            vec![
                "TDES_2KEY",
                "TDES_3KEY",
                "AES_128",
                "AES_192",
                "AES_256",
                "HMAC_SHA224",
                "HMAC_SHA256",
                "HMAC_SHA384",
                "HMAC_SHA512",
            ]
        } else {
            vec!["TDES_2KEY", "TDES_3KEY", "AES_128", "AES_192", "AES_256"]
        }
    }

    fn refusal(usage: &str, algorithm: Self) -> Option<String> {
        let allowed = Self::allowed_of(usage);
        if allowed.contains(&algorithm.name()) {
            return None;
        }
        Some(format!(
            "a key of the usage {usage} may not be made of {}: the usage allows [{}]",
            algorithm.name(),
            allowed.join(", ")
        ))
    }
}

fn supported_all() -> String {
    ALGORITHMS.join(", ")
}

// ---------------------------------------------------------------------------
// Request shape validation
// ---------------------------------------------------------------------------

fn shape_error(path: &str, rule: &str) -> LawsError {
    let member = match path.split_once('.') {
        Some((_, rest)) => rest,
        None => path,
    };
    let member = member.replace("[]", "");
    LawsError::Service {
        code: "ValidationException",
        status: 400,
        message: format!(
            "Invalid parameter at '{member}' failed to satisfy constraint: '{rule}'"
        ),
    }
}

fn type_error(member: &str, kind: &str) -> LawsError {
    shape_error(member, &format!("Member must be a {kind}"))
}

fn enum_error(member: &str, allowed: &[&str]) -> LawsError {
    shape_error(
        member,
        &format!("Member must satisfy enum value set: [{}]", allowed.join(", ")),
    )
}

fn require_fields(action: &str, body: &Value, fields: &[&str]) -> Result<(), LawsError> {
    for field in fields {
        if body.get(*field).map_or(true, Value::is_null) {
            return Err(shape_error(
                &format!("{action}.{field}"),
                "Member must not be null",
            ));
        }
    }
    Ok(())
}

fn check_string(
    value: &Value,
    member: &str,
    min: Option<usize>,
    max: Option<usize>,
    pattern: Option<(&str, fn(&str) -> bool)>,
    allowed: Option<&[&str]>,
) -> Result<(), LawsError> {
    let Value::String(text) = value else {
        return Err(type_error(member, "string"));
    };
    let length = text.chars().count();
    if let Some(min) = min {
        if length < min {
            return Err(shape_error(
                member,
                &format!("Member must have length greater than or equal to {min}"),
            ));
        }
    }
    if let Some(max) = max {
        if length > max {
            return Err(shape_error(
                member,
                &format!("Member must have length less than or equal to {max}"),
            ));
        }
    }
    if let Some((pattern_text, valid)) = pattern {
        if !valid(text) {
            return Err(shape_error(
                member,
                &format!("must satisfy regular expression '{pattern_text}'"),
            ));
        }
    }
    if let Some(allowed) = allowed {
        if !allowed.contains(&text.as_str()) {
            return Err(enum_error(member, allowed));
        }
    }
    Ok(())
}

fn check_integer(value: &Value, member: &str, min: i64, max: i64) -> Result<(), LawsError> {
    let number = match value {
        Value::Number(number) if number.is_i64() || number.is_u64() => number.as_i64(),
        _ => None,
    };
    let Some(number) = number else {
        return Err(type_error(member, "integer"));
    };
    if number < min {
        return Err(shape_error(
            member,
            &format!("Member must have value greater than or equal to {min}"),
        ));
    }
    if number > max {
        return Err(shape_error(
            member,
            &format!("Member must have value less than or equal to {max}"),
        ));
    }
    Ok(())
}

fn check_boolean(value: &Value, member: &str) -> Result<(), LawsError> {
    if value.is_boolean() {
        Ok(())
    } else {
        Err(type_error(member, "boolean"))
    }
}

fn check_max_results(body: &Value, action: &str) -> Result<(), LawsError> {
    if let Some(value) = body.get("MaxResults").filter(|value| !value.is_null()) {
        check_integer(value, &format!("{action}.MaxResults"), 1, 100)?;
    }
    Ok(())
}

fn check_next_token(body: &Value, action: &str) -> Result<(), LawsError> {
    if let Some(value) = body.get("NextToken").filter(|value| !value.is_null()) {
        check_string(
            value,
            &format!("{action}.NextToken"),
            Some(1),
            Some(8192),
            None,
            None,
        )?;
    }
    Ok(())
}

fn valid_partition(partition: &str) -> bool {
    let Some(rest) = partition.strip_prefix("aws") else {
        return false;
    };
    rest.chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn valid_region_pattern(region: &str) -> bool {
    let parts: Vec<&str> = region.split('-').collect();
    if parts.len() < 3 {
        return false;
    }
    let first = parts[0];
    if !(2..=4).contains(&first.len()) || !first.chars().all(|c| c.is_ascii_lowercase()) {
        return false;
    }
    let last = parts[parts.len() - 1];
    if last.is_empty() || !last.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    parts[1..parts.len() - 1].iter().all(|middle| {
        !middle.is_empty()
            && middle.len() <= 16
            && middle.chars().all(|c| c.is_ascii_lowercase())
    })
}

fn valid_key_arn(arn: &str) -> bool {
    if arn.chars().count() < 70 || arn.chars().count() > 150 {
        return false;
    }
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    if parts.len() != 6 {
        return false;
    }
    if parts[0] != "arn"
        || !valid_partition(parts[1])
        || parts[2] != SERVICE
        || !valid_region_pattern(parts[3])
    {
        return false;
    }
    if parts[4].len() != 12 || !parts[4].chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let Some(id) = parts[5].strip_prefix("key/") else {
        return false;
    };
    (16..=64).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric())
}

fn valid_alias_name(name: &str) -> bool {
    let length = name.chars().count();
    if !(7..=256).contains(&length) {
        return false;
    }
    let Some(rest) = name.strip_prefix("alias/") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '/' || c == '_' || c == '-')
}

fn valid_key_arn_or_alias(value: &str) -> bool {
    let length = value.chars().count();
    if !(7..=322).contains(&length) {
        return false;
    }
    if value.starts_with("alias/") {
        return valid_alias_name(value);
    }
    if valid_key_arn(value) {
        return true;
    }
    match value.splitn(6, ':').collect::<Vec<_>>().as_slice() {
        [arn, partition, service, region, account, resource] => {
            *arn == "arn"
                && valid_partition(partition)
                && *service == SERVICE
                && valid_region_pattern(region)
                && account.len() == 12
                && account.chars().all(|c| c.is_ascii_digit())
                && resource.starts_with("alias/")
                && valid_alias_name(resource)
        }
        _ => false,
    }
}

fn valid_mpa_team_arn(arn: &str) -> bool {
    let length = arn.chars().count();
    if !(20..=2048).contains(&length) {
        return false;
    }
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    if parts.len() != 6 {
        return false;
    }
    let partition_ok = parts[1] == "aws"
        || parts[1]
            .strip_prefix("aws-")
            .is_some_and(|rest| !rest.is_empty() && !rest.contains(':'));
    if parts[0] != "arn" || !partition_ok || parts[2] != "mpa" {
        return false;
    }
    let region = parts[3];
    if !(1..=20).contains(&region.len())
        || !region
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return false;
    }
    if parts[4].len() != 12 || !parts[4].chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let Some(name) = parts[5].strip_prefix("approval-team/") else {
        return false;
    };
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

fn valid_resource_policy_text(text: &str) -> bool {
    !text.is_empty()
        && text.chars().all(|c| {
            c == '\t' || c == '\n' || c == '\r' || (' '..='\u{ff}').contains(&c)
        })
}

fn check_key_identifier(value: &Value, member: &str) -> Result<(), LawsError> {
    check_string(
        value,
        member,
        Some(7),
        Some(322),
        Some((
            "arn:aws[a-z0-9-]*:payment-cryptography:[a-z]{2,4}(-[a-z]{1,16})+-[0-9]+:[0-9]{12}:(key/[0-9a-zA-Z]{16,64}|alias/[a-zA-Z0-9/_-]+)$|^alias/[a-zA-Z0-9/_-]+",
            valid_key_arn_or_alias,
        )),
        None,
    )
}

fn check_key_arn(value: &Value, member: &str) -> Result<(), LawsError> {
    check_string(
        value,
        member,
        Some(70),
        Some(150),
        Some((
            "arn:aws[a-z0-9-]*:payment-cryptography:[a-z]{2,4}(-[a-z]{1,16})+-[0-9]+:[0-9]{12}:key/[0-9a-zA-Z]{16,64}",
            valid_key_arn,
        )),
        None,
    )
}

fn check_alias_name(value: &Value, member: &str) -> Result<(), LawsError> {
    check_string(
        value,
        member,
        Some(7),
        Some(256),
        Some(("alias/[a-zA-Z0-9/_-]+", valid_alias_name)),
        None,
    )
}

fn check_key_attributes(value: &Value, action: &str) -> Result<(), LawsError> {
    if !value.is_object() {
        return Err(type_error(&format!("{action}.KeyAttributes"), "structure"));
    }
    let base = format!("{action}.KeyAttributes");
    require_fields(
        &base,
        value,
        &["KeyUsage", "KeyClass", "KeyAlgorithm", "KeyModesOfUse"],
    )?;
    check_string(
        &value["KeyUsage"],
        &format!("{base}.KeyUsage"),
        None,
        None,
        None,
        Some(&KEY_USAGE_ENUM),
    )?;
    check_string(
        &value["KeyClass"],
        &format!("{base}.KeyClass"),
        None,
        None,
        None,
        Some(&KEY_CLASS_ENUM),
    )?;
    check_string(
        &value["KeyAlgorithm"],
        &format!("{base}.KeyAlgorithm"),
        None,
        None,
        None,
        Some(&KEY_ALGORITHM_ENUM),
    )?;
    check_key_modes_of_use(&value["KeyModesOfUse"], &format!("{base}.KeyModesOfUse"))
}

fn check_key_modes_of_use(value: &Value, member: &str) -> Result<(), LawsError> {
    let Some(object) = value.as_object() else {
        return Err(type_error(member, "structure"));
    };
    for (key, mode) in object {
        if !mode.is_null() {
            check_boolean(mode, &format!("{member}.{key}"))?;
        }
    }
    Ok(())
}

fn check_tags(body: &Value, action: &str) -> Result<(), LawsError> {
    let Some(value) = body.get("Tags").filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let member = format!("{action}.Tags");
    let Some(items) = value.as_array() else {
        return Err(type_error(&member, "list"));
    };
    if items.len() > 200 {
        return Err(shape_error(
            &member,
            "Member must have length less than or equal to 200",
        ));
    }
    for item in items {
        if !item.is_object() {
            return Err(type_error(&format!("{member}[]"), "structure"));
        }
        require_fields(&format!("{member}[]"), item, &["Key", "Value"])?;
        check_string(
            &item["Key"],
            &format!("{member}[]Key"),
            Some(1),
            Some(128),
            None,
            None,
        )?;
        check_string(
            &item["Value"],
            &format!("{member}[]Value"),
            Some(1),
            Some(256),
            None,
            None,
        )?;
    }
    Ok(())
}

fn check_regions(body: &Value, member: &str, required: bool) -> Result<(), LawsError> {
    let Some(value) = body.get(member).filter(|value| !value.is_null()) else {
        return if required {
            Err(type_error(member, "list"))
        } else {
            Ok(())
        };
    };
    let Some(items) = value.as_array() else {
        return Err(type_error(member, "list"));
    };
    for item in items {
        let Value::String(text) = item else {
            return Err(type_error(&format!("{member}[]"), "string"));
        };
        if !valid_region_pattern(text) {
            return Err(shape_error(
                &format!("{member}[]"),
                "must satisfy regular expression '[a-z]{2,4}(-[a-z]{1,16})+-[0-9]+'",
            ));
        }
    }
    Ok(())
}

fn material_member_requirements(member: &str) -> &'static [&'static str] {
    match member {
        "Tr31KeyBlock" => &["WrappingKeyIdentifier"],
        "Tr34KeyBlock" => &[
            "CertificateAuthorityPublicKeyIdentifier",
            "WrappingKeyCertificate",
            "KeyBlockFormat",
        ],
        "KeyCryptogram" => &["CertificateAuthorityPublicKeyIdentifier", "WrappingKeyCertificate"],
        "DiffieHellmanTr31KeyBlock" => &[
            "PrivateKeyIdentifier",
            "CertificateAuthorityPublicKeyIdentifier",
            "PublicKeyCertificate",
            "DeriveKeyAlgorithm",
            "KeyDerivationFunction",
            "KeyDerivationHashAlgorithm",
            "DerivationData",
        ],
        "As2805KeyCryptogram" => &["WrappingKeyIdentifier", "As2805KeyVariant"],
        "RootCertificatePublicKey" => &["KeyAttributes", "PublicKeyCertificate"],
        "TrustedCertificatePublicKey" => &[
            "KeyAttributes",
            "PublicKeyCertificate",
            "CertificateAuthorityPublicKeyIdentifier",
        ],
        _ => &[],
    }
}

fn check_material(body: &Value, action: &str, union: &[&str], import: bool) -> Result<(), LawsError> {
    let member = format!("{action}.KeyMaterial");
    let Some(material) = body.get("KeyMaterial").filter(|value| !value.is_null()) else {
        return Ok(());
    };
    if !material.is_object() {
        return Err(type_error(&member, "structure"));
    }
    for variant in union {
        let Some(inner) = material.get(*variant).filter(|value| !value.is_null()) else {
            continue;
        };
        let inner_member = format!("{member}.{variant}");
        if !inner.is_object() {
            return Err(type_error(&inner_member, "structure"));
        }
        if *variant == "Tr31KeyBlock" && import {
            require_fields(&inner_member, inner, &["WrappingKeyIdentifier", "WrappedKeyBlock"])?;
        } else if *variant == "Tr34KeyBlock" && import {
            require_fields(
                &inner_member,
                inner,
                &[
                    "CertificateAuthorityPublicKeyIdentifier",
                    "SigningKeyCertificate",
                    "WrappedKeyBlock",
                    "KeyBlockFormat",
                ],
            )?;
        } else if *variant == "KeyCryptogram" && import {
            require_fields(
                &inner_member,
                inner,
                &["KeyAttributes", "Exportable", "WrappedKeyCryptogram", "ImportToken"],
            )?;
            check_key_attributes(&inner["KeyAttributes"], &inner_member)?;
        } else if import && *variant == "As2805KeyCryptogram" {
            require_fields(
                &inner_member,
                inner,
                &[
                    "As2805KeyVariant",
                    "KeyModesOfUse",
                    "KeyAlgorithm",
                    "Exportable",
                    "WrappingKeyIdentifier",
                    "WrappedKeyCryptogram",
                ],
            )?;
            check_key_modes_of_use(&inner["KeyModesOfUse"], &format!("{inner_member}.KeyModesOfUse"))?;
            check_string(
                &inner["KeyAlgorithm"],
                &format!("{inner_member}.KeyAlgorithm"),
                None,
                None,
                None,
                Some(&KEY_ALGORITHM_ENUM),
            )?;
        } else if import && (*variant == "RootCertificatePublicKey" || *variant == "TrustedCertificatePublicKey") {
            require_fields(
                &inner_member,
                inner,
                &["KeyAttributes", "PublicKeyCertificate"],
            )?;
            check_key_attributes(&inner["KeyAttributes"], &inner_member)?;
        } else {
            let required = material_member_requirements(variant);
            if !required.is_empty() {
                require_fields(&inner_member, inner, required)?;
            }
        }
        for key_field in [
            "WrappingKeyIdentifier",
            "PrivateKeyIdentifier",
            "CertificateAuthorityPublicKeyIdentifier",
            "SigningKeyIdentifier",
        ] {
            if let Some(value) = inner.get(key_field).filter(|value| !value.is_null()) {
                check_key_identifier(value, &format!("{inner_member}.{key_field}"))?;
            }
        }
    }
    Ok(())
}

fn valid_cert_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && !text
            .chars()
            .any(|c| "[;]<>".contains(c) || (c as u32) >= 0x80)
}

fn valid_country(text: &str) -> bool {
    text.chars().all(|c| c.is_ascii_alphabetic())
}

fn valid_hex_serial(text: &str) -> bool {
    (text.len() == 20 || text.len() == 24)
        && text
            .chars()
            .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))
}

fn check_certificate_subject(value: &Value, action: &str) -> Result<(), LawsError> {
    let member = format!("{action}.CertificateSubject");
    if !value.is_object() {
        return Err(type_error(&member, "structure"));
    }
    require_fields(&member, value, &["CommonName"])?;
    let simple = "does not contain [ ; ] < > or non-ASCII";
    check_string(
        &value["CommonName"],
        &format!("{member}.CommonName"),
        Some(1),
        Some(64),
        Some((simple, valid_cert_text)),
        None,
    )?;
    for field in [
        "OrganizationUnit",
        "Organization",
        "City",
        "StateOrProvince",
        "EmailAddress",
    ] {
        if let Some(field_value) = value.get(field).filter(|v| !v.is_null()) {
            check_string(
                field_value,
                &format!("{member}.{field}"),
                Some(1),
                Some(64),
                Some((simple, valid_cert_text)),
                None,
            )?;
        }
    }
    if let Some(country) = value.get("Country").filter(|v| !v.is_null()) {
        check_string(
            country,
            &format!("{member}.Country"),
            Some(2),
            Some(2),
            Some(("[A-Za-z]+", valid_country)),
            None,
        )?;
    }
    Ok(())
}

fn check_member_string(
    body: &Value,
    action: &str,
    field: &str,
    check: impl Fn(&Value, &str) -> Result<(), LawsError>,
) -> Result<(), LawsError> {
    if let Some(value) = body.get(field).filter(|value| !value.is_null()) {
        check(value, &format!("{action}.{field}"))?;
    }
    Ok(())
}

fn validate_request(action: &str, body: &Value) -> Result<(), LawsError> {
    match action {
        "CreateKey" => {
            require_fields(action, body, &["KeyAttributes", "Exportable"])?;
            check_boolean(&body["Exportable"], &format!("{action}.Exportable"))?;
            check_key_attributes(&body["KeyAttributes"], action)?;
            if let Some(enabled) = body.get("Enabled").filter(|v| !v.is_null()) {
                check_boolean(enabled, &format!("{action}.Enabled"))?;
            }
            if let Some(value) = body
                .get("KeyCheckValueAlgorithm")
                .filter(|v| !v.is_null())
            {
                check_string(
                    value,
                    &format!("{action}.KeyCheckValueAlgorithm"),
                    None,
                    None,
                    None,
                    Some(&KEY_CHECK_VALUE_ALGORITHM_ENUM),
                )?;
            }
            if let Some(value) = body.get("DeriveKeyUsage").filter(|v| !v.is_null()) {
                check_string(
                    value,
                    &format!("{action}.DeriveKeyUsage"),
                    None,
                    None,
                    None,
                    Some(&DERIVE_KEY_USAGE_ENUM),
                )?;
            }
            check_tags(body, action)?;
            check_regions(body, "ReplicationRegions", false)?;
        }
        "GetKey" | "RestoreKey" | "StartKeyUsage" | "StopKeyUsage" => {
            require_fields(action, body, &["KeyIdentifier"])?;
            check_key_identifier(&body["KeyIdentifier"], &format!("{action}.KeyIdentifier"))?;
        }
        "DeleteKey" => {
            require_fields(action, body, &["KeyIdentifier"])?;
            check_key_identifier(&body["KeyIdentifier"], &format!("{action}.KeyIdentifier"))?;
            if let Some(days) = body.get("DeleteKeyInDays").filter(|v| !v.is_null()) {
                check_integer(days, &format!("{action}.DeleteKeyInDays"), 3, 180)?;
            }
        }
        "ListKeys" => {
            if let Some(state) = body.get("KeyState").filter(|v| !v.is_null()) {
                check_string(
                    state,
                    &format!("{action}.KeyState"),
                    None,
                    None,
                    None,
                    Some(&KEY_STATE_ENUM),
                )?;
            }
            check_max_results(body, action)?;
            check_next_token(body, action)?;
        }
        "CreateAlias" | "UpdateAlias" => {
            require_fields(action, body, &["AliasName"])?;
            check_alias_name(&body["AliasName"], &format!("{action}.AliasName"))?;
            check_member_string(body, action, "KeyArn", check_key_arn)?;
        }
        "GetAlias" | "DeleteAlias" => {
            require_fields(action, body, &["AliasName"])?;
            check_alias_name(&body["AliasName"], &format!("{action}.AliasName"))?;
        }
        "ListAliases" => {
            check_member_string(body, action, "KeyArn", check_key_arn)?;
            check_max_results(body, action)?;
            check_next_token(body, action)?;
        }
        "TagResource" => {
            require_fields(action, body, &["ResourceArn", "Tags"])?;
            check_key_arn(&body["ResourceArn"], &format!("{action}.ResourceArn"))?;
            check_tags(body, action)?;
        }
        "UntagResource" => {
            require_fields(action, body, &["ResourceArn", "TagKeys"])?;
            check_key_arn(&body["ResourceArn"], &format!("{action}.ResourceArn"))?;
            let keys = body["TagKeys"].as_array();
            let Some(keys) = keys else {
                return Err(type_error(&format!("{action}.TagKeys"), "list"));
            };
            if keys.len() > 200 {
                return Err(shape_error(
                    &format!("{action}.TagKeys"),
                    "Member must have length less than or equal to 200",
                ));
            }
            for key in keys {
                check_string(
                    key,
                    &format!("{action}.TagKeys[]"),
                    Some(1),
                    Some(128),
                    None,
                    None,
                )?;
            }
        }
        "ListTagsForResource" => {
            require_fields(action, body, &["ResourceArn"])?;
            check_key_arn(&body["ResourceArn"], &format!("{action}.ResourceArn"))?;
            check_max_results(body, action)?;
            check_next_token(body, action)?;
        }
        "PutResourcePolicy" => {
            require_fields(action, body, &["ResourceArn", "Policy"])?;
            check_key_arn(&body["ResourceArn"], &format!("{action}.ResourceArn"))?;
            check_string(
                &body["Policy"],
                &format!("{action}.Policy"),
                Some(1),
                Some(20480),
                Some((
                    "[\\u0009\\u000A\\u000D\\u0020-\\u00FF]+",
                    valid_resource_policy_text,
                )),
                None,
            )?;
        }
        "GetResourcePolicy" | "DeleteResourcePolicy" => {
            require_fields(action, body, &["ResourceArn"])?;
            check_key_arn(&body["ResourceArn"], &format!("{action}.ResourceArn"))?;
        }
        "ExportKey" => {
            require_fields(action, body, &["KeyMaterial", "ExportKeyIdentifier"])?;
            check_key_identifier(
                &body["ExportKeyIdentifier"],
                &format!("{action}.ExportKeyIdentifier"),
            )?;
            check_material(body, action, &EXPORT_UNION, false)?;
            if let Some(attributes) = body.get("ExportAttributes").filter(|v| !v.is_null()) {
                if !attributes.is_object() {
                    return Err(type_error(
                        &format!("{action}.ExportAttributes"),
                        "structure",
                    ));
                }
                if let Some(value) = attributes
                    .get("KeyCheckValueAlgorithm")
                    .filter(|v| !v.is_null())
                {
                    check_string(
                        value,
                        &format!("{action}.ExportAttributes.KeyCheckValueAlgorithm"),
                        None,
                        None,
                        None,
                        Some(&KEY_CHECK_VALUE_ALGORITHM_ENUM),
                    )?;
                }
                if let Some(initial) = attributes
                    .get("ExportDukptInitialKey")
                    .filter(|v| !v.is_null())
                {
                    if !initial.is_object() {
                        return Err(type_error(
                            &format!("{action}.ExportAttributes.ExportDukptInitialKey"),
                            "structure",
                        ));
                    }
                    require_fields(
                        &format!("{action}.ExportAttributes.ExportDukptInitialKey"),
                        initial,
                        &["KeySerialNumber"],
                    )?;
                    check_string(
                        &initial["KeySerialNumber"],
                        &format!(
                            "{action}.ExportAttributes.ExportDukptInitialKey.KeySerialNumber"
                        ),
                        Some(20),
                        Some(24),
                        Some(("[0-9A-F]{20}$|^[0-9A-F]{24}", valid_hex_serial)),
                        None,
                    )?;
                }
            }
        }
        "ImportKey" => {
            require_fields(action, body, &["KeyMaterial"])?;
            check_material(body, action, &IMPORT_UNION, true)?;
            if let Some(value) = body
                .get("KeyCheckValueAlgorithm")
                .filter(|v| !v.is_null())
            {
                check_string(
                    value,
                    &format!("{action}.KeyCheckValueAlgorithm"),
                    None,
                    None,
                    None,
                    Some(&KEY_CHECK_VALUE_ALGORITHM_ENUM),
                )?;
            }
            if let Some(enabled) = body.get("Enabled").filter(|v| !v.is_null()) {
                check_boolean(enabled, &format!("{action}.Enabled"))?;
            }
            check_tags(body, action)?;
            check_regions(body, "ReplicationRegions", false)?;
            if let Some(value) = body.get("RequesterComment").filter(|v| !v.is_null()) {
                check_string(
                    value,
                    &format!("{action}.RequesterComment"),
                    Some(0),
                    Some(200),
                    None,
                    None,
                )?;
            }
        }
        "GetPublicKeyCertificate" => {
            require_fields(action, body, &["KeyIdentifier"])?;
            check_key_identifier(&body["KeyIdentifier"], &format!("{action}.KeyIdentifier"))?;
        }
        "GetParametersForImport" => {
            require_fields(action, body, &["KeyMaterialType", "WrappingKeyAlgorithm"])?;
            check_string(
                &body["KeyMaterialType"],
                &format!("{action}.KeyMaterialType"),
                None,
                None,
                None,
                Some(&KEY_MATERIAL_TYPE_ENUM),
            )?;
            check_string(
                &body["WrappingKeyAlgorithm"],
                &format!("{action}.WrappingKeyAlgorithm"),
                None,
                None,
                None,
                Some(&KEY_ALGORITHM_ENUM),
            )?;
            if let Some(reuse) = body.get("ReuseLastGeneratedToken").filter(|v| !v.is_null()) {
                check_boolean(reuse, &format!("{action}.ReuseLastGeneratedToken"))?;
            }
        }
        "GetParametersForExport" => {
            require_fields(action, body, &["KeyMaterialType", "SigningKeyAlgorithm"])?;
            check_string(
                &body["KeyMaterialType"],
                &format!("{action}.KeyMaterialType"),
                None,
                None,
                None,
                Some(&KEY_MATERIAL_TYPE_ENUM),
            )?;
            check_string(
                &body["SigningKeyAlgorithm"],
                &format!("{action}.SigningKeyAlgorithm"),
                None,
                None,
                None,
                Some(&KEY_ALGORITHM_ENUM),
            )?;
            if let Some(reuse) = body.get("ReuseLastGeneratedToken").filter(|v| !v.is_null()) {
                check_boolean(reuse, &format!("{action}.ReuseLastGeneratedToken"))?;
            }
        }
        "GetCertificateSigningRequest" => {
            require_fields(
                action,
                body,
                &["KeyIdentifier", "SigningAlgorithm", "CertificateSubject"],
            )?;
            check_key_identifier(&body["KeyIdentifier"], &format!("{action}.KeyIdentifier"))?;
            check_string(
                &body["SigningAlgorithm"],
                &format!("{action}.SigningAlgorithm"),
                None,
                None,
                None,
                Some(&SIGNING_ALGORITHM_ENUM),
            )?;
            check_certificate_subject(&body["CertificateSubject"], action)?;
        }
        "AddKeyReplicationRegions" | "RemoveKeyReplicationRegions" => {
            require_fields(action, body, &["KeyIdentifier", "ReplicationRegions"])?;
            check_key_identifier(&body["KeyIdentifier"], &format!("{action}.KeyIdentifier"))?;
            check_regions(body, "ReplicationRegions", true)?;
        }
        "EnableDefaultKeyReplicationRegions" | "DisableDefaultKeyReplicationRegions" => {
            require_fields(action, body, &["ReplicationRegions"])?;
            check_regions(body, "ReplicationRegions", true)?;
        }
        "AssociateMpaTeam" => {
            require_fields(action, body, &["Action", "MpaTeamArn"])?;
            check_string(
                &body["Action"],
                &format!("{action}.Action"),
                None,
                None,
                None,
                Some(&MPA_OPERATION_ENUM),
            )?;
            check_string(
                &body["MpaTeamArn"],
                &format!("{action}.MpaTeamArn"),
                Some(20),
                Some(2048),
                Some((
                    "arn:aws(-[^:]+)?:mpa:[a-z0-9-]{1,20}:[0-9]{12}:approval-team/[a-zA-Z0-9._-]+",
                    valid_mpa_team_arn,
                )),
                None,
            )?;
            if let Some(value) = body.get("RequesterComment").filter(|v| !v.is_null()) {
                check_string(
                    value,
                    &format!("{action}.RequesterComment"),
                    Some(0),
                    Some(200),
                    None,
                    None,
                )?;
            }
        }
        "GetMpaTeamAssociation" | "DisassociateMpaTeam" => {
            require_fields(action, body, &["Action"])?;
            check_string(
                &body["Action"],
                &format!("{action}.Action"),
                None,
                None,
                None,
                Some(&MPA_OPERATION_ENUM),
            )?;
            if let Some(value) = body.get("RequesterComment").filter(|v| !v.is_null()) {
                check_string(
                    value,
                    &format!("{action}.RequesterComment"),
                    Some(0),
                    Some(200),
                    None,
                    None,
                )?;
            }
        }
        "GetDefaultKeyReplicationRegions" => {}
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Runtime helpers
// ---------------------------------------------------------------------------

fn storage_key(region_name: &str, key_id: &str) -> String {
    format!("{region_name}\u{0}{key_id}")
}

fn alias_key(alias_name: &str, region_name: &str) -> String {
    format!("{region_name}\u{0}{alias_name}")
}

fn default_regions_key(region_name: &str) -> String {
    format!("{DEFAULT_REGIONS_KEY}:{region_name}")
}

fn find_key_record(
    state: &PaymentCryptographyState,
    region_name: &str,
    key_id: &str,
) -> Option<KeyRecord> {
    state
        .keys
        .get(&storage_key(region_name, key_id))
        .map(|entry| entry.value().clone())
}

fn store_key(state: &PaymentCryptographyState, key: KeyRecord) {
    state
        .keys
        .insert(storage_key(&key.region, &key.key_id), key);
}

fn find_alias(
    state: &PaymentCryptographyState,
    region_name: &str,
    alias_name: &str,
) -> Option<AliasRecord> {
    state
        .aliases
        .get(&alias_key(alias_name, region_name))
        .map(|entry| entry.value().clone())
}

fn alias_arn(region_name: &str, name: &str) -> String {
    let alias = name.strip_prefix("alias/").unwrap_or(name);
    format!(
        "arn:aws:{SERVICE}:{region_name}:{}:alias/{alias}",
        account_id()
    )
}

fn key_of_alias(state: &PaymentCryptographyState, region_name: &str, alias_name: &str) -> Option<KeyRecord> {
    let alias = find_alias(state, region_name, alias_name)?;
    let key_id = alias.key_id.as_deref().filter(|id| !id.is_empty())?;
    find_key_record(state, region_name, key_id)
}

fn looks_like_arn(value: &str) -> bool {
    value.starts_with("arn:")
}

fn find_key(state: &PaymentCryptographyState, region_name: &str, identifier: &str) -> Option<KeyRecord> {
    if identifier.is_empty() {
        return None;
    }
    if identifier.starts_with("alias/") {
        return key_of_alias(state, region_name, identifier);
    }
    if looks_like_arn(identifier) {
        let parts: Vec<&str> = identifier.splitn(6, ':').collect();
        if parts.len() == 6 && parts[0] == "arn" && parts[2] == SERVICE {
            let resource = parts[5];
            if let Some(rest) = resource.strip_prefix("alias/") {
                let name = format!("alias/{rest}");
                if identifier != alias_arn(region_name, &name) {
                    return None;
                }
                return key_of_alias(state, region_name, &name);
            }
            return state
                .keys
                .iter()
                .filter(|entry| {
                    let key = entry.value();
                    key.arn == identifier && key.region == region_name
                })
                .map(|entry| entry.value().clone())
                .next();
        }
        return None;
    }
    find_key_record(state, region_name, identifier)
        .filter(|key| key.region == region_name)
}

fn require_key(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
    member: &str,
) -> Result<KeyRecord, LawsError> {
    let identifier = opt_text(body, member).unwrap_or_default();
    if identifier.is_empty() {
        return Err(validation(format!("{member} is required")));
    }
    find_key(state, region_name, &identifier).ok_or_else(|| key_not_found(&identifier, 400))
}

fn live_key(
    state: &PaymentCryptographyState,
    key: &KeyRecord,
) -> Result<KeyRecord, LawsError> {
    find_key_record(state, &key.region, &key.key_id).ok_or_else(|| {
        not_found(format!("Key {} is not found", key.arn))
    })
}

fn require_not_replica(key: &KeyRecord, what: &str) -> Result<(), LawsError> {
    if key.multi_region_key_type.as_deref() == Some("REPLICA") {
        return Err(validation(format!(
            "the key {} is a replica of a key in {}, and {what}",
            key.arn,
            key.primary_region.as_deref().unwrap_or("")
        )));
    }
    Ok(())
}

fn require_not_pending_deletion(key: &KeyRecord, what: &str) -> Result<(), LawsError> {
    if key.key_state == "DELETE_PENDING" {
        return Err(conflict(format!(
            "the key {} is pending deletion, and {what}",
            key.arn
        )));
    }
    Ok(())
}

fn require_pending_deletion(key: &KeyRecord, what: &str) -> Result<(), LawsError> {
    if key.key_state != "DELETE_PENDING" {
        return Err(conflict(format!(
            "the key {} is not pending deletion, and {what}",
            key.arn
        )));
    }
    Ok(())
}

fn refresh_replicas(state: &PaymentCryptographyState, primary: &KeyRecord) {
    for target in &primary.replication_regions {
        let Some(mut replica) = find_key_record(state, target, &primary.key_id) else {
            continue;
        };
        replica.tags = primary.tags.clone();
        replica.key_state = primary.key_state.clone();
        replica.enabled = primary.enabled;
        replica.usage_start_timestamp = primary.usage_start_timestamp;
        replica.usage_stop_timestamp = primary.usage_stop_timestamp;
        replica.delete_pending_timestamp = primary.delete_pending_timestamp;
        replica.delete_timestamp = primary.delete_timestamp;
        replica.using_default_replication_regions = primary.using_default_replication_regions;
        replica.primary_region = primary.primary_region.clone();
        replica.replication_regions = primary.replication_regions.clone();
        store_key(state, replica);
    }
}

fn replica_of(primary: &KeyRecord, target: &str) -> KeyRecord {
    KeyRecord {
        key_id: primary.key_id.clone(),
        arn: format!(
            "arn:aws:{SERVICE}:{target}:{}:key/{}",
            account_id(),
            primary.key_id
        ),
        region: target.to_owned(),
        key_algorithm: primary.key_algorithm.clone(),
        key_class: primary.key_class.clone(),
        key_usage: primary.key_usage.clone(),
        derive_key_usage: primary.derive_key_usage.clone(),
        key_modes_of_use: primary.key_modes_of_use.clone(),
        key_origin: primary.key_origin.clone(),
        key_check_value: primary.key_check_value.clone(),
        key_check_value_algorithm: primary.key_check_value_algorithm.clone(),
        key_state: primary.key_state.clone(),
        exportable: primary.exportable,
        enabled: primary.enabled,
        create_timestamp: primary.create_timestamp,
        usage_start_timestamp: primary.usage_start_timestamp,
        usage_stop_timestamp: primary.usage_stop_timestamp,
        delete_pending_timestamp: primary.delete_pending_timestamp,
        delete_timestamp: primary.delete_timestamp,
        tags: primary.tags.clone(),
        resource_policy: None,
        primary_region: primary.primary_region.clone(),
        replication_regions: primary.replication_regions.clone(),
        multi_region_key_type: Some("REPLICA".to_owned()),
        using_default_replication_regions: primary.using_default_replication_regions,
    }
}

fn default_replication_regions(state: &PaymentCryptographyState, region_name: &str) -> Vec<String> {
    state
        .settings
        .get(&default_regions_key(region_name))
        .map(|entry| entry.value().clone())
        .unwrap_or_default()
}

fn require_known_regions(regions: &[String]) -> Result<(), LawsError> {
    for region_name in regions {
        if !valid_region_pattern(region_name) {
            return Err(validation(format!(
                "the region {region_name} is not a region this service serves"
            )));
        }
    }
    Ok(())
}

fn require_replication_regions(regions: &[String]) -> Result<(), LawsError> {
    require_known_regions(regions)
}

fn require_other_region(
    region_name: &str,
    regions: &[String],
    what: &str,
) -> Result<(), LawsError> {
    if regions.iter().any(|r| r == region_name) {
        return Err(validation(format!(
            "the region {region_name} is the region of the request, and it is not a region to {what}"
        )));
    }
    Ok(())
}

fn require_exportable(exportable: bool, targets: &[String]) -> Result<(), LawsError> {
    if !targets.is_empty() && !exportable {
        return Err(validation(
            "a key that is replicated has to be exportable, and this one is not",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Output shapes
// ---------------------------------------------------------------------------

fn answered_modes(key: &KeyRecord) -> serde_json::Map<String, Value> {
    let mut modes = serde_json::Map::new();
    for mode in MODES_OF_USE {
        modes.insert(
            mode.to_owned(),
            json!(key.key_modes_of_use.get(mode).copied().unwrap_or(false)),
        );
    }
    modes
}

fn key_attributes_node(key: &KeyRecord) -> Value {
    json!({
        "KeyAlgorithm": key.key_algorithm,
        "KeyClass": key.key_class,
        "KeyUsage": key.key_usage,
        "KeyModesOfUse": Value::Object(answered_modes(key)),
    })
}

fn key_object(key: &KeyRecord) -> Value {
    let mut out = serde_json::Map::new();
    out.insert("KeyArn".to_owned(), json!(key.arn));
    out.insert("KeyAttributes".to_owned(), key_attributes_node(key));
    if !key.derive_key_usage.is_empty() {
        out.insert("DeriveKeyUsage".to_owned(), json!(key.derive_key_usage));
    }
    out.insert("KeyCheckValue".to_owned(), json!(key.key_check_value));
    out.insert(
        "KeyCheckValueAlgorithm".to_owned(),
        json!(key.key_check_value_algorithm),
    );
    out.insert("KeyState".to_owned(), json!(key.key_state));
    out.insert("KeyOrigin".to_owned(), json!(key.key_origin));
    out.insert("Enabled".to_owned(), json!(key.enabled));
    out.insert("Exportable".to_owned(), json!(key.exportable));
    out.insert("CreateTimestamp".to_owned(), json!(key.create_timestamp));
    out.insert(
        "UsageStartTimestamp".to_owned(),
        json!(key.usage_start_timestamp),
    );
    if key.usage_stop_timestamp > 0 {
        out.insert(
            "UsageStopTimestamp".to_owned(),
            json!(key.usage_stop_timestamp),
        );
    }
    if key.delete_pending_timestamp > 0 {
        out.insert(
            "DeletePendingTimestamp".to_owned(),
            json!(key.delete_pending_timestamp),
        );
    }
    if key.delete_timestamp > 0 {
        out.insert("DeleteTimestamp".to_owned(), json!(key.delete_timestamp));
    }
    if let Some(key_type) = &key.multi_region_key_type {
        out.insert("MultiRegionKeyType".to_owned(), json!(key_type));
        out.insert(
            "PrimaryRegion".to_owned(),
            json!(key.primary_region.clone().unwrap_or_default()),
        );
        if key_type == "PRIMARY" {
            let mut status = serde_json::Map::new();
            for target in &key.replication_regions {
                status.insert(target.clone(), json!({ "Status": "SYNCHRONIZED" }));
            }
            out.insert("ReplicationStatus".to_owned(), Value::Object(status));
            out.insert(
                "UsingDefaultReplicationRegions".to_owned(),
                json!(key.using_default_replication_regions),
            );
        }
    }
    Value::Object(out)
}

fn key_summary(key: &KeyRecord) -> Value {
    let mut out = serde_json::Map::new();
    out.insert("KeyArn".to_owned(), json!(key.arn));
    out.insert("KeyState".to_owned(), json!(key.key_state));
    out.insert("KeyAttributes".to_owned(), key_attributes_node(key));
    out.insert("KeyCheckValue".to_owned(), json!(key.key_check_value));
    out.insert("Enabled".to_owned(), json!(key.enabled));
    out.insert("Exportable".to_owned(), json!(key.exportable));
    if let Some(key_type) = &key.multi_region_key_type {
        out.insert("MultiRegionKeyType".to_owned(), json!(key_type));
        out.insert(
            "PrimaryRegion".to_owned(),
            json!(key.primary_region.clone().unwrap_or_default()),
        );
    }
    Value::Object(out)
}

fn alias_object(alias: &AliasRecord) -> Value {
    let mut out = serde_json::Map::new();
    out.insert("AliasName".to_owned(), json!(alias.alias_name));
    if let Some(key_arn) = &alias.key_arn {
        out.insert("KeyArn".to_owned(), json!(key_arn));
    }
    Value::Object(out)
}

fn mpa_association_object(association: &MpaTeamAssociation) -> Value {
    json!({
        "Action": association.action,
        "MpaTeamArn": association.mpa_team_arn,
        "AssociationState": association.association_state,
    })
}

// ---------------------------------------------------------------------------
// Pagination
// ---------------------------------------------------------------------------

fn parse_max_results(body: &Value) -> Result<Option<usize>, LawsError> {
    match body.get("MaxResults") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let Some(number) = value.as_i64() else {
                return Err(validation("MaxResults must be an integer."));
            };
            if !(1..=MAX_RESULTS as i64).contains(&number) {
                return Err(validation(format!(
                    "maxResults must be between 1 and {MAX_RESULTS}"
                )));
            }
            Ok(Some(number as usize))
        }
    }
}

fn parse_next_token(body: &Value) -> Result<Option<String>, LawsError> {
    match body.get("NextToken") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(token)) => Ok(Some(token.clone())),
        Some(_) => Err(validation("NextToken must be a string.")),
    }
}

fn paginate_cursor<T: Clone>(
    items: Vec<T>,
    cursor_of: impl Fn(&T) -> String,
    max_results: Option<usize>,
    next_token: Option<&str>,
    default_size: usize,
) -> Result<(Vec<T>, Option<String>), LawsError> {
    let mut sorted = items;
    sorted.sort_by(|a, b| cursor_of(a).cmp(&cursor_of(b)));
    let after = match next_token {
        None => None,
        Some(token) if token.is_empty() => None,
        Some(token) => {
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(token)
                .map_err(|_| validation("Invalid nextToken."))?;
            Some(
                String::from_utf8(decoded)
                    .map_err(|_| validation("Invalid nextToken."))?,
            )
        }
    };
    let limit = max_results.unwrap_or(default_size);
    let start = match &after {
        None => 0,
        Some(after) => sorted
            .iter()
            .position(|item| cursor_of(item).as_str() > after.as_str())
            .unwrap_or(sorted.len()),
    };
    let end = (start + limit).min(sorted.len());
    let page: Vec<T> = sorted[start..end].to_vec();
    let next = if limit < sorted.len() - start && !page.is_empty() {
        let last = page.last().expect("non-empty");
        Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(cursor_of(last).as_bytes()),
        )
    } else {
        None
    };
    Ok((page, next))
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

struct NewKeyParts {
    attributes: Value,
    modes: BTreeMap<String, bool>,
    exportable: bool,
    enabled: bool,
    tags: Tags,
    derive_key_usage: String,
}

fn make_key(
    state: &PaymentCryptographyState,
    region_name: &str,
    parts: NewKeyParts,
) -> Result<KeyRecord, LawsError> {
    let attributes = &parts.attributes;
    let algorithm_name = opt_text(attributes, "KeyAlgorithm").unwrap_or_else(|| "AES_256".to_owned());
    let key_class = opt_text(attributes, "KeyClass").unwrap_or_else(|| SYMMETRIC_CLASS.to_owned());
    let Some(algorithm) = Algorithm::from_name(&algorithm_name) else {
        return Err(validation(format!(
            "KeyAlgorithm '{algorithm_name}' is not supported, this service makes {} keys",
            supported_all()
        )));
    };
    if key_class != SYMMETRIC_CLASS && key_class != ASYMMETRIC_CLASS && key_class != PUBLIC_KEY_CLASS
    {
        return Err(validation(format!(
            "KeyClass '{key_class}' is not supported, this service makes {SYMMETRIC_CLASS}, {ASYMMETRIC_CLASS} and {PUBLIC_KEY_CLASS} keys"
        )));
    }
    if algorithm.symmetric() && key_class != SYMMETRIC_CLASS {
        return Err(validation(format!(
            "KeyAlgorithm '{algorithm_name}' is a symmetric algorithm, so the key is a {SYMMETRIC_CLASS} and not a {key_class}"
        )));
    }
    if !algorithm.symmetric() && key_class == SYMMETRIC_CLASS {
        return Err(validation(format!(
            "KeyAlgorithm '{algorithm_name}' is an asymmetric algorithm, so the key is a {ASYMMETRIC_CLASS} or a {PUBLIC_KEY_CLASS} and not a {SYMMETRIC_CLASS}"
        )));
    }
    let Some(usage) = opt_text(attributes, "KeyUsage").filter(|usage| !usage.trim().is_empty())
    else {
        return Err(validation("KeyUsage is required"));
    };
    if !ALLOWED_KEY_USAGES.contains(&usage.as_str()) {
        return Err(validation(format!(
            "KeyUsage '{usage}' is not supported, this service makes keys of usage [{}]",
            ALLOWED_KEY_USAGES.join(", ")
        )));
    }
    if let Some(refusal) = Algorithm::refusal(&usage, algorithm) {
        return Err(validation(refusal));
    }

    let now = now_seconds();
    let key_id = uuid::Uuid::new_v4().simple().to_string();
    let key = KeyRecord {
        key_id: key_id.clone(),
        arn: format!(
            "arn:aws:{SERVICE}:{region_name}:{}:key/{key_id}",
            account_id()
        ),
        region: region_name.to_owned(),
        key_algorithm: algorithm.name().to_owned(),
        key_class,
        key_usage: usage,
        derive_key_usage: parts.derive_key_usage,
        key_modes_of_use: parts.modes,
        key_origin: ORIGIN_SERVICE.to_owned(),
        key_check_value: "000000".to_owned(),
        key_check_value_algorithm: algorithm.check_value_algorithm().to_owned(),
        key_state: "CREATE_COMPLETE".to_owned(),
        exportable: parts.exportable,
        enabled: parts.enabled,
        create_timestamp: now,
        usage_start_timestamp: now,
        usage_stop_timestamp: 0,
        delete_pending_timestamp: 0,
        delete_timestamp: 0,
        tags: parts.tags,
        resource_policy: None,
        primary_region: None,
        replication_regions: Vec::new(),
        multi_region_key_type: None,
        using_default_replication_regions: false,
    };
    store_key(state, key.clone());
    Ok(key)
}

fn replicate(
    state: &PaymentCryptographyState,
    mut primary: KeyRecord,
    targets: HashSet<String>,
    using_defaults: bool,
) -> KeyRecord {
    if targets.is_empty() {
        return primary;
    }
    let sorted: Vec<String> = {
        let mut list: Vec<String> = targets.into_iter().collect();
        list.sort();
        list
    };
    primary.primary_region = Some(primary.region.clone());
    primary.multi_region_key_type = Some("PRIMARY".to_owned());
    primary.replication_regions = sorted.clone();
    primary.using_default_replication_regions = using_defaults;
    store_key(state, primary.clone());
    for target in &sorted {
        let replica = replica_of(&primary, target);
        store_key(state, replica);
    }
    primary
}

fn create_key(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let attributes = body["KeyAttributes"].clone();
    let algorithm_name =
        opt_text(&attributes, "KeyAlgorithm").unwrap_or_else(|| "AES_256".to_owned());
    if has_non_null(body, "KeyCheckValueAlgorithm") {
        let wanted = as_text(&body["KeyCheckValueAlgorithm"]);
        let algorithm = Algorithm::from_name(&algorithm_name);
        if let Some(algorithm) = algorithm {
            let expected = algorithm.check_value_algorithm();
            if expected != wanted {
                return Err(validation(format!(
                    "KeyCheckValueAlgorithm must be {expected} for a {algorithm_name} key"
                )));
            }
        }
    }
    let enabled = if body.get("Enabled").is_some() {
        as_bool(body.get("Enabled"), true)
    } else {
        true
    };
    let exportable = as_bool(body.get("Exportable"), false);
    let derive_key_usage = opt_text(body, "DeriveKeyUsage").unwrap_or_default();
    let tags = parse_tags(body);
    let modes = parse_modes(body);
    let replication_regions = strings_of(body, "ReplicationRegions");

    let named = !replication_regions.is_empty();
    let mut targets: HashSet<String> = HashSet::new();
    if named {
        require_other_region(region_name, &replication_regions, "replicate to")?;
        targets.extend(replication_regions.iter().cloned());
    } else {
        targets.extend(default_replication_regions(state, region_name));
        targets.remove(region_name);
    }
    let target_list: Vec<String> = targets.iter().cloned().collect();
    require_replication_regions(&target_list)?;
    require_exportable(exportable, &target_list)?;
    let primary = make_key(
        state,
        region_name,
        NewKeyParts {
            attributes,
            modes,
            exportable,
            enabled,
            tags,
            derive_key_usage,
        },
    )?;
    let primary = replicate(state, primary, targets, !named);
    Ok(json!({ "Key": key_object(&primary) }))
}

fn parse_modes(body: &Value) -> BTreeMap<String, bool> {
    let mut modes = BTreeMap::new();
    if let Some(object) = body["KeyAttributes"].get("KeyModesOfUse").and_then(Value::as_object) {
        for (key, value) in object {
            if MODES_OF_USE.contains(&key.as_str()) {
                modes.insert(key.clone(), as_bool(Some(value), false));
            }
        }
    }
    modes
}

fn parse_tags(body: &Value) -> Tags {
    let mut tags = Tags::new();
    if let Some(items) = body.get("Tags").and_then(Value::as_array) {
        for item in items {
            let key = item.get("Key").map(as_text).unwrap_or_default();
            if key.is_empty() {
                continue;
            }
            let value = item.get("Value").map(as_text).unwrap_or_default();
            tags.insert(key, value);
        }
    }
    tags
}

fn get_key(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = require_key(state, region_name, body, "KeyIdentifier")?;
    Ok(json!({ "Key": key_object(&key) }))
}

fn list_keys(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let state_filter = opt_text(body, "KeyState");
    let max_results = parse_max_results(body)?;
    let next_token = parse_next_token(body)?;
    let keys: Vec<KeyRecord> = state
        .keys
        .iter()
        .map(|entry| entry.value().clone())
        .filter(|key| key.region == region_name)
        .filter(|key| state_filter.as_deref().is_none_or(|wanted| wanted == key.key_state))
        .collect();
    let (page, next) = paginate_cursor(
        keys,
        |key| key.arn.clone(),
        max_results,
        next_token.as_deref(),
        DEFAULT_PAGE_SIZE,
    )?;
    let summaries: Vec<Value> = page.iter().map(key_summary).collect();
    let mut response = json!({ "Keys": summaries });
    if let Some(next) = next {
        response["NextToken"] = json!(next);
    }
    Ok(response)
}

fn delete_key(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = require_key(state, region_name, body, "KeyIdentifier")?;
    let days = match body.get("DeleteKeyInDays").filter(|v| !v.is_null()) {
        Some(value) => value.as_i64().unwrap_or(0),
        None => 7,
    };
    let mut current = live_key(state, &key)?;
    require_not_replica(&current, "only the primary may be deleted")?;
    require_not_pending_deletion(&current, "it cannot be deleted again")?;
    let now = now_seconds();
    current.key_state = "DELETE_PENDING".to_owned();
    current.enabled = false;
    current.delete_pending_timestamp = now + days * 86_400;
    current.delete_timestamp = 0;
    store_key(state, current.clone());
    refresh_replicas(state, &current);
    Ok(json!({ "Key": key_object(&current) }))
}

fn restore_key(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = require_key(state, region_name, body, "KeyIdentifier")?;
    let mut current = live_key(state, &key)?;
    require_not_replica(&current, "only the primary may be restored")?;
    require_pending_deletion(&current, "it cannot be restored")?;
    current.key_state = "CREATE_COMPLETE".to_owned();
    current.delete_pending_timestamp = 0;
    current.delete_timestamp = 0;
    store_key(state, current.clone());
    refresh_replicas(state, &current);
    Ok(json!({ "Key": key_object(&current) }))
}

fn start_key_usage(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = require_key(state, region_name, body, "KeyIdentifier")?;
    let mut current = live_key(state, &key)?;
    require_not_replica(&current, "a replica is read-only")?;
    require_not_pending_deletion(&current, "its use cannot be started")?;
    if !current.enabled {
        current.enabled = true;
        current.usage_start_timestamp = now_seconds();
        current.usage_stop_timestamp = 0;
        store_key(state, current.clone());
        refresh_replicas(state, &current);
    }
    Ok(json!({ "Key": key_object(&current) }))
}

fn stop_key_usage(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = require_key(state, region_name, body, "KeyIdentifier")?;
    let mut current = live_key(state, &key)?;
    require_not_replica(&current, "a replica is read-only")?;
    require_not_pending_deletion(&current, "its use cannot be stopped")?;
    if current.enabled {
        current.enabled = false;
        current.usage_stop_timestamp = now_seconds();
        store_key(state, current.clone());
        refresh_replicas(state, &current);
    }
    Ok(json!({ "Key": key_object(&current) }))
}

// ---------------------------------------------------------------------------
// Aliases
// ---------------------------------------------------------------------------

fn create_alias(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let alias_name = opt_text(body, "AliasName").unwrap_or_default();
    if !has_non_null(body, "KeyArn") {
        return Err(validation("You can't create an alias without a key."));
    }
    let key = require_key(state, region_name, body, "KeyArn")?;
    let current = live_key(state, &key)?;
    if find_alias(state, &current.region, &alias_name).is_some() {
        return Err(conflict(format!("Alias {alias_name} already exists")));
    }
    let alias = AliasRecord {
        alias_name: alias_name.clone(),
        region: current.region.clone(),
        key_arn: Some(current.arn.clone()),
        key_id: Some(current.key_id.clone()),
    };
    state
        .aliases
        .insert(alias_key(&alias_name, &current.region), alias.clone());
    Ok(json!({ "Alias": alias_object(&alias) }))
}

fn get_alias(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let alias_name = opt_text(body, "AliasName").unwrap_or_default();
    let alias = find_alias(state, region_name, &alias_name)
        .ok_or_else(|| alias_not_found(&alias_name))?;
    Ok(json!({ "Alias": alias_object(&alias) }))
}

fn list_aliases(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key_arn = opt_text(body, "KeyArn");
    let max_results = parse_max_results(body)?;
    let next_token = parse_next_token(body)?;
    let aliases: Vec<AliasRecord> = state
        .aliases
        .iter()
        .map(|entry| entry.value().clone())
        .filter(|alias| alias.region == region_name)
        .filter(|alias| key_arn.as_deref().is_none_or(|wanted| alias.key_arn.as_deref() == Some(wanted)))
        .collect();
    let (page, next) = paginate_cursor(
        aliases,
        |alias| alias.alias_name.clone(),
        max_results,
        next_token.as_deref(),
        DEFAULT_PAGE_SIZE,
    )?;
    let objects: Vec<Value> = page.iter().map(alias_object).collect();
    let mut response = json!({ "Aliases": objects });
    if let Some(next) = next {
        response["NextToken"] = json!(next);
    }
    Ok(response)
}

fn update_alias(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let alias_name = opt_text(body, "AliasName").unwrap_or_default();
    if !has_non_null(body, "KeyArn") {
        let mut existing = find_alias(state, region_name, &alias_name)
            .ok_or_else(|| alias_not_found(&alias_name))?;
        existing.key_arn = None;
        existing.key_id = None;
        state
            .aliases
            .insert(alias_key(&alias_name, &existing.region), existing.clone());
        return Ok(json!({ "Alias": alias_object(&existing) }));
    }
    let key = require_key(state, region_name, body, "KeyArn")?;
    let current = live_key(state, &key)?;
    let mut existing = find_alias(state, &current.region, &alias_name)
        .ok_or_else(|| alias_not_found(&alias_name))?;
    existing.key_arn = Some(current.arn.clone());
    existing.key_id = Some(current.key_id.clone());
    state
        .aliases
        .insert(alias_key(&alias_name, &existing.region), existing.clone());
    Ok(json!({ "Alias": alias_object(&existing) }))
}

fn delete_alias(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let alias_name = opt_text(body, "AliasName").unwrap_or_default();
    if find_alias(state, region_name, &alias_name).is_none() {
        return Err(alias_not_found(&alias_name));
    }
    state
        .aliases
        .remove(&alias_key(&alias_name, region_name));
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

fn tag_resource(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = require_key(state, region_name, body, "ResourceArn")?;
    let incoming = parse_tags(body);
    let mut current = live_key(state, &key)?;
    require_not_replica(&current, "a replica is read-only")?;
    current.tags.extend(incoming);
    store_key(state, current.clone());
    refresh_replicas(state, &current);
    Ok(json!({}))
}

fn untag_resource(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = require_key(state, region_name, body, "ResourceArn")?;
    let names = strings_of(body, "TagKeys");
    let mut current = live_key(state, &key)?;
    require_not_replica(&current, "a replica is read-only")?;
    current.tags.retain(|key, _| !names.contains(key));
    store_key(state, current.clone());
    refresh_replicas(state, &current);
    Ok(json!({}))
}

fn list_tags_for_resource(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = require_key(state, region_name, body, "ResourceArn")?;
    let max_results = parse_max_results(body)?;
    let next_token = parse_next_token(body)?;
    let entries: Vec<(String, String)> = key
        .tags
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let (page, next) = paginate_cursor(
        entries,
        |entry| entry.0.clone(),
        max_results,
        next_token.as_deref(),
        DEFAULT_PAGE_SIZE,
    )?;
    let tags: Vec<Value> = page
        .iter()
        .map(|(key, value)| json!({ "Key": key, "Value": value }))
        .collect();
    let mut response = json!({ "Tags": tags });
    if let Some(next) = next {
        response["NextToken"] = json!(next);
    }
    Ok(response)
}

// ---------------------------------------------------------------------------
// Resource policies
// ---------------------------------------------------------------------------

fn policy_statements(document: &Value) -> Vec<Value> {
    match document.get("Statement") {
        Some(Value::Object(_)) => vec![document["Statement"].clone()],
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    }
}

fn names_everyone(principal: &Value) -> bool {
    match principal {
        Value::String(text) => text == "*",
        Value::Array(items) => items.iter().any(holds_everyone),
        Value::Object(map) => map.values().any(holds_everyone),
        _ => false,
    }
}

fn holds_everyone(value: &Value) -> bool {
    match value {
        Value::String(text) => text == "*",
        Value::Array(items) => items.iter().any(|item| item.as_str() == Some("*")),
        _ => false,
    }
}

fn statement_grants_public_access(statement: &Value) -> bool {
    let effect = statement.get("Effect").map(as_text).unwrap_or_default();
    if !effect.eq_ignore_ascii_case("Allow") {
        return false;
    }
    let grants_to_everyone = if let Some(principal) = statement.get("Principal").filter(|v| !v.is_null()) {
        names_everyone(principal)
    } else if let Some(principal) = statement.get("NotPrincipal").filter(|v| !v.is_null()) {
        !names_everyone(principal)
    } else {
        false
    };
    grants_to_everyone && statement.get("Condition").is_none()
}

fn grants_public_access(statements: &[Value]) -> bool {
    statements.iter().any(statement_grants_public_access)
}

fn statement_carries_elements(statement: &Value) -> bool {
    let effect = statement.get("Effect").map(as_text).unwrap_or_default();
    let effect_ok = effect.eq_ignore_ascii_case("Allow") || effect.eq_ignore_ascii_case("Deny");
    let principal_ok = statement.get("Principal").is_some_and(|v| !v.is_null())
        || statement.get("NotPrincipal").is_some_and(|v| !v.is_null());
    let action_ok = statement.get("Action").is_some_and(|v| !v.is_null())
        || statement.get("NotAction").is_some_and(|v| !v.is_null());
    let resource_ok = statement.get("Resource").is_some_and(|v| !v.is_null());
    effect_ok && principal_ok && action_ok && resource_ok
}

fn grants_of(statements: &[Value]) -> Result<&[Value], LawsError> {
    if statements.is_empty() {
        return Err(validation("The resource policy carries no statement"));
    }
    for statement in statements {
        if !statement_carries_elements(statement) {
            return Err(validation(
                "The resource policy carries a statement that names no effect, principal, action or resource",
            ));
        }
    }
    Ok(statements)
}

fn statement_names_the_key(statement: &Value, arn: &str) -> bool {
    match statement.get("Resource") {
        Some(Value::String(resource)) => resource == "*" || resource == arn,
        Some(Value::Array(items)) => {
            !items.is_empty()
                && items.iter().all(|entry| {
                    let text = as_text(entry);
                    text == "*" || text == arn
                })
        }
        _ => false,
    }
}

fn names_the_key(statements: &[Value], arn: &str) -> bool {
    statements
        .iter()
        .all(|statement| statement_names_the_key(statement, arn))
}

fn read_policy(policy: &str) -> Result<Value, LawsError> {
    let document: Value = serde_json::from_str(policy).map_err(|error| {
        validation(format!(
            "Policy is not a valid JSON policy document: {error}"
        ))
    })?;
    if !document.is_object() {
        return Err(validation("Policy is not a valid JSON policy document"));
    }
    Ok(document)
}

fn put_resource_policy(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = require_key(state, region_name, body, "ResourceArn")?;
    let policy = as_text(body.get("Policy").unwrap_or(&Value::Null));
    let document = read_policy(&policy)?;
    let statements = policy_statements(&document);
    if grants_public_access(&statements) {
        return Err(public_policy());
    }
    let grants = grants_of(&statements)?;
    if !names_the_key(grants, &key.arn) {
        return Err(validation(
            "The resource policy names a resource that is not the key it is attached to",
        ));
    }
    let mut current = live_key(state, &key)?;
    require_not_replica(&current, "a policy may only be attached to the primary")?;
    current.resource_policy = Some(policy.clone());
    store_key(state, current.clone());
    refresh_replicas(state, &current);
    Ok(json!({ "ResourceArn": current.arn, "Policy": policy }))
}

fn key_with_policy(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<KeyRecord, LawsError> {
    let key = require_key(state, region_name, body, "ResourceArn")?;
    let current = live_key(state, &key)?;
    if current.resource_policy.is_none() {
        return Err(not_found(format!(
            "Resource policy for key {} is not found",
            key.arn
        )));
    }
    Ok(current)
}

fn get_resource_policy(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let current = key_with_policy(state, region_name, body)?;
    Ok(json!({
        "ResourceArn": current.arn,
        "Policy": current.resource_policy.clone().unwrap_or_default(),
    }))
}

fn delete_resource_policy(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let mut current = key_with_policy(state, region_name, body)?;
    current.resource_policy = None;
    store_key(state, current.clone());
    refresh_replicas(state, &current);
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Replication
// ---------------------------------------------------------------------------

fn primary_of(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<KeyRecord, LawsError> {
    let identifier = opt_text(body, "KeyIdentifier").unwrap_or_default();
    let key = find_key(state, region_name, &identifier)
        .ok_or_else(|| key_not_found(&identifier, 400))?;
    require_not_replica(&key, "only the primary may be replicated")?;
    Ok(key)
}

fn add_key_replication_regions(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = primary_of(state, region_name, body)?;
    let regions = strings_of(body, "ReplicationRegions");
    if !key.enabled {
        return Err(validation(format!("the key {} is disabled", key.arn)));
    }
    if !key.exportable {
        return Err(validation(format!(
            "a key that is replicated has to be exportable, and {} is not",
            key.arn
        )));
    }
    require_replication_regions(&regions)?;
    require_other_region(region_name, &regions, "add")?;
    let mut added = key.replication_regions.clone();
    for target in &regions {
        if added.contains(target) {
            return Err(validation(format!(
                "the key {} already replicates into {target}",
                key.arn
            )));
        }
        added.push(target.clone());
    }
    if added.is_empty() {
        return Err(validation(format!(
            "the request names no region to add to the replication of {}",
            key.arn
        )));
    }
    let mut current = live_key(state, &key)?;
    current.multi_region_key_type = Some("PRIMARY".to_owned());
    current.primary_region = Some(
        current
            .primary_region
            .clone()
            .unwrap_or_else(|| region_name.to_owned()),
    );
    current.replication_regions = added.clone();
    current.using_default_replication_regions = false;
    store_key(state, current.clone());
    for target in &added {
        if find_key_record(state, target, &current.key_id).is_none() {
            let replica = replica_of(&current, target);
            store_key(state, replica);
        }
    }
    refresh_replicas(state, &current);
    Ok(json!({ "Key": key_object(&current) }))
}

fn remove_key_replication_regions(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = primary_of(state, region_name, body)?;
    let regions = strings_of(body, "ReplicationRegions");
    require_other_region(region_name, &regions, "remove")?;
    for target in &regions {
        if !key.replication_regions.contains(target) {
            return Err(validation(format!(
                "the key {} does not replicate into {target}",
                key.arn
            )));
        }
    }
    let mut current = live_key(state, &key)?;
    current
        .replication_regions
        .retain(|target| !regions.contains(target));
    if current.replication_regions.is_empty() {
        current.multi_region_key_type = None;
        current.primary_region = None;
        current.using_default_replication_regions = false;
    }
    store_key(state, current.clone());
    for target in &regions {
        state
            .keys
            .remove(&storage_key(target, &current.key_id));
        let keys: Vec<String> = state
            .aliases
            .iter()
            .filter(|entry| {
                let alias = entry.value();
                alias.region == *target && alias.key_id.as_deref() == Some(current.key_id.as_str())
            })
            .map(|entry| entry.key().clone())
            .collect();
        for alias_key_name in keys {
            state.aliases.remove(&alias_key_name);
        }
    }
    refresh_replicas(state, &current);
    Ok(json!({ "Key": key_object(&current) }))
}

fn get_default_key_replication_regions(
    state: &PaymentCryptographyState,
    region_name: &str,
) -> Result<Value, LawsError> {
    Ok(json!({
        "EnabledReplicationRegions": default_replication_regions(state, region_name),
    }))
}

fn enable_default_key_replication_regions(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let regions = strings_of(body, "ReplicationRegions");
    require_replication_regions(&regions)?;
    require_other_region(region_name, &regions, "enable")?;
    let mut current = default_replication_regions(state, region_name);
    for target in regions {
        if !current.contains(&target) {
            current.push(target);
        }
    }
    state
        .settings
        .insert(default_regions_key(region_name), current);
    Ok(json!({
        "EnabledReplicationRegions": default_replication_regions(state, region_name),
    }))
}

fn disable_default_key_replication_regions(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let regions = strings_of(body, "ReplicationRegions");
    require_known_regions(&regions)?;
    let mut current = default_replication_regions(state, region_name);
    current.retain(|region_name| !regions.contains(region_name));
    state
        .settings
        .insert(default_regions_key(region_name), current);
    Ok(json!({
        "EnabledReplicationRegions": default_replication_regions(state, region_name),
    }))
}

// ---------------------------------------------------------------------------
// Multi-party approval
// ---------------------------------------------------------------------------

fn associate_mpa_team(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let action = opt_text(body, "Action").unwrap_or_default();
    let team_arn = opt_text(body, "MpaTeamArn").unwrap_or_default();
    let association = MpaTeamAssociation {
        action: action.clone(),
        region: region_name.to_owned(),
        mpa_team_arn: team_arn,
        association_state: "ACTIVE".to_owned(),
    };
    state.mpa_teams.insert(
        format!("{region_name}\u{0}{action}"),
        association.clone(),
    );
    Ok(json!({ "MpaTeamAssociation": mpa_association_object(&association) }))
}

fn get_mpa_team_association(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let action = opt_text(body, "Action").unwrap_or_default();
    let association = state
        .mpa_teams
        .get(&format!("{region_name}\u{0}{action}"))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("No MPA team is associated with {action}")))?;
    Ok(json!({ "MpaTeamAssociation": mpa_association_object(&association) }))
}

fn disassociate_mpa_team(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let association = get_mpa_team_association(state, region_name, body)?;
    let action = opt_text(body, "Action").unwrap_or_default();
    let stored = state
        .mpa_teams
        .remove(&format!("{region_name}\u{0}{action}"))
        .map(|(_, value)| value)
        .unwrap_or_else(|| MpaTeamAssociation {
            action: action.clone(),
            region: region_name.to_owned(),
            mpa_team_arn: as_text(&association["MpaTeamAssociation"]["MpaTeamArn"]),
            association_state: "ACTIVE".to_owned(),
        });
    let mut pending = stored;
    pending.association_state = "DELETE_PENDING".to_owned();
    Ok(json!({ "MpaTeamAssociation": mpa_association_object(&pending) }))
}

// ---------------------------------------------------------------------------
// Material operations: validate in floci's order, then refuse honestly
// ---------------------------------------------------------------------------

fn no_material(operation: &str) -> LawsError {
    validation(format!(
        "{operation} needs key material, and {NO_MATERIAL}."
    ))
}

fn sole_form(
    body: &Value,
    union: &[&str],
    served: &[&str],
    what: &str,
) -> Result<String, LawsError> {
    let material = body.get("KeyMaterial").cloned().unwrap_or(json!({}));
    let mut named: Vec<&str> = Vec::new();
    for form in union {
        if material.get(*form).is_some_and(|value| !value.is_null()) {
            named.push(form);
        }
    }
    if named.len() != 1 {
        return Err(validation(format!(
            "KeyMaterial must specify exactly one variant ({})",
            union.join(", ")
        )));
    }
    let form = named[0];
    if !served.contains(&form) {
        return Err(validation(format!(
            "KeyMaterial.{form} is not a form the service {what} ({})",
            served.join(", ")
        )));
    }
    Ok(form.to_owned())
}

fn export_key(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let identifier = opt_text(body, "ExportKeyIdentifier").unwrap_or_default();
    let form = sole_form(body, &EXPORT_UNION, &EXPORT_FORMS, "exports")?;
    let key = find_key(state, region_name, &identifier)
        .ok_or_else(|| key_not_found(&identifier, 400))?;
    if !key.enabled {
        return Err(validation(format!("the key {} is disabled", key.arn)));
    }
    let attributes = body.get("ExportAttributes");
    let serial = attributes
        .and_then(|attrs| attrs.get("ExportDukptInitialKey"))
        .filter(|value| !value.is_null())
        .and_then(|initial| initial.get("KeySerialNumber"))
        .map(as_text)
        .unwrap_or_default();
    if !serial.is_empty() && key.key_usage != "TR31_B0_BASE_DERIVATION_KEY" {
        return Err(validation(format!(
            "an initial key under export is derived from a base derivation key, but {} is {}",
            key.arn, key.key_usage
        )));
    }
    let check_value_algorithm = attributes
        .and_then(|attrs| attrs.get("KeyCheckValueAlgorithm"))
        .filter(|value| !value.is_null())
        .map(as_text)
        .unwrap_or_default();
    if !check_value_algorithm.is_empty()
        && check_value_algorithm != key.key_check_value_algorithm
    {
        return Err(validation(format!(
            "the check value algorithm {check_value_algorithm} is not the one the key {} has, which is {}",
            key.arn, key.key_check_value_algorithm
        )));
    }
    if !key.exportable && serial.is_empty() {
        return Err(validation(format!("the key {} is not exportable", key.arn)));
    }
    let _ = form;
    Err(no_material("ExportKey"))
}

fn import_key(
    _state: &PaymentCryptographyState,
    _region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let _ = sole_form(body, &IMPORT_UNION, &IMPORT_FORMS, "imports")?;
    Err(no_material("ImportKey"))
}

fn get_public_key_certificate(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = require_key(state, region_name, body, "KeyIdentifier")?;
    let _ = key;
    Err(no_material("GetPublicKeyCertificate"))
}

fn get_parameters_for_import(
    _state: &PaymentCryptographyState,
    _region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let material_type = opt_text(body, "KeyMaterialType").unwrap_or_default();
    if material_type != "KEY_CRYPTOGRAM" && material_type != "TR34_KEY_BLOCK" {
        return Err(validation(format!(
            "KeyMaterialType '{material_type}' does not take import parameters here (KEY_CRYPTOGRAM, TR34_KEY_BLOCK)"
        )));
    }
    let algorithm = opt_text(body, "WrappingKeyAlgorithm").unwrap_or_default();
    let wrapping_algorithm = if algorithm.is_empty() {
        "RSA_2048".to_owned()
    } else {
        algorithm
    };
    if !matches!(wrapping_algorithm.as_str(), "RSA_2048" | "RSA_3072" | "RSA_4096") {
        return Err(validation(format!(
            "WrappingKeyAlgorithm '{wrapping_algorithm}' not supported (RSA_2048, RSA_3072, RSA_4096)"
        )));
    }
    Err(no_material("GetParametersForImport"))
}

fn get_parameters_for_export(
    _state: &PaymentCryptographyState,
    _region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let material_type = opt_text(body, "KeyMaterialType").unwrap_or_default();
    if material_type != "TR34_KEY_BLOCK" {
        return Err(validation(format!(
            "KeyMaterialType '{material_type}' does not take export parameters here (TR34_KEY_BLOCK)"
        )));
    }
    let algorithm = opt_text(body, "SigningKeyAlgorithm").unwrap_or_default();
    if algorithm != "RSA_2048" {
        return Err(validation(format!(
            "SigningKeyAlgorithm '{algorithm}' not supported (RSA_2048): a TR-34 key block is signed with RSA_2048"
        )));
    }
    Err(no_material("GetParametersForExport"))
}

fn get_certificate_signing_request(
    state: &PaymentCryptographyState,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    let key = require_key(state, region_name, body, "KeyIdentifier")?;
    let current = live_key(state, &key)?;
    if !current.enabled {
        return Err(validation(format!("the key {} is disabled", current.arn)));
    }
    if current.key_class != ASYMMETRIC_CLASS {
        return Err(validation(format!(
            "the key {} is not a key pair, and a key pair is what signs a certificate signing request",
            current.arn
        )));
    }
    Err(no_material("GetCertificateSigningRequest"))
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

const KNOWN_ACTIONS: [&str; 32] = [
    "CreateKey",
    "GetKey",
    "ListKeys",
    "DeleteKey",
    "RestoreKey",
    "StartKeyUsage",
    "StopKeyUsage",
    "CreateAlias",
    "GetAlias",
    "ListAliases",
    "UpdateAlias",
    "DeleteAlias",
    "ExportKey",
    "ImportKey",
    "GetPublicKeyCertificate",
    "GetParametersForImport",
    "GetParametersForExport",
    "AddKeyReplicationRegions",
    "RemoveKeyReplicationRegions",
    "GetDefaultKeyReplicationRegions",
    "EnableDefaultKeyReplicationRegions",
    "DisableDefaultKeyReplicationRegions",
    "GetCertificateSigningRequest",
    "TagResource",
    "UntagResource",
    "ListTagsForResource",
    "PutResourcePolicy",
    "GetResourcePolicy",
    "DeleteResourcePolicy",
    "AssociateMpaTeam",
    "GetMpaTeamAssociation",
    "DisassociateMpaTeam",
];

pub async fn handle_request(
    state: &PaymentCryptographyState,
    target: &str,
    payload: &Value,
    region_name: &str,
) -> Response {
    let action = target
        .strip_prefix("PaymentCryptographyControlPlane.")
        .unwrap_or(target);
    if !KNOWN_ACTIONS.contains(&action) {
        return unknown_operation(action).into_response();
    }
    let body = if payload.is_null() { json!({}) } else { payload.clone() };
    if let Err(error) = validate_request(action, &body) {
        return error.into_response();
    }
    match dispatch(state, action, region_name, &body) {
        Ok(response) => json_response(response),
        Err(error) => error.into_response(),
    }
}

fn dispatch(
    state: &PaymentCryptographyState,
    action: &str,
    region_name: &str,
    body: &Value,
) -> Result<Value, LawsError> {
    match action {
        "CreateKey" => create_key(state, region_name, body),
        "GetKey" => get_key(state, region_name, body),
        "ListKeys" => list_keys(state, region_name, body),
        "DeleteKey" => delete_key(state, region_name, body),
        "RestoreKey" => restore_key(state, region_name, body),
        "StartKeyUsage" => start_key_usage(state, region_name, body),
        "StopKeyUsage" => stop_key_usage(state, region_name, body),
        "CreateAlias" => create_alias(state, region_name, body),
        "GetAlias" => get_alias(state, region_name, body),
        "ListAliases" => list_aliases(state, region_name, body),
        "UpdateAlias" => update_alias(state, region_name, body),
        "DeleteAlias" => delete_alias(state, region_name, body),
        "ExportKey" => export_key(state, region_name, body),
        "ImportKey" => import_key(state, region_name, body),
        "GetPublicKeyCertificate" => get_public_key_certificate(state, region_name, body),
        "GetParametersForImport" => get_parameters_for_import(state, region_name, body),
        "GetParametersForExport" => get_parameters_for_export(state, region_name, body),
        "AddKeyReplicationRegions" => add_key_replication_regions(state, region_name, body),
        "RemoveKeyReplicationRegions" => remove_key_replication_regions(state, region_name, body),
        "GetDefaultKeyReplicationRegions" => {
            get_default_key_replication_regions(state, region_name)
        }
        "EnableDefaultKeyReplicationRegions" => {
            enable_default_key_replication_regions(state, region_name, body)
        }
        "DisableDefaultKeyReplicationRegions" => {
            disable_default_key_replication_regions(state, region_name, body)
        }
        "GetCertificateSigningRequest" => {
            get_certificate_signing_request(state, region_name, body)
        }
        "TagResource" => tag_resource(state, region_name, body),
        "UntagResource" => untag_resource(state, region_name, body),
        "ListTagsForResource" => list_tags_for_resource(state, region_name, body),
        "PutResourcePolicy" => put_resource_policy(state, region_name, body),
        "GetResourcePolicy" => get_resource_policy(state, region_name, body),
        "DeleteResourcePolicy" => delete_resource_policy(state, region_name, body),
        "AssociateMpaTeam" => associate_mpa_team(state, region_name, body),
        "GetMpaTeamAssociation" => get_mpa_team_association(state, region_name, body),
        "DisassociateMpaTeam" => disassociate_mpa_team(state, region_name, body),
        _ => unreachable!("known action"),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const REGION: &str = "us-east-1";

    fn fresh() -> PaymentCryptographyState {
        PaymentCryptographyState::new(&None)
    }

    fn key_attributes(algorithm: &str, class: &str, usage: &str, modes: Value) -> Value {
        json!({
            "KeyAlgorithm": algorithm,
            "KeyClass": class,
            "KeyUsage": usage,
            "KeyModesOfUse": modes,
        })
    }

    fn create_key_body(algorithm: &str, class: &str, usage: &str, exportable: bool) -> Value {
        json!({
            "KeyAttributes": key_attributes(
                algorithm,
                class,
                usage,
                json!({ "Encrypt": true, "Decrypt": true })
            ),
            "Exportable": exportable,
        })
    }

    fn create(state: &PaymentCryptographyState, body: Value) -> KeyRecord {
        let result = create_key(state, REGION, &body).expect("create key");
        let arn = result["Key"]["KeyArn"].as_str().unwrap().to_owned();
        find_key(state, REGION, &arn).expect("stored key")
    }

    fn code_of(error: &LawsError) -> &str {
        error.error_code()
    }

    fn op(state: &PaymentCryptographyState, action: &str, body: Value) -> Result<Value, LawsError> {
        validate_request(action, &body)?;
        dispatch(state, action, REGION, &body)
    }

    #[test]
    fn key_lifecycle_delete_restore_stop_start() {
        let state = fresh();
        let created = create(
            &state,
            create_key_body("AES_256", "SYMMETRIC_KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", true),
        );
        assert_eq!(created.key_state, "CREATE_COMPLETE");
        assert!(created.enabled);
        assert_eq!(created.key_check_value, "000000");
        assert_eq!(created.key_check_value_algorithm, "CMAC");
        assert_eq!(created.key_origin, "AWS_PAYMENT_CRYPTOGRAPHY");
        assert!(created.arn.starts_with("arn:aws:payment-cryptography:us-east-1:"));
        assert_eq!(created.key_id.len(), 32);
        let arn = created.arn.clone();

        let deleted = delete_key(&state, REGION, &json!({ "KeyIdentifier": arn })).unwrap();
        assert_eq!(deleted["Key"]["KeyState"], "DELETE_PENDING");
        assert_eq!(deleted["Key"]["Enabled"], false);
        assert!(deleted["Key"]["DeletePendingTimestamp"].as_i64().unwrap() > 0);
        assert_eq!(deleted["Key"].get("DeleteTimestamp"), None);
        let days = deleted["Key"]["DeletePendingTimestamp"].as_i64().unwrap() - now_seconds();
        assert!((7 * 86_400 - 5..=7 * 86_400 + 5).contains(&days));

        let restored = restore_key(&state, REGION, &json!({ "KeyIdentifier": arn })).unwrap();
        assert_eq!(restored["Key"]["KeyState"], "CREATE_COMPLETE");
        assert_eq!(restored["Key"]["Enabled"], false);
        assert_eq!(restored["Key"].get("DeletePendingTimestamp"), None);

        let started = start_key_usage(&state, REGION, &json!({ "KeyIdentifier": arn })).unwrap();
        assert_eq!(started["Key"]["Enabled"], true);
        assert_eq!(started["Key"].get("UsageStopTimestamp"), None);

        let stopped = stop_key_usage(&state, REGION, &json!({ "KeyIdentifier": arn })).unwrap();
        assert_eq!(stopped["Key"]["Enabled"], false);
        assert!(stopped["Key"]["UsageStopTimestamp"].as_i64().unwrap() > 0);

        // A key pending deletion refuses usage changes and keeps its state.
        delete_key(&state, REGION, &json!({ "KeyIdentifier": arn.clone() })).unwrap();
        let refused = start_key_usage(&state, REGION, &json!({ "KeyIdentifier": arn.clone() }))
            .unwrap_err();
        assert_eq!(code_of(&refused), "ConflictException");
        assert_eq!(
            refused.to_string(),
            format!("the key {arn} is pending deletion, and its use cannot be started")
        );
        let refused_stop =
            stop_key_usage(&state, REGION, &json!({ "KeyIdentifier": arn.clone() })).unwrap_err();
        assert_eq!(code_of(&refused_stop), "ConflictException");
        let described = get_key(&state, REGION, &json!({ "KeyIdentifier": arn })).unwrap();
        assert_eq!(described["Key"]["KeyState"], "DELETE_PENDING");
        assert_eq!(described["Key"]["Enabled"], false);

        // The double delete is a conflict too.
        let again = delete_key(&state, REGION, &json!({ "KeyIdentifier": arn })).unwrap_err();
        assert_eq!(code_of(&again), "ConflictException");
        assert_eq!(
            again.to_string(),
            format!("the key {arn} is pending deletion, and it cannot be deleted again")
        );
    }

    #[test]
    fn key_rules_refuse_bad_algorithm_and_class() {
        let state = fresh();
        // Unsupported algorithm: the request shape names the algorithm enum.
        let unsupported = create_key_body("AES_512", "SYMMETRIC_KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", true);
        let error = op(&state, "CreateKey", unsupported).unwrap_err();
        assert_eq!(code_of(&error), "ValidationException");
        let text = error.to_string();
        assert!(
            text.contains("KeyAttributes.KeyAlgorithm") && text.contains("enum value set"),
            "{text}"
        );

        // A symmetric algorithm with the PUBLIC_KEY class names the algorithm.
        let wrong_class = create_key_body("AES_256", "PUBLIC_KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", true);
        let error = op(&state, "CreateKey", wrong_class).unwrap_err();
        assert_eq!(code_of(&error), "ValidationException");
        assert_eq!(
            error.to_string(),
            "KeyAlgorithm 'AES_256' is a symmetric algorithm, so the key is a SYMMETRIC_KEY and not a PUBLIC_KEY"
        );

        // An asymmetric algorithm with the symmetric class is refused the other way.
        let wrong_asymmetric = create_key_body("RSA_2048", "SYMMETRIC_KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", true);
        let error = op(&state, "CreateKey", wrong_asymmetric).unwrap_err();
        assert_eq!(
            error.to_string(),
            "KeyAlgorithm 'RSA_2048' is an asymmetric algorithm, so the key is a ASYMMETRIC_KEY_PAIR or a PUBLIC_KEY and not a SYMMETRIC_KEY"
        );

        // A usage that does not allow the algorithm names both.
        let wrong_usage = create_key_body("AES_256", "SYMMETRIC_KEY", "TR31_M1_ISO_9797_1_MAC_KEY", true);
        let error = op(&state, "CreateKey", wrong_usage).unwrap_err();
        assert_eq!(
            error.to_string(),
            "a key of the usage TR31_M1_ISO_9797_1_MAC_KEY may not be made of AES_256: the usage allows [TDES_2KEY, TDES_3KEY]"
        );

        // Missing KeyAttributes is a shape error.
        let error = op(&state, "CreateKey", json!({ "Exportable": true })).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Invalid parameter at 'KeyAttributes' failed to satisfy constraint: 'Member must not be null'"
        );

        // A bad check value algorithm for the algorithm is refused.
        let mut body = create_key_body("TDES_2KEY", "SYMMETRIC_KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", true);
        body["KeyCheckValueAlgorithm"] = json!("CMAC");
        let error = op(&state, "CreateKey", body).unwrap_err();
        assert_eq!(
            error.to_string(),
            "KeyCheckValueAlgorithm must be ANSI_X9_24 for a TDES_2KEY key"
        );
    }

    #[test]
    fn alias_lifecycle_and_conflict() {
        let state = fresh();
        let first = create(
            &state,
            create_key_body("AES_256", "SYMMETRIC_KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", true),
        );
        let second = create(
            &state,
            create_key_body("AES_256", "SYMMETRIC_KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", true),
        );
        let create_body = json!({ "AliasName": "alias/smoke", "KeyArn": first.arn });
        let created = create_alias(&state, REGION, &create_body).unwrap();
        assert_eq!(created["Alias"]["AliasName"], "alias/smoke");
        assert_eq!(created["Alias"]["KeyArn"], first.arn);

        let duplicate = create_alias(&state, REGION, &create_body).unwrap_err();
        assert_eq!(code_of(&duplicate), "ConflictException");
        assert_eq!(duplicate.to_string(), "Alias alias/smoke already exists");

        let repointed = update_alias(
            &state,
            REGION,
            &json!({ "AliasName": "alias/smoke", "KeyArn": second.arn }),
        )
        .unwrap();
        assert_eq!(repointed["Alias"]["KeyArn"], second.arn);
        let fetched = get_alias(&state, REGION, &json!({ "AliasName": "alias/smoke" })).unwrap();
        assert_eq!(fetched["Alias"]["KeyArn"], second.arn);
        // Resolving the key by alias finds the repointed key.
        let resolved = get_key(&state, REGION, &json!({ "KeyIdentifier": "alias/smoke" })).unwrap();
        assert_eq!(resolved["Key"]["KeyArn"], second.arn);

        let listed = list_aliases(&state, REGION, &json!({ "KeyArn": second.arn })).unwrap();
        assert_eq!(listed["Aliases"].as_array().unwrap().len(), 1);
        let none = list_aliases(&state, REGION, &json!({ "KeyArn": first.arn })).unwrap();
        assert!(none["Aliases"].as_array().unwrap().is_empty());

        // Update without a key detaches the alias.
        let detached = update_alias(&state, REGION, &json!({ "AliasName": "alias/smoke" })).unwrap();
        assert_eq!(detached["Alias"].get("KeyArn"), None);

        delete_alias(&state, REGION, &json!({ "AliasName": "alias/smoke" })).unwrap();
        let missing = get_alias(&state, REGION, &json!({ "AliasName": "alias/smoke" })).unwrap_err();
        assert_eq!(code_of(&missing), "ResourceNotFoundException");
        assert_eq!(missing.to_string(), "Alias alias/smoke is not found");

        let no_key = create_alias(&state, REGION, &json!({ "AliasName": "alias/nokey" })).unwrap_err();
        assert_eq!(no_key.to_string(), "You can't create an alias without a key.");
    }

    fn assert_material_refusal(result: Result<Value, LawsError>, operation: &str) {
        let error = result.expect_err(operation);
        assert_eq!(code_of(&error), "ValidationException", "{operation}: {error}");
        let text = error.to_string();
        assert!(
            text.contains(NO_MATERIAL),
            "{operation}: message does not say no key material: {text}"
        );
    }

    #[test]
    fn material_operations_never_return_bytes() {
        let state = fresh();
        let symmetric = create(
            &state,
            create_key_body("AES_256", "SYMMETRIC_KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", true),
        );
        let asymmetric = create(
            &state,
            json!({
                "KeyAttributes": key_attributes(
                    "RSA_2048",
                    "ASYMMETRIC_KEY_PAIR",
                    "TR31_S0_ASYMMETRIC_KEY_FOR_DIGITAL_SIGNATURE",
                    json!({ "Sign": true, "Verify": true })
                ),
                "Exportable": true,
            }),
        );
        let mut non_exportable_body = create_key_body(
            "AES_256",
            "SYMMETRIC_KEY",
            "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
            false,
        );
        non_exportable_body["KeyAttributes"]["KeyModesOfUse"] = json!({ "Encrypt": true });
        let non_exportable = create(&state, non_exportable_body);

        // ExportKey: every form is refused after the key checks, never answered with bytes.
        assert_material_refusal(
            export_key(
                &state,
                REGION,
                &json!({
                    "ExportKeyIdentifier": symmetric.arn,
                    "KeyMaterial": { "Tr31KeyBlock": { "WrappingKeyIdentifier": symmetric.arn } }
                }),
            ),
            "ExportKey Tr31KeyBlock",
        );
        assert_material_refusal(
            export_key(
                &state,
                REGION,
                &json!({
                    "ExportKeyIdentifier": symmetric.arn,
                    "KeyMaterial": {
                        "As2805KeyCryptogram": {
                            "WrappingKeyIdentifier": symmetric.arn,
                            "As2805KeyVariant": "SECTION"
                        }
                    }
                }),
            ),
            "ExportKey As2805KeyCryptogram",
        );
        // Input order checks before the refusal.
        let bad_form = export_key(
            &state,
            REGION,
            &json!({
                "ExportKeyIdentifier": symmetric.arn,
                "KeyMaterial": {}
            }),
        )
        .unwrap_err();
        assert!(bad_form.to_string().starts_with("KeyMaterial must specify exactly one variant"));
        let not_exportable = export_key(
            &state,
            REGION,
            &json!({
                "ExportKeyIdentifier": non_exportable.arn,
                "KeyMaterial": { "Tr31KeyBlock": { "WrappingKeyIdentifier": symmetric.arn } }
            }),
        )
        .unwrap_err();
        assert_eq!(
            not_exportable.to_string(),
            format!("the key {} is not exportable", non_exportable.arn)
        );

        assert_material_refusal(
            import_key(
                &state,
                REGION,
                &json!({
                    "KeyMaterial": {
                        "Tr31KeyBlock": {
                            "WrappingKeyIdentifier": symmetric.arn,
                            "WrappedKeyBlock": "D0112B0AX0000E0000000000000000000000000000000000"
                        }
                    }
                }),
            ),
            "ImportKey",
        );
        assert_material_refusal(
            get_public_key_certificate(&state, REGION, &json!({ "KeyIdentifier": asymmetric.arn })),
            "GetPublicKeyCertificate asymmetric",
        );
        assert_material_refusal(
            get_public_key_certificate(&state, REGION, &json!({ "KeyIdentifier": symmetric.arn })),
            "GetPublicKeyCertificate symmetric",
        );
        assert_material_refusal(
            get_parameters_for_import(
                &state,
                REGION,
                &json!({ "KeyMaterialType": "KEY_CRYPTOGRAM", "WrappingKeyAlgorithm": "RSA_2048" }),
            ),
            "GetParametersForImport",
        );
        assert_material_refusal(
            get_parameters_for_export(
                &state,
                REGION,
                &json!({ "KeyMaterialType": "TR34_KEY_BLOCK", "SigningKeyAlgorithm": "RSA_2048" }),
            ),
            "GetParametersForExport",
        );
        assert_material_refusal(
            get_certificate_signing_request(
                &state,
                REGION,
                &json!({
                    "KeyIdentifier": asymmetric.arn,
                    "SigningAlgorithm": "SHA256",
                    "CertificateSubject": { "CommonName": "payments.local" }
                }),
            ),
            "GetCertificateSigningRequest",
        );
        // Parameters validate their type/algorithm before refusing.
        let wrong_type = get_parameters_for_import(
            &state,
            REGION,
            &json!({ "KeyMaterialType": "TR31_KEY_BLOCK", "WrappingKeyAlgorithm": "RSA_2048" }),
        )
        .unwrap_err();
        assert_eq!(
            wrong_type.to_string(),
            "KeyMaterialType 'TR31_KEY_BLOCK' does not take import parameters here (KEY_CRYPTOGRAM, TR34_KEY_BLOCK)"
        );
        let wrong_signing = get_parameters_for_export(
            &state,
            REGION,
            &json!({ "KeyMaterialType": "TR34_KEY_BLOCK", "SigningKeyAlgorithm": "AES_256" }),
        )
        .unwrap_err();
        assert_eq!(
            wrong_signing.to_string(),
            "SigningKeyAlgorithm 'AES_256' not supported (RSA_2048): a TR-34 key block is signed with RSA_2048"
        );
        // A CSR needs a key pair and an enabled key.
        let symmetric_csr = get_certificate_signing_request(
            &state,
            REGION,
            &json!({
                "KeyIdentifier": symmetric.arn,
                "SigningAlgorithm": "SHA256",
                "CertificateSubject": { "CommonName": "payments.local" }
            }),
        )
        .unwrap_err();
        assert!(symmetric_csr.to_string().contains("is not a key pair"));
    }

    #[test]
    fn tags_policies_replication_and_mpa() {
        let state = fresh();
        let key = create(
            &state,
            create_key_body("AES_256", "SYMMETRIC_KEY", "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY", true),
        );
        let arn = key.arn.clone();

        tag_resource(
            &state,
            REGION,
            &json!({
                "ResourceArn": arn,
                "Tags": [{ "Key": "env", "Value": "test" }]
            }),
        )
        .unwrap();
        let tags = list_tags_for_resource(&state, REGION, &json!({ "ResourceArn": arn })).unwrap();
        assert_eq!(tags["Tags"], json!([{ "Key": "env", "Value": "test" }]));
        untag_resource(
            &state,
            REGION,
            &json!({ "ResourceArn": arn, "TagKeys": ["env"] }),
        )
        .unwrap();
        let empty = list_tags_for_resource(&state, REGION, &json!({ "ResourceArn": arn })).unwrap();
        assert!(empty["Tags"].as_array().unwrap().is_empty());
        let missing = tag_resource(
            &state,
            REGION,
            &json!({
                "ResourceArn": "arn:aws:payment-cryptography:us-east-1:000000000000:key/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "Tags": []
            }),
        )
        .unwrap_err();
        assert_eq!(code_of(&missing), "ResourceNotFoundException");

        // Resource policy validation and round trip.
        let policy = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": { "AWS": "arn:aws:iam::000000000000:root" },
                "Action": "payment-cryptography:GetKey",
                "Resource": arn
            }]
        })
        .to_string();
        let stored = put_resource_policy(
            &state,
            REGION,
            &json!({ "ResourceArn": arn, "Policy": policy }),
        )
        .unwrap();
        assert_eq!(stored["ResourceArn"], arn);
        assert_eq!(stored["Policy"], policy);
        let got = get_resource_policy(&state, REGION, &json!({ "ResourceArn": arn })).unwrap();
        assert_eq!(got["Policy"], policy);

        let public = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "payment-cryptography:*",
                "Resource": arn
            }]
        })
        .to_string();
        let refused = put_resource_policy(
            &state,
            REGION,
            &json!({ "ResourceArn": arn, "Policy": public }),
        )
        .unwrap_err();
        assert_eq!(code_of(&refused), "PublicPolicyException");
        assert_eq!(refused.to_string(), "The resource policy grants public access to the key");

        let other_key = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": { "AWS": "arn:aws:iam::000000000000:root" },
                "Action": "payment-cryptography:GetKey",
                "Resource": "arn:aws:payment-cryptography:us-east-1:000000000000:key/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }]
        })
        .to_string();
        let wrong_resource = put_resource_policy(
            &state,
            REGION,
            &json!({ "ResourceArn": arn, "Policy": other_key }),
        )
        .unwrap_err();
        assert_eq!(
            wrong_resource.to_string(),
            "The resource policy names a resource that is not the key it is attached to"
        );
        let no_statement = put_resource_policy(
            &state,
            REGION,
            &json!({ "ResourceArn": arn, "Policy": "{}" }),
        )
        .unwrap_err();
        assert_eq!(
            no_statement.to_string(),
            "The resource policy carries no statement"
        );
        delete_resource_policy(&state, REGION, &json!({ "ResourceArn": arn })).unwrap();
        let gone = get_resource_policy(&state, REGION, &json!({ "ResourceArn": arn })).unwrap_err();
        assert_eq!(code_of(&gone), "ResourceNotFoundException");
        assert_eq!(
            gone.to_string(),
            format!("Resource policy for key {arn} is not found")
        );

        // Default replication regions and multi-region keys.
        let enabled = enable_default_key_replication_regions(
            &state,
            REGION,
            &json!({ "ReplicationRegions": ["us-west-2"] }),
        )
        .unwrap();
        assert_eq!(enabled["EnabledReplicationRegions"], json!(["us-west-2"]));
        let defaults = get_default_key_replication_regions(&state, REGION).unwrap();
        assert_eq!(defaults["EnabledReplicationRegions"], json!(["us-west-2"]));
        let replicated = create(
            &state,
            json!({
                "KeyAttributes": key_attributes(
                    "AES_256",
                    "SYMMETRIC_KEY",
                    "TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY",
                    json!({ "Encrypt": true })
                ),
                "Exportable": true
            }),
        );
        assert_eq!(replicated.multi_region_key_type.as_deref(), Some("PRIMARY"));
        assert_eq!(replicated.replication_regions, vec!["us-west-2".to_owned()]);
        assert!(replicated.using_default_replication_regions);
        let replica_arn = format!(
            "arn:aws:payment-cryptography:us-west-2:000000000000:key/{}",
            replicated.key_id
        );
        let replica = get_key(&state, "us-west-2", &json!({ "KeyIdentifier": replica_arn })).unwrap();
        assert_eq!(replica["Key"]["MultiRegionKeyType"], "REPLICA");
        assert_eq!(replica["Key"]["PrimaryRegion"], REGION);
        let replica_delete = delete_key(
            &state,
            "us-west-2",
            &json!({ "KeyIdentifier": replica_arn }),
        )
        .unwrap_err();
        assert_eq!(
            replica_delete.to_string(),
            format!("the key {replica_arn} is a replica of a key in {REGION}, and only the primary may be deleted")
        );

        let added = add_key_replication_regions(
            &state,
            REGION,
            &json!({
                "KeyIdentifier": replicated.arn,
                "ReplicationRegions": ["eu-west-1"]
            }),
        )
        .unwrap();
        assert_eq!(
            added["Key"]["ReplicationStatus"].as_object().unwrap().len(),
            2
        );
        let removed = remove_key_replication_regions(
            &state,
            REGION,
            &json!({
                "KeyIdentifier": replicated.arn,
                "ReplicationRegions": ["eu-west-1"]
            }),
        )
        .unwrap();
        assert_eq!(
            removed["Key"]["ReplicationStatus"].as_object().unwrap().len(),
            1
        );
        let disabled = disable_default_key_replication_regions(
            &state,
            REGION,
            &json!({ "ReplicationRegions": ["us-west-2"] }),
        )
        .unwrap();
        assert!(disabled["EnabledReplicationRegions"].as_array().unwrap().is_empty());

        // MPA team association.
        let team_arn = "arn:aws:mpa:us-east-1:000000000000:approval-team/team1";
        let associated = associate_mpa_team(
            &state,
            REGION,
            &json!({ "Action": "IMPORT_ROOT_PUBLIC_KEY_CERTIFICATE", "MpaTeamArn": team_arn }),
        )
        .unwrap();
        assert_eq!(associated["MpaTeamAssociation"]["AssociationState"], "ACTIVE");
        let got = get_mpa_team_association(
            &state,
            REGION,
            &json!({ "Action": "IMPORT_ROOT_PUBLIC_KEY_CERTIFICATE" }),
        )
        .unwrap();
        assert_eq!(got["MpaTeamAssociation"]["MpaTeamArn"], team_arn);
        let disassociated = disassociate_mpa_team(
            &state,
            REGION,
            &json!({ "Action": "IMPORT_ROOT_PUBLIC_KEY_CERTIFICATE" }),
        )
        .unwrap();
        assert_eq!(
            disassociated["MpaTeamAssociation"]["AssociationState"],
            "DELETE_PENDING"
        );
        let missing_mpa = get_mpa_team_association(
            &state,
            REGION,
            &json!({ "Action": "IMPORT_ROOT_PUBLIC_KEY_CERTIFICATE" }),
        )
        .unwrap_err();
        assert_eq!(code_of(&missing_mpa), "ResourceNotFoundException");
        assert_eq!(
            missing_mpa.to_string(),
            "No MPA team is associated with IMPORT_ROOT_PUBLIC_KEY_CERTIFICATE"
        );
    }

    #[test]
    fn request_shapes_validate_before_operations() {
        let state = fresh();
        let error = op(&state, "CreateKey", json!({ "KeyAttributes": {} })).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Invalid parameter at 'Exportable' failed to satisfy constraint: 'Member must not be null'"
        );
        let error = op(
            &state,
            "DeleteKey",
            json!({
                "KeyIdentifier": "alias/some-alias",
                "DeleteKeyInDays": 2
            }),
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Invalid parameter at 'DeleteKeyInDays' failed to satisfy constraint: 'Member must have value greater than or equal to 3'"
        );
        let error = op(&state, "GetKey", json!({ "KeyIdentifier": "not-an-arn" })).unwrap_err();
        assert_eq!(code_of(&error), "ValidationException");
        assert!(error.to_string().contains("KeyIdentifier"));
        assert!(error.to_string().contains("must satisfy regular expression"));
        let error = op(&state, "ListKeys", json!({ "MaxResults": 101 })).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Invalid parameter at 'MaxResults' failed to satisfy constraint: 'Member must have value less than or equal to 100'"
        );
    }
}
