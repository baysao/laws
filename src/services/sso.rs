use crate::persistence::PersistedDashMap;
use crate::protocol::tags::{self, Tags};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde_json::{json, Value};

use crate::error::LawsError;
use super::sso_applications;

pub(crate) const ACCOUNT_ID: &str = "000000000000";
pub(crate) const REGION: &str = "us-east-1";
const BOOTSTRAP_INSTANCE: &str = "ssoins-7223b02a5d9f7c8e";
const IDENTITY_STORE_ID: &str = "d-9067f2a3c1";
const REGION_QUOTA: usize = 6;
const TRUSTED_TOKEN_ISSUER_QUOTA: usize = 10;
const PERMISSION_SET_QUOTA: usize = 3500;
const MANAGED_POLICY_QUOTA: usize = 25;
const MAX_INLINE_POLICY_BYTES: usize = 32_768;
const MAX_INLINE_NON_WHITESPACE: usize = 10_240;

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct PermissionSet {
    pub permission_set_arn: String,
    pub name: String,
    pub description: String,
    pub session_duration: String,
    pub created_date: String,
    /// Added with the instance model. Rows written before it default to empty.
    #[serde(default)]
    pub instance_arn: String,
    /// Added by 01-19; older rows default to empty.
    #[serde(default)]
    pub managed_policies: Vec<ManagedPolicyRef>,
    #[serde(default)]
    pub customer_managed_policies: Vec<CustomerManagedPolicyReference>,
    #[serde(default)]
    pub inline_policy: Option<String>,
    #[serde(default)]
    pub permissions_boundary: Option<PermissionsBoundary>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq)]
pub struct ManagedPolicyRef {
    pub arn: String,
    pub name: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq)]
pub struct CustomerManagedPolicyReference {
    pub name: String,
    pub path: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Default)]
pub struct PermissionsBoundary {
    #[serde(default)]
    pub managed_policy_arn: Option<String>,
    #[serde(default)]
    pub customer_managed_policy_reference: Option<CustomerManagedPolicyReference>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct AccountAssignment {
    pub permission_set_arn: String,
    pub principal_id: String,
    pub principal_type: String,
    pub target_id: String,
    pub target_type: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct AssignmentOperation {
    pub request_id: String,
    pub status: String,
    pub created_date: f64,
    pub account_id: String,
    pub permission_set_arn: String,
    pub principal_id: String,
    pub principal_type: String,
    #[serde(default)]
    pub failure_reason: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct AssignmentDeletionOperation {
    pub request_id: String,
    pub status: String,
    pub created_date: f64,
    pub account_id: String,
    pub permission_set_arn: String,
    pub principal_id: String,
    pub principal_type: String,
    #[serde(default)]
    pub failure_reason: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct ProvisioningOperation {
    pub request_id: String,
    pub status: String,
    pub created_date: f64,
    #[serde(default)]
    pub account_id: Option<String>,
    pub permission_set_arn: String,
    #[serde(default)]
    pub failure_reason: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct PermissionSetProvisioning {
    pub permission_set_arn: String,
    pub account_id: String,
    pub status: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Instance {
    pub instance_arn: String,
    pub identity_store_id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub owner_account_id: String,
    pub primary_region: String,
    /// Epoch seconds, as the API returns it.
    pub created_date: f64,
    pub status: String,
    #[serde(default)]
    pub status_reason: Option<String>,
    pub account_instance: bool,
}

/// What UpdateInstance changed. Kept apart from `Instance` so a delete or a
/// restart never loses the creator's name.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct InstanceUpdate {
    #[serde(default)]
    pub name: Option<String>,
    pub permission_sets_enabled: bool,
    pub key_type: String,
    #[serde(default)]
    pub kms_key_arn: Option<String>,
    pub encryption_status: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Region {
    pub region_name: String,
    pub status: String,
    pub added_date: String,
    pub primary_region: bool,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct AccessControlAttribute {
    pub key: String,
    pub source: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct AccessControlConfiguration {
    pub instance_arn: String,
    pub attributes: Vec<AccessControlAttribute>,
    pub status: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct TrustedTokenIssuer {
    pub trusted_token_issuer_arn: String,
    pub instance_arn: String,
    pub name: String,
    pub trusted_token_issuer_type: String,
    pub claim_attribute_path: String,
    pub identity_store_attribute_path: String,
    pub issuer_url: String,
    pub jwks_retrieval_option: String,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct SsoState {
    pub permission_sets: PersistedDashMap<PermissionSet>,
    pub account_assignments: PersistedDashMap<AccountAssignment>,
    pub instances: PersistedDashMap<Instance>,
    pub instance_updates: PersistedDashMap<InstanceUpdate>,
    pub instance_tokens: PersistedDashMap<String>,
    pub regions: PersistedDashMap<Region>,
    pub access_control: PersistedDashMap<AccessControlConfiguration>,
    pub issuers: PersistedDashMap<TrustedTokenIssuer>,
    pub issuer_tokens: PersistedDashMap<String>,
    pub resource_tags: PersistedDashMap<Tags>,
    pub assignment_operations: PersistedDashMap<AssignmentOperation>,
    pub assignment_deletion_operations: PersistedDashMap<AssignmentDeletionOperation>,
    pub permission_set_provisionings: PersistedDashMap<PermissionSetProvisioning>,
    pub provisioning_operations: PersistedDashMap<ProvisioningOperation>,
    pub applications: sso_applications::ApplicationsState,
}

impl SsoState {
    pub fn new(db: &Option<std::sync::Arc<crate::persistence::SqliteStore>>) -> Self {
        let state = Self {
            permission_sets: PersistedDashMap::new("sso_permission_sets", db),
            account_assignments: PersistedDashMap::new("sso_account_assignments", db),
            instances: PersistedDashMap::new("sso_instances", db),
            instance_updates: PersistedDashMap::new("sso_instance_updates", db),
            instance_tokens: PersistedDashMap::new("sso_instance_tokens", db),
            regions: PersistedDashMap::new("sso_regions", db),
            access_control: PersistedDashMap::new("sso_access_control", db),
            issuers: PersistedDashMap::new("sso_trusted_token_issuers", db),
            issuer_tokens: PersistedDashMap::new("sso_issuer_tokens", db),
            resource_tags: PersistedDashMap::new("sso_resource_tags", db),
            assignment_operations: PersistedDashMap::new("sso_assignment_operations", db),
            assignment_deletion_operations: PersistedDashMap::new(
                "sso_assignment_deletion_operations",
                db,
            ),
            permission_set_provisionings: PersistedDashMap::new(
                "sso_permission_set_provisionings",
                db,
            ),
            provisioning_operations: PersistedDashMap::new("sso_provisioning_operations", db),
            applications: sso_applications::ApplicationsState::new(db),
        };
        state.ensure_bootstrap_instance();
        state
    }

    /// The same ARN, identity store and creation time on every start, so a
    /// persisted database and a fresh one agree.
    fn ensure_bootstrap_instance(&self) {
        if self.instances.contains_key(ACCOUNT_ID) {
            return;
        }
        let instance = Instance {
            instance_arn: global_arn("", &format!("instance/{BOOTSTRAP_INSTANCE}")),
            identity_store_id: IDENTITY_STORE_ID.to_owned(),
            name: Some("laws-identity-center".to_owned()),
            owner_account_id: ACCOUNT_ID.to_owned(),
            primary_region: REGION.to_owned(),
            created_date: 1_755_000_000.0,
            status: "ACTIVE".to_owned(),
            status_reason: None,
            account_instance: false,
        };
        self.instances.insert(ACCOUNT_ID.to_owned(), instance);
    }
}

// ---------------------------------------------------------------------------
// ARNs
// ---------------------------------------------------------------------------

fn global_arn(account_id: &str, resource: &str) -> String {
    format!("arn:aws:sso::{account_id}:{resource}")
}

fn instance_arn(instance_id: &str) -> String {
    format!("arn:aws:sso:::instance/{instance_id}")
}

/// `ssoins-` or `ins-` followed by 16 of `[a-zA-Z0-9-.]`.
pub(crate) fn instance_id_ok(id: &str) -> bool {
    let rest = id.strip_prefix("sso").unwrap_or(id);
    match rest.strip_prefix("ins-") {
        Some(rest) => {
            rest.len() == 16
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        }
        None => false,
    }
}

fn is_instance_arn(arn: &str) -> bool {
    match arn.split_once(":sso:::instance/") {
        Some((prefix, id)) => prefix.starts_with("arn:") && instance_id_ok(id),
        None => false,
    }
}

fn permission_set_arn_for(instance_arn: &str, ps_id: &str) -> String {
    let instance_id = instance_arn.rsplit('/').next().unwrap_or(instance_arn);
    format!("arn:aws:sso:::permissionSet/{instance_id}/ps-{ps_id}")
}

fn is_permission_set_arn(arn: &str) -> bool {
    arn.contains(":sso:::permissionSet/")
}

/// The instance an ARN belongs to. Accepts the legacy `{instance_arn}/ps-…`
/// shape so permission sets persisted before the ARN model changed still
/// resolve to their instance.
fn instance_of_permission_set(arn: &str) -> Option<String> {
    if let Some((head, _)) = arn.split_once("/ps-") {
        if is_instance_arn(head) {
            return Some(head.to_owned());
        }
    }
    let (_, rest) = arn.split_once(":sso:::permissionSet/")?;
    let (instance_id, _) = rest.split_once('/')?;
    Some(instance_arn(instance_id))
}

pub(crate) fn is_trusted_token_issuer_arn(arn: &str) -> bool {
    arn.contains(":sso::") && arn.contains(":trustedTokenIssuer/")
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn handle_request(state: &SsoState, target: &str, payload: &Value) -> Response {
    let action = target.strip_prefix("SWBExternalService.").unwrap_or(target);

    let result = match action {
        "ListInstances" => list_instances(state),
        "CreateInstance" => create_instance(state, payload),
        "DescribeInstance" => describe_instance(state, payload),
        "UpdateInstance" => update_instance(state, payload),
        "DeleteInstance" => delete_instance(state, payload),
        "AddRegion" => add_region(state, payload),
        "RemoveRegion" => remove_region(state, payload),
        "DescribeRegion" => describe_region(state, payload),
        "ListRegions" => list_regions(state, payload),
        "CreateInstanceAccessControlAttributeConfiguration" => {
            create_access_control(state, payload)
        }
        "DescribeInstanceAccessControlAttributeConfiguration" => {
            describe_access_control(state, payload)
        }
        "UpdateInstanceAccessControlAttributeConfiguration" => {
            update_access_control(state, payload)
        }
        "DeleteInstanceAccessControlAttributeConfiguration" => {
            delete_access_control(state, payload)
        }
        "CreateTrustedTokenIssuer" => create_issuer(state, payload),
        "DescribeTrustedTokenIssuer" => describe_issuer(state, payload),
        "ListTrustedTokenIssuers" => list_issuers(state, payload),
        "UpdateTrustedTokenIssuer" => update_issuer(state, payload),
        "DeleteTrustedTokenIssuer" => delete_issuer(state, payload),
        "TagResource" => tag_resource(state, payload),
        "UntagResource" => untag_resource(state, payload),
        "ListTagsForResource" => list_tags(state, payload),
        "CreatePermissionSet" => create_permission_set(state, payload),
        "DeletePermissionSet" => delete_permission_set(state, payload),
        "ListPermissionSets" => list_permission_sets(state, payload),
        "DescribePermissionSet" => describe_permission_set(state, payload),
        "UpdatePermissionSet" => update_permission_set(state, payload),
        "AttachManagedPolicyToPermissionSet" => attach_managed_policy(state, payload),
        "DetachManagedPolicyFromPermissionSet" => detach_managed_policy(state, payload),
        "ListManagedPoliciesInPermissionSet" => list_managed_policies(state, payload),
        "AttachCustomerManagedPolicyReferenceToPermissionSet" => {
            attach_customer_managed_policy(state, payload)
        }
        "DetachCustomerManagedPolicyReferenceFromPermissionSet" => {
            detach_customer_managed_policy(state, payload)
        }
        "ListCustomerManagedPolicyReferencesInPermissionSet" => {
            list_customer_managed_policies(state, payload)
        }
        "PutInlinePolicyToPermissionSet" => put_inline_policy(state, payload),
        "GetInlinePolicyForPermissionSet" => get_inline_policy(state, payload),
        "DeleteInlinePolicyFromPermissionSet" => delete_inline_policy(state, payload),
        "PutPermissionsBoundaryToPermissionSet" => put_permissions_boundary(state, payload),
        "GetPermissionsBoundaryForPermissionSet" => get_permissions_boundary(state, payload),
        "DeletePermissionsBoundaryFromPermissionSet" => delete_permissions_boundary(state, payload),
        "CreateAccountAssignment" => create_account_assignment(state, payload),
        "DeleteAccountAssignment" => delete_account_assignment(state, payload),
        "ListAccountAssignments" => list_account_assignments(state, payload),
        "ListAccountAssignmentsForPrincipal" => {
            list_account_assignments_for_principal(state, payload)
        }
        "DescribeAccountAssignmentCreationStatus" => {
            describe_assignment_creation_status(state, payload)
        }
        "ListAccountAssignmentCreationStatus" => list_assignment_creation_status(state, payload),
        "DescribeAccountAssignmentDeletionStatus" => {
            describe_assignment_deletion_status(state, payload)
        }
        "ListAccountAssignmentDeletionStatus" => list_assignment_deletion_status(state, payload),
        "ProvisionPermissionSet" => provision_permission_set(state, payload),
        "DescribePermissionSetProvisioningStatus" => {
            describe_provisioning_status(state, payload)
        }
        "ListPermissionSetProvisioningStatus" => list_provisioning_status(state, payload),
        "ListPermissionSetsProvisionedToAccount" => list_provisioned_to_account(state, payload),
        "ListAccountsForProvisionedPermissionSet" => {
            list_accounts_for_provisioned(state, payload)
        }
        other => match sso_applications::handle(state, other, payload) {
            Some(result) => result,
            None => Err(LawsError::Service {
                code: "UnknownOperationException",
                status: 400,
                message: format!("Operation {other} is not supported."),
            }),
        },
    };

    match result {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

// ---------------------------------------------------------------------------
// Errors and small helpers
// ---------------------------------------------------------------------------

pub(crate) fn validation(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ValidationException",
        status: 400,
        message: message.into(),
    }
}

pub(crate) fn not_found(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status: 400,
        message: message.into(),
    }
}

pub(crate) fn conflict(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ConflictException",
        status: 400,
        message: message.into(),
    }
}

pub(crate) fn quota(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ServiceQuotaExceededException",
        status: 400,
        message: message.into(),
    }
}

pub(crate) fn access_denied(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "AccessDeniedException",
        status: 400,
        message: message.into(),
    }
}

pub(crate) fn idempotency_mismatch() -> LawsError {
    LawsError::Service {
        code: "IdempotentParameterMismatch",
        status: 400,
        message: "ClientToken was reused with different request parameters.".to_owned(),
    }
}

pub(crate) fn json_response(body: Value) -> Response {
    (
        StatusCode::OK,
        [("Content-Type", "application/x-amz-json-1.1")],
        serde_json::to_string(&body).unwrap_or_default(),
    )
        .into_response()
}

fn require_str<'a>(body: &'a Value, field: &str) -> Result<&'a str, LawsError> {
    body.get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| validation(format!("{field} is required.")))
}

fn optional_str<'a>(body: &'a Value, field: &str) -> Option<&'a str> {
    body.get(field).and_then(|v| v.as_str())
}

fn epoch_seconds_now() -> f64 {
    chrono::Utc::now().timestamp_millis() as f64 / 1000.0
}

fn validate_instance_arn(arn: &str) -> Result<(), LawsError> {
    if arn.len() < 10 || arn.len() > 1224 || !is_instance_arn(arn) {
        return Err(validation("InstanceArn is invalid."));
    }
    Ok(())
}

/// The instance named by an ARN, or `ValidationException`/`ResourceNotFoundException`.
pub(crate) fn lookup_instance(state: &SsoState, arn: &str) -> Result<Instance, LawsError> {
    validate_instance_arn(arn)?;
    state
        .instances
        .iter()
        .find(|entry| entry.value().instance_arn == arn)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("IAM Identity Center instance not found: {arn}")))
}

/// The effective update state: what UpdateInstance last wrote, else the defaults.
fn update_state(state: &SsoState, instance: &Instance) -> InstanceUpdate {
    state
        .instance_updates
        .get(&instance.instance_arn)
        .map(|entry| entry.value().clone())
        .unwrap_or(InstanceUpdate {
            name: instance.name.clone(),
            permission_sets_enabled: !instance.account_instance,
            key_type: "AWS_OWNED_KMS_KEY".to_owned(),
            kms_key_arn: None,
            encryption_status: "ENABLED".to_owned(),
        })
}

fn validate_region_name(name: &str) -> Result<(), LawsError> {
    let letters_ok = name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !letters_ok || !name.contains('-') {
        return Err(validation(
            "RegionName must be 1-32 characters and use an AWS Region name format.",
        ));
    }
    Ok(())
}

fn client_token(body: &Value) -> Result<Option<String>, LawsError> {
    match body.get("ClientToken") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(token)) => {
            let visible_ascii = token.chars().all(|c| ('!'..='~').contains(&c));
            if token.is_empty() || token.len() > 64 || !visible_ascii {
                return Err(validation(
                    "ClientToken must be between 1 and 64 visible ASCII characters.",
                ));
            }
            Ok(Some(token.clone()))
        }
        Some(_) => Err(validation("ClientToken must be a string.")),
    }
}

fn validate_name(name: &str) -> Result<(), LawsError> {
    let ok = !name.is_empty()
        && name.len() <= 255
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || "+-=,.@_".contains(c));
    if ok {
        Ok(())
    } else {
        Err(validation(
            "Name must be 1-255 characters and match [\\w+=,.@-]+.",
        ))
    }
}

// ---------------------------------------------------------------------------
// Instances
// ---------------------------------------------------------------------------

fn region_nodes_for(state: &SsoState, instance: &Instance) -> Vec<Region> {
    let mut regions = vec![Region {
        region_name: instance.primary_region.clone(),
        status: "ACTIVE".to_owned(),
        added_date: chrono::DateTime::from_timestamp(instance.created_date as i64, 0)
            .map(|t| t.to_rfc3339())
            .unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
        primary_region: true,
    }];
    let mut extra: Vec<Region> = state
        .regions
        .iter()
        .map(|entry| entry.value().clone())
        .collect();
    extra.sort_by(|a, b| a.region_name.cmp(&b.region_name));
    regions.extend(extra);
    regions
}

fn region_node(region: &Region) -> Value {
    let added = chrono::DateTime::parse_from_rfc3339(&region.added_date)
        .map(|t| t.timestamp_millis() as f64 / 1000.0)
        .unwrap_or_else(|_| epoch_seconds_now());
    json!({
        "RegionName": region.region_name,
        "Status": region.status,
        "IsPrimaryRegion": region.primary_region,
        "AddedDate": added,
    })
}

fn list_instances(state: &SsoState) -> Result<Response, LawsError> {
    let mut instances: Vec<Instance> = state
        .instances
        .iter()
        .map(|entry| entry.value().clone())
        .collect();
    instances.sort_by(|a, b| a.instance_arn.cmp(&b.instance_arn));

    let nodes: Vec<Value> = instances
        .iter()
        .map(|instance| {
            let effective = update_state(state, instance);
            let mut node = json!({
                "InstanceArn": instance.instance_arn,
                "IdentityStoreId": instance.identity_store_id,
                "OwnerAccountId": instance.owner_account_id,
                "CreatedDate": instance.created_date,
                "PrimaryRegion": instance.primary_region,
                "Status": instance.status,
                "Regions": region_nodes_for(state, instance)
                    .iter()
                    .map(region_node)
                    .collect::<Vec<_>>(),
            });
            if let Some(name) = &effective.name {
                node["Name"] = json!(name);
            }
            if let Some(reason) = &instance.status_reason {
                node["StatusReason"] = json!(reason);
            }
            node
        })
        .collect();

    Ok(json_response(json!({ "Instances": nodes })))
}

fn create_instance(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let name = optional_str(body, "Name").map(str::to_owned);
    if let Some(name) = &name {
        validate_name(name)?;
    }
    let token = client_token(body)?;
    let requested_tags = tags::from_list(&body["Tags"]);
    let token_key = token.map(|t| format!("{ACCOUNT_ID}::{t}"));

    if let Some(key) = &token_key {
        if let Some(prior_arn) = state.instance_tokens.get(key).map(|e| e.value().clone()) {
            let prior = state
                .instances
                .iter()
                .find(|entry| entry.value().instance_arn == prior_arn)
                .map(|entry| entry.value().clone());
            match prior {
                Some(prior)
                    if prior.name == name
                        && tags::get(&state.resource_tags, &prior_arn) == requested_tags =>
                {
                    return Ok(json_response(json!({ "InstanceArn": prior_arn })));
                }
                _ => return Err(idempotency_mismatch()),
            }
        }
    }

    // One instance per account, and the bootstrap already holds this one.
    if state.instances.contains_key(ACCOUNT_ID) {
        return Err(quota(
            "Only one IAM Identity Center instance can exist in an AWS account.",
        ));
    }

    Ok(json_response(json!({ "InstanceArn": instance_arn(BOOTSTRAP_INSTANCE) })))
}

fn describe_instance(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let arn = require_str(body, "InstanceArn")?;
    let instance = lookup_instance(state, arn)?;
    let effective = update_state(state, &instance);

    let mut node = json!({
        "CreatedDate": instance.created_date,
        "IdentityStoreId": instance.identity_store_id,
        "InstanceArn": instance.instance_arn,
        "OwnerAccountId": instance.owner_account_id,
        "PermissionSetsEnabled": effective.permission_sets_enabled,
        "EncryptionConfigurationDetails": {
            "EncryptionStatus": effective.encryption_status,
            "KeyType": effective.key_type,
        },
        "Status": instance.status,
    });
    if let Some(name) = &effective.name {
        node["Name"] = json!(name);
    }
    if let Some(kms) = &effective.kms_key_arn {
        node["EncryptionConfigurationDetails"]["KmsKeyArn"] = json!(kms);
    }
    if let Some(reason) = &instance.status_reason {
        node["StatusReason"] = json!(reason);
    }
    Ok(json_response(node))
}

fn update_instance(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let arn = require_str(body, "InstanceArn")?;
    let instance = lookup_instance(state, arn)?;
    if instance.owner_account_id != ACCOUNT_ID {
        return Err(access_denied(
            "Only the owning AWS account can update this IAM Identity Center instance.",
        ));
    }

    let current = update_state(state, &instance);
    let has_encryption = body
        .get("EncryptionConfiguration")
        .is_some_and(|v| !v.is_null());
    let has_permission_sets = body
        .get("PermissionSetsEnabled")
        .is_some_and(|v| !v.is_null());
    if has_encryption && has_permission_sets {
        return Err(validation(
            "EncryptionConfiguration and PermissionSetsEnabled cannot be updated in the same request.",
        ));
    }

    let mut name = current.name.clone();
    if let Some(requested) = optional_str(body, "Name") {
        validate_name(requested)?;
        name = Some(requested.to_owned());
    }

    let mut permission_sets_enabled = current.permission_sets_enabled;
    if has_permission_sets {
        if body["PermissionSetsEnabled"].as_bool() != Some(true) {
            return Err(validation(
                "PermissionSetsEnabled only accepts true and cannot be disabled.",
            ));
        }
        permission_sets_enabled = true;
    }

    let mut key_type = current.key_type.clone();
    let mut kms_key_arn = current.kms_key_arn.clone();
    if has_encryption {
        let encryption = &body["EncryptionConfiguration"];
        if !encryption.is_object() {
            return Err(validation("EncryptionConfiguration must be an object."));
        }
        let requested_key_type = require_str(encryption, "KeyType")?;
        if !matches!(
            requested_key_type,
            "AWS_OWNED_KMS_KEY" | "CUSTOMER_MANAGED_KEY"
        ) {
            return Err(validation("EncryptionConfiguration.KeyType is invalid."));
        }
        key_type = requested_key_type.to_owned();
        kms_key_arn = optional_str(encryption, "KmsKeyArn").map(str::to_owned);
        if key_type == "CUSTOMER_MANAGED_KEY" {
            if instance.account_instance {
                return Err(validation(
                    "Customer managed KMS keys are supported only for organization instances.",
                ));
            }
            match &kms_key_arn {
                Some(arn) if arn.len() >= 20 && arn.contains(":kms:") && arn.contains(":key/") => {}
                _ => {
                    return Err(validation(
                        "EncryptionConfiguration.KmsKeyArn is required and must be a valid KMS key ARN.",
                    ))
                }
            }
        } else if kms_key_arn.is_some() {
            return Err(validation(
                "KmsKeyArn cannot be specified with AWS_OWNED_KMS_KEY.",
            ));
        }
    }

    let updated = InstanceUpdate {
        name,
        permission_sets_enabled,
        key_type,
        kms_key_arn,
        encryption_status: "ENABLED".to_owned(),
    };
    state
        .instance_updates
        .insert(instance.instance_arn.clone(), updated);

    Ok(json_response(json!({})))
}

fn delete_instance(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let arn = require_str(body, "InstanceArn")?;
    validate_instance_arn(arn)?;
    let instance = lookup_instance(state, arn)?;
    if instance.owner_account_id != ACCOUNT_ID {
        return Err(access_denied(
            "Only the account that owns the IAM Identity Center instance can delete it.",
        ));
    }
    if !state.regions.is_empty() {
        return Err(conflict(
            "Remove all additional IAM Identity Center Regions before deleting the instance.",
        ));
    }

    let ps_arns: Vec<String> = state
        .permission_sets
        .iter()
        .filter(|entry| {
            instance_of_permission_set(&entry.value().permission_set_arn).as_deref() == Some(arn)
        })
        .map(|entry| entry.value().permission_set_arn.clone())
        .collect();
    for ps_arn in &ps_arns {
        state.permission_sets.remove(ps_arn);
    }
    let assignment_keys: Vec<String> = state
        .account_assignments
        .iter()
        .filter(|entry| ps_arns.contains(&entry.value().permission_set_arn))
        .map(|entry| entry.key().clone())
        .collect();
    for key in assignment_keys {
        state.account_assignments.remove(&key);
    }

    let issuer_arns: Vec<String> = state
        .issuers
        .iter()
        .filter(|entry| entry.value().instance_arn == arn)
        .map(|entry| entry.value().trusted_token_issuer_arn.clone())
        .collect();
    for issuer_arn in &issuer_arns {
        state.issuers.remove(issuer_arn);
        state.resource_tags.remove(issuer_arn);
    }
    state.access_control.remove(arn);
    state.resource_tags.remove(arn);
    state.instance_updates.remove(arn);
    state.instances.remove(&instance.owner_account_id);

    let token_keys: Vec<String> = state
        .instance_tokens
        .iter()
        .filter(|entry| entry.value() == arn)
        .map(|entry| entry.key().clone())
        .collect();
    for key in token_keys {
        state.instance_tokens.remove(&key);
    }

    Ok(json_response(json!({})))
}

// ---------------------------------------------------------------------------
// Regions
// ---------------------------------------------------------------------------

fn add_region(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let region_name = require_str(body, "RegionName")?;
    validate_region_name(region_name)?;
    if instance.primary_region == region_name || state.regions.contains_key(region_name) {
        return Err(conflict(format!(
            "Region is already enabled for this IAM Identity Center instance: {region_name}"
        )));
    }
    if state.regions.len() >= REGION_QUOTA - 1 {
        return Err(quota("The IAM Identity Center Region quota has been exceeded."));
    }

    let added_date = chrono::Utc::now().to_rfc3339();
    state.regions.insert(
        region_name.to_owned(),
        Region {
            region_name: region_name.to_owned(),
            status: "ACTIVE".to_owned(),
            added_date,
            primary_region: false,
        },
    );

    // The request answers with the workflow's first state, not the stored one.
    Ok(json_response(json!({ "Status": "ADDING" })))
}

fn remove_region(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let region_name = require_str(body, "RegionName")?;
    validate_region_name(region_name)?;
    if instance.primary_region != REGION {
        return Err(access_denied(
            "RemoveRegion must be called from the primary IAM Identity Center Region.",
        ));
    }
    if instance.primary_region == region_name {
        return Err(conflict(
            "The primary IAM Identity Center Region cannot be removed.",
        ));
    }
    if !state.regions.contains_key(region_name) {
        return Err(not_found(format!(
            "IAM Identity Center Region not found: {region_name}"
        )));
    }
    state.regions.remove(region_name);
    Ok(json_response(json!({ "Status": "REMOVING" })))
}

fn describe_region(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let region_name = require_str(body, "RegionName")?;
    validate_region_name(region_name)?;
    let region = region_nodes_for(state, &instance)
        .into_iter()
        .find(|region| region.region_name == region_name)
        .ok_or_else(|| {
            not_found(format!(
                "Region is not enabled for this IAM Identity Center instance: {region_name}"
            ))
        })?;
    Ok(json_response(region_node(&region)))
}

fn list_regions(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let nodes: Vec<Value> = region_nodes_for(state, &instance)
        .iter()
        .map(region_node)
        .collect();
    Ok(json_response(json!({ "Regions": nodes })))
}

// ---------------------------------------------------------------------------
// Instance access control attribute configuration
// ---------------------------------------------------------------------------

fn parse_access_control_attributes(body: &Value) -> Result<Vec<AccessControlAttribute>, LawsError> {
    let configuration = &body["InstanceAccessControlAttributeConfiguration"];
    if !configuration.is_object() {
        return Err(validation(
            "InstanceAccessControlAttributeConfiguration must be an object.",
        ));
    }
    let attributes = configuration
        .get("AccessControlAttributes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| validation("AccessControlAttributes must be an array."))?;
    if attributes.len() > 50 {
        return Err(validation(
            "AccessControlAttributes can contain at most 50 attributes.",
        ));
    }

    let mut parsed = Vec::with_capacity(attributes.len());
    for attribute in attributes {
        if !attribute.is_object() {
            return Err(validation("Each access control attribute must be an object."));
        }
        let key = attribute
            .get("Key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| validation("Access control attribute Key is required."))?;
        if key.is_empty() || key.len() > 128 {
            return Err(validation("Access control attribute Key is invalid."));
        }
        let sources = attribute
            .get("Value")
            .and_then(|v| v.get("Source"))
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                validation("Access control attribute Value must be an object with a Source array.")
            })?;
        let source = match sources.as_slice() {
            [Value::String(source)] => source.clone(),
            _ => {
                return Err(validation(
                    "Access control attribute Source must contain exactly one string.",
                ))
            }
        };
        if source.len() > 256 {
            return Err(validation("Access control attribute Source is invalid."));
        }
        parsed.push(AccessControlAttribute {
            key: key.to_owned(),
            source,
        });
    }
    Ok(parsed)
}

fn create_access_control(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    if state.access_control.contains_key(&instance.instance_arn) {
        return Err(conflict(
            "An instance access control attribute configuration already exists for this IAM Identity Center instance.",
        ));
    }
    let configuration = AccessControlConfiguration {
        instance_arn: instance.instance_arn.clone(),
        attributes: parse_access_control_attributes(body)?,
        status: "ENABLED".to_owned(),
    };
    state.access_control.insert(instance.instance_arn, configuration);
    Ok(json_response(json!({})))
}

fn describe_access_control(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let configuration = state
        .access_control
        .get(&instance.instance_arn)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| {
            not_found(format!(
                "Instance access control attribute configuration not found for: {}",
                instance.instance_arn
            ))
        })?;

    let attributes: Vec<Value> = configuration
        .attributes
        .iter()
        .map(|attribute| {
            json!({
                "Key": attribute.key,
                "Value": { "Source": [attribute.source] },
            })
        })
        .collect();
    Ok(json_response(json!({
        "InstanceAccessControlAttributeConfiguration": { "AccessControlAttributes": attributes },
        "Status": configuration.status,
    })))
}

fn update_access_control(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    if state.access_control.get(&instance.instance_arn).is_none() {
        return Err(not_found(format!(
            "Instance access control attribute configuration not found for: {}",
            instance.instance_arn
        )));
    }
    let configuration = AccessControlConfiguration {
        instance_arn: instance.instance_arn.clone(),
        attributes: parse_access_control_attributes(body)?,
        status: "ENABLED".to_owned(),
    };
    state.access_control.insert(instance.instance_arn, configuration);
    Ok(json_response(json!({})))
}

fn delete_access_control(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    if state.access_control.get(&instance.instance_arn).is_none() {
        return Err(not_found(format!(
            "Instance access control attribute configuration not found for: {}",
            instance.instance_arn
        )));
    }
    state.access_control.remove(&instance.instance_arn);
    Ok(json_response(json!({})))
}

// ---------------------------------------------------------------------------
// Trusted token issuers
// ---------------------------------------------------------------------------

fn oidc_configuration(body: &Value) -> Result<(String, String, String, String), LawsError> {
    let configuration = &body["TrustedTokenIssuerConfiguration"];
    let oidc = if configuration
        .as_object()
        .is_some_and(|object| object.len() == 1)
    {
        configuration.get("OidcJwtConfiguration")
    } else {
        None
    };
    let oidc = oidc
        .filter(|value| value.is_object())
        .ok_or_else(|| {
            validation("TrustedTokenIssuerConfiguration must contain exactly one OidcJwtConfiguration.")
        })?;

    let claim_attribute_path = require_str(oidc, "ClaimAttributePath")?;
    if claim_attribute_path.len() > 255 {
        return Err(validation("ClaimAttributePath is invalid."));
    }
    let identity_store_attribute_path = require_str(oidc, "IdentityStoreAttributePath")?;
    if identity_store_attribute_path.len() > 255 {
        return Err(validation("IdentityStoreAttributePath is invalid."));
    }
    let issuer_url = require_str(oidc, "IssuerUrl")?;
    if issuer_url.len() > 512
        || !(issuer_url.starts_with("https://") || issuer_url.starts_with("http://"))
    {
        return Err(validation("IssuerUrl is invalid."));
    }
    let jwks_retrieval_option = require_str(oidc, "JwksRetrievalOption")?;
    if jwks_retrieval_option != "OPEN_ID_DISCOVERY" {
        return Err(validation(
            "JwksRetrievalOption must be OPEN_ID_DISCOVERY.",
        ));
    }

    Ok((
        claim_attribute_path.to_owned(),
        identity_store_attribute_path.to_owned(),
        issuer_url.to_owned(),
        jwks_retrieval_option.to_owned(),
    ))
}

fn issuer_metadata(issuer: &TrustedTokenIssuer) -> Value {
    json!({
        "Name": issuer.name,
        "TrustedTokenIssuerArn": issuer.trusted_token_issuer_arn,
        "TrustedTokenIssuerType": issuer.trusted_token_issuer_type,
    })
}

fn get_issuer(state: &SsoState, arn: &str) -> Result<TrustedTokenIssuer, LawsError> {
    if arn.len() < 10 || arn.len() > 1224 || !is_trusted_token_issuer_arn(arn) {
        return Err(validation("TrustedTokenIssuerArn is invalid."));
    }
    state
        .issuers
        .get(arn)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("Trusted token issuer not found: {arn}")))
}

fn create_issuer(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let name = require_str(body, "Name")?;
    validate_name(name)?;
    let issuer_type = require_str(body, "TrustedTokenIssuerType")?;
    if issuer_type != "OIDC_JWT" {
        return Err(validation("TrustedTokenIssuerType must be OIDC_JWT."));
    }
    let (claim, identity_store, issuer_url, jwks) = oidc_configuration(body)?;
    let requested_tags = tags::from_list(&body["Tags"]);
    let token = client_token(body)?;

    if let Some(token) = token {
        let key = format!("{}::{token}", instance.instance_arn);
        if let Some(prior_arn) = state.issuer_tokens.get(&key).map(|e| e.value().clone()) {
            match state.issuers.get(&prior_arn).map(|e| e.value().clone()) {
                Some(prior)
                    if prior.name == name
                        && prior.trusted_token_issuer_type == issuer_type
                        && prior.claim_attribute_path == claim
                        && prior.identity_store_attribute_path == identity_store
                        && prior.issuer_url == issuer_url
                        && prior.jwks_retrieval_option == jwks =>
                {
                    return Ok(json_response(
                        json!({ "TrustedTokenIssuerArn": prior_arn }),
                    ));
                }
                _ => return Err(idempotency_mismatch()),
            }
        }
    }

    let count = state
        .issuers
        .iter()
        .filter(|entry| entry.value().instance_arn == instance.instance_arn)
        .count();
    if count >= TRUSTED_TOKEN_ISSUER_QUOTA {
        return Err(quota(
            "An IAM Identity Center instance can have at most 10 trusted token issuers.",
        ));
    }

    let instance_id = instance
        .instance_arn
        .rsplit('/')
        .next()
        .unwrap_or(&instance.instance_arn)
        .to_owned();
    let issuer_arn = global_arn(
        ACCOUNT_ID,
        &format!(
            "trustedTokenIssuer/{instance_id}/tti-{}",
            uuid::Uuid::new_v4()
        ),
    );
    let issuer = TrustedTokenIssuer {
        trusted_token_issuer_arn: issuer_arn.clone(),
        instance_arn: instance.instance_arn.clone(),
        name: name.to_owned(),
        trusted_token_issuer_type: issuer_type.to_owned(),
        claim_attribute_path: claim,
        identity_store_attribute_path: identity_store,
        issuer_url,
        jwks_retrieval_option: jwks,
    };
    if !requested_tags.is_empty() {
        state
            .resource_tags
            .insert(issuer_arn.clone(), requested_tags);
    }
    state.issuers.insert(issuer_arn.clone(), issuer);
    if let Some(token) = client_token(body)? {
        state
            .issuer_tokens
            .insert(format!("{}::{token}", instance.instance_arn), issuer_arn.clone());
    }

    Ok(json_response(json!({ "TrustedTokenIssuerArn": issuer_arn })))
}

fn describe_issuer(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let issuer = get_issuer(state, require_str(body, "TrustedTokenIssuerArn")?)?;
    let mut node = issuer_metadata(&issuer);
    node["TrustedTokenIssuerConfiguration"] = json!({
        "OidcJwtConfiguration": {
            "ClaimAttributePath": issuer.claim_attribute_path,
            "IdentityStoreAttributePath": issuer.identity_store_attribute_path,
            "IssuerUrl": issuer.issuer_url,
            "JwksRetrievalOption": issuer.jwks_retrieval_option,
        }
    });
    Ok(json_response(node))
}

fn list_issuers(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let mut issuers: Vec<TrustedTokenIssuer> = state
        .issuers
        .iter()
        .filter(|entry| entry.value().instance_arn == instance.instance_arn)
        .map(|entry| entry.value().clone())
        .collect();
    issuers.sort_by(|a, b| a.trusted_token_issuer_arn.cmp(&b.trusted_token_issuer_arn));
    let nodes: Vec<Value> = issuers.iter().map(issuer_metadata).collect();
    Ok(json_response(json!({ "TrustedTokenIssuers": nodes })))
}

fn update_issuer(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let arn = require_str(body, "TrustedTokenIssuerArn")?;
    let current = get_issuer(state, arn)?;

    let name = match optional_str(body, "Name") {
        Some(name) => {
            validate_name(name)?;
            name.to_owned()
        }
        None => current.name.clone(),
    };

    let mut claim = current.claim_attribute_path.clone();
    let mut identity_store = current.identity_store_attribute_path.clone();
    let mut jwks = current.jwks_retrieval_option.clone();
    if let Some(configuration) = body
        .get("TrustedTokenIssuerConfiguration")
        .filter(|value| !value.is_null())
    {
        let oidc = configuration
            .as_object()
            .filter(|object| object.len() == 1)
            .and_then(|_| configuration.get("OidcJwtConfiguration"))
            .filter(|value| value.is_object())
            .ok_or_else(|| {
                validation(
                    "TrustedTokenIssuerConfiguration must contain exactly one OidcJwtConfiguration.",
                )
            })?;
        if oidc.get("IssuerUrl").is_some() {
            return Err(validation("IssuerUrl cannot be updated."));
        }
        if let Some(requested) = optional_str(oidc, "ClaimAttributePath") {
            if requested.is_empty() || requested.len() > 255 {
                return Err(validation("ClaimAttributePath is invalid."));
            }
            claim = requested.to_owned();
        }
        if let Some(requested) = optional_str(oidc, "IdentityStoreAttributePath") {
            if requested.is_empty() || requested.len() > 255 {
                return Err(validation("IdentityStoreAttributePath is invalid."));
            }
            identity_store = requested.to_owned();
        }
        if let Some(requested) = optional_str(oidc, "JwksRetrievalOption") {
            if requested != "OPEN_ID_DISCOVERY" {
                return Err(validation("JwksRetrievalOption must be OPEN_ID_DISCOVERY."));
            }
            jwks = requested.to_owned();
        }
    }

    let updated = TrustedTokenIssuer {
        name,
        claim_attribute_path: claim,
        identity_store_attribute_path: identity_store,
        jwks_retrieval_option: jwks,
        ..current
    };
    state
        .issuers
        .insert(updated.trusted_token_issuer_arn.clone(), updated);
    Ok(json_response(json!({})))
}

fn delete_issuer(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let issuer = get_issuer(state, require_str(body, "TrustedTokenIssuerArn")?)?;
    state
        .issuers
        .remove(&issuer.trusted_token_issuer_arn);
    state
        .resource_tags
        .remove(&issuer.trusted_token_issuer_arn);
    let token_keys: Vec<String> = state
        .issuer_tokens
        .iter()
        .filter(|entry| entry.value() == &issuer.trusted_token_issuer_arn)
        .map(|entry| entry.key().clone())
        .collect();
    for key in token_keys {
        state.issuer_tokens.remove(&key);
    }
    Ok(json_response(json!({})))
}

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

/// The tags this ARN may carry, refusing an ARN no record backs.
fn check_taggable(state: &SsoState, arn: &str) -> Result<(), LawsError> {
    if arn.len() < 10 || arn.len() > 2048 {
        return Err(validation("ResourceArn is invalid."));
    }
    if is_permission_set_arn(arn) {
        return if state.permission_sets.contains_key(arn) {
            Ok(())
        } else {
            Err(not_found(format!("Permission set not found: {arn}")))
        };
    }
    if is_trusted_token_issuer_arn(arn) {
        return get_issuer(state, arn).map(|_| ());
    }
    if sso_applications::is_application_arn(arn) {
        return sso_applications::require_application(state, arn).map(|_| ());
    }
    if is_instance_arn(arn) {
        return lookup_instance(state, arn).map(|_| ());
    }
    Err(validation("ResourceArn is invalid."))
}

fn list_tags(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let arn = require_str(body, "ResourceArn")?;
    check_taggable(state, arn)?;
    Ok(json_response(
        json!({ "Tags": tags::to_list(&tags::get(&state.resource_tags, arn)) }),
    ))
}

fn tag_resource(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let arn = require_str(body, "ResourceArn")?;
    check_taggable(state, arn)?;
    if body.get("Tags").is_none_or(Value::is_null) {
        return Err(validation("Tags is required."));
    }
    let requested = tags::from_list(&body["Tags"]);

    let mut merged = tags::get(&state.resource_tags, arn);
    merged.extend(requested);
    if merged.len() > 75 {
        return Err(quota("A resource can have at most 75 tags."));
    }
    state.resource_tags.insert(arn.to_owned(), merged);
    Ok(json_response(json!({})))
}

fn untag_resource(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let arn = require_str(body, "ResourceArn")?;
    check_taggable(state, arn)?;
    let keys = match body.get("TagKeys").and_then(|v| v.as_array()) {
        Some(keys) if !keys.is_empty() && keys.len() <= 75 => tags::names(&body["TagKeys"]),
        _ => return Err(validation("TagKeys must contain between 1 and 75 entries.")),
    };
    tags::remove(&state.resource_tags, arn, &keys);
    Ok(json_response(json!({})))
}

// ---------------------------------------------------------------------------
// Permission sets
// ---------------------------------------------------------------------------

/// The instance a permission set remembers, falling back to the ARN's own
/// shape for a row persisted before `instance_arn` existed.
fn permission_set_instance(state: &SsoState, permission_set: &PermissionSet) -> Option<String> {
    if !permission_set.instance_arn.is_empty() {
        return Some(permission_set.instance_arn.clone());
    }
    if let Some(instance) = instance_of_permission_set(&permission_set.permission_set_arn) {
        return Some(instance);
    }
    let _ = state;
    None
}

pub(crate) fn resolve_permission_set(
    state: &SsoState,
    arn: &str,
) -> Result<PermissionSet, LawsError> {
    let direct = state
        .permission_sets
        .get(arn)
        .map(|entry| entry.value().clone());
    if let Some(permission_set) = direct {
        return Ok(permission_set);
    }
    // A legacy ARN (`{instance_arn}/ps-{uuid}`) stored under the new key, or a
    // new ARN stored under the legacy key: match on the instance and id tail.
    let wanted_instance = instance_of_permission_set(arn);
    let wanted_tail = arn.rsplit('/').next().map(str::to_owned);
    state
        .permission_sets
        .iter()
        .find(|entry| {
            let stored = entry.value();
            let same_tail = wanted_tail
                .as_deref()
                .is_some_and(|tail| stored.permission_set_arn.ends_with(tail));
            same_tail
                && permission_set_instance(state, stored).as_deref() == wanted_instance.as_deref()
        })
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("Permission set not found: {arn}")))
}

fn permission_set_node(permission_set: &PermissionSet) -> Value {
    json!({
        "PermissionSetArn": permission_set.permission_set_arn,
        "Name": permission_set.name,
        "Description": permission_set.description,
        "SessionDuration": permission_set.session_duration,
        "CreatedDate": permission_set.created_date,
    })
}

fn validate_permission_set_name(name: &str) -> Result<(), LawsError> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || "+-=,.@_".contains(c));
    if ok {
        Ok(())
    } else {
        Err(validation(
            "Name must be 1-32 characters and match [\\w+=,.@-]+.",
        ))
    }
}

fn optional_description(body: &Value) -> Result<Option<String>, LawsError> {
    match body.get("Description") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            if text.is_empty() || text.len() > 700 {
                return Err(validation(
                    "Description must be between 1 and 700 characters.",
                ));
            }
            Ok(Some(text.clone()))
        }
        Some(_) => Err(validation(
            "Description must be between 1 and 700 characters.",
        )),
    }
}

/// Seconds in an ISO-8601 `PT...` duration, or None when malformed.
pub(crate) fn duration_seconds(text: &str) -> Option<i64> {
    let rest = text.strip_prefix("PT")?;
    if rest.is_empty() {
        return None;
    }
    let mut total: i64 = 0;
    let mut digits = String::new();
    for ch in rest.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else {
            let value: i64 = digits.parse().ok()?;
            digits.clear();
            total += match ch {
                'H' => value * 3600,
                'M' => value * 60,
                'S' => value,
                _ => return None,
            };
        }
    }
    if !digits.is_empty() {
        return None;
    }
    Some(total)
}

fn validate_session_duration(value: &str) -> Result<(), LawsError> {
    if value.len() > 100 {
        return Err(validation("SessionDuration is invalid."));
    }
    let seconds = duration_seconds(value)
        .ok_or_else(|| validation("SessionDuration must use ISO-8601 duration syntax."))?;
    if !(3600..=43200).contains(&seconds) {
        return Err(validation("SessionDuration must be between 1 and 12 hours."));
    }
    Ok(())
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".,+@=_-".contains(c))
}

fn validate_managed_policy_arn(arn: &str) -> Result<(), LawsError> {
    let ok = arn.len() <= 2048
        && arn.starts_with("arn:")
        && arn
            .split_once(":iam::aws:policy/")
            .is_some_and(|(_, tail)| !tail.is_empty() && tail.split('/').all(valid_segment));
    if ok {
        Ok(())
    } else {
        Err(validation(
            "ManagedPolicyArn must identify an AWS managed IAM policy.",
        ))
    }
}

fn valid_policy_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 512 || !path.starts_with('/') || !path.ends_with('/') {
        return false;
    }
    let inner = &path[1..path.len() - 1];
    inner.is_empty() || inner.split('/').all(valid_segment)
}

fn parse_customer_managed_reference(
    reference: &Value,
    object_message: &str,
) -> Result<CustomerManagedPolicyReference, LawsError> {
    if !reference.is_object() {
        return Err(validation(object_message));
    }
    let name = require_str(reference, "Name")?;
    let name_ok = !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || "+-=,.@_".contains(c));
    if !name_ok {
        return Err(validation("CustomerManagedPolicyReference.Name is invalid."));
    }
    let path = optional_str(reference, "Path").unwrap_or("/");
    if !valid_policy_path(path) {
        return Err(validation("CustomerManagedPolicyReference.Path is invalid."));
    }
    Ok(CustomerManagedPolicyReference {
        name: name.to_owned(),
        path: path.to_owned(),
    })
}

fn customer_managed_key(reference: &CustomerManagedPolicyReference) -> String {
    format!("{}\n{}", reference.name.to_lowercase(), reference.path)
}

fn managed_policy_count(permission_set: &PermissionSet) -> usize {
    permission_set.managed_policies.len() + permission_set.customer_managed_policies.len()
}

pub(crate) fn validate_principal_id(value: &str) -> Result<(), LawsError> {
    let uuid = if value.len() == 47 {
        let (prefix, rest) = value.split_at(11);
        let prefix_ok = prefix[..10]
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
            && prefix.ends_with('-');
        if !prefix_ok {
            return Err(validation("PrincipalId is invalid."));
        }
        rest
    } else {
        value
    };
    let shape_ok = uuid.len() == 36
        && uuid.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        });
    if shape_ok {
        Ok(())
    } else {
        Err(validation("PrincipalId is invalid."))
    }
}

pub(crate) fn validate_account_id(value: &str) -> Result<(), LawsError> {
    if value.len() == 12 && value.chars().all(|c| c.is_ascii_digit()) {
        Ok(())
    } else {
        Err(validation("AWS account identifiers must contain 12 digits."))
    }
}

fn is_lower_uuid(value: &str) -> bool {
    value.len() == 36
        && value.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_digit() || ('a'..='f').contains(&c),
        })
}

fn validate_inline_policy(policy: &str) -> Result<(), LawsError> {
    if policy.is_empty() || policy.len() > MAX_INLINE_POLICY_BYTES {
        return Err(validation("InlinePolicy must be between 1 and 32768 bytes."));
    }
    let non_whitespace = policy.chars().filter(|c| !c.is_whitespace()).count();
    if non_whitespace > MAX_INLINE_NON_WHITESPACE {
        return Err(quota("InlinePolicy exceeds the non-whitespace quota."));
    }
    Ok(())
}

fn paged_body(payload: &Value, field: &str, items: Vec<Value>) -> Value {
    let page = crate::pagination::paginate_json(
        payload,
        items,
        &["MaxResults"],
        &["NextToken"],
        50,
    );
    let mut body = serde_json::Map::new();
    body.insert(field.to_owned(), json!(page.items));
    if let Some(token) = page.next_token {
        body.insert("NextToken".to_owned(), json!(token));
    }
    Value::Object(body)
}

fn status_filter(body: &Value) -> Result<Option<String>, LawsError> {
    let Some(filter) = body.get("Filter").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let object = filter
        .as_object()
        .ok_or_else(|| validation("Filter may contain only Status."))?;
    if object.len() > 1 || (object.len() == 1 && !object.contains_key("Status")) {
        return Err(validation("Filter may contain only Status."));
    }
    let Some(status) = object.get("Status") else {
        return Ok(None);
    };
    let status = status
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| validation("Filter.Status is invalid."))?;
    if !matches!(status, "IN_PROGRESS" | "FAILED" | "SUCCEEDED") {
        return Err(validation("Filter.Status is invalid."));
    }
    Ok(Some(status.to_owned()))
}

fn parse_account_filter(body: &Value) -> Result<Option<String>, LawsError> {
    let Some(filter) = body.get("Filter").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let object = filter
        .as_object()
        .ok_or_else(|| validation("Filter may contain only AccountId."))?;
    if object.len() != 1 || !object.contains_key("AccountId") {
        return Err(validation("Filter may contain only AccountId."));
    }
    let account = object["AccountId"].as_str().unwrap_or("");
    validate_account_id(account)?;
    Ok(Some(account.to_owned()))
}

fn permission_set_matches(stored: &str, wanted: &str) -> bool {
    stored == wanted || stored.rsplit('/').next() == wanted.rsplit('/').next()
}

fn require_permission_set(state: &SsoState, body: &Value) -> Result<PermissionSet, LawsError> {
    lookup_instance(state, require_str(body, "InstanceArn")?)?;
    resolve_permission_set(state, require_str(body, "PermissionSetArn")?)
}

fn ensure_provisioned(state: &SsoState, permission_set_arn: &str, account_id: &str) {
    state.permission_set_provisionings.insert(
        format!("{permission_set_arn}::{account_id}"),
        PermissionSetProvisioning {
            permission_set_arn: permission_set_arn.to_owned(),
            account_id: account_id.to_owned(),
            status: "LATEST_PERMISSION_SET_PROVISIONED".to_owned(),
        },
    );
}

fn mark_permission_set_provisioning_stale(state: &SsoState, permission_set_arn: &str) {
    let keys: Vec<String> = state
        .permission_set_provisionings
        .iter()
        .filter(|entry| entry.value().permission_set_arn == permission_set_arn)
        .map(|entry| entry.key().clone())
        .collect();
    for key in keys {
        let Some(mut record) = state
            .permission_set_provisionings
            .get(&key)
            .map(|entry| entry.value().clone())
        else {
            continue;
        };
        record.status = "LATEST_PERMISSION_SET_NOT_PROVISIONED".to_owned();
        state.permission_set_provisionings.insert(key, record);
    }
}

fn create_permission_set(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let name = require_str(body, "Name")?.to_owned();
    validate_permission_set_name(&name)?;
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let description = optional_description(body)?.unwrap_or_default();
    let session_duration = optional_str(body, "SessionDuration")
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("PT1H")
        .to_owned();
    validate_session_duration(&session_duration)?;
    let duplicate = state
        .permission_sets
        .iter()
        .any(|entry| entry.value().name == name);
    if duplicate {
        return Err(conflict(format!("Permission set already exists: {name}")));
    }
    if state.permission_sets.len() >= PERMISSION_SET_QUOTA {
        return Err(quota(
            "The IAM Identity Center permission set quota has been exceeded.",
        ));
    }
    let permission_set_arn =
        permission_set_arn_for(&instance.instance_arn, &uuid::Uuid::new_v4().to_string());

    let permission_set = PermissionSet {
        permission_set_arn: permission_set_arn.clone(),
        name,
        description,
        session_duration,
        created_date: chrono::Utc::now().to_rfc3339(),
        instance_arn: instance.instance_arn,
        managed_policies: Vec::new(),
        customer_managed_policies: Vec::new(),
        inline_policy: None,
        permissions_boundary: None,
    };
    state
        .permission_sets
        .insert(permission_set_arn, permission_set.clone());

    Ok(json_response(
        json!({ "PermissionSet": permission_set_node(&permission_set) }),
    ))
}

fn update_permission_set(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let mut permission_set = require_permission_set(state, body)?;
    if body.get("Description").is_some() {
        permission_set.description = optional_description(body)?.unwrap_or_default();
    }
    if body.get("SessionDuration").is_some() {
        let session = require_str(body, "SessionDuration")?;
        validate_session_duration(session)?;
        permission_set.session_duration = session.to_owned();
    }
    let key = permission_set.permission_set_arn.clone();
    state.permission_sets.insert(key.clone(), permission_set);
    mark_permission_set_provisioning_stale(state, &key);
    Ok(json_response(json!({})))
}

fn delete_permission_set(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let arn = require_str(body, "PermissionSetArn")?;
    let permission_set = resolve_permission_set(state, arn)?;
    let key_arn = permission_set.permission_set_arn.clone();

    // The set's provisioning records and assignments go with it, as floci's removePermissionSet does.
    let provisioning_keys: Vec<String> = state
        .permission_set_provisionings
        .iter()
        .filter(|entry| entry.value().permission_set_arn == key_arn)
        .map(|entry| entry.key().clone())
        .collect();
    for key in provisioning_keys {
        state.permission_set_provisionings.remove(&key);
    }
    let assignment_keys: Vec<String> = state
        .account_assignments
        .iter()
        .filter(|entry| permission_set_matches(&entry.value().permission_set_arn, &key_arn))
        .map(|entry| entry.key().clone())
        .collect();
    for key in assignment_keys {
        state.account_assignments.remove(&key);
    }
    state.permission_sets.remove(&key_arn);
    state.resource_tags.remove(&key_arn);
    Ok(json_response(json!({})))
}

fn list_permission_sets(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let mut arns: Vec<String> = state
        .permission_sets
        .iter()
        .map(|entry| entry.value().permission_set_arn.clone())
        .collect();
    arns.sort();
    let items: Vec<Value> = arns.into_iter().map(Value::String).collect();
    Ok(json_response(paged_body(body, "PermissionSets", items)))
}

fn describe_permission_set(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let permission_set = require_permission_set(state, body)?;
    Ok(json_response(
        json!({ "PermissionSet": permission_set_node(&permission_set) }),
    ))
}

fn attach_managed_policy(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let mut permission_set = require_permission_set(state, body)?;
    let policy_arn = require_str(body, "ManagedPolicyArn")?;
    validate_managed_policy_arn(policy_arn)?;
    if permission_set
        .managed_policies
        .iter()
        .any(|policy| policy.arn == policy_arn)
    {
        return Err(conflict(
            "The managed policy is already attached to the permission set.",
        ));
    }
    if managed_policy_count(&permission_set) >= MANAGED_POLICY_QUOTA {
        return Err(quota(
            "A permission set can have at most 25 AWS managed and customer managed policies.",
        ));
    }
    permission_set.managed_policies.push(ManagedPolicyRef {
        arn: policy_arn.to_owned(),
        name: policy_arn.rsplit('/').next().unwrap_or(policy_arn).to_owned(),
    });
    let key = permission_set.permission_set_arn.clone();
    state.permission_sets.insert(key.clone(), permission_set);
    mark_permission_set_provisioning_stale(state, &key);
    Ok(json_response(json!({})))
}

fn detach_managed_policy(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let mut permission_set = require_permission_set(state, body)?;
    let policy_arn = require_str(body, "ManagedPolicyArn")?;
    validate_managed_policy_arn(policy_arn)?;
    let before = permission_set.managed_policies.len();
    permission_set
        .managed_policies
        .retain(|policy| policy.arn != policy_arn);
    if permission_set.managed_policies.len() == before {
        return Err(conflict(
            "The managed policy is not attached to the permission set.",
        ));
    }
    let key = permission_set.permission_set_arn.clone();
    state.permission_sets.insert(key.clone(), permission_set);
    mark_permission_set_provisioning_stale(state, &key);
    Ok(json_response(json!({})))
}

fn list_managed_policies(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let permission_set = require_permission_set(state, body)?;
    let items: Vec<Value> = permission_set
        .managed_policies
        .iter()
        .map(|policy| json!({ "Arn": policy.arn, "Name": policy.name }))
        .collect();
    Ok(json_response(paged_body(body, "AttachedManagedPolicies", items)))
}

fn attach_customer_managed_policy(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let mut permission_set = require_permission_set(state, body)?;
    let reference = parse_customer_managed_reference(
        &body["CustomerManagedPolicyReference"],
        "CustomerManagedPolicyReference must be an object.",
    )?;
    if permission_set
        .customer_managed_policies
        .iter()
        .any(|stored| customer_managed_key(stored) == customer_managed_key(&reference))
    {
        return Err(conflict(
            "The customer managed policy reference is already attached to the permission set.",
        ));
    }
    if managed_policy_count(&permission_set) >= MANAGED_POLICY_QUOTA {
        return Err(quota(
            "A permission set can have at most 25 AWS managed and customer managed policies.",
        ));
    }
    permission_set.customer_managed_policies.push(reference);
    let key = permission_set.permission_set_arn.clone();
    state.permission_sets.insert(key.clone(), permission_set);
    mark_permission_set_provisioning_stale(state, &key);
    Ok(json_response(json!({})))
}

fn detach_customer_managed_policy(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let mut permission_set = require_permission_set(state, body)?;
    let reference = parse_customer_managed_reference(
        &body["CustomerManagedPolicyReference"],
        "CustomerManagedPolicyReference must be an object.",
    )?;
    let before = permission_set.customer_managed_policies.len();
    permission_set
        .customer_managed_policies
        .retain(|stored| customer_managed_key(stored) != customer_managed_key(&reference));
    if permission_set.customer_managed_policies.len() == before {
        return Err(not_found(
            "Customer managed policy reference is not attached to the permission set.",
        ));
    }
    let key = permission_set.permission_set_arn.clone();
    state.permission_sets.insert(key.clone(), permission_set);
    mark_permission_set_provisioning_stale(state, &key);
    Ok(json_response(json!({})))
}

fn list_customer_managed_policies(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let permission_set = require_permission_set(state, body)?;
    let mut references = permission_set.customer_managed_policies.clone();
    references.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.path.cmp(&b.path))
    });
    let items: Vec<Value> = references
        .iter()
        .map(|reference| json!({ "Name": reference.name, "Path": reference.path }))
        .collect();
    Ok(json_response(paged_body(
        body,
        "CustomerManagedPolicyReferences",
        items,
    )))
}

fn put_inline_policy(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let mut permission_set = require_permission_set(state, body)?;
    let policy = require_str(body, "InlinePolicy")?;
    validate_inline_policy(policy)?;
    permission_set.inline_policy = Some(policy.to_owned());
    let key = permission_set.permission_set_arn.clone();
    state.permission_sets.insert(key.clone(), permission_set);
    mark_permission_set_provisioning_stale(state, &key);
    Ok(json_response(json!({})))
}

fn get_inline_policy(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let permission_set = require_permission_set(state, body)?;
    Ok(json_response(json!({
        "InlinePolicy": permission_set.inline_policy.unwrap_or_default()
    })))
}

fn delete_inline_policy(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let mut permission_set = require_permission_set(state, body)?;
    permission_set.inline_policy = None;
    let key = permission_set.permission_set_arn.clone();
    state.permission_sets.insert(key.clone(), permission_set);
    mark_permission_set_provisioning_stale(state, &key);
    Ok(json_response(json!({})))
}

fn put_permissions_boundary(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let mut permission_set = require_permission_set(state, body)?;
    let node = &body["PermissionsBoundary"];
    if !node.is_object() {
        return Err(validation("PermissionsBoundary must be an object."));
    }
    let has_customer = node
        .get("CustomerManagedPolicyReference")
        .is_some_and(|value| !value.is_null());
    let has_managed = node
        .get("ManagedPolicyArn")
        .is_some_and(|value| !value.is_null());
    if has_customer == has_managed {
        return Err(validation(
            "PermissionsBoundary must specify exactly one of CustomerManagedPolicyReference or ManagedPolicyArn.",
        ));
    }
    let boundary = if has_managed {
        let arn = require_str(node, "ManagedPolicyArn")?;
        validate_managed_policy_arn(arn)?;
        PermissionsBoundary {
            managed_policy_arn: Some(arn.to_owned()),
            customer_managed_policy_reference: None,
        }
    } else {
        let reference = parse_customer_managed_reference(
            &node["CustomerManagedPolicyReference"],
            "PermissionsBoundary.CustomerManagedPolicyReference must be an object.",
        )?;
        PermissionsBoundary {
            managed_policy_arn: None,
            customer_managed_policy_reference: Some(reference),
        }
    };
    permission_set.permissions_boundary = Some(boundary);
    let key = permission_set.permission_set_arn.clone();
    state.permission_sets.insert(key.clone(), permission_set);
    mark_permission_set_provisioning_stale(state, &key);
    Ok(json_response(json!({})))
}

fn get_permissions_boundary(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let permission_set = require_permission_set(state, body)?;
    let boundary = permission_set.permissions_boundary.clone().ok_or_else(|| {
        not_found(format!(
            "Permissions boundary not found for permission set: {}",
            permission_set.permission_set_arn
        ))
    })?;
    let node = if let Some(arn) = boundary.managed_policy_arn {
        json!({ "ManagedPolicyArn": arn })
    } else if let Some(reference) = boundary.customer_managed_policy_reference {
        json!({ "CustomerManagedPolicyReference": { "Name": reference.name, "Path": reference.path } })
    } else {
        json!({})
    };
    Ok(json_response(json!({ "PermissionsBoundary": node })))
}

fn delete_permissions_boundary(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let mut permission_set = require_permission_set(state, body)?;
    if permission_set.permissions_boundary.is_none() {
        return Err(not_found(format!(
            "Permissions boundary not found for permission set: {}",
            permission_set.permission_set_arn
        )));
    }
    permission_set.permissions_boundary = None;
    let key = permission_set.permission_set_arn.clone();
    state.permission_sets.insert(key.clone(), permission_set);
    mark_permission_set_provisioning_stale(state, &key);
    Ok(json_response(json!({})))
}

fn assignment_operation_node(operation: &AssignmentOperation) -> Value {
    let mut node = json!({
        "RequestId": operation.request_id,
        "Status": operation.status,
        "CreatedDate": operation.created_date,
        "TargetId": operation.account_id,
        "TargetType": "AWS_ACCOUNT",
        "PermissionSetArn": operation.permission_set_arn,
        "PrincipalId": operation.principal_id,
        "PrincipalType": operation.principal_type,
    });
    if let Some(reason) = &operation.failure_reason {
        node["FailureReason"] = json!(reason);
    }
    node
}

fn assignment_deletion_node(operation: &AssignmentDeletionOperation) -> Value {
    let mut node = json!({
        "RequestId": operation.request_id,
        "Status": operation.status,
        "CreatedDate": operation.created_date,
        "TargetId": operation.account_id,
        "TargetType": "AWS_ACCOUNT",
        "PermissionSetArn": operation.permission_set_arn,
        "PrincipalId": operation.principal_id,
        "PrincipalType": operation.principal_type,
    });
    if let Some(reason) = &operation.failure_reason {
        node["FailureReason"] = json!(reason);
    }
    node
}

fn provisioning_status_node(operation: &ProvisioningOperation) -> Value {
    let mut node = json!({
        "RequestId": operation.request_id,
        "Status": operation.status,
        "CreatedDate": operation.created_date,
        "PermissionSetArn": operation.permission_set_arn,
    });
    if let Some(account) = &operation.account_id {
        node["AccountId"] = json!(account);
    }
    if let Some(reason) = &operation.failure_reason {
        node["FailureReason"] = json!(reason);
    }
    node
}

fn create_account_assignment(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let target_id = require_str(body, "TargetId")?;
    validate_account_id(target_id)?;
    if require_str(body, "TargetType")? != "AWS_ACCOUNT" {
        return Err(validation("TargetType must be AWS_ACCOUNT."));
    }
    let permission_set = resolve_permission_set(state, require_str(body, "PermissionSetArn")?)?;
    let permission_set_arn = permission_set.permission_set_arn;
    let principal_id = require_str(body, "PrincipalId")?;
    validate_principal_id(principal_id)?;
    let principal_type = require_str(body, "PrincipalType")?;
    if !matches!(principal_type, "USER" | "GROUP") {
        return Err(validation("PrincipalType must be USER or GROUP."));
    }

    let key = format!("{permission_set_arn}:{principal_id}:{target_id}");
    if state.account_assignments.get(&key).is_some() {
        return Err(conflict("The account assignment already exists."));
    }

    ensure_provisioned(state, &permission_set_arn, target_id);
    state.account_assignments.insert(
        key,
        AccountAssignment {
            permission_set_arn: permission_set_arn.clone(),
            principal_id: principal_id.to_owned(),
            principal_type: principal_type.to_owned(),
            target_id: target_id.to_owned(),
            target_type: "AWS_ACCOUNT".to_owned(),
        },
    );

    let operation = AssignmentOperation {
        request_id: uuid::Uuid::new_v4().to_string(),
        status: "SUCCEEDED".to_owned(),
        created_date: epoch_seconds_now(),
        account_id: target_id.to_owned(),
        permission_set_arn,
        principal_id: principal_id.to_owned(),
        principal_type: principal_type.to_owned(),
        failure_reason: None,
    };
    let node = assignment_operation_node(&operation);
    state
        .assignment_operations
        .insert(operation.request_id.clone(), operation);
    Ok(json_response(
        json!({ "AccountAssignmentCreationStatus": node }),
    ))
}

fn delete_account_assignment(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let target_id = require_str(body, "TargetId")?;
    validate_account_id(target_id)?;
    if require_str(body, "TargetType")? != "AWS_ACCOUNT" {
        return Err(validation("TargetType must be AWS_ACCOUNT."));
    }
    let permission_set = resolve_permission_set(state, require_str(body, "PermissionSetArn")?)?;
    let permission_set_arn = permission_set.permission_set_arn;
    let principal_id = require_str(body, "PrincipalId")?;
    validate_principal_id(principal_id)?;
    let principal_type = require_str(body, "PrincipalType")?;
    if !matches!(principal_type, "USER" | "GROUP") {
        return Err(validation("PrincipalType must be USER or GROUP."));
    }

    let key = format!("{permission_set_arn}:{principal_id}:{target_id}");
    let existing = state
        .account_assignments
        .get(&key)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found("Account assignment not found."))?;
    if existing.principal_type != principal_type {
        return Err(not_found("Account assignment not found."));
    }
    let last = !state.account_assignments.iter().any(|entry| {
        entry.key() != &key
            && entry.value().target_id == target_id
            && permission_set_matches(&entry.value().permission_set_arn, &permission_set_arn)
    });
    if last {
        state
            .permission_set_provisionings
            .remove(&format!("{permission_set_arn}::{target_id}"));
    }
    state.account_assignments.remove(&key);

    let operation = AssignmentDeletionOperation {
        request_id: uuid::Uuid::new_v4().to_string(),
        status: "SUCCEEDED".to_owned(),
        created_date: epoch_seconds_now(),
        account_id: target_id.to_owned(),
        permission_set_arn,
        principal_id: principal_id.to_owned(),
        principal_type: principal_type.to_owned(),
        failure_reason: None,
    };
    let node = assignment_deletion_node(&operation);
    state
        .assignment_deletion_operations
        .insert(operation.request_id.clone(), operation);
    Ok(json_response(
        json!({ "AccountAssignmentDeletionStatus": node }),
    ))
}

fn list_account_assignments(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let permission_set_arn =
        resolve_permission_set(state, require_str(body, "PermissionSetArn")?)?
            .permission_set_arn;
    let account_id = require_str(body, "AccountId")?;
    validate_account_id(account_id)?;

    let mut assignments: Vec<AccountAssignment> = state
        .account_assignments
        .iter()
        .filter(|entry| {
            let assignment = entry.value();
            permission_set_matches(&assignment.permission_set_arn, &permission_set_arn)
                && assignment.target_id == account_id
        })
        .map(|entry| entry.value().clone())
        .collect();
    assignments.sort_by(|a, b| a.principal_id.cmp(&b.principal_id));
    let items: Vec<Value> = assignments
        .iter()
        .map(|assignment| {
            json!({
                "AccountId": assignment.target_id,
                "PermissionSetArn": assignment.permission_set_arn,
                "PrincipalId": assignment.principal_id,
                "PrincipalType": assignment.principal_type,
            })
        })
        .collect();
    Ok(json_response(paged_body(body, "AccountAssignments", items)))
}

fn list_account_assignments_for_principal(
    state: &SsoState,
    body: &Value,
) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    if instance.account_instance || instance.owner_account_id != ACCOUNT_ID {
        return Err(access_denied(
            "ListAccountAssignmentsForPrincipal must be called by the owner of an organization instance.",
        ));
    }
    let principal_id = require_str(body, "PrincipalId")?;
    validate_principal_id(principal_id)?;
    let principal_type = require_str(body, "PrincipalType")?;
    if !matches!(principal_type, "USER" | "GROUP") {
        return Err(validation("PrincipalType must be USER or GROUP."));
    }
    let account_filter = parse_account_filter(body)?;

    let mut assignments: Vec<AccountAssignment> = state
        .account_assignments
        .iter()
        .filter(|entry| {
            let assignment = entry.value();
            assignment.principal_id == principal_id
                && assignment.principal_type == principal_type
                && account_filter
                    .as_deref()
                    .is_none_or(|account| assignment.target_id == account)
        })
        .map(|entry| entry.value().clone())
        .collect();
    assignments.sort_by(|a, b| {
        a.target_id
            .cmp(&b.target_id)
            .then_with(|| a.permission_set_arn.cmp(&b.permission_set_arn))
    });
    let items: Vec<Value> = assignments
        .iter()
        .map(|assignment| {
            json!({
                "AccountId": assignment.target_id,
                "PermissionSetArn": assignment.permission_set_arn,
                "PrincipalId": assignment.principal_id,
                "PrincipalType": assignment.principal_type,
            })
        })
        .collect();
    Ok(json_response(paged_body(body, "AccountAssignments", items)))
}

fn describe_assignment_creation_status(
    state: &SsoState,
    body: &Value,
) -> Result<Response, LawsError> {
    lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let request_id = require_str(body, "AccountAssignmentCreationRequestId")?;
    if !is_lower_uuid(request_id) {
        return Err(validation(
            "AccountAssignmentCreationRequestId must be a UUID.",
        ));
    }
    let operation = state
        .assignment_operations
        .get(request_id)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("Assignment operation not found: {request_id}")))?;
    Ok(json_response(json!({
        "AccountAssignmentCreationStatus": assignment_operation_node(&operation)
    })))
}

fn list_assignment_creation_status(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    if instance.account_instance {
        return Err(access_denied(
            "Account assignments are only available from an organization instance.",
        ));
    }
    let status = status_filter(body)?;
    let mut operations: Vec<AssignmentOperation> = state
        .assignment_operations
        .iter()
        .filter(|entry| {
            status
                .as_deref()
                .is_none_or(|wanted| entry.value().status == wanted)
        })
        .map(|entry| entry.value().clone())
        .collect();
    operations.sort_by(|a, b| a.request_id.cmp(&b.request_id));
    let items: Vec<Value> = operations
        .iter()
        .map(|operation| {
            json!({
                "RequestId": operation.request_id,
                "Status": operation.status,
                "CreatedDate": operation.created_date,
            })
        })
        .collect();
    Ok(json_response(paged_body(
        body,
        "AccountAssignmentsCreationStatus",
        items,
    )))
}

fn describe_assignment_deletion_status(
    state: &SsoState,
    body: &Value,
) -> Result<Response, LawsError> {
    lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let request_id = require_str(body, "AccountAssignmentDeletionRequestId")?;
    if !is_lower_uuid(request_id) {
        return Err(validation(
            "AccountAssignmentDeletionRequestId must be a UUID.",
        ));
    }
    let operation = state
        .assignment_deletion_operations
        .get(request_id)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| {
            not_found(format!(
                "Assignment deletion operation not found: {request_id}"
            ))
        })?;
    Ok(json_response(json!({
        "AccountAssignmentDeletionStatus": assignment_deletion_node(&operation)
    })))
}

fn list_assignment_deletion_status(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    if instance.account_instance {
        return Err(access_denied(
            "Account assignments are only available from an organization instance.",
        ));
    }
    let status = status_filter(body)?;
    let mut operations: Vec<AssignmentDeletionOperation> = state
        .assignment_deletion_operations
        .iter()
        .filter(|entry| {
            status
                .as_deref()
                .is_none_or(|wanted| entry.value().status == wanted)
        })
        .map(|entry| entry.value().clone())
        .collect();
    operations.sort_by(|a, b| a.request_id.cmp(&b.request_id));
    let items: Vec<Value> = operations
        .iter()
        .map(|operation| {
            json!({
                "RequestId": operation.request_id,
                "Status": operation.status,
                "CreatedDate": operation.created_date,
            })
        })
        .collect();
    Ok(json_response(paged_body(
        body,
        "AccountAssignmentsDeletionStatus",
        items,
    )))
}

fn provision_permission_set(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    if instance.account_instance {
        return Err(access_denied(
            "Permission sets can only be provisioned from an organization instance.",
        ));
    }
    let permission_set_arn = resolve_permission_set(state, require_str(body, "PermissionSetArn")?)?
        .permission_set_arn;
    let target_type = require_str(body, "TargetType")?;
    let target_id = optional_str(body, "TargetId");
    let (accounts, operation_account): (Vec<String>, Option<String>) = match target_type {
        "AWS_ACCOUNT" => {
            let target = require_str(body, "TargetId")?;
            validate_account_id(target)?;
            (vec![target.to_owned()], Some(target.to_owned()))
        }
        "ALL_PROVISIONED_ACCOUNTS" => {
            if target_id.is_some() {
                return Err(validation(
                    "TargetId must not be provided when TargetType is ALL_PROVISIONED_ACCOUNTS.",
                ));
            }
            let mut accounts: Vec<String> = state
                .permission_set_provisionings
                .iter()
                .filter(|entry| entry.value().permission_set_arn == permission_set_arn)
                .map(|entry| entry.value().account_id.clone())
                .collect();
            accounts.sort();
            accounts.dedup();
            (accounts, None)
        }
        _ => {
            return Err(validation(
                "TargetType must be AWS_ACCOUNT or ALL_PROVISIONED_ACCOUNTS.",
            ))
        }
    };
    for account in &accounts {
        ensure_provisioned(state, &permission_set_arn, account);
    }
    let operation = ProvisioningOperation {
        request_id: uuid::Uuid::new_v4().to_string(),
        status: "SUCCEEDED".to_owned(),
        created_date: epoch_seconds_now(),
        account_id: operation_account,
        permission_set_arn,
        failure_reason: None,
    };
    let node = provisioning_status_node(&operation);
    state
        .provisioning_operations
        .insert(operation.request_id.clone(), operation);
    Ok(json_response(
        json!({ "PermissionSetProvisioningStatus": node }),
    ))
}

fn describe_provisioning_status(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    lookup_instance(state, require_str(body, "InstanceArn")?)?;
    let request_id = require_str(body, "ProvisionPermissionSetRequestId")?;
    if !is_lower_uuid(request_id) {
        return Err(validation("ProvisionPermissionSetRequestId must be a UUID."));
    }
    let operation = state
        .provisioning_operations
        .get(request_id)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| {
            not_found(format!(
                "Permission set provisioning operation not found: {request_id}"
            ))
        })?;
    Ok(json_response(json!({
        "PermissionSetProvisioningStatus": provisioning_status_node(&operation)
    })))
}

fn list_provisioning_status(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    if instance.account_instance {
        return Err(access_denied(
            "Permission sets are only available from an organization instance.",
        ));
    }
    let status = status_filter(body)?;
    let mut operations: Vec<ProvisioningOperation> = state
        .provisioning_operations
        .iter()
        .filter(|entry| {
            status
                .as_deref()
                .is_none_or(|wanted| entry.value().status == wanted)
        })
        .map(|entry| entry.value().clone())
        .collect();
    operations.sort_by(|a, b| a.request_id.cmp(&b.request_id));
    let items: Vec<Value> = operations
        .iter()
        .map(|operation| {
            json!({
                "RequestId": operation.request_id,
                "Status": operation.status,
                "CreatedDate": operation.created_date,
            })
        })
        .collect();
    Ok(json_response(paged_body(
        body,
        "PermissionSetsProvisioningStatus",
        items,
    )))
}

fn list_provisioned_to_account(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    if instance.account_instance {
        return Err(access_denied(
            "Permission sets are only available from an organization instance.",
        ));
    }
    let account_id = require_str(body, "AccountId")?;
    validate_account_id(account_id)?;
    let provisioning_status = optional_str(body, "ProvisioningStatus");
    if let Some(status) = provisioning_status {
        if !matches!(
            status,
            "LATEST_PERMISSION_SET_PROVISIONED" | "LATEST_PERMISSION_SET_NOT_PROVISIONED"
        ) {
            return Err(validation("ProvisioningStatus is invalid."));
        }
    }
    let mut arns: Vec<String> = state
        .permission_set_provisionings
        .iter()
        .filter(|entry| entry.value().account_id == account_id)
        .filter(|entry| {
            provisioning_status.is_none_or(|wanted| entry.value().status == wanted)
        })
        .map(|entry| entry.value().permission_set_arn.clone())
        .collect();
    arns.sort();
    arns.dedup();
    let items: Vec<Value> = arns.into_iter().map(Value::String).collect();
    Ok(json_response(paged_body(body, "PermissionSets", items)))
}

fn list_accounts_for_provisioned(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, require_str(body, "InstanceArn")?)?;
    if instance.account_instance {
        return Err(access_denied(
            "Permission sets are only available from an organization instance.",
        ));
    }
    let permission_set_arn = resolve_permission_set(state, require_str(body, "PermissionSetArn")?)?
        .permission_set_arn;
    let provisioning_status = optional_str(body, "ProvisioningStatus");
    if let Some(status) = provisioning_status {
        if !matches!(
            status,
            "LATEST_PERMISSION_SET_PROVISIONED" | "LATEST_PERMISSION_SET_NOT_PROVISIONED"
        ) {
            return Err(validation("ProvisioningStatus is invalid."));
        }
    }
    let mut accounts: Vec<String> = state
        .permission_set_provisionings
        .iter()
        .filter(|entry| entry.value().permission_set_arn == permission_set_arn)
        .filter(|entry| {
            provisioning_status.is_none_or(|wanted| entry.value().status == wanted)
        })
        .map(|entry| entry.value().account_id.clone())
        .collect();
    accounts.sort();
    accounts.dedup();
    let items: Vec<Value> = accounts.into_iter().map(Value::String).collect();
    Ok(json_response(paged_body(body, "AccountIds", items)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> SsoState {
        SsoState::new(&None)
    }

    fn body(value: Value) -> Value {
        value
    }

    async fn call(state: &SsoState, action: &str, payload: Value) -> (u16, Value) {
        let response = handle_request(state, &format!("SWBExternalService.{action}"), &payload).await;
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn only_instance_arn(state: &SsoState) -> String {
        state
            .instances
            .iter()
            .next()
            .map(|entry| entry.value().instance_arn.clone())
            .expect("bootstrap instance")
    }

    /// Rows persisted before the instance model and the new ARN shape must
    /// still deserialize and resolve to their instance.
    #[test]
    fn legacy_permission_set_rows_still_load() {
        let legacy_permission_set = serde_json::json!({
            "permission_set_arn": "arn:aws:sso:::instance/ssoins-7223b02a5d9f7c8e/ps-legacy-uuid",
            "name": "Legacy",
            "description": "stored before the ARN model",
            "session_duration": "PT1H",
            "created_date": "2026-01-01T00:00:00Z"
        });
        let legacy_assignment = serde_json::json!({
            "permission_set_arn": "arn:aws:sso:::instance/ssoins-7223b02a5d9f7c8e/ps-legacy-uuid",
            "principal_id": "8c1f2b7e-0000-0000-0000-000000000001",
            "principal_type": "USER",
            "target_id": "000000000000",
            "target_type": "AWS_ACCOUNT"
        });

        let permission_set: PermissionSet =
            serde_json::from_value(legacy_permission_set).expect("legacy permission set loads");
        let assignment: AccountAssignment =
            serde_json::from_value(legacy_assignment).expect("legacy assignment loads");
        assert!(permission_set.instance_arn.is_empty());
        assert_eq!(assignment.principal_type, "USER");

        let state = fresh();
        state
            .permission_sets
            .insert(permission_set.permission_set_arn.clone(), permission_set);
        state.account_assignments.insert(
            "legacy".to_owned(),
            assignment,
        );

        // The legacy ARN still resolves, and so does the instance implied by it.
        let resolved = resolve_permission_set(
            &state,
            "arn:aws:sso:::instance/ssoins-7223b02a5d9f7c8e/ps-legacy-uuid",
        )
        .expect("legacy ARN resolves");
        assert_eq!(resolved.name, "Legacy");
        assert_eq!(
            permission_set_instance(&state, &resolved).as_deref(),
            Some("arn:aws:sso:::instance/ssoins-7223b02a5d9f7c8e")
        );
    }

    #[tokio::test]
    async fn bootstrap_instance_is_listed_and_stable() {
        let state = fresh();
        let (_, first) = call(&state, "ListInstances", body(json!({}))).await;
        let instances = first["Instances"].as_array().expect("instances");
        assert_eq!(instances.len(), 1);
        let arn = instances[0]["InstanceArn"].as_str().unwrap();
        assert!(is_instance_arn(arn), "{arn} must match the documented pattern");
        assert_eq!(instances[0]["Status"], "ACTIVE");
        assert_eq!(instances[0]["PrimaryRegion"], REGION);

        // A second state built over the same (empty) db seeds the same ARN.
        let restarted = fresh();
        let (_, again) = call(&restarted, "ListInstances", body(json!({}))).await;
        assert_eq!(again["Instances"][0]["InstanceArn"], arn);
    }

    #[tokio::test]
    async fn permission_sets_enabled_cannot_be_disabled() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        let (status, payload) = call(
            &state,
            "UpdateInstance",
            body(json!({
                "InstanceArn": instance_arn,
                "PermissionSetsEnabled": false
            })),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(payload["__type"], "ValidationException");
        assert_eq!(
            payload["message"],
            "PermissionSetsEnabled only accepts true and cannot be disabled."
        );
    }

    #[tokio::test]
    async fn instance_arn_is_validated() {
        let state = fresh();
        let (status, payload) = call(
            &state,
            "DescribeInstance",
            body(json!({ "InstanceArn": "arn:aws:sso:::instance/nope" })),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(payload["message"], "InstanceArn is invalid.");
    }

    #[tokio::test]
    async fn issuer_update_cannot_change_issuer_url() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        let (_, created) = call(
            &state,
            "CreateTrustedTokenIssuer",
            body(json!({
                "InstanceArn": instance_arn,
                "Name": "issuer",
                "TrustedTokenIssuerType": "OIDC_JWT",
                "TrustedTokenIssuerConfiguration": {
                    "OidcJwtConfiguration": {
                        "ClaimAttributePath": "email",
                        "IdentityStoreAttributePath": "emails.value",
                        "IssuerUrl": "https://example.com",
                        "JwksRetrievalOption": "OPEN_ID_DISCOVERY"
                    }
                }
            })),
        )
        .await;
        let issuer_arn = created["TrustedTokenIssuerArn"].as_str().unwrap().to_owned();
        assert!(is_trusted_token_issuer_arn(&issuer_arn));

        let (status, payload) = call(
            &state,
            "UpdateTrustedTokenIssuer",
            body(json!({
                "TrustedTokenIssuerArn": issuer_arn,
                "TrustedTokenIssuerConfiguration": {
                    "OidcJwtConfiguration": { "IssuerUrl": "https://other.example.com" }
                }
            })),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(payload["__type"], "ValidationException");
        assert_eq!(payload["message"], "IssuerUrl cannot be updated.");
    }

    #[tokio::test]
    async fn issuer_client_token_is_idempotent() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        let request = |url: &str| {
            json!({
                "InstanceArn": instance_arn,
                "Name": "issuer",
                "TrustedTokenIssuerType": "OIDC_JWT",
                "ClientToken": "same-token",
                "TrustedTokenIssuerConfiguration": {
                    "OidcJwtConfiguration": {
                        "ClaimAttributePath": "email",
                        "IdentityStoreAttributePath": "emails.value",
                        "IssuerUrl": url,
                        "JwksRetrievalOption": "OPEN_ID_DISCOVERY"
                    }
                }
            })
        };

        let (_, first) =
            call(&state, "CreateTrustedTokenIssuer", request("https://example.com")).await;
        let (_, second) =
            call(&state, "CreateTrustedTokenIssuer", request("https://example.com")).await;
        assert_eq!(first["TrustedTokenIssuerArn"], second["TrustedTokenIssuerArn"]);

        let (status, payload) = call(
            &state,
            "CreateTrustedTokenIssuer",
            request("https://other.example.com"),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(payload["__type"], "IdempotentParameterMismatch");
        assert_eq!(
            payload["message"],
            "ClientToken was reused with different request parameters."
        );
    }

    #[tokio::test]
    async fn tags_follow_the_change_and_unknown_arns_are_not_found() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        let (_, created) = call(
            &state,
            "CreateTrustedTokenIssuer",
            body(json!({
                "InstanceArn": instance_arn,
                "Name": "tagged",
                "TrustedTokenIssuerType": "OIDC_JWT",
                "Tags": [{ "Key": "env", "Value": "lab" }],
                "TrustedTokenIssuerConfiguration": {
                    "OidcJwtConfiguration": {
                        "ClaimAttributePath": "email",
                        "IdentityStoreAttributePath": "emails.value",
                        "IssuerUrl": "https://example.com",
                        "JwksRetrievalOption": "OPEN_ID_DISCOVERY"
                    }
                }
            })),
        )
        .await;
        let arn = created["TrustedTokenIssuerArn"].as_str().unwrap().to_owned();

        let (_, listed) = call(&state, "ListTagsForResource", body(json!({ "ResourceArn": arn }))).await;
        assert_eq!(listed["Tags"][0]["Key"], "env");

        let (status, _) = call(
            &state,
            "UntagResource",
            body(json!({ "ResourceArn": arn, "TagKeys": ["env"] })),
        )
        .await;
        assert_eq!(status, 200);

        let (_, after) = call(&state, "ListTagsForResource", body(json!({ "ResourceArn": arn }))).await;
        assert_eq!(after["Tags"].as_array().unwrap().len(), 0);

        let missing = global_arn(
            ACCOUNT_ID,
            "trustedTokenIssuer/ssoins-7223b02a5d9f7c8e/tti-00000000-0000-0000-0000-000000000000",
        );
        let (status, payload) = call(
            &state,
            "ListTagsForResource",
            body(json!({ "ResourceArn": missing })),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(payload["__type"], "ResourceNotFoundException");
    }

    #[tokio::test]
    async fn untag_rejects_an_empty_key_list() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        let (status, payload) = call(
            &state,
            "UntagResource",
            body(json!({ "ResourceArn": instance_arn, "TagKeys": [] })),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(
            payload["message"],
            "TagKeys must contain between 1 and 75 entries."
        );
    }

    #[tokio::test]
    async fn regions_follow_the_instance() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);

        let (status, payload) = call(
            &state,
            "AddRegion",
            body(json!({ "InstanceArn": instance_arn, "RegionName": "eu-west-1" })),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(payload["Status"], "ADDING");

        let (_, listed) = call(&state, "ListRegions", body(json!({ "InstanceArn": instance_arn }))).await;
        let names: Vec<&str> = listed["Regions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|region| region["RegionName"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec![REGION, "eu-west-1"]);

        let (_, described) = call(
            &state,
            "DescribeRegion",
            body(json!({ "InstanceArn": instance_arn, "RegionName": "eu-west-1" })),
        )
        .await;
        assert_eq!(described["Status"], "ACTIVE");
        assert_eq!(described["IsPrimaryRegion"], false);

        let (status, _) = call(
            &state,
            "RemoveRegion",
            body(json!({ "InstanceArn": instance_arn, "RegionName": "eu-west-1" })),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(state.regions.len(), 0);

        let (status, payload) = call(
            &state,
            "AddRegion",
            body(json!({ "InstanceArn": instance_arn, "RegionName": REGION })),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(payload["__type"], "ConflictException");
    }

    #[tokio::test]
    async fn access_control_configuration_round_trips() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        let configuration = json!({
            "InstanceArn": instance_arn,
            "InstanceAccessControlAttributeConfiguration": {
                "AccessControlAttributes": [
                    { "Key": "department", "Value": { "Source": ["${path:enterprise.department}"] } }
                ]
            }
        });

        let (status, _) = call(
            &state,
            "CreateInstanceAccessControlAttributeConfiguration",
            configuration.clone(),
        )
        .await;
        assert_eq!(status, 200);

        let (status, payload) = call(
            &state,
            "CreateInstanceAccessControlAttributeConfiguration",
            configuration.clone(),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(payload["__type"], "ConflictException");

        let (_, described) = call(
            &state,
            "DescribeInstanceAccessControlAttributeConfiguration",
            body(json!({ "InstanceArn": instance_arn })),
        )
        .await;
        assert_eq!(
            described["InstanceAccessControlAttributeConfiguration"]["AccessControlAttributes"][0]["Key"],
            "department"
        );

        let (status, _) = call(
            &state,
            "DeleteInstanceAccessControlAttributeConfiguration",
            body(json!({ "InstanceArn": instance_arn })),
        )
        .await;
        assert_eq!(status, 200);

        let (status, payload) = call(
            &state,
            "DescribeInstanceAccessControlAttributeConfiguration",
            body(json!({ "InstanceArn": instance_arn })),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(payload["__type"], "ResourceNotFoundException");
    }

    #[tokio::test]
    async fn permission_set_arns_use_the_documented_shape() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        let (_, created) = call(
            &state,
            "CreatePermissionSet",
            body(json!({ "InstanceArn": instance_arn, "Name": "Admin" })),
        )
        .await;
        let arn = created["PermissionSet"]["PermissionSetArn"].as_str().unwrap();
        assert!(
            arn.starts_with("arn:aws:sso:::permissionSet/ssoins-"),
            "{arn} must name the instance, not embed the instance ARN"
        );
        assert!(arn.contains("/ps-"));
    }

    #[tokio::test]
    async fn permission_set_lifecycle_updates_and_describes() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        let (_, created) = call(
            &state,
            "CreatePermissionSet",
            body(json!({
                "InstanceArn": instance_arn,
                "Name": "Admin",
                "Description": "first",
                "SessionDuration": "PT2H"
            })),
        )
        .await;
        let arn = created["PermissionSet"]["PermissionSetArn"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(created["PermissionSet"]["SessionDuration"], "PT2H");

        let (status, payload) = call(
            &state,
            "CreatePermissionSet",
            body(json!({ "InstanceArn": instance_arn, "Name": "Admin" })),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(payload["__type"], "ConflictException");
        assert_eq!(payload["message"], "Permission set already exists: Admin");

        let (status, _) = call(
            &state,
            "UpdatePermissionSet",
            body(json!({
                "InstanceArn": instance_arn,
                "PermissionSetArn": arn,
                "Description": "second",
                "SessionDuration": "PT8H"
            })),
        )
        .await;
        assert_eq!(status, 200);

        let (_, described) = call(
            &state,
            "DescribePermissionSet",
            body(json!({ "InstanceArn": instance_arn, "PermissionSetArn": arn })),
        )
        .await;
        assert_eq!(described["PermissionSet"]["Description"], "second");
        assert_eq!(described["PermissionSet"]["SessionDuration"], "PT8H");

        let (status, _) = call(
            &state,
            "DeletePermissionSet",
            body(json!({ "InstanceArn": instance_arn, "PermissionSetArn": arn })),
        )
        .await;
        assert_eq!(status, 200);
        let (status, payload) = call(
            &state,
            "DescribePermissionSet",
            body(json!({ "InstanceArn": instance_arn, "PermissionSetArn": arn })),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(payload["__type"], "ResourceNotFoundException");
        assert_eq!(
            payload["message"],
            format!("Permission set not found: {arn}")
        );
    }

    #[tokio::test]
    async fn policies_round_trip_and_duplicate_attach_conflicts() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        let (_, created) = call(
            &state,
            "CreatePermissionSet",
            body(json!({ "InstanceArn": instance_arn, "Name": "Policies" })),
        )
        .await;
        let arn = created["PermissionSet"]["PermissionSetArn"]
            .as_str()
            .unwrap()
            .to_owned();

        let managed = json!({
            "InstanceArn": instance_arn,
            "PermissionSetArn": arn,
            "ManagedPolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
        });
        let (status, _) = call(&state, "AttachManagedPolicyToPermissionSet", managed.clone()).await;
        assert_eq!(status, 200);
        let (status, payload) =
            call(&state, "AttachManagedPolicyToPermissionSet", managed).await;
        assert_eq!(status, 400);
        assert_eq!(payload["__type"], "ConflictException");
        assert_eq!(
            payload["message"],
            "The managed policy is already attached to the permission set."
        );

        let (_, listed) = call(
            &state,
            "ListManagedPoliciesInPermissionSet",
            body(json!({ "InstanceArn": instance_arn, "PermissionSetArn": arn })),
        )
        .await;
        assert_eq!(listed["AttachedManagedPolicies"][0]["Name"], "AdministratorAccess");

        let reference = json!({
            "InstanceArn": instance_arn,
            "PermissionSetArn": arn,
            "CustomerManagedPolicyReference": { "Name": "Custom", "Path": "/team/" }
        });
        let (status, _) =
            call(&state, "AttachCustomerManagedPolicyReferenceToPermissionSet", reference.clone())
                .await;
        assert_eq!(status, 200);
        let (_, listed) = call(
            &state,
            "ListCustomerManagedPolicyReferencesInPermissionSet",
            body(json!({ "InstanceArn": instance_arn, "PermissionSetArn": arn })),
        )
        .await;
        assert_eq!(listed["CustomerManagedPolicyReferences"][0]["Name"], "Custom");
        assert_eq!(listed["CustomerManagedPolicyReferences"][0]["Path"], "/team/");
        let (status, _) =
            call(&state, "DetachCustomerManagedPolicyReferenceFromPermissionSet", reference).await;
        assert_eq!(status, 200);

        let policy = r#"{"Version":"2012-10-17","Statement":[]}"#;
        let (status, _) = call(
            &state,
            "PutInlinePolicyToPermissionSet",
            body(json!({
                "InstanceArn": instance_arn,
                "PermissionSetArn": arn,
                "InlinePolicy": policy
            })),
        )
        .await;
        assert_eq!(status, 200);
        let (_, got) = call(
            &state,
            "GetInlinePolicyForPermissionSet",
            body(json!({ "InstanceArn": instance_arn, "PermissionSetArn": arn })),
        )
        .await;
        assert_eq!(got["InlinePolicy"], policy);
        let (status, _) = call(
            &state,
            "DeleteInlinePolicyFromPermissionSet",
            body(json!({ "InstanceArn": instance_arn, "PermissionSetArn": arn })),
        )
        .await;
        assert_eq!(status, 200);

        let (status, _) = call(
            &state,
            "PutPermissionsBoundaryToPermissionSet",
            body(json!({
                "InstanceArn": instance_arn,
                "PermissionSetArn": arn,
                "PermissionsBoundary": { "ManagedPolicyArn": "arn:aws:iam::aws:policy/PowerUserAccess" }
            })),
        )
        .await;
        assert_eq!(status, 200);
        let (_, boundary) = call(
            &state,
            "GetPermissionsBoundaryForPermissionSet",
            body(json!({ "InstanceArn": instance_arn, "PermissionSetArn": arn })),
        )
        .await;
        assert_eq!(
            boundary["PermissionsBoundary"]["ManagedPolicyArn"],
            "arn:aws:iam::aws:policy/PowerUserAccess"
        );
        let (status, _) = call(
            &state,
            "DeletePermissionsBoundaryFromPermissionSet",
            body(json!({ "InstanceArn": instance_arn, "PermissionSetArn": arn })),
        )
        .await;
        assert_eq!(status, 200);
    }

    #[tokio::test]
    async fn assignment_creation_status_reports_success() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        let (_, created) = call(
            &state,
            "CreatePermissionSet",
            body(json!({ "InstanceArn": instance_arn, "Name": "Assigned" })),
        )
        .await;
        let arn = created["PermissionSet"]["PermissionSetArn"]
            .as_str()
            .unwrap()
            .to_owned();
        let assignment = json!({
            "InstanceArn": instance_arn,
            "PermissionSetArn": arn,
            "PrincipalId": "8c1f2b7e-0000-0000-0000-000000000001",
            "PrincipalType": "USER",
            "TargetId": "111122223333",
            "TargetType": "AWS_ACCOUNT"
        });
        let (_, created_status) =
            call(&state, "CreateAccountAssignment", assignment.clone()).await;
        assert_eq!(
            created_status["AccountAssignmentCreationStatus"]["Status"],
            "SUCCEEDED"
        );
        assert_eq!(
            created_status["AccountAssignmentCreationStatus"]["PrincipalId"],
            "8c1f2b7e-0000-0000-0000-000000000001"
        );
        assert_eq!(
            created_status["AccountAssignmentCreationStatus"]["TargetId"],
            "111122223333"
        );
        let request_id = created_status["AccountAssignmentCreationStatus"]["RequestId"]
            .as_str()
            .unwrap()
            .to_owned();

        let (_, described) = call(
            &state,
            "DescribeAccountAssignmentCreationStatus",
            body(json!({
                "InstanceArn": instance_arn,
                "AccountAssignmentCreationRequestId": request_id
            })),
        )
        .await;
        assert_eq!(
            described["AccountAssignmentCreationStatus"]["Status"],
            "SUCCEEDED"
        );
        assert_eq!(
            described["AccountAssignmentCreationStatus"]["PrincipalId"],
            "8c1f2b7e-0000-0000-0000-000000000001"
        );
        assert_eq!(
            described["AccountAssignmentCreationStatus"]["TargetId"],
            "111122223333"
        );

        let (_, deleted) = call(&state, "DeleteAccountAssignment", assignment).await;
        assert_eq!(
            deleted["AccountAssignmentDeletionStatus"]["Status"],
            "SUCCEEDED"
        );
        let deletion_id = deleted["AccountAssignmentDeletionStatus"]["RequestId"]
            .as_str()
            .unwrap()
            .to_owned();
        let (_, described_deletion) = call(
            &state,
            "DescribeAccountAssignmentDeletionStatus",
            body(json!({
                "InstanceArn": instance_arn,
                "AccountAssignmentDeletionRequestId": deletion_id
            })),
        )
        .await;
        assert_eq!(
            described_deletion["AccountAssignmentDeletionStatus"]["Status"],
            "SUCCEEDED"
        );
    }

    #[tokio::test]
    async fn status_filter_rejects_done() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        for action in [
            "ListAccountAssignmentCreationStatus",
            "ListAccountAssignmentDeletionStatus",
            "ListPermissionSetProvisioningStatus",
        ] {
            let (status, payload) = call(
                &state,
                action,
                body(json!({ "InstanceArn": instance_arn, "Filter": { "Status": "DONE" } })),
            )
            .await;
            assert_eq!(status, 400, "{action}");
            assert_eq!(payload["__type"], "ValidationException");
            assert_eq!(payload["message"], "Filter.Status is invalid.");
        }
    }

    #[tokio::test]
    async fn deleting_a_permission_set_removes_assignments_provisionings_and_tags() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        let (_, created) = call(
            &state,
            "CreatePermissionSet",
            body(json!({ "InstanceArn": instance_arn, "Name": "Cascade" })),
        )
        .await;
        let arn = created["PermissionSet"]["PermissionSetArn"]
            .as_str()
            .unwrap()
            .to_owned();
        call(
            &state,
            "TagResource",
            body(json!({
                "ResourceArn": arn,
                "Tags": [{ "Key": "env", "Value": "lab" }]
            })),
        )
        .await;
        call(
            &state,
            "CreateAccountAssignment",
            body(json!({
                "InstanceArn": instance_arn,
                "PermissionSetArn": arn,
                "PrincipalId": "8c1f2b7e-0000-0000-0000-000000000001",
                "PrincipalType": "USER",
                "TargetId": "111122223333",
                "TargetType": "AWS_ACCOUNT"
            })),
        )
        .await;
        assert_eq!(state.account_assignments.len(), 1);
        assert_eq!(state.permission_set_provisionings.len(), 1);

        let (status, _) = call(
            &state,
            "DeletePermissionSet",
            body(json!({ "InstanceArn": instance_arn, "PermissionSetArn": arn })),
        )
        .await;
        assert_eq!(status, 200);
        assert!(state.account_assignments.is_empty());
        assert!(state.permission_set_provisionings.is_empty());
        assert!(state.resource_tags.get(&arn).is_none());
    }

    #[tokio::test]
    async fn deleted_assignment_is_gone_from_every_list() {
        let state = fresh();
        let instance_arn = only_instance_arn(&state);
        let mut permission_sets = Vec::new();
        for name in ["SetOne", "SetTwo"] {
            let (_, created) = call(
                &state,
                "CreatePermissionSet",
                body(json!({ "InstanceArn": instance_arn, "Name": name })),
            )
            .await;
            permission_sets.push(
                created["PermissionSet"]["PermissionSetArn"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
        }
        let accounts = ["111122223333", "444455556666"];
        let principals = [
            ("8c1f2b7e-0000-0000-0000-000000000001", "USER"),
            ("8c1f2b7e-0000-0000-0000-000000000002", "GROUP"),
        ];
        let request = |arn: &str, account: &str, principal: &str, kind: &str| {
            json!({
                "InstanceArn": instance_arn,
                "PermissionSetArn": arn,
                "PrincipalId": principal,
                "PrincipalType": kind,
                "TargetId": account,
                "TargetType": "AWS_ACCOUNT"
            })
        };
        for arn in &permission_sets {
            for account in accounts {
                for (principal, kind) in principals {
                    let (status, _) = call(
                        &state,
                        "CreateAccountAssignment",
                        body(request(arn, account, principal, kind)),
                    )
                    .await;
                    assert_eq!(status, 200);
                }
            }
        }
        assert_eq!(state.account_assignments.len(), 8);

        for arn in &permission_sets {
            for account in accounts {
                for (principal, kind) in principals {
                    let (status, _) = call(
                        &state,
                        "DeleteAccountAssignment",
                        body(request(arn, account, principal, kind)),
                    )
                    .await;
                    assert_eq!(status, 200);
                }
            }
        }

        for arn in &permission_sets {
            for account in accounts {
                let (_, listed) = call(
                    &state,
                    "ListAccountAssignments",
                    body(json!({
                        "InstanceArn": instance_arn,
                        "AccountId": account,
                        "PermissionSetArn": arn
                    })),
                )
                .await;
                assert!(
                    listed["AccountAssignments"].as_array().unwrap().is_empty(),
                    "ListAccountAssignments {arn} {account}: {listed}"
                );
            }
        }
        for (principal, kind) in principals {
            let (_, listed) = call(
                &state,
                "ListAccountAssignmentsForPrincipal",
                body(json!({
                    "InstanceArn": instance_arn,
                    "PrincipalId": principal,
                    "PrincipalType": kind
                })),
            )
            .await;
            assert!(
                listed["AccountAssignments"].as_array().unwrap().is_empty(),
                "ListAccountAssignmentsForPrincipal {principal}: {listed}"
            );
        }
        for account in accounts {
            let (_, listed) = call(
                &state,
                "ListPermissionSetsProvisionedToAccount",
                body(json!({ "InstanceArn": instance_arn, "AccountId": account })),
            )
            .await;
            assert!(
                listed["PermissionSets"].as_array().unwrap().is_empty(),
                "ListPermissionSetsProvisionedToAccount {account}: {listed}"
            );
        }
        for arn in &permission_sets {
            let (_, listed) = call(
                &state,
                "ListAccountsForProvisionedPermissionSet",
                body(json!({ "InstanceArn": instance_arn, "PermissionSetArn": arn })),
            )
            .await;
            assert!(
                listed["AccountIds"].as_array().unwrap().is_empty(),
                "ListAccountsForProvisionedPermissionSet {arn}: {listed}"
            );
        }
    }
}
