use crate::persistence::PersistedDashMap;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rand::RngExt;
use serde_json::{json, Value};

use crate::config::account_id;
use crate::error::LawsError;

const ROOT_ID: &str = "r-root";
const SERVICE_PREFIX: &str = "service:";
const POLICY_TYPE_PREFIX: &str = "policy-type:";
const CLOUDTRAIL: &str = "cloudtrail.amazonaws.com";

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct OrgAccount {
    pub id: String,
    pub name: String,
    pub email: String,
    pub status: String,
    pub arn: String,
    pub joined_method: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct OrganizationalUnit {
    pub id: String,
    pub name: String,
    pub arn: String,
}

/// Policies are stored and attached, but not enforced on other services.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct OrgPolicy {
    pub id: String,
    pub arn: String,
    pub name: String,
    pub description: String,
    pub policy_type: String,
    pub content: String,
    pub targets: Vec<String>,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct OrganizationsState {
    pub organization: PersistedDashMap<Value>,
    pub accounts: PersistedDashMap<OrgAccount>,
    pub organizational_units: PersistedDashMap<OrganizationalUnit>,
    pub policies: PersistedDashMap<OrgPolicy>,
    /// Child ID to parent ID. A missing entry means the root.
    pub parents: PersistedDashMap<String>,
    /// Resource ID to its list of `{Key, Value}` tags.
    pub tags: PersistedDashMap<Value>,
    /// Trusted services and policy types that are switched on, by prefixed name.
    pub enabled: PersistedDashMap<String>,
    /// When an account became the administrator of a service, by `service/account`.
    pub delegated: PersistedDashMap<i64>,
}

impl OrganizationsState {
    pub fn new(db: &Option<std::sync::Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            organization: PersistedDashMap::new("organizations_organization", db),
            accounts: PersistedDashMap::new("organizations_accounts", db),
            organizational_units: PersistedDashMap::new("organizations_organizational_units", db),
            policies: PersistedDashMap::new("organizations_policies", db),
            parents: PersistedDashMap::new("organizations_parents", db),
            tags: PersistedDashMap::new("organizations_tags", db),
            enabled: PersistedDashMap::new("organizations_enabled", db),
            delegated: PersistedDashMap::new("organizations_delegated", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Request handler
// ---------------------------------------------------------------------------

pub async fn handle_request(state: &OrganizationsState, target: &str, payload: &Value) -> Response {
    let action = target.rsplit('.').next().unwrap_or(target);

    match dispatch(state, action, payload) {
        Ok(body) => (
            StatusCode::OK,
            [("Content-Type", "application/x-amz-json-1.1")],
            body.to_string(),
        )
            .into_response(),
        Err(e) => e.into_response(),
    }
}

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn dispatch(state: &OrganizationsState, action: &str, payload: &Value) -> Result<Value, LawsError> {
    let _turn = crate::persistence::take_turn(&TURN);
    match action {
        "CreateOrganization" => create_organization(state, payload),
        "DescribeOrganization" => Ok(json!({ "Organization": organization(state)? })),
        "ListRoots" => list_roots(state),
        "ListAccounts" => list_accounts(state, None),
        "ListAccountsForParent" => list_accounts(state, Some(required(payload, "ParentId")?)),
        "CreateAccount" => create_account(state, payload),
        "DescribeCreateAccountStatus" => describe_create_account_status(state, payload),
        "DescribeAccount" => describe_account(state, payload),
        "MoveAccount" => move_account(state, payload),
        "CreateOrganizationalUnit" => create_organizational_unit(state, payload),
        "DescribeOrganizationalUnit" => describe_organizational_unit(state, payload),
        "ListOrganizationalUnitsForParent" => list_organizational_units(state, payload),
        "ListParents" => list_parents(state, payload),
        "EnablePolicyType" => set_policy_type(state, payload, true),
        "DisablePolicyType" => set_policy_type(state, payload, false),
        "EnableAWSServiceAccess" => set_service_access(state, payload, true),
        "DisableAWSServiceAccess" => set_service_access(state, payload, false),
        "ListAWSServiceAccessForOrganization" => list_service_access(state),
        "RegisterDelegatedAdministrator" => set_delegated(
            state,
            required(payload, "AccountId")?,
            required(payload, "ServicePrincipal")?,
            true,
        ),
        "DeregisterDelegatedAdministrator" => set_delegated(
            state,
            required(payload, "AccountId")?,
            required(payload, "ServicePrincipal")?,
            false,
        ),
        "ListDelegatedAdministrators" => list_delegated(state, payload),
        // These two belong to CloudTrail, which registers the account here
        "RegisterOrganizationDelegatedAdmin" => set_delegated(
            state,
            required(payload, "MemberAccountId")?,
            CLOUDTRAIL,
            true,
        ),
        "DeregisterOrganizationDelegatedAdmin" => set_delegated(
            state,
            required(payload, "DelegatedAdminAccountId")?,
            CLOUDTRAIL,
            false,
        ),
        "CreatePolicy" => create_policy(state, payload),
        "DescribePolicy" => Ok(json!({ "Policy": policy_json(&policy(state, payload)?) })),
        "UpdatePolicy" => update_policy(state, payload),
        "DeletePolicy" => delete_policy(state, payload),
        "ListPolicies" => list_policies(state, payload, None),
        "ListPoliciesForTarget" => {
            list_policies(state, payload, Some(required(payload, "TargetId")?))
        }
        "AttachPolicy" => attach_policy(state, payload),
        "DetachPolicy" => detach_policy(state, payload),
        "ListTargetsForPolicy" => list_targets(state, payload),
        "TagResource" => tag_resource(state, payload),
        "UntagResource" => untag_resource(state, payload),
        "ListTagsForResource" => {
            let id = required(payload, "ResourceId")?;
            Ok(json!({ "Tags": tags_of(state, id) }))
        }
        _ => Err(LawsError::InvalidRequest(format!(
            "Unknown action: {action}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn fault(code: &'static str, message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code,
        status: 400,
        message: message.into(),
    }
}

fn required<'a>(payload: &'a Value, name: &str) -> Result<&'a str, LawsError> {
    payload[name]
        .as_str()
        .ok_or_else(|| fault("InvalidInputException", format!("Missing {name}")))
}

fn random_suffix() -> String {
    rand::rng()
        .sample_iter(&rand::distr::Alphanumeric)
        .take(10)
        .map(|c| char::from(c).to_ascii_lowercase())
        .collect()
}

fn random_account_id() -> String {
    let mut rng = rand::rng();
    format!("{:012}", rng.random_range(100000000000u64..999999999999u64))
}

fn organization(state: &OrganizationsState) -> Result<Value, LawsError> {
    state
        .organization
        .get("default")
        .map(|org| org.value().clone())
        .ok_or_else(|| {
            fault(
                "AWSOrganizationsNotInUseException",
                "Your account is not a member of an organization.",
            )
        })
}

/// Builds an ARN such as `arn:aws:organizations::111:ou/o-abc/ou-def`.
fn arn(state: &OrganizationsState, kind: &str, id: &str) -> Result<String, LawsError> {
    let org = organization(state)?;
    let org_id = org["Id"].as_str().unwrap_or_default();
    Ok(format!(
        "arn:aws:organizations::{}:{kind}/{org_id}/{id}",
        account_id()
    ))
}

fn parent_of(state: &OrganizationsState, child: &str) -> String {
    state
        .parents
        .get(child)
        .map(|p| p.value().clone())
        .unwrap_or_else(|| ROOT_ID.to_string())
}

fn check_parent(state: &OrganizationsState, id: &str) -> Result<(), LawsError> {
    if id == ROOT_ID || state.organizational_units.contains_key(id) {
        return Ok(());
    }
    Err(fault(
        "ParentNotFoundException",
        format!("Parent '{id}' not found"),
    ))
}

fn tags_of(state: &OrganizationsState, id: &str) -> Vec<Value> {
    state
        .tags
        .get(id)
        .and_then(|t| t.value().as_array().cloned())
        .unwrap_or_default()
}

fn save_new_tags(state: &OrganizationsState, id: &str, payload: &Value) {
    if payload["Tags"].is_array() {
        state.tags.insert(id.to_string(), payload["Tags"].clone());
    }
}

fn account_to_json(a: &OrgAccount) -> Value {
    json!({
        "Id": a.id,
        "Name": a.name,
        "Email": a.email,
        "Status": a.status,
        "State": a.status,
        "Arn": a.arn,
        "JoinedMethod": a.joined_method,
    })
}

fn ou_to_json(ou: &OrganizationalUnit) -> Value {
    json!({ "Id": ou.id, "Name": ou.name, "Arn": ou.arn })
}

fn policy_summary(p: &OrgPolicy) -> Value {
    json!({
        "Id": p.id,
        "Arn": p.arn,
        "Name": p.name,
        "Description": p.description,
        "Type": p.policy_type,
        "AwsManaged": false,
    })
}

fn policy_json(p: &OrgPolicy) -> Value {
    json!({ "PolicySummary": policy_summary(p), "Content": p.content })
}

fn policy(state: &OrganizationsState, payload: &Value) -> Result<OrgPolicy, LawsError> {
    let id = required(payload, "PolicyId")?;
    state
        .policies
        .get(id)
        .map(|p| p.value().clone())
        .ok_or_else(|| {
            fault(
                "PolicyNotFoundException",
                format!("Policy '{id}' not found"),
            )
        })
}

fn check_content(content: &str) -> Result<(), LawsError> {
    match serde_json::from_str::<Value>(content) {
        Ok(Value::Object(_)) => Ok(()),
        _ => Err(fault(
            "MalformedPolicyDocumentException",
            "The policy content is not a JSON object.",
        )),
    }
}

// ---------------------------------------------------------------------------
// Organization and root
// ---------------------------------------------------------------------------

fn create_organization(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    if state.organization.contains_key("default") {
        return Err(fault(
            "AlreadyInOrganizationException",
            "This account already belongs to an organization.",
        ));
    }

    let id = account_id();
    let org_id = format!("o-{}", random_suffix());
    let email = "master@example.com";
    let org = json!({
        "Id": org_id,
        "Arn": format!("arn:aws:organizations::{id}:organization/{org_id}"),
        "MasterAccountId": id,
        "MasterAccountArn": format!("arn:aws:organizations::{id}:account/{org_id}/{id}"),
        "MasterAccountEmail": email,
        "FeatureSet": payload["FeatureSet"].as_str().unwrap_or("ALL"),
    });
    state
        .organization
        .insert("default".to_string(), org.clone());

    // The management account is a member of its own organization.
    state.accounts.insert(
        id.to_string(),
        OrgAccount {
            id: id.to_string(),
            name: "management".to_string(),
            email: email.to_string(),
            status: "ACTIVE".to_string(),
            arn: arn(state, "account", id)?,
            joined_method: "INVITED".to_string(),
        },
    );

    Ok(json!({ "Organization": org }))
}

fn enabled_names(state: &OrganizationsState, prefix: &str) -> Vec<String> {
    let mut names: Vec<String> = state
        .enabled
        .iter()
        .filter_map(|e| e.key().strip_prefix(prefix).map(str::to_string))
        .collect();
    names.sort();
    names
}

fn root_json(state: &OrganizationsState) -> Result<Value, LawsError> {
    let types: Vec<Value> = enabled_names(state, POLICY_TYPE_PREFIX)
        .iter()
        .map(|t| json!({ "Type": t, "Status": "ENABLED" }))
        .collect();
    Ok(json!({
        "Id": ROOT_ID,
        "Arn": arn(state, "root", ROOT_ID)?,
        "Name": "Root",
        "PolicyTypes": types,
    }))
}

fn list_roots(state: &OrganizationsState) -> Result<Value, LawsError> {
    Ok(json!({ "Roots": [root_json(state)?] }))
}

fn set_policy_type(
    state: &OrganizationsState,
    payload: &Value,
    on: bool,
) -> Result<Value, LawsError> {
    let policy_type = required(payload, "PolicyType")?;
    if required(payload, "RootId")? != ROOT_ID {
        return Err(fault("RootNotFoundException", "Root not found"));
    }
    let key = format!("{POLICY_TYPE_PREFIX}{policy_type}");
    match (on, state.enabled.contains_key(&key)) {
        (true, true) => {
            return Err(fault(
                "PolicyTypeAlreadyEnabledException",
                format!("{policy_type} is already enabled"),
            ))
        }
        (false, false) => {
            return Err(fault(
                "PolicyTypeNotEnabledException",
                format!("{policy_type} is not enabled"),
            ))
        }
        (true, false) => {
            state.enabled.insert(key, chrono::Utc::now().to_rfc3339());
        }
        (false, true) => {
            state.enabled.remove(&key);
        }
    }
    Ok(json!({ "Root": root_json(state)? }))
}

fn set_service_access(
    state: &OrganizationsState,
    payload: &Value,
    on: bool,
) -> Result<Value, LawsError> {
    organization(state)?;
    let key = format!("{SERVICE_PREFIX}{}", required(payload, "ServicePrincipal")?);
    if on {
        state.enabled.insert(key, chrono::Utc::now().to_rfc3339());
    } else {
        state.enabled.remove(&key);
    }
    Ok(json!({}))
}

fn list_service_access(state: &OrganizationsState) -> Result<Value, LawsError> {
    organization(state)?;
    let services: Vec<Value> = enabled_names(state, SERVICE_PREFIX)
        .iter()
        .map(|s| json!({ "ServicePrincipal": s }))
        .collect();
    Ok(json!({ "EnabledServicePrincipals": services }))
}

fn set_delegated(
    state: &OrganizationsState,
    id: &str,
    service: &str,
    on: bool,
) -> Result<Value, LawsError> {
    account(state, id)?;
    let key = format!("{service}/{id}");
    match (on, state.delegated.contains_key(&key)) {
        (true, true) => Err(fault(
            "AccountAlreadyRegisteredException",
            format!("Account '{id}' is already an administrator of {service}"),
        )),
        (false, false) => Err(fault(
            "AccountNotRegisteredException",
            format!("Account '{id}' is not an administrator of {service}"),
        )),
        (true, false) => {
            state.delegated.insert(key, chrono::Utc::now().timestamp());
            Ok(json!({}))
        }
        (false, true) => {
            state.delegated.remove(&key);
            Ok(json!({}))
        }
    }
}

fn list_delegated(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    organization(state)?;
    let wanted = payload["ServicePrincipal"].as_str();
    let mut found = std::collections::BTreeMap::new();
    for entry in state.delegated.iter() {
        let (service, id) = entry.key().split_once('/').unwrap_or_default();
        if wanted.is_none_or(|w| w == service) {
            let mut out = account_to_json(&account(state, id)?);
            out["DelegationEnabledDate"] = json!(*entry.value());
            found.insert(id.to_string(), out);
        }
    }
    let list: Vec<Value> = found.into_values().collect();
    Ok(json!({ "DelegatedAdministrators": list }))
}

// ---------------------------------------------------------------------------
// Accounts and units
// ---------------------------------------------------------------------------

fn list_accounts(state: &OrganizationsState, parent: Option<&str>) -> Result<Value, LawsError> {
    organization(state)?;
    let mut accounts: Vec<OrgAccount> = state.accounts.iter().map(|e| e.value().clone()).collect();
    accounts.retain(|a| parent.is_none_or(|p| parent_of(state, &a.id) == p));
    accounts.sort_by(|a, b| a.id.cmp(&b.id));
    let accounts: Vec<Value> = accounts.iter().map(account_to_json).collect();
    Ok(json!({ "Accounts": accounts }))
}

fn create_account(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    let name = required(payload, "AccountName")?;
    let email = required(payload, "Email")?;
    let id = random_account_id();

    let account = OrgAccount {
        id: id.clone(),
        name: name.to_string(),
        email: email.to_string(),
        status: "ACTIVE".to_string(),
        arn: arn(state, "account", &id)?,
        joined_method: "CREATED".to_string(),
    };
    let status = create_status(&account);
    save_new_tags(state, &id, payload);
    state.accounts.insert(id, account);
    Ok(status)
}

/// The request ID carries the account ID, so its status needs no extra table.
fn create_status(account: &OrgAccount) -> Value {
    json!({
        "CreateAccountStatus": {
            "Id": format!("car-{}", account.id),
            "AccountId": account.id,
            "AccountName": account.name,
            "State": "SUCCEEDED",
        }
    })
}

fn describe_create_account_status(
    state: &OrganizationsState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let request = required(payload, "CreateAccountRequestId")?;
    request
        .strip_prefix("car-")
        .and_then(|id| state.accounts.get(id))
        .map(|a| create_status(a.value()))
        .ok_or_else(|| {
            fault(
                "CreateAccountStatusNotFoundException",
                format!("Request '{request}' not found"),
            )
        })
}

fn account(state: &OrganizationsState, id: &str) -> Result<OrgAccount, LawsError> {
    state
        .accounts
        .get(id)
        .map(|a| a.value().clone())
        .ok_or_else(|| {
            fault(
                "AccountNotFoundException",
                format!("Account '{id}' not found"),
            )
        })
}

fn describe_account(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    let account = account(state, required(payload, "AccountId")?)?;
    Ok(json!({ "Account": account_to_json(&account) }))
}

fn move_account(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    let id = required(payload, "AccountId")?;
    let destination = required(payload, "DestinationParentId")?;
    account(state, id)?;
    if parent_of(state, id) != required(payload, "SourceParentId")? {
        return Err(fault(
            "SourceParentNotFoundException",
            "The account is not in that source parent.",
        ));
    }
    if check_parent(state, destination).is_err() {
        return Err(fault(
            "DestinationParentNotFoundException",
            format!("Parent '{destination}' not found"),
        ));
    }
    state
        .parents
        .insert(id.to_string(), destination.to_string());
    Ok(json!({}))
}

fn create_organizational_unit(
    state: &OrganizationsState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let name = required(payload, "Name")?;
    let parent = payload["ParentId"].as_str().unwrap_or(ROOT_ID);
    check_parent(state, parent)?;

    let id = format!("ou-root-{}", random_suffix());
    let ou = OrganizationalUnit {
        id: id.clone(),
        name: name.to_string(),
        arn: arn(state, "ou", &id)?,
    };
    let body = ou_to_json(&ou);
    save_new_tags(state, &id, payload);
    state.parents.insert(id.clone(), parent.to_string());
    state.organizational_units.insert(id, ou);
    Ok(json!({ "OrganizationalUnit": body }))
}

fn describe_organizational_unit(
    state: &OrganizationsState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let id = required(payload, "OrganizationalUnitId")?;
    let ou = state.organizational_units.get(id).ok_or_else(|| {
        fault(
            "OrganizationalUnitNotFoundException",
            format!("Unit '{id}' not found"),
        )
    })?;
    Ok(json!({ "OrganizationalUnit": ou_to_json(ou.value()) }))
}

fn list_organizational_units(
    state: &OrganizationsState,
    payload: &Value,
) -> Result<Value, LawsError> {
    let parent = payload["ParentId"].as_str().unwrap_or(ROOT_ID);
    let ous: Vec<Value> = state
        .organizational_units
        .iter()
        .filter(|e| parent_of(state, e.key()) == parent)
        .map(|e| ou_to_json(e.value()))
        .collect();
    Ok(json!({ "OrganizationalUnits": ous }))
}

fn list_parents(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    let child = required(payload, "ChildId")?;
    if !state.accounts.contains_key(child) && !state.organizational_units.contains_key(child) {
        return Err(fault(
            "ChildNotFoundException",
            format!("Child '{child}' not found"),
        ));
    }
    let id = parent_of(state, child);
    let kind = if id == ROOT_ID {
        "ROOT"
    } else {
        "ORGANIZATIONAL_UNIT"
    };
    Ok(json!({ "Parents": [{ "Id": id, "Type": kind }] }))
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

fn create_policy(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    let name = required(payload, "Name")?;
    let policy_type = required(payload, "Type")?;
    let content = required(payload, "Content")?;
    check_content(content)?;
    if state
        .policies
        .iter()
        .any(|p| p.value().name == name && p.value().policy_type == policy_type)
    {
        return Err(fault(
            "DuplicatePolicyException",
            format!("A policy named '{name}' already exists"),
        ));
    }

    let id = format!("p-{}", random_suffix());
    let policy = OrgPolicy {
        arn: arn(
            state,
            "policy",
            &format!("{}/{id}", policy_type.to_lowercase()),
        )?,
        id: id.clone(),
        name: name.to_string(),
        description: payload["Description"].as_str().unwrap_or("").to_string(),
        policy_type: policy_type.to_string(),
        content: content.to_string(),
        targets: Vec::new(),
    };
    let body = policy_json(&policy);
    save_new_tags(state, &id, payload);
    state.policies.insert(id, policy);
    Ok(json!({ "Policy": body }))
}

fn update_policy(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    let mut policy = policy(state, payload)?;
    if let Some(content) = payload["Content"].as_str() {
        check_content(content)?;
        policy.content = content.to_string();
    }
    if let Some(name) = payload["Name"].as_str() {
        policy.name = name.to_string();
    }
    if let Some(description) = payload["Description"].as_str() {
        policy.description = description.to_string();
    }
    let body = policy_json(&policy);
    state.policies.insert(policy.id.clone(), policy);
    Ok(json!({ "Policy": body }))
}

fn delete_policy(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    let policy = policy(state, payload)?;
    if !policy.targets.is_empty() {
        return Err(fault(
            "PolicyInUseException",
            "Detach the policy from every target first.",
        ));
    }
    state.policies.remove(&policy.id);
    state.tags.remove(&policy.id);
    Ok(json!({}))
}

fn list_policies(
    state: &OrganizationsState,
    payload: &Value,
    target: Option<&str>,
) -> Result<Value, LawsError> {
    let filter = required(payload, "Filter")?;
    let policies: Vec<Value> = state
        .policies
        .iter()
        .filter(|p| p.value().policy_type == filter)
        .filter(|p| target.is_none_or(|t| p.value().targets.iter().any(|x| x == t)))
        .map(|p| policy_summary(p.value()))
        .collect();
    Ok(json!({ "Policies": policies }))
}

fn attach_policy(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    let mut policy = policy(state, payload)?;
    let target = required(payload, "TargetId")?;
    if !state.accounts.contains_key(target) && check_parent(state, target).is_err() {
        return Err(fault(
            "TargetNotFoundException",
            format!("Target '{target}' not found"),
        ));
    }
    let type_key = format!("{POLICY_TYPE_PREFIX}{}", policy.policy_type);
    if !state.enabled.contains_key(&type_key) {
        return Err(fault(
            "PolicyTypeNotEnabledException",
            format!("{} is not enabled for the root", policy.policy_type),
        ));
    }
    if policy.targets.iter().any(|t| t == target) {
        return Err(fault(
            "DuplicatePolicyAttachmentException",
            "The policy is already attached to that target.",
        ));
    }
    policy.targets.push(target.to_string());
    state.policies.insert(policy.id.clone(), policy);
    Ok(json!({}))
}

fn detach_policy(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    let mut policy = policy(state, payload)?;
    let target = required(payload, "TargetId")?;
    let before = policy.targets.len();
    policy.targets.retain(|t| t != target);
    if policy.targets.len() == before {
        return Err(fault(
            "PolicyNotAttachedException",
            "The policy is not attached to that target.",
        ));
    }
    state.policies.insert(policy.id.clone(), policy);
    Ok(json!({}))
}

fn list_targets(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    let targets: Vec<Value> = policy(state, payload)?
        .targets
        .iter()
        .map(|id| {
            let (kind, name) = if let Some(a) = state.accounts.get(id) {
                ("ACCOUNT", a.value().name.clone())
            } else if let Some(ou) = state.organizational_units.get(id) {
                ("ORGANIZATIONAL_UNIT", ou.value().name.clone())
            } else {
                ("ROOT", "Root".to_string())
            };
            json!({ "TargetId": id, "Name": name, "Type": kind })
        })
        .collect();
    Ok(json!({ "Targets": targets }))
}

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

fn tag_resource(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    let id = required(payload, "ResourceId")?;
    let new = payload["Tags"].as_array().cloned().unwrap_or_default();
    let mut tags = tags_of(state, id);
    tags.retain(|t| !new.iter().any(|n| n["Key"] == t["Key"]));
    tags.extend(new);
    state.tags.insert(id.to_string(), Value::Array(tags));
    Ok(json!({}))
}

fn untag_resource(state: &OrganizationsState, payload: &Value) -> Result<Value, LawsError> {
    let id = required(payload, "ResourceId")?;
    let keys = payload["TagKeys"].as_array().cloned().unwrap_or_default();
    let mut tags = tags_of(state, id);
    tags.retain(|t| !keys.contains(&t["Key"]));
    state.tags.insert(id.to_string(), Value::Array(tags));
    Ok(json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(state: &OrganizationsState, action: &str, payload: Value) -> Value {
        dispatch(state, action, &payload).unwrap_or_else(|e| panic!("{action}: {e}"))
    }

    fn code(state: &OrganizationsState, action: &str, payload: Value) -> String {
        dispatch(state, action, &payload)
            .unwrap_err()
            .error_code()
            .to_string()
    }

    const SCP: &str = "SERVICE_CONTROL_POLICY";

    #[test]
    fn policy_needs_its_type_enabled_and_blocks_deletion_while_attached() {
        let state = OrganizationsState::default();
        call(&state, "CreateOrganization", json!({}));
        let made = call(
            &state,
            "CreatePolicy",
            json!({ "Name": "locks", "Description": "", "Type": SCP, "Content": "{}" }),
        );
        let id = made["Policy"]["PolicySummary"]["Id"].as_str().unwrap();
        let attach = json!({ "PolicyId": id, "TargetId": ROOT_ID });

        assert_eq!(
            code(&state, "AttachPolicy", attach.clone()),
            "PolicyTypeNotEnabledException"
        );
        call(
            &state,
            "EnablePolicyType",
            json!({ "RootId": ROOT_ID, "PolicyType": SCP }),
        );
        call(&state, "AttachPolicy", attach.clone());
        assert_eq!(
            code(&state, "DeletePolicy", json!({ "PolicyId": id })),
            "PolicyInUseException"
        );
        call(&state, "DetachPolicy", attach);
        call(&state, "DeletePolicy", json!({ "PolicyId": id }));
    }

    #[test]
    fn accounts_move_between_the_root_and_units() {
        let state = OrganizationsState::default();
        call(&state, "CreateOrganization", json!({}));
        let ou = call(
            &state,
            "CreateOrganizationalUnit",
            json!({ "Name": "audit", "ParentId": ROOT_ID }),
        );
        let ou = ou["OrganizationalUnit"]["Id"].as_str().unwrap();
        let made = call(
            &state,
            "CreateAccount",
            json!({ "AccountName": "logs", "Email": "logs@example.com" }),
        );
        let id = made["CreateAccountStatus"]["AccountId"].as_str().unwrap();
        call(
            &state,
            "MoveAccount",
            json!({ "AccountId": id, "SourceParentId": ROOT_ID, "DestinationParentId": ou }),
        );
        let parents = call(&state, "ListParents", json!({ "ChildId": id }));
        assert_eq!(parents["Parents"][0]["Id"], ou);
        let inside = call(&state, "ListAccountsForParent", json!({ "ParentId": ou }));
        assert_eq!(inside["Accounts"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn attachments_made_at_the_same_time_are_all_kept() {
        let state = OrganizationsState::default();
        call(&state, "CreateOrganization", json!({}));
        call(
            &state,
            "EnablePolicyType",
            json!({ "RootId": "r-root", "PolicyType": "SERVICE_CONTROL_POLICY" }),
        );
        let made = call(
            &state,
            "CreatePolicy",
            json!({
                "Name": "deny", "Description": "", "Type": "SERVICE_CONTROL_POLICY",
                "Content": r#"{"Version":"2012-10-17","Statement":[]}"#,
            }),
        );
        let policy = made["Policy"]["PolicySummary"]["Id"].as_str().unwrap();
        let units: Vec<String> = (0..32)
            .map(|n| {
                let unit = call(
                    &state,
                    "CreateOrganizationalUnit",
                    json!({ "ParentId": "r-root", "Name": format!("unit-{n}") }),
                );
                unit["OrganizationalUnit"]["Id"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        std::thread::scope(|scope| {
            for unit in &units {
                let state = &state;
                scope.spawn(move || {
                    call(
                        state,
                        "AttachPolicy",
                        json!({ "PolicyId": policy, "TargetId": unit }),
                    )
                });
            }
        });
        let kept = call(
            &state,
            "ListTargetsForPolicy",
            json!({ "PolicyId": policy }),
        );
        assert_eq!(kept["Targets"].as_array().unwrap().len(), units.len());
    }

    #[test]
    fn malformed_policy_is_refused() {
        let state = OrganizationsState::default();
        call(&state, "CreateOrganization", json!({}));
        assert_eq!(
            code(
                &state,
                "CreatePolicy",
                json!({ "Name": "x", "Type": SCP, "Content": "not json" })
            ),
            "MalformedPolicyDocumentException"
        );
    }
}
