use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Uri};
use axum::response::Response;
use axum::routing::post;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::account_id;
use crate::error::LawsError;
use crate::pagination::{paginate_params, query_xml_tail};
use crate::protocol::query::{parse_query_request, xml_error_response, xml_response};
use crate::storage::mem::MemoryStore;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const NO_SUCH_ENTITY: (&str, u16) = ("NoSuchEntity", 404);
const ENTITY_EXISTS: (&str, u16) = ("EntityAlreadyExists", 409);

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize)]
pub struct IamUser {
    pub user_name: String,
    pub user_id: String,
    pub arn: String,
    pub create_date: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IamRole {
    pub role_name: String,
    pub role_id: String,
    pub arn: String,
    pub assume_role_policy_document: String,
    pub attached_policies: Vec<String>,
    pub create_date: String,
    /// Policy documents written directly on the role, by policy name.
    #[serde(default)]
    pub inline_policies: BTreeMap<String, String>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_path")]
    pub path: String,
    #[serde(default = "default_session")]
    pub max_session_duration: u32,
}

fn default_path() -> String {
    "/".to_string()
}

fn default_session() -> u32 {
    3600
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IamPolicy {
    pub policy_name: String,
    pub policy_id: String,
    pub arn: String,
    pub document: String,
    pub create_date: String,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

pub struct IamState {
    pub users: MemoryStore<IamUser>,
    pub roles: MemoryStore<IamRole>,
    pub policies: MemoryStore<IamPolicy>,
}

impl Default for IamState {
    fn default() -> Self {
        Self {
            users: MemoryStore::new(),
            roles: MemoryStore::new(),
            policies: MemoryStore::new(),
        }
    }
}

impl IamState {
    pub fn new(db: &Option<std::sync::Arc<crate::persistence::SqliteStore>>) -> Self {
        Self {
            users: MemoryStore::new_with_db("iam_users", db),
            roles: MemoryStore::new_with_db("iam_roles", db),
            policies: MemoryStore::new_with_db("iam_policies", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: Arc<IamState>) -> axum::Router {
    axum::Router::new()
        .route("/", post(handle))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Main dispatch handler
// ---------------------------------------------------------------------------

/// Changes read a record, edit a copy, and store it, so they take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn handle_request(
    state: &IamState,
    headers: &axum::http::HeaderMap,
    body: &axum::body::Bytes,
    uri: &axum::http::Uri,
) -> Response {
    let _turn = crate::persistence::take_turn(&TURN);
    let req = match parse_query_request(uri, headers, body) {
        Ok(r) => r,
        Err(e) => return xml_error_response(&e),
    };

    let result = match req.action.as_str() {
        "CreateUser" => create_user(state, &req.params),
        "DeleteUser" => delete_user(state, &req.params),
        "GetUser" => get_user(state, &req.params),
        "ListUsers" => list_users(state),
        "CreateRole" => create_role(state, &req.params),
        "DeleteRole" => delete_role(state, &req.params),
        "GetRole" => get_role(state, &req.params),
        "ListRoles" => list_roles(state, &req.params),
        "ListAttachedRolePolicies" => list_attached_role_policies(state, &req.params),
        "CreatePolicy" => create_policy(state, &req.params),
        "DeletePolicy" => delete_policy(state, &req.params),
        "ListPolicies" => list_policies(state),
        "AttachRolePolicy" => attach_role_policy(state, &req.params),
        "DetachRolePolicy" => detach_role_policy(state, &req.params),
        "PutRolePolicy" => put_role_policy(state, &req.params),
        "GetRolePolicy" => get_role_policy(state, &req.params),
        "DeleteRolePolicy" => delete_role_policy(state, &req.params),
        "ListRolePolicies" => list_role_policies(state, &req.params),
        "UpdateRole" | "UpdateRoleDescription" => update_role(state, &req.action, &req.params),
        "UpdateAssumeRolePolicy" => update_assume_role_policy(state, &req.params),
        "TagRole" => tag_role(state, &req.params),
        "UntagRole" => untag_role(state, &req.params),
        "ListRoleTags" => list_role_tags(state, &req.params),
        "ListInstanceProfilesForRole" => list_instance_profiles_for_role(state, &req.params),
        "GetPolicy" => get_policy(state, &req.params),
        "GetPolicyVersion" => get_policy_version(state, &req.params),
        "ListPolicyVersions" => list_policy_versions(state, &req.params),
        "ListAttachedUserPolicies" => list_attached_user_policies(&req.params),
        "ListGroupsForUser" => list_groups_for_user(&req.params),
        "ListAccessKeys" => list_access_keys(&req.params),
        "ListGroups" => list_groups(),
        "GetGroup" => get_group(&req.params),
        other => Err(LawsError::InvalidRequest(format!(
            "unknown action: {other}"
        ))),
    };

    match result {
        Ok((action, inner_xml)) => xml_response(&action, &inner_xml),
        Err(e) => xml_error_response(&e.named(NO_SUCH_ENTITY, ENTITY_EXISTS)),
    }
}

async fn handle(
    State(state): State<Arc<IamState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_request(&state, &headers, &body, &uri)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

type ActionResult = Result<(String, String), LawsError>;

fn require_param<'a>(
    params: &'a std::collections::HashMap<String, String>,
    key: &str,
) -> Result<&'a str, LawsError> {
    params
        .get(key)
        .map(|s| s.as_str())
        .ok_or_else(|| LawsError::InvalidRequest(format!("missing required parameter: {key}")))
}

fn escape(s: &str) -> String {
    quick_xml::escape::escape(s).to_string()
}

fn user_xml(user: &IamUser) -> String {
    format!(
        r#"<UserName>{}</UserName>
      <UserId>{}</UserId>
      <Arn>{}</Arn>
      <CreateDate>{}</CreateDate>"#,
        escape(&user.user_name),
        escape(&user.user_id),
        escape(&user.arn),
        escape(&user.create_date),
    )
}

/// IAM returns policy documents percent-encoded (RFC 3986).
fn encode_document(document: &str) -> String {
    document
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Reads `Tags.member.1.Key`, `Tags.member.1.Value` and so on.
fn parse_tags(params: &std::collections::HashMap<String, String>) -> BTreeMap<String, String> {
    (1..)
        .map_while(|n| {
            let key = params.get(&format!("Tags.member.{n}.Key"))?;
            let value = params.get(&format!("Tags.member.{n}.Value"));
            Some((key.clone(), value.cloned().unwrap_or_default()))
        })
        .collect()
}

fn tags_xml(tags: &BTreeMap<String, String>) -> String {
    let members: String = tags
        .iter()
        .map(|(k, v)| {
            format!(
                "<member><Key>{}</Key><Value>{}</Value></member>",
                escape(k),
                escape(v)
            )
        })
        .collect();
    format!("<Tags>{members}</Tags>")
}

fn find_role(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> Result<IamRole, LawsError> {
    let role_name = require_param(params, "RoleName")?;
    state
        .roles
        .get(role_name)
        .ok_or_else(|| LawsError::NotFound(format!("role not found: {role_name}")))
}

fn require_document<'a>(
    params: &'a std::collections::HashMap<String, String>,
    key: &str,
) -> Result<&'a str, LawsError> {
    let document = require_param(params, key)?;
    match serde_json::from_str::<serde_json::Value>(document) {
        Ok(serde_json::Value::Object(_)) => Ok(document),
        _ => Err(LawsError::Service {
            code: "MalformedPolicyDocument",
            status: 400,
            message: "The policy document is not a JSON object.".into(),
        }),
    }
}

fn role_xml(role: &IamRole) -> String {
    let policies_xml: String = role
        .attached_policies
        .iter()
        .map(|arn| format!("<member>{}</member>", escape(arn)))
        .collect::<Vec<_>>()
        .join("\n");

    format!(
        r#"<RoleName>{}</RoleName>
      <RoleId>{}</RoleId>
      <Arn>{}</Arn>
      <Path>{}</Path>
      <Description>{}</Description>
      <MaxSessionDuration>{}</MaxSessionDuration>
      <AssumeRolePolicyDocument>{}</AssumeRolePolicyDocument>
      <AttachedPolicies>{}</AttachedPolicies>
      {}
      <CreateDate>{}</CreateDate>"#,
        escape(&role.role_name),
        escape(&role.role_id),
        escape(&role.arn),
        escape(&role.path),
        escape(&role.description),
        role.max_session_duration,
        encode_document(&role.assume_role_policy_document),
        policies_xml,
        tags_xml(&role.tags),
        escape(&role.create_date),
    )
}

fn policy_xml(policy: &IamPolicy) -> String {
    format!(
        r#"<PolicyName>{}</PolicyName>
      <PolicyId>{}</PolicyId>
      <Arn>{}</Arn>
      <DefaultVersionId>v1</DefaultVersionId>
      <PolicyDocument>{}</PolicyDocument>
      <CreateDate>{}</CreateDate>"#,
        escape(&policy.policy_name),
        escape(&policy.policy_id),
        escape(&policy.arn),
        escape(&policy.document),
        escape(&policy.create_date),
    )
}

// ---------------------------------------------------------------------------
// User operations
// ---------------------------------------------------------------------------

fn create_user(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let user_name = require_param(params, "UserName")?;

    if state.users.contains(user_name) {
        return Err(LawsError::AlreadyExists(format!(
            "user already exists: {user_name}"
        )));
    }

    let user = IamUser {
        user_name: user_name.to_owned(),
        user_id: Uuid::new_v4().to_string(),
        arn: format!("arn:aws:iam::{}:user/{user_name}", account_id()),
        create_date: Utc::now().to_rfc3339(),
    };

    let xml = format!("<User>{}</User>", user_xml(&user));
    state.users.insert(user_name.to_owned(), user);

    Ok(("CreateUser".into(), xml))
}

fn delete_user(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let user_name = require_param(params, "UserName")?;

    state
        .users
        .remove(user_name)
        .ok_or_else(|| LawsError::NotFound(format!("user not found: {user_name}")))?;

    Ok(("DeleteUser".into(), String::new()))
}

fn get_user(state: &IamState, params: &std::collections::HashMap<String, String>) -> ActionResult {
    let user_name = require_param(params, "UserName")?;

    let user = state
        .users
        .get(user_name)
        .ok_or_else(|| LawsError::NotFound(format!("user not found: {user_name}")))?;

    let xml = format!("<User>{}</User>", user_xml(&user));
    Ok(("GetUser".into(), xml))
}

fn list_users(state: &IamState) -> ActionResult {
    let users = state.users.list_values();
    let members: String = users
        .iter()
        .map(|u| format!("<member>{}</member>", user_xml(u)))
        .collect::<Vec<_>>()
        .join("\n");

    let xml = format!("<Users>{members}</Users>");
    Ok(("ListUsers".into(), xml))
}

// ---------------------------------------------------------------------------
// Role operations
// ---------------------------------------------------------------------------

fn create_role(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let role_name = require_param(params, "RoleName")?;
    let assume_role_doc = params
        .get("AssumeRolePolicyDocument")
        .cloned()
        .unwrap_or_default();

    if state.roles.contains(role_name) {
        return Err(LawsError::AlreadyExists(format!(
            "role already exists: {role_name}"
        )));
    }

    let path = params.get("Path").cloned().unwrap_or_else(default_path);
    let role = IamRole {
        role_name: role_name.to_owned(),
        role_id: Uuid::new_v4().to_string(),
        arn: format!("arn:aws:iam::{}:role{path}{role_name}", account_id()),
        assume_role_policy_document: assume_role_doc,
        attached_policies: Vec::new(),
        create_date: Utc::now().to_rfc3339(),
        inline_policies: BTreeMap::new(),
        tags: parse_tags(params),
        description: params.get("Description").cloned().unwrap_or_default(),
        path,
        max_session_duration: params
            .get("MaxSessionDuration")
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(default_session),
    };

    let xml = format!("<Role>{}</Role>", role_xml(&role));
    state.roles.insert(role_name.to_owned(), role);

    Ok(("CreateRole".into(), xml))
}

fn delete_role(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let role = find_role(state, params)?;
    if !role.attached_policies.is_empty() || !role.inline_policies.is_empty() {
        return Err(LawsError::Service {
            code: "DeleteConflict",
            status: 409,
            message: "Cannot delete entity, must remove its policies first.".into(),
        });
    }
    state.roles.remove(&role.role_name);

    Ok(("DeleteRole".into(), String::new()))
}

fn list_roles(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let mut roles = state.roles.list_values();
    roles.sort_by(|a, b| a.role_name.cmp(&b.role_name));
    let page = paginate_params(params, roles, &["MaxItems"], &["Marker"], 100);
    let members: String = page
        .items
        .iter()
        .map(|r| format!("<member>{}</member>", role_xml(r)))
        .collect::<Vec<_>>()
        .join("\n");

    let xml = format!("<Roles>{members}</Roles>{}", query_xml_tail(&page));
    Ok(("ListRoles".into(), xml))
}

// ---------------------------------------------------------------------------
// Policy operations
// ---------------------------------------------------------------------------

fn create_policy(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let policy_name = require_param(params, "PolicyName")?;
    let document = params.get("PolicyDocument").cloned().unwrap_or_default();

    if state.policies.contains(policy_name) {
        return Err(LawsError::AlreadyExists(format!(
            "policy already exists: {policy_name}"
        )));
    }

    let policy = IamPolicy {
        policy_name: policy_name.to_owned(),
        policy_id: Uuid::new_v4().to_string(),
        arn: format!("arn:aws:iam::{}:policy/{policy_name}", account_id()),
        document,
        create_date: Utc::now().to_rfc3339(),
    };

    let xml = format!("<Policy>{}</Policy>", policy_xml(&policy));
    state.policies.insert(policy_name.to_owned(), policy);

    Ok(("CreatePolicy".into(), xml))
}

fn delete_policy(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let policy_arn = require_param(params, "PolicyArn")?;

    // Extract policy name from ARN for the store lookup.
    let policy_name = policy_arn
        .rsplit('/')
        .next()
        .ok_or_else(|| LawsError::InvalidRequest("invalid PolicyArn format".into()))?;

    state
        .policies
        .remove(policy_name)
        .ok_or_else(|| LawsError::NotFound(format!("policy not found: {policy_arn}")))?;

    Ok(("DeletePolicy".into(), String::new()))
}

fn list_policies(state: &IamState) -> ActionResult {
    let policies = state.policies.list_values();
    let members: String = policies
        .iter()
        .map(|p| format!("<member>{}</member>", policy_xml(p)))
        .collect::<Vec<_>>()
        .join("\n");

    let xml = format!("<Policies>{members}</Policies>");
    Ok(("ListPolicies".into(), xml))
}

// ---------------------------------------------------------------------------
// Role-policy attachment operations
// ---------------------------------------------------------------------------

fn attach_role_policy(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let role_name = require_param(params, "RoleName")?;
    let policy_arn = require_param(params, "PolicyArn")?;

    let mut role = state
        .roles
        .get(role_name)
        .ok_or_else(|| LawsError::NotFound(format!("role not found: {role_name}")))?;

    if !role.attached_policies.contains(&policy_arn.to_owned()) {
        role.attached_policies.push(policy_arn.to_owned());
    }

    state.roles.insert(role_name.to_owned(), role);
    Ok(("AttachRolePolicy".into(), String::new()))
}

fn detach_role_policy(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let role_name = require_param(params, "RoleName")?;
    let policy_arn = require_param(params, "PolicyArn")?;

    let mut role = state
        .roles
        .get(role_name)
        .ok_or_else(|| LawsError::NotFound(format!("role not found: {role_name}")))?;

    role.attached_policies.retain(|a| a != policy_arn);

    state.roles.insert(role_name.to_owned(), role);
    Ok(("DetachRolePolicy".into(), String::new()))
}

// ---------------------------------------------------------------------------
// GetRole
// ---------------------------------------------------------------------------

fn get_role(state: &IamState, params: &std::collections::HashMap<String, String>) -> ActionResult {
    let role_name = require_param(params, "RoleName")?;
    let role = state
        .roles
        .get(role_name)
        .ok_or_else(|| LawsError::NotFound(format!("role not found: {role_name}")))?;

    let xml = format!("<Role>{}</Role>", role_xml(&role));
    Ok(("GetRole".into(), xml))
}

// ---------------------------------------------------------------------------
// ListAttachedRolePolicies
// ---------------------------------------------------------------------------

fn list_attached_role_policies(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let role_name = require_param(params, "RoleName")?;
    let role = state
        .roles
        .get(role_name)
        .ok_or_else(|| LawsError::NotFound(format!("role not found: {role_name}")))?;

    let members: String = role
        .attached_policies
        .iter()
        .map(|arn| {
            let name = arn.rsplit('/').next().unwrap_or(arn);
            format!(
                "<member><PolicyName>{}</PolicyName><PolicyArn>{}</PolicyArn></member>",
                escape(name),
                escape(arn)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let xml =
        format!("<AttachedPolicies>{members}</AttachedPolicies><IsTruncated>false</IsTruncated>");
    Ok(("ListAttachedRolePolicies".into(), xml))
}

// ---------------------------------------------------------------------------
// ListAttachedUserPolicies — stub returning empty list
// ---------------------------------------------------------------------------

fn list_attached_user_policies(params: &std::collections::HashMap<String, String>) -> ActionResult {
    let _user_name = require_param(params, "UserName")?;
    let xml = "<AttachedPolicies></AttachedPolicies><IsTruncated>false</IsTruncated>".to_string();
    Ok(("ListAttachedUserPolicies".into(), xml))
}

// ---------------------------------------------------------------------------
// ListGroupsForUser — stub returning empty list
// ---------------------------------------------------------------------------

fn list_groups_for_user(params: &std::collections::HashMap<String, String>) -> ActionResult {
    let _user_name = require_param(params, "UserName")?;
    let xml = "<Groups></Groups><IsTruncated>false</IsTruncated>".to_string();
    Ok(("ListGroupsForUser".into(), xml))
}

// ---------------------------------------------------------------------------
// ListAccessKeys — stub returning empty list
// ---------------------------------------------------------------------------

fn list_access_keys(params: &std::collections::HashMap<String, String>) -> ActionResult {
    let _user_name = require_param(params, "UserName")?;
    let xml = "<AccessKeyMetadata></AccessKeyMetadata><IsTruncated>false</IsTruncated>".to_string();
    Ok(("ListAccessKeys".into(), xml))
}

// ---------------------------------------------------------------------------
// ListGroups — stub returning empty list
// ---------------------------------------------------------------------------

fn list_groups() -> ActionResult {
    let xml = "<Groups></Groups><IsTruncated>false</IsTruncated>".to_string();
    Ok(("ListGroups".into(), xml))
}

// ---------------------------------------------------------------------------
// GetGroup — stub returning group with empty users
// ---------------------------------------------------------------------------

fn get_group(params: &std::collections::HashMap<String, String>) -> ActionResult {
    let group_name = require_param(params, "GroupName")?;
    let xml = format!(
        r#"<Group>
  <GroupName>{gn}</GroupName>
  <GroupId>AGPA000000000000</GroupId>
  <Arn>arn:aws:iam::{account}:group/{gn}</Arn>
  <CreateDate>2024-01-01T00:00:00Z</CreateDate>
</Group>
<Users></Users>
<IsTruncated>false</IsTruncated>"#,
        gn = escape(group_name),
        account = account_id(),
    );
    Ok(("GetGroup".into(), xml))
}

// ---------------------------------------------------------------------------
// Inline role policies
// ---------------------------------------------------------------------------

fn put_role_policy(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let mut role = find_role(state, params)?;
    let name = require_param(params, "PolicyName")?;
    let document = require_document(params, "PolicyDocument")?;
    role.inline_policies
        .insert(name.to_owned(), document.to_owned());
    state.roles.insert(role.role_name.clone(), role);
    Ok(("PutRolePolicy".into(), String::new()))
}

fn get_role_policy(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let role = find_role(state, params)?;
    let name = require_param(params, "PolicyName")?;
    let document = role
        .inline_policies
        .get(name)
        .ok_or_else(|| LawsError::NotFound(format!("role policy not found: {name}")))?;
    let xml = format!(
        "<RoleName>{}</RoleName><PolicyName>{}</PolicyName><PolicyDocument>{}</PolicyDocument>",
        escape(&role.role_name),
        escape(name),
        encode_document(document)
    );
    Ok(("GetRolePolicy".into(), xml))
}

fn delete_role_policy(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let mut role = find_role(state, params)?;
    let name = require_param(params, "PolicyName")?;
    role.inline_policies
        .remove(name)
        .ok_or_else(|| LawsError::NotFound(format!("role policy not found: {name}")))?;
    state.roles.insert(role.role_name.clone(), role);
    Ok(("DeleteRolePolicy".into(), String::new()))
}

fn list_role_policies(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let members: String = find_role(state, params)?
        .inline_policies
        .keys()
        .map(|name| format!("<member>{}</member>", escape(name)))
        .collect();
    let xml = format!("<PolicyNames>{members}</PolicyNames><IsTruncated>false</IsTruncated>");
    Ok(("ListRolePolicies".into(), xml))
}

// ---------------------------------------------------------------------------
// Role settings and tags
// ---------------------------------------------------------------------------

fn update_role(
    state: &IamState,
    action: &str,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let mut role = find_role(state, params)?;
    if let Some(description) = params.get("Description") {
        role.description = description.clone();
    }
    if let Some(seconds) = params
        .get("MaxSessionDuration")
        .and_then(|v| v.parse().ok())
    {
        role.max_session_duration = seconds;
    }
    let xml = if action == "UpdateRoleDescription" {
        format!("<Role>{}</Role>", role_xml(&role))
    } else {
        String::new()
    };
    state.roles.insert(role.role_name.clone(), role);
    Ok((action.into(), xml))
}

fn update_assume_role_policy(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let mut role = find_role(state, params)?;
    role.assume_role_policy_document = require_document(params, "PolicyDocument")?.to_owned();
    state.roles.insert(role.role_name.clone(), role);
    Ok(("UpdateAssumeRolePolicy".into(), String::new()))
}

fn tag_role(state: &IamState, params: &std::collections::HashMap<String, String>) -> ActionResult {
    let mut role = find_role(state, params)?;
    role.tags.extend(parse_tags(params));
    state.roles.insert(role.role_name.clone(), role);
    Ok(("TagRole".into(), String::new()))
}

fn untag_role(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let mut role = find_role(state, params)?;
    for key in (1..).map_while(|n| params.get(&format!("TagKeys.member.{n}"))) {
        role.tags.remove(key);
    }
    state.roles.insert(role.role_name.clone(), role);
    Ok(("UntagRole".into(), String::new()))
}

fn list_role_tags(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let xml = format!(
        "{}<IsTruncated>false</IsTruncated>",
        tags_xml(&find_role(state, params)?.tags)
    );
    Ok(("ListRoleTags".into(), xml))
}

/// Instance profiles are not emulated, so a role never has one.
fn list_instance_profiles_for_role(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    find_role(state, params)?;
    let xml = "<InstanceProfiles></InstanceProfiles><IsTruncated>false</IsTruncated>";
    Ok(("ListInstanceProfilesForRole".into(), xml.into()))
}

// ---------------------------------------------------------------------------
// Managed policy reads (each policy has the single version v1)
// ---------------------------------------------------------------------------

fn find_policy(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> Result<IamPolicy, LawsError> {
    let arn = require_param(params, "PolicyArn")?;
    state
        .policies
        .get(arn.rsplit('/').next().unwrap_or(arn))
        .filter(|p| p.arn == arn)
        .ok_or_else(|| LawsError::NotFound(format!("policy not found: {arn}")))
}

fn get_policy(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let xml = format!(
        "<Policy>{}</Policy>",
        policy_xml(&find_policy(state, params)?)
    );
    Ok(("GetPolicy".into(), xml))
}

fn version_xml(policy: &IamPolicy) -> String {
    format!(
        "<Document>{}</Document><VersionId>v1</VersionId>\
         <IsDefaultVersion>true</IsDefaultVersion><CreateDate>{}</CreateDate>",
        encode_document(&policy.document),
        escape(&policy.create_date)
    )
}

fn get_policy_version(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let policy = find_policy(state, params)?;
    let version = require_param(params, "VersionId")?;
    if version != "v1" {
        return Err(LawsError::NotFound(format!(
            "policy version not found: {version}"
        )));
    }
    let xml = format!("<PolicyVersion>{}</PolicyVersion>", version_xml(&policy));
    Ok(("GetPolicyVersion".into(), xml))
}

fn list_policy_versions(
    state: &IamState,
    params: &std::collections::HashMap<String, String>,
) -> ActionResult {
    let xml = format!(
        "<Versions><member>{}</member></Versions><IsTruncated>false</IsTruncated>",
        version_xml(&find_policy(state, params)?)
    );
    Ok(("ListPolicyVersions".into(), xml))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn a_role_with_an_inline_policy_cannot_be_deleted() {
        let state = IamState::default();
        let role = params(&[
            ("RoleName", "copy"),
            ("AssumeRolePolicyDocument", "{}"),
            ("PolicyName", "p"),
            ("PolicyDocument", r#"{"Statement":[]}"#),
            ("Tags.member.1.Key", "env"),
            ("Tags.member.1.Value", "test"),
        ]);
        let (_, xml) = create_role(&state, &role).unwrap();
        assert!(xml.contains("<Key>env</Key><Value>test</Value>"));
        put_role_policy(&state, &role).unwrap();
        let (_, xml) = get_role_policy(&state, &role).unwrap();
        assert!(xml.contains("%7B%22Statement%22%3A%5B%5D%7D"));
        let error = delete_role(&state, &role).unwrap_err();
        assert_eq!(error.error_code(), "DeleteConflict");
        delete_role_policy(&state, &role).unwrap();
        delete_role(&state, &role).unwrap();
    }

    #[test]
    fn a_policy_that_is_not_json_is_refused() {
        let state = IamState::default();
        let role = params(&[
            ("RoleName", "r"),
            ("PolicyName", "p"),
            ("PolicyDocument", "nope"),
        ]);
        create_role(&state, &role).unwrap();
        let error = put_role_policy(&state, &role).unwrap_err();
        assert_eq!(error.error_code(), "MalformedPolicyDocument");
    }
}
