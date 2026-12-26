//! IAM Identity Center application operations (ssoadmin C).
//!
//! Applications, their assignments, access scopes, authentication methods,
//! grants and session configuration. Called from `sso::handle_request`.

use std::sync::Arc;

use axum::response::Response;
use serde_json::{json, Value};

use crate::error::LawsError;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::tags::{self, Tags};

use super::sso::{
    access_denied, conflict, idempotency_mismatch, instance_id_ok, is_trusted_token_issuer_arn,
    json_response, lookup_instance, not_found, quota, validate_account_id,
    validate_principal_id, validation, SsoState, ACCOUNT_ID, REGION,
};

const APPLICATION_QUOTA: usize = 7000;
const APPLICATION_GROUP_ASSIGNMENT_QUOTA: usize = 100;
const APPLICATION_ARN_MAX: usize = 1224;

const APPLICATION_GRANT_TYPES: [&str; 4] = [
    "authorization_code",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:token-exchange",
];

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq)]
pub struct SignInOptions {
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_url: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq)]
pub struct PortalOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_options: Option<SignInOptions>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Application {
    pub application_arn: String,
    pub application_account: String,
    pub application_provider_arn: String,
    pub created_date: f64,
    pub created_from: String,
    #[serde(default)]
    pub description: Option<String>,
    pub identity_store_arn: String,
    pub instance_arn: String,
    pub name: Option<String>,
    #[serde(default)]
    pub portal_options: Option<PortalOptions>,
    pub status: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct ApplicationAssignment {
    pub application_arn: String,
    pub principal_id: String,
    pub principal_type: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct ApplicationAccessScope {
    pub application_arn: String,
    pub scope: String,
    pub authorized_targets: Vec<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct ApplicationAuthenticationMethod {
    pub application_arn: String,
    pub authentication_method_type: String,
    pub authentication_method: Value,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct ApplicationGrant {
    pub application_arn: String,
    pub grant_type: String,
    pub grant: Value,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct ApplicationsState {
    pub applications: PersistedDashMap<Application>,
    pub assignments: PersistedDashMap<ApplicationAssignment>,
    pub access_scopes: PersistedDashMap<ApplicationAccessScope>,
    pub assignment_configurations: PersistedDashMap<bool>,
    pub authentication_methods: PersistedDashMap<ApplicationAuthenticationMethod>,
    pub grants: PersistedDashMap<ApplicationGrant>,
    pub session_configurations: PersistedDashMap<String>,
    pub tokens: PersistedDashMap<String>,
}

impl ApplicationsState {
    pub fn new(db: &Option<Arc<SqliteStore>>) -> Self {
        Self {
            applications: PersistedDashMap::new("sso_applications", db),
            assignments: PersistedDashMap::new("sso_application_assignments", db),
            access_scopes: PersistedDashMap::new("sso_application_access_scopes", db),
            assignment_configurations: PersistedDashMap::new(
                "sso_application_assignment_configurations",
                db,
            ),
            authentication_methods: PersistedDashMap::new(
                "sso_application_authentication_methods",
                db,
            ),
            grants: PersistedDashMap::new("sso_application_grants", db),
            session_configurations: PersistedDashMap::new(
                "sso_application_session_configurations",
                db,
            ),
            tokens: PersistedDashMap::new("sso_application_tokens", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

pub(crate) fn handle(
    state: &SsoState,
    action: &str,
    body: &Value,
) -> Option<Result<Response, LawsError>> {
    let result = match action {
        "CreateApplication" => create_application(state, body),
        "UpdateApplication" => update_application(state, body),
        "DescribeApplication" => describe_application(state, body),
        "ListApplications" => list_applications(state, body),
        "DeleteApplication" => delete_application(state, body),
        "CreateApplicationAssignment" => create_application_assignment(state, body),
        "DescribeApplicationAssignment" => describe_application_assignment(state, body),
        "ListApplicationAssignments" => list_application_assignments(state, body),
        "ListApplicationAssignmentsForPrincipal" => {
            list_application_assignments_for_principal(state, body)
        }
        "DeleteApplicationAssignment" => delete_application_assignment(state, body),
        "DescribeApplicationProvider" => describe_application_provider(body),
        "ListApplicationProviders" => list_application_providers(body),
        "GetApplicationAssignmentConfiguration" => {
            get_application_assignment_configuration(state, body)
        }
        "PutApplicationAssignmentConfiguration" => {
            put_application_assignment_configuration(state, body)
        }
        "PutApplicationAccessScope" => put_application_access_scope(state, body),
        "GetApplicationAccessScope" => get_application_access_scope(state, body),
        "ListApplicationAccessScopes" => list_application_access_scopes(state, body),
        "DeleteApplicationAccessScope" => delete_application_access_scope(state, body),
        "GetApplicationAuthenticationMethod" => get_application_authentication_method(state, body),
        "ListApplicationAuthenticationMethods" => {
            list_application_authentication_methods(state, body)
        }
        "PutApplicationAuthenticationMethod" => put_application_authentication_method(state, body),
        "DeleteApplicationAuthenticationMethod" => {
            delete_application_authentication_method(state, body)
        }
        "GetApplicationGrant" => get_application_grant(state, body),
        "ListApplicationGrants" => list_application_grants(state, body),
        "PutApplicationGrant" => put_application_grant(state, body),
        "DeleteApplicationGrant" => delete_application_grant(state, body),
        "GetApplicationSessionConfiguration" => get_application_session_configuration(state, body),
        "PutApplicationSessionConfiguration" => put_application_session_configuration(state, body),
        _ => return None,
    };
    Some(result)
}

// ---------------------------------------------------------------------------
// Request helpers
// ---------------------------------------------------------------------------

fn required<'a>(body: &'a Value, field: &str) -> Result<&'a str, LawsError> {
    match text(body, field) {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ => Err(validation(format!("{field} must be a non-empty string."))),
    }
}

fn text<'a>(body: &'a Value, field: &str) -> Option<&'a str> {
    body.get(field).and_then(Value::as_str)
}

fn optional_string(
    body: &Value,
    field: &str,
    min: usize,
    max: usize,
) -> Result<Option<String>, LawsError> {
    match body.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if value.len() >= min && value.len() <= max => {
            Ok(Some(value.clone()))
        }
        Some(_) => Err(validation(format!("{field} length is invalid."))),
    }
}

fn optional_max_results(body: &Value) -> Result<Option<i64>, LawsError> {
    match body.get("MaxResults") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or_else(|| validation("MaxResults must be an integer.")),
    }
}

fn checked_limit(requested: Option<i64>, default: usize, max: usize) -> Result<usize, LawsError> {
    match requested {
        None => Ok(default),
        Some(value) if value < 1 || value > max as i64 => {
            Err(validation(format!("maxResults must be between 1 and {max}")))
        }
        Some(value) => Ok(value as usize),
    }
}

fn paged(body: &Value, field: &str, items: Vec<Value>, limit: usize) -> Value {
    let mut adjusted = body.clone();
    adjusted["MaxResults"] = json!(limit);
    let page = crate::pagination::paginate_json(
        &adjusted,
        items,
        &["MaxResults"],
        &["NextToken"],
        limit,
    );
    let mut out = serde_json::Map::new();
    out.insert(field.to_owned(), json!(page.items));
    if let Some(token) = page.next_token {
        out.insert("NextToken".to_owned(), json!(token));
    }
    Value::Object(out)
}

// ---------------------------------------------------------------------------
// Values and identifiers
// ---------------------------------------------------------------------------

fn custom_provider_arn() -> String {
    "arn:aws:sso::aws:applicationProvider/custom".to_owned()
}

fn partition_ok(value: &str) -> bool {
    let Some(mut rest) = value.strip_prefix("aws") else {
        return false;
    };
    let mut groups = 0;
    while !rest.is_empty() {
        let Some(after_dash) = rest.strip_prefix('-') else {
            return false;
        };
        let letters = after_dash
            .chars()
            .take_while(|c| c.is_ascii_lowercase())
            .count();
        if letters == 0 || letters > 5 {
            return false;
        }
        rest = &after_dash[letters..];
        groups += 1;
        if groups > 3 {
            return false;
        }
    }
    true
}

fn short_id() -> String {
    uuid::Uuid::new_v4()
        .to_string()
        .replace('-', "")
        .chars()
        .take(16)
        .collect()
}

fn is_application_provider_arn(arn: &str) -> bool {
    let Some((partition, tail)) = arn
        .strip_prefix("arn:")
        .and_then(|rest| rest.split_once(":sso::aws:applicationProvider/"))
    else {
        return false;
    };
    partition_ok(partition)
        && !tail.is_empty()
        && tail
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '/')
}

pub(crate) fn is_application_arn(arn: &str) -> bool {
    let Some((partition, rest)) = arn
        .strip_prefix("arn:")
        .and_then(|value| value.split_once(":sso::"))
    else {
        return false;
    };
    if !partition_ok(partition) {
        return false;
    }
    let Some((account, resource)) = rest.split_once(':') else {
        return false;
    };
    if account.len() != 12 || !account.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let Some(rest) = resource.strip_prefix("application/") else {
        return false;
    };
    let Some((instance, id)) = rest.split_once('/') else {
        return false;
    };
    instance_id_ok(instance)
        && id.strip_prefix("apl-").is_some_and(|id| {
            id.len() == 16 && id.chars().all(|c| c.is_ascii_alphanumeric())
        })
}

fn is_access_target_arn(arn: &str) -> bool {
    let Some((partition, rest)) = arn
        .strip_prefix("arn:")
        .and_then(|value| value.split_once(":sso::"))
    else {
        return false;
    };
    if !partition_ok(partition) {
        return false;
    }
    if let Some(instance) = rest.strip_prefix(":instance/") {
        return instance_id_ok(instance);
    }
    let Some((account, resource)) = rest.split_once(':') else {
        return false;
    };
    if account.len() != 12 || !account.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let Some(app) = resource.strip_prefix("application/") else {
        return false;
    };
    let Some((instance, id)) = app.split_once('/') else {
        return false;
    };
    instance_id_ok(instance)
        && id.strip_prefix("apl-").is_some_and(|id| {
            id.len() == 16 && id.chars().all(|c| c.is_ascii_alphanumeric())
        })
}

fn valid_scope(scope: &str) -> bool {
    let parts: Vec<&str> = scope.split(':').collect();
    (1..=3).contains(&parts.len())
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 50
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

fn valid_application_url(url: &str) -> bool {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"));
    let Some(rest) = rest else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    let middle_ok = rest
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-+&@#/%?=~_|!:,.;".contains(c));
    let last_ok = rest.chars().last().is_some_and(|c| {
        c.is_ascii_alphanumeric() || "-+&@#/%?=~_|".contains(c)
    });
    middle_ok && last_ok
}

fn valid_tag_char(c: char) -> bool {
    c.is_alphanumeric() || c.is_whitespace() || "_.:/=+-@".contains(c)
}

fn parse_tags(body: &Value) -> Result<Tags, LawsError> {
    let Some(node) = body.get("Tags").filter(|value| !value.is_null()) else {
        return Ok(Tags::new());
    };
    let Some(list) = node.as_array().filter(|list| list.len() <= 75) else {
        return Err(validation("Tags must contain at most 75 entries."));
    };
    let mut parsed = Tags::new();
    for tag in list {
        let Some(object) = tag.as_object() else {
            return Err(validation("Each tag must be an object."));
        };
        let key = match object.get("Key").and_then(Value::as_str) {
            Some(key) if !key.trim().is_empty() => key,
            _ => return Err(validation("Key must be a non-empty string.")),
        };
        let value = object.get("Value").and_then(Value::as_str);
        let valid = key.len() <= 128
            && key.chars().all(valid_tag_char)
            && value.is_some_and(|value| value.len() <= 256 && value.chars().all(valid_tag_char))
            && !key
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("aws:"));
        if !valid {
            return Err(validation("Tag key or value is invalid."));
        }
        let value = value.unwrap_or_default().to_owned();
        if parsed.insert(key.to_owned(), value).is_some() {
            return Err(validation(format!("Duplicate tag key: {key}")));
        }
    }
    Ok(parsed)
}

fn parse_sign_in_options(node: &Value) -> Result<SignInOptions, LawsError> {
    if !node.is_object() {
        return Err(validation("PortalOptions.SignInOptions must be an object."));
    }
    let origin = required(node, "Origin")?;
    if origin != "IDENTITY_CENTER" && origin != "APPLICATION" {
        return Err(validation(
            "SignInOptions.Origin must be IDENTITY_CENTER or APPLICATION.",
        ));
    }
    let application_url = text(node, "ApplicationUrl");
    if origin == "APPLICATION" && application_url.is_none() {
        return Err(validation(
            "SignInOptions.ApplicationUrl is required when Origin is APPLICATION.",
        ));
    }
    if let Some(url) = application_url {
        if url.len() > 512 || !valid_application_url(url) {
            return Err(validation("SignInOptions.ApplicationUrl is invalid."));
        }
    }
    Ok(SignInOptions {
        origin: origin.to_owned(),
        application_url: application_url.map(str::to_owned),
    })
}

fn parse_portal_options(value: Option<&Value>) -> Result<Option<PortalOptions>, LawsError> {
    let Some(node) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    if !node.is_object() {
        return Err(validation("PortalOptions must be an object."));
    }
    let visibility = match text(node, "Visibility") {
        Some(value) if value == "ENABLED" || value == "DISABLED" => Some(value.to_owned()),
        Some(_) => {
            return Err(validation(
                "PortalOptions.Visibility must be ENABLED or DISABLED.",
            ))
        }
        None => None,
    };
    let sign_in_options = match node.get("SignInOptions").filter(|value| !value.is_null()) {
        Some(sign_in) => Some(parse_sign_in_options(sign_in)?),
        None => None,
    };
    Ok(Some(PortalOptions {
        visibility,
        sign_in_options,
    }))
}

fn parse_update_portal_options(
    node: &Value,
    current: Option<&PortalOptions>,
) -> Result<PortalOptions, LawsError> {
    if !node.is_object() {
        return Err(validation("PortalOptions must be an object."));
    }
    if node.get("Visibility").is_some() {
        return Err(validation(
            "PortalOptions.Visibility cannot be updated by UpdateApplication.",
        ));
    }
    let sign_in_options = match node.get("SignInOptions").filter(|value| !value.is_null()) {
        Some(sign_in) => Some(parse_sign_in_options(sign_in)?),
        None => current.and_then(|current| current.sign_in_options.clone()),
    };
    Ok(PortalOptions {
        visibility: current.and_then(|current| current.visibility.clone()),
        sign_in_options,
    })
}

fn validate_application_arn(arn: &str) -> Result<(), LawsError> {
    if arn.len() > APPLICATION_ARN_MAX || !is_application_arn(arn) {
        return Err(validation("ApplicationArn is invalid."));
    }
    Ok(())
}

pub(crate) fn require_application(state: &SsoState, arn: &str) -> Result<Application, LawsError> {
    validate_application_arn(arn)?;
    state
        .applications
        .applications
        .get(arn)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("Application not found: {arn}")))
}

fn application_node(application: &Application) -> Value {
    let mut node = serde_json::Map::new();
    node.insert(
        "ApplicationAccount".to_owned(),
        json!(application.application_account),
    );
    node.insert(
        "ApplicationArn".to_owned(),
        json!(application.application_arn),
    );
    node.insert(
        "ApplicationProviderArn".to_owned(),
        json!(application.application_provider_arn),
    );
    node.insert("CreatedDate".to_owned(), json!(application.created_date));
    node.insert("CreatedFrom".to_owned(), json!(application.created_from));
    if let Some(description) = &application.description {
        node.insert("Description".to_owned(), json!(description));
    }
    node.insert(
        "IdentityStoreArn".to_owned(),
        json!(application.identity_store_arn),
    );
    node.insert("InstanceArn".to_owned(), json!(application.instance_arn));
    node.insert("Name".to_owned(), json!(application.name));
    if let Some(portal) = &application.portal_options {
        let mut portal_node = serde_json::Map::new();
        if let Some(visibility) = &portal.visibility {
            portal_node.insert("Visibility".to_owned(), json!(visibility));
        }
        if let Some(sign_in) = &portal.sign_in_options {
            let mut sign_in_node = serde_json::Map::new();
            sign_in_node.insert("Origin".to_owned(), json!(sign_in.origin));
            if let Some(url) = &sign_in.application_url {
                sign_in_node.insert("ApplicationUrl".to_owned(), json!(url));
            }
            portal_node.insert(
                "SignInOptions".to_owned(),
                Value::Object(sign_in_node),
            );
        }
        node.insert("PortalOptions".to_owned(), Value::Object(portal_node));
    }
    node.insert("Status".to_owned(), json!(application.status));
    Value::Object(node)
}

fn assignment_key(application_arn: &str, principal_id: &str, principal_type: &str) -> String {
    format!("{application_arn}::{principal_type}::{principal_id}")
}

fn scope_key(application_arn: &str, scope: &str) -> String {
    format!("{application_arn}\n{scope}")
}

fn method_key(application_arn: &str, method_type: &str) -> String {
    format!("{application_arn}\n{method_type}")
}

fn grant_key(application_arn: &str, grant_type: &str) -> String {
    format!("{application_arn}\n{grant_type}")
}

fn assignment_node(assignment: &ApplicationAssignment) -> Value {
    json!({
        "ApplicationArn": assignment.application_arn,
        "PrincipalId": assignment.principal_id,
        "PrincipalType": assignment.principal_type,
    })
}

fn access_scope_node(scope: &ApplicationAccessScope) -> Value {
    json!({
        "Scope": scope.scope,
        "AuthorizedTargets": scope.authorized_targets,
    })
}

fn provider_node(arn: &str) -> Value {
    json!({
        "ApplicationProviderArn": arn,
        "FederationProtocol": "OAUTH",
    })
}

fn principal_from(body: &Value) -> Result<(String, String), LawsError> {
    let principal_id = required(body, "PrincipalId")?;
    validate_principal_id(principal_id)?;
    let principal_type = required(body, "PrincipalType")?;
    if principal_type != "USER" && principal_type != "GROUP" {
        return Err(validation("PrincipalType must be USER or GROUP."));
    }
    Ok((principal_id.to_owned(), principal_type.to_owned()))
}

// ---------------------------------------------------------------------------
// Applications
// ---------------------------------------------------------------------------

fn application_matches(
    state: &SsoState,
    application: &Application,
    provider_arn: &str,
    description: &Option<String>,
    name: &str,
    portal_options: &Option<PortalOptions>,
    status: &str,
    requested_tags: &Tags,
) -> bool {
    application.application_provider_arn == provider_arn
        && application.description == *description
        && application.name.as_deref() == Some(name)
        && application.portal_options == *portal_options
        && application.status == status
        && tags::get(&state.resource_tags, &application.application_arn) == *requested_tags
}

fn create_application(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, required(body, "InstanceArn")?)?;
    let provider_arn = required(body, "ApplicationProviderArn")?;
    if provider_arn.len() > APPLICATION_ARN_MAX || !is_application_provider_arn(provider_arn) {
        return Err(validation("ApplicationProviderArn is invalid."));
    }
    if provider_arn != custom_provider_arn() {
        return Err(not_found(format!(
            "Application provider not found: {provider_arn}"
        )));
    }
    let name = required(body, "Name")?;
    if name.len() > 100 {
        return Err(validation("Name must be between 1 and 100 characters."));
    }
    let description = optional_string(body, "Description", 1, 128)?;
    let status = match text(body, "Status") {
        None => "ENABLED".to_owned(),
        Some(value) if value == "ENABLED" || value == "DISABLED" => value.to_owned(),
        Some(_) => return Err(validation("Status must be ENABLED or DISABLED.")),
    };
    let portal_options = parse_portal_options(body.get("PortalOptions"))?;
    let requested_tags = parse_tags(body)?;
    let client_token = text(body, "ClientToken");
    if let Some(token) = client_token {
        let visible_ascii = !token.is_empty()
            && token.len() <= 64
            && token.chars().all(|c| ('!'..='~').contains(&c));
        if !visible_ascii {
            return Err(validation(
                "ClientToken must be between 1 and 64 visible ASCII characters.",
            ));
        }
    }

    let token_key = client_token.map(|token| format!("{ACCOUNT_ID}::{REGION}::{token}"));
    if let Some(key) = &token_key {
        if let Some(prior_arn) = state.applications.tokens.get(key).map(|e| e.value().clone()) {
            let prior = state
                .applications
                .applications
                .get(&prior_arn)
                .map(|e| e.value().clone());
            if let Some(prior) = prior {
                if application_matches(
                    state,
                    &prior,
                    provider_arn,
                    &description,
                    name,
                    &portal_options,
                    &status,
                    &requested_tags,
                ) {
                    return Ok(json_response(json!({
                        "ApplicationArn": prior.application_arn,
                        "IdentityStoreArn": prior.identity_store_arn,
                        "InstanceArn": prior.instance_arn,
                    })));
                }
            }
            return Err(idempotency_mismatch());
        }
    }

    let count = state
        .applications
        .applications
        .iter()
        .filter(|entry| entry.value().application_account == ACCOUNT_ID)
        .count();
    if count >= APPLICATION_QUOTA {
        return Err(quota(
            "The IAM Identity Center application quota has been exceeded.",
        ));
    }

    let instance_id = instance
        .instance_arn
        .rsplit('/')
        .next()
        .unwrap_or(&instance.instance_arn)
        .to_owned();
    let owner = instance.owner_account_id.clone();
    let application_arn = format!(
        "arn:aws:sso::{owner}:application/{instance_id}/apl-{}",
        short_id()
    );
    let identity_store_arn = format!(
        "arn:aws:identitystore::{owner}:identitystore/{}",
        instance.identity_store_id
    );
    let application = Application {
        application_arn: application_arn.clone(),
        application_account: owner,
        application_provider_arn: provider_arn.to_owned(),
        created_date: chrono::Utc::now().timestamp_millis() as f64 / 1000.0,
        created_from: REGION.to_owned(),
        description,
        identity_store_arn: identity_store_arn.clone(),
        instance_arn: instance.instance_arn.clone(),
        name: Some(name.to_owned()),
        portal_options,
        status,
    };
    if !requested_tags.is_empty() {
        state
            .resource_tags
            .insert(application_arn.clone(), requested_tags);
    }
    if let Some(key) = token_key {
        state
            .applications
            .tokens
            .insert(key, application_arn.clone());
    }
    state
        .applications
        .applications
        .insert(application_arn.clone(), application);

    Ok(json_response(json!({
        "ApplicationArn": application_arn,
        "IdentityStoreArn": identity_store_arn,
        "InstanceArn": instance.instance_arn,
    })))
}

fn update_application(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let current = require_application(state, required(body, "ApplicationArn")?)?;
    let name = if body.get("Name").is_some() {
        optional_string(body, "Name", 1, 100)?
    } else {
        current.name.clone()
    };
    let description = if body.get("Description").is_some() {
        optional_string(body, "Description", 1, 128)?
    } else {
        current.description.clone()
    };
    let status = match body.get("Status") {
        Some(value) if !value.is_null() => match text(body, "Status") {
            Some(status) if status == "ENABLED" || status == "DISABLED" => status.to_owned(),
            _ => return Err(validation("Status must be ENABLED or DISABLED.")),
        },
        _ => current.status.clone(),
    };
    let portal_options = match body.get("PortalOptions") {
        Some(value) if !value.is_null() => {
            Some(parse_update_portal_options(value, current.portal_options.as_ref())?)
        }
        _ => current.portal_options.clone(),
    };
    let updated = Application {
        name,
        description,
        status,
        portal_options,
        ..current
    };
    state
        .applications
        .applications
        .insert(updated.application_arn.clone(), updated);
    Ok(json_response(json!({})))
}

fn describe_application(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    Ok(json_response(application_node(&application)))
}

fn list_applications(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, required(body, "InstanceArn")?)?;
    if instance.account_instance && instance.owner_account_id != ACCOUNT_ID {
        return Err(access_denied(
            "The account instance belongs to a different account.",
        ));
    }

    let mut account_filter: Option<String> = None;
    let mut provider_filter: Option<String> = None;
    if let Some(filter) = body.get("Filter").filter(|value| !value.is_null()) {
        let Some(object) = filter.as_object() else {
            return Err(validation(
                "Filter may contain only ApplicationAccount and ApplicationProvider.",
            ));
        };
        if object.len() > 2
            || object
                .keys()
                .any(|field| field != "ApplicationAccount" && field != "ApplicationProvider")
        {
            return Err(validation(
                "Filter may contain only ApplicationAccount and ApplicationProvider.",
            ));
        }
        if object.contains_key("ApplicationAccount") {
            let account = required(filter, "ApplicationAccount")?;
            validate_account_id(account)?;
            account_filter = Some(account.to_owned());
        }
        if object.contains_key("ApplicationProvider") {
            let provider = required(filter, "ApplicationProvider")?;
            if provider.len() > APPLICATION_ARN_MAX || !is_application_provider_arn(provider) {
                return Err(validation("Filter.ApplicationProvider is invalid."));
            }
            provider_filter = Some(provider.to_owned());
        }
    }
    if !instance.account_instance && instance.owner_account_id != ACCOUNT_ID {
        if account_filter.as_deref() != Some(ACCOUNT_ID) {
            return Err(access_denied(
                "Filter.ApplicationAccount must match the member account when listing organization-instance applications.",
            ));
        }
    }

    let mut applications: Vec<Application> = state
        .applications
        .applications
        .iter()
        .map(|entry| entry.value().clone())
        .filter(|application| application.instance_arn == instance.instance_arn)
        .filter(|application| {
            account_filter
                .as_deref()
                .is_none_or(|account| application.application_account == account)
        })
        .filter(|application| {
            provider_filter
                .as_deref()
                .is_none_or(|provider| application.application_provider_arn == provider)
        })
        .collect();
    applications.sort_by(|a, b| a.application_arn.cmp(&b.application_arn));

    let requested = optional_max_results(body)?;
    if requested.is_some_and(|value| value > 100) {
        return Err(validation("MaxResults must be between 1 and 100."));
    }
    let effective = requested.map(|value| value.min(50));
    let limit = match effective {
        None => 50,
        Some(value) if value < 1 => {
            return Err(validation("maxResults must be between 1 and 50"))
        }
        Some(value) => value as usize,
    };
    let nodes: Vec<Value> = applications.iter().map(application_node).collect();
    Ok(json_response(paged(body, "Applications", nodes, limit)))
}

fn delete_application(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let arn = application.application_arn;

    state.applications.applications.remove(&arn);
    state.resource_tags.remove(&arn);

    let token_keys: Vec<String> = state
        .applications
        .tokens
        .iter()
        .filter(|entry| entry.value() == &arn)
        .map(|entry| entry.key().clone())
        .collect();
    for key in token_keys {
        state.applications.tokens.remove(&key);
    }

    let assignment_keys: Vec<String> = state
        .applications
        .assignments
        .iter()
        .filter(|entry| entry.value().application_arn == arn)
        .map(|entry| entry.key().clone())
        .collect();
    for key in assignment_keys {
        state.applications.assignments.remove(&key);
    }

    let scope_keys: Vec<String> = state
        .applications
        .access_scopes
        .iter()
        .filter(|entry| entry.value().application_arn == arn)
        .map(|entry| entry.key().clone())
        .collect();
    for key in scope_keys {
        state.applications.access_scopes.remove(&key);
    }

    let method_keys: Vec<String> = state
        .applications
        .authentication_methods
        .iter()
        .filter(|entry| entry.value().application_arn == arn)
        .map(|entry| entry.key().clone())
        .collect();
    for key in method_keys {
        state.applications.authentication_methods.remove(&key);
    }

    let grant_keys: Vec<String> = state
        .applications
        .grants
        .iter()
        .filter(|entry| entry.value().application_arn == arn)
        .map(|entry| entry.key().clone())
        .collect();
    for key in grant_keys {
        state.applications.grants.remove(&key);
    }

    state.applications.assignment_configurations.remove(&arn);
    state.applications.session_configurations.remove(&arn);

    Ok(json_response(json!({})))
}

// ---------------------------------------------------------------------------
// Assignment configuration
// ---------------------------------------------------------------------------

fn get_application_assignment_configuration(
    state: &SsoState,
    body: &Value,
) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let required_flag = state
        .applications
        .assignment_configurations
        .get(&application.application_arn)
        .map(|entry| *entry.value())
        .unwrap_or(true);
    Ok(json_response(json!({ "AssignmentRequired": required_flag })))
}

fn put_application_assignment_configuration(
    state: &SsoState,
    body: &Value,
) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let Some(flag) = body
        .get("AssignmentRequired")
        .filter(|value| !value.is_null())
        .and_then(Value::as_bool)
    else {
        return Err(validation("AssignmentRequired must be a boolean."));
    };
    state
        .applications
        .assignment_configurations
        .insert(application.application_arn, flag);
    Ok(json_response(json!({})))
}

// ---------------------------------------------------------------------------
// Access scopes
// ---------------------------------------------------------------------------

fn put_application_access_scope(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let scope = required(body, "Scope")?;
    if !valid_scope(scope) {
        return Err(validation("Scope is invalid."));
    }
    let mut authorized_targets = Vec::new();
    if let Some(targets) = body.get("AuthorizedTargets").filter(|value| !value.is_null()) {
        let Some(list) = targets
            .as_array()
            .filter(|list| !list.is_empty() && list.len() <= 10)
        else {
            return Err(validation(
                "AuthorizedTargets must contain between 1 and 10 ARNs.",
            ));
        };
        for target in list {
            let Some(target) = target.as_str() else {
                return Err(validation("AuthorizedTargets contains an invalid ARN."));
            };
            if target.len() > 100 || !is_access_target_arn(target) {
                return Err(validation("AuthorizedTargets contains an invalid ARN."));
            }
            authorized_targets.push(target.to_owned());
        }
    }
    state.applications.access_scopes.insert(
        scope_key(&application.application_arn, scope),
        ApplicationAccessScope {
            application_arn: application.application_arn,
            scope: scope.to_owned(),
            authorized_targets,
        },
    );
    Ok(json_response(json!({})))
}

fn get_application_access_scope(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let scope = required(body, "Scope")?;
    if !valid_scope(scope) {
        return Err(validation("Scope is invalid."));
    }
    let found = state
        .applications
        .access_scopes
        .get(&scope_key(&application.application_arn, scope))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("Application access scope not found: {scope}")))?;
    Ok(json_response(access_scope_node(&found)))
}

fn list_application_access_scopes(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let limit = checked_limit(optional_max_results(body)?, 10, 10)?;
    let mut scopes: Vec<ApplicationAccessScope> = state
        .applications
        .access_scopes
        .iter()
        .map(|entry| entry.value().clone())
        .filter(|scope| scope.application_arn == application.application_arn)
        .collect();
    scopes.sort_by(|a, b| a.scope.cmp(&b.scope));
    let nodes: Vec<Value> = scopes.iter().map(access_scope_node).collect();
    Ok(json_response(paged(body, "Scopes", nodes, limit)))
}

fn delete_application_access_scope(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let scope = required(body, "Scope")?;
    if !valid_scope(scope) {
        return Err(validation("Scope is invalid."));
    }
    let key = scope_key(&application.application_arn, scope);
    if !state.applications.access_scopes.contains_key(&key) {
        return Err(not_found(format!(
            "Application access scope not found: {scope}"
        )));
    }
    state.applications.access_scopes.remove(&key);
    Ok(json_response(json!({})))
}

// ---------------------------------------------------------------------------
// Assignments
// ---------------------------------------------------------------------------

fn create_application_assignment(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let (principal_id, principal_type) = principal_from(body)?;
    let key = assignment_key(&application.application_arn, &principal_id, &principal_type);
    if state.applications.assignments.contains_key(&key) {
        return Err(conflict("The application assignment already exists."));
    }
    if principal_type == "GROUP" {
        let count = state
            .applications
            .assignments
            .iter()
            .filter(|entry| {
                entry.value().application_arn == application.application_arn
                    && entry.value().principal_type == "GROUP"
            })
            .count();
        if count >= APPLICATION_GROUP_ASSIGNMENT_QUOTA {
            return Err(quota(
                "An application can have at most 100 directly assigned groups.",
            ));
        }
    }
    state.applications.assignments.insert(
        key,
        ApplicationAssignment {
            application_arn: application.application_arn,
            principal_id,
            principal_type,
        },
    );
    Ok(json_response(json!({})))
}

fn describe_application_assignment(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let (principal_id, principal_type) = principal_from(body)?;
    let key = assignment_key(&application.application_arn, &principal_id, &principal_type);
    let found = state
        .applications
        .assignments
        .get(&key)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found("Application assignment not found for the specified principal."))?;
    Ok(json_response(assignment_node(&found)))
}

fn list_application_assignments(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let limit = checked_limit(optional_max_results(body)?, 50, 100)?;
    let mut assignments: Vec<ApplicationAssignment> = state
        .applications
        .assignments
        .iter()
        .map(|entry| entry.value().clone())
        .filter(|assignment| assignment.application_arn == application.application_arn)
        .collect();
    assignments.sort_by(|a, b| {
        a.principal_type
            .cmp(&b.principal_type)
            .then_with(|| a.principal_id.cmp(&b.principal_id))
    });
    let nodes: Vec<Value> = assignments.iter().map(assignment_node).collect();
    Ok(json_response(paged(body, "ApplicationAssignments", nodes, limit)))
}

fn list_application_assignments_for_principal(
    state: &SsoState,
    body: &Value,
) -> Result<Response, LawsError> {
    let instance = lookup_instance(state, required(body, "InstanceArn")?)?;
    if instance.account_instance && instance.owner_account_id != ACCOUNT_ID {
        return Err(access_denied(
            "The account instance belongs to a different account.",
        ));
    }
    let (principal_id, principal_type) = principal_from(body)?;

    let mut application_filter: Option<String> = None;
    if let Some(filter) = body.get("Filter").filter(|value| !value.is_null()) {
        let Some(object) = filter.as_object() else {
            return Err(validation("Filter must contain exactly one ApplicationArn."));
        };
        if object.len() != 1 || !object.contains_key("ApplicationArn") {
            return Err(validation("Filter must contain exactly one ApplicationArn."));
        }
        let arn = required(filter, "ApplicationArn")?;
        validate_application_arn(arn)?;
        let filtered = require_application(state, arn)?;
        if filtered.instance_arn != instance.instance_arn {
            return Err(not_found(
                "Application not found in the specified IAM Identity Center instance.",
            ));
        }
        application_filter = Some(arn.to_owned());
    }
    if !instance.account_instance
        && instance.owner_account_id != ACCOUNT_ID
        && application_filter.is_none()
    {
        return Err(access_denied(
            "Filter.ApplicationArn is required from a member account against an organization instance.",
        ));
    }

    let applications: Vec<Application> = state
        .applications
        .applications
        .iter()
        .map(|entry| entry.value().clone())
        .filter(|application| application.instance_arn == instance.instance_arn)
        .filter(|application| {
            application_filter
                .as_deref()
                .is_none_or(|filter| application.application_arn == filter)
        })
        .collect();
    let mut arns: Vec<String> = applications
        .iter()
        .filter(|application| {
            state.applications.assignments.iter().any(|entry| {
                let assignment = entry.value();
                assignment.application_arn == application.application_arn
                    && assignment.principal_id == principal_id
                    && assignment.principal_type == principal_type
            })
        })
        .map(|application| application.application_arn.clone())
        .collect();
    arns.sort();
    arns.dedup();
    let nodes: Vec<Value> = arns
        .iter()
        .map(|arn| {
            json!({
                "ApplicationArn": arn,
                "PrincipalId": principal_id,
                "PrincipalType": principal_type,
            })
        })
        .collect();
    let limit = checked_limit(optional_max_results(body)?, 50, 100)?;
    Ok(json_response(paged(
        body,
        "ApplicationAssignments",
        nodes,
        limit,
    )))
}

fn delete_application_assignment(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let (principal_id, principal_type) = principal_from(body)?;
    let key = assignment_key(&application.application_arn, &principal_id, &principal_type);
    if !state.applications.assignments.contains_key(&key) {
        return Err(not_found(
            "Application assignment not found for the specified principal.",
        ));
    }
    state.applications.assignments.remove(&key);
    Ok(json_response(json!({})))
}

// ---------------------------------------------------------------------------
// Application providers
// ---------------------------------------------------------------------------

fn describe_application_provider(body: &Value) -> Result<Response, LawsError> {
    let arn = required(body, "ApplicationProviderArn")?;
    if arn.len() > APPLICATION_ARN_MAX || !is_application_provider_arn(arn) {
        return Err(validation("ApplicationProviderArn is invalid."));
    }
    if arn != custom_provider_arn() {
        return Err(not_found(format!(
            "Application provider not found: {arn}"
        )));
    }
    Ok(json_response(provider_node(arn)))
}

fn list_application_providers(body: &Value) -> Result<Response, LawsError> {
    let requested = optional_max_results(body)?;
    if requested.is_some_and(|value| value > 100) {
        return Err(validation("MaxResults must be between 1 and 100."));
    }
    let limit = match requested {
        None => 50,
        Some(value) if value < 1 => {
            return Err(validation("maxResults must be between 1 and 100"))
        }
        Some(value) => value as usize,
    };
    let nodes = vec![provider_node(&custom_provider_arn())];
    Ok(json_response(paged(
        body,
        "ApplicationProviders",
        nodes,
        limit,
    )))
}

// ---------------------------------------------------------------------------
// Authentication methods
// ---------------------------------------------------------------------------

fn put_application_authentication_method(
    state: &SsoState,
    body: &Value,
) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let method_type = required(body, "AuthenticationMethodType")?;
    if method_type != "IAM" {
        return Err(validation("AuthenticationMethodType must be IAM."));
    }
    let Some(method) = body
        .get("AuthenticationMethod")
        .filter(|value| value.is_object())
    else {
        return Err(validation(
            "AuthenticationMethod must contain exactly one Iam member.",
        ));
    };
    let object = method.as_object().expect("checked object");
    if object.len() != 1 || !object.contains_key("Iam") {
        return Err(validation(
            "AuthenticationMethod must contain exactly one Iam member.",
        ));
    }
    let iam = &method["Iam"];
    let has_actor_policy = iam
        .as_object()
        .is_some_and(|iam| iam.get("ActorPolicy").is_some_and(|policy| !policy.is_null()));
    if !has_actor_policy {
        return Err(validation(
            "AuthenticationMethod.Iam.ActorPolicy is required.",
        ));
    }
    state.applications.authentication_methods.insert(
        method_key(&application.application_arn, method_type),
        ApplicationAuthenticationMethod {
            application_arn: application.application_arn,
            authentication_method_type: method_type.to_owned(),
            authentication_method: method.clone(),
        },
    );
    Ok(json_response(json!({})))
}

fn get_application_authentication_method(
    state: &SsoState,
    body: &Value,
) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let method_type = required(body, "AuthenticationMethodType")?;
    if method_type != "IAM" {
        return Err(validation("AuthenticationMethodType must be IAM."));
    }
    let found = state
        .applications
        .authentication_methods
        .get(&method_key(&application.application_arn, method_type))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| {
            not_found(format!(
                "Application authentication method not found: {method_type}"
            ))
        })?;
    Ok(json_response(json!({
        "AuthenticationMethod": found.authentication_method,
    })))
}

fn list_application_authentication_methods(
    state: &SsoState,
    body: &Value,
) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let mut methods: Vec<ApplicationAuthenticationMethod> = state
        .applications
        .authentication_methods
        .iter()
        .map(|entry| entry.value().clone())
        .filter(|method| method.application_arn == application.application_arn)
        .collect();
    methods.sort_by(|a, b| {
        a.authentication_method_type
            .cmp(&b.authentication_method_type)
    });
    let nodes: Vec<Value> = methods
        .iter()
        .map(|method| {
            json!({
                "AuthenticationMethodType": method.authentication_method_type,
                "AuthenticationMethod": method.authentication_method,
            })
        })
        .collect();
    Ok(json_response(paged(body, "AuthenticationMethods", nodes, 100)))
}

fn delete_application_authentication_method(
    state: &SsoState,
    body: &Value,
) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let method_type = required(body, "AuthenticationMethodType")?;
    if method_type != "IAM" {
        return Err(validation("AuthenticationMethodType must be IAM."));
    }
    let key = method_key(&application.application_arn, method_type);
    if !state.applications.authentication_methods.contains_key(&key) {
        return Err(not_found(format!(
            "Application authentication method not found: {method_type}"
        )));
    }
    state.applications.authentication_methods.remove(&key);
    Ok(json_response(json!({})))
}

// ---------------------------------------------------------------------------
// Session configuration
// ---------------------------------------------------------------------------

fn get_application_session_configuration(
    state: &SsoState,
    body: &Value,
) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let status = state
        .applications
        .session_configurations
        .get(&application.application_arn)
        .map(|entry| entry.value().clone())
        .unwrap_or_else(|| "DISABLED".to_owned());
    Ok(json_response(json!({
        "UserBackgroundSessionApplicationStatus": status,
    })))
}

fn put_application_session_configuration(
    state: &SsoState,
    body: &Value,
) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let Some(value) = body
        .get("UserBackgroundSessionApplicationStatus")
        .filter(|value| !value.is_null())
    else {
        return Ok(json_response(json!({})));
    };
    let status = match value.as_str() {
        Some(status) if status == "ENABLED" || status == "DISABLED" => status,
        _ => {
            return Err(validation(
                "UserBackgroundSessionApplicationStatus must be ENABLED or DISABLED.",
            ))
        }
    };
    state
        .applications
        .session_configurations
        .insert(application.application_arn, status.to_owned());
    Ok(json_response(json!({})))
}

// ---------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------

fn expected_grant_member(grant_type: &str) -> Option<&'static str> {
    match grant_type {
        "authorization_code" => Some("AuthorizationCode"),
        "refresh_token" => Some("RefreshToken"),
        "urn:ietf:params:oauth:grant-type:jwt-bearer" => Some("JwtBearer"),
        "urn:ietf:params:oauth:grant-type:token-exchange" => Some("TokenExchange"),
        _ => None,
    }
}

fn validate_grant(member: &str, configuration: &Value) -> Result<(), LawsError> {
    if member == "AuthorizationCode" {
        let Some(uris) = configuration
            .get("RedirectUris")
            .and_then(Value::as_array)
            .filter(|list| !list.is_empty() && list.len() <= 10)
        else {
            return Err(validation(
                "AuthorizationCode.RedirectUris must contain between 1 and 10 values.",
            ));
        };
        if uris.iter().any(|uri| !uri.is_string()) {
            return Err(validation(
                "AuthorizationCode.RedirectUris values must be strings.",
            ));
        }
    }
    if member == "JwtBearer" {
        let Some(issuers) = configuration
            .get("AuthorizedTokenIssuers")
            .and_then(Value::as_array)
            .filter(|list| !list.is_empty() && list.len() <= 10)
        else {
            return Err(validation(
                "JwtBearer.AuthorizedTokenIssuers must contain between 1 and 10 values.",
            ));
        };
        for issuer in issuers {
            let Some(object) = issuer.as_object() else {
                return Err(validation(
                    "AuthorizedTokenIssuers values must be objects.",
                ));
            };
            if let Some(arn_node) = object
                .get("TrustedTokenIssuerArn")
                .filter(|value| !value.is_null())
            {
                let Some(arn) = arn_node.as_str() else {
                    return Err(validation("TrustedTokenIssuerArn must be a string."));
                };
                if arn.len() < 10 || arn.len() > APPLICATION_ARN_MAX || !is_trusted_token_issuer_arn(arn)
                {
                    return Err(validation("TrustedTokenIssuerArn is invalid."));
                }
            }
            if let Some(audiences_node) = object
                .get("AuthorizedAudiences")
                .filter(|value| !value.is_null())
            {
                let Some(audiences) = audiences_node
                    .as_array()
                    .filter(|list| !list.is_empty() && list.len() <= 10)
                else {
                    return Err(validation(
                        "AuthorizedAudiences must contain between 1 and 10 values.",
                    ));
                };
                if audiences.iter().any(|audience| {
                    !audience
                        .as_str()
                        .is_some_and(|value| !value.is_empty() && value.len() <= 512)
                }) {
                    return Err(validation(
                        "AuthorizedAudiences values must be strings between 1 and 512 characters.",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn put_application_grant(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let grant_type = required(body, "GrantType")?;
    let Some(member) = expected_grant_member(grant_type) else {
        return Err(validation("GrantType is invalid."));
    };
    let Some(grant) = body.get("Grant").filter(|value| value.is_object()) else {
        return Err(validation(
            "Grant must contain exactly one grant configuration.",
        ));
    };
    if grant.as_object().map(|object| object.len()).unwrap_or(0) != 1 {
        return Err(validation(
            "Grant must contain exactly one grant configuration.",
        ));
    }
    let Some(configuration) = grant.get(member).filter(|value| value.is_object()) else {
        return Err(validation("Grant configuration must match GrantType."));
    };
    validate_grant(member, configuration)?;
    state.applications.grants.insert(
        grant_key(&application.application_arn, grant_type),
        ApplicationGrant {
            application_arn: application.application_arn,
            grant_type: grant_type.to_owned(),
            grant: grant.clone(),
        },
    );
    Ok(json_response(json!({})))
}

fn get_application_grant(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let grant_type = required(body, "GrantType")?;
    if !APPLICATION_GRANT_TYPES.contains(&grant_type) {
        return Err(validation("GrantType is invalid."));
    }
    let found = state
        .applications
        .grants
        .get(&grant_key(&application.application_arn, grant_type))
        .map(|entry| entry.value().clone())
        .ok_or_else(|| not_found(format!("Application grant not found: {grant_type}")))?;
    Ok(json_response(json!({ "Grant": found.grant })))
}

fn list_application_grants(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let mut grants: Vec<ApplicationGrant> = state
        .applications
        .grants
        .iter()
        .map(|entry| entry.value().clone())
        .filter(|grant| grant.application_arn == application.application_arn)
        .collect();
    grants.sort_by(|a, b| a.grant_type.cmp(&b.grant_type));
    let nodes: Vec<Value> = grants
        .iter()
        .map(|grant| {
            json!({
                "GrantType": grant.grant_type,
                "Grant": grant.grant,
            })
        })
        .collect();
    Ok(json_response(paged(body, "Grants", nodes, 100)))
}

fn delete_application_grant(state: &SsoState, body: &Value) -> Result<Response, LawsError> {
    let application = require_application(state, required(body, "ApplicationArn")?)?;
    let grant_type = required(body, "GrantType")?;
    if !APPLICATION_GRANT_TYPES.contains(&grant_type) {
        return Err(validation("GrantType is invalid."));
    }
    let key = grant_key(&application.application_arn, grant_type);
    if !state.applications.grants.contains_key(&key) {
        return Err(not_found(format!("Application grant not found: {grant_type}")));
    }
    state.applications.grants.remove(&key);
    Ok(json_response(json!({})))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::sso::handle_request;

    fn fresh() -> SsoState {
        SsoState::new(&None)
    }

    async fn call(state: &SsoState, action: &str, payload: Value) -> (u16, Value) {
        let response =
            handle_request(state, &format!("SWBExternalService.{action}"), &payload).await;
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn instance_arn(state: &SsoState) -> String {
        state
            .instances
            .iter()
            .next()
            .map(|entry| entry.value().instance_arn.clone())
            .expect("bootstrap instance")
    }

    async fn create_application(state: &SsoState, name: &str) -> String {
        let (status, created) = call(
            state,
            "CreateApplication",
            json!({
                "InstanceArn": instance_arn(state),
                "ApplicationProviderArn": "arn:aws:sso::aws:applicationProvider/custom",
                "Name": name,
            }),
        )
        .await;
        assert_eq!(status, 200, "CreateApplication: {created}");
        created["ApplicationArn"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn application_lifecycle_creates_updates_lists_and_deletes() {
        let state = fresh();
        let arn = instance_arn(&state);
        let (status, created) = call(
            &state,
            "CreateApplication",
            json!({
                "InstanceArn": arn,
                "ApplicationProviderArn": "arn:aws:sso::aws:applicationProvider/custom",
                "Name": "BillingPortal",
                "Description": "initial",
                "PortalOptions": {
                    "Visibility": "ENABLED",
                    "SignInOptions": {
                        "Origin": "APPLICATION",
                        "ApplicationUrl": "https://portal.example.com"
                    }
                },
                "Tags": [{ "Key": "team", "Value": "billing" }],
            }),
        )
        .await;
        assert_eq!(status, 200, "{created}");
        let app_arn = created["ApplicationArn"].as_str().unwrap().to_owned();
        assert!(is_application_arn(&app_arn), "{app_arn}");
        assert_eq!(created["InstanceArn"], json!(arn));
        assert!(created["IdentityStoreArn"]
            .as_str()
            .unwrap()
            .starts_with("arn:aws:identitystore::000000000000:identitystore/"));

        let (status, described) = call(
            &state,
            "DescribeApplication",
            json!({ "ApplicationArn": app_arn }),
        )
        .await;
        assert_eq!(status, 200, "{described}");
        assert_eq!(described["Name"], json!("BillingPortal"));
        assert_eq!(described["Description"], json!("initial"));
        assert_eq!(described["Status"], json!("ENABLED"));
        assert_eq!(described["CreatedFrom"], json!("us-east-1"));
        assert_eq!(described["ApplicationAccount"], json!("000000000000"));
        assert_eq!(described["PortalOptions"]["Visibility"], json!("ENABLED"));
        assert_eq!(
            described["PortalOptions"]["SignInOptions"]["ApplicationUrl"],
            json!("https://portal.example.com")
        );

        let (status, updated) = call(
            &state,
            "UpdateApplication",
            json!({
                "ApplicationArn": app_arn,
                "Name": "BillingPortalV2",
                "Description": "updated",
                "Status": "DISABLED",
            }),
        )
        .await;
        assert_eq!(status, 200, "{updated}");
        let (_, described) = call(
            &state,
            "DescribeApplication",
            json!({ "ApplicationArn": app_arn }),
        )
        .await;
        assert_eq!(described["Name"], json!("BillingPortalV2"));
        assert_eq!(described["Description"], json!("updated"));
        assert_eq!(described["Status"], json!("DISABLED"));

        let (status, rejected) = call(
            &state,
            "UpdateApplication",
            json!({
                "ApplicationArn": app_arn,
                "PortalOptions": { "Visibility": "DISABLED" }
            }),
        )
        .await;
        assert_eq!(status, 400, "{rejected}");
        assert_eq!(
            rejected["__type"],
            json!("ValidationException"),
            "{rejected}"
        );
        assert_eq!(
            rejected["message"],
            json!("PortalOptions.Visibility cannot be updated by UpdateApplication.")
        );

        let (status, listed) = call(
            &state,
            "ListApplications",
            json!({ "InstanceArn": arn }),
        )
        .await;
        assert_eq!(status, 200, "{listed}");
        assert_eq!(listed["Applications"].as_array().unwrap().len(), 1);
        assert_eq!(listed["Applications"][0]["ApplicationArn"], json!(app_arn));

        let (status, _) = call(
            &state,
            "DeleteApplication",
            json!({ "ApplicationArn": app_arn }),
        )
        .await;
        assert_eq!(status, 200);
        let (status, missing) = call(
            &state,
            "DescribeApplication",
            json!({ "ApplicationArn": app_arn }),
        )
        .await;
        assert_eq!(status, 400, "{missing}");
        assert_eq!(
            missing["__type"],
            json!("ResourceNotFoundException"),
            "{missing}"
        );
        assert_eq!(
            missing["message"],
            json!(format!("Application not found: {app_arn}"))
        );
    }

    #[tokio::test]
    async fn assignment_configuration_requires_a_boolean() {
        let state = fresh();
        let app_arn = create_application(&state, "AssignmentConfig").await;

        let (status, initial) = call(
            &state,
            "GetApplicationAssignmentConfiguration",
            json!({ "ApplicationArn": app_arn }),
        )
        .await;
        assert_eq!(status, 200, "{initial}");
        assert_eq!(initial["AssignmentRequired"], json!(true));

        let (status, _) = call(
            &state,
            "PutApplicationAssignmentConfiguration",
            json!({ "ApplicationArn": app_arn, "AssignmentRequired": false }),
        )
        .await;
        assert_eq!(status, 200);
        let (_, after) = call(
            &state,
            "GetApplicationAssignmentConfiguration",
            json!({ "ApplicationArn": app_arn }),
        )
        .await;
        assert_eq!(after["AssignmentRequired"], json!(false));

        let (status, rejected) = call(
            &state,
            "PutApplicationAssignmentConfiguration",
            json!({ "ApplicationArn": app_arn, "AssignmentRequired": "false" }),
        )
        .await;
        assert_eq!(status, 400, "{rejected}");
        assert_eq!(
            rejected["__type"],
            json!("ValidationException"),
            "{rejected}"
        );
        assert_eq!(
            rejected["message"],
            json!("AssignmentRequired must be a boolean.")
        );
    }

    #[tokio::test]
    async fn access_scopes_validate_targets_and_report_missing_scope() {
        let state = fresh();
        let app_arn = create_application(&state, "Scopes").await;

        // One valid instance ARN repeated eleven times isolates the count check.
        let targets: Vec<&str> = vec!["arn:aws:sso:::instance/ssoins-7223b02a5d9f7c8e"; 11];
        let (status, rejected) = call(
            &state,
            "PutApplicationAccessScope",
            json!({
                "ApplicationArn": app_arn,
                "Scope": "read:profile",
                "AuthorizedTargets": targets,
            }),
        )
        .await;
        assert_eq!(status, 400, "{rejected}");
        assert_eq!(
            rejected["__type"],
            json!("ValidationException"),
            "{rejected}"
        );
        assert_eq!(
            rejected["message"],
            json!("AuthorizedTargets must contain between 1 and 10 ARNs.")
        );

        let (status, _) = call(
            &state,
            "PutApplicationAccessScope",
            json!({
                "ApplicationArn": app_arn,
                "Scope": "read:profile",
                "AuthorizedTargets": ["arn:aws:sso:::instance/ssoins-7223b02a5d9f7c8e"],
            }),
        )
        .await;
        assert_eq!(status, 200);
        let (status, scope) = call(
            &state,
            "GetApplicationAccessScope",
            json!({ "ApplicationArn": app_arn, "Scope": "read:profile" }),
        )
        .await;
        assert_eq!(status, 200, "{scope}");
        assert_eq!(scope["Scope"], json!("read:profile"));
        assert_eq!(
            scope["AuthorizedTargets"],
            json!(["arn:aws:sso:::instance/ssoins-7223b02a5d9f7c8e"])
        );

        let (status, missing) = call(
            &state,
            "GetApplicationAccessScope",
            json!({ "ApplicationArn": app_arn, "Scope": "read:missing" }),
        )
        .await;
        assert_eq!(status, 400, "{missing}");
        assert_eq!(
            missing["__type"],
            json!("ResourceNotFoundException"),
            "{missing}"
        );
        assert_eq!(
            missing["message"],
            json!("Application access scope not found: read:missing")
        );

        let (status, invalid) = call(
            &state,
            "PutApplicationAccessScope",
            json!({ "ApplicationArn": app_arn, "Scope": "bad:scope:name:extra" }),
        )
        .await;
        assert_eq!(status, 400, "{invalid}");
        assert_eq!(invalid["message"], json!("Scope is invalid."));

        let (status, listed) = call(
            &state,
            "ListApplicationAccessScopes",
            json!({ "ApplicationArn": app_arn }),
        )
        .await;
        assert_eq!(status, 200, "{listed}");
        assert_eq!(listed["Scopes"].as_array().unwrap().len(), 1);

        let (status, _) = call(
            &state,
            "DeleteApplicationAccessScope",
            json!({ "ApplicationArn": app_arn, "Scope": "read:profile" }),
        )
        .await;
        assert_eq!(status, 200);
        let (status, gone) = call(
            &state,
            "GetApplicationAccessScope",
            json!({ "ApplicationArn": app_arn, "Scope": "read:profile" }),
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(
            gone["message"],
            json!("Application access scope not found: read:profile")
        );
    }

    #[tokio::test]
    async fn grants_and_authentication_methods_round_trip() {
        let state = fresh();
        let app_arn = create_application(&state, "Grants").await;
        let actor_policy = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sso-oauth:CreateTokenWithIAM",
                "Resource": "*"
            }]
        });
        let method = json!({ "Iam": { "ActorPolicy": actor_policy.clone() } });
        let (status, _) = call(
            &state,
            "PutApplicationAuthenticationMethod",
            json!({
                "ApplicationArn": app_arn,
                "AuthenticationMethodType": "IAM",
                "AuthenticationMethod": method,
            }),
        )
        .await;
        assert_eq!(status, 200);
        let (status, got_method) = call(
            &state,
            "GetApplicationAuthenticationMethod",
            json!({ "ApplicationArn": app_arn, "AuthenticationMethodType": "IAM" }),
        )
        .await;
        assert_eq!(status, 200, "{got_method}");
        assert_eq!(got_method["AuthenticationMethod"], method);

        let (status, methods) = call(
            &state,
            "ListApplicationAuthenticationMethods",
            json!({ "ApplicationArn": app_arn }),
        )
        .await;
        assert_eq!(status, 200, "{methods}");
        assert_eq!(methods["AuthenticationMethods"].as_array().unwrap().len(), 1);
        assert_eq!(methods["AuthenticationMethods"][0]["AuthenticationMethod"], method);

        let grant = json!({
            "AuthorizationCode": {
                "RedirectUris": ["https://portal.example.com/callback"]
            }
        });
        let (status, _) = call(
            &state,
            "PutApplicationGrant",
            json!({
                "ApplicationArn": app_arn,
                "GrantType": "authorization_code",
                "Grant": grant,
            }),
        )
        .await;
        assert_eq!(status, 200);
        let (status, got_grant) = call(
            &state,
            "GetApplicationGrant",
            json!({ "ApplicationArn": app_arn, "GrantType": "authorization_code" }),
        )
        .await;
        assert_eq!(status, 200, "{got_grant}");
        assert_eq!(got_grant["Grant"], grant);

        let (status, grants) = call(
            &state,
            "ListApplicationGrants",
            json!({ "ApplicationArn": app_arn }),
        )
        .await;
        assert_eq!(status, 200, "{grants}");
        assert_eq!(grants["Grants"].as_array().unwrap().len(), 1);
        assert_eq!(grants["Grants"][0]["Grant"], grant);

        let (status, rejected) = call(
            &state,
            "PutApplicationGrant",
            json!({
                "ApplicationArn": app_arn,
                "GrantType": "authorization_code",
                "Grant": { "RefreshToken": {} }
            }),
        )
        .await;
        assert_eq!(status, 400, "{rejected}");
        assert_eq!(
            rejected["message"],
            json!("Grant configuration must match GrantType.")
        );

        let (status, session) = call(
            &state,
            "GetApplicationSessionConfiguration",
            json!({ "ApplicationArn": app_arn }),
        )
        .await;
        assert_eq!(status, 200, "{session}");
        assert_eq!(
            session["UserBackgroundSessionApplicationStatus"],
            json!("DISABLED")
        );
        let (status, _) = call(
            &state,
            "PutApplicationSessionConfiguration",
            json!({
                "ApplicationArn": app_arn,
                "UserBackgroundSessionApplicationStatus": "ENABLED"
            }),
        )
        .await;
        assert_eq!(status, 200);
        let (_, session) = call(
            &state,
            "GetApplicationSessionConfiguration",
            json!({ "ApplicationArn": app_arn }),
        )
        .await;
        assert_eq!(
            session["UserBackgroundSessionApplicationStatus"],
            json!("ENABLED")
        );

        let (status, _) = call(
            &state,
            "DeleteApplicationGrant",
            json!({ "ApplicationArn": app_arn, "GrantType": "authorization_code" }),
        )
        .await;
        assert_eq!(status, 200);
        let (status, missing) = call(
            &state,
            "GetApplicationGrant",
            json!({ "ApplicationArn": app_arn, "GrantType": "authorization_code" }),
        )
        .await;
        assert_eq!(status, 400, "{missing}");
        assert_eq!(
            missing["message"],
            json!("Application grant not found: authorization_code")
        );
        let (status, _) = call(
            &state,
            "DeleteApplicationAuthenticationMethod",
            json!({ "ApplicationArn": app_arn, "AuthenticationMethodType": "IAM" }),
        )
        .await;
        assert_eq!(status, 200);
        let (status, missing) = call(
            &state,
            "GetApplicationAuthenticationMethod",
            json!({ "ApplicationArn": app_arn, "AuthenticationMethodType": "IAM" }),
        )
        .await;
        assert_eq!(status, 400, "{missing}");
        assert_eq!(
            missing["message"],
            json!("Application authentication method not found: IAM")
        );
    }

    #[tokio::test]
    async fn delete_application_removes_all_children() {
        let state = fresh();
        let arn = instance_arn(&state);
        let (status, created) = call(
            &state,
            "CreateApplication",
            json!({
                "InstanceArn": arn,
                "ApplicationProviderArn": "arn:aws:sso::aws:applicationProvider/custom",
                "Name": "Cascade",
                "Tags": [{ "Key": "owner", "Value": "platform" }],
            }),
        )
        .await;
        assert_eq!(status, 200, "{created}");
        let app_arn = created["ApplicationArn"].as_str().unwrap().to_owned();

        let principal = "8c1f2b7e-0000-0000-0000-000000000001";
        let setup = [
            (
                "CreateApplicationAssignment",
                json!({
                    "ApplicationArn": app_arn,
                    "PrincipalId": principal,
                    "PrincipalType": "USER"
                }),
            ),
            (
                "PutApplicationAccessScope",
                json!({
                    "ApplicationArn": app_arn,
                    "Scope": "profile",
                    "AuthorizedTargets": ["arn:aws:sso:::instance/ssoins-7223b02a5d9f7c8e"]
                }),
            ),
            (
                "PutApplicationAuthenticationMethod",
                json!({
                    "ApplicationArn": app_arn,
                    "AuthenticationMethodType": "IAM",
                    "AuthenticationMethod": { "Iam": { "ActorPolicy": { "Version": "2012-10-17" } } }
                }),
            ),
            (
                "PutApplicationGrant",
                json!({
                    "ApplicationArn": app_arn,
                    "GrantType": "refresh_token",
                    "Grant": { "RefreshToken": {} }
                }),
            ),
            (
                "PutApplicationAssignmentConfiguration",
                json!({ "ApplicationArn": app_arn, "AssignmentRequired": false }),
            ),
            (
                "PutApplicationSessionConfiguration",
                json!({
                    "ApplicationArn": app_arn,
                    "UserBackgroundSessionApplicationStatus": "ENABLED"
                }),
            ),
        ];
        for (action, payload) in setup {
            let (status, answer) = call(&state, action, payload).await;
            assert_eq!(status, 200, "{action}: {answer}");
        }
        assert_eq!(state.applications.assignments.len(), 1);
        assert_eq!(state.applications.access_scopes.len(), 1);
        assert_eq!(state.applications.authentication_methods.len(), 1);
        assert_eq!(state.applications.grants.len(), 1);
        assert_eq!(state.applications.assignment_configurations.len(), 1);
        assert_eq!(state.applications.session_configurations.len(), 1);
        assert!(state.resource_tags.contains_key(&app_arn));

        let (status, _) = call(
            &state,
            "DeleteApplication",
            json!({ "ApplicationArn": app_arn }),
        )
        .await;
        assert_eq!(status, 200);

        assert!(state.applications.applications.is_empty());
        assert!(state.applications.assignments.is_empty());
        assert!(state.applications.access_scopes.is_empty());
        assert!(state.applications.authentication_methods.is_empty());
        assert!(state.applications.grants.is_empty());
        assert!(state.applications.assignment_configurations.is_empty());
        assert!(state.applications.session_configurations.is_empty());
        assert!(!state.resource_tags.contains_key(&app_arn));

        // A new application starts with no inherited access.
        let (status, recreated) = call(
            &state,
            "CreateApplication",
            json!({
                "InstanceArn": arn,
                "ApplicationProviderArn": "arn:aws:sso::aws:applicationProvider/custom",
                "Name": "CascadeAgain",
            }),
        )
        .await;
        assert_eq!(status, 200, "{recreated}");
        let new_arn = recreated["ApplicationArn"].as_str().unwrap();
        for (action, payload) in [
            (
                "ListApplicationAssignments",
                json!({ "ApplicationArn": new_arn }),
            ),
            (
                "ListApplicationAccessScopes",
                json!({ "ApplicationArn": new_arn }),
            ),
            (
                "ListApplicationAuthenticationMethods",
                json!({ "ApplicationArn": new_arn }),
            ),
            ("ListApplicationGrants", json!({ "ApplicationArn": new_arn })),
        ] {
            let (status, listed) = call(&state, action, payload).await;
            assert_eq!(status, 200, "{action}: {listed}");
            let array = listed.as_object().unwrap().values().next().unwrap();
            assert!(array.as_array().unwrap().is_empty(), "{action}: {listed}");
        }
        let (_, config) = call(
            &state,
            "GetApplicationAssignmentConfiguration",
            json!({ "ApplicationArn": new_arn }),
        )
        .await;
        assert_eq!(config["AssignmentRequired"], json!(true));
    }
}
