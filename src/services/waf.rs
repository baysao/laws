//! WAFv2 management plane: scoped CRUD for web ACLs, IP sets, regex pattern
//! sets and rule groups, plus `CheckCapacity` and the three tag operations.
//!
//! Resources are keyed by `<home_region>::<Scope>:<id>`, because WAFv2 is
//! regional and a `CLOUDFRONT` resource lives in the partition's CloudFront
//! region (`us-east-1`) rather than the region the request names. Nested rule
//! structures are stored opaquely: nothing here evaluates traffic.
//!
//! Association, logging-configuration and permission-policy operations are
//! stored as opaque documents too: nothing here delivers logs or enforces a
//! sharing policy.

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::{account_id, region};
use crate::pagination::paginate_json;
use crate::persistence::{PersistedDashMap, SqliteStore};
use crate::protocol::tags;

const MAX_TAGS: usize = 50;
const MAX_TAG_KEY_LENGTH: usize = 128;
const MAX_TAG_VALUE_LENGTH: usize = 256;
const MAX_PAGE_SIZE: usize = 100;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A WAFv2 error. The extended fields exist because `WAFInvalidParameterException`
/// carries `Field`/`Parameter`/`Reason` alongside `__type` and `message`; SDKs and
/// Terraform read them to name the offending member.
#[derive(Debug)]
pub struct WafError {
    pub code: &'static str,
    pub status: u16,
    pub message: String,
    pub extended: Option<Value>,
}

impl WafError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            status: 400,
            message: message.into(),
            extended: None,
        }
    }

    fn invalid_parameter(field: &str, parameter: &str, reason: &str) -> Self {
        Self {
            code: "WAFInvalidParameterException",
            status: 400,
            message: format!("Field: {field}, Parameter: {parameter}, Reason: {reason}"),
            extended: Some(json!({
                "Field": field,
                "Parameter": parameter,
                "Reason": reason,
            })),
        }
    }

    fn nonexistent_item() -> Self {
        Self::new(
            "WAFNonexistentItemException",
            "AWS WAF couldn't perform the operation because your resource doesn't exist.",
        )
    }

    fn body(&self) -> Value {
        let mut body = json!({ "__type": self.code, "message": self.message });
        if let (Some(Value::Object(fields)), Some(map)) = (&self.extended, body.as_object_mut()) {
            for (key, value) in fields {
                map.insert(key.clone(), value.clone());
            }
        }
        body
    }
}

type WafResult = Result<Value, WafError>;

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct WebAcl {
    pub id: String,
    pub name: String,
    pub arn: String,
    pub scope: String,
    pub region: String,
    pub description: Option<String>,
    pub default_action: Value,
    pub rules: Value,
    pub visibility_config: Value,
    pub capacity: u32,
    pub custom_response_bodies: Value,
    pub captcha_config: Value,
    pub challenge_config: Value,
    pub token_domains: Vec<String>,
    pub association_config: Value,
    pub data_protection_config: Value,
    pub label_namespace: String,
    pub lock_token: String,
    pub creation_time: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct IpSet {
    pub id: String,
    pub name: String,
    pub arn: String,
    pub scope: String,
    pub region: String,
    pub description: Option<String>,
    pub ip_address_version: String,
    pub addresses: Vec<String>,
    pub lock_token: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct RegexPatternSet {
    pub id: String,
    pub name: String,
    pub arn: String,
    pub scope: String,
    pub region: String,
    pub description: Option<String>,
    pub regular_expression_list: Vec<String>,
    pub lock_token: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct RuleGroup {
    pub id: String,
    pub name: String,
    pub arn: String,
    pub scope: String,
    pub region: String,
    pub description: Option<String>,
    pub rules: Value,
    pub visibility_config: Value,
    pub capacity: u32,
    pub custom_response_bodies: Value,
    pub label_namespace: String,
    pub lock_token: String,
}

/// A web ACL protecting one resource, keyed by the resource's ARN so a second
/// associate for the same resource replaces the first.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Association {
    pub resource_arn: String,
    pub web_acl_arn: String,
}

/// A web ACL's logging configuration. The document is stored and returned
/// verbatim; no log record is ever delivered.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct LoggingConfig {
    pub resource_arn: String,
    pub document: Value,
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct WafState {
    pub web_acls: PersistedDashMap<WebAcl>,
    pub ip_sets: PersistedDashMap<IpSet>,
    pub regex_pattern_sets: PersistedDashMap<RegexPatternSet>,
    pub rule_groups: PersistedDashMap<RuleGroup>,
    pub associations: PersistedDashMap<Association>,
    pub logging_configs: PersistedDashMap<LoggingConfig>,
    pub permission_policies: PersistedDashMap<String>,
    pub tags: PersistedDashMap<tags::Tags>,
}

impl WafState {
    pub fn new(db: &Option<std::sync::Arc<SqliteStore>>) -> Self {
        Self {
            web_acls: PersistedDashMap::new("waf_web_acls", db),
            ip_sets: PersistedDashMap::new("waf_ip_sets", db),
            regex_pattern_sets: PersistedDashMap::new("waf_regex_pattern_sets", db),
            rule_groups: PersistedDashMap::new("waf_rule_groups", db),
            associations: PersistedDashMap::new("waf_associations", db),
            logging_configs: PersistedDashMap::new("waf_logging_configs", db),
            permission_policies: PersistedDashMap::new("waf_permission_policies", db),
            tags: PersistedDashMap::new("waf_tags", db),
        }
    }
}

// ---------------------------------------------------------------------------
// Request handler
// ---------------------------------------------------------------------------

pub async fn handle_request(
    state: &WafState,
    target: &str,
    payload: &Value,
) -> Response {
    let action = target.strip_prefix("AWSWAF_20190729.").unwrap_or(target);

    match dispatch(state, action, payload) {
        Ok(body) => json_response(body),
        Err(err) => (
            StatusCode::from_u16(err.status).unwrap_or(StatusCode::BAD_REQUEST),
            [("Content-Type", "application/x-amz-json-1.1")],
            err.body().to_string(),
        )
            .into_response(),
    }
}

fn json_response(body: Value) -> Response {
    (
        StatusCode::OK,
        [("Content-Type", "application/x-amz-json-1.1")],
        body.to_string(),
    )
        .into_response()
}

fn dispatch(state: &WafState, action: &str, payload: &Value) -> WafResult {
    match action {
        // Web ACL
        "CreateWebACL" => create_web_acl(state, payload),
        "GetWebACL" => get_web_acl(state, payload),
        "UpdateWebACL" => update_web_acl(state, payload),
        "DeleteWebACL" => delete_web_acl(state, payload),
        "ListWebACLs" => list_web_acls(state, payload),
        // IP set
        "CreateIPSet" => create_ip_set(state, payload),
        "GetIPSet" => get_ip_set(state, payload),
        "UpdateIPSet" => update_ip_set(state, payload),
        "DeleteIPSet" => delete_ip_set(state, payload),
        "ListIPSets" => list_ip_sets(state, payload),
        // Regex pattern set
        "CreateRegexPatternSet" => create_regex_pattern_set(state, payload),
        "GetRegexPatternSet" => get_regex_pattern_set(state, payload),
        "UpdateRegexPatternSet" => update_regex_pattern_set(state, payload),
        "DeleteRegexPatternSet" => delete_regex_pattern_set(state, payload),
        "ListRegexPatternSets" => list_regex_pattern_sets(state, payload),
        // Rule group
        "CreateRuleGroup" => create_rule_group(state, payload),
        "GetRuleGroup" => get_rule_group(state, payload),
        "UpdateRuleGroup" => update_rule_group(state, payload),
        "DeleteRuleGroup" => delete_rule_group(state, payload),
        "ListRuleGroups" => list_rule_groups(state, payload),
        // Association
        "AssociateWebACL" => associate_web_acl(state, payload),
        "DisassociateWebACL" => disassociate_web_acl(state, payload),
        "GetWebACLForResource" => get_web_acl_for_resource(state, payload),
        "ListResourcesForWebACL" => list_resources_for_web_acl(state, payload),
        // Logging configuration
        "PutLoggingConfiguration" => put_logging_configuration(state, payload),
        "GetLoggingConfiguration" => get_logging_configuration(state, payload),
        "DeleteLoggingConfiguration" => delete_logging_configuration(state, payload),
        "ListLoggingConfigurations" => list_logging_configurations(state, payload),
        // Permission policy
        "PutPermissionPolicy" => put_permission_policy(state, payload),
        "GetPermissionPolicy" => get_permission_policy(state, payload),
        "DeletePermissionPolicy" => delete_permission_policy(state, payload),
        // Capacity and tags
        "CheckCapacity" => check_capacity(payload),
        "TagResource" => tag_resource(state, payload),
        "UntagResource" => untag_resource(state, payload),
        "ListTagsForResource" => list_tags_for_resource(state, payload),
        other => Err(WafError::new(
            "WAFInvalidOperationException",
            format!("Unknown operation: {other}"),
        )),
    }
}

// ---------------------------------------------------------------------------
// Scope, region and keying
// ---------------------------------------------------------------------------

/// The region a resource of `scope` lives in: the request's for `REGIONAL`, the
/// CloudFront region for `CLOUDFRONT`.
fn home_region(scope: &str) -> String {
    if scope == "CLOUDFRONT" {
        "us-east-1".to_string()
    } else {
        region().to_string()
    }
}

fn store_key(scope: &str, id: &str) -> String {
    format!("{}::{scope}:{id}", home_region(scope))
}

fn scope_prefix(scope: &str) -> String {
    format!("{}::{scope}:", home_region(scope))
}

fn validate_scope(scope: &str) -> Result<(), WafError> {
    match scope {
        "REGIONAL" | "CLOUDFRONT" => Ok(()),
        other => Err(WafError::new(
            "WAFInvalidParameterException",
            format!("Scope must be CLOUDFRONT or REGIONAL, got: {other}"),
        )),
    }
}

fn text(payload: &Value, field: &str) -> Option<String> {
    payload[field].as_str().map(String::from)
}

fn require_scope(payload: &Value) -> Result<String, WafError> {
    let scope = text(payload, "Scope").unwrap_or_default();
    validate_scope(&scope)?;
    Ok(scope)
}

fn require_name(payload: &Value) -> Result<String, WafError> {
    match text(payload, "Name") {
        Some(name) if !name.trim().is_empty() => Ok(name),
        _ => Err(WafError::new(
            "WAFInvalidParameterException",
            "Name is required.",
        )),
    }
}

fn require_id(payload: &Value) -> Result<String, WafError> {
    match text(payload, "Id") {
        Some(id) if !id.trim().is_empty() => Ok(id),
        _ => Err(WafError::new(
            "WAFInvalidParameterException",
            "Id is required.",
        )),
    }
}

fn string_list(value: &Value, field: &str) -> Vec<String> {
    value[field]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

fn raw(value: &Value, field: &str) -> Value {
    match &value[field] {
        Value::Null => Value::Object(Default::default()),
        other => other.clone(),
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn validate_tags(new: &tags::Tags) -> Result<(), WafError> {
    for (key, value) in new {
        validate_tag_key(key)?;
        if value.len() > MAX_TAG_VALUE_LENGTH || !is_tag_text(value) {
            return Err(WafError::invalid_parameter(
                "TAGS",
                key,
                "ILLEGAL_ARGUMENT",
            ));
        }
    }
    if new.len() > MAX_TAGS {
        return Err(WafError::new(
            "WAFLimitsExceededException",
            format!("A resource can have at most {MAX_TAGS} tags."),
        ));
    }
    Ok(())
}

fn validate_tag_key(key: &str) -> Result<(), WafError> {
    if key.is_empty() || key.len() > MAX_TAG_KEY_LENGTH || !is_tag_text(key) {
        return Err(WafError::invalid_parameter(
            "TAGS",
            key,
            "INVALID_TAG_KEY",
        ));
    }
    Ok(())
}

/// The WAF tag character set: letters, numbers, spaces and `_ . : / = + - @`.
fn is_tag_text(value: &str) -> bool {
    value.chars().all(|c| {
        c.is_alphanumeric() || c.is_whitespace() || "_.:/=+-@".contains(c)
    })
}

fn require_address_version(version: &str) -> Result<bool, WafError> {
    match version {
        "IPV4" => Ok(false),
        "IPV6" => Ok(true),
        other => Err(WafError::invalid_parameter(
            "IP_ADDRESS_VERSION",
            other,
            "must be IPV4 or IPV6.",
        )),
    }
}

/// Every address must be a CIDR block matching the set's version. A bare
/// address is refused, because storing it as a `/32` silently changes the range
/// the caller believes it wrote.
fn validate_addresses(addresses: &[String], version: &str) -> Result<(), WafError> {
    let wants_v6 = require_address_version(version)?;
    for address in addresses {
        let (literal, prefix) = address.rsplit_once('/').ok_or_else(|| {
            WafError::invalid_parameter(
                "IP_ADDRESS",
                address,
                "must be specified in CIDR notation, e.g. \"203.0.113.10/32\" (a bare IP address is not valid).",
            )
        })?;

        let parsed: std::net::IpAddr = literal.parse().map_err(|_| {
            WafError::invalid_parameter(
                "IP_ADDRESS",
                address,
                "the address portion is not a valid IP literal.",
            )
        })?;

        if parsed.is_ipv6() != wants_v6 {
            let name = if wants_v6 { "IPV6" } else { "IPV4" };
            return Err(WafError::invalid_parameter(
                "IP_ADDRESS",
                address,
                &format!("the address does not match the IPSet's IPAddressVersion ({name})."),
            ));
        }

        let max = if wants_v6 { 128 } else { 32 };
        let length: u32 = prefix.parse().map_err(|_| {
            WafError::invalid_parameter(
                "IP_ADDRESS",
                address,
                "the CIDR prefix length must be an integer.",
            )
        })?;
        if length < 1 || length > max {
            return Err(WafError::invalid_parameter(
                "IP_ADDRESS",
                address,
                &format!("the CIDR prefix length must be between 1 and {max}."),
            ));
        }
    }
    Ok(())
}

/// A stable estimate of a rule set's WCU cost. The exact number is not
/// contractual; being nonzero and unchanged for unchanged rules is.
fn compute_capacity(rules: &Value) -> u32 {
    let entries = rules.as_array().map(|a| a.len()).unwrap_or(0);
    let statements: u32 = rules
        .as_array()
        .into_iter()
        .flatten()
        .map(|rule| {
            let statement = &rule["Statement"];
            let keys = statement.as_object().map(|o| o.len()).unwrap_or(0) as u32;
            keys.max(1)
        })
        .sum();
    let total = entries as u32 * 5 + statements * 5;
    total.max(1)
}

// ---------------------------------------------------------------------------
// Lookups
// ---------------------------------------------------------------------------

fn find_by_name<V>(store: &PersistedDashMap<V>, scope: &str, name: &str) -> Option<V>
where
    V: Clone + Send + Sync + Serialize + serde::de::DeserializeOwned + HasName,
{
    let prefix = scope_prefix(scope);
    store
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .find(|entry| entry.value().name() == name)
        .map(|entry| entry.value().clone())
}

fn list_by_scope<V>(store: &PersistedDashMap<V>, scope: &str) -> Vec<V>
where
    V: Clone + Send + Sync + Serialize + serde::de::DeserializeOwned + HasName,
{
    let prefix = scope_prefix(scope);
    let mut items: Vec<V> = store
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().clone())
        .collect();
    items.sort_by(|a, b| a.name().cmp(b.name()));
    items
}

fn require_resource<V>(store: &PersistedDashMap<V>, payload: &Value) -> Result<(String, V), WafError>
where
    V: Clone + Send + Sync + Serialize + serde::de::DeserializeOwned + HasName,
{
    let scope = require_scope(payload)?;
    let id = require_id(payload)?;
    let name = require_name(payload)?;
    let key = store_key(&scope, &id);
    let resource = store
        .get(&key)
        .map(|entry| entry.value().clone())
        .ok_or_else(WafError::nonexistent_item)?;
    if resource.name() != name {
        return Err(WafError::nonexistent_item());
    }
    Ok((key, resource))
}

fn check_lock(current: &str, supplied: Option<String>) -> Result<(), WafError> {
    match supplied {
        Some(token) if token == current => Ok(()),
        _ => Err(WafError::new(
            "WAFOptimisticLockException",
            "AWS WAF couldn't save your changes because someone changed the resource after you started to edit it. Reapply your changes.",
        )),
    }
}

fn next_lock_token() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn build_arn(scope: &str, kind: &str, name: &str, id: &str) -> String {
    let prefix = if scope == "CLOUDFRONT" {
        "global"
    } else {
        "regional"
    };
    format!(
        "arn:aws:wafv2:{}:{}:{}/{}/{}/{}",
        home_region(scope),
        account_id(),
        prefix,
        kind,
        name,
        id
    )
}

/// The store key an ARN names, so a tag call works without knowing which family
/// the ARN belongs to.
fn locate(state: &WafState, arn: &str) -> Option<String> {
    state
        .web_acls
        .iter()
        .find(|e| e.value().arn == arn)
        .map(|e| e.key().clone())
        .or_else(|| {
            state
                .ip_sets
                .iter()
                .find(|e| e.value().arn == arn)
                .map(|e| e.key().clone())
        })
        .or_else(|| {
            state
                .regex_pattern_sets
                .iter()
                .find(|e| e.value().arn == arn)
                .map(|e| e.key().clone())
        })
        .or_else(|| {
            state
                .rule_groups
                .iter()
                .find(|e| e.value().arn == arn)
                .map(|e| e.key().clone())
        })
}

/// The web ACL an ARN names, or nothing when the ARN belongs to another family,
/// another region, or no stored resource at all.
fn web_acl_by_arn(state: &WafState, arn: &str) -> Option<WebAcl> {
    state
        .web_acls
        .iter()
        .find(|e| e.value().arn == arn)
        .map(|e| e.value().clone())
}

fn rule_group_by_arn(state: &WafState, arn: &str) -> Option<RuleGroup> {
    state
        .rule_groups
        .iter()
        .find(|e| e.value().arn == arn)
        .map(|e| e.value().clone())
}

/// The ARN's resource segment: `regional/webacl/name/id` in
/// `arn:aws:wafv2:us-east-1:123:regional/webacl/name/id`.
fn arn_path(arn: &str) -> &str {
    arn.splitn(6, ':').nth(5).unwrap_or("")
}

/// The summary node every Create answers with. `Description` is omitted when
/// absent, matching the reference: an empty string is not the same as no
/// description.
fn summary(name: &str, id: &str, description: &Option<String>, lock_token: &str, arn: &str) -> Value {
    let mut node = json!({ "Name": name, "Id": id, "LockToken": lock_token, "ARN": arn });
    if let (Some(text), Some(map)) = (description, node.as_object_mut()) {
        map.insert("Description".into(), json!(text));
    }
    node
}

// ---------------------------------------------------------------------------
// Web ACL
// ---------------------------------------------------------------------------

fn create_web_acl(state: &WafState, payload: &Value) -> WafResult {
    let scope = require_scope(payload)?;
    let name = require_name(payload)?;
    if find_by_name(&state.web_acls, &scope, &name).is_some() {
        return Err(WafError::new(
            "WAFDuplicateItemException",
            "AWS WAF couldn't perform the operation because some resource in your request is a duplicate of an existing one.",
        ));
    }
    let new_tags = tags::from_list(&payload["Tags"]);
    validate_tags(&new_tags)?;

    let id = uuid::Uuid::new_v4().to_string();
    let rules = raw(payload, "Rules");
    let acl = WebAcl {
        arn: build_arn(&scope, "webacl", &name, &id),
        id,
        name: name.clone(),
        scope: scope.clone(),
        region: home_region(&scope),
        description: text(payload, "Description"),
        default_action: raw(payload, "DefaultAction"),
        capacity: compute_capacity(&rules),
        rules,
        visibility_config: raw(payload, "VisibilityConfig"),
        custom_response_bodies: raw(payload, "CustomResponseBodies"),
        captcha_config: raw(payload, "CaptchaConfig"),
        challenge_config: raw(payload, "ChallengeConfig"),
        token_domains: string_list(payload, "TokenDomains"),
        association_config: raw(payload, "AssociationConfig"),
        data_protection_config: raw(payload, "DataProtectionConfig"),
        label_namespace: format!("awswaf:{}:webacl:{}:", account_id(), name),
        lock_token: next_lock_token(),
        creation_time: now(),
    };
    let body = summary(&acl.name, &acl.id, &acl.description, &acl.lock_token, &acl.arn);
    if !new_tags.is_empty() {
        tags::add(&state.tags, &acl.arn, new_tags);
    }
    state
        .web_acls
        .insert(store_key(&acl.scope, &acl.id), acl);
    Ok(json!({ "Summary": body }))
}

fn get_web_acl(state: &WafState, payload: &Value) -> WafResult {
    let (_, acl) = require_resource(&state.web_acls, payload)?;
    Ok(json!({ "WebACL": web_acl_node(&acl), "LockToken": acl.lock_token }))
}

fn update_web_acl(state: &WafState, payload: &Value) -> WafResult {
    let (key, mut acl) = require_resource(&state.web_acls, payload)?;
    check_lock(&acl.lock_token, text(payload, "LockToken"))?;

    acl.description = text(payload, "Description");
    acl.default_action = raw(payload, "DefaultAction");
    acl.rules = raw(payload, "Rules");
    acl.visibility_config = raw(payload, "VisibilityConfig");
    acl.custom_response_bodies = raw(payload, "CustomResponseBodies");
    acl.captcha_config = raw(payload, "CaptchaConfig");
    acl.challenge_config = raw(payload, "ChallengeConfig");
    acl.association_config = raw(payload, "AssociationConfig");
    acl.data_protection_config = raw(payload, "DataProtectionConfig");
    if payload["TokenDomains"].is_array() {
        acl.token_domains = string_list(payload, "TokenDomains");
    }
    acl.capacity = compute_capacity(&acl.rules);
    acl.lock_token = next_lock_token();

    let next = acl.lock_token.clone();
    state.web_acls.insert(key, acl);
    Ok(json!({ "NextLockToken": next }))
}

fn delete_web_acl(state: &WafState, payload: &Value) -> WafResult {
    let (key, acl) = require_resource(&state.web_acls, payload)?;
    check_lock(&acl.lock_token, text(payload, "LockToken"))?;
    // A load balancer still pointing at this web ACL would fail to resolve one
    // after the delete, so the reference is refused until it is disassociated.
    let associated = state
        .associations
        .iter()
        .any(|e| e.value().web_acl_arn == acl.arn);
    if associated {
        return Err(WafError::new(
            "WAFAssociatedItemException",
            "AWS WAF couldn't perform the operation because your resource is associated with one or more web requests sources.",
        ));
    }
    state.web_acls.remove(&key);
    state.tags.remove(&acl.arn);
    Ok(json!({}))
}

fn list_web_acls(state: &WafState, payload: &Value) -> WafResult {
    let scope = require_scope(payload)?;
    let items: Vec<Value> = list_by_scope(&state.web_acls, &scope)
        .iter()
        .map(|acl| summary(&acl.name, &acl.id, &acl.description, &acl.lock_token, &acl.arn))
        .collect();
    list_page(payload, "WebACLs", items)
}

fn web_acl_node(acl: &WebAcl) -> Value {
    let mut node = json!({
        "Name": acl.name,
        "Id": acl.id,
        "ARN": acl.arn,
        "DefaultAction": acl.default_action,
        "Rules": acl.rules,
        "VisibilityConfig": acl.visibility_config,
        "Capacity": acl.capacity,
        "LabelNamespace": acl.label_namespace,
        "ManagedByFirewallManager": false,
    });
    let map = node.as_object_mut().expect("object literal");
    if let Some(description) = &acl.description {
        map.insert("Description".into(), json!(description));
    }
    for (field, value) in [
        ("CustomResponseBodies", &acl.custom_response_bodies),
        ("CaptchaConfig", &acl.captcha_config),
        ("ChallengeConfig", &acl.challenge_config),
        ("AssociationConfig", &acl.association_config),
        ("DataProtectionConfig", &acl.data_protection_config),
    ] {
        if !value.as_object().map(|o| o.is_empty()).unwrap_or(true) {
            map.insert(field.into(), value.clone());
        }
    }
    if !acl.token_domains.is_empty() {
        map.insert("TokenDomains".into(), json!(acl.token_domains));
    }
    node
}

// ---------------------------------------------------------------------------
// IP set
// ---------------------------------------------------------------------------

fn create_ip_set(state: &WafState, payload: &Value) -> WafResult {
    let scope = require_scope(payload)?;
    let name = require_name(payload)?;
    if find_by_name(&state.ip_sets, &scope, &name).is_some() {
        return Err(WafError::new(
            "WAFDuplicateItemException",
            format!("Duplicate IPSet name: {name}"),
        ));
    }
    let new_tags = tags::from_list(&payload["Tags"]);
    validate_tags(&new_tags)?;

    let version = text(payload, "IPAddressVersion").unwrap_or_default();
    let addresses = string_list(payload, "Addresses");
    validate_addresses(&addresses, &version)?;

    let id = uuid::Uuid::new_v4().to_string();
    let set = IpSet {
        arn: build_arn(&scope, "ipset", &name, &id),
        id,
        name,
        scope: scope.clone(),
        region: home_region(&scope),
        description: text(payload, "Description"),
        ip_address_version: version,
        addresses,
        lock_token: next_lock_token(),
    };
    let body = summary(&set.name, &set.id, &set.description, &set.lock_token, &set.arn);
    if !new_tags.is_empty() {
        tags::add(&state.tags, &set.arn, new_tags);
    }
    state.ip_sets.insert(store_key(&set.scope, &set.id), set);
    Ok(json!({ "Summary": body }))
}

fn get_ip_set(state: &WafState, payload: &Value) -> WafResult {
    let (_, set) = require_resource(&state.ip_sets, payload)?;
    let mut node = json!({
        "Name": set.name,
        "Id": set.id,
        "ARN": set.arn,
        "IPAddressVersion": set.ip_address_version,
        "Addresses": set.addresses,
    });
    if let (Some(description), Some(map)) = (&set.description, node.as_object_mut()) {
        map.insert("Description".into(), json!(description));
    }
    Ok(json!({ "IPSet": node, "LockToken": set.lock_token }))
}

fn update_ip_set(state: &WafState, payload: &Value) -> WafResult {
    let (key, mut set) = require_resource(&state.ip_sets, payload)?;
    check_lock(&set.lock_token, text(payload, "LockToken"))?;

    let addresses = string_list(payload, "Addresses");
    validate_addresses(&addresses, &set.ip_address_version)?;

    set.description = text(payload, "Description");
    set.addresses = addresses;
    set.lock_token = next_lock_token();

    let next = set.lock_token.clone();
    state.ip_sets.insert(key, set);
    Ok(json!({ "NextLockToken": next }))
}

fn delete_ip_set(state: &WafState, payload: &Value) -> WafResult {
    let (key, set) = require_resource(&state.ip_sets, payload)?;
    check_lock(&set.lock_token, text(payload, "LockToken"))?;
    state.ip_sets.remove(&key);
    state.tags.remove(&set.arn);
    Ok(json!({}))
}

fn list_ip_sets(state: &WafState, payload: &Value) -> WafResult {
    let scope = require_scope(payload)?;
    let items: Vec<Value> = list_by_scope(&state.ip_sets, &scope)
        .iter()
        .map(|set| summary(&set.name, &set.id, &set.description, &set.lock_token, &set.arn))
        .collect();
    list_page(payload, "IPSets", items)
}

// ---------------------------------------------------------------------------
// Regex pattern set
// ---------------------------------------------------------------------------

fn create_regex_pattern_set(state: &WafState, payload: &Value) -> WafResult {
    let scope = require_scope(payload)?;
    let name = require_name(payload)?;
    if find_by_name(&state.regex_pattern_sets, &scope, &name).is_some() {
        return Err(WafError::new(
            "WAFDuplicateItemException",
            format!("Duplicate RegexPatternSet name: {name}"),
        ));
    }
    let new_tags = tags::from_list(&payload["Tags"]);
    validate_tags(&new_tags)?;

    let id = uuid::Uuid::new_v4().to_string();
    let set = RegexPatternSet {
        arn: build_arn(&scope, "regexpatternset", &name, &id),
        id,
        name,
        scope: scope.clone(),
        region: home_region(&scope),
        description: text(payload, "Description"),
        regular_expression_list: regex_strings(payload),
        lock_token: next_lock_token(),
    };
    let body = summary(&set.name, &set.id, &set.description, &set.lock_token, &set.arn);
    if !new_tags.is_empty() {
        tags::add(&state.tags, &set.arn, new_tags);
    }
    state
        .regex_pattern_sets
        .insert(store_key(&set.scope, &set.id), set);
    Ok(json!({ "Summary": body }))
}

/// `RegularExpressionList` members are `{"RegexString": "..."}`, not bare
/// strings; a caller that sends strings is read leniently.
fn regex_strings(payload: &Value) -> Vec<String> {
    payload["RegularExpressionList"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| match entry {
            Value::String(s) => Some(s.clone()),
            other => other["RegexString"].as_str().map(String::from),
        })
        .collect()
}

fn get_regex_pattern_set(state: &WafState, payload: &Value) -> WafResult {
    let (_, set) = require_resource(&state.regex_pattern_sets, payload)?;
    let list: Vec<Value> = set
        .regular_expression_list
        .iter()
        .map(|r| json!({ "RegexString": r }))
        .collect();
    let mut node = json!({
        "Name": set.name,
        "Id": set.id,
        "ARN": set.arn,
        "RegularExpressionList": list,
    });
    if let (Some(description), Some(map)) = (&set.description, node.as_object_mut()) {
        map.insert("Description".into(), json!(description));
    }
    Ok(json!({ "RegexPatternSet": node, "LockToken": set.lock_token }))
}

fn update_regex_pattern_set(state: &WafState, payload: &Value) -> WafResult {
    let (key, mut set) = require_resource(&state.regex_pattern_sets, payload)?;
    check_lock(&set.lock_token, text(payload, "LockToken"))?;

    set.description = text(payload, "Description");
    set.regular_expression_list = regex_strings(payload);
    set.lock_token = next_lock_token();

    let next = set.lock_token.clone();
    state.regex_pattern_sets.insert(key, set);
    Ok(json!({ "NextLockToken": next }))
}

fn delete_regex_pattern_set(state: &WafState, payload: &Value) -> WafResult {
    let (key, set) = require_resource(&state.regex_pattern_sets, payload)?;
    check_lock(&set.lock_token, text(payload, "LockToken"))?;
    state.regex_pattern_sets.remove(&key);
    state.tags.remove(&set.arn);
    Ok(json!({}))
}

fn list_regex_pattern_sets(state: &WafState, payload: &Value) -> WafResult {
    let scope = require_scope(payload)?;
    let items: Vec<Value> = list_by_scope(&state.regex_pattern_sets, &scope)
        .iter()
        .map(|set| summary(&set.name, &set.id, &set.description, &set.lock_token, &set.arn))
        .collect();
    list_page(payload, "RegexPatternSets", items)
}

// ---------------------------------------------------------------------------
// Rule group
// ---------------------------------------------------------------------------

fn create_rule_group(state: &WafState, payload: &Value) -> WafResult {
    let scope = require_scope(payload)?;
    let name = require_name(payload)?;
    if find_by_name(&state.rule_groups, &scope, &name).is_some() {
        return Err(WafError::new(
            "WAFDuplicateItemException",
            format!("Duplicate RuleGroup name: {name}"),
        ));
    }
    let new_tags = tags::from_list(&payload["Tags"]);
    validate_tags(&new_tags)?;

    let id = uuid::Uuid::new_v4().to_string();
    let rules = raw(payload, "Rules");
    let group = RuleGroup {
        arn: build_arn(&scope, "rulegroup", &name, &id),
        id,
        name: name.clone(),
        scope: scope.clone(),
        region: home_region(&scope),
        description: text(payload, "Description"),
        capacity: compute_capacity(&rules),
        rules,
        visibility_config: raw(payload, "VisibilityConfig"),
        custom_response_bodies: raw(payload, "CustomResponseBodies"),
        label_namespace: format!("awswaf:{}:rulegroup:{}:", account_id(), name),
        lock_token: next_lock_token(),
    };
    let body = summary(
        &group.name,
        &group.id,
        &group.description,
        &group.lock_token,
        &group.arn,
    );
    if !new_tags.is_empty() {
        tags::add(&state.tags, &group.arn, new_tags);
    }
    state.rule_groups.insert(store_key(&group.scope, &group.id), group);
    Ok(json!({ "Summary": body }))
}

fn get_rule_group(state: &WafState, payload: &Value) -> WafResult {
    let (_, group) = require_resource(&state.rule_groups, payload)?;
    let mut node = json!({
        "Name": group.name,
        "Id": group.id,
        "ARN": group.arn,
        "Capacity": group.capacity,
        "Rules": group.rules,
        "VisibilityConfig": group.visibility_config,
        "LabelNamespace": group.label_namespace,
    });
    let map = node.as_object_mut().expect("object literal");
    if let Some(description) = &group.description {
        map.insert("Description".into(), json!(description));
    }
    if !group
        .custom_response_bodies
        .as_object()
        .map(|o| o.is_empty())
        .unwrap_or(true)
    {
        map.insert("CustomResponseBodies".into(), group.custom_response_bodies.clone());
    }
    Ok(json!({ "RuleGroup": node, "LockToken": group.lock_token }))
}

fn update_rule_group(state: &WafState, payload: &Value) -> WafResult {
    let (key, mut group) = require_resource(&state.rule_groups, payload)?;
    check_lock(&group.lock_token, text(payload, "LockToken"))?;

    group.description = text(payload, "Description");
    group.rules = raw(payload, "Rules");
    group.visibility_config = raw(payload, "VisibilityConfig");
    group.custom_response_bodies = raw(payload, "CustomResponseBodies");
    group.capacity = compute_capacity(&group.rules);
    group.lock_token = next_lock_token();

    let next = group.lock_token.clone();
    state.rule_groups.insert(key, group);
    Ok(json!({ "NextLockToken": next }))
}

fn delete_rule_group(state: &WafState, payload: &Value) -> WafResult {
    let (key, group) = require_resource(&state.rule_groups, payload)?;
    check_lock(&group.lock_token, text(payload, "LockToken"))?;
    state.rule_groups.remove(&key);
    state.tags.remove(&group.arn);
    Ok(json!({}))
}

fn list_rule_groups(state: &WafState, payload: &Value) -> WafResult {
    let scope = require_scope(payload)?;
    let items: Vec<Value> = list_by_scope(&state.rule_groups, &scope)
        .iter()
        .map(|group| summary(&group.name, &group.id, &group.description, &group.lock_token, &group.arn))
        .collect();
    list_page(payload, "RuleGroups", items)
}

// ---------------------------------------------------------------------------
// Association
// ---------------------------------------------------------------------------

fn associate_web_acl(state: &WafState, payload: &Value) -> WafResult {
    let web_acl_arn = text(payload, "WebACLArn").unwrap_or_default();
    if web_acl_by_arn(state, &web_acl_arn).is_none() {
        return Err(WafError::nonexistent_item());
    }
    let resource_arn = text(payload, "ResourceArn").unwrap_or_default();
    state.associations.insert(
        resource_arn.clone(),
        Association {
            resource_arn,
            web_acl_arn,
        },
    );
    Ok(json!({}))
}

fn disassociate_web_acl(state: &WafState, payload: &Value) -> WafResult {
    if let Some(resource_arn) = text(payload, "ResourceArn") {
        state.associations.remove(&resource_arn);
    }
    Ok(json!({}))
}

/// Answers `{}` when nothing is associated, never an error: a caller that reads
/// back an association it has not made yet must not fail.
fn get_web_acl_for_resource(state: &WafState, payload: &Value) -> WafResult {
    let resource_arn = text(payload, "ResourceArn").unwrap_or_default();
    let acl = state
        .associations
        .get(&resource_arn)
        .and_then(|entry| web_acl_by_arn(state, &entry.value().web_acl_arn));
    Ok(match acl {
        Some(acl) => json!({ "WebACL": web_acl_node(&acl) }),
        None => json!({}),
    })
}

fn list_resources_for_web_acl(state: &WafState, payload: &Value) -> WafResult {
    let web_acl_arn = text(payload, "WebACLArn").unwrap_or_default();
    if web_acl_by_arn(state, &web_acl_arn).is_none() {
        return Ok(json!({ "ResourceArns": [] }));
    }
    let mut resources: Vec<String> = state
        .associations
        .iter()
        .filter(|e| e.value().web_acl_arn == web_acl_arn)
        .map(|e| e.value().resource_arn.clone())
        .collect();
    resources.sort();
    Ok(json!({ "ResourceArns": resources }))
}

// ---------------------------------------------------------------------------
// Logging configuration
// ---------------------------------------------------------------------------

fn put_logging_configuration(state: &WafState, payload: &Value) -> WafResult {
    let document = raw(payload, "LoggingConfiguration");
    let resource_arn = match document["ResourceArn"].as_str() {
        Some(arn) => arn.to_string(),
        None => {
            return Err(WafError::new(
                "WAFInvalidParameterException",
                "ResourceArn is required.",
            ))
        }
    };
    if web_acl_by_arn(state, &resource_arn).is_none() {
        return Err(WafError::nonexistent_item());
    }
    state.logging_configs.insert(
        resource_arn.clone(),
        LoggingConfig {
            resource_arn,
            document: document.clone(),
        },
    );
    Ok(json!({ "LoggingConfiguration": document }))
}

fn get_logging_configuration(state: &WafState, payload: &Value) -> WafResult {
    let resource_arn = text(payload, "ResourceArn").unwrap_or_default();
    let stored = state
        .logging_configs
        .get(&resource_arn)
        .map(|entry| entry.value().document.clone())
        .ok_or_else(|| {
            WafError::new(
                "WAFNonexistentItemException",
                format!("No logging configuration for: {resource_arn}"),
            )
        })?;
    Ok(json!({ "LoggingConfiguration": stored }))
}

fn delete_logging_configuration(state: &WafState, payload: &Value) -> WafResult {
    if let Some(resource_arn) = text(payload, "ResourceArn") {
        state.logging_configs.remove(&resource_arn);
    }
    Ok(json!({}))
}

/// Logging configurations of one scope. A `CLOUDFRONT` listing reads only the
/// web ACLs whose ARN path starts `global/`, a `REGIONAL` one only `regional/`,
/// because both families store logs in one table.
fn list_logging_configurations(state: &WafState, payload: &Value) -> WafResult {
    let scope = require_scope(payload)?;
    let prefix = if scope == "CLOUDFRONT" {
        "global/"
    } else {
        "regional/"
    };
    let mut configs: Vec<Value> = state
        .logging_configs
        .iter()
        .filter(|e| arn_path(&e.value().resource_arn).starts_with(prefix))
        .map(|e| e.value().document.clone())
        .collect();
    configs.sort_by(|a, b| {
        a["ResourceArn"]
            .as_str()
            .unwrap_or("")
            .cmp(b["ResourceArn"].as_str().unwrap_or(""))
    });
    list_page(payload, "LoggingConfigurations", configs)
}

// ---------------------------------------------------------------------------
// Permission policy
// ---------------------------------------------------------------------------

/// A permission policy shares a rule group across accounts; a web ACL ARN is
/// refused because AWS never allows one to carry a policy.
fn put_permission_policy(state: &WafState, payload: &Value) -> WafResult {
    let resource_arn = text(payload, "ResourceArn").unwrap_or_default();
    if rule_group_by_arn(state, &resource_arn).is_none() {
        return Err(WafError::nonexistent_item());
    }
    let policy = text(payload, "Policy").unwrap_or_default();
    state.permission_policies.insert(resource_arn, policy);
    Ok(json!({}))
}

fn get_permission_policy(state: &WafState, payload: &Value) -> WafResult {
    let resource_arn = text(payload, "ResourceArn").unwrap_or_default();
    let policy = state
        .permission_policies
        .get(&resource_arn)
        .map(|entry| entry.value().clone())
        .ok_or_else(|| {
            WafError::new(
                "WAFNonexistentItemException",
                format!("No policy for: {resource_arn}"),
            )
        })?;
    Ok(json!({ "Policy": policy }))
}

fn delete_permission_policy(state: &WafState, payload: &Value) -> WafResult {
    if let Some(resource_arn) = text(payload, "ResourceArn") {
        state.permission_policies.remove(&resource_arn);
    }
    Ok(json!({}))
}

// ---------------------------------------------------------------------------
// Capacity and tags
// ---------------------------------------------------------------------------

fn check_capacity(payload: &Value) -> WafResult {
    Ok(json!({ "Capacity": compute_capacity(&raw(payload, "Rules")) }))
}

fn tag_resource(state: &WafState, payload: &Value) -> WafResult {
    let arn = text(payload, "ResourceARN").unwrap_or_default();
    locate(state, &arn).ok_or_else(WafError::nonexistent_item)?;
    let new_tags = tags::from_list(&payload["Tags"]);
    validate_tags(&new_tags)?;

    let mut merged = tags::get(&state.tags, &arn);
    merged.extend(new_tags);
    if merged.len() > MAX_TAGS {
        return Err(WafError::new(
            "WAFLimitsExceededException",
            format!("A resource can have at most {MAX_TAGS} tags."),
        ));
    }
    state.tags.insert(arn, merged);
    Ok(json!({}))
}

fn untag_resource(state: &WafState, payload: &Value) -> WafResult {
    let arn = text(payload, "ResourceARN").unwrap_or_default();
    locate(state, &arn).ok_or_else(WafError::nonexistent_item)?;
    let keys = string_list(payload, "TagKeys");
    for key in &keys {
        validate_tag_key(key)?;
    }
    tags::remove(&state.tags, &arn, &keys);
    Ok(json!({}))
}

fn list_tags_for_resource(state: &WafState, payload: &Value) -> WafResult {
    let arn = text(payload, "ResourceARN").unwrap_or_default();
    locate(state, &arn).ok_or_else(WafError::nonexistent_item)?;
    let tag_list = tags::to_list(&tags::get(&state.tags, &arn));
    Ok(json!({
        "TagInfoForResource": { "ResourceARN": arn, "TagList": tag_list }
    }))
}

// ---------------------------------------------------------------------------
// Shared list paging
// ---------------------------------------------------------------------------

/// `Limit` is 1..=100; anything else is refused rather than clamped, because a
/// caller that asks for 500 and gets 100 believes it read everything.
fn list_page(payload: &Value, field: &str, items: Vec<Value>) -> WafResult {
    if let Some(limit) = payload["Limit"].as_u64() {
        if limit == 0 || limit > MAX_PAGE_SIZE as u64 {
            return Err(WafError::invalid_parameter(
                "LIMIT",
                &limit.to_string(),
                "must be between 1 and 100.",
            ));
        }
    }
    let page = paginate_json(payload, items, &["Limit"], &["NextMarker"], MAX_PAGE_SIZE);
    let mut body = json!({ field: page.items });
    if let (Some(token), Some(map)) = (page.next_token, body.as_object_mut()) {
        map.insert("NextMarker".into(), json!(token));
    }
    Ok(body)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Name access for the generic lookups
// ---------------------------------------------------------------------------

pub trait HasName {
    fn name(&self) -> &str;
}

impl HasName for WebAcl {
    fn name(&self) -> &str {
        &self.name
    }
}

impl HasName for IpSet {
    fn name(&self) -> &str {
        &self.name
    }
}

impl HasName for RegexPatternSet {
    fn name(&self) -> &str {
        &self.name
    }
}

impl HasName for RuleGroup {
    fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> WafState {
        WafState::new(&None)
    }

    fn error_code(state: &WafState, action: &str, payload: &Value) -> String {
        dispatch(state, action, payload).unwrap_err().code.to_string()
    }

    fn acl_body(name: &str) -> Value {
        json!({
            "Name": name,
            "Scope": "REGIONAL",
            "Description": "blocks bad traffic",
            "DefaultAction": { "Allow": {} },
            "Rules": [{
                "Name": "r1",
                "Priority": 0,
                "Statement": { "ByteMatchStatement": { "SearchString": "bad" } },
                "VisibilityConfig": {
                    "SampledRequestsEnabled": true,
                    "CloudWatchMetricsEnabled": true,
                    "MetricName": "prod"
                }
            }],
            "VisibilityConfig": {
                "SampledRequestsEnabled": true,
                "CloudWatchMetricsEnabled": true,
                "MetricName": "prod"
            },
            "Tags": [{ "Key": "env", "Value": "prod" }]
        })
    }

    fn create_acl(state: &WafState, name: &str) -> Value {
        dispatch(state, "CreateWebACL", &acl_body(name)).unwrap()["Summary"].clone()
    }

    fn tag_keys(listed: &Value) -> Vec<String> {
        let mut keys: Vec<String> = listed["TagInfoForResource"]["TagList"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["Key"].as_str().unwrap().to_string())
            .collect();
        keys.sort_unstable();
        keys
    }

    #[test]
    fn web_acl_round_trips_every_field() {
        let state = state();
        let summary_node = create_acl(&state, "prod-acl");
        assert_eq!(summary_node["Name"], "prod-acl");
        assert!(summary_node["LockToken"].as_str().is_some());
        let arn = summary_node["ARN"].as_str().unwrap();
        assert!(arn.starts_with("arn:aws:wafv2:us-east-1:000000000000:regional/webacl/prod-acl/"), "{arn}");

        let read = dispatch(
            &state,
            "GetWebACL",
            &json!({
                "Name": "prod-acl",
                "Scope": "REGIONAL",
                "Id": summary_node["Id"],
            }),
        )
        .unwrap();
        let acl = &read["WebACL"];
        assert_eq!(acl["DefaultAction"]["Allow"], json!({}));
        assert_eq!(acl["VisibilityConfig"]["MetricName"], "prod");
        assert_eq!(acl["Rules"].as_array().unwrap().len(), 1);
        assert!(acl["Capacity"].as_u64().unwrap() > 0);

        let listed = dispatch(&state, "ListWebACLs", &json!({ "Scope": "REGIONAL" })).unwrap();
        assert_eq!(listed["WebACLs"].as_array().unwrap().len(), 1);
        assert!(listed["WebACLs"][0]["LockToken"].as_str().is_some());

        // Right id, wrong name: the two are checked together.
        let wrong = dispatch(
            &state,
            "GetWebACL",
            &json!({ "Name": "other", "Scope": "REGIONAL", "Id": summary_node["Id"] }),
        );
        assert_eq!(wrong.unwrap_err().code, "WAFNonexistentItemException");
    }

    #[test]
    fn scope_is_validated_and_separates_namespaces() {
        let state = state();
        create_acl(&state, "prod-acl");

        assert_eq!(
            error_code(&state, "CreateWebACL", &json!({ "Name": "x", "Scope": "GLOBAL" })),
            "WAFInvalidParameterException"
        );
        assert_eq!(
            error_code(&state, "CreateWebACL", &acl_body("prod-acl")),
            "WAFDuplicateItemException"
        );

        let mut cloudfront = acl_body("prod-acl");
        cloudfront["Scope"] = json!("CLOUDFRONT");
        let summary_node = dispatch(&state, "CreateWebACL", &cloudfront).unwrap()["Summary"].clone();
        let arn = summary_node["ARN"].as_str().unwrap();
        assert!(arn.starts_with("arn:aws:wafv2:us-east-1:000000000000:global/webacl/"), "{arn}");

        let regional = dispatch(&state, "ListWebACLs", &json!({ "Scope": "REGIONAL" })).unwrap();
        assert_eq!(regional["WebACLs"].as_array().unwrap().len(), 1);
        let global = dispatch(&state, "ListWebACLs", &json!({ "Scope": "CLOUDFRONT" })).unwrap();
        assert_eq!(global["WebACLs"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn lock_tokens_guard_updates() {
        let state = state();
        let created = create_acl(&state, "prod-acl");
        let id = created["Id"].clone();
        let first = created["LockToken"].as_str().unwrap().to_string();

        let stale = dispatch(
            &state,
            "UpdateWebACL",
            &json!({
                "Name": "prod-acl",
                "Scope": "REGIONAL",
                "Id": id,
                "LockToken": "not-the-token",
                "Description": "changed",
            }),
        );
        assert_eq!(stale.unwrap_err().code, "WAFOptimisticLockException");

        let next = dispatch(
            &state,
            "UpdateWebACL",
            &json!({
                "Name": "prod-acl",
                "Scope": "REGIONAL",
                "Id": id,
                "LockToken": first,
                "Description": "changed",
            }),
        )
        .unwrap()["NextLockToken"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(next, first);

        let reused = dispatch(
            &state,
            "UpdateWebACL",
            &json!({
                "Name": "prod-acl",
                "Scope": "REGIONAL",
                "Id": id,
                "LockToken": first,
                "Description": "again",
            }),
        );
        assert_eq!(reused.unwrap_err().code, "WAFOptimisticLockException");
    }

    #[test]
    fn ip_addresses_are_cidr_validated() {
        let state = state();
        let create = |addresses: Value, version: &str| {
            dispatch(
                &state,
                "CreateIPSet",
                &json!({
                    "Name": format!("set-{version}-{}", addresses.to_string().len()),
                    "Scope": "REGIONAL",
                    "IPAddressVersion": version,
                    "Addresses": addresses,
                }),
            )
        };

        assert!(create(json!(["203.0.113.10/32"]), "IPV4").is_ok());

        let bare = create(json!(["203.0.113.10"]), "IPV4").unwrap_err();
        assert_eq!(bare.code, "WAFInvalidParameterException");
        assert_eq!(bare.extended.as_ref().unwrap()["Field"], "IP_ADDRESS");

        let mixed = create(json!(["::1/128"]), "IPV4").unwrap_err();
        assert_eq!(mixed.extended.as_ref().unwrap()["Field"], "IP_ADDRESS");

        let zero = create(json!(["10.0.0.0/0"]), "IPV4").unwrap_err();
        assert_eq!(zero.extended.as_ref().unwrap()["Field"], "IP_ADDRESS");

        let bad_version = create(json!(["10.0.0.0/8"]), "IPV5").unwrap_err();
        assert_eq!(
            bad_version.extended.as_ref().unwrap()["Field"],
            "IP_ADDRESS_VERSION"
        );

        let listed = dispatch(&state, "ListIPSets", &json!({ "Scope": "REGIONAL" })).unwrap();
        assert_eq!(listed["IPSets"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn regex_sets_and_rule_groups_follow_the_same_lifecycle() {
        let state = state();
        dispatch(
            &state,
            "CreateRegexPatternSet",
            &json!({
                "Name": "rx",
                "Scope": "REGIONAL",
                "RegularExpressionList": ["^a.*$"],
            }),
        )
        .unwrap();

        let read = dispatch(
            &state,
            "GetRegexPatternSet",
            &json!({ "Name": "rx", "Scope": "REGIONAL", "Id": first_id(&state, "REGIONAL") }),
        )
        .unwrap();
        assert_eq!(
            read["RegexPatternSet"]["RegularExpressionList"][0]["RegexString"],
            "^a.*$"
        );

        let group = dispatch(
            &state,
            "CreateRuleGroup",
            &json!({
                "Name": "rg",
                "Scope": "REGIONAL",
                "Rules": [{ "Name": "r1", "Priority": 0, "Statement": { "Allow": {} } }],
                "VisibilityConfig": { "SampledRequestsEnabled": true, "CloudWatchMetricsEnabled": true, "MetricName": "rg" },
            }),
        )
        .unwrap()["Summary"]
            .clone();
        let group_id = group["Id"].as_str().unwrap().to_string();

        let read = dispatch(
            &state,
            "GetRuleGroup",
            &json!({ "Name": "rg", "Scope": "REGIONAL", "Id": group_id }),
        )
        .unwrap();
        assert_eq!(read["RuleGroup"]["Rules"].as_array().unwrap().len(), 1);
        let namespace = read["RuleGroup"]["LabelNamespace"].as_str().unwrap();
        assert!(namespace.starts_with("awswaf:000000000000:rulegroup:rg:"), "{namespace}");

        let token = read["LockToken"].as_str().unwrap().to_string();
        dispatch(
            &state,
            "DeleteRuleGroup",
            &json!({ "Name": "rg", "Scope": "REGIONAL", "Id": group_id, "LockToken": token }),
        )
        .unwrap();
        assert_eq!(
            error_code(
                &state,
                "GetRuleGroup",
                &json!({ "Name": "rg", "Scope": "REGIONAL", "Id": group_id })
            ),
            "WAFNonexistentItemException"
        );
    }

    fn first_id(state: &WafState, scope: &str) -> String {
        list_by_scope(&state.regex_pattern_sets, scope)[0].id.clone()
    }

    #[test]
    fn delete_removes_an_unassociated_web_acl() {
        let state = state();
        let created = create_acl(&state, "prod-acl");
        let id = created["Id"].clone();
        let token = created["LockToken"].as_str().unwrap().to_string();
        dispatch(
            &state,
            "DeleteWebACL",
            &json!({ "Name": "prod-acl", "Scope": "REGIONAL", "Id": id, "LockToken": token }),
        )
        .unwrap();
        assert_eq!(
            error_code(
                &state,
                "GetWebACL",
                &json!({ "Name": "prod-acl", "Scope": "REGIONAL", "Id": id })
            ),
            "WAFNonexistentItemException"
        );
    }

    #[test]
    fn capacity_is_a_number_and_duplicate_names_are_refused() {
        let state = state();
        let body = json!({
            "Scope": "REGIONAL",
            "Rules": [{ "Name": "r1", "Priority": 0, "Statement": { "Allow": {} } }],
        });
        let capacity = dispatch(&state, "CheckCapacity", &body).unwrap()["Capacity"]
            .as_u64()
            .unwrap();
        assert!(capacity > 0);

        let group = json!({
            "Name": "rg",
            "Scope": "REGIONAL",
            "Rules": [],
            "VisibilityConfig": { "SampledRequestsEnabled": true, "CloudWatchMetricsEnabled": true, "MetricName": "rg" },
        });
        assert!(dispatch(&state, "CreateRuleGroup", &group).is_ok());
        assert_eq!(
            error_code(&state, "CreateRuleGroup", &group),
            "WAFDuplicateItemException"
        );
    }

    #[test]
    fn tags_work_on_all_four_kinds_and_enforce_the_contract() {
        let state = state();
        let acl = create_acl(&state, "prod-acl");
        let ip = dispatch(
            &state,
            "CreateIPSet",
            &json!({
                "Name": "set",
                "Scope": "REGIONAL",
                "IPAddressVersion": "IPV4",
                "Addresses": ["203.0.113.0/24"],
            }),
        )
        .unwrap()["Summary"]
            .clone();
        let rx = dispatch(
            &state,
            "CreateRegexPatternSet",
            &json!({ "Name": "rx", "Scope": "REGIONAL", "RegularExpressionList": ["^a$"] }),
        )
        .unwrap()["Summary"]
            .clone();
        let rg = dispatch(
            &state,
            "CreateRuleGroup",
            &json!({
                "Name": "rg",
                "Scope": "REGIONAL",
                "Rules": [],
                "VisibilityConfig": { "SampledRequestsEnabled": true, "CloudWatchMetricsEnabled": true, "MetricName": "rg" },
            }),
        )
        .unwrap()["Summary"]
            .clone();

        for resource in [&acl, &ip, &rx, &rg] {
            let arn = resource["ARN"].as_str().unwrap();
            dispatch(
                &state,
                "TagResource",
                &json!({ "ResourceARN": arn, "Tags": [{ "Key": "team", "Value": "core" }] }),
            )
            .unwrap();
            let listed = dispatch(&state, "ListTagsForResource", &json!({ "ResourceARN": arn })).unwrap();
            let keys = tag_keys(&listed);
            assert!(keys.contains(&"team".to_string()), "{arn}: {keys:?}");
            dispatch(
                &state,
                "UntagResource",
                &json!({ "ResourceARN": arn, "TagKeys": keys }),
            )
            .unwrap();
            let listed = dispatch(&state, "ListTagsForResource", &json!({ "ResourceARN": arn })).unwrap();
            assert_eq!(listed["TagInfoForResource"]["TagList"], json!([]));
        }

        let arn = acl["ARN"].as_str().unwrap();
        let long_key = "k".repeat(129);
        let invalid = dispatch(
            &state,
            "TagResource",
            &json!({ "ResourceARN": arn, "Tags": [{ "Key": long_key, "Value": "v" }] }),
        )
        .unwrap_err();
        assert_eq!(invalid.code, "WAFInvalidParameterException");
        assert_eq!(invalid.extended.as_ref().unwrap()["Field"], "TAGS");

        let many: Vec<Value> = (0..50)
            .map(|n| json!({ "Key": format!("k{n}"), "Value": "v" }))
            .collect();
        dispatch(
            &state,
            "TagResource",
            &json!({ "ResourceARN": arn, "Tags": many }),
        )
        .unwrap();
        let over = dispatch(
            &state,
            "TagResource",
            &json!({ "ResourceARN": arn, "Tags": [{ "Key": "one-more", "Value": "v" }] }),
        )
        .unwrap_err();
        assert_eq!(over.code, "WAFLimitsExceededException");

        assert_eq!(
            error_code(
                &state,
                "ListTagsForResource",
                &json!({ "ResourceARN": "arn:aws:wafv2:us-east-1:000000000000:regional/webacl/ghost/00000000-0000-0000-0000-000000000000" })
            ),
            "WAFNonexistentItemException"
        );
    }

    // Create-time Tags must be readable through ListTagsForResource. They were
    // once written under the resource ARN and read under the store key, so the
    // list came back empty even though Create accepted the tags.
    #[test]
    fn create_time_tags_are_readable_by_arn() {
        let state = state();
        let mut body = acl_body("tagged-acl");
        body["Tags"] = json!([{ "Key": "env", "Value": "prod" }]);
        let acl = dispatch(&state, "CreateWebACL", &body).unwrap()["Summary"].clone();
        let arn = acl["ARN"].as_str().unwrap();

        let listed = dispatch(&state, "ListTagsForResource", &json!({ "ResourceARN": arn })).unwrap();
        assert_eq!(
            listed["TagInfoForResource"]["TagList"],
            json!([{ "Key": "env", "Value": "prod" }]),
            "{arn}"
        );

        dispatch(
            &state,
            "TagResource",
            &json!({ "ResourceARN": arn, "Tags": [{ "Key": "team", "Value": "core" }] }),
        )
        .unwrap();
        let listed = dispatch(&state, "ListTagsForResource", &json!({ "ResourceARN": arn })).unwrap();
        assert_eq!(tag_keys(&listed), ["env", "team"], "create-time tag kept");
    }

    const LB_ARN: &str =
        "arn:aws:elasticloadbalancing:us-east-1:000000000000:loadbalancer/app/lb/1";

    fn acl_arn(state: &WafState, name: &str) -> String {
        let acl = create_acl(state, name);
        acl["ARN"].as_str().unwrap().to_string()
    }

    #[test]
    fn ac1_an_associated_web_acl_resolves_back() {
        let state = state();
        let arn = acl_arn(&state, "prod-acl");
        let associated = dispatch(
            &state,
            "AssociateWebACL",
            &json!({ "WebACLArn": arn, "ResourceArn": LB_ARN }),
        )
        .unwrap();
        assert_eq!(associated, json!({}));

        let found = dispatch(
            &state,
            "GetWebACLForResource",
            &json!({ "ResourceArn": LB_ARN }),
        )
        .unwrap();
        assert_eq!(found["WebACL"]["ARN"], arn.as_str());

        let listed = dispatch(
            &state,
            "ListResourcesForWebACL",
            &json!({ "WebACLArn": arn }),
        )
        .unwrap();
        assert_eq!(listed["ResourceArns"], json!([LB_ARN]));

        // An ARN that names no web ACL is refused, not silently associated.
        assert_eq!(
            error_code(
                &state,
                "AssociateWebACL",
                &json!({
                    "WebACLArn": "arn:aws:wafv2:us-east-1:000000000000:regional/webacl/ghost/0",
                    "ResourceArn": LB_ARN,
                })
            ),
            "WAFNonexistentItemException"
        );
    }

    #[test]
    fn ac2_a_second_association_replaces_the_first() {
        let state = state();
        let first = acl_arn(&state, "first-acl");
        let second = acl_arn(&state, "second-acl");
        for arn in [&first, &second] {
            dispatch(
                &state,
                "AssociateWebACL",
                &json!({ "WebACLArn": arn, "ResourceArn": LB_ARN }),
            )
            .unwrap();
        }

        let found = dispatch(
            &state,
            "GetWebACLForResource",
            &json!({ "ResourceArn": LB_ARN }),
        )
        .unwrap();
        assert_eq!(found["WebACL"]["ARN"], second.as_str());

        let stale = dispatch(
            &state,
            "ListResourcesForWebACL",
            &json!({ "WebACLArn": first }),
        )
        .unwrap();
        assert_eq!(stale["ResourceArns"], json!([]));
    }

    #[test]
    fn ac3_disassociation_is_idempotent_and_unknown_acls_list_empty() {
        let state = state();
        assert_eq!(
            dispatch(
                &state,
                "DisassociateWebACL",
                &json!({ "ResourceArn": LB_ARN })
            )
            .unwrap(),
            json!({})
        );
        let listed = dispatch(
            &state,
            "ListResourcesForWebACL",
            &json!({ "WebACLArn": "arn:aws:wafv2:us-east-1:000000000000:regional/webacl/ghost/0" }),
        )
        .unwrap();
        assert_eq!(listed["ResourceArns"], json!([]));
    }

    #[test]
    fn ac4_deleting_an_associated_web_acl_is_refused() {
        let state = state();
        let created = create_acl(&state, "prod-acl");
        let arn = created["ARN"].as_str().unwrap().to_string();
        let id = created["Id"].clone();
        let token = created["LockToken"].as_str().unwrap().to_string();
        dispatch(
            &state,
            "AssociateWebACL",
            &json!({ "WebACLArn": arn, "ResourceArn": LB_ARN }),
        )
        .unwrap();

        let delete = json!({ "Name": "prod-acl", "Scope": "REGIONAL", "Id": id, "LockToken": token });
        assert_eq!(
            error_code(&state, "DeleteWebACL", &delete),
            "WAFAssociatedItemException"
        );

        dispatch(
            &state,
            "DisassociateWebACL",
            &json!({ "ResourceArn": LB_ARN }),
        )
        .unwrap();
        assert!(dispatch(&state, "DeleteWebACL", &delete).is_ok());
    }

    #[test]
    fn ac5_a_logging_configuration_round_trips_and_is_scoped() {
        let state = state();
        let regional = acl_arn(&state, "prod-acl");
        let mut cloudfront_body = acl_body("global-acl");
        cloudfront_body["Scope"] = json!("CLOUDFRONT");
        let global = dispatch(&state, "CreateWebACL", &cloudfront_body).unwrap()["Summary"]["ARN"]
            .as_str()
            .unwrap()
            .to_string();

        let config = json!({
            "ResourceArn": regional,
            "LogDestinationConfigs": ["arn:aws:firehose:us-east-1:000000000000:deliverystream/aws-waf-logs-x"],
        });
        let put = dispatch(
            &state,
            "PutLoggingConfiguration",
            &json!({ "LoggingConfiguration": config }),
        )
        .unwrap();
        assert_eq!(put["LoggingConfiguration"]["ResourceArn"], regional.as_str());

        let got = dispatch(
            &state,
            "GetLoggingConfiguration",
            &json!({ "ResourceArn": regional }),
        )
        .unwrap();
        assert_eq!(got["LoggingConfiguration"], config);

        let listed = dispatch(
            &state,
            "ListLoggingConfigurations",
            &json!({ "Scope": "REGIONAL" }),
        )
        .unwrap();
        assert_eq!(listed["LoggingConfigurations"].as_array().unwrap().len(), 1);
        let global_list = dispatch(
            &state,
            "ListLoggingConfigurations",
            &json!({ "Scope": "CLOUDFRONT" }),
        )
        .unwrap();
        assert_eq!(global_list["LoggingConfigurations"], json!([]));

        // A configuration with no ResourceArn is a bad parameter, not a missing item.
        assert_eq!(
            error_code(
                &state,
                "PutLoggingConfiguration",
                &json!({ "LoggingConfiguration": { "LogDestinationConfigs": [] } })
            ),
            "WAFInvalidParameterException"
        );
        assert_eq!(
            error_code(
                &state,
                "PutLoggingConfiguration",
                &json!({ "LoggingConfiguration": { "ResourceArn": "arn:aws:wafv2:us-east-1:000000000000:regional/webacl/ghost/0" } })
            ),
            "WAFNonexistentItemException"
        );
        assert_eq!(
            error_code(
                &state,
                "GetLoggingConfiguration",
                &json!({ "ResourceArn": global })
            ),
            "WAFNonexistentItemException"
        );
        assert_eq!(
            dispatch(
                &state,
                "DeleteLoggingConfiguration",
                &json!({ "ResourceArn": global })
            )
            .unwrap(),
            json!({})
        );
    }

    #[test]
    fn ac6_a_permission_policy_attaches_to_a_rule_group_only() {
        let state = state();
        let acl = acl_arn(&state, "prod-acl");
        let group = dispatch(
            &state,
            "CreateRuleGroup",
            &json!({
                "Name": "rg",
                "Scope": "REGIONAL",
                "Rules": [],
                "VisibilityConfig": { "SampledRequestsEnabled": true, "CloudWatchMetricsEnabled": true, "MetricName": "rg" },
            }),
        )
        .unwrap()["Summary"]
            .clone();
        let group_arn = group["ARN"].as_str().unwrap().to_string();

        dispatch(
            &state,
            "PutPermissionPolicy",
            &json!({ "ResourceArn": group_arn, "Policy": "{\"Version\":\"2012-10-17\"}" }),
        )
        .unwrap();
        let got = dispatch(
            &state,
            "GetPermissionPolicy",
            &json!({ "ResourceArn": group_arn }),
        )
        .unwrap();
        assert_eq!(got["Policy"], "{\"Version\":\"2012-10-17\"}");

        dispatch(
            &state,
            "DeletePermissionPolicy",
            &json!({ "ResourceArn": group_arn }),
        )
        .unwrap();
        assert_eq!(
            error_code(
                &state,
                "GetPermissionPolicy",
                &json!({ "ResourceArn": group_arn })
            ),
            "WAFNonexistentItemException"
        );

        assert_eq!(
            error_code(
                &state,
                "PutPermissionPolicy",
                &json!({ "ResourceArn": acl, "Policy": "{}" })
            ),
            "WAFNonexistentItemException"
        );
    }

    #[test]
    fn ac7_the_logging_listing_paginates() {
        let state = state();
        for name in ["acl-a", "acl-b", "acl-c"] {
            let arn = acl_arn(&state, name);
            dispatch(
                &state,
                "PutLoggingConfiguration",
                &json!({ "LoggingConfiguration": { "ResourceArn": arn } }),
            )
            .unwrap();
        }

        let first = dispatch(
            &state,
            "ListLoggingConfigurations",
            &json!({ "Scope": "REGIONAL", "Limit": 2 }),
        )
        .unwrap();
        assert_eq!(first["LoggingConfigurations"].as_array().unwrap().len(), 2);
        let marker = first["NextMarker"].as_str().unwrap().to_string();

        let second = dispatch(
            &state,
            "ListLoggingConfigurations",
            &json!({ "Scope": "REGIONAL", "Limit": 2, "NextMarker": marker }),
        )
        .unwrap();
        assert_eq!(second["LoggingConfigurations"].as_array().unwrap().len(), 1);
        assert!(second["NextMarker"].is_null());

        assert_eq!(
            error_code(
                &state,
                "ListLoggingConfigurations",
                &json!({ "Scope": "REGIONAL", "Limit": 0 })
            ),
            "WAFInvalidParameterException"
        );
    }
}
