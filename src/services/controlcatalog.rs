//! AWS Control Catalog: the read-only catalog of governance controls.
//!
//! The catalog is fixed, like the emulator this repo is chasing: no control
//! can be created or deleted through the API. `GetControl` resolves one control
//! by its ARN and `ListControls` pages over the modern controls with optional
//! implementation and provider filters.

use axum::body::Bytes;
use axum::extract::Query;
use axum::response::Response;
use axum::routing::post;
use serde_json::{json, Value};

use crate::config::region;
use crate::error::LawsError;
use crate::protocol::rest_json;

const SCP: &str = "AWS::Organizations::Policy::SERVICE_CONTROL_POLICY";
const RCP: &str = "AWS::Organizations::Policy::RESOURCE_CONTROL_POLICY";
const CONFIG_RULE: &str = "AWS::Config::ConfigRule";

const DEFAULT_MAX_RESULTS: usize = 100;
const MAX_MAX_RESULTS: usize = 100;

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ControlDefinition {
    global_identifier: Option<&'static str>,
    aliases: Vec<&'static str>,
    name: &'static str,
    description: String,
    behavior: &'static str,
    severity: &'static str,
    scope: &'static str,
    implementation_type: &'static str,
    parameters: Vec<&'static str>,
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> axum::Router {
    axum::Router::new()
        .route("/get-control", post(get_control_h))
        .route("/list-controls", post(list_controls_h))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn validation(message: impl Into<String>) -> LawsError {
    LawsError::Service {
        code: "ValidationException",
        status: 400,
        message: message.into(),
    }
}

fn not_found() -> LawsError {
    LawsError::Service {
        code: "ResourceNotFoundException",
        status: 404,
        message: "The specified control was not found in the Control Catalog.".to_string(),
    }
}

fn parse_body(body: &Bytes) -> Result<Value, LawsError> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body).map_err(|_| validation("The request body is not valid JSON."))
}

fn param<'a>(query: &'a [(String, String)], name: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn partition_for(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "aws-cn"
    } else if region.starts_with("us-gov-") {
        "aws-us-gov"
    } else if region.starts_with("us-isob-") {
        "aws-iso-b"
    } else if region.starts_with("us-iso-") {
        "aws-iso"
    } else {
        "aws"
    }
}

fn global_control_arn(partition: &str, identifier: &str) -> String {
    format!("arn:{partition}:controlcatalog:::control/{identifier}")
}

/// Parses `arn:<partition>:<controlcatalog|controltower>:<region>::control/<id>`.
/// Returns `(partition, identifier)`.
fn parse_control_arn(arn: &str) -> Option<(&str, &str)> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    if parts.len() != 6 || parts[0] != "arn" {
        return None;
    }
    let partition = parts[1];
    if !partition.starts_with("aws")
        || !partition[3..]
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == '-')
    {
        return None;
    }
    if parts[2] != "controlcatalog" && parts[2] != "controltower" {
        return None;
    }
    if !parts[3]
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return None;
    }
    if !parts[4].is_empty() {
        return None;
    }
    let identifier = parts[5].strip_prefix("control/")?;
    if identifier.is_empty()
        || !identifier
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some((partition, identifier))
}

fn catalog_key(definition: &ControlDefinition) -> &str {
    definition
        .global_identifier
        .unwrap_or_else(|| definition.aliases[0])
}

fn find_control(identifier: &str) -> Option<ControlDefinition> {
    definitions()
        .into_iter()
        .find(|definition| catalog_key(definition) == identifier)
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn get_control(body: &Bytes) -> Result<Value, LawsError> {
    let request = parse_body(body)?;
    let control_arn = match request.get("ControlArn").and_then(Value::as_str) {
        Some(value) if !value.is_empty() => value,
        _ => return Err(validation("ControlArn is required.")),
    };
    if !(34..=2048).contains(&control_arn.len()) {
        return Err(validation(
            "ControlArn must be between 34 and 2048 characters.",
        ));
    }
    let Some((partition, identifier)) = parse_control_arn(control_arn) else {
        return Err(validation(
            "ControlArn must be a valid AWS Control Tower or Control Catalog control ARN.",
        ));
    };
    let definition = find_control(identifier).ok_or_else(not_found)?;

    let arn = match definition.global_identifier {
        Some(global) => global_control_arn(partition, global),
        None => control_arn.to_string(),
    };
    let mut response = json!({
        "Arn": arn,
        "Aliases": definition.aliases,
        "Name": definition.name,
        "Description": definition.description,
        "Behavior": definition.behavior,
        "Severity": definition.severity,
        "RegionConfiguration": region_configuration(&definition, region()),
        "Implementation": implementation(&definition),
        "ParameterRequirementSummary": if definition.parameters.is_empty() { "NONE" } else { "OPTIONAL" },
        "Parameters": definition.parameters.iter().map(|name| json!({
            "Name": name,
            "Requirement": "OPTIONAL",
        })).collect::<Vec<_>>(),
        "GovernedResources": [],
        "GovernedProviders": ["AWS"],
    });
    // `json!` keeps the fields; nothing else to adjust.
    response["RegionConfiguration"] = region_configuration(&definition, region());
    Ok(response)
}

fn region_configuration(definition: &ControlDefinition, request_region: &str) -> Value {
    if definition.scope == "REGIONAL" {
        json!({
            "Scope": definition.scope,
            "DeployableRegions": [request_region],
        })
    } else {
        json!({ "Scope": definition.scope })
    }
}

fn implementation(definition: &ControlDefinition) -> Value {
    let mut node = json!({ "Type": definition.implementation_type });
    if let Some(identifier) = definition.aliases.first() {
        node["Identifier"] = json!(identifier);
    }
    node
}

fn list_controls(query: &[(String, String)], body: &Bytes) -> Result<Value, LawsError> {
    let request = parse_body(body)?;
    let max_results = parse_max_results(param(query, "maxResults"))?;
    let offset = parse_next_token(param(query, "nextToken"))?;
    let partition = partition_for(region());

    let mut type_filter: Option<String> = None;
    let mut identifier_filter: Option<String> = None;
    let mut provider_filter: Option<String> = None;

    if let Some(filter) = request.get("Filter").filter(|value| !value.is_null()) {
        let Some(filter_object) = filter.as_object() else {
            return Err(validation("Filter must be a JSON object."));
        };
        if let Some(implementations) = filter_object
            .get("Implementations")
            .filter(|value| !value.is_null())
        {
            let Some(implementations_object) = implementations.as_object() else {
                return Err(validation("Filter.Implementations must be an object."));
            };
            type_filter = single_filter_value(
                implementations_object.get("Types"),
                "Filter.Implementations.Types",
                FilterPattern::ImplementationType,
            )?;
            identifier_filter = single_filter_value(
                implementations_object.get("Identifiers"),
                "Filter.Implementations.Identifiers",
                FilterPattern::Identifier,
            )?;
        }
        provider_filter = single_filter_value(
            filter_object.get("GovernedProviders"),
            "Filter.GovernedProviders",
            FilterPattern::Provider,
        )?;
    }

    let mut matching: Vec<ControlDefinition> = definitions()
        .into_iter()
        .filter(|definition| definition.global_identifier.is_some())
        .filter(|definition| {
            type_filter
                .as_deref()
                .is_none_or(|wanted| wanted == definition.implementation_type)
        })
        .filter(|definition| {
            identifier_filter
                .as_deref()
                .is_none_or(|wanted| definition.aliases.contains(&wanted))
        })
        .filter(|_definition| provider_filter.as_deref().is_none_or(|wanted| wanted == "AWS"))
        .collect();
    matching.sort_by(|left, right| {
        left.global_identifier
            .unwrap_or("")
            .cmp(right.global_identifier.unwrap_or(""))
    });

    if offset > matching.len() {
        return Err(validation("nextToken is invalid."));
    }
    let end = (offset + max_results).min(matching.len());
    let controls: Vec<Value> = matching[offset..end]
        .iter()
        .map(|definition| list_node(definition, partition))
        .collect();
    let mut response = json!({ "Controls": controls });
    if end < matching.len() {
        response["NextToken"] = json!(end.to_string());
    }
    Ok(response)
}

fn list_node(definition: &ControlDefinition, partition: &str) -> Value {
    json!({
        "Arn": global_control_arn(partition, definition.global_identifier.unwrap_or("")),
        "Aliases": definition.aliases,
        "Name": definition.name,
        "Description": definition.description,
        "Behavior": definition.behavior,
        "Severity": definition.severity,
        "Implementation": implementation(definition),
        "ParameterRequirementSummary": if definition.parameters.is_empty() { "NONE" } else { "OPTIONAL" },
        "GovernedResources": [],
        "GovernedProviders": ["AWS"],
    })
}

fn parse_max_results(raw: Option<&str>) -> Result<usize, LawsError> {
    let Some(raw) = raw.filter(|value| !value.trim().is_empty()) else {
        return Ok(DEFAULT_MAX_RESULTS);
    };
    match raw.trim().parse::<i64>() {
        Ok(value) if (1..=MAX_MAX_RESULTS as i64).contains(&value) => Ok(value as usize),
        _ => Err(validation("maxResults must be between 1 and 100.")),
    }
}

fn parse_next_token(raw: Option<&str>) -> Result<usize, LawsError> {
    let Some(raw) = raw.filter(|value| !value.trim().is_empty()) else {
        return Ok(0);
    };
    match raw.trim().parse::<i64>() {
        Ok(value) if value >= 0 => Ok(value as usize),
        _ => Err(validation("nextToken is invalid.")),
    }
}

enum FilterPattern {
    ImplementationType,
    Identifier,
    Provider,
}

fn filter_value_matches(pattern: &FilterPattern, value: &str) -> bool {
    match pattern {
        FilterPattern::ImplementationType => {
            let segments: Vec<&str> = value.split("::").collect();
            if !(3..=4).contains(&segments.len()) {
                return false;
            }
            segments.first().is_some_and(|first| {
                !first.is_empty() && first.chars().all(|c| c.is_ascii_alphanumeric())
            }) && segments[1..].iter().all(|segment| {
                !segment.is_empty()
                    && segment
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
            })
        }
        FilterPattern::Identifier => {
            !value.is_empty()
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
        }
        FilterPattern::Provider => {
            (2..=64).contains(&value.len()) && value.chars().all(|c| c.is_ascii_uppercase())
        }
    }
}

fn single_filter_value(
    node: Option<&Value>,
    field: &str,
    pattern: FilterPattern,
) -> Result<Option<String>, LawsError> {
    let Some(node) = node.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let single = node
        .as_array()
        .filter(|items| items.len() == 1)
        .and_then(|items| items[0].as_str())
        .ok_or_else(|| validation(format!("{field} must contain exactly one string value.")))?;
    if !filter_value_matches(&pattern, single) {
        return Err(validation(format!("{field} contains an invalid value.")));
    }
    Ok(Some(single.to_string()))
}

// ---------------------------------------------------------------------------
// Fixed catalog (mirrors ControlCatalogService.java:245-311)
// ---------------------------------------------------------------------------

fn definitions() -> Vec<ControlDefinition> {
    let mut controls = Vec::new();

    for (global_id, alias, name, description, parameters) in [
        (
            "7oo9e9bcs8ilm6ekoxu322yb3",
            "CT.S3.PV.4",
            "Require organization-only access to Amazon S3 resources",
            "Requires Amazon S3 resources in the organization to be accessed only by principals in the organization or AWS services.",
            vec!["ExemptedPrincipalArns"],
        ),
        (
            "7mo7a2h2ebsq71l8k6uzr96ou",
            "CT.S3.PV.5",
            "Require encryption in transit for Amazon S3",
            "Requires calls to Amazon S3 resources to use secure transport.",
            vec!["ExemptedPrincipalArns"],
        ),
        (
            "dvhe47fxg5o6lryqrq9g6sxg4",
            "CT.SECRETSMANAGER.PV.1",
            "Require organization-only access to AWS Secrets Manager resources",
            "Requires AWS Secrets Manager resources to be accessed only by principals in the organization or AWS services.",
            vec!["ExemptedPrincipalArns"],
        ),
        (
            "eolw7feyvr8b4l2lfhp3bneou",
            "CT.KMS.PV.7",
            "Require organization-only access to AWS KMS resources",
            "Requires AWS KMS resources to be accessed only by principals in the organization or AWS services.",
            vec!["ExemptedPrincipalArns"],
        ),
        (
            "aqnqv7jjgi2dtl6r1v12xglio",
            "CT.STS.PV.1",
            "Require organization-only access to AWS STS resources",
            "Requires supported AWS STS resources to be accessed only by principals in the organization or AWS services.",
            vec!["ExemptedPrincipalArns"],
        ),
    ] {
        controls.push(ControlDefinition {
            global_identifier: Some(global_id),
            aliases: vec![alias],
            name,
            description: description.to_string(),
            behavior: "PREVENTIVE",
            severity: "HIGH",
            scope: "GLOBAL",
            implementation_type: RCP,
            parameters,
        });
    }
    controls.push(ControlDefinition {
        global_identifier: Some("503uicglhjkokaajywfpt6ros"),
        aliases: vec!["AWS-GR_ENCRYPTED_VOLUMES"],
        name: "Detect whether EBS volumes are encrypted",
        description: "Detects unencrypted Amazon EBS volumes.".to_string(),
        behavior: "DETECTIVE",
        severity: "HIGH",
        scope: "REGIONAL",
        implementation_type: CONFIG_RULE,
        parameters: vec![],
    });

    for (alias, name, parameters) in [
        (
            "AWS-GR_RESTRICT_ROOT_USER_ACCESS_KEYS",
            "Disallow creation of access keys for the root user",
            vec!["ExemptedPrincipalArns"],
        ),
        (
            "AWS-GR_RESTRICT_ROOT_USER",
            "Disallow actions as the root user",
            vec!["ExemptedPrincipalArns", "ExemptAssumeRoot"],
        ),
    ] {
        controls.push(ControlDefinition {
            global_identifier: None,
            aliases: vec![alias],
            name,
            description: format!("{name}."),
            behavior: "PREVENTIVE",
            severity: "HIGH",
            scope: "GLOBAL",
            implementation_type: SCP,
            parameters,
        });
    }

    for (alias, name) in [
        ("AWS-GR_ENCRYPTED_VOLUMES", "Detect whether EBS volumes are encrypted"),
        ("AWS-GR_RESTRICTED_COMMON_PORTS", "Detect unrestricted access to common ports"),
        ("AWS-GR_RESTRICTED_SSH", "Detect unrestricted SSH access"),
        ("AWS-GR_ROOT_ACCOUNT_MFA_ENABLED", "Detect whether root user MFA is enabled"),
        (
            "AWS-GR_S3_BUCKET_PUBLIC_READ_PROHIBITED",
            "Detect public read access to Amazon S3 buckets",
        ),
        (
            "AWS-GR_S3_BUCKET_PUBLIC_WRITE_PROHIBITED",
            "Detect public write access to Amazon S3 buckets",
        ),
        ("AWS-GR_EC2_VOLUME_INUSE_CHECK", "Detect unattached Amazon EBS volumes"),
        (
            "AWS-GR_EBS_OPTIMIZED_INSTANCE",
            "Detect EC2 instances that are not EBS optimized",
        ),
        (
            "AWS-GR_RDS_INSTANCE_PUBLIC_ACCESS_CHECK",
            "Detect publicly accessible Amazon RDS instances",
        ),
        (
            "AWS-GR_RDS_SNAPSHOTS_PUBLIC_PROHIBITED",
            "Detect public Amazon RDS snapshots",
        ),
        (
            "AWS-GR_RDS_STORAGE_ENCRYPTED",
            "Detect unencrypted Amazon RDS storage",
        ),
        (
            "AWS-GR_DETECT_CLOUDTRAIL_ENABLED_ON_MEMBER_ACCOUNTS",
            "Detect whether CloudTrail is enabled in member accounts",
        ),
    ] {
        controls.push(ControlDefinition {
            global_identifier: None,
            aliases: vec![alias],
            name,
            description: format!("{name}."),
            behavior: "DETECTIVE",
            severity: "HIGH",
            scope: "REGIONAL",
            implementation_type: CONFIG_RULE,
            parameters: vec![],
        });
    }

    controls
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn get_control_h(body: Bytes) -> Response {
    match get_control(&body) {
        Ok(value) => rest_json::ok(value),
        Err(err) => rest_json::error_response(&err),
    }
}

async fn list_controls_h(Query(query): Query<Vec<(String, String)>>, body: Bytes) -> Response {
    match list_controls(&query, &body) {
        Ok(value) => rest_json::ok(value),
        Err(err) => rest_json::error_response(&err),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn get(arn: &str) -> Result<Value, LawsError> {
        get_control(&Bytes::from(json!({ "ControlArn": arn }).to_string()))
    }

    fn list(query: &[(&str, &str)], body: Value) -> Result<Value, LawsError> {
        let query: Vec<(String, String)> = query
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        list_controls(&query, &Bytes::from(body.to_string()))
    }

    const MODERN_ARN: &str = "arn:aws:controlcatalog:::control/7oo9e9bcs8ilm6ekoxu322yb3";
    const REGIONAL_ARN: &str = "arn:aws:controlcatalog:::control/503uicglhjkokaajywfpt6ros";

    #[test]
    fn catalog_has_six_modern_and_fourteen_legacy_definitions() {
        let all = definitions();
        let modern = all
            .iter()
            .filter(|definition| definition.global_identifier.is_some())
            .count();
        assert_eq!(modern, 6);
        assert_eq!(all.len(), 20);
    }

    #[test]
    fn get_control_returns_modern_preventive_rcp_control() {
        let out = get(MODERN_ARN).unwrap();
        assert_eq!(out["Arn"], MODERN_ARN);
        assert_eq!(out["Aliases"], json!(["CT.S3.PV.4"]));
        assert_eq!(out["Behavior"], "PREVENTIVE");
        assert_eq!(out["Severity"], "HIGH");
        assert_eq!(
            out["Implementation"]["Type"],
            "AWS::Organizations::Policy::RESOURCE_CONTROL_POLICY"
        );
        assert_eq!(out["Implementation"]["Identifier"], "CT.S3.PV.4");
        assert_eq!(out["ParameterRequirementSummary"], "OPTIONAL");
        assert_eq!(
            out["Parameters"],
            json!([{ "Name": "ExemptedPrincipalArns", "Requirement": "OPTIONAL" }])
        );
        assert_eq!(out["GovernedResources"], json!([]));
        assert_eq!(out["GovernedProviders"], json!(["AWS"]));
        assert_eq!(out["RegionConfiguration"]["Scope"], "GLOBAL");
        assert!(out["RegionConfiguration"].get("DeployableRegions").is_none());
    }

    #[test]
    fn get_control_returns_regional_config_rule_with_deployable_regions() {
        let out = get(REGIONAL_ARN).unwrap();
        assert_eq!(out["RegionConfiguration"]["Scope"], "REGIONAL");
        assert_eq!(out["RegionConfiguration"]["DeployableRegions"], json!([region()]));
        assert_eq!(out["Implementation"]["Type"], "AWS::Config::ConfigRule");
        assert_eq!(out["ParameterRequirementSummary"], "NONE");
        assert_eq!(out["Parameters"], json!([]));
    }

    #[test]
    fn get_control_accepts_legacy_alias_arn_and_echoes_it() {
        let arn = "arn:aws:controlcatalog:::control/AWS-GR_RESTRICT_ROOT_USER";
        let out = get(arn).unwrap();
        assert_eq!(out["Arn"], arn);
        assert_eq!(out["Behavior"], "PREVENTIVE");
        assert_eq!(
            out["Implementation"]["Type"],
            "AWS::Organizations::Policy::SERVICE_CONTROL_POLICY"
        );
        assert_eq!(
            out["Parameters"],
            json!([
                { "Name": "ExemptedPrincipalArns", "Requirement": "OPTIONAL" },
                { "Name": "ExemptAssumeRoot", "Requirement": "OPTIONAL" },
            ])
        );
    }

    #[test]
    fn get_control_rejects_unknown_malformed_and_missing_arn() {
        let err = get("arn:aws:controlcatalog:::control/does-not-exist").unwrap_err();
        assert_eq!(err.error_code(), "ResourceNotFoundException");
        assert!(matches!(err, LawsError::Service { status: 404, .. }));
        let err = get("not-an-arn").unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");
        let err = get("arn:aws:controlcatalog:us-east-1:123456789012:control/7oo9e9bcs8ilm6ekoxu322yb3")
            .unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");
        let err = get_control(&Bytes::from("{}")).unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");
        let err = get_control(&Bytes::from(
            json!({ "ControlArn": "arn:aws:controlcatalog:::control/" }).to_string(),
        ))
        .unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");
    }

    #[test]
    fn list_returns_six_modern_controls_sorted_with_global_arns() {
        let out = list(&[], json!({})).unwrap();
        let controls = out["Controls"].as_array().unwrap();
        assert_eq!(controls.len(), 6);
        assert!(out.get("NextToken").is_none());
        let ids: Vec<&str> = controls
            .iter()
            .map(|control| {
                control["Arn"]
                    .as_str()
                    .unwrap()
                    .rsplit('/')
                    .next()
                    .unwrap()
            })
            .collect();
        assert_eq!(
            ids,
            vec![
                "503uicglhjkokaajywfpt6ros",
                "7mo7a2h2ebsq71l8k6uzr96ou",
                "7oo9e9bcs8ilm6ekoxu322yb3",
                "aqnqv7jjgi2dtl6r1v12xglio",
                "dvhe47fxg5o6lryqrq9g6sxg4",
                "eolw7feyvr8b4l2lfhp3bneou",
            ]
        );
        for control in controls {
            assert!(control["Arn"]
                .as_str()
                .unwrap()
                .starts_with("arn:aws:controlcatalog:::control/"));
            assert!(control.get("RegionConfiguration").is_none());
            assert!(control.get("Parameters").is_none());
        }
    }

    #[test]
    fn list_filters_by_type_identifier_and_provider() {
        let by_type = list(
            &[],
            json!({"Filter": {"Implementations": {"Types": ["AWS::Config::ConfigRule"]}}}),
        )
        .unwrap();
        assert_eq!(by_type["Controls"].as_array().unwrap().len(), 1);
        assert_eq!(
            by_type["Controls"][0]["Arn"],
            REGIONAL_ARN
        );

        let by_identifier = list(
            &[],
            json!({"Filter": {"Implementations": {"Identifiers": ["CT.S3.PV.4"]}}}),
        )
        .unwrap();
        assert_eq!(by_identifier["Controls"].as_array().unwrap().len(), 1);
        assert_eq!(by_identifier["Controls"][0]["Aliases"], json!(["CT.S3.PV.4"]));

        let by_provider = list(
            &[],
            json!({"Filter": {"GovernedProviders": ["AWS"]}}),
        )
        .unwrap();
        assert_eq!(by_provider["Controls"].as_array().unwrap().len(), 6);

        let empty = list(
            &[],
            json!({"Filter": {"GovernedProviders": ["AZURE"]}}),
        )
        .unwrap();
        assert_eq!(empty["Controls"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn list_filter_validation() {
        for body in [
            json!({"Filter": "bad"}),
            json!({"Filter": {"Implementations": "bad"}}),
            json!({"Filter": {"Implementations": {"Types": []}}}),
            json!({"Filter": {"Implementations": {"Types": ["A::B", "C::D"]}}}),
            json!({"Filter": {"Implementations": {"Types": ["NotAPattern"]}}}),
            json!({"Filter": {"Implementations": {"Identifiers": ["bad id"]}}}),
            json!({"Filter": {"GovernedProviders": ["aws"]}}),
            json!({"Filter": {"GovernedProviders": ["AWS", "GCP"]}}),
        ] {
            let err = list(&[], body.clone()).unwrap_err();
            assert_eq!(err.error_code(), "ValidationException", "body {body}");
        }
    }

    #[test]
    fn list_paginates_at_max_results_with_offset_token() {
        let first = list(&[("maxResults", "2")], json!({})).unwrap();
        assert_eq!(first["Controls"].as_array().unwrap().len(), 2);
        assert_eq!(first["NextToken"], "2");
        let second = list(&[("maxResults", "2"), ("nextToken", "2")], json!({})).unwrap();
        assert_eq!(second["Controls"].as_array().unwrap().len(), 2);
        assert_eq!(second["NextToken"], "4");
        let third = list(&[("maxResults", "2"), ("nextToken", "4")], json!({})).unwrap();
        assert_eq!(third["Controls"].as_array().unwrap().len(), 2);
        assert!(third.get("NextToken").is_none());

        let empty_tail = list(&[("nextToken", "6")], json!({})).unwrap();
        assert_eq!(empty_tail["Controls"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn list_rejects_bad_pagination_parameters() {
        for value in ["0", "101", "abc"] {
            let err = list(&[("maxResults", value)], json!({})).unwrap_err();
            assert_eq!(err.error_code(), "ValidationException");
        }
        for value in ["abc", "-1", "99"] {
            let err = list(&[("nextToken", value)], json!({})).unwrap_err();
            assert_eq!(err.error_code(), "ValidationException");
        }
    }

    #[test]
    fn list_accepts_empty_body_and_ignores_unknown_members() {
        let out = list_controls(&[], &Bytes::new()).unwrap();
        assert_eq!(out["Controls"].as_array().unwrap().len(), 6);
        let out = list(&[], json!({"Unknown": true})).unwrap();
        assert_eq!(out["Controls"].as_array().unwrap().len(), 6);
    }

    #[test]
    fn invalid_json_body_is_rejected() {
        let err = get_control(&Bytes::from("{not json")).unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");
        let err = list_controls(&[], &Bytes::from("{not json")).unwrap_err();
        assert_eq!(err.error_code(), "ValidationException");
    }

    #[test]
    fn partitions_follow_the_region() {
        assert_eq!(partition_for("us-east-1"), "aws");
        assert_eq!(partition_for("cn-north-1"), "aws-cn");
        assert_eq!(partition_for("us-gov-west-1"), "aws-us-gov");
        assert_eq!(partition_for("us-iso-east-1"), "aws-iso");
        assert_eq!(partition_for("us-isob-east-1"), "aws-iso-b");
    }
}
