import io

p = 'src/services/sso.rs'
s = io.open(p, encoding='utf-8').read()

start = s.index('fn create_permission_set(state: &SsoState, body: &Value) -> Result<Response, LawsError> {')
end = s.index('#[cfg(test)]\nmod tests {')

new = r'''fn validate_permission_set_name(name: &str) -> Result<(), LawsError> {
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
fn duration_seconds(text: &str) -> Option<i64> {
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

fn validate_principal_id(value: &str) -> Result<(), LawsError> {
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

fn validate_account_id(value: &str) -> Result<(), LawsError> {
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

'''

s = s[:start] + new + s[end:]

# capitalised not-found message from floci
a = 'not_found(format!("permission set not found: {arn}"))'
assert a in s
s = s.replace(a, 'not_found(format!("Permission set not found: {arn}"))', 1)

io.open(p, 'w', encoding='utf-8').write(s)
print('part 2 patched')
