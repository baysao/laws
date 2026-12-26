import io
p = 'src/services/payment_cryptography.rs'
s = io.open(p, encoding='utf-8').read()

def rep(old, new):
    global s
    assert s.count(old) == 1, (old[:70], s.count(old))
    s = s.replace(old, new)

rep("use crate::config::{account_id, region as default_region};", "use crate::config::account_id;")
rep('const ORIGIN_SERVICE: &str = "AWS_PAYMENT_CRYPTOGRAPHY";\nconst ORIGIN_EXTERNAL: &str = "EXTERNAL";', 'const ORIGIN_SERVICE: &str = "AWS_PAYMENT_CRYPTOGRAPHY";')

rep('''fn shape_error(member: &str, rule: &str) -> LawsError {
    LawsError::Service {
        code: "ValidationException",
        status: 400,
        message: format!(
            "Invalid parameter at '{member}' failed to satisfy constraint: '{rule}'"
        ),
    }
}''', '''fn shape_error(path: &str, rule: &str) -> LawsError {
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
}''')

rep('''            check_string(
                &body["KeyClassPlaceholder"],
                "",
                None,
                None,
                None,
                None,
            )
            .ok();
''', '')

rep('''fn material_member_requirements(member: &str) -> &'static [&'static str] {
    match member {
        "Tr31KeyBlock" => {
            if true {
                &["WrappingKeyIdentifier"]
            } else {
                &[]
            }
        }''', '''fn material_member_requirements(member: &str) -> &'static [&'static str] {
    match member {
        "Tr31KeyBlock" => &["WrappingKeyIdentifier"],''')

rep('''        } else if *variant == "ImportAs2805KeyCryptogram" {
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
            check_string(
                &inner["KeyAlgorithm"],
                &format!("{inner_member}.KeyAlgorithm"),
                None,
                None,
                None,
                Some(&KEY_ALGORITHM_ENUM),
            )?;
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
                // ImportAs2805KeyCryptogram uses WrappingKeyIdentifier too; all are key identifiers.
                if variant != "As2805KeyCryptogram" || key_field != "WrappingKeyIdentifier" {
                    check_key_identifier(value, &format!("{inner_member}.{key_field}"))?;
                } else {
                    check_key_identifier(value, &format!("{inner_member}.{key_field}"))?;
                }
            }
        }''', '''        } else if import && *variant == "As2805KeyCryptogram" {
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
        }''')

rep('''    let simple = "does not contain [ ; ] < > or non-ASCII";
    let simple_ok = |text: &str| {
        !text.is_empty()
            && text.len() <= 64
            && !text
                .chars()
                .any(|c| "[;]<>".contains(c) || (c as u32) >= 0x80)
    };
    check_string(
        &value["CommonName"],
        &format!("{member}.CommonName"),
        Some(1),
        Some(64),
        Some((simple, simple_ok)),
        None,
    )?;''', '''    let simple = "does not contain [ ; ] < > or non-ASCII";
    check_string(
        &value["CommonName"],
        &format!("{member}.CommonName"),
        Some(1),
        Some(64),
        Some((simple, valid_cert_text)),
        None,
    )?;''')

rep('''                Some(64),
                Some((simple, simple_ok)),
                None,
            )?;''', '''                Some(64),
                Some((simple, valid_cert_text)),
                None,
            )?;''')

rep('''            Some(("[A-Za-z]+", |text: &str| {
                text.chars().all(|c| c.is_ascii_alphabetic())
            })),
            None,
        )?;''', '''            Some(("[A-Za-z]+", valid_country)),
            None,
        )?;''')

rep('fn check_certificate_subject(value: &Value, action: &str) -> Result<(), LawsError> {', '''fn valid_cert_text(text: &str) -> bool {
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

fn check_certificate_subject(value: &Value, action: &str) -> Result<(), LawsError> {''')

rep('''                        Some((
                            "[0-9A-F]{20}$|^[0-9A-F]{24}",
                            |text: &str| {
                                (text.len() == 20 || text.len() == 24)
                                    && text
                                        .chars()
                                        .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))
                            },
                        )),''', '''                        Some(("[0-9A-F]{20}$|^[0-9A-F]{24}", valid_hex_serial)),''')

rep('''    if let Some(items) = body.get("Tags").filter(|v| v.is_array()) {
        for item in items.as_array().unwrap_or(&Vec::new()) {
            let key = item.get("Key").map(as_text).unwrap_or_default();
            if key.is_empty() {
                continue;
            }
            let value = item.get("Value").map(as_text).unwrap_or_default();
            tags.insert(key, value);
        }
    }''', '''    if let Some(items) = body.get("Tags").and_then(Value::as_array) {
        for item in items {
            let key = item.get("Key").map(as_text).unwrap_or_default();
            if key.is_empty() {
                continue;
            }
            let value = item.get("Value").map(as_text).unwrap_or_default();
            tags.insert(key, value);
        }
    }''')

rep('    require_known_regions_shape(&key)?;\n', '')
rep('''fn require_known_regions_shape(_key: &KeyRecord) -> Result<(), LawsError> {
    Ok(())
}

''', '')

rep('''    if let Err(error) = validate_request(action, &body) {
        return error.into_response();
    }
    let result = match action {''', '''    if let Err(error) = validate_request(action, &body) {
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
    match action {''')

# dispatch bodies: strip &body -> body and remove trailing result mapping
rep('''        "CreateKey" => create_key(state, region_name, &body),
        "GetKey" => get_key(state, region_name, &body),
        "ListKeys" => list_keys(state, region_name, &body),
        "DeleteKey" => delete_key(state, region_name, &body),
        "RestoreKey" => restore_key(state, region_name, &body),
        "StartKeyUsage" => start_key_usage(state, region_name, &body),
        "StopKeyUsage" => stop_key_usage(state, region_name, &body),
        "CreateAlias" => create_alias(state, region_name, &body),
        "GetAlias" => get_alias(state, region_name, &body),
        "ListAliases" => list_aliases(state, region_name, &body),
        "UpdateAlias" => update_alias(state, region_name, &body),
        "DeleteAlias" => delete_alias(state, region_name, &body),
        "ExportKey" => export_key(state, region_name, &body),
        "ImportKey" => import_key(state, region_name, &body),
        "GetPublicKeyCertificate" => get_public_key_certificate(state, region_name, &body),
        "GetParametersForImport" => get_parameters_for_import(state, region_name, &body),
        "GetParametersForExport" => get_parameters_for_export(state, region_name, &body),
        "AddKeyReplicationRegions" => add_key_replication_regions(state, region_name, &body),
        "RemoveKeyReplicationRegions" => remove_key_replication_regions(state, region_name, &body),
        "GetDefaultKeyReplicationRegions" => {
            get_default_key_replication_regions(state, region_name)
        }
        "EnableDefaultKeyReplicationRegions" => {
            enable_default_key_replication_regions(state, region_name, &body)
        }
        "DisableDefaultKeyReplicationRegions" => {
            disable_default_key_replication_regions(state, region_name, &body)
        }
        "GetCertificateSigningRequest" => {
            get_certificate_signing_request(state, region_name, &body)
        }
        "TagResource" => tag_resource(state, region_name, &body),
        "UntagResource" => untag_resource(state, region_name, &body),
        "ListTagsForResource" => list_tags_for_resource(state, region_name, &body),
        "PutResourcePolicy" => put_resource_policy(state, region_name, &body),
        "GetResourcePolicy" => get_resource_policy(state, region_name, &body),
        "DeleteResourcePolicy" => delete_resource_policy(state, region_name, &body),
        "AssociateMpaTeam" => associate_mpa_team(state, region_name, &body),
        "GetMpaTeamAssociation" => get_mpa_team_association(state, region_name, &body),
        "DisassociateMpaTeam" => disassociate_mpa_team(state, region_name, &body),
        _ => unreachable!("known action"),
    };
    match result {
        Ok(response) => json_response(response),
        Err(error) => error.into_response(),
    }
}''', '''        "CreateKey" => create_key(state, region_name, body),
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
}''')

# tests
rep('''    fn code_of(error: &LawsError) -> &str {
        error.error_code()
    }
''', '''    fn code_of(error: &LawsError) -> &str {
        error.error_code()
    }

    fn op(state: &PaymentCryptographyState, action: &str, body: Value) -> Result<Value, LawsError> {
        validate_request(action, &body)?;
        dispatch(state, action, REGION, &body)
    }
''')

for old_call, new_call in [
    ('create_key(&state, REGION, &unsupported).unwrap_err()', 'op(&state, "CreateKey", unsupported).unwrap_err()'),
    ('create_key(&state, REGION, &wrong_class).unwrap_err()', 'op(&state, "CreateKey", wrong_class).unwrap_err()'),
    ('create_key(&state, REGION, &wrong_asymmetric).unwrap_err()', 'op(&state, "CreateKey", wrong_asymmetric).unwrap_err()'),
    ('create_key(&state, REGION, &wrong_usage).unwrap_err()', 'op(&state, "CreateKey", wrong_usage).unwrap_err()'),
    ('create_key(&state, REGION, &json!({ "Exportable": true })).unwrap_err()', 'op(&state, "CreateKey", json!({ "Exportable": true })).unwrap_err()'),
    ('create_key(&state, REGION, &body).unwrap_err()', 'op(&state, "CreateKey", body).unwrap_err()'),
]:
    rep(old_call, new_call)

rep('''        let error = create_key(&state, REGION, &json!({ "KeyAttributes": {} })).unwrap_err();''',
    '''        let error = op(&state, "CreateKey", json!({ "KeyAttributes": {} })).unwrap_err();''')

rep('''        let error = delete_key(
            &state,
            REGION,
            &json!({
                "KeyIdentifier": "alias/some-alias",
                "DeleteKeyInDays": 2
            }),
        )
        .unwrap_err();''', '''        let error = op(
            &state,
            "DeleteKey",
            json!({
                "KeyIdentifier": "alias/some-alias",
                "DeleteKeyInDays": 2
            }),
        )
        .unwrap_err();''')

rep('''        let error = get_key(&state, REGION, &json!({ "KeyIdentifier": "not-an-arn" })).unwrap_err();''',
    '''        let error = op(&state, "GetKey", json!({ "KeyIdentifier": "not-an-arn" })).unwrap_err();''')

rep('''        let error = list_keys(&state, REGION, &json!({ "MaxResults": 101 })).unwrap_err();
        assert!(error.to_string().contains("101"));''', '''        let error = op(&state, "ListKeys", json!({ "MaxResults": 101 })).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Invalid parameter at 'MaxResults' failed to satisfy constraint: 'Member must have value less than or equal to 100'"
        );''')

io.open(p, 'w', encoding='utf-8', newline='').write(s)
print('patched')
