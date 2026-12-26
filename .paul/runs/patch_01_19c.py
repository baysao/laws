import io

p = 'src/services/sso.rs'
s = io.open(p, encoding='utf-8').read()

tests = r'''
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
'''

# append before the final closing brace of the tests module
assert s.rstrip().endswith('}')
s = s.rstrip()
s = s[:-1].rstrip('\n') + '\n' + tests + '}\n'
io.open(p, 'w', encoding='utf-8').write(s)
print('tests appended')
