import io

p = 'src/services/sso.rs'
s = io.open(p, encoding='utf-8').read()

# --- A: PermissionSet extra fields + new structs
a = '''    /// Added with the instance model. Rows written before it default to empty.
    #[serde(default)]
    pub instance_arn: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct AccountAssignment {
    pub permission_set_arn: String,
    pub principal_id: String,
    pub principal_type: String,
    pub target_id: String,
    pub target_type: String,
}
'''
b = '''    /// Added with the instance model. Rows written before it default to empty.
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
'''
assert a in s
s = s.replace(a, b, 1)

# --- B: constants
a = 'const TRUSTED_TOKEN_ISSUER_QUOTA: usize = 10;\n'
b = ('const TRUSTED_TOKEN_ISSUER_QUOTA: usize = 10;\n'
     'const PERMISSION_SET_QUOTA: usize = 3500;\n'
     'const MANAGED_POLICY_QUOTA: usize = 25;\n'
     'const MAX_INLINE_POLICY_BYTES: usize = 32_768;\n'
     'const MAX_INLINE_NON_WHITESPACE: usize = 10_240;\n')
assert a in s
s = s.replace(a, b, 1)

# --- C: state
a = '''    pub resource_tags: PersistedDashMap<Tags>,
}

impl SsoState {
    pub fn new(db: &Option<std::sync::Arc<crate::persistence::SqliteStore>>) -> Self {
        let state = Self {'''
b = '''    pub resource_tags: PersistedDashMap<Tags>,
    pub assignment_operations: PersistedDashMap<AssignmentOperation>,
    pub assignment_deletion_operations: PersistedDashMap<AssignmentDeletionOperation>,
    pub permission_set_provisionings: PersistedDashMap<PermissionSetProvisioning>,
    pub provisioning_operations: PersistedDashMap<ProvisioningOperation>,
}

impl SsoState {
    pub fn new(db: &Option<std::sync::Arc<crate::persistence::SqliteStore>>) -> Self {
        let state = Self {'''
assert a in s
s = s.replace(a, b, 1)

a = '''            resource_tags: PersistedDashMap::new("sso_resource_tags", db),
        };'''
b = '''            resource_tags: PersistedDashMap::new("sso_resource_tags", db),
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
        };'''
assert a in s
s = s.replace(a, b, 1)

# --- D: match arms
a = '''        "CreatePermissionSet" => create_permission_set(state, payload),
        "DeletePermissionSet" => delete_permission_set(state, payload),
        "ListPermissionSets" => list_permission_sets(state, payload),
        "DescribePermissionSet" => describe_permission_set(state, payload),
        "CreateAccountAssignment" => create_account_assignment(state, payload),
        "ListAccountAssignments" => list_account_assignments(state, payload),
'''
b = '''        "CreatePermissionSet" => create_permission_set(state, payload),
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
'''
assert a in s
s = s.replace(a, b, 1)

io.open(p, 'w', encoding='utf-8').write(s)
print('part 1 patched')
