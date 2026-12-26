$ErrorActionPreference = 'Stop'
$port = 4620
$base = "http://127.0.0.1:$port"
$exe = Join-Path $PSScriptRoot '..\..\target\debug\laws.exe'

$proc = Start-Process -FilePath $exe -ArgumentList @('--port', "$port") -PassThru -WindowStyle Hidden
try {
    $ready = $false
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 500
        try {
            Invoke-WebRequest -Uri "$base/dashboard" -UseBasicParsing -TimeoutSec 2 | Out-Null
            $ready = $true
            break
        } catch { }
    }
    if (-not $ready) { Write-Host 'server did not start'; exit 1 }

    $script:fail = 0

    function AsText($content) {
        if ($content -is [byte[]]) { return [Text.Encoding]::UTF8.GetString($content) }
        if ($null -eq $content) { return '' }
        return [string]$content
    }

    function Sso([string]$action, [string]$body, [int]$want, [string]$contains = '') {
        $headers = @{ 'X-Amz-Target' = "SWBExternalService.$action" }
        try {
            $r = Invoke-WebRequest -Uri "$base/" -Method Post -Headers $headers `
                -ContentType 'application/x-amz-json-1.1' `
                -Body ([Text.Encoding]::UTF8.GetBytes($body)) -UseBasicParsing -TimeoutSec 10
            $got = [int]$r.StatusCode
            $text = AsText $r.Content
        } catch {
            $resp = $_.Exception.Response
            if ($null -eq $resp) {
                Write-Host "FAIL $action transport: $($_.Exception.Message)"
                $script:fail++
                return ''
            }
            $got = [int]$resp.StatusCode
            $text = ''
            try {
                $reader = New-Object IO.StreamReader($resp.GetResponseStream())
                $text = $reader.ReadToEnd()
            } catch { }
            if ([string]::IsNullOrEmpty($text) -and $_.ErrorDetails) {
                $text = [string]$_.ErrorDetails.Message
            }
        }
        $ok = ($got -eq $want)
        if ($ok -and $contains -ne '' -and $text -notmatch $contains) { $ok = $false }
        if ($ok) { Write-Host "PASS $action $got" }
        else { Write-Host "FAIL $action want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    $listed = Sso 'ListInstances' '{}' 200 '"Instances":\['
    $instanceArn = ([regex]'"InstanceArn":"([^"]+)"').Match($listed).Groups[1].Value
    $account = '111122223333'
    $principal = '8c1f2b7e-0000-0000-0000-000000000001'

    $createAdmin = '{"InstanceArn":"{0}","Name":"Admin"}'.Replace('{0}', $instanceArn)
    $created = Sso 'CreatePermissionSet' $createAdmin 200 '"SessionDuration":"PT1H"'
    $psArn = ([regex]'"PermissionSetArn":"([^"]+)"').Match($created).Groups[1].Value
    if ($psArn -notmatch '^arn:aws:sso:::permissionSet/ssoins-[a-zA-Z0-9-.]{16}/ps-[0-9a-f-]{36}$') {
        Write-Host "FAIL permission set ARN shape: '$psArn'"; $script:fail++
    } else { Write-Host "PASS permission set ARN shape $psArn" }

    Sso 'CreatePermissionSet' $createAdmin 400 'Permission set already exists: Admin' | Out-Null
    Sso 'DescribePermissionSet' ('{"InstanceArn":"{0}","PermissionSetArn":"{1}"}'.Replace('{0}', $instanceArn).Replace('{1}', $psArn)) 200 '"Name":"Admin"' | Out-Null
    Sso 'UpdatePermissionSet' ('{"InstanceArn":"{0}","PermissionSetArn":"{1}","Description":"updated","SessionDuration":"PT4H"}'.Replace('{0}', $instanceArn).Replace('{1}', $psArn)) 200 | Out-Null
    Sso 'DescribePermissionSet' ('{"InstanceArn":"{0}","PermissionSetArn":"{1}"}'.Replace('{0}', $instanceArn).Replace('{1}', $psArn)) 200 '(?=.*"Description":"updated")(?=.*"SessionDuration":"PT4H")' | Out-Null

    $readOnly = Sso 'CreatePermissionSet' '{"InstanceArn":"{0}","Name":"ReadOnly"}'.Replace('{0}', $instanceArn) 200
    $readOnlyArn = ([regex]'"PermissionSetArn":"([^"]+)"').Match($readOnly).Groups[1].Value

    $ps = ('{"InstanceArn":"{0}","PermissionSetArn":"{1}"}'.Replace('{0}', $instanceArn).Replace('{1}', $psArn))
    Sso 'AttachManagedPolicyToPermissionSet' ('{"InstanceArn":"' + $instanceArn + '","PermissionSetArn":"' + $psArn + '","ManagedPolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}') 200 | Out-Null
    Sso 'AttachManagedPolicyToPermissionSet' ('{"InstanceArn":"' + $instanceArn + '","PermissionSetArn":"' + $psArn + '","ManagedPolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}') 400 'The managed policy is already attached to the permission set\.' | Out-Null
    Sso 'ListManagedPoliciesInPermissionSet' $ps 200 '(?=.*"AttachedManagedPolicies":\[)(?=.*"Name":"AdministratorAccess")' | Out-Null

    $reference = '{"InstanceArn":"' + $instanceArn + '","PermissionSetArn":"' + $psArn + '","CustomerManagedPolicyReference":{"Name":"Custom","Path":"/team/"}}'
    Sso 'AttachCustomerManagedPolicyReferenceToPermissionSet' $reference 200 | Out-Null
    Sso 'ListCustomerManagedPolicyReferencesInPermissionSet' $ps 200 '(?=.*"CustomerManagedPolicyReferences":\[)(?=.*"Name":"Custom")(?=.*"Path":"/team/")' | Out-Null
    Sso 'DetachCustomerManagedPolicyReferenceFromPermissionSet' $reference 200 | Out-Null

    $inline = '{"InstanceArn":"' + $instanceArn + '","PermissionSetArn":"' + $psArn + '","InlinePolicy":"{\"Version\":\"2012-10-17\",\"Statement\":[]}"}'
    Sso 'PutInlinePolicyToPermissionSet' $inline 200 | Out-Null
    Sso 'GetInlinePolicyForPermissionSet' $ps 200 '(?=.*"InlinePolicy":")(?=.*2012-10-17)' | Out-Null
    Sso 'DeleteInlinePolicyFromPermissionSet' $ps 200 | Out-Null

    $boundary = '{"InstanceArn":"' + $instanceArn + '","PermissionSetArn":"' + $psArn + '","PermissionsBoundary":{"ManagedPolicyArn":"arn:aws:iam::aws:policy/PowerUserAccess"}}'
    Sso 'PutPermissionsBoundaryToPermissionSet' $boundary 200 | Out-Null
    Sso 'GetPermissionsBoundaryForPermissionSet' $ps 200 '"ManagedPolicyArn":"arn:aws:iam::aws:policy/PowerUserAccess"' | Out-Null
    Sso 'DeletePermissionsBoundaryFromPermissionSet' $ps 200 | Out-Null

    $assign = '{"InstanceArn":"' + $instanceArn + '","PermissionSetArn":"' + $psArn + '","PrincipalId":"' + $principal + '","PrincipalType":"USER","TargetId":"' + $account + '","TargetType":"AWS_ACCOUNT"}'
    $createdProbe = '(?=.*"Status":"SUCCEEDED")(?=.*"PrincipalId":"' + $principal + '")(?=.*"TargetId":"' + $account + '")'
    $createdStatus = Sso 'CreateAccountAssignment' $assign 200 $createdProbe
    $creationId = ([regex]'"RequestId":"([^"]+)"').Match($createdStatus).Groups[1].Value
    $describeCreation = '{"InstanceArn":"' + $instanceArn + '","AccountAssignmentCreationRequestId":"' + $creationId + '"}'
    $describeCreationProbe = '(?=.*"Status":"SUCCEEDED")(?=.*"TargetId":"' + $account + '")'
    Sso 'DescribeAccountAssignmentCreationStatus' $describeCreation 200 $describeCreationProbe | Out-Null
    $listCreation = '{"InstanceArn":"' + $instanceArn + '"}'
    Sso 'ListAccountAssignmentCreationStatus' $listCreation 200 '"AccountAssignmentsCreationStatus":\[' | Out-Null
    $filterDone = '{"InstanceArn":"' + $instanceArn + '","Filter":{"Status":"DONE"}}'
    Sso 'ListAccountAssignmentCreationStatus' $filterDone 400 'Filter\.Status is invalid\.' | Out-Null
    $listAssignments = '{"InstanceArn":"' + $instanceArn + '","AccountId":"' + $account + '","PermissionSetArn":"' + $psArn + '"}'
    $principalProbe = '"PrincipalId":"' + $principal + '"'
    Sso 'ListAccountAssignments' $listAssignments 200 $principalProbe | Out-Null
    $forPrincipal = '{"InstanceArn":"' + $instanceArn + '","PrincipalId":"' + $principal + '","PrincipalType":"USER"}'
    Sso 'ListAccountAssignmentsForPrincipal' $forPrincipal 200 '"AccountAssignments":\[\{' | Out-Null
    $provisionBody = '{"InstanceArn":"' + $instanceArn + '","PermissionSetArn":"' + $psArn + '","TargetType":"AWS_ACCOUNT","TargetId":"' + $account + '"}'
    $provision = Sso 'ProvisionPermissionSet' $provisionBody 200 '"Status":"SUCCEEDED"'
    $provisionId = ([regex]'"RequestId":"([^"]+)"').Match($provision).Groups[1].Value
    $describeProvision = '{"InstanceArn":"' + $instanceArn + '","ProvisionPermissionSetRequestId":"' + $provisionId + '"}'
    Sso 'DescribePermissionSetProvisioningStatus' $describeProvision 200 '"Status":"SUCCEEDED"' | Out-Null
    Sso 'ListPermissionSetProvisioningStatus' $listCreation 200 '"PermissionSetsProvisioningStatus":\[' | Out-Null
    $provisionedToAccount = '{"InstanceArn":"' + $instanceArn + '","AccountId":"' + $account + '"}'
    $provisionedProbe = '(?=.*"PermissionSets":\[)(?=.*' + [regex]::Escape($psArn) + ')'
    Sso 'ListPermissionSetsProvisionedToAccount' $provisionedToAccount 200 $provisionedProbe | Out-Null
    $accountsForSet = '{"InstanceArn":"' + $instanceArn + '","PermissionSetArn":"' + $psArn + '"}'
    $accountsProbe = '(?=.*"AccountIds":\[)(?=.*"' + $account + '")'
    Sso 'ListAccountsForProvisionedPermissionSet' $accountsForSet 200 $accountsProbe | Out-Null
    $deleted = Sso 'DeleteAccountAssignment' $assign 200 '"Status":"SUCCEEDED"'
    $deletionId = ([regex]'"RequestId":"([^"]+)"').Match($deleted).Groups[1].Value
    $describeDeletion = '{"InstanceArn":"' + $instanceArn + '","AccountAssignmentDeletionRequestId":"' + $deletionId + '"}'
    Sso 'DescribeAccountAssignmentDeletionStatus' $describeDeletion 200 '"Status":"SUCCEEDED"' | Out-Null
    Sso 'ListAccountAssignments' $listAssignments 200 '"AccountAssignments":\[\]' | Out-Null
    Sso 'DeletePermissionSet' $ps 200 | Out-Null
    Sso 'DescribePermissionSet' $ps 400 'Permission set not found:' | Out-Null
    $deleteReadOnly = '{"InstanceArn":"' + $instanceArn + '","PermissionSetArn":"' + $readOnlyArn + '"}'
    Sso 'DeletePermissionSet' $deleteReadOnly 200 | Out-Null

    if ($script:fail -ne 0) { Write-Host "FAILURES: $($script:fail)"; exit 1 }
    Write-Host 'ALL PASS'
}
finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
