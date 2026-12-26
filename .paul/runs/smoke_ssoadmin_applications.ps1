$ErrorActionPreference = 'Stop'
$port = 4621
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
    $providers = Sso 'ListApplicationProviders' '{}' 200 '"ApplicationProviders":\[\{'
    $provider = ([regex]'"ApplicationProviderArn":"([^"]+)"').Match($providers).Groups[1].Value
    if ($provider -eq '') { Write-Host 'FAIL provider ARN missing'; $script:fail++ }
    $principal = '8c1f2b7e-0000-0000-0000-000000000001'
    $target = $instanceArn

    # Application lifecycle
    $createBody = '{"InstanceArn":"' + $instanceArn + '","ApplicationProviderArn":"' + $provider + '","Name":"SmokeApp","Description":"first","PortalOptions":{"Visibility":"ENABLED","SignInOptions":{"Origin":"APPLICATION","ApplicationUrl":"https://portal.example.com"}},"Tags":[{"Key":"team","Value":"platform"}]}'
    $created = Sso 'CreateApplication' $createBody 200 '"ApplicationArn":"'
    $appArn = ([regex]'"ApplicationArn":"([^"]+)"').Match($created).Groups[1].Value
    if ($appArn -notmatch '^arn:aws:sso::\d{12}:application/ssoins-[a-zA-Z0-9-.]{16}/apl-[A-Za-z0-9]{16}$') {
        Write-Host "FAIL application ARN shape: '$appArn'"; $script:fail++
    } else { Write-Host "PASS application ARN shape $appArn" }

    $app = '{"ApplicationArn":"' + $appArn + '"}'
    $appDescribeProbe = '(?=.*"Name":"SmokeApp")(?=.*"Description":"first")(?=.*"Status":"ENABLED")(?=.*"CreatedFrom":"us-east-1")'
    Sso 'DescribeApplication' $app 200 $appDescribeProbe | Out-Null
    $listAppsProbe = '(?=.*"Applications":\[)(?=.*' + [regex]::Escape($appArn) + ')'
    $listApps = '{"InstanceArn":"' + $instanceArn + '"}'
    Sso 'ListApplications' $listApps 200 $listAppsProbe | Out-Null
    $updateBody = '{"ApplicationArn":"' + $appArn + '","Description":"second","Status":"DISABLED"}'
    Sso 'UpdateApplication' $updateBody 200 | Out-Null
    $appUpdatedProbe = '(?=.*"Description":"second")(?=.*"Status":"DISABLED")'
    Sso 'DescribeApplication' $app 200 $appUpdatedProbe | Out-Null
    $updateVisibility = '{"ApplicationArn":"' + $appArn + '","PortalOptions":{"Visibility":"DISABLED"}}'
    Sso 'UpdateApplication' $updateVisibility 400 'PortalOptions\.Visibility cannot be updated by UpdateApplication\.' | Out-Null
    Sso 'DescribeApplicationProvider' ('{"ApplicationProviderArn":"' + $provider + '"}') 200 '(?=.*"FederationProtocol":"OAUTH")' | Out-Null

    # Assignment configuration
    $badConfig = '{"ApplicationArn":"' + $appArn + '","AssignmentRequired":"no"}'
    Sso 'PutApplicationAssignmentConfiguration' $badConfig 400 'AssignmentRequired must be a boolean\.' | Out-Null
    $configBody = '{"ApplicationArn":"' + $appArn + '","AssignmentRequired":false}'
    Sso 'PutApplicationAssignmentConfiguration' $configBody 200 | Out-Null
    Sso 'GetApplicationAssignmentConfiguration' $app 200 '"AssignmentRequired":false' | Out-Null

    # Access scopes
    $eleven = (1..11 | ForEach-Object { '"' + $target + '"' }) -join ','
    $tooMany = '{"ApplicationArn":"' + $appArn + '","Scope":"read:profile","AuthorizedTargets":[' + $eleven + ']}'
    Sso 'PutApplicationAccessScope' $tooMany 400 'AuthorizedTargets must contain between 1 and 10 ARNs\.' | Out-Null
    $scopeBody = '{"ApplicationArn":"' + $appArn + '","Scope":"read:profile","AuthorizedTargets":["' + $target + '"]}'
    Sso 'PutApplicationAccessScope' $scopeBody 200 | Out-Null
    $getScope = '{"ApplicationArn":"' + $appArn + '","Scope":"read:profile"}'
    $scopeProbe = '(?=.*"Scope":"read:profile")(?=.*' + [regex]::Escape($target) + ')'
    Sso 'GetApplicationAccessScope' $getScope 200 $scopeProbe | Out-Null
    $missingScope = '{"ApplicationArn":"' + $appArn + '","Scope":"read:missing"}'
    $missingProbe = '(?=.*"__type":"ResourceNotFoundException")(?=.*Application access scope not found: read:missing)'
    Sso 'GetApplicationAccessScope' $missingScope 400 $missingProbe | Out-Null
    Sso 'ListApplicationAccessScopes' $app 200 '"Scopes":\[\{' | Out-Null

    # Assignments
    $assignBody = '{"ApplicationArn":"' + $appArn + '","PrincipalId":"' + $principal + '","PrincipalType":"USER"}'
    Sso 'CreateApplicationAssignment' $assignBody 200 | Out-Null
    Sso 'CreateApplicationAssignment' $assignBody 400 'The application assignment already exists\.' | Out-Null
    $describeAssign = '{"ApplicationArn":"' + $appArn + '","PrincipalId":"' + $principal + '","PrincipalType":"USER"}'
    $assignProbe = '(?=.*"PrincipalId":"' + $principal + '")(?=.*"PrincipalType":"USER")'
    Sso 'DescribeApplicationAssignment' $describeAssign 200 $assignProbe | Out-Null
    $listAssignProbe = '(?=.*"ApplicationAssignments":\[)(?=.*"PrincipalId":"' + $principal + '")'
    Sso 'ListApplicationAssignments' $app 200 $listAssignProbe | Out-Null
    $forPrincipal = '{"InstanceArn":"' + $instanceArn + '","PrincipalId":"' + $principal + '","PrincipalType":"USER","Filter":{"ApplicationArn":"' + $appArn + '"}}'
    Sso 'ListApplicationAssignmentsForPrincipal' $forPrincipal 200 '"ApplicationAssignments":\[\{' | Out-Null

    # Authentication methods
    $method = '{"ApplicationArn":"' + $appArn + '","AuthenticationMethodType":"IAM","AuthenticationMethod":{"Iam":{"ActorPolicy":{"Version":"2012-10-17","Statement":[]}}}}'
    Sso 'PutApplicationAuthenticationMethod' $method 200 | Out-Null
    $getMethod = '{"ApplicationArn":"' + $appArn + '","AuthenticationMethodType":"IAM"}'
    Sso 'GetApplicationAuthenticationMethod' $getMethod 200 '"ActorPolicy":' | Out-Null
    Sso 'ListApplicationAuthenticationMethods' $app 200 '"AuthenticationMethodType":"IAM"' | Out-Null

    # Grants
    $grant = '{"ApplicationArn":"' + $appArn + '","GrantType":"authorization_code","Grant":{"AuthorizationCode":{"RedirectUris":["https://portal.example.com/cb"]}}}'
    Sso 'PutApplicationGrant' $grant 200 | Out-Null
    $getGrant = '{"ApplicationArn":"' + $appArn + '","GrantType":"authorization_code"}'
    Sso 'GetApplicationGrant' $getGrant 200 '"RedirectUris":\[' | Out-Null
    Sso 'ListApplicationGrants' $app 200 '"GrantType":"authorization_code"' | Out-Null

    # Session configuration
    Sso 'GetApplicationSessionConfiguration' $app 200 '"UserBackgroundSessionApplicationStatus":"DISABLED"' | Out-Null
    $session = '{"ApplicationArn":"' + $appArn + '","UserBackgroundSessionApplicationStatus":"ENABLED"}'
    Sso 'PutApplicationSessionConfiguration' $session 200 | Out-Null
    Sso 'GetApplicationSessionConfiguration' $app 200 '"UserBackgroundSessionApplicationStatus":"ENABLED"' | Out-Null
    $badSession = '{"ApplicationArn":"' + $appArn + '","UserBackgroundSessionApplicationStatus":"MAYBE"}'
    Sso 'PutApplicationSessionConfiguration' $badSession 400 'UserBackgroundSessionApplicationStatus must be ENABLED or DISABLED\.' | Out-Null

    # Delete the children, then the application
    Sso 'DeleteApplicationAccessScope' $getScope 200 | Out-Null
    Sso 'DeleteApplicationAuthenticationMethod' $getMethod 200 | Out-Null
    Sso 'DeleteApplicationGrant' $getGrant 200 | Out-Null
    Sso 'DeleteApplicationAssignment' $describeAssign 200 | Out-Null
    Sso 'DeleteApplication' $app 200 | Out-Null
    Sso 'DescribeApplication' $app 400 '(?=.*"__type":"ResourceNotFoundException")(?=.*Application not found:)' | Out-Null
    Sso 'ListApplications' $listApps 200 '"Applications":\[\]' | Out-Null

    if ($script:fail -ne 0) { Write-Host "FAILURES: $($script:fail)"; exit 1 }
    Write-Host 'ALL PASS'
}
finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
