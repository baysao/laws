$ErrorActionPreference = 'Stop'
$port = 4622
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

    function ReadFailure($err) {
        $resp = $err.Exception.Response
        if ($null -eq $resp) { return $null }
        $text = ''
        try {
            $reader = New-Object IO.StreamReader($resp.GetResponseStream())
            $text = $reader.ReadToEnd()
        } catch { }
        if ([string]::IsNullOrEmpty($text) -and $err.ErrorDetails) {
            $text = [string]$err.ErrorDetails.Message
        }
        return @{ status = [int]$resp.StatusCode; text = $text }
    }

    function Portal([string]$method, [string]$path, [hashtable]$headers, [string]$body, [int]$want, [string]$contains = '') {
        try {
            $request = @{
                Uri = "$base$path"
                Method = $method
                UseBasicParsing = $true
                TimeoutSec = 10
            }
            if ($headers -and $headers.Count -gt 0) { $request.Headers = $headers }
            if ($body -ne '') {
                $request.ContentType = 'application/json'
                $request.Body = [Text.Encoding]::UTF8.GetBytes($body)
            }
            $r = Invoke-WebRequest @request
            $got = [int]$r.StatusCode
            $text = AsText $r.Content
        } catch {
            $failure = ReadFailure $_
            if ($null -eq $failure) {
                Write-Host "FAIL $method $path transport: $($_.Exception.Message)"
                $script:fail++
                return ''
            }
            $got = $failure.status
            $text = $failure.text
        }
        $ok = ($got -eq $want)
        if ($ok -and $contains -ne '' -and $text -notmatch $contains) { $ok = $false }
        if ($ok) { Write-Host "PASS $method $path $got" }
        else { Write-Host "FAIL $method $path want=$want got=$got body=$text"; $script:fail++ }
        return $text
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
            $failure = ReadFailure $_
            if ($null -eq $failure) {
                Write-Host "FAIL $action transport: $($_.Exception.Message)"
                $script:fail++
                return ''
            }
            $got = $failure.status
            $text = $failure.text
        }
        $ok = ($got -eq $want)
        if ($ok -and $contains -ne '' -and $text -notmatch $contains) { $ok = $false }
        if ($ok) { Write-Host "PASS $action $got" }
        else { Write-Host "FAIL $action want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    $principal = '8c1f2b7e-0000-0000-0000-000000000001'
    $account = '111122223333'

    # Admin setup: one permission set assigned to the principal on one account.
    $listed = Sso 'ListInstances' '{}' 200 '"Instances":\['
    $instanceArn = ([regex]'"InstanceArn":"([^"]+)"').Match($listed).Groups[1].Value
    $createAdmin = '{"InstanceArn":"' + $instanceArn + '","Name":"PortalAdmin"}'
    $created = Sso 'CreatePermissionSet' $createAdmin 200 '"PermissionSetArn":"'
    $psArn = ([regex]'"PermissionSetArn":"([^"]+)"').Match($created).Groups[1].Value
    $assignBody = '{"InstanceArn":"' + $instanceArn + '","PermissionSetArn":"' + $psArn + '","PrincipalId":"' + $principal + '","PrincipalType":"USER","TargetId":"' + $account + '","TargetType":"AWS_ACCOUNT"}'
    Sso 'CreateAccountAssignment' $assignBody 200 '"Status":"SUCCEEDED"' | Out-Null

    # Register, start device authorization, approve, exchange for a token.
    $registerBody = '{"clientName":"portal-smoke","clientType":"public","scopes":["sso:account:access"],"grantTypes":["urn:ietf:params:oauth:grant-type:device_code","refresh_token"]}'
    $registered = Portal 'POST' '/client/register' @{} $registerBody 200 '"clientId":"'
    $clientId = ([regex]'"clientId":"([^"]+)"').Match($registered).Groups[1].Value
    $clientSecret = ([regex]'"clientSecret":"([^"]+)"').Match($registered).Groups[1].Value

    $startBody = '{"clientId":"' + $clientId + '","clientSecret":"' + $clientSecret + '","startUrl":"https://portal-smoke.awsapps.com/start"}'
    $started = Portal 'POST' '/device_authorization' @{} $startBody 200 '"userCode":"'
    $deviceCode = ([regex]'"deviceCode":"([^"]+)"').Match($started).Groups[1].Value
    $userCode = ([regex]'"userCode":"([^"]+)"').Match($started).Groups[1].Value

    $approvePath = '/device?user_code=' + [uri]::EscapeDataString($userCode) + '&principal_id=' + $principal
    Portal 'GET' $approvePath @{} '' 200 '"status":"authorized"' | Out-Null

    $tokenBody = '{"clientId":"' + $clientId + '","clientSecret":"' + $clientSecret + '","grantType":"urn:ietf:params:oauth:grant-type:device_code","deviceCode":"' + $deviceCode + '"}'
    $tokens = Portal 'POST' '/token' @{} $tokenBody 200 '"accessToken":"'
    $accessToken = ([regex]'"accessToken":"([^"]+)"').Match($tokens).Groups[1].Value
    $bearer = @{ 'x-amz-sso_bearer_token' = $accessToken }

    # Accounts and roles
    $accountsProbe = '(?=.*"accountList":\[)(?=.*"accountId":"' + $account + '")'
    Portal 'GET' '/assignment/accounts' $bearer '' 200 $accountsProbe | Out-Null
    $rolesProbe = '(?=.*"accountId":"' + $account + '")(?=.*"roleName":"PortalAdmin")'
    Portal 'GET' ('/assignment/roles?account_id=' + $account) $bearer '' 200 $rolesProbe | Out-Null

    # Credentials
    $credPath = '/federation/credentials?account_id=' + $account + '&role_name=PortalAdmin'
    $credentials = Portal 'GET' $credPath $bearer '' 200 '"roleCredentials":\{'
    $key = ([regex]'"accessKeyId":"([^"]+)"').Match($credentials).Groups[1].Value
    $secret = ([regex]'"secretAccessKey":"([^"]+)"').Match($credentials).Groups[1].Value
    $session = ([regex]'"sessionToken":"([^"]+)"').Match($credentials).Groups[1].Value
    $expiration = ([regex]'"expiration":(\d+)').Match($credentials).Groups[1].Value
    if ($key.Length -ne 20 -or -not $key.StartsWith('ASIA')) { Write-Host "FAIL accessKeyId shape: '$key'"; $script:fail++ } else { Write-Host "PASS accessKeyId shape" }
    if ($secret.Length -ne 40) { Write-Host "FAIL secretAccessKey length: $($secret.Length)"; $script:fail++ } else { Write-Host "PASS secretAccessKey shape" }
    if ($session.Length -ne 200) { Write-Host "FAIL sessionToken length: $($session.Length)"; $script:fail++ } else { Write-Host "PASS sessionToken shape" }
    if ($expiration.Length -ne 13) { Write-Host "FAIL expiration is not epoch milliseconds: '$expiration'"; $script:fail++ } else { Write-Host "PASS expiration epoch milliseconds" }

    # Unassigned role, missing and unknown tokens
    $missingRole = '/federation/credentials?account_id=' + $account + '&role_name=Missing'
    $missingProbe = '(?=.*"__type":"ResourceNotFoundException")(?=.*The requested account role is not assigned to this user\.)'
    Portal 'GET' $missingRole $bearer '' 404 $missingProbe | Out-Null
    Portal 'GET' '/assignment/accounts' @{} '' 401 '(?=.*"__type":"UnauthorizedException")' | Out-Null
    Portal 'GET' '/assignment/accounts' @{ 'x-amz-sso_bearer_token' = 'unknown-token' } '' 401 '(?=.*"__type":"UnauthorizedException")' | Out-Null

    # Logout makes the token unusable
    Portal 'POST' '/logout' $bearer '' 200 | Out-Null
    Portal 'GET' '/assignment/accounts' $bearer '' 401 '(?=.*"__type":"UnauthorizedException")(?=.*The access token is missing, invalid, or expired\.)' | Out-Null

    if ($script:fail -ne 0) { Write-Host "FAILURES: $($script:fail)"; exit 1 }
    Write-Host 'ALL PASS'
}
finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
