$ErrorActionPreference = 'Stop'
$port = 4623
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

    function Req([string]$method, [string]$path, [string]$body = '', [string]$contentType = '') {
        $req = [System.Net.WebRequest]::Create("$base$path")
        $req.Method = $method
        $req.AllowAutoRedirect = $false
        $req.Timeout = 10000
        if ($body -ne '') {
            $bytes = [Text.Encoding]::UTF8.GetBytes($body)
            if ($contentType -ne '') { $req.ContentType = $contentType }
            $req.ContentLength = $bytes.Length
            $stream = $req.GetRequestStream()
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Close()
        }
        try {
            $resp = $req.GetResponse()
        } catch [System.Net.WebException] {
            $resp = $_.Exception.Response
            if ($null -eq $resp) {
                return @{ status = 0; body = $_.Exception.Message; location = ''; errorType = '' }
            }
        }
        $status = [int]$resp.StatusCode
        $location = ''
        $errorType = ''
        try { $location = [string]$resp.Headers['Location'] } catch { }
        try { $errorType = [string]$resp.Headers['X-Amzn-ErrorType'] } catch { }
        $text = ''
        try {
            $reader = New-Object IO.StreamReader($resp.GetResponseStream())
            $text = $reader.ReadToEnd()
            $reader.Close()
        } catch { }
        $resp.Close()
        return @{ status = $status; body = $text; location = $location; errorType = $errorType }
    }

    function Check([string]$name, $r, [int]$want, [string]$contains = '', [string]$locationHas = '', [string]$errorHeader = '') {
        $ok = ($r.status -eq $want)
        if ($ok -and $contains -ne '' -and $r.body -notmatch $contains) { $ok = $false }
        if ($ok -and $locationHas -ne '' -and $r.location -notmatch $locationHas) { $ok = $false }
        if ($ok -and $errorHeader -ne '' -and $r.errorType -ne $errorHeader) { $ok = $false }
        if ($ok) { Write-Host "PASS $name $($r.status)" }
        else { Write-Host "FAIL $name want=$want got=$($r.status) loc=$($r.location) err=$($r.errorType) body=$($r.body)"; $script:fail++ }
        return $r
    }

    $clientSame = 'arn:aws:signin:::devtools/same-device'
    $redirect = 'http://127.0.0.1:8400/oauth/callback'
    $verifier = 'smoke-verifier-abcdefghijklmnopqrstuvwxyz0123456789'
    $wrongVerifier = 'wrong-verifier-abcdefghijklmnopqrstuvwxyz0123456789'
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier))
    $challenge = [Convert]::ToBase64String($hash).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    $stateValue = 'smoke-state'

    function AuthPath([string]$method, [string]$stateParam, [string]$redirectParam, [string]$client = $clientSame, [string]$challengeParam = $challenge) {
        return '/v1/authorize?client_id=' + [uri]::EscapeDataString($client) +
            '&code_challenge=' + [uri]::EscapeDataString($challengeParam) +
            '&code_challenge_method=' + [uri]::EscapeDataString($method) +
            '&redirect_uri=' + [uri]::EscapeDataString($redirectParam) +
            '&response_type=code&scope=openid&state=' + [uri]::EscapeDataString($stateParam)
    }

    function NewCode([string]$stateParam) {
        $auth = Req 'GET' (AuthPath 'SHA-256' $stateParam $redirect)
        if ($auth.status -ne 302 -or $auth.location -notmatch '^/_laws/signin/consent\?request_id=') {
            Write-Host "FAIL authorize redirect got=$($auth.status) loc=$($auth.location) body=$($auth.body)"
            $script:fail++
            return @{ requestId = ''; code = '' }
        }
        $requestId = ([regex]'request_id=([^&]+)').Match($auth.location).Groups[1].Value
        $consent = Req 'POST' '/_laws/signin/consent' ("request_id=$requestId&action=continue") 'application/x-www-form-urlencoded'
        if ($consent.status -ne 302) {
            Write-Host "FAIL consent continue got=$($consent.status) body=$($consent.body)"
            $script:fail++
            return @{ requestId = $requestId; code = '' }
        }
        $code = ([regex]'[?&]code=([^&]+)').Match($consent.location).Groups[1].Value
        return @{ requestId = $requestId; code = $code; location = $consent.location }
    }

    # Happy path: authorize -> consent page -> continue -> token
    $auth = Check 'authorize redirects to consent' (Req 'GET' (AuthPath 'SHA-256' $stateValue $redirect)) 302 '' '_laws/signin/consent\?request_id='
    $requestId = ([regex]'request_id=([^&]+)').Match($auth.location).Groups[1].Value
    $consentPage = Check 'consent page renders' (Req 'GET' ("/_laws/signin/consent?request_id=$requestId")) 200 'Sign in to laws'
    $consent = Check 'consent continue redirects with code and state' (Req 'POST' '/_laws/signin/consent' ("request_id=$requestId&action=continue") 'application/x-www-form-urlencoded') 302 '' ('\?code=[^&]+&state=' + $stateValue)
    $code = ([regex]'[?&]code=([^&]+)').Match($consent.location).Groups[1].Value

    $tokenBody = '{"clientId":"' + $clientSame + '","grantType":"authorization_code","code":"' + $code + '","redirectUri":"' + $redirect + '","codeVerifier":"' + $verifier + '"}'
    $tokenProbe = '(?=.*"expiresIn":900)(?=.*"tokenType":"aws_sigv4")(?=.*"refreshToken":")(?=.*"accessKeyId":"ASIA)(?=.*"idToken":"[^"]+\.[^"]+\.")'
    $tokens = Check 'token exchange returns credentials' (Req 'POST' '/v1/token' $tokenBody 'application/json') 200 $tokenProbe
    $accessKeyId = ([regex]'"accessKeyId":"([^"]+)"').Match($tokens.body).Groups[1].Value
    $secret = ([regex]'"secretAccessKey":"([^"]+)"').Match($tokens.body).Groups[1].Value
    $sessionToken = ([regex]'"sessionToken":"([^"]+)"').Match($tokens.body).Groups[1].Value
    $refreshToken = ([regex]'"refreshToken":"([^"]+)"').Match($tokens.body).Groups[1].Value
    if ($accessKeyId.Length -ne 20 -or -not $accessKeyId.StartsWith('ASIA')) { Write-Host "FAIL accessKeyId shape '$accessKeyId'"; $script:fail++ } else { Write-Host 'PASS accessKeyId shape' }
    if ($secret.Length -ne 40) { Write-Host "FAIL secretAccessKey length $($secret.Length)"; $script:fail++ } else { Write-Host 'PASS secretAccessKey shape' }
    if ($sessionToken.Length -ne 200) { Write-Host "FAIL sessionToken length $($sessionToken.Length)"; $script:fail++ } else { Write-Host 'PASS sessionToken shape' }

    # Wrong verifier uses up the code
    $issued = NewCode 'pkce-state'
    $wrongBody = '{"clientId":"' + $clientSame + '","grantType":"authorization_code","code":"' + $issued.code + '","redirectUri":"' + $redirect + '","codeVerifier":"' + $wrongVerifier + '"}'
    $wrongProbe = '(?=.*"error":"INVALID_REQUEST")'
    Check 'wrong verifier is refused' (Req 'POST' '/v1/token' $wrongBody 'application/json') 400 $wrongProbe '' 'ValidationException' | Out-Null
    $rightBody = '{"clientId":"' + $clientSame + '","grantType":"authorization_code","code":"' + $issued.code + '","redirectUri":"' + $redirect + '","codeVerifier":"' + $verifier + '"}'
    Check 'code is used up after a wrong verifier' (Req 'POST' '/v1/token' $rightBody 'application/json') 400 $wrongProbe '' 'ValidationException' | Out-Null

    # Deny redirects with access_denied and the original state
    $auth2 = Req 'GET' (AuthPath 'SHA-256' 'deny-state' $redirect)
    $requestId2 = ([regex]'request_id=([^&]+)').Match($auth2.location).Groups[1].Value
    $denyProbe = '(?=.*error=access_denied)(?=.*state=deny-state)'
    $denied = Check 'consent cancel redirects with access_denied' (Req 'POST' '/_laws/signin/consent' ("request_id=$requestId2&action=cancel") 'application/x-www-form-urlencoded') 302 '' $denyProbe
    if ($denied.location -match '[?&]code=') { Write-Host 'FAIL denied redirect carries a code'; $script:fail++ } else { Write-Host 'PASS denied redirect has no code' }

    # Request validation: S256, long state, foreign redirect
    $longState = 'a' * 129
    $badMethod = Check 'authorize refuses method S256' (Req 'GET' (AuthPath 'S256' 'state-ok' $redirect)) 400 '(?=.*"error":"invalid_request")(?=.*code_challenge_method must be SHA-256)'
    if ($badMethod.location -ne '') { Write-Host 'FAIL S256 request redirected'; $script:fail++ } else { Write-Host 'PASS S256 request did not redirect' }
    $badState = Check 'authorize refuses 129-character state' (Req 'GET' (AuthPath 'SHA-256' $longState $redirect)) 400 '(?=.*"error":"invalid_request")(?=.*state must be 1-128 characters)'
    if ($badState.location -ne '') { Write-Host 'FAIL long-state request redirected'; $script:fail++ } else { Write-Host 'PASS long-state request did not redirect' }
    $badRedirect = Check 'authorize refuses a foreign redirect' (Req 'GET' (AuthPath 'SHA-256' 'state-ok' 'https://evil.example.com/callback')) 400 '(?=.*"error":"invalid_request")(?=.*redirect_uri is invalid for the AWS Sign-In client)'
    if ($badRedirect.location -ne '') { Write-Host 'FAIL foreign-redirect request redirected'; $script:fail++ } else { Write-Host 'PASS foreign-redirect request did not redirect' }

    # Form-encoded refresh exchange rotates the refresh token
    $formBody = 'client_id=' + [uri]::EscapeDataString($clientSame) + '&grant_type=refresh_token&refresh_token=' + [uri]::EscapeDataString($refreshToken)
    $refreshed = Check 'form token refresh returns expiresIn 900' (Req 'POST' '/v1/token' $formBody 'application/x-www-form-urlencoded') 200 '(?=.*"expiresIn":900)(?=.*"refreshToken":")(?=.*"accessKeyId":"ASIA)'
    $rotatedRefresh = ([regex]'"refreshToken":"([^"]+)"').Match($refreshed.body).Groups[1].Value
    if ($rotatedRefresh -eq $refreshToken -or $rotatedRefresh -eq '') { Write-Host 'FAIL refresh token was not rotated'; $script:fail++ } else { Write-Host 'PASS refresh token rotated' }

    # Confirmation page and unsupported grant
    $confirm = Check 'confirmation page shows a verification code' (Req 'GET' ('/v1/sessions/confirmation?code=abc&state=' + $stateValue)) 200 'Verification code'
    $cancel = Check 'confirmation page reports cancellation' (Req 'GET' '/v1/sessions/confirmation?error=access_denied') 400 'The sign-in request was cancelled'
    $unsupported = Check 'unsupported grant is refused' (Req 'POST' '/v1/token' ('{"clientId":"' + $clientSame + '","grantType":"password"}') 'application/json') 400 '(?=.*"error":"unsupported_grant_type")'

    if ($script:fail -ne 0) { Write-Host "FAILURES: $($script:fail)"; exit 1 }
    Write-Host 'ALL PASS'
}
finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
