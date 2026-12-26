$ErrorActionPreference = 'Stop'
$port = 4630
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

    function Expect([string]$name, [bool]$condition, [string]$detail = '') {
        if ($condition) { Write-Host "PASS $name" }
        else { Write-Host "FAIL $name $detail"; $script:fail++ }
    }

    function Has([string]$name, [string]$text, [string]$needle) {
        Expect $name ($text.Contains($needle)) "missing '$needle' in $text"
    }

    function Lacks([string]$name, [string]$text, [string]$needle) {
        Expect $name (-not $text.Contains($needle)) "found '$needle'"
    }

    function Req([string]$method, [string]$path, [string]$body, [int]$want, [string]$contains = '') {
        $headers = @{
            'Authorization' = 'AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/bedrock-agentcore/aws4_request, SignedHeaders=host, Signature=00'
        }
        $params = @{
            Uri = "$base$path"
            Method = $method
            Headers = $headers
            UseBasicParsing = $true
            TimeoutSec = 10
        }
        if ($null -ne $body -and $body -ne '') {
            $params['ContentType'] = 'application/json'
            $params['Body'] = [Text.Encoding]::UTF8.GetBytes($body)
        }
        try {
            $r = Invoke-WebRequest @params
            $got = [int]$r.StatusCode
            $text = AsText $r.Content
        } catch {
            $resp = $_.Exception.Response
            if ($null -eq $resp) { Write-Host "FAIL $method $path transport: $($_.Exception.Message)"; $script:fail++; return '' }
            $got = [int]$resp.StatusCode
            $text = ''
            try {
                $reader = New-Object IO.StreamReader($resp.GetResponseStream())
                $text = $reader.ReadToEnd()
            } catch { }
            if ([string]::IsNullOrEmpty($text) -and $_.ErrorDetails) { $text = [string]$_.ErrorDetails.Message }
        }
        $ok = ($got -eq $want)
        if ($ok -and $contains -ne '' -and $text -notmatch $contains) { $ok = $false }
        if ($ok) { Write-Host "PASS $method $path $got" }
        else { Write-Host "FAIL $method $path want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    function Extract([string]$pattern, [string]$text) {
        return ([regex]$pattern).Match($text).Groups[1].Value
    }

    # ── Workload identities ─────────────────────────────────────────────
    $idCreate = Req 'POST' '/identities/CreateWorkloadIdentity' '{"name":"smoke_identity","allowedResourceOauth2ReturnUrls":["https://example.com/cb"]}' 201
    Has 'identity create name' $idCreate '"name":"smoke_identity"'
    Has 'identity create arn' $idCreate '"workloadIdentityArn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:workload-identity-directory/default/workload-identity/smoke_identity"'
    Has 'identity create urls' $idCreate '"allowedResourceOauth2ReturnUrls":["https://example.com/cb"]'
    Lacks 'identity create omits createdAt' $idCreate '"createdTime"'
    $idDup = Req 'POST' '/identities/CreateWorkloadIdentity' '{"name":"smoke_identity"}' 409 'ConflictException'
    Has 'identity duplicate message' $idDup '"message":"Workload identity already exists: smoke_identity"'
    $idGet = Req 'POST' '/identities/GetWorkloadIdentity' '{"name":"smoke_identity"}' 200
    Expect 'identity get times' (($idGet -match '"createdTime":\d+') -and ($idGet -match '"lastUpdatedTime":\d+')) $idGet
    $idUpdate = Req 'POST' '/identities/UpdateWorkloadIdentity' '{"name":"smoke_identity","allowedResourceOauth2ReturnUrls":["https://new.example/cb"]}' 200
    Has 'identity update url' $idUpdate 'https://new.example/cb'
    $idList = Req 'POST' '/identities/ListWorkloadIdentities' '{"maxResults":10}' 200
    Has 'identity list name' $idList '"name":"smoke_identity"'
    $idBadMax = Req 'POST' '/identities/ListWorkloadIdentities' '{"maxResults":0}' 400 'maxResults must be between 1 and 20'
    $idBadName = Req 'POST' '/identities/CreateWorkloadIdentity' '{"name":"ab"}' 400 'name must match \[A-Za-z0-9_.-\]\{3,255\}'

    # ── API key credential providers: secrets stay hidden (AC-2) ────────
    $apiSecret = 'super-secret-api-key-12345'
    $apiCreate = Req 'POST' '/identities/CreateApiKeyCredentialProvider' ('{"name":"smoke_key","apiKey":"' + $apiSecret + '","apiKeySecretSource":"MANAGED","tags":{"env":"dev"}}') 201
    Has 'api key create arn' $apiCreate '"credentialProviderArn":"arn:aws:acps:us-east-1:000000000000:token-vault/default/apikeycredentialprovider/smoke_key"'
    Has 'api key create secret arn' $apiCreate '"apiKeySecretArn":{"secretArn":"arn:aws:secretsmanager:us-east-1:000000000000:secret:agentcore-smoke_key"}'
    Has 'api key create json key' $apiCreate '"apiKeySecretJsonKey":"apiKey"'
    Lacks 'api key create hides secret' $apiCreate $apiSecret
    Lacks 'api key create omits createdTime' $apiCreate '"createdTime"'
    $apiDup = Req 'POST' '/identities/CreateApiKeyCredentialProvider' '{"name":"smoke_key"}' 409 'ConflictException'
    Has 'api key duplicate message' $apiDup '"message":"API key credential provider already exists: smoke_key"'
    $apiGet = Req 'POST' '/identities/GetApiKeyCredentialProvider' '{"name":"smoke_key"}' 200
    Has 'api key get secret arn' $apiGet '"secretArn":"arn:aws:secretsmanager:us-east-1:000000000000:secret:agentcore-smoke_key"'
    Expect 'api key get times' (($apiGet -match '"createdTime":\d+') -and ($apiGet -match '"lastUpdatedTime":\d+')) $apiGet
    Lacks 'api key get hides secret' $apiGet $apiSecret
    $apiList = Req 'POST' '/identities/ListApiKeyCredentialProviders' '{"maxResults":10}' 200
    Has 'api key list entry' $apiList '"name":"smoke_key"'
    Has 'api key list arn' $apiList '"credentialProviderArn":"arn:aws:acps:us-east-1:000000000000:token-vault/default/apikeycredentialprovider/smoke_key"'
    Lacks 'api key list hides secret' $apiList $apiSecret
    $apiUpdateSecret = 'another-secret-value-67890'
    $apiUpdate = Req 'POST' '/identities/UpdateApiKeyCredentialProvider' ('{"name":"smoke_key","apiKey":"' + $apiUpdateSecret + '","apiKeySecretSource":"EXTERNAL","apiKeySecretConfig":{"secretId":"arn:aws:secretsmanager:us-east-1:000000000000:secret:ext","jsonKey":"token"}}') 200
    Has 'api key update external arn' $apiUpdate '"secretArn":"arn:aws:secretsmanager:us-east-1:000000000000:secret:ext"'
    Has 'api key update json key' $apiUpdate '"apiKeySecretJsonKey":"token"'
    Lacks 'api key update hides new secret' $apiUpdate $apiUpdateSecret
    Lacks 'api key update hides old secret' $apiUpdate $apiSecret
    $apiBadSource = Req 'POST' '/identities/CreateApiKeyCredentialProvider' '{"name":"bad","apiKeySecretSource":"OTHER"}' 400 'apiKeySecretSource must be MANAGED or EXTERNAL'
    $apiBadExternal = Req 'POST' '/identities/CreateApiKeyCredentialProvider' '{"name":"bad","apiKeySecretSource":"EXTERNAL"}' 400 'apiKeySecretConfig with secretId and jsonKey is required for EXTERNAL source'
    $apiDel = Req 'POST' '/identities/DeleteApiKeyCredentialProvider' '{"name":"smoke_key"}' 204
    $apiGone = Req 'POST' '/identities/GetApiKeyCredentialProvider' '{"name":"smoke_key"}' 404 'ResourceNotFoundException'
    Has 'api key not found message' $apiGone '"message":"API key credential provider not found: smoke_key"'

    # ── OAuth2 credential providers: secrets stay hidden (AC-2) ─────────
    $oauthSecret = 'super-secret-oauth-client-value'
    $oauthCreate = Req 'POST' '/identities/CreateOauth2CredentialProvider' ('{"name":"smoke_oauth","credentialProviderVendor":"GoogleOauth2","oauth2ProviderConfigInput":{"googleOauth2ProviderConfig":{"clientId":"client-id-1","clientSecret":"' + $oauthSecret + '"}},"tags":{"env":"dev"}}') 201
    Has 'oauth create arn' $oauthCreate '"credentialProviderArn":"arn:aws:acps:us-east-1:000000000000:token-vault/default/oauth2credentialprovider/smoke_oauth"'
    Has 'oauth create callback' $oauthCreate '"callbackUrl":"https://bedrock-agentcore.us-east-1.amazonaws.com/oauth2/callback"'
    Has 'oauth create secret arn' $oauthCreate '"clientSecretArn":{"secretArn":"arn:aws:secretsmanager:us-east-1:000000000000:secret:agentcore-oauth2-smoke_oauth"}'
    Has 'oauth create output' $oauthCreate '"oauthDiscovery":{"authorizationServerMetadata":{"authorizationEndpoint":"https://google.oauth.local/authorize","issuer":"https://google.oauth.local","tokenEndpoint":"https://google.oauth.local/token"}}'
    Has 'oauth create clientId' $oauthCreate '"clientId":"client-id-1"'
    Has 'oauth create status' $oauthCreate '"status":"READY"'
    Lacks 'oauth create hides secret' $oauthCreate $oauthSecret
    Lacks 'oauth create omits createdTime' $oauthCreate '"createdTime"'
    Lacks 'oauth create omits vendor' $oauthCreate '"credentialProviderVendor"'
    $oauthGet = Req 'POST' '/identities/GetOauth2CredentialProvider' '{"name":"smoke_oauth"}' 200
    Has 'oauth get vendor' $oauthGet '"credentialProviderVendor":"GoogleOauth2"'
    Has 'oauth get secret arn' $oauthGet '"secretArn":"arn:aws:secretsmanager:us-east-1:000000000000:secret:agentcore-oauth2-smoke_oauth"'
    Lacks 'oauth get hides secret' $oauthGet $oauthSecret
    $oauthList = Req 'POST' '/identities/ListOauth2CredentialProviders' '{"maxResults":10}' 200
    Has 'oauth list entry' $oauthList '"name":"smoke_oauth"'
    Has 'oauth list vendor' $oauthList '"credentialProviderVendor":"GoogleOauth2"'
    Lacks 'oauth list hides secret' $oauthList $oauthSecret
    $oauthUpdateSecret = 'new-oauth-secret-value-555'
    $oauthUpdate = Req 'POST' '/identities/UpdateOauth2CredentialProvider' ('{"name":"smoke_oauth","credentialProviderVendor":"GoogleOauth2","oauth2ProviderConfigInput":{"googleOauth2ProviderConfig":{"clientId":"client-id-2","clientSecret":"' + $oauthUpdateSecret + '"}}}') 200
    Has 'oauth update clientId' $oauthUpdate '"clientId":"client-id-2"'
    Lacks 'oauth update hides new secret' $oauthUpdate $oauthUpdateSecret
    Lacks 'oauth update hides old secret' $oauthUpdate $oauthSecret
    $oauthBadVendor = Req 'POST' '/identities/CreateOauth2CredentialProvider' '{"name":"bad","credentialProviderVendor":"UnknownOauth2"}' 400 'credentialProviderVendor is invalid'
    $oauthBadKey = Req 'POST' '/identities/CreateOauth2CredentialProvider' '{"name":"bad","credentialProviderVendor":"GithubOauth2","oauth2ProviderConfigInput":{"googleOauth2ProviderConfig":{"clientId":"x"}}}' 400 'oauth2ProviderConfigInput does not match credentialProviderVendor'
    $oauthBadClient = Req 'POST' '/identities/CreateOauth2CredentialProvider' '{"name":"bad","credentialProviderVendor":"GithubOauth2","oauth2ProviderConfigInput":{"githubOauth2ProviderConfig":{}}}' 400 'clientId must be between 1 and 256 characters'
    $oauthCustomBad = Req 'POST' '/identities/CreateOauth2CredentialProvider' '{"name":"bad","credentialProviderVendor":"CustomOauth2","oauth2ProviderConfigInput":{"customOauth2ProviderConfig":{"oauthDiscovery":{"discoveryUrl":"https://example.com/nope"}}}}' 400 'oauthDiscovery.discoveryUrl is invalid'
    $oauthCustom = Req 'POST' '/identities/CreateOauth2CredentialProvider' '{"name":"smoke_custom","credentialProviderVendor":"CustomOauth2","oauth2ProviderConfigInput":{"customOauth2ProviderConfig":{"oauthDiscovery":{"authorizationServerMetadata":{"issuer":"https://issuer.local","authorizationEndpoint":"https://issuer.local/authorize","tokenEndpoint":"https://issuer.local/token"}},"clientId":"custom-client"}}}' 201
    Has 'oauth custom metadata' $oauthCustom '"issuer":"https://issuer.local"'
    $oauthCustomDel = Req 'POST' '/identities/DeleteOauth2CredentialProvider' '{"name":"smoke_custom"}' 204
    $oauthDel = Req 'POST' '/identities/DeleteOauth2CredentialProvider' '{"name":"smoke_oauth"}' 204
    $oauthGone = Req 'POST' '/identities/GetOauth2CredentialProvider' '{"name":"smoke_oauth"}' 404 'ResourceNotFoundException'

    # ── Harnesses (AC-1) ────────────────────────────────────────────────
    $harnessBody = '{"harnessName":"h1","executionRoleArn":"arn:aws:iam::000000000000:role/agentcore","model":{"bedrockModelConfig":{"modelId":"anthropic.claude-3-sonnet"}},"clientToken":"harness-client-token-1"}'
    $harness = Req 'POST' '/harnesses' $harnessBody 201
    $harnessId = Extract '"harnessId":"([^"]+)"' $harness
    $harnessArn = Extract '"arn":"([^"]+)"' $harness
    if ($harnessId -notmatch '^h1-[A-Za-z0-9]{10}$') { Write-Host "FAIL harness id '$harnessId'"; $script:fail++ }
    Has 'harness create version' $harness '"harnessVersion":"1"'
    Has 'harness create status' $harness '"status":"READY"'
    Has 'harness default apiFormat' $harness '"apiFormat":"converse_stream"'
    Has 'harness default systemPrompt' $harness '"systemPrompt":[]'
    Has 'harness default truncation' $harness '"truncation":{"config":{"slidingWindow":{"messagesCount":150}},"strategy":"sliding_window"}'
    Has 'harness runtime name' $harness '"agentRuntimeName":"harness_h1"'
    Has 'harness runtime lifecycle' $harness '"lifecycleConfiguration":{"idleRuntimeSessionTimeout":900,"maxLifetime":28800}'
    Has 'harness runtime network' $harness '"networkConfiguration":{"networkMode":"PUBLIC"}'
    $harnessRuntimeId = Extract '"agentRuntimeId":"([^"]+)"' $harness
    $harnessReplay = Req 'POST' '/harnesses/' $harnessBody 201
    Has 'harness clientToken replay' $harnessReplay ('"harnessId":"' + $harnessId + '"')
    $harnessDup = Req 'POST' '/harnesses' '{"harnessName":"h1","executionRoleArn":"arn:aws:iam::000000000000:role/agentcore"}' 409 'ConflictException'
    Has 'harness duplicate message' $harnessDup '"message":"A harness named h1 already exists."'
    $harnessPatch = Req 'PATCH' "/harnesses/$harnessId" '{"maxTokens":256,"memory":{"optionalValue":{"arn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:memory/m1"}},"environment":{"agentCoreRuntimeEnvironment":{"lifecycleConfiguration":{"idleRuntimeSessionTimeout":300}}}}' 200
    Has 'harness patch version 2' $harnessPatch '"harnessVersion":"2"'
    Has 'harness patch maxTokens' $harnessPatch '"maxTokens":256'
    Has 'harness patch memory' $harnessPatch '"memory":{"arn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:memory/m1"}'
    Has 'harness patch env idle' $harnessPatch '"idleRuntimeSessionTimeout":300'
    Has 'harness patch keeps runtime id' $harnessPatch ('"agentRuntimeId":"' + $harnessRuntimeId + '"')
    $harnessV1 = Req 'GET' "/harnesses/${harnessId}?harnessVersion=1" '' 200
    Has 'harness v1 has no maxTokens' $harnessV1 '"harnessVersion":"1"'
    Lacks 'harness v1 unchanged' $harnessV1 '"maxTokens"'
    $harnessCurrent = Req 'GET' "/harnesses/$harnessId" '' 200
    Has 'harness current v2' $harnessCurrent '"harnessVersion":"2"'
    $harnessCurrentSlash = Req 'GET' "/harnesses/$harnessId/" '' 200
    Has 'harness current slash' $harnessCurrentSlash '"harnessVersion":"2"'
    $harnessList = Req 'GET' '/harnesses' '' 200
    Has 'harness list entry' $harnessList ('"harnessId":"' + $harnessId + '"')
    Has 'harness list version' $harnessList '"harnessVersion":"2"'
    $harnessListSlash = Req 'GET' '/harnesses/' '' 200
    Has 'harness list slash' $harnessListSlash ('"harnessId":"' + $harnessId + '"')
    $harnessVersions = Req 'GET' "/harnesses/$harnessId/versions" '' 200
    Expect 'harness versions order' ($harnessVersions.Contains('"harnessVersion":"2"') -and $harnessVersions.Contains('"harnessVersion":"1"') -and ($harnessVersions.IndexOf('"harnessVersion":"2"') -lt $harnessVersions.IndexOf('"harnessVersion":"1"'))) $harnessVersions
    $harnessBadName = Req 'POST' '/harnesses' '{"harnessName":"1bad","executionRoleArn":"arn:aws:iam::000000000000:role/agentcore"}' 400 'harnessName must start with a letter and contain up to 40 letters, digits and underscores'
    $harnessBadRole = Req 'POST' '/harnesses' '{"harnessName":"h2","executionRoleArn":"bad"}' 400 'executionRoleArn must be the ARN of an IAM role'
    $harnessBadBody = Req 'POST' '/harnesses' '[1,2]' 400 'Request body must be a JSON object'
    $harnessMissingVersion = Req 'GET' "/harnesses/${harnessId}?harnessVersion=9" '' 404 'ResourceNotFoundException'
    $harnessDelete = Req 'DELETE' "/harnesses/$harnessId" '' 200
    Has 'harness delete status' $harnessDelete '"status":"DELETING"'
    $harnessGone = Req 'GET' "/harnesses/$harnessId/" '' 404 'ResourceNotFoundException'

    # ── Memories (AC-3) ─────────────────────────────────────────────────
    $memory = Req 'POST' '/memories/create' '{"name":"My Memory!","eventExpiryDuration":30,"description":"original","tags":{"team":"core"}}' 202
    $memoryId = Extract '"id":"([^"]+)"' $memory
    $memoryArn = Extract '"arn":"([^"]+)"' $memory
    if ($memoryId -notmatch '^MyMemory-[A-Za-z0-9]{10}$') { Write-Host "FAIL memory id '$memoryId'"; $script:fail++ }
    Has 'memory active' $memory '"status":"ACTIVE"'
    Has 'memory expiry' $memory '"eventExpiryDuration":30'
    Has 'memory description' $memory '"description":"original"'
    Has 'memory id' $memory ('"id":"' + $memoryId + '"')
    Expect 'memory epoch timestamps' (($memory -match '"createdAt":\d+') -and ($memory -match '"updatedAt":\d+')) $memory
    $memoryBadUpdate = Req 'PUT' "/memories/$memoryId/update" '{"eventExpiryDuration":400,"description":"changed"}' 400 'eventExpiryDuration must be between 3 and 365'
    $memoryUnchanged = Req 'GET' "/memories/$memoryId/details" '' 200
    Has 'memory refused update keeps description' $memoryUnchanged '"description":"original"'
    Has 'memory refused update keeps expiry' $memoryUnchanged '"eventExpiryDuration":30'
    $memoryUpdate = Req 'PUT' "/memories/$memoryId/update" '{"eventExpiryDuration":90,"description":"updated"}' 202
    Has 'memory update description' $memoryUpdate '"description":"updated"'
    Has 'memory update expiry' $memoryUpdate '"eventExpiryDuration":90'
    $memoryGet = Req 'GET' "/memories/$memoryId/details" '' 200
    Has 'memory get name' $memoryGet '"name":"My Memory!"'
    $memoryList = Req 'POST' '/memories/' '{"maxResults":10}' 200
    Has 'memory list entry' $memoryList ('"id":"' + $memoryId + '"')
    $memoryListNoSlash = Req 'POST' '/memories' '{"maxResults":10}' 200
    Has 'memory list no slash' $memoryListNoSlash ('"id":"' + $memoryId + '"')
    $memoryBadMissingExpiry = Req 'POST' '/memories/create' '{"name":"m"}' 400 'eventExpiryDuration is required'
    $memoryBadMissingName = Req 'POST' '/memories/create' '{"eventExpiryDuration":30}' 400 'name is required'
    $memoryBadExpiry = Req 'POST' '/memories/create' '{"name":"m","eventExpiryDuration":2}' 400 'eventExpiryDuration must be between 3 and 365'
    # Tags on memory via the signed tag route.
    $memTags0 = Req 'GET' "/tags/$memoryArn" '' 200
    Has 'memory initial tag' $memTags0 '"team":"core"'
    $memTag = Req 'POST' "/tags/$memoryArn" '{"tags":{"env":"dev"}}' 204
    $memTags1 = Req 'GET' "/tags/$memoryArn" '' 200
    Has 'memory tag added' $memTags1 '"env":"dev"'
    $memUntag = Req 'DELETE' "/tags/${memoryArn}?tagKeys=env" '' 204
    $memTags2 = Req 'GET' "/tags/$memoryArn" '' 200
    Lacks 'memory tag removed' $memTags2 '"env"'
    $memoryDelete = Req 'DELETE' "/memories/${memoryId}/delete?clientToken=mem-del-token" '' 202
    Has 'memory delete status' $memoryDelete '"status":"DELETING"'
    $memoryDeleteReplay = Req 'DELETE' "/memories/${memoryId}/delete?clientToken=mem-del-token" '' 202
    Has 'memory delete replay' $memoryDeleteReplay ('"memoryId":"' + $memoryId + '"')
    $memoryGone = Req 'GET' "/memories/$memoryId/details" '' 404 'ResourceNotFoundException'
    Has 'memory not found message' $memoryGone ('"message":"Memory not found: ' + $memoryId + '"')

    # ── Tools: browsers, code interpreters, browser profiles (AC-4) ─────
    $sysBrowser = Req 'GET' '/browsers/aws.browser.v1' '' 200
    Has 'system browser arn' $sysBrowser '"browserArn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:browser/aws.browser.v1"'
    Has 'system browser network' $sysBrowser '"networkConfiguration":{"networkMode":"PUBLIC"}'
    $sysBrowserDel = Req 'DELETE' '/browsers/aws.browser.v1' '' 400 'ValidationException'
    Has 'system browser delete message' $sysBrowserDel '"message":"System browser cannot be deleted"'
    $sysInterp = Req 'GET' '/code-interpreters/aws.codeinterpreter.v1' '' 200
    Has 'system interpreter arn' $sysInterp '"codeInterpreterArn":"arn:aws:bedrock-agentcore:us-east-1:aws:code-interpreter/aws.codeinterpreter.v1"'
    Has 'system interpreter network' $sysInterp '"networkConfiguration":{"networkMode":"SANDBOX"}'
    $sysInterpDel = Req 'DELETE' '/code-interpreters/aws.codeinterpreter.v1' '' 400 'ValidationException'
    Has 'system interpreter delete message' $sysInterpDel '"message":"System code interpreter cannot be deleted"'
    $token33 = 'client-token-123456789012345678901234'
    $browser = Req 'PUT' '/browsers' ('{"name":"smoke_browser","description":"smoke","networkConfiguration":{"networkMode":"PUBLIC"},"tags":{"env":"dev"},"clientToken":"' + $token33 + '"}') 202
    $browserId = Extract '"browserId":"([^"]+)"' $browser
    if ($browserId -notmatch '^smoke_browser-[A-Za-z0-9]{10}$') { Write-Host "FAIL browser id '$browserId'"; $script:fail++ }
    Has 'browser create arn' $browser ('"browserArn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:browser-custom/' + $browserId + '"')
    Has 'browser create status' $browser '"status":"READY"'
    $browserReplay = Req 'PUT' '/browsers' ('{"name":"smoke_browser","description":"smoke","networkConfiguration":{"networkMode":"PUBLIC"},"tags":{"env":"dev"},"clientToken":"' + $token33 + '"}') 202
    Has 'browser clientToken replay' $browserReplay ('"browserId":"' + $browserId + '"')
    $browserDup = Req 'PUT' '/browsers' '{"name":"smoke_browser","networkConfiguration":{"networkMode":"PUBLIC"}}' 409 'ConflictException'
    Has 'browser duplicate message' $browserDup '"message":"Browser already exists: smoke_browser"'
    $browserBadMode = Req 'PUT' '/browsers' '{"name":"b","networkConfiguration":{"networkMode":"SANDBOX"}}' 400 'networkMode must be PUBLIC or VPC'
    $browserBadVpc = Req 'PUT' '/browsers' '{"name":"b","networkConfiguration":{"networkMode":"VPC"}}' 400 'vpcConfig is required when networkMode is VPC'
    $browserBadRole = Req 'PUT' '/browsers' '{"name":"b","networkConfiguration":{"networkMode":"PUBLIC"},"executionRoleArn":"bad"}' 400 'executionRoleArn is invalid'
    $browserGet = Req 'GET' "/browsers/$browserId" '' 200
    Has 'browser get arn' $browserGet ('"browserArn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:browser-custom/' + $browserId + '"')
    Lacks 'browser get hides clientToken' $browserGet '"clientToken"'
    Lacks 'browser get hides tags' $browserGet '"tags"'
    $browserList = Req 'POST' '/browsers' '{}' 200
    Has 'browser list system' $browserList '"browserId":"aws.browser.v1"'
    Has 'browser list custom' $browserList ('"browserId":"' + $browserId + '"')
    $browserListSys = Req 'POST' '/browsers?type=SYSTEM' '{}' 200
    Lacks 'browser list system only' $browserListSys ('"browserId":"' + $browserId + '"')
    $browserListBad = Req 'POST' '/browsers?type=OTHER' '{}' 400 'type must be SYSTEM or CUSTOM'
    $browserDelete = Req 'DELETE' "/browsers/${browserId}?clientToken=$token33" '' 202
    Has 'browser delete status' $browserDelete '"status":"DELETING"'
    $browserDeleteReplay = Req 'DELETE' "/browsers/${browserId}?clientToken=$token33" '' 202
    Has 'browser delete replay' $browserDeleteReplay ('"browserId":"' + $browserId + '"')
    $browserGone = Req 'GET' "/browsers/$browserId" '' 404 'ResourceNotFoundException'
    Has 'browser not found message' $browserGone ('"message":"Browser not found: ' + $browserId + '"')

    $interp = Req 'PUT' '/code-interpreters' '{"name":"smoke_ci","networkConfiguration":{"networkMode":"SANDBOX"}}' 202
    $interpId = Extract '"codeInterpreterId":"([^"]+)"' $interp
    if ($interpId -notmatch '^smoke_ci-[A-Za-z0-9]{10}$') { Write-Host "FAIL interpreter id '$interpId'"; $script:fail++ }
    Has 'interpreter create arn' $interp ('"codeInterpreterArn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:code-interpreter-custom/' + $interpId + '"')
    $interpDup = Req 'PUT' '/code-interpreters' '{"name":"smoke_ci","networkConfiguration":{"networkMode":"SANDBOX"}}' 409 'ConflictException'
    Has 'interpreter duplicate message' $interpDup '"message":"Code interpreter already exists: smoke_ci"'
    $interpBadMode = Req 'PUT' '/code-interpreters' '{"name":"ci2","networkConfiguration":{"networkMode":"PRIVATE"}}' 400 'networkMode must be PUBLIC, SANDBOX, or VPC'
    $interpGet = Req 'GET' "/code-interpreters/$interpId" '' 200
    Has 'interpreter get name' $interpGet '"name":"smoke_ci"'
    $interpList = Req 'POST' '/code-interpreters' '{}' 200
    Has 'interpreter list system' $interpList '"codeInterpreterId":"aws.codeinterpreter.v1"'
    Has 'interpreter list custom' $interpList ('"codeInterpreterId":"' + $interpId + '"')
    $interpDelete = Req 'DELETE' "/code-interpreters/$interpId" '' 202
    Has 'interpreter delete status' $interpDelete '"status":"DELETING"'
    $interpGone = Req 'GET' "/code-interpreters/$interpId" '' 404 'ResourceNotFoundException'
    Has 'interpreter not found message' $interpGone ('"message":"Code interpreter not found: ' + $interpId + '"')

    $profile = Req 'PUT' '/browser-profiles' '{"name":"smoke_profile","description":"profile","tags":{"env":"dev"}}' 200
    $profileId = Extract '"profileId":"([^"]+)"' $profile
    if ($profileId -notmatch '^smoke_profile-[A-Za-z0-9]{10}$') { Write-Host "FAIL profile id '$profileId'"; $script:fail++ }
    Has 'profile create arn' $profile ('"profileArn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:browser-profile/' + $profileId + '"')
    Has 'profile create status' $profile '"status":"READY"'
    $profileDup = Req 'PUT' '/browser-profiles' '{"name":"smoke_profile"}' 409 'ConflictException'
    Has 'profile duplicate message' $profileDup '"message":"Browser profile already exists: smoke_profile"'
    $profileGet = Req 'GET' "/browser-profiles/$profileId" '' 200
    Has 'profile get name' $profileGet '"name":"smoke_profile"'
    $profileList = Req 'POST' '/browser-profiles?maxResults=10' '{"name":"smoke_profile"}' 200
    Has 'profile list entry' $profileList ('"profileId":"' + $profileId + '"')
    $profileListOther = Req 'POST' '/browser-profiles' '{"name":"other_name"}' 200
    Lacks 'profile list filters name' $profileListOther ('"profileId":"' + $profileId + '"')
    $profileBadBody = Req 'POST' '/browser-profiles' '[1]' 400 'request body must be a JSON object'
    $profileDelete = Req 'DELETE' "/browser-profiles/$profileId" '' 200
    Has 'profile delete status' $profileDelete '"status":"DELETING"'
    $profileGone = Req 'GET' "/browser-profiles/$profileId" '' 404 'ResourceNotFoundException'
    Has 'profile not found message' $profileGone ('"message":"Browser profile not found: ' + $profileId + '"')

    # ── Resource policy (AC-5) ──────────────────────────────────────────
    $runtimeBody = '{"agentRuntimeName":"policy_agent","agentRuntimeArtifact":{"containerConfiguration":{"containerUri":"repo/agent:latest"}},"networkConfiguration":{"networkMode":"PUBLIC"},"roleArn":"arn:aws:iam::000000000000:role/agentcore"}'
    $runtime = Req 'PUT' '/runtimes/' $runtimeBody 202
    $runtimeArn = Extract '"agentRuntimeArn":"([^"]+)"' $runtime
    $policyText = '{\"Version\":\"2012-10-17\",\"Statement\":[]}'
    $policyPutBody = '{"policy":"{\"Version\":\"2012-10-17\",\"Statement\":[]}"}'
    $policyPut = Req 'PUT' "/resourcepolicy/$runtimeArn" $policyPutBody 201
    Has 'policy put value' $policyPut '{"policy":"{\"Version\":\"2012-10-17\",\"Statement\":[]}"}'
    $policyGet = Req 'GET' "/resourcepolicy/$runtimeArn" '' 200
    Has 'policy get value' $policyGet '{"policy":"{\"Version\":\"2012-10-17\",\"Statement\":[]}"}'
    $policyMissing = Req 'PUT' "/resourcepolicy/$runtimeArn" '{}' 400 'policy is required'
    $policyDelete = Req 'DELETE' "/resourcepolicy/$runtimeArn" '' 204
    $policyGone = Req 'GET' "/resourcepolicy/$runtimeArn" '' 404 'ResourceNotFoundException'
    Has 'policy not found message' $policyGone ('"message":"Resource policy not found for: ' + $runtimeArn + '"')

    # ── Harness tags through the signed route ───────────────────────────
    $tagHarness = Req 'POST' '/harnesses' '{"harnessName":"tagh","executionRoleArn":"arn:aws:iam::000000000000:role/agentcore"}' 201
    $tagHarnessId = Extract '"harnessId":"([^"]+)"' $tagHarness
    $tagHarnessArn = Extract '"arn":"([^"]+)"' $tagHarness
    $harnessTag = Req 'POST' "/tags/$tagHarnessArn" '{"tags":{"team":"core"}}' 204
    $harnessTags = Req 'GET' "/tags/$tagHarnessArn" '' 200
    Has 'harness tag added' $harnessTags '"team":"core"'
    $harnessUntag = Req 'DELETE' "/tags/${tagHarnessArn}?tagKeys=team" '' 204
    $harnessTags2 = Req 'GET' "/tags/$tagHarnessArn" '' 200
    Lacks 'harness tag removed' $harnessTags2 '"team"'

    # Foreign ARN on memory tag is 404 without existence disclosure.
    $foreignMemory = 'arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/ghost'
    $foreignTags = Req 'GET' "/tags/$foreignMemory" '' 404 'ResourceNotFoundException'
    Has 'foreign memory tag 404' $foreignTags ('"message":"AgentCore resource not found: ' + $foreignMemory + '"')

    if ($script:fail -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "$($script:fail) FAILURES" }
} finally {
    if ($null -ne $proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
}
