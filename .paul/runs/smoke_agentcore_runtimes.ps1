$ErrorActionPreference = 'Stop'
$port = 4628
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
    $script:lastHeaders = $null

    function AsText($content) {
        if ($content -is [byte[]]) { return [Text.Encoding]::UTF8.GetString($content) }
        if ($null -eq $content) { return '' }
        return [string]$content
    }

    function Expect([string]$name, [bool]$condition, [string]$detail = '') {
        if ($condition) { Write-Host "PASS $name" }
        else { Write-Host "FAIL $name $detail"; $script:fail++ }
    }

    function Req([string]$method, [string]$path, [string]$body, [int]$want, [string]$contains = '', [string]$region = 'us-east-1') {
        $headers = @{
            'Authorization' = "AWS4-HMAC-SHA256 Credential=AKID/20260101/$region/bedrock-agentcore/aws4_request, SignedHeaders=host, Signature=00"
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
            $script:lastHeaders = $r.Headers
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
            $script:lastHeaders = $resp.Headers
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

    function Look([string]$name, [string]$pattern, [string]$text) {
        Expect $name ($text -match $pattern) $text
    }

    $artifact = '"agentRuntimeArtifact":{"containerConfiguration":{"containerUri":"123456789012.dkr.ecr.us-east-1.amazonaws.com/agent:latest"}}'
    $network = '"networkConfiguration":{"networkMode":"PUBLIC"}'
    $role = '"roleArn":"arn:aws:iam::000000000000:role/agentcore"'

    # Runtimes: create with trailing slash.
    $createBody = '{' + '"agentRuntimeName":"smoke_agent",' + $artifact + ',' + $network + ',' + $role + ',"description":"v1","environmentVariables":{"STAGE":"dev"},"tags":{"team":"agents"}}'
    $created = Req 'PUT' '/runtimes/' $createBody 202 '(?=[\s\S]*"status":"READY")(?=[\s\S]*"agentRuntimeVersion":"1")(?=[\s\S]*"agentRuntimeId":"smoke_agent-[A-Za-z0-9]{10}")(?=[\s\S]*"agentRuntimeArn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:runtime/smoke_agent-[A-Za-z0-9]{10}")(?=[\s\S]*"workloadIdentityDetails":\{"workloadIdentityArn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:workload-identity-directory/default/workload-identity/smoke_agent-[A-Za-z0-9]{10}"\})'
    $rtId = Extract '"agentRuntimeId":"([^"]+)"' $created
    $rtArn = Extract '"agentRuntimeArn":"([^"]+)"' $created
    if ($rtId -notmatch '^smoke_agent-[A-Za-z0-9]{10}$') { Write-Host "FAIL runtime id '$rtId'"; $script:fail++ }
    if ($rtArn -ne "arn:aws:bedrock-agentcore:us-east-1:000000000000:runtime/$rtId") { Write-Host "FAIL runtime arn '$rtArn'"; $script:fail++ }

    # Create without trailing slash.
    $noSlashBody = '{' + '"agentRuntimeName":"noslash_agent",' + $artifact + ',' + $network + ',' + $role + ',"description":"one"}'
    $createdNoSlash = Req 'PUT' '/runtimes' $noSlashBody 202 '(?=[\s\S]*"status":"READY")(?=[\s\S]*"agentRuntimeArn":"arn:aws:bedrock-agentcore:)'
    Expect 'create without trailing slash' ($createdNoSlash -match '"agentRuntimeId":"noslash_agent-') $createdNoSlash
    $secondId = Extract '"agentRuntimeId":"([^"]+)"' $createdNoSlash
    # That response has no agentRuntimeName field; ensure it created something distinct.
    $secondListed = Req 'POST' '/runtimes/' '{}' 200 '(?=[\s\S]*"agentRuntimeName":"noslash_agent")'
    Expect 'second runtime listed' ($secondListed -match [regex]::Escape($secondId)) $secondListed

    # AC-1: two updates publish immutable versions and the DEFAULT endpoint exists.
    $updateBody = '{' + $artifact + ',' + $network + ',' + $role + ',"description":"v2"}'
    $v2 = Req 'PUT' "/runtimes/$rtId/" $updateBody 202 '(?=[\s\S]*"agentRuntimeVersion":"2")(?=[\s\S]*"status":"READY")(?=[\s\S]*"workloadIdentityDetails")'
    $updateNoSlash = '{' + $artifact + ',' + $network + ',' + $role + ',"description":"v3"}'
    $v3 = Req 'PUT' "/runtimes/$rtId" $updateNoSlash 202 '(?=[\s\S]*"agentRuntimeVersion":"3")(?=[\s\S]*"status":"READY")'
    $versions = Req 'POST' "/runtimes/$rtId/versions/" '{}' 200 '(?=[\s\S]*"agentRuntimeVersion":"1")(?=[\s\S]*"agentRuntimeVersion":"2")(?=[\s\S]*"agentRuntimeVersion":"3")(?=[\s\S]*"description":"v1")(?=[\s\S]*"description":"v2")(?=[\s\S]*"description":"v3")'
    $defaults = Req 'POST' "/runtimes/$rtId/runtime-endpoints/" '{}' 200 '(?=[\s\S]*"endpointName":"DEFAULT")(?=[\s\S]*"status":"READY")'
    Expect 'DEFAULT endpoint exists' ($defaults -match '"endpointName":"DEFAULT"') $defaults

    # Version listing paging and maxResults validation.
    $paged = Req 'POST' "/runtimes/$rtId/versions/?maxResults=2" '{}' 200 '(?=[\s\S]*"nextToken":")'
    $token = Extract '"nextToken":"([^"]+)"' $paged
    $page2 = Req 'POST' "/runtimes/$rtId/versions/?maxResults=2&nextToken=$token" '{}' 200 '(?=[\s\S]*"agentRuntimeVersion":"3")'
    Expect 'second versions page has one entry' ($page2 -notmatch '"nextToken"') $page2
    $badMax = Req 'POST' "/runtimes/$rtId/versions/?maxResults=0" '{}' 400 '(?=[\s\S]*"message":"maxResults must be between 1 and 100")'
    $badToken = Req 'POST' "/runtimes/$rtId/versions/?nextToken=!!!" '{}' 400 '(?=[\s\S]*"message":"Invalid nextToken\.")'

    # Earlier snapshots still answer their original contents.
    $getV1 = Req 'GET' "/runtimes/$rtId/?version=1" '' 200 '(?=[\s\S]*"agentRuntimeVersion":"1")(?=[\s\S]*"description":"v1")(?=[\s\S]*"environmentVariables":\{"STAGE":"dev"\})'
    $getV2 = Req 'GET' "/runtimes/${rtId}?version=2" '' 200 '(?=[\s\S]*"agentRuntimeVersion":"2")(?=[\s\S]*"description":"v2")'
    $getLatest = Req 'GET' "/runtimes/$rtId/" '' 200 '(?=[\s\S]*"agentRuntimeVersion":"3")(?=[\s\S]*"description":"v3")(?=[\s\S]*"agentRuntimeName":"smoke_agent")'
    $missingVersion = Req 'GET' "/runtimes/$rtId/?version=9" '' 404 '(?=[\s\S]*"__type":"ResourceNotFoundException")(?=[\s\S]*"message":"AgentCore runtime version not found: 9")'
    $missingRuntime = Req 'GET' '/runtimes/missing/' '' 404 '(?=[\s\S]*"__type":"ResourceNotFoundException")(?=[\s\S]*"message":"AgentCore runtime not found: missing")'

    # Runtime validation.
    $badName = Req 'PUT' '/runtimes/' ('{' + '"agentRuntimeName":"1bad",' + $artifact + ',' + $network + ',' + $role + '}') 400 '(?=[\s\S]*"message":"agentRuntimeName must match \[a-zA-Z\]\[a-zA-Z0-9_\]\{0,47\}")'
    $noArtifact = Req 'PUT' '/runtimes/' ('{' + '"agentRuntimeName":"good",' + $network + ',' + $role + '}') 400 '(?=[\s\S]*"message":"agentRuntimeArtifact is required")'
    $badNetwork = Req 'PUT' '/runtimes/' ('{' + '"agentRuntimeName":"good",' + $artifact + ',"networkConfiguration":{"networkMode":"LOCAL"},' + $role + '}') 400 '(?=[\s\S]*"message":"1 validation error detected: Value ''LOCAL'' at ''networkConfiguration.networkMode'' failed to satisfy constraint: Member must satisfy enum value set: \[PUBLIC, VPC\]")'

    # AC-2: endpoints create, update, delete, 404 after delete.
    $epBody = '{"name":"live","agentRuntimeVersion":"2","description":"first","clientToken":"ep-token-1","tags":{"env":"dev"}}'
    $probe1 = '(?=[\s\S]*"endpointName":"live")(?=[\s\S]*"targetVersion":"2")(?=[\s\S]*"status":"READY")(?=[\s\S]*"agentRuntimeEndpointArn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:runtime/' + $rtId + '/runtime-endpoint/live")'
    $ep = Req 'PUT' "/runtimes/$rtId/runtime-endpoints/" $epBody 202 $probe1
    $epArn = Extract '"agentRuntimeEndpointArn":"([^"]+)"' $ep
    Expect 'endpoint create omits full fields' ($ep -notmatch '"liveVersion"') $ep
    # Replay with the same clientToken returns the endpoint without conflict.
    $epReplay = Req 'PUT' "/runtimes/$rtId/runtime-endpoints" $epBody 202 '(?=[\s\S]*"endpointName":"live")(?=[\s\S]*"targetVersion":"2")'
    $epDup = Req 'PUT' "/runtimes/$rtId/runtime-endpoints/" '{"name":"live"}' 409 '(?=[\s\S]*"__type":"ConflictException")(?=[\s\S]*"message":"AgentCore runtime endpoint already exists: live")'
    $epBadName = Req 'PUT' "/runtimes/$rtId/runtime-endpoints/" '{"name":"9bad"}' 400 '(?=[\s\S]*"message":"endpoint name must match \[a-zA-Z\]\[a-zA-Z0-9_\]\{0,47\}")'
    $epBadVersion = Req 'PUT' "/runtimes/$rtId/runtime-endpoints/" '{"name":"other","agentRuntimeVersion":"9"}' 400 '(?=[\s\S]*"message":"AgentCore runtime has no version 9")'
    $epBadTags = Req 'PUT' "/runtimes/$rtId/runtime-endpoints/" '{"name":"other","tags":{"k":1}}' 400 '(?=[\s\S]*"message":"tag value must be a string")'
    # Pin an endpoint to version 1.
    $pin = Req 'PUT' "/runtimes/$rtId/runtime-endpoints/" '{"name":"pin1","agentRuntimeVersion":"1"}' 202 '(?=[\s\S]*"endpointName":"pin1")(?=[\s\S]*"targetVersion":"1")'
    $pinArn = Extract '"agentRuntimeEndpointArn":"([^"]+)"' $pin
    $epGet = Req 'GET' "/runtimes/$rtId/runtime-endpoints/live/" '' 200 '(?=[\s\S]*"id":"[0-9a-f-]{36}")(?=[\s\S]*"name":"live")(?=[\s\S]*"liveVersion":"2")(?=[\s\S]*"description":"first")(?=[\s\S]*"createdAt":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")(?=[\s\S]*"lastUpdatedAt":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")'
    $epGetNoSlash = Req 'GET' "/runtimes/$rtId/runtime-endpoints/live" '' 200 '(?=[\s\S]*"endpointName":"live")(?=[\s\S]*"liveVersion":"2")'
    $epUpdate = Req 'PUT' "/runtimes/$rtId/runtime-endpoints/live/" '{"agentRuntimeVersion":"3","description":"second"}' 202 '(?=[\s\S]*"endpointName":"live")(?=[\s\S]*"targetVersion":"3")(?=[\s\S]*"liveVersion":"3")(?=[\s\S]*"description":"second")'
    $epList = Req 'POST' "/runtimes/$rtId/runtime-endpoints/" '{}' 200 '(?=[\s\S]*"endpointName":"DEFAULT")(?=[\s\S]*"endpointName":"live")(?=[\s\S]*"endpointName":"pin1")'
    $pinnedGet = Req 'GET' "/runtimes/$rtId/runtime-endpoints/pin1/" '' 200 '(?=[\s\S]*"targetVersion":"1")(?=[\s\S]*"liveVersion":"1")'
    $probe2 = '(?=[\s\S]*"agentRuntimeId":"' + $rtId + '")(?=[\s\S]*"endpointName":"live")(?=[\s\S]*"status":"DELETING")'
    $epDelete = Req 'DELETE' "/runtimes/$rtId/runtime-endpoints/live/?clientToken=del-1" '' 202 $probe2
    $epGone = Req 'GET' "/runtimes/$rtId/runtime-endpoints/live/" '' 404 '(?=[\s\S]*"__type":"ResourceNotFoundException")(?=[\s\S]*"message":"AgentCore runtime endpoint not found: live")'
    $epDeleteReplay = Req 'DELETE' "/runtimes/$rtId/runtime-endpoints/live?clientToken=del-1" '' 202 '(?=[\s\S]*"endpointName":"live")(?=[\s\S]*"status":"DELETING")'

    # AC-3: gateway validation then lifecycle.
    $gwMissingAuth = Req 'POST' '/gateways/' '{"name":"gw","roleArn":"arn:aws:iam::000000000000:role/x"}' 400 '(?=[\s\S]*"__type":"ValidationException")(?=[\s\S]*"message":"authorizerType is required")'
    $gwMissingName = Req 'POST' '/gateways/' '{"authorizerType":"AWS_IAM","roleArn":"arn:aws:iam::000000000000:role/x"}' 400 '(?=[\s\S]*"message":"name is required")'
    $gwMissingRole = Req 'POST' '/gateways/' '{"name":"gw","authorizerType":"AWS_IAM"}' 400 '(?=[\s\S]*"message":"roleArn is required")'
    $gwBody = '{"name":"Orders Gateway","authorizerType":"AWS_IAM","roleArn":"arn:aws:iam::000000000000:role/agentcore","description":"first","tags":{"env":"dev"}}'
    $gw = Req 'POST' '/gateways/' $gwBody 202 '(?=[\s\S]*"gatewayId":"ordersgateway-[a-z0-9]{10}")(?=[\s\S]*"gatewayUrl":"https://ordersgateway-[a-z0-9]{10}\.gateway\.bedrock-agentcore\.us-east-1\.amazonaws\.com")(?=[\s\S]*"gatewayArn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:gateway/ordersgateway-[a-z0-9]{10}")(?=[\s\S]*"status":"READY")(?=[\s\S]*"statusReasons":\[\])(?=[\s\S]*"workloadIdentityDetails":\{"workloadIdentityArn":"arn:aws:bedrock-agentcore:us-east-1:000000000000:workload-identity-directory/default/workload-identity/ordersgateway-[a-z0-9]{10}"\})'
    $gwId = Extract '"gatewayId":"([^"]+)"' $gw
    $gwArn = Extract '"gatewayArn":"([^"]+)"' $gw
    if ($gwArn -ne "arn:aws:bedrock-agentcore:us-east-1:000000000000:gateway/$gwId") { Write-Host "FAIL gateway arn '$gwArn'"; $script:fail++ }
    $gwGet = Req 'GET' "/gateways/$gwId/" '' 200 '(?=[\s\S]*"name":"Orders Gateway")(?=[\s\S]*"roleArn":"arn:aws:iam::000000000000:role/agentcore")(?=[\s\S]*"authorizerType":"AWS_IAM")(?=[\s\S]*"protocolType":"MCP")(?=[\s\S]*"description":"first")(?=[\s\S]*"createdAt":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")(?=[\s\S]*"updatedAt":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")'
    $probe3 = '(?=[\s\S]*"gatewayId":"' + $gwId + '")(?=[\s\S]*"name":"Orders Gateway")'
    $gwGetNoSlash = Req 'GET' "/gateways/$gwId" '' 200 $probe3
    $probe4 = '(?=[\s\S]*"gatewayId":"' + $gwId + '")(?=[\s\S]*"status":"READY")(?=[\s\S]*"statusReasons":\[\])'
    $gwUpdate = Req 'PUT' "/gateways/$gwId/" '{"name":"Orders Gateway 2","description":"second"}' 202 $probe4
    Expect 'gateway update returns short node' ($gwUpdate -notmatch '"name"') $gwUpdate
    $gwGetUpdated = Req 'GET' "/gateways/$gwId/" '' 200 '(?=[\s\S]*"name":"Orders Gateway 2")(?=[\s\S]*"description":"second")'
    $probe5 = '(?=[\s\S]*"items":\[\{"authorizerType":"AWS_IAM","createdAt":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z","gatewayId":"' + $gwId + '","name":"Orders Gateway 2","protocolType":"MCP","status":"READY","updatedAt":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"\}\])'
    $gwList = Req 'GET' '/gateways/' '' 200 $probe5
    $probe6 = '(?=[\s\S]*"gatewayId":"' + $gwId + '")'
    $gwListNoSlash = Req 'GET' '/gateways' '' 200 $probe6

    # AC-4: targets lifecycle.
    $targetBody = '{"name":"orders","description":"first","targetConfiguration":{"mcp":{"lambda":{"lambdaArn":"arn:aws:lambda:us-east-1:000000000000:function:orders"}}}}'
    $probe7 = '(?=[\s\S]*"targetId":"[A-Za-z0-9]{10}")(?=[\s\S]*"gatewayArn":"' + $gwArn + '")(?=[\s\S]*"status":"READY")(?=[\s\S]*"protocolType":"MCP")(?=[\s\S]*"statusReasons":\[\])'
    $target = Req 'POST' "/gateways/$gwId/targets/" $targetBody 202 $probe7
    $targetId = Extract '"targetId":"([^"]+)"' $target
    Expect 'target create omits full fields' ($target -notmatch '"targetConfiguration"') $target
    $probe8 = '(?=[\s\S]*"targetId":"' + $targetId + '")(?=[\s\S]*"name":"orders")(?=[\s\S]*"description":"first")(?=[\s\S]*"targetConfiguration":\{"mcp":\{"lambda":\{"lambdaArn":"arn:aws:lambda:us-east-1:000000000000:function:orders"\}\}\})'
    $targetGet = Req 'GET' "/gateways/$gwId/targets/$targetId/" '' 200 $probe8
    $probe9 = '(?=[\s\S]*"targetId":"' + $targetId + '")'
    $targetGetNoSlash = Req 'GET' "/gateways/$gwId/targets/$targetId" '' 200 $probe9
    $targetUpdate = Req 'PUT' "/gateways/$gwId/targets/$targetId/" '{"description":"second"}' 202 '(?=[\s\S]*"name":"orders")(?=[\s\S]*"description":"second")(?=[\s\S]*"targetConfiguration":)'
    $probe10 = '(?=[\s\S]*"items":\[\{"createdAt":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z","name":"orders","status":"READY","targetId":"' + $targetId + '","updatedAt":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"\}\])'
    $targetList = Req 'GET' "/gateways/$gwId/targets/" '' 200 $probe10
    $probe11 = '(?=[\s\S]*"targetId":"' + $targetId + '")'
    $targetListNoSlash = Req 'GET' "/gateways/$gwId/targets" '' 200 $probe11
    $targetBad = Req 'POST' "/gateways/$gwId/targets/" '{"name":"broken"}' 400 '(?=[\s\S]*"message":"targetConfiguration is required")'

    # AC-4: rules lifecycle.
    $ruleBody = '{"priority":10,"description":"route orders","actions":[{"routeToTarget":{"staticRoute":{"targetName":"orders-target"}}}],"conditions":[{"matchPaths":{"anyOf":["/orders/*"]}}]}'
    $probe12 = '(?=[\s\S]*"ruleId":"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")(?=[\s\S]*"gatewayArn":"' + $gwArn + '")(?=[\s\S]*"status":"ACTIVE")(?=[\s\S]*"priority":10)(?=[\s\S]*"description":"route orders")(?=[\s\S]*"createdAt":")'
    $rule = Req 'POST' "/gateways/$gwId/rules" $ruleBody 202 $probe12
    $ruleId = Extract '"ruleId":"([^"]+)"' $rule
    Expect 'rule create omits updatedAt' ($rule -notmatch '"updatedAt"') $rule
    $probe13 = '(?=[\s\S]*"ruleId":"' + $ruleId + '")(?=[\s\S]*"priority":10)(?=[\s\S]*"description":"route orders")(?=[\s\S]*"actions":\[\{"routeToTarget":\{"staticRoute":\{"targetName":"orders-target"\}\}\}\])'
    $ruleGet = Req 'GET' "/gateways/$gwId/rules/$ruleId" '' 200 $probe13
    $probe14 = '(?=[\s\S]*"ruleId":"' + $ruleId + '")(?=[\s\S]*"priority":20)(?=[\s\S]*"description":"new route")(?=[\s\S]*"status":"ACTIVE")'
    $ruleUpdate = Req 'PATCH' "/gateways/$gwId/rules/$ruleId" '{"priority":20,"description":"new route","actions":[{"routeToTarget":{"staticRoute":{"targetName":"orders-target"}}}],"conditions":[]}' 202 $probe14
    $probe15 = '(?=[\s\S]*"gatewayRules":\[\{"actions")'
    $ruleList = Req 'GET' "/gateways/$gwId/rules" '' 200 $probe15
    Expect 'rule list has one live record' (([regex]::Matches($ruleList, '"ruleId":"')).Count -eq 1) $ruleList
    $ruleBadActions = Req 'POST' "/gateways/$gwId/rules" '{"actions":[],"priority":1}' 400 '(?=[\s\S]*"message":"actions must contain between 1 and 2 items")'
    $ruleBadPriority = Req 'POST' "/gateways/$gwId/rules" '{"actions":[{"routeToTarget":{"staticRoute":{"targetName":"ok"}}}],"priority":0}' 400 '(?=[\s\S]*"message":"priority must be between 1 and 1000000")'
    $ruleBadPath = Req 'POST' "/gateways/$gwId/rules" '{"actions":[{"routeToTarget":{"staticRoute":{"targetName":"ok"}}}],"priority":1,"conditions":[{"matchPaths":{"anyOf":["bad"]}}]}' 400 '(?=[\s\S]*"message":"matchPaths.anyOf contains an invalid path")'
    $ruleBadToken = Req 'POST' "/gateways/$gwId/rules" '{"actions":[{"routeToTarget":{"staticRoute":{"targetName":"ok"}}}],"priority":1,"clientToken":"short"}' 400 '(?=[\s\S]*"message":"clientToken does not satisfy length or pattern constraints")'
    $ruleBadId = Req 'GET' "/gateways/$gwId/rules/not-a-uuid" '' 400 '(?=[\s\S]*"message":"ruleId does not satisfy the required UUID pattern")'
    # Delete the target, then the rule: both lists end empty.
    $probe16 = '(?=[\s\S]*"targetId":"' + $targetId + '")(?=[\s\S]*"gatewayArn":"' + $gwArn + '")(?=[\s\S]*"status":"DELETING")(?=[\s\S]*"statusReasons":\[\])'
    $targetDelete = Req 'DELETE' "/gateways/$gwId/targets/$targetId/" '' 202 $probe16
    $probe17 = '(?=[\s\S]*"__type":"ResourceNotFoundException")(?=[\s\S]*"message":"Gateway target not found: ' + $targetId + '")'
    $targetGone = Req 'GET' "/gateways/$gwId/targets/$targetId/" '' 404 $probe17
    $targetListEmpty = Req 'GET' "/gateways/$gwId/targets/" '' 200 '(?=[\s\S]*"items":\[\])'
    $probe18 = '(?=[\s\S]*"ruleId":"' + $ruleId + '")(?=[\s\S]*"status":"DELETING")'
    $ruleDelete = Req 'DELETE' "/gateways/$gwId/rules/$ruleId" '' 202 $probe18
    $ruleListEmpty = Req 'GET' "/gateways/$gwId/rules/" '' 200 '(?=[\s\S]*"gatewayRules":\[\])'
    $probe19 = '(?=[\s\S]*"__type":"ResourceNotFoundException")(?=[\s\S]*"message":"Gateway rule not found: ' + $ruleId + '")'
    $ruleGone = Req 'GET' "/gateways/$gwId/rules/$ruleId" '' 404 $probe19
    $gwMissing = Req 'GET' '/gateways/missing/' '' 404 '(?=[\s\S]*"__type":"ResourceNotFoundException")(?=[\s\S]*"message":"Gateway not found: missing")'

    # AC-5: tags through the signed route, including foreign ARNs.
    $listRtTags = Req 'GET' "/tags/$rtArn" '' 200 '(?=[\s\S]*"tags":\{"team":"agents"\})'
    $tagRt = Req 'POST' "/tags/$rtArn" '{"tags":{"env":"prod"}}' 204 ''
    $listRtTags2 = Req 'GET' "/tags/$rtArn" '' 200 '(?=[\s\S]*"env":"prod")(?=[\s\S]*"team":"agents")'
    $untagRt = Req 'DELETE' "/tags/${rtArn}?tagKeys=env" '' 204 ''
    $listRtTags3 = Req 'GET' "/tags/$rtArn" '' 200 '(?=[\s\S]*"tags":\{"team":"agents"\})'
    Expect 'untag removed env' ($listRtTags3 -notmatch '"env"') $listRtTags3
    $tagBad = Req 'POST' "/tags/$rtArn" '{"tags":{"k":1}}' 400 '(?=[\s\S]*"__type":"ValidationException")(?=[\s\S]*"message":"1 validation error detected: Tag values at ''tags'' must be strings")'
    $tagMissingBody = Req 'POST' "/tags/$rtArn" '{}' 400 '(?=[\s\S]*"message":"1 validation error detected: Value null at ''tags'' failed to satisfy constraint: Member must not be null")'
    $putTag = Req 'PUT' "/tags/$rtArn" '{"tags":{"env":"prod"}}' 405 '(?=[\s\S]*"__type":"MethodNotAllowedException")(?=[\s\S]*"message":"PUT is not supported for bedrock-agentcore tag resources; use POST\.")'

    $tagEp0 = Req 'POST' "/tags/$pinArn" '{"tags":{"env":"dev"}}' 204 ''
    $listEpTags = Req 'GET' "/tags/$pinArn" '' 200 '(?=[\s\S]*"tags":\{"env":"dev"\})'
    $tagEp = Req 'POST' "/tags/$pinArn" '{"tags":{"owner":"smoke"}}' 204 ''
    $listEpTags2 = Req 'GET' "/tags/$pinArn" '' 200 '(?=[\s\S]*"env":"dev")(?=[\s\S]*"owner":"smoke")'
    $tagGw = Req 'POST' "/tags/$gwArn" '{"tags":{"team":"gateway"}}' 204 ''
    $listGwTags = Req 'GET' "/tags/$gwArn" '' 200 '(?=[\s\S]*"env":"dev")(?=[\s\S]*"team":"gateway")'
    $tagGwMissing = Req 'GET' "/tags/arn:aws:bedrock-agentcore:us-east-1:000000000000:gateway/nope" '' 404 '(?=[\s\S]*"__type":"ResourceNotFoundException")(?=[\s\S]*"message":"Gateway not found: nope")'

    $foreignAccount = 'arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/ghost'
    $probe20 = '(?=[\s\S]*"__type":"ResourceNotFoundException")(?=[\s\S]*"message":"AgentCore resource not found: ' + $foreignAccount + '")'
    $foreignGet = Req 'GET' "/tags/$foreignAccount" '' 404 $probe20
    $probe21 = '(?=[\s\S]*"__type":"ResourceNotFoundException")(?=[\s\S]*"message":"AgentCore resource not found: ' + $foreignAccount + '")'
    $foreignPost = Req 'POST' "/tags/$foreignAccount" '{"tags":{"env":"dev"}}' 404 $probe21
    $foreignRegion = 'arn:aws:bedrock-agentcore:us-west-2:000000000000:runtime/' + $rtId
    $probe22 = '(?=[\s\S]*"message":"AgentCore resource not found: ' + $foreignRegion + '")'
    $foreignRegionGet = Req 'GET' "/tags/$foreignRegion" '' 404 $probe22
    $foreignPartition = 'arn:aws-cn:bedrock-agentcore:us-east-1:000000000000:runtime/' + $rtId
    $probe23 = '(?=[\s\S]*"message":"AgentCore resource not found: ' + $foreignPartition + '")'
    $foreignPartitionGet = Req 'GET' "/tags/$foreignPartition" '' 404 $probe23
    $wrongService = Req 'GET' '/tags/arn:aws:s3:::bucket' '' 400 '(?=[\s\S]*"__type":"BadRequestException")(?=[\s\S]*"message":"Invalid resource ARN: arn:aws:s3:::bucket")'

    # Delete the runtime and its token replay (and the no-slash runtime delete).
    $probe24 = '(?=[\s\S]*"agentRuntimeId":"' + $secondId + '")(?=[\s\S]*"status":"DELETING")'
    $deleteRt = Req 'DELETE' "/runtimes/$secondId/?clientToken=rt-del" '' 202 $probe24
    $probe25 = '(?=[\s\S]*"agentRuntimeId":"' + $secondId + '")(?=[\s\S]*"status":"DELETING")'
    $deleteRtReplay = Req 'DELETE' "/runtimes/${secondId}?clientToken=rt-del" '' 202 $probe25
    $probe26 = '(?=[\s\S]*"message":"AgentCore runtime not found: ' + $secondId + '")'
    $deletedGet = Req 'GET' "/runtimes/$secondId/" '' 404 $probe26
    $probe27 = '(?=[\s\S]*"gatewayId":"' + $gwId + '")(?=[\s\S]*"status":"DELETING")(?=[\s\S]*"statusReasons":\[\])'
    $deleteGw = Req 'DELETE' "/gateways/$gwId/" '' 202 $probe27

    if ($script:fail -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "$($script:fail) FAILURES" }
} finally {
    if ($null -ne $proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
}
