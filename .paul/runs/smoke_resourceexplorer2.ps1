$ErrorActionPreference = 'Stop'
$port = 4624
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

    function Signed([string]$method, [string]$path, [string]$scope, [string]$reg, [string]$body, [int]$want, [string]$contains = '') {
        $headers = @{ Authorization = "AWS4-HMAC-SHA256 Credential=AKID/20260101/$reg/$scope/aws4_request, SignedHeaders=host, Signature=00" }
        try {
            $req = @{ Uri = "$base$path"; Method = $method; UseBasicParsing = $true; TimeoutSec = 10; Headers = $headers }
            if ($body -ne '') {
                $req.ContentType = 'application/json'
                $req.Body = [Text.Encoding]::UTF8.GetBytes($body)
            }
            $r = Invoke-WebRequest @req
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
        if ($ok) { Write-Host "PASS $method $path [$reg] $got" }
        else { Write-Host "FAIL $method $path [$reg] want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    function Re2([string]$path, [string]$reg, [string]$body, [int]$want, [string]$contains = '') {
        return Signed 'POST' $path 'resource-explorer-2' $reg $body $want $contains
    }

    function TagApi([string]$action, [string]$body, [int]$want, [string]$contains = '') {
        $headers = @{ 'X-Amz-Target' = "ResourceGroupsTaggingAPI_20170126.$action" }
        try {
            $r = Invoke-WebRequest -Uri "$base/" -Method Post -Headers $headers `
                -ContentType 'application/x-amz-json-1.1' `
                -Body ([Text.Encoding]::UTF8.GetBytes($body)) -UseBasicParsing -TimeoutSec 10
            $got = [int]$r.StatusCode
            $text = AsText $r.Content
        } catch {
            $resp = $_.Exception.Response
            $got = [int]$resp.StatusCode
            $text = ''
            try {
                $reader = New-Object IO.StreamReader($resp.GetResponseStream())
                $text = $reader.ReadToEnd()
            } catch { }
        }
        $ok = ($got -eq $want)
        if ($ok -and $contains -ne '' -and $text -notmatch $contains) { $ok = $false }
        if ($ok) { Write-Host "PASS $action $got" }
        else { Write-Host "FAIL $action want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    function CheckNot([string]$name, [string]$text, [string]$pattern) {
        if ($text -match $pattern) { Write-Host "FAIL $name matched forbidden pattern $pattern in $text"; $script:fail++ }
        else { Write-Host "PASS $name" }
    }

    function Extract([string]$pattern, [string]$text) {
        return ([regex]$pattern).Match($text).Groups[1].Value
    }

    # AC-1: index lifecycle and conflict
    $created = Re2 '/CreateIndex' 'eu-west-1' '{}' 200 '"State":"CREATING"'
    $index1 = Extract '"Arn":"([^"]+)"' $created
    if ($index1 -notmatch '^arn:aws:resource-explorer-2:eu-west-1:\d{12}:index/') { Write-Host "FAIL index ARN shape '$index1'"; $script:fail++ } else { Write-Host "PASS index ARN shape $index1" }
    $dupProbe = '(?=.*"__type":"ConflictException")(?=.*An index already exists for region: eu-west-1)'
    Re2 '/CreateIndex' 'eu-west-1' '{}' 409 $dupProbe | Out-Null
    $getProbe = '"Arn":"' + [regex]::Escape($index1) + '"'
    Re2 '/GetIndex' 'eu-west-1' '{}' 200 $getProbe | Out-Null
    $listBody = '{"Regions":["eu-west-1"]}'
    Re2 '/ListIndexes' 'eu-west-1' $listBody 200 ([regex]::Escape($index1)) | Out-Null
    $deleteBody = '{"Arn":"' + $index1 + '"}'
    Re2 '/DeleteIndex' 'eu-west-1' $deleteBody 200 '"State":"DELETED"' | Out-Null
    $missingProbe = '(?=.*"__type":"ResourceNotFoundException")(?=.*No index found for region: eu-west-1)'
    Re2 '/GetIndex' 'eu-west-1' '{}' 404 $missingProbe | Out-Null

    # AC-2: the default region baseline holds the only aggregator
    $c2 = Re2 '/CreateIndex' 'us-west-2' '{}' 200 '"Arn":"'
    $i2 = Extract '"Arn":"([^"]+)"' $c2
    $agg2 = '{"Arn":"' + $i2 + '","Type":"AGGREGATOR"}'
    $aggProbe = '(?=.*"__type":"ConflictException")(?=.*Only one aggregator index is allowed per account\.)'
    Re2 '/UpdateIndexType' 'us-west-2' $agg2 409 $aggProbe | Out-Null

    # AC-3: views and default view
    $createView = Re2 '/CreateView' 'eu-west-1' '{"ViewName":"smoke-view","IncludedProperties":[{"Name":"tags"}]}' 200 '"ViewArn":"'
    $viewArn = Extract '"ViewArn":"([^"]+)"' $createView
    $viewBody = '{"ViewArn":"' + $viewArn + '"}'
    Re2 '/GetView' 'eu-west-1' $viewBody 200 '"ViewName":"smoke-view"' | Out-Null
    Re2 '/ListViews' 'eu-west-1' '{}' 200 ([regex]::Escape($viewArn)) | Out-Null
    $assoc = '{"ViewArn":"' + $viewArn + '"}'
    Re2 '/AssociateDefaultView' 'eu-west-1' $assoc 200 '"ViewArn"' | Out-Null
    Re2 '/GetDefaultView' 'eu-west-1' '{}' 200 ([regex]::Escape($viewArn)) | Out-Null
    $updateView = '{"ViewArn":"' + $viewArn + '","Filters":{"FilterString":"service:sqs"},"IncludedProperties":[{"Name":"tags"}]}'
    Re2 '/UpdateView' 'eu-west-1' $updateView 200 '"FilterString":"service:sqs"' | Out-Null
    $batch = '{"ViewArns":["' + $viewArn + '"]}'
    Re2 '/BatchGetView' 'eu-west-1' $batch 200 ([regex]::Escape($viewArn)) | Out-Null
    Re2 '/DeleteView' 'eu-west-1' $viewBody 200 '"ViewArn"' | Out-Null
    Re2 '/GetDefaultView' 'eu-west-1' '{}' 200 '^\{\}$' | Out-Null
    Re2 '/GetView' 'eu-west-1' $viewBody 404 '(?=.*"__type":"ResourceNotFoundException")(?=.*View not found:)' | Out-Null

    # Tags on an index through the root /tags/{arn} routes
    $tagBody = '{"tags":{"env":"smoke"}}'
    Signed 'POST' "/tags/$i2" 'resource-explorer-2' 'us-west-2' $tagBody 200 | Out-Null
    Signed 'GET' "/tags/$i2" 'resource-explorer-2' 'us-west-2' '' 200 '(?=.*"tags":\{)(?=.*"env":"smoke")' | Out-Null
    Re2 '/GetIndex' 'us-west-2' '{}' 200 '"Tags":\{"env":"smoke"\}' | Out-Null
    Signed 'DELETE' "/tags/$i2`?tagKeys=env" 'resource-explorer-2' 'us-west-2' '' 200 | Out-Null
    Signed 'GET' "/tags/$i2" 'resource-explorer-2' 'us-west-2' '' 200 '"tags":\{\}' | Out-Null

    # AC-4: search over the tagging facade
    $q1 = 'arn:aws:sqs:us-east-1:000000000000:smoke-q'
    $q2 = 'arn:aws:sns:us-east-1:000000000000:smoke-t'
    $q3 = 'arn:aws:ec2:us-east-1:000000000000:instance/i-smoke'
    $tagBody1 = '{"ResourceARNList":["' + $q1 + '"],"Tags":{"env":"smoke","team":"core"}}'
    $tagBody2 = '{"ResourceARNList":["' + $q2 + '"],"Tags":{"env":"smoke","team":"alerts"}}'
    $tagBody3 = '{"ResourceARNList":["' + $q3 + '"],"Tags":{"env":"prod","team":"core"}}'
    TagApi 'TagResources' $tagBody1 200 | Out-Null
    TagApi 'TagResources' $tagBody2 200 | Out-Null
    TagApi 'TagResources' $tagBody3 200 | Out-Null

    $byService = Re2 '/Search' 'us-east-1' '{"QueryString":"service:sqs"}' 200 'smoke-q'
    CheckNot 'service filter excludes sns' $byService 'smoke-t'
    CheckNot 'service filter excludes ec2' $byService 'i-smoke'
    $byTag = Re2 '/Search' 'us-east-1' '{"QueryString":"tag:env=smoke"}' 200 'smoke-q'
    CheckNot 'tag filter excludes prod resource' $byTag 'i-smoke'
    $negated = Re2 '/Search' 'us-east-1' '{"QueryString":"-tag:env=prod"}' 200 'smoke-t'
    CheckNot 'negated filter excludes prod resource' $negated 'i-smoke'
    Re2 '/Search' 'us-east-1' '{"QueryString":"service:sqs -tag:team=core"}' 200 '"Resources":\[\]' | Out-Null
    $listRes = Re2 '/ListResources' 'us-east-1' '{"Filters":{"FilterString":"service:sns"}}' 200 'smoke-t'
    CheckNot 'list resources excludes sqs' $listRes 'smoke-q'

    $page1 = Re2 '/Search' 'us-east-1' '{"QueryString":"tag:env=smoke","MaxResults":1}' 200 '"NextToken":"'
    $pageToken = Extract '"NextToken":"([^"]+)"' $page1
    $page1Arn = Extract '"Arn":"([^"]+)"' $page1
    $page2Body = '{"QueryString":"tag:env=smoke","MaxResults":1,"NextToken":"' + $pageToken + '"}'
    $page2 = Re2 '/Search' 'us-east-1' $page2Body 200 'smoke-'
    $page2Arn = Extract '"Arn":"([^"]+)"' $page2
    if ($page1Arn -eq '' -or $page2Arn -eq '' -or $page1Arn -eq $page2Arn) {
        Write-Host "FAIL paging did not visit two distinct resources: $page1Arn / $page2Arn"; $script:fail++
    } else { Write-Host 'PASS paging visits each resource once' }
    if ($page2 -match '"NextToken"') { Write-Host 'FAIL second page still carries a NextToken'; $script:fail++ } else { Write-Host 'PASS second page is the last' }

    $plainView = Re2 '/CreateView' 'us-east-1' '{"ViewName":"no-tags-view","IncludedProperties":[]}' 200 '"ViewArn":"'
    $plainViewArn = Extract '"ViewArn":"([^"]+)"' $plainView
    $tagSearch = '{"QueryString":"tag:env=smoke","ViewArn":"' + $plainViewArn + '"}'
    Re2 '/Search' 'us-east-1' $tagSearch 400 '(?=.*"__type":"ValidationException")(?=.*does not include tag data)' | Out-Null
    $sqsView = Re2 '/CreateView' 'us-east-1' '{"ViewName":"sqs-view","IncludedProperties":[{"Name":"tags"}],"Filters":{"FilterString":"service:sqs"}}' 200 '"ViewArn":"'
    $sqsViewArn = Extract '"ViewArn":"([^"]+)"' $sqsView
    $viewSearch = '{"QueryString":"service:sns","ViewArn":"' + $sqsViewArn + '"}'
    Re2 '/Search' 'us-east-1' $viewSearch 200 '"Resources":\[\]' | Out-Null

    # AC-5: no default view
    $ac5Probe = '(?=.*"__type":"UnauthorizedException")(?=.*No default view is configured for region ap-south-1 and no view was specified\.)'
    Re2 '/Search' 'ap-south-1' '{"QueryString":"service:sqs"}' 401 $ac5Probe | Out-Null

    # Managed, service and member reads
    $oa = Signed 'POST' '/StartTelemetryEnrichment' 'observabilityadmin' 'us-east-1' '{}' 202 'AwsResourceExplorerManagedViewArn":'
    $managedArn = Extract 'AwsResourceExplorerManagedViewArn":"([^"]+)"' $oa
    if ($managedArn -eq '') { Write-Host 'FAIL managed view ARN missing'; $script:fail++ } else { Write-Host 'PASS managed view ARN from status' }
    Re2 '/ListManagedViews' 'us-east-1' '{}' 200 ([regex]::Escape($managedArn)) | Out-Null
    $getManaged = '{"ManagedViewArn":"' + $managedArn + '"}'
    Re2 '/GetManagedView' 'us-east-1' $getManaged 200 '(?=.*"ManagedViewName":)(?=.*telemetry-enablement\.observabilityadmin\.amazonaws\.com)' | Out-Null
    Re2 '/ListServiceViews' 'us-east-1' '{}' 200 '"ServiceViews":\[\]' | Out-Null
    Re2 '/GetServiceView' 'us-east-1' '{"ServiceViewArn":"arn:aws:resource-explorer-2:us-east-1:000000000000:view/x/1"}' 404 'Service view not found:' | Out-Null
    Re2 '/ListStreamingAccessForServices' 'us-east-1' '{}' 200 '"StreamingAccessForServices":\[\]' | Out-Null
    Re2 '/GetAccountLevelServiceConfiguration' 'us-east-1' '{}' 200 '"AWSServiceAccessStatus":"DISABLED"' | Out-Null
    $membersBody = '{"AccountIdList":["000000000000"]}'
    Re2 '/ListIndexesForMembers' 'us-east-1' $membersBody 200 ([regex]::Escape($i2)) | Out-Null
    Re2 '/ListSupportedResourceTypes' 'us-east-1' '{}' 200 '"ResourceType":"sqs:queue"' | Out-Null
    $svcIndex = Re2 '/GetServiceIndex' 'us-east-1' '{}' 200 '"Type":"AGGREGATOR"'
    $svcIndexes = Re2 '/ListServiceIndexes' 'us-east-1' '{"Regions":["us-east-1"]}' 200 '"Indexes":\[\{'
    $svcIndexesBody = '{"Regions":["us-east-1"]}'
    Re2 '/ListServiceIndexes' 'us-east-1' $svcIndexesBody 200 '"Indexes":\[\{' | Out-Null

    # Setup create/get/delete
    $setupBody = '{"RegionList":["eu-central-1","ap-southeast-1"],"ViewName":"setup-smoke-view"}'
    $setup = Re2 '/CreateResourceExplorerSetup' 'eu-central-1' $setupBody 200 '"TaskId":"'
    $taskId = Extract '"TaskId":"([^"]+)"' $setup
    $getSetup = '{"TaskId":"' + $taskId + '"}'
    $setupRead = Re2 '/GetResourceExplorerSetup' 'eu-central-1' $getSetup 200 '(?=.*"Region":"eu-central-1")(?=.*"Region":"ap-southeast-1")'
    if ($setupRead -notmatch '"Status":"SUCCEEDED"') { Write-Host 'FAIL setup steps did not succeed'; $script:fail++ } else { Write-Host 'PASS setup steps succeeded' }
    $deleteSetup = Re2 '/DeleteResourceExplorerSetup' 'eu-central-1' '{"RegionList":["eu-central-1","ap-southeast-1"]}' 200 '"TaskId":"'
    $deleteTaskId = Extract '"TaskId":"([^"]+)"' $deleteSetup
    $deleteRead = '{"TaskId":"' + $deleteTaskId + '"}'
    Re2 '/GetResourceExplorerSetup' 'eu-central-1' $deleteRead 200 '"Status":"SUCCEEDED"' | Out-Null

    if ($script:fail -ne 0) { Write-Host "FAILURES: $($script:fail)"; exit 1 }
    Write-Host 'ALL PASS'
}
finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
