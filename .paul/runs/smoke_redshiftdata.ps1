$ErrorActionPreference = 'Stop'
$port = 4643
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

    function Call([string]$scope, [string]$prefix, [string]$action, [string]$body, [int]$want, [string]$contains = '') {
        $headers = @{
            'Authorization' = "AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/$scope/aws4_request, SignedHeaders=host, Signature=00"
            'X-Amz-Target'  = "$prefix.$action"
        }
        $params = @{
            Uri = "$base/"
            Method = 'POST'
            Headers = $headers
            ContentType = 'application/x-amz-json-1.1'
            Body = [Text.Encoding]::UTF8.GetBytes($body)
            UseBasicParsing = $true
            TimeoutSec = 10
        }
        try {
            $r = Invoke-WebRequest @params
            $got = [int]$r.StatusCode
            $text = AsText $r.Content
        } catch {
            $resp = $_.Exception.Response
            if ($null -eq $resp) { Write-Host "FAIL $action transport: $($_.Exception.Message)"; $script:fail++; return '' }
            $got = [int]$resp.StatusCode
            $text = ''
            try {
                $reader = New-Object IO.StreamReader($resp.GetResponseStream())
                $text = $reader.ReadToEnd()
            } catch { }
            if ([string]::IsNullOrEmpty($text) -and $_.ErrorDetails) { $text = [string]$_.ErrorDetails.Message }
        }
        $ok = ($got -eq $want)
        if ($ok -and $contains -ne '' -and -not $text.Contains($contains)) { $ok = $false }
        if ($ok) { Write-Host "PASS $action $got" }
        else { Write-Host "FAIL $action want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    function Red([string]$action, [string]$body, [int]$want, [string]$contains = '') {
        return Call 'redshift-data' 'RedshiftData' $action $body $want $contains
    }

    function Rs([string]$action, [string]$body, [int]$want, [string]$contains = '') {
        return Call 'redshift-serverless' 'RedshiftServerless' $action $body $want $contains
    }

    function Extract([string]$pattern, [string]$text) {
        return ([regex]$pattern).Match($text).Groups[1].Value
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

    # Seed: a namespace and a workgroup the Data API resolves.
    Rs 'CreateNamespace' '{"namespaceName":"ns-data","adminUsername":"admin","adminUserPassword":"Smoke1234!","dbName":"dev"}' 200 | Out-Null
    $wgCreated = Rs 'CreateWorkgroup' '{"workgroupName":"wg-data","namespaceName":"ns-data","port":5440}' 200 '"status":"AVAILABLE"'
    $wgArn = Extract '"workgroupArn":"([^"]+)"' $wgCreated
    Expect 'workgroup arn extracted' ($wgArn.StartsWith('arn:aws:redshift-serverless:us-east-1:')) "arn=$wgArn"

    # AC-1: an accepted statement is stored FAILED with the engine error.
    $exec = Red 'ExecuteStatement' '{"Database":"dev","WorkgroupName":"wg-data","Sql":"SELECT 1","StatementName":"s1","ClientToken":"smoke-tok-1"}' 200
    $stmtId = Extract '"Id":"([0-9a-f-]{36})"' $exec
    Lacks 'execute response has no status' $exec '"Status"'
    Has 'execute HasResultSet false' $exec '"HasResultSet":false'
    Has 'execute names the workgroup' $exec '"WorkgroupName":"wg-data"'
    Has 'execute has null session' $exec '"SessionId":null'

    $desc = Red 'DescribeStatement' ('{"Id":"' + $stmtId + '"}') 200
    Has 'describe FAILED' $desc '"Status":"FAILED"'
    Has 'describe engine error' $desc 'No Redshift engine is available.'
    Has 'describe query string' $desc '"QueryString":"SELECT 1"'
    Has 'describe result fields' $desc '"HasResultSet":false'
    Has 'describe pid' $desc '"RedshiftPid":'

    # AC-3: ClientToken idempotency returns the same id.
    $replay = Red 'ExecuteStatement' '{"Database":"dev","WorkgroupName":"wg-data","Sql":"SELECT 1","StatementName":"s1","ClientToken":"smoke-tok-1"}' 200
    Expect 'same id for same token' ($replay.Contains($stmtId)) "want $stmtId in $replay"

    # AC-2: validation refusals, exact codes and messages.
    Red 'ExecuteStatement' '{"Sql":"SELECT 1"}' 400 'Database is required.' | Out-Null
    Red 'ExecuteStatement' '{"Database":"dev","ClusterIdentifier":"ghost","Sql":"SELECT 1"}' 400 'Cluster ghost was not found.' | Out-Null
    Red 'BatchExecuteStatement' '{"Database":"dev","WorkgroupName":"wg-data","Sqls":[]}' 400 'Sqls must be a non-empty array of SQL statements.' | Out-Null
    Red 'ExecuteStatement' '{"Database":"dev","WorkgroupName":"wg-data","Sql":"SELECT 1; SELECT 2"}' 400 'A single Sql statement is required; use BatchExecuteStatement for multiple.' | Out-Null
    Red 'ExecuteStatement' '{"Database":"dev","WorkgroupName":"wg-data","Sql":"SELECT 1","WaitTimeSeconds":31}' 400 'WaitTimeSeconds must be an integer between 1 and 30' | Out-Null
    Red 'ExecuteStatement' '{"Database":"dev","WorkgroupName":"wg-data","Sql":"SELECT 1","WaitTimeSeconds":1.5}' 400 'WaitTimeSeconds must be an integer between 1 and 30' | Out-Null
    Red 'ExecuteStatement' ('{"Database":"dev","WorkgroupName":"wg-data","Sql":"SELECT 1","ClientToken":"' + ('x' * 65) + '"}') 400 'ClientToken must be a string between 1 and 64 characters' | Out-Null
    Red 'ExecuteStatement' '{"Database":"dev","WorkgroupName":"wg-data","Sql":"SELECT 1","SessionId":"BAD-ID"}' 400 'SessionId must be a valid session identifier' | Out-Null
    Red 'ExecuteStatement' '{"Database":"dev","WorkgroupName":"wg-data","Sql":"SELECT 1","SessionKeepAliveSeconds":86401}' 400 'SessionKeepAliveSeconds must be an integer between 0 and 86400' | Out-Null
    Red 'ExecuteStatement' '{"Database":"dev","WorkgroupName":"wg-data","ClusterIdentifier":"c1","Sql":"SELECT 1"}' 400 'ClusterIdentifier and WorkgroupName cannot both be specified.' | Out-Null
    Red 'ExecuteStatement' '{"Database":"other","WorkgroupName":"wg-data","Sql":"SELECT 1"}' 400 'Database other does not exist in workgroup wg-data; the only database is dev.' | Out-Null
    Red 'ExecuteStatement' '{"Database":"dev","WorkgroupName":"Bad_Name","Sql":"SELECT 1"}' 400 'workgroupName must be 3-64 characters of lowercase letters, numbers, and hyphens.' | Out-Null
    Red 'ExecuteStatement' '{"Database":"dev","WorkgroupName":"missing-wg","Sql":"SELECT 1"}' 400 'ResourceNotFoundException' | Out-Null

    # A batch is accepted; its parent lands FAILED too.
    $batch = Red 'BatchExecuteStatement' '{"Database":"dev","WorkgroupName":"wg-data","Sqls":["SELECT 1","SELECT 2"]}' 200
    $batchId = Extract '"Id":"([0-9a-f-]{36})"' $batch
    $batchDesc = Red 'DescribeStatement' ('{"Id":"' + $batchId + '"}') 200 '"Status":"FAILED"'
    Has 'batch sql joined' $batchDesc '"QueryString":"SELECT 1; SELECT 2"'

    # AC-4: failed statements refuse results and cancel.
    Red 'GetStatementResult' ('{"Id":"' + $stmtId + '"}') 400 'Statement has no result set' | Out-Null
    Red 'GetStatementResultV2' ('{"Id":"' + $stmtId + '"}') 400 'Statement has no result set' | Out-Null
    Red 'GetStatementResult' '{"Id":"ghost"}' 400 'ResourceNotFoundException' | Out-Null
    Red 'GetStatementResult' '{"Id":"ghost"}' 400 'Statement ghost was not found.' | Out-Null
    Red 'CancelStatement' ('{"Id":"' + $stmtId + '"}') 400 ('Could not cancel a query that is already in FAILED state with ID: ' + $stmtId) | Out-Null

    # AC-5: list paging and bounds.
    Red 'ExecuteStatement' '{"Database":"dev","WorkgroupName":"wg-data","Sql":"SELECT 3","StatementName":"s3"}' 200 | Out-Null
    $page1 = Red 'ListStatements' '{"MaxResults":2}' 200
    Expect 'page has two statements' ($page1 -match '"Id":"' ) $page1
    $token = Extract '"NextToken":"([^"]+)"' $page1
    Expect 'page yields a token' ($token -ne '') $page1
    $page2 = Red 'ListStatements' ('{"MaxResults":2,"NextToken":"' + $token + '"}') 200
    Expect 'second page differs' ($page2 -notmatch '"NextToken"') $page2
    Red 'ListStatements' '{"MaxResults":101}' 400 'MaxResults must not exceed 100.' | Out-Null
    Red 'ListStatements' '{"NextToken":"@@@@"}' 400 'NextToken is not valid.' | Out-Null
    $all = Red 'ListStatements' '{"MaxResults":0}' 200
    Expect 'MaxResults 0 falls back to default (all 3)' ($all.Contains($stmtId) -and $all.Contains($batchId) -and $all -match '"StatementName":"s3"') $all
    $failedOnly = Red 'ListStatements' '{"Status":"FAILED","MaxResults":100}' 200
    Expect 'status filter keeps all FAILED' ($failedOnly.Contains($stmtId) -and $failedOnly.Contains($batchId)) $failedOnly
    $named = Red 'ListStatements' '{"StatementName":"s3"}' 200
    Has 'name filter finds s3' $named '"StatementName":"s3"'
    Has 'list items carry QueryStrings' $all '"QueryStrings":['

    # Sessions: a keepAlive statement answers with a session id and reuses it.
    $withSession = Red 'ExecuteStatement' '{"Database":"dev","WorkgroupName":"wg-data","Sql":"SELECT 4","SessionKeepAliveSeconds":60}' 200
    $sessionId = Extract '"SessionId":"([0-9a-f-]{36})"' $withSession
    Expect 'session id shape' ($sessionId -ne '') $withSession
    $listed = Red 'ListSessions' '{}' 200
    Has 'session listed available' $listed '"Status":"AVAILABLE"'
    Has 'session id in list' $listed ('"SessionId":"' + $sessionId + '"')
    Has 'session names workgroup' $listed '"WorkgroupName":"wg-data"'
    Has 'session ttl' $listed '"SessionTtl":'
    $reused = Red 'ExecuteStatement' ('{"Database":"dev","SessionId":"' + $sessionId + '","Sql":"SELECT 5"}') 200
    Expect 'reuse answers same session' ($reused.Contains($sessionId)) $reused
    Red 'ExecuteStatement' ('{"Database":"dev","SessionId":"' + $sessionId + '","WorkgroupName":"wg-other","Sql":"SELECT 6"}') 400 'WorkgroupName does not match the session' | Out-Null
    Red 'ExecuteStatement' '{"Database":"dev","SessionId":"11111111-2222-3333-4444-555555555555","Sql":"SELECT 6"}' 400 'ResourceNotFoundException' | Out-Null
    Red 'ListSessions' '{"Status":"RUNNING"}' 400 'Status must be AVAILABLE, BUSY or CLOSED.' | Out-Null
    Red 'ListSessions' ('{"SessionId":"' + $sessionId + '","Status":"AVAILABLE"}') 400 'SessionId cannot be combined with Status, ClusterIdentifier, WorkgroupName or Database.' | Out-Null
    Red 'ListSessions' '{"MaxResults":101}' 400 'MaxResults must be between 0 and 100.' | Out-Null
    Red 'ListSessions' '{"NextToken":"@@@"}' 400 'NextToken is not valid.' | Out-Null
    Red 'ExecuteStatement' ('{"Database":"dev","SessionId":"' + $sessionId + '","Sql":"SELECT 7","SessionKeepAliveSeconds":0}') 200 | Out-Null
    $closedList = Red 'ListSessions' '{"Status":"CLOSED"}' 200
    Has 'retired session in history' $closedList ('"SessionId":"' + $sessionId + '"')
    $availableList = Red 'ListSessions' '{"Status":"AVAILABLE"}' 200
    Lacks 'no available sessions left' $availableList '"Status":"AVAILABLE"'

    # Metadata ops resolve the target first, then answer the engine error.
    Red 'ListDatabases' '{"Database":"dev","WorkgroupName":"wg-data"}' 400 'No Redshift engine is available.' | Out-Null
    Red 'ListSchemas' '{"Database":"dev","ClusterIdentifier":"ghost"}' 400 'Cluster ghost was not found.' | Out-Null
    Red 'ListTables' '{"Database":"dev","WorkgroupName":"wg-data"}' 400 'No Redshift engine is available.' | Out-Null
    Red 'DescribeTable' '{"Database":"dev","WorkgroupName":"wg-data"}' 400 'Table is required.' | Out-Null
    Red 'DescribeTable' '{"Database":"dev","WorkgroupName":"wg-data","Table":"orders"}' 400 'No Redshift engine is available.' | Out-Null

    # The deprecated actions answer by name.
    Red 'ExecuteSql' '{}' 400 'ExecuteSql is a deprecated operation and is not supported.' | Out-Null
    Red 'BatchExecuteSql' '{}' 400 'BatchExecuteSql is a deprecated operation and is not supported.' | Out-Null
    Red 'BogusOperation' '{}' 400 'Operation BogusOperation is not supported by the Floci Redshift Data API.' | Out-Null

    Write-Host ''
    if ($script:fail -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "FAILURES: $($script:fail)"; exit 1 }
}
finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
