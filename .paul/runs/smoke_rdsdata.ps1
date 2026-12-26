$ErrorActionPreference = 'Stop'
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = $listener.LocalEndpoint.Port
$listener.Stop()
$base = "http://127.0.0.1:$port"
# Pin the native curl: an MSYS curl.exe earlier on PATH mangles Windows paths and `%{http_code}`.
$curl = Join-Path $env:SystemRoot 'System32\curl.exe'
$exe = Join-Path $PSScriptRoot '..\..\target\debug\laws.exe'
$proc = Start-Process -FilePath $exe -ArgumentList @('--host', '127.0.0.1', '--port', "$port") -PassThru -WindowStyle Hidden
$temp = Join-Path ([IO.Path]::GetTempPath()) ("laws-rdsdata-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
$script:fail = 0
try {
    $ready = $false
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 500
        try { Invoke-WebRequest -Uri "$base/dashboard" -UseBasicParsing -TimeoutSec 2 | Out-Null; $ready = $true; break } catch { }
    }
    if (-not $ready) { throw 'server did not start' }

    function CallRaw([string]$name, [string]$path, [string]$body, [int]$want, [string]$code, [string]$message = '') {
        $file = Join-Path $temp "$name.json"
        $headers = Join-Path $temp "$name.headers"
        [IO.File]::WriteAllBytes($file, [Text.Encoding]::UTF8.GetBytes($body))
        $args = @('-sS', '-D', $headers, '-o', (Join-Path $temp "$name.response"), '-w', '%{http_code}', '-X', 'POST', '-H', 'Content-Type: application/json', '--data-binary', "@$file", "$base/$path")
        $statusText = & $curl @args
        $status = [int]$statusText
        $response = [IO.File]::ReadAllText((Join-Path $temp "$name.response"))
        $ok = $status -eq $want -and $response.Contains('"__type":"' + $code + '"')
        if ($message -ne '') { $ok = $ok -and $response.Contains($message) }
        if ($ok) { Write-Host "PASS $name $status $code" } else { Write-Host "FAIL $name want=$want/$code got=$status body=$response"; $script:fail++ }
        return $response
    }

    $clusterFile = Join-Path $temp 'cluster.json'
    [IO.File]::WriteAllBytes($clusterFile, [Text.Encoding]::UTF8.GetBytes('{"DBClusterIdentifier":"rdsdata-smoke","Engine":"aurora-postgresql","MasterUsername":"smoke","MasterUserPassword":"smoke-password"}'))
    $clusterResponse = & $curl -sS -X POST -H 'Content-Type: application/x-amz-json-1.1' -H 'X-Amz-Target: AmazonRDSv19.CreateDBCluster' --data-binary "@$clusterFile" "$base/"
    $cluster = $clusterResponse | ConvertFrom-Json
    $resourceArn = [string]$cluster.DBCluster.DBClusterArn
    if (-not $resourceArn) { throw "CreateDBCluster omitted DBCluster.DBClusterArn: $clusterResponse" }

    $secretFile = Join-Path $temp 'secret.json'
    [IO.File]::WriteAllBytes($secretFile, [Text.Encoding]::UTF8.GetBytes('{"Name":"rdsdata-smoke","SecretString":"{\"username\":\"smoke\",\"password\":\"fixture-only\"}"}'))
    $secretResponse = & $curl -sS -X POST -H 'Content-Type: application/x-amz-json-1.1' -H 'X-Amz-Target: secretsmanager.CreateSecret' --data-binary "@$secretFile" "$base/"
    $secret = $secretResponse | ConvertFrom-Json
    $secretArn = [string]$secret.ARN
    if (-not $secretArn) { throw "CreateSecret omitted ARN: $secretResponse" }

    $Call = {
        param($name,$route,$payload,$want,$code,$message)
        CallRaw $name $route ($payload | ConvertTo-Json -Compress -Depth 10) $want $code $message | Out-Null
    }
    $valid = @{ resourceArn = $resourceArn; secretArn = $secretArn; database = 'smoke'; sql = 'SELECT 1'; includeResultMetadata = $false; parameters = @() }
    & $Call 'Execute valid target' 'Execute' $valid 500 'InternalServerErrorException' 'No SQL backend is available in laws.'
    & $Call 'ExecuteSql valid target' 'ExecuteSql' @{ resourceArn=$resourceArn; secretArn=$secretArn; sql='SELECT 1' } 400 'BadRequestException' 'ExecuteSql is not supported by this local RDS Data API implementation.'
    & $Call 'BeginTransaction valid target' 'BeginTransaction' @{ resourceArn=$resourceArn; secretArn=$secretArn; database='smoke' } 500 'InternalServerErrorException' 'No SQL backend is available in laws.'
    & $Call 'BatchExecute valid target' 'BatchExecute' @{ resourceArn=$resourceArn; secretArn=$secretArn; sql='INSERT INTO smoke VALUES (1)'; parameterSets=@() } 500 'InternalServerErrorException' 'No SQL backend is available in laws.'
    & $Call 'CommitTransaction unknown' 'CommitTransaction' @{ resourceArn=$resourceArn; secretArn=$secretArn; transactionId='missing-transaction' } 404 'TransactionNotFoundException' 'Transaction missing-transaction was not found.'
    & $Call 'RollbackTransaction unknown' 'RollbackTransaction' @{ resourceArn=$resourceArn; secretArn=$secretArn; transactionId='missing-transaction' } 404 'TransactionNotFoundException' 'Transaction missing-transaction was not found.'

    # AC-1: first missing member in floci's order (sql, resourceArn, secretArn)
    & $Call 'Execute missing sql' 'Execute' @{} 400 'BadRequestException' 'sql is required.'
    & $Call 'Execute missing resourceArn' 'Execute' @{ sql='SELECT 1' } 400 'BadRequestException' 'resourceArn is required.'
    & $Call 'Execute missing secretArn' 'Execute' @{ sql='SELECT 1'; resourceArn=$resourceArn } 400 'BadRequestException' 'secretArn is required.'
    # AC-2: unknown resource
    $unknown = 'arn:aws:rds:us-east-1:000000000000:cluster:nope'
    & $Call 'Execute unknown resource' 'Execute' @{ sql='SELECT 1'; resourceArn=$unknown; secretArn=$secretArn } 400 'BadRequestException' "resourceArn does not resolve to a local RDS resource: $unknown"
    # AC-4: duplicate parameter name
    & $Call 'Execute duplicate parameter' 'Execute' @{ sql='SELECT :x'; resourceArn=$resourceArn; secretArn=$secretArn; parameters=@(@{name='x'; value=@{stringValue='a'}}, @{name='x'; value=@{stringValue='b'}}) } 400 'BadRequestException' 'Duplicate parameter name :x in the parameter set.'

    if ($script:fail) { exit 1 }
    Write-Host 'ALL PASS'
}
finally {
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
