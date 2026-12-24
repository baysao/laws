$ErrorActionPreference = 'Stop'
$port = 4603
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
    function Tx([string]$action, [string]$body, [int]$want, [string]$contains = '') {
        $headers = @{ 'X-Amz-Target' = "AWSBCMPricingCalculator.$action" }
        try {
            $r = Invoke-WebRequest -Uri "$base/" -Method Post -Headers $headers `
                -ContentType 'application/x-amz-json-1.0' `
                -Body ([Text.Encoding]::UTF8.GetBytes($body)) -UseBasicParsing -TimeoutSec 10
            $got = [int]$r.StatusCode
            $raw = $r.Content
            if ($raw -is [byte[]]) { $text = [Text.Encoding]::UTF8.GetString($raw) } else { $text = [string]$raw }
        } catch {
            $err = $_
            $resp = $err.Exception.Response
            if ($null -eq $resp) { Write-Host "FAIL $action transport: $($err.Exception.Message)"; $script:fail++; return '' }
            $got = [int]$resp.StatusCode
            $text = ''
            try {
                $reader = New-Object IO.StreamReader($resp.GetResponseStream())
                $text = $reader.ReadToEnd()
            } catch { }
            if ([string]::IsNullOrEmpty($text) -and $err.ErrorDetails) {
                $text = [string]$err.ErrorDetails.Message
            }
        }
        $ok = ($got -eq $want)
        if ($ok -and $contains -ne '' -and $text -notmatch $contains) { $ok = $false }
        if ($ok) { Write-Host "PASS $action $got" }
        else { Write-Host "FAIL $action want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    $created = Tx 'CreateWorkloadEstimate' '{"name":"demo","rateType":"BEFORE_DISCOUNTS","clientToken":"tok-1"}' 200 '"costCurrency":"USD".*"status":"VALID".*"totalCost":0\.0'
    $id = ($created | ConvertFrom-Json).id

    Tx 'CreateWorkloadEstimate' '{"name":"demo","rateType":"BEFORE_DISCOUNTS","clientToken":"tok-1"}' 200 '"id":"' | Out-Null
    Tx 'CreateWorkloadEstimate' '{"name":"other","clientToken":"tok-1"}' 400 'ConflictException' | Out-Null
    Tx 'CreateWorkloadEstimate' '{"name":"bad name"}' 400 'ValidationException' | Out-Null
    Tx 'CreateWorkloadEstimate' '{"name":"demo2","rateType":"SOMETIMES"}' 400 'ValidationException' | Out-Null
    Tx 'CreateWorkloadEstimate' '{"name":"demo3","clientToken":"has space"}' 400 'ValidationException' | Out-Null

    Tx 'GetWorkloadEstimate' ("{`"identifier`":`"$id`"}") 200 '"name":"demo"' | Out-Null
    Tx 'GetWorkloadEstimate' '{"identifier":"00000000-0000-4000-8000-000000000000"}' 400 'ResourceNotFoundException' | Out-Null
    Tx 'GetWorkloadEstimate' '{"identifier":"not-a-uuid"}' 400 'ValidationException' | Out-Null

    $usage = "{`"workloadEstimateId`":`"$id`",`"clientToken`":`"tok-2`",`"usage`":[{`"serviceCode`":`"AmazonEC2`",`"usageType`":`"BoxUsage:t3.micro`",`"operation`":`"`",`"key`":`"ec2a`",`"usageAccountId`":`"000000000000`",`"amount`":730}]}"
    Tx 'BatchCreateWorkloadEstimateUsage' $usage 200 '"errors":\[\].*"cost":8\.468.*"key":"ec2a".*"status":"VALID"' | Out-Null
    Tx 'BatchCreateWorkloadEstimateUsage' ("{`"workloadEstimateId`":`"$id`",`"usage`":[{`"serviceCode`":`"AmazonEC2`",`"usageType`":`"BoxUsage:t3.micro`",`"operation`":`"`",`"key`":`"ec2a`",`"usageAccountId`":`"000000000000`",`"amount`":1}]}") 200 '"errorCode":"CONFLICT"' | Out-Null
    Tx 'BatchCreateWorkloadEstimateUsage' ("{`"workloadEstimateId`":`"$id`",`"usage`":[{`"serviceCode`":`"AmazonEC2`",`"usageType`":`"BoxUsage:t3.micro`",`"operation`":`"`",`"key`":`"toolongkey123`",`"usageAccountId`":`"000000000000`",`"amount`":1}]}") 200 '"errorCode":"BAD_REQUEST"' | Out-Null
    Tx 'BatchCreateWorkloadEstimateUsage' ("{`"workloadEstimateId`":`"$id`",`"usage`":[]}") 400 'ValidationException' | Out-Null
    Tx 'BatchCreateWorkloadEstimateUsage' '{"workloadEstimateId":"00000000-0000-4000-8000-000000000000","usage":[{"serviceCode":"AmazonEC2","usageType":"u","operation":"","key":"k1","usageAccountId":"000000000000","amount":1}]}' 400 'ResourceNotFoundException' | Out-Null

    Tx 'GetWorkloadEstimate' ("{`"identifier`":`"$id`"}") 200 '"totalCost":8\.468' | Out-Null

    Tx 'DeleteWorkloadEstimate' ("{`"identifier`":`"$id`"}") 200 '^\{\}' | Out-Null
    Tx 'GetWorkloadEstimate' ("{`"identifier`":`"$id`"}") 400 'ResourceNotFoundException' | Out-Null
    Tx 'DeleteWorkloadEstimate' '{"identifier":"00000000-0000-4000-8000-000000000000"}' 200 '^\{\}' | Out-Null
    Tx 'DeleteWorkloadEstimate' '{"identifier":"not-a-uuid"}' 400 'ValidationException' | Out-Null

    Tx 'NoSuchOperation' '{}' 400 'UnknownOperationException' | Out-Null

    Write-Host ''
    if ($script:fail -eq 0) { Write-Host 'SMOKE PASS'; exit 0 }
    Write-Host "SMOKE FAIL $($script:fail)"
    exit 1
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
