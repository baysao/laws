$ErrorActionPreference = 'Stop'
$port = 4605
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
    function Req([string]$method, [string]$path, [string]$body, [int]$want, [string]$contains = '') {
        $params = @{
            Uri = "$base$path"
            Method = $method
            UseBasicParsing = $true
            TimeoutSec = 10
        }
        if ($body -ne '') {
            $params['ContentType'] = 'application/json'
            $params['Body'] = [Text.Encoding]::UTF8.GetBytes($body)
        }
        try {
            $r = Invoke-WebRequest @params
            $got = [int]$r.StatusCode
            $raw = $r.Content
            if ($raw -is [byte[]]) { $text = [Text.Encoding]::UTF8.GetString($raw) } else { $text = [string]$raw }
        } catch {
            $err = $_
            $resp = $err.Exception.Response
            if ($null -eq $resp) { Write-Host "FAIL $method $path transport: $($err.Exception.Message)"; $script:fail++; return '' }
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
        if ($ok) { Write-Host "PASS $method $path $got" }
        else { Write-Host "FAIL $method $path want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    Req 'PUT' '/smoke-bucket' '' 200 | Out-Null
    Req 'GET' '/smoke-bucket' '' 200 '<ListBucketResult' | Out-Null

    Req 'POST' '/get-control' '{"ControlArn":"arn:aws:controlcatalog:::control/7oo9e9bcs8ilm6ekoxu322yb3"}' 200 '"Aliases":\["CT.S3.PV.4"\].*"Behavior":"PREVENTIVE".*"Implementation":\{.*"Identifier":"CT.S3.PV.4".*"Type":"AWS::Organizations::Policy::RESOURCE_CONTROL_POLICY"' | Out-Null
    Req 'POST' '/get-control' '{"ControlArn":"arn:aws:controlcatalog:::control/503uicglhjkokaajywfpt6ros"}' 200 '"ParameterRequirementSummary":"NONE".*"DeployableRegions":\["us-east-1"\].*"Scope":"REGIONAL"' | Out-Null
    Req 'POST' '/get-control' '{"ControlArn":"arn:aws:controlcatalog:::control/AWS-GR_RESTRICT_ROOT_USER"}' 200 '"Arn":"arn:aws:controlcatalog:::control/AWS-GR_RESTRICT_ROOT_USER".*"Type":"AWS::Organizations::Policy::SERVICE_CONTROL_POLICY"' | Out-Null
    Req 'POST' '/get-control' '{"ControlArn":"arn:aws:controlcatalog:::control/does-not-exist"}' 404 'ResourceNotFoundException' | Out-Null
    Req 'POST' '/get-control' '{"ControlArn":"not-an-arn"}' 400 'ValidationException' | Out-Null
    Req 'POST' '/get-control' '{}' 400 'ValidationException' | Out-Null

    Req 'POST' '/list-controls' '{}' 200 '"Controls":\[\{.*"Arn":"arn:aws:controlcatalog:::control/503uicglhjkokaajywfpt6ros"' | Out-Null
    Req 'POST' '/list-controls' '{}' 200 '"GovernedProviders":\["AWS"\].*"GovernedProviders":\["AWS"\].*"GovernedProviders":\["AWS"\].*"GovernedProviders":\["AWS"\].*"GovernedProviders":\["AWS"\].*"GovernedProviders":\["AWS"\]' | Out-Null
    Req 'POST' '/list-controls?maxResults=2' '{}' 200 '"NextToken":"2"' | Out-Null
    Req 'POST' '/list-controls?maxResults=2&nextToken=2' '{}' 200 '"NextToken":"4"' | Out-Null
    Req 'POST' '/list-controls?maxResults=2&nextToken=4' '{}' 200 '"Controls"' | Out-Null
    Req 'POST' '/list-controls?maxResults=101' '{}' 400 'ValidationException' | Out-Null
    Req 'POST' '/list-controls?nextToken=99' '{}' 400 'ValidationException' | Out-Null
    Req 'POST' '/list-controls' '{"Filter":{"Implementations":{"Types":["AWS::Config::ConfigRule"]}}}' 200 '"Arn":"arn:aws:controlcatalog:::control/503uicglhjkokaajywfpt6ros"' | Out-Null
    Req 'POST' '/list-controls' '{"Filter":{"GovernedProviders":["AWS"]}}' 200 '"Controls"' | Out-Null
    Req 'POST' '/list-controls' '{"Filter":{"GovernedProviders":["AZURE"]}}' 200 '"Controls":\[\]' | Out-Null
    Req 'POST' '/list-controls' '{"Filter":{"GovernedProviders":["aws"]}}' 400 'ValidationException' | Out-Null
    Req 'POST' '/list-controls' '{"Filter":{"Implementations":{"Identifiers":["CT.S3.PV.4"]}}}' 200 '"Aliases":\["CT.S3.PV.4"\]' | Out-Null
    Req 'POST' '/list-controls' '{"Filter":"bad"}' 400 'ValidationException' | Out-Null

    Write-Host ''
    if ($script:fail -eq 0) { Write-Host 'SMOKE PASS'; exit 0 }
    Write-Host "SMOKE FAIL $($script:fail)"
    exit 1
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
