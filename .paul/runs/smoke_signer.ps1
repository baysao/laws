$ErrorActionPreference = 'Stop'
$port = 4602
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
            $text = $r.Content
        } catch {
            $resp = $_.Exception.Response
            if ($null -eq $resp) { Write-Host "FAIL $method $path transport: $($_.Exception.Message)"; $script:fail++; return '' }
            $got = [int]$resp.StatusCode
            $reader = New-Object IO.StreamReader($resp.GetResponseStream())
            $text = $reader.ReadToEnd()
        }
        $ok = ($got -eq $want)
        if ($ok -and $contains -ne '' -and $text -notmatch $contains) { $ok = $false }
        if ($ok) {
            Write-Host "PASS $method $path $got"
        } else {
            Write-Host "FAIL $method $path want=$want got=$got body=$text"
            $script:fail++
        }
        return $text
    }

    Req 'PUT' '/signing-profiles/demo' '{"platformId":"AWSLambda-SHA384-ECDSA","tags":{"env":"smoke"}}' 200 '"arn".*"profileVersion".*"profileVersionArn"' | Out-Null
    Req 'PUT' '/signing-profiles/a' '{"platformId":"AWSLambda-SHA384-ECDSA"}' 400 | Out-Null
    Req 'PUT' '/signing-profiles/has%20space' '{"platformId":"AWSLambda-SHA384-ECDSA"}' 400 | Out-Null
    Req 'GET' '/signing-profiles/demo' '' 200 '"tags"' | Out-Null
    Req 'GET' '/signing-profiles/absent' '' 404 | Out-Null
    Req 'GET' '/signing-profiles' '' 200 '"profiles"' | Out-Null
    Req 'GET' '/signing-profiles?maxResults=26' '' 400 | Out-Null

    $revText = Req 'POST' '/signing-profiles/demo/permissions' '{"action":"signer:GetSigningProfile","principal":"123456789012","statementId":"allow-read"}' 200 '"revisionId"'
    $revision = ($revText | ConvertFrom-Json).revisionId
    Req 'GET' '/signing-profiles/demo/permissions' '' 200 '"policySizeBytes":128' | Out-Null
    Req 'POST' '/signing-profiles/demo/permissions' '{"action":"signer:Bogus","principal":"123456789012","statementId":"bad"}' 400 | Out-Null
    Req 'DELETE' "/signing-profiles/demo/permissions/allow-read?revisionId=$revision" '' 200 | Out-Null
    Req 'GET' '/signing-profiles/demo/permissions' '' 200 '"policySizeBytes":0' | Out-Null

    $jobText = Req 'POST' '/signing-jobs' '{"profileName":"demo","clientRequestToken":"smoke-1","source":{"s3":{"bucketName":"src","key":"app.zip","version":"1"}},"destination":{"s3":{"bucketName":"dst","prefix":"signed/"}}}' 200 '"jobId".*"jobOwner"'
    $jobId = ($jobText | ConvertFrom-Json).jobId
    Req 'GET' "/signing-jobs/$jobId" '' 200 '"status":"Failed"' | Out-Null
    Req 'GET' '/signing-jobs?status=Failed' '' 200 '"jobs"' | Out-Null
    Req 'PUT' "/signing-jobs/$jobId/revoke" '{"reason":"compromised"}' 200 | Out-Null
    Req 'PUT' '/signing-jobs/absent/revoke' '{"reason":"compromised"}' 404 | Out-Null
    Req 'GET' '/revocations' '' 200 '"revokedEntities":\[".*signing-jobs/' | Out-Null

    Req 'GET' '/signing-platforms' '' 200 '"platforms"' | Out-Null
    Req 'GET' '/signing-platforms?category=Bogus' '' 400 | Out-Null
    Req 'GET' '/signing-platforms/AWSLambda-SHA384-ECDSA' '' 200 '"platformId"' | Out-Null
    Req 'GET' '/signing-platforms/absent' '' 404 | Out-Null

    $profile = (Req 'GET' '/signing-profiles/demo' '' 200 | ConvertFrom-Json)
    $arn = $profile.arn
    Req 'POST' "/tags/$arn" '{"tags":{"team":"signer"}}' 200 | Out-Null
    Req 'GET' "/tags/$arn" '' 200 '"team":"signer"' | Out-Null
    Req 'POST' "/tags/$arn" '{"tags":{"aws:reserved":"1"}}' 400 | Out-Null
    Req 'DELETE' "/tags/${arn}?tagKeys=team" '' 200 | Out-Null
    Req 'GET' "/tags/$arn" '' 200 '"env":"smoke"' | Out-Null

    Req 'DELETE' '/signing-profiles/demo' '' 200 | Out-Null
    Req 'GET' '/signing-profiles/demo' '' 200 '"status":"Canceled"' | Out-Null
    Req 'GET' '/signing-profiles' '' 200 '"profiles":\[\]' | Out-Null
    Req 'GET' '/signing-profiles?includeCanceled=true' '' 200 '"profiles":\[{' | Out-Null

    # S3 path-style routing still reaches the dispatch fallback after the literal signer routes.
    Req 'PUT' '/s3-signer-check' '' 200 | Out-Null
    Req 'GET' '/s3-signer-check' '' 200 '<ListBucketResult' | Out-Null

    Write-Host ''
    if ($script:fail -eq 0) { Write-Host 'SMOKE PASS'; exit 0 }
    Write-Host "SMOKE FAIL $($script:fail)"
    exit 1
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
