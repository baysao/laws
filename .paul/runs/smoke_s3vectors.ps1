$ErrorActionPreference = 'Stop'
$port = 4599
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
    function Post([string]$op, [string]$body, [int]$want) {
        try {
            $r = Invoke-WebRequest -Uri "$base/$op" -Method Post -ContentType 'application/json' `
                -Body ([Text.Encoding]::UTF8.GetBytes($body)) -UseBasicParsing -TimeoutSec 10
            $got = [int]$r.StatusCode
            $text = $r.Content
        } catch {
            $resp = $_.Exception.Response
            if ($null -eq $resp) { Write-Host "FAIL $op transport: $($_.Exception.Message)"; $script:fail++; return }
            $got = [int]$resp.StatusCode
            $reader = New-Object IO.StreamReader($resp.GetResponseStream())
            $text = $reader.ReadToEnd()
        }
        if ($got -eq $want) {
            Write-Host "PASS $op $got"
        } else {
            Write-Host "FAIL $op want=$want got=$got body=$text"
            $script:fail++
        }
    }

    $bucketArn = 'arn:aws:s3vectors:us-east-1:000000000000:bucket/smoke'

    Post 'CreateVectorBucket' '{"vectorBucketName":"smoke"}' 200
    Post 'CreateVectorBucket' '{"vectorBucketName":"smoke"}' 409
    Post 'CreateVectorBucket' '{"vectorBucketName":"other"}' 200
    Post 'GetVectorBucket' '{"vectorBucketName":"smoke"}' 200
    Post 'GetVectorBucket' '{"vectorBucketName":"nope"}' 404
    Post 'ListVectorBuckets' '{"maxResults":10}' 200
    Post 'CreateIndex' '{"vectorBucketName":"smoke","indexName":"idx","dimension":3,"distanceMetric":"cosine"}' 200
    Post 'CreateIndex' '{"vectorBucketName":"smoke","indexName":"idx","dimension":3,"distanceMetric":"cosine"}' 409
    Post 'GetIndex' '{"vectorBucketName":"smoke","indexName":"idx"}' 200
    Post 'ListIndexes' '{"vectorBucketName":"smoke"}' 200
    Post 'PutVectors' '{"vectorBucketName":"smoke","indexName":"idx","vectors":[{"key":"a","data":{"float32":[1.0,0.0,0.0]},"metadata":{"kind":"docs"}},{"key":"b","data":{"float32":[0.0,1.0,0.0]},"metadata":{"kind":"img"}}]}' 200
    Post 'GetVectors' '{"vectorBucketName":"smoke","indexName":"idx","keys":["a"],"returnData":true}' 200
    Post 'ListVectors' '{"vectorBucketName":"smoke","indexName":"idx","maxResults":10}' 200
    Post 'QueryVectors' '{"vectorBucketName":"smoke","indexName":"idx","queryVector":{"float32":[1.0,0.0,0.0]},"topK":2,"returnMetadata":true}' 200
    Post 'QueryVectors' '{"vectorBucketName":"smoke","indexName":"idx","queryVector":{"float32":[1.0,0.0,0.0]},"topK":2,"filter":{"kind":{"$eq":"img"}}}' 200
    Post 'PutVectorBucketPolicy' '{"vectorBucketName":"smoke","policy":"{\"Version\":\"2012-10-17\"}"}' 200
    Post 'GetVectorBucketPolicy' '{"vectorBucketName":"smoke"}' 200
    Post 'DeleteVectorBucketPolicy' '{"vectorBucketName":"smoke"}' 200
    Post 'TagResource' ("{`"resourceArn`":`"$bucketArn`",`"tags`":{`"env`":`"test`"}}") 200
    Post 'ListTagsForResource' ("{`"resourceArn`":`"$bucketArn`"}") 200
    Post 'UntagResource' ("{`"resourceArn`":`"$bucketArn`",`"tagKeys`":[`"env`"]}") 200
    Post 'DeleteVectors' '{"vectorBucketName":"smoke","indexName":"idx","keys":["a"]}' 200
    Post 'DeleteIndex' '{"vectorBucketName":"smoke","indexName":"idx"}' 200
    Post 'DeleteVectorBucket' '{"vectorBucketName":"smoke"}' 200
    Post 'DeleteVectorBucket' '{"vectorBucketName":"other"}' 200

    Write-Host ''
    if ($script:fail -eq 0) { Write-Host 'SMOKE PASS'; exit 0 }
    Write-Host "SMOKE FAIL $($script:fail)"
    exit 1
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
