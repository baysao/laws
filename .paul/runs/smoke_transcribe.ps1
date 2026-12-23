$ErrorActionPreference = 'Stop'
$port = 4601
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
    function Tx([string]$action, [string]$body, [int]$want) {
        $headers = @{ 'X-Amz-Target' = "Transcribe.$action" }
        try {
            $r = Invoke-WebRequest -Uri "$base/" -Method Post -Headers $headers `
                -ContentType 'application/x-amz-json-1.1' `
                -Body ([Text.Encoding]::UTF8.GetBytes($body)) -UseBasicParsing -TimeoutSec 10
            $got = [int]$r.StatusCode
            $text = $r.Content
        } catch {
            $resp = $_.Exception.Response
            if ($null -eq $resp) { Write-Host "FAIL $action transport: $($_.Exception.Message)"; $script:fail++; return }
            $got = [int]$resp.StatusCode
            $reader = New-Object IO.StreamReader($resp.GetResponseStream())
            $text = $reader.ReadToEnd()
        }
        if ($got -eq $want) {
            Write-Host "PASS $action $got"
        } else {
            Write-Host "FAIL $action want=$want got=$got body=$text"
            $script:fail++
        }
    }

    $jobArn = 'arn:aws:transcribe:us-east-1:000000000000:transcription-job/job1'
    $vocabArn = 'arn:aws:transcribe:us-east-1:000000000000:vocabulary/vocab1'

    Tx 'StartTranscriptionJob' '{"TranscriptionJobName":"job1","Media":{"MediaFileUri":"s3://b/job1.mp4"}}' 200
    Tx 'StartTranscriptionJob' '{"TranscriptionJobName":"job1","Media":{"MediaFileUri":"s3://b/job1.mp4"}}' 400
    Tx 'StartTranscriptionJob' '{"TranscriptionJobName":"job2","Media":{"MediaFileUri":"s3://b/job2.mp4"}}' 200
    Tx 'StartTranscriptionJob' '{"Media":{"MediaFileUri":"s3://b/x.mp4"}}' 400
    Tx 'GetTranscriptionJob' '{"TranscriptionJobName":"job1"}' 200
    Tx 'GetTranscriptionJob' '{"TranscriptionJobName":"absent"}' 400
    Tx 'ListTranscriptionJobs' '{"MaxResults":1}' 200
    Tx 'ListTranscriptionJobs' '{"JobNameContains":"job1"}' 200
    Tx 'ListTranscriptionJobs' '{"Status":"COMPLETED"}' 200
    Tx 'CreateVocabulary' '{"VocabularyName":"vocab1","LanguageCode":"en-US"}' 200
    Tx 'CreateVocabulary' '{"VocabularyName":"vocab1","LanguageCode":"en-US"}' 400
    Tx 'CreateVocabulary' '{"VocabularyName":"vocab2","LanguageCode":"en-GB"}' 200
    Tx 'GetVocabulary' '{"VocabularyName":"vocab1"}' 200
    Tx 'GetVocabulary' '{"VocabularyName":"absent"}' 400
    Tx 'ListVocabularies' '{"NameContains":"vocab"}' 200
    Tx 'ListVocabularies' '{"StateEquals":"READY","MaxResults":1}' 200
    Tx 'TagResource' ("{`"ResourceArn`":`"$jobArn`",`"Tags`":[{`"Key`":`"team`",`"Value`":`"speech`"}]}") 200
    Tx 'ListTagsForResource' ("{`"ResourceArn`":`"$jobArn`"}") 200
    Tx 'TagResource' ("{`"ResourceArn`":`"$jobArn`",`"Tags`":[{`"Key`":`"AWS:owner`",`"Value`":`"x`"}]}") 400
    Tx 'TagResource' ("{`"ResourceArn`":`"$vocabArn`",`"Tags`":[{`"Key`":`"env`",`"Value`":`"test`"}]}") 200
    Tx 'ListTagsForResource' ("{`"ResourceArn`":`"$vocabArn`"}") 200
    Tx 'ListTagsForResource' '{"ResourceArn":"arn:aws:transcribe:us-east-1:000000000000:vocabulary/absent"}' 400
    Tx 'UntagResource' ("{`"ResourceArn`":`"$jobArn`",`"TagKeys`":[`"team`"]}") 200
    Tx 'DeleteTranscriptionJob' '{"TranscriptionJobName":"job2"}' 200
    Tx 'DeleteVocabulary' '{"VocabularyName":"vocab2"}' 200
    Tx 'DeleteTranscriptionJob' '{"TranscriptionJobName":"absent"}' 400
    Tx 'DeleteVocabulary' '{"VocabularyName":"absent"}' 400
    Tx 'NoSuchOperation' '{}' 400

    Write-Host ''
    if ($script:fail -eq 0) { Write-Host 'SMOKE PASS'; exit 0 }
    Write-Host "SMOKE FAIL $($script:fail)"
    exit 1
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
