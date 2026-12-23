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

    function Tx([string]$action, [string]$body) {
        $headers = @{ 'X-Amz-Target' = "Transcribe.$action" }
        try {
            $r = Invoke-WebRequest -Uri "$base/" -Method Post -Headers $headers `
                -ContentType 'application/x-amz-json-1.1' `
                -Body ([Text.Encoding]::UTF8.GetBytes($body)) -UseBasicParsing -TimeoutSec 10
            $got = [int]$r.StatusCode
        } catch {
            $resp = $_.Exception.Response
            if ($null -eq $resp) { Write-Host "$action TRANSPORT"; return }
            $got = [int]$resp.StatusCode
        }
        Write-Host "$action -> $got"
    }

    $jobArn = 'arn:aws:transcribe:us-east-1:000000000000:transcription-job/job1'
    $vocabArn = 'arn:aws:transcribe:us-east-1:000000000000:vocabulary/vocab1'

    Tx 'StartTranscriptionJob' '{"TranscriptionJobName":"job1","Media":{"MediaFileUri":"s3://b/job1.mp4"}}'
    Tx 'GetTranscriptionJob' '{"TranscriptionJobName":"job1"}'
    Tx 'ListTranscriptionJobs' '{}'
    Tx 'CreateVocabulary' '{"VocabularyName":"vocab1","LanguageCode":"en-US"}'
    Tx 'GetVocabulary' '{"VocabularyName":"vocab1"}'
    Tx 'ListVocabularies' '{}'
    Tx 'TagResource' ("{`"ResourceArn`":`"$jobArn`",`"Tags`":[{`"Key`":`"team`",`"Value`":`"speech`"}]}")
    Tx 'ListTagsForResource' ("{`"ResourceArn`":`"$vocabArn`"}")
    Tx 'UntagResource' ("{`"ResourceArn`":`"$jobArn`",`"TagKeys`":[`"team`"]}")
    Tx 'DeleteTranscriptionJob' '{"TranscriptionJobName":"job1"}'
    Tx 'DeleteVocabulary' '{"VocabularyName":"vocab1"}'
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
