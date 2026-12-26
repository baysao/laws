$ErrorActionPreference = 'Stop'
$port = 4626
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

    function Bdr([string]$path, [string]$body, [int]$want, [string]$contains = '', [string]$region = 'us-east-1') {
        $headers = @{
            'Authorization' = "AWS4-HMAC-SHA256 Credential=AKID/20260101/$region/bedrock/aws4_request, SignedHeaders=host, Signature=00"
        }
        try {
            $r = Invoke-WebRequest -Uri "$base$path" -Method Post -Headers $headers `
                -ContentType 'application/json' `
                -Body ([Text.Encoding]::UTF8.GetBytes($body)) -UseBasicParsing -TimeoutSec 10
            $got = [int]$r.StatusCode
            $text = AsText $r.Content
            $script:lastHeaders = $r.Headers
        } catch {
            $resp = $_.Exception.Response
            if ($null -eq $resp) { Write-Host "FAIL $path transport: $($_.Exception.Message)"; $script:fail++; return '' }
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
        if ($ok) { Write-Host "PASS $path $got" }
        else { Write-Host "FAIL $path want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    function HeaderIs([string]$name, [string]$want) {
        $value = ''
        if ($null -ne $script:lastHeaders) { $value = [string]$script:lastHeaders[$name] }
        Expect "header $name = $want" ($value -eq $want) "got '$value'"
    }

    function Crc32([byte[]]$data) {
        [int64]$crc = 4294967295
        foreach ($b in $data) {
            $crc = $crc -bxor [int64]$b
            for ($k = 0; $k -lt 8; $k++) {
                if (($crc -band 1) -ne 0) { $crc = (($crc -shr 1) -bxor 3988292384) } else { $crc = $crc -shr 1 }
            }
        }
        return [uint32]($crc -bxor 4294967295)
    }

    function Slice([byte[]]$data, [int]$start, [int]$length) {
        $out = New-Object byte[] $length
        if ($length -gt 0) { [Array]::Copy($data, $start, $out, 0, $length) }
        return ,$out
    }

    function U32([byte[]]$data, [int]$offset) {
        return ([int64]$data[$offset] -shl 24) -bor ([int64]$data[$offset + 1] -shl 16) -bor ([int64]$data[$offset + 2] -shl 8) -bor [int64]$data[$offset + 3]
    }

    function U16([byte[]]$data, [int]$offset) {
        return ([int]$data[$offset] -shl 8) -bor [int]$data[$offset + 1]
    }

    # AC-1: Converse with a percent-encoded inference-profile ARN.
    $profileArn = 'arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet-20241022-v2:0'
    $encodedArn = [Uri]::EscapeDataString($profileArn)
    $converseBody = '{"messages":[{"role":"user","content":[{"text":"hello"}]}]}'
    $converse = Bdr "/model/$encodedArn/converse" $converseBody 200 '(?=[\s\S]*"text":"laws stub response for model=arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet-20241022-v2:0")(?=[\s\S]*"role":"assistant")(?=[\s\S]*"stopReason":"end_turn")(?=[\s\S]*"inputTokens":10)(?=[\s\S]*"outputTokens":12)(?=[\s\S]*"totalTokens":22)(?=[\s\S]*"latencyMs":1)'
    Expect 'Converse model id decoded from ARN' ($converse -match [regex]::Escape("laws stub response for model=$profileArn"))

    # AC-2: Validation.
    $noMessages = Bdr "/model/$encodedArn/converse" '{"messages":[]}' 400 '(?=[\s\S]*"__type":"ValidationException")(?=[\s\S]*"message":"messages is required and must be a non-empty array\.")'
    Expect 'empty messages ValidationException code' ($script:lastHeaders['x-amzn-errortype'] -eq 'ValidationException')
    $dupTool = Bdr "/model/$encodedArn/converse" '{"messages":[{"role":"user","content":[{"text":"hi"}]}],"toolConfig":{"tools":[{"toolSpec":{"name":"lookup"}},{"toolSpec":{"name":"lookup"}}]}}' 400 '(?=[\s\S]*"message":"The tool lookup is already defined at toolConfig.tools.1\.")'
    $badToolName = Bdr "/model/$encodedArn/converse" '{"messages":[{"role":"user","content":[{"text":"hi"}]}],"toolConfig":{"tools":[{"toolSpec":{"name":"bad name"}}]}}' 400 '(?=[\s\S]*"message":"1 validation error detected: Value ''bad name'' at ''toolConfig.tools.1.member.toolSpec.name'' failed to satisfy constraint: Member must satisfy regular expression pattern: \[a-zA-Z0-9_-\]\+")'
    $toolNoConfig = Bdr "/model/$encodedArn/converse" '{"messages":[{"role":"user","content":[{"toolUse":{"toolUseId":"t1"}}]}]}' 400 '(?=[\s\S]*"message":"The toolConfig field must be defined when using toolUse and toolResult content blocks\.")'
    $history = Bdr "/model/$encodedArn/converse" '{"messages":[{"role":"user","content":[{"toolUse":{"toolUseId":"a"}},{"toolUse":{"toolUseId":"b"}}]},{"role":"user","content":[{"toolResult":{"toolUseId":"a"}},{"toolResult":{"toolUseId":"z"}}]}],"toolConfig":{"tools":[{"toolSpec":{"name":"lookup"}}]}}' 400 '(?=[\s\S]*"message":"Expected toolResult blocks at messages.1.content for the following Ids: b, but found: z")'
    $malformed = Bdr "/model/$encodedArn/converse" '{oops' 400 '(?=[\s\S]*"__type":"ValidationException")(?=[\s\S]*"Malformed request body:)'

    # AC-3: ConverseStream event-stream framing and CRCs.
    $bodyFile = Join-Path $env:TEMP "laws_bedrock_stream_req_$PID.json"
    $streamFile = Join-Path $env:TEMP "laws_bedrock_stream_$PID.bin"
    $headerFile = Join-Path $env:TEMP "laws_bedrock_stream_hdr_$PID.txt"
    [IO.File]::WriteAllBytes($bodyFile, [Text.Encoding]::UTF8.GetBytes($converseBody))
    $streamUrl = "$base/model/$encodedArn/converse-stream"
    $streamCode = & curl.exe -s -D $headerFile -o $streamFile -w '%{http_code}' -X POST `
        -H 'Authorization: AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/bedrock/aws4_request, SignedHeaders=host, Signature=00' `
        -H 'Content-Type: application/json' --data-binary "@$bodyFile" $streamUrl
    Expect 'ConverseStream status 200' ([string]$streamCode -eq '200') "got '$streamCode'"
    $streamHeadersText = [IO.File]::ReadAllText($headerFile)
    Expect 'ConverseStream content-type' ($streamHeadersText -match '(?im)^content-type:\s*application/vnd\.amazon\.eventstream') $streamHeadersText
    Remove-Item -LiteralPath $bodyFile, $headerFile -ErrorAction SilentlyContinue
    $bytes = [IO.File]::ReadAllBytes($streamFile)
    Remove-Item -LiteralPath $streamFile -ErrorAction SilentlyContinue
    Expect 'ConverseStream non-empty body' ($bytes.Length -gt 0)
    $offset = 0
    $events = @()
    $payloads = @()
    $crcOk = $true
    while ($offset -lt $bytes.Length) {
        $total = [int](U32 $bytes $offset)
        $headerLen = [int](U32 $bytes ($offset + 4))
        if ($total -le 0 -or ($offset + $total) -gt $bytes.Length) { $crcOk = $false; break }
        $preludeCrc = [uint32](U32 $bytes ($offset + 8))
        if ($preludeCrc -ne [uint32](Crc32 (Slice $bytes $offset 8))) { $crcOk = $false }
        $messageCrc = [uint32](U32 $bytes ($offset + $total - 4))
        if ($messageCrc -ne [uint32](Crc32 (Slice $bytes $offset ($total - 4)))) { $crcOk = $false }
        $pos = $offset + 12
        $headersEnd = $pos + $headerLen
        $eventType = ''
        $headerOk = $true
        while ($pos -lt $headersEnd) {
            $nameLen = [int]$bytes[$pos]
            $pos += 1
            $name = [Text.Encoding]::ASCII.GetString((Slice $bytes $pos $nameLen))
            $pos += $nameLen
            $valueType = [int]$bytes[$pos]
            if ($valueType -ne 7) { $headerOk = $false }
            $pos += 1
            $valueLen = U16 $bytes $pos
            $pos += 2
            $value = [Text.Encoding]::ASCII.GetString((Slice $bytes $pos $valueLen))
            $pos += $valueLen
            if ($name -eq ':event-type') { $eventType = $value }
        }
        if (-not $headerOk) { $crcOk = $false }
        $payload = [Text.Encoding]::UTF8.GetString((Slice $bytes $headersEnd ($offset + $total - 4 - $headersEnd)))
        $events += $eventType
        $payloads += $payload
        $offset += $total
    }
    Expect 'ConverseStream CRCs and header types valid' $crcOk
    Expect 'ConverseStream event order' (($events -join ',') -eq 'messageStart,contentBlockDelta,contentBlockDelta,contentBlockDelta,contentBlockStop,messageStop,metadata') "got $($events -join ',')"
    if ($events.Count -eq 7) {
        $startPayload = $payloads[0] | ConvertFrom-Json
        Expect 'ConverseStream messageStart role' ($startPayload.role -eq 'assistant')
        $streamText = ''
        foreach ($idx in 1, 2, 3) {
            $delta = $payloads[$idx] | ConvertFrom-Json
            if ([int]$delta.contentBlockIndex -eq 0) { $streamText += [string]$delta.delta.text }
        }
        Expect 'ConverseStream delta text' ($streamText -eq "laws stub response for model=$profileArn") "got '$streamText'"
        $stopBlock = $payloads[4] | ConvertFrom-Json
        Expect 'ConverseStream contentBlockStop index' ([int]$stopBlock.contentBlockIndex -eq 0)
        $stopMessage = $payloads[5] | ConvertFrom-Json
        Expect 'ConverseStream messageStop reason' ($stopMessage.stopReason -eq 'end_turn')
        $metadata = $payloads[6] | ConvertFrom-Json
        Expect 'ConverseStream metadata usage' (([int]$metadata.usage.inputTokens -eq 10) -and ([int]$metadata.usage.outputTokens -eq 12) -and ([int]$metadata.usage.totalTokens -eq 22) -and ([int]$metadata.metrics.latencyMs -eq 1))
    }

    # AC-4: InvokeModel shapes for Anthropic and other model ids.
    $anthropicModel = 'anthropic.claude-3-sonnet-20240229-v1:0'
    $anthropicBody = '{"anthropic_version":"bedrock-2023-05-31","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}'
    $anthropic = Bdr "/model/$anthropicModel/invoke" $anthropicBody 200 '(?=[\s\S]*"id":"msg_stub")(?=[\s\S]*"type":"message")(?=[\s\S]*"role":"assistant")(?=[\s\S]*"text":"laws stub response")(?=[\s\S]*"model":"anthropic.claude-3-sonnet-20240229-v1:0")(?=[\s\S]*"stop_reason":"end_turn")(?=[\s\S]*"input_tokens":10)(?=[\s\S]*"output_tokens":12)'
    HeaderIs 'x-amzn-bedrock-input-token-count' '10'
    HeaderIs 'x-amzn-bedrock-output-token-count' '12'
    HeaderIs 'x-amzn-bedrock-cache-read-input-token-count' '0'
    HeaderIs 'x-amzn-bedrock-cache-write-input-token-count' '0'
    HeaderIs 'x-amzn-bedrock-invocation-latency' '1'

    $otherModel = 'meta.llama3-8b-instruct-v1:0'
    $other = Bdr "/model/$otherModel/invoke" '{"prompt":"hi"}' 200 '(?=[\s\S]*"outputs":\[\{"text":"laws stub response"\}\])'
    HeaderIs 'x-amzn-bedrock-input-token-count' '10'
    HeaderIs 'x-amzn-bedrock-output-token-count' '12'
    HeaderIs 'x-amzn-bedrock-invocation-latency' '1'

    # AC-5: InvokeModelWithResponseStream is unsupported.
    $unsupported = Bdr "/model/$anthropicModel/invoke-with-response-stream" $anthropicBody 501 '(?=[\s\S]*"__type":"UnsupportedOperationException")(?=[\s\S]*"message":"InvokeModelWithResponseStream is not supported by laws yet\. Use InvokeModel or Converse instead\.")'
    Expect 'Unsupported stream errortype header' ($script:lastHeaders['x-amzn-errortype'] -eq 'UnsupportedOperationException')

    # CountTokens.
    $countConverse = Bdr "/model/$anthropicModel/count-tokens" '{"input":{"converse":{"messages":[{"role":"user","content":[{"text":"hello world"}]}]}}}' 200 '(?=[\s\S]*"inputTokens":7)'
    $invokePayload = [Text.Encoding]::UTF8.GetBytes('{"messages":[{"role":"user","content":"hi"}]}')
    $b64 = [Convert]::ToBase64String($invokePayload)
    $countInvokeBody = '{"input":{"invokeModel":{"body":"' + $b64 + '"}}}'
    $countInvoke = Bdr "/model/$anthropicModel/count-tokens" $countInvokeBody 200 '(?=[\s\S]*"inputTokens":4)'
    $countNoInput = Bdr "/model/$anthropicModel/count-tokens" '{}' 400 '(?=[\s\S]*"message":"input is required and must be an object\.")'
    $countBoth = Bdr "/model/$anthropicModel/count-tokens" '{"input":{"converse":{},"invokeModel":{}}}' 400 '(?=[\s\S]*"message":"input must specify exactly one of converse or invokeModel\.")'
    $countBadBody = Bdr "/model/$anthropicModel/count-tokens" '{"input":{"invokeModel":{"body":"%%%"}}}' 400 '(?=[\s\S]*"message":"input.invokeModel.body must be valid base64\.")'

    # ApplyGuardrail.
    $guardBody = '{"source":"INPUT","content":[{"text":{"text":"hello"}}]}'
    $guardMissing = Bdr '/guardrail/abcd1234efgh/version/DRAFT/apply' $guardBody 400 '(?=[\s\S]*"__type":"ValidationException")(?=[\s\S]*"message":"The guardrail identifier or version provided in the request does not exist\.")'
    $guardArn = 'arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Aguardrail%2Fabcd1234efgh'
    $guardArnMissing = Bdr "/guardrail/$guardArn/version/1/apply" $guardBody 400 '(?=[\s\S]*"message":"The guardrail identifier or version provided in the request does not exist\.")'
    $guardFormat = Bdr '/guardrail/BAD/version/DRAFT/apply' $guardBody 400 '(?=[\s\S]*"message":"Guardrail was enabled but input is in incorrect format\.")'
    $guardWrongRegion = Bdr '/guardrail/arn%3Aaws%3Abedrock%3Aus-west-2%3A123456789012%3Aguardrail%2Fabcd1234efgh/version/1/apply' $guardBody 400 '(?=[\s\S]*"message":"Guardrail was enabled but input is in incorrect format\.")'
    $guardVersion = Bdr '/guardrail/abcd1234efgh/version/x/apply' $guardBody 400 '(?=[\s\S]*"message":"The provided request is not valid")'
    $guardZeroVersion = Bdr '/guardrail/abcd1234efgh/version/0/apply' $guardBody 400 '(?=[\s\S]*Value ''0'' at ''guardrailVersion'' failed to satisfy constraint: Member must satisfy regular expression pattern: \(\(\[1-9\]\[0-9\]\{0,7\}\)\|\(DRAFT\)\|\(ENFORCED\)\)")'
    $guardEmpty = Bdr '/guardrail/abcd1234efgh/version/DRAFT/apply' '' 400 '(?=[\s\S]*"__type":"ValidationException")(?=[\s\S]*"2 validation errors detected: Value null at ''source'' failed to satisfy constraint: Member must not be null; Value null at ''content'' failed to satisfy constraint: Member must not be null")'
    $guardSource = Bdr '/guardrail/abcd1234efgh/version/DRAFT/apply' '{"source":"BOTH","content":[{"text":{"text":"hi"}}]}' 400 '(?=[\s\S]*Value ''BOTH'' at ''source'' failed to satisfy constraint: Member must satisfy enum value set: \[INPUT, OUTPUT\]")'
    $guardUnion = Bdr '/guardrail/abcd1234efgh/version/DRAFT/apply' '{"source":"INPUT","content":[{"text":{"text":"hi"},"image":{"format":"png","source":{"bytes":"aGk="}}}]}' 400 '(?=[\s\S]*"__type":"ValidationException")(?=[\s\S]*"message":"The input fails to satisfy the constraints specified by Amazon Bedrock\.")'

    if ($script:fail -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "$($script:fail) FAILURES" }
} finally {
    if ($null -ne $proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
}
