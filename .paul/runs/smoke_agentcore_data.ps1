$ErrorActionPreference = 'Stop'
$port = 4631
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

    function Has([string]$name, [string]$text, [string]$needle) {
        Expect $name ($text.Contains($needle)) "missing '$needle' in $text"
    }

    function Lacks([string]$name, [string]$text, [string]$needle) {
        Expect $name (-not $text.Contains($needle)) "found '$needle'"
    }

    function Req([string]$method, [string]$path, [string]$body, [int]$want, [string]$contains = '', [hashtable]$extra = @{}) {
        $headers = @{
            'Authorization' = 'AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/bedrock-agentcore/aws4_request, SignedHeaders=host, Signature=00'
        }
        foreach ($key in $extra.Keys) { $headers[$key] = $extra[$key] }
        $params = @{
            Uri = "$base$path"
            Method = $method
            Headers = $headers
            UseBasicParsing = $true
            TimeoutSec = 10
        }
        if ($null -ne $body -and $body -ne '') {
            $params['ContentType'] = 'application/json'
            $params['Body'] = [Text.Encoding]::UTF8.GetBytes($body)
        }
        try {
            $r = Invoke-WebRequest @params
            $got = [int]$r.StatusCode
            $text = AsText $r.Content
            $script:lastHeaders = $r.Headers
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
            $script:lastHeaders = $resp.Headers
        }
        $ok = ($got -eq $want)
        if ($ok -and $contains -ne '' -and $text -notmatch $contains) { $ok = $false }
        if ($ok) { Write-Host "PASS $method $path $got" }
        else { Write-Host "FAIL $method $path want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    function HeaderValue([string]$name) {
        $headers = $script:lastHeaders
        if ($null -eq $headers) { return '' }
        try {
            $value = $headers[$name]
            if ($null -ne $value) { return [string]$value }
        } catch { }
        try {
            $value = $headers[$name.ToLower()]
            if ($null -ne $value) { return [string]$value }
        } catch { }
        return ''
    }

    function Extract([string]$pattern, [string]$text) {
        return ([regex]$pattern).Match($text).Groups[1].Value
    }

    function EventIds([string]$text) {
        $matches = [regex]::Matches($text, '"eventId":"([^"]+)"')
        $ids = @()
        foreach ($m in $matches) { $ids += $m.Groups[1].Value }
        return ,$ids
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

    function DecodeFrames([byte[]]$bytes) {
        $result = New-Object PSObject -Property @{ CrcOk = $true; Events = @(); Payloads = @() }
        $offset = 0
        while ($offset -lt $bytes.Length) {
            $total = [int](U32 $bytes $offset)
            $headerLen = [int](U32 $bytes ($offset + 4))
            if ($total -le 0 -or ($offset + $total) -gt $bytes.Length) { $result.CrcOk = $false; break }
            if ([uint32](U32 $bytes ($offset + 8)) -ne [uint32](Crc32 (Slice $bytes $offset 8))) { $result.CrcOk = $false }
            if ([uint32](U32 $bytes ($offset + $total - 4)) -ne [uint32](Crc32 (Slice $bytes $offset ($total - 4)))) { $result.CrcOk = $false }
            $pos = $offset + 12
            $headersEnd = $pos + $headerLen
            $eventType = ''
            while ($pos -lt $headersEnd) {
                $nameLen = [int]$bytes[$pos]; $pos += 1
                $name = [Text.Encoding]::ASCII.GetString((Slice $bytes $pos $nameLen)); $pos += $nameLen
                $pos += 1
                $valueLen = U16 $bytes $pos; $pos += 2
                $value = [Text.Encoding]::ASCII.GetString((Slice $bytes $pos $valueLen)); $pos += $valueLen
                if ($name -eq ':event-type') { $eventType = $value }
            }
            $payload = [Text.Encoding]::UTF8.GetString((Slice $bytes $headersEnd ($offset + $total - 4 - $headersEnd)))
            $result.Events += $eventType
            $result.Payloads += $payload
            $offset += $total
        }
        return $result
    }

    # Create a memory (01-27) to hold events.
    $memory = Req 'POST' '/memories/create' '{"name":"events","eventExpiryDuration":30}' 202
    $memoryId = Extract '"id":"([^"]+)"' $memory
    if ($memoryId -notmatch '^events-[A-Za-z0-9]{10}$') { Write-Host "FAIL memory id '$memoryId'"; $script:fail++ }
    Has 'memory created active' $memory '"status":"ACTIVE"'

    # AC-4: unknown and malformed memory ids.
    $eventBody = '{"actorId":"a1","sessionId":"s1","eventTimestamp":1700000000.5,"payload":[{"conversational":{"content":{"text":"hello"},"role":"USER"}}]}'
    $unknown = Req 'POST' '/memories/missing-abcdefghij/events' $eventBody 404 'ResourceNotFoundException'
    Has 'unknown memory message' $unknown '"message":"Memory not found: missing-abcdefghij"'
    $malformed = Req 'POST' '/memories/bad/events' $eventBody 400 'ValidationException'
    Has 'malformed memory message' $malformed '"message":"Invalid memoryId: not a valid memory ID or ARN"'

    # AC-2: three events in one session, newest first, with paging.
    $eventIds = @()
    $timestamps = @(1700000000.5, 1700000001.5, 1700000002.5)
    $texts = @('first', 'second', 'third')
    for ($i = 0; $i -lt 3; $i++) {
        $body = '{"actorId":"a1","sessionId":"s1","eventTimestamp":' + $timestamps[$i] + ',"payload":[{"conversational":{"content":{"text":"' + $texts[$i] + '"},"role":"USER"}}]}'
        $created = Req 'POST' "/memories/$memoryId/events" $body 201
        $eventId = Extract '"eventId":"([^"]+)"' $created
        if ($eventId -notmatch '^\d{19}#[0-9a-f]{8}$') { Write-Host "FAIL event id '$eventId'"; $script:fail++ }
        $eventIds += $eventId
        Has "event $i memoryId" $created ('"memoryId":"' + $memoryId + '"')
        Has "event $i actorId" $created '"actorId":"a1"'
        Has "event $i sessionId" $created '"sessionId":"s1"'
        Has "event $i branch default" $created '"branch":{"name":"main"}'
    }
    $listed = Req 'POST' "/memories/$memoryId/actor/a1/sessions/s1" '{}' 200
    $listedIds = EventIds $listed
    Expect 'event list has three' ($listedIds.Count -eq 3) ($listedIds -join ',')
    Expect 'event list newest first' (($listedIds -join ',') -eq (@($eventIds[2], $eventIds[1], $eventIds[0]) -join ',')) ($listedIds -join ',')
    Has 'event list keeps payload' $listed '"payload":[{"conversational":{"content":{"text":"third"},"role":"USER"}}]'

    $firstPage = Req 'POST' "/memories/$memoryId/actor/a1/sessions/s1" '{"maxResults":2}' 200
    $firstPageIds = EventIds $firstPage
    $token = Extract '"nextToken":"([^"]+)"' $firstPage
    Expect 'first page size' ($firstPageIds.Count -eq 2) ($firstPageIds -join ',')
    Expect 'first page nextToken' ($token -eq $eventIds[1]) "token=$token"
    $nextBody = '{"maxResults":2,"nextToken":"' + $token + '"}'
    $secondPage = Req 'POST' "/memories/$memoryId/actor/a1/sessions/s1" $nextBody 200
    $secondPageIds = EventIds $secondPage
    Expect 'second page size' ($secondPageIds.Count -eq 1 -and $secondPageIds[0] -eq $eventIds[0]) ($secondPageIds -join ',')
    Lacks 'second page has no token' $secondPage '"nextToken"'

    $noPayload = Req 'POST' "/memories/$memoryId/actor/a1/sessions/s1" '{"includePayloads":false}' 200
    Lacks 'includePayloads false removes payload' $noPayload '"payload"'
    Has 'includePayloads false keeps events' $noPayload ('"eventId":"' + $eventIds[2] + '"')

    $badMax0 = Req 'POST' "/memories/$memoryId/actor/a1/sessions/s1" '{"maxResults":0}' 400
    Has 'maxResults zero message' $badMax0 "Value '0' at 'maxResults' failed to satisfy constraint: Member must have value greater than or equal to 1"
    $badMax101 = Req 'POST' "/memories/$memoryId/actor/a1/sessions/s1" '{"maxResults":101}' 400
    Has 'maxResults large message' $badMax101 "Value '101' at 'maxResults' failed to satisfy constraint: Member must have value less than or equal to 100"
    $badToken = Req 'POST' "/memories/$memoryId/actor/a1/sessions/s1" '{"nextToken":"nope"}' 400 'nextToken is not valid'

    # Validation of create event.
    $eventMissingPayload = Req 'POST' "/memories/$memoryId/events" '{"actorId":"a1","sessionId":"s1","eventTimestamp":1700000000.0}' 400 'payload is required'
    $eventMissingActor = Req 'POST' "/memories/$memoryId/events" '{"sessionId":"s1","eventTimestamp":1700000000.0,"payload":[]}' 400 'actorId is required'
    $eventMissingTime = Req 'POST' "/memories/$memoryId/events" '{"actorId":"a1","sessionId":"s1","payload":[]}' 400 'eventTimestamp is required'
    $payload101 = '{"actorId":"a1","sessionId":"s1","eventTimestamp":1700000000.0,"payload":[' + ((1..101 | ForEach-Object { '{}' }) -join ',') + ']}'
    $eventTooMany = Req 'POST' "/memories/$memoryId/events" $payload101 400 'payload must have at most 100 items'
    $emptyPayload = Req 'POST' "/memories/$memoryId/events" '{"actorId":"a9","sessionId":"s9","eventTimestamp":1700000009.0,"payload":[]}' 201
    Has 'empty payload allowed' $emptyPayload '"payload":[]'

    # AC-3: isolation across sessions and actors.
    $s2 = Req 'POST' "/memories/$memoryId/events" '{"actorId":"a1","sessionId":"s2","eventTimestamp":1700000010.5,"payload":[{"conversational":{"content":{"text":"session two"},"role":"USER"}}]}' 201
    $s2Id = Extract '"eventId":"([^"]+)"' $s2
    $a2 = Req 'POST' "/memories/$memoryId/events" '{"actorId":"a2","sessionId":"s1","eventTimestamp":1700000011.5,"payload":[{"conversational":{"content":{"text":"actor two"},"role":"USER"}}]}' 201
    $a2Id = Extract '"eventId":"([^"]+)"' $a2
    $iso1 = Req 'POST' "/memories/$memoryId/actor/a1/sessions/s1" '{}' 200
    $iso1Ids = EventIds $iso1
    Expect 'session actor isolation' (($iso1Ids -join ',') -eq (@($eventIds[2], $eventIds[1], $eventIds[0]) -join ',')) ($iso1Ids -join ',')
    $iso2 = Req 'POST' "/memories/$memoryId/actor/a1/sessions/s2" '{}' 200
    $iso2Ids = EventIds $iso2
    Expect 'session isolation two' ($iso2Ids.Count -eq 1 -and $iso2Ids[0] -eq $s2Id) ($iso2Ids -join ',')
    $iso3 = Req 'POST' "/memories/$memoryId/actor/a2/sessions/s1" '{}' 200
    $iso3Ids = EventIds $iso3
    Expect 'actor isolation two' ($iso3Ids.Count -eq 1 -and $iso3Ids[0] -eq $a2Id) ($iso3Ids -join ',')
    $isoEmpty = Req 'POST' "/memories/$memoryId/actor/a1/sessions/nosession" '{}' 200
    $isoEmptyIds = EventIds $isoEmpty
    Expect 'unknown session empty' ($isoEmptyIds.Count -eq 0 -and $isoEmpty.Contains('"events":[]')) $isoEmpty

    # AC-5: get and delete an event.
    $encodedE2 = [Uri]::EscapeDataString($eventIds[1])
    $getEvent = Req 'GET' "/memories/$memoryId/actor/a1/sessions/s1/events/$encodedE2" '' 200
    Has 'event get payload' $getEvent '"text":"second"'
    Has 'event get id' $getEvent ('"eventId":"' + $eventIds[1] + '"')
    $wrongActor = Req 'GET' "/memories/$memoryId/actor/a2/sessions/s1/events/$encodedE2" '' 404 'ResourceNotFoundException'
    Has 'wrong actor cannot read' $wrongActor ('"message":"Unable to find event with id ' + $eventIds[1] + '"')
    $deleteEvent = Req 'DELETE' "/memories/$memoryId/actor/a1/sessions/s1/events/$encodedE2" '' 200
    Has 'event delete echoes id' $deleteEvent ('{"eventId":"' + $eventIds[1] + '"}')
    $goneEvent = Req 'GET' "/memories/$memoryId/actor/a1/sessions/s1/events/$encodedE2" '' 404 'ResourceNotFoundException'
    Has 'deleted event message' $goneEvent ('"message":"Unable to find event with id ' + $eventIds[1] + '"')
    $afterDelete = Req 'POST' "/memories/$memoryId/actor/a1/sessions/s1" '{}' 200
    $afterIds = EventIds $afterDelete
    Expect 'list after delete has two' (($afterIds -join ',') -eq (@($eventIds[2], $eventIds[0]) -join ',')) ($afterIds -join ',')

    # AC-1: InvokeAgentRuntime with percent-encoded and raw ARNs.
    $runtimeBody = '{"agentRuntimeName":"invoke_agent","agentRuntimeArtifact":{"containerConfiguration":{"containerUri":"repo/agent:latest"}},"networkConfiguration":{"networkMode":"PUBLIC"},"roleArn":"arn:aws:iam::000000000000:role/agentcore"}'
    $runtime = Req 'PUT' '/runtimes/' $runtimeBody 202
    $runtimeArn = Extract '"agentRuntimeArn":"([^"]+)"' $runtime
    $session = 'session-abc-1234567890'
    $encodedArn = [Uri]::EscapeDataString($runtimeArn)
    $invoke = Req 'POST' "/runtimes/$encodedArn/invocations" '{"input":"hi"}' 200 '' @{ 'X-Amzn-Bedrock-AgentCore-Runtime-Session-Id' = $session }
    Has 'invoke canned body encoded' $invoke '{"output":"yes"}'
    Expect 'invoke echoes session encoded' ((HeaderValue 'x-amzn-bedrock-agentcore-runtime-session-id') -eq $session) (HeaderValue 'x-amzn-bedrock-agentcore-runtime-session-id')
    $rawSession = 'session-raw-abcdefghijk'
    $invokeRaw = Req 'POST' "/runtimes/$runtimeArn/invocations" 'ignored opaque payload' 200 '' @{ 'X-Amzn-Bedrock-AgentCore-Runtime-Session-Id' = $rawSession }
    Has 'invoke canned body raw' $invokeRaw '{"output":"yes"}'
    Expect 'invoke echoes session raw' ((HeaderValue 'x-amzn-bedrock-agentcore-runtime-session-id') -eq $rawSession) (HeaderValue 'x-amzn-bedrock-agentcore-runtime-session-id')
    $noSession = Req 'POST' "/runtimes/${runtimeArn}/invocations?qualifier=DEFAULT&accountId=000000000000" '' 200
    Has 'invoke without session body' $noSession '{"output":"yes"}'
    Expect 'invoke without session omits echo' ((HeaderValue 'x-amzn-bedrock-agentcore-runtime-session-id') -eq '') (HeaderValue 'x-amzn-bedrock-agentcore-runtime-session-id')

    # InvokeHarness event stream and validation.
    $harness = Req 'POST' '/harnesses' '{"harnessName":"datasmoke","executionRoleArn":"arn:aws:iam::000000000000:role/agentcore"}' 201
    $harnessArn = Extract '"arn":"([^"]+)"' $harness
    $harnessSession = 'session-0123456789012345678901234567890123456789'
    $missingHarness = Req 'POST' '/harnesses/invoke' '{"messages":[]}' 400 '' @{ 'X-Amzn-Bedrock-AgentCore-Runtime-Session-Id' = $harnessSession }
    Has 'harness missing arn' $missingHarness 'harnessArn is required'
    $badHarnessArn = Req 'POST' '/harnesses/invoke?harnessArn=bad' '{"messages":[]}' 400 '' @{ 'X-Amzn-Bedrock-AgentCore-Runtime-Session-Id' = $harnessSession }
    Has 'harness bad arn' $badHarnessArn 'Invalid harness ARN format.'
    $missingSession = Req 'POST' "/harnesses/invoke?harnessArn=$([Uri]::EscapeDataString($harnessArn))" '{"messages":[]}' 400
    Has 'harness missing session' $missingSession 'runtimeSessionId is required'
    $shortSession = Req 'POST' "/harnesses/invoke?harnessArn=$([Uri]::EscapeDataString($harnessArn))" '{"messages":[]}' 400 '' @{ 'X-Amzn-Bedrock-AgentCore-Runtime-Session-Id' = 'short' }
    Has 'harness short session' $shortSession 'runtimeSessionId must be 33 to 100 characters and match [a-zA-Z0-9][a-zA-Z0-9-_]*'
    $missingMessages = Req 'POST' "/harnesses/invoke?harnessArn=$([Uri]::EscapeDataString($harnessArn))" '{}' 400 '' @{ 'X-Amzn-Bedrock-AgentCore-Runtime-Session-Id' = $harnessSession }
    Has 'harness missing messages' $missingMessages 'messages is required'

    $harnessBody = '{"messages":[{"role":"assistant","content":[{"text":"ignored"}]},{"role":"user","content":[{"text":"hello "},{"text":"world"}]}]}'
    $bodyFile = Join-Path $env:TEMP "laws_harness_req_$PID.json"
    $streamFile = Join-Path $env:TEMP "laws_harness_stream_$PID.bin"
    $headerFile = Join-Path $env:TEMP "laws_harness_hdr_$PID.txt"
    [IO.File]::WriteAllBytes($bodyFile, [Text.Encoding]::UTF8.GetBytes($harnessBody))
    $invokeUrl = "$base/harnesses/invoke?harnessArn=$([Uri]::EscapeDataString($harnessArn))"
    $code = & curl.exe -s -D $headerFile -o $streamFile -w '%{http_code}' -X POST `
        -H 'Authorization: AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/bedrock-agentcore/aws4_request, SignedHeaders=host, Signature=00' `
        -H "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id: $harnessSession" `
        -H 'Content-Type: application/json' --data-binary "@$bodyFile" $invokeUrl
    Expect 'harness invoke status' ([string]$code -eq '200') "got '$code'"
    $streamHeaderText = [IO.File]::ReadAllText($headerFile)
    Expect 'harness invoke content-type' ($streamHeaderText -match '(?im)^content-type:\s*application/vnd\.amazon\.eventstream') $streamHeaderText
    Expect 'harness invoke echoes session' ($streamHeaderText -match ('(?im)^x-amzn-bedrock-agentcore-runtime-session-id:\s*' + [regex]::Escape($harnessSession))) $streamHeaderText
    $bytes = [IO.File]::ReadAllBytes($streamFile)
    $decoded = DecodeFrames $bytes
    Expect 'harness stream CRCs valid' ($decoded.CrcOk -and $bytes.Length -gt 0) "crc=$($decoded.CrcOk) len=$($bytes.Length)"
    Expect 'harness stream starts correctly' ($decoded.Events.Count -ge 6 -and $decoded.Events[0] -eq 'messageStart' -and $decoded.Events[1] -eq 'contentBlockStart' -and $decoded.Events[$decoded.Events.Count - 1] -eq 'metadata' -and $decoded.Events[$decoded.Events.Count - 2] -eq 'messageStop') ($decoded.Events -join ',')
    $replyText = ''
    for ($i = 0; $i -lt $decoded.Events.Count; $i++) {
        if ($decoded.Events[$i] -eq 'contentBlockDelta') {
            $delta = $decoded.Payloads[$i] | ConvertFrom-Json
            $replyText += [string]$delta.delta.text
        }
    }
    Expect 'harness reply echoes last user message' ($replyText -eq 'You said: hello world') "got '$replyText'"
    $metadata = $decoded.Payloads[$decoded.Events.Count - 1] | ConvertFrom-Json
    Expect 'harness metadata usage' (([int]$metadata.usage.inputTokens -eq 5) -and ([int]$metadata.usage.outputTokens -eq 5) -and ([int]$metadata.usage.totalTokens -eq 10) -and ([int]$metadata.metrics.latencyMs -eq 1)) $decoded.Payloads[$decoded.Events.Count - 1]

    # Empty messages still streams the empty reply.
    [IO.File]::WriteAllBytes($bodyFile, [Text.Encoding]::UTF8.GetBytes('{"messages":[]}'))
    $code = & curl.exe -s -o $streamFile -w '%{http_code}' -X POST `
        -H 'Authorization: AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/bedrock-agentcore/aws4_request, SignedHeaders=host, Signature=00' `
        -H "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id: $harnessSession" `
        -H 'Content-Type: application/json' --data-binary "@$bodyFile" $invokeUrl
    Expect 'harness empty invoke status' ([string]$code -eq '200') "got '$code'"
    $emptyDecoded = DecodeFrames ([IO.File]::ReadAllBytes($streamFile))
    $emptyReply = ''
    for ($i = 0; $i -lt $emptyDecoded.Events.Count; $i++) {
        if ($emptyDecoded.Events[$i] -eq 'contentBlockDelta') {
            $delta = $emptyDecoded.Payloads[$i] | ConvertFrom-Json
            $emptyReply += [string]$delta.delta.text
        }
    }
    Expect 'harness empty reply' ($emptyReply -eq 'No user message was supplied.') "got '$emptyReply'"
    Remove-Item -LiteralPath $bodyFile, $streamFile, $headerFile -ErrorAction SilentlyContinue

    # Cleanup the memory.
    $memoryDelete = Req 'DELETE' "/memories/${memoryId}/delete" '' 202
    Has 'memory deleted' $memoryDelete '"status":"DELETING"'

    if ($script:fail -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "$($script:fail) FAILURES" }
} finally {
    if ($null -ne $proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
}
