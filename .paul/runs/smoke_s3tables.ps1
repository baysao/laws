$ErrorActionPreference = 'Stop'
$port = 4632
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

    function S3Call([string]$method, [string]$path, [string]$body, [int]$want, [string]$contains = '', [string]$service = 's3tables') {
        $headers = @{
            'Authorization' = "AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/$service/aws4_request, SignedHeaders=host, Signature=00"
        }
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
        }
        $ok = ($got -eq $want)
        if ($ok -and $contains -ne '' -and -not $text.Contains($contains)) { $ok = $false }
        if ($ok) { Write-Host "PASS $method $path $got" }
        else { Write-Host "FAIL $method $path want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    function Extract([string]$pattern, [string]$text) {
        return ([regex]$pattern).Match($text).Groups[1].Value
    }

    # AC-5: a real S3 bucket named "buckets" is untouched by s3tables.
    $s3Create = S3Call 'PUT' '/buckets' '' 200 '' 's3'
    $s3List = S3Call 'GET' '/buckets' '' 200 '' 's3'
    Has 's3 list returns XML' $s3List '<ListBucketResult'
    Lacks 's3 list is not s3tables' $s3List 'tableBuckets'
    $s3TablesList = S3Call 'GET' '/buckets' '' 200 '{"tableBuckets":[]}' 's3tables'
    $s3StillList = S3Call 'GET' '/buckets' '' 200 '<ListBucketResult' 's3'

    # Buckets.
    $bucket = S3Call 'PUT' '/buckets' '{"name":"smoke-bucket","tags":{"env":"dev"}}' 200 '{"arn":"arn:aws:s3tables:us-east-1:000000000000:bucket/smoke-bucket"}'
    $bucketArn = Extract '"arn":"([^"]+)"' $bucket
    $encBucket = [Uri]::EscapeDataString($bucketArn)
    $bucketDup = S3Call 'PUT' '/buckets' '{"name":"smoke-bucket"}' 409 'ConflictException'
    Has 'bucket duplicate message' $bucketDup '"message":"The table bucket smoke-bucket already exists."'
    $bucketBadName = S3Call 'PUT' '/buckets' '{"name":"No"}' 400 'BadRequestException'
    Has 'bucket bad name message' $bucketBadName '"message":"Table bucket names must be 3-63 lowercase letters, numbers, or hyphens."'
    $bucketGet = S3Call 'GET' "/buckets/$encBucket" '' 200 '"name":"smoke-bucket"'
    Has 'bucket get arn' $bucketGet ('"arn":"' + $bucketArn + '"')
    Has 'bucket get owner' $bucketGet '"ownerAccountId":"000000000000"'
    Has 'bucket get id' $bucketGet '"tableBucketId":"'
    $bucketList = S3Call 'GET' '/buckets?prefix=smoke' '' 200 '"tableBuckets":[{'
    Has 'bucket list entry' $bucketList '"name":"smoke-bucket"'
    $bucketMissing = S3Call 'GET' '/buckets/arn%3Aaws%3As3tables%3Aus-east-1%3A000000000000%3Abucket%2Fmissing' '' 404 'NotFoundException'
    Has 'bucket missing message' $bucketMissing '"message":"The table bucket does not exist."'

    # Bucket encryption, storage class, metrics, policy, maintenance.
    $enc0 = S3Call 'GET' "/buckets/$encBucket/encryption" '' 200 '{"encryptionConfiguration":{"sseAlgorithm":"AES256"}}'
    $storageClass = S3Call 'GET' "/buckets/$encBucket/storage-class" '' 200 '{"storageClassConfiguration":{"storageClass":"STANDARD"}}'
    $metrics0 = S3Call 'GET' "/buckets/$encBucket/metrics" '' 404 'NotFoundException'
    Has 'metrics missing message' $metrics0 '"message":"No such metric configuration exists"'
    $metricsPut = S3Call 'PUT' "/buckets/$encBucket/metrics" '' 204
    $metrics1 = S3Call 'GET' "/buckets/$encBucket/metrics" '' 200 '"id":"EntireBucket"'
    Has 'metrics arn' $metrics1 ('"tableBucketARN":"' + $bucketArn + '"')
    $metricsDel = S3Call 'DELETE' "/buckets/$encBucket/metrics" '' 204
    $metrics2 = S3Call 'GET' "/buckets/$encBucket/metrics" '' 404 'NotFoundException'

    $policyPut = S3Call 'PUT' "/buckets/$encBucket/policy" '{"resourcePolicy":"{\"Version\":\"2012-10-17\"}"}' 200
    $policyGet = S3Call 'GET' "/buckets/$encBucket/policy" '' 200 '"resourcePolicy":"{\"Version\":\"2012-10-17\"}"'
    $policyMissing = S3Call 'PUT' "/buckets/$encBucket/policy" '{}' 400 'BadRequestException'
    Has 'bucket policy required' $policyMissing '"message":"resourcePolicy is required."'
    $policyDel = S3Call 'DELETE' "/buckets/$encBucket/policy" '' 204
    $policyGone = S3Call 'GET' "/buckets/$encBucket/policy" '' 404 'NotFoundException'
    Has 'bucket policy gone message' $policyGone '"message":"The table bucket policy does not exist."'

    $maintPut = S3Call 'PUT' "/buckets/$encBucket/maintenance/compaction" '{"value":{"status":"enabled"}}' 200
    $maintGet = S3Call 'GET' "/buckets/$encBucket/maintenance" '' 200 '"configuration":{"compaction":{"status":"enabled"}}'
    Has 'bucket maintenance arn' $maintGet ('"tableBucketARN":"' + $bucketArn + '"')

    # Namespaces.
    $nsBody = '{"namespace":["ns"]}'
    $nsCreate = S3Call 'PUT' "/namespaces/$encBucket" $nsBody 200 '"tableBucketARN"' 
    $nsDup = S3Call 'PUT' "/namespaces/$encBucket" $nsBody 409 'ConflictException'
    Has 'namespace duplicate message' $nsDup '"message":"The namespace already exists."'
    $nsBad = S3Call 'PUT' "/namespaces/$encBucket" '{"namespace":["a","b"]}' 400 'BadRequestException'
    Has 'namespace shape message' $nsBad '"message":"namespace must contain exactly one name."'
    $nsGet = S3Call 'GET' "/namespaces/$encBucket/ns" '' 200 '"namespace":["ns"]'
    Has 'namespace get id' $nsGet '"namespaceId":"'
    Has 'namespace get owner' $nsGet '"ownerAccountId":"000000000000"'
    Has 'namespace get createdBy' $nsGet '"createdBy":"000000000000"'
    $nsList = S3Call 'GET' "/namespaces/${encBucket}?prefix=n" '' 200 '"namespaces":[{'
    Has 'namespace list ns' $nsList '"namespace":["ns"]'
    $nsMissing = S3Call 'GET' "/namespaces/$encBucket/zz" '' 404 'NotFoundException'
    Has 'namespace missing message' $nsMissing '"message":"The namespace does not exist."'

    # Tables and AC-4 encryption pinning.
    $t1Create = S3Call 'PUT' "/tables/$encBucket/ns" '{"name":"t1","format":"ICEBERG","tags":{"env":"table"}}' 200
    $t1Arn = Extract '"tableARN":"([^"]+)"' $t1Create
    $t1Token = Extract '"versionToken":"([^"]+)"' $t1Create
    $encT1 = [Uri]::EscapeDataString($t1Arn)
    if ($t1Arn -notmatch ('^' + [regex]::Escape($bucketArn) + '/table/[0-9a-f-]{36}$')) { Write-Host "FAIL table arn '$t1Arn'"; $script:fail++ }
    $t1Dup = S3Call 'PUT' "/tables/$encBucket/ns" '{"name":"t1","format":"ICEBERG"}' 409 'ConflictException'
    Has 'table duplicate message' $t1Dup '"message":"The table already exists."'
    $tBadFormat = S3Call 'PUT' "/tables/$encBucket/ns" '{"name":"t2","format":"DELTA"}' 400 'BadRequestException'
    Has 'table format message' $tBadFormat '"message":"format must be ICEBERG."'
    $tBadName = S3Call 'PUT' "/tables/$encBucket/ns" '{"format":"ICEBERG"}' 400 'BadRequestException'
    Has 'table name message' $tBadName '"message":"Table name is required."'

    $t1Enc0 = S3Call 'GET' "/tables/$encBucket/ns/t1/encryption" '' 200 '{"encryptionConfiguration":{"sseAlgorithm":"AES256"}}'
    $putEnc = S3Call 'PUT' "/buckets/$encBucket/encryption" '{"encryptionConfiguration":{"sseAlgorithm":"aws:kms","kmsKeyArn":"arn:aws:kms:us-east-1:000000000000:key/abc"}}' 200
    $t1Enc1 = S3Call 'GET' "/tables/$encBucket/ns/t1/encryption" '' 200 '{"encryptionConfiguration":{"sseAlgorithm":"AES256"}}'
    $t2Create = S3Call 'PUT' "/tables/$encBucket/ns" '{"name":"t2","format":"ICEBERG"}' 200
    $t2Arn = Extract '"tableARN":"([^"]+)"' $t2Create
    $encT2 = [Uri]::EscapeDataString($t2Arn)
    $t2Enc = S3Call 'GET' "/tables/$encBucket/ns/t2/encryption" '' 200 '{"kmsKeyArn":"arn:aws:kms:us-east-1:000000000000:key/abc","sseAlgorithm":"aws:kms"}'
    $badEnc = S3Call 'PUT' "/buckets/$encBucket/encryption" '{"encryptionConfiguration":{"sseAlgorithm":"bad"}}' 400 'BadRequestException'
    Has 'encryption algorithm message' $badEnc '"message":"sseAlgorithm must be AES256 or aws:kms."'
    $kmsNoKey = S3Call 'PUT' "/buckets/$encBucket/encryption" '{"encryptionConfiguration":{"sseAlgorithm":"aws:kms"}}' 400 'BadRequestException'
    Has 'encryption kms key message' $kmsNoKey '"message":"kmsKeyArn is required when sseAlgorithm is aws:kms."'
    $encDel = S3Call 'DELETE' "/buckets/$encBucket/encryption" '' 204
    $encAfterDel = S3Call 'GET' "/buckets/$encBucket/encryption" '' 200 '{"encryptionConfiguration":{"sseAlgorithm":"AES256"}}'
    $t2EncPinned = S3Call 'GET' "/tables/$encBucket/ns/t2/encryption" '' 200 '{"kmsKeyArn":"arn:aws:kms:us-east-1:000000000000:key/abc","sseAlgorithm":"aws:kms"}'

    $t1Get = S3Call 'GET' ("/get-table?tableBucketARN=" + $encBucket + '&namespace=ns&name=t1') '' 200 '"name":"t1"'
    Has 'table get arn' $t1Get ('"tableARN":"' + $t1Arn + '"')
    Has 'table get type' $t1Get '"type":"customer"'
    Has 'table get namespace' $t1Get '"namespace":["ns"]'
    Has 'table get format' $t1Get '"format":"ICEBERG"'
    Has 'table get warehouse' $t1Get '"warehouseLocation":"s3://'
    Has 'table get token' $t1Get ('"versionToken":"' + $t1Token + '"')
    $t1ByArn = S3Call 'GET' ("/get-table?tableArn=" + $encT1) '' 200 '"name":"t1"'
    $tableList = S3Call 'GET' "/tables/${encBucket}?namespace=ns" '' 200 '"tables":[{'
    Has 'table list t1' $tableList ('"tableARN":"' + $t1Arn + '"')
    Has 'table list t2' $tableList ('"tableARN":"' + $t2Arn + '"')
    $tablePrefix = S3Call 'GET' "/tables/${encBucket}?prefix=zz" '' 200 '{"tables":[]}'

    # AC-3: metadata location updates and stale version token.
    $ml0 = S3Call 'GET' "/tables/$encBucket/ns/t1/metadata-location" '' 200 ('"versionToken":"' + $t1Token + '"')
    $mlPut = S3Call 'PUT' "/tables/$encBucket/ns/t1/metadata-location" ('{"metadataLocation":"s3://wh/metadata/00000.json","versionToken":"' + $t1Token + '"}') 200
    $t2Token = Extract '"versionToken":"([^"]+)"' $mlPut
    if ($t2Token -eq $t1Token -or $t2Token -eq '') { Write-Host "FAIL version token did not change"; $script:fail++ }
    Has 'metadata update location' $mlPut '"metadataLocation":"s3://wh/metadata/00000.json"'
    Has 'metadata update name' $mlPut '"name":"t1"'
    Has 'metadata update namespace' $mlPut '"namespace":["ns"]'
    Has 'metadata update tableARN' $mlPut ('"tableARN":"' + $t1Arn + '"')
    $staleBody = '{"metadataLocation":"s3://wh/metadata/00001.json","versionToken":"' + $t1Token + '"}'
    $mlStale = S3Call 'PUT' "/tables/$encBucket/ns/t1/metadata-location" $staleBody 409 'ConflictException'
    Has 'stale token message' $mlStale '"message":"The supplied version token is stale."'
    $mlAfter = S3Call 'GET' "/tables/$encBucket/ns/t1/metadata-location" '' 200 '"metadataLocation":"s3://wh/metadata/00000.json"'
    Has 'metadata location unchanged' $mlAfter ('"versionToken":"' + $t2Token + '"')
    $mlMissing = S3Call 'PUT' "/tables/$encBucket/ns/t1/metadata-location" '{"metadataLocation":""}' 400 'BadRequestException'
    Has 'metadata required message' $mlMissing '"message":"metadataLocation and versionToken are required."'

    # AC-2: rename keeps ARN and old name stops resolving.
    $rename = S3Call 'PUT' "/tables/$encBucket/ns/t1/rename" '{"newName":"t1_renamed"}' 204
    $renamed = S3Call 'GET' ("/get-table?tableArn=" + $encT1) '' 200 '"name":"t1_renamed"'
    Has 'rename keeps arn' $renamed ('"tableARN":"' + $t1Arn + '"')
    $oldName = S3Call 'GET' ("/get-table?tableBucketARN=" + $encBucket + '&namespace=ns&name=t1') '' 404 'NotFoundException'
    Has 'old name message' $oldName '"message":"The table does not exist."'
    $renameConflict = S3Call 'PUT' "/tables/$encBucket/ns/t2/rename" '{"newName":"t1_renamed"}' 409 'ConflictException'
    Has 'rename conflict message' $renameConflict '"message":"The target table already exists."'
    $renameStale = S3Call 'PUT' "/tables/$encBucket/ns/t2/rename" '{"newName":"t2_new","versionToken":"stale"}' 409 'ConflictException'
    Has 'rename stale message' $renameStale '"message":"The supplied version token is stale."'
    $renameMissingNs = S3Call 'PUT' "/tables/$encBucket/ns/t2/rename" '{"newNamespaceName":"zz"}' 404 'NotFoundException'

    # Table policy and maintenance.
    $tPolicyPut = S3Call 'PUT' "/tables/$encBucket/ns/t2/policy" '{"resourcePolicy":"{\"Statement\":[]}"}' 200
    $tPolicyGet = S3Call 'GET' "/tables/$encBucket/ns/t2/policy" '' 200 '"resourcePolicy":"{\"Statement\":[]}"'
    $tPolicyDel = S3Call 'DELETE' "/tables/$encBucket/ns/t2/policy" '' 204
    $tPolicyGone = S3Call 'GET' "/tables/$encBucket/ns/t2/policy" '' 404 'NotFoundException'
    Has 'table policy gone message' $tPolicyGone '"message":"The table policy does not exist."'
    $tMaintPut = S3Call 'PUT' "/tables/$encBucket/ns/t2/maintenance/compaction" '{"value":{"status":"enabled"}}' 200
    $tMaintGet = S3Call 'GET' "/tables/$encBucket/ns/t2/maintenance" '' 200 '"configuration":{"compaction":{"status":"enabled"}}'
    Has 'table maintenance arn' $tMaintGet ('"tableARN":"' + $t2Arn + '"')

    # Iceberg initial metadata location and validation.
    $tIce = S3Call 'PUT' "/tables/$encBucket/ns" '{"name":"ice","format":"ICEBERG","metadata":{"iceberg":{"schema":{"fields":[{"name":"id","type":"int","required":true}]},"properties":{"format-version":"2"}}}}' 200
    $iceArn = Extract '"tableARN":"([^"]+)"' $tIce
    $iceGet = S3Call 'GET' ("/get-table?tableBucketARN=" + $encBucket + '&namespace=ns&name=ice') '' 200 '"metadataLocation":"s3://'
    Has 'iceberg metadata json' $iceGet '.metadata.json"'
    $badIce = S3Call 'PUT' "/tables/$encBucket/ns" '{"name":"bad_ice","format":"ICEBERG","metadata":{"iceberg":{"schema":{"fields":[{"name":"id","type":"varchar"}]}}}}' 400 'BadRequestException'
    Has 'bad iceberg message' $badIce '"message":"The specified metadata is not valid"'

    # Tags on bucket and table.
    $bTags0 = S3Call 'GET' "/tag/$bucketArn" '' 200 '{"tags":{"env":"dev"}}'
    $bTag = S3Call 'POST' "/tag/$bucketArn" '{"tags":{"team":"core"}}' 200 '{}'
    $bTags1 = S3Call 'GET' "/tag/$bucketArn" '' 200 '"team":"core"'
    Has 'bucket tag env remains' $bTags1 '"env":"dev"'
    $bUntag = S3Call 'DELETE' "/tag/${bucketArn}?tagKeys=env" '' 204
    $bTags2 = S3Call 'GET' "/tag/$bucketArn" '' 200 '"team":"core"'
    Lacks 'bucket tag env removed' $bTags2 '"env"'
    $tTags0 = S3Call 'GET' "/tag/$t1Arn" '' 200 '{"tags":{"env":"table"}}'
    $tTag = S3Call 'POST' "/tag/$t1Arn" '{"tags":{"team":"t"}}' 200 '{}'
    $tTags1 = S3Call 'GET' "/tag/$t1Arn" '' 200 '"team":"t"'
    $tUntag = S3Call 'DELETE' "/tag/${t1Arn}?tagKeys=team" '' 204
    $tTags2 = S3Call 'GET' "/tag/$t1Arn" '' 200 '{"tags":{"env":"table"}}'
    $tagNull = S3Call 'POST' "/tag/$bucketArn" '{}' 400 'BadRequestException'
    Has 'tag null message' $tagNull '"message":"1 validation error detected: Value at ''tags'' failed to satisfy constraint: Member must not be null"'
    $tagReserved = S3Call 'POST' "/tag/$bucketArn" '{"tags":{"aws:bad":"x"}}' 400 'BadRequestException'
    Has 'tag reserved message' $tagReserved '"message":"Tags beginning with ''aws:'' are reserved for system use."'
    $tagNullValue = S3Call 'POST' "/tag/$bucketArn" '{"tags":{"k":1}}' 400 'BadRequestException'
    Has 'tag value message' $tagNullValue 'Map value must satisfy constraint: [Member must have length less than or equal to 256]'
    $untagEmpty = S3Call 'DELETE' "/tag/$bucketArn" '' 400 'BadRequestException'
    Has 'untag empty message' $untagEmpty '"message":"1 validation error detected: Value at ''tagKeys'' failed to satisfy constraint: Member must not be null"'
    $missingBucketTag = S3Call 'GET' '/tag/arn%3Aaws%3As3tables%3Aus-east-1%3A000000000000%3Abucket%2Fmissing' '' 404 'NotFoundException'
    Has 'missing bucket tag message' $missingBucketTag '"message":"The specified bucket does not exist."'
    $missingTableTag = S3Call 'GET' ('/tag/' + [Uri]::EscapeDataString($bucketArn + '/table/missing')) '' 404 'NotFoundException'
    Has 'missing table tag message' $missingTableTag '"message":"The specified table does not exist."'

    # AC-1: hierarchy delete conflicts until children are gone.
    $bucketBusy = S3Call 'DELETE' "/buckets/$encBucket" '' 409 'ConflictException'
    Has 'bucket not empty message' $bucketBusy '"message":"The table bucket is not empty."'
    $nsBusy = S3Call 'DELETE' "/namespaces/$encBucket/ns" '' 409 'ConflictException'
    Has 'namespace not empty message' $nsBusy '"message":"The namespace is not empty."'
    $delT1 = S3Call 'DELETE' "/tables/$encBucket/ns/t1_renamed" '' 204
    $delT2 = S3Call 'DELETE' "/tables/$encBucket/ns/t2" '' 204
    $delIce = S3Call 'DELETE' "/tables/$encBucket/ns/ice" '' 204
    $delNs = S3Call 'DELETE' "/namespaces/$encBucket/ns" '' 204
    $nsGone = S3Call 'GET' "/namespaces/$encBucket/ns" '' 404 'NotFoundException'
    Has 'namespace gone message' $nsGone '"message":"The namespace does not exist."'
    $delBucket = S3Call 'DELETE' "/buckets/$encBucket" '' 204
    $bucketGone = S3Call 'GET' "/buckets/$encBucket" '' 404 'NotFoundException'
    Has 'bucket gone message' $bucketGone '"message":"The table bucket does not exist."'

    # S3 bucket named buckets is still intact.
    $s3Final = S3Call 'GET' '/buckets' '' 200 '<ListBucketResult' 's3'

    if ($script:fail -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "$($script:fail) FAILURES" }
} finally {
    if ($null -ne $proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
}
