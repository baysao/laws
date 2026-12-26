$ErrorActionPreference = 'Stop'
$port = 4635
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

    function Extract([string]$pattern, [string]$text) {
        return ([regex]$pattern).Match($text).Groups[1].Value
    }

    function RsCall([string]$action, [string]$body, [int]$want, [string]$contains = '', [string]$scopeRegion = 'us-east-1') {
        $headers = @{
            'Authorization' = "AWS4-HMAC-SHA256 Credential=AKID/20260101/$scopeRegion/redshift-serverless/aws4_request, SignedHeaders=host, Signature=00"
            'X-Amz-Target' = "RedshiftServerless.$action"
        }
        $params = @{
            Uri = "$base/"
            Method = 'POST'
            Headers = $headers
            ContentType = 'application/x-amz-json-1.1'
            Body = [Text.Encoding]::UTF8.GetBytes($body)
            UseBasicParsing = $true
            TimeoutSec = 10
        }
        try {
            $r = Invoke-WebRequest @params
            $got = [int]$r.StatusCode
            $text = AsText $r.Content
        } catch {
            $resp = $_.Exception.Response
            if ($null -eq $resp) { Write-Host "FAIL $action transport: $($_.Exception.Message)"; $script:fail++; return '' }
            $got = [int]$resp.StatusCode
            $text = ''
            try {
                $reader = New-Object IO.StreamReader($resp.GetResponseStream())
                $text = $reader.ReadToEnd()
            } catch { }
            if ([string]::IsNullOrEmpty($text) -and $_.ErrorDetails) { $text = [string]$_.ErrorDetails.Message }
        }
        $ok = if ($want -lt 0) { $got -ge 400 } else { $got -eq $want }
        if ($ok -and $contains -ne '' -and -not $text.Contains($contains)) { $ok = $false }
        if ($ok) { Write-Host "PASS $action $got" }
        else { Write-Host "FAIL $action want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    # Lists start empty; invalid pagination and missing resources.
    $emptyNs = RsCall 'ListNamespaces' '{}' 200 '"namespaces":[]'
    $emptyWg = RsCall 'ListWorkgroups' '{}' 200 '"workgroups":[]'
    $emptySnap = RsCall 'ListSnapshots' '{}' 200 '"snapshots":[]'
    $missingNs = RsCall 'GetNamespace' '{"namespaceName":"missing-ns"}' 400 'ResourceNotFoundException'
    Has 'missing namespace message' $missingNs 'The namespace missing-ns was not found.'
    $missingWg = RsCall 'GetWorkgroup' '{"workgroupName":"missing-wg"}' 400 'ResourceNotFoundException'
    Has 'missing workgroup message' $missingWg 'The workgroup missing-wg was not found.'
    $badPage = RsCall 'ListNamespaces' '{"maxResults":0}' 400 'ValidationException'
    Has 'page bounds message' $badPage 'maxResults must be between 1 and 100'
    $badToken = RsCall 'ListNamespaces' '{"nextToken":"bogus"}' 400 'ValidationException'
    Has 'invalid token message' $badToken 'Invalid nextToken.'
    $badName = RsCall 'CreateNamespace' '{"namespaceName":"Bad_Name"}' 400 'ValidationException'
    $reserved = RsCall 'CreateNamespace' '{"namespaceName":"select"}' 400 'ValidationException'
    Has 'reserved word message' $reserved 'namespaceName must not be an Amazon Redshift reserved word.'
    $missingNamespace = RsCall 'GetNamespace' '{}' 400 'ValidationException'
    Has 'shape required message' $missingNamespace 'namespaceName is required.'

    # AC-5: namespace create with admin password never returns it.
    $nsBody = '{"namespaceName":"ns-smoke","adminUsername":"smokeadmin","adminUserPassword":"SuperSecret123!","dbName":"dev","tags":[{"key":"env","value":"dev"}]}'
    $nsCreated = RsCall 'CreateNamespace' $nsBody 200 '"status":"AVAILABLE"'
    Lacks 'create namespace hides password' $nsCreated 'SuperSecret123!'
    Lacks 'create namespace hides password field' $nsCreated 'adminUserPassword'
    $nsArn = Extract '"namespaceArn":"([^"]+)"' $nsCreated
    $nsId = Extract '"namespaceId":"([^"]+)"' $nsCreated
    Expect 'namespace arn shape' ($nsArn.StartsWith('arn:aws:redshift-serverless:us-east-1:') -and $nsArn.EndsWith("namespace/$nsId")) "arn=$nsArn id=$nsId"
    Has 'namespace defaults' $nsCreated '"kmsKeyId":"AWS_OWNED_KMS_KEY"'
    Has 'namespace db default' $nsCreated '"dbName":"dev"'
    Has 'namespace iam roles empty' $nsCreated '"iamRoles":[]'
    Has 'namespace log exports empty' $nsCreated '"logExports":[]'
    $dupNs = RsCall 'CreateNamespace' '{"namespaceName":"ns-smoke"}' 400 'ConflictException'
    Has 'duplicate namespace message' $dupNs 'The namespace ns-smoke already exists.'
    $nsGot = RsCall 'GetNamespace' '{"namespaceName":"ns-smoke"}' 200
    Lacks 'get namespace hides password' $nsGot 'SuperSecret123!'
    Lacks 'get namespace hides password field' $nsGot 'adminUserPassword'
    $nsList = RsCall 'ListNamespaces' '{}' 200
    Lacks 'list namespaces hides password' $nsList 'SuperSecret123!'
    Lacks 'list namespaces hides password field' $nsList 'adminUserPassword'
    Has 'list namespaces creation date' $nsList '"creationDate":"'

    # Managed admin password generates a hidden secret.
    $managed = RsCall 'CreateNamespace' '{"namespaceName":"ns-managed","manageAdminPassword":true}' 200 '"adminPasswordSecretArn":"arn:aws:secretsmanager:'
    Has 'managed admin username' $managed '"adminUsername":"admin"'
    Lacks 'managed hides password field' $managed 'adminUserPassword'
    $managedBad = RsCall 'CreateNamespace' '{"namespaceName":"ns-managed2","manageAdminPassword":true,"adminUserPassword":"x"}' 400 'ValidationException'
    Has 'managed password conflict message' $managedBad 'adminUserPassword cannot be supplied when manageAdminPassword is true.'
    $secretNoFlag = RsCall 'CreateNamespace' '{"namespaceName":"ns-secretflag","adminPasswordSecretKmsKeyId":"key-1"}' 400 'ValidationException'
    Has 'secret key requires managed message' $secretNoFlag 'adminPasswordSecretKmsKeyId requires manageAdminPassword to be true.'
    $managedUpdateBad = RsCall 'UpdateNamespace' '{"namespaceName":"ns-managed","adminUserPassword":"x"}' 400 'ValidationException'
    Has 'update managed password conflict' $managedUpdateBad 'adminUserPassword cannot be supplied while admin credentials are managed.'
    $managedDisableBad = RsCall 'UpdateNamespace' '{"namespaceName":"ns-managed","manageAdminPassword":false}' 400 'ValidationException'
    Has 'disable managed password required' $managedDisableBad 'adminUserPassword is required when disabling managed admin credentials.'
    $managedDisabled = RsCall 'UpdateNamespace' '{"namespaceName":"ns-managed","manageAdminPassword":false,"adminUserPassword":"plainpass123"}' 200
    Lacks 'disable managed clears secret' $managedDisabled 'adminPasswordSecretArn'

    # Update namespace fields and validations.
    $updated = RsCall 'UpdateNamespace' '{"namespaceName":"ns-smoke","adminUsername":"renamed","defaultIamRoleArn":"arn:aws:iam::000000000000:role/r1","iamRoles":["arn:aws:iam::000000000000:role/a1"],"logExports":["userlog","connectionlog"]}' 200 '"adminUsername":"renamed"'
    Has 'update default role' $updated '"defaultIamRoleArn":"arn:aws:iam::000000000000:role/r1"'
    Has 'update log exports' $updated '"connectionlog"'
    $badExport = RsCall 'UpdateNamespace' '{"namespaceName":"ns-smoke","logExports":["nope"]}' 400 'ValidationException'
    Has 'bad log export message' $badExport 'logExports[0] must be one of [useractivitylog, userlog, connectionlog].'
    $badDb = RsCall 'CreateNamespace' '{"namespaceName":"ns-bad-db","dbName":"1bad"}' 400 'ValidationException'
    Has 'bad db name message' $badDb 'dbName must start with a letter and be at most 127 characters.'

    # Workgroups: create, duplicate, settings validation, update, delete conflict.
    $wgBody = '{"workgroupName":"wg-smoke","namespaceName":"ns-smoke","baseCapacity":256,"maxCapacity":512,"port":5440,"publiclyAccessible":true,"configParameters":[{"parameterKey":"max_query_concurrency","parameterValue":"10"}],"securityGroupIds":["sg-1"],"subnetIds":["subnet-1"],"pricePerformanceTarget":{"status":"ENABLED","level":10},"tags":[{"key":"team","value":"data"}]}'
    $wgCreated = RsCall 'CreateWorkgroup' $wgBody 200 '"status":"AVAILABLE"'
    $wgArn = Extract '"workgroupArn":"([^"]+)"' $wgCreated
    Expect 'workgroup arn shape' $wgArn.StartsWith('arn:aws:redshift-serverless:us-east-1:') "arn=$wgArn"
    Has 'workgroup base capacity' $wgCreated '"baseCapacity":256'
    Has 'workgroup max capacity' $wgCreated '"maxCapacity":512'
    Has 'workgroup port' $wgCreated '"port":5440'
    Has 'workgroup public' $wgCreated '"publiclyAccessible":true'
    Has 'workgroup endpoint' $wgCreated '"endpoint":{"address":"localhost","port":5440}'
    Has 'workgroup parameters' $wgCreated '"parameterKey":"max_query_concurrency"'
    Has 'workgroup target' $wgCreated '"pricePerformanceTarget":{"level":10,"status":"ENABLED"}'
    # AC-2 duplicate workgroup.
    $dupWg = RsCall 'CreateWorkgroup' '{"workgroupName":"wg-smoke","namespaceName":"ns-smoke"}' 400 'ConflictException'
    Has 'duplicate workgroup message' $dupWg 'The workgroup wg-smoke already exists.'
    $secondWg = RsCall 'CreateWorkgroup' '{"workgroupName":"wg-second","namespaceName":"ns-smoke"}' 400 'ConflictException'
    Has 'namespace already has workgroup message' $secondWg 'The namespace ns-smoke already has a workgroup.'
    $badPort = RsCall 'CreateWorkgroup' '{"workgroupName":"wg-badport","namespaceName":"ns-managed","port":80}' 400 'ValidationException'
    Has 'bad port message' $badPort 'port must be in the range 5431-5455 or 8191-8215.'
    $badTrack = RsCall 'CreateWorkgroup' '{"workgroupName":"wg-badtrack","namespaceName":"ns-managed","trackName":"other"}' 400 'ValidationException'
    Has 'bad track message' $badTrack 'trackName must be one of [current, trailing].'
    $badTarget = RsCall 'CreateWorkgroup' '{"workgroupName":"wg-badtarget","namespaceName":"ns-managed","pricePerformanceTarget":{"status":"BOGUS"}}' 400 'ValidationException'
    Has 'bad target message' $badTarget 'pricePerformanceTarget.status must be one of [ENABLED, DISABLED].'
    $badConfig = RsCall 'CreateWorkgroup' '{"workgroupName":"wg-badconfig","namespaceName":"ns-managed","configParameters":[{}]}' 400 'ValidationException'
    Has 'bad config message' $badConfig 'configParameters entries require a parameterKey.'
    $wgGot = RsCall 'GetWorkgroup' '{"workgroupName":"wg-smoke"}' 200 '"workgroupName":"wg-smoke"'
    $wgUpdated = RsCall 'UpdateWorkgroup' '{"workgroupName":"wg-smoke","trackName":"trailing","baseCapacity":128}' 200 '"pendingTrackName":"trailing"'
    Has 'update workgroup base capacity' $wgUpdated '"baseCapacity":128'
    Has 'update workgroup track kept' $wgUpdated '"trackName":"current"'
    RsCall 'CreateWorkgroup' '{"workgroupName":"wg-other","namespaceName":"ns-managed"}' 200
    $wgList = RsCall 'ListWorkgroups' '{"maxResults":1}' 200 '"workgroups":['
    $wgToken = Extract '"nextToken":"([^"]+)"' $wgList
    Expect 'workgroup list yields next token' ($wgToken -ne '') "body=$wgList"
    $wgPage2 = RsCall 'ListWorkgroups' ('{"maxResults":1,"nextToken":"' + $wgToken + '"}') 200
    $wgUpdated2 = RsCall 'UpdateWorkgroup' '{"workgroupName":"wg-smoke","trackName":"current"}' 200 '"trackName":"current"'
    Lacks 'pending track cleared' $wgUpdated2 'pendingTrackName'

    # AC-1: namespace with workgroup cannot be deleted; both remain.
    $deleteConflict = RsCall 'DeleteNamespace' '{"namespaceName":"ns-smoke"}' 400 'ConflictException'
    Has 'delete namespace conflict message' $deleteConflict 'The namespace ns-smoke still has a workgroup. Delete the workgroup first.'
    $stillNs = RsCall 'GetNamespace' '{"namespaceName":"ns-smoke"}' 200 '"status":"AVAILABLE"'
    $stillWg = RsCall 'GetWorkgroup' '{"workgroupName":"wg-smoke"}' 200 '"status":"AVAILABLE"'

    # AC-4: GetCredentials duration range and dbName.
    $cred = RsCall 'GetCredentials' '{"workgroupName":"wg-smoke","durationSeconds":900}' 200 '"dbUser":"IAMR:floci"'
    $expiration = [int64](Extract '"expiration":([0-9]+)' $cred)
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    Expect 'credentials expire in 900s' ([math]::Abs($expiration - ($now + 900)) -le 15) "expiration=$expiration now=$now"
    $nextRefresh = [int64](Extract '"nextRefreshTime":([0-9]+)' $cred)
    Expect 'next refresh equals expiration' ($nextRefresh -eq $expiration)
    Has 'credentials password present' $cred '"dbPassword":"'
    $badDuration = RsCall 'GetCredentials' '{"workgroupName":"wg-smoke","durationSeconds":899}' 400 'ValidationException'
    Has 'duration validation message' $badDuration 'durationSeconds must be between 900 and 3600.'
    $maxDuration = RsCall 'GetCredentials' '{"workgroupName":"wg-smoke","durationSeconds":3600}' 200
    $tooLong = RsCall 'GetCredentials' '{"workgroupName":"wg-smoke","durationSeconds":3601}' 400 'ValidationException'
    $badDb = RsCall 'GetCredentials' '{"workgroupName":"wg-smoke","dbName":"other"}' 400 'ValidationException'
    Has 'credentials db message' $badDb 'dbName must be dev, the only database in this workgroup.'
    $defaultDuration = RsCall 'GetCredentials' '{"workgroupName":"wg-smoke"}' 200
    $defaultExp = [int64](Extract '"expiration":([0-9]+)' $defaultDuration)
    Expect 'default credentials are 900s' ([math]::Abs($defaultExp - ($now + 900)) -le 15) "expiration=$defaultExp now=$now"
    $bothTargets = RsCall 'GetCredentials' '{"workgroupName":"wg-smoke","customDomainName":"db.example.com"}' 400 'ValidationException'
    Has 'credentials both targets message' $bothTargets 'workgroupName and customDomainName cannot both be specified.'
    $noTarget = RsCall 'GetCredentials' '{}' 400 'ValidationException'
    Has 'credentials no target message' $noTarget 'The custom domain name or the workgroup name must be included in the request.'
    $unknownWg = RsCall 'GetCredentials' '{"workgroupName":"missing-wg"}' 400 'ResourceNotFoundException'
    Has 'credentials unknown workgroup message' $unknownWg 'The workgroup missing-wg was not found.'
    $byArn = RsCall 'GetCredentials' ('{"workgroupName":"' + $wgArn + '"}') 400 'ValidationException'

    # Tags on namespace and workgroup.
    $nsTags = RsCall 'ListTagsForResource' ('{"resourceArn":"' + $nsArn + '"}') 200
    Has 'namespace tag key' $nsTags '"key":"env"'
    Has 'namespace tag value' $nsTags '"value":"dev"'
    $wgTags = RsCall 'ListTagsForResource' ('{"resourceArn":"' + $wgArn + '"}') 200
    Has 'workgroup tag key' $wgTags '"key":"team"'
    RsCall 'TagResource' ('{"resourceArn":"' + $nsArn + '","tags":[{"key":"owner","value":"smoke"}]}') 200 '{}'
    $nsTags2 = RsCall 'ListTagsForResource' ('{"resourceArn":"' + $nsArn + '"}') 200
    Has 'tag resource adds' $nsTags2 '"key":"owner"'
    Has 'tag resource keeps' $nsTags2 '"key":"env"'
    RsCall 'UntagResource' ('{"resourceArn":"' + $nsArn + '","tagKeys":["env"]}') 200 '{}'
    $nsTags3 = RsCall 'ListTagsForResource' ('{"resourceArn":"' + $nsArn + '"}') 200
    Lacks 'untag removes key' $nsTags3 '"key":"env"'
    $tagMissing = RsCall 'ListTagsForResource' '{"resourceArn":"arn:aws:redshift-serverless:us-east-1:000000000000:namespace/nope"}' 400 'ResourceNotFoundException'
    Has 'tag missing resource message' $tagMissing 'The resource arn:aws:redshift-serverless:us-east-1:000000000000:namespace/nope was not found.'
    $tagBad = RsCall 'TagResource' ('{"resourceArn":"' + $nsArn + '","tags":[{"key":"k"}]}') 400 'ValidationException'
    Has 'tag shape value required' $tagBad 'tags[0].value is required.'
    $untagBad = RsCall 'UntagResource' ('{"resourceArn":"' + $nsArn + '"}') 400 'ValidationException'
    Has 'untag keys required' $untagBad 'tagKeys is required.'

    # Snapshots and restore.
    $snapBody = '{"namespaceName":"ns-smoke","snapshotName":"snap-smoke","retentionPeriod":10,"tags":[{"key":"snap","value":"1"}]}'
    $snap = RsCall 'CreateSnapshot' $snapBody 200 '"status":"AVAILABLE"'
    $snapArn = Extract '"snapshotArn":"([^"]+)"' $snap
    Expect 'snapshot arn shape' $snapArn.StartsWith('arn:aws:redshift-serverless:us-east-1:') "arn=$snapArn"
    Has 'snapshot retention' $snap '"snapshotRetentionPeriod":10'
    Has 'snapshot remaining days' $snap '"snapshotRemainingDays":10'
    Has 'snapshot create time' $snap '"snapshotCreateTime":"'
    Lacks 'snapshot hides password field' $snap 'adminUserPassword'
    Lacks 'snapshot hides password' $snap 'SuperSecret123!'
    $dupSnap = RsCall 'CreateSnapshot' '{"namespaceName":"ns-smoke","snapshotName":"snap-smoke"}' 400 'ConflictException'
    Has 'duplicate snapshot message' $dupSnap 'The snapshot snap-smoke already exists.'
    $badRetention = RsCall 'CreateSnapshot' '{"namespaceName":"ns-smoke","snapshotName":"snap-bad","retentionPeriod":0}' 400 'ValidationException'
    Has 'retention message' $badRetention 'retentionPeriod must be -1 (indefinite) or between 1 and 3653.'
    $snapGot = RsCall 'GetSnapshot' '{"snapshotName":"snap-smoke"}' 200 '"snapshotName":"snap-smoke"'
    $snapByArn = RsCall 'GetSnapshot' ('{"snapshotArn":"' + $snapArn + '"}') 200 '"snapshotName":"snap-smoke"'
    $snapBoth = RsCall 'GetSnapshot' ('{"snapshotName":"snap-smoke","snapshotArn":"' + $snapArn + '"}') 400 'ValidationException'
    Has 'snapshot both identifiers message' $snapBoth 'snapshotName and snapshotArn cannot both be specified.'
    $snapBadArn = RsCall 'GetSnapshot' '{"snapshotArn":"arn:aws:redshift-serverless:us-east-1:000000000000:workgroup/x"}' 400 'ValidationException'
    Has 'snapshot bad arn message' $snapBadArn 'snapshotArn does not identify a snapshot in this account and Region.'
    $snapList = RsCall 'ListSnapshots' '{"namespaceName":"ns-smoke"}' 200
    Has 'snapshot list contains' $snapList '"snapshotName":"snap-smoke"'
    Has 'snapshot list remaining days' $snapList '"snapshotRemainingDays":10'
    $snapTags = RsCall 'ListTagsForResource' ('{"resourceArn":"' + $snapArn + '"}') 200
    Has 'snapshot tag key' $snapTags '"key":"snap"'
    $snapUpdated = RsCall 'UpdateSnapshot' '{"snapshotName":"snap-smoke","retentionPeriod":-1}' 200
    Lacks 'snapshot indefinite retention' $snapUpdated 'snapshotRetentionPeriod'

    $restored = RsCall 'RestoreFromSnapshot' '{"namespaceName":"ns-smoke","workgroupName":"wg-smoke","snapshotName":"snap-smoke"}' 200 '"namespaceName":"ns-smoke"'
    Has 'restore snapshot name' $restored '"snapshotName":"snap-smoke"'
    Has 'restore owner account' $restored '"ownerAccount":"000000000000"'
    Lacks 'restore hides password field' $restored 'adminUserPassword'
    # AC-3: missing workgroup gives ResourceNotFoundException.
    $restoreMissing = RsCall 'RestoreFromSnapshot' '{"namespaceName":"ns-smoke","workgroupName":"missing-wg","snapshotName":"snap-smoke"}' 400 'ResourceNotFoundException'
    Has 'restore missing workgroup message' $restoreMissing 'The workgroup missing-wg was not found.'
    $restoreBadSnapshot = RsCall 'RestoreFromSnapshot' '{"namespaceName":"ns-smoke","workgroupName":"wg-smoke","snapshotName":"missing-snap"}' 400 'ResourceNotFoundException'
    Has 'restore missing snapshot message' $restoreBadSnapshot 'The snapshot missing-snap was not found.'
    $restoreWrongNamespace = RsCall 'RestoreFromSnapshot' '{"namespaceName":"ns-managed","workgroupName":"wg-smoke","snapshotName":"snap-smoke"}' 400 'ValidationException'
    Has 'restore namespace mismatch message' $restoreWrongNamespace 'The workgroup wg-smoke does not belong to the namespace ns-managed.'

    # Table restore status: create returns PENDING, stored status is SUCCEEDED.
    $tableBody = '{"namespaceName":"ns-smoke","workgroupName":"wg-smoke","snapshotName":"snap-smoke","sourceDatabaseName":"dev","sourceTableName":"orders","newTableName":"orders_copy"}'
    $table = RsCall 'RestoreTableFromSnapshot' $tableBody 200 '"status":"PENDING"'
    $tableId = Extract '"tableRestoreRequestId":"([^"]+)"' $table
    Expect 'table restore id shape' ($tableId.Length -gt 10) "id=$tableId"
    Has 'table restore defaults source schema' $table '"sourceSchemaName":"public"'
    Has 'table restore defaults target db' $table '"targetDatabaseName":"dev"'
    Has 'table restore total bytes' $table '"totalDataInMegaBytes":0'
    $tableStatus = RsCall 'GetTableRestoreStatus' ('{"tableRestoreRequestId":"' + $tableId + '"}') 200 '"status":"SUCCEEDED"'
    Has 'table restore get id' $tableStatus ('"tableRestoreRequestId":"' + $tableId + '"')
    $tableList = RsCall 'ListTableRestoreStatus' '{}' 200
    Has 'table restore list contains' $tableList ('"tableRestoreRequestId":"' + $tableId + '"')
    $tableFiltered = RsCall 'ListTableRestoreStatus' '{"namespaceName":"ns-smoke","workgroupName":"wg-smoke"}' 200
    Has 'table restore filtered list' $tableFiltered '"workgroupName":"wg-smoke"'
    $tableMissing = RsCall 'GetTableRestoreStatus' '{"tableRestoreRequestId":"missing-id"}' 400 'ResourceNotFoundException'
    Has 'table restore missing message' $tableMissing 'The table restore request missing-id was not found.'
    $tableBadDb = RsCall 'RestoreTableFromSnapshot' ('{"namespaceName":"ns-smoke","workgroupName":"wg-smoke","snapshotName":"snap-smoke","sourceDatabaseName":"other","sourceTableName":"t","newTableName":"t2"}') 400 'ValidationException'
    Has 'table restore unknown source db' $tableBadDb 'The database other does not exist in the snapshot.'

    # Snapshot delete then workgroup/namespace delete ordering.
    RsCall 'DeleteSnapshot' '{"snapshotName":"snap-smoke"}' 200 '"status":"AVAILABLE"'
    $snapGone = RsCall 'GetSnapshot' '{"snapshotName":"snap-smoke"}' 400 'ResourceNotFoundException'
    Has 'deleted snapshot gone' $snapGone 'The snapshot snap-smoke was not found.'
    $deletedWg = RsCall 'DeleteWorkgroup' '{"workgroupName":"wg-smoke"}' 200 '"status":"DELETING"'
    Has 'deleted workgroup status' $deletedWg '"status":"DELETING"'
    $deletedNs = RsCall 'DeleteNamespace' '{"namespaceName":"ns-smoke"}' 200 '"status":"DELETING"'
    Has 'deleted namespace status' $deletedNs '"status":"DELETING"'
    Lacks 'deleted namespace hides password' $deletedNs 'SuperSecret123!'
    $nsGone = RsCall 'GetNamespace' '{"namespaceName":"ns-smoke"}' 400 'ResourceNotFoundException'
    Has 'deleted namespace gone' $nsGone 'The namespace ns-smoke was not found.'

    # Other region is isolated from us-east-1 resources.
    $otherRegion = RsCall 'ListNamespaces' '{}' 200 '"namespaces":[]' 'us-west-2'
    $unknownAction = RsCall 'BogusOperation' '{}' 400 'UnknownOperationException'

    Write-Host ''
    if ($script:fail -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "FAILURES: $($script:fail)"; exit 1 }
}
finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
