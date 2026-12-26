$ErrorActionPreference = 'Stop'
$port = 4636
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
        $ok = if ($want -eq -2) { $true } elseif ($want -lt 0) { $got -ge 400 } else { $got -eq $want }
        if ($ok -and $contains -ne '' -and -not $text.Contains($contains)) { $ok = $false }
        if ($ok) { Write-Host "PASS $action $got" }
        else { Write-Host "FAIL $action want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    # Fixtures from 01-32: namespace, workgroup, snapshot.
    $ns = RsCall 'CreateNamespace' '{"namespaceName":"ns-extras","adminUserPassword":"SuperSecret123!"}' 200
    $nsArn = Extract '"namespaceArn":"([^"]+)"' $ns
    $wg = RsCall 'CreateWorkgroup' '{"workgroupName":"wg-extras","namespaceName":"ns-extras"}' 200
    $wgArn = Extract '"workgroupArn":"([^"]+)"' $wg
    $snap = RsCall 'CreateSnapshot' '{"namespaceName":"ns-extras","snapshotName":"snap-extras"}' 200
    $snapArn = Extract '"snapshotArn":"([^"]+)"' $snap

    # AC-1: usage limit amount required, then valid/update/delete.
    $usageMissing = RsCall 'CreateUsageLimit' ('{"resourceArn":"' + $wgArn + '","usageType":"serverless-compute"}') 400 'ValidationException'
    Has 'usage amount required message' $usageMissing 'amount is required.'
    $usage = RsCall 'CreateUsageLimit' ('{"resourceArn":"' + $wgArn + '","usageType":"serverless-compute","amount":100}') 200 '"period":"monthly"'
    $usageId = Extract '"usageLimitId":"([^"]+)"' $usage
    Has 'usage default breach action' $usage '"breachAction":"log"'
    Has 'usage arn shape' $usage '"usageLimitArn":"arn:aws:redshift-serverless:us-east-1:'
    $usageBadType = RsCall 'CreateUsageLimit' ('{"resourceArn":"' + $wgArn + '","usageType":"bogus","amount":1}') 400 'ValidationException'
    $usageBadPeriod = RsCall 'CreateUsageLimit' ('{"resourceArn":"' + $wgArn + '","usageType":"serverless-compute","amount":1,"period":"hourly"}') 400 'ValidationException'
    $usageBadAmount = RsCall 'CreateUsageLimit' ('{"resourceArn":"' + $wgArn + '","usageType":"serverless-compute","amount":0}') 400 'ValidationException'
    Has 'usage positive amount message' $usageBadAmount 'amount must be a positive number.'
    $usageGot = RsCall 'GetUsageLimit' ('{"usageLimitId":"' + $usageId + '"}') 200 '"amount":100'
    $usageList = RsCall 'ListUsageLimits' ('{"resourceArn":"' + $wgArn + '"}') 200
    Has 'usage list contains' $usageList ('"usageLimitId":"' + $usageId + '"')
    $usageUpdated = RsCall 'UpdateUsageLimit' ('{"usageLimitId":"' + $usageId + '","amount":250,"breachAction":"deactivate"}') 200 '"amount":250'
    Has 'usage updated breach action' $usageUpdated '"breachAction":"deactivate"'
    $usageDeleted = RsCall 'DeleteUsageLimit' ('{"usageLimitId":"' + $usageId + '"}') 200
    Has 'usage deleted echoes id' $usageDeleted ('"usageLimitId":"' + $usageId + '"')
    $usageGone = RsCall 'GetUsageLimit' ('{"usageLimitId":"' + $usageId + '"}') 400 'ResourceNotFoundException'
    Has 'usage gone message' $usageGone ('The usage limit ' + $usageId + ' was not found.')

    # AC-2: unknown parents are ResourceNotFound.
    $missingLimit = RsCall 'CreateUsageLimit' '{"resourceArn":"arn:aws:redshift-serverless:us-east-1:000000000000:workgroup/missing","usageType":"serverless-compute","amount":1}' 400 'ResourceNotFoundException'
    Has 'missing limit parent message' $missingLimit 'The resource arn:aws:redshift-serverless:us-east-1:000000000000:workgroup/missing was not found.'
    $missingEndpoint = RsCall 'CreateEndpointAccess' '{"endpointName":"ep-missing","subnetIds":["subnet-1"],"workgroupName":"missing"}' 400 'ResourceNotFoundException'
    Has 'missing endpoint parent message' $missingEndpoint 'The workgroup missing was not found.'
    $missingDomain = RsCall 'CreateCustomDomainAssociation' '{"workgroupName":"missing","customDomainName":"db.example.com","customDomainCertificateArn":"arn:aws:acm:us-east-1:000000000000:certificate/abc"}' 400 'ResourceNotFoundException'
    Has 'missing domain parent message' $missingDomain 'The workgroup missing was not found.'

    # Endpoint access lifecycle and owner id rule.
    $endpoint = RsCall 'CreateEndpointAccess' ('{"endpointName":"ep-extras","workgroupName":"wg-extras","subnetIds":["subnet-1","subnet-2"],"vpcSecurityGroupIds":["sg-1"]}') 200 '"endpointStatus":"ACTIVE"'
    Has 'endpoint networks' $endpoint '"networkInterfaces":['
    Has 'endpoint vpc' $endpoint '"vpcEndpointId":"vpce-'
    Has 'endpoint group status' $endpoint '"status":"active"'
    $dupEndpoint = RsCall 'CreateEndpointAccess' ('{"endpointName":"ep-extras","workgroupName":"wg-extras","subnetIds":["subnet-1"]}') 400 'ConflictException'
    Has 'duplicate endpoint message' $dupEndpoint 'The endpoint ep-extras already exists.'
    $badEndpointName = RsCall 'CreateEndpointAccess' ('{"endpointName":"bad--name","workgroupName":"wg-extras","subnetIds":["subnet-1"]}') 400 'ValidationException'
    Has 'endpoint name message' $badEndpointName 'endpointName must be 1 to 30 letters, digits or hyphens, start with a letter, and contain no consecutive or trailing hyphens.'
    $emptySubnets = RsCall 'CreateEndpointAccess' '{"endpointName":"ep-empty","workgroupName":"wg-extras","subnetIds":[]}' 400 'ValidationException'
    Has 'endpoint subnets message' $emptySubnets 'subnetIds must not be empty.'
    $gotEndpoint = RsCall 'GetEndpointAccess' '{"endpointName":"ep-extras"}' 200 '"endpointName":"ep-extras"'
    $listEndpoint = RsCall 'ListEndpointAccess' '{"workgroupName":"wg-extras"}' 200
    Has 'endpoint list contains' $listEndpoint '"endpointName":"ep-extras"'
    $wrongVpc = RsCall 'ListEndpointAccess' '{"vpcId":"vpc-1"}' 200 '"endpoints":[]'
    $updatedEndpoint = RsCall 'UpdateEndpointAccess' '{"endpointName":"ep-extras","vpcSecurityGroupIds":["sg-2"]}' 200 '"vpcSecurityGroupId":"sg-2"'
    $unknownEndpoint = RsCall 'GetEndpointAccess' '{"endpointName":"nope"}' 400 'ResourceNotFoundException'
    Has 'endpoint unknown message' $unknownEndpoint 'The endpoint nope was not found.'

    # Custom domain lifecycle.
    $domain = RsCall 'CreateCustomDomainAssociation' ('{"workgroupName":"wg-extras","customDomainName":"db.extras.com","customDomainCertificateArn":"arn:aws:acm:us-east-1:000000000000:certificate/abc"}') 200 '"customDomainName":"db.extras.com"'
    Has 'domain workgroup' $domain '"workgroupName":"wg-extras"'
    $dupDomain = RsCall 'CreateCustomDomainAssociation' ('{"workgroupName":"wg-extras","customDomainName":"db.extras.com","customDomainCertificateArn":"arn:aws:acm:us-east-1:000000000000:certificate/abc"}') 400 'ConflictException'
    Has 'duplicate domain message' $dupDomain 'The custom domain db.extras.com is already associated with the workgroup wg-extras.'
    $otherDomain = RsCall 'CreateCustomDomainAssociation' ('{"workgroupName":"wg-extras","customDomainName":"other.extras.com","customDomainCertificateArn":"arn:aws:acm:us-east-1:000000000000:certificate/abc"}') 400 'ConflictException'
    Has 'second domain message' $otherDomain 'The workgroup wg-extras already has a custom domain associated with it.'
    $gotDomain = RsCall 'GetCustomDomainAssociation' '{"workgroupName":"wg-extras","customDomainName":"db.extras.com"}' 200 '"customDomainCertificateArn"'
    $listDomains = RsCall 'ListCustomDomainAssociations' '{"customDomainName":"db.extras.com"}' 200
    Has 'domain list contains' $listDomains '"customDomainName":"db.extras.com"'
    $updatedDomain = RsCall 'UpdateCustomDomainAssociation' '{"workgroupName":"wg-extras","customDomainName":"db.extras.com","customDomainCertificateArn":"arn:aws:acm:us-east-1:000000000000:certificate/def"}' 200 'certificate/def'
    $credByDomain = RsCall 'GetCredentials' '{"customDomainName":"db.extras.com"}' 200 '"dbUser":"IAMR:floci"'
    $unknownDomain = RsCall 'GetCustomDomainAssociation' '{"workgroupName":"wg-extras","customDomainName":"nope.extras.com"}' 400 'ResourceNotFoundException'
    Has 'domain unknown message' $unknownDomain 'The custom domain nope.extras.com is not associated with the workgroup wg-extras.'

    # AC-4: resource policy lifecycle.
    $policy = '{\"Version\":\"2012-10-17\",\"Statement\":[]}'
    $putPolicy = RsCall 'PutResourcePolicy' ('{"resourceArn":"' + $snapArn + '","policy":"' + $policy + '"}') 200 '"resourcePolicy"'
    Has 'put policy arn' $putPolicy ('"resourceArn":"' + $snapArn + '"')
    $getPolicy = RsCall 'GetResourcePolicy' ('{"resourceArn":"' + $snapArn + '"}') 200 '2012-10-17'
    $badPolicy = RsCall 'PutResourcePolicy' ('{"resourceArn":"' + $snapArn + '","policy":"not json"}') 400 'ValidationException'
    Has 'bad policy message' $badPolicy 'policy must be a JSON policy document.'
    $deletePolicy = RsCall 'DeleteResourcePolicy' ('{"resourceArn":"' + $snapArn + '"}') 200 '{}'
    $policyGone = RsCall 'GetResourcePolicy' ('{"resourceArn":"' + $snapArn + '"}') 400 'ResourceNotFoundException'
    Has 'policy gone message' $policyGone ('The resource ' + $snapArn + ' has no resource policy.')
    $policyMissingSnapshot = RsCall 'PutResourcePolicy' '{"resourceArn":"arn:aws:redshift-serverless:us-east-1:000000000000:snapshot/missing","policy":"{}"}' 400 'ResourceNotFoundException'

    # AC-3: schedules compute next runs; bad ones are ValidationException.
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $at = $now + 7200
    $atBody = '{"scheduledActionName":"at-action","namespaceName":"ns-extras","roleArn":"arn:aws:iam::000000000000:role/sched","schedule":{"at":' + $at + '},"targetAction":{"createSnapshot":{"namespaceName":"ns-extras","snapshotNamePrefix":"auto"}}}'
    $atAction = RsCall 'CreateScheduledAction' $atBody 200 '"state":"ACTIVE"'
    $atNext = [int64](Extract '"nextInvocations":\[([0-9]+)' $atAction)
    Expect 'at schedule next run' ($atNext -eq $at) "next=$atNext at=$at"
    Has 'at schedule echo' $atAction ('"at":' + $at)
    $cronBody = '{"scheduledActionName":"cron-action","namespaceName":"ns-extras","roleArn":"arn:aws:iam::000000000000:role/sched","schedule":{"cron":"cron(0 12 * * ? *)"},"targetAction":{"createSnapshot":{"namespaceName":"ns-extras","snapshotNamePrefix":"auto"}}}'
    $cronAction = RsCall 'CreateScheduledAction' $cronBody 200 '"cron":"cron(0 12 * * ? *)"'
    $cronNext = [int64](Extract '"nextInvocations":\[([0-9]+)' $cronAction)
    Expect 'cron next run is noon UTC' (($cronNext % 86400) -eq 43200 -and $cronNext -gt $now) "next=$cronNext now=$now"
    $badCron = RsCall 'CreateScheduledAction' '{"scheduledActionName":"bad-cron","namespaceName":"ns-extras","roleArn":"arn:aws:iam::000000000000:role/sched","schedule":{"cron":"cron(not a cron)"},"targetAction":{"createSnapshot":{"namespaceName":"ns-extras","snapshotNamePrefix":"auto"}}}' 400 'ValidationException'
    $fastCron = RsCall 'CreateScheduledAction' '{"scheduledActionName":"fast-cron","namespaceName":"ns-extras","roleArn":"arn:aws:iam::000000000000:role/sched","schedule":{"cron":"cron(* * * * ? *)"},"targetAction":{"createSnapshot":{"namespaceName":"ns-extras","snapshotNamePrefix":"auto"}}}' 400 'ValidationException'
    Has 'fast cron message' $fastCron 'The cron schedule must be at least one hour apart.'
    $bothSchedules = RsCall 'CreateScheduledAction' ('{"scheduledActionName":"both","namespaceName":"ns-extras","roleArn":"arn:aws:iam::000000000000:role/sched","schedule":{"at":' + $at + ',"cron":"cron(0 12 * * ? *)"},"targetAction":{"createSnapshot":{"namespaceName":"ns-extras","snapshotNamePrefix":"auto"}}}') 400 'ValidationException'
    Has 'both schedule message' $bothSchedules 'schedule must set exactly one of at and cron.'
    $badWindow = RsCall 'UpdateScheduledAction' ('{"scheduledActionName":"at-action","startTime":' + ($now + 100) + ',"endTime":' + ($now + 50) + '}') 400 'ValidationException'
    Has 'bad window message' $badWindow 'endTime must be after startTime.'
    $listActions = RsCall 'ListScheduledActions' '{"namespaceName":"ns-extras"}' 200
    Has 'schedule list at action' $listActions '"scheduledActionName":"at-action"'
    Has 'schedule list cron action' $listActions '"scheduledActionName":"cron-action"'
    $disabled = RsCall 'UpdateScheduledAction' '{"scheduledActionName":"at-action","enabled":false}' 200 '"state":"DISABLED"'
    Has 'disabled has no next invocation' $disabled '"nextInvocations":[]'
    $deletedAction = RsCall 'DeleteScheduledAction' '{"scheduledActionName":"at-action"}' 200
    $actionGone = RsCall 'GetScheduledAction' '{"scheduledActionName":"at-action"}' 400 'ResourceNotFoundException'
    Has 'action gone message' $actionGone 'The scheduled action at-action was not found.'

    # Tracks, reservations, managed workgroups.
    $track = RsCall 'GetTrack' '{"trackName":"current"}' 200 '"trackName":"current"'
    Has 'track empty targets' $track '"updateTargets":[]'
    $tracks = RsCall 'ListTracks' '{}' 200
    Has 'tracks current' $tracks '"trackName":"current"'
    Has 'tracks trailing' $tracks '"trackName":"trailing"'
    $badTrack = RsCall 'GetTrack' '{"trackName":"nope"}' 400 'ResourceNotFoundException'
    Has 'bad track message' $badTrack 'The track nope was not found.'
    $managed = RsCall 'ListManagedWorkgroups' '{}' 200 '"managedWorkgroups":[]'
    $reservations = RsCall 'ListReservations' '{}' 200 '"reservationsList":[]'
    $offerings = RsCall 'ListReservationOfferings' '{}' 200 '"reservationOfferingsList":[]'
    $reservation = RsCall 'GetReservation' '{"reservationId":"r-1"}' 400 'ResourceNotFoundException'
    Has 'reservation message' $reservation 'The reservation r-1 was not found.'
    $offering = RsCall 'CreateReservation' '{"capacity":1,"offeringId":"o-1"}' 400 'ResourceNotFoundException'
    Has 'offering message' $offering 'The reservation offering o-1 was not found.'

    # Snapshot copy configuration lifecycle.
    $copy = RsCall 'CreateSnapshotCopyConfiguration' '{"namespaceName":"ns-extras","destinationRegion":"us-west-2","snapshotRetentionPeriod":7}' 200 '"destinationRegion":"us-west-2"'
    $copyId = Extract '"snapshotCopyConfigurationId":"([^"]+)"' $copy
    Has 'copy retention' $copy '"snapshotRetentionPeriod":7'
    $sameRegion = RsCall 'CreateSnapshotCopyConfiguration' '{"namespaceName":"ns-extras","destinationRegion":"us-east-1"}' 400 'ValidationException'
    Has 'copy same region message' $sameRegion "destinationRegion must differ from the namespace's Region."
    $badRegion = RsCall 'CreateSnapshotCopyConfiguration' '{"namespaceName":"ns-extras","destinationRegion":"moon-1"}' 400 'ValidationException'
    Has 'copy bad region message' $badRegion 'destinationRegion moon-1 is not a known Region.'
    $badRetention = RsCall 'CreateSnapshotCopyConfiguration' '{"namespaceName":"ns-extras","destinationRegion":"us-west-2","snapshotRetentionPeriod":0}' 400 'ValidationException'
    Has 'copy retention message' $badRetention 'snapshotRetentionPeriod must be -1 (indefinite) or between 1 and 3653.'
    $dupCopy = RsCall 'CreateSnapshotCopyConfiguration' '{"namespaceName":"ns-extras","destinationRegion":"eu-west-1"}' 400 'ConflictException'
    Has 'copy duplicate message' $dupCopy 'The namespace ns-extras already has a snapshot copy configuration.'
    $copyList = RsCall 'ListSnapshotCopyConfigurations' '{"namespaceName":"ns-extras"}' 200
    Has 'copy list contains' $copyList ('"snapshotCopyConfigurationId":"' + $copyId + '"')
    $copyUpdated = RsCall 'UpdateSnapshotCopyConfiguration' ('{"snapshotCopyConfigurationId":"' + $copyId + '","snapshotRetentionPeriod":14}') 200 '"snapshotRetentionPeriod":14'
    $copyDeleted = RsCall 'DeleteSnapshotCopyConfiguration' ('{"snapshotCopyConfigurationId":"' + $copyId + '"}') 200
    Has 'copy delete echoes id' $copyDeleted ('"snapshotCopyConfigurationId":"' + $copyId + '"')
    $copyGone = RsCall 'GetUsageLimit' '{"usageLimitId":"missing"}' 400 'ResourceNotFoundException'

    # AC-5: every floci handler action is known (no UnknownOperationException).
    $actions = @(
        'CreateCustomDomainAssociation','CreateEndpointAccess','CreateNamespace','CreateReservation',
        'CreateScheduledAction','CreateSnapshot','CreateSnapshotCopyConfiguration','CreateUsageLimit',
        'CreateWorkgroup','DeleteCustomDomainAssociation','DeleteEndpointAccess','DeleteNamespace',
        'DeleteResourcePolicy','DeleteScheduledAction','DeleteSnapshot','DeleteSnapshotCopyConfiguration',
        'DeleteUsageLimit','DeleteWorkgroup','GetCredentials','GetCustomDomainAssociation',
        'GetEndpointAccess','GetNamespace','GetReservation','GetReservationOffering',
        'GetResourcePolicy','GetScheduledAction','GetSnapshot','GetTableRestoreStatus','GetTrack',
        'GetUsageLimit','GetWorkgroup','ListCustomDomainAssociations','ListEndpointAccess',
        'ListManagedWorkgroups','ListNamespaces','ListReservationOfferings','ListReservations',
        'ListScheduledActions','ListSnapshotCopyConfigurations','ListSnapshots','ListTableRestoreStatus',
        'ListTagsForResource','ListTracks','ListUsageLimits','ListWorkgroups','PutResourcePolicy',
        'RestoreFromSnapshot','RestoreTableFromSnapshot','TagResource','UntagResource',
        'UpdateCustomDomainAssociation','UpdateEndpointAccess','UpdateNamespace','UpdateScheduledAction',
        'UpdateSnapshot','UpdateSnapshotCopyConfiguration','UpdateUsageLimit','UpdateWorkgroup'
    )
    $unknown = 0
    foreach ($action in $actions) {
        $body = RsCall $action '{}' -2
        if ($body.Contains('UnknownOperationException')) { Write-Host "FAIL $action unknown"; $unknown++ }
    }
    Expect 'every floci action is known' ($unknown -eq 0) "$unknown unknown"

    # Delete fixtures.
    RsCall 'DeleteEndpointAccess' '{"endpointName":"ep-extras"}' 200 '"endpointStatus":"DELETING"'
    RsCall 'DeleteCustomDomainAssociation' '{"workgroupName":"wg-extras","customDomainName":"db.extras.com"}' 200 '{}'
    RsCall 'DeleteScheduledAction' '{"scheduledActionName":"cron-action"}' 200
    RsCall 'DeleteSnapshot' '{"snapshotName":"snap-extras"}' 200
    RsCall 'DeleteWorkgroup' '{"workgroupName":"wg-extras"}' 200
    RsCall 'DeleteNamespace' '{"namespaceName":"ns-extras"}' 200

    Write-Host ''
    if ($script:fail -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "FAILURES: $($script:fail)"; exit 1 }
}
finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
