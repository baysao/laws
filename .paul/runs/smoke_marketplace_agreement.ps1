$ErrorActionPreference = 'Stop'
$port = 4634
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

    function MktAg([string]$target, [string]$body, [int]$want, [string]$contains = '', [string]$scopeRegion = 'us-east-1', [string]$contentType = 'application/x-amz-json-1.0') {
        $headers = @{
            'Authorization' = "AWS4-HMAC-SHA256 Credential=AKID/20260101/$scopeRegion/aws-marketplace/aws4_request, SignedHeaders=host, Signature=00"
            'X-Amz-Target' = $target
        }
        $params = @{
            Uri = "$base/"
            Method = 'POST'
            Headers = $headers
            ContentType = $contentType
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
            if ($null -eq $resp) { Write-Host "FAIL $target transport: $($_.Exception.Message)"; $script:fail++; return '' }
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
        if ($ok) { Write-Host "PASS $target $got" }
        else { Write-Host "FAIL $target want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    $nowMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $ts = [math]::Round($nowMs / 1000.0, 3)

    # AC-1: MeterUsage dedupe by product/dimension/hour (and client token, DryRun).
    $meterBody = '{"ProductCode":"prod-smoke","Timestamp":' + $ts + ',"UsageDimension":"requests","UsageQuantity":5}'
    $meter1 = MktAg 'AWSMPMeteringService.MeterUsage' $meterBody 200 '"MeteringRecordId":"mr-'
    Expect 'metering id prefix' ($meter1.Contains('"MeteringRecordId":"mr-'))
    $meter2 = MktAg 'AWSMPMeteringService.MeterUsage' $meterBody 200
    $id1 = Extract '"MeteringRecordId":"([^"]+)"' $meter1
    $id2 = Extract '"MeteringRecordId":"([^"]+)"' $meter2
    Expect 'same usage replays same record' ($id1 -ne '' -and $id1 -eq $id2) "id1=$id1 id2=$id2"
    $differentQty = '{"ProductCode":"prod-smoke","Timestamp":' + $ts + ',"UsageDimension":"requests","UsageQuantity":6}'
    $conflict = MktAg 'AWSMPMeteringService.MeterUsage' $differentQty 400 'DuplicateRequestException'
    Has 'duplicate message' $conflict 'A metering record already exists for this usage dimension and hour with a different quantity.'
    $otherDim = MktAg 'AWSMPMeteringService.MeterUsage' ('{"ProductCode":"prod-smoke","Timestamp":' + $ts + ',"UsageDimension":"tokens","UsageQuantity":5}') 200
    Expect 'different dimension new record' ($otherDim.Contains('"MeteringRecordId":"mr-') -and -not $otherDim.Contains($id1))

    $tokenBody = '{"ProductCode":"prod-smoke","Timestamp":' + $ts + ',"UsageDimension":"bytes","UsageQuantity":3,"ClientToken":"meter-token-1"}'
    $token1 = MktAg 'AWSMPMeteringService.MeterUsage' $tokenBody 200
    $token2 = MktAg 'AWSMPMeteringService.MeterUsage' $tokenBody 200
    Expect 'client token replay same record' ($token1.Contains('"MeteringRecordId"') -and $token1 -eq $token2)
    $tokenDifferent = '{"ProductCode":"prod-smoke","Timestamp":' + $ts + ',"UsageDimension":"bytes","UsageQuantity":4,"ClientToken":"meter-token-1"}'
    $tokenConflict = MktAg 'AWSMPMeteringService.MeterUsage' $tokenDifferent 400 'IdempotencyConflictException'
    Has 'client token conflict message' $tokenConflict 'ClientToken is being used for multiple requests.'
    $dryRun = '{"ProductCode":"prod-smoke","Timestamp":' + $ts + ',"UsageDimension":"dry","UsageQuantity":1,"DryRun":true}'
    $dry = MktAg 'AWSMPMeteringService.MeterUsage' $dryRun 400 'DryRunOperation'
    Has 'dry run message' $dry 'Request would have succeeded, but DryRun flag is set.'

    # AC-2: usage allocations validation and BatchMeterUsage duplicate record status.
    $badAlloc = MktAg 'AWSMPMeteringService.MeterUsage' ('{"ProductCode":"prod-smoke","Timestamp":' + $ts + ',"UsageDimension":"alloc","UsageQuantity":5,"UsageAllocations":[{"AllocatedUsageQuantity":2},{"AllocatedUsageQuantity":2}]}') 400 'InvalidUsageAllocationsException'
    Has 'allocation sum message' $badAlloc 'Allocated usage quantity must equal UsageQuantity.'
    $okAlloc = MktAg 'AWSMPMeteringService.MeterUsage' ('{"ProductCode":"prod-smoke","Timestamp":' + $ts + ',"UsageDimension":"alloc-ok","UsageQuantity":5,"UsageAllocations":[{"AllocatedUsageQuantity":2,"Tags":[{"Key":"a","Value":"1"}]},{"AllocatedUsageQuantity":3,"Tags":[{"Key":"b","Value":"2"}]}]}') 200
    $dupAlloc = MktAg 'AWSMPMeteringService.MeterUsage' ('{"ProductCode":"prod-smoke","Timestamp":' + $ts + ',"UsageDimension":"alloc-dup","UsageQuantity":5,"UsageAllocations":[{"AllocatedUsageQuantity":2,"Tags":[{"Key":"a","Value":"1"}]},{"AllocatedUsageQuantity":3,"Tags":[{"Key":"a","Value":"1"}]}]}') 400 'InvalidUsageAllocationsException'
    Has 'duplicate tag set message' $dupAlloc 'Usage allocations must have unique tag sets.'

    $batchBody = '{"ProductCode":"prod-batch","UsageRecords":[{"CustomerAWSAccountId":"123456789012","Timestamp":' + $ts + ',"Dimension":"requests","Quantity":10},{"CustomerAWSAccountId":"123456789012","Timestamp":' + $ts + ',"Dimension":"requests","Quantity":10},{"CustomerAWSAccountId":"123456789012","Timestamp":' + $ts + ',"Dimension":"requests","Quantity":11}]}'
    $batch = MktAg 'AWSMPMeteringService.BatchMeterUsage' $batchBody 200 '"Status":"Success"'
    Expect 'batch duplicate record status' ($batch.Contains('"Status":"Success"') -and $batch.Contains('"Status":"DuplicateRecord"') -and $batch.Contains('"UnprocessedRecords":[]'))
    $batchFirst = Extract '"MeteringRecordId":"([^"]+)"' $batch
    $batchIds = [regex]::Matches($batch, '"MeteringRecordId":"([^"]+)"')
    Expect 'batch records share one id' ($batchIds.Count -eq 3 -and $batchIds[0].Groups[1].Value -eq $batchIds[2].Groups[1].Value -and $batchIds[0].Groups[1].Value -eq $batchFirst)

    # AC-3: RegisterUsage unsigned JWT; ResolveCustomer deterministic mapping.
    $reg = MktAg 'AWSMPMeteringService.RegisterUsage' '{"ProductCode":"prod-smoke","PublicKeyVersion":2,"Nonce":"nonce-1"}' 200 '"Signature":"'
    Has 'register usage header' $reg '"Signature":"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.'
    Has 'register usage rotation timestamp' $reg '"PublicKeyRotationTimestamp":'
    $regBad = MktAg 'AWSMPMeteringService.RegisterUsage' '{"ProductCode":"prod-smoke","PublicKeyVersion":0}' 400 'InvalidPublicKeyVersionException'
    Has 'register usage version message' $regBad 'PublicKeyVersion must be at least 1.'
    $resolveMissing = MktAg 'AWSMPMeteringService.ResolveCustomer' '{}' 400 'InvalidTokenException'
    Has 'resolve missing token message' $resolveMissing 'RegistrationToken is required.'
    $resolve1 = MktAg 'AWSMPMeteringService.ResolveCustomer' '{"RegistrationToken":"smoke-token-1"}' 200 '"ProductCode":"local-product"'
    Has 'resolve product code' $resolve1 '"ProductCode":"local-product"'
    $account = Extract '"CustomerAWSAccountId":"([^"]+)"' $resolve1
    Expect 'resolve account is 12 digits' ($account.Length -eq 12 -and $account -match '^\d+$') "account=$account"
    $license = Extract '"LicenseArn":"([^"]+)"' $resolve1
    Expect 'resolve license arn shape' ($license.StartsWith("arn:aws:license-manager:us-east-1:$account`:license:l-")) "license=$license"
    $resolve2 = MktAg 'AWSMPMeteringService.ResolveCustomer' '{"RegistrationToken":"smoke-token-1"}' 200
    Expect 'resolve is cached' ($resolve1 -eq $resolve2)

    # AC-5: GetEntitlements region and filter validation.
    $entBadRegion = MktAg 'AWSMPEntitlementService.GetEntitlements' '{"ProductCode":"prod-smoke"}' 400 'InvalidParameterException' 'us-west-2' 'application/x-amz-json-1.1'
    Has 'entitlement region message' $entBadRegion 'AWS Marketplace Entitlement Service is available only in us-east-1, cn-northwest-1, and eusc-de-east-1.'
    $entMissing = MktAg 'AWSMPEntitlementService.GetEntitlements' '{}' 400 'InvalidParameterException' 'us-east-1' 'application/x-amz-json-1.1'
    Has 'entitlement product required' $entMissing 'ProductCode is required.'
    $entFilter = MktAg 'AWSMPEntitlementService.GetEntitlements' '{"ProductCode":"prod-smoke","Filter":{"CUSTOMER_IDENTIFIER":["a"],"CUSTOMER_AWS_ACCOUNT_ID":["b"]}}' 400 'InvalidParameterException' 'us-east-1' 'application/x-amz-json-1.1'
    Has 'entitlement filter mutual exclusion' $entFilter 'CustomerIdentifier and CustomerAWSAccountId are mutually exclusive.'
    $entOk = MktAg 'AWSMPEntitlementService.GetEntitlements' '{"ProductCode":"prod-smoke"}' 200 '"Entitlements":[]' 'us-east-1' 'application/x-amz-json-1.1'
    Has 'entitlement empty list' $entOk '"Entitlements":[]'
    $entPage = MktAg 'AWSMPEntitlementService.GetEntitlements' '{"ProductCode":"prod-smoke","MaxResults":26}' 400 'InvalidParameterException' 'us-east-1' 'application/x-amz-json-1.1'
    Has 'entitlement max results message' $entPage 'MaxResults must be between 1 and 25.'

    # AC-4: Agreement lifecycle with floci validation and status transitions.
    $createBody = '{"intent":"NEW","agreementProposalIdentifier":"ap-smoke1","requestedTerms":[{"termId":"t1"}],"clientToken":"agree-token-1"}'
    $created = MktAg 'AWSMPCommerceService_v20200301.CreateAgreementRequest' $createBody 200 '"agreementRequestId":"ar-'
    $arId = Extract '"agreementRequestId":"([^"]+)"' $created
    Expect 'agreement request charge summary' ($created.Contains('"chargeSummary":{') -and $created.Contains('"currencyCode":"USD"') -and $created.Contains('"newAgreementValue":"0"') -and $created.Contains('"expectedCharges":[]') -and $created.Contains('"itemizedCharges":[]')) $created
    $replay = MktAg 'AWSMPCommerceService_v20200301.CreateAgreementRequest' $createBody 200
    $arReplay = Extract '"agreementRequestId":"([^"]+)"' $replay
    Expect 'agreement request client token replay' ($arId -ne '' -and $arId -eq $arReplay)
    $otherCreate = '{"intent":"NEW","agreementProposalIdentifier":"ap-smoke1","requestedTerms":[{"termId":"t2"}],"clientToken":"agree-token-1"}'
    $tokenUsed = MktAg 'AWSMPCommerceService_v20200301.CreateAgreementRequest' $otherCreate 400 'ValidationException'
    Has 'agreement client token conflict' $tokenUsed 'clientToken was already used with different parameters.'
    $badProposal = MktAg 'AWSMPCommerceService_v20200301.CreateAgreementRequest' '{"intent":"NEW","agreementProposalIdentifier":"bad id","requestedTerms":[{"termId":"t1"}]}' 400 'ValidationException'
    Has 'proposal id validation' $badProposal 'agreementProposalIdentifier is invalid.'
    $badIntent = MktAg 'AWSMPCommerceService_v20200301.CreateAgreementRequest' '{"intent":"BOGUS","agreementProposalIdentifier":"ap-smoke1","requestedTerms":[{"termId":"t1"}]}' 400 'ValidationException'
    Has 'intent validation' $badIntent 'intent must be NEW, AMEND, or REPLACE.'
    $badTerms = MktAg 'AWSMPCommerceService_v20200301.CreateAgreementRequest' '{"intent":"NEW","agreementProposalIdentifier":"ap-smoke1","requestedTerms":[]}' 400 'ValidationException'
    Has 'terms validation' $badTerms 'requestedTerms must contain between 1 and 30 terms.'

    $acceptBody = '{"agreementRequestId":"' + $arId + '","purchaseOrders":[{"purchaseOrderId":"po-1"}]}'
    $accepted = MktAg 'AWSMPCommerceService_v20200301.AcceptAgreementRequest' $acceptBody 200 '"agreementId":"agr-'
    $agrId = Extract '"agreementId":"([^"]+)"' $accepted
    Expect 'agreement id prefix' ($agrId.StartsWith('agr-'))
    $describe = MktAg 'AWSMPCommerceService_v20200301.DescribeAgreement' ('{"agreementId":"' + $agrId + '"}') 200 '"status":"ACTIVE"'
    Has 'describe agreement type' $describe '"agreementType":"PurchaseAgreement"'
    Has 'describe initial id' $describe ('"initialAgreementId":"' + $agrId + '"')
    Has 'describe acceptor account' $describe '"acceptor":{"accountId":"000000000000"}'
    Expect 'describe hides internal fields' (-not $describe.Contains('acceptedTerms') -and -not $describe.Contains('purchaseOrders') -and $describe.Contains('"proposalSummary":{"resources":[]}'))
    $terms = MktAg 'AWSMPCommerceService_v20200301.GetAgreementTerms' ('{"agreementId":"' + $agrId + '"}') 200 '"termId":"t1"'
    Expect 'agreement terms paged' ($terms.Contains('"acceptedTerms":[{"termId":"t1"}]'))
    $ent = MktAg 'AWSMPCommerceService_v20200301.GetAgreementEntitlements' ('{"agreementId":"' + $agrId + '"}') 200 '"agreementEntitlements":[]'
    Has 'agreement entitlements empty' $ent '"agreementEntitlements":[]'
    $search = MktAg 'AWSMPCommerceService_v20200301.SearchAgreements' '{"filters":[{"name":"AgreementType","values":["PurchaseAgreement"]}]}' 200 '"status":"ACTIVE"'
    Has 'search contains agreement' $search ('"agreementId":"' + $agrId + '"')
    $searchMissing = MktAg 'AWSMPCommerceService_v20200301.SearchAgreements' '{}' 400 'ValidationException'
    Has 'search requires agreement type' $searchMissing 'AgreementType is required for SearchAgreements.'
    $searchSort = MktAg 'AWSMPCommerceService_v20200301.SearchAgreements' '{"filters":[{"name":"AgreementType","values":["PurchaseAgreement"]}],"sort":{"sortBy":"StartTime"}}' 400 'ValidationException'
    Has 'search sort requires proposer' $searchSort 'StartTime sorting requires PartyType=Proposer.'
    $badRegion = MktAg 'AWSMPCommerceService_v20200301.DescribeAgreement' ('{"agreementId":"' + $agrId + '"}') 400 'ValidationException' 'us-west-2'
    Has 'agreement region message' $badRegion 'AWS Marketplace Agreement API is available only in us-east-1, us-iso-east-1, us-isob-east-1, us-isof-south-1, and eusc-de-east-1.'
    $missingAgr = MktAg 'AWSMPCommerceService_v20200301.DescribeAgreement' '{"agreementId":"missing"}' 400 'ResourceNotFoundException'
    Has 'agreement not found message' $missingAgr 'Agreement missing does not exist.'

    # Cancellation request flow on a fresh agreement.
    $create2 = MktAg 'AWSMPCommerceService_v20200301.CreateAgreementRequest' '{"intent":"NEW","agreementProposalIdentifier":"ap-smoke2","requestedTerms":[{"termId":"t2"}]}' 200
    $ar2 = Extract '"agreementRequestId":"([^"]+)"' $create2
    $accept2 = MktAg 'AWSMPCommerceService_v20200301.AcceptAgreementRequest' ('{"agreementRequestId":"' + $ar2 + '"}') 200
    $agr2 = Extract '"agreementId":"([^"]+)"' $accept2
    $cancelReq = MktAg 'AWSMPCommerceService_v20200301.SendAgreementCancellationRequest' ('{"agreementId":"' + $agr2 + '","reasonCode":"UNUSED","description":"done"}') 200 '"status":"PENDING_APPROVAL"'
    $acrId = Extract '"agreementCancellationRequestId":"([^"]+)"' $cancelReq
    Has 'cancellation metadata' $cancelReq '"catalog":"AWSMarketplace"'
    Has 'cancellation reason' $cancelReq '"reasonCode":"UNUSED"'
    $gotCancel = MktAg 'AWSMPCommerceService_v20200301.GetAgreementCancellationRequest' ('{"agreementId":"' + $agr2 + '","agreementCancellationRequestId":"' + $acrId + '"}') 200
    Has 'get cancellation id' $gotCancel ('"agreementCancellationRequestId":"' + $acrId + '"')
    $wrongCancel = MktAg 'AWSMPCommerceService_v20200301.GetAgreementCancellationRequest' ('{"agreementId":"other","agreementCancellationRequestId":"' + $acrId + '"}') 400 'ResourceNotFoundException'
    Has 'cancellation wrong agreement' $wrongCancel ('Agreement cancellation request ' + $acrId + ' does not exist.')
    $listCancel = MktAg 'AWSMPCommerceService_v20200301.ListAgreementCancellationRequests' '{"partyType":"Proposer"}' 200
    Has 'list cancellations contains' $listCancel ('"agreementCancellationRequestId":"' + $acrId + '"')
    $listCancelMissing = MktAg 'AWSMPCommerceService_v20200301.ListAgreementCancellationRequests' '{}' 400 'ValidationException'
    Has 'list cancellations party type required' $listCancelMissing 'partyType is required.'
    $approveCancel = MktAg 'AWSMPCommerceService_v20200301.AcceptAgreementCancellationRequest' ('{"agreementId":"' + $agr2 + '","agreementCancellationRequestId":"' + $acrId + '"}') 200 '"status":"APPROVED"'
    $desc2 = MktAg 'AWSMPCommerceService_v20200301.DescribeAgreement' ('{"agreementId":"' + $agr2 + '"}') 200 '"status":"CANCELLED"'
    Expect 'accepted cancellation cancels agreement' ($desc2.Contains('"status":"CANCELLED"'))

    # Payment request, charges and billing adjustments.
    $create3 = MktAg 'AWSMPCommerceService_v20200301.CreateAgreementRequest' '{"intent":"NEW","agreementProposalIdentifier":"ap-smoke3","requestedTerms":[{"termId":"t3"}]}' 200
    $ar3 = Extract '"agreementRequestId":"([^"]+)"' $create3
    $accept3 = MktAg 'AWSMPCommerceService_v20200301.AcceptAgreementRequest' ('{"agreementRequestId":"' + $ar3 + '"}') 200
    $agr3 = Extract '"agreementId":"([^"]+)"' $accept3
    $pay = MktAg 'AWSMPCommerceService_v20200301.SendAgreementPaymentRequest' ('{"agreementId":"' + $agr3 + '","termId":"t3","name":"Invoice 1","chargeAmount":"100","currencyCode":"USD","description":"pay"}') 200 '"status":"PENDING_APPROVAL"'
    $prId = Extract '"paymentRequestId":"([^"]+)"' $pay
    Has 'payment request charge amount' $pay '"chargeAmount":"100"'
    $gotPay = MktAg 'AWSMPCommerceService_v20200301.GetAgreementPaymentRequest' ('{"agreementId":"' + $agr3 + '","paymentRequestId":"' + $prId + '"}') 200
    Has 'get payment id' $gotPay ('"paymentRequestId":"' + $prId + '"')
    $listPay = MktAg 'AWSMPCommerceService_v20200301.ListAgreementPaymentRequests' '{"partyType":"Acceptor"}' 200
    Has 'list payments contains' $listPay ('"paymentRequestId":"' + $prId + '"')
    $approvedPay = MktAg 'AWSMPCommerceService_v20200301.AcceptAgreementPaymentRequest' ('{"agreementId":"' + $agr3 + '","paymentRequestId":"' + $prId + '"}') 200 '"status":"APPROVED"'
    $chargeId = Extract '"chargeId":"([^"]+)"' $approvedPay
    Expect 'approved payment has charge id' ($chargeId.StartsWith('ch-')) "chargeId=$chargeId"
    $charges = MktAg 'AWSMPCommerceService_v20200301.ListAgreementCharges' ('{"agreementId":"' + $agr3 + '"}') 200 '"amount":"100"'
    Has 'charges list id' $charges ('"id":"' + $chargeId + '"')
    Has 'charges revision' $charges '"revision":1'
    $pay2 = MktAg 'AWSMPCommerceService_v20200301.SendAgreementPaymentRequest' ('{"agreementId":"' + $agr3 + '","termId":"t3","name":"Invoice 2","chargeAmount":"50"}') 200
    $pr2 = Extract '"paymentRequestId":"([^"]+)"' $pay2
    $rejectPay = MktAg 'AWSMPCommerceService_v20200301.RejectAgreementPaymentRequest' ('{"agreementId":"' + $agr3 + '","paymentRequestId":"' + $pr2 + '"}') 200 '"status":"REJECTED"'

    $adj = MktAg 'AWSMPCommerceService_v20200301.BatchCreateBillingAdjustmentRequest' ('{"billingAdjustmentRequestEntries":[{"agreementId":"' + $agr3 + '","adjustmentReasonCode":"GOODWILL","adjustmentAmount":"5","currencyCode":"USD","description":"credit"}]}') 200 '"errors":[]'
    $baId = Extract '"billingAdjustmentRequestId":"([^"]+)"' $adj
    Expect 'billing adjustment id' ($baId.StartsWith('ba-'))
    $gotAdj = MktAg 'AWSMPCommerceService_v20200301.GetBillingAdjustmentRequest' ('{"agreementId":"' + $agr3 + '","billingAdjustmentRequestId":"' + $baId + '"}') 200 '"adjustmentAmount":"5"'
    Has 'get adjustment pending' $gotAdj '"status":"PENDING"'
    $wrongAdj = MktAg 'AWSMPCommerceService_v20200301.GetBillingAdjustmentRequest' ('{"agreementId":"other","billingAdjustmentRequestId":"' + $baId + '"}') 400 'ResourceNotFoundException'
    Has 'adjustment wrong agreement' $wrongAdj ('Billing adjustment request ' + $baId + ' does not exist.')
    $listAdj = MktAg 'AWSMPCommerceService_v20200301.ListBillingAdjustmentRequests' ('{"agreementId":"' + $agr3 + '"}') 200
    Has 'list adjustments contains' $listAdj ('"billingAdjustmentRequestId":"' + $baId + '"')
    $emptyAdj = MktAg 'AWSMPCommerceService_v20200301.BatchCreateBillingAdjustmentRequest' '{"billingAdjustmentRequestEntries":[]}' 400 'ValidationException'
    Has 'billing entries required' $emptyAdj 'billingAdjustmentRequestEntries must contain between 1 and 25 entries.'
    $invoice = MktAg 'AWSMPCommerceService_v20200301.ListAgreementInvoiceLineItems' ('{"agreementId":"' + $agr3 + '","groupBy":"INVOICE_ID"}') 200 '"agreementInvoiceLineItemGroupSummaries":[]'
    Has 'invoice summaries empty' $invoice '"agreementInvoiceLineItemGroupSummaries":[]'
    $po = MktAg 'AWSMPCommerceService_v20200301.UpdatePurchaseOrders' ('{"purchaseOrders":[{"agreementId":"' + $agr3 + '","purchaseOrderId":"po-9"}]}') 200 '{}'

    $cancelAgr = MktAg 'AWSMPCommerceService_v20200301.CancelAgreement' ('{"agreementId":"' + $agr3 + '"}') 200 '{}'
    $desc3 = MktAg 'AWSMPCommerceService_v20200301.DescribeAgreement' ('{"agreementId":"' + $agr3 + '"}') 200 '"status":"CANCELLED"'

    Write-Host ''
    if ($script:fail -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "FAILURES: $($script:fail)"; exit 1 }
}
finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
