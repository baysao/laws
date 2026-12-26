$ErrorActionPreference = 'Stop'
$port = 4633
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

    function MktCall([string]$method, [string]$path, [string]$body, [int]$want, [string]$contains = '', [string]$service = 'aws-marketplace', [string]$scopeRegion = 'us-east-1') {
        $headers = @{
            'Authorization' = "AWS4-HMAC-SHA256 Credential=AKID/20260101/$scopeRegion/$service/aws4_request, SignedHeaders=host, Signature=00"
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
        $ok = if ($want -lt 0) { $got -ge 400 } else { $got -eq $want }
        if ($ok -and $contains -ne '' -and -not $text.Contains($contains)) { $ok = $false }
        if ($ok) { Write-Host "PASS $method $path $got" }
        else { Write-Host "FAIL $method $path want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    function Extract([string]$pattern, [string]$text) {
        return ([regex]$pattern).Match($text).Groups[1].Value
    }

    # AC-3: StartChangeSet without Catalog is 422 ValidationException.
    $noCatalog = MktCall 'POST' '/StartChangeSet' '{"ChangeSet":[{"ChangeType":"CreateProduct","Entity":{"Type":"DataProduct"}}]}' 422 'ValidationException'
    Has 'missing catalog message' $noCatalog '"message":"Catalog is required."'
    $noChanges = MktCall 'POST' '/StartChangeSet' '{"Catalog":"AWSMarketplace"}' 422 'ValidationException'
    Has 'missing change set message' $noChanges '"message":"ChangeSet is required and must be an array."'

    # AC-1: start, describe and list a change set; describe the created entity.
    $detailsA = '{"ProductTitle":"Smoke Product","SellerName":"SmokeSeller","ShortDescription":"smoke listing","LongDescription":"a longer description","Categories":["Analytics"],"PricingModel":"USAGE","FulfillmentType":"SAAS","FulfillmentUrl":"https://example.com/fulfil","UsageInstructions":"use it","Highlights":["fast","secure"],"AverageCustomerRating":"4.7","TotalReviews":12,"DeployedOnAws":"DEPLOYED","NumberOfProducts":3}'
    $csBody = '{"Catalog":"AWSMarketplace","ChangeSetName":"smoke-change","ClientRequestToken":"smoke-client-token-1","ChangeSet":[{"ChangeType":"CreateProduct","Entity":{"Type":"DataProduct","Identifier":"@1"},"DetailsDocument":' + $detailsA + '}],"ChangeSetTags":[{"Key":"env","Value":"dev"}]}'
    $cs = MktCall 'POST' '/StartChangeSet' $csBody 200 '"ChangeSetId":"cs-'
    $csId = Extract '"ChangeSetId":"([^"]+)"' $cs
    $csArn = Extract '"ChangeSetArn":"([^"]+)"' $cs
    if ($csId -notmatch '^cs-[0-9a-f]{16}$') { Write-Host "FAIL change set id '$csId'"; $script:fail++ }

    $csReplay = MktCall 'POST' '/StartChangeSet' $csBody 200
    Expect 'start idempotent replay' ($csReplay.Contains($csId)) $csReplay
    $csTokenConflictBody = '{"Catalog":"AWSMarketplace","ChangeSetName":"other-name","ClientRequestToken":"smoke-client-token-1","ChangeSet":[{"ChangeType":"CreateProduct","Entity":{"Type":"DataProduct","Identifier":"@1"}}]}'
    $csTokenConflict = MktCall 'POST' '/StartChangeSet' $csTokenConflictBody 422 'ValidationException'
    Has 'idempotency conflict message' $csTokenConflict '"message":"ClientRequestToken was already used with different parameters."'

    $described = MktCall 'GET' ("/DescribeChangeSet?catalog=AWSMarketplace&changeSetId=" + $csId) '' 200 '"Status":"SUCCEEDED"'
    Has 'change set name' $described '"ChangeSetName":"smoke-change"'
    Has 'change set intent' $described '"Intent":"APPLY"'
    Has 'change set endTime' $described '"EndTime":"'
    Lacks 'change set hides token' $described '"ClientRequestToken"'
    Lacks 'change set hides region' $described '"_Region"'
    $entityId = Extract '"Identifier":"(prod-[0-9a-f]{16})"' $described
    $entityArn = Extract '"EntityArn":"([^"]+)"' $described
    if ($entityId -eq '') { Write-Host "FAIL entity id from change set: $described"; $script:fail++ }
    if ($entityArn -notmatch '^arn:aws:aws-marketplace:us-east-1:000000000000:AWSMarketplace/DataProduct/prod-[0-9a-f]{16}$') { Write-Host "FAIL entity arn '$entityArn'"; $script:fail++ }
    $encEntityArn = [Uri]::EscapeDataString($entityArn)

    $entity = MktCall 'GET' ("/DescribeEntity?catalog=AWSMarketplace&entityId=" + $entityId) '' 200 '"ProductTitle":"Smoke Product"'
    Has 'entity id' $entity ('"EntityId":"' + $entityId + '"')
    Has 'entity type' $entity '"EntityType":"DataProduct"'
    Has 'entity arn' $entity ('"EntityArn":"' + $entityArn + '"')
    Has 'entity seller' $entity '"SellerName":"SmokeSeller"'

    $changeList = MktCall 'POST' '/ListChangeSets' '{"Catalog":"AWSMarketplace"}' 200 '"ChangeSetSummaryList":[{'
    Has 'change set list id' $changeList ('"ChangeSetId":"' + $csId + '"')
    Has 'change set list entity' $changeList ('"EntityIdList":["' + $entityId + '"]')
    Has 'change set list status' $changeList '"Status":"SUCCEEDED"'
    $changeListFiltered = MktCall 'POST' '/ListChangeSets' '{"Catalog":"AWSMarketplace","FilterList":[{"Name":"ChangeSetName","ValueList":["smoke-change"]}]}' 200 '"ChangeSetSummaryList":[{'
    Has 'change set name filter' $changeListFiltered ('"ChangeSetId":"' + $csId + '"')

    $entityList = MktCall 'POST' '/ListEntities' '{"Catalog":"AWSMarketplace","EntityType":"DataProduct"}' 200 '"EntitySummaryList":[{'
    Has 'entity list name' $entityList '"Name":"Smoke Product"'
    Has 'entity list id' $entityList ('"EntityId":"' + $entityId + '"')
    Has 'entity list arn' $entityList ('"EntityArn":"' + $entityArn + '"')

    $batchBody = '{"EntityRequestList":[{"Catalog":"AWSMarketplace","EntityId":"' + $entityId + '"},{"Catalog":"AWSMarketplace","EntityId":"prod-missing"}]}'
    $batch = MktCall 'POST' '/BatchDescribeEntities' $batchBody 200 '"EntityDetails":{'
    Has 'batch entity detail' $batch ('"' + $entityId + '":{"DetailsDocument":')
    Has 'batch missing error' $batch '"prod-missing":{"ErrorCode":"ResourceNotFoundException","ErrorMessage":"Entity not found."}'

    # AC-2: cancelling a finished change set is 423 naming the status.
    $cancel = MktCall 'PATCH' ("/CancelChangeSet?catalog=AWSMarketplace&changeSetId=" + $csId) '' 423 'ResourceInUseException'
    Has 'cancel finished message' $cancel '"message":"Change set cannot be cancelled in status SUCCEEDED."'

    # Assessments.
    $assessments = MktCall 'POST' '/ListAssessments' '{"Catalog":"AWSMarketplace"}' 200 '{"AssessmentSummaryList":[]}'
    $assessMissing = MktCall 'POST' '/DescribeAssessment' '{"Catalog":"AWSMarketplace","AssessmentIdentifier":"missing"}' 404 'ResourceNotFoundException'
    Has 'assessment missing message' $assessMissing '"message":"Assessment missing was not found."'

    # Resource policy lifecycle.
    $policyArnEnc = $encEntityArn
    $putPolicy = MktCall 'POST' '/PutResourcePolicy' ('{"ResourceArn":"' + $entityArn + '","Policy":"{\"Version\":\"2012-10-17\"}"}') 200 '{}'
    $getPolicy = MktCall 'GET' ("/GetResourcePolicy?resourceArn=" + $policyArnEnc) '' 200 '"Policy":"{\"Version\":\"2012-10-17\"}"'
    $badPolicy = MktCall 'POST' '/PutResourcePolicy' ('{"ResourceArn":"' + $entityArn + '","Policy":"not json"}') 422 'ValidationException'
    Has 'bad policy message' $badPolicy '"message":"Policy must be valid JSON."'
    $delPolicy = MktCall 'DELETE' ("/DeleteResourcePolicy?resourceArn=" + $policyArnEnc) '' 200 '{}'
    $getPolicyGone = MktCall 'GET' ("/GetResourcePolicy?resourceArn=" + $policyArnEnc) '' 404 'ResourceNotFoundException'
    Has 'policy gone message' $getPolicyGone ('"message":"Resource policy ' + $entityArn + ' was not found."')

    # AC-4: shared TagResource path signed for aws-marketplace tags the catalog entity.
    $tagEntity = MktCall 'POST' '/TagResource' ('{"ResourceArn":"' + $entityArn + '","Tags":[{"Key":"env","Value":"prod"}]}') 200 '{}'
    $listEntityTags = MktCall 'POST' '/ListTagsForResource' ('{"ResourceArn":"' + $entityArn + '"}') 200
    Has 'entity tag added' $listEntityTags '{"Key":"env","Value":"prod"}'
    Has 'entity tag resource arn' $listEntityTags ('"ResourceArn":"' + $entityArn + '"')
    # Same /TagResource signed for s3vectors must not reach marketplace.
    $s3vTagResource = MktCall 'POST' '/TagResource' ('{"ResourceArn":"' + $entityArn + '","Tags":[{"Key":"env","Value":"hijack"}]}') -1 '' 's3vectors'
    $entityTagsAfter = MktCall 'POST' '/ListTagsForResource' ('{"ResourceArn":"' + $entityArn + '"}') 200
    Lacks 's3vectors signed call did not touch entity' $entityTagsAfter 'hijack'
    # S3 Vectors tags its own resource through /tags/{arn} signed s3vectors.
    $vb = MktCall 'POST' '/CreateVectorBucket' '{"vectorBucketName":"smoke-vectors"}' 200 'vectorBucketArn' 's3vectors'
    $vbArn = Extract '"vectorBucketArn":"([^"]+)"' $vb
    $vbEnc = [Uri]::EscapeDataString($vbArn)
    $vbTag = MktCall 'POST' "/tags/$vbEnc" '{"tags":{"env":"vec"}}' 200 '' 's3vectors'
    $vbList = MktCall 'GET' "/tags/$vbEnc" '' 200 '{"tags":{"env":"vec"}}' 's3vectors'
    $vbUntag = MktCall 'DELETE' "/tags/${vbEnc}?tagKeys=env" '' 200 '' 's3vectors'
    $vbList2 = MktCall 'GET' "/tags/$vbEnc" '' 200 '{"tags":{}}' 's3vectors'
    $entityUntag = MktCall 'POST' '/UntagResource' ('{"ResourceArn":"' + $entityArn + '","TagKeys":["env"]}') 200 '{}'
    $entityTags0 = MktCall 'POST' '/ListTagsForResource' ('{"ResourceArn":"' + $entityArn + '"}') 200 ('{"ResourceArn":"' + $entityArn + '","Tags":[]}')

    # AC-5: seed a second listing, search and fetch each found listing.
    $csBodyB = '{"Catalog":"AWSMarketplace","ChangeSetName":"second-change","ChangeSet":[{"ChangeType":"CreateProduct","Entity":{"Type":"DataProduct"},"DetailsDocument":{"ProductTitle":"Second Product","SellerName":"OtherSeller","ShortDescription":"compute listing","Categories":["Compute"],"PricingModel":"CONTRACT"}}]}'
    $csB = MktCall 'POST' '/StartChangeSet' $csBodyB 200 '"ChangeSetId":"cs-'
    $csBId = Extract '"ChangeSetId":"([^"]+)"' $csB
    $describedB = MktCall 'GET' ("/DescribeChangeSet?catalog=AWSMarketplace&changeSetId=" + $csBId) '' 200 '"Status":"SUCCEEDED"'
    $entityBId = Extract '"Identifier":"(prod-[0-9a-f]{16})"' $describedB
    if ($entityBId -eq '') { Write-Host "FAIL second entity id: $describedB"; $script:fail++ }

    $search = MktCall 'POST' '/2026-02-05/searchListings' '{"searchText":"listing"}' 200 '"totalResults":2'
    $listingIds = @([regex]::Matches($search, '"listingId":"([^"]+)"') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    Expect 'search found two listings' ($listingIds.Count -eq 2) ($listingIds -join ',')
    foreach ($listingId in $listingIds) {
        $listing = MktCall 'POST' '/2026-02-05/getListing' ('{"listingId":"' + $listingId + '"}') 200
        Has "getListing $listingId" $listing ('"listingId":"' + $listingId + '"')
        Has "listing catalog" $listing '"catalog":"AWSMarketplace"'
    }
    $searchPublisher = MktCall 'POST' '/2026-02-05/searchListings' '{"filters":[{"filterType":"PUBLISHER","filterValues":["SmokeSeller"]}]}' 200 '"totalResults":1'
    Has 'publisher filter listing' $searchPublisher ('"listingId":"' + $entityId + '"')
    $facets = MktCall 'POST' '/2026-02-05/searchFacets' '{"facetTypes":["PUBLISHER","CATEGORY"]}' 200 '"totalResults":2'
    Has 'publisher facet' $facets '"value":"SmokeSeller"'
    Has 'category facet' $facets '"value":"Compute"'
    $product = MktCall 'POST' '/2026-02-05/getProduct' ('{"productId":"' + $entityId + '"}') 200 '"productName":"Smoke Product"'
    Has 'product manufacturer' $product '"displayName":"SmokeSeller"'
    $fulfillment = MktCall 'POST' '/2026-02-05/listFulfillmentOptions' ('{"productId":"' + $entityId + '"}') 200 '"fulfillmentOptionType":"SAAS"'
    Has 'fulfillment url' $fulfillment '"fulfillmentUrl":"https://example.com/fulfil"'
    Has 'fulfillment instructions' $fulfillment '"usageInstructions":"use it"'
    $purchaseBad = MktCall 'POST' '/2026-02-05/listPurchaseOptions' '{"filters":[]}' 400 'ValidationException'
    Has 'purchase filters message' $purchaseBad '"message":"filters must contain between 1 and 10 values."'
    $purchase = MktCall 'POST' '/2026-02-05/listPurchaseOptions' '{"filters":[{"filterType":"VISIBILITY_SCOPE","filterValues":["PUBLIC"]}]}' 200 '"purchaseOptions":[]'
    $offerMissing = MktCall 'POST' '/2026-02-05/getOffer' '{"offerId":"offer-missing"}' 404 'ResourceNotFoundException'
    Has 'offer missing message' $offerMissing '"message":"Offer offer-missing was not found."'
    $termsMissing = MktCall 'POST' '/2026-02-05/getOfferTerms' '{"offerId":"offer-missing"}' 404 'ResourceNotFoundException'
    $badListing = MktCall 'POST' '/2026-02-05/getListing' '{"listingId":"bad id!"}' 400 'ValidationException'
    Has 'listing id message' $badListing '"message":"listingId is required and must match [\\w-]+."'
    $discoveryBadRegion = MktCall 'POST' '/2026-02-05/searchListings' '{}' 400 'ValidationException' 'aws-marketplace' 'ap-south-1'
    Has 'discovery region message' $discoveryBadRegion 'Marketplace Discovery is available only in us-east-1'

    # Deployment parameter and its /tags/{arn} route.
    $depToken = 'client-token-012345678901234567890123456789'
    $depBody = '{"agreementId":"agreement-1","deploymentParameter":{"name":"smoke-param","secretString":"top-secret"},"clientToken":"' + $depToken + '","tags":{"env":"dev"}}'
    $dep = MktCall 'POST' '/catalogs/AWSMarketplace/products/prod-smoke/deployment-parameters' $depBody 200 '"deploymentParameterId":"dp-'
    $depId = Extract '"deploymentParameterId":"([^"]+)"' $dep
    $depArn = Extract '"resourceArn":"([^"]+)"' $dep
    if ($depId -notmatch '^dp-[0-9a-f]{20}$') { Write-Host "FAIL deployment id '$depId'"; $script:fail++ }
    Has 'deployment agreement' $dep '"agreementId":"agreement-1"'
    Has 'deployment tag' $dep '"tags":{"env":"dev"}'
    $depReplay = MktCall 'POST' '/catalogs/AWSMarketplace/products/prod-smoke/deployment-parameters' $depBody 200
    Has 'deployment idempotent replay' $depReplay ('"deploymentParameterId":"' + $depId + '"')
    $depDifferent = '{"agreementId":"agreement-1","deploymentParameter":{"name":"smoke-param","secretString":"top-secret","extra":1},"clientToken":"' + $depToken + '","tags":{"env":"dev"}}'
    $depConflict = MktCall 'POST' '/catalogs/AWSMarketplace/products/prod-smoke/deployment-parameters' $depDifferent 409 'ConflictException'
    Has 'deployment conflict message' $depConflict '"message":"clientToken was already used with different request parameters."'
    $depBadCatalog = MktCall 'POST' '/catalogs/Other/products/prod-smoke/deployment-parameters' $depBody 400 'ValidationException'
    Has 'deployment catalog message' $depBadCatalog '"message":"catalog must be AWSMarketplace."'
    $depMissingSecret = MktCall 'POST' '/catalogs/AWSMarketplace/products/prod-smoke/deployment-parameters' '{"agreementId":"a","deploymentParameter":{"name":"n"}}' 400 'ValidationException'
    Has 'deployment secret message' $depMissingSecret '"message":"secretString is required."'

    $encDepArn = [Uri]::EscapeDataString($depArn)
    $depTags0 = MktCall 'GET' "/tags/$encDepArn" '' 200 '{"tags":{"env":"dev"}}'
    $depTag = MktCall 'POST' "/tags/$encDepArn" '{"tags":{"team":"core"}}' 204
    $depTags1 = MktCall 'GET' "/tags/$encDepArn" '' 200 '"team":"core"'
    Has 'deployment tag env kept' $depTags1 '"env":"dev"'
    $depUntag = MktCall 'DELETE' "/tags/${encDepArn}?tagKeys=env" '' 204
    $depTags2 = MktCall 'GET' "/tags/$encDepArn" '' 200 '{"tags":{"team":"core"}}'
    $depTagBad = MktCall 'POST' "/tags/$encDepArn" '{}' 400 'ValidationException'
    Has 'deployment tags null message' $depTagBad 'Value null at ''tags'' failed to satisfy constraint'
    $depUnknown = MktCall 'GET' '/tags/arn%3Amissing' '' 404 'ResourceNotFoundException'
    Has 'deployment unknown message' $depUnknown '"message":"Deployment parameter arn:missing was not found."'

    # Reporting buyer dashboard.
    $dashboard = MktCall 'POST' '/getBuyerDashboard' '{"dashboardIdentifier":"arn:aws:aws-marketplace::000000000000:AWSMarketplace/ReportingData/Agreement_V1/Dashboard/AgreementSummary_V1","embeddingDomains":["https://example.com"]}' 200 '"dashboardIdentifier":"arn:aws:aws-marketplace::000000000000:AWSMarketplace/ReportingData/Agreement_V1/Dashboard/AgreementSummary_V1"'
    Has 'dashboard embed url' $dashboard '"embedUrl":"https://us-east-1.quicksight.aws.amazon.com/sn/embed/share/accounts/000000000000/dashboards/AgreementSummary_V1?code='
    Has 'dashboard domains' $dashboard '"embeddingDomains":["https://example.com"]'
    $dashboardMissing = MktCall 'POST' '/getBuyerDashboard' '{}' 400 'BadRequestException'
    Has 'dashboard missing message' $dashboardMissing '"message":"dashboardIdentifier is required."'
    $dashboardBadArn = MktCall 'POST' '/getBuyerDashboard' '{"dashboardIdentifier":"arn:bad","embeddingDomains":["https://example.com"]}' 400 'BadRequestException'
    Has 'dashboard bad arn message' $dashboardBadArn 'dashboardIdentifier must be a supported AWS Marketplace procurement insights dashboard ARN.'
    $dashboardBadDomains = MktCall 'POST' '/getBuyerDashboard' '{"dashboardIdentifier":"arn:aws:aws-marketplace::000000000000:AWSMarketplace/ReportingData/Agreement_V1/Dashboard/AgreementSummary_V1","embeddingDomains":[]}' 400 'BadRequestException'
    Has 'dashboard domains message' $dashboardBadDomains '"message":"embeddingDomains must contain one or two domains."'
    $dashboardBadDomain = MktCall 'POST' '/getBuyerDashboard' '{"dashboardIdentifier":"arn:aws:aws-marketplace::000000000000:AWSMarketplace/ReportingData/Agreement_V1/Dashboard/AgreementSummary_V1","embeddingDomains":["http://example.com"]}' 400 'BadRequestException'
    Has 'dashboard invalid domain message' $dashboardBadDomain '"message":"embeddingDomains contains an invalid domain."'

    if ($script:fail -eq 0) { Write-Host 'ALL PASS' } else { Write-Host "$($script:fail) FAILURES" }
} finally {
    if ($null -ne $proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
}
