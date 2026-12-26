$ErrorActionPreference = 'Stop'
$port = 4607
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

    function Sso([string]$action, [string]$body, [int]$want, [string]$contains = '') {
        $headers = @{ 'X-Amz-Target' = "SWBExternalService.$action" }
        try {
            $r = Invoke-WebRequest -Uri "$base/" -Method Post -Headers $headers `
                -ContentType 'application/x-amz-json-1.1' `
                -Body ([Text.Encoding]::UTF8.GetBytes($body)) -UseBasicParsing -TimeoutSec 10
            $got = [int]$r.StatusCode
            $text = AsText $r.Content
        } catch {
            $resp = $_.Exception.Response
            if ($null -eq $resp) {
                Write-Host "FAIL $action transport: $($_.Exception.Message)"
                $script:fail++
                return ''
            }
            $got = [int]$resp.StatusCode
            $text = ''
            try {
                $reader = New-Object IO.StreamReader($resp.GetResponseStream())
                $text = $reader.ReadToEnd()
            } catch { }
            if ([string]::IsNullOrEmpty($text) -and $_.ErrorDetails) {
                $text = [string]$_.ErrorDetails.Message
            }
        }
        $ok = ($got -eq $want)
        if ($ok -and $contains -ne '' -and $text -notmatch $contains) { $ok = $false }
        if ($ok) { Write-Host "PASS $action $got" }
        else { Write-Host "FAIL $action want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    # --- instances -------------------------------------------------------
    $listed = Sso 'ListInstances' '{}' 200 '(?=.*"PrimaryRegion":"us-east-1")(?=.*"Status":"ACTIVE")'
    $instanceArn = ([regex]'"InstanceArn":"([^"]+)"').Match($listed).Groups[1].Value
    if ($instanceArn -notmatch '^arn:aws:sso:::instance/ssoins-[a-zA-Z0-9-.]{16}$') {
        Write-Host "FAIL instance ARN shape: '$instanceArn'"; $script:fail++
    } else { Write-Host "PASS instance ARN shape $instanceArn" }

    Sso 'DescribeInstance' ('{{"InstanceArn":"{0}"}}' -f $instanceArn) 200 '"PermissionSetsEnabled":true' | Out-Null
    Sso 'DescribeInstance' '{"InstanceArn":"arn:aws:sso:::instance/nope"}' 400 'InstanceArn is invalid\.' | Out-Null
    Sso 'UpdateInstance' ('{{"InstanceArn":"{0}","PermissionSetsEnabled":false}}' -f $instanceArn) 400 'PermissionSetsEnabled only accepts true and cannot be disabled\.' | Out-Null
    Sso 'UpdateInstance' ('{{"InstanceArn":"{0}","PermissionSetsEnabled":true}}' -f $instanceArn) 200 | Out-Null
    Sso 'CreateInstance' '{"Name":"second"}' 400 'Only one IAM Identity Center instance can exist in an AWS account\.' | Out-Null

    # --- regions ---------------------------------------------------------
    Sso 'ListRegions' ('{{"InstanceArn":"{0}"}}' -f $instanceArn) 200 '(?=.*"RegionName":"us-east-1")(?=.*"IsPrimaryRegion":true)' | Out-Null
    Sso 'AddRegion' ('{{"InstanceArn":"{0}","RegionName":"eu-west-1"}}' -f $instanceArn) 200 '"Status":"ADDING"' | Out-Null
    Sso 'AddRegion' ('{{"InstanceArn":"{0}","RegionName":"eu-west-1"}}' -f $instanceArn) 400 'ConflictException' | Out-Null
    Sso 'DescribeRegion' ('{{"InstanceArn":"{0}","RegionName":"eu-west-1"}}' -f $instanceArn) 200 '(?=.*"Status":"ACTIVE")(?=.*"IsPrimaryRegion":false)' | Out-Null
    Sso 'RemoveRegion' ('{{"InstanceArn":"{0}","RegionName":"eu-west-1"}}' -f $instanceArn) 200 '"Status":"REMOVING"' | Out-Null
    Sso 'RemoveRegion' ('{{"InstanceArn":"{0}","RegionName":"eu-west-1"}}' -f $instanceArn) 400 'ResourceNotFoundException' | Out-Null

    # --- access-control attributes ---------------------------------------
    $aca = '{"InstanceArn":"{0}","InstanceAccessControlAttributeConfiguration":{"AccessControlAttributes":[{"Key":"department","Value":{"Source":["${path:enterprise.department}"]}}]}}'.Replace('{0}', $instanceArn)
    Sso 'CreateInstanceAccessControlAttributeConfiguration' $aca 200 | Out-Null
    Sso 'CreateInstanceAccessControlAttributeConfiguration' $aca 400 'ConflictException' | Out-Null
    Sso 'DescribeInstanceAccessControlAttributeConfiguration' ('{{"InstanceArn":"{0}"}}' -f $instanceArn) 200 '"Key":"department"' | Out-Null
    Sso 'DeleteInstanceAccessControlAttributeConfiguration' ('{{"InstanceArn":"{0}"}}' -f $instanceArn) 200 | Out-Null
    Sso 'DescribeInstanceAccessControlAttributeConfiguration' ('{{"InstanceArn":"{0}"}}' -f $instanceArn) 400 'ResourceNotFoundException' | Out-Null

    # --- trusted token issuers -------------------------------------------
    $issuerBody = '{"InstanceArn":"{0}","Name":"labissuer","TrustedTokenIssuerType":"OIDC_JWT","ClientToken":"tok-1","Tags":[{"Key":"env","Value":"lab"}],"TrustedTokenIssuerConfiguration":{"OidcJwtConfiguration":{"ClaimAttributePath":"email","IdentityStoreAttributePath":"emails.value","IssuerUrl":"https://example.com","JwksRetrievalOption":"OPEN_ID_DISCOVERY"}}}'.Replace('{0}', $instanceArn)
    $created = Sso 'CreateTrustedTokenIssuer' $issuerBody 200
    $issuerArn = ([regex]'"TrustedTokenIssuerArn":"([^"]+)"').Match($created).Groups[1].Value
    if ($issuerArn -notmatch '^arn:aws:sso::\d{12}:trustedTokenIssuer/ssoins-[a-zA-Z0-9-.]{16}/tti-[0-9a-f-]{36}$') {
        Write-Host "FAIL issuer ARN shape: '$issuerArn'"; $script:fail++
    } else { Write-Host "PASS issuer ARN shape $issuerArn" }

    # Same ClientToken, same parameters: same ARN.
    $again = Sso 'CreateTrustedTokenIssuer' $issuerBody 200
    if ($again -notmatch [regex]::Escape($issuerArn)) {
        Write-Host "FAIL idempotent replay returned a different ARN: $again"; $script:fail++
    } else { Write-Host 'PASS idempotent replay' }

    # Same ClientToken, different parameters: mismatch.
    $other = $issuerBody.Replace('https://example.com', 'https://other.example.com')
    Sso 'CreateTrustedTokenIssuer' $other 400 'IdempotentParameterMismatch' | Out-Null

    Sso 'DescribeTrustedTokenIssuer' ('{{"TrustedTokenIssuerArn":"{0}"}}' -f $issuerArn) 200 '"IssuerUrl":"https://example.com"' | Out-Null
    Sso 'ListTrustedTokenIssuers' ('{{"InstanceArn":"{0}"}}' -f $instanceArn) 200 '"TrustedTokenIssuers":\[' | Out-Null
    Sso 'UpdateTrustedTokenIssuer' ('{{"TrustedTokenIssuerArn":"{0}","TrustedTokenIssuerConfiguration":{{"OidcJwtConfiguration":{{"IssuerUrl":"https://other.example.com"}}}}}}' -f $issuerArn) 400 'IssuerUrl cannot be updated\.' | Out-Null
    Sso 'UpdateTrustedTokenIssuer' ('{{"TrustedTokenIssuerArn":"{0}","Name":"renamed"}}' -f $issuerArn) 200 | Out-Null
    Sso 'DescribeTrustedTokenIssuer' ('{{"TrustedTokenIssuerArn":"{0}"}}' -f $issuerArn) 200 '"Name":"renamed"' | Out-Null

    # --- tags ------------------------------------------------------------
    Sso 'ListTagsForResource' ('{{"ResourceArn":"{0}"}}' -f $issuerArn) 200 '"Key":"env","Value":"lab"' | Out-Null
    Sso 'TagResource' ('{{"ResourceArn":"{0}","Tags":[{{"Key":"team","Value":"red"}}]}}' -f $issuerArn) 200 | Out-Null
    Sso 'ListTagsForResource' ('{{"ResourceArn":"{0}"}}' -f $issuerArn) 200 '"Key":"team","Value":"red"' | Out-Null
    Sso 'UntagResource' ('{{"ResourceArn":"{0}","TagKeys":["env"]}}' -f $issuerArn) 200 | Out-Null
    $after = Sso 'ListTagsForResource' ('{{"ResourceArn":"{0}"}}' -f $issuerArn) 200
    if ($after -match '"env"') { Write-Host "FAIL env tag survived untag"; $script:fail++ }
    else { Write-Host 'PASS untag removed env' }
    Sso 'UntagResource' ('{{"ResourceArn":"{0}","TagKeys":[]}}' -f $issuerArn) 400 'TagKeys must contain between 1 and 75 entries\.' | Out-Null
    Sso 'ListTagsForResource' '{"ResourceArn":"arn:aws:sso::000000000000:trustedTokenIssuer/ssoins-7223b02a5d9f7c8e/tti-00000000-0000-0000-0000-000000000000"}' 400 'ResourceNotFoundException' | Out-Null

    # --- delete ----------------------------------------------------------
    Sso 'DeleteTrustedTokenIssuer' ('{{"TrustedTokenIssuerArn":"{0}"}}' -f $issuerArn) 200 | Out-Null
    Sso 'DescribeTrustedTokenIssuer' ('{{"TrustedTokenIssuerArn":"{0}"}}' -f $issuerArn) 400 'ResourceNotFoundException' | Out-Null

    if ($script:fail -ne 0) { Write-Host "FAILURES: $($script:fail)"; exit 1 }
    Write-Host 'ALL PASS'
}
finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
