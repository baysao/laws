$ErrorActionPreference = 'Stop'
$port = 4625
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

    function Pc([string]$action, [string]$body, [int]$want, [string]$contains = '') {
        $headers = @{
            'X-Amz-Target' = "PaymentCryptographyControlPlane.$action"
            'Authorization' = 'AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/payment-cryptography/aws4_request, SignedHeaders=host, Signature=00'
        }
        try {
            $r = Invoke-WebRequest -Uri "$base/" -Method Post -Headers $headers `
                -ContentType 'application/x-amz-json-1.1' `
                -Body ([Text.Encoding]::UTF8.GetBytes($body)) -UseBasicParsing -TimeoutSec 10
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
        $ok = ($got -eq $want)
        if ($ok -and $contains -ne '' -and $text -notmatch $contains) { $ok = $false }
        if ($ok) { Write-Host "PASS $action $got" }
        else { Write-Host "FAIL $action want=$want got=$got body=$text"; $script:fail++ }
        return $text
    }

    function Extract([string]$pattern, [string]$text) {
        return ([regex]$pattern).Match($text).Groups[1].Value
    }

    function CheckNot([string]$name, [string]$text, [string]$pattern) {
        if ($text -match $pattern) { Write-Host "FAIL $name matched forbidden pattern $pattern in $text"; $script:fail++ }
        else { Write-Host "PASS $name" }
    }

    # AC-1: key lifecycle
    $createBody = '{"KeyAttributes":{"KeyAlgorithm":"AES_256","KeyClass":"SYMMETRIC_KEY","KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY","KeyModesOfUse":{"Encrypt":true,"Decrypt":true}},"Exportable":true}'
    $created = Pc 'CreateKey' $createBody 200 '(?=.*"KeyState":"CREATE_COMPLETE")(?=.*"KeyCheckValue":"000000")(?=.*"KeyCheckValueAlgorithm":"CMAC")(?=.*"KeyOrigin":"AWS_PAYMENT_CRYPTOGRAPHY")'
    $arn = Extract '"KeyArn":"([^"]+)"' $created
    if ($arn -notmatch '^arn:aws:payment-cryptography:us-east-1:\d{12}:key/[0-9a-zA-Z]{16,64}$') {
        Write-Host "FAIL key ARN shape '$arn'"; $script:fail++
    } else { Write-Host "PASS key ARN shape $arn" }

    $keyBody = '{"KeyIdentifier":"' + $arn + '"}'
    Pc 'GetKey' $keyBody 200 ([regex]::Escape($arn)) | Out-Null
    Pc 'ListKeys' '{}' 200 ([regex]::Escape($arn)) | Out-Null
    Pc 'DeleteKey' $keyBody 200 '(?=.*"KeyState":"DELETE_PENDING")(?=.*"Enabled":false)(?=.*"DeletePendingTimestamp":)' | Out-Null
    Pc 'RestoreKey' $keyBody 200 '(?=.*"KeyState":"CREATE_COMPLETE")(?=.*"Enabled":false)' | Out-Null
    Pc 'StartKeyUsage' $keyBody 200 '"Enabled":true' | Out-Null
    Pc 'StopKeyUsage' $keyBody 200 '(?=.*"Enabled":false)(?=.*"UsageStopTimestamp":)' | Out-Null
    Pc 'DeleteKey' $keyBody 200 '"KeyState":"DELETE_PENDING"' | Out-Null
    $pendingProbe = '(?=.*"__type":"ConflictException")(?=.*is pending deletion, and its use cannot be started)'
    Pc 'StartKeyUsage' $keyBody 400 $pendingProbe | Out-Null
    Pc 'GetKey' $keyBody 200 '(?=.*"KeyState":"DELETE_PENDING")(?=.*"Enabled":false)' | Out-Null

    # AC-2: key rules
    $badAlgorithm = '{"KeyAttributes":{"KeyAlgorithm":"AES_512","KeyClass":"SYMMETRIC_KEY","KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY","KeyModesOfUse":{"Encrypt":true}},"Exportable":true}'
    Pc 'CreateKey' $badAlgorithm 400 '(?=.*"__type":"ValidationException")(?=.*KeyAttributes\.KeyAlgorithm)(?=.*enum value set)' | Out-Null
    $badClass = '{"KeyAttributes":{"KeyAlgorithm":"AES_256","KeyClass":"PUBLIC_KEY","KeyUsage":"TR31_D0_SYMMETRIC_DATA_ENCRYPTION_KEY","KeyModesOfUse":{"Encrypt":true}},"Exportable":true}'
    Pc 'CreateKey' $badClass 400 '(?=.*"__type":"ValidationException")(?=.*KeyAlgorithm .AES_256. is a symmetric algorithm)' | Out-Null
    Pc 'CreateKey' '{}' 400 '(?=.*"__type":"ValidationException")(?=.*Invalid parameter at .KeyAttributes. failed to satisfy constraint)' | Out-Null

    # AC-3: aliases
    $secondCreated = Pc 'CreateKey' $createBody 200 '"KeyArn":"'
    $arn2 = Extract '"KeyArn":"([^"]+)"' $secondCreated
    $aliasBody = '{"AliasName":"alias/smoke","KeyArn":"' + $arn + '"}'
    $aliasProbe = '(?=.*"AliasName":"alias/smoke")(?=.*"KeyArn":"' + [regex]::Escape($arn) + '")'
    Pc 'CreateAlias' $aliasBody 200 $aliasProbe | Out-Null
    $dupAlias = Pc 'CreateAlias' $aliasBody 400 '(?=.*"__type":"ConflictException")(?=.*Alias alias/smoke already exists)'
    $aliasRepoint = '{"AliasName":"alias/smoke","KeyArn":"' + $arn2 + '"}'
    $repointProbe = '"KeyArn":"' + [regex]::Escape($arn2) + '"'
    Pc 'UpdateAlias' $aliasRepoint 200 $repointProbe | Out-Null
    Pc 'GetAlias' '{"AliasName":"alias/smoke"}' 200 $repointProbe | Out-Null
    Pc 'ListAliases' ('{"KeyArn":"' + $arn2 + '"}') 200 '"AliasName":"alias/smoke"' | Out-Null
    Pc 'DeleteAlias' '{"AliasName":"alias/smoke"}' 200 | Out-Null
    Pc 'GetAlias' '{"AliasName":"alias/smoke"}' 400 '(?=.*"__type":"ResourceNotFoundException")(?=.*Alias alias/smoke is not found)' | Out-Null

    # Tags, resource policy, replication, MPA
    $tagBody = '{"ResourceArn":"' + $arn2 + '","Tags":[{"Key":"env","Value":"smoke"}]}'
    Pc 'TagResource' $tagBody 200 | Out-Null
    Pc 'ListTagsForResource' ('{"ResourceArn":"' + $arn2 + '"}') 200 '(?=.*"Key":"env")(?=.*"Value":"smoke")' | Out-Null
    Pc 'UntagResource' ('{"ResourceArn":"' + $arn2 + '","TagKeys":["env"]}') 200 | Out-Null
    Pc 'ListTagsForResource' ('{"ResourceArn":"' + $arn2 + '"}') 200 '"Tags":\[\]' | Out-Null

    $policy = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"payment-cryptography:GetKey","Resource":"' + $arn2 + '"}]}'
    $escapedPolicy = $policy.Replace('\', '\\').Replace('"', '\"')
    $putPolicy = '{"ResourceArn":"' + $arn2 + '","Policy":"' + $escapedPolicy + '"}'
    Pc 'PutResourcePolicy' $putPolicy 200 '"Policy":"' | Out-Null
    $policyProbe = '"ResourceArn":"' + [regex]::Escape($arn2) + '"'
    $gotPolicy = Pc 'GetResourcePolicy' ('{"ResourceArn":"' + $arn2 + '"}') 200 $policyProbe
    Pc 'DeleteResourcePolicy' ('{"ResourceArn":"' + $arn2 + '"}') 200 | Out-Null
    Pc 'GetResourcePolicy' ('{"ResourceArn":"' + $arn2 + '"}') 400 '(?=.*"ResourceNotFoundException")(?=.*Resource policy for key)' | Out-Null

    Pc 'EnableDefaultKeyReplicationRegions' '{"ReplicationRegions":["us-west-2"]}' 200 '"EnabledReplicationRegions":\["us-west-2"\]' | Out-Null
    Pc 'GetDefaultKeyReplicationRegions' '{}' 200 '"EnabledReplicationRegions":\["us-west-2"\]' | Out-Null
    $replicated = Pc 'CreateKey' $createBody 200 '(?=.*"MultiRegionKeyType":"PRIMARY")(?=.*"UsingDefaultReplicationRegions":true)(?=.*"us-west-2":\{"Status":"SYNCHRONIZED"\})'
    Pc 'DisableDefaultKeyReplicationRegions' '{"ReplicationRegions":["us-west-2"]}' 200 '"EnabledReplicationRegions":\[\]' | Out-Null

    $teamArn = 'arn:aws:mpa:us-east-1:000000000000:approval-team/team1'
    $mpaProbe = '(?=.*"AssociationState":"ACTIVE")(?=.*"MpaTeamArn":"' + [regex]::Escape($teamArn) + '")'
    Pc 'AssociateMpaTeam' ('{"Action":"IMPORT_ROOT_PUBLIC_KEY_CERTIFICATE","MpaTeamArn":"' + $teamArn + '"}') 200 $mpaProbe | Out-Null
    Pc 'GetMpaTeamAssociation' '{"Action":"IMPORT_ROOT_PUBLIC_KEY_CERTIFICATE"}' 200 '"AssociationState":"ACTIVE"' | Out-Null
    Pc 'DisassociateMpaTeam' '{"Action":"IMPORT_ROOT_PUBLIC_KEY_CERTIFICATE"}' 200 '"AssociationState":"DELETE_PENDING"' | Out-Null
    Pc 'GetMpaTeamAssociation' '{"Action":"IMPORT_ROOT_PUBLIC_KEY_CERTIFICATE"}' 400 '(?=.*"ResourceNotFoundException")(?=.*No MPA team is associated with IMPORT_ROOT_PUBLIC_KEY_CERTIFICATE)' | Out-Null

    # AC-5: no invented material
    $noMaterialProbe = '(?=.*"__type":"ValidationException")(?=.*this emulator holds no key material)'
    $exportBody = '{"ExportKeyIdentifier":"' + $arn2 + '","KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"' + $arn2 + '"}}}'
    $exported = Pc 'ExportKey' $exportBody 400 $noMaterialProbe
    CheckNot 'ExportKey returns no key block' $exported '"WrappedKey"'
    $importBody = '{"KeyMaterial":{"Tr31KeyBlock":{"WrappingKeyIdentifier":"' + $arn2 + '","WrappedKeyBlock":"D0112B0AX0000E0000000000000000000000000000000000"}}}'
    $imported = Pc 'ImportKey' $importBody 400 $noMaterialProbe
    CheckNot 'ImportKey returns no key' $imported '"KeyArn"'
    $cert = Pc 'GetPublicKeyCertificate' ('{"KeyIdentifier":"' + $arn2 + '"}') 400 $noMaterialProbe
    CheckNot 'GetPublicKeyCertificate returns no certificate' $cert '"KeyCertificate"'
    Pc 'GetParametersForImport' '{"KeyMaterialType":"KEY_CRYPTOGRAM","WrappingKeyAlgorithm":"RSA_2048"}' 400 $noMaterialProbe | Out-Null
    Pc 'GetParametersForExport' '{"KeyMaterialType":"TR34_KEY_BLOCK","SigningKeyAlgorithm":"RSA_2048"}' 400 $noMaterialProbe | Out-Null
    $asym = '{"KeyAttributes":{"KeyAlgorithm":"RSA_2048","KeyClass":"ASYMMETRIC_KEY_PAIR","KeyUsage":"TR31_S0_ASYMMETRIC_KEY_FOR_DIGITAL_SIGNATURE","KeyModesOfUse":{"Sign":true,"Verify":true}},"Exportable":true}'
    $asymCreated = Pc 'CreateKey' $asym 200 '"KeyClass":"ASYMMETRIC_KEY_PAIR"'
    $asymArn = Extract '"KeyArn":"([^"]+)"' $asymCreated
    $csrBody = '{"KeyIdentifier":"' + $asymArn + '","SigningAlgorithm":"SHA256","CertificateSubject":{"CommonName":"payments.local"}}'
    Pc 'GetCertificateSigningRequest' $csrBody 400 $noMaterialProbe | Out-Null

    Pc 'BogusOperation' '{}' 400 '(?=.*"__type":"UnknownOperationException")' | Out-Null

    if ($script:fail -ne 0) { Write-Host "FAILURES: $($script:fail)"; exit 1 }
    Write-Host 'ALL PASS'
}
finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}
