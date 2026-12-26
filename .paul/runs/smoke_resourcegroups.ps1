# Live smoke for Resource Groups (plan 01-17, converted to the build host by 01-43).
#
# The server is built and run on the build host only, so this script writes the
# smoke body into .paul/runs/ (mirrored by mutagen), runs it there through sshq,
# and prints its PASS/FAIL lines. The body starts a server without --persist on a
# free port, so every store is empty, and sends each JSON body as raw bytes with
# `curl --data-binary @file`. A request names its service with a dummy SigV4
# Authorization header whose credential scope is read and whose signature is not
# verified; an empty scope sends the request unsigned. The group ARN is read from
# the create answer. Only the process started here is stopped.
#
#   powershell -File .paul/runs/smoke_resourcegroups.ps1 [-Host 103.93.92.38]
param(
    [string]$BuildHost = '103.93.92.38'
)
$ErrorActionPreference = 'Stop'

$body = Join-Path $PSScriptRoot '_resourcegroups_smoke.py'
$log = Join-Path $PSScriptRoot 'resourcegroups-smoke.txt'

$smoke = @'
import json, os, re, socket, subprocess, sys, tempfile, time, urllib.parse

exe = os.environ.get("LAWS_BIN", "/app/laws-target/debug/laws")
if not os.path.exists(exe):
    print("FAIL no server binary at " + exe)
    sys.exit(1)
s = socket.socket()
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
s.close()
base = "http://127.0.0.1:%d" % port
tmp = tempfile.mkdtemp(prefix="rg-smoke-")
log = open(os.path.join(tmp, "server.log"), "wb")
server = subprocess.Popen([exe, "--host", "127.0.0.1", "--port", str(port)], stdout=log, stderr=log)
for _ in range(120):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        break
    except OSError:
        if server.poll() is not None:
            print("FAIL server exited with " + str(server.returncode))
            sys.exit(1)
        time.sleep(0.25)

fail = [0]

def crash(kind, value, trace):
    """An unexpected error in this body is a failure too, and still stops the server."""
    import traceback
    traceback.print_exception(kind, value, trace)
    print("FAIL smoke body crashed: %s: %s" % (kind.__name__, value))
    print("SMOKE FAILED: 1 failure(s)")
    server.terminate()
    server.wait(timeout=20)
    sys.exit(1)

sys.excepthook = crash

def auth(service):
    """The dummy SigV4 header naming the service in its credential scope; the signature is not verified."""
    if service is None or service == "":
        return []
    return ["-H", "Authorization: AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/%s/aws4_request,"
           " SignedHeaders=host, Signature=00" % service]

def send(method, path, service, raw=None, headers=("Content-Type: application/json",)):
    """Sends raw bytes; returns (status, text, decoded JSON or None)."""
    src = os.path.join(tmp, "req.bin")
    dst = os.path.join(tmp, "res.bin")
    with open(src, "wb") as f:
        f.write(raw or b"")
    cmd = ["curl", "-sS", "-o", dst, "-w", "%{http_code}", "--max-time", "20", "-X", method,
           "--data-binary", "@" + src] + auth(service)
    for header in headers:
        cmd += ["-H", header]
    status = subprocess.run(cmd + [base + path], capture_output=True, text=True).stdout.strip()
    with open(dst, "rb") as f:
        body = f.read()
    text = body.decode("utf-8", "replace")
    try:
        decoded = json.loads(text) if text else None
    except ValueError:
        decoded = None
    return int(status or 0), text, decoded

def expect(name, cond, detail=""):
    if cond:
        print("PASS " + name)
    else:
        print("FAIL " + name + ": " + str(detail)[:600])
        fail[0] += 1

# Only the process started here is stopped.
def finish():
    server.terminate()
    server.wait(timeout=20)
    log.close()
    print("SMOKE %s: %d failure(s)" % ("FAILED" if fail[0] else "PASSED", fail[0]))
    sys.exit(1 if fail[0] else 0)

DEFAULT = {"signer": "signer", "controlcatalog": "controlcatalog"}
OWN = 'resource-groups'

def req(method, path, body=None, want=200, contains="", scope=None, headers=("Content-Type: application/json",)):
    """One request: $scope is the service the request is signed for; "" sends it unsigned.
    Returns the answer text, so a caller can read an id or ARN from it."""
    service = DEFAULT.get(scope, scope) if scope is not None else OWN
    raw = None if body in (None, "") else body.encode("utf-8")
    status, text, _ = send(method, path, service, raw, headers)
    ok = status == want and (contains == "" or re.search(contains, text, re.IGNORECASE))
    expect("%s %s [%s] is %d" % (method, path, service, want), ok,
           "want=%d got=%d body=%s" % (want, status, text))
    return text

def field(text, name):
    """The text of <name>...</name> in an XML answer."""
    found = re.search(r"<%s>(.*?)</%s>" % (name, name), text, re.S)
    return found.group(1) if found else ""

run = "%08x" % (int.from_bytes(os.urandom(4), "big"))
g, q = "g-" + run, "q-" + run
config = ('[{"Type":"AWS::EC2::CapacityReservationPool"},{"Type":"AWS::ResourceGroups::Generic",'
          '"Parameters":[{"Name":"allowed-resource-types","Values":["AWS::EC2::CapacityReservation"]}]}]')

# AC-1: the scope decides who gets the path
req("PUT", "/groups", None, scope="s3")
req("GET", "/groups", None, contains="<ListBucketResult", scope="s3")
req("PUT", "/groups/a%20b", "x", scope="s3")
req("GET", "/groups/a%20b", None, contains="^x$", scope="s3")
req("PUT", "/members", None, scope="s3")
req("GET", "/members", None, contains="<ListBucketResult", scope="s3")
req("GET", "/groups", None, contains="<ListBucketResult", scope="")

# AC-2: the internal prefix is closed
req("POST", "/_resource-groups/groups", "{}", 400, "<Code>InvalidBucketName</Code>", scope="")
req("POST", "/_resource-groups/groups", "{}", 400, "<BucketName>_resource-groups</BucketName>", scope="s3")
req("GET", "/_securityadmin/members", None, 400, "<Code>InvalidBucketName</Code>", scope="macie2")

# AC-3: lifecycle
made = json.loads(req("POST", "/groups", '{"Name":"%s","Description":"one","Configuration":%s}' % (g, config),
                      contains='"Status":"UPDATE_COMPLETE"', scope="resource-groups"))
arn = made["Group"]["GroupArn"]
expect("arn shape " + arn, re.match(r"^arn:aws:resource-groups:[a-z0-9-]+:\d{12}:group/%s$" % g, arn), arn)
req("POST", "/get-group", '{"Group":"%s"}' % arn, contains='"Name":"%s"' % g, scope="resource-groups")
req("POST", "/groups-list", "{}", contains='"GroupName":"%s"' % g, scope="resource-groups")
req("POST", "/groups-list?maxResults=0", "{}", 400, "MaxResults must be between 1 and 50.", scope="resource-groups")
req("POST", "/get-group-query", '{"GroupName":"%s"}' % g, 400, "The group is not defined by a resource query.",
    scope="resource-groups")
req("POST", "/group-resources", '{"Group":"%s","ResourceArns":["arn:aws:ec2:us-east-1:000000000000:instance/i-1"]}' % g,
    contains='"ErrorCode":"ResourceArnValidationException"', scope="resource-groups")
req("POST", "/list-group-resources", '{"Group":"%s"}' % g, contains=r'"Resources":\[\]', scope="resource-groups")

# AC-4: validation
req("POST", "/groups", '{"Name":"%s","Configuration":%s}' % (g, config), 400,
    "BadRequestException.*A resource group with this name already exists.", scope="resource-groups")
req("POST", "/groups", '{"Name":"AWS-x","Configuration":%s}' % config, 400,
    "Group names beginning with AWS are reserved.", scope="resource-groups")
query = ('{"Type":"TAG_FILTERS_1_0","Query":"{\\"ResourceTypeFilters\\":[\\"AWS::AllSupported\\"],'
         '\\"TagFilters\\":[{\\"Key\\":\\"run\\",\\"Values\\":[\\"' + run + '\\"]}]}"}')
req("POST", "/groups", '{"Name":"both","Configuration":%s,"ResourceQuery":%s}' % (config, query), 400, "but not both.",
    scope="resource-groups")

# A tag-query group lists what the tagging API holds
req("POST", "/groups", '{"Name":"%s","ResourceQuery":%s}' % (q, query), contains='"ResourceQuery"', scope="resource-groups")
status, text, _ = send("POST", "/", None,
    ('{"ResourceARNList":["arn:aws:s3:::b-%s"],"Tags":{"run":"%s"}}' % (run, run)).encode("utf-8"),
    ("Content-Type: application/x-amz-json-1.1", "X-Amz-Target: ResourceGroupsTaggingAPI_20170126.TagResources"))
expect("TagResources answers 200", status == 200, "got=%d body=%s" % (status, text))
req("POST", "/list-group-resources", '{"Group":"%s"}' % q, contains='"ResourceArn":"arn:aws:s3:::b-%s"' % run,
    scope="resource-groups")
req("POST", "/delete-group", '{"Group":"%s"}' % q, scope="resource-groups")

req("POST", "/delete-group", '{"GroupName":"%s"}' % g, contains='"Name":"%s"' % g, scope="resource-groups")
req("POST", "/get-group", '{"GroupName":"%s"}' % g, 404, "NotFoundException", scope="resource-groups")

# AC-5: shared paths
req("GET", "/members", None, contains='"Members":', scope="securityhub")
req("GET", "/members", None, contains='"members":', scope="macie2")
req("GET", "/members", None, 400, r"UnknownOperationException.*GET /members is not supported for ec2\.", scope="ec2")
req("GET", "/admin", None, contains=r'"adminAccounts":\[\]', scope="guardduty")
req("POST", "/members", "{}", 400, "ValidationException.*account is required.", scope="macie2")
req("POST", "/members", '{"AccountDetails":[{"AccountId":"12"}]}', contains="Invalid account ID.", scope="securityhub")

req("DELETE", "/groups/a%20b", None, 204, scope="s3")
req("DELETE", "/groups", None, 204, scope="s3")
req("DELETE", "/members", None, 204, scope="s3")

finish()

'@

[IO.File]::WriteAllText($body, ($smoke -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding $false))
try {
    # The mirror carries the body to the build host; wait until it has landed.
    $remote = "/app/laws/.paul/runs/_resourcegroups_smoke.py"
    $landed = $false
    for ($i = 0; $i -lt 60; $i++) {
        $there = & sshq --timeout 20s $BuildHost "test -s $remote && wc -c < $remote" 2>$null
        if ($LASTEXITCODE -eq 0 -and $there) { $landed = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $landed) { Write-Host "FAIL smoke body never reached $BuildHost"; exit 1 }

    $sawFailed = $false
    & sshq --timeout 300s $BuildHost "python3 $remote" 2>&1 | Tee-Object -FilePath $log | ForEach-Object {
        $line = "$_"
        if ($line -cmatch 'FAIL') { $sawFailed = $true }
        if ($line.StartsWith('{')) {
            try {
                $reply = $line | ConvertFrom-Json
                if ($reply.data.stdout) { Write-Host $reply.data.stdout.TrimEnd() }
                if ($reply.data.stderr) { Write-Host $reply.data.stderr.TrimEnd() }
            } catch { Write-Host $line }
        } else {
            Write-Host $line
        }
    }
    $remoteExit = $LASTEXITCODE
    # The reply is one JSON line, so the markers are searched in the text printed from it.
    $failed = $sawFailed -or $remoteExit -ne 0 -or (Select-String -Path $log -CaseSensitive -Pattern 'SMOKE FAILED' -Quiet)
    if ($failed) { exit 1 }
    Write-Host "SMOKE PASSED"
} finally {
    Remove-Item $body -ErrorAction SilentlyContinue
    & sshq --timeout 20s $BuildHost "rm -f /app/laws/.paul/runs/_resourcegroups_smoke.py" 2>$null | Out-Null
}
