# Live smoke for Control Catalog (plan 01-13, converted to the build host by 01-43).
#
# The server is built and run on the build host only, so this script writes the
# smoke body into .paul/runs/ (mirrored by mutagen), runs it there through sshq,
# and prints its PASS/FAIL lines. The body starts a server without --persist on a
# free port, so every store is empty, and sends each JSON body as raw bytes with
# `curl --data-binary @file`. get-control and list-controls move to
# /_controlcatalog only for requests whose SigV4 credential scope names
# `controlcatalog`, so every request carries that dummy Authorization header; the
# signature itself is not verified. Only the process started here is stopped.
#
#   powershell -File .paul/runs/smoke_controlcatalog.ps1 [-Host 103.93.92.38]
param(
    [string]$BuildHost = '103.93.92.38'
)
$ErrorActionPreference = 'Stop'

$body = Join-Path $PSScriptRoot '_controlcatalog_smoke.py'
$log = Join-Path $PSScriptRoot 'controlcatalog-smoke.txt'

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
tmp = tempfile.mkdtemp(prefix="cc-smoke-")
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
OWN = 'controlcatalog'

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

req("PUT", "/smoke-bucket", None, scope="s3")
req("GET", "/smoke-bucket", None, contains="<ListBucketResult", scope="s3")

req("POST", "/get-control", '{"ControlArn":"arn:aws:controlcatalog:::control/7oo9e9bcs8ilm6ekoxu322yb3"}',
     contains=r'"Aliases":\["CT.S3.PV.4"\].*"Behavior":"PREVENTIVE".*"Implementation":\{.*"Identifier":"CT.S3.PV.4".*"Type":"AWS::Organizations::Policy::RESOURCE_CONTROL_POLICY"')
req("POST", "/get-control", '{"ControlArn":"arn:aws:controlcatalog:::control/503uicglhjkokaajywfpt6ros"}',
     contains=r'"ParameterRequirementSummary":"NONE".*"DeployableRegions":\["us-east-1"\].*"Scope":"REGIONAL"')
req("POST", "/get-control", '{"ControlArn":"arn:aws:controlcatalog:::control/AWS-GR_RESTRICT_ROOT_USER"}',
     contains=r'"Arn":"arn:aws:controlcatalog:::control/AWS-GR_RESTRICT_ROOT_USER".*"Type":"AWS::Organizations::Policy::SERVICE_CONTROL_POLICY"')
req("POST", "/get-control", '{"ControlArn":"arn:aws:controlcatalog:::control/does-not-exist"}', 404, "ResourceNotFoundException")
req("POST", "/get-control", '{"ControlArn":"not-an-arn"}', 400, "ValidationException")
req("POST", "/get-control", "{}", 400, "ValidationException")

req("POST", "/list-controls", "{}", contains=r'"Controls":\[\{.*"Arn":"arn:aws:controlcatalog:::control/503uicglhjkokaajywfpt6ros"')
req("POST", "/list-controls", "{}", contains=r'"GovernedProviders":\["AWS"\].*"GovernedProviders":\["AWS"\].*"GovernedProviders":\["AWS"\].*"GovernedProviders":\["AWS"\].*"GovernedProviders":\["AWS"\].*"GovernedProviders":\["AWS"\]')
req("POST", "/list-controls?maxResults=2", "{}", contains='"NextToken":"2"')
req("POST", "/list-controls?maxResults=2&nextToken=2", "{}", contains='"NextToken":"4"')
req("POST", "/list-controls?maxResults=2&nextToken=4", "{}", contains='"Controls"')
req("POST", "/list-controls?maxResults=101", "{}", 400, "ValidationException")
req("POST", "/list-controls?nextToken=99", "{}", 400, "ValidationException")
req("POST", "/list-controls", '{"Filter":{"Implementations":{"Types":["AWS::Config::ConfigRule"]}}}',
     contains='"Arn":"arn:aws:controlcatalog:::control/503uicglhjkokaajywfpt6ros"')
req("POST", "/list-controls", '{"Filter":{"GovernedProviders":["AWS"]}}', contains='"Controls"')
req("POST", "/list-controls", '{"Filter":{"GovernedProviders":["AZURE"]}}', contains=r'"Controls":\[\]')
req("POST", "/list-controls", '{"Filter":{"GovernedProviders":["aws"]}}', 400, "ValidationException")
req("POST", "/list-controls", '{"Filter":{"Implementations":{"Identifiers":["CT.S3.PV.4"]}}}', contains=r'"Aliases":\["CT.S3.PV.4"\]')
req("POST", "/list-controls", '{"Filter":"bad"}', 400, "ValidationException")

# --- The scope is what routes these paths ------------------------------------------
# get-control and list-controls are bucket names too: signed for s3 they are S3 requests.
for name in ("get-control", "list-controls"):
    req("PUT", "/" + name, None, scope="s3")
    req("GET", "/" + name, None, contains="<ListBucketResult", scope="s3")
    req("DELETE", "/" + name, None, 204, scope="s3")
# The internal prefix is closed to every request that is not signed for the service itself.
for scope in ("", "s3"):
    status, text, _ = send("POST", "/_controlcatalog/list-controls", scope, b"{}")
    expect("POST /_controlcatalog/list-controls [%s] is 400 InvalidBucketName" % (scope or "unsigned"),
           status == 400 and "<Code>InvalidBucketName</Code>" in text and "<BucketName>_controlcatalog</BucketName>" in text,
           "want=400 got=%d body=%s" % (status, text))

finish()

'@

[IO.File]::WriteAllText($body, ($smoke -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding $false))
try {
    # The mirror carries the body to the build host; wait until it has landed.
    $remote = "/app/laws/.paul/runs/_controlcatalog_smoke.py"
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
    & sshq --timeout 20s $BuildHost "rm -f /app/laws/.paul/runs/_controlcatalog_smoke.py" 2>$null | Out-Null
}
