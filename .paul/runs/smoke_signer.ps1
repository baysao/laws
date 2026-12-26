# Live smoke for Signer (plan 01-10, converted to the build host by 01-43).
#
# The server is built and run on the build host only, so this script writes the
# smoke body into .paul/runs/ (mirrored by mutagen), runs it there through sshq,
# and prints its PASS/FAIL lines. The body starts a server without --persist on a
# free port, so every store is empty, and sends each JSON body as raw bytes with
# `curl --data-binary @file`. Signer's paths move to /_signer only for requests
# whose SigV4 credential scope names `signer`, so every request carries that dummy
# Authorization header; the signature itself is not verified. The revision id and
# the ARNs are read from a response. Only the process started here is stopped.
#
#   powershell -File .paul/runs/smoke_signer.ps1 [-Host 103.93.92.38]
param(
    [string]$BuildHost = '103.93.92.38'
)
$ErrorActionPreference = 'Stop'

$body = Join-Path $PSScriptRoot '_signer_smoke.py'
$log = Join-Path $PSScriptRoot 'signer-smoke.txt'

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
tmp = tempfile.mkdtemp(prefix="signer-smoke-")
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
OWN = 'signer'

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

# --- Signing profiles -----------------------------------------------------------
created = req("PUT", "/signing-profiles/demo", '{"platformId":"AWSLambda-SHA384-ECDSA","tags":{"env":"smoke"}}',
              contains=r'"arn".*"profileVersion".*"profileVersionArn"')
req("PUT", "/signing-profiles/a", '{"platformId":"AWSLambda-SHA384-ECDSA"}', 400)
req("PUT", "/signing-profiles/has%20space", '{"platformId":"AWSLambda-SHA384-ECDSA"}', 400)
req("GET", "/signing-profiles/demo", None, contains='"tags"')
req("GET", "/signing-profiles/absent", None, 404)
req("GET", "/signing-profiles", None, contains='"profiles"')
req("GET", "/signing-profiles?maxResults=26", None, 400)

# --- Profile permissions --------------------------------------------------------
revision = json.loads(req("POST", "/signing-profiles/demo/permissions",
             '{"action":"signer:GetSigningProfile","principal":"123456789012","statementId":"allow-read"}',
             contains='"revisionId"'))["revisionId"]
req("GET", "/signing-profiles/demo/permissions", None, contains='"policySizeBytes":128')
req("POST", "/signing-profiles/demo/permissions", '{"action":"signer:Bogus","principal":"123456789012","statementId":"bad"}', 400)
req("DELETE", "/signing-profiles/demo/permissions/allow-read?revisionId=" + str(revision), None)
req("GET", "/signing-profiles/demo/permissions", None, contains='"policySizeBytes":0')

# --- Signing jobs and revocations -------------------------------------------------
job = json.loads(req("POST", "/signing-jobs",
            '{"profileName":"demo","clientRequestToken":"smoke-1","source":{"s3":{"bucketName":"src","key":"app.zip","version":"1"}},'
            '"destination":{"s3":{"bucketName":"dst","prefix":"signed/"}}}', contains='"jobId".*"jobOwner"'))
job_id = job["jobId"]
req("GET", "/signing-jobs/" + job_id, None, contains='"status":"Failed"')
req("GET", "/signing-jobs?status=Failed", None, contains='"jobs"')
req("PUT", "/signing-jobs/" + job_id + "/revoke", '{"reason":"compromised"}')
req("PUT", "/signing-jobs/absent/revoke", '{"reason":"compromised"}', 404)
req("GET", "/revocations", None, contains=r'"revokedEntities":\[".*signing-jobs/')

# --- Signing platforms -----------------------------------------------------------
req("GET", "/signing-platforms", None, contains='"platforms"')
req("GET", "/signing-platforms?category=Bogus", None, 400)
req("GET", "/signing-platforms/AWSLambda-SHA384-ECDSA", None, contains='"platformId"')
req("GET", "/signing-platforms/absent", None, 404)

# --- Tags on the profile ARN, read from the profile's own answer -----------------
profile_arn = json.loads(req("GET", "/signing-profiles/demo", None))["arn"]
expect("the profile answer names an ARN", profile_arn.startswith("arn:aws:signer:"), profile_arn)
tags = "/tags/" + urllib.parse.quote(profile_arn, safe=":")
req("POST", tags, '{"tags":{"team":"signer"}}')
req("GET", tags, None, contains='"team":"signer"')
req("POST", tags, '{"tags":{"aws:reserved":"1"}}', 400)
req("DELETE", tags + "?tagKeys=team", None)
req("GET", tags, None, contains='"env":"smoke"')

# --- Cancel -----------------------------------------------------------------------
req("DELETE", "/signing-profiles/demo", None)
req("GET", "/signing-profiles/demo", None, contains='"status":"Canceled"')
req("GET", "/signing-profiles", None, contains=r'"profiles":\[\]')
req("GET", "/signing-profiles?includeCanceled=true", None, contains=r'"profiles":\[\{')

# --- S3 path-style routing still reaches S3 with its own scope -----------------------
req("PUT", "/s3-signer-check", None, scope="s3")
req("GET", "/s3-signer-check", None, contains="<ListBucketResult", scope="s3")
req("DELETE", "/s3-signer-check", None, 204, scope="s3")

finish()

'@

[IO.File]::WriteAllText($body, ($smoke -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding $false))
try {
    # The mirror carries the body to the build host; wait until it has landed.
    $remote = "/app/laws/.paul/runs/_signer_smoke.py"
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
    & sshq --timeout 20s $BuildHost "rm -f /app/laws/.paul/runs/_signer_smoke.py" 2>$null | Out-Null
}
