# Live smoke for S3 Vectors (plan 01-07, converted to the build host by 01-43).
#
# The server is built and run on the build host only, so this script writes the
# smoke body into .paul/runs/ (mirrored by mutagen), runs it there through sshq,
# and prints its PASS/FAIL lines. The body starts a server without --persist on a
# free port, so every store is empty, and sends each JSON body as raw bytes with
# `curl --data-binary @file`. Tags go through the real `/tags/{arn}` path (POST
# tag, GET list, DELETE with `tagKeys`) on the ARN read from a GetVectorBucket
# answer; laws' invented /TagResource routes are gone. Only the process started
# here is stopped.
#
#   powershell -File .paul/runs/smoke_s3vectors.ps1 [-Host 103.93.92.38]
param(
    [string]$BuildHost = '103.93.92.38'
)
$ErrorActionPreference = 'Stop'

$body = Join-Path $PSScriptRoot '_s3vectors_smoke.py'
$log = Join-Path $PSScriptRoot 's3vectors-smoke.txt'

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
tmp = tempfile.mkdtemp(prefix="sv-smoke-")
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
OWN = ''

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

def op(name, body, want=200, contains=""):
    """One S3 Vectors operation, posted unsigned as before."""
    return req("POST", "/" + name, body, want, contains)

bucket_arn = json.loads(op("CreateVectorBucket", '{"vectorBucketName":"smoke"}'))["vectorBucketArn"]
op("CreateVectorBucket", '{"vectorBucketName":"smoke"}', 409)
op("CreateVectorBucket", '{"vectorBucketName":"other"}')
op("GetVectorBucket", '{"vectorBucketName":"smoke"}')
op("GetVectorBucket", '{"vectorBucketName":"nope"}', 404)
op("ListVectorBuckets", '{"maxResults":10}')
op("CreateIndex", '{"vectorBucketName":"smoke","indexName":"idx","dimension":3,"distanceMetric":"cosine"}')
op("CreateIndex", '{"vectorBucketName":"smoke","indexName":"idx","dimension":3,"distanceMetric":"cosine"}', 409)
op("GetIndex", '{"vectorBucketName":"smoke","indexName":"idx"}')
op("ListIndexes", '{"vectorBucketName":"smoke"}')
op("PutVectors", '{"vectorBucketName":"smoke","indexName":"idx","vectors":[{"key":"a","data":{"float32":[1.0,0.0,0.0]},"metadata":{"kind":"docs"}},{"key":"b","data":{"float32":[0.0,1.0,0.0]},"metadata":{"kind":"img"}}]}')
op("GetVectors", '{"vectorBucketName":"smoke","indexName":"idx","keys":["a"],"returnData":true}')
op("ListVectors", '{"vectorBucketName":"smoke","indexName":"idx","maxResults":10}')
op("QueryVectors", '{"vectorBucketName":"smoke","indexName":"idx","queryVector":{"float32":[1.0,0.0,0.0]},"topK":2,"returnMetadata":true}')
op("QueryVectors", '{"vectorBucketName":"smoke","indexName":"idx","queryVector":{"float32":[1.0,0.0,0.0]},"topK":2,"filter":{"kind":{"$eq":"img"}}}')
op("PutVectorBucketPolicy", '{"vectorBucketName":"smoke","policy":"{\\"Version\\":\\"2012-10-17\\"}"}')
op("GetVectorBucketPolicy", '{"vectorBucketName":"smoke"}')
op("DeleteVectorBucketPolicy", '{"vectorBucketName":"smoke"}')

# --- Tags through the real /tags/{arn} path, on the ARN the create answer gave -------
expect("the create answer names an S3 Vectors bucket ARN",
       re.match(r"^arn:aws:s3vectors:[a-z0-9-]+:\d{12}:bucket/smoke$", bucket_arn), bucket_arn)
tags = "/tags/" + urllib.parse.quote(bucket_arn, safe=":/")
req("POST", tags, '{"tags":{"env":"test"}}')
req("GET", tags, None, contains=r'^\{"tags":\{"env":"test"\}\}$')
req("DELETE", tags + "?tagKeys=env", None)
req("GET", tags, None, contains=r'^\{"tags":\{\}\}$')
# The invented routes are gone: an unsigned POST to them is S3's answer for a bucket path.
req("POST", "/TagResource", '{"ResourceARN":"%s","Tags":{"env":"test"}}' % bucket_arn, 501, "NotImplemented")
req("POST", "/ListTagsForResource", '{"ResourceARN":"%s"}' % bucket_arn, 501, "NotImplemented")
req("GET", "/tags/" + urllib.parse.quote(bucket_arn + "-absent", safe=":/"), None, 404, "NotFoundException")

op("DeleteVectors", '{"vectorBucketName":"smoke","indexName":"idx","keys":["a"]}')
op("DeleteIndex", '{"vectorBucketName":"smoke","indexName":"idx"}')
op("DeleteVectorBucket", '{"vectorBucketName":"smoke"}')
op("DeleteVectorBucket", '{"vectorBucketName":"other"}')

finish()

'@

[IO.File]::WriteAllText($body, ($smoke -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding $false))
try {
    # The mirror carries the body to the build host; wait until it has landed.
    $remote = "/app/laws/.paul/runs/_s3vectors_smoke.py"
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
    & sshq --timeout 20s $BuildHost "rm -f /app/laws/.paul/runs/_s3vectors_smoke.py" 2>$null | Out-Null
}
