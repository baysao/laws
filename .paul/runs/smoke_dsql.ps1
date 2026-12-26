# Live smoke for Aurora DSQL (plan 01-41).
#
# The server is built and run on the build host only, so this script writes the
# smoke body into .paul/runs/ (mirrored by mutagen), runs it there through sshq,
# and prints its PASS/FAIL lines. The body starts a server on a free port, so
# every store is empty. DSQL routes are reached through the 01-17 signed route:
# each request carries an Authorization header whose credential scope names the
# service, and only a request signed for `dsql` is moved onto the DSQL router.
# Bodies are sent as plain JSON bytes with `curl --data-binary @file`. Every
# identifier, ARN and policy version is read from a response. Error answers are
# checked on their exact HTTP status, error type and message. Only the process
# started here is stopped.
#
#   powershell -File .paul/runs/smoke_dsql.ps1 [-Host 103.93.92.38]
param(
    [string]$BuildHost = '103.93.92.38'
)
$ErrorActionPreference = 'Stop'

$body = Join-Path $PSScriptRoot '_dsql_smoke.py'
$log = Join-Path $PSScriptRoot 'dsql-smoke.txt'

$smoke = @'
import json, os, re, socket, subprocess, sys, tempfile, time

exe = os.environ.get("LAWS_BIN", "/app/laws-target/debug/laws")
if not os.path.exists(exe):
    print("FAIL no server binary at " + exe)
    sys.exit(1)
s = socket.socket()
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
s.close()
base = "http://127.0.0.1:%d" % port
tmp = tempfile.mkdtemp(prefix="dsql-smoke-")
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
else:
    print("FAIL server did not start")
    server.terminate()
    server.wait(timeout=20)
    sys.exit(1)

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

def send(method, path, scope, body=None, raw=None):
    """One request; returns (status, decoded body or None, raw bytes)."""
    src = os.path.join(tmp, "req.json")
    dst = os.path.join(tmp, "res.json")
    cmd = ["curl", "-sS", "-o", dst, "-w", "%{http_code}", "--max-time", "20", "-X", method]
    if scope:
        cmd += ["-H", "Authorization: AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/%s/aws4_request,"
                      " SignedHeaders=host, Signature=00" % scope]
    if raw is not None:
        with open(src, "wb") as f:
            f.write(raw.encode("utf-8"))
        cmd += ["--data-binary", "@" + src, "-H", "Content-Type: application/json"]
    cmd.append(base + path)
    status = subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
    with open(dst, "rb") as f:
        text = f.read().decode("utf-8", "replace")
    try:
        decoded = json.loads(text) if text else None
    except ValueError:
        decoded = None
    return int(status or 0), decoded, text

def expect(name, cond, detail=""):
    if cond:
        print("PASS " + name)
    else:
        print("FAIL " + name + ": " + str(detail))
        fail[0] += 1

def fault(name, got, status, kind, message, member="__type"):
    body = got[1] or {}
    expect(name, got[0] == status and body.get(member) == kind and body.get("message") == message,
           "want %d %s %r, got %s" % (status, kind, message, got[:2]))

DSQL = "dsql"
ID = re.compile(r"^[a-z2-7]{26}$")

# The scope decides who serves the path: EKS keeps GET /clusters.
got = send("GET", "/clusters", "dsql")
expect("GET /clusters signed for dsql reaches EKS", got[0] == 200 and '"clusters":' in got[2], got[:2])
got = send("GET", "/clusters", "")
expect("GET /clusters unsigned reaches EKS", got[0] == 200 and '"clusters":' in got[2], got[:2])
got = send("POST", "/_dsql/cluster", "", "{}")
expect("the internal prefix is closed", got[0] == 400 and "<Code>InvalidBucketName</Code>" in got[2], got[:2])

# AC-1: create and poll. No engine stands behind the cluster, so a get is ACTIVE.
got = send("POST", "/cluster", DSQL, raw='{"tags":{"env":"dev"}}')
expect("create answers 200", got[0] == 200, got[:2])
made = got[1] or {}
identifier = made.get("identifier", "")
arn = made.get("arn", "")
expect("create shows CREATING", made.get("status") == "CREATING", made)
expect("create has deletion protection on", made.get("deletionProtectionEnabled") is True, made)
expect("create returns a 26 character id and its ARN",
       ID.match(identifier) and arn.endswith(":cluster/" + identifier), (identifier, arn))
account = arn.split(":")[4] if arn.count(":") >= 5 else ""
expect("the ARN carries an account id", re.match(r"^\d{12}$", account), arn)
got = send("GET", "/cluster/" + identifier, DSQL)
expect("get shows ACTIVE", got[0] == 200 and (got[1] or {}).get("status") == "ACTIVE", got[:2])
expect("get keeps the tags", (got[1] or {}).get("tags") == {"env": "dev"}, got[1])

# AC-2: protection. Delete is refused with the reason until protection is turned off.
got = send("DELETE", "/cluster/" + identifier, DSQL)
fault("delete of a protected cluster is ValidationException", got, 400, "ValidationException",
      "Can't delete cluster: Deletion protection is enabled. To proceed, disable deletion protection and try again.")
expect("the refusal carries its reason", (got[1] or {}).get("reason") == "deletionProtectionEnabled", got[1])
got = send("GET", "/cluster/" + identifier, DSQL)
expect("the refused delete keeps the cluster", got[0] == 200, got[:2])
got = send("POST", "/cluster/" + identifier, DSQL, raw='{"deletionProtectionEnabled":false}')
expect("update answers the summary with UPDATING", got[0] == 200 and (got[1] or {}).get("status") == "UPDATING", got[:2])
got = send("GET", "/cluster/" + identifier, DSQL)
expect("a later get shows protection off", (got[1] or {}).get("deletionProtectionEnabled") is False, got[1])
got = send("DELETE", "/cluster/" + identifier, DSQL)
expect("the second delete succeeds", got[0] == 200 and (got[1] or {}).get("status") == "DELETING", got[:2])
got = send("GET", "/cluster/" + identifier, DSQL)
expect("the deleted cluster is not found", got[0] == 404, got[:2])

# AC-3: a client token reused with other tags.
got = send("POST", "/cluster", DSQL, raw='{"clientToken":"smoke-token","tags":{"env":"dev"}}')
expect("create with a token answers 200", got[0] == 200, got[:2])
token_id = (got[1] or {}).get("identifier", "")
token_arn = (got[1] or {}).get("arn", "")
got = send("POST", "/cluster", DSQL, raw='{"clientToken":"smoke-token","tags":{"env":"dev"}}')
expect("the same token and parameters answer the same cluster",
       got[0] == 200 and (got[1] or {}).get("identifier") == token_id, got[:2])
got = send("POST", "/cluster", DSQL, raw='{"clientToken":"smoke-token","tags":{"env":"prod"}}')
fault("a reused token with other tags is ConflictException", got, 409, "ConflictException",
      "Requests using a client token should supply identical request parameters")

# AC-4: policy version.
def grant_policy():
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "root", "Effect": "Allow", "Principal": {"AWS": [account]}, "Action": "dsql:*", "Resource": "*"}]})

got = send("GET", "/cluster/" + token_id + "/policy", DSQL)
expect("a cluster without a policy has none on get", got[0] in (200, 404), got[:2])
got = send("GET", "/cluster/" + token_id + "/policy?expected-policy-version=1", DSQL)
fault("an expected version with no policy is not found", got, 404, "ResourceNotFoundException",
      "Aurora DSQL can't find the policy for the resource %s. Verify that the policy exists." % token_id)
got = send("POST", "/cluster/" + token_id + "/policy", DSQL, raw=json.dumps({"policy": grant_policy()}))
expect("put policy answers 200", got[0] == 200, got[:2])
version = str((got[1] or {}).get("policyVersion", ""))
expect("the policy version is epoch milliseconds", re.match(r"^\d{13}$", version), got[1])
got = send("GET", "/cluster/" + token_id + "/policy", DSQL)
kept = (got[1] or {}).get("policy")
expect("get policy returns the document and its version",
       got[0] == 200 and str((got[1] or {}).get("policyVersion")) == version and
       (json.loads(kept) if isinstance(kept, str) else kept) == json.loads(grant_policy()), got[1])
ask = json.dumps({"policy": grant_policy(), "expectedPolicyVersion": "1"})
got = send("POST", "/cluster/" + token_id + "/policy", DSQL, raw=ask)
fault("put with a wrong expected version is ConflictException", got, 409, "ConflictException",
      "Aurora DSQL can't find policy version 1 for resource %s. Verify that the policy exists and that the version is correct." % token_id)
got = send("DELETE", "/cluster/" + token_id + "/policy?expected-policy-version=1", DSQL)
fault("delete with a wrong expected version is not found", got, 404, "ResourceNotFoundException",
      "Aurora DSQL can't find policy version 1 for resource %s. Verify that the policy exists and that the version is correct." % token_id)
got = send("GET", "/cluster/" + token_id + "/policy", DSQL)
expect("the policy is unchanged", str((got[1] or {}).get("policyVersion")) == version, got[1])
got = send("DELETE", "/cluster/" + token_id + "/policy", DSQL)
expect("delete policy answers its version", got[0] == 200 and str((got[1] or {}).get("policyVersion")) == version, got[:2])

# AC-5: paging. Three clusters, one removed between pages.
page_ids = []
for n in range(3):
    got = send("POST", "/cluster", DSQL, raw='{"deletionProtectionEnabled":false,"tags":{"page":"%d"}}' % n)
    expect("paging cluster %d created" % n, got[0] == 200, got[:2])
    page_ids.append((got[1] or {}).get("identifier", ""))
got = send("GET", "/cluster?max-results=1", DSQL)
first = got[1] or {}
expect("the first page holds one cluster", got[0] == 200 and len(first.get("clusters", [])) == 1 and first.get("nextToken"), got[:2])
first_id = first["clusters"][0]["identifier"]
token = first["nextToken"]
victim = [i for i in page_ids if i != first_id][0]
got = send("DELETE", "/cluster/" + victim, DSQL)
expect("the cluster removed between pages is deleted", got[0] == 200, got[:2])
got = send("GET", "/cluster?max-results=2&next-token=" + token, DSQL)
second = got[1] or {}
seen = [first_id] + [c["identifier"] for c in second.get("clusters", [])]
expect("the second page is 200", got[0] == 200, got[:2])
expect("no remaining cluster is skipped or repeated", second.get("nextToken") is None and len(set(seen)) == len(seen)
       and set(seen) == set(page_ids) - {victim} | {token_id},
       (seen, page_ids))
expect("the removed cluster is not listed", victim not in seen, seen)
got = send("GET", "/cluster?next-token=not-a-token", DSQL)
expect("a bad page token is ValidationException", got[0] == 400 and (got[1] or {}).get("__type") == "ValidationException", got[:2])

# VPC endpoint service name and tags by ARN.
got = send("GET", "/clusters/" + token_id + "/vpc-endpoint-service-name", DSQL)
expect("the endpoint service name names the region and cluster",
       got[0] == 200 and re.match(r"^com\.amazonaws\.us-east-1\.dsql-", (got[1] or {}).get("serviceName", "")), got[:2])
got = send("POST", "/tags/" + token_arn, DSQL, raw='{"tags":{"team":"dsql"}}')
expect("tag by ARN answers 200", got[0] == 200, got[:2])
got = send("GET", "/tags/" + token_arn, DSQL)
expect("list tags shows the new tag beside the old", (got[1] or {}).get("tags") == {"env": "dev", "team": "dsql"}, got[:2])
got = send("DELETE", "/tags/" + token_arn + "?tagKeys=team", DSQL)
expect("untag by ARN answers 200", got[0] == 200, got[:2])
got = send("GET", "/tags/" + token_arn, DSQL)
expect("the removed tag is gone", (got[1] or {}).get("tags") == {"env": "dev"}, got[:2])
got = send("GET", "/tags/arn:aws:dsql:us-east-1:%s:cluster/aaaaaaaaaaaaaaaaaaaaaaaaaa" % account, DSQL)
expect("tags of an unknown cluster are not found", got[0] == 404, got[:2])

# Cleanup: only the token cluster is left with protection on.
send("POST", "/cluster/" + token_id, DSQL, raw='{"deletionProtectionEnabled":false}')
got = send("DELETE", "/cluster/" + token_id, DSQL)
expect("cleanup deletes the token cluster", got[0] == 200, got[:2])

server.terminate()
server.wait(timeout=20)
print("")
if fail[0] == 0:
    print("SMOKE PASSED")
    sys.exit(0)
print("SMOKE FAILED: %d failure(s)" % fail[0])
sys.exit(1)
'@

[IO.File]::WriteAllText($body, ($smoke -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding $false))
try {
    # The mirror carries the body to the build host; wait until it has landed.
    $remote = "/app/laws/.paul/runs/_dsql_smoke.py"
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
    & sshq --timeout 20s $BuildHost "rm -f /app/laws/.paul/runs/_dsql_smoke.py" 2>$null | Out-Null
}
