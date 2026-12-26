# Live smoke for EventBridge V2 buses, resource policies and tags (plan 01-37).
#
# The server is built and run on the build host only, so this script writes the
# smoke body into .paul/runs/ (mirrored by mutagen), runs it there through sshq,
# and prints its PASS/FAIL lines. The body encodes Smithy RPC v2 CBOR requests
# itself, sends each as raw bytes with `curl --data-binary @file`, and decodes
# the CBOR answers. Every ARN and revision id is read from a response.
#
#   powershell -File .paul/runs/smoke_eventbridgev2_buses.ps1 [-Host 103.93.92.38]
param(
    [string]$BuildHost = '103.93.92.38'
)
$ErrorActionPreference = 'Stop'

$body = Join-Path $PSScriptRoot '_eventbridgev2_buses_smoke.py'
$log = Join-Path $PSScriptRoot 'eventbridgev2-smoke.txt'

$smoke = @'
import json, os, socket, struct, subprocess, sys, tempfile, time

exe = os.environ.get("LAWS_BIN", "/app/laws-target/debug/laws")

# --- Smithy RPC v2 CBOR, enough for these requests and answers -----------------
def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    if n < 256:
        return bytes([major << 5 | 24, n])
    return bytes([major << 5 | 25]) + n.to_bytes(2, "big")

def encode(v):
    if v is None:
        return b"\xf6"
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(encode(i) for i in v)
    if isinstance(v, dict):
        out = head(5, len(v))
        for k, i in v.items():
            out += encode(k) + encode(i)
        return out
    raise TypeError(v)

def decode(b):
    at = [0]
    def take(n):
        b2 = b[at[0]:at[0] + n]
        at[0] += n
        return b2
    def arg(info):
        if info < 24:
            return info
        size = 1 << (info - 24)
        return int.from_bytes(take(size), "big")
    def item():
        first = take(1)[0]
        major, info = first >> 5, first & 31
        if major == 7:
            if info in (20, 21):
                return info == 21
            if info in (22, 23):
                return None
            size = 1 << (info - 24)
            raw = take(size)
            if size == 8:
                return struct.unpack(">d", raw)[0]
            if size == 4:
                return struct.unpack(">f", raw)[0]
            raise ValueError("simple value")
        n = arg(info)
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major == 6:
            # A tagged time: the SDK reads the number under the tag.
            return item()
        if major == 3:
            return take(n).decode("utf-8")
        if major == 4:
            return [item() for _ in range(n)]
        if major == 5:
            return {item(): item() for _ in range(n)}
        raise ValueError(major)
    return item()

# --- server --------------------------------------------------------------------
if not os.access(exe, os.X_OK):
    print("FAIL no server binary at " + exe)
    sys.exit(1)
s = socket.socket()
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
s.close()
base = "http://127.0.0.1:%d" % port
tmp = tempfile.mkdtemp(prefix="ebv2-smoke-")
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
NS = "com.amazon.nexus.v20250515.exceptions#"

def send(op, request):
    """One CBOR request as raw bytes; returns (status, decoded body, raw bytes)."""
    src = os.path.join(tmp, "req.cbor")
    dst = os.path.join(tmp, "res.cbor")
    with open(src, "wb") as f:
        f.write(encode(request))
    status = subprocess.run(
        ["curl", "-sS", "-o", dst, "-w", "%{http_code}", "--max-time", "20", "-X", "POST",
         "-H", "Content-Type: application/cbor", "--data-binary", "@" + src,
         base + "/service/AWSEventsV2/operation/" + op],
        capture_output=True, text=True).stdout.strip()
    with open(dst, "rb") as f:
        raw = f.read()
    return int(status or 0), (decode(raw) if raw else None), raw

def expect(name, cond, detail=""):
    if cond:
        print("PASS " + name)
    else:
        print("FAIL " + name + ": " + str(detail))
        fail[0] += 1

def fault(name, got, status, kind, message):
    expect(name, got[0] == status and got[1].get("__type") == NS + kind and got[1].get("Message") == message,
           "want %d %s %r, got %s" % (status, kind, message, got[:2]))

# AC-1: bus lifecycle over CBOR, timestamps tagged, a later describe is not found
made = send("CreateEventBus", {"Name": "smoke-bus", "Description": "made by the smoke",
                               "StorageConfiguration": {"RetentionPeriodInDays": 7},
                               "Tags": {"Team": "smoke"}})
arn = made[1].get("EventBusArn") if made[1] else None
expect("AC-1 create", made[0] == 200 and bool(arn) and made[1].get("Name") == "smoke-bus"
       and made[1].get("State") == "ACTIVE" and made[1].get("StorageConfiguration", {}).get("RetentionPeriodInDays") == 7,
       made[:2])
at = made[2].find(b"CreationTime")
expect("AC-1 CreationTime carries CBOR tag 1", b"CreationTime" + bytes([0xC1]) in made[2], made[2][at:at + 16].hex())
expect("AC-1 CreationTime decodes to a number", isinstance(made[1].get("CreationTime"), (int, float)), made[1].get("CreationTime"))

described = send("DescribeEventBus", {"EventBusArn": arn})
expect("AC-1 describe", described[0] == 200 and described[1].get("EventBusArn") == arn
       and isinstance(described[1].get("LastModifiedTime"), (int, float)), described[:2])
at = described[2].find(b"LastModifiedTime")
expect("AC-1 LastModifiedTime carries CBOR tag 1", b"LastModifiedTime" + bytes([0xC1]) in described[2], described[2][at:at + 21].hex())

updated = send("UpdateEventBus", {"EventBusArn": arn, "Description": "renamed by the smoke"})
expect("AC-1 update", updated[0] == 200 and updated[1].get("Description") == "renamed by the smoke"
       and isinstance(updated[1].get("LastModifiedTime"), (int, float)), updated[:2])

listed = send("ListEventBuses", {"NamePrefix": "smoke-"})
expect("AC-1 list", listed[0] == 200 and [b.get("EventBusArn") for b in listed[1].get("EventBuses", [])] == [arn]
       and listed[1]["EventBuses"][0].get("EventBusAccountId") == "000000000000", listed[:2])

# AC-2: a second create of the same name
fault("AC-2 duplicate create", send("CreateEventBus", {"Name": "smoke-bus"}), 409,
      "ResourceAlreadyExistsException", "Resource already exists")

# AC-3: every failing call names its shape in the namespace and carries Message
fault("AC-3 unknown bus", send("DescribeEventBus", {"EventBusArn": arn[:-25] + "a" * 25}), 404,
      "ResourceNotFoundException", "Event bus " + arn[:-25] + "a" * 25 + " does not exist.")
fault("AC-3 bad client token", send("CreateEventBus", {"Name": "other", "ClientToken": "has space"}), 400,
      "InvalidInputException", "ClientToken must be 1-64 printable ASCII characters.")
fault("AC-3 bad page size", send("ListEventBuses", {"MaxResults": 0}), 400,
      "InvalidInputException", "MaxResults must be between 1 and 100.")
unsupported = send("ListSubscribers", {})
expect("AC-3 unsupported operation", unsupported[0] == 400 and unsupported[1].get("__type") == "UnsupportedOperation"
       and unsupported[1].get("message") == "Operation ListSubscribers is not supported.", unsupported[:2])

# A retried create with the same ClientToken answers the first bus; a changed one is refused
token = {"Name": "smoke-retry", "ClientToken": "smoke-token-1"}
first = send("CreateEventBus", token)
again = send("CreateEventBus", dict(token))
expect("idempotent create", first[0] == 200 and again[0] == 200
       and first[1].get("EventBusArn") == again[1].get("EventBusArn"), (first[:2], again[:2]))
fault("idempotent mismatch", send("CreateEventBus", {"Name": "smoke-retry", "ClientToken": "smoke-token-1", "Description": "changed"}),
      409, "IdempotentParameterMismatchException", "ClientToken smoke-token-1 was used with a different request.")

# AC-4: policies are put, listed, read and deleted; AWS_RAM is refused
document = json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"AWS": "111111111111"}, "Action": "events:PutEvents", "Resource": arn}]})
put = send("PutResourcePolicy", {"ResourceArn": arn, "PolicyDocument": document, "ExpectedRevisionId": "NO_POLICY"})
revision = put[1].get("RevisionId") if put[1] else None
expect("AC-4 put policy", put[0] == 200 and bool(revision) and put[1].get("PolicyName") == "default"
       and put[1].get("ResourceArn") == arn, put[:2])
policies = send("ListResourcePolicies", {"ResourceArn": arn})
expect("AC-4 list policies", policies[0] == 200 and policies[1].get("PolicySummaries") == [
    {"PolicyName": "default", "RevisionId": revision}], policies[:2])
got = send("GetResourcePolicy", {"ResourceArn": arn})
expect("AC-4 get policy", got[0] == 200 and got[1].get("RevisionId") == revision
       and json.loads(got[1].get("PolicyDocument", "{}"))["Statement"][0]["Principal"]["AWS"] == "arn:aws:iam::111111111111:root",
       got[:2])
fault("AC-4 stale revision", send("PutResourcePolicy", {"ResourceArn": arn, "PolicyDocument": document, "ExpectedRevisionId": "stale"}),
      409, "ConflictException", "The resource policy revision does not match ExpectedRevisionId, or the event bus was recreated since that revision was read. Re-read the policy and re-evaluate before retrying. A recent policy change can take up to a minute to be reflected on all endpoints, so a read taken immediately after one may still return the earlier revision.")
fault("AC-4 AWS_RAM is refused", send("PutResourcePolicy", {"ResourceArn": arn, "PolicyDocument": document, "PolicyName": "AWS_RAM"}),
      403, "AccessDeniedException", "Only AWS Resource Access Manager can modify the AWS_RAM resource policy")
removed = send("DeleteResourcePolicy", {"ResourceArn": arn, "ExpectedRevisionId": revision})
expect("AC-4 delete policy", removed[0] == 200 and removed[1].get("RevisionId") == revision, removed[:2])
empty = send("ListResourcePolicies", {"ResourceArn": arn})
expect("AC-4 no policy left", empty[0] == 200 and empty[1].get("PolicySummaries") == [], empty[:2])

# AC-5: a reserved tag key is refused and changes nothing
before = send("ListTagsForResource", {"ResourceArn": arn})
fault("AC-5 reserved tag key", send("TagResource", {"ResourceArn": arn, "Tags": {"aws:x": "v", "Owner": "smoke"}}),
      403, "AccessDeniedException", "Not authorized to set or remove tag keys with the reserved 'aws:' prefix")
after = send("ListTagsForResource", {"ResourceArn": arn})
expect("AC-5 no tag changed", before[1] == after[1] == {"Tags": {"Team": "smoke"}}, (before[:2], after[:2]))

tagged = send("TagResource", {"ResourceArn": arn, "Tags": {"Owner": "smoke"}})
untagged = send("UntagResource", {"ResourceArn": arn, "TagKeys": ["Owner", "absent"]})
final = send("ListTagsForResource", {"ResourceArn": arn})
expect("tags added and removed", tagged[0] == 200 and untagged[0] == 200 and final[1] == {"Tags": {"Team": "smoke"}},
       (tagged[:2], untagged[:2], final[:2]))

# The cycle closes: deleted, then gone
deleted = send("DeleteEventBus", {"EventBusArn": arn})
fault("AC-1 describe after delete", send("DescribeEventBus", {"EventBusArn": arn}), 404,
      "ResourceNotFoundException", "Event bus " + arn + " does not exist.")
expect("AC-1 delete", deleted[0] == 200 and deleted[1] == {}, deleted[:2])
send("DeleteEventBus", {"EventBusArn": first[1].get("EventBusArn")})

# Only the process started here is stopped.
server.terminate()
server.wait(timeout=20)
log.close()

print("SMOKE %s: %d failure(s)" % ("FAILED" if fail[0] else "PASSED", fail[0]))
sys.exit(1 if fail[0] else 0)
'@

[IO.File]::WriteAllText($body, ($smoke -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding $false))
try {
    # The mirror carries the body to the build host; wait until it has landed.
    $remote = "/app/laws/.paul/runs/_eventbridgev2_buses_smoke.py"
    $landed = $false
    for ($i = 0; $i -lt 60; $i++) {
        $there = & sshq --timeout 20s $BuildHost "test -s $remote && wc -c < $remote" 2>$null
        if ($LASTEXITCODE -eq 0 -and $there) { $landed = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $landed) { Write-Host "FAIL smoke body never reached $BuildHost"; exit 1 }

    & sshq --timeout 300s $BuildHost "python3 $remote" 2>&1 | Tee-Object -FilePath $log | ForEach-Object {
        $line = "$_"
        if ($line.StartsWith('{')) {
            try {
                $reply = $line | ConvertFrom-Json
                if ($reply.data.stdout) { $reply.data.stdout.TrimEnd() }
                if ($reply.data.stderr) { Write-Host $reply.data.stderr.TrimEnd() }
            } catch { Write-Host $line }
        } else {
            Write-Host $line
        }
    }
    $failed = Select-String -Path $log -Pattern '^FAIL|SMOKE FAILED' -Quiet
    if ($failed) { exit 1 }
    Write-Host "SMOKE PASSED"
} finally {
    Remove-Item $body -ErrorAction SilentlyContinue
    & sshq --timeout 20s $BuildHost "rm -f /app/laws/.paul/runs/_eventbridgev2_buses_smoke.py" 2>$null | Out-Null
}
