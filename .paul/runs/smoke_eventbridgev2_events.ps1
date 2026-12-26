# Live smoke for EventBridge V2 subscribers, event sources and events (plan 01-38).
#
# The server is built and run on the build host only, so this script writes the
# smoke body into .paul/runs/ (mirrored by mutagen), runs it there through sshq,
# and prints its PASS/FAIL lines. The body encodes Smithy RPC v2 CBOR requests
# itself, sends each as raw bytes with `curl --data-binary @file`, and decodes
# the CBOR answers. Every ARN, id and secret ARN is read from a response.
# Nothing is delivered to a target: the checks read what the service stored.
#
#   powershell -File .paul/runs/smoke_eventbridgev2_events.ps1 [-Host 103.93.92.38]
param(
    [string]$BuildHost = '103.93.92.38'
)
$ErrorActionPreference = 'Stop'

$body = Join-Path $PSScriptRoot '_eventbridgev2_events_smoke.py'
$log = Join-Path $PSScriptRoot 'eventbridgev2-events-smoke.txt'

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
tmp = tempfile.mkdtemp(prefix="ebv2-events-smoke-")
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

def post(path, body, headers):
    """One body as raw bytes; returns (status, raw response bytes)."""
    src = os.path.join(tmp, "req.bin")
    dst = os.path.join(tmp, "res.bin")
    with open(src, "wb") as f:
        f.write(body)
    cmd = ["curl", "-sS", "-o", dst, "-w", "%{http_code}", "--max-time", "20", "-X", "POST",
           "--data-binary", "@" + src]
    for name, value in headers.items():
        cmd += ["-H", name + ": " + value]
    status = subprocess.run(cmd + [base + path], capture_output=True, text=True).stdout.strip()
    with open(dst, "rb") as f:
        raw = f.read()
    return int(status or 0), raw

def send(op, request):
    """One CBOR request as raw bytes; returns (status, decoded body, raw bytes)."""
    status, raw = post("/service/AWSEventsV2/operation/" + op, encode(request),
                       {"Content-Type": "application/cbor"})
    return status, (decode(raw) if raw else None), raw

def secret_value(secret_arn):
    """The credential Secrets Manager holds, read through its own router."""
    status, raw = post("/", json.dumps({"SecretId": secret_arn}).encode("utf-8"),
                       {"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": "secretsmanager.GetSecretValue"})
    return status, (json.loads(raw) if raw else None)

def expect(name, cond, detail=""):
    if cond:
        print("PASS " + name)
    else:
        print("FAIL " + name + ": " + str(detail))
        fail[0] += 1

def fault(name, got, status, kind, message):
    expect(name, got[0] == status and got[1].get("__type") == NS + kind and got[1].get("Message") == message,
           "want %d %s %r, got %s" % (status, kind, message, got[:2]))

# AC-1: a subscriber is created, updated, revoked, and then refuses an update
bus = send("CreateEventBus", {"Name": "smoke-events-bus"})[1]["EventBusArn"]
invoke = {"RoleArn": "arn:aws:iam::000000000000:role/smoke-subscriber",
          "TargetArn": "arn:aws:sqs:us-east-1:000000000000:smoke-queue"}
made = send("CreateSubscriber", {"Name": "smoke-sub", "EventBusArn": bus, "InvokeConfiguration": invoke,
                                 "FilterConfiguration": {"Filters": [{"Scope": "DATA", "Pattern": "{\"source\": [\"smoke\"]}"}]}})
sub = made[1].get("SubscriberArn") if made[1] else None
expect("AC-1 create subscriber", made[0] == 200 and bool(sub) and made[1].get("State") == "RUNNING"
       and made[1].get("Type") == "UNORDERED" and made[1].get("EventBusArn") == bus, made[:2])
expect("AC-1 CreationTime carries CBOR tag 1", b"CreationTime" + bytes([0xC1]) in made[2], made[2][:40].hex())

described = send("DescribeSubscriber", {"SubscriberArn": sub})
expect("AC-1 describe subscriber", described[0] == 200 and described[1].get("SubscriberArn") == sub
       and described[1].get("InvokeConfiguration", {}).get("TargetArn") == invoke["TargetArn"]
       and "Revoked" not in described[1], described[:2])
listed = send("ListSubscribers", {"EventBusArn": bus})
expect("AC-1 list subscribers", listed[0] == 200 and [s.get("SubscriberArn") for s in listed[1].get("Subscribers", [])] == [sub]
       and listed[1]["Subscribers"][0].get("SubscriberAccountId") == "000000000000", listed[:2])

updated = send("UpdateSubscriber", {"SubscriberArn": sub, "Description": "changed by the smoke"})
redescribed = send("DescribeSubscriber", {"SubscriberArn": sub})
expect("AC-1 update subscriber", updated[0] == 200 and updated[1].get("State") == "RUNNING"
       and redescribed[1].get("Description") == "changed by the smoke", (updated[:2], redescribed[:2]))

revoked = send("RevokeResource", {"Arn": sub})
expect("AC-1 revoke", revoked[0] == 200 and revoked[1] == {"Arn": sub}, revoked[:2])
expect("AC-1 describe shows Revoked", send("DescribeSubscriber", {"SubscriberArn": sub})[1].get("Revoked") is True)
fault("AC-1 update after revoke", send("UpdateSubscriber", {"SubscriberArn": sub, "Description": "again"}), 409,
      "InvalidStateException", "Subscriber is revoked and cannot be updated")

# A webhook event source on the same bus; its credential never leaves the service
given = "smoke-secret-value"
hook = send("CreateEventSource", {"Name": "smoke-hook", "EventBusArn": bus, "ClientToken": "smoke-hook-1",
                                  "Configuration": {"WebhookEventsConfiguration": {
                                      "RoleArn": "arn:aws:iam::000000000000:role/smoke-webhook",
                                      "AuthConfiguration": {"StaticTokenAuthConfiguration": {
                                          "TokenHttpHeader": "X-Smoke-Token", "SecretValue": given}}}}})
hook_arn = hook[1].get("EventSourceArn") if hook[1] else None
secret_arn = hook[1].get("EventSourceDetails", {}).get("WebhookDetails", {}).get("SecretArn")
expect("create webhook source", hook[0] == 200 and bool(hook_arn) and bool(secret_arn)
       and hook[1].get("State") == "ACTIVE" and ":event-sourcev2/webhook/" in hook_arn
       and isinstance(hook[1].get("CreationTime"), (int, float)), hook[:2])
expect("create holds no secret value", given not in json.dumps(hook[1]), hook[1])
read = secret_value(secret_arn)
expect("Secrets Manager holds the given credential", read[0] == 200 and read[1].get("SecretString") == given, read)

# AC-2: the bus has a live subscriber and a live source, so it cannot be deleted
# (the first subscriber is revoked by now, and a revoked one does not hold the bus)
held = send("CreateSubscriber", {"Name": "smoke-live", "EventBusArn": bus, "InvokeConfiguration": invoke})
live = held[1].get("SubscriberArn") if held[1] else None
expect("AC-2 a live subscriber", held[0] == 200 and bool(live) and held[1].get("State") == "RUNNING", held[:2])
deleted = send("DeleteEventBus", {"EventBusArn": bus})
fault("AC-2 delete refused", deleted, 409, "ResourceInUseException",
      "The event bus cannot be deleted because it has subscribers and event sources that are not revoked. Delete or revoke them and retry.")
expect("AC-2 bus remains", send("DescribeEventBus", {"EventBusArn": bus})[0] == 200)

# AC-3: PutEvents answers per entry; the second entry has no Detail
entries = [{"Source": "smoke.one", "DetailType": "smoke", "Detail": "{\"n\":1}"},
           {"Source": "smoke.two", "DetailType": "smoke"},
           {"Source": "smoke.three", "DetailType": "smoke", "Detail": "{\"n\":3}"}]
put = send("PutEvents", {"EventBusArn": bus, "Entries": entries})
got = put[1].get("Entries", []) if put[1] else []
expect("AC-3 first and third get ids", put[0] == 200 and len(got) == 3
       and all(isinstance(e.get("EventId"), str) and e.get("SuccessCode") == "PUBLISHED"
               and isinstance(e.get("SequenceNumber"), str) and "ErrorCode" not in e for e in (got[0], got[2])), put[:2])
expect("AC-3 second gets an error code", got[1].get("ErrorCode") == "ValidationError"
       and got[1].get("ErrorMessage") == "PutEvents entry requires Detail" and "EventId" not in got[1], got[1:2])
expect("AC-3 failed count is 1", put[1].get("FailedEntryCount") == 1, put[1].get("FailedEntryCount"))
expect("AC-3 sequence numbers follow the bus", got[0].get("SequenceNumber", "").endswith("000")
       and got[2].get("SequenceNumber", "").endswith("001")
       and got[0].get("SequenceNumber")[:-3] == got[2].get("SequenceNumber")[:-3], (got[0], got[2]))

# AC-4: one deduplication id sent twice inside the window retains one event
item = {"Source": "smoke.dedup", "DetailType": "smoke", "Detail": "{\"n\":1}",
        "SystemMetadata": {"DeduplicationId": "smoke-dedup-1"}}
first = send("PutEvents", {"EventBusArn": bus, "Entries": [item]})
again = send("PutEvents", {"EventBusArn": bus, "Entries": [item]})
expect("AC-4 first is published", first[0] == 200 and first[1]["Entries"][0].get("SuccessCode") == "PUBLISHED", first[:2])
expect("AC-4 second is deduplicated to the same event", again[0] == 200
       and again[1]["Entries"][0].get("SuccessCode") == "DEDUPLICATED"
       and again[1]["Entries"][0].get("EventId") == first[1]["Entries"][0].get("EventId")
       and again[1]["Entries"][0].get("SequenceNumber") == first[1]["Entries"][0].get("SequenceNumber"), (first[:2], again[:2]))
same = [dict(item), dict(item)]
batch = send("PutEvents", {"EventBusArn": bus, "Entries": same, "DeduplicationConfiguration": {"DeduplicationType": "CONTENT_BASED"}})
expect("AC-4 one content key inside one batch", batch[0] == 200
       and [e.get("SuccessCode") for e in batch[1]["Entries"]] == ["PUBLISHED", "DEDUPLICATED"]
       and batch[1]["Entries"][1].get("EventId") == batch[1]["Entries"][0].get("EventId")
       and batch[1]["Entries"][1].get("SequenceNumber") == batch[1]["Entries"][0].get("SequenceNumber"), batch[:2])
# A repeat under the same content key in a later call answers with the event the batch retained.
retained_once = send("PutEvents", {"EventBusArn": bus, "Entries": [same[0]],
                                   "DeduplicationConfiguration": {"DeduplicationType": "CONTENT_BASED"}})
expect("AC-4 a later repeat names the one retained event", retained_once[0] == 200
       and retained_once[1]["Entries"][0].get("SuccessCode") == "DEDUPLICATED"
       and retained_once[1]["Entries"][0].get("EventId") == batch[1]["Entries"][0].get("EventId"), retained_once[:2])

# PutRawEvents reads JSON and bytes, and refuses an entry on its own
raw = send("PutRawEvents", {"EventBusArn": bus, "Entries": [
    {"Data": "{\"k\":1}", "Metadata": {"Tenant": "smoke"},
     "SystemMetadata": {"ContentType": "application/json", "DeduplicationId": "smoke-raw-1"}},
    {"Data": "plain text", "SystemMetadata": {"ContentType": "application/octet-stream"}},
    {"Data": "{not json", "SystemMetadata": {"ContentType": "application/json"}}]})
expect("PutRawEvents per entry", raw[0] == 200
       and [e.get("SuccessCode", e.get("ErrorCode")) for e in raw[1].get("Entries", [])] == ["PUBLISHED", "PUBLISHED", "ValidationError"]
       and raw[1].get("FailedEntryCount") == 1, raw[:2])

# AC-5: the rotation answers with the secret ARN alone, and no answer carries the secret value
rotated = send("RotateWebhookCredentials", {"EventSourceArn": hook_arn, "ClientToken": "smoke-rotate-1"})
expect("AC-5 rotate answers only SecretArn", rotated[0] == 200 and list(rotated[1].keys()) == ["SecretArn"]
       and rotated[1].get("SecretArn") == secret_arn, rotated[:2])
fault("AC-5 same token, other request", send("RotateWebhookCredentials", {
    "EventSourceArn": hook_arn, "ClientToken": "smoke-rotate-1", "Credential": {"StaticTokenSecretValue": "rotated-value-1"}}),
    409, "IdempotentParameterMismatchException", "ClientToken was used by a previous request with different parameters")
replaced = "rotated-value-2"
second = send("RotateWebhookCredentials", {"EventSourceArn": hook_arn, "ClientToken": "smoke-rotate-2",
                                           "Credential": {"StaticTokenSecretValue": replaced}})
read_after = secret_value(secret_arn)
expect("AC-5 the credential is replaced", second[0] == 200 and second[1].get("SecretArn") == secret_arn
       and read_after[1].get("SecretString") == replaced, (second[:2], read_after))
describe = send("DescribeEventSource", {"EventSourceArn": hook_arn})
auth = describe[1].get("Configuration", {}).get("WebhookEventsConfiguration", {}).get("AuthConfiguration", {}) \
    .get("StaticTokenAuthConfiguration", {}) if describe[1] else {}
expect("AC-5 describe holds no secret value", describe[0] == 200 and auth.get("TokenHttpHeader") == "X-Smoke-Token"
       and "SecretValue" not in auth and given not in json.dumps(describe[1]) and replaced not in json.dumps(describe[1]),
       describe[:2])
tagged = send("TagResource", {"ResourceArn": hook_arn, "Tags": {"Team": "smoke"}})
tags = send("ListTagsForResource", {"ResourceArn": hook_arn})
expect("tags of an event source", tagged[0] == 200 and tags[1] == {"Tags": {"Team": "smoke"}}, (tagged[:2], tags[:2]))

# The cycle closes once the children are gone
expect("delete the live subscriber", send("DeleteSubscriber", {"SubscriberArn": live})[:2] == (200, {}))
sources = send("ListEventSources", {"EventBusArn": bus})
expect("list event sources", sources[0] == 200 and [s.get("EventSourceArn") for s in sources[1].get("EventSources", [])] == [hook_arn]
       and sources[1]["EventSources"][0].get("Type") == "WEBHOOK_EVENTS", sources[:2])
fault("event source still holds the bus", send("DeleteEventBus", {"EventBusArn": bus}), 409, "ResourceInUseException",
      "The event bus cannot be deleted because it has one or more event sources that are not revoked. Delete or revoke them and retry.")
expect("delete event source", send("DeleteEventSource", {"EventSourceArn": hook_arn})[:2] == (200, {}))
fault("describe after delete", send("DescribeEventSource", {"EventSourceArn": hook_arn}), 404,
      "ResourceNotFoundException", "EventSource not found: " + hook_arn)
expect("delete subscriber", send("DeleteSubscriber", {"SubscriberArn": sub})[:2] == (200, {}))
expect("delete bus", send("DeleteEventBus", {"EventBusArn": bus})[:2] == (200, {}))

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
    $remote = "/app/laws/.paul/runs/_eventbridgev2_events_smoke.py"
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
    & sshq --timeout 20s $BuildHost "rm -f /app/laws/.paul/runs/_eventbridgev2_events_smoke.py" 2>$null | Out-Null
}
