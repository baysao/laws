# Live smoke for Managed Service for Apache Flink, Kinesis Analytics v2 (plan 01-40).
#
# The server is built and run on the build host only, so this script writes the
# smoke body into .paul/runs/ (mirrored by mutagen), runs it there through sshq,
# and prints its PASS/FAIL lines. The body starts a server without --persist on a
# free port, so every store is empty, and sends each request as plain JSON bytes
# with `curl --data-binary @file` to `X-Amz-Target: KinesisAnalytics_20180523.<Op>`.
# Every ARN, version id and timestamp is read from a response. Error answers are
# checked on their exact HTTP status, __type and message. Only the process started
# here is stopped.
#
#   powershell -File .paul/runs/smoke_kinesisanalytics.ps1 [-Host 103.93.92.38]
param(
    [string]$BuildHost = '103.93.92.38'
)
$ErrorActionPreference = 'Stop'

$body = Join-Path $PSScriptRoot '_kinesisanalytics_smoke.py'
$log = Join-Path $PSScriptRoot 'kinesisanalytics-smoke.txt'

$smoke = @'
import json, os, socket, subprocess, sys, tempfile, time

exe = os.environ.get("LAWS_BIN", "/app/laws-target/debug/laws")
if not os.path.exists(exe):
    print("FAIL no server binary at " + exe)
    sys.exit(1)
s = socket.socket()
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
s.close()
base = "http://127.0.0.1:%d" % port
tmp = tempfile.mkdtemp(prefix="ka-smoke-")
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

def post(body, target):
    """One JSON body as raw bytes; returns (status, raw response bytes)."""
    src = os.path.join(tmp, "req.json")
    dst = os.path.join(tmp, "res.json")
    with open(src, "wb") as f:
        f.write(json.dumps(body).encode("utf-8"))
    cmd = ["curl", "-sS", "-o", dst, "-w", "%{http_code}", "--max-time", "20", "-X", "POST",
           "--data-binary", "@" + src,
           "-H", "Content-Type: application/x-amz-json-1.1",
           "-H", "X-Amz-Target: KinesisAnalytics_20180523." + target]
    status = subprocess.run(cmd + [base + "/"], capture_output=True, text=True).stdout.strip()
    with open(dst, "rb") as f:
        raw = f.read()
    return int(status or 0), raw

def send(op, request):
    """Returns (status, decoded body, raw bytes)."""
    status, raw = post(request, op)
    return status, (json.loads(raw) if raw else None), raw

def expect(name, cond, detail=""):
    if cond:
        print("PASS " + name)
    else:
        print("FAIL " + name + ": " + str(detail))
        fail[0] += 1

def fault(name, got, status, kind, message):
    expect(name, got[0] == status and (got[1] or {}).get("__type") == kind
           and (got[1] or {}).get("message") == message,
           "want %d %s %r, got %s" % (status, kind, message, got[:2]))

def application_request(name, code):
    config = {"FlinkApplicationConfiguration": {"ParallelismConfiguration": {"Parallelism": 2}}}
    if code:
        config["ApplicationCodeConfiguration"] = {"CodeContent": {"S3ContentLocation": {
            "BucketARN": "arn:aws:s3:::flink-jars", "FileKey": "job.jar", "ObjectVersion": "v1"}}}
    return {"ApplicationName": name, "RuntimeEnvironment": "FLINK-1_20",
            "ServiceExecutionRole": "arn:aws:iam::000000000000:role/flink",
            "ApplicationConfiguration": config}

def summaries(op, request, member):
    return (send(op, request)[1] or {}).get(member) or []

# --- Applications: create, describe, list -------------------------------------
expect("empty list", send("ListApplications", {})[:2] == (200, {"ApplicationSummaries": []}),
       send("ListApplications", {})[:2])
created = send("CreateApplication", application_request("smoke-app", code=False))
app = created[1]["ApplicationDetail"] if created[0] == 200 else {}
expect("application create answers READY", created[0] == 200 and app.get("ApplicationStatus") == "READY"
       and app.get("ApplicationName") == "smoke-app" and app.get("ApplicationVersionId") == 1
       and app.get("ApplicationMode") == "STREAMING" and "ApplicationConfigurationDescription" not in app, created[:2])
arn = app.get("ApplicationARN", "")
expect("application arn is a kinesisanalytics application ARN",
       arn.startswith("arn:aws:kinesisanalytics:") and arn.endswith(":application/smoke-app"), arn)
name = app.get("ApplicationName", "")
version = app.get("ApplicationVersionId", 0)
read = send("DescribeApplication", {"ApplicationName": name})
expect("describe answers the created application", read[0] == 200
       and read[1]["ApplicationDetail"] == app, read[:2])
listed = summaries("ListApplications", {}, "ApplicationSummaries")
expect("list answers a summary per application", len(listed) == 1 and listed[0]["ApplicationARN"] == arn
       and listed[0]["ApplicationStatus"] == "READY" and listed[0]["ApplicationVersionId"] == version, listed)
fault("duplicate create", send("CreateApplication", application_request("smoke-app", code=False)), 400,
      "ResourceInUseException", "Application already exists: smoke-app")
expect("duplicate create stores nothing", len(summaries("ListApplications", {}, "ApplicationSummaries")) == 1)
fault("missing application", send("DescribeApplication", {"ApplicationName": "no-such-app"}), 400,
      "ResourceNotFoundException", "Application not found: no-such-app")

# --- AC-1: start, start again, stop --------------------------------------------
started = send("StartApplication", {"ApplicationName": name})
expect("start answers an empty body", started[:2] == (200, {}), started[:2])
expect("a later describe shows RUNNING", send("DescribeApplication", {"ApplicationName": name})[1]
       ["ApplicationDetail"]["ApplicationStatus"] == "RUNNING")
fault("AC-1 second start names the state", send("StartApplication", {"ApplicationName": name}), 400,
      "ResourceInUseException", "Application %s cannot be started while in state RUNNING; it must be READY" % name)
expect("AC-1 the refused start changes nothing",
       send("DescribeApplication", {"ApplicationName": name})[1]["ApplicationDetail"]["ApplicationStatus"] == "RUNNING")

# --- AC-2: the version check ---------------------------------------------------
updated = send("UpdateApplication", {"ApplicationName": name, "CurrentApplicationVersionId": version,
                                     "ServiceExecutionRoleUpdate": "arn:aws:iam::000000000000:role/flink-2"})
expect("update answers the next version", updated[0] == 200 and updated[1]["ApplicationDetail"]["ApplicationVersionId"] == 2
       and updated[1]["ApplicationDetail"]["ServiceExecutionRole"].endswith(":role/flink-2"), updated[:2])
fault("AC-2 stale version", send("UpdateApplication", {"ApplicationName": name, "CurrentApplicationVersionId": version,
      "ServiceExecutionRoleUpdate": "arn:aws:iam::000000000000:role/flink-3"}), 400,
      "ConcurrentModificationException",
      "Provided CurrentApplicationVersionId %d does not match the current version 2" % version)
read = send("DescribeApplication", {"ApplicationName": name})
expect("AC-2 the refused update changes nothing", read[1]["ApplicationDetail"]["ApplicationVersionId"] == 2
       and read[1]["ApplicationDetail"]["ServiceExecutionRole"].endswith(":role/flink-2"), read[:2])
fault("version id is required", send("UpdateApplication", {"ApplicationName": name}), 400,
      "InvalidArgumentException", "CurrentApplicationVersionId is required")

# --- Presigned URL: unavailable without a cluster ------------------------------
fault("presigned url of a running application is unavailable", send("CreateApplicationPresignedUrl",
      {"ApplicationName": name, "UrlType": "FLINK_DASHBOARD_URL", "SessionExpirationDurationInSeconds": 3600}), 400,
      "ResourceInUseException", "Application %s is not available for this operation" % name)
fault("presigned url of another type", send("CreateApplicationPresignedUrl",
      {"ApplicationName": name, "UrlType": "OTHER"}), 400,
      "InvalidArgumentException", "Unsupported UrlType: OTHER; only FLINK_DASHBOARD_URL is supported")

# --- AC-3: deleting a running application -------------------------------------
created_at = read[1]["ApplicationDetail"]["CreateTimestamp"]
fault("AC-3 delete a running application", send("DeleteApplication",
      {"ApplicationName": name, "CreateTimestamp": created_at}), 400,
      "ResourceInUseException",
      "Application %s cannot be deleted while in state RUNNING; stop the application first" % name)
expect("AC-3 the refused delete changes nothing", send("DescribeApplication", {"ApplicationName": name})[0] == 200
       and send("DescribeApplication", {"ApplicationName": name})[1]["ApplicationDetail"]["ApplicationStatus"] == "RUNNING")

# --- Tags ----------------------------------------------------------------------
expect("tags start empty", send("ListTagsForResource", {"ResourceARN": arn})[:2] == (200, {"Tags": []}))
expect("tag resource", send("TagResource", {"ResourceARN": arn, "Tags": [{"Key": "team", "Value": "flink"}]})[:2] == (200, {}))
expect("tags listed", send("ListTagsForResource", {"ResourceARN": arn})[:2]
       == (200, {"Tags": [{"Key": "team", "Value": "flink"}]}))
expect("untag resource", send("UntagResource", {"ResourceARN": arn, "TagKeys": ["team"]})[:2] == (200, {}))
expect("tag removed", send("ListTagsForResource", {"ResourceARN": arn})[:2] == (200, {"Tags": []}))
missing_arn = arn.replace(name, "no-such-app")
fault("tags of a missing application", send("ListTagsForResource", {"ResourceARN": missing_arn}), 400,
      "ResourceNotFoundException", "No application found for ARN: %s" % missing_arn)

# --- AC-4: delete with another CreateTimestamp --------------------------------
stopped = send("StopApplication", {"ApplicationName": name})
expect("stop answers an empty body", stopped[:2] == (200, {}), stopped[:2])
read = send("DescribeApplication", {"ApplicationName": name})
expect("a stopped application is READY", read[1]["ApplicationDetail"]["ApplicationStatus"] == "READY", read[:2])
fault("stop a READY application is refused", send("StopApplication", {"ApplicationName": name}), 400,
      "ResourceInUseException", "Application %s cannot be stopped while in state READY; it must be RUNNING or STARTING" % name)
fault("AC-4 delete with another CreateTimestamp", send("DeleteApplication",
      {"ApplicationName": name, "CreateTimestamp": created_at + 60}), 400,
      "InvalidArgumentException", "Provided CreateTimestamp does not match application %s" % name)
expect("AC-4 the refused delete changes nothing", send("DescribeApplication", {"ApplicationName": name})[0] == 200)
fault("delete without CreateTimestamp", send("DeleteApplication", {"ApplicationName": name}), 400,
      "InvalidArgumentException", "CreateTimestamp is required")
expect("delete with the stored CreateTimestamp", send("DeleteApplication",
       {"ApplicationName": name, "CreateTimestamp": created_at})[:2] == (200, {}))
fault("the deleted application is gone", send("DescribeApplication", {"ApplicationName": name}), 400,
      "ResourceNotFoundException", "Application not found: %s" % name)
expect("the deleted application is not listed", summaries("ListApplications", {}, "ApplicationSummaries") == [])
expect("the deleted application has no tags", send("ListTagsForResource", {"ResourceARN": arn})[0] == 400)

# --- AC-5: snapshots ----------------------------------------------------------
created = send("CreateApplication", application_request("smoke-jobs", code=True))
app = created[1]["ApplicationDetail"] if created[0] == 200 else {}
expect("application with code describes its configuration", created[0] == 200 and app.get("ApplicationStatus") == "READY"
       and app["ApplicationConfigurationDescription"]["ApplicationCodeConfigurationDescription"]
           ["CodeContentDescription"]["S3ApplicationCodeLocationDescription"]["FileKey"] == "job.jar", created[:2])
jobs = app.get("ApplicationName", "")
jobs_arn = app.get("ApplicationARN", "")
fault("snapshot of a READY application is refused", send("CreateApplicationSnapshot",
      {"ApplicationName": jobs, "SnapshotName": "smoke-snap"}), 400, "InvalidRequestException",
      "Application %s must be RUNNING with a deployed job to create a snapshot" % jobs)
expect("start the application with code", send("StartApplication", {"ApplicationName": jobs})[:2] == (200, {}))
expect("snapshot create answers an empty body", send("CreateApplicationSnapshot",
       {"ApplicationName": jobs, "SnapshotName": "smoke-snap"})[:2] == (200, {}))
fault("AC-5 duplicate snapshot", send("CreateApplicationSnapshot",
      {"ApplicationName": jobs, "SnapshotName": "smoke-snap"}), 400,
      "ResourceInUseException", "Snapshot already exists: smoke-snap")
listed = summaries("ListApplicationSnapshots", {"ApplicationName": jobs}, "SnapshotSummaries")
expect("AC-5 one snapshot is listed", [s["SnapshotName"] for s in listed] == ["smoke-snap"]
       and listed[0]["SnapshotStatus"] == "READY", listed)
read = send("DescribeApplicationSnapshot", {"ApplicationName": jobs, "SnapshotName": "smoke-snap"})
snap = read[1]["SnapshotDetails"] if read[0] == 200 else {}
expect("snapshot describe answers READY", read[0] == 200 and snap.get("SnapshotStatus") == "READY"
       and snap.get("ApplicationVersionId") == 1 and snap.get("RuntimeEnvironment") == "FLINK-1_20"
       and "SnapshotCreationTimestamp" in snap, read[:2])
snapshot_at = snap.get("SnapshotCreationTimestamp", 0)
fault("snapshot delete with another timestamp", send("DeleteApplicationSnapshot",
      {"ApplicationName": jobs, "SnapshotName": "smoke-snap", "SnapshotCreationTimestamp": snapshot_at + 60}), 400,
      "InvalidArgumentException", "Provided SnapshotCreationTimestamp does not match snapshot smoke-snap")
expect("snapshot delete with the stored timestamp", send("DeleteApplicationSnapshot",
       {"ApplicationName": jobs, "SnapshotName": "smoke-snap", "SnapshotCreationTimestamp": snapshot_at})[:2] == (200, {}))
fault("the deleted snapshot is gone", send("DescribeApplicationSnapshot",
      {"ApplicationName": jobs, "SnapshotName": "smoke-snap"}), 400,
      "ResourceNotFoundException", "Snapshot not found: smoke-snap")
expect("the deleted snapshot is not listed", summaries("ListApplicationSnapshots", {"ApplicationName": jobs},
       "SnapshotSummaries") == [])

# --- Paging and unknown operations --------------------------------------------
second = send("CreateApplication", application_request("smoke-zzz", code=False))
expect("second application create", second[0] == 200 and second[1]["ApplicationDetail"]["ApplicationStatus"] == "READY", second[:2])
first = send("ListApplications", {"Limit": 1})
expect("list pages by name", first[0] == 200 and [a["ApplicationName"] for a in first[1]["ApplicationSummaries"]] == [jobs]
       and first[1].get("NextToken") == jobs, first[:2])
rest = send("ListApplications", {"Limit": 1, "NextToken": first[1].get("NextToken", "")})
expect("list second page", rest[0] == 200 and [a["ApplicationName"] for a in rest[1]["ApplicationSummaries"]] == ["smoke-zzz"]
       and "NextToken" not in rest[1], rest[:2])
fault("bad page size", send("ListApplications", {"Limit": 0}), 400, "InvalidRequestException",
      "Page size must be between 1 and 50.")
fault("bad page token", send("ListApplications", {"NextToken": "not a name"}), 400, "InvalidRequestException",
      "Invalid NextToken.")
fault("unknown operation", send("AddApplicationInput", {}), 400, "UnsupportedOperation",
      "Operation AddApplicationInput is not supported.")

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
    $remote = "/app/laws/.paul/runs/_kinesisanalytics_smoke.py"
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
    & sshq --timeout 20s $BuildHost "rm -f /app/laws/.paul/runs/_kinesisanalytics_smoke.py" 2>$null | Out-Null
}
