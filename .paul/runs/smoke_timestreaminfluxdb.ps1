# Live smoke for Timestream for InfluxDB instances, clusters and backups (plan 01-39).
#
# The server is built and run on the build host only, so this script writes the
# smoke body into .paul/runs/ (mirrored by mutagen), runs it there through sshq,
# and prints its PASS/FAIL lines. The body starts a server without --persist on a
# free port, so every store is empty, and sends each request as plain JSON bytes
# with `curl --data-binary @file` to `X-Amz-Target: AmazonTimestreamInfluxDB.<Op>`.
# Every id and ARN is read from a response. Error answers are checked on their
# exact HTTP status, __type and message. Only the process started here is stopped.
#
#   powershell -File .paul/runs/smoke_timestreaminfluxdb.ps1 [-Host 103.93.92.38]
param(
    [string]$BuildHost = '103.93.92.38'
)
$ErrorActionPreference = 'Stop'

$body = Join-Path $PSScriptRoot '_timestreaminfluxdb_smoke.py'
$log = Join-Path $PSScriptRoot 'timestreaminfluxdb-smoke.txt'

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
tmp = tempfile.mkdtemp(prefix="tsif-smoke-")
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
PASS = "SecretPass123"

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
           "-H", "X-Amz-Target: AmazonTimestreamInfluxDB." + target]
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

def leaks(got):
    return PASS.encode("utf-8") in got[2]

def instance_request(name):
    return {"name": name, "password": PASS, "username": "operator", "organization": "smoke-org",
            "bucket": "metrics", "dbInstanceType": "db.influx.large",
            "vpcSubnetIds": ["subnet-0aaaaaaaaaaa0aaaa", "subnet-0bbbbbbbbbbb0bbbb"],
            "vpcSecurityGroupIds": ["sg-0ccccccccccc0cccc"], "allocatedStorage": 400,
            "dbStorageType": "InfluxIOIncludedT2", "deploymentType": "WITH_MULTIAZ_STANDBY",
            "port": 8186, "publiclyAccessible": True, "tags": {"team": "metrics"}}

def listed(op, request):
    return (send(op, request)[1] or {}).get("items") or []

# --- Parameter groups ----------------------------------------------------------
group = send("CreateDbParameterGroup", {"name": "smoke-pg", "description": "v2 defaults",
                                        "parameters": {"InfluxDBv2": {"logLevel": "info", "queryConcurrency": 16}}})
expect("parameter group create", group[0] == 200 and group[1]["name"] == "smoke-pg"
       and group[1]["parameters"]["InfluxDBv2"]["queryConcurrency"] == 16, group[:2])
group_id = group[1]["id"]
read = send("GetDbParameterGroup", {"identifier": group_id})
expect("parameter group get", read[0] == 200 and read[1]["id"] == group_id
       and read[1]["description"] == "v2 defaults", read[:2])
expect("parameter group list", send("ListDbParameterGroups", {})[1]["items"][0]["id"] == group_id)
fault("parameter group duplicate", send("CreateDbParameterGroup", {"name": "smoke-pg"}), 400,
      "ConflictException", "A DB parameter group named smoke-pg already exists.")

# --- AC-1 and AC-5: an instance -----------------------------------------------
created = send("CreateDbInstance", instance_request("smoke-instance"))
expect("instance create answers CREATING", created[0] == 200 and created[1]["status"] == "CREATING"
       and created[1]["name"] == "smoke-instance" and created[1]["endpoint"] == "localhost", created[:2])
expect("instance create holds no password", not leaks(created))
instance_id = created[1]["id"]
instance_arn = created[1]["arn"]
expect("instance arn is a db-instance ARN", instance_arn.startswith("arn:aws:timestream-influxdb:")
       and ":db-instance/" in instance_arn, instance_arn)

read = send("GetDbInstance", {"identifier": instance_id})
expect("AC-1 a later get shows AVAILABLE", read[0] == 200 and read[1]["id"] == instance_id
       and read[1]["status"] == "AVAILABLE", read[:2])
expect("AC-5 get holds no password", not leaks(read))
expect("get carries a secret ARN", str(read[1].get("influxAuthParametersSecretArn", ""))
       .startswith("arn:aws:secretsmanager:"))

items = listed("ListDbInstances", {})
expect("AC-5 list holds no password", not leaks(send("ListDbInstances", {}))
       and [i["id"] for i in items] == [instance_id] and items[0]["status"] == "AVAILABLE", items)

# --- AC-2: a second instance of the same name ---------------------------------
again = send("CreateDbInstance", instance_request("smoke-instance"))
fault("AC-2 duplicate name", again, 400, "ConflictException",
      "A DB instance named smoke-instance already exists.")
expect("AC-2 duplicate holds no password", not leaks(again))
expect("AC-2 the duplicate was not stored", [i["id"] for i in listed("ListDbInstances", {})] == [instance_id])
short = send("CreateDbInstance", instance_request("i1"))
fault("a two-character name is refused", short, 400, "ValidationException",
      "name must have length between 3 and 40.")

# Update, reboot and tags on the instance.
updated = send("UpdateDbInstance", {"identifier": instance_id, "dbInstanceType": "db.influx.2xlarge"})
expect("instance update answers UPDATING_INSTANCE_TYPE", updated[0] == 200
       and updated[1]["status"] == "UPDATING_INSTANCE_TYPE", updated[:2])
expect("instance update holds no password", not leaks(updated))
read = send("GetDbInstance", {"identifier": instance_id})
expect("instance update is stored", read[1]["status"] == "AVAILABLE"
       and read[1]["dbInstanceType"] == "db.influx.2xlarge", read[:2])
rebooted = send("RebootDbInstance", {"identifier": instance_id})
expect("instance reboot answers REBOOTING", rebooted[0] == 200 and rebooted[1]["status"] == "REBOOTING"
       and rebooted[1]["id"] == instance_id, rebooted[:2])
expect("instance reboot keeps AVAILABLE", send("GetDbInstance", {"identifier": instance_id})[1]["status"] == "AVAILABLE")

expect("tags of the create", send("ListTagsForResource", {"resourceArn": instance_arn})[1] == {"tags": {"team": "metrics"}})
expect("tag resource", send("TagResource", {"resourceArn": instance_arn, "tags": {"owner": "metrics-team"}})[:2] == (200, {}))
expect("tags listed", send("ListTagsForResource", {"resourceArn": instance_arn})[1]
       == {"tags": {"team": "metrics", "owner": "metrics-team"}})
expect("untag resource", send("UntagResource", {"resourceArn": instance_arn, "tagKeys": ["owner"]})[:2] == (200, {}))
expect("tag removed", send("ListTagsForResource", {"resourceArn": instance_arn})[1] == {"tags": {"team": "metrics"}})
fault("tags of a foreign ARN", send("ListTagsForResource", {"resourceArn": "arn:aws:s3:::x"}), 400,
      "ValidationException", "resourceArn is not a valid Timestream for InfluxDB ARN.")

# --- AC-3: a cluster and its members ------------------------------------------
cluster = send("CreateDbCluster", {"name": "smoke-cluster", "password": PASS, "dbInstanceType": "db.influx.medium",
                                  "vpcSubnetIds": ["subnet-0aaaaaaaaaaa0aaaa", "subnet-0bbbbbbbbbbb0bbbb"],
                                  "vpcSecurityGroupIds": ["sg-0ccccccccccc0cccc"], "allocatedStorage": 20})
expect("cluster create answers CREATING", cluster[0] == 200 and cluster[1]["dbClusterStatus"] == "CREATING"
       and cluster[1]["dbClusterId"], cluster[:2])
expect("cluster create holds no password", not leaks(cluster))
cluster_id = cluster[1]["dbClusterId"]
read = send("GetDbCluster", {"dbClusterId": cluster_id})
expect("cluster get shows AVAILABLE", read[0] == 200 and read[1]["id"] == cluster_id
       and read[1]["status"] == "AVAILABLE" and read[1]["name"] == "smoke-cluster", read[:2])
expect("cluster get holds no password", not leaks(read))
cluster_arn = read[1]["arn"]
expect("cluster arn is a db-cluster ARN", ":db-cluster/" in cluster_arn, cluster_arn)

members = listed("ListDbInstancesForCluster", {"dbClusterId": cluster_id})
member_ids = [m["id"] for m in members]
expect("cluster has two members", len(member_ids) == 2 and all(m["status"] == "AVAILABLE" for m in members), members)
member = member_ids[0]
# ListDbInstances answers summaries, so membership is read as ids.
listed_ids = [i["id"] for i in listed("ListDbInstances", {})]
expect("members belong to the cluster and hold no password",
       all(m in listed_ids for m in member_ids) and not leaks(send("ListDbInstances", {})))

fault("AC-3 member update is refused", send("UpdateDbInstance", {"identifier": member, "dbInstanceType": "db.influx.2xlarge"}),
      400, "ConflictException", "DB instance %s belongs to DB cluster %s; update the DB cluster instead." % (member, cluster_id))
fault("AC-3 member delete is refused",
      send("DeleteDbInstance", {"identifier": member}), 400, "ConflictException",
      "DB instance %s belongs to DB cluster %s; nodes can't be removed individually, delete the DB cluster instead." % (member, cluster_id))
read = send("GetDbInstance", {"identifier": member})
expect("AC-3 the instance remains", read[0] == 200 and read[1]["status"] == "AVAILABLE"
       and [m["id"] for m in listed("ListDbInstancesForCluster", {"dbClusterId": cluster_id})] == member_ids, read[:2])

# Update, reboot and delete on a cluster answer a status only (upstream clusterStatusOnly).
updated = send("UpdateDbCluster", {"dbClusterId": cluster_id, "dbInstanceType": "db.influx.large"})
expect("cluster update answers UPDATING_INSTANCE_TYPE", updated[:2]
       == (200, {"dbClusterStatus": "UPDATING_INSTANCE_TYPE"}), updated[:2])
members = listed("ListDbInstancesForCluster", {"dbClusterId": cluster_id})
expect("cluster update reaches every member", send("GetDbCluster", {"dbClusterId": cluster_id})[1]["dbInstanceType"] == "db.influx.large"
       and all(m["dbInstanceType"] == "db.influx.large" for m in members), members)
rebooted = send("RebootDbCluster", {"dbClusterId": cluster_id})
expect("cluster reboot answers REBOOTING", rebooted[:2] == (200, {"dbClusterStatus": "REBOOTING"}))
fault("cluster reboot names a node outside the cluster", send("RebootDbCluster", {"dbClusterId": cluster_id, "instanceIds": [instance_id]}),
      400, "ResourceNotFoundException", "The requested resource %s was not found or does not exist." % instance_id)
fault("cluster duplicate name", send("CreateDbCluster", {"name": "smoke-cluster", "dbInstanceType": "db.influx.medium",
      "vpcSubnetIds": ["subnet-0aaaaaaaaaaa0aaaa"], "vpcSecurityGroupIds": ["sg-0ccccccccccc0cccc"], "allocatedStorage": 20}),
      400, "ConflictException", "A DB cluster named smoke-cluster already exists.")

# --- AC-4: a backup and a restore ---------------------------------------------
backup = send("CreateDbBackup", {"name": "smoke-backup", "dbResourceId": instance_id, "retentionDays": 7})
expect("backup create answers IN_PROGRESS", backup[0] == 200 and backup[1]["status"] == "IN_PROGRESS"
       and backup[1]["name"] == "smoke-backup" and backup[1]["dbResourceId"] == instance_id, backup[:2])
expect("backup create holds no password", not leaks(backup))
backup_id = backup[1]["id"]
backup_arn = backup[1]["arn"]
read = send("GetDbBackup", {"identifier": backup_id})
expect("backup get shows COMPLETED", read[0] == 200 and read[1]["id"] == backup_id
       and read[1]["status"] == "COMPLETED" and read[1]["type"] == "ON_DEMAND"
       and read[1]["dbInstanceType"] == "db.influx.2xlarge", read[:2])
expect("backup get holds no password", not leaks(read))
expect("backup list", [b["id"] for b in listed("ListDbBackups", {})] == [backup_id]
       and listed("ListDbBackups", {"dbResourceId": cluster_id}) == [])
fault("backup duplicate name", send("CreateDbBackup", {"name": "smoke-backup", "dbResourceId": instance_id}), 400,
      "ConflictException", "A backup named smoke-backup already exists.")
expect("backup tags", send("TagResource", {"resourceArn": backup_arn, "tags": {"keep": "week"}})[:2] == (200, {})
       and send("ListTagsForResource", {"resourceArn": backup_arn})[1] == {"tags": {"keep": "week"}})

restored = send("RestoreFromDbBackup", {"name": "smoke-restored", "dbBackupId": backup_id, "tags": {"origin": "backup"}})
expect("restore answers RESTORING", restored[0] == 200 and restored[1]["restoreStatus"] == "RESTORING"
       and restored[1]["resourceType"] == "DB_INSTANCE" and restored[1]["engineType"] == "INFLUXDB_V2", restored[:2])
restored_id = restored[1]["restoredDbResourceId"]
expect("restore has its own id", restored_id and restored_id != instance_id, restored_id)
source = send("GetDbInstance", {"identifier": instance_id})[1]
read = send("GetDbInstance", {"identifier": restored_id})
same = [k for k in ("dbInstanceType", "dbStorageType", "allocatedStorage", "deploymentType", "port",
                    "vpcSubnetIds", "vpcSecurityGroupIds", "publiclyAccessible")]
expect("AC-4 the restored instance has the source settings", read[0] == 200 and read[1]["name"] == "smoke-restored"
       and read[1]["status"] == "AVAILABLE" and all(read[1][k] == source[k] for k in same),
       {k: (read[1].get(k), source.get(k)) for k in same})
expect("restore holds no password", not leaks(restored) and not leaks(read))
expect("restore takes the request's tags", send("ListTagsForResource", {"resourceArn": read[1]["arn"]})[1]
       == {"tags": {"origin": "backup"}})

# --- Deletes and not-found answers --------------------------------------------
fault("get a missing instance", send("GetDbInstance", {"identifier": "ffffffffffffffff"}), 400,
      "ResourceNotFoundException", "The requested resource ffffffffffffffff was not found or does not exist.")
gone = send("DeleteDbBackup", {"identifier": backup_id})
expect("delete backup answers DELETING", gone[0] == 200 and gone[1]["status"] == "DELETING"
       and gone[1]["id"] == backup_id, gone[:2])
expect("delete backup again is not found", send("DeleteDbBackup", {"identifier": backup_id})[0] == 400
       and listed("ListDbBackups", {}) == [])
expect("delete cluster answers DELETING", send("DeleteDbCluster", {"dbClusterId": cluster_id})[:2]
       == (200, {"dbClusterStatus": "DELETING"}))
expect("cluster delete removes the members", send("GetDbCluster", {"dbClusterId": cluster_id})[0] == 400
       and send("GetDbInstance", {"identifier": member})[0] == 400
       and send("ListTagsForResource", {"resourceArn": cluster_arn})[0] == 400)
for name, ident in (("instance", instance_id), ("restored instance", restored_id)):
    gone = send("DeleteDbInstance", {"identifier": ident})
    expect("delete %s answers DELETING" % name, gone[0] == 200 and gone[1]["status"] == "DELETING"
           and send("GetDbInstance", {"identifier": ident})[0] == 400, gone[:2])
expect("instance delete drops its tags", send("ListTagsForResource", {"resourceArn": instance_arn})[0] == 400)
fault("unknown operation", send("NoSuchOperation", {}), 404, "UnknownOperationException",
      "Unknown operation: AmazonTimestreamInfluxDB.NoSuchOperation")
fault("bad next token", send("ListDbInstances", {"nextToken": "not-a-token"}), 400,
      "ValidationException", "Invalid nextToken.")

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
    $remote = "/app/laws/.paul/runs/_timestreaminfluxdb_smoke.py"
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
    & sshq --timeout 20s $BuildHost "rm -f /app/laws/.paul/runs/_timestreaminfluxdb_smoke.py" 2>$null | Out-Null
}
