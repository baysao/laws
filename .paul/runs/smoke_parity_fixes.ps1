# Live smoke for the routing, tag and EC2 fixes of plan 01-42 (script written by 01-43).
#
# The server is built and run on the build host only, so this script writes the
# smoke body into .paul/runs/ (mirrored by mutagen), runs it there through sshq,
# and prints its PASS/FAIL lines. The body starts a server without --persist on a
# free port, so every store is empty, and sends each JSON body as raw bytes with
# `curl --data-binary @file`. EC2 uses the Query API (POST / with Action=...
# form fields). A request names its service with a dummy SigV4 Authorization
# header whose credential scope is read and whose signature is not verified.
# Every ARN, id and user code is read from a response. Error answers are checked
# on their exact HTTP status, code and message. Only the process started here is
# stopped.
#
#   powershell -File .paul/runs/smoke_parity_fixes.ps1 [-Host 103.93.92.38]
param(
    [string]$BuildHost = '103.93.92.38'
)
$ErrorActionPreference = 'Stop'

$body = Join-Path $PSScriptRoot '_parity_fixes_smoke.py'
$log = Join-Path $PSScriptRoot 'parity-fixes-smoke.txt'

$smoke = @'
import base64, html, json, os, re, socket, subprocess, sys, tempfile, time, urllib.parse

exe = os.environ.get("LAWS_BIN", "/app/laws-target/debug/laws")
if not os.path.exists(exe):
    print("FAIL no server binary at " + exe)
    sys.exit(1)
s = socket.socket()
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
s.close()
base = "http://127.0.0.1:%d" % port
tmp = tempfile.mkdtemp(prefix="parity-smoke-")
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
    """The dummy SigV4 header for a service; None sends the request unsigned."""
    if service is None:
        return []
    return ["-H", "Authorization: AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/%s/aws4_request,"
           " SignedHeaders=host, Signature=00" % service]

def send(method, path, service=None, raw=None, headers=()):
    """Sends raw bytes as the body; returns (status, raw response bytes, decoded JSON or None)."""
    src = os.path.join(tmp, "req.bin")
    dst = os.path.join(tmp, "res.bin")
    with open(src, "wb") as f:
        f.write(raw or b"")
    cmd = ["curl", "-sS", "-o", dst, "-w", "%{http_code}", "--max-time", "20", "-X", method,
           "--data-binary", "@" + src, "-D", dst + ".h"] + auth(service)
    for header in headers:
        cmd += ["-H", header]
    status = subprocess.run(cmd + [base + path], capture_output=True, text=True).stdout.strip()
    with open(dst, "rb") as f:
        body = f.read()
    try:
        decoded = json.loads(body) if body else None
    except ValueError:
        decoded = None
    return int(status or 0), body, decoded

def rest(method, path, service, body=None, headers=("Content-Type: application/json",)):
    """One JSON body as raw bytes; returns (status, decoded body)."""
    raw = None if body is None else json.dumps(body).encode("utf-8")
    status, _, decoded = send(method, path, service, raw, headers)
    return status, decoded

def tag_path(arn):
    return "/tags/" + urllib.parse.quote(arn, safe=":")

def expect(name, cond, detail=""):
    if cond:
        print("PASS " + name)
    else:
        print("FAIL " + name + ": " + str(detail))
        fail[0] += 1

def fault(name, got, status, kind, message):
    expect(name, got[0] == status and isinstance(got[1], dict)
           and got[1].get("__type") == kind and got[1].get("message") == message,
           "want %d %s %r, got %s" % (status, kind, message, got))

def xml_field(text, tag):
    """The text of the first <tag>...</tag>, with its XML escapes undone."""
    import html
    start = text.find("<%s>" % tag)
    return "" if start < 0 else html.unescape(text[start + len(tag) + 2:text.find("</%s>" % tag)])

def xml_error(name, got, status, code, message, bucket=None):
    """got is (status, raw bytes); the answer is S3's or the Query API's XML error."""
    text = got[1].decode("utf-8", "replace")
    ok = got[0] == status and xml_field(text, "Code") == code and xml_field(text, "Message") == message
    if bucket is not None:
        ok = ok and xml_field(text, "BucketName") == bucket
    expect(name, ok, "want %d %s %r, got %s" % (status, code, message, got))

# --- AC-1: S3 keeps its bucket names ---------------------------------------------
names = ["token", "device", "authorize", "signing-jobs", "signing-profiles", "signing-platforms",
         "revocations", "get-control", "list-controls", "client"]
for name in names:
    expect("AC-1 bucket %s is created" % name, send("PUT", "/" + name, "s3")[:2] == (200, b""),
           send("PUT", "/" + name, "s3")[:2])
made = send("PUT", "/client/register", "s3", b"x")
expect("AC-1 object register is written to bucket client", made[0] == 200, made[:2])
status, body, _ = send("GET", "/", "s3")
listed = body.decode("utf-8", "replace")
expect("AC-1 ListBuckets answers 200 XML", status == 200 and "<ListAllMyBucketsResult" in listed, (status, listed))
for name in names + ["client"]:
    expect("AC-1 %s is in ListBuckets" % name, "<Name>%s</Name>" % name in listed, listed)
read = send("GET", "/client/register", "s3")
expect("AC-1 the object reads back", read[:2] == (200, b"x"), read[:2])
# The token bucket exists now, so the unsigned request follows S3's own rule for a bucket owned twice.
owned = send("PUT", "/token", None)
expect("AC-1 unsigned PUT /token reaches S3 (409 BucketAlreadyOwnedByYou)", (owned[0], xml_field(
    owned[1].decode("utf-8", "replace"), "Code")) == (409, "BucketAlreadyOwnedByYou"), owned[:2])
gone = send("DELETE", "/token", "s3")
unsigned = send("PUT", "/token", None)
expect("AC-1 unsigned PUT /token is 200 once the bucket is gone", gone[0] == 204 and unsigned[0] == 200,
       (gone[:2], unsigned[:2]))

# --- AC-2: the moved services still answer --------------------------------------
profile = rest("PUT", "/signing-profiles/demo", "signer", {"platformId": "AWSLambda-SHA384-ECDSA"})
expect("AC-2 Signer creates a profile signed for signer", profile[0] == 200
       and str(profile[1].get("profileVersionArn", "")).startswith("arn:aws:signer:"), profile)
jobs = rest("GET", "/signing-jobs", "signer")
expect("AC-2 Signer lists signing jobs signed for signer", jobs[0] == 200 and jobs[1] == {"jobs": []}, jobs)
controls = rest("POST", "/list-controls", "controlcatalog", {})
expect("AC-2 Control Catalog lists controls signed for controlcatalog", controls[0] == 200
       and len(controls[1].get("Controls") or []) > 0, controls[:1])
get_control = rest("POST", "/get-control", "controlcatalog",
                   {"ControlArn": "arn:aws:controlcatalog:::control/503uicglhjkokaajywfpt6ros"})
expect("AC-2 Control Catalog get-control answers", get_control[0] == 200
       and (get_control[1] or {}).get("Arn") == "arn:aws:controlcatalog:::control/503uicglhjkokaajywfpt6ros", get_control[:1])

client = rest("POST", "/client/register", None, {"clientName": "smoke", "clientType": "public"})
expect("AC-2 OIDC registers a client unsigned", client[0] == 200
       and bool((client[1] or {}).get("clientId")) and bool((client[1] or {}).get("clientSecret")), client)
device = rest("POST", "/device_authorization", None, {
    "clientId": (client[1] or {}).get("clientId"), "clientSecret": (client[1] or {}).get("clientSecret"),
    "startUrl": "https://example.awsapps.com/start"})
expect("AC-2 OIDC starts device authorization unsigned", device[0] == 200
       and bool((device[1] or {}).get("userCode")), device)
user_code = urllib.parse.quote((device[1] or {}).get("userCode", ""))
opened = send("GET", "/device?user_code=" + user_code, None)
expect("AC-2 OIDC /device opens as a plain browser GET", opened[0] == 200, opened[:2])
token = rest("POST", "/token", None, {})
expect("AC-2 OIDC /token answers unsigned", token[0] == 400 and "error" in (token[1] or {}), token)
authorize = send("GET", "/authorize?" + urllib.parse.urlencode({
    "client_id": (client[1] or {}).get("clientId"), "client_secret": (client[1] or {}).get("clientSecret"),
    "redirect_uri": "http://127.0.0.1:1/callback",
    "code_challenge": base64.urlsafe_b64encode(b"smoke-challenge-0123456789abcdef0123456789").decode().rstrip("=")}), None)
# The answer is a 303 whose Location carries the authorization code.
with open(os.path.join(tmp, "res.bin.h"), "rb") as f:
    location = [line for line in f.read().decode("utf-8", "replace").lower().splitlines() if line.startswith("location:")]
location = location[0] if location else ""
expect("AC-2 OIDC /authorize answers unsigned with a code", authorize[0] == 303 and "code=" in location,
       (authorize[0], location, authorize[1][:200]))

for method, path, service in [("GET", "/_signer/signing-jobs", None), ("GET", "/_signer/signing-jobs", "s3"),
                              ("GET", "/_signer/signing-jobs", "ec2"),
                              ("POST", "/_controlcatalog/list-controls", "s3"),
                              ("GET", "/_sso-oidc/device", None), ("POST", "/_sso-oidc/token", None),
                              ("GET", "/_sso-oidc/device", "s3"), ("GET", "/_sso-oidc/device", "signer"),
                              ("POST", "/_sso-oidc/client/register", "s3")]:
    xml_error("AC-2 %s %s [%s] is refused" % (method, path, service), send(method, path, service, b"{}"), 400,
              "InvalidBucketName", "The specified bucket is not valid.", path.split("/")[1])

# --- AC-3: AppIntegrations at the root -------------------------------------------
ai = "app-integrations"
event = rest("POST", "/eventIntegrations", ai, {"Name": "smoke", "EventBridgeBus": "bus",
                                                "EventFilter": {"Source": "src"}})
expect("AC-3 event integration is created", event[0] == 200 and str((event[1] or {}).get("EventIntegrationArn", ""))
       .startswith("arn:aws:app-integrations:"), event)
event_arn = (event[1] or {}).get("EventIntegrationArn", "")
got = rest("GET", "/eventIntegrations/smoke", ai)
expect("AC-3 event integration is read", got[0] == 200 and (got[1] or {}).get("Name") == "smoke"
       and (got[1] or {}).get("EventIntegrationArn") == event_arn, got)
listed = rest("GET", "/eventIntegrations", ai)
expect("AC-3 event integrations are listed", listed[0] == 200
       and [e.get("Name") for e in (listed[1] or {}).get("EventIntegrations") or []] == ["smoke"], listed)
expect("AC-3 event integration is updated", rest("PATCH", "/eventIntegrations/smoke", ai,
       {"Description": "new"})[0] == 200, rest("PATCH", "/eventIntegrations/smoke", ai, {"Description": "new"}))
expect("AC-3 the update is read", rest("GET", "/eventIntegrations/smoke", ai)[1].get("Description") == "new")

data = rest("POST", "/dataIntegrations", ai, {"Name": "d", "KmsKey": "k", "SourceURI": "s3://b"})
expect("AC-3 data integration is created", data[0] == 200 and bool((data[1] or {}).get("Id"))
       and str((data[1] or {}).get("Arn", "")).startswith("arn:aws:app-integrations:"), data)
data_id = (data[1] or {}).get("Id", "")
got = rest("GET", "/dataIntegrations/" + data_id, ai)
expect("AC-3 data integration is read", got[0] == 200 and (got[1] or {}).get("Id") == data_id, got)
listed = rest("GET", "/dataIntegrations", ai)
expect("AC-3 data integrations are listed", listed[0] == 200
       and [d.get("Arn") for d in (listed[1] or {}).get("DataIntegrations") or []]
       == [(data[1] or {}).get("Arn")], listed)
expect("AC-3 data integration is updated", rest("PATCH", "/dataIntegrations/" + data_id, ai,
       {"Description": "new"})[0] == 200)
expect("AC-3 the data update is read", rest("GET", "/dataIntegrations/" + data_id, ai)[1].get("Description") == "new")

# --- AC-4: tags through /tags/{arn} ----------------------------------------------
vec = "s3vectors"
bucket = rest("POST", "/CreateVectorBucket", vec, {"vectorBucketName": "smoke"})
expect("AC-4 vector bucket is created", bucket[0] == 200
       and str((bucket[1] or {}).get("vectorBucketArn", "")).startswith("arn:aws:s3vectors:"), bucket)
index = rest("POST", "/CreateIndex", vec, {"vectorBucketName": "smoke", "indexName": "idx", "dimension": 3})
expect("AC-4 vector index is created", index[0] == 200
       and str((index[1] or {}).get("indexArn", "")).startswith("arn:aws:s3vectors:"), index)
bucket_arn = (bucket[1] or {}).get("vectorBucketArn", "")
index_arn = (index[1] or {}).get("indexArn", "")

def tag_round_trip(label, arn, service):
    path = tag_path(arn)
    expect("AC-4 %s is tagged" % label, rest("POST", path, service, {"tags": {"env": "test", "team": "a b"}})
           == (200, {}), rest("POST", path, service, {"tags": {"env": "test", "team": "a b"}}))
    expect("AC-4 %s lists both tags" % label, rest("GET", path, service)
           == (200, {"tags": {"env": "test", "team": "a b"}}), rest("GET", path, service))
    expect("AC-4 %s accepts an empty tag map" % label, rest("POST", path, service, {"tags": {}}) == (200, {}))
    expect("AC-4 %s is untagged" % label, rest("DELETE", path + "?tagKeys=team", service) == (200, {}))
    expect("AC-4 %s lists the remaining tag" % label, rest("GET", path, service) == (200, {"tags": {"env": "test"}}),
           rest("GET", path, service))

tag_round_trip("vector bucket", bucket_arn, vec)
tag_round_trip("vector index", index_arn, vec)
tag_round_trip("event integration", event_arn, ai)
expect("AC-4 the tags show in AppIntegrations Get", rest("GET", "/eventIntegrations/smoke", ai)[1].get("Tags")
       == {"env": "test"})

for label, arn in [("bucket", bucket_arn + "x"), ("index", index_arn + "x"),
                   ("index in another region", index_arn.replace("us-east-1", "eu-west-1"))]:
    fault("AC-4 unknown S3 Vectors %s ARN is 404" % label, rest("GET", "/tags/" + arn, vec), 404,
          "NotFoundException", "The specified vector bucket could not be found" if label == "bucket"
          else "The specified vector index could not be found")
fault("AC-4 S3 Vectors tag without a map", rest("POST", tag_path(bucket_arn), vec, {}), 400, "ValidationException",
      "1 validation error detected: Value at 'tags' failed to satisfy constraint: Member must not be null")
fault("AC-4 S3 Vectors untag without tagKeys", rest("DELETE", tag_path(bucket_arn), vec), 400, "ValidationException",
      "1 validation error detected: Value at 'tagKeys' failed to satisfy constraint: Member must not be null")
fault("AC-4 unknown AppIntegrations ARN", rest("GET", "/tags/" + event_arn + "x", ai), 404,
      "ResourceNotFoundException", "Resource %sx does not exist." % event_arn)

# Backup, OAM and Signer ARNs behave exactly as before.
backup = "/tags/arn:aws:backup:us-east-1:000000000000:backup-vault:v"
expect("AC-4 Backup lists an untagged vault as before", rest("GET", backup, "backup") == (200, {"Tags": {}}),
       rest("GET", backup, "backup"))
status, raw, _ = send("POST", backup, "backup", b'{"Tags":{"a":"b"}}', ("Content-Type: application/json",))
expect("AC-4 Backup tags as before (204)", (status, raw) == (204, b""), (status, raw))
expect("AC-4 Backup lists the tag as before", rest("GET", backup, "backup") == (200, {"Tags": {"a": "b"}}),
       rest("GET", backup, "backup"))
expect("AC-4 Backup DELETE /tags/{arn} is 404 as before", rest("DELETE", backup + "?tagKeys=a", "backup")[0] == 404,
       rest("DELETE", backup + "?tagKeys=a", "backup"))
sink = rest("POST", "/CreateSink", "oam", {"Name": "tagged"})
expect("AC-4 OAM sink is created", sink[0] == 200 and bool((sink[1] or {}).get("Arn")), sink)
sink_path = tag_path((sink[1] or {}).get("Arn", ""))
expect("AC-4 OAM tags as before", rest("PUT", sink_path, "oam", {"Tags": {"a": "b"}}) == (200, {}),
       rest("PUT", sink_path, "oam", {"Tags": {"a": "b"}}))
expect("AC-4 OAM lists as before", rest("GET", sink_path, "oam") == (200, {"Tags": {"a": "b"}}), rest("GET", sink_path, "oam"))
expect("AC-4 OAM untags as before", rest("DELETE", sink_path + "?tagKeys=a", "oam") == (200, {}),
       rest("DELETE", sink_path + "?tagKeys=a", "oam"))
profile_arn = (profile[1] or {}).get("arn", "")
expect("AC-2 the profile answer carries an arn", bool(profile_arn), profile)
tag_round_trip("signer profile", profile_arn, "signer")

# --- AC-3: deleting ---------------------------------------------------------------
expect("AC-3 event integration is deleted", rest("DELETE", "/eventIntegrations/smoke", ai) == (200, {}))
fault("AC-3 a deleted event integration is 404", rest("GET", "/eventIntegrations/smoke", ai), 404,
      "ResourceNotFoundException", "Event integration smoke does not exist.")
expect("AC-3 the deleted event integration is not listed", rest("GET", "/eventIntegrations", ai)
       == (200, {"EventIntegrations": []}), rest("GET", "/eventIntegrations", ai))
expect("AC-3 data integration is deleted", rest("DELETE", "/dataIntegrations/" + data_id, ai) == (200, {}))
fault("AC-3 a deleted data integration is 404", rest("GET", "/dataIntegrations/" + data_id, ai), 404,
      "ResourceNotFoundException", "Data integration %s does not exist." % data_id)
expect("AC-3 the deleted data integration is not listed", rest("GET", "/dataIntegrations", ai)
       == (200, {"DataIntegrations": []}), rest("GET", "/dataIntegrations", ai))

# --- AC-5 and AC-6: EC2 -------------------------------------------------------------
FORM = ("Content-Type: application/x-www-form-urlencoded",)

def ec2(fields):
    """Query API: POST / with Action=... form fields, signed for ec2. Returns (status, XML text)."""
    status, body, _ = send("POST", "/", "ec2", urllib.parse.urlencode(fields).encode("utf-8"), FORM)
    return status, body.decode("utf-8", "replace")

def states(text):
    """The <name> of every instanceState, currentState and previousState element, in order."""
    return [html.unescape(name) for name in
            re.findall(r"<(?:instanceState|currentState|previousState)>.*?<name>(.*?)</name>", text, re.S)]

status, run = ec2({"Version": "2016-11-15", "Action": "RunInstances", "ImageId": "ami-1",
                   "MinCount": "1", "MaxCount": "1"})
instance = xml_field(run, "instanceId")
expect("AC-5 RunInstances answers 200 pending", status == 200 and states(run) == ["pending"], (status, states(run)))
expect("AC-5 RunInstances returns an instance id", instance.startswith("i-"), run)
status, described = ec2({"Version": "2016-11-15", "Action": "DescribeInstances", "InstanceId.1": instance})
expect("AC-5 a launched instance settles to running", status == 200 and states(described) == ["running"], (status, states(described)))

def ssh_line():
    """A 2048-bit RSA SSH public key line: generated with cryptography, else built from the embedded PEM."""
    pem = """MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqDxK94AKGcEPC4gLMcT6
OOH2hdaW4zPJik4hFxLgqmWIasP+RV662F/EDweg2LA0pl7VqyaG/byeHzuuxKBN
OBU0UQNCRYfmPZ/6JtRA5ur/7GxmhORBjwaI8bvpMKfKUHq2pBrVy3FXBXdgpgN+
c40OykkyLjICUuPX9+mjnS5Wzcp+l/eprp40ZLrSYQVumJTfqD7050Vol4C9PEAU
ZzdxP4/Bk9FpEK4necCrwhRVInHGlygQ8/5UISzLvTFztIUilVc4cSWNzlQSqKUF
ZupQokQe9j8OPvN7gtUIvwhO9JVbHGeEtQZrS7T1dn8eMRtfaRuDRnNRz5AzSn9Y
gQIDAQAB"""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        numbers = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_numbers()
    except ImportError:
        # The same two numbers from the DER SubjectPublicKeyInfo of the embedded key.
        from subprocess import run as _run
        der = base64.b64decode("".join(_run(["openssl", "pkey", "-pubin", "-inform", "PEM", "-outform", "DER"],
                                            input=("-----BEGIN PUBLIC KEY-----\n"
                                                   + "\n".join(pem[i:i + 64] for i in range(0, len(pem), 64))
                                                   + "\n-----END PUBLIC KEY-----\n").encode(),
                                            capture_output=True).stdout))
        def read_int(pos):
            # DER INTEGER at pos: tag, a one- or two-byte length, the bytes.
            size = der[pos + 1] if der[pos + 1] < 128 else int.from_bytes(der[pos + 2:pos + 4], "big")
            start = pos + 2 + (0 if der[pos + 1] < 128 else 2)
            return int.from_bytes(der[start:start + size], "big"), start + size
        # SEQUENCE | AlgorithmIdentifier (15 bytes) | BIT STRING header | SEQUENCE | INTEGER n, INTEGER e
        n, at = read_int(4 + 15 + 5 + 4)
        e, _ = read_int(at)
        numbers = type("N", (), {"n": n, "e": e})()
    # Both numbers are sent with a leading zero byte, as the server's reader requires for a positive value.
    n = b"\x00" + numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    e = b"\x00" + numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    def field(value):
        value = value if isinstance(value, bytes) else str(value).encode("utf-8")
        return len(value).to_bytes(4, "big") + value
    blob = field("ssh-rsa") + field(e) + field(n)
    return "ssh-rsa " + base64.b64encode(blob).decode("ascii")

CONNECT = ("Content-Type: application/x-amz-json-1.1", "X-Amz-Target: AWSEC2InstanceConnectService.SendSSHPublicKey")
key = {"InstanceId": instance, "InstanceOSUser": "ubuntu", "SSHPublicKey": ssh_line()}
sent = rest("POST", "/", "ec2-instance-connect", key, CONNECT)
expect("AC-6 SendSSHPublicKey succeeds on a running instance", sent[0] == 200 and (sent[1] or {}).get("Success") is True,
       sent)
status, stopped = ec2({"Version": "2016-11-15", "Action": "StopInstances", "InstanceId.1": instance})
expect("AC-5 StopInstances answers stopping from running", status == 200 and states(stopped) == ["stopping", "running"],
       (status, states(stopped)))
status, described = ec2({"Version": "2016-11-15", "Action": "DescribeInstances", "InstanceId.1": instance})
expect("AC-5 a stopped instance settles to stopped", status == 200 and states(described) == ["stopped"], (status, described))
fault("AC-6 SendSSHPublicKey on a stopped instance is 400", rest("POST", "/", "ec2-instance-connect", key, CONNECT), 400,
      "EC2InstanceStateInvalidException", "Instance %s is not in a valid state for this operation: stopped" % instance)
status, started = ec2({"Version": "2016-11-15", "Action": "StartInstances", "InstanceId.1": instance})
expect("AC-5 StartInstances answers pending from stopped", status == 200 and states(started) == ["pending", "stopped"],
       (status, states(started)))
status, described = ec2({"Version": "2016-11-15", "Action": "DescribeInstances", "InstanceId.1": instance})
expect("AC-5 a started instance settles to running", status == 200 and states(described) == ["running"], (status, described))
status, terminated = ec2({"Version": "2016-11-15", "Action": "TerminateInstances", "InstanceId.1": instance})
expect("AC-5 TerminateInstances answers shutting-down from running", status == 200
       and states(terminated) == ["shutting-down", "running"], (status, states(terminated)))
status, described = ec2({"Version": "2016-11-15", "Action": "DescribeInstances", "InstanceId.1": instance})
expect("AC-5 a terminated instance settles to terminated", status == 200 and states(described) == ["terminated"],
       (status, described))
status, refused = ec2({"Version": "2016-11-15", "Action": "StartInstances", "InstanceId.1": instance})
xml_error("AC-5 starting a terminated instance is 400", (status, refused.encode("utf-8")), 400, "IncorrectInstanceState",
          "The instance '%s' is not in a state from which it can be started." % instance)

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
    $remote = "/app/laws/.paul/runs/_parity_fixes_smoke.py"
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
    & sshq --timeout 20s $BuildHost "rm -f /app/laws/.paul/runs/_parity_fixes_smoke.py" 2>$null | Out-Null
}
