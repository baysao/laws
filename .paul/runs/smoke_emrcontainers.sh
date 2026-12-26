#!/usr/bin/env bash
# Live smoke for EMR on EKS (plan 01-36). Runs on the Linux build host against
# /app/laws-target/debug/laws: an EKS cluster, a virtual cluster and a job run,
# then AC-1..AC-5, a managed endpoint, a job template, a security configuration
# and tags. Every id and ARN is read from a create response.
#
#   bash .paul/runs/smoke_emrcontainers.sh
set -u

exe=${LAWS_BIN:-/app/laws-target/debug/laws}
curl=$(command -v curl)
python=$(command -v python3)
[ -x "$exe" ] || { echo "FAIL no server binary at $exe"; exit 1; }
[ -n "$curl" ] || { echo "FAIL curl not found"; exit 1; }
[ -n "$python" ] || { echo "FAIL python3 not found"; exit 1; }

# A free port on loopback.
port=""
for _ in $(seq 1 50); do
    candidate=$((20000 + RANDOM % 20000))
    if ! (exec 3<>"/dev/tcp/127.0.0.1/$candidate") 2>/dev/null; then port=$candidate; break; fi
    exec 3>&- 3<&- 2>/dev/null
done
[ -n "$port" ] || { echo "FAIL no free port"; exit 1; }
base="http://127.0.0.1:$port"
tmp=$(mktemp -d)
"$exe" --host 127.0.0.1 --port "$port" >"$tmp/server.log" 2>&1 &
pid=$!
# Only the process started here is stopped.
trap 'kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; rm -rf "$tmp"' EXIT

fail=0
# The scope is the signing service; '' sends the request unsigned.
send() {
    # $1 method, $2 path, $3 scope, $4 body file ('' for none); sets status and text
    local args=(-sS -X "$1" -w '\n%{http_code}' --max-time 20 "$base$2")
    if [ -n "$3" ]; then
        args+=(-H "Authorization: AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1/$3/aws4_request, SignedHeaders=host, Signature=00")
    fi
    if [ -n "${4:-}" ]; then
        args+=(-H 'Content-Type: application/json' --data-binary "@$4")
    fi
    local lines
    lines=$("$curl" "${args[@]}")
    status=${lines##*$'\n'}
    text=${lines%$'\n'*}
}

Expect() {
    # $1 name, $2 condition (0 or 1), $3 detail
    if [ "$2" -eq 0 ]; then
        echo "PASS $1"
    else
        echo "FAIL $1: $3"; fail=$((fail + 1))
    fi
}

# A JSON member of a response: J "$text" 'jobRun.state'
J() { "$python" -c 'import json,sys
value=json.loads(sys.argv[1])
for part in sys.argv[2].split("."):
    value = value[part] if isinstance(value, dict) else value[int(part)]
print(len(value) if isinstance(value, list) else value if not isinstance(value, dict) else json.dumps(value, sort_keys=True, separators=(",", ":")))' "$1" "$2" 2>/dev/null; }

# The response without the quoted id, to tell whether a list holds it.
Without() { local text=$1 id=$2; printf '%s' "${text//\"$id\"/}"; }

# A JSON member kept as compact JSON, lists included.
A() { "$python" -c 'import json,sys
value=json.loads(sys.argv[1])
for part in sys.argv[2].split("."):
    value = value[part] if isinstance(value, dict) else value[int(part)]
print(json.dumps(value, sort_keys=True, separators=(",", ":")))' "$1" "$2" 2>/dev/null; }

Json() { printf '%s' "$1" >"$tmp/body.json"; echo "$tmp/body.json"; }

ready=0
for _ in $(seq 1 60); do
    sleep 0.5
    if "$curl" -sS --max-time 2 "$base/dashboard" >/dev/null 2>&1; then ready=1; break; fi
done
[ "$ready" -eq 1 ] || { echo "FAIL server did not start"; cat "$tmp/server.log"; exit 1; }

emr=emr-containers
role='arn:aws:iam::000000000000:role/EMRContainersRole'
run_tag=$("$python" -c 'import uuid;print(uuid.uuid4().hex[:8])')
body=""

# ── EKS cluster the virtual clusters name ─────────────────────────────────────
file=$(Json "{\"name\":\"emr-smoke-$run_tag\",\"roleArn\":\"$role\"}")
send POST /clusters '' "$file"
eks="emr-smoke-$run_tag"
Expect 'eks cluster created' $([ "$status" = 200 ] || [ "$status" = 201 ]; echo $?) "$status $text"

# ── AC-1: a deleted virtual cluster reads as TERMINATED ───────────────────────
file=$(Json "{\"name\":\"vc-smoke-$run_tag\",\"containerProvider\":{\"type\":\"EKS\",\"id\":\"$eks\"},\"clientToken\":\"vc-$run_tag\",\"tags\":{\"team\":\"data\"}}"
)
send POST /virtualclusters "$emr" "$file"
vc=$(J "$text" id); vc_arn=$(J "$text" arn)
Expect 'AC-1 create virtual cluster' $([ "$status" = 200 ] && [[ "$vc" =~ ^[0-9a-z]{25}$ ]]; echo $?) "$status $text"

send GET "/virtualclusters/$vc" "$emr" ''
Expect 'AC-1 describe is RUNNING' $([ "$status" = 200 ] && [ "$(J "$text" virtualCluster.state)" = RUNNING ]; echo $?) "$status $text"

send DELETE "/virtualclusters/$vc" "$emr" ''
Expect 'AC-1 delete answers the id' $([ "$status" = 200 ] && [ "$(J "$text" id)" = "$vc" ]; echo $?) "$status $text"

send GET "/virtualclusters/$vc" "$emr" ''
Expect 'AC-1 deleted cluster is TERMINATED' $([ "$status" = 200 ] && [ "$(J "$text" virtualCluster.state)" = TERMINATED ]; echo $?) "$status $text"
Expect 'AC-1 deleted cluster keeps its ARN' $([ "$(J "$text" virtualCluster.arn)" = "$vc_arn" ]; echo $?) "$status $text"

send GET "/virtualclusters?states=TERMINATED" "$emr" ''
Expect 'AC-1 listed under TERMINATED' $([ "$status" = 200 ] && [ "$text" != "$(Without "$text" $vc)" ]; echo $?) "$status $text"
send GET "/virtualclusters?states=RUNNING" "$emr" ''
Expect 'AC-1 not listed under RUNNING' $([ "$status" = 200 ] && [ "$text" = "$(Without "$text" $vc)" ]; echo $?) "$status $text"

# ── AC-2: a run completes once submitted, with created and finished times ─────
file=$(Json "{\"name\":\"vc-run-$run_tag\",\"containerProvider\":{\"type\":\"EKS\",\"id\":\"$eks\"},\"clientToken\":\"vc-run-$run_tag\"}")
send POST /virtualclusters "$emr" "$file"
vc2=$(J "$text" id); vc2_arn=$(J "$text" arn)

file=$(Json "{\"name\":\"etl\",\"executionRoleArn\":\"$role\",\"releaseLabel\":\"emr-7.1.0\",\"jobDriver\":{\"sparkSubmitJobDriver\":{\"entryPoint\":\"s3://bucket/main.py\"}},\"clientToken\":\"run-$run_tag\"}")
send POST "/virtualclusters/$vc2/jobruns" "$emr" "$file"
run=$(J "$text" id)
Expect 'AC-2 start job run' $([ "$status" = 200 ] && [[ "$run" =~ ^[0-9a-z]{19}$ ]]; echo $?) "$status $text"
Expect 'AC-2 run ARN nests under its virtual cluster' $([ "$(J "$text" arn)" = "$vc2_arn/jobruns/$run" ]; echo $?) "$text"

for _ in 1 2 3; do
    send GET "/virtualclusters/$vc2/jobruns/$run" "$emr" ''
    state=$(J "$text" jobRun.state); created=$(J "$text" jobRun.createdAt); finished=$(J "$text" jobRun.finishedAt)
done
Expect 'AC-2 final state is COMPLETED' $([ "$status" = 200 ] && [ "$state" = COMPLETED ]; echo $?) "$status $text"
Expect 'AC-2 created and finished times' $([[ "$created" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] && [[ "$finished" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]; echo $?) "$created $finished"

# A cluster EKS does not have fails the run, not the request.
file=$(Json "{\"name\":\"vc-gone-$run_tag\",\"containerProvider\":{\"type\":\"EKS\",\"id\":\"no-such-cluster-$run_tag\"},\"clientToken\":\"vc-gone-$run_tag\"}")
send POST /virtualclusters "$emr" "$file"
vc_gone=$(J "$text" id)
file=$(Json "{\"name\":\"gone\",\"executionRoleArn\":\"$role\",\"releaseLabel\":\"emr-7.1.0\",\"jobDriver\":{\"sparkSubmitJobDriver\":{\"entryPoint\":\"s3://bucket/main.py\"}},\"clientToken\":\"gone-$run_tag\"}")
send POST "/virtualclusters/$vc_gone/jobruns" "$emr" "$file"
run_gone=$(J "$text" id)
send GET "/virtualclusters/$vc_gone/jobruns/$run_gone" "$emr" ''
Expect 'missing EKS cluster fails the run' $([ "$status" = 200 ] && [ "$(J "$text" jobRun.stateDetails)" = "Cluster no-such-cluster-$run_tag does not exist." ] && [ "$(J "$text" jobRun.failureReason)" = CLUSTER_UNAVAILABLE ]; echo $?) "$status $text"

# ── AC-3: cancel of a finished run ────────────────────────────────────────────
send DELETE "/virtualclusters/$vc2/jobruns/$run" "$emr" ''
Expect 'AC-3 cancel is ValidationException' $([ "$status" = 400 ] && [ "$(J "$text" __type)" = ValidationException ]; echo $?) "$status $text"
Expect 'AC-3 message names the run and its state' $([ "$(J "$text" message)" = "Job run $run is COMPLETED and can't be cancelled." ]; echo $?) "$status $text"
send GET "/virtualclusters/$vc2/jobruns/$run" "$emr" ''
Expect 'AC-3 the run is still COMPLETED' $([ "$(J "$text" jobRun.state)" = COMPLETED ]; echo $?) "$status $text"

# ── AC-4: idempotent by clientToken ───────────────────────────────────────────
file=$(Json "{\"name\":\"etl\",\"executionRoleArn\":\"$role\",\"releaseLabel\":\"emr-7.1.0\",\"jobDriver\":{\"sparkSubmitJobDriver\":{\"entryPoint\":\"s3://bucket/main.py\"}},\"clientToken\":\"run-$run_tag\"}")
send POST "/virtualclusters/$vc2/jobruns" "$emr" "$file"
Expect 'AC-4 same clientToken gives the same run id' $([ "$status" = 200 ] && [ "$(J "$text" id)" = "$run" ]; echo $?) "$status $text"
send GET "/virtualclusters/$vc2/jobruns" "$emr" ''
Expect 'AC-4 one run is listed' $([ "$status" = 200 ] && [ "$(J "$text" jobRuns)" = "1" ]; echo $?) "$status $text"

# AC-5 uses two states: $run is COMPLETED on $vc2, $run_gone is FAILED on $vc_gone.
send GET "/virtualclusters/$vc2/jobruns?states=COMPLETED" "$emr" ''
Expect 'AC-5 states=COMPLETED finds it' $([ "$status" = 200 ] && [ "$text" != "$(Without "$text" $run)" ]; echo $?) "$status $text"
send GET "/virtualclusters/$vc2/jobruns?states=FAILED" "$emr" ''
Expect 'AC-5 states=FAILED leaves it out' $([ "$status" = 200 ] && [ "$text" = "$(Without "$text" $run)" ]; echo $?) "$status $text"
send GET "/virtualclusters/$vc2/jobruns?states=BOGUS" "$emr" ''
Expect 'AC-5 unknown state is ValidationException' $([ "$status" = 400 ] && [ "$(J "$text" __type)" = ValidationException ]; echo $?) "$status $text"
Expect 'AC-5 message is the enum the state breaks' $([ "$(J "$text" message)" = "Invalid parameter at 'states' failed to satisfy constraint: 'Member must satisfy enum value set: [PENDING, SUBMITTED, RUNNING, FAILED, CANCELLED, CANCEL_PENDING, COMPLETED]'" ]; echo $?) "$status $text"

# ── Managed endpoint ──────────────────────────────────────────────────────────
file=$(Json "{\"name\":\"jupyter\",\"type\":\"JUPYTER_KERNEL\",\"releaseLabel\":\"emr-7.1.0\",\"executionRoleArn\":\"$role\",\"clientToken\":\"endpoint-$run_tag\",\"tags\":{\"team\":\"data\"}}")
send POST "/virtualclusters/$vc2/endpoints" "$emr" "$file"
endpoint=$(J "$text" id)
Expect 'endpoint created' $([ "$status" = 200 ] && [[ "$endpoint" =~ ^[0-9a-z]{13}$ ]]; echo $?) "$status $text"
send GET "/virtualclusters/$vc2/endpoints/$endpoint" "$emr" ''
Expect 'endpoint is ACTIVE at once' $([ "$status" = 200 ] && [ "$(J "$text" endpoint.state)" = ACTIVE ]; echo $?) "$status $text"
file=$(Json "{\"executionRoleArn\":\"$role\",\"credentialType\":\"TOKEN\",\"durationInSeconds\":900}")
send POST "/virtualclusters/$vc2/endpoints/$endpoint/credentials" "$emr" "$file"
Expect 'endpoint session credentials carry a token' $([ "$status" = 200 ] && [ -n "$(J "$text" credentials.token)" ] && [ "$(J "$text" credentials.token)" = "$(J "$text" endpointCredentials.token)" ]; echo $?) "$status $text"
file=$(Json "{\"executionRoleArn\":\"$role\",\"credentialType\":\"CERTIFICATE\"}")
send POST "/virtualclusters/$vc2/endpoints/$endpoint/credentials" "$emr" "$file"
Expect 'endpoint other credential type is refused' $([ "$status" = 400 ] && [ "$(J "$text" message)" = "Credential type CERTIFICATE is not supported." ]; echo $?) "$status $text"
send GET "/virtualclusters/$vc2/endpoints?types=JUPYTER_KERNEL" "$emr" ''
Expect 'endpoint listed by type' $([ "$status" = 200 ] && [ "$text" != "$(Without "$text" $endpoint)" ]; echo $?) "$status $text"
send DELETE "/virtualclusters/$vc2/endpoints/$endpoint" "$emr" ''
send GET "/virtualclusters/$vc2/endpoints/$endpoint" "$emr" ''
Expect 'endpoint deleted is TERMINATED' $([ "$status" = 200 ] && [ "$(J "$text" endpoint.state)" = TERMINATED ]; echo $?) "$status $text"

# ── Job template with parameter substitution ──────────────────────────────────
template_data=$("$python" - "$role" <<'PYEOF_TEMPLATE'
import json, sys
print(json.dumps({
    "executionRoleArn": sys.argv[1], "releaseLabel": "emr-7.1.0",
    "jobDriver": {"sparkSubmitJobDriver": {"entryPoint": "s3://bucket/main.py",
                                           "entryPointArguments": ["--date", "${runDate}", "--keep ${notDeclared}"]}},
    "parameterConfiguration": {"runDate": {"type": "STRING"}},
}))
PYEOF_TEMPLATE
)
file=$(Json "{\"name\":\"template-$run_tag\",\"clientToken\":\"template-$run_tag\",\"jobTemplateData\":$template_data}")
send POST /jobtemplates "$emr" "$file"
template=$(J "$text" id)
Expect 'job template created' $([ "$status" = 200 ] && [[ "$template" =~ ^[0-9a-z]{19}$ ]]; echo $?) "$status $text"
send GET "/jobtemplates/$template" "$emr" ''
Expect 'job template described' $([ "$status" = 200 ] && [ "$(J "$text" jobTemplate.name)" = "template-$run_tag" ]; echo $?) "$status $text"

file=$(Json "{\"name\":\"from-template\",\"clientToken\":\"from-template-$run_tag\",\"jobTemplateId\":\"$template\",\"jobTemplateParameters\":{\"runDate\":\"2026-01-01\"},\"tags\":{\"team\":\"platform\"}}")
send POST "/virtualclusters/$vc2/jobruns" "$emr" "$file"
run_tpl=$(J "$text" id)
Expect 'run started from the template' $([ "$status" = 200 ] && [[ "$run_tpl" =~ ^[0-9a-z]{19}$ ]]; echo $?) "$status $text"
send GET "/virtualclusters/$vc2/jobruns/$run_tpl" "$emr" ''
Expect 'template parameter substituted' $([ "$(A "$text" jobRun.jobDriver.sparkSubmitJobDriver.entryPointArguments)" = '["--date","2026-01-01","--keep ${notDeclared}"]' ]; echo $?) "$status $text"
send GET "/jobtemplates" "$emr" ''
Expect 'job templates listed' $([ "$status" = 200 ] && [ "$text" != "$(Without "$text" $template)" ]; echo $?) "$status $text"
file=$(Json "{\"name\":\"no-date\",\"clientToken\":\"no-date-$run_tag\",\"jobTemplateId\":\"$template\",\"jobTemplateParameters\":{}}")
send POST "/virtualclusters/$vc2/jobruns" "$emr" "$file"
Expect 'template parameter without a value is refused' $([ "$status" = 400 ] && [ "$(J "$text" message)" = "Job template parameter runDate requires a value." ]; echo $?) "$status $text"
send DELETE "/jobtemplates/$template" "$emr" ''
Expect 'job template deleted' $([ "$status" = 200 ] && [ "$(J "$text" id)" = "$template" ]; echo $?) "$status $text"

# ── Security configuration ────────────────────────────────────────────────────
file=$(Json "{\"name\":\"security-$run_tag\",\"clientToken\":\"security-$run_tag\",\"securityConfigurationData\":{\"authorizationConfiguration\":{\"lakeFormationConfiguration\":{\"instanceProfile\":\"laboratory\"}}},\"tags\":{\"team\":\"data\"}}")
send POST /securityconfigurations "$emr" "$file"
security=$(J "$text" id)
Expect 'security configuration created' $([ "$status" = 200 ] && [[ "$security" =~ ^[0-9a-z]{19}$ ]]; echo $?) "$status $text"
send GET "/securityconfigurations/$security" "$emr" ''
Expect 'security configuration described' $([ "$status" = 200 ] && [ "$(J "$text" securityConfiguration.name)" = "security-$run_tag" ]; echo $?) "$status $text"
file=$(Json "{\"name\":\"vc-secured-$run_tag\",\"containerProvider\":{\"type\":\"EKS\",\"id\":\"$eks\"},\"clientToken\":\"vc-secured-$run_tag\",\"securityConfigurationId\":\"$security\"}")
send POST /virtualclusters "$emr" "$file"
vc_secured=$(J "$text" id)
Expect 'virtual cluster names the security configuration' $([ "$status" = 200 ] && [[ "$vc_secured" =~ ^[0-9a-z]{25}$ ]]; echo $?) "$status $text"
send GET /securityconfigurations "$emr" ''
Expect 'security configurations listed' $([ "$status" = 200 ] && [ "$text" != "$(Without "$text" $security)" ]; echo $?) "$status $text"
send DELETE "/securityconfigurations/$security" "$emr" ''
Expect 'security configuration deleted' $([ "$status" = 200 ] && [ "$(J "$text" id)" = "$security" ]; echo $?) "$status $text"

# ── Tags on /tags/{arn} ───────────────────────────────────────────────────────
send GET "/tags/$vc2_arn" "$emr" ''
Expect 'tags listed empty' $([ "$status" = 200 ] && [ "$(J "$text" tags)" = "{}" ]; echo $?) "$status $text"
file=$(Json '{"tags":{"owner":"platform"}}')
send POST "/tags/$vc2_arn" "$emr" "$file"
Expect 'tags added' $([ "$status" = 200 ]; echo $?) "$status $text"
send GET "/tags/$vc2_arn" "$emr" ''
Expect 'tags listed after add' $([ "$(J "$text" tags.owner)" = platform ]; echo $?) "$status $text"
send DELETE "/tags/$vc2_arn?tagKeys=owner" "$emr" ''
Expect 'tag removed' $([ "$status" = 200 ]; echo $?) "$status $text"
send GET "/tags/$vc2_arn" "$emr" ''
Expect 'tags listed after remove' $([ "$(J "$text" tags)" = "{}" ]; echo $?) "$status $text"

# ── Signed route ──────────────────────────────────────────────────────────────
send GET /virtualclusters s3 ''
Expect 'signed for s3 the root is a bucket' $([ "$status" != 400 ] || [ "$text" != *ValidationException* ] && [ "$text" != *virtualClusters* ]; echo $?) "$status $text"
send GET /_emrcontainers/virtualclusters '' ''
Expect 'internal prefix closed' $([ "$status" = 400 ] && [[ "$text" == *InvalidBucketName* ]]; echo $?) "$status $text"

# ── Unknown resources ─────────────────────────────────────────────────────────
send GET "/virtualclusters/00000000000000000000000000" "$emr" ''
Expect 'unknown virtual cluster is ResourceNotFoundException' $([ "$status" = 400 ] && [ "$(J "$text" __type)" = ResourceNotFoundException ]; echo $?) "$status $text"

# ── Clean up ──────────────────────────────────────────────────────────────────
for id in "$vc2" "$vc_gone" "$vc_secured"; do
    send DELETE "/virtualclusters/$id" "$emr" ''
    [ "$status" = 200 ] || { echo "FAIL cleanup virtual cluster $id: $status"; fail=$((fail + 1)); }
done
send DELETE "/clusters/$eks" '' ''
[ "$status" = 200 ] || { echo "FAIL cleanup EKS cluster: $status"; fail=$((fail + 1)); }

if [ "$fail" -eq 0 ]; then echo 'ALL PASS'; exit 0; fi
echo "FAILED ($fail)"; exit 1
