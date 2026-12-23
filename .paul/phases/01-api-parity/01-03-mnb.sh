#!/usr/bin/env bash
# Plan 01-03 gate: OAM router merged at the root without disturbing the other services.
# Starts laws on 4607, runs five probes, writes 01-03-mnb.txt, kills the server.
set -u

PORT=4607
BASE="http://127.0.0.1:${PORT}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${HERE}/01-03-mnb.txt"
ACCOUNT=000000000000
REGION=us-east-1

cd "${HERE}/../../.." || exit 1

# Build first: `cargo run` inside the poll window loses to a cold rebuild.
cargo build --offline >>"${HERE}/01-03-server.log" 2>&1 || {
    echo "build failed" >"${OUT}"
    tail -20 "${HERE}/01-03-server.log" >>"${OUT}"
    exit 1
}

./target/debug/laws --port "${PORT}" >>"${HERE}/01-03-server.log" 2>&1 &
SERVER_PID=$!
cleanup() { kill "${SERVER_PID}" 2>/dev/null; wait "${SERVER_PID}" 2>/dev/null; }
trap cleanup EXIT

# Poll until the port answers.
ready=0
for _ in $(seq 1 60); do
    if curl -s -o /dev/null "${BASE}/" 2>/dev/null; then ready=1; break; fi
    sleep 0.5
done
if [ "${ready}" -eq 0 ] || ! kill -0 "${SERVER_PID}" 2>/dev/null; then
    echo "server never bound on ${PORT}" >"${OUT}"
    tail -20 "${HERE}/01-03-server.log" >>"${OUT}"
    exit 1
fi

fail=0
probe() {
    local label="$1"; shift
    local got
    got="$("$@" 2>/dev/null)"
    echo "${label} -> ${got}" >>"${OUT}"
    return 0
}

: >"${OUT}"
echo "must_not_break GREEN run - working tree, oam router merged" >>"${OUT}"
echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"${OUT}"

# Probe 1: create a sink, expect a sink/ ARN.
sink_body='{"Name":"probe-sink","Tags":{"env":"probe"}}'
p1="$(curl -s -w '\n%{http_code}' -X POST "${BASE}/CreateSink" \
    -H 'Content-Type: application/json' -d "${sink_body}")"
p1_code="$(printf '%s' "${p1}" | tail -1)"
p1_body="$(printf '%s' "${p1}" | sed '$d')"
echo "1 CreateSink             [${p1_code}] ${p1_body}" >>"${OUT}"
sink_arn="$(printf '%s' "${p1_body}" | sed -n 's/.*"Arn":"\([^"]*\)".*/\1/p')"
case "${p1_code}" in 200) ;; *) fail=1 ;; esac
case "${sink_arn}" in *":sink/"*) ;; *) fail=1 ;; esac

# Probe 2: Resource Groups Tagging still answers on the root dispatch.
p2_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE}/" \
    -H 'Content-Type: application/json' \
    -H 'X-Amz-Target: ResourceGroupsTaggingAPI_20170126.GetTagKeys' -d '{}')"
echo "2 GetTagKeys             [${p2_code}]" >>"${OUT}"
case "${p2_code}" in 200) ;; *) fail=1 ;; esac

# Probe 3: an unrelated service still answers on the same dispatch.
p3_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE}/" \
    -H 'Content-Type: application/json' \
    -H 'X-Amz-Target: CloudWatch_20100801.DescribeAlarms' -d '{}')"
echo "3 CloudWatch DescribeAlarms [${p3_code}]" >>"${OUT}"
case "${p3_code}" in 200) ;; *) fail=1 ;; esac

# Probe 4: backup still owns GET /tags/{arn} for its own ARNs.
curl -s -o /dev/null -X PUT "${BASE}/backup-vaults/probe-vault" \
    -H 'Content-Type: application/json' -d '{}'
vault_arn="arn:aws:backup:${REGION}:${ACCOUNT}:backup-vault:probe-vault"
vault_enc="$(printf '%s' "${vault_arn}" | sed 's/:/%3A/g')"
p4="$(curl -s -w '\n%{http_code}' "${BASE}/tags/${vault_enc}")"
p4_code="$(printf '%s' "${p4}" | tail -1)"
p4_body="$(printf '%s' "${p4}" | sed '$d')"
echo "4 GET backup vault tags  [${p4_code}] ${p4_body}" >>"${OUT}"
case "${p4_code}" in 200) ;; *) fail=1 ;; esac

# Probe 5: the same route answers for an OAM sink ARN, tag from step 1 visible.
sink_enc="$(printf '%s' "${sink_arn}" | sed 's/:/%3A/g')"
p5="$(curl -s -w '\n%{http_code}' "${BASE}/tags/${sink_enc}")"
p5_code="$(printf '%s' "${p5}" | tail -1)"
p5_body="$(printf '%s' "${p5}" | sed '$d')"
echo "5 GET oam sink tags      [${p5_code}] ${p5_body}" >>"${OUT}"
case "${p5_code}" in 200) ;; *) fail=1 ;; esac
case "${p5_body}" in *'"env"'*) ;; *) fail=1 ;; esac

if [ "${fail}" -eq 0 ]; then
    echo "RESULT: PASS" >>"${OUT}"
else
    echo "RESULT: FAIL" >>"${OUT}"
fi

cleanup
trap - EXIT
exit "${fail}"
