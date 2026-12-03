#!/usr/bin/env bash
#
# Docker Compose acceptance drill for the fixed /healthz readiness probe.
#
# Runs the REAL compose stack twice:
#   A) with docker-compose.health-chaos.yml (mode-driven fake OpenSSL) to prove
#      - first sample verification passes -> /healthz 200 (ready),
#      - 20 concurrent probes are answered inside the 5s health deadline,
#      - a stuck `openssl verify` round times out, its process group is killed
#        and its /tmp/chain-verify-* directory is removed,
#      - failed/timed-out probes -> HTTP 503 with a reason and the container
#        HEALTHCHECK client exits 1 and prints the body,
#      - flipping the fake back to pass makes the SAME container ready again
#        (no restart; container PID unchanged).
#   B) back on the normal docker-compose.yml (real OpenSSL) to prove
#      - /healthz 200, /docs served, and the built-in cross-sign fixture can be
#        planned via POST /api/v1/chain/plan (common_chain_found).
#
# Requirements: docker with the compose plugin, curl, bash, python3 (for the
# payload helper and JSON assertions), openssl (payload helper size check).
#
# Usage: bash scripts/health_chaos_compose.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

BASE="http://localhost:8080"
CONTAINER="edge-chain-planner"
MODE_DIR="test-work/health-chaos/mode"
MODE_FILE="${MODE_DIR}/mode"
BODY="test-work/health-chaos/hz-body.json"
PASS_COUNT=0
FAIL_COUNT=0

DC_NORMAL=(docker compose -f docker-compose.yml)
DC_CHAOS=(docker compose -f docker-compose.yml -f docker-compose.health-chaos.yml)

mkdir -p "${MODE_DIR}"
chmod +x scripts/health-chaos/fake-openssl.sh

ok()   { printf '[PASS] %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
bad()  { printf '[FAIL] %s\n' "$*" >&2; FAIL_COUNT=$((FAIL_COUNT + 1)); }

assert() { # name condition...
  local name="$1"; shift
  if "$@"; then ok "$name"; else bad "$name"; fi
}

hz_code() {
  curl -sS -o "${BODY}" -w '%{http_code}' --max-time 6 "${BASE}/healthz" 2>/dev/null || echo 000
}

wait_hz() { # want_code [grep-substring] [timeout-seconds]
  local want="$1" sub="${2:-}" timeout="${3:-60}" deadline=$((SECONDS + timeout)) code
  while (( SECONDS < deadline )); do
    code="$(hz_code)"
    if [[ "${code}" == "${want}" ]]; then
      if [[ -z "${sub}" ]] || grep -qF "${sub}" "${BODY}" 2>/dev/null; then
        return 0
      fi
    fi
    sleep 0.5
  done
  return 1
}

docker_exec() { docker exec "${CONTAINER}" "$@"; }

count_stuck_sleeps() {
  docker_exec sh -c '
    n=0
    for p in /proc/[0-9]*; do
      c=$(tr "\0" " " < "$p/cmdline" 2>/dev/null || true)
      case "$c" in *"sleep 300"*) n=$((n + 1)) ;; esac
    done
    echo "$n"' 2>/dev/null || echo 0
}

tmp_leftovers() {
  docker_exec sh -c 'ls -d /tmp/chain-verify-* 2>/dev/null | wc -l' 2>/dev/null || echo 999
}

echo "== preflight =="
docker version --format '{{.Server.Version}}' >/dev/null
docker compose version >/dev/null
command -v curl >/dev/null
command -v python3 >/dev/null
ok "docker compose, curl and python3 available"

# ---------------------------------------------------------------- Phase A: chaos
echo "== Phase A: chaos override stack (fake OpenSSL) =="
printf 'pass\n' > "${MODE_FILE}"
"${DC_CHAOS[@]}" up -d --build

echo "== waiting for initial readiness (mode=pass) =="
assert "chaos stack: /healthz reaches 200 ready" \
  wait_hz 200 '"ready":true' 90
grep -q '"status":"ok"' "${BODY}" && ok "200 body reports status=ok" || bad "200 body missing status=ok"

if docker_exec python -m app.healthcheck_cli >/tmp/hc-pass.out 2>/tmp/hc-pass.err; then
  ok "container HEALTHCHECK client (app.healthcheck_cli) exits 0 when ready"
else
  bad "container HEALTHCHECK client should exit 0; stderr: $(cat /tmp/hc-pass.err)"
fi

PID_BEFORE="$(docker inspect -f '{{.State.Pid}}' "${CONTAINER}")"
echo "container PID before recovery drill: ${PID_BEFORE}"

# ---- A2: concurrent probes during hang ---------------------------------------
echo "== A2: switch to hang and fire 20 concurrent probes =="
printf 'hang\n' > "${MODE_FILE}"
TMP_DIR="test-work/health-chaos"
rm -f "${TMP_DIR}/burst-codes.txt"
for i in $(seq 1 20); do
  ( code=$(curl -sS -o "${TMP_DIR}/burst-body-${i}.json" -w '%{http_code} %{time_total}' \
      --max-time 5 "${BASE}/healthz" 2>/dev/null || echo "000 99");
    echo "${code}" >> "${TMP_DIR}/burst-codes.txt" ) &
done
wait
MAX_LAT="$(awk '{if ($2 > m) m=$2} END {printf "%.3f", m+0}' "${TMP_DIR}/burst-codes.txt")"
BAD_DEADLINE="$(awk '$2+0 >= 5 {print 1}' "${TMP_DIR}/burst-codes.txt" | wc -l | tr -d ' ')"
BAD_CODE="$(awk '$1 != 200 && $1 != 503 {print 1}' "${TMP_DIR}/burst-codes.txt" | wc -l | tr -d ' ')"
[[ "${BAD_DEADLINE}" == "0" ]] && ok "all 20 concurrent probes answered within the 5s deadline (max ${MAX_LAT}s)" \
  || bad "some concurrent probes took >=5s: $(cat "${TMP_DIR}/burst-codes.txt")"
[[ "${BAD_CODE}" == "0" ]] && ok "all concurrent probes got HTTP 200/503" \
  || bad "unexpected status codes: $(cat "${TMP_DIR}/burst-codes.txt")"

# ---- A3: timeout round is recorded, process reaped, temp cleaned ---------------
echo "== A3: wait for timed-out 503 and verify reaping/cleanup =="
assert "hang: /healthz returns 503 unhealthy with timed_out=true" \
  wait_hz 503 '"timed_out":true' 20
grep -q '"status":"unhealthy"' "${BODY}" && ok "hang body status=unhealthy" || bad "hang body missing unhealthy"
grep -qi 'timed out' "${BODY}" && grep -qi 'temporary' "${BODY}" \
  && ok "503 reason explains the timeout and temp cleanup" \
  || bad "503 reason missing timeout/cleanup explanation: $(head -c 600 "${BODY}")"

STUCK_SEEN=0
for _ in $(seq 1 40); do
  n="$(count_stuck_sleeps)"
  if [[ "${n}" == "1" ]]; then STUCK_SEEN=1; break; fi
  sleep 0.25
done
[[ "${STUCK_SEEN}" == "1" ]] && ok "exactly one stuck verify process group observed" \
  || bad "did not observe exactly one stuck sleep process (last count $(count_stuck_sleeps))"

REAPED=0
for _ in $(seq 1 40); do
  [[ "$(count_stuck_sleeps)" == "0" ]] && { REAPED=1; break; }
  sleep 0.25
done
[[ "${REAPED}" == "1" ]] && ok "stuck probe process was terminated after timeout" \
  || bad "stuck sleep still present: $(count_stuck_sleeps)"

LEFTOVERS="$(tmp_leftovers)"
[[ "${LEFTOVERS}" == "0" ]] && ok "no /tmp/chain-verify-* directories leaked" \
  || bad "leaked temp dirs: ${LEFTOVERS}"

if docker_exec python -m app.healthcheck_cli >/tmp/hc-hang.out 2>/tmp/hc-hang.err; then
  bad "HEALTHCHECK client should exit 1 on timed-out 503"
else
  grep -q 'healthz HTTP 503' /tmp/hc-hang.err \
    && ok "container HEALTHCHECK client exits 1 and prints the 503 body reason" \
    || bad "HEALTHCHECK client stderr lacked 503: $(cat /tmp/hc-hang.err)"
fi

# ---- A4: verify runs but fails ------------------------------------------------
echo "== A4: switch to fail mode =="
printf 'fail\n' > "${MODE_FILE}"
assert "fail: /healthz 503 with simulated verify failure reason" \
  wait_hz 503 'simulated verify failure' 15
if docker_exec python -m app.healthcheck_cli >/tmp/hc-fail.out 2>/tmp/hc-fail.err; then
  bad "HEALTHCHECK client should exit 1 in fail mode"
else
  ok "HEALTHCHECK client exits 1 for a verify failure"
fi

# ---- A5: recovery without restart ---------------------------------------------
echo "== A5: switch back to pass; same container must become ready again =="
printf 'pass\n' > "${MODE_FILE}"
assert "recovery: /healthz returns 200 ready after dependency recovery" \
  wait_hz 200 '"ready":true' 30
PID_AFTER="$(docker inspect -f '{{.State.Pid}}' "${CONTAINER}")"
[[ "${PID_BEFORE}" == "${PID_AFTER}" && -n "${PID_AFTER}" ]] \
  && ok "container PID unchanged (${PID_AFTER}): recovery needed no restart" \
  || bad "container was restarted/recreated: before=${PID_BEFORE} after=${PID_AFTER}"
if docker_exec python -m app.healthcheck_cli >/tmp/hc-rec.out 2>/tmp/hc-rec.err; then
  ok "HEALTHCHECK client exits 0 after recovery"
else
  bad "HEALTHCHECK client should exit 0 after recovery: $(cat /tmp/hc-rec.err)"
fi

# ---------------------------------------------------------------- Phase B: normal stack + trial
echo "== Phase B: restore the normal Compose stack (real OpenSSL) =="
"${DC_NORMAL[@]}" up -d --build
assert "normal stack: /healthz 200 ready" wait_hz 200 '"ready":true' 90
curl -sS -o /dev/null -w 'docs HTTP %{http_code} (%{size_download} bytes)\n' \
  --max-time 10 "${BASE}/docs"
[[ "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "${BASE}/docs")" == "200" ]] \
  && ok "/docs Swagger UI served" || bad "/docs not reachable"
[[ "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "${BASE}/openapi.json")" == "200" ]] \
  && ok "/openapi.json served" || bad "/openapi.json not reachable"

echo "== B2: build the cross-sign trial payload and POST /api/v1/chain/plan =="
bash scripts/make_fixtures.sh test-work/selftest-pki >/tmp/make-fixtures.log 2>&1 \
  && ok "fixtures regenerated with scripts/make_fixtures.sh" \
  || { bad "make_fixtures.sh failed (see /tmp/make-fixtures.log)"; }
python3 scripts/payload_from_fixtures.py cross test-work/selftest-pki \
  --out test-work/cross-compose.json >/tmp/payload.log 2>&1 \
  && ok "cross payload generated" || bad "payload_from_fixtures.py failed: $(cat /tmp/payload.log)"

PLAN_CODE="$(curl -sS -o test-work/plan-response.json -w '%{http_code}' --max-time 120 \
  -X POST "${BASE}/api/v1/chain/plan" -H 'Content-Type: application/json' \
  --data @test-work/cross-compose.json || echo 000)"
python3 - <<'PY' && ok "trial plan returns common_chain_found with optimal 2633-byte chain" \
  || bad "trial plan mismatch (HTTP ${PLAN_CODE}); see test-work/plan-response.json"
import json
d = json.load(open("test-work/plan-response.json", encoding="utf-8"))
assert d.get("status") == "common_chain_found", d.get("status")
assert d.get("chain_der_bytes") == 2633, d.get("chain_der_bytes")
assert all(g["verification"]["ok"] for g in d.get("group_results", [])), "group verify not ok"
print("plan:", d["status"], "bytes:", d["chain_der_bytes"],
      "invocations:", d["search"]["openssl_invocations"])
PY

echo
echo "== COMPOSE DRILL RESULT: ${PASS_COUNT} passed, ${FAIL_COUNT} failed =="
if (( FAIL_COUNT > 0 )); then
  echo "Chaos stack left in place for inspection: ${DC_CHAOS[*]} logs" >&2
  exit 1
fi
echo "Normal stack is running: ${BASE}/docs ; full acceptance: " \
  "python3 scripts/selftest.py --base-url ${BASE}"
