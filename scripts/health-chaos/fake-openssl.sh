#!/bin/sh
#
# Chaos double for the OpenSSL CLI used by the /healthz probe verification.
# It is NOT used by the real deployment; it exists to reproduce the exact
# incident classes called out in the healthz fix:
#
#   mode=pass  -> every invocation is exec'd to the real OpenSSL (healthy)
#   mode=fail  -> `openssl verify` exits 1 with a diagnostic on stderr
#                 (OpenSSL reports a version but verify cannot succeed)
#   mode=hang  -> `openssl verify` is replaced by `sleep 300` forever
#                 (a stuck verify process; the probe must time out, kill the
#                 whole process group and remove its temp directory)
#
# The mode is read on EVERY invocation from $HEALTH_FAKE_MODE_FILE (default
# /tmp/health-fake-mode), so flipping the file exercises dependency recovery
# on a running service without restarting it.  Non-verify subcommands
# (`version`, `verify -help`) always pass through to the real binary so the
# verifier's capability detection behaves like the real "version works" case.
set -u

MODE_FILE="${HEALTH_FAKE_MODE_FILE:-/tmp/health-fake-mode}"
MODE="pass"
if [ -f "$MODE_FILE" ]; then
    read -r MODE < "$MODE_FILE" 2>/dev/null || MODE="pass"
fi
MODE="$(printf '%s' "$MODE" | tr -d '[:space:]')"

REAL_OPENSSL="${REAL_OPENSSL:-openssl}"

if [ "$#" -ge 1 ] && [ "$1" = "verify" ] && [ "$MODE" = "hang" ]; then
    echo "fake-openssl: simulate stuck 'openssl verify' (mode=hang) pid=$$" >&2
    # exec so the sleep replaces this shell and becomes the process-group leader
    # that OpenSSLVerifier spawned (start_new_session=True).
    exec sleep 300
fi

if [ "$#" -ge 1 ] && [ "$1" = "verify" ] && [ "$MODE" = "fail" ]; then
    echo "fake-openssl: simulated verify failure (mode=fail): " \
         "unable to load certificate / verifying not permitted in this environment" >&2
    echo "leaf.pem: verification failed (simulated)" >&2
    exit 1
fi

exec "$REAL_OPENSSL" "$@"
