#!/usr/bin/env bash
#
# Generate the BUILT-IN sample PKI used by the /healthz readiness probe.
#
# The probe verifies one fixed, self-contained chain with the exact same
# OpenSSL CLI path the planning API uses (app.openssl_verify.OpenSSLVerifier):
#
#   health-leaf.pem        (CN/SAN=healthcheck.edge-chain-planner.local,
#                           EKU=serverAuth, signed by the health intermediate)
#   health-intermediate.pem (CA, signed by the health root)
#   health-root.pem         (self-signed trust anchor, bundled as roots.pem)
#
# Only the three public certificate PEMs are installed into
# app/healthcheck_pki/ (the Docker image COPYs the whole app/ tree).  Keys and
# CSRs are generated in a temporary directory and discarded: this sample PKI
# has no security value and exists solely so /healthz can run a real
# `openssl verify` round on every probe.
#
# Usage: scripts/make_health_pki.sh [OUTPUT_DIR] [DOMAIN]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT="${1:-${REPO_ROOT}/app/healthcheck_pki}"
DOMAIN="${2:-healthcheck.edge-chain-planner.local}"
OPENSSL_BIN="${OPENSSL_BIN:-openssl}"
DAYS="${HEALTH_PKI_DAYS:-3650}"

mkdir -p "${OUT}"
BUILD="$(mktemp -d "${TMPDIR:-/tmp}/health-pki-build-XXXXXX")"
trap 'rm -rf "${BUILD}"' EXIT
cd "${BUILD}"

log() { printf '\n== %s ==\n' "$*"; }

cat > root.ext <<'EOF'
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF

cat > inter.ext <<'EOF'
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

cat > leaf.ext <<EOF
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:${DOMAIN}
authorityKeyIdentifier = keyid
EOF

log "health root (CN=Edge Chain Planner Health Root, ${DAYS} days)"
"${OPENSSL_BIN}" req -x509 -newkey rsa:2048 -nodes \
  -keyout root.key -out health-root.pem -days "${DAYS}" \
  -subj "/CN=Edge Chain Planner Health Root/O=Edge Chain Planner" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -addext "authorityKeyIdentifier=keyid:always"

log "health intermediate (CN=Edge Chain Planner Health Intermediate)"
"${OPENSSL_BIN}" genrsa -out inter.key 2048 2>/dev/null
"${OPENSSL_BIN}" req -new -key inter.key -out inter.csr \
  -subj "/CN=Edge Chain Planner Health Intermediate/O=Edge Chain Planner"
"${OPENSSL_BIN}" x509 -req -in inter.csr \
  -CA health-root.pem -CAkey root.key -CAcreateserial \
  -out health-intermediate.pem -days "${DAYS}" -extfile inter.ext

log "health leaf (CN/SAN=${DOMAIN}, EKU=serverAuth)"
"${OPENSSL_BIN}" genrsa -out leaf.key 2048 2>/dev/null
"${OPENSSL_BIN}" req -new -key leaf.key -out leaf.csr \
  -subj "/CN=${DOMAIN}/O=Edge Chain Planner"
"${OPENSSL_BIN}" x509 -req -in leaf.csr \
  -CA health-intermediate.pem -CAkey inter.key -CAcreateserial \
  -out health-leaf.pem -days "${DAYS}" -extfile leaf.ext

cp health-root.pem health-intermediate.pem health-leaf.pem "${OUT}/"

cat > "${OUT}/health-sample.json" <<EOF
{
  "domain": "${DOMAIN}",
  "chain_order": ["health-leaf.pem", "health-intermediate.pem"],
  "trust_roots": ["health-root.pem"],
  "validity_days": ${DAYS},
  "generated_at_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "purpose": "built-in /healthz readiness sample; verified through app.openssl_verify.OpenSSLVerifier"
}
EOF

log "verify the installed sample exactly as the probe does"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/health-pki-check-XXXXXX")"
cp "${OUT}/health-leaf.pem" "${TMP}/leaf.pem"
cp "${OUT}/health-intermediate.pem" "${TMP}/untrusted.pem"
cp "${OUT}/health-root.pem" "${TMP}/roots.pem"
( cd "${TMP}" && "${OPENSSL_BIN}" verify \
    -no-CAfile -no-CApath -no-CAstore \
    -CAfile roots.pem \
    -attime "$(date +%s)" \
    -purpose sslserver \
    -verify_hostname "${DOMAIN}" \
    -untrusted untrusted.pem leaf.pem )
rm -rf "${TMP}"

log "DONE. built-in health sample installed in ${OUT}"
ls -l "${OUT}"
