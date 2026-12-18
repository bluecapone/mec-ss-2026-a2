#!/bin/bash
#
# OWASP ZAP dynamic scan against the running app (http://localhost:8080).
# Requires Docker and the app running (docker compose up).
#
# Baseline (passive) scan first, then a full active scan. Reports are written
# to this folder.
#
set -e
TARGET="http://host.docker.internal:8080"
OUT="$(cd "$(dirname "$0")" && pwd)"

echo "== ZAP baseline (passive) =="
docker run --rm --add-host=host.docker.internal:host-gateway \
  -v "$OUT":/zap/wrk/:rw \
  ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
  -t "$TARGET" -r zap-baseline-report.html -J zap-baseline.json || true

echo "== ZAP full active scan =="
# -I = do not fail on warnings. The active scan probes SQLi / XSS.
docker run --rm --add-host=host.docker.internal:host-gateway \
  -v "$OUT":/zap/wrk/:rw \
  ghcr.io/zaproxy/zaproxy:stable zap-full-scan.py \
  -t "$TARGET" -r zap-full-report.html -J zap-full.json -I || true

echo "Reports written to $OUT"
echo "Tip: to reach the login-only pages, give ZAP the vulnerable 'remember'"
echo "cookie (base64 of a username) and a valid secure session cookie."
