#!/bin/bash
#
# Authenticated OWASP ZAP baseline + active scan of the running app
# (docker compose up -d first). Uses the ZAP Automation Framework plan in
# zap/plan.yaml. Reports are written to this folder.
#
# - Logs in by script (password + TOTP) to get a Flask `session` cookie for the
#   secure routes, and forges the `remember` cookie for the vulnerable routes.
#   The plan injects `Cookie: remember=...; session=...` into every request.
# - ZAP joins the compose network and scans http://web:5000 directly (the host
#   port is bound to 127.0.0.1 only, so host.docker.internal cannot reach it).
#
# Env overrides: APP_URL (host-side URL for the login, default
# http://localhost:8080), ZAP_TARGET, ZAP_NETWORK.
#
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APP_URL="${APP_URL:-http://localhost:8080}"
ZAP_NETWORK="${ZAP_NETWORK:-$(docker inspect web --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}')}"

export TARGET="${ZAP_TARGET:-http://web:5000}"
COOKIE="$(python3 "$HERE/get_session.py" "$APP_URL")"

# Replacer rule: set the Cookie header on EVERY request ZAP sends (spider,
# passive, active). Session cookies are client-side signed, so nothing expires
# server-side during the scan; get_session.py already checked they reach the
# login-only pages.
CFG=(-config "replacer.full_list(0).description=auth cookies"
     -config "replacer.full_list(0).enabled=true"
     -config "replacer.full_list(0).matchtype=REQ_HEADER"
     -config "replacer.full_list(0).matchstr=Cookie"
     -config "replacer.full_list(0).regex=false"
     -config "replacer.full_list(0).replacement=$COOKIE")

# Form Handler: valid numeric baselines for the Part 3 price fields.
i=0
for f in v_pricemin:10 v_pricemax:50 c_pricemin:10 c_pricemax:50; do
  CFG+=(-config "formhandler.fields.field($i).fieldId=${f%%:*}"
        -config "formhandler.fields.field($i).value=${f##*:}"
        -config "formhandler.fields.field($i).enabled=true")
  i=$((i + 1))
done

# --user root: in rootless Docker this maps to the invoking user, so the
# reports in $HERE are owned by you. Exit code 2 = plan warnings only (the
# spider seeds GET /part1_vulnerable and /part1_correct, which answer 401/405).
rc=0
docker run --rm --user root --network "$ZAP_NETWORK" \
  -e TARGET \
  -v "$HERE":/zap/wrk/:rw \
  ghcr.io/zaproxy/zaproxy:stable \
  zap.sh -cmd -silent -autorun /zap/wrk/plan.yaml "${CFG[@]}" || rc=$?
[ "$rc" -le 2 ] || exit "$rc"

echo "Reports written to $HERE (zap-baseline*.{html,json}, zap-full*.{html,json})"
