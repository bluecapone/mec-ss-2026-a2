#!/usr/bin/env python3
"""Print a `Cookie:` header value that authenticates against BOTH sides of the app.

    remember=<base64(user)>   -> vulnerable routes (unsigned cookie, see app.py)
    session=<flask session>   -> secure routes (set only after password + TOTP)

The secure session is obtained by a real scripted login: POST /part1_correct,
then POST /part1_2fa with a TOTP computed from the seeded secret (RFC 6238,
stdlib only, so no pip install is needed).

Usage: get_session.py [base_url]   (default http://localhost:8080)
Env:   ZAP_USER, ZAP_PASSWORD, ZAP_TOTP_SECRET override the seeded alice account.
"""
import base64
import hashlib
import hmac
import http.cookiejar
import os
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080").rstrip("/")
USER = os.environ.get("ZAP_USER", "alice")
PASSWORD = os.environ.get("ZAP_PASSWORD", "password123")
SECRET = os.environ.get("ZAP_TOTP_SECRET", "MRSW23ZNONSWKZBNORXXI4BBEE")


def totp(secret, step=30, digits=6):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    counter = struct.pack(">Q", int(time.time()) // step)
    mac = hmac.new(key, counter, hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 10 ** digits
    return str(code).zfill(digits)


def main():
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    def post(path, **form):
        data = urllib.parse.urlencode(form).encode()
        return opener.open(BASE + path, data=data, timeout=15)

    post("/part1_correct", c_username=USER, c_password=PASSWORD)  # 302 -> /part1_2fa
    resp = post("/part1_2fa", c_totp=totp(SECRET))
    if b"secure, 2FA" not in resp.read():
        sys.exit("2FA login failed (wrong secret or clock skew?)")

    cookies = {c.name: c.value for c in jar}
    if "session" not in cookies:
        sys.exit("no session cookie issued")
    cookies["remember"] = base64.b64encode(USER.encode()).decode()
    header = "remember=%s; session=%s" % (cookies["remember"], cookies["session"])

    # Fail early if the cookies do not reach the login-only pages (no redirect).
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    probe = urllib.request.build_opener(NoRedirect)
    for path in ("/part2_vulnerable", "/part2_correct", "/part3_vulnerable", "/part3_correct"):
        req = urllib.request.Request(BASE + path, headers={"Cookie": header})
        try:
            code = probe.open(req, timeout=15).status
        except urllib.error.HTTPError as exc:
            code = exc.code
        if code != 200:
            sys.exit("%s returned %s with the injected cookies" % (path, code))
    print(header)


if __name__ == "__main__":
    main()
