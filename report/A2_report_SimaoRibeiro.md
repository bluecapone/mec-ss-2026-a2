---
title: "Secure Coding and Vulnerability Detection — Report"
subtitle: "Software Seguro 2026/27 · Practical Assignment #2"
author: "Simão Ribeiro · 2026182950 · uc2026182950@student.uc.pt"
date: "18 December 2026 · individual work"
geometry: a4paper, margin=2cm
fontsize: 11pt
colorlinks: true
linkcolor: black
urlcolor: blue
header-includes:
  - \usepackage{etoolbox}
  - \usepackage{booktabs}
  - \AtBeginEnvironment{longtable}{\footnotesize}
  - \setlength{\tabcolsep}{3pt}
  - \renewcommand{\arraystretch}{1.1}
  - \fvset{fontsize=\footnotesize}
---

## 1. Overview

This work implements a small web application backed by PostgreSQL. Each of the
three required features exists in two versions, a vulnerable one and a correct
(secure) one, so that detection tools can be pointed at both and the difference
can be measured. The application is written in Python with Flask and runs in
Docker together with the database container provided with the assignment. The
detection part uses Semgrep and Bandit for static analysis, both run in a
GitHub Actions pipeline, OWASP ZAP for dynamic testing, and a manual LLM code
review as a fourth point of comparison.

The stack was chosen around the tools. Semgrep has mature rule sets for Python
and Flask and runs in CI in a single step, and ZAP tests any HTTP application
regardless of language. That satisfies the requirement of at least one testing
tool and at least one static analysis tool in the pipeline. The repository
layout is: `python/app/` (application), `exploits/` (two proofs of concept and
their saved output), `zap/` (scan plan, runner, reports), `scans/ci/` (Semgrep
and Bandit results), `scans/llm/` (LLM review) and `.github/workflows/sast.yml`.

## 2. Exercise 1 — the three features

### 2.1 Authentication (`/part1_vulnerable`, `/part1_correct`)

**Vulnerable version.** The login query is assembled by string concatenation:

```python
query = "SELECT username FROM users WHERE username = '%s' AND password = '%s'" % (username, password)
```

Three flaws follow from the design:

1. **SQL injection / authentication bypass.** A username of `alice' --` comments
   out the password condition and returns the row without a valid password.
2. **Username enumeration.** When the login fails the endpoint answers with a
   different message for an existing username ("Wrong password for user") than
   for an unknown one ("Unknown username"), which lets an attacker map valid
   accounts.
3. **Forgeable identity cookie.** On success the server sets
   `remember = base64(username)`, an unsigned value that the login-only pages
   later trust as proof of identity.

**Correct version.** The query is parameterized, so user input never becomes
part of the SQL text:

```python
cur.execute("SELECT password, totp_secret FROM users WHERE username = %s", (username,))
```

Passwords are stored as `pbkdf2_sha256$iterations$salt$hash` with a per-user
random salt and 200000 iterations and are verified in constant time with
`hmac.compare_digest`, which removes plaintext storage and timing oracles on the
comparison. A single generic error message is returned for every failure, so
there is no enumeration oracle in the response text. Identity is carried in the
Flask `session`. This is a client-side cookie: the server stores nothing, and the
cookie content is signed with HMAC (itsdangerous) so that it cannot be modified,
but it is readable by the client and cannot be revoked server-side before it
expires. Its whole security therefore rests on the secret key.

**Secret key and debug mode.** The signing key is read from the environment
variable `FLASK_SECRET_KEY` and otherwise generated with `secrets.token_hex(32)`
at every start; no key is stored in the source or in `docker-compose.yml`. The
earlier version had a published default key (`change-me-in-production`). Anyone
who knows the key can sign a session containing `user = alice`, which skips both
the password and the TOTP step, so a known key defeats the whole secure login.
`app.run(..., debug=...)` is now true only when `FLASK_DEBUG=1`. The Werkzeug
debugger that debug mode enables allows code execution from the browser, so it
must not be on by default in a container whose port is published. A random key
per start has a cost: sessions end when the container restarts, and several
workers would not share a key. Set `FLASK_SECRET_KEY` for that case. Check after
the change: a session cookie signed with the old key was rejected on both
`/part2_correct` and `/part3_correct` (HTTP 302 to `/part1.html`), while a
cookie from a real password + TOTP login got 200 on both. Before the change such
a cookie would have been accepted by construction; I did not test that.

**2FA.** The secure login requires a TOTP second factor (RFC 6238, `pyotp`) after
the password. The first factor only sets a `pending_user` marker; the
authenticated session is granted only after the six-digit code verifies. A user
enrols the secret at `/register`.

**NUL bytes and oversize input.** psycopg2 raises `ValueError` when a query
parameter contains a NUL byte, and PostgreSQL raises an error when a value
exceeds the column length. Left unhandled both become HTTP 500 responses. The
secure routes now check this before the query: a NUL in the username gives the
generic 401 on `/part1_correct`; a NUL or a message longer than 256 characters
(the column is `VARCHAR(256)`) gives 400 on `/part2_correct`; a NUL in any search
field, or a non-numeric price, gives 400 on `/part3_correct`. The first full ZAP
scan, before these guards, produced 500 responses on secure routes and a
"Buffer Overflow" alert on `/part2_correct`. In the final scan the web log has
no 500 on any `*_correct` route.

### 2.2 Stored message (`/part2_vulnerable`, `/part2_correct`)

Both versions require a prior login. The vulnerable version inserts the text with
a concatenated `INSERT` (SQL injection through the stored text) and then prints
every stored message into raw HTML without escaping, which is a **stored XSS**:
a payload such as `<script>alert(document.cookie)</script>` runs for every later
visitor. The correct version uses a parameterized insert, rejects NUL and
over-long text, and renders through Jinja2 autoescaping, where each value is
emitted as text and never as markup. It also sends a `Content-Security-Policy`
header (`default-src 'self'; script-src 'self'`) as defence in depth. Both
versions write to the same `messages` table, so a payload posted through the
secure form is stored as plain text but still executes on the vulnerable page
(ZAP reported exactly this, see 3.2).

### 2.3 Advanced book search (`/part3_vulnerable`, `/part3_correct`)

The search form has text fields (title, author, category), numeric price bounds,
and an any/all match selector; it has no date field. The vulnerable version
builds the whole `WHERE` clause by concatenation, including the numeric price
bounds, which are not quoted, so injection is possible without any quote
character. The correct version builds the clause with placeholders, converts the
price bounds with `float()` before they reach the query (non-numeric input gives
400), and uses a fixed column list so no identifier comes from user input. The
text fields use `ILIKE` with the user's text inside `%...%`, so `%` and `_`
typed by the user act as wildcards; this is not injection (see 3.2).

## 3. Exercise 2 — detection

### 3.1 Tools and how they were run

**Semgrep and Bandit** run in GitHub Actions
(<https://github.com/bluecapone/mec-ss-2026-a2/actions>), workflow file
`.github/workflows/sast.yml`, on every push and pull request. The Semgrep job
uses the `semgrep/semgrep` container with `p/python`, `p/flask` and
`p/owasp-top-ten` over `python/` and uploads SARIF and JSON. The Bandit job
installs Bandit 1.7.9 and runs `bandit -r python/app`. Both steps end with
`|| true`, so findings are reported without failing the build. The results used
here come from run 50400286861 on commit c28dc44 and are stored in
`scans/ci/findings.md` (Semgrep: 14 files scanned, 6 findings; Bandit: 419 lines,
7 findings). An earlier run on commit 2d03680 (run 50393798241) also reported
Flask `debug=True` (Semgrep `debug-enabled`, Bandit B201, severity HIGH); that
finding disappeared after the debug switch was changed (2.1), which is a direct
check that the fix works.

**OWASP ZAP** ran through the Automation Framework, started by
`zap/run_zap.sh` with the plan `zap/plan.yaml` in the ZAP stable container,
which joins the compose network and scans `http://web:5000`. The setup:

- **Authentication.** `zap/get_session.py` logs in by script: `POST /part1_correct`,
  then `POST /part1_2fa` with a TOTP computed from the seeded secret (RFC 6238,
  standard library only). That gives the Flask `session` cookie for the secure
  routes. For the vulnerable routes it forges the `remember` cookie as
  `base64(alice)`. It then probes `/part2_*` and `/part3_*` and aborts unless all
  four return 200.
- **Cookie injection.** A ZAP replacer rule (passed with `-config`) sets
  `Cookie: remember=...; session=...` on every request: spider, passive and
  active scan.
- **Coverage.** The context lists all 12 URLs (home page, the three form pages,
  `/register`, `/part1_2fa` and both versions of each part). A `requestor` job seeds a
  GET and a POST for each form with valid values, and the spider runs for up to
  5 minutes with comment parsing. `/logout` is excluded because it clears the
  session. The plan writes a passive-only baseline report and then a full report.
- **Active scan tuning for Part 2.2.** The price fields are numeric and
  unquoted, and a scanner that only sends text values gets nothing but errors
  from them. The seeded requests carry numeric prices (10 and 50), and ZAP's form
  handler is configured with `v_pricemin=10`, `v_pricemax=50` and the matching
  `c_` fields, so mutations start from a valid search. The SQL injection rules
  (40018, 40022) and the XSS rules (40012, 40014, 40026) run at strength high,
  threshold low. With that setup ZAP found numeric SQL injection on
  `v_pricemin` and `v_pricemax` of `/part3_vulnerable`: four "SQL Injection -
  PostgreSQL" instances and two time-based ones, whose attack string contains
  `case when cast(pg_sleep(15) as varchar) > ''`. I did not run an untuned scan
  for comparison, so this shows that the tuned scan finds the flaw, not that
  an untuned one would miss it.

The final scan finished at 22:16 UTC on 2026-12-18 against the final code and
gave 87 alert instances (`zap/alerts.md`, `zap/zap-full.json`,
`zap/zap-full-report.html`; the passive baseline is `zap/zap-baseline.json`).
One limitation of the setup: the seed data has only a PBKDF2 hash for `alice`,
and the vulnerable login compares the typed password directly with that column,
so the seeded request `alice/password123` returns 401 on `/part1_vulnerable`.
ZAP reaches the vulnerable pages through the forged cookie, not through that
login.

### 3.2 Reported vulnerabilities, classified as TP / FP

A finding is a **TP** when the reported weakness really exists at that
location, including hardening gaps such as missing headers. It is a **FP** when
the tool reports something that is not a vulnerability as stated, which I checked
by reading the code or by sending requests. Informational ZAP alerts that
describe the application rather than a weakness are listed but not scored.
Instance counts are given where one finding appears several times. Line numbers
are those of `scans/ci/findings.md` (commit c28dc44).

**Semgrep** (6 findings in 5 distinct locations)

| # | Location | Rule | Inst. | TP/FP | Reason |
|---|---------------|-------------------------------|-----:|-------|-------------------------|
| S1 | `python/Dockerfile:14` | `missing-user` | 1 | TP | `CMD` runs as root; no `USER` line |
| S2 | `app.py:127` | `tainted-sql-string` | 1 | TP | login query, request input in the SQL string |
| S3 | `app.py:156` | `tainted-sql-string` | 1 | TP | username-exists query, same flaw |
| S4 | `app.py:276`, `:280` | `sql-injection-db-cursor-execute`, `tainted-sql-string` | 2 | TP | `INSERT` in `part2_vulnerable`; two rules, one sink |
| S5 | `app.py:473` | `avoid_app_run_with_bad_host` | 1 | FP | `0.0.0.0` is needed inside a container; compose publishes only `127.0.0.1:8080` |

**Bandit** (7 findings)

| # | Location | Test | Inst. | TP/FP | Reason |
|---|--------------|------------|-----:|-------|-------------------------------------------------------|
| B1 | `app.py:128` | B608 (LOW) | 1 | TP | login query (`part1_vulnerable`) |
| B2 | `app.py:156` | B608 | 1 | TP | username-exists query |
| B3 | `app.py:280` | B608 | 1 | TP | `INSERT` in `part2_vulnerable` |
| B4 | `app.py:382` | B608 (LOW) | 1 | TP | `WHERE` built from user text in `part3_vulnerable`; the only SAST hit on Part 3 |
| B5 | `app.py:439` | B608 (LOW) | 1 | FP | `part3_correct`: the `%`-formatted parts are constants (column list, operator from a fixed tuple); values go through `%s` placeholders |
| B6 | `app.py:465` | B608 | 1 | FP | `/demo`: `table` iterates over a fixed tuple, no user input |
| B7 | `app.py:473` | B104 | 1 | FP | bind to all interfaces, same reason as S5 |

**ZAP** (87 instances; 71 scored, 16 informational)

| # | Alert (plugin) and location | Inst. | TP/FP | Reason |
|----|----------------------------------|-----:|-------|--------------------------------------------------|
| Z1 | SQL Injection (40018), `/part1_vulnerable` `v_username`, `v_password`, GET+POST | 6 | TP | exploited, see exploit 1 |
| Z2 | SQL Injection, `/part2_vulnerable` `v_text` | 1 | TP | concatenated `INSERT` |
| Z3 | SQL Injection, `/part3_vulnerable` `v_name`, `v_author`, `v_category_id`, GET+POST | 6 | TP | concatenated `WHERE` |
| Z4 | SQL Injection - PostgreSQL (40018), `/part3_vulnerable` `v_pricemin`, `v_pricemax` | 4 | TP | unquoted numeric fields |
| Z5 | SQL Injection - PostgreSQL Time Based (40022), same fields, GET | 2 | TP | `pg_sleep(15)` payload |
| Z6 | XSS Reflected (40012), `/part1_vulnerable` `v_username` | 3 | TP | "Unknown username '...'" is returned as `text/html`; `<script>alert(1)</script>` came back unescaped |
| Z7 | XSS Reflected, `/part2_vulnerable` `v_text` | 1 | TP | the posted text is echoed in the message list |
| Z8 | XSS Persistent (40014), `/part2_vulnerable`; sources `v_text`, `v_username`, and `c_text` from `/part2_correct` | 3 | TP | the page had 106 raw `<script>alert(1)` payloads, while `/part2_correct` shows the same data as 106 escaped strings and 0 raw ones |
| Z9 | Sensitive Information in URL (10024), `/part1_vulnerable` | 2 | TP | username and password accepted as query parameters (GET) |
| Z10 | Absence of Anti-CSRF Tokens (10202), `/part1.html`, `/part1_2fa` (2), `/part3.html`, `/register` | 5 | TP | no forms carry a token |
| Z11 | CSP Header Not Set (10038), `/part1_2fa`, `/part1_correct`, `/part1_vulnerable`, `/part3_correct`, `/robots.txt` | 5 | TP | only `/part2_correct` sends a policy |
| Z12 | Missing Anti-clickjacking Header (10020) | 5 | TP | no `X-Frame-Options` or `frame-ancestors` |
| Z13 | CSP: Failure to Define Directive with No Fallback (10055), `/part2_correct` | 2 | TP | policy lacks `frame-ancestors`, `form-action`, `base-uri`; low impact |
| Z14 | Cookie without SameSite (10054), `session` | 2 | TP | no `SESSION_COOKIE_SAMESITE` |
| Z15 | Server version leak (10036), `Werkzeug/3.1.9 Python/3.12.3` | 5 | TP | real, low risk |
| Z16 | X-Content-Type-Options Missing (10021) | 5 | TP | header absent |
| Z17 | SQL Injection (40018), `/part1_correct` `c_username`, attack `ZAP' AND '1'='1` | 1 | FP | parameterized query; ZAP compares a valid login (302) with a failed one (401). `alice` + valid password gives 302; `alice' AND '1'='1`, `alice' OR '1'='1' --` and `alice' --` with that password all give 401 |
| Z18 | SQL Injection, `/part3_correct` `c_name`, `c_author`, `c_category_id`, attacks `perl%`, `Larry%`, `Programming%` | 3 | FP | `%` is an `ILIKE` wildcard: `perl` and `perl%` return 2 books, `%` returns all 5, while `perl' OR '1'='1` and `zzz' AND 1=1` return 0 |
| Z19 | SQL Injection, `/register` `r_username`, attack `ZAP' AND '1'='1` | 1 | FP | the payload is stored as a literal username (psql shows rows such as `x' OR '1'='1` and `../../etc/passwd`); the first registration gives 200 and a repeat gives 409, which ZAP read as a boolean difference |
| Z20 | Buffer Overflow (30001), `/part2_vulnerable` `v_text`, `/part3_vulnerable` `v_pricemin`, `v_pricemax` | 5 | FP | Python has no such overflow. A 2100-character value gives HTTP 500 with the database error: "value too long for type character varying(256)" on part 2 and `column "aaaa..." does not exist` on part 3. The real issue is the verbose DB error, not a buffer |
| Z21 | Timestamp Disclosure - Unix (10096), `/` | 2 | FP | the "timestamp" `2026182950` is the student number on the home page |
| Z22 | Suspicious Comments (10027), `/part2_vulnerable` | 2 | FP | matched `SELECT` inside a stored XSS payload posted by the scan itself |
| - | Authentication Request Identified (5), Session Management Response (2), Modern Web Application (2), User Agent Fuzzer (3), GET for POST (4) | 16 | info | describe the application; not scored |

A path traversal alert on `/register` that the first scan produced did not
appear in the final one; it was the same kind of false positive as Z19.

**Totals** (instance-based, informational excluded)

| Tool | Reported | Scored | TP | FP | Precision |
|------|---------:|-------:|---:|---:|----------:|
| Semgrep | 6 | 6 | 5 | 1 | 83.3 % |
| Bandit | 7 | 7 | 4 | 3 | 57.1 % |
| ZAP | 87 | 71 | 57 | 14 | 80.3 % |

By distinct finding (rows of the tables) the precision is 4/5 = 80 % for
Semgrep, 4/7 = 57 % for Bandit and 16/22 = 73 % for ZAP. ZAP's 14 false
positives are concentrated in five alert types, and three of them are SQL
injection alerts raised on code that is parameterized. These are the alerts that
would mislead a reader who trusted the severity label.

### 3.3 False negatives (not detected) and the manual exploit

The ground truth is the 16 flaws of the vulnerable side: the LLM review rows 1-15
plus the reflected XSS that ZAP found (row 3a), plus the app-wide issues (rows
16-24 of the matrix below). A "-" means the tool reported nothing for it.

| Vulnerability | Semgrep | Bandit | ZAP | LLM |
|---------------|:-------:|:------:|:---:|:---:|
| 1. Part 1 SQLi login bypass (L127) | Y | Y | Y | Y |
| 2. Part 1 SQLi in username-exists query (L156) | Y | Y | partial | Y |
| 3. Part 1 user enumeration | - | - | - | Y |
| 3a. Part 1 reflected XSS in the error message (L162-163) | - | - | Y | - |
| 4. Part 1 credentials accepted in GET URL | - | - | Y | Y |
| 5. Part 1 password written to the log | - | - | - | Y |
| 6. Verbose DB error returned to client | - | - | partial | Y |
| 7. Forgeable `remember` cookie (auth logic) | - | - | - | Y |
| 8. `remember` cookie without flags | - | - | - | Y |
| 9. Vulnerable login compares the typed password with the raw column | - | - | - | Y* |
| 10. Part 2 SQLi in `INSERT` | Y | Y | Y | Y |
| 11. Part 2 stored XSS | - | - | Y | Y |
| 12. Part 3 SQLi, text fields | - | Y | Y | Y |
| 13. Part 3 SQLi, numeric price fields | - | Y | Y | Y |
| 14. Part 3 XSS via DB values rendered raw | - | - | - | Y |
| 15. Part 3 full query logged | - | - | - | Y |
| 16. No CSRF tokens | - | - | Y | Y |
| 17. Cookie flags (`SameSite`) | - | - | Y | Y |
| 18. Published default session key | - | - | - | Y |
| 19. `debug=True` (before the fix) | Y | Y | - | Y |
| 20. Missing CSP / clickjacking / nosniff headers | - | - | Y | Y |
| 21. Container runs as root | Y | - | - | Y |
| 22. Default DB credentials in source | - | - | - | Y |
| 23. No rate limit on login and TOTP | - | - | - | Y |
| 24. `/demo` reachable without login | - | - | - | Y |

Rows 18 and 19 describe the code before the fixes of 2.1; for row 19 the
detection is from run 50393798241 (commit 2d03680). Partial for ZAP means the
alert covers the same endpoint and parameters but not the specific sink (row 2),
or the 500 error appeared only as the misclassified Buffer Overflow (row 6).
`Y*`: the LLM inferred this without seeing the seed data. The seed stores PBKDF2
hashes, so the claim is true of the query but wrong about stored passwords.
Of the 16 vulnerable-side flaws, Semgrep detects 3, Bandit 5, ZAP 7 (plus 2
partial) and the LLM review 15.

**Why each is missed.**

- *Semgrep on Part 3 (rows 12-13).* The user text is formatted into fragments
  that are appended to a list, joined with `" AND ".join(...)`, and only then
  formatted into the final query. The taint rules in the Python rule sets match a
  direct flow from the request into a formatted SQL string; I did not verify why
  the flow through the list was not followed, but it is the one structural
  difference from the Part 1 and 2 sinks that Semgrep did find. Bandit's B608 is
  purely syntactic (a `%`-formatted string that starts with `SELECT`), so it
  catches the final query on line 382 but cannot tell that it is tainted, which
  is also why it fires on the safe `part3_correct` (B5).
- *Semgrep and Bandit on stored XSS (row 11) and Part 3 XSS (row 14).* The HTML
  is built by `"<li>%s</li>" % ...` and returned as a plain string. There is no
  template and no `Markup` call, so rules for unescaped template output
  presumably have nothing to match (I did not inspect the rule sources); the
  sink is ordinary string formatting.
- *Enumeration, password logging, cookie flags, missing rate limit (rows 3, 5,
  8, 23).* These are about what the application does, not about a dangerous API
  call, so pattern rules have nothing to match. ZAP does not compare the two
  login messages, and the logged password is invisible from outside.
- *ZAP on row 14.* It never produced a payload that both closed the SQL and
  emitted markup; reaching the XSS needs a `UNION` first. I confirmed by hand
  that `zzz' UNION SELECT 1,'<script>alert(7)</script>','a','b',1,NULL --` comes
  back unescaped.
- *Forged `remember` cookie (row 7), and the app-wide secrets (rows 18, 22).*
  See the exploit below. A published default key or a database password in a
  default argument is not recognised as a secret by either static tool here.
- *Second-order behaviour.* The stored message is injectable directly, and ZAP
  reports it as ordinary SQL injection on `v_text`. A true second-order case,
  where a stored value is used in a later query, does not exist in this app, so
  that class of false negative was not exercised.

**Part 2.2 exploit: forgeable `remember` cookie.** After a successful login the
vulnerable side sets `remember = base64(username)`. `vuln_current_user()`
decodes it and trusts it as the identity for `/part2_vulnerable` and
`/part3_vulnerable`, with no signature and no server-side session. Anyone can
therefore mint a cookie for any user, and no password is ever sent. A static
analyser sees base64 decoding as data handling, not as an authentication
decision, and a dynamic scanner has no oracle that says the value is an identity
token, so all three tools stay silent; only the code review reported it.
`exploits/exploit_remember_cookie.py` mints the cookie and requests the
login-only page. Output against the final application
(`exploits/output/exploit_remember_cookie.txt`):

```
[*] Forged remember cookie for 'admin': YWRtaW4=
[*] HTTP status: 200
[+] SUCCESS: reached the login-only page as 'admin' with no authentication.
```

The second exploit, `exploits/exploit_sqli_login.py`, bypasses the password with
`alice' --` on `/part1_vulnerable`. This is the flaw that Semgrep, Bandit and ZAP
all report. Output (`exploits/output/exploit_sqli_login.txt`):

```
[*] Payload username: alice' --
[*] HTTP status     : 200
[*] Set-Cookie      : remember=YWxpY2U=; Path=/
[*] Response body   : <p>Welcome, alice. You are logged in (vulnerable).</p>...
[+] SUCCESS: logged in without a valid password (SQLi bypass).
```

Both scripts were run again against the final application before writing this
report and report SUCCESS.

### 3.4 Tool comparison

- **Semgrep** reads the code and found the four string-built SQL sinks of
  Parts 1 and 2 with the higher precision of the two static tools (5 of 6). It runs in seconds in CI and was the only tool to flag the
  root container. It missed Part 3, the XSS output sinks and every logic flaw.
- **Bandit** is lighter and found the Part 3 sink that Semgrep missed, but its
  B608 is a syntactic pattern, so it flags every `%`-formatted `SELECT`,
  including the safe ones: 3 of its 7 findings are false positives. It found
  the `debug=True` flaw as HIGH in the earlier run.
- **OWASP ZAP** exercises the running application and confirms exploitability
  with real payloads: it was the only tool to find XSS and the only one to find
  the numeric and time-based injection by sending values. It reports many
  header-level issues the static tools cannot see. Its weak points are an
  authenticated context (needed scripting, 3.1), noise (three SQL injection
  false positives on code that is parameterized, a "Buffer Overflow" label on
  database errors) and the absence of any view of logic flaws.
- Coverage on the 16 vulnerable-side flaws is 3, 5 and 7 (plus 2 partial) for
  Semgrep, Bandit and ZAP. At least one of the three tools fully detects 8 of 16
  (rows 1, 2, 3a, 4, 10-13); rows 3, 5, 7, 8, 9, 14 and 15 are found by none,
  and row 6 only indirectly. The false negatives are logic and
  information-handling flaws, and the false positives are mostly pattern
  matches on safe code (Bandit, Semgrep) or boolean differences on safe input
  (ZAP).

The practical lesson matches Antunes and Vieira (2015): no single tool is
sufficient, static and dynamic analysis are complementary, and tools do not
replace manual code review for logic vulnerabilities.

### 3.5 LLM code review

`scans/llm/llm_review.md` holds a review done by claude-sonnet-5-5 (Anthropic),
run as a coding agent on 2026-12-18. It read `python/app/{app,db,security}.py`,
all templates, `docker-compose.yml`, both Dockerfiles and `requirements.txt` as
of commit 2d03680, without any scanner output, with the prompt "act as a
security code reviewer; list every vulnerability in vulnerable AND secure routes
with CWE, severity, evidence, confidence". The result is 38 rows: 15 on the
vulnerable routes, 10 on the secure routes, 13 app-wide.

**What it found that the tools missed.** 15 of the 16 vulnerable-side flaws
(all but the reflected XSS of row 3a), including
the seven that no tool reports (enumeration, password in the log, forgeable
cookie, `remember` cookie flags, plaintext password comparison, XSS through
`UNION` output, logged search query). On the secure side and
app-wide: no rate limiting or lockout on password and TOTP attempts,
replayable TOTP codes, a timing difference between existing and unknown users
in `part1_correct`, the published default session key, default database
credentials, an unauthenticated `/demo` route, and a PBKDF2 count below
current OWASP guidance. It also marked the Bandit hit on `part3_correct` as a
probable false positive and named the `%` wildcard residue in `ILIKE`, which
matches what I found by hand for Z18.

**What I checked by hand.** Row 7 (exploit), row 11 (ZAP and manual), rows 12-13
(ZAP), row 3 (the two messages are in the code), row 14 (the `UNION` payload
above returns raw), row 25 (the wildcard test). Rows 28 and 29 were true and are
fixed in this version. I did not verify the other rows one by one, so I give no
TP/FP count for the LLM.

**Weaknesses.**

- *Nothing is executed.* Every claim is an inference from reading code. Row 9
  says passwords are compared in plaintext; this was marked as inferred because
  the seed was not read, and the seed in fact stores PBKDF2 hashes, so the
  claim is wrong about the data. Row 16 says users without a TOTP secret skip
  2FA; the branch exists, but the seeded user has a TOTP secret and `/register`
  always creates one, so it is not reachable with the data in this project.
- *No severity calibration against the running system.* It rated row 29
  (debug on) High as a code fact; whether the Werkzeug PIN would stop an
  attacker was not tested.
- *Coverage depends on the files given.* It did not read the SQL schema or the
  seed, and could not see run-time behaviour such as the 500 responses on
  oversized input, which ZAP and the logs show.
- *Output is not reproducible and has no stable rule ids,* unlike Semgrep and
  Bandit, so it cannot be a gate in CI. The review is also frozen at commit
  2d03680.

**Comparison.** The review reached the highest recall on the known flaws (15 of 16,
against 3, 5 and 7 for the tools; it missed the reflected XSS in the Part 1 error
message) because it can reason about intent: it
recognised the cookie as an identity token and the two login messages as an
oracle. The tools are better at what a reader cannot do cheaply: ZAP proved
exploitability and found the numeric and time-based injection by sending
values, and Semgrep and Bandit give repeatable results on every push. The tools
give evidence; the review gives coverage; a defensible workflow uses both, with
the review's claims confirmed by a test or a request before they are accepted.

## 4. Secure coding practices used (summary)

- Parameterized queries everywhere in the correct versions; fixed column lists.
- PBKDF2-HMAC-SHA256 with per-user salt and constant-time verification.
- Output encoding through Jinja2 autoescaping, plus a Content-Security-Policy on
  the stored-message page.
- Identity in a signed Flask session (client-side cookie, HMAC) instead of an
  unsigned identity cookie; signing key from the environment or random per
  start, never in the source.
- Debug mode off unless `FLASK_DEBUG=1`.
- Input validation before the query: numeric price bounds converted with
  `float()`, NUL bytes and over-long messages rejected, so the secure routes
  return 400 or 401 instead of 500.
- Generic authentication error messages to avoid enumeration oracles.
- TOTP second factor on the secure login.
- Database port not published; web port bound to `127.0.0.1` only.
- Static analysis enforced in CI (shift-left / DevSecOps).

Known gaps left in the secure side, found by ZAP and the LLM review: no CSRF
tokens, no security headers except on `/part2_correct`, no `SameSite` on the
session cookie, no rate limiting, and the container still runs as root.

## References

- J. Antunes and M. Vieira, "Assessing and Comparing Vulnerability Detection
  Tools for Web Services," *IEEE Transactions on Services Computing*, vol. 8,
  no. 2, pp. 269-283, 2015.
- OWASP, *Secure Coding Practices Quick Reference Guide*, v2.0.
- OWASP, *Top 10* and *Application Security Verification Standard*.
- Semgrep documentation (docs.semgrep.dev); Bandit documentation
  (bandit.readthedocs.io); OWASP ZAP documentation.
