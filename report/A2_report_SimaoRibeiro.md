# Secure Coding and Vulnerability Detection — Report

**Software Seguro · Practical Assignment #2**
**Simão Ribeiro (2026182950) · individual**

## 1. Overview

This work implements a small web application backed by PostgreSQL. Each of the
three required features exists in two versions, a vulnerable one and a correct
(secure) one, so that a detection tool can be pointed at both and the difference
can be measured. The application is written in Python with Flask and runs in
Docker together with the database container provided with the assignment. The
detection part uses Semgrep and Bandit for static analysis, both wired into a
GitHub Actions pipeline, and OWASP ZAP for dynamic testing.

The stack was chosen around the tools. Semgrep has mature rule sets for Python
and Flask, it runs in continuous integration in a single step, and ZAP tests any
HTTP application regardless of language. That satisfies the requirement of at
least one testing tool and at least one static analysis tool running in the
pipeline.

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
   different message for an existing username ("wrong password") than for an
   unknown one, which lets an attacker map valid accounts.
3. **Forgeable identity cookie.** On success the server sets
   `remember = base64(username)`, an unsigned value that the login-only pages
   later trust as proof of identity.

**Correct version.** The query is parameterized, so user input never becomes
part of the SQL text:

```python
cur.execute("SELECT password, totp_secret FROM users WHERE username = %s", (username,))
```

Passwords are stored as `pbkdf2_sha256$iterations$salt$hash` with a per-user
random salt and 200000 iterations, and verified in constant time with
`hmac.compare_digest`, which removes both plaintext storage and timing oracles.
A single generic error message is returned for every failure, so there is no
enumeration oracle. Identity is carried in the signed Flask session rather than
in a client-controlled cookie.

**2FA challenge.** The secure login requires a TOTP second factor (RFC 6238,
`pyotp`) after the password. The first factor only sets a `pending_user` marker;
the authenticated session is granted only after the six-digit code verifies.
A user enrols the secret at `/register`.

### 2.2 Stored message (`/part2_vulnerable`, `/part2_correct`)

Both versions require a prior login. The vulnerable version inserts the text with
a concatenated `INSERT` (second-order SQL injection) and then prints every stored
message into raw HTML with no escaping, which is a **stored XSS**: a payload such
as `<script>alert(document.cookie)</script>` runs for every later visitor. The
correct version uses a parameterized insert and renders through Jinja2
autoescaping, where each value is emitted as text and never as markup, and it
adds a `Content-Security-Policy` header as defence in depth.

### 2.3 Advanced book search (`/part3_vulnerable`, `/part3_correct`)

The search form has text fields (title, author, category), numeric price bounds,
and an any/all match selector. The vulnerable version builds the whole `WHERE`
clause by concatenation, including the numeric price bounds, so injection is
possible even where the scanner expects a number. The correct version builds the
clause with placeholders, validates the numeric and date domains before they
reach the query, and keeps a fixed column list so no identifier comes from user
input.

## 3. Exercise 2 — detection

### 3.1 Tools and how they were run

- **Semgrep** (static), configs `p/python`, `p/flask`, `p/owasp-top-ten`, run in
  GitHub Actions on every push, output as SARIF and JSON.
- **Bandit** (static, the optional extra tool), run in the same pipeline.
- **OWASP ZAP** (dynamic), baseline scan followed by an active scan against
  http://localhost:8080, with the active scan tuned to probe the numeric price
  fields of Part 3.

Static analysis sees the source of all six endpoints. Dynamic testing needs an
authenticated context for Parts 2 and 3, so ZAP was given the vulnerable
`remember` cookie (and a valid session for the secure pages) so that the
login-only endpoints could be reached.

> To fill in after running the tools: attach the ZAP report and the Semgrep /
> Bandit JSON, then complete the counts below.

### 3.2 Reported vulnerabilities, classified as TP / FP

| # | Location | Tool(s) | Type | TP/FP | Notes |
|---|----------|---------|------|-------|-------|
| 1 | `/part1_vulnerable` | ZAP, Semgrep | SQL injection | TP | auth bypass confirmed by exploit |
| 2 | `/part2_vulnerable` | ZAP, Semgrep | Stored XSS | TP | payload executes on reload |
| 3 | `/part2_vulnerable` | Semgrep | SQLi (2nd order) | TP | string-built INSERT |
| 4 | `/part3_vulnerable` | ZAP, Semgrep | SQL injection | TP | WHERE built by concatenation |
| 5 | `/demo` (`app.py`) | Semgrep, Bandit | SQLi (string-formatted query) | FP | the formatted value is a hardcoded table name from a fixed tuple, never user input |
| ... | | | | | |

Replace the placeholder rows with the real findings. Row 5 is a concrete false
positive to keep: the `/demo` route runs `"SELECT * FROM %s" % table` where
`table` iterates over a fixed literal tuple, so the query is not attacker
controlled even though a static rule matches the string formatting. For every
false positive, record why the tool flagged safe code.

### 3.3 False negatives (not detected) and the manual exploit

The vulnerability that neither tool reports is the **forgeable `remember`
cookie** (authentication logic flaw). A static analyser sees `base64` as ordinary
data handling, not an authentication decision, and a dynamic scanner has no
oracle that tells it the cookie is an identity token, so both miss it. The
exploit is `exploits/exploit_remember_cookie.py`: it mints `base64("admin")`,
sends it as the `remember` cookie, and reaches the login-only page as that user
without ever authenticating.

Other expected false negatives to confirm and explain: the username enumeration
oracle in Part 1 (a behavioural difference a scanner rarely attributes to a
vulnerability) and the second-order SQL injection in Part 2 if the dynamic
scanner does not correlate the stored value with the later query.

### 3.4 Tool comparison

- **Semgrep** reads the code, so it finds the concatenation sinks directly and
  runs fast in CI, but it has no runtime view, produces false positives on
  patterns that look unsafe but are not, and cannot judge logic flaws such as the
  cookie trust decision.
- **Bandit** is lighter and good at flagging risky Python APIs, with narrower
  coverage of web-specific issues than Semgrep.
- **OWASP ZAP** exercises the running application and confirms exploitability,
  which removes some false positives, but it needs an authenticated context to
  reach the login-only pages, struggles with second-order flaws, and reports
  nothing about the internal logic of the cookie.

The practical lesson matches Antunes and Vieira (2015): no single tool is
sufficient, static and dynamic analysis are complementary, and tools do not
replace manual code review for logic vulnerabilities.

## 4. Secure coding practices used (summary)

- Parameterized queries everywhere in the correct versions.
- PBKDF2-HMAC-SHA256 with per-user salt and constant-time verification.
- Output encoding through Jinja2 autoescaping, plus a Content-Security-Policy.
- Server-side signed sessions instead of client-controlled identity cookies.
- Input validation of numeric and date domains before querying.
- Generic authentication error messages to avoid enumeration oracles.
- TOTP second factor on the secure login.
- Static analysis enforced in CI (shift-left / DevSecOps).

## References

- J. Antunes and M. Vieira, "Assessing and Comparing Vulnerability Detection
  Tools for Web Services," *IEEE Transactions on Services Computing*, vol. 8,
  no. 2, pp. 269-283, 2015.
- OWASP, *Secure Coding Practices Quick Reference Guide*, v2.0.
- OWASP, *Top 10* and *Application Security Verification Standard*.
- Semgrep documentation (docs.semgrep.dev); Bandit documentation
  (bandit.readthedocs.io); OWASP ZAP documentation.
