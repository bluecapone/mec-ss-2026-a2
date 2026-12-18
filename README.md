# Secure Software - Practical Assignment #2

**Secure Coding and Vulnerability Detection**

- **Student:** Simão Ribeiro
- **Number:** 2026182950
- **Mode:** individual
- **Stack:** Python 3.12 / Flask, PostgreSQL (Docker)
- **Detection tools:** Semgrep + Bandit (static, in CI) and OWASP ZAP (dynamic)

## Layout

```
.
├── docker-compose.yml           # db + web
├── .github/workflows/sast.yml   # Semgrep + Bandit on every push (DevSecOps)
├── postgresql/                  # DB image + schema + seed data
├── python/                      # Flask image
│   └── app/                     # app.py, db.py, security.py, templates/
├── exploits/                    # PoC scripts
└── report/                      # the written report
```

## Build and run

Requires Docker.

```sh
docker compose up --build
```

- Web app: http://localhost:8080
- PostgreSQL: internal only (reachable by `web` as `db:5432`; not published on the host). To inspect it: `docker compose exec db psql -U ddss-database-assignment-2`

The database is seeded with a secure demo user:

- username `alice`, password `password123`
- TOTP secret `MRSW23ZNONSWKZBNORXXI4BBEE` (add it to an authenticator app to log in through the secure form)

Create more secure users at http://localhost:8080/register (the page shows the TOTP secret / otpauth URI to enrol).

## The three features (each vulnerable + secure)

| Feature | Vulnerable route | Secure route | Main flaw demonstrated |
|---|---|---|---|
| 1.1 Authentication | `/part1_vulnerable` | `/part1_correct` (+`/part1_2fa`) | SQLi auth bypass, user enumeration, forgeable cookie vs parameterized query + PBKDF2 + TOTP |
| 1.2 Stored message | `/part2_vulnerable` | `/part2_correct` | stored XSS + SQLi in the INSERT vs autoescaping + parameterized insert + CSP |
| 1.3 Book search | `/part3_vulnerable` | `/part3_correct` | SQLi in a built WHERE vs placeholder query builder + type validation |

Parts 2 and 3 require a login first (use Part 1).

## Exploits (PoC)

Run against a live instance:

```sh
python3 exploits/exploit_sqli_login.py        # SQLi login bypass (tools detect this)
python3 exploits/exploit_remember_cookie.py   # forgeable cookie (tools miss this)
```

## Detection

- **Static (CI):** GitHub Actions runs Semgrep (`p/python`, `p/flask`, `p/owasp-top-ten`) and Bandit on every push; findings are uploaded as artifacts and SARIF.
- **Dynamic:** with the stack up, run `zap/run_zap.sh` (needs Docker, `python3`). It logs in by script (password + TOTP) to get a session cookie, injects `remember` + `session` cookies into every ZAP request, and runs the Automation Framework plan `zap/plan.yaml` (authenticated baseline, then active scan; `/logout` excluded; valid numeric seeds for the Part 3 price fields). Reports: `zap/zap-baseline*.{html,json}` and `zap/zap-full*.{html,json}`.

See `report/A2_report_SimaoRibeiro.md` for the TP/FP/FN analysis and tool comparison.
