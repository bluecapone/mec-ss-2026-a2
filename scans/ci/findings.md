# CI scan findings (run 50400286861, commit c28dc44)

Source lines taken verbatim from commit c28dc44 (Semgrep OSS JSON has `lines: requires login`).

## Semgrep

Total: 6 ({'ERROR': 4, 'WARNING': 2}). Errors: 0. Skipped: None. Scanned files: 14.

| # | file:line | rule id | severity | message | flagged source | enclosing |
|---|---|---|---|---|---|---|
| 1 | python/Dockerfile:14 | dockerfile.security.missing-user.missing-user | ERROR | By not specifying a USER, a program in the container may run as 'root'. This is a security hazard. If an attacker can control a process running as root, they... | `CMD ["python", "app.py"]` | n/a (non-Python file) |
| 2 | python/app/app.py:127 | python.flask.security.injection.tainted-sql-string.tainted-sql-string | ERROR | Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally result in a SQL inje... | `query = (`<br>`"SELECT username FROM users "`<br>`"WHERE username = '%s' AND password = '%s'" % (username, password)`<br>`)` | part1_vulnerable() @route '/part1_vulnerable' |
| 3 | python/app/app.py:156 | python.flask.security.injection.tainted-sql-string.tainted-sql-string | ERROR | Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally result in a SQL inje... | `"SELECT 1 FROM users WHERE username = '%s'" % username` | part1_vulnerable() @route '/part1_vulnerable' |
| 4 | python/app/app.py:276 | python.django.security.injection.sql.sql-injection-using-db-cursor-execute.sql-injection-db-cursor-execute | WARNING | User-controlled data from a request is passed to 'execute()'. This could lead to a SQL injection and therefore protected information could be leaked. Instead... | `text = request.form.get("v_text", "")`<br>`# VULNERABLE: string-built INSERT -> stored (second-order) SQL injection.`<br>`try:`<br>`cur.execute(`<br>`"INSERT INTO messages (author, message) "`<br>`"VALUES ('%s', '%s')" % (user[:16], text)`<br>`)`<br>`conn.commit()`<br>`except Exception as exc:`<br>`conn.rollback()`<br>`conn.close()`<br>`return "SQL error: %s" % exc, 500` | part2_vulnerable() @route '/part2_vulnerable' |
| 5 | python/app/app.py:280 | python.flask.security.injection.tainted-sql-string.tainted-sql-string | ERROR | Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally result in a SQL inje... | `"INSERT INTO messages (author, message) "`<br>`"VALUES ('%s', '%s')" % (user[:16], text)` | part2_vulnerable() @route '/part2_vulnerable' |
| 6 | python/app/app.py:473 | python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host | WARNING | Running flask app with host 0.0.0.0 could expose the server publicly. | `app.run(host="0.0.0.0", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1", threaded=True)` | module level |

## Bandit

Total: 7 ({'MEDIUM': 7}). Errors: 0. LOC scanned: 419.

| # | file:line | test id | severity (confidence) | message | flagged source | enclosing |
|---|---|---|---|---|---|---|
| 1 | python/app/app.py:128 | B608 hardcoded_sql_expressions | MEDIUM (LOW) | Possible SQL injection vector through string-based query construction. | `"SELECT username FROM users "`<br>`"WHERE username = '%s' AND password = '%s'" % (username, password)` | part1_vulnerable() @route '/part1_vulnerable' |
| 2 | python/app/app.py:156 | B608 hardcoded_sql_expressions | MEDIUM (MEDIUM) | Possible SQL injection vector through string-based query construction. | `"SELECT 1 FROM users WHERE username = '%s'" % username` | part1_vulnerable() @route '/part1_vulnerable' |
| 3 | python/app/app.py:280 | B608 hardcoded_sql_expressions | MEDIUM (MEDIUM) | Possible SQL injection vector through string-based query construction. | `"INSERT INTO messages (author, message) "`<br>`"VALUES ('%s', '%s')" % (user[:16], text)` | part2_vulnerable() @route '/part2_vulnerable' |
| 4 | python/app/app.py:382 | B608 hardcoded_sql_expressions | MEDIUM (LOW) | Possible SQL injection vector through string-based query construction. | `query = "SELECT %s FROM books WHERE %s ORDER BY book_id" % (BOOK_COLS, where)` | part3_vulnerable() @route '/part3_vulnerable' |
| 5 | python/app/app.py:439 | B608 hardcoded_sql_expressions | MEDIUM (LOW) | Possible SQL injection vector through string-based query construction. | `query = "SELECT %s FROM books WHERE %s ORDER BY book_id" % (BOOK_COLS, where)` | part3_correct() @route '/part3_correct' |
| 6 | python/app/app.py:465 | B608 hardcoded_sql_expressions | MEDIUM (MEDIUM) | Possible SQL injection vector through string-based query construction. | `cur.execute("SELECT * FROM %s" % table)  # fixed identifiers, no user input` | demo() @route '/demo' |
| 7 | python/app/app.py:473 | B104 hardcoded_bind_all_interfaces | MEDIUM (MEDIUM) | Possible binding to all interfaces. | `app.run(host="0.0.0.0", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1", threaded=True)` | module level |
