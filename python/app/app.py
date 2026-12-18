#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Design and Development of Secure Software - Practical Assignment #2
Secure Coding and Vulnerability Detection.

Author: Simao Ribeiro (2026182950)

Each of the three features is implemented twice: a *vulnerable* endpoint and a
*correct* (secure) endpoint, so a scanner can be pointed at both and the
difference can be measured. The vulnerabilities are intentional and documented
in report/A2_report.md.

  Part 1  authentication          /part1_vulnerable   /part1_correct
  Part 2  stored message          /part2_vulnerable   /part2_correct
  Part 3  advanced book search    /part3_vulnerable   /part3_correct

The vulnerable side also trusts a forgeable "remember" cookie (base64 of the
username). That authentication logic flaw is the vulnerability that the static
and dynamic tools do not report; the exploit is in exploits/.
"""

import base64
import logging
import os
import secrets

from flask import (
    Flask,
    make_response,
    redirect,
    render_template,
    render_template_string,
    request,
    session,
    url_for,
)

from db import get_db
from security import (
    hash_password,
    new_totp_secret,
    provisioning_uri,
    verify_password,
    verify_totp,
)

app = Flask(__name__)
# Signed-session secret. In a real deployment this comes from a secret manager,
# never from source control; here it is read from the environment with a
# dev-only fallback so the container runs out of the box.
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

logger = logging.getLogger("logger")


# ----------------------------------------------------------------------------
# Session helpers
# ----------------------------------------------------------------------------
def secure_current_user():
    """Identity for the *correct* endpoints: the signed Flask session only."""
    return session.get("user")


def vuln_current_user():
    """Identity for the *vulnerable* endpoints: the forgeable remember cookie.

    VULNERABLE: the cookie is base64(username) with no signature, so anyone can
    mint a cookie for any user. Kept on the vulnerable side on purpose.
    """
    raw = request.cookies.get("remember")
    if not raw:
        return None
    try:
        return base64.b64decode(raw.encode()).decode("utf-8", "replace")
    except Exception:
        return None


# ----------------------------------------------------------------------------
# Home + static form pages
# ----------------------------------------------------------------------------
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/part1.html", methods=["GET"])
def part1():
    return render_template("part1.html")


@app.route("/part2.html", methods=["GET"])
def part2():
    return render_template("part2.html")


@app.route("/part3.html", methods=["GET"])
def part3():
    return render_template("part3.html")


@app.route("/logout")
def logout():
    session.clear()
    resp = make_response(redirect(url_for("home")))
    resp.delete_cookie("remember")
    return resp


# ============================================================================
# PART 1 - AUTHENTICATION
# ============================================================================
@app.route("/part1_vulnerable", methods=["GET", "POST"])
def part1_vulnerable():
    if request.method == "GET":
        username = request.args.get("v_username", "")
        password = request.args.get("v_password", "")
    else:
        username = request.form.get("v_username", "")
        password = request.form.get("v_password", "")

    conn = get_db()
    cur = conn.cursor()
    # VULNERABLE: query built by string concatenation -> SQL injection.
    # Example bypass:  v_username = admin' --   (any password)
    query = (
        "SELECT username FROM users "
        "WHERE username = '%s' AND password = '%s'" % (username, password)
    )
    logger.info("part1_vulnerable query: %s", query)
    row = None
    try:
        cur.execute(query)
        row = cur.fetchone()
    except Exception as exc:  # the DB error itself leaks to the client below
        conn.close()
        return "SQL error: %s" % exc, 500

    if row:
        # VULNERABLE: identity carried in a forgeable, unsigned cookie.
        resp = make_response(
            "<p>Welcome, %s. You are logged in (vulnerable).</p>"
            '<p><a href="/part2.html">messages</a> '
            '<a href="/part3.html">search</a></p>' % row[0]
        )
        resp.set_cookie(
            "remember", base64.b64encode(row[0].encode()).decode()
        )
        conn.close()
        return resp

    # VULNERABLE: username-enumeration oracle (distinct messages).
    try:
        cur.execute(
            "SELECT 1 FROM users WHERE username = '%s'" % username
        )
        exists = cur.fetchone() is not None
    except Exception:
        exists = False
    conn.close()
    if exists:
        return "Wrong password for user '%s'." % username, 401
    return "Unknown username '%s'." % username, 401


@app.route("/part1_correct", methods=["POST"])
def part1_correct():
    username = request.form.get("c_username", "")
    password = request.form.get("c_password", "")
    if "\x00" in username:  # psycopg2 raises ValueError on NUL bytes -> would be a 500
        return render_template("message.html",
                               title="Login", msg="Invalid credentials."), 401

    conn = get_db()
    cur = conn.cursor()
    # SECURE: parameterized query; user input never touches the SQL text.
    cur.execute(
        "SELECT password, totp_secret FROM users WHERE username = %s",
        (username,),
    )
    row = cur.fetchone()
    conn.close()

    # SECURE: single generic message (no user-enumeration / password oracle),
    # and a constant-time hash verification inside verify_password().
    if row is None or not verify_password(row[0], password):
        return render_template("message.html",
                               title="Login", msg="Invalid credentials."), 401

    # First factor OK. Require the TOTP second factor before granting a session.
    session.clear()
    session["pending_user"] = username
    session["pending_has_totp"] = bool(row[1])
    if row[1]:
        return redirect(url_for("part1_2fa"))
    # user without 2FA configured: grant the session now
    session.pop("pending_user", None)
    session["user"] = username
    return render_template("message.html", title="Login",
                           msg="Logged in as %s (secure)." % username)


@app.route("/part1_2fa", methods=["GET", "POST"])
def part1_2fa():
    pending = session.get("pending_user")
    if not pending:
        return redirect(url_for("part1"))

    if request.method == "GET":
        return render_template("twofa.html", username=pending)

    code = request.form.get("c_totp", "")
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT totp_secret FROM users WHERE username = %s", (pending,)
    )
    row = cur.fetchone()
    conn.close()
    if row and verify_totp(row[0], code):
        session.pop("pending_user", None)
        session["user"] = pending
        return render_template("message.html", title="2FA",
                               msg="Logged in as %s (secure, 2FA)." % pending)
    return render_template("twofa.html", username=pending,
                           error="Invalid code."), 401


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")

    username = request.form.get("r_username", "").strip()
    password = request.form.get("r_password", "")
    if not username or not password:
        return render_template("register.html",
                               error="Username and password are required."), 400

    stored, salt_hex = hash_password(password)
    secret = new_totp_secret()
    conn = get_db()
    cur = conn.cursor()
    try:
        # SECURE: parameterized insert; password stored as pbkdf2 hash + salt.
        cur.execute(
            "INSERT INTO users (username, password, salt, totp_secret) "
            "VALUES (%s, %s, %s, %s)",
            (username, stored, salt_hex, secret),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        return render_template("register.html",
                               error="Username already exists."), 409
    conn.close()
    return render_template("register.html",
                           secret=secret,
                           otpauth=provisioning_uri(secret, username))


# ============================================================================
# PART 2 - STORED MESSAGE  (login required)
# ============================================================================
@app.route("/part2_vulnerable", methods=["GET", "POST"])
def part2_vulnerable():
    user = vuln_current_user()
    if not user:
        return redirect(url_for("part1"))

    conn = get_db()
    cur = conn.cursor()
    if request.method == "POST":
        text = request.form.get("v_text", "")
        # VULNERABLE: string-built INSERT -> SQL injection through the message text.
        try:
            cur.execute(
                "INSERT INTO messages (author, message) "
                "VALUES ('%s', '%s')" % (user[:16], text)
            )
            conn.commit()
        except Exception as exc:
            conn.rollback()
            conn.close()
            return "SQL error: %s" % exc, 500

    cur.execute("SELECT author, message FROM messages ORDER BY message_id")
    rows = cur.fetchall()
    conn.close()
    # VULNERABLE: stored messages concatenated into raw HTML (no escaping)
    # -> stored XSS. Example payload: <script>alert(document.cookie)</script>
    items = "".join(
        "<li><b>%s:</b> %s</li>" % (a, m) for (a, m) in rows
    )
    page = (
        "<h2>Messages (vulnerable)</h2>"
        '<form method="post" action="/part2_vulnerable">'
        '<input name="v_text" size="60"><button>Post</button></form>'
        "<ul>%s</ul>" % items
    )
    return page


@app.route("/part2_correct", methods=["GET", "POST"])
def part2_correct():
    user = secure_current_user()
    if not user:
        return redirect(url_for("part1"))

    conn = get_db()
    cur = conn.cursor()
    if request.method == "POST":
        text = request.form.get("c_text", "")
        if "\x00" in text or len(text) > 256:  # column is VARCHAR(256); NUL breaks psycopg2
            conn.close()
            return render_template("message.html", title="Message",
                                   msg="Invalid message."), 400
        # SECURE: parameterized INSERT.
        cur.execute(
            "INSERT INTO messages (author, message) VALUES (%s, %s)",
            (user[:16], text),
        )
        conn.commit()

    cur.execute("SELECT author, message FROM messages ORDER BY message_id")
    rows = cur.fetchall()
    conn.close()
    # SECURE: Jinja2 autoescaping renders every value as text, never markup.
    resp = make_response(
        render_template_string(
            """<h2>Messages (secure)</h2>
            <form method="post" action="/part2_correct">
              <input name="c_text" size="60"><button>Post</button></form>
            <ul>{% for a, m in rows %}<li><b>{{ a }}:</b> {{ m }}</li>{% endfor %}</ul>""",
            rows=rows,
        )
    )
    # SECURE: Content-Security-Policy as defence in depth against XSS.
    resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'"
    return resp


# ============================================================================
# PART 3 - ADVANCED BOOK SEARCH  (login required)
# ============================================================================
BOOK_COLS = "book_id, title, authors, category, price, book_date"


@app.route("/part3_vulnerable", methods=["GET", "POST"])
def part3_vulnerable():
    user = vuln_current_user()
    if not user:
        return redirect(url_for("part1"))
    src = request.form if request.method == "POST" else request.args

    name = src.get("v_name", "")
    author = src.get("v_author", "")
    category = src.get("v_category_id", "")
    pmin = src.get("v_pricemin", "")
    pmax = src.get("v_pricemax", "")
    match = src.get("v_radio_match", "all")  # all -> AND, any -> OR

    clauses = []
    if name:
        clauses.append("title ILIKE '%%%s%%'" % name)
    if author:
        clauses.append("authors ILIKE '%%%s%%'" % author)
    if category:
        clauses.append("category ILIKE '%%%s%%'" % category)
    # VULNERABLE: numeric fields concatenated too -> injectable even where the
    # scanner expects a number. Tune the scanner to probe these.
    if pmin:
        clauses.append("price >= %s" % pmin)
    if pmax:
        clauses.append("price <= %s" % pmax)

    joiner = " OR " if match == "any" else " AND "
    where = joiner.join(clauses) if clauses else "TRUE"
    # VULNERABLE: whole WHERE built by concatenation -> SQL injection.
    query = "SELECT %s FROM books WHERE %s ORDER BY book_id" % (BOOK_COLS, where)
    logger.info("part3_vulnerable query: %s", query)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(query)
        rows = cur.fetchall()
    except Exception as exc:
        conn.close()
        return "SQL error: %s" % exc, 500
    conn.close()
    items = "".join("<tr><td>%s</td></tr>" % (list(r),) for r in rows)
    return "<h2>Search results (vulnerable)</h2><table border=1>%s</table>" % items


@app.route("/part3_correct", methods=["GET", "POST"])
def part3_correct():
    user = secure_current_user()
    if not user:
        return redirect(url_for("part1"))
    src = request.form if request.method == "POST" else request.args

    name = src.get("c_name", "")
    author = src.get("c_author", "")
    category = src.get("c_category_id", "")
    pmin = src.get("c_pricemin", "")
    pmax = src.get("c_pricemax", "")
    match = src.get("c_radio_match", "all")
    if "\x00" in name + author + category + pmin + pmax:  # NUL -> psycopg2 ValueError (500)
        return render_template("message.html", title="Search",
                               msg="Invalid input."), 400

    clauses, params = [], []
    if name:
        clauses.append("title ILIKE %s")
        params.append("%" + name + "%")
    if author:
        clauses.append("authors ILIKE %s")
        params.append("%" + author + "%")
    if category:
        clauses.append("category ILIKE %s")
        params.append("%" + category + "%")
    # SECURE: validate the numeric domain before it reaches the query.
    for raw, op in ((pmin, ">="), (pmax, "<=")):
        if raw:
            try:
                value = float(raw)
            except ValueError:
                return render_template("message.html", title="Search",
                                       msg="Price must be a number."), 400
            clauses.append("price %s %%s" % op)
            params.append(value)

    joiner = " OR " if match == "any" else " AND "
    where = joiner.join(clauses) if clauses else "TRUE"
    # SECURE: fixed column list + placeholders; no user input in the SQL text.
    query = "SELECT %s FROM books WHERE %s ORDER BY book_id" % (BOOK_COLS, where)

    conn = get_db()
    cur = conn.cursor()
    cur.execute(query, params)
    rows = cur.fetchall()
    conn.close()
    return render_template_string(
        """<h2>Search results (secure)</h2>
        <table border=1><tr><th>id</th><th>title</th><th>authors</th>
        <th>category</th><th>price</th><th>date</th></tr>
        {% for r in rows %}<tr>{% for c in r %}<td>{{ c }}</td>{% endfor %}</tr>{% endfor %}
        </table>""",
        rows=rows,
    )


# ============================================================================
# DEMO - dump tables to the log (kept from the starter, parameter-free)
# ============================================================================
@app.route("/demo", methods=["GET"])
def demo():
    conn = get_db()
    cur = conn.cursor()
    out = {}
    for table in ("users", "messages", "books"):
        cur.execute("SELECT * FROM %s" % table)  # fixed identifiers, no user input
        out[table] = cur.rowcount
    conn.close()
    return {"rows": out}


if __name__ == "__main__":
    logging.basicConfig(level=logging.DEBUG)
    app.run(host="0.0.0.0", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1", threaded=True)
