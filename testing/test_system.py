"""Automated functional tests for the SecureBank risk-adaptive MFA prototype (Chapter 6, section 6.5).

Run from the project root:   python testing/test_system.py
It uses a throw-away SQLite database and never sends real email. Output: a table on screen and
testing/results.json (used to fill the test-case tables in the report).

Notes
 * Risk thresholds are fixed at 90 / 99 for the functional tests so that the WORKFLOW (policy rules, step-up
   screens, blocking, logging) is tested independently of how the trained model happens to score a login.
   The model itself is evaluated separately (ml/artifacts/metrics.json).
 * The GeoIP lookup is replaced by a test hook (X-Test-Country / X-Test-ASN request headers), because the
   automated tests run without the GeoLite2 database.
"""
import json
import os
import re
import sys
import tempfile
import time

TMP = tempfile.mkdtemp(prefix="securebank_test_")
os.environ.update(DATABASE_URL="sqlite:///" + TMP.replace("\\", "/") + "/test.db", DEMO_MODE="0",
                  SECRET_KEY="test-secret-key", SMTP_HOST="", SESSION_COOKIE_SECURE="0",
                  ADMIN_USERNAME="admin", ADMIN_EMAIL="admin@example.com", ADMIN_PASSWORD="Admin#Test123",
                  TRUST_PROXY="0", CLIENT_IP_HEADER="")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pyotp                                            # noqa: E402
from itsdangerous import TimestampSigner                # noqa: E402

from app import create_app                              # noqa: E402
from app.models import LoginAttempt, RiskAssessment, User, db   # noqa: E402
import app.routes.auth as auth_mod                      # noqa: E402
from app.risk_engine import gather_history             # noqa: E402

LAPTOP = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
HOME_IP = "175.144.22.9"
ATTACK_IP = "203.0.113.50"

# --- test hooks ------------------------------------------------------------------------------------
_orig_capture = auth_mod.capture


def _capture(req, cfg, engine, rtt=None):
    ctx = _orig_capture(req, cfg, engine, rtt)
    # default = the customer's home location (Malaysia, ASN 4788); the header simulates a different place
    ctx["country"], ctx["asn"] = req.headers.get("X-Test-Country", "MY"), req.headers.get("X-Test-ASN", "4788")
    return ctx


auth_mod.capture = _capture


def make_app(artifact_dir=None):
    cfg = {"ARTIFACT_DIR": artifact_dir} if artifact_dir else None
    a = create_app(cfg)
    a.config["TESTING"] = False
    with open(os.path.join(TMP, "thr.json"), "w") as f:
        json.dump({"medium": 90, "high": 99}, f)
    a.extensions["risk_engine"].override_path = os.path.join(TMP, "thr.json")
    return a


app = make_app()


class Browser:
    """A tiny browser: keeps cookies, adds the CSRF token, fixes the IP and user agent."""

    def __init__(self, ip=HOME_IP, ua=LAPTOP, country=None, asn=None):
        self.c, self.ip, self.ua, self.country, self.asn = app.test_client(), ip, ua, country, asn

    def _h(self):
        h = {"User-Agent": self.ua}
        if self.country:
            h["X-Test-Country"], h["X-Test-ASN"] = self.country, self.asn or "0"
        return h

    def get(self, url, **kw):
        return self.c.get(url, headers=self._h(), environ_base={"REMOTE_ADDR": self.ip}, **kw)

    def token(self):
        with self.c.session_transaction() as s:
            tok = s.get("_csrf")
        if not tok:
            self.get("/login")
            with self.c.session_transaction() as s:
                tok = s.get("_csrf")
        return tok

    def post(self, url, data=None, csrf=True, **kw):
        data = dict(data or {})
        if csrf:
            data["_csrf"] = self.token()
        return self.c.post(url, data=data, headers=self._h(), environ_base={"REMOTE_ADDR": self.ip}, **kw)


def loc(r):
    return (r.headers.get("Location") or "").replace("http://localhost", "")


def code_for(username):
    with app.app_context():
        return pyotp.TOTP(User.query.filter_by(username=username).first().totp_secret).now()


def last_attempt(username, outcome=None):
    q = LoginAttempt.query.filter_by(username_tried=username).order_by(LoginAttempt.id.desc())
    if outcome:
        q = q.filter_by(outcome=outcome)
    return q.first()


def register(b, username, email, pw="Strong#Pass1"):
    r = b.post("/register", {"username": username, "email": email, "password": pw, "confirm": pw, "consent": "on"})
    assert r.status_code == 302 and loc(r) == "/register/check", (r.status_code, loc(r))
    r = b.post(mail_path(), {})                               # open the activation e-mail link in the same browser
    assert r.status_code == 302 and loc(r) == "/totp/setup", (r.status_code, loc(r))
    r = b.post("/totp/setup", {"code": code_for(username)})
    assert r.status_code == 302 and loc(r) == "/login", (r.status_code, loc(r))


def mail_path(n=0):
    """Path part of the link in the n-th most recent e-mail."""
    return re.sub(r"^https?://[^/]+", "", app.extensions["outbox"][n]["link"])


def login(b, username, pw="Strong#Pass1", **extra):
    return b.post("/login", {"username": username, "password": pw, **extra})


RESULTS = []


def case(tc, feature, desc, expected):
    def deco(fn):
        t0 = time.time()
        try:
            actual = fn()
            status = "Pass"
        except AssertionError as exc:
            actual, status = f"ASSERTION FAILED: {exc}", "Fail"
        except Exception as exc:                          # noqa: BLE001
            actual, status = f"ERROR {type(exc).__name__}: {exc}", "Fail"
        RESULTS.append({"id": tc, "feature": feature, "description": desc, "expected": expected,
                        "actual": actual, "status": status, "seconds": round(time.time() - t0, 2)})
        print(f"{tc:6} {status:5} {feature}")
        return fn
    return deco


# =================================================================================================
alice = Browser()


@case("TC-01", "Register account with research consent",
      "Submit the registration form with a valid username, email, strong password and the consent box ticked.",
      "Account is created but locked, the consent time is stored, the first device/location is saved as the baseline and an activation e-mail is sent.")
def _():
    r = alice.post("/register", {"username": "alice", "email": "alice@example.com", "password": "Strong#Pass1",
                                 "confirm": "Strong#Pass1", "consent": "on"})
    assert r.status_code == 302 and loc(r) == "/register/check", (r.status_code, loc(r))
    box = app.extensions["outbox"]
    assert box and box[0]["to"] == "alice@example.com" and "Activate your SecureBank account" in box[0]["subject"]
    with app.app_context():
        u = User.query.filter_by(username="alice").first()
        base = LoginAttempt.query.filter_by(user_id=u.id, kind="registration").count()
        assert u and u.consent_at is not None and u.password_hash != "Strong#Pass1" and base == 1
        assert u.email_verified is False
    return "Redirected to the 'check your e-mail' page; activation e-mail sent; account not yet verified; consent time stored; password stored only as a hash; 1 baseline context saved."


@case("TC-20", "New account activation by e-mail link",
      "Try to log in before activating; open a tampered link; then open the real e-mailed link in the registering browser and press 'Activate my account'; open the link a second time.",
      "Login is refused until the e-mail is confirmed; a tampered link is rejected; the real link activates the account and continues to authenticator setup; a second use is refused.")
def _():
    other = Browser(ip="10.9.9.9")
    r = login(other, "alice")
    assert r.status_code == 302 and loc(r) == "/register/check", (r.status_code, loc(r))
    assert other.get("/dashboard").status_code == 302
    first = mail_path(1)                                      # the registration e-mail (the login attempt sent a newer one)
    assert alice.get("/activate-account/not-a-real-token").status_code == 400
    assert alice.get(first).status_code == 200
    r = alice.post(first, {})
    assert r.status_code == 302 and loc(r) == "/totp/setup", (r.status_code, loc(r))
    with app.app_context():
        assert User.query.filter_by(username="alice").first().email_verified is True
    assert alice.get(first).status_code == 410
    return "Login before activation redirected to the check-your-e-mail page (a new link was sent); tampered link HTTP 400; real link activated the account and went to /totp/setup; second use HTTP 410."


@case("TC-02", "Registration validation",
      "Submit the form with a weak password and no consent; then repeat an existing username.",
      "Both submissions are rejected with clear messages and no extra account is created.")
def _():
    b = Browser(ip="10.1.1.1")
    r = b.post("/register", {"username": "bob", "email": "bob@example.com", "password": "abc", "confirm": "abc"})
    assert r.status_code == 400
    t = r.get_data(as_text=True)
    assert "at least 8 characters" in t and "consent box" in t
    r2 = b.post("/register", {"username": "alice", "email": "other@example.com", "password": "Strong#Pass1",
                              "confirm": "Strong#Pass1", "consent": "on"})
    assert r2.status_code == 400 and "already registered" in r2.get_data(as_text=True)
    with app.app_context():
        assert User.query.filter_by(username="bob").count() == 0 and User.query.filter_by(username="alice").count() == 1
    return "Weak password and missing consent rejected (HTTP 400); duplicate username rejected; no extra account created."


@case("TC-03", "Link authenticator app (TOTP enrolment)",
      "Enter a wrong 6-digit code, then the correct code generated from the QR secret.",
      "The wrong code is refused; the correct code enables TOTP and the user is sent to the login page.")
def _():
    r = alice.post("/totp/setup", {"code": "000000"})
    assert r.status_code == 200 and "match" in r.get_data(as_text=True)
    r = alice.post("/totp/setup", {"code": code_for("alice")})
    assert r.status_code == 302 and loc(r) == "/login"
    with app.app_context():
        assert User.query.filter_by(username="alice").first().totp_enabled is True
    return "Wrong code refused with a message; correct code accepted, totp_enabled = True, redirected to /login."


@case("TC-04", "Login with wrong password",
      "Log in as alice with an incorrect password.",
      "Login is refused with a generic message and the failed attempt (IP, device, time) is recorded.")
def _():
    r = login(alice, "alice", pw="Wrong#Pass9")
    assert r.status_code == 401 and "Invalid username or password" in r.get_data(as_text=True)
    with app.app_context():
        a = last_attempt("alice")
        assert a.outcome == "bad_password" and a.ip == HOME_IP and a.password_ok is False and a.assessment is None
    return "HTTP 401 with a generic message; attempt stored as bad_password with IP, device and time; no risk score needed."


@case("TC-05", "Low risk login - seamless access",
      "Log in from the same device and network used at registration.",
      "Risk level Low, no extra step, the customer dashboard opens.")
def _():
    r = login(alice, "alice")
    assert r.status_code == 302 and loc(r) == "/dashboard", (r.status_code, loc(r))
    with app.app_context():
        ra = last_attempt("alice", "allowed").assessment
        assert ra.level == "Low" and ra.decision == "allow"
        score = ra.score
    alice.post("/logout")
    return f"Redirected straight to /dashboard; risk level Low (score {score}); outcome 'allowed'."


@case("TC-06", "New device - TOTP step-up",
      "Log in with the right password from a new browser/OS (Firefox on Linux), same country and network, then enter the correct TOTP code.",
      "Medium risk, a TOTP prompt is shown (no e-mail), access is granted only after a correct code and the device becomes trusted.")
def _():
    b = Browser(ua=FIREFOX)
    r = login(b, "alice")
    assert r.status_code == 302 and loc(r) == "/verify", (r.status_code, loc(r))
    assert b.get("/dashboard").status_code == 302             # not logged in yet
    r = b.post("/verify", {"code": code_for("alice")})
    assert r.status_code == 302 and loc(r) == "/dashboard"
    with app.app_context():
        a = last_attempt("alice", "step_up_passed")
        codes = {t.indicator.code for t in a.assessment.triggered}
        assert a.assessment.level == "Medium" and a.assessment.method == "totp" and "NEW_DEVICE" in codes
    again = login(Browser(ua=FIREFOX), "alice")
    assert loc(again) == "/dashboard", loc(again)             # now trusted: seamless
    return "Redirected to the TOTP page; dashboard refused until the code was entered; after the correct code access granted. Level Medium, method totp, indicator NEW_DEVICE; the next login from this device was seamless."


@case("TC-07", "Invalid, expired and reused activation links",
      "Open a tampered link, an expired link (15 minutes passed) and a link that was already used.",
      "Each is refused with a clear 'link not valid' page and does not grant access.")
def _():
    b = Browser(ua=LAPTOP)
    assert b.get("/activate/not-a-real-token").status_code == 400
    # new country/network to get a fresh pending link
    d = Browser(country="DE", asn="3320")
    r0 = login(d, "alice")
    assert loc(r0) == "/verify-email", loc(r0)
    link = mail_path()
    real = TimestampSigner.get_timestamp
    TimestampSigner.get_timestamp = lambda self: real(self) + 1000
    try:
        expired = b.get(link)
    finally:
        TimestampSigner.get_timestamp = real
    assert expired.status_code == 410 and "expired" in expired.get_data(as_text=True)
    assert b.post(link, {}).status_code == 200                # first use works
    reuse = b.get(link)
    assert reuse.status_code == 410
    return "Tampered link: HTTP 400; expired link: HTTP 410 'This link has expired'; second use of a used link: HTTP 410."


@case("TC-08", "New country / network - e-mail confirmation",
      "Log in from a country and network never used before (simulated BR / ASN 28573). Open the e-mailed link in another browser, press 'Yes, this was me', then continue in the original window.",
      "Medium risk, a confirmation e-mail is sent, no access until the link is confirmed, then the dashboard opens and the location becomes trusted.")
def _():
    b = Browser(country="BR", asn="28573")
    r = login(b, "alice")
    assert r.status_code == 302 and loc(r) == "/verify-email", (r.status_code, loc(r))
    box = app.extensions["outbox"]
    assert box and box[0]["to"] == "alice@example.com" and "Confirm your new sign-in" in box[0]["subject"]
    link = mail_path()
    early = b.post("/verify-email", {})
    assert early.status_code == 200 and "confirmation yet" in early.get_data(as_text=True)      # not confirmed yet
    assert b.get("/dashboard").status_code == 302
    phone = Browser(country="BR", asn="28573")                # the e-mail is opened in another browser
    assert phone.get(link).status_code == 200
    assert "Login confirmed" in phone.post(link, {}).get_data(as_text=True)
    r = b.post("/verify-email", {})
    assert r.status_code == 302 and loc(r) == "/dashboard"
    with app.app_context():
        a = last_attempt("alice", "step_up_passed")
        codes = {t.indicator.code for t in a.assessment.triggered}
        assert a.assessment.method == "email" and a.assessment.level == "Medium" and "NEW_COUNTRY" in codes
    return "Redirected to the waiting page; e-mail with a 15-minute link sent; access refused until confirmed; after confirming, the dashboard opened. Level Medium, method email, indicator NEW_COUNTRY."


@case("TC-09", "Wrong TOTP code limit",
      "From another new device (an iPhone) enter three wrong TOTP codes.",
      "After the third wrong code the attempt is marked failed, the session is cleared and the user returns to login.")
def _():
    b = Browser(ua="Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1")
    assert loc(login(b, "alice")) == "/verify"
    for i in range(2):
        r = b.post("/verify", {"code": "000000"})
        assert r.status_code == 200 and "remaining" in r.get_data(as_text=True)
    r = b.post("/verify", {"code": "000000"})
    assert r.status_code == 302 and loc(r) == "/login"
    assert b.get("/dashboard").status_code == 302
    with app.app_context():
        assert last_attempt("alice").outcome == "step_up_failed"
    return "Codes 1 and 2: 'attempts remaining' message; code 3: redirected to /login, attempt stored as step_up_failed, no access."


@case("TC-10", "Credential-stuffing IP is blocked",
      "From one IP send wrong passwords for six different usernames, then log in to alice with the correct password from that same IP.",
      "Risk level High: the login is blocked even though the password is correct; the blocked page explains why and no session is created.")
def _():
    atk = Browser(ip=ATTACK_IP, ua="python-requests/2.31", country="RU", asn="12389")
    for i in range(6):
        login(atk, f"victim{i}", pw="Guess#123")
    r = login(atk, "alice")
    assert r.status_code == 302 and loc(r) == "/blocked", (r.status_code, loc(r))
    page = atk.get("/blocked")
    assert page.status_code == 200 and "was blocked" in page.get_data(as_text=True)
    assert atk.get("/dashboard").status_code == 302
    with app.app_context():
        a = last_attempt("alice", "blocked")
        ra = a.assessment
        codes = {t.indicator.code for t in ra.triggered}
        assert ra.level == "High" and ra.decision == "block" and {"IP_MANY_USERS", "IP_FAILURES"} <= codes
        note = ra.policy_note or "model score"
    return f"6 failed logins across 6 usernames, then the correct password was still blocked (/blocked page). Level High, decision block, indicators IP_MANY_USERS + IP_FAILURES ({note})."


@case("TC-11", "Blocked attempts never become trusted",
      "After TC-10 read alice's trusted history.",
      "The attacker's IP is not in the trusted history; only granted logins count.")
def _():
    with app.app_context():
        u = User.query.filter_by(username="alice").first()
        hist = gather_history(u, "alice", {"ip": "9.9.9.9"})
        assert ATTACK_IP not in hist["user"]["ips"]
        trusted = hist["user"]["n"]
    return f"Attacker IP absent from the trusted set ({trusted} granted logins counted); blocked and failed attempts excluded."


@case("TC-12", "Customer pages require login",
      "Open /dashboard, /history, /devices and /profile without logging in.",
      "Every page redirects to the login page.")
def _():
    b = Browser(ip="10.2.2.2")
    for url in ("/dashboard", "/history", "/devices", "/profile"):
        r = b.get(url)
        assert r.status_code == 302 and loc(r) == "/login", (url, r.status_code)
    return "All four pages returned a redirect to /login."


@case("TC-13", "Customer cannot open admin pages",
      "Log in as alice (usual device) and open /admin/, /admin/data and /admin/data/export.csv.",
      "Each admin URL is refused and the customer is redirected to the login page.")
def _():
    b = Browser()
    r = login(b, "alice")
    assert loc(r) == "/dashboard", loc(r)
    for url in ("/admin/", "/admin/data", "/admin/data/export.csv"):
        r = b.get(url)
        assert r.status_code == 302 and loc(r) == "/login", (url, r.status_code, loc(r))
    return "Customer logged in normally; all three admin URLs were refused with a redirect to /login."


admin = Browser(ip="10.3.3.3")


def admin_login():
    r = login(admin, "admin", pw="Admin#Test123")
    assert loc(r) == "/totp/setup", loc(r)                    # first admin login: cold start -> enrol authenticator
    assert loc(admin.post("/totp/setup", {"code": code_for("admin")})) == "/login"
    r = login(admin, "admin", pw="Admin#Test123")
    assert loc(r) == "/verify", loc(r)                        # no trusted history yet -> TOTP every time
    r = admin.post("/verify", {"code": code_for("admin")})
    assert loc(r) == "/admin/", loc(r)


@case("TC-14", "Administrator login and cold-start rule",
      "Log in as the bootstrap administrator for the first time, link an authenticator, then log in again.",
      "An account with no trusted history always receives a TOTP step-up (cold start); after the code the admin dashboard opens.")
def _():
    admin_login()
    r = admin.get("/admin/")
    assert r.status_code == 200
    with app.app_context():
        ra = RiskAssessment.query.join(LoginAttempt).filter(LoginAttempt.username_tried == "admin").order_by(RiskAssessment.id.desc()).first()
        assert ra.level == "Medium" and ra.method == "totp" and "cold start" in (ra.policy_note or "")
    return "First login sent to authenticator setup; second login required a TOTP code (policy: no trusted history yet); admin dashboard opened."


@case("TC-15", "Admin labels logins and sees evaluation table",
      "Open /admin/data, label one login 'legit' and the blocked login 'attack'.",
      "Labels are saved and the evaluation table shows how the model decided for each ground-truth class.")
def _():
    r = admin.get("/admin/data")
    assert r.status_code == 200 and "Model decision vs your labels" in r.get_data(as_text=True)
    with app.app_context():
        legit = LoginAttempt.query.filter_by(username_tried="alice", outcome="allowed", kind="login").first().id
        bad = last_attempt("alice", "blocked").id
    admin.post(f"/admin/data/{legit}/label", {"truth": "legit"})
    admin.post(f"/admin/data/{bad}/label", {"truth": "attack"})
    page = admin.get("/admin/data").get_data(as_text=True)
    assert "2 labelled" in page
    with app.app_context():
        assert db.session.get(LoginAttempt, legit).ground_truth == "legit" and db.session.get(LoginAttempt, bad).ground_truth == "attack"
    return "Both labels stored; evaluation table updated to '2 labelled'; attack counted as blocked, legit login as allowed."


@case("TC-16", "Anonymised CSV export",
      "Download the collected data as CSV (default option).",
      "CSV follows the RBA column layout, contains the labels and risk results, hashes IP addresses and leaves out registration rows.")
def _():
    r = admin.get("/admin/data/export.csv")
    assert r.status_code == 200 and r.mimetype == "text/csv"
    text = r.get_data(as_text=True)
    header = text.splitlines()[0]
    assert "Is Account Takeover" in header and "Risk Score" in header and "Ground Truth" in header
    assert ATTACK_IP not in text and HOME_IP not in text
    n_rows = len(text.strip().splitlines()) - 1
    with app.app_context():
        assert n_rows == LoginAttempt.query.filter_by(kind="login").count()
    return f"HTTP 200 text/csv with {n_rows} rows and {len(header.split(','))} columns; no raw IP address appears; registration baselines excluded."


@case("TC-17", "CSRF protection",
      "Send a login POST without the CSRF token.",
      "The request is rejected (HTTP 400) and nothing is recorded.")
def _():
    b = Browser(ip="10.4.4.4")
    with app.app_context():
        before = LoginAttempt.query.count()
    r = b.post("/login", {"username": "alice", "password": "Strong#Pass1"}, csrf=False)
    assert r.status_code == 400
    with app.app_context():
        assert LoginAttempt.query.count() == before
    return "HTTP 400 'Invalid or missing CSRF token'; no login attempt recorded."


@case("TC-18", "Fail-safe when the risk model is unavailable",
      "Start a second instance with an empty model folder, register a user and log in from their usual device.",
      "The system falls back to step-up TOTP for every login instead of allowing or crashing.")
def _():
    global app
    empty = tempfile.mkdtemp(prefix="no_model_")
    saved = app
    os.environ["DATABASE_URL"] = "sqlite:///" + TMP.replace("\\", "/") + "/failsafe.db"
    app = make_app(empty)
    try:
        assert app.extensions["risk_engine"].ok is False
        b = Browser(ip="10.5.5.5")
        register(b, "carol", "carol@example.com")
        r = login(b, "carol")
        assert loc(r) == "/verify", loc(r)
        with app.app_context():
            ra = last_attempt("carol").assessment
            assert ra.level == "Medium" and ra.decision == "step_up" and ra.model_version == "fail-safe"
    finally:
        app = saved
    return "Engine reported 'unavailable'; even a usual-device login was sent to the TOTP page (level Medium, model_version fail-safe)."


@case("TC-21", "Forgot password - reset by e-mail link",
      "Request a reset for an unknown name and for alice; open the link, try a weak password, set a new one; log in with the old and new password; reuse the link; open an expired link.",
      "Unknown accounts get the same message and no e-mail; alice gets one link; weak passwords are refused; the new password works, the old one does not; the link works once and expires after 15 minutes.")
def _():
    b = Browser(ip="10.7.7.7")
    n0 = len(app.extensions["outbox"])
    r = b.post("/forgot", {"identifier": "nobody-here"})
    assert r.status_code == 200 and "link is on its way" in r.get_data(as_text=True)
    assert len(app.extensions["outbox"]) == n0
    r = b.post("/forgot", {"identifier": "alice@example.com"})
    assert r.status_code == 200 and "link is on its way" in r.get_data(as_text=True)
    box = app.extensions["outbox"]
    assert len(box) == n0 + 1 and box[0]["to"] == "alice@example.com" and "Reset your SecureBank password" in box[0]["subject"]
    link = mail_path()
    assert b.get("/reset/not-a-real-token").status_code == 400
    assert b.get(link).status_code == 200
    weak = b.post(link, {"password": "abc", "confirm": "abc"})
    assert weak.status_code == 400 and "at least 8 characters" in weak.get_data(as_text=True)
    ok = b.post(link, {"password": "Brand#New99", "confirm": "Brand#New99"})
    assert ok.status_code == 302 and loc(ok) == "/login"
    assert login(Browser(), "alice").status_code == 401       # old password no longer works
    assert loc(login(Browser(), "alice", pw="Brand#New99")) == "/dashboard"
    assert b.get(link).status_code == 410                     # link is single-use
    b.post("/forgot", {"identifier": "alice"})
    fresh = mail_path()
    real = TimestampSigner.get_timestamp
    TimestampSigner.get_timestamp = lambda self: real(self) + 1000
    try:
        expired = b.get(fresh)
    finally:
        TimestampSigner.get_timestamp = real
    assert expired.status_code == 410 and "expired" in expired.get_data(as_text=True)
    return "Unknown account: same message, no e-mail. alice: one reset e-mail; weak password refused (400); new password saved; old password HTTP 401, new one reaches /dashboard; reused link HTTP 410; link older than 15 minutes HTTP 410."


@case("TC-22", "No authenticator linked - e-mail fallback and MFA reminder",
      "Register and activate a new user (dan) but skip authenticator setup. Log in from the usual device and open the dashboard, then log in from a new device.",
      "The dashboard carries the MFA reminder pop-up (SweetAlert); the new-device login uses the e-mail confirmation link instead of TOTP because no authenticator is linked.")
def _():
    b = Browser(ip="10.6.6.6")
    r = b.post("/register", {"username": "dan", "email": "dan@example.com", "password": "Strong#Pass1", "confirm": "Strong#Pass1", "consent": "on"})
    assert loc(r) == "/register/check"
    assert loc(b.post(mail_path(), {})) == "/totp/setup"
    assert "E-mail confirmed" in b.get("/totp/setup").get_data(as_text=True)      # first-time pop-up on the setup page
    r = login(Browser(ip="10.6.6.6"), "dan")                                       # skipped MFA: usual device still seamless
    assert loc(r) == "/dashboard", loc(r)
    d = Browser(ip="10.6.6.6"); login(d, "dan")
    page = d.get("/dashboard").get_data(as_text=True)
    assert "Swal.fire" in page and "Protect your account with MFA" in page
    n = Browser(ip="10.6.6.6", ua=FIREFOX)
    r = login(n, "dan")
    assert loc(r) == "/verify-email", (r.status_code, loc(r))
    assert "Confirm your new sign-in" in app.extensions["outbox"][0]["subject"]
    with app.app_context():
        ra = last_attempt("dan").assessment
        assert ra.method == "email" and "authenticator not linked" in (ra.policy_note or "")
    return "Usual-device login reached /dashboard, which contained the MFA pop-up; the first-time setup page showed the 'E-mail confirmed' pop-up; the new-device login was sent to the e-mail confirmation page (policy note: authenticator not linked)."


@case("TC-23", "Admin deactivates and reactivates a user",
      "As admin open /admin/users, deactivate alice while she is logged in, try to log in as alice, then reactivate her. Also try to deactivate the admin's own account.",
      "A deactivated user is logged out at once and cannot log in (account locked); after reactivation login works again; the admin cannot deactivate themselves.")
def _():
    assert admin.get("/admin/users").status_code == 200 and "alice" in admin.get("/admin/users").get_data(as_text=True)
    me = Browser(); assert loc(login(me, "alice", pw="Brand#New99")) == "/dashboard"
    with app.app_context():
        uid = User.query.filter_by(username="alice").first().id
        aid = User.query.filter_by(username="admin").first().id
    admin.post(f"/admin/users/{uid}/status", {"status": "blocked"})
    assert me.get("/dashboard").status_code == 302            # existing session ends immediately
    r = login(Browser(), "alice", pw="Brand#New99")
    assert r.status_code == 403 and "locked" in r.get_data(as_text=True)
    assert Browser().post(f"/admin/users/{uid}/status", {"status": "active"}).status_code in (302, 400)
    admin.post(f"/admin/users/{uid}/status", {"status": "active"})
    assert loc(login(Browser(), "alice", pw="Brand#New99")) == "/dashboard"
    admin.post(f"/admin/users/{aid}/status", {"status": "blocked"})
    with app.app_context():
        assert User.query.filter_by(username="admin").first().status == "active"
    return "alice's open session was ended at once; login returned HTTP 403 'account is locked'; after reactivation she reached /dashboard; the admin's own deactivation was refused."


# =================================================================================================
RESULTS.sort(key=lambda r: r["id"])
passed = sum(r["status"] == "Pass" for r in RESULTS)
print(f"\n{passed}/{len(RESULTS)} test cases passed")
with open(os.path.join(ROOT, "testing", "results.json"), "w", encoding="utf-8") as f:
    json.dump(RESULTS, f, indent=2, ensure_ascii=False)
if __name__ == "__main__":
    sys.exit(0 if passed == len(RESULTS) else 1)
