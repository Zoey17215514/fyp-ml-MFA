import json
import re

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

import pyotp
from flask import (Blueprint, current_app, flash, redirect, render_template, request, session,
                   url_for)
from sqlalchemy import func
from werkzeug.security import check_password_hash, generate_password_hash

from ..context import SCENARIOS, apply_scenario, capture
from ..mailer import send_email
from ..models import LoginAttempt, RiskAssessment, RiskIndicator, TriggeredIndicator, User, db, utcnow
from ..risk_engine import gather_history
from ..utils import current_user, login_required, totp_qr_data_uri, verify_totp

bp = Blueprint("auth", __name__)


def _engine():
    return current_app.extensions["risk_engine"]


def _home(user):
    return url_for("admin.dashboard") if user.role == "admin" else url_for("customer.dashboard")


def _start_session(user):
    session.clear()
    session.permanent = True
    session["uid"] = user.id


def _attempt_from_ctx(ctx, user, username, **kw):
    return LoginAttempt(user_id=user.id if user else None, username_tried=(username or "").lower(),
                        timestamp=ctx["ts"], ip=ctx["ip"], country=ctx["country"], asn=ctx["asn"],
                        browser=ctx["browser"], os=ctx["os"], device_type=ctx["device_type"],
                        rtt_ms=ctx.get("rtt"), scenario=ctx["scenario"], user_agent=ctx.get("ua"), **kw)


@bp.route("/")
def index():
    u = current_user()
    return redirect(_home(u) if u else url_for("auth.login"))


# --------------------------------------------------------------------------- registration + TOTP enrolment
@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        username, email = f.get("username", "").strip(), f.get("email", "").strip().lower()
        pw, pw2 = f.get("password", ""), f.get("confirm", "")
        errors = []
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username):
            errors.append("Username must be 3-30 characters (letters, numbers, . _ -).")
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            errors.append("Enter a valid email address.")
        if len(pw) < 8 or pw.isalpha() or pw.isdigit():
            errors.append("Password needs at least 8 characters, mixing letters and numbers.")
        if pw != pw2:
            errors.append("Passwords do not match.")
        if not f.get("consent"):
            errors.append("Please tick the consent box to take part in this research prototype.")
        if User.query.filter(func.lower(User.username) == username.lower()).first() or \
                User.query.filter_by(email=email).first():
            errors.append("That username or email is already registered.")
        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("register.html", form=f), 400

        user = User(username=username, email=email, full_name=username, password_hash=generate_password_hash(pw),
                    totp_secret=pyotp.random_base32(), totp_enabled=False, consent_at=utcnow(), email_verified=False)
        db.session.add(user)
        db.session.flush()
        # registration establishes the baseline: this device/location is the first "known" context
        ctx = capture(request, current_app.config, _engine())
        a = _attempt_from_ctx(ctx, user, username, password_ok=True, outcome="allowed", kind="registration")
        db.session.add(a)
        db.session.flush()
        db.session.add(RiskAssessment(attempt_id=a.id, level="Low", decision="allow", model_version="registration"))
        db.session.commit()
        session.clear()
        session["verify_uid"] = user.id
        _send_account_email(user)
        return redirect(url_for("auth.verify_account"))
    return render_template("register.html", form={})


# --------------------------------------------------------------------------- e-mail activation of a new account
def _account_serializer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="account-activation")


def _send_account_email(user):
    link = url_for("auth.activate_account", token=_account_serializer().dumps({"u": user.id}), _external=True)
    body = (f"Hello {user.full_name or user.username},\n\nWelcome to SecureBank. Please confirm your e-mail address "
            f"to activate your new account (link valid for 60 minutes):\n{link}\n\n"
            "If you did not register, you can ignore this e-mail.\n\n- SecureBank")
    send_email(current_app, user.email, "Activate your SecureBank account", body, link)


@bp.route("/register/check", methods=["GET", "POST"])
def verify_account():
    user = db.session.get(User, session.get("verify_uid")) if session.get("verify_uid") else None
    if not user or user.email_verified is not False:
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        n = session.get("verify_resent", 0) + 1
        session["verify_resent"] = n
        if n > 3:
            flash("Too many resend requests. Please try again later.", "danger")
        else:
            _send_account_email(user)
            flash("A new activation e-mail has been sent.", "success")
    return render_template("verify_account.html", email=user.email)


@bp.route("/activate-account/<token>", methods=["GET", "POST"])
def activate_account(token):
    try:
        data = _account_serializer().loads(token, max_age=3600)
    except SignatureExpired:
        return render_template("activate.html", state="expired"), 410
    except BadSignature:
        return render_template("activate.html", state="invalid"), 400
    user = db.session.get(User, data["u"])
    if not user or user.email_verified is not False:
        return render_template("activate.html", state="used"), 410
    if request.method == "POST":
        user.email_verified = True
        db.session.commit()
        if session.get("verify_uid") == user.id:           # same browser: go straight on to link the authenticator
            session.pop("verify_uid")
            session["enroll_uid"] = user.id
            flash("E-mail confirmed. Now link your authenticator app.", "success")
            return redirect(url_for("auth.totp_setup"))
        return render_template("activate.html", state="account_done")
    return render_template("activate.html", state="account", u=user)


# --------------------------------------------------------------------------- forgot / reset password (e-mail link)
def _reset_serializer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="password-reset")


def _pw_errors(pw, pw2):
    errors = []
    if len(pw) < 8 or pw.isalpha() or pw.isdigit():
        errors.append("Password needs at least 8 characters, mixing letters and numbers.")
    if pw != pw2:
        errors.append("Passwords do not match.")
    return errors


@bp.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        ident = request.form.get("identifier", "").strip().lower()
        user = User.query.filter((func.lower(User.username) == ident) | (User.email == ident)).first() if ident else None
        if user and user.status == "active":
            token = _reset_serializer().dumps({"u": user.id, "p": user.password_hash[-12:]})    # dies once the password changes
            link = url_for("auth.reset", token=token, _external=True)
            body = (f"Hello {user.full_name or user.username},\n\nWe received a request to reset your SecureBank password. "
                    f"Use this link within 15 minutes:\n{link}\n\nIf you did not ask for this, ignore this e-mail - "
                    "your password stays the same.\n\n- SecureBank")
            send_email(current_app, user.email, "Reset your SecureBank password", body, link)
        # same answer whether or not the account exists, so the form cannot be used to find valid usernames
        return render_template("forgot.html", sent=True)
    return render_template("forgot.html", sent=False)


@bp.route("/reset/<token>", methods=["GET", "POST"])
def reset(token):
    try:
        data = _reset_serializer().loads(token, max_age=900)
    except SignatureExpired:
        return render_template("activate.html", state="expired"), 410
    except BadSignature:
        return render_template("activate.html", state="invalid"), 400
    user = db.session.get(User, data["u"])
    if not user or user.password_hash[-12:] != data["p"]:
        return render_template("activate.html", state="used"), 410
    if request.method == "POST":
        errors = _pw_errors(request.form.get("password", ""), request.form.get("confirm", ""))
        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("reset.html"), 400
        user.password_hash = generate_password_hash(request.form["password"])
        user.email_verified = True                         # they proved control of the mailbox
        db.session.commit()
        session.clear()
        flash("Password updated. You can now log in.", "success")
        return redirect(url_for("auth.login"))
    return render_template("reset.html")


@bp.route("/totp/setup", methods=["GET", "POST"])
def totp_setup():
    user = current_user() or (db.session.get(User, session.get("enroll_uid")) if session.get("enroll_uid") else None)
    if not user:
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        if verify_totp(user, request.form.get("code")):
            user.totp_enabled = True
            db.session.commit()
            flash("Authenticator app linked. You can now log in.", "success")
            if session.get("enroll_uid"):
                session.pop("enroll_uid")
                return redirect(url_for("auth.login"))
            return redirect(url_for("customer.profile"))
        flash("That code didn't match. Check your phone's clock and try again.", "danger")
    return render_template("totp_setup.html", user=user, qr=totp_qr_data_uri(user), secret=user.totp_secret,
                           first_time=bool(session.get("enroll_uid")))


# --------------------------------------------------------------------------- login
@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(_home(current_user()))
    if request.method == "GET":
        return render_template("login.html", scenarios=SCENARIOS)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    try:
        rtt = float(request.form.get("rtt") or 0) or None
    except ValueError:
        rtt = None
    user = User.query.filter(func.lower(User.username) == username.lower()).first()
    engine = _engine()

    ctx = capture(request, current_app.config, engine, rtt)
    if current_app.config["DEMO_MODE"]:
        ctx = apply_scenario(ctx, request.form.get("scenario", "real"), user)

    pw_ok = bool(user and check_password_hash(user.password_hash, password))
    if not pw_ok:
        db.session.add(_attempt_from_ctx(ctx, user, username, password_ok=False, outcome="bad_password"))
        db.session.commit()
        flash("Invalid username or password.", "danger")
        return render_template("login.html", scenarios=SCENARIOS, form=request.form), 401
    if user.email_verified is False:
        session.clear()
        session["verify_uid"] = user.id
        _send_account_email(user)
        flash("Please activate your account first - we have sent you a new activation e-mail.", "info")
        return redirect(url_for("auth.verify_account"))
    if user.status != "active":
        db.session.add(_attempt_from_ctx(ctx, user, username, password_ok=True, outcome="blocked"))
        db.session.commit()
        flash("This account is locked. Please contact support.", "danger")
        return render_template("login.html", scenarios=SCENARIOS, form=request.form), 403

    # ---- risk assessment (history is read BEFORE this attempt is stored) ----
    hist = gather_history(user, username, ctx)
    result = engine.assess(ctx, hist)
    # No authenticator linked yet -> a TOTP step-up is impossible, so fall back to the e-mail link
    # (a brand-new account with no history keeps the old path: it is sent to link the authenticator).
    if (result["decision"] == "step_up" and result.get("method") == "totp" and not user.totp_enabled
            and "cold start" not in (result.get("policy_note") or "")):
        result["method"] = "email"
        result["policy_note"] = ((result.get("policy_note") or "") + " | authenticator not linked: e-mail used").strip(" |")
    attempt = _attempt_from_ctx(ctx, user, username, password_ok=True)
    db.session.add(attempt)
    db.session.flush()
    ra = RiskAssessment(attempt_id=attempt.id, score=result["score"], level=result["level"],
                        decision=result["decision"], method=result.get("method"),
                        policy_note=result.get("policy_note"), model_version=result["model_version"],
                        features_json=json.dumps({k: round(float(v), 6) for k, v in result["features"].items()}))
    db.session.add(ra)
    db.session.flush()
    ind = {i.code: i for i in RiskIndicator.query.filter_by(active=True)}
    for code, detail in result["flags"]:
        if code in ind:
            db.session.add(TriggeredIndicator(assessment_id=ra.id, indicator_id=ind[code].id, detail=detail))

    decision = result["decision"]
    if decision == "allow":
        attempt.outcome = "allowed"
        db.session.commit()
        _start_session(user)
        return redirect(_home(user))
    if decision == "step_up":
        attempt.outcome = "step_up_pending"
        db.session.commit()
        session.clear()
        method = result.get("method") or "totp"
        session["pending"] = {"attempt_id": attempt.id, "uid": user.id, "tries": 0, "method": method}
        if method == "email":
            _send_activation_email(user, attempt, ctx)
            return redirect(url_for("auth.verify_email"))
        if not user.totp_enabled:
            session["enroll_uid"] = user.id
            flash("Please link an authenticator app first.", "info")
            return redirect(url_for("auth.totp_setup"))
        return redirect(url_for("auth.verify"))
    attempt.outcome = "blocked"
    db.session.commit()
    session.clear()
    session["last_assessment"] = ra.id
    return redirect(url_for("auth.blocked"))


def _serializer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="device-activation")


def _send_activation_email(user, attempt, ctx):
    token = _serializer().dumps({"a": attempt.id, "u": user.id})
    link = url_for("auth.activate", token=token, _external=True)
    body = (f"Hello {user.full_name or user.username},\n\nWe saw a sign-in from a device or location we don't recognise:\n"
            f"  Device: {attempt.device_label}\n  Location: {ctx['country']} (network {ctx['asn']})\n"
            f"  IP address: {ctx['ip']}\n\nIf this was you, confirm this sign-in (link valid for 15 minutes):\n{link}\n\n"
            "If it wasn't you, ignore this email and change your password.\n\n- SecureBank")
    send_email(current_app, user.email, "Confirm your new sign-in - SecureBank", body, link)


@bp.route("/verify-email", methods=["GET", "POST"])
def verify_email():
    pend = session.get("pending")
    if not pend or pend.get("method") != "email":
        return redirect(url_for("auth.login"))
    user = db.session.get(User, pend["uid"])
    attempt = db.session.get(LoginAttempt, pend["attempt_id"])
    if request.method == "POST":
        if request.form.get("action") == "resend":
            pend["resent"] = pend.get("resent", 0) + 1
            if pend["resent"] > 3:
                flash("Too many resend requests. Please start again.", "danger")
            else:
                session["pending"] = pend
                _send_activation_email(user, attempt, {"country": attempt.country, "asn": attempt.asn, "ip": attempt.ip})
                flash("A new activation email has been sent.", "success")
        else:
            db.session.refresh(attempt)
            if attempt.outcome == "step_up_passed":
                _start_session(user)
                return redirect(_home(user))
            flash("We haven't received your confirmation yet. Open the link in the email first.", "info")
    return render_template("verify_email.html", email=user.email, ra=attempt.assessment)


@bp.route("/activate/<token>", methods=["GET", "POST"])
def activate(token):
    try:
        data = _serializer().loads(token, max_age=900)
    except SignatureExpired:
        return render_template("activate.html", state="expired"), 410
    except BadSignature:
        return render_template("activate.html", state="invalid"), 400
    attempt = db.session.get(LoginAttempt, data["a"])
    if not attempt or attempt.user_id != data["u"] or attempt.outcome != "step_up_pending":
        return render_template("activate.html", state="used"), 410
    if request.method == "POST":
        attempt.outcome = "step_up_passed"
        db.session.commit()
        pend = session.get("pending")
        if pend and pend.get("attempt_id") == attempt.id:        # same browser: finish the login right away
            _start_session(attempt.user)
            flash("Login confirmed.", "success")
            return redirect(_home(attempt.user))
        return render_template("activate.html", state="done")
    return render_template("activate.html", state="confirm", a=attempt)


@bp.route("/verify", methods=["GET", "POST"])
def verify():
    pend = session.get("pending")
    if not pend:
        return redirect(url_for("auth.login"))
    if pend.get("method") == "email":
        return redirect(url_for("auth.verify_email"))
    user = db.session.get(User, pend["uid"])
    attempt = db.session.get(LoginAttempt, pend["attempt_id"])
    if request.method == "POST":
        if verify_totp(user, request.form.get("code")):
            attempt.outcome = "step_up_passed"
            db.session.commit()
            _start_session(user)
            flash("Identity verified.", "success")
            return redirect(_home(user))
        #in veify(): wrong coe handling
        pend["tries"] += 1
        session["pending"] = pend
        left = current_app.config["MAX_TOTP_TRIES"] - pend["tries"]
        if left <= 0:
            attempt.outcome = "step_up_failed"
            db.session.commit()
            session.clear()
            flash("Too many incorrect codes. Please start again.", "danger")
            return redirect(url_for("auth.login"))
        flash(f"Incorrect code. {left} attempt{'s' if left != 1 else ''} remaining.", "danger")
    ra = attempt.assessment
    return render_template("verify.html", ra=ra, left=current_app.config["MAX_TOTP_TRIES"] - pend["tries"])


@bp.route("/blocked")
def blocked():
    ra = db.session.get(RiskAssessment, session.get("last_assessment")) if session.get("last_assessment") else None
    return render_template("blocked.html", ra=ra)


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))
