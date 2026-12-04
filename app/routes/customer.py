from collections import OrderedDict
from datetime import timedelta

import re

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash

from ..models import GRANTED, LoginAttempt, RiskAssessment, User, db, utcnow
from ..utils import OUTCOME_TEXT, current_user, login_required

bp = Blueprint("customer", __name__)


def _attempts(user, limit=None):
    q = (LoginAttempt.query.filter_by(user_id=user.id).filter(LoginAttempt.kind != "registration")
         .order_by(LoginAttempt.timestamp.desc()))
    return q.limit(limit).all() if limit else q.all()


def _alerts(user, days=30):
    since = utcnow() - timedelta(days=days)
    return [a for a in _attempts(user) if a.timestamp >= since and a.assessment and a.assessment.level in ("Medium", "High")]


def _devices(user):
    devs = OrderedDict()
    for a in (LoginAttempt.query.filter(LoginAttempt.user_id == user.id, LoginAttempt.outcome.in_(GRANTED))
              .order_by(LoginAttempt.timestamp.desc())):
        d = devs.setdefault(a.device_key, {"label": a.device_label, "type": a.device_type, "country": a.country,
                                          "last": a.timestamp, "first": a.timestamp, "count": 0})
        d["first"], d["count"] = a.timestamp, d["count"] + 1
    return list(devs.values())


@bp.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    recent = _attempts(user, 6)
    alerts = _alerts(user)
    granted = [a for a in _attempts(user) if a.outcome in GRANTED]
    last_login = granted[1].timestamp if len(granted) > 1 else None
    latest_flagged = next((a for a in _attempts(user, 30) if a.assessment and a.assessment.triggered), None)
    seed = user.id * 7919 + len(user.username) * 131
    balance = 4200 + (seed % 38000) + (seed % 100) / 100
    acct = f"{1000 + (user.id * 37) % 9000:04d} {2000 + (seed % 7000):04d} {user.id % 10000:04d}"
    return render_template("dashboard.html", balance=balance, acct=acct, recent=recent, n_devices=len(_devices(user)), n_alerts=len(alerts),
                           last_login=last_login, flagged=latest_flagged, OUT=OUTCOME_TEXT, active="dashboard")


@bp.route("/history")
@login_required
def history():
    return render_template("history.html", attempts=_attempts(current_user(), 100), OUT=OUTCOME_TEXT, active="history")


@bp.route("/devices")
@login_required
def devices():
    return render_template("devices.html", devices=_devices(current_user()), active="devices")


@bp.route("/profile")
@login_required
def profile():
    return render_template("profile.html", active="profile")


@bp.route("/profile/email", methods=["POST"])
@login_required
def change_email():
    user = current_user()
    email = request.form.get("email", "").strip().lower()
    if not check_password_hash(user.password_hash, request.form.get("password", "")):
        flash("Password incorrect - email not changed.", "danger")
    elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        flash("Enter a valid email address.", "danger")
    elif User.query.filter(User.email == email, User.id != user.id).first():
        flash("That email is already used by another account.", "danger")
    else:
        user.email = email
        db.session.commit()
        flash("Email updated. Activation emails will now go to this address.", "success")
    return redirect(url_for("customer.profile"))


@bp.route("/demo/risk-levels")
@login_required
def demo_levels():
    """Demo only: dry-run every scenario against the logged-in user's history. Nothing is stored."""
    if not current_app.config["DEMO_MODE"]:
        abort(404)
    from ..context import SCENARIOS, apply_scenario, capture
    from ..risk_engine import gather_history
    user, engine = current_user(), current_app.extensions["risk_engine"]
    ACTION = {"allow": "Seamless access", "step_up_totp": "Step-up: TOTP code", "step_up_email": "Step-up: e-mail confirmation link",
              "block": "Login blocked"}
    rows = []
    for key, label in SCENARIOS.items():
        if key == "real":
            continue
        ctx = apply_scenario(capture(request, current_app.config, engine), key, user)
        hist = gather_history(user, user.username, ctx)
        r = engine.assess(ctx, hist)
        act = ACTION["step_up_" + r["method"]] if r["decision"] == "step_up" else ACTION[r["decision"]]
        rows.append({"label": label, "ctx": ctx, "r": r, "action": act})
    return render_template("demo_levels.html", rows=rows, th=engine.thresholds, active="demo")
