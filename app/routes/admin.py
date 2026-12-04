from datetime import timedelta

import csv
import hashlib
import io

from flask import Blueprint, Response, abort, current_app, flash, redirect, render_template, request, url_for
from sqlalchemy import func

from ..models import LoginAttempt, RiskAssessment, User, db, utcnow
from ..utils import OUTCOME_TEXT, admin_required

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/")
@admin_required
def dashboard():
    engine = current_app.extensions["risk_engine"]
    since = utcnow() - timedelta(hours=24)
    by_level = dict(db.session.query(RiskAssessment.level, func.count())
                    .join(LoginAttempt).filter(LoginAttempt.timestamp >= since, LoginAttempt.kind != "registration",
                                               RiskAssessment.model_version != "seed")
                    .group_by(RiskAssessment.level).all())
    totals = {"logins": LoginAttempt.query.filter(LoginAttempt.timestamp >= since).count(),
              "low": by_level.get("Low", 0), "medium": by_level.get("Medium", 0), "high": by_level.get("High", 0),
              "customers": User.query.filter_by(role="customer").count()}
    flagged = (LoginAttempt.query.join(RiskAssessment).filter(RiskAssessment.level.in_(("Medium", "High")))
               .order_by(LoginAttempt.timestamp.desc()).limit(10).all())
    return render_template("admin_dashboard.html", totals=totals, flagged=flagged, engine=engine, OUT=OUTCOME_TEXT,
                           thresholds=engine.thresholds)


def _collected(q=None):
    """Real logins only: registration/seed rows and demo-panel simulations are excluded from the dataset."""
    q = q or LoginAttempt.query
    return (q.filter(LoginAttempt.kind == "login")
             .filter(db.or_(LoginAttempt.scenario == "real", LoginAttempt.scenario.is_(None)))
             .order_by(LoginAttempt.timestamp.desc()))


@bp.route("/data")
@admin_required
def data():
    username = request.args.get("user", "").strip().lower()
    q = _collected()
    if username:
        q = q.filter(LoginAttempt.username_tried == username)
    rows = q.limit(300).all()
    # evaluation: model decision vs the ground truth you labelled
    ev = {"legit": {"allow": 0, "step_up": 0, "block": 0}, "attack": {"allow": 0, "step_up": 0, "block": 0}}
    for a in _collected().filter(LoginAttempt.ground_truth.in_(("legit", "attack"))).all():
        # a failed password never reaches the risk engine: count it as a blocked credential attempt
        dec = a.assessment.decision if a.assessment else "block"
        ev[a.ground_truth][dec] += 1
    total_all = _collected().count()
    return render_template("admin_data.html", rows=rows, ev=ev, total=total_all, user=username,
                           labelled=sum(sum(v.values()) for v in ev.values()))


@bp.route("/data/<int:attempt_id>/label", methods=["POST"])
@admin_required
def label(attempt_id):
    a = db.session.get(LoginAttempt, attempt_id) or abort(404)
    v = request.form.get("truth")
    a.ground_truth = v if v in ("legit", "attack") else None
    db.session.commit()
    return redirect(request.referrer or url_for("admin.data"))


@bp.route("/data/export.csv")
@admin_required
def export_csv():
    """RBA-dataset-compatible CSV of collected logins. Anonymised by default: pseudonymous user number,
    hashed IP. Use ?anonymise=0 only for your own analysis."""
    anon = request.args.get("anonymise", "1") != "0"
    salt = current_app.config["SECRET_KEY"]
    hip = lambda ip: hashlib.sha256((salt + (ip or "")).encode()).hexdigest()[:12]
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["IP Address", "Country", "Region", "City", "ASN", "User Agent String", "OS Name and Version",
                "Browser Name and Version", "Device Type", "User ID", "Login Timestamp", "Round-Trip Time [ms]",
                "Login Successful", "Is Attack IP", "Is Account Takeover",
                "Risk Score", "Risk Level", "Decision", "Step-up Method", "Outcome", "Ground Truth"])
    for a in _collected().order_by(None).order_by(LoginAttempt.timestamp.asc()):
        ra = a.assessment
        w.writerow([hip(a.ip) if anon else a.ip, a.country, "", "", a.asn, "" if anon else (a.user_agent or ""),
                    a.os, a.browser, a.device_type, a.user_id if a.user_id else "", a.timestamp.isoformat(),
                    a.rtt_ms if a.rtt_ms is not None else "", a.password_ok,
                    False, a.ground_truth == "attack",
                    ra.score if ra and ra.score is not None else "", ra.level if ra else "",
                    ra.decision if ra else "", ra.method if ra and ra.method else "", a.outcome,
                    a.ground_truth or ""])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=collected_logins.csv"})


dev = Blueprint("dev", __name__, url_prefix="/dev")


@dev.route("/outbox")
def outbox():
    """Demo-only mailbox: the prototype has no real mail server, so activation emails appear here."""
    if not current_app.config["DEMO_MODE"]:
        abort(404)
    return render_template("outbox.html", mails=current_app.extensions.get("outbox", []))


# --------------------------------------------------------------------------- user management
@bp.route("/users")
@admin_required
def users():
    q = request.args.get("q", "").strip().lower()
    query = User.query
    if q:
        query = query.filter(db.or_(func.lower(User.username).contains(q), func.lower(User.email).contains(q)))
    rows = []
    for u in query.order_by(User.created_at.desc()).limit(200).all():
        last = (LoginAttempt.query.filter_by(user_id=u.id, kind="login").order_by(LoginAttempt.timestamp.desc()).first())
        rows.append({"u": u, "last": last.timestamp if last else None})
    return render_template("admin_users.html", rows=rows, q=q)


@bp.route("/users/<int:uid>/status", methods=["POST"])
@admin_required
def set_status(uid):
    from ..utils import current_user
    user = db.session.get(User, uid) or abort(404)
    new = request.form.get("status")
    if new not in ("active", "blocked"):
        abort(400)
    if user.id == current_user().id:
        flash("You cannot deactivate your own account.", "danger")
    else:
        user.status = new
        db.session.commit()
        flash(f"{user.username} has been {'reactivated' if new == 'active' else 'deactivated'}.", "success")
    return redirect(url_for("admin.users", q=request.form.get("q", "")))
