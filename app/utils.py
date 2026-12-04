import base64
import io
from functools import wraps

import pyotp
import qrcode
from flask import flash, redirect, session, url_for

from .models import User, db

ISSUER = "SecureBank"


def current_user():
    uid = session.get("uid")
    user = db.session.get(User, uid) if uid else None
    return user if user and user.status == "active" else None      # a deactivated user loses access immediately


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not current_user():
            flash("Please log in to continue.", "info")
            return redirect(url_for("auth.login"))
        return fn(*a, **kw)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        u = current_user()
        if not u or u.role != "admin":
            flash("Administrator access required.", "danger")
            return redirect(url_for("auth.login"))
        return fn(*a, **kw)
    return wrapper


def totp_qr_data_uri(user):
    uri = pyotp.TOTP(user.totp_secret).provisioning_uri(name=user.email, issuer_name=ISSUER)
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def verify_totp(user, code):
    code = "".join(ch for ch in (code or "") if ch.isdigit())
    return len(code) == 6 and pyotp.TOTP(user.totp_secret).verify(code, valid_window=1)


OUTCOME_TEXT = {
    "allowed": "Seamless access", "step_up_passed": "Verified via TOTP", "step_up_failed": "Verification failed",
    "step_up_pending": "Verification pending", "blocked": "Blocked", "bad_password": "Wrong password",
}
