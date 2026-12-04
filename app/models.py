"""Database models - the five ERD entities from Chapter 4:
User, LoginAttempt, RiskAssessment, RiskIndicator, TriggeredIndicator."""
from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

# Outcomes of a login attempt
GRANTED = ("allowed", "step_up_passed")        # access was actually granted
OUTCOMES = ("allowed", "step_up_pending", "step_up_passed", "step_up_failed", "blocked", "bad_password")


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)                      # UserID
    username = db.Column(db.String(50), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    full_name = db.Column(db.String(100), default="")
    password_hash = db.Column(db.String(256), nullable=False)         # PasswordHash
    role = db.Column(db.String(20), default="customer")               # customer | admin
    status = db.Column(db.String(20), default="active")               # active | blocked
    totp_secret = db.Column(db.String(64))
    totp_enabled = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=utcnow)
    consent_at = db.Column(db.DateTime)                               # research-consent timestamp
    email_verified = db.Column(db.Boolean, default=True)              # False until the registration e-mail link is opened

    attempts = db.relationship("LoginAttempt", backref="user", lazy="dynamic")

    @property
    def initials(self):
        src = (self.full_name or self.username).split()
        return "".join(p[0] for p in src[:2]).upper()


class LoginAttempt(db.Model):
    __tablename__ = "login_attempts"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)   # null = unknown username
    username_tried = db.Column(db.String(50), index=True)
    timestamp = db.Column(db.DateTime, default=utcnow, index=True)
    ip = db.Column(db.String(64), index=True)
    country = db.Column(db.String(8))
    asn = db.Column(db.String(16))
    browser = db.Column(db.String(80))
    os = db.Column(db.String(80))
    device_type = db.Column(db.String(20))
    rtt_ms = db.Column(db.Float)
    password_ok = db.Column(db.Boolean, default=False)
    outcome = db.Column(db.String(20), default="bad_password", index=True)
    user_agent = db.Column(db.String(300))
    ground_truth = db.Column(db.String(10))                           # legit | attack  (set by admin when labelling)
    kind = db.Column(db.String(20), default="login")                  # login | registration | seed
    scenario = db.Column(db.String(30), default="real")

    assessment = db.relationship("RiskAssessment", backref="attempt", uselist=False)

    @property
    def device_key(self):
        return f"{self.browser}|{self.os}|{self.device_type}"

    @property
    def outcome_text(self):
        m = self.assessment.method if self.assessment else None
        if self.outcome == "step_up_passed":
            return "Device activated via email" if m == "email" else "Verified via TOTP"
        if self.outcome == "step_up_pending":
            return "Email confirmation pending" if m == "email" else "Verification pending"
        return {"allowed": "Seamless access", "step_up_failed": "Verification failed", "blocked": "Blocked",
                "bad_password": "Wrong password"}.get(self.outcome, self.outcome)

    @property
    def device_label(self):
        if not self.browser:
            return "Unknown device"
        return f"{self.browser.split(' ')[0]} on {self.os.split(' ')[0] if self.os else '?'}"


class RiskAssessment(db.Model):
    __tablename__ = "risk_assessments"
    id = db.Column(db.Integer, primary_key=True)
    attempt_id = db.Column(db.Integer, db.ForeignKey("login_attempts.id"), unique=True, nullable=False)
    score = db.Column(db.Float)                                       # 0-100
    level = db.Column(db.String(10))                                  # Low | Medium | High
    decision = db.Column(db.String(10))                               # allow | step_up | block
    method = db.Column(db.String(10))                                 # totp | email (step-up method)
    policy_note = db.Column(db.String(200))                           # set when a policy rule overrode the model tier
    model_version = db.Column(db.String(40))
    features_json = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=utcnow)

    triggered = db.relationship("TriggeredIndicator", backref="assessment", lazy="select")


class RiskIndicator(db.Model):
    __tablename__ = "risk_indicators"
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(30), unique=True, nullable=False)
    name = db.Column(db.String(80), nullable=False)
    customer_text = db.Column(db.String(200), nullable=False)         # shown to customers
    active = db.Column(db.Boolean, default=True)


class TriggeredIndicator(db.Model):
    __tablename__ = "triggered_indicators"
    id = db.Column(db.Integer, primary_key=True)
    assessment_id = db.Column(db.Integer, db.ForeignKey("risk_assessments.id"), nullable=False)
    indicator_id = db.Column(db.Integer, db.ForeignKey("risk_indicators.id"), nullable=False)
    detail = db.Column(db.String(200))

    indicator = db.relationship("RiskIndicator")


DEFAULT_INDICATORS = [
    ("NEW_COUNTRY", "New country", "Login from a country not seen on your account before"),
    ("NEW_NETWORK", "New network (ASN)", "Login from an internet provider not seen on your account before"),
    ("NEW_DEVICE", "New device", "Device or browser not recognised from your previous sessions"),
    ("NEW_IP", "New IP address", "IP address not used on your account before"),
    ("RARE_LOCATION", "Rare location or network", "Location or network that is very uncommon across all logins"),
    ("IP_MANY_USERS", "IP used against many accounts", "This IP address has tried to sign in to many different accounts"),
    ("IP_FAILURES", "IP with repeated failures", "This IP address has a history of failed sign-in attempts"),
    ("RECENT_FAILURES", "Failed attempts on account", "There were failed password attempts on your account recently"),
]
