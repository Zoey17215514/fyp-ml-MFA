"""SecureBank - risk-adaptive MFA prototype (Flask application factory)."""
import hmac
import os
import secrets
from datetime import timedelta

from flask import Flask, abort, request, session
from werkzeug.security import generate_password_hash

from .models import (DEFAULT_INDICATORS, LoginAttempt, RiskAssessment, RiskIndicator, User, db,
                     utcnow)
from .risk_engine import RiskEngine

DEMO_TOTP_SECRET = "JBSWY3DPEHPK3PXP"      # fixed so you only scan the demo QR code once


def create_app(config=None):
    app = Flask(__name__, instance_relative_config=True)
    root = os.path.dirname(app.root_path)
    try:                                   # optional: read settings from a .env file in the project root
        from dotenv import load_dotenv
        load_dotenv(os.path.join(root, ".env"))
    except ImportError:
        pass
    os.makedirs(app.instance_path, exist_ok=True)

    db_url = os.environ.get("DATABASE_URL", "sqlite:///" + os.path.join(app.instance_path, "securebank.db").replace("\\", "/"))
    if db_url.startswith("postgres://"):                  # some hosts hand out the old scheme
        db_url = "postgresql://" + db_url[len("postgres://"):]
    if db_url.startswith("sqlite:///") and ":memory:" not in db_url:      # e.g. sqlite:////home/data/app.db on Azure
        folder = os.path.dirname(db_url[len("sqlite:///"):])
        if folder:
            os.makedirs(folder, exist_ok=True)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY", "dev-only-change-me"),
        SQLALCHEMY_DATABASE_URI=db_url,
        SQLALCHEMY_ENGINE_OPTIONS={"pool_pre_ping": True, "pool_recycle": 300},   # survive serverless DB sleeping
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        DEMO_MODE=os.environ.get("DEMO_MODE", "1") == "1",
        TRUST_PROXY=os.environ.get("TRUST_PROXY", "0") == "1",
        CLIENT_IP_HEADER=os.environ.get("CLIENT_IP_HEADER", ""),     # set to CF-Connecting-IP behind Cloudflare
        ARTIFACT_DIR=os.path.join(root, "ml", "artifacts"),
        GEOIP_CITY_DB=os.path.join(root, "data", "GeoLite2-City.mmdb"),
        GEOIP_ASN_DB=os.path.join(root, "data", "GeoLite2-ASN.mmdb"),
        MAX_TOTP_TRIES=3,
        DISPLAY_TZ="Asia/Kuala_Lumpur",
    )
    if config:
        app.config.update(config)

    if app.config["TRUST_PROXY"]:        # behind Cloudflare/nginx: honour X-Forwarded-Proto so external links use https
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1)

    db.init_app(app)
    engine = RiskEngine(app.config["ARTIFACT_DIR"], os.path.join(app.instance_path, "thresholds.json"))
    app.extensions["risk_engine"] = engine
    print(f"[risk-engine] {'loaded ' + engine.version if engine.ok else 'UNAVAILABLE (fail-safe: step-up for all) - ' + str(engine.error)}")

    @app.route("/healthz")
    def healthz():
        return {"status": "ok", "model": engine.ok}

    @app.before_request
    def csrf_protect():
        if request.method == "POST":
            sent, known = request.form.get("_csrf", ""), session.get("_csrf", "")
            if not known or not hmac.compare_digest(sent, known):
                abort(400, "Invalid or missing CSRF token")

    @app.context_processor
    def inject():
        from .utils import current_user
        if "_csrf" not in session:
            session["_csrf"] = secrets.token_hex(16)
        return {"csrf_token": session["_csrf"], "me": current_user(), "demo_mode": app.config["DEMO_MODE"]}

    @app.template_filter("localtime")
    def localtime(dt, fmt="%d %b %Y, %I:%M %p"):
        if not dt:
            return "-"
        try:
            from zoneinfo import ZoneInfo
            from datetime import timezone
            dt = dt.replace(tzinfo=timezone.utc).astimezone(ZoneInfo(app.config["DISPLAY_TZ"]))
        except Exception:
            dt = dt + timedelta(hours=8)
        return dt.strftime(fmt)

    from .routes import register_blueprints
    register_blueprints(app)

    with app.app_context():
        db.create_all()
        ensure_columns()
        seed_indicators()
        if app.config["DEMO_MODE"] and User.query.count() == 0:
            seed_demo(engine)
        bootstrap_admin()
    return app


def ensure_columns():
    """Tiny auto-migration: add any new nullable column that the models have but the database lacks."""
    from sqlalchemy import inspect, text
    insp = inspect(db.engine)
    for table in db.metadata.sorted_tables:
        if not insp.has_table(table.name):
            continue
        have = {c["name"] for c in insp.get_columns(table.name)}
        for col in table.columns:
            if col.name not in have and col.nullable:
                ddl = f'ALTER TABLE {table.name} ADD COLUMN {col.name} {col.type.compile(db.engine.dialect)}'
                db.session.execute(text(ddl))
                print(f"[migrate] {ddl}")
    db.session.commit()


def bootstrap_admin():
    """Real-data mode has no demo accounts: create the first admin from ADMIN_USERNAME / ADMIN_EMAIL /
    ADMIN_PASSWORD (set them in .env). Link the authenticator app on the first login."""
    import pyotp
    name, email, pw = (os.environ.get(k) for k in ("ADMIN_USERNAME", "ADMIN_EMAIL", "ADMIN_PASSWORD"))
    if not (name and email and pw) or User.query.filter_by(role="admin").first():
        return
    db.session.add(User(username=name, email=email.lower(), full_name="Administrator", role="admin",
                        password_hash=generate_password_hash(pw), totp_secret=pyotp.random_base32(),
                        totp_enabled=False))
    db.session.commit()
    print(f"[bootstrap] admin account '{name}' created - log in and link your authenticator app")


def seed_indicators():
    for code, name, text in DEFAULT_INDICATORS:
        if not RiskIndicator.query.filter_by(code=code).first():
            db.session.add(RiskIndicator(code=code, name=name, customer_text=text))
    db.session.commit()


def seed_demo(engine):
    """Two demo accounts + a realistic login history for the customer so the model has a baseline."""
    import pyotp
    jas = User(username="jasmine", email=os.environ.get("DEMO_EMAIL", "jasmine@example.com"), full_name="Jasmine Chong",
               password_hash=generate_password_hash("Demo@1234"), totp_secret=DEMO_TOTP_SECRET, totp_enabled=True)
    adm = User(username="admin", email="admin@example.com", full_name="Security Admin", role="admin",
               password_hash=generate_password_hash("Admin@1234"), totp_secret=pyotp.random_base32(),
               totp_enabled=True)
    db.session.add_all([jas, adm])
    db.session.flush()

    country, asn = engine.common_country(), engine.common_asn()
    laptop = ("Chrome 120.0.0", "Windows 10", "desktop", "175.144.22.9")
    phone = ("Mobile Safari 17.2", "iOS 17.2", "mobile", "124.13.87.201")
    now = utcnow()
    for user, n in ((jas, 38), (adm, 12)):
        for i in range(n):
            b, o, d, ip = laptop if (user is adm or i % 5) else phone
            ts = now - timedelta(days=45 - i, hours=(i * 7) % 11)
            a = LoginAttempt(user_id=user.id, username_tried=user.username, timestamp=ts, ip=ip, country=country,
                             asn=asn, browser=b, os=o, device_type=d, password_ok=True, outcome="allowed",
                             kind="seed", scenario="seed")
            db.session.add(a)
            db.session.flush()
            db.session.add(RiskAssessment(attempt_id=a.id, level="Low", decision="allow", model_version="seed"))
    db.session.commit()
    print("[seed] demo accounts created:  jasmine / Demo@1234   |   admin / Admin@1234")
    print(f"[seed] jasmine's TOTP secret (add to Google Authenticator): {DEMO_TOTP_SECRET}")
    print(f"[seed] baseline location for jasmine: country={country} asn={asn}")
