"""Risk engine: turns a login context + the user's / IP's history into the same 21 features the
models were trained on (see ml/train.py), then returns a 0-100 risk score, a tier, a routing decision
and human-readable indicators.

If the trained artifacts are missing, the engine FAILS SAFE: every login is routed to step-up TOTP."""
import json
import math
import os
from datetime import datetime

import joblib
import numpy as np
import pandas as pd

from .models import GRANTED, LoginAttempt, db

MIN_FREQ = 3e-8        # ~1 login in 31M: frequency used for a country / ASN never seen in training
FALLBACK_THRESHOLDS = {"medium": 40.0, "high": 75.0}
DECISION = {"Low": "allow", "Medium": "step_up", "High": "block"}

# thresholds for the explanation flags (the model itself decides the score)
IP_MANY_USERS_MIN = 5
IP_FAILURES_MIN = 5
RECENT_FAILURES_MIN = 3
RARE_FREQ = 1e-5


class RiskEngine:
    def __init__(self, artifact_dir, override_path=None):
        self.dir = artifact_dir
        self.override_path = override_path
        self.ok, self.error = False, None
        try:
            self.rf = joblib.load(os.path.join(artifact_dir, "rf.joblib"))
            self.svm = joblib.load(os.path.join(artifact_dir, "svm.joblib"))
            self.platt = joblib.load(os.path.join(artifact_dir, "platt.joblib"))
            self.features = self._json("features.json")
            self.freq = self._json("freq_maps.json")
            self.base_thresholds = self._json("thresholds.json")
            try:
                self.w_rf = float(self._json("ensemble.json")["w_rf"])
            except Exception:
                self.w_rf = 0.5
            self.version = f"rf+svm@{datetime.fromtimestamp(os.path.getmtime(os.path.join(artifact_dir, 'rf.joblib'))):%Y%m%d}"
            self.ok = True
        except Exception as exc:          # missing / corrupt artifacts -> fail-safe mode
            self.error = f"{type(exc).__name__}: {exc}"
            self.freq = {"country": {}, "asn": {}}
            self.version = "unavailable"

    def _json(self, name):
        with open(os.path.join(self.dir, name)) as f:
            return json.load(f)

    # ---- thresholds (admin can override them from the web UI) -----------------------------
    @property
    def thresholds(self):
        base = getattr(self, "base_thresholds", None) or FALLBACK_THRESHOLDS
        if self.override_path and os.path.exists(self.override_path):
            try:
                with open(self.override_path) as f:
                    o = json.load(f)
                if 0 < float(o["medium"]) < float(o["high"]) <= 100:
                    return {"medium": float(o["medium"]), "high": float(o["high"])}
            except Exception:
                pass
        return base

    # ---- dataset-derived defaults used for demo accounts / when GeoIP is unavailable ----------
    def common_country(self):
        m = self.freq.get("country") or {}
        return max(m, key=m.get) if m else "MY"

    def common_asn(self):
        m = self.freq.get("asn") or {}
        return max(m, key=m.get) if m else "0"

    # ---- features ---------------------------------------------------------------------------
    def build_features(self, ctx, hist, now=None):
        now = now or ctx["ts"]
        u, ip = hist["user"], hist["ip"]
        gap = (now - u["last_ts"]).total_seconds() if u["last_ts"] else None
        cf = self.freq["country"].get(ctx["country"], MIN_FREQ)
        af = self.freq["asn"].get(ctx["asn"], MIN_FREQ)
        rtt = ctx.get("rtt")
        f = {
            "hist_log": math.log1p(u["n"]),
            "new_country": int(ctx["country"] not in u["countries"]),
            "new_asn": int(ctx["asn"] not in u["asns"]),
            "new_device": int(ctx["dev_key"] not in u["devs"]),
            "new_ip": int(ctx["ip"] not in u["ips"]),
            "prior_fail_log": math.log1p(u["fails"]),
            "gap_log": math.log1p(gap) if gap is not None else 0.0,
            "has_gap": int(gap is not None),
            "country_freq": cf, "asn_freq": af,
            "hour_sin": math.sin(2 * math.pi * now.hour / 24), "hour_cos": math.cos(2 * math.pi * now.hour / 24),
            "dow_sin": math.sin(2 * math.pi * ((now.weekday() + 1) % 7) / 7),     # DuckDB: Sunday = 0
            "dow_cos": math.cos(2 * math.pi * ((now.weekday() + 1) % 7) / 7),
            "rtt_log": math.log1p(rtt) if rtt else 0.0, "has_rtt": int(bool(rtt)),
            "login_success": 1,
            "ip_hist_log": math.log1p(ip["n"]), "ip_new_user": int(ip["user_new"]),
            "ip_users_log": math.log1p(ip["users"]), "ip_fail_log": math.log1p(ip["fails"]),
        }
        return f

    def _score(self, feats):
        X = pd.DataFrame([[feats[k] for k in self.features]], columns=self.features, dtype="float32")
        p_rf = float(self.rf.predict_proba(X)[0, 1])
        p_svm = float(self.platt.predict_proba(self.svm.decision_function(X).reshape(-1, 1))[0, 1])
        return 100.0 * (self.w_rf * p_rf + (1 - self.w_rf) * p_svm)

    def assess(self, ctx, hist):
        feats = self.build_features(ctx, hist)
        flags = self.flags(feats, hist)
        if not self.ok:
            return {"score": None, "model_level": "n/a", "level": "Medium", "decision": "step_up", "method": "totp", "features": feats,
                    "flags": flags, "model_version": "fail-safe", "policy_note": "model unavailable"}
        score = self._score(feats)
        t = self.thresholds
        level = "High" if score >= t["high"] else "Medium" if score >= t["medium"] else "Low"
        model_level = level
        level, method, note = self.apply_policy(level, flags, hist)
        return {"score": round(score, 2), "model_level": model_level, "level": level, "decision": DECISION[level], "method": method,
                "features": feats, "flags": flags, "model_version": self.version, "policy_note": note}

    @staticmethod
    def apply_policy(level, flags, hist):
        """Hybrid policy on top of the ML score (the model never lowers a rule-based escalation):
          * credential-stuffing IP (many accounts + many failures)  -> High  (block)
          * known customer, NEW country or network                  -> at least Medium, e-mail activation link
          * known customer, NEW device only                         -> at least Medium, TOTP code
          * model says Medium with no specific rule                 -> TOTP code
        """
        codes = {c for c, _ in flags}
        note = None
        if {"IP_MANY_USERS", "IP_FAILURES"} <= codes and level != "High":
            return "High", None, "policy: IP shows credential-stuffing behaviour"
        if level == "High":
            return "High", None, note
        known = hist["user"]["n"] > 0
        if not known:                       # cold start: no trusted history yet -> always verify with TOTP
            return "Medium", "totp", "policy: no trusted login history yet (cold start)"
        if known and codes & {"NEW_COUNTRY", "NEW_NETWORK"}:
            if level == "Low":
                note = "policy: new country/network on a known account"
            return "Medium", "email", note
        if known and "NEW_DEVICE" in codes:
            if level == "Low":
                note = "policy: new device on a known account"
            return "Medium", "totp", note
        if level == "Medium":
            return "Medium", "totp", note
        return "Low", None, note

    @staticmethod
    def flags(f, hist):
        """Explainability layer: map engineered features to human-readable indicators."""
        out = []
        has_history = hist["user"]["n"] > 0
        if has_history:
            if f["new_country"]:
                out.append(("NEW_COUNTRY", "country not seen before on this account"))
            if f["new_asn"]:
                out.append(("NEW_NETWORK", "internet provider not seen before"))
            if f["new_device"]:
                out.append(("NEW_DEVICE", "device / browser not seen before"))
            if f["new_ip"] and not f["new_asn"]:
                out.append(("NEW_IP", "IP address not seen before"))
        if f["country_freq"] < RARE_FREQ or f["asn_freq"] < RARE_FREQ:
            out.append(("RARE_LOCATION", "very rare country or network across all logins"))
        if hist["ip"]["users"] >= IP_MANY_USERS_MIN:
            out.append(("IP_MANY_USERS", f"{hist['ip']['users']} different accounts targeted from this IP"))
        if hist["ip"]["fails"] >= IP_FAILURES_MIN:
            out.append(("IP_FAILURES", f"{hist['ip']['fails']} failed attempts from this IP"))
        if hist["user"]["fails"] >= RECENT_FAILURES_MIN:
            out.append(("RECENT_FAILURES", f"{hist['user']['fails']} failed attempts on this account"))
        return out


# --------------------------------------------------------------------------- history from the DB
def gather_history(user, username, ctx):
    """Per-user history uses only attempts where access was GRANTED (so an attacker's blocked
    attempts never become 'known'); IP-level history uses every attempt from that IP."""
    uid = user.id if user else None
    u = {"n": 0, "countries": set(), "asns": set(), "devs": set(), "ips": set(), "fails": 0, "last_ts": None}
    if uid:
        rows = (db.session.query(LoginAttempt.country, LoginAttempt.asn, LoginAttempt.browser,
                                 LoginAttempt.os, LoginAttempt.device_type, LoginAttempt.ip,
                                 LoginAttempt.timestamp)
                .filter(LoginAttempt.user_id == uid, LoginAttempt.outcome.in_(GRANTED)).all())
        for c, a, b, o, d, ip, ts in rows:
            u["n"] += 1
            u["countries"].add(c); u["asns"].add(a); u["devs"].add(f"{b}|{o}|{d}"); u["ips"].add(ip)
            if u["last_ts"] is None or ts > u["last_ts"]:
                u["last_ts"] = ts
        u["fails"] = (LoginAttempt.query.filter_by(user_id=uid, outcome="bad_password").count())

    q = LoginAttempt.query.filter_by(ip=ctx["ip"])
    names = {(n or "").lower() for (n,) in db.session.query(LoginAttempt.username_tried)
             .filter(LoginAttempt.ip == ctx["ip"]).distinct()}
    ip = {"n": q.count(), "users": len(names), "fails": q.filter_by(outcome="bad_password").count(),
          "user_new": (username or "").lower() not in names}
    hist = {"user": u, "ip": ip}
    if ctx.get("ip_stats_override"):                      # demo scenario: simulate a known bad IP
        hist["ip"] = dict(ctx["ip_stats_override"])
    return hist
