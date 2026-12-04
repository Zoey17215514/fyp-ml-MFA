"""Login-context capture (IP, geolocation, ASN, device) + demo scenarios."""
import os
from collections import Counter

from user_agents import parse as parse_ua

from .models import GRANTED, LoginAttempt, utcnow

_geo = {"city": None, "asn": None, "loaded": False}


def _load_geo(city_path, asn_path):
    if _geo["loaded"]:
        return
    _geo["loaded"] = True
    try:
        import geoip2.database
        if city_path and os.path.exists(city_path):
            _geo["city"] = geoip2.database.Reader(city_path)
        if asn_path and os.path.exists(asn_path):
            _geo["asn"] = geoip2.database.Reader(asn_path)
    except Exception:
        pass


def _strip_port(addr):
    addr = addr.strip()
    if addr.startswith("["):                       # [ipv6]:port
        return addr[1:addr.index("]")] if "]" in addr else addr
    if addr.count(":") == 1:                       # ipv4:port (Azure App Service adds the port)
        return addr.split(":")[0]
    return addr


def client_ip(req, trust_proxy=False, header=""):
    """Work out the visitor's IP behind a proxy. Headers are client-controlled unless a proxy YOU control
    sets them, so choose the right setting for where the app runs:
      CLIENT_IP_HEADER=CF-Connecting-IP   behind Cloudflare (origin reachable only through Cloudflare)
      CLIENT_IP_HEADER=XFF_LAST           behind ONE trusted proxy that appends the real client (Azure App Service)
      TRUST_PROXY=1                       first X-Forwarded-For entry (only if the proxy overwrites the header)"""
    fwd = req.headers.get("X-Forwarded-For", "")
    if header == "XFF_LAST" and fwd:
        return _strip_port(fwd.split(",")[-1])
    if header and header != "XFF_LAST" and req.headers.get(header):
        return _strip_port(req.headers[header])
    if trust_proxy and fwd:
        return _strip_port(fwd.split(",")[0])
    return req.remote_addr or "0.0.0.0"


def capture(req, cfg, engine, rtt=None):
    """Collect the real context of the request. If GeoIP databases are not installed (or the IP is
    private, e.g. localhost) fall back to the dataset's most common country/ASN, so a normal local
    login looks like an ordinary one instead of an impossible-to-score 'unknown' location."""
    _load_geo(cfg.get("GEOIP_CITY_DB"), cfg.get("GEOIP_ASN_DB"))
    ip = client_ip(req, cfg.get("TRUST_PROXY", False), cfg.get("CLIENT_IP_HEADER", ""))
    country, asn, source = None, None, "geoip"
    try:
        if _geo["city"]:
            country = _geo["city"].city(ip).country.iso_code
        if _geo["asn"]:
            asn = str(_geo["asn"].asn(ip).autonomous_system_number)
    except Exception:
        pass
    if not country or not asn:
        country = country or engine.common_country()
        asn = asn or engine.common_asn()
        source = "default (no GeoIP match)"
    ua = parse_ua(req.headers.get("User-Agent", ""))
    dev_type = "mobile" if ua.is_mobile else "tablet" if ua.is_tablet else "bot" if ua.is_bot else \
        "desktop" if ua.is_pc else "unknown"
    browser = f"{ua.browser.family} {ua.browser.version_string}".strip()
    os_ = f"{ua.os.family} {ua.os.version_string}".strip()
    return {"ip": ip, "country": country, "asn": asn, "browser": browser, "os": os_,
            "device_type": dev_type, "dev_key": f"{browser}|{os_}|{dev_type}", "rtt": rtt,
            "geo_source": source, "ts": utcnow(), "ua": (req.headers.get("User-Agent", ""))[:300], "scenario": "real", "ip_stats_override": None}


# --------------------------------------------------------------------------- demo scenarios
SCENARIOS = {
    "real": "Real connection (as detected)",
    "usual": "Simulate: my usual device & location",
    "new_device": "Simulate: usual location, NEW device",
    "new_country": "Simulate: NEW country & network",
    "attacker": "Simulate: credential-stuffing attacker",
}
# Illustrative values - tune them after looking at ml/artifacts/freq_maps.json
NEW_COUNTRY = {"country": "BR", "asn": "28573"}
ATTACKER = {"country": "RU", "asn": "12389", "ip": "185.220.101.7"}


def _usual(user):
    rows = (LoginAttempt.query.filter(LoginAttempt.user_id == user.id, LoginAttempt.outcome.in_(GRANTED)).all()
            if user else [])
    if not rows:
        return None
    top = lambda vals: Counter(vals).most_common(1)[0][0]
    return {"country": top(r.country for r in rows), "asn": top(r.asn for r in rows),
            "ip": top(r.ip for r in rows),
            "browser": top(r.browser for r in rows), "os": top(r.os for r in rows),
            "device_type": top(r.device_type for r in rows)}


def apply_scenario(ctx, scenario, user):
    if scenario not in SCENARIOS or scenario == "real":
        return ctx
    ctx["scenario"] = scenario
    ctx["geo_source"] = "simulated"
    usual = _usual(user)
    if usual:
        ctx.update(usual)
    if scenario == "new_device":
        ctx.update(browser="Firefox 120.0", os="Linux", device_type="desktop")
    elif scenario == "new_country":
        ctx.update(NEW_COUNTRY, ip="203.0.113.77", browser="Firefox 120.0", os="Linux", device_type="desktop")
    elif scenario == "attacker":
        ctx.update(ATTACKER, browser="Python-urllib 3.9", os="Other", device_type="bot")
        ctx["ip_stats_override"] = {"n": 400, "users": 80, "fails": 300, "user_new": True}
    ctx["dev_key"] = f"{ctx['browser']}|{ctx['os']}|{ctx['device_type']}"
    return ctx
