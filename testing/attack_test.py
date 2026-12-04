"""
attack_test.py - simulates a credential-stuffing attacker against YOUR OWN SecureBank deployment.

Use it only on the system you built and on accounts you own. It sends a small, slow batch of wrong
passwords for several made-up usernames from the machine you run it on, then tries the right
password of one real test account. If the risk engine works, that last login is BLOCKED.

Usage:
    python testing/attack_test.py --url http://127.0.0.1:5000 --user jasmine --password Demo@1234
    python testing/attack_test.py --url https://your-app.example --user alice --password "YourPass1"

It needs only the Python standard library.
"""
import argparse
import http.cookiejar
import re
import time
import urllib.error
import urllib.parse
import urllib.request

FAKE_NAMES = ["mary", "john", "linda", "david", "susan", "peter", "anna", "kevin", "nora", "tom"]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def make_client():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect())


def get_token(opener, base):
    html = opener.open(base + "/login", timeout=20).read().decode("utf-8", "ignore")
    m = re.search(r'name="_csrf" value="([^"]+)"', html)
    if not m:
        raise SystemExit("Could not find the CSRF token on the login page. Is the URL right?")
    return m.group(1)


def login(opener, base, username, password):
    """Returns (status code, location header or '')."""
    data = urllib.parse.urlencode({"_csrf": get_token(opener, base), "username": username,
                                   "password": password, "scenario": "real"}).encode()
    try:
        r = opener.open(urllib.request.Request(base + "/login", data=data), timeout=20)
        return r.status, r.headers.get("Location", "")
    except urllib.error.HTTPError as e:      # 3xx (not followed) and 4xx arrive here
        return e.code, e.headers.get("Location", "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True, help="base URL of your own app, e.g. http://127.0.0.1:5000")
    ap.add_argument("--user", required=True, help="a real test account you own")
    ap.add_argument("--password", required=True, help="the correct password of that account")
    ap.add_argument("--attempts", type=int, default=6, help="wrong-password attempts (default 6, max 10)")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds between attempts (default 1)")
    a = ap.parse_args()
    base, n = a.url.rstrip("/"), min(max(a.attempts, 1), 10)

    opener = make_client()
    print(f"Step 1: {n} wrong passwords for {n} different usernames")
    for i, name in enumerate(FAKE_NAMES[:n], 1):
        code, _ = login(opener, base, name, "WrongPass#" + str(i))
        print(f"  attempt {i}: username={name:<8} -> HTTP {code} (expected 401 = refused)")
        time.sleep(a.delay)

    print(f"\nStep 2: correct password for the real test account '{a.user}'")
    code, loc = login(opener, base, a.user, a.password)
    print(f"  HTTP {code}, redirected to: {loc or '(none)'}")
    if "/blocked" in loc:
        print("\nRESULT: BLOCKED - the engine stopped the login even with the right password.")
    elif "/verify" in loc or "/confirm" in loc or "waiting" in loc:
        print("\nRESULT: step-up required, not blocked. Run more wrong attempts (need 5+ usernames and 5+ failures from this IP).")
    elif "/dashboard" in loc or "/admin" in loc:
        print("\nRESULT: ALLOWED - the attack was not detected. Check the IP header setting and the GeoIP files.")
    else:
        print("\nRESULT: unexpected response - open the Collected data page and read the latest rows.")
    print("Now open the admin 'Collected data' page and label these logins as attack.")


if __name__ == "__main__":
    main()