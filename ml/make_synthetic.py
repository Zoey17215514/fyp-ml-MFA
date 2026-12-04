"""Generate a small fake CSV with the RBA dataset's columns, ONLY to smoke-test train.py."""
import sys
import numpy as np
import pandas as pd

n = int(sys.argv[1]) if len(sys.argv) > 1 else 200_000
out = sys.argv[2] if len(sys.argv) > 2 else "data/synthetic.csv"
rng = np.random.default_rng(1)

n_users = 400
countries = np.array(["NO", "US", "DE", "BR", "RU", "CN", "IN", "GB", "NG", "VN"])
home_c = rng.choice(countries[:5], n_users)
home_asn = rng.integers(1000, 1100, n_users)
devs = [("Chrome", "Windows 10", "desktop"), ("Safari", "iOS 14", "mobile"),
        ("Firefox", "Linux", "desktop"), ("Chrome Mobile", "Android 10", "mobile")]
home_dev = rng.integers(0, 4, n_users)

uid = rng.integers(0, n_users, n)
ts = pd.to_datetime("2020-02-01") + pd.to_timedelta(np.sort(rng.uniform(0, 365 * 86400, n)), unit="s")
attack = rng.random(n) < 0.004
ato = attack & (rng.random(n) < 0.15)

country = np.where(attack & (rng.random(n) < 0.8), rng.choice(countries[5:], n), home_c[uid])
asn = np.where(attack, rng.integers(5000, 9000, n), home_asn[uid])
dev_i = np.where(attack & (rng.random(n) < 0.7), rng.integers(0, 4, n), home_dev[uid])
rtt = np.where(rng.random(n) < 0.9, np.nan, rng.gamma(2, 200, n))

df = pd.DataFrame({
    "": np.arange(n),
    "IP Address": [f"10.{a}.{b}.{c}" for a, b, c in zip(rng.integers(0, 255, n), rng.integers(0, 255, n),
                                                       rng.integers(0, 255, n))],
    "Country": country, "Region": "R", "City": "C", "ASN": asn,
    "User Agent String": "UA",
    "OS Name and Version": [devs[i][1] for i in dev_i],
    "Browser Name and Version": [devs[i][0] for i in dev_i],
    "Device Type": [devs[i][2] for i in dev_i],
    "User ID": uid, "Login Timestamp": ts.strftime("%Y-%m-%d %H:%M:%S.%f").str[:-3],
    "Round-Trip Time [ms]": rtt,
    "Login Successful": rng.random(n) < 0.95,
    "Is Attack IP": attack, "Is Account Takeover": ato,
})
df.to_csv(out, index=False)
print(f"wrote {out}: {n:,} rows, attack {attack.sum()}, ato {ato.sum()}")