"""
train.py - Train the risk-scoring models (Random Forest + linear SVM) on the RBA dataset.

Usage (from the project root, venv active):
    python ml/train.py --csv data/rba-dataset.csv
    python ml/train.py --csv data/synthetic.csv --max-neg-train 100000      # quick smoke test

What it does
  1. DuckDB reads the multi-GB CSV out-of-core (never loads all 33M rows into RAM).
  2. Builds per-user history features with window functions (new country / ASN / device / IP,
     login count, prior failures, time since last login), frequency encodings, cyclic time, RTT.
  3. Splits BY TIME (train 70% | validation 10% | test 20% of the timeline) - no random shuffle,
     so the model never learns from the future.
  4. Keeps every positive row and a sample of negatives for training; evaluation re-weights the
     sampled negatives (weight = 1/sampling rate) so PR-AUC / precision / recall stay honest.
  5. Trains RF + LinearSVC (+ Platt calibration), averages them into a 0-100 risk score.
  6. Picks Medium/High thresholds from the validation precision-recall curve (fallback 40 / 75).
  7. Saves everything the Flask app needs to ml/artifacts/.

Label: by default  label = Is Attack IP OR Is Account Takeover  (--label ato | attack_ip to change).
'Is Attack IP' is therefore NOT used as an input feature (it would be label leakage).
"""
import argparse
import json
import os
import time

import duckdb
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, precision_recall_curve,
                             precision_recall_fscore_support, roc_auc_score)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

FEATURES = [
    "hist_log", "new_country", "new_asn", "new_device", "new_ip",
    "prior_fail_log", "gap_log", "has_gap",
    "country_freq", "asn_freq",
    "hour_sin", "hour_cos", "dow_sin", "dow_cos",
    "rtt_log", "has_rtt", "login_success",
    # IP-level history (credential-stuffing signals): how many logins / distinct users / failures
    # this IP has produced BEFORE the current login
    "ip_hist_log", "ip_new_user", "ip_users_log", "ip_fail_log",
]
FALLBACK_THRESHOLDS = {"medium": 40.0, "high": 75.0}


# --------------------------------------------------------------------------- column mapping
def map_columns(con, csv_path):
    """Map the CSV's real header names onto our canonical names (robust to small naming changes)."""
    cols = [r[0] for r in con.execute(
        f"DESCRIBE SELECT * FROM read_csv('{csv_path}', all_varchar=true, sample_size=2000)").fetchall()]
    low = {c: c.lower() for c in cols}

    def find(*keys, exclude=()):
        for c, l in low.items():
            if all(k in l for k in keys) and not any(e in l for e in exclude):
                return c
        raise SystemExit(f"Could not find a column containing {keys} in: {cols}")

    return {
        "ip": find("ip", "address"),
        "country": find("country"),
        "asn": find("asn"),
        "browser": find("browser", "name"),
        "os": find("os", "name"),
        "device": find("device"),
        "user": find("user", "id"),
        "ts": find("timestamp"),
        "rtt": find("round", "trip"),
        "success": find("login", "successful"),
        "attack_ip": find("attack", "ip"),
        "ato": find("takeover"),
    }


def q(c):
    return '"' + c.replace('"', '""') + '"'


# --------------------------------------------------------------------------- feature building
def build_features(con, csv_path, label_mode, tmp_dir, reuse=False):
    m = map_columns(con, csv_path)
    print("Column mapping:", m)

    def flag(col):
        return f"COALESCE(lower(CAST({q(col)} AS VARCHAR)) IN ('true','1'), false)"

    # Login Timestamp may be a date string OR a 64-bit epoch integer (s / ms / us / ns) - handle both.
    tcol = q(m["ts"])
    ts_sql = (f"CASE WHEN regexp_matches({tcol}, '^[0-9]+$') THEN make_timestamp(CAST("
              f"CAST({tcol} AS DOUBLE) * 1000000.0 / CASE WHEN length({tcol}) >= 18 THEN 1e9 "
              f"WHEN length({tcol}) >= 16 THEN 1e6 WHEN length({tcol}) >= 13 THEN 1e3 ELSE 1 END AS BIGINT)) "
              f"ELSE try_cast({tcol} AS TIMESTAMP) END")

    label_sql = {
        "ato": flag(m["ato"]),
        "attack_ip": flag(m["attack_ip"]),
        "attack_or_ato": f"({flag(m['attack_ip'])} OR {flag(m['ato'])})",
    }[label_mode]

    if reuse:
        have = {r[0] for r in con.execute("DESCRIBE feats").fetchall()}
        missing = [f for f in FEATURES if f not in have]
        if missing:
            raise SystemExit(f"--reuse: cached feature table lacks {missing}; run once without --reuse.")
        print("Reusing cached feature table (skipping the slow build).")
        n, pos = con.execute("SELECT count(*), sum(CAST(label AS INT)) FROM raw").fetchone()
        rtt_missing = con.execute("SELECT avg(CAST(rtt IS NULL AS INT)) FROM raw").fetchone()[0]
        print(f"Rows: {n:,}   positives ({label_mode}): {pos:,}   rate: {pos / max(n, 1):.6%}")
        return _freq_maps(con), {"rows": int(n), "positives": int(pos), "rtt_missing": float(rtt_missing)}

    con.execute(f"""
        CREATE OR REPLACE TABLE raw AS
        SELECT
            CAST({q(m['user'])} AS BIGINT)                       AS user_id,
            {ts_sql}                                             AS ts,
            COALESCE(CAST({q(m['ip'])} AS VARCHAR), 'UNK')       AS ip,
            COALESCE(CAST({q(m['country'])} AS VARCHAR), 'UNK')  AS country,
            COALESCE(CAST({q(m['asn'])} AS VARCHAR), 'UNK')      AS asn,
            COALESCE(CAST({q(m['browser'])} AS VARCHAR), '') || '|' ||
            COALESCE(CAST({q(m['os'])} AS VARCHAR), '')      || '|' ||
            COALESCE(CAST({q(m['device'])} AS VARCHAR), '')      AS dev,
            try_cast({q(m['rtt'])} AS DOUBLE)                    AS rtt,
            {flag(m['success'])}                                 AS success,
            {label_sql}                                          AS label
        FROM read_csv('{csv_path}', all_varchar=true)
    """)
    con.execute("DELETE FROM raw WHERE ts IS NULL OR user_id IS NULL")
    n, pos = con.execute("SELECT count(*), sum(CAST(label AS INT)) FROM raw").fetchone()
    print(f"Rows: {n:,}   positives ({label_mode}): {pos:,}   rate: {pos / max(n, 1):.6%}")
    rtt_missing = con.execute("SELECT avg(CAST(rtt IS NULL AS INT)) FROM raw").fetchone()[0]
    print(f"RTT missing: {rtt_missing:.1%}")
    if pos == 0:
        raise SystemExit("No positive rows - check the label columns.")

    prior = "ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING"
    con.execute(f"""
        CREATE OR REPLACE TABLE feats AS
        SELECT
            epoch(ts) AS t,
            label,
            ln(1 + hist)                                  AS hist_log,
            CAST(c_country = 0 AS INT)                    AS new_country,
            CAST(c_asn = 0 AS INT)                        AS new_asn,
            CAST(c_dev = 0 AS INT)                        AS new_device,
            CAST(c_ip = 0 AS INT)                         AS new_ip,
            ln(1 + prior_fail)                            AS prior_fail_log,
            ln(1 + COALESCE(gap, 0))                      AS gap_log,
            CAST(gap IS NOT NULL AS INT)                  AS has_gap,
            country_freq, asn_freq,
            sin(2*pi()*extract(hour FROM ts)/24)          AS hour_sin,
            cos(2*pi()*extract(hour FROM ts)/24)          AS hour_cos,
            sin(2*pi()*extract(dow  FROM ts)/7)           AS dow_sin,
            cos(2*pi()*extract(dow  FROM ts)/7)           AS dow_cos,
            ln(1 + COALESCE(rtt, 0))                      AS rtt_log,
            CAST(rtt IS NOT NULL AS INT)                  AS has_rtt,
            CAST(success AS INT)                          AS login_success,
            ln(1 + ip_hist)                               AS ip_hist_log,
            ip_user_new                                   AS ip_new_user,
            ln(1 + COALESCE(ip_users, 0))                 AS ip_users_log,
            ln(1 + ip_fail)                               AS ip_fail_log
        FROM (
            SELECT *,
                count(*) OVER (PARTITION BY ip ORDER BY ts {prior})                  AS ip_hist,
                sum(ip_user_new) OVER (PARTITION BY ip ORDER BY ts {prior})          AS ip_users,
                COALESCE(sum(CASE WHEN success THEN 0 ELSE 1 END)
                         OVER (PARTITION BY ip ORDER BY ts {prior}), 0)              AS ip_fail,
                count(*) OVER (PARTITION BY user_id ORDER BY ts {prior})             AS hist,
                count(*) OVER (PARTITION BY user_id, country ORDER BY ts {prior})    AS c_country,
                count(*) OVER (PARTITION BY user_id, asn ORDER BY ts {prior})        AS c_asn,
                count(*) OVER (PARTITION BY user_id, dev ORDER BY ts {prior})        AS c_dev,
                count(*) OVER (PARTITION BY user_id, ip ORDER BY ts {prior})         AS c_ip,
                COALESCE(sum(CASE WHEN success THEN 0 ELSE 1 END)
                         OVER (PARTITION BY user_id ORDER BY ts {prior}), 0)         AS prior_fail,
                epoch(ts) - epoch(lag(ts) OVER (PARTITION BY user_id ORDER BY ts))   AS gap,
                count(*) OVER (PARTITION BY country) * 1.0 / count(*) OVER ()        AS country_freq,
                count(*) OVER (PARTITION BY asn)     * 1.0 / count(*) OVER ()        AS asn_freq
            FROM (SELECT *, CAST(count(*) OVER (PARTITION BY ip, user_id ORDER BY ts {prior}) = 0 AS INT)
                            AS ip_user_new FROM raw)
        )
    """)

    return _freq_maps(con), {"rows": int(n), "positives": int(pos), "rtt_missing": float(rtt_missing)}


def _freq_maps(con):
    return {
        "country": dict(con.execute(
            "SELECT country, count(*)*1.0/(SELECT count(*) FROM raw) FROM raw GROUP BY 1").fetchall()),
        "asn": dict(con.execute(
            "SELECT asn, count(*)*1.0/(SELECT count(*) FROM raw) FROM raw GROUP BY 1").fetchall()),
    }


# --------------------------------------------------------------------------- sampling
def pull(con, lo, hi, max_neg, seed):
    """Return (X, y, weight) for t in [lo, hi): all positives + a sample of negatives."""
    n_neg = con.execute(
        "SELECT count(*) FROM feats WHERE t >= ? AND t < ? AND label = false", [lo, hi]).fetchone()[0]
    rate = min(1.0, max_neg / max(n_neg, 1))
    con.execute(f"SELECT setseed({seed / 1000.0})")
    df = con.execute(f"""
        SELECT {', '.join(FEATURES)}, CAST(label AS INT) AS label
        FROM feats
        WHERE t >= ? AND t < ? AND (label = true OR random() < ?)
    """, [lo, hi, rate]).df()
    y = df.pop("label").to_numpy()
    w = np.where(y == 1, 1.0, 1.0 / rate)
    return df[FEATURES].astype(np.float32), y, w, rate


# --------------------------------------------------------------------------- scoring helpers
def pick_thresholds(score, y, w):
    """Medium = highest score still catching >=90% of attacks; High = lowest score with precision >=50%."""
    if y.sum() < 5:
        return dict(FALLBACK_THRESHOLDS), "fallback (too few positives in validation)"
    prec, rec, thr = precision_recall_curve(y, score, sample_weight=w)
    prec, rec = prec[:-1], rec[:-1]
    ok_med = np.where(rec >= 0.90)[0]
    ok_high = np.where(prec >= 0.50)[0]
    if len(ok_med) == 0 or len(ok_high) == 0:
        return dict(FALLBACK_THRESHOLDS), "fallback (PR curve never reached targets)"
    med, high = float(thr[ok_med[-1]]), float(thr[ok_high[0]])
    if not (0 < med < high < 100):
        return dict(FALLBACK_THRESHOLDS), "fallback (PR-derived thresholds not ordered)"
    return {"medium": round(med, 2), "high": round(high, 2)}, "precision-recall curve (validation)"


def budget_thresholds(score, w, medium_rate, high_rate):
    """Operational thresholds: Medium = the score above which the top `medium_rate` of logins fall
    (these get step-up TOTP); High = top `high_rate` (blocked / manual review)."""
    order = np.argsort(-score)
    cum = np.cumsum(w[order]) / w.sum()
    med = float(score[order][np.searchsorted(cum, medium_rate)])
    high = float(score[order][np.searchsorted(cum, high_rate)])
    if not (0 < med < high < 100):
        return dict(FALLBACK_THRESHOLDS)
    return {"medium": round(med, 2), "high": round(high, 2)}


class Scorer:
    """RF + calibrated LinearSVC -> 0-100 risk score."""

    def __init__(self, rf, svm, platt, w_rf=0.5):
        self.rf, self.svm, self.platt, self.w_rf = rf, svm, platt, w_rf

    def parts(self, X):
        p_rf = self.rf.predict_proba(X)[:, 1]
        p_svm = self.platt.predict_proba(self.svm.decision_function(X).reshape(-1, 1))[:, 1]
        return p_rf, p_svm

    def score(self, X):
        p_rf, p_svm = self.parts(X)
        return 100.0 * (self.w_rf * p_rf + (1 - self.w_rf) * p_svm)


def report(name, y, score, w, thr):
    pred = (score >= thr["medium"]).astype(int)
    p, r, f1, _ = precision_recall_fscore_support(y, pred, sample_weight=w, average="binary",
                                                  zero_division=0)
    out = {
        "pr_auc": float(average_precision_score(y, score, sample_weight=w)),
        "roc_auc": float(roc_auc_score(y, score, sample_weight=w)),
        "precision_at_medium": float(p), "recall_at_medium": float(r), "f1_at_medium": float(f1),
    }
    print(f"\n[{name}] PR-AUC {out['pr_auc']:.4f} | ROC-AUC {out['roc_auc']:.4f} | "
          f"at Medium threshold: precision {p:.3f} recall {r:.3f} F1 {f1:.3f}")
    tier = np.where(score >= thr["high"], "High", np.where(score >= thr["medium"], "Medium", "Low"))
    rows = []
    for t in ["Low", "Medium", "High"]:
        mk = tier == t
        logins = float(w[mk].sum())
        atk = float(w[mk & (y == 1)].sum())
        rows.append({"tier": t, "logins_est": round(logins), "attacks": round(atk),
                     "attack_rate": atk / logins if logins else 0.0})
    print(pd.DataFrame(rows).to_string(index=False))
    out["tiers"] = rows
    return out


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--out", default="ml/artifacts")
    ap.add_argument("--label", default="attack_or_ato", choices=["attack_or_ato", "ato", "attack_ip"])
    ap.add_argument("--max-neg-train", type=int, default=600_000)
    ap.add_argument("--max-neg-eval", type=int, default=1_000_000)
    ap.add_argument("--memory-limit", default="6GB", help="DuckDB memory cap")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--reuse", action="store_true",
                    help="skip the slow feature build and reuse the cached table from the last run")
    ap.add_argument("--threshold-mode", default="budget", choices=["budget", "pr"],
                    help="budget: Medium/High = top X%% / Y%% of logins; pr: recall>=90%% / precision>=50%%")
    ap.add_argument("--medium-rate", type=float, default=0.15, help="share of logins sent to step-up TOTP")
    ap.add_argument("--high-rate", type=float, default=0.03, help="share of logins treated as High risk")
    args = ap.parse_args()

    t0 = time.time()
    os.makedirs(args.out, exist_ok=True)
    tmp = os.path.join(args.out, "_duckdb_tmp")
    os.makedirs(tmp, exist_ok=True)
    con = duckdb.connect(os.path.join(tmp, "work.duckdb"))
    con.execute(f"SET memory_limit='{args.memory_limit}'")
    con.execute(f"SET temp_directory='{tmp}'")
    con.execute("SET preserve_insertion_order=false")

    csv = os.path.abspath(args.csv).replace("\\", "/")
    freq, data_info = build_features(con, csv, args.label, tmp, args.reuse)
    print(f"Features built in {time.time() - t0:.0f}s")

    tmin, tmax = con.execute("SELECT min(t), max(t) FROM feats").fetchone()
    c1, c2 = con.execute(
        "SELECT quantile_cont(t, 0.70), quantile_cont(t, 0.80) FROM feats").fetchone()
    print(f"Time split: train < {pd.to_datetime(c1, unit='s')} <= val < "
          f"{pd.to_datetime(c2, unit='s')} <= test")

    Xtr, ytr, wtr, rtr = pull(con, tmin, c1, args.max_neg_train, args.seed)
    Xva, yva, wva, _ = pull(con, c1, c2, args.max_neg_eval, args.seed + 1)
    Xte, yte, wte, _ = pull(con, c2, tmax + 1, args.max_neg_eval, args.seed + 2)
    con.close()
    print(f"Train {len(ytr):,} (pos {ytr.sum():,}) | Val {len(yva):,} (pos {yva.sum():,}) | "
          f"Test {len(yte):,} (pos {yte.sum():,})")
    if ytr.sum() < 2:
        raise SystemExit("Too few positives in the training period.")

    # --- Random Forest (training negatives are down-sampled; class_weight handles the rest)
    rf = RandomForestClassifier(n_estimators=150, max_depth=16, min_samples_leaf=20, n_jobs=-1,
                                class_weight="balanced_subsample", random_state=args.seed)
    rf.fit(Xtr, ytr)
    print(f"RF trained ({time.time() - t0:.0f}s)")

    # --- Linear SVM + Platt scaling fitted on the validation period
    svm = make_pipeline(StandardScaler(),
                        LinearSVC(C=1.0, class_weight="balanced", dual=False, max_iter=5000))
    svm.fit(Xtr, ytr)
    platt = LogisticRegression()
    platt.fit(svm.decision_function(Xva).reshape(-1, 1), yva, sample_weight=wva) \
        if yva.sum() >= 2 else platt.fit(np.array([[-1.0], [1.0]]), [0, 1])
    print(f"SVM trained ({time.time() - t0:.0f}s)")

    # choose how much weight the RF gets in the ensemble (validation PR-AUC; SVM always keeps >= 10%)
    scorer = Scorer(rf, svm, platt)
    pv_rf, pv_svm = scorer.parts(Xva)
    best_w, best_ap = 0.5, -1.0
    for w_rf in (0.5, 0.7, 0.8, 0.9):
        ap_ = average_precision_score(yva, w_rf * pv_rf + (1 - w_rf) * pv_svm, sample_weight=wva)
        print(f"  ensemble RF weight {w_rf:.1f}: validation PR-AUC {ap_:.4f}")
        if ap_ > best_ap:
            best_w, best_ap = w_rf, ap_
    scorer.w_rf = best_w
    print(f"Chosen RF weight: {best_w}")
    s_val, s_test = scorer.score(Xva), scorer.score(Xte)
    if args.threshold_mode == "budget":
        thresholds = budget_thresholds(s_val, wva, args.medium_rate, args.high_rate)
        how = f"budget: Medium = top {args.medium_rate:.0%}, High = top {args.high_rate:.0%} of logins (validation)"
    else:
        thresholds, how = pick_thresholds(s_val, yva, wva)
    print(f"\nThresholds: {thresholds}  <- {how}")

    metrics = {"data": data_info, "label": args.label, "thresholds": thresholds,
               "threshold_source": how, "train_neg_sample_rate": rtr, "rf_weight": best_w}
    metrics["validation"] = report("validation", yva, s_val, wva, thresholds)
    metrics["test"] = report("TEST (held-out future period)", yte, s_test, wte, thresholds)
    for name, s in [("RF only", scorer.parts(Xte)[0] * 100), ("SVM only", scorer.parts(Xte)[1] * 100)]:
        metrics.setdefault("test_ablation", {})[name] = float(
            average_precision_score(yte, s, sample_weight=wte))
        print(f"  {name:9s} test PR-AUC: {metrics['test_ablation'][name]:.4f}")
    imp = sorted(zip(FEATURES, rf.feature_importances_), key=lambda x: -x[1])
    metrics["rf_feature_importance"] = {k: float(v) for k, v in imp}
    print("\nTop RF features:", ", ".join(f"{k} {v:.2f}" for k, v in imp[:6]))

    joblib.dump(rf, os.path.join(args.out, "rf.joblib"), compress=3)
    joblib.dump(svm, os.path.join(args.out, "svm.joblib"), compress=3)
    joblib.dump(platt, os.path.join(args.out, "platt.joblib"))
    for fn, obj in [("thresholds.json", thresholds), ("ensemble.json", {"w_rf": best_w}), ("features.json", FEATURES),
                    ("freq_maps.json", freq), ("metrics.json", metrics)]:
        with open(os.path.join(args.out, fn), "w") as f:
            json.dump(obj, f, indent=2)
    print(f"\nSaved artifacts to {args.out}/  (total {time.time() - t0:.0f}s)")


if __name__ == "__main__":
    main()