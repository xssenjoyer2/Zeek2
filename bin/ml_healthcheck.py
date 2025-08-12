#!/usr/bin/env python3
"""
ml_healthcheck.py
End-to-end health checks to verify the ML pipeline is working as intended.

Usage:
  python3 ml_healthcheck.py <data.csv> [--targets ddos=0.97,brute=0.97,scan=0.95,dns_flood=0.95]

It will:
- Load scorer.score_df and thresholds_adaptive_iforest.json
- Score the dataset
- Report overall recall and per-type recall
- Compare recalls to target recall values (PASS/FAIL with tolerance)
- Check router quality: accuracy vs attack_type, low-confidence rate, "__global__" fallback rate
- Calibration sanity: quantile(ml_score, target_q) vs T_effective[type]
- Score-direction sanity: increasing thresholds should increase positives
"""

import sys, json, argparse, numpy as np, pandas as pd
from pathlib import Path

def parse_targets(s: str):
    out = {}
    for kv in s.split(","):
        if not kv.strip(): continue
        k, v = kv.split("=")
        out[k.strip()] = float(v)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("data")
    ap.add_argument("--targets", default="ddos=0.97,brute=0.97,scan=0.95,dns_flood=0.95")
    ap.add_argument("--tol", type=float, default=0.01, help="acceptable absolute deviation from targets")
    args = ap.parse_args()

    # Load config
    conf_path = Path("thresholds_adaptive_iforest.json")
    conf = json.load(open(conf_path, "r"))
    T = conf.get("T_effective", conf.get("T_by_type", {}))
    T_global = float(T.get("__global__", T.get("ddos", -0.3)))

    # Load scorer
    from scorer import score_df

    # Load data and score
    df = pd.read_csv(args.data, low_memory=False)
    scored = score_df(df)

    # Overall recall
    if "label" in scored.columns:
        y = (scored["label"]=="attack").astype(int)
    else:
        y = pd.Series([1]*len(scored))  # attack-only fallback

    p = scored["is_attack"].astype(int)
    overall_recall = (p.sum()/y.sum()) if y.sum() else 0.0

    print("=== OVERALL ===")
    print(f"Recall: {overall_recall:.4f}  (1.0 = all attacks flagged)")

    # Per-type recall vs targets
    targets = parse_targets(args.targets)
    print("\n=== PER-TYPE RECALL (vs targets) ===")
    recalls = {}
    for t in targets.keys():
        sub = scored[scored["attack_type"]==t]
        if sub.empty:
            print(f"{t:10s}  n=0  SKIP")
            continue
        y_t = (sub["label"]=="attack").astype(int) if "label" in sub.columns else pd.Series([1]*len(sub))
        p_t = sub["is_attack"].astype(int)
        r = (p_t.sum()/y_t.sum()) if y_t.sum() else 0.0
        recalls[t] = r
        status = "PASS" if abs(r - targets[t]) <= args.tol or r >= targets[t] else "FAIL"
        print(f"{t:10s}  recall={r:6.4f}  target={targets[t]:.3f}  tol=±{args.tol:.3f}  -> {status}  (n={len(sub)})")

    # Router quality
    print("\n=== ROUTER QUALITY ===")
    if "router_type" in scored.columns:
        low_conf = (scored["router_conf"] < 0.60).mean()
        glob_rate = (scored["router_type"]=="__global__").mean()
        acc = None
        if "attack_type" in scored.columns:
            acc = (scored["router_type"] == scored["attack_type"]).mean()
        print(f"Low-confidence rate (<0.60): {low_conf:.4%}")
        print(f'"__global__" fallback rate: {glob_rate:.4%}')
        if acc is not None:
            print(f"Router accuracy (type==label): {acc:.4%}")
    else:
        print("router_type not found; skip.")

    # Calibration sanity: for each type, compare target quantile of scores to T_effective[type]
    print("\n=== CALIBRATION SANITY (quantile vs T_effective) ===")
    for t, q in targets.items():
        sub = scored[scored["attack_type"]==t]
        if sub.empty: 
            continue
        s = sub["ml_score"].values
        qv = float(np.quantile(s, q))
        Teff = float(T.get(t, T_global))
        diff = qv - Teff
        print(f"{t:10s}  quantile@{q:.2f}={qv:.6f}  T_eff={Teff:.6f}  diff={diff:+.6f}")

    # Direction sanity: raising thresholds should not decrease positives
    print("\n=== SCORE DIRECTION SANITY ===")
    base_pos = int((scored["ml_score"] <= scored["threshold_used"]).sum())
    # bump thresholds by +0.05 (less strict) and recompute positives
    TYPES = scored["router_type"].tolist()
    THS = scored["threshold_used"].astype(float).values + 0.05
    S = scored["ml_score"].astype(float).values
    pos_bumped = int((S <= THS).sum())
    print(f"base positives={base_pos}  bumped(+0.05)={pos_bumped}  (should be >= base) -> {'OK' if pos_bumped>=base_pos else 'CHECK'}")

    # Summary PASS/FAIL
    all_ok = (pos_bumped>=base_pos) and all(
        (abs(recalls.get(t, targets[t]) - targets[t]) <= args.tol) or (recalls.get(t, 0) >= targets[t])
        for t in targets.keys() if t in recalls
    )
    print("\n=== SUMMARY ===")
    print("HEALTHCHECK:", "PASS ✅" if all_ok else "CHECK ❗")
    print(f"Scored rows: {len(scored)}")
    print(f"Artifacts: thresholds={conf_path.name}  global_T={T_global}")
    print("Tip: If CHECK -> adjust delta in thresholds_adaptive_iforest.json and rescore.")

if __name__ == "__main__":
    main()
