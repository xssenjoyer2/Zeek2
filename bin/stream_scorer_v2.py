#!/usr/bin/env python3
import os, sys, json, numpy as np, pandas as pd
from scorer import score_df
from rules_engine import apply_rules_batch

def load_policy(path="policy.json"):
    return json.load(open(path)) if os.path.exists(path) else {}

def decide(ml: pd.DataFrame, pol) -> pd.DataFrame:
    # ---- policy knobs ----
    MINC = pol.get("block_min_conf", {"ddos":0.70,"brute":0.70,"scan":0.80,"dns_flood":0.80})
    WL_SRC = set(pol.get("whitelist_src", []))
    EPS = float(pol.get("borderline_eps", 0.02))
    EPS_MAP = pol.get("borderline_eps_per_type", None)  # e.g. {"ddos":0.015,"brute":0.015,"scan":0.03,"dns_flood":0.03}
    FALLBACK_ON_ALERT = bool(pol.get("fallback_on_alert", True))  # alert'te de rule'a bak?
    WHITELIST_OVERRIDES = bool(pol.get("whitelist_override_final", True))  # whitelist finali ezsin mi?

    out = ml.copy()

    # ---- fields ----
    is_attack = out["is_attack"].astype(int).values
    rtype = out["router_type"].astype(str).fillna("__global__").values
    rconf = pd.to_numeric(out["router_conf"], errors="coerce").fillna(0.0).values
    src   = out.get("id.orig_h", pd.Series([""]*len(out))).astype(str).values
    score = pd.to_numeric(out["ml_score"], errors="coerce").fillna(0.0).values
    thr   = pd.to_numeric(out["threshold_used"], errors="coerce").fillna(0.0).values
    hits  = out.get("rule_hits", pd.Series(['{}']*len(out))).astype(str).values
    rule_block = out.get("rule_block", pd.Series([0]*len(out))).astype(int).values

    # ---- whitelist mask ----
    wl_mask = np.isin(src, list(WL_SRC))

    # ---- ML decision ----
    thr_conf = pd.Series(rtype).map(MINC).fillna(0.75).values
    ml_dec = np.where(is_attack==0, "allow",
              np.where(rconf >= thr_conf, "block", "alert"))

    # per-type borderline eps (T - score < eps => alert)
    if EPS_MAP:
        local_eps = pd.Series(rtype).map(EPS_MAP).fillna(EPS).values
    else:
        local_eps = np.full(len(rtype), EPS, dtype=float)
    margin = thr - score
    ml_dec = np.where((is_attack==1) & (ml_dec=="block") & (margin < local_eps), "alert", ml_dec)

    # low-conf router fallback -> alert
    ml_dec = np.where((is_attack==1) & (pd.Series(rtype)=="__global__").values, "alert", ml_dec)

    out["ml_decision"] = ml_dec

    # ---- ML-first + rule-fallback ----
    need_fallback = (ml_dec != "block") if FALLBACK_ON_ALERT else (ml_dec == "allow")
    fallback_hit = (rule_block==1) & need_fallback

    final = np.where(wl_mask & WHITELIST_OVERRIDES, "allow",
             np.where(ml_dec=="block", "block",
             np.where(fallback_hit, "block", ml_dec)))

    out["decision"] = final

    # ---- why + decision_source ----
    why=[]; source=[]
    for i, (d,md,fb,rb,sc,th,rt,rc,h,wl) in enumerate(zip(final, ml_dec, need_fallback, rule_block, score, thr, rtype, rconf, hits, wl_mask)):
        if wl and d=="allow" and WHITELIST_OVERRIDES:
            why.append("whitelist"); source.append("whitelist")
        elif md=="block" and d=="block":
            why.append(f"ml:block score={sc:.4f} T={th:.4f} type={rt} conf={rc:.2f}"); source.append("ml")
        elif fb and rb==1 and d=="block":
            why.append(f"rule:fallback_after_ml hits={h}"); source.append("rule_fallback")
        elif d=="alert" and rt=="__global__":
            why.append("ml:global_fallback"); source.append("ml_alert")
        elif d=="alert":
            why.append(f"ml:borderline_or_lowconf score={sc:.4f} T={th:.4f} type={rt} conf={rc:.2f}"); source.append("ml_alert")
        else:
            why.append("ml:allow"); source.append("ml_allow")
    out["why"]=why
    out["decision_source"]=source

    # ---- tags ----
    out["malicious"]  = (out["decision"]=="block").astype(int)
    out["suspicious"] = (out["decision"]=="alert").astype(int)
    return out

if __name__=="__main__":
    import argparse
    ap=argparse.ArgumentParser()
    ap.add_argument("in_csv")
    ap.add_argument("out_csv")
    ap.add_argument("--rules-dir", default="rules")
    args=ap.parse_args()

    if not os.path.exists(args.in_csv):
        print(f"Input not found: {args.in_csv}")
        sys.exit(1)

    feats = pd.read_csv(args.in_csv, low_memory=False)
    if feats.empty:
        print("Input empty; nothing to do.")
        sys.exit(0)

    pol = load_policy()
    ml = score_df(feats)                       # ML scores
    ruled = apply_rules_batch(ml, args.rules_dir)  # rules → rule_hits/rule_block
    res = decide(ruled, pol)                   # merge policy
    res.to_csv(args.out_csv, index=False)
    print("OK ->", args.out_csv)

    # ---- ops summary + blocklist ----
    vc = res["decision"].value_counts().to_dict()
    by_t = res[res["decision"]=="block"]["router_type"].value_counts().to_dict()
    print("Decisions:", vc)
    print("Blocks by type:", by_t)

    # blocklist (uniq valid-looking, skip '-')
    bl = res[res["decision"]=="block"]["id.orig_h"].dropna().astype(str).tolist()
    bl = [ip for ip in dict.fromkeys(bl) if ip and ip!="-"]
    with open("blocklist.txt","w") as f:
        f.write("\n".join(bl))
    print("Wrote blocklist.txt:", len(bl))
