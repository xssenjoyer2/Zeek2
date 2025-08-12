import json, joblib, pandas as pd, numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from pathlib import Path

# ---- Artefaktlar
PIPE   = joblib.load("attackness_ocsvm.joblib")           # symlink IForest'ı gösterebilir
ROUTER = joblib.load("router_lr.joblib")                  # ML router (attack_type tahmini)

# ---- Eşik konfig (adaptive -> effective)
# thresholds_adaptive.json yoksa thresholds_adaptive_iforest.json'u oku
_thr_path_main = Path("thresholds_adaptive.json")
_thr_path_alt  = Path("thresholds_adaptive_iforest.json")
_thr_file = _thr_path_main if _thr_path_main.exists() else _thr_path_alt
CONF = json.load(open(_thr_file, "r", encoding="utf-8"))
THRMAP = CONF.get("T_effective", CONF)    # tip -> threshold map
GLOBAL_T = float(THRMAP.get("__global__", THRMAP.get("ddos", 0.0)))  # global fallback

NUM=["duration","orig_bytes","resp_bytes","orig_pkts","resp_pkts","orig_ip_bytes","resp_ip_bytes",
     "bytes_ratio","pkts_ratio","ip_bytes_ratio","log_bytes_ratio","log_pkts_ratio","log_ip_bytes_ratio",
     "hist_S","hist_A","hist_R","hist_F","syn_noack","syn_ack_ratio","rst_ratio",
     "id.resp_p","id.orig_p","is_wellknown_port","is_privileged_src_port","is_rejected","is_reset",
     "is_dns_udp_53","is_outbound","is_inbound"]
CAT=["proto","conn_state","service"]
META=["ts","uid","id.orig_h","id.resp_h","id.resp_p","proto","service","conn_state","attack_type","label"]

def _ensure(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    for c in NUM: df[c]=pd.to_numeric(df.get(c,0), errors="coerce").fillna(0.0)
    for c in CAT: df[c]=df.get(c,"-").astype(str)
    return df

def _router_types(df: pd.DataFrame):
    proba = ROUTER.predict_proba(df[NUM+CAT])
    classes = list(ROUTER.classes_)
    idx = np.argmax(proba, axis=1)
    top = np.array([classes[i] for i in idx])
    conf = proba[np.arange(len(df)), idx]
    # Düşük güven -> "__global__" eşiğine düş (DDOS bias kaçınma)
    low = conf < 0.60
    top[low] = "__global__"
    return top.tolist(), conf

def _model_scores(df: pd.DataFrame):
    # Hem IF pipeline'ı (ct+iforest), hem OCSVM pipeline/saf model için çalışır
    steps = getattr(PIPE, "named_steps", {}) or {}
    if "iforest" in steps and "ct" in steps:
        Z = steps["ct"].transform(df[NUM+CAT])
        return steps["iforest"].score_samples(Z)
    if hasattr(PIPE, "score_samples"):
        return PIPE.score_samples(df[NUM+CAT])
    if hasattr(PIPE, "decision_function"):
        return PIPE.decision_function(df[NUM+CAT])
    raise RuntimeError("Unknown model type: no score_samples/decision_function")

def score_df(df: pd.DataFrame) -> pd.DataFrame:
    df=_ensure(df)
    s = _model_scores(df)
    types, conf = _router_types(df)
    ths = np.array([float(THRMAP.get(t, GLOBAL_T)) for t in types], dtype=float)

    # FIX: Negatif daha anormal -> score <= threshold => attack
    preds = (s <= ths).astype(int)

    out = df[[c for c in META if c in df.columns]].copy()
    out["ml_score"]       = s
    out["router_type"]    = types
    out["router_conf"]    = conf
    out["threshold_used"] = ths
    out["is_attack"]      = preds
    return out

# CLI: python3 scorer.py in.csv out.csv
if __name__=="__main__":
    import sys
    if len(sys.argv) < 3:
        print("Usage: python3 scorer.py <in.csv> <out.csv>")
        raise SystemExit(1)
    inp=sys.argv[1]; out=sys.argv[2]
    df=pd.read_csv(inp, low_memory=False)
    score_df(df).to_csv(out, index=False)
    print("OK ->", out)
