#!/usr/bin/env python3
import json, os, numpy as np, pandas as pd

# ---------- yardımcılar ----------
def _bin_ts(ts: pd.Series, w: int) -> pd.Series:
    tsf = pd.to_numeric(ts, errors="coerce").fillna(0.0)
    return (tsf // w).astype(int) * w

def _pairkey(a, b):
    return a.astype(str) + "|" + b.astype(str)

def _numcol(df, name, default=0.0, int_cast=False):
    if name in df:
        s = pd.to_numeric(df[name], errors="coerce")
    else:
        s = pd.Series([default]*len(df), index=df.index, dtype=float)
    s = s.fillna(default)
    if int_cast:
        return s.astype(int)
    return s.astype(float)

def _strcol(df, name, default="-"):
    if name in df:
        return df[name].astype(str)
    return pd.Series([default]*len(df), index=df.index, dtype=object).astype(str)

def _load_json(rules_dir, name, default):
    p=os.path.join(rules_dir, f"{name}.json")
    try:
        with open(p,"r") as f: return json.load(f)
    except:
        return default

# ---------- ana fonksiyon ----------
def apply_rules_batch(df: pd.DataFrame, rules_dir: str) -> pd.DataFrame:
    df = df.copy()

    # Zorunlu/opsiyonel alanlar
    df["ts"]            = _numcol(df, "ts", 0.0)
    df["id.orig_h"]     = _strcol(df, "id.orig_h", "-")
    df["id.resp_h"]     = _strcol(df, "id.resp_h", "-")
    df["id.resp_p"]     = _numcol(df, "id.resp_p", 0, int_cast=True)
    df["proto"]         = _strcol(df, "proto", "-")
    df["service"]       = _strcol(df, "service", "-")
    df["conn_state"]    = _strcol(df, "conn_state", "-")
    df["syn_noack"]     = _numcol(df, "syn_noack", 0.0)
    df["orig_bytes"]    = _numcol(df, "orig_bytes", 0.0)
    df["resp_bytes"]    = _numcol(df, "resp_bytes", 0.0)
    df["orig_pkts"] = _numcol(df, "orig_pkts", 0, int_cast=True)
    df["resp_pkts"] = _numcol(df, "resp_pkts", 0, int_cast=True)
    df["duration"]  = _numcol(df, "duration", 0.0)   # yoksa 0; pencerede koruyacağız
    df["history"]   = _strcol(df, "history", "-")    # echo-like sezgisi için

    # ---------- SCAN kuralları ----------
    scan = _load_json(rules_dir, "scan", {
      "short_window_seconds": 10,
      "long_window_seconds": 300,
      "unique_dst_threshold_short": 15,
      "unique_dst_threshold_long": 60,
      "unique_port_threshold_short": 20,
      "unique_port_threshold_long": 80,
      "pair_threshold_short": 25,
      "pair_threshold_long": 120,
      "s0_ratio_threshold": 0.50,
      "syn_noack_threshold": 0.50,
      "victim_unique_src_threshold_short": 20,
      "victim_unique_src_threshold_long": 80,
      "victim_unique_pair_threshold_short": 40,
      "victim_unique_pair_threshold_long": 160,
      "burst_conn_threshold_short": 400
    })

    ws = int(scan["short_window_seconds"])
    wl = int(scan["long_window_seconds"])
    df["win_s"] = _bin_ts(df["ts"], ws)
    df["win_l"] = _bin_ts(df["ts"], wl)

    # Precompute pair keys (nunique transform için hızlı yol)
    df["_pair_rhp"] = _pairkey(df["id.resp_h"], df["id.resp_p"])   # resp host|port
    df["_pair_ohp"] = _pairkey(df["id.orig_h"], df["id.resp_p"])   # orig host|port

    # SOURCE (short)
    gS = df.groupby(["id.orig_h","win_s"], sort=False)
    s_unique_dst  = gS["id.resp_h"].transform("nunique")
    s_unique_port = gS["id.resp_p"].transform("nunique")
    s_rows        = gS["ts"].transform("size").clip(lower=1)
    s_s0r         = gS["conn_state"].transform(lambda s: (s=="S0").sum()) / s_rows
    s_synm        = gS["syn_noack"].transform("mean")
    s_pair_nuniq  = gS["_pair_rhp"].transform("nunique")

    # SOURCE (long)
    gL = df.groupby(["id.orig_h","win_l"], sort=False)
    l_unique_dst  = gL["id.resp_h"].transform("nunique")
    l_unique_port = gL["id.resp_p"].transform("nunique")
    l_pair_nuniq  = gL["_pair_rhp"].transform("nunique")

    # VICTIM (decoy/swarm)
    gvS = df.groupby(["id.resp_h","win_s"], sort=False)
    v_unique_src_s  = gvS["id.orig_h"].transform("nunique")
    v_unique_pair_s = gvS["_pair_ohp"].transform("nunique")

    gvL = df.groupby(["id.resp_h","win_l"], sort=False)
    v_unique_src_l  = gvL["id.orig_h"].transform("nunique")
    v_unique_pair_l = gvL["_pair_ohp"].transform("nunique")

    # BURST (src,dst kısa pencerede satır sayısı)
    gb = df.groupby(["id.orig_h","id.resp_h","win_s"], sort=False)
    burst = gb["ts"].transform("size")

    # Scan eşikleri
    th_dst_s  = int(scan["unique_dst_threshold_short"])
    th_dst_l  = int(scan["unique_dst_threshold_long"])
    th_port_s = int(scan["unique_port_threshold_short"])
    th_port_l = int(scan["unique_port_threshold_long"])
    th_pair_s = int(scan["pair_threshold_short"])
    th_pair_l = int(scan["pair_threshold_long"])
    th_s0     = float(scan["s0_ratio_threshold"])
    th_syn    = float(scan["syn_noack_threshold"])
    th_vsrc_s = int(scan["victim_unique_src_threshold_short"])
    th_vsrc_l = int(scan["victim_unique_src_threshold_long"])
    th_vpair_s= int(scan["victim_unique_pair_threshold_short"])
    th_vpair_l= int(scan["victim_unique_pair_threshold_long"])
    th_burst  = int(scan["burst_conn_threshold_short"])

    hits = {}
    hits["scan_h_short"]     = (s_unique_dst  >= th_dst_s)
    hits["scan_v_short"]     = (s_unique_port >= th_port_s)
    hits["scan_pair_short"]  = (s_pair_nuniq  >= th_pair_s)
    hits["scan_h_long"]      = (l_unique_dst  >= th_dst_l)
    hits["scan_v_long"]      = (l_unique_port >= th_port_l)
    hits["scan_pair_long"]   = (l_pair_nuniq  >= th_pair_l)
    hits["scan_s0_high"]     = (s_s0r         >= th_s0)
    hits["scan_syn_noack_high"] = (s_synm      >= th_syn)
    hits["scan_victim_src_short"]  = (v_unique_src_s  >= th_vsrc_s)
    hits["scan_victim_src_long"]   = (v_unique_src_l  >= th_vsrc_l)
    hits["scan_victim_pair_short"] = (v_unique_pair_s >= th_vpair_s)
    hits["scan_victim_pair_long"]  = (v_unique_pair_l >= th_vpair_l)
    hits["scan_burst_short"]       = (burst           >= th_burst)

    
    icmp_rule = _load_json(rules_dir, "icmp_flood", {
      "profile": "B", "version": "1.1.0",
      "short_window_seconds": 10, "long_window_seconds": 60,
      "src_total_threshold_short": 150, "src_total_threshold_long": 800,
      "pair_threshold_short": 100, "pair_threshold_long": 400,
      "src_unique_dst_threshold_short": 40, "src_unique_dst_threshold_long": 120,
      "victim_total_threshold_short": 300, "victim_unique_src_threshold_short": 25,
      "victim_total_threshold_long": 1200, "victim_unique_src_threshold_long": 80,
      "min_src_contrib_for_victim": 20,
      "pps_threshold_short": 500, "reply_ratio_max": 0.10,
      "enforce_echo_like": True, "src_burst_ratio_min": 3.0, "src_min_for_ratio": 40,
      "victim_src_contrib_pct": 0.03,
      "src_ip_whitelist": ["192.168.1.37"], "dst_ip_whitelist": [],
      "max_blocks_per_run": 50, "ttl_seconds": 600
    })

    # Pencereler
    wi_s = int(icmp_rule["short_window_seconds"])
    wi_l = int(icmp_rule["long_window_seconds"])
    df["icmp_win_s"] = _bin_ts(df["ts"], wi_s)
    df["icmp_win_l"] = _bin_ts(df["ts"], wi_l)

    # ICMP maskesi
    proto_l   = df["proto"].str.lower()
    service_l = df["service"].str.lower()
    is_icmp   = (proto_l == "icmp") | (service_l == "icmp")

    # Echo-like (opsiyonel)
    if bool(icmp_rule.get("enforce_echo_like", True)):
        echo_like = df["history"].str.contains("D", na=False) & (~df["history"].str.contains("d", na=False))
        is_icmp = is_icmp & echo_like

    # Whitelistler
    _src_wl = set(icmp_rule.get("src_ip_whitelist", []))
    _dst_wl = set(icmp_rule.get("dst_ip_whitelist", []))

    # Alt DF
    icdf = df[is_icmp].copy()
    ic = {}

    if len(icdf) > 0:
        # Gruplar
        g_s_src   = icdf.groupby(["id.orig_h","icmp_win_s"], sort=False)
        g_l_src   = icdf.groupby(["id.orig_h","icmp_win_l"], sort=False)
        g_s_pair  = icdf.groupby(["id.orig_h","id.resp_h","icmp_win_s"], sort=False)
        g_l_pair  = icdf.groupby(["id.orig_h","id.resp_h","icmp_win_l"], sort=False)
        g_s_vict  = icdf.groupby(["id.resp_h","icmp_win_s"], sort=False)
        g_l_vict  = icdf.groupby(["id.resp_h","icmp_win_l"], sort=False)
        g_s_contrib = icdf.groupby(["id.resp_h","id.orig_h","icmp_win_s"], sort=False)
        g_l_contrib = icdf.groupby(["id.resp_h","id.orig_h","icmp_win_l"], sort=False)

        # Sayımlar / metrikler
        s_src_cnt    = g_s_src["ts"].transform("size")
        l_src_cnt    = g_l_src["ts"].transform("size")
        s_pair_cnt   = g_s_pair["ts"].transform("size")
        l_pair_cnt   = g_l_pair["ts"].transform("size")
        s_unique_dst = g_s_src["id.resp_h"].transform("nunique")
        l_unique_dst = g_l_src["id.resp_h"].transform("nunique")

        v_rows_s = g_s_vict["ts"].transform("size")
        v_rows_l = g_l_vict["ts"].transform("size")
        v_usrc_s = g_s_vict["id.orig_h"].transform("nunique")
        v_usrc_l = g_l_vict["id.orig_h"].transform("nunique")

        contrib_s = g_s_contrib["ts"].transform("size")
        contrib_l = g_l_contrib["ts"].transform("size")

        # PPS + reply ratio (kısa pencere)
        sums_s   = g_s_src[["orig_pkts","resp_pkts","duration"]].transform("sum")
        s_orig_p = sums_s["orig_pkts"]
        s_resp_p = sums_s["resp_pkts"]
        s_dur    = sums_s["duration"].clip(lower=1.0)
        s_pps    = s_orig_p / s_dur
        s_rr     = (s_resp_p / s_orig_p.replace(0, np.nan)).fillna(0.0)

        # Eşikler
        th_s_src = int(icmp_rule["src_total_threshold_short"])
        th_l_src = int(icmp_rule["src_total_threshold_long"])
        th_s_pair= int(icmp_rule["pair_threshold_short"])
        th_l_pair= int(icmp_rule["pair_threshold_long"])
        th_uniq_s= int(icmp_rule["src_unique_dst_threshold_short"])
        th_uniq_l= int(icmp_rule["src_unique_dst_threshold_long"])

        th_v_rows_s = int(icmp_rule["victim_total_threshold_short"])
        th_v_usrc_s = int(icmp_rule["victim_unique_src_threshold_short"])
        th_v_rows_l = int(icmp_rule["victim_total_threshold_long"])
        th_v_usrc_l = int(icmp_rule["victim_unique_src_threshold_long"])
        base_min    = int(icmp_rule["min_src_contrib_for_victim"])
        pct_min     = float(icmp_rule.get("victim_src_contrib_pct", 0.03))

        th_pps = float(icmp_rule["pps_threshold_short"])
        rr_max = float(icmp_rule["reply_ratio_max"])

        # whitelist maskeleri
        ok_src = ~icdf["id.orig_h"].isin(_src_wl)
        ok_dst = ~icdf["id.resp_h"].isin(_dst_wl)

        # 1) Kaynak patlaması
        ic["icmp_src_burst_short"] = (s_src_cnt >= th_s_src) & ok_src
        ic["icmp_src_burst_long"]  = (l_src_cnt >= th_l_src) & ok_src

        # 2) PPS + düşük reply ratio
        ic["icmp_pps_excess"] = (s_pps >= th_pps) & (s_rr <= rr_max) & ok_src

        # 3) src→dst çift patlaması
        ic["icmp_pair_burst_short"] = (s_pair_cnt >= th_s_pair) & ok_src & ok_dst
        ic["icmp_pair_burst_long"]  = (l_pair_cnt >= th_l_pair) & ok_src & ok_dst

        # 4) src başına unique dst (sweep)
        ic["icmp_src_unique_dst_sweep_short"] = (s_unique_dst >= th_uniq_s) & ok_src
        ic["icmp_src_unique_dst_sweep_long"]  = (l_unique_dst >= th_uniq_l) & ok_src

        # 5) Victim (distributed) — dinamik min katkı
        dyn_min_s = np.maximum(base_min, (v_rows_s * pct_min).astype(int))
        dyn_min_l = np.maximum(base_min, (v_rows_l * pct_min).astype(int))
        ic["icmp_victim_distributed_short"] = (v_rows_s >= th_v_rows_s) & (v_usrc_s >= th_v_usrc_s) & (contrib_s >= dyn_min_s) & ok_src & ok_dst
        ic["icmp_victim_distributed_long"]  = (v_rows_l >= th_v_rows_l) & (v_usrc_l >= th_v_usrc_l) & (contrib_l >= dyn_min_l) & ok_src & ok_dst

        # 6) Low-and-slow: short/long oranı
        r_min = float(icmp_rule.get("src_burst_ratio_min", 3.0))
        r_cnt = int(icmp_rule.get("src_min_for_ratio", 40))
        ratio = (s_src_cnt / l_src_cnt.clip(lower=1)).fillna(0.0)
        ic["icmp_src_burst_ratio"] = (s_src_cnt >= r_cnt) & (ratio >= r_min) & ok_src

        # Row‑align
        for k in list(ic.keys()):
            ic[k] = ic[k].reindex(df.index, fill_value=False)
    else:
        ic = {k: pd.Series(False, index=df.index) for k in [
            "icmp_src_burst_short","icmp_src_burst_long","icmp_pps_excess",
            "icmp_pair_burst_short","icmp_pair_burst_long",
            "icmp_src_unique_dst_sweep_short","icmp_src_unique_dst_sweep_long",
            "icmp_victim_distributed_short","icmp_victim_distributed_long",
            "icmp_src_burst_ratio"
        ]}
    # ==================== END ICMP FLOOD ========================================

    # ---------- BRUTE kuralları ----------
    brute = _load_json(rules_dir, "brute", {
      "short_window_seconds": 60,
      "slow_window_seconds": 900,
      "per_src_attempt_threshold": 60,
      "per_srcdst_attempt_threshold": 20,
      "per_srcdstport_attempt_threshold": 10,
      "per_dst_multi_src_threshold": 30,
      "multi_port_threshold": 3,
      "multi_service_threshold": 2,
      "fail_ratio_threshold": 0.70,
      "syn_noack_mean_threshold": 0.35,
      "slow_attempt_threshold": 120,
      "success_break_threshold": 1,
      "src_unique_dst_cap_short": 5,
      "ports_focus": [21,22,23,25,110,143,389,445,465,587,993,995,1433,1521,3306,3389,5432,5900,6379,8080,8443,27017,5000,2222,9200,10000],
      "services_focus": ["ssh","ftp","telnet","smtp","imap","pop3","ldap","rdp","smb","vnc","http","ssl","https"],
      "exclude_ports": [53,123,1900],
      "fail_states": ["S0","RSTO","RSTR","REJ"],
      "success_states": ["SF","S1","ESTAB"],
      "require_focus_for_trigger": True,
      "off_focus_multipliers": { "attempts": 3.0, "fail_ratio": 1.5 }
    })

    wb = int(brute["short_window_seconds"])
    wl_b = int(brute["slow_window_seconds"])
    df["bwin_s"] = _bin_ts(df["ts"], wb)
    df["bwin_l"] = _bin_ts(df["ts"], wl_b)

    # Fokus / exclude maskeleri (Series)
    focus_port = df["id.resp_p"].isin(set(brute["ports_focus"]))
    focus_svc  = df["service"].isin(set(brute["services_focus"]))
    focus = (focus_port | focus_svc)
    not_excluded = ~df["id.resp_p"].isin(set(brute.get("exclude_ports", [])))

    # Başarı/başarısızlık maskeleri
    fail_states = set(brute["fail_states"])
    success_states = set(brute["success_states"])

    # Kaynak merkezli sayımlar (kısa pencere)
    gBS = df.groupby(["id.orig_h","bwin_s"], sort=False)
    src_rows_s     = gBS["ts"].transform("size").fillna(0).astype(int)
    src_fails_s    = gBS["conn_state"].transform(lambda s: s.isin(fail_states).sum())
    src_success_s  = gBS["conn_state"].transform(lambda s: s.isin(success_states).sum())
    src_fail_ratio = np.where(src_rows_s>0, src_fails_s/src_rows_s, 0.0)
    src_syn_mean   = gBS["syn_noack"].transform("mean").fillna(0.0)
    src_ports_s    = gBS["id.resp_p"].transform("nunique")
    src_svcs_s     = gBS["service"].transform("nunique")

    # Kaynak-hedef ve kaynak-hedef-port sayımları (kısa pencere)
    gBSD = df.groupby(["id.orig_h","id.resp_h","bwin_s"], sort=False)
    srcdst_rows_s = gBSD["ts"].transform("size").fillna(0).astype(int)
    gBSDP = df.groupby(["id.orig_h","id.resp_h","id.resp_p","bwin_s"], sort=False)
    srcdstport_rows_s = gBSDP["ts"].transform("size").fillna(0).astype(int)

    # Kurban (victim) tarafı: aynı hedefe çok kaynak (kısa pencere)
    gVD = df.groupby(["id.resp_h","bwin_s"], sort=False)
    dst_multi_src = gVD["id.orig_h"].transform("nunique")

    # Yavaş denemeler (uzun pencere, kaynak merkezli)
    gBL = df.groupby(["id.orig_h","bwin_l"], sort=False)
    src_rows_l     = gBL["ts"].transform("size").fillna(0).astype(int)
    src_fails_l    = gBL["conn_state"].transform(lambda x: x.isin(fail_states).sum()).fillna(0).astype(int)
    src_success_l  = gBL["conn_state"].transform(lambda x: x.isin(success_states).sum()).fillna(0).astype(int)
    src_fail_ratio_l = (src_fails_l / src_rows_l.where(src_rows_l>0, 1)).fillna(0.0)

    # Fokus/Exclude uygulama
    req_focus = bool(brute.get("require_focus_for_trigger", True))
    if req_focus:
        focus_mask = (focus & not_excluded)
    else:
        focus_mask = not_excluded

    # Fokus dışı çarpanlar
    m_attempts   = float(brute.get("off_focus_multipliers",{}).get("attempts", 1.0))
    m_failratio  = float(brute.get("off_focus_multipliers",{}).get("fail_ratio", 1.0))

    # Eşikler
    th_src      = int(brute["per_src_attempt_threshold"])
    th_srcdst   = int(brute["per_srcdst_attempt_threshold"])
    th_srcdstp  = int(brute["per_srcdstport_attempt_threshold"])
    th_dst_msrc = int(brute["per_dst_multi_src_threshold"])
    th_multi_p  = int(brute["multi_port_threshold"])
    th_multi_s  = int(brute["multi_service_threshold"])
    th_fail_r   = float(brute["fail_ratio_threshold"])
    th_syn_m    = float(brute["syn_noack_mean_threshold"])
    th_slow     = int(brute["slow_attempt_threshold"])
    th_succ_brk = int(brute["success_break_threshold"])
    dst_cap     = int(brute.get("src_unique_dst_cap_short", 5))

    # Fokus dışı ise eşikleri yükselt (Series)
    eff_th_src     = pd.Series(np.where(focus_mask, th_src,     int(th_src*m_attempts)), index=df.index)
    eff_th_srcdst  = pd.Series(np.where(focus_mask, th_srcdst,  int(th_srcdst*m_attempts)), index=df.index)
    eff_th_srcdstp = pd.Series(np.where(focus_mask, th_srcdstp, int(th_srcdstp*m_attempts)), index=df.index)
    eff_th_fail_r  = pd.Series(np.where(focus_mask, th_fail_r,  th_fail_r*m_failratio), index=df.index)

    # dst-cap maskesi (scan benzeri davranışı brute'tan ayırmak için)
    dst_cap_mask = (s_unique_dst <= dst_cap)

    # Brute tetikleri
    bh = {}
    bh["brute_src_burst_s"]        = (src_rows_s        >= eff_th_src)
    bh["brute_srcdst_burst_s"]     = (srcdst_rows_s     >= eff_th_srcdst)
    bh["brute_srcdstport_burst_s"] = (srcdstport_rows_s >= eff_th_srcdstp) & dst_cap_mask
    bh["brute_fail_ratio_high"]    = (src_fail_ratio    >= eff_th_fail_r)
    bh["brute_syn_noack_high"]     = (src_syn_mean      >= th_syn_m)
    bh["brute_multi_port"]         = (src_ports_s       >= th_multi_p) & dst_cap_mask
    bh["brute_multi_service"]      = (src_svcs_s        >= th_multi_s) & dst_cap_mask
    bh["brute_victim_multi_src"]   = (dst_multi_src     >= th_dst_msrc)
    # slow: uzun pencerede deneme sayısı yüksek VE başarısızlık oranı da yüksek olmalı
    bh["brute_slow_attempts"]      = ((src_rows_l >= th_slow) & (src_fail_ratio_l >= eff_th_fail_r))

    # Başarı olursa kır (yanlış pozitif azaltma)
    bh_break = (src_success_s >= th_succ_brk)
    for k in list(bh.keys()):
        bh[k] = (bh[k]) & (~bh_break)

    # Odak kapısı: brute tetiklerini focus'a bağla
    for _k in list(bh.keys()):
        bh[_k] = bh[_k] & focus_mask

    # Brute yalnızca TCP'de anlamlıdır
    tcp_mask = (df["proto"].str.lower() == "tcp")
    for _k in list(bh.keys()):
        bh[_k] = bh[_k] & tcp_mask
    # ---------- DDoS kuralları (victim-centric; short+long, UDP port-based multipliers) ----------
    # ---------- DNS FLOOD kuralları (victim-centric, UDP/53 odak) ----------
    dns = _load_json(rules_dir, "dns", {
      "profile": "B", "version": "1.0.0",
      "short_window_seconds": 10, "long_window_seconds": 300,
      "require_focus": True, "udp_only": True,
      "victim_rows_threshold_short": 300,
      "victim_unique_src_threshold_short": 35,
      "victim_rows_threshold_long": 1800,
      "victim_unique_src_threshold_long": 140,
      "min_unique_src_for_rows_long": 60,
      "enable_udp_bytes_ratio": False,
      "udp_bytes_ratio_threshold": 6.0,
      "udp_min_rows_for_ratio": 80,
      "focus_ports": [53],
      "exclude_ports": [],
      "proto_scope": ["udp"]
    })

    nds = int(dns["short_window_seconds"])
    ndl = int(dns["long_window_seconds"])
    df["dns_win_s"] = _bin_ts(df["ts"], nds)
    df["dns_win_l"] = _bin_ts(df["ts"], ndl)

    gDNSs = df.groupby(["id.resp_h","dns_win_s"], sort=False)
    n_rows_S = gDNSs["ts"].transform("size").fillna(0).astype(int)
    n_usrc_S = gDNSs["id.orig_h"].transform("nunique")

    gDNSl = df.groupby(["id.resp_h","dns_win_l"], sort=False)
    n_rows_L = gDNSl["ts"].transform("size").fillna(0).astype(int)
    n_usrc_L = gDNSl["id.orig_h"].transform("nunique")

    n_ob_S = gDNSs["orig_bytes"].transform("sum").fillna(0.0).astype(float)
    n_rb_S = gDNSs["resp_bytes"].transform("sum").fillna(0.0).astype(float)
    n_ratio_S = pd.Series(
        np.where(n_ob_S > 0, n_rb_S / np.maximum(n_ob_S, 1.0), 0.0),
        index=df.index
    )

    dns_proto_scope = set(x.lower() for x in dns.get("proto_scope", ["udp"]))
    ms_proto   = df["proto"].str.lower().isin(dns_proto_scope)
    ms_udp     = (df["proto"].str.lower()=="udp")
    focus_ports= set(dns.get("focus_ports", [53]))
    ms_focus   = df["id.resp_p"].isin(focus_ports)
    ms_exclude = df["id.resp_p"].isin(set(dns.get("exclude_ports", [])))

    if bool(dns.get("udp_only", True)):
        ms_proto = ms_proto & ms_udp
    if bool(dns.get("require_focus", True)):
        ms_focus_gate = ms_focus
    else:
        ms_focus_gate = ~ms_exclude

    th_rows_S  = int(dns["victim_rows_threshold_short"])
    th_usrc_S  = int(dns["victim_unique_src_threshold_short"])
    th_rows_L  = int(dns["victim_rows_threshold_long"])
    th_usrc_L  = int(dns["victim_unique_src_threshold_long"])
    min_usrc_L = int(dns.get("min_unique_src_for_rows_long", 60))

    en_ratio   = bool(dns.get("enable_udp_bytes_ratio", False))
    th_ratio   = float(dns.get("udp_bytes_ratio_threshold", 6.0))
    th_rows_R  = int(dns.get("udp_min_rows_for_ratio", 80))

    dn = {}
    dn["dns_victim_rows_burst"]        = (n_rows_S >= th_rows_S)
    dn["dns_victim_src_surge"]         = (n_usrc_S >= th_usrc_S)
    dn["dns_victim_rows_burst_long"]   = ((n_rows_L >= th_rows_L) & (n_usrc_L >= min_usrc_L))
    dn["dns_victim_src_surge_long"]    = (n_usrc_L >= th_usrc_L)

    if en_ratio:
        dn["dns_udp_bytes_ratio_high"] = (ms_udp & (n_rows_S >= th_rows_R) & (n_ratio_S >= th_ratio))

    for _k in list(dn.keys()):
        dn[_k] = dn[_k] & ms_proto & (~ms_exclude) & ms_focus_gate

    ddos = _load_json(rules_dir, "ddos", {
      "short_window_seconds": 10,
      "long_window_seconds": 300,

      "victim_unique_src_threshold_short": 120,
      "victim_rows_threshold_short": 2000,
      "victim_pairs_threshold_short": 1200,

      "victim_unique_src_threshold_long": 600,
      "victim_rows_threshold_long": 6000,
      "victim_pairs_threshold_long": 2400,

      "s0_ratio_threshold": 0.40,
      "syn_noack_mean_threshold": 0.35,

      "udp_amplification_ports": [53,123,1900,161,389,11211,111,69,137,17,19,3702,520,5353],
      "udp_amplification_multiplier": 0.5,
      "udp_amplification_multipliers": {},

      "tcp_focus_ports":   [80,443,8080,8443,81,8000,8081],
      "udp_focus_ports":   [53,123,1900,161,389,11211,111,69,137,17,19,3702,520,5353],

      "exclude_ports": [22,3389],
      "proto_scope": ["tcp","udp"],

      "require_victim_focus": True
    })

    wd_s = int(ddos["short_window_seconds"])
    wd_l = int(ddos["long_window_seconds"])
    df["dwin_s"] = _bin_ts(df["ts"], wd_s)
    df["dwin_l"] = _bin_ts(df["ts"], wd_l)

    # Short window (10s)
    gVS = df.groupby(["id.resp_h","dwin_s"], sort=False)
    v_unique_src_S = gVS["id.orig_h"].transform("nunique")
    v_rows_S       = gVS["ts"].transform("size").fillna(0).astype(int)
    v_pairs_S      = gVS["_pair_ohp"].transform("nunique")

    v_orig_bytes_S = gVS["orig_bytes"].transform("sum").fillna(0.0).astype(float)
    v_resp_bytes_S = gVS["resp_bytes"].transform("sum").fillna(0.0).astype(float)
    v_bytes_ratio_S = pd.Series(
    np.where(v_orig_bytes_S > 0, v_resp_bytes_S/np.maximum(v_orig_bytes_S,1.0), 0.0),
    index=df.index
)
   # Long window (e.g., 300s)
    gVL = df.groupby(["id.resp_h","dwin_l"], sort=False)
    v_unique_src_L = gVL["id.orig_h"].transform("nunique")
    v_rows_L       = gVL["ts"].transform("size").fillna(0).astype(int)
    v_pairs_L      = gVL["_pair_ohp"].transform("nunique")
# victim tarafı kalite sinyalleri (kısa pencerede)
    fail_states_set = set(brute.get("fail_states", ["S0","RSTO","RSTR","REJ"]))
    v_s0_ratio_S = gVS["conn_state"].transform(lambda s: s.isin(fail_states_set).sum()) / v_rows_S.clip(lower=1)
    v_syn_mean_S = gVS["syn_noack"].transform("mean").fillna(0.0)
    v_s0_ratio_L = gVL["conn_state"].transform(lambda s: s.isin(fail_states_set).sum()) / v_rows_L.clip(lower=1)
    v_syn_mean_L = gVL["syn_noack"].transform("mean").fillna(0.0)

    # Proto + exclude + fokus
    proto_scope = set(x.lower() for x in ddos.get("proto_scope", ["tcp","udp"]))
    is_proto = df["proto"].str.lower().isin(proto_scope)
    ex_ports = set(ddos.get("exclude_ports", []))
    not_excluded_ddos = ~df["id.resp_p"].isin(ex_ports)

    tcp_focus = set(ddos.get("tcp_focus_ports", []))
    udp_focus = set(ddos.get("udp_focus_ports", []))
    is_tcp_focus = (df["proto"].str.lower()=="tcp") & df["id.resp_p"].isin(tcp_focus)
    is_udp_focus = (df["proto"].str.lower()=="udp") & df["id.resp_p"].isin(udp_focus)
    victim_focus = is_tcp_focus | is_udp_focus
    req_victim_focus = bool(ddos.get("require_victim_focus", True))
    victim_gate = victim_focus if req_victim_focus else (~df["id.resp_p"].isin(ex_ports))

    # UDP amplification multipliers (port map + global fallback)
    udp_ports = set(ddos.get("udp_amplification_ports", []))
    is_udp = (df["proto"].str.lower()=="udp")
    udp_map = ddos.get("udp_amplification_multipliers", {})
    global_mult = float(ddos.get("udp_amplification_multiplier", 1.0))
    # satır bazında multiplier: varsa port-özel, yoksa global
    _p = df["id.resp_p"].astype(str)
    amp_mult_row = _p.map(lambda x: float(udp_map.get(x, global_mult)))


    # Port-bazlı multiplier seçimi (yoksa global)
    port_mult_series = df["id.resp_p"].astype(str).map(lambda p: float(udp_map.get(p, global_mult)))
    is_udp_amp = is_udp & df["id.resp_p"].isin(udp_ports)

    # Eşikler
    th_vsrc_S   = int(ddos["victim_unique_src_threshold_short"])
    th_vrows_S  = int(ddos["victim_rows_threshold_short"])
    th_vpair_S  = int(ddos["victim_pairs_threshold_short"])

    th_vsrc_L   = int(ddos["victim_unique_src_threshold_long"])
    th_vrows_L  = int(ddos["victim_rows_threshold_long"])
    th_vpair_L  = int(ddos["victim_pairs_threshold_long"])


    min_src_rows_S = int(ddos.get("min_unique_src_for_rows_short", 20))
    th_udp_ratio = float(ddos.get("udp_bytes_ratio_threshold", 8.0))
    th_udp_rows  = int(ddos.get("udp_min_rows_for_ratio", 50))
    is_udp = (df["proto"].str.lower() == "udp")
    
    min_src_rows_L = int(ddos.get("min_unique_src_for_rows_long", 120))
    th_s0       = float(ddos["s0_ratio_threshold"])
    th_syn      = float(ddos["syn_noack_mean_threshold"])

    # UDP’de eşik indirimi (port-bazlı multiplier ile)
    eff_vsrc_S  = pd.Series(np.where(is_udp_amp, th_vsrc_S  * port_mult_series, th_vsrc_S),  index=df.index)
    eff_vrows_S = pd.Series(np.where(is_udp_amp, th_vrows_S * port_mult_series, th_vrows_S), index=df.index)
    eff_vpair_S = pd.Series(np.where(is_udp_amp, th_vpair_S * port_mult_series, th_vpair_S), index=df.index)

    eff_vsrc_L  = pd.Series(np.where(is_udp_amp, th_vsrc_L  * port_mult_series, th_vsrc_L),  index=df.index)
    eff_vrows_L = pd.Series(np.where(is_udp_amp, th_vrows_L * port_mult_series, th_vrows_L), index=df.index)
    eff_vpair_L = pd.Series(np.where(is_udp_amp, th_vpair_L * port_mult_series, th_vpair_L), index=df.index)

    dh = {}
    # Short window tetikleri
    dh["ddos_victim_src_surge"]   = (v_unique_src_S >= eff_vsrc_S)
    dh["ddos_victim_rows_burst"]  = (v_rows_S      >= eff_vrows_S)
    dh["ddos_victim_pair_surge"]  = (v_pairs_S     >= eff_vpair_S)
    dh["ddos_s0_high"]            = (v_s0_ratio_S  >= th_s0)
    dh["ddos_syn_noack_high"]     = (v_syn_mean_S  >= th_syn)
        
    is_udp = (df["proto"].str.lower()=="udp")
    en_udp_ratio = bool(ddos.get("enable_udp_bytes_ratio", True))
    if en_udp_ratio:
        dh["ddos_udp_amp_bytes_ratio_high"] = (
            (df["proto"].str.lower()=="udp")
            & (v_rows_S >= th_udp_rows)
            & (v_bytes_ratio_S >= th_udp_ratio)
        )
# Long window tetikleri
    dh["ddos_victim_src_surge_long"]  = (v_unique_src_L >= eff_vsrc_L)
    dh["ddos_victim_rows_burst_long"] = ((v_rows_L >= eff_vrows_L) & (v_unique_src_L >= min_src_rows_L))
    dh["ddos_victim_pair_surge_long"] = (v_pairs_L     >= eff_vpair_L)

    # Maske uygula (proto + exclude + fokus)
    for _k in list(dh.keys()):
        dh[_k] = dh[_k] & is_proto & not_excluded_ddos & victim_gate


    # ---------- rule_hits / rule_block birleşimi ----------
    keys_scan  = list(hits.keys())
    keys_brute = list(bh.keys())
    keys_ddos  = list(dh.keys())
    keys_dns  = list(dn.keys())
    keys_icmp  = list(ic.keys()) 

    hits_json=[]; rule_block=np.zeros(len(df), dtype=int)
    for i in range(len(df)):
        rh={}
        # scan
        for k in keys_scan:
            if bool(hits[k].iat[i]): rh[k]=1
        # brute
        for k in keys_brute:
            if bool(bh[k].iat[i]): rh[k]=1
        # ddos
        for k in keys_ddos:
            if bool(dh[k].iat[i]): rh[k]=1
        # dns
        for k in keys_dns:
            if bool(dn[k].iat[i]): rh[k]=1
        for k in keys_icmp:
            if bool(ic[k].iat[i]): rh[k]=1

        # Tie-breaker: web (80/443,http/ssl/https) + güçlü scan → bazı brute anahtarlarını sustur
        flags = ["scan_h_short","scan_h_long","scan_v_short","scan_v_long","scan_pair_short","scan_pair_long","scan_burst_short"]
        strong_scan = sum(int(rh.get(k,0)) for k in flags) >= 3
        web_mask = (rh.get("scan_h_short") or rh.get("scan_h_long") or rh.get("scan_v_short") or rh.get("scan_v_long")) and (df["id.resp_p"].iat[i] in (80,443) or df["service"].iat[i] in ("http","ssl","https"))
        if strong_scan and web_mask:
            for _k in ["brute_src_burst_s","brute_srcdst_burst_s","brute_srcdstport_burst_s",
                       "brute_multi_port","brute_multi_service"]:
                if _k in rh:
                    del rh[_k]

        if rh:
            rule_block[i]=1
            hits_json.append(json.dumps(rh, separators=(",",":")))
        else:
            hits_json.append("{}")

    df["rule_hits"]=hits_json
    df["rule_block"]=rule_block
    return df

if __name__=="__main__":
    import sys
    if len(sys.argv) < 3:
        print("Usage: python3 rules_engine.py <in.csv> <rules_dir>")
        sys.exit(1)
    in_csv=sys.argv[1]; rules_dir=sys.argv[2]
    df=pd.read_csv(in_csv, low_memory=False)
    out=apply_rules_batch(df, rules_dir)
    out.to_csv("rules_only_scored.csv", index=False)
    print("OK -> rules_only_scored.csv")
