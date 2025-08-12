#!/usr/bin/env python3
import argparse, ipaddress, subprocess, sys, pandas as pd

def valid_ip(x):
    try: ipaddress.ip_address(str(x)); return True
    except: return False

def run(cmd, apply=False):
    if apply:
        try: subprocess.check_call(cmd, shell=True)
        except subprocess.CalledProcessError as e:
            print(f"[WARN] {e}", file=sys.stderr)
    else:
        print(cmd)

def main():
    ap=argparse.ArgumentParser(description="Apply or print block actions from scored CSV")
    ap.add_argument("scored_csv")
    ap.add_argument("--apply", action="store_true", help="actually run nft commands")
    ap.add_argument("--ttl", type=int, default=900, help="seconds for block timeout (default 900)")
    args=ap.parse_args()

    df=pd.read_csv(args.scored_csv, low_memory=False)
    blocks=df[df["decision"]=="block"].copy()
    if blocks.empty:
        print("No blocks."); return

    ips=[ip for ip in blocks["id.orig_h"].astype(str).unique() if valid_ip(ip)]
    print(f"Blocks (unique src): {len(ips)}")

    run("nft add table inet filter", args.apply)
    run("nft add set inet filter blacklist4 { type ipv4_addr; flags timeout; }", args.apply)
    run("nft add set inet filter blacklist6 { type ipv6_addr; flags timeout; }", args.apply)
    run("nft insert rule inet filter input ip saddr @blacklist4 drop", args.apply)
    run("nft insert rule inet filter input ip6 saddr @blacklist6 drop", args.apply)

    for ip in ips:
        try:
            ipaddress.IPv4Address(ip)
            run(f'nft add element inet filter blacklist4 {{ {ip} timeout {args.ttl}s }}', args.apply)
        except ipaddress.AddressValueError:
            run(f'nft add element inet filter blacklist6 {{ {ip} timeout {args.ttl}s }}', args.apply)

if __name__=="__main__":
    main()
