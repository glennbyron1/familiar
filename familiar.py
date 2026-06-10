#!/usr/bin/env python3
"""Familiar - knows the territory, notices strangers. (CM-8 + rogue detection)

Compares what's ACTUALLY on the network against the authorized inventory
(inventory.csv = your IP plan as code) and flags:
  UNKNOWN   - device seen on the network that isn't in the inventory
  MISSING   - inventoried always-on device that didn't answer (info only)
  MOVED     - known MAC answering from an unexpected IP

Modes:
  --scan-file results.txt   offline mode: parse a saved scan (testable anywhere)
  --subnets 10.10.10.0/24,10.10.20.0/24   live mode: nmap ping sweep (needs nmap, run as root for MACs)

Inventory format (inventory.csv):
  ip,mac,name,vlan,always_on
  10.10.20.10,AA:BB:CC:DD:EE:01,dc01,20,yes

Scan-file format: one device per line, "IP MAC" (MAC optional):
  10.10.20.10 AA:BB:CC:DD:EE:01

Exit 0 = territory as expected, 1 = strangers present (cron+alert friendly).
"""
from __future__ import annotations
import argparse
import csv
import os
import re
import subprocess
import sys
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))


def load_inventory(path: str):
    if not os.path.exists(path):
        sys.exit(f"[familiar] No inventory at {path} - copy inventory.example.csv")
    by_ip, by_mac = {}, {}
    with open(path) as fh:
        for row in csv.DictReader(fh):
            row = {k.strip(): (v or "").strip() for k, v in row.items()}
            by_ip[row["ip"]] = row
            if row.get("mac"):
                by_mac[row["mac"].upper()] = row
    return by_ip, by_mac


def parse_scan_lines(lines):
    """Yield (ip, mac_or_empty) from 'IP [MAC]' lines."""
    for line in lines:
        line = line.strip()
        m = re.match(r"(\d{1,3}(?:\.\d{1,3}){3})\s*([0-9A-Fa-f:]{17})?", line)
        if m:
            yield m.group(1), (m.group(2) or "").upper()


def live_scan(subnets: str):
    """nmap ping sweep; MACs require root. Returns list of (ip, mac)."""
    found = []
    for net in subnets.split(","):
        out = subprocess.run(["nmap", "-sn", "-n", net.strip()],
                             capture_output=True, text=True).stdout
        ip = None
        for line in out.splitlines():
            m = re.search(r"Nmap scan report for (\S+)", line)
            if m:
                ip = m.group(1)
                found.append([ip, ""])
            m = re.search(r"MAC Address: ([0-9A-F:]{17})", line, re.I)
            if m and found:
                found[-1][1] = m.group(1).upper()
    return [tuple(x) for x in found]


def main() -> None:
    ap = argparse.ArgumentParser(description="Familiar - rogue device watcher")
    ap.add_argument("--inventory", default=os.path.join(HERE, "inventory.csv"))
    ap.add_argument("--scan-file", help="offline: parse a saved scan instead")
    ap.add_argument("--subnets", help="live: comma-separated CIDRs for nmap")
    ap.add_argument("--log", default=os.path.join(HERE, "familiar-log.md"))
    args = ap.parse_args()

    by_ip, by_mac = load_inventory(args.inventory)

    if args.scan_file:
        with open(args.scan_file) as fh:
            seen = list(parse_scan_lines(fh))
    elif args.subnets:
        seen = live_scan(args.subnets)
    else:
        sys.exit("[familiar] Need --scan-file (test) or --subnets (live).")

    unknown, moved = [], []
    seen_ips = set()
    for ip, mac in seen:
        seen_ips.add(ip)
        if ip in by_ip:
            inv_mac = by_ip[ip].get("mac", "").upper()
            if mac and inv_mac and mac != inv_mac:
                moved.append((ip, mac, f"expected {inv_mac} ({by_ip[ip]['name']})"))
        elif mac and mac in by_mac:
            moved.append((ip, mac, f"{by_mac[mac]['name']} expected at {by_mac[mac]['ip']}"))
        else:
            unknown.append((ip, mac or "?"))

    missing = [r for ip, r in by_ip.items()
               if r.get("always_on", "").lower() == "yes" and ip not in seen_ips]

    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    status = "ALERT" if (unknown or moved) else "OK"
    if not os.path.exists(args.log):
        with open(args.log, "w") as fh:
            fh.write("# Familiar Log\n\n| Time | Status | Detail |\n|---|---|---|\n")
    with open(args.log, "a") as fh:
        fh.write(f"| {stamp} | {status} | {len(unknown)} unknown, "
                 f"{len(moved)} moved, {len(missing)} missing |\n")

    print(f"[familiar] {len(seen)} device(s) seen, {len(by_ip)} inventoried.")
    for ip, mac in unknown:
        print(f"  UNKNOWN  {ip}  {mac}  <- stranger on the network")
    for ip, mac, why in moved:
        print(f"  MOVED    {ip}  {mac}  ({why})")
    for r in missing:
        print(f"  MISSING  {r['ip']}  {r['name']} (always-on, no answer)")

    if unknown or moved:
        sys.exit(1)
    print("[familiar] Territory as expected.")


if __name__ == "__main__":
    main()
