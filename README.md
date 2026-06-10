# Familiar — Network Inventory & Rogue Device Watcher

A familiar knows the territory and notices strangers. This tool compares what
is *actually answering on the network* against the authorized inventory
(`inventory.csv` — your IP plan as code) and flags UNKNOWN devices, MOVED MACs,
and MISSING always-on hosts.

**RMF hooks:** CM-8 (system component inventory), and the rogue-device side of
SI-4. For a utility/OT context, "unauthorized device detection" is exactly the
concern in CISA guidance — the same check, run at home.

## Usage
```bash
cp inventory.example.csv inventory.csv     # edit to match your IP plan
python3 familiar.py --scan-file test/scan-with-rogue.txt   # offline test
sudo python3 familiar.py --subnets 10.10.10.0/24,10.10.20.0/24   # live (needs nmap; root for MACs)
```
Exit 0 = territory as expected; 1 = strangers present. Cron it hourly and
alert on nonzero. Every run appends to `familiar-log.md` (evidence trail).

## Demo moment
Plug any unauthorized device into the lab switch -> next sweep flags it
UNKNOWN with IP and MAC. Screenshot that for the portfolio.

## Honest scope
Ping sweeps miss devices that don't answer ICMP; ARP-based scanning
(`arp-scan`) per VLAN is the stronger live mode on L2 — roadmap. MAC data
requires scanning from the same L2 segment (or the switch's tables).
