#!/usr/bin/env python3
"""
regression_test.py — feed identical synthetic tcpdump lines to network_extractor.py (v1)
and network_extractor_v2.py in every capture mode, then compare the CSV output
column by column.

Usage:  python3 regression_test.py network_extractor.py network_extractor_v2.py
No root, tcpdump or network needed: each extractor is imported, its FEATURES_DIR is
redirected to a temp folder, and lines are passed straight to parse_tcpdump_line().
"""
import csv, glob, importlib.util, json, os, subprocess, sys, tempfile

PI = "192.168.1.215"
T0 = 1712000000.0          # fixed old epoch -> every flow counts as expired at save time
_t = [T0]
def ts():
    _t[0] += 0.000731
    return "%.6f" % _t[0]

def tcp(src, sport, dst, dport, flags, length=0):
    return f"{ts()} IP {src}.{sport} > {dst}.{dport}: Flags [{flags}], seq 1, ack 1, win 502, length {length}"
def udp(src, sport, dst, dport, length=0):
    return f"{ts()} IP {src}.{sport} > {dst}.{dport}: UDP, length {length}"
def icmp(src, dst):
    return f"{ts()} IP {src} > {dst}: ICMP echo request, id 1, seq 1, length 64"
def arp(src):
    return f"{ts()} ARP, Request who-has {PI} tell {src}, length 28"
def gre(src, length=512):
    return f"{ts()} IP {src} > {PI}: GREv0, length {length}: gre-proto-0x0"
def frag(src):
    return f"{ts()} IP {src} > {PI}: ip-proto-17 1480"

def http_session(client, cport, sport=5000, n_req=1):
    """Full TCP session with server responses (both directions on the wire)."""
    L = [tcp(client, cport, PI, sport, "S"), tcp(PI, sport, client, cport, "S."),
         tcp(client, cport, PI, sport, ".")]
    for _ in range(n_req):
        L += [tcp(client, cport, PI, sport, "P.", 288), tcp(PI, sport, client, cport, ".")]
        L += [tcp(PI, sport, client, cport, "P.", 120), tcp(client, cport, PI, sport, ".")]
    L += [tcp(client, cport, PI, sport, "F."), tcp(PI, sport, client, cport, "F."),
          tcp(client, cport, PI, sport, ".")]
    return L

def scenarios():
    S = {}
    # normal: sensor sessions, SSH session, spoofed SYN flood (+ Pi replies), UDP, ICMP, ARP
    L = []
    for i in range(6):
        L += http_session("192.168.1.127", 50000 + i)
    L += http_session("192.168.1.150", 41000, sport=2244, n_req=3)
    for i in range(30):
        L.append(tcp("192.168.1.100", 1000 + i, PI, 80, "S"))
        L.append(tcp(PI, 80, "192.168.1.100", 1000 + i, "S."))
    L += [udp("192.168.1.150", 40000 + i, PI, 5000, 32) for i in range(20)]
    L += [icmp("192.168.1.150", PI) for _ in range(20)]
    L += [arp("192.168.1.150") for _ in range(3)]
    S["normal"] = L
    # dos: SYN, PSH-ACK, RST-FIN, plain TCP, UDP flood from one host
    L = []
    for fl in ["S", "P.", "RF", "none", "."]:
        L += [tcp("192.168.1.150", 3000 + i, PI, 80, fl) for i in range(20)]
    L += [udp("192.168.1.150", 3000 + i, PI, 80, 0) for i in range(20)]
    L += [icmp("192.168.1.150", PI) for _ in range(20)]
    S["dos"] = L
    # ddos: random-source floods, UDP, fragments, GRE
    L = []
    for fl in ["S", "P.", "."]:
        L += [tcp(f"10.{i}.3.4", 2000 + i, PI, 80, fl) for i in range(20)]
    L += [udp(f"10.{i}.3.4", 2000 + i, PI, 5000, 1200) for i in range(20)]
    L += [frag(f"10.{i}.9.9") for i in range(20)]
    L += [gre(f"10.{i}.7.7") for i in range(20)]
    S["ddos"] = L
    # recon: SYN scan over many ports + UDP probes
    L = [tcp("192.168.1.150", 44444, PI, port, "S") for port in range(20, 60)]
    L += [udp("192.168.1.150", 44444, PI, port, 0) for port in range(100, 120)]
    S["recon"] = L
    # gre: v1-era hping3 output (TCP to port 0, no flags) + real GRE lines
    L = [f"{ts()} IP 10.{i}.1.1.{2000+i} > {PI}.0: Flags [none], win 512, length 512" for i in range(20)]
    L += [gre(f"10.{i}.2.2") for i in range(20)]
    S["gre"] = L
    # mitm: sensor POSTs to :5000 from three VMs
    L = []
    for vm in ["192.168.1.150", "192.168.1.156", "192.168.1.170"]:
        L += [tcp(vm, 5555, PI, 5000, f, 288 if f == "P." else 0) for f in ["S", ".", "P.", ".", "F."] * 4]
    S["mitm"] = L
    # backdoor: reverse shell Pi <-> 192.168.1.151:4444
    L = [tcp(PI, 40100, "192.168.1.151", 4444, "S"), tcp("192.168.1.151", 4444, PI, 40100, "S."),
         tcp(PI, 40100, "192.168.1.151", 4444, ".")]
    for _ in range(10):
        L += [tcp("192.168.1.151", 4444, PI, 40100, "P.", 40), tcp(PI, 40100, "192.168.1.151", 4444, "P.", 300)]
    L += [tcp(PI, 40100, "192.168.1.151", 4444, "F."), tcp("192.168.1.151", 4444, PI, 40100, "F.")]
    S["backdoor"] = L
    return S

RUNNER = r'''
import sys, importlib.util, json
path, mode, outdir, lines_file = sys.argv[1:5]
sys.argv = [path] + ([] if mode == "normal" else [mode])
spec = importlib.util.spec_from_file_location("ext", path)
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
m.FEATURES_DIR = outdir
import os; os.makedirs(outdir, exist_ok=True)
for line in open(lines_file):
    m.parse_tcpdump_line(line)
m.save_all_flows()
print(json.dumps({"filter": m.CAPTURE_FILTER,
                  "parse_errors": getattr(m, "parse_errors", None),
                  "portless_unhandled": getattr(m, "portless_unhandled", None)}))
'''

def run(ext, mode, lines, tmp):
    lf = os.path.join(tmp, f"{mode}.txt"); open(lf, "w").write("\n".join(lines) + "\n")
    out = os.path.join(tmp, os.path.basename(ext) + "_" + mode)
    rf = os.path.join(tmp, "runner.py"); open(rf, "w").write(RUNNER)
    r = subprocess.run([sys.executable, rf, ext, mode, out, lf], capture_output=True, text=True)
    meta = json.loads(r.stdout.strip().splitlines()[-1])
    rows = []
    for f in sorted(glob.glob(os.path.join(out, "*.csv"))):
        for row in csv.DictReader(open(f)):
            row["_file"] = os.path.basename(f); rows.append(row)
    return rows, meta

def key(r):
    return (r["_file"], r["timestamp"], r["src_ip"], r["dst_ip"], r["dst_port"])

def main():
    v1, v2 = sys.argv[1], sys.argv[2]
    tmp = tempfile.mkdtemp()
    for mode, lines in scenarios().items():
        a, ma = run(v1, mode, lines, tmp)
        b, mb = run(v2, mode, lines, tmp)
        print(f"\n=== mode: {mode}   lines: {len(lines)}   rows v1: {len(a)}   rows v2: {len(b)}")
        if ma["filter"] != mb["filter"]:
            print(f"  filter v1: {ma['filter']}\n  filter v2: {mb['filter']}")
        print(f"  v2 parse errors: {mb['parse_errors']}, unrouted portless: {mb['portless_unhandled']}")
        if a and b and list(a[0].keys()) != list(b[0].keys()):
            print("  !! COLUMN SCHEMA DIFFERS")
        else:
            print(f"  column schema identical ({len(a[0]) - 1 if a else len(b[0]) - 1} columns)")
        A = {key(r): r for r in a}; B = {key(r): r for r in b}
        only_a = [k for k in A if k not in B]; only_b = [k for k in B if k not in A]
        diff_cols = {}
        same_rows = 0
        for k in A.keys() & B.keys():
            d = [c for c in A[k] if c != "_file" and A[k][c] != B[k][c]]
            if not d: same_rows += 1
            for c in d: diff_cols[c] = diff_cols.get(c, 0) + 1
        print(f"  matched rows: {len(A.keys() & B.keys())} (identical: {same_rows})")
        print(f"  columns that differ: {dict(sorted(diff_cols.items())) or 'none'}")
        if only_a: print(f"  rows only in v1: {len(only_a)}  e.g. {only_a[:2]}")
        if only_b: print(f"  rows only in v2: {len(only_b)}  e.g. {only_b[:2]}")
        # flow-level spot check
        for k in list(B)[:0]: pass

if __name__ == "__main__":
    main()
