import importlib.util, os, tempfile, csv, glob, sys
PI="192.168.1.215"; t=[1794375000.0]
def ts(): t[0]+=0.0137; return "%.6f"%t[0]
plain=[]; verbose=[]
def tcp(src,sp,dport,fl,ln=0):
    T=ts()
    plain.append(f"{T} IP {src}.{sp} > {PI}.{dport}: Flags [{fl}], seq 1, ack 1, win 502, length {ln}")
    verbose.append(f"{T} IP (tos 0x0, ttl 64, id 1, offset 0, flags [DF], proto TCP (6), length {40+ln})")
    verbose.append(f"    {src}.{sp} > {PI}.{dport}: Flags [{fl}], cksum 0xabcd (correct), seq 1, ack 1, win 502, length {ln}")
def icmp(src):
    T=ts()
    plain.append(f"{T} IP {src} > {PI}: ICMP echo request, id 1, seq 1, length 64")
    verbose.append(f"{T} IP (tos 0x0, ttl 64, id 1, offset 0, flags [none], proto ICMP (1), length 84)")
    verbose.append(f"    {src} > {PI}: ICMP echo request, id 1, seq 1, length 64")
def udp(src,sp,dport):
    T=ts()
    plain.append(f"{T} IP {src}.{sp} > {PI}.{dport}: UDP, length 32")
    verbose.append(f"{T} IP (tos 0x0, ttl 64, id 1, offset 0, flags [none], proto UDP (17), length 60)")
    verbose.append(f"    {src}.{sp} > {PI}.{dport}: UDP, length 32")
def arp(src):
    T=ts()
    plain.append(f"{T} ARP, Request who-has {PI} tell {src}, length 28")
    verbose.append(f"{T} ARP, Ethernet (len 6), IPv4 (len 4), Request who-has {PI} tell {src}, length 28")
def gre():
    T=ts()
    verbose.append(f"{T} IP (tos 0x0, ttl 64, id 9, offset 0, flags [none], proto GRE (47), length 532)")
    verbose.append(f"    192.168.1.150 > {PI}: GREv0, Flags [routing present], sum 0x5858, off 0x5858, seq 1, (rtaf=0x5858) [|gre]")
for k in range(6):
    for fl,ln in [("S",0),(".",0),("P.",288),(".",0),("F.",0),(".",0)]:
        tcp("192.168.1.127",50000+k,5000,fl,ln); gre(); gre()
for _ in range(20): icmp("192.168.1.150")
for i in range(20): udp("192.168.1.150",40000+i,5000)
for _ in range(3): arp("192.168.1.150")
for _ in range(6): gre()
V1, V2 = sys.argv[1], sys.argv[2]
def run(path, lines, fn):
    sys.argv=['x','gre']
    spec=importlib.util.spec_from_file_location("e"+str(id(lines)),path); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    out=tempfile.mkdtemp(); m.FEATURES_DIR=out
    for ln in lines: getattr(m,fn)(ln)
    m.save_all_flows()
    rows=[]
    for p in glob.glob(out+"/*.csv"):
        for r in csv.DictReader(open(p)): r['_f']=os.path.basename(p); rows.append(r)
    return rows, getattr(m,'parse_errors',None)
import io, contextlib
with contextlib.redirect_stdout(io.StringIO()):
    a,_=run(V1,plain,"parse_tcpdump_line")
    b,err=run(V2,verbose,"parse_gre_verbose")
key=lambda r:(r['_f'],r['timestamp'],r['src_ip'],r['dst_port'])
A={key(r):r for r in a}; B={key(r):r for r in b}
gre_rows=[v for v in B.values() if v['Protocol_Type']=='47']
print(f"v1 rows: {len(a)} | v2 rows: {len(b)} (GRE: {len(gre_rows)}, non-GRE: {len(b)-len(gre_rows)}) | v2 parse errors: {err}")
missing=[k for k in A if k not in B]; extra=[k for k,v in B.items() if k not in A and v['Protocol_Type']!='47']
diff={}
for k in A:
    if k in B:
        for c in A[k]:
            if c!='_f' and A[k][c]!=B[k][c]: diff[c]=diff.get(c,0)+1
print("non-GRE rows missing in v2:",len(missing),"| extra non-GRE rows in v2:",len(extra))
print("columns differing on matched non-GRE rows:",diff or "none")
print("GRE rows: proto",{r['Protocol_Type'] for r in gre_rows},"Max",{r['Max'] for r in gre_rows},"file",{r['_f'] for r in gre_rows})
print("all files:",sorted({r['_f'] for r in b}))
