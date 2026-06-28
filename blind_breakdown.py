#!/usr/bin/env python3
"""Blind test with honest breakdown: malware vs phishing, resolved vs dead."""
import sys, json, urllib.request, ssl, re
from concurrent.futures import ThreadPoolExecutor, as_completed

API="http://localhost:8000/classify"
N=int(sys.argv[1]) if len(sys.argv)>1 else 30
_ctx=ssl.create_default_context(); _ctx.check_hostname=False; _ctx.verify_mode=ssl.CERT_NONE

def fetch(url):
    req=urllib.request.Request(url,headers={"User-Agent":"bt/1"})
    return urllib.request.urlopen(req,timeout=20,context=_ctx).read().decode("utf-8","replace")

def dom(u):
    u=re.sub(r'^\w+://','',u.strip()).split('/')[0].split(':')[0]
    return u.lower().strip()

def feed(url,n):
    out=[];seen=set()
    try:
        for line in fetch(url).splitlines():
            line=line.strip()
            if not line or line.startswith("#"): continue
            d=dom(line)
            if d and "." in d and not d.replace(".","").isdigit() and d not in seen:
                seen.add(d); out.append(d)
            if len(out)>=n: break
    except Exception as e: print(f"  feed fail {url}: {e}")
    return out

def classify(d):
    body=json.dumps({"domain":d}).encode()
    req=urllib.request.Request(API,data=body,headers={"Content-Type":"application/json"})
    try:
        with urllib.request.urlopen(req,timeout=30) as r: return json.loads(r.read().decode())
    except Exception as e: return {"error":str(e)}

print(f"Pulling {N} malware + {N} phishing...")
mal=[(d,"malware") for d in feed("https://urlhaus.abuse.ch/downloads/text_recent/",N)]
phi=[(d,"phishing") for d in feed("https://openphish.com/feed.txt",N)]
items=mal+phi
print(f"  {len(mal)} malware, {len(phi)} phishing")

print("Scoring...")
res=[]
with ThreadPoolExecutor(max_workers=8) as pool:
    futs={pool.submit(classify,d):(d,l) for d,l in items}
    for f in as_completed(futs):
        d,l=futs[f]; r=f.result(); r["_d"]=d; r["_t"]=l; res.append(r)

# tally
def resolvable(r):
    s=r.get("signals",{})
    return (s.get("ip_primary_asn_org","UNKNOWN")!="UNKNOWN") or s.get("tls_leaf_validity_days",0)>0 or s.get("rdap_domain_age_days",0)>0

stats={"malware":{"tot":0,"res":0,"hit":0,"exact":0},"phishing":{"tot":0,"res":0,"hit":0,"exact":0}}
for r in res:
    if "error" in r: continue
    t=r["_t"]; v=r.get("verdict",""); st=stats[t]
    st["tot"]+=1
    rv=resolvable(r)
    if rv: st["res"]+=1
    is_mal=("malware" in v) or ("phish" in v) or ("override" in v)
    if is_mal and rv: st["hit"]+=1
    if t in v and rv: st["exact"]+=1

print("\n"+"="*58)
print(f"{'CLASS':<12}{'TOTAL':>7}{'RESOLVED':>10}{'DETECTED':>10}{'DET%':>8}{'EXACT%':>8}")
print("-"*58)
for c in ("malware","phishing"):
    s=stats[c]
    detp=100*s["hit"]/s["res"] if s["res"] else 0
    exap=100*s["exact"]/s["res"] if s["res"] else 0
    print(f"{c:<12}{s['tot']:>7}{s['res']:>10}{s['hit']:>10}{detp:>7.0f}%{exap:>7.0f}%")
print("-"*58)
tot=sum(s["tot"] for s in stats.values())
rez=sum(s["res"] for s in stats.values())
hit=sum(s["hit"] for s in stats.values())
print(f"{'OVERALL':<12}{tot:>7}{rez:>10}{hit:>10}{100*hit/rez if rez else 0:>7.0f}%")
print("="*58)
print(f"\nDetection is computed over RESOLVABLE domains only")
print(f"(dead/taken-down domains excluded: {tot-rez} of {tot})")
