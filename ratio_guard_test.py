#!/usr/bin/env python3
"""
RATIO-GUARD TEST — the honest version of half-vs-half.

The earlier 100% was circular: we seeded ONLY malicious domains, so every
neighbor was malicious by construction (mal_ratio always 1.0). This version
fixes that by seeding the known-malicious half MIXED WITH benign domains
(many on the same CDNs/platforms), then applies the REAL production rule:

    a domain is flagged by the graph only if its shared-infra neighborhood
    is >= 80% malicious  (the malicious-ratio guard)

Then we measure:
  - CATCH:  of held-out malicious domains, how many does the guard still flag
            once benign co-tenants dilute the platform neighborhoods?
  - FALSE POSITIVE: of benign domains, how many does the guard wrongly flag?

We report both the naive (any-infra) and strong (dedicated-infra) variants.

In-memory, no Neo4j writes.  Run:  python3 ratio_guard_test.py 50
Needs: API on :8000
"""
import sys, json, urllib.request, ssl, re, random
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed

API="http://localhost:8000/classify"
N=int(sys.argv[1]) if len(sys.argv)>1 else 50
RATIO=0.8          # production override threshold
MIN_NB=2           # need at least this many neighbors to judge a cluster
random.seed(42)
_ctx=ssl.create_default_context(); _ctx.check_hostname=False; _ctx.verify_mode=ssl.CERT_NONE

CDN_ASN=["cloudflare","fastly","akamai","google","amazon","aws","microsoft","azure",
         "github","automattic","incapsula","cloudfront","edgecast","stackpath",
         "keycdn","sucuri","wpengine","squarespace","wix","shopify","vercel","netlify"]
PLATFORM_NS=["googledomains","domaincontrol","cloudflare","awsdns","azure-dns","nsone",
             "wordpress","wixdns","squarespace","registrar-servers","dnsmadeeasy",
             "name-services","hostgator","bluehost","github","vercel-dns","netlify",
             "shopify","weebly","blogspot","googlehosted"]
def asn_is_cdn(a): a=(a or "").lower(); return any(k in a for k in CDN_ASN)
def ns_is_platform(nid): n=nid.lower(); return any(k in n for k in PLATFORM_NS)

def fetch(url):
    req=urllib.request.Request(url,headers={"User-Agent":"rgt/1"})
    return urllib.request.urlopen(req,timeout=25,context=_ctx).read().decode("utf-8","replace")
def dom(u):
    return re.sub(r'^\w+://','',u.strip()).split('/')[0].split(':')[0].lower().strip()
def feed(url,n):
    out=[];seen=set()
    try:
        for line in fetch(url).splitlines():
            line=line.strip()
            if not line or line.startswith("#"):continue
            d=dom(line)
            if d and "." in d and not d.replace(".","").isdigit() and d not in seen:
                seen.add(d);out.append(d)
            if len(out)>=n:break
    except Exception as e:print(f"  feed fail: {e}")
    return out
def classify(d):
    body=json.dumps({"domain":d}).encode()
    req=urllib.request.Request(API,data=body,headers={"Content-Type":"application/json"})
    try:
        with urllib.request.urlopen(req,timeout=30) as r:return json.loads(r.read().decode())
    except Exception as e:return {"error":str(e)}
def gather(items):
    out={}
    with ThreadPoolExecutor(max_workers=8) as pool:
        futs={pool.submit(classify,d):(d,l) for d,l in items}
        for f in as_completed(futs):
            d,l=futs[f]; r=f.result()
            if "error" in r: continue
            camp=r.get("campaign") or {}
            infra=camp.get("own_infrastructure") or camp.get("shared_infrastructure") or []
            nodes={x["id"] for x in infra if x.get("type") in ("ns","ip")}
            asn=(r.get("signals") or {}).get("ip_primary_asn_org","")
            if nodes: out[d]={"infra":nodes,"asn":asn,"label":l}
    return out

# benign control — many on shared CDNs/platforms so they co-tenant with malicious
BENIGN=["google.com","youtube.com","facebook.com","amazon.com","wikipedia.org","linkedin.com",
        "microsoft.com","apple.com","github.com","stackoverflow.com","reddit.com","netflix.com",
        "bbc.co.uk","cnn.com","nytimes.com","cloudflare.com","mozilla.org","paypal.com",
        "dropbox.com","spotify.com","adobe.com","shopify.com","medium.com","zoom.us","slack.com",
        "ebay.com","wordpress.com","discord.com","twitch.tv","canva.com","patreon.com","gitlab.com",
        "udemy.com","figma.com","notion.so","vimeo.com","wix.com","squarespace.com","trello.com",
        "dev.to","hashnode.com","gumroad.com","webflow.com","framer.com","bitly.com"]

print(f"Pulling {N} malware + {N} phishing + {len(BENIGN)} benign, fetching infrastructure...")
mal=gather([(d,"malware") for d in feed("https://urlhaus.abuse.ch/downloads/text_recent/",N)]+
           [(d,"phishing") for d in feed("https://openphish.com/feed.txt",N)])
ben=gather([(d,"benign") for d in BENIGN])
print(f"  malicious resolved: {len(mal)}   benign resolved: {len(ben)}")
if len(mal)<4: print("  too few malicious resolved — rerun (feeds may be IP-heavy now)."); sys.exit()

# platform tagging
node_platform={}
for src in (mal,ben):
    for d,v in src.items():
        cdn=asn_is_cdn(v["asn"])
        for node in v["infra"]:
            p=ns_is_platform(node) if node.startswith("ns:") else cdn
            node_platform[node]=node_platform.get(node,False) or p
def link(a_infra,b_infra,strong):
    common=a_infra & b_infra
    if strong: common={c for c in common if not node_platform.get(c,False)}
    return bool(common)

# campaigns among malicious -> split 50/50
infra2dom=defaultdict(set)
for d,v in mal.items():
    for n in v["infra"]: infra2dom[n].add(d)
parent={d:d for d in mal}
def find(x):
    while parent[x]!=x: parent[x]=parent[parent[x]];x=parent[x]
    return x
for n,ds in infra2dom.items():
    ds=list(ds)
    for i in range(1,len(ds)):
        ra,rb=find(ds[0]),find(ds[i])
        if ra!=rb: parent[ra]=rb
clusters=defaultdict(list)
for d in mal: clusters[find(d)].append(d)
camps=[c for c in clusters.values() if len(c)>=2]
known,unknown=[],[]
for c in camps:
    random.shuffle(c);h=max(1,len(c)//2);known+=c[:h];unknown+=c[h:]

# seed population = known malicious + ALL benign  (the realistic mix)
seed=[(d,"malicious") for d in known]+[(d,"benign") for d in ben]
def infra_of(d): return mal[d]["infra"] if d in mal else ben[d]["infra"]

def neighborhood(target_infra, exclude, strong):
    mal_n=ben_n=0
    for sd,slab in seed:
        if sd==exclude: continue
        if link(target_infra, infra_of(sd), strong):
            if slab=="malicious": mal_n+=1
            else: ben_n+=1
    return mal_n,ben_n

def judge(target_infra, exclude, strong):
    m,b=neighborhood(target_infra,exclude,strong)
    tot=m+b
    if tot<MIN_NB: return None,m,b          # not enough neighbors to judge
    return (m/tot>=RATIO), m, b

def run(strong):
    # catch on held-out malicious
    caught=judged=0
    for u in unknown:
        verdict,m,b=judge(mal[u]["infra"],u,strong)
        if verdict is None: continue
        judged+=1
        if verdict: caught+=1
    # false positives on benign
    fp=fp_judged=0
    for bd in ben:
        verdict,m,b=judge(ben[bd]["infra"],bd,strong)
        if verdict is None: continue
        fp_judged+=1
        if verdict: fp+=1
    return caught,judged,fp,fp_judged

print(f"\n  campaigns: {len(camps)} | known half: {len(known)} | unknown half: {len(unknown)} | benign co-tenants: {len(ben)}")
print("="*64)
print(f"  REAL PRODUCTION RULE: flag only if neighborhood >= {int(RATIO*100)}% malicious")
print("="*64)
for strong in (False,True):
    name="STRONG (dedicated infra only)" if strong else "NAIVE (any shared infra)"
    c,j,fp,fpj=run(strong)
    print(f"\n  [{name}]")
    print(f"    held-out malicious judged: {j}   CAUGHT: {c}   ({100*c/j if j else 0:.0f}%)")
    print(f"    benign judged:             {fpj}   FALSE POSITIVES: {fp}   ({100*fp/fpj if fpj else 0:.0f}%)")
print("\n"+"="*64)
print("  Compared to the earlier 100%: that test had NO benign co-tenants,")
print("  so every neighborhood was 100% malicious by construction. This run")
print("  mixes real benign sites on the same platforms — the honest test of")
print("  whether the malicious-ratio guard separates campaigns from platforms.")
print("="*64)
