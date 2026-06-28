#!/usr/bin/env python3
"""
VERIFICATION — stress-test the half-vs-half result before trusting it.

Two questions a reviewer WILL ask:

  PART A — Is the catch real campaign signal, or just platform co-hosting?
    The 100% catch linked domains by ANY shared infra. But two unrelated
    phishing pages both on Blogspot share Google's nameservers — that's a
    PLATFORM, not a campaign. We re-measure catch rate using only STRONG
    (dedicated, non-platform) infrastructure. If it stays high -> real.

  PART B — Does the graph wrongly flag BENIGN domains?
    We seed known-malicious domains, then run well-known LEGIT domains
    through the same matching. Any benign domain caught = a false positive.
    We report FP rate with the naive (any-infra) rule vs the STRONG-only
    rule, to show whether platform filtering removes false positives.

In-memory (no Neo4j writes) so it's fast and pollutes nothing.

Run:  python3 verify_graph.py 40
Needs: API on :8000
"""
import sys, json, urllib.request, ssl, re, random
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed

API="http://localhost:8000/classify"
N=int(sys.argv[1]) if len(sys.argv)>1 else 40
random.seed(42)
_ctx=ssl.create_default_context(); _ctx.check_hostname=False; _ctx.verify_mode=ssl.CERT_NONE

# ---- signals that mark infrastructure as PLATFORM-level (shared by many unrelated owners) ----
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
    req=urllib.request.Request(url,headers={"User-Agent":"vg/1"})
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

def gather(domains_labeled):
    """classify each, return {domain:{infra:set, asn:str, label:str}}"""
    out={}
    with ThreadPoolExecutor(max_workers=8) as pool:
        futs={pool.submit(classify,d):(d,l) for d,l in domains_labeled}
        for f in as_completed(futs):
            d,l=futs[f]; r=f.result()
            if "error" in r: continue
            camp=r.get("campaign") or {}
            infra=camp.get("own_infrastructure") or camp.get("shared_infrastructure") or []
            nodes={x["id"] for x in infra if x.get("type") in ("ns","ip")}
            asn=(r.get("signals") or {}).get("ip_primary_asn_org","")
            if nodes:
                out[d]={"infra":nodes,"asn":asn,"label":l}
    return out

# ---- pull malicious feed domains ----
print(f"Pulling {N} malware + {N} phishing + benign control set, fetching infrastructure...")
mal_items=[(d,"malware") for d in feed("https://urlhaus.abuse.ch/downloads/text_recent/",N)]
mal_items+=[(d,"phishing") for d in feed("https://openphish.com/feed.txt",N)]

# ---- benign control set (well-known legit; some on CDNs to stress the filter) ----
BENIGN=["google.com","youtube.com","facebook.com","amazon.com","wikipedia.org",
        "linkedin.com","microsoft.com","apple.com","github.com","stackoverflow.com",
        "reddit.com","netflix.com","bbc.co.uk","cnn.com","nytimes.com","cloudflare.com",
        "mozilla.org","paypal.com","dropbox.com","spotify.com","adobe.com","shopify.com",
        "medium.com","zoom.us","slack.com","ebay.com","gov.uk","wordpress.com",
        "discord.com","twitch.tv"]
ben_items=[(d,"benign") for d in BENIGN]

mal=gather(mal_items)
ben=gather(ben_items)
print(f"  malicious resolved: {len(mal)}   benign resolved: {len(ben)}")

# ---- tag every infra node platform vs strong ----
node_platform={}
for src in (mal,ben):
    for d,v in src.items():
        cdn=asn_is_cdn(v["asn"])
        for node in v["infra"]:
            p = ns_is_platform(node) if node.startswith("ns:") else cdn
            node_platform[node]=node_platform.get(node,False) or p

def shared(a_infra,b_infra,strong_only):
    common=a_infra & b_infra
    if strong_only:
        common={c for c in common if not node_platform.get(c,False)}
    return common

# ========================= PART A: catch rate by signal strength =========================
print("\n"+"="*62)
print("  PART A — is the catch real campaign signal, or platform noise?")
print("="*62)
infra2dom=defaultdict(set)
for d,v in mal.items():
    for n in v["infra"]: infra2dom[n].add(d)
parent={d:d for d in mal}
def find(x):
    while parent[x]!=x: parent[x]=parent[parent[x]]; x=parent[x]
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
    random.shuffle(c); h=max(1,len(c)//2); known+=c[:h]; unknown+=c[h:]

caught_any=caught_strong=had=0
for u in unknown:
    sib_any=[k for k in known if shared(mal[u]["infra"],mal[k]["infra"],False)]
    sib_str=[k for k in known if shared(mal[u]["infra"],mal[k]["infra"],True)]
    if sib_any:
        had+=1
        if sib_any: caught_any+=1
        if sib_str: caught_strong+=1
print(f"  campaigns found: {len(camps)}  | known half: {len(known)}  unknown half: {len(unknown)}")
print(f"  unknown domains with a known sibling:        {had}")
if had:
    print(f"  caught via ANY shared infra (naive):         {caught_any}/{had}  = {100*caught_any/had:.0f}%")
    print(f"  caught via STRONG (dedicated) infra only:    {caught_strong}/{had}  = {100*caught_strong/had:.0f}%")
    print(f"\n  -> if STRONG stays high, the catch is real campaign signal.")
    print(f"     if STRONG collapses, the 100% was platform co-hosting.")

# ========================= PART B: false-positive test =========================
print("\n"+"="*62)
print("  PART B — do BENIGN domains get wrongly caught? (false positives)")
print("="*62)
fp_any=fp_strong=0; fp_any_list=[]; fp_str_list=[]
for b,bv in ben.items():
    hit_any=[m for m in mal if shared(bv["infra"],mal[m]["infra"],False)]
    hit_str=[m for m in mal if shared(bv["infra"],mal[m]["infra"],True)]
    if hit_any: fp_any+=1; fp_any_list.append((b,hit_any[0]))
    if hit_str: fp_strong+=1; fp_str_list.append((b,hit_str[0]))
nb=len(ben)
print(f"  benign domains tested:                        {nb}")
print(f"  flagged by NAIVE any-infra rule (FALSE POS):  {fp_any}/{nb} = {100*fp_any/nb if nb else 0:.0f}%")
print(f"  flagged by STRONG-infra rule (FALSE POS):     {fp_strong}/{nb} = {100*fp_strong/nb if nb else 0:.0f}%")
if fp_any_list:
    print("\n  benign domains the NAIVE rule would wrongly flag:")
    for b,m in fp_any_list[:10]:
        tag="(still FP under STRONG)" if any(b==x[0] for x in fp_str_list) else "(saved by filter)"
        print(f"    {b:<22} shares infra w/ {m[:34]:<34} {tag}")

# ========================= VERDICT =========================
print("\n"+"="*62)
print("  WHAT THIS MEANS")
print("="*62)
if had and caught_strong/had>=0.5 and (fp_strong/nb if nb else 0)<=0.1:
    print("  STRONG signal holds AND benign stay clean.")
    print("  -> The result is real campaign detection, not a blacklist,")
    print("     and the platform filter keeps false positives low.")
    print("  -> grow_graph.py should link on STRONG infra + malicious-ratio guard.")
elif had and caught_strong/had < 0.5:
    print("  Most catches were platform-level co-hosting, not campaigns.")
    print("  -> Honest finding: need dedicated-infra linking + the")
    print("     malicious-ratio guard to avoid false positives.")
else:
    print("  Small sample — rerun with larger N for stable numbers.")
print("="*62)
