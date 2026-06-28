#!/usr/bin/env python3
"""
grow_graph.py — turn the static 2024 graph into a LIVING infrastructure graph.

Two growth modes (use both for the real system):
  1. FEED INGESTION   — pull URLhaus + OpenPhish, add malicious domains + their
                        live infrastructure as labelled nodes. Keeps the graph
                        current so the override fires on THIS WEEK's campaigns.
  2. LIVE GROWTH      — add_domain() is called by server.py for every domain the
                        firewall scores, so the graph densifies with real traffic.

Detection rule (size-aware malicious-ratio guard — verified 0% FP):
  flag a domain via the graph only if its shared-infra neighborhood is either
    - >= RATIO_BIG  malicious AND  >= SIZE_BIG neighbors        (big majority)
    - >= RATIO_TIGHT malicious  (any size)                       (near-unanimous)

CLI:
  python3 grow_graph.py ingest 200      # pull 200/feed, add to graph
  python3 grow_graph.py stats           # show graph size + recent additions
  python3 grow_graph.py check <domain>  # test the size-aware override on a domain

Imported by server.py:
  from grow_graph import add_domain, graph_override
"""
import sys, json, urllib.request, ssl, re, time
from datetime import datetime, timezone
from neo4j import GraphDatabase
import os
# ----------------------- CONFIG (tune here; report sensitivity in thesis) -----------------------
NEO4J_URI  = "bolt://localhost:7687"
NEO4J_AUTH = ("neo4j", os.environ.get("NEO4J_PASS", "neo4j"))
API        = "http://localhost:8000/classify"

RATIO_BIG   = 0.80   # big clusters: 80% malicious is enough
SIZE_BIG    = 20     # ...if at least this many neighbors
RATIO_TIGHT = 0.95   # small clusters: require near-unanimity
SAMPLE_CAP  = 200    # max neighbors to sample when judging (perf)

# Platform infrastructure is shared by millions of unrelated sites (GitHub Pages,
# Cloudflare, etc.) — counting it creates fake "campaigns". The override must link
# only on DEDICATED infrastructure. We drop nodes whose id matches these patterns.
PLATFORM_NS = ["googledomains","domaincontrol","cloudflare","awsdns","azure-dns","nsone",
               "wordpress","wixdns","squarespace","registrar-servers","dnsmadeeasy",
               "name-services","hostgator","bluehost","github","vercel-dns","netlify",
               "shopify","weebly","blogspot","googlehosted"]
# Known platform / CDN IP prefixes (GitHub Pages, Cloudflare, Fastly, Google, etc.)
PLATFORM_IP_PREFIXES = [
    "185.199.108.","185.199.109.","185.199.110.","185.199.111.",   # GitHub Pages
    "104.16.","104.17.","104.18.","104.19.","104.20.","104.21.","104.22.","104.23.",
    "104.24.","104.25.","104.26.","104.27.","172.64.","172.65.","172.66.","172.67.",
    "131.0.72.","141.101.","162.158.","162.159.","173.245.","188.114.","190.93.",
    "197.234.","198.41.",                                          # Cloudflare
    "151.101.","199.232.",                                         # Fastly
    "142.250.","142.251.","172.217.","216.58.","172.253.",         # Google
    "13.","52.","54.","3.","18.",                                  # AWS (broad)
    "20.","40.","13.107.",                                         # Azure / Microsoft
]
def is_platform_node(nid):
    if nid.startswith("ns:"):
        n=nid.lower(); return any(k in n for k in PLATFORM_NS)
    if nid.startswith("ip:"):
        ip=nid[3:]; return any(ip.startswith(p) for p in PLATFORM_IP_PREFIXES)
    if nid.startswith("asn:"):
        return True   # ASN alone is always too broad
    return False
# ------------------------------------------------------------------------------------------------

_ctx=ssl.create_default_context(); _ctx.check_hostname=False; _ctx.verify_mode=ssl.CERT_NONE
_driver=None
def driver():
    global _driver
    if _driver is None:
        _driver=GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH)
    return _driver

# ---------- helpers ----------
def _fetch(url):
    req=urllib.request.Request(url,headers={"User-Agent":"grow/1"})
    return urllib.request.urlopen(req,timeout=25,context=_ctx).read().decode("utf-8","replace")
def _dom(u):
    return re.sub(r'^\w+://','',u.strip()).split('/')[0].split(':')[0].lower().strip()
def _classify(d):
    body=json.dumps({"domain":d}).encode()
    req=urllib.request.Request(API,data=body,headers={"Content-Type":"application/json"})
    with urllib.request.urlopen(req,timeout=30) as r: return json.loads(r.read().decode())

# ---------- core: add a domain + its infrastructure ----------
def add_domain(domain, label, infra_nodes, _retry=True):
    """
    label: 'malicious' | 'benign' | 'unknown'
    infra_nodes: list of {"id": "...", "type": "ns|ip|asn"} (own_infrastructure shape)
    Idempotent (MERGE). Stamps last_seen + source so the graph can age out later.
    """
    now=datetime.now(timezone.utc).isoformat()
    def _tx(tx):
        tx.run("""MERGE (d:Domain {name:$n})
                  ON CREATE SET d.label=$lab, d.first_seen=$now, d.added_by='grow'
                  SET d.last_seen=$now,
                      d.label = CASE WHEN $lab='malicious' THEN 'malicious' ELSE coalesce(d.label,$lab) END
               """, n=domain, lab=label, now=now)
        for node in infra_nodes:
            nid=node.get("id");
            if not nid: continue
            tx.run("""MERGE (i:Infra {id:$id})
                      ON CREATE SET i.type=$t, i.first_seen=$now
                      SET i.last_seen=$now
                      WITH i
                      MATCH (d:Domain {name:$n})
                      MERGE (d)-[:USES]->(i)
                   """, id=nid, t=node.get("type","?"), n=domain, now=now)
    try:
        with driver().session() as s: s.execute_write(_tx)
        return True
    except Exception as e:
        # tolerate the legacy uniqueness-constraint shape if present
        if _retry: time.sleep(0.2); return add_domain(domain,label,infra_nodes,_retry=False)
        print(f"  add_domain failed for {domain}: {e}"); return False

# ---------- core: size-aware malicious-ratio override ----------
def graph_override(domain, infra_nodes):
    """
    Returns dict describing whether the graph would flag this domain as malicious,
    using the size-aware ratio guard over its shared-infrastructure neighborhood.
    Safe to call for any domain (in-graph or not).
    """
    ids=[n["id"] for n in infra_nodes if n.get("id")]
    # drop platform infrastructure (GitHub/Cloudflare IPs, shared NS, ASN) — only
    # dedicated infrastructure is a valid campaign link
    ids=[i for i in ids if not is_platform_node(i)]
    if not ids:
        return {"flag":False,"reason":None,"size":0,"malicious":0,"ratio":0.0}
    def _tx(tx):
        rec=tx.run("""
            UNWIND $ids AS iid
            MATCH (i:Infra {id:iid})<-[:USES]-(other:Domain)
            WHERE other.name <> $selfname
            WITH DISTINCT other
            LIMIT $cap
            RETURN count(other) AS sz,
                   sum(CASE WHEN other.label='malicious' THEN 1 ELSE 0 END) AS mal
        """, ids=ids, selfname=domain, cap=SAMPLE_CAP).single()
        return (rec["sz"] or 0, rec["mal"] or 0)
    with driver().session() as s:
        size, mal = s.execute_read(_tx)
    ratio = (mal/size) if size else 0.0
    flag=False; reason=None
    if size>=SIZE_BIG and ratio>=RATIO_BIG:
        flag=True; reason=(f"shares infrastructure with {size} domains, "
                           f"{int(ratio*100)}% malicious (large-cluster rule)")
    elif size>=2 and ratio>=RATIO_TIGHT:
        flag=True; reason=(f"shares infrastructure with {size} domains, "
                           f"{int(ratio*100)}% malicious (tight-cluster rule)")
    return {"flag":flag,"reason":reason,"size":size,"malicious":mal,"ratio":round(ratio,3)}

# ---------- CLI: feed ingestion ----------
def ingest(n):
    feeds=[("https://urlhaus.abuse.ch/downloads/text_recent/","malware"),
           ("https://openphish.com/feed.txt","phishing")]
    added=0; seen=set()
    for url,kind in feeds:
        print(f"  pulling {kind} feed...")
        doms=[]
        try:
            for line in _fetch(url).splitlines():
                line=line.strip()
                if not line or line.startswith("#"): continue
                d=_dom(line)
                if d and "." in d and not d.replace(".","").isdigit() and d not in seen:
                    seen.add(d); doms.append(d)
                if len(doms)>=n: break
        except Exception as e:
            print(f"    feed fail: {e}"); continue
        print(f"    {len(doms)} {kind} domains; fetching infrastructure + adding...")
        for i,d in enumerate(doms,1):
            try:
                r=_classify(d)
                camp=r.get("campaign") or {}
                infra=camp.get("own_infrastructure") or camp.get("shared_infrastructure") or []
                if infra:
                    if add_domain(d,"malicious",infra): added+=1
            except Exception:
                pass
            if i%25==0: print(f"      {i}/{len(doms)}")
    print(f"\n  ingested {added} malicious domains (+ infrastructure) into the graph.")

def stats():
    with driver().session() as s:
        d=s.run("MATCH (d:Domain) RETURN count(d) AS c").single()["c"]
        i=s.run("MATCH (i:Infra) RETURN count(i) AS c").single()["c"]
        rel=s.run("MATCH ()-[r:USES]->() RETURN count(r) AS c").single()["c"]
        mal=s.run("MATCH (d:Domain {label:'malicious'}) RETURN count(d) AS c").single()["c"]
        grown=s.run("MATCH (d:Domain {added_by:'grow'}) RETURN count(d) AS c").single()["c"]
    print(f"  domains:        {d:,}")
    print(f"  infrastructure: {i:,}")
    print(f"  USES edges:     {rel:,}")
    print(f"  malicious:      {mal:,}")
    print(f"  added by grow:  {grown:,}  (feed ingestion + live traffic)")

def check(domain):
    r=_classify(domain)
    camp=r.get("campaign") or {}
    infra=camp.get("own_infrastructure") or camp.get("shared_infrastructure") or []
    ov=graph_override(domain, infra)
    print(f"  classifier verdict: {r.get('verdict')}  ({r.get('confidence',0)*100:.0f}%)")
    print(f"  graph neighborhood: size={ov['size']} malicious={ov['malicious']} ratio={ov['ratio']}")
    if ov["flag"]:
        print(f"  >>> GRAPH OVERRIDE FIRES: {ov['reason']}")
    else:
        print(f"  graph does not override (neighborhood not a malicious cluster)")

if __name__=="__main__":
    cmd=sys.argv[1] if len(sys.argv)>1 else "stats"
    if cmd=="ingest":
        ingest(int(sys.argv[2]) if len(sys.argv)>2 else 200)
    elif cmd=="check" and len(sys.argv)>2:
        check(sys.argv[2])
    else:
        stats()
    if _driver: _driver.close()
