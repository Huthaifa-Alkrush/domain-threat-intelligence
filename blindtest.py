#!/usr/bin/env python3
"""
Blind test: pull recent malware (URLhaus) + phishing (OpenPhish) domains,
score each through the local /classify API, write a styled HTML report.

Run:  python3 blind_test.py            (default 40 of each)
      python3 blind_test.py 25         (25 of each)
Requires: server running on :8000
"""
import sys, json, time, urllib.request, urllib.error, ssl, re
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import Counter

API = "http://localhost:8000/classify"
N_PER_CLASS = int(sys.argv[1]) if len(sys.argv) > 1 else 40
_ctx = ssl.create_default_context(); _ctx.check_hostname=False; _ctx.verify_mode=ssl.CERT_NONE

def fetch_url(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent":"blind-test/1.0"})
    with urllib.request.urlopen(req, timeout=timeout, context=_ctx) as r:
        return r.read().decode("utf-8", "replace")

def domain_of(u):
    u = u.strip()
    u = re.sub(r'^\w+://', '', u)        # strip scheme
    u = u.split('/')[0].split(':')[0]    # strip path + port
    return u.lower().strip()

def get_malware_domains(n):
    """URLhaus recent malware URLs -> domains."""
    out = []
    try:
        txt = fetch_url("https://urlhaus.abuse.ch/downloads/text_recent/")
        for line in txt.splitlines():
            line = line.strip()
            if not line or line.startswith("#"): continue
            d = domain_of(line)
            if d and "." in d and not d.replace(".","").isdigit():  # skip raw IPs
                out.append(d)
            if len(out) >= n*3: break
    except Exception as e:
        print(f"  ! URLhaus fetch failed: {e}")
    # dedupe, keep order
    seen=set(); uniq=[]
    for d in out:
        if d not in seen: seen.add(d); uniq.append(d)
    return uniq[:n]

def get_phishing_domains(n):
    """OpenPhish recent phishing URLs -> domains."""
    out = []
    try:
        txt = fetch_url("https://openphish.com/feed.txt")
        for line in txt.splitlines():
            d = domain_of(line)
            if d and "." in d and not d.replace(".","").isdigit():
                out.append(d)
            if len(out) >= n*3: break
    except Exception as e:
        print(f"  ! OpenPhish fetch failed: {e}")
    seen=set(); uniq=[]
    for d in out:
        if d not in seen: seen.add(d); uniq.append(d)
    return uniq[:n]

def classify(domain):
    body = json.dumps({"domain": domain}).encode()
    req = urllib.request.Request(API, data=body, headers={"Content-Type":"application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode())
    except Exception as e:
        return {"domain":domain, "error":str(e)}

def main():
    print(f"Pulling ~{N_PER_CLASS} malware + {N_PER_CLASS} phishing domains from live feeds...")
    mal = [(d,"malware") for d in get_malware_domains(N_PER_CLASS)]
    phi = [(d,"phishing") for d in get_phishing_domains(N_PER_CLASS)]
    items = mal + phi
    print(f"  got {len(mal)} malware, {len(phi)} phishing  (total {len(items)})")
    if not items:
        print("No domains pulled — feeds may be unreachable. Check network."); return

    print("Scoring through API (parallel)...")
    results=[]
    with ThreadPoolExecutor(max_workers=8) as pool:
        futs={pool.submit(classify,d):(d,lbl) for d,lbl in items}
        done=0
        for f in as_completed(futs):
            d,lbl=futs[f]; r=f.result(); r["_true"]=lbl; r["_domain"]=d
            results.append(r); done+=1
            if done%10==0: print(f"  {done}/{len(items)}")

    # analysis: a prediction is "correct" if predicted class is malicious (malware OR phishing)
    # since both true labels here are malicious. We track exact-class and binary-malicious.
    rows=[]; resolved=0; binary_hit=0; exact_hit=0
    for r in results:
        d=r["_domain"]; true=r["_true"]
        if "error" in r:
            rows.append({"d":d,"true":true,"pred":"error","conf":0,"resolved":False,"binary":False,"exact":False,"override":False})
            continue
        verdict=r.get("verdict","")
        pred = "malicious" if "override" in verdict else verdict
        conf=r.get("confidence",0)
        sig=r.get("signals",{})
        # "resolved" = we actually got infrastructure (asn known OR cert OR age)
        got_infra = (sig.get("ip_primary_asn_org","UNKNOWN")!="UNKNOWN") or sig.get("tls_leaf_validity_days",0)>0 or sig.get("rdap_domain_age_days",0)>0
        is_override="override" in verdict
        is_mal = ("malware" in verdict) or ("phish" in verdict) or is_override
        is_exact = (true in verdict)
        if got_infra: resolved+=1
        if is_mal: binary_hit+=1
        if is_exact: exact_hit+=1
        rows.append({"d":d,"true":true,"pred":pred,"conf":conf,"resolved":got_infra,
                     "binary":is_mal,"exact":is_exact,"override":is_override,
                     "asn":sig.get("ip_primary_asn_org","—"),
                     "age":sig.get("rdap_domain_age_days","—"),
                     "campaign":(r.get("campaign") or {}).get("in_graph",False)})

    total=len(rows)
    detect_rate = 100*binary_hit/total if total else 0
    exact_rate = 100*exact_hit/total if total else 0
    res_rate = 100*resolved/total if total else 0
    overrides = sum(1 for x in rows if x["override"])

    write_html(rows, {
        "total":total,"detect":detect_rate,"exact":exact_rate,
        "resolved":resolved,"res_rate":res_rate,"overrides":overrides,
        "n_mal":len(mal),"n_phi":len(phi)
    })
    print(f"\nDONE. Detection rate (flagged malicious): {detect_rate:.1f}%")
    print(f"Exact-class match: {exact_rate:.1f}%  |  Resolved: {resolved}/{total}")
    print("Report written: blind_test_report.html")

def write_html(rows, st):
    ts=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    def badge(r):
        if r["pred"]=="error": return '<span class="b err">error</span>'
        if r["override"]: return '<span class="b ov">malicious · override</span>'
        if "malware" in r["pred"]: return '<span class="b mal">malware</span>'
        if "phish" in r["pred"]: return '<span class="b phi">phishing</span>'
        return '<span class="b ben">benign</span>'
    body=""
    for r in rows:
        hit = "✓" if r["binary"] else "✗"
        hitc = "ok" if r["binary"] else "no"
        body+=f"""<tr>
        <td class="dom">{r['d']}</td>
        <td><span class="t {r['true']}">{r['true']}</span></td>
        <td>{badge(r)}</td>
        <td class="mono">{r['conf']*100:.0f}%</td>
        <td class="mono dim">{r.get('asn','—')}</td>
        <td class="mono dim">{r.get('age','—')}</td>
        <td class="ctr {hitc}">{hit}</td></tr>"""

    html=f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Blind Test Report</title>
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
<style>
:root{{--bg:#0a0612;--ink:#f4f1fc;--ink2:#c4bce0;--dim:#8a82ad;--violet:#a374ff;
--safe:#3ee8b0;--warn:#ffc24d;--danger:#ff5a78;--line:rgba(180,150,255,.16);
--glass:rgba(40,30,72,.42);--mono:'JetBrains Mono',monospace;--disp:'Space Grotesk',sans-serif;}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#0a0612;color:var(--ink);font-family:var(--disp);padding:40px 28px 80px;
background-image:radial-gradient(ellipse 80% 50% at 50% -10%,rgba(124,92,255,.18),transparent 60%);min-height:100vh}}
.wrap{{max-width:1080px;margin:0 auto}}
h1{{font-size:30px;font-weight:600;letter-spacing:-.5px;margin-bottom:4px}}
.sub{{color:var(--dim);font-family:var(--mono);font-size:13px;margin-bottom:28px}}
.cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:14px}}
@media(max-width:720px){{.cards{{grid-template-columns:1fr 1fr}}}}
.card{{background:var(--glass);backdrop-filter:blur(20px);border:1px solid var(--line);border-radius:16px;padding:20px}}
.card .n{{font-family:var(--mono);font-size:32px;font-weight:700;line-height:1}}
.card .n.g{{color:var(--safe)}}.card .n.v{{color:var(--violet)}}.card .n.w{{color:var(--warn)}}
.card .c{{font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.6px;margin-top:8px}}
.note{{background:var(--glass);border:1px solid var(--line);border-radius:14px;padding:14px 18px;margin-bottom:22px;font-size:13.5px;color:var(--ink2);line-height:1.6}}
table{{width:100%;border-collapse:collapse;background:var(--glass);backdrop-filter:blur(20px);border:1px solid var(--line);border-radius:16px;overflow:hidden}}
th{{text-align:left;padding:13px 16px;font-size:11px;text-transform:uppercase;letter-spacing:.6px;color:var(--dim);border-bottom:1px solid var(--line);font-weight:600}}
td{{padding:12px 16px;border-bottom:1px solid rgba(120,90,200,.1);font-size:13.5px}}
tr:last-child td{{border-bottom:0}}
.dom{{font-family:var(--mono);font-size:13px;word-break:break-all;max-width:280px}}
.mono{{font-family:var(--mono)}} .dim{{color:var(--dim);font-size:12px}}
.ctr{{text-align:center;font-weight:700;font-size:16px}}
.ctr.ok{{color:var(--safe)}} .ctr.no{{color:var(--danger)}}
.t{{font-family:var(--mono);font-size:11px;padding:3px 9px;border-radius:6px}}
.t.malware{{background:rgba(255,90,120,.14);color:var(--danger)}}
.t.phishing{{background:rgba(255,194,77,.14);color:var(--warn)}}
.b{{font-family:var(--mono);font-size:11px;padding:4px 10px;border-radius:6px;white-space:nowrap}}
.b.mal{{background:rgba(255,90,120,.16);color:var(--danger)}}
.b.phi{{background:rgba(255,194,77,.16);color:var(--warn)}}
.b.ben{{background:rgba(62,232,176,.14);color:var(--safe)}}
.b.ov{{background:rgba(255,90,120,.2);color:var(--danger);border:1px solid rgba(255,90,120,.4)}}
.b.err{{background:rgba(120,120,140,.2);color:var(--dim)}}
.foot{{margin-top:24px;color:var(--dim);font-family:var(--mono);font-size:11px;text-align:center;line-height:1.8}}
</style></head><body><div class="wrap">
<h1>Blind Detection Test</h1>
<div class="sub">live feeds · URLhaus (malware) + OpenPhish (phishing) · {ts}</div>
<div class="cards">
  <div class="card"><div class="n g">{st['detect']:.0f}%</div><div class="c">flagged malicious</div></div>
  <div class="card"><div class="n v">{st['exact']:.0f}%</div><div class="c">exact class match</div></div>
  <div class="card"><div class="n">{st['total']}</div><div class="c">domains tested</div></div>
  <div class="card"><div class="n w">{st['overrides']}</div><div class="c">graph overrides</div></div>
</div>
<div class="note">
<b>How to read this.</b> Every domain here was pulled live from public threat feeds and is confirmed malicious —
so a correct result is the system flagging it as <b>malware</b> or <b>phishing</b> (the ✓ column).
"Flagged malicious" is the detection rate over all {st['total']} domains. "Exact class match" is the stricter
test of naming the right family. {st['resolved']}/{st['total']} domains still had live, resolvable infrastructure at test time
({st['res_rate']:.0f}%) — taken-down domains with no DNS/TLS give the model nothing to read and are expected to score weakly.
</div>
<table>
<thead><tr><th>domain</th><th>true</th><th>predicted</th><th>conf</th><th>ASN</th><th>age (d)</th><th>hit</th></tr></thead>
<tbody>{body}</tbody></table>
<div class="foot">Sentinel · infrastructure-only blind evaluation · generated against local /classify API</div>
</div></body></html>"""
    with open("blind_test_report.html","w",encoding="utf-8") as f:
        f.write(html)

if __name__=="__main__":
    main()
