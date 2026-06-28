import json, math, random, csv
from datetime import datetime, timezone
from collections import Counter

COLS = ['dns_num_A','dns_num_AAAA','dns_num_NS','dns_num_MX','dns_num_TXT','dns_has_CNAME','dns_has_SOA','dns_has_MX','dns_has_TXT','rdap_available','rdap_domain_age_days','rdap_reg_period_days','rdap_days_since_change','rdap_completeness','rdap_has_dnssec','rdap_num_entities','rdap_num_nameservers','rdap_num_status','tls_available','tls_protocol_num','tls_num_certs','tls_leaf_validity_days','tls_leaf_ext_count','tls_is_self_signed','tls_has_lets_encrypt','ip_num_total','ip_num_unique_countries','ip_num_unique_asns','ip_single_country','ip_primary_country','ip_primary_asn_org','domain_name_length','domain_name_entropy','domain_num_dots','domain_has_digits','domain_digit_ratio','domain_has_hyphen','label']

def extract(rec, label):
    d=rec.get("domain_name",""); dns=rec.get("dns") or {}; rdap=rec.get("rdap") or {}
    tls=rec.get("tls") or {}; ips=rec.get("ip_data") or []; now=datetime.now(timezone.utc)
    f={}
    f["dns_num_A"]=len(dns.get("A") or []); f["dns_num_AAAA"]=len(dns.get("AAAA") or [])
    f["dns_num_NS"]=len(dns.get("NS") or []); f["dns_num_MX"]=len(dns.get("MX") or [])
    f["dns_num_TXT"]=len(dns.get("TXT") or []); f["dns_has_CNAME"]=1 if dns.get("CNAME") else 0
    f["dns_has_SOA"]=1 if dns.get("SOA") else 0; f["dns_has_MX"]=1 if f["dns_num_MX"]>0 else 0
    f["dns_has_TXT"]=1 if f["dns_num_TXT"]>0 else 0; f["rdap_available"]=1 if rdap else 0
    f["rdap_domain_age_days"]=0; f["rdap_reg_period_days"]=0; f["rdap_days_since_change"]=0
    rs=str(rdap.get("registration_date","") or ""); es=str(rdap.get("expiration_date","") or ""); cs=str(rdap.get("last_changed_date","") or "")
    if rs:
        try: f["rdap_domain_age_days"]=(now-datetime.fromisoformat(rs.replace("Z","+00:00"))).days
        except: pass
    if es and rs:
        try: f["rdap_reg_period_days"]=(datetime.fromisoformat(es.replace("Z","+00:00"))-datetime.fromisoformat(rs.replace("Z","+00:00"))).days
        except: pass
    if cs:
        try: f["rdap_days_since_change"]=(now-datetime.fromisoformat(cs.replace("Z","+00:00"))).days
        except: pass
    rfl=["handle","name","registration_date","expiration_date","last_changed_date","entities","nameservers"]
    fp=sum(1 for k in rfl if rdap.get(k)); f["rdap_completeness"]=round(fp/len(rfl),4) if rdap else 0
    f["rdap_has_dnssec"]=1 if rdap.get("dnssec") else 0; f["rdap_num_entities"]=len(rdap.get("entities") or [])
    f["rdap_num_nameservers"]=len(rdap.get("nameservers") or []); f["rdap_num_status"]=len(rdap.get("status") or [])
    f["tls_available"]=1 if tls else 0; f["tls_protocol_num"]={"TLSv1.3":3,"TLSv1.2":2,"TLSv1.1":1}.get(str(tls.get("protocol","")),0)
    certs=tls.get("certificates") or []; f["tls_num_certs"]=len(certs)
    f["tls_leaf_validity_days"]=0; f["tls_leaf_ext_count"]=0; f["tls_is_self_signed"]=0; f["tls_has_lets_encrypt"]=0
    if certs:
        c0=certs[0]; f["tls_leaf_validity_days"]=c0.get("valid_len",0) or 0
        f["tls_leaf_ext_count"]=c0.get("extension_count",0) or 0; f["tls_is_self_signed"]=1 if c0.get("is_root") else 0
        org=str(c0.get("organization","") or ""); f["tls_has_lets_encrypt"]=1 if "Let's Encrypt" in org or "ISRG" in org else 0
    f["ip_num_total"]=len(ips); ct,an=set(),set(); pc,pa="UNKNOWN","UNKNOWN"
    for ip in ips:
        g=ip.get("geo") or {}; a=ip.get("asn") or {}; cc=g.get("country_code"); ao=a.get("as_org")
        if cc: ct.add(cc); pc=cc if pc=="UNKNOWN" else pc
        if ao: an.add(ao); pa=ao if pa=="UNKNOWN" else pa
    f["ip_num_unique_countries"]=len(ct); f["ip_num_unique_asns"]=len(an)
    f["ip_single_country"]=1 if len(ct)<=1 else 0; f["ip_primary_country"]=pc; f["ip_primary_asn_org"]=pa
    nm=d.split(".")[0] if "." in d else d; fr=Counter(nm)
    ent=-sum((v/len(nm))*math.log2(v/len(nm)) for v in fr.values()) if nm else 0
    dg=sum(1 for c in nm if c.isdigit())
    f["domain_name_length"]=len(d); f["domain_name_entropy"]=round(ent,4); f["domain_num_dots"]=d.count(".")
    f["domain_has_digits"]=1 if dg>0 else 0; f["domain_digit_ratio"]=round(dg/len(nm),4) if nm else 0
    f["domain_has_hyphen"]=1 if "-" in nm else 0; f["label"]=label
    return f

# Robust streaming: track brace depth correctly, ignore the outer [ ]
# A record is a top-level object inside the array → starts when depth goes 0→1
def stream_records(path):
    buf = ""
    depth = 0
    in_str = False
    esc = False
    started = False
    with open(path, "r", encoding="utf-8") as fh:
        while True:
            chunk = fh.read(1024 * 1024)  # 1MB chunks
            if not chunk:
                break
            for ch in chunk:
                if started:
                    buf += ch
                if esc:
                    esc = False
                    continue
                if ch == "\\" and in_str:
                    esc = True
                    continue
                if ch == '"':
                    in_str = not in_str
                    continue
                if in_str:
                    continue
                if ch == "{":
                    if depth == 0:
                        started = True
                        buf = "{"
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0 and started:
                        try:
                            yield json.loads(buf)
                        except json.JSONDecodeError:
                            pass
                        buf = ""
                        started = False

TARGET = 100000
print("Streaming benign_umbrella.json (memory-safe, 1MB chunks)...")
# sample every Nth record to spread across the file
est_total = 405026
step = max(1, est_total // TARGET)
print(f"  ~{est_total} records, taking every {step}")

random.seed(42)
written = 0
seen = 0
with open("features_benign.csv", "w", newline="", encoding="utf-8") as out:
    w = csv.DictWriter(out, fieldnames=COLS); w.writeheader()
    for rec in stream_records("benign_umbrella.json"):
        seen += 1
        if seen % step != 0:
            continue
        if written >= TARGET:
            break
        try:
            w.writerow(extract(rec, "benign")); written += 1
            if written % 5000 == 0:
                print(f"  ok {written}/{TARGET}  (scanned {seen})")
        except:
            pass
print(f"\nDONE → features_benign.csv ({written} benign rows, scanned {seen})")
