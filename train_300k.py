# ═══════════════════════════════════════════════════════════════
# Phase 0 — Retrain production model at 100K/class (300K total)
# Based on train_large_data.ipynb — adds macro-F1 + model save
# ═══════════════════════════════════════════════════════════════

import json, os, math, gc, random
import pandas as pd
import numpy as np
from datetime import datetime, timezone
from collections import Counter

SAMPLES_PER_CLASS = 100000

FILES = [
    ("malware", "malware.json"),
    ("phishing", "phishing.json"),
    ("benign", "benign_umbrella.json"),
]

def extract(rec, label):
    d = rec.get("domain_name", "")
    dns = rec.get("dns") or {}
    rdap = rec.get("rdap") or {}
    tls = rec.get("tls") or {}
    ips = rec.get("ip_data") or []
    now = datetime.now(timezone.utc)
    f = {}
    f["dns_num_A"] = len(dns.get("A") or [])
    f["dns_num_AAAA"] = len(dns.get("AAAA") or [])
    f["dns_num_NS"] = len(dns.get("NS") or [])
    f["dns_num_MX"] = len(dns.get("MX") or [])
    f["dns_num_TXT"] = len(dns.get("TXT") or [])
    f["dns_has_CNAME"] = 1 if dns.get("CNAME") else 0
    f["dns_has_SOA"] = 1 if dns.get("SOA") else 0
    f["dns_has_MX"] = 1 if f["dns_num_MX"] > 0 else 0
    f["dns_has_TXT"] = 1 if f["dns_num_TXT"] > 0 else 0
    f["rdap_available"] = 1 if rdap else 0
    f["rdap_domain_age_days"] = 0
    f["rdap_reg_period_days"] = 0
    f["rdap_days_since_change"] = 0
    rs = str(rdap.get("registration_date","") or "")
    es = str(rdap.get("expiration_date","") or "")
    cs = str(rdap.get("last_changed_date","") or "")
    if rs:
        try: f["rdap_domain_age_days"] = (now - datetime.fromisoformat(rs.replace("Z","+00:00"))).days
        except: pass
    if es and rs:
        try: f["rdap_reg_period_days"] = (datetime.fromisoformat(es.replace("Z","+00:00")) - datetime.fromisoformat(rs.replace("Z","+00:00"))).days
        except: pass
    if cs:
        try: f["rdap_days_since_change"] = (now - datetime.fromisoformat(cs.replace("Z","+00:00"))).days
        except: pass
    rfl = ["handle","name","registration_date","expiration_date","last_changed_date","entities","nameservers"]
    fp = sum(1 for k in rfl if rdap.get(k))
    f["rdap_completeness"] = round(fp/len(rfl),4) if rdap else 0
    f["rdap_has_dnssec"] = 1 if rdap.get("dnssec") else 0
    f["rdap_num_entities"] = len(rdap.get("entities") or [])
    f["rdap_num_nameservers"] = len(rdap.get("nameservers") or [])
    f["rdap_num_status"] = len(rdap.get("status") or [])
    f["tls_available"] = 1 if tls else 0
    f["tls_protocol_num"] = {"TLSv1.3":3,"TLSv1.2":2,"TLSv1.1":1}.get(str(tls.get("protocol","")),0)
    certs = tls.get("certificates") or []
    f["tls_num_certs"] = len(certs)
    f["tls_leaf_validity_days"] = 0
    f["tls_leaf_ext_count"] = 0
    f["tls_is_self_signed"] = 0
    f["tls_has_lets_encrypt"] = 0
    if certs:
        c0 = certs[0]
        f["tls_leaf_validity_days"] = c0.get("valid_len",0) or 0
        f["tls_leaf_ext_count"] = c0.get("extension_count",0) or 0
        f["tls_is_self_signed"] = 1 if c0.get("is_root") else 0
        org = str(c0.get("organization","") or "")
        f["tls_has_lets_encrypt"] = 1 if "Let's Encrypt" in org or "ISRG" in org else 0
    f["ip_num_total"] = len(ips)
    ct, an = set(), set()
    pc, pa = "UNKNOWN", "UNKNOWN"
    for ip in ips:
        g = ip.get("geo") or {}; a = ip.get("asn") or {}
        cc = g.get("country_code"); ao = a.get("as_org")
        if cc: ct.add(cc); pc = cc if pc=="UNKNOWN" else pc
        if ao: an.add(ao); pa = ao if pa=="UNKNOWN" else pa
    f["ip_num_unique_countries"] = len(ct)
    f["ip_num_unique_asns"] = len(an)
    f["ip_single_country"] = 1 if len(ct)<=1 else 0
    f["ip_primary_country"] = pc
    f["ip_primary_asn_org"] = pa
    nm = d.split(".")[0] if "." in d else d
    fr = Counter(nm)
    ent = -sum((v/len(nm))*math.log2(v/len(nm)) for v in fr.values()) if nm else 0
    dg = sum(1 for c in nm if c.isdigit())
    f["domain_name_length"] = len(d)
    f["domain_name_entropy"] = round(ent,4)
    f["domain_num_dots"] = d.count(".")
    f["domain_has_digits"] = 1 if dg>0 else 0
    f["domain_digit_ratio"] = round(dg/len(nm),4) if nm else 0
    f["domain_has_hyphen"] = 1 if "-" in nm else 0
    f["label"] = label
    return f


def process_file(filename, label, max_samples):
    size_gb = os.path.getsize(filename) / (1024**3)
    print(f"\n{'='*55}")
    print(f"  {label.upper()} — {filename} ({size_gb:.1f} GB) — target {max_samples}")
    print(f"{'='*55}")
    results = []

    if size_gb > 3.0:
        print("  Mode: CHUNKED STREAMING")
        chunk_size = 50 * 1024 * 1024
        buffer = ""; depth = 0; in_string = False; escape = False
        obj_start = None; record_count = 0; extracted = 0
        est_total = int(os.path.getsize(filename) / 15000)
        step = max(1, est_total // max_samples)
        print(f"  ~{est_total} records, sampling every ~{step}th")
        with open(filename, 'r', encoding='utf-8') as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk: break
                for ch in chunk:
                    if escape: escape = False; continue
                    if ch == '\\' and in_string: escape = True; continue
                    if ch == '"': in_string = not in_string; continue
                    if in_string: continue
                    if ch == '{':
                        depth += 1
                        if depth == 2:
                            obj_start = 0; buffer = "{"; continue
                    elif ch == '}':
                        depth -= 1
                        if depth == 1 and obj_start is not None:
                            buffer += "}"; record_count += 1
                            if record_count % step == 0 and extracted < max_samples:
                                try:
                                    rec = json.loads(buffer)
                                    results.append(extract(rec, label))
                                    extracted += 1
                                    if extracted % 5000 == 0:
                                        print(f"  ok {extracted}/{max_samples}")
                                except: pass
                            buffer = ""; obj_start = None
                            if extracted >= max_samples: break
                            continue
                    if obj_start is not None: buffer += ch
                if extracted >= max_samples: break
        print(f"  Scanned {record_count}, extracted {extracted}")
    else:
        print("  Mode: LOAD + SAMPLE")
        with open(filename, 'r', encoding='utf-8') as fh:
            records = json.load(fh)
        total = len(records)
        print(f"  Loaded {total} records")
        indices = sorted(random.sample(range(total), min(max_samples, total)))
        for i, idx in enumerate(indices):
            try: results.append(extract(records[idx], label))
            except: pass
            if (i+1) % 10000 == 0: print(f"  ok {i+1}/{len(indices)}")
        del records; gc.collect()
    print(f"  Result: {len(results)} features")
    return results


print("="*55)
print(f"  TRAINING: {SAMPLES_PER_CLASS} x 3 = {SAMPLES_PER_CLASS*3} domains")
print("="*55)
random.seed(42)
all_rows = []
for label, fn in FILES:
    if not os.path.exists(fn):
        print(f"  WARNING: {fn} not found!"); continue
    rows = process_file(fn, label, SAMPLES_PER_CLASS)
    all_rows.extend(rows); del rows; gc.collect()
    print(f"  Running total: {len(all_rows)}")

df = pd.DataFrame(all_rows)
del all_rows; gc.collect()
print(f"\n  Dataset: {len(df)} domains | {df['label'].value_counts().to_dict()}")
df.to_csv(f"features_{len(df)}.csv", index=False)
print(f"  Saved features_{len(df)}.csv")

from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, f1_score
import joblib

le_c, le_a = LabelEncoder(), LabelEncoder()
df['ip_primary_country_enc'] = le_c.fit_transform(df['ip_primary_country'].fillna('UNKNOWN').astype(str))
df['ip_primary_asn_org_enc'] = le_a.fit_transform(df['ip_primary_asn_org'].fillna('UNKNOWN').astype(str))

fc = ['dns_num_A','dns_num_AAAA','dns_num_NS','dns_num_MX','dns_num_TXT','dns_has_CNAME','dns_has_SOA','dns_has_MX','dns_has_TXT','rdap_available','rdap_domain_age_days','rdap_reg_period_days','rdap_days_since_change','rdap_completeness','rdap_has_dnssec','rdap_num_entities','rdap_num_nameservers','rdap_num_status','tls_available','tls_protocol_num','tls_num_certs','tls_leaf_validity_days','tls_leaf_ext_count','tls_is_self_signed','tls_has_lets_encrypt','ip_num_total','ip_num_unique_countries','ip_num_unique_asns','ip_single_country','ip_primary_country_enc','ip_primary_asn_org_enc','domain_name_length','domain_name_entropy','domain_num_dots','domain_has_digits','domain_digit_ratio','domain_has_hyphen']

X = df[fc].fillna(0); y = df['label']
X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.4, random_state=42, stratify=y)
print(f"\n  Train: {len(X_tr)} | Test: {len(X_te)}")

model = HistGradientBoostingClassifier(max_iter=300, max_leaf_nodes=63, learning_rate=0.05, min_samples_leaf=20, random_state=42, early_stopping=True, validation_fraction=0.15, n_iter_no_change=15)
print("  Training...")
model.fit(X_tr, y_tr)

pred = model.predict(X_te)
acc = accuracy_score(y_te, pred)
macro_f1 = f1_score(y_te, pred, average='macro')
print(f"\n{'='*55}")
print(f"  ACCURACY:  {acc*100:.2f}%")
print(f"  MACRO F1:  {macro_f1*100:.2f}%")
print(f"{'='*55}")
print(classification_report(y_te, pred))

# Save model + encoders (proper, reloadable)
joblib.dump({'model': model, 'le_country': le_c, 'le_asn': le_a, 'features': fc}, 'model_production.joblib')
print(f"  Saved model_production.joblib")

# JSON export (zero-dependency, for Vercel/anywhere)
trees = []
for it in model._predictors:
    tr = []
    for t in it:
        nl = [{"v":round(float(n["value"]),8),"f":int(n["feature_idx"]),"t":round(float(n["num_threshold"]),8),"l":int(n["left"]),"r":int(n["right"]),"m":int(n["missing_go_to_left"]),"e":int(n["is_leaf"])} for n in t.nodes]
        tr.append(nl)
    trees.append(tr)
md = {"b":model._baseline_prediction[0].tolist(),"t":trees,"c":model.classes_.tolist(),"flat":True,"n_features":37,"n_train":len(X_tr),"accuracy":round(acc,4),"macro_f1":round(macro_f1,4)}
with open('model_trees.json','w') as f: json.dump(md,f)
print(f"  Saved model_trees.json ({os.path.getsize('model_trees.json')/1024:.0f} KB)")
print("\n  PHASE 0 COMPLETE")
