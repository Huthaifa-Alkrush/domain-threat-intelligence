import sys, joblib, numpy as np
import pandas as pd
from feat_all import fetch_all_features

bundle = joblib.load('model_production.joblib')
model = bundle['model']; le_c = bundle['le_country']; le_a = bundle['le_asn']
FEATURES = bundle['features']; CLASSES = list(model.classes_)

def enc(le, v):
    v = str(v) if v else 'UNKNOWN'
    return int(le.transform([v])[0]) if v in le.classes_ else int(le.transform(['UNKNOWN'])[0])

def classify(domain):
    raw = fetch_all_features(domain, verbose=True)
    raw['ip_primary_country_enc'] = enc(le_c, raw.get('ip_primary_country'))
    raw['ip_primary_asn_org_enc'] = enc(le_a, raw.get('ip_primary_asn_org'))
    x = pd.DataFrame([[raw.get(f, 0) for f in FEATURES]], columns=FEATURES)
    probs = model.predict_proba(x)[0]
    idx = int(np.argmax(probs))
    return CLASSES[idx], float(probs[idx]), {CLASSES[i]: round(float(probs[i]),4) for i in range(len(CLASSES))}, raw

if __name__ == "__main__":
    domain = sys.argv[1] if len(sys.argv) > 1 else "google.com"
    print(f"\nClassifying: {domain}\n{'-'*40}")
    verdict, conf, probs, raw = classify(domain)
    print(f"\n{'='*40}")
    print(f"  VERDICT:    {verdict.upper()}")
    print(f"  CONFIDENCE: {conf:.1%}")
    print(f"  breakdown:  {probs}")
    print(f"{'='*40}")
    # show the key signals that drove it
    print(f"  domain age (days):  {raw.get('rdap_domain_age_days')}")
    print(f"  reg period (days):  {raw.get('rdap_reg_period_days')}")
    print(f"  TLS Let's Encrypt:  {raw.get('tls_has_lets_encrypt')}")
    print(f"  ASN org:            {raw.get('ip_primary_asn_org')}")
    print(f"  cert validity days: {raw.get('tls_leaf_validity_days')}")
