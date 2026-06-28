import pandas as pd, json, os
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, f1_score
import joblib

# features_300000.csv has malware+phishing (200K). features_benign.csv has benign (92K).
print("Loading the two CSVs...")
mp = pd.read_csv("features_300000.csv")     # malware + phishing
bn = pd.read_csv("features_benign.csv")     # benign

print(f"  malware+phishing: {len(mp)} | {mp['label'].value_counts().to_dict()}")
print(f"  benign: {len(bn)}")

df = pd.concat([mp, bn], ignore_index=True)
del mp, bn
print(f"\n  TOTAL: {len(df)} | {df['label'].value_counts().to_dict()}")

# Save the real, complete 3-class dataset
df.to_csv("features_full_3class.csv", index=False)
print(f"  Saved features_full_3class.csv")

# Encode the two categorical columns
le_c, le_a = LabelEncoder(), LabelEncoder()
df['ip_primary_country_enc'] = le_c.fit_transform(df['ip_primary_country'].fillna('UNKNOWN').astype(str))
df['ip_primary_asn_org_enc'] = le_a.fit_transform(df['ip_primary_asn_org'].fillna('UNKNOWN').astype(str))

fc = ['dns_num_A','dns_num_AAAA','dns_num_NS','dns_num_MX','dns_num_TXT','dns_has_CNAME','dns_has_SOA','dns_has_MX','dns_has_TXT','rdap_available','rdap_domain_age_days','rdap_reg_period_days','rdap_days_since_change','rdap_completeness','rdap_has_dnssec','rdap_num_entities','rdap_num_nameservers','rdap_num_status','tls_available','tls_protocol_num','tls_num_certs','tls_leaf_validity_days','tls_leaf_ext_count','tls_is_self_signed','tls_has_lets_encrypt','ip_num_total','ip_num_unique_countries','ip_num_unique_asns','ip_single_country','ip_primary_country_enc','ip_primary_asn_org_enc','domain_name_length','domain_name_entropy','domain_num_dots','domain_has_digits','domain_digit_ratio','domain_has_hyphen']

X = df[fc].fillna(0); y = df['label']
X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.4, random_state=42, stratify=y)
print(f"\n  Train: {len(X_tr)} | Test: {len(X_te)}")

model = HistGradientBoostingClassifier(max_iter=300, max_leaf_nodes=63, learning_rate=0.05, min_samples_leaf=20, random_state=42, early_stopping=True, validation_fraction=0.15, n_iter_no_change=15)
print("  Training (3 classes)...")
model.fit(X_tr, y_tr)

pred = model.predict(X_te)
acc = accuracy_score(y_te, pred)
macro_f1 = f1_score(y_te, pred, average='macro')
print(f"\n{'='*55}")
print(f"  ACCURACY:  {acc*100:.2f}%")
print(f"  MACRO F1:  {macro_f1*100:.2f}%")
print(f"{'='*55}")
print(classification_report(y_te, pred))

# Save reloadable model + encoders + feature list
joblib.dump({'model': model, 'le_country': le_c, 'le_asn': le_a, 'features': fc}, 'model_production.joblib')
print("  Saved model_production.joblib")

# JSON export for zero-dependency serving
trees = []
for it in model._predictors:
    tr = []
    for t in it:
        nl = [{"v":round(float(n["value"]),8),"f":int(n["feature_idx"]),"t":round(float(n["num_threshold"]),8),"l":int(n["left"]),"r":int(n["right"]),"m":int(n["missing_go_to_left"]),"e":int(n["is_leaf"])} for n in t.nodes]
        tr.append(nl)
    trees.append(tr)
md = {"b":model._baseline_prediction[0].tolist(),"t":trees,"c":model.classes_.tolist(),"flat":True,"n_features":37,"n_train":len(X_tr),"accuracy":round(acc,4),"macro_f1":round(macro_f1,4)}
with open('model_trees.json','w') as f: json.dump(md, f)
print(f"  Saved model_trees.json ({os.path.getsize('model_trees.json')/1024:.0f} KB)")

# Save the category mappings (needed in production for encoding live domains)
mappings = {
    'country': {c: int(i) for i, c in enumerate(le_c.classes_)},
    'asn': {a: int(i) for i, a in enumerate(le_a.classes_)}
}
with open('category_mappings.json','w') as f: json.dump(mappings, f)
print(f"  Saved category_mappings.json")
print("\n  PHASE 0 COMPLETE — 3-class production model ready")

