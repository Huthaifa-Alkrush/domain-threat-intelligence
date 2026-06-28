import pandas as pd, json, numpy as np
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, f1_score
import joblib

df = pd.read_csv("features_aligned.csv")
print(f"Rows: {len(df)} | {df['label'].value_counts().to_dict()}")

le_c, le_a = LabelEncoder(), LabelEncoder()
df['ip_primary_country_enc'] = le_c.fit_transform(df['ip_primary_country'].fillna('UNKNOWN').astype(str))
df['ip_primary_asn_org_enc'] = le_a.fit_transform(df['ip_primary_asn_org'].fillna('UNKNOWN').astype(str))

fc = ['dns_num_A','dns_num_AAAA','dns_num_NS','dns_num_MX','dns_num_TXT','dns_has_CNAME','dns_has_SOA','dns_has_MX','dns_has_TXT','rdap_available','rdap_domain_age_days','rdap_reg_period_days','rdap_days_since_change','rdap_completeness','rdap_has_dnssec','rdap_num_entities','rdap_num_nameservers','rdap_num_status','tls_available','tls_protocol_num','tls_num_certs','tls_leaf_validity_days','tls_leaf_ext_count','tls_is_self_signed','tls_has_lets_encrypt','ip_num_total','ip_num_unique_countries','ip_num_unique_asns','ip_single_country','ip_primary_country_enc','ip_primary_asn_org_enc','domain_name_length','domain_name_entropy','domain_num_dots','domain_has_digits','domain_digit_ratio','domain_has_hyphen']

X = df[fc].fillna(0); y = df['label']
X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.4, random_state=42, stratify=y)
print(f"Train: {len(X_tr)} | Test: {len(X_te)}")

model = HistGradientBoostingClassifier(max_iter=300, max_leaf_nodes=63, learning_rate=0.05, min_samples_leaf=20, random_state=42, early_stopping=True, validation_fraction=0.15, n_iter_no_change=15)
print("Training...")
model.fit(X_tr, y_tr)

pred = model.predict(X_te)
acc = accuracy_score(y_te, pred); mf1 = f1_score(y_te, pred, average='macro')
print(f"\n{'='*55}\n  ACCURACY: {acc*100:.2f}%   MACRO F1: {mf1*100:.2f}%\n{'='*55}")
print(classification_report(y_te, pred))

joblib.dump({'model': model, 'le_country': le_c, 'le_asn': le_a, 'features': fc}, 'model_production.joblib')
print("Saved model_production.joblib")

trees=[]
for it in model._predictors:
    tr=[]
    for t in it:
        tr.append([{"v":round(float(n["value"]),8),"f":int(n["feature_idx"]),"t":round(float(n["num_threshold"]),8),"l":int(n["left"]),"r":int(n["right"]),"m":int(n["missing_go_to_left"]),"e":int(n["is_leaf"])} for n in t.nodes])
    trees.append(tr)
json.dump({"b":model._baseline_prediction[0].tolist(),"t":trees,"c":model.classes_.tolist(),"flat":True,"n_features":37,"n_train":len(X_tr),"accuracy":round(acc,4),"macro_f1":round(mf1,4)}, open('model_trees.json','w'))
json.dump({'country':{c:int(i) for i,c in enumerate(le_c.classes_)},'asn':{a:int(i) for i,a in enumerate(le_a.classes_)}}, open('category_mappings.json','w'))
print("Saved model_trees.json + category_mappings.json")
print("\nFINAL ALIGNED MODEL READY")
