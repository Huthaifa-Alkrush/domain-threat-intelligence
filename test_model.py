import joblib, pandas as pd

# Load the saved bundle
bundle = joblib.load('model_production.joblib')
model = bundle['model']
fc = bundle['features']
print("Model loaded. Expects", len(fc), "features")
print("Classes:", list(model.classes_))

# Take 5 known rows from the dataset and score them
df = pd.read_csv('features_full_3class.csv')

# Re-encode the two categorical columns the same way training did
from sklearn.preprocessing import LabelEncoder
le_c = bundle['le_country']; le_a = bundle['le_asn']

def encode_country(v):
    v = str(v) if pd.notna(v) else 'UNKNOWN'
    return le_c.transform([v])[0] if v in le_c.classes_ else le_c.transform(['UNKNOWN'])[0]
def encode_asn(v):
    v = str(v) if pd.notna(v) else 'UNKNOWN'
    return le_a.transform([v])[0] if v in le_a.classes_ else le_a.transform(['UNKNOWN'])[0]

sample = df.sample(5, random_state=1).copy()
sample['ip_primary_country_enc'] = sample['ip_primary_country'].apply(encode_country)
sample['ip_primary_asn_org_enc'] = sample['ip_primary_asn_org'].apply(encode_asn)

X = sample[fc].fillna(0)
preds = model.predict(X)
probs = model.predict_proba(X)

print("\n--- Predictions vs true labels ---")
for i in range(5):
    true = sample.iloc[i]['label']
    pred = preds[i]
    conf = probs[i].max()
    mark = "OK" if true == pred else "XX"
    print(f"  [{mark}] true={true:10s} pred={pred:10s} conf={conf:.3f}")

