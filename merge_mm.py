import pandas as pd

mp = pd.read_csv("features_full_3class_mm.csv")
# keep only the complete malware + phishing (drop the partial benign from crashed run)
mp = mp[mp['label'].isin(['malware','phishing'])]
print(f"malware+phishing: {len(mp)} | {mp['label'].value_counts().to_dict()}")

bn = pd.read_csv("features_benign_mm.csv")
print(f"benign: {len(bn)}")

df = pd.concat([mp, bn], ignore_index=True)
print(f"TOTAL: {len(df)} | {df['label'].value_counts().to_dict()}")

df.to_csv("features_aligned.csv", index=False)
print("Saved features_aligned.csv")

# verify ASN names are now production-style
print("\nTop ASN names:")
print(df['ip_primary_asn_org'].value_counts().head(8))
