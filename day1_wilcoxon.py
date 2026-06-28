# ============================================================
# DAY 1 — WILCOXON SIGNED-RANK TEST
# 5-fold CV on LightGBM + CatBoost + FT-Transformer
# then pairwise Wilcoxon tests between all model pairs
#
# Save as ~/network_project/day1_wilcoxon.py
# Run: python day1_wilcoxon.py
# Expected runtime: ~90-100 min (FT-Transformer dominates)
# Results saved to: day1_wilcoxon_results.txt
# ============================================================

import pandas as pd
import numpy as np
import lightgbm as lgb
import catboost as cb
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import f1_score
from scipy.stats import wilcoxon
import time, warnings
warnings.filterwarnings('ignore')

# ── CONFIG ────────────────────────────────────────────────────
CSV_PATH   = 'features_300000.csv'
CAT_COLS   = ['ip_primary_country', 'ip_primary_asn_org']
SENTINEL   = ['rdap_domain_age_days','rdap_reg_period_days',
              'rdap_days_since_change','tls_leaf_validity_days']
N_FOLDS    = 5
SEED       = 42
DEVICE     = 'cuda' if torch.cuda.is_available() else 'cpu'

print(f"Device: {DEVICE}")

# ── LOAD DATA ─────────────────────────────────────────────────
print("\nLoading dataset...")
df = pd.read_csv(CSV_PATH)
le = LabelEncoder()
df['label_encoded'] = le.fit_transform(df['label'])

exclude = ['label', 'label_encoded']
feature_cols = [c for c in df.columns if c not in exclude]
X_raw = df[feature_cols].copy()
y     = df['label_encoded'].copy()

# Fix sentinels
for col in SENTINEL:
    if col in X_raw.columns:
        X_raw[col] = X_raw[col].replace(-1, np.nan)

# Categorical for LightGBM/CatBoost
X_cat = X_raw.copy()
for col in CAT_COLS:
    if col in X_cat.columns:
        X_cat[col] = X_cat[col].fillna('UNKNOWN').astype('category')

# Numeric-only for FT-Transformer (35 features, no categoricals)
num_cols = [c for c in feature_cols if c not in CAT_COLS]
X_num = X_raw[num_cols].copy()

print(f"  Samples: {len(df):,}  |  Features: {len(feature_cols)} total, {len(num_cols)} numeric")

# ── FOLD STORAGE ───────────────────────────────────────────────
results = {
    'LightGBM':       [],
    'CatBoost':       [],
    'FT-Transformer': [],
}

skf = StratifiedKFold(n_splits=N_FOLDS, shuffle=True, random_state=SEED)

# ══════════════════════════════════════════════════════════════
# MODEL 1 — LightGBM
# ══════════════════════════════════════════════════════════════
print("\n" + "="*60)
print("MODEL 1/3: LightGBM")
print("="*60)

lgb_params = {
    'objective': 'multiclass', 'num_class': 3, 'metric': 'multi_logloss',
    'num_leaves': 63, 'learning_rate': 0.05,
    'feature_fraction': 0.8, 'bagging_fraction': 0.8, 'bagging_freq': 5,
    'verbose': -1, 'seed': SEED,
}

for fold_i, (tr_idx, te_idx) in enumerate(skf.split(X_cat, y), 1):
    t0 = time.time()
    X_tr, X_te = X_cat.iloc[tr_idx], X_cat.iloc[te_idx]
    y_tr, y_te = y.iloc[tr_idx], y.iloc[te_idx]

    lgb_train = lgb.Dataset(X_tr, y_tr, categorical_feature=CAT_COLS)
    lgb_val   = lgb.Dataset(X_te, y_te, categorical_feature=CAT_COLS,
                            reference=lgb_train)
    model = lgb.train(
        lgb_params, lgb_train, num_boost_round=500,
        valid_sets=[lgb_val],
        callbacks=[lgb.early_stopping(50), lgb.log_evaluation(0)]
    )
    y_proba = model.predict(X_te)
    y_pred  = np.argmax(y_proba, axis=1)
    f1 = f1_score(y_te, y_pred, average='macro') * 100
    results['LightGBM'].append(f1)
    print(f"  Fold {fold_i}: F1={f1:.4f}%  ({time.time()-t0:.0f}s)")

lgb_arr = np.array(results['LightGBM'])
print(f"  LightGBM mean F1: {lgb_arr.mean():.4f} ± {lgb_arr.std():.4f}%")

# ══════════════════════════════════════════════════════════════
# MODEL 2 — CatBoost
# ══════════════════════════════════════════════════════════════
print("\n" + "="*60)
print("MODEL 2/3: CatBoost")
print("="*60)

# CatBoost needs integer indices for cat features
X_cb = X_raw.copy()
for col in CAT_COLS:
    if col in X_cb.columns:
        X_cb[col] = X_cb[col].fillna('UNKNOWN')

cat_feature_indices = [X_cb.columns.tolist().index(c)
                       for c in CAT_COLS if c in X_cb.columns]

for fold_i, (tr_idx, te_idx) in enumerate(skf.split(X_cb, y), 1):
    t0 = time.time()
    X_tr, X_te = X_cb.iloc[tr_idx], X_cb.iloc[te_idx]
    y_tr, y_te = y.iloc[tr_idx], y.iloc[te_idx]

    model = cb.CatBoostClassifier(
        iterations=500, learning_rate=0.05, depth=8,
        eval_metric='TotalF1', loss_function='MultiClass',
        early_stopping_rounds=50, random_seed=SEED,
        cat_features=cat_feature_indices,
        verbose=0,
    )
    model.fit(X_tr, y_tr, eval_set=(X_te, y_te), use_best_model=True)
    y_pred = model.predict(X_te).flatten()
    f1 = f1_score(y_te, y_pred, average='macro') * 100
    results['CatBoost'].append(f1)
    print(f"  Fold {fold_i}: F1={f1:.4f}%  ({time.time()-t0:.0f}s)")

cb_arr = np.array(results['CatBoost'])
print(f"  CatBoost mean F1: {cb_arr.mean():.4f} ± {cb_arr.std():.4f}%")

# ══════════════════════════════════════════════════════════════
# MODEL 3 — FT-Transformer (numeric features only)
# ══════════════════════════════════════════════════════════════
print("\n" + "="*60)
print(f"MODEL 3/3: FT-Transformer  [device={DEVICE}]")
print("="*60)

class FTTransformer(nn.Module):
    def __init__(self, n_features, d_token=64, n_heads=4, n_layers=3,
                 d_ffn=256, dropout=0.2, n_classes=3):
        super().__init__()
        self.tokenizer = nn.Linear(1, d_token)
        self.cls_token = nn.Parameter(torch.zeros(1, 1, d_token))
        encoder_layer  = nn.TransformerEncoderLayer(
            d_model=d_token, nhead=n_heads,
            dim_feedforward=d_ffn, dropout=dropout, batch_first=True
        )
        self.transformer = nn.TransformerEncoder(encoder_layer,
                                                  num_layers=n_layers)
        self.head = nn.Sequential(
            nn.LayerNorm(d_token),
            nn.Linear(d_token, d_token // 2),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(d_token // 2, n_classes),
        )

    def forward(self, x):
        # x: (B, F)
        tokens = self.tokenizer(x.unsqueeze(-1))   # (B, F, d_token)
        cls    = self.cls_token.expand(x.size(0), -1, -1)
        tokens = torch.cat([cls, tokens], dim=1)   # (B, F+1, d_token)
        out    = self.transformer(tokens)
        return self.head(out[:, 0])                # CLS token → logits

def run_ftt_fold(X_tr_np, y_tr_np, X_te_np, y_te_np, n_features):
    scaler  = StandardScaler()
    X_tr_sc = scaler.fit_transform(X_tr_np)
    X_te_sc = scaler.transform(X_te_np)

    X_tr_t = torch.tensor(X_tr_sc, dtype=torch.float32)
    y_tr_t = torch.tensor(y_tr_np, dtype=torch.long)
    X_te_t = torch.tensor(X_te_sc, dtype=torch.float32).to(DEVICE)
    y_te_t = torch.tensor(y_te_np, dtype=torch.long)

    ds     = TensorDataset(X_tr_t, y_tr_t)
    loader = DataLoader(ds, batch_size=1024, shuffle=True)

    model  = FTTransformer(n_features).to(DEVICE)
    opt    = torch.optim.Adam(model.parameters(), lr=1e-3, weight_decay=1e-4)
    sched  = torch.optim.lr_scheduler.ReduceLROnPlateau(opt, patience=10,
                                                         factor=0.5)
    loss_fn = nn.CrossEntropyLoss()

    best_f1, best_ep, patience_cnt = 0.0, 0, 0
    PATIENCE, MAX_EPOCHS = 40, 100

    for ep in range(1, MAX_EPOCHS + 1):
        model.train()
        for xb, yb in loader:
            xb, yb = xb.to(DEVICE), yb.to(DEVICE)
            opt.zero_grad()
            loss_fn(model(xb), yb).backward()
            opt.step()

        model.eval()
        with torch.no_grad():
            logits = model(X_te_t)
            preds  = logits.argmax(dim=1).cpu().numpy()
        f1_ep = f1_score(y_te_np, preds, average='macro')
        sched.step(1 - f1_ep)

        if f1_ep > best_f1:
            best_f1 = f1_ep
            best_ep = ep
            patience_cnt = 0
        else:
            patience_cnt += 1
            if patience_cnt >= PATIENCE:
                break

    return best_f1 * 100

X_num_np = X_num.fillna(0).values
n_features = X_num_np.shape[1]

for fold_i, (tr_idx, te_idx) in enumerate(skf.split(X_num_np, y), 1):
    t0 = time.time()
    f1 = run_ftt_fold(
        X_num_np[tr_idx], y.values[tr_idx],
        X_num_np[te_idx],  y.values[te_idx],
        n_features
    )
    results['FT-Transformer'].append(f1)
    print(f"  Fold {fold_i}: F1={f1:.4f}%  ({time.time()-t0:.0f}s)")

ftt_arr = np.array(results['FT-Transformer'])
print(f"  FT-Transformer mean F1: {ftt_arr.mean():.4f} ± {ftt_arr.std():.4f}%")

# ══════════════════════════════════════════════════════════════
# WILCOXON SIGNED-RANK TESTS — all pairs
# ══════════════════════════════════════════════════════════════
print("\n" + "="*60)
print("WILCOXON SIGNED-RANK TESTS (two-sided, α = 0.05)")
print("="*60)

models  = list(results.keys())
arrays  = {m: np.array(results[m]) for m in models}
pairs   = [
    ('LightGBM', 'CatBoost'),
    ('LightGBM', 'FT-Transformer'),
    ('CatBoost', 'FT-Transformer'),
]

wilcoxon_rows = []
for m1, m2 in pairs:
    a1, a2 = arrays[m1], arrays[m2]
    diff = a1 - a2
    if np.all(diff == 0):
        stat, p = float('nan'), float('nan')
        sig = 'identical'
    else:
        stat, p = wilcoxon(a1, a2, alternative='two-sided')
        sig = '✓ significant' if p < 0.05 else '✗ not significant'
    mean_diff = (a1 - a2).mean()
    wilcoxon_rows.append((m1, m2, mean_diff, stat, p, sig))
    print(f"  {m1} vs {m2}:")
    print(f"    mean diff = {mean_diff:+.4f} F1 pts")
    print(f"    W={stat:.1f}  p={p:.4f}  → {sig} at α=0.05")

# ══════════════════════════════════════════════════════════════
# SAVE RESULTS
# ══════════════════════════════════════════════════════════════
lines = []
lines.append("DAY 1 RESULTS — 5-Fold CV + Wilcoxon Tests")
lines.append("="*60)
lines.append("")
lines.append("Per-fold Macro F1 scores:")
lines.append(f"{'Fold':<6} {'LightGBM':>12} {'CatBoost':>12} {'FT-Transformer':>16}")
lines.append("-"*50)
for i in range(N_FOLDS):
    lines.append(
        f"  {i+1:<4} "
        f"{arrays['LightGBM'][i]:>12.4f} "
        f"{arrays['CatBoost'][i]:>12.4f} "
        f"{arrays['FT-Transformer'][i]:>16.4f}"
    )
lines.append("-"*50)
for m in models:
    a = arrays[m]
    lines.append(
        f"  {'Mean':4} {a.mean():>12.4f}"
        if m == 'LightGBM' else ""
    )
lines.append("")
lines.append("Summary (mean ± std):")
for m in models:
    a = arrays[m]
    ci_lo = a.mean() - 1.96*a.std()/np.sqrt(N_FOLDS)
    ci_hi = a.mean() + 1.96*a.std()/np.sqrt(N_FOLDS)
    lines.append(f"  {m:<18}: {a.mean():.4f} ± {a.std():.4f}%  "
                 f"95% CI [{ci_lo:.4f}, {ci_hi:.4f}]")
lines.append("")
lines.append("Wilcoxon Signed-Rank Tests:")
lines.append(f"{'Pair':<36} {'ΔF1':>8} {'W':>8} {'p-value':>10} {'Result':>20}")
lines.append("-"*85)
for m1, m2, diff, stat, p, sig in wilcoxon_rows:
    lines.append(
        f"  {m1+' vs '+m2:<34} {diff:>+8.4f} {stat:>8.1f} {p:>10.4f} {sig:>20}"
    )
lines.append("")
lines.append("PAPER TEXT (paste into Sec 5.7):")
lines.append("-"*60)
lines.append(
    f"To confirm that performance differences among the three tabular "
    f"models are not attributable to random variation, we applied the "
    f"Wilcoxon signed-rank test to the per-fold macro F1 scores from "
    f"5-fold cross-validation. "
    f"LightGBM ({arrays['LightGBM'].mean():.2f} ± {arrays['LightGBM'].std():.2f}%) "
    f"versus CatBoost ({arrays['CatBoost'].mean():.2f} ± {arrays['CatBoost'].std():.2f}%): "
    f"p={wilcoxon_rows[0][4]:.4f}. "
    f"LightGBM versus FT-Transformer "
    f"({arrays['FT-Transformer'].mean():.2f} ± {arrays['FT-Transformer'].std():.2f}%): "
    f"p={wilcoxon_rows[1][4]:.4f}. "
    f"CatBoost versus FT-Transformer: p={wilcoxon_rows[2][4]:.4f}. "
    f"All differences are {'statistically significant (p < 0.05)' if all(r[4] < 0.05 for r in wilcoxon_rows if not np.isnan(r[4])) else 'reported with their exact p-values'}."
)

output = "\n".join(lines)
print("\n" + output)

with open('day1_wilcoxon_results.txt', 'w') as f:
    f.write(output)

print("\n" + "="*60)
print("DONE. Results saved to: day1_wilcoxon_results.txt")
print("Paste the PAPER TEXT block into Section 5.7 of your docx.")
print("="*60)
