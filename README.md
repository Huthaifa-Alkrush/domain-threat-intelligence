# AI-based Cyber Threat Infrastructure Intelligence System

**Paper:** "AI-based Cyber Threat Infrastructure Intelligence System for Early Detection of Hostile Campaigns"

**Author:** Huthaifa Alkrush — Naif Arab University for Security Sciences (NAUSS)

**Status:** Under review at Journal of Network and Computer Applications (Elsevier)

---

## Overview

This repository contains the code for a three-class domain threat classification system (benign / phishing / malware) using perimeter-observable infrastructure signals: DNS records, RDAP registration metadata, TLS certificate characteristics, IP/ASN hosting attributes, and GeoIP data.

**Headline result:** 94.50% macro F1 on 300,000 domains (LightGBM flat features, 5-fold CV: 94.34 ± 0.08%)

**Central contribution:** Graph-feature leakage decomposition — quantifying a 16.55 macro F1 inflation gap between leaky and leakage-free neighbourhood feature protocols

---

## Repository Contents

Code will be made fully available upon manuscript acceptance. The repository will include:

- `feature_extraction/` — Pipeline for extracting 37 flat features from raw JSON domain records
- `models/` — Training scripts for LightGBM, CatBoost, FT-Transformer, and GAT
- `graph_features/` — Leaky and leakage-free ASN-sharing graph feature implementations
- `evaluation/` — 5-fold cross-validation, confusion matrix, ROC and PR curve generation
- `figures/` — All figure generation scripts

---

## Dataset

The dataset used in this study is publicly available on Zenodo:

**DOI:** [10.5281/zenodo.14332167](https://doi.org/10.5281/zenodo.14332167)

Hranicky et al., "A Dataset of Information (DNS, IP, WHOIS/RDAP, TLS, GeoIP) for a Large Corpus of Benign, Phishing, and Malware Domain Names 2024"

---

## Live Demo

A working demonstration of the AI Threat Intelligence Agent built on this classifier is available online. Link will be added here upon manuscript acceptance.

---

## Citation

Citation details will be added upon publication.

---

## Contact

For questions about the research, contact the corresponding author via NAUSS.
