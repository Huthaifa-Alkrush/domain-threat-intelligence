# AI-based Cyber Threat Infrastructure Intelligence System

Early detection of hostile domain campaigns from **perimeter-observable infrastructure signals alone** — DNS, RDAP, TLS, IP/ASN, and GeoIP — without inspecting page content.

This repository accompanies the manuscript *"AI-based Cyber Threat Infrastructure Intelligence System for Early Detection of Hostile Campaigns"* (under review, *Journal of Network and Computer Applications*).

---

## What it does

Given a domain, the system classifies it as **benign**, **phishing**, or **malware** using only the structure and registration story of its infrastructure — before any content is served. It then links the domain into **campaign clusters** by shared infrastructure, surfacing related malicious domains that a per-domain classifier or a static blacklist would miss.

The central idea: *the strongest signal is not the website's content, but the structure and the story behind it.* Freshly registered domains (RDAP age ≈ 0 days), throwaway certificates, and obscure hosting form a recognizable fingerprint distinct from established benign infrastructure (median age ≈ 1,600+ days).

## Architecture

```
domain ──► live feature fetchers ──► classifier ──► verdict
              (DNS/RDAP/TLS/ASN)          │
                                          ▼
                              infrastructure graph (Neo4j)
                                          │
                                size-aware malicious-ratio
                                   campaign override
```

- **Feature fetchers** (`feat_*.py`) — parallel live extraction of DNS, RDAP, TLS, IP/ASN, GeoIP features.
- **Classifier** (`server.py`, `classify.py`) — `HistGradientBoostingClassifier` over 37 infrastructure features in 6 groups.
- **Campaign graph** (`campaign.py`, `seed_graph.py`, `grow_graph.py`) — Neo4j graph of domains and shared infrastructure; a size-aware malicious-ratio guard flags campaign members even on reputable hosting.
- **Dashboard** (`dashboard.html`) — interactive verdict + 3D campaign visualization.

## Key findings (reported honestly)

- **90.4% macro-F1** on the aligned three-class dataset (leakage-free).
- **A 16.55 macro-F1-point gap** between leaky and leakage-free graph features — quantifying label-leakage inflation in graph-based threat classification.
- **CDN/shared-platform blind spot:** when a domain hides behind Cloudflare/Fastly/GitHub Pages, infrastructure signals are indistinguishable from legitimate tenants. This is a *signal-class* limit, not a model defect — documented and measured, not hidden.
- **Campaign detection works on dedicated infrastructure** with a size-aware malicious-ratio guard (verified 0% false positives on a benign control set); shared-platform co-hosting is explicitly filtered to avoid false campaigns.

## Dataset

Multi-class domain intelligence corpus (~634K verified domains), Hranicky et al., Zenodo:
**DOI [10.5281/zenodo.14332167](https://doi.org/10.5281/zenodo.14332167)**

Raw data, trained model binaries, MaxMind GeoLite2 databases, and derived feature CSVs are **not** included here (size and licensing). See setup below.

## Setup

```bash
# 1. Python deps
pip install -r requirements.txt

# 2. GeoLite2 databases (free MaxMind account) — place .mmdb files in project root
#    GeoLite2-ASN.mmdb, GeoLite2-Country.mmdb
#    https://dev.maxmind.com/geoip/geolite2-free-geolocation-data

# 3. Neo4j (Docker)
docker run -d --name threat-graph -p7474:7474 -p7687:7687 \
  -e NEO4J_AUTH=neo4j/YOUR_PASSWORD neo4j

# 4. Configure secrets via environment (never hard-coded)
export NEO4J_PASS=YOUR_PASSWORD

# 5. Run the API
python3 -m uvicorn server:app --host 0.0.0.0 --port 8000

# 6. Dashboard
python3 -m http.server 9000   # open http://localhost:9000/dashboard.html
```

## Repository layout

| Path | Purpose |
|------|---------|
| `feat_*.py` | Live infrastructure feature fetchers (DNS, RDAP, TLS, ASN, domain) |
| `feat_all.py` | Parallel feature unifier + cache |
| `server.py` | FastAPI inference + campaign override + graph growth |
| `campaign.py` | Neo4j campaign lookup |
| `grow_graph.py` | Living-graph ingestion + size-aware override |
| `seed_graph.py` | Load the research graph into Neo4j |
| `classify.py` | CLI single-domain classifier |
| `train_*.py` | Model training pipeline |
| `blindtest.py`, `verify_graph.py`, `ratio_guard_test.py` | Honest evaluation harnesses |
| `dashboard.html` | Interactive verdict + 3D campaign UI |
| `cyber_threat_intel-stage*.ipynb` | Research notebooks (methodology) |

## License

MIT — see `LICENSE`.

## Citation

If you use this work, please cite the manuscript (citation to be updated upon publication).
