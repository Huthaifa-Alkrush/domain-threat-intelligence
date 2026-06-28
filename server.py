from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import joblib, pandas as pd
from campaign import get_campaign
from feat_all import fetch_all_features
from grow_graph import add_domain, graph_override

app = FastAPI(title="Threat Intel API", version="1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

bundle = joblib.load('model_production.joblib')
model = bundle['model']
le_c = bundle['le_country']
le_a = bundle['le_asn']
FEATURES = bundle['features']
CLASSES = list(model.classes_)


def enc(le, v):
    v = str(v) if v else 'UNKNOWN'
    return int(le.transform([v])[0]) if v in le.classes_ else int(le.transform(['UNKNOWN'])[0])


class DomainRequest(BaseModel):
    domain: str


@app.get("/")
def health():
    return {"status": "ok", "classes": CLASSES, "model_features": len(FEATURES)}


@app.post("/classify")
def classify(req: DomainRequest):
    domain = req.domain.strip().lower()
    raw = fetch_all_features(domain)
    raw['ip_primary_country_enc'] = enc(le_c, raw.get('ip_primary_country'))
    raw['ip_primary_asn_org_enc'] = enc(le_a, raw.get('ip_primary_asn_org'))
    x = pd.DataFrame([[raw.get(f, 0) for f in FEATURES]], columns=FEATURES)
    probs = model.predict_proba(x)[0]
    idx = int(probs.argmax())
    verdict = CLASSES[idx]

    response = {
        "domain": domain,
        "verdict": verdict,
        "confidence": round(float(probs[idx]), 4),
        "probabilities": {CLASSES[i]: round(float(probs[i]), 4) for i in range(len(CLASSES))},
        "signals": {
            "rdap_domain_age_days": raw.get("rdap_domain_age_days"),
            "rdap_reg_period_days": raw.get("rdap_reg_period_days"),
            "tls_has_lets_encrypt": raw.get("tls_has_lets_encrypt"),
            "tls_leaf_validity_days": raw.get("tls_leaf_validity_days"),
            "ip_primary_asn_org": raw.get("ip_primary_asn_org"),
            "ip_primary_country": raw.get("ip_primary_country"),
        },
        "campaign": None,
    }

    # ALWAYS check the campaign graph (for dashboard cluster view)
    camp = get_campaign(domain, max_neighbors=20)
    own_infra = []
    if camp["in_graph"] and camp["campaign_size"] > 0:
        mal = camp.get("neighbors_malicious", 0)
        shown = camp.get("neighbors_shown", 1)
        mal_ratio = mal / shown if shown else 0
        response["campaign"] = {
            "in_graph": True,
            "size": camp["campaign_size"],
            "shown": shown,
            "malicious_neighbors": mal,
            "malicious_ratio": round(mal_ratio, 3),
            "shared_infrastructure": camp["shared_infrastructure"],
            "neighbors": camp["neighbors"][:20],
        }
        infra_for_check = camp["shared_infrastructure"]
    else:
        # Not pre-loaded — build live infrastructure for the dashboard graph
        asn = raw.get("ip_primary_asn_org")
        if asn and asn != "UNKNOWN":
            own_infra.append({"id": f"asn:{asn}", "type": "asn"})
        for ns in (raw.get("dns_ns_list") or [])[:4]:
            own_infra.append({"id": f"ns:{ns}", "type": "ns"})
        for ip in (raw.get("dns_a_list") or [])[:3]:
            own_infra.append({"id": f"ip:{ip}", "type": "ip"})
        response["campaign"] = {
            "in_graph": False,
            "own_infrastructure": own_infra,
        }
        infra_for_check = own_infra

    # UNIFIED OVERRIDE: platform-filtered, size-aware guard for BOTH branches.
    # graph_override() strips shared-platform infra (GitHub/Cloudflare/Fastly IPs,
    # platform nameservers, bare ASN) so platform co-hosting can't fake a campaign.
    if verdict == "benign":
        ov = graph_override(domain, infra_for_check or [])
        if ov["flag"]:
            response["verdict"] = "malicious (campaign override)"
            response["override_reason"] = ov["reason"]
        response["campaign"]["graph_neighborhood"] = {
            "size": ov["size"],
            "malicious": ov["malicious"],
            "ratio": ov["ratio"],
        }

    # GROW THE GRAPH: every scored domain feeds the living graph.
    try:
        v = response["verdict"]
        grow_label = "malicious" if ("malicious" in v or v in ("malware", "phishing")) else "benign"
        if infra_for_check:
            add_domain(domain, grow_label, infra_for_check)
    except Exception:
        pass  # graph growth must never break a classification response

    return response
