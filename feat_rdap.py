import urllib.request, json
from datetime import datetime, timezone

def _fetch_rdap(domain):
    """Query rdap.org bootstrap which redirects to the right TLD RDAP server."""
    try:
        url = f"https://rdap.org/domain/{domain}"
        req = urllib.request.Request(url, headers={"Accept": "application/rdap+json"})
        with urllib.request.urlopen(req, timeout=6) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return None

def _parse_date(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except Exception:
        return None

def rdap_features(domain: str) -> dict:
    f = {
        "rdap_available": 0,
        "rdap_domain_age_days": 0,
        "rdap_reg_period_days": 0,
        "rdap_days_since_change": 0,
        "rdap_completeness": 0,
        "rdap_has_dnssec": 0,
        "rdap_num_entities": 0,
        "rdap_num_nameservers": 0,
        "rdap_num_status": 0,
    }
    data = _fetch_rdap(domain)
    if not data:
        return f

    f["rdap_available"] = 1
    now = datetime.now(timezone.utc)

    # events carry registration/expiration/last-changed dates
    reg_date = exp_date = chg_date = None
    for ev in data.get("events", []):
        action = ev.get("eventAction", "")
        d = _parse_date(ev.get("eventDate"))
        if action == "registration":
            reg_date = d
        elif action == "expiration":
            exp_date = d
        elif action in ("last changed", "last update of RDAP database"):
            chg_date = d

    if reg_date:
        f["rdap_domain_age_days"] = (now - reg_date).days
    if reg_date and exp_date:
        f["rdap_reg_period_days"] = (exp_date - reg_date).days
    if chg_date:
        f["rdap_days_since_change"] = (now - chg_date).days

    # entities, nameservers, status
    entities = data.get("entities", [])
    nameservers = data.get("nameservers", [])
    status = data.get("status", [])
    f["rdap_num_entities"] = len(entities)
    f["rdap_num_nameservers"] = len(nameservers)
    f["rdap_num_status"] = len(status)

    # dnssec
    sec = data.get("secureDNS", {})
    if sec.get("delegationSigned"):
        f["rdap_has_dnssec"] = 1

    # completeness — same 7 fields as training
    fields = ["handle", "ldhName", "events", "entities", "nameservers", "status", "secureDNS"]
    present = sum(1 for k in fields if data.get(k))
    f["rdap_completeness"] = round(present / len(fields), 4)

    return f

if __name__ == "__main__":
    import time
    tests = ["google.com", "github.com", "example.org"]
    for t in tests:
        start = time.time()
        f = rdap_features(t)
        el = (time.time()-start)*1000
        print(f"\n{t}  ({el:.0f} ms)")
        for k, v in f.items():
            print(f"  {k:24s} = {v}")
