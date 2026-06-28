import dns.resolver
import geoip2.database

_res = dns.resolver.Resolver()
_res.timeout = 3.0; _res.lifetime = 3.0
_res.nameservers = ['8.8.8.8', '1.1.1.1']

# Open the MaxMind databases once at import (fast, memory-mapped)
_asn_reader = geoip2.database.Reader('GeoLite2-ASN.mmdb')
_country_reader = geoip2.database.Reader('GeoLite2-Country.mmdb')

def _resolve_ips(domain):
    ips = []
    for rtype in ("A", "AAAA"):
        try:
            for r in _res.resolve(domain, rtype):
                ips.append(str(r))
        except Exception:
            pass
    return ips

def _lookup_ip(ip):
    """Return (country_code, asn_org) from MaxMind. ('','') on failure."""
    cc, asn_org = "", ""
    try:
        c = _country_reader.country(ip)
        cc = c.country.iso_code or ""
    except Exception:
        pass
    try:
        a = _asn_reader.asn(ip)
        asn_org = a.autonomous_system_organization or ""
    except Exception:
        pass
    return cc, asn_org

def asn_features(domain: str) -> dict:
    f = {
        "ip_num_total": 0,
        "ip_num_unique_countries": 0,
        "ip_num_unique_asns": 0,
        "ip_single_country": 1,
        "ip_primary_country": "UNKNOWN",
        "ip_primary_asn_org": "UNKNOWN",
    }
    ips = _resolve_ips(domain)
    f["ip_num_total"] = len(ips)
    if not ips:
        return f

    countries, asns = set(), set()
    primary_cc, primary_asn = "UNKNOWN", "UNKNOWN"
    for ip in ips:
        cc, asn_org = _lookup_ip(ip)
        if cc:
            countries.add(cc)
            if primary_cc == "UNKNOWN":
                primary_cc = cc
        if asn_org:
            asns.add(asn_org)
            if primary_asn == "UNKNOWN":
                primary_asn = asn_org

    f["ip_num_unique_countries"] = len(countries)
    f["ip_num_unique_asns"] = len(asns)
    f["ip_single_country"] = 1 if len(countries) <= 1 else 0
    f["ip_primary_country"] = primary_cc
    f["ip_primary_asn_org"] = primary_asn
    return f

if __name__ == "__main__":
    import time
    for t in ["google.com", "github.com", "cloudflare.com"]:
        start = time.time()
        f = asn_features(t)
        el = (time.time()-start)*1000
        print(f"\n{t}  ({el:.0f} ms)")
        for k, v in f.items():
            print(f"  {k:26s} = {v}")
