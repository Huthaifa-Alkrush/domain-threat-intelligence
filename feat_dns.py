import dns.resolver

# Fast, fail-safe resolver
_res = dns.resolver.Resolver()
_res.timeout = 3.0
_res.lifetime = 3.0
_res.nameservers = ['8.8.8.8', '1.1.1.1']  # public resolvers

def _query(domain, rtype):
    """Return list of answers for a record type, or [] on any failure."""
    try:
        ans = _res.resolve(domain, rtype)
        return [str(r) for r in ans]
    except Exception:
        return []

def dns_features(domain: str) -> dict:
    """9 DNS features + raw NS/A lists for graph rendering."""
    a    = _query(domain, "A")
    aaaa = _query(domain, "AAAA")
    ns   = _query(domain, "NS")
    mx   = _query(domain, "MX")
    txt  = _query(domain, "TXT")
    cname= _query(domain, "CNAME")
    soa  = _query(domain, "SOA")

    return {
        "dns_num_A": len(a),
        "dns_num_AAAA": len(aaaa),
        "dns_num_NS": len(ns),
        "dns_num_MX": len(mx),
        "dns_num_TXT": len(txt),
        "dns_has_CNAME": 1 if cname else 0,
        "dns_has_SOA": 1 if soa else 0,
        "dns_has_MX": 1 if mx else 0,
        "dns_has_TXT": 1 if txt else 0,
        # raw lists for graph (not model features — stripped before inference)
        "dns_ns_list": [str(x).rstrip(".") for x in ns],
        "dns_a_list": [str(x) for x in a],
    }

if __name__ == "__main__":
    import time
    tests = ["google.com", "github.com", "example.com"]
    for t in tests:
        start = time.time()
        f = dns_features(t)
        elapsed = (time.time() - start) * 1000
        print(f"\n{t}  ({elapsed:.0f} ms)")
        for k, v in f.items():
            print(f"  {k:16s} = {v}")
