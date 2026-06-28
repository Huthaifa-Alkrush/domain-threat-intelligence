import time
from concurrent.futures import ThreadPoolExecutor
from feat_domain import domain_features
from feat_dns import dns_features
from feat_tls import tls_features
from feat_asn import asn_features
from feat_rdap import rdap_features
from cache import TTLCache

_cache = TTLCache(ttl_seconds=3600)  # remember each domain for 1 hour

def fetch_all_features(domain: str, verbose=False) -> dict:
    """Run all 5 sources in parallel, with 1-hour caching."""
    domain = domain.strip().lower()

    cached = _cache.get(domain)
    if cached is not None:
        if verbose:
            print(f"  CACHE HIT (0ms)")
        return cached

    t0 = time.time()
    feats = domain_features(domain)
    jobs = {"dns": dns_features, "tls": tls_features, "asn": asn_features, "rdap": rdap_features}
    timings = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {}
        for name, fn in jobs.items():
            start = time.time()
            futures[pool.submit(fn, domain)] = (name, start)
        for fut in futures:
            name, start = futures[fut]
            try:
                feats.update(fut.result(timeout=8))
            except Exception:
                pass
            timings[name] = (time.time() - start) * 1000

    _cache.set(domain, feats)  # store for next time
    if verbose:
        for name in jobs:
            print(f"  {name:6s} {timings.get(name, 0):.0f}ms")
        print(f"  TOTAL: {(time.time()-t0)*1000:.0f}ms, {len(feats)} features (cached for 1h)")
    return feats
    
if __name__ == "__main__":
    import sys
    domain = sys.argv[1] if len(sys.argv) > 1 else "google.com"
    print(f"Fetching (parallel): {domain}")
    f = fetch_all_features(domain, verbose=True)
    print(f"\n{len(f)} features fetched")
