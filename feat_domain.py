import math
from collections import Counter

def domain_features(domain: str) -> dict:
    """6 domain-name features — matches training extract() exactly."""
    d = domain.strip().lower()
    nm = d.split(".")[0] if "." in d else d   # the part before first dot
    fr = Counter(nm)
    ent = -sum((v/len(nm))*math.log2(v/len(nm)) for v in fr.values()) if nm else 0
    dg = sum(1 for c in nm if c.isdigit())
    return {
        "domain_name_length": len(d),
        "domain_name_entropy": round(ent, 4),
        "domain_num_dots": d.count("."),
        "domain_has_digits": 1 if dg > 0 else 0,
        "domain_digit_ratio": round(dg/len(nm), 4) if nm else 0,
        "domain_has_hyphen": 1 if "-" in nm else 0,
    }

# Test on real domains when run directly
if __name__ == "__main__":
    tests = [
        "google.com",
        "paypal-login-secure.net",
        "xgy7k9m2p4w.tk",            # high-entropy, DGA-like
        "amazon.co.uk",
        "secure-bankofamerica-verify.com",
    ]
    for t in tests:
        f = domain_features(t)
        print(f"\n{t}")
        for k, v in f.items():
            print(f"  {k:24s} = {v}")
