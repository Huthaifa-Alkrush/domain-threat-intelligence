import ssl, socket
from cryptography import x509
from cryptography.hazmat.backends import default_backend

def tls_features(domain: str) -> dict:
    """7 TLS features via DER cert parsing (works even on invalid/self-signed certs)."""
    f = {
        "tls_available": 0,
        "tls_protocol_num": 0,
        "tls_num_certs": 0,
        "tls_leaf_validity_days": 0,
        "tls_leaf_ext_count": 0,
        "tls_is_self_signed": 0,
        "tls_has_lets_encrypt": 0,
    }
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    der = None
    try:
        with socket.create_connection((domain, 443), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                f["tls_available"] = 1
                proto = ssock.version() or ""
                f["tls_protocol_num"] = {"TLSv1.3":3,"TLSv1.2":2,"TLSv1.1":1,"TLSv1":0}.get(proto, 0)
                der = ssock.getpeercert(binary_form=True)
    except Exception:
        return f

    if not der:
        return f

    try:
        cert = x509.load_der_x509_certificate(der, default_backend())
        f["tls_num_certs"] = 1  # leaf (full chain depth needs separate fetch)

        # validity days
        try:
            nb = cert.not_valid_before_utc
            na = cert.not_valid_after_utc
        except AttributeError:  # older cryptography
            nb = cert.not_valid_before
            na = cert.not_valid_after
        f["tls_leaf_validity_days"] = (na - nb).days

        # extension count
        f["tls_leaf_ext_count"] = len(cert.extensions)

        # issuer vs subject → self-signed
        issuer = cert.issuer.rfc4514_string()
        subject = cert.subject.rfc4514_string()
        if issuer == subject:
            f["tls_is_self_signed"] = 1

        # Let's Encrypt detection from issuer org
        issuer_str = issuer
        try:
            from cryptography.x509.oid import NameOID
            orgs = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
            issuer_org = orgs[0].value if orgs else ""
        except Exception:
            issuer_org = ""
        if "Let's Encrypt" in issuer_str or "Let's Encrypt" in issuer_org or "ISRG" in issuer_str or "ISRG" in issuer_org:
            f["tls_has_lets_encrypt"] = 1
    except Exception:
        pass
    return f

if __name__ == "__main__":
    import time
    tests = ["google.com", "github.com", "expired.badssl.com", "self-signed.badssl.com"]
    for t in tests:
        start = time.time()
        f = tls_features(t)
        el = (time.time()-start)*1000
        print(f"\n{t}  ({el:.0f} ms)")
        for k, v in f.items():
            print(f"  {k:24s} = {v}")
