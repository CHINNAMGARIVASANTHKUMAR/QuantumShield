"""TLS/certificate inspection (stdlib ssl + cryptography). Verifies certificates by default."""
import socket, ssl, datetime, warnings
from cryptography import x509
from scanner import pq_probe
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519
def _f(sev, alg, why, fix, ev, conf="High"):
    return {"severity": sev, "algorithm": alg, "explanation": why, "remediation": fix, "evidence": ev, "confidence": conf}
def _probe(host, port, timeout):
    V = ssl.TLSVersion; ok = []
    for name, v in (("TLSv1.3", V.TLSv1_3), ("TLSv1.2", V.TLSv1_2), ("TLSv1.1", V.TLSv1_1), ("TLSv1", V.TLSv1)):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore"); c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
                c.minimum_version = c.maximum_version = v
                if v in (V.TLSv1, V.TLSv1_1): c.set_ciphers("ALL:@SECLEVEL=0")
                with socket.create_connection((host, port), timeout=timeout) as s, c.wrap_socket(s, server_hostname=host): ok.append(name)
        except (ssl.SSLError, OSError, ValueError): pass
    return ok
def scan_tls(host, port=443, timeout=5, insecure_inspect=False):
    ctx = ssl.create_default_context()
    if insecure_inspect:   # only to read a cert we already distrust (e.g. self-signed lab server)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    res = {"host": host, "port": port, "findings": []}
    try:
        with socket.create_connection((host, port), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            res["tls_version"], (res["cipher"], _, res["cipher_bits"]) = t.version(), t.cipher()
            cert = x509.load_der_x509_certificate(t.getpeercert(binary_form=True))
    except ssl.SSLCertVerificationError as e:
        res["findings"].append(_f("High", "Certificate trust", "Certificate failed verification.", "Use a CA-signed, valid certificate.", str(e)))
        return res
    except (OSError, ssl.SSLError) as e:
        res["error"] = str(e); return res
    res["tls_versions"] = _probe(host, port, timeout)
    for old in ("TLSv1", "TLSv1.1"):
        if old in res["tls_versions"]: res["findings"].append(_f("High", old, "Deprecated protocol still accepted by the server.", "Disable TLS 1.0/1.1; require TLS 1.2+.", "server accepted " + old))
    kx = pq_probe.probe_kex(host, port, timeout); res["kex_group"], res["pq_hybrid"] = kx.get("group"), kx.get("pq_hybrid")
    if kx.get("tls13") and not kx.get("pq_hybrid"):
        res["findings"].append(_f("Medium", "Classical key exchange", "Server chose " + str(kx.get("group")) + "; no hybrid post-quantum group negotiated.", "Enable X25519MLKEM768.", "negotiated group " + str(kx.get("group")), "Medium"))
    elif kx.get("pq_hybrid"): res["findings"].append(_f("Info", "Hybrid PQ key exchange", "Server negotiated " + kx["group"] + ".", "Keep it enabled.", kx["group"]))
    k = cert.public_key()
    if isinstance(k, rsa.RSAPublicKey): res["key"] = f"RSA-{k.key_size}"
    elif isinstance(k, ec.EllipticCurvePublicKey): res["key"] = f"EC-{k.curve.name}"
    elif isinstance(k, ed25519.Ed25519PublicKey): res["key"] = "Ed25519"
    else: res["key"] = type(k).__name__
    left = (cert.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc)).days
    res["days_to_expiry"] = left
    if res["key"].startswith(("RSA", "EC", "Ed")):
        res["findings"].append(_f("High", res["key"], "Public-key scheme is broken by Shor's algorithm.", "Plan hybrid/PQ certificates (ML-DSA) and hybrid key exchange.", f"cert key {res['key']}"))
    if isinstance(k, rsa.RSAPublicKey) and k.key_size < 2048:
        res["findings"].append(_f("Critical", res["key"], "RSA below 2048 bits is weak classically.", "Use RSA-3072+ or migrate.", res["key"]))
    if left < 0: res["findings"].append(_f("High", "Certificate expiry", "Certificate expired.", "Renew now.", f"{-left} days ago"))
    elif left < 30: res["findings"].append(_f("Medium", "Certificate expiry", "Expires soon.", "Renew.", f"{left} days left"))
    if cert.signature_hash_algorithm and cert.signature_hash_algorithm.name in ("md5", "sha1"):
        res["findings"].append(_f("High", cert.signature_hash_algorithm.name.upper(), "Weak signature hash.", "Reissue with SHA-256+.", "signature hash"))
    if res["tls_version"] in ("TLSv1", "TLSv1.1"):
        res["findings"].append(_f("High", res["tls_version"], "Deprecated protocol.", "Require TLS 1.2+.", res["tls_version"]))
    return res
