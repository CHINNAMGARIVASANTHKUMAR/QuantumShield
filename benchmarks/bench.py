"""Measured on this machine; results vary with hardware. Writes benchmarks/results.csv."""
import csv, os, statistics as st, time, pathlib
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from kyber_py.ml_kem import ML_KEM_768 as K
from dilithium_py.ml_dsa import ML_DSA_65 as D
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
def timeit(fn, n=30):
    t = []
    for _ in range(n):
        a = time.perf_counter(); fn(); t.append((time.perf_counter() - a) * 1000)
    return round(st.mean(t), 3), round(st.median(t), 3)
def run():
    ek, dk = K.keygen(); ss, ct = K.encaps(ek); xa, xb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    g = AESGCM(os.urandom(32)); pt = os.urandom(1024); n = os.urandom(12); c = g.encrypt(n, pt, None)
    rows = [("ML-KEM-768 keygen (kyber-py)", K.keygen), ("ML-KEM-768 encaps", lambda: K.encaps(ek)),
            ("ML-KEM-768 decaps", lambda: K.decaps(dk, ct)), ("X25519 agree", lambda: xa.exchange(xb.public_key())),
            ("AES-256-GCM enc 1KiB", lambda: g.encrypt(n, pt, None)), ("AES-256-GCM dec 1KiB", lambda: g.decrypt(n, c, None))]
    dpk, dsk = D.keygen(); sig = D.sign(dsk, b'm'); ed = Ed25519PrivateKey.generate()
    rows += [("ML-DSA-65 sign", lambda: D.sign(dsk, b'm')), ("ML-DSA-65 verify", lambda: D.verify(dpk, b'm', sig)), ("Ed25519 sign", lambda: ed.sign(b'm'))]
    out = [(name, *timeit(fn)) for name, fn in rows]
    p = pathlib.Path(__file__).with_name("results.csv")
    with open(p, "w", newline="") as f:
        w = csv.writer(f); w.writerow(["operation", "mean_ms", "median_ms"]); w.writerows(out)
    return out, {"mlkem768_public_key_bytes": len(ek), "mlkem768_ciphertext_bytes": len(ct), "mldsa65_public_key_bytes": len(dpk), "mldsa65_signature_bytes": len(sig)}
if __name__ == "__main__": print(run())
