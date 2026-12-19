"""Hybrid public-key file/message encryption: ML-KEM-768 + X25519 -> HKDF-SHA256 -> AES-256-GCM. Fresh KEM+DH per package, so the key is unique per message.
No sender authentication (anyone with your public key can create a package for you)."""
import base64, hashlib, os, struct
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from dilithium_py.ml_dsa import ML_DSA_65
from cryptography_engine import hybrid
MAGIC, EK, DK, CT = b"QSX1", 1184, 2400, 1088
def _b(s): return base64.b64decode("".join(str(s).split()), validate=True)
def _key(ss_k, ss_x, ct, epub, rpub):
    return HKDF(hashes.SHA256(), 32, salt=hashlib.sha256(ct + epub + rpub).digest(), info=b"QuantumShieldPro/sealed/v1").derive(ss_k + ss_x)
def generate_keys():
    ek, dk = hybrid.keygen(); x = X25519PrivateKey.generate(); xp = hybrid.raw(x.public_key())
    xs = x.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return {"public": base64.b64encode(ek + xp).decode(), "private": base64.b64encode(dk + xs + ek + xp).decode()}
def encrypt(public_b64, name, data: bytes) -> bytes:
    pub = _b(public_b64)
    if len(pub) != EK + 32: raise ValueError("invalid public key")
    ss_k, ct = hybrid.encaps(pub[:EK]); e = X25519PrivateKey.generate(); epub = hybrid.raw(e.public_key())
    ss_x = e.exchange(X25519PublicKey.from_public_bytes(pub[EK:])); nonce, nb = os.urandom(12), name.encode()[:200]; hdr = MAGIC + ct + epub + nonce
    return hdr + AESGCM(_key(ss_k, ss_x, ct, epub, pub)).encrypt(nonce, struct.pack(">H", len(nb)) + nb + data, hdr)
def decrypt(private_b64, pkg: bytes):
    prv = _b(private_b64); h = 4 + CT + 32 + 12
    if len(prv) != DK + 32 + EK + 32 or len(pkg) < h + 18 or pkg[:4] != MAGIC: raise ValueError("invalid key or package")
    dk, xs, rpub = prv[:DK], prv[DK:DK + 32], prv[DK + 32:]; ct, epub, nonce = pkg[4:4 + CT], pkg[4 + CT:4 + CT + 32], pkg[4 + CT + 32:h]
    ss_k = hybrid.decaps(dk, ct); ss_x = X25519PrivateKey.from_private_bytes(xs).exchange(X25519PublicKey.from_public_bytes(epub))
    try: pt = AESGCM(_key(ss_k, ss_x, ct, epub, rpub)).decrypt(nonce, pkg[h:], pkg[:h])
    except InvalidTag: raise ValueError("decryption failed: wrong key or the package was damaged/tampered")
    n = struct.unpack(">H", pt[:2])[0]; return pt[2:2 + n].decode(errors="replace"), pt[2 + n:]

# ---- sender authentication: hybrid signature = Ed25519 AND ML-DSA-65 (both must verify) ----
SIGMAGIC, EDPUB, MLPUB, EDSIG = b"QSS1", 32, 1952, 64
def generate_signing_keys():
    ed = Ed25519PrivateKey.generate(); pk, sk = ML_DSA_65.keygen()
    raw = lambda k, f: k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return {"public": base64.b64encode(hybrid.raw(ed.public_key()) + pk).decode(), "private": base64.b64encode(raw(ed, 0) + sk).decode()}
def sign(private_b64, data: bytes) -> bytes:
    prv = _b(private_b64)
    if len(prv) != 32 + 4032: raise ValueError("invalid signing private key")
    return Ed25519PrivateKey.from_private_bytes(prv[:32]).sign(data) + ML_DSA_65.sign(prv[32:], data)
def verify(public_b64, data: bytes, sig: bytes) -> bool:
    pub = _b(public_b64)
    if len(pub) != EDPUB + MLPUB or len(sig) < EDSIG + 1: return False
    try: Ed25519PublicKey.from_public_bytes(pub[:EDPUB]).verify(sig[:EDSIG], data)
    except InvalidSignature: return False
    return bool(ML_DSA_65.verify(pub[EDPUB:], data, sig[EDSIG:]))
def wrap_signed(pkg: bytes, sig: bytes) -> bytes: return SIGMAGIC + struct.pack(">I", len(sig)) + sig + pkg
def unwrap(blob: bytes):
    if blob[:4] != SIGMAGIC: return False, b"", blob
    n = struct.unpack(">I", blob[4:8])[0]
    if n > 10000 or len(blob) < 8 + n: raise ValueError("damaged signed package")
    return True, blob[8:8 + n], blob[8 + n:]
