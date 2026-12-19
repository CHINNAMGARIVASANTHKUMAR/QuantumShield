"""Hybrid KEM: ML-KEM-768 (kyber-py) + X25519, combined with HKDF-SHA256."""
import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from kyber_py.ml_kem import ML_KEM_768

def raw(pub):
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def fingerprint(pub_raw: bytes) -> str:
    return hashlib.sha256(pub_raw).hexdigest()[:32]

def derive(ss_kem: bytes, ss_x: bytes, transcript: bytes):
    """Both secrets feed one HKDF; the transcript hash is the salt. Returns (client->server, server->client) keys."""
    okm = HKDF(hashes.SHA256(), 64, salt=hashlib.sha256(transcript).digest(),
               info=b"QuantumShieldPro/v1 c2s|s2c").derive(ss_kem + ss_x)
    return okm[:32], okm[32:]

keygen, encaps, decaps = ML_KEM_768.keygen, ML_KEM_768.encaps, ML_KEM_768.decaps

def derive_root(ss_kem: bytes, ss_x: bytes, transcript: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=hashlib.sha256(transcript).digest(),
                info=b"QuantumShieldPro/v1 root").derive(ss_kem + ss_x)
