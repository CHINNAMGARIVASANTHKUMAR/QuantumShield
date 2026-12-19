"""Hybrid DH+KEM ratchet. Every chain step mixes a fresh X25519 DH and a fresh ML-KEM-768 encapsulation into the
root key, so compromise heals only if BOTH are refreshed. Initiator must send first. Header (2312 B) is AAD, not encrypted."""
import hashlib, hmac, struct
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography_engine import hybrid
from messenger.sessions import ReplayError
EKL, CTL = 1184, 1088
HL = 32 + EKL + CTL + 8
MAX_SKIP = 100
def _kdf_rk(rk, ikm):
    o = HKDF(hashes.SHA256(), 64, salt=rk, info=b"QSPro/ratchet/rk").derive(ikm); return o[:32], o[32:]
def _kdf_ck(ck):
    return hmac.new(ck, b"\1", hashlib.sha256).digest(), hmac.new(ck, b"\2", hashlib.sha256).digest()  # (mk, next ck)
def _aead(mk):
    o = HKDF(hashes.SHA256(), 44, salt=None, info=b"QSPro/ratchet/msg").derive(mk); return AESGCM(o[:32]), o[32:]
def _xpub(b): return X25519PublicKey.from_public_bytes(b)

class Ratchet:
    def __init__(s, root, sid):
        s.rk, s.sid = root, sid
        s.ck_s = s.ck_r = s.peer_x = s.peer_ek = s.ct = None
        s.ns = s.nr = s.pn = 0
        s.skipped, s.seen = {}, set()
    @classmethod
    def initiator(cls, ch):
        s = cls(ch.root, ch.sid); s.peer_x, s.peer_ek = ch.peer; s._new_send_chain(); return s
    @classmethod
    def responder(cls, ch):
        s = cls(ch.root, ch.sid); s.x_priv, s.dk, s.ek = ch.local; s.x_pub = hybrid.raw(s.x_priv.public_key()); return s
    def _new_send_chain(s):
        s.pn, s.ns = s.ns, 0
        s.x_priv = X25519PrivateKey.generate(); s.x_pub = hybrid.raw(s.x_priv.public_key()); s.ek, s.dk = hybrid.keygen()
        ss, s.ct = hybrid.encaps(s.peer_ek)
        s.rk, s.ck_s = _kdf_rk(s.rk, s.x_priv.exchange(_xpub(s.peer_x)) + ss)
    def _recv_chain(s, x, kct, ek):
        s.rk, s.ck_r = _kdf_rk(s.rk, s.x_priv.exchange(_xpub(x)) + hybrid.decaps(s.dk, kct))
        s.nr, s.peer_x, s.peer_ek = 0, x, ek
        s._new_send_chain()
    def _skip(s, until):
        if until - s.nr > MAX_SKIP: raise ValueError("too many skipped messages")
        while s.nr < until:
            mk, s.ck_r = _kdf_ck(s.ck_r); s.skipped[(s.peer_x, s.nr)] = mk; s.nr += 1
    def send(s, pt: bytes):
        if s.ck_s is None: raise RuntimeError("responder must receive first")
        mk, s.ck_s = _kdf_ck(s.ck_s)
        hdr = s.x_pub + s.ek + s.ct + struct.pack(">II", s.pn, s.ns); s.ns += 1
        a, nonce = _aead(mk); return hdr, a.encrypt(nonce, pt, s.sid + hdr)
    def receive(s, hdr: bytes, ct: bytes) -> bytes:
        if len(hdr) != HL: raise ValueError("malformed header")
        x, ek, kct = hdr[:32], hdr[32:32 + EKL], hdr[32 + EKL:32 + EKL + CTL]; pn, n = struct.unpack(">II", hdr[-8:])
        snap = dict(s.__dict__); snap["skipped"], snap["seen"] = dict(s.skipped), set(s.seen)
        try:
            mk = s.skipped.pop((x, n), None)
            if mk is None:
                if x == s.peer_x:
                    if n < s.nr: raise ReplayError("replay")
                elif x in s.seen: raise ReplayError("replay")
                else:
                    if s.ck_r is not None: s._skip(pn)
                    s._recv_chain(x, kct, ek); s.seen.add(x)
                s._skip(n); mk, s.ck_r = _kdf_ck(s.ck_r); s.nr += 1
            a, nonce = _aead(mk); return a.decrypt(nonce, ct, s.sid + hdr)
        except Exception:
            s.__dict__.clear(); s.__dict__.update(snap); raise   # failed message never advances state
