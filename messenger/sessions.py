"""Authenticated hybrid handshake and replay-protected AES-256-GCM channel."""
import hashlib, time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography_engine import hybrid

class ReplayError(Exception): pass
class ExpiredError(Exception): pass

class Channel:
    def __init__(self, sid, send_key, recv_key, role, ttl=3600):
        self.sid, self.role, self.ttl = sid, role, ttl
        self._send, self._recv = AESGCM(send_key), AESGCM(recv_key)
        self.send_seq, self.last_seq, self.born = 0, -1, time.monotonic()

    def _check_alive(self):
        if time.monotonic() - self.born > self.ttl:
            raise ExpiredError("session expired")

    @staticmethod
    def _aad(sid, sender, seq):
        return sid + sender.encode() + seq.to_bytes(8, "big")

    def seal(self, plaintext: bytes):
        self._check_alive()
        seq, self.send_seq = self.send_seq, self.send_seq + 1   # counter nonce: never reused per key
        nonce = b"\0\0\0\0" + seq.to_bytes(8, "big")
        return seq, self._send.encrypt(nonce, plaintext, self._aad(self.sid, self.role, seq))

    def open(self, seq: int, ciphertext: bytes) -> bytes:
        self._check_alive()
        if seq <= self.last_seq:
            raise ReplayError("replayed or out-of-order message")
        peer = "S" if self.role == "C" else "C"
        nonce = b"\0\0\0\0" + seq.to_bytes(8, "big")
        pt = self._recv.decrypt(nonce, ciphertext, self._aad(self.sid, peer, seq))  # raises InvalidTag
        self.last_seq = seq   # advance only after authentication succeeds
        return pt

class Responder:
    """Server side. One instance per handshake (fresh ephemeral keys)."""
    def __init__(self, identity: Ed25519PrivateKey):
        self.identity = identity
        self.ek, self._dk = hybrid.keygen()
        self._x = X25519PrivateKey.generate()
        self.body = self.ek + hybrid.raw(self._x.public_key())

    def hello(self):
        return self.body, self.identity.sign(b"hello" + self.body)

    def finish(self, ct, xpub_c, sig_c, client_identity_pub: bytes, ttl=3600) -> Channel:
        if len(ct) != 1088 or len(xpub_c) != 32:
            raise ValueError("malformed handshake")
        transcript = self.body + ct + xpub_c
        Ed25519PublicKey.from_public_bytes(client_identity_pub).verify(sig_c, b"client" + transcript)
        ss_k = hybrid.decaps(self._dk, ct)
        ss_x = self._x.exchange(X25519PublicKey.from_public_bytes(xpub_c))
        c2s, s2c = hybrid.derive(ss_k, ss_x, transcript)
        ch = Channel(hashlib.sha256(transcript).digest()[:16], s2c, c2s, "S", ttl)
        ch.root = hybrid.derive_root(ss_k, ss_x, transcript)
        ch.local = (self._x, self._dk, self.ek)
        return ch

class Initiator:
    def __init__(self, identity: Ed25519PrivateKey, pinned_server_pub: bytes):
        self.identity, self.pinned = identity, pinned_server_pub

    def respond(self, body, hello_sig, ttl=3600):
        Ed25519PublicKey.from_public_bytes(self.pinned).verify(hello_sig, b"hello" + body)  # no silent downgrade
        ek_len = 1184
        if len(body) != ek_len + 32:
            raise ValueError("malformed hello")
        ek, xpub_s = body[:ek_len], body[ek_len:]
        ss_k, ct = hybrid.encaps(ek)
        x = X25519PrivateKey.generate()
        xpub_c = hybrid.raw(x.public_key())
        ss_x = x.exchange(X25519PublicKey.from_public_bytes(xpub_s))
        transcript = body + ct + xpub_c
        sig = self.identity.sign(b"client" + transcript)
        c2s, s2c = hybrid.derive(ss_k, ss_x, transcript)
        ch = Channel(hashlib.sha256(transcript).digest()[:16], c2s, s2c, "C", ttl)
        ch.root = hybrid.derive_root(ss_k, ss_x, transcript)
        ch.peer = (xpub_s, ek)
        return (ct, xpub_c, sig), ch
