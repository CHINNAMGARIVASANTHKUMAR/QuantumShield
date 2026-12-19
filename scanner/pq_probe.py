"""Raw TLS 1.3 ClientHello probe: offers X25519MLKEM768 (real ML-KEM-768 + X25519 key share) and reads which group the server selects."""
import os, socket, struct
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography_engine import hybrid
GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x6399: "X25519Kyber768Draft00",
          0x001D: "x25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001E: "x448"}
PQ = {0x11EC, 0x11EB, 0x11ED, 0x6399}
HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
def _u(n): return struct.pack(">H", n)
def _ext(t, b): return _u(t) + _u(len(b)) + b
def build_client_hello(host):
    ek, _ = hybrid.keygen(); xp = hybrid.raw(X25519PrivateKey.generate().public_key()); h = host.encode()
    ks = _u(0x11EC) + _u(len(ek) + 32) + ek + xp + _u(0x001D) + _u(32) + xp
    exts = (_ext(0, _u(len(h) + 3) + b"\0" + _u(len(h)) + h) + _ext(10, _u(8) + _u(0x11EC) + _u(0x001D) + _u(0x0017) + _u(0x0018))
            + _ext(13, _u(8) + _u(0x0804) + _u(0x0403) + _u(0x0805) + _u(0x0503)) + _ext(43, b"\x02\x03\x04") + _ext(51, _u(len(ks)) + ks))
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + _u(4) + b"\x13\x02\x13\x01" + b"\x01\x00" + _u(len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + _u(len(hs)) + hs
def parse_server_hello(hs):
    b = hs[4:]; random, sl = b[2:34], b[34]; i = 35 + sl + 3; end = i + 2 + struct.unpack(">H", b[i:i + 2])[0]; i += 2; group = ver = None
    while i + 4 <= end:
        t, l = struct.unpack(">HH", b[i:i + 4]); d = b[i + 4:i + 4 + l]
        if t == 51 and len(d) >= 2: group = struct.unpack(">H", d[:2])[0]
        if t == 43 and len(d) >= 2: ver = struct.unpack(">H", d[:2])[0]
        i += 4 + l
    return {"tls13": ver == 0x0304, "hello_retry": random == HRR, "group_id": group}
def _recv(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c: raise OSError("connection closed")
        buf += c
    return buf
def probe_kex(host, port=443, timeout=8):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(build_client_hello(host)); typ, _, ln = struct.unpack(">BHH", _recv(s, 5)); rec = _recv(s, ln)
    except (OSError, struct.error) as e: return {"error": str(e)}
    if typ == 0x15: return {"error": "server sent a TLS alert (no TLS 1.3 or rejected hello)"}
    if typ != 0x16 or rec[:1] != b"\x02": return {"error": "unexpected reply"}
    r = parse_server_hello(rec); g = r["group_id"]
    return {"tls13": r["tls13"], "group": GROUPS.get(g, hex(g) if g else None), "pq_hybrid": g in PQ}
