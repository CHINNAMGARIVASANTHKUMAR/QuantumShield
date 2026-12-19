import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography_engine import hybrid
from messenger.sessions import Initiator, Responder, ReplayError, ExpiredError
from scanner import source_scanner

def pub(k): return hybrid.raw(k.public_key())
def handshake(ttl=3600):
    s, c = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    r = Responder(s)
    (ct, xp, sig), cch = Initiator(c, pub(s)).respond(*r.hello(), ttl=ttl)
    return cch, r.finish(ct, xp, sig, pub(c), ttl=ttl)

def test_mlkem_roundtrip():
    ek, dk = hybrid.keygen(); ss, ct = hybrid.encaps(ek)
    assert hybrid.decaps(dk, ct) == ss and len(ss) == 32 and len(ek) == 1184 and len(ct) == 1088
def test_hybrid_roundtrip_both_directions():
    c, s = handshake()
    assert s.open(*c.seal(b"hello")) == b"hello"
    assert c.open(*s.seal(b"reply")) == b"reply"
def test_tamper_rejected():
    c, s = handshake(); seq, ct = c.seal(b"x")
    with pytest.raises(InvalidTag): s.open(seq, ct[:-1] + bytes([ct[-1] ^ 1]))
def test_replay_rejected():
    c, s = handshake(); m = c.seal(b"x"); s.open(*m)
    with pytest.raises(ReplayError): s.open(*m)
def test_wrong_server_identity_rejected():
    r = Responder(Ed25519PrivateKey.generate())   # attacker identity
    with pytest.raises(InvalidSignature):
        Initiator(Ed25519PrivateKey.generate(), pub(Ed25519PrivateKey.generate())).respond(*r.hello())
def test_forged_client_signature_rejected():
    s, c, evil = (Ed25519PrivateKey.generate() for _ in range(3))
    r = Responder(s); (ct, xp, sig), _ = Initiator(evil, pub(s)).respond(*r.hello())
    with pytest.raises(InvalidSignature): r.finish(ct, xp, sig, pub(c))
def test_expiry():
    c, _ = handshake(ttl=-1)
    with pytest.raises(ExpiredError): c.seal(b"x")
def test_scanner_finds_issues(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("import hashlib\nh = hashlib.md5(b'x')\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\nok = hashlib.sha256(b'x')\n")
    got = {(x["algorithm"], x["line"]) for x in source_scanner.scan_dir(tmp_path)}
    assert got == {("MD5", 2), ("RSA", 4)}

# ---- added: interop, validation, IDs, TLS, API, benchmark ----
import datetime, socket, ssl, threading
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
try:
    from pqcrypto.kem import ml_kem_768 as pq
except ImportError:
    pq = None
from kyber_py.ml_kem import ML_KEM_768 as K

@pytest.mark.skipif(pq is None, reason="pqcrypto not installed")
def test_interop_kyberpy_to_pqclean():
    pk, sk = pq.keygen(); ss, ct = K.encaps(pk); assert pq.decaps(sk, ct) == ss
@pytest.mark.skipif(pq is None, reason="pqcrypto not installed")
def test_interop_pqclean_to_kyberpy():
    ek, dk = K.keygen(); ct, ss = pq.encaps(ek); assert K.decaps(dk, ct) == ss
def test_malformed_inputs_rejected():
    s, c = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate(); r = Responder(s)
    with pytest.raises(ValueError): r.finish(b"short", b"x" * 32, b"s" * 64, pub(c))
    body, sig = r.hello()
    with pytest.raises(InvalidSignature): Initiator(c, pub(s)).respond(body[:-1], sig)
def test_unique_finding_ids(tmp_path):
    for n in "ab": (tmp_path / f"{n}.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    ids = [f["id"] for f in source_scanner.scan_dir(tmp_path)]
    assert ids == ["QS-001", "QS-002"]
def test_alias_resolution(tmp_path):
    (tmp_path / "a.py").write_text("from hashlib import md5 as m\nimport hashlib as h\nm(b'x')\nh.sha1(b'y')\n")
    assert {f["algorithm"] for f in source_scanner.scan_dir(tmp_path)} == {"MD5", "SHA-1"}

@pytest.fixture
def tls_server(tmp_path):
    key = rsa.generate_private_key(65537, 2048); n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=10)).sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]
    def serve():
        while True:
            try:
                c, _ = srv.accept()
                try: ctx.wrap_socket(c, server_side=True).close()
                except Exception: c.close()
            except OSError: return
    threading.Thread(target=serve, daemon=True).start(); yield port; srv.close()

def test_tls_scanner(tls_server):
    from scanner.tls_scanner import scan_tls
    r = scan_tls("127.0.0.1", tls_server, insecure_inspect=True)
    assert r["key"] == "RSA-2048" and r["tls_version"] in ("TLSv1.2", "TLSv1.3") and 8 <= r["days_to_expiry"] <= 10
    assert {f["algorithm"] for f in r["findings"]} >= {"RSA-2048", "Certificate expiry"}
    assert scan_tls("127.0.0.1", tls_server)["findings"][0]["algorithm"] == "Certificate trust"   # verifies by default

def test_api(tmp_path, monkeypatch):
    import app as A; (tmp_path / "x").mkdir(); (tmp_path / "x" / "w.py").write_text("import hashlib\nhashlib.md5(b'1')\n")
    monkeypatch.setattr(A, "ROOT", tmp_path.resolve()); c = A.create_app().test_client()
    assert c.get("/api/health").json == {"status": "ok"}
    assert c.post("/api/scan/source", json={"path": "x"}).json["findings"][0]["algorithm"] == "MD5"
    assert c.post("/api/scan/source", json={"path": "../.."}).status_code == 400
    assert c.post("/api/scan/tls", json={"host": "example.com"}).status_code == 403
    assert c.post("/api/messenger/demo", json={"message": "hi"}).json["decrypted"] == "hi"
    assert c.post("/api/messenger/demo", data=b"x" * 9_000_000, content_type="application/json").status_code == 413

def test_benchmark_runs():
    from benchmarks.bench import run
    rows, sizes = run(); assert len(rows) == 9 and all(m > 0 for _, m, _ in rows) and sizes["mlkem768_ciphertext_bytes"] == 1088

# ---- ratchet ----
import copy
from messenger.ratchet import Ratchet
def rpair():
    s, c = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate(); r = Responder(s)
    (ct, xp, sig), cch = Initiator(c, pub(s)).respond(*r.hello()); sch = r.finish(ct, xp, sig, pub(c))
    return Ratchet.initiator(cch), Ratchet.responder(sch)
def test_ratchet_pingpong():
    a, b = rpair()
    for i in range(4):
        assert b.receive(*a.send(b"a%d" % i)) == b"a%d" % i
        assert a.receive(*b.send(b"b%d" % i)) == b"b%d" % i
def test_ratchet_responder_cannot_send_first():
    with pytest.raises(RuntimeError): rpair()[1].send(b"x")
def test_ratchet_out_of_order_same_and_across_chains():
    a, b = rpair(); m = [a.send(b"m%d" % i) for i in range(3)]
    assert b.receive(*m[2]) == b"m2" and b.receive(*m[0]) == b"m0" and b.receive(*m[1]) == b"m1"
    a1, a2 = a.send(b"a1"), a.send(b"a2"); assert b.receive(*a1) == b"a1"
    assert a.receive(*b.send(b"b1")) == b"b1"
    a3 = a.send(b"a3"); assert b.receive(*a3) == b"a3" and b.receive(*a2) == b"a2"   # a2 from the old chain, after a3
def test_ratchet_replay_rejected():
    a, b = rpair(); m1 = a.send(b"1"); b.receive(*m1)
    with pytest.raises(ReplayError): b.receive(*m1)                       # same chain
    a.receive(*b.send(b"r")); m2 = a.send(b"2"); b.receive(*m2)
    with pytest.raises(ReplayError): b.receive(*m1)                       # after chain rotation
    with pytest.raises(ReplayError): b.receive(*m2)
def test_ratchet_tamper_rejected_without_state_change():
    a, b = rpair(); h, c = a.send(b"x")
    with pytest.raises(InvalidTag): b.receive(h, c[:-1] + bytes([c[-1] ^ 1]))
    bad = bytearray(h); bad[40] ^= 1
    with pytest.raises(InvalidTag): b.receive(bytes(bad), c)             # header is authenticated
    assert b.receive(h, c) == b"x"                                        # genuine message still works
def test_ratchet_skip_limit():
    a, b = rpair(); last = [a.send(b"x") for _ in range(102)][-1]
    with pytest.raises(ValueError): b.receive(*last)
def test_ratchet_post_compromise_healing():
    a, b = rpair(); b.receive(*a.send(b"warm")); a.receive(*b.send(b"warm2"))
    leaked = copy.copy(b); leaked.skipped, leaked.seen = dict(b.skipped), set(b.seen)   # attacker steals Bob's full state
    a1 = a.send(b"a1")
    assert b.receive(*a1) == b"a1" and leaked.receive(*a1) == b"a1"       # inside the compromise window
    b1 = b.send(b"b1"); a.receive(*b1)                                     # Bob refreshes X25519 + ML-KEM keys
    a2 = a.send(b"a2")
    assert b.receive(*a2) == b"a2"
    with pytest.raises(InvalidTag): leaked.receive(*a2)                   # attacker locked out after the heal

def test_tls_version_probe(tls_server):
    from scanner.tls_scanner import scan_tls
    v = scan_tls("127.0.0.1", tls_server, insecure_inspect=True)["tls_versions"]; assert "TLSv1.3" in v or "TLSv1.2" in v

# ---- PQ key-exchange probe, offline mode, exposure ----
import os, struct
from scanner import pq_probe
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
def test_probe_classical_server_reports_classical(tls_server):
    r = pq_probe.probe_kex("127.0.0.1", tls_server)
    assert r["tls13"] is True and r["pq_hybrid"] is False and r["group"] in ("x25519", "secp256r1")
def test_probe_detects_pq_hybrid_with_real_mlkem():
    """Mock server: parses OUR ClientHello, runs real ML-KEM-768 encapsulation on the offered key share, answers like a PQ-capable TLS 1.3 server."""
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1); port = srv.getsockname()[1]; seen = {}
    def serve():
        c, _ = srv.accept(); data = c.recv(8192)
        i = data.index(b"\x11\xec\x04\xc0") + 4; ek = data[i:i + 1184]; seen["ek_len"] = len(ek)
        ss, kct = hybrid.encaps(ek); share = kct + hybrid.raw(X25519PrivateKey.generate().public_key())
        exts = struct.pack(">HHH", 43, 2, 0x0304) + struct.pack(">HHHH", 51, 2 + len(share), 0x11EC, len(share))[:6] + b""   # placeholder replaced below
        exts = struct.pack(">HHH", 43, 2, 0x0304)[:4] + b"\x03\x04" + struct.pack(">HH", 51, 4 + len(share)) + struct.pack(">HH", 0x11EC, len(share)) + share
        body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + b"\x13\x02" + b"\x00" + struct.pack(">H", len(exts)) + exts
        hs = b"\x02" + len(body).to_bytes(3, "big") + body; c.sendall(b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs); c.close()
    threading.Thread(target=serve, daemon=True).start()
    r = pq_probe.probe_kex("127.0.0.1", port); srv.close()
    assert seen["ek_len"] == 1184 and r == {"tls13": True, "group": "X25519MLKEM768", "pq_hybrid": True}
def test_tls_scan_flags_classical_kex(tls_server):
    from scanner.tls_scanner import scan_tls
    r = scan_tls("127.0.0.1", tls_server, insecure_inspect=True)
    assert r["pq_hybrid"] is False and any(f["algorithm"] == "Classical key exchange" for f in r["findings"])
def test_offline_paste_and_exposure():
    import app as A; c = A.create_app().test_client()
    j = c.post("/api/scan/text", json={"text": "var x = CryptoJS.MD5(a);\n<input name=card_number>", "records": 1000, "value_per_record": 50}).json
    assert any(f["algorithm"] == "MD5" for f in j["findings"]) and j["exposure"]["amount_exposed_if_decrypted"] == 50000 and "payment" in j["data"]["categories"]
    assert c.post("/api/scan/text", json={"text": ""}).status_code == 400

def test_rate_limit_configurable(monkeypatch):
    import app as A; monkeypatch.setenv("QS_RATE_LIMIT", "2"); A._hits.clear()
    monkeypatch.setattr(A.web_scanner, "scan_url", lambda url, allow_private=False: {"ok": True}); c = A.create_app().test_client()
    body = {"url": "http://127.0.0.1:1/", "authorized": True}
    assert c.post("/api/scan/url", json=body).status_code == 200 and c.post("/api/scan/url", json=body).status_code == 200
    r = c.post("/api/scan/url", json=body); assert r.status_code == 429 and "Try again in" in r.json["error"]
    monkeypatch.setenv("QS_RATE_LIMIT", "0"); assert c.post("/api/scan/url", json=body).status_code == 200; A._hits.clear()
