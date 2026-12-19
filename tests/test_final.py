import base64, pytest
from cryptography_engine import sealed
import app as A
b64 = lambda b: base64.b64encode(b).decode()
def client(): return A.create_app().test_client()
def test_signature_roundtrip_tamper_and_wrong_key():
    k, other = sealed.generate_signing_keys(), sealed.generate_signing_keys(); sig = sealed.sign(k["private"], b"data")
    assert len(sig) == 64 + 3309 and sealed.verify(k["public"], b"data", sig)
    assert not sealed.verify(k["public"], b"datb", sig) and not sealed.verify(other["public"], b"data", sig)
    assert not sealed.verify(k["public"], b"data", sig[:64] + bytes([sig[64] ^ 1]) + sig[65:])    # ML-DSA half broken
    assert not sealed.verify(k["public"], b"data", bytes([sig[0] ^ 1]) + sig[1:])                  # Ed25519 half broken
def test_signed_encrypt_decrypt_api():
    c = client(); k, s, s2 = c.post("/api/crypto/keygen").json, c.post("/api/crypto/sign-keygen").json, c.post("/api/crypto/sign-keygen").json
    e = c.post("/api/crypto/encrypt", json={"public": k["public"], "message": "from alice", "signing_private": s["private"]}).json; assert e["signed"]
    ok = c.post("/api/crypto/decrypt", json={"private": k["private"], "package_b64": e["package_b64"], "sender_public": s["public"]}).json
    assert ok["text"] == "from alice" and ok["verified"] is True
    assert c.post("/api/crypto/decrypt", json={"private": k["private"], "package_b64": e["package_b64"], "sender_public": s2["public"]}).status_code == 400
    assert c.post("/api/crypto/decrypt", json={"private": k["private"], "package_b64": e["package_b64"]}).json["verified"] is None
    raw = bytearray(base64.b64decode(e["package_b64"])); raw[-1] ^= 1
    assert c.post("/api/crypto/decrypt", json={"private": k["private"], "package_b64": b64(bytes(raw)), "sender_public": s["public"]}).status_code == 400
    u = c.post("/api/crypto/encrypt", json={"public": k["public"], "message": "x"}).json
    assert c.post("/api/crypto/decrypt", json={"private": k["private"], "package_b64": u["package_b64"], "sender_public": s["public"]}).status_code == 400
def test_history_and_reports_with_xss_safety():
    c = client(); r = c.post("/api/scan/text", json={"text": "var h = CryptoJS.MD5('<script>alert(1)</script>');"}).json; i = r["history_id"]
    assert r["methodology"]["penalties"]["Critical"] == 25 and any(x["id"] == i for x in c.get("/api/history").json["scans"])
    assert c.get(f"/api/history/{i}").json["score"] == r["score"]
    assert c.get(f"/api/history/{i}/report?format=pdf").data[:4] == b"%PDF"
    assert b"MD5" in c.get(f"/api/history/{i}/report?format=csv").data
    h = c.get(f"/api/history/{i}/report?format=html").data; assert b"<script>alert" not in h and b"&lt;script&gt;" in h
    assert c.get(f"/api/history/{i}/report?format=exe").status_code == 404 and c.get("/api/history/9999").status_code == 404
    assert c.delete(f"/api/history/{i}").json == {"deleted": True} and c.get(f"/api/history/{i}").status_code == 404
def test_code_history_and_benchmark_api():
    c = client(); r = c.post("/api/code/analyze", json={"files": [{"name": "a.py", "content_b64": b64(b"import hashlib\nhashlib.md5(b'1')\n")}]}).json
    assert r["score"] < 100 and c.get(f"/api/history/{r['history_id']}").json["findings"][0]["algorithm"] == "MD5" and "files" not in c.get(f"/api/history/{r['history_id']}").json
    b = c.get("/api/benchmark").json; assert len(b["rows"]) == 9 and b["sizes"]["mldsa65_signature_bytes"] == 3309 and all(x["mean_ms"] > 0 for x in b["rows"])
