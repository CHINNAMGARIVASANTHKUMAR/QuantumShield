"""Run on YOUR machine: python selfcheck.py  -> prints PASS/FAIL for each component."""
import http.server, ssl, sys, threading
def step(name, fn):
    try: fn(); print("PASS", name); return 0
    except Exception as e: print("FAIL", name, "->", repr(e)); return 1
def handshake():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K
    from cryptography_engine import hybrid
    from messenger.sessions import Initiator, Responder
    from messenger.ratchet import Ratchet
    s, c = K.generate(), K.generate(); r = Responder(s); (ct, xp, sg), cc = Initiator(c, hybrid.raw(s.public_key())).respond(*r.hello()); sc = r.finish(ct, xp, sg, hybrid.raw(c.public_key()))
    a, b = Ratchet.initiator(cc), Ratchet.responder(sc); assert b.receive(*a.send(b"hi")) == b"hi" and a.receive(*b.send(b"yo")) == b"yo"
def code_scan():
    from scanner import source_scanner; import pathlib, tempfile
    d = pathlib.Path(tempfile.mkdtemp()); (d / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8"); assert source_scanner.scan_dir(d)[0]["algorithm"] == "MD5"
def url_scan():
    from scanner import web_scanner
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(s): s.send_response(200); s.end_headers(); s.wfile.write(b"<script>CryptoJS.MD5(x)</script>")
        def log_message(*a): pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    r = web_scanner.scan_url(f"http://127.0.0.1:{srv.server_port}/", allow_private=True); srv.shutdown(); assert any(f["algorithm"] == "MD5" for f in r["findings"])
def pq_probe():
    from scanner import pq_probe as p; h = p.build_client_hello("example.com"); assert h[0] == 0x16 and len(h) > 1200
def sealed_crypto():
    from cryptography_engine import sealed
    k = sealed.generate_keys(); assert sealed.decrypt(k["private"], sealed.encrypt(k["public"], "m.txt", b"hello")) == ("m.txt", b"hello")
def autofix():
    from scanner import autofix as a, source_scanner as sc
    src = "import hashlib\nhashlib.md5(b'x')\n"; assert "sha256" in a.fix_text("a.py", src, sc.scan_py_text(src, "a.py"))["text"]
def signatures():
    from cryptography_engine import sealed
    k = sealed.generate_signing_keys(); sg = sealed.sign(k["private"], b"d"); assert sealed.verify(k["public"], b"d", sg) and not sealed.verify(k["public"], b"e", sg)
def reports():
    from scanner import reports as r
    assert r.to_pdf({"findings": [{"id": "QS-001", "severity": "High", "algorithm": "MD5"}], "score": 85})[:4] == b"%PDF"
def api():
    import app; c = app.create_app().test_client(); assert c.get("/api/health").json == {"status": "ok"}
print("Python", sys.version.split()[0], "|", ssl.OPENSSL_VERSION)
sys.exit(sum(step(n, f) for n, f in [("hybrid handshake + ratchet", handshake), ("code scanner", code_scan), ("URL scanner (local)", url_scan), ("PQ ClientHello builder", pq_probe), ("encrypt/decrypt message+file", sealed_crypto), ("code auto-fix", autofix), ("ML-DSA-65 + Ed25519 signatures", signatures), ("PDF report", reports), ("Flask API", api)]))
