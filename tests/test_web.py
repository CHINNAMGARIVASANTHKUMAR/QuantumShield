import functools, http.server, threading, pytest
from scanner import web_scanner
PAGE = b'<html><form><input type="password" name="password"><input name="card_number"><input name="email"></form><script src="/a.js"></script></html>'
JS = b'var h = CryptoJS.MD5(x);\nconst k = crypto.subtle.generateKey({name:"RSA-OAEP",modulusLength:2048},true,["encrypt"]);\n'
@pytest.fixture
def site():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(s):
            s.send_response(200); s.end_headers(); s.wfile.write(JS if s.path == "/a.js" else PAGE)
        def log_message(*a): pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/"; srv.shutdown()
def test_url_scan(site):
    r = web_scanner.scan_url(site, allow_private=True); algs = {f["algorithm"]: f for f in r["findings"]}
    assert {"MD5", "RSA", "Plain HTTP"} <= set(algs) and algs["MD5"]["line"] == 1 and algs["RSA"]["line"] == 2
    assert {"payment", "credentials", "pii"} <= set(r["data"]["categories"]) and r["data"]["hndl_risk"] == "High"
    assert 0 <= r["score"] < 100 and r["recommendations"] and all(f["id"] for f in r["findings"])
def test_url_api_guards(site):
    import app as A; c = A.create_app().test_client()
    assert c.post("/api/scan/url", json={"url": site}).status_code == 403                       # no authorization flag
    assert c.post("/api/scan/url", json={"url": "http://10.0.0.5/", "authorized": True}).status_code == 403   # private address not listed
    assert c.post("/api/scan/url", json={"url": site, "authorized": True}).json["score"] < 100
    assert b"QuantumShield" in c.get("/").data

def test_policy_public_host_allowed(monkeypatch):
    import app as A; monkeypatch.setattr(web_scanner.socket, "getaddrinfo", lambda h, p: [(2, 1, 6, "", ("93.184.216.34", 0))])
    monkeypatch.setattr(A.web_scanner, "scan_url", lambda url, allow_private=False: {"ok": True, "private": allow_private}); A._hits.clear()
    j = A.create_app().test_client().post("/api/scan/url", json={"url": "https://www.example.org/", "authorized": True}).json
    assert j["ok"] is True and j["private"] is False
def test_same_site_and_third_party_script():
    assert web_scanner.same_site("example.com", "www.example.com") and web_scanner.same_site("cdn.example.com", "example.com") and not web_scanner.same_site("example.com", "evil.com")
def test_third_party_js_scanned():
    class J(http.server.BaseHTTPRequestHandler):
        def do_GET(s): s.send_response(200); s.end_headers(); s.wfile.write(b"CryptoJS.DES.encrypt(a,b)")
        def log_message(*a): pass
    cdn = http.server.HTTPServer(("127.0.0.1", 0), J); threading.Thread(target=cdn.serve_forever, daemon=True).start()
    class P(http.server.BaseHTTPRequestHandler):
        def do_GET(s): s.send_response(200); s.end_headers(); s.wfile.write(f'<script src="http://localhost:{cdn.server_port}/x.js"></script>'.encode())
        def log_message(*a): pass
    pg = http.server.HTTPServer(("127.0.0.1", 0), P); threading.Thread(target=pg.serve_forever, daemon=True).start()
    r = web_scanner.scan_url(f"http://127.0.0.1:{pg.server_port}/", allow_private=True)
    assert any(f["algorithm"] == "DES/3DES/RC4" and "[third-party]" in f["where"] for f in r["findings"]) and r["scripts_scanned"] == 1
