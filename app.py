import base64, collections, os, pathlib, time, urllib.parse, zipfile
from flask import Flask, Response, request, send_from_directory
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography_engine import hybrid
from messenger.sessions import Initiator, Responder
from cryptography_engine import sealed
from scanner import advisor, code_analyzer, history, reports, source_scanner, tls_scanner, web_scanner
ROOT = pathlib.Path(os.environ.get("QS_SCAN_ROOT", "samples")).resolve()
ALLOWED = set(os.environ.get("QS_ALLOWED_HOSTS", "127.0.0.1,localhost").split(","))
_hits = collections.deque()
def _with_exposure(res, d):
    try: n, v = float(d.get("records") or 0), float(d.get("value_per_record") or 0)
    except (TypeError, ValueError): return res
    if 0 < n <= 1e12 and 0 < v <= 1e12: res["exposure"] = advisor.exposure(n, v, res["data"])
    return res
def _store(kind, target, res):
    res["history_id"] = history.save(kind, target, res); return res
def create_app():
    app = Flask(__name__); app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
    @app.get("/")
    def index(): return send_from_directory(pathlib.Path(__file__).parent / "frontend", "index.html")
    @app.post("/api/scan/url")
    def scan_url():
        d = request.get_json(silent=True) or {}; url = d.get("url", "")
        if d.get("authorized") is not True: return {"error": "confirm you are authorized to scan this target"}, 403
        try: u = urllib.parse.urlparse(url); host = u.hostname
        except ValueError: host = None
        if not host or u.scheme not in ("http", "https"): return {"error": "enter a full http(s) URL, e.g. https://www.example.com/"}, 400
        try: private = web_scanner.is_private(host)
        except ValueError as e: return {"error": str(e)}, 502
        listed = "*" in ALLOWED or host in ALLOWED
        if private and not listed: return {"error": f"{host} is a private/local address; add it to QS_ALLOWED_HOSTS to scan it"}, 403
        now = time.time()
        while _hits and now - _hits[0] > 600: _hits.popleft()
        limit = int(os.environ.get("QS_RATE_LIMIT", "60"))
        if limit > 0 and len(_hits) >= limit:
            wait = int(600 - (now - _hits[0])) + 1
            return {"error": f"rate limit: {limit} scans per 10 minutes. Try again in {wait} seconds, or restart the app (Ctrl+C, then python app.py), or set QS_RATE_LIMIT=200."}, 429
        _hits.append(now)
        try: res = web_scanner.scan_url(url, allow_private=private and listed)
        except (ValueError, OSError) as e: return {"error": f"scan failed: {e}. If the site blocks scanners, use the paste/offline box."}, 502
        return _store("url", url, _with_exposure(res, d))
    @app.post("/api/scan/text")
    def scan_text():
        d = request.get_json(silent=True) or {}; text = d.get("text")
        if not isinstance(text, str) or not text.strip(): return {"error": "paste some page HTML or JavaScript"}, 400
        return _store("text", "pasted text", _with_exposure(web_scanner.analyze_text(text), d))
    @app.post("/api/code/analyze")
    def code_analyze():
        try: return _store("code", "uploaded code", code_analyzer.analyze((request.get_json(silent=True) or {}).get("files") or []))
        except (ValueError, zipfile.BadZipFile) as e: return {"error": f"could not analyze upload: {e}"}, 400
    @app.post("/api/crypto/sign-keygen")
    def sign_keygen(): return sealed.generate_signing_keys()
    @app.get("/api/history")
    def hist_list(): return {"scans": history.listing()}
    @app.get("/api/history/<int:i>")
    def hist_get(i): return history.get(i) or ({"error": "not found"}, 404)
    @app.delete("/api/history/<int:i>")
    def hist_del(i): return {"deleted": history.delete(i)}
    @app.get("/api/history/<int:i>/report")
    def hist_report(i):
        r = history.get(i); fmt = request.args.get("format", "pdf")
        if r is None or fmt not in ("json", "csv", "html", "pdf"): return {"error": "not found or bad format"}, 404
        body = {"json": reports.to_json, "csv": reports.to_csv, "html": reports.to_html, "pdf": reports.to_pdf}[fmt](r)
        return Response(body, mimetype={"json": "application/json", "csv": "text/csv", "html": "text/html", "pdf": "application/pdf"}[fmt], headers={"Content-Disposition": f"attachment; filename=quantumshield-report-{i}.{fmt}"})
    @app.get("/api/benchmark")
    def bench():
        from benchmarks.bench import run
        rows, sizes = run(); return {"rows": [{"operation": a, "mean_ms": m, "median_ms": md} for a, m, md in rows], "sizes": sizes, "note": "Measured on the machine running this app."}
    @app.post("/api/crypto/keygen")
    def keygen(): return sealed.generate_keys()
    @app.post("/api/crypto/encrypt")
    def crypto_encrypt():
        d = request.get_json(silent=True) or {}
        try:
            if isinstance(d.get("message"), str): name, data = "message.txt", d["message"].encode()
            else: name, data = pathlib.PurePosixPath(str(d.get("filename", "file")).replace("\\", "/")).name[:100] or "file", base64.b64decode(d.get("data_b64", ""), validate=True)
            if not data or len(data) > 4_000_000: return {"error": "provide a message or a file up to 4 MB"}, 400
            pkg = sealed.encrypt(d.get("public", ""), name, data)
        except ValueError as e: return {"error": str(e)}, 400
        signed = False
        if d.get("signing_private"):
            try: pkg = sealed.wrap_signed(pkg, sealed.sign(d["signing_private"], pkg)); signed = True
            except ValueError as e: return {"error": str(e)}, 400
        return {"package_b64": base64.b64encode(pkg).decode(), "package_bytes": len(pkg), "filename": name + ".qsx", "signed": signed}
    @app.post("/api/crypto/decrypt")
    def crypto_decrypt():
        d = request.get_json(silent=True) or {}
        try:
            signed, sig, inner = sealed.unwrap(base64.b64decode("".join(str(d.get("package_b64", "")).split()), validate=True)); verified = None
            if d.get("sender_public"):
                if not signed: return {"error": "this package is not signed, so the sender cannot be verified"}, 400
                if not sealed.verify(d["sender_public"], inner, sig): return {"error": "sender signature check FAILED: wrong sender key or package modified"}, 400
                verified = True
            name, data = sealed.decrypt(d.get("private", ""), inner)
        except ValueError as e: return {"error": str(e)}, 400
        try: text = data.decode("utf-8") if name == "message.txt" else None
        except UnicodeDecodeError: text = None
        return {"filename": name, "data_b64": base64.b64encode(data).decode(), "text": text, "signed": signed, "verified": verified}
    @app.get("/api/health")
    def health(): return {"status": "ok"}
    @app.post("/api/scan/source")
    def scan_source():
        rel = (request.get_json(silent=True) or {}).get("path", "")
        target = (ROOT / rel).resolve()
        if not isinstance(rel, str) or not target.is_relative_to(ROOT) or not target.is_dir():
            return {"error": "path must be a directory inside the scan root"}, 400
        return {"findings": source_scanner.scan_dir(target)}
    @app.post("/api/scan/tls")
    def scan_tls():
        d = request.get_json(silent=True) or {}; host, port = d.get("host"), d.get("port", 443)
        if host not in ALLOWED or not isinstance(port, int) or not 1 <= port <= 65535:
            return {"error": "host not in authorized list (QS_ALLOWED_HOSTS)"}, 403
        return tls_scanner.scan_tls(host, port, insecure_inspect=bool(d.get("insecure_inspect")))
    @app.post("/api/messenger/demo")
    def demo():
        msg = str((request.get_json(silent=True) or {}).get("message", "hello")).encode()[:1024]
        s, c = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        r = Responder(s); (ct, xp, sig), cch = Initiator(c, hybrid.raw(s.public_key())).respond(*r.hello())
        sch = r.finish(ct, xp, sig, hybrid.raw(c.public_key()))
        seq, wire = cch.seal(msg)
        return {"server_fingerprint": hybrid.fingerprint(hybrid.raw(s.public_key())), "kem_ciphertext_bytes": len(ct),
                "wire_hex": wire.hex(), "decrypted": sch.open(seq, wire).decode(errors="replace")}
    return app
if __name__ == "__main__":
    create_app().run(host=os.environ.get("QS_HOST", "127.0.0.1"), port=int(os.environ.get("QS_PORT", "5000")))
