"""Real-browser test: python tests/e2e_dashboard.py  (needs playwright + chromium). Runs the full dashboard flow N times."""
import http.server, subprocess, sys, threading, time, urllib.request
from playwright.sync_api import sync_playwright
PAGE = b'<html><form><input type="password" name="password"><input name="card_number"><input name="email"></form><script src="/a.js"></script></html>'
JS = b'var h = CryptoJS.MD5(x);\nconst k = crypto.subtle.generateKey({name:"RSA-OAEP",modulusLength:2048},true,["encrypt"]);\n'
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s): s.send_response(200); s.end_headers(); s.wfile.write(JS if s.path == "/a.js" else PAGE)
    def log_message(*a): pass
srv = http.server.HTTPServer(("127.0.0.1", 8099), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
import os, tempfile
app = subprocess.Popen([sys.executable, "app.py"], env={**os.environ, "QS_DB": tempfile.mkdtemp() + "/e2e.db"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(40):
    try: urllib.request.urlopen("http://127.0.0.1:5000/api/health"); break
    except OSError: time.sleep(0.25)
bad = 0
with sync_playwright() as p:
    b = p.chromium.launch()
    for i in range(1, 6):
        errs = []; pg = b.new_page(viewport={"width": 1280, "height": 1500}); pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.on("console", lambda m: m.type == "error" and errs.append(m.text)); pg.goto("http://127.0.0.1:5000/")
        pg.click("#scanBtn"); pg.wait_for_selector("#webErr:not(:empty)"); assert "authorized" in pg.inner_text("#webErr"); errs.clear()   # guard works; its 403 is expected
        pg.fill("#url", "http://127.0.0.1:8099/"); pg.check("#auth"); pg.click("#scanBtn"); pg.wait_for_selector("#webOut:not([hidden])", timeout=15000)
        score, rows, recs = int(pg.text_content("#scoreTxt")), pg.locator("#rows tr").count(), pg.locator("#recs .rec").count()
        pg.click("summary"); pg.fill("#paste", "var h = CryptoJS.MD5(x);"); pg.click("#pasteBtn"); pg.wait_for_function("document.getElementById('rows').innerText.includes('MD5')"); pg.fill("#recn", "1000"); pg.fill("#recv", "50")
        pg.click("#pasteBtn"); pg.wait_for_function("document.getElementById('data').innerText.includes('Exposure')")
        pg.click("[data-t=code]"); pg.fill("#ctext", "import hashlib\nh = hashlib.md5(b'x')\nfrom Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"); pg.click("#cPasteBtn")
        pg.wait_for_selector("#codeRows tr"); crows = pg.locator("#codeRows tr").count(); assert "sha256" in pg.inner_text("#diff") and "QUANTUMSHIELD" in pg.inner_text("#diff")
        with pg.expect_download() as dl: pg.click("#codeDl button")
        assert "sha256" in open(dl.value.path()).read()
        open("/tmp/up.py", "w").write("import hashlib\nhashlib.sha1(b'1')\n"); pg.set_input_files("#cfiles", "/tmp/up.py"); pg.click("#cFileBtn"); pg.wait_for_function("document.getElementById('codeSum').innerText.includes('1 fixed')")
        pg.fill("#curl", "http://127.0.0.1:8099/"); pg.check("#cauth"); pg.click("#cUrlBtn"); pg.wait_for_function("document.getElementById('codeSum').innerText.includes('site code')")
        pg.click("[data-t=msg]"); pg.click("#kgBtn"); pg.wait_for_function("document.getElementById('pubk').value.length>1000")
        pg.fill("#plain", "Hello, quantum-safe world"); pg.click("#encBtn"); pg.wait_for_function("document.getElementById('pkg').value.length>1000"); assert "Hello" not in pg.input_value("#pkg")
        pg.click("#decBtn"); pg.wait_for_function("document.getElementById('decOut').innerText.includes('Hello, quantum-safe world')")
        open("/tmp/secret.bin", "wb").write(bytes(range(256))); pg.set_input_files("#efile", "/tmp/secret.bin"); pg.click("#encBtn"); pg.wait_for_function("document.getElementById('encInfo').innerText.includes('secret.bin')")
        pg.click("#decBtn"); pg.wait_for_selector("#decOut button")
        with pg.expect_download() as d2: pg.click("#decOut button")
        assert open(d2.value.path(), "rb").read() == bytes(range(256))
        pg.click("#sgBtn"); pg.wait_for_function("document.getElementById('sigpub').value.length>2000"); pg.fill("#plain", "signed hello"); pg.click("#encBtn"); pg.wait_for_function("document.getElementById('encInfo').innerText.startsWith('Signed')")
        pg.click("#decBtn"); pg.wait_for_function("document.getElementById('decOut').innerText.includes('Sender verified')")
        pg.click("[data-t=hist]"); pg.wait_for_selector("#histRows tr"); assert pg.locator("#histRows tr").count() >= 1
        href = pg.locator("#histRows a").first.get_attribute("href"); assert pg.request.get("http://127.0.0.1:5000" + href).status == 200
        pg.click("[data-t=bench]"); pg.click("#benchBtn"); pg.wait_for_function("document.querySelectorAll('#benchOut .bar').length>=9", timeout=60000)
        pg.click("[data-t=web]")
        if i == 5: pg.click("[data-t=web]"); pg.screenshot(path="/mnt/user-data/outputs/dashboard.png", full_page=True)
        ok = not errs and 0 <= score < 100 and rows >= 3 and recs >= 2 and crows >= 2
        bad += not ok; print(f"run {i}: score={score} findings={rows} recs={recs} code_rows={crows} errors={errs} -> {'PASS' if ok else 'FAIL'}"); pg.close()
    b.close()
app.terminate(); srv.shutdown(); sys.exit(bad)
