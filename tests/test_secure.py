import base64, io, zipfile, pytest
from cryptography_engine import sealed
from scanner import autofix, code_analyzer, source_scanner
b64 = lambda b: base64.b64encode(b).decode()
def test_sealed_message_and_binary_file_roundtrip():
    k = sealed.generate_keys()
    for name, data in (("message.txt", "salam, quantum".encode()), ("pic.bin", bytes(range(256)) * 50)):
        n, d = sealed.decrypt(k["private"], sealed.encrypt(k["public"], name, data)); assert (n, d) == (name, data)
def test_sealed_rejects_tamper_and_wrong_key_and_garbage():
    k, other = sealed.generate_keys(), sealed.generate_keys(); pkg = sealed.encrypt(k["public"], "m.txt", b"secret")
    assert b"secret" not in pkg and len(pkg) > 1100
    for bad in (pkg[:-1] + bytes([pkg[-1] ^ 1]), pkg[:100] + bytes([pkg[100] ^ 1]) + pkg[101:]):
        with pytest.raises(ValueError): sealed.decrypt(k["private"], bad)
    with pytest.raises(ValueError): sealed.decrypt(other["private"], pkg)
    with pytest.raises(ValueError): sealed.decrypt(k["private"], b"junk")
    with pytest.raises(ValueError): sealed.encrypt("AAAA", "m", b"x")
def test_autofix_python_and_js():
    py = "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nh = hashlib.md5(b'x').hexdigest()\nk = rsa.generate_private_key(65537, 2048)\n"
    fs = source_scanner.scan_py_text(py, "a.py"); fx = autofix.fix_text("a.py", py, fs)
    assert "hashlib.sha256(b'x')" in fx["text"] and "md5" not in fx["text"].split("QUANTUMSHIELD")[0] and fx["auto_fixed"] == 1 and fx["annotated"] == 1
    assert "# QUANTUMSHIELD [High] RSA" in fx["text"] and "rsa.generate_private_key(65537, 2048)" in fx["text"] and fx["diff"].startswith("--- a/a.py"); compile(fx["text"], "a.py", "exec")
    js = "const h = CryptoJS.MD5(x);\nconst a = 'SHA-1';\n"; fj = autofix.fix_text("b.js", js, source_scanner.scan_text(js, "b.js"))
    assert "CryptoJS.SHA256(x)" in fj["text"] and "'SHA-256'" in fj["text"] and fj["auto_fixed"] == 2
def test_analyze_zip_blocks_traversal_and_returns_fixed_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z: z.writestr("pkg/a.py", "import hashlib\nhashlib.sha1(b'1')\n"); z.writestr("../evil.py", "import hashlib\nhashlib.md5(b'1')\n"); z.writestr("n.txt", "x")
    r = code_analyzer.analyze([{"name": "p.zip", "content_b64": b64(buf.getvalue())}])
    assert [f["name"] for f in r["files"]] == ["pkg/a.py"] and r["stats"]["auto_fixed"] == 1
    out = zipfile.ZipFile(io.BytesIO(base64.b64decode(r["zip_b64"]))); assert "sha256" in out.read("pkg/a.py").decode() and out.namelist() == ["pkg/a.py"]
    with pytest.raises(ValueError): code_analyzer.analyze([{"name": "x.txt", "content_b64": b64(b"hi")}])
def test_bad_python_does_not_crash_and_api(tmp_path):
    import app as A; c = A.create_app().test_client()
    r = c.post("/api/code/analyze", json={"files": [{"name": "bad.py", "content_b64": b64(b"def (:\n")}, {"name": "ok.js", "content_b64": b64(b"CryptoJS.MD5(a)")}]}).json
    assert r["files"][0]["error"] and r["stats"]["auto_fixed"] == 1
    assert c.post("/api/code/analyze", json={"files": [{"name": "z.zip", "content_b64": b64(b"notzip")}]}).status_code == 400
    k = c.post("/api/crypto/keygen").json; e = c.post("/api/crypto/encrypt", json={"public": k["public"], "message": "hello"}).json
    assert e["filename"] == "message.txt.qsx" and c.post("/api/crypto/decrypt", json={"private": k["private"], "package_b64": e["package_b64"]}).json["text"] == "hello"
    f = c.post("/api/crypto/encrypt", json={"public": k["public"], "filename": "../../x.bin", "data_b64": b64(b"\x00\xffdata")}).json
    d = c.post("/api/crypto/decrypt", json={"private": k["private"], "package_b64": f["package_b64"]}).json
    assert d["filename"] == "x.bin" and base64.b64decode(d["data_b64"]) == b"\x00\xffdata"
    assert c.post("/api/crypto/decrypt", json={"private": k["private"], "package_b64": "AAAA"}).status_code == 400
    assert c.post("/api/crypto/encrypt", json={"public": "bad", "message": "x"}).status_code == 400
