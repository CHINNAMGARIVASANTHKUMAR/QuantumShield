import base64, io, pathlib, zipfile
from scanner import advisor, autofix, source_scanner
EXT = {".py", ".js", ".mjs", ".jsx", ".ts", ".tsx", ".java"}
MAX_FILES, MAX_TOTAL = 200, 5_000_000
def _collect(files):
    out, total = [], 0
    for f in files[:50]:
        name = pathlib.PurePosixPath(str(f.get("name", "file")).replace("\\", "/")); raw = base64.b64decode(f.get("content_b64", ""), validate=True)
        if name.suffix.lower() == ".zip":
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                for i in z.infolist():
                    p = pathlib.PurePosixPath(i.filename.replace("\\", "/"))
                    if i.is_dir() or p.is_absolute() or ".." in p.parts or p.suffix.lower() not in EXT: continue
                    data = z.open(i).read(MAX_TOTAL - total + 1); total += len(data)
                    if total > MAX_TOTAL or len(out) >= MAX_FILES: raise ValueError("upload too large (limit 5 MB and 200 code files)")
                    out.append((str(p), data))
        elif name.suffix.lower() in EXT:
            total += len(raw)
            if total > MAX_TOTAL or len(out) >= MAX_FILES: raise ValueError("upload too large (limit 5 MB and 200 code files)")
            out.append((name.name, raw))
    if not out: raise ValueError("no supported code files found (.py .js .ts .jsx .tsx .java or a .zip of them)")
    return out
def analyze(files):
    res, allf, zbuf = [], [], io.BytesIO(); n = 0
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zo:
        for name, raw in _collect(files):
            text = raw.decode("utf-8", "replace")
            try: fs = source_scanner.scan_py_text(text, name) if name.lower().endswith(".py") else source_scanner.scan_text(text, name, "Medium")
            except SyntaxError: res.append({"name": name, "error": "syntax error: file not analyzed"}); continue
            for f in fs: n += 1; f["id"] = f"QS-{n:03d}"; f["file"] = name
            fx = autofix.fix_text(name, text, fs); allf += fs; zo.writestr(name, fx["text"])
            res.append({"name": name, "diff": fx["diff"], "auto_fixed": fx["auto_fixed"], "annotated": fx["annotated"], "fixed_b64": base64.b64encode(fx["text"].encode()).decode(), **({"note": fx["note"]} if "note" in fx else {})})
    return {"findings": allf, "score": advisor.score(allf), "methodology": advisor.METHOD, "files": res, "zip_b64": base64.b64encode(zbuf.getvalue()).decode(),
            "stats": {"files": len(res), "findings": len(allf), "auto_fixed": sum(r.get("auto_fixed", 0) for r in res), "annotated": sum(r.get("annotated", 0) for r in res)}}
