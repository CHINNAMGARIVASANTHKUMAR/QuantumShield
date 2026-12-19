"""Safe automatic fixes + annotations. Auto: MD5/SHA-1 -> SHA-256 (digest length changes!). Everything else (RSA/ECC/DES...) is annotated, not rewritten,
because replacing those changes keys, protocols and data formats and would break working code."""
import ast, difflib, re
AUTO = [re.compile(r"\bhashlib\.(?:md5|sha1)\("), re.compile(r"\bCryptoJS\.(?:MD5|SHA1)\("), re.compile(r"""(['"])SHA-?1\1""")]
REP = [lambda m: "hashlib.sha256(", lambda m: "CryptoJS.SHA256(", lambda m: m.group(1) + "SHA-256" + m.group(1)]
def fix_text(name, text, findings):
    cm = "#" if name.lower().endswith(".py") else "//"; lines = text.split("\n"); auto, changed = 0, set()
    for i, l in enumerate(lines):
        new = l
        for rx, rep in zip(AUTO, REP): new = rx.sub(rep, new)
        if new != l: lines[i] = new + f"  {cm} QUANTUMSHIELD: weak hash upgraded to SHA-256 (digest length changed; re-hash stored values)"; auto += 1; changed.add(i + 1)
    notes = {}
    for f in findings:
        if f["line"] in changed and f["algorithm"] in ("MD5", "SHA-1"): continue
        notes.setdefault(f["line"], []).append(f"{cm} QUANTUMSHIELD [{f['severity']}] {f['algorithm']}: {f['remediation']} (not auto-changed: needs key/protocol changes)")
    for ln in sorted(notes, reverse=True):
        ind = lines[ln - 1][:len(lines[ln - 1]) - len(lines[ln - 1].lstrip())]
        for n in notes[ln]: lines.insert(ln - 1, ind + n)
    out = "\n".join(lines)
    if name.lower().endswith(".py"):
        try: ast.parse(out)
        except SyntaxError: return {"text": text, "diff": "", "auto_fixed": 0, "annotated": 0, "note": "auto-fix skipped: result would not parse"}
    diff = "".join(difflib.unified_diff(text.splitlines(True), out.splitlines(True), "a/" + name, "b/" + name))
    return {"text": out, "diff": diff, "auto_fixed": auto, "annotated": sum(len(v) for v in notes.values())}
