"""AST-based Python scanner with import-alias resolution. Limits: Python only; dynamic/eval'd calls are missed."""
import ast, pathlib
MAX_BYTES = 1_000_000
Q = ("Broken by Shor's algorithm on a quantum computer.", "Plan migration to ML-KEM/ML-DSA (hybrid first).")
RULES = {
    "hashlib.md5": ("High", "MD5", "Collision-broken hash.", "Use SHA-256 or SHA-3."),
    "hashlib.sha1": ("Medium", "SHA-1", "Collision attacks are practical.", "Use SHA-256 or SHA-3."),
    "rsa.generate_private_key": ("High", "RSA") + Q, "RSA.generate": ("High", "RSA") + Q,
    "ec.generate_private_key": ("High", "ECC") + Q,
    "DES.new": ("Critical", "DES", "56-bit key, brute-forceable today.", "Use AES-256-GCM."),
}
import re
from scanner.advisor import ADV
JS_RULES = [(r"CryptoJS\.MD5|\bmd5\s*\(|MessageDigest\.getInstance\(\"MD5\"", "MD5", "High"), (r"CryptoJS\.SHA1|\bsha1\s*\(|[\"']SHA-?1[\"']", "SHA-1", "Medium"),
 (r"RSA-OAEP|RSASSA-PKCS1|JSEncrypt|forge\.pki\.rsa|KeyPairGenerator\.getInstance\(\"RSA\"", "RSA", "High"),
 (r"ECDSA|ECDH|elliptic|secp256|prime256v1|[\"']P-256[\"']|KeyPairGenerator\.getInstance\(\"EC\"", "ECC", "High"),
 (r"CryptoJS\.(?:Triple)?DES|TripleDES|\bRC4\b|Cipher\.getInstance\(\"DES", "DES/3DES/RC4", "Critical"), (r"AES-CBC|CryptoJS\.AES|AES/CBC", "AES (check mode)", "Low")]
FIX = {"MD5": "hashlib.sha256(data)  /  crypto.subtle.digest('SHA-256', data)", "SHA-1": "hashlib.sha256(data)  /  crypto.subtle.digest('SHA-256', data)",
 "RSA": "key exchange -> ML-KEM-768 + X25519 hybrid; signatures -> ML-DSA-65 (keep RSA only as hybrid fallback during migration)",
 "ECC": "key exchange -> ML-KEM-768 + X25519 hybrid; signatures -> ML-DSA-65 or Ed25519+ML-DSA dual signature",
 "DES/3DES/RC4": "AESGCM(os.urandom(32)).encrypt(nonce, data, aad)  /  AES-GCM via crypto.subtle", "AES (check mode)": "use AES-256-GCM with a unique nonce per message"}
def scan_text(text, where, conf="Low"):
    out = []
    for rx, alg, sev in JS_RULES:
        for m in re.finditer(rx, text):
            ln = text.count("\n", 0, m.start()) + 1
            out.append({"severity": sev, "algorithm": alg, "where": where, "file": where, "line": ln, "evidence": text.splitlines()[ln - 1].strip()[:140],
                        "explanation": ADV[alg][2], "remediation": ADV[alg][1], "suggested_change": FIX[alg], "confidence": conf})
    return out
def _aliases(tree):
    a = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for x in n.names: a[x.asname or x.name] = x.name
        elif isinstance(n, ast.ImportFrom) and n.module:
            for x in n.names: a[x.asname or x.name] = f"{n.module}.{x.name}"
    return a
def scan_file(path):
    p = pathlib.Path(path)
    if p.stat().st_size > MAX_BYTES: return []
    return scan_py_text(p.read_text(encoding="utf-8", errors="replace"), str(p))
def scan_py_text(src, name):
    p = name; tree = ast.parse(src); al = _aliases(tree); out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            head, _, rest = ast.unparse(node.func).partition(".")
            full = al.get(head, head) + ("." + rest if rest else "")
            for suf, (sev, alg, why, fix) in RULES.items():
                if full == suf or full.endswith("." + suf):
                    out.append({"severity": sev, "algorithm": alg, "file": str(p), "line": node.lineno,
                        "evidence": ast.get_source_segment(src, node), "explanation": why,
                        "remediation": fix, "suggested_change": FIX.get(alg, fix), "confidence": "Medium"})
    return out
def scan_dir(root):
    root = pathlib.Path(root).resolve(); out = []
    for f in sorted(root.rglob("*.py")):
        if f.resolve().is_relative_to(root):
            try: out += scan_file(f)
            except SyntaxError: pass
    for f in sorted(root.rglob("*")):
        if f.suffix in (".js", ".ts", ".java") and f.is_file() and f.stat().st_size <= MAX_BYTES and f.resolve().is_relative_to(root):
            out += scan_text(f.read_text(encoding="utf-8", errors="replace"), str(f))
    for i, x in enumerate(out, 1): x["id"] = f"QS-{i:03d}"
    return out
