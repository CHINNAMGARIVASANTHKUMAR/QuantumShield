"""URL scanner for real sites: TLS/cert + legacy-protocol probe, HSTS, page + same-site and third-party JS crypto usage, data signals.
Static analysis only: server-side or heavily obfuscated crypto is invisible."""
import ipaddress, re, socket, urllib.request, urllib.parse, urllib.error
from scanner import advisor, source_scanner, tls_scanner
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36 QuantumShieldPro/1.0"
MAX_BYTES, MAX_JS = 1_500_000, 15
def _base(h): h = h.lower(); return h[4:] if h.startswith("www.") else h
def same_site(a, b): a, b = _base(a), _base(b); return a == b or a.endswith("." + b) or b.endswith("." + a)
def is_private(host):
    try: infos = socket.getaddrinfo(host, None)
    except socket.gaierror: raise ValueError(f"cannot resolve {host}")
    return any((lambda i: i.is_private or i.is_loopback or i.is_link_local or i.is_reserved)(ipaddress.ip_address(x[4][0].split("%")[0])) for x in infos)
class _Redir(urllib.request.HTTPRedirectHandler):
    def __init__(s, host, ap): s.host, s.ap = host, ap
    def redirect_request(s, req, fp, code, msg, hdrs, newurl):
        nh = urllib.parse.urlparse(newurl).hostname
        if not nh or not same_site(nh, s.host) or (not s.ap and is_private(nh)): raise urllib.error.URLError("redirect to a different site blocked")
        return super().redirect_request(req, fp, code, msg, hdrs, newurl)
def _get(url, host, timeout, ap):
    op = urllib.request.build_opener(_Redir(host, ap)); rq = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,application/javascript,*/*"})
    with op.open(rq, timeout=timeout) as r: return r.read(MAX_BYTES + 1)[:MAX_BYTES].decode("utf-8", "replace"), r.headers, r.geturl()
def _finish(res, F, html):
    low, cats = html.lower(), set()
    for c, rx in advisor.SIGNALS.items():
        if re.search(r"(?:name|id|placeholder|autocomplete|type)=(?:\"[^\"]*|'[^']*|[^\s>\"']*)(?:%s)" % rx, low) or (c == "health" and re.search(rx, low)): cats.add(c)
    uniq = {}
    for f in F: uniq.setdefault((f["algorithm"], f.get("where"), f.get("line")), f)
    F = sorted(uniq.values(), key=lambda f: -advisor.SEV.get(f["severity"], 0))
    for i, f in enumerate(F, 1): f["id"] = f"QS-{i:03d}"
    res.update(findings=F, score=advisor.score(F), counts={s: sum(f["severity"] == s for f in F) for s in advisor.SEV}, data=advisor.data_value(cats), recommendations=advisor.recommendations(F), methodology=advisor.METHOD)
    return res
def analyze_text(text, name="pasted"):
    """Offline mode for sites that block scanners: paste page HTML or JS."""
    res = {"url": name, "tls": None, "scripts_scanned": 0, "limits": ["Offline analysis of pasted text only; no network checks (TLS, headers) were made."]}
    return _finish(res, source_scanner.scan_text(text[:1_500_000], name), text)
def scan_url(url, timeout=10, allow_private=False):
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname: raise ValueError("URL must be http(s)")
    F, res = [], {"url": url, "tls": None, "scripts_scanned": 0, "limits": ["Static analysis of the page and up to 15 scripts (same-site and third-party); server-side, obfuscated or dynamically built crypto is invisible.",
        "Hybrid-PQ detection uses a raw TLS 1.3 ClientHello: it shows what the server picks for THIS client; CDNs may answer differently per client.", "Some sites block scanners (403); use the paste/offline mode then.", "Data value is a heuristic, not a measured amount."]}
    html, hdrs, final = _get(url, u.hostname, timeout, allow_private); fu = urllib.parse.urlparse(final); res["final_url"] = final
    if fu.scheme == "http":
        F.append({"severity": "Critical", "algorithm": "Plain HTTP", "where": final, "evidence": "scheme http://", "explanation": advisor.ADV["Plain HTTP"][2], "remediation": advisor.ADV["Plain HTTP"][1], "confidence": "High"})
    else:
        t = tls_scanner.scan_tls(fu.hostname, fu.port or 443, timeout); res["tls"] = {k: t.get(k) for k in ("tls_version", "tls_versions", "kex_group", "pq_hybrid", "cipher", "cipher_bits", "key", "days_to_expiry", "error")}
        if t.get("error"): res["limits"].append("TLS inspection failed: " + t["error"])
        for f in t["findings"]: f["where"] = "TLS handshake"; F.append(f)
        if not hdrs.get("Strict-Transport-Security"):
            F.append({"severity": "Low", "algorithm": "HSTS missing", "where": final, "evidence": "no Strict-Transport-Security header", "explanation": "Browsers may be downgraded to HTTP.", "remediation": "Send HSTS.", "confidence": "High"})
    for src in list(dict.fromkeys(re.findall(r"<script[^>]+src=[\"']([^\"']+)", html)))[:MAX_JS]:
        full = urllib.parse.urljoin(final, src); pu = urllib.parse.urlparse(full)
        if pu.scheme not in ("http", "https") or not pu.hostname: continue
        try:
            if not allow_private and is_private(pu.hostname): res["limits"].append(f"skipped private-address script {full}"); continue
            F += source_scanner.scan_text(_get(full, pu.hostname, timeout, allow_private)[0], full + ("" if same_site(pu.hostname, fu.hostname) else " [third-party]")); res["scripts_scanned"] += 1
        except (urllib.error.URLError, OSError, ValueError) as e: res["limits"].append(f"could not fetch {full}: {e}")
    F += source_scanner.scan_text(html, final)   # inline scripts
    return _finish(res, F, html)
