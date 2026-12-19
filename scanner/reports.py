import csv, html, io, json
from xml.sax.saxutils import escape
COLS = ("id", "severity", "algorithm", "where", "line", "evidence", "remediation", "confidence")
def _where(f): return f.get("where") or f.get("file") or ""
def to_json(r): return json.dumps(r, indent=2)
def to_csv(r):
    o = io.StringIO(); w = csv.writer(o); w.writerow(COLS)
    for f in r.get("findings", []): w.writerow([(_where(f) if c == "where" else f.get(c, "")) for c in COLS])
    return o.getvalue()
def _summary(r): return [("Target", r.get("target") or r.get("url", "")), ("Time (UTC)", r.get("ts", "")), ("Score (rough indicator, not proof of security)", r.get("score", "")), ("Findings", len(r.get("findings", [])))]
def to_html(r):
    e = html.escape; rows = "".join("<tr>" + "".join(f"<td>{e(str(_where(f) if c == 'where' else f.get(c, '')))}</td>" for c in COLS) + "</tr>" for f in r.get("findings", []))
    meta = "".join(f"<p><b>{e(k)}:</b> {e(str(v))}</p>" for k, v in _summary(r)); m = r.get("methodology", {})
    return ("<!doctype html><meta charset=utf-8><title>QuantumShield Pro report</title><style>body{font:14px system-ui;margin:30px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:6px;text-align:left;vertical-align:top;word-break:break-word}th{background:#eee}</style>"
            f"<h1>QuantumShield Pro report</h1>{meta}<p>{e(str(m.get('formula', '')))}</p><table><tr>{''.join(f'<th>{c}</th>' for c in COLS)}</tr>{rows}</table>"
            "<p>Static analysis only; see README limits. Heuristic data-value figures are not measurements.</p>")
def to_pdf(r):
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from reportlab.lib import colors
    st = getSampleStyleSheet(); buf = io.BytesIO(); p = lambda t: Paragraph(escape(str(t))[:300], st["BodyText"])
    story = [Paragraph("QuantumShield Pro report", st["Title"])] + [Paragraph(f"<b>{escape(k)}:</b> {escape(str(v))}", st["BodyText"]) for k, v in _summary(r)] + [Spacer(1, 10)]
    data = [["ID", "Severity", "Algorithm", "Where", "Evidence", "Fix"]] + [[p(f.get("id", "")), p(f.get("severity", "")), p(f.get("algorithm", "")), p(_where(f) + (":" + str(f["line"]) if f.get("line") else "")), p(f.get("evidence", "")), p(f.get("suggested_change") or f.get("remediation", ""))] for f in r.get("findings", [])]
    t = Table(data, repeatRows=1, colWidths=[40, 55, 80, 170, 200, 200]); t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .4, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    SimpleDocTemplate(buf, pagesize=landscape(A4)).build(story + [t, Spacer(1, 8), Paragraph("Static analysis only. Heuristic figures are not measurements.", st["BodyText"])]); return buf.getvalue()
