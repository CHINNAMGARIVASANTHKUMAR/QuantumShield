"""SQLite scan history (stdlib). Path from QS_DB (default quantumshield.db)."""
import datetime, json, os, sqlite3
def _c():
    c = sqlite3.connect(os.environ.get("QS_DB", "quantumshield.db")); c.row_factory = sqlite3.Row
    c.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, target TEXT, score INTEGER, findings INTEGER, body TEXT)"); return c
def save(kind, target, res):
    body = {k: v for k, v in res.items() if k not in ("files", "zip_b64")}
    with _c() as c:
        return c.execute("INSERT INTO scans(ts,kind,target,score,findings,body) VALUES(?,?,?,?,?,?)", (datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                         kind, str(target)[:300], res.get("score"), len(res.get("findings", [])), json.dumps(body))).lastrowid
def listing(limit=100):
    with _c() as c: return [dict(r) for r in c.execute("SELECT id,ts,kind,target,score,findings FROM scans ORDER BY id DESC LIMIT ?", (limit,))]
def get(i):
    with _c() as c: r = c.execute("SELECT * FROM scans WHERE id=?", (i,)).fetchone()
    return None if r is None else {**{k: r[k] for k in ("id", "ts", "kind", "target")}, **json.loads(r["body"])}
def delete(i):
    with _c() as c: return c.execute("DELETE FROM scans WHERE id=?", (i,)).rowcount > 0
