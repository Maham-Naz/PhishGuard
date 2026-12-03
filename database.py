"""SQLite persistence for URL and email threat scans."""
import os, sqlite3, json
from datetime import datetime, timezone

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "threat_logs.db")

def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    return conn

def init_db():
    with connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                input_data TEXT NOT NULL,
                risk_score REAL NOT NULL,
                risk_level TEXT NOT NULL,
                flags_json TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_type ON scans(scan_type)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_date ON scans(created_at)")

def save_scan(scan_type, input_data, risk_score, risk_level, flags, details):
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO scans (scan_type,input_data,risk_score,risk_level,flags_json,details_json,created_at) VALUES (?,?,?,?,?,?,?)",
            (scan_type, input_data[:3000], float(risk_score), risk_level,
             json.dumps(flags, default=str), json.dumps(details, default=str),
             datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"))
        )
        return cur.lastrowid

def get_history(limit=100):
    limit = min(max(int(limit or 100), 1), 500)
    with connect() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [serialize(row, include_details=False) for row in rows]

def get_scan(scan_id):
    with connect() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    return serialize(row, include_details=True) if row else None

def serialize(row, include_details=False):
    item = dict(row)
    item["flags"] = json.loads(item.pop("flags_json") or "[]")
    if include_details:
        item["details"] = json.loads(item.pop("details_json") or "{}")
    else:
        item.pop("details_json", None)
        item["input_data"] = item["input_data"][:160]
    return item

def get_stats():
    with connect() as conn:
        rows = conn.execute("""
            SELECT COUNT(*) total,
              SUM(CASE WHEN risk_level='Safe' THEN 1 ELSE 0 END) safe,
              SUM(CASE WHEN risk_level='Suspicious' THEN 1 ELSE 0 END) suspicious,
              SUM(CASE WHEN risk_level='High Risk' THEN 1 ELSE 0 END) high_risk,
              SUM(CASE WHEN scan_type='URL' THEN 1 ELSE 0 END) urls,
              SUM(CASE WHEN scan_type='Email' THEN 1 ELSE 0 END) emails,
              ROUND(AVG(risk_score),1) avg_risk
            FROM scans
        """).fetchone()
    return {k:(v or 0) for k,v in dict(rows).items()}
