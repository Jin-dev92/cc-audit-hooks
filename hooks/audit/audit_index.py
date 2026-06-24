import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_lib

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY,
  ts TEXT, session_id TEXT, cwd TEXT, type TEXT, tool TEXT,
  summary TEXT, blocked INTEGER, redacted INTEGER,
  src_file TEXT, line_no INTEGER,
  UNIQUE(src_file, line_no)
);
"""


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(_SCHEMA)


def _read_watermark() -> dict:
    p = audit_lib.watermark_path()
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def _write_watermark(wm: dict) -> None:
    audit_lib.watermark_path().write_text(json.dumps(wm), encoding="utf-8")


def index_all() -> int:
    d = audit_lib.log_dir()
    if not d.exists():
        return 0
    wm = _read_watermark()
    conn = sqlite3.connect(audit_lib.db_path())
    inserted = 0
    try:
        ensure_schema(conn)
        for f in sorted(d.glob("*.jsonl")):
            name = f.name
            start = wm.get(name, 0)
            lines = f.read_text(encoding="utf-8").splitlines()
            for i in range(start, len(lines)):
                line = lines[i].strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except Exception:
                    continue
                cur = conn.execute(
                    "INSERT OR IGNORE INTO events"
                    "(ts,session_id,cwd,type,tool,summary,blocked,redacted,src_file,line_no)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (r.get("ts"), r.get("session_id"), r.get("cwd"), r.get("type"),
                     r.get("tool"), r.get("summary"),
                     1 if r.get("blocked") else 0, r.get("redacted", 0), name, i),
                )
                inserted += cur.rowcount
            wm[name] = len(lines)
        conn.commit()
    finally:
        conn.close()
    _write_watermark(wm)
    return inserted


if __name__ == "__main__":
    print(f"indexed {index_all()} new rows")
