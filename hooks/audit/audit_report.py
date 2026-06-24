import sqlite3
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_lib
import audit_index

_FILE_TOOLS = ("Edit", "Write", "Read", "NotebookEdit", "MultiEdit")


def render(conn: sqlite3.Connection) -> str:
    c = conn.cursor()
    lines = ["# Claude Code 감사 리포트",
             f"\n생성: {datetime.now().isoformat(timespec='seconds')}\n"]

    rng = c.execute("SELECT MIN(ts), MAX(ts) FROM events").fetchone()
    sessions = c.execute("SELECT COUNT(DISTINCT session_id) FROM events").fetchone()[0]
    prompts = c.execute("SELECT COUNT(*) FROM events WHERE type='prompt'").fetchone()[0]
    calls = c.execute("SELECT COUNT(*) FROM events WHERE type='tool_call'").fetchone()[0]
    blocked = c.execute("SELECT COUNT(*) FROM events WHERE blocked=1").fetchone()[0]
    lines += [f"- 기간: {rng[0]} ~ {rng[1]}",
              f"- 세션: {sessions}  |  프롬프트: {prompts}  |  도구 호출: {calls}  |  차단: {blocked}\n"]

    lines.append("## 일자별 프롬프트 수")
    for day, n in c.execute(
        "SELECT substr(ts,1,10) d, COUNT(*) FROM events WHERE type='prompt' GROUP BY d ORDER BY d"):
        lines.append(f"- {day}: {n}")

    lines.append("\n## 도구 사용 빈도 (Top 15)")
    for tool, n in c.execute(
        "SELECT tool, COUNT(*) n FROM events WHERE type='tool_call' AND tool IS NOT NULL "
        "GROUP BY tool ORDER BY n DESC LIMIT 15"):
        lines.append(f"- {tool}: {n}")

    lines.append("\n## 차단된 명령")
    blocked_rows = c.execute(
        "SELECT ts, summary FROM events WHERE blocked=1 ORDER BY ts").fetchall()
    if blocked_rows:
        for ts, summ in blocked_rows:
            lines.append(f"- `{ts}` — {summ}")
    else:
        lines.append("- (없음)")

    lines.append("\n## 많이 건드린 파일 (Top 15)")
    q = ("SELECT summary, COUNT(*) n FROM events WHERE type='tool_call' AND tool IN (%s) "
         "GROUP BY summary ORDER BY n DESC LIMIT 15" % ",".join("?" * len(_FILE_TOOLS)))
    for summ, n in c.execute(q, _FILE_TOOLS):
        lines.append(f"- {summ}: {n}")

    return "\n".join(lines) + "\n"


def generate(out_path=None) -> Path:
    audit_index.index_all()
    out = Path(out_path) if out_path else (audit_lib.log_dir() / "audit-report.md")
    conn = sqlite3.connect(audit_lib.db_path())
    try:
        audit_index.ensure_schema(conn)
        text = render(conn)
    finally:
        conn.close()
    out.write_text(text, encoding="utf-8")
    return out


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else None
    print(f"report → {generate(arg)}")
