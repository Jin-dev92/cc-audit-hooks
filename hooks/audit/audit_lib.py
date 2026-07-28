import json
import os
import re
from datetime import date
from pathlib import Path


def log_dir() -> Path:
    env = os.environ.get("AUDIT_LOG_DIR")
    return Path(env) if env else Path.home() / ".claude" / "logs" / "audit"


def today_jsonl() -> Path:
    return log_dir() / f"{date.today().isoformat()}.jsonl"


def db_path() -> Path:
    return log_dir() / "index.db"


def watermark_path() -> Path:
    return log_dir() / "last_indexed.json"


# (regex, replacement) — replacement may be str or callable
_REDACT_PATTERNS = [
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "[REDACTED]"),
    (re.compile(r"gh[oprsu]_[A-Za-z0-9]{20,}"), "[REDACTED]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED]"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]+"), "[REDACTED]"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._\-]+"), "[REDACTED]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\b(\s*[=:]\s*)(\S+)"),
     lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]"),
]


def redact(text: str) -> tuple[str, int]:
    if not text:
        return text, 0
    total = 0
    for rx, repl in _REDACT_PATTERNS:
        text, n = rx.subn(repl, text)
        total += n
    return text, total


def rules_path() -> Path:
    return Path(__file__).resolve().parent / "danger_rules.json"


def load_danger_rules() -> list[dict]:
    try:
        data = json.loads(rules_path().read_text(encoding="utf-8"))
        return data.get("rules", [])
    except Exception:
        return []


def danger_match(command: str, rules: list[dict] | None = None) -> dict | None:
    if not command:
        return None
    if rules is None:
        rules = load_danger_rules()
    for r in rules:
        try:
            if re.search(r["pattern"], command):
                return r
        except re.error:
            continue
    return None


def load_mcp_db_config() -> dict:
    try:
        data = json.loads(rules_path().read_text(encoding="utf-8"))
        return data.get("mcp_db", {}) or {}
    except Exception:
        return {}


def _extract_sql(tool_input: dict, keys: list[str]) -> str:
    parts = []
    for k in keys:
        v = tool_input.get(k)
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, list):
            parts.extend(s for s in v if isinstance(s, str))
    return "\n".join(p for p in parts if p.strip())


def _is_readonly_sql(sql: str, read_verbs: list[str], write_kw: str) -> bool:
    # 주석 제거(-- 라인, /* */ 블록) 후 문장 분리
    cleaned = re.sub(r"/\*.*?\*/", " ", sql, flags=re.S)
    cleaned = re.sub(r"--[^\n]*", " ", cleaned)
    statements = [s.strip() for s in cleaned.split(";") if s.strip()]
    if not statements:
        return False
    reads = {v.lower() for v in read_verbs}
    for stmt in statements:
        first = re.split(r"\s+", stmt, 1)[0].lower()
        if first not in reads:
            return False
    # WITH ... INSERT 등 CTE 우회 및 숨은 쓰기문 차단
    try:
        if write_kw and re.search(write_kw, cleaned):
            return False
    except re.error:
        return False
    return True


def mcp_db_verdict(tool_name: str, tool_input: dict, config: dict | None = None) -> dict | None:
    if not tool_name:
        return None
    if config is None:
        config = load_mcp_db_config()
    name_pat = config.get("tool_name_pattern")
    if not name_pat or not tool_name.startswith("mcp__"):
        return None  # MCP 도구만 대상

    tool_input = tool_input or {}
    try:
        name_is_db = bool(re.search(name_pat, tool_name))
    except re.error:
        name_is_db = False
    # 게이트 A — DB MCP 도구로 인정하는 근거: 이름이 DB 키워드거나, 명백한 SQL 인자
    # (sql/statement 등 strong 키)를 가짐. 인정 안 되면 임의의 mcp 도구(Notion 검색의
    # 범용 `query` 키 등)이므로 관심 밖. 오탐 방지를 위해 strong 키로만 인정한다.
    has_strong_sql = bool(_extract_sql(tool_input, config.get("strong_sql_keys", [])))
    if not (name_is_db or has_strong_sql):
        return None

    # 내용 검사에는 범용 키까지 포함해 추출(인정된 뒤에만 사용).
    sql = _extract_sql(tool_input, config.get("sql_arg_keys", []))

    # 게이트 B — 이름 자체가 쓰기 작업
    write_tool_pat = config.get("write_tool_pattern")
    if write_tool_pat and re.search(write_tool_pat, tool_name):
        return {"name": "MCP DB 쓰기 도구 차단", "action": "deny"}

    # 게이트 C — SQL 내용 검사
    if sql:
        if _is_readonly_sql(sql, config.get("read_verbs", []), config.get("write_keywords", "")):
            return None
        return {"name": "MCP DB 비-조회 SQL 차단", "action": "deny"}

    # 게이트 D — SQL 없는 도구: 읽기 이름만 통과(기본 차단)
    read_tool_pat = config.get("read_tool_pattern")
    if read_tool_pat and re.search(read_tool_pat, tool_name):
        return None
    return {"name": "MCP DB 미확인 작업 차단", "action": "deny"}


def append_jsonl(record: dict) -> None:
    d = log_dir()
    d.mkdir(parents=True, exist_ok=True)
    try:
        d.chmod(0o700)
    except OSError:
        pass
    path = today_jsonl()
    line = json.dumps(record, ensure_ascii=False)
    existed = path.exists()
    with path.open("a", encoding="utf-8") as f:
        f.write(line + "\n")
    if not existed:
        try:
            path.chmod(0o600)
        except OSError:
            pass
