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
