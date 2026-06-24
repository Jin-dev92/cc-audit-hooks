# Claude Code Audit Logging — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Claude Code의 프롬프트·도구 호출을 자동 로깅(레닥션 포함)하고, 위험 명령을 실행 전 차단하며, 사용 현황을 Markdown 리포트로 요약하는 개인용 감사 시스템을 구축한다.

**Architecture:** Python 3 표준 라이브러리만 사용. 훅 진입점 1개(`audit_hook.py`)가 stdin JSON의 `hook_event_name`으로 분기해 JSONL(append-only)에 기록한다. 증분 인덱서가 JSONL을 SQLite로 옮기고, 리포터가 SQLite를 질의해 Markdown을 만든다. `install.py`가 이 repo의 스크립트를 `~/.claude/`에 배치하고 `settings.json`에 훅을 병합 등록한다.

**Tech Stack:** Python 3 (re, json, sqlite3, os, sys, pathlib, datetime), unittest, Claude Code hooks, bash.

## Global Constraints

- **Stdlib only — pip 설치 0.** 허용 모듈: `re, json, sqlite3, os, sys, pathlib, datetime, tempfile, shutil`.
- **테스트는 `python3 -m unittest`** (표준 라이브러리). pytest 금지.
- **커밋 정책: 사용자 요청에 따라 태스크별 커밋 금지. 마지막 Task 8에서 1회만 커밋.** 각 태스크는 테스트 통과를 게이트로 종료한다.
- **경로는 환경변수로 오버라이드 가능:** `audit_lib`는 `AUDIT_LOG_DIR`가 있으면 그 경로를, 없으면 `~/.claude/logs/audit`를 로그 디렉터리로 쓴다. (테스트가 tempdir로 격리하기 위함)
- **훅은 세션을 절대 깨지 않는다:** 모든 예외를 삼키고 exit 0. 의도적 차단(deny)은 PreToolUse에서만 발생.
- **로그 파일 0600, 디렉터리 0700.**
- 작업 디렉터리: `/Users/kim-uijin/WebstormProjects/cc-audit-hooks` (이미 `git init` 됨).

---

### Task 1: `audit_lib.py` — 경로 설정 + `redact()`

**Files:**
- Create: `hooks/audit/audit_lib.py`
- Test: `hooks/audit/tests/test_redact.py`

**Interfaces:**
- Produces:
  - `log_dir() -> pathlib.Path` — `AUDIT_LOG_DIR` env 우선, 없으면 `~/.claude/logs/audit`.
  - `today_jsonl() -> Path` — `log_dir()/f"{YYYY-MM-DD}.jsonl"`.
  - `db_path() -> Path` — `log_dir()/"index.db"`.
  - `watermark_path() -> Path` — `log_dir()/"last_indexed.json"`.
  - `redact(text: str) -> tuple[str, int]` — 마스킹된 문자열과 치환 횟수.

- [ ] **Step 1: 실패하는 테스트 작성**

```python
# hooks/audit/tests/test_redact.py
import os, tempfile, unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import audit_lib

class TestRedact(unittest.TestCase):
    def test_masks_openai_key(self):
        out, n = audit_lib.redact("my key is sk-abcdefghijklmnopqrstuvwx1234")
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwx1234", out)
        self.assertIn("[REDACTED]", out)
        self.assertEqual(n, 1)

    def test_masks_github_and_aws_and_bearer(self):
        s = "ghp_0123456789012345678901234567890123 AKIAIOSFODNN7EXAMPLE Bearer abc.def-ghi"
        out, n = audit_lib.redact(s)
        self.assertNotIn("ghp_0123456789012345678901234567890123", out)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", out)
        self.assertNotIn("Bearer abc.def-ghi", out)
        self.assertGreaterEqual(n, 3)

    def test_masks_assignment_keeps_key_name(self):
        out, n = audit_lib.redact("export PASSWORD=hunter2pass")
        self.assertIn("PASSWORD=[REDACTED]", out)
        self.assertNotIn("hunter2pass", out)

    def test_plain_text_unchanged(self):
        out, n = audit_lib.redact("just a normal sentence about code")
        self.assertEqual(out, "just a normal sentence about code")
        self.assertEqual(n, 0)

    def test_log_dir_env_override(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["AUDIT_LOG_DIR"] = d
            try:
                self.assertEqual(audit_lib.log_dir(), Path(d))
            finally:
                del os.environ["AUDIT_LOG_DIR"]

if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: 실패 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_redact -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'audit_lib'` 또는 `AttributeError`).

- [ ] **Step 3: 최소 구현**

```python
# hooks/audit/audit_lib.py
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
```

- [ ] **Step 4: 통과 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_redact -v`
Expected: PASS (5 tests).

(커밋하지 않는다 — Global Constraints 참고.)

---

### Task 2: `danger_rules.json` + `danger_match()`

**Files:**
- Create: `hooks/audit/danger_rules.json`
- Modify: `hooks/audit/audit_lib.py` (add `rules_path`, `load_danger_rules`, `danger_match`)
- Test: `hooks/audit/tests/test_danger.py`

**Interfaces:**
- Consumes: `audit_lib` from Task 1.
- Produces:
  - `rules_path() -> Path` — `Path(__file__).parent / "danger_rules.json"`.
  - `load_danger_rules() -> list[dict]` — 각 원소 `{"name": str, "pattern": str, "action": "deny"|"warn"}`.
  - `danger_match(command: str, rules: list[dict] | None = None) -> dict | None` — 첫 매칭 룰 또는 None.

- [ ] **Step 1: 실패하는 테스트 작성**

```python
# hooks/audit/tests/test_danger.py
import unittest, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import audit_lib

class TestDanger(unittest.TestCase):
    def test_blocks_rm_rf(self):
        self.assertIsNotNone(audit_lib.danger_match("rm -rf /tmp/x"))

    def test_blocks_force_push(self):
        self.assertIsNotNone(audit_lib.danger_match("git push origin main --force"))

    def test_blocks_fork_bomb(self):
        self.assertIsNotNone(audit_lib.danger_match(":(){:|:&};:"))

    def test_allows_safe_commands(self):
        for cmd in ["ls -la", "git status", "rm file.txt", "git push --force-with-lease"]:
            self.assertIsNone(audit_lib.danger_match(cmd), cmd)

    def test_rules_load_shape(self):
        rules = audit_lib.load_danger_rules()
        self.assertTrue(rules)
        for r in rules:
            self.assertIn("name", r); self.assertIn("pattern", r); self.assertIn("action", r)

if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: 실패 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_danger -v`
Expected: FAIL (`AttributeError: module 'audit_lib' has no attribute 'danger_match'`).

- [ ] **Step 3: 룰 파일 작성**

```json
{
  "_comment": "command(주로 Bash) 문자열에 regex search. action: deny=차단, warn=로그만. 사람이 검토·수정.",
  "rules": [
    {"name": "rm -rf",            "pattern": "rm\\s+-\\w*r\\w*f\\w*", "action": "deny"},
    {"name": "rm -fr",            "pattern": "rm\\s+-\\w*f\\w*r\\w*", "action": "deny"},
    {"name": "git push --force",  "pattern": "git\\s+push\\b(?!.*--force-with-lease).*(--force\\b|\\s-f\\b)", "action": "deny"},
    {"name": "fork bomb",         "pattern": ":\\(\\)\\s*\\{\\s*:\\|:&\\s*\\}\\s*;\\s*:", "action": "deny"},
    {"name": "dd to device",      "pattern": "dd\\s+.*of=/dev/", "action": "deny"},
    {"name": "mkfs",              "pattern": "\\bmkfs\\.", "action": "deny"},
    {"name": "chmod -R 777",      "pattern": "chmod\\s+-R\\s+777", "action": "deny"},
    {"name": "curl pipe shell",   "pattern": "curl\\s+.*\\|\\s*(sudo\\s+)?(ba)?sh\\b", "action": "deny"}
  ]
}
```

- [ ] **Step 4: 최소 구현 추가**

`audit_lib.py` 상단 import에 `import json`을 추가하고, 파일 끝에 다음을 덧붙인다:

```python
import json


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
```

- [ ] **Step 5: 통과 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_danger -v`
Expected: PASS (5 tests).

---

### Task 3: `append_jsonl()`

**Files:**
- Modify: `hooks/audit/audit_lib.py` (add `append_jsonl`)
- Test: `hooks/audit/tests/test_append.py`

**Interfaces:**
- Consumes: `log_dir()`, `today_jsonl()` from Task 1.
- Produces: `append_jsonl(record: dict) -> None` — 디렉터리(0700)·파일(0600) 보장, 한 줄 JSON append.

- [ ] **Step 1: 실패하는 테스트 작성**

```python
# hooks/audit/tests/test_append.py
import os, json, stat, tempfile, unittest, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import audit_lib

class TestAppend(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.environ["AUDIT_LOG_DIR"] = self.d
    def tearDown(self):
        os.environ.pop("AUDIT_LOG_DIR", None)

    def test_append_writes_one_line(self):
        audit_lib.append_jsonl({"type": "prompt", "summary": "hi"})
        audit_lib.append_jsonl({"type": "prompt", "summary": "bye"})
        lines = audit_lib.today_jsonl().read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[0])["summary"], "hi")

    def test_file_permission_0600(self):
        audit_lib.append_jsonl({"type": "prompt"})
        mode = stat.S_IMODE(os.stat(audit_lib.today_jsonl()).st_mode)
        self.assertEqual(mode, 0o600)

if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: 실패 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_append -v`
Expected: FAIL (`AttributeError: ... 'append_jsonl'`).

- [ ] **Step 3: 최소 구현 추가**

`audit_lib.py` 끝에 추가:

```python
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
```

- [ ] **Step 4: 통과 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_append -v`
Expected: PASS (2 tests).

---

### Task 4: `audit_hook.py` — 이벤트 분기 + 차단

**Files:**
- Create: `hooks/audit/audit_hook.py`
- Test: `hooks/audit/tests/test_hook.py`

**Interfaces:**
- Consumes: `audit_lib.redact`, `audit_lib.danger_match`, `audit_lib.append_jsonl`.
- Produces:
  - `build_summary(tool: str | None, tool_input: dict) -> str` — Bash→command, Edit/Write/Read/NotebookEdit→file_path, 그 외→json 직렬화(축약).
  - `handle(data: dict) -> dict | None` — JSONL을 append하고, PreToolUse에서 deny 룰 매칭 시 Claude Code deny 결정 dict를 반환(아니면 None).
  - `main() -> None` — stdin JSON 읽어 `handle` 호출, 반환값 있으면 stdout에 JSON 출력, 항상 exit 0.

**Claude Code 훅 입력 필드(가정, Step 5에서 공식 문서로 검증):** 공통 `hook_event_name, session_id, cwd`. UserPromptSubmit→`prompt`. PreToolUse→`tool_name, tool_input`. PostToolUse→`tool_name, tool_input, tool_response`.

- [ ] **Step 1: 실패하는 테스트 작성**

```python
# hooks/audit/tests/test_hook.py
import os, json, tempfile, unittest, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import audit_lib, audit_hook

class TestHook(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.environ["AUDIT_LOG_DIR"] = self.d
    def tearDown(self):
        os.environ.pop("AUDIT_LOG_DIR", None)

    def _records(self):
        p = audit_lib.today_jsonl()
        return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []

    def test_prompt_logged_and_redacted(self):
        out = audit_hook.handle({"hook_event_name": "UserPromptSubmit",
                                 "session_id": "s1", "cwd": "/x",
                                 "prompt": "use sk-abcdefghijklmnopqrstuvwx1234 please"})
        self.assertIsNone(out)
        rec = self._records()[-1]
        self.assertEqual(rec["type"], "prompt")
        self.assertIn("[REDACTED]", rec["summary"])
        self.assertEqual(rec["redacted"], 1)

    def test_tool_call_logged(self):
        out = audit_hook.handle({"hook_event_name": "PreToolUse", "session_id": "s1",
                                 "cwd": "/x", "tool_name": "Bash",
                                 "tool_input": {"command": "ls -la"}})
        self.assertIsNone(out)
        rec = self._records()[-1]
        self.assertEqual(rec["type"], "tool_call")
        self.assertEqual(rec["tool"], "Bash")
        self.assertFalse(rec["blocked"])

    def test_dangerous_command_blocked_and_logged(self):
        out = audit_hook.handle({"hook_event_name": "PreToolUse", "session_id": "s1",
                                 "cwd": "/x", "tool_name": "Bash",
                                 "tool_input": {"command": "rm -rf /tmp/zzz"}})
        self.assertIsNotNone(out)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        rec = self._records()[-1]
        self.assertTrue(rec["blocked"])

    def test_post_tool_result_logged(self):
        out = audit_hook.handle({"hook_event_name": "PostToolUse", "session_id": "s1",
                                 "cwd": "/x", "tool_name": "Bash",
                                 "tool_input": {"command": "ls"},
                                 "tool_response": {"stdout": "a\nb\n"}})
        self.assertIsNone(out)
        self.assertEqual(self._records()[-1]["type"], "tool_result")

    def test_unknown_event_is_noop(self):
        self.assertIsNone(audit_hook.handle({"hook_event_name": "Nope"}))
        self.assertEqual(self._records(), [])

if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: 실패 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_hook -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'audit_hook'`).

- [ ] **Step 3: 최소 구현**

```python
# hooks/audit/audit_hook.py
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_lib

_FILE_TOOLS = {"Edit", "Write", "Read", "NotebookEdit", "MultiEdit"}


def build_summary(tool, tool_input):
    tool_input = tool_input or {}
    if tool == "Bash":
        return tool_input.get("command", "")
    if tool in _FILE_TOOLS:
        return tool_input.get("file_path", "") or tool_input.get("notebook_path", "")
    try:
        return json.dumps(tool_input, ensure_ascii=False)[:500]
    except Exception:
        return str(tool_input)[:500]


def _base(data, rtype, tool=None):
    return {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "session_id": data.get("session_id"),
        "cwd": data.get("cwd"),
        "type": rtype,
        "tool": tool,
        "summary": "",
        "blocked": False,
        "redacted": 0,
    }


def handle(data: dict):
    event = data.get("hook_event_name")

    if event == "UserPromptSubmit":
        rec = _base(data, "prompt")
        rec["summary"], rec["redacted"] = audit_lib.redact(data.get("prompt", "") or "")
        audit_lib.append_jsonl(rec)
        return None

    if event == "PreToolUse":
        tool = data.get("tool_name")
        rec = _base(data, "tool_call", tool)
        raw = build_summary(tool, data.get("tool_input"))
        rec["summary"], rec["redacted"] = audit_lib.redact(raw)
        decision = None
        if tool == "Bash":
            rule = audit_lib.danger_match(data.get("tool_input", {}).get("command", ""))
            if rule and rule.get("action") == "deny":
                rec["blocked"] = True
                decision = {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": f"cc-audit 차단: {rule['name']}",
                    }
                }
        audit_lib.append_jsonl(rec)
        return decision

    if event == "PostToolUse":
        tool = data.get("tool_name")
        rec = _base(data, "tool_result", tool)
        resp = data.get("tool_response")
        try:
            text = json.dumps(resp, ensure_ascii=False) if resp is not None else ""
        except Exception:
            text = str(resp)
        rec["summary"] = f"len={len(text)}"
        audit_lib.append_jsonl(rec)
        return None

    return None


def main():
    try:
        data = json.load(sys.stdin)
    except Exception:
        sys.exit(0)
    try:
        decision = handle(data)
        if decision:
            print(json.dumps(decision, ensure_ascii=False))
    except Exception:
        pass
    sys.exit(0)


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: 통과 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_hook -v`
Expected: PASS (5 tests).

- [ ] **Step 5: deny 출력 포맷 공식 문서 검증**

claude-code-guide 에이전트 또는 공식 문서로 PreToolUse deny 출력 규약을 확인한다(`hookSpecificOutput.permissionDecision: "deny"` + `permissionDecisionReason`, exit 0). 다르면 `handle`의 `decision` dict와 `main`의 출력만 수정하고 Step 4 재실행. 일치하면 그대로 둔다.

---

### Task 5: `audit_index.py` — JSONL → SQLite (증분·멱등)

**Files:**
- Create: `hooks/audit/audit_index.py`
- Test: `hooks/audit/tests/test_index.py`

**Interfaces:**
- Consumes: `audit_lib.log_dir`, `audit_lib.db_path`, `audit_lib.watermark_path`.
- Produces:
  - `ensure_schema(conn: sqlite3.Connection) -> None`
  - `index_all() -> int` — 새로 삽입된 행 수. 재실행 시 중복 0(멱등). 워터마크는 `{filename: last_line_count}`.

**SQLite 스키마:** `events(id INTEGER PRIMARY KEY, ts TEXT, session_id TEXT, cwd TEXT, type TEXT, tool TEXT, summary TEXT, blocked INTEGER, redacted INTEGER, src_file TEXT, line_no INTEGER, UNIQUE(src_file, line_no))`.

- [ ] **Step 1: 실패하는 테스트 작성**

```python
# hooks/audit/tests/test_index.py
import os, json, sqlite3, tempfile, unittest, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import audit_lib, audit_index

class TestIndex(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.environ["AUDIT_LOG_DIR"] = self.d
        for r in [{"type": "prompt", "summary": "a"}, {"type": "tool_call", "tool": "Bash", "summary": "ls"}]:
            audit_lib.append_jsonl(r)
    def tearDown(self):
        os.environ.pop("AUDIT_LOG_DIR", None)

    def _count(self):
        con = sqlite3.connect(audit_lib.db_path())
        try:
            return con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            con.close()

    def test_indexes_rows(self):
        self.assertEqual(audit_index.index_all(), 2)
        self.assertEqual(self._count(), 2)

    def test_idempotent_rerun(self):
        audit_index.index_all()
        self.assertEqual(audit_index.index_all(), 0)
        self.assertEqual(self._count(), 2)

    def test_incremental_new_lines(self):
        audit_index.index_all()
        audit_lib.append_jsonl({"type": "prompt", "summary": "c"})
        self.assertEqual(audit_index.index_all(), 1)
        self.assertEqual(self._count(), 3)

if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: 실패 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_index -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'audit_index'`).

- [ ] **Step 3: 최소 구현**

```python
# hooks/audit/audit_index.py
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
```

- [ ] **Step 4: 통과 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_index -v`
Expected: PASS (3 tests).

---

### Task 6: `audit_report.py` — SQLite → Markdown

**Files:**
- Create: `hooks/audit/audit_report.py`
- Test: `hooks/audit/tests/test_report.py`

**Interfaces:**
- Consumes: `audit_lib.db_path`, `audit_index.index_all`, `audit_index.ensure_schema`.
- Produces:
  - `render(conn: sqlite3.Connection) -> str` — Markdown 본문.
  - `generate(out_path=None) -> pathlib.Path` — `index_all()` 호출 후 렌더링·파일 작성. 기본 출력 `log_dir()/"audit-report.md"`.

- [ ] **Step 1: 실패하는 테스트 작성**

```python
# hooks/audit/tests/test_report.py
import os, sqlite3, tempfile, unittest, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import audit_lib, audit_index, audit_report

class TestReport(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.environ["AUDIT_LOG_DIR"] = self.d
        rows = [
            {"ts":"2026-06-24T10:00:00","type":"prompt","summary":"hi","session_id":"s1"},
            {"ts":"2026-06-24T10:01:00","type":"tool_call","tool":"Bash","summary":"ls","blocked":False,"session_id":"s1"},
            {"ts":"2026-06-24T10:02:00","type":"tool_call","tool":"Bash","summary":"rm -rf x","blocked":True,"session_id":"s1"},
            {"ts":"2026-06-24T10:03:00","type":"tool_call","tool":"Edit","summary":"/a/b.py","blocked":False,"session_id":"s1"},
        ]
        for r in rows:
            audit_lib.append_jsonl(r)
    def tearDown(self):
        os.environ.pop("AUDIT_LOG_DIR", None)

    def test_generate_writes_file_with_sections(self):
        out = audit_report.generate()
        text = out.read_text(encoding="utf-8")
        self.assertIn("# ", text)
        self.assertIn("Bash", text)          # 도구 빈도
        self.assertIn("rm -rf x", text)      # 차단 목록
        self.assertIn("/a/b.py", text)       # 파일 터치
        self.assertIn("차단", text)

if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: 실패 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_report -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'audit_report'`).

- [ ] **Step 3: 최소 구현**

```python
# hooks/audit/audit_report.py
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
```

- [ ] **Step 4: 통과 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_report -v`
Expected: PASS (1 test).

- [ ] **Step 5: 전체 테스트 스위트 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest discover -s hooks/audit/tests -v`
Expected: PASS (모든 테스트, 16개 내외).

---

### Task 7: `install.py` + `README.md` — 설치/등록 + 라이브 스모크 테스트

**Files:**
- Create: `install.py` (repo 루트)
- Create: `README.md` (repo 루트)
- Create: `.gitignore` (repo 루트)
- Test: `hooks/audit/tests/test_install.py`

**Interfaces:**
- Produces:
  - `merge_settings(settings: dict, hook_cmd: str) -> dict` — 주어진 settings dict의 `hooks`에 UserPromptSubmit/PreToolUse/PostToolUse 항목을 **기존 보존하며 병합**하고 반환. 이미 동일 command가 있으면 추가하지 않음(멱등).

- [ ] **Step 1: 실패하는 테스트 작성 (merge 로직만 단위 테스트)**

```python
# hooks/audit/tests/test_install.py
import unittest, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[3]))  # repo root (tests→audit→hooks→root)
import install

class TestMerge(unittest.TestCase):
    def test_merges_into_empty(self):
        out = install.merge_settings({}, "python3 ~/.claude/hooks/audit/audit_hook.py")
        for ev in ("UserPromptSubmit", "PreToolUse", "PostToolUse"):
            self.assertIn(ev, out["hooks"])

    def test_preserves_existing_hooks(self):
        existing = {"hooks": {"PreToolUse": [{"matcher": "WebFetch",
                    "hooks": [{"type": "command", "command": "bash sdd.sh"}]}]}}
        out = install.merge_settings(existing, "python3 audit_hook.py")
        cmds = [h["command"] for grp in out["hooks"]["PreToolUse"] for h in grp["hooks"]]
        self.assertIn("bash sdd.sh", cmds)
        self.assertIn("python3 audit_hook.py", cmds)

    def test_idempotent(self):
        cmd = "python3 audit_hook.py"
        once = install.merge_settings({}, cmd)
        twice = install.merge_settings(once, cmd)
        cmds = [h["command"] for grp in twice["hooks"]["PreToolUse"] for h in grp["hooks"]]
        self.assertEqual(cmds.count(cmd), 1)

if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: 실패 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_install -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'install'`).

- [ ] **Step 3: `install.py` 구현 (repo 루트)**

```python
# install.py
import json
import shutil
import sys
from pathlib import Path

EVENTS = ("UserPromptSubmit", "PreToolUse", "PostToolUse")


def merge_settings(settings: dict, hook_cmd: str) -> dict:
    settings = dict(settings or {})
    hooks = dict(settings.get("hooks", {}))
    for ev in EVENTS:
        groups = list(hooks.get(ev, []))
        existing_cmds = [h.get("command") for g in groups for h in g.get("hooks", [])]
        if hook_cmd not in existing_cmds:
            entry = {"hooks": [{"type": "command", "command": hook_cmd, "timeout": 10}]}
            # UserPromptSubmit는 matcher 미사용; 도구 이벤트는 전체 매칭(matcher 생략 = all)
            groups.append(entry)
        hooks[ev] = groups
    settings["hooks"] = hooks
    return settings


def main():
    home = Path.home()
    src = Path(__file__).resolve().parent / "hooks" / "audit"
    dst = home / ".claude" / "hooks" / "audit"
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("tests", "__pycache__"))

    settings_path = home / ".claude" / "settings.json"
    settings = {}
    if settings_path.exists():
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
    hook_cmd = f"python3 {dst / 'audit_hook.py'}"
    settings = merge_settings(settings, hook_cmd)
    settings_path.write_text(json.dumps(settings, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"installed → {dst}")
    print(f"registered hooks in → {settings_path}")
    print("재시작(또는 새 세션)부터 적용됩니다.")


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: 통과 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest hooks.audit.tests.test_install -v`
Expected: PASS (3 tests).

- [ ] **Step 5: `.gitignore` + `README.md` 작성**

`.gitignore`:
```
__pycache__/
*.pyc
```

`README.md` — 다음 내용 포함:
- 목적(영상 tip 3 → AI 작업 재현성·추적성), 1줄 설치 `python3 install.py`
- 동작: 프롬프트/도구호출 로깅, 위험명령 차단, `python3 ~/.claude/hooks/audit/audit_report.py [out.md]` 리포트
- 저장 위치 `~/.claude/logs/audit/*.jsonl`(0600) + `index.db`
- **레닥션은 휴리스틱 — 100% 완전하지 않음. 로그 파일을 git에 올리거나 공유하지 말 것.**
- 차단 규칙 편집: `~/.claude/hooks/audit/danger_rules.json`
- 제거: `~/.claude/hooks/audit/` 삭제 + `settings.json`의 audit 훅 항목 제거

- [ ] **Step 6: 라이브 설치 + 스모크 테스트 (사용자 환경 검증)**

```bash
cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks
# settings.json 백업 후 설치
cp ~/.claude/settings.json ~/.claude/settings.json.bak.$(date +%s)
python3 install.py
# 스모크: 가짜 PreToolUse(위험) 입력으로 deny 확인
echo '{"hook_event_name":"PreToolUse","session_id":"smoke","cwd":"/tmp","tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/zzz"}}' | python3 ~/.claude/hooks/audit/audit_hook.py
# 기대: permissionDecision":"deny" JSON 출력
# 로그 적재 확인
ls ~/.claude/logs/audit/ && tail -n 2 ~/.claude/logs/audit/$(date +%F).jsonl
```
Expected: deny JSON 출력 + 오늘자 .jsonl에 tool_call(blocked=true) 라인 존재.
검증 후 settings.json이 정상인지 `python3 -c "import json;json.load(open('$HOME/.claude/settings.json'))"` 로 파싱 확인.

---

### Task 8: 위키 연결 + 단일 커밋 + GitHub 푸시

**Files:**
- Modify: llm-wiki `notes/career/ai-experience-on-resume.md` (구현 결과물 링크 추가)
- Modify: llm-wiki `index.md` (필요 시)
- Commit: cc-audit-hooks 전체 (단일 커밋)

- [ ] **Step 1: 위키 노트에 구현 산출물 포인터 추가**

llm-wiki `notes/career/ai-experience-on-resume.md`의 "적용 메모"에 한 줄 추가:
`- 실제 구현: cc-audit-hooks repo (~/WebstormProjects/cc-audit-hooks) — tip 3를 Claude Code 훅으로 구현(프롬프트·도구 로깅 + 위험명령 차단 + 리포트).`
(llm-wiki는 별도 커밋 — 사용자에게 커밋 여부 확인.)

- [ ] **Step 2: 전체 테스트 최종 확인**

Run: `cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks && python3 -m unittest discover -s hooks/audit/tests -v`
Expected: 전체 PASS.

- [ ] **Step 3: 단일 커밋**

```bash
cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks
git add -A
git commit -m "feat: Claude Code 프롬프트·도구 감사 로깅 시스템

- 훅 1개로 프롬프트/도구호출 JSONL 로깅(자동 레닥션)
- PreToolUse에서 위험 명령(rm -rf, force push 등) 차단
- JSONL→SQLite 증분 인덱싱 + Markdown 리포트
- install.py로 ~/.claude 배치 + settings.json 병합 등록

설계: docs/specs/2026-06-24-audit-logging-design.md
근거: 생각등대 \"이력서에 AI 이렇게 씀\" tip 3

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

- [ ] **Step 4: GitHub 생성 + 푸시 (private 기본)**

```bash
cd /Users/kim-uijin/WebstormProjects/cc-audit-hooks
gh repo create cc-audit-hooks --private --source=. --remote=origin --push
```
Expected: 원격 생성 + main 푸시 완료. (public 원하면 `--public`. 단, 차단 규칙·도구 구조가 공개되는 점 고지 — 로그 파일은 ~/.claude에만 있고 repo에는 없음.)

---

## Self-Review (작성자 체크)

- **Spec coverage:** §2 범위(prompt/tool_call/tool_result)=Task4 / §4 컴포넌트=Task1-7 / §5 데이터흐름=Task4 / §6 차단·레닥션=Task1,2,4 / §7 리포트=Task6 / §8 테스트=각 Task / §9 설치=Task7. 모두 매핑됨.
- **Placeholder scan:** "구현 시 확정" 항목은 Task4 Step5(deny 포맷 검증)로 실행 단계화함. 그 외 TODO 없음.
- **Type consistency:** `redact() -> (str,int)`, `danger_match() -> dict|None`, `append_jsonl(dict)`, `handle(dict) -> dict|None`, `index_all() -> int`, `generate(out_path) -> Path`, `merge_settings(dict,str) -> dict` — 태스크 간 호출부와 시그니처 일치 확인.
- **알려진 단순화:** redact/danger 정규식은 휴리스틱(README·spec에 명시). PostToolUse는 출력 본문 대신 길이만 저장(프라이버시·용량).
