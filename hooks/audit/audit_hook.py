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
        # 스크리닝: Bash는 위험 명령 regex, DB MCP 도구는 조회 전용(읽기)만 허용. 그 외는 로그만.
        if tool == "Bash":
            rule = audit_lib.danger_match(data.get("tool_input", {}).get("command", ""))
        else:
            rule = audit_lib.mcp_db_verdict(tool, data.get("tool_input", {}))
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
