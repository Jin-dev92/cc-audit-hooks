import io, os, json, tempfile, unittest, sys
from pathlib import Path
from unittest.mock import patch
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

    def test_malformed_stdin_exits_0(self):
        """Hook must never break the session: malformed stdin must exit with code 0."""
        with patch("sys.stdin", io.StringIO("not json")):
            with self.assertRaises(SystemExit) as cm:
                audit_hook.main()
        self.assertEqual(cm.exception.code, 0)

    def test_handle_exception_still_exits_0(self):
        """Even if handle() raises, main() must exit 0 to protect the session."""
        valid_json = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                 "tool_input": {"command": "ls"}})
        with patch("sys.stdin", io.StringIO(valid_json)):
            with patch.object(audit_hook, "handle", side_effect=RuntimeError("boom")):
                with self.assertRaises(SystemExit) as cm:
                    audit_hook.main()
        self.assertEqual(cm.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
