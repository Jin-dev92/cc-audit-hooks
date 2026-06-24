# hooks/audit/tests/test_install.py
import json, tempfile, unittest, sys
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


class TestReadSettings(unittest.TestCase):
    def test_missing_file_returns_empty_dict(self):
        with tempfile.TemporaryDirectory() as d:
            nonexistent = Path(d) / "settings.json"
            result = install.read_settings(nonexistent)
            self.assertEqual(result, {})

    def test_corrupt_json_raises_value_error(self):
        with tempfile.TemporaryDirectory() as d:
            bad_settings = Path(d) / "settings.json"
            bad_settings.write_text("{ broken json", encoding="utf-8")
            with self.assertRaises(ValueError):
                install.read_settings(bad_settings)


if __name__ == "__main__":
    unittest.main()
