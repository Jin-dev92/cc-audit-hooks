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
