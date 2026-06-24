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
