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
