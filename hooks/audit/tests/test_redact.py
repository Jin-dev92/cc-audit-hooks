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
