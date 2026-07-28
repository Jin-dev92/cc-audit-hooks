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
        for cmd in ["ls -la", "git status", "rm file.txt", "git push --force-with-lease",
                    "rm -i file"]:
            self.assertIsNone(audit_lib.danger_match(cmd), cmd)

    def test_blocks_rm_split_flags(self):
        # split flags must also be blocked (core security gap fix)
        self.assertIsNotNone(audit_lib.danger_match("rm -r -f /tmp/x"))
        self.assertIsNotNone(audit_lib.danger_match("rm --recursive --force /tmp/x"))
        self.assertIsNotNone(audit_lib.danger_match("rm -rf /tmp/x"))

    def test_blocks_db_writes_and_migrations(self):
        for cmd in [
            'psql -c "DELETE FROM users"',
            'mysql -e "DROP TABLE t"',
            'sqlite3 app.db "UPDATE t SET x=1"',
            'psql mydb < backup.sql',
            'pg_restore -d db dump.dump',
            'redis-cli set k v',
            'mongosh --eval "db.users.deleteMany({})"',
            'npx prisma migrate deploy',
            'drizzle-kit push',
            'rails db:migrate',
            'alembic upgrade head',
            'python manage.py migrate',
        ]:
            self.assertIsNotNone(audit_lib.danger_match(cmd), cmd)

    def test_allows_db_reads(self):
        for cmd in [
            'psql -c "SELECT * FROM users"',
            'mysql -e "SELECT 1"',
            'sqlite3 app.db "SELECT * FROM t"',
            'redis-cli get mykey',
            'mongosh --eval "db.users.find({})"',
            'pg_dump db > out.sql',
            'mysqldump db > out.sql',
        ]:
            self.assertIsNone(audit_lib.danger_match(cmd), cmd)

    def test_rules_load_shape(self):
        rules = audit_lib.load_danger_rules()
        self.assertTrue(rules)
        for r in rules:
            self.assertIn("name", r); self.assertIn("pattern", r); self.assertIn("action", r)

if __name__ == "__main__":
    unittest.main()
