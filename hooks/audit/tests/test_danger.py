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
            'bundle exec rake db:migrate',       # 러너 뒤 마이그레이션도 차단
            'foo && npx drizzle-kit push',       # 셸 연산자 뒤 러너+도구
            'cat x | mysql db -c "DELETE FROM t"',  # 파이프 뒤 DB 쓰기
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
            'mysql --help && apt update -y',        # 무관한 update 가 && 건너 매칭되면 안 됨
            'echo "prisma migrate is dangerous"',   # 문자열 안 언급은 차단 대상 아님
            'kubectl create deployment mysql',      # create + mysql 언급(순서/문맥)
            'npm run migrate:status',               # 커스텀 스크립트명
            'redis-cli ping && apt-get install foo',
        ]:
            self.assertIsNone(audit_lib.danger_match(cmd), cmd)

    def test_restore_rule_no_false_positive(self):
        # psql/mysql가 실제 실행 명령이 아니거나, < 가 heredoc/프로세스치환인 경우 오탐 없어야 함
        for cmd in [
            "git commit -m 'psql mysql 쓰기' <<'EOF'\nbody\nEOF",   # heredoc <<
            'diff <(psql db -c "SELECT 1") <(psql db2 -c "SELECT 1")',  # 프로세스치환 <(, 조회
            'echo "run psql db < backup.sql to restore"',           # 문자열 안 언급(설명)
            'grep mysql /etc/services',                             # 단순 언급
        ]:
            self.assertIsNone(audit_lib.danger_match(cmd), cmd)

    def test_restore_rule_still_blocks(self):
        for cmd in [
            'psql mydb < backup.sql',
            'mysql -u root db < dump.sql',
            'foo && psql db < restore.sql',
            'sudo mysql app < seed.sql',
        ]:
            self.assertIsNotNone(audit_lib.danger_match(cmd), cmd)

    def test_rules_load_shape(self):
        rules = audit_lib.load_danger_rules()
        self.assertTrue(rules)
        for r in rules:
            self.assertIn("name", r); self.assertIn("pattern", r); self.assertIn("action", r)

if __name__ == "__main__":
    unittest.main()
