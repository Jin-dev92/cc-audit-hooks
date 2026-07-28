import unittest, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import audit_lib


def v(tool, tool_input):
    return audit_lib.mcp_db_verdict(tool, tool_input)


class TestMcpDb(unittest.TestCase):
    def test_allows_read_sql(self):
        for sql in ["SELECT * FROM t", "  select 1", "EXPLAIN SELECT * FROM t",
                    "WITH x AS (SELECT 1) SELECT * FROM x", "SHOW TABLES",
                    "-- note\nSELECT count(*) FROM users"]:
            self.assertIsNone(v("mcp__postgres__query", {"sql": sql}), sql)

    def test_blocks_write_sql(self):
        for sql in ["DELETE FROM t", "DROP TABLE t", "UPDATE t SET a=1",
                    "INSERT INTO t VALUES (1)", "TRUNCATE t"]:
            self.assertIsNotNone(v("mcp__postgres__query", {"sql": sql}), sql)

    def test_blocks_cte_write_bypass(self):
        self.assertIsNotNone(v("mcp__pg__query",
                               {"sql": "WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x"}))

    def test_blocks_multi_statement(self):
        self.assertIsNotNone(v("mcp__pg__query", {"sql": "SELECT 1; DROP TABLE t"}))

    def test_blocks_write_named_tool(self):
        # 이름 자체가 쓰기(migrat/write)면 SQL 내용과 무관하게 차단
        self.assertIsNotNone(v("mcp__supabase__apply_migration", {"name": "x", "query": "SELECT 1"}))
        self.assertIsNotNone(v("mcp__postgres__execute", {}))
        self.assertIsNotNone(v("mcp__pg__write_query", {"sql": "SELECT 1"}))

    def test_allows_read_named_tool_without_sql(self):
        # 서버명이 DB 키워드는 아니지만 도구명(table/schema)으로 DB 인정 → 읽기 이름이라 통과
        self.assertIsNone(v("mcp__pg__list_tables", {}))
        self.assertIsNone(v("mcp__pg__describe_table", {"table": "users"}))
        self.assertIsNone(v("mcp__postgres__get_schema", {}))

    def test_blocks_unknown_db_tool_without_sql(self):
        # DB MCP(서버명 매칭)인데 SQL도 없고 읽기 이름도 아니면 기본 차단
        self.assertIsNotNone(v("mcp__database__run", {"foo": "bar"}))

    def test_ignores_non_db_tools(self):
        self.assertIsNone(v("Bash", {"command": "rm -rf /"}))
        # Notion 검색의 범용 query 키는 strong 키가 아니라 DB로 오탐하지 않음
        self.assertIsNone(v("mcp__claude_ai_Notion__notion-search", {"query": "hi"}))
        self.assertIsNone(v("Read", {"file_path": "/etc/passwd"}))

    def test_string_array_sql(self):
        self.assertIsNone(v("mcp__mysql__query", {"queries": ["SELECT 1", "SELECT 2"]}))
        self.assertIsNotNone(v("mcp__mysql__query", {"queries": ["SELECT 1", "DROP TABLE t"]}))


if __name__ == "__main__":
    unittest.main()
