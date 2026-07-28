# DB 조회 전용 가드 (data/schema 변경 차단)

- 작성일: 2026-07-28
- 관련 스펙: [audit-logging-design](../specs/2026-06-24-audit-logging-design.md)

## 배경 (왜 하는가)

기존 위험 명령 차단은 `Bash` 도구 하나에만 동작했습니다(`hooks/audit/audit_hook.py`).
규칙도 전부 Unix 셸 명령(`rm -rf`, `dd`, `mkfs` 등)이라, Claude가 데이터베이스의
데이터·스키마를 바꾸는 작업은 로그만 남고 걸러지지 않았습니다.

목표는 **Claude가 직접·간접적으로 DB의 데이터와 스키마를 조작하는 것을 실행 전에 막고,
조회(읽기)만 허용**하는 것입니다. 정책은 다음과 같이 확정했습니다.

- 대상: 특정 벤더에 종속되지 않는 **범용** 매칭
- 방식: **기본 차단(허용 목록)** — 조회로 확인된 것만 통과, 판정 불가·미인식은 차단
- 동작: **실제 차단 + 로그** — 기존 Bash처럼 `permissionDecision: deny` 반환

## 위협 모델: 직접 vs 간접

DB 조작은 두 경로로 일어납니다.

1. **직접** — DB MCP 도구 호출(`mcp__*`). SQL 문자열을 인자로 받거나(`execute_sql`),
   도구 이름 자체가 쓰기 작업(`apply_migration`)입니다.
2. **간접** — 터미널(Bash)에서 DB 클라이언트/마이그레이션 도구 실행.
   예: `psql -c "DELETE ..."`, `prisma migrate`, `rails db:migrate`.

두 경로 모두를 검사 대상에 포함합니다.

## 설계

### 1) MCP DB 도구 — 3단계 게이트

판정 로직은 `audit_lib.mcp_db_verdict(tool_name, tool_input)`에 두고, 규칙 값은 사람이
고칠 수 있도록 `danger_rules.json`의 `mcp_db` 블록에 둡니다.

1. **인정 여부(게이트 A)**: `mcp__` 도구이면서, 이름이 DB 키워드(`postgres|mysql|sqlite|
   supabase|...`)이거나 **명백한 SQL 인자**(strong 키 `sql|sql_query|statement`)를 가질 때만
   DB 도구로 인정합니다. 그 외 `mcp__` 도구(예: Notion 검색의 범용 `query` 키)는 오탐을
   피하기 위해 관심 밖으로 둡니다.
2. **쓰기 이름 도구(게이트 B)**: 이름이 `execute|write|insert|apply|migrat|...` 이면
   SQL 내용과 무관하게 차단합니다.
3. **SQL 내용(게이트 C)**: SQL이 있으면 **읽기 전용일 때만 통과**합니다.
   - `;`로 나눈 모든 문장의 첫 토큰이 읽기 동사(`select|explain|show|with|...`)여야 하고,
   - **그리고** 쓰기 키워드가 whole-word로 없어야 합니다.
     이 이중 검사가 `WITH x AS(...) INSERT ...`(CTE 우회)와 `SELECT 1; DROP ...`(다중문)을 막습니다.
4. **SQL 없는 도구(게이트 D)**: 읽기 이름(`list|get|describe|schema|...`)이면 통과,
   아니면 기본 차단합니다.

### 2) Bash — DB 클라이언트/마이그레이션 규칙

기존 Bash 차단 경로(`danger_match`)를 그대로 재사용해 `danger_rules.json`의 `rules`에
규칙을 추가합니다(코드 변경 없음).

- DB 클라이언트 쓰기: `psql|mysql|sqlite3|...` + 쓰기 키워드
- 복원/적재: `pg_restore`, `psql db < backup.sql`
- 마이그레이션 CLI: `prisma migrate`, `drizzle-kit push`, `rails db:migrate`,
  `alembic upgrade`, `manage.py migrate` 등
- `mongosh` 쓰기, `redis-cli set|del|flushall|...`

조회(`SELECT`)와 내보내기(`pg_dump`, `mysqldump`)는 통과합니다.

## 수정 파일

- `hooks/audit/audit_hook.py` — PreToolUse의 Bash 전용 분기를 일반화(비-Bash는 `mcp_db_verdict`)
- `hooks/audit/audit_lib.py` — `load_mcp_db_config` / `mcp_db_verdict` + SQL 판정 헬퍼
- `hooks/audit/danger_rules.json` — Bash DB 규칙 5개 + `mcp_db` 설정 블록
- `hooks/audit/tests/test_mcp_db.py`(신규), `tests/test_danger.py`(Bash DB 테스트 추가)
- `README.md` — DB 조회 전용 섹션 및 요약 표

## 한계 (반드시 인지)

훅은 **명령어 문자열만** 검사합니다. `python seed.py`처럼 앱/스크립트가 내부에서 DB에 쓰는
경우는 SQL이 겉으로 드러나지 않으므로 잡을 수 없습니다.

Bash 규칙은 오탐을 줄이기 위해 **DB 클라이언트가 실제 실행 명령일 때(줄 시작·`;&|(`·러너 뒤)**
만, 그리고 **같은 명령 세그먼트(`[^;&|]`) 안의 쓰기 키워드**만 검사합니다. 그 대가로
`psql -c "SELECT 1; DELETE ..."`처럼 **따옴표 안에서 `;`로 이어붙인 숨은 쓰기문**은 Bash
경로에서 놓칠 수 있습니다(MCP 경로의 다중문 검사는 이를 잡습니다). `./manage.py migrate`처럼
러너 없이 실행 파일을 직접 호출하는 변형도 놓칠 수 있습니다.

확실한 방어는 **Claude 실행 환경의 DB 계정을 읽기 전용(read-only role)으로 발급**하는
것입니다. 이 훅은 그 위에 얹는 보조 안전장치로 위치합니다.

## 검증

```bash
cd hooks/audit && python3 -m unittest discover -s tests -v   # 40 tests OK
```

수동 확인:

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"mcp__postgres__query","tool_input":{"sql":"DELETE FROM users"}}' \
  | python3 hooks/audit/audit_hook.py   # → deny JSON
echo '{"hook_event_name":"PreToolUse","tool_name":"mcp__postgres__query","tool_input":{"sql":"SELECT * FROM users"}}' \
  | python3 hooks/audit/audit_hook.py   # → 출력 없음(통과)
```
