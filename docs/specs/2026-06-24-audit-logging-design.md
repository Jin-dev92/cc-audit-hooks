# Claude Code 프롬프트·도구 감사 로깅 시스템 — 설계 스펙

- 작성일: 2026-06-24
- 상태: 설계 승인됨 (구현 계획 작성 전)
- 근거: 개인 위키 llm-wiki `notes/career/ai-experience-on-resume.md` (tip 3 — prompt·tool 로그로 재현성·추적성 확보), `notes/llm-agents/harness-engineering.md`
- 출처 영상: 생각등대 "나라면, 이력서에 AI 이렇게 씀" (https://www.youtube.com/watch?v=wa6ZoLlnB60)

## 1. 목적 (What / Why)
Claude Code로 AI와 주고받은 **프롬프트와 도구 호출을 자동 로깅·저장하고, 위험 명령을 실행 전 차단하며, 사용 현황을 Markdown 리포트로 요약**하는 개인용 감사(audit) 시스템을 구축한다.

- AI 작업을 블랙박스로 두지 않고 **재현성·디버깅 가능성·운영성**을 확보한다.
- 영상(생각등대)의 tip 3 "prompt·tool 로그 + 위험명령 차단 hook"을 실제 환경에 적용한다.

### 성공 기준
1. 모든 사용자 프롬프트와 도구 호출이 JSONL에 자동 기록된다(누락 없음, 세션을 깨지 않음).
2. `danger_rules.json`에 정의된 위험 명령은 PreToolUse에서 실행 전 차단되고, 차단 사실이 로그에 남는다.
3. 로그에 섞인 API 키·토큰·비밀번호가 저장 전 자동 마스킹된다.
4. `python audit_report.py` 실행 시 사용 현황 Markdown 리포트가 생성된다.
5. 단위 테스트가 redaction·danger match·indexing idempotency·report 렌더링을 검증한다.

## 2. 범위 (Scope)
- **포함:** Claude Code 전용. 사용자 프롬프트(UserPromptSubmit) + 도구 호출(PreToolUse) + 도구 결과 메타(PostToolUse).
- **제외:** 다른 AI 도구(Codex/ChatGPT/Cursor) 통합, 실시간 웹 대시보드, 원격/클라우드 저장, 팀 공유. (YAGNI — 추후 별도 프로젝트)

## 3. 결정 사항 (확정)
| 항목 | 결정 |
|---|---|
| 캡처 범위 | Claude Code 프롬프트 + 도구호출 |
| 감시 수준 | 기록 + 위험명령 차단 + 요약 대시보드 |
| 저장 | JSONL(원본, append-only) + SQLite(인덱스) |
| 대시보드 | Markdown 리포트 생성 |
| 민감정보 | 저장 전 자동 레닥션(정규식 마스킹) |
| 구현 언어 | Python 3 표준 라이브러리만 (re/json/sqlite3) — pip 설치 0 |
| 위치 | 소스 = 이 repo `cc-audit-hooks`(git-tracked). `install.py`가 `~/.claude/`에 배치·등록 |

## 4. 구조 (Components)
각 유닛은 단일 책임을 가지며 독립적으로 테스트 가능하다. 소스는 이 repo에 두고, 설치 스크립트가 런타임 위치로 복사/심볼릭 링크한다.

```
cc-audit-hooks/                 # git-tracked 소스 (이 repo)
  hooks/audit/
    audit_hook.py      # 훅 진입점 1개 — stdin JSON의 hook_event_name으로 분기
    audit_lib.py       # 공유 라이브러리
    audit_index.py     # JSONL → SQLite 증분 인덱싱
    audit_report.py    # SQLite 질의 → Markdown 리포트
    danger_rules.json  # 차단 패턴 목록(사람이 검토·수정)
    tests/             # 단위 테스트 (unittest, 표준 라이브러리)
  install.py           # ~/.claude/settings.json 훅 등록 + 스크립트 배치
  README.md            # 레닥션 한계·설치·사용법 명시

런타임(설치 후):
~/.claude/hooks/audit/   ← install.py가 배치(copy 또는 symlink)
~/.claude/logs/audit/
  YYYY-MM-DD.jsonl       # append-only 원본 (퍼미션 0600)
  index.db               # SQLite 인덱스
  last_indexed.json      # 인덱서 워터마크
~/.claude/settings.json  # hooks 항목에 등록
```

### 컴포넌트별 책임
- **audit_hook.py** — stdin에서 JSON 1건 읽어 이벤트 분기. 차단 의도 외에는 **항상 exit 0**, 모든 로직을 try/except로 감싸 로깅 실패가 세션을 멈추지 않게 한다.
- **audit_lib.py** — `redact(text) -> (text, n)`, `append_jsonl(record)`(0600 보장), `danger_match(command) -> rule|None`, 경로/설정 상수.
- **audit_index.py** — `last_indexed.json` 이후 추가된 JSONL 라인만 읽어 SQLite에 upsert. 재실행해도 중복 없음(idempotent).
- **audit_report.py** — 먼저 인덱서를 호출해 최신화한 뒤 SQLite를 질의해 Markdown 작성. 출력 경로는 인자(기본 `~/.claude/logs/audit/audit-report.md`).
- **danger_rules.json** — `rm -rf`, `git push --force`, fork bomb, 비밀키 echo 등. 코드와 분리해 사람이 검토·수정.

## 5. 데이터 흐름 (Data Flow)
1. 사용자 프롬프트 입력 → **UserPromptSubmit** 훅 → `redact` → JSONL append (`type: prompt`).
2. AI 도구 호출 → **PreToolUse** 훅 → `redact` + JSONL append (`type: tool_call`) → `danger_match` 매칭 시 **deny + 사유** 반환하고 `blocked: true` 기록.
3. 도구 실행 후 → **PostToolUse** 훅 → 결과 메타(성공/실패, 출력 길이) append (`type: tool_result`, 큰 출력은 truncate).
4. 수동 `python audit_report.py` → 인덱싱 → 질의 → Markdown 리포트.

### JSONL 레코드 스키마(공통)
```json
{
  "ts": "ISO8601",
  "session_id": "string",
  "cwd": "string",
  "type": "prompt | tool_call | tool_result",
  "tool": "Bash | Edit | ... | null",
  "summary": "redacted 요약/명령/프롬프트",
  "blocked": false,
  "redacted": 0
}
```

## 6. 차단 메커니즘 & 에러 처리
- PreToolUse에서 Claude Code 훅 규약에 맞는 **deny 결정**을 반환한다. 정확한 출력 포맷(`hookSpecificOutput.permissionDecision: "deny"` + `permissionDecisionReason`, 또는 exit code 2)은 **구현 단계에서 공식 문서로 확정**한다(source-driven-development).
- 차단되어도 감사 목적상 로그에는 남긴다.
- 모든 훅은 로깅 실패가 세션을 막지 않도록 예외를 삼키고 exit 0. 의도적 차단은 PreToolUse에서만 발생.
- 로그 디렉터리/파일 퍼미션 0700/0600. 레닥션 패턴: `sk-...`, `ghp_...`, `AKIA...`, `Bearer ...`, `password=...`, `xox[baprs]-...` 등. **휴리스틱이라 100% 완전하지 않음을 README에 명시.**

## 7. 리포트 내용
일자/세션별 프롬프트 수, 도구 사용 빈도 Top-N, **차단된 명령 목록**, 가장 많이 건드린 파일/디렉터리, 세션 타임라인 요약.

## 8. 테스트 (TDD)
- `redact()` — 가짜 키 마스킹 / 일반 텍스트 보존 / 반환 카운트.
- `danger_match()` — 위험 명령 매칭 / 안전 명령 통과.
- `append_jsonl()` — 파일 퍼미션 0600, append 동작.
- `audit_index` — 동일 JSONL 재인덱싱 시 중복 없음(idempotent).
- `audit_report` — 픽스처 DB → 기대 Markdown 섹션 포함.

## 9. 설치
`install.py`가 (1) `hooks/audit/`를 `~/.claude/hooks/audit/`로 배치하고 (2) `~/.claude/settings.json`의 `hooks`에 UserPromptSubmit / PreToolUse / PostToolUse 항목을 **기존 항목 보존하며 병합**한다(source-driven-development의 WebFetch 훅과 공존). 멱등 — 재실행해도 중복 등록 안 됨. 사용법은 README에 기록.

## 10. 미해결/검토 필요
- Claude Code 훅의 정확한 deny 출력 포맷 — 구현 시 공식 문서로 확정.
- PostToolUse 출력 truncate 기준 길이(기본 제안: 2KB) — 구현 시 확정.
- 로그 보존/회전 정책(예: N일 경과 .jsonl 압축) — 1차 범위에서 제외, 추후.
