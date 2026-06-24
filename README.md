# cc-audit-hooks

Claude Code AI 작업의 **재현성·추적성**을 확보하는 감사(audit) 훅 모음.  
영상 tip 3 — "AI 작업을 블랙박스로 두지 말고 로그로 남겨라" 원칙을 실천한다.

## 설치

```bash
python3 install.py
```

`~/.claude/hooks/audit/` 에 훅을 복사하고, `~/.claude/settings.json` 에  
`UserPromptSubmit / PreToolUse / PostToolUse` 훅 항목을 **기존 항목을 보존하면서** 병합한다.  
재실행해도 중복 등록되지 않는다(멱등).

재시작 또는 새 세션부터 자동 적용된다.

## 동작

| 기능 | 설명 |
|------|------|
| **프롬프트 로깅** | 사용자 프롬프트를 JSONL 로 기록 (레닥션 후 저장) |
| **도구 호출 로깅** | 모든 도구 호출(PreToolUse / PostToolUse) 기록 |
| **위험 명령 차단** | `danger_rules.json` 패턴에 매칭되는 Bash 명령을 deny |
| **리포트 생성** | `python3 ~/.claude/hooks/audit/audit_report.py [out.md]` |

## 로그 저장 위치

```
~/.claude/logs/audit/YYYY-MM-DD.jsonl   # 권한 0600
~/.claude/logs/audit/index.db           # SQLite 인덱스
```

> **주의 — 레닥션은 휴리스틱이며 100% 완전하지 않습니다.**  
> 로그 파일을 git에 커밋하거나 타인과 공유하지 마십시오.  
> `.gitignore` 에 `~/.claude/logs/` 경로를 추가하거나, 로그 디렉토리를 리포 외부에 유지하세요.

## 차단 규칙 편집

```bash
# 패턴 추가/수정
nano ~/.claude/hooks/audit/danger_rules.json
```

JSON 배열 형식으로 정규식 패턴을 관리한다.

## 제거

```bash
# 1. 훅 파일 삭제
rm -rf ~/.claude/hooks/audit/

# 2. ~/.claude/settings.json 에서 audit 훅 항목 수동 제거
#    (UserPromptSubmit / PreToolUse / PostToolUse 아래의 audit_hook.py 항목)
```
