# install.py
import json
import shutil
import sys
from pathlib import Path

EVENTS = ("UserPromptSubmit", "PreToolUse", "PostToolUse")


def read_settings(path: Path) -> dict:
    """Read and parse settings.json. Missing file → {}. Corrupt JSON → raises ValueError."""
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise ValueError(f"settings.json is corrupt: {e}") from e


def merge_settings(settings: dict, hook_cmd: str) -> dict:
    settings = dict(settings or {})
    hooks = dict(settings.get("hooks", {}))
    for ev in EVENTS:
        groups = list(hooks.get(ev, []))
        existing_cmds = [h.get("command") for g in groups for h in g.get("hooks", [])]
        if hook_cmd not in existing_cmds:
            entry = {"hooks": [{"type": "command", "command": hook_cmd, "timeout": 10}]}
            # UserPromptSubmit는 matcher 미사용; 도구 이벤트는 전체 매칭(matcher 생략 = all)
            groups.append(entry)
        hooks[ev] = groups
    settings["hooks"] = hooks
    return settings


def main():
    home = Path.home()
    src = Path(__file__).resolve().parent / "hooks" / "audit"
    dst = home / ".claude" / "hooks" / "audit"

    # Read and parse settings FIRST — abort before copying anything if settings.json is corrupt.
    settings_path = home / ".claude" / "settings.json"
    try:
        settings = read_settings(settings_path)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)

    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("tests", "__pycache__"))

    hook_cmd = f"python3 {dst / 'audit_hook.py'}"
    settings = merge_settings(settings, hook_cmd)
    settings_path.write_text(json.dumps(settings, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"installed → {dst}")
    print(f"registered hooks in → {settings_path}")
    print("재시작(또는 새 세션)부터 적용됩니다.")


if __name__ == "__main__":
    main()
