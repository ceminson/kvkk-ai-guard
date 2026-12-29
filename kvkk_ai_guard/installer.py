"""Safe, backup-first installer/uninstaller for Antigravity & Claude Code hooks."""
from __future__ import annotations

import json
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

HOOK_KEY_AGY = "kvkk-ai-guard"
MARKER_CLAUDE = "kvkk_ai_guard"

SAMPLE_BLOCKLIST = """# kvkk-ai-guard ozel yasakli terimler listesi
# Her satira bir muvekkil, hasta, ogrenci, danisan veya gizli proje kodu yazin.
# Buyuk/kucuk harf ve Turkce karakterler (I/i/S/s/G/g) otomatik eslesir.
# Ornek (yorumdan cikarmak icin # isaretini silin):
# Ahmet Yilmaz
# Gizli Proje X
"""


def _home(override: Optional[Path] = None) -> Path:
    return override if override is not None else Path.home()


def _config_dir(home: Path) -> Path:
    env_dir = os.environ.get("KVKK_GUARD_HOME")
    if env_dir:
        return Path(env_dir)
    return home / ".kvkk-ai-guard"


def _backup(path: Path, backup_root: Path, home: Path) -> Optional[Path]:
    if not path.is_file():
        return None
    backup_root.mkdir(parents=True, exist_ok=True)
    rel = path.relative_to(home)
    dst = backup_root / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(path, dst)
    return dst


def _hook_command(agent: str, repo_root: Path) -> str:
    py = sys.executable
    runner = repo_root / "kvkk_guard_hook.py"
    if runner.is_file():
        return f'"{py}" -I "{runner}" --agent {agent}'
    return f'"{py}" -m kvkk_ai_guard.cli hook --agent {agent}'


def install_hooks(
    antigravity: bool = True,
    claude: bool = True,
    home_override: Optional[Path] = None,
) -> dict[str, str]:
    """Install PreToolUse hooks cleanly without clobbering existing settings."""
    home = _home(home_override)
    cfg_dir = _config_dir(home)
    cfg_dir.mkdir(parents=True, exist_ok=True)

    blocklist = cfg_dir / "blocklist.txt"
    if not blocklist.exists():
        blocklist.write_text(SAMPLE_BLOCKLIST, encoding="utf-8")

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_root = cfg_dir / "backups" / stamp
    repo_root = Path(__file__).resolve().parent.parent
    results: dict[str, str] = {"blocklist": str(blocklist)}

    if antigravity:
        agy_hooks = home / ".gemini" / "config" / "hooks.json"
        agy_hooks.parent.mkdir(parents=True, exist_ok=True)
        _backup(agy_hooks, backup_root, home)
        data = {}
        if agy_hooks.is_file():
            try:
                data = json.loads(agy_hooks.read_text(encoding="utf-8-sig"))
            except ValueError:
                data = {}
        cmd = _hook_command("antigravity", repo_root)
        data[HOOK_KEY_AGY] = {
            "enabled": True,
            "PreToolUse": [
                {"matcher": "search_web", "hooks": [{"type": "command", "command": cmd, "timeout": 10}]},
                {"matcher": "call_mcp_tool", "hooks": [{"type": "command", "command": cmd, "timeout": 10}]},
                {"matcher": "mcp_.*", "hooks": [{"type": "command", "command": cmd, "timeout": 10}]},
            ],
        }
        agy_hooks.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        results["antigravity"] = str(agy_hooks)

    if claude:
        cla_cfg = home / ".claude" / "settings.json"
        cla_cfg.parent.mkdir(parents=True, exist_ok=True)
        _backup(cla_cfg, backup_root, home)
        data = {}
        if cla_cfg.is_file():
            try:
                data = json.loads(cla_cfg.read_text(encoding="utf-8-sig"))
            except ValueError:
                data = {}
        cmd = _hook_command("claude", repo_root)
        ptu = data.setdefault("hooks", {}).setdefault("PreToolUse", [])
        ptu[:] = [item for item in ptu if MARKER_CLAUDE not in json.dumps(item) and "kvkk_guard_hook.py" not in json.dumps(item)]
        ptu.append({
            "matcher": "WebSearch|WebFetch|mcp__.*",
            "hooks": [{"type": "command", "command": cmd, "timeout": 10}],
        })
        cla_cfg.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        results["claude"] = str(cla_cfg)

    return results


def uninstall_hooks(
    antigravity: bool = True,
    claude: bool = True,
    home_override: Optional[Path] = None,
) -> dict[str, bool]:
    """Remove kvkk-ai-guard hooks cleanly while leaving all other user hooks intact."""
    home = _home(home_override)
    removed: dict[str, bool] = {"antigravity": False, "claude": False}

    if antigravity:
        agy_hooks = home / ".gemini" / "config" / "hooks.json"
        if agy_hooks.is_file():
            try:
                data = json.loads(agy_hooks.read_text(encoding="utf-8-sig"))
                if HOOK_KEY_AGY in data:
                    del data[HOOK_KEY_AGY]
                    agy_hooks.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                    removed["antigravity"] = True
            except ValueError:
                pass

    if claude:
        cla_cfg = home / ".claude" / "settings.json"
        if cla_cfg.is_file():
            try:
                data = json.loads(cla_cfg.read_text(encoding="utf-8-sig"))
                ptu = data.get("hooks", {}).get("PreToolUse")
                if isinstance(ptu, list):
                    before = len(ptu)
                    ptu[:] = [
                        item for item in ptu
                        if MARKER_CLAUDE not in json.dumps(item) and "kvkk_guard_hook.py" not in json.dumps(item)
                    ]
                    if len(ptu) != before:
                        cla_cfg.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                        removed["claude"] = True
            except ValueError:
                pass

    return removed


def status_report(home_override: Optional[Path] = None) -> dict[str, object]:
    """Inspect current installation status across Antigravity and Claude Code."""
    home = _home(home_override)
    cfg_dir = _config_dir(home)
    agy_hooks = home / ".gemini" / "config" / "hooks.json"
    cla_cfg = home / ".claude" / "settings.json"
    blocklist = cfg_dir / "blocklist.txt"

    agy_on = False
    if agy_hooks.is_file():
        try:
            agy_on = HOOK_KEY_AGY in json.loads(agy_hooks.read_text(encoding="utf-8-sig"))
        except ValueError:
            pass

    cla_on = False
    if cla_cfg.is_file():
        try:
            raw = cla_cfg.read_text(encoding="utf-8-sig")
            cla_on = (MARKER_CLAUDE in raw) or ("kvkk_guard_hook.py" in raw)
        except OSError:
            pass

    terms = 0
    if blocklist.is_file():
        terms = sum(
            1 for ln in blocklist.read_text(encoding="utf-8", errors="replace").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        )

    return {
        "antigravity_installed": agy_on,
        "claude_installed": cla_on,
        "blocklist_path": str(blocklist),
        "blocklist_terms": terms,
    }
