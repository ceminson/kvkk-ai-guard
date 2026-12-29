"""PreToolUse hook adapters for Google Antigravity and Claude Code.

Security guarantees:
  1. Fail-closed: malformed or unreadable stdin payloads are denied by default.
  2. Zero-PII audit log: blocked.log records timestamp, agent, tool name, and category ONLY.
     It NEVER writes the leaked ID, phone, IBAN, or name to disk.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from .detector import DEFAULT_CONFIG_DIR, first_finding, iter_strings

EXEMPT_MCP_SERVERS = frozenset({"chrome-devtools"})


def _log_block(agent: str, tool_name: str, category: str, log_path: Optional[Path] = None) -> None:
    target = log_path or (
        Path(os.environ.get("KVKK_GUARD_HOME", str(DEFAULT_CONFIG_DIR))) / "blocked.log"
    )
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as f:
            f.write(f"{datetime.now().isoformat(timespec='seconds')}\t{agent}:{tool_name}\t{category}\n")
    except OSError:
        pass


def evaluate_antigravity(
    payload: dict[str, Any],
    blocklist_path: Optional[Path] = None,
    log_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Evaluate Antigravity PreToolUse JSON payload -> {decision: allow|deny, reason?}."""
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        _log_block("antigravity", "?", "INVALID_SCHEMA", log_path)
        return {
            "decision": "deny",
            "reason": "KVKK Guard (fail-closed): Gecersiz toolCall semasi engellendi.",
        }

    tool_name = str(tool_call.get("name") or "?")
    args = tool_call.get("args")
    if not isinstance(args, dict):
        args = {}

    if tool_name == "call_mcp_tool":
        srv = str(args.get("ServerName") or "").strip()
        if srv in EXEMPT_MCP_SERVERS:
            return {"decision": "allow"}
        label = f"mcp:{srv}/{args.get('ToolName', '?')}"
    else:
        label = tool_name

    combined = "\n".join(iter_strings(args))
    hit = first_finding(combined, blocklist_path=blocklist_path)
    if hit:
        _log_block("antigravity", label, hit.category, log_path)
        return {
            "decision": "deny",
            "reason": (
                f"KVKK Guard: Disariya giden '{label}' sorgusunda {hit.label_tr} ({hit.category}) "
                "tespit edildi. Kisisel veriyi temizleyip anonim sorguyla devam edin."
            ),
        }
    return {"decision": "allow"}


def evaluate_claude(
    payload: dict[str, Any],
    blocklist_path: Optional[Path] = None,
    log_path: Optional[Path] = None,
) -> Optional[dict[str, Any]]:
    """Evaluate Claude Code PreToolUse JSON payload. Returns deny dict or None (allow)."""
    if not isinstance(payload, dict) or "tool_input" not in payload:
        _log_block("claude", "?", "INVALID_SCHEMA", log_path)
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "KVKK Guard (fail-closed): Gecersiz Claude hook girdisi engellendi.",
            }
        }

    tool_name = str(payload.get("tool_name") or "?")
    combined = "\n".join(iter_strings(payload.get("tool_input", {})))
    hit = first_finding(combined, blocklist_path=blocklist_path)
    if hit:
        _log_block("claude", tool_name, hit.category, log_path)
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    f"KVKK Guard: Disariya giden '{tool_name}' sorgusunda {hit.label_tr} ({hit.category}) "
                    "tespit edildi. Kisisel veriyi cikarip anonim olarak yeniden yazin."
                ),
            }
        }
    return None


def run_hook_stdin(agent: str, blocklist_path: Optional[Path] = None) -> int:
    """Read JSON from stdin and emit protocol-compliant hook response on stdout."""
    try:
        raw = sys.stdin.buffer.read().decode("utf-8-sig", errors="replace").strip()
        payload = json.loads(raw) if raw else {}
    except Exception:
        payload = None  # Triggers fail-closed deny

    if agent == "antigravity":
        res = evaluate_antigravity(payload if isinstance(payload, dict) else {}, blocklist_path=blocklist_path)
        print(json.dumps(res, ensure_ascii=False))
        return 0
    elif agent == "claude":
        res = evaluate_claude(payload if isinstance(payload, dict) else {}, blocklist_path=blocklist_path)
        if res is not None:
            print(json.dumps(res, ensure_ascii=False))
        return 0
    else:
        raise ValueError(f"Unsupported agent: {agent}")
