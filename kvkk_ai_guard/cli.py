"""Command-line interface for kvkk-ai-guard."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .detector import mask_text, scan_text
from .hooks import evaluate_antigravity, evaluate_claude, run_hook_stdin
from .installer import install_hooks, status_report, uninstall_hooks


def _cmd_demo() -> int:
    print(f"kvkk-ai-guard v{__version__} — Canli PreToolUse Kalkan Demosu\n")
    samples = [
        ("Kacak TCKN (mod-11 gecerli)", {"toolCall": {"name": "search_web", "args": {"query": "Hasta 10000000146 tahlil sonucu"}}}),
        ("Kacak TR IBAN (mod-97 gecerli)", {"toolCall": {"name": "search_web", "args": {"query": "Odeme TR330006100519786457841326 dekont"}}}),
        ("Kacak Cep Telefonu", {"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "exa", "ToolName": "search", "Arguments": {"q": "0532 123 45 67"}}}}),
        ("Temiz Anonim Sorgu", {"toolCall": {"name": "search_web", "args": {"query": "EFSA pediatric iron intake 2026"}}}),
    ]
    for title, payload in samples:
        res = evaluate_antigravity(payload)
        badge = "ENGEL (DENY)" if res["decision"] == "deny" else "IZIN  (ALLOW)"
        print(f"  [{badge}] {title}")
        if res.get("reason"):
            print(f"                 -> {res['reason']}")
    print("\nMaskeleme Ornegi:")
    raw = "Danisan TCKN: 10000000146, Tel: 0532 123 45 67, IBAN: TR330006100519786457841326"
    print("  Girdi :", raw)
    print("  Cikti :", mask_text(raw))
    return 0


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8-sig", errors="replace")
    ap = argparse.ArgumentParser(
        prog="kvkk-guard",
        description="KVKK / Turkish PII PreToolUse firewall for Antigravity & Claude Code",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd")

    p_in = sub.add_parser("install", help="Install PreToolUse hooks (with automatic backup)")
    p_in.add_argument("--antigravity", action="store_true", help="Install only for Antigravity")
    p_in.add_argument("--claude", action="store_true", help="Install only for Claude Code")

    p_un = sub.add_parser("uninstall", help="Remove kvkk-ai-guard hooks cleanly")
    p_un.add_argument("--antigravity", action="store_true")
    p_un.add_argument("--claude", action="store_true")

    sub.add_parser("status", help="Show hook and blocklist status")
    sub.add_parser("demo", help="Run interactive live firewall & masking demo")

    p_sc = sub.add_parser("scan", help="Scan text or stdin for KVKK/PII (exits 1 if found)")
    p_sc.add_argument("text", nargs="*", help="Text to scan (omit to read stdin)")
    p_sc.add_argument("--blocklist", type=Path, default=None)

    p_mk = sub.add_parser("mask", help="Mask detected PII in text or stdin")
    p_mk.add_argument("text", nargs="*", help="Text to mask (omit to read stdin)")
    p_mk.add_argument("--blocklist", type=Path, default=None)

    p_hk = sub.add_parser("hook", help="Internal PreToolUse hook entrypoint")
    p_hk.add_argument("--agent", choices=("antigravity", "claude"), required=True)
    p_hk.add_argument("--blocklist", type=Path, default=None)

    args = ap.parse_args(argv)

    if args.cmd == "install":
        both = not args.antigravity and not args.claude
        res = install_hooks(antigravity=both or args.antigravity, claude=both or args.claude)
        print("[OK] kvkk-ai-guard kuruldu:")
        for k, v in res.items():
            print(f"  - {k}: {v}")
        return 0

    if args.cmd == "uninstall":
        both = not args.antigravity and not args.claude
        res = uninstall_hooks(antigravity=both or args.antigravity, claude=both or args.claude)
        print("[OK] Kaldirma sonucu:", json.dumps(res))
        return 0

    if args.cmd == "status":
        print(json.dumps(status_report(), ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "demo":
        return _cmd_demo()

    if args.cmd == "scan":
        txt = " ".join(args.text) if args.text else sys.stdin.read()
        hits = scan_text(txt, blocklist_path=args.blocklist)
        if not hits:
            print("[TEMIZ] Kisisel veri tespit edilmedi.")
            return 0
        print(f"[UYARI] {len(hits)} hassas veri tespit edildi:")
        for h in hits:
            print(f"  - {h.category}: {h.label_tr} (konum {h.start}:{h.end})")
        return 1

    if args.cmd == "mask":
        txt = " ".join(args.text) if args.text else sys.stdin.read()
        print(mask_text(txt, blocklist_path=args.blocklist))
        return 0

    if args.cmd == "hook":
        return run_hook_stdin(args.agent, blocklist_path=args.blocklist)

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
