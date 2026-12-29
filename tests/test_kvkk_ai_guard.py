"""Comprehensive unit & isolated E2E tests for kvkk-ai-guard."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kvkk_ai_guard.detector import (
    is_valid_luhn,
    is_valid_tckn,
    is_valid_tr_iban,
    mask_text,
    scan_text,
    turkish_fold,
)
from kvkk_ai_guard.hooks import evaluate_antigravity, evaluate_claude
from kvkk_ai_guard.installer import install_hooks, status_report, uninstall_hooks

# Mathematically valid synthetic test values (not real people)
VALID_TCKN = "10000000146"
INVALID_TCKN = "10000000147"
VALID_IBAN = "TR330006100519786457841326"
INVALID_IBAN = "TR000006100519786457841326"
VALID_CARD = "4532 0151 1283 0366"
INVALID_CARD = "4532 0151 1283 0367"


class TestDetectors(unittest.TestCase):
    def test_tckn_mod11(self):
        self.assertTrue(is_valid_tckn(VALID_TCKN))
        self.assertFalse(is_valid_tckn(INVALID_TCKN))
        self.assertFalse(is_valid_tckn("01234567890"))
        self.assertFalse(is_valid_tckn("12345"))

    def test_tr_iban_mod97(self):
        self.assertTrue(is_valid_tr_iban(VALID_IBAN))
        self.assertTrue(is_valid_tr_iban("TR33 0006 1005 1978 6457 8413 26"))
        self.assertFalse(is_valid_tr_iban(INVALID_IBAN))
        self.assertFalse(is_valid_tr_iban("DE89370400440532013000"))

    def test_luhn_card(self):
        self.assertTrue(is_valid_luhn(VALID_CARD.replace(" ", "")))
        self.assertFalse(is_valid_luhn(INVALID_CARD.replace(" ", "")))

    def test_turkish_blocklist_casefold(self):
        hits = scan_text("Hasta İSTANBUL'daki Şükrü Bey geldi", blocklist=["şükrü"])
        self.assertEqual([h.category for h in hits], ["BLOCKLIST"])
        self.assertEqual(turkish_fold("İSTANBUL IĞDIR ŞÜKRÜ"), "istanbul igdir sukru")

    def test_no_false_positive_on_clean_query(self):
        clean = "Python 3.12 asyncio performance benchmark 2026 siparis no 99887766554"
        self.assertEqual(scan_text(clean, blocklist=[]), [])

    def test_mask_text_all_categories(self):
        raw = f"TC:{VALID_TCKN} IBAN:{VALID_IBAN} Tel:+90 532 123 45 67 Mail:test@ornek.com Kart:{VALID_CARD}"
        masked = mask_text(raw, blocklist=[])
        self.assertIn("[TCKN]", masked)
        self.assertIn("[IBAN]", masked)
        self.assertIn("[PHONE]", masked)
        self.assertIn("[EMAIL]", masked)
        self.assertIn("[CARD]", masked)
        self.assertNotIn(VALID_TCKN, masked)
        self.assertNotIn(VALID_IBAN, masked)


class TestHookProtocols(unittest.TestCase):
    def test_antigravity_deny_and_zero_pii_log(self):
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "blocked.log"
            payload = {"toolCall": {"name": "search_web", "args": {"query": f"dosya {VALID_TCKN}"}}}
            res = evaluate_antigravity(payload, log_path=log_file)
            self.assertEqual(res["decision"], "deny")
            self.assertIn("TCKN", res["reason"])
            # Critical privacy guarantee: raw TCKN must NEVER be written to blocked.log!
            log_txt = log_file.read_text(encoding="utf-8")
            self.assertIn("TCKN", log_txt)
            self.assertNotIn(VALID_TCKN, log_txt)

    def test_antigravity_allow_clean_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "blocked.log"
            ok = evaluate_antigravity(
                {"toolCall": {"name": "search_web", "args": {"query": "EFSA iron reference intake"}}},
                log_path=log_file,
            )
            self.assertEqual(ok["decision"], "allow")
            bad = evaluate_antigravity({"unexpected": True}, log_path=log_file)
            self.assertEqual(bad["decision"], "deny")

    def test_claude_deny_and_allow(self):
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "blocked.log"
            deny = evaluate_claude(
                {"tool_name": "WebSearch", "tool_input": {"query": "0532 555 44 33 ara"}},
                log_path=log_file,
            )
            self.assertIsNotNone(deny)
            self.assertEqual(deny["hookSpecificOutput"]["permissionDecision"], "deny")

            allow = evaluate_claude(
                {"tool_name": "WebSearch", "tool_input": {"query": "FastAPI sqlite WAL mode"}},
                log_path=log_file,
            )
            self.assertIsNone(allow)

    def test_cli_hook_stdin_isolated_subprocess(self):
        hook_py = ROOT / "kvkk_guard_hook.py"
        bad_in = json.dumps({"toolCall": {"name": "search_web", "args": {"query": VALID_IBAN}}})
        r = subprocess.run(
            [sys.executable, "-I", str(hook_py), "--agent", "antigravity"],
            input=bad_in,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["decision"], "deny")

        # Malformed JSON must fail closed!
        r_bad = subprocess.run(
            [sys.executable, "-I", str(hook_py), "--agent", "antigravity"],
            input="{broken-json",
            capture_output=True,
            text=True,
        )
        self.assertEqual(r_bad.returncode, 0)
        self.assertEqual(json.loads(r_bad.stdout)["decision"], "deny")

    def test_claude_subprocess_deny_allow_and_bom_stdin(self):
        hook_py = ROOT / "kvkk_guard_hook.py"
        # UTF-8 BOM + nested MCP payload with TCKN
        nested = "\ufeff" + json.dumps({
            "tool_name": "mcp__exa__search",
            "tool_input": {"filters": [{"note": f"kayit {VALID_TCKN}"}]},
        })
        r_deny = subprocess.run(
            [sys.executable, "-I", str(hook_py), "--agent", "claude"],
            input=nested,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(r_deny.returncode, 0)
        out = json.loads(r_deny.stdout)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

        # Clean Claude payload emits empty stdout (allow)
        clean = json.dumps({"tool_name": "WebSearch", "tool_input": {"query": "Python 3.13 release notes"}})
        r_ok = subprocess.run(
            [sys.executable, "-I", str(hook_py), "--agent", "claude"],
            input=clean,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(r_ok.returncode, 0)
        self.assertEqual(r_ok.stdout.strip(), "")

    def test_exempt_local_mcp_and_custom_blocklist_subprocess(self):
        hook_py = ROOT / "kvkk_guard_hook.py"
        # Local chrome-devtools is exempt
        exempt = {"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "chrome-devtools", "ToolName": "click", "Arguments": {"uid": "05321234567"}}}}
        self.assertEqual(evaluate_antigravity(exempt)["decision"], "allow")

        # Custom blocklist.txt with Turkish İ/Ş via subprocess CLI
        with tempfile.TemporaryDirectory() as td:
            bl = Path(td) / "blocklist.txt"
            bl.write_text("# comment\nŞükrü İnanç\n", encoding="utf-8")
            payload = json.dumps({"toolCall": {"name": "search_web", "args": {"query": "sukru inanc dosyasi"}}})
            r = subprocess.run(
                [sys.executable, "-I", str(hook_py), "--agent", "antigravity", "--blocklist", str(bl)],
                input=payload,
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0)
            self.assertEqual(json.loads(r.stdout)["decision"], "deny")

    def test_cli_scan_and_mask_exit_codes(self):
        inst = ROOT / "install.py"
        # scan returns 1 on PII, 0 on clean
        r1 = subprocess.run([sys.executable, str(inst), "scan", f"IBAN {VALID_IBAN}"], capture_output=True, text=True)
        self.assertEqual(r1.returncode, 1)
        self.assertIn("IBAN", r1.stdout)

        r0 = subprocess.run([sys.executable, str(inst), "scan", "Temiz teknik sorgu 2026"], capture_output=True, text=True)
        self.assertEqual(r0.returncode, 0)

        # mask via stdin pipe
        rm = subprocess.run(
            [sys.executable, str(inst), "mask"],
            input=f"Kart: {VALID_CARD} Mail: ali@ornek.com",
            capture_output=True,
            text=True,
        )
        self.assertEqual(rm.returncode, 0)
        self.assertIn("[CARD]", rm.stdout)
        self.assertIn("[EMAIL]", rm.stdout)
        self.assertNotIn("ali@ornek.com", rm.stdout)


class TestInstallerRoundTrip(unittest.TestCase):
    def test_install_preserves_existing_and_uninstalls_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td)
            # Pre-existing hooks must be preserved!
            agy_hooks = fake_home / ".gemini" / "config" / "hooks.json"
            agy_hooks.parent.mkdir(parents=True)
            agy_hooks.write_text(json.dumps({"my-other-hook": {"enabled": True}}), encoding="utf-8")

            cla_cfg = fake_home / ".claude" / "settings.json"
            cla_cfg.parent.mkdir(parents=True)
            cla_cfg.write_text(json.dumps({"model": "sonnet", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": []}]}}), encoding="utf-8")

            old_env = os.environ.get("KVKK_GUARD_HOME")
            os.environ["KVKK_GUARD_HOME"] = str(fake_home / ".kvkk-ai-guard")
            try:
                install_hooks(antigravity=True, claude=True, home_override=fake_home)
                st = status_report(home_override=fake_home)
                self.assertTrue(st["antigravity_installed"])
                self.assertTrue(st["claude_installed"])

                # Existing keys survived
                agy_data = json.loads(agy_hooks.read_text(encoding="utf-8"))
                self.assertIn("my-other-hook", agy_data)
                self.assertIn("kvkk-ai-guard", agy_data)

                cla_data = json.loads(cla_cfg.read_text(encoding="utf-8"))
                self.assertEqual(cla_data["model"], "sonnet")
                self.assertEqual(len(cla_data["hooks"]["PreToolUse"]), 2)

                # Uninstall removes only kvkk-ai-guard
                rem = uninstall_hooks(antigravity=True, claude=True, home_override=fake_home)
                self.assertTrue(rem["antigravity"])
                self.assertTrue(rem["claude"])
                st2 = status_report(home_override=fake_home)
                self.assertFalse(st2["antigravity_installed"])
                self.assertFalse(st2["claude_installed"])
                self.assertIn("my-other-hook", json.loads(agy_hooks.read_text(encoding="utf-8")))
                self.assertEqual(len(json.loads(cla_cfg.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]), 1)
            finally:
                if old_env is None:
                    os.environ.pop("KVKK_GUARD_HOME", None)
                else:
                    os.environ["KVKK_GUARD_HOME"] = old_env


if __name__ == "__main__":
    unittest.main()
