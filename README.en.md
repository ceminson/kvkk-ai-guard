# kvkk-ai-guard

**Zero-dependency KVKK / Turkish PII `PreToolUse` firewall hook for Google Antigravity and Claude Code.**

[Turkce README](README.md)

Prompting an AI agent *"don't share personal data"* is not a security boundary. In long coding or research sessions, an agent can accidentally pass a Turkish National ID (TCKN), IBAN, phone number, email, or client/patient name to `search_web`, `WebFetch`, or an external MCP tool.

`kvkk-ai-guard` intercepts outbound tool calls at the **`PreToolUse` hook layer** and blocks PII **before it ever leaves your machine**.

## Key Features
- **Zero Dependencies:** Pure Python 3.9+ stdlib — easy to audit in minutes.
- **Checksum-Verified Detection (Low False Positives):**
  - Turkish National ID (**TCKN**) via official **Mod-11** validation
  - Turkish **IBAN** (`TR..`) via ISO 13616 **Mod-97** validation
  - Payment cards via **Luhn** checksum (16–19 digits)
  - Turkish mobile numbers (`+90 5XX`, `05XX`, `5XX`) & emails
  - Custom blocklist (`~/.kvkk-ai-guard/blocklist.txt`) with Turkish-aware Unicode casefolding (`İ/ı/Ş/ş/Ğ/ğ`)
- **Fail-Closed:** Malformed hook stdin is denied rather than silently allowed.
- **Zero-PII Audit Log:** `~/.kvkk-ai-guard/blocked.log` logs timestamp, agent, tool, and category only — never writes raw PII values to disk.
- **Dual-Agent Native:** Safe backup-first installer/uninstaller for both **Google Antigravity** (`~/.gemini/config/hooks.json`) and **Claude Code** (`~/.claude/settings.json`).

## Quick Start
```bash
git clone https://github.com/ceminson/kvkk-ai-guard.git
cd kvkk-ai-guard
python3 install.py demo
python3 install.py install
```

### CLI Scan & Mask
```bash
python3 install.py scan "TCKN 10000000146"
cat notes.txt | python3 install.py mask > anonymized.txt
```

## Run Tests
```bash
python3 -m unittest discover -s tests -v
```

## License
[MIT](LICENSE)
