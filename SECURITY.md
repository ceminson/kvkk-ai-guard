# Security Policy / Guvenlik Politikasi

## Security Guarantees (Tasarim Ilkeleri)
1. **Zero External Dependencies:** `kvkk-ai-guard` uses Python standard library only (`stdlib`). No third-party packages are downloaded or executed.
2. **Fail-Closed Hook Architecture:** If a `PreToolUse` hook receives malformed, truncated, or unreadable JSON on `stdin`, the guard defaults to `deny` rather than silently leaking data.
3. **Zero-PII Audit Logging:** `~/.kvkk-ai-guard/blocked.log` records only the ISO timestamp, agent name, tool name, and rule category (`TCKN`, `IBAN`, `PHONE`, `EMAIL`, `CARD`, `BLOCKLIST`). Raw personal data values are **never** written to disk.
4. **Local-Only Execution:** All scanning and redaction run 100% locally on your machine with zero telemetry or network requests.

## Scope & Limitations
- `kvkk-ai-guard` is a deterministic defense-in-depth layer for structured Turkish PII (TCKN mod-11, TR IBAN mod-97, Luhn cards, TR mobile numbers, emails) and explicit custom blocklist terms (`~/.kvkk-ai-guard/blocklist.txt`).
- It does not replace legal compliance, data processing agreements, or human review for unstructured narrative text containing unlisted personal names or addresses.

## Reporting a Vulnerability / Guvenlik Acigi Bildirimi
If you discover a bypass, false negative on a valid checksum, or hook handling vulnerability:
- Please open a **private GitHub Security Advisory** under the repository's **Security -> Advisories** tab, or open a minimal issue without including real personal data.
- Never submit real TCKN, IBAN, phone numbers, or client names in issues or pull requests.
