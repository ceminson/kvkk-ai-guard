"""KVKK & Turkish PII detection and redaction engine (zero external dependencies).

Validates mathematical checksums (TCKN mod-11, TR IBAN mod-97, Card Luhn) to prevent
false positives while catching Turkish mobile phones, emails, and custom blocklist terms
with Turkish-aware Unicode casefolding.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional

DEFAULT_CONFIG_DIR = Path(
    os.environ.get("KVKK_GUARD_HOME", str(Path.home() / ".kvkk-ai-guard"))
)
DEFAULT_BLOCKLIST_PATH = DEFAULT_CONFIG_DIR / "blocklist.txt"

_TR_FOLD_MAP = str.maketrans("çğıöşüâîû", "cgiosuaiu")

_TCKN_RE = re.compile(r"(?<!\d)\d{11}(?!\d)")
_TR_IBAN_RE = re.compile(r"\bTR\s?\d{2}(?:[\s-]?\d{4}){5}[\s-]?\d{2}\b", re.IGNORECASE)
_TR_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?90[\s-]?|0)?5\d{2}[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}(?!\d)"
)
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){15,18}\d(?!\d)")


@dataclass(frozen=True)
class Finding:
    """Represents a single PII category hit (never exposes raw secret in logs)."""

    category: str
    label_tr: str
    label_en: str
    start: int
    end: int


def turkish_fold(text: str) -> str:
    """Normalize Turkish uppercase/lowercase and diacritics for reliable matching."""
    return text.replace("I", "ı").replace("İ", "i").lower().translate(_TR_FOLD_MAP)


def is_valid_tckn(digits: str) -> bool:
    """Validate 11-digit Turkish Republic Identity Number (TCKN) via official mod-11."""
    if len(digits) != 11 or not digits.isdigit() or digits[0] == "0":
        return False
    d = [int(c) for c in digits]
    d10 = ((sum(d[0:9:2]) * 7) - sum(d[1:8:2])) % 10
    if d10 != d[9]:
        return False
    d11 = sum(d[:10]) % 10
    return d11 == d[10]


def is_valid_tr_iban(raw: str) -> bool:
    """Validate 26-char Turkish IBAN using ISO 13616 mod-97 checksum."""
    compact = re.sub(r"[\s-]+", "", raw).upper()
    if len(compact) != 26 or not compact.startswith("TR") or not compact[2:].isdigit():
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(numeric) % 97 == 1


def is_valid_luhn(digits: str) -> bool:
    """Validate 16-19 digit payment card number using Luhn algorithm."""
    if not (16 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val = val * 2 - 9 if val > 4 else val * 2
        total += val
    return total % 10 == 0


def load_blocklist(path: Optional[Path] = None) -> list[str]:
    """Load custom sensitive terms (client/patient/student names) from UTF-8 file."""
    target = path if path is not None else DEFAULT_BLOCKLIST_PATH
    if not target.is_file():
        return []
    terms: list[str] = []
    for line in target.read_text(encoding="utf-8", errors="replace").splitlines():
        term = line.strip()
        if term and not term.startswith("#"):
            terms.append(term)
    return terms


def scan_text(
    text: str,
    blocklist: Optional[Iterable[str]] = None,
    blocklist_path: Optional[Path] = None,
) -> list[Finding]:
    """Scan a string and return all KVKK / Turkish PII findings."""
    findings: list[Finding] = []

    for m in _TCKN_RE.finditer(text):
        if is_valid_tckn(m.group()):
            findings.append(Finding("TCKN", "T.C. kimlik numarasi", "Turkish ID (TCKN)", m.start(), m.end()))

    for m in _TR_IBAN_RE.finditer(text):
        if is_valid_tr_iban(m.group()):
            findings.append(Finding("IBAN", "TR IBAN numarasi", "Turkish IBAN", m.start(), m.end()))

    for m in _TR_PHONE_RE.finditer(text):
        findings.append(Finding("PHONE", "cep telefonu numarasi", "Turkish mobile phone", m.start(), m.end()))

    for m in _EMAIL_RE.finditer(text):
        findings.append(Finding("EMAIL", "e-posta adresi", "email address", m.start(), m.end()))

    for m in _CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if is_valid_luhn(digits):
            findings.append(Finding("CARD", "odeme karti numarasi", "payment card number", m.start(), m.end()))

    terms = list(blocklist) if blocklist is not None else load_blocklist(blocklist_path)
    if terms:
        folded = turkish_fold(text)
        for term in terms:
            ft = turkish_fold(term)
            if not ft:
                continue
            pattern = re.compile(r"(?<!\w)" + re.escape(ft) + r"(?!\w)")
            for m in pattern.finditer(folded):
                findings.append(
                    Finding("BLOCKLIST", "yasakli terim listesindeki ozel isim/terim", "custom blocklist term", m.start(), m.end())
                )

    findings.sort(key=lambda f: (f.start, -(f.end - f.start)))
    return findings


def first_finding(
    text: str,
    blocklist: Optional[Iterable[str]] = None,
    blocklist_path: Optional[Path] = None,
) -> Optional[Finding]:
    """Return the first PII finding or None if text is clean."""
    hits = scan_text(text, blocklist=blocklist, blocklist_path=blocklist_path)
    return hits[0] if hits else None


def mask_text(
    text: str,
    blocklist: Optional[Iterable[str]] = None,
    blocklist_path: Optional[Path] = None,
) -> str:
    """Replace detected PII spans with deterministic category placeholders."""
    hits = scan_text(text, blocklist=blocklist, blocklist_path=blocklist_path)
    if not hits:
        return text
    # Merge overlapping spans cleanly
    merged: list[Finding] = []
    for h in hits:
        if not merged or h.start >= merged[-1].end:
            merged.append(h)
        elif h.end > merged[-1].end:
            merged[-1] = Finding(merged[-1].category, merged[-1].label_tr, merged[-1].label_en, merged[-1].start, h.end)
    out = []
    cursor = 0
    for h in merged:
        out.append(text[cursor : h.start])
        out.append(f"[{h.category}]")
        cursor = h.end
    out.append(text[cursor:])
    return "".join(out)


def iter_strings(obj: object) -> Iterator[str]:
    """Recursively yield every string inside a JSON-like payload."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                yield k
            yield from iter_strings(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from iter_strings(item)
