"""Pure-Python PII detection, risk scoring, and compliance evaluation helpers."""

from __future__ import annotations

import re

PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "PESEL": re.compile(r"(?<![\d+])\d{11}(?!\d)"),
    "EMAIL": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "CREDIT_CARD": re.compile(r"(?<!\d)(?:\d[ -]?){12,15}\d(?!\d)"),
    "PHONE_PL": re.compile(
        r"(?<!\d)\+48[ -]?(?:\d[ -]?){8}\d(?!\d)|(?<!\d)\d{3}[ -]\d{3}[ -]\d{3}(?!\d)"
    ),
}

_PESEL_WEIGHTS = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)


def is_valid_pesel(pesel: str) -> bool:
    """Validate an 11-digit Polish PESEL using its official checksum digit."""
    if len(pesel) != 11 or not pesel.isdigit():
        return False
    checksum = sum(int(d) * w for d, w in zip(pesel[:10], _PESEL_WEIGHTS, strict=True))
    return (10 - (checksum % 10)) % 10 == int(pesel[10])


def is_valid_luhn(number: str) -> bool:
    """Validate a payment card number (13-16 digits) with the Luhn algorithm."""
    digits = [int(ch) for ch in number if ch.isdigit()]
    if not (13 <= len(digits) <= 16):
        return False
    total = 0
    for idx, digit in enumerate(reversed(digits)):
        if idx % 2 == 1:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return total % 10 == 0


def mask_sample(value: str, max_len: int = 50) -> str:
    """Truncate sampled audit values to prevent raw payload bloat."""
    return value[:max_len]


def detect_pii_in_text(text: str | None) -> list[str]:
    """Return sorted PII types detected in a string value."""
    if not text:
        return []
    found: list[str] = []
    for pii_type, pattern in PII_PATTERNS.items():
        match = pattern.search(text)
        if not match:
            continue
        if pii_type == "PESEL" and not is_valid_pesel(match.group(0)):
            continue
        if pii_type == "CREDIT_CARD" and not is_valid_luhn(match.group(0)):
            continue
        found.append(pii_type)
    return sorted(found)


def calculate_risk_score(pii_hits: int, pii_types: int, pii_columns: int) -> int:
    """Compute bounded table-level risk score in the [0, 100] range."""
    if pii_hits <= 0:
        return 0
    raw = pii_hits * 2 + pii_types * 10 + pii_columns * 5
    return min(100, raw)


def assign_priority(risk_score: int) -> str:
    """Map a positive risk score to P1/P2/P3 remediation priority."""
    if risk_score >= 70:
        return "P1"
    if risk_score >= 40:
        return "P2"
    return "P3"


def evaluate_control_status(row_count: int) -> str:
    """Return PASS when audit evidence contains at least one record, else FAIL."""
    return "PASS" if row_count > 0 else "FAIL"
