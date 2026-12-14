#!/usr/bin/env python3
"""Redact common secrets and personal data before text is sent to an AI tool.

The tool is deliberately local and dependency-free: text never leaves the
machine. It is a safety net, not a guarantee, so always review the result.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "api_key",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
            r"AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
        ),
        "[REDACTED_API_KEY]",
    ),
    (
        "assigned_secret",
        re.compile(
            r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*"
            r"(?:\"[^\"]+\"|'[^']+'|[^\s,;]+)"
        ),
        r"\1=[REDACTED_SECRET]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "phone",
        re.compile(r"(?<!\w)(?:\+?\d[\d .()-]{8,}\d)(?!\w)"),
        "[REDACTED_PHONE]",
    ),
]

CARD_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def _luhn_ok(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _redact_cards(text: str) -> tuple[str, int]:
    count = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal count
        raw = match.group(0).strip()
        digits = re.sub(r"\D", "", raw)
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            count += 1
            return "[REDACTED_CARD]"
        return match.group(0)

    return CARD_CANDIDATE.sub(replace, text), count


def sanitize(text: str) -> tuple[str, dict[str, int]]:
    """Return redacted text and a count for each category found."""
    counts: dict[str, int] = {}
    text, card_count = _redact_cards(text)
    if card_count:
        counts["card"] = card_count

    for name, pattern, replacement in PATTERNS:
        text, count = pattern.subn(replacement, text)
        if count:
            counts[name] = counts.get(name, 0) + count
    return text, counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Redact common secrets and personal data locally before using AI tools."
    )
    parser.add_argument("file", nargs="?", help="UTF-8 text file; omit to read stdin")
    parser.add_argument("-o", "--output", help="Write the redacted text to this file")
    parser.add_argument(
        "--report", action="store_true", help="Print category counts to stderr"
    )
    args = parser.parse_args(argv)

    text = Path(args.file).read_text(encoding="utf-8") if args.file else sys.stdin.read()
    cleaned, counts = sanitize(text)

    if args.output:
        Path(args.output).write_text(cleaned, encoding="utf-8")
    else:
        sys.stdout.write(cleaned)

    if args.report:
        summary = ", ".join(f"{name}={count}" for name, count in sorted(counts.items()))
        print(f"Redactions: {summary or 'none'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
