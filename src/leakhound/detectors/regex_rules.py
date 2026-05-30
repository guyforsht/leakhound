"""Regex-based detection of *known* secret formats.

Regex is high-precision / low-recall: a match is almost certainly a real key of
that type, but we only catch formats we've explicitly listed here. The entropy
detector complements this by catching unknown, random-looking secrets.

The patterns below are deliberately specific and anchored (word boundaries,
exact lengths) to keep false positives low. They're approximations of each
provider's documented token format — good enough to catch real leaks without
flagging every random string.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from leakhound.models import Finding

# (rule name, compiled pattern). Order doesn't matter; every pattern is tried.
_RULES: list[tuple[str, re.Pattern[str]]] = [
    # AWS access key IDs: AKIA/ASIA prefix + 16 uppercase-alphanumeric chars (20 total).
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    # GitHub tokens: ghp_/gho_/ghu_/ghs_/ghr_ prefix + 36 base62 chars.
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    # Slack tokens: xoxb-/xoxa-/xoxp-/xoxr-/xoxs- prefix + dash-separated segments.
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b")),
    # Google API keys: fixed "AIza" prefix + 35 url-safe chars.
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    # Stripe secret/restricted live keys: sk_live_ / rk_live_ + 24+ base62 chars.
    ("stripe-secret-key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b")),
    # PEM private key header — strong signal a key file/blob was committed.
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")),
]


def scan_line(path: Path, line_number: int, line: str) -> Iterator[Finding]:
    """Yield a Finding for every known-format secret on this line."""
    for rule, pattern in _RULES:
        for match in pattern.finditer(line):
            yield Finding(
                path=path,
                line_number=line_number,
                rule=rule,
                match=match.group(0),
            )
