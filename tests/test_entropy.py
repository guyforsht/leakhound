from pathlib import Path

import pytest

from leakhound.detectors.entropy import scan_line, shannon_entropy
from leakhound.models import Confidence


@pytest.mark.parametrize(
    "text, expected",
    [
        ("", 0.0),
        ("aaaa", 0.0),  # one symbol -> no uncertainty
        ("ab", 1.0),  # two equally likely symbols -> 1 bit
        ("abcd", 2.0),  # four equally likely symbols -> 2 bits
    ],
)
def test_shannon_entropy_known_values(text, expected):
    assert shannon_entropy(text) == pytest.approx(expected)


def _scan(line: str) -> list:
    return list(scan_line(Path("config.py"), 7, line))


def test_flags_high_entropy_base64_run():
    secret = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd"  # 40 varied chars, high entropy
    findings = _scan(f'token = "{secret}"')
    assert len(findings) == 1
    assert findings[0].rule == "high-entropy-string"
    assert findings[0].confidence is Confidence.LOW
    assert findings[0].line_number == 7


def test_ignores_low_entropy_long_run():
    # 30 identical chars: long enough, but entropy 0 -> clearly not a secret.
    assert _scan("x = '" + "a" * 30 + "'") == []


def test_ignores_short_random_token():
    # Below the strict minimum length, even though it looks random.
    assert _scan("id = 'aZ9bQ2'") == []


def test_ignores_plain_prose():
    assert _scan("the quick brown fox jumps over the lazy dog") == []
