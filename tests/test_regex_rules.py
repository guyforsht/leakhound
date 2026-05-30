from pathlib import Path

from leakhound.detectors.regex_rules import scan_line


def _scan(line: str) -> list:
    """Helper: run the detector on a single line and collect the findings."""
    return list(scan_line(Path("config.py"), 1, line))


def test_detects_aws_access_key():
    findings = _scan('aws_key = "AKIAIOSFODNN7EXAMPLE"')
    assert len(findings) == 1
    assert findings[0].rule == "aws-access-key-id"
    assert findings[0].match == "AKIAIOSFODNN7EXAMPLE"
    assert findings[0].line_number == 1


def test_detects_github_token():
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # ghp_ + 36 chars
    findings = _scan(f"GITHUB_TOKEN={token}")
    assert any(f.rule == "github-token" and f.match == token for f in findings)


def test_detects_private_key_header():
    findings = _scan("-----BEGIN RSA PRIVATE KEY-----")
    assert any(f.rule == "private-key" for f in findings)


def test_no_false_positive_on_plain_prose():
    # An ordinary sentence should produce no findings.
    assert _scan("the quick brown fox jumps over the lazy dog") == []


def test_no_false_positive_on_short_aws_lookalike():
    # AKIA followed by too few chars must NOT match (length is part of the rule).
    assert _scan("AKIASHORT123") == []
