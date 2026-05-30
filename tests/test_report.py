import json
from pathlib import Path

from leakhound.models import Confidence, Finding
from leakhound.report import EXIT_FINDINGS, EXIT_OK, compute_exit_code, render_json


def _finding(confidence: Confidence) -> Finding:
    return Finding(Path("a.py"), 1, "rule", "AKIAIOSFODNN7EXAMPLE", confidence)


def test_high_confidence_fails_even_without_strict():
    assert compute_exit_code([_finding(Confidence.HIGH)], strict=False) == EXIT_FINDINGS


def test_low_confidence_passes_without_strict():
    assert compute_exit_code([_finding(Confidence.LOW)], strict=False) == EXIT_OK


def test_low_confidence_fails_with_strict():
    assert compute_exit_code([_finding(Confidence.LOW)], strict=True) == EXIT_FINDINGS


def test_no_findings_always_passes():
    assert compute_exit_code([], strict=True) == EXIT_OK


def test_render_json_is_structured_and_redacted(tmp_path):
    f = Finding(
        tmp_path / "leak.py",
        4,
        "aws-access-key-id",
        "AKIAIOSFODNN7EXAMPLE",
        Confidence.HIGH,
    )
    payload = render_json([f], tmp_path)
    data = json.loads(payload)

    assert data[0]["rule"] == "aws-access-key-id"
    assert data[0]["line"] == 4
    assert data[0]["confidence"] == "high"
    assert data[0]["path"] == "leak.py"  # shown relative to the scan root
    assert "AKIAIOSFODNN7EXAMPLE" not in payload  # the raw secret is redacted
