from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from leakhound.models import Confidence, Finding


def test_finding_is_immutable():
    """frozen=True means a Finding can't be mutated after creation."""
    f = Finding(path=Path("a.py"), line_number=3, rule="aws", match="secret")
    with pytest.raises(FrozenInstanceError):
        f.match = "tampered"  # type: ignore[misc]


def test_confidence_defaults_to_high():
    """A plain Finding (e.g. from regex) is high-confidence unless told otherwise."""
    f = Finding(path=Path("a.py"), line_number=3, rule="aws", match="secret")
    assert f.confidence is Confidence.HIGH


def test_redacted_keeps_edges_of_long_secret():
    f = Finding(Path("a.py"), 1, "aws-access-key-id", "AKIAIOSFODNN7EXAMPLE")
    red = f.redacted()
    assert red.startswith("AKIA")
    assert red.endswith("MPLE")
    assert "IOSFODNN7EXA" not in red  # the middle is gone
    assert f.match not in red  # never the full secret


def test_redacted_fully_masks_short_secret():
    f = Finding(Path("a.py"), 1, "x", "abc12")  # shorter than the reveal threshold
    assert f.redacted() == "*****"
