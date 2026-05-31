"""End-to-end smoke test against the real examples/ sample repo."""

import json
from pathlib import Path

from typer.testing import CliRunner

from leakhound.cli import app

runner = CliRunner()

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def test_examples_dir_exists():
    assert EXAMPLES_DIR.is_dir(), "examples/ sample repo is missing"


def test_scanning_examples_reports_planted_secrets():
    result = runner.invoke(app, [str(EXAMPLES_DIR), "--json"])
    assert result.exit_code == 1  # planted AWS/GitHub keys are high-confidence

    rules = {item["rule"] for item in json.loads(result.stdout)}
    assert "aws-access-key-id" in rules
    assert "github-token" in rules
    assert "high-entropy-string" in rules  # the planted entropy-only token
