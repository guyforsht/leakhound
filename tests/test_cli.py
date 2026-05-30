"""End-to-end tests: drive the real CLI app and assert on exit codes/output."""

import json

from typer.testing import CliRunner

from leakhound.cli import app

runner = CliRunner()


def _make_repo(tmp_path):
    """A tiny fake repo: one clean file, one with a planted AWS key."""
    (tmp_path / "ok.py").write_text("greeting = 'hello world'\ntotal = 1 + 2\n")
    (tmp_path / "leak.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    return tmp_path


def test_clean_repo_exits_zero(tmp_path):
    (tmp_path / "ok.py").write_text("print('nothing to see here')\n")
    result = runner.invoke(app, [str(tmp_path)])
    assert result.exit_code == 0


def test_repo_with_key_exits_one(tmp_path):
    repo = _make_repo(tmp_path)
    result = runner.invoke(app, [str(repo)])
    assert result.exit_code == 1  # high-confidence regex hit fails CI


def test_json_output_is_valid_and_redacted(tmp_path):
    repo = _make_repo(tmp_path)
    result = runner.invoke(app, [str(repo), "--json"])
    assert result.exit_code == 1

    data = json.loads(result.stdout)
    assert any(item["rule"] == "aws-access-key-id" for item in data)
    assert "AKIAIOSFODNN7EXAMPLE" not in result.stdout  # redacted in JSON too


def test_missing_path_is_a_usage_error(tmp_path):
    result = runner.invoke(app, [str(tmp_path / "does-not-exist")])
    assert result.exit_code == 2  # Typer rejects the bad path before our code runs
