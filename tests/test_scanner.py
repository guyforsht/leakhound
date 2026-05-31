from leakhound.models import Confidence
from leakhound.scanner import iter_files, scan_path


def test_iter_files_prunes_noise_dirs(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1\n")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("AKIAIOSFODNN7EXAMPLE\n")

    names = [p.name for p in iter_files(tmp_path)]
    assert "app.py" in names
    assert "config" not in names  # .git was pruned, never descended into


def test_scan_path_finds_aws_key(tmp_path):
    (tmp_path / "leak.env").write_text("AWS=AKIAIOSFODNN7EXAMPLE\n")
    findings = scan_path(tmp_path)
    assert any(f.rule == "aws-access-key-id" for f in findings)


def test_scan_path_skips_binary_files(tmp_path):
    # A NUL byte marks the file as binary; its contents are not scanned.
    (tmp_path / "blob.bin").write_bytes(b"AKIAIOSFODNN7EXAMPLE\x00\x01\x02")
    assert scan_path(tmp_path) == []


def test_scan_path_skips_oversized_files(tmp_path):
    big = tmp_path / "big.txt"
    big.write_text("AKIAIOSFODNN7EXAMPLE\n" + "x" * 2_000_000)
    assert scan_path(tmp_path) == []


def test_scan_path_output_is_sorted(tmp_path):
    (tmp_path / "b.py").write_text("AWS=AKIAIOSFODNN7EXAMPLE\n")
    (tmp_path / "a.py").write_text("AWS=AKIAIOSFODNN7EXAMPLE\n")
    findings = scan_path(tmp_path)
    paths = [str(f.path) for f in findings]
    assert paths == sorted(paths)


def test_scan_path_accepts_a_single_file(tmp_path):
    leak = tmp_path / "leak.py"
    leak.write_text("AWS=AKIAIOSFODNN7EXAMPLE\n")
    findings = scan_path(leak)  # a file path, not a directory
    assert len(findings) == 1
    assert findings[0].rule == "aws-access-key-id"


def test_scan_path_empty_dir_finds_nothing(tmp_path):
    assert scan_path(tmp_path) == []


def test_dedupe_keeps_highest_confidence(tmp_path):
    # This token matches the github-token regex AND looks high-entropy, so both
    # detectors fire on the same text. It should be reported once, as HIGH.
    token = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (tmp_path / "f.py").write_text(f"TOKEN = '{token}'\n")
    matches = [f for f in scan_path(tmp_path) if f.match == token]
    assert len(matches) == 1
    assert matches[0].rule == "github-token"
    assert matches[0].confidence is Confidence.HIGH
