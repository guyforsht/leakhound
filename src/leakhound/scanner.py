"""Walk a path and run every detector over each text line.

This is the orchestration layer: it decides *which* files are worth scanning
(skip noise dirs, binaries, huge files) and feeds every line to every detector.
The detectors stay ignorant of the filesystem; the scanner stays ignorant of how
detection works. That separation keeps each piece small and independently testable.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from leakhound.detectors import entropy, regex_rules
from leakhound.models import Confidence, Finding

# A "detector" is any function with this shape. Both of ours match it, so the
# scanner can call them interchangeably and new detectors are trivial to add.
ScanLine = Callable[[Path, int, str], Iterator[Finding]]

DEFAULT_DETECTORS: tuple[ScanLine, ...] = (regex_rules.scan_line, entropy.scan_line)

# Directories we never descend into — noise, build output, or other tools' caches.
_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".idea",
    ".vscode",
}

# Skip files larger than this. Secrets live in config/source files, not big
# blobs, and scanning megabytes of data would just be slow.
_MAX_FILE_BYTES = 1_000_000  # 1 MB


def iter_files(root: Path) -> Iterator[Path]:
    """Yield scannable files under *root* (a single file yields just itself)."""
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        # Mutating dirnames in place prunes the walk: os.walk won't recurse into
        # directories we remove here. Sorting makes traversal order deterministic.
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for name in sorted(filenames):
            yield Path(dirpath) / name


def _read_text(path: Path) -> str | None:
    """Return the file's text, or None if it's too big, binary, or unreadable."""
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data:  # a NUL byte almost always means a binary file
        return None
    # errors="replace" so one odd byte can't crash a scan of mostly-text files.
    return data.decode("utf-8", errors="replace")


def scan_path(root: Path, detectors: Iterable[ScanLine] = DEFAULT_DETECTORS) -> list[Finding]:
    """Scan *root*, returning findings de-duplicated and sorted for stable output."""
    raw: list[Finding] = []
    for path in iter_files(root):
        text = _read_text(path)
        if text is None:
            continue
        for line_number, line in enumerate(text.splitlines(), start=1):
            for detector in detectors:
                raw.extend(detector(path, line_number, line))
    findings = _dedupe(raw)
    findings.sort(key=lambda f: (str(f.path), f.line_number, f.rule))
    return findings


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Collapse identical hits, keeping the highest-confidence one.

    The same text on the same line can trip more than one detector — e.g. a real
    GitHub token matches the ``github-token`` regex *and* looks high-entropy. We
    keep the more trustworthy finding (HIGH beats LOW) so each secret is reported
    exactly once.
    """
    best: dict[tuple[str, int, str], Finding] = {}
    for f in findings:
        key = (str(f.path), f.line_number, f.match)
        current = best.get(key)
        if current is None or (
            current.confidence is Confidence.LOW and f.confidence is Confidence.HIGH
        ):
            best[key] = f
    return list(best.values())
