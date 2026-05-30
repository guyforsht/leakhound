"""Detectors: small modules that each turn one line of text into Findings.

Every detector exposes the same callable shape::

    scan_line(path: Path, line_number: int, line: str) -> Iterator[Finding]

so the scanner can treat them uniformly and new detectors are easy to add.
"""
