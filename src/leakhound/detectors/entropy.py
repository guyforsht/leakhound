"""Entropy-based detection of unknown, random-looking secrets.

Some secrets match no known format (see ``regex_rules``) but still *look* random.
Shannon entropy measures that randomness: we extract long base64/hex runs and
flag the ones whose entropy crosses a threshold.

These findings are deliberately **LOW confidence**: high-entropy strings include
real secrets but also hashes, UUIDs and git SHAs. The CI policy treats them as
warnings — they don't fail the build unless ``--strict`` is passed.

The constants below are the "strict" preset chosen in Phase 2: a longer minimum
length and higher thresholds than common defaults, trading some recall for far
fewer false positives.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

from leakhound.models import Confidence, Finding

_MIN_LENGTH = 24
_BASE64_THRESHOLD = 4.5  # out of a ~6.0 max for a 64-symbol alphabet
_HEX_THRESHOLD = 3.5  # out of a 4.0 max for a 16-symbol alphabet

# Match base64-ish / hex-ish runs of any length; we filter by _MIN_LENGTH below.
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/=_-]+")
_HEX_RUN = re.compile(r"[0-9a-fA-F]+")


def shannon_entropy(text: str) -> float:
    """Return the Shannon entropy of *text* in bits per character.

    0.0 for empty or single-symbol input; rises toward log2(alphabet size) as
    the characters get more varied and evenly distributed.
    """
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def scan_line(path: Path, line_number: int, line: str) -> Iterator[Finding]:
    """Yield a LOW-confidence Finding for each high-entropy run on this line."""
    seen: set[str] = set()
    # Hex first (lower threshold / smaller alphabet); base64 catches the rest.
    for pattern, threshold in ((_HEX_RUN, _HEX_THRESHOLD), (_BASE64_RUN, _BASE64_THRESHOLD)):
        for match in pattern.finditer(line):
            token = match.group(0)
            if len(token) < _MIN_LENGTH:  # too short to be a meaningful secret
                continue
            if token in seen:  # don't report the same run twice (hex ⊂ base64 alphabet)
                continue
            if shannon_entropy(token) >= threshold:
                seen.add(token)
                yield Finding(
                    path=path,
                    line_number=line_number,
                    rule="high-entropy-string",
                    match=token,
                    confidence=Confidence.LOW,
                )
