"""Core data types shared across leakhound.

A :class:`Finding` is the single unit of output — "we think there's a secret
here." Every stage of the pipeline (detectors -> scanner -> report) speaks in
Findings, so defining this small type first gives every later piece a clear
contract to fill.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path

# Reveal this many characters at each end of a redacted secret. Showing a few
# edge characters helps a human *locate* the value, but we only do it when the
# secret is long enough that the hidden middle is still the bulk of it.
_REVEAL = 4
_MIN_LEN_TO_REVEAL = 12


class Confidence(str, Enum):
    """How much we trust a finding — this drives the CI exit-code policy.

    HIGH = a known-format regex match (almost certainly a real key) -> fails CI.
    LOW  = an entropy heuristic hit (could be a secret, could be a hash/UUID)
           -> reported as a warning, only fails CI under --strict.

    Subclassing ``str`` makes the value JSON-serializable and comparable to
    plain strings, which keeps the --json report simple.
    """

    HIGH = "high"
    LOW = "low"


@dataclass(frozen=True)
class Finding:
    """One suspected secret found in a file.

    Frozen (immutable) so a Finding is hashable — handy for de-duplicating and
    for storing in sets. ``line_number`` is 1-based to match editors and grep.
    """

    path: Path
    line_number: int
    rule: str  # which detector fired, e.g. "aws-access-key-id" / "high-entropy-string"
    match: str  # the raw candidate secret — redact before showing it to anyone
    # Defaults to HIGH so a plain regex Finding is high-confidence; entropy passes LOW.
    confidence: Confidence = Confidence.HIGH

    def redacted(self) -> str:
        """Return ``match`` with its middle masked, e.g. ``AKIA******MPLE``.

        Reports call this instead of touching ``match`` directly, so "never
        print a live secret" is enforced in exactly one place.
        """
        if len(self.match) < _MIN_LEN_TO_REVEAL:
            # Too short to reveal edges without basically showing the whole thing.
            return "*" * len(self.match)
        # Fixed-width mask (not len-based) so we don't leak the secret's length.
        return f"{self.match[:_REVEAL]}{'*' * 6}{self.match[-_REVEAL:]}"
