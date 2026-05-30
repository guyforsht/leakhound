"""Core data types shared across leakhound.

A :class:`Finding` is the single unit of output — "we think there's a secret
here." Every stage of the pipeline (detectors -> scanner -> report) speaks in
Findings, so defining this small type first gives every later piece a clear
contract to fill.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

# Reveal this many characters at each end of a redacted secret. Showing a few
# edge characters helps a human *locate* the value, but we only do it when the
# secret is long enough that the hidden middle is still the bulk of it.
_REVEAL = 4
_MIN_LEN_TO_REVEAL = 12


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
