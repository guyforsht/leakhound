"""Render findings (table or JSON) and decide the process exit code.

Two output paths share one rule: never print a live secret — both call
``Finding.redacted()``. The exit-code policy lives here as a pure function so it
can be unit-tested without rendering anything.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

from rich.console import Console
from rich.table import Table

from leakhound.models import Confidence, Finding

EXIT_OK = 0
EXIT_FINDINGS = 1


def compute_exit_code(findings: Sequence[Finding], *, strict: bool) -> int:
    """Two-tier policy: HIGH-confidence always fails; LOW fails only under --strict."""
    if strict and findings:
        return EXIT_FINDINGS
    if any(f.confidence is Confidence.HIGH for f in findings):
        return EXIT_FINDINGS
    return EXIT_OK


def _display_path(path: Path, root: Path) -> str:
    """Show paths relative to the scan root when possible, for readability."""
    if root.is_dir():
        try:
            return str(path.relative_to(root))
        except ValueError:
            return str(path)
    return str(path)


def findings_to_dicts(findings: Sequence[Finding], root: Path) -> list[dict]:
    """Serialize findings to plain dicts (used by the JSON output)."""
    return [
        {
            "path": _display_path(f.path, root),
            "line": f.line_number,
            "rule": f.rule,
            "confidence": f.confidence.value,
            "match": f.redacted(),  # never the raw secret
        }
        for f in findings
    ]


def render_json(findings: Sequence[Finding], root: Path) -> str:
    return json.dumps(findings_to_dicts(findings, root), indent=2)


def render_table(console: Console, findings: Sequence[Finding], root: Path) -> None:
    """Print a human-friendly table, or a friendly note when nothing is found."""
    if not findings:
        console.print("[bold green]✓ No secrets found.[/bold green]")
        return

    table = Table(title="leakhound — potential secrets")
    table.add_column("File", style="cyan", no_wrap=True)
    table.add_column("Line", justify="right")
    table.add_column("Rule")
    table.add_column("Confidence")
    table.add_column("Secret (redacted)")

    for f in findings:
        color = "red" if f.confidence is Confidence.HIGH else "yellow"
        table.add_row(
            _display_path(f.path, root),
            str(f.line_number),
            f.rule,
            f"[{color}]{f.confidence.value}[/{color}]",
            f.redacted(),
        )
    console.print(table)

    high = sum(1 for f in findings if f.confidence is Confidence.HIGH)
    low = len(findings) - high
    console.print(
        f"\nFound [bold]{len(findings)}[/bold] potential secret(s): "
        f"[red]{high} high[/red], [yellow]{low} low[/yellow]."
    )
