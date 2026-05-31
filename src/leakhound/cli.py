"""Command-line interface for leakhound.

This module is intentionally *thin*: it parses arguments, calls the scanner, and
hands the results to the report layer. Keeping the CLI small means the real work
lives in plain functions (scanner / report) that are easy to unit-test.
"""

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from leakhound.report import compute_exit_code, render_json, render_table
from leakhound.scanner import scan_path

# A single command -> Typer collapses it to the top level, so the tool is invoked
# as `leakhound <path>`. The command docstring becomes the top-level --help text.
app = typer.Typer(add_completion=False)


@app.command(
    epilog="Exit codes: 0 = clean  ·  1 = secret(s) found  ·  2 = bad usage/path.",
)
def main(
    path: Annotated[
        Path,
        typer.Argument(
            exists=True,
            file_okay=True,
            dir_okay=True,
            readable=True,
            help="File or directory to scan.",
        ),
    ] = Path("."),
    output_json: Annotated[
        bool,
        typer.Option("--json", help="Print findings as JSON instead of a table."),
    ] = False,
    strict: Annotated[
        bool,
        typer.Option(
            "--strict",
            help="Also fail (exit 1) on low-confidence entropy findings.",
        ),
    ] = False,
) -> None:
    """Scan a directory for accidentally committed secrets and API keys.

    Known key formats (regex) are high-confidence and always cause a non-zero
    exit, so the tool fails CI. High-entropy hits are low-confidence warnings and
    only fail CI when --strict is given. With no PATH, the current dir is scanned.
    """
    findings = scan_path(path)
    if output_json:
        typer.echo(render_json(findings, path))
    else:
        render_table(Console(), findings, path)
    # typer.Exit sets the process exit code — this is what makes us CI-friendly.
    raise typer.Exit(code=compute_exit_code(findings, strict=strict))


if __name__ == "__main__":
    app()
