"""Command-line interface for leakhound.

This module is intentionally *thin*: its only job is to parse arguments and hand
off to the scanning logic (added in a later phase). Keeping the CLI layer small
means the real work stays in plain functions that are easy to unit-test without
spawning a subprocess or simulating a terminal.
"""

from pathlib import Path
from typing import Annotated

import typer

# A Typer "app" is the object pip exposes as the `leakhound` command (see the
# [project.scripts] entry in pyproject.toml). Because we register a *single*
# command, Typer collapses it to the top level, so the tool is invoked as
# `leakhound <path>` (no subcommand). The command's docstring below becomes the
# top-level --help text.
app = typer.Typer(
    add_completion=False,  # hide shell-completion flags to keep --help uncluttered
)


@app.command()
def main(
    # `Annotated[type, typer.Argument(...)]` is Typer's modern style: the type hint
    # (`Path`) drives parsing/validation, and the `typer.Argument` adds CLI metadata.
    path: Annotated[
        Path,
        typer.Argument(
            exists=True,  # Typer rejects a path that doesn't exist, before our code runs
            file_okay=True,
            dir_okay=True,
            readable=True,
            help="File or directory to scan.",
        ),
    ] = Path("."),
) -> None:
    """Scan a directory for accidentally committed secrets and API keys.

    Phase 1 skeleton: this only confirms the CLI is wired up correctly. The real
    detection engine arrives in Phase 2. With no PATH given, the current
    directory is scanned.
    """
    typer.secho(f"leakhound would scan: {path.resolve()}", fg=typer.colors.CYAN)
    typer.echo("Detection engine not implemented yet — coming in Phase 2.")


if __name__ == "__main__":
    # Lets you also run the CLI directly with `python -m leakhound.cli` during dev.
    app()
