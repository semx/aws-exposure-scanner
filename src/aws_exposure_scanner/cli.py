"""Command-line interface for aws-exposure-scanner."""

from __future__ import annotations

import sys
from enum import StrEnum
from pathlib import Path

import boto3
import typer
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from rich.console import Console

from . import __version__, report
from .models import Finding, Severity
from .scanners import select

app = typer.Typer(
    add_completion=False,
    help="Scan an AWS account for common security exposures (SG/S3/IAM).",
    no_args_is_help=True,
)
err_console = Console(stderr=True)


class OutputFormat(StrEnum):
    table = "table"
    json = "json"
    sarif = "sarif"


@app.callback()
def _root() -> None:
    """Scan an AWS account for common security exposures (SG/S3/IAM)."""


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"aws-exposure-scanner {__version__}")
        raise typer.Exit()


@app.command()
def scan(
    profile: str | None = typer.Option(None, help="AWS profile (from ~/.aws/config)."),
    regions: list[str] = typer.Option(
        [], "--region", "-r", help="Region(s) for regional scanners. Repeatable. Default: session region."
    ),
    only: list[str] = typer.Option([], help="Only run these scanners (security-groups, s3, iam)."),
    skip: list[str] = typer.Option([], help="Skip these scanners."),
    output: OutputFormat = typer.Option(OutputFormat.table, "--output", "-o", help="Output format."),
    out_file: Path | None = typer.Option(None, "--out-file", help="Write output to a file instead of stdout."),
    min_severity: str = typer.Option("INFO", help="Drop findings below this severity."),
    fail_on: str = typer.Option(
        "HIGH", help="Exit non-zero if any finding at/above this severity is found (NONE to disable)."
    ),
    _version: bool = typer.Option(
        None, "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
    ),
) -> None:
    """Run the selected scanners and report findings."""
    try:
        threshold = Severity.from_name(min_severity)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from exc

    try:
        scanners = select(only or None, skip or None)
    except ValueError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from exc

    session = boto3.Session(profile_name=profile)
    scan_regions = regions or [session.region_name or "us-east-1"]

    findings: list[Finding] = []
    try:
        for scanner in scanners:
            targets = scan_regions if scanner.regional else [scan_regions[0]]
            seen_global = False
            for region in targets:
                if not scanner.regional and seen_global:
                    break
                seen_global = True
                for finding in scanner.scan(session, region):
                    if finding.severity >= threshold:
                        findings.append(finding)
    except NoCredentialsError:
        err_console.print("[red]No AWS credentials found. Set a profile or environment credentials.[/red]")
        raise typer.Exit(2) from None
    except (ClientError, BotoCoreError) as exc:
        err_console.print(f"[red]AWS error: {exc}[/red]")
        raise typer.Exit(2) from exc

    findings.sort(key=Finding.sort_key)
    _emit(findings, output, out_file)

    if fail_on.upper() != "NONE":
        fail_threshold = Severity.from_name(fail_on)
        if any(f.severity >= fail_threshold for f in findings):
            raise typer.Exit(1)


def _emit(findings: list[Finding], output: OutputFormat, out_file: Path | None) -> None:
    if output is OutputFormat.table:
        console = Console(file=out_file.open("w") if out_file else None)
        report.render_table(findings, console=console)
        return

    text = report.to_json(findings) if output is OutputFormat.json else report.to_sarif(findings)
    if out_file:
        out_file.write_text(text + "\n")
    else:
        sys.stdout.write(text + "\n")


def main() -> None:
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
