"""Rendering of findings: human table, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from rich.console import Console
from rich.table import Table

from .models import Finding, Severity

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

# SARIF only defines error/warning/note/none.
_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_table(findings: Sequence[Finding], console: Console | None = None) -> None:
    console = console or Console()
    if not findings:
        console.print("[green]No exposures found.[/green]")
        return

    table = Table(title="AWS exposure findings", show_lines=False, header_style="bold")
    table.add_column("Severity")
    table.add_column("Service")
    table.add_column("Region")
    table.add_column("Resource", overflow="fold")
    table.add_column("Rule")
    table.add_column("Finding", overflow="fold")

    for f in findings:
        style = SEVERITY_STYLE[f.severity]
        table.add_row(
            f"[{style}]{f.severity}[/{style}]",
            f.service,
            f.region,
            f.resource,
            f.rule_id,
            f.title,
        )
    console.print(table)

    counts = summarize(findings)
    parts = [f"{counts[s]} {s}" for s in sorted(counts, reverse=True) if counts[s]]
    console.print("\n[bold]Summary:[/bold] " + ", ".join(parts))


def summarize(findings: Sequence[Finding]) -> dict[Severity, int]:
    counts = dict.fromkeys(Severity, 0)
    for f in findings:
        counts[f.severity] += 1
    return counts


def to_json(findings: Sequence[Finding]) -> str:
    payload = [
        {
            "rule_id": f.rule_id,
            "severity": str(f.severity),
            "service": f.service,
            "resource": f.resource,
            "region": f.region,
            "title": f.title,
            "detail": f.detail,
            "remediation": f.remediation,
            "metadata": f.metadata,
        }
        for f in findings
    ]
    return json.dumps(payload, indent=2, sort_keys=False)


def to_sarif(findings: Sequence[Finding], tool_version: str = "0.1.0") -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        rules.setdefault(
            f.rule_id,
            {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.rule_id.replace("_", " ").title()},
                "fullDescription": {"text": f.remediation},
                "defaultConfiguration": {"level": _SARIF_LEVEL[f.severity]},
                "properties": {"security-severity": _security_severity(f.severity)},
            },
        )
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.title}. {f.detail} Remediation: {f.remediation}"},
                "properties": {
                    "service": f.service,
                    "region": f.region,
                    "severity": str(f.severity),
                    **f.metadata,
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"aws://{f.service}/{f.resource}"}
                        }
                    }
                ],
            }
        )

    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "aws-exposure-scanner",
                        "informationUri": "https://github.com/semx/aws-exposure-scanner",
                        "version": tool_version,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def _security_severity(sev: Severity) -> str:
    # GitHub code scanning uses a 0.0-10.0 numeric band.
    return {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "8.0",
        Severity.MEDIUM: "5.5",
        Severity.LOW: "3.0",
        Severity.INFO: "1.0",
    }[sev]
