"""Core data models shared across scanners."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Severity(enum.IntEnum):
    """Ordered so that comparisons and sorting put the worst findings first."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name

    @classmethod
    def from_name(cls, name: str) -> Severity:
        try:
            return cls[name.strip().upper()]
        except KeyError as exc:  # pragma: no cover - defensive
            raise ValueError(f"unknown severity: {name!r}") from exc


@dataclass(frozen=True, slots=True)
class Finding:
    """A single exposure detected in an account.

    ``rule_id`` is stable and machine-readable (used as the SARIF rule id), while
    ``title``/``detail`` are human-facing. ``resource`` identifies the offending
    object (ARN, bucket name, security-group id, ...).
    """

    rule_id: str
    severity: Severity
    service: str
    resource: str
    region: str
    title: str
    detail: str
    remediation: str
    metadata: dict[str, str] = field(default_factory=dict)

    def sort_key(self) -> tuple[int, str, str, str]:
        # Worst severity first, then a stable ordering for deterministic output.
        return (-int(self.severity), self.service, self.resource, self.rule_id)
