"""Scanner registry.

Each scanner is a callable that takes a boto3 ``Session`` and a region, and
yields :class:`~aws_exposure_scanner.models.Finding` objects. Keeping them behind
a small registry lets the CLI enable/disable services with ``--only``/``--skip``
without importing anything conditionally.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Protocol

import boto3

from ..models import Finding
from . import iam, s3, security_groups


class Scanner(Protocol):
    name: str
    # Whether the scanner is region-scoped (EC2) or global (S3, IAM).
    regional: bool

    def scan(self, session: boto3.Session, region: str) -> Iterator[Finding]: ...


ALL_SCANNERS: dict[str, Scanner] = {
    security_groups.SecurityGroupScanner.name: security_groups.SecurityGroupScanner(),
    s3.S3Scanner.name: s3.S3Scanner(),
    iam.IamScanner.name: iam.IamScanner(),
}


def select(only: Iterable[str] | None, skip: Iterable[str] | None) -> list[Scanner]:
    names = set(ALL_SCANNERS)
    if only:
        only_set = set(only)
        unknown = only_set - names
        if unknown:
            raise ValueError(f"unknown scanner(s): {', '.join(sorted(unknown))}")
        names &= only_set
    if skip:
        names -= set(skip)
    return [ALL_SCANNERS[n] for n in sorted(names)]
