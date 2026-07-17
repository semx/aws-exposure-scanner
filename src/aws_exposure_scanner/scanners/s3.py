"""S3 bucket exposure scanner.

Checks each bucket for public access (ACL grants, missing Public Access Block,
wildcard bucket policy), missing default encryption, and disabled versioning.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import boto3
from botocore.exceptions import ClientError

from ..models import Finding, Severity

PUBLIC_ACL_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "everyone",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "any AWS account",
}


def _bucket_region(client: Any, bucket: str) -> str:
    try:
        loc = client.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    except ClientError:
        return "us-east-1"
    # The us-east-1 region is reported as None for historical reasons.
    return loc or "us-east-1"


class S3Scanner:
    name = "s3"
    regional = False

    def scan(self, session: boto3.Session, region: str) -> Iterator[Finding]:
        client = session.client("s3")
        for bucket in client.list_buckets().get("Buckets", []):
            name = bucket["Name"]
            breg = _bucket_region(client, name)
            yield from self._public_access_block(client, name, breg)
            yield from self._acl(client, name, breg)
            yield from self._policy(client, name, breg)
            yield from self._encryption(client, name, breg)
            yield from self._versioning(client, name, breg)

    def _public_access_block(self, client, bucket: str, region: str) -> Iterator[Finding]:
        try:
            cfg = client.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                cfg = {}
            else:
                return
        keys = (
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        )
        missing = [k for k in keys if not cfg.get(k, False)]
        if missing:
            yield Finding(
                rule_id="S3_NO_PUBLIC_ACCESS_BLOCK",
                severity=Severity.MEDIUM,
                service="s3",
                resource=bucket,
                region=region,
                title=f"S3 bucket {bucket} has incomplete Public Access Block",
                detail=f"Public Access Block flags not enabled: {', '.join(missing)}.",
                remediation="Enable all four Block Public Access settings on the bucket (or account-wide).",
                metadata={"missing": ",".join(missing)},
            )

    def _acl(self, client, bucket: str, region: str) -> Iterator[Finding]:
        try:
            acl = client.get_bucket_acl(Bucket=bucket)
        except ClientError:
            return
        for grant in acl.get("Grants", []):
            uri = grant.get("Grantee", {}).get("URI")
            if uri in PUBLIC_ACL_URIS:
                who = PUBLIC_ACL_URIS[uri]
                perm = grant.get("Permission", "?")
                yield Finding(
                    rule_id="S3_PUBLIC_ACL",
                    severity=Severity.HIGH,
                    service="s3",
                    resource=bucket,
                    region=region,
                    title=f"S3 bucket {bucket} grants {perm} to {who} via ACL",
                    detail=f'ACL grants "{perm}" to {who} ({uri}).',
                    remediation="Remove the public ACL grant and enable Block Public Access.",
                    metadata={"permission": perm, "grantee": uri},
                )

    def _policy(self, client, bucket: str, region: str) -> Iterator[Finding]:
        try:
            raw = client.get_bucket_policy(Bucket=bucket)["Policy"]
        except ClientError:
            return
        try:
            policy = json.loads(raw)
        except json.JSONDecodeError:
            return
        for stmt in _statements(policy):
            if stmt.get("Effect") != "Allow":
                continue
            if _is_public_principal(stmt.get("Principal")) and not stmt.get("Condition"):
                yield Finding(
                    rule_id="S3_PUBLIC_POLICY",
                    severity=Severity.HIGH,
                    service="s3",
                    resource=bucket,
                    region=region,
                    title=f"S3 bucket {bucket} policy allows public access",
                    detail='Bucket policy has an Allow statement with Principal "*" and no Condition.',
                    remediation="Scope the principal, add conditions, or remove the public statement.",
                    metadata={"sid": str(stmt.get("Sid", ""))},
                )

    def _encryption(self, client, bucket: str, region: str) -> Iterator[Finding]:
        try:
            client.get_bucket_encryption(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                yield Finding(
                    rule_id="S3_NO_ENCRYPTION",
                    severity=Severity.LOW,
                    service="s3",
                    resource=bucket,
                    region=region,
                    title=f"S3 bucket {bucket} has no default encryption",
                    detail="No default server-side encryption configuration is set.",
                    remediation="Enable default SSE-S3 or SSE-KMS encryption on the bucket.",
                )

    def _versioning(self, client, bucket: str, region: str) -> Iterator[Finding]:
        try:
            ver = client.get_bucket_versioning(Bucket=bucket)
        except ClientError:
            return
        if ver.get("Status") != "Enabled":
            yield Finding(
                rule_id="S3_NO_VERSIONING",
                severity=Severity.LOW,
                service="s3",
                resource=bucket,
                region=region,
                title=f"S3 bucket {bucket} does not have versioning enabled",
                detail="Object versioning is not enabled; deletions/overwrites are unrecoverable.",
                remediation="Enable versioning (and ideally MFA delete) for recoverability.",
            )


def _statements(policy: dict) -> list[dict]:
    stmt = policy.get("Statement", [])
    return stmt if isinstance(stmt, list) else [stmt]


def _is_public_principal(principal: object) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        if aws == "*":
            return True
        if isinstance(aws, list) and "*" in aws:
            return True
    return False
