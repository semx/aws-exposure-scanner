"""IAM exposure scanner.

Flags console users without MFA, stale access keys, admin-equivalent access, and
customer-managed policies that grant ``Action:* Resource:*``.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterator

import boto3
from botocore.exceptions import ClientError

from ..models import Finding, Severity

ADMIN_POLICY_ARNS = frozenset(
    {
        "arn:aws:iam::aws:policy/AdministratorAccess",
        "arn:aws:iam::aws:policy/IAMFullAccess",
    }
)
STALE_KEY_DAYS = 90


def key_age_days(created: dt.datetime, now: dt.datetime | None = None) -> int:
    """Age of an access key in whole days. Pure helper so it is trivially testable."""
    now = now or dt.datetime.now(dt.UTC)
    if created.tzinfo is None:
        created = created.replace(tzinfo=dt.UTC)
    return (now - created).days


def _as_list(v: object) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _statement_is_wildcard(stmt: dict) -> bool:
    if stmt.get("Effect") != "Allow":
        return False
    actions = _as_list(stmt.get("Action"))
    resources = _as_list(stmt.get("Resource"))
    return "*" in actions and "*" in resources


class IamScanner:
    name = "iam"
    regional = False

    def __init__(self, stale_key_days: int = STALE_KEY_DAYS) -> None:
        self.stale_key_days = stale_key_days

    def scan(self, session: boto3.Session, region: str) -> Iterator[Finding]:
        iam = session.client("iam")
        yield from self._users(iam)
        yield from self._managed_policies(iam)

    def _users(self, iam) -> Iterator[Finding]:
        for page in iam.get_paginator("list_users").paginate():
            for user in page.get("Users", []):
                name = user["UserName"]
                yield from self._user_mfa(iam, name)
                yield from self._user_keys(iam, name)
                yield from self._user_admin(iam, name)

    def _user_mfa(self, iam, name: str) -> Iterator[Finding]:
        try:
            iam.get_login_profile(UserName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                return  # No console password -> MFA not applicable.
            raise
        devices = iam.list_mfa_devices(UserName=name).get("MFADevices", [])
        if not devices:
            yield Finding(
                rule_id="IAM_USER_NO_MFA",
                severity=Severity.HIGH,
                service="iam",
                resource=name,
                region="global",
                title=f"IAM user {name} has console access without MFA",
                detail="User has a login profile (console password) but no MFA device.",
                remediation="Require MFA for all console users; attach an enforcing policy or SCP.",
            )

    def _user_keys(self, iam, name: str) -> Iterator[Finding]:
        for meta in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
            age = key_age_days(meta["CreateDate"])
            if age >= self.stale_key_days:
                yield Finding(
                    rule_id="IAM_STALE_ACCESS_KEY",
                    severity=Severity.MEDIUM,
                    service="iam",
                    resource=f"{name}/{meta['AccessKeyId']}",
                    region="global",
                    title=f"IAM access key for {name} is {age} days old",
                    detail=f"Access key {meta['AccessKeyId']} was created {age} days ago (>= {self.stale_key_days}).",
                    remediation="Rotate the access key and remove unused keys.",
                    metadata={"age_days": str(age), "status": meta.get("Status", "")},
                )

    def _user_admin(self, iam, name: str) -> Iterator[Finding]:
        attached = iam.list_attached_user_policies(UserName=name).get("AttachedPolicies", [])
        for pol in attached:
            if pol.get("PolicyArn") in ADMIN_POLICY_ARNS:
                yield Finding(
                    rule_id="IAM_ADMIN_USER",
                    severity=Severity.HIGH,
                    service="iam",
                    resource=name,
                    region="global",
                    title=f"IAM user {name} has admin-equivalent access",
                    detail=f"User has {pol['PolicyName']} attached directly.",
                    remediation="Grant least-privilege permissions via groups/roles, not admin policies on users.",
                    metadata={"policy": pol.get("PolicyName", "")},
                )

    def _managed_policies(self, iam) -> Iterator[Finding]:
        paginator = iam.get_paginator("list_policies")
        for page in paginator.paginate(Scope="Local", OnlyAttached=False):
            for pol in page.get("Policies", []):
                if self._policy_has_wildcard(iam, pol):
                    yield Finding(
                        rule_id="IAM_WILDCARD_POLICY",
                        severity=Severity.HIGH,
                        service="iam",
                        resource=pol["PolicyName"],
                        region="global",
                        title=f"IAM policy {pol['PolicyName']} allows Action:* on Resource:*",
                        detail="Customer-managed policy grants full wildcard access.",
                        remediation="Scope actions and resources to the minimum required.",
                        metadata={"arn": pol.get("Arn", "")},
                    )

    def _policy_has_wildcard(self, iam, pol: dict) -> bool:
        try:
            doc = iam.get_policy_version(
                PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"]
            )["PolicyVersion"]["Document"]
        except (ClientError, KeyError):
            return False
        statements = doc.get("Statement", []) if isinstance(doc, dict) else []
        statements = statements if isinstance(statements, list) else [statements]
        return any(_statement_is_wildcard(s) for s in statements)
