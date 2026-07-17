import datetime as dt
import json

from aws_exposure_scanner.models import Severity
from aws_exposure_scanner.scanners.iam import IamScanner, key_age_days


def _scan(aws, **kw):
    return list(IamScanner(**kw).scan(aws, "global"))


def test_key_age_days_pure():
    now = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
    created = dt.datetime(2025, 10, 3, tzinfo=dt.UTC)
    assert key_age_days(created, now) == 90


def test_console_user_without_mfa_is_high(aws):
    iam = aws.client("iam")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Sup3r$ecret!")
    findings = [f for f in _scan(aws) if f.rule_id == "IAM_USER_NO_MFA"]
    assert findings and findings[0].severity == Severity.HIGH


def test_admin_user_is_flagged():
    # moto in this version won't attach AWS-managed policies, so exercise the
    # detection method directly with a stub client returning the admin ARN.
    class StubIam:
        def list_attached_user_policies(self, UserName):
            return {
                "AttachedPolicies": [
                    {
                        "PolicyName": "AdministratorAccess",
                        "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
                    }
                ]
            }

    findings = list(IamScanner()._user_admin(StubIam(), "root-ish"))
    assert findings and findings[0].rule_id == "IAM_ADMIN_USER"
    assert findings[0].severity == Severity.HIGH


def test_wildcard_managed_policy_is_flagged(aws):
    iam = aws.client("iam")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
    iam.create_policy(PolicyName="godmode", PolicyDocument=json.dumps(doc))
    findings = [f for f in _scan(aws) if f.rule_id == "IAM_WILDCARD_POLICY"]
    assert findings and findings[0].severity == Severity.HIGH


def test_scoped_policy_is_not_flagged(aws):
    iam = aws.client("iam")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}],
    }
    iam.create_policy(PolicyName="scoped", PolicyDocument=json.dumps(doc))
    assert [f for f in _scan(aws) if f.rule_id == "IAM_WILDCARD_POLICY"] == []
