import json

from aws_exposure_scanner.models import Severity
from aws_exposure_scanner.scanners.s3 import S3Scanner


def _scan(aws):
    return list(S3Scanner().scan(aws, "us-east-1"))


def test_public_acl_is_high(aws):
    s3 = aws.client("s3")
    s3.create_bucket(Bucket="public-bucket")
    s3.put_bucket_acl(Bucket="public-bucket", ACL="public-read")
    findings = [f for f in _scan(aws) if f.rule_id == "S3_PUBLIC_ACL"]
    assert findings and findings[0].severity == Severity.HIGH


def test_public_policy_is_detected(aws):
    s3 = aws.client("s3")
    s3.create_bucket(Bucket="policy-bucket")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "PublicRead", "Effect": "Allow", "Principal": "*",
            "Action": "s3:GetObject", "Resource": "arn:aws:s3:::policy-bucket/*",
        }],
    }
    s3.put_bucket_policy(Bucket="policy-bucket", Policy=json.dumps(policy))
    assert any(f.rule_id == "S3_PUBLIC_POLICY" for f in _scan(aws))


def test_missing_encryption_and_versioning(aws):
    s3 = aws.client("s3")
    s3.create_bucket(Bucket="bare-bucket")
    rules = {f.rule_id for f in _scan(aws)}
    assert "S3_NO_ENCRYPTION" in rules
    assert "S3_NO_VERSIONING" in rules
    assert "S3_NO_PUBLIC_ACCESS_BLOCK" in rules


def test_hardened_bucket_has_no_public_findings(aws):
    s3 = aws.client("s3")
    s3.create_bucket(Bucket="hardened-bucket")
    s3.put_public_access_block(
        Bucket="hardened-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_versioning(Bucket="hardened-bucket", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket="hardened-bucket",
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    rules = {f.rule_id for f in _scan(aws)}
    assert "S3_PUBLIC_ACL" not in rules
    assert "S3_NO_PUBLIC_ACCESS_BLOCK" not in rules
    assert "S3_NO_ENCRYPTION" not in rules
    assert "S3_NO_VERSIONING" not in rules
