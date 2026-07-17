import json

from aws_exposure_scanner.models import Finding, Severity
from aws_exposure_scanner.report import summarize, to_json, to_sarif


def _finding(rule="SG_OPEN_ADMIN_PORT", sev=Severity.HIGH):
    return Finding(
        rule_id=rule, severity=sev, service="ec2", resource="sg-123", region="us-east-1",
        title="t", detail="d", remediation="fix it", metadata={"k": "v"},
    )


def test_to_json_roundtrip():
    data = json.loads(to_json([_finding()]))
    assert data[0]["rule_id"] == "SG_OPEN_ADMIN_PORT"
    assert data[0]["severity"] == "HIGH"
    assert data[0]["metadata"]["k"] == "v"


def test_sarif_structure_and_levels():
    doc = json.loads(to_sarif([_finding(sev=Severity.CRITICAL), _finding("S3_NO_VERSIONING", Severity.LOW)]))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "aws-exposure-scanner"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {"SG_OPEN_ADMIN_PORT", "S3_NO_VERSIONING"} == rule_ids
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels["SG_OPEN_ADMIN_PORT"] == "error"
    assert levels["S3_NO_VERSIONING"] == "note"


def test_summarize_counts():
    counts = summarize([_finding(), _finding(sev=Severity.LOW)])
    assert counts[Severity.HIGH] == 1
    assert counts[Severity.LOW] == 1
    assert counts[Severity.CRITICAL] == 0
