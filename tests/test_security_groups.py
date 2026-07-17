from aws_exposure_scanner.models import Severity
from aws_exposure_scanner.scanners.security_groups import SecurityGroupScanner


def _make_sg(aws, permissions):
    ec2 = aws.client("ec2", region_name="us-east-1")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="t", Description="t", VpcId=vpc)["GroupId"]
    if permissions:
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=permissions)
    return sg


def _scan(aws):
    return list(SecurityGroupScanner().scan(aws, "us-east-1"))


def test_ssh_open_to_world_is_high(aws):
    _make_sg(aws, [{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }])
    findings = [f for f in _scan(aws) if f.rule_id == "SG_OPEN_ADMIN_PORT"]
    assert findings and findings[0].severity == Severity.HIGH
    assert "22/SSH" in findings[0].detail


def test_all_ports_open_is_critical(aws):
    _make_sg(aws, [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    findings = [f for f in _scan(aws) if f.rule_id == "SG_OPEN_ALL_PORTS"]
    assert findings and findings[0].severity == Severity.CRITICAL


def test_https_open_is_info(aws):
    _make_sg(aws, [{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }])
    findings = [f for f in _scan(aws) if f.service == "ec2" and f.resource != "?"]
    web = [f for f in findings if f.rule_id == "SG_OPEN_WEB_PORT"]
    assert web and web[0].severity == Severity.INFO


def test_restricted_cidr_is_not_flagged(aws):
    _make_sg(aws, [{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
    }])
    assert [f for f in _scan(aws) if f.rule_id.startswith("SG_OPEN")] == []


def test_ipv6_open_is_detected(aws):
    _make_sg(aws, [{
        "IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306,
        "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
    }])
    findings = [f for f in _scan(aws) if f.rule_id == "SG_OPEN_ADMIN_PORT"]
    assert findings and "::/0" in findings[0].detail
