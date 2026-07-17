"""Security-group ingress exposure scanner.

Flags ingress rules reachable from the whole internet (``0.0.0.0/0`` or ``::/0``),
escalating severity when the open port is a well-known admin or database port,
or when the rule opens every port.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import boto3

from ..models import Finding, Severity

# Ports that should essentially never be world-open. Anything here open to
# 0.0.0.0/0 is treated as HIGH; "all ports" open is CRITICAL.
SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    21: "FTP",
    3389: "RDP",
    3306: "MySQL/MariaDB",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
    5601: "Kibana",
    1433: "MSSQL",
    2375: "Docker API (plain)",
    2376: "Docker API (TLS)",
    11211: "Memcached",
    2379: "etcd",
    9000: "Portainer/MinIO",
    8500: "Consul",
}

# Ports where world-open is common and usually intended; report as INFO only.
PUBLIC_OK_PORTS = frozenset({80, 443})

OPEN_V4 = "0.0.0.0/0"
OPEN_V6 = "::/0"


def _port_range(perm: dict) -> tuple[int | None, int | None, str]:
    proto = str(perm.get("IpProtocol", "-1"))
    if proto == "-1":
        return None, None, "all"
    return perm.get("FromPort"), perm.get("ToPort"), proto


def _classify(from_port: int | None, to_port: int | None) -> tuple[Severity, str, str]:
    """Return (severity, rule_id, human port description) for a world-open rule."""
    if from_port is None or to_port is None:
        return Severity.CRITICAL, "SG_OPEN_ALL_PORTS", "all ports"

    span = to_port - from_port
    hit = [p for p in SENSITIVE_PORTS if from_port <= p <= to_port]
    if hit:
        names = ", ".join(f"{p}/{SENSITIVE_PORTS[p]}" for p in sorted(hit))
        return Severity.HIGH, "SG_OPEN_ADMIN_PORT", names
    if span >= 100:
        desc = f"{from_port}-{to_port}"
        return Severity.HIGH, "SG_OPEN_WIDE_RANGE", desc

    desc = f"{from_port}" if from_port == to_port else f"{from_port}-{to_port}"
    if from_port == to_port and from_port in PUBLIC_OK_PORTS:
        return Severity.INFO, "SG_OPEN_WEB_PORT", desc
    return Severity.MEDIUM, "SG_OPEN_INGRESS", desc


class SecurityGroupScanner:
    name = "security-groups"
    regional = True

    def scan(self, session: boto3.Session, region: str) -> Iterator[Finding]:
        ec2 = session.client("ec2", region_name=region)
        paginator = ec2.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for sg in page.get("SecurityGroups", []):
                yield from self._scan_group(sg, region)

    def _scan_group(self, sg: Any, region: str) -> Iterator[Finding]:
        gid = sg.get("GroupId", "?")
        gname = sg.get("GroupName", "?")
        for perm in sg.get("IpPermissions", []):
            from_port, to_port, proto = _port_range(perm)
            open_v4 = any(r.get("CidrIp") == OPEN_V4 for r in perm.get("IpRanges", []))
            open_v6 = any(r.get("CidrIpv6") == OPEN_V6 for r in perm.get("Ipv6Ranges", []))
            if not (open_v4 or open_v6):
                continue

            severity, rule_id, port_desc = _classify(from_port, to_port)
            cidrs = []
            if open_v4:
                cidrs.append(OPEN_V4)
            if open_v6:
                cidrs.append(OPEN_V6)
            proto_desc = "all protocols" if proto == "all" else proto.upper()
            yield Finding(
                rule_id=rule_id,
                severity=severity,
                service="ec2",
                resource=gid,
                region=region,
                title=f"Security group {gid} allows {port_desc} from {', '.join(cidrs)}",
                detail=(
                    f'Group "{gname}" ({gid}) has an ingress rule opening '
                    f"{port_desc} ({proto_desc}) to {', '.join(cidrs)}."
                ),
                remediation=(
                    "Restrict the ingress CIDR to known office/VPN ranges or a "
                    "bastion security group; never expose admin or database "
                    "ports to 0.0.0.0/0."
                ),
                metadata={
                    "group_name": gname,
                    "protocol": proto,
                    "from_port": "" if from_port is None else str(from_port),
                    "to_port": "" if to_port is None else str(to_port),
                    "cidrs": ",".join(cidrs),
                },
            )
