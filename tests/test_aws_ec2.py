"""Tests del check multi-región de puertos expuestos (SSH/RDP) en EC2."""

from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from moto import mock_aws

from cloudtriage.core.exceptions import AuthenticationError, ConfigurationError
from cloudtriage.cspm_auditor import (
    AWS_CLIENT_CONFIG,
    AWSSecurityAuditor,
    parse_regions,
    rule_exposes_port,
)


def sg(group_id: str, *rules: dict, name: str | None = None) -> dict:
    return {
        "GroupId": group_id,
        "GroupName": name or f"name-{group_id}",
        "IpPermissions": list(rules),
    }


def rule(from_port, to_port, protocol="tcp", ipv4=("0.0.0.0/0",), ipv6=()):
    return {
        "IpProtocol": protocol,
        "FromPort": from_port,
        "ToPort": to_port,
        "IpRanges": [{"CidrIp": cidr} for cidr in ipv4],
        "Ipv6Ranges": [{"CidrIpv6": cidr} for cidr in ipv6],
    }


def paginator(*pages):
    mock = MagicMock()
    mock.paginate.return_value = [{"SecurityGroups": list(page)} for page in pages]
    return mock


def client_error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, "Operation")


def setup_regions(fake_session, groups_by_region: dict) -> None:
    fake_session.client("ec2", "us-east-1").describe_regions.return_value = {
        "Regions": [{"RegionName": region} for region in groups_by_region]
    }
    for region, groups in groups_by_region.items():
        client = fake_session.client("ec2", region)
        if isinstance(groups, Exception):
            client.get_paginator.side_effect = groups
        else:
            client.get_paginator.return_value = paginator(groups)


# ---------------------------------------------------------------------------
# Detección de reglas
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ingress, port, expected",
    [
        (rule(22, 22), 22, True),
        (rule(20, 25), 22, True),
        (rule(3389, 3389), 3389, True),
        (rule(3380, 3399), 3389, True),
        (rule(22, 22, ipv4=(), ipv6=("::/0",)), 22, True),
        (rule(None, None, protocol="-1"), 22, True),
        (rule(None, None, protocol="-1"), 3389, True),
        (rule(22, 22, ipv4=("10.0.0.0/8",)), 22, False),
        (rule(80, 443), 22, False),
        (rule(22, 22), 3389, False),
        # ICMP: FromPort/ToPort son tipo/código, no puertos.
        (rule(-1, -1, protocol="icmp"), 22, False),
        (rule(0, 255, protocol="icmpv6", ipv6=("::/0",)), 22, False),
    ],
)
def test_rule_exposes_port(ingress, port, expected):
    assert rule_exposes_port(ingress, port) is expected


# ---------------------------------------------------------------------------
# --regions
# ---------------------------------------------------------------------------


def test_parse_regions_splits_strips_and_deduplicates():
    assert parse_regions(" eu-west-1, us-east-1,eu-west-1 ") == [
        "eu-west-1",
        "us-east-1",
    ]
    assert parse_regions("us-gov-west-1") == ["us-gov-west-1"]
    assert parse_regions(None) is None


@pytest.mark.parametrize("value", ["", " , ", "eu_west_1", "EU-WEST-1", "europe"])
def test_parse_regions_rejects_invalid_values(value):
    with pytest.raises(ConfigurationError):
        parse_regions(value)


# ---------------------------------------------------------------------------
# Multi-región
# ---------------------------------------------------------------------------


def test_audits_every_enabled_region(fake_session):
    setup_regions(
        fake_session,
        {
            "us-east-1": [],
            "eu-west-1": [sg("sg-1", rule(22, 22))],
            "ap-south-2": [sg("sg-1", rule(3389, 3389))],
        },
    )

    auditor = AWSSecurityAuditor(session=fake_session)
    findings = list(auditor.check_open_ports())

    assert auditor.regions == ["ap-south-2", "eu-west-1", "us-east-1"]
    assert {f.id for f in findings} == {
        "aws-open-ssh-eu-west-1-sg-1",
        "aws-open-rdp-ap-south-2-sg-1",
    }
    # Misma id de SG en dos regiones: ya no colisionan.
    assert len({f.id for f in findings}) == 2
    fake_session.client("ec2", "us-east-1").describe_regions.assert_called_once_with()


def test_finding_includes_region_in_id_and_resource(fake_session):
    setup_regions(
        fake_session, {"eu-west-1": [sg("sg-9", rule(22, 22), name="bastion")]}
    )

    [finding] = list(AWSSecurityAuditor(session=fake_session).check_open_ports())

    assert finding.id == "aws-open-ssh-eu-west-1-sg-9"
    assert finding.resource == "Security Group: bastion (sg-9) [eu-west-1]"
    assert finding.severity.value == "CRITICAL"
    assert finding.description == "Port 22 (SSH) is open to the whole Internet."


def test_detects_rdp_and_ssh_in_the_same_group(fake_session):
    setup_regions(fake_session, {"us-east-1": [sg("sg-1", rule(0, 65535))]})

    findings = list(AWSSecurityAuditor(session=fake_session).check_open_ports())

    assert sorted(f.id for f in findings) == [
        "aws-open-database-port-us-east-1-sg-1",
        "aws-open-rdp-us-east-1-sg-1",
        "aws-open-ssh-us-east-1-sg-1",
    ]
    rdp = next(f for f in findings if "rdp" in f.id)
    assert rdp.description == "Port 3389 (RDP) is open to the whole Internet."


@pytest.mark.parametrize(
    "port, label",
    [
        (3306, "MySQL/MariaDB"),
        (5432, "PostgreSQL"),
        (1433, "SQL Server"),
        (27017, "MongoDB"),
        (6379, "Redis"),
    ],
)
def test_database_port_open_to_internet_is_critical(fake_session, port, label):
    setup_regions(
        fake_session, {"eu-west-1": [sg("sg-7", rule(port, port), name="db")]}
    )

    [finding] = list(AWSSecurityAuditor(session=fake_session).check_open_ports())

    assert finding.id == "aws-open-database-port-eu-west-1-sg-7"
    assert finding.check_id == "open-database-port"
    assert finding.severity.value == "CRITICAL"
    assert finding.resource == "Security Group: db (sg-7) [eu-west-1]"
    assert finding.description == (
        f"Database port {port} ({label}) is open to the whole Internet."
    )


def test_several_database_ports_give_one_finding_per_group(fake_session):
    setup_regions(
        fake_session,
        {
            "eu-west-1": [
                sg(
                    "sg-7",
                    rule(5432, 5432),
                    rule(6379, 6379, ipv4=(), ipv6=("::/0",)),
                    rule(3306, 3306, ipv4=("10.0.0.0/8",)),
                )
            ]
        },
    )

    [finding] = list(AWSSecurityAuditor(session=fake_session).check_open_ports())

    assert finding.description == (
        "Database ports 5432 (PostgreSQL), 6379 (Redis) are open to the whole Internet."
    )


def test_database_port_open_to_a_private_network_is_not_reported(fake_session):
    setup_regions(
        fake_session,
        {"eu-west-1": [sg("sg-7", rule(3306, 3306, ipv4=("10.0.0.0/8", "203.0.113.4/32")))]},
    )

    assert list(AWSSecurityAuditor(session=fake_session).check_open_ports()) == []


def test_database_port_in_a_failing_region_is_a_partial_error(fake_session):
    setup_regions(
        fake_session,
        {
            "ap-south-2": client_error("UnauthorizedOperation"),
            "eu-west-1": [sg("sg-7", rule(27017, 27017))],
        },
    )

    auditor = AWSSecurityAuditor(session=fake_session)
    findings = list(auditor.run_check("open-ports", auditor.check_open_ports))

    assert [f.id for f in findings] == ["aws-open-database-port-eu-west-1-sg-7"]
    assert [e.resource for e in auditor.errors] == ["ap-south-2"]


def test_one_finding_per_group_and_port_even_with_several_rules(fake_session):
    setup_regions(
        fake_session,
        {
            "us-east-1": [
                sg(
                    "sg-1",
                    rule(22, 22),
                    rule(22, 22, ipv4=(), ipv6=("::/0",)),
                    rule(20, 30),
                )
            ]
        },
    )

    findings = list(AWSSecurityAuditor(session=fake_session).check_open_ports())

    assert [f.id for f in findings] == ["aws-open-ssh-us-east-1-sg-1"]


def test_paginates_security_groups(fake_session):
    setup_regions(fake_session, {"us-east-1": []})
    fake_session.client("ec2", "us-east-1").get_paginator.return_value = paginator(
        [sg("sg-a", rule(22, 22))], [sg("sg-b", rule(22, 22))]
    )

    findings = list(AWSSecurityAuditor(session=fake_session).check_open_ports())

    assert {f.id for f in findings} == {
        "aws-open-ssh-us-east-1-sg-a",
        "aws-open-ssh-us-east-1-sg-b",
    }


def test_regions_flag_limits_the_scan(fake_session):
    setup_regions(
        fake_session,
        {
            "us-east-1": [sg("sg-us", rule(22, 22))],
            "eu-west-1": [sg("sg-eu", rule(22, 22))],
            "ap-south-2": [sg("sg-ap", rule(22, 22))],
        },
    )

    auditor = AWSSecurityAuditor(session=fake_session, regions=["eu-west-1"])
    findings = list(auditor.check_open_ports())

    assert auditor.regions == ["eu-west-1"]
    assert [f.id for f in findings] == ["aws-open-ssh-eu-west-1-sg-eu"]
    fake_session.client("ec2", "ap-south-2").get_paginator.assert_not_called()


def test_regions_flag_rejects_regions_not_enabled(fake_session):
    setup_regions(fake_session, {"us-east-1": []})

    auditor = AWSSecurityAuditor(session=fake_session, regions=["me-central-1"])

    with pytest.raises(ConfigurationError, match="me-central-1"):
        list(auditor.audit())


def test_one_client_per_region_with_shared_config(fake_session):
    setup_regions(fake_session, {"us-east-1": [], "eu-west-1": []})
    calls = []
    original = fake_session.client

    def spy(service_name, region_name=None, config=None):
        calls.append((service_name, region_name, config))
        return original(service_name, region_name, config)

    fake_session.client = spy

    list(AWSSecurityAuditor(session=fake_session).check_open_ports())

    ec2_calls = [call for call in calls if call[0] == "ec2"]
    assert ec2_calls == [
        ("ec2", "us-east-1", AWS_CLIENT_CONFIG),
        ("ec2", "eu-west-1", AWS_CLIENT_CONFIG),
    ]


# ---------------------------------------------------------------------------
# Errores por región
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "error",
    [
        client_error("UnauthorizedOperation"),
        client_error("AuthFailure"),
        client_error("OptInRequired"),
        EndpointConnectionError(endpoint_url="https://ec2.ap-south-2.amazonaws.com"),
    ],
)
def test_failing_region_is_partial_error(fake_session, error):
    setup_regions(
        fake_session,
        {
            "ap-south-2": error,
            "eu-west-1": [sg("sg-1", rule(22, 22))],
        },
    )

    auditor = AWSSecurityAuditor(session=fake_session)
    findings = list(auditor.audit())

    assert [f.id for f in findings if f.service == "EC2"] == [
        "aws-open-ssh-eu-west-1-sg-1"
    ]
    region_errors = [e for e in auditor.errors if e.check == "open-ports"]
    assert [e.resource for e in region_errors] == ["ap-south-2"]
    assert "open-ports" not in auditor.checks_failed


def test_all_regions_failing_marks_the_check_failed(fake_session):
    setup_regions(
        fake_session,
        {
            "us-east-1": client_error("UnauthorizedOperation"),
            "eu-west-1": client_error("UnauthorizedOperation"),
        },
    )

    auditor = AWSSecurityAuditor(session=fake_session)
    assert [f for f in auditor.audit() if f.service == "EC2"] == []

    assert "open-ports" in auditor.checks_failed
    assert {e.resource for e in auditor.errors if e.check == "open-ports"} == {
        "us-east-1",
        "eu-west-1",
        "*",
    }


def test_expired_credentials_in_a_region_abort_the_audit(fake_session):
    setup_regions(fake_session, {"us-east-1": client_error("ExpiredToken")})

    with pytest.raises(AuthenticationError):
        list(AWSSecurityAuditor(session=fake_session).check_open_ports())


def test_describe_regions_denied_falls_back_to_default_region(fake_session):
    ec2 = fake_session.client("ec2", "us-east-1")
    ec2.describe_regions.side_effect = client_error("UnauthorizedOperation")
    ec2.get_paginator.return_value = paginator([sg("sg-1", rule(22, 22))])

    auditor = AWSSecurityAuditor(session=fake_session)
    findings = list(auditor.check_open_ports())

    assert auditor.regions == ["us-east-1"]
    assert [f.id for f in findings] == ["aws-open-ssh-us-east-1-sg-1"]
    assert [(e.check, e.resource) for e in auditor.errors] == [
        ("open-ports", "describe_regions")
    ]


def test_describe_regions_denied_uses_requested_regions(fake_session):
    ec2 = fake_session.client("ec2", "us-east-1")
    ec2.describe_regions.side_effect = client_error("UnauthorizedOperation")
    fake_session.client("ec2", "eu-west-1").get_paginator.return_value = paginator(
        []
    )

    auditor = AWSSecurityAuditor(session=fake_session, regions=["eu-west-1"])
    list(auditor.check_open_ports())

    assert auditor.regions == ["eu-west-1"]


def test_uses_aws_default_region_for_global_clients(fake_session, monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-1")

    AWSSecurityAuditor(session=fake_session)

    assert set(fake_session.clients) == {
        ("iam", "eu-west-1"),
        ("ec2", "eu-west-1"),
        ("s3", "eu-west-1"),
    }


# ---------------------------------------------------------------------------
# Integración con moto (sin llamadas reales a AWS)
# ---------------------------------------------------------------------------


def _open_group(region: str, name: str, port: int) -> str:
    ec2 = boto3.client("ec2", region_name=region)
    group_id = ec2.create_security_group(GroupName=name, Description=name)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": port,
                "ToPort": port,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    return group_id


@mock_aws
def test_moto_detects_open_ports_outside_the_default_region():
    ssh_group = _open_group("eu-west-1", "ssh-publico", 22)
    rdp_group = _open_group("ap-southeast-2", "rdp-publico", 3389)
    private = boto3.client("ec2", region_name="us-east-1")
    private_group = private.create_security_group(
        GroupName="privado", Description="privado"
    )["GroupId"]
    private.authorize_security_group_ingress(
        GroupId=private_group,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
            }
        ],
    )

    auditor = AWSSecurityAuditor(session=boto3.session.Session())
    findings = list(auditor.check_open_ports())

    assert "eu-west-1" in auditor.regions and "ap-southeast-2" in auditor.regions
    assert {f.id for f in findings} == {
        f"aws-open-ssh-eu-west-1-{ssh_group}",
        f"aws-open-rdp-ap-southeast-2-{rdp_group}",
    }
    assert auditor.errors == []
