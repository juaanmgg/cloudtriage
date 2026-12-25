"""Tests de public-snapshots (EBS, RDS, Aurora) y rds-public."""

from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudtriage.core.exceptions import AuthenticationError
from cloudtriage.cspm_auditor import AWSSecurityAuditor, snapshot_is_public


def client_error(code):
    return ClientError({"Error": {"Code": code, "Message": code}}, "Operation")


def paginators(client, pages_by_operation):
    """get_paginator(op).paginate(**kw) -> pages_by_operation[op] (list of pages)."""

    def get_paginator(operation):
        value = pages_by_operation.get(operation, [])
        paginator = MagicMock()
        if isinstance(value, Exception):
            paginator.paginate.side_effect = value
        else:
            paginator.paginate.return_value = value
        return paginator

    client.get_paginator.side_effect = get_paginator


def setup(fake_session, regions=("eu-west-1",)):
    fake_session.client("ec2", "us-east-1").describe_regions.return_value = {
        "Regions": [{"RegionName": region} for region in regions]
    }
    return AWSSecurityAuditor(session=fake_session)


def restore(*values, cluster=False):
    key = "DBClusterSnapshotAttributes" if cluster else "DBSnapshotAttributes"
    return {key: [{"AttributeName": "restore", "AttributeValues": list(values)}]}


# ---------------------------------------------------------------------------
# Snapshots
# ---------------------------------------------------------------------------


def test_public_ebs_snapshot_is_critical(fake_session):
    auditor = setup(fake_session)
    ec2 = fake_session.client("ec2", "eu-west-1")
    paginators(
        ec2,
        {"describe_snapshots": [{"Snapshots": [{"SnapshotId": "snap-1"}]}, {"Snapshots": [{"SnapshotId": "snap-2"}]}]},
    )

    findings = list(auditor.check_public_snapshots())

    assert [(f.id, f.severity.value) for f in findings] == [
        ("aws-ebs-snapshot-public-eu-west-1-snap-1", "CRITICAL"),
        ("aws-ebs-snapshot-public-eu-west-1-snap-2", "CRITICAL"),
    ]
    assert findings[0].resource == "EBS snapshot: snap-1 [eu-west-1]"


def test_ebs_query_only_asks_for_own_public_snapshots(fake_session):
    auditor = setup(fake_session)
    ec2 = fake_session.client("ec2", "eu-west-1")
    paginator = MagicMock()
    paginator.paginate.return_value = []
    ec2.get_paginator.return_value = paginator

    list(auditor.check_public_snapshots())

    paginator.paginate.assert_called_once_with(
        OwnerIds=["self"], RestorableByUserIds=["all"]
    )


def test_public_rds_and_aurora_snapshots_are_critical(fake_session):
    auditor = setup(fake_session)
    rds = fake_session.client("rds", "eu-west-1")
    paginators(
        rds,
        {
            "describe_db_snapshots": [
                {"DBSnapshots": [{"DBSnapshotIdentifier": "publico"}, {"DBSnapshotIdentifier": "compartido"}]}
            ],
            "describe_db_cluster_snapshots": [
                {"DBClusterSnapshots": [{"DBClusterSnapshotIdentifier": "aurora-publico"}]}
            ],
        },
    )
    rds.describe_db_snapshot_attributes.side_effect = lambda DBSnapshotIdentifier: {
        "DBSnapshotAttributesResult": restore("all")
        if DBSnapshotIdentifier == "publico"
        else restore("111122223333")
    }
    rds.describe_db_cluster_snapshot_attributes.return_value = {
        "DBClusterSnapshotAttributesResult": restore("all", cluster=True)
    }

    findings = list(auditor.check_public_snapshots())

    assert [(f.id, f.check_id, f.service) for f in findings] == [
        ("aws-rds-snapshot-public-eu-west-1-publico", "rds-snapshot-public", "RDS"),
        ("aws-rds-snapshot-public-eu-west-1-aurora-publico", "rds-snapshot-public", "RDS"),
    ]
    assert findings[1].resource == "Aurora cluster snapshot: aurora-publico [eu-west-1]"


@pytest.mark.parametrize(
    "attributes, expected",
    [
        (restore("all"), True),
        (restore("all", cluster=True), True),
        (restore("111122223333"), False),
        (restore(), False),
        ({}, False),
        ({"DBSnapshotAttributes": [{"AttributeName": "other", "AttributeValues": ["all"]}]}, False),
    ],
)
def test_snapshot_is_public(attributes, expected):
    assert snapshot_is_public(attributes) is expected


def test_unreadable_snapshot_attributes_are_a_partial_error(fake_session):
    auditor = setup(fake_session)
    rds = fake_session.client("rds", "eu-west-1")
    paginators(
        rds,
        {"describe_db_snapshots": [{"DBSnapshots": [{"DBSnapshotIdentifier": "a"}, {"DBSnapshotIdentifier": "b"}]}]},
    )
    rds.describe_db_snapshot_attributes.side_effect = lambda DBSnapshotIdentifier: (
        (_ for _ in ()).throw(client_error("AccessDenied"))
        if DBSnapshotIdentifier == "a"
        else {"DBSnapshotAttributesResult": restore("all")}
    )

    findings = list(auditor.run_check("public-snapshots", auditor.check_public_snapshots))

    assert [f.id for f in findings] == ["aws-rds-snapshot-public-eu-west-1-b"]
    assert [(e.check, e.resource) for e in auditor.errors] == [
        ("public-snapshots", "eu-west-1/a")
    ]


def test_ebs_denied_everywhere_still_audits_rds(fake_session):
    auditor = setup(fake_session)
    paginators(fake_session.client("ec2", "eu-west-1"), {"describe_snapshots": client_error("UnauthorizedOperation")})
    rds = fake_session.client("rds", "eu-west-1")
    paginators(rds, {"describe_db_snapshots": [{"DBSnapshots": [{"DBSnapshotIdentifier": "p"}]}]})
    rds.describe_db_snapshot_attributes.return_value = {"DBSnapshotAttributesResult": restore("all")}

    findings = list(auditor.run_check("public-snapshots", auditor.check_public_snapshots))

    assert [f.id for f in findings] == ["aws-rds-snapshot-public-eu-west-1-p"]
    assert [e.resource for e in auditor.errors] == ["eu-west-1"]
    assert auditor.checks_failed == []


def test_both_services_denied_fails_the_check(fake_session):
    auditor = setup(fake_session)
    denied = client_error("AccessDenied")
    paginators(fake_session.client("ec2", "eu-west-1"), {"describe_snapshots": denied})
    fake_session.client("rds", "eu-west-1").get_paginator.side_effect = denied

    assert list(auditor.run_check("public-snapshots", auditor.check_public_snapshots)) == []
    assert auditor.checks_failed == ["public-snapshots"]


def test_snapshots_in_several_regions(fake_session):
    auditor = setup(fake_session, regions=("eu-west-1", "us-east-1"))
    for region in ("eu-west-1", "us-east-1"):
        paginators(
            fake_session.client("ec2", region),
            {"describe_snapshots": [{"Snapshots": [{"SnapshotId": "snap-x"}]}]},
        )

    findings = list(auditor.check_public_snapshots())

    assert {f.id for f in findings} == {
        "aws-ebs-snapshot-public-eu-west-1-snap-x",
        "aws-ebs-snapshot-public-us-east-1-snap-x",
    }


def test_expired_credentials_abort(fake_session):
    auditor = setup(fake_session)
    paginators(fake_session.client("ec2", "eu-west-1"), {"describe_snapshots": client_error("ExpiredToken")})

    with pytest.raises(AuthenticationError):
        list(auditor.run_check("public-snapshots", auditor.check_public_snapshots))


# ---------------------------------------------------------------------------
# rds-public
# ---------------------------------------------------------------------------


def instance(identifier, public=True, groups=("sg-db",), port=5432):
    return {
        "DBInstanceIdentifier": identifier,
        "PubliclyAccessible": public,
        "Endpoint": {"Address": f"{identifier}.example", "Port": port},
        "VpcSecurityGroups": [{"VpcSecurityGroupId": g, "Status": "active"} for g in groups],
    }


def world_rule(port):
    return {
        "IpProtocol": "tcp",
        "FromPort": port,
        "ToPort": port,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }


def setup_rds(fake_session, instances, groups=()):
    auditor = setup(fake_session)
    paginators(fake_session.client("rds", "eu-west-1"), {"describe_db_instances": [{"DBInstances": list(instances)}]})
    fake_session.client("ec2", "eu-west-1").describe_security_groups.return_value = {
        "SecurityGroups": list(groups)
    }
    return auditor


def test_public_instance_with_open_security_group_is_critical(fake_session):
    auditor = setup_rds(
        fake_session,
        [instance("prod-db")],
        groups=[{"GroupId": "sg-db", "IpPermissions": [world_rule(5432)]}],
    )

    [finding] = list(auditor.check_rds_public())

    assert finding.id == "aws-rds-public-eu-west-1-prod-db"
    assert finding.severity.value == "CRITICAL"
    assert finding.resource == "RDS instance: prod-db [eu-west-1]"
    assert "opens port 5432 to the whole Internet" in finding.description
    fake_session.client("ec2", "eu-west-1").describe_security_groups.assert_called_once_with(
        GroupIds=["sg-db"]
    )


def test_public_instance_behind_closed_security_group_is_high(fake_session):
    auditor = setup_rds(
        fake_session,
        [instance("prod-db")],
        groups=[{"GroupId": "sg-db", "IpPermissions": [world_rule(22)]}],
    )

    [finding] = list(auditor.check_rds_public())

    assert finding.severity.value == "HIGH"
    assert "one rule change away" in finding.description


def test_private_instance_is_not_reported(fake_session):
    auditor = setup_rds(fake_session, [instance("interna", public=False)])

    assert list(auditor.check_rds_public()) == []
    fake_session.client("ec2", "eu-west-1").describe_security_groups.assert_not_called()


def test_public_instance_without_groups_is_high(fake_session):
    auditor = setup_rds(fake_session, [instance("sin-grupos", groups=())])

    [finding] = list(auditor.check_rds_public())

    assert finding.severity.value == "HIGH"


def test_unreadable_security_groups_still_report_high(fake_session):
    auditor = setup_rds(fake_session, [instance("prod-db")])
    fake_session.client("ec2", "eu-west-1").describe_security_groups.side_effect = client_error(
        "UnauthorizedOperation"
    )

    findings = list(auditor.run_check("rds-public", auditor.check_rds_public))

    assert [(f.id, f.severity.value) for f in findings] == [
        ("aws-rds-public-eu-west-1-prod-db", "HIGH")
    ]
    assert [e.resource for e in auditor.errors] == ["eu-west-1/prod-db"]
    # No se afirma nada sobre unos grupos que no se han podido leer.
    assert "could not be checked" in findings[0].description
    assert "do not open" not in findings[0].description


def test_unknown_port_does_not_claim_the_port_is_closed(fake_session):
    """Una instancia que se está creando todavía no tiene Endpoint."""
    creating = instance("prod-db")
    creating.pop("Endpoint", None)
    creating.pop("DbInstancePort", None)
    auditor = setup_rds(fake_session, [creating])

    [finding] = list(auditor.check_rds_public())

    assert finding.severity.value == "HIGH"
    assert "could not be checked" in finding.description


def test_rds_denied_in_every_region_fails_the_check(fake_session):
    auditor = setup(fake_session)
    paginators(fake_session.client("rds", "eu-west-1"), {"describe_db_instances": client_error("AccessDenied")})

    assert list(auditor.run_check("rds-public", auditor.check_rds_public)) == []
    assert auditor.checks_failed == ["rds-public"]


@mock_aws
def test_moto_public_rds_instance_with_open_group():
    """Con el SDK real (moto): describe_db_instances y describe_security_groups."""
    ec2 = boto3.client("ec2", region_name="eu-west-1")
    group = ec2.create_security_group(GroupName="db", Description="db")["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=group, IpPermissions=[world_rule(5432)]
    )
    rds = boto3.client("rds", region_name="eu-west-1")
    for name, public in (("publica", True), ("privada", False)):
        rds.create_db_instance(
            DBInstanceIdentifier=name,
            DBInstanceClass="db.t4g.micro",
            Engine="postgres",
            MasterUsername="admin",
            MasterUserPassword="Contrasena-1",
            AllocatedStorage=20,
            PubliclyAccessible=public,
            VpcSecurityGroupIds=[group],
        )

    auditor = AWSSecurityAuditor(session=boto3.session.Session(), regions=["eu-west-1"])
    findings = list(auditor.run_check("rds-public", auditor.check_rds_public))

    assert [(f.id, f.severity.value) for f in findings] == [
        ("aws-rds-public-eu-west-1-publica", "CRITICAL")
    ]
    assert auditor.errors == []
