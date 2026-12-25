"""Tests del check de acceso público de S3 (matriz de severidad sin falsos positivos)."""

import json
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudtriage.core.exceptions import AuthenticationError
from cloudtriage.cspm_auditor import (
    AWSSecurityAuditor,
    bucket_region_from_location,
    effective_public_access_block,
    is_fully_blocked,
)

ACCOUNT_ID = "123456789012"
FULL = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
NONE = dict.fromkeys(FULL, False)


def client_error(code: str, operation: str = "Operation") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


def setup_s3(fake_session, account_block=None, buckets=()):
    """Configure STS, S3 Control and S3 doubles.

    ``buckets``: list of dicts with name, region, block (dict | None | Exception),
    public (bool | None | Exception) and acl (list of (group, permission) | Exception).
    """
    fake_session.client("sts", "us-east-1").get_caller_identity.return_value = {
        "Account": ACCOUNT_ID
    }
    s3control = fake_session.client("s3control", "us-east-1")
    if isinstance(account_block, Exception):
        s3control.get_public_access_block.side_effect = account_block
    elif account_block is None:
        s3control.get_public_access_block.side_effect = client_error(
            "NoSuchPublicAccessBlockConfiguration"
        )
    else:
        s3control.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": account_block
        }

    global_s3 = fake_session.client("s3", "us-east-1")
    page = {
        "Buckets": [
            {"Name": b["name"], "BucketRegion": b["region"]}
            if b.get("region")
            else {"Name": b["name"]}
            for b in buckets
        ]
    }
    paginator = MagicMock()
    paginator.paginate.return_value = [page]
    global_s3.get_paginator.return_value = paginator

    by_region: dict[str, list[dict]] = {}
    for bucket in buckets:
        by_region.setdefault(bucket.get("region") or "us-east-1", []).append(bucket)

    for region, region_buckets in by_region.items():
        client = fake_session.client("s3", region)
        blocks = {b["name"]: b.get("block") for b in region_buckets}
        policies = {b["name"]: b.get("public") for b in region_buckets}

        def get_block(Bucket, _blocks=blocks):
            value = _blocks[Bucket]
            if isinstance(value, Exception):
                raise value
            if value is None:
                raise client_error("NoSuchPublicAccessBlockConfiguration")
            return {"PublicAccessBlockConfiguration": value}

        def get_policy_status(Bucket, _policies=policies):
            value = _policies[Bucket]
            if isinstance(value, Exception):
                raise value
            if value is None:
                raise client_error("NoSuchBucketPolicy")
            return {"PolicyStatus": {"IsPublic": value}}

        acls = {b["name"]: b.get("acl", ()) for b in region_buckets}

        def get_acl(Bucket, _acls=acls):
            value = _acls[Bucket]
            if isinstance(value, Exception):
                raise value
            return {
                "Grants": [
                    {
                        "Grantee": {"Type": "CanonicalUser", "ID": "owner"},
                        "Permission": "FULL_CONTROL",
                    },
                    *(
                        {
                            "Grantee": {
                                "Type": "Group",
                                "URI": f"http://acs.amazonaws.com/groups/{group}",
                            },
                            "Permission": permission,
                        }
                        for group, permission in value
                    ),
                ]
            }

        client.get_bucket_acl.side_effect = get_acl
        client.get_public_access_block.side_effect = get_block
        client.get_bucket_policy_status.side_effect = get_policy_status
    return global_s3


def run(fake_session):
    auditor = AWSSecurityAuditor(session=fake_session)
    return auditor, list(auditor.check_public_s3_buckets())


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------


def test_effective_block_combines_account_and_bucket_per_option():
    account = {"BlockPublicAcls": True, "IgnorePublicAcls": True}
    bucket = {"BlockPublicPolicy": True, "RestrictPublicBuckets": True}

    assert is_fully_blocked(effective_public_access_block(account, bucket))
    assert not is_fully_blocked(effective_public_access_block(account, {}))
    assert not is_fully_blocked({})


@pytest.mark.parametrize(
    "location, region",
    [(None, "us-east-1"), ("", "us-east-1"), ("EU", "eu-west-1"), ("ap-south-1", "ap-south-1")],
)
def test_bucket_region_from_location(location, region):
    assert bucket_region_from_location(location) == region


# ---------------------------------------------------------------------------
# Matriz de severidad
# ---------------------------------------------------------------------------


def test_account_pab_complete_produces_no_findings_and_skips_buckets(fake_session):
    global_s3 = setup_s3(
        fake_session, account_block=FULL, buckets=[{"name": "b", "region": "us-east-1"}]
    )

    auditor, findings = run(fake_session)

    assert findings == []
    assert auditor.errors == []
    global_s3.get_paginator.assert_not_called()
    fake_session.client(
        "s3control", "us-east-1"
    ).get_public_access_block.assert_called_once_with(AccountId=ACCOUNT_ID)


def test_public_policy_is_critical(fake_session):
    setup_s3(
        fake_session,
        buckets=[{"name": "web", "region": "eu-west-1", "block": None, "public": True}],
    )

    _, [finding] = run(fake_session)

    assert finding.severity.value == "CRITICAL"
    assert finding.id == "aws-s3-public-policy-web"
    assert finding.resource == "S3 bucket: web [eu-west-1]"


@pytest.mark.parametrize("public", [False, None])  # None = NoSuchBucketPolicy
def test_not_blocked_but_not_public_is_medium(fake_session, public):
    setup_s3(
        fake_session,
        buckets=[{"name": "b", "region": "us-east-1", "block": None, "public": public}],
    )

    _, [finding] = run(fake_session)

    assert finding.severity.value == "MEDIUM"
    assert finding.id == "aws-s3-public-access-block-b"
    assert "does not block public access" in finding.description


def test_bucket_pab_complete_produces_no_finding(fake_session):
    setup_s3(
        fake_session,
        buckets=[{"name": "b", "region": "us-east-1", "block": FULL, "public": True}],
    )

    _, findings = run(fake_session)

    assert findings == []
    fake_session.client("s3", "us-east-1").get_bucket_policy_status.assert_not_called()


def test_partial_bucket_pab_completed_by_account_pab(fake_session):
    setup_s3(
        fake_session,
        account_block={**NONE, "BlockPublicAcls": True, "IgnorePublicAcls": True},
        buckets=[
            {
                "name": "b",
                "region": "us-east-1",
                "block": {**NONE, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                "public": None,
            }
        ],
    )

    _, findings = run(fake_session)

    assert findings == []


def test_partial_pab_without_public_policy_is_medium(fake_session):
    setup_s3(
        fake_session,
        account_block={**NONE, "BlockPublicAcls": True},
        buckets=[
            {"name": "b", "region": "us-east-1", "block": {**NONE}, "public": False}
        ],
    )

    _, [finding] = run(fake_session)

    assert finding.severity.value == "MEDIUM"


@pytest.mark.parametrize("level", ["account", "bucket"])
def test_public_policy_with_restrict_public_buckets_is_not_critical(fake_session, level):
    """RestrictPublicBuckets (de la cuenta o del bucket) limita la política pública."""
    restrict = {**NONE, "RestrictPublicBuckets": True}
    setup_s3(
        fake_session,
        account_block=restrict if level == "account" else None,
        buckets=[
            {
                "name": "web",
                "region": "us-east-1",
                "block": restrict if level == "bucket" else None,
                "public": True,
            }
        ],
    )

    _, [finding] = run(fake_session)

    assert finding.severity.value == "MEDIUM"
    assert finding.id == "aws-s3-public-access-block-web"
    assert "Its policy is public" in finding.description


# ---------------------------------------------------------------------------
# Regiones de los buckets
# ---------------------------------------------------------------------------


def test_uses_a_client_in_the_bucket_region(fake_session):
    setup_s3(
        fake_session,
        buckets=[
            {"name": "eu", "region": "eu-west-1", "block": None, "public": None},
            {"name": "ap", "region": "ap-southeast-2", "block": FULL},
        ],
    )

    run(fake_session)

    eu = fake_session.client("s3", "eu-west-1")
    ap = fake_session.client("s3", "ap-southeast-2")
    eu.get_public_access_block.assert_called_once_with(Bucket="eu")
    eu.get_bucket_policy_status.assert_called_once_with(Bucket="eu")
    ap.get_public_access_block.assert_called_once_with(Bucket="ap")
    fake_session.client("s3", "us-east-1").get_public_access_block.assert_not_called()


def test_falls_back_to_get_bucket_location(fake_session):
    global_s3 = setup_s3(
        fake_session,
        buckets=[{"name": "legacy", "region": "eu-west-1", "block": None, "public": None}],
    )
    # ListBuckets sin BucketRegion (respuesta antigua / no paginada).
    global_s3.get_paginator.return_value.paginate.return_value = [
        {"Buckets": [{"Name": "legacy"}]}
    ]
    global_s3.get_bucket_location.return_value = {"LocationConstraint": "EU"}

    _, [finding] = run(fake_session)

    global_s3.get_bucket_location.assert_called_once_with(Bucket="legacy")
    assert finding.resource == "S3 bucket: legacy [eu-west-1]"


# ---------------------------------------------------------------------------
# ACL del bucket
# ---------------------------------------------------------------------------

ALL_USERS = "global/AllUsers"
AUTHENTICATED = "global/AuthenticatedUsers"


@pytest.mark.parametrize(
    ("acl", "text"),
    [
        ([(ALL_USERS, "READ")], "anyone on the internet (READ)"),
        ([(AUTHENTICATED, "WRITE")], "anyone with an AWS account (WRITE)"),
        (
            [(ALL_USERS, "WRITE"), (ALL_USERS, "READ"), (AUTHENTICATED, "READ_ACP")],
            "anyone on the internet (READ, WRITE) and anyone with an AWS account (READ_ACP)",
        ),
    ],
)
def test_public_acl_is_critical(fake_session, acl, text):
    setup_s3(fake_session, buckets=[{"name": "web", "region": "eu-west-1", "acl": acl}])

    auditor, [finding] = run(fake_session)

    assert finding.id == "aws-s3-public-acl-web"
    assert finding.check_id == "s3-public-acl"
    assert finding.severity.value == "CRITICAL"
    assert finding.resource == "S3 bucket: web [eu-west-1]"
    assert text in finding.description
    assert auditor.errors == []


def test_log_delivery_group_is_not_public(fake_session):
    acl = [("s3/LogDelivery", "WRITE")]
    setup_s3(fake_session, buckets=[{"name": "logs", "region": "eu-west-1", "acl": acl}])

    _, [finding] = run(fake_session)

    assert finding.id == "aws-s3-public-access-block-logs"


@pytest.mark.parametrize("level", ["account", "bucket"])
def test_ignore_public_acls_cancels_a_public_acl(fake_session, level):
    ignore = {**NONE, "IgnorePublicAcls": True}
    setup_s3(
        fake_session,
        account_block=ignore if level == "account" else None,
        buckets=[
            {
                "name": "web",
                "region": "eu-west-1",
                "block": ignore if level == "bucket" else None,
                "acl": [(ALL_USERS, "READ")],
            }
        ],
    )

    _, [finding] = run(fake_session)

    assert finding.id == "aws-s3-public-access-block-web"
    assert finding.severity.value == "MEDIUM"


def test_block_public_acls_alone_does_not_cancel_an_existing_acl(fake_session):
    """BlockPublicAcls solo rechaza ACL nuevas; las que ya existen siguen valiendo."""
    block = {**FULL, "IgnorePublicAcls": False}
    setup_s3(
        fake_session,
        buckets=[
            {"name": "web", "region": "eu-west-1", "block": block, "acl": [(ALL_USERS, "READ")]}
        ],
    )

    _, [finding] = run(fake_session)

    assert finding.id == "aws-s3-public-acl-web"


def test_public_policy_and_public_acl_are_two_findings(fake_session):
    setup_s3(
        fake_session,
        buckets=[
            {"name": "web", "region": "eu-west-1", "public": True, "acl": [(ALL_USERS, "READ")]}
        ],
    )

    _, findings = run(fake_session)

    assert [f.id for f in findings] == ["aws-s3-public-policy-web", "aws-s3-public-acl-web"]


def test_unreadable_acl_is_a_partial_error_and_keeps_the_medium(fake_session):
    setup_s3(
        fake_session,
        buckets=[{"name": "web", "region": "eu-west-1", "acl": client_error("AccessDenied")}],
    )

    auditor, [finding] = run(fake_session)

    assert finding.id == "aws-s3-public-access-block-web"
    assert "ACL could not be read" in finding.description
    assert [(e.check, e.resource) for e in auditor.errors] == [("public-s3", "web (ACL)")]


@pytest.mark.parametrize("exposure", [{"acl": [(ALL_USERS, "READ")]}, {"public": True}])
def test_critical_says_when_the_account_block_is_unknown(fake_session, exposure):
    """Si no se puede leer el ajuste de cuenta, no se afirma que el bucket está expuesto."""
    bucket = {"name": "web", "region": "eu-west-1", **exposure}
    setup_s3(fake_session, account_block=client_error("AccessDenied"), buckets=[bucket])

    auditor, [finding] = run(fake_session)

    assert finding.severity.value == "CRITICAL"
    assert "account's Block Public Access could not be read" in finding.description
    assert [e.resource for e in auditor.errors] == [f"account/{ACCOUNT_ID}"]


def test_public_acl_also_mentions_a_public_policy_held_back(fake_session):
    bucket = {
        "name": "web",
        "region": "eu-west-1",
        "block": {**NONE, "RestrictPublicBuckets": True},
        "public": True,
        "acl": [(ALL_USERS, "READ")],
    }
    setup_s3(fake_session, buckets=[bucket])

    _, [finding] = run(fake_session)

    assert finding.id == "aws-s3-public-acl-web"
    assert "RestrictPublicBuckets blocks access today" in finding.description


def test_unreadable_policy_does_not_hide_a_public_acl(fake_session):
    setup_s3(
        fake_session,
        buckets=[
            {
                "name": "web",
                "region": "eu-west-1",
                "public": client_error("AccessDenied"),
                "acl": [(ALL_USERS, "READ")],
            }
        ],
    )

    auditor, [finding] = run(fake_session)

    assert finding.id == "aws-s3-public-acl-web"
    assert [e.resource for e in auditor.errors] == ["web"]


def test_expired_token_reading_the_acl_aborts(fake_session):
    setup_s3(
        fake_session,
        buckets=[{"name": "web", "region": "eu-west-1", "acl": client_error("ExpiredToken")}],
    )

    with pytest.raises(AuthenticationError):
        run(fake_session)


@mock_aws
@pytest.mark.parametrize("acl", ["public-read", "public-read-write", "authenticated-read"])
def test_moto_canned_public_acls(acl):
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="acl-publica", ObjectOwnership="ObjectWriter")
    s3.put_public_access_block(Bucket="acl-publica", PublicAccessBlockConfiguration=NONE)
    s3.put_bucket_acl(Bucket="acl-publica", ACL=acl)

    auditor = AWSSecurityAuditor(session=boto3.session.Session())

    assert [f.id for f in auditor.check_public_s3_buckets()] == ["aws-s3-public-acl-acl-publica"]
    assert auditor.errors == []


# ---------------------------------------------------------------------------
# Errores parciales
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("where", ["block", "public"])
def test_bucket_access_denied_is_partial_error(fake_session, where):
    denied = client_error("AccessDenied")
    bad = {"name": "denegado", "region": "us-east-1", "block": None, "public": None}
    bad[where] = denied
    setup_s3(
        fake_session,
        buckets=[bad, {"name": "ok", "region": "us-east-1", "block": None, "public": True}],
    )

    auditor, findings = run(fake_session)

    assert [f.id for f in findings] == ["aws-s3-public-policy-ok"]
    assert [(e.check, e.resource) for e in auditor.errors] == [("public-s3", "denegado")]
    assert "AccessDenied" in auditor.errors[0].message


def test_some_buckets_failing_does_not_fail_the_check(fake_session):
    setup_s3(
        fake_session,
        buckets=[
            {"name": "a", "region": "us-east-1", "block": client_error("AccessDenied")},
            {"name": "b", "region": "us-east-1", "block": None, "public": False},
        ],
    )

    auditor = AWSSecurityAuditor(session=fake_session)
    findings = list(auditor.run_check("public-s3", auditor.check_public_s3_buckets))

    assert [f.id for f in findings] == ["aws-s3-public-access-block-b"]
    assert auditor.checks_failed == []
    assert [e.resource for e in auditor.errors] == ["a"]


def test_every_bucket_failing_fails_the_check(fake_session):
    denied = client_error("AccessDenied")
    setup_s3(
        fake_session,
        buckets=[
            {"name": "a", "region": "us-east-1", "block": denied},
            {"name": "b", "region": "us-east-1", "block": denied},
        ],
    )

    auditor = AWSSecurityAuditor(session=fake_session)
    findings = list(auditor.run_check("public-s3", auditor.check_public_s3_buckets))

    assert findings == []
    assert auditor.checks_failed == ["public-s3"]
    # Los buckets se auditan en paralelo: el orden de sus errores no es fijo.
    assert sorted(e.resource for e in auditor.errors) == ["*", "a", "b"]


def test_no_buckets_is_not_a_failure(fake_session):
    setup_s3(fake_session, buckets=[])

    auditor = AWSSecurityAuditor(session=fake_session)

    assert list(auditor.run_check("public-s3", auditor.check_public_s3_buckets)) == []
    assert auditor.checks_failed == []


def test_account_pab_denied_is_partial_error_and_buckets_are_checked(fake_session):
    setup_s3(
        fake_session,
        account_block=client_error("AccessDenied"),
        buckets=[{"name": "b", "region": "us-east-1", "block": FULL}],
    )

    auditor, findings = run(fake_session)

    assert findings == []
    assert [e.resource for e in auditor.errors] == [f"account/{ACCOUNT_ID}"]


def test_sts_failure_is_partial_error(fake_session):
    setup_s3(
        fake_session, buckets=[{"name": "b", "region": "us-east-1", "block": None, "public": False}]
    )
    fake_session.client("sts", "us-east-1").get_caller_identity.side_effect = (
        client_error("AccessDenied")
    )

    auditor, [finding] = run(fake_session)

    assert finding.severity.value == "MEDIUM"
    assert [e.resource for e in auditor.errors] == ["sts:GetCallerIdentity"]


def test_invalid_token_on_bucket_aborts(fake_session):
    setup_s3(
        fake_session,
        buckets=[
            {"name": "b", "region": "us-east-1", "block": client_error("InvalidAccessKeyId")}
        ],
    )

    with pytest.raises(AuthenticationError):
        run(fake_session)


def test_list_buckets_failure_fails_the_check(fake_session):
    global_s3 = setup_s3(fake_session)
    global_s3.get_paginator.return_value.paginate.side_effect = client_error(
        "AccessDenied", "ListBuckets"
    )

    auditor = AWSSecurityAuditor(session=fake_session)
    findings = list(auditor.run_check("public-s3", auditor.check_public_s3_buckets))

    assert findings == []
    assert auditor.checks_failed == ["public-s3"]


# ---------------------------------------------------------------------------
# Integración con moto (sin llamadas reales a AWS)
# ---------------------------------------------------------------------------


def _bucket(name: str, region: str) -> None:
    client = boto3.client("s3", region_name=region)
    if region == "us-east-1":
        client.create_bucket(Bucket=name)
    else:
        client.create_bucket(
            Bucket=name, CreateBucketConfiguration={"LocationConstraint": region}
        )


def _public_policy(name: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{name}/*",
                }
            ],
        }
    )


@mock_aws
def test_moto_severity_matrix_across_regions():
    _bucket("publico-eu", "eu-west-1")
    boto3.client("s3", region_name="eu-west-1").put_bucket_policy(
        Bucket="publico-eu", Policy=_public_policy("publico-eu")
    )
    _bucket("sin-pab-ap", "ap-southeast-2")
    _bucket("bloqueado-us", "us-east-1")
    boto3.client("s3", region_name="us-east-1").put_public_access_block(
        Bucket="bloqueado-us", PublicAccessBlockConfiguration=FULL
    )

    auditor = AWSSecurityAuditor(session=boto3.session.Session())
    findings = {f.id: f for f in auditor.check_public_s3_buckets()}

    assert auditor.errors == []
    assert set(findings) == {
        "aws-s3-public-policy-publico-eu",
        "aws-s3-public-access-block-sin-pab-ap",
    }
    assert findings["aws-s3-public-policy-publico-eu"].severity.value == "CRITICAL"
    assert findings["aws-s3-public-policy-publico-eu"].resource.endswith("[eu-west-1]")
    assert findings["aws-s3-public-access-block-sin-pab-ap"].severity.value == "MEDIUM"


@mock_aws
def test_moto_account_level_block_silences_every_bucket():
    _bucket("publico-eu", "eu-west-1")
    boto3.client("s3", region_name="eu-west-1").put_bucket_policy(
        Bucket="publico-eu", Policy=_public_policy("publico-eu")
    )
    account_id = boto3.client("sts").get_caller_identity()["Account"]
    boto3.client("s3control", region_name="us-east-1").put_public_access_block(
        AccountId=account_id, PublicAccessBlockConfiguration=FULL
    )

    auditor = AWSSecurityAuditor(session=boto3.session.Session())

    assert list(auditor.check_public_s3_buckets()) == []
    assert auditor.errors == []
