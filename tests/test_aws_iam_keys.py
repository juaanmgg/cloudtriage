"""Tests de los checks de claves de acceso (root-access-keys y access-key-stale)."""

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudtriage.core.exceptions import AuthenticationError
from cloudtriage.cspm_auditor import AWSSecurityAuditor

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
HEADER = (
    "user,arn,user_creation_time,password_enabled,password_last_used,"
    "password_last_changed,password_next_rotation,mfa_active,"
    "access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,"
    "access_key_1_last_used_region,access_key_1_last_used_service,"
    "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,"
    "access_key_2_last_used_region,access_key_2_last_used_service,"
    "cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated"
)
COLUMNS = HEADER.split(",")


def days_ago(days):
    return (NOW - timedelta(days=days)).isoformat()


def key_row(user, key1=None, key2=None):
    """``keyN`` = (active, created, last_used) or None for no key."""
    arn = (
        "arn:aws:iam::123456789012:root"
        if user == "<root_account>"
        else f"arn:aws:iam::123456789012:user/{user}"
    )
    values = dict.fromkeys(COLUMNS, "N/A")
    values.update(user=user, arn=arn, password_enabled="false", mfa_active="true")
    for slot, key in ((1, key1), (2, key2)):
        values[f"access_key_{slot}_active"] = "false"
        if key is not None:
            active, created, used = key
            values[f"access_key_{slot}_active"] = "true" if active else "false"
            values[f"access_key_{slot}_last_rotated"] = created
            values[f"access_key_{slot}_last_used_date"] = used
    return ",".join(values[column] for column in COLUMNS)


def auditor_with_report(fake_session, *rows):
    iam = fake_session.client("iam", "us-east-1")
    iam.generate_credential_report.return_value = {"State": "COMPLETE"}
    iam.get_credential_report.return_value = {
        "Content": ("\n".join([",".join(COLUMNS), *rows]) + "\n").encode()
    }
    auditor = AWSSecurityAuditor(session=fake_session)
    auditor.now = lambda: NOW
    return auditor


def ids(findings):
    return [(finding.id, finding.severity.value) for finding in findings]


# ---------------------------------------------------------------------------
# root-access-keys
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("slot", [1, 2])
def test_root_with_an_active_key_is_critical(fake_session, slot):
    key = (True, days_ago(3), days_ago(1))
    row = key_row("<root_account>", **{f"key{slot}": key})

    [finding] = auditor_with_report(fake_session, row).check_iam_access_keys()

    assert finding.id == "aws-root-access-keys-123456789012"
    assert finding.check_id == "root-access-keys"
    assert finding.severity.value == "CRITICAL"
    assert finding.resource == "Root account: 123456789012"


def test_root_with_only_inactive_keys_is_not_reported(fake_session):
    row = key_row("<root_account>", key1=(False, days_ago(900), days_ago(800)))

    assert list(auditor_with_report(fake_session, row).check_iam_access_keys()) == []


# ---------------------------------------------------------------------------
# access-key-stale
# ---------------------------------------------------------------------------


def test_old_key_in_use_must_be_rotated(fake_session):
    row = key_row("deploy", key1=(True, days_ago(200), days_ago(1)))

    [finding] = auditor_with_report(fake_session, row).check_iam_access_keys()

    assert finding.id == "aws-access-key-stale-deploy-key1"
    assert finding.check_id == "access-key-stale"
    assert finding.severity.value == "MEDIUM"
    assert finding.resource == "IAM user: deploy (access key 1)"
    assert "not been rotated for 200 days" in finding.description
    assert finding.remediation.startswith("Create a new key")


def test_old_unused_key_must_be_deleted(fake_session):
    row = key_row("old-bot", key2=(True, days_ago(400), days_ago(120)))

    [finding] = auditor_with_report(fake_session, row).check_iam_access_keys()

    assert finding.id == "aws-access-key-stale-old-bot-key2"
    assert "has not been used for 120 days" in finding.description
    assert finding.remediation.startswith("Deactivate the key")


def test_old_key_never_used(fake_session):
    row = key_row("forgotten", key1=(True, days_ago(91), "N/A"))

    [finding] = auditor_with_report(fake_session, row).check_iam_access_keys()

    assert "has never been used" in finding.description


@pytest.mark.parametrize(
    "key",
    [
        (True, days_ago(30), "N/A"),  # reciente y sin usar: aún no es un problema
        (True, days_ago(90), days_ago(1)),  # justo en el límite
        (False, days_ago(500), days_ago(400)),  # inactiva
    ],
)
def test_keys_that_are_not_reported(fake_session, key):
    row = key_row("ana", key1=key)

    assert list(auditor_with_report(fake_session, row).check_iam_access_keys()) == []


def test_unparseable_date_is_not_reported(fake_session):
    row = key_row("ana", key1=(True, "no-date", "N/A"))

    assert list(auditor_with_report(fake_session, row).check_iam_access_keys()) == []


def test_each_stale_key_of_a_user_is_reported(fake_session):
    rows = (
        key_row("<root_account>", key1=(True, days_ago(500), days_ago(2))),
        key_row(
            "ana",
            key1=(True, days_ago(100), days_ago(1)),
            key2=(True, days_ago(95), "N/A"),
        ),
        key_row("eva", key1=(True, days_ago(10), days_ago(1))),
    )

    findings = auditor_with_report(fake_session, *rows).check_iam_access_keys()

    assert ids(findings) == [
        ("aws-root-access-keys-123456789012", "CRITICAL"),
        ("aws-access-key-stale-ana-key1", "MEDIUM"),
        ("aws-access-key-stale-ana-key2", "MEDIUM"),
    ]


# ---------------------------------------------------------------------------
# Informe compartido y errores
# ---------------------------------------------------------------------------


def test_iam_checks_share_one_credential_report(fake_session):
    auditor = auditor_with_report(
        fake_session, key_row("ana", key1=(True, days_ago(100), days_ago(1)))
    )

    list(auditor.check_iam_mfa())
    list(auditor.check_iam_access_keys())

    iam = fake_session.client("iam", "us-east-1")
    assert iam.generate_credential_report.call_count == 1
    assert iam.get_credential_report.call_count == 1


def test_access_denied_fails_the_check_and_the_audit_continues(fake_session):
    iam = fake_session.client("iam", "us-east-1")
    iam.generate_credential_report.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "denied"}},
        "GenerateCredentialReport",
    )
    auditor = AWSSecurityAuditor(session=fake_session)

    findings = list(auditor.run_check("iam-access-keys", auditor.check_iam_access_keys))

    assert findings == []
    assert auditor.checks_failed == ["iam-access-keys"]
    assert "AccessDenied" in auditor.errors[0].message


def test_invalid_credentials_abort(fake_session):
    iam = fake_session.client("iam", "us-east-1")
    iam.generate_credential_report.side_effect = ClientError(
        {"Error": {"Code": "InvalidClientTokenId", "Message": "bad"}},
        "GenerateCredentialReport",
    )
    auditor = AWSSecurityAuditor(session=fake_session)

    with pytest.raises(AuthenticationError):
        list(auditor.run_check("iam-access-keys", auditor.check_iam_access_keys))


@mock_aws
def test_moto_new_access_key_is_not_reported():
    """Con el SDK real: una clave recién creada no es antigua."""
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="nuevo")
    iam.create_access_key(UserName="nuevo")

    auditor = AWSSecurityAuditor(session=boto3.session.Session(region_name="us-east-1"))
    auditor.sleep = MagicMock()

    assert list(auditor.check_iam_access_keys()) == []
