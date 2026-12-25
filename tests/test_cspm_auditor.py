"""Tests de orquestación del auditor de AWS (checks, credenciales y errores).

Los checks concretos tienen sus propios ficheros: test_aws_iam.py,
test_aws_ec2.py y test_aws_s3.py.
"""

from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import (
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
)

from cloudtriage.core.exceptions import (
    AuthenticationError,
    ConfigurationError,
    ResourceAccessError,
)
from cloudtriage.cspm_auditor import AWSSecurityAuditor, CloudSecurityAuditor


def client_error(code: str, operation: str = "Operation") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


def quiet_account(fake_session, regions=("us-east-1",)):
    """Cuenta sin hallazgos: IAM vacío, sin SG abiertos y PAB de cuenta completo."""
    iam = fake_session.client("iam", "us-east-1")
    iam.generate_credential_report.return_value = {"State": "COMPLETE"}
    iam.get_credential_report.return_value = {
        "Content": b"user,arn,password_enabled,mfa_active\n"
    }
    ec2 = fake_session.client("ec2", "us-east-1")
    ec2.describe_regions.return_value = {
        "Regions": [{"RegionName": region} for region in regions]
    }
    for region in regions:
        paginator = MagicMock()
        paginator.paginate.return_value = [{"SecurityGroups": []}]
        fake_session.client("ec2", region).get_paginator.return_value = paginator
    fake_session.client("sts", "us-east-1").get_caller_identity.return_value = {
        "Account": "123456789012"
    }
    fake_session.client("s3control", "us-east-1").get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    }
    cloudtrail = fake_session.client("cloudtrail", "us-east-1")
    cloudtrail.describe_trails.return_value = {
        "trailList": [
            {
                "Name": "org",
                "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/org",
                "HomeRegion": "us-east-1",
                "IsMultiRegionTrail": True,
            }
        ]
    }
    cloudtrail.get_trail_status.return_value = {"IsLogging": True}
    cloudtrail.get_event_selectors.return_value = {
        "EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]
    }
    return iam


# ---------------------------------------------------------------------------
# Orquestación
# ---------------------------------------------------------------------------


def test_clean_account_returns_no_findings_nor_errors(fake_session):
    quiet_account(fake_session)

    auditor = AWSSecurityAuditor(session=fake_session)

    assert list(auditor.audit()) == []
    assert auditor.errors == []
    assert auditor.checks_run == [
        "iam-mfa",
        "iam-access-keys",
        "open-ports",
        "public-s3",
        "cloudtrail-disabled",
        "public-snapshots",
        "rds-public",
    ]
    assert auditor.all_checks_failed is False


def test_cloud_security_auditor_alias_is_kept():
    assert CloudSecurityAuditor is AWSSecurityAuditor


def test_failing_check_is_recorded_and_audit_continues(fake_session):
    iam = quiet_account(fake_session)
    iam.generate_credential_report.side_effect = client_error(
        "AccessDenied", "GenerateCredentialReport"
    )

    auditor = AWSSecurityAuditor(session=fake_session)
    findings = list(auditor.audit())

    assert findings == []
    # Los dos checks de IAM comparten el credential report: fallan los dos.
    assert [(e.check, e.resource) for e in auditor.errors] == [
        ("iam-mfa", "*"),
        ("iam-access-keys", "*"),
    ]
    assert "AccessDenied" in auditor.errors[0].message
    assert auditor.checks_failed == ["iam-mfa", "iam-access-keys"]
    assert auditor.all_checks_failed is False


def test_every_check_failing_is_reported(fake_session):
    iam = quiet_account(fake_session)
    denied = client_error("AccessDenied")
    iam.generate_credential_report.side_effect = denied
    fake_session.client("ec2", "us-east-1").get_paginator.side_effect = denied
    fake_session.client("s3", "us-east-1").get_paginator.side_effect = denied
    fake_session.client("rds", "us-east-1").get_paginator.side_effect = denied
    fake_session.client("cloudtrail", "us-east-1").describe_trails.side_effect = denied
    fake_session.client("s3control", "us-east-1").get_public_access_block.side_effect = (
        client_error("NoSuchPublicAccessBlockConfiguration")
    )

    auditor = AWSSecurityAuditor(session=fake_session)
    list(auditor.audit())

    assert auditor.all_checks_failed is True


# ---------------------------------------------------------------------------
# Credenciales
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "error", [NoCredentialsError(), PartialCredentialsError(provider="env", cred_var="x")]
)
def test_missing_credentials_abort_the_audit(fake_session, error):
    quiet_account(fake_session).generate_credential_report.side_effect = error

    with pytest.raises(AuthenticationError):
        list(AWSSecurityAuditor(session=fake_session).audit())


@pytest.mark.parametrize(
    "code",
    [
        "ExpiredToken",
        "InvalidClientTokenId",
        "UnrecognizedClientException",
        "SignatureDoesNotMatch",
    ],
)
def test_invalid_credentials_abort_the_audit(fake_session, code):
    quiet_account(fake_session).generate_credential_report.side_effect = (
        client_error(code)
    )

    with pytest.raises(AuthenticationError):
        list(AWSSecurityAuditor(session=fake_session).audit())


def test_check_credentials_calls_sts(fake_session):
    AWSSecurityAuditor(session=fake_session).check_credentials()

    sts = fake_session.client("sts", "us-east-1")
    sts.get_caller_identity.assert_called_once_with()


@pytest.mark.parametrize("error", [NoCredentialsError(), client_error("ExpiredToken")])
def test_check_credentials_maps_errors(fake_session, error):
    fake_session.client("sts", "us-east-1").get_caller_identity.side_effect = error

    with pytest.raises(AuthenticationError):
        AWSSecurityAuditor(session=fake_session).check_credentials()


def test_translate_error(fake_session):
    auditor = AWSSecurityAuditor(session=fake_session)

    assert isinstance(
        auditor.translate_error(client_error("AccessDenied")), ResourceAccessError
    )
    assert isinstance(
        auditor.translate_error(EndpointConnectionError(endpoint_url="https://x")),
        ResourceAccessError,
    )
    assert auditor.translate_error(ValueError("bug")) is None


def test_default_session_is_boto3(monkeypatch):
    with patch("boto3.client") as boto3_client:
        AWSSecurityAuditor()

    assert {call.args[0] for call in boto3_client.call_args_list} == {
        "iam",
        "ec2",
        "s3",
    }


# ---------------------------------------------------------------------------
# Errores de configuración y conectividad fuera de los checks
# ---------------------------------------------------------------------------


def test_missing_profile_is_a_configuration_error():
    session = MagicMock()
    session.client.side_effect = ProfileNotFound(profile="no-existe")

    with pytest.raises(ConfigurationError, match="no-existe"):
        AWSSecurityAuditor(session=session)


def test_check_credentials_without_network_is_resource_error(fake_session):
    sts = fake_session.client("sts", "us-east-1")
    sts.get_caller_identity.side_effect = EndpointConnectionError(
        endpoint_url="https://sts.amazonaws.com"
    )

    with pytest.raises(ResourceAccessError, match="Could not reach AWS"):
        AWSSecurityAuditor(session=fake_session).check_credentials()


def test_cli_with_missing_profile_exits_two_without_traceback(monkeypatch, caplog):
    from cloudtriage import cli as main

    monkeypatch.setenv("AWS_PROFILE", "perfil-que-no-existe")
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
    # Sesión por defecto nueva, para que lea AWS_PROFILE de este test.
    monkeypatch.setattr("boto3.DEFAULT_SESSION", None)

    assert main.main(["--dry-run"]) == 2
    assert "perfil-que-no-existe" in caplog.text
    assert "Traceback" not in caplog.text
