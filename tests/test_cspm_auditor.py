"""Tests de orquestación del auditor de AWS (checks, credenciales y errores).

Los checks concretos tienen sus propios ficheros: test_aws_ec2.py,
test_aws_s3.py y los tests de IAM de este fichero.
"""

from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import (
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    PartialCredentialsError,
)

from core.exceptions import AuthenticationError, ResourceAccessError
from cspm_auditor import AWSSecurityAuditor, CloudSecurityAuditor


def client_error(code: str, operation: str = "Operation") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


def _iam_paginator(users: list) -> MagicMock:
    """Mock de paginador IAM list_users con una sola página."""
    paginator = MagicMock()
    paginator.paginate.return_value = [{"Users": users}]
    return paginator


def quiet_account(fake_session, regions=("us-east-1",)):
    """Cuenta sin hallazgos: IAM vacío, sin SG abiertos y PAB de cuenta completo."""
    iam = fake_session.client("iam", "us-east-1")
    iam.get_paginator.return_value = _iam_paginator([])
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
    return iam


# ---------------------------------------------------------------------------
# Orquestación
# ---------------------------------------------------------------------------


def test_clean_account_returns_no_findings_nor_errors(fake_session):
    quiet_account(fake_session)

    auditor = AWSSecurityAuditor(session=fake_session)

    assert list(auditor.audit()) == []
    assert auditor.errors == []
    assert auditor.checks_run == ["iam-mfa", "open-ports", "public-s3"]
    assert auditor.all_checks_failed is False


def test_cloud_security_auditor_alias_is_kept():
    assert CloudSecurityAuditor is AWSSecurityAuditor


def test_failing_check_is_recorded_and_audit_continues(fake_session):
    iam = quiet_account(fake_session)
    iam.get_paginator.side_effect = client_error("AccessDenied", "ListUsers")

    auditor = AWSSecurityAuditor(session=fake_session)
    findings = list(auditor.audit())

    assert findings == []
    assert [(e.check, e.resource) for e in auditor.errors] == [("iam-mfa", "*")]
    assert "AccessDenied" in auditor.errors[0].message
    assert auditor.checks_failed == ["iam-mfa"]
    assert auditor.all_checks_failed is False


def test_every_check_failing_is_reported(fake_session):
    iam = quiet_account(fake_session)
    denied = client_error("AccessDenied")
    iam.get_paginator.side_effect = denied
    fake_session.client("ec2", "us-east-1").get_paginator.side_effect = denied
    fake_session.client("s3", "us-east-1").get_paginator.side_effect = denied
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
    quiet_account(fake_session).get_paginator.side_effect = error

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
    quiet_account(fake_session).get_paginator.side_effect = client_error(code)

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
# Tests IAM MFA
# ---------------------------------------------------------------------------


def test_check_iam_mfa_detects_missing_mfa(fake_session):
    """Detecta y registra un usuario IAM que no tiene dispositivos MFA."""
    iam_client = fake_session.client("iam", "us-east-1")
    iam_client.get_paginator.return_value = _iam_paginator(
        [{"UserName": "usuario-sin-mfa"}]
    )
    iam_client.list_mfa_devices.return_value = {"MFADevices": []}

    findings = list(AWSSecurityAuditor(session=fake_session).check_iam_mfa())

    assert [finding.to_dict() for finding in findings] == [
        {
            "Recurso": "Usuario IAM: usuario-sin-mfa",
            "Servicio": "IAM",
            "Riesgo": "Alto",
            "Descripción": (
                "El usuario no tiene Autenticación Multifactor (MFA) habilitada."
            ),
        }
    ]


def test_check_iam_mfa_paginates_all_pages(fake_session):
    """Audita usuarios distribuidos en múltiples páginas del paginador IAM."""
    iam_client = fake_session.client("iam", "us-east-1")
    paginator = MagicMock()
    paginator.paginate.return_value = [
        {"Users": [{"UserName": "user-p1"}]},
        {"Users": [{"UserName": "user-p2"}]},
    ]
    iam_client.get_paginator.return_value = paginator
    iam_client.list_mfa_devices.return_value = {"MFADevices": []}

    findings = list(AWSSecurityAuditor(session=fake_session).check_iam_mfa())

    assert {f.resource for f in findings} == {
        "Usuario IAM: user-p1",
        "Usuario IAM: user-p2",
    }
