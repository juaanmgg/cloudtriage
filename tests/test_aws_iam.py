"""Tests del check de MFA de IAM basado en el credential report."""

import boto3
import pytest
from botocore.stub import Stubber
from moto import mock_aws

from cloudtriage.core.exceptions import AuthenticationError, ResourceAccessError
from cloudtriage.cspm_auditor import (
    CREDENTIAL_REPORT_POLL_SECONDS,
    CREDENTIAL_REPORT_TIMEOUT_SECONDS,
    AWSSecurityAuditor,
    account_from_arn,
)

HEADER = (
    "user,arn,user_creation_time,password_enabled,password_last_used,"
    "password_last_changed,password_next_rotation,mfa_active,"
    "access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,"
    "access_key_1_last_used_region,access_key_1_last_used_service,"
    "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,"
    "access_key_2_last_used_region,access_key_2_last_used_service,"
    "cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated"
)


def row(user, password_enabled, mfa_active, access_key="false"):
    arn = (
        "arn:aws:iam::123456789012:root"
        if user == "<root_account>"
        else f"arn:aws:iam::123456789012:user/{user}"
    )
    values = [
        user,
        arn,
        "2024-01-01T00:00:00+00:00",
        password_enabled,
        "N/A",
        "N/A",
        "N/A",
        mfa_active,
        access_key,
        *["N/A"] * 13,
    ]
    return ",".join(values)


def report(*rows) -> bytes:
    return ("\n".join([HEADER, *rows]) + "\n").encode()


class IAMSession:
    """Session that returns one real (stubbed) IAM client."""

    def __init__(self, fake_session):
        self.iam = boto3.client("iam", region_name="us-east-1")
        self.stubber = Stubber(self.iam)
        self._fake = fake_session

    def client(self, service_name, region_name=None, config=None):
        if service_name == "iam":
            return self.iam
        return self._fake.client(service_name, region_name, config)


@pytest.fixture
def iam_session(fake_session):
    session = IAMSession(fake_session)
    with session.stubber:
        yield session
    session.stubber.assert_no_pending_responses()


def make_auditor(session, sleeps=None, clock=None):
    auditor = AWSSecurityAuditor(session=session)
    auditor.sleep = (sleeps.append if sleeps is not None else lambda seconds: None)
    if clock is not None:
        auditor.monotonic = clock
    return auditor


def stub_report(session, content: bytes, states=("COMPLETE",)):
    for state in states:
        session.stubber.add_response("generate_credential_report", {"State": state}, {})
    session.stubber.add_response(
        "get_credential_report",
        {"Content": content, "ReportFormat": "text/csv"},
        {},
    )


# ---------------------------------------------------------------------------
# Detección
# ---------------------------------------------------------------------------


def test_console_user_without_mfa_is_high(iam_session):
    stub_report(iam_session, report(row("ana", "true", "false")))

    [finding] = list(make_auditor(iam_session).check_iam_mfa())

    assert finding.id == "aws-iam-mfa-ana"
    assert finding.severity.value == "HIGH"
    assert finding.resource == "IAM user: ana"
    assert finding.description == (
        "The user does not have multi-factor authentication (MFA) enabled."
    )


def test_programmatic_only_user_is_not_reported(iam_session):
    """Falso positivo corregido: sin contraseña de consola no aplica MFA."""
    stub_report(iam_session, report(row("ci-bot", "false", "false", access_key="true")))

    assert list(make_auditor(iam_session).check_iam_mfa()) == []


def test_users_with_mfa_are_not_reported(iam_session):
    stub_report(
        iam_session,
        report(row("<root_account>", "not_supported", "true"), row("eva", "true", "true")),
    )

    assert list(make_auditor(iam_session).check_iam_mfa()) == []


def test_root_without_mfa_is_critical(iam_session):
    stub_report(iam_session, report(row("<root_account>", "not_supported", "false")))

    [finding] = list(make_auditor(iam_session).check_iam_mfa())

    assert finding.id == "aws-root-mfa-123456789012"
    assert finding.severity.value == "CRITICAL"
    assert finding.resource == "Root account: 123456789012"


def test_mixed_report(iam_session):
    stub_report(
        iam_session,
        report(
            row("<root_account>", "not_supported", "false"),
            row("ana", "true", "false"),
            row("eva", "true", "true"),
            row("ci-bot", "false", "false", access_key="true"),
        ),
    )

    findings = list(make_auditor(iam_session).check_iam_mfa())

    assert [(f.id, f.severity.value) for f in findings] == [
        ("aws-root-mfa-123456789012", "CRITICAL"),
        ("aws-iam-mfa-ana", "HIGH"),
    ]


# ---------------------------------------------------------------------------
# Generación del informe
# ---------------------------------------------------------------------------


def test_polls_until_report_is_complete(iam_session):
    sleeps = []
    stub_report(
        iam_session,
        report(row("ana", "true", "false")),
        states=("STARTED", "INPROGRESS", "COMPLETE"),
    )

    findings = list(make_auditor(iam_session, sleeps=sleeps).check_iam_mfa())

    assert len(findings) == 1
    assert sleeps == [CREDENTIAL_REPORT_POLL_SECONDS] * 2


def test_report_timeout_is_a_resource_error(iam_session):
    ticks = iter([0.0, 1.0, CREDENTIAL_REPORT_TIMEOUT_SECONDS + 1])
    iam_session.stubber.add_response(
        "generate_credential_report", {"State": "INPROGRESS"}, {}
    )
    iam_session.stubber.add_response(
        "generate_credential_report", {"State": "INPROGRESS"}, {}
    )

    auditor = make_auditor(iam_session, clock=lambda: next(ticks))

    with pytest.raises(ResourceAccessError, match="did not complete"):
        list(auditor.check_iam_mfa())


def test_report_timeout_fails_only_the_iam_check(iam_session):
    ticks = iter([0.0, CREDENTIAL_REPORT_TIMEOUT_SECONDS + 1])
    iam_session.stubber.add_response(
        "generate_credential_report", {"State": "STARTED"}, {}
    )

    auditor = make_auditor(iam_session, clock=lambda: next(ticks))
    findings = list(auditor.run_check("iam-mfa", auditor.check_iam_mfa))

    assert findings == []
    assert auditor.checks_failed == ["iam-mfa"]
    assert auditor.errors[0].resource == "*"


def test_access_denied_on_report_fails_the_check(iam_session):
    iam_session.stubber.add_client_error(
        "generate_credential_report", service_error_code="AccessDenied"
    )

    auditor = make_auditor(iam_session)
    assert list(auditor.run_check("iam-mfa", auditor.check_iam_mfa)) == []

    assert auditor.checks_failed == ["iam-mfa"]
    assert "AccessDenied" in auditor.errors[0].message


def test_expired_token_aborts(iam_session):
    iam_session.stubber.add_client_error(
        "generate_credential_report", service_error_code="ExpiredToken"
    )

    auditor = make_auditor(iam_session)
    with pytest.raises(AuthenticationError):
        list(auditor.run_check("iam-mfa", auditor.check_iam_mfa))


@pytest.mark.parametrize(
    "arn, expected",
    [
        ("arn:aws:iam::123456789012:root", "123456789012"),
        ("arn:aws-us-gov:iam::210987654321:root", "210987654321"),
        ("", "desconocida"),
    ],
)
def test_account_from_arn(arn, expected):
    assert account_from_arn(arn) == expected


# ---------------------------------------------------------------------------
# Integración con moto (sin llamadas reales a AWS)
# ---------------------------------------------------------------------------


@mock_aws
def test_moto_credential_report():
    iam = boto3.client("iam", region_name="us-east-1")
    # Usuario de consola sin MFA -> HIGH
    iam.create_user(UserName="consola-sin-mfa")
    iam.create_login_profile(UserName="consola-sin-mfa", Password="Contraseña-1!")
    # Usuario solo programático -> no se reporta
    iam.create_user(UserName="solo-claves")
    iam.create_access_key(UserName="solo-claves")
    # Usuario de consola con MFA -> no se reporta
    iam.create_user(UserName="consola-con-mfa")
    iam.create_login_profile(UserName="consola-con-mfa", Password="Contraseña-1!")
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="mfa")[
        "VirtualMFADevice"
    ]["SerialNumber"]
    iam.enable_mfa_device(
        UserName="consola-con-mfa",
        SerialNumber=serial,
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )

    sleeps = []
    auditor = AWSSecurityAuditor(session=boto3.session.Session())
    auditor.sleep = sleeps.append
    findings = list(auditor.check_iam_mfa())

    assert [f.id for f in findings] == ["aws-iam-mfa-consola-sin-mfa"]
    # moto responde STARTED la primera vez: se ha esperado una vez.
    assert sleeps == [CREDENTIAL_REPORT_POLL_SECONDS]
