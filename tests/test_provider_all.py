"""Credenciales que fallan: antes de auditar no se audita nada; a mitad no se pierde nada."""

import json
from datetime import UTC, datetime
from unittest.mock import patch

import boto3
import pytest
from botocore.exceptions import (
    CredentialRetrievalError,
    EndpointConnectionError,
    SSOTokenLoadError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)

from cloudtriage import cli
from cloudtriage.core.base import BaseAuditor
from cloudtriage.core.exceptions import (
    AuthenticationError,
    ConfigurationError,
    ResourceAccessError,
)
from cloudtriage.core.models import CloudProvider, Finding, Severity
from cloudtriage.cspm_auditor import AWSSecurityAuditor

AWS, AZURE = CloudProvider.AWS, CloudProvider.AZURE
EXPIRED = AuthenticationError("token caducado")
DENIED = ResourceAccessError("AccessDenied")


def finding(name, severity=Severity.HIGH):
    return Finding(
        id=name,
        provider=AWS,
        service="svc",
        resource=name,
        severity=severity,
        description="detalle",
        timestamp=datetime(2026, 12, 26, tzinfo=UTC),
        check_id="iam-mfa",
    )


class Auditor(BaseAuditor):
    """Cada check es una lista de hallazgos o de errores que se lanzan en orden."""

    def __init__(self, provider, *checks, credentials=None, setup=None):
        super().__init__()
        self.provider = provider
        self.checks = checks
        self.credentials = credentials
        self.setup = setup
        self.audited = False

    def check_credentials(self):
        if self.credentials:
            raise self.credentials

    def audit(self):
        self.audited = True
        if self.setup:
            raise self.setup
        for number, steps in enumerate(self.checks, 1):
            yield from self.run_check(f"check-{number}", lambda steps=steps: self._run(steps))

    @staticmethod
    def _run(steps):
        for step in steps:
            if isinstance(step, Exception):
                raise step
            yield step


def run(tmp_path, *auditors, args=()):
    """Devuelve el código de salida y el JSON del informe, o None si no hay informe."""
    with patch("cloudtriage.cli.build_auditors", return_value=list(auditors)):
        code = cli.main(
            ["--provider", "all", "--format", "json", "--output-dir", str(tmp_path), *args]
        )
    reports = list(tmp_path.glob("*.json"))
    return code, json.loads(reports[0].read_text(encoding="utf-8")) if reports else None


def ids(report):
    return [item["id"] for item in report["findings"]]


# ---------------------------------------------------------------------------
# Antes de auditar
# ---------------------------------------------------------------------------


def test_no_provider_is_audited_if_one_credential_fails(tmp_path, caplog):
    aws = Auditor(AWS, [finding("a")])
    azure = Auditor(AZURE, [], credentials=EXPIRED)

    assert run(tmp_path, aws, azure) == (2, None)
    assert not aws.audited
    assert "token caducado" in caplog.text


def test_unreachable_credential_service_does_not_stop_the_audit(tmp_path, caplog):
    """STS puede estar bloqueado por red y el resto de servicios no."""
    aws = Auditor(AWS, [finding("a")], credentials=ResourceAccessError("sin ruta a STS"))

    code, report = run(tmp_path, aws)

    assert (code, ids(report)) == (0, ["a"])
    assert "sin ruta a STS" in caplog.text


# ---------------------------------------------------------------------------
# A mitad de la auditoría
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "azure",
    [
        Auditor(AZURE, [EXPIRED]),
        Auditor(AZURE, setup=EXPIRED),
        Auditor(AZURE, [ConfigurationError("token caducado")]),
    ],
    ids=["check", "setup", "configuration"],
)
def test_aws_results_survive_an_azure_failure(tmp_path, azure, caplog):
    code, report = run(tmp_path, Auditor(AWS, [finding("a")], []), azure)

    assert code == 2
    assert ids(report) == ["a"]
    [error] = report["errors"]
    assert (error["provider"], error["resource"]) == ("AZURE", "*")
    assert "token caducado" in error["message"]
    assert "did not run" in error["message"]
    assert report["metadata"]["grade"].endswith("*")
    assert report["metadata"]["providers"] == ["AWS", "AZURE"]
    assert "Traceback" not in caplog.text


def test_findings_before_the_failure_in_the_same_check_are_kept(tmp_path):
    code, report = run(tmp_path, Auditor(AWS, [finding("a"), EXPIRED], [finding("nunca")]))

    assert code == 2
    assert ids(report) == ["a"]
    assert report["errors"][0]["check"] == "check-1"


def test_the_next_provider_is_still_audited(tmp_path):
    aws = Auditor(AWS, [finding("a")], [EXPIRED])
    code, report = run(tmp_path, aws, Auditor(AZURE, [finding("z")]))

    assert (code, ids(report)) == (2, ["a", "z"])


def test_clean_checks_before_the_failure_are_reported(tmp_path):
    """Sin hallazgos también hay resultado: un check terminó y estaba limpio."""
    code, report = run(tmp_path, Auditor(AWS, [], [EXPIRED]))

    assert code == 2
    assert report["findings"] == []
    assert report["metadata"]["grade"] == "A*"


@pytest.mark.parametrize(
    "auditors",
    [
        [Auditor(AWS, [EXPIRED])],
        [Auditor(AWS, setup=ConfigurationError("región inexistente"))],
        [Auditor(AWS, [DENIED], [EXPIRED])],
        [Auditor(AWS, setup=EXPIRED), Auditor(AZURE, [finding("z")])],
    ],
    ids=["first-check", "setup", "only-failed-checks", "first-provider"],
)
def test_nothing_audited_yet_aborts_without_a_report(tmp_path, auditors):
    assert run(tmp_path, *auditors) == (2, None)


def test_fail_on_severity_wins_over_the_early_stop(tmp_path):
    aws = Auditor(AWS, [finding("a", Severity.CRITICAL)], [EXPIRED])

    code, report = run(tmp_path, aws, args=["--fail-on-severity", "CRITICAL"])

    assert (code, ids(report)) == (1, ["a"])


def test_unexpected_exceptions_are_not_hidden(tmp_path):
    with pytest.raises(ZeroDivisionError):
        run(tmp_path, Auditor(AWS, [finding("a")]), Auditor(AZURE, [ZeroDivisionError()]))


# ---------------------------------------------------------------------------
# Sesiones de SSO y perfiles de AWS caducados
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "error",
    [
        SSOTokenLoadError(error_msg="caducado"),
        UnauthorizedSSOTokenError(),
        TokenRetrievalError(provider="sso", error_msg="caducado"),
        CredentialRetrievalError(provider="assume-role", error_msg="caducado"),
    ],
    ids=lambda error: type(error).__name__,
)
def test_expired_aws_sessions_are_authentication_errors(error):
    auditor = AWSSecurityAuditor(session=boto3.Session(region_name="us-east-1"))

    assert isinstance(auditor.translate_error(error), AuthenticationError)
    with (
        patch.object(auditor, "_client", side_effect=error),
        pytest.raises(AuthenticationError),
    ):
        auditor.check_credentials()


def test_network_errors_are_not_authentication_errors():
    auditor = AWSSecurityAuditor(session=boto3.Session(region_name="us-east-1"))
    error = EndpointConnectionError(endpoint_url="https://sts.amazonaws.com")

    assert isinstance(auditor.translate_error(error), ResourceAccessError)
