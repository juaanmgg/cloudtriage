"""Tests del modelo de errores parciales compartido por los auditores."""

import dataclasses
import logging
from datetime import UTC, datetime

import pytest

from cloudtriage.core.base import WHOLE_CHECK, BaseAuditor
from cloudtriage.core.exceptions import (
    AuthenticationError,
    ConfigurationError,
    CSPMError,
    ResourceAccessError,
)
from cloudtriage.core.models import CloudProvider, Finding, ScanError, Severity


class SDKError(Exception):
    """Error recuperable de un SDK ficticio."""


class SDKAuthError(Exception):
    """Error de autenticación de un SDK ficticio."""


def finding(finding_id: str) -> Finding:
    return Finding(
        id=finding_id,
        provider=CloudProvider.AWS,
        service="svc",
        resource="res",
        severity=Severity.LOW,
        description="desc",
        timestamp=datetime.now(UTC),
    )


class FakeAuditor(BaseAuditor):
    provider = CloudProvider.AWS

    def __init__(self, checks):
        super().__init__()
        self._checks = checks

    def audit(self):
        for name, check in self._checks:
            yield from self.run_check(name, check)

    def check_credentials(self):
        pass

    def translate_error(self, error):
        if isinstance(error, SDKAuthError):
            return AuthenticationError(str(error))
        if isinstance(error, SDKError):
            return ResourceAccessError(str(error))
        return None


def failing(error):
    def check():
        raise error
        yield  # pragma: no cover - convierte la función en generador

    return check


def test_scan_error_is_immutable():
    error = ScanError(CloudProvider.AWS, "check", "res", "boom")

    with pytest.raises(dataclasses.FrozenInstanceError):
        error.message = "otro"  # type: ignore[misc]


def test_failing_check_is_recorded_and_next_check_runs(caplog):
    auditor = FakeAuditor(
        [
            ("roto", failing(SDKError("AccessDenied"))),
            ("sano", lambda: iter([finding("ok")])),
        ]
    )

    with caplog.at_level(logging.WARNING):
        findings = list(auditor.audit())

    assert [f.id for f in findings] == ["ok"]
    assert auditor.errors == [
        ScanError(CloudProvider.AWS, "roto", WHOLE_CHECK, "AccessDenied")
    ]
    assert auditor.checks_failed == ["roto"]
    assert auditor.all_checks_failed is False
    assert "AccessDenied" in caplog.text
    assert any(record.levelno == logging.WARNING for record in caplog.records)


def test_findings_before_a_failure_are_kept():
    def partial():
        yield finding("antes")
        raise SDKError("Throttling")

    auditor = FakeAuditor([("parcial", partial)])

    assert [f.id for f in auditor.audit()] == ["antes"]
    assert auditor.checks_failed == ["parcial"]


def test_resource_access_error_is_recoverable():
    auditor = FakeAuditor([("roto", failing(ResourceAccessError("timeout")))])

    assert list(auditor.audit()) == []
    assert auditor.errors[0].message == "timeout"


def test_all_checks_failed():
    auditor = FakeAuditor(
        [("a", failing(SDKError("x"))), ("b", failing(SDKError("y")))]
    )

    list(auditor.audit())

    assert auditor.all_checks_failed is True


def test_no_checks_is_not_all_failed():
    assert FakeAuditor([]).all_checks_failed is False


@pytest.mark.parametrize(
    "error, expected",
    [
        (SDKAuthError("token caducado"), AuthenticationError),
        (AuthenticationError("sin credenciales"), AuthenticationError),
        (ConfigurationError("región inválida"), ConfigurationError),
    ],
)
def test_fatal_errors_abort_the_audit(error, expected):
    auditor = FakeAuditor(
        [("fatal", failing(error)), ("nunca", lambda: iter([finding("x")]))]
    )

    with pytest.raises(expected):
        list(auditor.audit())
    assert auditor.errors == []


def test_unexpected_exceptions_are_not_swallowed():
    auditor = FakeAuditor([("bug", failing(KeyError("Buckets")))])

    with pytest.raises(KeyError):
        list(auditor.audit())


def test_handle_resource_error_records_recoverable_error():
    auditor = FakeAuditor([])

    auditor.handle_resource_error("s3", "bucket-1", SDKError("AccessDenied"))

    assert auditor.errors == [
        ScanError(CloudProvider.AWS, "s3", "bucket-1", "AccessDenied")
    ]
    assert auditor.checks_failed == []


@pytest.mark.parametrize(
    "error, expected",
    [
        (SDKAuthError("token"), AuthenticationError),
        (ConfigurationError("cfg"), ConfigurationError),
        (ValueError("bug"), ValueError),
    ],
)
def test_handle_resource_error_reraises_fatal_errors(error, expected):
    auditor = FakeAuditor([])

    with pytest.raises(expected):
        auditor.handle_resource_error("s3", "bucket-1", error)
    assert auditor.errors == []


def test_base_translate_error_returns_none():
    class Plain(BaseAuditor):
        provider = CloudProvider.AZURE

        def audit(self):
            return iter(())

        def check_credentials(self):
            pass

    assert Plain().translate_error(Exception("x")) is None
    assert issubclass(ConfigurationError, CSPMError)
