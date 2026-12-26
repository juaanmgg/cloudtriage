import json
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from cloudtriage import cli as main
from cloudtriage import core
from cloudtriage.core.exceptions import (
    AuthenticationError,
    ConfigurationError,
    ResourceAccessError,
)
from cloudtriage.core.models import CloudProvider, Finding, ScanError, Severity


def make_finding(severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        id="finding-1",
        provider=CloudProvider.AWS,
        service="IAM",
        resource="user",
        severity=severity,
        description="description",
        timestamp=datetime.now(),
        remediation="remediation",
    )


def outcome(findings=(), errors=(), checks_run=3, checks_failed=0):
    return main.AuditOutcome(
        findings=list(findings),
        errors=list(errors),
        providers=[CloudProvider.AWS],
        checks_run=checks_run,
        checks_failed=checks_failed,
    )


def test_build_parser_uses_phase_three_defaults():
    args = main.build_parser().parse_args([])

    assert args.provider == "aws"
    assert args.report_format == "all"
    assert args.min_severity == "INFO"
    assert args.output_dir == Path(".")
    assert args.fail_on_severity is None
    assert args.dry_run is False
    assert args.verbose is False


def test_main_provider_flag_selects_requested_provider():
    with (
        patch("cloudtriage.cli.run_audits", return_value=outcome()) as run_audits,
        patch("cloudtriage.cli.generate_reports", return_value=[]),
    ):
        assert main.main(["--provider", "azure"]) == 0

    run_audits.assert_called_once_with("azure", None, None)


def test_main_dispatches_only_csv_report(tmp_path):
    with (
        patch("cloudtriage.cli.run_audits", return_value=outcome([make_finding()])),
        patch("cloudtriage.cli.generate_reports") as generate_reports,
    ):
        assert main.main(["--format", "csv", "--output-dir", str(tmp_path)]) == 0

    generate_reports.assert_called_once()
    assert generate_reports.call_args.args[1] == "csv"
    report = generate_reports.call_args.args[0]
    assert [finding.id for finding in report.findings] == ["finding-1"]


def test_filter_findings_keeps_finding_objects():
    findings = [make_finding(Severity.CRITICAL), make_finding(Severity.LOW)]

    filtered = main.filter_findings(findings, Severity.CRITICAL)

    assert filtered == findings[:1]
    assert all(isinstance(finding, Finding) for finding in filtered)


def test_fail_on_severity_returns_one_when_threshold_is_reached(tmp_path):
    with (
        patch(
            "cloudtriage.cli.run_audits",
            return_value=outcome([make_finding(Severity.CRITICAL)]),
        ),
        patch("cloudtriage.cli.generate_reports"),
    ):
        assert (
            main.main(
                [
                    "--format",
                    "csv",
                    "--fail-on-severity",
                    "HIGH",
                    "--output-dir",
                    str(tmp_path),
                ]
            )
            == 1
        )


def test_dry_run_validates_credentials_without_auditing():
    with (
        patch("cloudtriage.cli.validate_credentials") as validate_credentials,
        patch("cloudtriage.cli.run_audits") as run_audits,
    ):
        assert main.main(["--dry-run", "--verbose"]) == 0

    validate_credentials.assert_called_once_with("aws", None)
    run_audits.assert_not_called()


def test_authentication_error_returns_two():
    with patch(
        "cloudtriage.cli.run_audits",
        side_effect=AuthenticationError("credenciales inválidas"),
    ):
        assert main.main([]) == 2


# ---------------------------------------------------------------------------
# Códigos de salida y mensajes de error limpios
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "error",
    [
        AuthenticationError("credenciales inválidas"),
        ConfigurationError("falta configuración"),
        ResourceAccessError("no se pudo leer"),
    ],
)
def test_expected_errors_exit_two_without_traceback(error, capsys, caplog):
    with patch("cloudtriage.cli.run_audits", side_effect=error):
        assert main.main([]) == 2

    captured = capsys.readouterr()
    assert "Traceback" not in captured.out + captured.err + caplog.text
    assert str(error) in caplog.text


def test_verbose_includes_traceback_for_expected_errors(caplog):
    with patch(
        "cloudtriage.cli.run_audits", side_effect=ConfigurationError("falta configuración")
    ):
        assert main.main(["--verbose"]) == 2

    assert "Traceback" in caplog.text


def test_dry_run_configuration_error_exits_two(caplog):
    with patch(
        "cloudtriage.cli.validate_credentials", side_effect=ConfigurationError("sin suscripción")
    ):
        assert main.main(["--dry-run"]) == 2

    assert "sin suscripción" in caplog.text


def test_report_generation_configuration_error_exits_two(tmp_path, caplog):
    with (
        patch("cloudtriage.cli.run_audits", return_value=outcome([make_finding()])),
        patch(
            "cloudtriage.cli.generate_reports",
            side_effect=ConfigurationError("No se encontró una fuente"),
        ),
    ):
        assert main.main(["--output-dir", str(tmp_path)]) == 2

    assert "No se encontró una fuente" in caplog.text


def test_unwritable_output_dir_exits_two(tmp_path, caplog):
    blocker = tmp_path / "fichero"
    blocker.write_text("no soy un directorio")
    with patch("cloudtriage.cli.run_audits", return_value=outcome([make_finding()])):
        assert main.main(["--output-dir", str(blocker / "reportes")]) == 2

    assert "I/O error" in caplog.text
    assert "Traceback" not in caplog.text


def test_no_findings_exits_zero(tmp_path):
    with patch("cloudtriage.cli.run_audits", return_value=outcome()):
        assert main.main(["--output-dir", str(tmp_path)]) == 0

    # Los reportes se generan aunque no haya hallazgos (evidencia del escaneo).
    assert sorted(path.suffix for path in tmp_path.iterdir()) == [
        ".csv",
        ".html",
        ".json",
        ".pdf",
    ]


SUBSCRIPTION = "00000000-0000-0000-0000-00000000000a"


def test_azure_subscription_flag_takes_precedence_over_env(monkeypatch):
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "11111111-1111-1111-1111-111111111111")

    assert main.azure_subscriptions(SUBSCRIPTION) == [SUBSCRIPTION]


def test_azure_subscription_from_env(monkeypatch):
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", SUBSCRIPTION)

    assert main.azure_subscriptions(None) == [SUBSCRIPTION]


def test_azure_without_subscription_lists_all(monkeypatch):
    monkeypatch.delenv("AZURE_SUBSCRIPTION_ID", raising=False)

    assert main.azure_subscriptions(None) is None


def test_build_auditors_passes_azure_subscription(monkeypatch):
    monkeypatch.delenv("AZURE_SUBSCRIPTION_ID", raising=False)
    with patch("cloudtriage.cli.AzureSecurityAuditor") as azure_auditor:
        auditors = main.build_auditors("azure", None, SUBSCRIPTION)

    azure_auditor.assert_called_once_with(subscription_ids=[SUBSCRIPTION])
    assert auditors == [azure_auditor.return_value]


def test_invalid_azure_subscription_exits_two(monkeypatch, caplog):
    monkeypatch.delenv("AZURE_SUBSCRIPTION_ID", raising=False)
    with patch("cloudtriage.azure_auditor.DefaultAzureCredential"):
        assert main.main(["--provider", "azure", "--azure-subscription", "x"]) == 2

    assert "Invalid Azure subscription id" in caplog.text
    assert "Traceback" not in caplog.text


def test_dry_run_forwards_azure_subscription():
    with patch("cloudtriage.cli.validate_credentials") as validate_credentials:
        args = ["--dry-run", "--provider", "azure", "--azure-subscription", "s"]
        assert main.main(args) == 0

    validate_credentials.assert_called_once_with("azure", "s")


def test_validate_credentials_checks_each_provider(monkeypatch):
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", SUBSCRIPTION)
    with (
        patch("cloudtriage.cli.AWSSecurityAuditor") as aws_auditor,
        patch("cloudtriage.cli.AzureSecurityAuditor") as azure_auditor,
    ):
        main.validate_credentials("all")

    aws_auditor.return_value.check_credentials.assert_called_once_with()
    azure_auditor.assert_called_once_with(subscription_ids=[SUBSCRIPTION])
    azure_auditor.return_value.check_credentials.assert_called_once_with()


# ---------------------------------------------------------------------------
# Errores parciales, resumen y código de salida
# ---------------------------------------------------------------------------

PARTIAL = ScanError(CloudProvider.AWS, "public-s3", "bucket-x", "AccessDenied")


def test_partial_errors_reach_reports_and_summary(tmp_path, capsys):
    with patch(
        "cloudtriage.cli.run_audits",
        return_value=outcome([make_finding(Severity.CRITICAL)], [PARTIAL]),
    ):
        assert main.main(["--format", "json", "--output-dir", str(tmp_path)]) == 0

    payload = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    assert payload["errors"] == [PARTIAL.to_dict()]
    assert payload["metadata"]["providers"] == ["AWS"]
    assert payload["metadata"]["tool_version"] == core.__version__
    assert "1 errors" in capsys.readouterr().out


def test_partial_errors_do_not_change_exit_code(tmp_path):
    with patch("cloudtriage.cli.run_audits", return_value=outcome([], [PARTIAL])):
        assert main.main(["--format", "csv", "--output-dir", str(tmp_path)]) == 0


def test_partial_errors_keep_fail_on_severity_exit_code(tmp_path):
    with patch(
        "cloudtriage.cli.run_audits",
        return_value=outcome(
            [make_finding(Severity.CRITICAL)], [PARTIAL], checks_failed=2
        ),
    ):
        args = ["--format", "csv", "--fail-on-severity", "CRITICAL"]
        assert main.main([*args, "--output-dir", str(tmp_path)]) == 1


def test_fail_on_errors_exits_two_with_partial_errors(tmp_path, caplog):
    with patch("cloudtriage.cli.run_audits", return_value=outcome([], [PARTIAL])):
        args = ["--format", "json", "--fail-on-errors"]
        assert main.main([*args, "--output-dir", str(tmp_path)]) == 2

    assert "1 partial errors" in caplog.text
    # Los reportes se generan igualmente.
    assert list(tmp_path.glob("*.json"))


@pytest.mark.parametrize(
    ("findings", "expected"), [([], 0), ([make_finding(Severity.CRITICAL)], 1)]
)
def test_fail_on_errors_without_errors_keeps_exit_code(tmp_path, findings, expected):
    with patch("cloudtriage.cli.run_audits", return_value=outcome(findings, [])):
        args = ["--format", "csv", "--fail-on-errors", "--fail-on-severity", "CRITICAL"]
        assert main.main([*args, "--output-dir", str(tmp_path)]) == expected


def test_fail_on_severity_takes_precedence_over_fail_on_errors(tmp_path):
    """Un CRITICAL real (1) no queda oculto tras un error parcial (2)."""
    with patch(
        "cloudtriage.cli.run_audits",
        return_value=outcome([make_finding(Severity.CRITICAL)], [PARTIAL]),
    ):
        args = ["--format", "csv", "--fail-on-errors", "--fail-on-severity", "CRITICAL"]
        assert main.main([*args, "--output-dir", str(tmp_path)]) == 1


def test_all_checks_failed_exits_two_and_still_writes_reports(tmp_path, caplog):
    with patch(
        "cloudtriage.cli.run_audits",
        return_value=outcome([], [PARTIAL], checks_run=3, checks_failed=3),
    ):
        assert main.main(["--format", "json", "--output-dir", str(tmp_path)]) == 2

    assert list(tmp_path.glob("*.json"))
    assert "Every check failed" in caplog.text


def test_format_summary_counts_by_severity():
    summary = main.format_summary(
        [make_finding(Severity.CRITICAL), make_finding(Severity.CRITICAL)],
        [PARTIAL],
        hidden=3,
    )

    assert summary == (
        "Summary: 2 findings (CRITICAL: 2, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0); "
        "1 errors. 3 findings excluded by --min-severity."
    )


def test_audit_outcome_all_checks_failed():
    assert outcome(checks_run=2, checks_failed=2).all_checks_failed is True
    assert outcome(checks_run=2, checks_failed=1).all_checks_failed is False
    assert outcome(checks_run=0, checks_failed=0).all_checks_failed is False


class StubAuditor:
    def __init__(self, provider, findings, errors, checks_run, checks_failed):
        self.provider = provider
        self._findings = findings
        self.errors = errors
        self.checks_run = checks_run
        self.checks_failed = checks_failed
        self.regions = ["eu-west-1"] if provider is CloudProvider.AWS else []
        self.subscription_ids = ["sub"] if provider is CloudProvider.AZURE else []

    def check_credentials(self):
        pass

    def audit(self):
        return iter(self._findings)


def test_run_audits_aggregates_auditors():
    auditors = [
        StubAuditor(CloudProvider.AWS, [make_finding()], [PARTIAL], ["a", "b"], ["a"]),
        StubAuditor(CloudProvider.AZURE, [], [], ["c"], ["c"]),
    ]
    with patch("cloudtriage.cli.build_auditors", return_value=auditors):
        result = main.run_audits("all")

    assert len(result.findings) == 1
    assert result.errors == [PARTIAL]
    assert result.providers == [CloudProvider.AWS, CloudProvider.AZURE]
    assert result.regions == ["eu-west-1"]
    assert result.azure_subscriptions == ["sub"]
    assert (result.checks_run, result.checks_failed) == (3, 2)
    assert result.all_checks_failed is False


# ---------------------------------------------------------------------------
# --regions
# ---------------------------------------------------------------------------


def test_regions_flag_is_parsed_and_forwarded(tmp_path):
    with (
        patch("cloudtriage.cli.run_audits", return_value=outcome()) as run_audits,
        patch("cloudtriage.cli.generate_reports", return_value=[]),
    ):
        args = ["--regions", "eu-west-1, us-east-1", "--output-dir", str(tmp_path)]
        assert main.main(args) == 0

    run_audits.assert_called_once_with("aws", ["eu-west-1", "us-east-1"], None)


def test_invalid_regions_exit_two_without_calling_aws(caplog):
    with patch("cloudtriage.cli.run_audits") as run_audits:
        assert main.main(["--regions", "eu_west_1"]) == 2

    run_audits.assert_not_called()
    assert "eu_west_1" in caplog.text
    assert "Traceback" not in caplog.text


# ---------------------------------------------------------------------------
# Severidades unificadas
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("severity", list(Severity))
def test_min_severity_accepts_english_values(severity, caplog):
    assert main.parse_severity(severity.value, "--min-severity") is severity
    assert "obsoleto" not in caplog.text


@pytest.mark.parametrize(
    "legacy, expected",
    [
        ("Crítico", Severity.CRITICAL),
        ("Alto", Severity.HIGH),
        ("Medio", Severity.MEDIUM),
        ("Bajo", Severity.LOW),
        ("Todos", Severity.INFO),
    ],
)
def test_legacy_spanish_values_are_mapped_with_warning(legacy, expected, caplog):
    assert main.parse_severity(legacy, "--min-severity") is expected
    assert f"--min-severity {legacy} is deprecated" in caplog.text
    assert f"use --min-severity {expected.value}" in caplog.text


@pytest.mark.parametrize("minimum, kept", [
    (Severity.INFO, 5),
    (Severity.LOW, 4),
    (Severity.MEDIUM, 3),
    (Severity.HIGH, 2),
    (Severity.CRITICAL, 1),
])
def test_filter_findings_by_minimum(minimum, kept):
    findings = [make_finding(severity) for severity in Severity]

    assert len(main.filter_findings(findings, minimum)) == kept


@pytest.mark.parametrize("flag", ["--min-severity", "--fail-on-severity"])
def test_parser_rejects_unknown_severity(flag, capsys):
    with pytest.raises(SystemExit) as exit_info:
        main.build_parser().parse_args([flag, "URGENTE"])

    assert exit_info.value.code == 2


def test_legacy_min_severity_end_to_end(tmp_path, caplog):
    findings = [make_finding(Severity.CRITICAL), make_finding(Severity.LOW)]
    with (
        patch("cloudtriage.cli.run_audits", return_value=outcome(findings)),
        patch("cloudtriage.cli.generate_reports", return_value=[]) as generate_reports,
    ):
        args = ["--min-severity", "Alto", "--output-dir", str(tmp_path)]
        assert main.main(args) == 0

    report = generate_reports.call_args.args[0]
    assert [f.severity for f in report.findings] == [Severity.CRITICAL]
    assert "deprecated" in caplog.text


def test_legacy_fail_on_severity_is_accepted(tmp_path):
    with (
        patch("cloudtriage.cli.run_audits", return_value=outcome([make_finding(Severity.HIGH)])),
        patch("cloudtriage.cli.generate_reports", return_value=[]),
    ):
        args = ["--fail-on-severity", "Alto", "--output-dir", str(tmp_path)]
        assert main.main(args) == 1


def test_help_only_lists_english_severities():
    help_text = main.build_parser().format_help()

    assert "{CRITICAL,HIGH,MEDIUM,LOW,INFO}" in help_text
    assert "Crítico" not in help_text
