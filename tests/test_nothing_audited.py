"""Si fallan todos los checks, ningún informe puede sonar a «todo bien»."""

import json
from datetime import UTC, datetime
from unittest.mock import patch

import pytest

from cloudtriage import cli
from cloudtriage.core.models import CloudProvider, Finding, ScanError, Severity
from cloudtriage.reporters.pdf_reporter import FPDF

DENIED = ScanError(CloudProvider.AWS, "public-s3", "*", "AccessDenied")
EMPTY = "Nothing could be audited"


def finding(name, severity):
    return Finding(
        id=name,
        provider=CloudProvider.AWS,
        service="svc",
        resource=name,
        severity=severity,
        description="detalle",
        timestamp=datetime(2026, 12, 26, tzinfo=UTC),
        check_id="iam-mfa",
    )


def run(tmp_path, report_format, findings=(), checks_failed=3, args=()):
    outcome = cli.AuditOutcome(
        findings=list(findings),
        errors=[DENIED],
        providers=[CloudProvider.AWS],
        checks_run=3,
        checks_failed=checks_failed,
    )
    with patch("cloudtriage.cli.run_audits", return_value=outcome):
        code = cli.main(["--format", report_format, "--output-dir", str(tmp_path), *args])
    return code, next(tmp_path.glob(f"*.{report_format}"))


def test_html_has_no_grade_and_says_why(tmp_path, capsys):
    code, path = run(tmp_path, "html")
    page = path.read_text(encoding="utf-8")

    assert code == 2
    assert 'class="grade grade-None"' in page
    assert f'aria-label="Grade {EMPTY}"' in page
    assert f"{EMPTY}, so this report does not say whether the account is safe." in page
    assert "Good: only minor improvements" not in page
    assert "No problems found" not in page
    assert ">None" not in page
    assert "No findings" not in capsys.readouterr().out


def test_json_grade_is_null(tmp_path):
    _, path = run(tmp_path, "json")

    assert json.loads(path.read_text(encoding="utf-8"))["metadata"]["grade"] is None


def test_pdf_says_so(tmp_path):
    texts = []

    class Recorder(FPDF):
        def cell(self, *a, **k):
            texts.append(str(k.get("text", a[2] if len(a) > 2 else "")))
            return super().cell(*a, **k)

    with patch("cloudtriage.reporters.pdf_reporter.FPDF", Recorder):
        run(tmp_path, "pdf")

    assert f"{EMPTY}." in texts
    assert "No findings." not in texts


@pytest.mark.parametrize("args", [(), ("--min-severity", "CRITICAL")])
def test_findings_keep_the_grade_even_if_every_check_failed(tmp_path, args):
    """Un check puede fallar después de encontrar algo: eso no se calla."""
    _, path = run(tmp_path, "json", [finding("a", Severity.HIGH)], args=args)

    assert json.loads(path.read_text(encoding="utf-8"))["metadata"]["grade"] == "C*"


def test_one_finished_check_is_enough_for_a_grade(tmp_path):
    _, path = run(tmp_path, "json", checks_failed=2)

    assert json.loads(path.read_text(encoding="utf-8"))["metadata"]["grade"] == "A*"
