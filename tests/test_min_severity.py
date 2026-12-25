"""--min-severity filtra lo que se lista, no la nota, y cada informe lo dice."""

import csv
import json
import re
from datetime import UTC, datetime
from unittest.mock import patch

import pytest

from cloudtriage import cli
from cloudtriage.core.models import CloudProvider, Finding, ScanError, Severity
from cloudtriage.reporters.pdf_reporter import FPDF

NOTICE_HIGH = "5 findings are not listed because of --min-severity (HIGH: 5)."


def finding(severity, index=0):
    return Finding(
        id=f"aws-iam-mfa-{index}",
        provider=CloudProvider.AWS,
        service="IAM",
        resource=f"user-{index}",
        severity=severity,
        description="detalle",
        timestamp=datetime(2026, 12, 25, tzinfo=UTC),
        check_id="iam-mfa",
    )


def run(tmp_path, report_format, severities, *args, errors=()):
    """Ejecuta la CLI con esos hallazgos y devuelve la ruta del informe."""
    outcome = cli.AuditOutcome(
        findings=[finding(s, i) for i, s in enumerate(severities)],
        errors=list(errors),
        providers=[CloudProvider.AWS],
        checks_run=2,
        checks_failed=len(errors),
    )
    with patch("cloudtriage.cli.run_audits", return_value=outcome):
        code = cli.main(["--format", report_format, "--output-dir", str(tmp_path), *args])
    assert code == 0
    return next(tmp_path.glob(f"*.{report_format}"))


def html(tmp_path, severities, *args):
    return run(tmp_path, "html", severities, *args).read_text(encoding="utf-8")


def metadata(tmp_path, severities, *args, **kwargs):
    path = run(tmp_path, "json", severities, *args, **kwargs)
    return json.loads(path.read_text(encoding="utf-8"))["metadata"]


def rows(tmp_path, severities, *args, **kwargs):
    path = run(tmp_path, "csv", severities, *args, **kwargs)
    with path.open(encoding="utf-8", newline="") as report_file:
        return list(csv.DictReader(report_file))


def pdf_texts(tmp_path, severities, *args):
    texts = []

    class Recorder(FPDF):
        def cell(self, *a, **k):
            texts.append(str(k.get("text", a[2] if len(a) > 2 else "")))
            return super().cell(*a, **k)

        def multi_cell(self, *a, **k):
            texts.append(str(k.get("text", a[2] if len(a) > 2 else "")))
            return super().multi_cell(*a, **k)

    with patch("cloudtriage.reporters.pdf_reporter.FPDF", Recorder):
        run(tmp_path, "pdf", severities, *args)
    return texts


ONLY_CRITICAL = ("--min-severity", "CRITICAL")
FIVE_HIGH = [Severity.HIGH] * 5
PARTIAL = ScanError(CloudProvider.AWS, "public-s3", "bucket-x", "AccessDenied")


def test_html_grade_counts_hidden_findings(tmp_path):
    page = html(tmp_path, FIVE_HIGH, *ONLY_CRITICAL)

    assert 'class="grade grade-D"' in page
    assert NOTICE_HIGH in page
    assert "The grade counts every finding, listed or not." in page
    assert "No problems found" not in page
    assert "No findings at the selected severity or above." in page
    assert "user-0" not in page


def test_html_lists_the_visible_ones_and_says_what_is_hidden(tmp_path):
    severities = [Severity.CRITICAL, Severity.HIGH, Severity.LOW, Severity.LOW]
    page = html(tmp_path, severities, *ONLY_CRITICAL)

    assert 'class="grade grade-F"' in page
    assert "3 findings are not listed because of --min-severity (HIGH: 1, LOW: 2)." in page
    assert "user-0" in page
    assert "user-1" not in page
    # Los títulos no prometen una lista completa.
    assert "Listed findings" in page
    assert "Listed fixes, step by step" in page
    assert "All findings" not in page
    assert "Every fix" not in page


@pytest.mark.parametrize("args", [(), ("--min-severity", "HIGH")])
def test_nothing_is_said_when_nothing_is_hidden(tmp_path, args):
    page = html(tmp_path, FIVE_HIGH, *args)
    assert "--min-severity" not in page
    assert "All findings" in page
    assert "Every fix, step by step" in page
    assert len(rows(tmp_path, FIVE_HIGH, *args)) == 5
    assert not any("--min-severity" in text for text in pdf_texts(tmp_path, FIVE_HIGH, *args))


def test_a_clean_account_still_gets_grade_a(tmp_path):
    page = html(tmp_path, [], *ONLY_CRITICAL)

    assert 'class="grade grade-A"' in page
    assert "No problems found" in page


@pytest.mark.parametrize(
    "severities, args, grade, hidden",
    [
        (FIVE_HIGH, ONLY_CRITICAL, "D", 5),
        (FIVE_HIGH, (), "D", 0),
        ([Severity.MEDIUM, Severity.CRITICAL], ONLY_CRITICAL, "F", 1),
        ([], ONLY_CRITICAL, "A", 0),
    ],
)
def test_json_metadata_has_the_grade_and_the_hidden_count(
    tmp_path, severities, args, grade, hidden
):
    data = metadata(tmp_path, severities, *args)

    assert (data["grade"], data["hidden_findings"]) == (grade, hidden)


@pytest.mark.parametrize("severities, grade", [([], "A*"), (FIVE_HIGH, "D*")])
def test_json_grade_has_the_asterisk_of_an_incomplete_audit(tmp_path, severities, grade):
    """Una A de una auditoría incompleta no puede pasar por una A."""
    assert metadata(tmp_path, severities, errors=[PARTIAL])["grade"] == grade


def test_pdf_with_listed_and_hidden_findings(tmp_path):
    texts = pdf_texts(tmp_path, [Severity.CRITICAL, *FIVE_HIGH], *ONLY_CRITICAL)

    assert NOTICE_HIGH in texts
    assert any("user-0" in text for text in texts)


def test_csv_notice_row_with_partial_errors(tmp_path):
    [notice] = rows(tmp_path, FIVE_HIGH, *ONLY_CRITICAL, errors=[PARTIAL])

    assert notice["id"] == "cloudtriage-hidden-findings"


def test_pdf_says_how_many_are_hidden(tmp_path):
    texts = pdf_texts(tmp_path, FIVE_HIGH, *ONLY_CRITICAL)

    assert NOTICE_HIGH in texts
    assert "No findings at the selected severity or above." in texts
    assert "No findings." not in texts


def test_csv_ends_with_a_notice_row(tmp_path):
    severities = [Severity.CRITICAL, *FIVE_HIGH]
    listed, notice = rows(tmp_path, severities, *ONLY_CRITICAL)

    assert listed["id"] == "aws-iam-mfa-0"
    assert notice["id"] == notice["check_id"] == "cloudtriage-hidden-findings"
    assert notice["severity"] == "INFO"
    assert notice["description"] == NOTICE_HIGH
    assert re.match(r"\d{4}-\d\d-\d\dT", notice["timestamp"])
    assert None not in notice.values()


def test_one_hidden_finding_is_singular(tmp_path):
    page = html(tmp_path, [Severity.LOW], *ONLY_CRITICAL)

    assert "1 finding is not listed because of --min-severity (LOW: 1)." in page
    assert 'class="grade grade-A"' in page
    assert "No problems found" not in page
