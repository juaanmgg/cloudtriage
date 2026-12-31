import csv
import json
from datetime import UTC, datetime
from typing import ClassVar
from unittest.mock import patch

import pytest
from fontTools.colorLib.builder import buildCOLR, buildCPAL
from fontTools.ttLib import TTFont
from fpdf import FPDF

from cloudtriage.core.exceptions import ConfigurationError
from cloudtriage.core.models import (
    CloudProvider,
    Finding,
    ScanError,
    ScanMetadata,
    ScanReport,
    Severity,
)
from cloudtriage.reporters import CSVReporter, JSONReporter, PDFReporter
from cloudtriage.reporters.pdf_reporter import FONT_CANDIDATES

GENERATED_AT = datetime(2026, 11, 13, 8, 30, tzinfo=UTC)


def sample_findings() -> tuple[Finding, ...]:
    return (
        Finding(
            id="finding-1",
            provider=CloudProvider.AWS,
            service="IAM",
            resource="Usuario: ágil",
            severity=Severity.HIGH,
            description="Descripción con tilde",
            timestamp=datetime(2026, 11, 13, tzinfo=UTC),
            remediation="Activa MFA",
            check_id="iam-mfa",
        ),
    )


def sample_errors() -> tuple[ScanError, ...]:
    return (
        ScanError(
            CloudProvider.AWS, "open-ports", "ap-south-2", "UnauthorizedOperation"
        ),
    )


def sample_report(findings=None, errors=None) -> ScanReport:
    return ScanReport(
        metadata=ScanMetadata(
            tool_version="9.9.9",
            generated_at=GENERATED_AT,
            providers=(CloudProvider.AWS,),
            regions=("eu-west-1", "us-east-1"),
        ),
        findings=sample_findings() if findings is None else findings,
        errors=sample_errors() if errors is None else errors,
    )


def test_report_file_name_uses_metadata_utc_timestamp(tmp_path):
    report_path = CSVReporter().generate(sample_report(), tmp_path)

    assert report_path.name == "cloudtriage_report_20261113_083000.csv"


def test_csv_reporter_writes_typed_finding_fields(tmp_path):
    report_path = CSVReporter().generate(sample_report(), tmp_path)

    with report_path.open(encoding="utf-8", newline="") as report_file:
        rows = list(csv.DictReader(report_file))

    assert len(rows) == 1  # los errores no se escriben en el CSV
    assert rows[0]["id"] == "finding-1"
    assert rows[0]["provider"] == "AWS"
    assert rows[0]["severity"] == "HIGH"
    assert rows[0]["remediation"] == "Activa MFA"
    assert rows[0]["check_id"] == "iam-mfa"
    assert rows[0]["timestamp"] == "2026-11-13T00:00:00+00:00"


def test_json_reporter_writes_metadata_findings_and_errors(tmp_path):
    report_path = JSONReporter().generate(sample_report(), tmp_path)

    payload = json.loads(report_path.read_text(encoding="utf-8"))

    assert set(payload) == {"metadata", "findings", "errors"}
    assert payload["metadata"] == {
        "tool_version": "9.9.9",
        "generated_at": "2026-11-13T08:30:00+00:00",
        "providers": ["AWS"],
        "regions": ["eu-west-1", "us-east-1"],
        "azure_subscriptions": [],
        "grade": "C*",
        "hidden_findings": 0,
    }
    finding = payload["findings"][0]
    assert finding["provider"] == "AWS"
    assert finding["severity"] == "HIGH"
    assert finding["description"] == "Descripción con tilde"
    assert finding["timestamp"] == "2026-11-13T00:00:00+00:00"
    assert finding["check_id"] == "iam-mfa"
    assert payload["errors"] == [
        {
            "provider": "AWS",
            "check": "open-ports",
            "resource": "ap-south-2",
            "message": "UnauthorizedOperation",
        }
    ]


def test_json_reporter_writes_empty_lists(tmp_path):
    report_path = JSONReporter().generate(
        sample_report(findings=(), errors=()), tmp_path
    )

    payload = json.loads(report_path.read_text(encoding="utf-8"))

    assert payload["findings"] == []
    assert payload["errors"] == []


def test_pdf_reporter_supports_unicode_text(tmp_path):
    report_path = PDFReporter().generate(sample_report(), tmp_path)

    assert report_path.exists()
    assert report_path.read_bytes().startswith(b"%PDF")


def test_pdf_text_is_drawn_with_an_emoji_font(tmp_path, monkeypatch):
    """Una fuente de color (Segoe UI Emoji) no puede dejar la página en blanco.

    fpdf2 solo dibuja los glifos de la tabla COLR y vacía las letras. Lo hace
    con fuentes Type3, sin incrustar los contornos (FontFile2).
    """
    font = TTFont(PDFReporter._font_path())
    font["COLR"] = buildCOLR({"Z": [("Z", 0)]}, version=0)
    font["CPAL"] = buildCPAL([[(1.0, 0.0, 0.0, 1.0)]])
    path = tmp_path / "emoji.ttf"
    font.save(path)
    monkeypatch.setenv("CSPM_PDF_FONT", str(path))

    pdf = PDFReporter().generate(sample_report(), tmp_path).read_bytes()

    assert b"/FontFile2" in pdf
    assert b"/Type3" not in pdf


def test_emoji_fonts_are_not_chosen_by_default():
    assert not [font for font in FONT_CANDIDATES if "emj" in font.name.lower()]


class RecordingFPDF(FPDF):
    """FPDF that remembers every text written to a cell."""

    texts: ClassVar[list[str]] = []

    @staticmethod
    def _record(args, kwargs) -> None:
        # Firma de FPDF: cell(w, h, text, ...) / multi_cell(w, h, text, ...)
        text = kwargs.get("text", args[2] if len(args) > 2 else "")
        RecordingFPDF.texts.append(str(text))

    def cell(self, *args, **kwargs):
        self._record(args, kwargs)
        return super().cell(*args, **kwargs)

    def multi_cell(self, *args, **kwargs):
        self._record(args, kwargs)
        return super().multi_cell(*args, **kwargs)


def _pdf_texts(report: ScanReport, tmp_path) -> list[str]:
    RecordingFPDF.texts = []
    with patch("cloudtriage.reporters.pdf_reporter.FPDF", RecordingFPDF):
        PDFReporter().generate(report, tmp_path)
    return RecordingFPDF.texts


def test_pdf_reporter_writes_errors_section_last(tmp_path):
    texts = _pdf_texts(sample_report(), tmp_path)

    section = texts.index("Errors during the scan")
    assert section > max(
        index for index, text in enumerate(texts) if "Usuario: ágil" in text
    )
    assert any(
        "open-ports" in text and "ap-south-2" in text for text in texts[section:]
    )


def test_pdf_reporter_omits_errors_section_without_errors(tmp_path):
    texts = _pdf_texts(sample_report(errors=()), tmp_path)

    assert "Errors during the scan" not in texts


def test_pdf_reporter_without_findings_says_so(tmp_path):
    texts = _pdf_texts(sample_report(findings=(), errors=()), tmp_path)

    assert "No findings." in texts


# ---------------------------------------------------------------------------
# Selección de fuente del PDF
# ---------------------------------------------------------------------------


def test_pdf_font_can_be_overridden_with_env_var(tmp_path, monkeypatch):
    font = tmp_path / "MiFuente.ttf"
    font.write_bytes(b"ttf")
    monkeypatch.setenv("CSPM_PDF_FONT", str(font))

    assert PDFReporter._font_path() == font


def test_pdf_font_override_must_exist(tmp_path, monkeypatch):
    monkeypatch.setenv("CSPM_PDF_FONT", str(tmp_path / "no-existe.ttf"))

    with pytest.raises(ConfigurationError, match="CSPM_PDF_FONT"):
        PDFReporter._font_path()


def test_pdf_font_missing_raises_configuration_error_with_fix(monkeypatch):
    monkeypatch.delenv("CSPM_PDF_FONT", raising=False)
    monkeypatch.setattr("cloudtriage.reporters.pdf_reporter.FONT_CANDIDATES", ())

    with pytest.raises(ConfigurationError) as error:
        PDFReporter._font_path()

    message = str(error.value)
    assert "fonts-dejavu-core" in message
    assert "CSPM_PDF_FONT" in message


def test_cli_without_font_exits_two_but_csv_still_works(tmp_path, monkeypatch, caplog):
    from cloudtriage import cli as main

    monkeypatch.delenv("CSPM_PDF_FONT", raising=False)
    monkeypatch.setattr("cloudtriage.reporters.pdf_reporter.FONT_CANDIDATES", ())
    outcome = main.AuditOutcome(providers=[CloudProvider.AWS], checks_run=1)

    with patch("cloudtriage.cli.run_audits", return_value=outcome):
        assert main.main(["--format", "pdf", "--output-dir", str(tmp_path)]) == 2
        assert "fonts-dejavu-core" in caplog.text
        assert "Traceback" not in caplog.text
        assert main.main(["--format", "csv", "--output-dir", str(tmp_path)]) == 0
