"""PDF report generation with Unicode font support."""

import os
from pathlib import Path

from fpdf import FPDF

from cloudtriage.core.exceptions import ConfigurationError
from cloudtriage.core.models import ScanReport, Severity
from cloudtriage.triage import hidden_notice, report_grade

from .base import BaseReporter

# Environment variable that forces the PDF's TTF font.
FONT_ENV_VAR = "CSPM_PDF_FONT"

# Candidate paths by platform and distribution:
# Windows first, then Linux/Debian, then macOS.
_WINDOWS_FONTS = Path(r"C:\Windows\Fonts")
FONT_CANDIDATES = (
    # Windows: common fonts with full Unicode support
    _WINDOWS_FONTS / "segoeui.ttf",
    _WINDOWS_FONTS / "arial.ttf",
    # Linux: DejaVu (available in most distributions)
    Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
    Path("/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf"),
    # macOS
    Path("/System/Library/Fonts/Supplemental/Arial Unicode.ttf"),
    Path("/Library/Fonts/Arial Unicode.ttf"),
)


class PDFReporter(BaseReporter):
    """Write findings to a PDF using a Unicode-capable TrueType font."""

    extension = "pdf"

    def generate(self, report: ScanReport, output_dir: Path) -> Path:
        report_path = self.report_path(report, output_dir)
        pdf = FPDF()
        # With a color font (emoji), fpdf2 draws only its color glyphs and leaves
        # the letters blank. Without color it uses the outlines of every glyph.
        pdf.render_color_fonts = False
        pdf.add_page()
        font_path = self._font_path()
        pdf.add_font("CSPMUnicode", fname=str(font_path))
        pdf.add_font("CSPMUnicode", style="B", fname=str(font_path))
        pdf.set_font("CSPMUnicode", size=16)
        pdf.cell(
            0,
            10,
            "cloudtriage security audit",
            new_x="LMARGIN",
            new_y="NEXT",
            align="C",
        )
        metadata = report.metadata
        pdf.set_font("CSPMUnicode", size=9)
        pdf.cell(
            0,
            6,
            f"Generated: {metadata.generated_at.isoformat()} · "
            f"version {metadata.tool_version}",
            new_x="LMARGIN",
            new_y="NEXT",
            align="C",
        )
        pdf.ln(5)

        if report.hidden:
            pdf.set_font("CSPMUnicode", size=11)
            pdf.multi_cell(
                0, 6, hidden_notice(report), new_x="LMARGIN", new_y="NEXT"
            )
            pdf.ln(4)

        if not report.findings:
            if report_grade(report) is None:
                message = "Nothing could be audited."
            elif report.hidden:
                message = "No findings at the selected severity or above."
            else:
                message = "No findings."
            pdf.set_font("CSPMUnicode", size=11)
            pdf.cell(
                0,
                8,
                message,
                new_x="LMARGIN",
                new_y="NEXT",
            )

        for index, finding in enumerate(report.findings, 1):
            if finding.severity == Severity.CRITICAL:
                pdf.set_text_color(220, 53, 69)
            elif finding.severity == Severity.HIGH:
                pdf.set_text_color(253, 126, 20)
            else:
                pdf.set_text_color(0, 0, 0)
            pdf.set_font("CSPMUnicode", style="B", size=12)
            pdf.cell(
                0,
                8,
                f"{index}. [{finding.severity.value}] "
                f"{finding.service} - {finding.resource}",
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.set_text_color(0, 0, 0)
            pdf.set_font("CSPMUnicode", size=11)
            pdf.multi_cell(
                0,
                6,
                f"Detail: {finding.description}",
                new_x="LMARGIN",
                new_y="NEXT",
            )
            if finding.remediation:
                pdf.multi_cell(
                    0,
                    6,
                    f"Remediation: {finding.remediation}",
                    new_x="LMARGIN",
                    new_y="NEXT",
                )
            pdf.ln(4)

        if report.errors:
            self._write_errors(pdf, report)

        pdf.output(str(report_path))
        return report_path

    @staticmethod
    def _write_errors(pdf: FPDF, report: ScanReport) -> None:
        pdf.ln(4)
        pdf.set_text_color(0, 0, 0)
        pdf.set_font("CSPMUnicode", style="B", size=14)
        pdf.cell(
            0,
            10,
            "Errors during the scan",
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.set_font("CSPMUnicode", size=10)
        pdf.multi_cell(
            0,
            5,
            "The following resources or checks could not be audited; "
            "any findings they may have are missing from this report.",
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.ln(2)
        for error in report.errors:
            pdf.multi_cell(
                0,
                5,
                f"- [{error.provider.value}] {error.check} · {error.resource}: "
                f"{error.message}",
                new_x="LMARGIN",
                new_y="NEXT",
            )

    @staticmethod
    def _font_path() -> Path:
        """Return the TTF font: ``CSPM_PDF_FONT`` or the first known candidate."""
        override = os.getenv(FONT_ENV_VAR)
        if override:
            font = Path(override).expanduser()
            if not font.is_file():
                raise ConfigurationError(
                    f"{FONT_ENV_VAR}={override} does not point to an existing font "
                    "file. Set it to the path of a TrueType (.ttf) font "
                    "with Unicode support."
                )
            return font
        for candidate in FONT_CANDIDATES:
            if candidate.is_file():
                return candidate
        raise ConfigurationError(
            "No Unicode TrueType font was found for the PDF report. Install "
            "DejaVu (Debian/Ubuntu: apt-get install fonts-dejavu-core), set "
            f"{FONT_ENV_VAR} to the path of a .ttf, or use --format csv/json."
        )
