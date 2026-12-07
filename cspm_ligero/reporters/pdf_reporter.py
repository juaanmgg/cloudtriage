"""PDF report generation with Unicode font support."""

import os
from pathlib import Path

from fpdf import FPDF

from cspm_ligero.core.exceptions import ConfigurationError
from cspm_ligero.core.models import ScanReport, Severity

from .base import BaseReporter

# Variable de entorno para forzar la fuente TTF del PDF.
FONT_ENV_VAR = "CSPM_PDF_FONT"

# Rutas candidatas ordenadas por plataforma y distribución.
# Windows primero, luego Linux/Debian, luego macOS.
_WINDOWS_FONTS = Path(r"C:\Windows\Fonts")
FONT_CANDIDATES = (
    # Windows – fuentes comunes con soporte Unicode completo
    _WINDOWS_FONTS / "seguiemj.ttf",
    _WINDOWS_FONTS / "segoeui.ttf",
    _WINDOWS_FONTS / "arial.ttf",
    # Linux – DejaVu (disponible en la mayoría de distribuciones)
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
        pdf.add_page()
        font_path = self._font_path()
        pdf.add_font("CSPMUnicode", fname=str(font_path))
        pdf.add_font("CSPMUnicode", style="B", fname=str(font_path))
        pdf.set_font("CSPMUnicode", size=16)
        pdf.cell(
            0,
            10,
            "Auditoría de Seguridad CSPM",
            new_x="LMARGIN",
            new_y="NEXT",
            align="C",
        )
        metadata = report.metadata
        pdf.set_font("CSPMUnicode", size=9)
        pdf.cell(
            0,
            6,
            f"Generado: {metadata.generated_at.isoformat()} · "
            f"versión {metadata.tool_version}",
            new_x="LMARGIN",
            new_y="NEXT",
            align="C",
        )
        pdf.ln(5)

        if not report.findings:
            pdf.set_font("CSPMUnicode", size=11)
            pdf.cell(
                0,
                8,
                "No se encontraron hallazgos.",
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
                f"Detalle: {finding.description}",
                new_x="LMARGIN",
                new_y="NEXT",
            )
            if finding.remediation:
                pdf.multi_cell(
                    0,
                    6,
                    f"Remediación: {finding.remediation}",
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
            "Errores durante el escaneo",
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.set_font("CSPMUnicode", size=10)
        pdf.multi_cell(
            0,
            5,
            "Los siguientes recursos o checks no se pudieron auditar; "
            "sus posibles hallazgos no aparecen en este reporte.",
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
                    f"{FONT_ENV_VAR}={override} no apunta a un fichero de fuente "
                    "existente. Indica la ruta a una fuente TrueType (.ttf) "
                    "con soporte Unicode."
                )
            return font
        for candidate in FONT_CANDIDATES:
            if candidate.is_file():
                return candidate
        raise ConfigurationError(
            "No se encontró una fuente TrueType compatible con Unicode para el "
            "reporte PDF. Instala DejaVu (Debian/Ubuntu: apt-get install "
            f"fonts-dejavu-core), define {FONT_ENV_VAR} con la ruta a un .ttf "
            "o usa --format csv/json."
        )
