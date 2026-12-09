"""Command-line interface for the multi-cloud CSPM auditor."""

import argparse
import logging
import os
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from cloudtriage.azure_auditor import AzureSecurityAuditor
from cloudtriage.core import __version__
from cloudtriage.core.base import BaseAuditor
from cloudtriage.core.exceptions import CSPMError
from cloudtriage.core.logger import setup_logging
from cloudtriage.core.models import (
    CloudProvider,
    Finding,
    ScanError,
    ScanMetadata,
    ScanReport,
    Severity,
)
from cloudtriage.cspm_auditor import AWSSecurityAuditor, parse_regions
from cloudtriage.reporters import (
    CSVReporter,
    HTMLReporter,
    JSONReporter,
    PDFReporter,
)
from cloudtriage.reporters.base import BaseReporter

# Valores antiguos en español: se siguen aceptando con un aviso de deprecación.
LEGACY_SEVERITIES = {
    "Crítico": Severity.CRITICAL,
    "Alto": Severity.HIGH,
    "Medio": Severity.MEDIUM,
    "Bajo": Severity.LOW,
    "Todos": Severity.INFO,
}
SEVERITY_NAMES = tuple(severity.value for severity in Severity)
SEVERITY_METAVAR = "{" + ",".join(SEVERITY_NAMES) + "}"
SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
REPORTERS: dict[str, BaseReporter] = {
    "csv": CSVReporter(),
    "json": JSONReporter(),
    "pdf": PDFReporter(),
    "html": HTMLReporter(),
}
LOGGER = logging.getLogger(__name__)


def build_parser() -> argparse.ArgumentParser:
    """Construye el parser de argumentos de la CLI."""
    parser = argparse.ArgumentParser(
        prog="cloudtriage",
        description="Auditoría de seguridad CSPM para AWS y Azure.",
    )
    parser.add_argument(
        "--provider",
        choices=("aws", "azure", "all"),
        default="aws",
        help="Proveedor que se auditará (por defecto: aws).",
    )
    parser.add_argument(
        "--format",
        dest="report_format",
        choices=("csv", "pdf", "json", "html", "all"),
        default="all",
        help="Formato de los reportes (por defecto: all).",
    )
    parser.add_argument(
        "--min-severity",
        choices=SEVERITY_NAMES + tuple(LEGACY_SEVERITIES),
        default=Severity.INFO.value,
        metavar=SEVERITY_METAVAR,
        help=(
            "Severidad mínima incluida en los reportes (por defecto: INFO, es "
            "decir, todos los hallazgos)."
        ),
    )
    parser.add_argument(
        "--regions",
        default=None,
        metavar="REGION[,REGION...]",
        help=(
            "Regiones de AWS a auditar en los checks regionales (EC2), separadas "
            "por comas. Por defecto: todas las regiones habilitadas en la cuenta."
        ),
    )
    parser.add_argument(
        "--azure-subscription",
        default=None,
        metavar="SUBSCRIPTION_ID",
        help=(
            "Suscripción de Azure a auditar. Por defecto: AZURE_SUBSCRIPTION_ID o, "
            "si no está definida, todas las suscripciones accesibles."
        ),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("."),
        help="Directorio de destino de los reportes (por defecto: .).",
    )
    parser.add_argument(
        "--fail-on-severity",
        choices=SEVERITY_NAMES + tuple(LEGACY_SEVERITIES),
        default=None,
        metavar=SEVERITY_METAVAR,
        help="Devuelve código 1 si aparece esta severidad o una superior.",
    )
    parser.add_argument(
        "--fail-on-errors",
        action="store_true",
        help=(
            "Devuelve código 2 si algún recurso, región o check no se pudo "
            "auditar (errores parciales), aunque no haya hallazgos."
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Valida credenciales sin auditar recursos ni generar reportes.",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Habilita logging detallado.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Muestra la versión y sale.",
    )
    return parser


@dataclass
class AuditOutcome:
    """Resultado agregado de todas las auditorías ejecutadas."""

    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    providers: list[CloudProvider] = field(default_factory=list)
    regions: list[str] = field(default_factory=list)
    azure_subscriptions: list[str] = field(default_factory=list)
    checks_run: int = 0
    checks_failed: int = 0

    @property
    def all_checks_failed(self) -> bool:
        """True si se ejecutó al menos un check y fallaron todos."""
        return self.checks_run > 0 and self.checks_failed >= self.checks_run


def azure_subscriptions(flag_value: str | None) -> list[str] | None:
    """Suscripción de --azure-subscription, o de AZURE_SUBSCRIPTION_ID.

    ``None`` indica que se auditan todas las suscripciones accesibles.
    """
    value = flag_value or os.getenv("AZURE_SUBSCRIPTION_ID")
    return [value] if value else None


def build_azure_auditor(subscription: str | None) -> AzureSecurityAuditor:
    """Instancia el auditor de Azure con la suscripción configurada."""
    return AzureSecurityAuditor(subscription_ids=azure_subscriptions(subscription))


def build_auditors(
    provider: str,
    regions: Sequence[str] | None = None,
    azure_subscription: str | None = None,
) -> list[BaseAuditor]:
    """Instancia los auditores del proveedor seleccionado."""
    auditors: list[BaseAuditor] = []
    if provider in ("aws", "all"):
        auditors.append(AWSSecurityAuditor(regions=regions))
    if provider in ("azure", "all"):
        auditors.append(build_azure_auditor(azure_subscription))
    return auditors


def run_audits(
    provider: str,
    regions: Sequence[str] | None = None,
    azure_subscription: str | None = None,
) -> AuditOutcome:
    """Ejecuta las auditorías seleccionadas y agrega hallazgos y errores."""
    outcome = AuditOutcome()
    for auditor in build_auditors(provider, regions, azure_subscription):
        outcome.findings.extend(auditor.audit())
        outcome.errors.extend(auditor.errors)
        outcome.providers.append(auditor.provider)
        outcome.regions.extend(getattr(auditor, "regions", ()))
        outcome.azure_subscriptions.extend(
            getattr(auditor, "subscription_ids", ())
        )
        checks_run = set(auditor.checks_run)
        outcome.checks_run += len(checks_run)
        outcome.checks_failed += len(checks_run & set(auditor.checks_failed))
    return outcome


def validate_credentials(provider: str, azure_subscription: str | None = None) -> None:
    """Validate credentials for the selected providers without auditing."""
    if provider in ("aws", "all"):
        AWSSecurityAuditor().check_credentials()
    if provider in ("azure", "all"):
        build_azure_auditor(azure_subscription).check_credentials()


def parse_severity(value: str, flag: str) -> Severity:
    """Convierte el valor de un flag de severidad, aceptando los antiguos."""
    if value in LEGACY_SEVERITIES:
        severity = LEGACY_SEVERITIES[value]
        LOGGER.warning(
            "%s %s está obsoleto; usa %s %s. Los valores en español se "
            "eliminarán en una versión futura.",
            flag,
            value,
            flag,
            severity.value,
        )
        return severity
    return Severity(value)


def filter_findings(
    findings: Sequence[Finding], minimum_severity: Severity
) -> list[Finding]:
    """Filtra hallazgos sin convertirlos a diccionarios intermedios."""
    minimum_level = SEVERITY_RANK[minimum_severity]
    return [
        finding
        for finding in findings
        if SEVERITY_RANK[finding.severity] >= minimum_level
    ]


def generate_reports(
    report: ScanReport,
    report_format: str,
    output_dir: Path,
) -> list[Path]:
    """Dispatch the scan report to the selected report generators."""
    formats = (
        ("csv", "pdf", "json", "html") if report_format == "all" else (report_format,)
    )
    return [
        REPORTERS[format_name].generate(report, output_dir) for format_name in formats
    ]


def format_summary(
    findings: Sequence[Finding], errors: Sequence[ScanError], hidden: int = 0
) -> str:
    """Resumen final: hallazgos por severidad y número de errores."""
    counts = Counter(finding.severity for finding in findings)
    by_severity = ", ".join(
        f"{severity.value}: {counts.get(severity, 0)}" for severity in Severity
    )
    summary = (
        f"Resumen: {len(findings)} hallazgos ({by_severity}); "
        f"{len(errors)} errores."
    )
    if hidden:
        summary += f" {hidden} hallazgos excluidos por --min-severity."
    return summary


def _severity_at_least(findings: Sequence[Finding], threshold: Severity) -> bool:
    threshold_level = SEVERITY_RANK[threshold]
    return any(
        SEVERITY_RANK[finding.severity] >= threshold_level for finding in findings
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Punto de entrada de la CLI.

    Códigos de salida: 0 (correcto), 1 (umbral de ``--fail-on-severity``
    alcanzado) y 2 (error de configuración, credenciales u operativo).
    Los errores esperados se muestran como un mensaje de una línea; la traza
    completa solo aparece con ``--verbose``.
    """
    args = build_parser().parse_args(argv)
    setup_logging(args.verbose)
    try:
        return _run(args)
    except CSPMError as error:
        LOGGER.error("%s", error, exc_info=args.verbose)
        return 2
    except OSError as error:
        LOGGER.error(
            "Error de E/S escribiendo los reportes: %s", error, exc_info=args.verbose
        )
        return 2


def _run(args: argparse.Namespace) -> int:
    """Ejecuta la auditoría y genera los reportes; puede lanzar CSPMError."""
    if args.dry_run:
        validate_credentials(args.provider, args.azure_subscription)
        print("Credenciales válidas")
        return 0
    min_severity = parse_severity(args.min_severity, "--min-severity")
    fail_on = (
        parse_severity(args.fail_on_severity, "--fail-on-severity")
        if args.fail_on_severity
        else None
    )
    regions = parse_regions(args.regions)
    if regions and args.provider == "azure":
        LOGGER.warning("--regions solo aplica a AWS; se ignora con --provider azure.")
    outcome = run_audits(args.provider, regions, args.azure_subscription)

    should_fail = fail_on is not None and _severity_at_least(
        outcome.findings, fail_on
    )
    findings = filter_findings(outcome.findings, min_severity)
    if not findings:
        print("No se encontraron hallazgos para los filtros seleccionados.")

    report = ScanReport(
        metadata=ScanMetadata(
            tool_version=__version__,
            generated_at=datetime.now(UTC),
            providers=tuple(outcome.providers),
            regions=tuple(outcome.regions),
            azure_subscriptions=tuple(outcome.azure_subscriptions),
        ),
        findings=tuple(findings),
        errors=tuple(outcome.errors),
    )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for report_path in generate_reports(report, args.report_format, args.output_dir):
        print(f"Reporte generado: {report_path}")

    print(
        format_summary(
            findings, outcome.errors, len(outcome.findings) - len(findings)
        )
    )
    if outcome.all_checks_failed:
        LOGGER.error(
            "Todos los checks fallaron; la auditoría no es concluyente "
            "(revisa la sección de errores de los reportes)."
        )
        return 2
    # Precedencia: una exposición real (1) pesa más que una auditoría
    # incompleta (2 con --fail-on-errors); ambas hacen fallar el job.
    if should_fail:
        return 1
    if args.fail_on_errors and outcome.errors:
        LOGGER.error(
            "La auditoría no es completa: %d errores parciales (--fail-on-errors).",
            len(outcome.errors),
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
