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
from cloudtriage.core.base import WHOLE_CHECK, BaseAuditor
from cloudtriage.core.exceptions import CSPMError, ResourceAccessError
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

# Legacy Spanish values: still accepted, with a deprecation warning.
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
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="cloudtriage",
        description="Read-only security audit for AWS and Azure.",
    )
    parser.add_argument(
        "--provider",
        choices=("aws", "azure", "all"),
        default="aws",
        help="Cloud provider to audit (default: aws).",
    )
    parser.add_argument(
        "--format",
        dest="report_format",
        choices=("csv", "pdf", "json", "html", "all"),
        default="all",
        help="Report format (default: all).",
    )
    parser.add_argument(
        "--min-severity",
        choices=SEVERITY_NAMES + tuple(LEGACY_SEVERITIES),
        default=Severity.INFO.value,
        metavar=SEVERITY_METAVAR,
        help=(
            "Lowest severity listed in the reports (default: INFO, that is, "
            "every finding). The grade always counts every finding."
        ),
    )
    parser.add_argument(
        "--regions",
        default=None,
        metavar="REGION[,REGION...]",
        help=(
            "Comma-separated AWS regions for the regional checks (EC2). "
            "Default: every region enabled in the account."
        ),
    )
    parser.add_argument(
        "--azure-subscription",
        default=None,
        metavar="SUBSCRIPTION_ID",
        help=(
            "Azure subscription to audit. Default: AZURE_SUBSCRIPTION_ID or, "
            "when it is not set, every accessible subscription."
        ),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("."),
        help="Directory where the reports are written (default: .).",
    )
    parser.add_argument(
        "--fail-on-severity",
        choices=SEVERITY_NAMES + tuple(LEGACY_SEVERITIES),
        default=None,
        metavar=SEVERITY_METAVAR,
        help="Exit with code 1 if a finding of this severity or higher appears.",
    )
    parser.add_argument(
        "--fail-on-errors",
        action="store_true",
        help=(
            "Exit with code 2 if any resource, region or check could not be "
            "audited (partial errors), even without findings."
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate credentials without auditing or writing reports.",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable detailed logging.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the version and exit.",
    )
    return parser


@dataclass
class AuditOutcome:
    """Aggregated result of every audit that ran."""

    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    providers: list[CloudProvider] = field(default_factory=list)
    regions: list[str] = field(default_factory=list)
    azure_subscriptions: list[str] = field(default_factory=list)
    checks_run: int = 0
    checks_failed: int = 0
    stopped_early: bool = False

    @property
    def checks_finished(self) -> int:
        """Checks that could audit something."""
        return self.checks_run - self.checks_failed

    @property
    def all_checks_failed(self) -> bool:
        """True when at least one check ran and every check failed."""
        return self.checks_run > 0 and self.checks_failed >= self.checks_run


def azure_subscriptions(flag_value: str | None) -> list[str] | None:
    """Subscription from --azure-subscription or AZURE_SUBSCRIPTION_ID.

    ``None`` means every accessible subscription is audited.
    """
    value = flag_value or os.getenv("AZURE_SUBSCRIPTION_ID")
    return [value] if value else None


def build_azure_auditor(subscription: str | None) -> AzureSecurityAuditor:
    """Build the Azure auditor for the configured subscription."""
    return AzureSecurityAuditor(subscription_ids=azure_subscriptions(subscription))


def build_auditors(
    provider: str,
    regions: Sequence[str] | None = None,
    azure_subscription: str | None = None,
) -> list[BaseAuditor]:
    """Build the auditors for the selected provider."""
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
    """Run the selected audits and aggregate findings and errors.

    Every credential is checked before auditing, so an invalid one aborts at
    once. If an auditor has to stop later (a session that expires), what was
    already audited is kept, the gap is recorded and the next provider runs.
    """
    auditors = build_auditors(provider, regions, azure_subscription)
    for auditor in auditors:
        try:
            auditor.check_credentials()
        except ResourceAccessError as error:
            # Not a bad credential: the service that checks it refused or failed.
            LOGGER.warning("%s Auditing anyway.", error)
    outcome = AuditOutcome()
    for auditor in auditors:
        try:
            for finding in auditor.audit():
                outcome.findings.append(finding)
        except CSPMError as error:
            stopped = set(auditor.checks_run[-1:])
            finished = set(auditor.checks_run) - set(auditor.checks_failed) - stopped
            if not (outcome.findings or outcome.checks_finished or finished):
                raise
            outcome.stopped_early = True
            auditor.record_error(
                next(iter(stopped), "audit"),
                WHOLE_CHECK,
                f"The {auditor.provider.value} audit stopped here: this check may be "
                f"incomplete and the ones after it did not run: {error}",
            )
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
    """Parse a severity flag value, accepting the legacy ones."""
    if value in LEGACY_SEVERITIES:
        severity = LEGACY_SEVERITIES[value]
        LOGGER.warning(
            "%s %s is deprecated; use %s %s. Spanish values will be "
            "removed in a future version.",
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
    """Keep the findings at or above ``minimum_severity``."""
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
    """Final summary: findings per severity and number of errors."""
    counts = Counter(finding.severity for finding in findings)
    by_severity = ", ".join(
        f"{severity.value}: {counts.get(severity, 0)}" for severity in Severity
    )
    summary = (
        f"Summary: {len(findings)} findings ({by_severity}); "
        f"{len(errors)} errors."
    )
    if hidden:
        summary += f" {hidden} findings excluded by --min-severity."
    return summary


def _severity_at_least(findings: Sequence[Finding], threshold: Severity) -> bool:
    threshold_level = SEVERITY_RANK[threshold]
    return any(
        SEVERITY_RANK[finding.severity] >= threshold_level for finding in findings
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point.

    Exit codes: 0 (success), 1 (``--fail-on-severity`` threshold reached)
    and 2 (configuration, credential or operational error). Expected errors
    are shown as a one-line message; the full traceback only appears with
    ``--verbose``.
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
            "I/O error while writing the reports: %s", error, exc_info=args.verbose
        )
        return 2


def _run(args: argparse.Namespace) -> int:
    """Run the audit and write the reports; may raise CSPMError."""
    if args.dry_run:
        validate_credentials(args.provider, args.azure_subscription)
        print("Credentials are valid")
        return 0
    min_severity = parse_severity(args.min_severity, "--min-severity")
    fail_on = (
        parse_severity(args.fail_on_severity, "--fail-on-severity")
        if args.fail_on_severity
        else None
    )
    regions = parse_regions(args.regions)
    if regions and args.provider == "azure":
        LOGGER.warning("--regions only applies to AWS; ignored with --provider azure.")
    outcome = run_audits(args.provider, regions, args.azure_subscription)

    should_fail = fail_on is not None and _severity_at_least(
        outcome.findings, fail_on
    )
    findings = filter_findings(outcome.findings, min_severity)
    if not findings and not outcome.all_checks_failed:
        print("No findings for the selected filters.")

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
        hidden=tuple(
            finding
            for finding in outcome.findings
            if SEVERITY_RANK[finding.severity] < SEVERITY_RANK[min_severity]
        ),
        audited=not outcome.all_checks_failed,
    )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for report_path in generate_reports(report, args.report_format, args.output_dir):
        print(f"Report written: {report_path}")

    print(
        format_summary(
            findings, outcome.errors, len(outcome.findings) - len(findings)
        )
    )
    if outcome.all_checks_failed:
        LOGGER.error(
            "Every check failed; the audit is inconclusive "
            "(see the errors section of the reports)."
        )
        return 2
    # Precedence: a real exposure (1) outweighs an incomplete audit (2 if it
    # stopped early or with --fail-on-errors); both fail the job.
    if should_fail:
        return 1
    if outcome.stopped_early:
        LOGGER.error(
            "The audit stopped before finishing; the reports only cover what "
            "was audited (see their errors section)."
        )
        return 2
    if args.fail_on_errors and outcome.errors:
        LOGGER.error(
            "The audit is incomplete: %d partial errors (--fail-on-errors).",
            len(outcome.errors),
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
