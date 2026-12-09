"""CSV report generation."""

import csv
from pathlib import Path

from cloudtriage.core.models import Finding, ScanReport

from .base import BaseReporter

FIELDS = [
    "id",
    "provider",
    "service",
    "resource",
    "severity",
    "description",
    "remediation",
    "timestamp",
    "check_id",
]


class CSVReporter(BaseReporter):
    """Write findings as a typed, UTF-8 CSV document.

    The CSV format only contains findings; partial scan errors are available in
    the JSON and PDF reports.
    """

    extension = "csv"

    def generate(self, report: ScanReport, output_dir: Path) -> Path:
        report_path = self.report_path(report, output_dir)
        with report_path.open("w", newline="", encoding="utf-8") as report_file:
            writer = csv.DictWriter(report_file, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(self._row(finding) for finding in report.findings)
        return report_path

    @staticmethod
    def _row(finding: Finding) -> dict[str, str]:
        return {
            "id": finding.id,
            "provider": finding.provider.value,
            "service": finding.service,
            "resource": finding.resource,
            "severity": finding.severity.value,
            "description": finding.description,
            "remediation": finding.remediation,
            "timestamp": finding.timestamp.isoformat(),
            "check_id": finding.check_id,
        }
