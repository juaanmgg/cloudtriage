"""JSON report generation."""

import json
from dataclasses import asdict
from enum import Enum
from pathlib import Path

from cloudtriage.core.models import Finding, ScanReport
from cloudtriage.triage import report_grade

from .base import BaseReporter


class JSONReporter(BaseReporter):
    """Write ``{"metadata": {...}, "findings": [...], "errors": [...]}``."""

    extension = "json"

    def generate(self, report: ScanReport, output_dir: Path) -> Path:
        report_path = self.report_path(report, output_dir)
        grade = report_grade(report)
        payload = {
            "metadata": {
                **report.metadata.to_dict(),
                "grade": f"{grade}*" if grade and report.errors else grade,
                "hidden_findings": len(report.hidden),
            },
            "findings": [self._serialize(finding) for finding in report.findings],
            "errors": [error.to_dict() for error in report.errors],
        }
        with report_path.open("w", encoding="utf-8") as report_file:
            json.dump(payload, report_file, indent=2, ensure_ascii=False)
            report_file.write("\n")
        return report_path

    @staticmethod
    def _serialize(finding: Finding) -> dict[str, str]:
        serialized = asdict(finding)
        for key, value in serialized.items():
            if isinstance(value, Enum):
                serialized[key] = value.value
            elif hasattr(value, "isoformat"):
                serialized[key] = value.isoformat()
        return serialized
