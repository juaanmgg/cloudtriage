"""Contracts for report generators."""

from abc import ABC, abstractmethod
from pathlib import Path

from cloudtriage.core.models import ScanReport

REPORT_PREFIX = "cloudtriage_report"


class BaseReporter(ABC):
    """Contract implemented by each report format."""

    extension: str

    @abstractmethod
    def generate(self, report: ScanReport, output_dir: Path) -> Path:
        """Generate a report and return its path."""

    def report_path(self, report: ScanReport, output_dir: Path) -> Path:
        """Build ``cloudtriage_report_<UTC timestamp>.<ext>`` inside output_dir."""
        stamp = report.metadata.generated_at.strftime("%Y%m%d_%H%M%S")
        return output_dir / f"{REPORT_PREFIX}_{stamp}.{self.extension}"
