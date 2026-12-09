"""Regenerate the example HTML reports in docs/ from fictitious data.

Usage: python -m scripts.example_report
Never point this at real account data: docs/ is committed to the repo.
"""

from datetime import UTC, datetime
from pathlib import Path

from cloudtriage import __version__
from cloudtriage.catalog import Language
from cloudtriage.core.models import (
    CloudProvider,
    Finding,
    ScanError,
    ScanMetadata,
    ScanReport,
    Severity,
)
from cloudtriage.reporters import HTMLReporter

DOCS = Path(__file__).resolve().parents[1] / "docs"
WHEN = datetime(2026, 12, 9, 9, 30, tzinfo=UTC)
ACCOUNT = "123456789012"


def _finding(
    check_id: str,
    resource_id: str,
    severity: Severity,
    service: str,
    resource: str,
    description: str,
) -> Finding:
    return Finding(
        id=f"aws-{check_id}-{resource_id}",
        provider=CloudProvider.AWS,
        service=service,
        resource=resource,
        severity=severity,
        description=description,
        timestamp=WHEN,
        check_id=check_id,
    )


def example_report() -> ScanReport:
    """A small, plausible and entirely made-up AWS account."""
    findings = (
        _finding(
            "open-ssh",
            "eu-west-1-sg-0a1b2c3d4e5f60789",
            Severity.CRITICAL,
            "EC2",
            "Security Group: web-servers (sg-0a1b2c3d4e5f60789) [eu-west-1]",
            "Port 22 (SSH) is open to the whole internet.",
        ),
        _finding(
            "root-mfa",
            ACCOUNT,
            Severity.CRITICAL,
            "IAM",
            f"Root account: {ACCOUNT}",
            "The root account has no multi-factor authentication.",
        ),
        _finding(
            "cloudtrail-disabled",
            ACCOUNT,
            Severity.HIGH,
            "CloudTrail",
            f"Account: {ACCOUNT}",
            "No active multi-region CloudTrail trail.",
        ),
        _finding(
            "iam-mfa",
            "maria",
            Severity.HIGH,
            "IAM",
            "IAM user: maria",
            "Console user without multi-factor authentication.",
        ),
        _finding(
            "iam-mfa",
            "deploy-bot",
            Severity.HIGH,
            "IAM",
            "IAM user: deploy-bot",
            "Console user without multi-factor authentication.",
        ),
        *(
            _finding(
                "s3-public-access-block",
                name,
                Severity.MEDIUM,
                "S3",
                f"S3 bucket: {name} [eu-west-1]",
                "Block Public Access is not fully enabled for this bucket.",
            )
            for name in ("acme-invoices", "acme-backups", "acme-logs", "acme-static")
        ),
    )
    errors = (
        ScanError(
            CloudProvider.AWS,
            "open-ports",
            "ap-south-2",
            "UnauthorizedOperation: region not enabled for this role",
        ),
    )
    return ScanReport(
        metadata=ScanMetadata(
            tool_version=__version__,
            generated_at=WHEN,
            providers=(CloudProvider.AWS,),
            regions=("eu-west-1", "us-east-1", "ap-south-2"),
        ),
        findings=findings,
        errors=errors,
    )


def main() -> None:
    """Write docs/example-report.html (English) and .es.html (Spanish)."""
    report = example_report()
    outputs: dict[Language, str] = {
        "en": "example-report.html",
        "es": "example-report.es.html",
    }
    for language, name in outputs.items():
        path = DOCS / name
        path.write_text(HTMLReporter(language).render(report), encoding="utf-8")
        print(f"Escrito {path}")


if __name__ == "__main__":
    main()
