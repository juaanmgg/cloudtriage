"""Turn a flat list of findings into what a non-expert reads first.

Pure functions, no I/O: the overall grade and the list of fixes (findings
grouped by ``check_id``) ordered by urgency.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

from cloudtriage.catalog import CHECK_IDS
from cloudtriage.core.models import Finding, ScanReport, Severity

Grade = Literal["A", "B", "C", "D", "F"]

SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)
# With 3 or more HIGH findings the grade drops from C to D.
HIGH_FINDINGS_FOR_D = 3
TOP_FIXES = 5


@dataclass(frozen=True, slots=True)
class Fix:
    """One thing to fix: every finding of the same kind, worst first."""

    check_id: str
    severity: Severity
    findings: tuple[Finding, ...]


def overall_grade(findings: Iterable[Finding]) -> Grade:
    """A–F from the worst severity found (see ``docs/decisions.md``).

    A: nothing above LOW · B: worst is MEDIUM · C: 1–2 HIGH ·
    D: 3 or more HIGH · F: any CRITICAL.
    """
    severities = [finding.severity for finding in findings]
    if Severity.CRITICAL in severities:
        return "F"
    high = severities.count(Severity.HIGH)
    if high >= HIGH_FINDINGS_FOR_D:
        return "D"
    if high:
        return "C"
    if Severity.MEDIUM in severities:
        return "B"
    return "A"


def report_grade(report: ScanReport) -> Grade | None:
    """Grade of the whole audit, with the findings the report does not list.

    None if nothing could be audited. Reports add an asterisk to it if
    ``report.errors`` is not empty.
    """
    findings = (*report.findings, *report.hidden)
    if not report.audited and not findings:
        return None
    return overall_grade(findings)


def hidden_notice(report: ScanReport) -> str:
    """Sentence saying how many findings are not listed, or "" if none."""
    if not report.hidden:
        return ""
    total = len(report.hidden)
    subject = "1 finding is" if total == 1 else f"{total} findings are"
    by_severity = ", ".join(
        f"{severity.value}: {count}"
        for severity, count in severity_counts(report.hidden).items()
        if count
    )
    return f"{subject} not listed because of --min-severity ({by_severity})."


def severity_counts(findings: Iterable[Finding]) -> dict[Severity, int]:
    """Number of findings per severity, every level present (zero included)."""
    counts = dict.fromkeys(SEVERITY_ORDER, 0)
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def group_fixes(findings: Sequence[Finding]) -> list[Fix]:
    """Group findings by ``check_id`` and order the groups by urgency.

    Order: worst severity in the group, then the priority of the check in
    :data:`cloudtriage.catalog.CHECK_IDS` (unknown checks last, by id). Inside
    a group, findings keep the worst first and then the auditor's order.
    """
    groups: dict[str, list[Finding]] = {}
    for finding in findings:
        groups.setdefault(finding.check_id, []).append(finding)
    fixes = [
        Fix(
            check_id=check_id,
            severity=min(
                (finding.severity for finding in members), key=SEVERITY_ORDER.index
            ),
            findings=tuple(
                sorted(members, key=lambda finding: SEVERITY_ORDER.index(finding.severity))
            ),
        )
        for check_id, members in groups.items()
    ]
    return sorted(fixes, key=_fix_order)


def _fix_order(fix: Fix) -> tuple[int, int, str]:
    priority = CHECK_IDS.index(fix.check_id) if fix.check_id in CHECK_IDS else len(CHECK_IDS)
    return SEVERITY_ORDER.index(fix.severity), priority, fix.check_id
