"""Grade and fix ordering for the HTML report."""

from datetime import UTC, datetime

import pytest

from cloudtriage.core.models import CloudProvider, Finding, Severity
from cloudtriage.triage import group_fixes, overall_grade, severity_counts


def finding(check_id: str, severity: Severity, resource: str = "r") -> Finding:
    return Finding(
        id=f"aws-{check_id}-{resource}",
        provider=CloudProvider.AWS,
        service="svc",
        resource=resource,
        severity=severity,
        description="d",
        timestamp=datetime(2026, 12, 9, tzinfo=UTC),
        check_id=check_id,
    )


@pytest.mark.parametrize(
    ("severities", "grade"),
    [
        ([], "A"),
        ([Severity.LOW, Severity.INFO], "A"),
        ([Severity.MEDIUM, Severity.LOW], "B"),
        ([Severity.HIGH], "C"),
        ([Severity.HIGH, Severity.HIGH, Severity.MEDIUM], "C"),
        ([Severity.HIGH] * 3, "D"),
        ([Severity.CRITICAL, Severity.LOW], "F"),
    ],
)
def test_overall_grade(severities, grade):
    assert overall_grade(finding("x", s, str(i)) for i, s in enumerate(severities)) == grade


def test_severity_counts_include_zeroes():
    counts = severity_counts([finding("x", Severity.HIGH), finding("y", Severity.HIGH)])

    assert counts[Severity.HIGH] == 2
    assert counts[Severity.CRITICAL] == 0
    assert list(counts) == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]


def test_fixes_group_by_check_and_order_by_severity_then_priority():
    findings = [
        finding("s3-public-access-block", Severity.MEDIUM, "b1"),
        finding("open-ssh", Severity.CRITICAL, "sg-1"),
        finding("root-mfa", Severity.CRITICAL, "123"),
        finding("open-ssh", Severity.CRITICAL, "sg-2"),
        finding("s3-public-access-block", Severity.MEDIUM, "b2"),
        finding("iam-mfa", Severity.HIGH, "ana"),
    ]

    fixes = group_fixes(findings)

    assert [fix.check_id for fix in fixes] == [
        "open-ssh",
        "root-mfa",
        "iam-mfa",
        "s3-public-access-block",
    ]
    assert [f.resource for f in fixes[0].findings] == ["sg-1", "sg-2"]


def test_group_severity_is_its_worst_finding_and_worst_comes_first():
    fixes = group_fixes(
        [
            finding("container-public", Severity.HIGH, "c1"),
            finding("container-public", Severity.CRITICAL, "c2"),
        ]
    )

    assert fixes[0].severity == Severity.CRITICAL
    assert [f.resource for f in fixes[0].findings] == ["c2", "c1"]


def test_unknown_checks_go_after_known_ones_of_the_same_severity():
    fixes = group_fixes(
        [finding("zz-custom", Severity.HIGH), finding("cloudtrail-disabled", Severity.HIGH)]
    )

    assert [fix.check_id for fix in fixes] == ["cloudtrail-disabled", "zz-custom"]
