"""Compare a cloudtriage JSON report with what the Terraform lab expects.

Usage::

    terraform -chdir=lab/aws output -json > lab/aws/outputs.json
    cloudtriage --format json --output-dir reports
    python -m scripts.lab_check reports/cloudtriage_report_<stamp>.json lab/aws/outputs.json

The lab passes when every expected finding is reported, no other finding names
a lab resource (that would be a false positive) and nothing failed to be
audited. Findings about resources outside the lab are ignored.
"""

import json
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class LabResult:
    """Outcome of one comparison."""

    missing: tuple[str, ...] = ()
    unexpected: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    matched: int = 0

    @property
    def passed(self) -> bool:
        """True when nothing is missing, unexpected or unaudited."""
        return not (self.missing or self.unexpected or self.errors)


@dataclass(slots=True)
class LabExpectation:
    """What the lab's Terraform outputs say cloudtriage must find."""

    expected: set[str] = field(default_factory=set)
    resources: set[str] = field(default_factory=set)


def load_expectation(outputs_files: Iterable[Path]) -> LabExpectation:
    """Merge the ``terraform output -json`` files of one or more lab directories."""
    expectation = LabExpectation()
    for path in outputs_files:
        outputs: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        try:
            expectation.expected.update(outputs["expected_findings"]["value"])
            expectation.resources.update(outputs["lab_resources"]["value"])
        except KeyError as error:
            raise ValueError(
                f"{path} is not a lab 'terraform output -json' file (missing {error})"
            ) from None
    return expectation


def compare(report: dict[str, Any], expectation: LabExpectation) -> LabResult:
    """Compare the findings and errors of a JSON report with the lab."""
    found = {str(finding["id"]) for finding in report.get("findings", [])}
    unexpected = sorted(
        finding_id
        for finding_id in found - expectation.expected
        if any(resource in finding_id for resource in expectation.resources)
    )
    errors = [
        f"[{error['provider']}] {error['check']} {error['resource']}: {error['message']}"
        for error in report.get("errors", [])
    ]
    return LabResult(
        missing=tuple(sorted(expectation.expected - found)),
        unexpected=tuple(unexpected),
        errors=tuple(errors),
        matched=len(expectation.expected & found),
    )


def format_result(result: LabResult) -> str:
    """Human-readable summary of a comparison."""
    lines = [f"Expected findings reported: {result.matched}"]
    sections = (
        ("Missing (not detected)", result.missing),
        ("Unexpected (false positives on lab resources)", result.unexpected),
        ("Could not be audited", result.errors),
    )
    for title, items in sections:
        if items:
            lines.append(f"{title}: {len(items)}")
            lines.extend(f"  - {item}" for item in items)
    if any("-iam-mfa-" in item for item in result.missing):
        lines.append(
            "Hint: AWS refreshes the IAM credential report at most every 4 hours; "
            "a user created after the last report shows up in the next one."
        )
    lines.append("PASS" if result.passed else "FAIL")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point: ``python -m scripts.lab_check REPORT.json OUTPUTS.json...``."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) < 2:
        print(__doc__)
        return 2
    report = json.loads(Path(args[0]).read_text(encoding="utf-8"))
    result = compare(report, load_expectation(Path(arg) for arg in args[1:]))
    print(format_result(result))
    return 0 if result.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
