"""Run every quality check with one command, locally and in CI.

Usage::

    python -m scripts.verify

Every step runs even if an earlier one fails, so one run shows everything that
is wrong. The exit code is 1 if any step failed. Python tools are started as
modules of the current interpreter, so it works the same on Linux and Windows.
gitleaks is a separate program that must be on the PATH: without it, it fails.

Changed lines are compared with ``origin/main``: run ``git fetch origin`` first.
"""

import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True, slots=True)
class Step:
    """One check: a Python module (or a separate program) and its arguments."""

    name: str
    arguments: tuple[str, ...]
    python_module: bool = True


@dataclass(frozen=True, slots=True)
class AuditException:
    """A known vulnerability accepted until a date, with its reason.

    ``last_day`` is the last day it is accepted. After it the verification
    fails until the exception is removed or reviewed.
    """

    vulnerability: str
    reason: str
    last_day: date


AUDIT_EXCEPTIONS: tuple[AuditException, ...] = (
    AuditException(
        vulnerability="CVE-2026-137940",
        reason=(
            "pillow <= 13.0.0, no fixed release yet. The crash is in ImageMath, "
            "which neither cloudtriage nor fpdf2 uses."
        ),
        last_day=date(2027, 1, 31),
    ),
)

GITLEAKS = ("gitleaks", "git", "--no-banner", "--redact", "--verbose")

STEPS: tuple[Step, ...] = (
    Step("ruff", ("ruff", "check", ".")),
    Step("mypy", ("mypy", ".")),
    Step(
        "pytest",
        (
            "pytest",
            "--cov=cloudtriage",
            "--cov-branch",
            "--cov-report=term-missing",
            "--cov-report=xml",
            "--cov-fail-under=97",
        ),
    ),
    # Reads the coverage.xml that pytest has just written.
    Step(
        "changed lines",
        (
            "diff_cover.diff_cover_tool",
            "coverage.xml",
            "--compare-branch=origin/main",
            "--include-untracked",
            "--fail-under=90",
        ),
    ),
    # The product only: scripts/ are development tools that start other programs.
    Step("bandit", ("bandit", "--quiet", "--recursive", "cloudtriage", "main.py")),
    # Every commit, and what is staged for the next one.
    Step("secrets in history", (*GITLEAKS, "."), python_module=False),
    Step("secrets in staged changes", (*GITLEAKS, "--staged", "."), python_module=False),
)


def audit_step(exceptions: Sequence[AuditException]) -> Step:
    """Audit runtime and development dependencies, transitive ones included."""
    arguments = ["pip_audit", "--strict", "--requirement", "requirements-dev.txt"]
    for exception in exceptions:
        arguments += ["--ignore-vuln", exception.vulnerability]
    return Step("pip-audit", tuple(arguments))


def run_step(step: Step) -> bool:
    """Run one step from the project root, showing its output."""
    if step.python_module:
        command = [sys.executable, "-m", *step.arguments]
    else:
        program, *arguments = step.arguments
        path = shutil.which(program)
        if path is None:
            print(f"{program} is not installed or not on the PATH: see CLAUDE.md")
            return False
        command = [path, *arguments]
    return subprocess.run(command, cwd=PROJECT_ROOT, check=False).returncode == 0


def verify(
    run: Callable[[Step], bool],
    today: date,
    exceptions: Sequence[AuditException] = AUDIT_EXCEPTIONS,
) -> list[str]:
    """Run every step and return the names of the ones that failed."""
    failed: list[str] = []
    expired = [item for item in exceptions if today > item.last_day]
    accepted = [item for item in exceptions if today <= item.last_day]
    for step in (*STEPS, audit_step(accepted)):
        print(f"\n=== {step.name}", flush=True)
        if not run(step):
            failed.append(step.name)
    for item in expired:
        print(
            f"\nThe exception for {item.vulnerability} expired on {item.last_day}: "
            f"review it in scripts/verify.py. Reason given: {item.reason}"
        )
        failed.append(f"expired exception {item.vulnerability}")
    return failed


def main() -> int:
    """Run the verification and print a one-line result."""
    failed = verify(run_step, datetime.now(UTC).date())
    if failed:
        print(f"\nFAIL: {', '.join(failed)}")
        return 1
    print("\nPASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
