"""The verification command: what it runs and when it must fail."""

import sys
from datetime import date

import pytest

from scripts import verify

LAST_DAY = date(2027, 1, 31)
STEP_NAMES = [
    "ruff",
    "mypy",
    "pytest",
    "changed lines",
    "bandit",
    "secrets in history",
    "secrets in staged changes",
    "pip-audit",
]
EXCEPTION = verify.AuditException("CVE-0000-0001", "not used", LAST_DAY)


class Runner:
    """Records the steps and fails the ones it is told to."""

    def __init__(self, *failing):
        self.failing = failing
        self.steps = {}

    def __call__(self, step):
        self.steps[step.name] = step.arguments
        return step.name not in self.failing


def test_runs_every_step_and_passes():
    runner = Runner()

    assert verify.verify(runner, LAST_DAY, ()) == []
    assert list(runner.steps) == STEP_NAMES


@pytest.mark.parametrize("name", STEP_NAMES)
def test_a_failing_step_fails_but_the_rest_still_run(name):
    runner = Runner(name)

    assert verify.verify(runner, LAST_DAY, ()) == [name]
    assert len(runner.steps) == len(STEP_NAMES)


def test_exception_is_ignored_until_its_last_day():
    runner = Runner()

    assert verify.verify(runner, LAST_DAY, (EXCEPTION,)) == []
    assert runner.steps["pip-audit"][-2:] == ("--ignore-vuln", "CVE-0000-0001")


def test_expired_exception_fails_and_is_no_longer_ignored(capsys):
    runner = Runner()

    failed = verify.verify(runner, date(2027, 2, 1), (EXCEPTION,))

    assert failed == ["expired exception CVE-0000-0001"]
    assert "--ignore-vuln" not in runner.steps["pip-audit"]
    assert "expired on 2027-01-31" in capsys.readouterr().out


def test_every_exception_has_a_reason():
    assert all(item.reason.strip() for item in verify.AUDIT_EXCEPTIONS)


@pytest.mark.parametrize(("code", "expected"), [(0, True), (3, False)])
def test_run_step_uses_this_interpreter_from_the_project_root(monkeypatch, code, expected):
    calls = []

    def fake_run(command, cwd, check):
        calls.append((command, cwd))
        return verify.subprocess.CompletedProcess(command, code)

    monkeypatch.setattr(verify.subprocess, "run", fake_run)

    assert verify.run_step(verify.Step("ruff", ("ruff", "check", "."))) is expected
    assert calls == [([sys.executable, "-m", "ruff", "check", "."], verify.PROJECT_ROOT)]


def test_run_step_starts_a_separate_program(monkeypatch):
    calls = []

    def fake_run(command, cwd, check):
        calls.append(command)
        return verify.subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(verify.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(verify.subprocess, "run", fake_run)

    assert verify.run_step(verify.Step("secrets", ("gitleaks", "git"), python_module=False))
    assert calls == [["/bin/gitleaks", "git"]]


def test_a_missing_program_fails_instead_of_being_skipped(monkeypatch, capsys):
    monkeypatch.setattr(verify.shutil, "which", lambda name: None)

    assert not verify.run_step(verify.Step("secrets", ("gitleaks",), python_module=False))
    assert "gitleaks is not installed" in capsys.readouterr().out


@pytest.mark.parametrize(("failed", "code", "text"), [([], 0, "PASS"), (["mypy"], 1, "FAIL: mypy")])
def test_main_exit_code(monkeypatch, capsys, failed, code, text):
    monkeypatch.setattr(verify, "verify", lambda run, today: failed)

    assert verify.main() == code
    assert text in capsys.readouterr().out
