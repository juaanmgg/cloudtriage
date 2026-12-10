"""The lab comparison script: what counts as missing, a false positive or a gap."""

import json

import pytest

from scripts import lab_check

OUTPUTS = {
    "expected_findings": {"value": ["aws-open-ssh-eu-west-1-sg-0aaa", "aws-iam-mfa-lab-user"]},
    "lab_resources": {"value": ["sg-0aaa", "sg-0bbb", "lab-user", "lab-api"]},
}


def write(tmp_path, name, payload):
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def report(*ids, errors=()):
    return {
        "metadata": {},
        "findings": [{"id": finding_id} for finding_id in ids],
        "errors": list(errors),
    }


def run(tmp_path, capsys, payload):
    report_path = write(tmp_path, "report.json", payload)
    outputs_path = write(tmp_path, "outputs.json", OUTPUTS)
    code = lab_check.main([str(report_path), str(outputs_path)])
    return code, capsys.readouterr().out


def test_passes_when_every_expected_finding_is_reported(tmp_path, capsys):
    code, out = run(
        tmp_path,
        capsys,
        report(
            "aws-open-ssh-eu-west-1-sg-0aaa",
            "aws-iam-mfa-lab-user",
            "aws-root-mfa-123456789012",  # not a lab resource: ignored
        ),
    )

    assert code == 0
    assert "Expected findings reported: 2" in out
    assert out.rstrip().endswith("PASS")


def test_missing_finding_fails_with_credential_report_hint(tmp_path, capsys):
    code, out = run(tmp_path, capsys, report("aws-open-ssh-eu-west-1-sg-0aaa"))

    assert code == 1
    assert "- aws-iam-mfa-lab-user" in out
    assert "every 4 hours" in out
    assert out.rstrip().endswith("FAIL")


def test_finding_on_a_clean_lab_resource_is_a_false_positive(tmp_path, capsys):
    code, out = run(
        tmp_path,
        capsys,
        report(
            "aws-open-ssh-eu-west-1-sg-0aaa",
            "aws-iam-mfa-lab-user",
            "aws-open-ssh-eu-west-1-sg-0bbb",
        ),
    )

    assert code == 1
    assert "Unexpected (false positives on lab resources): 1" in out
    assert "every 4 hours" not in out


def test_partial_errors_fail_the_lab(tmp_path, capsys):
    error = {"provider": "AWS", "check": "public-s3", "resource": "b", "message": "AccessDenied"}
    code, out = run(
        tmp_path,
        capsys,
        report("aws-open-ssh-eu-west-1-sg-0aaa", "aws-iam-mfa-lab-user", errors=[error]),
    )

    assert code == 1
    assert "[AWS] public-s3 b: AccessDenied" in out


def test_outputs_of_several_labs_are_merged(tmp_path):
    other = {
        "expected_findings": {"value": ["azure-account-public-s-a"]},
        "lab_resources": {"value": ["a"]},
    }
    expectation = lab_check.load_expectation(
        [write(tmp_path, "aws.json", OUTPUTS), write(tmp_path, "azure.json", other)]
    )

    assert "azure-account-public-s-a" in expectation.expected
    assert {"sg-0aaa", "a"} <= expectation.resources


def test_file_that_is_not_lab_output_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="lab_resources"):
        lab_check.load_expectation(
            [write(tmp_path, "bad.json", {"expected_findings": {"value": []}})]
        )


def test_without_arguments_prints_usage(capsys):
    assert lab_check.main([]) == 2
    assert "Usage" in capsys.readouterr().out
