"""Self-contained HTML report."""

import re
from datetime import UTC, datetime

import pytest

from cloudtriage.catalog import load_catalog
from cloudtriage.core.models import (
    CloudProvider,
    Finding,
    ScanError,
    ScanMetadata,
    ScanReport,
    Severity,
)
from cloudtriage.reporters import HTMLReporter

GENERATED_AT = datetime(2026, 12, 9, 10, 0, tzinfo=UTC)


def finding(check_id, severity, resource, description="detalle"):
    return Finding(
        id=f"aws-{check_id}-{resource}",
        provider=CloudProvider.AWS,
        service="svc",
        resource=resource,
        severity=severity,
        description=description,
        timestamp=GENERATED_AT,
        remediation="arréglalo",
        check_id=check_id,
    )


def report(findings=(), errors=(), providers=(CloudProvider.AWS,)):
    return ScanReport(
        metadata=ScanMetadata(
            tool_version="9.9.9",
            generated_at=GENERATED_AT,
            providers=providers,
            regions=("eu-west-1",),
        ),
        findings=tuple(findings),
        errors=tuple(errors),
    )


def top_section(html: str) -> str:
    return html.split('<ol class="top">', 1)[1].split("</ol>", 1)[0]


def test_generate_writes_html_file(tmp_path):
    path = HTMLReporter().generate(report(), tmp_path)

    assert path.name == "reporte_seguridad_20261209_100000.html"
    assert path.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_no_findings_shows_grade_a_and_good_message():
    html = HTMLReporter("en").render(report())

    assert "grade-A" in html
    assert "No problems found" in html
    assert '<ol class="top">' not in html


def test_top_fixes_group_resources_and_follow_priority():
    findings = [
        finding("s3-public-access-block", Severity.MEDIUM, "b1"),
        finding("open-ssh", Severity.CRITICAL, "sg-1"),
        finding("open-ssh", Severity.CRITICAL, "sg-2"),
        finding("root-mfa", Severity.CRITICAL, "123"),
    ]
    catalog = load_catalog("es")

    html = HTMLReporter("es").render(report(findings))

    top = top_section(html)
    assert top.index(catalog["open-ssh"].title) < top.index(catalog["root-mfa"].title)
    assert top.index(catalog["root-mfa"].title) < top.index(
        catalog["s3-public-access-block"].title
    )
    assert "2 recursos" in top
    assert "grade-F" in html


def test_top_is_limited_to_five_fixes():
    check_ids = [
        "s3-public-policy",
        "container-public",
        "open-ssh",
        "open-rdp",
        "root-mfa",
        "iam-mfa",
    ]
    findings = [finding(c, Severity.CRITICAL, str(i)) for i, c in enumerate(check_ids)]

    html = HTMLReporter("en").render(report(findings))

    assert top_section(html).count("<li>") == 5
    # La sexta sigue teniendo su ficha con los pasos.
    assert load_catalog("en")["iam-mfa"].title in html


def test_fix_card_has_steps_cli_and_reference():
    info = load_catalog("en")["open-ssh"]

    html = HTMLReporter("en").render(report([finding("open-ssh", Severity.CRITICAL, "sg-1")]))

    assert info.impact in html
    assert info.console_steps[0] in html
    assert "aws ec2 revoke-security-group-ingress" in html
    assert info.cis in html
    assert info.docs_url in html


def test_values_from_the_account_are_escaped():
    hostile = '<script>alert("x")</script>'
    html = HTMLReporter().render(
        report(
            [finding("open-ssh", Severity.CRITICAL, hostile, description=hostile)],
            errors=[ScanError(CloudProvider.AWS, "open-ports", hostile, hostile)],
        )
    )

    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_partial_errors_mark_the_grade_incomplete():
    html = HTMLReporter("en").render(
        report(
            [finding("iam-mfa", Severity.HIGH, "ana")],
            errors=[ScanError(CloudProvider.AWS, "public-s3", "bucket", "AccessDenied")],
        )
    )

    assert re.search(r"<b>C\*</b>", html)
    assert "Incomplete audit" in html
    assert "AccessDenied" in html


def test_finding_without_catalog_entry_falls_back_to_its_own_texts():
    html = HTMLReporter("en").render(
        report([finding("custom-check", Severity.LOW, "r1", description="algo raro")])
    )

    assert "Other findings: algo raro" in html
    assert "arréglalo" in html


@pytest.mark.parametrize("language", ["en", "es"])
def test_page_is_self_contained(language):
    html = HTMLReporter(language).render(
        report(
            [finding("root-mfa", Severity.CRITICAL, "123")],
            providers=(CloudProvider.AWS, CloudProvider.AZURE),
        )
    )

    assert f'<html lang="{language}">' in html
    assert "<script" not in html
    assert not re.search(r'(src|href)="(?!#|https://)', html)
    assert "<link" not in html


def test_example_report_script_renders_both_languages(tmp_path, monkeypatch):
    from scripts import example_report

    monkeypatch.setattr(example_report, "DOCS", tmp_path)
    example_report.main()

    english = (tmp_path / "example-report.html").read_text(encoding="utf-8")
    spanish = (tmp_path / "example-report.es.html").read_text(encoding="utf-8")
    assert "Fix these first" in english
    assert "Arregla esto primero" in spanish
