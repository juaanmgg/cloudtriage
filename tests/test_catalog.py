"""The catalog has an entry, in every language, for every finding an auditor emits."""

import ast
import inspect

import pytest

from cloudtriage import azure_auditor, cspm_auditor
from cloudtriage.catalog import (
    CHECK_IDS,
    LANGUAGES,
    CatalogError,
    _parse_entry,
    check_info,
    load_catalog,
)


def _resolve(module, node: ast.expr) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        value = getattr(module, node.id)
        assert isinstance(value, str), node.id
        return value
    raise AssertionError(f"check_id no literal: {ast.dump(node)}")


def emitted_check_ids() -> set[str]:
    """Every check_id that the auditors' source passes when building a Finding."""
    found: set[str] = set()
    for module in (cspm_auditor, azure_auditor):
        tree = ast.parse(inspect.getsource(module))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            # spec.check_id viene de SensitivePort, que se recoge aparte.
            if name == "_finding" and node.args:
                first = node.args[0]
                if not (isinstance(first, ast.Attribute) and first.attr == "check_id"):
                    found.add(_resolve(module, first))
            elif name == "SensitivePort":
                found.add(_resolve(module, node.args[1]))
            for keyword in node.keywords:
                # ``check_id=check_id`` es solo el paso del parámetro en _finding.
                passthrough = (
                    isinstance(keyword.value, ast.Name) and keyword.value.id == "check_id"
                )
                if keyword.arg == "check_id" and not passthrough:
                    found.add(_resolve(module, keyword.value))
    return found


def test_every_emitted_check_id_is_registered():
    emitted = emitted_check_ids()

    assert emitted == set(CHECK_IDS)


@pytest.mark.parametrize("language", LANGUAGES)
def test_each_language_covers_exactly_the_registered_checks(language):
    catalog = load_catalog(language)

    assert set(catalog) == set(CHECK_IDS)
    for info in catalog.values():
        assert info.docs_url.startswith("https://")
        assert info.console_steps


def test_languages_have_the_same_number_of_steps_and_commands():
    english, spanish = load_catalog("en"), load_catalog("es")

    for check_id in CHECK_IDS:
        assert len(english[check_id].console_steps) == len(
            spanish[check_id].console_steps
        ), check_id
        assert len(english[check_id].cli) == len(spanish[check_id].cli), check_id
        assert english[check_id].cis == spanish[check_id].cis, check_id


def test_check_info_returns_the_entry():
    info = check_info("open-ssh", "es")

    assert info.check_id == "open-ssh"
    assert "22" in info.title


def test_unknown_check_raises_catalog_error():
    with pytest.raises(CatalogError, match="no-existe"):
        check_info("no-existe", "en")


def test_unsupported_language_raises_catalog_error():
    with pytest.raises(CatalogError, match="fr"):
        load_catalog("fr")  # type: ignore[arg-type]


VALID_ENTRY = {
    "title": "t",
    "impact": "i",
    "console_steps": ["paso"],
    "cli": [],
    "docs_url": "https://example.com",
    "cis": None,
}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"title": ""}, "title"),
        ({"impact": None}, "impact"),
        ({"console_steps": []}, "console_steps"),
        ({"cli": "aws s3 ls"}, "cli"),
        ({"cli": [""]}, "cli"),
        ({"cis": 3}, "cis"),
    ],
)
def test_invalid_entries_are_rejected(change, message):
    with pytest.raises(CatalogError, match=message):
        _parse_entry("en", "x", {**VALID_ENTRY, **change})


def test_entry_must_be_an_object():
    with pytest.raises(CatalogError, match="objeto"):
        _parse_entry("en", "x", ["no"])
