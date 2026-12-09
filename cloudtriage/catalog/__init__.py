"""Per-check texts for reports: title, impact, remediation steps and references.

Each language lives in its own JSON file (``en.json``, ``es.json``) so that a
translator never has to touch Python. Every finding ``check_id`` emitted by an
auditor must have an entry in every language; ``tests/test_catalog.py``
enforces it.
"""

import json
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Literal, cast

Language = Literal["en", "es"]
LANGUAGES: tuple[Language, ...] = ("en", "es")

# Todos los tipos de hallazgo que emiten los auditores, en orden de prioridad
# para el «Top 5»: a igual severidad, primero la exposición directa a internet
# y después la falta de controles.
CHECK_IDS: tuple[str, ...] = (
    "s3-public-policy",
    "container-public",
    "open-ssh",
    "open-rdp",
    "root-mfa",
    "account-public",
    "iam-mfa",
    "cloudtrail-disabled",
    "s3-public-access-block",
)

_TEXT_FIELDS = ("title", "impact", "docs_url")
# Listas de pasos; ``cli`` puede estar vacía (algunas tareas solo se hacen en consola).
_LIST_FIELDS = {"console_steps": True, "cli": False}


@dataclass(frozen=True, slots=True)
class CheckInfo:
    """What a reader needs to understand and fix one kind of finding."""

    check_id: str
    title: str
    impact: str
    console_steps: tuple[str, ...]
    cli: tuple[str, ...]
    docs_url: str
    cis: str | None = None


class CatalogError(ValueError):
    """The catalog file for a language is missing an entry or a field."""


@cache
def load_catalog(language: Language) -> dict[str, CheckInfo]:
    """Return every catalog entry for ``language``, keyed by ``check_id``."""
    if language not in LANGUAGES:
        raise CatalogError(f"Idioma no soportado en el catálogo: {language!r}")
    raw = json.loads(
        resources.files("cloudtriage.catalog").joinpath(f"{language}.json").read_text("utf-8")
    )
    if not isinstance(raw, dict):
        raise CatalogError(f"{language}.json debe ser un objeto JSON")
    return {
        check_id: _parse_entry(language, check_id, entry)
        for check_id, entry in cast(dict[str, object], raw).items()
    }


def check_info(check_id: str, language: Language) -> CheckInfo:
    """Return the catalog entry for one ``check_id``."""
    try:
        return load_catalog(language)[check_id]
    except KeyError:
        raise CatalogError(
            f"El check {check_id!r} no está en el catálogo {language}.json"
        ) from None


def _parse_entry(language: Language, check_id: str, entry: object) -> CheckInfo:
    where = f"{language}.json → {check_id}"
    if not isinstance(entry, dict):
        raise CatalogError(f"{where}: debe ser un objeto")
    texts: dict[str, str] = {}
    for field in _TEXT_FIELDS:
        value = entry.get(field)
        if not isinstance(value, str) or not value.strip():
            raise CatalogError(f"{where}: falta el texto {field!r}")
        texts[field] = value
    lists: dict[str, tuple[str, ...]] = {}
    for field, required in _LIST_FIELDS.items():
        value = entry.get(field)
        if (
            not isinstance(value, list)
            or (required and not value)
            or not all(isinstance(item, str) and item.strip() for item in value)
        ):
            raise CatalogError(f"{where}: {field!r} debe ser una lista de textos")
        lists[field] = tuple(value)
    cis = entry.get("cis")
    if cis is not None and not isinstance(cis, str):
        raise CatalogError(f"{where}: 'cis' debe ser un texto o null")
    return CheckInfo(
        check_id=check_id,
        title=texts["title"],
        impact=texts["impact"],
        console_steps=lists["console_steps"],
        cli=lists["cli"],
        docs_url=texts["docs_url"],
        cis=cis,
    )
