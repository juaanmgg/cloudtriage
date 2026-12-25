"""Per-check texts for reports: title, impact, remediation steps and references.

The texts live in ``checks.json`` so they can be reviewed and edited without
touching Python. Every finding ``check_id`` emitted by an auditor must have an
entry; ``tests/test_catalog.py`` enforces it.
"""

import json
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import cast

CATALOG_FILE = "checks.json"

# Every finding type the auditors emit, in Top 5 priority order: for the same
# severity, direct Internet exposure first and missing controls after.
CHECK_IDS: tuple[str, ...] = (
    "s3-public-policy",
    "s3-public-acl",
    "container-public",
    "rds-snapshot-public",
    "ebs-snapshot-public",
    "open-ssh",
    "open-rdp",
    "open-database-port",
    "nsg-open-ssh",
    "nsg-open-rdp",
    "rds-public",
    "root-access-keys",
    "root-mfa",
    "account-public",
    "iam-mfa",
    "access-key-stale",
    "cloudtrail-disabled",
    "s3-public-access-block",
)

_TEXT_FIELDS = ("title", "impact", "docs_url")
# Step lists; ``cli`` may be empty (some tasks can only be done in the console).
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
    """The catalog file is missing an entry or a field."""


@cache
def load_catalog() -> dict[str, CheckInfo]:
    """Return every catalog entry, keyed by ``check_id``."""
    raw = json.loads(
        resources.files("cloudtriage.catalog").joinpath(CATALOG_FILE).read_text("utf-8")
    )
    if not isinstance(raw, dict):
        raise CatalogError(f"{CATALOG_FILE} must be a JSON object")
    return {
        check_id: _parse_entry(check_id, entry)
        for check_id, entry in cast(dict[str, object], raw).items()
    }


def check_info(check_id: str) -> CheckInfo:
    """Return the catalog entry for one ``check_id``."""
    try:
        return load_catalog()[check_id]
    except KeyError:
        raise CatalogError(f"Check {check_id!r} is not in {CATALOG_FILE}") from None


def _parse_entry(check_id: str, entry: object) -> CheckInfo:
    where = f"{CATALOG_FILE} → {check_id}"
    if not isinstance(entry, dict):
        raise CatalogError(f"{where}: must be an object")
    texts: dict[str, str] = {}
    for field in _TEXT_FIELDS:
        value = entry.get(field)
        if not isinstance(value, str) or not value.strip():
            raise CatalogError(f"{where}: missing text {field!r}")
        texts[field] = value
    lists: dict[str, tuple[str, ...]] = {}
    for field, required in _LIST_FIELDS.items():
        value = entry.get(field)
        if (
            not isinstance(value, list)
            or (required and not value)
            or not all(isinstance(item, str) and item.strip() for item in value)
        ):
            raise CatalogError(f"{where}: {field!r} must be a list of texts")
        lists[field] = tuple(value)
    cis = entry.get("cis")
    if cis is not None and not isinstance(cis, str):
        raise CatalogError(f"{where}: 'cis' must be a text or null")
    return CheckInfo(
        check_id=check_id,
        title=texts["title"],
        impact=texts["impact"],
        console_steps=lists["console_steps"],
        cli=lists["cli"],
        docs_url=texts["docs_url"],
        cis=cis,
    )
