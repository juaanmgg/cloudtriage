"""Immutable domain models shared by cloud auditors."""

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class Severity(str, Enum):
    """Finding severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class CloudProvider(str, Enum):
    """Supported cloud providers."""

    AWS = "AWS"
    AZURE = "AZURE"


@dataclass(frozen=True, slots=True)
class Finding:
    """A security finding produced by an auditor.

    ``check_id`` names the kind of finding (``open-ssh``, ``root-mfa``...) and
    is the key into :mod:`cloudtriage.catalog`.
    """

    id: str
    provider: CloudProvider
    service: str
    resource: str
    severity: Severity
    description: str
    timestamp: datetime
    remediation: str = ""
    check_id: str = ""

    def to_dict(self) -> dict[str, str]:
        """Return the legacy Spanish keys used by the report writers."""
        severity_labels = {
            Severity.CRITICAL: "Crítico",
            Severity.HIGH: "Alto",
            Severity.MEDIUM: "Medio",
            Severity.LOW: "Bajo",
            Severity.INFO: "Info",
        }
        return {
            "Servicio": self.service,
            "Recurso": self.resource,
            "Riesgo": severity_labels[self.severity],
            "Descripción": self.description,
        }


@dataclass(frozen=True, slots=True)
class SensitivePort:
    """A port that must never be reachable from the whole Internet.

    ``check_id`` is the finding type emitted when it is (see
    :mod:`cloudtriage.catalog`).
    """

    port: int
    check_id: str
    label: str


@dataclass(frozen=True, slots=True)
class ScanError:
    """A non-fatal error: a resource, region or check that could not be audited."""

    provider: CloudProvider
    check: str
    resource: str
    message: str

    def to_dict(self) -> dict[str, str]:
        """Return a JSON-serialisable representation."""
        return {
            "provider": self.provider.value,
            "check": self.check,
            "resource": self.resource,
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class ScanMetadata:
    """Context of a scan, written in the report headers."""

    tool_version: str
    generated_at: datetime
    providers: tuple[CloudProvider, ...] = ()
    regions: tuple[str, ...] = ()
    azure_subscriptions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serialisable representation."""
        return {
            "tool_version": self.tool_version,
            "generated_at": self.generated_at.isoformat(),
            "providers": [provider.value for provider in self.providers],
            "regions": list(self.regions),
            "azure_subscriptions": list(self.azure_subscriptions),
        }


@dataclass(frozen=True, slots=True)
class ScanReport:
    """Everything a reporter needs: findings, partial errors and metadata.

    ``hidden`` holds the findings left out by ``--min-severity``: reports do not
    list them, but they count for the grade and every report says how many.
    ``audited`` is False when every check failed: an empty report then means
    nothing, so it gets no grade.
    """

    metadata: ScanMetadata
    findings: tuple[Finding, ...] = ()
    errors: tuple[ScanError, ...] = ()
    hidden: tuple[Finding, ...] = ()
    audited: bool = True
