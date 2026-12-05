"""Core contracts and domain models for the CSPM application."""

__version__ = "2.0.0"

from .base import BaseAuditor
from .exceptions import (
    AuthenticationError,
    ConfigurationError,
    CSPMError,
    ResourceAccessError,
)
from .models import (
    CloudProvider,
    Finding,
    ScanError,
    ScanMetadata,
    ScanReport,
    Severity,
)

__all__ = [
    "AuthenticationError",
    "BaseAuditor",
    "CSPMError",
    "CloudProvider",
    "ConfigurationError",
    "Finding",
    "ResourceAccessError",
    "ScanError",
    "ScanMetadata",
    "ScanReport",
    "Severity",
]
