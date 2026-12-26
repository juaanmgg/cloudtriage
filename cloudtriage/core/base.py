"""Base contracts for cloud auditors."""

import logging
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Iterator
from typing import ClassVar

from .exceptions import CSPMError, ResourceAccessError
from .models import CloudProvider, Finding, ScanError

LOGGER = logging.getLogger(__name__)

# Resource used in a ScanError when a whole check fails.
WHOLE_CHECK = "*"


class BaseAuditor(ABC):
    """Contract implemented by every cloud security auditor.

    Errors are split in two families:

    * ``AuthenticationError`` (and ``ConfigurationError``) stop this auditor; the
      CLI keeps what was already audited.
    * Failures of a single resource, region or check are recorded as
      :class:`ScanError` in :attr:`errors` and the audit continues.
    """

    provider: ClassVar[CloudProvider]

    def __init__(self) -> None:
        self.errors: list[ScanError] = []
        self.checks_run: list[str] = []
        self.checks_failed: list[str] = []
        self._errors_lock = threading.Lock()

    @abstractmethod
    def audit(self) -> Iterator[Finding]:
        """Yield all findings discovered by the auditor."""

    @abstractmethod
    def check_credentials(self) -> None:
        """Validate the credentials without auditing any resource.

        Raise ``AuthenticationError`` if they are not valid and
        ``ResourceAccessError`` if they could not be checked.
        """

    def translate_error(self, error: Exception) -> CSPMError | None:
        """Map a provider SDK exception to a domain exception.

        Return ``AuthenticationError`` for errors that must abort the audit,
        ``ResourceAccessError`` for recoverable ones and ``None`` for
        exceptions that are not expected (they will propagate unchanged).
        """
        return None

    @property
    def all_checks_failed(self) -> bool:
        """True when at least one check ran and every check failed."""
        return bool(self.checks_run) and set(self.checks_run) <= set(
            self.checks_failed
        )

    def record_error(self, check: str, resource: str, message: str) -> ScanError:
        """Store a partial error, log it as WARNING and return it."""
        scan_error = ScanError(self.provider, check, resource, message)
        LOGGER.warning(
            "[%s] %s (%s): %s", self.provider.value, check, resource, message
        )
        with self._errors_lock:
            self.errors.append(scan_error)
        return scan_error

    def mark_check_failed(self, check: str, message: str) -> None:
        """Record that ``check`` could not audit anything at all."""
        self.record_error(check, WHOLE_CHECK, message)
        with self._errors_lock:
            self.checks_failed.append(check)

    def handle_resource_error(
        self, check: str, resource: str, error: Exception
    ) -> None:
        """Record a recoverable per-resource error or re-raise a fatal one."""
        translated = self._translate_or_raise(error)
        self.record_error(check, resource, str(translated))

    def run_check(
        self, check: str, run: Callable[[], Iterable[Finding]]
    ) -> Iterator[Finding]:
        """Run one check, turning recoverable failures into a ScanError."""
        self.checks_run.append(check)
        LOGGER.debug("[%s] Starting check %s", self.provider.value, check)
        try:
            yield from run()
        except ResourceAccessError as error:
            self.mark_check_failed(check, str(error))
        except CSPMError:
            raise
        except Exception as error:  # noqa: BLE001 - filtered by translate_error
            translated = self._translate_or_raise(error)
            self.mark_check_failed(check, str(translated))

    def _translate_or_raise(self, error: Exception) -> ResourceAccessError:
        if isinstance(error, ResourceAccessError):
            return error
        if isinstance(error, CSPMError):
            raise error
        translated = self.translate_error(error)
        if translated is None:
            raise error
        if isinstance(translated, ResourceAccessError):
            return translated
        raise translated from error

