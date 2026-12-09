"""Azure Storage security posture auditor (Azure Resource Manager plane).

Only management-plane read operations are used, so the built-in ``Reader``
role on each subscription is enough:

* ``Microsoft.Resources/subscriptions/read`` (only when no subscription is given)
* ``Microsoft.Storage/storageAccounts/read``
* ``Microsoft.Storage/storageAccounts/blobServices/containers/read``
"""

import logging
import re
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from azure.core.exceptions import AzureError, ClientAuthenticationError
from azure.identity import DefaultAzureCredential
from azure.mgmt.resource.subscriptions import SubscriptionClient
from azure.mgmt.storage import StorageManagementClient

from cloudtriage.core.base import BaseAuditor
from cloudtriage.core.exceptions import (
    AuthenticationError,
    ConfigurationError,
    CSPMError,
    ResourceAccessError,
)
from cloudtriage.core.models import CloudProvider, Finding, Severity

LOGGER = logging.getLogger(__name__)

CHECK_STORAGE = "storage-public-access"
# Tipos de hallazgo del check de Storage (clave en cloudtriage.catalog).
CHECK_ACCOUNT_PUBLIC = "account-public"
CHECK_CONTAINER_PUBLIC = "container-public"
MANAGEMENT_SCOPE = "https://management.azure.com/.default"
MAX_WORKERS = 10
PUBLIC_CONTAINER_ACCESS = frozenset({"blob", "container"})
INACTIVE_SUBSCRIPTION_STATES = frozenset({"disabled", "deleted"})
SUBSCRIPTION_ID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$"
)
RESOURCE_GROUP_PATTERN = re.compile(r"/resourceGroups/([^/]+)", re.IGNORECASE)

StorageClientFactory = Callable[[Any, str], Any]


def parse_subscription_id(value: str) -> str:
    """Validate an Azure subscription id (a GUID)."""
    subscription_id = value.strip()
    if not SUBSCRIPTION_ID_PATTERN.match(subscription_id):
        raise ConfigurationError(
            f"Id de suscripción de Azure inválido: {value!r}. "
            "Debe ser un GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)."
        )
    return subscription_id


def resource_group_from_id(resource_id: str) -> str:
    """Extract the resource group from an ARM resource id."""
    match = RESOURCE_GROUP_PATTERN.search(resource_id or "")
    if match is None:
        raise ResourceAccessError(
            f"No se pudo obtener el resource group del id {resource_id!r}."
        )
    return match.group(1)


def model_property(model: Any, name: str) -> Any:
    """Read an ARM model property, nested under ``properties`` or flattened."""
    properties = getattr(model, "properties", None)
    if properties is not None and getattr(properties, name, None) is not None:
        return getattr(properties, name)
    return getattr(model, name, None)


def enum_text(value: Any) -> str | None:
    """Return the string value of an SDK enum (or plain string)."""
    if value is None:
        return None
    if isinstance(value, Enum):
        return str(value.value)
    return str(value)


def short_message(error: Exception) -> str:
    """First line of an Azure error (HttpResponseError messages are long)."""
    message = getattr(error, "message", None) or str(error)
    return str(message).strip().splitlines()[0] if str(message).strip() else repr(error)


def default_storage_client(credential: Any, subscription_id: str) -> Any:
    """Create the Storage management client for a subscription."""
    return StorageManagementClient(credential, subscription_id)


class AzureSecurityAuditor(BaseAuditor):
    """Audit anonymous public access of Azure Storage accounts and containers."""

    provider = CloudProvider.AZURE

    def __init__(
        self,
        subscription_ids: Sequence[str] | None = None,
        credential: Any | None = None,
        storage_client_factory: StorageClientFactory | None = None,
        subscription_client: Any | None = None,
    ) -> None:
        """Create the auditor.

        ``subscription_ids`` limits the audit; when omitted every enabled
        subscription visible to the credential is audited.
        """
        super().__init__()
        self.credential = (
            credential if credential is not None else DefaultAzureCredential()
        )
        self.requested_subscriptions = (
            [parse_subscription_id(value) for value in subscription_ids]
            if subscription_ids
            else None
        )
        self.subscription_ids: list[str] = []
        self._storage_client_factory = storage_client_factory or default_storage_client
        self._subscription_client = subscription_client

    def audit(self) -> Iterator[Finding]:
        """Yield findings for public storage accounts and containers."""
        yield from self.run_check(CHECK_STORAGE, self.check_storage_public_access)

    def translate_error(self, error: Exception) -> CSPMError | None:
        """Map Azure SDK exceptions to domain exceptions."""
        if isinstance(error, ClientAuthenticationError):
            return AuthenticationError(
                f"No se pudieron validar las credenciales de Azure: "
                f"{short_message(error)}"
            )
        if isinstance(error, AzureError):
            return ResourceAccessError(short_message(error))
        return None

    def check_credentials(self) -> None:
        """Validate the credential by requesting an ARM access token."""
        try:
            self.credential.get_token(MANAGEMENT_SCOPE)
        except ClientAuthenticationError as error:
            raise AuthenticationError(
                f"No se pudieron validar las credenciales de Azure: "
                f"{short_message(error)}"
            ) from error
        except AzureError as error:
            raise ResourceAccessError(
                f"No se pudo obtener un token de Azure: {short_message(error)}"
            ) from error

    def resolve_subscriptions(self) -> list[str]:
        """Return the requested subscriptions or every enabled one."""
        if self.requested_subscriptions:
            return list(self.requested_subscriptions)
        client = self._subscription_client or SubscriptionClient(self.credential)
        subscriptions = [
            str(subscription.subscription_id)
            for subscription in client.subscriptions.list()
            if (enum_text(subscription.state) or "").lower()
            not in INACTIVE_SUBSCRIPTION_STATES
        ]
        if not subscriptions:
            raise ConfigurationError(
                "La identidad de Azure no tiene acceso a ninguna suscripción activa. "
                "Define AZURE_SUBSCRIPTION_ID o --azure-subscription y asigna el rol "
                "Reader en la suscripción."
            )
        LOGGER.info("Suscripciones de Azure a auditar: %s", ", ".join(subscriptions))
        return subscriptions

    def check_storage_public_access(self) -> Iterator[Finding]:
        """Yield storage accounts that allow anonymous blob access and public containers.

        Severity matrix:

        * ``allowBlobPublicAccess = false`` -> no finding; containers are not
          listed because the account setting overrides the container level;
        * ``allowBlobPublicAccess`` true or unset -> account finding, HIGH.
          Unset is treated as "not disallowed", like Microsoft's remediation
          script and the built-in Azure Policy (anything but ``false`` is
          non-compliant);
        * public container (``Blob``/``Container``) -> CRITICAL when the account
          explicitly allows it (data exposed), HIGH when the account setting is
          unset (exposure not confirmed).

        ``FileStorage`` accounts have no blob service: containers are not listed.
        The static website container ``$web`` is always public and is out of scope.
        """
        self.subscription_ids = self.resolve_subscriptions()
        failed = 0
        for subscription_id in self.subscription_ids:
            LOGGER.info("Auditando Storage Accounts de %s...", subscription_id)
            try:
                yield from self._audit_subscription(subscription_id)
            except (AzureError, ResourceAccessError) as error:
                failed += 1
                self.handle_resource_error(
                    CHECK_STORAGE, f"subscription/{subscription_id}", error
                )
        if failed == len(self.subscription_ids):
            raise ResourceAccessError("No se pudo auditar ninguna suscripción.")

    def _audit_subscription(self, subscription_id: str) -> Iterator[Finding]:
        client = self._storage_client_factory(self.credential, subscription_id)
        allowing = []
        for account in client.storage_accounts.list():
            allow_public = model_property(account, "allow_blob_public_access")
            if allow_public is False:
                continue
            # Sin valor explícito no está deshabilitado: el script de remediación
            # y la Azure Policy de Microsoft lo tratan como no conforme.
            yield self._account_finding(
                subscription_id, str(account.name), explicit=allow_public is True
            )
            if enum_text(model_property(account, "kind")) != "FileStorage":
                allowing.append(account)
        # Los clientes del SDK de Azure son thread-safe.
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            for findings in executor.map(
                lambda account: self._container_findings(
                    client, subscription_id, account
                ),
                allowing,
            ):
                yield from findings

    def _container_findings(
        self, client: Any, subscription_id: str, account: Any
    ) -> list[Finding]:
        account_name = str(account.name)
        try:
            resource_group = resource_group_from_id(str(account.id))
            containers = list(client.blob_containers.list(resource_group, account_name))
        except (AzureError, ResourceAccessError) as error:
            self.handle_resource_error(
                CHECK_STORAGE, f"{subscription_id}/{account_name}", error
            )
            return []
        explicit = model_property(account, "allow_blob_public_access") is True
        findings = []
        for container in containers:
            access = enum_text(model_property(container, "public_access"))
            if access is not None and access.lower() in PUBLIC_CONTAINER_ACCESS:
                findings.append(
                    self._container_finding(
                        subscription_id,
                        account_name,
                        str(container.name),
                        access,
                        explicit=explicit,
                    )
                )
        return findings

    @staticmethod
    def _account_finding(
        subscription_id: str, account_name: str, *, explicit: bool
    ) -> Finding:
        return Finding(
            id=f"azure-{CHECK_ACCOUNT_PUBLIC}-{subscription_id}-{account_name}",
            provider=CloudProvider.AZURE,
            service="Azure Storage",
            resource=f"Storage Account: {account_name} (suscripción {subscription_id})",
            severity=Severity.HIGH,
            description=(
                "La cuenta de almacenamiento permite acceso público anónimo a blobs "
                "(allowBlobPublicAccess = true)."
                if explicit
                else "La cuenta de almacenamiento no deshabilita explícitamente el "
                "acceso público anónimo a blobs (allowBlobPublicAccess sin definir)."
            ),
            timestamp=datetime.now(UTC),
            remediation=(
                "Deshabilita 'Allow Blob anonymous access' en la cuenta de "
                "almacenamiento (allowBlobPublicAccess = false)."
            ),
            check_id=CHECK_ACCOUNT_PUBLIC,
        )

    @staticmethod
    def _container_finding(
        subscription_id: str,
        account_name: str,
        container_name: str,
        access: str,
        *,
        explicit: bool,
    ) -> Finding:
        description = f"El contenedor permite acceso público anónimo ({access})."
        if not explicit:
            description += (
                " La cuenta no lo deshabilita explícitamente (allowBlobPublicAccess "
                "sin definir): la exposición no está confirmada."
            )
        return Finding(
            id=(
                f"azure-{CHECK_CONTAINER_PUBLIC}-{subscription_id}-"
                f"{account_name}-{container_name}"
            ),
            provider=CloudProvider.AZURE,
            service="Azure Storage",
            resource=(
                f"Contenedor: {account_name}/{container_name} "
                f"(suscripción {subscription_id})"
            ),
            severity=Severity.CRITICAL if explicit else Severity.HIGH,
            description=description,
            timestamp=datetime.now(UTC),
            remediation="Cambia el nivel de acceso público del contenedor a 'Private'.",
            check_id=CHECK_CONTAINER_PUBLIC,
        )
