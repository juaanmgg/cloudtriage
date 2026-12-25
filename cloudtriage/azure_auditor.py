"""Azure Storage security posture auditor (Azure Resource Manager plane).

Only management-plane read operations are used, so the built-in ``Reader``
role on each subscription is enough:

* ``Microsoft.Resources/subscriptions/read`` (only when no subscription is given)
* ``Microsoft.Storage/storageAccounts/read``
* ``Microsoft.Storage/storageAccounts/blobServices/containers/read``
* ``Microsoft.Network/networkSecurityGroups/read``
"""

import logging
import re
from bisect import bisect_right
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from ipaddress import ip_network
from typing import Any

from azure.core.exceptions import AzureError, ClientAuthenticationError
from azure.identity import DefaultAzureCredential
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.resource.subscriptions import SubscriptionClient
from azure.mgmt.storage import StorageManagementClient

from cloudtriage.core.base import BaseAuditor
from cloudtriage.core.exceptions import (
    AuthenticationError,
    ConfigurationError,
    CSPMError,
    ResourceAccessError,
)
from cloudtriage.core.models import CloudProvider, Finding, SensitivePort, Severity

LOGGER = logging.getLogger(__name__)

CHECK_STORAGE = "storage-public-access"
# Finding types of the Storage check (keys in cloudtriage.catalog).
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
NetworkClientFactory = Callable[[Any, str], Any]

CHECK_NSG = "nsg-open-ports"
# Sources that mean "the whole Internet" in an NSG rule.
# Bandit takes "0.0.0.0" for a server listening on every interface (B104); here
# it is only compared with the rules being audited.
INTERNET_SOURCES = frozenset(
    {"*", "internet", "any", "0.0.0.0/0", "0.0.0.0", "::/0"}  # nosec B104
)
# Microsoft documents 0.0.0.0/0 in an NSG rule as "all IP addresses".
ALL_ADDRESSES = frozenset({"*", "any", "0.0.0.0/0"})
ALL_PORTS = (1, 65535)
# As a destination, the VirtualNetwork tag covers private addresses. It does not
# cover the public address of a load balancer with Floating IP, which reaches the
# NSG untranslated.
VIRTUAL_NETWORK = "virtualnetwork"
PRIVATE_NETWORKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
NSG_ADMIN_PORTS = (
    SensitivePort(22, "nsg-open-ssh", "SSH"),
    SensitivePort(3389, "nsg-open-rdp", "RDP"),
)


def port_in_ranges(port: int, ranges: Sequence[str]) -> bool:
    """True if ``port`` is in NSG port ranges such as ``*``, ``22`` or ``20-25``."""
    for value in ranges:
        text = value.strip()
        if text == "*":
            return True
        low, _, high = text.partition("-")
        try:
            if int(low) <= port <= int(high or low):
                return True
        except ValueError:
            continue
    return False


def _rule_values(rule: Any, single: str, plural: str) -> list[str]:
    values = [model_property(rule, single)] + list(model_property(rule, plural) or [])
    return [str(value) for value in values if value]


@dataclass(frozen=True, slots=True)
class _InboundRule:
    """What an NSG rule matches, parsed once so that rules are cheap to compare.

    ``source_ports`` and ``addresses`` are sorted, disjoint ``(first, last)``
    ranges. ``names`` holds the destination service tags and ``groups`` the ids
    of the destination application security groups.
    """

    sources: frozenset[str]
    source_ports: list[tuple[int, int]]
    any_destination: bool
    addresses: list[tuple[int, int]]
    names: frozenset[str]
    groups: frozenset[str]

    @classmethod
    def parse(cls, rule: Any, *, allow: bool) -> "_InboundRule":
        """Parse a rule. Missing or unreadable data widens an Allow, never a Deny."""
        ports, unreadable = _source_ports(rule)
        prefixes = {
            value.strip().lower()
            for value in _rule_values(
                rule, "destination_address_prefix", "destination_address_prefixes"
            )
        }
        groups = {
            str(model_property(group, "id") or "").lower()
            for group in model_property(rule, "destination_application_security_groups")
            or []
        }
        addresses, names = [], set()
        for prefix in prefixes:
            try:
                addresses.append(_address_range(prefix))
            except ValueError:  # A service tag, or "*".
                names.add(prefix)
        if VIRTUAL_NETWORK in names:
            addresses += [_address_range(prefix) for prefix in PRIVATE_NETWORKS]
        return cls(
            sources=_internet_sources(rule),
            source_ports=(
                [ALL_PORTS] if allow and (unreadable or not ports) else _merge(ports)
            ),
            any_destination=bool(prefixes & ALL_ADDRESSES)
            or (allow and not prefixes and not groups),
            addresses=_merge(addresses),
            names=frozenset(names),
            groups=frozenset(groups if allow else groups - {""}),
        )

    def covers(self, allow: "_InboundRule") -> bool:
        """True if this Deny alone blocks all the Internet traffic of ``allow``."""
        return (
            (
                bool(self.sources & (ALL_ADDRESSES | {"internet"}))
                or allow.sources <= self.sources
            )
            and self._covers_destinations(allow)
            and _contains(self.source_ports, allow.source_ports)
        )

    def _covers_destinations(self, allow: "_InboundRule") -> bool:
        if self.any_destination or allow.any_destination:
            return self.any_destination
        return (
            allow.names <= self.names
            # The members of an application security group are in the network.
            and (VIRTUAL_NETWORK in self.names or allow.groups <= self.groups)
            and _contains(self.addresses, allow.addresses)
        )


def _source_ports(rule: Any) -> tuple[list[tuple[int, int]], bool]:
    """Source port ranges of a rule, and whether any of them was unreadable.

    Port 0 is left out because no client uses it.
    """
    ranges, unreadable = [], False
    for value in _rule_values(rule, "source_port_range", "source_port_ranges"):
        if value.strip() == "*":
            ranges.append(ALL_PORTS)
            continue
        low, _, high = value.partition("-")
        try:
            first, last = max(int(low), 1), int(high or low)
        except ValueError:
            unreadable = True
            continue
        if first <= last:
            ranges.append((first, last))
        else:
            unreadable = True
    return ranges, unreadable


def _address_range(prefix: str) -> tuple[int, int]:
    """First and last address of a prefix; IPv6 goes after IPv4 with a gap."""
    network = ip_network(prefix, strict=False)
    offset = 0 if network.version == 4 else 2**33
    return (
        int(network.network_address) + offset,
        int(network.broadcast_address) + offset,
    )


def _merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort the ranges and join those that overlap or touch."""
    merged: list[tuple[int, int]] = []
    for first, last in sorted(ranges):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], last))
        else:
            merged.append((first, last))
    return merged


def _contains(outer: list[tuple[int, int]], inner: list[tuple[int, int]]) -> bool:
    """True if every ``inner`` range is inside one of the merged ``outer`` ranges."""
    for first, last in inner:
        index = bisect_right(outer, first, key=lambda item: item[0]) - 1
        if index < 0 or last > outer[index][1]:
            return False
    return True


def _internet_sources(rule: Any) -> frozenset[str]:
    sources = _rule_values(rule, "source_address_prefix", "source_address_prefixes")
    return INTERNET_SOURCES & {source.strip().lower() for source in sources}


def nsg_exposes_port(rules: Sequence[Any], port: int) -> bool:
    """True if an inbound rule lets the Internet reach ``port`` on some destination.

    NSG rules are evaluated by priority (lowest number first) and the first
    match wins, so a Deny with a higher priority cancels an Allow, but only if
    it covers all its sources, destinations and source ports. A Deny for one
    address leaves the others exposed, and a Deny for one source port blocks
    nobody, because the client chooses it. Several partial Deny rules are not
    added up: when in doubt, the port is reported.

    An Allow with a narrower source (an IP range, a service tag other than
    ``Internet``, an application security group) does not expose the port to
    the Internet. The default rules only allow ``VirtualNetwork`` and
    ``AzureLoadBalancer``.
    """
    denies: list[_InboundRule] = []
    for rule in sorted(rules, key=lambda rule: model_property(rule, "priority") or 0):
        if (enum_text(model_property(rule, "direction")) or "").lower() != "inbound":
            continue
        protocol = (enum_text(model_property(rule, "protocol")) or "").lower()
        if protocol not in ("tcp", "*"):
            continue
        ports = _rule_values(rule, "destination_port_range", "destination_port_ranges")
        if not port_in_ranges(port, ports) or not _internet_sources(rule):
            continue
        access = (enum_text(model_property(rule, "access")) or "").lower()
        if access == "deny":
            denies.append(_InboundRule.parse(rule, allow=False))
        elif access == "allow":
            allow = _InboundRule.parse(rule, allow=True)
            if not any(deny.covers(allow) for deny in denies):
                return True
    return False


def parse_subscription_id(value: str) -> str:
    """Validate an Azure subscription id (a GUID)."""
    subscription_id = value.strip()
    if not SUBSCRIPTION_ID_PATTERN.match(subscription_id):
        raise ConfigurationError(
            f"Invalid Azure subscription id: {value!r}. "
            "It must be a GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)."
        )
    return subscription_id


def resource_group_from_id(resource_id: str) -> str:
    """Extract the resource group from an ARM resource id."""
    match = RESOURCE_GROUP_PATTERN.search(resource_id or "")
    if match is None:
        raise ResourceAccessError(
            f"Could not get the resource group from id {resource_id!r}."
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


def default_network_client(credential: Any, subscription_id: str) -> Any:
    """Create the Network management client for a subscription."""
    return NetworkManagementClient(credential, subscription_id)


class AzureSecurityAuditor(BaseAuditor):
    """Audit Azure Storage public access and NSGs open to the Internet."""

    provider = CloudProvider.AZURE

    def __init__(
        self,
        subscription_ids: Sequence[str] | None = None,
        credential: Any | None = None,
        storage_client_factory: StorageClientFactory | None = None,
        subscription_client: Any | None = None,
        network_client_factory: NetworkClientFactory | None = None,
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
        self._network_client_factory = network_client_factory or default_network_client

    def audit(self) -> Iterator[Finding]:
        """Yield findings for public storage and NSGs open to the Internet."""
        yield from self.run_check(CHECK_STORAGE, self.check_storage_public_access)
        yield from self.run_check(CHECK_NSG, self.check_nsg_open_ports)

    def translate_error(self, error: Exception) -> CSPMError | None:
        """Map Azure SDK exceptions to domain exceptions."""
        if isinstance(error, ClientAuthenticationError):
            return AuthenticationError(
                f"Could not validate the Azure credentials: "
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
                f"Could not validate the Azure credentials: "
                f"{short_message(error)}"
            ) from error
        except AzureError as error:
            raise ResourceAccessError(
                f"Could not get an Azure token: {short_message(error)}"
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
                "The Azure identity has no access to any active subscription. "
                "Set AZURE_SUBSCRIPTION_ID or --azure-subscription and assign the "
                "Reader role on the subscription."
            )
        LOGGER.info("Azure subscriptions to audit: %s", ", ".join(subscriptions))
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
        if not self.subscription_ids:
            self.subscription_ids = self.resolve_subscriptions()
        failed = 0
        for subscription_id in self.subscription_ids:
            LOGGER.info("Auditing storage accounts in %s...", subscription_id)
            try:
                yield from self._audit_subscription(subscription_id)
            except (AzureError, ResourceAccessError) as error:
                failed += 1
                self.handle_resource_error(
                    CHECK_STORAGE, f"subscription/{subscription_id}", error
                )
        if failed == len(self.subscription_ids):
            raise ResourceAccessError("No subscription could be audited.")

    def check_nsg_open_ports(self) -> Iterator[Finding]:
        """Yield network security groups that let the Internet reach SSH or RDP.

        Severity: CRITICAL, the same as an AWS security group with SSH/RDP open
        to 0.0.0.0/0: admin ports reachable from the Internet are brute-forced
        within minutes. A higher-priority Deny rule cancels the exposure if it
        covers everything the Allow opens (see :func:`nsg_exposes_port`). Like in
        AWS, an NSG is reported even if it is not attached to a subnet or
        interface yet.
        """
        if not self.subscription_ids:
            self.subscription_ids = self.resolve_subscriptions()
        failed = 0
        for subscription_id in self.subscription_ids:
            LOGGER.info("Auditing network security groups in %s...", subscription_id)
            try:
                client = self._network_client_factory(self.credential, subscription_id)
                groups = list(client.network_security_groups.list_all())
            except (AzureError, ResourceAccessError) as error:
                failed += 1
                self.handle_resource_error(
                    CHECK_NSG, f"subscription/{subscription_id}", error
                )
                continue
            for group in groups:
                try:
                    findings = list(self._nsg_findings(subscription_id, group))
                except ResourceAccessError as error:
                    self.handle_resource_error(
                        CHECK_NSG, f"{subscription_id}/{group.name}", error
                    )
                    continue
                yield from findings
        if failed == len(self.subscription_ids):
            raise ResourceAccessError("No subscription could be audited.")

    def _nsg_findings(self, subscription_id: str, group: Any) -> Iterator[Finding]:
        name = str(group.name)
        resource_group = resource_group_from_id(str(group.id))
        rules = list(model_property(group, "security_rules") or [])
        for spec in NSG_ADMIN_PORTS:
            port, check_id, label = spec.port, spec.check_id, spec.label
            if not nsg_exposes_port(rules, port):
                continue
            yield Finding(
                id=f"azure-{check_id}-{subscription_id}-{resource_group}-{name}",
                provider=CloudProvider.AZURE,
                service="Azure Network",
                resource=(
                    f"Network security group: {resource_group}/{name} "
                    f"(subscription {subscription_id})"
                ),
                severity=Severity.CRITICAL,
                description=f"Port {port} ({label}) is open to the whole Internet.",
                timestamp=datetime.now(UTC),
                remediation=(
                    f"Restrict the inbound rule for port {port} to known "
                    "administration networks, or use Azure Bastion or just-in-time access."
                ),
                check_id=check_id,
            )

    def _audit_subscription(self, subscription_id: str) -> Iterator[Finding]:
        client = self._storage_client_factory(self.credential, subscription_id)
        allowing = []
        for account in client.storage_accounts.list():
            allow_public = model_property(account, "allow_blob_public_access")
            if allow_public is False:
                continue
            # Without an explicit value it is not disabled: Microsoft's remediation
            # script and Azure Policy treat it as non-compliant.
            yield self._account_finding(
                subscription_id, str(account.name), explicit=allow_public is True
            )
            if enum_text(model_property(account, "kind")) != "FileStorage":
                allowing.append(account)
        # Azure SDK clients are thread-safe.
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
            resource=(
                f"Storage account: {account_name} (subscription {subscription_id})"
            ),
            severity=Severity.HIGH,
            description=(
                "The storage account allows anonymous public access to blobs "
                "(allowBlobPublicAccess = true)."
                if explicit
                else "The storage account does not explicitly disable anonymous "
                "public access to blobs (allowBlobPublicAccess is not set)."
            ),
            timestamp=datetime.now(UTC),
            remediation=(
                "Disable 'Allow Blob anonymous access' on the storage account "
                "(allowBlobPublicAccess = false)."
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
        description = f"The container allows anonymous public access ({access})."
        if not explicit:
            description += (
                " The account does not explicitly disable it (allowBlobPublicAccess "
                "is not set): the exposure is not confirmed."
            )
        return Finding(
            id=(
                f"azure-{CHECK_CONTAINER_PUBLIC}-{subscription_id}-"
                f"{account_name}-{container_name}"
            ),
            provider=CloudProvider.AZURE,
            service="Azure Storage",
            resource=(
                f"Container: {account_name}/{container_name} "
                f"(subscription {subscription_id})"
            ),
            severity=Severity.CRITICAL if explicit else Severity.HIGH,
            description=description,
            timestamp=datetime.now(UTC),
            remediation=(
                "Change the container's public access level to 'Private'."
            ),
            check_id=CHECK_CONTAINER_PUBLIC,
        )
