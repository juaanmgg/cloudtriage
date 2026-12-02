"""AWS security posture auditor."""

import logging
import os
import re
import threading
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
)

from core.base import BaseAuditor
from core.exceptions import (
    AuthenticationError,
    ConfigurationError,
    CSPMError,
    ResourceAccessError,
)
from core.models import CloudProvider, Finding, Severity

LOGGER = logging.getLogger(__name__)
AWS_CLIENT_CONFIG = Config(
    connect_timeout=5,
    read_timeout=10,
    retries={"max_attempts": 3, "mode": "adaptive"},
)
# Códigos de error que indican credenciales inválidas o caducadas en cualquier
# servicio: abortan la auditoría en lugar de registrarse como error parcial.
AWS_AUTH_ERROR_CODES = frozenset(
    {
        "ExpiredToken",
        "ExpiredTokenException",
        "InvalidAccessKeyId",
        "InvalidClientTokenId",
        "SignatureDoesNotMatch",
        "UnrecognizedClientException",
    }
)


DEFAULT_REGION = "us-east-1"
MAX_WORKERS = 10
# Formato de un código de región de AWS: eu-west-1, us-gov-west-1, ap-southeast-4...
REGION_PATTERN = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+$")


@dataclass(frozen=True)
class SensitivePort:
    """A port that must never be reachable from the whole Internet."""

    port: int
    check_id: str
    label: str


SENSITIVE_PORTS = (
    SensitivePort(22, "open-ssh", "SSH"),
    SensitivePort(3389, "open-rdp", "RDP"),
)
WORLD_IPV4 = "0.0.0.0/0"
WORLD_IPV6 = "::/0"
# Protocolos sin puertos: su FromPort/ToPort son tipo/código ICMP.
PORTLESS_PROTOCOLS = frozenset({"icmp", "icmpv6", "1", "58"})


def error_code(error: ClientError) -> str:
    """Return the AWS error code of a ClientError."""
    return str(error.response.get("Error", {}).get("Code", ""))


def parse_regions(value: str | None) -> list[str] | None:
    """Parse ``--regions eu-west-1,us-east-1``; ``None`` means every region.

    Raises ConfigurationError for empty lists or malformed region codes.
    """
    if value is None:
        return None
    regions = list(dict.fromkeys(part.strip() for part in value.split(",")))
    regions = [region for region in regions if region]
    if not regions:
        raise ConfigurationError("--regions no puede estar vacío.")
    invalid = [region for region in regions if not REGION_PATTERN.match(region)]
    if invalid:
        raise ConfigurationError(
            f"Regiones de AWS con formato inválido: {', '.join(invalid)}. "
            "Ejemplo válido: --regions eu-west-1,us-east-1"
        )
    return regions


def rule_exposes_port(rule: dict[str, Any], port: int) -> bool:
    """True if an ingress rule opens ``port`` to 0.0.0.0/0 or ::/0."""
    protocol = str(rule.get("IpProtocol", ""))
    if protocol == "-1":
        port_open = True
    elif protocol in PORTLESS_PROTOCOLS:
        port_open = False
    else:
        from_port = rule.get("FromPort")
        to_port = rule.get("ToPort")
        port_open = (
            isinstance(from_port, int)
            and isinstance(to_port, int)
            and from_port <= port <= to_port
        )
    if not port_open:
        return False
    return any(
        ip_range.get("CidrIp") == WORLD_IPV4 for ip_range in rule.get("IpRanges", [])
    ) or any(
        ip_range.get("CidrIpv6") == WORLD_IPV6
        for ip_range in rule.get("Ipv6Ranges", [])
    )


class AWSSecurityAuditor(BaseAuditor):
    """Audit IAM, EC2 security groups and S3 public access settings."""

    provider = CloudProvider.AWS

    def __init__(
        self,
        session: Any | None = None,
        regions: Sequence[str] | None = None,
    ) -> None:
        """Create the auditor.

        ``session`` is a ``boto3.session.Session`` (the default session is used
        when omitted). ``regions`` restricts the regional checks (EC2); when
        omitted every region enabled in the account is audited.
        """
        super().__init__()
        self.default_region = os.getenv("AWS_DEFAULT_REGION") or DEFAULT_REGION
        self.requested_regions = list(regions) if regions else None
        self.regions: list[str] = []
        self._session = session if session is not None else boto3
        self._clients: dict[tuple[str, str], Any] = {}
        self._clients_lock = threading.Lock()
        self.iam_client = self._client("iam")
        self.ec2_client = self._client("ec2")
        self.s3_client = self._client("s3")

    def _client(self, service_name: str, region_name: str | None = None) -> Any:
        """Return a cached client; creation is serialised (not thread-safe)."""
        region = region_name or self.default_region
        with self._clients_lock:
            key = (service_name, region)
            if key not in self._clients:
                self._clients[key] = self._session.client(
                    service_name,
                    region_name=region,
                    config=AWS_CLIENT_CONFIG,
                )
            return self._clients[key]

    def audit(self) -> Iterator[Finding]:
        """Yield findings from all AWS checks.

        A failing check is recorded in :attr:`errors` and the next one runs.
        """
        self.regions = self.resolve_regions()
        yield from self.run_check("iam-mfa", self.check_iam_mfa)
        yield from self.run_check("open-ports", self.check_open_ports)
        yield from self.run_check("public-s3", self.check_public_s3_buckets)

    def translate_error(self, error: Exception) -> CSPMError | None:
        """Map botocore exceptions to domain exceptions."""
        if isinstance(error, (NoCredentialsError, PartialCredentialsError)):
            return AuthenticationError("No se encontraron credenciales de AWS.")
        if isinstance(error, ClientError):
            code = error_code(error)
            if code in AWS_AUTH_ERROR_CODES:
                return AuthenticationError(
                    f"Credenciales de AWS inválidas o caducadas: {error}"
                )
            return ResourceAccessError(str(error))
        if isinstance(error, BotoCoreError):
            return ResourceAccessError(str(error))
        return None

    def check_credentials(self) -> None:
        """Validate AWS credentials without auditing cloud resources."""
        try:
            self._client("sts").get_caller_identity()
        except NoCredentialsError as error:
            raise AuthenticationError(
                "No se encontraron credenciales de AWS."
            ) from error
        except ClientError as error:
            raise AuthenticationError(
                f"No se pudieron validar las credenciales de AWS: {error}"
            ) from error

    def check_iam_mfa(self) -> Iterator[Finding]:
        """Yield IAM users without an MFA device using concurrent checks."""
        LOGGER.info("Auditando usuarios IAM (MFA)...")
        paginator = self.iam_client.get_paginator("list_users")
        users = [user for page in paginator.paginate() for user in page["Users"]]
        with ThreadPoolExecutor(max_workers=10) as executor:
            for finding in executor.map(self._check_user_mfa, users):
                if finding is not None:
                    yield finding

    def _check_user_mfa(self, user: dict[str, Any]) -> Finding | None:
        username = user["UserName"]
        try:
            if self.iam_client.list_mfa_devices(UserName=username)["MFADevices"]:
                return None
        except (ClientError, BotoCoreError) as error:
            self.handle_resource_error("iam-mfa", username, error)
            return None
        return self._finding(
            "iam-mfa",
            username,
            Severity.HIGH,
            "IAM",
            f"Usuario IAM: {username}",
            "El usuario no tiene Autenticación Multifactor (MFA) habilitada.",
            "Habilita MFA para el usuario IAM.",
        )

    def resolve_regions(self) -> list[str]:
        """Return the regions to audit: enabled regions, optionally filtered.

        ``describe_regions`` without ``AllRegions`` only returns regions that
        are enabled for the account (opt-in regions included once enabled).
        """
        try:
            response = self.ec2_client.describe_regions()
        except (ClientError, BotoCoreError) as error:
            fallback = self.requested_regions or [self.default_region]
            self.handle_resource_error(
                "open-ports",
                "describe_regions",
                error,
            )
            LOGGER.warning(
                "No se pudieron listar las regiones; se auditan: %s",
                ", ".join(fallback),
            )
            return fallback
        enabled = sorted(region["RegionName"] for region in response["Regions"])
        if self.requested_regions is None:
            return enabled
        not_enabled = [
            region for region in self.requested_regions if region not in enabled
        ]
        if not_enabled:
            raise ConfigurationError(
                "Regiones inexistentes o no habilitadas en la cuenta: "
                f"{', '.join(not_enabled)}. Habilitadas: {', '.join(enabled)}."
            )
        return list(self.requested_regions)

    def check_open_ports(self) -> Iterator[Finding]:
        """Yield security groups exposing SSH or RDP to the Internet.

        Regions are audited in parallel. A region that fails (for example
        ``UnauthorizedOperation`` or ``AuthFailure``) is recorded as a partial
        error and the remaining regions are still audited.
        """
        if not self.regions:
            self.regions = self.resolve_regions()
        regions = self.regions
        LOGGER.info(
            "Auditando Security Groups (puertos %s) en %d regiones...",
            ", ".join(str(spec.port) for spec in SENSITIVE_PORTS),
            len(regions),
        )
        # Los clientes se crean en este hilo; usarlos desde varios es seguro.
        clients = {region: self._client("ec2", region) for region in regions}
        failed_regions = 0
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = [
                (region, executor.submit(self._audit_region_ports, region, client))
                for region, client in clients.items()
            ]
            for region, future in futures:
                try:
                    yield from future.result()
                except (ClientError, BotoCoreError) as error:
                    failed_regions += 1
                    self.handle_resource_error("open-ports", region, error)
        if regions and failed_regions == len(regions):
            raise ResourceAccessError("No se pudo auditar ninguna región de EC2.")

    def check_open_ssh(self) -> Iterator[Finding]:
        """Backward-compatible alias of :meth:`check_open_ports`."""
        return self.check_open_ports()

    def _audit_region_ports(self, region: str, ec2_client: Any) -> list[Finding]:
        findings: list[Finding] = []
        paginator = ec2_client.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for security_group in page["SecurityGroups"]:
                findings.extend(self._security_group_findings(region, security_group))
        return findings

    def _security_group_findings(
        self, region: str, security_group: dict[str, Any]
    ) -> Iterator[Finding]:
        rules = security_group.get("IpPermissions", [])
        group_id = security_group["GroupId"]
        group_name = security_group.get("GroupName", group_id)
        for spec in SENSITIVE_PORTS:
            # Un único hallazgo por grupo y puerto aunque varias reglas lo abran.
            if any(rule_exposes_port(rule, spec.port) for rule in rules):
                yield self._finding(
                    spec.check_id,
                    f"{region}-{group_id}",
                    Severity.CRITICAL,
                    "EC2",
                    f"Security Group: {group_name} ({group_id}) [{region}]",
                    f"El puerto {spec.port} ({spec.label}) está expuesto a "
                    "todo Internet.",
                    f"Restringe el puerto {spec.port} a redes de administración "
                    "conocidas o usa un bastión / Session Manager.",
                )

    def check_public_s3_buckets(self) -> Iterator[Finding]:
        """Yield bucket findings using concurrent public-access checks."""
        LOGGER.info("Auditando Buckets S3 (Acceso Público)...")
        buckets = self.s3_client.list_buckets()["Buckets"]
        with ThreadPoolExecutor(max_workers=10) as executor:
            for finding in executor.map(self._check_bucket_public_access, buckets):
                if finding is not None:
                    yield finding

    def _check_bucket_public_access(self, bucket: dict[str, Any]) -> Finding | None:
        bucket_name = bucket["Name"]
        try:
            config = self.s3_client.get_public_access_block(Bucket=bucket_name)[
                "PublicAccessBlockConfiguration"
            ]
            if all(config.values()):
                return None
            return self._finding(
                "public-s3",
                bucket_name,
                Severity.HIGH,
                "S3",
                f"Bucket S3: {bucket_name}",
                "El bucket no tiene bloqueado el acceso público en todas sus políticas.",
                "Activa todas las opciones de bloqueo de acceso público del bucket.",
            )
        except ClientError as error:
            if error_code(error) == "NoSuchPublicAccessBlockConfiguration":
                return self._finding(
                    "public-s3",
                    bucket_name,
                    Severity.CRITICAL,
                    "S3",
                    f"Bucket S3: {bucket_name}",
                    "El bucket NO tiene configurado ningún bloque de acceso público.",
                    "Configura Public Access Block en el bucket S3.",
                )
            self.handle_resource_error("public-s3", bucket_name, error)
            return None
        except BotoCoreError as error:
            self.handle_resource_error("public-s3", bucket_name, error)
            return None

    @staticmethod
    def _finding(
        check_id: str,
        resource_id: str,
        severity: Severity,
        service: str,
        resource: str,
        description: str,
        remediation: str,
    ) -> Finding:
        return Finding(
            id=f"aws-{check_id}-{resource_id}",
            provider=CloudProvider.AWS,
            service=service,
            resource=resource,
            severity=severity,
            description=description,
            timestamp=datetime.now(timezone.utc),
            remediation=remediation,
        )


CloudSecurityAuditor = AWSSecurityAuditor
