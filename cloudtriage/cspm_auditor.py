"""AWS security posture auditor."""

import csv
import io
import logging
import os
import re
import threading
import time
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
)

from cloudtriage.core.base import BaseAuditor
from cloudtriage.core.exceptions import (
    AuthenticationError,
    ConfigurationError,
    CSPMError,
    ResourceAccessError,
)
from cloudtriage.core.models import CloudProvider, Finding, Severity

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


CHECK_IAM = "iam-mfa"
ROOT_ACCOUNT_USER = "<root_account>"
CREDENTIAL_REPORT_TIMEOUT_SECONDS = 60.0
CREDENTIAL_REPORT_POLL_SECONDS = 2.0
CHECK_S3 = "public-s3"
NO_PUBLIC_ACCESS_BLOCK = "NoSuchPublicAccessBlockConfiguration"
PUBLIC_ACCESS_BLOCK_OPTIONS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)
CHECK_CLOUDTRAIL = "cloudtrail-disabled"
READ_WRITE_ALL = frozenset({"ReadOnly", "WriteOnly"})
# Marca de una trail parada (distinta del conjunto vacío de una trail activa
# que no registra eventos de gestión).
NOT_LOGGING: frozenset[str] = frozenset({"<not-logging>"})


def effective_public_access_block(
    account: dict[str, bool], bucket: dict[str, bool]
) -> dict[str, bool]:
    """Combine account and bucket PAB: each option applies if either sets it."""
    return {
        option: bool(account.get(option)) or bool(bucket.get(option))
        for option in PUBLIC_ACCESS_BLOCK_OPTIONS
    }


def is_fully_blocked(configuration: dict[str, bool]) -> bool:
    """True when the 4 Block Public Access options are enabled."""
    return all(
        bool(configuration.get(option)) for option in PUBLIC_ACCESS_BLOCK_OPTIONS
    )


def bucket_region_from_location(location_constraint: str | None) -> str:
    """Translate GetBucketLocation's LocationConstraint into a region code."""
    if not location_constraint:
        return "us-east-1"
    if location_constraint == "EU":
        return "eu-west-1"
    return location_constraint


def account_from_arn(arn: str) -> str:
    """Return the account id of an ARN (``arn:aws:iam::123456789012:root``)."""
    parts = arn.split(":")
    return parts[4] if len(parts) > 4 and parts[4] else "desconocida"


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


def management_event_types(event_selectors: dict[str, Any]) -> frozenset[str]:
    """Return which management events (``ReadOnly``/``WriteOnly``) a trail logs.

    ``event_selectors`` is a ``GetEventSelectors`` response, with either basic
    ``EventSelectors`` or ``AdvancedEventSelectors``. An advanced selector logs
    management events when its ``eventCategory`` field equals ``Management``;
    a ``readOnly`` field restricts it to reads (``true``) or writes (``false``).
    """
    covered: set[str] = set()
    for selector in event_selectors.get("EventSelectors") or []:
        if not selector.get("IncludeManagementEvents", True):
            continue
        read_write = selector.get("ReadWriteType", "All")
        covered |= READ_WRITE_ALL if read_write == "All" else {read_write}
    for selector in event_selectors.get("AdvancedEventSelectors") or []:
        fields = {
            field.get("Field"): field for field in selector.get("FieldSelectors", [])
        }
        category = fields.get("eventCategory", {})
        if "Management" not in category.get("Equals", []):
            continue
        read_only = fields.get("readOnly", {}).get("Equals", [])
        if read_only == ["true"]:
            covered.add("ReadOnly")
        elif read_only == ["false"]:
            covered.add("WriteOnly")
        else:
            covered |= READ_WRITE_ALL
    return frozenset(covered)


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
    """Audit IAM, EC2 security groups, S3 public access and CloudTrail."""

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
        # Inyectables para que los tests no esperen de verdad.
        self.sleep = time.sleep
        self.monotonic = time.monotonic
        self.iam_client = self._client("iam")
        self.ec2_client = self._client("ec2")
        self.s3_client = self._client("s3")

    def _client(self, service_name: str, region_name: str | None = None) -> Any:
        """Return a cached client; creation is serialised (not thread-safe)."""
        region = region_name or self.default_region
        with self._clients_lock:
            key = (service_name, region)
            if key not in self._clients:
                try:
                    self._clients[key] = self._session.client(
                        service_name,
                        region_name=region,
                        config=AWS_CLIENT_CONFIG,
                    )
                except BotoCoreError as error:
                    # p. ej. ProfileNotFound: AWS_PROFILE apunta a un perfil
                    # inexistente. Es configuración, no un fallo de un recurso.
                    raise ConfigurationError(
                        f"Configuración de AWS inválida: {error}"
                    ) from error
            return self._clients[key]

    def audit(self) -> Iterator[Finding]:
        """Yield findings from all AWS checks.

        A failing check is recorded in :attr:`errors` and the next one runs.
        """
        self.regions = self.resolve_regions()
        yield from self.run_check(CHECK_IAM, self.check_iam_mfa)
        yield from self.run_check("open-ports", self.check_open_ports)
        yield from self.run_check(CHECK_S3, self.check_public_s3_buckets)
        yield from self.run_check(CHECK_CLOUDTRAIL, self.check_cloudtrail)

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
        except BotoCoreError as error:
            raise ResourceAccessError(
                f"No se pudo contactar con AWS para validar las credenciales: {error}"
            ) from error

    def check_iam_mfa(self) -> Iterator[Finding]:
        """Yield console users and the root account without MFA.

        Uses the IAM credential report: a user that only has access keys
        (``password_enabled == false``) is not reported.
        """
        LOGGER.info("Auditando MFA de IAM (credential report)...")
        for row in self.credential_report():
            user = row.get("user", "")
            mfa_active = row.get("mfa_active", "").lower() == "true"
            if mfa_active:
                continue
            if user == ROOT_ACCOUNT_USER:
                account_id = account_from_arn(row.get("arn", ""))
                yield self._finding(
                    "root-mfa",
                    account_id,
                    Severity.CRITICAL,
                    "IAM",
                    f"Cuenta raíz: {account_id}",
                    "La cuenta raíz no tiene Autenticación Multifactor (MFA) "
                    "habilitada.",
                    "Activa MFA (preferiblemente hardware o passkey) en el usuario "
                    "raíz y evita usarlo en el día a día.",
                )
            elif row.get("password_enabled", "").lower() == "true":
                yield self._finding(
                    CHECK_IAM,
                    user,
                    Severity.HIGH,
                    "IAM",
                    f"Usuario IAM: {user}",
                    "El usuario no tiene Autenticación Multifactor (MFA) habilitada.",
                    "Habilita MFA para el usuario IAM.",
                )

    def credential_report(self) -> list[dict[str, str]]:
        """Generate the IAM credential report, wait until COMPLETE and parse it."""
        deadline = self.monotonic() + CREDENTIAL_REPORT_TIMEOUT_SECONDS
        while True:
            state = self.iam_client.generate_credential_report().get("State")
            if state == "COMPLETE":
                break
            if self.monotonic() >= deadline:
                raise ResourceAccessError(
                    "El credential report de IAM no se completó en "
                    f"{CREDENTIAL_REPORT_TIMEOUT_SECONDS:.0f} s (estado: {state})."
                )
            LOGGER.debug("Credential report en estado %s; esperando...", state)
            self.sleep(CREDENTIAL_REPORT_POLL_SECONDS)
        content = self.iam_client.get_credential_report()["Content"]
        text = content.decode("utf-8") if isinstance(content, bytes) else str(content)
        return list(csv.DictReader(io.StringIO(text)))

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
        """Yield S3 buckets that are public or lack an effective Public Access Block.

        Severity matrix:

        * effective PAB (account OR bucket) with the 4 options -> no finding;
        * bucket policy public (``PolicyStatus.IsPublic``) and no effective
          ``RestrictPublicBuckets`` -> CRITICAL;
        * otherwise -> MEDIUM (public access is not blocked). A public policy
          with ``RestrictPublicBuckets`` only grants access to AWS service
          principals and the owner account, so it is not exposed; the MEDIUM
          finding says so, because disabling that option would expose it.

        If every bucket fails, the check fails (``ResourceAccessError``).
        """
        LOGGER.info("Auditando Buckets S3 (Acceso Público)...")
        account_block = self._account_public_access_block()
        if account_block is not None and is_fully_blocked(account_block):
            LOGGER.info(
                "La cuenta tiene activado el Public Access Block completo: "
                "ningún bucket puede ser público por ACL o política."
            )
            return
        paginator = self.s3_client.get_paginator("list_buckets")
        buckets = [
            bucket for page in paginator.paginate() for bucket in page["Buckets"]
        ]
        failed = 0
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            for audited, finding in executor.map(
                lambda bucket: self._check_bucket_public_access(
                    bucket, account_block or {}
                ),
                buckets,
            ):
                if not audited:
                    failed += 1
                elif finding is not None:
                    yield finding
        if buckets and failed == len(buckets):
            raise ResourceAccessError("No se pudo auditar ningún bucket de S3.")

    def check_cloudtrail(self) -> Iterator[Finding]:
        """Yield a finding when no multi-region trail records management events.

        Severity matrix (CIS AWS Foundations 3.1):

        * no multi-region trail that is logging -> HIGH: activity in the
          account leaves no audit trail, so an incident cannot be investigated.
          Not CRITICAL because nothing is exposed by itself;
        * a multi-region trail is logging but misses read or write management
          events -> MEDIUM: there is an audit trail, with gaps;
        * at least one multi-region trail logging every management event,
          organization trails included -> no finding.

        A trail whose status or selectors cannot be read (for example an
        organization trail seen from a member account) is a partial error,
        never evidence that CloudTrail is disabled: while any trail is
        unknown and none is confirmed incomplete, no finding is emitted. If
        every trail is unknown the check fails.
        """
        LOGGER.info("Auditando CloudTrail (trails multirregión)...")
        account_id = str(self._client("sts").get_caller_identity()["Account"])
        trails = self._client("cloudtrail").describe_trails(
            includeShadowTrails=True
        )["trailList"]
        multi_region = [trail for trail in trails if trail.get("IsMultiRegionTrail")]
        logging_incomplete: list[str] = []
        unknown = 0
        for trail in multi_region:
            result = self._trail_management_coverage(trail)
            if result is None:
                unknown += 1
            elif result == READ_WRITE_ALL:
                return
            elif result is not NOT_LOGGING:
                logging_incomplete.append(str(trail.get("Name", trail["TrailARN"])))
        if multi_region and unknown == len(multi_region):
            raise ResourceAccessError(
                "No se pudo leer el estado de ninguna trail multirregión de CloudTrail."
            )
        if logging_incomplete:
            yield self._finding(
                CHECK_CLOUDTRAIL,
                account_id,
                Severity.MEDIUM,
                "CloudTrail",
                f"Cuenta: {account_id}",
                "Las trails multirregión activas ("
                + ", ".join(sorted(logging_incomplete))
                + ") no registran todos los eventos de gestión (lectura y "
                "escritura): parte de la actividad de la cuenta no queda auditada.",
                "Edita la trail y, en «Eventos de administración», marca «Lectura» "
                "y «Escritura» (aws cloudtrail put-event-selectors con "
                "ReadWriteType=All e IncludeManagementEvents=true).",
            )
            return
        if unknown:
            return
        yield self._finding(
            CHECK_CLOUDTRAIL,
            account_id,
            Severity.HIGH,
            "CloudTrail",
            f"Cuenta: {account_id}",
            "La cuenta no tiene ninguna trail de CloudTrail multirregión activa: "
            "las acciones que se hagan en ella no quedan registradas y un "
            "incidente no se podría investigar.",
            "Crea una trail multirregión con eventos de administración de lectura y "
            "escritura (aws cloudtrail create-trail --is-multi-region-trail y "
            "aws cloudtrail start-logging), o una trail de organización desde la "
            "cuenta de administración.",
        )

    def _trail_management_coverage(
        self, trail: dict[str, Any]
    ) -> frozenset[str] | None:
        """Management event types logged by an active trail.

        :data:`NOT_LOGGING` when the trail is stopped (a logging trail without
        management events returns an empty set); ``None`` when it cannot be read.
        Calls go to the trail's home region using its ARN, as required for
        shadow and organization trails.
        """
        arn = str(trail["TrailARN"])
        client = self._client("cloudtrail", trail.get("HomeRegion"))
        try:
            if not client.get_trail_status(Name=arn).get("IsLogging", False):
                return NOT_LOGGING
            return management_event_types(client.get_event_selectors(TrailName=arn))
        except (ClientError, BotoCoreError) as error:
            self.handle_resource_error(CHECK_CLOUDTRAIL, arn, error)
            return None

    def _account_public_access_block(self) -> dict[str, bool] | None:
        """Account-level Public Access Block; ``None`` if it cannot be read."""
        try:
            account_id = str(self._client("sts").get_caller_identity()["Account"])
        except (ClientError, BotoCoreError) as error:
            self.handle_resource_error(CHECK_S3, "sts:GetCallerIdentity", error)
            return None
        try:
            response = self._client("s3control").get_public_access_block(
                AccountId=account_id
            )
        except ClientError as error:
            if error_code(error) == NO_PUBLIC_ACCESS_BLOCK:
                return {}
            self.handle_resource_error(CHECK_S3, f"account/{account_id}", error)
            return None
        except BotoCoreError as error:
            self.handle_resource_error(CHECK_S3, f"account/{account_id}", error)
            return None
        return dict(response["PublicAccessBlockConfiguration"])

    def _bucket_region(self, bucket: dict[str, Any]) -> str:
        region = bucket.get("BucketRegion")
        if region:
            return str(region)
        location = self.s3_client.get_bucket_location(Bucket=bucket["Name"])
        return bucket_region_from_location(location.get("LocationConstraint"))

    def _check_bucket_public_access(
        self, bucket: dict[str, Any], account_block: dict[str, bool]
    ) -> tuple[bool, Finding | None]:
        """Return ``(audited, finding)``; ``audited`` is False on a partial error."""
        bucket_name = bucket["Name"]
        try:
            region = self._bucket_region(bucket)
            # Cliente de la región del bucket: evita redirecciones 301.
            s3_client = self._client("s3", region)
            bucket_block = self._bucket_public_access_block(s3_client, bucket_name)
            effective = effective_public_access_block(account_block, bucket_block)
            if is_fully_blocked(effective):
                return True, None
            policy_public = self._bucket_policy_is_public(s3_client, bucket_name)
            if policy_public and not effective["RestrictPublicBuckets"]:
                return True, self._finding(
                    "s3-public-policy",
                    bucket_name,
                    Severity.CRITICAL,
                    "S3",
                    f"Bucket S3: {bucket_name} [{region}]",
                    "El bucket es público por su política (bucket policy).",
                    "Elimina las sentencias con Principal \"*\" de la política o "
                    "restríngelas con condiciones, y activa Block Public Access.",
                )
            description = (
                "El bucket no tiene bloqueado el acceso público (Block Public "
                "Access incompleto en el bucket y en la cuenta)."
            )
            if policy_public:
                description += (
                    " Su política es pública: RestrictPublicBuckets impide hoy el "
                    "acceso, pero si se desactiva el bucket quedará expuesto."
                )
            return True, self._finding(
                "s3-public-access-block",
                bucket_name,
                Severity.MEDIUM,
                "S3",
                f"Bucket S3: {bucket_name} [{region}]",
                description,
                "Activa las 4 opciones de Block Public Access en la cuenta "
                "o en el bucket.",
            )
        except (ClientError, BotoCoreError) as error:
            self.handle_resource_error(CHECK_S3, bucket_name, error)
            return False, None

    @staticmethod
    def _bucket_public_access_block(
        s3_client: Any, bucket_name: str
    ) -> dict[str, bool]:
        try:
            response = s3_client.get_public_access_block(Bucket=bucket_name)
        except ClientError as error:
            if error_code(error) == NO_PUBLIC_ACCESS_BLOCK:
                return {}
            raise
        return dict(response["PublicAccessBlockConfiguration"])

    @staticmethod
    def _bucket_policy_is_public(s3_client: Any, bucket_name: str) -> bool:
        try:
            response = s3_client.get_bucket_policy_status(Bucket=bucket_name)
        except ClientError as error:
            if error_code(error) == "NoSuchBucketPolicy":
                return False
            raise
        return bool(response.get("PolicyStatus", {}).get("IsPublic", False))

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
            timestamp=datetime.now(UTC),
            remediation=remediation,
            check_id=check_id,
        )


CloudSecurityAuditor = AWSSecurityAuditor
