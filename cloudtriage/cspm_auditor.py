"""AWS security posture auditor."""

import csv
import io
import logging
import os
import re
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    CredentialRetrievalError,
    LoginError,
    NoCredentialsError,
    PartialCredentialsError,
    RefreshWithMFAUnsupportedError,
    SSOError,
    TokenRetrievalError,
)

from cloudtriage.core.base import BaseAuditor
from cloudtriage.core.exceptions import (
    AuthenticationError,
    ConfigurationError,
    CSPMError,
    ResourceAccessError,
)
from cloudtriage.core.models import CloudProvider, Finding, SensitivePort, Severity

# Expired SSO, `aws login` or assumed-role sessions fail before the request is sent.
AWS_SESSION_ERRORS = (
    CredentialRetrievalError,
    LoginError,
    RefreshWithMFAUnsupportedError,
    SSOError,
    TokenRetrievalError,
)
LOGGER = logging.getLogger(__name__)
AWS_CLIENT_CONFIG = Config(
    connect_timeout=5,
    read_timeout=10,
    retries={"max_attempts": 3, "mode": "adaptive"},
)
# Answers of STS that say nothing about the credentials (a policy or a busy
# service). Any other rejection means that they are not valid.
STS_REFUSAL_CODES = frozenset(
    {
        "AccessDenied",
        "InternalFailure",
        "RequestLimitExceeded",
        "ServiceUnavailable",
        "Throttling",
        "ThrottlingException",
    }
)
# Calls botocore makes to get or renew a session: the auditor never makes them.
AWS_SESSION_OPERATIONS = frozenset(
    {
        "AssumeRole",
        "AssumeRoleWithSAML",
        "AssumeRoleWithWebIdentity",
        "CreateOAuth2Token",
        "CreateToken",
        "GetRoleCredentials",
    }
)
# Error codes that mean invalid or expired credentials in any service: they
# stop the audit instead of being recorded as a partial error.
AWS_AUTH_ERROR_CODES = frozenset(
    {
        "ExpiredToken",
        "ExpiredTokenException",
        "InvalidAccessKeyId",
        "InvalidClientTokenId",
        "RequestExpired",
        "SignatureDoesNotMatch",
        "UnrecognizedClientException",
    }
)


DEFAULT_REGION = "us-east-1"
# Shape of an AWS region code: eu-west-1, us-gov-west-1, ap-southeast-4...
REGION_PATTERN = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+$")


SENSITIVE_PORTS = (
    SensitivePort(22, "open-ssh", "SSH"),
    SensitivePort(3389, "open-rdp", "RDP"),
)
# Database engines that must never listen on the Internet. All of them get a
# single finding per security group, listing every exposed port.
DATABASE_PORTS = (
    SensitivePort(3306, "open-database-port", "MySQL/MariaDB"),
    SensitivePort(5432, "open-database-port", "PostgreSQL"),
    SensitivePort(1433, "open-database-port", "SQL Server"),
    SensitivePort(27017, "open-database-port", "MongoDB"),
    SensitivePort(6379, "open-database-port", "Redis"),
)
WORLD_IPV4 = "0.0.0.0/0"
WORLD_IPV6 = "::/0"
# Portless protocols: their FromPort/ToPort are an ICMP type/code.
PORTLESS_PROTOCOLS = frozenset({"icmp", "icmpv6", "1", "58"})


CHECK_IAM = "iam-mfa"
ROOT_ACCOUNT_USER = "<root_account>"
CREDENTIAL_REPORT_TIMEOUT_SECONDS = 60.0
CREDENTIAL_REPORT_POLL_SECONDS = 2.0
CHECK_ACCESS_KEYS = "iam-access-keys"
ACCESS_KEY_MAX_AGE = timedelta(days=90)
ACCESS_KEY_SLOTS = (1, 2)
CHECK_S3 = "public-s3"
NO_PUBLIC_ACCESS_BLOCK = "NoSuchPublicAccessBlockConfiguration"
PUBLIC_ACCESS_BLOCK_OPTIONS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)
# ACL groups that include people outside the account.
PUBLIC_ACL_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "anyone on the internet",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": (
        "anyone with an AWS account"
    ),
}
CHECK_CLOUDTRAIL = "cloudtrail-disabled"
CHECK_SNAPSHOTS = "public-snapshots"
CHECK_RDS_PUBLIC = "rds-public"
READ_WRITE_ALL = frozenset({"ReadOnly", "WriteOnly"})
# Marker for a stopped trail (unlike the empty set of an active trail that
# logs no management events).
NOT_LOGGING: frozenset[str] = frozenset({"<not-logging>"})


def effective_public_access_block(
    account: dict[str, bool], bucket: dict[str, bool]
) -> dict[str, bool]:
    """Combine account and bucket PAB: each option applies if either sets it."""
    return {
        option: bool(account.get(option)) or bool(bucket.get(option))
        for option in PUBLIC_ACCESS_BLOCK_OPTIONS
    }


def public_acl_grants(acl: dict[str, Any]) -> dict[str, list[str]]:
    """Permissions a ``GetBucketAcl`` response gives to each public group.

    Keys are the readable names in :data:`PUBLIC_ACL_GROUPS`; an empty result
    means the ACL is not public.
    """
    grants: dict[str, set[str]] = {}
    for grant in acl.get("Grants", []):
        uri = str(grant.get("Grantee", {}).get("URI", ""))
        if uri in PUBLIC_ACL_GROUPS:
            grants.setdefault(uri, set()).add(str(grant.get("Permission")))
    return {
        name: sorted(grants[uri])
        for uri, name in PUBLIC_ACL_GROUPS.items()
        if uri in grants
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
    return parts[4] if len(parts) > 4 and parts[4] else "unknown"


def snapshot_is_public(attributes: dict[str, Any]) -> bool:
    """True if an RDS snapshot's ``restore`` attribute includes ``all``."""
    return any(
        attribute.get("AttributeName") == "restore"
        and "all" in attribute.get("AttributeValues", [])
        for attribute in attributes.get("DBSnapshotAttributes", [])
        + attributes.get("DBClusterSnapshotAttributes", [])
    )


def parse_report_date(value: str) -> datetime | None:
    """Parse a credential report timestamp; ``None`` for ``N/A`` and blanks."""
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def error_code(error: ClientError) -> str:
    """Return the AWS error code of a ClientError."""
    return str(error.response.get("Error", {}).get("Code", ""))


def is_sts_refusal(error: ClientError) -> bool:
    """True if STS refused or failed the call without judging the credentials."""
    status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
    return status >= 500 or error_code(error) in STS_REFUSAL_CODES


def parse_regions(value: str | None) -> list[str] | None:
    """Parse ``--regions eu-west-1,us-east-1``; ``None`` means every region.

    Raises ConfigurationError for empty lists or malformed region codes.
    """
    if value is None:
        return None
    regions = list(dict.fromkeys(part.strip() for part in value.split(",")))
    regions = [region for region in regions if region]
    if not regions:
        raise ConfigurationError("--regions cannot be empty.")
    invalid = [region for region in regions if not REGION_PATTERN.match(region)]
    if invalid:
        raise ConfigurationError(
            f"Malformed AWS regions: {', '.join(invalid)}. "
            "Valid example: --regions eu-west-1,us-east-1"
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
        # Injectable so that tests never really wait.
        self.sleep = time.sleep
        self.monotonic = time.monotonic
        self.now: Callable[[], datetime] = lambda: datetime.now(UTC)
        self._credential_report: list[dict[str, str]] | None = None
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
                    # e.g. ProfileNotFound: AWS_PROFILE names a missing
                    # profile. That is configuration, not a resource failure.
                    raise ConfigurationError(
                        f"Invalid AWS configuration: {error}"
                    ) from error
            return self._clients[key]

    def audit(self) -> Iterator[Finding]:
        """Yield findings from all AWS checks.

        A failing check is recorded in :attr:`errors` and the next one runs.
        """
        self.regions = self.resolve_regions()
        yield from self.run_check(CHECK_IAM, self.check_iam_mfa)
        yield from self.run_check(CHECK_ACCESS_KEYS, self.check_iam_access_keys)
        yield from self.run_check("open-ports", self.check_open_ports)
        yield from self.run_check(CHECK_S3, self.check_public_s3_buckets)
        yield from self.run_check(CHECK_CLOUDTRAIL, self.check_cloudtrail)
        yield from self.run_check(CHECK_SNAPSHOTS, self.check_public_snapshots)
        yield from self.run_check(CHECK_RDS_PUBLIC, self.check_rds_public)

    def translate_error(self, error: Exception) -> CSPMError | None:
        """Map botocore exceptions to domain exceptions."""
        if isinstance(error, (NoCredentialsError, PartialCredentialsError)):
            return AuthenticationError("No AWS credentials were found.")
        if isinstance(error, AWS_SESSION_ERRORS):
            return AuthenticationError(f"Invalid or expired AWS credentials: {error}")
        if isinstance(error, ClientError):
            if (
                error_code(error) in AWS_AUTH_ERROR_CODES
                or error.operation_name in AWS_SESSION_OPERATIONS
            ):
                return AuthenticationError(
                    f"Invalid or expired AWS credentials: {error}"
                )
            return ResourceAccessError(str(error))
        if isinstance(error, BotoCoreError):
            return ResourceAccessError(str(error))
        return None

    def check_credentials(self) -> None:
        """Validate AWS credentials without auditing cloud resources."""
        try:
            self._client("sts").get_caller_identity()
        except (ClientError, BotoCoreError) as error:
            translated = self.translate_error(error)
            if isinstance(translated, AuthenticationError):
                raise translated from error
            message = f"Could not validate the AWS credentials: {error}"
            if isinstance(error, ClientError) and not is_sts_refusal(error):
                raise AuthenticationError(message) from error
            raise ResourceAccessError(message) from error

    def check_iam_mfa(self) -> Iterator[Finding]:
        """Yield console users and the root account without MFA.

        Uses the IAM credential report: a user that only has access keys
        (``password_enabled == false``) is not reported.
        """
        LOGGER.info("Auditing IAM MFA (credential report)...")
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
                    f"Root account: {account_id}",
                    "The root account does not have multi-factor authentication "
                    "(MFA) enabled.",
                    "Enable MFA (preferably a hardware key or passkey) on the root "
                    "user and avoid using it day to day.",
                )
            elif row.get("password_enabled", "").lower() == "true":
                yield self._finding(
                    CHECK_IAM,
                    user,
                    Severity.HIGH,
                    "IAM",
                    f"IAM user: {user}",
                    "The user does not have multi-factor authentication (MFA) "
                    "enabled.",
                    "Enable MFA for the IAM user.",
                )

    def check_iam_access_keys(self) -> Iterator[Finding]:
        """Yield active access keys of the root account and stale user keys.

        Severity matrix:

        * Root account with an active access key: CRITICAL (CIS AWS 1.4). The
          key has unrestricted, unscoped power over the whole account.
        * IAM user key active for more than 90 days without rotation: MEDIUM
          (CIS 1.14). ``access_key_N_last_rotated`` is the key's creation date
          when it was never rotated, so an old key unused for 90 days (CIS
          1.12) is covered too, and the finding says so.

        A user key created less than 90 days ago is never reported, used or not.
        Uses the IAM credential report shared with :meth:`check_iam_mfa`.
        """
        LOGGER.info("Auditing IAM access keys (credential report)...")
        now = self.now()
        for row in self.credential_report():
            user = row.get("user", "")
            active = [
                slot
                for slot in ACCESS_KEY_SLOTS
                if row.get(f"access_key_{slot}_active", "").lower() == "true"
            ]
            if user == ROOT_ACCOUNT_USER:
                if active:
                    account_id = account_from_arn(row.get("arn", ""))
                    yield self._finding(
                        "root-access-keys",
                        account_id,
                        Severity.CRITICAL,
                        "IAM",
                        f"Root account: {account_id}",
                        "The root account has an active access key: anyone who "
                        "gets it controls the whole account, with no way to "
                        "limit its permissions.",
                        "Delete the root user's access keys and use IAM roles "
                        "or users with only the permissions they need.",
                    )
                continue
            for slot in active:
                finding = self._stale_key_finding(row, user, slot, now)
                if finding is not None:
                    yield finding

    def _stale_key_finding(
        self, row: dict[str, str], user: str, slot: int, now: datetime
    ) -> Finding | None:
        created = parse_report_date(row.get(f"access_key_{slot}_last_rotated", ""))
        if created is None or now - created <= ACCESS_KEY_MAX_AGE:
            return None
        age = (now - created).days
        last_used = parse_report_date(row.get(f"access_key_{slot}_last_used_date", ""))
        if last_used is None or now - last_used > ACCESS_KEY_MAX_AGE:
            unused = (
                "has never been used"
                if last_used is None
                else f"has not been used for {(now - last_used).days} days"
            )
            description = (
                f"Access key {slot} is {age} days old and {unused}: an unused, "
                "active key is a credential that can leak with no benefit."
            )
            remediation = (
                "Deactivate the key, check that nothing breaks, and delete it."
            )
        else:
            description = (
                f"Access key {slot} has not been rotated for {age} days: the "
                "longer a key lives, the more places it can leak from."
            )
            remediation = (
                "Create a new key, switch the applications to it, then "
                "deactivate and delete the old one. Prefer IAM roles where possible."
            )
        return self._finding(
            "access-key-stale",
            f"{user}-key{slot}",
            Severity.MEDIUM,
            "IAM",
            f"IAM user: {user} (access key {slot})",
            description,
            remediation,
        )

    def credential_report(self) -> list[dict[str, str]]:
        """Generate the IAM credential report, wait until COMPLETE and parse it.

        The parsed report is cached: the IAM checks share one report per audit.
        """
        if self._credential_report is not None:
            return self._credential_report
        deadline = self.monotonic() + CREDENTIAL_REPORT_TIMEOUT_SECONDS
        while True:
            state = self.iam_client.generate_credential_report().get("State")
            if state == "COMPLETE":
                break
            if self.monotonic() >= deadline:
                raise ResourceAccessError(
                    "The IAM credential report did not complete within "
                    f"{CREDENTIAL_REPORT_TIMEOUT_SECONDS:.0f} s (state: {state})."
                )
            LOGGER.debug("Credential report in state %s; waiting...", state)
            self.sleep(CREDENTIAL_REPORT_POLL_SECONDS)
        content = self.iam_client.get_credential_report()["Content"]
        text = content.decode("utf-8") if isinstance(content, bytes) else str(content)
        self._credential_report = list(csv.DictReader(io.StringIO(text)))
        return self._credential_report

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
                "Could not list the regions; auditing: %s",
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
                "Regions that do not exist or are not enabled in the account: "
                f"{', '.join(not_enabled)}. Enabled: {', '.join(enabled)}."
            )
        return list(self.requested_regions)

    def check_open_ports(self) -> Iterator[Finding]:
        """Yield security groups exposing SSH, RDP or a database port to the Internet.

        Severity: CRITICAL for all of them. SSH and RDP open to 0.0.0.0/0 are
        brute-forced within minutes; database ports are scanned just as fast,
        and engines such as Redis or MongoDB often run without authentication.
        A group is reported even if nothing is attached to it yet (see
        ``docs/decisions.md``).

        Regions are audited in parallel. A region that fails (for example
        ``UnauthorizedOperation`` or ``AuthFailure``) is recorded as a partial
        error and the remaining regions are still audited.
        """
        LOGGER.info(
            "Auditing security groups (ports %s) in every region...",
            ", ".join(str(spec.port) for spec in SENSITIVE_PORTS + DATABASE_PORTS),
        )
        yield from self._audit_regions(
            "open-ports", "ec2", "EC2", self._audit_region_ports
        )

    def _audit_regions(
        self,
        check: str,
        service: str,
        label: str,
        audit_region: Callable[[str, Any], Iterable[Finding]],
    ) -> Iterator[Finding]:
        """Run ``audit_region(region, client)`` in parallel in every region.

        A region that fails (for example ``UnauthorizedOperation`` or
        ``AuthFailure``) is recorded as a partial error and the remaining
        regions are still audited; if every region fails the check fails.
        """
        if not self.regions:
            self.regions = self.resolve_regions()
        regions = self.regions
        # Clients are created in this thread; using them from several is safe.
        clients = {region: self._client(service, region) for region in regions}
        failed_regions = 0
        for region, findings, error in self.run_parallel(
            lambda region: audit_region(region, clients[region]), clients
        ):
            yield from findings
            if error is not None:
                failed_regions += not findings
                self.handle_resource_error(check, region, error)
        if regions and failed_regions == len(regions):
            raise ResourceAccessError(f"No {label} region could be audited.")

    def check_public_snapshots(self) -> Iterator[Finding]:
        """Yield EBS, RDS and Aurora snapshots that anyone can restore.

        Severity: CRITICAL. A public snapshot is a full copy of a disk or a
        database that any AWS account in the world can restore and read.
        Snapshots shared with specific accounts are not public and are not
        reported.
        """
        LOGGER.info("Auditing public EBS and RDS snapshots in every region...")
        parts: tuple[tuple[str, str, Callable[[str, Any], Iterable[Finding]]], ...] = (
            ("ec2", "EC2", self._audit_region_ebs_snapshots),
            ("rds", "RDS", self._audit_region_rds_snapshots),
        )
        failures: list[str] = []
        for service, label, audit_region in parts:
            try:
                yield from self._audit_regions(
                    CHECK_SNAPSHOTS, service, label, audit_region
                )
            except ResourceAccessError as error:
                # Its regions are already recorded as partial errors; the
                # other service is still audited.
                failures.append(str(error))
        if len(failures) == len(parts):
            raise ResourceAccessError(" ".join(failures))

    def _audit_region_ebs_snapshots(self, region: str, ec2_client: Any) -> Iterator[Finding]:
        paginator = ec2_client.get_paginator("describe_snapshots")
        # Only this account's snapshots that every account can restore.
        pages = paginator.paginate(OwnerIds=["self"], RestorableByUserIds=["all"])
        for page in pages:
            for snapshot in page.get("Snapshots", []):
                snapshot_id = str(snapshot["SnapshotId"])
                yield self._finding(
                    "ebs-snapshot-public",
                    f"{region}-{snapshot_id}",
                    Severity.CRITICAL,
                    "EC2",
                    f"EBS snapshot: {snapshot_id} [{region}]",
                    "The EBS snapshot is public: any AWS account can create "
                    "a volume from it and read the whole disk.",
                    "Make the snapshot private (Modify permissions > Private) "
                    "and share it only with specific account ids if needed.",
                )

    def _audit_region_rds_snapshots(self, region: str, rds_client: Any) -> Iterator[Finding]:
        kinds = (
            (
                "describe_db_snapshots",
                "DBSnapshots",
                "DBSnapshotIdentifier",
                "describe_db_snapshot_attributes",
                "DBSnapshotAttributesResult",
                "RDS snapshot",
            ),
            (
                "describe_db_cluster_snapshots",
                "DBClusterSnapshots",
                "DBClusterSnapshotIdentifier",
                "describe_db_cluster_snapshot_attributes",
                "DBClusterSnapshotAttributesResult",
                "Aurora cluster snapshot",
            ),
        )
        for list_op, list_key, id_key, attrs_op, attrs_key, label in kinds:
            # Only manual snapshots can be shared, publicly or otherwise.
            paginator = rds_client.get_paginator(list_op)
            for page in paginator.paginate(SnapshotType="manual"):
                for snapshot in page.get(list_key, []):
                    identifier = str(snapshot[id_key])
                    try:
                        response = getattr(rds_client, attrs_op)(**{id_key: identifier})
                    except (ClientError, BotoCoreError) as error:
                        self.handle_resource_error(
                            CHECK_SNAPSHOTS, f"{region}/{identifier}", error
                        )
                        continue
                    if snapshot_is_public(response.get(attrs_key, {})):
                        yield self._finding(
                            "rds-snapshot-public",
                            f"{region}-{identifier}",
                            Severity.CRITICAL,
                            "RDS",
                            f"{label}: {identifier} [{region}]",
                            f"The {label} is public: any AWS account can "
                            "restore it and read the whole database.",
                            "Remove 'all' from the snapshot's restore "
                            "permissions (Share snapshot > Private).",
                        )

    def check_rds_public(self) -> Iterator[Finding]:
        """Yield RDS instances marked as publicly accessible.

        Severity matrix:

        * ``PubliclyAccessible`` and a security group that opens the instance's
          port to 0.0.0.0/0 or ::/0 -> CRITICAL: the database answers anyone.
        * ``PubliclyAccessible`` otherwise -> HIGH: it has a public address and
          is one security-group change away from being exposed. Also HIGH when
          the security groups or the port are unknown: the description says so
          instead of claiming that the port is closed.
        """
        LOGGER.info("Auditing publicly accessible RDS instances in every region...")
        yield from self._audit_regions(
            CHECK_RDS_PUBLIC, "rds", "RDS", self._audit_region_rds_instances
        )

    def _audit_region_rds_instances(self, region: str, rds_client: Any) -> Iterator[Finding]:
        paginator = rds_client.get_paginator("describe_db_instances")
        for page in paginator.paginate():
            for instance in page.get("DBInstances", []):
                if not instance.get("PubliclyAccessible"):
                    continue
                identifier = str(instance["DBInstanceIdentifier"])
                port = instance.get("Endpoint", {}).get("Port") or instance.get("DbInstancePort")
                group_ids = [
                    str(group["VpcSecurityGroupId"])
                    for group in instance.get("VpcSecurityGroups", [])
                    if group.get("Status", "active") == "active"
                ]
                open_to_world: bool | None
                failure: Exception | None = None
                try:
                    open_to_world = self._groups_expose_port(region, group_ids, port)
                except (ClientError, BotoCoreError) as error:
                    # The instance is public either way: report it as HIGH and
                    # record that its security groups could not be read.
                    failure = error
                    open_to_world = None
                severity = Severity.CRITICAL if open_to_world else Severity.HIGH
                if open_to_world:
                    detail = (
                        f" and its security group opens port {port} to the whole "
                        "Internet"
                    )
                elif open_to_world is None:
                    detail = (
                        "; whether its security groups open its port to the whole "
                        "Internet could not be checked"
                    )
                else:
                    detail = (
                        "; its security groups do not open its port to the whole "
                        "Internet today, but it is one rule change away from it"
                    )
                yield self._finding(
                    CHECK_RDS_PUBLIC,
                    f"{region}-{identifier}",
                    severity,
                    "RDS",
                    f"RDS instance: {identifier} [{region}]",
                    f"The database instance is publicly accessible{detail}.",
                    "Turn off Public access on the instance (Modify > "
                    "Connectivity) and reach it from inside the VPC.",
                )
                if failure is not None:
                    self.handle_resource_error(
                        CHECK_RDS_PUBLIC, f"{region}/{identifier}", failure
                    )

    def _groups_expose_port(
        self, region: str, group_ids: list[str], port: Any
    ) -> bool | None:
        """True if a group opens ``port`` to the internet; None if unknown."""
        if not group_ids:
            return False
        if not isinstance(port, int):
            return None
        ec2_client = self._client("ec2", region)
        response = ec2_client.describe_security_groups(GroupIds=group_ids)
        return any(
            rule_exposes_port(rule, port)
            for group in response.get("SecurityGroups", [])
            for rule in group.get("IpPermissions", [])
        )

    def check_open_ssh(self) -> Iterator[Finding]:
        """Backward-compatible alias of :meth:`check_open_ports`."""
        return self.check_open_ports()

    def _audit_region_ports(self, region: str, ec2_client: Any) -> Iterator[Finding]:
        paginator = ec2_client.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for security_group in page["SecurityGroups"]:
                yield from self._security_group_findings(region, security_group)

    def _security_group_findings(
        self, region: str, security_group: dict[str, Any]
    ) -> Iterator[Finding]:
        rules = security_group.get("IpPermissions", [])
        group_id = security_group["GroupId"]
        group_name = security_group.get("GroupName", group_id)
        for spec in SENSITIVE_PORTS:
            # A single finding per group and port, even if several rules open it.
            if any(rule_exposes_port(rule, spec.port) for rule in rules):
                yield self._finding(
                    spec.check_id,
                    f"{region}-{group_id}",
                    Severity.CRITICAL,
                    "EC2",
                    f"Security Group: {group_name} ({group_id}) [{region}]",
                    f"Port {spec.port} ({spec.label}) is open to the whole "
                    "Internet.",
                    f"Restrict port {spec.port} to known administration "
                    "networks or use a bastion / Session Manager.",
                )
        exposed = [
            spec
            for spec in DATABASE_PORTS
            if any(rule_exposes_port(rule, spec.port) for rule in rules)
        ]
        if exposed:
            ports = ", ".join(f"{spec.port} ({spec.label})" for spec in exposed)
            yield self._finding(
                "open-database-port",
                f"{region}-{group_id}",
                Severity.CRITICAL,
                "EC2",
                f"Security Group: {group_name} ({group_id}) [{region}]",
                f"Database port{'s' if len(exposed) > 1 else ''} {ports} "
                f"{'are' if len(exposed) > 1 else 'is'} open to the whole Internet.",
                "Allow the database port only from the security groups of the "
                "applications that use it, and keep the database in a private subnet.",
            )

    def check_public_s3_buckets(self) -> Iterator[Finding]:
        """Yield S3 buckets that are public or lack an effective Public Access Block.

        Severity matrix:

        * effective PAB (account OR bucket) with the 4 options -> no finding;
        * bucket policy public (``PolicyStatus.IsPublic``) and no effective
          ``RestrictPublicBuckets`` -> CRITICAL;
        * bucket ACL granting anything to ``AllUsers`` or ``AuthenticatedUsers``
          (any AWS account in the world) and no effective ``IgnorePublicAcls``
          -> CRITICAL. ``BlockPublicAcls`` only rejects new public ACLs, so it
          does not cancel an existing one. Object ACLs are not checked;
        * otherwise -> MEDIUM (public access is not blocked). A public policy
          with ``RestrictPublicBuckets`` only grants access to AWS service
          principals and the owner account, so it is not exposed; the MEDIUM
          finding says so, because disabling that option would expose it.

        A bucket public both ways yields one finding for each, since they are
        fixed separately. An unreadable policy or ACL is a partial error and
        does not hide what the other one shows.

        If every bucket fails, the check fails (``ResourceAccessError``).
        """
        LOGGER.info("Auditing S3 buckets (public access)...")
        account_block = self._account_public_access_block()
        if account_block is not None and is_fully_blocked(account_block):
            LOGGER.info(
                "The account has the full Public Access Block enabled: "
                "no bucket can be public through an ACL or a policy."
            )
            return
        paginator = self.s3_client.get_paginator("list_buckets")
        buckets = [
            bucket for page in paginator.paginate() for bucket in page["Buckets"]
        ]
        failed = 0
        for bucket, findings, error in self.run_parallel(
            lambda bucket: self._check_bucket_public_access(bucket, account_block),
            buckets,
        ):
            yield from findings
            if error is not None:
                failed += not findings
                self.handle_resource_error(CHECK_S3, bucket["Name"], error)
        if buckets and failed == len(buckets):
            raise ResourceAccessError("No S3 bucket could be audited.")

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
        LOGGER.info("Auditing CloudTrail (multi-region trails)...")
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
                "Could not read the status of any multi-region CloudTrail trail."
            )
        if logging_incomplete:
            yield self._finding(
                CHECK_CLOUDTRAIL,
                account_id,
                Severity.MEDIUM,
                "CloudTrail",
                f"Account: {account_id}",
                "The active multi-region trails ("
                + ", ".join(sorted(logging_incomplete))
                + ") do not log every management event (read and write): "
                "part of the account's activity is not audited.",
                "Edit the trail and, under Management events, select Read and "
                "Write (aws cloudtrail put-event-selectors with "
                "ReadWriteType=All and IncludeManagementEvents=true).",
            )
            return
        if unknown:
            return
        yield self._finding(
            CHECK_CLOUDTRAIL,
            account_id,
            Severity.HIGH,
            "CloudTrail",
            f"Account: {account_id}",
            "The account has no active multi-region CloudTrail trail: actions "
            "taken in it are not recorded and an incident could not be "
            "investigated.",
            "Create a multi-region trail with read and write management events "
            "(aws cloudtrail create-trail --is-multi-region-trail and "
            "aws cloudtrail start-logging), or an organization trail from the "
            "management account.",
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
        self, bucket: dict[str, Any], account_block: dict[str, bool] | None
    ) -> Iterator[Finding]:
        """Yield the findings of one bucket.

        ``account_block`` is None when the account setting could not be read;
        a CRITICAL finding then says that it might cancel the exposure.

        Errors are handled last, so that a session that expires does not lose
        what is already known. An unreadable policy is raised to the caller.
        """
        bucket_name = bucket["Name"]
        region = self._bucket_region(bucket)
        # Client in the bucket's region: avoids 301 redirects.
        s3_client = self._client("s3", region)
        bucket_block = self._bucket_public_access_block(s3_client, bucket_name)
        effective = effective_public_access_block(account_block or {}, bucket_block)
        if is_fully_blocked(effective):
            return

        resource = f"S3 bucket: {bucket_name} [{region}]"
        account_note = (
            " The account's Block Public Access could not be read: if all 4 "
            "options are on there, the bucket is not exposed."
            if account_block is None
            else ""
        )
        exposed = False
        policy_error: Exception | None = None
        acl_error: Exception | None = None
        policy_public: bool | None = None
        try:
            policy_public = self._bucket_policy_is_public(s3_client, bucket_name)
        except (ClientError, BotoCoreError) as error:
            policy_error = error
        if policy_public and not effective["RestrictPublicBuckets"]:
            exposed = True
            yield self._finding(
                "s3-public-policy",
                bucket_name,
                Severity.CRITICAL,
                "S3",
                resource,
                "The bucket is public through its bucket policy." + account_note,
                "Remove the statements with Principal \"*\" from the policy or "
                "restrict them with conditions, and enable Block Public Access.",
            )

        policy_note = (
            " Its policy is public: RestrictPublicBuckets blocks access "
            "today, but the bucket is exposed if it is turned off."
            if policy_public and effective["RestrictPublicBuckets"]
            else ""
        )
        if not effective["IgnorePublicAcls"]:
            try:
                grants = public_acl_grants(s3_client.get_bucket_acl(Bucket=bucket_name))
            except (ClientError, BotoCoreError) as error:
                acl_error = error
            else:
                if grants:
                    who = " and ".join(
                        f"{group} ({', '.join(permissions)})"
                        for group, permissions in grants.items()
                    )
                    exposed = True
                    yield self._finding(
                        "s3-public-acl",
                        bucket_name,
                        Severity.CRITICAL,
                        "S3",
                        resource,
                        f"The bucket is public through its ACL: it gives access to {who}."
                        + account_note
                        + policy_note,
                        "Remove the public grants from the bucket ACL and enable "
                        "Block Public Access (IgnorePublicAcls cancels them at once).",
                    )

        if not exposed and policy_error is None:
            description = (
                "The bucket does not block public access (Block Public Access "
                "is incomplete on both the bucket and the account)."
            ) + policy_note
            if acl_error is not None:
                description += " Its ACL could not be read, so it may already be public."
            yield self._finding(
                "s3-public-access-block",
                bucket_name,
                Severity.MEDIUM,
                "S3",
                resource,
                description,
                "Enable the 4 Block Public Access options on the account "
                "or on the bucket.",
            )
        if acl_error is not None:
            self.handle_resource_error(CHECK_S3, f"{bucket_name} (ACL)", acl_error)
        if policy_error is not None:
            raise policy_error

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
