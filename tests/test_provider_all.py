"""Credenciales que fallan: antes de auditar no se audita nada; a mitad no se pierde nada."""

import json
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import boto3
import pytest
from azure.core.exceptions import ClientAuthenticationError
from botocore.exceptions import (
    ClientError,
    CredentialRetrievalError,
    EndpointConnectionError,
    LoginRefreshRequired,
    RefreshWithMFAUnsupportedError,
    SSOTokenLoadError,
    TokenRetrievalError,
    UnauthorizedSSOTokenError,
)

from cloudtriage import cli
from cloudtriage.azure_auditor import AzureSecurityAuditor
from cloudtriage.core.base import BaseAuditor
from cloudtriage.core.exceptions import (
    AuthenticationError,
    ConfigurationError,
    ResourceAccessError,
)
from cloudtriage.core.models import CloudProvider, Finding, Severity
from cloudtriage.cspm_auditor import AWSSecurityAuditor

AWS, AZURE = CloudProvider.AWS, CloudProvider.AZURE
EXPIRED = AuthenticationError("token caducado")
SUBSCRIPTION = "00000000-0000-0000-0000-00000000000a"
DENIED = ResourceAccessError("AccessDenied")


def aws_auditor():
    return AWSSecurityAuditor(session=boto3.Session(region_name="us-east-1"))


def finding(name, severity=Severity.HIGH):
    return Finding(
        id=name,
        provider=AWS,
        service="svc",
        resource=name,
        severity=severity,
        description="detalle",
        timestamp=datetime(2026, 12, 26, tzinfo=UTC),
        check_id="iam-mfa",
    )


class Auditor(BaseAuditor):
    """Cada check es una lista de hallazgos o de errores que se lanzan en orden."""

    def __init__(self, provider, *checks, credentials=None, setup=None):
        super().__init__()
        self.provider = provider
        self.checks = checks
        self.credentials = credentials
        self.setup = setup
        self.audited = False

    def check_credentials(self):
        if self.credentials:
            raise self.credentials

    def audit(self):
        self.audited = True
        if self.setup:
            raise self.setup
        for number, steps in enumerate(self.checks, 1):
            yield from self.run_check(f"check-{number}", lambda steps=steps: self._run(steps))

    @staticmethod
    def _run(steps):
        for step in steps:
            if isinstance(step, Exception):
                raise step
            yield step


def run(tmp_path, *auditors, args=()):
    """Devuelve el código de salida y el JSON del informe, o None si no hay informe."""
    with patch("cloudtriage.cli.build_auditors", return_value=list(auditors)):
        code = cli.main(
            ["--provider", "all", "--format", "json", "--output-dir", str(tmp_path), *args]
        )
    reports = list(tmp_path.glob("*.json"))
    return code, json.loads(reports[0].read_text(encoding="utf-8")) if reports else None


def ids(report):
    return [item["id"] for item in report["findings"]]


# ---------------------------------------------------------------------------
# Antes de auditar
# ---------------------------------------------------------------------------


def test_no_provider_is_audited_if_one_credential_fails(tmp_path, caplog):
    aws = Auditor(AWS, [finding("a")])
    azure = Auditor(AZURE, [], credentials=EXPIRED)

    assert run(tmp_path, aws, azure) == (2, None)
    assert not aws.audited
    assert "token caducado" in caplog.text


def test_unreachable_credential_service_does_not_stop_the_audit(tmp_path, caplog):
    """STS puede estar bloqueado por red y el resto de servicios no."""
    aws = Auditor(AWS, [finding("a")], credentials=ResourceAccessError("sin ruta a STS"))

    code, report = run(tmp_path, aws)

    assert (code, ids(report)) == (0, ["a"])
    assert "sin ruta a STS" in caplog.text


# ---------------------------------------------------------------------------
# A mitad de la auditoría
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "azure",
    [
        Auditor(AZURE, [EXPIRED]),
        Auditor(AZURE, setup=EXPIRED),
        Auditor(AZURE, [ConfigurationError("token caducado")]),
    ],
    ids=["check", "setup", "configuration"],
)
def test_aws_results_survive_an_azure_failure(tmp_path, azure, caplog):
    code, report = run(tmp_path, Auditor(AWS, [finding("a")], []), azure)

    assert code == 2
    assert ids(report) == ["a"]
    [error] = report["errors"]
    assert (error["provider"], error["resource"]) == ("AZURE", "*")
    assert "token caducado" in error["message"]
    assert "did not run" in error["message"]
    assert report["metadata"]["grade"].endswith("*")
    assert report["metadata"]["providers"] == ["AWS", "AZURE"]
    assert "Traceback" not in caplog.text


def test_findings_before_the_failure_in_the_same_check_are_kept(tmp_path):
    code, report = run(tmp_path, Auditor(AWS, [finding("a"), EXPIRED], [finding("nunca")]))

    assert code == 2
    assert ids(report) == ["a"]
    assert report["errors"][0]["check"] == "check-1"


def test_the_next_provider_is_still_audited(tmp_path):
    aws = Auditor(AWS, [finding("a")], [EXPIRED])
    code, report = run(tmp_path, aws, Auditor(AZURE, [finding("z")]))

    assert (code, ids(report)) == (2, ["a", "z"])


def test_clean_checks_before_the_failure_are_reported(tmp_path):
    """Sin hallazgos también hay resultado: un check terminó y estaba limpio."""
    code, report = run(tmp_path, Auditor(AWS, [], [EXPIRED]))

    assert code == 2
    assert report["findings"] == []
    assert report["metadata"]["grade"] == "A*"


@pytest.mark.parametrize(
    "auditors",
    [
        [Auditor(AWS, [EXPIRED])],
        [Auditor(AWS, setup=ConfigurationError("región inexistente"))],
        [Auditor(AWS, [DENIED], [EXPIRED])],
        [Auditor(AWS, setup=EXPIRED), Auditor(AZURE, [finding("z")])],
    ],
    ids=["first-check", "setup", "only-failed-checks", "first-provider"],
)
def test_nothing_audited_yet_aborts_without_a_report(tmp_path, auditors):
    assert run(tmp_path, *auditors) == (2, None)


def test_fail_on_severity_wins_over_the_early_stop(tmp_path):
    aws = Auditor(AWS, [finding("a", Severity.CRITICAL)], [EXPIRED])

    code, report = run(tmp_path, aws, args=["--fail-on-severity", "CRITICAL"])

    assert (code, ids(report)) == (1, ["a"])


def test_unexpected_exceptions_are_not_hidden(tmp_path):
    with pytest.raises(ZeroDivisionError):
        run(tmp_path, Auditor(AWS, [finding("a")]), Auditor(AZURE, [ZeroDivisionError()]))


def test_a_clean_provider_is_reported_when_the_other_stops_at_once(tmp_path):
    code, report = run(tmp_path, Auditor(AWS, []), Auditor(AZURE, [EXPIRED]))

    assert (code, report["findings"], report["metadata"]["grade"]) == (2, [], "A*")


# ---------------------------------------------------------------------------
# Los checks que trabajan en paralelo no pierden lo que ya leyeron
# ---------------------------------------------------------------------------


def client_error(code, operation="Operation"):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, operation)


def collect(findings):
    """Lista lo que sale antes de que la auditoría pare, y el error que la para."""
    seen = []
    with pytest.raises(AuthenticationError):
        seen.extend(findings)
    return seen


@pytest.mark.parametrize("failing", ["ap-south-1", "eu-west-1", "us-east-1"])
def test_other_regions_are_kept_when_one_reports_an_expired_session(failing):
    auditor = aws_auditor()
    auditor.regions = ["ap-south-1", "eu-west-1", "us-east-1"]

    def audit_region(region, client):
        yield finding(region)
        if region == failing:
            raise SSOTokenLoadError(error_msg="caducado")
        yield finding(f"{region}-2")

    seen = collect(auditor._audit_regions("open-ports", "ec2", "EC2", audit_region))

    expected = {name for region in auditor.regions for name in (region, f"{region}-2")}
    assert {item.id for item in seen} == expected - {f"{failing}-2"}


def test_a_region_that_fails_after_a_finding_was_audited():
    """Un error normal a mitad de una región no tira lo leído ni falla el check."""
    auditor = aws_auditor()
    auditor.regions = ["eu-west-1"]

    def audit_region(region, client):
        yield finding(region)
        raise client_error("InternalError")

    seen = list(auditor._audit_regions("open-ports", "ec2", "EC2", audit_region))

    assert [item.id for item in seen] == ["eu-west-1"]
    assert [error.resource for error in auditor.errors] == ["eu-west-1"]


def test_public_database_is_kept_when_its_security_groups_report_an_expired_session():
    auditor = aws_auditor()
    instance = {
        "DBInstanceIdentifier": "db",
        "PubliclyAccessible": True,
        "Endpoint": {"Port": 5432},
        "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-1"}],
    }
    rds = MagicMock()
    rds.get_paginator.return_value.paginate.return_value = [{"DBInstances": [instance]}]
    with patch.object(auditor, "_groups_expose_port", side_effect=client_error("RequestExpired")):
        [seen] = collect(auditor._audit_region_rds_instances("eu-west-1", rds))

    assert seen.id == "aws-rds-public-eu-west-1-db"
    assert "could not be checked" in seen.description


@pytest.mark.parametrize(
    "policy_public, expected", [(True, "s3-public-policy"), (False, "s3-public-access-block")]
)
def test_bucket_finding_is_kept_when_its_acl_reports_an_expired_session(policy_public, expected):
    auditor = aws_auditor()
    s3 = MagicMock()
    s3.get_bucket_acl.side_effect = client_error("ExpiredToken")
    with (
        patch.object(auditor, "_bucket_region", return_value="eu-west-1"),
        patch.object(auditor, "_client", return_value=s3),
        patch.object(auditor, "_bucket_public_access_block", return_value={}),
        patch.object(auditor, "_bucket_policy_is_public", return_value=policy_public),
    ):
        [seen] = collect(auditor._check_bucket_public_access({"Name": "web"}, {}))

    assert seen.check_id == expected


def test_other_buckets_are_kept_when_one_reports_an_expired_session():
    auditor = aws_auditor()
    pages = [{"Buckets": [{"Name": name} for name in ("a", "b", "c")]}]

    def check(bucket, account_block):
        yield finding(bucket["Name"])
        if bucket["Name"] == "a":
            raise EXPIRED

    with (
        patch.object(auditor, "s3_client") as s3,
        patch.object(auditor, "_account_public_access_block", return_value={}),
        patch.object(auditor, "_check_bucket_public_access", side_effect=check),
    ):
        s3.get_paginator.return_value.paginate.return_value = pages
        seen = collect(auditor.check_public_s3_buckets())

    assert [item.id for item in seen] == ["a", "b", "c"]


def test_other_storage_accounts_are_kept_when_one_reports_an_expired_token():
    def account(name):
        return SimpleNamespace(
            name=name,
            id=f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg/x/{name}",
            kind="StorageV2",
            allow_blob_public_access=True,
        )

    def containers(resource_group, account_name):
        if account_name == "a1":
            raise ClientAuthenticationError(message="token caducado")
        return [SimpleNamespace(name="datos", public_access="Container")]

    client = MagicMock()
    client.storage_accounts.list.return_value = [account("a1"), account("a2")]
    client.blob_containers.list.side_effect = containers
    auditor = AzureSecurityAuditor(
        subscription_ids=[SUBSCRIPTION],
        credential="credencial",
        storage_client_factory=lambda credential, subscription: client,
    )

    seen = collect(auditor.check_storage_public_access())

    assert f"azure-container-public-{SUBSCRIPTION}-a2-datos" in [item.id for item in seen]


# ---------------------------------------------------------------------------
# Sesiones de SSO y perfiles de AWS caducados
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "error",
    [
        SSOTokenLoadError(error_msg="caducado"),
        UnauthorizedSSOTokenError(),
        TokenRetrievalError(provider="sso", error_msg="caducado"),
        CredentialRetrievalError(provider="assume-role", error_msg="caducado"),
        LoginRefreshRequired(),
        RefreshWithMFAUnsupportedError(),
        client_error("RequestExpired"),
        client_error("ExpiredToken"),
        client_error("AccessDenied", "AssumeRole"),
    ],
    ids=lambda error: type(error).__name__,
)
def test_expired_aws_sessions_are_authentication_errors(error):
    auditor = aws_auditor()

    assert isinstance(auditor.translate_error(error), AuthenticationError)
    with (
        patch.object(auditor, "_client", side_effect=error),
        pytest.raises(AuthenticationError),
    ):
        auditor.check_credentials()


def test_network_errors_are_not_authentication_errors():
    error = EndpointConnectionError(endpoint_url="https://sts.amazonaws.com")

    assert isinstance(aws_auditor().translate_error(error), ResourceAccessError)


@pytest.mark.parametrize(
    "code", ["IncompleteSignature", "MissingAuthenticationToken", "InvalidToken", "CodigoNuevo"]
)
def test_any_other_sts_rejection_means_invalid_credentials(code):
    """Una clave mal copiada no puede acabar en una auditoría con código 0."""
    auditor = aws_auditor()

    with (
        patch.object(auditor, "_client", side_effect=client_error(code, "GetCallerIdentity")),
        pytest.raises(AuthenticationError, match=code),
    ):
        auditor.check_credentials()


def test_an_sts_server_error_does_not_mean_invalid_credentials():
    auditor = aws_auditor()
    error = client_error("CodigoNuevo", "GetCallerIdentity")
    error.response["ResponseMetadata"] = {"HTTPStatusCode": 503}

    with (
        patch.object(auditor, "_client", side_effect=error),
        pytest.raises(ResourceAccessError),
    ):
        auditor.check_credentials()


@pytest.mark.parametrize("code", ["AccessDenied", "ServiceUnavailable", "Throttling"])
def test_a_refused_sts_call_does_not_mean_invalid_credentials(code):
    """La política de un endpoint de VPC puede cerrar STS y no el resto."""
    auditor = aws_auditor()
    error = client_error(code, "GetCallerIdentity")

    with (
        patch.object(auditor, "_client", side_effect=error),
        pytest.raises(ResourceAccessError, match=code),
    ):
        auditor.check_credentials()
