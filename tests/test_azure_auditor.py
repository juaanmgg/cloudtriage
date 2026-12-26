"""Tests del auditor de Azure sobre el plano de gestión (sin llamadas reales).

Los recursos se construyen con los modelos reales del SDK deserializando el
JSON de la API REST de ARM, para que un error en el nombre de un atributo no
quede oculto por un MagicMock.
"""

import json
from unittest.mock import MagicMock, patch

import pytest
from azure.core.credentials import AccessToken, AccessTokenInfo
from azure.core.exceptions import (
    ClientAuthenticationError,
    HttpResponseError,
    ServiceRequestError,
)
from azure.core.pipeline.transport import HttpTransport
from azure.core.rest._http_response_impl import HttpResponseImpl
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.resource.subscriptions import models as subscription_models
from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.storage import models as storage_models

from cloudtriage.azure_auditor import (
    CHECK_NSG,
    CHECK_STORAGE,
    MANAGEMENT_SCOPE,
    AzureSecurityAuditor,
    parse_subscription_id,
    resource_group_from_id,
)
from cloudtriage.core.exceptions import (
    AuthenticationError,
    ConfigurationError,
    ResourceAccessError,
)

SUB_A = "00000000-0000-0000-0000-00000000000a"
SUB_B = "00000000-0000-0000-0000-00000000000b"


def account(name, allow_public=None, resource_group="rg-datos", subscription=SUB_A):
    properties = {}
    if allow_public is not None:
        properties["allowBlobPublicAccess"] = allow_public
    return storage_models.StorageAccount(
        {
            "id": (
                f"/subscriptions/{subscription}/resourceGroups/{resource_group}"
                f"/providers/Microsoft.Storage/storageAccounts/{name}"
            ),
            "name": name,
            "location": "westeurope",
            "properties": properties,
        }
    )


def container(name, public_access="None"):
    return storage_models.ListContainerItem(
        {"name": name, "properties": {"publicAccess": public_access}}
    )


def subscription(subscription_id, state="Enabled"):
    return subscription_models.Subscription(
        {"subscriptionId": subscription_id, "state": state}
    )


class FakeStorage:
    """StorageManagementClient double keyed by subscription."""

    def __init__(self):
        self.clients: dict[str, MagicMock] = {}
        self.calls: list[tuple[object, str]] = []

    def add(self, subscription_id, accounts=(), containers=None, error=None):
        client = MagicMock(name=f"storage-{subscription_id}")
        if error is not None:
            client.storage_accounts.list.side_effect = error
        else:
            client.storage_accounts.list.return_value = list(accounts)
        containers = containers or {}

        def list_containers(resource_group_name, account_name):
            value = containers.get(account_name, [])
            if isinstance(value, Exception):
                raise value
            return iter(value)

        client.blob_containers.list.side_effect = list_containers
        self.clients[subscription_id] = client
        return client

    def __call__(self, credential, subscription_id):
        self.calls.append((credential, subscription_id))
        return self.clients[subscription_id]


class FakeNetwork:
    """NetworkManagementClient double keyed by subscription (no NSGs by default)."""

    def __init__(self):
        self.groups: dict[str, object] = {}
        self.calls: list[tuple[object, str]] = []

    def add(self, subscription_id, groups=(), error=None):
        self.groups[subscription_id] = error if error is not None else list(groups)

    def __call__(self, credential, subscription_id):
        self.calls.append((credential, subscription_id))
        client = MagicMock(name=f"network-{subscription_id}")
        value = self.groups.get(subscription_id, [])
        if isinstance(value, Exception):
            client.network_security_groups.list_all.side_effect = value
        else:
            client.network_security_groups.list_all.return_value = iter(value)
        return client


def make_auditor(
    storage, subscriptions=(SUB_A,), subscription_client=None, network=None
):
    return AzureSecurityAuditor(
        subscription_ids=list(subscriptions) if subscriptions else None,
        credential="credencial",
        storage_client_factory=storage,
        subscription_client=subscription_client,
        network_client_factory=network if network is not None else FakeNetwork(),
    )


def http_error(status, message):
    error = HttpResponseError(message=message)
    error.status_code = status
    return error


# ---------------------------------------------------------------------------
# Detección
# ---------------------------------------------------------------------------


def test_detects_public_account_as_high():
    storage = FakeStorage()
    storage.add(SUB_A, [account("cuentapublica", allow_public=True)])

    [finding] = list(make_auditor(storage).audit())

    assert finding.id == f"azure-account-public-{SUB_A}-cuentapublica"
    assert finding.severity.value == "HIGH"
    assert "(allowBlobPublicAccess = true)" in finding.description
    assert finding.service == "Azure Storage"
    assert SUB_A in finding.resource and "cuentapublica" in finding.resource
    assert storage.calls == [("credencial", SUB_A)]


def test_private_account_is_not_reported():
    storage = FakeStorage()
    storage.add(SUB_A, [account("cuenta", allow_public=False)])

    assert list(make_auditor(storage).audit()) == []


def test_unset_allow_blob_public_access_counts_as_not_disallowed():
    """null no es 'deshabilitado' (script de remediación y Azure Policy de Microsoft).

    La exposición del contenedor no está confirmada: HIGH, no CRITICAL.
    """
    storage = FakeStorage()
    client = storage.add(
        SUB_A,
        [account("legada")],
        containers={"legada": [container("publico", "Blob")]},
    )

    findings = list(make_auditor(storage).audit())

    assert [(f.id, f.severity.value) for f in findings] == [
        (f"azure-account-public-{SUB_A}-legada", "HIGH"),
        (f"azure-container-public-{SUB_A}-legada-publico", "HIGH"),
    ]
    assert "does not explicitly disable" in findings[0].description
    assert "not confirmed" in findings[1].description
    client.blob_containers.list.assert_called_once()


def test_file_storage_account_containers_are_not_listed():
    """Las cuentas FileStorage no tienen servicio de blobs."""
    files = account("ficheros")
    files.kind = "FileStorage"
    storage = FakeStorage()
    client = storage.add(SUB_A, [files])

    auditor = make_auditor(storage)

    assert [f.id for f in auditor.audit()] == [f"azure-account-public-{SUB_A}-ficheros"]
    assert auditor.errors == []
    client.blob_containers.list.assert_not_called()


def test_public_container_in_account_that_disallows_it_is_not_reported():
    """Con allowBlobPublicAccess = false el nivel del contenedor no tiene efecto."""
    storage = FakeStorage()
    client = storage.add(
        SUB_A,
        [account("cerrada", allow_public=False)],
        containers={"cerrada": [container("publico", "Container")]},
    )

    assert list(make_auditor(storage).audit()) == []
    client.blob_containers.list.assert_not_called()


@pytest.mark.parametrize("level", ["Blob", "Container"])
def test_detects_public_container_as_critical(level):
    storage = FakeStorage()
    client = storage.add(
        SUB_A,
        [account("cuenta", allow_public=True, resource_group="RG-Prod")],
        containers={"cuenta": [container("publico", level), container("privado")]},
    )

    findings = list(make_auditor(storage).audit())

    container_findings = [f for f in findings if "container" in f.id]
    assert [f.id for f in container_findings] == [
        f"azure-container-public-{SUB_A}-cuenta-publico"
    ]
    assert container_findings[0].severity.value == "CRITICAL"
    assert container_findings[0].description == (
        f"The container allows anonymous public access ({level})."
    )
    # El resource group se saca del id de la cuenta.
    client.blob_containers.list.assert_called_once_with("RG-Prod", "cuenta")


def test_no_public_resources_returns_no_findings():
    storage = FakeStorage()
    storage.add(
        SUB_A,
        [account("a", allow_public=False), account("b", allow_public=False)],
        containers={"a": [container("c1")], "b": [container("c2", "None")]},
    )

    auditor = make_auditor(storage)

    assert list(auditor.audit()) == []
    assert auditor.errors == []


def test_audits_every_requested_subscription():
    storage = FakeStorage()
    storage.add(SUB_A, [account("cuenta-a", allow_public=True)])
    storage.add(SUB_B, [account("cuenta-b", allow_public=True)])

    auditor = make_auditor(storage, subscriptions=(SUB_A, SUB_B))
    findings = list(auditor.audit())

    assert {f.id for f in findings} == {
        f"azure-account-public-{SUB_A}-cuenta-a",
        f"azure-account-public-{SUB_B}-cuenta-b",
    }
    assert auditor.subscription_ids == [SUB_A, SUB_B]


# ---------------------------------------------------------------------------
# Suscripciones
# ---------------------------------------------------------------------------


def test_lists_enabled_subscriptions_when_none_is_given():
    storage = FakeStorage()
    storage.add(SUB_A, [account("cuenta", allow_public=True)])
    subscription_client = MagicMock()
    subscription_client.subscriptions.list.return_value = [
        subscription(SUB_A),
        subscription(SUB_B, state="Disabled"),
    ]

    auditor = make_auditor(
        storage, subscriptions=None, subscription_client=subscription_client
    )
    findings = list(auditor.audit())

    assert auditor.subscription_ids == [SUB_A]
    assert len(findings) == 1


def test_no_accessible_subscriptions_is_a_configuration_error():
    subscription_client = MagicMock()
    subscription_client.subscriptions.list.return_value = []

    auditor = make_auditor(
        FakeStorage(), subscriptions=None, subscription_client=subscription_client
    )

    with pytest.raises(ConfigurationError, match="AZURE_SUBSCRIPTION_ID"):
        list(auditor.audit())


@patch("cloudtriage.azure_auditor.SubscriptionClient")
def test_uses_subscription_client_with_the_credential(mock_subscription_client):
    mock_subscription_client.return_value.subscriptions.list.return_value = [
        subscription(SUB_A)
    ]
    storage = FakeStorage()
    storage.add(SUB_A)

    list(make_auditor(storage, subscriptions=None).audit())

    mock_subscription_client.assert_called_once_with("credencial")


@pytest.mark.parametrize("value", ["", "no-es-un-guid", "1234", SUB_A + "x"])
def test_invalid_subscription_id_is_rejected(value):
    with pytest.raises(ConfigurationError):
        parse_subscription_id(value)


def test_subscription_id_is_trimmed():
    assert parse_subscription_id(f"  {SUB_A} ") == SUB_A


@patch("cloudtriage.azure_auditor.NetworkManagementClient")
@patch("cloudtriage.azure_auditor.StorageManagementClient")
@patch("cloudtriage.azure_auditor.DefaultAzureCredential")
def test_default_clients(mock_credential, mock_storage_client, mock_network_client):
    mock_storage_client.return_value.storage_accounts.list.return_value = []
    mock_network_client.return_value.network_security_groups.list_all.return_value = []

    auditor = AzureSecurityAuditor(subscription_ids=[SUB_A])
    assert list(auditor.audit()) == []

    mock_credential.assert_called_once_with()
    mock_storage_client.assert_called_once_with(mock_credential.return_value, SUB_A)
    mock_network_client.assert_called_once_with(mock_credential.return_value, SUB_A)


# ---------------------------------------------------------------------------
# Errores parciales y fatales
# ---------------------------------------------------------------------------


def test_failing_subscription_is_partial_error():
    storage = FakeStorage()
    storage.add(SUB_A, error=http_error(403, "AuthorizationFailed: sin Reader"))
    storage.add(SUB_B, [account("cuenta-b", allow_public=True)])

    auditor = make_auditor(storage, subscriptions=(SUB_A, SUB_B))
    findings = list(auditor.audit())

    assert [f.id for f in findings] == [f"azure-account-public-{SUB_B}-cuenta-b"]
    assert [(e.check, e.resource) for e in auditor.errors] == [
        (CHECK_STORAGE, f"subscription/{SUB_A}")
    ]
    assert "AuthorizationFailed" in auditor.errors[0].message
    assert auditor.all_checks_failed is False


def test_all_subscriptions_failing_fails_the_check():
    storage = FakeStorage()
    storage.add(SUB_A, error=ServiceRequestError("timeout"))
    network = FakeNetwork()
    network.add(SUB_A, error=ServiceRequestError("timeout"))

    auditor = make_auditor(storage, network=network)

    assert list(auditor.audit()) == []
    assert auditor.checks_failed == [CHECK_STORAGE, CHECK_NSG]
    assert auditor.all_checks_failed is True


def test_accounts_read_before_the_listing_fails_keep_the_check():
    def accounts():
        yield account("abierta", allow_public=True)
        raise http_error(403, "AuthorizationFailed")

    storage = FakeStorage()
    storage.add(SUB_A).storage_accounts.list.side_effect = accounts
    auditor = make_auditor(storage)

    findings = list(auditor.check_storage_public_access())

    assert len(findings) == 1
    assert [error.resource for error in auditor.errors] == [f"subscription/{SUB_A}"]


def test_failing_container_listing_is_partial_error():
    storage = FakeStorage()
    storage.add(
        SUB_A,
        [account("rota", allow_public=True), account("sana", allow_public=True)],
        containers={
            "rota": http_error(403, "AuthorizationFailed"),
            "sana": [container("publico", "Container")],
        },
    )

    auditor = make_auditor(storage)
    findings = list(auditor.audit())

    assert [f.id for f in findings if "container" in f.id] == [
        f"azure-container-public-{SUB_A}-sana-publico"
    ]
    assert [e.resource for e in auditor.errors] == [f"{SUB_A}/rota"]


def test_account_without_resource_group_in_id_is_partial_error():
    broken = account("rara", allow_public=True)
    broken.id = "/subscriptions/x/providers/Microsoft.Storage/storageAccounts/rara"
    storage = FakeStorage()
    storage.add(SUB_A, [broken])

    auditor = make_auditor(storage)

    assert [f.id for f in auditor.audit()] == [f"azure-account-public-{SUB_A}-rara"]
    assert [e.resource for e in auditor.errors] == [f"{SUB_A}/rara"]


@pytest.mark.parametrize("where", ["accounts", "containers"])
def test_authentication_error_aborts(where):
    storage = FakeStorage()
    auth = ClientAuthenticationError(message="token caducado")
    if where == "accounts":
        storage.add(SUB_A, error=auth)
    else:
        storage.add(
            SUB_A, [account("cuenta", allow_public=True)], containers={"cuenta": auth}
        )

    with pytest.raises(AuthenticationError, match="token caducado"):
        list(make_auditor(storage).audit())


def test_translate_error_ignores_unknown_exceptions():
    assert make_auditor(FakeStorage()).translate_error(ValueError("x")) is None


# ---------------------------------------------------------------------------
# check_credentials
# ---------------------------------------------------------------------------


def test_check_credentials_requests_a_management_token():
    credential = MagicMock()
    auditor = AzureSecurityAuditor(subscription_ids=[SUB_A], credential=credential)

    auditor.check_credentials()

    credential.get_token.assert_called_once_with(MANAGEMENT_SCOPE)


def test_check_credentials_maps_authentication_errors():
    credential = MagicMock()
    credential.get_token.side_effect = ClientAuthenticationError(message="sin login")

    auditor = AzureSecurityAuditor(credential=credential)

    with pytest.raises(AuthenticationError, match="sin login"):
        auditor.check_credentials()


def test_check_credentials_maps_other_azure_errors():
    credential = MagicMock()
    credential.get_token.side_effect = ServiceRequestError("sin red")

    with pytest.raises(ResourceAccessError):
        AzureSecurityAuditor(credential=credential).check_credentials()


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------


def arm_id(segment: str, resource_group: str) -> str:
    return (
        f"/subscriptions/s/{segment}/{resource_group}"
        "/providers/Microsoft.Storage/storageAccounts/a"
    )


@pytest.mark.parametrize(
    "resource_id, expected",
    [
        (arm_id("resourceGroups", "rg-1"), "rg-1"),
        # ARM no distingue mayúsculas en el segmento resourceGroups.
        (arm_id("resourcegroups", "RG_Mixto"), "RG_Mixto"),
    ],
)
def test_resource_group_from_id(resource_id, expected):
    assert resource_group_from_id(resource_id) == expected


# ---------------------------------------------------------------------------
# Integración con el cliente real del SDK (transporte HTTP falso)
# ---------------------------------------------------------------------------
# Ejercita el StorageManagementClient real (pipeline, paginación y
# deserialización) contra respuestas JSON de ARM servidas en memoria: verifica
# las rutas REST y que allowBlobPublicAccess / publicAccess se leen bien.
# Usa HttpResponseImpl, interno de azure-core: si se rompe al actualizar
# azure-core, hay que revisar el test, no relajarlo.


class _JSONResponse(HttpResponseImpl):
    def __init__(self, request, body):
        super().__init__(
            request=request,
            internal_response=None,
            status_code=200,
            reason="OK",
            content_type="application/json",
            headers={"content-type": "application/json"},
            stream_download_generator=None,
        )
        self._content = json.dumps(body).encode()

    def body(self):
        return self._content

    def text(self, encoding=None):
        return self._content.decode()

    def read(self):
        return self._content


class _ARMTransport(HttpTransport):
    def __init__(self, routes):
        self.routes = routes
        self.paths = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def open(self):
        return None

    def close(self):
        return None

    def send(self, request, **kwargs):
        path = request.url.split("?")[0].removeprefix("https://management.azure.com")
        self.paths.append(path)
        return _JSONResponse(request, self.routes[path])


class _StaticCredential:
    def get_token(self, *scopes, **kwargs):
        return AccessToken("token", 9_999_999_999)

    def get_token_info(self, *scopes, **kwargs):
        return AccessTokenInfo("token", 9_999_999_999)


def test_real_storage_client_against_arm_json():
    accounts_path = f"/subscriptions/{SUB_A}/providers/Microsoft.Storage/storageAccounts"
    account_id = (
        f"/subscriptions/{SUB_A}/resourceGroups/RG1"
        "/providers/Microsoft.Storage/storageAccounts/acc1"
    )
    nsg_path = f"/subscriptions/{SUB_A}/providers/Microsoft.Network/networkSecurityGroups"
    transport = _ARMTransport(
        {
            nsg_path: {
                "value": [
                    {
                        "id": (
                            f"/subscriptions/{SUB_A}/resourceGroups/RG1"
                            "/providers/Microsoft.Network/networkSecurityGroups/web-nsg"
                        ),
                        "name": "web-nsg",
                        "location": "westeurope",
                        "properties": {
                            "securityRules": [
                                {
                                    "name": "ssh",
                                    "properties": {
                                        "protocol": "Tcp",
                                        "sourceAddressPrefix": "Internet",
                                        "sourcePortRange": "*",
                                        "destinationAddressPrefix": "*",
                                        "destinationPortRange": "22",
                                        "access": "Allow",
                                        "priority": 100,
                                        "direction": "Inbound",
                                    },
                                }
                            ]
                        },
                    }
                ]
            },
            accounts_path: {
                "value": [
                    {
                        "id": account_id,
                        "name": "acc1",
                        "location": "westeurope",
                        "properties": {"allowBlobPublicAccess": True},
                    }
                ]
            },
            f"{account_id}/blobServices/default/containers": {
                "value": [
                    {"name": "pub", "properties": {"publicAccess": "Container"}},
                    {"name": "priv", "properties": {"publicAccess": "None"}},
                ]
            },
        }
    )
    auditor = AzureSecurityAuditor(
        subscription_ids=[SUB_A],
        credential=_StaticCredential(),
        storage_client_factory=lambda credential, sub: StorageManagementClient(
            credential, sub, transport=transport
        ),
        network_client_factory=lambda credential, sub: NetworkManagementClient(
            credential, sub, transport=transport
        ),
    )

    findings = list(auditor.audit())

    assert [(f.severity.value, f.id) for f in findings] == [
        ("HIGH", f"azure-account-public-{SUB_A}-acc1"),
        ("CRITICAL", f"azure-container-public-{SUB_A}-acc1-pub"),
        ("CRITICAL", f"azure-nsg-open-ssh-{SUB_A}-RG1-web-nsg"),
    ]
    assert auditor.errors == []
    assert transport.paths == [
        accounts_path,
        f"{account_id}/blobServices/default/containers",
        nsg_path,
    ]
