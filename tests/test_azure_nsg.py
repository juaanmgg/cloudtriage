"""Tests del check nsg-open-ports: NSG de Azure con SSH o RDP abiertos a Internet."""

from unittest.mock import MagicMock

import pytest
from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
from azure.mgmt.network import models as network_models

from cloudtriage.azure_auditor import (
    CHECK_NSG,
    AzureSecurityAuditor,
    nsg_exposes_port,
    port_in_ranges,
)
from cloudtriage.core.exceptions import AuthenticationError

SUB_A = "00000000-0000-0000-0000-00000000000a"
SUB_B = "00000000-0000-0000-0000-00000000000b"


def rule(
    port="22",
    source="*",
    access="Allow",
    priority=100,
    protocol="Tcp",
    direction="Inbound",
    ports=None,
    sources=None,
):
    properties = {
        "protocol": protocol,
        "sourcePortRange": "*",
        "destinationAddressPrefix": "*",
        "access": access,
        "priority": priority,
        "direction": direction,
    }
    if ports is not None:
        properties["destinationPortRanges"] = ports
    else:
        properties["destinationPortRange"] = port
    if sources is not None:
        properties["sourceAddressPrefixes"] = sources
    else:
        properties["sourceAddressPrefix"] = source
    return network_models.SecurityRule({"name": f"r{priority}", "properties": properties})


def nsg(name, *rules, resource_group="rg-red", subscription=SUB_A):
    return network_models.NetworkSecurityGroup(
        {
            "id": (
                f"/subscriptions/{subscription}/resourceGroups/{resource_group}"
                f"/providers/Microsoft.Network/networkSecurityGroups/{name}"
            ),
            "name": name,
            "location": "westeurope",
            "properties": {"securityRules": [r.as_dict() for r in rules]},
        }
    )


def network_factory(groups_by_subscription):
    def factory(credential, subscription_id):
        client = MagicMock()
        value = groups_by_subscription[subscription_id]
        if isinstance(value, Exception):
            client.network_security_groups.list_all.side_effect = value
        else:
            client.network_security_groups.list_all.return_value = iter(value)
        return client

    return factory


def auditor_for(groups_by_subscription):
    return AzureSecurityAuditor(
        subscription_ids=list(groups_by_subscription),
        credential="credencial",
        storage_client_factory=MagicMock(),
        network_client_factory=network_factory(groups_by_subscription),
    )


def check(groups_by_subscription):
    auditor = auditor_for(groups_by_subscription)
    findings = list(auditor.run_check(CHECK_NSG, auditor.check_nsg_open_ports))
    return auditor, findings


# ---------------------------------------------------------------------------
# Evaluación de reglas
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ranges, port, expected",
    [
        (["22"], 22, True),
        (["20-25"], 22, True),
        (["*"], 3389, True),
        (["80", "443"], 22, False),
        (["3380-3399"], 3389, True),
        (["no-es-un-puerto"], 22, False),
        ([], 22, False),
    ],
)
def test_port_in_ranges(ranges, port, expected):
    assert port_in_ranges(port, ranges) is expected


@pytest.mark.parametrize(
    "rules, expected",
    [
        ([rule(source="*")], True),
        ([rule(source="Internet")], True),
        ([rule(source="0.0.0.0/0")], True),
        ([rule(sources=["10.0.0.0/8", "0.0.0.0/0"])], True),
        ([rule(port="20-25")], True),
        ([rule(ports=["80", "22"])], True),
        ([rule(protocol="*")], True),
        ([rule(source="203.0.113.10/32")], False),
        ([rule(source="VirtualNetwork")], False),
        ([rule(protocol="Udp")], False),
        ([rule(direction="Outbound")], False),
        ([rule(port="80")], False),
        # Un Deny de Internet con más prioridad anula el Allow.
        ([rule(priority=200), rule(access="Deny", source="Internet", priority=100)], False),
        # Un Deny con menos prioridad no lo anula.
        ([rule(priority=100), rule(access="Deny", source="*", priority=200)], True),
        # Un Deny de una IP concreta no protege del resto de Internet.
        ([rule(access="Deny", source="198.51.100.0/24", priority=100), rule(priority=200)], True),
        ([], False),
    ],
)
def test_nsg_exposes_port(rules, expected):
    assert nsg_exposes_port(rules, 22) is expected


# ---------------------------------------------------------------------------
# Hallazgos
# ---------------------------------------------------------------------------


def test_ssh_open_to_internet_is_critical():
    _, [finding] = check({SUB_A: [nsg("web-nsg", rule(source="Internet"))]})

    assert finding.id == f"azure-nsg-open-ssh-{SUB_A}-rg-red-web-nsg"
    assert finding.check_id == "nsg-open-ssh"
    assert finding.severity.value == "CRITICAL"
    assert finding.service == "Azure Network"
    assert finding.resource == (
        f"Network security group: rg-red/web-nsg (subscription {SUB_A})"
    )
    assert finding.description == "Port 22 (SSH) is open to the whole Internet."


def test_all_ports_open_reports_ssh_and_rdp():
    _, findings = check({SUB_A: [nsg("abierto", rule(port="*"))]})

    assert sorted(f.check_id for f in findings) == ["nsg-open-rdp", "nsg-open-ssh"]


def test_same_name_in_two_resource_groups_gives_two_ids():
    _, findings = check(
        {
            SUB_A: [
                nsg("nsg", rule(), resource_group="rg-1"),
                nsg("nsg", rule(), resource_group="rg-2"),
            ]
        }
    )

    assert len({f.id for f in findings}) == 2


def test_nsg_without_custom_rules_is_not_reported():
    _, findings = check({SUB_A: [nsg("vacio")]})

    assert findings == []


def test_every_subscription_is_audited():
    _, findings = check(
        {SUB_A: [nsg("a", rule())], SUB_B: [nsg("b", rule(port="3389"), subscription=SUB_B)]}
    )

    assert {f.id for f in findings} == {
        f"azure-nsg-open-ssh-{SUB_A}-rg-red-a",
        f"azure-nsg-open-rdp-{SUB_B}-rg-red-b",
    }


# ---------------------------------------------------------------------------
# Errores
# ---------------------------------------------------------------------------


def http_error(message):
    error = HttpResponseError(message=message)
    error.status_code = 403
    return error


def test_failing_subscription_is_partial_error():
    auditor, findings = check(
        {SUB_A: http_error("AuthorizationFailed"), SUB_B: [nsg("b", rule(), subscription=SUB_B)]}
    )

    assert [f.check_id for f in findings] == ["nsg-open-ssh"]
    assert [(e.check, e.resource) for e in auditor.errors] == [
        (CHECK_NSG, f"subscription/{SUB_A}")
    ]
    assert auditor.checks_failed == []


def test_all_subscriptions_failing_fails_the_check():
    auditor, findings = check({SUB_A: http_error("AuthorizationFailed")})

    assert findings == []
    assert auditor.checks_failed == [CHECK_NSG]


def test_nsg_with_unexpected_id_is_partial_error():
    broken = network_models.NetworkSecurityGroup(
        {"id": "/raro", "name": "raro", "location": "westeurope"}
    )
    auditor, findings = check({SUB_A: [broken, nsg("bueno", rule())]})

    assert [f.id for f in findings] == [f"azure-nsg-open-ssh-{SUB_A}-rg-red-bueno"]
    assert [e.resource for e in auditor.errors] == [f"{SUB_A}/raro"]


def test_authentication_error_aborts():
    with pytest.raises(AuthenticationError):
        check({SUB_A: ClientAuthenticationError(message="token caducado")})
