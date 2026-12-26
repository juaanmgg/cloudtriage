"""Tests del check nsg-open-ports: NSG de Azure con SSH o RDP abiertos a Internet."""

from unittest.mock import MagicMock, patch

import pytest
from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
from azure.mgmt.network import models as network_models

from cloudtriage import azure_auditor
from cloudtriage.azure_auditor import (
    CHECK_NSG,
    AzureSecurityAuditor,
    nsg_exposes_port,
    port_in_ranges,
)
from cloudtriage.core.exceptions import AuthenticationError, ResourceAccessError

EXPIRED_TOKEN = ClientAuthenticationError(message="token caducado")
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
    **extra,
):
    """Regla de NSG. ``extra`` añade o sustituye propiedades con su nombre de ARM."""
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
    properties.update(extra)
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


def to(*prefixes):
    return {"destinationAddressPrefix": None, "destinationAddressPrefixes": list(prefixes)}


def from_ports(*ranges):
    return {"sourcePortRange": None, "sourcePortRanges": list(ranges)}


def to_asg(*names):
    groups = [
        {"id": f"/x/applicationSecurityGroups/{name}"} if name else {} for name in names
    ]
    return {"destinationAddressPrefix": None, "destinationApplicationSecurityGroups": groups}


@pytest.mark.parametrize(
    "deny, allow, exposed",
    [
        # Destino: el Deny tiene que cubrir todos los del Allow.
        (to("10.0.0.4"), {}, True),
        (to("10.0.0.4"), to("10.0.0.0/24"), True),
        (to("10.0.0.4"), to("10.0.0.4", "10.0.0.5"), True),
        (to("10.0.0.0/24"), to("fd00::4"), True),
        (to("::/0"), {}, True),
        (to("Storage"), {}, True),
        # El destino suele ser una IP privada: la etiqueta Internet no la incluye.
        (to("Internet"), {}, True),
        (to("10.0.0.0/24"), to("10.0.0.4"), False),
        (to("10.0.0.4", "10.0.1.0/24"), to("10.0.1.7", "10.0.0.4/32"), False),
        (to("fd00::/64"), to("fd00::4"), False),
        (to("0.0.0.0/0"), to("10.0.0.4"), False),
        (to("Storage"), to("storage"), False),
        ({}, to("10.0.0.4"), False),
        (to("10.0.0.0/25", "10.0.0.128/25"), to("10.0.0.0/24"), False),
        # VirtualNetwork cubre las IP privadas, pero no la IP pública de un
        # balanceador con Floating IP, que llega a la NSG sin traducir.
        (to("VirtualNetwork"), {}, True),
        (to("VirtualNetwork"), to("20.1.2.3"), True),
        (to("VirtualNetwork"), to("10.0.0.4", "192.168.1.0/24"), False),
        (to("VirtualNetwork"), to("VirtualNetwork"), False),
        (to("VirtualNetwork"), to_asg("web"), False),
        (to("10.0.0.0/8"), to("VirtualNetwork"), True),
        # Grupos de seguridad de aplicaciones.
        (to_asg("web"), {}, True),
        (to_asg("web"), to_asg("web", "db"), True),
        (to("10.0.0.0/24"), to_asg("web"), True),
        (to_asg("WEB", "db"), to_asg("web"), False),
        ({}, to_asg("web"), False),
        # Puerto de origen: lo elige quien se conecta.
        (from_ports("1234"), {}, True),
        (from_ports("1-1023"), from_ports("1000-2000"), True),
        (from_ports("1-1023"), from_ports("80"), False),
        (from_ports("0-40000", "40001-65535"), {}, False),
        (from_ports("1-65535"), {}, False),
        # Origen: ::/0 solo cubre IPv6 y 0.0.0.0 es una sola dirección.
        ({"sourceAddressPrefix": "::/0"}, {}, True),
        ({"sourceAddressPrefix": "::/0"}, {"sourceAddressPrefix": "::/0"}, False),
        ({"sourceAddressPrefix": "0.0.0.0"}, {}, True),
        ({"sourceAddressPrefix": "0.0.0.0/0"}, {}, False),
        ({"sourceAddressPrefix": "0.0.0.0"}, {"sourceAddressPrefix": "0.0.0.0"}, False),
        # Un Deny al que le falta un dato no cubre nada.
        ({"destinationAddressPrefix": None}, {}, True),
        ({"sourcePortRange": None}, {}, True),
        # Un Allow al que le falta un dato vale para todo.
        ({}, {"destinationAddressPrefix": None, "sourcePortRange": None}, False),
        (to("10.0.0.4"), {"destinationAddressPrefix": None}, True),
        (from_ports("1234"), {"sourcePortRange": None}, True),
        # Un puerto ilegible no cubre nada ni detiene la auditoría.
        (from_ports("x"), {}, True),
        ({}, from_ports("x"), False),
        (from_ports("80"), from_ports("x", "80"), True),
        (from_ports("80"), from_ports("90-80"), True),
        (to_asg(None), to_asg(None), True),
        ({"access": None}, {}, True),
        # Protocolo y puerto de destino.
        ({"protocol": "Udp"}, {}, True),
        ({"protocol": "*"}, {}, False),
        ({"destinationPortRange": "23"}, {}, True),
        ({"destinationPortRange": "*"}, {}, False),
    ],
)
def test_deny_only_cancels_what_it_covers(deny, allow, exposed):
    rules = [
        rule(priority=100, **{"access": "Deny"} | deny),
        rule(priority=200, **allow),
    ]
    assert nsg_exposes_port(rules, 22) is exposed


def test_one_uncovered_allow_is_enough():
    """El Deny cubre el primer Allow, pero no el segundo."""
    rules = [
        rule(access="Deny", priority=100, **to("10.0.0.4")),
        rule(priority=200, **to("10.0.0.4")),
        rule(priority=300, **to("10.0.0.5")),
    ]
    assert nsg_exposes_port(rules, 22)


def to_address(i):
    return to(f"10.0.{i // 256}.{i % 256}")


@pytest.mark.parametrize(
    "narrow, allow",
    [
        (lambda i: from_ports(str(i + 1)), lambda i: {}),
        (to_address, to_address),
    ],
)
def test_a_full_nsg_reads_each_rule_once(narrow, allow):
    """Un NSG admite 1000 reglas: releerlas en cada comparación tarda minutos.

    Cuenta lecturas y no segundos, para no depender de la carga de la máquina.
    """
    rules = [rule(access="Deny", priority=100 + i, **narrow(i)) for i in range(499)]
    rules.append(rule(access="Deny", priority=1000))
    rules += [rule(priority=2000 + i, **allow(i + 1000)) for i in range(500)]
    with patch.object(
        azure_auditor, "_rule_values", wraps=azure_auditor._rule_values
    ) as reads:
        assert not nsg_exposes_port(rules, 22)
    assert reads.call_count <= 5 * len(rules)


def test_partial_denies_are_not_added_up():
    """Ante la duda se avisa: no se suman varios Deny parciales."""
    rules = [
        rule(access="Deny", priority=100, **to("10.0.0.4")),
        rule(access="Deny", priority=110, **to("10.0.0.5")),
        rule(priority=200, **to("10.0.0.4", "10.0.0.5")),
    ]
    assert nsg_exposes_port(rules, 22)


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


def pages(*groups, error):
    """Páginas del SDK: los grupos leídos y después un error."""
    yield from groups
    raise error


def test_groups_read_before_the_token_expires_are_kept():
    auditor = auditor_for({SUB_A: pages(nsg("a", rule()), error=EXPIRED_TOKEN)})
    seen = []

    with pytest.raises(AuthenticationError):
        seen.extend(auditor.check_nsg_open_ports())

    assert [f.id for f in seen] == [f"azure-nsg-open-ssh-{SUB_A}-rg-red-a"]


def test_groups_read_before_a_partial_error_are_kept():
    error = http_error("AuthorizationFailed")
    auditor, findings = check({SUB_A: pages(nsg("a", rule()), error=error)})

    assert [f.id for f in findings] == [f"azure-nsg-open-ssh-{SUB_A}-rg-red-a"]
    assert [e.resource for e in auditor.errors] == [f"subscription/{SUB_A}"]
    assert auditor.checks_failed == []


def test_a_listing_cut_after_clean_groups_fails_the_check():
    """Haber leído solo grupos limpios no permite decir que no hay problemas."""
    error = http_error("AuthorizationFailed")
    auditor = auditor_for({SUB_A: pages(nsg("limpio"), error=error)})

    with pytest.raises(ResourceAccessError, match="No subscription"):
        list(auditor.check_nsg_open_ports())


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
