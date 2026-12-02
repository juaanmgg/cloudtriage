from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError, NoCredentialsError

from core.exceptions import AuthenticationError
from cspm_auditor import AWS_CLIENT_CONFIG, CloudSecurityAuditor

# ---------------------------------------------------------------------------
# Helpers para configurar paginadores falsos
# ---------------------------------------------------------------------------

def _iam_paginator(users: list) -> MagicMock:
    """Devuelve un mock de paginador IAM list_users con una sola página."""
    paginator = MagicMock()
    paginator.paginate.return_value = [{"Users": users}]
    return paginator


def _ec2_paginator(security_groups: list) -> MagicMock:
    """Devuelve un mock de paginador EC2 describe_security_groups con una sola página."""
    paginator = MagicMock()
    paginator.paginate.return_value = [{"SecurityGroups": security_groups}]
    return paginator


# ---------------------------------------------------------------------------
# Tests IAM MFA
# ---------------------------------------------------------------------------

@patch("boto3.client")
def test_check_iam_mfa_detects_missing_mfa(mock_boto_client):
    """Detecta y registra un usuario IAM que no tiene dispositivos MFA."""
    iam_client = mock_boto_client.return_value
    iam_client.get_paginator.return_value = _iam_paginator(
        [{"UserName": "usuario-sin-mfa"}]
    )
    iam_client.list_mfa_devices.return_value = {"MFADevices": []}

    auditor = CloudSecurityAuditor()
    findings = list(auditor.check_iam_mfa())

    assert [finding.to_dict() for finding in findings] == [
        {
            "Recurso": "Usuario IAM: usuario-sin-mfa",
            "Servicio": "IAM",
            "Riesgo": "Alto",
            "Descripción": (
                "El usuario no tiene Autenticación Multifactor (MFA) habilitada."
            ),
        }
    ]
    mock_boto_client.assert_any_call(
        "iam", region_name="us-east-1", config=AWS_CLIENT_CONFIG
    )


# ---------------------------------------------------------------------------
# Tests EC2 Security Groups
# ---------------------------------------------------------------------------

@patch("boto3.client")
def test_check_open_ssh_detects_public_port_22(mock_boto_client):
    """Detecta un Security Group que expone el puerto SSH a Internet."""
    ec2_client = mock_boto_client.return_value
    ec2_client.get_paginator.return_value = _ec2_paginator(
        [
            {
                "GroupName": "grupo-publico",
                "GroupId": "sg-0123456789abcdef0",
                "IpPermissions": [
                    {
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpProtocol": "tcp",
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }
                ],
            }
        ]
    )

    auditor = CloudSecurityAuditor()
    findings = list(auditor.check_open_ssh())

    assert [finding.to_dict() for finding in findings] == [
        {
            "Recurso": "Security Group: grupo-publico (sg-0123456789abcdef0)",
            "Servicio": "EC2",
            "Riesgo": "Crítico",
            "Descripción": "El puerto 22 (SSH) está expuesto a todo Internet.",
        }
    ]
    mock_boto_client.assert_any_call(
        "ec2", region_name="us-east-1", config=AWS_CLIENT_CONFIG
    )


@patch("boto3.client")
def test_check_open_ssh_detects_port_range(mock_boto_client):
    """Detecta SSH cuando el puerto está dentro de un rango permitido."""
    ec2_client = mock_boto_client.return_value
    ec2_client.get_paginator.return_value = _ec2_paginator(
        [
            {
                "GroupName": "grupo-rango",
                "GroupId": "sg-range",
                "IpPermissions": [
                    {
                        "FromPort": 20,
                        "ToPort": 25,
                        "IpProtocol": "tcp",
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }
                ],
            }
        ]
    )

    findings = list(CloudSecurityAuditor().check_open_ssh())

    assert len(findings) == 1


@patch("boto3.client")
def test_check_open_ssh_detects_public_ipv6(mock_boto_client):
    """Detecta SSH expuesto mediante el rango IPv6 global."""
    ec2_client = mock_boto_client.return_value
    ec2_client.get_paginator.return_value = _ec2_paginator(
        [
            {
                "GroupName": "grupo-ipv6",
                "GroupId": "sg-ipv6",
                "IpPermissions": [
                    {
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpProtocol": "tcp",
                        "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                    }
                ],
            }
        ]
    )

    findings = list(CloudSecurityAuditor().check_open_ssh())

    assert len(findings) == 1


# ---------------------------------------------------------------------------
# Tests S3
# ---------------------------------------------------------------------------

@patch("boto3.client")
def test_check_public_s3_buckets_detects_unrestricted_bucket(mock_boto_client):
    """Detecta un bucket S3 sin configuración de bloqueo de acceso público."""
    s3_client = mock_boto_client.return_value
    s3_client.list_buckets.return_value = {"Buckets": [{"Name": "bucket-publico"}]}
    s3_client.get_public_access_block.side_effect = ClientError(
        {
            "Error": {
                "Code": "NoSuchPublicAccessBlockConfiguration",
                "Message": "The public access block configuration was not found",
            }
        },
        "GetPublicAccessBlock",
    )

    auditor = CloudSecurityAuditor()
    findings = list(auditor.check_public_s3_buckets())

    assert [finding.to_dict() for finding in findings] == [
        {
            "Recurso": "Bucket S3: bucket-publico",
            "Servicio": "S3",
            "Riesgo": "Crítico",
            "Descripción": (
                "El bucket NO tiene configurado ningún bloque de acceso público."
            ),
        }
    ]
    mock_boto_client.assert_any_call(
        "s3", region_name="us-east-1", config=AWS_CLIENT_CONFIG
    )


# ---------------------------------------------------------------------------
# Tests de ausencia de hallazgos
# ---------------------------------------------------------------------------

@patch("boto3.client")
def test_audits_without_vulnerabilities_return_empty_findings(mock_boto_client):
    """Devuelve una lista vacía cuando AWS no presenta configuraciones inseguras."""
    aws_client = mock_boto_client.return_value
    aws_client.get_paginator.side_effect = lambda op: (
        _iam_paginator([]) if op == "list_users" else _ec2_paginator([])
    )
    aws_client.list_buckets.return_value = {"Buckets": []}

    auditor = CloudSecurityAuditor()
    assert list(auditor.audit()) == []


# ---------------------------------------------------------------------------
# Tests de región configurable
# ---------------------------------------------------------------------------

@patch.dict("os.environ", {"AWS_DEFAULT_REGION": "eu-west-1"})
@patch("boto3.client")
def test_cloud_security_auditor_uses_configured_aws_region(mock_boto_client):
    """Usa la región AWS definida en AWS_DEFAULT_REGION para cada cliente."""
    CloudSecurityAuditor()

    assert mock_boto_client.call_args_list == [
        (("iam",), {"region_name": "eu-west-1", "config": AWS_CLIENT_CONFIG}),
        (("ec2",), {"region_name": "eu-west-1", "config": AWS_CLIENT_CONFIG}),
        (("s3",), {"region_name": "eu-west-1", "config": AWS_CLIENT_CONFIG}),
    ]


# ---------------------------------------------------------------------------
# Tests de manejo de credenciales faltantes
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "failing_call",
    ["get_paginator", "list_buckets"],
)
@patch("boto3.client")
def test_missing_aws_credentials_abort_the_audit(mock_boto_client, failing_call):
    """Sin credenciales la auditoría se aborta con AuthenticationError."""
    getattr(mock_boto_client.return_value, failing_call).side_effect = (
        NoCredentialsError()
    )
    mock_boto_client.return_value.list_buckets.return_value = {"Buckets": []}
    if failing_call == "list_buckets":
        mock_boto_client.return_value.get_paginator.side_effect = lambda op: (
            _iam_paginator([]) if op == "list_users" else _ec2_paginator([])
        )

    auditor = CloudSecurityAuditor()
    with pytest.raises(AuthenticationError):
        list(auditor.audit())


@patch("boto3.client")
def test_expired_token_aborts_the_audit(mock_boto_client):
    """Un token caducado no es un error parcial: aborta la auditoría."""
    mock_boto_client.return_value.get_paginator.side_effect = ClientError(
        {"Error": {"Code": "ExpiredToken", "Message": "expired"}}, "ListUsers"
    )

    with pytest.raises(AuthenticationError):
        list(CloudSecurityAuditor().audit())


# ---------------------------------------------------------------------------
# Errores parciales
# ---------------------------------------------------------------------------


@patch("boto3.client")
def test_failing_check_is_recorded_and_audit_continues(mock_boto_client):
    """Un AccessDenied en IAM no impide auditar EC2 y S3."""
    client = mock_boto_client.return_value

    def paginator(operation):
        if operation == "list_users":
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "denied"}}, "ListUsers"
            )
        return _ec2_paginator([])

    client.get_paginator.side_effect = paginator
    client.list_buckets.return_value = {"Buckets": [{"Name": "bucket-ok"}]}
    client.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration", "Message": ""}},
        "GetPublicAccessBlock",
    )

    auditor = CloudSecurityAuditor()
    findings = list(auditor.audit())

    assert [f.service for f in findings] == ["S3"]
    assert [(e.check, e.resource) for e in auditor.errors] == [("iam-mfa", "*")]
    assert "AccessDenied" in auditor.errors[0].message
    assert auditor.all_checks_failed is False


@patch("boto3.client")
def test_bucket_access_denied_is_partial_error(mock_boto_client):
    """Un AccessDenied en un bucket concreto no aborta el resto de buckets."""
    s3_client = mock_boto_client.return_value
    s3_client.list_buckets.return_value = {
        "Buckets": [{"Name": "bucket-denegado"}, {"Name": "bucket-abierto"}]
    }

    def public_access_block(Bucket):
        code = (
            "AccessDenied"
            if Bucket == "bucket-denegado"
            else "NoSuchPublicAccessBlockConfiguration"
        )
        raise ClientError({"Error": {"Code": code, "Message": ""}}, "GetPAB")

    s3_client.get_public_access_block.side_effect = public_access_block

    auditor = CloudSecurityAuditor()
    findings = list(auditor.check_public_s3_buckets())

    assert [f.resource for f in findings] == ["Bucket S3: bucket-abierto"]
    assert [(e.check, e.resource) for e in auditor.errors] == [
        ("public-s3", "bucket-denegado")
    ]


# ---------------------------------------------------------------------------
# Tests de concurrencia (ThreadPoolExecutor)
# ---------------------------------------------------------------------------

@patch("cspm_auditor.ThreadPoolExecutor")
@patch("boto3.client")
def test_iam_mfa_uses_bounded_thread_pool(mock_boto_client, mock_executor):
    """Usa diez workers para consultar MFA sin acumular dicts legacy."""
    iam_client = mock_boto_client.return_value
    iam_client.get_paginator.return_value = _iam_paginator(
        [{"UserName": "user-1"}, {"UserName": "user-2"}]
    )
    iam_client.list_mfa_devices.return_value = {"MFADevices": []}
    executor = mock_executor.return_value.__enter__.return_value
    executor.map.side_effect = lambda function, users: map(function, users)

    findings = list(CloudSecurityAuditor().check_iam_mfa())

    mock_executor.assert_called_once_with(max_workers=10)
    assert len(findings) == 2


@patch("cspm_auditor.ThreadPoolExecutor")
@patch("boto3.client")
def test_s3_public_access_uses_bounded_thread_pool(mock_boto_client, mock_executor):
    """Usa diez workers para consultar el bloqueo de acceso de buckets."""
    s3_client = mock_boto_client.return_value
    s3_client.list_buckets.return_value = {
        "Buckets": [{"Name": "bucket-1"}, {"Name": "bucket-2"}]
    }
    s3_client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    }
    executor = mock_executor.return_value.__enter__.return_value
    executor.map.side_effect = lambda function, buckets: map(function, buckets)

    assert list(CloudSecurityAuditor().check_public_s3_buckets()) == []

    mock_executor.assert_called_once_with(max_workers=10)


# ---------------------------------------------------------------------------
# Tests de paginación multi-página (IAM y EC2)
# ---------------------------------------------------------------------------

@patch("boto3.client")
def test_check_iam_mfa_paginates_all_pages(mock_boto_client):
    """Audita usuarios distribuidos en múltiples páginas del paginador IAM."""
    iam_client = mock_boto_client.return_value
    paginator = MagicMock()
    paginator.paginate.return_value = [
        {"Users": [{"UserName": "user-p1"}]},
        {"Users": [{"UserName": "user-p2"}]},
    ]
    iam_client.get_paginator.return_value = paginator
    iam_client.list_mfa_devices.return_value = {"MFADevices": []}

    findings = list(CloudSecurityAuditor().check_iam_mfa())

    assert len(findings) == 2
    assert {f.resource for f in findings} == {
        "Usuario IAM: user-p1",
        "Usuario IAM: user-p2",
    }


@patch("boto3.client")
def test_check_open_ssh_paginates_all_pages(mock_boto_client):
    """Audita Security Groups distribuidos en múltiples páginas del paginador EC2."""
    ec2_client = mock_boto_client.return_value
    paginator = MagicMock()
    paginator.paginate.return_value = [
        {
            "SecurityGroups": [
                {
                    "GroupName": "sg-page1",
                    "GroupId": "sg-aaa",
                    "IpPermissions": [
                        {
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpProtocol": "tcp",
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                }
            ]
        },
        {
            "SecurityGroups": [
                {
                    "GroupName": "sg-page2",
                    "GroupId": "sg-bbb",
                    "IpPermissions": [
                        {
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpProtocol": "tcp",
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                }
            ]
        },
    ]
    ec2_client.get_paginator.return_value = paginator

    findings = list(CloudSecurityAuditor().check_open_ssh())

    assert len(findings) == 2
    assert {f.resource for f in findings} == {
        "Security Group: sg-page1 (sg-aaa)",
        "Security Group: sg-page2 (sg-bbb)",
    }

