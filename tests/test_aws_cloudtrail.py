"""Tests del check de CloudTrail (trail multirregión con eventos de gestión)."""

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudtriage.core.exceptions import AuthenticationError
from cloudtriage.core.models import Severity
from cloudtriage.cspm_auditor import (
    CHECK_CLOUDTRAIL,
    READ_WRITE_ALL,
    AWSSecurityAuditor,
    management_event_types,
)

ACCOUNT_ID = "123456789012"
FINDING_ID = f"aws-cloudtrail-disabled-{ACCOUNT_ID}"
ALL_MANAGEMENT = {
    "EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]
}


def client_error(code: str, operation: str = "Operation") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


def trail(name, home="us-east-1", multi_region=True):
    return {
        "Name": name,
        "TrailARN": f"arn:aws:cloudtrail:{home}:{ACCOUNT_ID}:trail/{name}",
        "HomeRegion": home,
        "IsMultiRegionTrail": multi_region,
    }


def setup_cloudtrail(fake_session, trails, status=None, selectors=None):
    """Configure STS and CloudTrail doubles.

    ``status`` / ``selectors``: per home region, a response dict or an exception.
    """
    fake_session.client("sts", "us-east-1").get_caller_identity.return_value = {
        "Account": ACCOUNT_ID
    }
    fake_session.client("cloudtrail", "us-east-1").describe_trails.return_value = {
        "trailList": trails
    }
    for region, value in (status or {}).items():
        client = fake_session.client("cloudtrail", region)
        if isinstance(value, Exception):
            client.get_trail_status.side_effect = value
        else:
            client.get_trail_status.return_value = value
    for region, value in (selectors or {}).items():
        client = fake_session.client("cloudtrail", region)
        if isinstance(value, Exception):
            client.get_event_selectors.side_effect = value
        else:
            client.get_event_selectors.return_value = value


def run(fake_session):
    auditor = AWSSecurityAuditor(session=fake_session)
    findings = list(auditor.run_check(CHECK_CLOUDTRAIL, auditor.check_cloudtrail))
    return auditor, findings


# ---------------------------------------------------------------------------
# management_event_types (lógica pura)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (ALL_MANAGEMENT, READ_WRITE_ALL),
        ({"EventSelectors": [{"ReadWriteType": "WriteOnly"}]}, {"WriteOnly"}),
        (
            {
                "EventSelectors": [
                    {"ReadWriteType": "ReadOnly"},
                    {"ReadWriteType": "WriteOnly"},
                ]
            },
            READ_WRITE_ALL,
        ),
        (
            {
                "EventSelectors": [
                    {"ReadWriteType": "All", "IncludeManagementEvents": False}
                ]
            },
            set(),
        ),
        (
            {
                "AdvancedEventSelectors": [
                    {
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Management"]}
                        ]
                    }
                ]
            },
            READ_WRITE_ALL,
        ),
        (
            {
                "AdvancedEventSelectors": [
                    {
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "readOnly", "Equals": ["true"]},
                        ]
                    },
                    {
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "readOnly", "Equals": ["false"]},
                        ]
                    },
                ]
            },
            READ_WRITE_ALL,
        ),
        (
            {
                "AdvancedEventSelectors": [
                    {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}]}
                ]
            },
            set(),
        ),
        ({}, set()),
    ],
)
def test_management_event_types(response, expected):
    assert management_event_types(response) == frozenset(expected)


# ---------------------------------------------------------------------------
# Matriz de severidad
# ---------------------------------------------------------------------------


def test_multi_region_trail_logging_everything_is_compliant(fake_session):
    setup_cloudtrail(
        fake_session,
        [trail("principal")],
        status={"us-east-1": {"IsLogging": True}},
        selectors={"us-east-1": ALL_MANAGEMENT},
    )

    auditor, findings = run(fake_session)

    assert findings == []
    assert auditor.errors == []


def test_no_trails_is_high(fake_session):
    setup_cloudtrail(fake_session, [])

    _, findings = run(fake_session)

    assert [(f.id, f.severity, f.service) for f in findings] == [
        (FINDING_ID, Severity.HIGH, "CloudTrail")
    ]
    assert findings[0].resource == f"Account: {ACCOUNT_ID}"


def test_only_single_region_trails_is_high(fake_session):
    setup_cloudtrail(fake_session, [trail("solo-eu", "eu-west-1", multi_region=False)])

    _, findings = run(fake_session)

    assert [(f.id, f.severity) for f in findings] == [(FINDING_ID, Severity.HIGH)]


def test_stopped_multi_region_trail_is_high(fake_session):
    setup_cloudtrail(
        fake_session,
        [trail("parada")],
        status={"us-east-1": {"IsLogging": False}},
    )

    _, findings = run(fake_session)

    assert [(f.id, f.severity) for f in findings] == [(FINDING_ID, Severity.HIGH)]
    fake_session.client("cloudtrail", "us-east-1").get_event_selectors.assert_not_called()


@pytest.mark.parametrize(
    "selectors",
    [
        {"EventSelectors": [{"ReadWriteType": "WriteOnly"}]},
        {"EventSelectors": [{"IncludeManagementEvents": False}]},
    ],
)
def test_logging_trail_missing_management_events_is_medium(fake_session, selectors):
    setup_cloudtrail(
        fake_session,
        [trail("incompleta")],
        status={"us-east-1": {"IsLogging": True}},
        selectors={"us-east-1": selectors},
    )

    _, findings = run(fake_session)

    assert [(f.id, f.severity) for f in findings] == [(FINDING_ID, Severity.MEDIUM)]
    assert "incompleta" in findings[0].description


def test_one_complete_trail_is_enough(fake_session):
    setup_cloudtrail(
        fake_session,
        [trail("incompleta"), trail("org", "eu-west-1")],
        status={
            "us-east-1": {"IsLogging": True},
            "eu-west-1": {"IsLogging": True},
        },
        selectors={
            "us-east-1": {"EventSelectors": [{"ReadWriteType": "ReadOnly"}]},
            "eu-west-1": ALL_MANAGEMENT,
        },
    )

    _, findings = run(fake_session)

    assert findings == []


def test_trail_calls_go_to_its_home_region_by_arn(fake_session):
    org_trail = trail("org", "eu-west-1")
    setup_cloudtrail(
        fake_session,
        [org_trail],
        status={"eu-west-1": {"IsLogging": True}},
        selectors={"eu-west-1": ALL_MANAGEMENT},
    )

    run(fake_session)

    home = fake_session.client("cloudtrail", "eu-west-1")
    home.get_trail_status.assert_called_once_with(Name=org_trail["TrailARN"])
    home.get_event_selectors.assert_called_once_with(TrailName=org_trail["TrailARN"])
    fake_session.client("cloudtrail", "us-east-1").describe_trails.assert_called_once_with(
        includeShadowTrails=True
    )


# ---------------------------------------------------------------------------
# Errores
# ---------------------------------------------------------------------------


def test_unreadable_org_trail_is_partial_error_not_high(fake_session):
    org_trail = trail("org", "eu-west-1")
    setup_cloudtrail(
        fake_session,
        [trail("parada"), org_trail],
        status={
            "us-east-1": {"IsLogging": False},
            "eu-west-1": client_error("TrailNotFoundException", "GetTrailStatus"),
        },
    )

    auditor, findings = run(fake_session)

    assert findings == []
    assert [(e.check, e.resource) for e in auditor.errors] == [
        (CHECK_CLOUDTRAIL, org_trail["TrailARN"])
    ]
    assert auditor.checks_failed == []


def test_incomplete_trail_with_unreadable_one_is_still_medium(fake_session):
    setup_cloudtrail(
        fake_session,
        [trail("incompleta"), trail("org", "eu-west-1")],
        status={
            "us-east-1": {"IsLogging": True},
            "eu-west-1": {"IsLogging": True},
        },
        selectors={
            "us-east-1": {"EventSelectors": [{"ReadWriteType": "WriteOnly"}]},
            "eu-west-1": client_error("AccessDeniedException", "GetEventSelectors"),
        },
    )

    auditor, findings = run(fake_session)

    assert [f.severity for f in findings] == [Severity.MEDIUM]
    assert len(auditor.errors) == 1


def test_every_trail_unreadable_fails_the_check(fake_session):
    setup_cloudtrail(
        fake_session,
        [trail("a"), trail("b", "eu-west-1")],
        status={
            "us-east-1": client_error("AccessDeniedException"),
            "eu-west-1": client_error("AccessDeniedException"),
        },
    )

    auditor, findings = run(fake_session)

    assert findings == []
    assert auditor.checks_failed == [CHECK_CLOUDTRAIL]


def test_describe_trails_denied_fails_the_check(fake_session):
    setup_cloudtrail(fake_session, [])
    fake_session.client("cloudtrail", "us-east-1").describe_trails.side_effect = (
        client_error("AccessDeniedException", "DescribeTrails")
    )

    auditor, findings = run(fake_session)

    assert findings == []
    assert auditor.checks_failed == [CHECK_CLOUDTRAIL]


def test_expired_token_aborts(fake_session):
    setup_cloudtrail(
        fake_session,
        [trail("a")],
        status={"us-east-1": client_error("ExpiredTokenException")},
    )

    with pytest.raises(AuthenticationError):
        run(fake_session)


# ---------------------------------------------------------------------------
# moto: forma real de las respuestas del SDK
# ---------------------------------------------------------------------------


def _moto_trail(name, read_write="All", start=True):
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket=f"logs-{name}")
    client = boto3.client("cloudtrail", region_name="us-east-1")
    client.create_trail(Name=name, S3BucketName=f"logs-{name}", IsMultiRegionTrail=True)
    # AWS crea la trail con un selector de gestión ReadWriteType=All; moto la
    # deja sin selectores, así que se fija explícitamente.
    client.put_event_selectors(
        TrailName=name,
        EventSelectors=[
            {"ReadWriteType": read_write, "IncludeManagementEvents": True}
        ],
    )
    if start:
        client.start_logging(Name=name)


@mock_aws
def test_moto_no_trail_is_high():
    auditor = AWSSecurityAuditor(session=boto3.session.Session())
    findings = list(auditor.run_check(CHECK_CLOUDTRAIL, auditor.check_cloudtrail))

    assert [f.severity for f in findings] == [Severity.HIGH]


@mock_aws
def test_moto_active_multi_region_trail_is_compliant():
    _moto_trail("principal")

    auditor = AWSSecurityAuditor(session=boto3.session.Session())
    findings = list(auditor.run_check(CHECK_CLOUDTRAIL, auditor.check_cloudtrail))

    assert findings == []
    assert auditor.errors == []


@mock_aws
def test_moto_stopped_trail_is_high():
    _moto_trail("parada", start=False)

    auditor = AWSSecurityAuditor(session=boto3.session.Session())
    findings = list(auditor.run_check(CHECK_CLOUDTRAIL, auditor.check_cloudtrail))

    assert [f.severity for f in findings] == [Severity.HIGH]


@mock_aws
def test_moto_write_only_trail_is_medium():
    _moto_trail("solo-escritura", read_write="WriteOnly")

    auditor = AWSSecurityAuditor(session=boto3.session.Session())
    findings = list(auditor.run_check(CHECK_CLOUDTRAIL, auditor.check_cloudtrail))

    assert [f.severity for f in findings] == [Severity.MEDIUM]
