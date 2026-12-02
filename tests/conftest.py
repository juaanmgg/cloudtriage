"""Test configuration for imports from the repository root."""

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


from unittest.mock import MagicMock

import pytest


class FakeSession:
    """boto3 session double: one MagicMock client per (service, region)."""

    def __init__(self) -> None:
        self.clients: dict[tuple[str, str], MagicMock] = {}

    def client(self, service_name, region_name=None, config=None):
        key = (service_name, region_name)
        if key not in self.clients:
            self.clients[key] = MagicMock(name=f"{service_name}@{region_name}")
        return self.clients[key]


@pytest.fixture
def fake_session(monkeypatch) -> FakeSession:
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    return FakeSession()


@pytest.fixture(autouse=True)
def aws_credentials(monkeypatch) -> None:
    """Credenciales ficticias en todos los tests.

    Ningún test debe llegar a AWS real: si alguno se dejara un cliente sin
    mockear, fallaría con credenciales inválidas en lugar de usar las del
    desarrollador (perfiles, ficheros compartidos o SSO).
    """
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SECURITY_TOKEN": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(name, value)
