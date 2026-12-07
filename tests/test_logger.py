import logging

import pytest

from cspm_ligero.core.logger import NOISY_LOGGERS, setup_logging


@pytest.fixture(autouse=True)
def restore_levels():
    saved = {name: logging.getLogger(name).level for name in NOISY_LOGGERS}
    yield
    for name, level in saved.items():
        logging.getLogger(name).setLevel(level)


def test_third_party_info_logs_are_silenced_by_default():
    setup_logging(verbose=False)

    for name in NOISY_LOGGERS:
        assert logging.getLogger(name).getEffectiveLevel() == logging.WARNING
    assert logging.getLogger("fontTools.subset").isEnabledFor(logging.INFO) is False


def test_verbose_restores_third_party_logs():
    setup_logging(verbose=False)
    setup_logging(verbose=True)

    for name in NOISY_LOGGERS:
        assert logging.getLogger(name).level == logging.NOTSET
