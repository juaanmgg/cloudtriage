"""Central logging configuration for the CSPM application."""

import logging

# Librerías que registran en INFO detalles internos (subsetting de fuentes del
# PDF, cada petición HTTP de los SDK...). Sin --verbose solo se muestran sus
# WARNING, para que el resumen final de la CLI no quede enterrado.
NOISY_LOGGERS = ("fontTools", "azure", "botocore", "urllib3")


def setup_logging(verbose: bool = False) -> logging.Logger:
    """Configure application logging and return the CSPM logger."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    for name in NOISY_LOGGERS:
        logging.getLogger(name).setLevel(
            logging.NOTSET if verbose else logging.WARNING
        )
    logger = logging.getLogger("cspm")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    return logger
