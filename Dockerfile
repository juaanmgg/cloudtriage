FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Fuente Unicode para el reporte PDF (python:3.11-slim no trae ninguna).
# El test -f hace fallar el build si cambia la ruta que busca PDFReporter.
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/* \
    && test -f /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN addgroup --system --gid 10001 appgroup \
    && adduser --system --uid 10001 --ingroup appgroup appuser

COPY --chown=appuser:appgroup . .
RUN chmod -R u=rwX,go-rwx /app

USER appuser

ENTRYPOINT ["python", "main.py"]
CMD ["--provider", "aws", "--format", "all"]
