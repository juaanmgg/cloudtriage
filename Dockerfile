FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Unicode font for the PDF report (python:3.11-slim ships none).
# The test -f fails the build if the path PDFReporter looks for changes.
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
