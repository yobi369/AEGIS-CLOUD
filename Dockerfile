FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    AEGIS_ENVIRONMENT=production

WORKDIR /app

COPY pyproject.toml ./
COPY src ./src
COPY migrations ./migrations
COPY alembic.ini ./

RUN python -m pip install --no-cache-dir . \
    && groupadd --system --gid 10001 aegis \
    && useradd --system --uid 10001 --gid aegis \
        --home-dir /nonexistent --shell /usr/sbin/nologin aegis \
    && chown -R 10001:10001 /app

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

CMD ["uvicorn", "aegis_cloud.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
