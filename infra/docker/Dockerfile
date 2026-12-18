# PesaGuard API image (ASGI control plane mounting the Flask dashboard API).
#
# Runs as an unprivileged user under uvicorn, not Flask's development server.
# The same image also runs the RQ worker in docker-compose (worker_entrypoint.sh).
#
# Runtime knobs (all optional):
#   PORT             listen port                              (default 5001)
#   WEB_CONCURRENCY  uvicorn worker processes                 (default 2)
# Client IP resolution uses the socket peer and the application's explicit
# trusted-proxy settings. Uvicorn's independent forwarded-header rewriting is disabled.
FROM python:3.12-slim

ARG PESAGUARD_BUILD_REVISION=unknown

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src:/app:/app/pesaguard_backend_pipeline \
    PESAGUARD_ENVIRONMENT=production \
    PESAGUARD_BUILD_REVISION=${PESAGUARD_BUILD_REVISION} \
    PESAGUARD_SHARED_METRICS=1 \
    PROMETHEUS_MULTIPROC_DIR=/tmp/pesaguard-prometheus \
    PORT=5001 \
    WEB_CONCURRENCY=2

WORKDIR /app

# Runtime dependencies only (test tools are in requirements-dev.txt). Copied on
# its own so this layer is cached until the requirements change.
COPY pesaguard_backend_pipeline/requirements.txt ./requirements.txt
RUN pip install -r requirements.txt

RUN groupadd --system --gid 10001 pesaguard \
    && useradd --uid 10001 --gid pesaguard --home-dir /app --no-create-home --shell /usr/sbin/nologin pesaguard \
    && mkdir -p /tmp/pesaguard-prometheus \
    && mkdir -p /var/lib/pesaguard/imports \
    && chown pesaguard:pesaguard /tmp/pesaguard-prometheus /var/lib/pesaguard/imports

COPY --chown=pesaguard:pesaguard src/ ./src/
COPY --chown=pesaguard:pesaguard pesaguard_backend_pipeline/ ./pesaguard_backend_pipeline/
COPY --chown=pesaguard:pesaguard docs/api/ ./docs/api/
COPY --chown=pesaguard:pesaguard scripts/run_status_monitored_worker.py ./scripts/
COPY --chown=pesaguard:pesaguard scripts/check_clamd.py ./scripts/
COPY --chown=pesaguard:pesaguard alembic.ini ./
RUN sed -i 's/\r$//' pesaguard_backend_pipeline/worker_entrypoint.sh

USER pesaguard
EXPOSE 5001

# Container health follows dependency readiness; /livez remains available for
# process-only probes that should not depend on external services.
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/readyz' % os.getenv('PORT', '5001'), timeout=6)"]

CMD ["sh", "-c", "exec uvicorn pesaguard_backend_pipeline.fastapi_app:app --host 0.0.0.0 --port ${PORT:-5001} --workers ${WEB_CONCURRENCY:-2} --no-proxy-headers"]
