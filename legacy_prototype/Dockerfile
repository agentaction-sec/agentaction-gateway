# Production Multi-Stage Dockerfile for AgentAction Gateway
FROM python:3.11-slim AS builder

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libssl-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --user --no-warn-script-location -r requirements.txt

# Final Runtime Stage
FROM python:3.11-slim AS runner

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/home/gateway/.local/bin:$PATH"

# Create non-privileged system user and group
RUN groupadd -g 10001 gateway && \
    useradd -u 10001 -g gateway -m -s /sbin/nologin gateway && \
    mkdir -p /var/log/agent-action-gateway/audit /etc/agent-action-gateway/keys && \
    chown -R gateway:gateway /var/log/agent-action-gateway /etc/agent-action-gateway

# Copy installed Python packages from builder
COPY --from=builder --chown=gateway:gateway /root/.local /home/gateway/.local

# Copy application source code
COPY --chown=gateway:gateway main.py schemas.py policy.py security.py config.py dependencies.py audit.py keys.py middleware.py exceptions.py fingerprinting.py replay.py rate_limit.py logging_setup.py ./

USER gateway

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz').read()" || exit 1

ENTRYPOINT ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080", "--loop", "uvloop", "--http", "httptools", "--no-access-log"]
