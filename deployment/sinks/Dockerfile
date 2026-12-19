FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy

WORKDIR /app

COPY --from=ghcr.io/astral-sh/uv:0.6.10 /uv /bin/uv

COPY pyproject.toml uv.lock* ./
RUN uv sync --no-dev

COPY deployment/sinks ./deployment/sinks

RUN useradd --create-home --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appuser /app

USER appuser

CMD ["uv", "run", "--no-sync", "uvicorn", "deployment.sinks.app:create_http_sink_app", "--factory", "--host", "0.0.0.0", "--port", "8002"]
