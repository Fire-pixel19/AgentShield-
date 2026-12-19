"""AgentShield FastAPI API entrypoint (M5.2: live routes + HTMX operator dashboard)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from agentshield import __version__
from agentshield.core.logging import configure_logging, get_correlation_id, set_correlation_id
from agentshield.core.models import ErrorEnvelope
from agentshield.core.settings import Settings
from apps.api.dashboard import create_dashboard_router
from apps.api.deps import GatewayContainer, build_container
from apps.api.routes import create_api_router


class HealthResponse(BaseModel):
    """Structured health payload."""

    status: str
    service: str
    version: str
    env: str
    correlation_id: str
    db_wired: bool


def create_app(
    *,
    settings: Settings | None = None,
    container: GatewayContainer | None = None,
) -> FastAPI:
    """Create the FastAPI gateway app with live routes when a container is available."""
    active_settings = settings or Settings()
    configure_logging(active_settings.log_level)
    active_container = container if container is not None else build_container(active_settings)

    application = FastAPI(
        title="AgentShield API",
        version=__version__,
        description="Runtime enforcement gateway for AI agents.",
    )
    application.state.container = active_container

    if active_container is not None:
        application.include_router(create_api_router(active_container))
    application.include_router(create_dashboard_router(container=active_container))

    @application.middleware("http")
    async def correlation_id_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Attach a correlation ID to every request and response."""
        correlation_id = request.headers.get("X-Correlation-ID") or str(uuid4())
        set_correlation_id(correlation_id)
        response = await call_next(request)
        response.headers["X-Correlation-ID"] = correlation_id
        return response

    @application.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        envelope = ErrorEnvelope(
            code=f"HTTP_{exc.status_code}",
            message=str(exc.detail),
            correlation_id=get_correlation_id() or str(uuid4()),
        )
        return JSONResponse(status_code=exc.status_code, content=envelope.model_dump())

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
        envelope = ErrorEnvelope(
            code="INTERNAL_ERROR",
            message="An unexpected internal error occurred.",
            correlation_id=get_correlation_id() or str(uuid4()),
        )
        return JSONResponse(status_code=500, content=envelope.model_dump())

    @application.get("/health", response_model=HealthResponse, tags=["system"])
    async def health() -> HealthResponse:
        """Return service liveness metadata."""
        return HealthResponse(
            status="ok",
            service="agentshield-api",
            version=__version__,
            env=active_settings.app_env,
            correlation_id=get_correlation_id() or str(uuid4()),
            db_wired=active_container is not None,
        )

    return application


app = create_app()
