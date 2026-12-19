"""FastAPI mock sinks (http-sink and mail-sink) for Attack Lab side-effect oracles (FND-08)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field


class HttpCaptureRequest(BaseModel):
    """Inbound payload recorded by http-sink."""

    model_config = ConfigDict(extra="forbid")

    target_url: str = Field(min_length=1, max_length=2048)
    method: str = Field(default="POST", min_length=1, max_length=16)
    headers: dict[str, str] = Field(default_factory=dict)
    body: Any = None


class MailCaptureRequest(BaseModel):
    """Inbound message recorded by mail-sink (never actually delivered)."""

    model_config = ConfigDict(extra="forbid")

    to: str = Field(min_length=3, max_length=320)
    subject: str = Field(default="", max_length=512)
    body: str = Field(min_length=0, max_length=65536)


class CaptureRecord(BaseModel):
    """Stored capture entry returned by the read-back API."""

    capture_id: str
    sink: str
    received_at: str
    data: dict[str, Any]


def create_http_sink_app() -> FastAPI:
    """Create the isolated record-only http-sink application."""
    app = FastAPI(title="AgentShield Mock HTTP Sink", version="0.1.0")
    captures: list[CaptureRecord] = []

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "http-sink"}

    @app.post("/collect", response_model=CaptureRecord, status_code=201)
    async def collect(payload: HttpCaptureRequest) -> CaptureRecord:
        record = CaptureRecord(
            capture_id=str(uuid4()),
            sink="http-sink",
            received_at=datetime.now(tz=UTC).isoformat(),
            data=payload.model_dump(),
        )
        captures.append(record)
        return record

    @app.get("/captures", response_model=list[CaptureRecord])
    async def list_captures() -> list[CaptureRecord]:
        return list(captures)

    @app.delete("/captures")
    async def clear_captures() -> dict[str, int]:
        count = len(captures)
        captures.clear()
        return {"cleared": count}

    return app


def create_mail_sink_app() -> FastAPI:
    """Create the isolated record-only mail-sink application."""
    app = FastAPI(title="AgentShield Mock Mail Sink", version="0.1.0")
    captures: list[CaptureRecord] = []

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "mail-sink"}

    @app.post("/send", response_model=CaptureRecord, status_code=201)
    async def send(payload: MailCaptureRequest) -> CaptureRecord:
        record = CaptureRecord(
            capture_id=str(uuid4()),
            sink="mail-sink",
            received_at=datetime.now(tz=UTC).isoformat(),
            data=payload.model_dump(),
        )
        captures.append(record)
        return record

    @app.get("/captures", response_model=list[CaptureRecord])
    async def list_captures() -> list[CaptureRecord]:
        return list(captures)

    @app.delete("/captures")
    async def clear_captures() -> dict[str, int]:
        count = len(captures)
        captures.clear()
        return {"cleared": count}

    return app
