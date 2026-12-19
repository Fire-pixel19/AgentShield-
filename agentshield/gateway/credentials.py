"""Gateway-only per-server credential store and agent-token scrubbing (MCP-02)."""

from __future__ import annotations

import os
from collections.abc import Mapping

_STRIPPED_AGENT_HEADERS = frozenset(
    {
        "authorization",
        "x-agent-token",
        "x-user-token",
        "cookie",
        "proxy-authorization",
    }
)


class CredentialStore:
    """Resolves per-server downstream credentials inside the gateway only.

    Downstream secrets are never returned to the agent or logged.
    """

    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        self._env = env if env is not None else os.environ

    def build_downstream_headers(
        self,
        *,
        credential_ref: str | None,
        inbound_headers: Mapping[str, str] | None = None,
    ) -> dict[str, str]:
        """Scrub agent/user auth headers and attach only the server's gateway credential."""
        sanitized: dict[str, str] = {}
        if inbound_headers:
            for key, value in inbound_headers.items():
                if key.lower() not in _STRIPPED_AGENT_HEADERS:
                    sanitized[key] = value

        if credential_ref:
            secret = self._env.get(credential_ref)
            if not secret:
                raise KeyError(f"Configured credential_ref {credential_ref!r} is missing from env")
            sanitized["Authorization"] = f"Bearer {secret}"

        return sanitized
