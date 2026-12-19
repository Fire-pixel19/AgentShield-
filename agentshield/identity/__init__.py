"""Identity, JWT user auth, hashed agent service tokens, and roles (ID-01, ADR-009)."""

from agentshield.identity.models import (
    AgentPrincipal,
    AuthContext,
    Role,
    UserPrincipal,
    agent_sessions_table,
    agents_table,
    users_table,
)
from agentshield.identity.service import (
    AuthenticationError,
    IdentityService,
    hash_password,
    hash_service_token,
    verify_password,
)

__all__ = [
    "AgentPrincipal",
    "AuthContext",
    "AuthenticationError",
    "IdentityService",
    "Role",
    "UserPrincipal",
    "agent_sessions_table",
    "agents_table",
    "hash_password",
    "hash_service_token",
    "users_table",
    "verify_password",
]
