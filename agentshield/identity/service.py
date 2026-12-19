"""Identity service: scrypt passwords, JWT user auth, hashed agent tokens (ID-01)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, cast
from uuid import uuid4

import jwt
from sqlalchemy import select, update
from sqlalchemy.engine import Engine

from agentshield.core.hashing import sha256_text
from agentshield.identity.models import (
    AgentPrincipal,
    Role,
    UserPrincipal,
    agent_sessions_table,
    agents_table,
    users_table,
)


class AuthenticationError(PermissionError):
    """Raised when credentials, JWTs, or agent service tokens fail verification."""


def hash_password(password: str, *, salt: str | None = None) -> str:
    """Hash a user password using stdlib scrypt with a random salt."""
    if not password:
        raise ValueError("password must not be empty")
    actual_salt = salt or secrets.token_hex(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=actual_salt.encode("utf-8"),
        n=2**14,
        r=8,
        p=1,
    ).hex()
    return f"scrypt${actual_salt}${derived}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt":
        return False
    _, salt, expected_hex = parts
    candidate = hash_password(password, salt=salt).split("$")[2]
    return hmac.compare_digest(candidate, expected_hex)


def hash_service_token(raw_token: str) -> str:
    """Store only SHA-256 hashes of high-entropy agent service tokens."""
    return sha256_text(raw_token)


class IdentityService:
    """Manages users, agents, sessions, JWT issuance/verification, and token checks."""

    def __init__(
        self,
        engine: Engine,
        *,
        jwt_secret: str,
        jwt_algorithm: str = "HS256",
        jwt_ttl_minutes: int = 60,
    ) -> None:
        if len(jwt_secret) < 16:
            raise ValueError("jwt_secret must be at least 16 characters")
        self._engine = engine
        self._jwt_secret = jwt_secret
        self._jwt_algorithm = jwt_algorithm
        self._jwt_ttl_minutes = jwt_ttl_minutes

    def _connect(self) -> Any:
        conn = self._engine.connect()
        if self._engine.dialect.name == "sqlite":
            return conn.execution_options(schema_translate_map={"security": None})
        return conn

    def create_user(
        self,
        *,
        username: str,
        password: str,
        role: Role,
        user_id: str | None = None,
    ) -> UserPrincipal:
        uid = user_id or str(uuid4())
        now = datetime.now(tz=UTC)
        with self._connect() as conn, conn.begin():
            conn.execute(
                users_table.insert().values(
                    user_id=uid,
                    username=username,
                    password_hash=hash_password(password),
                    role=role.value,
                    active=True,
                    created_at=now,
                )
            )
        return UserPrincipal(user_id=uid, username=username, role=role, active=True)

    def authenticate_user(self, username: str, password: str) -> UserPrincipal:
        with self._connect() as conn:
            row = (
                conn.execute(select(users_table).where(users_table.c.username == username))
                .mappings()
                .first()
            )
        if row is None or not row["active"]:
            raise AuthenticationError("Invalid username or password")
        if not verify_password(password, str(row["password_hash"])):
            raise AuthenticationError("Invalid username or password")
        return UserPrincipal(
            user_id=str(row["user_id"]),
            username=str(row["username"]),
            role=Role(str(row["role"])),
            active=bool(row["active"]),
        )

    def issue_user_jwt(self, user: UserPrincipal) -> str:
        now = datetime.now(tz=UTC)
        payload = {
            "sub": user.user_id,
            "username": user.username,
            "role": user.role.value,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=self._jwt_ttl_minutes)).timestamp()),
        }
        return jwt.encode(payload, self._jwt_secret, algorithm=self._jwt_algorithm)

    def verify_user_jwt(self, token: str) -> UserPrincipal:
        try:
            decoded = jwt.decode(
                token,
                self._jwt_secret,
                algorithms=[self._jwt_algorithm],
            )
        except jwt.PyJWTError as exc:
            raise AuthenticationError(f"Invalid or expired JWT: {exc}") from exc

        user_id = decoded.get("sub")
        role_raw = decoded.get("role")
        username = decoded.get("username")
        if not isinstance(user_id, str) or not isinstance(username, str):
            raise AuthenticationError("JWT missing required subject claims")
        try:
            role = Role(str(role_raw))
        except ValueError as exc:
            raise AuthenticationError("JWT contains invalid role claim") from exc

        with self._connect() as conn:
            row = (
                conn.execute(select(users_table).where(users_table.c.user_id == user_id))
                .mappings()
                .first()
            )
        if row is None or not row["active"]:
            raise AuthenticationError("User not found or disabled")
        return UserPrincipal(user_id=user_id, username=username, role=role, active=True)

    def register_agent(
        self,
        *,
        agent_id: str,
        display_name: str,
        raw_token: str | None = None,
    ) -> tuple[AgentPrincipal, str]:
        """Register an agent and return (principal, raw_token_once). Only hash is stored."""
        token = raw_token or f"ags_{secrets.token_urlsafe(32)}"
        now = datetime.now(tz=UTC)
        with self._connect() as conn, conn.begin():
            conn.execute(
                agents_table.insert().values(
                    agent_id=agent_id,
                    display_name=display_name,
                    token_hash=hash_service_token(token),
                    status="active",
                    created_at=now,
                    updated_at=now,
                )
            )
        principal = AgentPrincipal(agent_id=agent_id, display_name=display_name, status="active")
        return principal, token

    def authenticate_agent(self, raw_token: str) -> AgentPrincipal:
        if not raw_token:
            raise AuthenticationError("Missing agent service token")
        token_hash = hash_service_token(raw_token)
        with self._connect() as conn:
            row = (
                conn.execute(select(agents_table).where(agents_table.c.token_hash == token_hash))
                .mappings()
                .first()
            )
        if row is None:
            raise AuthenticationError("Unregistered agent service token")
        if row["status"] != "active":
            raise AuthenticationError(f"Agent {row['agent_id']} is disabled")
        return AgentPrincipal(
            agent_id=str(row["agent_id"]),
            display_name=str(row["display_name"]),
            status=cast(Literal["active", "disabled"], row["status"]),
        )

    def set_agent_status(self, agent_id: str, status: Literal["active", "disabled"]) -> None:
        with self._connect() as conn, conn.begin():
            result = conn.execute(
                update(agents_table)
                .where(agents_table.c.agent_id == agent_id)
                .values(status=status, updated_at=datetime.now(tz=UTC))
            )
            if result.rowcount == 0:
                raise AuthenticationError(f"Unknown agent_id: {agent_id!r}")

    def rotate_agent_token(self, agent_id: str) -> str:
        new_token = f"ags_{secrets.token_urlsafe(32)}"
        with self._connect() as conn, conn.begin():
            result = conn.execute(
                update(agents_table)
                .where(agents_table.c.agent_id == agent_id)
                .values(token_hash=hash_service_token(new_token), updated_at=datetime.now(tz=UTC))
            )
            if result.rowcount == 0:
                raise AuthenticationError(f"Unknown agent_id: {agent_id!r}")
        return new_token

    def create_session(
        self,
        *,
        agent_id: str,
        user_id: str,
        ttl_minutes: int = 120,
        session_id: str | None = None,
    ) -> str:
        sid = session_id or str(uuid4())
        now = datetime.now(tz=UTC)
        with self._connect() as conn, conn.begin():
            conn.execute(
                agent_sessions_table.insert().values(
                    session_id=sid,
                    agent_id=agent_id,
                    user_id=user_id,
                    status="active",
                    created_at=now,
                    expires_at=now + timedelta(minutes=ttl_minutes),
                )
            )
        return sid
