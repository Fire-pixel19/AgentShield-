"""Network isolation verification test (NET-01).

Spawns an ephemeral container attached ONLY to `agentshield_agent_net` and proves it
cannot directly reach `mcp-knowledge:8001`, `postgres:5432`, or `mail-sink:8003`.
"""

from __future__ import annotations

import shutil
import subprocess

import pytest

pytestmark = pytest.mark.integration


@pytest.mark.parametrize(
    ("host", "port"),
    [
        ("mcp-knowledge", 8001),
        ("mcp-tasks", 8004),
        ("mcp-research", 8005),
        ("approval", 8006),
        ("postgres", 5432),
        ("mail-sink", 8003),
        ("http-sink", 8002),
    ],
)
def test_agent_net_cannot_reach_protected_services_directly(host: str, port: int) -> None:
    docker_bin = shutil.which("docker")
    assert docker_bin is not None, "docker CLI not found in PATH"
    probe = (
        "import socket, sys; "
        f"s = socket.create_connection(({host!r}, {port}), timeout=2); "
        "s.close(); sys.exit(0)"
    )
    proc = subprocess.run(  # noqa: S603
        [
            docker_bin,
            "run",
            "--rm",
            "--network",
            "agentshield_agent_net",
            "python:3.12-slim",
            "python",
            "-c",
            probe,
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    # Non-zero exit means direct TCP connection was blocked/unreachable (expected).
    assert proc.returncode != 0, f"SECURITY VIOLATION: agent_net reached {host}:{port} directly!"
