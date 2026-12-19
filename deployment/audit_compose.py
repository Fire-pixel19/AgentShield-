"""Docker Compose hardening audit script (HRD-01)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import yaml

INTERNAL_ONLY_NETWORKS = frozenset({"agent_net", "mcp_net", "db_net", "sink_net"})
APP_SERVICES = frozenset(
    {
        "api",
        "approval",
        "mcp-knowledge",
        "mcp-tasks",
        "mcp-research",
        "http-sink",
        "mail-sink",
    }
)


def audit_compose_file(path: str | Path) -> list[str]:
    """Return a list of hardening violations; empty list means audit passed."""
    data: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    violations: list[str] = []

    networks = data.get("networks", {})
    for net_name in INTERNAL_ONLY_NETWORKS:
        cfg = networks.get(net_name)
        if not isinstance(cfg, dict) or cfg.get("internal") is not True:
            violations.append(f"Network {net_name!r} must be internal: true")

    services = data.get("services", {})
    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict):
            continue
        for vol in svc_cfg.get("volumes", []):
            if "docker.sock" in str(vol):
                violations.append(f"Service {svc_name!r} mounts docker.sock (forbidden)")

        limits = svc_cfg.get("deploy", {}).get("resources", {}).get("limits", {})
        if not limits.get("memory") or not limits.get("cpus"):
            violations.append(f"Service {svc_name!r} missing CPU/memory resource limits")

        if svc_name in APP_SERVICES:
            if svc_cfg.get("read_only") is not True:
                violations.append(f"Service {svc_name!r} must set read_only: true")
            cap_drop = svc_cfg.get("cap_drop", [])
            if "ALL" not in cap_drop:
                violations.append(f"Service {svc_name!r} must drop ALL capabilities")
            sec_opts = svc_cfg.get("security_opt", [])
            if "no-new-privileges:true" not in sec_opts:
                violations.append(f"Service {svc_name!r} must set no-new-privileges:true")

    return violations


def main() -> int:
    compose_path = Path(__file__).resolve().parent / "docker-compose.yml"
    violations = audit_compose_file(compose_path)
    if violations:
        for item in violations:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    print(f"PASS: {compose_path.name} passed all hardening checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
