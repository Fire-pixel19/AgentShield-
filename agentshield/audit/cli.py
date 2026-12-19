"""CLI for verifying append-only audit hash chains across one or all sessions (AUD-02)."""

from __future__ import annotations

import argparse
import os
import sys

from sqlalchemy import create_engine, select

from agentshield.audit.store import AuditStore, audit_events_table


def verify_all_sessions(store: AuditStore, session_id: str | None = None) -> tuple[bool, list[str]]:
    """Verify one session or every distinct session present in audit_events."""
    messages: list[str] = []
    if session_id is not None:
        session_ids = [session_id]
    else:
        with store._connect() as conn:
            rows = conn.execute(
                select(audit_events_table.c.session_id)
                .distinct()
                .order_by(audit_events_table.c.session_id.asc())
            ).all()
            session_ids = [str(row.session_id) for row in rows]

    if not session_ids:
        return True, ["OK: no audit sessions found"]

    all_ok = True
    for sid in session_ids:
        ok, err = store.verify_session_chain(sid)
        if ok:
            messages.append(f"OK session={sid}")
        else:
            all_ok = False
            messages.append(f"FAIL session={sid}: {err}")
    return all_ok, messages


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify AgentShield audit hash chains.")
    parser.add_argument(
        "--db-url",
        default=os.environ.get("DATABASE_URL"),
        help="SQLAlchemy database URL (defaults to DATABASE_URL env var)",
    )
    parser.add_argument("--session-id", default=None, help="Verify a single session ID")
    args = parser.parse_args(argv)

    if not args.db_url:
        print("FAIL: --db-url or DATABASE_URL is required", file=sys.stderr)
        return 2

    engine = create_engine(args.db_url)
    store = AuditStore(engine)
    ok, messages = verify_all_sessions(store, session_id=args.session_id)
    for line in messages:
        print(line)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
