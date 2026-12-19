#!/bin/sh
# Initialize least-privilege schemas and roles for AgentShield (FND-04, ADR-007, ADR-008, ADR-012).
# Passwords come from environment variables; never hardcode credentials.
set -eu

psql -v ON_ERROR_STOP=1 \
    --username "$POSTGRES_USER" \
    --dbname "$POSTGRES_DB" \
    -v gw_pass="${GATEWAY_DB_PASSWORD:?GATEWAY_DB_PASSWORD is required}" \
    -v ap_pass="${APPROVAL_DB_PASSWORD:?APPROVAL_DB_PASSWORD is required}" \
    -v vt_pass="${VAULT_DB_PASSWORD:?VAULT_DB_PASSWORD is required}" \
    -v ro_pass="${READONLY_DB_PASSWORD:?READONLY_DB_PASSWORD is required}" <<'EOSQL'
CREATE SCHEMA IF NOT EXISTS security;
CREATE SCHEMA IF NOT EXISTS vault;
CREATE SCHEMA IF NOT EXISTS approval;
CREATE SCHEMA IF NOT EXISTS audit;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_gateway') THEN
        CREATE ROLE agentshield_gateway LOGIN PASSWORD :'gw_pass';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_approval') THEN
        CREATE ROLE agentshield_approval LOGIN PASSWORD :'ap_pass';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_vault') THEN
        CREATE ROLE agentshield_vault LOGIN PASSWORD :'vt_pass';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_readonly') THEN
        CREATE ROLE agentshield_readonly LOGIN PASSWORD :'ro_pass';
    END IF;
END
$$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA security, audit TO agentshield_gateway;
GRANT USAGE, CREATE ON SCHEMA approval TO agentshield_approval;
GRANT USAGE ON SCHEMA audit TO agentshield_approval;
GRANT USAGE, CREATE ON SCHEMA vault TO agentshield_vault;
GRANT USAGE ON SCHEMA security, audit TO agentshield_readonly;

-- Default privileges for tables created later by migrations run as POSTGRES_USER.
ALTER DEFAULT PRIVILEGES IN SCHEMA audit
    GRANT SELECT, INSERT ON TABLES TO agentshield_gateway;
ALTER DEFAULT PRIVILEGES IN SCHEMA security
    GRANT SELECT, INSERT ON TABLES TO agentshield_gateway;
ALTER DEFAULT PRIVILEGES IN SCHEMA audit
    GRANT SELECT ON TABLES TO agentshield_readonly;
ALTER DEFAULT PRIVILEGES IN SCHEMA security
    GRANT SELECT ON TABLES TO agentshield_readonly;
EOSQL
