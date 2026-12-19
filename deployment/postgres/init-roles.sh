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

-- psql substitutes :'var' only outside dollar-quoted blocks, so use \gexec.
SELECT format('CREATE ROLE agentshield_gateway LOGIN PASSWORD %L', :'gw_pass')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_gateway') \gexec

SELECT format('CREATE ROLE agentshield_approval LOGIN PASSWORD %L', :'ap_pass')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_approval') \gexec

SELECT format('CREATE ROLE agentshield_vault LOGIN PASSWORD %L', :'vt_pass')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_vault') \gexec

SELECT format('CREATE ROLE agentshield_readonly LOGIN PASSWORD %L', :'ro_pass')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentshield_readonly') \gexec

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA security, audit TO agentshield_gateway;
GRANT USAGE, CREATE ON SCHEMA approval TO agentshield_approval;
GRANT USAGE ON SCHEMA audit TO agentshield_approval;
GRANT USAGE, CREATE ON SCHEMA vault TO agentshield_vault;
GRANT USAGE ON SCHEMA security, audit TO agentshield_readonly;

ALTER DEFAULT PRIVILEGES IN SCHEMA audit
    GRANT SELECT, INSERT ON TABLES TO agentshield_gateway;
ALTER DEFAULT PRIVILEGES IN SCHEMA security
    GRANT SELECT, INSERT ON TABLES TO agentshield_gateway;
ALTER DEFAULT PRIVILEGES IN SCHEMA audit
    GRANT SELECT ON TABLES TO agentshield_readonly;
ALTER DEFAULT PRIVILEGES IN SCHEMA security
    GRANT SELECT ON TABLES TO agentshield_readonly;
EOSQL
