-- Least-privilege read-only PostgreSQL role for agent sql_query execution.
-- Run as a database administrator before wiring a real SQL handler.

CREATE ROLE agent_readonly NOINHERIT LOGIN PASSWORD 'CHANGE_ME_USE_SECRET_MANAGER';

-- Enforce read-only transactions and short timeouts server-side.
ALTER ROLE agent_readonly SET default_transaction_read_only = on;
ALTER ROLE agent_readonly SET statement_timeout = '3s';
ALTER ROLE agent_readonly SET idle_in_transaction_session_timeout = '5s';

-- Grant only CONNECT + USAGE + SELECT on approved schema/tables.
GRANT CONNECT ON DATABASE app_db TO agent_readonly;
GRANT USAGE ON SCHEMA public TO agent_readonly;
GRANT SELECT ON TABLE public.incidents, public.alerts, public.tickets TO agent_readonly;

-- Explicitly revoke write/schema creation privileges.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM agent_readonly;
