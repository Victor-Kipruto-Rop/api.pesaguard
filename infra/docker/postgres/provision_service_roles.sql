\getenv api_db PESAGUARD_API_DB
\getenv api_role PESAGUARD_API_DB_USER
\getenv api_password PESAGUARD_API_DB_PASSWORD
\getenv status_db PESAGUARD_STATUS_DB
\getenv status_role PESAGUARD_STATUS_DB_USER
\getenv status_password PESAGUARD_STATUS_DB_PASSWORD
\getenv metrics_role PESAGUARD_METRICS_DB_USER
\getenv metrics_password PESAGUARD_METRICS_DB_PASSWORD
\getenv admin_role PGUSER

SELECT
    :'api_db' <> :'status_db'
    AND :'api_db' NOT IN ('postgres', 'template0', 'template1')
    AND :'status_db' NOT IN ('postgres', 'template0', 'template1')
    AND :'api_role' <> :'status_role'
    AND :'api_role' <> :'admin_role'
    AND :'status_role' <> :'admin_role'
    AND :'metrics_role' <> :'api_role'
    AND :'metrics_role' <> :'status_role'
    AND :'metrics_role' <> :'admin_role'
    AS service_identities_valid
\gset
\if :service_identities_valid
\else
\echo 'Database service roles and databases must be distinct and non-system.'
\quit 1
\endif

SELECT format(
    'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
    :'api_role',
    :'api_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'api_role')
\gexec
SELECT format(
    'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
    :'api_role',
    :'api_password'
)
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'api_role')
\gexec

SELECT format('CREATE DATABASE %I OWNER %I', :'api_db', :'api_role')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'api_db')
\gexec
SELECT format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', :'api_db')
\gexec
SELECT format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO %I', :'api_db', :'api_role')
\gexec

\connect :api_db
GRANT USAGE ON SCHEMA public TO :"api_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :"api_role";
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO :"api_role";
SELECT format(
    'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I',
    :'admin_role',
    :'api_role'
)
\gexec
SELECT format(
    'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO %I',
    :'admin_role',
    :'api_role'
)
\gexec

SELECT format(
    'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
    :'metrics_role',
    :'metrics_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'metrics_role')
\gexec
SELECT format(
    'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
    :'metrics_role',
    :'metrics_password'
)
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'metrics_role')
\gexec
GRANT pg_monitor TO :"metrics_role";
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'api_db', :'metrics_role')
\gexec

\connect postgres
SELECT format(
    'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
    :'status_role',
    :'status_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'status_role')
\gexec
SELECT format(
    'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
    :'status_role',
    :'status_password'
)
WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'status_role')
\gexec

SELECT format('CREATE DATABASE %I OWNER %I', :'status_db', :'status_role')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'status_db')
\gexec
SELECT format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', :'status_db')
\gexec
SELECT format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO %I', :'status_db', :'status_role')
\gexec

\connect :status_db
GRANT USAGE, CREATE ON SCHEMA public TO :"status_role";
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO :"status_role";
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO :"status_role";
SELECT format(
    'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT ALL ON TABLES TO %I',
    :'status_role',
    :'status_role'
)
\gexec
SELECT format(
    'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO %I',
    :'status_role',
    :'status_role'
)
\gexec
