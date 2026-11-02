#!/usr/bin/env bash
set -Eeuo pipefail

psql \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=ON_ERROR_STOP=1 \
  --set=app_password="$PESAGUARD_LOCAL_APP_PASSWORD" \
  --set=registry_password="$PESAGUARD_LOCAL_REGISTRY_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE pesaguard_app LOGIN PASSWORD %L', :'app_password') \gexec
SELECT format('CREATE ROLE pesaguard_registry LOGIN PASSWORD %L', :'registry_password') \gexec
CREATE ROLE pesaguard_api_key_lookup NOLOGIN;
SQL
