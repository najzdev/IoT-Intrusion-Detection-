#!/bin/sh
# Read-only role used by Grafana (the dashboard can never modify data).
set -e
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname iot <<-SQL
  CREATE ROLE grafana_ro LOGIN PASSWORD '${GRAFANA_DB_PASSWORD:-grafana_ro}';
  GRANT CONNECT ON DATABASE iot TO grafana_ro;
  GRANT USAGE ON SCHEMA public TO grafana_ro;
  GRANT SELECT ON ALL TABLES IN SCHEMA public TO grafana_ro;
  ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO grafana_ro;
SQL
