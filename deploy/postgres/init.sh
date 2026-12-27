#!/bin/bash
set -e

# Владельцы баз: через них работают миграции DDL
# Роли приложений: только SELECT/INSERT/UPDATE/DELETE без создания таблиц
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<-EOSQL
    CREATE ROLE gateway LOGIN PASSWORD '${GATEWAY_DB_PASSWORD}';
    CREATE DATABASE gateway OWNER gateway;
    CREATE ROLE gateway_app LOGIN PASSWORD '${GATEWAY_APP_DB_PASSWORD}';

    CREATE ROLE tokensvc LOGIN PASSWORD '${TOKENSVC_DB_PASSWORD}';
    CREATE DATABASE tokensvc OWNER tokensvc;
    CREATE ROLE tokensvc_app LOGIN PASSWORD '${TOKENSVC_APP_DB_PASSWORD}';
EOSQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname gateway <<-EOSQL
    GRANT USAGE ON SCHEMA public TO gateway_app;
    -- таблицы, которые миграции создадут позже от имени gateway, сразу получают права приложения
    ALTER DEFAULT PRIVILEGES FOR ROLE gateway IN SCHEMA public
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO gateway_app;
    ALTER DEFAULT PRIVILEGES FOR ROLE gateway IN SCHEMA public
        GRANT USAGE, SELECT ON SEQUENCES TO gateway_app;
EOSQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname tokensvc <<-EOSQL
    GRANT USAGE ON SCHEMA public TO tokensvc_app;
    ALTER DEFAULT PRIVILEGES FOR ROLE tokensvc IN SCHEMA public
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO tokensvc_app;
    ALTER DEFAULT PRIVILEGES FOR ROLE tokensvc IN SCHEMA public
        GRANT USAGE, SELECT ON SEQUENCES TO tokensvc_app;
EOSQL