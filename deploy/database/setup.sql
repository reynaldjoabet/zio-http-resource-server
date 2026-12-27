-- Makes the database and its two users. Once, by an administrator, who is asked for the two new passwords:
--
--   psql -h db.internal.example.com -U postgres -f deploy/database/setup.sql
\set ON_ERROR_STOP on

-- Owns the tables and runs the migrations
CREATE ROLE resource_server_owner LOGIN;
\password resource_server_owner

-- The API. Owns nothing, and gets its rights on the table from deploy/migrations/afterMigrate.sql. The limit leaves
-- room for 6 Pods with DATABASE_POOL_SIZE=8, so raise it with them
CREATE ROLE resource_server LOGIN CONNECTION LIMIT 48;
\password resource_server

CREATE DATABASE resource_server OWNER resource_server_owner;
REVOKE ALL ON DATABASE resource_server FROM PUBLIC;
GRANT CONNECT ON DATABASE resource_server TO resource_server;

\connect resource_server
ALTER SCHEMA public OWNER TO resource_server_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO resource_server;
