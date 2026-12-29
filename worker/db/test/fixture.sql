\set ON_ERROR_STOP on
BEGIN;
CREATE ROLE buapedb_broker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
CREATE ROLE buapedb_ro NOLOGIN;
CREATE ROLE buapedb_rw NOLOGIN;
REVOKE CONNECT, TEMPORARY ON DATABASE buapedb_test FROM PUBLIC;
GRANT CONNECT ON DATABASE buapedb_test TO buapedb_ro, buapedb_rw, buapedb_broker;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA fixture;
CREATE TABLE fixture.entries (id integer PRIMARY KEY, label text NOT NULL);
INSERT INTO fixture.entries VALUES (1, 'b4 test database');
GRANT USAGE ON SCHEMA fixture TO buapedb_ro, buapedb_rw;
GRANT SELECT ON fixture.entries TO buapedb_ro;
GRANT SELECT, INSERT, UPDATE, DELETE ON fixture.entries TO buapedb_rw;
COMMIT;
