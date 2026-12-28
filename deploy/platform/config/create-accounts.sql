-- Runs once, as the administrator, when the database server starts for the first time.

-- A failed statement would otherwise be written to the log together with its password.
SET log_min_error_statement = panic;

\getenv owner_password DATABASE_OWNER_PASSWORD
\getenv app_password DATABASE_APP_PASSWORD

-- CREATEDB lets the tests make a database of their own. It gives no rights on other databases.
CREATE ROLE knowledge_owner LOGIN CREATEDB PASSWORD :'owner_password';
CREATE ROLE knowledge_app LOGIN PASSWORD :'app_password';

-- Only an administrator may install pgvector. New databases are copies of template1, so every
-- database the owner creates has it.
\connect template1
CREATE EXTENSION vector;
REVOKE ALL ON DATABASE template1, postgres FROM PUBLIC;

\connect postgres
CREATE DATABASE knowledge OWNER knowledge_owner;
