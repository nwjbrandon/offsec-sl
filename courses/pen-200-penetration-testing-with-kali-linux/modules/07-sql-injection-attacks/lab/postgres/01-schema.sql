-- PEN-200 Module 07 - SQL Injection Attacks lab
-- PostgreSQL schema for the "Acme regional reports" endpoint (report.php).
--
-- This backend exists so you can feel the DIFFERENCES between MySQL and
-- PostgreSQL first-hand: string concatenation with ||, type casts with ::text,
-- the information_schema layout, version() vs @@version, string_agg() vs
-- group_concat(), and pg_sleep() vs SLEEP() for time-based tests.

CREATE TABLE regions (
  id      SERIAL PRIMARY KEY,
  region  VARCHAR(64) NOT NULL,
  manager VARCHAR(64) NOT NULL
);

INSERT INTO regions (region, manager) VALUES
  ('EMEA',    'K. Novak'),
  ('APAC',    'R. Tan'),
  ('AMER',    'L. Diaz');

-- The report UI never lists this table; the PostgreSQL UNION exercise reads it.
CREATE TABLE report_secrets (
  id    SERIAL PRIMARY KEY,
  label VARCHAR(64) NOT NULL,
  token VARCHAR(128) NOT NULL
);

INSERT INTO report_secrets (label, token) VALUES
  ('pg_flag', 'FLAG-PGSQL-7e21c6b8'),
  ('memo',    'migrate reporting to read replica');

-- reportuser (created by the image from POSTGRES_USER) owns these tables and
-- is the role the app connects as. It is a plain owner role - no superuser -
-- which is why the Postgres endpoint is used for in-band extraction only.
