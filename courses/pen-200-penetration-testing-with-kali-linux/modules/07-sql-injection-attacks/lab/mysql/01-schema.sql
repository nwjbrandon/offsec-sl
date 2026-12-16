-- PEN-200 Module 07 - SQL Injection Attacks lab
-- MySQL schema for the custom "Acme Store" target.
--
-- This database is DELIBERATELY set up for exploitation:
--   * the web app concatenates user input straight into queries (see ./web/src),
--   * the application database user 'webuser' is granted the global FILE
--     privilege (needed for LOAD_FILE / INTO OUTFILE),
--   * the server runs with secure_file_priv emptied (see docker-compose.yml).
-- None of this is how a real deployment should look; the content.md mitigation
-- section explains exactly what to change.

CREATE DATABASE IF NOT EXISTS acmestore CHARACTER SET utf8mb4;
USE acmestore;

-- --- Application tables --------------------------------------------------

CREATE TABLE users (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  username      VARCHAR(64)  NOT NULL,
  password_hash CHAR(32)     NOT NULL,   -- unsalted MD5 (bad on purpose)
  role          VARCHAR(16)  NOT NULL DEFAULT 'customer'
);

-- admin password is 'Autumn2024!'  -> md5 = 2d65c509dae7eac873ad1449afb5b1c6
-- (This hash is the value you exfiltrate char-by-char in the blind exercise.)
INSERT INTO users (username, password_hash, role) VALUES
  ('admin', '2d65c509dae7eac873ad1449afb5b1c6', 'admin'),
  ('jsmith', '4ca7c5c27c2314eecc71f67501abb724', 'customer'),   -- 'letmein123'
  ('agarcia','5f4dcc3b5aa765d61d8327deb882cf99', 'customer');   -- 'password'

CREATE TABLE products (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  name        VARCHAR(128) NOT NULL,
  description TEXT,
  price       DECIMAL(8,2) NOT NULL
);

INSERT INTO products (name, description, price) VALUES
  ('Widget A',  'The original all-purpose widget.',      9.99),
  ('Widget Pro','Industrial-grade widget, 10x torque.', 49.99),
  ('Gadget X',  'Limited-run gadget with telemetry.',   129.00),
  ('Sprocket',  'Replacement sprocket, pack of 12.',      4.50);

-- A table the normal UI never shows. The UNION exercise reads a value here.
CREATE TABLE secrets (
  id    INT AUTO_INCREMENT PRIMARY KEY,
  name  VARCHAR(64) NOT NULL,
  value VARCHAR(128) NOT NULL
);

INSERT INTO secrets (name, value) VALUES
  ('union_flag',  'FLAG-UNION-3b8d16f0'),
  ('note',        'rotate the API keys quarterly');

-- A row the admin dashboard prints only after a successful login/bypass.
CREATE TABLE dashboard (
  id    INT AUTO_INCREMENT PRIMARY KEY,
  owner VARCHAR(16) NOT NULL,
  flag  VARCHAR(128) NOT NULL
);

INSERT INTO dashboard (owner, flag) VALUES
  ('admin', 'FLAG-AUTHBYPASS-9f2c4a7e');

-- --- The application database user ---------------------------------------
-- Least privilege is the lesson, so we break it: webuser can SELECT the app
-- data AND holds the global FILE privilege. Real apps should never do this.

CREATE USER IF NOT EXISTS 'webuser'@'%' IDENTIFIED BY 'webpass';
GRANT SELECT ON acmestore.* TO 'webuser'@'%';
GRANT FILE ON *.* TO 'webuser'@'%';
FLUSH PRIVILEGES;
