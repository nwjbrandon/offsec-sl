-- PostgreSQL seed for the WEB-200 Module 06 SQLi lab.
-- Runs via docker-entrypoint-initdb.d as the POSTGRES_USER (webapp),
-- which the official image creates as a SUPERUSER -- a realistic and
-- dangerous misconfiguration we exploit in the file-read exercise.

CREATE TABLE products (
    id          SERIAL PRIMARY KEY,
    name        VARCHAR(100) NOT NULL,
    description VARCHAR(255) NOT NULL,
    price       NUMERIC(8,2) NOT NULL
);

INSERT INTO products (name, description, price) VALUES
    ('Laptop 14"',      'Lightweight travel laptop',       899.00),
    ('Laptop 16"',      'Desktop-replacement laptop',     1399.00),
    ('USB-C Charger',   '65W GaN charger',                  39.99),
    ('Wireless Mouse',  'Silent ergonomic mouse',           24.50),
    ('Mechanical Keyboard', 'Tactile brown switches',        89.00),
    ('Webcam 1080p',    'Clip-on HD webcam',                45.00);

CREATE TABLE users (
    id       SERIAL PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    password CHAR(32) NOT NULL,          -- md5(plaintext)
    role     VARCHAR(20) NOT NULL,
    secret   VARCHAR(100) NOT NULL
);

INSERT INTO users (username, password, role, secret) VALUES
    ('admin',      MD5('P@ssw0rd-admin!'), 'admin', 'WEB200{blind_bool_c3d4}'),
    ('jdoe',       MD5('summer2024'),      'user',  'nothing-interesting-here'),
    ('svc_report', MD5('r3p0rt-svc'),      'user',  'nothing-interesting-here');

CREATE TABLE flags (
    id    SERIAL PRIMARY KEY,
    label VARCHAR(50) NOT NULL,
    value VARCHAR(100) NOT NULL
);

INSERT INTO flags (label, value) VALUES
    ('union-target', 'WEB200{union_based_1a2b}');
