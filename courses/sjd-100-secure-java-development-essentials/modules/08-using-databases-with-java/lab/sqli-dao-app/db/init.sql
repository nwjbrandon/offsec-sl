-- SJD-100 Module 08 lab schema and seed data.
-- Everything here is BENIGN and LOCAL. The "secret" is a harmless canary string
-- you place yourself so you can prove an injection reached data it should not.
--
-- NOTE ON PASSWORDS: the users.password column stores plaintext ONLY to keep the
-- SQL-injection demonstration small and focused. Real applications never store
-- plaintext passwords -- they store a salted hash (bcrypt/argon2). Password
-- storage is out of scope for this module; do not copy this table into real code.

CREATE TABLE users (
    id        SERIAL PRIMARY KEY,
    username  TEXT NOT NULL UNIQUE,
    password  TEXT NOT NULL,
    role      TEXT NOT NULL
);

CREATE TABLE products (
    id           SERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    price_cents  INTEGER NOT NULL
);

-- A table the product search has NO business reading. The UNION-injection
-- exercise tries to pull this marker out through the product search endpoint.
CREATE TABLE secret_notes (
    id     SERIAL PRIMARY KEY,
    label  TEXT NOT NULL,
    body   TEXT NOT NULL
);

INSERT INTO users (username, password, role) VALUES
    ('alice', 'alice-pw',        'user'),
    ('admin', 'S3cure-Admin-Pw', 'admin');

INSERT INTO products (name, price_cents) VALUES
    ('Blue Widget',     999),
    ('Red Widget',      1299),
    ('Green Gadget',    2499),
    ('O''Brien Special', 500);   -- a legitimate name with an apostrophe (see Exercise 2)

INSERT INTO secret_notes (label, body) VALUES
    ('canary', 'LAB-MARKER-7F3A2B9E');

-- Least-privilege application role. The app connects as app_user, NOT as the
-- postgres superuser. It can read the tables it needs and nothing else: no
-- INSERT/UPDATE/DELETE, no DDL, no ownership. This is defence in depth -- even a
-- successful injection cannot DROP a table or write rows as this role.
-- Exercise 4 tightens it further by revoking SELECT on secret_notes.
CREATE ROLE app_user LOGIN PASSWORD 'app_pw';
GRANT CONNECT ON DATABASE labdb TO app_user;
GRANT USAGE ON SCHEMA public TO app_user;
GRANT SELECT ON users, products, secret_notes TO app_user;
