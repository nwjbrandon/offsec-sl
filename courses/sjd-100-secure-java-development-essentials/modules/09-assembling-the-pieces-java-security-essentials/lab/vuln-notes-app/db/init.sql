-- SJD-100 Module 09 capstone seed. Runs once on first `docker compose up`.
-- Benign data only. The single "sensitive" value is a harmless canary string
-- you planted yourself (LAB-MARKER-...), used to prove a leak against YOUR app.

-- Least-privilege application role (Module 06 / Module 08 defense in depth):
-- the app connects as notes_app, which can only read/write the app tables.
CREATE ROLE notes_app LOGIN PASSWORD 'labpassword';

CREATE TABLE users (
    id       SERIAL PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    -- NOTE: plaintext passwords here only to keep the capstone small and focused
    -- on the seven target flaws. Password hashing (BCrypt/Argon2) is its own topic
    -- and is called out as out-of-scope in content.md.
    password TEXT NOT NULL,
    role     TEXT NOT NULL DEFAULT 'user'
);

CREATE TABLE notes (
    id       SERIAL PRIMARY KEY,
    owner    TEXT NOT NULL,
    title    TEXT NOT NULL,
    body     TEXT NOT NULL
);

-- A table the notes feature has no business reading: used only to prove, benignly,
-- that a SQL-injection UNION can reach data outside the current user's scope.
CREATE TABLE secret_notes (
    id   SERIAL PRIMARY KEY,
    body TEXT NOT NULL
);

INSERT INTO users (username, password, role) VALUES
    ('alice', 'alice-password', 'user'),
    ('admin', 'admin-password', 'admin');

INSERT INTO notes (owner, title, body) VALUES
    ('alice', 'Groceries',  'milk, eggs, bread'),
    ('alice', 'Reminder',   'call the dentist'),
    ('admin', 'Ops',        'rotate the lab DB password monthly');

INSERT INTO secret_notes (body) VALUES
    ('LAB-MARKER-5C1D9A2E');

-- Grant only what the app needs. No DROP/ALTER; no access to secret_notes.
GRANT SELECT, INSERT ON users, notes TO notes_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO notes_app;
-- (notes_app is intentionally NOT granted SELECT on secret_notes.)
