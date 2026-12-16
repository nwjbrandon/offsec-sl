-- WEB-200 Module 05 lab - SQLite seed schema
-- Build the single-file database with:  sqlite3 webapp.db < schema.sql
-- (SQLite has no server, no port and no user accounts - the file IS the database.)

CREATE TABLE customers (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE,
  email         TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE products (
  id    INTEGER PRIMARY KEY AUTOINCREMENT,
  name  TEXT NOT NULL,
  price REAL NOT NULL
);

CREATE TABLE orders (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  customer_id INTEGER NOT NULL REFERENCES customers(id),
  product_id  INTEGER NOT NULL REFERENCES products(id),
  quantity    INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE app_secrets (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  label        TEXT NOT NULL,
  secret_value TEXT NOT NULL
);

INSERT INTO customers (username, email, password_hash) VALUES
  ('mdiaz',  'mdiaz@shop.lab',  '$2y$10$Jq0lab5sqliteHashExampleAAAAAAAAAAAAAAAAAAAAAAAAAAAA'),
  ('kpatel', 'kpatel@shop.lab', '$2y$10$Zx1lab5sqliteHashExampleBBBBBBBBBBBBBBBBBBBBBBBBBBBB'),
  ('ljohns', 'ljohns@shop.lab', '$2y$10$Vn2lab5sqliteHashExampleCCCCCCCCCCCCCCCCCCCCCCCCCCCC');

INSERT INTO products (name, price) VALUES
  ('Widget', 9.99), ('Gadget', 19.95), ('Sprocket', 4.50);

INSERT INTO orders (customer_id, product_id, quantity) VALUES
  (1, 1, 3), (1, 2, 1), (2, 3, 10);

INSERT INTO app_secrets (label, secret_value) VALUES
  ('module-05-flag',  'FLAG{sqlite_master_unlocked}'),
  ('api-signing-key', 'ls-sqlite-demo-key-do-not-use');
