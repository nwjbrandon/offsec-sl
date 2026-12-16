-- WEB-200 Module 05 lab - PostgreSQL seed schema
-- Runs automatically from /docker-entrypoint-initdb.d on first container start,
-- in the POSTGRES_DB database (webappdb). Tables land in the default 'public' schema.

CREATE TABLE customers (
  id            SERIAL PRIMARY KEY,
  username      VARCHAR(50)  NOT NULL UNIQUE,
  email         VARCHAR(120) NOT NULL,
  password_hash VARCHAR(100) NOT NULL,
  created_at    TIMESTAMP    NOT NULL DEFAULT now()
);

CREATE TABLE products (
  id    SERIAL PRIMARY KEY,
  name  VARCHAR(100)  NOT NULL,
  price NUMERIC(10,2) NOT NULL
);

CREATE TABLE orders (
  id          SERIAL PRIMARY KEY,
  customer_id INT NOT NULL REFERENCES customers(id),
  product_id  INT NOT NULL REFERENCES products(id),
  quantity    INT NOT NULL DEFAULT 1
);

CREATE TABLE app_secrets (
  id           SERIAL PRIMARY KEY,
  label        VARCHAR(60) NOT NULL,
  secret_value VARCHAR(80) NOT NULL
);

INSERT INTO customers (username, email, password_hash) VALUES
  ('mdiaz',  'mdiaz@shop.lab',  '$2y$10$Jq0lab5pgsqlHashExampleAAAAAAAAAAAAAAAAAAAAAAAAAAAA'),
  ('kpatel', 'kpatel@shop.lab', '$2y$10$Zx1lab5pgsqlHashExampleBBBBBBBBBBBBBBBBBBBBBBBBBBBB'),
  ('ljohns', 'ljohns@shop.lab', '$2y$10$Vn2lab5pgsqlHashExampleCCCCCCCCCCCCCCCCCCCCCCCCCCCC');

INSERT INTO products (name, price) VALUES
  ('Widget', 9.99), ('Gadget', 19.95), ('Sprocket', 4.50);

INSERT INTO orders (customer_id, product_id, quantity) VALUES
  (1, 1, 3), (1, 2, 1), (2, 3, 10);

INSERT INTO app_secrets (label, secret_value) VALUES
  ('module-05-flag', 'FLAG{postgres_pg_catalog_unlocked}'),
  ('api-signing-key', 'ls-pgsql-demo-key-do-not-use');

-- Low-privilege application role: can read/write the app tables, not a superuser.
CREATE ROLE webapp WITH LOGIN PASSWORD 'WebApp!123';
GRANT CONNECT ON DATABASE webappdb TO webapp;
GRANT USAGE ON SCHEMA public TO webapp;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO webapp;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO webapp;
