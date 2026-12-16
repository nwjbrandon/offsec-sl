-- WEB-200 Module 05 lab - MySQL seed schema
-- Runs automatically from /docker-entrypoint-initdb.d on first container start.
-- Creates the application database, a low-privilege app account, and seeded data
-- including a deliberately sensitive table with a planted flag row.

CREATE DATABASE IF NOT EXISTS webappdb CHARACTER SET utf8mb4;
USE webappdb;

CREATE TABLE customers (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  username      VARCHAR(50)  NOT NULL UNIQUE,
  email         VARCHAR(120) NOT NULL,
  password_hash VARCHAR(100) NOT NULL,
  created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE products (
  id    INT AUTO_INCREMENT PRIMARY KEY,
  name  VARCHAR(100)   NOT NULL,
  price DECIMAL(10,2)  NOT NULL
);

CREATE TABLE orders (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  customer_id INT NOT NULL,
  product_id  INT NOT NULL,
  quantity    INT NOT NULL DEFAULT 1,
  FOREIGN KEY (customer_id) REFERENCES customers(id),
  FOREIGN KEY (product_id)  REFERENCES products(id)
);

-- Deliberately sensitive table: the kind of thing an app account should NOT be able to read.
CREATE TABLE app_secrets (
  id           INT AUTO_INCREMENT PRIMARY KEY,
  label        VARCHAR(60) NOT NULL,
  secret_value VARCHAR(80) NOT NULL
);

INSERT INTO customers (username, email, password_hash) VALUES
  ('mdiaz',  'mdiaz@shop.lab',  '$2y$10$Jq0lab5mysqlHashExampleAAAAAAAAAAAAAAAAAAAAAAAAAAAA'),
  ('kpatel', 'kpatel@shop.lab', '$2y$10$Zx1lab5mysqlHashExampleBBBBBBBBBBBBBBBBBBBBBBBBBBBB'),
  ('ljohns', 'ljohns@shop.lab', '$2y$10$Vn2lab5mysqlHashExampleCCCCCCCCCCCCCCCCCCCCCCCCCCCC');

INSERT INTO products (name, price) VALUES
  ('Widget', 9.99), ('Gadget', 19.95), ('Sprocket', 4.50);

INSERT INTO orders (customer_id, product_id, quantity) VALUES
  (1, 1, 3), (1, 2, 1), (2, 3, 10);

INSERT INTO app_secrets (label, secret_value) VALUES
  ('module-05-flag', 'FLAG{mysql_information_schema_unlocked}'),
  ('api-signing-key', 'ls-mysql-demo-key-do-not-use');

-- Low-privilege application account: SELECT/INSERT/UPDATE on its own DB only, no admin.
CREATE USER IF NOT EXISTS 'webapp'@'%' IDENTIFIED BY 'WebApp!123';
GRANT SELECT, INSERT, UPDATE ON webappdb.* TO 'webapp'@'%';
FLUSH PRIVILEGES;
