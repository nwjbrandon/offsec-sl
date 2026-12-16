-- WEB-200 Module 05 lab - Microsoft SQL Server seed schema
-- The official MSSQL image does NOT auto-run init scripts, so the mssql-init
-- helper container runs this with sqlcmd once the server is healthy.

IF DB_ID('webappdb') IS NULL
    CREATE DATABASE webappdb;
GO

USE webappdb;
GO

IF OBJECT_ID('dbo.app_secrets') IS NOT NULL DROP TABLE dbo.app_secrets;
IF OBJECT_ID('dbo.orders')      IS NOT NULL DROP TABLE dbo.orders;
IF OBJECT_ID('dbo.products')    IS NOT NULL DROP TABLE dbo.products;
IF OBJECT_ID('dbo.customers')   IS NOT NULL DROP TABLE dbo.customers;
GO

CREATE TABLE dbo.customers (
  id            INT IDENTITY(1,1) PRIMARY KEY,
  username      VARCHAR(50)  NOT NULL UNIQUE,
  email         VARCHAR(120) NOT NULL,
  password_hash VARCHAR(100) NOT NULL,
  created_at    DATETIME2    NOT NULL DEFAULT SYSUTCDATETIME()
);

CREATE TABLE dbo.products (
  id    INT IDENTITY(1,1) PRIMARY KEY,
  name  VARCHAR(100)  NOT NULL,
  price DECIMAL(10,2) NOT NULL
);

CREATE TABLE dbo.orders (
  id          INT IDENTITY(1,1) PRIMARY KEY,
  customer_id INT NOT NULL REFERENCES dbo.customers(id),
  product_id  INT NOT NULL REFERENCES dbo.products(id),
  quantity    INT NOT NULL DEFAULT 1
);

CREATE TABLE dbo.app_secrets (
  id           INT IDENTITY(1,1) PRIMARY KEY,
  label        VARCHAR(60) NOT NULL,
  secret_value VARCHAR(80) NOT NULL
);
GO

INSERT INTO dbo.customers (username, email, password_hash) VALUES
  ('mdiaz',  'mdiaz@shop.lab',  '$2y$10$Jq0lab5mssqlHashExampleAAAAAAAAAAAAAAAAAAAAAAAAAAAA'),
  ('kpatel', 'kpatel@shop.lab', '$2y$10$Zx1lab5mssqlHashExampleBBBBBBBBBBBBBBBBBBBBBBBBBBBB'),
  ('ljohns', 'ljohns@shop.lab', '$2y$10$Vn2lab5mssqlHashExampleCCCCCCCCCCCCCCCCCCCCCCCCCCCC');

INSERT INTO dbo.products (name, price) VALUES
  ('Widget', 9.99), ('Gadget', 19.95), ('Sprocket', 4.50);

INSERT INTO dbo.orders (customer_id, product_id, quantity) VALUES
  (1, 1, 3), (1, 2, 1), (2, 3, 10);

INSERT INTO dbo.app_secrets (label, secret_value) VALUES
  ('module-05-flag',  'FLAG{mssql_sys_objects_unlocked}'),
  ('api-signing-key', 'ls-mssql-demo-key-do-not-use');
GO

-- Low-privilege application login/user, no sysadmin membership.
IF SUSER_ID('webapp') IS NULL
    CREATE LOGIN webapp WITH PASSWORD = 'WebApp!123', CHECK_POLICY = OFF;
GO
USE webappdb;
IF USER_ID('webapp') IS NULL
    CREATE USER webapp FOR LOGIN webapp;
GRANT SELECT, INSERT, UPDATE ON SCHEMA::dbo TO webapp;
GO
