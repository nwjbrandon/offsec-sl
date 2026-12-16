-- init-primary.sql : build the FOOTHOLD instance (sql-primary) with three planted misconfigurations.
-- Applied as sa. Everything here is a deliberate, common real-world mistake for you to FIND and exploit.
--   1. app_user     : low-priv SQL login, but db_owner of a TRUSTWORTHY, sysadmin-owned database.
--   2. svc_reports  : low-priv SQL login granted IMPERSONATE on sa.
--   3. LINK_SECONDARY: linked server to sql-secondary, mapped to the remote sa, with rpc out enabled.
-- CHECK_POLICY=OFF keeps the lab passwords simple and portable; do NOT mirror that in production.
SET NOCOUNT ON;
GO

----------------------------------------------------------------------------------------------------
-- Logins (low privilege at server scope: public only)
----------------------------------------------------------------------------------------------------
IF SUSER_ID('app_user') IS NULL
    CREATE LOGIN [app_user]    WITH PASSWORD = 'AppUserP@ss!',  CHECK_POLICY = OFF;
IF SUSER_ID('svc_reports') IS NULL
    CREATE LOGIN [svc_reports] WITH PASSWORD = 'R3ports!Pass',  CHECK_POLICY = OFF;
GO

----------------------------------------------------------------------------------------------------
-- MISCONFIG 2: impersonation. svc_reports can EXECUTE AS LOGIN = 'sa'.
----------------------------------------------------------------------------------------------------
GRANT IMPERSONATE ON LOGIN::[sa] TO [svc_reports];
GO

----------------------------------------------------------------------------------------------------
-- A normal application database
----------------------------------------------------------------------------------------------------
IF DB_ID('AppDB') IS NULL EXEC('CREATE DATABASE AppDB;');
GO
USE AppDB;
GO
IF USER_ID('app_user') IS NULL CREATE USER [app_user] FOR LOGIN [app_user];
ALTER ROLE db_datareader ADD MEMBER [app_user];
IF OBJECT_ID('dbo.customers') IS NULL
    CREATE TABLE dbo.customers (id INT PRIMARY KEY, name SYSNAME, email NVARCHAR(100));
IF NOT EXISTS (SELECT 1 FROM dbo.customers)
    INSERT INTO dbo.customers VALUES (1, N'acme', N'ops@acme.example');
GO

----------------------------------------------------------------------------------------------------
-- MISCONFIG 1: TRUSTWORTHY database owned by sa, with app_user as db_owner.
-- (TRUSTWORTHY is set automatically on restore/attach in the real world - that is why it is common.)
----------------------------------------------------------------------------------------------------
IF DB_ID('SalesDB') IS NULL EXEC('CREATE DATABASE SalesDB;');
GO
ALTER AUTHORIZATION ON DATABASE::SalesDB TO sa;   -- owner = sa (a sysadmin)
ALTER DATABASE SalesDB SET TRUSTWORTHY ON;
GO
USE SalesDB;
GO
IF USER_ID('app_user') IS NULL CREATE USER [app_user] FOR LOGIN [app_user];
ALTER ROLE db_owner ADD MEMBER [app_user];        -- app_user is db_owner here
IF OBJECT_ID('dbo.orders') IS NULL
    CREATE TABLE dbo.orders (id INT PRIMARY KEY, item SYSNAME, amount MONEY);
IF NOT EXISTS (SELECT 1 FROM dbo.orders)
    INSERT INTO dbo.orders VALUES (1, N'widget', 42.00);
GO

----------------------------------------------------------------------------------------------------
-- MISCONFIG 3: linked server to sql-secondary, mapped to the remote sa, rpc out enabled.
-- Linux SQL->SQL linked servers use the MSOLEDBSQL OLE DB provider (shipped in the image).
----------------------------------------------------------------------------------------------------
USE master;
GO
IF EXISTS (SELECT 1 FROM sys.servers WHERE name = N'LINK_SECONDARY')
    EXEC sp_dropserver @server = N'LINK_SECONDARY', @droplogins = 'droplogins';
GO
EXEC sp_addlinkedserver
     @server     = N'LINK_SECONDARY',
     @srvproduct = N'',
     @provider   = N'MSOLEDBSQL',
     @datasrc    = N'sql-secondary';
EXEC sp_addlinkedsrvlogin
     @rmtsrvname  = N'LINK_SECONDARY',
     @useself     = N'FALSE',
     @locallogin  = NULL,
     @rmtuser     = N'sa',
     @rmtpassword = N'Str0ng!Secondary#2022';     -- the fixed privileged remote mapping
EXEC sp_serveroption N'LINK_SECONDARY', N'rpc out', N'true';
GO
PRINT '[primary] app_user / svc_reports created; SalesDB TRUSTWORTHY; LINK_SECONDARY linked (rpc out).';
GO
