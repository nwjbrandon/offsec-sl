-- init-secondary.sql : build the LINKED target (sql-secondary).
-- Applied as sa. Holds "loot" that proves a successful linked-server pivot. The link on sql-primary
-- maps to THIS instance's sa, so arriving here means arriving as sysadmin.
SET NOCOUNT ON;
GO
IF DB_ID('FinanceDB') IS NULL EXEC('CREATE DATABASE FinanceDB;');
GO
USE FinanceDB;
GO
IF OBJECT_ID('dbo.payroll') IS NULL
    CREATE TABLE dbo.payroll (id INT PRIMARY KEY, employee SYSNAME, salary MONEY, note NVARCHAR(100));
GO
IF NOT EXISTS (SELECT 1 FROM dbo.payroll)
    INSERT INTO dbo.payroll VALUES
        (1, N'c.finance',  180000, N'FLAG{linked-server-pivot-NOTREAL}'),
        (2, N'd.treasury', 165000, N'obviously-fake-lab-data');
GO
PRINT '[secondary] FinanceDB ready (contains the linked-server pivot flag).';
GO
