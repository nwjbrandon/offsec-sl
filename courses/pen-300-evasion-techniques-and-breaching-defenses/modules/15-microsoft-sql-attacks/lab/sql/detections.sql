-- detections.sql : the BLUE-TEAM half. Apply as sa on sql-primary (and, to watch the remote side of a
-- pivot, on sql-secondary too). Builds SQL Server Audit, failed-login capture and xp_cmdshell logging,
-- then shows how to read it all back. Run this, re-run the attacks, then query the audit file.
SET NOCOUNT ON;
GO
USE master;
GO

----------------------------------------------------------------------------------------------------
-- 1. Server audit -> files under /var/opt/mssql/audit
----------------------------------------------------------------------------------------------------
IF EXISTS (SELECT 1 FROM sys.server_audits WHERE name = 'Audit-PEN300')
BEGIN
    IF EXISTS (SELECT 1 FROM sys.server_audit_specifications WHERE name='Spec-Server-PEN300')
        ALTER SERVER AUDIT SPECIFICATION [Spec-Server-PEN300] WITH (STATE = OFF);
    ALTER SERVER AUDIT [Audit-PEN300] WITH (STATE = OFF);
    IF EXISTS (SELECT 1 FROM sys.server_audit_specifications WHERE name='Spec-Server-PEN300')
        DROP SERVER AUDIT SPECIFICATION [Spec-Server-PEN300];
    DROP SERVER AUDIT [Audit-PEN300];
END
GO
CREATE SERVER AUDIT [Audit-PEN300]
    TO FILE (FILEPATH = '/var/opt/mssql/audit/', MAXSIZE = 50 MB, MAX_ROLLOVER_FILES = 5)
    WITH (ON_FAILURE = CONTINUE);
ALTER SERVER AUDIT [Audit-PEN300] WITH (STATE = ON);
GO

----------------------------------------------------------------------------------------------------
-- 2. Server audit specification: the action groups that catch this module's techniques
----------------------------------------------------------------------------------------------------
CREATE SERVER AUDIT SPECIFICATION [Spec-Server-PEN300]
FOR SERVER AUDIT [Audit-PEN300]
    ADD (FAILED_LOGIN_GROUP),                      -- credential spray / brute force    (T1110/T1190)
    ADD (SUCCESSFUL_LOGIN_GROUP),                  -- valid-account use                 (T1078)
    ADD (SERVER_PRINCIPAL_IMPERSONATION_GROUP),    -- EXECUTE AS LOGIN                   (T1134)
    ADD (SERVER_ROLE_MEMBER_CHANGE_GROUP),         -- ALTER SERVER ROLE sysadmin ADD     (T1098)
    ADD (SERVER_OBJECT_CHANGE_GROUP),              -- linked-server create/alter         (T1210)
    ADD (SERVER_STATE_CHANGE_GROUP),
    ADD (AUDIT_CHANGE_GROUP),                      -- tampering with the audit itself    (T1562.001)
    ADD (DBCC_GROUP)
WITH (STATE = ON);
GO

----------------------------------------------------------------------------------------------------
-- 3. Database audit specification: capture EXECUTE of xp_cmdshell (T1059)
----------------------------------------------------------------------------------------------------
IF EXISTS (SELECT 1 FROM sys.database_audit_specifications WHERE name='Spec-DB-xpcmd')
    DROP DATABASE AUDIT SPECIFICATION [Spec-DB-xpcmd];
GO
CREATE DATABASE AUDIT SPECIFICATION [Spec-DB-xpcmd]
FOR SERVER AUDIT [Audit-PEN300]
    ADD (EXECUTE ON OBJECT::dbo.xp_cmdshell BY public)
WITH (STATE = ON);
GO
PRINT '[detect] audit ON. Re-run the attacks, then run the SELECT below.';
GO

----------------------------------------------------------------------------------------------------
-- 4. READ IT BACK (run after re-running the attacks)
----------------------------------------------------------------------------------------------------
-- Structured audit records:
SELECT event_time, action_id, succeeded,
       server_principal_name, target_server_principal_name,
       database_name, object_name, statement
FROM sys.fn_get_audit_file('/var/opt/mssql/audit/*.sqlaudit', DEFAULT, DEFAULT)
ORDER BY event_time DESC;
GO
-- The sp_configure 'xp_cmdshell' toggle is ALWAYS written to the errorlog:
EXEC xp_readerrorlog 0, 1, N'xp_cmdshell';
GO
-- Failed logins land in the errorlog too (and in FAILED_LOGIN_GROUP above):
EXEC xp_readerrorlog 0, 1, N'Login failed';
GO
