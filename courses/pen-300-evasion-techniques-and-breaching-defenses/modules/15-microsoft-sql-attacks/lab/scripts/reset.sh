#!/usr/bin/env bash
# reset.sh - undo the artefacts the ATTACK leaves on sql-primary (sysadmin membership, enabled
# xp_cmdshell, the escalation proc), returning to the clean planted baseline. Run from the client box.
# For a guaranteed-clean lab, prefer:  docker compose down -v && docker compose up -d
set -euo pipefail
SQLCMD="/opt/mssql-tools18/bin/sqlcmd"
PRIMARY="sql-primary"; PRIMARY_SA="Str0ng!Primary#2022"

echo "[*] reverting attack artefacts on $PRIMARY"
"$SQLCMD" -S "$PRIMARY" -U sa -P "$PRIMARY_SA" -C -N -b -Q "
IF IS_SRVROLEMEMBER('sysadmin','app_user') = 1
    ALTER SERVER ROLE sysadmin DROP MEMBER [app_user];
EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
EXEC sp_configure 'xp_cmdshell', 0;          RECONFIGURE;
IF OBJECT_ID('SalesDB.dbo.usp_escalate') IS NOT NULL
    EXEC('USE SalesDB; DROP PROCEDURE dbo.usp_escalate;');
"
echo "[+] reset done. app_user removed from sysadmin, xp_cmdshell disabled, escalation proc dropped."
echo "    (The three planted MISCONFIGURATIONS remain so you can re-run the lab.)"
