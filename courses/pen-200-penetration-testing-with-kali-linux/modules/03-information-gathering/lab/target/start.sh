#!/usr/bin/env bash
# Launch all four services in the foreground-ish and keep PID 1 alive.
# This is a lab box: we favour clarity over a real init system.
set -e

echo "[target] starting SMTP responder (tcp/25)..."
python3 /opt/smtp_responder.py &

echo "[target] starting snmpd (udp/161)..."
# -f foreground, but we background it here; -Lo logs to stdout.
/usr/sbin/snmpd -f -Lo -c /etc/snmp/snmpd.conf &

echo "[target] starting Samba (tcp/139,445)..."
# nmbd for NetBIOS name service, smbd for the shares. Foreground + background.
/usr/sbin/nmbd -F &
/usr/sbin/smbd -F &

echo "[target] starting Apache (tcp/80)..."
# Run apache in the foreground as PID-ish anchor; if it dies the box dies.
. /etc/apache2/envvars
exec /usr/sbin/apache2 -D FOREGROUND
