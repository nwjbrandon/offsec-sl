#!/bin/bash
# Provision the corp.local Active Directory domain the first time the container
# starts, seed deliberately weak accounts, then run the AD DC in the foreground.
# Idempotent: a marker file skips provisioning on subsequent starts.
set -euo pipefail

REALM="CORP.LOCAL"
DOMAIN="CORP"
DN="DC=corp,DC=local"
ADMIN_PASS='S4mba-DC-Adm1n!2024'          # DC Administrator; strong, NOT in the wordlist
SAMDB="/var/lib/samba/private/sam.ldb"
MARKER="/var/lib/samba/.provisioned"

if [ ! -f "$MARKER" ]; then
  echo "[*] First boot: provisioning Active Directory domain ${REALM} ..."

  # A clean provision requires no stale default smb.conf.
  rm -f /etc/samba/smb.conf

  samba-tool domain provision \
    --use-rfc2307 \
    --realm="${REALM}" \
    --domain="${DOMAIN}" \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --adminpass="${ADMIN_PASS}"

  # Minimal krb5.conf so in-container tooling can speak Kerberos.
  cat > /etc/krb5.conf <<EOF
[libdefaults]
    default_realm = ${REALM}
    dns_lookup_realm = false
    dns_lookup_kdc = true
EOF

  # ---- Password / lockout policy -------------------------------------------
  # Complexity off + short min length so our intentionally weak demo passwords
  # are accepted. A real lockout threshold stays set so the --pass-pol exercise
  # shows a policy and so careless spraying still has consequences.
  samba-tool domain passwordsettings set --complexity=off >/dev/null
  samba-tool domain passwordsettings set --min-pwd-length=6 >/dev/null
  samba-tool domain passwordsettings set --history-length=0 >/dev/null
  samba-tool domain passwordsettings set --account-lockout-threshold=8 >/dev/null
  samba-tool domain passwordsettings set --account-lockout-duration=5 >/dev/null
  samba-tool domain passwordsettings set --reset-account-lockout-after=5 >/dev/null

  # ---- Accounts -------------------------------------------------------------
  # Weak / reused passwords (all present in ../wordlist.txt):
  samba-tool user create jdoe       'Autumn2024!'  --given-name="Jane"  --surname="Doe"
  samba-tool user create svc-legacy 'Welcome1'     --description="Legacy app account"
  samba-tool user create svc-mssql  'Summer2023$'  --description="SQL service account"

  # Decoys with strong, NOT-in-wordlist passwords (spray should miss these):
  samba-tool user create asmith 'bK9#vLz2!qWe7Rt' --given-name="Al"   --surname="Smith"
  samba-tool user create bwong  'Zx4@mNp8!cVb3Yu' --given-name="Bo"   --surname="Wong"
  samba-tool user create clee   'Qw7!rTy5#hJk9Lm' --given-name="Cy"   --surname="Lee"
  samba-tool user create dpatel 'Pl3$oIu6!aSd4Fg' --given-name="Di"   --surname="Patel"

  # ---- Misconfiguration 1: AS-REP roastable (preauth disabled) --------------
  # NORMAL_ACCOUNT(512) + DONT_REQUIRE_PREAUTH(0x400000=4194304) = 4194816
  ldbmodify -H "$SAMDB" <<EOF
dn: CN=svc-legacy,CN=Users,${DN}
changetype: modify
replace: userAccountControl
userAccountControl: 4194816
EOF

  # ---- Misconfiguration 2: Kerberoastable + over-privileged -----------------
  samba-tool spn add "MSSQLSvc/dc.corp.local:1433" svc-mssql
  samba-tool group addmembers "Domain Admins" svc-mssql   # service account in DA = classic finding

  # ---- Protected values (the flags) -----------------------------------------
  mkdir -p /srv/profiles /srv/legacy /srv/db /srv/vault
  echo 'PEN200-M18-SPRAY{domain_user_access_confirmed}'        > /srv/profiles/welcome.txt
  echo 'PEN200-M18-ASREP{preauth_was_disabled_for_this_user}'  > /srv/legacy/notes.txt
  echo 'PEN200-M18-KERB{spn_ticket_cracked_offline}'           > /srv/db/connection.txt
  echo 'PEN200-M18-GOLDEN{krbtgt_forged_the_whole_domain}'     > /srv/vault/flag.txt
  chmod -R 0777 /srv   # Samba 'valid users' does the real access control below

  cat >> /etc/samba/smb.conf <<'EOF'

[profiles]
    path = /srv/profiles
    read only = yes
    valid users = @"CORP\Domain Users"

[legacy]
    path = /srv/legacy
    read only = yes
    valid users = CORP\svc-legacy

[db]
    path = /srv/db
    read only = yes
    valid users = CORP\svc-mssql

[vault]
    path = /srv/vault
    read only = yes
    valid users = @"CORP\Domain Admins"
EOF

  touch "$MARKER"
  echo "[*] Provisioning complete. Domain ${REALM} is ready."
  echo "[*] DC Administrator password (for the capstone only): ${ADMIN_PASS}"
fi

echo "[*] Starting Samba AD DC in the foreground ..."
exec samba --foreground --no-process-group
