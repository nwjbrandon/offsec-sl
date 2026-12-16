#!/usr/bin/env bash
# Reset the Module 17 capstone between attempts by reverting each GOAD VM to its `clean` snapshot
# (VirtualBox). It does NOT rebuild GOAD and does NOT touch any machine you do not own.
#
# After reverting, you MUST re-plant the flags (they live only in the running VM state):
#   - on each Windows host:  place-flags.ps1 -HostRole <role>
#   - on the SQL/Linux host: place-flags.sh
#
# Usage: ./reset-lab.sh "VM Name 1" "VM Name 2" ...     (names as they appear in VBoxManage list vms)
#   or:  ./reset-lab.sh                                 (reverts every VM that HAS a `clean` snapshot)
set -euo pipefail

SNAP="${SNAP:-clean}"

command -v VBoxManage >/dev/null 2>&1 || {
  echo "VBoxManage not found. For VMware/Proxmox, revert the 'clean' snapshot with your provider's tool," >&2
  echo "then re-plant flags (see this script's header)." >&2
  exit 1
}

if [ "$#" -gt 0 ]; then
  vms=("$@")
else
  mapfile -t vms < <(VBoxManage list vms | sed -E 's/^"([^"]+)".*/\1/')
fi

for vm in "${vms[@]}"; do
  if VBoxManage snapshot "$vm" list 2>/dev/null | grep -q "Name: ${SNAP}"; then
    echo "[*] $vm: powering off (if running) and reverting to '$SNAP'"
    VBoxManage controlvm "$vm" poweroff 2>/dev/null || true
    sleep 2
    VBoxManage snapshot "$vm" restore "$SNAP"
  else
    echo "[-] $vm: no '$SNAP' snapshot, skipping"
  fi
done

cat <<'EOF'

[+] revert complete.
[!] REMINDER: flags are gone with the revert. Re-plant before you start:
      Windows hosts:  pwsh .\place-flags.ps1 -HostRole <castelblack|kingslanding|meereen|...>
      SQL/Linux host: sudo ./place-flags.sh
[!] Also delete any loot you exported to your attacker VM from the previous run.
EOF
