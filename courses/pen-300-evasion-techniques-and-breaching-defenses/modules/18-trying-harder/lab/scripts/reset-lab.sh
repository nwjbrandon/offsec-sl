#!/usr/bin/env bash
# reset-lab.sh - revert the GOAD VMs to their 'hardened' snapshot between mock-exam attempts (VirtualBox).
# Reverting to 'hardened' (not 'clean') keeps the Module 18 defences ON. After reverting you MUST re-plant
# the flags and re-confirm egress. This script only reverts snapshots and prints reminders; it does not
# re-plant flags for you (placing them is the game-master step you do deliberately).
#
# Usage: ./reset-lab.sh "VM1" "VM2" ...     (names as VBoxManage lists them)
#    or: ./reset-lab.sh                     (edit the VMS array below)
#
# For VMware/Proxmox, do the equivalent snapshot revert in your tool, then follow the reminders.
set -euo pipefail

SNAPSHOT="hardened"
VMS=("$@")
if [ "${#VMS[@]}" -eq 0 ]; then
  # Edit to match your build (GOAD v3 default names shown):
  VMS=("GOAD-DC01" "GOAD-DC02" "GOAD-DC03" "GOAD-SRV02" "GOAD-SRV03")
  echo "No VM names passed; using built-in list: ${VMS[*]}"
  echo "(Pass names as arguments, or edit the VMS array, to match your hypervisor.)"
fi

command -v VBoxManage >/dev/null 2>&1 || {
  echo "VBoxManage not found. For VMware/Proxmox revert each VM to the '$SNAPSHOT' snapshot manually." >&2
  exit 1
}

for vm in "${VMS[@]}"; do
  echo "[*] $vm: powering off (if running) and restoring snapshot '$SNAPSHOT'..."
  VBoxManage controlvm "$vm" poweroff 2>/dev/null || true
  sleep 2
  VBoxManage snapshot "$vm" restore "$SNAPSHOT"
  VBoxManage startvm "$vm" --type headless
done

cat <<'EOF'

[+] Snapshot revert complete. Before you start the clock again:
    1. Re-plant the flags (game-master step):
         place-flags.ps1 on each Windows host, place-flags.sh on the Linux SQL host.
    2. Confirm the defences are still ON (they should be, baked into 'hardened'):
         Defender real-time, ASR block, AppLocker enforce, RunAsPPL/Credential Guard, 443/53-only egress.
    3. Re-confirm egress filtering from a foothold-equivalent context.
    4. Reset your notes/scoreboard in engagement/objective-control.md and restart the timer.

Reminder: do NOT read the newly generated flag values - retrieve them through the chain.
EOF
