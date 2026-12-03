#!/bin/bash
# =============================================================================
#  passi_collect_debian.sh
#  PASSI evidence collection - Debian 13 host (UFW + fw-auditor + VirtualBox)
#
#  Usage :  sudo ./passi_collect_debian.sh
#     No argument needed: the script finds every user that has VirtualBox
#     VMs (admin_passi, auditor-Passi-On-X, ...) and collects all their VMs,
#     including clones.
#
#  Output :  /root/passi_<hostname>_<date>/  +  .tgz archive  +  SHA256
# =============================================================================

set -u

# ---------- Settings ---------------------------------------------------------
STAMP="$(date +%F_%H%M%S)"
HOST="$(hostname)"
OUT="/root/passi_${HOST}_${STAMP}"
REPORT="$OUT/00_REPORT.txt"

# ---------- Checks -----------------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
    echo "[!] This script must be run as root:  sudo $0"
    exit 1
fi


umask 077
mkdir -p "$OUT"/{01_firewall,02_access,03_system,04_logging_conf,05_virtualbox,06_custom_scripts,07_security,08_time}

# ---------- Helpers ----------------------------------------------------------
log()  { echo "[$(date +%T)] $*" | tee -a "$REPORT"; }
ok()   { log "  [OK]      $*"; }
miss() { log "  [MISSING] $*"; }

# copy file(s) or folder if present
grab() {            # grab <destination_folder> <path...>
    local dest="$1"; shift
    local p found=0
    if [ "$#" -eq 0 ]; then miss "no matching file (pattern empty)"; return; fi
    for p in "$@"; do
        if [ -e "$p" ]; then
            cp -a "$p" "$dest"/ && ok "$p"
            found=1
        fi
    done
    [ "$found" -eq 0 ] && miss "$*"
}

# run a command and save its output
run() {             # run <output_file> <command...>
    local file="$1"; shift
    if command -v "$1" >/dev/null 2>&1; then
        "$@" > "$file" 2>&1
        ok "$* -> $(basename "$file")"
    else
        miss "command '$1' not found"
    fi
}

# ---------- Header -----------------------------------------------------------
{
echo "============================================================"
echo " PASSI evidence collection - Debian 13"
echo "============================================================"
echo " Host        : $HOST"
echo " Date        : $(date --iso-8601=seconds)"
echo " Run by      : ${SUDO_USER:-root} (via $(id -un))"
echo " Kernel      : $(uname -r)"
echo " Debian      : $(cat /etc/debian_version 2>/dev/null)"
echo "============================================================"
} > "$REPORT"

shopt -s nullglob

# =============================================================================
# 1. FIREWALL - UFW + fw-auditor
# =============================================================================
log "1. Firewall (UFW + fw-auditor)"
D="$OUT/01_firewall"
grab "$D" /var/log/fw-auditor.log*
grab "$D" /var/log/ufw.log*
run  "$D/ufw_status_verbose.txt"  ufw status verbose
run  "$D/ufw_status_numbered.txt" ufw status numbered
run  "$D/nft_ruleset.txt"         nft list ruleset
grab "$D" /etc/ufw /etc/default/ufw

# sudo calls to fw-auditor
grep -h "fw-auditor" /var/log/auth.log* > "$D/sudo_fw-auditor_calls.txt" 2>/dev/null \
    && ok "sudo calls to fw-auditor extracted" || miss "no fw-auditor call in auth.log"

# script and log integrity
{
echo "### fw-auditor script"
ls -l  /usr/local/sbin/fw-auditor
ls -ld /usr/local/sbin
stat   /usr/local/sbin/fw-auditor
sha256sum /usr/local/sbin/fw-auditor
echo
echo "### fw-auditor.log"
ls -l   /var/log/fw-auditor.log
lsattr  /var/log/fw-auditor.log
} > "$D/fw-auditor_integrity.txt" 2>&1
ok "fw-auditor integrity (perms, hash, attributes)"
cp -a /usr/local/sbin/fw-auditor "$D/fw-auditor_script_copy" 2>/dev/null

# sudo rights
mkdir -p "$D/sudoers"
grab "$D/sudoers" /etc/sudoers /etc/sudoers.d
for u in $(getent passwd | awk -F: '$3>=1000 && $3<65534 {print $1}'); do
    echo "===== $u =====" ; sudo -l -U "$u" 2>&1
done > "$D/sudo_rights_per_user.txt"
ok "sudo rights per user"

# =============================================================================
# 2. ACCESS & AUTHENTICATION
# =============================================================================
log "2. Access and authentication"
D="$OUT/02_access"
grab "$D" /var/log/auth.log*
grab "$D" /var/log/wtmp /var/log/wtmp.db /var/log/btmp /var/log/lastlog
grab "$D" /var/lib/wtmpdb/wtmp.db /var/lib/lastlog/lastlog2.db

# human-readable versions of the binary files
run "$D/last.txt"  last -F
run "$D/lastb.txt" lastb -F
if command -v lastlog2 >/dev/null 2>&1; then run "$D/lastlog.txt" lastlog2
else run "$D/lastlog.txt" lastlog; fi
[ -f /var/log/wtmp ] && run "$D/wtmp_old_dump.txt" utmpdump /var/log/wtmp
[ -f /var/log/btmp ] && run "$D/btmp_dump.txt"     utmpdump /var/log/btmp

# accounts
cp /etc/passwd "$D/passwd.txt"; cp /etc/group "$D/group.txt"
awk -F: '$3==0 {print "UID 0 : "$1}' /etc/passwd > "$D/uid0_accounts.txt"
awk -F: '($7 !~ /(nologin|false)$/) {print $1" -> "$7}' /etc/passwd > "$D/accounts_with_shell.txt"
run "$D/who.txt" who -a
ok "user accounts"

# =============================================================================
# 3. SYSTEM
# =============================================================================
log "3. System"
D="$OUT/03_system"
grab "$D" /var/log/syslog* /var/log/kern.log* /var/log/user.log* /var/log/boot.log* /var/log/cron.log*
grab "$D" /var/log/dpkg.log* /var/log/apt
journalctl --no-pager -o short-iso > "$D/journal_full.txt" 2>&1 && ok "full systemd journal"
journalctl --list-boots --no-pager > "$D/journal_boots.txt" 2>&1 && ok "boot list"
run "$D/installed_packages.txt" dpkg -l
run "$D/services_enabled.txt"   systemctl list-unit-files --state=enabled --no-pager
run "$D/timers.txt"             systemctl list-timers --all --no-pager
grab "$D" /etc/crontab /etc/cron.d /etc/cron.daily /etc/cron.weekly /var/spool/cron/crontabs
{ uname -a; echo; cat /etc/os-release; } > "$D/os_version.txt"
run "$D/network_ip.txt"    ip a
run "$D/network_route.txt" ip r
run "$D/listening_ports.txt" ss -tulpn

# =============================================================================
# 4. LOGGING CONFIGURATION
# =============================================================================
log "4. Logging configuration"
D="$OUT/04_logging_conf"
grab "$D" /etc/rsyslog.conf /etc/rsyslog.d /etc/logrotate.conf /etc/logrotate.d
grab "$D" /etc/systemd/journald.conf /etc/systemd/journald.conf.d
run  "$D/journal_disk_usage.txt" journalctl --disk-usage
{ echo "### /var/log permissions"; ls -la /var/log; } > "$D/varlog_permissions.txt"
ok "/var/log permissions"

# =============================================================================
# 5. VIRTUALBOX - every user that has VMs (owners, clones, ...)
# =============================================================================
log "5. VirtualBox"
D="$OUT/05_virtualbox"
grab "$D" /var/log/vbox-setup.log*

if ! command -v VBoxManage >/dev/null 2>&1; then
    miss "VBoxManage not found"
else
    VBOX_FOUND=0
    # all real users (UID >= 1000) + root
    while IFS=: read -r uname _ uid _ _ uhome _; do
        [ "$uid" -ge 1000 ] && [ "$uid" -lt 65534 ] || [ "$uid" -eq 0 ] || continue
        [ -f "$uhome/.config/VirtualBox/VirtualBox.xml" ] || continue
        VBOX_FOUND=1

        UD="$D/user_$uname"
        mkdir -p "$UD"
        log "  VirtualBox user: $uname ($uhome)"
        grab "$UD" "$uhome"/.config/VirtualBox/VBoxSVC.log* "$uhome"/.config/VirtualBox/VirtualBox.xml

        VBM() { sudo -H -u "$uname" VBoxManage "$@"; }
        VBM --version       > "$UD/vbox_version.txt" 2>&1
        VBM list vms        > "$UD/vms_list.txt"     2>&1
        VBM list runningvms > "$UD/vms_running.txt"  2>&1
        VBM list hostonlyifs> "$UD/hostonly_ifs.txt" 2>&1

        # every VM registered for this user (originals and clones), by UUID
        while read -r line; do
            vm="$(echo "$line"   | sed -n 's/^"\(.*\)" {.*/\1/p')"
            uuid="$(echo "$line" | sed -n 's/.*{\(.*\)}$/\1/p')"
            [ -n "$uuid" ] || continue
            safe="$(echo "$vm" | tr -c 'A-Za-z0-9._-' '_')"
            VD="$UD/$safe"
            mkdir -p "$VD"
            VBM showvminfo "$uuid" --machinereadable > "$VD/showvminfo.txt" 2>&1
            grep -iE '^nic[0-9]|^bridgeadapter|^hostonlyadapter' "$VD/showvminfo.txt" > "$VD/network_mode.txt"
            VBM snapshot "$uuid" list > "$VD/snapshots.txt" 2>&1

            # real VM folder from the settings file (works for clones stored anywhere)
            cfg="$(sed -n 's/^CfgFile="\(.*\)"$/\1/p' "$VD/showvminfo.txt")"
            vmdir="$(dirname "$cfg" 2>/dev/null)"
            [ -n "$cfg" ] && grab "$VD" "$cfg"
            [ -d "$vmdir/Logs" ] && grab "$VD" "$vmdir/Logs"
            echo "owner=$uname name=$vm uuid=$uuid folder=$vmdir" >> "$D/ALL_VMS_INVENTORY.txt"
            ok "VM '$vm' (owner: $uname, uuid: $uuid)"

            if grep -q '="bridged"' "$VD/network_mode.txt"; then
                log "  [WARNING] VM '$vm' of $uname is BRIDGED: host UFW does NOT filter its traffic"
            fi
        done < "$UD/vms_list.txt"
    done < <(getent passwd)

    [ "$VBOX_FOUND" -eq 0 ] && miss "no user with VirtualBox VMs found"
fi

# =============================================================================
# 6. CUSTOM SCRIPTS (syslog baseline / purge)
# =============================================================================
log "6. Custom scripts"
D="$OUT/06_custom_scripts"
grab "$D" /var/log/creation_base_syslog.log* /var/log/purge_syslog.log*
# find the scripts that write these logs
grep -rls -e "purge_syslog" -e "creation_base_syslog" \
    /usr/local/sbin /usr/local/bin /etc/cron* /etc/systemd/system 2>/dev/null \
    | while read -r f; do cp -a "$f" "$D/"; ok "related script: $f"; done

# =============================================================================
# 7. SECURITY (antivirus, auditd, encryption, USB)
# =============================================================================
log "7. Security measures"
D="$OUT/07_security"
grab "$D" /var/log/clamav
grab "$D" /var/log/audit
command -v auditctl >/dev/null 2>&1 && run "$D/auditd_rules.txt" auditctl -l || miss "auditd not installed"
run "$D/disks_lsblk.txt" lsblk -f
{ for m in $(lsblk -rno NAME,TYPE | awk '$2=="crypt"{print $1}'); do
      cryptsetup status "$m"; done; } > "$D/disk_encryption.txt" 2>&1
ok "disk encryption status"
journalctl -k --no-pager -o short-iso | grep -iE "usb|mass storage" > "$D/usb_events.txt" 2>/dev/null
ok "USB events"
command -v apparmor_status >/dev/null 2>&1 && run "$D/apparmor.txt" apparmor_status

# =============================================================================
# 8. TIME
# =============================================================================
log "8. Time synchronisation"
D="$OUT/08_time"
run "$D/timedatectl.txt" timedatectl
command -v chronyc >/dev/null 2>&1 && run "$D/chrony.txt" chronyc tracking
run "$D/timesyncd.txt" timedatectl timesync-status

# =============================================================================
# INTEGRITY & ARCHIVE
# =============================================================================
log "Hashing and archiving"
( cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
ok "SHA256SUMS ($(wc -l < "$OUT/SHA256SUMS") files)"

ARCHIVE="${OUT}.tgz"
tar czf "$ARCHIVE" -C /root "$(basename "$OUT")"
sha256sum "$ARCHIVE" > "${ARCHIVE}.sha256"
chmod 600 "$ARCHIVE" "${ARCHIVE}.sha256"

{
echo "============================================================"
echo " Archive : $ARCHIVE"
echo " SHA256  : $(cut -d' ' -f1 "${ARCHIVE}.sha256")"
echo " Missing items: $(grep -c '\[MISSING\]' "$REPORT")"
echo "============================================================"
} | tee -a "$REPORT"

echo
echo "Done. Write the SHA256 above in your audit record."
