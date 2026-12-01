1- Install and Deny All


``` bash
sudo apt update
sudo apt install -y ufw
sudo systemctl disable --now nftables
sudo nft flush ruleset
sudo ufw default deny incoming
sudo ufw default deny outgoing
sudo ufw default deny routed
sudo ufw logging on

sudo sed -i 's/^-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT/-A ufw-before-input -p icmp --icmp-type echo-request -j DROP/' /etc/ufw/before.rules

sudo sed -i 's/^-A ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j ACCEPT/-A ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j DROP/' /etc/ufw/before6.rules

grep "before-input.*echo-request" /etc/ufw/before.rules /etc/ufw/before6.rules

sudo ufw enable
sudo systemctl enable ufw
sudo ufw status verbose



```

2- Create the script

``` bash
sudo tee /usr/local/sbin/fw-auditor > /dev/null <<'EOF'
#!/bin/bash
# fw-auditor: lets the auditor allow specific ports / ping with specific IPs (run with sudo)
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
LOG=/var/log/fw-auditor.log
R4=/etc/ufw/before.rules
WHO="${SUDO_USER:-$(id -un)}"

[[ $EUID -eq 0 ]] || { echo "Run with: sudo fw-auditor"; exit 1; }

log() { echo "$(date '+%F %T') $WHO: $*" >> "$LOG"; }

valid_ip() {  # single IPv4 address only
  local o
  [[ $1 =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  for o in "${BASH_REMATCH[@]:1}"; do (( 10#$o <= 255 )) || return 1; done
  [[ $1 != 0.0.0.0 && $1 != 255.255.255.255 ]]
}
norm_ip()    { local IFS=.; set -- $1; echo "$((10#$1)).$((10#$2)).$((10#$3)).$((10#$4))"; }
valid_port() { [[ $1 =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
confirm()    { local r; read -rp "Apply? [y/N] " r; [[ $r == [yY] ]]; }

# ---- ping per IP (kept in /etc/ufw/before.rules, tagged "auditor") ----
ping_in_line()  { echo "-A ufw-before-input -s $1 -p icmp --icmp-type echo-request -m comment --comment auditor -j ACCEPT"; }
ping_out_line() { echo "-A ufw-before-output -d $1 -p icmp --icmp-type echo-request -m comment --comment auditor -j ACCEPT"; }
ping_allowed()  { grep -qxF -- "$(ping_in_line "$1")" "$R4"; }

ping_add() {
  ping_allowed "$1" && return 0
  sed -i "/^-A ufw-before-input -i lo -j ACCEPT\$/a $(ping_in_line "$1")" "$R4"
  sed -i "/^-A ufw-before-output -o lo -j ACCEPT\$/a $(ping_out_line "$1")" "$R4"
}
ping_remove() {
  local e=${1//./\\.}
  sed -i -E "/^-A ufw-before-(input -s|output -d) $e -p icmp --icmp-type echo-request -m comment --comment auditor -j ACCEPT\$/d" "$R4"
}

# ---- ufw rule numbers (highest first) of auditor rules for this exact IP ----
rule_numbers() {
  local e=${1//./\\.}
  ufw status numbered \
    | grep '# auditor:' \
    | grep -E "(^|[[:space:]])${e}([[:space:]]|$)" \
    | sed -E 's/^\[ *([0-9]+)\].*/\1/' \
    | sort -rn || true
}

# ---- 1) show ----
list_ips() {
  local ips ip ports
  ips=$( { ufw status | grep '# auditor:' | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' || true
           grep -oE '^-A ufw-before-input -s ([0-9.]+) .*--comment auditor' "$R4" | awk '{print $4}' || true; } \
         | sort -u -t. -k1,1n -k2,2n -k3,3n -k4,4n )
  echo
  if [[ -z $ips ]]; then echo "No IP allowed - everything is blocked."; return; fi
  echo "Allowed IPs:"
  for ip in $ips; do
    ports=$(ufw status | grep '# auditor:' | grep -E "(^|[[:space:]])${ip//./\\.}([[:space:]]|$)" \
            | grep -oE '\b[0-9]+/(tcp|udp)\b' | sort -u -t/ -k1,1n -k2,2 | paste -sd, - || true)
    ping_allowed "$ip" && ports="${ports:+$ports,}ping"
    printf "  %-16s %s\n" "$ip" "${ports:-(nothing)}"
  done
}

# ---- 2) allow ----
open_ip() {
  local ip list item p proto want_ping=no
  local -a rules=()
  read -rp "IP address (e.g. 192.168.1.50): " ip
  valid_ip "$ip" || { echo "Invalid IP address."; return; }
  ip=$(norm_ip "$ip")

  read -rp "Ports to open, separated by commas (e.g. 443,22,31) - add 'ping' to allow ping: " list
  list=${list// /}
  [[ -n $list ]] || { echo "Nothing entered."; return; }

  IFS=, read -ra items <<< "$list"
  for item in "${items[@]}"; do
    [[ -z $item ]] && continue
    if [[ ${item,,} == ping ]]; then want_ping=yes; continue; fi
    if ! valid_port "$item"; then echo "Invalid port: $item"; return; fi
    p=$((10#$item))
    while true; do
      read -rp "  Port $p: tcp, udp or both? " proto
      proto=${proto,,}
      [[ $proto == tcp || $proto == udp || $proto == both ]] && break
      echo "  Please type tcp, udp or both."
    done
    case $proto in
      both) rules+=("$p/tcp" "$p/udp") ;;
      *)    rules+=("$p/$proto") ;;
    esac
  done
  [[ ${#rules[@]} -gt 0 || $want_ping == yes ]] || { echo "Nothing to do."; return; }

  echo
  echo "-> With $ip (both directions):"
  for item in "${rules[@]}"; do echo "     port $item"; done
  [[ $want_ping == yes ]] && echo "     ping"
  confirm || { echo "Cancelled."; return; }

  for item in "${rules[@]}"; do
    p=${item%/*}; proto=${item#*/}
    ufw allow in  from "$ip" to any port "$p" proto "$proto" comment "auditor:$WHO" > /dev/null
    ufw allow out to   "$ip"        port "$p" proto "$proto" comment "auditor:$WHO" > /dev/null
    log "OPEN $ip port $p/$proto"
  done
  if [[ $want_ping == yes ]]; then
    ping_add "$ip"
    ufw reload > /dev/null
    log "OPEN $ip ping"
  fi
  echo "Done."
}

# ---- 3) block ----
close_ip() {
  local ip nums n
  list_ips
  read -rp "IP address to block again: " ip
  valid_ip "$ip" || { echo "Invalid IP address."; return; }
  ip=$(norm_ip "$ip")
  nums=$(rule_numbers "$ip")
  if [[ -z $nums ]] && ! ping_allowed "$ip"; then echo "$ip is not in the allowed list."; return; fi
  echo "-> Block everything with $ip again (all its ports and ping)"
  confirm || { echo "Cancelled."; return; }
  for n in $nums; do ufw --force delete "$n" > /dev/null; done
  if ping_allowed "$ip"; then ping_remove "$ip"; ufw reload > /dev/null; fi
  log "CLOSE $ip"
  echo "Done: $ip is blocked again."
}

while true; do
  echo
  echo "===== Firewall - auditor menu ====="
  echo "1) Show allowed IPs"
  echo "2) Allow communication with an IP"
  echo "3) Block an IP again"
  echo "4) Quit"
  read -rp "Choice: " c
  case $c in
    1) list_ips ;;
    2) open_ip ;;
    3) close_ip ;;
    4) exit 0 ;;
    *) echo "Invalid choice." ;;
  esac
done
EOF
```


3- Protect the script and create its log

``` bash
sudo chown root:root /usr/local/sbin/fw-auditor
sudo chmod 755 /usr/local/sbin/fw-auditor
sudo touch /var/log/fw-auditor.log
sudo chmod 600 /var/log/fw-auditor.log
```


>The auditor can read and run the script but can't modify it.



4- Allow the auditor to run only this script as root

``` bash
sudo visudo -f /etc/sudoers.d/fw-auditor
```
 put this on

```
auditor ALL=(root) NOPASSWD: /usr/local/sbin/fw-auditor ""
```
5- Auditor Runs

```
sudo -l
sudo fw-auditor
```




6- Disable Firewall or reset

``` bash
sudo ufw disable
sudo ufw reset
```

