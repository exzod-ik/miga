#!/bin/bash
set -euo pipefail
export LC_ALL=C
fail() {
    printf 'server_dependency_error manager=%s stage=%s reason=%s code=%s\n' "$manager" "$1" "$2" "${3:-1}" >&2
    exit 1
}
manager=none
[ "$EUID" -eq 0 ] || fail preflight root_required
for tool in bash timeout install cp mktemp chmod mv rm cat dirname readlink ln mkdir rmdir sha256sum; do
    command -v "$tool" >/dev/null || fail preflight "missing_bootstrap_$tool"
done
command -v systemctl >/dev/null || fail preflight systemd_required
[ "$(cat /proc/1/comm)" = systemd ] || fail preflight systemd_required
prepare_sntp() {
    local host=$1 interface=$2 address sockets unit config fragment setup_file
    address=$(python3 - "$host" "$interface" <<'PY'
import json
import socket
import subprocess
import sys

host, interface = sys.argv[1:]
interfaces = json.loads(subprocess.check_output(['ip', '-4', '-j', 'addr', 'show']))
local = {item['local']: link['ifname'] for link in interfaces for item in link['addr_info']
         if item['family'] == 'inet' and item.get('scope') == 'global'}
resolved = {item[4][0] for item in socket.getaddrinfo(host, 123, socket.AF_INET, socket.SOCK_DGRAM)}
on_host = sorted(resolved & local.keys())
if len(on_host) == 1:
    print(on_host[0])
elif not on_host:
    fallback = [address for address, device in local.items() if device == interface]
    if len(fallback) == 1:
        print(fallback[0])
PY
    ) || fail sntp unresolved_server_address
    [ -n "$address" ] || fail sntp ambiguous_server_address

    probe_sntp() {
        python3 - "$address" <<'PY'
import secrets
import socket
import sys
import time

request_id = secrets.token_bytes(8)
while not any(request_id):
    request_id = secrets.token_bytes(8)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(1.2)
    try:
        sock.connect((sys.argv[1], 123))
        sock.send(b'\x23' + bytes(39) + request_id)
        reply = sock.recv(512)
    except OSError:
        raise SystemExit(1)
if (len(reply) < 48 or reply[0] & 63 != 36 or reply[0] >> 6 == 3 or not 1 <= reply[1] <= 15
        or reply[24:32] != request_id or not any(reply[32:40]) or not any(reply[40:48])):
    raise SystemExit(1)
seconds = int.from_bytes(reply[40:44], 'big')
if seconds < 2208988800:
    seconds += 2**32
if abs(time.time() - (seconds - 2208988800)) > 5:
    raise SystemExit(1)
PY
    }

    if probe_sntp; then
        printf '%s\n' 'server_sntp_ready existing=1'
        return
    fi
    sockets=$(ss -H -lunp 'sport = :123') || fail sntp listener_inspection_failed
    if [ -n "$sockets" ]; then
        # Preserve an existing synchronized Chrony listener with an owner-managed ACL.
        if command -v chronyc >/dev/null &&
           printf '%s\n' "$sockets" | awk -v addr="$address:123" '($4 == addr || $4 == "0.0.0.0:123") && /"chronyd"/ {found=1} END {exit !found}' &&
           chronyc waitsync 10 0 0 1 >/dev/null 2>&1; then
            printf '%s\n' 'server_sntp_ready existing=1 restricted=1'
            return
        fi
        fail sntp existing_listener_unverified
    fi

    if ! command -v chronyd >/dev/null; then
        export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
        if command -v apt-get >/dev/null; then
            manager=apt-get
            local simulation
            simulate_chrony_install() {
                timeout 30s apt-get -s --no-upgrade install --no-install-recommends chrony </dev/null 2>/dev/null
            }
            if ! simulation=$(simulate_chrony_install); then
                timeout 90s apt-get -o DPkg::Lock::Timeout=25 -o Acquire::Retries=0 update                     </dev/null >/dev/null 2>&1 || fail sntp chrony_package_index_unavailable
                simulation=$(simulate_chrony_install) || fail sntp chrony_install_preflight_failed
            fi
            if printf '%s\n' "$simulation" | grep '^Remv ' | grep -vq '^Remv systemd-timesyncd '; then
                fail sntp unexpected_package_removal
            fi
            timeout 150s apt-get -o DPkg::Lock::Timeout=25 -o Acquire::Retries=0 --yes --no-upgrade                 --no-install-recommends install chrony </dev/null >/dev/null 2>&1 ||
                fail sntp chrony_install_failed
        else
            if command -v dnf >/dev/null; then manager=dnf
            elif command -v yum >/dev/null; then manager=yum
            else fail sntp unsupported_package_manager
            fi
            timeout 150s "$manager" --setopt=install_weak_deps=False --assumeyes install chrony                 </dev/null >/dev/null 2>&1 || fail sntp chrony_install_failed
        fi
    fi
    if [ -f /etc/chrony/chrony.conf ]; then
        unit=chrony.service
        config=/etc/chrony/chrony.conf
    elif [ -f /etc/chrony.conf ]; then
        unit=chronyd.service
        config=/etc/chrony.conf
    else
        fail sntp chrony_config_missing
    fi
    [ ! -L "$config" ] || fail sntp chrony_config_is_symlink
    local effective
    effective=$(chronyd -p -f "$config" 2>/dev/null) || fail sntp invalid_chrony_config
    if printf '%s\n' "$effective" | grep -Eq '^[[:space:]]*(allow|deny|bindaddress|ratelimit|broadcast|peer|port)[[:space:]]'; then
        fail sntp custom_chrony_policy_requires_attention
    fi

    # A single owned include keeps packaged/vendor time sources and other settings intact.
    fragment="${config}.miga-sntp"
    [ ! -e "$fragment" ] && [ ! -L "$fragment" ] || fail sntp existing_managed_config_unverified
    setup_file=$(mktemp "${config}.miga.XXXXXXXX") || fail sntp chrony_config_write_failed
    cp -p "$config" "$setup_file.original"
    cp -p "$config" "$setup_file"
    printf '\ninclude %s\n' "$fragment" >>"$setup_file"
    # VPN clients can be behind changing Wi-Fi or mobile addresses.
    printf 'bindaddress %s\nallow 0.0.0.0/0\nratelimit interval -1 burst 8\n' "$address" >"$fragment"
    if ! chronyd -p -f "$setup_file" >/dev/null 2>&1; then
        rm -f -- "$setup_file" "$setup_file.original" "$fragment"
        fail sntp chrony_config_validation_failed
    fi
    mv "$setup_file" "$config"
    if ! systemctl restart "$unit" ||
       ! chronyc waitsync 30 0 0 2 >/dev/null 2>&1 ||
       ! probe_sntp || ! systemctl enable "$unit" >/dev/null 2>&1; then
        mv "$setup_file.original" "$config"
        rm -f -- "$fragment"
        systemctl restart "$unit" || true
        fail sntp no_synchronized_answer
    fi
    rm -f -- "$setup_file.original"
    printf '%s\n' 'server_sntp_ready existing=0'
}
if [ "${1:-}" = --sntp ]; then
    [ "$#" -eq 3 ] || fail sntp invalid_arguments
    for tool in python3 ip ss awk grep; do
        command -v "$tool" >/dev/null || fail sntp "missing_dependency_$tool"
    done
    prepare_sntp "$2" "$3"
    exit 0
fi
missing=()
for tool in python3 ip iptables conntrack sysctl ethtool awk; do
    command -v "$tool" >/dev/null || missing+=("$tool")
done
if [ "${#missing[@]}" -eq 0 ]; then
    printf '%s\n' 'server_dependencies_ready installed=0'
    exit 0
fi
for candidate in apt-get dnf yum; do
    if command -v "$candidate" >/dev/null; then manager=$candidate; break; fi
done
[ "$manager" != none ] || fail preflight unsupported_package_manager
packages=()
for tool in "${missing[@]}"; do
    case "$tool" in
        ip) if [ "$manager" = apt-get ]; then package=iproute2; else package=iproute; fi ;;
        conntrack) if [ "$manager" = apt-get ]; then package=conntrack; else package=conntrack-tools; fi ;;
        sysctl) if [ "$manager" = apt-get ]; then package=procps; else package=procps-ng; fi ;;
        awk) package=gawk ;;
        *) package=$tool ;;
    esac
    packages+=("$package")
done
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
execute() {
    local stage=$1 limit=$2 code=0
    shift 2
    timeout --signal=TERM --kill-after=10s "$limit" "$@" >/dev/null 2>&1 || code=$?
    [ "$code" -eq 0 ] || fail "$stage" package_command_failed "$code"
}
printf 'server_dependencies_install manager=%s packages=%s\n' "$manager" "${packages[*]}"
if [ "$manager" = apt-get ]; then
    execute refresh 120s apt-get -o DPkg::Lock::Timeout=30 -o Acquire::Retries=0 -o APT::Update::Error-Mode=any update
    execute install 180s apt-get -o DPkg::Lock::Timeout=30 --yes --no-install-recommends --no-remove --no-upgrade install "${packages[@]}"
else
    execute install 180s "$manager" --setopt=install_weak_deps=False --assumeyes install "${packages[@]}"
fi
for tool in "${missing[@]}"; do
    command -v "$tool" >/dev/null || fail verify "missing_dependency_$tool"
done
printf 'server_dependencies_ready installed=%s\n' "${#packages[@]}"
