timeout -k 1s 25s bash --noprofile --norc <<'MIGA_ROUTING'
export LC_ALL=C
export PATH="$PATH:/usr/sbin:/sbin"

check() {
    local title=$1 output status
    shift
    printf '=== %s ===\n' "$title"
    output=$("$@" 2>&1 | head -c 16385; exit "${PIPESTATUS[0]}")
    status=$?
    if (( ${#output} > 16384 )); then
        printf '%s\n[Вывод сокращён до 16 КиБ]\n' "${output:0:16384}"
    else
        printf '%s\n' "$output"
        if (( status != 0 )); then
            printf '[Ошибка, код %d]\n' "$status"
        fi
    fi
    printf '\n'
}

admin=()
if (( EUID != 0 )); then
    admin=(sudo -n --)
fi

check 'Пересылка IPv4' sysctl net.ipv4.ip_forward
check 'Сетевые интерфейсы' ip -br addr
check 'Таблица маршрутизации' ip route
check 'Маршрут до 1.1.1.1' ip -4 route get 1.1.1.1
check 'FORWARD' "${admin[@]}" iptables -nvL FORWARD
check 'MIGA_V2_FORWARD' "${admin[@]}" iptables -nvL MIGA_V2_FORWARD
check 'POSTROUTING' "${admin[@]}" iptables -t nat -nvL POSTROUTING
check 'MIGA_V2_NAT' "${admin[@]}" iptables -t nat -nvL MIGA_V2_NAT
check 'Доступность Cloudflare с VPS по IPv4' curl -q -4 -sS -I --max-time 10 https://www.cloudflare.com/
MIGA_ROUTING
