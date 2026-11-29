#!/bin/bash
set -euo pipefail
umask 077

[[ $(id -u) = 0 ]] || { echo root_required >&2; exit 1; }
[[ $(uname -s) = Linux && $(uname -m) = x86_64 ]] || { echo linux_x86_64_required >&2; exit 1; }
[[ $# = 1 && $1 =~ ^[0-9]{1,5}$ ]] || { echo 'usage: install-admin.sh HTTPS_PORT' >&2; exit 1; }
port=$((10#$1))
(( port >= 1024 && port <= 65535 )) || { echo invalid_port >&2; exit 1; }
for tool in python3 openssl systemctl flock sha256sum; do command -v "$tool" >/dev/null; done
package=$(cd -- "$(dirname -- "$0")"; pwd)
cd "$package"
sha256sum -c SHA256SUMS
state=/var/lib/miga-admin
root=/usr/local/lib/miga-admin
config=/etc/miga/config.json
install -d -m 0700 "$state" "$root" "$root/versions"
if [[ -L "$state" || -L "$root" || -L "$root/versions" ]]; then exit 1; fi
exec 9>>/run/miga-admin-install.lock
flock -n 9
identity=$(PYTHONPATH="$package" python3 - "$config" "$port" <<'PY'
from admin_host_ops import InstalledIdentity
from pathlib import Path
import json,sys
path=sys.argv[1]
public,_=InstalledIdentity(path).current()
cfg=json.loads(Path(path).read_text())
first,last=cfg.get('control_ports',[10000,15000])
if first <= int(sys.argv[2]) <= last:
    raise SystemExit("management_port_conflict")
print(public)
PY
)
if [[ -e "$state/installation" ]]; then
    [[ $(cat "$state/installation") = "$identity" ]] || { echo installation_changed >&2; exit 1; }
else
    printf '%s\n' "$identity" > "$state/installation"
fi
if [[ -e "$state/tls-key.pem" || -e "$state/tls.pem" ]]; then
    [[ -f "$state/tls-key.pem" && -f "$state/tls.pem" ]] || { echo incomplete_tls_identity >&2; exit 1; }
else
    tls=$(mktemp -d "$state/tls.XXXXXX")
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -x509 -days 3650 \
        -subj /CN=MIGA-Admin -keyout "$tls/key" -out "$tls/cert" >/dev/null 2>&1
    install -m 0600 "$tls/key" "$state/tls-key.pem"
    install -m 0600 "$tls/cert" "$state/tls.pem"
    rm -f "$tls/key" "$tls/cert"
    rmdir "$tls"
fi
version=$(sha256sum SHA256SUMS | cut -d ' ' -f 1)
target="$root/versions/$version"
if [[ ! -d "$target" ]]; then
    staged=$(mktemp -d "$root/versions/.new.XXXXXX")
    for file in admin_grants.py admin_proof.py admin_rpc.py admin_https.py admin_vpn_ops.py admin_host_ops.py \
        server-lifecycle.py control-ports.py install.sh install-v2.sh update-v2.py prepare-dependencies.sh \
        ServerVersion.inc miga_server SHA256SUMS ADMIN_GRANT_PROTOCOL.md install-admin.sh OpenSSL-LICENSE.txt Noise-C-LICENSE.txt libsodium-LICENSE.txt LICENSE.txt; do
        install -m 0600 "$file" "$staged/$file"
    done
    chmod 0700 "$staged/miga_server"
    mv -T "$staged" "$target"
fi
(cd "$target"; sha256sum -c SHA256SUMS --quiet)
unit=/etc/systemd/system/miga-admin.service
old=$(readlink "$root/current" || true)
previous=$(mktemp)
if [[ -f "$unit" ]]; then cp -p "$unit" "$previous"; fi
rollback() {
    if [[ -n "$old" ]]; then ln -sfn "$old" "$root/current"; fi
    if [[ -s "$previous" ]]; then install -m 0644 "$previous" "$unit"; else rm -f -- "$unit"; fi
    rm -f -- "$previous"
    systemctl daemon-reload
    if [[ -n "$old" ]]; then systemctl restart miga-admin.service; else systemctl stop miga-admin.service || true; fi
}
ln -sfn "$target" "$root/.next"
mv -Tf "$root/.next" "$root/current"
new_unit=$(mktemp /etc/systemd/system/.miga-admin.XXXXXX)
cat > "$new_unit" <<UNIT
[Unit]
Description=MIGA administration
After=network.target
[Service]
Type=simple
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=/usr/bin/python3 $root/current/admin_https.py --state $state --identity-config $config serve --listen 0.0.0.0 --port $port --certificate $state/tls.pem --private-key $state/tls-key.pem --server-cli /usr/local/miga_server --server-config $config --server-package $root/current
UMask=0077
KillMode=control-group
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "$new_unit"
mv -Tf "$new_unit" "$unit"
if ! systemctl daemon-reload || ! systemctl restart miga-admin.service || ! python3 - "$port" "$state/tls.pem" <<'PY'
import hashlib,socket,ssl,sys,time
port=int(sys.argv[1])
expected=hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(sys.argv[2]).read())).digest()
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname=False
ctx.verify_mode=ssl.CERT_NONE
for attempt in range(12):
    try:
        with socket.create_connection(("127.0.0.1",port),1) as connection, ctx.wrap_socket(connection) as tls:
            if hashlib.sha256(tls.getpeercert(binary_form=True)).digest() == expected:
                break
    except OSError:
        pass
    time.sleep(1)
else:
    raise SystemExit("admin_listener_unavailable")
PY
then
    rollback
    echo admin_service_update_failed >&2
    exit 1
fi
systemctl enable miga-admin.service
printf '%s\n' "$port" > "$state/port"
rm -f -- "$previous"
printf 'installation=%s port=%s tls_sha256=' "$identity" "$port"
openssl x509 -in "$state/tls.pem" -outform DER | sha256sum | cut -d ' ' -f 1
