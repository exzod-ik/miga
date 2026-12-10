import argparse
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import uuid
import zipfile


ROOT = Path(__file__).resolve().parents[2]
BINARY = Path("/usr/local/miga_server")
CONFIG = Path("/etc/miga/config.json")
UNIT = Path("/etc/systemd/system/miga_server.service")
IDENTITY = Path("/var/lib/miga/identity")
SERVICE = UNIT.name


def run(*args, timeout=30):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"{Path(args[0]).name} failed with exit code {result.returncode}")
    return result.stdout.strip()


def admin(*args):
    result = json.loads(run(str(BINARY), *args, "--json"))
    if isinstance(result, dict) and "error" in result:
        raise RuntimeError(f"Server rejected {args[0]} {args[1]}")
    return result


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def ready(timeout=40):
    deadline = time.monotonic() + timeout
    last_pid = None
    consecutive = 0
    while time.monotonic() < deadline:
        try:
            run("systemctl", "is-active", SERVICE, timeout=4)
            pid = run("systemctl", "show", SERVICE, "-p", "MainPID", "--value", timeout=4)
            require(int(pid) > 0 and admin("client", "capabilities")["add_request_id"], "Admin socket unavailable")
        except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired):
            pid = None
        consecutive = consecutive + 1 if pid and pid == last_pid else int(bool(pid))
        if consecutive == 4:
            return
        last_pid = pid
        time.sleep(1)
    raise RuntimeError("Service did not stay active with a working admin socket")


def package(apk, stage):
    with zipfile.ZipFile(apk) as archive:
        blob = archive.read("assets/vpn-server/server-bundle.dat")
        expected = archive.read("assets/vpn-server/SHA256SUMS").split()[0].decode("ascii")
    require(hashlib.sha256(blob).hexdigest() == expected, "APK Linux bundle hash differs")
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        for entry in archive:
            require(entry.isfile() and entry.name == Path(entry.name).name and entry.name not in (".", ".."),
                    "Unexpected bundle member")
            with archive.extractfile(entry) as source, (stage / entry.name).open("xb") as target:
                shutil.copyfileobj(source, target)
            (stage / entry.name).chmod(entry.mode & 0o755)
    for line in (stage / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, name = line.split("  ", 1)
        require(name == Path(name).name and (stage / name).is_file(), "Invalid bundle checksum entry")
        require(hashlib.sha256((stage / name).read_bytes()).hexdigest() == digest, f"Hash differs for {name}")
    return hashlib.sha256((stage / "miga_server").read_bytes()).hexdigest()


def validate_install(address, expected):
    ready()
    require(run("systemctl", "is-enabled", SERVICE) == "enabled", "Service is not enabled")
    require(hashlib.sha256(BINARY.read_bytes()).hexdigest() == expected, "Installed ELF differs from APK")
    require(json.loads(CONFIG.read_text())["host"] == address, "Wrong advertised IPv4")
    for path in (CONFIG, IDENTITY):
        require(stat.S_IMODE(path.stat().st_mode) == 0o600, f"Unexpected mode for {path.name}")
    run("ip", "link", "show", "dev", "tun_miga")
    sockets = run("ss", "-H", "-lunp")
    require(sum("miga_server" in line for line in sockets.splitlines()) >= 2, "Missing UDP listeners")
    require(not any(Path("/tmp").glob("miga-vpn-install-*")), "Android upload staging remains")
    print("PASS Linux service, autostart, admin socket, TUN, UDP, ELF and file modes", flush=True)


def register_clients(output):
    def add(name, request):
        return admin("client", "add", "--name", name, "--limit", "1", "--request-id", request)

    def rows():
        result = admin("client", "list")
        return result if isinstance(result, list) else result["clients"]

    generated = {}
    for client in ("windows", "android"):
        name = f"MIGA-E2E-{client}"
        request = uuid.uuid4().hex
        reply = add(name, request)
        require(add(name, request) == reply, "Repeated invitation request changed the credential")
        invitation = reply["versioned_invitation"]
        require(invitation.startswith("miga2:"), "Unexpected invitation encoding")
        (output / f"{client}.miga").write_text(invitation + "\n", encoding="ascii")
        generated[client] = reply["id"]
    disposable = add("MIGA-E2E-revoke", uuid.uuid4().hex)["id"]
    require(admin("client", "revoke", "--id", disposable)["ok"], "Revocation failed")
    require(all(row["id"] != disposable for row in rows()), "Revoked client is still listed")
    initial = admin("settings", "get")["max_sessions"]
    updated = 16 if initial != 16 else 24
    require(admin("settings", "set", "--max-sessions", str(updated))["max_sessions"] == updated, "Settings update failed")
    run("systemctl", "restart", SERVICE, timeout=45)
    ready()
    require(admin("settings", "get")["max_sessions"] == updated, "Settings were lost after restart")
    require(set(generated.values()).issubset(row["id"] for row in rows()), "Client registration was lost after restart")
    require(admin("settings", "set", "--max-sessions", str(initial))["max_sessions"] == initial, "Settings restore failed")
    print("PASS Linux issuance, idempotency, revocation, configuration and restart persistence", flush=True)


def main():
    parser = argparse.ArgumentParser(description="Run only on a disposable Linux MIGA test server.")
    parser.add_argument("apk", type=Path)
    parser.add_argument("host", type=ipaddress.IPv4Address)
    parser.add_argument("invitation_directory", type=Path)
    parser.add_argument("--installed-by-android", action="store_true")
    parser.add_argument("--update", action="store_true", help="Run the production updater on the installed fixture")
    args = parser.parse_args()
    require(os.name == "posix" and os.geteuid() == 0 and os.uname().machine == "x86_64", "Linux x86-64 and root required")
    address = str(args.host)
    interfaces = json.loads(run("ip", "-j", "-4", "address", "show"))
    require(any(info["local"] == address for interface in interfaces for info in interface["addr_info"]),
            "The advertised IPv4 must be assigned to the disposable VM")
    if not args.installed_by_android:
        require(not any(os.path.lexists(path) for path in (CONFIG, BINARY, UNIT, IDENTITY)), "MIGA already exists on the target")
    os.umask(0o077)
    args.invitation_directory.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="miga-e2e-") as temporary:
        stage = Path(temporary)
        expected = package(args.apk, stage)
        if not args.installed_by_android:
            run("bash", str(stage / "install.sh"), "--protocol-v2", address, "", timeout=450)
        validate_install(address, expected)
        register_clients(args.invitation_directory)
        if args.update:
            shutil.copyfile(ROOT / "miga_server" / "update-v2.py", stage / "update-v2.py")
            run("python3", str(stage / "update-v2.py"), address, timeout=650)
            validate_install(address, expected)
            clients = admin("client", "list")
            rows = clients if isinstance(clients, list) else clients["clients"]
            require({"MIGA-E2E-windows", "MIGA-E2E-android"}.issubset(row["name"] for row in rows),
                    "Clients did not survive update")
            print("PASS Linux in-place update retains clients", flush=True)


if __name__ == "__main__":
    main()
