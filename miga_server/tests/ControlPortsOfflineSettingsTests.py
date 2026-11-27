"""Linux integration check. Run as root under an isolated /run mount namespace."""
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch


def run(binary, root):
    repository = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("control_ports", repository / "MIGA Admin" / "control-ports.py")
    ports = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ports)
    ports.BINARY = binary
    ports.CONFIG = root / "config.json"
    ports.PROC = root / "proc"
    assert ports.supports_port_changes(), "The Linux server binary lacks the new settings lock"

    state = root / "state"
    state.mkdir(mode=0o700)
    (ports.PROC / "net").mkdir(parents=True)
    for table in ("udp", "udp6"):
        (ports.PROC / "net" / table).write_text("header\n")
    ports.CONFIG.write_bytes(ports.blob({
        "protocol": 2, "host": "192.0.2.10", "state_directory": str(state),
        "control_ports": [10000, 15000], "max_sessions": 64,
    }))
    command = [str(binary), "settings", "set", "--max-sessions", "96", "--config", str(ports.CONFIG)]

    def change_limit():
        return subprocess.run(command, capture_output=True, text=True, check=False)

    # A real stopped-server command initializes the local identity and invitation DB.
    assert change_limit().returncode == 0
    assert json.loads(ports.CONFIG.read_bytes())["max_sessions"] == 96
    original_write = ports.atomic_write

    def compete(path, data, metadata):
        if path == ports.CONFIG:
            rival = change_limit()
            assert rival.returncode != 0 and "settings_update_busy" in rival.stdout + rival.stderr
        original_write(path, data, metadata)

    with ports.LOCK.open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with patch.object(ports, "service", return_value=(False, 0)), patch.object(ports, "atomic_write", side_effect=compete):
            digest = ports.digest_of(ports.CONFIG.read_bytes())
            result = ports.run("apply", digest, (16000, 16001))
            assert result["status"] == "applied", result
        assert json.loads(ports.CONFIG.read_bytes())["max_sessions"] == 96
    ports.journal_path().write_bytes(b"{}")
    blocked = change_limit()
    assert blocked.returncode != 0 and "control_port_recovery_required" in blocked.stdout + blocked.stderr
    refused = subprocess.run([str(binary), "--config", str(ports.CONFIG)],
                             capture_output=True, text=True, check=False, timeout=5)
    assert refused.returncode != 0 and "control_port_recovery_required" in refused.stderr
    ports.journal_path().unlink()
    command[4] = "80"
    assert change_limit().returncode == 0
    final = json.loads(ports.CONFIG.read_bytes())
    assert final["control_ports"] == [16000, 16001] and final["max_sessions"] == 80
    print("PASS real offline settings set shares the port lock and stops for a pending journal")


if __name__ == "__main__":
    import sys

    binary = Path(os.environ["MIGA_TEST_SERVER_BINARY"]).resolve(strict=True)
    if len(sys.argv) == 2:
        root = Path(sys.argv[1])
        # Fail before touching /run unless it is the bind mount created in our namespace.
        assert Path("/run/.miga-offline-test").samefile(root / "run" / ".miga-offline-test")
        run(binary, root)
    else:
        with tempfile.TemporaryDirectory(prefix="miga-offline-") as tmp:
            root = Path(tmp)
            (root / "run").mkdir()
            (root / "run" / ".miga-offline-test").touch()
            subprocess.run([
                "unshare", "--mount", "--propagation", "private", "sh", "-ec",
                'mount --bind "$1/run" /run; exec "$2" "$3" "$1"',
                "sh", str(root), sys.executable, str(Path(__file__).resolve()),
            ], check=True)
