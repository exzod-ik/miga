"""Exercise offline CLI compatibility and the live-server requirement for explicit roles."""
import base64
import concurrent.futures
import fcntl
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory() as scratch:
    config = Path(scratch) / "config.json"
    directory = Path(scratch) / "state"
    settings = dict(protocol=2, host="192.0.2.1", state_directory=str(directory), control_ports=[11000, 11100])
    config.write_text(json.dumps(settings))

    def invoke(*arguments, ok=True):
        result = subprocess.run([binary, "client", *arguments, "--config", str(config), "--json"],
                                capture_output=True, timeout=20)
        assert (result.returncode == 0) == ok, (arguments[0], result.returncode)
        return json.loads(result.stdout) if result.stdout else {}

    directory.mkdir(mode=0o700)
    database = directory / "clients.sqlite3"
    legacy_id = os.urandom(16)
    legacy_cli_id = base64.urlsafe_b64encode(legacy_id).decode().rstrip("=")
    with sqlite3.connect(database) as db:
        db.execute("CREATE TABLE clients(id BLOB PRIMARY KEY,secret BLOB NOT NULL,name TEXT NOT NULL,"
                   "max_connections INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0)")
        db.execute("INSERT INTO clients VALUES(?,?,?,?,1)", (os.urandom(16), os.urandom(32), "Existing", 1))
        db.execute("INSERT INTO clients VALUES(?,?,?,?,0)", (legacy_id, os.urandom(32), "Legacy", 1))
        db.execute("CREATE TABLE client_issuances(server_key TEXT NOT NULL,request TEXT NOT NULL,client BLOB NOT NULL "
                   "UNIQUE REFERENCES clients(id),name TEXT NOT NULL,lim INTEGER NOT NULL,host TEXT NOT NULL,"
                   "first_port INTEGER NOT NULL,last_port INTEGER NOT NULL,PRIMARY KEY(server_key,request))")
        db.execute("INSERT INTO client_issuances VALUES(?,?,?,?,?,?,?,?)",
                   ("old-server", "ef" * 16, legacy_id, "Legacy", 1, "192.0.2.1", 11000, 11100))
    database.chmod(0o600)
    role_commands = [
        ("add", "--name", "Legacy", "--limit", "1", "--role", "admin"),
        ("add", "--request-id", "cd" * 16, "--name", "Legacy", "--limit", "1", "--role", "admin"),
        ("update", "--id", legacy_cli_id, "--name", "Changed", "--limit", "2", "--role", "admin"),
        ("update", "--id", legacy_cli_id, "--role", "user"),
    ]
    socket_path = directory / "admin.sock"
    original_db = database.read_bytes()
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as old_daemon:
        assert db.execute("SELECT count(*) FROM clients").fetchone() == (2,)
        assert not socket_path.exists()
        for operation in role_commands:
            assert invoke(*operation, ok=False)["error"] == "admin_connection_unavailable"
        assert database.read_bytes() == original_db and not (directory / "identity").exists()
        old_daemon.bind(str(socket_path))
        assert invoke(*role_commands[2], ok=False)["error"] == "admin_connection_unavailable"
        old_daemon.listen(1)
        old_daemon.settimeout(5)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            for operation in role_commands:
                result = pool.submit(invoke, *operation, ok=False)
                connection, _ = old_daemon.accept()
                with connection:
                    command = json.loads(connection.recv(4096))
                    expected = "add_once" if "--request-id" in operation else operation[0]
                    assert command["scope"] == "client_roles" and command["operation"] == expected
                    connection.sendall(b'{"error":"unknown_scope"}')
                assert result.result(timeout=5)["error"] == "client_roles_unavailable"
        socket_path.unlink()
        assert invoke(*role_commands[2], ok=False)["error"] == "admin_connection_unavailable"
    assert database.read_bytes() == original_db and not (directory / "identity").exists()
    db.close()

    capabilities = invoke("capabilities")
    assert capabilities["add_request_id"] is True and capabilities["client_roles"] is True
    assert invoke("list", "--page")["clients"][0]["role"] == "user"
    assert invoke("revoke", "--id", legacy_cli_id)["ok"]
    args = ["add", "--request-id", "ab" * 16, "--name", "Device", "--limit", "1"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(lambda _: invoke(*args), range(24)))
    assert len(invoke("list")) == 1 and invoke("list")[0]["role"] == "user" and all(x == results[0] for x in results)
    def fields(invitation):
        assert invitation.startswith("miga2:")
        value = invitation[6:]
        return json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))

    legacy = fields(results[0]["invitation"])
    modern = fields(results[0]["versioned_invitation"])
    assert "protocol" not in legacy and modern.pop("protocol") == "2.1" and modern == legacy
    assert "role" not in legacy
    client = results[0]["id"]
    settings["control_ports"] = [12000, 12100]
    config.write_text(json.dumps(settings))
    assert invoke(*args) == results[0]
    for field, value in [("--name", "Other"), ("--limit", "2")]:
        other = args.copy()
        other[other.index(field) + 1] = value
        assert invoke(*other, ok=False)["error"] == "request_conflict"
    state_before = database.read_bytes()
    assert invoke("update", "--id", client, "--role", "admin", ok=False)["error"] == "admin_connection_unavailable"
    for role in ["user", "admin"]:
        assert invoke(*args, "--role", role, ok=False)["error"] == "admin_connection_unavailable"
    assert database.read_bytes() == state_before
    assert invoke("update", "--id", client, "--name", "Renamed", "--limit", "3")["ok"]
    assert invoke(*args) == results[0]
    row, = invoke("list")
    assert row["name"] == "Renamed" and row["limit"] == 3 and row["role"] == "user"
    assert invoke("revoke", "--id", client)["ok"]
    assert invoke(*args, ok=False)["error"] == "client_revoked"
    assert invoke("list") == []
    assert invoke("update", "--id", client, "--role", "ADMIN", ok=False)["error"] == "invalid_role"
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert invoke("add", "--name", "Blocked", "--limit", "1", ok=False)["error"] == "admin_connection_unavailable"
    finally:
        os.close(descriptor)
    assert invoke("list") == []

    old_issuance = invoke("add", "--name", "Old", "--limit", "1")
    settings["control_ports"] = [12000, 12001]
    config.write_text(json.dumps(settings))
    narrow_issuance = invoke("add", "--name", "Old", "--limit", "1")
    assert old_issuance["id"] != narrow_issuance["id"]
    assert "protocol" not in fields(narrow_issuance["invitation"])
    assert fields(narrow_issuance["versioned_invitation"])["protocol"] == "2.0"
    for value in ["", "ab", "AB" * 16, "x" * 32]:
        bad = args.copy()
        bad[2] = value
        invoke(*bad, ok=False)
    with sqlite3.connect(directory / "clients.sqlite3") as db:
        assert db.execute("SELECT count(*) FROM clients").fetchone()[0] == 5
        assert db.execute("SELECT revoked FROM clients WHERE name=?", ("Existing",)).fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM client_issuances").fetchone()[0] == 2
        assert os.stat(directory / "clients.sqlite3").st_mode & 0o077 == 0
print("PASS: old daemon before and after bind, unchanged database, offline compatibility, 24 repeats and revoke")
