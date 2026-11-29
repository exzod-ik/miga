"""Exercise the production administrative CLI on a fresh, private, offline installation."""
import concurrent.futures
import json
import os
from pathlib import Path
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
    with sqlite3.connect(database) as db:
        db.execute("CREATE TABLE clients(id BLOB PRIMARY KEY,secret BLOB NOT NULL,name TEXT NOT NULL,"
                   "max_connections INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0)")
        db.execute("INSERT INTO clients VALUES(?,?,?,?,1)", (os.urandom(16), os.urandom(32), "Existing", 1))
    database.chmod(0o600)
    assert invoke("capabilities")["add_request_id"] is True
    args = ["add", "--request-id", "ab" * 16, "--name", "Device", "--limit", "1"]
    # Every call runs a separate process and opens its own SQLite connection.
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(lambda _: invoke(*args), range(24)))
    assert len(invoke("list")) == 1 and all(x == results[0] for x in results)
    assert results[0]["invitation"].startswith("miga2:")
    client = results[0]["id"]
    settings["control_ports"] = [12000, 12100]
    config.write_text(json.dumps(settings))
    assert invoke(*args) == results[0]
    for field, value in [("--name", "Other"), ("--limit", "2")]:
        other = args.copy()
        other[other.index(field) + 1] = value
        assert invoke(*other, ok=False)["error"] == "request_conflict"
    assert invoke("update", "--id", client, "--name", "Renamed", "--limit", "3")["ok"]
    assert invoke(*args) == results[0]
    assert invoke("list")[0]["name"] == "Renamed"
    assert invoke("revoke", "--id", client)["ok"]
    assert invoke(*args, ok=False)["error"] == "client_revoked"
    assert invoke("list") == []
    assert invoke("add", "--name", "Old", "--limit", "1")["id"] != invoke("add", "--name", "Old", "--limit", "1")["id"]
    for value in ["", "ab", "AB" * 16, "x" * 32]:
        bad = args.copy()
        bad[2] = value
        invoke(*bad, ok=False)
    with sqlite3.connect(directory / "clients.sqlite3") as db:
        assert db.execute("SELECT count(*) FROM clients").fetchone()[0] == 4
        assert db.execute("SELECT revoked FROM clients WHERE name=?", ("Existing",)).fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM client_issuances").fetchone()[0] == 1
        assert os.stat(directory / "clients.sqlite3").st_mode & 0o077 == 0
print("PASS: capability, 24 concurrent calls, process restart, original endpoint, conflicts, updates, revoke, legacy, invalid ID, counts and permissions")
