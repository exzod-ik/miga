"""Build the deterministic Linux administration asset consumed by Android."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile


ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "miga_server"
DEPENDENCIES = ROOT / "dependencies"
DISTRIBUTION_NAME = "miga-server-admin-linux-x86_64-qa.tar.gz"
SERVER_FILES = (
    "ADMIN_GRANT_PROTOCOL.md", "ServerVersion.inc", "admin_grants.py",
    "admin_host_ops.py", "admin_https.py", "admin_proof.py", "admin_rpc.py",
    "admin_vpn_ops.py", "install-admin.sh", "install-v2.sh", "install.sh",
    "prepare-dependencies.sh", "update-v2.py",
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical_text(data):
    return data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")


def dependency_license(dependency, member):
    filename = dependency["archive"]
    archive = (DEPENDENCIES / filename).read_bytes()
    if digest(archive) != dependency["sha256"]:
        raise ValueError(f"Dependency archive SHA-256 mismatch: {filename}")
    directory = filename.removesuffix(".tar.gz")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as source:
        with source.extractfile(f"{directory}/{member}") as license_file:
            return canonical_text(license_file.read())


def build(server):
    paths = {name: SERVER / name for name in SERVER_FILES}
    paths.update({name: ROOT / "MIGA Admin" / name for name in ("control-ports.py", "server-lifecycle.py")})
    paths["LICENSE.txt"] = ROOT / "LICENSE.txt"
    paths["OpenSSL-LICENSE.txt"] = ROOT / "MigaInstaller.Wix" / "OpenSSL-LICENSE.txt"
    files = {name: canonical_text(path.read_bytes()) for name, path in paths.items()}
    manifest = json.loads((DEPENDENCIES / "manifest.json").read_text(encoding="utf-8-sig"))
    files["Noise-C-LICENSE.txt"] = dependency_license(manifest["noise_c"], "COPYING")
    files["libsodium-LICENSE.txt"] = dependency_license(manifest["libsodium"], "LICENSE")
    files["miga_server"] = server
    files["SHA256SUMS"] = "".join(
        f"{digest(data)}  {name}\n" for name, data in sorted(files.items())
    ).encode("ascii")

    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name, data in sorted(files.items()):
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                entry.mode = 0o755 if name == "miga_server" or name.endswith(".sh") else 0o644
                archive.addfile(entry, io.BytesIO(data))
    return output.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True, help="Approved Linux x86-64 miga_server ELF")
    parser.add_argument("--server-sha256", required=True, help="Expected SHA-256 of that ELF")
    parser.add_argument("--assets-dir", type=Path, required=True, help="Root passed to -PmigaAdminAssets")
    args = parser.parse_args()

    server = args.server.read_bytes()
    if digest(server) != args.server_sha256.lower():
        parser.error("Server ELF SHA-256 mismatch")
    if server[:6] != b"\x7fELF\x02\x01" or server[18:20] != b"\x3e\x00":
        parser.error("Expected a little-endian Linux x86-64 ELF")
    bundle = build(server)
    output = args.assets_dir / "admin-server"
    output.mkdir(parents=True, exist_ok=True)
    (output / "server-bundle.dat").write_bytes(bundle)
    checksum = f"{digest(bundle)}  {DISTRIBUTION_NAME}\r\n"
    (output / "SHA256SUMS").write_bytes(checksum.encode("ascii"))
    print(checksum.rstrip())


if __name__ == "__main__":
    main()
