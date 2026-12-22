"""Private, offline-at-runtime agent disks for the amd64 KubeVirt lab."""
import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
LOCK = json.loads((HERE / "agents.lock.json").read_bytes())


def package(name):
    pin = LOCK[name]
    archive = Path(name + ".tgz")
    if not archive.exists():
        subprocess.run(["curl", "-q", "--proto", "=https", "--fail", "--silent", "--show-error",
                        "--max-time", "240", "-o", str(archive), "https://registry.npmjs.org/" + pin["path"]],
                       check=True)
    with archive.open("rb") as f:
        digest = hashlib.file_digest(f, "sha512").digest()
    if "sha512-" + base64.b64encode(digest).decode() != pin["integrity"]:
        raise ValueError("unexpected vendor package digest for " + name)
    return tarfile.open(archive, "r:gz")


def copy_file(tar, member, root, name, executable=False):
    if not member.isfile() or member.size > 512 << 20:
        raise ValueError("invalid package member")
    dest = root / name
    if not dest.resolve().is_relative_to(root):
        raise ValueError("unexpected package path")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tar.extractfile(member) as src, dest.open("xb") as out:
        shutil.copyfileobj(src, out)
    dest.chmod(0o555 if executable else 0o444)


def stage(agent, root):
    # No archive-controlled links, file modes, ownership or lifecycle scripts.
    with package(agent) as tar:
        for entry in tar:
            path = Path(entry.name)
            if path.parent == Path("package") and path.name.upper().startswith(("LICENSE", "NOTICE")):
                copy_file(tar, entry, root, path.name)
            elif agent == "claude" and entry.name == "package/claude":
                copy_file(tar, entry, root, "bin/claude", True)
            elif agent == "codex" and entry.name.startswith("package/vendor/x86_64-unknown-linux-musl/"):
                if not entry.isdir():
                    dest = Path(*path.parts[3:])
                    copy_file(tar, entry, root, dest, bool(entry.mode & 0o111))
            elif agent == "gemini" and not entry.isdir() and (
                    entry.name.startswith("package/bundle/") or entry.name == "package/package.json"):
                copy_file(tar, entry, root, path.relative_to("package"))
    if agent == "gemini":
        with package("node") as tar:
            copy_file(tar, tar.getmember("package/bin/node"), root, "bin/node", True)
            copy_file(tar, tar.getmember("package/LICENSE"), root, "NODE-LICENSE")
        launcher = root / "bin/gemini"
        launcher.write_text('#!/bin/sh\nexec /opt/sbx/bin/node /opt/sbx/bundle/gemini.js "$@"\n')
        launcher.chmod(0o555)
    if not (root / "bin" / agent).is_file():
        raise RuntimeError("missing executable")
    for path in root.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)
    root.chmod(0o755)


def build(agent):
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as scratch:
        root = Path(scratch) / "root"
        root.mkdir()
        stage(agent, root)
        total = sum(p.stat().st_size for p in root.rglob("*"))
        disk = root.parent / "disk.img"
        size = (total >> 20) + 72
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-O", "^has_journal", "-m", "0",
                        "-d", str(root), "-L", "SBXAGENT", "-F", str(disk), f"{size}M"], check=True)
        subprocess.run(["python3", str(HERE.parent / "native-p0/image.py"),
                        "agent-" + agent, "disk/disk.img=" + str(disk)], check=True)


if __name__ == "__main__":
    for template in ("codex", "claude", "gemini"):
        build(template)
