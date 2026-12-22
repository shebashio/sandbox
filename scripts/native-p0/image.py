"""Build an offline single-layer Docker archive for the lab nodes' private CRI."""
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path


def add(tar, name, src, length, mode):
    member = tarfile.TarInfo(name)
    member.size = length
    member.mode = mode
    member.uid = member.gid = 107
    tar.addfile(member, src)


def metadata(tar, name, data):
    body = json.dumps(data).encode()
    add(tar, name, io.BytesIO(body), len(body), 0o644)


def build(tag, files):
    layer = Path(f"{tag}.layer")
    with tarfile.open(layer, "w") as tar:
        for pair in files:
            name, source = pair.split("=", 1)
            path = Path(source)
            with path.open("rb") as f:
                add(tar, name, f, path.stat().st_size, 0o644 if name.startswith("disk/") else 0o755)
    with layer.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    with tarfile.open(f"{tag}.tar", "w") as tar:
        metadata(tar, "config.json", {"architecture": "amd64", "os": "linux",
                 "config": {"User": "107:107", "Entrypoint": ["/bin/lab"]},
                 "rootfs": {"type": "layers", "diff_ids": ["sha256:" + digest]}})
        metadata(tar, "manifest.json", [{"Config": "config.json", "Layers": ["layer.tar"],
                 "RepoTags": [f"localhost/sbx/{tag}:p0"]}])
        tar.add(layer, arcname="layer.tar")
    layer.unlink()


if __name__ == "__main__":
    build(sys.argv[1], sys.argv[2:])
