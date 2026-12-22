"""Build a private amd64 test archive without access to a Docker daemon."""
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile

# crane pull --platform linux/amd64 cgr.dev/shebash.io/static@sha256:a85d6ec120044bf79dafa532c6f974930a067cb24d6fa22a4774a0acb8ad4f49 target/p2/base.tar
CONFIG = "429968fc6f86285e046ef61d8098d6a1ddcd08549ee877e6df8d749b946ec6ce"
LAYERS = ("ff2ef3cdcf7b5e6294f86c1d3a955fc8ce995def31015307d0b0e20fdf463f26",
          "1dd53305976d0922727cd231d96ba63aff8c57a48b80464b12de2c3e38b56f22")
BINARY = Path("target/debug/sbx-cluster")


def add(tar, name, data, mode=0o644):
    info = tarfile.TarInfo(name)
    info.size, info.mode = len(data), mode
    tar.addfile(info, io.BytesIO(data))


def checked(tar, name, digest):
    data = tar.extractfile(name).read()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("base digest mismatch")
    return data


def runtime():
    # Only the just-built binary and the distribution's installed SSH client
    # and required shared libraries enter the runtime layer.
    files = {"usr/bin/sbx-cluster": BINARY, "usr/bin/ssh": Path("/usr/bin/ssh")}
    for binary in list(files.values()):
        output = subprocess.check_output(["ldd", str(binary)], text=True)
        if "not found" in output:
            raise RuntimeError("missing shared library")
        for path in re.findall(r"(/[^ ]+) \(0x", output):
            lib = Path(path)
            if not lib.resolve().is_relative_to("/usr/lib"):
                raise ValueError("unexpected library path")
            # The approved static base symlinks both lib and lib64 to usr/lib.
            files["usr/lib/" + str(lib.relative_to(Path(lib.parts[0], lib.parts[1])))] = lib
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        # Chainguard static has the nonroot passwd entry but uses musl's
        # "compat". The lab OpenSSH client uses glibc, with files-only NSS.
        add(tar, "etc/nsswitch.conf", b"passwd: files\ngroup: files\nhosts: files\n")
        for name, source in sorted(files.items()):
            add(tar, name, source.read_bytes(), 0o555)
    return buf.getvalue()


def build():
    with tarfile.open("target/p2/base.tar") as base, tarfile.open("cluster.tar", "w") as out:
        config = json.loads(checked(base, "sha256:" + CONFIG, CONFIG))
        names = []
        for digest in LAYERS:
            name = digest + ".tar.gz"
            add(out, name, checked(base, name, digest))
            names.append(name)
        layer = runtime()
        add(out, "cluster.tar", layer)
        config["rootfs"]["diff_ids"].append("sha256:" + hashlib.sha256(layer).hexdigest())
        config["config"] = {"User": "65532:65532", "Entrypoint": ["/bin/sbx-cluster"]}
        config["history"].append({"created_by": "SBX isolated lab runtime"})
        data = json.dumps(config).encode()
        cfg = hashlib.sha256(data).hexdigest() + ".json"
        add(out, cfg, data)
        add(out, "manifest.json", json.dumps([{"Config": cfg, "Layers": names + ["cluster.tar"],
                                               "RepoTags": ["localhost/sbx/cluster:p2"]}]).encode())


if __name__ == "__main__":
    build()
