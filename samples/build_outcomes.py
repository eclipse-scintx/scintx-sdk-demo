# SPDX-License-Identifier: EPL-2.0
"""Regenerate the four npm archives and their exact-byte identities."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile


SAMPLES = Path(__file__).resolve().parent
ACTIONS = ("allow", "review", "deny", "defer")
VERSION = "1.0.0"


def build_archive(name):
    manifest = {"name": name, "version": VERSION, "private": True, "license": "EPL-2.0",
                "description": "SCINTX local registry demonstration package."}
    content = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    member = tarfile.TarInfo("package/package.json")
    member.size = len(content)
    member.mode = 0o644
    member.mtime = 0
    stream = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0, compresslevel=9) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            archive.addfile(member, io.BytesIO(content))
    return stream.getvalue()


def main():
    samples = []
    for action in ACTIONS:
        name = "scintx-demo-" + action
        filename = f"{name}-{VERSION}.tgz"
        data = build_archive(name)
        (SAMPLES / filename).write_bytes(data)
        sample = {"action": action, "purl": f"pkg:npm/{name}@{VERSION}", "file": filename}
        for algorithm in ("sha256", "sha384", "sha512"):
            sample[algorithm] = hashlib.new(algorithm, data).hexdigest()
        samples.append(sample)
    (SAMPLES / "outcomes.json").write_text(json.dumps({"samples": samples}, indent=2) + "\n",
                                           encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
