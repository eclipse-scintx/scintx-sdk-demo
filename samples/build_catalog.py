# Copyright (c) 2026 Contributors to the Eclipse Foundation
# SPDX-License-Identifier: EPL-2.0
"""Build the three registry-specific archives and verify their catalog identities."""

import argparse
import base64
import gzip
import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path

SAMPLES = Path(__file__).resolve().parent


def json_bytes(value):
    return (json.dumps(value, indent=2) + "\n").encode()


def zip_bytes(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, data in files.items():
            # Fixed DOS epoch, Unix permissions and stored entries on every OS.
            entry = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    return stream.getvalue()


def theme():
    content_types = """<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="json" ContentType="application/json"/>
  <Default Extension="vsixmanifest" ContentType="text/xml"/>
</Types>
"""
    description = "A plum and lavender dark theme for the OpenJavaesque sample registry."
    manifest = f"""<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
  <Metadata>
    <Identity Language="en-US" Id="openjavaesque-theme" Version="0.0.1" Publisher="scintx-demo"/>
    <DisplayName>OpenJavaesque Theme</DisplayName>
    <Description xml:space="preserve">{description}</Description>
    <Categories>Themes</Categories>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="^1.74.0"/>
      <Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="ui"/>
    </Properties>
  </Metadata>
  <Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation>
  <Dependencies/>
  <Assets><Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/></Assets>
</PackageManifest>
"""
    theme_path = "themes/openjavaesque-color-theme.json"
    package = {
        "name": "openjavaesque-theme",
        "displayName": "OpenJavaesque Theme",
        "version": "0.0.1",
        "publisher": "scintx-demo",
        "description": description,
        "license": "EPL-2.0",
        "engines": {"vscode": "^1.74.0"},
        "categories": ["Themes"],
        "contributes": {
            "themes": [{"label": "OpenJavaesque", "uiTheme": "vs-dark", "path": "./" + theme_path}]
        },
    }
    colors = {
        "editor.background": "#211A2B",
        "editor.foreground": "#F2EAFA",
        "editorCursor.foreground": "#D8B9FF",
        "editor.selectionBackground": "#56396F",
        "activityBar.background": "#39284B",
        "activityBar.foreground": "#F2EAFA",
        "sideBar.background": "#2C2137",
        "statusBar.background": "#39284B",
        "statusBar.foreground": "#F2EAFA",
        "focusBorder": "#D8B9FF",
    }
    tokens = [
        {"name": name, "scope": scope, "settings": settings}
        for name, scope, settings in (
            ("Comments", ["comment"], {"foreground": "#B6A1C5", "fontStyle": "italic"}),
            ("Keywords", ["keyword", "storage.type"], {"foreground": "#D8B9FF"}),
            ("Strings", ["string"], {"foreground": "#B0DEC2"}),
            ("Numbers", ["constant.numeric"], {"foreground": "#F0C6A0"}),
        )
    ]
    theme_data = {"name": "OpenJavaesque", "type": "dark", "colors": colors, "tokenColors": tokens}
    return zip_bytes({
        "[Content_Types].xml": content_types.encode(),
        "extension.vsixmanifest": manifest.encode(),
        "extension/package.json": json_bytes(package),
        "extension/" + theme_path: json_bytes(theme_data),
    })


def node_archive():
    files = {
        "package/package.json": {"name": "node-lode-demo", "version": "0.0.1", "private": True},
        "package/data.json": {"greeting": "Hello from The Node Lode."},
    }
    stream = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=stream, mode="wb", mtime=0, compresslevel=9) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, payload in files.items():
                data = json_bytes(payload)
                member = tarfile.TarInfo(name)
                member.size = len(data)
                member.mode = 0o644
                member.mtime = 0
                archive.addfile(member, io.BytesIO(data))
    return stream.getvalue()


def wheel():
    info = "pip_stop_demo-0.0.1.dist-info/"
    files = {
        "pip_stop_demo/__init__.py": b'''# SPDX-License-Identifier: EPL-2.0
"""A small sample package for The Pip Stop registry."""


def greeting() -> str:
    return "Hello from The Pip Stop!"
''',
        info + "METADATA": b"""Metadata-Version: 2.1
Name: pip-stop-demo
Version: 0.0.1
Summary: An offline upload fixture for The Pip Stop sample registry

""",
        info + "WHEEL": b"""Wheel-Version: 1.0
Generator: SCINTX registry sample
Root-Is-Purelib: true
Tag: py3-none-any
""",
    }
    rows = []
    for name, content in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=")
        rows.append(f"{name},sha256={digest.decode()},{len(content)}\n")
    rows.append(f"{info}RECORD,,\n")
    files[info + "RECORD"] = "".join(rows).encode()
    return zip_bytes(files)


def build_catalog():
    return {
        "java": ("openjavaesque-theme-0.0.1.vsix", theme()),
        "node": ("node-lode-demo-0.0.1.tgz", node_archive()),
        "python": ("pip_stop_demo-0.0.1-py3-none-any.whl", wheel()),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, help="write copies into a new directory")
    args = parser.parse_args()
    catalog = json.loads((SAMPLES / "catalog.json").read_bytes())
    archives = build_catalog()
    for registry, (name, data) in archives.items():
        entries = catalog[registry]
        (filename,) = [item["file"] for item in entries if "file" in item]
        (digest,) = [item["digest"] for item in entries if "digest" in item]
        value = hashlib.new(digest["algorithm"], data).hexdigest()
        if name != filename or value != digest["value"]:
            raise SystemExit(f"{name} differs from its catalog identity")
        if args.output_dir is None and (SAMPLES / name).read_bytes() != data:
            raise SystemExit(f"{name} differs from its generated bytes")
        print(name, digest["algorithm"], value)
    if args.output_dir is not None:
        args.output_dir.mkdir()
        for name, data in archives.values():
            (args.output_dir / name).write_bytes(data)


if __name__ == "__main__":
    main()
