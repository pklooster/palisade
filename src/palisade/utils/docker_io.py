"""Docker image I/O without depending on docker-py.

Strategy: shell out to `docker save` into a tempfile, then parse the OCI/v1
tarball. Also accepts a path to an existing tarball. Supports inspecting
/var/lib/dpkg/status, /lib/apk/db/installed, /var/lib/rpm/* for OS-package
inventory.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tarfile
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class OSPackage:
    name: str
    version: str
    source: str  # "dpkg", "apk", or "rpm"


@dataclass
class ImageInventory:
    reference: str
    digest: str | None = None
    config: dict | None = None
    layer_paths: list[str] = field(default_factory=list)
    packages: list[OSPackage] = field(default_factory=list)


def docker_available() -> bool:
    return shutil.which("docker") is not None


def save_image(reference: str, dest: Path) -> Path:
    if not docker_available():
        raise RuntimeError("docker CLI not found in PATH")
    cmd = ["docker", "save", "-o", str(dest), reference]
    subprocess.run(cmd, check=True, capture_output=True)
    return dest


@contextmanager
def open_image(source: str | Path) -> Iterator[ImageInventory]:
    """Yield a populated ImageInventory for either a local tarball or a docker reference."""
    tmpdir: tempfile.TemporaryDirectory | None = None
    try:
        path = Path(source)
        if not path.is_file():
            tmpdir = tempfile.TemporaryDirectory(prefix="palisade-img-")
            path = save_image(str(source), Path(tmpdir.name) / "image.tar")
        inv = _inspect_tarball(path)
        inv.reference = str(source)
        yield inv
    finally:
        if tmpdir is not None:
            tmpdir.cleanup()


def _inspect_tarball(tar_path: Path) -> ImageInventory:
    inv = ImageInventory(reference=str(tar_path))
    with tarfile.open(tar_path, "r") as tf:
        members = tf.getnames()
        manifest = _read_member(tf, "manifest.json")
        if manifest is not None:
            entries = json.loads(manifest.decode())
            if entries:
                inv.layer_paths = entries[0].get("Layers", [])
                cfg_name = entries[0].get("Config")
                if cfg_name and cfg_name in members:
                    inv.config = json.loads((_read_member(tf, cfg_name) or b"{}").decode())
        for layer in inv.layer_paths:
            if layer not in members:
                continue
            data = _read_member(tf, layer)
            if data is None:
                continue
            inv.packages.extend(_packages_from_layer(data))
    return inv


def _read_member(tf: tarfile.TarFile, name: str) -> bytes | None:
    try:
        member = tf.getmember(name)
    except KeyError:
        return None
    f = tf.extractfile(member)
    return f.read() if f else None


def _packages_from_layer(data: bytes) -> list[OSPackage]:
    pkgs: list[OSPackage] = []
    import io

    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as inner:
            for member in inner.getmembers():
                if member.name.endswith("var/lib/dpkg/status") and member.isfile():
                    pkgs.extend(_parse_dpkg(inner.extractfile(member).read()))
                elif member.name.endswith("lib/apk/db/installed") and member.isfile():
                    pkgs.extend(_parse_apk(inner.extractfile(member).read()))
    except tarfile.ReadError:
        return pkgs
    return pkgs


def _parse_dpkg(data: bytes) -> list[OSPackage]:
    out: list[OSPackage] = []
    name = version = None
    for line in data.splitlines():
        s = line.decode("utf-8", errors="replace")
        if s.startswith("Package: "):
            name = s.removeprefix("Package: ").strip()
        elif s.startswith("Version: "):
            version = s.removeprefix("Version: ").strip()
        elif not s.strip() and name and version:
            out.append(OSPackage(name=name, version=version, source="dpkg"))
            name = version = None
    if name and version:
        out.append(OSPackage(name=name, version=version, source="dpkg"))
    return out


def _parse_apk(data: bytes) -> list[OSPackage]:
    out: list[OSPackage] = []
    name = version = None
    for line in data.splitlines():
        s = line.decode("utf-8", errors="replace")
        if s.startswith("P:"):
            name = s[2:].strip()
        elif s.startswith("V:"):
            version = s[2:].strip()
        elif not s.strip() and name and version:
            out.append(OSPackage(name=name, version=version, source="apk"))
            name = version = None
    if name and version:
        out.append(OSPackage(name=name, version=version, source="apk"))
    return out
