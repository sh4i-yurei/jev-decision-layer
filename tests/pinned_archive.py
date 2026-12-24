"""Install a hash-pinned test archive through a safe, atomic extraction."""

import hashlib
import os
import shutil
import tarfile
import tempfile
import urllib.request
from pathlib import Path


def install(url, sha256, name, label, cache_root=None) -> Path:
    if cache_root is not None:
        root = Path(cache_root)
    elif os.environ.get("JEV_PG_CACHE"):
        root = Path(os.environ["JEV_PG_CACHE"])
    elif os.environ.get("XDG_CACHE_HOME"):
        root = Path(os.environ["XDG_CACHE_HOME"]) / "jev-decision-layer"
    else:
        root = Path.home() / ".cache" / "jev-decision-layer"
    folder = root / f"{name}-{sha256[:12]}"
    if folder.exists():
        return folder
    root.mkdir(parents=True, exist_ok=True)
    download = None
    staging = None
    try:
        handle, path = tempfile.mkstemp(dir=root, prefix=".download-")
        download = Path(path)
        digest = hashlib.sha256()
        with (
            os.fdopen(handle, "wb") as out,
            urllib.request.urlopen(url, timeout=120) as response,
        ):
            while chunk := response.read(1 << 20):
                digest.update(chunk)
                out.write(chunk)
        actual = digest.hexdigest()
        if actual != sha256:
            raise RuntimeError(
                f"{label} {url} has SHA-256 {actual}, but the pin is {sha256}"
            )
        staging = Path(tempfile.mkdtemp(dir=root, prefix=".extract-"))
        with tarfile.open(download) as archive:
            archive.extractall(staging, filter="data")
        try:
            os.rename(staging, folder)
        except OSError:
            if not folder.exists():
                raise
        else:
            staging = None
        return folder
    finally:
        if download is not None:
            download.unlink(missing_ok=True)
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
