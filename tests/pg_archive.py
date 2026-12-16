"""Get the PostgreSQL programs the tests run, from one pinned release archive.

The archive is theseus-rs's own 18.7.0 build. It bundles every library its
programs need except glibc, so it starts on any Linux with glibc 2.36 or newer,
including runners whose libxml2 has a different file name. It is refused
unless its SHA-256 matches the pin, and it is cached so it is fetched once.
Setting JEV_PG_BINDIR to a folder that holds the programs skips the download.

A move to a newer PostgreSQL changes PG_URL, PG_SHA256 and PG_TOP together.
"""

import hashlib
import os
import shutil
import tarfile
import tempfile
import urllib.request
from pathlib import Path

PG_URL = "https://github.com/theseus-rs/postgresql-binaries/releases/download/18.7.0/postgresql-18.7.0-x86_64-unknown-linux-gnu.tar.gz"
PG_SHA256 = "53ca01952cb581145e4fb16b6b3b675da345a82879f350707b9f65863a0642f4"
PG_TOP = "postgresql-18.7.0-x86_64-unknown-linux-gnu"


def bindir(url=PG_URL, sha256=PG_SHA256, top=PG_TOP, cache_root=None) -> Path:
    """Return the folder holding initdb, pg_ctl, postgres and pg_dump."""
    local = os.environ.get("JEV_PG_BINDIR")
    if local:
        folder = Path(local)
        for program in ("initdb", "pg_ctl", "postgres"):
            if not (folder / program).exists():
                raise RuntimeError(
                    f"JEV_PG_BINDIR folder {folder} has no {program} program"
                )
        return folder

    if cache_root is not None:
        root = Path(cache_root)
    elif os.environ.get("JEV_PG_CACHE"):
        root = Path(os.environ["JEV_PG_CACHE"])
    elif os.environ.get("XDG_CACHE_HOME"):
        root = Path(os.environ["XDG_CACHE_HOME"]) / "jev-decision-layer"
    else:
        root = Path.home() / ".cache" / "jev-decision-layer"
    install = root / f"{top}-{sha256[:12]}"
    programs = install / top / "bin"
    if (programs / "postgres").exists():
        return programs

    root.mkdir(parents=True, exist_ok=True)
    download = None
    staging = None
    try:
        handle, name = tempfile.mkstemp(dir=root, prefix=".download-")
        download = Path(name)
        digest = hashlib.sha256()
        with (
            os.fdopen(handle, "wb") as out,
            urllib.request.urlopen(url, timeout=120) as response,
        ):
            while chunk := response.read(1 << 20):
                digest.update(chunk)
                out.write(chunk)
        computed = digest.hexdigest()
        if computed != sha256:
            raise RuntimeError(
                f"PostgreSQL archive {url} has SHA-256 {computed}, "
                f"but the pin is {sha256}"
            )
        staging = Path(tempfile.mkdtemp(dir=root, prefix=".extract-"))
        with tarfile.open(download) as archive:
            archive.extractall(staging, filter="data")
        try:
            os.rename(staging, install)
        except OSError:
            if not install.exists():
                raise
            # Another process installed it first; its copy is the one kept.
        else:
            staging = None
        return programs
    finally:
        if download is not None:
            download.unlink(missing_ok=True)
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
