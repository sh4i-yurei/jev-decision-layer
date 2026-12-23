"""Get the PostgreSQL programs the tests run, from one pinned release archive.

The archive is theseus-rs's own 18.7.0 build. It bundles every library its
programs need except glibc, so it starts on any Linux with glibc 2.36 or newer,
including runners whose libxml2 has a different file name. It is refused
unless its SHA-256 matches the pin, and it is cached so it is fetched once.
Setting JEV_PG_BINDIR to a folder that holds the programs skips the download.

A move to a newer PostgreSQL changes PG_URL, PG_SHA256 and PG_TOP together.
"""

import os
from pathlib import Path

from pinned_archive import install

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

    return install(url, sha256, top, "PostgreSQL archive", cache_root) / top / "bin"
