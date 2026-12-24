"""Locate the pinned scanner binary for tests."""

import os
import hashlib
from pathlib import Path

from jev_decision_layer import pin
from pinned_archive import install


def binary(
    url=pin.BETTERLEAKS_URL,
    tarball_sha256=pin.BETTERLEAKS_TARBALL_SHA256,
    sha256=pin.BETTERLEAKS_SHA256,
    cache_root=None,
) -> Path:
    local = os.environ.get("JEV_BETTERLEAKS")
    if local:
        path = Path(local)
    else:
        path = (
            install(
                url,
                tarball_sha256,
                "betterleaks-2.0.3",
                "Betterleaks archive",
                cache_root,
            )
            / "betterleaks"
        )
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != sha256:
        raise RuntimeError(
            f"Betterleaks binary {path} has SHA-256 {actual}, but the pin is {sha256}"
        )
    return path
