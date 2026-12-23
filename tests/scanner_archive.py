"""Locate the pinned scanner binary for tests."""

import os
from pathlib import Path

from jev_decision_layer import pin


def binary(
    url=pin.BETTERLEAKS_URL,
    tarball_sha256=pin.BETTERLEAKS_TARBALL_SHA256,
    sha256=pin.BETTERLEAKS_SHA256,
    cache_root=None,
) -> Path:
    return Path(os.environ.get("JEV_BETTERLEAKS", "/missing-betterleaks"))
