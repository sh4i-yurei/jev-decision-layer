"""What the image tests share: the container command and how they run it.

JEV_CONTAINER is the container command, split as a shell would split it, and defaults to docker.
"""

import os
import shlex
import subprocess
import uuid

CLI = shlex.split(os.environ.get("JEV_CONTAINER", "docker"))
SLOW = 240  # seconds for a pull or a build on a cold machine


def run(*args, stdin=None, timeout=50):
    return subprocess.run(
        [*CLI, *args],
        capture_output=True,
        text=True,
        input=stdin,
        timeout=timeout,
        check=False,
    )


def ok(*args, stdin=None, timeout=50):
    done = run(*args, stdin=stdin, timeout=timeout)
    assert done.returncode == 0, (args, done.stdout, done.stderr)
    return done.stdout.strip()


def unique(kind):
    return f"jev-{kind}-{uuid.uuid4().hex[:8]}"


def pull(name):
    """Pull an image pinned by digest, unless a copy is stored: it can only be the same one."""
    if run("image", "inspect", name).returncode:
        ok("pull", name, timeout=SLOW)
