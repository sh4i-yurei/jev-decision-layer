"""Tests of the built container image.

JEV_IMAGE names the image to test. JEV_CONTAINER is the container command, split as a shell
would split it, and defaults to docker. The ordinary suite does not collect this folder.
"""

import contextlib
import hashlib
import io
import json
import os
import random
import re
import shlex
import shutil
import string
import subprocess
import sys
import tarfile
import time
import tomllib
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import scanner_archive

from jev_decision_layer import pin

CLI = shlex.split(os.environ.get("JEV_CONTAINER", "docker"))
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
SOURCE = "https://github.com/sh4i-yurei/jev-decision-layer"
PG = "docker.io/pgvector/pgvector@sha256:4bdc16048580b56345bca441bffe8d9b45dd2f5d76963808c853df1661df6e00"
SLOW = 240  # seconds for a pull or a build on a cold machine

# Runs inside the server's container: the server listens only on that loopback.
CLIENT = """
import http.client, sys, time
method, path, token, body, patience = sys.argv[1:]
headers = {"authorization": "Bearer " + token, "content-type": "application/json"}
end = time.monotonic() + 30
while True:
    connection = http.client.HTTPConnection("127.0.0.1", 8470, timeout=int(patience))
    try:
        connection.request(method, path, body or None, headers)
        break
    except ConnectionRefusedError:
        if time.monotonic() > end:
            raise
        time.sleep(0.1)
answer = connection.getresponse()
print(answer.status, answer.read().decode())
"""

PACKAGES = """
import importlib.metadata as m, json
print(json.dumps({d.metadata["Name"].lower().replace("_", "-"): d.version for d in m.distributions()}))
"""

# What is in /opt/jev that neither an installed package nor venv itself put there.
STRAYS = """
import importlib.metadata as m, os, subprocess
def entries(top):
    return {os.path.relpath(os.path.join(folder, name), top)
            for folder, folders, files in os.walk(top) for name in files + folders
            if name in files or os.path.islink(os.path.join(folder, name))}
subprocess.run(["/usr/local/bin/python", "-m", "venv", "--without-pip", "/tmp/fresh"], check=True)
owned = {os.path.relpath(os.path.normpath(d.locate_file(f)), "/opt/jev")
         for d in m.distributions() for f in d.files}
print(*sorted(entries("/opt/jev") - owned - entries("/tmp/fresh")), sep="\\n")
"""


@pytest.fixture(scope="module", autouse=True)
def image():
    name = os.environ.get("JEV_IMAGE")
    if not name:
        pytest.fail("JEV_IMAGE is not set: name the image to test")
    return name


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
    return f"jev-image-{kind}-{uuid.uuid4().hex[:8]}"


@contextlib.contextmanager
def container(kind):
    """A name for one container, which is removed however the block ends."""
    name = unique(kind)
    try:
        yield name
    finally:
        run("rm", "-f", "-v", name)


def base_name():
    line = re.search(
        r"^ARG BASE=(\S+@sha256:[0-9a-f]{64})$",
        (ROOT / "Dockerfile").read_text(),
        re.MULTILINE,
    )
    assert line, "the Dockerfile's ARG BASE line holds no digest"
    return line[1]


@pytest.fixture(scope="module")
def base():
    name = base_name()
    ok("pull", name, timeout=SLOW)
    return name


@pytest.fixture(scope="module")
def database():
    ok("pull", PG, timeout=SLOW)
    with container("pg") as name:
        ok(
            "run",
            "-d",
            "--name",
            name,
            "--network",
            "none",
            "-e",
            "POSTGRES_HOST_AUTH_METHOD=trust",
            PG,
            "postgres",
            "-c",
            "listen_addresses=127.0.0.1",
        )
        psql = ["exec", "-i", name, "psql", "-h", "127.0.0.1", "-U", "postgres"]
        psql += ["-v", "ON_ERROR_STOP=1"]
        end = time.monotonic() + 40
        # Over TCP, so the server that initdb runs on the socket alone doesn't count.
        while run(*psql, "-c", "select 1").returncode:
            assert time.monotonic() < end, "PostgreSQL never answered"
            time.sleep(0.2)
        ok(
            *psql,
            stdin="create role jev_migrate login;"
            "create role jev_runtime login;"
            "create role jev_read login;",
        )
        ok(*psql, "-c", "create database jev owner jev_migrate")
        yield name


def limits(database, user):
    """How every container of the image runs here: locked down, and beside PostgreSQL."""
    settings = {
        "PGHOST": "127.0.0.1",
        "PGDATABASE": "jev",
        "PGUSER": user,
        "JEV_HOST": "127.0.0.1",
        "TYPESAFE_API_KEY": "not-a-key",
    }
    return [
        "--init",
        "--read-only",
        "--tmpfs",
        "/tmp",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--network",
        f"container:{database}",
        *(part for key, value in settings.items() for part in ("-e", f"{key}={value}")),
    ]


def jev(image, database, user, *command):
    with container("command") as name:
        return run("run", "--name", name, *limits(database, user), image, *command)


@pytest.fixture(scope="module")
def unmigrated(image, database):
    """Case 1, which has to happen before anything migrates the database."""
    done = jev(image, database, "jev_runtime")
    assert (done.returncode, done.stderr.strip()) == (4, "jev: schema missing")


@pytest.fixture(scope="module")
def token(image, database, unmigrated):
    """Case 2. The other cases use the caller it adds."""
    count = len(list((ROOT / "src/jev_decision_layer/migrations").glob("*.sql")))
    done = jev(image, database, "jev_migrate", "migrate")
    assert (done.returncode, done.stdout.strip()) == (
        0,
        f"applied {count} migrations",
    ), done.stderr
    for command in ("check-schema", "purge"):
        done = jev(image, database, "jev_migrate", command)
        assert done.returncode == 0, (command, done.stderr)
    done = jev(image, database, "jev_migrate", "caller", "add", "probe")
    assert done.returncode == 0, done.stderr
    assert done.stdout.split(), "caller add printed no token"
    return done.stdout.split()[-1]


@pytest.fixture
def server(image, database, token):
    with container("server") as name:
        ok("run", "-d", "--name", name, *limits(database, "jev_runtime"), image)
        yield name


def client(server, method, path, token="", body="", patience=30):
    script = ("exec", server, "python", "-c", CLIENT)
    return run(*script, method, path, token, body, str(patience))


def send(*args):
    done = client(*args)
    assert done.returncode == 0, (args, done.stdout, done.stderr)
    return done.stdout.strip()


def question(instructions):
    noul = {"type": "noul", "instructions": instructions}
    body = {"model": pin.MODEL, "state": "hello", "questions": {"q": noul}}
    return "POST", "/v1/systemone", json.dumps(body)


def attempts(database):
    """The newest record's outcome, and the error of each of its attempts in order."""
    query = """select r.outcome, a.error from attempts a join records r on r.id = a.record_id
        where r.id = (select max(id) from records) order by a.n"""
    psql = ("psql", "-h", "127.0.0.1", "-U", "postgres", "-d", "jev", "-At", "-c", query)
    return ok("exec", database, *psql).splitlines()


def test_1_refuses_a_database_without_its_tables(unmigrated):
    pass


def test_2_runs_the_commands(token):
    pass


def test_3_retries_and_scans(server, token, database):
    assert send(server, "GET", "/healthz").startswith("200 ")

    # Nothing here can reach TypeSafe, so the server tries until the caller gives up.
    method, path, body = question("Is this fine?")
    left = client(server, method, path, token, body, patience=4)
    assert left.returncode != 0 and "TimeoutError" in left.stderr, left
    end = time.monotonic() + 10
    while not (found := attempts(database)):
        assert time.monotonic() < end, "no record of the caller that left"
        time.sleep(0.2)
    assert len(found) >= 2 and found[0] == "abandoned|upstream ConnectError", found

    letters = random.Random(7).choices(string.ascii_letters + string.digits, k=36)
    secret = "gh" + "p_" + "".join(letters)
    method, path, body = question(f"Is this fine? {secret}")
    answer = send(server, method, path, token, body)
    assert answer.startswith("422 ") and "secret_question" in answer, answer


def test_4_stops_cleanly(server):
    send(server, "GET", "/healthz")
    ok("stop", "-t", "20", server)
    assert ok("inspect", server, "--format", "{{.State.ExitCode}}") == "143"


def inspect(image):
    return json.loads(ok("image", "inspect", image))[0]


def test_5_has_the_settings(image, base):
    built, under = inspect(image), inspect(base)
    layers = under["RootFS"]["Layers"]
    assert built["RootFS"]["Layers"][: len(layers)] == layers

    config = built["Config"]
    assert config.get("User") == "10001:10001"
    assert config.get("Entrypoint") == ["jev"]
    assert config.get("Cmd") == ["serve"]
    assert (config.get("Labels") or {}).get("org.opencontainers.image.source") == SOURCE
    variables = dict(entry.split("=", 1) for entry in under["Config"]["Env"])
    variables["PATH"] = "/opt/jev/bin:" + variables["PATH"]
    assert dict(entry.split("=", 1) for entry in config["Env"]) == variables
    assert not config.get("Healthcheck") and not built.get("Healthcheck")
    assert not config.get("Volumes")
    assert not config.get("StopSignal")
    assert config.get("WorkingDir") in (None, "", "/")


def python_in(image, script, *options):
    """Run a script with the image's Python, as the image's own user, with no network."""
    with container("python") as name:
        return ok(
            "run",
            "--name",
            name,
            "--network",
            "none",
            *options,
            "--entrypoint",
            "python",
            image,
            "-c",
            script,
        )


def paths(image):
    """Every path in the image, as (kind, mode, owner, group, link target, content hash)."""
    with container("tree") as name:
        ok("create", "--name", name, image)
        # The whole stream is read before it is parsed: closing it early kills the exporter.
        done = subprocess.run(
            [*CLI, "export", name], capture_output=True, timeout=50, check=False
        )
        assert done.returncode == 0, done.stderr
    found = {}
    with tarfile.open(fileobj=io.BytesIO(done.stdout)) as archive:
        for member in archive:
            data = archive.extractfile(member).read() if member.isreg() else b""
            found[member.name.removeprefix("./").strip("/")] = (
                member.type,
                member.mode,
                member.uid,
                member.gid,
                member.linkname,
                hashlib.sha256(data).hexdigest(),
            )
    return found


def locked():
    """The packages and versions requirements.lock pins."""
    lines = (ROOT / "requirements.lock").read_text()
    return dict(re.findall(r"^([A-Za-z0-9._-]+)==(\S+)", lines, re.MULTILINE))


def test_6_holds_only_what_runs(image, base):
    found = json.loads(python_in(image, PACKAGES))
    assert found == locked() | {PROJECT["name"]: PROJECT["version"]}
    assert python_in(image, STRAYS, "--tmpfs", "/tmp") == ""

    before, after = paths(base), paths(image)
    assert sorted(before.keys() - after.keys()) == []
    changed = {path: what for path, what in after.items() if before.get(path) != what}
    environment = {
        path: changed.pop(path)
        for path in list(changed)
        if path == "opt/jev" or path.startswith("opt/jev/")
    }
    assert environment
    # Not root's, or writable by group or others, or setuid, setgid or sticky.
    unsafe = [
        (path, what[1:4])
        for path, what in environment.items()
        if what[2:4] != (0, 0) or (what[0] != tarfile.SYMTYPE and what[1] & 0o7022)
    ]
    assert unsafe[:5] == []

    licence = (scanner_archive.binary().parent / "LICENSE").read_bytes()
    assert licence
    folder = "usr/share/doc/betterleaks"
    nothing = hashlib.sha256(b"").hexdigest()
    assert changed == {
        "usr/local/bin/betterleaks": (
            tarfile.REGTYPE,
            0o755,
            0,
            0,
            "",
            pin.BETTERLEAKS_SHA256,
        ),
        folder: (tarfile.DIRTYPE, 0o755, 0, 0, "", nothing),
        folder + "/LICENSE": (
            tarfile.REGTYPE,
            0o644,
            0,
            0,
            "",
            hashlib.sha256(licence).hexdigest(),
        ),
    }


def test_7_a_stale_lock_fails_the_build(tmp_path):
    copy = tmp_path / "context"
    ignored = shutil.ignore_patterns(
        ".git", ".venv*", "__pycache__", ".pytest_cache", "mutants"
    )
    shutil.copytree(ROOT, copy, ignore=ignored)
    pinned = next(d for d in PROJECT["dependencies"] if d.startswith("httpx=="))
    project = copy / "pyproject.toml"
    project.write_text(project.read_text().replace(pinned, "httpx==0.0.1"))

    tag = unique("stale")
    try:
        done = run("build", "-t", tag, str(copy), timeout=SLOW)
    finally:
        run("image", "rm", tag)
    assert done.returncode != 0
    have = pinned.replace("==", " ")
    message = f"has requirement httpx==0.0.1, but you have {have}"
    assert message in done.stdout + done.stderr
