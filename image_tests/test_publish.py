"""Tests of tools/publish_image.py, which publishes the tested image.

JEV_IMAGE names the image to publish. JEV_PUSH_OPTIONS holds what the container program needs to
reach a registry over plain HTTP: `--tls-verify=false` for Podman, nothing for Docker.
"""

import base64
import contextlib
import http.server
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from pathlib import Path

import pytest

from containers import ok, pull, run, unique

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "publish_image.py"
OPTIONS = shlex.split(os.environ.get("JEV_PUSH_OPTIONS", ""))
REGISTRY = "docker.io/library/registry@sha256:5632e29d4a6e320ed59c1a137df0eb5180f5902d27f737f7ff0e337b5c4efa04"
RIGHT = "sha256:" + "a1" * 32
DECOY = "sha256:" + "0" * 64

# Stands in for the container program: it accepts everything, and offers a decoy digest.
STUB = f"""
import json, sys
print("noise from the container program")
if "inspect" in sys.argv:
    print(json.dumps([{{"RepoDigests": ["x@{DECOY}"], "Digest": "{DECOY}"}}]))
"""


@pytest.fixture(scope="module")
def image():
    name = os.environ.get("JEV_IMAGE")
    if not name:
        pytest.fail("JEV_IMAGE is not set: name the image to test")
    return name


def publish(image, repository, tag, env=None):
    options = [f"--push-option={option}" for option in OPTIONS]
    command = [sys.executable, str(SCRIPT), image, repository, tag, "--plain-http"]
    return subprocess.run(
        [*command, *options],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=os.environ | (env or {}),
    )


@pytest.fixture(scope="module")
def registry():
    """The address of a real registry of the tests' own."""
    pull(REGISTRY)
    name = unique("push-registry")
    try:
        ok("run", "-d", "--name", name, "-p", "127.0.0.1::5000", REGISTRY)
        port = ok("port", name, "5000/tcp").splitlines()[0].rsplit(":", 1)[1]
        end = time.monotonic() + 30
        while True:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/v2/", timeout=5).close()
                break
            except OSError:
                assert time.monotonic() < end, "the registry never answered"
                time.sleep(0.2)
        yield f"127.0.0.1:{port}"
    finally:
        run("rm", "-f", "-v", name)


@contextlib.contextmanager
def removed(*names):
    """Remove these local image names however the block ends."""
    try:
        yield
    finally:
        for name in names:
            run("image", "rm", name)


def inspect(name):
    return json.loads(ok("image", "inspect", name))[0]


def test_1_publishes_the_image_it_was_given(image, registry):
    repository, tag = f"{registry}/jev-push/one", uuid.uuid4().hex
    with removed(f"{repository}:{tag}"):
        done = publish(image, repository, tag)
        assert done.returncode == 0, done.stderr
        line = re.escape(repository) + r"@sha256:[0-9a-f]{64}\n"
        assert re.fullmatch(line, done.stdout), done.stdout
    pinned = done.stdout.strip()
    with removed(pinned):
        ok("pull", *OPTIONS, pinned)
        pulled, given = inspect(pinned), inspect(image)
    assert pulled["RootFS"]["Layers"] == given["RootFS"]["Layers"]
    assert pulled["Config"] == given["Config"]


def test_2_publishing_again_gives_the_same_digest(image, registry):
    repository = f"{registry}/jev-push/two"
    with removed(f"{repository}:again"):
        first, second = (publish(image, repository, "again") for _ in range(2))
    assert (first.returncode, second.returncode) == (0, 0), second.stderr
    assert first.stdout == second.stdout != ""


@contextlib.contextmanager
def fake(tmp_path, answers, program=STUB):
    """A registry whose answers the case chooses, and a stand-in container program.

    Yields the registry's address, the (path, Authorization) of each request, and the
    environment for the script.
    """
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization")))
            status, headers, body = answers(self)
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_HEAD = do_GET

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{server.server_port}"
    stand_in = tmp_path / "stand_in.py"
    stand_in.write_text(program)
    # A saved sign-in that both container programs would use for this address.
    auth = base64.b64encode(b"someone:not-a-secret").decode()
    (tmp_path / "config.json").write_text(json.dumps({"auths": {host: {"auth": auth}}}))
    env = {
        "JEV_CONTAINER": shlex.join([sys.executable, str(stand_in)]),
        "DOCKER_CONFIG": str(tmp_path),
        "REGISTRY_AUTH_FILE": str(tmp_path / "config.json"),
    }
    try:
        yield host, seen, env
    finally:
        server.shutdown()
        server.server_close()


def guarded(token_answer, refusal=None):
    """Answers as ghcr.io does: 401 with a challenge, then what the token allows.

    With a refusal status, the manifest is refused even to a caller that shows the token.
    """

    def answers(request):
        if request.path.startswith("/token"):
            return token_answer
        if request.headers.get("Authorization") == "Bearer anonymous-token":
            if refusal:
                return refusal, {}, b""
            return 200, {"Docker-Content-Digest": RIGHT}, b""
        challenge = (
            f'Bearer realm="http://{request.headers["Host"]}/token",'
            'service="fake.example",scope="repository:some/where:pull"'
        )
        return 401, {"WWW-Authenticate": challenge}, b""

    return answers


def test_3_answers_the_sign_in_question_without_credentials(tmp_path):
    token = (200, {}, json.dumps({"token": "anonymous-token"}).encode())
    with fake(tmp_path, guarded(token)) as (host, seen, env):
        done = publish("given", f"{host}/some/where", "f00d", env)
    printed = f"{host}/some/where@{RIGHT}\n"
    assert (done.returncode, done.stdout) == (0, printed), done.stderr
    manifest = "/v2/some/where/manifests/f00d"
    assert seen == [
        (manifest, None),
        ("/token?service=fake.example&scope=repository%3Asome%2Fwhere%3Apull", None),
        (manifest, "Bearer anonymous-token"),
    ]


@pytest.mark.parametrize("status", [401, 403])
def test_4_names_a_private_package(tmp_path, status):
    denied = (status, {}, b'{"errors":[{"code":"DENIED"}]}')
    with fake(tmp_path, guarded(denied)) as (host, _, env):
        done = publish("given", f"{host}/some/where", "f00d", env)
    assert (done.returncode, done.stdout) == (3, ""), done.stderr
    for words in ("not public", f"{host}/some/where", "visibility", "publish job again"):
        assert words in done.stderr


@pytest.mark.parametrize("status", [401, 403])
def test_4_names_a_package_refused_despite_the_token(tmp_path, status):
    token = (200, {}, json.dumps({"token": "anonymous-token"}).encode())
    with fake(tmp_path, guarded(token, refusal=status)) as (host, _, env):
        done = publish("given", f"{host}/some/where", "f00d", env)
    assert (done.returncode, done.stdout) == (3, ""), done.stderr
    for words in ("not public", f"{host}/some/where", "visibility", "publish job again"):
        assert words in done.stderr


@pytest.mark.parametrize("status", [404, 500, 200])
def test_5_an_unexpected_answer_is_not_a_digest(tmp_path, status):
    with fake(tmp_path, lambda request: (status, {}, b"")) as (host, _, env):
        done = publish("given", f"{host}/some/where", "f00d", env)
    assert (done.returncode, done.stdout) == (1, ""), done.stderr
    assert re.search(rf"answered {status}\b", done.stderr), done.stderr


def test_6_a_failed_push_stops_it(tmp_path):
    """The registry would answer with a digest, so only the push's own failure can stop it."""
    refuses = "import sys\nif 'push' in sys.argv: sys.exit('denied: no permission')\n"
    answer = (200, {"Docker-Content-Digest": RIGHT}, b"")
    with fake(tmp_path, lambda request: answer, refuses) as (host, seen, env):
        done = publish("given", f"{host}/some/where", "f00d", env)
    assert (done.returncode, done.stdout, seen) == (1, "", []), done.stderr
    assert "denied: no permission" in done.stderr


def test_7_a_real_push_to_a_closed_port_fails(image):
    with socket.socket() as held:
        # Bound but not listening, so nothing else can take the port.
        held.bind(("127.0.0.1", 0))
        repository = f"127.0.0.1:{held.getsockname()[1]}/jev-push/none"
        with removed(f"{repository}:x"):
            done = publish(image, repository, "x")
    assert (done.returncode, done.stdout) == (1, ""), done.stderr
    assert "push failed" in done.stderr
