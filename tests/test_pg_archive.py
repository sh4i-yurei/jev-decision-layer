import hashlib
import io
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from pg_archive import bindir

TOP = "pg-test"
PROGRAMS = ("postgres", "initdb", "pg_ctl")
PROXY_VARIABLES = (
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
)


def _archive(path, extra=(), links=()):
    """Write the three programs, any extra regular members, and any symlinks.

    Each entry of links is a (member name, link target) pair.
    """
    with tarfile.open(path, "w:gz") as tar:
        for name in [f"{TOP}/bin/{program}" for program in PROGRAMS] + list(extra):
            info = tarfile.TarInfo(name)
            info.size = 0
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(b""))
        for name, target in links:
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tar.addfile(info)
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def served(tmp_path, monkeypatch):
    monkeypatch.delenv("JEV_PG_BINDIR", raising=False)
    archive = tmp_path / "pg.tar.gz"
    sha = _archive(archive)
    cache = tmp_path / "cache"
    cache.mkdir()
    return archive, sha, cache


def _one_off(sha):
    return sha[:-1] + ("0" if sha[-1] != "0" else "1")


def test_wrong_hash_is_refused(served):
    archive, sha, cache = served
    wrong = _one_off(sha)
    with pytest.raises(RuntimeError) as error:
        bindir(url=archive.as_uri(), sha256=wrong, top=TOP, cache_root=cache)
    assert wrong in str(error.value)
    assert sha in str(error.value)
    assert not (cache / f"{TOP}-{wrong[:12]}").exists()
    assert list(cache.iterdir()) == []


def test_installs_once_and_reuses(served):
    archive, sha, cache = served
    expected = cache / f"{TOP}-{sha[:12]}" / TOP / "bin"
    first = bindir(url=archive.as_uri(), sha256=sha, top=TOP, cache_root=cache)
    assert first == expected
    assert (first / "postgres").is_file()
    assert list(cache.iterdir()) == [cache / f"{TOP}-{sha[:12]}"]
    archive.unlink()
    again = bindir(url=archive.as_uri(), sha256=sha, top=TOP, cache_root=cache)
    assert again == expected


def test_local_folder_replaces_download(tmp_path, monkeypatch):
    local = tmp_path / "local-bin"
    local.mkdir()
    for program in PROGRAMS:
        (local / program).touch()
    monkeypatch.setenv("JEV_PG_BINDIR", str(local))
    missing_url = (tmp_path / "absent.tar.gz").as_uri()
    assert bindir(url=missing_url, cache_root=tmp_path / "cache") == local
    (local / "pg_ctl").unlink()
    with pytest.raises(RuntimeError, match="pg_ctl"):
        bindir(url=missing_url, cache_root=tmp_path / "cache")


def test_escaping_member_is_refused(served):
    archive, _sha, cache = served
    sha = _archive(archive, extra=["../escaped"])
    with pytest.raises(Exception):
        bindir(url=archive.as_uri(), sha256=sha, top=TOP, cache_root=cache)
    assert not (cache.parent / "escaped").exists()
    assert list(cache.rglob("escaped")) == []
    assert list(cache.iterdir()) == []


def test_absolute_member_stays_inside(served, tmp_path):
    archive, _sha, cache = served
    target = tmp_path / "abs-target.txt"
    sha = _archive(archive, extra=[str(target)])
    install = cache / f"{TOP}-{sha[:12]}"
    programs = bindir(url=archive.as_uri(), sha256=sha, top=TOP, cache_root=cache)
    assert programs == install / TOP / "bin"
    assert not target.exists()
    found = list(install.rglob("abs-target.txt"))
    assert len(found) == 1
    assert found[0].is_file()


def test_outward_symlink_is_refused(served, tmp_path):
    archive, _sha, cache = served
    sha = _archive(archive, links=[(f"{TOP}/bin/up", "../../../outside")])
    with pytest.raises(tarfile.LinkOutsideDestinationError):
        bindir(url=archive.as_uri(), sha256=sha, top=TOP, cache_root=cache)
    assert list(cache.iterdir()) == []
    assert list(tmp_path.rglob("outside")) == []


def test_absolute_symlink_is_refused(served, tmp_path):
    archive, _sha, cache = served
    target = tmp_path / "abs-link-target"
    sha = _archive(archive, links=[(f"{TOP}/bin/up", str(target))])
    with pytest.raises(tarfile.AbsoluteLinkError):
        bindir(url=archive.as_uri(), sha256=sha, top=TOP, cache_root=cache)
    assert list(cache.iterdir()) == []
    assert not target.exists()


def test_two_installs_racing_keep_one_copy(served, monkeypatch):
    archive, sha, cache = served
    for variable in PROXY_VARIABLES:
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    body = archive.read_bytes()
    barrier = threading.Barrier(2, timeout=10)
    requests = []
    handler_errors = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                requests.append(self.path)
                # Hold each download until both have arrived, so both overlap.
                barrier.wait()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except Exception as error:
                handler_errors.append(error)

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    serving = threading.Thread(target=server.serve_forever, daemon=True)
    url = f"http://127.0.0.1:{server.server_port}/pg.tar.gz"
    results = []

    def install():
        try:
            path = bindir(url=url, sha256=sha, top=TOP, cache_root=cache)
        except BaseException as error:
            results.append(("raised", error))
        else:
            results.append(("returned", path))

    callers = [threading.Thread(target=install, daemon=True) for _ in range(2)]
    serving.start()
    try:
        for caller in callers:
            caller.start()
        for caller in callers:
            caller.join(timeout=60)
        assert not any(caller.is_alive() for caller in callers)
    finally:
        server.shutdown()
        server.server_close()

    expected = cache / f"{TOP}-{sha[:12]}" / TOP / "bin"
    assert handler_errors == []
    assert len(requests) == 2
    assert results == [("returned", expected), ("returned", expected)]
    assert (expected / "postgres").is_file()
    assert [entry.name for entry in cache.iterdir()] == [f"{TOP}-{sha[:12]}"]
