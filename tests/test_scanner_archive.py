"""The scanner tests use only a binary whose bytes match the pin."""

import hashlib
import io
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from scanner_archive import binary


def different(digest):
    return digest[:-1] + ("0" if digest[-1] != "0" else "1")


def make_archive(tmp_path):
    program = b"synthetic scanner bytes"
    archive = tmp_path / "scanner.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        item = tarfile.TarInfo("betterleaks")
        item.size = len(program)
        item.mode = 0o755
        tar.addfile(item, io.BytesIO(program))
    return (
        archive,
        hashlib.sha256(archive.read_bytes()).hexdigest(),
        hashlib.sha256(program).hexdigest(),
    )


def test_tarball_pin_is_checked(tmp_path, monkeypatch):
    monkeypatch.delenv("JEV_BETTERLEAKS", raising=False)
    archive, actual, program_hash = make_archive(tmp_path)
    wrong = different(actual)
    with pytest.raises(RuntimeError, match="Betterleaks archive") as error:
        binary(archive.as_uri(), wrong, program_hash, tmp_path / "cache")
    assert actual in str(error.value) and wrong in str(error.value)
    assert not (tmp_path / "cache" / f"betterleaks-2.0.3-{wrong[:12]}").exists()


def test_binary_pin_is_checked(tmp_path, monkeypatch):
    monkeypatch.delenv("JEV_BETTERLEAKS", raising=False)
    archive, tar_hash, actual = make_archive(tmp_path)
    wrong = different(actual)
    with pytest.raises(RuntimeError) as error:
        binary(archive.as_uri(), tar_hash, wrong, tmp_path / "cache")
    assert actual in str(error.value) and wrong in str(error.value)


def test_override_is_checked_even_with_cache(tmp_path, monkeypatch):
    archive, tar_hash, actual = make_archive(tmp_path)
    monkeypatch.delenv("JEV_BETTERLEAKS", raising=False)
    correct = binary(archive.as_uri(), tar_hash, actual, tmp_path / "cache")
    override = tmp_path / "wrong-binary"
    override.write_bytes(b"wrong")
    monkeypatch.setenv("JEV_BETTERLEAKS", str(override))
    with pytest.raises(RuntimeError) as error:
        binary(archive.as_uri(), tar_hash, actual, tmp_path / "cache")
    assert str(override) in str(error.value)
    assert correct.is_file()


def test_install_downloads_once(tmp_path, monkeypatch):
    monkeypatch.delenv("JEV_BETTERLEAKS", raising=False)
    for variable in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    archive, tar_hash, actual = make_archive(tmp_path)
    body = archive.read_bytes()
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/scanner.tar.gz"
    expected = tmp_path / "cache" / f"betterleaks-2.0.3-{tar_hash[:12]}" / "betterleaks"
    try:
        assert binary(url, tar_hash, actual, tmp_path / "cache") == expected
        assert expected.is_file()
        assert binary(url, tar_hash, actual, tmp_path / "cache") == expected
    finally:
        server.shutdown()
        server.server_close()
    assert requests == ["/scanner.tar.gz"]
