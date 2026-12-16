import hashlib
import io
import tarfile

import pytest

from pg_archive import bindir

TOP = "pg-test"
PROGRAMS = ("postgres", "initdb", "pg_ctl")


def _archive(path, extra=()):
    with tarfile.open(path, "w:gz") as tar:
        for name in [f"{TOP}/bin/{program}" for program in PROGRAMS] + list(extra):
            info = tarfile.TarInfo(name)
            info.size = 0
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(b""))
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
