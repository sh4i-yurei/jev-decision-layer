"""Keep a timed-out mutant from leaving a core dump.

mutmut stops a long-running mutant with SIGXCPU. Limiting core output keeps
that stop from producing a dump while preserving its timeout verdict.
"""

import contextlib
import os
import resource
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

import psycopg
import pytest

import pg_archive
import scanner_archive


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(scope="session")
def betterleaks():
    return scanner_archive.binary()


def _make_roles(host):
    with psycopg.connect(
        host=host, dbname="postgres", user="postgres", autocommit=True
    ) as conn:
        conn.execute("select pg_advisory_lock(7406001)")
        try:
            for role in ("jev_migrate", "jev_runtime", "jev_read", "jev_nobody"):
                if conn.execute(
                    "select 1 from pg_roles where rolname = %s", (role,)
                ).fetchone():
                    continue
                try:
                    conn.execute(f"create role {role} login")
                except psycopg.errors.DuplicateObject:
                    pass
        finally:
            conn.execute("select pg_advisory_unlock(7406001)")


@pytest.fixture(scope="session")
def pg_host():
    external = os.environ.get("JEV_TEST_PG")
    if external:
        _make_roles(external)
        yield external
        return
    bindir = pg_archive.bindir()
    root = Path(tempfile.mkdtemp(prefix="jev-pg-"))
    data, sock = root / "data", root / "sock"
    sock.mkdir()
    try:
        subprocess.run(
            [
                bindir / "initdb",
                "-D",
                data,
                "-U",
                "postgres",
                "--auth=trust",
                "-E",
                "UTF8",
                "--locale=C",
                "--no-sync",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                bindir / "pg_ctl",
                "-D",
                data,
                "-l",
                root / "server.log",
                "-w",
                "-o",
                f"-k {sock} -c listen_addresses='' -c fsync=off",
                "start",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        _make_roles(str(sock))
        yield str(sock)
    finally:
        if data.exists():
            subprocess.run(
                [bindir / "pg_ctl", "-D", data, "-m", "immediate", "-w", "stop"],
                check=False,
                stdout=subprocess.DEVNULL,
            )
        shutil.rmtree(root, ignore_errors=True)


@contextlib.contextmanager
def fresh_database(pg_host):
    """Create an empty database owned by jev_migrate, and drop it afterwards."""
    name = "t_" + uuid.uuid4().hex
    with psycopg.connect(
        host=pg_host, dbname="postgres", user="postgres", autocommit=True
    ) as conn:
        conn.execute(f'create database "{name}" owner jev_migrate')
    try:
        yield {"host": pg_host, "dbname": name}
    finally:
        with psycopg.connect(
            host=pg_host, dbname="postgres", user="postgres", autocommit=True
        ) as conn:
            conn.execute(f'drop database "{name}" with (force)')


@pytest.fixture
def pg_db(pg_host):
    with fresh_database(pg_host) as db:
        yield db


async def role_conn(pg_db, role):
    return await psycopg.AsyncConnection.connect(**pg_db, user=role, autocommit=True)


def pytest_configure(config):
    if not os.environ.get("MUTANT_UNDER_TEST"):
        return
    _soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
    if hard != 0:
        resource.setrlimit(resource.RLIMIT_CORE, (1, hard))
