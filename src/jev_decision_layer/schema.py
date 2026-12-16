from dataclasses import dataclass
import hashlib
from importlib import resources


LOCK_KEY = 7406002


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str

    @property
    def sha256(self):
        return hashlib.sha256(self.sql.encode("utf-8")).hexdigest()


class SchemaError(Exception):
    def __init__(self, reason, versions=()):
        self.reason = reason
        self.versions = tuple(versions)
        super().__init__(f"{reason}: {versions}")


def load_migrations():
    folder = resources.files("jev_decision_layer.migrations")
    files = sorted(
        (file for file in folder.iterdir() if file.name.endswith(".sql")),
        key=lambda file: file.name,
    )
    migrations = []
    for number, file in enumerate(files, start=1):
        prefix, separator, name = file.name.partition("_")
        if separator != "_" or len(prefix) != 4 or int(prefix) != number:
            raise ValueError(f"migration sequence: {file.name}")
        migrations.append(
            Migration(number, name[:-4], file.read_text(encoding="utf-8"))
        )
    return migrations


async def _applied(conn):
    present = await (
        await conn.execute("select to_regclass('schema_migrations')")
    ).fetchone()
    if present[0] is None:
        return None
    return await (
        await conn.execute(
            "select version, sha256 from schema_migrations order by version"
        )
    ).fetchall()


def _compare(applied, migrations):
    if not applied:
        raise SchemaError("missing", ())
    expected = {migration.version: migration.sha256 for migration in migrations}
    actual = dict(applied)
    changed = [
        version
        for version, digest in applied
        if version in expected and expected[version] != digest
    ]
    if changed:
        raise SchemaError("changed", changed)
    ahead = sorted(actual.keys() - expected.keys())
    if ahead:
        raise SchemaError("ahead", ahead)
    behind = sorted(expected.keys() - actual.keys())
    if behind:
        raise SchemaError("behind", behind)


async def migrate(conn, migrations=None):
    if not conn.autocommit:
        raise ValueError("migrate requires autocommit")
    migrations = load_migrations() if migrations is None else migrations
    await conn.execute("select pg_advisory_lock(%s)", (LOCK_KEY,))
    try:
        async with conn.transaction():
            await conn.execute(
                "create table if not exists schema_migrations (version int primary key, name text not null, sha256 text not null, applied_at timestamptz not null default now())"
            )
        applied = await _applied(conn)
        if applied:
            expected = {migration.version: migration.sha256 for migration in migrations}
            actual = dict(applied)
            changed = [
                version
                for version, digest in applied
                if version in expected and expected[version] != digest
            ]
            if changed:
                raise SchemaError("changed", changed)
            ahead = sorted(actual.keys() - expected.keys())
            if ahead:
                raise SchemaError("ahead", ahead)
        done = {version for version, _ in applied or ()}
        count = 0
        for migration in migrations:
            if migration.version in done:
                continue
            async with conn.transaction():
                await conn.execute(migration.sql)
                await conn.execute(
                    "insert into schema_migrations(version,name,sha256) values (%s,%s,%s)",
                    (migration.version, migration.name, migration.sha256),
                )
            count += 1
        return count
    finally:
        await conn.execute("select pg_advisory_unlock(%s)", (LOCK_KEY,))


async def check_schema(conn):
    _compare(await _applied(conn), load_migrations())
