"""One-shot commands for the decisions log schema and retention policy."""

import argparse
import asyncio
import os
import sys

import psycopg

from . import callers, decisions, schema


async def _run(args):
    command = args.command
    options = {"autocommit": True} if command == "migrate" else {}
    if "PGCONNECT_TIMEOUT" not in os.environ:
        options["connect_timeout"] = 10
    async with await psycopg.AsyncConnection.connect("", **options) as conn:
        if command == "migrate":
            count = await schema.migrate(conn)
            message = f"applied {count} migrations"
        elif command == "check-schema":
            await schema.check_schema(conn)
            version = schema.load_migrations()[-1].version
            message = f"schema current at version {version}"
        elif command == "caller" and args.action == "add":
            await schema.check_schema(conn)
            message = await callers.add(conn, args.name)
        elif command == "caller":
            await callers.revoke(conn, args.name)
            message = f"revoked caller {args.name}"
        else:
            count = await decisions.purge(conn)
            message = f"cleared {count} records"
    print(message)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="jev")
    subcommands = parser.add_subparsers(dest="command", required=True)
    for name in ("migrate", "check-schema", "purge"):
        subcommands.add_parser(name)
    actions = subcommands.add_parser("caller").add_subparsers(
        dest="action", required=True
    )
    for action in ("add", "revoke"):
        actions.add_parser(action).add_argument("name")
    args = parser.parse_args(argv)
    try:
        return asyncio.run(_run(args))
    except callers.CallerError as exc:
        print(f"jev: {exc}", file=sys.stderr)
        return 2
    except schema.SchemaError as exc:
        versions = (
            f": {', '.join(str(version) for version in exc.versions)}"
            if exc.versions
            else ""
        )
        print(f"jev: schema {exc.reason}{versions}", file=sys.stderr)
        return 4
    except psycopg.Error as exc:
        first_line = str(exc).splitlines()[0]
        print(
            f"jev: database error: {type(exc).__name__}: {first_line}", file=sys.stderr
        )
        return 3
