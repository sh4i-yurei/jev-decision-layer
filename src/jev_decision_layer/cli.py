"""Commands for the decisions log schema, the retention policy and the server."""

import argparse
import asyncio
from datetime import date
import json
import os
import re
import sys

import psycopg
import uvicorn

from . import callers, decisions, measure, scan, schema, server, upstream


def _date(value):
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not a date: {value!r}") from exc


def _version(value):
    if not re.fullmatch(r"[0-9a-f]{8,64}", value):
        raise argparse.ArgumentTypeError(f"not a version: {value!r}")
    return value


async def _run(args):
    command = args.command
    if command == "serve":
        settings = server.Settings.from_env()
        scan.check_scanner(settings.scanner)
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
        elif command == "serve":
            await schema.check_schema(conn)
        elif command == "measure":
            await schema.check_schema(conn)
            message = await measure.report(
                conn,
                since=args.since,
                until=args.until,
                set_version=args.set_version,
            )
        elif command == "caller" and args.action == "add":
            await schema.check_schema(conn)
            message = await callers.add(conn, args.name)
        elif command == "caller":
            await callers.revoke(conn, args.name)
            message = f"revoked caller {args.name}"
        else:
            count = await decisions.purge(conn)
            message = f"cleared {count} records"
    if command == "serve":
        async with upstream.make_client() as client:
            await uvicorn.Server(
                uvicorn.Config(
                    server.make_app(settings, client),
                    host=settings.bind,
                    port=settings.port,
                    http="h11",
                    lifespan="on",
                    proxy_headers=False,
                    server_header=False,
                    access_log=False,
                    timeout_graceful_shutdown=settings.grace,
                )
            ).serve()
        return 0
    if command == "measure":
        print(json.dumps(message) if args.json else measure.plain(message))
    else:
        print(message)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="jev")
    subcommands = parser.add_subparsers(dest="command", required=True)
    for name in ("migrate", "check-schema", "purge", "serve"):
        subcommands.add_parser(name)
    measurement = subcommands.add_parser("measure")
    measurement.add_argument("--since", type=_date)
    measurement.add_argument("--until", type=_date)
    measurement.add_argument("--set-version", type=_version)
    measurement.add_argument("--json", action="store_true")
    actions = subcommands.add_parser("caller").add_subparsers(
        dest="action", required=True
    )
    for action in ("add", "revoke"):
        actions.add_parser(action).add_argument("name")
    args = parser.parse_args(argv)
    if (
        args.command == "measure"
        and args.since
        and args.until
        and args.since > args.until
    ):
        measurement.error("--since is after --until")
    try:
        return asyncio.run(_run(args))
    except server.SettingsError as exc:
        print(f"jev: setting {exc} is missing or invalid", file=sys.stderr)
        return 2
    except scan.ScannerError as exc:
        print(f"jev: scanner {exc} is missing or not the pinned build", file=sys.stderr)
        return 5
    except callers.CallerError as exc:
        print(f"jev: {exc}", file=sys.stderr)
        return 2
    except measure.UnknownVersion as exc:
        print(f"jev: no question set starts with {exc}", file=sys.stderr)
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
