"""Caller tokens: one per tool, kept in the database only as a SHA-256 hash."""

import hashlib
import re
import secrets

import psycopg

NAME_PATTERN = "^[a-z][a-z0-9-]{0,62}$"
_NAME = re.compile(r"[a-z][a-z0-9-]{0,62}")
_TOKEN = re.compile(r"jev_[A-Za-z0-9_-]{43}")


class CallerError(Exception):
    """A caller command that can't be carried out as asked; nothing was stored."""


def new_token():
    return "jev_" + secrets.token_urlsafe(32)


def _digest(token):
    return hashlib.sha256(token.encode()).digest()


async def add(conn, name):
    """Store a new token's hash for ``name`` and return the token."""
    if not _NAME.fullmatch(name):
        raise CallerError(f"caller name must match {NAME_PATTERN}: {name}")
    token = new_token()
    try:
        await conn.execute(
            "insert into callers(name, token_sha256) values (%s, %s)",
            (name, _digest(token)),
        )
    except psycopg.errors.UniqueViolation as exc:
        if exc.diag.constraint_name != "callers_active_name":
            raise
        raise CallerError(f"caller {name} already has an active token") from None
    return token


async def revoke(conn, name):
    """Mark the active token for ``name`` revoked."""
    cursor = await conn.execute(
        "update callers set revoked_at = now() where name = %s and revoked_at is null",
        (name,),
    )
    if cursor.rowcount == 0:
        raise CallerError(f"caller {name} has no active token")


async def lookup(conn, header_value):
    """Return the active caller's name for an Authorization value, or None."""
    scheme, _, token = header_value.partition(" ")
    if scheme.lower() != "bearer" or not _TOKEN.fullmatch(token):
        return None
    row = await (
        await conn.execute(
            "select name from callers where token_sha256 = %s and revoked_at is null",
            (_digest(token),),
        )
    ).fetchone()
    return None if row is None else row[0]
