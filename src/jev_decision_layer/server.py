"""ASGI app for one authenticated, recorded request attempt."""

import asyncio
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

import psycopg

from . import callers, decisions, intake, pin, upstream


BODY_LIMIT = 1048576
HEALTH_TIMEOUT = 5
_PATH = urlsplit(pin.ENDPOINT).path


class SettingsError(ValueError):
    """A missing or invalid environment setting."""


@dataclass(frozen=True)
class Settings:
    host: str
    key: str = field(repr=False)
    port: int = 8470
    bind: str = "127.0.0.1"

    @classmethod
    def from_env(cls):
        host = os.environ.get("JEV_HOST")
        if not host:
            raise SettingsError("JEV_HOST")
        key = os.environ.get("TYPESAFE_API_KEY")
        if not key or any(not "!" <= char <= "~" for char in key):
            raise SettingsError("TYPESAFE_API_KEY")
        raw_port = os.environ.get("JEV_PORT", "8470")
        digits = raw_port.lstrip("0") or "0"
        if (
            not re.fullmatch(r"[0-9]+", raw_port)
            or len(digits) > 5
            or not 1 <= int(digits) <= 65535
        ):
            raise SettingsError("JEV_PORT")
        return cls(host, key, int(digits), os.environ.get("JEV_BIND", "127.0.0.1"))


async def _connect():
    timeout = {} if "PGCONNECT_TIMEOUT" in os.environ else {"connect_timeout": 10}
    return await psycopg.AsyncConnection.connect("", autocommit=True, **timeout)


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


async def _answer(send, status, body, extra=()):
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode()),
    ]
    headers.extend(extra)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def _host(value):
    return re.sub(r":\d+$", "", value.lower()).removesuffix(".")


def make_app(settings, client):
    async def app(scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                else:
                    await send({"type": "lifespan.shutdown.complete"})
                    return

        received_at = datetime.now(timezone.utc)
        headers = scope["headers"]
        if any(name == b"origin" for name, _ in headers):
            return await _answer(send, 403, _json({"error": "origin"}))

        path, method = scope["path"], scope["method"]
        if path == "/healthz" and method == "GET":
            try:
                async with asyncio.timeout(HEALTH_TIMEOUT):
                    async with await _connect() as conn:
                        await conn.execute("select 1")
            except (psycopg.Error, OSError, TimeoutError):
                return await _answer(
                    send, 503, _json({"status": "database", "abandoned": 0})
                )
            return await _answer(send, 200, _json({"status": "ok", "abandoned": 0}))

        hosts = [value.decode("latin-1") for name, value in headers if name == b"host"]
        if len(hosts) != 1 or _host(hosts[0]) != settings.host.lower():
            return await _answer(send, 421, _json({"error": "host"}))
        if path not in (_PATH, "/healthz"):
            return await _answer(send, 404, _json({"error": "not_found"}))
        if method != ("POST" if path == _PATH else "GET"):
            return await _answer(
                send,
                405,
                _json({"error": "method"}),
                ((b"allow", b"POST" if path == _PATH else b"GET"),),
            )

        auth = [
            value.decode("latin-1")
            for name, value in headers
            if name == b"authorization"
        ]
        if len(auth) != 1:
            return await _answer(
                send,
                401,
                _json({"error": "token"}),
                ((b"www-authenticate", b"Bearer"),),
            )
        try:
            async with await _connect() as conn:
                caller = await callers.lookup(conn, auth[0])
        except (psycopg.Error, OSError):
            return await _answer(send, 503, _json({"error": "database"}))
        if caller is None:
            return await _answer(
                send,
                401,
                _json({"error": "token"}),
                ((b"www-authenticate", b"Bearer"),),
            )

        checked = intake.check_headers(headers)
        if isinstance(checked, intake.Refused):
            result = checked
        elif any(
            name == b"content-length"
            and (
                len(value.lstrip(b"0")) > 7
                or (len(value.lstrip(b"0")) == 7 and value.lstrip(b"0") > b"1048576")
            )
            for name, value in headers
        ):
            result = intake.request_refusal(413, "too_large")
        else:
            body = bytearray()
            while True:
                message = await receive()
                body.extend(message.get("body", b""))
                if len(body) > BODY_LIMIT:
                    result = intake.request_refusal(413, "too_large")
                    break
                if not message.get("more_body", False):
                    result = intake.check_body(bytes(body), checked)
                    break

        if isinstance(result, intake.Refused):
            record = decisions.Record(
                caller, "refused", received_at, refusal=result.record_text()
            )
        else:
            forwarded = await upstream.forward(
                client, settings.key, result.body, result.questions
            )
            record = forwarded.to_record(
                caller,
                received_at,
                result.questions,
                result.cutoffs_named,
                result.body,
                0,
            )

        try:
            async with await _connect() as conn:
                record_id = await decisions.write(conn, record)
        except Exception as exc:
            print(f"jev: record write failed: {type(exc).__name__}", file=sys.stderr)
            return await _answer(send, 500, _json({"error": "log"}))

        extra = [(b"x-jev-record-id", str(record_id).encode())]
        if record.outcome == "refused":
            response = json.loads(result.response_body())
            response["record_id"] = record_id
            return await _answer(send, result.status, _json(response), extra)
        if record.outcome == "answered":
            extra.append(
                (b"x-typesafe-request-id", record.request_id.encode("latin-1"))
            )
            return await _answer(send, 200, record.raw_reply.encode("utf-8"), extra)
        if record.outcome == "model_retired":
            return await _answer(
                send,
                410,
                _json(
                    {
                        "error": "model_retired",
                        "model": pin.MODEL,
                        "record_id": record_id,
                    }
                ),
                extra,
            )
        return await _answer(
            send, 502, _json({"error": record.error, "record_id": record_id}), extra
        )

    return app
