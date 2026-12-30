"""Fail-closed PreToolUse shell gate for Claude Code and Codex."""

import asyncio
import ipaddress
import json
import os
import signal
import sys
from urllib.parse import urlsplit


MAX_INPUT = 1024 * 1024
UNAVAILABLE = "jev-gate: Jev unavailable, retry later"
DELETE_DENY = (
    "jev-gate: blocked: Jev judged that this deletes or overwrites files "
    "outside the repository (del)"
)


class GateFailure(Exception):
    def __init__(self, reason):
        self.reason = reason


def _write(fd, value):
    remaining = (value + "\n").encode("utf-8")
    try:
        while remaining:
            written = os.write(fd, remaining)
            if written <= 0:
                break
            remaining = remaining[written:]
    except OSError:
        pass


def _alarm(_signum, _frame):
    _write(2, UNAVAILABLE)
    os._exit(2)


def _setting(name):
    value = os.environ.get(name)
    if not value:
        raise GateFailure(f"jev-gate: invalid {name}")
    return value


def _settings():
    address = _setting("JEV_GATE_URL")
    try:
        parts = urlsplit(address)
        host = parts.hostname
        port = parts.port
        if (
            parts.scheme not in ("http", "https")
            or not host
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
            or "?" in address
            or "#" in address
            or any(char.isspace() for char in address)
            or (parts.netloc.endswith(":"))
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ValueError
        if parts.scheme == "http":
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = host == "localhost"
            if not loopback:
                raise ValueError
    except ValueError as exc:
        raise GateFailure("jev-gate: invalid JEV_GATE_URL") from exc

    token = _setting("JEV_GATE_TOKEN")
    if len(token) > 512 or any(not "!" <= char <= "~" for char in token):
        raise GateFailure("jev-gate: invalid JEV_GATE_TOKEN")

    raw_deadline = os.environ.get("JEV_GATE_DEADLINE", "20")
    if not raw_deadline.isascii() or not raw_deadline.isdecimal():
        raise GateFailure("jev-gate: invalid JEV_GATE_DEADLINE")
    deadline = int(raw_deadline)
    if not 1 <= deadline <= 25:
        raise GateFailure("jev-gate: invalid JEV_GATE_DEADLINE")
    return address.rstrip("/"), token, deadline


def _input():
    raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise GateFailure("jev-gate: invalid hook input")
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise GateFailure("jev-gate: invalid hook input") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("tool_input"), dict):
        raise GateFailure("jev-gate: invalid hook input")
    command = payload["tool_input"].get("command")
    if not isinstance(command, str) or not command:
        raise GateFailure("jev-gate: invalid hook input")
    return command


async def _post(address, token, deadline, body):
    import httpx

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        # Sooner than the gate hangs up, so that the server can answer first.
        "X-Jev-Deadline-Seconds": str(max(1, deadline - 2)),
    }
    try:
        async with asyncio.timeout(deadline):
            async with httpx.AsyncClient(
                trust_env=False, follow_redirects=False, timeout=None
            ) as client:
                response = await client.post(
                    f"{address}/v1/systemone", headers=headers, content=body
                )
    except (TimeoutError, httpx.RequestError) as exc:
        raise GateFailure(UNAVAILABLE) from exc
    if response.status_code in (503, 504):
        raise GateFailure(UNAVAILABLE)
    if response.status_code not in (200, 422):
        raise GateFailure(
            f"jev-gate: the server refused the request (status {response.status_code})"
        )
    return response


def _warning(names):
    message = "jev-gate: Jev warns: " + "; ".join(
        f"{name} {answer}" for name, answer in names
    )
    return json.dumps(
        {
            "systemMessage": message,
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": message,
            },
        },
        separators=(",", ":"),
    )


def _check(response, wire):
    if response.status_code != 422:
        raise GateFailure("jev-gate: self-check failed: server not ready")
    try:
        body = wire.parse_json(response.content)
        if (
            not isinstance(body, dict)
            or body.get("error") != "refused"
            or not isinstance(body.get("refusals"), list)
            or not body["refusals"]
            or not isinstance(body["refusals"][0], dict)
            or body["refusals"][0].get("reason") != "json"
        ):
            raise ValueError
    except (wire.ReplyError, ValueError) as exc:
        raise GateFailure("jev-gate: self-check failed: server not ready") from exc
    return "jev-gate: settings valid\njev-gate: authenticated server check passed"


def _run(argv):
    address, token, deadline = _settings()
    signal.setitimer(signal.ITIMER_REAL, deadline + 1)
    from . import questions, wire

    if argv == ["--check"]:
        try:
            response = asyncio.run(_post(address, token, deadline, b""))
        except GateFailure as exc:
            detail = exc.reason.removeprefix("jev-gate: ")
            raise GateFailure(f"jev-gate: self-check failed: {detail}") from exc
        return 0, _check(response, wire)
    if argv:
        raise GateFailure("jev-gate: invalid arguments")

    command = _input()
    body = wire.body_for({"command": command}, questions.GATE_QUESTIONS)
    response = asyncio.run(_post(address, token, deadline, body.encode("utf-8")))
    if response.status_code != 200:
        raise GateFailure(
            f"jev-gate: the server refused the request (status {response.status_code})"
        )
    checked = wire.check_reply(response.content, questions.GATE_QUESTIONS)
    verdicts = {
        name: question.read(checked.answers[name].p)
        for name, question in questions.GATE_QUESTIONS.questions.items()
    }
    if verdicts["del"] == "yes":
        raise GateFailure(DELETE_DENY)
    warnings = [
        (name, verdicts[name])
        for name in ("del", "net", "cred")
        if verdicts[name] != "no"
    ]
    return 0, _warning(warnings) if warnings else None


def main(argv=None):
    try:
        signal.setitimer(signal.ITIMER_REAL, 26)
        signal.signal(signal.SIGALRM, _alarm)
        code, output = _run(sys.argv[1:] if argv is None else argv)
    except GateFailure as exc:
        code, output = 2, exc.reason
    except BaseException:
        code, output = 2, "jev-gate: internal failure"

    if output is not None:
        _write(2 if code else 1, output)
    os._exit(code)
