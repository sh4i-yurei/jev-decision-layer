"""Replace secrets in accepted state with one isolated Betterleaks scan."""

import asyncio
import bisect
import contextvars
import hashlib
import os
import re
import tempfile
import unicodedata
from concurrent.futures import Executor
from dataclasses import dataclass
from pathlib import Path

from . import intake, pin, wire
from .questions import Choice, QuestionSet

TIMEOUT_SECONDS = 5
SEPARATOR = b"\n\x1e\n"
REDACTION = "[REDACTED]"
SEQUENCE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b\[|\x1b[\]PX^_]|\x1b\\|\x1b[ -/]*[0-~]"
)


def _outside(alphabet: str) -> re.Pattern:
    """Runs of characters an alphabet copy blanks: not in it, and not whitespace."""
    return re.compile(rf"[^{alphabet} \t\n\r]+")


NOT_TOKEN = _outside(r"A-Za-z0-9_\-")
NOT_VALUE = _outside(r"A-Za-z0-9_\-.+/=")
NOT_URI = _outside(r"A-Za-z0-9_\-.~:/@+")
TERMINATORS = b" \t\r\n\x0b\x0c\"'`;)&"


@dataclass(frozen=True)
class Scrubbed:
    state: object
    replacements: int


@dataclass(eq=False)
class _Target:
    text: str
    result: str = ""


@dataclass
class _Array:
    items: list


@dataclass
class _Object:
    entries: list


@dataclass
class _Segment:
    text: str
    kind: str
    target: _Target | None = None
    key: _Target | None = None
    prefix: int = 0


def _question_strings(questions: QuestionSet):
    for name, question in questions.questions.items():
        yield name
        if question.instructions is not None:
            yield question.instructions
        if isinstance(question, Choice):
            for option, description in question.options:
                yield option
                if description is not None:
                    yield description
        else:
            if question.true is not None:
                yield question.true
            if question.false is not None:
                yield question.false


def _collect(state, questions):
    root, segments, personal = [None], [], False
    tasks = [("visit", state, root, 0)]
    while tasks:
        action, value, parent, slot = tasks.pop()
        if action == "pair":
            key, child = parent
            prefix = len((key.text + ": ").encode("utf-8"))
            segments.append(
                _Segment(key.text + ": " + child.text, "pair", child, key, prefix)
            )
            continue
        if isinstance(value, str):
            target = _Target(value, value)
            parent[slot] = target
            personal |= "50_Personal" in value
            if value:
                segments.append(_Segment(value, "state", target))
        elif isinstance(value, list):
            node = _Array([None] * len(value))
            parent[slot] = node
            for index in range(len(value) - 1, -1, -1):
                tasks.append(("visit", value[index], node.items, index))
        elif isinstance(value, dict):
            node = _Object([[None, None] for _ in value])
            parent[slot] = node
            for index, (key, child) in reversed(list(enumerate(value.items()))):
                entry = node.entries[index]
                if isinstance(child, str) and child:
                    tasks.append(("pair", None, entry, None))
                tasks.append(("visit", child, entry, 1))
                tasks.append(("visit", key, entry, 0))
        else:
            parent[slot] = value
    for value in _question_strings(questions):
        personal |= "50_Personal" in value
        segments.append(_Segment(value, "question"))
    return root[0], segments, personal


def _spaces(value: str) -> str:
    return " " * len(value.encode("utf-8"))


def _hidden(char: str) -> bool:
    category = unicodedata.category(char)
    return (
        (category == "Cc" and char not in "\t\n\r")
        or category in ("Cf", "Zl", "Zp")
        or (category == "Zs" and char != " ")
    )


def _blank(match: re.Match) -> str:
    return _spaces(match.group())


def _controls(value: str) -> str:
    value = SEQUENCE.sub(_blank, value)
    hidden = {ord(char): _spaces(char) for char in set(value) if _hidden(char)}
    return value.translate(hidden)


def _payload(segments):
    controls = [_controls(segment.text) for segment in segments]
    copies, starts, ends, cursor = [], [], [], 0
    for family in range(4):
        for segment, plain in zip(segments, controls):
            if family == 0:
                part = plain
            elif family == 1:
                part = NOT_TOKEN.sub(_blank, plain)
            elif family == 2:
                part = NOT_VALUE.sub(_blank, plain.replace(":", "="))
            else:
                part = NOT_URI.sub(_blank, plain)
            encoded = part.encode("utf-8")
            copies.append((segment, encoded))
            starts.append(cursor)
            cursor += len(encoded)
            ends.append(cursor)
            cursor += len(SEPARATOR)
    return SEPARATOR.join(part for _, part in copies), copies, starts, ends


class ScannerError(Exception):
    """The scanner is missing or isn't the pinned build."""


def check_scanner(scanner: Path) -> None:
    """Raise ScannerError unless `scanner` is the pinned binary and can be run."""
    try:
        if scanner.is_file() and os.access(scanner, os.X_OK):
            with scanner.open("rb") as binary:
                digest = hashlib.file_digest(binary, "sha256").hexdigest()
            if digest == pin.BETTERLEAKS_SHA256:
                return
    except OSError:
        pass
    raise ScannerError(scanner)


async def _wait_after_kill(process):
    if process.returncode is None:
        try:
            process.kill()
        except ProcessLookupError:
            pass
    # wait() ends only once the pipes are closed, and a pipe that backed up
    # before the kill closes only when it is read. communicate() reads both.
    waiter = asyncio.create_task(process.communicate())
    cancelled = None
    while not waiter.done():
        try:
            await asyncio.shield(waiter)
        except asyncio.CancelledError as exc:
            cancelled = exc
    await waiter
    if cancelled is not None:
        raise cancelled


async def _run(scanner: Path, payload: bytes):
    with tempfile.TemporaryDirectory() as folder:
        process = await asyncio.create_subprocess_exec(
            scanner,
            "stdin",
            "--no-banner",
            "--no-color",
            "-l",
            "error",
            "--redact",
            "--no-allow-signatures",
            "--exit-code",
            "42",
            "-o",
            "-",
            env={},
            cwd=folder,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            async with asyncio.timeout(TIMEOUT_SECONDS):
                stdout, _stderr = await process.communicate(payload)
        except BaseException:
            await _wait_after_kill(process)
            raise
    return process.returncode, stdout


def _line_offsets(payload: bytes):
    starts = [0]
    for match in re.finditer(b"\n", payload):
        starts.append(match.end())
    return starts


def _report_findings(stdout, code, payload):
    try:
        report = wire.parse_json(stdout)
    except wire.ReplyError as exc:
        raise ValueError("invalid scan JSON") from exc
    if not isinstance(report, dict) or report.get("schema_version") != "1":
        raise ValueError("invalid scan schema")
    scan = report.get("scan")
    findings = report.get("findings")
    if (
        not isinstance(scan, dict)
        or scan.get("state") != "complete"
        or type(scan.get("bytes_scanned")) is not int
        or scan["bytes_scanned"] != len(payload)
        or not isinstance(findings, list)
        or type(scan.get("num_findings")) is not int
        or scan["num_findings"] != len(findings)
        or code not in (0, 42)
        or (code == 42) != bool(findings)
    ):
        raise ValueError("invalid scan result")
    return findings


def _trimmed_range(finding, payload, line_starts):
    if not isinstance(finding, dict) or not isinstance(finding.get("location"), dict):
        raise ValueError("invalid finding")
    location = finding["location"]
    sl, el = location.get("start_line"), location.get("end_line")
    sc, ec = location.get("start_column"), location.get("end_column", 0)
    if (
        type(sl) is not int
        or type(el) is not int
        or type(sc) is not int
        or type(ec) is not int
        or min(sl, el, sc) < 1
        or ec < 0
        or sl > len(line_starts)
        or el > len(line_starts)
    ):
        raise ValueError("invalid location")
    start, end = line_starts[sl - 1] + sc - 1, line_starts[el - 1] + ec
    start_line_end = line_starts[sl] - 1 if sl < len(line_starts) else len(payload)
    end_line_end = line_starts[el] - 1 if el < len(line_starts) else len(payload)
    # A range that ends before it starts is refused below, with the empty ones.
    if start > start_line_end or end > end_line_end:
        raise ValueError("invalid range")
    while end > start:
        if payload.endswith((b"\\n", b"\\r"), start, end):
            end -= 2
        elif payload[end - 1] in TERMINATORS:
            end -= 1
        else:
            break
    if end <= start:
        raise ValueError("empty trimmed range")
    return start, end


def _report_ranges(stdout, code, payload, copies, starts, ends):
    findings = _report_findings(stdout, code, payload)
    line_starts = _line_offsets(payload)
    # Every finding is checked before any is mapped: one bad finding means the
    # report can't be trusted, whatever an earlier finding would have refused.
    spans = [_trimmed_range(finding, payload, line_starts) for finding in findings]
    ranges = {}
    for start, end in spans:
        index = bisect.bisect_right(starts, start) - 1
        # A range is never empty, so one that starts past its copy ends past it too.
        if index < 0 or end > ends[index]:
            return "secret_span", {}
        segment = copies[index][0]
        if segment.kind == "question":
            return "secret_question", {}
        x, y = start - starts[index], end - starts[index]
        if segment.kind == "pair":
            if y > segment.prefix:
                target = segment.target
                x, y = max(x, segment.prefix) - segment.prefix, y - segment.prefix
            elif x < segment.prefix - 2:
                target = segment.key
                y = min(y, segment.prefix - 2)
            else:
                continue
        else:
            target = segment.target
        ranges.setdefault(target, []).append((x, y))
    return None, ranges


def _replace(ranges):
    total = 0
    for target, spans in ranges.items():
        original = target.text.encode("utf-8")
        widened = []
        for start, end in spans:
            while start and original[start] & 0xC0 == 0x80:
                start -= 1
            while end < len(original) and original[end] & 0xC0 == 0x80:
                end += 1
            widened.append((start, end))
        merged = []
        for start, end in sorted(widened):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(end, merged[-1][1])
            else:
                merged.append([start, end])
        output, cursor = [], 0
        for start, end in merged:
            output.extend((original[cursor:start], REDACTION.encode()))
            cursor = end
        output.append(original[cursor:])
        target.result = b"".join(output).decode("utf-8")
        total += len(merged)
    return total


def _rebuild(node):
    root = [None]
    stack = [(node, root, 0)]
    while stack:
        current, parent, slot = stack.pop()
        if isinstance(current, _Target):
            parent[slot] = current.result
        elif isinstance(current, _Array):
            output = [None] * len(current.items)
            parent[slot] = output
            for index in range(len(output) - 1, -1, -1):
                stack.append((current.items[index], output, index))
        elif isinstance(current, _Object):
            output = {}
            parent[slot] = output
            for key, value in current.entries:
                name = key.result
                if name in output:
                    raise ValueError("equal keys")
                output[name] = None
            for key, value in reversed(current.entries):
                stack.append((value, output, key.result))
        else:
            parent[slot] = current
    return root[0]


def _prepare(state, questions):
    node, segments, personal = _collect(state, questions)
    return node, None if personal else _payload(segments)


def _finish(node, code, stdout, payload, copies, starts, ends):
    try:
        reason, ranges = _report_ranges(stdout, code, payload, copies, starts, ends)
    except Exception:
        return intake.request_refusal(503, "scan")
    if reason is not None:
        return intake.request_refusal(422, reason)
    count = _replace(ranges)
    try:
        result = _rebuild(node)
    except ValueError:
        return intake.request_refusal(422, "secret_key")
    return Scrubbed(result, count)


async def _in_thread(pool, function, *args):
    """asyncio.to_thread, in the caller's pool."""
    context = contextvars.copy_context()
    return await asyncio.get_running_loop().run_in_executor(
        pool, context.run, function, *args
    )


async def scrub(
    state: object,
    questions: QuestionSet,
    scanner: Path,
    pool: Executor | None = None,
) -> Scrubbed | intake.Refused:
    """Return the state with its secrets replaced, or why it can't be sent.

    The work on either side of the scanner runs in `pool`, or in the event
    loop's default pool when it is None. A cancelled call raises at once, but
    a thread it had started runs on and keeps its place in the pool until it
    finishes; its result is dropped.
    """
    try:
        node, prepared = await _in_thread(pool, _prepare, state, questions)
    except UnicodeEncodeError:
        return intake.request_refusal(422, "json")
    if prepared is None:
        return intake.request_refusal(422, "personal_path")
    try:
        code, stdout = await _run(scanner, prepared[0])
    except Exception:
        return intake.request_refusal(503, "scan")
    return await _in_thread(pool, _finish, node, code, stdout, *prepared)
