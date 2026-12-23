"""The scan protects accepted state and question text before an upstream call."""

import asyncio
import json
import os
import random
import string
import sys
import time

import pytest

from jev_decision_layer import intake, scan
from jev_decision_layer.questions import Choice, Noul, QuestionSet


REDACTED = "[REDACTED]"
QUESTIONS = QuestionSet({"safe": Noul(instructions="Is this safe?")})


def random_text(seed, length):
    rng = random.Random(seed)
    return "".join(
        rng.choice(string.ascii_letters + string.digits) for _ in range(length)
    )


def token(seed=1):
    return "ghp_" + random_text(seed, 36)


def secrets(seed=1):
    rng = random.Random(seed)

    def take(n):
        return "".join(
            rng.choice(string.ascii_letters + string.digits) for _ in range(n)
        )

    return {
        "anthropic": "sk-ant-api03-" + take(93) + "AA",
        "openai": "sk-proj-" + take(74) + "T3Blbk" + "FJ" + take(74),
        "value": "API_KEY=" + take(40),
        "uri": "postgres://user:" + take(20) + "@db.internal:5432/x",
    }


def fake(tmp_path, body, *, code=0):
    path = tmp_path / "scanner"
    script = (
        f"#!{sys.executable}\nimport json, sys\npayload = sys.stdin.buffer.read()\n"
    )
    script += "report = " + repr(body) + "\n"
    script += "report['scan']['bytes_scanned'] = len(payload)\n"
    script += "print(json.dumps(report))\n"
    script += f"sys.exit({code})\n"
    path.write_text(script)
    path.chmod(0o755)
    return path


def report(findings=()):
    return {
        "schema_version": "1",
        "scan": {
            "state": "complete",
            "bytes_scanned": 0,
            "num_findings": len(findings),
        },
        "findings": list(findings),
    }


def finding(start, end, *, line=1):
    return {
        "location": {
            "start_line": line,
            "end_line": line,
            "start_column": start,
            "end_column": end,
        }
    }


def assert_refusal(value, status, reason):
    assert isinstance(value, intake.Refused)
    assert value.status == status
    assert [item.reason for item in value.refusals] == [reason]


@pytest.mark.anyio
async def test_clean_returns_new_state(betterleaks):
    state = {"cmd": "ls -la /tmp", "n": 3}
    result = await scan.scrub(state, QUESTIONS, betterleaks)
    assert isinstance(result, scan.Scrubbed)
    assert result.state == state and result.state is not state
    assert result.replacements == 0


@pytest.mark.anyio
async def test_token_value_and_input_unchanged(betterleaks):
    original = "git push https://x:" + token() + "@example.com/r"
    state = {"cmd": original}
    result = await scan.scrub(state, QUESTIONS, betterleaks)
    assert result == scan.Scrubbed(
        {"cmd": "git push https://x:" + REDACTED + "@example.com/r"}, 1
    )
    assert state["cmd"] == original


@pytest.mark.anyio
async def test_key_array_and_multibyte(betterleaks):
    first, second = token(2), token(3)
    state = {"env": {first: "set"}, "lines": ["naïve", "é😀中 " + second]}
    result = await scan.scrub(state, QUESTIONS, betterleaks)
    assert result == scan.Scrubbed(
        {"env": {REDACTED: "set"}, "lines": ["naïve", "é😀中 " + REDACTED]}, 2
    )
    assert list(result.state) == list(state)


@pytest.mark.anyio
async def test_allow_comments_do_not_hide_tokens(betterleaks):
    state = [
        "export T=" + token(4) + "  # betterleaks:allow",
        "export T=" + token(5) + "  # gitleaks:allow",
    ]
    result = await scan.scrub(state, QUESTIONS, betterleaks)
    assert result == scan.Scrubbed(
        [
            "export T=" + REDACTED + "  # betterleaks:allow",
            "export T=" + REDACTED + "  # gitleaks:allow",
        ],
        2,
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    "name,value", [("BETTERLEAKS_CONFIG", "empty"), ("BETTERLEAKS_CONFIG_TOML", " ")]
)
async def test_caller_environment_is_not_used(
    betterleaks, monkeypatch, tmp_path, name, value
):
    if name == "BETTERLEAKS_CONFIG":
        config = tmp_path / value
        config.write_text("")
        value = str(config)
    monkeypatch.setenv(name, value)
    result = await scan.scrub({"v": token(6)}, QUESTIONS, betterleaks)
    assert result == scan.Scrubbed({"v": REDACTED}, 1)


@pytest.mark.anyio
async def test_equal_redacted_keys_refuse(betterleaks):
    result = await scan.scrub(
        {"a" + token(7): 1, "a" + token(8): 2}, QUESTIONS, betterleaks
    )
    assert_refusal(result, 422, "secret_key")


@pytest.mark.anyio
@pytest.mark.parametrize(
    "state,questions",
    [
        ({"deep": [1, {"x": "notes/50_Personal/x.md"}]}, QUESTIONS),
        ({"notes/50_Personal/x.md": 1}, QUESTIONS),
        ({"ok": 1}, QuestionSet({"safe": Noul(true="notes/50_Personal/x.md")})),
    ],
)
async def test_personal_path_prevents_scan(tmp_path, state, questions):
    marker = tmp_path / "ran"
    scanner = tmp_path / "scanner"
    scanner.write_text(
        f"#!{sys.executable}\nfrom pathlib import Path\nPath({str(marker)!r}).touch()\n"
    )
    scanner.chmod(0o755)
    assert_refusal(await scan.scrub(state, questions, scanner), 422, "personal_path")
    assert not marker.exists()


@pytest.mark.anyio
async def test_personal_path_is_case_sensitive(tmp_path):
    result = await scan.scrub({"x": "50_personal"}, QUESTIONS, fake(tmp_path, report()))
    assert result == scan.Scrubbed({"x": "50_personal"}, 0)


@pytest.mark.anyio
@pytest.mark.parametrize("state", [{"a": "", "b": [1, None, True]}, 7])
async def test_no_state_strings_still_scans_questions(tmp_path, state):
    result = await scan.scrub(state, QUESTIONS, fake(tmp_path, report()))
    assert result == scan.Scrubbed(state, 0)
    assert result.state is not state


@pytest.mark.anyio
@pytest.mark.parametrize(
    "bad",
    [
        {"schema_version": "2"},
        {"scan": None},
        {"scan": {"state": "partial"}},
        {"scan": {"bytes_scanned": "0"}},
        {"findings": {}},
        {"scan": {"num_findings": 2}},
        {"scan": {"num_findings": None}},
    ],
)
async def test_bad_report_shape_refuses(tmp_path, bad):
    value = report()
    for key, part in bad.items():
        if isinstance(part, dict) and isinstance(value.get(key), dict):
            value[key].update(part)
        else:
            value[key] = part
    assert_refusal(
        await scan.scrub("abc", QUESTIONS, fake(tmp_path, value)), 503, "scan"
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    "location",
    [
        {"start_line": 0, "end_line": 1, "start_column": 1, "end_column": 1},
        {"start_line": 1, "end_line": 1, "start_column": True, "end_column": 1},
        {"start_line": 1, "end_line": 999, "start_column": 1, "end_column": 0},
        {"start_line": 1, "end_line": 1, "start_column": 2, "end_column": -1},
        {"start_line": 1, "end_line": 1, "start_column": 2},
    ],
)
async def test_bad_location_refuses(tmp_path, location):
    value = report([{"location": location}])
    assert_refusal(
        await scan.scrub("abc", QUESTIONS, fake(tmp_path, value, code=42)), 503, "scan"
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    "code,body", [(1, report()), (42, report()), (0, report([finding(1, 1)]))]
)
async def test_bad_exit_refuses(tmp_path, code, body):
    assert_refusal(
        await scan.scrub("abc", QUESTIONS, fake(tmp_path, body, code=code)), 503, "scan"
    )


@pytest.mark.anyio
async def test_missing_scanner_refuses(tmp_path):
    assert_refusal(
        await scan.scrub("abc", QUESTIONS, tmp_path / "missing"), 503, "scan"
    )


@pytest.mark.anyio
async def test_question_secret_refuses(betterleaks):
    questions = QuestionSet({"safe": Noul(instructions="Check " + token(9))})
    assert_refusal(
        await scan.scrub({"x": "plain"}, questions, betterleaks), 422, "secret_question"
    )
    questions = QuestionSet({"kind": Choice((("yes", "fine"), ("unknown", token(9))))})
    assert_refusal(
        await scan.scrub({"x": "plain"}, questions, betterleaks), 422, "secret_question"
    )


@pytest.mark.anyio
async def test_deep_state_is_iterative(betterleaks):
    state = token(10)
    for _ in range(5000):
        state = [state]
    result = await scan.scrub(state, QUESTIONS, betterleaks)
    assert isinstance(result, scan.Scrubbed) and result.replacements == 1
    value = result.state
    for _ in range(5000):
        value = value[0]
    assert value == REDACTED


@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(secrets()))
@pytest.mark.parametrize(
    "suffix",
    [
        "\x00",
        "\x1b",
        "\x7f",
        "\xa0",
        "\u2028",
        ",",
        ".",
        "|",
        "&",
        "]",
        "}",
        ":",
        "/",
        "!",
        "?",
        "\\",
        "\ufffd",
        "\u2500",
        "\u2026",
        "\u201d",
    ],
)
async def test_secret_with_suffix(betterleaks, kind, suffix):
    secret = secrets(11)[kind]
    result = await scan.scrub(secret + suffix, QUESTIONS, betterleaks)
    assert isinstance(result, scan.Scrubbed)
    assert result.replacements == 1
    assert secret not in result.state
    if kind == "value" and suffix in ".:/":
        assert result.state == REDACTED
    else:
        assert result.state == REDACTED + suffix


@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(secrets()))
@pytest.mark.parametrize("prefix", ["\xa0", "\u2028", "%3D", "%26"])
async def test_secret_with_prefix(betterleaks, kind, prefix):
    secret = secrets(12)[kind]
    result = await scan.scrub(prefix + secret, QUESTIONS, betterleaks)
    assert isinstance(result, scan.Scrubbed) and result.replacements == 1
    assert secret not in result.state


@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(secrets()))
@pytest.mark.parametrize("terminator", [" ", "\r", ";", ")", '"', "'", "`", "&", "\\n"])
async def test_terminator_kept(betterleaks, kind, terminator):
    secret = secrets(13)[kind]
    result = await scan.scrub(secret + terminator, QUESTIONS, betterleaks)
    assert result == scan.Scrubbed(REDACTED + terminator, 1)


@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(secrets()))
@pytest.mark.parametrize(
    "wrap", ["\x1b[32m{secret}\x1b[0m", "{secret}\x1b[0m", "\x1b]0;run {secret}\x07"]
)
async def test_escape_sequences_keep_secret_visible(betterleaks, kind, wrap):
    secret = secrets(14)[kind]
    result = await scan.scrub(wrap.format(secret=secret), QUESTIONS, betterleaks)
    assert result == scan.Scrubbed(wrap.format(secret=REDACTED), 1)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "name",
    [
        "api_key",
        "password",
        "token",
        "client_secret",
        "secret",
        "authorization",
        "DB_PASSWORD",
        "aws_secret_access_key",
    ],
)
async def test_pair_segment_finds_value_only(betterleaks, name):
    result = await scan.scrub({name: random_text(15, 40)}, QUESTIONS, betterleaks)
    assert result == scan.Scrubbed({name: REDACTED}, 1)


@pytest.mark.anyio
async def test_pair_and_standalone_count_once(betterleaks):
    assert await scan.scrub(
        {"token": token(16)}, QUESTIONS, betterleaks
    ) == scan.Scrubbed({"token": REDACTED}, 1)


@pytest.mark.anyio
async def test_pair_plain_text_is_clean(betterleaks):
    assert await scan.scrub(
        {"notes": "a plain sentence"}, QUESTIONS, betterleaks
    ) == scan.Scrubbed({"notes": "a plain sentence"}, 0)


@pytest.mark.anyio
async def test_four_copies_keep_whitespace(tmp_path):
    payload_file = tmp_path / "payload"
    script = tmp_path / "scanner"
    script.write_text(
        f"#!{sys.executable}\nimport json, sys\nfrom pathlib import Path\n"
        f"p = sys.stdin.buffer.read()\nPath({str(payload_file)!r}).write_bytes(p)\n"
        "print(json.dumps({'schema_version':'1','findings':[],"
        "'scan':{'state':'complete','num_findings':0,'bytes_scanned':len(p)}}))\n"
    )
    script.chmod(0o755)
    assert await scan.scrub("a:b\tc\r\nd é", QUESTIONS, script) == scan.Scrubbed(
        "a:b\tc\r\nd é", 0
    )
    assert payload_file.exists()
    copies = payload_file.read_bytes().split(b"\n\x1e\n")
    assert [copies[i].decode() for i in (0, 2, 4, 6)] == [
        "a:b\tc\r\nd é",
        "a b\tc\r\nd   ",
        "a=b\tc\r\nd   ",
        "a:b\tc\r\nd   ",
    ]
