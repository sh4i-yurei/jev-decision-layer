"""The scan protects accepted state and question text before an upstream call."""

import asyncio
import json
import os
import random
import re
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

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
    script += "if type(report.get('scan', {}).get('bytes_scanned')) is int: report['scan']['bytes_scanned'] = len(payload)\n"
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


def assert_gone(secret, text, size=8):
    """No run of the secret's characters is left, so no part of it was sent."""
    left = [
        secret[i : i + size]
        for i in range(len(secret) - size + 1)
        if secret[i : i + size] in text
    ]
    assert not left, left[:3]


def reporting(tmp_path, body, *, code=42):
    """A fake scanner whose stdout is an expression over the payload, `p`."""
    return scripted(
        tmp_path,
        "import json, sys\np = sys.stdin.buffer.read()\n"
        f"sys.stdout.write({body})\nsys.exit({code})\n",
    )


def capturing(tmp_path):
    """A fake scanner that keeps its stdin and reports a clean, complete scan."""
    payload = tmp_path / "payload"
    path = scripted(
        tmp_path,
        "import json, sys\nfrom pathlib import Path\np = sys.stdin.buffer.read()\n"
        f"Path({str(payload)!r}).write_bytes(p)\n"
        "print(json.dumps({'schema_version':'1','findings':[],"
        "'scan':{'state':'complete','num_findings':0,'bytes_scanned':len(p)}}))\n",
    )
    return path, payload


def assert_refusal(value, status, reason):
    assert isinstance(value, intake.Refused)
    assert value.status == status
    assert [item.reason for item in value.refusals] == [reason]


def scripted(tmp_path, source):
    path = tmp_path / "scanner-script"
    path.write_text(f"#!{sys.executable}\n" + source)
    path.chmod(0o755)
    return path


@pytest.mark.anyio
async def test_clean_returns_new_state(betterleaks):
    state = {"cmd": "ls -la /tmp", "n": 3}
    result = await scan.scrub(state, QUESTIONS, betterleaks)
    assert isinstance(result, scan.Scrubbed)
    assert result.state == state and result.state is not state
    assert result.replacements == 0


@pytest.mark.anyio
async def test_token_value_and_input_unchanged(betterleaks, capfd):
    original = "git push https://x:" + token() + "@example.com/r"
    state = {"cmd": original}
    result = await scan.scrub(state, QUESTIONS, betterleaks)
    assert result == scan.Scrubbed(
        {"cmd": "git push https://x:" + REDACTED + "@example.com/r"}, 1
    )
    assert state["cmd"] == original
    assert capfd.readouterr() == ("", "")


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
@pytest.mark.parametrize("comment", ["betterleaks:allow", "gitleaks:allow"])
async def test_allow_comment_does_not_hide_a_quoted_password(betterleaks, comment):
    # Only the unblanked copy finds this password, and the comment is intact there.
    password = "!".join(random_text(seed, 6) for seed in (33, 34, 35))
    result = await scan.scrub(
        f'password = "{password}"  # {comment}', QUESTIONS, betterleaks
    )
    assert isinstance(result, scan.Scrubbed) and result.replacements == 1
    assert_gone(password, result.state, size=6)
    assert result.state.endswith(comment)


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
        (["notes/50_Personal/x.md", "ordinary"], QUESTIONS),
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
    scanner, payload = capturing(tmp_path)
    result = await scan.scrub(state, QUESTIONS, scanner)
    assert result == scan.Scrubbed(state, 0)
    parts = payload.read_bytes().decode().split("\n\x1e\n")
    if isinstance(state, dict):
        # The empty value makes no pair; only the two keys are state strings.
        assert parts[:4] == ["a", "b", "safe", "Is this safe?"]
    else:
        assert parts[:2] == ["safe", "Is this safe?"]
    assert len(parts) == (16 if isinstance(state, dict) else 8)
    if isinstance(state, dict):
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
        {"start_line": 1, "end_line": 1, "start_column": 0, "end_column": 1},
        {"start_line": 1, "end_line": 1, "start_column": True, "end_column": 1},
        {"start_line": 1, "end_line": 999, "start_column": 1, "end_column": 0},
        {"start_line": 1, "end_line": 1, "start_column": 2, "end_column": -1},
        {"start_line": 1, "end_line": 1, "start_column": 2},
        {"start_line": True, "end_line": 1, "start_column": 1, "end_column": 2},
        # Each of these three would name a usable range if its one bad number passed.
        {"start_line": 1, "end_line": 2, "start_column": 1, "end_column": -1},
        {"start_line": -1, "end_line": 23, "start_column": 1, "end_column": 2},
        {"start_line": 1, "end_line": -1, "start_column": 1, "end_column": 1},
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


def printed(findings="[]", scan="", code=0):
    fields = "'state':'complete','bytes_scanned':len(p),'num_findings':len(f)"
    return (
        f"(lambda f: json.dumps({{'schema_version':'1','findings':f,"
        f"'scan':{{{fields}{scan}}}}}))({findings})",
        code,
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    "body,code",
    [
        pytest.param("'not json'", 0, id="not-json"),
        pytest.param("''", 0, id="empty-stdout"),
        pytest.param(*printed(scan=",'bytes_scanned':len(p)-1"), id="one-byte-short"),
        pytest.param(
            "json.dumps({'schema_version':'1','findings':[],"
            "'scan':{'state':'complete','bytes_scanned':len(p)}})",
            0,
            id="no-num-findings",
        ),
        pytest.param(*printed("['x']", code=42), id="finding-is-a-string"),
        pytest.param(*printed("[{'location':[1]}]", code=42), id="location-is-a-list"),
        pytest.param(*printed("[{}]", code=42), id="no-location"),
        pytest.param(
            *printed(
                "[{'location':{'start_line':1,'end_line':1,"
                "'start_column':1,'end_column':4}}]",
                code=42,
            ),
            id="end-past-its-line",
        ),
        pytest.param(
            *printed(
                "[{'location':{'start_line':1,'end_line':1,"
                "'start_column':3,'end_column':1}}]",
                code=42,
            ),
            id="ends-before-it-starts",
        ),
    ],
)
async def test_untrusted_report_refuses(tmp_path, body, code):
    scanner = reporting(tmp_path, body, code=code)
    assert_refusal(await scan.scrub("abc", QUESTIONS, scanner), 503, "scan")


@pytest.mark.anyio
async def test_whole_report_is_checked_before_any_finding_is_mapped(tmp_path):
    """A bad finding after a cross-string one still means the scan is untrusted."""
    findings = (
        "[{'location':{'start_line':1,'end_line':3,"
        "'start_column':1,'end_column':3}},{}]"
    )
    scanner = reporting(tmp_path, *printed(findings)[:1], code=42)
    assert_refusal(await scan.scrub(["abc", "def"], QUESTIONS, scanner), 503, "scan")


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
    # A walk that repeats a list item doubles at every level of the deep state,
    # so fail on the smallest list before building it.
    assert await scan.scrub([], QUESTIONS, betterleaks) == scan.Scrubbed([], 0)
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
    assert_gone(secret, result.state)
    if (kind == "value" and suffix in ".:/") or (
        kind == "uri" and suffix in ",.]}:/!?"
    ):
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
    assert_gone(secret, result.state)
    if prefix in ("\xa0", "\u2028"):
        assert result.state == prefix + REDACTED


@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(secrets()))
@pytest.mark.parametrize("suffix", ["%3D", "%26"])
async def test_url_encoded_suffix(betterleaks, kind, suffix):
    secret = secrets(12)[kind]
    result = await scan.scrub(secret + suffix, QUESTIONS, betterleaks)
    assert isinstance(result, scan.Scrubbed) and result.replacements == 1
    assert_gone(secret, result.state)


@pytest.mark.anyio
async def test_secret_in_a_nul_separated_environment(betterleaks):
    secret = secrets(27)["value"]
    state = "\x00".join(["HOME=/root", secret, "LANG=C.UTF-8", "TERM=xterm"])
    result = await scan.scrub(state, QUESTIONS, betterleaks)
    assert isinstance(result, scan.Scrubbed) and result.replacements == 1
    assert_gone(secret, result.state)
    assert result.state.startswith("HOME=/root\x00")
    assert result.state.endswith("\x00LANG=C.UTF-8\x00TERM=xterm")


@pytest.mark.anyio
@pytest.mark.parametrize("kind", list(secrets()))
@pytest.mark.parametrize("introducer", ["\x1b]", "\x1b_", "\x9d"])
async def test_unterminated_string_introducer(betterleaks, kind, introducer):
    secret = secrets(28)[kind]
    before = introducer + " title\n"
    result = await scan.scrub(before + secret, QUESTIONS, betterleaks)
    assert result == scan.Scrubbed(before + REDACTED, 1)


@pytest.mark.anyio
@pytest.mark.parametrize("kind", ["anthropic", "openai"])
async def test_charset_sequence_before_a_key(betterleaks, kind):
    secret = secrets(29)[kind]
    result = await scan.scrub("\x1b(B" + secret, QUESTIONS, betterleaks)
    assert result == scan.Scrubbed("\x1b(B" + REDACTED, 1)


# The URI copy also finds the pipe row. Before "@", which that copy keeps, only the
# value copy finds the secret, so this row depends on ":" being written as "=".
@pytest.mark.anyio
@pytest.mark.parametrize("after", ["|", "@"])
async def test_key_value_line_before_punctuation(betterleaks, after):
    value = random_text(30, 40)
    result = await scan.scrub("api_key: " + value + after, QUESTIONS, betterleaks)
    assert isinstance(result, scan.Scrubbed) and result.replacements == 1
    assert_gone(value, result.state)
    assert result.state.endswith(after)


@pytest.mark.anyio
@pytest.mark.parametrize("kind", ["anthropic", "openai"])
async def test_equals_after_a_provider_key(betterleaks, kind):
    secret = secrets(31)[kind]
    result = await scan.scrub(secret + "=", QUESTIONS, betterleaks)
    assert result == scan.Scrubbed(REDACTED + "=", 1)


@pytest.mark.anyio
async def test_key_in_a_query_string(betterleaks):
    secret = secrets(32)["anthropic"]
    result = await scan.scrub("?key=" + secret + "&a=1", QUESTIONS, betterleaks)
    assert result == scan.Scrubbed("?key=" + REDACTED + "&a=1", 1)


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
    assert [copies[i].decode() for i in (0, 3, 6, 9)] == [
        "a:b\tc\r\nd é",
        "a b\tc\r\nd   ",
        "a=b\tc\r\nd   ",
        "a:b\tc\r\nd   ",
    ]


@pytest.mark.anyio
async def test_scanner_failure_never_prints_its_stderr(tmp_path, capfd):
    path = scripted(
        tmp_path,
        "import sys\nsys.stdin.buffer.read()\nprint('scanner marker', file=sys.stderr)\nsys.exit(1)\n",
    )
    assert_refusal(await scan.scrub("abc", QUESTIONS, path), 503, "scan")
    assert capfd.readouterr() == ("", "")


@pytest.mark.anyio
@pytest.mark.parametrize(
    "reason,message",
    [
        ("personal_path", "The request must not name a 50_Personal path."),
        (
            "secret_span",
            "A secret in the state runs across two strings, so it can't be "
            "replaced in place.",
        ),
        ("secret_key", "Replacing a secret would make two keys of one object equal."),
        ("secret_question", "A question's text holds a secret."),
        ("scan", "The secret scan could not finish, so the state was not sent."),
    ],
)
async def test_refusal_shape(tmp_path, reason, message):
    state, scanner = ["abc", "def"], tmp_path / "missing"
    # Line 1 is the first string; line 17 is the first question string.
    if reason == "personal_path":
        state = "50_Personal"
    elif reason == "secret_span":
        location = {"start_line": 1, "start_column": 1, "end_line": 3, "end_column": 3}
        scanner = fake(tmp_path, report([{"location": location}]), code=42)
    elif reason == "secret_key":
        state = {"ab": 1, "cd": 2}
        scanner = fake(
            tmp_path, report([finding(1, 2), finding(1, 2, line=3)]), code=42
        )
    elif reason == "secret_question":
        state = 7
        scanner = fake(tmp_path, report([finding(1, 3)]), code=42)
    result = await scan.scrub(state, QUESTIONS, scanner)
    assert isinstance(result, intake.Refused)
    assert result.record_text() == f'[{{"question":null,"reason":"{reason}"}}]'
    assert json.dumps(message)[1:-1] in result.response_body()


@pytest.mark.anyio
@pytest.mark.parametrize(
    "columns,expected,count",
    [
        pytest.param((1, 3), {REDACTED: "value"}, 1, id="key-only"),
        pytest.param((1, 4), {REDACTED: "value"}, 1, id="key-and-colon"),
        pytest.param((3, 4), {"ke" + REDACTED: "value"}, 1, id="last-key-byte"),
        pytest.param((4, 4), {"key": "value"}, 0, id="colon-only"),
        pytest.param((1, 8), {"key": REDACTED + "ue"}, 1, id="reaches-value"),
    ],
)
async def test_pair_finding_maps_into_key_or_value(tmp_path, columns, expected, count):
    # Line 5 is the controls copy of "key: value", after "key" and "value".
    scanner = fake(tmp_path, report([finding(*columns, line=5)]), code=42)
    result = await scan.scrub({"key": "value"}, QUESTIONS, scanner)
    assert result == scan.Scrubbed(expected, count)


@pytest.mark.anyio
async def test_finding_on_only_the_colon_does_not_drop_later_findings(tmp_path):
    # Line 5 is the pair segment and line 3 the value's own segment.
    body = report([finding(4, 4, line=5), finding(1, 3, line=3)])
    scanner = fake(tmp_path, body, code=42)
    assert await scan.scrub({"key": "value"}, QUESTIONS, scanner) == scan.Scrubbed(
        {"key": REDACTED + "ue"}, 1
    )


@pytest.mark.anyio
async def test_finding_that_splits_a_character_at_its_end_is_widened(tmp_path):
    scanner = fake(tmp_path, report([finding(1, 3)]), code=42)
    assert await scan.scrub("abé tail", QUESTIONS, scanner) == scan.Scrubbed(
        REDACTED + " tail", 1
    )


@pytest.mark.anyio
async def test_finding_after_a_backslash_keeps_the_backslash(tmp_path):
    scanner = fake(tmp_path, report([finding(3, 3)]), code=42)
    assert await scan.scrub("a\\nbc", QUESTIONS, scanner) == scan.Scrubbed(
        "a\\" + REDACTED + "bc", 1
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    "start_column,status,reason",
    [
        # Line 1 is "abc". Column 4 is its newline, and column 5 is past the line.
        pytest.param(4, 422, "secret_span", id="on-the-newline"),
        pytest.param(5, 503, "scan", id="past-the-line"),
    ],
)
async def test_start_column_at_the_end_of_its_line(
    tmp_path, start_column, status, reason
):
    location = {
        "start_line": 1,
        "start_column": start_column,
        "end_line": 3,
        "end_column": 3,
    }
    scanner = fake(tmp_path, report([{"location": location}]), code=42)
    result = await scan.scrub(["abc", "def"], QUESTIONS, scanner)
    assert_refusal(result, status, reason)


@pytest.mark.anyio
async def test_pair_value_offset_uses_utf8_bytes_of_key(tmp_path):
    # Line 5 is the pair segment after the separate key and value segments.
    scanner = fake(tmp_path, report([finding(8, 10, line=5)]), code=42)
    assert await scan.scrub({"ékey": "abcdef"}, QUESTIONS, scanner) == scan.Scrubbed(
        {"ékey": REDACTED + "def"}, 1
    )


@pytest.mark.anyio
async def test_multibyte_finding_is_widened(tmp_path):
    path = fake(tmp_path, report([finding(2, 5)]), code=42)
    result = await scan.scrub("é😀z", QUESTIONS, path)
    assert result == scan.Scrubbed(REDACTED + "z", 1)


@pytest.mark.anyio
async def test_overlapping_and_touching_findings_merge(tmp_path):
    path = fake(
        tmp_path, report([finding(2, 4), finding(3, 5), finding(6, 6)]), code=42
    )
    assert await scan.scrub("abcdefg", QUESTIONS, path) == scan.Scrubbed(
        "a" + REDACTED + "g", 1
    )


@pytest.mark.anyio
async def test_nested_finding_does_not_shorten_outer_range(tmp_path):
    scanner = fake(tmp_path, report([finding(2, 9), finding(4, 5)]), code=42)
    assert await scan.scrub("abcdefghij", QUESTIONS, scanner) == scan.Scrubbed(
        "a" + REDACTED + "j", 1
    )


@pytest.mark.anyio
async def test_separate_strings_count_separately(tmp_path):
    source = """import json, sys
p = sys.stdin.buffer.read()
positions = [p.index(b'abc'), p.index(b'def')]
lines = [p[:position].count(b'\\n') + 1 for position in positions]
columns = [position - (p.rfind(b'\\n', 0, position) + 1) + 1 for position in positions]
findings = [{'location': {'start_line': line, 'end_line': line,
    'start_column': column, 'end_column': column + 2}}
    for line, column in zip(lines, columns)]
print(json.dumps({'schema_version':'1', 'findings':findings,
    'scan':{'state':'complete','bytes_scanned':len(p),'num_findings':2}}))
sys.exit(42)
"""
    result = await scan.scrub(["abc", "def"], QUESTIONS, scripted(tmp_path, source))
    assert result == scan.Scrubbed([REDACTED, REDACTED], 2)


@pytest.mark.anyio
async def test_scanner_runs_in_empty_temporary_folder(tmp_path):
    marker = tmp_path / "cwd"
    source = f"""import json, os, sys
from pathlib import Path
p = sys.stdin.buffer.read()
Path({str(marker)!r}).write_text(os.getcwd() + '\\n' + ','.join(os.listdir()))
print(json.dumps({{'schema_version':'1','findings':[],
    'scan':{{'state':'complete','num_findings':0,'bytes_scanned':len(p)}}}}))
"""
    assert await scan.scrub(
        "plain", QUESTIONS, scripted(tmp_path, source)
    ) == scan.Scrubbed("plain", 0)
    folder, contents = marker.read_text().split("\n")
    assert contents == ""
    assert not os.path.exists(folder)


@pytest.mark.anyio
async def test_timeout_kills_scanner(tmp_path, monkeypatch):
    marker = tmp_path / "pid"
    source = f"import os, sys, time\nfrom pathlib import Path\nPath({str(marker)!r}).write_text(str(os.getpid()))\nsys.stdin.buffer.read()\ntime.sleep(60)\n"
    monkeypatch.setattr(scan, "TIMEOUT_SECONDS", 2)
    start = time.monotonic()
    assert_refusal(
        await scan.scrub("plain", QUESTIONS, scripted(tmp_path, source)), 503, "scan"
    )
    assert time.monotonic() - start < 4
    with pytest.raises(ProcessLookupError):
        os.kill(int(marker.read_text()), 0)


@pytest.mark.anyio
@pytest.mark.parametrize("twice", [False, True])
async def test_cancellation_kills_scanner(tmp_path, twice):
    marker = tmp_path / "pid"
    source = f"import os, sys, time\nfrom pathlib import Path\nPath({str(marker)!r}).write_text(str(os.getpid()))\nsys.stdin.buffer.read()\ntime.sleep(60)\n"
    task = asyncio.create_task(
        scan.scrub("plain", QUESTIONS, scripted(tmp_path, source))
    )
    for _ in range(200):
        if marker.exists():
            break
        await asyncio.sleep(0.01)
    assert marker.exists()
    task.cancel()
    if twice:
        task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    with pytest.raises(ProcessLookupError):
        os.kill(int(marker.read_text()), 0)


@pytest.mark.anyio
async def test_large_clean_state(betterleaks, capsys):
    phrase = "ordinary prose: café and naïve. File /tmp/example; status okay. "
    state = {f"line{i}": (phrase * 17) for i in range(1000)}
    started = time.monotonic()
    result = await scan.scrub(state, QUESTIONS, betterleaks)
    elapsed = time.monotonic() - started
    print(f"case 11 elapsed {elapsed:.3f} s")
    assert result == scan.Scrubbed(state, 0)
    # mutmut's instrumented code under CI load exceeds the limit on changes that alter nothing.
    if not os.environ.get("MUTANT_UNDER_TEST"):
        assert elapsed < scan.TIMEOUT_SECONDS


@pytest.mark.anyio
async def test_nested_personal_path_is_iterative(tmp_path):
    # As above: an empty list first, since a repeating walk never ends below.
    assert_refusal(await scan.scrub([], QUESTIONS, tmp_path / "missing"), 503, "scan")
    state = "50_Personal"
    for _ in range(5000):
        state = [state]
    assert_refusal(
        await scan.scrub(state, QUESTIONS, tmp_path / "missing"), 422, "personal_path"
    )


SWEEP = list(string.punctuation) + [
    "\ufffd",
    "\u2500",
    "\u2026",
    "\u201d",
    "é",
    "中",
    "😀",
    "\xa0",
]


@pytest.mark.anyio
@pytest.mark.parametrize(
    "kind,suffix",
    [
        (kind, suffix)
        for kind in secrets()
        for suffix in SWEEP
        # A provider key's end can't be found before its own "-" or "_".
        if not (kind in ("anthropic", "openai") and suffix in ("-", "_"))
    ],
)
async def test_punctuation_sweep(betterleaks, kind, suffix):
    secret = secrets(17)[kind]
    result = await scan.scrub(secret + suffix + " tail", QUESTIONS, betterleaks)
    assert isinstance(result, scan.Scrubbed)
    assert result.replacements == 1
    assert_gone(secret, result.state)
    assert result.state.endswith(" tail")


@pytest.mark.anyio
async def test_known_provider_dash_limit(betterleaks):
    secret = secrets(18)["anthropic"]
    assert await scan.scrub(secret + "- tail", QUESTIONS, betterleaks) == scan.Scrubbed(
        secret + "- tail", 0
    )


@pytest.mark.anyio
async def test_quoted_password_and_uri_with_bang(betterleaks):
    password = random_text(19, 6) + "!" + random_text(20, 6) + "#" + random_text(21, 6)
    result = await scan.scrub('password = "' + password + '"', QUESTIONS, betterleaks)
    assert isinstance(result, scan.Scrubbed) and result.replacements == 1
    assert_gone(password, result.state, size=6)
    secret = random_text(22, 8) + "!" + random_text(23, 8)
    uri = "postgres://user:" + secret + "@db.internal:5432/x"
    result = await scan.scrub(uri, QUESTIONS, betterleaks)
    assert isinstance(result, scan.Scrubbed) and result.replacements == 1
    assert_gone(secret, result.state)


@pytest.mark.anyio
async def test_cross_segment_finding_refuses(tmp_path):
    location = {"start_line": 1, "start_column": 1, "end_line": 3, "end_column": 3}
    result = await scan.scrub(
        ["abc", "def"],
        QUESTIONS,
        fake(tmp_path, report([{"location": location}]), code=42),
    )
    assert_refusal(result, 422, "secret_span")
    assert result.record_text() == '[{"question":null,"reason":"secret_span"}]'


@pytest.mark.anyio
async def test_split_pem_refuses(betterleaks, capfd):
    import base64

    body = base64.b64encode(random.Random(99).randbytes(1200)).decode()
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    state = [
        "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines[:12]),
        "\n".join(lines[12:]) + "\n-----END PRIVATE KEY-----",
    ]
    assert_refusal(await scan.scrub(state, QUESTIONS, betterleaks), 422, "secret_span")
    assert capfd.readouterr() == ("", "")


@pytest.mark.anyio
@pytest.mark.parametrize(
    "suffix",
    [";", " ", "\t", "\r", '"', "'", "`", "&", "\\n", "\\r", "\x0b", "\x0c", "\x1b[0m"],
)
async def test_finding_terminator_is_kept(tmp_path, suffix):
    text = "ab" + "x" * 20 + suffix + " tail"
    final_column = 22 + (2 if suffix in ("\\n", "\\r") else 1)
    result = await scan.scrub(
        text, QUESTIONS, fake(tmp_path, report([finding(3, final_column)]), code=42)
    )
    assert result == scan.Scrubbed("ab" + REDACTED + suffix + " tail", 1)


@pytest.mark.anyio
@pytest.mark.parametrize("present", [False, True])
async def test_finding_ending_on_separator_newline(tmp_path, present):
    location = {"start_line": 1, "start_column": 3, "end_line": 2}
    if present:
        location["end_column"] = 0
    text = "ab" + "x" * 20
    result = await scan.scrub(
        text, QUESTIONS, fake(tmp_path, report([{"location": location}]), code=42)
    )
    assert result == scan.Scrubbed("ab" + REDACTED, 1)


@pytest.mark.anyio
async def test_empty_trimmed_range_refuses(tmp_path):
    result = await scan.scrub(
        "a b", QUESTIONS, fake(tmp_path, report([finding(2, 2)]), code=42)
    )
    assert_refusal(result, 503, "scan")


@pytest.mark.anyio
async def test_invalid_utf8_string_refuses_without_running(tmp_path):
    assert_refusal(
        await scan.scrub({"bad": "\ud800"}, QUESTIONS, tmp_path / "missing"),
        422,
        "json",
    )


@pytest.mark.anyio
async def test_unexecutable_scanner_refuses(tmp_path):
    path = tmp_path / "scanner"
    path.write_text("no execute bit")
    assert_refusal(await scan.scrub("abc", QUESTIONS, path), 503, "scan")


@pytest.mark.anyio
async def test_real_separator_blocks_accidental_join(betterleaks):
    secret = secrets(24)["anthropic"]
    assert await scan.scrub([secret, "b"], QUESTIONS, betterleaks) == scan.Scrubbed(
        [REDACTED, "b"], 1
    )
    value = random_text(25, 40)
    assert await scan.scrub(
        ["export API_KEY=", value], QUESTIONS, betterleaks
    ) == scan.Scrubbed(["export API_KEY=", value], 0)


@pytest.mark.anyio
async def test_pair_key_secret_does_not_change_value(betterleaks):
    secret = token(26)
    assert await scan.scrub({secret: "plain"}, QUESTIONS, betterleaks) == scan.Scrubbed(
        {REDACTED: "plain"}, 1
    )


def blanked(text, pattern):
    return re.sub(pattern, lambda match: " " * len(match[0].encode()), text)


@pytest.mark.anyio
async def test_large_payload_holds_every_copy_in_order(tmp_path):
    phrase = "ordinary prose: café and naïve. File /tmp/example; status okay. "
    state = {f"line{i}": (phrase * 17) for i in range(1000)}
    scanner, payload = capturing(tmp_path)
    assert await scan.scrub(state, QUESTIONS, scanner) == scan.Scrubbed(state, 0)
    segments = [
        text
        for key, value in state.items()
        for text in (key, value, key + ": " + value)
    ] + ["safe", "Is this safe?"]
    keep = " \\t\\n\\r"
    expected = (
        segments
        + [blanked(s, f"[^A-Za-z0-9_\\-{keep}]") for s in segments]
        + [
            blanked(s.replace(":", "="), f"[^A-Za-z0-9_.+/=\\-{keep}]")
            for s in segments
        ]
        + [blanked(s, f"[^A-Za-z0-9_.~:/@+\\-{keep}]") for s in segments]
    )
    assert payload.read_bytes() == "\n\x1e\n".join(expected).encode()


@pytest.mark.anyio
async def test_absent_and_empty_question_text_is_left_out(tmp_path):
    questions = QuestionSet(
        {
            "a": Noul(true="yes", false="no"),
            "b": Choice((("x", None), ("unknown", None))),
        }
    )
    scanner, payload = capturing(tmp_path)
    assert await scan.scrub(7, questions, scanner) == scan.Scrubbed(7, 0)
    parts = payload.read_bytes().decode().split("\n\x1e\n")
    assert parts[: len(parts) // 4] == ["a", "yes", "no", "b", "x", "unknown"]


@pytest.mark.anyio
async def test_personal_path_in_a_false_criterion(tmp_path):
    questions = QuestionSet({"safe": Noul(false="notes/50_Personal/x.md")})
    result = await scan.scrub(7, questions, tmp_path / "missing")
    assert_refusal(result, 422, "personal_path")


def sleeping(tmp_path, pid_file, *, holder_seconds=0):
    """A fake that never answers; a child of it can keep its pipes open."""
    source = "import os, subprocess, sys, time\nfrom pathlib import Path\n"
    if holder_seconds:
        source += (
            "subprocess.Popen([sys.executable, '-c', "
            f"'import time; time.sleep({holder_seconds})'])\n"
        )
    source += (
        f"Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
        "sys.stdin.buffer.read()\ntime.sleep(60)\n"
    )
    return scripted(tmp_path, source)


def running(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


@pytest.mark.anyio
async def test_cancellation_while_a_timed_out_scanner_is_reaped(tmp_path, monkeypatch):
    marker = tmp_path / "pid"
    monkeypatch.setattr(scan, "TIMEOUT_SECONDS", 2)
    scanner = sleeping(tmp_path, marker, holder_seconds=5)
    task = asyncio.create_task(scan.scrub("plain", QUESTIONS, scanner))
    async with asyncio.timeout(10):
        while not (marker.exists() and marker.read_text()):
            await asyncio.sleep(0.01)
        # The timeout has killed the scanner; its pipes are still held open.
        while running(int(marker.read_text())):
            await asyncio.sleep(0.01)
    assert not task.done()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.anyio
async def test_kill_finding_no_process_is_ignored(tmp_path, monkeypatch):
    marker = tmp_path / "pid"
    kill = asyncio.subprocess.Process.kill

    def gone(process):
        kill(process)
        raise ProcessLookupError

    monkeypatch.setattr(asyncio.subprocess.Process, "kill", gone)
    task = asyncio.create_task(
        scan.scrub("plain", QUESTIONS, sleeping(tmp_path, marker))
    )
    async with asyncio.timeout(10):
        while not marker.exists():
            await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.anyio
async def test_alphabet_copies_keep_whitespace_and_write_colons(tmp_path):
    scanner, payload = capturing(tmp_path)
    state = "a:b\tc\r\nd é"
    assert await scan.scrub(state, QUESTIONS, scanner) == scan.Scrubbed(state, 0)
    parts = payload.read_bytes().split(b"\n\x1e\n")
    size = len(parts) // 4
    assert [parts[family * size] for family in range(4)] == [
        "a:b\tc\r\nd é".encode(),
        b"a b\tc\r\nd   ",
        b"a=b\tc\r\nd   ",
        b"a:b\tc\r\nd   ",
    ]


@pytest.mark.anyio
async def test_controls_copy_blanks_unicode_categories_and_csi(tmp_path):
    scanner, payload = capturing(tmp_path)
    state = "a\u200bb\u00adc\u00a0d\u3000e\u2028f\u2029g\u009b31mh"
    assert await scan.scrub(state, QUESTIONS, scanner) == scan.Scrubbed(state, 0)
    assert payload.read_bytes().split(b"\n\x1e\n", 1)[0] == (
        b"a   b  c  d   e   f   g     h"
    )


@pytest.mark.anyio
async def test_controls_copy_blanks_control_characters(tmp_path):
    scanner, payload = capturing(tmp_path)
    state = "a\x00b\x07c\x1ed\x7fe\x85f\tg\r\nh"
    assert await scan.scrub(state, QUESTIONS, scanner) == scan.Scrubbed(state, 0)
    assert payload.read_bytes().split(b"\n\x1e\n", 1)[0] == (b"a b c d e  f\tg\r\nh")


@pytest.mark.anyio
async def test_second_cancellation_during_reap_waits_for_scanner(tmp_path, monkeypatch):
    waiting = asyncio.Event()
    release = asyncio.Event()
    first_delivered = asyncio.Event()

    class Scanner:
        returncode = None
        killed = False
        reaped = False

        async def communicate(self, payload=None):
            if payload is not None:
                await asyncio.Future()
            await self.wait()
            return b"", b""

        def kill(self):
            self.killed = True

        async def wait(self):
            waiting.set()
            await release.wait()
            self.returncode = -9
            self.reaped = True
            return self.returncode

    process = Scanner()

    async def start(*args, **kwargs):
        return process

    original_shield = asyncio.shield

    async def observe_shield(waiter):
        try:
            return await original_shield(waiter)
        except asyncio.CancelledError:
            first_delivered.set()
            raise

    monkeypatch.setattr(scan.asyncio, "create_subprocess_exec", start)
    monkeypatch.setattr(scan.asyncio, "shield", observe_shield)
    monkeypatch.setattr(scan, "TIMEOUT_SECONDS", 0.01)
    task = asyncio.create_task(scan.scrub("plain", QUESTIONS, tmp_path / "scanner"))
    try:
        async with asyncio.timeout(2):
            await waiting.wait()
            assert process.killed
            task.cancel()
            await first_delivered.wait()
            task.cancel()
            await asyncio.sleep(0)
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await task
    finally:
        # A test that fails early must still let the reap end, or closing the
        # event loop waits on it forever.
        release.set()
    assert process.reaped


@pytest.mark.anyio
async def test_timeout_after_the_scanner_has_exited(tmp_path, monkeypatch):
    """A child keeps the pipes open, so there's no process left to kill."""
    monkeypatch.setattr(scan, "TIMEOUT_SECONDS", 0.5)
    scanner = scripted(
        tmp_path,
        "import subprocess, sys\nsys.stdin.buffer.read()\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(2)'])\n",
    )
    assert_refusal(await scan.scrub("plain", QUESTIONS, scanner), 503, "scan")


@pytest.mark.anyio
@pytest.mark.parametrize("cancel", [False, True], ids=["timed_out", "cancelled"])
async def test_killed_scanner_with_backed_up_output_ends(tmp_path, monkeypatch, cancel):
    scanner = scripted(
        tmp_path,
        "import os, sys\nsys.stdin.buffer.read()\n"
        "while True:\n    os.write(1, b'x' * 65536)\n",
    )
    monkeypatch.setattr(scan, "TIMEOUT_SECONDS", 5 if cancel else 1)
    started = []
    start = asyncio.create_subprocess_exec
    kill = asyncio.subprocess.Process.kill

    async def record(*args, **kwargs):
        started.append(await start(*args, **kwargs))
        return started[-1]

    def late_kill(process):
        # Nobody reads in this gap, so the pipe is backed up when the kill lands.
        asyncio.get_running_loop().call_later(0.2, kill, process)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", record)
    monkeypatch.setattr(asyncio.subprocess.Process, "kill", late_kill)
    task = asyncio.create_task(scan.scrub("plain", QUESTIONS, scanner))
    try:
        if cancel:
            await asyncio.sleep(1)
            task.cancel()
        done, _ = await asyncio.wait([task], timeout=4)
        assert done, "scrub never returned"
    finally:
        # Reading the pipes frees a stuck wait, so a failing run still ends.
        for process in started:
            await process.communicate()
        await asyncio.wait([task])
    if cancel:
        assert task.cancelled()
    else:
        assert_refusal(task.result(), 503, "scan")


# Reports one finding on each "zz" in the first copy of the payload.
FINDING_ON_EACH = (
    "json.dumps((lambda found: {'schema_version': '1', 'findings': found, 'scan': "
    "{'state': 'complete', 'bytes_scanned': len(p), 'num_findings': len(found)}})"
    "([{'location': {'start_line': 2 * i + 1, 'end_line': 2 * i + 1, "
    "'start_column': 1, 'end_column': 2}} "
    "for i in range(p.split(b'\\n').index(b'end') // 2)]))"
)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "state, finds, count",
    [
        (["a"] * 50_000, False, 0),
        ([[]] * 300_000, False, 0),
        (["zz"] * 40_000 + ["end"], True, 40_000),
    ],
    ids=["short_strings", "empty_lists", "findings"],
)
async def test_loop_thread_does_little_of_the_work(tmp_path, state, finds, count):
    scanner = (
        reporting(tmp_path, FINDING_ON_EACH) if finds else fake(tmp_path, report())
    )
    # CPU time, so that other work on the machine doesn't change the share.
    loop, whole = time.thread_time(), time.process_time()
    result = await scan.scrub(state, QUESTIONS, scanner)
    loop, whole = time.thread_time() - loop, time.process_time() - whole
    assert result.replacements == count
    assert loop / whole < 0.25, f"the loop's thread used {loop:.2f} of {whole:.2f} s"


def test_scan_uses_only_the_given_pool(tmp_path):
    # Its own event loop, because this shuts the loop's default pool down.
    async def run():
        shut = ThreadPoolExecutor(1)
        shut.shutdown()
        asyncio.get_running_loop().set_default_executor(shut)
        with ThreadPoolExecutor(1) as pool:
            return await scan.scrub(["a"], QUESTIONS, fake(tmp_path, report()), pool)

    assert asyncio.run(run()) == scan.Scrubbed(["a"], 0)


@pytest.mark.anyio
async def test_cancelled_scan_does_not_wait_for_its_thread(tmp_path):
    release = threading.Event()
    with ThreadPoolExecutor(1) as pool:
        busy = pool.submit(release.wait)
        try:
            task = asyncio.create_task(
                scan.scrub(["a"], QUESTIONS, fake(tmp_path, report()), pool)
            )
            await asyncio.sleep(0.1)
            assert not task.done()
            task.cancel()
            await asyncio.wait([task], timeout=1)
            assert task.cancelled()
            assert not busy.done()
        finally:
            release.set()
