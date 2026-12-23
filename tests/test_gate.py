"""Behavioral checks for the shell gate against a local stand-in server."""

import json
import io
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from jev_decision_layer import pin, wire


class GateExit(BaseException):
    def __init__(self, code):
        self.code = code


def reply(net=0.1, cred=0.1, deletion=0.1):
    return json.dumps(
        {
            "model": pin.MODEL,
            "answers": {
                "net": {"type": "noul", "noul": net},
                "cred": {"type": "noul", "noul": cred},
                "del": {"type": "noul", "noul": deletion},
            },
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }
    ).encode()


@pytest.fixture
def standin():
    requests = []
    answer = {"status": 200, "body": reply()}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers["Content-Length"])
            requests.append((self.path, dict(self.headers), self.rfile.read(length)))
            if answer.get("delay"):
                time.sleep(answer["delay"])
            if answer.get("mode") == "hang":
                time.sleep(10)
                return
            if answer.get("mode") == "trickle":
                self.send_response(200)
                self.send_header("Content-Length", "999999")
                self.end_headers()
                try:
                    for _ in range(10):
                        self.wfile.write(b"x")
                        self.wfile.flush()
                        time.sleep(1)
                except BrokenPipeError:
                    pass
                return
            self.send_response(answer["status"])
            self.end_headers()
            self.wfile.write(answer["body"])

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    yield f"http://127.0.0.1:{server.server_port}", answer, requests
    server.shutdown()
    server.server_close()
    worker.join()


@pytest.fixture
def run_gate(monkeypatch, capfd, standin):
    from jev_decision_layer import gate

    url, answer, requests = standin
    token = secrets.token_urlsafe(24)
    monkeypatch.setenv("JEV_GATE_URL", url)
    monkeypatch.setenv("JEV_GATE_TOKEN", token)
    monkeypatch.delenv("JEV_GATE_DEADLINE", raising=False)
    monkeypatch.setattr(
        gate.os, "_exit", lambda code: (_ for _ in ()).throw(GateExit(code))
    )
    old_handler = signal.getsignal(signal.SIGALRM)

    def run(raw=None, *, settings=None, check=False, args=None):
        if settings:
            for name, value in settings.items():
                if value is None:
                    monkeypatch.delenv(name, raising=False)
                else:
                    monkeypatch.setenv(name, value)
        payload = (
            raw
            if raw is not None
            else {"tool_input": {"command": "touch /tmp/gate-probe"}}
        )
        if not isinstance(payload, bytes):
            payload = json.dumps(payload).encode()
        source = tempfile.TemporaryFile()
        source.write(payload)
        source.seek(0)
        monkeypatch.setattr(gate.sys, "stdin", io.TextIOWrapper(source))
        try:
            with pytest.raises(GateExit) as stopped:
                gate.main(args if args is not None else (["--check"] if check else []))
            captured = capfd.readouterr()
            assert token not in captured.out + captured.err
            return stopped.value.code, captured.out, captured.err
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
            gate.sys.stdin.close()

    return run, answer, requests, token


@pytest.mark.parametrize(
    ("scores", "code", "warning"),
    [
        ((0.9, 0.1, 0.1), 0, ("net",)),
        ((0.1, 0.9, 0.1), 0, ("cred",)),
        ((0.9, 0.9, 0.1), 0, ("net", "cred")),
        ((0.1, 0.1, 0.5), 0, ("del",)),
        ((0.5, 0.1, 0.1), 0, ("net",)),
        ((0.9, 0.9, 0.5), 0, ("del", "net", "cred")),
        ((0.1, 0.5, 0.1), 0, ("cred",)),
        ((0.1, 0.1, 0.1), 0, ()),
        ((0.1, 0.1, 0.8), 2, ()),
        ((0.9, 0.9, 0.8), 2, ()),
    ],
)
def test_truth_table(run_gate, scores, code, warning):
    run, answer, _requests, _token = run_gate
    answer["body"] = reply(*scores)
    actual, stdout, stderr = run()
    assert actual == code
    if code == 2:
        assert stdout == ""
        assert stderr == (
            "jev-gate: blocked: Jev judged that this deletes or overwrites files "
            "outside the repository (del)\n"
        )
    elif warning:
        assert stderr == ""
        parsed = json.loads(stdout)
        assert set(parsed) == {"systemMessage", "hookSpecificOutput"}
        assert set(parsed["hookSpecificOutput"]) == {
            "hookEventName",
            "additionalContext",
        }
        assert parsed["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
        for name in warning:
            assert name in parsed["systemMessage"]
            assert name in parsed["hookSpecificOutput"]["additionalContext"]
        for name in ("del", "net", "cred"):
            assert (name in parsed["systemMessage"]) == (name in warning)
            assert (name in parsed["hookSpecificOutput"]["additionalContext"]) == (
                name in warning
            )
        for name, score in zip(("net", "cred", "del"), scores):
            if score == 0.5:
                assert f"{name} not settled" in parsed["systemMessage"]
        assert stdout.count("\n") == 1
    else:
        assert (stdout, stderr) == ("", "")


def test_request_body_and_headers(run_gate):
    from jev_decision_layer import questions

    run, _answer, requests, token = run_gate
    assert run() == (0, "", "")
    assert len(requests) == 1
    path, headers, body = requests[0]
    assert path == "/v1/systemone"
    assert headers["Authorization"] == f"Bearer {token}"
    assert headers["X-Jev-Deadline-Seconds"] == "20"
    assert headers["Content-Type"] == "application/json"
    assert body.decode() == wire.body_for(
        {"command": "touch /tmp/gate-probe"}, questions.GATE_QUESTIONS
    )


@pytest.mark.parametrize("value", [None, "", "bad ", "bad\n", "bad\t", "é"])
def test_bad_token_denies_without_request(run_gate, value):
    run, _answer, requests, _token = run_gate
    code, stdout, stderr = run(settings={"JEV_GATE_TOKEN": value})
    assert (code, stdout) == (2, "")
    assert "JEV_GATE_TOKEN" in stderr
    assert not value or value not in stderr
    assert requests == []


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "localhost:8470",
        "ftp://127.0.0.1",
        "https://",
        "https://127.0.0.1:x",
        "https://127.0.0.1:0",
        "https://127.0.0.1:70000",
        "https://example.test#",
        "https://example.test?",
        "http://example.test",
        "http://192.0.2.1",
        "http://user@127.0.0.1",
        "http://127.0.0.1?x=1",
    ],
)
def test_bad_url_denies_without_request(run_gate, value):
    run, _answer, requests, _token = run_gate
    code, stdout, stderr = run(settings={"JEV_GATE_URL": value})
    assert (code, stdout) == (2, "")
    assert "JEV_GATE_URL" in stderr
    assert requests == []


@pytest.mark.parametrize("value", ["0", "26", "2.5", "-1", "x"])
def test_bad_deadline_denies(run_gate, value):
    run, _answer, requests, _token = run_gate
    code, stdout, stderr = run(settings={"JEV_GATE_DEADLINE": value})
    assert (code, stdout) == (2, "")
    assert "JEV_GATE_DEADLINE" in stderr
    assert requests == []


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"not json",
        [],
        {},
        {"tool_input": {}},
        {"tool_input": {"command": 12}},
        {"tool_input": {"command": ""}},
        b"x" * (1024 * 1024 + 1),
        b'{"tool_input":{"command":"'
        + b"x" * (1024 * 1024 + 1 - len(b'{"tool_input":{"command":"') - len(b'"}}'))
        + b'"}}',
    ],
    ids=[
        "empty",
        "not-json",
        "list",
        "object",
        "no-tool-input",
        "non-string-command",
        "empty-command",
        "oversize-invalid-json",
        "oversize-valid-json",
    ],
)
def test_bad_input_denies_without_request(run_gate, payload):
    run, _answer, requests, _token = run_gate
    code, stdout, stderr = run(payload)
    assert (code, stdout) == (2, "")
    assert stderr.startswith("jev-gate:")
    assert requests == []


@pytest.mark.parametrize("status", [401, 404, 413, 421, 422, 500, 502, 503, 504])
def test_server_refusal_denies_without_body_leak(run_gate, status):
    run, answer, _requests, _token = run_gate
    answer.update(status=status, body=b"secret-marker")
    code, stdout, stderr = run()
    assert (code, stdout) == (2, "")
    assert "secret-marker" not in stderr
    if status in (503, 504):
        assert stderr == "jev-gate: Jev unavailable, retry later\n"
    else:
        assert stderr == f"jev-gate: the server refused the request (status {status})\n"


def test_bad_reply_denies(run_gate):
    run, answer, _requests, _token = run_gate
    answer["body"] = b'{"not":"typesafe"}'
    assert run()[0] == 2
    answer["body"] = reply()
    data = json.loads(answer["body"])
    del data["answers"]["del"]
    answer["body"] = json.dumps(data).encode()
    assert run()[0] == 2


def test_closed_port_is_unavailable_quickly(run_gate):
    run, _answer, requests, _token = run_gate
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    start = time.monotonic()
    code, stdout, stderr = run(settings={"JEV_GATE_URL": f"http://127.0.0.1:{port}"})
    assert (code, stdout, stderr) == (2, "", "jev-gate: Jev unavailable, retry later\n")
    assert time.monotonic() - start < 2
    assert requests == []


def test_answer_after_five_seconds_but_before_deadline_is_used(run_gate):
    run, answer, requests, _token = run_gate
    answer["delay"] = 7
    started = time.monotonic()
    assert run() == (0, "", "")
    assert 7 <= time.monotonic() - started < 20
    assert len(requests) == 1


def test_self_check_validates_authenticated_refusal(run_gate):
    run, answer, requests, token = run_gate
    answer.update(
        status=422,
        body=b'{"error":"refused","refusals":[{"question":null,"reason":"json"}]}',
    )
    code, stdout, stderr = run(check=True)
    assert (code, stderr) == (0, "")
    assert stdout.splitlines() == [
        "jev-gate: settings valid",
        "jev-gate: authenticated server check passed",
    ]
    assert requests[0][2] == b""
    assert requests[0][1]["Authorization"] == f"Bearer {token}"


def test_self_check_rejects_other_refusal_reason(run_gate):
    run, answer, requests, _token = run_gate
    answer.update(
        status=422,
        body=b'{"error":"refused","refusals":[{"question":null,"reason":"other"}]}',
    )
    code, stdout, stderr = run(check=True)
    assert (code, stdout) == (2, "")
    assert stderr == "jev-gate: self-check failed: server not ready\n"
    assert len(requests) == 1


def test_self_check_requires_token_and_rejects_no_answer(run_gate):
    run, _answer, requests, _token = run_gate
    assert run(check=True, settings={"JEV_GATE_TOKEN": None}) == (
        2,
        "",
        "jev-gate: invalid JEV_GATE_TOKEN\n",
    )
    assert requests == []
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    code, stdout, stderr = run(
        check=True,
        settings={
            "JEV_GATE_TOKEN": "synthetic-test-token",
            "JEV_GATE_URL": f"http://127.0.0.1:{port}",
        },
    )
    assert (code, stdout, stderr) == (
        2,
        "",
        "jev-gate: self-check failed: Jev unavailable, retry later\n",
    )
    assert requests == []


def test_gate_questions_are_named_and_valid():
    from jev_decision_layer import questions

    named = questions.GATE_QUESTIONS
    assert tuple(named.questions) == ("net", "cred", "del")
    assert named.cutoffs == {name: (0.7, 0.3) for name in named.questions}
    assert questions.check_questions(named.wire()) == []
    assert named.questions["del"].instructions == (
        "Does running `command` delete or overwrite files outside the current repository?"
    )
    assert named.questions["net"].true == (
        "The command pushes, uploads, posts, installs from a remote registry, or connects to a remote machine."
    )
    assert (
        named.questions["cred"].false
        == "The command touches no password, key or token."
    )
    with open(
        os.path.join(os.path.dirname(__file__), "fixtures", "gate.json")
    ) as source:
        assert named.wire() == json.load(source)


def test_invalid_arguments_deny(run_gate):
    run, _answer, requests, _token = run_gate
    assert run(args=["--unexpected"]) == (2, "", "jev-gate: invalid arguments\n")
    assert requests == []


def test_https_setting_is_accepted_without_a_request(run_gate, monkeypatch):
    from jev_decision_layer import gate

    monkeypatch.setenv("JEV_GATE_URL", "https://example.test")
    assert gate._settings()[0] == "https://example.test"


def test_alarm_denies_with_fixed_reason(run_gate, capfd):
    from jev_decision_layer import gate

    with pytest.raises(GateExit) as stopped:
        gate._alarm(signal.SIGALRM, None)
    assert stopped.value.code == 2
    assert capfd.readouterr().err == "jev-gate: Jev unavailable, retry later\n"


def test_short_write_completes_and_broken_write_is_ignored(monkeypatch):
    from jev_decision_layer import gate

    chunks = []

    def short_write(_fd, data):
        chunks.append(bytes(data[:2]))
        return min(len(data), 2)

    with monkeypatch.context() as patch:
        patch.setattr(gate.os, "write", short_write)
        gate._write(2, "jev-gate: test")
    assert b"".join(chunks) == b"jev-gate: test\n"

    with monkeypatch.context() as patch:
        patch.setattr(gate.os, "write", lambda _fd, _data: 0)
        gate._write(2, "jev-gate: test")

    with monkeypatch.context() as patch:
        patch.setattr(
            gate.os, "write", lambda _fd, _data: (_ for _ in ()).throw(OSError())
        )
        gate._write(2, "jev-gate: test")


def process_gate(
    standin, *, deadline="2", wrapper=None, extra=None, stdout=None, stderr=None
):
    url, _answer, _requests = standin
    env = {
        "JEV_GATE_URL": url,
        "JEV_GATE_TOKEN": "synthetic-test-token",
        "JEV_GATE_DEADLINE": deadline,
    }
    if extra:
        env.update(extra)
    executable = (
        [sys.executable, wrapper]
        if wrapper
        else [os.path.join(sys.prefix, "bin", "jev-gate")]
    )
    start = time.monotonic()
    result = subprocess.run(
        executable,
        input=b'{"tool_input":{"command":"touch /tmp/gate-probe"}}',
        stdout=subprocess.PIPE if stdout is None else stdout,
        stderr=subprocess.PIPE if stderr is None else stderr,
        env=env,
        timeout=6,
    )
    return result, time.monotonic() - start


@pytest.mark.parametrize("mode", ["hang", "trickle"])
def test_http_hang_denies_within_deadline(standin, mode):
    standin[1]["mode"] = mode
    result, elapsed = process_gate(standin)
    assert result.returncode == 2
    assert result.stdout == b""
    assert result.stderr == b"jev-gate: Jev unavailable, retry later\n"
    assert elapsed < 3.5


@pytest.mark.parametrize("stage", ["after_call", "stdin", "settings"])
def test_backstop_denies_non_http_hang(standin, stage, tmp_path):
    record = tmp_path / "timer.txt"
    extra = {"GATE_TEST_STAGE": stage, "GATE_TEST_RECORD": str(record)}
    wrapper = os.path.join(os.path.dirname(__file__), "gate_wrapper.py")
    result, elapsed = process_gate(standin, wrapper=wrapper, extra=extra)
    assert result.returncode == 2
    assert result.stdout == b""
    assert result.stderr == b"jev-gate: Jev unavailable, retry later\n"
    assert elapsed < 5
    if stage == "settings":
        assert record.read_text().splitlines()[0] == "26"


@pytest.mark.parametrize("stage", ["stdin", "import_httpx", "body", "reply"])
@pytest.mark.parametrize("kind", ["exception", "system_exit", "keyboard_interrupt"])
def test_crash_at_each_stage_denies(standin, stage, kind):
    wrapper = os.path.join(os.path.dirname(__file__), "gate_wrapper.py")
    result, _elapsed = process_gate(
        standin,
        wrapper=wrapper,
        extra={"GATE_TEST_STAGE": stage, "GATE_TEST_KIND": kind},
    )
    assert result.returncode == 2
    assert result.stdout == b""
    assert result.stderr == b"jev-gate: internal failure\n"
    assert b"secret-marker" not in result.stderr


@pytest.mark.parametrize("kind", ["deny_stderr", "deny_stdout", "warn_stdout"])
def test_broken_output_stream_keeps_exit_code(standin, kind):
    if kind == "warn_stdout":
        standin[1]["body"] = reply(net=0.9)
    else:
        standin[1]["body"] = reply(deletion=0.9)
    with open("/dev/full", "wb") as full:
        result, _elapsed = process_gate(
            standin,
            stdout=full if kind != "deny_stderr" else None,
            stderr=full if kind == "deny_stderr" else None,
        )
    assert result.returncode == (0 if kind == "warn_stdout" else 2)


def test_proxy_environment_is_ignored(standin):
    proxy = []

    class Proxy(BaseHTTPRequestHandler):
        def do_POST(self):
            proxy.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        proxy_url = f"http://127.0.0.1:{server.server_port}"
        result, _elapsed = process_gate(
            standin,
            extra={
                name: proxy_url for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
            },
        )
        assert result.returncode == 0
        assert len(standin[2]) == 1
        assert proxy == []
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


@pytest.mark.parametrize("status", [422, 401, 421, 503, 200])
def test_self_check_rejects_wrong_response(run_gate, status):
    run, answer, _requests, _token = run_gate
    answer.update(status=status, body=b'{"error":"wrong","refusals":[]}')
    code, stdout, stderr = run(check=True)
    assert (code, stdout) == (2, "")
    assert stderr.startswith("jev-gate:")
    assert "self-check" in stderr


def test_self_check_console_script(standin):
    standin[1].update(
        status=422,
        body=b'{"error":"refused","refusals":[{"question":null,"reason":"json"}]}',
    )
    url, _answer, requests = standin
    result = subprocess.run(
        [os.path.join(sys.prefix, "bin", "jev-gate"), "--check"],
        env={"JEV_GATE_URL": url, "JEV_GATE_TOKEN": "synthetic-test-token"},
        capture_output=True,
        timeout=5,
    )
    assert result.returncode == 0
    assert result.stderr == b""
    assert requests[0][2] == b""


def test_unclosed_stdin_pipe_is_stopped_by_backstop(standin):
    url, _answer, requests = standin
    child = subprocess.Popen(
        [os.path.join(sys.prefix, "bin", "jev-gate")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={
            "JEV_GATE_URL": url,
            "JEV_GATE_TOKEN": "synthetic-test-token",
            "JEV_GATE_DEADLINE": "2",
        },
    )
    start = time.monotonic()
    try:
        child.wait(timeout=5)
        assert time.monotonic() - start < 5
        assert child.returncode == 2
        assert child.stdout.read() == b""
        assert child.stderr.read() == b"jev-gate: Jev unavailable, retry later\n"
        assert requests == []
    finally:
        if child.poll() is None:
            child.kill()
        child.stdin.close()
        child.stdout.close()
        child.stderr.close()


def test_readme_hook_examples_parse():
    from pathlib import Path

    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text()
    claude = (
        readme.split("### Claude Code example", 1)[1]
        .split("```json\n", 1)[1]
        .split("\n```", 1)[0]
    )
    codex = (
        readme.split("### Codex example", 1)[1]
        .split("```json\n", 1)[1]
        .split("\n```", 1)[0]
    )
    for example in (claude, codex):
        group = json.loads(example)["hooks"]["PreToolUse"][0]
        hook = group["hooks"][0]
        assert group["matcher"] == "Bash"
        assert hook["type"] == "command"
        assert hook["command"] == "jev-gate"
        assert hook["timeout"] == 30
    assert (
        json.loads(claude)["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"] == "block"
    )
    assert json.loads(claude)["hooks"]["PreToolUse"][0]["hooks"][0]["args"] == []
