"""Fault injection around gate.main for process-level tests only."""

import builtins
import os
import signal
import time

from jev_decision_layer import gate, wire


stage = os.environ["GATE_TEST_STAGE"]
kind = os.environ.get("GATE_TEST_KIND")


def fail():
    if kind == "system_exit":
        raise SystemExit(0)
    if kind == "keyboard_interrupt":
        raise KeyboardInterrupt("secret-marker")
    raise RuntimeError("secret-marker")


if stage == "settings":
    original_timer = signal.setitimer

    def timed(which, seconds):
        with open(os.environ["GATE_TEST_RECORD"], "a") as record:
            record.write(f"{seconds}\n")
        return original_timer(which, 2)

    signal.setitimer = timed
    gate._settings = lambda: time.sleep(60)
elif stage == "after_call":
    original_post = gate._post

    async def slow_post(*args):
        await original_post(*args)
        time.sleep(60)

    gate._post = slow_post
elif stage == "stdin":
    gate._input = (lambda: fail()) if kind else (lambda: time.sleep(60))
elif stage == "import_httpx":
    original_import = builtins.__import__

    def broken_import(name, *args, **kwargs):
        if name == "httpx":
            fail()
        return original_import(name, *args, **kwargs)

    builtins.__import__ = broken_import
elif stage == "body":
    wire.body_for = lambda *_args: fail()
elif stage == "reply":
    wire.check_reply = lambda *_args: fail()


gate.main([])
