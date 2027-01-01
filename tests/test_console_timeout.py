"""An unanswered request ends: it times out, counted from when it was made, and leaves the console."""
from __future__ import annotations

import os
import select
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from test_service_readers import REQ, FakeBao

from unambient import _broker as broker

BLANK = "\033[2J\033[H"
ACTIONS: dict[str, Any] = {
    "trust": lambda td: td.trust("/home/x/repo/.git", '[project]\nname = "demo"\n', REQ, lambda code: None, 1000),
    "import": lambda td: td.import_item("svc", "alpha", "dummy", REQ, lambda code: None),
    "restore": lambda td: td.restore([{"service": "svc", "name": "alpha", "data": {"value": "dummy"}}], REQ,
                                     lambda code: None),
}


class Screen:
    """A broker on a pseudo-terminal, and what the terminal shows since its last clear."""

    def __init__(self, state: Path, timeout: float, settle: float) -> None:
        self.master, slave = os.openpty()
        console = broker.Console(os.fdopen(slave, "r"), os.fdopen(os.dup(slave), "w"))
        self.td = broker.Broker(FakeBao(), console, state, timeout=timeout, settle=settle)  # type: ignore[arg-type]
        self.seen = ""

    def now(self) -> str:
        while select.select([self.master], [], [], 0.05)[0]:
            self.seen += os.read(self.master, 65536).decode(errors="replace")
        return self.seen.rsplit(BLANK, 1)[-1]

    def wait_for(self, text: str) -> None:
        end = time.monotonic() + 5
        while text not in self.now():
            assert time.monotonic() < end, f"never showed {text!r}: {self.seen!r}"

    def start(self, action: str) -> tuple[threading.Thread, list[Any]]:
        out: list[Any] = []

        def run() -> None:
            try:
                out.append(ACTIONS[action](self.td))
            except broker.TrustError as e:
                out.append(e.name)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t, out


@pytest.mark.parametrize("action", ACTIONS)
def test_an_unanswered_request_times_out_and_leaves_a_blank_console(tmp_path: Path, action: str) -> None:
    s = Screen(tmp_path, timeout=0.6, settle=0)
    t, out = s.start(action)
    s.wait_for("type yes")
    t.join(5)
    assert out == ["Timeout"] and s.now() == ""


def test_an_answer_in_time_is_accepted(tmp_path: Path) -> None:
    s = Screen(tmp_path, timeout=5, settle=0)
    t, out = s.start("import")
    s.wait_for("type yes")
    os.write(s.master, b"yes\n")
    t.join(5)
    assert out == [{"version": 1}] and "imported" in s.now()


def test_the_wait_for_the_console_counts(tmp_path: Path) -> None:
    s = Screen(tmp_path, timeout=0.5, settle=0)
    with s.td.lock:  # another request is on the console
        t, out = s.start("import")
        t.join(5)
        assert out == ["Timeout"]
    assert s.seen == "" and s.now() == ""


def test_a_yes_typed_as_a_request_expires_does_not_approve_the_next(tmp_path: Path) -> None:
    s = Screen(tmp_path, timeout=1.5, settle=0.5)
    first, out1 = s.start("import")
    s.wait_for("type yes to import")
    time.sleep(1)
    second, out2 = s.start("restore")  # still has time left when the first expires
    end = time.monotonic() + 5
    while s.now():
        assert time.monotonic() < end
    os.write(s.master, b"yes\n")  # meant for the first, just gone
    s.wait_for("type yes to restore")
    first.join(5)
    second.join(5)
    assert out1 == ["Timeout"] and out2 == ["Timeout"]
