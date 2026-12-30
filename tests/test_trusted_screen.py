"""TrustedScreenConsole: the frame it sends to hardware-sudo's service, and how it turns the verdict into an answer."""

from __future__ import annotations

import json
import socket
import struct
import threading
from pathlib import Path
from typing import Any

import pytest

from unambient._trusted_screen import TrustedScreenConsole

REQUEST = "\033[1munambient: trust request\033[0m\n\nrepo       /srv/app\ncode: \033[1mAB CD EF GH\033[0m\n"


class _Server:
    """A stub of the trusted-screen service: read one length-prefixed frame, then reply (or close silently)."""

    def __init__(self, path: Path, verdict: bytes | None) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(str(path))
        self.sock.listen(1)
        self.verdict = verdict
        self.received: dict[str, Any] | None = None
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        conn, _ = self.sock.accept()
        with conn:
            size = struct.unpack(">I", conn.recv(4))[0]
            buf = b""
            while len(buf) < size:
                buf += conn.recv(size - len(buf))
            self.received = json.loads(buf)
            if self.verdict is not None:
                conn.sendall(self.verdict)

    def stop(self) -> None:
        self.sock.close()
        self.thread.join(timeout=2)


@pytest.mark.parametrize(
    "reply,expected",
    [
        (b"approved\n", "yes"),  # the Broker proceeds
        (b"refused\n", "no"),  # != "yes": the Broker refuses
        (b"timeout\n", None),  # the Broker times out, the caller may ask again
        (b"", None),  # closed without a verdict
        (None, None),  # closed before replying at all
    ],
)
def test_verdict_becomes_answer(tmp_path: Path, reply: bytes | None, expected: str | None) -> None:
    server = _Server(tmp_path / "approve.sock", reply)
    try:
        console = TrustedScreenConsole(str(tmp_path / "approve.sock"))
        console.show(REQUEST)
        assert console.ask("type yes to approve: ", 5) == expected
    finally:
        server.stop()
    assert server.received is not None
    assert server.received["kind"] == "trust"
    assert server.received["title"] == "unambient: trust request"
    assert "repo       /srv/app" in server.received["text"]
    assert "\x1b" not in server.received["text"]  # the ANSI colours are stripped before the screen


def test_nothing_shown_yet_is_none(tmp_path: Path) -> None:
    assert TrustedScreenConsole(str(tmp_path / "approve.sock")).ask("prompt", 5) is None


def test_unreachable_is_a_timeout(tmp_path: Path) -> None:
    console = TrustedScreenConsole(str(tmp_path / "nothing.sock"))
    console.show(REQUEST)
    assert console.ask("prompt", 5) is None
