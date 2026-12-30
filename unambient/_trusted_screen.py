"""A Console that shows a request on hardware-sudo's trusted screen, where a YubiKey touch approves it.

hardware-sudo's --approve service listens on a root unix socket, takes one request at a time (a length-prefixed
JSON frame {kind, title, text}), shows it on a screen no process of the agents' uid can paint or read, and replies
with the verdict of a YubiKey touch: approved, refused, or timeout. This is the only dependency-free part of the
broker, so the VM end-to-end can drive it without OpenBao or cryptography.
"""

from __future__ import annotations

import json
import re
import socket
import struct
from typing import Protocol

# hardware-sudo's trusted-screen service: a root unix socket, one request at a time, a YubiKey touch to approve.
APPROVE_SOCKET = "/run/better-sudo-approve.sock"
APPROVE_WAIT = 150.0  # the service itself decides when to time out (~60 s); this only stops a hang here
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


class ConsoleLike(Protocol):
    def show(self, text: str) -> None: ...
    def ask(self, prompt: str, timeout: float) -> str | None: ...


class TrustedScreenConsole:
    """Same show()/ask() as the tty Console, but a YubiKey touch is the answer.

    The request shown last is sent on ask(), and the touch's verdict becomes the answer: approved -> "yes" (the
    Broker proceeds), refused -> "no" (the Broker refuses), timeout or a service that is down -> None (the Broker
    times out, and the caller may ask again). The code/typing of the text console is moot here: the YubiKey signs
    the exact request, so a touch is the match.
    """

    def __init__(self, socket_path: str = APPROVE_SOCKET) -> None:
        self.socket_path = socket_path
        self.pending = ""

    def show(self, text: str) -> None:
        # ANSI colours of the text console would show as visible escapes once the trusted screen escapes them.
        self.pending = _ANSI.sub("", text)

    def ask(self, prompt: str, timeout: float) -> str | None:
        text = self.pending.strip()
        if not text:
            return None
        first = next((line.strip() for line in text.splitlines() if line.strip()), "unambient request")
        kind = next((w for w in ("trust", "import", "restore") if f"{w} request" in first), "unambient")
        verdict = self._exchange({"kind": kind, "title": first, "text": self.pending})
        if verdict == "approved":
            return "yes"
        if verdict == "refused":
            return "no"
        return None

    def _exchange(self, frame: dict[str, str]) -> str:
        """Send the frame (u32 big-endian length, then JSON); read the verdict. '' on trouble."""
        payload = json.dumps(frame).encode()
        try:
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(APPROVE_WAIT)
                client.connect(self.socket_path)
                client.sendall(struct.pack(">I", len(payload)) + payload)
                return client.recv(64).decode(errors="replace").strip()
        except OSError:
            return ""
