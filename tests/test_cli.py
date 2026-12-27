"""The CLI when it cannot reach unambientd: one line on stderr and exit code 1, no traceback."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from unambient import _cli as cli


def whoami(sock: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-m", "unambient._cli", "whoami"], capture_output=True, text=True, check=False,
                          env={**os.environ, "UNAMBIENT_SOCKET": str(sock)})


def test_a_refused_connection_points_to_the_operators_terminal(tmp_path: Path) -> None:
    closed = tmp_path / "closed"
    closed.mkdir(mode=0)
    try:
        r = whoami(closed / "trust.sock")
    finally:
        closed.chmod(0o700)
    assert r.returncode == 1 and r.stdout == ""
    assert len(r.stderr.splitlines()) == 1 and "your own terminal, not in an agent session" in r.stderr


@pytest.mark.parametrize("error", [FileNotFoundError(2, "No such file or directory"),
                                   ConnectionRefusedError(111, "Connection refused")])
def test_no_broker_behind_the_socket_asks_if_it_runs(monkeypatch: pytest.MonkeyPatch, error: OSError) -> None:
    class Unreachable(socket.socket):  # simulated: a sandbox may answer EACCES even for a missing socket
        def connect(self, _address: object) -> None:
            raise error

    monkeypatch.setattr(cli.socket, "socket", Unreachable)
    with pytest.raises(SystemExit) as e:
        cli.main(["whoami"])
    assert "is unambientd running?" in str(e.value) and str(error.strerror) in str(e.value)
