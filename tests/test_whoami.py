"""broker.peer_identity: user, tool and run of a socket peer .

The real-run case (a client inside a root-owned `run-*.service` gets its unit) needs root to start
the unit: tests/test_run_identity.sh covers it after step 1's spike. Here: a real socket peer outside
any run, the unit matcher, and the pid-reuse race with a fake /proc.
"""
from __future__ import annotations

import os
import re
import socket
from pathlib import Path

import pytest

from unambient import _broker as broker


def test_real_peer_outside_a_run_has_uid_label_and_no_unit() -> None:
    a, b = socket.socketpair()
    with a, b:
        ident = broker.peer_identity(a)
    assert ident["uid"] == os.getuid()
    assert ident["label"]  # "unconfined" here; never the mode suffix
    assert not ident["label"].endswith(")")
    assert ident["unit"] is None  # this test runs under user.slice


@pytest.mark.parametrize("cgroup,owner,unit", [
    ("/system.slice/run-abc.service", 0, "run-abc.service"),
    ("/system.slice/run-abc.service/payload", 0, "run-abc.service"),
    ("/system.slice/run-abc.service", 1001, None),          # not root-owned: delegated, not a run
    ("/user.slice/user-1001.slice/user@1001.service/run-abc.service", 1001, None),
    ("/user.slice/user-1001.slice/user@1001.service/system.slice/run-abc.service", 0, None),
    ("/system.slice/unambientd.service", 0, None),              # a system unit, but not a run
    ("/system.slice/run-a.b.service", 0, None),             # no dots inside the id
    ("/system.slice/run-.service", 0, None),
    ("", 0, None),
])
def test_run_unit(cgroup: str, owner: int, unit: str | None) -> None:
    assert broker.run_unit(cgroup, owner_uid=lambda _c: owner) == unit


@pytest.mark.parametrize("cgroup,owner,service", [
    ("/system.slice/mailer.service", 0, "mailer.service"),
    ("/system.slice/mailer.service/child", 0, "mailer.service"),
    ("/system.slice/system-mailer.slice/mailer@a.service", 0, "mailer@a.service"),
    ("/system.slice/mailer.service", 1001, None),           # delegated to a user
    ("/system.slice/run-abc.service", 0, None),             # transient: whoever starts it names it
    ("/system.slice/evil.service.d/mailer.service", 0, None),
    ("/user.slice/user-1001.slice/user@1001.service/app.slice/mailer.service", 1001, None),
    ("/user.slice/user-1001.slice/user@1001.service/system.slice/mailer.service", 0, None),
    ("", 0, None),
])
def test_service_unit(cgroup: str, owner: int, service: str | None) -> None:
    assert broker.run_unit(cgroup, owner_uid=lambda _c: owner, pattern=broker.SERVICE_UNIT) == service


@pytest.mark.parametrize("pattern", [broker.RUN_UNIT, broker.SERVICE_UNIT])
def test_a_cgroup_that_cannot_be_looked_up_is_no_unit(tmp_path: Path, pattern: re.Pattern[str]) -> None:
    """No /sys/fs/cgroup (a build sandbox), or the unit just stopped."""
    for unit in ("run-abc.service", "mailer.service"):
        assert broker.run_unit(f"/system.slice/{unit}", cgroot=tmp_path, pattern=pattern) is None


def fake_proc(tmp: Path, pidfd: int, pid: int, cgroup: str) -> Path:
    (tmp / "self" / "fdinfo").mkdir(parents=True)
    (tmp / "self" / "fdinfo" / str(pidfd)).write_text(f"pos:\t0\nPid:\t{pid}\nNSpid:\t{pid}\n")
    (tmp / str(pid)).mkdir()
    (tmp / str(pid) / "cgroup").write_text(f"0::{cgroup}\n")
    return tmp


class PeerStub:
    """A connected socket's identity options, with a real pidfd number so peer_identity can close it."""

    def __init__(self, label: bytes = b"agent (enforce)\0") -> None:
        self.label = label
        self.pidfd = os.open("/dev/null", os.O_RDONLY)

    def getsockopt(self, level: int, opt: int, size: int = 0) -> object:
        if opt == socket.SO_PEERCRED:
            import struct
            return struct.pack("3i", 4242, 1001, 1001)
        if opt == socket.SO_PEERSEC:
            return self.label
        if opt == broker.SO_PEERPIDFD:
            return self.pidfd
        raise OSError


def test_peer_in_a_run_gets_its_unit(tmp_path: Path) -> None:
    peer = PeerStub()
    proc = fake_proc(tmp_path, peer.pidfd, 4242, "/system.slice/run-x1.service")
    ident = broker.peer_identity(peer, proc=proc, owner_uid=lambda _c: 0)  # type: ignore[arg-type]
    assert ident == {"uid": 1001, "label": "agent", "unit": "run-x1.service", "service": None}


def test_peer_in_a_system_service_gets_its_name_and_no_unit(tmp_path: Path) -> None:
    peer = PeerStub()
    proc = fake_proc(tmp_path, peer.pidfd, 4242, "/system.slice/mailer.service")
    ident = broker.peer_identity(peer, proc=proc, owner_uid=lambda _c: 0)  # type: ignore[arg-type]
    assert (ident["unit"], ident["service"]) == (None, "mailer.service")


def test_pid_reused_between_reads_gives_no_unit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The caller exits after its pid is read; another process (in a run) gets that pid."""
    peer = PeerStub()
    proc = fake_proc(tmp_path, peer.pidfd, 4242, "/system.slice/run-victim.service")
    seq = iter([4242, -1])
    monkeypatch.setattr(broker, "pidfd_pid", lambda _fd, _proc=None: next(seq))
    ident = broker.peer_identity(peer, proc=proc, owner_uid=lambda _c: 0)  # type: ignore[arg-type]
    assert ident["unit"] is None


def test_exited_caller_gives_no_unit(tmp_path: Path) -> None:
    peer = PeerStub()
    proc = fake_proc(tmp_path, peer.pidfd, -1, "/system.slice/run-x1.service")
    assert broker.peer_identity(peer, proc=proc, owner_uid=lambda _c: 0)["unit"] is None  # type: ignore[arg-type]


def test_agent_label_without_the_unit_gets_no_unit(tmp_path: Path) -> None:
    """A process that switched into the `agent` profile but is not in a run: label yes, run no."""
    peer = PeerStub()
    proc = fake_proc(tmp_path, peer.pidfd, 4242, "/user.slice/user-1001.slice/session-3.scope")
    ident = broker.peer_identity(peer, proc=proc, owner_uid=lambda _c: 1001)  # type: ignore[arg-type]
    assert ident["label"] == "agent" and ident["unit"] is None


def test_pidfd_is_closed(tmp_path: Path) -> None:
    peer = PeerStub()
    proc = fake_proc(tmp_path, peer.pidfd, 4242, "/system.slice/run-x1.service")
    broker.peer_identity(peer, proc=proc, owner_uid=lambda _c: 0)  # type: ignore[arg-type]
    with pytest.raises(OSError):
        os.fstat(peer.pidfd)
