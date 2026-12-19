"""unambient-bootstrap against a real, uninitialised OpenBao (static seal, pebbledb storage), not a dev server."""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from unambient import _bootstrap as bs
from unambient import _broker as broker

pytestmark = pytest.mark.skipif(shutil.which("bao") is None or shutil.which("age") is None,
                                reason="bao and age not installed")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class FakeStore:
    """Stands in for systemd-creds: keeps each sealed credential's plaintext, writes a marker file."""

    def __init__(self, credstore: Path) -> None:
        self.credstore = credstore
        self.plain: dict[str, bytes] = {}
        credstore.mkdir(mode=0o700, exist_ok=True)

    def __call__(self, name: str, plaintext: bytes) -> None:
        self.plain[name] = plaintext
        (self.credstore / name).write_text("sealed\n")


@pytest.fixture
def host(tmp_path: Path) -> Iterator[tuple[bs.Config, FakeStore, Path, subprocess.Popen[bytes]]]:
    """A config, a seal key made by seal_key, and an OpenBao using it, uninitialised."""
    ident = tmp_path / "id.txt"
    subprocess.run(["age-keygen", "-o", str(ident)], check=True, capture_output=True)
    rcpt = subprocess.run(["age-keygen", "-y", str(ident)], check=True, capture_output=True, text=True).stdout.strip()
    (tmp_path / "recipients.txt").write_text(f"# test\n{rcpt}\n")
    addr = f"127.0.0.1:{_free_port()}"
    cfg = bs.Config(addr=f"http://{addr}", credstore=tmp_path / "creds",
                    recipients=tmp_path / "recipients.txt", state=tmp_path / "state")
    store = FakeStore(cfg.credstore)
    assert bs.seal_key(cfg, store) is True
    assert bs.seal_key(cfg, store) is False  # idempotent: the key is never replaced
    keyfile = tmp_path / "seal.key"
    keyfile.write_bytes(store.plain[bs.SEAL_CRED])
    (tmp_path / "data").mkdir()
    (tmp_path / "bao.hcl").write_text(f'''
storage "pebbledb" {{ path = "{tmp_path / 'data'}" }}
listener "tcp" {{
  address = "{addr}"
  tls_disable = true
  disable_unauthed_generate_root_endpoints = false  # the break-glass setting, as root sets it to use the recovery key
}}
seal "static" {{
  current_key_id = "t-1"
  current_key = "file://{keyfile}"
}}
audit "file" "file" {{
  options {{
    file_path = "{tmp_path / 'audit.log'}"
    mode = "0600"
  }}
}}
''')
    log = (tmp_path / "bao.log").open("w")
    proc = subprocess.Popen(["bao", "server", f"-config={tmp_path / 'bao.hcl'}"], stdout=log, stderr=log)
    for _ in range(100):
        assert proc.poll() is None, (tmp_path / "bao.log").read_text()[-2000:]
        try:
            broker.Bao(cfg.addr, "").call("GET", "sys/init")
            break
        except OSError:  # not up yet
            time.sleep(0.1)
    yield cfg, store, ident, proc
    proc.terminate()
    proc.wait(10)
    log.close()


def _wait_unsealed(cfg: bs.Config) -> None:
    for _ in range(100):
        if not broker.Bao(cfg.addr, "").call("GET", "sys/seal-status")["sealed"]:
            return
        time.sleep(0.1)
    raise AssertionError("OpenBao stayed sealed")


def test_init_hands_openbao_to_the_broker_and_leaves_no_root_token(host) -> None:  # type: ignore[no-untyped-def]
    cfg, store, ident, _ = host
    assert bs.init(cfg, store) is True
    _wait_unsealed(cfg)
    tok = broker.Bao(cfg.addr, store.plain[bs.BROKER_CRED].decode())
    assert tok.call("GET", "auth/token/lookup-self")["data"]["policies"] == ["default", "unambientd"]
    tok.call("POST", "kv/data/agents/svc/item", {"data": {"value": "v"}})  # KV v2 at kv/, writable by the broker
    with pytest.raises(RuntimeError, match="403"):
        tok.call("GET", "sys/mounts")  # and nothing beyond its policy
    assert (cfg.state.parent / "audit.log").stat().st_size > 0  # the configured audit device logs the broker's calls
    # the recovery key is age-encrypted to the recipients, and is OpenBao's: generate-root accepts it
    rec = subprocess.run(["age", "-d", "-i", str(ident), str(cfg.state / bs.RECOVERY_FILE)],
                         check=True, capture_output=True).stdout
    assert len(rec) >= 16
    assert oct(os.stat(cfg.state / bs.RECOVERY_FILE).st_mode & 0o777) == "0o600"
    import base64
    anon = broker.Bao(cfg.addr, "")
    gr = anon.call("POST", "sys/generate-root/attempt", {})  # a wrong key is refused: the check can fail
    with pytest.raises(RuntimeError):
        anon.call("POST", "sys/generate-root/update", {"key": base64.b64encode(os.urandom(len(rec))).decode(), "nonce": gr["nonce"]})
    anon.call("DELETE", "sys/generate-root/attempt")
    gr = anon.call("POST", "sys/generate-root/attempt", {})
    assert gr["required"] == 1
    done = broker.Bao(cfg.addr, "").call("POST", "sys/generate-root/update",
                                         {"key": base64.b64encode(rec).decode(), "nonce": gr["nonce"]})
    assert done["complete"] is True


def test_root_token_is_revoked(host) -> None:  # type: ignore[no-untyped-def]
    cfg, store, _, _ = host
    seen: dict[str, str] = {}
    real_bootstrap = bs.bootstrap

    def spy(root: broker.Bao) -> str:
        seen["root"] = root.token
        return real_bootstrap(root)

    bs.bootstrap = spy  # type: ignore[assignment]
    try:
        bs.init(cfg, store)
    finally:
        bs.bootstrap = real_bootstrap  # type: ignore[assignment]
    with pytest.raises(RuntimeError, match="403"):
        broker.Bao(cfg.addr, seen["root"]).call("GET", "auth/token/lookup-self")


def test_second_run_does_nothing_and_missing_broker_credential_fails(host) -> None:  # type: ignore[no-untyped-def]
    cfg, store, _, _ = host
    assert bs.init(cfg, store) is True
    before = (cfg.state / bs.RECOVERY_FILE).read_bytes()
    assert bs.init(cfg, store) is False
    assert (cfg.state / bs.RECOVERY_FILE).read_bytes() == before
    (cfg.credstore / bs.BROKER_CRED).unlink()
    with pytest.raises(SystemExit, match="generate-root"):
        bs.init(cfg, store)


def test_no_recipient_refuses_before_init(host) -> None:  # type: ignore[no-untyped-def]
    cfg, store, _, _ = host
    cfg.recipients.write_text("# nobody\n")
    with pytest.raises(SystemExit, match="no age recipient"):
        bs.init(cfg, store)
    assert broker.Bao(cfg.addr, "").call("GET", "sys/init")["initialized"] is False  # a recovery key nobody could decrypt is never made


def test_broker_rewrites_its_own_policy(host) -> None:  # type: ignore[no-untyped-def]
    cfg, store, _, _ = host
    bs.init(cfg, store)
    _wait_unsealed(cfg)
    tok = broker.Bao(cfg.addr, store.plain[bs.BROKER_CRED].decode())
    broker.write_policy(tok)  # what unambientd serve does at start: no root token needed


def test_config_file(tmp_path: Path) -> None:
    p = tmp_path / "u.toml"
    p.write_text('[seal]\ntpm2_pcrs = "7"\n[backup]\nrecipients = "/x/r.txt"\n')
    c = bs.load_config(p)
    assert (c.tpm2_pcrs, c.recipients, c.addr) == ("7", Path("/x/r.txt"), "unix:///run/openbao/openbao.sock")
    assert bs.load_config(tmp_path / "absent.toml") == bs.Config()


def test_shipped_openbao_config_starts_with_a_socket_closed_to_others(tmp_path: Path) -> None:
    """systemd/openbao.hcl, its paths moved into tmp and its socket owner made this user, starts OpenBao
    with a static seal and a 0660 socket."""
    import grp
    import pwd
    shipped = (Path(__file__).resolve().parent.parent / "systemd" / "openbao.hcl").read_text()
    (tmp_path / "seal").write_bytes(os.urandom(32))
    for d in ("data", "run", "log"):
        (tmp_path / d).mkdir()
    conf = (shipped.replace("/var/lib/openbao", str(tmp_path / "data"))
            .replace("/run/openbao/openbao.sock", str(tmp_path / "run" / "s.sock"))
            .replace("file:///run/credentials/openbao.service/openbao.seal", f"file://{tmp_path / 'seal'}")
            .replace("/var/log/openbao/audit.log", str(tmp_path / "log" / "audit.log"))
            .replace('socket_user  = "openbao"', f'socket_user  = "{pwd.getpwuid(os.getuid()).pw_name}"')
            .replace('socket_group = "openbao"', f'socket_group = "{grp.getgrgid(os.getgid()).gr_name}"'))
    assert 'socket_mode  = "0660"' in conf
    (tmp_path / "c.hcl").write_text(conf)
    with (tmp_path / "out.log").open("w") as log:
        proc = subprocess.Popen(["bao", "server", f"-config={tmp_path / 'c.hcl'}"], stdout=log, stderr=log)
    try:
        sock = tmp_path / "run" / "s.sock"
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.1)
        assert oct(sock.stat().st_mode & 0o777) == "0o660", (tmp_path / "out.log").read_text()[-2000:]
        st = broker.Bao(f"unix://{sock}", "").call("GET", "sys/seal-status")
        assert st["type"] == "static" and st["initialized"] is False
    finally:
        proc.terminate()
        proc.wait(10)
