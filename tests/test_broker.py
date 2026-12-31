"""The broker against a real OpenBao dev server, with a pseudo-terminal as the console."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import select
import shutil
import socket
import subprocess
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from _agekeys import classic_keygen

from unambient import _broker as broker
from unambient import _cli as cli

pytestmark = pytest.mark.skipif(shutil.which("bao") is None, reason="bao not installed")

MANIFEST = """[project]
name = "demo"
revision = "1.0"

[agent.access."svc/alpha"]
service = "svc"
name = "alpha"
mode = "value"
"""


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def bao(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[str, str]]:
    root = secrets.token_hex(16)
    addr = f"127.0.0.1:{_free_port()}"
    log = tmp_path_factory.mktemp("bao") / "dev.log"
    with log.open("w") as out:
        proc = subprocess.Popen(["bao", "server", "-dev", f"-dev-root-token-id={root}", f"-dev-listen-address={addr}"],
                                stdout=out, stderr=out)
    url = f"http://{addr}"
    for _ in range(50):
        try:
            broker.Bao(url, root).call("GET", "sys/health")
            break
        except Exception:  # noqa: BLE001 - not up yet
            time.sleep(0.2)
    rb = broker.Bao(url, root)
    rb.call("POST", "sys/mounts/kv", {"type": "kv", "options": {"version": "2"}})
    rb.call("POST", "kv/data/agents/svc/alpha", {"data": {"value": "dummy-alpha"}})
    rb.call("POST", "kv/data/agents/svc/beta", {"data": {"value": "dummy-beta"}})
    yield url, root
    proc.terminate()
    proc.wait(10)


class Rig:
    """A broker serving on a temp socket, its console a pty whose master the test types into."""

    def __init__(self, url: str, root: str, tmp: Path) -> None:
        self.url, self.root = url, root
        token = broker.bootstrap(broker.Bao(url, root))
        self.master, slave = os.openpty()
        console = broker.Console(os.fdopen(slave, "r"), os.fdopen(os.dup(slave), "w"))
        self.recipients = tmp / "recipients.txt"
        self.td = broker.Broker(broker.Bao(url, token), console, tmp / "state", timeout=10, recipients=self.recipients)
        self.sock = str(tmp / "trust.sock")
        threading.Thread(target=broker.serve, args=(self.td, self.sock), daemon=True).start()
        for _ in range(50):
            if os.path.exists(self.sock):
                break
            time.sleep(0.05)
        self.seen = ""

    def screen_until(self, pattern: str, timeout: float = 10) -> str:
        end = time.time() + timeout
        while not re.search(pattern, self.seen):
            if time.time() > end:
                raise AssertionError(f"console never showed {pattern!r}; it showed {self.seen[-500:]!r}")
            if select.select([self.master], [], [], 0.1)[0]:
                self.seen += os.read(self.master, 65536).decode(errors="replace")
        return self.seen

    def type(self, text: str) -> None:
        os.write(self.master, text.encode())

    def ask(self, manifest: str, common_dir: str = "/home/x/repo/.git") -> tuple[threading.Thread, dict[str, Any]]:
        result: dict[str, Any] = {}

        def run() -> None:
            result["msg"] = cli.varlink_trust(common_dir, manifest, lambda c: result.setdefault("code", c),
                                                      self.sock)
        t = threading.Thread(target=run)
        t.start()
        return t, result


@pytest.fixture
def rig(bao: tuple[str, str], tmp_path: Path) -> Rig:
    return Rig(*bao, tmp_path)


def test_yes_on_the_console_mints_a_token_limited_to_the_manifest(rig: Rig) -> None:
    t, res = rig.ask(MANIFEST)
    screen = rig.screen_until("type yes")
    rig.type("yes\n")
    t.join(10)
    assert res["code"] in screen
    assert "svc/alpha (value)" in screen
    assert "first trust" in screen, screen
    out = res["msg"]["parameters"]
    tok = broker.Bao(rig.url, out["token"])
    me = tok.call("GET", "auth/token/lookup-self")["data"]
    assert out["policy"] in me["policies"] and me["meta"]["common_dir"] == "/home/x/repo/.git"
    assert me["meta"]["manifest_sha256"] == out["sha256"] and 8 * 3600 - 60 < me["ttl"] <= 8 * 3600
    assert tok.call("GET", "kv/data/agents/svc/alpha")["data"]["data"]["value"] == "dummy-alpha"
    with pytest.raises(RuntimeError, match="HTTP 403"):
        tok.call("GET", "kv/data/agents/svc/beta")
    with pytest.raises(RuntimeError, match="HTTP 403"):
        tok.call("PUT", f"sys/policies/acl/{out['policy']}", {"policy": 'path "kv/*" {capabilities=["read"]}'})


def test_a_manifest_may_ask_for_a_longer_trust_and_the_console_says_so(rig: Rig) -> None:
    t, res = rig.ask(MANIFEST + '\n[agent]\ntrust_ttl = "7d"\n', "/home/x/long/.git")
    screen = rig.screen_until("type yes")
    rig.type("yes\n")
    t.join(10)
    assert "trust 7d (longer than the default 8h)" in screen
    out = res["msg"]["parameters"]
    ttl = broker.Bao(rig.url, out["token"]).call("GET", "auth/token/lookup-self")["data"]["ttl"]
    assert out["ttl"] == "7d" and 7 * 86400 - 60 < ttl <= 7 * 86400


OLD = """
# a comment
[agent.access."svc/alpha"]
service = "svc"
name = "alpha"
mode = "proxy"
reason = "old"
[agent.access."svc/gone"]
service = "svc"
name = "gone"
mode = "value"
[agent.access."svc/same"]
service = "svc"
name = "same"
mode = "value"
[agent.mail."me@x.org"]
scopes = ["read", "send"]
rate = 1
"""


def test_only_the_changes_of_what_is_granted_are_listed() -> None:
    new = (OLD.replace('"proxy"\nreason = "old"', '"value"\nreason = "new"').replace('"send"', '"delete"')
           .replace("rate = 1", "rate = 2\nto = 'a\u202eb'").replace("svc/gone", "svc/beta").replace('"gone"', '"beta"'))
    assert broker.manifest_changes(OLD, new) == [
        "  ~ secret svc/alpha (proxy: withheld from the agent) -> svc/alpha (value)",
        "  + secret svc/beta (value)",
        "  - secret svc/gone (value)",
        '  ~ [agent.mail."me@x.org"]',
        "      ~ rate: 1 -> 2",
        '      + scopes: "delete"',
        '      - scopes: "send"',
        '      + to = "a\\u202eb"',
        "  (1 explanations changed: they grant nothing)",
    ]
    assert broker.manifest_changes(OLD, OLD.replace("# a comment", "# another")) == []
    assert "  + secret svc/same (value)" in broker.manifest_changes("", OLD)


def test_a_key_that_nobody_here_knows_is_listed_too() -> None:
    assert broker.manifest_changes(OLD, OLD + "[agent]\nnew_power = true\n") == ["  + [agent]", "      + new_power = true"]
    escape = '[agent."x\\u001b[2J"]\n"k\\u001b" = "v\\u001b"\n'
    shown = broker.manifest_changes("", escape)
    assert len(shown) == 2 and all(line.isascii() and line.isprintable() for line in shown)


def test_the_second_approval_shows_the_changes_and_a_shows_all(rig: Rig) -> None:
    where = "/home/x/again/.git"
    t, _ = rig.ask(MANIFEST, where)
    rig.screen_until("type yes")
    rig.type("yes\n")
    t.join(10)
    rig.screen_until("approved: ")
    rig.seen = ""
    t, res = rig.ask(MANIFEST + "\n# a comment\n", where)
    screen = rig.screen_until("type yes to approve, a to see all")
    assert "NOTHING NEW" in screen and "svc/alpha" not in screen and "first trust" not in screen
    rig.seen = ""
    rig.type("a\n")
    screen = rig.screen_until("type yes to approve, anything")
    assert "svc/alpha (value)" in screen and "first trust" not in screen
    rig.type("yes\n")
    t.join(10)
    assert "token" in res["msg"]["parameters"]


@pytest.mark.parametrize("ttl", ['"8d"', '"169h"', '"0h"', '"-1h"', '"7 days"', '"1d\\n"', '"\u0667d"', "7", "true"])
def test_a_trust_ttl_over_7_days_or_malformed_is_refused_before_the_console(rig: Rig, ttl: str) -> None:
    t, res = rig.ask(MANIFEST + f"\n[agent]\ntrust_ttl = {ttl}\n")
    t.join(10)
    assert res["msg"]["error"] == "org.unambient.Trust.InvalidManifest" and "code" not in res
    assert "trust_ttl" in res["msg"]["parameters"]["message"] and rig.seen == ""


def test_trust_ttl_bounds() -> None:
    assert broker.trust_ttl(MANIFEST) == ("8h", 8 * 3600)
    assert broker.trust_ttl('[agent]\ntrust_ttl = "1h"') == ("1h", 3600)
    assert broker.trust_ttl('[agent]\ntrust_ttl = "168h"') == ("168h", 7 * 86400)


def test_input_typed_before_the_prompt_does_not_approve(rig: Rig) -> None:
    rig.type("yes\n")  # an early "yes" (or keys sent before the request was shown)
    t, res = rig.ask(MANIFEST)
    rig.screen_until("type yes")
    rig.type("no\n")
    t.join(10)
    assert res["msg"]["error"] == "org.unambient.Trust.Refused"


def test_unsafe_entry_is_refused_before_the_console(rig: Rig) -> None:
    bad = MANIFEST.replace('name = "alpha"', 'name = "*"')
    t, res = rig.ask(bad)
    t.join(10)
    assert res["msg"]["error"] == "org.unambient.Trust.InvalidManifest" and "code" not in res
    assert rig.seen == ""


def test_second_request_shows_the_diff_and_an_agent_flag(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    t, _ = rig.ask(MANIFEST, "/home/x/other/.git")
    rig.screen_until("type yes")
    rig.type("yes\n")
    t.join(10)
    monkeypatch.setattr(broker, "requester", lambda pid: {"pid": pid, "cmdline": "claude", "tty": "pts/3",
                                                          "agent_ancestors": ["claude[42]"]})
    rig.seen = ""
    t, _ = rig.ask(MANIFEST.replace('mode = "value"', 'mode = "proxy"'), "/home/x/other/.git")
    screen = rig.screen_until("type yes")
    rig.type("no\n")
    t.join(10)
    assert "~ secret svc/alpha (value) -> svc/alpha (proxy: withheld from the agent)" in screen
    assert "REQUEST FROM AN AGENT SESSION: claude[42]" in screen


def test_policy_paths_are_literal() -> None:
    assert broker.grants(MANIFEST) == [("svc", "alpha", "value")]
    for name in ("a*", "a+b", 'a"b', "../x", "a\nb"):
        with pytest.raises(broker.TrustError):
            broker.grants(MANIFEST.replace('name = "alpha"', f"name = {name!r}".replace("'", '"')))


def test_requester_reads_ancestry(tmp_path: Path) -> None:
    def fake(pid: int, ppid: int, comm: str, tty_nr: int = 0) -> None:
        d = tmp_path / str(pid)
        d.mkdir()
        (d / "stat").write_text(f"{pid} ({comm}) S {ppid} 1 1 {tty_nr} 0")
        (d / "comm").write_text(comm + "\n")
        (d / "cmdline").write_bytes(comm.encode() + b"\0--flag\0")
    fake(30, 20, "secrets", tty_nr=(136 << 8) | 5)
    fake(20, 10, "bash")
    fake(10, 1, "claude")
    r = broker.requester(30, tmp_path)
    assert r == {"pid": 30, "cmdline": "secrets --flag", "tty": "pts/5", "agent_ancestors": ["claude[10]"]}


def test_named_session_keyring_is_detected() -> None:
    assert cli.session_keyring_is_named("keyring;1001;1001;3f130000;dbg")
    assert not cli.session_keyring_is_named("keyring;1001;1001;3f030000;_ses")


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "agent-permissions.toml").write_text(MANIFEST)
    return repo


def _client(rig: Rig, repo: Path, monkeypatch: pytest.MonkeyPatch, while_waiting: Any) -> tuple[int, list[Any]]:
    stored: list[Any] = []
    monkeypatch.setattr(cli, "SOCK", rig.sock)
    monkeypatch.setattr(cli, "session_rdescribe", lambda: "keyring;1000;1000;3f1b0000;_ses")
    monkeypatch.setattr(cli, "session_keyring_is_named", lambda rd: False)
    monkeypatch.setattr(cli, "store", lambda desc, tok: stored.append((desc, tok)) or "123")
    monkeypatch.setattr(cli, "announce", lambda code: None)
    monkeypatch.setattr(cli, "varlink_trust",
                        lambda cd, m, on_code, sock_path=rig.sock: _orig_varlink(cd, m, on_code, rig.sock))
    rc: list[int] = []
    t = threading.Thread(target=lambda: rc.append(cli.trust(repo)))
    t.start()
    rig.screen_until("type yes")
    while_waiting()
    rig.type("yes\n")
    t.join(10)
    return rc[0], stored


_orig_varlink = cli.varlink_trust


def test_secrets_trust_stores_the_token_under_its_manifest_hash(rig: Rig, tmp_path: Path,
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path)
    rc, stored = _client(rig, repo, monkeypatch, lambda: None)
    (desc, tok), = stored
    common = str((repo / ".git").resolve())
    assert rc == 0 and desc.startswith(f"trust:{common}:")
    assert broker.Bao(rig.url, tok).call("GET", "auth/token/lookup-self")["data"]["meta"]["common_dir"] == common


def test_the_manifest_is_found_under_both_names(tmp_path: Path) -> None:
    new, old = tmp_path / "agent-permissions.toml", tmp_path / "secretspec.toml"
    assert cli.find_manifest(tmp_path) == new  # none: the error names the new one
    old.write_text(MANIFEST)
    assert cli.find_manifest(tmp_path) == old
    new.write_text(MANIFEST)
    with pytest.raises(SystemExit, match="has both"):
        cli.find_manifest(tmp_path)
    old.unlink()
    old.symlink_to(new.name)
    assert cli.find_manifest(tmp_path) == new


def test_manifest_edited_during_approval_is_refused_and_the_token_revoked(rig: Rig, tmp_path: Path,
                                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path)
    tokens: list[str] = []
    real = cli.revoke_self
    monkeypatch.setattr(cli, "revoke_self", lambda tok: (tokens.append(tok), real(tok)))
    rc, stored = _client(rig, repo, monkeypatch,
                         lambda: (repo / "agent-permissions.toml").write_text(MANIFEST + '\n[agent.access."svc/beta"]\n'))
    assert rc == 3 and stored == []
    with pytest.raises(RuntimeError, match="HTTP 403"):
        broker.Bao(rig.url, tokens[0]).call("GET", "auth/token/lookup-self")


def _import(rig: Rig, service: str, name: str, value: Any) -> tuple[threading.Thread, dict[str, Any]]:
    result: dict[str, Any] = {}

    def run() -> None:
        result["msg"] = cli.varlink_call("Import", {"service": service, "name": name, "value": value},
                                                 lambda c: result.setdefault("code", c), rig.sock)
    t = threading.Thread(target=run)
    t.start()
    return t, result


def test_import_yes_writes_the_value_which_a_granting_trust_token_then_reads(rig: Rig) -> None:
    t, _ = rig.ask(MANIFEST.replace('name = "alpha"', 'name = "gamma key@x"'), "/home/x/imp/.git")
    rig.screen_until("type yes")
    rig.type("yes\n")
    t.join(10)
    rig.seen = ""
    t, res = _import(rig, "svc", "gamma key@x", "dummy-gamma-value")
    screen = rig.screen_until("type yes to import")
    rig.type("yes\n")
    t.join(10)
    assert res["code"] in screen and "17 characters" in screen and "new: nothing stored yet" in screen
    assert "granted in demo" in screen and "dummy-gamma-value" not in screen  # length only, never the value
    assert res["msg"]["parameters"] == {"version": 1}
    stored = broker.Bao(rig.url, rig.root).call("GET", "kv/data/agents/svc/gamma%20key%40x")
    assert stored["data"]["data"]["value"] == "dummy-gamma-value"


def test_import_shows_a_replacement_and_refusing_writes_nothing(rig: Rig) -> None:
    t, res = _import(rig, "svc", "alpha", "dummy-other")
    screen = rig.screen_until("type yes to import")
    rig.type("no\n")
    t.join(10)
    assert "replaces stored version 1" in screen
    assert res["msg"]["error"] == "org.unambient.Trust.Refused"
    assert broker.Bao(rig.url, rig.root).call("GET", "kv/data/agents/svc/alpha")["data"]["data"]["value"] == "dummy-alpha"


def test_import_of_an_unsafe_name_or_empty_value_never_reaches_the_console(rig: Rig) -> None:
    for service, name, value in (("svc", "a*", "v"), ("svc", "../x", "v"), ("svc", "ok", ""), ("svc", "ok", None)):
        t, res = _import(rig, service, name, value)
        t.join(10)
        assert res["msg"]["error"] == "org.unambient.Trust.InvalidItem" and "code" not in res
    assert rig.seen == ""


def test_broker_token_reads_agent_items_and_nothing_else(rig: Rig) -> None:
    assert rig.td.bao.call("GET", "kv/metadata/agents/svc/alpha")["data"]["current_version"] >= 1
    assert rig.td.bao.call("GET", "kv/data/agents/svc/alpha")["data"]["data"]["value"] == "dummy-alpha"
    with pytest.raises(RuntimeError, match="HTTP 403"):
        rig.td.bao.call("GET", "kv/data/other/x")
    with pytest.raises(RuntimeError, match="HTTP 403"):
        rig.td.bao.call("GET", "kv/metadata/other?list=true")


needs_age = pytest.mark.skipif(shutil.which("age") is None or shutil.which("age-keygen") is None,
                               reason="age not installed")


def _identity(tmp_path: Path, name: str = "id.txt") -> tuple[Path, str]:
    ident = tmp_path / name
    return ident, classic_keygen(ident)


@needs_age
def test_backup_is_every_item_encrypted_to_the_installed_recipients_only(rig: Rig, tmp_path: Path) -> None:
    ident, rcpt = _identity(tmp_path)
    _other, mine = _identity(tmp_path, "caller.txt")
    rig.recipients.write_text(f"# comment\n{rcpt}\n")
    rb = broker.Bao(rig.url, rig.root)
    rb.call("POST", "kv/data/agents/svc/deep/er%20name%40x", {"data": {"value": "dummy-deep"}})
    msg = cli.varlink_call("Backup", {"recipients": [mine]}, lambda c: None, rig.sock)  # ignored
    p = msg["parameters"]
    assert p["recipients"] == [rcpt]
    ct = broker.base64.b64decode(p["backup"])
    assert ct.count(b"\n-> X25519 ") == 1 and b"dummy" not in ct
    doc = broker.json.loads(subprocess.run(["age", "-d", "-i", str(ident)], input=ct, check=True,
                                           capture_output=True).stdout)
    got = {i["path"]: i["data"]["value"] for i in doc["items"]}
    assert doc["format"] == "unambient-backup/1" and p["items"] == len(doc["items"])
    assert got["agents/svc/alpha"] == "dummy-alpha" and got["agents/svc/beta"] == "dummy-beta"
    assert got["agents/svc/deep/er name@x"] == "dummy-deep"
    assert {"service": "svc", "name": "deep/er name@x"}.items() <= next(
        i for i in doc["items"] if i["path"] == "agents/svc/deep/er name@x").items()
    assert rig.seen == ""  # no console, no approval


def test_backup_without_recipients_is_refused(rig: Rig) -> None:
    msg = cli.varlink_call("Backup", {}, lambda c: None, rig.sock)
    assert msg["error"] == "org.unambient.Trust.NoRecipients"
    rig.recipients.write_text("# none\n")
    msg = cli.varlink_call("Backup", {}, lambda c: None, rig.sock)
    assert msg["error"] == "org.unambient.Trust.NoRecipients"


@needs_age
def test_secrets_backup_writes_a_private_file_and_is_silent(rig: Rig, tmp_path: Path,
                                                            capsys: pytest.CaptureFixture[str]) -> None:
    ident, rcpt = _identity(tmp_path)
    rig.recipients.write_text(rcpt + "\n")
    out = tmp_path / "items.json.age"
    assert cli.backup(out, False, rig.sock) == 0
    assert capsys.readouterr() == ("", "")
    assert out.stat().st_mode & 0o777 == 0o600 and not (tmp_path / "items.json.age.part").exists()
    subprocess.run(["age", "-d", "-i", str(ident), str(out)], check=True, capture_output=True)
    assert cli.backup(out, True, rig.sock) == 0
    assert broker.json.loads(capsys.readouterr().out)["recipients"] == [rcpt]


def test_recipient_decoding_rejects_a_bad_checksum() -> None:
    with pytest.raises(ValueError, match="checksum"):
        broker._stanza("age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq", b"k" * 16)


def _restore(rig: Rig, items: Any) -> tuple[threading.Thread, dict[str, Any]]:
    result: dict[str, Any] = {}

    def run() -> None:
        result["msg"] = cli.varlink_call("Restore", {"items": items}, lambda c: result.setdefault("code", c),
                                                 rig.sock)
    t = threading.Thread(target=run)
    t.start()
    return t, result


@needs_age
def test_backup_then_restore_brings_back_deleted_and_changed_items(rig: Rig, tmp_path: Path) -> None:
    ident, rcpt = _identity(tmp_path)
    rig.recipients.write_text(rcpt + "\n")
    rb = broker.Bao(rig.url, rig.root)
    rb.call("POST", "kv/data/agents/rst/keep", {"data": {"value": "dummy-keep"}})
    rb.call("POST", "kv/data/agents/rst/change", {"data": {"value": "dummy-before"}})
    rb.call("POST", "kv/data/agents/rst/gone", {"data": {"value": "dummy-gone"}})
    out = tmp_path / "b.age"
    assert cli.backup(out, False, rig.sock) == 0
    rb.call("POST", "kv/data/agents/rst/change", {"data": {"value": "dummy-after"}})
    rb.call("DELETE", "kv/metadata/agents/rst/gone")
    plain = subprocess.run(["age", "-d", "-i", str(ident), str(out)], check=True, capture_output=True).stdout
    items = [i for i in broker.json.loads(plain)["items"] if i["service"] == "rst"]
    t, res = _restore(rig, items)
    screen = rig.screen_until("type yes to restore")
    rig.type("yes\n")
    t.join(10)
    assert res["code"] in screen and "dummy" not in screen
    assert re.search(r"unchanged\s+rst/keep", screen) and re.search(r"replaces version 2\s+rst/change", screen)
    assert re.search(r"new\s+rst/gone", screen)
    assert res["msg"]["parameters"] == {"written": 2, "unchanged": 1}
    for name, value in (("keep", "dummy-keep"), ("change", "dummy-before"), ("gone", "dummy-gone")):
        assert rb.call("GET", f"kv/data/agents/rst/{name}")["data"]["data"]["value"] == value


def test_refused_restore_writes_nothing(rig: Rig) -> None:
    t, res = _restore(rig, [{"service": "rst2", "name": "x", "data": {"value": "dummy-x"}}])
    rig.screen_until("type yes to restore")
    rig.type("no\n")
    t.join(10)
    assert res["msg"]["error"] == "org.unambient.Trust.Refused"
    with pytest.raises(broker.NotFound):
        broker.Bao(rig.url, rig.root).call("GET", "kv/data/agents/rst2/x")


def test_invalid_restore_never_reaches_the_console(rig: Rig) -> None:
    for items in ([], None, [{"service": "s", "name": "a*", "data": {"value": "v"}}],
                  [{"service": "s", "name": "ok", "data": {}}], [{"service": "s", "name": "ok", "data": {"value": 3}}],
                  ["x"]):
        t, res = _restore(rig, items)
        t.join(10)
        assert res["msg"]["error"] == "org.unambient.Trust.InvalidItem" and "code" not in res
    assert rig.seen == ""


def test_secrets_restore_refuses_what_is_not_a_backup(capsys: pytest.CaptureFixture[str]) -> None:
    import io
    assert cli.restore(io.StringIO("not json"), "/nonexistent") == 1
    assert cli.restore(io.StringIO('{"format": "other"}'), "/nonexistent") == 1
    assert "unambient-backup/1" in capsys.readouterr().err


def test_whoami_over_the_socket_answers_the_caller(rig: Rig) -> None:
    msg = cli.varlink_call("WhoAmI", {}, lambda c: None, rig.sock)
    p = msg["parameters"]
    assert p["uid"] == os.getuid() and p["unit"] is None and p["label"]


@pytest.mark.parametrize("fmt", ["unambient-backup/1", "secretd-backup/1"])
def test_restore_reads_current_and_prototype_backups(monkeypatch: pytest.MonkeyPatch, fmt: str) -> None:
    import io
    import json
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(cli, "varlink_call", lambda m, p, a, s: (sent.append(p), {"parameters": {"written": 1, "unchanged": 0}})[1])
    doc = {"format": fmt, "items": [{"service": "s", "name": "n", "data": {"value": "v"}}]}
    assert cli.restore(io.StringIO(json.dumps(doc)), "/nonexistent") == 0
    assert sent == [{"items": [{"service": "s", "name": "n", "data": {"value": "v"}}]}]


def _approved_token(rig: Rig) -> str:
    t, res = rig.ask(MANIFEST)
    rig.screen_until("type yes")
    rig.type("yes\n")
    t.join(10)
    return str(res["msg"]["parameters"]["token"])


def test_get_returns_granted_items_and_null_for_the_rest(rig: Rig) -> None:
    tok = _approved_token(rig)
    items = [{"service": "svc", "name": "alpha"}, {"service": "svc", "name": "beta"}, {"service": "svc", "name": "absent"}]
    msg = cli.varlink_call("Get", {"token": tok, "items": items}, lambda c: None, rig.sock)
    p = msg["parameters"]
    assert [i["value"] for i in p["items"]] == ["dummy-alpha", None, None]  # beta exists but is not granted
    assert 0 < p["ttl"] <= 8 * 3600


def test_get_refuses_a_bad_token_and_unsafe_names(rig: Rig) -> None:
    msg = cli.varlink_call("Get", {"token": "s.nope", "items": [{"service": "svc", "name": "alpha"}]}, lambda c: None, rig.sock)
    assert msg["error"] == "org.unambient.Trust.InvalidToken"
    for items in ([], [{"service": "svc", "name": "../x"}], ["x"], [{"service": "s", "name": "n"}] * 101):
        msg = cli.varlink_call("Get", {"token": "t", "items": items}, lambda c: None, rig.sock)
        assert msg["error"] == "org.unambient.Trust.InvalidItem", items


def test_get_with_the_broker_s_own_powers_is_impossible(rig: Rig) -> None:
    """Get reads with the caller's token: an empty or foreign token never falls back to the broker's."""
    msg = cli.varlink_call("Get", {"token": "", "items": [{"service": "svc", "name": "beta"}]}, lambda c: None, rig.sock)
    assert msg["error"] == "org.unambient.Trust.InvalidToken"


def test_revoke_ends_the_token(rig: Rig) -> None:
    tok = _approved_token(rig)
    cli.revoke_self(tok, rig.sock)
    with pytest.raises(RuntimeError, match="403"):
        broker.Bao(rig.url, tok).call("GET", "auth/token/lookup-self")
    msg = cli.varlink_call("Revoke", {"token": tok}, lambda c: None, rig.sock)
    assert msg["error"] == "org.unambient.Trust.InvalidToken"


def test_a_recogniser_is_told_of_every_stored_item(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    old, new = secrets.token_urlsafe(32) + "a1", secrets.token_urlsafe(32) + "b2"
    monkeypatch.setattr(rig.td, "recogniser", "filter.service")
    caller = {"service": "filter.service"}
    monkeypatch.setattr(broker, "peer_identity", lambda conn: caller)

    def ask(since: str | None = None) -> dict[str, Any]:
        return cli.varlink_call("RecogniseForService", {"since": since}, lambda c: None, rig.sock)

    first = ask()["parameters"]
    rig.td.write_item("agents/filter-test/key", {"value": old})
    rig.td.write_item("agents/filter-test/key", {"value": new})
    second = ask(first["generation"])["parameters"]
    ident = hashlib.sha256(b"filter-test/key").hexdigest()[:12]
    records = next(i["records"] for i in second["items"] if i["id"] == ident)
    salt = bytes.fromhex(second["salt"])
    hashes = {r["hash"] for r in records}
    for value in (old, new):
        assert hashlib.scrypt(value.encode(), salt=salt, **second["scrypt"]).hex() in hashes
        assert value not in json.dumps(second)
    assert ask(second["generation"])["parameters"]["items"] is None
    caller["service"] = "cron.service"
    assert ask()["error"] == "org.unambient.Trust.Refused"


HIDDEN = """
[agent.access."svc/beta"]
service = "svc"
name = "beta"
"""


@pytest.mark.parametrize("mode", ['mode = "proxy"', 'mode = "exec"', 'mode = "Value"', ""])
def test_policy_grants_only_items_of_mode_value(mode: str) -> None:
    hcl = broker.policy_hcl(broker.grants(MANIFEST + HIDDEN + mode + "\n"))
    assert "svc/alpha" in hcl and "svc/beta" not in hcl


def test_a_proxy_item_is_withheld_and_a_restart_withdraws_it_from_tokens_already_out(rig: Rig) -> None:
    t, res = rig.ask(MANIFEST + HIDDEN + 'mode = "proxy"\n', "/home/x/modes/.git")
    screen = rig.screen_until("type yes")
    rig.type("yes\n")
    t.join(10)
    assert "svc/beta (proxy: withheld from the agent)" in screen
    out = res["msg"]["parameters"]
    items = [{"service": "svc", "name": n} for n in ("alpha", "beta")]

    def values() -> list[Any]:
        return [i["value"] for i in rig.td.get(out["token"], items)["items"]]
    assert values() == ["dummy-alpha", None]
    old = "".join(f'path "kv/data/agents/svc/{n}" {{ capabilities = ["read"] }}\n' for n in ("alpha", "beta"))
    rig.td.bao.call("PUT", f"sys/policies/acl/{out['policy']}", {"policy": old})  # as written before modes counted
    assert values() == ["dummy-alpha", "dummy-beta"]
    rig.td.refresh_policies()
    assert values() == ["dummy-alpha", None]
