"""What [agent.job] and [agent.network] may say, and that only the approved text comes back, to its owner only."""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

import pytest
from test_broker import Rig, bao, rig  # noqa: F401 - fixtures

from unambient import _broker as broker
from unambient import _cli as cli
from unambient import _permissions as permissions

HOME = "/home/x"
JOB = """[agent.job."prices"]
run = "secure"
hosts = ["example.org", "*.example.net"]
read = ["~/prices.json"]
write = ["/srv/prices"]
tools = ["kth-inbox"]
evidence = "trial of today"
"""


def test_a_good_entry_and_its_end() -> None:
    found = permissions.jobs(JOB + '[agent.job.short]\nrun = "secure"\nvalid = "365d"\n', HOME)
    assert found["prices"]["valid"] == "180d" and list(found) == ["prices", "short"]
    assert permissions.ends(found, 0) == {"prices": "1970-06-30T00:00:00Z", "short": "1971-01-01T00:00:00Z"}
    assert permissions.jobs('[agent.network]\nhosts = ["*"]\n', HOME) == {}
    assert permissions.jobs("", HOME) == {}


@pytest.mark.parametrize("line", [
    'valid = "366d"', 'valid = "0d"', 'valid = "12h"', "valid = 7",
    'hosts = ["*", "example.org"]', 'hosts = ["EXAMPLE.org"]', 'hosts = ["https://example.org"]', 'hosts = ["127.0.0.1"]',
    'hosts = ["*.org"]', 'hosts = ["ex*.org"]', 'hosts = "example.org"', 'hosts = ["localhost"]', 'hosts = ["example.org\\n"]',
    'read = ["~/.ssh"]', 'read = ["~/.ssh/config"]', 'read = ["/home/x/.ssh/config"]', 'read = ["~/.local"]', 'read = ["/home"]',
    'read = ["/home/x"]', 'read = ["/"]', 'read = ["~"]', 'read = ["~/"]', 'read = ["~/a/../.ssh"]', 'read = ["~//.ssh"]', 'read = ["~/./.ssh"]',
    'read = ["~y/file"]', 'read = ["file"]', 'read = ["~/*"]', 'read = ["~/a\\u001b"]', 'write = ["~/bin/tool"]', 'write = ["~/.bashrc"]',
    'tools = ["../x"]', 'host = ["example.org"]',
])
def test_what_an_entry_may_not_say(line: str) -> None:
    with pytest.raises(ValueError, match="agent.job"):
        permissions.jobs(f'[agent.job.prices]\nrun = "secure"\n{line}\n', HOME)


@pytest.mark.parametrize("text", [
    "[agent.job.prices]\n", '[agent.job.prices]\nrun = "free"\n', '[agent.job."a\\nb"]\nrun = "secure"\n', "[agent.job]\nprices = 1\n",
    "[agent]\njob = 1\n", '[agent]\nnetwork = 1\n', '[agent.network]\nhosts = ["a b.org"]\n', '[agent.network]\nhost = ["a.org"]\n',
])
def test_malformed_entries(text: str) -> None:
    with pytest.raises(ValueError, match="agent"):
        permissions.jobs(text, HOME)


def approved(rig: Rig, common_dir: str) -> dict[str, Any]:  # noqa: F811
    return cli.varlink_call("Approved", {"common_dir": common_dir}, lambda code: None, rig.sock)


def approve(rig: Rig, manifest: str, common_dir: str) -> str:  # noqa: F811
    rig.seen = ""
    t, res = rig.ask(manifest, common_dir)
    screen = rig.screen_until("type yes")
    rig.type("yes\n")
    t.join(10)
    assert "token" in res["msg"]["parameters"]
    rig.screen_until("approved: ")
    return screen


def test_the_approved_text_comes_back_and_not_an_edited_one(rig: Rig, tmp_path: Path, capsys: pytest.CaptureFixture[str],  # noqa: F811
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    cli.subprocess.run(["git", "init", "-q", str(repo)], check=True)
    common_dir, path = cli.repo_paths(repo)
    monkeypatch.setattr(cli, "SOCK", rig.sock)
    monkeypatch.setattr(cli.varlink_call, "__defaults__", (rig.sock,))
    path.write_text(JOB)
    assert cli.approved(repo) == 1 and "NotApproved" in capsys.readouterr().err
    screen = approve(rig, JOB, common_dir)
    day = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 180 * 86400))
    assert f"job prices: until {day}" in screen and "example.org" in screen and "ANY HOST" not in screen
    path.write_text(JOB.replace("example.org", "evil.org"))
    assert cli.approved(repo) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["manifest"] == JOB and out["sha256"] == hashlib.sha256(JOB.encode()).hexdigest()
    assert out["job_ends"]["prices"][:10] == day and out["approved_at"][:10] == time.strftime("%Y-%m-%d", time.gmtime())


def test_a_second_approval_moves_the_end_and_any_host_stands_out(rig: Rig) -> None:  # noqa: F811
    where = "/home/x/renewed/.git"
    wide = JOB.replace('["example.org", "*.example.net"]', '["*"]')
    approve(rig, wide, where)
    record = rig.td.trusted_path(where).with_suffix(".json")
    record.write_text(json.dumps({**json.loads(record.read_text()), "approved_at": 0}))
    assert approved(rig, where)["parameters"]["job_ends"] == {"prices": "1970-06-30T00:00:00Z"}
    screen = approve(rig, wide, where)
    assert "NOTHING NEW" in screen and "ANY HOST" in screen
    assert approved(rig, where)["parameters"]["job_ends"]["prices"] > "2026"


def test_only_the_owner_gets_it(rig: Rig) -> None:  # noqa: F811
    where = "/home/x/owned/.git"
    approve(rig, JOB, where)
    with pytest.raises(broker.TrustError, match="no approved manifest") as e:
        rig.td.approved(where, os.getuid() + 1)
    assert e.value.name == "NotApproved"
    record = rig.td.trusted_path(where).with_suffix(".json")
    record.write_text(json.dumps({**json.loads(record.read_text()), "uid": os.getuid() + 1}))
    assert approved(rig, where)["error"].endswith(".NotApproved")
    assert f"OTHER USER: uid {os.getuid()} asks" in approve(rig, JOB, where)


def test_an_approval_without_its_record_counts_for_nothing(rig: Rig) -> None:  # noqa: F811
    """As those given before unambientd kept a record, or one cut by a crash between the two files."""
    where = "/home/x/old/.git"
    approve(rig, JOB, where)
    text = rig.td.trusted_path(where)
    text.write_text(JOB + "# other\n")
    assert approved(rig, where)["error"].endswith(".NotApproved")
    text.with_suffix(".json").unlink()
    assert approved(rig, where)["error"].endswith(".NotApproved")
    for bad in (None, 3, "", "../x"):
        assert cli.varlink_call("Approved", {"common_dir": bad}, lambda code: None, rig.sock)["error"].endswith(".NotApproved")


def test_a_bad_entry_never_reaches_the_console(rig: Rig) -> None:  # noqa: F811
    for line in ('valid = "366d"', 'read = ["~/.ssh/config"]'):
        t, res = rig.ask(f'[agent.job.prices]\nrun = "secure"\n{line}\n')
        t.join(5)
        assert res["msg"]["error"].endswith(".InvalidManifest") and "code" not in res and rig.seen == ""
