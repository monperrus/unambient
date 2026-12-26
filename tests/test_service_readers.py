"""Items a system service may read: approved with the import, delivered to that unit only."""
from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import pytest

from unambient import _broker as broker
from unambient import _cli as cli

ITEM = {"service": "mail", "name": "a@x.org/primary"}
REQ = {"pid": 1, "cmdline": "unambient import", "tty": "pts/1", "agent_ancestors": []}


class FakeBao:
    def __init__(self) -> None:
        self.kv: dict[str, list[dict[str, Any]]] = {}

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        kind, key = path.removeprefix("kv/").split("/", 1)
        if method == "POST" and body is not None:
            self.kv.setdefault(key, []).append(body["data"])
            return {"data": {"version": len(self.kv[key])}}
        if key not in self.kv:
            raise broker.NotFound(path)
        if kind == "metadata":
            return {"data": {"current_version": len(self.kv[key])}}
        return {"data": {"data": self.kv[key][-1]}}


class FakeConsole:
    def __init__(self) -> None:
        self.answer: str | None = "yes"
        self.shown = ""

    def show(self, text: str) -> None:
        self.shown += text

    def ask(self, prompt: str, timeout: float) -> str | None:
        return self.answer


@pytest.fixture
def td(tmp_path: Path) -> broker.Broker:
    return broker.Broker(FakeBao(), FakeConsole(), tmp_path)  # type: ignore[arg-type]


def add(td: broker.Broker, value: str, reader: Any = None) -> str:
    td.console.shown = ""  # type: ignore[attr-defined]
    td.import_item(ITEM["service"], ITEM["name"], value, REQ, lambda code: None, reader)
    return str(td.console.shown)  # type: ignore[attr-defined]


def value_for(td: broker.Broker, unit: str | None) -> Any:
    return td.get_for_service(unit, [ITEM])["items"][0]["value"]


def test_only_the_approved_service_reads_the_item(td: broker.Broker) -> None:
    shown = add(td, "pw-1", "mailer.service")
    assert "NEW READER mailer.service" in shown and "pw-1" not in shown
    assert value_for(td, "mailer.service") == "pw-1"
    assert value_for(td, "other.service") is None
    with pytest.raises(broker.TrustError) as e:
        value_for(td, None)
    assert e.value.name == "NotAService"


def test_a_rotated_value_keeps_its_readers(td: broker.Broker) -> None:
    add(td, "pw-1", "mailer.service")
    shown = add(td, "pw-2")
    assert "read by    mailer.service" in shown and "NEW READER" not in shown
    assert value_for(td, "mailer.service") == "pw-2"
    add(td, "pw-3", "backup.service")
    assert value_for(td, "mailer.service") == value_for(td, "backup.service") == "pw-3"


def test_an_item_without_reader_goes_to_no_service(td: broker.Broker) -> None:
    add(td, "pw-1")
    assert value_for(td, "mailer.service") is None


@pytest.mark.parametrize("answer", ["no", "", None])
def test_refused_grants_nothing(td: broker.Broker, answer: str | None) -> None:
    td.console.answer = answer  # type: ignore[attr-defined]
    with pytest.raises(broker.TrustError):
        add(td, "pw-1", "mailer.service")
    assert td.readers() == {} and value_for(td, "mailer.service") is None


@pytest.mark.parametrize("reader", ["mailer", "run-1.service", "a/b.service", "*.service", "x.service\n", "", 3])
def test_a_reader_is_the_plain_name_of_a_service(td: broker.Broker, reader: Any) -> None:
    with pytest.raises(broker.TrustError) as e:
        add(td, "pw-1", reader)
    assert e.value.name == "InvalidItem"
    assert td.console.shown == ""  # type: ignore[attr-defined]


def test_cli_import_from_a_pipe(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    calls = []

    def call(method: str, params: dict[str, Any], on_code: Any) -> dict[str, Any]:
        calls.append((method, dict(params)))
        return {"parameters": {"version": 1}}

    monkeypatch.setattr(cli, "varlink_call", call)
    monkeypatch.setattr("sys.stdin", io.StringIO("pw\n"))
    assert cli.main(["import", "mail", "a@x.org/primary", "--for", "mailer.service", "--stdin"]) == 0
    assert calls == [("Import", {**ITEM, "value": "pw", "reader": "mailer.service"})]
    assert "pw" not in capsys.readouterr().out
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert cli.main(["import", "mail", "x", "--stdin"]) == 1 and len(calls) == 1
