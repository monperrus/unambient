"""Records let a filter find a secret it does not know, and say nothing about a guessable one."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

from unambient import _broker as broker
from unambient import _recognise as rec

UNIT = "filter.service"
KEY = "Zq8vT2mLx9Rw4KpN7sYbJd3H/+"
OLD = "Hb6Wn1Xc5Tg0Vk8Ue3Ra9Pf2"
SALT, MULTIPLIER = b"s" * 16, 0x9E3779B97F4A7C15


def find(text: bytes, records: list[dict[str, Any]], salt: bytes = SALT, multiplier: int = MULTIPLIER) -> bool:
    """The filter's side, written from the module's description only."""
    for r in records:
        for p in range(len(text) - 7):
            if (int.from_bytes(text[p:p + 8], "little") * multiplier % 2**64) >> 24 != r["anchor"]:
                continue
            start = p - r["offset"]
            form = text[max(start, 0):start + r["length"]]
            if start >= 0 and hashlib.scrypt(form, salt=salt, n=4096, r=8, p=1, dklen=16).hex() == r["hash"]:
                return True
    return False


@pytest.mark.parametrize("write", [
    lambda s: s, lambda s: f"abc{s}123", lambda s: quote(s, safe=""), lambda s: json.dumps(json.dumps(s)),
    lambda s: s.encode().hex(), lambda s: s.encode().hex().upper(),
    *[lambda s, n=n: base64.b64encode(b"x" * n + s.encode() + b"tail").decode() for n in range(3)],
    lambda s: base64.urlsafe_b64encode(b"user:" + s.encode()).decode()])
def test_a_generated_value_is_found_in_every_form(write: Any) -> None:
    records = rec.describe(KEY, SALT, MULTIPLIER)
    assert find(f"before {write(KEY)} after".encode(), records)
    assert not find(f"before {write(OLD)} after".encode(), records)


@pytest.mark.parametrize("value", ["", "hunter2", "correct-horse-battery-staple", "Zq8vT2mLx9Rw4KpN7sY",
                                   "my cat 1 is called Felix 2", "a1a1a1a1a1a1a1a1a1a1a1a1", "é" * 30])
def test_a_guessable_value_is_not_described(value: str) -> None:
    assert rec.describe(value, SALT, MULTIPLIER) == []


def test_a_key_block_is_described_by_its_lines() -> None:
    records = rec.describe(f"-----BEGIN KEY-----\n{KEY}\n{OLD}\n-----END KEY-----\n", SALT, MULTIPLIER)
    assert find(KEY.encode(), records) and find(OLD.encode(), records)
    assert not find(b"-----BEGIN KEY-----", records)


class FakeBao:
    """Items with numbered versions; None is a deleted one."""

    def __init__(self, **items: list[str | None]) -> None:
        self.items = {f"agents/svc/{k}": v for k, v in items.items()}
        self.reads = 0

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        path, _, version = path.removeprefix("kv/").partition("?version=")
        kind, key = path.split("/", 1)
        if method == "POST" and body is not None:
            self.items.setdefault(key, []).append(body["data"]["value"])
            return {"data": {"version": len(self.items[key])}}
        self.reads += 1
        if kind == "metadata":
            return {"data": {"versions": {str(i + 1): {} for i in range(len(self.items[key]))}}}
        value = self.items[key][int(version) - 1]
        if value is None:
            raise broker.NotFound(path)
        return {"data": {"data": {"value": value}}}


def make(tmp_path: Path, bao: FakeBao, unit: str | None = UNIT) -> broker.Broker:
    td = broker.Broker(bao, None, tmp_path, recogniser=unit)  # type: ignore[arg-type]
    td.kv_items = lambda: sorted(bao.items)  # type: ignore[method-assign]
    return td


def found(answer: dict[str, Any], value: str) -> list[str]:
    salt = bytes.fromhex(answer["salt"])
    return [i["id"] for i in answer["items"] if find(value.encode(), i["records"], salt, answer["multiplier"])]


def test_the_answer_covers_old_versions_and_holds_no_value_or_name(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    td = make(tmp_path, FakeBao(alpha=[OLD, None, KEY], feeble=["hunter2"]))
    answer = td.recognise_for_service(UNIT)
    assert found(answer, KEY) == found(answer, OLD) == [rec.item_id("svc", "alpha")]
    assert answer["too_weak"] == 1 and len(answer["items"]) == 1
    journal = capsys.readouterr().err
    assert journal.endswith("1 too weak 'svc/feeble'\n") and "hunter2" not in journal and "alpha" not in journal
    text = json.dumps(answer)
    for hidden in (KEY, OLD, "hunter2", "alpha", "feeble", "svc", hashlib.sha256(KEY.encode()).hexdigest()[:12]):
        assert hidden not in text


@pytest.mark.parametrize("configured", [None, "other.service"])
def test_only_the_configured_unit_is_answered(tmp_path: Path, configured: str | None) -> None:
    bao = FakeBao(alpha=[KEY])
    td = make(tmp_path, bao, configured)
    for unit, name in ((UNIT, "Refused"), ("cron.service", "Refused"), (None, "NotAService")):
        with pytest.raises(broker.TrustError) as e:
            td.recognise_for_service(unit)
        assert e.value.name == name
    assert bao.reads == 0


def test_a_write_changes_the_generation(tmp_path: Path) -> None:
    bao = FakeBao(alpha=[KEY])
    td = make(tmp_path, bao)
    first = td.recognise_for_service(UNIT)
    reads = bao.reads
    assert td.recognise_for_service(UNIT, first["generation"]) == {"generation": first["generation"], "items": None}
    assert td.recognise_for_service(UNIT) == first and bao.reads == reads
    td.write_item("agents/svc/beta", {"value": OLD})
    second = td.recognise_for_service(UNIT, first["generation"])
    assert found(second, OLD) == [rec.item_id("svc", "beta")]


@pytest.mark.parametrize(("text", "unit"), [
    (None, None), ("", None), ('[recogniser]\nunit = "filter.service"\n', UNIT),
    ('[recogniser]\nunit = "*"\n', None), ('[recogniser]\nunit = ["a.service"]\n', None),
    ('recogniser = "filter.service"\n', None), ("[recogniser\n", None)])
def test_the_unit_comes_from_the_configuration(tmp_path: Path, text: str | None, unit: str | None) -> None:
    path = tmp_path / "unambient.toml"
    if text is not None:
        path.write_text(text)
    assert broker.read_recogniser(path) == unit
