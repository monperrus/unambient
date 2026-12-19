"""broker.age_encrypt's mlkem768x25519 stanza (age1pq1... recipients), decrypted by the age binary (>= 1.4),
which shares no code with it: HPKE base mode with the X-Wing KEM, per C2SP age.md."""
from __future__ import annotations

import base64
import os
import subprocess
import sys
from pathlib import Path

import pytest
from _agekeys import classic_keygen, pq_keygen

from unambient import _broker as broker

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mlkem", reason="python3-cryptography < 47 has no ML-KEM")


def _pq(tmp: Path, name: str) -> tuple[Path, str]:
    ident = tmp / name
    rcpt = pq_keygen(ident)
    if rcpt is None:
        pytest.skip("age-keygen < 1.4 makes no post-quantum keys")
    return ident, rcpt


def _decrypt(ct: bytes, ident: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["age", "-d", "-i", str(ident)], input=ct, capture_output=True, check=False)


@pytest.mark.parametrize("size", [0, 1, 65536, 200_000])
def test_age_decrypts_a_file_for_a_post_quantum_recipient(tmp_path: Path, size: int) -> None:
    ident, rcpt = _pq(tmp_path, "pq.key")
    pt = os.urandom(size)
    res = _decrypt(broker.age_encrypt(pt, [rcpt]), ident)
    assert res.returncode == 0, res.stderr
    assert res.stdout == pt


def test_the_stanza_has_the_spec_s_shape(tmp_path: Path) -> None:
    _, rcpt = _pq(tmp_path, "pq.key")
    header = broker.age_encrypt(b"x", [rcpt]).split(b"\n---", 1)[0].decode().splitlines()
    kind, enc = header[1].split()[1:]
    body = base64.b64decode(header[2] + "==")
    assert kind == "mlkem768x25519" and len(base64.b64decode(enc + "==")) == 1120 and len(body) == 32


def test_another_post_quantum_identity_is_refused(tmp_path: Path) -> None:
    (_, rcpt), (other, _) = _pq(tmp_path, "a.key"), _pq(tmp_path, "b.key")
    assert _decrypt(broker.age_encrypt(b"secret", [rcpt]), other).returncode != 0


def test_a_tampered_stanza_body_is_refused(tmp_path: Path) -> None:
    ident, rcpt = _pq(tmp_path, "pq.key")
    ct = broker.age_encrypt(b"secret", [rcpt])
    head, rest = ct.split(b"\n---", 1)
    lines = head.split(b"\n")
    body = bytearray(base64.b64decode(lines[2] + b"=="))
    body[0] ^= 1
    lines[2] = base64.b64encode(bytes(body)).rstrip(b"=")
    assert _decrypt(b"\n".join(lines) + b"\n---" + rest, ident).returncode != 0


def test_mixing_with_classical_recipients_works_and_warns(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pq_ident, pq = _pq(tmp_path, "pq.key")
    x_ident = tmp_path / "x.key"
    x = classic_keygen(x_ident)
    ct = broker.age_encrypt(b"both", [pq, x])
    assert "1 of 2 age recipients are not post-quantum" in capsys.readouterr().err
    for ident in (pq_ident, x_ident):
        assert _decrypt(ct, ident).stdout == b"both"


def test_only_post_quantum_or_only_classical_recipients_do_not_warn(tmp_path: Path,
                                                                   capsys: pytest.CaptureFixture[str]) -> None:
    _, pq = _pq(tmp_path, "pq.key")
    x = classic_keygen(tmp_path / "x.key")
    broker.age_encrypt(b"a", [pq])
    broker.age_encrypt(b"b", [x])
    assert capsys.readouterr().err == ""


def test_without_ml_kem_a_post_quantum_recipient_is_refused_with_the_reason(tmp_path: Path,
                                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    _, rcpt = _pq(tmp_path, "pq.key")
    import cryptography.hazmat.primitives.asymmetric as asym
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.mlkem", None)
    monkeypatch.delattr(asym, "mlkem", raising=False)  # as on python3-cryptography 46
    with pytest.raises(ValueError, match="python3-cryptography >= 47"):
        broker.age_encrypt(b"x", [rcpt])
