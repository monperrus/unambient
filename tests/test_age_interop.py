"""broker.age_encrypt against references it does not share code with.

X25519 output is decrypted by the age binary: at chunk boundaries (64 KiB +-1, two chunks +-1), for
each of several recipients, and refused for a non-recipient and for any tampered header, payload or
truncation. piv-p256 output (age-plugin-yubikey's stanza, which needs a YubiKey to decrypt) is
unwrapped here with a software P-256 key, following age-plugin-yubikey v0.5.1 src/format.rs
(tag = SHA-256(compressed recipient)[:4], HKDF-SHA256(salt = epk || recipient, info "piv-p256"),
ChaCha20-Poly1305 with a zero nonce); the unwrapped file key must then verify the header MAC, which
age checks with the X25519 stanza of the same file. Recipients are bech32-encoded by a BIP-173
encoder written here, not by the broker's decoder.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from unambient import _broker as broker

pytestmark = pytest.mark.skipif(shutil.which("age") is None or shutil.which("age-keygen") is None,
                                reason="age not installed")

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
SIZES = [0, 1, 65535, 65536, 65537, 131071, 131072, 131073, 200_000]


def _polymod(values: list[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def bech32_encode(hrp: str, data: bytes) -> str:
    """BIP-173 encoder (reference algorithm), for building recipients independently of broker."""
    acc = bits = 0
    five: list[int] = []
    for byte in data:
        acc = acc << 8 | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            five.append(acc >> bits & 31)
    if bits:
        five.append(acc << (5 - bits) & 31)
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _polymod(expanded + five + [0] * 6) ^ 1
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in five + checksum)


def keygen(tmp: Path, name: str) -> tuple[Path, str]:
    ident = tmp / name
    subprocess.run(["age-keygen", "-o", str(ident)], check=True, capture_output=True)
    pub = subprocess.run(["age-keygen", "-y", str(ident)], check=True, capture_output=True, text=True)
    return ident, pub.stdout.strip()


def age_decrypt(ct: bytes, ident: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["age", "-d", "-i", str(ident)], input=ct, capture_output=True, check=False)


def split_header(ct: bytes) -> tuple[bytes, bytes, bytes]:
    """(header up to and including '---', MAC, payload) of an age v1 file."""
    end = ct.index(b"\n---") + 4
    nl = ct.index(b"\n", end)
    return ct[:end], base64.b64decode(ct[end + 1:nl] + b"=="), ct[nl + 1:]


def stanzas(header: bytes) -> list[tuple[list[str], bytes]]:
    lines = header.decode().split("\n")[1:-1]  # drop the version line and '---'
    out: list[tuple[list[str], bytes]] = []
    i = 0
    while i < len(lines):
        assert lines[i].startswith("-> ")
        args = lines[i][3:].split(" ")
        body = ""
        i += 1
        while True:
            body += lines[i]
            i += 1
            if len(lines[i - 1]) < 64:
                break
        out.append((args, base64.b64decode(body + "=" * (-len(body) % 4))))
    return out


def hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt, info).derive(ikm)


def test_bech32_decoder_reads_recipients_from_an_independent_encoder(tmp_path: Path) -> None:
    """age-keygen's X25519 recipient, and age1yubikey recipients built here from fresh P-256 keys."""
    _, x25519 = keygen(tmp_path, "r")
    yubikeys = [bech32_encode("age1yubikey", ec.generate_private_key(ec.SECP256R1()).public_key()
                              .public_bytes(Encoding.X962, PublicFormat.CompressedPoint)) for _ in range(4)]
    for r in [x25519, *yubikeys]:
        hrp, key = broker._bech32_decode(r)
        assert bech32_encode(hrp, key) == r
        assert (hrp, len(key)) in {("age", 32), ("age1yubikey", 33)}
        if hrp == "age1yubikey":
            assert key[0] in (2, 3)  # compressed SEC-1, as the plugin writes it


@pytest.mark.parametrize("size", SIZES)
def test_x25519_every_recipient_decrypts_with_age(tmp_path: Path, size: int) -> None:
    (i1, r1), (i2, r2) = keygen(tmp_path, "a"), keygen(tmp_path, "b")
    pt = os.urandom(size)
    ct = broker.age_encrypt(pt, [r1, r2])
    for ident in (i1, i2):
        res = age_decrypt(ct, ident)
        assert res.returncode == 0, res.stderr
        assert res.stdout == pt


def test_x25519_non_recipient_is_refused(tmp_path: Path) -> None:
    (_, r1), (i3, _) = keygen(tmp_path, "a"), keygen(tmp_path, "c")
    assert age_decrypt(broker.age_encrypt(b"x" * 1000, [r1]), i3).returncode != 0


@pytest.mark.parametrize("where", ["header", "mac", "nonce", "first chunk", "last chunk", "truncated",
                                   "last chunk dropped", "appended"])
def test_x25519_tampering_is_refused(tmp_path: Path, where: str) -> None:
    i1, r1 = keygen(tmp_path, "a")
    ct = bytearray(broker.age_encrypt(os.urandom(150_000), [r1]))  # three chunks
    _header, _, payload = split_header(bytes(ct))
    hlen, plen = len(ct) - len(payload), len(payload)
    if where == "header":
        ct[len("age-encryption.org/v1\n-> X25519 ")] ^= 1
    elif where == "mac":
        ct[hlen - 3] ^= 1
    elif where == "nonce":
        ct[hlen] ^= 1
    elif where == "first chunk":
        ct[hlen + 16 + 10] ^= 1
    elif where == "last chunk":
        ct[-5] ^= 1
    elif where == "truncated":
        del ct[-1]
    elif where == "last chunk dropped":
        del ct[hlen + 16 + 2 * (65536 + 16):]
    elif where == "appended":
        ct += b"\0" * 17
    assert plen > 0 and age_decrypt(bytes(ct), i1).returncode != 0


def p256_recipient() -> tuple[ec.EllipticCurvePrivateKey, bytes, str]:
    sk = ec.generate_private_key(ec.SECP256R1())
    pk = sk.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    return sk, pk, bech32_encode("age1yubikey", pk)


def unwrap_piv_p256(sk: ec.EllipticCurvePrivateKey, pk: bytes, args: list[str], body: bytes) -> bytes:
    assert args[0] == "piv-p256" and len(args) == 3
    tag = base64.b64decode(args[1] + "==")
    epk = base64.b64decode(args[2] + "=" * (-len(args[2]) % 4))
    assert tag == hashlib.sha256(pk).digest()[:4]
    assert len(epk) == 33 and epk[0] in (2, 3) and len(body) == 32
    shared = sk.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), epk))
    return ChaCha20Poly1305(hkdf(shared, epk + pk, b"piv-p256")).decrypt(b"\0" * 12, body, None)


def header_mac(file_key: bytes, header: bytes) -> bytes:
    return hmac.new(hkdf(file_key, b"", b"header"), header, "sha256").digest()


def test_piv_p256_stanza_wraps_the_file_key_that_age_accepts(tmp_path: Path) -> None:
    i1, r1 = keygen(tmp_path, "a")
    sk, pk, yk = p256_recipient()
    pt = os.urandom(70_000)
    ct = broker.age_encrypt(pt, [yk, r1])
    res = age_decrypt(ct, i1)  # age verifies the header MAC with the X25519 stanza's file key
    assert res.returncode == 0 and res.stdout == pt, res.stderr
    header, mac, _ = split_header(ct)
    (piv_args, piv_body), (x_args, _) = stanzas(header)
    assert x_args[0] == "X25519"
    file_key = unwrap_piv_p256(sk, pk, piv_args, piv_body)
    assert len(file_key) == 16
    assert hmac.compare_digest(header_mac(file_key, header), mac)


def test_piv_p256_unwrap_fails_for_another_key(tmp_path: Path) -> None:
    """Known negative of the unwrap above: it must not pass for a key the file was not made for."""
    sk, pk, yk = p256_recipient()
    other_sk, _, _ = p256_recipient()
    header, _, _ = split_header(broker.age_encrypt(b"x", [yk]))
    (args, body), = stanzas(header)
    with pytest.raises(InvalidTag):
        unwrap_piv_p256(other_sk, pk, args, body)
    assert len(unwrap_piv_p256(sk, pk, args, body)) == 16


def test_header_lines_follow_the_spec(tmp_path: Path) -> None:
    _, r1 = keygen(tmp_path, "a")
    _, _, yk = p256_recipient()
    header, _, _ = split_header(broker.age_encrypt(b"", [r1, yk]))
    lines = header.decode().split("\n")
    assert lines[0] == "age-encryption.org/v1" and lines[-1] == "---"
    for line in lines[1:-1]:
        assert len(line) <= 64 or line.startswith("-> ")
        assert "=" not in line  # unpadded base64
