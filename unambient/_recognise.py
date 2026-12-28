"""What lets a filter recognise a secret in a text without knowing it.

A value is described by records, one per form it may take in a text (plain, JSON-escaped, URL-encoded, hex,
base64). A record of a form of `length` bytes holds:

    anchor   40 bits of the 8 bytes at `offset`: read as a little-endian number, times `multiplier`,
             modulo 2^64, shifted right by 24
    hash     scrypt of the whole form, with `salt` and the parameters SCRYPT

The filter computes the anchor at every position of a text, and the hash only where an anchor matches.

Whoever has the records can work out the 8 bytes under the anchor by trying them all, and can test guesses of
the rest at the price of one scrypt each. So only values that nobody can guess are described: `parts`.
"""
from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Iterator
from typing import Any
from urllib.parse import quote, quote_plus

ANCHOR = 8
MIN_LENGTH = 20
SCRYPT = {"n": 2**12, "r": 8, "p": 1, "dklen": 16}


def looks_generated(value: str) -> bool:
    """A key or token made by a program: long, letters and digits mixed, many distinct characters, no space."""
    return (len(value) >= MIN_LENGTH and not any(c.isspace() for c in value)
            and any(c.isalpha() for c in value) and any(c.isdigit() for c in value)
            and len(set(value)) >= min(16, 0.4 * len(value)))


def parts(value: str) -> list[str]:
    """What may be described of a value: all of it, or the lines of a key block; nothing of a guessable one."""
    value = value.strip()
    if "\n" in value:
        return [line for line in map(str.strip, value.splitlines()) if looks_generated(line)]
    return [value] if looks_generated(value) else []


def forms(value: str) -> list[bytes]:
    """The bytes under which a value may appear in a text whose own JSON is already decoded."""
    raw = value.encode()
    found = {raw, quote(value, safe="").encode(), quote(value).encode(), quote_plus(value).encode(),
             raw.hex().encode(), raw.hex().upper().encode()}
    for ascii_only in (True, False):
        once = json.dumps(value, ensure_ascii=ascii_only)[1:-1]
        found |= {once.encode(), json.dumps(once, ensure_ascii=ascii_only)[1:-1].encode()}
    found |= set(_base64_forms(raw))
    return sorted(found)


def _base64_forms(raw: bytes) -> Iterator[bytes]:
    """The characters of any base64 text holding `raw`, whatever comes before and after it."""
    for before in range(3):
        encoded = base64.b64encode(b"\0" * before + raw)
        # drop the characters that also depend on the neighbouring bytes
        inner = encoded[(0, 2, 3)[before]:(before + len(raw)) * 8 // 6]
        yield inner
        yield inner.replace(b"+", b"-").replace(b"/", b"_")


def best_offset(form: bytes) -> int:
    """Where the 8 bytes with the most distinct ones are, the last of them: a common piece such as `sk-ant-` or
    `.service` would make the filter compute a hash wherever it occurs."""
    return max(range(len(form) - ANCHOR + 1), key=lambda i: (len(set(form[i:i + ANCHOR])), i))


def anchor(piece: bytes, multiplier: int) -> int:
    return (int.from_bytes(piece, "little") * multiplier % 2**64) >> 24


def describe(value: str, salt: bytes, multiplier: int) -> list[dict[str, Any]]:
    """The records of a value; none when it could be guessed."""
    records = []
    for part in parts(value):
        for form in forms(part):
            offset = best_offset(form)
            records.append({"length": len(form), "offset": offset,
                            "anchor": anchor(form[offset:offset + ANCHOR], multiplier),
                            "hash": hashlib.scrypt(form, salt=salt, **SCRYPT).hex()})
    return records


def item_id(service: str, name: str) -> str:
    """Tells the operator, who knows the names, which item was found: printf %s SERVICE/NAME | sha256sum."""
    return hashlib.sha256(f"{service}/{name}".encode()).hexdigest()[:12]
