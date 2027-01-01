"""unambientd: approve a repo's agent-permissions.toml on the text console, then grant it its secrets in OpenBao.

The broker. It runs as system user `unambient`, with a virtual console (tty12 by default) as its
stdin and stdout (systemd TTYPath=), and speaks Varlink on /run/unambient/trust.sock (interface
org.unambient.Trust):

    Trust(common_dir, manifest) -> code (first reply, with "more"), then token, sha256, policy, ttl
    Import(service, name, value[, reader]) -> code (first reply, with "more"), then version
    Backup() -> backup (base64 of an age file), items, recipients
    Restore(items) -> code (first reply, with "more"), then written, unchanged
    Approved(common_dir) -> manifest, sha256, approved_at, job_ends: the approved text, for the uid that had it approved
    WhoAmI() -> uid, label, unit (the caller's workload identity)
    Get(token, items) -> ttl, items (each service, name, value or null), read with the caller's trust token
    GetForService(items) -> items (each service, name, value or null), for the system service that calls
    RecogniseForService(since) -> generation, salt, multiplier, scrypt, items (each id, records), too_weak
    Revoke(token) -> revoked (the caller's trust token)
    errors: NotApproved, InvalidManifest, InvalidItem, InvalidToken, NotAService, Refused, Timeout, NoRecipients

A Trust call shows on the console who asked (pid, command line, terminal, and a red flag when the caller
descends from an agent session), the repo, what it grants that its last trusted manifest did not and the
reverse (all of it the first time, or on `a`), and a 4-word code that the caller also shows in the operator's terminal. Nothing typed
before the prompt counts. A request without an answer 5 minutes after it was made, the wait behind other
requests included, fails with Timeout and disappears from the console. On `yes`, unambientd writes the
repo's policy (read-only on kv/data/agents/<service>/<name> for each [agent.access] entry of mode `value`;
the agent cannot read the others) and creates a trust token through the
token role agent-trust: TTL 8 h, or the manifest's `trust_ttl` under [agent], at most 7 d; metadata
common_dir, manifest_sha256, unattended_max. Its own OpenBao token (policy unambientd, periodic) comes from the systemd credential unambient.bao-token.

An Approved call needs no approval. It gives the text that was approved, whatever the file says now, so that the tool that
starts a job or a session applies that one. Only the uid that had it approved gets it. unambientd checks [agent.job] and
[agent.network] (_permissions.py) but enforces neither: `job_ends` says when the approval of each job ends, which has
nothing to do with the time a trust token lasts.

An Import call (from `unambient import`, which reads the value from the operator's Secret Service, to migrate it)
shows on the console who asked, the item, the value's length (never the value), whether it replaces a
stored version, the projects whose trusted manifest grants it, and a code. On `yes` it writes the
value to kv/data/agents/<service>/<name>. With `reader`, the name of a system service such as
mailer.service, the console shows it too, and the same `yes` lets that service read the item from then on.

A GetForService call returns the items whose approved readers include the caller's service. The service is
the one PID 1 started: it is read from the kernel (SO_PEERPIDFD, then the root-owned cgroup), so it holds
no token, and no process outside its unit can pass for it. Each delivery is logged.

A RecogniseForService call is for the one service that keeps secrets out of what leaves the machine: the unit
named in unambient.toml ([recogniser] unit), which only root writes. No request can change it. It gets what it
needs to recognise the items in a text, their stored old versions included, and never a value or a name
(_recognise.py). Values that could be guessed from that are left out and counted in `too_weak`; the
journal names their items. `since`, the generation of an earlier answer, makes the answer empty when no
item was written meanwhile.

A Backup call needs no approval: it reads every item under kv/data/agents/ (latest version) and
returns them as one JSON document age-encrypted to the recipients in UNAMBIENT_BACKUP_RECIPIENTS
(default /etc/unambient/backup-recipients.txt, root-owned; a caller cannot choose them), so a caller only ever gets ciphertext. A Restore call takes the items of
a decrypted backup (`age -d ... | unambient restore -`) and, after one approval on the console that lists
each item as new, replacing a version, or unchanged, writes the new and changed ones. unambientd's token may read values:
it could already grant itself any repo-* policy and mint a token for it.

    unambientd serve [--console PATH]     the daemon (default console: stdin/stdout)
    unambientd policy                     with BAO_TOKEN=<root>: write policy unambientd and role agent-trust
    unambientd bootstrap                  the same, then print a new periodic unambientd token on stdout

Environment: BAO_ADDR (default unix:///run/openbao/openbao.sock), UNAMBIENT_SOCKET (default
/run/unambient/trust.sock), STATE_DIRECTORY (default /var/lib/unambient), CREDENTIALS_DIRECTORY,
UNAMBIENT_BACKUP_RECIPIENTS.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import pwd
import re
import secrets
import select
import socket
import struct
import sys
import termios
import threading
import time
import tomllib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import quote

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from unambient import _permissions, _recognise
from unambient._trusted_screen import ConsoleLike, TrustedScreenConsole

IFACE = "org.unambient.Trust"
ROLE = "agent-trust"
TRUST_TTL = "8h"  # unless the manifest sets [agent] trust_ttl
TRUST_TTL_MAX = "7d"
UNATTENDED_MAX_DEFAULT = "7d"
BACKUP_RECIPIENTS = "/etc/unambient/backup-recipients.txt"
MAX_GET = 100
BACKUP_FORMAT = "unambient-backup/1"
BACKUP_FORMATS_READ = (BACKUP_FORMAT, "secretd-backup/1")  # secretd-backup/1: the prototype's name, same layout
ANSWER_TIMEOUT = 300  # seconds from the request, the wait for the console included
SETTLE = 3  # seconds the console stays blank after a timeout, so that a late `yes` does not approve the next request
RED, BOLD, RESET = "\033[1;31m", "\033[1m", "\033[0m"
# A policy path is matched as a glob: `*` and `+` would widen a grant, quotes would break the HCL.
SAFE_PART = re.compile(r"^[A-Za-z0-9@._:/ -]+$")
AGENT_ANCESTORS = ("agent-launch", "claude", "codex", "agentknit")

WORDS = """apple arrow badge baker bamboo banjo barn basil beach bean bear beaver bell bench berry bird
bison blade blanket bloom boat bolt bone book boot bottle bowl box branch bread brick bridge brook broom
brush bucket bull bunny butter cabin cactus cake camel camera candle canoe canyon card carrot castle cat
cedar chair chalk cheese cherry chess chicken chimney circle clam cliff clock cloud clover coat cobra
coconut coffee comet compass copper coral corn cotton cow crab crane crayon cricket crow crown cup daisy
deer desert diamond dock dog dolphin donkey door dove dragon drum duck eagle earth easel elbow elk ember
engine fabric falcon feather fence fern ferry field fig finch fire fish flag flame flute fog forest fork
fossil fox frog garden garlic gate gecko ginger glass globe goat gold goose grape grass gravel guitar
hammer harbor harp hat hawk hazel helmet heron hill honey horse house iris island ivory jacket jade jar
jelly kayak kettle key kite kiwi koala ladder lake lamp lantern leaf lemon lily lime lion lizard llama
lobster lotus maple marble meadow melon mint mirror mole moon moose moss moth mountain mouse mule nest
nickel oak oar ocean olive onion orange orchid otter owl paddle panda paper parrot peach pear pebble
pelican pencil pepper piano pigeon pillow pine planet plum pony poppy potato pumpkin quail quartz rabbit
radish rain raven reed ribbon river robin rocket rose saddle sail salmon sand scarf seal shell sheep
shovel silver skunk sled snail snow sock spider spoon squid star stone stork straw sugar swan""".split()  # noqa: SIM905
assert len(WORDS) == 256 and len(set(WORDS)) == 256


class TrustError(Exception):
    def __init__(self, name: str, message: str) -> None:
        super().__init__(message)
        self.name = name


# ---------------------------------------------------------------- OpenBao over HTTP or a unix socket

class NotFound(RuntimeError):
    pass


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 30) -> None:
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.unix_path)


class Bao:
    def __init__(self, addr: str, token: str) -> None:
        self.addr, self.token = addr, token

    def _conn(self) -> http.client.HTTPConnection:
        if self.addr.startswith("unix://"):
            return _UnixHTTPConnection(self.addr[len("unix://"):])
        host = self.addr.split("://", 1)[1]
        return http.client.HTTPConnection(host, timeout=30)

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        conn = self._conn()
        try:
            conn.request(method, f"/v1/{path}", body=json.dumps(body) if body is not None else None,
                         headers={"X-Vault-Token": self.token, "Content-Type": "application/json"})
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        if resp.status == 404:
            raise NotFound(f"OpenBao {method} {path}: HTTP 404")
        if resp.status >= 400:
            raise RuntimeError(f"OpenBao {method} {path}: HTTP {resp.status} {data[:200]!r}")
        return json.loads(data) if data else {}


# ---------------------------------------------------------------- age encryption (Backup)
# unambientd runs as system user unambient under python3 -I: no age binary or plugin is on its path, so it writes the age
# v1 format itself (https://age-encryption.org/v1, C2SP age.md) with python3-cryptography, for three
# recipient types, whose stanzas need only the recipient's public key to write:
#   - mlkem768x25519 (age1pq1..., age-keygen's default since age 1.4): HPKE base mode, KEM
#     MLKEM768-X25519 = X-Wing (draft-ietf-hpke-pq-03, draft-irtf-cfrg-concrete-hybrid-kems-02),
#     HKDF-SHA256, ChaCha20-Poly1305; needs python3-cryptography >= 47 for ML-KEM;
#   - X25519 (age1...);
#   - age-plugin-yubikey's piv-p256 (age1yubikey1...).
# tests/test_broker.py and tests/test_age_interop.py decrypt the output with the age binary.

BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_decode(s: str) -> tuple[str, bytes]:
    s = s.lower()
    hrp, _, data = s.rpartition("1")
    vals = [BECH32.index(c) for c in data]
    chk = 1
    for v in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + vals:
        top, chk = chk >> 25, (chk & 0x1FFFFFF) << 5 ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            chk ^= g if top >> i & 1 else 0
    if not hrp or len(vals) < 6 or chk != 1:
        raise ValueError(f"bad bech32 checksum in {s[:16]}...")
    acc, bits, out = 0, 0, bytearray()
    for v in vals[:-6]:
        acc, bits = acc << 5 | v, bits + 5
        if bits >= 8:
            bits -= 8
            out.append(acc >> bits & 0xFF)
    return hrp, bytes(out)


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode().rstrip("=")


def _hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt, info).derive(ikm)


# HPKE (RFC 9180) suite of the mlkem768x25519 stanza: KEM MLKEM768-X25519, KDF HKDF-SHA256, AEAD ChaCha20Poly1305.
HPKE_SUITE = b"HPKE" + bytes.fromhex("647a") + bytes.fromhex("0001") + bytes.fromhex("0003")
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")  # the 6 bytes \.//^\
MLKEM768_EK, MLKEM768_CT = 1184, 1088


def _xwing_encaps(ek: bytes) -> tuple[bytes, bytes]:
    """X-Wing Encaps(ek) -> (shared secret, enc): ML-KEM-768 and X25519 under the C2PRI combiner."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
    except ImportError as e:
        raise ValueError("age1pq recipients need python3-cryptography >= 47 (ML-KEM)") from e
    ek_pq, ek_t = ek[:MLKEM768_EK], ek[MLKEM768_EK:]
    ss_pq, ct_pq = mlkem.MLKEM768PublicKey.from_public_bytes(ek_pq).encapsulate()
    eph = X25519PrivateKey.generate()
    ct_t = eph.public_key().public_bytes_raw()
    ss_t = eph.exchange(X25519PublicKey.from_public_bytes(ek_t))
    ss = hashlib.sha3_256(ss_pq + ss_t + ct_t + ek_t + XWING_LABEL).digest()
    return ss, ct_pq + ct_t


def _hpke_labeled_extract(salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or b"\0" * 32, b"HPKE-v1" + HPKE_SUITE + label + ikm, "sha256").digest()


def _hpke_labeled_expand(prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    return HKDFExpand(hashes.SHA256(), length, length.to_bytes(2, "big") + b"HPKE-v1" + HPKE_SUITE + label + info).derive(prk)


def _hpke_seal_base(pk: bytes, info: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """RFC 9180 SealBase with the suite above and an empty aad -> (enc, ciphertext)."""
    shared, enc = _xwing_encaps(pk)
    ctx = b"\0" + _hpke_labeled_extract(b"", b"psk_id_hash", b"") + _hpke_labeled_extract(b"", b"info_hash", info)
    secret = _hpke_labeled_extract(shared, b"secret", b"")
    key = _hpke_labeled_expand(secret, b"key", ctx, 32)
    nonce = _hpke_labeled_expand(secret, b"base_nonce", ctx, 12)
    return enc, ChaCha20Poly1305(key).encrypt(nonce, plaintext, None)


def is_post_quantum(recipient: str) -> bool:
    return recipient.lower().startswith("age1pq1")


def _stanza(recipient: str, file_key: bytes) -> tuple[list[str], bytes]:
    """(stanza type and arguments, wrapped file key) for one recipient."""
    hrp, key = _bech32_decode(recipient)
    if hrp == "age1pq" and len(key) == MLKEM768_EK + 32:
        enc, body = _hpke_seal_base(key, b"age-encryption.org/mlkem768x25519", file_key)
        return ["mlkem768x25519", _b64(enc)], body
    if hrp == "age" and len(key) == 32:
        eph = X25519PrivateKey.generate()
        share = eph.public_key().public_bytes_raw()
        wrap = _hkdf(eph.exchange(X25519PublicKey.from_public_bytes(key)), share + key, b"age-encryption.org/v1/X25519")
        return ["X25519", _b64(share)], ChaCha20Poly1305(wrap).encrypt(b"\0" * 12, file_key, None)
    if hrp == "age1yubikey" and len(key) == 33:
        pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key)
        eph_ec = ec.generate_private_key(ec.SECP256R1())
        epk = eph_ec.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
        wrap = _hkdf(eph_ec.exchange(ec.ECDH(), pk), epk + key, b"piv-p256")
        return (["piv-p256", _b64(hashlib.sha256(key).digest()[:4]), _b64(epk)],
                ChaCha20Poly1305(wrap).encrypt(b"\0" * 12, file_key, None))
    raise ValueError(f"unsupported age recipient {recipient[:16]}...")


def age_encrypt(plaintext: bytes, recipients: list[str]) -> bytes:
    if not recipients:
        raise ValueError("no recipient")
    classic = [r for r in recipients if not is_post_quantum(r)]
    if classic and len(classic) < len(recipients):  # C2SP age.md: SHOULD NOT mix; we warn rather than refuse
        print(f"unambient: {len(classic)} of {len(recipients)} age recipients are not post-quantum: through them a future"
              " quantum computer can decrypt this file, whatever the age1pq ones", file=sys.stderr)
    file_key = os.urandom(16)
    header = "age-encryption.org/v1\n"
    for r in recipients:
        args, body = _stanza(r, file_key)
        b = _b64(body)
        header += "-> " + " ".join(args) + "\n" + "".join(b[i:i + 64] + "\n" for i in range(0, len(b), 64))
        if len(b) % 64 == 0:
            header += "\n"
    header += "---"
    mac = hmac.new(_hkdf(file_key, b"", b"header"), header.encode(), "sha256").digest()
    out = bytearray((header + " " + _b64(mac) + "\n").encode())
    nonce = os.urandom(16)
    out += nonce
    aead = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))
    chunks = [plaintext[i:i + 65536] for i in range(0, len(plaintext), 65536)] or [b""]
    for n, chunk in enumerate(chunks):
        last = n == len(chunks) - 1
        out += aead.encrypt(n.to_bytes(11, "big") + (b"\1" if last else b"\0"), chunk, None)
    return bytes(out)


def read_recipients(path: Path) -> list[str]:
    return [ln.strip() for ln in path.read_text().splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


# ---------------------------------------------------------------- manifest -> policy

def policy_name(common_dir: str) -> str:
    return "repo-" + hashlib.sha256(common_dir.encode()).hexdigest()[:16]


def grants(manifest: str) -> list[tuple[str, str, str]]:
    """(service, name, mode) of each [agent.access] entry; InvalidManifest on anything unsafe."""
    try:
        doc = tomllib.loads(manifest)
    except tomllib.TOMLDecodeError as e:
        raise TrustError("InvalidManifest", f"not TOML: {e}") from e
    out = []
    for key, entry in sorted(doc.get("agent", {}).get("access", {}).items()):
        service, name, mode = entry.get("service", ""), entry.get("name", ""), entry.get("mode", "")
        for part in (service, name):
            safe_part(part, f"[agent.access.{key!r}]")
        out.append((service, name, mode))
    return out


NOTES = ("reason", "evidence")  # texts for the reader, which grant nothing


def _tables(doc: dict[str, Any], path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], dict[str, Any]]]:
    """Each table of a manifest, with its own keys only."""
    own = {k: v for k, v in doc.items() if not isinstance(v, dict)}
    if path and (own or not doc):
        yield path, own
    for key, value in doc.items():
        if isinstance(value, dict):
            yield from _tables(value, (*path, key))


def _secret(table: dict[str, Any]) -> str:
    mode = table.get("mode", "")
    return f"{table.get('service')}/{table.get('name')} ({mode if mode == 'value' else f'{mode or 'no mode'}: withheld from the agent'})"


def manifest_changes(old: str, new: str) -> list[str]:
    """What a manifest grants or says that another did not, and the reverse, a line each.

    It compares all keys, known here or not: other tools act on the same approval. Comments and NOTES grant
    nothing, so they are only counted. Values are JSON, in ASCII: no text of the manifest can move the cursor."""
    def text(value: Any) -> str:
        return json.dumps(value, default=str)
    before, after = dict(_tables(tomllib.loads(old))), dict(_tables(tomllib.loads(new)))
    lines, notes = [], 0
    for path in sorted({*before, *after}):
        a, b = before.get(path), after.get(path)
        if a == b:
            continue
        x, y, mark = a or {}, b or {}, "+" if a is None else "-" if b is None else "~"
        head = "[" + ".".join(p if re.fullmatch(r"[A-Za-z0-9_-]+", p) else text(p) for p in path) + "]"
        skip: tuple[str, ...] = NOTES
        if path[:2] == ("agent", "access"):
            skip = (*NOTES, "service", "name", "mode")
            names = [_secret(t).encode("ascii", "backslashreplace").decode() for t in (a, b) if t is not None]
            head = "secret " + " -> ".join(dict.fromkeys(names))
        found = []
        for key in sorted({*x, *y} - set(skip)) if b is not None else []:
            p, q = x.get(key), y.get(key)
            if p == q:
                continue
            name = key if key.isascii() and key.isprintable() else text(key)
            if isinstance(p, list) and isinstance(q, list):
                found += [f"      + {name}: {text(v)}" for v in q if v not in p]
                found += [f"      - {name}: {text(v)}" for v in p if v not in q]
            elif p is None:
                found.append(f"      + {name} = {text(q)}")
            elif q is None:
                found.append(f"      - {name} = {text(p)}")
            else:
                found.append(f"      ~ {name}: {text(p)} -> {text(q)}")
        if mark != "~" or found or " -> " in head:
            lines += [f"  {mark} {head}", *found]
        if mark == "~":
            notes += sum(x.get(k) != y.get(k) for k in NOTES)
    if notes:
        lines.append(f"  ({notes} explanations changed: they grant nothing)")
    return lines


def trust_ttl(manifest: str) -> tuple[str, int]:
    """How long an approval of this manifest lasts, as written and in seconds; InvalidManifest over TRUST_TTL_MAX."""
    def seconds(text: str) -> int:
        return int(text[:-1]) * {"h": 3600, "d": 86400}[text[-1]]
    ttl = tomllib.loads(manifest).get("agent", {}).get("trust_ttl", TRUST_TTL)
    if not isinstance(ttl, str) or not re.fullmatch(r"[1-9][0-9]{0,3}[hd]", ttl) or seconds(ttl) > seconds(TRUST_TTL_MAX):
        raise TrustError("InvalidManifest", f"[agent] trust_ttl {ttl!r}: write hours or days, such as \"12h\" or \"3d\","
                                            f" at most {TRUST_TTL_MAX}")
    return ttl, seconds(ttl)


def home_of(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_dir
    except KeyError:
        return "/nonexistent"


def job_entries(manifest: str, uid: int) -> dict[str, dict[str, Any]]:
    try:
        return _permissions.jobs(manifest, home_of(uid))
    except ValueError as e:
        raise TrustError("InvalidManifest", str(e)) from e


def job_lines(found: dict[str, dict[str, Any]], now: float) -> str:
    """Each job with the end of its approval, which a new approval moves, so they are shown even when nothing else changed."""
    return "".join(f"  job {name}: until {end[:10]}{f', {RED}ANY HOST{RESET}' if '*' in found[name].get('hosts', []) else ''}\n"
                   for name, end in _permissions.ends(found, now).items())


def safe_part(part: str, where: str, error: str = "InvalidManifest") -> None:
    if not part or not SAFE_PART.match(part) or ".." in part:
        raise TrustError(error, f"{where}: unsafe service or name {part!r}")


def check_items(items: Any) -> None:
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_GET:
        raise TrustError("InvalidItem", f"items must be a list of 1 to {MAX_GET}")
    for it in items:
        if not isinstance(it, dict):
            raise TrustError("InvalidItem", "each item needs service and name")
        safe_part(str(it.get("service", "")), "service", "InvalidItem")
        safe_part(str(it.get("name", "")), "name", "InvalidItem")


def kv_path(service: str, name: str) -> str:
    """The item's path under kv/data/ or kv/metadata/, URL-quoted (names may hold spaces or @)."""
    return quote(f"agents/{service}/{name}", safe="/")


def policy_hcl(entries: list[tuple[str, str, str]]) -> str:
    """Read on the items of mode `value` only: the token is the agent's, which must not read the others."""
    lines = [f'path "kv/data/agents/{s}/{n}" {{\n  capabilities = ["read"]\n}}' for s, n, m in entries if m == "value"]
    return "\n".join(lines) + "\n" if lines else "# no secret granted\n"


# ---------------------------------------------------------------- who is asking

def peer_pid(conn: socket.socket) -> tuple[int, int]:
    pid, uid, _gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    return pid, uid


SO_PEERPIDFD = 77  # Linux 6.5; Python's socket module has no name for it yet
RUN_UNIT = re.compile(r"^/system\.slice/(run-[A-Za-z0-9_-]+\.service)(?:/.*)?$")
# A system service other than a run: transient names (run-*) are given by whoever starts them.
SERVICE_NAME = r"(?!run-)[A-Za-z0-9][A-Za-z0-9@._-]*\.service"
SERVICE_UNIT = re.compile(rf"^/system\.slice/(?:system-[^/]+\.slice/)?({SERVICE_NAME})(?:/.*)?$")


def pidfd_pid(pidfd: int, proc: Path = Path("/proc")) -> int:
    """The pid a pidfd refers to, or a value <= 0 once that process has exited (fdinfo Pid: -1 or 0)."""
    for line in (proc / "self" / "fdinfo" / str(pidfd)).read_text().splitlines():
        if line.startswith("Pid:"):
            return int(line.split()[1])
    return -1


def run_unit(cgroup: str, owner_uid: Any = None, cgroot: Path = Path("/sys/fs/cgroup"),
             pattern: re.Pattern[str] = RUN_UNIT) -> str | None:
    """The run unit (`run-<id>.service` in system.slice) of a cgroup v2 path, if its cgroup is root-owned.

    System unit cgroups are created by PID 1 and owned by root, so no user process can join them;
    a same-named cgroup delegated to a user (under user.slice) does not match.
    With pattern=SERVICE_UNIT, the system service instead."""
    m = pattern.match(cgroup)
    if not m:
        return None
    try:
        uid = owner_uid(cgroup) if owner_uid else (cgroot / cgroup.lstrip("/")).stat().st_uid
    except OSError:  # the unit just stopped, or no cgroup file system here
        return None
    return m.group(1) if uid == 0 else None


def peer_identity(conn: socket.socket, proc: Path = Path("/proc"), owner_uid: Any = None) -> dict[str, Any]:
    """The caller's user (SO_PEERCRED), tool (AppArmor label, SO_PEERSEC) and run (SO_PEERPIDFD -> cgroup).

    The pidfd pins the caller's process: its pid is read, then the pid's cgroup, then the pid again;
    if the process exited in between, its pid may have been reused by another process, and the run
    is unknown (None) rather than someone else's."""
    _pid, uid = peer_pid(conn)
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERSEC, 256)
        label = raw.split(b"\0", 1)[0].decode()
    except OSError:
        label = ""
    label = re.sub(r" \((enforce|complain|kill|unconfined|prompt)\)$", "", label)
    unit = service = None
    try:
        pidfd = conn.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD)
    except OSError:
        return {"uid": uid, "label": label, "unit": None, "service": None}
    try:
        pid = pidfd_pid(pidfd, proc)
        if pid > 0:
            try:
                lines = (proc / str(pid) / "cgroup").read_text().splitlines()
            except OSError:
                lines = []
            cgroup = next((x[3:] for x in lines if x.startswith("0::")), "")
            if pidfd_pid(pidfd, proc) == pid:
                unit = run_unit(cgroup, owner_uid)
                service = run_unit(cgroup, owner_uid, pattern=SERVICE_UNIT)
    finally:
        os.close(pidfd)
    return {"uid": uid, "label": label, "unit": unit, "service": service}


def tty_name(tty_nr: int) -> str:
    """The terminal of a /proc/<pid>/stat tty_nr: pts/N, ttyN, or none."""
    major, minor = (tty_nr >> 8) & 0xFFF, (tty_nr & 0xFF) | ((tty_nr >> 12) & 0xFFF00)
    if 136 <= major <= 143:
        return f"pts/{(major - 136) * 256 + minor}"
    if major == 4 and minor < 64:
        return f"tty{minor}"
    return "none" if tty_nr == 0 else f"{major}:{minor}"


def requester(pid: int, proc: Path = Path("/proc")) -> dict[str, Any]:
    """The caller's command line and terminal, and the agent-session ancestors among its parents."""
    def read(p: int, field: str) -> str:
        try:
            return (proc / str(p) / field).read_bytes().decode(errors="replace")
        except OSError:
            return ""

    def stat(p: int) -> list[str]:  # the fields after "(comm)": state, ppid, pgrp, session, tty_nr, ...
        raw = read(p, "stat")
        return raw[raw.rindex(")") + 2:].split() if ")" in raw else []
    fields = stat(pid)
    agents, p, seen = [], pid, set()
    while p > 1 and p not in seen:
        seen.add(p)
        comm = read(p, "comm").strip()
        if comm.startswith(AGENT_ANCESTORS):
            agents.append(f"{comm}[{p}]")
        st = stat(p)
        p = int(st[1]) if len(st) > 1 else 0
    return {"pid": pid, "cmdline": read(pid, "cmdline").replace("\0", " ").strip()[:300],
            "tty": tty_name(int(fields[4])) if len(fields) > 4 else "none", "agent_ancestors": agents}


# ---------------------------------------------------------------- the console

class Console:
    def __init__(self, fin: TextIO, fout: TextIO) -> None:
        self.fin, self.fout = fin, fout

    def show(self, text: str) -> None:
        self.fout.write("\033[2J\033[H" + text)
        self.fout.flush()

    def ask(self, prompt: str, timeout: float) -> str | None:
        """The line typed after the prompt, or None on timeout. Input typed before it is discarded."""
        fd = self.fin.fileno()
        if os.isatty(fd):
            termios.tcflush(fd, termios.TCIFLUSH)
        else:  # tests: drain what is already there
            while select.select([fd], [], [], 0)[0]:
                if not os.read(fd, 4096):
                    break
        self.fout.write(prompt)
        self.fout.flush()
        if not select.select([fd], [], [], timeout)[0]:
            return None
        return self.fin.readline().strip()


def code_words() -> str:
    return " ".join(secrets.choice(WORDS) for _ in range(4))


def who(req: dict[str, Any]) -> str:
    ancestors = req["agent_ancestors"]
    flag = (f"{RED}REQUEST FROM AN AGENT SESSION: {', '.join(ancestors)}{RESET}\n" if ancestors
            else "no agent session among the requester's parents\n")
    return f"requester  pid {req['pid']}, terminal {req['tty']}\n           {req['cmdline']}\n{flag}"


def render_import(req: dict[str, Any], service: str, name: str, length: int, version: int,
                  granted_in: list[str], code: str, readers: list[str] | None = None, reader: str | None = None) -> str:
    stored = f"replaces stored version {version}" if version else "new: nothing stored yet"
    projects = ", ".join(granted_in) or "none (no trusted manifest grants it yet)"
    return (f"{BOLD}unambient: import request{RESET}\n\n"
            f"item       {service}/{name}\nvalue      {length} characters, read from the Secret Service by the requester\n"
            f"store      {stored}\ngranted in {projects}\n"
            + (f"read by    {', '.join(readers)} (system service, already approved)\n" if readers else "")
            + (f"{BOLD}NEW READER {reader}{RESET}: this system service may read the item at any time, without asking\n"
               if reader else "")
            + f"{who(req)}\n"
            f"code: {BOLD}{code}{RESET}  (must match the code in your terminal)\n\n")


def render_restore(req: dict[str, Any], plan: list[tuple[str, str]], code: str) -> str:
    lines = "\n".join(f"  {state:<22} {path}" for path, state in plan)
    todo = sum(1 for _, state in plan if state != "unchanged")
    return (f"{BOLD}unambient: restore request{RESET}\n\n{len(plan)} items from a backup, {todo} to write:\n"
            f"{lines}\n{who(req)}\ncode: {BOLD}{code}{RESET}  (must match the code in your terminal)\n\n")


def render(req: dict[str, Any], common_dir: str, sha: str, code: str, changes: list[str],
           unattended_max: str, ttl: tuple[str, int], since: str | None, jobs: str = "") -> str:
    """`changes` since the approval at `since`, or the whole manifest as changes when that is None."""
    longer = f" (longer than the default {TRUST_TTL})" if ttl[1] > trust_ttl("")[1] else ""
    trust = f"{BOLD}trust {ttl[0]}{longer}{RESET}" if longer else f"trust {ttl[0]}"
    title = ("first trust of this repo; all it asks for:" if since is None
             else f"what changed since you approved it on {since}:")
    return (f"{BOLD}unambient: trust request{RESET}\n\n"
            f"repo       {common_dir}\nmanifest   sha256 {sha[:16]}…\n"
            f"{who(req)}\n"
            f"{trust}, unattended up to {unattended_max}\n\n"
            f"{title}\n" + ("\n".join(changes) or "  NOTHING NEW") + "\n\n"
            + (f"scheduled jobs, if you approve:\n{jobs}\n" if jobs else "") +
            f"code: {BOLD}{code}{RESET}  (must match the code in your terminal)\n\n")


# ---------------------------------------------------------------- the service

class Broker:
    def __init__(self, bao: Bao, console: ConsoleLike, state: Path, timeout: float = ANSWER_TIMEOUT,
                 recipients: Path = Path(BACKUP_RECIPIENTS), recogniser: str | None = None,
                 settle: float = SETTLE) -> None:
        self.settle = settle
        self.bao, self.console, self.state, self.timeout = bao, console, state, timeout
        self.recipients, self.recogniser = recipients, recogniser
        self.readers_path = state / "readers.json"
        self.lock = threading.Lock()  # one request on the console at a time
        self.epoch, self.writes = secrets.token_hex(8), 0  # together: the generation of the items
        self.salt, self.multiplier = secrets.token_bytes(16), secrets.randbits(64) | 1
        self.described: dict[str, Any] = {}  # the last answer of recognise_for_service
        self.describing = threading.Lock()  # seconds of scrypt: once per generation

    @contextmanager
    def console_turn(self, deadline: float) -> Iterator[None]:
        """Hold the console; Timeout when the requests before this one keep it past the deadline."""
        if not self.lock.acquire(timeout=max(0, deadline - time.monotonic())):
            raise TrustError("Timeout", "no answer on the console")
        try:
            yield
        finally:
            self.lock.release()

    def confirm(self, verb: str, deadline: float, whole: str | None = None) -> None:
        """Return on `yes`; called with the console held and the request shown. `a` shows `whole`, if any."""
        question = f"type yes to {verb}, {'a to see all, ' if whole else ''}anything else to refuse: "
        answer = self.console.ask(question, max(0, deadline - time.monotonic()))
        if whole and answer == "a":
            self.console.show(whole)
            return self.confirm(verb, deadline)
        if answer is None:
            self.console.show("")
            time.sleep(self.settle)
            raise TrustError("Timeout", "no answer on the console")
        if answer != "yes":
            self.console.show("refused\n")
            raise TrustError("Refused", "refused on the console")

    def trusted_path(self, common_dir: str) -> Path:
        return self.state / "trusted" / (policy_name(common_dir) + ".toml")

    def approval(self, common_dir: str) -> dict[str, Any]:
        """Who had the stored manifest approved, and when; empty when unknown, as for approvals older than this record."""
        try:
            record = json.loads(self.trusted_path(common_dir).with_suffix(".json").read_text())
            text = self.trusted_path(common_dir).read_bytes()
        except FileNotFoundError:
            return {}
        return record if record["sha256"] == hashlib.sha256(text).hexdigest() else {}  # a crash between the two writes

    def approved(self, common_dir: Any, uid: int) -> dict[str, Any]:
        record = self.approval(common_dir) if isinstance(common_dir, str) else {}
        if record.get("uid") != uid:
            raise TrustError("NotApproved", "this user has no approved manifest for this repository: run `unambient trust` there")
        manifest = self.trusted_path(common_dir).read_bytes().decode()
        if hashlib.sha256(manifest.encode()).hexdigest() != record["sha256"]:
            raise TrustError("NotApproved", "the manifest is being approved again: ask again")
        return {"manifest": manifest, "sha256": record["sha256"],
                "approved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record["approved_at"])),
                "job_ends": _permissions.ends(job_entries(manifest, uid), record["approved_at"])}

    def refresh_policies(self) -> None:
        """Rewrite the policy of each trusted manifest, so that a change of policy_hcl() reaches tokens already out."""
        for p in sorted((self.state / "trusted").glob("*.toml")):
            try:
                self.bao.call("PUT", f"sys/policies/acl/{p.stem}", {"policy": policy_hcl(grants(p.read_text()))})
            except (TrustError, RuntimeError, OSError) as e:
                print(f"unambientd: policy {p.stem} not refreshed: {e}", file=sys.stderr, flush=True)

    def trust(self, common_dir: str, manifest: str, req: dict[str, Any], send_code: Any, uid: int) -> dict[str, Any]:
        if not common_dir.startswith("/") or "\n" in common_dir:
            raise TrustError("InvalidManifest", "common_dir must be an absolute path")
        entries = grants(manifest)
        ttl = trust_ttl(manifest)
        jobs = job_entries(manifest, uid)
        unattended_max = str(tomllib.loads(manifest).get("agent", {}).get("unattended_max", UNATTENDED_MAX_DEFAULT))
        sha = hashlib.sha256(manifest.encode()).hexdigest()
        prev = self.trusted_path(common_dir)
        old, since = "", None
        if prev.exists():
            old, since = prev.read_text(), time.strftime("%Y-%m-%d %H:%M", time.localtime(prev.stat().st_mtime))
        code, deadline = code_words(), time.monotonic() + self.timeout
        send_code(code)
        with self.console_turn(deadline):
            shown = job_lines(jobs, time.time())
            owner = self.approval(common_dir).get("uid", uid)
            if owner != uid:
                shown += f"{RED}OTHER USER: uid {uid} asks, the approval was of uid {owner}{RESET}\n"
            whole = render(req, common_dir, sha, code, manifest_changes("", manifest), unattended_max, ttl, None, shown)
            if since is None:
                self.console.show(whole)
                self.confirm("approve", deadline)
            else:
                self.console.show(render(req, common_dir, sha, code, manifest_changes(old, manifest),
                                         unattended_max, ttl, since, shown))
                self.confirm("approve", deadline, whole.replace("first trust of this repo; all", "all"))
            name = policy_name(common_dir)
            self.bao.call("PUT", f"sys/policies/acl/{name}", {"policy": policy_hcl(entries)})
            tok = self.bao.call("POST", f"auth/token/create/{ROLE}", {
                "policies": [name], "ttl": f"{ttl[1]}s", "display_name": f"trust-{name}",
                "meta": {"common_dir": common_dir, "manifest_sha256": sha, "unattended_max": unattended_max}})
            prev.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            prev.write_bytes(manifest.encode())
            record = prev.with_suffix(".json.part")
            record.write_text(json.dumps({"common_dir": common_dir, "uid": uid, "approved_at": time.time(), "sha256": sha}))
            record.replace(prev.with_suffix(".json"))
            self.console.show(f"approved: {common_dir}\nswitch back with Ctrl+Alt+F7\n")
        return {"token": tok["auth"]["client_token"], "sha256": sha, "policy": name, "ttl": ttl[0]}


    def granted_in(self, service: str, name: str) -> list[str]:
        """Project names of the trusted manifests that grant service/name."""
        out = []
        for p in sorted((self.state / "trusted").glob("*.toml")):
            text = p.read_text()
            try:
                if any((s, n) == (service, name) for s, n, _ in grants(text)):
                    out.append(str(tomllib.loads(text).get("project", {}).get("name", p.stem)))
            except TrustError:
                continue
        return out

    def readers(self) -> dict[str, list[str]]:
        """The system services approved to read each item, by "<service>/<name>"."""
        try:
            return {str(k): [str(u) for u in v] for k, v in json.loads(self.readers_path.read_text()).items()}
        except FileNotFoundError:
            return {}

    def add_reader(self, item: str, reader: str) -> None:
        """Called with the lock held, after the approval."""
        known = self.readers()
        known[item] = sorted({*known.get(item, []), reader})
        part = self.readers_path.with_suffix(".part")
        part.write_text(json.dumps(known, indent=1, sort_keys=True))
        part.replace(self.readers_path)

    def get_for_service(self, unit: str | None, items: Any) -> dict[str, Any]:
        """The items whose approved readers include `unit`; the others come back with value null."""
        if unit is None:
            raise TrustError("NotAService", "only a process of a system service may ask")
        check_items(items)
        known, out = self.readers(), []
        for it in items:
            service, name = str(it["service"]), str(it["name"])
            value = None
            if unit in known.get(f"{service}/{name}", []):
                try:
                    value = self.bao.call("GET", f"kv/data/{kv_path(service, name)}")["data"]["data"].get("value")
                except NotFound:
                    pass
            print(f"unambientd: {service}/{name} {'delivered' if value is not None else 'NOT delivered'} to {unit}",
                  file=sys.stderr, flush=True)
            out.append({"service": service, "name": name, "value": value})
        return {"items": out}

    def write_item(self, path: str, data: dict[str, str]) -> dict[str, Any]:
        """Store a new version. Every write of an item goes through here, so that generation() is right."""
        try:
            return self.bao.call("POST", f"kv/data/{path}", {"data": data})
        finally:  # an error may come after the write
            self.writes += 1

    def generation(self) -> str:
        """Changes with every write: unambientd is the only client that writes items."""
        return f"{self.epoch}-{self.writes}"

    def recognise_for_service(self, unit: str | None, since: Any = None) -> dict[str, Any]:
        """What the configured recogniser needs to find the items in a text: no value, no name."""
        if unit is None:
            raise TrustError("NotAService", "only a process of a system service may ask")
        if self.recogniser is None or unit != self.recogniser:
            raise TrustError("Refused", f"{unit} is not the [recogniser] unit of unambient.toml")
        with self.describing:
            generation = self.generation()  # read first: a write during the loop makes the caller ask again
            if since == generation:
                return {"generation": generation, "items": None}
            if self.described.get("generation") != generation:
                self.described = {"generation": generation, **self.describe_items()}
            return self.described

    def describe_items(self) -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        too_weak: list[str] = []
        for path in self.kv_items():
            versions = self.stored_versions(path)
            if versions and not all(_recognise.parts(v) for v in versions[0]):
                too_weak.append(path.removeprefix("agents/"))
            records = [r for value in dict.fromkeys(v for version in versions for v in version)
                       for r in _recognise.describe(value, self.salt, self.multiplier)]
            if records:
                service, name = path.removeprefix("agents/").split("/", 1)
                items.append({"id": _recognise.item_id(service, name), "records": records})
        # the names are for the operator, who replaces these values: in the journal, not in the answer
        print(f"unambientd: {len(items)} items described to {self.recogniser}, {len(too_weak)} too weak"
              + "".join(f" {name!r}" for name in too_weak), file=sys.stderr, flush=True)
        return {"salt": self.salt.hex(), "multiplier": self.multiplier, "scrypt": _recognise.SCRYPT, "items": items,
                "too_weak": len(too_weak)}

    def stored_versions(self, path: str) -> list[list[str]]:
        """The texts of each version of an item that is neither deleted nor destroyed, the newest first."""
        quoted, out = quote(path, safe="/"), []
        numbers = self.bao.call("GET", f"kv/metadata/{quoted}")["data"]["versions"]
        for number in sorted(map(int, numbers), reverse=True):
            try:
                data = self.bao.call("GET", f"kv/data/{quoted}?version={number}")["data"]["data"]
            except NotFound:  # deleted or destroyed
                continue
            out.append([v for v in (data or {}).values() if isinstance(v, str)])
        return out

    def import_item(self, service: str, name: str, value: Any, req: dict[str, Any], send_code: Any,
                    reader: Any = None) -> dict[str, Any]:
        safe_part(service, "service", "InvalidItem")
        safe_part(name, "name", "InvalidItem")
        if reader is not None and not (isinstance(reader, str) and re.fullmatch(SERVICE_NAME, reader)):
            raise TrustError("InvalidItem", "reader must be the name of a system service, such as mailer.service")
        item = f"{service}/{name}"
        if not isinstance(value, str) or not 0 < len(value) <= 65536:
            raise TrustError("InvalidItem", "the value must be 1 to 65536 characters")
        path = kv_path(service, name)
        try:
            version = int(self.bao.call("GET", f"kv/metadata/{path}")["data"]["current_version"])
        except NotFound:
            version = 0
        code, deadline = code_words(), time.monotonic() + self.timeout
        send_code(code)
        with self.console_turn(deadline):
            readers = self.readers().get(item, [])
            self.console.show(render_import(req, service, name, len(value), version, self.granted_in(service, name),
                                            code, readers, reader if reader not in readers else None))
            self.confirm("import", deadline)
            out = self.write_item(path, {"value": value})
            new = int(out["data"]["version"])
            if reader is not None:
                self.add_reader(item, reader)
            self.console.show(f"imported: {service}/{name} (version {new})\nswitch back with Ctrl+Alt+F7\n")
        return {"version": new}


    def restore(self, items: Any, req: dict[str, Any], send_code: Any) -> dict[str, Any]:
        if not isinstance(items, list) or not items:
            raise TrustError("InvalidItem", "items must be a non-empty list")
        todo: list[tuple[str, dict[str, str]]] = []
        plan: list[tuple[str, str]] = []
        for it in items:
            service, name, data = (it.get("service"), it.get("name"), it.get("data")) if isinstance(it, dict) else (None,) * 3
            if not isinstance(service, str) or not isinstance(name, str):
                raise TrustError("InvalidItem", "each item needs service and name")
            safe_part(service, "service", "InvalidItem")
            safe_part(name, "name", "InvalidItem")
            if (not isinstance(data, dict) or not data or not all(isinstance(k, str) and isinstance(v, str) and len(v) <= 65536
                                                                  for k, v in data.items())):
                raise TrustError("InvalidItem", f"{service}/{name}: data must map names to strings of at most 65536 characters")
            path = kv_path(service, name)
            try:
                current = self.bao.call("GET", f"kv/data/{path}")["data"]
                state = ("unchanged" if current["data"] == data
                         else f"replaces version {current['metadata']['version']}")
            except NotFound:
                state = "new"
            plan.append((f"{service}/{name}", state))
            if state != "unchanged":
                todo.append((path, data))
        code, deadline = code_words(), time.monotonic() + self.timeout
        send_code(code)
        with self.console_turn(deadline):
            self.console.show(render_restore(req, plan, code))
            self.confirm("restore", deadline)
            for path, data in todo:
                self.write_item(path, data)
            self.console.show(f"restored: {len(todo)} written, {len(plan) - len(todo)} unchanged\n"
                              "switch back with Ctrl+Alt+F7\n")
        return {"written": len(todo), "unchanged": len(plan) - len(todo)}

    def kv_items(self, prefix: str = "agents/") -> list[str]:
        """Every item path under kv/metadata/<prefix>, depth first, unquoted."""
        try:
            keys = self.bao.call("GET", f"kv/metadata/{quote(prefix, safe='/')}?list=true")["data"]["keys"]
        except NotFound:
            return []
        out: list[str] = []
        for k in sorted(keys):
            out += self.kv_items(prefix + k) if k.endswith("/") else [prefix + k]
        return out

    def get(self, token: Any, items: Any) -> dict[str, Any]:
        """The items a trust token grants, read with that token: the broker adds no authority of its own.

        An item the token does not grant, or that OpenBao does not hold, comes back with value null."""
        if not isinstance(token, str) or not token:
            raise TrustError("InvalidToken", "a trust token is required")
        check_items(items)
        caller = Bao(self.bao.addr, token)
        try:
            me = caller.call("GET", "auth/token/lookup-self")
        except (RuntimeError, NotFound) as e:
            raise TrustError("InvalidToken", f"OpenBao refused the token (expired or revoked?): {e}") from e
        out = []
        for it in items:
            service, name = str(it["service"]), str(it["name"])
            try:
                data = caller.call("GET", f"kv/data/{kv_path(service, name)}")["data"]["data"]
                value = data.get("value") if isinstance(data, dict) else None
            except (NotFound, RuntimeError):  # not granted (403) or not stored (404)
                value = None
            out.append({"service": service, "name": name, "value": value})
        return {"ttl": int(me.get("data", {}).get("ttl", 0)), "items": out}

    def revoke(self, token: Any) -> dict[str, Any]:
        if not isinstance(token, str) or not token:
            raise TrustError("InvalidToken", "a trust token is required")
        try:
            Bao(self.bao.addr, token).call("POST", "auth/token/revoke-self", {})
        except (RuntimeError, NotFound) as e:
            raise TrustError("InvalidToken", f"OpenBao refused the token: {e}") from e
        return {"revoked": True}

    def backup(self) -> dict[str, Any]:
        try:
            recipients = read_recipients(self.recipients)
        except OSError as e:
            raise TrustError("NoRecipients", f"cannot read {self.recipients}: {e.strerror}") from e
        if not recipients:
            raise TrustError("NoRecipients", f"no recipient in {self.recipients}")
        items = []
        for path in self.kv_items():
            d = self.bao.call("GET", f"kv/data/{quote(path, safe='/')}")["data"]
            service, name = path.removeprefix("agents/").split("/", 1)
            items.append({"path": path, "service": service, "name": name, "data": d["data"],
                          "version": d["metadata"]["version"], "created_time": d["metadata"]["created_time"]})
        doc = json.dumps({"format": BACKUP_FORMAT, "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                          "items": items}).encode()
        ct, n = age_encrypt(doc, recipients), len(items)
        del doc, items
        return {"backup": base64.b64encode(ct).decode(), "items": n, "recipients": recipients}


def handle(conn: socket.socket, td: Broker) -> None:
    """One Varlink connection: NUL-terminated JSON messages."""
    buf = b""
    with conn:
        while True:
            while b"\0" not in buf:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
            raw, buf = buf.split(b"\0", 1)
            msg = json.loads(raw)
            method, params = msg.get("method", ""), msg.get("parameters", {})

            def reply(obj: dict[str, Any]) -> None:
                conn.sendall(json.dumps(obj).encode() + b"\0")
            if method == "org.varlink.service.GetInfo":
                reply({"parameters": {"vendor": "unambient", "product": "unambientd", "version": "1",
                                      "url": "", "interfaces": ["org.varlink.service", IFACE]}})
            elif method == f"{IFACE}.WhoAmI":
                reply({"parameters": peer_identity(conn)})
            elif method == f"{IFACE}.Approved":
                try:
                    reply({"parameters": td.approved(params.get("common_dir"), peer_pid(conn)[1])})
                except TrustError as e:
                    reply({"error": f"{IFACE}.{e.name}", "parameters": {"message": str(e)}})
            elif method in (f"{IFACE}.Get", f"{IFACE}.Revoke"):
                try:
                    reply({"parameters": td.get(params.get("token"), params.get("items")) if method.endswith(".Get")
                           else td.revoke(params.get("token"))})
                except TrustError as e:
                    reply({"error": f"{IFACE}.{e.name}", "parameters": {"message": str(e)}})
            elif method == f"{IFACE}.GetForService":
                try:
                    reply({"parameters": td.get_for_service(peer_identity(conn)["service"], params.get("items"))})
                except TrustError as e:
                    reply({"error": f"{IFACE}.{e.name}", "parameters": {"message": str(e)}})
            elif method == f"{IFACE}.RecogniseForService":
                try:
                    reply({"parameters": td.recognise_for_service(peer_identity(conn)["service"], params.get("since"))})
                except TrustError as e:
                    reply({"error": f"{IFACE}.{e.name}", "parameters": {"message": str(e)}})
            elif method == f"{IFACE}.Backup":
                try:
                    reply({"parameters": td.backup()})
                except TrustError as e:
                    reply({"error": f"{IFACE}.{e.name}", "parameters": {"message": str(e)}})
            elif method in (f"{IFACE}.Trust", f"{IFACE}.Import", f"{IFACE}.Restore"):
                pid, uid = peer_pid(conn)

                def send_code(code: str, more: bool = bool(msg.get("more"))) -> None:
                    if more:
                        reply({"parameters": {"code": code}, "continues": True})
                try:
                    if method == f"{IFACE}.Trust":
                        out = td.trust(params.get("common_dir", ""), params.get("manifest", ""), requester(pid),
                                       send_code, uid)
                    elif method == f"{IFACE}.Restore":
                        out = td.restore(params.get("items"), requester(pid), send_code)
                    else:
                        out = td.import_item(params.get("service", ""), params.get("name", ""),
                                             params.get("value"), requester(pid), send_code, params.get("reader"))
                    reply({"parameters": out})
                except TrustError as e:
                    reply({"error": f"{IFACE}.{e.name}", "parameters": {"message": str(e)}})
            else:
                reply({"error": "org.varlink.service.MethodNotFound", "parameters": {"method": method}})


def serve(td: Broker, sock_path: str, renew_every: float = 3600) -> None:
    # Bound and listening under a temporary name, then renamed: a client never finds a socket that
    # refuses connections.
    tmp = f"{sock_path}.{os.getpid()}"
    if os.path.exists(tmp):
        os.unlink(tmp)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(tmp)
    os.chmod(tmp, 0o666)  # anyone may ask; only the console approves
    srv.listen(8)
    os.replace(tmp, sock_path)

    def renew() -> None:
        while True:
            time.sleep(renew_every)
            try:
                td.bao.call("POST", "auth/token/renew-self", {})
            except Exception as e:  # noqa: BLE001 - keep serving; the journal shows it
                print(f"unambientd: token renewal failed: {e}", file=sys.stderr)
    threading.Thread(target=renew, daemon=True).start()
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn, td), daemon=True).start()


# ---------------------------------------------------------------- bootstrap (run once by the install script)

BROKER_POLICY = """path "sys/policies/acl/repo-*" {
  capabilities = ["create", "update", "read"]
}
path "auth/token/create/agent-trust" {
  capabilities = ["update"]
}
path "kv/data/agents/*" {
  capabilities = ["create", "update", "read"]
}
path "kv/metadata/agents/*" {
  capabilities = ["read", "list"]
}
path "sys/policies/acl/unambientd" {
  capabilities = ["read", "update"]
}
path "auth/token/roles/agent-trust" {
  capabilities = ["read", "update"]
}
"""
# The broker rewrites its own policy and role at start, so an upgrade needs no root token. That adds
# no power: it can already write any repo-* policy and mint a token for it.


def write_policy(root: Bao) -> None:
    """Policy unambientd and role agent-trust; idempotent, so every install runs it."""
    root.call("PUT", "sys/policies/acl/unambientd", {"policy": BROKER_POLICY})
    root.call("POST", f"auth/token/roles/{ROLE}", {
        "allowed_policies_glob": ["repo-*"], "disallowed_policies": ["root", "unambientd"], "orphan": True,
        "renewable": False, "token_explicit_max_ttl": TRUST_TTL_MAX, "token_type": "service"})


def bootstrap(root: Bao) -> str:
    write_policy(root)
    tok = root.call("POST", "auth/token/create-orphan", {"policies": ["unambientd"], "period": "768h",  # 32 days: survives a laptop that is off; unambientd renews hourly
                                                         "display_name": "unambientd"})
    return str(tok["auth"]["client_token"])


def read_recogniser(path: Path) -> str | None:
    """The unit that may ask RecogniseForService, from unambient.toml; None, so nobody, when it is not valid."""
    try:
        unit = tomllib.loads(path.read_text()).get("recogniser", {}).get("unit")
        if unit is None:
            return None
        if isinstance(unit, str) and re.fullmatch(SERVICE_NAME, unit):
            return unit
        problem = "unit is not the name of a system service, such as filter.service"
    except FileNotFoundError:
        return None
    except (OSError, ValueError, AttributeError) as e:
        problem = str(e)
    print(f"unambientd: no recogniser: {path}: {problem}", file=sys.stderr, flush=True)
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="unambientd", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["serve", "policy", "bootstrap"])
    ap.add_argument("--console", help="serve: a terminal device instead of stdin/stdout")
    ap.add_argument("--approve-socket", help="serve: ask on hardware-sudo's trusted screen (a touch approves), not a terminal")
    args = ap.parse_args(argv)
    addr = os.environ.get("BAO_ADDR", "unix:///run/openbao/openbao.sock")
    if args.command == "policy":
        write_policy(Bao(addr, os.environ["BAO_TOKEN"]))
        return 0
    if args.command == "bootstrap":
        sys.stdout.write(bootstrap(Bao(addr, os.environ["BAO_TOKEN"])))
        return 0
    token = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "unambient.bao-token").read_text().strip()
    try:
        write_policy(Bao(addr, token))
    except RuntimeError as e:  # a policy from before the broker could rewrite it: the next install does
        print(f"unambientd: could not update its own policy: {e}", file=sys.stderr)
    console: ConsoleLike
    if args.approve_socket:
        console = TrustedScreenConsole(args.approve_socket)
    elif args.console:
        fin: TextIO = open(args.console, encoding="utf-8")  # noqa: SIM115 - lives as long as the daemon
        fout: TextIO = open(args.console, "w", encoding="utf-8")  # noqa: SIM115
        console = Console(fin, fout)
    else:
        console = Console(sys.stdin, sys.stdout)
    td = Broker(Bao(addr, token), console, Path(os.environ.get("STATE_DIRECTORY", "/var/lib/unambient")),
                recipients=Path(os.environ.get("UNAMBIENT_BACKUP_RECIPIENTS", BACKUP_RECIPIENTS)),
                recogniser=read_recogniser(Path(os.environ.get("UNAMBIENT_CONFIG", "/etc/unambient/unambient.toml"))))
    td.refresh_policies()
    serve(td, os.environ.get("UNAMBIENT_SOCKET", "/run/unambient/trust.sock"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
