"""unambient: the operator's side of the broker, unambientd.

    unambient trust [REPO]           ask unambientd to trust REPO's agent-permissions.toml (default: the current repo)
    unambient approved [REPO]        print the approved text, its date and the end of each job's approval, as JSON
    unambient import SERVICE NAME    copy the Secret Service item (service=SERVICE, username=NAME) into OpenBao, to migrate it
              [--for UNIT] [--stdin]  let the system service UNIT read it; take the value from stdin
    unambient backup -o FILE [--json]  write every OpenBao item (kv/agents), age-encrypted, to FILE
    unambient restore -              write back the items of a decrypted backup read on stdin
    unambient whoami                 print how unambientd identifies this process (uid, AppArmor label, run unit)

Run it in your own terminal, not in an agent session. It sends the manifest to unambientd, prints the
4-word code and tells you to press Ctrl+Alt+F12, where you read the request and type `yes`. The trust
token it gets back goes into your session keyring (`_ses`), possessor-only (0x3f000000), as
`trust:<git common dir>:<manifest sha256>`, never into the user keyring and never on screen.

It refuses when the session keyring is a named one (any process of the uid could link it), and
when the manifest changed on disk while you were approving (ManifestChanged): the token is then
revoked, not stored.

`unambient approved` prints what was approved last, whatever the file says now. The tools that apply [agent.job] and
[agent.network] read it, so an edit counts for nothing before `unambient trust`. Exit code 1 when nothing was approved.

`unambient import` reads the item with secret-tool (its value never in argv or on screen) and sends it
to unambientd, which asks on Ctrl+Alt+F12 and writes it to kv/data/agents/<SERVICE>/<NAME>. Agent sessions
whose approved manifest grants that item then get it in their session keyring. With --for mailer.service, the
same approval lets that system service read the item from unambientd at any time, with no token and no copy of its
own. With --stdin the value comes from a pipe instead of the Secret Service; one final newline is dropped.

`unambient backup` asks unambientd, which needs no approval for it: unambientd encrypts to the recipients
installed with it (/etc/unambient/backup-recipients.txt), never to one the caller names, so the file is
useless without one of their identities. FILE is written 0600 through FILE.part, then renamed; it
is a JSON document (format unambient-backup/1: items with path, service, name, data, version), read
with `age -d -i IDENTITY FILE`. Silent on success; --json prints items, recipients and the file.

`unambient restore -` reads a decrypted backup on stdin, never from a file argument, so the plaintext
only passes through a pipe: `age -d -i IDENTITY items.json.age | unambient restore -`. unambientd lists
each item on Ctrl+Alt+F12 as new, replacing a version, or unchanged; on `yes` it writes the new and
changed ones. Prints how many were written and how many were unchanged.

Exit codes: 0 done, 1 error, 2 refused or timed out, 3 ManifestChanged.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

SOCK = os.environ.get("UNAMBIENT_SOCKET", "/run/unambient/trust.sock")
IFACE = "org.unambient.Trust"
BACKUP_FORMATS_READ = ("unambient-backup/1", "secretd-backup/1")  # secretd-backup/1: the prototype's name, same layout
USER_LINK = 0x00100000  # KEY_USR_LINK
MANIFESTS = ("agent-permissions.toml", "secretspec.toml")  # the second is its former name, still read


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def repo_paths(repo: Path) -> tuple[str, Path]:
    """(absolute git common dir, the manifest path at the top of the work tree)."""
    top = Path(git(repo, "rev-parse", "--show-toplevel"))
    common = Path(git(repo, "rev-parse", "--git-common-dir"))
    return str((top / common).resolve() if not common.is_absolute() else common.resolve()), find_manifest(top)


def find_manifest(top: Path) -> Path:
    """The repo's manifest, under its name or its former one; the path of the new name when there is none."""
    new, old = (top / name for name in MANIFESTS)
    if new.exists() and old.exists() and not new.samefile(old):
        raise SystemExit(f"unambient: {top} has both {new.name} and {old.name}: keep only {new.name}")
    return old if old.exists() and not new.exists() else new


def session_rdescribe() -> str:
    """keyctl rdescribe @s: the session keyring's type;uid;gid;perm;description."""
    return subprocess.run(["keyctl", "rdescribe", "@s"], check=True, capture_output=True, text=True).stdout


def session_keyring_is_named(rdescribe: str) -> bool:
    """keyctl rdescribe @s -> True when the user may link it (a named session keyring)."""
    perm = int(rdescribe.split(";")[3], 16)
    return bool(perm & USER_LINK)


def varlink_trust(common_dir: str, manifest: str, on_code: Any, sock_path: str = SOCK) -> dict[str, Any]:
    return varlink_call("Trust", {"common_dir": common_dir, "manifest": manifest}, on_code, sock_path)


def varlink_call(method: str, params: dict[str, Any], on_code: Any, sock_path: str = SOCK) -> dict[str, Any]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sock_path)
    except PermissionError:
        raise SystemExit(f"unambient: this process may not connect to {sock_path}:"
                         " run it in your own terminal, not in an agent session") from None
    except OSError as e:
        raise SystemExit(f"unambient: cannot reach {sock_path} ({e.strerror}): is unambientd running?") from None
    s.sendall(json.dumps({"method": f"{IFACE}.{method}", "more": True, "parameters": params}).encode() + b"\0")
    buf = b""
    with s:
        while True:
            while b"\0" not in buf:
                chunk = s.recv(65536)
                if not chunk:
                    raise ConnectionError("unambientd closed the connection")
                buf += chunk
            raw, buf = buf.split(b"\0", 1)
            msg = json.loads(raw)
            if msg.get("continues"):
                on_code(msg["parameters"]["code"])
                continue
            return msg


def revoke_self(token: str, sock_path: str | None = None) -> None:
    """Have unambientd revoke a trust token with the token itself (OpenBao's socket is closed to this user)."""
    varlink_call("Revoke", {"token": token}, lambda code: None, sock_path or SOCK)


def store(description: str, token: str) -> str:
    """Add the token to the session keyring, possessor-only; the value goes on stdin, never in argv."""
    key = subprocess.run(["keyctl", "padd", "user", description, "@s"], input=token, check=True,
                         capture_output=True, text=True).stdout.strip()
    subprocess.run(["keyctl", "setperm", key, "0x3f000000"], check=True)
    return key


def announce(code: str) -> None:
    print(f"Press Ctrl+Alt+F12 to approve, code: {code}", flush=True)
    notify = os.environ.get("UNAMBIENT_NOTIFY")  # optional: a command run with a title and --body
    if notify and shutil.which(notify):
        subprocess.Popen([notify, "unambient: approve on Ctrl+Alt+F12", "--body", f"code: {code}"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def trust(repo: Path) -> int:
    common_dir, manifest_path = repo_paths(repo)
    if not manifest_path.exists():
        print(f"unambient: no {manifest_path}", file=sys.stderr)
        return 1
    if session_keyring_is_named(session_rdescribe()):
        print("unambient: this session keyring is a named one, which any process of your uid can link;"
              " run from a login terminal (anonymous _ses)", file=sys.stderr)
        return 1
    manifest = manifest_path.read_text()
    msg = varlink_trust(common_dir, manifest, announce)
    if "error" in msg:
        print(f"unambient: {msg['error'].rsplit('.', 1)[-1]}: {msg['parameters'].get('message', '')}", file=sys.stderr)
        return 2 if msg["error"].endswith((".Refused", ".Timeout")) else 1
    out = msg["parameters"]
    if hashlib.sha256(manifest_path.read_bytes()).hexdigest() != out["sha256"]:
        revoke_self(out["token"])
        print("unambient: ManifestChanged: the manifest changed on disk during the approval; token revoked",
              file=sys.stderr)
        return 3
    key = store(f"trust:{common_dir}:{out['sha256']}", out["token"])
    print(f"trusted {common_dir} for {out['ttl']} (policy {out['policy']}, key {key} in your session keyring)")
    return 0


def approved(repo: Path) -> int:
    msg = varlink_call("Approved", {"common_dir": repo_paths(repo)[0]}, lambda code: None)
    if "error" in msg:
        print(f"unambient: {msg['error'].rsplit('.', 1)[-1]}: {msg['parameters'].get('message', '')}", file=sys.stderr)
        return 1
    print(json.dumps(msg["parameters"]))
    return 0


def secret_service_value(service: str, name: str) -> str | None:
    """The Secret Service item's value, through secret-tool's stdout; None when there is no such item."""
    r = subprocess.run(["secret-tool", "lookup", "service", service, "username", name],
                       capture_output=True, text=True, check=False)
    return r.stdout if r.returncode == 0 and r.stdout else None


def import_item(service: str, name: str, reader: str | None = None, stream: Any = None) -> int:
    value = secret_service_value(service, name) if stream is None else stream.read().removesuffix("\n")
    if stream is not None and not value:
        print("unambient: no value on stdin", file=sys.stderr)
        return 1
    if value is None:
        print(f"unambient: no Secret Service item with service={service!r} username={name!r}", file=sys.stderr)
        return 1
    params = {"service": service, "name": name, "value": value} | ({"reader": reader} if reader else {})
    msg = varlink_call("Import", params, announce)
    del value, params
    if "error" in msg:
        print(f"unambient: {msg['error'].rsplit('.', 1)[-1]}: {msg['parameters'].get('message', '')}", file=sys.stderr)
        return 2 if msg["error"].endswith((".Refused", ".Timeout")) else 1
    print(f"imported {service}/{name} into OpenBao (version {msg['parameters']['version']})"
          + (f", readable by {reader}" if reader else ""))
    return 0


def backup(out: Path, as_json: bool, sock_path: str | None = None) -> int:
    msg = varlink_call("Backup", {}, lambda code: None, sock_path or SOCK)
    if "error" in msg:
        print(f"unambient: {msg['error'].rsplit('.', 1)[-1]}: {msg['parameters'].get('message', '')}", file=sys.stderr)
        return 1
    p = msg["parameters"]
    data = base64.b64decode(p["backup"])
    if not data.startswith(b"age-encryption.org/v1\n"):
        print("unambient: unambientd's backup is not an age file", file=sys.stderr)
        return 1
    part = out.with_name(out.name + ".part")
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    part.replace(out)
    if as_json:
        print(json.dumps({"file": str(out), "items": p["items"], "recipients": p["recipients"]}))
    return 0


def restore(stream: Any, sock_path: str | None = None) -> int:
    try:
        doc = json.load(stream)
    except ValueError as e:
        print(f"unambient: stdin is not a decrypted backup (JSON): {e}", file=sys.stderr)
        return 1
    if not isinstance(doc, dict) or doc.get("format") not in BACKUP_FORMATS_READ:
        print(f"unambient: stdin is not a {BACKUP_FORMATS_READ[0]} document", file=sys.stderr)
        return 1
    items = [{"service": i.get("service"), "name": i.get("name"), "data": i.get("data")} for i in doc.get("items", [])]
    msg = varlink_call("Restore", {"items": items}, announce, sock_path or SOCK)
    del doc, items
    if "error" in msg:
        print(f"unambient: {msg['error'].rsplit('.', 1)[-1]}: {msg['parameters'].get('message', '')}", file=sys.stderr)
        return 2 if msg["error"].endswith((".Refused", ".Timeout")) else 1
    p = msg["parameters"]
    print(f"restored: {p['written']} written, {p['unchanged']} unchanged")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="unambient", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("trust", help="trust a repo's agent-permissions.toml (approve on Ctrl+Alt+F12)")
    t.add_argument("repo", nargs="?", type=Path, default=Path.cwd())
    p = sub.add_parser("approved", help="print a repo's approved agent-permissions.toml, with dates (JSON)")
    p.add_argument("repo", nargs="?", type=Path, default=Path.cwd())
    i = sub.add_parser("import", help="copy a Secret Service item into OpenBao (approve on Ctrl+Alt+F12)")
    i.add_argument("service")
    i.add_argument("name")
    i.add_argument("--for", dest="reader", metavar="UNIT", help="let this system service read it, e.g. mailer.service")
    i.add_argument("--stdin", action="store_true", help="read the value from stdin (a pipe), not the Secret Service")
    b = sub.add_parser("backup", help="write every OpenBao item, age-encrypted by unambientd, to a file")
    b.add_argument("-o", "--output", type=Path, required=True)
    b.add_argument("--json", action="store_true", help="print items, recipients and the file as JSON")
    r = sub.add_parser("restore", help="write back a decrypted backup read on stdin (approve on Ctrl+Alt+F12)")
    r.add_argument("source", choices=["-"], help="- (stdin): pipe it from age -d, never a plaintext file")
    sub.add_parser("whoami", help="print how unambientd identifies this process: uid, AppArmor label, run unit (JSON)")
    args = ap.parse_args(argv)
    if args.cmd == "whoami":
        msg = varlink_call("WhoAmI", {}, lambda _c: None)
        print(json.dumps(msg.get("parameters", msg)))
        return 0 if "parameters" in msg else 1
    if args.cmd == "approved":
        return approved(args.repo)
    if args.cmd == "restore":
        return restore(sys.stdin)
    if args.cmd == "backup":
        return backup(args.output, args.json)
    if args.cmd == "import":
        if not args.stdin and shutil.which("secret-tool") is None:
            print("unambient: secret-tool (libsecret-tools) is required", file=sys.stderr)
            return 1
        return import_item(args.service, args.name, args.reader, sys.stdin if args.stdin else None)
    if shutil.which("keyctl") is None:
        print("unambient: keyctl (keyutils) is required", file=sys.stderr)
        return 1
    return trust(args.repo)


if __name__ == "__main__":
    sys.exit(main())
