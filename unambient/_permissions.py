"""The entries of agent-permissions.toml that grant no secret: what a scheduled job may use, and the hosts of a session.

unambientd checks them before the console shows them, and gives the approved text back (method Approved). It enforces nothing:
the tool that starts the job or the session does, and it must check again what only it can see, such as symbolic links.

    [agent.job."prices"]              the job's name in the scheduler
    run = "secure"                    in the sandbox; the only value
    hosts = ["example.org", "*.example.net"]   besides the sandbox's own list; ["*"]: any
    read = ["~/prices.json"]          files and directories, besides what the sandbox gives
    write = []
    tools = []                        names of helpers outside the sandbox that this job may ask
    valid = "180d"                    the approval of the job ends this long after the date of the approval; at most 365d

    [agent.network]
    hosts = ["example.org"]           for every session of the repository

`reason` and `evidence` are texts for the reader."""
from __future__ import annotations

import re
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath
from typing import Any

VALID, VALID_MAX = "180d", 365
NOTES = ("reason", "evidence")
HOST = re.compile(r"(?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,99}")
# In the home: keys and passwords, and what runs outside the sandbox. No entry gives one of them, a directory above or a file below
PROTECTED = (".ssh", ".gnupg", ".password-store", ".local/share/keyrings", ".local/share/kwalletd", "private", "secrets", ".config/systemd/user",
             "bin", ".local/bin", ".local/lib", ".local/share/uv/tools", ".local/share/uv/python", ".bashrc", ".profile", ".bash_profile", ".zshrc")


def _list(table: dict[str, Any], key: str, where: str) -> list[str]:
    value = table.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"{where} {key}: write a list of texts")
    return value


def _keys(table: Any, known: tuple[str, ...], where: str) -> None:
    if not isinstance(table, dict):
        raise ValueError(f"{where} must be a table")  # noqa: TRY004 - one error for all that is wrong
    if unknown := sorted(set(table) - {*known, *NOTES}):
        raise ValueError(f"{where}: unknown key {unknown[0]!r}")


def _hosts(table: dict[str, Any], where: str) -> None:
    hosts = _list(table, "hosts", where)
    for host in hosts:
        if host != "*" and not HOST.fullmatch(host):
            raise ValueError(f"{where} hosts: {host!r} is not a host name in small letters, such as \"example.org\" or \"*.example.org\"")
    if "*" in hosts and len(hosts) > 1:
        raise ValueError(f"{where} hosts: \"*\" is any host, so it stands alone")


def _path(path: str, home: str, where: str) -> None:
    if not path.isprintable() or re.search(r"[*?\[\]]", path) or not path.startswith(("/", "~/")):
        raise ValueError(f"{where}: {path!r} must start with / or ~/, without a pattern")
    if any(part in ("", ".", "..") for part in path.split("/")[1:]):
        raise ValueError(f"{where}: {path!r} must be written without //, . or .., and without a final /")
    full = PurePosixPath(home + path[1:] if path.startswith("~/") else path)
    for name in PROTECTED:
        closed = PurePosixPath(home) / name
        if full.is_relative_to(closed) or closed.is_relative_to(full):
            raise ValueError(f"{where}: {path!r} would give ~/{name}, which no entry may")


def jobs(manifest: str, home: str) -> dict[str, dict[str, Any]]:
    """The [agent.job] entries by name, `valid` always set. ValueError on any entry, [agent.network] included, that is not safe to approve."""
    agent = tomllib.loads(manifest).get("agent", {})
    _keys(network := agent.get("network", {}), ("hosts",), "[agent.network]")
    _hosts(network, "[agent.network]")
    found = agent.get("job", {})
    if not isinstance(found, dict):
        raise ValueError("[agent.job] must be a table")  # noqa: TRY004
    out = {}
    for name, job in sorted(found.items()):
        where = f"[agent.job.{name!r}]"
        if not NAME.fullmatch(name):
            raise ValueError(f"{where}: not the name of a job")
        _keys(job, ("run", "hosts", "read", "write", "tools", "valid"), where)
        if job.get("run") != "secure":
            raise ValueError(f"{where} run: write \"secure\"")
        _hosts(job, where)
        for key in ("read", "write"):
            for path in _list(job, key, where):
                _path(path, home, f"{where} {key}")
        if bad := [t for t in _list(job, "tools", where) if not NAME.fullmatch(t)]:
            raise ValueError(f"{where} tools: {bad[0]!r} is not a name")
        valid = job.get("valid", VALID)
        if not isinstance(valid, str) or not re.fullmatch(r"[1-9][0-9]{0,2}d", valid) or int(valid[:-1]) > VALID_MAX:
            raise ValueError(f"{where} valid: write days, such as \"{VALID}\", at most {VALID_MAX}d")
        out[name] = {**job, "valid": valid}
    return out


def ends(found: dict[str, dict[str, Any]], approved_at: float) -> dict[str, str]:
    """When the approval of each job ends, in UTC."""
    start = datetime.fromtimestamp(approved_at, UTC)
    return {name: (start + timedelta(days=int(job["valid"][:-1]))).strftime("%Y-%m-%dT%H:%M:%SZ") for name, job in found.items()}
