# unambient

Secrets for a Linux workstation where AI coding agents, package installers and scheduled jobs all run as the operator's uid, without ambient authority: no process finds a secret at rest, and each run gets, from a broker that identifies it through the kernel, only the items its repo's approved manifest grants.

- [design.md](design.md): the design.
- [prior-art-package-managers.md](prior-art-package-managers.md): how package ecosystems address the same problem.

## What the code does

- `unambientd`, the broker (system user `unambient`, a virtual console as its trusted input, Varlink on `/run/unambient/trust.sock`):
  - `Trust`: shows a repo's `secretspec.toml`, its diff and a four-word code on the console; on `yes`, writes the repo's OpenBao policy.
  - `Import`, `Backup`, `Restore`: write an item after console approval, export every item age-encrypted to fixed recipients (X25519 and `age-plugin-yubikey` P-256, implemented without the age binary), write back a decrypted backup after one approval.
  - `Get`, `Revoke`: read the items a trust token grants, or revoke it, with the caller's own token, so OpenBao's socket can stay closed to every user but `unambient`.
  - `WhoAmI`: the caller's workload identity read from the kernel: uid (`SO_PEERCRED`), AppArmor label (`SO_PEERSEC`), run unit (`SO_PEERPIDFD` and the cgroup of a root-owned `run-*.service`).
- `unambient`, the operator's CLI: `trust`, `import`, `backup`, `restore`, `whoami`.
- `unambient-bootstrap` (root, run once by systemd units in `systemd/`): `seal-key` seals OpenBao's static seal key to the TPM before OpenBao starts; `init` initialises OpenBao, enables KV v2, mints and seals the broker's token, writes the recovery key age-encrypted and revokes the root token. Settings: `/etc/unambient/unambient.toml` (`unambient.toml.example`).

Not yet: the runner (`StartRun`), `Get` for runs, the `keyring` backend, the Debian package and the NixOS module (which will install `systemd/`). Until runs exist, `Trust` returns a token that the CLI stores in the caller's session keyring, and `Get` takes that token; `design.md` replaces it with the run's kernel identity.

## Install (until the Debian package and the NixOS module exist)

As root, on a host running OpenBao whose root token is the systemd credential `/etc/credstore.encrypted/openbao.root-token`, from a pinned commit read as the checkout's owner:

```
bash -c "$(runuser -u OP -- git -C CHECKOUT show SHA:deploy/install.sh)" install \
  --checkout CHECKOUT --commit SHA --operator OP --recipients-git DIR REV:PATH
```

Then, as the operator: `bash tests/live/test_install.sh`.

## Development

```
uv venv && uv pip install -e '.[dev]'
.venv/bin/python -m pytest      # the broker tests start an OpenBao dev server: needs `bao` and `age` on PATH
.venv/bin/ruff check . && .venv/bin/mypy unambient
```

License: MIT.
