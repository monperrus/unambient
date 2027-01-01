# unambient

Secrets for a Linux workstation where AI coding agents, package installers and scheduled jobs all run as the operator's uid, without ambient authority: no process finds a secret at rest, and each run gets, from a broker that identifies it through the kernel, only the items its repo's approved manifest grants.

- [design.md](design.md): the design.
- [prior-art-package-managers.md](prior-art-package-managers.md): how package ecosystems address the same problem.

## What the code does

- `unambientd`, the broker (system user `unambient`, a virtual console as its trusted input, Varlink on `/run/unambient/trust.sock`):
  - `Trust`: shows what a repo's `agent-permissions.toml` (or `secretspec.toml`, its former name) grants that the last approved one did not, and the reverse, with a four-word code on the console; on `yes`, writes the repo's OpenBao policy.
  - `Approved`: gives the user who had a manifest approved its text as approved, whatever the file says now, with the date and the end of the approval of each scheduled job. `unambient approved` prints it. The tools that start jobs and sessions apply `[agent.job]` and `[agent.network]` from it; unambientd checks and shows these entries but enforces neither ([`_permissions.py`](unambient/_permissions.py) has their format).
  - `Import`, `Backup`, `Restore`: write an item after console approval, export every item age-encrypted to fixed recipients (post-quantum `age1pq1…`, which `age-keygen` makes by default since age 1.4, X25519 and `age-plugin-yubikey` P-256, implemented without the age binary; `age1pq1…` needs python3-cryptography >= 47 for ML-KEM, which Ubuntu 26.04's 46 lacks, so the .deb refuses such recipients there; a backup mixing them with classical ones is logged as decryptable by a future quantum computer), write back a decrypted backup after one approval.
  - `GetForService`: gives a system service the items the operator approved for it (`unambient import --for UNIT`). The service is identified by the kernel, so it holds no token.
  - `RecogniseForService`: gives the one system service named by root in `unambient.toml` what it needs to recognise the items in a text (salted slow hashes, `_recognise.py`), never a value or a name. For a filter of what leaves the machine, such as [hushproxy](https://github.com/monperrus/hushproxy). Values that could be guessed from it, under 20 characters or not generated, are left out and counted; `journalctl -u unambientd` names their items.
  - `Get`, `Revoke`: read the items a trust token grants, or revoke it, with the caller's own token, so OpenBao's socket can stay closed to every user but `unambient`.
  - `WhoAmI`: the caller's workload identity read from the kernel: uid (`SO_PEERCRED`), AppArmor label (`SO_PEERSEC`), run unit (`SO_PEERPIDFD` and the cgroup of a root-owned `run-*.service`).
- `unambient`, the operator's CLI: `trust`, `import`, `backup`, `restore`, `whoami`.
- `unambient-bootstrap` (root, run once by systemd units in `systemd/`): `seal-key` seals OpenBao's static seal key to the TPM before OpenBao starts; `init` initialises OpenBao, enables KV v2, mints and seals the broker's token, writes the recovery key age-encrypted and revokes the root token. Settings: `/etc/unambient/unambient.toml` (`unambient.toml.example`).

- `apparmor/`: the profiles `unambient-agent` and `unambient-agent-tools` that confine a run (`apparmor/README.md`).

Not yet: the runner (`StartRun`), `Get` for runs, the `keyring` backend. Until runs exist, `Trust` returns a token that the CLI stores in the caller's session keyring, and `Get` takes that token; `design.md` replaces it with the run's kernel identity.

## Install

### Debian or Ubuntu package

Every commit on main whose CI passes is a GitHub release carrying `unambient_<version>_all.deb` (built on Ubuntu 26.04), `unambient-archive-keyring_<version>_all.deb`, upstream's OpenBao .debs (unmodified, checked against OpenBao's signed checksums) and an apt index, so `apt upgrade` and unattended-upgrades follow the releases once `unambient-archive-keyring` is installed: see `apt/README.md`. `ci/build-deb.sh` builds the packages locally in a container. unambient depends on upstream's `openbao` .deb, which apt takes from the same repository. As root:

```
apt install ./unambient-archive-keyring_<version>_all.deb
apt update && apt install unambient
cp RECIPIENTS /etc/unambient/backup-recipients.txt   # age recipients of the backups and the recovery key
systemctl restart openbao && systemctl start unambientd
```

The first start creates OpenBao's seal key sealed to the TPM (`unambient-seal-key.service`), initialises OpenBao and hands it to unambientd with no root token left (`unambient-bootstrap.service`). OpenBao then runs with `/etc/unambient/openbao.hcl` (data in `/var/lib/openbao`, socket 0660 for group `openbao`, which only unambientd joins) through the drop-in `/usr/lib/systemd/system/openbao.service.d/unambient.conf`.

### NixOS

```nix
{
  inputs.unambient.url = "github:monperrus/unambient";
  outputs = { nixpkgs, unambient, ... }: {
    nixosConfigurations.HOST = nixpkgs.lib.nixosSystem {
      modules = [
        unambient.nixosModules.default
        { services.unambient = { enable = true; backupRecipients = [ "age1..." ]; }; }
      ];
    };
  };
}
```

The module runs nixpkgs' OpenBao with the same configuration and units as the Debian package. `nix flake check` builds the package with its tests and runs a NixOS VM test with a software TPM: first boot, bootstrap, reboot, socket closure, backup. The VM test is `nix/test.nix`.

A host set up by the scripts below moves to the package with `deploy/migrate-to-deb.sh --deb PATH --sha256 HEX`, which keeps its OpenBao configuration, data, seal key and broker token.

### From a pinned commit, on a host whose OpenBao predates unambient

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
