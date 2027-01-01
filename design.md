# Secret delivery by workload identity

The design of the secret system of a Linux workstation shared by a human operator, AI coding agents and scheduled jobs, all running as the operator's uid.

## Problem

A desktop Secret Service is unlocked at login. From then on any process running as the user reads every secret, silently, with no time limit: one D-Bus call per item, no log, no expiry. That is ambient authority, and three kinds of code run as the user:
- **AI coding agents.** They run for hours as the user, execute code they write or download, follow instructions found in web pages, issues and files, and read secrets as part of their work. A prompt injection or a mistaken command in one session reaches every secret, not only those of its task.
- **Package installers and build scripts.** `pip`, `npm` and `cargo build.rs` run code from thousands of authors at install and build time. One compromised dependency reads the whole Secret Service in a single call.
- **Editor extensions, browser exploits and infostealers.** They land as the user and look for exactly what the Secret Service hands out: tokens, passwords, and the keys that decrypt browsers' saved logins and cookies.

Ambient authority gives each of them every secret. The system therefore uses no Secret Service: no secret is stored in one, and no workload reads one.

## Principle

No principal reads a secret it was not granted. A grant names items, is approved by a human on a path the user's processes cannot type into, lasts a bounded time, and every use is logged.

Every workload that may use a secret runs as a run: a unit that the kernel identifies, and that the broker recognizes from the socket it connects on. The broker gives an item only to the run whose approved manifest grants it, and the item reaches that run's memory only when asked for. This brings:
- **Nothing to steal at rest.** No token, keyring entry, file or environment variable holds a secret or a right to one, so a process that reads everything the uid can read finds no secret.
- **Identity that cannot be forged or borrowed.** The kernel reports who is calling; a process cannot claim another run's identity, join its cgroup, or attach to its processes.
- **Least privilege per run.** Each session or job gets the items of its own repo's approved manifest, not those of any other repo.
- **A human in the loop for every change of rights.** A grant takes effect only after the operator confirms that exact manifest on the trusted console.
- **Accountability.** Every delivery names the run that received it, in logs that the uid cannot alter.

## Components

- **The runner** (root). `StartRun(repo, argv, fds)` starts a run: a transient system unit for the operator's uid under the `unambient-agent` AppArmor profile, with the caller's terminal passed by file descriptor, as `systemd-run --pty` does. The agent launcher starts agent sessions through it and the job scheduler starts unattended jobs through it, so a scheduled job is a run too and needs no bearer token.
- **unambientd** (system user `unambient`). The trusted path and the broker, on the Varlink socket `/run/unambient/trust.sock`.
  - It owns the virtual console tty12, which the display manager never uses (the graphical session takes the first free VT from 7 on; gettys use 1–6). Approvals are typed there.
  - It answers `Get(service, name)` for the run whose approved manifest grants the item, reading OpenBao with its own token. Values travel only into the run's memory, on demand.
  - Its own OpenBao token is a TPM-sealed systemd credential.
- **OpenBao** (system user `openbao`). The one store of the system.
  - Unix socket only, open to group `openbao`, which only the broker joins, so the broker is its only client; pebbledb storage readable by `openbao` only.
  - A static seal whose key is a TPM-sealed systemd credential, so it unseals at boot with nobody present, bound to the boot state (PCR 7 and a `systemd-pcrlock` policy).
  - KV v2 for static values, transit for non-exportable keys, the SSH engine as a certificate authority, PKI for TLS client certificates.
  - An audit device, copied to an append-only remote so that root on the host cannot erase it.
  - No live root token: the bootstrap revokes it once the broker holds its own token. Break-glass is `generate-root` with the recovery key, kept age-encrypted to the backup recipients; root on the host opens the endpoint for it (`disable_unauthed_generate_root_endpoints = false` on the listener), which OpenBao keeps closed otherwise.
- **The TPM.** It seals OpenBao's seal key and unambientd's token, and holds non-exportable SSH and GPG keys.
- **Proxies** (one system user each). An HTTP credential proxy adds a credential to requests and allows only listed routes per item (Stripe reads but no payouts, DNS records of named zones only). IMAP and SMTP go through an ops daemon, which asks unambientd for the mailbox password at each use.
- **a Python `keyring` backend** (inside the run, as the operator's uid). Existing scripts keep calling `keyring.get_password(service, name)`; inside a run it asks unambientd.

Each component runs as its own user, and the users form trust zones:
- **Root:** the runner. It creates the run units, which no process of the operator's uid can create, join or alter.
- **Secrets:** unambientd and OpenBao share one confidentiality zone: either one, compromised, exposes every secret, since OpenBao holds the unsealed key and unambientd's token can write any repo policy and read any item. They still run as two users, because they fail differently. A compromised unambientd reads through OpenBao, so each read lands in the audit log copied off the host and its token can be revoked; a compromised `openbao` user reads the storage and the key without an audit entry. unambientd, which parses input from every run, is the exposed one; OpenBao accepts only unambientd.
- **Proxies:** each holds only the credentials of the routes it serves.
- **The operator's uid:** the runs and the `keyring` backend. Nothing in this zone holds a secret at rest.

## Policy and approval

- **Manifest.** Each repo declares in `agent-permissions.toml` (formerly `secretspec.toml`, still read), at its root, the items its runs may use, the mode of each (proxy, exec, value) with a reason when a weaker mode is chosen, and `unattended_max`, the time an unattended run may use the grant after the last approval (default 7 days), and `trust_ttl`, how long an approval lasts (default 8 hours, at most 7 days; the console shows it).
- **Jobs and hosts.** The manifest may also say what a scheduled job (`[agent.job."NAME"]`: hosts, files, helpers) and the sessions of the repo (`[agent.network]`: hosts) may use. The same approval covers them. A job's approval lasts `valid` (default 180 days, at most 365), counted from the recorded date of the approval and not by a token: a stolen token is worth something, a date is not. Files that hold keys or run outside the sandbox are refused before the console. Approvals given before the date was recorded count for secrets only.

  A repo whose agents query two APIs, one through the proxy and one by value:

  ```toml
  [agent]
  unattended_max = "2d"

  [agent.access."api.x.com/bearer"]
  service = "api.x.com"
  name = "bearer"
  mode = "proxy"
  reason = "sent to one host only: api.x.com"

  [agent.access."semanticscholar/key"]
  service = "semanticscholar"
  name = "key"
  mode = "value"
  reason = "free, read-only key, sent to 3 hosts by the survey scripts"
  ```

  A repo whose only use of a secret is one daemon, run by unambientd as the item's user:

  ```toml
  [agent.access."ci-runner/token"]
  service = "ci-runner"
  name = "token"
  mode = "exec"
  reason = "read only by ci-runner-daemon.sh"
  ```

  A repo that grants nothing needs no manifest: its runs get no secret.

- **Store policy.** On approval, unambientd writes the repo's OpenBao policy, read-only on each granted item of mode `value` and nothing else: an item of mode `proxy` or `exec` is withheld from the agent. For the first manifest above:

  ```hcl
  path "kv/data/agents/semanticscholar/key" {
    capabilities = ["read"]
  }
  ```
- **Approval.** A manifest version takes effect only after the operator confirms it on tty12. The console shows who asked (pid, command line, terminal, a flag when the caller descends from an agent session), the repo, the changes of what is granted since the last approved version (everything the first time, or when the operator types `a`), and a four-word code that the requesting terminal also shows. The changes are those of the parsed manifest: comments and the texts `reason` and `evidence` grant nothing and are left out. Nothing typed before the prompt counts. A request without an answer 5 minutes after it was made, the wait behind other requests included, times out and disappears from the console. The approval binds the manifest's sha256: a changed file needs a new approval.

  ```
  unambient: trust request

  repo       /home/op/work/survey/.git
  manifest   sha256 3f9a0c1d2e4b5a67…
  requester  pid 41822, terminal pts/3
             /usr/bin/python3 -I /usr/local/bin/unambient trust
  no agent session among the requester's parents
  trust 8h, unattended up to 2d

  what changed since you approved it on 2026-12-30 09:12:
    + secret api.x.com/bearer (proxy: withheld from the agent)
    ~ secret semanticscholar/key (proxy: withheld from the agent) -> semanticscholar/key (value)

  code: amber violin walnut heron  (must match the code in your terminal)

  type yes to approve, a to see all, anything else to refuse:
  ```
- **Per-operation approval.** Irreversible operations (moving money, signing, decrypting an archive) need a confirmation each time, and the console shows what is being done.
- **Writing an item.** A value enters through unambientd: the console shows who asks, the item, the value's length (never the value), whether it replaces a stored version and which approved manifests grant it, the system services that may read it, and on `yes` unambientd writes it to `kv/agents/<service>/<name>`.

## Workload identity

A workload has three identities, each attested by the kernel and read by the broker from the socket peer:
- **User:** on whose behalf it acts. The uid (`SO_PEERCRED`). Agents keep the operator's uid, so files, git and state work unchanged.
- **Tool:** which program, confined how. The AppArmor label (`SO_PEERSEC`). A process cannot leave its profile; it can only enter a stricter one, so a label says "confined as an agent", not "is this run".
- **Run:** which instance (this session, this job), for which approved policy. A transient system unit `run-<id>.service` with `User=` the operator and `AppArmorProfile=unambient-agent`. Its cgroup is created by PID 1 and owned by root: no process of the uid can join it or move its processes out, and with Yama `ptrace_scope=1` none can attach to its processes, since none is their ancestor.

The broker maps a connection to its run: `SO_PEERPIDFD` → the pidfd's pid → `/proc/<pid>/cgroup` → the unit, then reads the pid again. If the caller exited in between, its pid may belong to another process, and the answer is "no run", never another run. A unit counts as a run only if its cgroup is `system.slice/run-<id>.service` and root-owned. `unambient whoami` prints how the broker sees its caller.

**System services.** A daemon with a user of its own (a mail or HTTP proxy) is identified the same way: its unit, `system.slice/<name>.service` with a root-owned cgroup, which only PID 1 can start. `unambient import SERVICE NAME --for <name>.service` stores an item and, on the same console approval, makes that unit a reader of it. `GetForService` then answers the unit with the current value, so the daemon keeps no copy and a rotated value needs no root. Approve only units that run nothing on behalf of the agents' uid: `cron.service`, for one, runs their jobs. Root withdraws a reader by editing `/var/lib/unambient/readers.json`.

**A filter that must recognise every secret.** A service that keeps secrets out of outgoing requests needs to know them all, yet a service that can read them all is one bug away from losing them all. So it gets no value: `RecogniseForService` describes each item by salted scrypt hashes of the forms it may take, with a 40-bit anchor that makes the search fast (`_recognise.py`). Someone who takes over that service learns in effect 8 characters of each secret and can test guesses, which is useless against a generated value of 20 characters or more; others are not described. There is no console approval that could be given by mistake: root names the one unit in `unambient.toml`.

## Modes of use

For each item, the strongest mode that works:
1. **Eliminate.** The secret stops existing, replaced by a credential minted on demand: PyPI trusted publishing, GitHub App installation tokens, SSH certificates.
2. **Operation.** A non-exportable key does the work and never leaves its holder: TPM or OpenBao transit.
3. **Proxy.** A proxy adds the credential to the request, for listed routes only.
4. **Exec.** An allowlisted command runs with the credential as another user.
5. **Value.** The run receives the value, in memory, when no stronger mode works.

Break-glass items (TPM SO and recovery PINs, account passwords behind app passwords) have no grant: unambientd releases one only after a confirmation on tty12 by root, logged.

## Confinement

A run's processes are confined by the AppArmor profile `unambient-agent` (`apparmor/`). Everything a developer's session does is allowed, and every program a run starts stays in the profile, so the only way to a secret is the broker:
- the secret stores are out of reach: D-Bus to the Secret Service, its portal and KWallet, the keyring daemon's socket and its files;
- code outside the run cannot be started: D-Bus to the systemd user manager and its socket, the operator's tmux server, `crontab` and `at`;
- the operator's own processes cannot be debugged (ptrace);
- the files that run code in the operator's later sessions are read-only: shell startup files, git and ssh configuration, autostart entries, user units, and `~/bin`. A run whose repo is `~/bin` itself gets `unambient-agent-tools`, the same profile without the `~/bin` rule.

## Lifetime

Minted credentials last minutes to hours. Static secrets are generated and rotated by machines, never invented by the operator, and revoked at the provider when replaced.

## Backup and recovery

- **Backup.** unambientd's `Backup` returns every `kv/agents` item as one JSON document, age-encrypted to the recipients in `/etc/unambient/backup-recipients.txt` (two YubiKeys and a backup key held in the recovery kit), installed root-owned: a caller cannot name a recipient, so it only ever gets ciphertext. `secrets backup` writes it to the backup drive and to remote hosts. The copies are safe anywhere.
- **Restore.** `age -d … | unambient restore -` writes the items back through unambientd, after a confirmation on tty12. It needs one recipient's identity, not OpenBao's seal key; policies and approvals are rebuilt by reinstalling and approving each repo again.
- **Restore host.** Each backup names in its backup plan (passwords-master-plan `stores.json`) a host other than the workstation that keeps the restore tools installed: age, OpenBao, unambientd and `secrets` at a pinned commit, with their versions recorded. A canary there decrypts a file encrypted to a key that lives only on that host and restores it through unambientd into a throwaway OpenBao, with a pseudo-terminal answering the console. It runs when something on the restore path changes, and at a rare fixed interval whose date the audit checks. The drill with real keys involves no YubiKey on the remote host, or makes the local one visible to it by forwarding pcscd's socket.
- **Stolen laptop.** It gives no secret: the seal key unseals only in the measured boot state, and the backup needs a recipient's identity.

## Trusted input and root

- **Wayland only.** The display manager offers only Wayland sessions, and only root may start an X server. Under Wayland a client sees only its own input, so no process of the uid logs what the operator types into another window, the root password included. X11 apps run through XWayland and see each other only.
- **Root.** Root reads every secret of the system, so the way to become root is at least as strong as the secrets: `su` in a Wayland terminal, or a root login on a text console, which no code planted in the user's shell startup files can wrap.
- **Code installed as root** (unambientd, OpenBao config, units) comes from a pinned git commit, read with `git show SHA:path`: the working tree is writable by agents.

## Limits

- A tool in `~/bin` that is a symlink into a project repo is editable from runs of that project; code planted there runs with the operator's full rights when the operator calls it.
- `/proc/<pid>/environ` of a run stays readable by other processes of the uid (Yama restricts attaching and memory, not that file): values never travel through the environment.
- Root on the host reads everything; an attacker with root is out of scope, apart from the audit log copied off the host.
- One host: fleet-wide identity (SPIFFE/SPIRE) is not part of the design.

## Building blocks

- [OpenBao](https://github.com/openbao/openbao) (MPL-2.0): store, policies, short-lived tokens, transit, SSH CA, audit.
- The Linux kernel (uids, AppArmor, cgroups v2, `SO_PEERPIDFD`) composed by systemd (transient units, TPM-sealed credentials).
- [age](https://age-encryption.org) and age-plugin-yubikey for backups.
- [Secretless Broker](https://github.com/cyberark/secretless-broker) (Apache-2.0) as an HTTP, database and SSH credential proxy.
