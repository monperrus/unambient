# The profiles that confine a run

`unambient-agent` confines the processes of a run (systemd `AppArmorProfile=unambient-agent`, or
`aa-exec -p unambient-agent -- CMD`). Run by a normal user, `aa-exec` from an unconfined process
gives the stack `unambient-agent//&unconfined` (Ubuntu converts an unprivileged change of profile
into stacking), which confines exactly as the profile does; the rules accept both labels. It allows everything a developer's session does (files,
network, D-Bus, user namespaces for sandboxes such as bubblewrap, debugging the run's own
processes) and keeps every program the run starts in the same profile (`ix`); a process in it can
never change profile. Its sensitive rules cover what would reach a secret or start code outside the
run:

- secret stores: D-Bus to `/org/freedesktop/secrets` and the `org.freedesktop.Secret.*`,
  `org.freedesktop.portal.Secret` and `org.kde.KWallet` interfaces; the keyring daemon's socket
  (`$XDG_RUNTIME_DIR/keyring/`) and files (`~/.local/share/keyrings/`);
- code outside the run: D-Bus to `/org/freedesktop/systemd1` on the session bus and the user
  manager's socket, the operator's tmux server (`/tmp/tmux-UID/`), `crontab`, `at`, `batch`;
- ptrace of unconfined processes;
- writes to files that run code in the operator's later sessions: shell startup files,
  `~/.gitconfig`, `~/.config/git/config`, `~/.ssh/{rc,config,authorized_keys}`,
  `~/.config/{autostart,environment.d,systemd/user}/`, `~/.local/share/systemd/user/`, and `~/bin`.

`unambient-agent-tools` is the same profile without the `~/bin` rule, for a run whose repository
is the user's tools. AppArmor checks the resolved path, so a tool in `~/bin` that is a symlink into a
repository stays writable by runs of that repository.

## Modes

`/etc/apparmor.d/tunables/unambient` sets `$unambient_enforce`:

- `false`, **observe**: each sensitive access is allowed and logged with `apparmor="AUDIT"` (by the
  kernel) or `apparmor="ALLOWED"` (by dbus-daemon, for D-Bus);
- `true`, **enforce**: it is refused (`EACCES`, or D-Bus `AccessDenied`) and logged with
  `apparmor="DENIED"`.

Each write rule has an `a` twin: opening a file with `O_APPEND` asks for `a`, which a `w` rule does
not cover.

AppArmor's own complain mode is no substitute: it still applies explicit deny rules, and this profile
allows everything else. Read what runs did with

```
grep 'unambient-agent' /var/log/audit/audit.log      # kernel lines, when auditd runs (group adm)
journalctl -k --grep 'unambient-agent'               # kernel lines, without auditd
journalctl _COMM=dbus-daemon --grep 'unambient-agent' # D-Bus lines
```

After a change of mode, reload: `apparmor_parser -r /etc/apparmor.d/unambient-agent`. Local rules go
in `/etc/apparmor.d/local/unambient-agent` (and `local/unambient-agent-tools`).

## Check

On a host with the profiles loaded, as the operator: `bash tests/live/test_agent_profile.sh`. It
checks confinement (children stay in the profile, no way out), that git, notifications, the session
bus and `strace` of the run's own child work, and that each sensitive access is allowed and logged
(observe) or refused and logged (enforce), against a control outside the profile.
