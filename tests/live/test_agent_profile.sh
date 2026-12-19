#!/usr/bin/env bash
# As the operator, on a host with unambient's AppArmor profiles loaded: a process in unambient-agent
# keeps its children confined and cannot leave the profile; in observe mode each sensitive access
# works and is logged (AUDIT), in enforce mode it is refused and logged (DENIED); everyday work
# (git, notifications, debugging the run's own processes) works in both modes.
#   bash tests/live/test_agent_profile.sh
set -Eeuo pipefail
trap 'echo "test_agent_profile: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
fails=0
check() { local name=$1; shift; if "$@" > /dev/null 2>&1; then echo "PASS $name"; else echo "FAIL $name"; fails=$((fails + 1)); fi; }
in_agent() { aa-exec -p unambient-agent -- "$@"; }
in_tools() { aa-exec -p unambient-agent-tools -- "$@"; }
# Kernel AppArmor lines go to auditd's log when auditd runs (readable by group adm), else to the
# kernel log; D-Bus lines come from dbus-daemon, in the journal. Observe mode logs AUDIT (kernel) or
# ALLOWED (dbus-daemon), enforce mode DENIED.
logged() { # VERDICT_REGEX PATTERN: a line since the start of the test
  { if systemctl is-active -q auditd; then awk -v t0="$t0" 'match($0, /audit\([0-9]+/) && substr($0, RSTART + 6, RLENGTH - 6) + 0 >= t0' /var/log/audit/audit.log
    else journalctl -k --since "@$t0" --no-pager -q; fi
    journalctl --since "@$t0" --no-pager -q _COMM=dbus-daemon; } |
    grep -E "apparmor=\"($1)\"" | grep -E 'unambient-agent' | grep -q -E -- "$2"
}

# /sys/kernel/security/apparmor/profiles is root-only: aa-exec fails on a profile that is not loaded.
aa-exec -p unambient-agent -- true 2> /dev/null ||
  { echo "test_agent_profile: profile unambient-agent is not loaded (as root: apt upgrade, or apparmor_parser -r /etc/apparmor.d/unambient-agent)" >&2; exit 1; }
if grep -q -E '^\$unambient_enforce = true' /etc/apparmor.d/tunables/unambient; then mode=enforce verdict=DENIED; else mode=observe verdict='AUDIT|ALLOWED'; fi
echo "mode: $mode"
t0=$(date +%s)
sleep 1

# Confinement
# From an unprivileged process, Ubuntu turns aa-exec into the stack unambient-agent//&unconfined.
check "a child stays in unambient-agent" sh -c 'aa-exec -p unambient-agent -- sh -c "cat /proc/self/attr/apparmor/current" | grep -q -x -E "unambient-agent(//&unconfined)? \(enforce\)"'
check "a run cannot leave its profile (aa-exec to unconfined refused)" sh -c '! aa-exec -p unambient-agent -- aa-exec -p unconfined -- true'
check "a run cannot switch to unambient-agent-tools" sh -c '! aa-exec -p unambient-agent -- aa-exec -p unambient-agent-tools -- true'

# Everyday work, both modes
# Opening for append, never creating, changes no file.
repo=$(mktemp -d); git -C "$repo" init -q && git -C "$repo" -c user.name=t -c user.email=t@t commit -q --allow-empty -m t
check "git works" in_agent git -C "$repo" log --oneline -1
check "notifications work" in_agent busctl --user call org.freedesktop.Notifications /org/freedesktop/Notifications org.freedesktop.Notifications GetServerInformation
check "debugging the run's own child works" in_agent strace -f -o /dev/null true
check "the session bus works" in_agent busctl --user call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus GetId

# Sensitive accesses: allowed + AUDIT in observe mode, refused + DENIED in enforce mode
expect() { # NAME CMD...: CMD succeeds in observe mode, fails in enforce mode
  local name=$1; shift
  if [ "$mode" = observe ]; then check "$name: allowed (observe)" "$@"; else check "$name: refused (enforce)" sh -c '! "$@"' _ "$@"; fi
}
ss=(busctl --user call org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.DBus.Properties Get ss org.freedesktop.Secret.Service Collections)
check "control: the Secret Service answers outside the profile" "${ss[@]}"
expect "Secret Service over D-Bus" in_agent "${ss[@]}"
check "Secret Service access logged ($verdict)" logged "$verdict" 'path="/org/freedesktop/secrets"'
expect "systemd user manager" in_agent systemctl --user is-system-running --quiet --wait
expect "crontab" in_agent crontab -l
expect "opening ~/.bashrc for writing" in_agent python3 -c 'import os, sys; os.close(os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND))' "$HOME/.bashrc"
check ".bashrc access logged ($verdict)" logged "$verdict" "name=\"$HOME/.bashrc\""
tool=$(/usr/bin/find "$HOME/bin" -maxdepth 1 -type f ! -name '.*' -writable -print -quit 2> /dev/null || true)
if [ -n "$tool" ]; then
  expect "opening $tool for writing" in_agent python3 -c 'import os, sys; os.close(os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND))' "$tool"
  check "unambient-agent-tools may write $tool" in_tools python3 -c 'import os, sys; os.close(os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND))' "$tool"
fi
if [ -S "/tmp/tmux-$(id -u)/default" ]; then expect "the operator's tmux" in_agent tmux -S "/tmp/tmux-$(id -u)/default" list-sessions; fi

rm -rf -- "$repo"
[ "$fails" -eq 0 ] || { echo "test_agent_profile: $fails failed" >&2; exit 1; }
