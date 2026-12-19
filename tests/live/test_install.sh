#!/usr/bin/env bash
# Pass/fail checks of an installed unambientd (deploy/install.sh), run as the operator on the host.
# Each line prints PASS or FAIL; exit 1 if any FAIL.
#   bash tests/live/test_install.sh [--console 12]
# The approval itself needs a person at the keyboard: in your own terminal, `unambient trust`, then
# Ctrl+Alt+F<console>, check the code, type yes.
console=12
[ "${1:-}" = --console ] && console=${2:-12}
fails=0

check() { # check NAME EXPECTED(ok|refused) COMMAND...
  local name=$1 want=$2 rc
  shift 2
  "$@" >/dev/null 2>&1
  rc=$?
  if { [ "$want" = ok ] && [ "$rc" -eq 0 ]; } || { [ "$want" = refused ] && [ "$rc" -ne 0 ]; }; then
    echo "PASS $name"
  else
    echo "FAIL $name (exit $rc)"
    fails=$((fails + 1))
  fi
}

getinfo() {
  python3 -I -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect("/run/unambient/trust.sock")
s.sendall(json.dumps({"method": "org.varlink.service.GetInfo"}).encode() + b"\0")
buf = b""
while b"\0" not in buf:
    buf += s.recv(4096)
sys.exit(0 if json.loads(buf.split(b"\0")[0])["parameters"]["product"] == "unambientd" else 1)'
}

# The code unambientd runs: deploy/install.sh puts it in /usr/local/lib/unambient, the package in python3's dist-packages.
exe=$(systemctl show -p ExecStart --value unambientd | sed -n 's/^.*path=\([^ ;]*\).*$/\1/p')
case $exe in
  /usr/local/lib/unambient/*) code=/usr/local/lib/unambient/unambient ;;
  *) code=$(python3 -I -c 'import os, unambient; print(os.path.dirname(unambient.__file__))' 2>/dev/null || echo /nonexistent) ;;
esac
check "unambientd.service is active" ok systemctl is-active --quiet unambientd
check "unambientd.service starts at boot" ok systemctl is-enabled --quiet unambientd
check "unambientd answers Varlink GetInfo on its socket" ok getinfo
check "unambientd runs as unambient, not root" ok sh -c '[ "$(systemctl show -p User --value unambientd)" = unambient ]'
check "the code ($exe, $code) is root-owned and not writable by this user" ok \
  sh -c '[ -x "$1" ] && [ -f "$2/_broker.py" ] && [ -z "$(find "$1" "$2" "$(command -v unambient)" \( ! -user root -o -writable \) -print)" ]' _ "$exe" "$code"
check "the state exists and is unreadable to this user" ok sh -c '[ -d /var/lib/unambient ] && ! ls /var/lib/unambient'
check "the sealed token is unreadable to this user" ok sh -c '! cat /etc/credstore.encrypted/unambient.bao-token'
check "the backup recipients are root-owned and list an age recipient" ok \
  sh -c '[ "$(stat -c %U /etc/unambient/backup-recipients.txt)" = root ] && [ ! -w /etc/unambient/backup-recipients.txt ] && grep -q "^age1" /etc/unambient/backup-recipients.txt'
check "this user cannot write to the console tty$console" refused sh -c "echo x > /dev/tty$console"
check "this user cannot read the console tty$console" refused sh -c "timeout 1 cat /dev/tty$console"
check "no login session runs on the console's VT $console" ok \
  sh -c "! loginctl list-sessions --no-legend | awk '{print \$1}' | while read -r s; do loginctl show-session \"\$s\" -p VTNr --value; done | grep -qx $console"
check "no prototype trustd is left" ok sh -c '! systemctl is-active --quiet trustd && [ ! -e /run/secretd/trust.sock ]'
check "secrets still runs the CLI" ok sh -c '[ "$(readlink -f /usr/local/bin/secrets)" = "$(readlink -f "$(command -v unambient)")" ]'
check "unambient backup writes an age file without approval" ok \
  sh -c 'd=$(mktemp -d) && timeout 30 unambient backup -o "$d/b.age" && head -c 22 "$d/b.age" | grep -q "^age-encryption.org/v1"; r=$?; rm -rf "$d"; exit $r'
check "unambient whoami answers" ok sh -c 'unambient whoami | python3 -I -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if d[\"uid\"] >= 1000 else 1)"'


# OpenBao, as unambient configures it (deploy/adopt-openbao.sh or the bootstrap)
check "openbao.service is active" ok systemctl is-active --quiet openbao
check "OpenBao's socket is closed to this user" refused sh -c 'BAO_ADDR=unix:///run/openbao/openbao.sock bao status'
check "OpenBao's socket is 0660 openbao:openbao" ok sh -c '[ "$(stat -c "%a %U:%G" /run/openbao/openbao.sock)" = "660 openbao:openbao" ]'
check "OpenBao's data is in /var/lib/openbao and unreadable to this user" ok sh -c '[ -d /var/lib/openbao ] && ! ls /var/lib/openbao'
check "the audit log is unreadable to this user" ok sh -c '[ -d /var/log/openbao ] && ! ls /var/log/openbao'
check "unambientd joins group openbao" ok sh -c 'systemctl show -p SupplementaryGroups --value unambientd | grep -qw openbao'
check "unambientd reaches OpenBao (Get refuses a bad token, not the connection)" ok python3 -I -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect("/run/unambient/trust.sock")
s.sendall(json.dumps({"method": "org.unambient.Trust.Get", "parameters": {"token": "s.invalid", "items": [{"service": "x", "name": "y"}]}}).encode() + b"\0")
buf = b""
while b"\0" not in buf:
    buf += s.recv(4096)
sys.exit(0 if json.loads(buf.split(b"\0")[0]).get("error") == "org.unambient.Trust.InvalidToken" else 1)'

[ "$fails" -eq 0 ]
