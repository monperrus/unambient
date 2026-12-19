#!/usr/bin/env bash
# Move an OpenBao that was installed before unambient (its own /etc/openbao/openbao.hcl, a drop-in, data
# elsewhere) to unambient's configuration, keeping its data and seal key:
#   - /etc/unambient/openbao.hcl from systemd/openbao.hcl of COMMIT, with the running seal key id
#     (a different id would leave OpenBao unable to unseal);
#   - the data moved to /var/lib/openbao;
#   - the socket closed to everyone but group openbao, which only unambientd joins;
#   - systemd/openbao.service.d-unambient.conf instead of the old drop-in.
# The old drop-in and config are kept in /etc/unambient/adopted/. If OpenBao does not come back
# unsealed, the script puts everything back and restarts the old setup.
#
# Needs unambientd with Get (agent sessions read through it once the socket closes) and with
# SupplementaryGroups=openbao: deploy/install.sh at a commit that has both. Run as root:
#   bash -c "$(runuser -u OP -- git -C CHECKOUT show SHA:deploy/adopt-openbao.sh)" adopt-openbao \
#     --checkout CHECKOUT --commit SHA --operator OP [--dry-run]
set -Eeuo pipefail
trap 'echo "adopt-openbao: failed at line $LINENO: $BASH_COMMAND" >&2' ERR

CHECKOUT="" COMMIT="" OP="" DRY=0
die() { echo "adopt-openbao: $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case $1 in
    --checkout | --commit | --operator)
      [ $# -ge 2 ] && [ -n "$2" ] || die "$1 takes a value (a command broken across lines loses its values)" ;;
  esac
  case $1 in
    --checkout) CHECKOUT=$2; shift 2 ;;
    --commit) COMMIT=$2; shift 2 ;;
    --operator) OP=$2; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    *) die "unknown argument $1" ;;
  esac
done
act() {
  echo "+ $*"
  [ "$DRY" = 1 ] || "$@"
}
[ "$(id -u)" -eq 0 ] || die "run as root"
[ -n "$CHECKOUT" ] && [ -n "$COMMIT" ] && [ -n "$OP" ] || die "--checkout, --commit and --operator are required"

OLD_CONF=/etc/openbao/openbao.hcl
NEW_CONF=/etc/unambient/openbao.hcl
DROPDIR=/etc/systemd/system/openbao.service.d
NEW_DROPIN=$DROPDIR/unambient.conf
KEEP=/etc/unambient/adopted
NEW_DATA=/var/lib/openbao
SOCK=/run/openbao/openbao.sock
export BAO_ADDR=unix://$SOCK

echo "== preflight"
SHA=$(runuser -u "$OP" -- git -C "$CHECKOUT" rev-parse --verify "$COMMIT^{commit}")
echo "commit $SHA"
TEMPLATE=$(runuser -u "$OP" -- git -C "$CHECKOUT" show "$SHA:systemd/openbao.hcl")
DROPIN=$(runuser -u "$OP" -- git -C "$CHECKOUT" show "$SHA:systemd/openbao.service.d-unambient.conf")
systemctl is-active --quiet openbao || die "openbao is not running"
bao status > /dev/null || die "openbao is sealed or unreachable"
if [ -e "$NEW_DROPIN" ]; then echo "already adopted ($NEW_DROPIN exists)"; exit 0; fi
[ -e "$OLD_CONF" ] || die "no $OLD_CONF to adopt"
SEAL_ID=$(sed -n 's/^[[:space:]]*current_key_id[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$OLD_CONF")
OLD_DATA=$(sed -n '/^storage "pebbledb"/,/^}/s/^[[:space:]]*path[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$OLD_CONF")
[ -n "$SEAL_ID" ] || die "no current_key_id in $OLD_CONF (only a static seal can be adopted)"
[ -n "$OLD_DATA" ] && [ -d "$OLD_DATA" ] || die "no pebbledb storage path in $OLD_CONF"
echo "seal key id $SEAL_ID, data $OLD_DATA"
[ "$OLD_DATA" = "$NEW_DATA" ] || [ ! -e "$NEW_DATA" ] || [ -z "$(ls -A "$NEW_DATA")" ] ||
  die "$NEW_DATA exists and is not empty"
systemctl show -p SupplementaryGroups --value unambientd | grep -qw openbao ||
  die "unambientd does not join group openbao: reinstall it (deploy/install.sh) at a commit with SupplementaryGroups=openbao"
python3 -I - <<'EOF' || die "unambientd has no Get: reinstall it (deploy/install.sh) first"
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect("/run/unambient/trust.sock")
s.sendall(json.dumps({"method": "org.unambient.Trust.Get", "parameters": {"token": "x", "items": []}}).encode() + b"\0")
buf = b""
while b"\0" not in buf:
    buf += s.recv(4096)
sys.exit(1 if json.loads(buf.split(b"\0")[0]).get("error") == "org.varlink.service.MethodNotFound" else 0)
EOF
CONF=$(printf '%s\n' "$TEMPLATE" | sed "s/current_key_id = \"unambient-1\"/current_key_id = \"$SEAL_ID\"/")
grep -q "current_key_id = \"$SEAL_ID\"" <<<"$CONF" || die "could not set the seal key id in the template"

if [ "$DRY" = 1 ]; then
  echo "+ write $NEW_CONF (root:openbao 0640):"; echo "$CONF" | sed 's/^/    /'
  echo "+ stop openbao; mv $OLD_DATA $NEW_DATA; move $DROPDIR/*.conf to $KEEP; write $NEW_DROPIN; start openbao"
  echo "dry run: stop here"; exit 0
fi

restore_old() {
  echo "== OpenBao did not come back unsealed: restoring the old setup" >&2
  systemctl stop openbao || true
  rm -f -- "$NEW_DROPIN"
  for f in "$KEEP"/dropin-*.conf; do [ -e "$f" ] && mv "$f" "$DROPDIR/${f##*/dropin-}"; done
  if [ "$OLD_DATA" != "$NEW_DATA" ] && [ -d "$NEW_DATA" ]; then
    mkdir -p "$(dirname "$OLD_DATA")"
    mv "$NEW_DATA" "$OLD_DATA"
  fi
  systemctl daemon-reload
  systemctl start openbao
  die "restored the old setup; see journalctl -u openbao"
}

echo "== config"
install -d -m 0755 /etc/unambient "$KEEP"
printf '%s\n' "$CONF" > "$NEW_CONF"
chown root:openbao "$NEW_CONF"
chmod 0640 "$NEW_CONF"
cp -p "$OLD_CONF" "$KEEP/openbao.hcl"

echo "== move"
systemctl stop unambientd
systemctl stop openbao
for f in "$DROPDIR"/*.conf; do
  [ -e "$f" ] || continue
  mv "$f" "$KEEP/dropin-${f##*/}"
done
if [ "$OLD_DATA" != "$NEW_DATA" ]; then
  rmdir "$NEW_DATA" 2>/dev/null || true
  mv "$OLD_DATA" "$NEW_DATA"
fi
chown -R openbao:openbao "$NEW_DATA"
chmod 0700 "$NEW_DATA"
install -d -m 0755 "$DROPDIR"
printf '%s\n' "$DROPIN" > "$NEW_DROPIN"
systemctl daemon-reload
systemctl start openbao

ok=0
for _ in $(seq 30); do
  if [ -S "$SOCK" ] && bao status > /dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
if [ "$ok" != 1 ]; then restore_old; fi
systemctl start unambientd
echo "== done: OpenBao unsealed from $NEW_DATA, socket $(stat -c '%a %U:%G' "$SOCK"), seal key id $SEAL_ID"
echo "Old drop-in and config kept in $KEEP. Check as the operator: bash tests/live/test_install.sh"
