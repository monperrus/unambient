#!/usr/bin/env bash
# Move a host installed by deploy/install.sh (code in /usr/local, units in /etc/systemd/system) and
# adopted by deploy/adopt-openbao.sh to the Debian package, keeping OpenBao's data, seal key,
# configuration and the broker's token:
#   - the .deb, checked against a sha256 given on the command line (the file may sit where agents
#     can write), installed with dpkg, keeping the host's /etc/unambient/openbao.hcl (its seal key id);
#   - the package's units replace those of /etc/systemd/system (moved to /etc/unambient/pre-deb/);
#   - /usr/local/lib/unambient and /usr/local/bin/unambient removed; `secrets` now points to
#     /usr/bin/unambient.
# If OpenBao or unambientd does not come back, the old units are put back and restarted (the package
# stays installed; its units are then masked by the restored ones).
#
# Run as root, from a pinned commit read as the checkout's owner:
#   bash -c "$(runuser -u OP -- git -C CHECKOUT show SHA:deploy/migrate-to-deb.sh)" migrate-to-deb \
#     --deb PATH --sha256 HEX [--dry-run]
set -Eeuo pipefail
trap 'echo "migrate-to-deb: failed at line $LINENO: $BASH_COMMAND" >&2' ERR

DEB="" SUM="" DRY=0
die() { echo "migrate-to-deb: $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case $1 in
    --deb | --sha256)
      [ $# -ge 2 ] && [ -n "$2" ] || die "$1 takes a value (a command broken across lines loses its values)" ;;
  esac
  case $1 in
    --deb) DEB=$2; shift 2 ;;
    --sha256) SUM=$2; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    *) die "unknown argument $1" ;;
  esac
done
[ "$(id -u)" -eq 0 ] || die "run as root"
[ -n "$DEB" ] && [ -n "$SUM" ] || die "--deb and --sha256 are required"

ETC_UNIT=/etc/systemd/system/unambientd.service
ETC_WANTS=/etc/systemd/system/multi-user.target.wants/unambientd.service
ETC_DROPIN=/etc/systemd/system/openbao.service.d/unambient.conf
KEEP=/etc/unambient/pre-deb
SOCK=/run/openbao/openbao.sock

echo "== preflight"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp -- "$DEB" "$work/unambient.deb"
echo "$SUM  $work/unambient.deb" | sha256sum -c --quiet - || die "$DEB does not match sha256 $SUM"
pkg=$(dpkg-deb -f "$work/unambient.deb" Package)
ver=$(dpkg-deb -f "$work/unambient.deb" Version)
[ "$pkg" = unambient ] || die "$DEB is package $pkg, not unambient"
echo "unambient $ver"
dpkg -s openbao > /dev/null 2>&1 || die "OpenBao's .deb is not installed (dpkg -s openbao)"
systemctl is-active --quiet openbao || die "openbao is not running"
systemctl is-active --quiet unambientd || die "unambientd is not running"
[ -e /etc/credstore.encrypted/unambient.bao-token ] || die "the broker has no token: not a migrated host"
[ -e /etc/unambient/openbao.hcl ] || die "no /etc/unambient/openbao.hcl: run deploy/adopt-openbao.sh first"
seal_id=$(sed -n 's/^[[:space:]]*current_key_id[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' /etc/unambient/openbao.hcl)
echo "keeping /etc/unambient/openbao.hcl (seal key id $seal_id)"
if [ "$DRY" = 1 ]; then
  echo "+ dpkg -i --force-confold unambient $ver"
  echo "+ stop unambientd; move $ETC_UNIT, $ETC_WANTS, $ETC_DROPIN to $KEEP; enable the package's unambientd"
  echo "+ restart openbao, start unambientd; remove /usr/local/lib/unambient, /usr/local/bin/unambient; secrets -> /usr/bin/unambient"
  echo "dry run: stop here"; exit 0
fi

echo "== install"
# The package's units do not start (--no-start) and are masked by those in /etc until moved away.
dpkg -i --force-confold "$work/unambient.deb"

restore_old() {
  echo "== a service did not come back: restoring the units of /etc/systemd/system" >&2
  systemctl stop unambientd || true
  install -d -m 0755 /etc/systemd/system/openbao.service.d
  for f in unambientd.service openbao-unambient.conf; do
    [ -e "$KEEP/$f" ] || continue
    case $f in
      unambientd.service) cp -p "$KEEP/$f" "$ETC_UNIT" ;;
      openbao-unambient.conf) cp -p "$KEEP/$f" "$ETC_DROPIN" ;;
    esac
  done
  ln -sfn "$ETC_UNIT" "$ETC_WANTS"
  systemctl daemon-reload
  systemctl restart openbao
  systemctl start unambientd
  die "restored the old units, still running from /usr/local; see journalctl -u openbao -u unambientd"
}

echo "== units"
install -d -m 0755 "$KEEP"
cp -p "$ETC_UNIT" "$KEEP/unambientd.service"
cp -p "$ETC_DROPIN" "$KEEP/openbao-unambient.conf"
systemctl stop unambientd
rm -f -- "$ETC_WANTS" "$ETC_UNIT" "$ETC_DROPIN"
systemctl daemon-reload
systemctl enable unambientd
systemctl restart openbao
ok=0
for _ in $(seq 30); do
  if [ -S "$SOCK" ] && BAO_ADDR=unix://$SOCK HOME=/root bao status > /dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
if [ "$ok" != 1 ]; then restore_old; fi
if ! systemctl start unambientd; then restore_old; fi
sleep 2
if ! systemctl is-active --quiet unambientd; then restore_old; fi
[ "$(systemctl show -p FragmentPath --value unambientd)" = /usr/lib/systemd/system/unambientd.service ] ||
  die "unambientd does not run the package's unit"

echo "== code"
rm -rf -- /usr/local/lib/unambient
rm -f -- /usr/local/bin/unambient
ln -sfn /usr/bin/unambient /usr/local/bin/secrets
echo "== done: unambient $ver from the package; OpenBao unsealed; unambientd active"
echo "Old units kept in $KEEP. Check as the operator: bash tests/live/test_install.sh"
