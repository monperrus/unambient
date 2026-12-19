#!/usr/bin/env bash
# Install unambientd and the unambient CLI on a host that runs OpenBao, from a pinned commit of this
# repo. Idempotent. Until the Debian package and the NixOS module exist, this is the install path.
#
# It installs, root-owned:
#   /usr/local/lib/unambient/unambient/   the package (git archive of COMMIT)
#   /usr/local/lib/unambient/unambientd   launcher (python3 -I, the package dir first on sys.path)
#   /usr/local/bin/unambient              launcher of the CLI; /usr/local/bin/secrets links to it
#   /etc/unambient/backup-recipients.txt  the age recipients of Backup, from REV:PATH of a git repo
#   /etc/credstore.encrypted/unambient.bao-token  the broker's OpenBao token, TPM-sealed
#   /etc/systemd/system/unambientd.service       system user unambient, console /dev/ttyN
# With --migrate-from-trustd it also moves the prototype's trustd state (/var/lib/secretd) over,
# revokes trustd's OpenBao token and removes trustd (service, code, credential, user secretd).
#
# Run as root, the code read from git as the checkout's owner (the working tree may be writable by
# agents; a commit id pins what root runs):
#   bash -c "$(runuser -u OP -- git -C CHECKOUT show SHA:deploy/install.sh)" install \
#     --checkout CHECKOUT --commit SHA --operator OP \
#     --recipients-git DIR REV:PATH [--console 12] [--migrate-from-trustd] [--dry-run]
# Needs: OpenBao on unix:///run/openbao/openbao.sock. A first install needs its root token as the systemd
# credential (below) to mint the broker's token; later installs need none: unambientd rewrites its own
# policy at start. When the root token is still there, an install also writes the policy with it.
# The root token credential: /etc/credstore.encrypted/openbao.root-token (--root-token-cred).
# Also needs python3 with cryptography.
set -Eeuo pipefail
trap 'echo "unambient-install: failed at line $LINENO: $BASH_COMMAND" >&2' ERR

CHECKOUT="" COMMIT="" OP="" RDIR="" RREF="" CONSOLE=12 MIGRATE=0 DRY=0
ROOTCRED=/etc/credstore.encrypted/openbao.root-token
die() { echo "unambient-install: $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case $1 in
    --recipients-git) [ $# -ge 3 ] || die "--recipients-git takes DIR REV:PATH (a command broken across lines loses its values)" ;;
    --checkout | --commit | --operator | --console | --root-token-cred)
      [ $# -ge 2 ] && [ -n "$2" ] || die "$1 takes a value (a command broken across lines loses its values)" ;;
  esac
  case $1 in
    --checkout) CHECKOUT=${2:-}; shift 2 ;;
    --commit) COMMIT=${2:-}; shift 2 ;;
    --operator) OP=${2:-}; shift 2 ;;
    --recipients-git) RDIR=${2:-}; RREF=${3:-}; shift 3 ;;
    --console) CONSOLE=${2:-}; shift 2 ;;
    --root-token-cred) ROOTCRED=${2:-}; shift 2 ;;
    --migrate-from-trustd) MIGRATE=1; shift ;;
    --dry-run) DRY=1; shift ;;
    -h | --help) sed -n '2,25p' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "unambient-install: unknown argument $1" >&2; exit 2 ;;
  esac
done
act() {
  echo "+ $*"
  [ "$DRY" = 1 ] || "$@"
}
asop() { runuser -u "$OP" -- "$@"; }

[ "$(id -u)" -eq 0 ] || die "run as root"
[ -n "$CHECKOUT" ] && [ -n "$COMMIT" ] && [ -n "$OP" ] && [ -n "$RDIR" ] && [ -n "$RREF" ] ||
  die "--checkout, --commit, --operator and --recipients-git DIR REV:PATH are required"
[ "$OP" != root ] || die "--operator is the checkout's owner, not root"
case $CONSOLE in '' | *[!0-9]*) die "--console takes a VT number" ;; esac
[ "$CONSOLE" -ge 9 ] || die "--console $CONSOLE: VTs 1-6 have gettys and the display manager takes 7 and up from the first free one; use 9-63"

LIB=/usr/local/lib/unambient
ETC=/etc/unambient
CREDS=/etc/credstore.encrypted
BAO_ADDR=unix:///run/openbao/openbao.sock
SOCK=/run/unambient/trust.sock

echo "== preflight"
SHA=$(asop git -C "$CHECKOUT" rev-parse --verify "$COMMIT^{commit}")
echo "commit $SHA"
runuser -u "$OP" -- git -C "$CHECKOUT" cat-file -e "$SHA:unambient/_broker.py" || die "$SHA has no unambient/_broker.py"
RECIPIENTS=$(runuser -u "$OP" -- git -C "$RDIR" show "$RREF") || die "cannot read $RREF in $RDIR"
grep -q '^age1' <<<"$RECIPIENTS" || die "$RREF lists no age recipient"
python3 -I -c 'import cryptography' 2>/dev/null || die "python3-cryptography is not installed"
systemctl is-active --quiet openbao || die "openbao is not running"
[ -e "$CREDS/unambient.bao-token" ] || [ -e "$ROOTCRED" ] ||
  die "no $CREDS/unambient.bao-token and no $ROOTCRED: a first install needs OpenBao's root token as a systemd credential"
if loginctl list-sessions --no-legend | awk '{print $1}' | while read -r s; do loginctl show-session "$s" -p VTNr --value; done | grep -qx "$CONSOLE"; then
  die "a login session runs on VT $CONSOLE: pick another --console"
fi

echo "== user, code, recipients"
if id unambient >/dev/null 2>&1; then
  echo "user unambient exists"
else
  act useradd --system --home-dir /var/lib/unambient --no-create-home --shell /usr/sbin/nologin unambient
fi
if [ "$DRY" = 1 ]; then
  echo "+ git archive $SHA unambient | tar -x -C $LIB (root, 0755/0644)"
else
  tmp=$(mktemp -d)
  asop git -C "$CHECKOUT" archive "$SHA" unambient | tar -x -C "$tmp"
  install -d -o root -g root -m 0755 "$LIB"
  rm -rf -- "$LIB/unambient.new"
  cp -r "$tmp/unambient" "$LIB/unambient.new"
  chown -R root:root "$LIB/unambient.new"
  chmod -R u=rwX,go=rX "$LIB/unambient.new"
  rm -rf -- "$LIB/unambient.old"
  if [ -d "$LIB/unambient" ]; then mv "$LIB/unambient" "$LIB/unambient.old"; fi
  mv "$LIB/unambient.new" "$LIB/unambient"
  rm -rf -- "$LIB/unambient.old" "$tmp"
  echo "$SHA" > "$LIB/COMMIT"
  chmod 0644 "$LIB/COMMIT"
fi
launcher() { # launcher MODULE DEST
  local body
  body=$(printf '#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0, "%s")\nfrom unambient.%s import main\nsys.exit(main())\n' "$LIB" "$1")
  echo "+ write $2 (root, 0755): from unambient.$1 import main"
  [ "$DRY" = 1 ] && return 0
  printf '%s\n' "$body" > "$2.new"
  chown root:root "$2.new"
  chmod 0755 "$2.new"
  mv "$2.new" "$2"
}
launcher _broker "$LIB/unambientd"
launcher _cli /usr/local/bin/unambient
if [ ! -e /usr/local/bin/secrets ] || [ -L /usr/local/bin/secrets ] || [ "$MIGRATE" = 1 ]; then
  act ln -sfn unambient /usr/local/bin/secrets
fi
act install -d -o root -g root -m 0755 "$ETC"
echo "+ write $ETC/backup-recipients.txt (root, 0644) from $RDIR $RREF"
[ "$DRY" = 1 ] || { printf '%s\n' "$RECIPIENTS" > "$ETC/backup-recipients.txt"; chown root:root "$ETC/backup-recipients.txt"; chmod 0644 "$ETC/backup-recipients.txt"; }

echo "== the broker's OpenBao token (policy unambientd, role agent-trust)"
if [ "$DRY" = 1 ]; then
  echo "+ unambientd policy with the root token if it exists; unambientd bootstrap | systemd-creds encrypt --name=unambient.bao-token if the broker has no token"
else
  if [ -e "$ROOTCRED" ]; then
    BAO_TOKEN=$(systemd-creds decrypt "$ROOTCRED" -) BAO_ADDR=$BAO_ADDR "$LIB/unambientd" policy
    echo "wrote policy unambientd and role agent-trust"
  fi
  if [ -e "$CREDS/unambient.bao-token" ]; then
    echo "$CREDS/unambient.bao-token exists"
  else
    BAO_TOKEN=$(systemd-creds decrypt "$ROOTCRED" -) BAO_ADDR=$BAO_ADDR "$LIB/unambientd" bootstrap |
      systemd-creds encrypt --with-key=tpm2 --tpm2-pcrs= --name=unambient.bao-token - "$CREDS/unambient.bao-token"
    chmod 0600 "$CREDS/unambient.bao-token"
    echo "sealed $CREDS/unambient.bao-token"
  fi
fi

if [ "$MIGRATE" = 1 ]; then
  echo "== migrate from trustd"
  if systemctl list-unit-files trustd.service >/dev/null 2>&1; then act systemctl disable --now trustd; fi
  if [ -d /var/lib/secretd ]; then
    act install -d -o unambient -g unambient -m 0700 /var/lib/unambient
    act cp -a /var/lib/secretd/. /var/lib/unambient/
    act chown -R unambient:unambient /var/lib/unambient
  fi
  if [ -e "$CREDS/trustd.bao-token" ]; then
    echo "+ revoke trustd's OpenBao token"
    [ "$DRY" = 1 ] || BAO_TOKEN=$(systemd-creds decrypt "$CREDS/trustd.bao-token" -) BAO_ADDR=$BAO_ADDR \
      python3 -I -c 'import os, sys; sys.path.insert(0, "'"$LIB"'"); from unambient._broker import Bao; Bao(os.environ["BAO_ADDR"], os.environ["BAO_TOKEN"]).call("POST", "auth/token/revoke-self", {})' ||
      echo "trustd's token was already invalid"
  fi
  act rm -f -- /etc/systemd/system/trustd.service "$CREDS/trustd.bao-token"
  act rm -rf -- /usr/local/lib/secretd /var/lib/secretd
  if id secretd >/dev/null 2>&1; then act userdel secretd; fi
fi

echo "== unambientd.service"
unit=$(cat <<EOF
# Written by unambient deploy/install.sh at $SHA.
[Unit]
Description=unambientd: approve repo manifests on tty$CONSOLE and broker their secrets
Wants=openbao.service
After=openbao.service

[Service]
User=unambient
Group=unambient
# OpenBao's socket is for group openbao (deploy/adopt-openbao.sh, systemd/openbao.hcl)
SupplementaryGroups=openbao
ExecStart=$LIB/unambientd serve
LoadCredentialEncrypted=unambient.bao-token:$CREDS/unambient.bao-token
Environment=UNAMBIENT_BACKUP_RECIPIENTS=$ETC/backup-recipients.txt
RuntimeDirectory=unambient
RuntimeDirectoryMode=0755
StateDirectory=unambient
StateDirectoryMode=0700
StandardInput=tty-force
StandardOutput=tty
StandardError=journal
TTYPath=/dev/tty$CONSOLE
TTYReset=yes
TTYVHangup=yes
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
EOF
)
if [ "$DRY" = 1 ]; then
  echo "+ write /etc/systemd/system/unambientd.service:"; echo "$unit" | sed 's/^/    /'
else
  printf '%s\n' "$unit" > /etc/systemd/system/unambientd.service
fi
act systemctl daemon-reload
act systemctl enable unambientd
act systemctl restart unambientd

[ "$DRY" = 1 ] && { echo "dry run: stop here"; exit 0; }
for _ in $(seq 20); do [ -S "$SOCK" ] && break; sleep 0.5; done
[ -S "$SOCK" ] || die "no $SOCK; see journalctl -u unambientd"
echo "== done: unambientd $(systemctl is-active unambientd), code at $SHA"
echo "Check as the operator: bash tests/live/test_install.sh"
