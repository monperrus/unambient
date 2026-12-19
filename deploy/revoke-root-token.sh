#!/usr/bin/env bash
# Revoke OpenBao's root token and delete its sealed credential, once unambientd holds its own token
# and can rewrite its own policy (unambient >= 252f953). Break-glass afterwards: generate-root with
# the recovery key (see systemd/openbao.hcl). Run as root:
#   bash -c "$(runuser -u OP -- git -C CHECKOUT show SHA:deploy/revoke-root-token.sh)" revoke-root-token [--root-token-cred PATH]
set -Eeuo pipefail
trap 'echo "revoke-root-token: failed at line $LINENO: $BASH_COMMAND" >&2' ERR
ROOTCRED=/etc/credstore.encrypted/openbao.root-token
BROKERCRED=/etc/credstore.encrypted/unambient.bao-token
BAO_ADDR=unix:///run/openbao/openbao.sock
[ "${1:-}" = --root-token-cred ] && ROOTCRED=${2:?--root-token-cred takes a path}
die() { echo "revoke-root-token: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root"
[ -e "$ROOTCRED" ] || { echo "no $ROOTCRED: nothing to revoke"; exit 0; }
[ -e "$BROKERCRED" ] || die "no $BROKERCRED: the broker has no token of its own; keep the root token"
systemctl is-active --quiet unambientd || die "unambientd is not running"
# The broker must be able to rewrite its own policy, or the next upgrade would need a root token.
broker=$(systemd-creds decrypt "$BROKERCRED" -)
BAO_TOKEN=$broker BAO_ADDR=$BAO_ADDR bao read sys/policies/acl/unambientd > /dev/null ||
  die "the broker cannot read its own policy: install unambient >= 252f953 first (deploy/install.sh)"
unset broker
root=$(systemd-creds decrypt "$ROOTCRED" -)
if BAO_TOKEN=$root BAO_ADDR=$BAO_ADDR bao token lookup > /dev/null 2>&1; then
  BAO_TOKEN=$root BAO_ADDR=$BAO_ADDR bao token revoke -self
  echo "root token revoked"
else
  echo "root token was already invalid"
fi
unset root
rm -f -- "$ROOTCRED"
echo "deleted $ROOTCRED"
